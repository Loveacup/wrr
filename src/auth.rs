//! Scoped `caller-keys` authentication and constant-time Bearer token verification.
//!
//! Uses `ring::digest::SHA256` and a branch-free constant-time slice comparator
//! (zero new Cargo dependencies; avoids deprecated `ring::constant_time`).
//! Supports `token_sha256`, `token_env`, and local `token`,
//! while preserving `WRR_SERVE_TOKEN` as the full-privilege owner token.

use crate::channels::{normalize_group_id, sha256_hex, ChannelsConfig};
use crate::profile::normalize_source_ids;
use crate::secrets::SecretStore;
use anyhow::{anyhow, ensure, Context, Result};
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::RwLock;
use std::time::{Duration, Instant, SystemTime};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallerScope {
    Query,
    Open,
    Status,
    Admin,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallerKeyEntry {
    pub id: String,
    #[serde(default)]
    pub token_sha256: Option<String>,
    #[serde(default)]
    pub token_env: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub scopes: Vec<CallerScope>,
    #[serde(default)]
    pub allowed_groups: Option<Vec<String>>,
    #[serde(default)]
    pub allow_paid: bool,
    #[serde(default)]
    pub tenant_taint: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedCaller {
    pub id: String,
    pub is_owner: bool,
    pub scopes: BTreeSet<CallerScope>,
    pub allowed_groups: Option<Vec<String>>,
    pub allow_paid: bool,
    pub tenant_taint: Vec<String>,
}

impl AuthenticatedCaller {
    pub fn owner() -> Self {
        let mut scopes = BTreeSet::new();
        scopes.insert(CallerScope::Query);
        scopes.insert(CallerScope::Open);
        scopes.insert(CallerScope::Status);
        scopes.insert(CallerScope::Admin);
        Self {
            id: "owner".to_string(),
            is_owner: true,
            scopes,
            allowed_groups: None,
            allow_paid: true,
            tenant_taint: Vec::new(),
        }
    }

    pub fn loopback_open() -> Self {
        let mut caller = Self::owner();
        caller.id = "loopback".to_string();
        caller
    }

    pub fn has_scope(&self, scope: CallerScope) -> bool {
        self.is_owner || self.scopes.contains(&scope)
    }

    pub fn allows_group(&self, group_id: &str) -> bool {
        if self.is_owner {
            return true;
        }
        let Some(ref allowed) = self.allowed_groups else {
            return true;
        };
        let norm = normalize_group_id(group_id);
        allowed.iter().any(|g| g == "*" || normalize_group_id(g) == norm)
    }

    pub fn allows_source_under_groups(&self, source_id: &str, channels: &ChannelsConfig) -> bool {
        if self.is_owner {
            return true;
        }
        let Some(ref allowed) = self.allowed_groups else {
            return true;
        };
        if allowed.iter().any(|g| g == "*") {
            return true;
        }
        let norm_src = source_id.trim().to_ascii_lowercase();
        if norm_src.starts_with("group/") {
            return self.allows_group(&norm_src);
        }
        for grp_id in allowed {
            if let Some(grp) = channels.group(grp_id) {
                if grp.members.iter().any(|m| m.provider_id == norm_src) {
                    return true;
                }
            }
        }
        false
    }

    pub fn check_paid_allowed(&self, requested_paid: bool) -> bool {
        !requested_paid || self.is_owner || self.allow_paid
    }
}

#[derive(Debug, Clone, Deserialize)]
struct CallerKeysFile {
    #[serde(default)]
    keys: Vec<CallerKeyEntry>,
}

fn parse_caller_keys(raw: &[u8]) -> Result<Vec<CallerKeyEntry>> {
    ensure!(raw.len() <= 256 * 1024, "caller-keys file exceeds 256 KiB");
    let val: serde_json::Value =
        serde_json::from_slice(raw).context("caller-keys JSON parse failed")?;
    let entries: Vec<CallerKeyEntry> = if val.is_array() {
        serde_json::from_value(val).context("caller-keys array schema invalid")?
    } else {
        let wrapped: CallerKeysFile =
            serde_json::from_value(val).context("caller-keys object schema invalid")?;
        wrapped.keys
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for mut entry in entries {
        entry.id = entry.id.trim().to_string();
        ensure!(!entry.id.is_empty(), "caller key id must not be empty");
        ensure!(
            seen.insert(entry.id.clone()),
            "duplicate caller key id '{}'",
            entry.id
        );
        if let Some(ref hex) = entry.token_sha256 {
            let h = hex.trim().to_ascii_lowercase();
            ensure!(
                h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid token_sha256 for caller '{}'",
                entry.id
            );
            entry.token_sha256 = Some(h);
        }
        if entry.token_sha256.is_none()
            && entry
                .token_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            && entry
                .token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
        {
            return Err(anyhow!(
                "caller '{}' must define one of token_sha256, token_env, or token",
                entry.id
            ));
        }
        entry.allowed_groups = entry
            .allowed_groups
            .map(|gs| gs.into_iter().map(|g| normalize_group_id(&g)).collect());
        entry.tenant_taint = normalize_source_ids(entry.tenant_taint);
        out.push(entry);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct AuthSnapshot {
    entries: Vec<CallerKeyEntry>,
    content_sha256: String,
    last_mtime: Option<SystemTime>,
    last_len: u64,
    last_checked: Instant,
}

pub struct CallerAuthStore {
    owner_token: Option<String>,
    keys_path: Option<PathBuf>,
    state: RwLock<AuthSnapshot>,
}

#[inline(never)]
pub fn constant_time_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

pub fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ha = digest(&SHA256, a.as_bytes());
    let hb = digest(&SHA256, b.as_bytes());
    let digest_eq = constant_time_bytes_eq(ha.as_ref(), hb.as_ref());
    digest_eq && a.len() == b.len()
}

impl CallerAuthStore {
    pub fn new(owner_token: Option<String>, keys_path: Option<PathBuf>) -> Self {
        let store = Self {
            owner_token: owner_token.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            keys_path,
            state: RwLock::new(AuthSnapshot {
                entries: Vec::new(),
                content_sha256: String::new(),
                last_mtime: None,
                last_len: 0,
                last_checked: Instant::now() - Duration::from_secs(10),
            }),
        };
        store.refresh_if_needed();
        store
    }

    pub fn from_env_and_profile(owner_token: Option<String>) -> Self {
        Self::new(owner_token, crate::profile::resolved_caller_keys_file())
    }

    pub fn has_auth_configured(&self) -> bool {
        self.refresh_if_needed();
        self.owner_token.is_some() || !self.state.read().expect("auth lock").entries.is_empty()
    }

    pub fn has_owner_token(&self) -> bool {
        self.owner_token.is_some()
    }

    fn refresh_if_needed(&self) {
        let Some(ref path) = self.keys_path else {
            return;
        };
        let Ok(meta) = std::fs::metadata(path) else {
            let mut g = self.state.write().expect("auth lock");
            g.entries.clear();
            g.content_sha256.clear();
            g.last_mtime = None;
            g.last_len = 0;
            return;
        };
        if !meta.is_file() {
            return;
        }
        let mtime = meta.modified().ok();
        let len = meta.len();
        let should_read = {
            let g = self.state.read().expect("auth lock");
            g.last_mtime != mtime
                || g.last_len != len
                || g.last_checked.elapsed() <= Duration::from_secs(2)
        };
        if !should_read {
            return;
        }
        let Ok(raw) = std::fs::read(path) else {
            return;
        };
        let hash = sha256_hex(&raw);
        let mut g = self.state.write().expect("auth lock");
        g.last_checked = Instant::now();
        g.last_mtime = mtime;
        g.last_len = len;
        if hash == g.content_sha256 {
            return;
        }
        // Fail-safe: keep previous valid entries if the file is malformed.
        if let Ok(entries) = parse_caller_keys(&raw) {
            g.entries = entries;
            g.content_sha256 = hash;
        }
    }

    /// Authenticates an incoming `Authorization` header value.
    /// Returns `Ok(AuthenticatedCaller)` on success or `Err(())` -> HTTP `401`.
    pub async fn authenticate(
        &self,
        auth_header: Option<&str>,
        secrets: &SecretStore,
    ) -> std::result::Result<AuthenticatedCaller, ()> {
        self.refresh_if_needed();
        let entries = self.state.read().expect("auth lock").entries.clone();
        let has_any = self.owner_token.is_some() || !entries.is_empty();
        if !has_any {
            return Ok(AuthenticatedCaller::loopback_open());
        }

        let Some(auth) = auth_header else {
            return Err(());
        };
        let Some(provided) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(());
        };

        let provided_hash_hex = sha256_hex(provided.as_bytes());
        let provided_digest = digest(&SHA256, provided.as_bytes());

        // Check owner token first (constant-time).
        if let Some(ref owner) = self.owner_token {
            let owner_digest = digest(&SHA256, owner.as_bytes());
            if constant_time_bytes_eq(provided_digest.as_ref(), owner_digest.as_ref())
                && provided.len() == owner.len()
            {
                return Ok(AuthenticatedCaller::owner());
            }
        }

        // Check all scoped caller keys without short-circuiting secret verification.
        let mut matched: Option<AuthenticatedCaller> = None;
        for entry in entries {
            let mut ok = false;
            if let Some(ref expected_hex) = entry.token_sha256 {
                if constant_time_bytes_eq(provided_hash_hex.as_bytes(), expected_hex.as_bytes()) {
                    ok = true;
                }
            }
            if !ok {
                if let Some(ref env_name) = entry.token_env {
                    let trimmed = env_name.trim();
                    if !trimmed.is_empty() {
                        if let Some(expected) = secrets.get(trimmed).await {
                            if constant_time_str_eq(provided, expected.trim()) {
                                ok = true;
                            }
                        }
                    }
                }
            }
            if !ok {
                if let Some(ref local_tok) = entry.token {
                    let trimmed = local_tok.trim();
                    if !trimmed.is_empty() && constant_time_str_eq(provided, trimmed) {
                        ok = true;
                    }
                }
            }
            if ok && matched.is_none() {
                matched = Some(AuthenticatedCaller {
                    id: entry.id,
                    is_owner: false,
                    scopes: entry.scopes.into_iter().collect(),
                    allowed_groups: entry.allowed_groups,
                    allow_paid: entry.allow_paid,
                    tenant_taint: entry.tenant_taint,
                });
            }
        }

        matched.ok_or(())
    }
}
