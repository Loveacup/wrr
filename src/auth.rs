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
#[serde(deny_unknown_fields)]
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
        if allowed.is_empty() {
            return false;
        }
        let norm_src = source_id.trim().to_ascii_lowercase();
        if norm_src.starts_with("group/") {
            return self.allows_group(&norm_src);
        }
        if norm_src == "academic" {
            return self.allows_source_under_groups("openalex", channels)
                || self.allows_source_under_groups("arxiv", channels);
        }
        for grp_id in allowed {
            if let Some(grp) = channels.group(grp_id) {
                if grp
                    .members
                    .iter()
                    .any(|m| !m.disabled && m.provider_id == norm_src)
                {
                    return true;
                }
            }
        }
        false
    }

    pub fn allows_open_route(
        &self,
        route_id: &str,
        locator: &str,
        channels: &ChannelsConfig,
    ) -> bool {
        if self.is_owner {
            return true;
        }
        let Some(ref allowed) = self.allowed_groups else {
            return true;
        };
        if allowed.iter().any(|g| g == "*") {
            return true;
        }
        allowed
            .iter()
            .any(|gid| channels.group_allows_open_route(gid, route_id, locator))
    }

    pub fn effective_allowed_groups(&self) -> Option<Vec<String>> {
        if self.is_owner {
            None
        } else {
            self.allowed_groups.clone()
        }
    }

    pub fn check_paid_allowed(&self, requested_paid: bool) -> bool {
        !requested_paid || self.is_owner || self.allow_paid
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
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

const SUBSECOND_AUTH_REHASH_WINDOW: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
struct AuthSnapshot {
    entries: Vec<CallerKeyEntry>,
    content_sha256: String,
    last_seen_sha256: String,
    last_mtime: Option<SystemTime>,
    last_len: u64,
    #[cfg(unix)]
    last_ino: Option<u64>,
    last_change_at: Instant,
    ever_loaded_valid: bool,
    file_ever_observed: bool,
    last_reload_error: Option<String>,
}

pub struct CallerAuthStore {
    owner_token: Option<String>,
    keys_path: Option<PathBuf>,
    keys_explicit: bool,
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
    fn build(owner_token: Option<String>, keys_path: Option<PathBuf>, keys_explicit: bool) -> Self {
        let store = Self {
            owner_token: owner_token.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            keys_path,
            keys_explicit,
            state: RwLock::new(AuthSnapshot {
                entries: Vec::new(),
                content_sha256: String::new(),
                last_seen_sha256: String::new(),
                last_mtime: None,
                last_len: 0,
                #[cfg(unix)]
                last_ino: None,
                last_change_at: Instant::now() - Duration::from_secs(10),
                ever_loaded_valid: false,
                file_ever_observed: false,
                last_reload_error: None,
            }),
        };
        store.refresh_if_needed();
        store
    }

    pub fn new(owner_token: Option<String>, keys_path: Option<PathBuf>) -> Self {
        let keys_explicit = keys_path.is_some();
        Self::build(owner_token, keys_path, keys_explicit)
    }

    pub fn from_env_and_profile(owner_token: Option<String>) -> Self {
        let (path, explicit) = crate::profile::resolved_caller_keys_source();
        Self::build(owner_token, path, explicit)
    }

    pub fn has_auth_configured(&self) -> bool {
        self.refresh_if_needed();
        let g = self.state.read().expect("auth lock");
        self.owner_token.is_some()
            || self.keys_explicit
            || g.ever_loaded_valid
            || g.file_ever_observed
            || !g.entries.is_empty()
    }

    pub fn has_owner_token(&self) -> bool {
        self.owner_token.is_some()
    }

    pub fn last_reload_error(&self) -> Option<String> {
        self.state.read().expect("auth lock").last_reload_error.clone()
    }

    fn refresh_if_needed(&self) {
        let Some(ref path) = self.keys_path else {
            return;
        };
        let meta_res = std::fs::metadata(path);
        let (mtime, len, ino, stat_changed, existing_seen_hash, ever_valid) = {
            let g = self.state.read().expect("auth lock");
            match meta_res {
                Ok(ref meta) if meta.is_file() => {
                    let mtime = meta.modified().ok();
                    let len = meta.len();
                    #[cfg(unix)]
                    let ino = {
                        use std::os::unix::fs::MetadataExt;
                        Some(meta.ino())
                    };
                    #[cfg(not(unix))]
                    let ino: Option<u64> = None;
                    #[cfg(unix)]
                    let ino_changed = g.last_ino != ino;
                    #[cfg(not(unix))]
                    let ino_changed = false;
                    let stat_changed =
                        g.last_mtime != mtime || g.last_len != len || ino_changed || !g.file_ever_observed;
                    let mtime_recent = mtime
                        .and_then(|m| SystemTime::now().duration_since(m).ok())
                        .is_some_and(|age| age <= SUBSECOND_AUTH_REHASH_WINDOW);
                    let within_subsecond =
                        g.last_change_at.elapsed() <= SUBSECOND_AUTH_REHASH_WINDOW || mtime_recent;
                    if !stat_changed && !within_subsecond {
                        return;
                    }
                    (
                        mtime,
                        len,
                        ino,
                        stat_changed,
                        g.last_seen_sha256.clone(),
                        g.ever_loaded_valid,
                    )
                }
                Ok(_) => {
                    drop(g);
                    let mut w = self.state.write().expect("auth lock");
                    // Fail-closed: NEVER clear valid entries on non-file replacement.
                    w.file_ever_observed = true;
                    w.last_mtime = None;
                    w.last_len = 0;
                    #[cfg(unix)]
                    {
                        w.last_ino = None;
                    }
                    w.last_reload_error = Some(crate::telemetry::sanitize_error_text(
                        "caller-keys file unavailable: path is not a regular file",
                    ));
                    w.last_change_at = Instant::now();
                    return;
                }
                Err(ref e) => {
                    let is_not_found = e.kind() == std::io::ErrorKind::NotFound;
                    if !self.keys_explicit && !g.ever_loaded_valid && !g.file_ever_observed && is_not_found
                    {
                        return;
                    }
                    let msg = format!("caller-keys file unavailable: {}", e);
                    drop(g);
                    let mut w = self.state.write().expect("auth lock");
                    // Fail-closed: keep previous valid entries intact; never revert to loopback_open.
                    if !is_not_found {
                        w.file_ever_observed = true;
                    }
                    w.last_mtime = None;
                    w.last_len = 0;
                    #[cfg(unix)]
                    {
                        w.last_ino = None;
                    }
                    w.last_reload_error = Some(crate::telemetry::sanitize_error_text(&msg));
                    w.last_change_at = Instant::now();
                    return;
                }
            }
        };

        let raw = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) => {
                let mut g = self.state.write().expect("auth lock");
                g.file_ever_observed = true;
                g.last_mtime = None;
                g.last_len = 0;
                #[cfg(unix)]
                {
                    g.last_ino = None;
                }
                g.last_reload_error = Some(crate::telemetry::sanitize_error_text(&format!(
                    "failed to read caller-keys file: {}",
                    e
                )));
                g.last_change_at = Instant::now();
                return;
            }
        };
        let hash = sha256_hex(&raw);
        if !stat_changed && ever_valid && hash == existing_seen_hash {
            return;
        }
        let mut g = self.state.write().expect("auth lock");
        g.file_ever_observed = true;
        g.last_mtime = mtime;
        g.last_len = len;
        #[cfg(unix)]
        {
            g.last_ino = ino;
        }
        if hash == g.content_sha256 && g.ever_loaded_valid {
            g.last_seen_sha256 = hash;
            g.last_reload_error = None;
            return;
        }
        // Fail-safe & fail-closed: keep previous valid entries if the file is malformed.
        match parse_caller_keys(&raw) {
            Ok(entries) => {
                g.entries = entries;
                g.content_sha256 = hash.clone();
                g.last_seen_sha256 = hash;
                g.ever_loaded_valid = true;
                g.last_reload_error = None;
                g.last_change_at = Instant::now();
            }
            Err(err) => {
                g.last_seen_sha256 = hash;
                g.last_reload_error = Some(crate::telemetry::sanitize_error_text(&err.to_string()));
                g.last_change_at = Instant::now();
            }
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
        let (entries, auth_required) = {
            let g = self.state.read().expect("auth lock");
            let required = self.owner_token.is_some()
                || self.keys_explicit
                || g.ever_loaded_valid
                || g.file_ever_observed
                || !g.entries.is_empty();
            (g.entries.clone(), required)
        };
        if !auth_required {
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
