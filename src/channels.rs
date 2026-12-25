//! Declarative Magpie-isomorphic `Providers x Groups` control plane (`channels.json`)
//! with atomic `RwLock<ChannelsState>` hot-reload, sub-second SHA-256 change detection,
//! fail-safe retention on malformed configs, and zero-plaintext-secret enforcement.

use crate::profile::{is_source_disabled_in, normalize_source_ids};
use crate::types::{now_rfc3339, url_has_sensitive_params};
use anyhow::{anyhow, ensure, Context, Result};
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};
use url::Url;

pub const MAX_CHANNELS_FILE_BYTES: usize = 512 * 1024;
const SUBSECOND_REHASH_WINDOW: Duration = Duration::from_secs(2);

const FORBIDDEN_SECRET_KEYS: &[&str] = &[
    "api_key",
    "apikey",
    "api-key",
    "token",
    "access_token",
    "refresh_token",
    "secret",
    "secret_key",
    "client_secret",
    "password",
    "passwd",
    "authorization",
    "bearer",
    "private_key",
    "credential",
    "credentials",
];

const FORBIDDEN_SECRET_PREFIXES: &[&str] = &[
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "AIza",
    "xai-",
    "lin_api_",
    "ops_",
    "monid_",
    "Bearer ",
    "bearer ",
];

pub fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest(&SHA256, bytes);
    let mut out = String::with_capacity(d.as_ref().len() * 2);
    for b in d.as_ref() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupRouting {
    Order,
    Parallel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingMode {
    Free,
    Paid,
    SelfHosted,
}

impl Default for BillingMode {
    fn default() -> Self {
        Self::Free
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderConfig {
    pub id: String,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default = "default_provider_kind")]
    pub kind: String,
    #[serde(default)]
    pub billing: BillingMode,
    #[serde(default)]
    pub quota_group: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub disabled_reason: Option<String>,
    #[serde(default)]
    pub restrictions: Vec<String>,
}

fn default_provider_kind() -> String {
    "search".to_string()
}

impl ProviderConfig {
    pub fn effective_quota_group(&self) -> String {
        self.quota_group
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| self.id.to_ascii_lowercase())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMemberConfig {
    pub provider_id: String,
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub disabled_reason: Option<String>,
}

fn default_priority() -> i32 {
    100
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub routing: GroupRouting,
    #[serde(default)]
    pub members: Vec<GroupMemberConfig>,
}

impl GroupConfig {
    pub fn sorted_members(&self) -> Vec<&GroupMemberConfig> {
        let mut out: Vec<&GroupMemberConfig> = self.members.iter().collect();
        out.sort_by_key(|m| (m.priority, m.provider_id.as_str()));
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelsConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_true")]
    pub default_paid_locked: bool,
    #[serde(default)]
    pub replace_defaults: bool,
    #[serde(default)]
    pub providers: Vec<ProviderConfig>,
    #[serde(default)]
    pub groups: Vec<GroupConfig>,
}

fn default_schema_version() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

pub fn normalize_group_id(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let stripped = trimmed.strip_prefix("group/").unwrap_or(&trimmed);
    format!("group/{}", stripped)
}

pub fn is_group_spec(raw: &str) -> bool {
    raw.trim().to_ascii_lowercase().starts_with("group/")
}

fn p(
    id: &str,
    kind: &str,
    billing: BillingMode,
    quota_group: &str,
    disabled: bool,
    disabled_reason: Option<&str>,
) -> ProviderConfig {
    ProviderConfig {
        id: id.to_string(),
        preset: None,
        kind: kind.to_string(),
        billing,
        quota_group: Some(quota_group.to_string()),
        url: None,
        disabled,
        disabled_reason: disabled_reason.map(String::from),
        restrictions: Vec::new(),
    }
}

fn m(id: &str, priority: i32) -> GroupMemberConfig {
    GroupMemberConfig {
        provider_id: id.to_string(),
        priority,
        disabled: false,
        disabled_reason: None,
    }
}

fn m_disabled(id: &str, priority: i32, reason: &str) -> GroupMemberConfig {
    GroupMemberConfig {
        provider_id: id.to_string(),
        priority,
        disabled: true,
        disabled_reason: Some(reason.to_string()),
    }
}

/// Complete built-in default registry synthesized in memory when no `channels.json` exists.
pub fn builtin_default_channels() -> ChannelsConfig {
    let providers = vec![
        p("composio:twitter", "social", BillingMode::Free, "composio", false, None),
        p("tikhub-twitter", "social", BillingMode::Paid, "tikhub", false, None),
        p("monid:x", "social", BillingMode::Free, "monid_sft", false, None),
        p("bridge:bilibili_search", "fetch_bridge", BillingMode::Free, "bilibili_anon", false, None),
        p("tikhub-zhihu", "social", BillingMode::Paid, "tikhub", false, None),
        p("opencli", "social", BillingMode::Free, "opencli", false, None),
        p(
            "tikhub-xiaohongshu",
            "social",
            BillingMode::Paid,
            "tikhub",
            true,
            Some("0%_success_41_calls_quarantined"),
        ),
        p("exa", "search", BillingMode::Paid, "exa", false, None),
        p("brave", "search", BillingMode::Free, "brave", false, None),
        p("composio:yousearch", "search", BillingMode::Free, "composio", false, None),
        p("bridge:wiki_zh", "fetch_bridge", BillingMode::Free, "wikimedia", false, None),
        p("bridge:wiki_en", "fetch_bridge", BillingMode::Free, "wikimedia", false, None),
        p("tavily", "search", BillingMode::Free, "tavily", false, None),
        p("github", "code", BillingMode::Free, "github", false, None),
        p("bridge:hn_algolia", "fetch_bridge", BillingMode::Free, "hn_algolia", false, None),
        p("packages", "code", BillingMode::Free, "packages", false, None),
        p("openalex", "academic", BillingMode::Free, "openalex", false, None),
        p("arxiv", "academic", BillingMode::Free, "arxiv", false, None),
        p("x_public", "open_extractor", BillingMode::Free, "x_public", false, None),
        p("bilibili_public", "open_extractor", BillingMode::Free, "bilibili_public", false, None),
        p("raw_md", "open_extractor", BillingMode::Free, "local_extract", false, None),
        p("webxtract", "open_extractor", BillingMode::Free, "local_extract", false, None),
        p("defuddle", "open_extractor", BillingMode::Free, "local_extract", false, None),
        p("html_parser", "open_extractor", BillingMode::Free, "local_extract", false, None),
        p("monid:tinyfish_fetch", "open_extractor", BillingMode::Free, "monid_tinyfish", false, None),
        p("composio:firecrawl", "open_extractor", BillingMode::Paid, "composio", false, None),
        p("obsidian_qmd", "vault", BillingMode::SelfHosted, "obsidian_qmd", false, None),
        p("linear", "vault", BillingMode::Free, "linear", false, None),
        p("hindsight", "vault", BillingMode::SelfHosted, "hindsight", false, None),
    ];

    let groups = vec![
        GroupConfig {
            id: "group/x".to_string(),
            name: "X / Twitter".to_string(),
            routing: GroupRouting::Order,
            members: vec![
                m("composio:twitter", 10),
                m("tikhub-twitter", 20),
                m("monid:x", 30),
            ],
        },
        GroupConfig {
            id: "group/cn-social".to_string(),
            name: "Chinese Social".to_string(),
            routing: GroupRouting::Order,
            members: vec![
                m("bridge:bilibili_search", 10),
                m("tikhub-zhihu", 20),
                m("opencli", 30),
                m_disabled("tikhub-xiaohongshu", 40, "0%_success_41_calls_quarantined"),
            ],
        },
        GroupConfig {
            id: "group/web".to_string(),
            name: "Web Search".to_string(),
            routing: GroupRouting::Order,
            members: vec![
                m("exa", 10),
                m("brave", 20),
                m("composio:yousearch", 30),
                m("bridge:wiki_zh", 40),
                m("bridge:wiki_en", 50),
                m("tavily", 60),
            ],
        },
        GroupConfig {
            id: "group/tech-code".to_string(),
            name: "Tech & Code".to_string(),
            routing: GroupRouting::Parallel,
            members: vec![
                m("github", 10),
                m("bridge:hn_algolia", 20),
                m("packages", 30),
            ],
        },
        GroupConfig {
            id: "group/academic".to_string(),
            name: "Academic Papers".to_string(),
            routing: GroupRouting::Parallel,
            members: vec![m("openalex", 10), m("arxiv", 20)],
        },
        GroupConfig {
            id: "group/extract".to_string(),
            name: "Document Extract Waterfall".to_string(),
            routing: GroupRouting::Order,
            members: vec![
                m("x_public", 1),
                m("bilibili_public", 2),
                m("raw_md", 3),
                m("webxtract", 10),
                m("defuddle", 20),
                m("html_parser", 30),
                m("monid:tinyfish_fetch", 40),
                m("exa", 50),
                m("composio:firecrawl", 60),
            ],
        },
        GroupConfig {
            id: "group/vault".to_string(),
            name: "Private Vault & Work".to_string(),
            routing: GroupRouting::Parallel,
            members: vec![
                m("obsidian_qmd", 10),
                m("linear", 20),
                m("hindsight", 30),
            ],
        },
    ];

    ChannelsConfig {
        schema_version: 1,
        default_paid_locked: true,
        replace_defaults: false,
        providers,
        groups,
    }
}

fn scan_for_plaintext_secrets(val: &serde_json::Value, path: &str) -> Result<()> {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let kl = k.trim().to_ascii_lowercase();
                if FORBIDDEN_SECRET_KEYS.contains(&kl.as_str()) {
                    return Err(anyhow!(
                        "plaintext secret field '{}' is forbidden in channels.json (at {})",
                        k,
                        path
                    ));
                }
                scan_for_plaintext_secrets(v, &format!("{}.{}", path, k))?;
            }
        }
        serde_json::Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                scan_for_plaintext_secrets(item, &format!("{}[{}]", path, idx))?;
            }
        }
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if FORBIDDEN_SECRET_PREFIXES
                .iter()
                .any(|prefix| trimmed.starts_with(prefix))
            {
                return Err(anyhow!(
                    "suspected plaintext credential value forbidden in channels.json (at {})",
                    path
                ));
            }
            if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
                && url_has_sensitive_params(trimmed)
            {
                return Err(anyhow!(
                    "URL with sensitive query parameter forbidden in channels.json (at {})",
                    path
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_remote_wrr_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed).map_err(|_| anyhow!("invalid remote-wrr url"))?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "remote-wrr url must use http or https"
    );
    ensure!(
        parsed.host_str().is_some_and(|h| !h.is_empty()),
        "remote-wrr url must include host"
    );
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "remote-wrr url must not contain embedded credentials"
    );
    ensure!(
        !url_has_sensitive_params(trimmed),
        "remote-wrr url must not contain sensitive query parameters"
    );
    Ok(trimmed.to_string())
}

/// Strictly parses, secret-scans, validates, and overlays a `channels.json` document
/// onto `builtin_default_channels()` (unless `replace_defaults == true`).
pub fn parse_and_validate_channels(raw: &[u8]) -> Result<ChannelsConfig> {
    ensure!(
        raw.len() <= MAX_CHANNELS_FILE_BYTES,
        "channels.json exceeds {} bytes limit",
        MAX_CHANNELS_FILE_BYTES
    );
    let val: serde_json::Value = serde_json::from_slice(raw)
        .context("channels.json is not valid JSON")?;
    ensure!(val.is_object(), "channels.json root must be a JSON object");
    scan_for_plaintext_secrets(&val, "$")?;

    let mut incoming: ChannelsConfig = serde_json::from_value(val)
        .context("channels.json failed schema validation")?;
    ensure!(
        incoming.schema_version == 1,
        "unsupported channels.json schema_version {} (expected 1)",
        incoming.schema_version
    );

    let mut seen_providers = BTreeSet::new();
    for prov in &mut incoming.providers {
        prov.id = prov.id.trim().to_ascii_lowercase();
        ensure!(!prov.id.is_empty(), "provider id must not be empty");
        ensure!(
            !prov.id.chars().any(char::is_whitespace),
            "provider id '{}' must not contain whitespace",
            prov.id
        );
        ensure!(
            seen_providers.insert(prov.id.clone()),
            "duplicate provider id '{}'",
            prov.id
        );
        prov.restrictions = normalize_source_ids(std::mem::take(&mut prov.restrictions));
        prov.restrictions.sort();
        prov.restrictions.dedup();
        if prov.preset.as_deref() == Some("remote-wrr") {
            let u = prov
                .url
                .as_deref()
                .ok_or_else(|| anyhow!("remote-wrr provider '{}' missing url", prov.id))?;
            prov.url = Some(validate_remote_wrr_url(u)?);
        } else if let Some(ref u) = prov.url {
            if !u.trim().is_empty() {
                prov.url = Some(validate_remote_wrr_url(u)?);
            }
        }
    }

    let mut seen_groups = BTreeSet::new();
    for grp in &mut incoming.groups {
        grp.id = normalize_group_id(&grp.id);
        ensure!(
            grp.id.len() > "group/".len(),
            "group id must not be empty"
        );
        ensure!(
            seen_groups.insert(grp.id.clone()),
            "duplicate group id '{}'",
            grp.id
        );
        if grp.name.trim().is_empty() {
            grp.name = grp.id.clone();
        }
        let mut seen_members = BTreeSet::new();
        for mem in &mut grp.members {
            mem.provider_id = mem.provider_id.trim().to_ascii_lowercase();
            ensure!(
                !mem.provider_id.is_empty(),
                "group '{}' member provider_id must not be empty",
                grp.id
            );
            ensure!(
                seen_members.insert(mem.provider_id.clone()),
                "duplicate member '{}' in group '{}'",
                mem.provider_id,
                grp.id
            );
        }
        grp.members.sort_by_key(|m| (m.priority, m.provider_id.clone()));
    }

    if incoming.replace_defaults {
        return Ok(incoming);
    }

    // Overlay onto built-in defaults by ID so minimal user overrides work cleanly.
    let mut base = builtin_default_channels();
    base.default_paid_locked = incoming.default_paid_locked;
    let mut prov_map: BTreeMap<String, ProviderConfig> = base
        .providers
        .into_iter()
        .map(|it| (it.id.clone(), it))
        .collect();
    for prov in incoming.providers {
        prov_map.insert(prov.id.clone(), prov);
    }
    let mut group_order: Vec<String> = base.groups.iter().map(|g| g.id.clone()).collect();
    let mut group_map: BTreeMap<String, GroupConfig> = base
        .groups
        .into_iter()
        .map(|g| (g.id.clone(), g))
        .collect();
    for grp in incoming.groups {
        if !group_map.contains_key(&grp.id) {
            group_order.push(grp.id.clone());
        }
        group_map.insert(grp.id.clone(), grp);
    }
    base.providers = prov_map.into_values().collect();
    base.groups = group_order
        .into_iter()
        .filter_map(|id| group_map.remove(&id))
        .collect();
    Ok(base)
}

impl ChannelsConfig {
    pub fn group(&self, raw_id: &str) -> Option<&GroupConfig> {
        let norm = normalize_group_id(raw_id);
        self.groups.iter().find(|g| g.id == norm)
    }

    pub fn provider(&self, raw_id: &str) -> Option<&ProviderConfig> {
        let norm = raw_id.trim().to_ascii_lowercase();
        self.providers.iter().find(|p| p.id == norm)
    }

    pub fn is_provider_disabled(&self, raw_id: &str) -> bool {
        self.provider(raw_id).is_some_and(|p| p.disabled)
    }

    pub fn provider_restrictions(&self, raw_id: &str) -> Vec<String> {
        self.provider(raw_id)
            .map(|p| p.restrictions.clone())
            .unwrap_or_default()
    }

    pub fn provider_quota_group(&self, raw_id: &str) -> String {
        let norm = raw_id.trim().to_ascii_lowercase();
        if let Some(p) = self.provider(&norm) {
            return p.effective_quota_group();
        }
        if norm == "openalex" {
            "openalex".to_string()
        } else if norm == "arxiv" {
            "arxiv".to_string()
        } else if norm.starts_with("tikhub-") {
            "tikhub".to_string()
        } else if norm.starts_with("composio:") {
            "composio".to_string()
        } else if norm.starts_with("monid:") {
            "monid_sft".to_string()
        } else {
            norm
        }
    }

    pub fn provider_billing(&self, raw_id: &str) -> BillingMode {
        let norm = raw_id.trim().to_ascii_lowercase();
        if let Some(p) = self.provider(&norm) {
            return p.billing;
        }
        if matches!(norm.as_str(), "exa" | "composio:firecrawl") || norm.starts_with("tikhub-") {
            BillingMode::Paid
        } else if matches!(norm.as_str(), "obsidian_qmd" | "hindsight") {
            BillingMode::SelfHosted
        } else {
            BillingMode::Free
        }
    }

    pub fn is_group_member_disabled(&self, group_id: &str, provider_id: &str) -> bool {
        if self.is_provider_disabled(provider_id) {
            return true;
        }
        let norm_p = provider_id.trim().to_ascii_lowercase();
        self.group(group_id)
            .and_then(|g| g.members.iter().find(|m| m.provider_id == norm_p))
            .is_some_and(|m| m.disabled)
    }

    /// Returns enabled HTML extractors from `group/extract` in configured priority order.
    pub fn extract_html_order(&self, profile_disabled: &[String]) -> Vec<String> {
        let candidates = ["webxtract", "defuddle", "html_parser"];
        let mut out = Vec::new();
        if let Some(grp) = self.group("group/extract") {
            for mem in grp.sorted_members() {
                if !candidates.contains(&mem.provider_id.as_str()) {
                    continue;
                }
                if mem.disabled
                    || self.is_provider_disabled(&mem.provider_id)
                    || is_source_disabled_in(profile_disabled, &mem.provider_id)
                {
                    continue;
                }
                if !out.contains(&mem.provider_id) {
                    out.push(mem.provider_id.clone());
                }
            }
            return out;
        }
        for c in candidates {
            if !self.is_provider_disabled(c) && !is_source_disabled_in(profile_disabled, c) {
                out.push(c.to_string());
            }
        }
        out
    }

    /// Returns enabled `preset: "remote-wrr"` entries `(id, url)`.
    pub fn remote_wrr_upstreams(&self) -> Vec<(String, String)> {
        self.providers
            .iter()
            .filter(|p| !p.disabled && p.preset.as_deref() == Some("remote-wrr"))
            .filter_map(|p| p.url.as_ref().map(|u| (p.id.clone(), u.clone())))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    mtime: Option<SystemTime>,
    size: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileStamp {
    fn from_meta(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let ino = {
            use std::os::unix::fs::MetadataExt;
            meta.ino()
        };
        Self {
            mtime: meta.modified().ok(),
            size: meta.len(),
            #[cfg(unix)]
            ino,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ChannelsState {
    pub config: ChannelsConfig,
    pub seq: u64,
    pub content_sha256: String,
    pub config_revision: String,
    pub source_path: Option<PathBuf>,
    pub using_builtin_default: bool,
    pub loaded_at_rfc3339: String,
    pub last_reload_error: Option<String>,
    last_stamp: Option<FileStamp>,
    last_checked: Instant,
}

impl ChannelsState {
    fn builtin(source_path: Option<PathBuf>, seq: u64) -> Self {
        let cfg = builtin_default_channels();
        let canonical = serde_json::to_vec(&cfg).unwrap_or_default();
        let hash = sha256_hex(&canonical);
        let rev = format!("rev-{}-{}", seq, &hash[..12]);
        Self {
            config: cfg,
            seq,
            content_sha256: hash,
            config_revision: rev,
            source_path,
            using_builtin_default: true,
            loaded_at_rfc3339: now_rfc3339(),
            last_reload_error: None,
            last_stamp: None,
            last_checked: Instant::now(),
        }
    }
}

/// Thread-safe hot-reloading channels registry backed by `RwLock<ChannelsState>`.
pub struct ChannelsManager {
    path: Option<PathBuf>,
    inner: RwLock<ChannelsState>,
}

impl ChannelsManager {
    pub fn from_path(path: Option<PathBuf>) -> Self {
        let initial = ChannelsState::builtin(path.clone(), 0);
        let mgr = Self {
            path,
            inner: RwLock::new(initial),
        };
        let _ = mgr.snapshot();
        mgr
    }

    pub fn from_env_and_profile() -> Self {
        Self::from_path(crate::profile::resolved_channels_file())
    }

    pub fn builtin_only() -> Self {
        Self {
            path: None,
            inner: RwLock::new(ChannelsState::builtin(None, 0)),
        }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Returns a consistent snapshot, atomically reloading if the file changed.
    /// Within `2s` of the last check (or whenever stat changes), re-reads and re-hashes SHA-256
    /// so sub-second edits under 1s mtime filesystems are never missed.
    /// Malformed or invalid updates are strictly fail-safe: previous valid config & revision survive.
    pub fn snapshot(&self) -> ChannelsState {
        let Some(ref path) = self.path else {
            return self.inner.read().expect("channels lock").clone();
        };

        let meta_res = std::fs::metadata(path);
        let (needs_read, current_stamp) = {
            let guard = self.inner.read().expect("channels lock");
            match meta_res {
                Ok(ref meta) if meta.is_file() => {
                    let stamp = FileStamp::from_meta(meta);
                    let stat_changed = guard.last_stamp.as_ref() != Some(&stamp);
                    let within_subsecond = guard.last_checked.elapsed() <= SUBSECOND_REHASH_WINDOW;
                    let had_error = guard.last_reload_error.is_some();
                    let was_builtin = guard.using_builtin_default;
                    (
                        stat_changed || within_subsecond || had_error || was_builtin,
                        Some(stamp),
                    )
                }
                _ => {
                    if !guard.using_builtin_default {
                        (true, None)
                    } else {
                        return guard.clone();
                    }
                }
            }
        };

        if !needs_read {
            return self.inner.read().expect("channels lock").clone();
        }

        let mut guard = self.inner.write().expect("channels lock");
        let Some(stamp) = current_stamp else {
            let next_seq = guard.seq.saturating_add(1);
            *guard = ChannelsState::builtin(Some(path.clone()), next_seq);
            return guard.clone();
        };

        guard.last_checked = Instant::now();
        let raw = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) => {
                guard.last_reload_error = Some(crate::telemetry::sanitize_error_text(&format!(
                    "failed to read channels file: {}",
                    e
                )));
                guard.last_stamp = Some(stamp);
                return guard.clone();
            }
        };
        let hash = sha256_hex(&raw);
        if hash == guard.content_sha256 && !guard.using_builtin_default {
            guard.last_stamp = Some(stamp);
            guard.last_reload_error = None;
            return guard.clone();
        }

        match parse_and_validate_channels(&raw) {
            Ok(cfg) => {
                let next_seq = guard.seq.saturating_add(1);
                let rev = format!("rev-{}-{}", next_seq, &hash[..12]);
                *guard = ChannelsState {
                    config: cfg,
                    seq: next_seq,
                    content_sha256: hash,
                    config_revision: rev,
                    source_path: Some(path.clone()),
                    using_builtin_default: false,
                    loaded_at_rfc3339: now_rfc3339(),
                    last_reload_error: None,
                    last_stamp: Some(stamp),
                    last_checked: Instant::now(),
                };
            }
            Err(err) => {
                // Fail-safe: keep previous valid config, seq, content_sha256, and config_revision.
                guard.last_reload_error = Some(crate::telemetry::sanitize_error_text(&err.to_string()));
                guard.last_stamp = Some(stamp);
            }
        }
        guard.clone()
    }
}

pub fn shared_channels_manager() -> Arc<ChannelsManager> {
    Arc::new(ChannelsManager::from_env_and_profile())
}
