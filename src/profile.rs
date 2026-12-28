use anyhow::{anyhow, Context};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const DEFAULT_PUBLIC_LOCAL_JUDGE_URL: &str = "http://127.0.0.1:8088/v1";
pub const DEFAULT_PUBLIC_LOCAL_JUDGE_MODEL: &str = "Qwen3.5-27B";
pub const DEFAULT_PUBLIC_HINDSIGHT_URL: &str = "http://127.0.0.1:18888";
pub const DEFAULT_PUBLIC_HINDSIGHT_BANK: &str = "default";
pub const DEFAULT_DEEPSEEK_ANTHROPIC_URL: &str = "https://api.deepseek.com/anthropic/v1/messages";
pub const DEFAULT_GROK_RELAY_MODEL: &str = "grok-4.2";
pub const DEFAULT_COMPOSIO_DISCOVERY_TTL_SECS: u64 = 900;
pub const DEFAULT_MONID_API_BASE: &str = "https://api.monid.ai";
pub const DEFAULT_MONID_DISCOVERY_TTL_SECS: u64 = 900;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposioCustomSourceConfig {
    pub id: String,
    pub toolkit: String,
    pub tool_slug: String,
    pub query_arg: String,
    #[serde(default)]
    pub limit_arg: Option<String>,
    #[serde(default)]
    pub max_limit: Option<usize>,
    #[serde(default)]
    pub dialect_hint: Option<String>,
    #[serde(default)]
    pub is_scout: Option<bool>,
}

/// Optional user- and machine-specific configuration loaded from:
///   1. `WRR_PROFILE_PATH` environment variable (if set and non-empty), OR
///   2. Unix: `$HOME/.config/wrr/profile.json`
///      Windows: `%USERPROFILE%\.config\wrr\profile.json`
///
/// Precedence everywhere in WRR:
///   explicit environment variable > `profile.json` > generic public-safe defaults.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProfileConfig {
    pub fetch_bridge: Option<crate::sources::bridge::Config>,
    pub obsidian_vault_path: Option<String>,
    pub obsidian_collections: Vec<String>,
    pub local_judge_url: Option<String>,
    pub local_judge_model: Option<String>,
    pub local_judge_api_key_envs: Vec<String>,
    pub planner_url: Option<String>,
    pub planner_model: Option<String>,
    pub magpie_url: Option<String>,
    pub sops_bundle_path: Option<String>,
    pub extra_sops_bundle_paths: Vec<String>,
    pub hithink_api_base: Option<String>,
    pub hithink_cli_path: Option<String>,
    pub env_file_path: Option<String>,
    pub op_env_path: Option<String>,
    /// Maps an environment variable name (e.g. `"GEMINI_API_KEY"`) to a 1Password secret
    /// reference (`"<vault>/<item>/<field>"` or standard 1Password URI syntax).
    pub op_secret_refs: BTreeMap<String, String>,
    pub opencli_remote_ssh: Option<String>,
    pub hindsight_url: Option<String>,
    pub hindsight_bank: Option<String>,
    pub mcporter_catalog_path: Option<String>,
    pub cache_dir: Option<String>,
    #[serde(default)]
    pub remote_serve_url: Option<String>,
    #[serde(default)]
    pub remote_serve_urls: Vec<String>,
    #[serde(default)]
    pub remote_preferred_sources: Vec<String>,
    #[serde(default = "default_true")]
    pub remote_fallback_to_local: bool,
    #[serde(default)]
    pub deepseek_anthropic_url: Option<String>,
    #[serde(default)]
    pub grok_relay_urls: Vec<String>,
    #[serde(default)]
    pub grok_relay_model: Option<String>,
    #[serde(default)]
    pub grok_prefer_opencli: bool,
    #[serde(default = "default_true")]
    pub grok_allow_opencli_fallback: bool,
    #[serde(default)]
    pub composio_discovery_ttl_secs: Option<u64>,
    #[serde(default)]
    pub composio_disabled_toolkits: Vec<String>,
    #[serde(default)]
    pub composio_force_enable_toolkits: Vec<String>,
    #[serde(default)]
    pub composio_account_pins: BTreeMap<String, String>,
    #[serde(default)]
    pub composio_custom_sources: Vec<ComposioCustomSourceConfig>,
    #[serde(default)]
    pub monid_api_base: Option<String>,
    #[serde(default)]
    pub monid_discovery_ttl_secs: Option<u64>,
    /// Additional allowed Obsidian vault roots (merged after `obsidian_vault_path`, deduplicated).
    /// A non-empty list enables isolation mode: every note read is confined to these roots.
    #[serde(default)]
    pub obsidian_vault_roots: Vec<String>,
    /// Query every configured `obsidian_collections` entry (including the `vsearch` fallback)
    /// instead of the keyword-driven primary/secondary collection choice.
    #[serde(default)]
    pub obsidian_query_all_collections: bool,
    /// Fail closed instead of forwarding to `remote_serve_urls` when a local source is unreachable.
    /// Also refuses explicit `--remote` and enables Obsidian isolation mode.
    #[serde(default)]
    pub disable_remote_fallback: bool,
    #[serde(default)]
    pub research_webhook_url: Option<String>,
    #[serde(default)]
    pub research_events_path: Option<String>,
    /// Optional declarative `channels.json` path (`WRR_CHANNELS_FILE` > `profile.channels_file` > `~/.config/wrr/channels.json`).
    #[serde(default)]
    pub channels_file: Option<String>,
    /// Optional scoped `caller-keys.json` path (`WRR_CALLER_KEYS_FILE` > `profile.caller_keys_file` > `~/.config/wrr/caller-keys.json`).
    #[serde(default)]
    pub caller_keys_file: Option<String>,
    /// Optional state directory for health ledger & limit notices (`WRR_STATE_DIR` > `profile.state_dir` > `WRR_CACHE_DIR` > `~/.local/state/wrr`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Sticky taint labels monotonically attached to evidence/metadata for this profile.
    #[serde(default)]
    pub tenant_taint: Vec<String>,
    /// Source IDs hard-blocked from routing, explicit `--sources`, `open` auto-detection, and `doctor`.
    #[serde(default)]
    pub disabled_sources: Vec<String>,
    /// Explicit CLI paid-provider opt-in override (`None` defers to `channels.default_paid_locked`).
    #[serde(default)]
    pub allow_paid_providers: Option<bool>,
    /// Explicit opt-in allowing stateless grant-pinned anonymous `free_capped` `fetch_bridge` adapters
    /// inside isolated profiles while keeping `disable_remote_fallback` and vault confinement locked.
    #[serde(default)]
    pub allow_anonymous_fetch_bridge: bool,
    /// Force unauthenticated public-only GitHub REST access (zero `GITHUB_TOKEN`/`GH_TOKEN`,
    /// zero `gh` CLI fallback). Always enforced when `is_isolated()` is true, even if set to `false`.
    #[serde(default)]
    pub github_public_only: bool,
    /// Explicit opt-in allowing Tier B ephemeral `opencli:weixin` search
    /// (`opencli weixin search --site-session ephemeral -f json`) inside isolated profiles.
    /// Defaults to `false` (fail-closed). `disabled_sources` still takes precedence.
    #[serde(default)]
    pub allow_opencli_weixin_in_isolated: bool,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            fetch_bridge: None,
            obsidian_vault_path: None,
            obsidian_collections: Vec::new(),
            local_judge_url: None,
            local_judge_model: None,
            local_judge_api_key_envs: Vec::new(),
            planner_url: None,
            planner_model: None,
            magpie_url: None,
            sops_bundle_path: None,
            extra_sops_bundle_paths: Vec::new(),
            hithink_api_base: None,
            hithink_cli_path: None,
            env_file_path: None,
            op_env_path: None,
            op_secret_refs: BTreeMap::new(),
            opencli_remote_ssh: None,
            hindsight_url: None,
            hindsight_bank: None,
            mcporter_catalog_path: None,
            cache_dir: None,
            remote_serve_url: None,
            remote_serve_urls: Vec::new(),
            remote_preferred_sources: Vec::new(),
            remote_fallback_to_local: true,
            deepseek_anthropic_url: None,
            grok_relay_urls: Vec::new(),
            grok_relay_model: None,
            grok_prefer_opencli: false,
            grok_allow_opencli_fallback: true,
            composio_discovery_ttl_secs: None,
            composio_disabled_toolkits: Vec::new(),
            composio_force_enable_toolkits: Vec::new(),
            composio_account_pins: BTreeMap::new(),
            composio_custom_sources: Vec::new(),
            monid_api_base: None,
            monid_discovery_ttl_secs: None,
            obsidian_vault_roots: Vec::new(),
            obsidian_query_all_collections: false,
            disable_remote_fallback: false,
            research_webhook_url: None,
            research_events_path: None,
            channels_file: None,
            caller_keys_file: None,
            state_dir: None,
            tenant_taint: Vec::new(),
            disabled_sources: Vec::new(),
            allow_paid_providers: None,
            allow_anonymous_fetch_bridge: false,
            github_public_only: false,
            allow_opencli_weixin_in_isolated: false,
        }
    }
}

impl ProfileConfig {
    /// True when the profile declares isolation (`disable_remote_fallback` or non-empty
    /// `obsidian_vault_roots`), locking Obsidian scope against inherited host environment variables.
    pub fn is_isolated(&self) -> bool {
        profile_locks_obsidian_scope(self)
    }

    /// Authoritative fail-closed gate for zero-token public-only GitHub REST mode.
    /// Returns `true` when explicitly requested OR whenever `is_isolated()` is true
    /// (even if `github_public_only` is explicitly set to `false`).
    pub fn effective_github_public_only(&self) -> bool {
        self.github_public_only || self.is_isolated()
    }

    /// Authoritative fail-closed gate for Tier B ephemeral `opencli:weixin` search.
    /// Allowed in non-isolated profiles, or in isolated profiles only when explicitly opted in.
    /// Caller must also enforce `disabled_sources`.
    pub fn allows_opencli_weixin(&self) -> bool {
        !self.is_isolated() || self.allow_opencli_weixin_in_isolated
    }
}

/// Cross-platform user home directory resolution (`HOME` on Unix, `USERPROFILE` / `HOMEDRIVE+HOMEPATH` on Windows).
pub fn user_home_dir() -> Option<PathBuf> {
    if let Some(h) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(h));
    }
    if let Some(up) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(up));
    }
    if let (Some(drive), Some(path)) = (
        std::env::var_os("HOMEDRIVE").filter(|v| !v.is_empty()),
        std::env::var_os("HOMEPATH").filter(|v| !v.is_empty()),
    ) {
        let mut combined = drive;
        combined.push(path);
        return Some(PathBuf::from(combined));
    }
    None
}

/// Explicitly selected profile (`WRR_PROFILE_PATH`, also set by the global `--profile` flag).
/// The value is used verbatim (only a leading `~/` is expanded); a blank value yields `None`
/// here and is rejected at startup by `install_explicit_profile`.
pub fn explicit_profile_path() -> Option<PathBuf> {
    let raw = std::env::var_os("WRR_PROFILE_PATH")?;
    let s = raw.to_string_lossy();
    if s.trim().is_empty() {
        return None;
    }
    match s.strip_prefix("~/") {
        Some(rest) => user_home_dir().map(|h| h.join(rest)),
        None => Some(PathBuf::from(raw)),
    }
}

/// Rejects a set-but-blank explicit profile instead of silently using the default profile.
pub fn reject_blank_explicit_profile(value: Option<&std::ffi::OsStr>) -> anyhow::Result<()> {
    if let Some(v) = value {
        if v.to_string_lossy().trim().is_empty() {
            return Err(anyhow!(
                "explicit profile path is empty or whitespace (--profile / WRR_PROFILE_PATH); refusing to fall back to the default profile"
            ));
        }
    }
    Ok(())
}

/// Validates `disabled_sources` entries: no inner whitespace, no trailing `:`, and `*` only as
/// a trailing `:*` family wildcard with a non-empty family.
fn validate_disabled_source_entry(entry: &str) -> Result<(), String> {
    let t = entry.trim();
    let base = t.strip_suffix(":*").unwrap_or(t);
    if base.is_empty() {
        return Err("empty source ID".into());
    }
    if base.chars().any(char::is_whitespace) {
        return Err("contains whitespace".into());
    }
    if base.contains('*') {
        return Err("`*` is only allowed as a trailing `:*` family wildcard".into());
    }
    if base.ends_with(':') {
        return Err("must not end with `:`".into());
    }
    Ok(())
}

/// Resolves the active profile JSON file path from `WRR_PROFILE_PATH` or the default per-user location.
/// An explicit path never falls back to the default per-user profile.
pub fn profile_path() -> Option<PathBuf> {
    explicit_profile_path()
        .or_else(|| user_home_dir().map(|h| h.join(".config").join("wrr").join("profile.json")))
}

/// Strictly validates an explicitly selected profile file: it must exist, parse as a JSON
/// object, and contain only known `ProfileConfig` keys. A typo in an isolation field
/// (e.g. `disabled_source`) would otherwise be silently ignored and fail open.
pub fn validate_profile_file(path: &Path) -> anyhow::Result<ProfileConfig> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("explicit profile {} is not readable", path.display()))?;
    let value: serde_json::Value = serde_json::from_str(&raw)
        .with_context(|| format!("explicit profile {} is not valid JSON", path.display()))?;
    let obj = value
        .as_object()
        .ok_or_else(|| anyhow!("explicit profile {} must be a JSON object", path.display()))?;
    let known = serde_json::to_value(ProfileConfig::default())?;
    let known = known.as_object().expect("ProfileConfig serializes to an object");
    let unknown: Vec<&str> = obj
        .keys()
        .map(String::as_str)
        .filter(|k| !known.contains_key(*k))
        .collect();
    if !unknown.is_empty() {
        return Err(anyhow!(
            "explicit profile {} contains unknown keys: {}",
            path.display(),
            unknown.join(", ")
        ));
    }
    let cfg: ProfileConfig = serde_json::from_value(value).with_context(|| {
        format!(
            "explicit profile {} has invalid field types",
            path.display()
        )
    })?;
    for entry in &cfg.disabled_sources {
        if let Err(why) = validate_disabled_source_entry(entry) {
            return Err(anyhow!(
                "explicit profile {}: invalid disabled_sources entry {:?}: {}",
                path.display(),
                entry,
                why
            ));
        }
    }
    Ok(cfg)
}

/// Loads `ProfileConfig` from an explicit path (returning `Default` if missing or unreadable).
pub fn load_profile_from(path: &Path) -> ProfileConfig {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return ProfileConfig::default();
    };
    serde_json::from_str::<ProfileConfig>(&raw).unwrap_or_default()
}

/// Explicit profile validated once at startup; every resolver reads this snapshot so a profile
/// deleted or corrupted mid-run cannot silently degrade to `Default`.
static VALIDATED_EXPLICIT_PROFILE: std::sync::OnceLock<ProfileConfig> = std::sync::OnceLock::new();

/// Strictly validates the explicit profile (if any) and pins it for the rest of the process.
pub fn install_explicit_profile() -> anyhow::Result<()> {
    reject_blank_explicit_profile(std::env::var_os("WRR_PROFILE_PATH").as_deref())?;
    if let Some(path) = explicit_profile_path() {
        let cfg = validate_profile_file(&path)?;
        let _ = VALIDATED_EXPLICIT_PROFILE.set(cfg);
    }
    Ok(())
}

/// Loads the active `ProfileConfig` (always non-fatal: missing profile yields generic public-safe defaults).
pub fn load_profile() -> ProfileConfig {
    if let Some(cfg) = VALIDATED_EXPLICIT_PROFILE.get() {
        return cfg.clone();
    }
    match profile_path() {
        Some(p) if p.is_file() => load_profile_from(&p),
        _ => ProfileConfig::default(),
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn clean_opt(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Expands a leading `~/` or `~\` against `user_home_dir()`.
pub fn expand_tilde(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        if let Some(h) = user_home_dir() {
            return h;
        }
    }
    if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix("~\\")) {
        if let Some(h) = user_home_dir() {
            return h.join(rest);
        }
    }
    PathBuf::from(trimmed)
}

/// A profile that declares isolation (`disable_remote_fallback` or `obsidian_vault_roots`) is
/// authoritative for Obsidian scope: `WRR_OBSIDIAN_VAULT`, `WRR_OBSIDIAN_VAULT_ROOTS`, and
/// `WRR_OBSIDIAN_COLLECTIONS` are ignored so an inherited environment cannot widen it.
pub fn profile_locks_obsidian_scope(profile: &ProfileConfig) -> bool {
    profile.disable_remote_fallback || !profile.obsidian_vault_roots.is_empty()
}

pub fn resolved_obsidian_vault_path() -> Option<String> {
    let profile = load_profile();
    if !profile_locks_obsidian_scope(&profile) {
        if let Some(v) = non_empty_env("WRR_OBSIDIAN_VAULT") {
            return Some(expand_tilde(&v).to_string_lossy().to_string());
        }
    }
    clean_opt(profile.obsidian_vault_path).map(|p| expand_tilde(&p).to_string_lossy().to_string())
}

/// Isolation roots: profile `obsidian_vault_roots`, or (only when the profile does not lock the
/// Obsidian scope) `WRR_OBSIDIAN_VAULT_ROOTS` using the OS path-list separator like `PATH`
/// (`:` on Unix, `;` on Windows).
fn configured_obsidian_vault_roots(profile: &ProfileConfig) -> Vec<String> {
    if !profile_locks_obsidian_scope(profile) {
        if let Some(raw) = std::env::var_os("WRR_OBSIDIAN_VAULT_ROOTS").filter(|v| !v.is_empty())
        {
            return std::env::split_paths(&raw)
                .map(|p| p.to_string_lossy().trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
    profile
        .obsidian_vault_roots
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// All allowed Obsidian vault roots: `obsidian_vault_path` first, then the isolation roots, deduplicated.
pub fn resolved_obsidian_vault_roots() -> Vec<PathBuf> {
    let profile = load_profile();
    let mut out: Vec<PathBuf> = Vec::new();
    let primary = resolved_obsidian_vault_path().map(PathBuf::from);
    for p in primary
        .into_iter()
        .chain(configured_obsidian_vault_roots(&profile).iter().map(|r| expand_tilde(r)))
    {
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Isolation mode: explicit vault roots configured, or remote fallback disabled.
pub fn resolved_obsidian_isolation_enabled() -> bool {
    let profile = load_profile();
    profile_locks_obsidian_scope(&profile) || !configured_obsidian_vault_roots(&profile).is_empty()
}

pub fn resolved_github_public_only() -> bool {
    let p = load_profile();
    p.effective_github_public_only() || resolved_obsidian_isolation_enabled()
}

pub fn resolved_opencli_weixin_allowed() -> bool {
    let p = load_profile();
    let iso = p.is_isolated() || resolved_obsidian_isolation_enabled();
    !iso || p.allow_opencli_weixin_in_isolated
}

pub fn remote_preferences() -> (Vec<String>, bool) {
    let profile = load_profile();
    if profile_locks_obsidian_scope(&profile) || !configured_obsidian_vault_roots(&profile).is_empty() {
        return (Vec::new(), false);
    }
    let ids = std::env::var("WRR_REMOTE_PREFERRED_SOURCES")
        .map(|csv| csv.split(',').map(str::to_owned).collect())
        .unwrap_or(profile.remote_preferred_sources);
    let fallback = match non_empty_env("WRR_REMOTE_FALLBACK_TO_LOCAL")
        .map(|v| v.to_ascii_lowercase()).as_deref() {
        Some("true" | "yes" | "1" | "on") => true,
        Some("false" | "no" | "0" | "off") => false,
        _ => profile.remote_fallback_to_local,
    };
    (normalize_source_ids(ids), fallback)
}

pub fn resolved_obsidian_query_all_collections() -> bool {
    load_profile().obsidian_query_all_collections
}

pub fn resolved_disable_remote_fallback() -> bool {
    load_profile().disable_remote_fallback
}

/// Normalized (trimmed, lowercase) `disabled_sources`.
pub fn resolved_disabled_sources() -> Vec<String> {
    normalize_source_ids(load_profile().disabled_sources)
}

pub fn normalize_source_ids(ids: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for id in ids {
        let t = id.trim().to_ascii_lowercase();
        if !t.is_empty() && !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

/// Case-insensitive match of `id` against a normalized `disabled_sources` list. An entry matches
/// the exact ID and every ID below it (`monid:x` covers `monid:x:/endpoint`); a trailing `:*`
/// (`composio:*`) disables the whole family. Pass `<family>:*` as `id` to ask whether the whole
/// family is disabled.
pub fn is_source_disabled_in(disabled: &[String], id: &str) -> bool {
    let needle = id.trim().to_ascii_lowercase();
    disabled.iter().any(|d| {
        let d = d.trim().to_ascii_lowercase();
        let base = d.strip_suffix(":*").unwrap_or(&d);
        needle == base
            || needle
                .strip_prefix(base)
                .is_some_and(|rest| rest.starts_with(':'))
    })
}

/// True when the whole `<family>:*` or any member of it (`<family>:<id>...`) is disabled.
/// Shared discovery/probe calls for that family are then skipped entirely.
pub fn is_source_family_disabled_in(disabled: &[String], family: &str) -> bool {
    let family = family.trim().to_ascii_lowercase();
    disabled.iter().any(|d| {
        let d = d.trim().to_ascii_lowercase();
        d == family
            || d.strip_prefix(family.as_str())
                .is_some_and(|rest| rest.starts_with(':'))
    })
}

pub fn resolved_obsidian_collections() -> Vec<String> {
    let profile = load_profile();
    if !profile_locks_obsidian_scope(&profile) {
        if let Some(csv) = non_empty_env("WRR_OBSIDIAN_COLLECTIONS") {
            let cols: Vec<String> = csv
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !cols.is_empty() {
                return cols;
            }
        }
    }
    let cols: Vec<String> = profile
        .obsidian_collections
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !cols.is_empty() {
        return cols;
    }
    vec!["default".to_string()]
}

pub fn resolved_local_judge_url() -> String {
    if let Some(v) = non_empty_env("WRR_LOCAL_BASE_URL") {
        return v;
    }
    let profile = load_profile();
    clean_opt(profile.local_judge_url).unwrap_or_else(|| DEFAULT_PUBLIC_LOCAL_JUDGE_URL.to_string())
}

pub fn resolved_local_judge_model() -> String {
    if let Some(v) = non_empty_env("WRR_LOCAL_MODEL") {
        return v;
    }
    let profile = load_profile();
    clean_opt(profile.local_judge_model)
        .unwrap_or_else(|| DEFAULT_PUBLIC_LOCAL_JUDGE_MODEL.to_string())
}

pub fn resolved_local_judge_api_key_envs() -> Vec<String> {
    let profile = load_profile();
    let mut names = vec!["WRR_LOCAL_API_KEY".to_string()];
    for extra in profile.local_judge_api_key_envs {
        let t = extra.trim().to_string();
        if !t.is_empty() && !names.contains(&t) {
            names.push(t);
        }
    }
    if !names.iter().any(|n| n == "OPENAI_API_KEY") {
        names.push("OPENAI_API_KEY".to_string());
    }
    names
}

pub fn resolved_planner_url() -> String {
    if let Some(v) = non_empty_env("WRR_PLANNER_BASE_URL") {
        return v;
    }
    if let Some(v) = non_empty_env("WRR_LOCAL_BASE_URL") {
        return v;
    }
    let profile = load_profile();
    clean_opt(profile.planner_url)
        .or_else(|| clean_opt(profile.local_judge_url))
        .unwrap_or_else(|| DEFAULT_PUBLIC_LOCAL_JUDGE_URL.to_string())
}

pub fn resolved_planner_model() -> String {
    if let Some(v) = non_empty_env("WRR_PLANNER_MODEL") {
        return v;
    }
    if let Some(v) = non_empty_env("WRR_LOCAL_MODEL") {
        return v;
    }
    let profile = load_profile();
    clean_opt(profile.planner_model)
        .or_else(|| clean_opt(profile.local_judge_model))
        .unwrap_or_else(|| DEFAULT_PUBLIC_LOCAL_JUDGE_MODEL.to_string())
}

pub fn resolved_magpie_url() -> Option<String> {
    if let Some(v) = non_empty_env("WRR_MAGPIE_URL") {
        return Some(v);
    }
    let profile = load_profile();
    clean_opt(profile.magpie_url)
}

pub fn resolved_sops_bundle_path() -> Option<PathBuf> {
    if let Some(v) = non_empty_env("WRR_SOPS_BUNDLE") {
        return Some(expand_tilde(&v));
    }
    let profile = load_profile();
    if let Some(p) = clean_opt(profile.sops_bundle_path) {
        return Some(expand_tilde(&p));
    }
    user_home_dir().map(|h| h.join(".config").join("wrr").join("secrets.sops.json"))
}

pub fn resolved_env_file_path() -> Option<PathBuf> {
    if let Some(v) = non_empty_env("WRR_ENV_FILE") {
        return Some(expand_tilde(&v));
    }
    let profile = load_profile();
    if let Some(p) = clean_opt(profile.env_file_path) {
        return Some(expand_tilde(&p));
    }
    user_home_dir().map(|h| h.join(".config").join("wrr").join(".env"))
}

pub fn resolved_op_env_path() -> Option<PathBuf> {
    if let Some(v) = non_empty_env("WRR_OP_ENV_PATH") {
        return Some(expand_tilde(&v));
    }
    let profile = load_profile();
    clean_opt(profile.op_env_path).map(|p| expand_tilde(&p))
}

pub fn resolved_opencli_remote_ssh() -> Option<String> {
    if let Some(v) = non_empty_env("WRR_OPENCLI_REMOTE_SSH") {
        return Some(v);
    }
    let profile = load_profile();
    clean_opt(profile.opencli_remote_ssh)
}

pub fn resolved_hindsight_url() -> String {
    if let Some(v) = non_empty_env("WRR_HINDSIGHT_URL") {
        return v;
    }
    let profile = load_profile();
    clean_opt(profile.hindsight_url)
        .unwrap_or_else(|| DEFAULT_PUBLIC_HINDSIGHT_URL.to_string())
}

pub fn resolved_hindsight_bank() -> String {
    if let Some(v) = non_empty_env("WRR_HINDSIGHT_BANK") {
        return v;
    }
    let profile = load_profile();
    clean_opt(profile.hindsight_bank)
        .unwrap_or_else(|| DEFAULT_PUBLIC_HINDSIGHT_BANK.to_string())
}

pub fn resolved_mcporter_catalog_path() -> PathBuf {
    if let Some(v) = non_empty_env("WRR_MCPORTER_CATALOG") {
        return expand_tilde(&v);
    }
    let profile = load_profile();
    if let Some(p) = clean_opt(profile.mcporter_catalog_path) {
        return expand_tilde(&p);
    }
    user_home_dir()
        .map(|h| h.join(".mcporter").join("catalog.json"))
        .unwrap_or_else(|| PathBuf::from(".mcporter/catalog.json"))
}

pub fn is_test_harness() -> bool {
    cfg!(test)
        || std::env::current_exe().is_ok_and(|exe| {
            matches!(
                exe.parent().and_then(Path::file_name).and_then(|s| s.to_str()),
                Some("deps" | "out")
            ) && exe
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.rsplit_once('-'))
                .is_some_and(|(_, hash)| {
                    hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit())
                })
        })
}

pub fn resolved_channels_file() -> Option<PathBuf> {
    if let Some(v) = non_empty_env("WRR_CHANNELS_FILE") {
        return Some(expand_tilde(&v));
    }
    let profile = load_profile();
    if let Some(p) = clean_opt(profile.channels_file) {
        return Some(expand_tilde(&p));
    }
    if is_test_harness() {
        return None;
    }
    user_home_dir().map(|h| h.join(".config").join("wrr").join("channels.json"))
}

pub fn resolved_caller_keys_source() -> (Option<PathBuf>, bool) {
    if let Some(v) = non_empty_env("WRR_CALLER_KEYS_FILE") {
        return (Some(expand_tilde(&v)), true);
    }
    let profile = load_profile();
    if let Some(p) = clean_opt(profile.caller_keys_file) {
        return (Some(expand_tilde(&p)), true);
    }
    if is_test_harness() {
        return (None, false);
    }
    (
        user_home_dir().map(|h| h.join(".config").join("wrr").join("caller-keys.json")),
        false,
    )
}

pub fn resolved_caller_keys_file() -> Option<PathBuf> {
    resolved_caller_keys_source().0
}

pub fn resolved_state_dir() -> PathBuf {
    if let Some(v) = non_empty_env("WRR_STATE_DIR") {
        return expand_tilde(&v);
    }
    let profile = load_profile();
    if let Some(p) = clean_opt(profile.state_dir.clone()) {
        return expand_tilde(&p);
    }
    if is_test_harness() {
        return resolved_cache_dir();
    }
    let profile_cache = clean_opt(profile.cache_dir.clone());
    if profile.is_isolated() {
        if let Some(p) = profile_cache.as_deref() {
            return expand_tilde(p);
        }
    }
    if let Some(v) = non_empty_env("WRR_CACHE_DIR") {
        return expand_tilde(&v);
    }
    if let Some(p) = profile_cache.as_deref() {
        return expand_tilde(p);
    }
    #[cfg(windows)]
    {
        if let Some(local_app) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local_app).join("wrr").join("state");
        }
    }
    user_home_dir()
        .map(|h| h.join(".local").join("state").join("wrr"))
        .unwrap_or_else(|| PathBuf::from(".wrr-state"))
}

pub fn resolved_tenant_taint() -> Vec<String> {
    let profile = load_profile();
    let mut out = normalize_source_ids(profile.tenant_taint.clone());
    if profile_locks_obsidian_scope(&profile) || !configured_obsidian_vault_roots(&profile).is_empty() {
        let iso = "profile:isolated".to_string();
        if !out.contains(&iso) {
            out.push(iso);
        }
    }
    out.sort();
    out.dedup();
    out
}

pub fn resolved_cache_dir() -> PathBuf {
    // Integration tests link the ordinary library. Cargo places harnesses under deps or out.
    static TEST_ROOT: std::sync::LazyLock<Option<PathBuf>> = std::sync::LazyLock::new(|| {
        is_test_harness()
            .then(|| std::env::temp_dir().join(format!("wrr-test-{}", uuid::Uuid::new_v4())))
    });
    if let Some(root) = &*TEST_ROOT {
        return root.clone();
    }
    let profile = load_profile();
    let profile_cache = clean_opt(profile.cache_dir.clone());
    if profile.is_isolated() {
        if let Some(p) = profile_cache.as_deref() {
            return expand_tilde(p);
        }
    }
    if let Some(v) = non_empty_env("WRR_CACHE_DIR") {
        return expand_tilde(&v);
    }
    if let Some(p) = profile_cache.as_deref() {
        return expand_tilde(p);
    }
    default_platform_cache_dir()
}

fn isolated_profile_quota_cache_key(profile: &ProfileConfig) -> String {
    fn fnv1a64(bytes: &[u8]) -> u64 {
        let mut hash: u64 = 0xcbf29ce484222325;
        for b in bytes {
            hash ^= *b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash
    }
    let mut taint = normalize_source_ids(profile.tenant_taint.clone());
    taint.sort();
    let mut disabled = normalize_source_ids(profile.disabled_sources.clone());
    disabled.sort();
    let mut roots = profile.obsidian_vault_roots.clone();
    roots.sort();
    let explicit_path = explicit_profile_path()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let parts = [
        "isolated-quota-cache-v1".to_string(),
        taint.join("\u{1f}"),
        disabled.join("\u{1f}"),
        roots.join("\u{1f}"),
        profile.obsidian_vault_path.clone().unwrap_or_default(),
        explicit_path,
    ];
    format!("profile-{:016x}", fnv1a64(parts.join("\u{1e}").as_bytes()))
}

/// Quota cache directory resolution. Isolated profiles must never fall back to the personal
/// platform cache (`~/.cache/wrr`); they use their own configured cache_dir / WRR_CACHE_DIR,
/// or a per-profile hashed state-dir subfolder when neither is configured so two isolated
/// profiles sharing a HOME never share balance cache state.
pub fn resolved_quota_cache_dir_for_profile(profile: &ProfileConfig) -> PathBuf {
    let profile_cache = clean_opt(profile.cache_dir.clone());
    if let Some(p) = profile_cache.as_deref() {
        return expand_tilde(p);
    }
    if profile.is_isolated() {
        if let Some(v) = non_empty_env("WRR_CACHE_DIR") {
            return expand_tilde(&v);
        }
        return resolved_state_dir()
            .join("quota-cache")
            .join(isolated_profile_quota_cache_key(profile));
    }
    if is_test_harness() {
        return resolved_cache_dir();
    }
    resolved_cache_dir()
}

fn push_unique_url(out: &mut Vec<String>, raw: &str) {
    let trimmed = raw.trim().trim_end_matches('/');
    if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
        out.push(trimmed.to_string());
    }
}

/// Resolves ordered remote `wrr serve` hub URLs from a given `ProfileConfig`
/// (`remote_serve_url` merged cleanly before `remote_serve_urls`, deduplicated in order).
pub fn resolved_remote_serve_urls_from(profile: &ProfileConfig) -> Vec<String> {
    if profile_locks_obsidian_scope(profile) {
        return Vec::new();
    }
    let mut urls = Vec::new();
    if let Some(ref single) = profile.remote_serve_url {
        push_unique_url(&mut urls, single);
    }
    for u in &profile.remote_serve_urls {
        push_unique_url(&mut urls, u);
    }
    urls
}

/// Resolves ordered remote `wrr serve` hub URLs.
/// Precedence:
///   1. `WRR_REMOTE_URL` / `WRR_REMOTE_SERVE_URLS` environment variables (if either is set)
///   2. `profile.json` (`remote_serve_url` merged cleanly before `remote_serve_urls`)
pub fn resolved_remote_serve_urls() -> Vec<String> {
    let profile = load_profile();
    // An isolation profile is authoritative: inherited hub env overrides are ignored.
    if profile_locks_obsidian_scope(&profile) || !configured_obsidian_vault_roots(&profile).is_empty() {
        return Vec::new();
    }
    let env_single = non_empty_env("WRR_REMOTE_URL");
    let env_list = non_empty_env("WRR_REMOTE_SERVE_URLS");
    if env_single.is_some() || env_list.is_some() {
        let mut urls = Vec::new();
        if let Some(u) = env_single {
            push_unique_url(&mut urls, &u);
        }
        if let Some(csv) = env_list {
            for item in csv.split(',') {
                push_unique_url(&mut urls, item);
            }
        }
        return urls;
    }
    resolved_remote_serve_urls_from(&profile)
}

pub fn resolved_deepseek_anthropic_url() -> String {
    if let Some(v) = non_empty_env("DEEPSEEK_ANTHROPIC_URL")
        .or_else(|| non_empty_env("WRR_DEEPSEEK_ANTHROPIC_URL"))
    {
        return v;
    }
    let profile = load_profile();
    clean_opt(profile.deepseek_anthropic_url)
        .unwrap_or_else(|| DEFAULT_DEEPSEEK_ANTHROPIC_URL.to_string())
}

pub fn resolved_grok_relay_urls_from(profile: &ProfileConfig) -> Vec<String> {
    let mut urls = Vec::new();
    for u in &profile.grok_relay_urls {
        push_unique_url(&mut urls, u);
    }
    urls
}

/// Resolves ordered Grok relay base URLs.
/// Precedence:
///   1. `GROK_RELAY_BASE_URL` environment variable (comma-separated or single URL)
///   2. `profile.json` (`grok_relay_urls`)
pub fn resolved_grok_relay_urls() -> Vec<String> {
    if let Some(raw) = non_empty_env("GROK_RELAY_BASE_URL") {
        let mut urls = Vec::new();
        for item in raw.split(',') {
            push_unique_url(&mut urls, item);
        }
        return urls;
    }
    let profile = load_profile();
    resolved_grok_relay_urls_from(&profile)
}

pub fn resolved_grok_relay_model() -> String {
    if let Some(v) = non_empty_env("GROK_RELAY_MODEL") {
        return v;
    }
    let profile = load_profile();
    clean_opt(profile.grok_relay_model)
        .unwrap_or_else(|| DEFAULT_GROK_RELAY_MODEL.to_string())
}

pub fn resolved_grok_prefer_opencli() -> bool {
    if let Some(v) = non_empty_env("WRR_GROK_PREFER_OPENCLI") {
        return matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
    }
    load_profile().grok_prefer_opencli
}

pub fn resolved_grok_allow_opencli_fallback() -> bool {
    if let Some(v) = non_empty_env("WRR_GROK_ALLOW_OPENCLI_FALLBACK") {
        return !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off");
    }
    load_profile().grok_allow_opencli_fallback
}

pub fn resolved_composio_discovery_ttl_secs() -> u64 {
    if let Some(v) = non_empty_env("WRR_COMPOSIO_DISCOVERY_TTL_SECS") {
        if let Ok(parsed) = v.parse::<u64>() {
            return parsed;
        }
    }
    load_profile()
        .composio_discovery_ttl_secs
        .unwrap_or(DEFAULT_COMPOSIO_DISCOVERY_TTL_SECS)
}

pub fn resolved_composio_disabled_toolkits() -> Vec<String> {
    load_profile()
        .composio_disabled_toolkits
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn resolved_composio_force_enable_toolkits() -> Vec<String> {
    load_profile()
        .composio_force_enable_toolkits
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn resolved_composio_account_pins() -> BTreeMap<String, String> {
    load_profile()
        .composio_account_pins
        .into_iter()
        .filter_map(|(k, v)| {
            let kt = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_string();
            if kt.is_empty() || vt.is_empty() {
                None
            } else {
                Some((kt, vt))
            }
        })
        .collect()
}

pub fn resolved_composio_custom_sources() -> Vec<ComposioCustomSourceConfig> {
    load_profile().composio_custom_sources
}

pub fn resolved_monid_api_base() -> String {
    if let Some(v) = non_empty_env("MONID_API_BASE_URL") {
        return v.trim_end_matches('/').to_string();
    }
    let profile = load_profile();
    clean_opt(profile.monid_api_base)
        .map(|v| v.trim_end_matches('/').to_string())
        .unwrap_or_else(|| DEFAULT_MONID_API_BASE.to_string())
}

pub fn resolved_monid_discovery_ttl_secs() -> u64 {
    if let Some(v) = non_empty_env("WRR_MONID_DISCOVERY_TTL_SECS") {
        if let Ok(parsed) = v.parse::<u64>() {
            return parsed;
        }
    }
    load_profile()
        .monid_discovery_ttl_secs
        .unwrap_or(DEFAULT_MONID_DISCOVERY_TTL_SECS)
}

fn default_platform_cache_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local_app) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local_app).join("wrr").join("cache");
        }
    }
    user_home_dir()
        .map(|h| h.join(".cache").join("wrr"))
        .unwrap_or_else(|| PathBuf::from(".wrr-cache"))
}

/// Parses a 1Password secret reference (`<scheme><vault>/<item>[/<field>]` or `<vault>/<item>[/<field>]`).
pub fn parse_op_secret_ref(raw: &str) -> Option<(String, String, Option<String>)> {
    let trimmed = raw.trim();
    let body = trimmed
        .strip_prefix("op")
        .and_then(|s| s.strip_prefix("://"))
        .unwrap_or(trimmed);
    let mut parts = body.splitn(3, '/');
    let vault = parts.next()?.trim();
    let item = parts.next()?.trim();
    let field = parts
        .next()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if vault.is_empty() || item.is_empty() {
        return None;
    }
    Some((vault.to_string(), item.to_string(), field))
}

/// Resolves an executable binary across `$PATH`, per-user tool directories, and platform fallbacks.
///
/// Search order:
///   1. Explicit path if `name` already contains a path separator and exists
///   2. `$PATH` (`std::env::split_paths`, honoring `PATHEXT` / `.exe`/`.cmd`/`.bat` on Windows)
///   3. Per-user bin directories (`~/.local/bin`, `~/.cargo/bin`, and `%APPDATA%\npm` on Windows)
///   4. macOS Homebrew / system local fallbacks (`/opt/homebrew/bin`, `/usr/local/bin`)
pub fn resolve_binary(name: &str) -> Option<PathBuf> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        let p = expand_tilde(trimmed);
        return if p.is_file() { Some(p) } else { None };
    }

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Some(path_var) = std::env::var_os("PATH") {
        search_dirs.extend(std::env::split_paths(&path_var));
    }
    if let Some(home) = user_home_dir() {
        search_dirs.push(home.join(".local").join("bin"));
        search_dirs.push(home.join(".cargo").join("bin"));
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            search_dirs.push(PathBuf::from(appdata).join("npm"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        search_dirs.push(PathBuf::from("/opt/homebrew/bin"));
        search_dirs.push(PathBuf::from("/usr/local/bin"));
    }

    resolve_binary_in_dirs(trimmed, &search_dirs)
}

/// Deterministic helper for testing and searching a specific ordered list of candidate directories.
pub fn resolve_binary_in_dirs(name: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    let candidates = executable_candidates(name);
    for dir in dirs {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for cand in &candidates {
            let full = dir.join(cand);
            if full.is_file() {
                return Some(full);
            }
        }
    }
    None
}

fn executable_candidates(name: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        if Path::new(name).extension().is_some() {
            return vec![name.to_string()];
        }
        let mut out = Vec::new();
        let pathext = std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".to_string());
        for ext in pathext.split(';').map(str::trim).filter(|e| !e.is_empty()) {
            let low = ext.to_ascii_lowercase();
            let cand = format!("{}{}", name, low);
            if !out.contains(&cand) {
                out.push(cand);
            }
        }
        for fallback in [".exe", ".cmd", ".bat"] {
            let cand = format!("{}{}", name, fallback);
            if !out.contains(&cand) {
                out.push(cand);
            }
        }
        out.push(name.to_string());
        out
    }
    #[cfg(not(windows))]
    {
        vec![name.to_string()]
    }
}

/// Resolves an executable to a full path string if found, otherwise returns the bare command name.
pub fn resolve_binary_or_name(name: &str) -> String {
    resolve_binary(name)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| name.to_string())
}

/// Resolves the Orca CLI binary (`ORCA_CLI_COMMAND` > `resolve_binary("orca")` > macOS app bundle).
pub fn resolve_orca_binary() -> Option<PathBuf> {
    if let Some(explicit) = non_empty_env("ORCA_CLI_COMMAND") {
        let p = expand_tilde(&explicit);
        if p.is_file() {
            return Some(p);
        }
        if let Some(found) = resolve_binary(&explicit) {
            return Some(found);
        }
    }
    if let Some(found) = resolve_binary("orca") {
        return Some(found);
    }
    #[cfg(target_os = "macos")]
    {
        let app_bin = PathBuf::from("/Applications/Orca.app/Contents/Resources/bin/orca");
        if app_bin.is_file() {
            return Some(app_bin);
        }
    }
    None
}

#[cfg(test)]
mod disabled_match_tests {
    use super::*;

    #[test]
    fn test_disabled_source_matching_exact_prefix_and_family() {
        let d = normalize_source_ids(["Linear ".into(), "monid:x".into(), "composio:*".into()]);
        assert!(is_source_disabled_in(&d, " LINEAR"));
        assert!(!is_source_disabled_in(&d, "linear-x"));
        assert!(is_source_disabled_in(&d, "monid:x"));
        assert!(is_source_disabled_in(&d, "MONID:x:/free/x/search"));
        assert!(!is_source_disabled_in(&d, "monid:xy"));
        assert!(!is_source_disabled_in(&d, "monid:reddit"));
        assert!(is_source_disabled_in(&d, "composio:yousearch"));
        assert!(is_source_family_disabled_in(&d, "monid"));
        assert!(is_source_family_disabled_in(&d, "composio"));
        assert!(!is_source_family_disabled_in(&normalize_source_ids(["monidx".into()]), "monid"));
    }
}
