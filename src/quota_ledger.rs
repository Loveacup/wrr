//! M3 unified balance / quota ledger with a single serde schema shared by writers and readers.
//!
//! R2 trust boundary:
//! - Active balance probes are strictly $0 official HTTPS endpoints (or explicit loopback test
//!   hooks passed by tests). Redirects are never followed and credentials are never forwarded
//!   across hosts.
//! - The cache lives in the effective profile cache dir (`cache_dir` / `WRR_CACHE_DIR`); isolated
//!   profiles never read/write the personal platform cache and never expose personal wallet
//!   balances for Monid / TikHub / Tavily.
//! - Default `wrr status` is zero-network: it only reads this local cache. Active refreshes happen
//!   exclusively via explicit `doctor --live` / `status --refresh-quotas`, protected by TTL and
//!   cooldown (Tavily minimum 900s).

use crate::profile::{
    is_source_disabled_in, is_source_family_disabled_in, normalize_source_ids, ProfileConfig,
};
use crate::secrets::SecretStore;
use crate::session::{acquire_file_lock, atomic_write_bytes_mode_0600};
use anyhow::{anyhow, Result};
use chrono::{DateTime, SecondsFormat, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const QUOTA_CACHE_FILENAME: &str = "quota_cache.json";
pub const QUOTA_CACHE_LOCK_FILENAME: &str = "quota_cache.lock";
pub const QUOTA_CACHE_SCHEMA_VERSION: u32 = 1;

pub const DEFAULT_TTL_SECS: u64 = 300;
pub const TAVILY_MIN_TTL_SECS: u64 = 900;
pub const TAVILY_COOLDOWN_SECS: u64 = 900;

pub const OFFICIAL_MONID_BASE: &str = "https://api.monid.ai";
pub const OFFICIAL_TIKHUB_BASE: &str = "https://api.tikhub.io";
pub const OFFICIAL_TAVILY_BASE: &str = "https://api.tavily.com";
pub const OFFICIAL_GITHUB_BASE: &str = "https://api.github.com";

pub const SOURCE_OFFICIAL_API: &str = "official_api";
pub const SOURCE_OFFICIAL_API_ANONYMOUS: &str = "official_api_anonymous";
pub const SOURCE_PASSIVE_HEADERS: &str = "passive_headers";
pub const SOURCE_RESPONSE_BODY: &str = "response_body";
pub const SOURCE_DASHBOARD_ONLY: &str = "dashboard_only";
pub const SOURCE_UNCONFIGURED: &str = "unconfigured";
pub const SOURCE_ISOLATED_SUPPRESSED: &str = "isolated_suppressed";

pub const ALLOWED_SOURCE_KINDS: &[&str] = &[
    SOURCE_OFFICIAL_API,
    SOURCE_OFFICIAL_API_ANONYMOUS,
    SOURCE_PASSIVE_HEADERS,
    SOURCE_RESPONSE_BODY,
    SOURCE_DASHBOARD_ONLY,
    SOURCE_UNCONFIGURED,
    SOURCE_ISOLATED_SUPPRESSED,
];

/// Personal wallet providers whose balances must be suppressed in isolated profiles.
pub const PERSONAL_WALLET_PROVIDERS: &[&str] = &["monid", "tikhub", "tavily"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct MonidFreePool {
    #[serde(default)]
    pub sft_hourly_used: u64,
    #[serde(default)]
    pub sft_hourly_limit: u64,
    #[serde(default)]
    pub sft_daily_used: u64,
    #[serde(default)]
    pub sft_daily_limit: u64,
    #[serde(default)]
    pub linkedin_daily_used: u64,
    #[serde(default)]
    pub linkedin_daily_limit: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QuotaEntry {
    pub provider: String,
    pub source_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balance_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_credit_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credits_used: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_at: Option<String>,
    pub fetched_at: String,
    #[serde(default)]
    pub fetched_at_unix: u64,
    #[serde(default)]
    pub ttl_seconds: u64,
    #[serde(default)]
    pub cooldown_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_pool: Option<MonidFreePool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

impl QuotaEntry {
    pub(crate) fn empty(provider: &str, source_kind: &str, now_unix: u64) -> Self {
        Self {
            provider: provider.to_string(),
            source_kind: source_kind.to_string(),
            remaining: None,
            limit: None,
            balance_usd: None,
            held_usd: None,
            free_credit_usd: None,
            credits_used: None,
            reset_at: None,
            fetched_at: rfc3339_from_unix(now_unix),
            fetched_at_unix: now_unix,
            ttl_seconds: DEFAULT_TTL_SECS,
            cooldown_seconds: 0,
            last_attempt_at_unix: None,
            free_pool: None,
            error_code: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QuotaCache {
    pub schema_version: u32,
    #[serde(default)]
    pub entries: BTreeMap<String, QuotaEntry>,
}

impl Default for QuotaCache {
    fn default() -> Self {
        Self {
            schema_version: QUOTA_CACHE_SCHEMA_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

/// Single validation path used by both the writer and the reader so persisted fields can never
/// drift or carry unsafe labels/numbers.
fn validate_entry(entry: &QuotaEntry) -> bool {
    if !is_safe_provider_id(&entry.provider) {
        return false;
    }
    if !ALLOWED_SOURCE_KINDS.contains(&entry.source_kind.as_str()) {
        return false;
    }
    for value in [
        entry.remaining,
        entry.limit,
        entry.balance_usd,
        entry.held_usd,
        entry.free_credit_usd,
        entry.credits_used,
    ]
    .into_iter()
    .flatten()
    {
        if !value.is_finite() || value < 0.0 || value > 1e15 {
            return false;
        }
    }
    if DateTime::parse_from_rfc3339(&entry.fetched_at).is_err() {
        return false;
    }
    if let Some(reset) = &entry.reset_at {
        if DateTime::parse_from_rfc3339(reset).is_err() {
            return false;
        }
    }
    if let Some(code) = &entry.error_code {
        if code.is_empty()
            || code.len() > 64
            || !code
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        {
            return false;
        }
    }
    if let Some(pool) = &entry.free_pool {
        if pool.sft_hourly_limit > 1_000_000
            || pool.sft_daily_limit > 10_000_000
            || pool.linkedin_daily_limit > 1_000_000
        {
            return false;
        }
    }
    true
}

fn is_safe_provider_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 32
        && raw
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | ':'))
        && !raw.contains("::")
}

fn validate_cache(mut cache: QuotaCache) -> Result<QuotaCache> {
    if cache.schema_version != QUOTA_CACHE_SCHEMA_VERSION {
        return Err(anyhow!("unsupported_quota_cache_schema"));
    }
    // Legacy/passive relative reset_at values for brave/composio/openalex are anchored to
    // fetched_at and converted to UTC before validation.
    for entry in cache.entries.values_mut() {
        if let Some(raw_reset) = entry.reset_at.clone() {
            if DateTime::parse_from_rfc3339(&raw_reset).is_err()
                && matches!(entry.provider.as_str(), "brave" | "composio" | "openalex")
            {
                if let Some(norm) = normalize_reset_at_with_anchor(&raw_reset, &entry.fetched_at) {
                    entry.reset_at = Some(norm);
                }
            }
        }
    }
    cache.entries.retain(|key, entry| {
        is_safe_provider_id(key) && entry.provider == *key && validate_entry(entry)
    });
    Ok(cache)
}

pub fn quota_cache_path(cache_dir: &Path) -> PathBuf {
    cache_dir.join(QUOTA_CACHE_FILENAME)
}

fn quota_cache_lock_path(cache_dir: &Path) -> PathBuf {
    cache_dir.join(QUOTA_CACHE_LOCK_FILENAME)
}

fn load_cache_unlocked(cache_dir: &Path) -> QuotaCache {
    let path = quota_cache_path(cache_dir);
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return QuotaCache::default();
    };
    match serde_json::from_str::<QuotaCache>(&raw) {
        Ok(cache) => validate_cache(cache).unwrap_or_default(),
        Err(_) => QuotaCache::default(),
    }
}

/// Reads the persisted quota cache. Missing, corrupt, or schema-invalid files degrade safely to an
/// empty cache and never panic or crash the server.
pub fn load_quota_cache(cache_dir: &Path) -> QuotaCache {
    let cache = load_cache_unlocked(cache_dir);
    let now = now_unix_secs();
    let stale = |e: &QuotaEntry| e.fetched_at_unix == 0
        && e.fetched_at == rfc3339_from_unix(0)
        && e.error_code.is_none() && e.remaining.is_none() && e.limit.is_none()
        && e.balance_usd.is_none() && e.held_usd.is_none() && e.free_credit_usd.is_none()
        && e.credits_used.is_none() && e.reset_at.is_none() && e.free_pool.is_none()
        && !entry_is_fresh_or_cooling(e, now)
        && e.last_attempt_at_unix.is_none_or(|t| now.saturating_sub(t) >= effective_ttl(&e.provider, e.ttl_seconds).max(60));
    if !cache.entries.values().any(stale) { return cache; }
    let Ok(_guard) = acquire_file_lock(&quota_cache_lock_path(cache_dir)) else {return cache};
    let mut current = load_cache_unlocked(cache_dir);
    let before = current.entries.len();
    current.entries.retain(|id,e| !stale(e) || !matches!(crate::session::try_acquire_file_lock(&probe_lock(cache_dir,id)),Ok(Some(_))));
    if current.entries.len() != before {
        let _ = save_quota_cache(cache_dir, &current);
    }
    current
}

/// Writes the cache atomically via temp file + cross-platform rename (0600 on Unix) using the
/// same validation function as reads.
pub fn save_quota_cache(cache_dir: &Path, cache: &QuotaCache) -> Result<()> {
    let validated = validate_cache(cache.clone())?;
    let bytes = serde_json::to_vec_pretty(&validated)?;
    std::fs::create_dir_all(cache_dir)?;
    atomic_write_bytes_mode_0600(&quota_cache_path(cache_dir), &bytes)
}

fn update_cache_locked<T, F>(cache_dir: &Path, f: F) -> Result<T>
where
    F: FnOnce(&mut QuotaCache) -> Result<T>,
{
    std::fs::create_dir_all(cache_dir)?;
    let _guard = acquire_file_lock(&quota_cache_lock_path(cache_dir))?;
    let mut cache = load_cache_unlocked(cache_dir);
    cache.schema_version = QUOTA_CACHE_SCHEMA_VERSION;
    let out = f(&mut cache)?;
    let validated = validate_cache(cache)?;
    let bytes = serde_json::to_vec_pretty(&validated)?;
    atomic_write_bytes_mode_0600(&quota_cache_path(cache_dir), &bytes)?;
    Ok(out)
}

fn update_quota_cache<F>(cache_dir: &Path, f: F)
where
    F: FnOnce(&mut QuotaCache),
{
    let _ = update_cache_locked(cache_dir, |cache| {
        f(cache);
        Ok(())
    });
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn quota_now_unix_secs() -> u64 {
    now_unix_secs()
}

fn rfc3339_from_unix(unix: u64) -> String {
    let dt = Utc
        .timestamp_opt(unix as i64, 0)
        .single()
        .unwrap_or_else(|| Utc.timestamp_opt(0, 0).unwrap());
    dt.to_rfc3339()
}

fn parse_relative_reset_secs(raw: &str) -> Option<i64> {
    let t = raw.trim().to_ascii_lowercase();
    if t.is_empty() {
        return None;
    }
    // Composite forms such as 1m30s / 500ms / 30s / plain seconds.
    let bytes = t.as_bytes();
    let mut idx = 0usize;
    let mut total: f64 = 0.0;
    let mut parsed_any = false;
    while idx < bytes.len() {
        let start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == start {
            return None;
        }
        let num: f64 = t[start..idx].parse().ok()?;
        let unit_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_alphabetic() {
            idx += 1;
        }
        let unit = &t[unit_start..idx];
        let mult = match unit {
            "" | "s" | "sec" | "secs" | "second" | "seconds" => 1.0,
            "ms" => 0.001,
            "m" | "min" | "mins" | "minute" | "minutes" => 60.0,
            "h" | "hr" | "hrs" | "hour" | "hours" => 3600.0,
            "d" | "day" | "days" => 86400.0,
            _ => return None,
        };
        total += num * mult;
        parsed_any = true;
    }
    if !parsed_any || !total.is_finite() || total < 0.0 {
        return None;
    }
    Some(total.ceil() as i64)
}

fn rfc3339_utc_from_unix(unix: i64) -> String {
    Utc.timestamp_opt(unix, 0)
        .single()
        .unwrap_or_else(|| Utc.timestamp_opt(0, 0).unwrap())
        .to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Normalizes a reset value against an explicit anchor (fetched_at). Relative values
/// (`30`, `30s`, `1m30s`) are added to the anchor; epoch values (seconds/milliseconds) are
/// interpreted as absolute UTC; RFC3339 values are converted to UTC.
pub fn normalize_reset_at_with_anchor(raw: &str, anchor_rfc3339: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if t.contains(',') {
        return t.split(',').find_map(|p| normalize_reset_at_with_anchor(p, anchor_rfc3339));
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(t) {
        return Some(dt.with_timezone(&Utc).to_rfc3339_opts(SecondsFormat::Secs, true));
    }
    let anchor_unix = DateTime::parse_from_rfc3339(anchor_rfc3339)
        .ok()
        .map(|dt| dt.timestamp())
        .unwrap_or_else(|| now_unix_secs() as i64);
    if t.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(n) = t.parse::<u64>() {
            if n >= 1_000_000_000 {
                let secs = if n >= 10_000_000_000 { (n / 1000) as i64 } else { n as i64 };
                return Some(rfc3339_utc_from_unix(secs));
            }
            return Some(rfc3339_utc_from_unix(anchor_unix + n as i64));
        }
        return None;
    }
    let rel = parse_relative_reset_secs(t)?;
    Some(rfc3339_utc_from_unix(anchor_unix + rel))
}

fn normalize_reset_value(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let anchor = rfc3339_from_unix(now_unix_secs());
    normalize_reset_at_with_anchor(t, &anchor)
}

fn parse_header_f64(raw: &str) -> Option<f64> {
    raw.split(',')
        .filter_map(|part| part.trim().parse::<f64>().ok())
        .find(|v| v.is_finite())
}

fn effective_ttl(provider: &str, ttl: u64) -> u64 {
    if provider == "tavily" {
        ttl.max(TAVILY_MIN_TTL_SECS)
    } else if ttl == 0 {
        DEFAULT_TTL_SECS
    } else {
        ttl
    }
}

fn effective_cooldown(provider: &str, cooldown: u64) -> u64 {
    if provider == "tavily" {
        cooldown.max(TAVILY_COOLDOWN_SECS)
    } else {
        cooldown
    }
}

pub fn entry_is_stale(entry: &QuotaEntry, now_unix: u64) -> bool {
    if entry.error_code.is_some() || entry.fetched_at_unix == 0 {
        return true;
    }
    let ttl = effective_ttl(&entry.provider, entry.ttl_seconds);
    now_unix.saturating_sub(entry.fetched_at_unix) >= ttl
}

fn entry_is_fresh_or_cooling(entry: &QuotaEntry, now_unix: u64) -> bool {
    if entry.source_kind == SOURCE_ISOLATED_SUPPRESSED {
        return true;
    }
    if entry.fetched_at_unix > 0 && now_unix < entry.fetched_at_unix {
        // Clock moved backwards: stay fail-safe and avoid hammering the upstream.
        return true;
    }
    let ttl = effective_ttl(&entry.provider, entry.ttl_seconds);
    if entry.fetched_at_unix > 0
        && now_unix.saturating_sub(entry.fetched_at_unix) < ttl
        && entry.error_code.is_none()
    {
        return true;
    }
    let cooldown = effective_cooldown(&entry.provider, entry.cooldown_seconds);
    if cooldown > 0 {
        let last = entry.last_attempt_at_unix.unwrap_or(entry.fetched_at_unix);
        if now_unix < last || now_unix.saturating_sub(last) < cooldown {
            return true;
        }
    }
    false
}

/// Returns a cached success or cooling error for an active probe without any network request.
pub fn cached_probe_reuse(
    cache_dir: &Path,
    provider: &str,
    now_unix: u64,
) -> Option<std::result::Result<QuotaEntry, String>> {
    let entry = load_cache_unlocked(cache_dir).entries.get(provider)?.clone();
    if !entry_is_fresh_or_cooling(&entry, now_unix) {
        return None;
    }
    if let Some(code) = &entry.error_code {
        return Some(Err(code.clone()));
    }
    Some(Ok(entry))
}

fn cached_probe_skip_reason(cache_dir: &Path, provider: &str, now_unix: u64) -> Option<&'static str> {
    let cache = load_cache_unlocked(cache_dir);
    let entry = cache.entries.get(provider)?;
    if entry.source_kind == SOURCE_ISOLATED_SUPPRESSED {
        return Some("isolated_suppressed");
    }
    if !entry_is_fresh_or_cooling(entry, now_unix) {
        return None;
    }
    let ttl = effective_ttl(provider, entry.ttl_seconds);
    let fresh = entry.fetched_at_unix > 0
        && entry.error_code.is_none()
        && now_unix >= entry.fetched_at_unix
        && now_unix.saturating_sub(entry.fetched_at_unix) < ttl;
    Some(if fresh { "fresh" } else { "cooldown" })
}

fn probe_lock(cache_dir:&Path,id:&str)->PathBuf{cache_dir.join(format!("probe-{}.lock",crate::vfs::digest(id.as_bytes())))}
pub(crate) enum ProbeClaim {
    Claimed(u64,crate::session::FileLockGuard),
    Fresh,
    Cooling,
}

pub(crate) fn claim_probe_slot(
    cache_dir: &Path,
    provider: &str,
    now_unix: u64,
    cooldown: u64,
) -> Result<ProbeClaim> {
    let Some(lease)=crate::session::try_acquire_file_lock(&probe_lock(cache_dir,provider))? else{return Ok(ProbeClaim::Cooling)};
    update_cache_locked(cache_dir, |cache| {
        if let Some(entry) = cache.entries.get(provider) {
            if entry.source_kind == SOURCE_ISOLATED_SUPPRESSED {
                return Ok(ProbeClaim::Cooling);
            }
            if entry.fetched_at_unix > 0
                && entry.error_code.is_none()
                && now_unix >= entry.fetched_at_unix
                && now_unix.saturating_sub(entry.fetched_at_unix)
                    < effective_ttl(provider, entry.ttl_seconds)
            {
                return Ok(ProbeClaim::Fresh);
            }
            let entry_cooldown = effective_cooldown(provider, entry.cooldown_seconds);
            if entry_cooldown > 0 {
                let last = entry.last_attempt_at_unix.unwrap_or(entry.fetched_at_unix);
                if now_unix < last || now_unix.saturating_sub(last) < entry_cooldown {
                    return Ok(ProbeClaim::Cooling);
                }
            }
        }
        let entry = cache.entries.entry(provider.to_string()).or_insert_with(|| {
            let mut e = QuotaEntry::empty(provider, SOURCE_OFFICIAL_API, 0);
            e.fetched_at = rfc3339_from_unix(0);
            e.fetched_at_unix = 0;
            e
        });
        entry.provider = provider.to_string();
        if !ALLOWED_SOURCE_KINDS.contains(&entry.source_kind.as_str()) {
            entry.source_kind = SOURCE_OFFICIAL_API.to_string();
        }
        let attempt_ts = now_unix.max(entry.last_attempt_at_unix.unwrap_or(0));
        entry.last_attempt_at_unix = Some(attempt_ts);
        entry.cooldown_seconds = effective_cooldown(provider, cooldown);
        Ok(ProbeClaim::Claimed(attempt_ts,lease))
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn record_probe_success(
    cache_dir: &Path,
    provider: &str,
    attempt_ts: u64,
    fetched_at_unix: u64,
    ttl: u64,
    cooldown: u64,
    mut entry: QuotaEntry,
) -> Result<()> {
    update_cache_locked(cache_dir, |cache| {
        entry.provider = provider.to_string();
        if !ALLOWED_SOURCE_KINDS.contains(&entry.source_kind.as_str()) {
            entry.source_kind = SOURCE_OFFICIAL_API.to_string();
        }
        entry.fetched_at = rfc3339_from_unix(fetched_at_unix);
        entry.fetched_at_unix = fetched_at_unix;
        entry.ttl_seconds = effective_ttl(provider, ttl);
        entry.cooldown_seconds = effective_cooldown(provider, cooldown);
        entry.error_code = None;
        let prior_attempt = cache
            .entries
            .get(provider)
            .and_then(|e| e.last_attempt_at_unix)
            .unwrap_or(0);
        entry.last_attempt_at_unix = Some(attempt_ts.max(fetched_at_unix).max(prior_attempt));
        cache.entries.insert(provider.to_string(), entry);
        Ok(())
    })
}

pub(crate) fn quota_cache_writable(cache_dir: &Path) -> bool {
    update_cache_locked(cache_dir, |_| Ok(())).is_ok()
}

/// Returns the public cache dir for a profile (isolated profiles never fall back to the personal
/// platform cache).
pub fn quota_cache_dir_for_profile(profile: &ProfileConfig) -> PathBuf {
    crate::profile::resolved_quota_cache_dir_for_profile(profile)
}

#[derive(Debug, Clone)]
pub struct QuotaProbeBases {
    pub monid: String,
    pub tikhub: String,
    pub tavily: String,
    pub github: String,
    /// Only explicit loopback test hooks may set this to true.
    pub allow_loopback: bool,
}

impl Default for QuotaProbeBases {
    fn default() -> Self {
        Self {
            monid: OFFICIAL_MONID_BASE.to_string(),
            tikhub: OFFICIAL_TIKHUB_BASE.to_string(),
            tavily: OFFICIAL_TAVILY_BASE.to_string(),
            github: OFFICIAL_GITHUB_BASE.to_string(),
            allow_loopback: false,
        }
    }
}

impl QuotaProbeBases {
    /// Loopback-only override hook for offline tests. Untrusted non-loopback bases are still
    /// rejected by the probe host allowlist.
    pub fn loopback_test_hooks(
        monid: impl Into<String>,
        tikhub: impl Into<String>,
        tavily: impl Into<String>,
        github: impl Into<String>,
    ) -> Self {
        Self {
            monid: monid.into().trim_end_matches('/').to_string(),
            tikhub: tikhub.into().trim_end_matches('/').to_string(),
            tavily: tavily.into().trim_end_matches('/').to_string(),
            github: github.into().trim_end_matches('/').to_string(),
            allow_loopback: true,
        }
    }
}

fn trusted_probe_base(raw: &str, allowed_hosts: &[&str], allow_loopback: bool) -> bool {
    let trimmed = raw.trim().trim_end_matches('/');
    if allow_loopback && crate::sources::endpoint_guard::is_loopback_url(trimmed) {
        return true;
    }
    let Ok(u) = url::Url::parse(trimmed) else {
        return false;
    };
    if u.scheme() != "https"
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || !matches!(u.path(), "" | "/")
    {
        return false;
    }
    if u.port().is_some_and(|p| p != 443) {
        return false;
    }
    let Some(host) = u.host_str() else {
        return false;
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    allowed_hosts.iter().any(|h| host == *h)
}

fn probe_client() -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(12))
        .user_agent(concat!("wrr/", env!("CARGO_PKG_VERSION")))
        .build()
        .ok()
}

fn status_error_code(status: u16) -> String {
    match status {
        401 | 403 => "auth_failed".to_string(),
        429 => "rate_limited".to_string(),
        300..=399 => "redirect_blocked".to_string(),
        other => format!("http_{}", other),
    }
}

fn provider_disabled(profile: &ProfileConfig, provider: &str) -> bool {
    let disabled = normalize_source_ids(profile.disabled_sources.clone());
    match provider {
        "monid" => {
            is_source_disabled_in(&disabled, "monid")
                || is_source_family_disabled_in(&disabled, "monid")
        }
        "tikhub" => {
            is_source_disabled_in(&disabled, "tikhub")
                || is_source_family_disabled_in(&disabled, "tikhub")
        }
        other => {
            is_source_disabled_in(&disabled, other)
                || is_source_family_disabled_in(&disabled, other)
        }
    }
}

fn extract_f64(value: &Value, keys: &[&str]) -> Option<f64> {
    if let Some(obj) = value.as_object() {
        for key in keys {
            if let Some(v) = obj.get(*key) {
                if let Some(n) = v.as_f64() {
                    if n.is_finite() {
                        return Some(n);
                    }
                } else if let Some(s) = v.as_str() {
                    if let Ok(n) = s.trim().parse::<f64>() {
                        if n.is_finite() {
                            return Some(n);
                        }
                    }
                }
            }
        }
    }
    None
}

fn find_path_f64(value: &Value, path: &[&str]) -> Option<f64> {
    let mut cur = value;
    for p in path {
        cur = cur.get(*p)?;
    }
    cur.as_f64().filter(|v| v.is_finite()).or_else(|| {
        cur.as_str()
            .and_then(|s| s.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite())
    })
}

#[derive(Debug, Clone, Default)]
pub struct QuotaRefreshOutcome {
    pub probed: Vec<String>,
    pub skipped: Vec<String>,
    pub errors: BTreeMap<String, String>,
}

/// Active refresh entry for the formal CLI/doctor path.
pub async fn refresh_quotas_for_profile(
    profile: &ProfileConfig,
    secrets: &SecretStore,
) -> QuotaRefreshOutcome {
    let cache_dir = quota_cache_dir_for_profile(profile);
    refresh_quotas_with_bases(
        profile,
        secrets,
        &cache_dir,
        &QuotaProbeBases::default(),
        now_unix_secs(),
    )
    .await
}

/// Active TTL/cooldown-gated refresh. Never called by default `wrr status`.
pub async fn refresh_quotas_with_bases(
    profile: &ProfileConfig,
    secrets: &SecretStore,
    cache_dir: &Path,
    bases: &QuotaProbeBases,
    now_unix: u64,
) -> QuotaRefreshOutcome {
    let mut outcome = QuotaRefreshOutcome::default();

    // Dashboard-only providers are honestly labelled and never probed.
    update_quota_cache(cache_dir, |cache| {
        let entry = cache
            .entries
            .entry("exa".to_string())
            .or_insert_with(|| QuotaEntry::empty("exa", SOURCE_DASHBOARD_ONLY, now_unix));
        entry.provider = "exa".to_string();
        entry.source_kind = SOURCE_DASHBOARD_ONLY.to_string();
        entry.remaining = None;
        entry.limit = None;
        entry.balance_usd = None;
        entry.held_usd = None;
        entry.free_credit_usd = None;
        entry.credits_used = None;
        entry.reset_at = None;
        entry.free_pool = None;
        entry.error_code = None;
        entry.fetched_at = rfc3339_from_unix(now_unix);
        entry.fetched_at_unix = now_unix;
        entry.ttl_seconds = 86_400;
        entry.cooldown_seconds = 0;
        entry.last_attempt_at_unix = None;
    });
    outcome.skipped.push("exa:dashboard_only".to_string());

    // Isolated profiles never probe personal wallet providers; suppress any stale personal data.
    if profile.is_isolated() {
        for provider in PERSONAL_WALLET_PROVIDERS {
            update_quota_cache(cache_dir, |cache| {
                let entry = cache.entries.entry((*provider).to_string()).or_insert_with(|| {
                    QuotaEntry::empty(provider, SOURCE_ISOLATED_SUPPRESSED, now_unix)
                });
                *entry = QuotaEntry::empty(provider, SOURCE_ISOLATED_SUPPRESSED, now_unix);
                entry.ttl_seconds = 0;
            });
            outcome
                .skipped
                .push(format!("{}:isolated_suppressed", provider));
        }
    }

    // Monid: $0 wallet balance + local free-pool counters.
    if profile.is_isolated() {
        // already suppressed
    } else if provider_disabled(profile, "monid") {
        outcome.skipped.push("monid:disabled".to_string());
    } else if let Some(reason) = cached_probe_skip_reason(cache_dir, "monid", now_unix) {
        outcome.skipped.push(format!("monid:{}", reason));
    } else if !trusted_probe_base(&bases.monid, &["api.monid.ai"], bases.allow_loopback) {
        record_probe_error(cache_dir, "monid", now_unix, DEFAULT_TTL_SECS, 60, "untrusted_endpoint_blocked");
        outcome.errors.insert("monid".into(), "untrusted_endpoint_blocked".into());
    } else if secrets.get_monid_api_key().await.is_none() {
        record_unconfigured(cache_dir, "monid", now_unix);
        outcome.skipped.push("monid:unconfigured".to_string());
    } else {
        match claim_probe_slot(cache_dir, "monid", now_unix, 60) {
            Ok(ProbeClaim::Claimed(attempt_ts,_lease)) => match probe_monid(bases, secrets, cache_dir).await {
                Ok(entry) => {
                    if record_probe_success(
                        cache_dir,
                        "monid",
                        attempt_ts,
                        now_unix,
                        DEFAULT_TTL_SECS,
                        60,
                        entry,
                    )
                    .is_ok()
                    {
                        outcome.probed.push("monid".into());
                    } else {
                        outcome.errors.insert("monid".into(), "cache_persistence_failed".into());
                        outcome.skipped.push("monid:cache_unavailable".to_string());
                    }
                }
                Err(code) => {
                    record_probe_error(cache_dir, "monid", now_unix, DEFAULT_TTL_SECS, 60, &code);
                    outcome.errors.insert("monid".into(), code);
                }
            },
            Ok(ProbeClaim::Fresh) => outcome.skipped.push("monid:fresh".to_string()),
            Ok(ProbeClaim::Cooling) => outcome.skipped.push("monid:cooldown".to_string()),
            Err(_) => {
                outcome.errors.insert("monid".into(), "cache_persistence_failed".into());
                outcome.skipped.push("monid:cache_unavailable".to_string());
            }
        }
    }

    // TikHub: direct official user info only when TIKHUB_API_KEY already exists.
    if profile.is_isolated() {
        // already suppressed
    } else if provider_disabled(profile, "tikhub") {
        outcome.skipped.push("tikhub:disabled".to_string());
    } else if let Some(reason) = cached_probe_skip_reason(cache_dir, "tikhub", now_unix) {
        outcome.skipped.push(format!("tikhub:{}", reason));
    } else if !trusted_probe_base(&bases.tikhub, &["api.tikhub.io"], bases.allow_loopback) {
        record_probe_error(cache_dir, "tikhub", now_unix, DEFAULT_TTL_SECS, 60, "untrusted_endpoint_blocked");
        outcome.errors.insert("tikhub".into(), "untrusted_endpoint_blocked".into());
    } else if secrets.get_tikhub_api_key().await.is_none() {
        record_unconfigured(cache_dir, "tikhub", now_unix);
        outcome.skipped.push("tikhub:unconfigured".to_string());
    } else {
        match claim_probe_slot(cache_dir, "tikhub", now_unix, 60) {
            Ok(ProbeClaim::Claimed(attempt_ts,_lease)) => match probe_tikhub(bases, secrets, cache_dir).await {
                Ok(entry) => {
                    if record_probe_success(
                        cache_dir,
                        "tikhub",
                        attempt_ts,
                        now_unix,
                        DEFAULT_TTL_SECS,
                        60,
                        entry,
                    )
                    .is_ok()
                    {
                        outcome.probed.push("tikhub".into());
                    } else {
                        outcome.errors.insert("tikhub".into(), "cache_persistence_failed".into());
                        outcome.skipped.push("tikhub:cache_unavailable".to_string());
                    }
                }
                Err(code) => {
                    record_probe_error(cache_dir, "tikhub", now_unix, DEFAULT_TTL_SECS, 60, &code);
                    outcome.errors.insert("tikhub".into(), code);
                }
            },
            Ok(ProbeClaim::Fresh) => outcome.skipped.push("tikhub:fresh".to_string()),
            Ok(ProbeClaim::Cooling) => outcome.skipped.push("tikhub:cooldown".to_string()),
            Err(_) => {
                outcome.errors.insert("tikhub".into(), "cache_persistence_failed".into());
                outcome.skipped.push("tikhub:cache_unavailable".to_string());
            }
        }
    }

    // Tavily: GET /usage ($0), strict 900s TTL/cooldown.
    if profile.is_isolated() {
        // already suppressed
    } else if provider_disabled(profile, "tavily") {
        outcome.skipped.push("tavily:disabled".to_string());
    } else if let Some(reason) = cached_probe_skip_reason(cache_dir, "tavily", now_unix) {
        outcome.skipped.push(format!("tavily:{}", reason));
    } else if !trusted_probe_base(&bases.tavily, &["api.tavily.com"], bases.allow_loopback) {
        record_probe_error(
            cache_dir,
            "tavily",
            now_unix,
            TAVILY_MIN_TTL_SECS,
            TAVILY_COOLDOWN_SECS,
            "untrusted_endpoint_blocked",
        );
        outcome.errors.insert("tavily".into(), "untrusted_endpoint_blocked".into());
    } else if secrets.get_tavily_api_key().await.is_none() {
        record_unconfigured(cache_dir, "tavily", now_unix);
        outcome.skipped.push("tavily:unconfigured".to_string());
    } else {
        match claim_probe_slot(cache_dir, "tavily", now_unix, TAVILY_COOLDOWN_SECS) {
            Ok(ProbeClaim::Claimed(attempt_ts,_lease)) => match probe_tavily_usage(bases, secrets, cache_dir).await {
                Ok(entry) => {
                    if record_probe_success(
                        cache_dir,
                        "tavily",
                        attempt_ts,
                        now_unix,
                        TAVILY_MIN_TTL_SECS,
                        TAVILY_COOLDOWN_SECS,
                        entry,
                    )
                    .is_ok()
                    {
                        outcome.probed.push("tavily".into());
                    } else {
                        outcome.errors.insert("tavily".into(), "cache_persistence_failed".into());
                        outcome.skipped.push("tavily:cache_unavailable".to_string());
                    }
                }
                Err(code) => {
                    record_probe_error(
                        cache_dir,
                        "tavily",
                        now_unix,
                        TAVILY_MIN_TTL_SECS,
                        TAVILY_COOLDOWN_SECS,
                        &code,
                    );
                    outcome.errors.insert("tavily".into(), code);
                }
            },
            Ok(ProbeClaim::Fresh) => outcome.skipped.push("tavily:fresh".to_string()),
            Ok(ProbeClaim::Cooling) => outcome.skipped.push("tavily:cooldown".to_string()),
            Err(_) => {
                outcome.errors.insert("tavily".into(), "cache_persistence_failed".into());
                outcome.skipped.push("tavily:cache_unavailable".to_string());
            }
        }
    }

    // GitHub: GET /rate_limit; strictly anonymous in public-only / isolated profiles.
    if provider_disabled(profile, "github") {
        outcome.skipped.push("github:disabled".to_string());
    } else if let Some(reason) = cached_probe_skip_reason(cache_dir, "github", now_unix) {
        outcome.skipped.push(format!("github:{}", reason));
    } else if !trusted_probe_base(&bases.github, &["api.github.com"], bases.allow_loopback) {
        record_probe_error(cache_dir, "github", now_unix, DEFAULT_TTL_SECS, 60, "untrusted_endpoint_blocked");
        outcome.errors.insert("github".into(), "untrusted_endpoint_blocked".into());
    } else {
        match claim_probe_slot(cache_dir, "github", now_unix, 60) {
            Ok(ProbeClaim::Claimed(attempt_ts,_lease)) => match probe_github_rate_limit(profile, secrets, bases, cache_dir).await {
                Ok(entry) => {
                    if record_probe_success(
                        cache_dir,
                        "github",
                        attempt_ts,
                        now_unix,
                        DEFAULT_TTL_SECS,
                        60,
                        entry,
                    )
                    .is_ok()
                    {
                        outcome.probed.push("github".into());
                    } else {
                        outcome.errors.insert("github".into(), "cache_persistence_failed".into());
                        outcome.skipped.push("github:cache_unavailable".to_string());
                    }
                }
                Err(code) => {
                    record_probe_error(cache_dir, "github", now_unix, DEFAULT_TTL_SECS, 60, &code);
                    outcome.errors.insert("github".into(), code);
                }
            },
            Ok(ProbeClaim::Fresh) => outcome.skipped.push("github:fresh".to_string()),
            Ok(ProbeClaim::Cooling) => outcome.skipped.push("github:cooldown".to_string()),
            Err(_) => {
                outcome.errors.insert("github".into(), "cache_persistence_failed".into());
                outcome.skipped.push("github:cache_unavailable".to_string());
            }
        }
    }

    outcome
}

fn record_unconfigured(cache_dir: &Path, provider: &str, now_unix: u64) {
    update_quota_cache(cache_dir, |cache| {
        let entry = cache
            .entries
            .entry(provider.to_string())
            .or_insert_with(|| QuotaEntry::empty(provider, SOURCE_UNCONFIGURED, now_unix));
        entry.provider = provider.to_string();
        entry.source_kind = SOURCE_UNCONFIGURED.to_string();
        entry.remaining = None;
        entry.limit = None;
        entry.balance_usd = None;
        entry.held_usd = None;
        entry.free_credit_usd = None;
        entry.credits_used = None;
        entry.reset_at = None;
        entry.free_pool = None;
        entry.error_code = Some("missing_config".to_string());
        entry.fetched_at = rfc3339_from_unix(0);
        entry.fetched_at_unix = 0;
        entry.ttl_seconds = DEFAULT_TTL_SECS;
        entry.cooldown_seconds = 0;
        entry.last_attempt_at_unix = Some(now_unix.max(entry.last_attempt_at_unix.unwrap_or(0)));
    });
}

pub(crate) fn record_probe_error(
    cache_dir: &Path,
    provider: &str,
    now_unix: u64,
    ttl: u64,
    cooldown: u64,
    code: &str,
) {
    update_quota_cache(cache_dir, |cache| {
        let entry = cache
            .entries
            .entry(provider.to_string())
            .or_insert_with(|| {
                let mut e = QuotaEntry::empty(provider, SOURCE_OFFICIAL_API, 0);
                e.fetched_at = rfc3339_from_unix(0);
                e.fetched_at_unix = 0;
                e
            });
        entry.provider = provider.to_string();
        if !ALLOWED_SOURCE_KINDS.contains(&entry.source_kind.as_str()) {
            entry.source_kind = SOURCE_OFFICIAL_API.to_string();
        }
        entry.error_code = Some(code.to_string());
        // Preserve the last successful fetch timestamp: attempts are tracked separately via
        // last_attempt_at_unix, and stale remains true while an error is recorded.
        entry.ttl_seconds = effective_ttl(provider, ttl);
        entry.cooldown_seconds = effective_cooldown(provider, cooldown);
        entry.last_attempt_at_unix = Some(now_unix.max(entry.last_attempt_at_unix.unwrap_or(0)));
    });
}

async fn probe_monid(
    bases: &QuotaProbeBases,
    secrets: &SecretStore,
    cache_dir: &Path,
) -> std::result::Result<QuotaEntry, String> {
    let client = crate::sources::monid::MonidClient::with_config(
        secrets.clone(),
        bases.monid.clone(),
        cache_dir.to_path_buf(),
    );
    let balance = client.get_balance().await.map_err(|_| "probe_failed".to_string())?;
    let pool = client.sft_quota_status();
    let now = now_unix_secs();
    let mut entry = QuotaEntry::empty("monid", SOURCE_OFFICIAL_API, now);
    entry.balance_usd = Some(balance.balance_usd.max(0.0));
    entry.held_usd = Some(balance.held_usd.max(0.0));
    entry.remaining = Some(pool.sft_hourly_limit.saturating_sub(pool.sft_hourly_used) as f64);
    entry.limit = Some(pool.sft_hourly_limit as f64);
    entry.free_pool = Some(MonidFreePool {
        sft_hourly_used: pool.sft_hourly_used as u64,
        sft_hourly_limit: pool.sft_hourly_limit as u64,
        sft_daily_used: pool.sft_daily_used as u64,
        sft_daily_limit: pool.sft_daily_limit as u64,
        linkedin_daily_used: pool.linkedin_daily_used as u64,
        linkedin_daily_limit: pool.linkedin_daily_limit as u64,
    });
    Ok(entry)
}

fn collect_string_map(val: &Value) -> Vec<&Value> {
    let mut out = vec![val];
    if let Some(obj) = val.as_object() {
        for key in ["data", "usage", "key", "account", "plan", "current_plan"] {
            if let Some(v) = obj.get(key) {
                out.push(v);
            }
        }
    }
    out
}

async fn probe_tikhub(
    bases: &QuotaProbeBases,
    secrets: &SecretStore,
    _cache_dir: &Path,
) -> std::result::Result<QuotaEntry, String> {
    let key = secrets
        .get_tikhub_api_key()
        .await
        .ok_or_else(|| "missing_config".to_string())?;
    let client = probe_client().ok_or_else(|| "client_build_failed".to_string())?;
    let url = format!(
        "{}/api/v1/tikhub/user/get_user_info",
        bases.tikhub.trim_end_matches('/')
    );
    let resp = client
        .get(&url)
        .header("Authorization", format!("Bearer {}", key))
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|_| "probe_unreachable".to_string())?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(status_error_code(status));
    }
    let body: Value = resp
        .json()
        .await
        .map_err(|_| "invalid_response".to_string())?;
    let candidates = collect_string_map(&body);
    let mut balance_usd = None;
    let mut free_credit_usd = None;
    for node in &candidates {
        if balance_usd.is_none() {
            balance_usd = extract_f64(node, &["balance", "balance_usd", "wallet_balance"]);
        }
        if free_credit_usd.is_none() {
            free_credit_usd = extract_f64(node, &["free_credit", "free_credit_usd", "free_credits"]);
        }
    }
    if balance_usd.is_none() && free_credit_usd.is_none() {
        return Err("invalid_response".to_string());
    }
    let now = now_unix_secs();
    let mut entry = QuotaEntry::empty("tikhub", SOURCE_OFFICIAL_API, now);
    entry.balance_usd = balance_usd.map(|v| v.max(0.0));
    entry.free_credit_usd = free_credit_usd.map(|v| v.max(0.0));
    Ok(entry)
}

async fn probe_tavily_usage(
    bases: &QuotaProbeBases,
    secrets: &SecretStore,
    _cache_dir: &Path,
) -> std::result::Result<QuotaEntry, String> {
    let key = secrets
        .get_tavily_api_key()
        .await
        .ok_or_else(|| "missing_config".to_string())?;
    let client = probe_client().ok_or_else(|| "client_build_failed".to_string())?;
    let url = format!("{}/usage", bases.tavily.trim_end_matches('/'));
    let resp = client
        .get(&url)
        .header("Authorization", format!("Bearer {}", key))
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|_| "probe_unreachable".to_string())?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(status_error_code(status));
    }
    let body: Value = resp
        .json()
        .await
        .map_err(|_| "invalid_response".to_string())?;

    let mut remaining = None;
    let mut limit = None;
    let mut credits_used = None;
    for path in [
        &["remaining"][..],
        &["usage", "remaining"][..],
        &["key", "remaining"][..],
        &["data", "remaining"][..],
        &["account", "remaining"][..],
    ] {
        if remaining.is_none() {
            remaining = find_path_f64(&body, path);
        }
    }
    for path in [
        &["limit"][..],
        &["usage", "limit"][..],
        &["key", "limit"][..],
        &["plan_limit"][..],
        &["account", "limit"][..],
        &["account", "plan_limit"][..],
    ] {
        if limit.is_none() {
            limit = find_path_f64(&body, path);
        }
    }
    for path in [
        &["credits"][..],
        &["usage", "credits"][..],
        &["credits_used"][..],
        &["usage", "credits_used"][..],
    ] {
        if credits_used.is_none() {
            credits_used = find_path_f64(&body, path);
        }
    }
    if remaining.is_none() {
        if let Some(limit_v) = limit {
            let used = find_path_f64(&body, &["key", "usage"])
                .or_else(|| find_path_f64(&body, &["usage", "used"]))
                .or_else(|| find_path_f64(&body, &["account", "plan_usage"]))
                .or_else(|| find_path_f64(&body, &["plan_usage"]));
            if let Some(used) = used {
                remaining = Some((limit_v - used).max(0.0));
            }
        }
    }
    if remaining.is_none() && limit.is_none() && credits_used.is_none() {
        return Err("invalid_response".to_string());
    }
    let now = now_unix_secs();
    let mut entry = QuotaEntry::empty("tavily", SOURCE_OFFICIAL_API, now);
    entry.remaining = remaining.map(|v| v.max(0.0));
    entry.limit = limit.map(|v| v.max(0.0));
    entry.credits_used = credits_used.map(|v| v.max(0.0));
    Ok(entry)
}

async fn probe_github_rate_limit(
    profile: &ProfileConfig,
    secrets: &SecretStore,
    bases: &QuotaProbeBases,
    _cache_dir: &Path,
) -> std::result::Result<QuotaEntry, String> {
    let client = probe_client().ok_or_else(|| "client_build_failed".to_string())?;
    let url = format!("{}/rate_limit", bases.github.trim_end_matches('/'));
    let anonymous = profile.effective_github_public_only() || profile.is_isolated();
    let token = if anonymous {
        None
    } else {
        secrets.get_github_token().await
    };
    let mut req = client
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header("User-Agent", concat!("wrr/", env!("CARGO_PKG_VERSION")));
    if let Some(tok) = token {
        req = req.header("Authorization", format!("Bearer {}", tok));
    }
    let resp = req
        .send()
        .await
        .map_err(|_| "probe_unreachable".to_string())?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(status_error_code(status));
    }
    let body: Value = resp
        .json()
        .await
        .map_err(|_| "invalid_response".to_string())?;
    let remaining = find_path_f64(&body, &["resources", "core", "remaining"])
        .or_else(|| find_path_f64(&body, &["rate", "remaining"]));
    let limit = find_path_f64(&body, &["resources", "core", "limit"])
        .or_else(|| find_path_f64(&body, &["rate", "limit"]));
    let reset = find_path_f64(&body, &["resources", "core", "reset"])
        .or_else(|| find_path_f64(&body, &["rate", "reset"]));
    if remaining.is_none() && limit.is_none() {
        return Err("invalid_response".to_string());
    }
    let now = now_unix_secs();
    let mut entry = QuotaEntry::empty(
        "github",
        if anonymous {
            SOURCE_OFFICIAL_API_ANONYMOUS
        } else {
            SOURCE_OFFICIAL_API
        },
        now,
    );
    entry.remaining = remaining.map(|v| v.max(0.0));
    entry.limit = limit.map(|v| v.max(0.0));
    entry.reset_at = reset.map(|v| rfc3339_from_unix(v.max(0.0) as u64));
    Ok(entry)
}

// ---------------------------------------------------------------------------
// Passive capture hooks (zero extra requests)
// ---------------------------------------------------------------------------

fn passive_target_profile_isolated() -> bool {
    crate::profile::load_profile().is_isolated()
}

fn update_passive(provider: &str, headers: &reqwest::header::HeaderMap, body_credits: Option<f64>) {
    let cache_dir = crate::profile::resolved_quota_cache_dir_for_profile(
        &crate::profile::load_profile(),
    );
    update_passive_in(&cache_dir, provider, headers, body_credits);
}

fn update_passive_in(
    cache_dir: &Path,
    provider: &str,
    headers: &reqwest::header::HeaderMap,
    body_credits: Option<f64>,
) {
    if passive_target_profile_isolated() && PERSONAL_WALLET_PROVIDERS.contains(&provider) {
        return;
    }
    let hdr = |name: &str| -> Option<f64> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_header_f64)
    };
    let hdr_reset = headers
        .get("x-ratelimit-reset")
        .and_then(|v| v.to_str().ok())
        .and_then(normalize_reset_value);
    let remaining = hdr("x-ratelimit-remaining");
    let limit = hdr("x-ratelimit-limit");
    let credits_header = hdr("x-ratelimit-credits-used");
    let window = hdr("x-ratelimit-window-size");
    let has_payload = match provider {
        "brave" => remaining.is_some() || limit.is_some() || hdr_reset.is_some(),
        "openalex" => {
            remaining.is_some()
                || limit.is_some()
                || credits_header.is_some()
                || hdr_reset.is_some()
        }
        "composio" => remaining.is_some() || window.is_some() || hdr_reset.is_some(),
        "tavily" => body_credits.is_some(),
        _ => false,
    };
    if !has_payload {
        return;
    }
    let now = now_unix_secs();
    update_quota_cache(cache_dir, |cache| {
        let existing_source = cache
            .entries
            .get(provider)
            .map(|e| e.source_kind.clone());
        // Passive Tavily response-body credits must never refresh the success timestamp of an
        // active official-api balance entry; only the passive credit counter is updated.
        if provider == "tavily"
            && existing_source.as_deref() == Some(SOURCE_OFFICIAL_API)
        {
            if let Some(entry) = cache.entries.get_mut(provider) {
                if let Some(c) = body_credits {
                    entry.credits_used = Some(c.max(0.0));
                }
            }
            return;
        }
        let entry = cache
            .entries
            .entry(provider.to_string())
            .or_insert_with(|| QuotaEntry::empty(provider, SOURCE_PASSIVE_HEADERS, now));
        entry.provider = provider.to_string();
        entry.fetched_at = rfc3339_from_unix(now);
        entry.fetched_at_unix = now;
        entry.ttl_seconds = DEFAULT_TTL_SECS;
        entry.cooldown_seconds = 0;
        entry.last_attempt_at_unix = Some(now);
        entry.error_code = None;
        match provider {
            "brave" => {
                entry.source_kind = SOURCE_PASSIVE_HEADERS.to_string();
                if let Some(v) = remaining {
                    entry.remaining = Some(v.max(0.0));
                }
                if let Some(v) = limit {
                    entry.limit = Some(v.max(0.0));
                }
                if let Some(r) = hdr_reset {
                    entry.reset_at = Some(r);
                }
            }
            "openalex" => {
                entry.source_kind = SOURCE_PASSIVE_HEADERS.to_string();
                if let Some(v) = remaining {
                    entry.remaining = Some(v.max(0.0));
                }
                if let Some(v) = limit {
                    entry.limit = Some(v.max(0.0));
                }
                if let Some(v) = credits_header {
                    entry.credits_used = Some(v.max(0.0));
                }
                if let Some(r) = hdr_reset {
                    entry.reset_at = Some(r);
                }
            }
            "composio" => {
                entry.source_kind = SOURCE_PASSIVE_HEADERS.to_string();
                if let Some(v) = remaining {
                    entry.remaining = Some(v.max(0.0));
                }
                if let Some(v) = window {
                    entry.limit = Some(v.max(0.0));
                }
                if let Some(r) = hdr_reset {
                    entry.reset_at = Some(r);
                }
            }
            "tavily" => {
                entry.source_kind = SOURCE_RESPONSE_BODY.to_string();
                if let Some(c) = body_credits {
                    entry.credits_used = Some(c.max(0.0));
                }
            }
            _ => {}
        }
    });
}

pub fn capture_brave_headers(headers: &reqwest::header::HeaderMap) {
    update_passive("brave", headers, None);
}

pub fn capture_openalex_headers(headers: &reqwest::header::HeaderMap) {
    update_passive("openalex", headers, None);
}

pub fn capture_composio_headers(headers: &reqwest::header::HeaderMap) {
    update_passive("composio", headers, None);
}

pub fn capture_brave_headers_in(cache_dir: &Path, headers: &reqwest::header::HeaderMap) {
    update_passive_in(cache_dir, "brave", headers, None);
}

pub fn capture_openalex_headers_in(cache_dir: &Path, headers: &reqwest::header::HeaderMap) {
    update_passive_in(cache_dir, "openalex", headers, None);
}

pub fn capture_composio_headers_in(cache_dir: &Path, headers: &reqwest::header::HeaderMap) {
    update_passive_in(cache_dir, "composio", headers, None);
}

pub fn capture_tavily_usage_credits_in(cache_dir: &Path, credits: f64) {
    if credits.is_finite() {
        update_passive_in(cache_dir, "tavily", &reqwest::header::HeaderMap::new(), Some(credits));
    }
}

pub fn capture_tavily_usage_body(body: &Value) {
    let credits = body
        .pointer("/usage/credits")
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite());
    if credits.is_some() {
        update_passive("tavily", &reqwest::header::HeaderMap::new(), credits);
    }
}

/// Capture Tavily `usage.credits` from an already-parsed response body.
pub fn capture_tavily_usage_credits(credits: f64) {
    if credits.is_finite() {
        update_passive("tavily", &reqwest::header::HeaderMap::new(), Some(credits));
    }
}
