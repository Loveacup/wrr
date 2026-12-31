use super::{slice_lines, SourceAdapter};
use crate::profile::{resolved_monid_api_base, resolved_monid_discovery_ttl_secs};
use super::endpoint_guard::{is_loopback_url, is_official_origin};
use crate::secrets::SecretStore;
use crate::session::{acquire_file_lock, atomic_write_bytes, cache_root};
use crate::types::{
    canonicalize_locator, normalize_partial_timestamp, now_rfc3339, ChannelHealth, EvidenceItem,
    EvidenceTier, HealthStatus, OpenOptions, OpenResponse, ReadDepth,
};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::Url;

pub const MONID_CLIENT_HEADER: &str = concat!("wrr/", env!("CARGO_PKG_VERSION"));
pub const MONID_SFT_HOURLY_LIMIT: usize = 40;
pub const MONID_SFT_DAILY_LIMIT: usize = 160;
pub const MONID_SFT_LINKEDIN_DAILY_LIMIT: usize = 4;
pub const MONID_DEFAULT_429_COOLDOWN_SECS: u64 = 300;
const MONID_DEFAULT_POLL_INTERVAL_MS: u64 = 500;
const MONID_MAX_POLL_ATTEMPTS: usize = 60;

#[derive(Debug, Clone, PartialEq)]
pub struct MonidPaidGateError {
    pub provider: String,
    pub endpoint: String,
    pub price_usd: f64,
    pub reason: String,
}

impl fmt::Display for MonidPaidGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let price_str = if self.price_usd.is_finite() {
            format!("${:.4}", self.price_usd)
        } else {
            "unknown/non-finite".to_string()
        };
        write!(
            f,
            "monid_paid_blocked: provider='{}' endpoint='{}' price_usd={} ({}); pass --allow-paid-monid to permit paid execution",
            self.provider, self.endpoint, price_str, self.reason
        )
    }
}

impl std::error::Error for MonidPaidGateError {}

#[derive(Debug, Clone, PartialEq)]
pub struct MonidBudgetExceededError {
    pub provider: String,
    pub endpoint: String,
    pub price_usd: f64,
    pub max_usd: f64,
}

impl fmt::Display for MonidBudgetExceededError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let price_str = if self.price_usd.is_finite() {
            format!("${:.4}", self.price_usd)
        } else {
            "unknown/non-finite".to_string()
        };
        let max_str = if self.max_usd.is_finite() {
            format!("${:.4}", self.max_usd)
        } else {
            "invalid".to_string()
        };
        write!(
            f,
            "monid_budget_exceeded: provider='{}' endpoint='{}' price_usd={} exceeds max_usd={}",
            self.provider, self.endpoint, price_str, max_str
        )
    }
}

impl std::error::Error for MonidBudgetExceededError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonidQuotaError {
    pub scope: String,
    pub limit: usize,
    pub current: usize,
    pub retry_after_secs: Option<u64>,
    pub reason: String,
}

impl fmt::Display for MonidQuotaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.retry_after_secs {
            Some(secs) => write!(
                f,
                "monid_sft_quota_guard: scope='{}' ({}/{}, retry_after={}s): {}",
                self.scope, self.current, self.limit, secs, self.reason
            ),
            None => write!(
                f,
                "monid_sft_quota_guard: scope='{}' ({}/{}): {}",
                self.scope, self.current, self.limit, self.reason
            ),
        }
    }
}

impl std::error::Error for MonidQuotaError {}

pub fn is_monid_paid_blocked(err: &anyhow::Error) -> bool {
    err.downcast_ref::<MonidPaidGateError>().is_some()
        || err.to_string().contains("monid_paid_blocked:")
}

pub fn is_monid_budget_exceeded(err: &anyhow::Error) -> bool {
    err.downcast_ref::<MonidBudgetExceededError>().is_some()
        || err.to_string().contains("monid_budget_exceeded:")
}

pub fn is_monid_quota_error(err: &anyhow::Error) -> bool {
    err.downcast_ref::<MonidQuotaError>().is_some()
        || err.to_string().contains("monid_sft_quota_guard:")
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct MonidExecutionPolicy {
    pub allow_paid: bool,
    pub max_usd: f64,
}

impl Default for MonidExecutionPolicy {
    fn default() -> Self {
        Self {
            allow_paid: false,
            max_usd: 0.05,
        }
    }
}

impl MonidExecutionPolicy {
    pub fn free_only() -> Self {
        Self::default()
    }

    pub fn from_open_options(opts: &OpenOptions) -> Self {
        Self {
            allow_paid: opts.allow_paid_monid,
            max_usd: opts.max_monid_usd,
        }
    }
}

fn default_nan_f64() -> f64 {
    f64::NAN
}

fn deserialize_f64_or_nan<'de, D>(deserializer: D) -> std::result::Result<f64, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<f64>::deserialize(deserializer)?;
    Ok(opt.unwrap_or(f64::NAN))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonidEndpointMeta {
    pub provider: String,
    pub endpoint: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "default_nan_f64", deserialize_with = "deserialize_f64_or_nan")]
    pub price_usd: f64,
    #[serde(default)]
    pub price_type: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub input_location: String,
    #[serde(default)]
    pub health_status: Option<String>,
    #[serde(default)]
    pub p50_ms: Option<u64>,
    #[serde(default)]
    pub limits: Option<Value>,
    #[serde(default)]
    pub cached_at_unix: u64,
}

impl MonidEndpointMeta {
    pub fn is_strictly_free(&self) -> bool {
        self.tags
            .iter()
            .any(|t| t.trim().eq_ignore_ascii_case("free"))
            && self.price_usd.is_finite()
            && self.price_usd == 0.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonidWalletBalance {
    pub balance_usd: f64,
    pub held_usd: f64,
    pub currency: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MonidDiscoverCacheEntry {
    pub fetched_at_unix: u64,
    pub results: Vec<MonidEndpointMeta>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MonidDiscoverySnapshot {
    pub fetched_at_unix: u64,
    pub fetched_at: String,
    #[serde(default)]
    pub endpoints: Vec<MonidEndpointMeta>,
    #[serde(default)]
    pub query_cache: BTreeMap<String, MonidDiscoverCacheEntry>,
    #[serde(default)]
    pub inspected: BTreeMap<String, MonidEndpointMeta>,
    #[serde(default)]
    pub input_schemas: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MonidQuotaState {
    #[serde(default)]
    pub sft_calls: Vec<u64>,
    #[serde(default)]
    pub linkedin_calls: Vec<u64>,
    #[serde(default)]
    pub cooldown_until_unix: Option<u64>,
    #[serde(default)]
    pub cooldown_reason: Option<String>,
    #[serde(default)]
    pub provider_cooldowns: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MonidQuotaStatus {
    pub sft_hourly_used: usize,
    pub sft_hourly_limit: usize,
    pub sft_daily_used: usize,
    pub sft_daily_limit: usize,
    pub linkedin_daily_used: usize,
    pub linkedin_daily_limit: usize,
    pub cooldown_remaining_secs: Option<u64>,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn normalize_endpoint(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "/".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{}", trimmed)
    }
}

fn endpoint_cache_key(provider: &str, endpoint: &str) -> String {
    format!(
        "{}:{}",
        provider.trim().to_ascii_lowercase(),
        normalize_endpoint(endpoint)
    )
}

fn discover_cache_key(query: &str, limit: Option<usize>, tags: Option<&[&str]>) -> String {
    let mut tag_list: Vec<String> = tags
        .unwrap_or(&[])
        .iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    tag_list.sort();
    format!(
        "{}|{}|{}",
        query.trim(),
        limit.map(|l| l.to_string()).unwrap_or_default(),
        tag_list.join(",")
    )
}

fn encode_path_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.as_bytes() {
        let ch = *b as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~') {
            out.push(ch);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn is_sft_linkedin_endpoint(endpoint: &str) -> bool {
    let low = normalize_endpoint(endpoint).to_ascii_lowercase();
    low == "/free/linkedin" || low.starts_with("/free/linkedin/")
}

fn parse_retry_after_header(val: Option<&reqwest::header::HeaderValue>) -> Option<u64> {
    let raw = val?.to_str().ok()?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(secs.clamp(1, 86_400));
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(raw) {
        let now = now_unix_secs() as i64;
        let diff = dt.timestamp().saturating_sub(now);
        if diff > 0 {
            return Some((diff as u64).min(86_400));
        }
        return Some(1);
    }
    None
}

fn is_terminal_run_status(status: &str) -> bool {
    matches!(
        status.trim(),
        "COMPLETED" | "FAILED" | "BLOCKED" | "STOPPED" | "TIMED_OUT"
    )
}

fn prefer_structured_monid_err(errs: Vec<anyhow::Error>, fallback_msg: String) -> anyhow::Error {
    for e in errs {
        if is_monid_paid_blocked(&e)
            || is_monid_budget_exceeded(&e)
            || is_monid_quota_error(&e)
        {
            return e;
        }
    }
    anyhow!("{}", fallback_msg)
}

pub struct MonidClient {
    secrets: SecretStore,
    client: reqwest::Client,
    api_base: String,
    cache_dir: RwLock<Option<PathBuf>>,
    memory_cache: RwLock<Option<MonidDiscoverySnapshot>>,
    poll_interval_ms: u64,
    discovery_ttl_override: Option<u64>,
    allow_loopback_test_base: bool,
}

impl MonidClient {
    pub fn new(secrets: SecretStore) -> Self {
        let api_base = resolved_monid_api_base();
        Self::build(secrets, api_base, None, false)
    }

    pub fn with_config(
        secrets: SecretStore,
        api_base: impl Into<String>,
        cache_dir: PathBuf,
    ) -> Self {
        let base = api_base.into();
        let allow_loopback = is_loopback_url(&base);
        Self::build(secrets, base, Some(cache_dir), allow_loopback)
    }

    fn build(secrets: SecretStore, api_base: String, cache_dir: Option<PathBuf>, allow_loopback_test_base: bool) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(MONID_CLIENT_HEADER)
            .build()
            .unwrap_or_default();
        Self {
            secrets,
            client,
            api_base: api_base.trim().trim_end_matches('/').to_string(),
            cache_dir: RwLock::new(cache_dir),
            memory_cache: RwLock::new(None),
            poll_interval_ms: MONID_DEFAULT_POLL_INTERVAL_MS,
            discovery_ttl_override: None,
            allow_loopback_test_base,
        }
    }

    pub fn with_poll_interval_ms(mut self, ms: u64) -> Self {
        self.poll_interval_ms = ms;
        self
    }

    pub fn with_discovery_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.discovery_ttl_override = Some(ttl_secs);
        self
    }

    pub fn set_cache_dir(&self, dir: PathBuf) {
        if let Ok(mut guard) = self.cache_dir.write() {
            *guard = Some(dir);
        }
        if let Ok(mut mem) = self.memory_cache.write() {
            *mem = None;
        }
    }

    pub fn api_base(&self) -> &str {
        &self.api_base
    }

    fn endpoint_trusted(&self) -> bool {
        is_official_origin("monid", &self.api_base)
            || (self.allow_loopback_test_base && is_loopback_url(&self.api_base))
    }

    fn ensure_trusted_endpoint(&self) -> Result<()> {
        if self.endpoint_trusted() {
            Ok(())
        } else {
            Err(anyhow!("untrusted_endpoint_blocked: Monid api_base is not the official HTTPS endpoint or an allowed loopback test stub"))
        }
    }

    fn resolved_cache_dir(&self) -> PathBuf {
        self.cache_dir
            .read()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(cache_root)
    }

    pub fn discovery_cache_path(&self) -> PathBuf {
        self.resolved_cache_dir().join("monid_discovery.json")
    }

    pub fn quota_cache_path(&self) -> PathBuf {
        self.resolved_cache_dir().join("monid_quota.json")
    }

    fn effective_ttl_secs(&self) -> u64 {
        self.discovery_ttl_override
            .unwrap_or_else(resolved_monid_discovery_ttl_secs)
    }

    fn is_fresh(&self, fetched_at_unix: u64) -> bool {
        let ttl = self.effective_ttl_secs();
        if ttl == 0 {
            return false;
        }
        now_unix_secs().saturating_sub(fetched_at_unix) < ttl
    }

    pub fn has_api_key_fast(&self) -> bool {
        self.secrets.has_fast(&["MONID_API_KEY"])
    }

    pub async fn has_api_key(&self) -> bool {
        self.secrets.get_monid_api_key().await.is_some()
    }

    async fn require_api_key(&self) -> Result<String> {
        self.secrets
            .get_monid_api_key()
            .await
            .ok_or_else(|| anyhow!("optional_unconfigured: MONID_API_KEY not configured"))
    }

    fn apply_headers(&self, req: reqwest::RequestBuilder, api_key: &str) -> reqwest::RequestBuilder {
        req.header("Authorization", format!("Bearer {}", api_key))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .header("X-Monid-Client", MONID_CLIENT_HEADER)
    }

    pub fn load_cached_snapshot_sync(&self) -> Option<MonidDiscoverySnapshot> {
        if let Ok(guard) = self.memory_cache.read() {
            if let Some(ref snap) = *guard {
                return Some(snap.clone());
            }
        }
        let path = self.discovery_cache_path();
        let raw = std::fs::read_to_string(&path).ok()?;
        let snap = serde_json::from_str::<MonidDiscoverySnapshot>(&raw).ok()?;
        if let Ok(mut guard) = self.memory_cache.write() {
            *guard = Some(snap.clone());
        }
        Some(snap)
    }

    fn update_discovery_cache<F>(&self, mutator: F)
    where
        F: FnOnce(&mut MonidDiscoverySnapshot),
    {
        let path = self.discovery_cache_path();
        let lock_path = self.resolved_cache_dir().join("monid_discovery.lock");
        let _guard = acquire_file_lock(&lock_path).ok();
        let mut snap = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<MonidDiscoverySnapshot>(&raw).ok())
            .or_else(|| {
                self.memory_cache
                    .read()
                    .ok()
                    .and_then(|g| g.clone())
            })
            .unwrap_or_default();
        mutator(&mut snap);
        if let Ok(mut guard) = self.memory_cache.write() {
            *guard = Some(snap.clone());
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&snap) {
            let _ = atomic_write_bytes(&path, &bytes);
        }
    }

    fn prune_quota_state(state: &mut MonidQuotaState, now: u64) {
        state.sft_calls.retain(|&ts| now.saturating_sub(ts) < 86_400);
        state
            .linkedin_calls
            .retain(|&ts| now.saturating_sub(ts) < 86_400);
        state.provider_cooldowns.retain(|_, until| *until > now);
        if let Some(until) = state.cooldown_until_unix {
            if until <= now {
                state.cooldown_until_unix = None;
                state.cooldown_reason = None;
            }
        }
    }

    pub fn sft_quota_status(&self) -> MonidQuotaStatus {
        let path = self.quota_cache_path();
        let lock_path = self.resolved_cache_dir().join("monid_quota.lock");
        let _guard = acquire_file_lock(&lock_path).ok();
        let now = now_unix_secs();
        let mut state = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<MonidQuotaState>(&raw).ok())
            .unwrap_or_default();
        Self::prune_quota_state(&mut state, now);

        let sft_hourly_used = state
            .sft_calls
            .iter()
            .filter(|&&ts| now.saturating_sub(ts) < 3_600)
            .count();
        let sft_daily_used = state.sft_calls.len();
        let linkedin_daily_used = state.linkedin_calls.len();
        let cooldown_until = state
            .cooldown_until_unix
            .into_iter()
            .chain(state.provider_cooldowns.get("sft").copied())
            .max();
        let cooldown_remaining_secs = cooldown_until
            .filter(|&u| u > now)
            .map(|u| u.saturating_sub(now));

        MonidQuotaStatus {
            sft_hourly_used,
            sft_hourly_limit: MONID_SFT_HOURLY_LIMIT,
            sft_daily_used,
            sft_daily_limit: MONID_SFT_DAILY_LIMIT,
            linkedin_daily_used,
            linkedin_daily_limit: MONID_SFT_LINKEDIN_DAILY_LIMIT,
            cooldown_remaining_secs,
        }
    }

    fn check_and_reserve_quota(&self, provider: &str, endpoint: &str) -> Result<()> {
        let provider_low = provider.trim().to_ascii_lowercase();
        let is_sft = provider_low == "sft";
        let path = self.quota_cache_path();
        let lock_path = self.resolved_cache_dir().join("monid_quota.lock");
        let _guard = acquire_file_lock(&lock_path)?;
        let now = now_unix_secs();

        let mut state = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<MonidQuotaState>(&raw).ok())
            .unwrap_or_default();
        Self::prune_quota_state(&mut state, now);

        let active_provider_cooldown = state
            .provider_cooldowns
            .get(&provider_low)
            .copied()
            .filter(|&u| u > now);
        let active_sft_cooldown = if is_sft {
            state.cooldown_until_unix.filter(|&u| u > now)
        } else {
            None
        };
        if let Some(until) = active_provider_cooldown.max(active_sft_cooldown) {
            let rem = until.saturating_sub(now);
            let reason = state
                .cooldown_reason
                .clone()
                .unwrap_or_else(|| format!("active 429 cooldown for provider '{}'", provider_low));
            return Err(MonidQuotaError {
                scope: format!("{}:cooldown", provider_low),
                limit: 0,
                current: 0,
                retry_after_secs: Some(rem),
                reason,
            }
            .into());
        }

        if !is_sft {
            return Ok(());
        }

        let is_linkedin = is_sft_linkedin_endpoint(endpoint);
        let linkedin_used = state.linkedin_calls.len();
        if is_linkedin && linkedin_used >= MONID_SFT_LINKEDIN_DAILY_LIMIT {
            return Err(MonidQuotaError {
                scope: "sft:linkedin_daily".to_string(),
                limit: MONID_SFT_LINKEDIN_DAILY_LIMIT,
                current: linkedin_used,
                retry_after_secs: None,
                reason: format!(
                    "shared /free/linkedin/* daily breaker reached ({}/{})",
                    linkedin_used, MONID_SFT_LINKEDIN_DAILY_LIMIT
                ),
            }
            .into());
        }

        let hourly_used = state
            .sft_calls
            .iter()
            .filter(|&&ts| now.saturating_sub(ts) < 3_600)
            .count();
        if hourly_used >= MONID_SFT_HOURLY_LIMIT {
            return Err(MonidQuotaError {
                scope: "sft:hourly".to_string(),
                limit: MONID_SFT_HOURLY_LIMIT,
                current: hourly_used,
                retry_after_secs: None,
                reason: format!(
                    "shared sft hourly breaker reached ({}/{})",
                    hourly_used, MONID_SFT_HOURLY_LIMIT
                ),
            }
            .into());
        }

        let daily_used = state.sft_calls.len();
        if daily_used >= MONID_SFT_DAILY_LIMIT {
            return Err(MonidQuotaError {
                scope: "sft:daily".to_string(),
                limit: MONID_SFT_DAILY_LIMIT,
                current: daily_used,
                retry_after_secs: None,
                reason: format!(
                    "shared sft daily breaker reached ({}/{})",
                    daily_used, MONID_SFT_DAILY_LIMIT
                ),
            }
            .into());
        }

        state.sft_calls.push(now);
        if is_linkedin {
            state.linkedin_calls.push(now);
        }
        let bytes = serde_json::to_vec_pretty(&state)?;
        atomic_write_bytes(&path, &bytes)?;
        Ok(())
    }

    fn record_429_cooldown(&self, provider: &str, retry_after_secs: Option<u64>) -> u64 {
        let provider_low = provider.trim().to_ascii_lowercase();
        let secs = retry_after_secs
            .unwrap_or(MONID_DEFAULT_429_COOLDOWN_SECS)
            .clamp(1, 86_400);
        let path = self.quota_cache_path();
        let lock_path = self.resolved_cache_dir().join("monid_quota.lock");
        let _guard = acquire_file_lock(&lock_path).ok();
        let now = now_unix_secs();
        let until = now.saturating_add(secs);

        let mut state = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<MonidQuotaState>(&raw).ok())
            .unwrap_or_default();
        Self::prune_quota_state(&mut state, now);

        let prev = state
            .provider_cooldowns
            .get(&provider_low)
            .copied()
            .unwrap_or(0);
        state
            .provider_cooldowns
            .insert(provider_low.clone(), prev.max(until));
        if provider_low == "sft" {
            let prev_sft = state.cooldown_until_unix.unwrap_or(0);
            state.cooldown_until_unix = Some(prev_sft.max(until));
            state.cooldown_reason = Some(format!(
                "HTTP 429 rate limited; cooldown persisted for {}s",
                secs
            ));
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&state) {
            let _ = atomic_write_bytes(&path, &bytes);
        }
        secs
    }

    pub async fn get_balance(&self) -> Result<MonidWalletBalance> {
        self.ensure_trusted_endpoint()?;
        let api_key = self.require_api_key().await?;
        let url = format!("{}/v1/wallet/balance", self.api_base);
        let resp = self
            .apply_headers(self.client.get(&url), &api_key)
            .send()
            .await
            .with_context(|| format!("Monid GET {} failed", url))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            let safe = self.secrets.redact(&text).await;
            return Err(anyhow!(
                "Monid GET /v1/wallet/balance HTTP {}: {}",
                status,
                safe.chars().take(240).collect::<String>()
            ));
        }
        let val: Value =
            serde_json::from_str(&text).context("invalid JSON from Monid /v1/wallet/balance")?;
        let balance_usd = val
            .pointer("/balance/value")
            .and_then(parse_json_f64)
            .or_else(|| val.get("balance").and_then(parse_json_f64))
            .ok_or_else(|| anyhow!("missing balance.value in Monid /v1/wallet/balance"))?;
        let held_usd = val
            .pointer("/held/value")
            .and_then(parse_json_f64)
            .or_else(|| val.get("held").and_then(parse_json_f64))
            .unwrap_or(0.0);
        let currency = val
            .pointer("/balance/currency")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("USD")
            .to_string();

        Ok(MonidWalletBalance {
            balance_usd,
            held_usd,
            currency,
        })
    }

    pub async fn discover(
        &self,
        query: &str,
        limit: Option<usize>,
        tags: Option<&[&str]>,
        force_refresh: bool,
    ) -> Result<Vec<MonidEndpointMeta>> {
        self.ensure_trusted_endpoint()?;
        let cache_key = discover_cache_key(query, limit, tags);
        if !force_refresh {
            if let Some(snap) = self.load_cached_snapshot_sync() {
                if let Some(entry) = snap.query_cache.get(&cache_key) {
                    if self.is_fresh(entry.fetched_at_unix) {
                        return Ok(entry.results.clone());
                    }
                }
            }
        }

        let api_key = self.require_api_key().await?;
        let url = format!("{}/v1/discover", self.api_base);
        let mut payload = serde_json::Map::new();
        payload.insert("query".to_string(), json!(query));
        if let Some(lim) = limit {
            payload.insert("limit".to_string(), json!(lim));
        }
        if let Some(t) = tags {
            let cleaned: Vec<&str> = t.iter().copied().map(str::trim).filter(|s| !s.is_empty()).collect();
            if !cleaned.is_empty() {
                payload.insert("tags".to_string(), json!(cleaned));
            }
        }

        let resp = self
            .apply_headers(self.client.post(&url), &api_key)
            .json(&Value::Object(payload))
            .send()
            .await
            .with_context(|| format!("Monid POST {} failed", url))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            let safe = self.secrets.redact(&text).await;
            return Err(anyhow!(
                "Monid POST /v1/discover HTTP {}: {}",
                status,
                safe.chars().take(240).collect::<String>()
            ));
        }

        let body: Value =
            serde_json::from_str(&text).context("invalid JSON from Monid /v1/discover")?;
        let now = now_unix_secs();
        let raw_arr = body
            .get("results")
            .and_then(|v| v.as_array())
            .or_else(|| body.get("endpoints").and_then(|v| v.as_array()))
            .or_else(|| body.as_array())
            .ok_or_else(|| anyhow!("Monid /v1/discover response missing results array"))?;

        let mut results = Vec::with_capacity(raw_arr.len());
        for entry in raw_arr {
            if let Some((meta, _schema)) = parse_endpoint_meta(entry, now) {
                results.push(meta);
            }
        }

        let results_clone = results.clone();
        self.update_discovery_cache(|snap| {
            snap.fetched_at_unix = now;
            snap.fetched_at = now_rfc3339();
            snap.query_cache.insert(
                cache_key,
                MonidDiscoverCacheEntry {
                    fetched_at_unix: now,
                    results: results_clone.clone(),
                },
            );
            for item in &results_clone {
                let k = endpoint_cache_key(&item.provider, &item.endpoint);
                if let Some(existing) = snap.endpoints.iter_mut().find(|e| {
                    endpoint_cache_key(&e.provider, &e.endpoint) == k
                }) {
                    *existing = item.clone();
                } else {
                    snap.endpoints.push(item.clone());
                }
            }
        });

        Ok(results)
    }

    async fn inspect_endpoint_with_schema(
        &self,
        provider: &str,
        endpoint: &str,
    ) -> Result<(MonidEndpointMeta, Option<Value>)> {
        self.ensure_trusted_endpoint()?;
        let api_key = self.require_api_key().await?;
        let ep = normalize_endpoint(endpoint);
        let url = format!("{}/v1/inspect", self.api_base);
        let payload = json!({
            "provider": provider.trim(),
            "endpoint": ep,
        });

        let resp = self
            .apply_headers(self.client.post(&url), &api_key)
            .json(&payload)
            .send()
            .await
            .with_context(|| format!("Monid POST {} failed", url))?;
        let status = resp.status().as_u16();
        let retry_after = parse_retry_after_header(resp.headers().get(reqwest::header::RETRY_AFTER));
        let text = resp.text().await.unwrap_or_default();

        if status == 429 {
            let secs = self.record_429_cooldown(provider, retry_after);
            return Err(MonidQuotaError {
                scope: format!("{}:http_429", provider.trim().to_ascii_lowercase()),
                limit: 0,
                current: 0,
                retry_after_secs: Some(secs),
                reason: format!("HTTP 429 on POST /v1/inspect; cooldown {}s persisted", secs),
            }
            .into());
        }
        if !(200..300).contains(&status) {
            let safe = self.secrets.redact(&text).await;
            return Err(anyhow!(
                "Monid POST /v1/inspect ({} {}) HTTP {}: {}",
                provider,
                ep,
                status,
                safe.chars().take(240).collect::<String>()
            ));
        }

        let body: Value =
            serde_json::from_str(&text).context("invalid JSON from Monid /v1/inspect")?;
        let target = if body.get("provider").is_some() || body.get("endpoint").is_some() {
            &body
        } else {
            body.get("data")
                .or_else(|| body.get("result"))
                .unwrap_or(&body)
        };

        let now = now_unix_secs();
        let (mut meta, schema) = parse_endpoint_meta(target, now).ok_or_else(|| {
            anyhow!(
                "Monid /v1/inspect returned invalid endpoint metadata for {} {}",
                provider,
                ep
            )
        })?;
        if meta.provider.is_empty() {
            meta.provider = provider.trim().to_string();
        }
        if meta.endpoint.is_empty() || meta.endpoint == "/" {
            meta.endpoint = ep.clone();
        }
        if meta.method.is_empty() {
            meta.method = "POST".to_string();
        }
        if meta.input_location.is_empty() {
            meta.input_location = if meta.method.eq_ignore_ascii_case("GET") {
                "queryParams".to_string()
            } else {
                "body".to_string()
            };
        }

        let cache_key = endpoint_cache_key(&meta.provider, &meta.endpoint);
        let meta_clone = meta.clone();
        let schema_clone = schema.clone();
        self.update_discovery_cache(|snap| {
            snap.inspected.insert(cache_key.clone(), meta_clone);
            if let Some(s) = schema_clone {
                snap.input_schemas.insert(cache_key, s);
            }
        });

        Ok((meta, schema))
    }

    pub async fn inspect_endpoint(&self, provider: &str, endpoint: &str) -> Result<MonidEndpointMeta> {
        let (meta, _) = self.inspect_endpoint_with_schema(provider, endpoint).await?;
        Ok(meta)
    }

    fn cached_input_schema(&self, provider: &str, endpoint: &str) -> Option<Value> {
        let key = endpoint_cache_key(provider, endpoint);
        self.load_cached_snapshot_sync()
            .and_then(|s| s.input_schemas.get(&key).cloned())
    }

    fn enforce_execution_policy(
        meta: &MonidEndpointMeta,
        policy: &MonidExecutionPolicy,
    ) -> Result<()> {
        if !policy.allow_paid && !meta.is_strictly_free() {
            let reason = if !meta
                .tags
                .iter()
                .any(|t| t.trim().eq_ignore_ascii_case("free"))
            {
                "endpoint missing required 'free' tag".to_string()
            } else if !meta.price_usd.is_finite() {
                "endpoint price is unknown or non-finite".to_string()
            } else {
                format!("endpoint is paid (price_usd=${:.4})", meta.price_usd)
            };
            return Err(MonidPaidGateError {
                provider: meta.provider.clone(),
                endpoint: meta.endpoint.clone(),
                price_usd: meta.price_usd,
                reason,
            }
            .into());
        }

        if policy.allow_paid
            && (!meta.price_usd.is_finite()
                || meta.price_usd < 0.0
                || !policy.max_usd.is_finite()
                || policy.max_usd < 0.0
                || meta.price_usd > policy.max_usd)
        {
            return Err(MonidBudgetExceededError {
                provider: meta.provider.clone(),
                endpoint: meta.endpoint.clone(),
                price_usd: meta.price_usd,
                max_usd: policy.max_usd,
            }
            .into());
        }

        Ok(())
    }

    pub async fn run_endpoint(
        &self,
        provider: &str,
        endpoint: &str,
        input: Value,
        policy: &MonidExecutionPolicy,
    ) -> Result<Value> {
        // Fail-closed: ALWAYS inspect/verify MonidEndpointMeta BEFORE POST /v1/run.
        self.ensure_trusted_endpoint()?;
        let meta = self.inspect_endpoint(provider, endpoint).await?;
        self.run_endpoint_with_verified_meta(&meta, input, policy)
            .await
    }

    async fn run_endpoint_with_verified_meta(
        &self,
        meta: &MonidEndpointMeta,
        input: Value,
        policy: &MonidExecutionPolicy,
    ) -> Result<Value> {
        self.ensure_trusted_endpoint()?;
        // 1. Fail-closed free lock & budget gate BEFORE POST /v1/run
        Self::enforce_execution_policy(meta, policy)?;

        // 2. Shared `sft` sliding-window & 429 cooldown breaker BEFORE reservation.
        self.check_and_reserve_quota(&meta.provider, &meta.endpoint)?;

        let api_key = self.require_api_key().await?;
        let run_url = format!("{}/v1/run", self.api_base);
        let mut req_obj = serde_json::Map::new();
        req_obj.insert("provider".to_string(), json!(meta.provider));
        req_obj.insert("endpoint".to_string(), json!(meta.endpoint));
        if let Some(wrapped) = wrap_run_input(input, &meta.input_location, &meta.method) {
            req_obj.insert("input".to_string(), wrapped);
        }

        // 3. Reserve positive micro-USD estimate only after config/quota gates passed, and
        // commit immediately before the paid POST /v1/run is initiated. Missing/NaN/non-positive
        // prices fail closed with zero executed ledger rows.
        let cost_permit = if !meta.is_strictly_free() {
            crate::usage_ledger::reserve_current_paid_call(
                &format!("monid:{}:{}", meta.provider, meta.endpoint),
                Some(meta.price_usd),
            )?
        } else {
            None
        };
        let request = self
            .apply_headers(self.client.post(&run_url), &api_key)
            .json(&Value::Object(req_obj));
        if let Some(permit) = cost_permit {
            permit.commit();
        }

        let resp = request
            .send()
            .await
            .with_context(|| {
                format!(
                    "Monid POST /v1/run ({} {}) request failed",
                    meta.provider, meta.endpoint
                )
            })?;

        let status_code = resp.status().as_u16();
        let retry_after = parse_retry_after_header(resp.headers().get(reqwest::header::RETRY_AFTER));
        let raw_text = resp.text().await.unwrap_or_default();

        // Monid's search endpoints encode a valid empty result as 404 + "Nothing was found".
        // Convert that response to an empty result before generic HTTP fault handling.
        if status_code == 404
            && meta.endpoint.to_ascii_lowercase().contains("search")
            && is_monid_empty_not_found(Some(status_code), &raw_text)
        {
            return Ok(json!({
                "results": [],
                "empty_classification": "nothing_was_found_404"
            }));
        }

        if status_code == 429 {
            let secs = self.record_429_cooldown(&meta.provider, retry_after);
            return Err(MonidQuotaError {
                scope: format!("{}:http_429", meta.provider.to_ascii_lowercase()),
                limit: 0,
                current: 0,
                retry_after_secs: Some(secs),
                reason: format!("HTTP 429 on POST /v1/run; cooldown {}s persisted", secs),
            }
            .into());
        }

        let parsed_opt = serde_json::from_str::<Value>(&raw_text).ok();
        let mut current_run = if let Some(val) = parsed_opt {
            let has_run_id = val
                .get("runId")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            let has_status = val
                .get("status")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            // Accept non-2xx JSON when it carries runId & status
            if (200..300).contains(&status_code) || (has_run_id && has_status) {
                val
            } else {
                let safe = self.secrets.redact(&raw_text).await;
                return Err(anyhow!(
                    "Monid POST /v1/run ({} {}) HTTP {}: {}",
                    meta.provider,
                    meta.endpoint,
                    status_code,
                    safe.chars().take(280).collect::<String>()
                ));
            }
        } else {
            let safe = self.secrets.redact(&raw_text).await;
            return Err(anyhow!(
                "Monid POST /v1/run ({} {}) non-JSON HTTP {}: {}",
                meta.provider,
                meta.endpoint,
                status_code,
                safe.chars().take(280).collect::<String>()
            ));
        };

        let run_id = current_run
            .get("runId")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);

        let initial_status = current_run
            .get("status")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("")
            .to_string();

        // Immediate terminal response from POST /v1/run if payload already included
        if initial_status == "COMPLETED"
            && (current_run.get("providerResponse").is_some() || current_run.get("output").is_some())
        {
            return self
                .finalize_completed_run(&meta.provider, &meta.endpoint, run_id.as_deref().unwrap_or(""), &current_run)
                .await;
        }
        if matches!(
            initial_status.as_str(),
            "FAILED" | "BLOCKED" | "STOPPED" | "TIMED_OUT"
        ) {
            return self
                .finalize_failed_run(
                    &meta.provider,
                    &meta.endpoint,
                    run_id.as_deref().unwrap_or(""),
                    &initial_status,
                    &current_run,
                )
                .await;
        }

        let run_id = run_id.ok_or_else(|| {
            anyhow!(
                "Monid POST /v1/run ({} {}) missing runId",
                meta.provider,
                meta.endpoint
            )
        })?;

        let poll_url = format!(
            "{}/v1/runs/{}",
            self.api_base,
            encode_path_segment(&run_id)
        );
        let mut delay_ms = self.poll_interval_ms;
        let max_delay_ms = if self.poll_interval_ms <= 50 { 50 } else { 3000 };

        for attempt in 0..MONID_MAX_POLL_ATTEMPTS {
            if attempt > 0 || initial_status != "COMPLETED" {
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    delay_ms = ((delay_ms.saturating_mul(3)) / 2).max(1).min(max_delay_ms);
                } else {
                    tokio::task::yield_now().await;
                }
            }

            let poll_resp = self
                .apply_headers(self.client.get(&poll_url), &api_key)
                .send()
                .await
                .with_context(|| format!("Monid GET {} failed", poll_url))?;

            let p_status = poll_resp.status().as_u16();
            let p_retry_after =
                parse_retry_after_header(poll_resp.headers().get(reqwest::header::RETRY_AFTER));
            let p_text = poll_resp.text().await.unwrap_or_default();

            if p_status == 429 {
                let secs = self.record_429_cooldown(&meta.provider, p_retry_after);
                return Err(MonidQuotaError {
                    scope: format!("{}:http_429", meta.provider.to_ascii_lowercase()),
                    limit: 0,
                    current: 0,
                    retry_after_secs: Some(secs),
                    reason: format!(
                        "HTTP 429 polling run {}; cooldown {}s persisted",
                        run_id, secs
                    ),
                }
                .into());
            }

            let poll_val = serde_json::from_str::<Value>(&p_text).ok();
            let Some(val) = poll_val else {
                let safe = self.secrets.redact(&p_text).await;
                return Err(anyhow!(
                    "Monid GET /v1/runs/{} non-JSON HTTP {}: {}",
                    run_id,
                    p_status,
                    safe.chars().take(240).collect::<String>()
                ));
            };

            let run_status = val
                .get("status")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            let has_run_id = val
                .get("runId")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            if !(200..300).contains(&p_status)
                && !is_terminal_run_status(&run_status)
                && !(has_run_id && !run_status.is_empty())
            {
                let safe = self.secrets.redact(&p_text).await;
                return Err(anyhow!(
                    "Monid GET /v1/runs/{} HTTP {}: {}",
                    run_id,
                    p_status,
                    safe.chars().take(240).collect::<String>()
                ));
            }

            current_run = val;
            if run_status == "COMPLETED" {
                return self
                    .finalize_completed_run(&meta.provider, &meta.endpoint, &run_id, &current_run)
                    .await;
            }
            if matches!(
                run_status.as_str(),
                "FAILED" | "BLOCKED" | "STOPPED" | "TIMED_OUT"
            ) {
                return self
                    .finalize_failed_run(
                        &meta.provider,
                        &meta.endpoint,
                        &run_id,
                        &run_status,
                        &current_run,
                    )
                    .await;
            }
        }

        let last_status = current_run
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN");
        Err(anyhow!(
            "Monid run {} ({} {}) timed out polling after {} attempts (last_status={})",
            run_id,
            meta.provider,
            meta.endpoint,
            MONID_MAX_POLL_ATTEMPTS,
            last_status
        ))
    }

    async fn finalize_completed_run(
        &self,
        provider: &str,
        endpoint: &str,
        run_id: &str,
        run_obj: &Value,
    ) -> Result<Value> {
        if let Some(http_status) = run_obj
            .pointer("/providerResponse/httpStatus")
            .and_then(|v| v.as_u64())
        {
            if http_status == 429 {
                let secs = self.record_429_cooldown(provider, None);
                return Err(MonidQuotaError {
                    scope: format!("{}:provider_http_429", provider.to_ascii_lowercase()),
                    limit: 0,
                    current: 0,
                    retry_after_secs: Some(secs),
                    reason: format!(
                        "providerResponse.httpStatus=429 for run {}; cooldown {}s persisted",
                        run_id, secs
                    ),
                }
                .into());
            }
            if http_status >= 400 {
                let detail = self.secrets.redact(&extract_run_error_text(run_obj)).await;
                return Err(anyhow!(
                    "Monid run {} ({} {}) failed with providerResponse.httpStatus={}: {}",
                    run_id,
                    provider,
                    endpoint,
                    http_status,
                    detail
                ));
            }
        }
        Ok(extract_run_output(run_obj))
    }

    async fn finalize_failed_run(
        &self,
        provider: &str,
        endpoint: &str,
        run_id: &str,
        status: &str,
        run_obj: &Value,
    ) -> Result<Value> {
        if let Some(http_status) = run_obj
            .pointer("/providerResponse/httpStatus")
            .and_then(|v| v.as_u64())
        {
            if http_status == 429 {
                let secs = self.record_429_cooldown(provider, None);
                return Err(MonidQuotaError {
                    scope: format!("{}:provider_http_429", provider.to_ascii_lowercase()),
                    limit: 0,
                    current: 0,
                    retry_after_secs: Some(secs),
                    reason: format!(
                        "run {} status={} (httpStatus=429); cooldown {}s persisted",
                        run_id, status, secs
                    ),
                }
                .into());
            }
        }
        let detail = self.secrets.redact(&extract_run_error_text(run_obj)).await;
        Err(anyhow!(
            "Monid run {} ({} {}) ended with status={}: {}",
            run_id,
            provider,
            endpoint,
            status,
            detail
        ))
    }

    /// Stage 1.5 open() fallback using Monid `tinyfish /free/fetch` (`allow_paid=false` by default).
    pub async fn tinyfish_fetch(
        &self,
        url: &str,
        line_range: Option<(usize, usize)>,
        policy: &MonidExecutionPolicy,
    ) -> Result<OpenResponse> {
        let output = self
            .run_endpoint(
                "tinyfish",
                "/free/fetch",
                json!({
                    "urls": [url],
                    "format": "markdown"
                }),
                policy,
            )
            .await?;

        parse_tinyfish_fetch_response_for_endpoint(url, "/free/fetch", &output, line_range, false)
    }

    pub async fn tinyfish_fetch_free(
        &self,
        url: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        self.tinyfish_fetch(url, line_range, &MonidExecutionPolicy::default())
            .await
    }

    /// Stage 1.5 paid fallback using Monid `tinyfish /fetch` ONLY when `policy.allow_paid` is true.
    /// Rejects fail-closed with `MonidPaidGateError` / `MonidBudgetExceededError` and never calls
    /// `/v1/run` when unauthorized or exceeding `policy.max_usd`.
    pub async fn tinyfish_fetch_paid(
        &self,
        url: &str,
        line_range: Option<(usize, usize)>,
        policy: &MonidExecutionPolicy,
    ) -> Result<OpenResponse> {
        if !policy.allow_paid {
            return Err(MonidPaidGateError {
                provider: "tinyfish".to_string(),
                endpoint: "/fetch".to_string(),
                price_usd: f64::NAN,
                reason: "paid tinyfish /fetch requires --allow-paid-monid".to_string(),
            }
            .into());
        }
        let (meta, schema) = self.inspect_endpoint_with_schema("tinyfish", "/fetch").await?;
        let mut input = build_input_from_schema(
            schema.as_ref(),
            &[
                ("urls", json!([url])),
                ("url", json!(url)),
                ("format", json!("markdown")),
            ],
            "urls",
            json!([url]),
        );
        if let Some(obj) = input.as_object_mut() {
            obj.entry("format".to_string())
                .or_insert_with(|| json!("markdown"));
        }
        let output = self
            .run_endpoint_with_verified_meta(&meta, input, policy)
            .await?;

        parse_tinyfish_fetch_response_for_endpoint(url, "/fetch", &output, line_range, true)
    }

    /// Opens an explicit `monid:<provider>:<endpoint>[?k=v...]` locator with fail-closed paid & budget gates.
    pub async fn open_explicit_endpoint(
        &self,
        provider: &str,
        raw_endpoint: &str,
        line_range: Option<(usize, usize)>,
        policy: &MonidExecutionPolicy,
    ) -> Result<OpenResponse> {
        let (ep_path, query_opt) = match raw_endpoint.trim().split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (raw_endpoint.trim(), None),
        };
        let ep = normalize_endpoint(ep_path);
        if ep.is_empty() || ep == "/" {
            return Err(anyhow!(
                "invalid explicit Monid endpoint '{}'",
                raw_endpoint.trim()
            ));
        }
        let (meta, schema) = self.inspect_endpoint_with_schema(provider, &ep).await?;
        let input = if let Some(q) = query_opt.filter(|s| !s.trim().is_empty()) {
            let mut map = serde_json::Map::new();
            for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                map.insert(k.into_owned(), json!(v.into_owned()));
            }
            if let Some(props) = schema
                .as_ref()
                .and_then(|s| s.get("properties"))
                .and_then(|v| v.as_object())
            {
                if props.contains_key("urls") && !props.contains_key("url") {
                    if let Some(single_url) = map.remove("url") {
                        map.insert("urls".to_string(), json!([single_url]));
                    }
                }
            }
            Value::Object(map)
        } else {
            json!({})
        };

        let output = self
            .run_endpoint_with_verified_meta(&meta, input, policy)
            .await?;
        let source = format!("monid:{}:{}", meta.provider, meta.endpoint);
        let rendered = render_generic_markdown(&source, &output);
        let (sliced, range, total_lines, read_depth) = slice_lines(&rendered, line_range, 160);
        Ok(OpenResponse {
            locator: source.clone(),
            canonical_key: canonicalize_locator(&source),
            source,
            title: format!("{} {}", meta.provider, meta.endpoint),
            tier: EvidenceTier::Primary,
            read_depth,
            line_range: Some(range),
            total_lines,
            content: sliced,
            vault_zone: None,
            vault_status: None,
            wikilinks: Vec::new(),
            backlinks: Vec::new(),
            extracted_leads: Vec::new(),
            metadata: json!({
                "provider": format!("monid:{}", meta.provider),
                "endpoint": meta.endpoint,
                "price_usd": meta.price_usd,
                "allow_paid_monid": policy.allow_paid,
            }),
            published_at: None,
            updated_at: None,
            observed_at: now_rfc3339(),
            ..Default::default()

        })
    }

    pub async fn probe_doctor_channels(&self, live: bool) -> Vec<ChannelHealth> {
        let effective_profile = self
            .secrets
            .profile_override()
            .unwrap_or_else(crate::profile::load_profile);
        let isolated = effective_profile.is_isolated()
            || crate::profile::resolved_obsidian_isolation_enabled();
        // Isolated profiles must never probe personal wallet balances, even when a live flag is
        // supplied by a caller that bypassed the doctor layer gate.
        let live = live && !isolated;
        let search_channels: [(&str, &str, &str); 7] = [
            ("monid:x", "sft", "/free/x/search"),
            ("monid:reddit", "sft", "/free/reddit/search"),
            ("monid:youtube", "sft", "/free/youtube/search"),
            ("monid:tiktok", "sft", "/free/tiktok/search"),
            ("monid:instagram", "sft", "/free/instagram/posts"),
            ("monid:linkedin", "sft", "/free/linkedin/search"),
            ("monid:tinyfish_search", "tinyfish", "/free/search"),
        ];
        let ep_base = self.api_base.clone();

        if !self.has_api_key().await {
            let mut out: Vec<ChannelHealth> = search_channels
                .iter()
                .map(|(id, _, _)| ChannelHealth {
                    id: (*id).to_string(),
                    category: "primary_source".to_string(),
                    status: HealthStatus::OptionalUnconfigured,
                    latency_ms: None,
                    endpoint: Some(ep_base.clone()),
                    models: vec![],
                    detail: "optional_unconfigured: set MONID_API_KEY to enable free-tier Monid search".to_string(),
                })
                .collect();
            out.push(ChannelHealth {
                id: "monid:tinyfish_fetch".to_string(),
                category: "open_fallback".to_string(),
                status: HealthStatus::OptionalUnconfigured,
                latency_ms: None,
                endpoint: Some(ep_base),
                models: vec![],
                detail: "optional_unconfigured: open() fallback only; excluded from query fan-out (set MONID_API_KEY)".to_string(),
            });
            return out;
        }

        let quota = self.sft_quota_status();
        let quota_str = format_sft_quota_summary(&quota);

        if !live {
            let snap = self.load_cached_snapshot_sync();
            let mut out = Vec::with_capacity(8);
            for (id, provider, endpoint) in search_channels {
                let (status, meta_note) =
                    evaluate_monid_channel_offline(provider, endpoint, &quota, snap.as_ref());
                let detail = if meta_note.is_empty() {
                    format!(
                        "MONID_API_KEY resolved in memory (pass --live to probe balance & discovery); {}",
                        quota_str
                    )
                } else {
                    format!("{}; {}", meta_note, quota_str)
                };
                out.push(ChannelHealth {
                    id: id.to_string(),
                    category: "primary_source".to_string(),
                    status,
                    latency_ms: None,
                    endpoint: Some(ep_base.clone()),
                    models: vec![format!("{}:{}", provider, endpoint)],
                    detail,
                });
            }
            out.push(ChannelHealth {
                id: "monid:tinyfish_fetch".to_string(),
                category: "open_fallback".to_string(),
                status: HealthStatus::Ok,
                latency_ms: None,
                endpoint: Some(ep_base),
                models: vec!["tinyfish:/free/fetch".to_string()],
                detail: format!(
                    "MONID_API_KEY resolved; open() fallback only; excluded from query fan-out (pass --live to probe); {}",
                    quota_str
                ),
            });
            return out;
        }

        if !self.endpoint_trusted() {
            return search_channels
                .iter()
                .map(|(id, _, _)| ChannelHealth {
                    id: (*id).to_string(),
                    category: "primary_source".to_string(),
                    status: HealthStatus::UpstreamError,
                    latency_ms: None,
                    endpoint: None,
                    models: vec![],
                    detail: "untrusted_endpoint_blocked: doctor refused non-official Monid base".to_string(),
                })
                .chain(std::iter::once(ChannelHealth {
                    id: "monid:tinyfish_fetch".to_string(),
                    category: "open_fallback".to_string(),
                    status: HealthStatus::UpstreamError,
                    latency_ms: None,
                    endpoint: None,
                    models: vec![],
                    detail: "untrusted_endpoint_blocked: doctor refused non-official Monid base".to_string(),
                }))
                .collect();
        }

        let quota_cache_dir = self
            .cache_dir
            .read()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| {
                crate::profile::resolved_quota_cache_dir_for_profile(&effective_profile)
            });
        let probe_now = crate::quota_ledger::quota_now_unix_secs();
        let cached_balance = crate::quota_ledger::cached_probe_reuse(
            &quota_cache_dir,
            "monid",
            probe_now,
        );
        let t0 = Instant::now();
        let mut claimed_attempt: Option<u64> = None;
        let (bal_res, disc_res) = match cached_balance {
            Some(Ok(entry)) if entry.balance_usd.is_some() => {
                let bal_res = Ok(MonidWalletBalance {
                    balance_usd: entry.balance_usd.unwrap_or(0.0),
                    held_usd: entry.held_usd.unwrap_or(0.0),
                    currency: "USD".to_string(),
                });
                let disc_res = self.discover("search", Some(50), None, true).await;
                (bal_res, disc_res)
            }
            Some(Err(code)) => {
                let bal_res: std::result::Result<MonidWalletBalance, anyhow::Error> =
                    Err(anyhow!("cached_probe_error={}", code));
                let disc_res = self.discover("search", Some(50), None, true).await;
                (bal_res, disc_res)
            }
            Some(Ok(_)) => {
                // An incomplete placeholder slot is already claimed by another refresh/probe.
                // Do not issue a duplicate wallet or discovery request.
                let bal_res: std::result::Result<MonidWalletBalance, anyhow::Error> =
                    Err(anyhow!("cached_probe_pending"));
                let disc_res: std::result::Result<Vec<MonidEndpointMeta>, anyhow::Error> =
                    Err(anyhow!("cached_probe_pending"));
                (bal_res, disc_res)
            }
            None => match crate::quota_ledger::claim_probe_slot(
                &quota_cache_dir,
                "monid",
                probe_now,
                60,
            ) {
                Ok(crate::quota_ledger::ProbeClaim::Claimed(attempt_ts,_lease)) => {
                    claimed_attempt = Some(attempt_ts);
                    tokio::join!(
                        self.get_balance(),
                        self.discover("search", Some(50), None, true)
                    )
                }
                Ok(crate::quota_ledger::ProbeClaim::Fresh) => {
                    let bal_res: std::result::Result<MonidWalletBalance, anyhow::Error> =
                        Err(anyhow!("cached_probe_fresh_without_balance"));
                    let disc_res: std::result::Result<Vec<MonidEndpointMeta>, anyhow::Error> =
                        Err(anyhow!("cached_probe_fresh_without_balance"));
                    (bal_res, disc_res)
                }
                Ok(crate::quota_ledger::ProbeClaim::Cooling) => {
                    let bal_res: std::result::Result<MonidWalletBalance, anyhow::Error> =
                        Err(anyhow!("cached_probe_cooldown"));
                    let disc_res: std::result::Result<Vec<MonidEndpointMeta>, anyhow::Error> =
                        Err(anyhow!("cached_probe_cooldown"));
                    (bal_res, disc_res)
                }
                Err(_) => {
                    // No cooldown slot was acquired: preserve and propagate the cache failure
                    // instead of falling back to a direct Monid wallet probe.
                    return search_channels
                        .iter()
                        .map(|(id, _, _)| ChannelHealth {
                            id: (*id).to_string(),
                            category: "primary_source".to_string(),
                            status: HealthStatus::UpstreamError,
                            latency_ms: Some(0),
                            endpoint: Some(ep_base.clone()),
                            models: vec![],
                            detail: "cache_persistence_failed: quota cache/cooldown slot unavailable; no Monid wallet request issued".to_string(),
                        })
                        .chain(std::iter::once(ChannelHealth {
                            id: "monid:tinyfish_fetch".to_string(),
                            category: "open_fallback".to_string(),
                            status: HealthStatus::UpstreamError,
                            latency_ms: Some(0),
                            endpoint: Some(ep_base.clone()),
                            models: vec![],
                            detail: "cache_persistence_failed: quota cache/cooldown slot unavailable; no Monid wallet request issued".to_string(),
                        }))
                        .collect();
                }
            },
        };
        if let Some(attempt_ts) = claimed_attempt {
            if let Ok(bal) = &bal_res {
                let mut entry = crate::quota_ledger::QuotaEntry::empty(
                    "monid",
                    crate::quota_ledger::SOURCE_OFFICIAL_API,
                    probe_now,
                );
                entry.balance_usd = Some(bal.balance_usd);
                entry.held_usd = Some(bal.held_usd);
                let _ = crate::quota_ledger::record_probe_success(
                    &quota_cache_dir,
                    "monid",
                    attempt_ts,
                    probe_now,
                    300,
                    60,
                    entry,
                );
            }
        }
        let elapsed = Some(t0.elapsed().as_millis() as u64);
        let quota = self.sft_quota_status();
        let quota_str = format_sft_quota_summary(&quota);

        let bal_err = bal_res.as_ref().err().map(|e| e.to_string());
        let disc_err = disc_res.as_ref().err().map(|e| e.to_string());
        let is_auth_err = |msg: &str| {
            msg.contains("HTTP 401")
                || msg.contains("HTTP 403")
                || msg.to_ascii_lowercase().contains("unauthorized")
        };

        if bal_err.as_deref().is_some_and(is_auth_err)
            || disc_err.as_deref().is_some_and(is_auth_err)
        {
            let err_msg = bal_err
                .or(disc_err)
                .unwrap_or_else(|| "authentication fault".to_string());
            let safe_err = self.secrets.redact(&err_msg).await;
            let mut out: Vec<ChannelHealth> = search_channels
                .iter()
                .map(|(id, _, _)| ChannelHealth {
                    id: (*id).to_string(),
                    category: "primary_source".to_string(),
                    status: HealthStatus::LocalOrAuthFault,
                    latency_ms: elapsed,
                    endpoint: Some(ep_base.clone()),
                    models: vec![],
                    detail: format!("{}; {}", safe_err, quota_str),
                })
                .collect();
            out.push(ChannelHealth {
                id: "monid:tinyfish_fetch".to_string(),
                category: "open_fallback".to_string(),
                status: HealthStatus::LocalOrAuthFault,
                latency_ms: elapsed,
                endpoint: Some(ep_base),
                models: vec![],
                detail: format!(
                    "open() fallback only; excluded from query fan-out ({}; {})",
                    safe_err, quota_str
                ),
            });
            return out;
        }

        if let (Err(be), Err(de)) = (&bal_res, &disc_res) {
            let safe_err = self
                .secrets
                .redact(&format!("balance={}, discover={}", be, de))
                .await;
            let mut out: Vec<ChannelHealth> = search_channels
                .iter()
                .map(|(id, _, _)| ChannelHealth {
                    id: (*id).to_string(),
                    category: "primary_source".to_string(),
                    status: HealthStatus::UpstreamError,
                    latency_ms: elapsed,
                    endpoint: Some(ep_base.clone()),
                    models: vec![],
                    detail: format!("{}; {}", safe_err, quota_str),
                })
                .collect();
            out.push(ChannelHealth {
                id: "monid:tinyfish_fetch".to_string(),
                category: "open_fallback".to_string(),
                status: HealthStatus::UpstreamError,
                latency_ms: elapsed,
                endpoint: Some(ep_base),
                models: vec![],
                detail: format!(
                    "open() fallback only; excluded from query fan-out ({}; {})",
                    safe_err, quota_str
                ),
            });
            return out;
        }

        let balance_summary = match &bal_res {
            Ok(b) => format!(
                "balance=${:.4} {} (held=${:.4})",
                b.balance_usd, b.currency, b.held_usd
            ),
            Err(e) => format!("balance_err={}", e),
        };
        let discovered = disc_res.as_ref().ok();
        let partial_err = disc_res.as_ref().err().or(bal_res.as_ref().err());

        let mut out = Vec::with_capacity(8);
        for (id, provider, endpoint) in search_channels {
            let (mut status, ep_note) =
                evaluate_monid_channel_live(provider, endpoint, &quota, discovered.map(Vec::as_slice));
            if partial_err.is_some() && status == HealthStatus::Ok {
                status = HealthStatus::Degraded;
            }
            let detail = match partial_err {
                Some(e) => format!(
                    "{}; {}; {}; probe_warning={}",
                    balance_summary, quota_str, ep_note, e
                ),
                None => format!("{}; {}; {}", balance_summary, quota_str, ep_note),
            };
            let safe_detail = self.secrets.redact(&detail).await;
            out.push(ChannelHealth {
                id: id.to_string(),
                category: "primary_source".to_string(),
                status,
                latency_ms: elapsed,
                endpoint: Some(ep_base.clone()),
                models: vec![format!("{}:{}", provider, endpoint)],
                detail: safe_detail,
            });
        }

        let (mut fetch_status, fetch_note) = evaluate_monid_channel_live(
            "tinyfish",
            "/free/fetch",
            &quota,
            discovered.map(Vec::as_slice),
        );
        if partial_err.is_some() && fetch_status == HealthStatus::Ok {
            fetch_status = HealthStatus::Degraded;
        }
        let fetch_detail = format!(
            "open() fallback only; excluded from query fan-out; {}; {}; {}",
            balance_summary, quota_str, fetch_note
        );
        out.push(ChannelHealth {
            id: "monid:tinyfish_fetch".to_string(),
            category: "open_fallback".to_string(),
            status: fetch_status,
            latency_ms: elapsed,
            endpoint: Some(ep_base),
            models: vec!["tinyfish:/free/fetch".to_string()],
            detail: self.secrets.redact(&fetch_detail).await,
        });
        out
    }
}

fn format_sft_quota_summary(q: &MonidQuotaStatus) -> String {
    match q.cooldown_remaining_secs {
        Some(secs) => format!(
            "sft_quota={}/{}h {}/{}d linkedin={}/{}d cooldown={}s",
            q.sft_hourly_used,
            q.sft_hourly_limit,
            q.sft_daily_used,
            q.sft_daily_limit,
            q.linkedin_daily_used,
            q.linkedin_daily_limit,
            secs
        ),
        None => format!(
            "sft_quota={}/{}h {}/{}d linkedin={}/{}d",
            q.sft_hourly_used,
            q.sft_hourly_limit,
            q.sft_daily_used,
            q.sft_daily_limit,
            q.linkedin_daily_used,
            q.linkedin_daily_limit
        ),
    }
}

fn evaluate_monid_channel_offline(
    provider: &str,
    endpoint: &str,
    quota: &MonidQuotaStatus,
    snap: Option<&MonidDiscoverySnapshot>,
) -> (HealthStatus, String) {
    if let Some(st) = quota_degraded_reason(provider, endpoint, quota) {
        return (HealthStatus::Degraded, st);
    }
    if let Some(s) = snap {
        let key = endpoint_cache_key(provider, endpoint);
        if let Some(meta) = s
            .endpoints
            .iter()
            .chain(s.inspected.values())
            .find(|m| endpoint_cache_key(&m.provider, &m.endpoint) == key)
        {
            return evaluate_endpoint_meta_health(meta);
        }
    }
    (HealthStatus::Ok, String::new())
}

fn evaluate_monid_channel_live(
    provider: &str,
    endpoint: &str,
    quota: &MonidQuotaStatus,
    discovered: Option<&[MonidEndpointMeta]>,
) -> (HealthStatus, String) {
    if let Some(st) = quota_degraded_reason(provider, endpoint, quota) {
        return (HealthStatus::Degraded, st);
    }
    if let Some(list) = discovered {
        let key = endpoint_cache_key(provider, endpoint);
        if let Some(meta) = list
            .iter()
            .find(|m| endpoint_cache_key(&m.provider, &m.endpoint) == key)
        {
            return evaluate_endpoint_meta_health(meta);
        }
        return (
            HealthStatus::Ok,
            format!("discovered_count={} (free lock enforced)", list.len()),
        );
    }
    (HealthStatus::Ok, "free lock enforced".to_string())
}

fn quota_degraded_reason(
    provider: &str,
    endpoint: &str,
    quota: &MonidQuotaStatus,
) -> Option<String> {
    if !provider.eq_ignore_ascii_case("sft") {
        return None;
    }
    if let Some(secs) = quota.cooldown_remaining_secs {
        return Some(format!("sft 429 cooldown active ({}s remaining)", secs));
    }
    if is_sft_linkedin_endpoint(endpoint)
        && quota.linkedin_daily_used >= quota.linkedin_daily_limit
    {
        return Some(format!(
            "linkedin daily quota exhausted ({}/{})",
            quota.linkedin_daily_used, quota.linkedin_daily_limit
        ));
    }
    if quota.sft_hourly_used >= quota.sft_hourly_limit {
        return Some(format!(
            "sft hourly quota exhausted ({}/{})",
            quota.sft_hourly_used, quota.sft_hourly_limit
        ));
    }
    if quota.sft_daily_used >= quota.sft_daily_limit {
        return Some(format!(
            "sft daily quota exhausted ({}/{})",
            quota.sft_daily_used, quota.sft_daily_limit
        ));
    }
    None
}

fn evaluate_endpoint_meta_health(meta: &MonidEndpointMeta) -> (HealthStatus, String) {
    if !meta.is_strictly_free() {
        return (
            HealthStatus::Degraded,
            format!(
                "free lock blocked (price_usd=${:.4}, tags={:?})",
                meta.price_usd, meta.tags
            ),
        );
    }
    let upstream_unhealthy = meta
        .health_status
        .as_deref()
        .map(|s| {
            let low = s.trim().to_ascii_lowercase();
            matches!(low.as_str(), "down" | "unhealthy" | "error" | "degraded" | "offline")
        })
        .unwrap_or(false);
    let status = if upstream_unhealthy {
        HealthStatus::Degraded
    } else {
        HealthStatus::Ok
    };
    let detail = format!(
        "endpoint={} health={} p50_ms={}",
        meta.endpoint,
        meta.health_status.as_deref().unwrap_or("ok"),
        meta.p50_ms
            .map(|ms| ms.to_string())
            .unwrap_or_else(|| "n/a".to_string())
    );
    (status, detail)
}

fn parse_json_f64(val: &Value) -> Option<f64> {
    if let Some(f) = val.as_f64() {
        Some(f)
    } else if let Some(s) = val.as_str() {
        s.trim().parse::<f64>().ok()
    } else {
        None
    }
}

fn parse_endpoint_meta(obj: &Value, cached_at_unix: u64) -> Option<(MonidEndpointMeta, Option<Value>)> {
    let map = obj.as_object()?;
    let provider = map
        .get("provider")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let endpoint_raw = map
        .get("endpoint")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let endpoint = if endpoint_raw.is_empty() {
        String::new()
    } else {
        normalize_endpoint(endpoint_raw)
    };
    if provider.is_empty() && endpoint.is_empty() {
        return None;
    }

    let tags: Vec<String> = map
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let price_obj = map.get("price");
    let price_type = price_obj
        .and_then(|p| p.get("type"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let price_currency = price_obj
        .and_then(|p| p.pointer("/amount/currency"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("USD");
    let raw_price_val = price_obj
        .and_then(|p| p.pointer("/amount/value"))
        .and_then(parse_json_f64)
        .or_else(|| price_obj.and_then(|p| p.get("amount")).and_then(parse_json_f64));
    let price_usd = match raw_price_val {
        Some(v) if v.is_finite() => {
            if v == 0.0 || price_currency.eq_ignore_ascii_case("USD") {
                v
            } else {
                // Unknown currency conversion -> fail-closed
                f64::NAN
            }
        }
        _ => f64::NAN,
    };

    let method = map
        .get("method")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_default();

    let input_obj = map.get("input");
    let has_query_params = input_obj
        .and_then(|i| i.get("queryParams"))
        .is_some_and(|v| !v.is_null());
    let has_body = input_obj
        .and_then(|i| i.get("body"))
        .is_some_and(|v| !v.is_null());
    let has_path_params = input_obj
        .and_then(|i| i.get("pathParams"))
        .is_some_and(|v| !v.is_null());

    let (input_location, input_schema) = if method == "GET" {
        if has_query_params {
            (
                "queryParams".to_string(),
                input_obj.and_then(|i| i.get("queryParams")).cloned(),
            )
        } else if has_path_params {
            (
                "pathParams".to_string(),
                input_obj.and_then(|i| i.get("pathParams")).cloned(),
            )
        } else if has_body {
            (
                "body".to_string(),
                input_obj.and_then(|i| i.get("body")).cloned(),
            )
        } else {
            ("queryParams".to_string(), None)
        }
    } else if has_body {
        (
            "body".to_string(),
            input_obj.and_then(|i| i.get("body")).cloned(),
        )
    } else if has_query_params {
        (
            "queryParams".to_string(),
            input_obj.and_then(|i| i.get("queryParams")).cloned(),
        )
    } else if has_path_params {
        (
            "pathParams".to_string(),
            input_obj.and_then(|i| i.get("pathParams")).cloned(),
        )
    } else if !method.is_empty() {
        ("body".to_string(), None)
    } else {
        (String::new(), None)
    };

    let metrics = map.get("metrics");
    let health_status = metrics
        .and_then(|m| m.get("status"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let p50_ms = metrics
        .and_then(|m| m.pointer("/runTimeMs/p50"))
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_f64().filter(|f| f.is_finite() && *f >= 0.0).map(|f| f.round() as u64))
        });
    let limits = map.get("limits").filter(|v| !v.is_null()).cloned();

    Some((
        MonidEndpointMeta {
            provider,
            endpoint,
            tags,
            price_usd,
            price_type,
            method,
            input_location,
            health_status,
            p50_ms,
            limits,
            cached_at_unix,
        },
        input_schema,
    ))
}

fn wrap_run_input(input: Value, input_location: &str, method: &str) -> Option<Value> {
    if input.is_null() {
        return None;
    }
    if let Value::Object(ref map) = input {
        if map.is_empty() {
            return None;
        }
        let is_envelope = map
            .keys()
            .all(|k| matches!(k.as_str(), "body" | "queryParams" | "pathParams"))
            && map.values().all(|v| v.is_object() || v.is_null());
        if is_envelope {
            return Some(input);
        }
    }
    let key = match input_location {
        "queryParams" => "queryParams",
        "pathParams" => "pathParams",
        "body" => "body",
        _ => {
            if method.eq_ignore_ascii_case("GET") {
                "queryParams"
            } else {
                "body"
            }
        }
    };
    Some(json!({ key: input }))
}

fn extract_run_output(run_obj: &Value) -> Value {
    if let Some(v) = run_obj
        .pointer("/providerResponse/data")
        .filter(|v| !v.is_null())
    {
        return v.clone();
    }
    if let Some(v) = run_obj
        .pointer("/providerResponse/error")
        .filter(|v| !v.is_null())
    {
        return v.clone();
    }
    run_obj
        .get("output")
        .filter(|v| !v.is_null())
        .cloned()
        .unwrap_or(Value::Null)
}

fn extract_run_error_text(run_obj: &Value) -> String {
    for ptr in [
        "/providerResponse/error",
        "/error",
        "/message",
        "/providerResponse/message",
        "/output",
    ] {
        if let Some(v) = run_obj.pointer(ptr).filter(|v| !v.is_null()) {
            if let Some(s) = v.as_str() {
                let t = s.trim();
                if !t.is_empty() {
                    return t.chars().take(320).collect();
                }
            } else {
                let rendered = v.to_string();
                if !rendered.is_empty() && rendered != "{}" {
                    return rendered.chars().take(320).collect();
                }
            }
        }
    }
    "upstream execution failed".to_string()
}

pub fn parse_tinyfish_fetch_response(
    url: &str,
    output: &Value,
    line_range: Option<(usize, usize)>,
) -> Result<OpenResponse> {
    parse_tinyfish_fetch_response_for_endpoint(url, "/free/fetch", output, line_range, false)
}

fn parse_tinyfish_fetch_response_for_endpoint(
    url: &str,
    endpoint: &str,
    output: &Value,
    line_range: Option<(usize, usize)>,
    paid_monid: bool,
) -> Result<OpenResponse> {
    let results_arr = output
        .get("results")
        .and_then(|v| v.as_array())
        .or_else(|| output.pointer("/data/results").and_then(|v| v.as_array()));

    let first = results_arr.and_then(|arr| arr.first());
    let content_opt = first.and_then(|entry| {
        ["markdown", "text", "content"]
            .iter()
            .find_map(|k| {
                entry
                    .get(*k)
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
            })
    });

    let error_summary = collect_tinyfish_errors(output, first);

    let Some(content) = content_opt else {
        let msg = if error_summary.is_empty() {
            format!("monid:tinyfish_fetch returned empty results for {}", url)
        } else {
            format!(
                "monid:tinyfish_fetch failed for {}: {}",
                url, error_summary
            )
        };
        return Err(anyhow!("{}", msg));
    };

    let title = first
        .and_then(|entry| {
            entry
                .get("title")
                .or_else(|| entry.pointer("/metadata/title"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or(url)
        .to_string();

    let wall_probe = format!("{}\n{}", title, content);
    if let Some(ce) = crate::sources::web_extract::detect_verification_wall(&wall_probe, url, 200) {
        return Err(ce.into());
    }

    let published_at = first.and_then(|entry| {
        normalize_partial_timestamp(
            entry
                .get("published_at")
                .or_else(|| entry.get("publishedDate"))
                .or_else(|| entry.get("date"))
                .and_then(|v| v.as_str()),
        )
    });

    let (sliced, range, total_lines, read_depth) = slice_lines(&content, line_range, 160);
    let mut metadata = json!({
        "provider": "monid:tinyfish",
        "endpoint": endpoint,
        "open_fallback_stage": 1.5
    });
    if paid_monid {
        metadata["paid_monid"] = json!(true);
    }
    if !error_summary.is_empty() {
        metadata["warnings"] = json!(error_summary);
    }

    Ok(OpenResponse {
        locator: url.to_string(),
        canonical_key: canonicalize_locator(url),
        source: "monid:tinyfish_fetch".to_string(),
        title,
        tier: EvidenceTier::Primary,
        read_depth,
        line_range: Some(range),
        total_lines,
        content: sliced,
        vault_zone: None,
        vault_status: None,
        wikilinks: Vec::new(),
        backlinks: Vec::new(),
        extracted_leads: Vec::new(),
        metadata,
        published_at,
        updated_at: None,
        observed_at: now_rfc3339(),
            ..Default::default()

    })
}

/// Monid uses an HTTP 404 with the literal `Nothing was found` for a valid empty search.
/// It is a successful empty classification, so callers must not treat it as an upstream fault.
pub fn is_monid_empty_not_found(status: Option<u16>, detail: &str) -> bool {
    status == Some(404) && detail.to_ascii_lowercase().contains("nothing was found")
}

fn collect_tinyfish_errors(output: &Value, first: Option<&Value>) -> String {
    let mut errs = Vec::new();
    if let Some(arr) = output
        .get("errors")
        .and_then(|v| v.as_array())
        .or_else(|| output.pointer("/data/errors").and_then(|v| v.as_array()))
    {
        for e in arr {
            let msg = e
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .or_else(|| {
                    e.get("error")
                        .or_else(|| e.get("message"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                })
                .unwrap_or_else(|| e.to_string());
            if !msg.is_empty() {
                errs.push(msg);
            }
        }
    }
    if let Some(e) = first
        .and_then(|f| f.get("error"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        errs.push(e.to_string());
    }
    errs.join("; ")
}

fn build_input_from_schema(
    schema: Option<&Value>,
    candidates: &[(&str, Value)],
    fallback_key: &str,
    fallback_val: Value,
) -> Value {
    if let Some(props) = schema
        .and_then(|s| s.get("properties"))
        .and_then(|v| v.as_object())
    {
        if !props.is_empty() {
            let mut obj = serde_json::Map::new();
            for (key, val) in candidates {
                if props.contains_key(*key) && !obj.contains_key(*key) {
                    obj.insert((*key).to_string(), val.clone());
                }
            }
            if !obj.is_empty() {
                return Value::Object(obj);
            }
            if let Some(req_arr) = schema.and_then(|s| s.get("required")).and_then(|v| v.as_array())
            {
                if let Some(first_req) = req_arr.first().and_then(|v| v.as_str()) {
                    return json!({ first_req: fallback_val });
                }
            }
        }
    }
    json!({ fallback_key: fallback_val })
}

fn build_search_input_from_schema(
    schema: Option<&Value>,
    query: &str,
    max_results: usize,
) -> Value {
    if let Some(props) = schema
        .and_then(|s| s.get("properties"))
        .and_then(|v| v.as_object())
    {
        if !props.is_empty() {
            let mut obj = serde_json::Map::new();
            let q_key = [
                "query",
                "q",
                "keyword",
                "keywords",
                "search",
                "searchQuery",
                "search_query",
            ]
            .iter()
            .find(|k| props.contains_key(**k))
            .copied()
            .or_else(|| {
                schema
                    .and_then(|s| s.get("required"))
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
            })
            .unwrap_or("query");
            obj.insert(q_key.to_string(), json!(query));

            if let Some(limit_key) = [
                "limit",
                "count",
                "maxResults",
                "max_results",
                "numResults",
                "num",
            ]
            .iter()
            .find(|k| props.contains_key(**k))
            {
                obj.insert((*limit_key).to_string(), json!(max_results.clamp(1, 25)));
            }
            return Value::Object(obj);
        }
    }
    json!({ "query": query })
}

async fn run_free_endpoint_schema_aware(
    client: &MonidClient,
    provider: &str,
    endpoint: &str,
    candidates: &[(&str, Value)],
    fallback_key: &str,
    fallback_val: Value,
) -> Result<Value> {
    let (meta, schema) = client.inspect_endpoint_with_schema(provider, endpoint).await?;
    let input = build_input_from_schema(schema.as_ref(), candidates, fallback_key, fallback_val);
    client
        .run_endpoint_with_verified_meta(&meta, input, &MonidExecutionPolicy::free_only())
        .await
}

async fn run_free_search_endpoint(
    client: &MonidClient,
    provider: &str,
    endpoint: &str,
    query: &str,
    max_results: usize,
) -> Result<Value> {
    let (meta, schema) = client.inspect_endpoint_with_schema(provider, endpoint).await?;
    let input = build_search_input_from_schema(schema.as_ref(), query, max_results);
    client
        .run_endpoint_with_verified_meta(&meta, input, &MonidExecutionPolicy::free_only())
        .await
}

fn timestamp_value_to_rfc3339(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        if let Some(norm) = normalize_partial_timestamp(Some(s)) {
            return Some(norm);
        }
        if let Ok(secs) = s.trim().parse::<f64>() {
            if secs.is_finite() && secs > 0.0 {
                let sec_i64 = if secs > 10_000_000_000.0 {
                    (secs / 1000.0) as i64
                } else {
                    secs as i64
                };
                return DateTime::<Utc>::from_timestamp(sec_i64, 0).map(|dt| dt.to_rfc3339());
            }
        }
        return None;
    }
    if let Some(i) = val.as_i64() {
        if i <= 0 {
            return None;
        }
        let secs = if i > 10_000_000_000 { i / 1000 } else { i };
        return DateTime::<Utc>::from_timestamp(secs, 0).map(|dt| dt.to_rfc3339());
    }
    if let Some(f) = val.as_f64() {
        if !f.is_finite() || f <= 0.0 {
            return None;
        }
        let secs = if f > 10_000_000_000.0 {
            (f / 1000.0) as i64
        } else {
            f as i64
        };
        return DateTime::<Utc>::from_timestamp(secs, 0).map(|dt| dt.to_rfc3339());
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MonidPlatformKind {
    GenericWeb,
    X,
    Reddit,
    YouTube,
    TikTok,
    Instagram,
    LinkedIn,
}

fn collect_monid_items(
    val: &Value,
    source_id: &str,
    provider_label: &str,
    endpoint: &str,
    platform: MonidPlatformKind,
    out: &mut Vec<EvidenceItem>,
    seen: &mut HashSet<String>,
    max_results: usize,
    depth: usize,
) {
    if out.len() >= max_results || depth > 8 {
        return;
    }
    match val {
        Value::Array(arr) => {
            for elem in arr {
                collect_monid_items(
                    elem,
                    source_id,
                    provider_label,
                    endpoint,
                    platform,
                    out,
                    seen,
                    max_results,
                    depth + 1,
                );
                if out.len() >= max_results {
                    break;
                }
            }
        }
        Value::Object(map) => {
            if let Some(item) =
                try_extract_monid_item(map, source_id, provider_label, endpoint, platform)
            {
                if seen.insert(item.canonical_key.clone()) {
                    out.push(item);
                }
                return;
            }
            for (k, v) in map {
                if matches!(
                    k.as_str(),
                    "errors" | "error" | "limits" | "metrics" | "telemetry" | "pagination"
                ) {
                    continue;
                }
                collect_monid_items(
                    v,
                    source_id,
                    provider_label,
                    endpoint,
                    platform,
                    out,
                    seen,
                    max_results,
                    depth + 1,
                );
                if out.len() >= max_results {
                    break;
                }
            }
        }
        _ => {}
    }
}

fn first_non_empty_str<'a>(map: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| {
        map.get(*k)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    })
}

fn try_extract_monid_item(
    map: &serde_json::Map<String, Value>,
    source_id: &str,
    provider_label: &str,
    endpoint: &str,
    platform: MonidPlatformKind,
) -> Option<EvidenceItem> {
    let raw_url = first_non_empty_str(
        map,
        &[
            "url",
            "link",
            "href",
            "permalink",
            "share_url",
            "shareUrl",
            "webVideoUrl",
            "linkedinUrl",
            "profileUrl",
            "web_url",
        ],
    );

    let url = match raw_url {
        Some(u) if u.starts_with("http://") || u.starts_with("https://") => u.to_string(),
        Some(u) if u.starts_with('/') => match platform {
            MonidPlatformKind::Reddit => format!("https://www.reddit.com{}", u),
            MonidPlatformKind::Instagram => format!("https://www.instagram.com{}", u),
            MonidPlatformKind::TikTok => format!("https://www.tiktok.com{}", u),
            MonidPlatformKind::X => format!("https://x.com{}", u),
            MonidPlatformKind::LinkedIn => format!("https://www.linkedin.com{}", u),
            _ => return None,
        },
        _ => synthesize_platform_url(map, platform)?,
    };

    let body_text = first_non_empty_str(
        map,
        &[
            "snippet",
            "description",
            "summary",
            "selftext",
            "full_text",
            "text",
            "body",
            "caption",
            "desc",
            "content",
            "markdown",
            "headline",
        ],
    )
    .unwrap_or("");

    let title = first_non_empty_str(map, &["title", "name", "fullName", "full_name", "postTitle"])
        .map(String::from)
        .unwrap_or_else(|| {
            if !body_text.is_empty() {
                body_text.chars().take(120).collect()
            } else {
                url.clone()
            }
        });

    let effective_text = if body_text.is_empty() {
        title.as_str()
    } else {
        body_text
    };
    let snippet: String = effective_text.chars().take(480).collect();
    let read_depth = if effective_text.len() >= 200 {
        ReadDepth::PartialWindow
    } else {
        ReadDepth::SnippetOnly
    };

    let mut item = EvidenceItem::new(
        source_id,
        &url,
        &title,
        snippet,
        EvidenceTier::Primary,
        read_depth,
    );
    if !body_text.is_empty() {
        item.excerpt = Some(body_text.chars().take(3000).collect());
    }
    item.published_at = [
        "published_at",
        "publishedAt",
        "publishedDate",
        "publishedTime",
        "created_at",
        "createdAt",
        "created_utc",
        "createTime",
        "create_time",
        "taken_at",
        "timestamp",
        "date",
    ]
    .iter()
    .find_map(|k| map.get(*k).and_then(timestamp_value_to_rfc3339));
    item.metadata = json!({
        "provider": provider_label,
        "endpoint": endpoint,
        "source_id": source_id,
    });
    Some(item)
}

fn synthesize_platform_url(
    map: &serde_json::Map<String, Value>,
    platform: MonidPlatformKind,
) -> Option<String> {
    match platform {
        MonidPlatformKind::X => {
            let id = first_non_empty_str(map, &["tweet_id", "tweetId", "id_str", "rest_id", "id"])?;
            if !id.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            let handle = first_non_empty_str(map, &["username", "screen_name", "handle"]);
            Some(match handle {
                Some(h) => format!("https://x.com/{}/status/{}", h.trim_start_matches('@'), id),
                None => format!("https://x.com/i/web/status/{}", id),
            })
        }
        MonidPlatformKind::YouTube => {
            let vid = first_non_empty_str(map, &["videoId", "video_id"])
                .or_else(|| {
                    map.get("id")
                        .and_then(|id_obj| id_obj.get("videoId"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .or_else(|| {
                    first_non_empty_str(map, &["id"])
                        .filter(|s| s.len() == 11 && !s.contains('/'))
                })?;
            Some(format!("https://www.youtube.com/watch?v={}", vid))
        }
        MonidPlatformKind::TikTok => {
            let id = first_non_empty_str(map, &["aweme_id", "video_id", "videoId", "id"])
                .filter(|s| s.chars().all(|c| c.is_ascii_digit()))?;
            let user = first_non_empty_str(map, &["username", "uniqueId", "unique_id"])
                .or_else(|| {
                    map.get("author")
                        .and_then(|a| a.get("uniqueId").or_else(|| a.get("unique_id")))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                });
            Some(match user {
                Some(u) => format!("https://www.tiktok.com/@{}/video/{}", u.trim_start_matches('@'), id),
                None => format!("https://www.tiktok.com/video/{}", id),
            })
        }
        MonidPlatformKind::Instagram => {
            if let Some(code) = first_non_empty_str(map, &["shortcode", "code"]) {
                return Some(format!("https://www.instagram.com/p/{}/", code));
            }
            if map.contains_key("biography") || map.contains_key("followers_count") || map.contains_key("followerCount") {
                if let Some(u) = first_non_empty_str(map, &["username", "handle"]) {
                    return Some(format!("https://www.instagram.com/{}/", u.trim_start_matches('@')));
                }
            }
            None
        }
        MonidPlatformKind::Reddit => {
            let id = first_non_empty_str(map, &["post_id", "postId", "id"])?;
            let clean = id.strip_prefix("t3_").unwrap_or(id);
            if clean.is_empty() || !clean.chars().all(|c| c.is_ascii_alphanumeric()) {
                return None;
            }
            if let Some(sub) = first_non_empty_str(map, &["subreddit"]) {
                let s = sub.trim_start_matches("r/");
                Some(format!("https://www.reddit.com/r/{}/comments/{}/", s, clean))
            } else {
                Some(format!("https://www.reddit.com/comments/{}/", clean))
            }
        }
        MonidPlatformKind::GenericWeb | MonidPlatformKind::LinkedIn => None,
    }
}

// ---------------------------------------------------------------------------
// 7 Built-in Free-Tier SourceAdapters (strictly allow_paid: false)
// ---------------------------------------------------------------------------

pub struct MonidXAdapter {
    client: Arc<MonidClient>,
}

impl MonidXAdapter {
    pub fn new(client: Arc<MonidClient>) -> Self {
        Self { client }
    }

    fn parse_x_target(locator: &str) -> Option<XTarget> {
        let parsed = Url::parse(locator.trim()).ok()?;
        let host = parsed.host_str()?.to_ascii_lowercase();
        let bare_host = host.strip_prefix("www.").unwrap_or(&host);
        if !matches!(bare_host, "x.com" | "twitter.com" | "mobile.twitter.com" | "mobile.x.com") {
            return None;
        }
        let segs: Vec<&str> = parsed
            .path_segments()
            .map(|c| c.filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        if let Some(pos) = segs.iter().position(|s| *s == "status") {
            if let Some(id) = segs.get(pos + 1).filter(|s| s.chars().all(|c| c.is_ascii_digit())) {
                return Some(XTarget::Status((*id).to_string()));
            }
        }
        if segs.len() == 1 {
            let handle = segs[0].trim_start_matches('@');
            if !handle.is_empty()
                && !matches!(
                    handle.to_ascii_lowercase().as_str(),
                    "search"
                        | "explore"
                        | "home"
                        | "i"
                        | "intent"
                        | "hashtag"
                        | "settings"
                        | "notifications"
                        | "messages"
                        | "compose"
                )
            {
                return Some(XTarget::Profile(handle.to_string()));
            }
        }
        None
    }
}

enum XTarget {
    Status(String),
    Profile(String),
}

#[async_trait]
impl SourceAdapter for MonidXAdapter {
    fn id(&self) -> &str {
        "monid:x"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Monid SFT X / Twitter Search (Free)"
    }

    fn dialect_hint(&self) -> &str {
        "X / Twitter search via Monid sft /free/x/search. Queries go to Google Search index (NOT X real-time search); supports after:YYYY-MM-DD and before:YYYY-MM-DD date filters, and does NOT support since: or until:. Direct open() supports X status replies and profile URLs."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let output =
            run_free_search_endpoint(&self.client, "sft", "/free/x/search", query, max_results)
                .await?;
        let mut items = Vec::new();
        let mut seen = HashSet::new();
        collect_monid_items(
            &output,
            self.id(),
            "monid:sft",
            "/free/x/search",
            MonidPlatformKind::X,
            &mut items,
            &mut seen,
            max_results.max(1),
            0,
        );
        Ok(items)
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let target = Self::parse_x_target(locator)
            .ok_or_else(|| anyhow!("not a supported X post or profile URL: {}", locator))?;
        match target {
            XTarget::Status(tweet_id) => {
                let output = run_free_endpoint_schema_aware(
                    &self.client,
                    "sft",
                    "/free/x/replies",
                    &[
                        ("post", json!(locator)),
                        ("url", json!(locator)),
                        ("tweetUrl", json!(locator)),
                        ("tweet_url", json!(locator)),
                        ("tweetId", json!(&tweet_id)),
                        ("tweet_id", json!(&tweet_id)),
                        ("id", json!(&tweet_id)),
                    ],
                    "post",
                    json!(locator),
                )
                .await?;
                let rendered = render_generic_markdown(&format!("X Post {}", tweet_id), &output);
                let (sliced, range, total_lines, read_depth) =
                    slice_lines(&rendered, line_range, 160);
                Ok(OpenResponse {
                    locator: locator.to_string(),
                    canonical_key: canonicalize_locator(locator),
                    source: self.id().to_string(),
                    title: format!("X Post {}", tweet_id),
                    tier: EvidenceTier::Primary,
                    read_depth,
                    line_range: Some(range),
                    total_lines,
                    content: sliced,
                    vault_zone: None,
                    vault_status: None,
                    wikilinks: Vec::new(),
                    backlinks: Vec::new(),
                    extracted_leads: Vec::new(),
                    metadata: json!({
                        "provider": "monid:sft",
                        "endpoint": "/free/x/replies",
                        "tweet_id": tweet_id,
                    }),
                    published_at: None,
                    updated_at: None,
                    observed_at: now_rfc3339(),
            ..Default::default()

                })
            }
            XTarget::Profile(handle) => {
                let output = run_free_endpoint_schema_aware(
                    &self.client,
                    "sft",
                    "/free/x/profile",
                    &[
                        ("handle", json!(&handle)),
                        ("username", json!(&handle)),
                        ("screen_name", json!(&handle)),
                        ("screenName", json!(&handle)),
                        ("url", json!(locator)),
                    ],
                    "handle",
                    json!(&handle),
                )
                .await?;
                let rendered = render_generic_markdown(&format!("@{} (X Profile)", handle), &output);
                let (sliced, range, total_lines, read_depth) =
                    slice_lines(&rendered, line_range, 160);
                Ok(OpenResponse {
                    locator: locator.to_string(),
                    canonical_key: canonicalize_locator(locator),
                    source: self.id().to_string(),
                    title: format!("@{} (X Profile)", handle),
                    tier: EvidenceTier::Primary,
                    read_depth,
                    line_range: Some(range),
                    total_lines,
                    content: sliced,
                    vault_zone: None,
                    vault_status: None,
                    wikilinks: Vec::new(),
                    backlinks: Vec::new(),
                    extracted_leads: Vec::new(),
                    metadata: json!({
                        "provider": "monid:sft",
                        "endpoint": "/free/x/profile",
                        "handle": handle,
                    }),
                    published_at: None,
                    updated_at: None,
                    observed_at: now_rfc3339(),
            ..Default::default()

                })
            }
        }
    }
}

pub struct MonidRedditAdapter {
    client: Arc<MonidClient>,
}

enum RedditTarget {
    Post {
        post_id: String,
        subreddit: Option<String>,
    },
    Subreddit(String),
}

impl MonidRedditAdapter {
    pub fn new(client: Arc<MonidClient>) -> Self {
        Self { client }
    }

    fn parse_reddit_query_subreddit(query: &str) -> Option<String> {
        let q = query.trim();
        if q.contains(char::is_whitespace) {
            return None;
        }
        if let Some(sub) = q.strip_prefix("r/") {
            let clean = sub.trim_matches('/');
            if !clean.is_empty() && !clean.contains('/') {
                return Some(clean.to_string());
            }
        }
        if let Some(sub) = q.strip_prefix("subreddit:") {
            let clean = sub.trim_start_matches("r/").trim_matches('/');
            if !clean.is_empty() && !clean.contains('/') {
                return Some(clean.to_string());
            }
        }
        if let Some(RedditTarget::Subreddit(sub)) = Self::parse_reddit_locator(q) {
            return Some(sub);
        }
        None
    }

    fn parse_reddit_locator(locator: &str) -> Option<RedditTarget> {
        let parsed = Url::parse(locator.trim()).ok()?;
        let host = parsed.host_str()?.to_ascii_lowercase();
        let bare = host.strip_prefix("www.").unwrap_or(&host);
        if bare == "redd.it" {
            let segs: Vec<&str> = parsed
                .path_segments()
                .map(|c| c.filter(|s| !s.is_empty()).collect())
                .unwrap_or_default();
            if let Some(id) = segs.first() {
                return Some(RedditTarget::Post {
                    post_id: (*id).to_string(),
                    subreddit: None,
                });
            }
            return None;
        }
        if bare != "reddit.com" && bare != "old.reddit.com" && bare != "np.reddit.com" {
            return None;
        }
        let segs: Vec<&str> = parsed
            .path_segments()
            .map(|c| c.filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        if segs.len() >= 4 && segs[0] == "r" && segs[2] == "comments" {
            return Some(RedditTarget::Post {
                post_id: segs[3].to_string(),
                subreddit: Some(segs[1].to_string()),
            });
        }
        if segs.len() >= 2 && segs[0] == "r" {
            return Some(RedditTarget::Subreddit(segs[1].to_string()));
        }
        None
    }
}

#[async_trait]
impl SourceAdapter for MonidRedditAdapter {
    fn id(&self) -> &str {
        "monid:reddit"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Monid SFT Reddit Search & Threads (Free)"
    }

    fn dialect_hint(&self) -> &str {
        "Reddit search, subreddit feeds (r/<subreddit> or subreddit:<name>), and full post + comments threads via Monid sft /free/reddit/*."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let (endpoint, output) = if let Some(sub) = Self::parse_reddit_query_subreddit(query) {
            let out = run_free_endpoint_schema_aware(
                &self.client,
                "sft",
                "/free/reddit/subreddit-posts",
                &[
                    ("subreddit", json!(&sub)),
                    ("name", json!(&sub)),
                    ("url", json!(format!("https://www.reddit.com/r/{}/", sub))),
                    ("limit", json!(max_results.clamp(1, 25))),
                ],
                "subreddit",
                json!(&sub),
            )
            .await?;
            ("/free/reddit/subreddit-posts", out)
        } else {
            let out = run_free_search_endpoint(
                &self.client,
                "sft",
                "/free/reddit/search",
                query,
                max_results,
            )
            .await?;
            ("/free/reddit/search", out)
        };

        let mut items = Vec::new();
        let mut seen = HashSet::new();
        collect_monid_items(
            &output,
            self.id(),
            "monid:sft",
            endpoint,
            MonidPlatformKind::Reddit,
            &mut items,
            &mut seen,
            max_results.max(1),
            0,
        );
        Ok(items)
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let target = Self::parse_reddit_locator(locator)
            .ok_or_else(|| anyhow!("not a supported Reddit post or subreddit URL: {}", locator))?;
        match target {
            RedditTarget::Post { post_id, subreddit } => {
                let mut candidates = vec![
                    ("post", json!(locator)),
                    ("url", json!(locator)),
                    ("postUrl", json!(locator)),
                    ("post_url", json!(locator)),
                    ("postId", json!(&post_id)),
                    ("post_id", json!(&post_id)),
                    ("id", json!(&post_id)),
                ];
                if let Some(ref sub) = subreddit {
                    candidates.push(("subreddit", json!(sub)));
                }
                let (post_res, comments_res) = tokio::join!(
                    run_free_endpoint_schema_aware(
                        &self.client,
                        "sft",
                        "/free/reddit/post",
                        &candidates,
                        "post",
                        json!(locator),
                    ),
                    run_free_endpoint_schema_aware(
                        &self.client,
                        "sft",
                        "/free/reddit/comments",
                        &candidates,
                        "post",
                        json!(locator),
                    )
                );
                let post_val = post_res.as_ref().ok();
                let comments_val = comments_res.as_ref().ok();
                if post_val.is_none() && comments_val.is_none() {
                    let p_err_val = post_res.err();
                    let c_err_val = comments_res.err();
                    let msg = format!(
                        "monid:reddit open failed for {} (post: {}; comments: {})",
                        locator,
                        p_err_val.as_ref().map(|e| e.to_string()).unwrap_or_default(),
                        c_err_val.as_ref().map(|e| e.to_string()).unwrap_or_default()
                    );
                    let errs: Vec<anyhow::Error> = p_err_val.into_iter().chain(c_err_val).collect();
                    return Err(prefer_structured_monid_err(errs, msg));
                }
                let mut sections = Vec::new();
                if let Some(pv) = post_val {
                    sections.push(render_generic_markdown("Post", pv));
                }
                if let Some(cv) = comments_val {
                    sections.push(render_generic_markdown("Comments", cv));
                }
                let combined = sections.join("\n\n");
                let (sliced, range, total_lines, read_depth) =
                    slice_lines(&combined, line_range, 160);
                Ok(OpenResponse {
                    locator: locator.to_string(),
                    canonical_key: canonicalize_locator(locator),
                    source: self.id().to_string(),
                    title: format!("Reddit Thread {}", post_id),
                    tier: EvidenceTier::Primary,
                    read_depth,
                    line_range: Some(range),
                    total_lines,
                    content: sliced,
                    vault_zone: None,
                    vault_status: None,
                    wikilinks: Vec::new(),
                    backlinks: Vec::new(),
                    extracted_leads: Vec::new(),
                    metadata: json!({
                        "provider": "monid:sft",
                        "endpoints": ["/free/reddit/post", "/free/reddit/comments"],
                        "post_id": post_id,
                        "subreddit": subreddit,
                    }),
                    published_at: None,
                    updated_at: None,
                    observed_at: now_rfc3339(),
            ..Default::default()

                })
            }
            RedditTarget::Subreddit(sub) => {
                let output = run_free_endpoint_schema_aware(
                    &self.client,
                    "sft",
                    "/free/reddit/subreddit-posts",
                    &[
                        ("subreddit", json!(&sub)),
                        ("name", json!(&sub)),
                        ("url", json!(locator)),
                    ],
                    "subreddit",
                    json!(&sub),
                )
                .await?;
                let rendered = render_generic_markdown(&format!("r/{}", sub), &output);
                let (sliced, range, total_lines, read_depth) =
                    slice_lines(&rendered, line_range, 160);
                Ok(OpenResponse {
                    locator: locator.to_string(),
                    canonical_key: canonicalize_locator(locator),
                    source: self.id().to_string(),
                    title: format!("r/{}", sub),
                    tier: EvidenceTier::Primary,
                    read_depth,
                    line_range: Some(range),
                    total_lines,
                    content: sliced,
                    vault_zone: None,
                    vault_status: None,
                    wikilinks: Vec::new(),
                    backlinks: Vec::new(),
                    extracted_leads: Vec::new(),
                    metadata: json!({
                        "provider": "monid:sft",
                        "endpoint": "/free/reddit/subreddit-posts",
                        "subreddit": sub,
                    }),
                    published_at: None,
                    updated_at: None,
                    observed_at: now_rfc3339(),
            ..Default::default()

                })
            }
        }
    }
}

pub struct MonidYouTubeAdapter {
    client: Arc<MonidClient>,
}

enum YouTubeTarget {
    Video(String),
    Channel(String),
}

impl MonidYouTubeAdapter {
    pub fn new(client: Arc<MonidClient>) -> Self {
        Self { client }
    }

    fn parse_youtube_locator(locator: &str) -> Option<YouTubeTarget> {
        let parsed = Url::parse(locator.trim()).ok()?;
        let host = parsed.host_str()?.to_ascii_lowercase();
        let bare = host.strip_prefix("www.").unwrap_or(&host);
        if bare == "youtu.be" {
            let vid = parsed
                .path_segments()
                .and_then(|mut s| s.find(|seg| !seg.is_empty()))?;
            return Some(YouTubeTarget::Video(vid.to_string()));
        }
        if !matches!(bare, "youtube.com" | "m.youtube.com" | "music.youtube.com") {
            return None;
        }
        if let Some(vid) = parsed
            .query_pairs()
            .find(|(k, _)| k == "v")
            .map(|(_, v)| v.into_owned())
            .filter(|s| !s.is_empty())
        {
            return Some(YouTubeTarget::Video(vid));
        }
        let segs: Vec<&str> = parsed
            .path_segments()
            .map(|c| c.filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        if segs.len() >= 2 && matches!(segs[0], "shorts" | "live" | "embed") {
            return Some(YouTubeTarget::Video(segs[1].to_string()));
        }
        if let Some(first) = segs.first() {
            if first.starts_with('@') {
                return Some(YouTubeTarget::Channel((*first).to_string()));
            }
            if segs.len() >= 2 && matches!(*first, "channel" | "c" | "user") {
                return Some(YouTubeTarget::Channel(segs[1].to_string()));
            }
        }
        None
    }
}

#[async_trait]
impl SourceAdapter for MonidYouTubeAdapter {
    fn id(&self) -> &str {
        "monid:youtube"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Monid SFT YouTube Search & Transcripts (Free)"
    }

    fn dialect_hint(&self) -> &str {
        "YouTube video search, channel video listings, transcripts, and comments via Monid sft /free/youtube/*."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let q = query.trim();
        let (endpoint, output) = if let Some(YouTubeTarget::Channel(ch)) =
            Self::parse_youtube_locator(q)
        {
            let out = run_free_endpoint_schema_aware(
                &self.client,
                "sft",
                "/free/youtube/channel-videos",
                &[
                    ("channel", json!(q)),
                    ("url", json!(q)),
                    ("channelUrl", json!(q)),
                    ("channel_url", json!(q)),
                    ("channelId", json!(&ch)),
                    ("handle", json!(&ch)),
                ],
                "channel",
                json!(q),
            )
            .await?;
            ("/free/youtube/channel-videos", out)
        } else if let Some(ch) = q.strip_prefix("channel:").filter(|s| !s.contains(char::is_whitespace)) {
            let clean = ch.trim();
            let out = run_free_endpoint_schema_aware(
                &self.client,
                "sft",
                "/free/youtube/channel-videos",
                &[
                    ("channel", json!(clean)),
                    ("channelId", json!(clean)),
                    ("handle", json!(clean)),
                    ("url", json!(format!("https://www.youtube.com/{}", clean))),
                ],
                "channel",
                json!(clean),
            )
            .await?;
            ("/free/youtube/channel-videos", out)
        } else {
            let out = run_free_search_endpoint(
                &self.client,
                "sft",
                "/free/youtube/search",
                query,
                max_results,
            )
            .await?;
            ("/free/youtube/search", out)
        };

        let mut items = Vec::new();
        let mut seen = HashSet::new();
        collect_monid_items(
            &output,
            self.id(),
            "monid:sft",
            endpoint,
            MonidPlatformKind::YouTube,
            &mut items,
            &mut seen,
            max_results.max(1),
            0,
        );
        Ok(items)
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let target = Self::parse_youtube_locator(locator)
            .ok_or_else(|| anyhow!("not a supported YouTube video or channel URL: {}", locator))?;
        match target {
            YouTubeTarget::Video(video_id) => {
                let candidates = [
                    ("video", json!(locator)),
                    ("url", json!(locator)),
                    ("videoUrl", json!(locator)),
                    ("video_url", json!(locator)),
                    ("videoId", json!(&video_id)),
                    ("video_id", json!(&video_id)),
                    ("id", json!(&video_id)),
                ];
                let (tr_res, cm_res) = tokio::join!(
                    run_free_endpoint_schema_aware(
                        &self.client,
                        "sft",
                        "/free/youtube/transcript",
                        &candidates,
                        "video",
                        json!(locator),
                    ),
                    run_free_endpoint_schema_aware(
                        &self.client,
                        "sft",
                        "/free/youtube/comments",
                        &candidates,
                        "video",
                        json!(locator),
                    )
                );
                let tr_val = tr_res.as_ref().ok();
                let cm_val = cm_res.as_ref().ok();
                if tr_val.is_none() && cm_val.is_none() {
                    let t_err_val = tr_res.err();
                    let c_err_val = cm_res.err();
                    let msg = format!(
                        "monid:youtube open failed for {} (transcript: {}; comments: {})",
                        locator,
                        t_err_val.as_ref().map(|e| e.to_string()).unwrap_or_default(),
                        c_err_val.as_ref().map(|e| e.to_string()).unwrap_or_default()
                    );
                    let errs: Vec<anyhow::Error> = t_err_val.into_iter().chain(c_err_val).collect();
                    return Err(prefer_structured_monid_err(errs, msg));
                }
                let mut sections = Vec::new();
                if let Some(tv) = tr_val {
                    sections.push(render_transcript_markdown("Transcript", tv));
                }
                if let Some(cv) = cm_val {
                    sections.push(render_generic_markdown("Comments", cv));
                }
                let combined = sections.join("\n\n");
                let (sliced, range, total_lines, read_depth) =
                    slice_lines(&combined, line_range, 160);
                Ok(OpenResponse {
                    locator: locator.to_string(),
                    canonical_key: canonicalize_locator(locator),
                    source: self.id().to_string(),
                    title: format!("YouTube Video {}", video_id),
                    tier: EvidenceTier::Primary,
                    read_depth,
                    line_range: Some(range),
                    total_lines,
                    content: sliced,
                    vault_zone: None,
                    vault_status: None,
                    wikilinks: Vec::new(),
                    backlinks: Vec::new(),
                    extracted_leads: Vec::new(),
                    metadata: json!({
                        "provider": "monid:sft",
                        "endpoints": ["/free/youtube/transcript", "/free/youtube/comments"],
                        "video_id": video_id,
                    }),
                    published_at: None,
                    updated_at: None,
                    observed_at: now_rfc3339(),
            ..Default::default()

                })
            }
            YouTubeTarget::Channel(channel) => {
                let output = run_free_endpoint_schema_aware(
                    &self.client,
                    "sft",
                    "/free/youtube/channel-videos",
                    &[
                        ("channel", json!(locator)),
                        ("url", json!(locator)),
                        ("channelUrl", json!(locator)),
                        ("channel_url", json!(locator)),
                        ("channelId", json!(&channel)),
                        ("handle", json!(&channel)),
                    ],
                    "channel",
                    json!(locator),
                )
                .await?;
                let rendered =
                    render_generic_markdown(&format!("YouTube Channel {}", channel), &output);
                let (sliced, range, total_lines, read_depth) =
                    slice_lines(&rendered, line_range, 160);
                Ok(OpenResponse {
                    locator: locator.to_string(),
                    canonical_key: canonicalize_locator(locator),
                    source: self.id().to_string(),
                    title: format!("YouTube Channel {}", channel),
                    tier: EvidenceTier::Primary,
                    read_depth,
                    line_range: Some(range),
                    total_lines,
                    content: sliced,
                    vault_zone: None,
                    vault_status: None,
                    wikilinks: Vec::new(),
                    backlinks: Vec::new(),
                    extracted_leads: Vec::new(),
                    metadata: json!({
                        "provider": "monid:sft",
                        "endpoint": "/free/youtube/channel-videos",
                        "channel": channel,
                    }),
                    published_at: None,
                    updated_at: None,
                    observed_at: now_rfc3339(),
            ..Default::default()

                })
            }
        }
    }
}

pub struct MonidTikTokAdapter {
    client: Arc<MonidClient>,
}

enum TikTokTarget {
    Video(Option<String>),
    Profile(String),
}

impl MonidTikTokAdapter {
    pub fn new(client: Arc<MonidClient>) -> Self {
        Self { client }
    }

    fn parse_tiktok_locator(locator: &str) -> Option<TikTokTarget> {
        let parsed = Url::parse(locator.trim()).ok()?;
        let host = parsed.host_str()?.to_ascii_lowercase();
        let bare = host.strip_prefix("www.").unwrap_or(&host);
        if matches!(bare, "vm.tiktok.com" | "vt.tiktok.com") {
            return Some(TikTokTarget::Video(None));
        }
        if bare != "tiktok.com" && bare != "m.tiktok.com" {
            return None;
        }
        let segs: Vec<&str> = parsed
            .path_segments()
            .map(|c| c.filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        if let Some(pos) = segs.iter().position(|s| *s == "video" || *s == "photo") {
            let vid = segs.get(pos + 1).map(|s| (*s).to_string());
            return Some(TikTokTarget::Video(vid));
        }
        if segs.first().copied() == Some("t") {
            return Some(TikTokTarget::Video(None));
        }
        if let Some(first) = segs.first() {
            if first.starts_with('@') {
                return Some(TikTokTarget::Profile(
                    first.trim_start_matches('@').to_string(),
                ));
            }
        }
        None
    }
}

#[async_trait]
impl SourceAdapter for MonidTikTokAdapter {
    fn id(&self) -> &str {
        "monid:tiktok"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Monid SFT TikTok Search, Videos & Transcripts (Free)"
    }

    fn dialect_hint(&self) -> &str {
        "TikTok search, creator profiles, video listings, video details, transcripts, and comments via Monid sft /free/tiktok/*."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let q = query.trim();
        let (endpoint, output) = if q.starts_with('@') && !q.contains(char::is_whitespace) {
            let handle = q.trim_start_matches('@');
            let out = run_free_endpoint_schema_aware(
                &self.client,
                "sft",
                "/free/tiktok/videos",
                &[
                    ("handle", json!(handle)),
                    ("username", json!(handle)),
                    ("uniqueId", json!(handle)),
                    ("unique_id", json!(handle)),
                    ("url", json!(format!("https://www.tiktok.com/@{}", handle))),
                ],
                "handle",
                json!(handle),
            )
            .await?;
            ("/free/tiktok/videos", out)
        } else if let Some(TikTokTarget::Profile(handle)) = Self::parse_tiktok_locator(q) {
            let out = run_free_endpoint_schema_aware(
                &self.client,
                "sft",
                "/free/tiktok/videos",
                &[
                    ("handle", json!(&handle)),
                    ("username", json!(&handle)),
                    ("uniqueId", json!(&handle)),
                    ("unique_id", json!(&handle)),
                    ("url", json!(q)),
                ],
                "handle",
                json!(&handle),
            )
            .await?;
            ("/free/tiktok/videos", out)
        } else {
            let out = run_free_search_endpoint(
                &self.client,
                "sft",
                "/free/tiktok/search",
                query,
                max_results,
            )
            .await?;
            ("/free/tiktok/search", out)
        };

        let mut items = Vec::new();
        let mut seen = HashSet::new();
        collect_monid_items(
            &output,
            self.id(),
            "monid:sft",
            endpoint,
            MonidPlatformKind::TikTok,
            &mut items,
            &mut seen,
            max_results.max(1),
            0,
        );
        Ok(items)
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let target = Self::parse_tiktok_locator(locator)
            .ok_or_else(|| anyhow!("not a supported TikTok video or profile URL: {}", locator))?;
        match target {
            TikTokTarget::Video(video_id) => {
                let mut candidates = vec![
                    ("video", json!(locator)),
                    ("url", json!(locator)),
                    ("videoUrl", json!(locator)),
                    ("video_url", json!(locator)),
                ];
                if let Some(ref vid) = video_id {
                    candidates.push(("videoId", json!(vid)));
                    candidates.push(("video_id", json!(vid)));
                    candidates.push(("id", json!(vid)));
                }
                let (v_res, t_res, c_res) = tokio::join!(
                    run_free_endpoint_schema_aware(
                        &self.client,
                        "sft",
                        "/free/tiktok/video",
                        &candidates,
                        "video",
                        json!(locator),
                    ),
                    run_free_endpoint_schema_aware(
                        &self.client,
                        "sft",
                        "/free/tiktok/transcript",
                        &candidates,
                        "video",
                        json!(locator),
                    ),
                    run_free_endpoint_schema_aware(
                        &self.client,
                        "sft",
                        "/free/tiktok/comments",
                        &candidates,
                        "video",
                        json!(locator),
                    )
                );
                if v_res.is_err() && t_res.is_err() && c_res.is_err() {
                    let ve = v_res.err();
                    let te = t_res.err();
                    let ce = c_res.err();
                    let msg = format!(
                        "monid:tiktok open failed for {} (video: {}; transcript: {}; comments: {})",
                        locator,
                        ve.as_ref().map(|e| e.to_string()).unwrap_or_default(),
                        te.as_ref().map(|e| e.to_string()).unwrap_or_default(),
                        ce.as_ref().map(|e| e.to_string()).unwrap_or_default(),
                    );
                    let errs: Vec<anyhow::Error> = ve.into_iter().chain(te).chain(ce).collect();
                    return Err(prefer_structured_monid_err(errs, msg));
                }
                let mut sections = Vec::new();
                if let Ok(ref v) = v_res {
                    sections.push(render_generic_markdown("Video", v));
                }
                if let Ok(ref t) = t_res {
                    sections.push(render_transcript_markdown("Transcript", t));
                }
                if let Ok(ref c) = c_res {
                    sections.push(render_generic_markdown("Comments", c));
                }
                let combined = sections.join("\n\n");
                let (sliced, range, total_lines, read_depth) =
                    slice_lines(&combined, line_range, 160);
                let title = video_id
                    .as_deref()
                    .map(|id| format!("TikTok Video {}", id))
                    .unwrap_or_else(|| locator.to_string());
                Ok(OpenResponse {
                    locator: locator.to_string(),
                    canonical_key: canonicalize_locator(locator),
                    source: self.id().to_string(),
                    title,
                    tier: EvidenceTier::Primary,
                    read_depth,
                    line_range: Some(range),
                    total_lines,
                    content: sliced,
                    vault_zone: None,
                    vault_status: None,
                    wikilinks: Vec::new(),
                    backlinks: Vec::new(),
                    extracted_leads: Vec::new(),
                    metadata: json!({
                        "provider": "monid:sft",
                        "endpoints": ["/free/tiktok/video", "/free/tiktok/transcript", "/free/tiktok/comments"],
                        "video_id": video_id,
                    }),
                    published_at: None,
                    updated_at: None,
                    observed_at: now_rfc3339(),
            ..Default::default()

                })
            }
            TikTokTarget::Profile(handle) => {
                let candidates = [
                    ("handle", json!(&handle)),
                    ("username", json!(&handle)),
                    ("uniqueId", json!(&handle)),
                    ("unique_id", json!(&handle)),
                    ("url", json!(locator)),
                ];
                let (p_res, v_res) = tokio::join!(
                    run_free_endpoint_schema_aware(
                        &self.client,
                        "sft",
                        "/free/tiktok/profile",
                        &candidates,
                        "handle",
                        json!(&handle),
                    ),
                    run_free_endpoint_schema_aware(
                        &self.client,
                        "sft",
                        "/free/tiktok/videos",
                        &candidates,
                        "handle",
                        json!(&handle),
                    )
                );
                if p_res.is_err() && v_res.is_err() {
                    let pe = p_res.err();
                    let ve = v_res.err();
                    let msg = format!(
                        "monid:tiktok profile open failed for {} (profile: {}; videos: {})",
                        locator,
                        pe.as_ref().map(|e| e.to_string()).unwrap_or_default(),
                        ve.as_ref().map(|e| e.to_string()).unwrap_or_default(),
                    );
                    let errs: Vec<anyhow::Error> = pe.into_iter().chain(ve).collect();
                    return Err(prefer_structured_monid_err(errs, msg));
                }
                let mut sections = Vec::new();
                if let Ok(ref p) = p_res {
                    sections.push(render_generic_markdown(&format!("@{} Profile", handle), p));
                }
                if let Ok(ref v) = v_res {
                    sections.push(render_generic_markdown("Videos", v));
                }
                let combined = sections.join("\n\n");
                let (sliced, range, total_lines, read_depth) =
                    slice_lines(&combined, line_range, 160);
                Ok(OpenResponse {
                    locator: locator.to_string(),
                    canonical_key: canonicalize_locator(locator),
                    source: self.id().to_string(),
                    title: format!("@{} (TikTok)", handle),
                    tier: EvidenceTier::Primary,
                    read_depth,
                    line_range: Some(range),
                    total_lines,
                    content: sliced,
                    vault_zone: None,
                    vault_status: None,
                    wikilinks: Vec::new(),
                    backlinks: Vec::new(),
                    extracted_leads: Vec::new(),
                    metadata: json!({
                        "provider": "monid:sft",
                        "endpoints": ["/free/tiktok/profile", "/free/tiktok/videos"],
                        "handle": handle,
                    }),
                    published_at: None,
                    updated_at: None,
                    observed_at: now_rfc3339(),
            ..Default::default()

                })
            }
        }
    }
}

pub struct MonidInstagramAdapter {
    client: Arc<MonidClient>,
}

enum InstagramTarget {
    PostOrReel(String),
    Profile(String),
}

impl MonidInstagramAdapter {
    pub fn new(client: Arc<MonidClient>) -> Self {
        Self { client }
    }

    fn parse_instagram_locator(locator: &str) -> Option<InstagramTarget> {
        let parsed = Url::parse(locator.trim()).ok()?;
        let host = parsed.host_str()?.to_ascii_lowercase();
        let bare = host.strip_prefix("www.").unwrap_or(&host);
        if bare != "instagram.com" && bare != "instagr.am" {
            return None;
        }
        let segs: Vec<&str> = parsed
            .path_segments()
            .map(|c| c.filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        if segs.len() >= 2 && matches!(segs[0], "p" | "reel" | "reels" | "tv") {
            return Some(InstagramTarget::PostOrReel(segs[1].to_string()));
        }
        if let Some(first) = segs.first() {
            let handle = first.trim_start_matches('@');
            if !handle.is_empty()
                && !matches!(
                    handle.to_ascii_lowercase().as_str(),
                    "p" | "reel" | "reels" | "tv" | "explore" | "accounts" | "stories" | "direct"
                )
            {
                return Some(InstagramTarget::Profile(handle.to_string()));
            }
        }
        None
    }

    fn extract_instagram_handle_from_query(query: &str) -> Option<String> {
        let q = query.trim();
        if let Some(InstagramTarget::Profile(h)) = Self::parse_instagram_locator(q) {
            return Some(h);
        }
        for tok in q.split_whitespace() {
            if let Some(rest) = tok.strip_prefix('@') {
                let clean = rest.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.');
                if !clean.is_empty() {
                    return Some(clean.to_string());
                }
            }
            if let Some(InstagramTarget::Profile(h)) = Self::parse_instagram_locator(tok) {
                return Some(h);
            }
        }
        let first = q.split_whitespace().next()?;
        let clean = first
            .trim_start_matches('@')
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.');
        if clean.is_empty() {
            None
        } else {
            Some(clean.to_string())
        }
    }
}

#[async_trait]
impl SourceAdapter for MonidInstagramAdapter {
    fn id(&self) -> &str {
        "monid:instagram"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Monid SFT Instagram Profiles, Posts & Reels (Free)"
    }

    fn dialect_hint(&self) -> &str {
        "Instagram creator profile, posts, reels, and post comments via Monid sft /free/instagram/* (pass @username, handle, or instagram.com URL; open supports profile, post, and reel URLs)."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let handle = Self::extract_instagram_handle_from_query(query)
            .ok_or_else(|| anyhow!("monid:instagram requires a handle or instagram.com URL"))?;
        let wants_reels = query.to_ascii_lowercase().contains("reel");
        let endpoint = if wants_reels {
            "/free/instagram/reels"
        } else {
            "/free/instagram/posts"
        };
        let ig_url = format!("https://www.instagram.com/{}/", handle);
        let candidates = [
            ("handle", json!(&handle)),
            ("username", json!(&handle)),
            ("user", json!(&handle)),
            ("url", json!(&ig_url)),
        ];

        let output = run_free_endpoint_schema_aware(
            &self.client,
            "sft",
            endpoint,
            &candidates,
            "handle",
            json!(&handle),
        )
        .await?;

        let mut items = Vec::new();
        let mut seen = HashSet::new();
        collect_monid_items(
            &output,
            self.id(),
            "monid:sft",
            endpoint,
            MonidPlatformKind::Instagram,
            &mut items,
            &mut seen,
            max_results.max(1),
            0,
        );

        if items.is_empty() {
            if let Ok(prof) = run_free_endpoint_schema_aware(
                &self.client,
                "sft",
                "/free/instagram/profile",
                &candidates,
                "handle",
                json!(&handle),
            )
            .await
            {
                collect_monid_items(
                    &prof,
                    self.id(),
                    "monid:sft",
                    "/free/instagram/profile",
                    MonidPlatformKind::Instagram,
                    &mut items,
                    &mut seen,
                    max_results.max(1),
                    0,
                );
            }
        }

        Ok(items)
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let target = Self::parse_instagram_locator(locator)
            .ok_or_else(|| anyhow!("not a supported Instagram URL: {}", locator))?;
        match target {
            InstagramTarget::PostOrReel(shortcode) => {
                let output = run_free_endpoint_schema_aware(
                    &self.client,
                    "sft",
                    "/free/instagram/comments",
                    &[
                        ("post", json!(locator)),
                        ("url", json!(locator)),
                        ("postUrl", json!(locator)),
                        ("post_url", json!(locator)),
                        ("shortcode", json!(&shortcode)),
                        ("code", json!(&shortcode)),
                        ("id", json!(&shortcode)),
                    ],
                    "post",
                    json!(locator),
                )
                .await?;
                let rendered =
                    render_generic_markdown(&format!("Instagram {}", shortcode), &output);
                let (sliced, range, total_lines, read_depth) =
                    slice_lines(&rendered, line_range, 160);
                Ok(OpenResponse {
                    locator: locator.to_string(),
                    canonical_key: canonicalize_locator(locator),
                    source: self.id().to_string(),
                    title: format!("Instagram {}", shortcode),
                    tier: EvidenceTier::Primary,
                    read_depth,
                    line_range: Some(range),
                    total_lines,
                    content: sliced,
                    vault_zone: None,
                    vault_status: None,
                    wikilinks: Vec::new(),
                    backlinks: Vec::new(),
                    extracted_leads: Vec::new(),
                    metadata: json!({
                        "provider": "monid:sft",
                        "endpoint": "/free/instagram/comments",
                        "shortcode": shortcode,
                    }),
                    published_at: None,
                    updated_at: None,
                    observed_at: now_rfc3339(),
            ..Default::default()

                })
            }
            InstagramTarget::Profile(handle) => {
                let candidates = [
                    ("handle", json!(&handle)),
                    ("username", json!(&handle)),
                    ("user", json!(&handle)),
                    ("url", json!(locator)),
                ];
                let (prof_res, posts_res, reels_res) = tokio::join!(
                    run_free_endpoint_schema_aware(
                        &self.client,
                        "sft",
                        "/free/instagram/profile",
                        &candidates,
                        "handle",
                        json!(&handle),
                    ),
                    run_free_endpoint_schema_aware(
                        &self.client,
                        "sft",
                        "/free/instagram/posts",
                        &candidates,
                        "handle",
                        json!(&handle),
                    ),
                    run_free_endpoint_schema_aware(
                        &self.client,
                        "sft",
                        "/free/instagram/reels",
                        &candidates,
                        "handle",
                        json!(&handle),
                    )
                );
                if prof_res.is_err() && posts_res.is_err() && reels_res.is_err() {
                    let pre = prof_res.err();
                    let poe = posts_res.err();
                    let ree = reels_res.err();
                    let msg = format!(
                        "monid:instagram profile open failed for {} (profile: {}; posts: {}; reels: {})",
                        locator,
                        pre.as_ref().map(|e| e.to_string()).unwrap_or_default(),
                        poe.as_ref().map(|e| e.to_string()).unwrap_or_default(),
                        ree.as_ref().map(|e| e.to_string()).unwrap_or_default(),
                    );
                    let errs: Vec<anyhow::Error> = pre.into_iter().chain(poe).chain(ree).collect();
                    return Err(prefer_structured_monid_err(errs, msg));
                }
                let mut sections = Vec::new();
                if let Ok(ref p) = prof_res {
                    sections.push(render_generic_markdown(&format!("@{} Profile", handle), p));
                }
                if let Ok(ref po) = posts_res {
                    sections.push(render_generic_markdown("Posts", po));
                }
                if let Ok(ref r) = reels_res {
                    sections.push(render_generic_markdown("Reels", r));
                }
                let combined = sections.join("\n\n");
                let (sliced, range, total_lines, read_depth) =
                    slice_lines(&combined, line_range, 160);
                Ok(OpenResponse {
                    locator: locator.to_string(),
                    canonical_key: canonicalize_locator(locator),
                    source: self.id().to_string(),
                    title: format!("@{} (Instagram)", handle),
                    tier: EvidenceTier::Primary,
                    read_depth,
                    line_range: Some(range),
                    total_lines,
                    content: sliced,
                    vault_zone: None,
                    vault_status: None,
                    wikilinks: Vec::new(),
                    backlinks: Vec::new(),
                    extracted_leads: Vec::new(),
                    metadata: json!({
                        "provider": "monid:sft",
                        "endpoints": ["/free/instagram/profile", "/free/instagram/posts", "/free/instagram/reels"],
                        "handle": handle,
                    }),
                    published_at: None,
                    updated_at: None,
                    observed_at: now_rfc3339(),
            ..Default::default()

                })
            }
        }
    }
}

pub struct MonidLinkedInAdapter {
    client: Arc<MonidClient>,
}

impl MonidLinkedInAdapter {
    pub fn new(client: Arc<MonidClient>) -> Self {
        Self { client }
    }
}

#[async_trait]
impl SourceAdapter for MonidLinkedInAdapter {
    fn id(&self) -> &str {
        "monid:linkedin"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Monid SFT LinkedIn Search (Free, 4/day cap)"
    }

    fn dialect_hint(&self) -> &str {
        "LinkedIn public profile, company, and post search via Monid sft /free/linkedin/search (strict 4/day shared quota breaker)."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let output = run_free_search_endpoint(
            &self.client,
            "sft",
            "/free/linkedin/search",
            query,
            max_results,
        )
        .await?;
        let mut items = Vec::new();
        let mut seen = HashSet::new();
        collect_monid_items(
            &output,
            self.id(),
            "monid:sft",
            "/free/linkedin/search",
            MonidPlatformKind::LinkedIn,
            &mut items,
            &mut seen,
            max_results.max(1),
            0,
        );
        Ok(items)
    }
}

pub struct MonidTinyFishSearchAdapter {
    client: Arc<MonidClient>,
}

impl MonidTinyFishSearchAdapter {
    pub fn new(client: Arc<MonidClient>) -> Self {
        Self { client }
    }
}

#[async_trait]
impl SourceAdapter for MonidTinyFishSearchAdapter {
    fn id(&self) -> &str {
        "monid:tinyfish_search"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Monid TinyFish Web Search (Free)"
    }

    fn dialect_hint(&self) -> &str {
        "Free general web search via Monid tinyfish /free/search (GET queryParams)."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let output = self
            .client
            .run_endpoint(
                "tinyfish",
                "/free/search",
                json!({ "query": query }),
                &MonidExecutionPolicy::free_only(),
            )
            .await?;
        let mut items = Vec::new();
        let mut seen = HashSet::new();
        collect_monid_items(
            &output,
            self.id(),
            "monid:tinyfish",
            "/free/search",
            MonidPlatformKind::GenericWeb,
            &mut items,
            &mut seen,
            max_results.max(1),
            0,
        );
        Ok(items)
    }
}

// ---------------------------------------------------------------------------
// Dynamic explicit endpoint support: "monid:<provider>:/<endpoint>"
// ---------------------------------------------------------------------------

pub fn parse_explicit_monid_endpoint(spec: &str) -> Option<(String, String)> {
    let rest = spec.trim().strip_prefix("monid:")?;
    let (provider_raw, ep_raw) = rest.split_once(':')?;
    let provider = provider_raw.trim();
    let ep_tail = ep_raw.trim().trim_start_matches('/');
    if provider.is_empty()
        || ep_tail.is_empty()
        || provider.contains('/')
        || provider.contains(':')
        || provider.chars().any(char::is_whitespace)
    {
        return None;
    }
    Some((provider.to_string(), format!("/{}", ep_tail)))
}

pub struct MonidDynamicEndpointAdapter {
    client: Arc<MonidClient>,
    id: String,
    provider: String,
    endpoint: String,
    policy: MonidExecutionPolicy,
    display: String,
    hint: String,
}

impl MonidDynamicEndpointAdapter {
    pub fn new(
        client: Arc<MonidClient>,
        provider: impl Into<String>,
        endpoint: impl Into<String>,
        policy: MonidExecutionPolicy,
    ) -> Self {
        let provider = provider.into().trim().to_string();
        let endpoint = normalize_endpoint(&endpoint.into());
        let id = format!("monid:{}:{}", provider, endpoint);
        let display = format!("Monid Explicit Endpoint ({} {})", provider, endpoint);
        let hint = format!(
            "Explicit Monid endpoint {}{} (allow_paid={}, max_usd=${:.4})",
            provider, endpoint, policy.allow_paid, policy.max_usd
        );
        Self {
            client,
            id,
            provider,
            endpoint,
            policy,
            display,
            hint,
        }
    }

    pub fn from_spec(
        client: Arc<MonidClient>,
        spec: &str,
        policy: MonidExecutionPolicy,
    ) -> Option<Self> {
        let (provider, endpoint) = parse_explicit_monid_endpoint(spec)?;
        Some(Self::new(client, provider, endpoint, policy))
    }
}

#[async_trait]
impl SourceAdapter for MonidDynamicEndpointAdapter {
    fn id(&self) -> &str {
        &self.id
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        &self.display
    }

    fn dialect_hint(&self) -> &str {
        &self.hint
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let (meta, schema) = self
            .client
            .inspect_endpoint_with_schema(&self.provider, &self.endpoint)
            .await?;
        let resolved_schema = schema.or_else(|| {
            self.client
                .cached_input_schema(&self.provider, &self.endpoint)
        });
        let input = build_search_input_from_schema(resolved_schema.as_ref(), query, max_results);
        let output = self
            .client
            .run_endpoint_with_verified_meta(&meta, input, &self.policy)
            .await?;

        let mut items = Vec::new();
        let mut seen = HashSet::new();
        collect_monid_items(
            &output,
            &self.id,
            &format!("monid:{}", self.provider),
            &self.endpoint,
            MonidPlatformKind::GenericWeb,
            &mut items,
            &mut seen,
            max_results.max(1),
            0,
        );
        Ok(items)
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let loc = locator.trim();
        if !loc.starts_with("http://") && !loc.starts_with("https://") {
            return Err(anyhow!(
                "source '{}' only supports HTTP(S) locators in open()",
                self.id
            ));
        }
        let (meta, schema) = self
            .client
            .inspect_endpoint_with_schema(&self.provider, &self.endpoint)
            .await?;
        let input = build_input_from_schema(
            schema.as_ref(),
            &[
                ("urls", json!([loc])),
                ("url", json!(loc)),
                ("query", json!(loc)),
            ],
            "url",
            json!(loc),
        );
        let output = self
            .client
            .run_endpoint_with_verified_meta(&meta, input, &self.policy)
            .await?;
        let rendered = render_generic_markdown(loc, &output);
        let (sliced, range, total_lines, read_depth) = slice_lines(&rendered, line_range, 160);
        Ok(OpenResponse {
            locator: loc.to_string(),
            canonical_key: canonicalize_locator(loc),
            source: self.id.clone(),
            title: loc.to_string(),
            tier: EvidenceTier::Primary,
            read_depth,
            line_range: Some(range),
            total_lines,
            content: sliced,
            vault_zone: None,
            vault_status: None,
            wikilinks: Vec::new(),
            backlinks: Vec::new(),
            extracted_leads: Vec::new(),
            metadata: json!({
                "provider": format!("monid:{}", self.provider),
                "endpoint": self.endpoint,
            }),
            published_at: None,
            updated_at: None,
            observed_at: now_rfc3339(),
            ..Default::default()

        })
    }
}

fn render_transcript_markdown(heading: &str, val: &Value) -> String {
    if let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        return format!("## {}\n\n{}", heading, s);
    }
    if let Some(s) = val
        .get("transcript")
        .or_else(|| val.get("text"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return format!("## {}\n\n{}", heading, s);
    }
    if let Some(arr) = val
        .get("transcript")
        .or_else(|| val.get("segments"))
        .or_else(|| val.get("captions"))
        .and_then(|v| v.as_array())
        .or_else(|| val.as_array())
    {
        let lines: Vec<String> = arr
            .iter()
            .filter_map(|seg| {
                let text = seg
                    .get("text")
                    .or_else(|| seg.get("line"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())?;
                let start = seg
                    .get("start")
                    .or_else(|| seg.get("offset"))
                    .and_then(parse_json_f64);
                Some(match start {
                    Some(t) => format!("[{:.1}s] {}", t, text),
                    None => text.to_string(),
                })
            })
            .collect();
        if !lines.is_empty() {
            return format!("## {}\n\n{}", heading, lines.join("\n"));
        }
    }
    render_generic_markdown(heading, val)
}

fn render_generic_markdown(heading: &str, val: &Value) -> String {
    let mut lines = vec![format!("## {}", heading)];
    match val {
        Value::String(s) => {
            if !s.trim().is_empty() {
                lines.push(s.trim().to_string());
            }
        }
        Value::Array(arr) => {
            for (idx, el) in arr.iter().take(60).enumerate() {
                lines.push(format!("{}. {}", idx + 1, summarize_json_entry(el)));
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                match v {
                    Value::Null => {}
                    Value::String(s) if !s.trim().is_empty() => {
                        lines.push(format!("- **{}**: {}", k, s.trim()));
                    }
                    Value::Number(_) | Value::Bool(_) => {
                        lines.push(format!("- **{}**: {}", k, v));
                    }
                    Value::Array(arr) => {
                        lines.push(format!("\n### {} ({})", k, arr.len()));
                        for item in arr.iter().take(50) {
                            lines.push(format!("- {}", summarize_json_entry(item)));
                        }
                    }
                    Value::Object(_) => {
                        lines.push(format!("- **{}**: {}", k, summarize_json_entry(v)));
                    }
                    _ => {}
                }
            }
        }
        _ => lines.push(val.to_string()),
    }
    lines.join("\n")
}

fn summarize_json_entry(val: &Value) -> String {
    match val {
        Value::String(s) => s.trim().to_string(),
        Value::Object(map) => {
            let mut parts = Vec::new();
            for k in [
                "title",
                "name",
                "username",
                "author",
                "text",
                "body",
                "caption",
                "selftext",
                "description",
                "snippet",
                "url",
                "permalink",
                "score",
            ] {
                if let Some(v) = map.get(k).filter(|v| !v.is_null()) {
                    let s = v
                        .as_str()
                        .map(|t| t.trim().to_string())
                        .unwrap_or_else(|| v.to_string());
                    if !s.is_empty() {
                        parts.push(format!("{}: {}", k, s));
                    }
                }
            }
            if parts.is_empty() {
                serde_json::to_string(val).unwrap_or_default()
            } else {
                parts.join(" | ")
            }
        }
        _ => val.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    struct CapturedRequest {
        method: String,
        target: String,
        headers: HashMap<String, String>,
        body: String,
    }

    async fn read_http_request(stream: &mut TcpStream) -> Option<CapturedRequest> {
        let mut raw = Vec::with_capacity(4096);
        let mut buf = [0u8; 4096];
        let header_end;
        loop {
            let n = stream.read(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
        }
        let header_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
        let mut lines = header_str.lines();
        let request_line = lines.next()?;
        let mut req_parts = request_line.split_whitespace();
        let method = req_parts.next()?.to_string();
        let target = req_parts.next()?.to_string();

        let mut headers = HashMap::new();
        let mut content_length = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vt = v.trim().to_string();
                if kl == "content-length" {
                    content_length = vt.parse::<usize>().unwrap_or(0);
                }
                headers.insert(kl, vt);
            }
        }

        while raw.len() < header_end + content_length {
            let n = stream.read(&mut buf).await.ok()?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
        let body_end = (header_end + content_length).min(raw.len());
        let body = String::from_utf8_lossy(&raw[header_end..body_end]).to_string();
        Some(CapturedRequest {
            method,
            target,
            headers,
            body,
        })
    }

    async fn write_json_response(
        stream: &mut TcpStream,
        status: &str,
        extra_headers: &[(&str, &str)],
        body: &str,
    ) {
        let mut hdr = format!(
            "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            status,
            body.len()
        );
        for (k, v) in extra_headers {
            hdr.push_str(&format!("{}: {}\r\n", k, v));
        }
        hdr.push_str("\r\n");
        let _ = stream.write_all(hdr.as_bytes()).await;
        let _ = stream.write_all(body.as_bytes()).await;
    }

    fn mock_secrets() -> SecretStore {
        let mut map = HashMap::new();
        map.insert("MONID_API_KEY".to_string(), "mock-monid-token".to_string());
        SecretStore::from_in_memory(map)
    }

    #[test]
    fn test_monid_endpoint_meta_is_strictly_free() {
        let free_meta = MonidEndpointMeta {
            provider: "sft".into(),
            endpoint: "/free/x/search".into(),
            tags: vec!["social".into(), "FREE".into()],
            price_usd: 0.0,
            price_type: "free".into(),
            method: "POST".into(),
            input_location: "body".into(),
            health_status: Some("healthy".into()),
            p50_ms: Some(120),
            limits: None,
            cached_at_unix: 100,
        };
        assert!(free_meta.is_strictly_free());

        let missing_tag = MonidEndpointMeta {
            tags: vec!["social".into()],
            ..free_meta.clone()
        };
        assert!(!missing_tag.is_strictly_free());

        let nonzero_price = MonidEndpointMeta {
            price_usd: 0.001,
            ..free_meta.clone()
        };
        assert!(!nonzero_price.is_strictly_free());

        let nan_price = MonidEndpointMeta {
            price_usd: f64::NAN,
            ..free_meta.clone()
        };
        assert!(!nan_price.is_strictly_free());

        let inf_price = MonidEndpointMeta {
            price_usd: f64::INFINITY,
            ..free_meta
        };
        assert!(!inf_price.is_strictly_free());
    }

    #[test]
    fn test_parse_explicit_monid_endpoint_and_x_dialect_hint() {
        assert_eq!(
            parse_explicit_monid_endpoint("monid:tinyfish:/search"),
            Some(("tinyfish".to_string(), "/search".to_string()))
        );
        assert_eq!(
            parse_explicit_monid_endpoint("monid:tinyfish:search"),
            Some(("tinyfish".to_string(), "/search".to_string()))
        );
        assert_eq!(
            parse_explicit_monid_endpoint("  monid:sft:/free/x/search "),
            Some(("sft".to_string(), "/free/x/search".to_string()))
        );
        assert_eq!(parse_explicit_monid_endpoint("monid:x"), None);
        assert_eq!(parse_explicit_monid_endpoint("monid::/search"), None);
        assert_eq!(parse_explicit_monid_endpoint("monid:tinyfish:/"), None);
        assert_eq!(parse_explicit_monid_endpoint("monid:tinyfish:"), None);
        assert_eq!(parse_explicit_monid_endpoint("composio:reddit"), None);

        let tmp = tempfile::tempdir().unwrap();
        let client = Arc::new(MonidClient::with_config(
            mock_secrets(),
            "http://127.0.0.1:1",
            tmp.path().to_path_buf(),
        ));
        let x_adapter = MonidXAdapter::new(client);
        let hint = x_adapter.dialect_hint();
        assert!(hint.contains("Google Search"));
        assert!(hint.contains("NOT X real-time"));
        assert!(hint.contains("after:YYYY-MM-DD"));
        assert!(hint.contains("before:YYYY-MM-DD"));
        assert!(hint.contains("since:"));
        assert!(hint.contains("until:"));
    }

    #[tokio::test]
    async fn test_paid_gate_blocks_with_zero_run_calls_and_budget_cap() {
        let run_calls = Arc::new(AtomicUsize::new(0));
        let inspect_calls = Arc::new(AtomicUsize::new(0));
        let run_c = run_calls.clone();
        let ins_c = inspect_calls.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{}", addr);

        let srv = tokio::spawn(async move {
            for _ in 0..20 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let rc = run_c.clone();
                let ic = ins_c.clone();
                tokio::spawn(async move {
                    let Some(req) = read_http_request(&mut stream).await else {
                        return;
                    };
                    if req.target == "/v1/inspect" {
                        assert_eq!(req.method, "POST");
                        ic.fetch_add(1, Ordering::SeqCst);
                        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
                        let ep = parsed.get("endpoint").and_then(|v| v.as_str()).unwrap_or("");
                        let price_val = if ep == "/expensive" { 0.10 } else { 0.03 };
                        let resp = json!({
                            "provider": "tinyfish",
                            "endpoint": ep,
                            "tags": ["paid", "web"],
                            "price": {
                                "type": "fixed",
                                "amount": { "value": price_val, "currency": "USD" }
                            },
                            "method": "GET",
                            "input": { "queryParams": { "properties": { "query": { "type": "string" } } } }
                        });
                        write_json_response(&mut stream, "200 OK", &[], &resp.to_string()).await;
                    } else if req.target == "/v1/run" {
                        assert_eq!(req.method, "POST");
                        rc.fetch_add(1, Ordering::SeqCst);
                        let resp = json!({
                            "runId": "run_paid_1",
                            "status": "COMPLETED",
                            "providerResponse": {
                                "httpStatus": 200,
                                "data": {
                                    "results": [{
                                        "url": "https://example.com/paid",
                                        "title": "Paid Result",
                                        "description": "Paid content"
                                    }]
                                }
                            }
                        });
                        write_json_response(&mut stream, "200 OK", &[], &resp.to_string()).await;
                    } else {
                        write_json_response(&mut stream, "404 Not Found", &[], "{}").await;
                    }
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let client = Arc::new(
            MonidClient::with_config(mock_secrets(), &base, tmp.path().to_path_buf())
                .with_poll_interval_ms(5),
        );

        // 1. Default policy (allow_paid=false) blocks paid endpoint with 0 /v1/run calls
        let err_default = client
            .run_endpoint(
                "tinyfish",
                "/search",
                json!({ "query": "rust" }),
                &MonidExecutionPolicy::default(),
            )
            .await
            .unwrap_err();
        assert!(is_monid_paid_blocked(&err_default));
        assert!(err_default.to_string().contains("--allow-paid-monid"));
        assert!(err_default.to_string().contains("$0.0300"));
        assert_eq!(inspect_calls.load(Ordering::SeqCst), 1);
        assert_eq!(run_calls.load(Ordering::SeqCst), 0);

        // 2. Explicit allow_paid=true but price $0.10 > max_usd $0.05 -> budget exceeded, 0 /v1/run calls
        let policy_cap = MonidExecutionPolicy {
            allow_paid: true,
            max_usd: 0.05,
        };
        let err_cap = client
            .run_endpoint("tinyfish", "/expensive", json!({ "query": "rust" }), &policy_cap)
            .await
            .unwrap_err();
        assert!(is_monid_budget_exceeded(&err_cap));
        assert!(err_cap.to_string().contains("monid_budget_exceeded:"));
        assert!(err_cap.to_string().contains("$0.1000"));
        assert!(err_cap.to_string().contains("$0.0500"));
        assert_eq!(run_calls.load(Ordering::SeqCst), 0);

        // 3. Explicit allow_paid=true and price $0.03 <= max_usd $0.05 -> executes /v1/run via dynamic adapter
        let dyn_adapter = MonidDynamicEndpointAdapter::from_spec(
            client.clone(),
            "monid:tinyfish:/search",
            policy_cap,
        )
        .unwrap();
        let hits = dyn_adapter.search("rust", 5).await.unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].locator, "https://example.com/paid");
        assert_eq!(run_calls.load(Ordering::SeqCst), 1);

        srv.abort();
    }

    #[tokio::test]
    async fn test_run_polling_non2xx_and_tinyfish_queryparams_vs_fetch_body() {
        let poll_count = Arc::new(AtomicUsize::new(0));
        let seen_search_envelope = Arc::new(AtomicBool::new(false));
        let seen_fetch_envelope = Arc::new(AtomicBool::new(false));
        let seen_auth_header = Arc::new(AtomicBool::new(false));
        let seen_client_header = Arc::new(AtomicBool::new(false));

        let pc = poll_count.clone();
        let ss = seen_search_envelope.clone();
        let sf = seen_fetch_envelope.clone();
        let sa = seen_auth_header.clone();
        let sc = seen_client_header.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{}", addr);

        let srv = tokio::spawn(async move {
            for _ in 0..30 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let pc = pc.clone();
                let ss = ss.clone();
                let sf = sf.clone();
                let sa = sa.clone();
                let sc = sc.clone();
                tokio::spawn(async move {
                    let Some(req) = read_http_request(&mut stream).await else {
                        return;
                    };
                    if req.headers.get("authorization").map(String::as_str)
                        == Some("Bearer mock-monid-token")
                    {
                        sa.store(true, Ordering::SeqCst);
                    }
                    if req.headers.get("x-monid-client").map(String::as_str) == Some(concat!("wrr/", env!("CARGO_PKG_VERSION"))) {
                        sc.store(true, Ordering::SeqCst);
                    }
                    if req.target == "/v1/inspect" {
                        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
                        let ep = parsed["endpoint"].as_str().unwrap_or("");
                        let resp = if ep == "/free/search" {
                            json!({
                                "provider": "tinyfish",
                                "endpoint": "/free/search",
                                "tags": ["free", "web"],
                                "price": { "type": "free", "amount": { "value": 0.0, "currency": "USD" } },
                                "method": "GET",
                                "input": { "queryParams": { "properties": { "query": { "type": "string" } } } }
                            })
                        } else {
                            json!({
                                "provider": "tinyfish",
                                "endpoint": "/free/fetch",
                                "tags": ["free", "fetch"],
                                "price": { "type": "free", "amount": { "value": 0.0, "currency": "USD" } },
                                "method": "POST",
                                "input": { "body": { "properties": { "urls": { "type": "array" } } } }
                            })
                        };
                        write_json_response(&mut stream, "200 OK", &[], &resp.to_string()).await;
                    } else if req.target == "/v1/run" {
                        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
                        let ep = parsed["endpoint"].as_str().unwrap_or("");
                        if ep == "/free/search" {
                            assert!(parsed["input"].get("queryParams").is_some());
                            assert!(parsed["input"].get("body").is_none());
                            assert_eq!(parsed["input"]["queryParams"]["query"], "rust tokio");
                            ss.store(true, Ordering::SeqCst);
                            // Non-2xx (e.g. 202 or 422) JSON with runId & status must be accepted
                            let resp = json!({
                                "runId": "run_search_1",
                                "status": "RUNNING"
                            });
                            write_json_response(
                                &mut stream,
                                "422 Unprocessable Entity",
                                &[],
                                &resp.to_string(),
                            )
                            .await;
                        } else {
                            assert!(parsed["input"].get("body").is_some());
                            assert!(parsed["input"].get("queryParams").is_none());
                            assert_eq!(parsed["input"]["body"]["urls"][0], "https://example.com/doc");
                            assert_eq!(parsed["input"]["body"]["format"], "markdown");
                            sf.store(true, Ordering::SeqCst);
                            let resp = json!({
                                "runId": "run_fetch_1",
                                "status": "RUNNING"
                            });
                            write_json_response(&mut stream, "202 Accepted", &[], &resp.to_string())
                                .await;
                        }
                    } else if req.target == "/v1/runs/run_search_1" {
                        assert_eq!(req.method, "GET");
                        let n = pc.fetch_add(1, Ordering::SeqCst);
                        let resp = if n == 0 {
                            json!({ "runId": "run_search_1", "status": "RUNNING" })
                        } else {
                            json!({
                                "runId": "run_search_1",
                                "status": "COMPLETED",
                                "providerResponse": {
                                    "httpStatus": 200,
                                    "data": {
                                        "results": [{
                                            "url": "https://tokio.rs/tutorial",
                                            "title": "Tokio Tutorial",
                                            "description": "Async runtime for Rust"
                                        }]
                                    }
                                }
                            })
                        };
                        write_json_response(&mut stream, "200 OK", &[], &resp.to_string()).await;
                    } else if req.target == "/v1/runs/run_fetch_1" {
                        let resp = json!({
                            "runId": "run_fetch_1",
                            "status": "COMPLETED",
                            "providerResponse": {
                                "httpStatus": 200,
                                "data": {
                                    "results": [{
                                        "title": "Doc Page",
                                        "markdown": "# Doc Page\n\nLine 2 content"
                                    }],
                                    "errors": []
                                }
                            }
                        });
                        write_json_response(&mut stream, "200 OK", &[], &resp.to_string()).await;
                    } else {
                        write_json_response(&mut stream, "404 Not Found", &[], "{}").await;
                    }
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let client = Arc::new(
            MonidClient::with_config(mock_secrets(), &base, tmp.path().to_path_buf())
                .with_poll_interval_ms(5),
        );

        let search_adapter = MonidTinyFishSearchAdapter::new(client.clone());
        let results = search_adapter.search("rust tokio", 5).await.unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].locator, "https://tokio.rs/tutorial");
        assert!(seen_search_envelope.load(Ordering::SeqCst));
        assert!(poll_count.load(Ordering::SeqCst) >= 2);
        assert!(seen_auth_header.load(Ordering::SeqCst));
        assert!(seen_client_header.load(Ordering::SeqCst));

        let open_res = client
            .tinyfish_fetch(
                "https://example.com/doc",
                None,
                &MonidExecutionPolicy::default(),
            )
            .await
            .unwrap();
        assert!(seen_fetch_envelope.load(Ordering::SeqCst));
        assert_eq!(open_res.source, "monid:tinyfish_fetch");
        assert_eq!(open_res.metadata["provider"], "monid:tinyfish");
        assert_eq!(open_res.metadata["endpoint"], "/free/fetch");
        assert_eq!(open_res.metadata["open_fallback_stage"], 1.5);
        assert!(open_res.content.contains("# Doc Page"));

        srv.abort();
    }

    #[tokio::test]
    async fn test_sft_shared_hourly_and_linkedin_daily_breakers() {
        let run_calls = Arc::new(AtomicUsize::new(0));
        let rc = run_calls.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{}", addr);

        let srv = tokio::spawn(async move {
            for _ in 0..150 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let rc = rc.clone();
                tokio::spawn(async move {
                    let Some(req) = read_http_request(&mut stream).await else {
                        return;
                    };
                    if req.target == "/v1/inspect" {
                        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
                        let ep = parsed["endpoint"].as_str().unwrap_or("");
                        let resp = json!({
                            "provider": "sft",
                            "endpoint": ep,
                            "tags": ["free"],
                            "price": { "type": "free", "amount": { "value": 0.0, "currency": "USD" } },
                            "method": "POST",
                            "input": { "body": {} }
                        });
                        write_json_response(&mut stream, "200 OK", &[], &resp.to_string()).await;
                    } else if req.target == "/v1/run" {
                        assert_eq!(req.method, "POST");
                        rc.fetch_add(1, Ordering::SeqCst);
                        let resp = json!({
                            "runId": "run_sft_ok",
                            "status": "COMPLETED",
                            "providerResponse": {
                                "httpStatus": 200,
                                "data": {
                                    "results": [{
                                        "url": "https://x.com/user/status/123456",
                                        "title": "X Post",
                                        "snippet": "Hello world"
                                    }]
                                }
                            }
                        });
                        write_json_response(&mut stream, "200 OK", &[], &resp.to_string()).await;
                    } else {
                        write_json_response(&mut stream, "404 Not Found", &[], "{}").await;
                    }
                });
            }
        });

        // Part A: LinkedIn 4/day breaker (while general sft remains open up to 40/hr)
        let tmp_li = tempfile::tempdir().unwrap();
        let client_li = Arc::new(
            MonidClient::with_config(mock_secrets(), &base, tmp_li.path().to_path_buf())
                .with_poll_interval_ms(1),
        );
        let li_adapter = MonidLinkedInAdapter::new(client_li.clone());
        for i in 0..4 {
            let res = li_adapter.search(&format!("rust {}", i), 3).await;
            assert!(res.is_ok(), "linkedin call {} should succeed", i);
        }
        let err_li = li_adapter.search("rust 5th", 3).await.unwrap_err();
        assert!(is_monid_quota_error(&err_li));
        assert!(err_li.to_string().contains("monid_sft_quota_guard:"));
        assert_eq!(run_calls.load(Ordering::SeqCst), 4);

        // Same shared quota still allows non-LinkedIn sft calls (only 4/40 used)
        let x_adapter = MonidXAdapter::new(client_li.clone());
        assert!(x_adapter.search("rust", 3).await.is_ok());
        assert_eq!(run_calls.load(Ordering::SeqCst), 5);

        // Part B: 40/hour shared sft breaker across endpoints
        let tmp_hr = tempfile::tempdir().unwrap();
        let client_hr = Arc::new(
            MonidClient::with_config(mock_secrets(), &base, tmp_hr.path().to_path_buf())
                .with_poll_interval_ms(1),
        );
        let x_hr = MonidXAdapter::new(client_hr.clone());
        let reddit_hr = MonidRedditAdapter::new(client_hr.clone());
        for i in 0..40 {
            let ok = if i % 2 == 0 {
                x_hr.search("rust", 2).await.is_ok()
            } else {
                reddit_hr.search("rust", 2).await.is_ok()
            };
            assert!(ok, "sft call {} should succeed", i);
        }
        let before_41st = run_calls.load(Ordering::SeqCst);
        let err_41st = reddit_hr.search("rust 41st", 2).await.unwrap_err();
        assert!(is_monid_quota_error(&err_41st));
        assert!(err_41st.to_string().contains("sft:hourly"));
        assert_eq!(
            run_calls.load(Ordering::SeqCst),
            before_41st,
            "41st sft call must NOT invoke POST /v1/run"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn test_429_cooldown_persists_across_clients() {
        let run_calls = Arc::new(AtomicUsize::new(0));
        let rc = run_calls.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{}", addr);

        let srv = tokio::spawn(async move {
            for _ in 0..10 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let rc = rc.clone();
                tokio::spawn(async move {
                    let Some(req) = read_http_request(&mut stream).await else {
                        return;
                    };
                    if req.target == "/v1/inspect" {
                        let resp = json!({
                            "provider": "sft",
                            "endpoint": "/free/x/search",
                            "tags": ["free"],
                            "price": { "type": "free", "amount": { "value": 0.0, "currency": "USD" } },
                            "method": "POST",
                            "input": { "body": {} }
                        });
                        write_json_response(&mut stream, "200 OK", &[], &resp.to_string()).await;
                    } else if req.target == "/v1/run" {
                        assert_eq!(req.method, "POST");
                        rc.fetch_add(1, Ordering::SeqCst);
                        write_json_response(
                            &mut stream,
                            "429 Too Many Requests",
                            &[("Retry-After", "120")],
                            r#"{"error":"rate limited"}"#,
                        )
                        .await;
                    }
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let client1 = MonidClient::with_config(mock_secrets(), &base, tmp.path().to_path_buf())
            .with_poll_interval_ms(1);
        let err1 = client1
            .run_endpoint(
                "sft",
                "/free/x/search",
                json!({ "query": "test" }),
                &MonidExecutionPolicy::default(),
            )
            .await
            .unwrap_err();
        assert!(is_monid_quota_error(&err1));
        assert!(err1.to_string().contains("retry_after=120s"));
        assert_eq!(run_calls.load(Ordering::SeqCst), 1);
        assert!(tmp.path().join("monid_quota.json").is_file());

        // New client pointing at same cache_dir observes persisted cooldown -> 0 /v1/run calls
        let client2 = MonidClient::with_config(mock_secrets(), &base, tmp.path().to_path_buf())
            .with_poll_interval_ms(1);
        let err2 = client2
            .run_endpoint(
                "sft",
                "/free/reddit/search",
                json!({ "query": "test2" }),
                &MonidExecutionPolicy::default(),
            )
            .await
            .unwrap_err();
        assert!(is_monid_quota_error(&err2));
        assert!(err2.to_string().contains("cooldown"));
        assert_eq!(run_calls.load(Ordering::SeqCst), 1);

        srv.abort();
    }

    #[tokio::test]
    async fn test_discovery_cache_ttl_and_doctor_channels() {
        let discover_calls = Arc::new(AtomicUsize::new(0));
        let balance_calls = Arc::new(AtomicUsize::new(0));
        let dc = discover_calls.clone();
        let bc = balance_calls.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{}", addr);

        let srv = tokio::spawn(async move {
            for _ in 0..10 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let dc = dc.clone();
                let bc = bc.clone();
                tokio::spawn(async move {
                    let Some(req) = read_http_request(&mut stream).await else {
                        return;
                    };
                    if req.target == "/v1/wallet/balance" {
                        assert_eq!(req.method, "GET");
                        bc.fetch_add(1, Ordering::SeqCst);
                        let resp = json!({
                            "balance": { "value": 4.25, "currency": "USD" },
                            "held": { "value": 0.10, "currency": "USD" }
                        });
                        write_json_response(&mut stream, "200 OK", &[], &resp.to_string()).await;
                    } else if req.target == "/v1/discover" {
                        dc.fetch_add(1, Ordering::SeqCst);
                        let resp = json!({
                            "results": [
                                {
                                    "provider": "sft",
                                    "endpoint": "/free/x/search",
                                    "tags": ["free", "social"],
                                    "price": { "type": "free", "amount": { "value": 0.0, "currency": "USD" } },
                                    "metrics": { "status": "healthy", "runTimeMs": { "p50": 210, "p95": 450 } }
                                },
                                {
                                    "provider": "tinyfish",
                                    "endpoint": "/free/fetch",
                                    "tags": ["free", "fetch"],
                                    "price": { "type": "free", "amount": { "value": 0.0, "currency": "USD" } },
                                    "metrics": { "status": "healthy", "runTimeMs": { "p50": 320, "p95": 900 } }
                                }
                            ]
                        });
                        write_json_response(&mut stream, "200 OK", &[], &resp.to_string()).await;
                    } else {
                        write_json_response(&mut stream, "404 Not Found", &[], "{}").await;
                    }
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let client = MonidClient::with_config(mock_secrets(), &base, tmp.path().to_path_buf())
            .with_discovery_ttl_secs(900);

        // Offline probe without network calls
        let offline = client.probe_doctor_channels(false).await;
        assert_eq!(offline.len(), 8);
        assert_eq!(balance_calls.load(Ordering::SeqCst), 0);
        assert_eq!(discover_calls.load(Ordering::SeqCst), 0);

        // Live probe forces discover + balance
        let live_ch = client.probe_doctor_channels(true).await;
        assert_eq!(live_ch.len(), 8);
        assert_eq!(balance_calls.load(Ordering::SeqCst), 1);
        assert_eq!(discover_calls.load(Ordering::SeqCst), 1);
        assert!(tmp.path().join("monid_discovery.json").is_file());

        let primary_count = live_ch
            .iter()
            .filter(|c| c.category == "primary_source")
            .count();
        assert_eq!(primary_count, 7);

        let fetch_ch = live_ch
            .iter()
            .find(|c| c.id == "monid:tinyfish_fetch")
            .unwrap();
        assert_eq!(fetch_ch.category, "open_fallback");
        assert!(fetch_ch.detail.contains("excluded from query fan-out"));
        assert!(fetch_ch.detail.contains("$4.2500"));
        assert!(fetch_ch.detail.contains("sft_quota=0/40h 0/160d linkedin=0/4d"));

        // Non-forced discover hits cache (still 1 discover call total)
        let cached = client.discover("search", Some(50), None, false).await.unwrap();
        assert_eq!(cached.len(), 2);
        assert_eq!(discover_calls.load(Ordering::SeqCst), 1);

        // Forced discover refreshes live
        let refreshed = client.discover("search", Some(50), None, true).await.unwrap();
        assert_eq!(refreshed.len(), 2);
        assert_eq!(discover_calls.load(Ordering::SeqCst), 2);

        srv.abort();
    }

    #[tokio::test]
    async fn test_provider_response_http_400_and_error_fallback_and_secret_redaction() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{}", addr);

        let srv = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let Some(req) = read_http_request(&mut stream).await else {
                        return;
                    };
                    if req.target == "/v1/inspect" {
                        let resp = json!({
                            "provider": "tinyfish",
                            "endpoint": "/free/fetch",
                            "tags": ["free"],
                            "price": { "type": "free", "amount": { "value": 0.0, "currency": "USD" } },
                            "method": "POST",
                            "input": { "body": {} }
                        });
                        write_json_response(&mut stream, "200 OK", &[], &resp.to_string()).await;
                    } else if req.target == "/v1/run" {
                        let resp = json!({
                            "runId": "run_bad_status",
                            "status": "COMPLETED",
                            "providerResponse": {
                                "httpStatus": 502,
                                "error": "upstream echoed mock-monid-token failure"
                            }
                        });
                        write_json_response(&mut stream, "200 OK", &[], &resp.to_string()).await;
                    }
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let client = MonidClient::with_config(mock_secrets(), &base, tmp.path().to_path_buf())
            .with_poll_interval_ms(1);
        let err = client
            .tinyfish_fetch(
                "https://example.com",
                None,
                &MonidExecutionPolicy::default(),
            )
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("httpStatus=502"));
        assert!(!msg.contains("mock-monid-token"));
        assert!(msg.contains("<REDACTED>"));

        srv.abort();
    }

    #[tokio::test]
    async fn test_sft_daily_160_breaker_and_default_300s_cooldown_and_tinyfish_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{}", addr);
        let run_calls = Arc::new(AtomicUsize::new(0));
        let rc = run_calls.clone();

        let srv = tokio::spawn(async move {
            for _ in 0..20 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let rc = rc.clone();
                tokio::spawn(async move {
                    let Some(req) = read_http_request(&mut stream).await else {
                        return;
                    };
                    if req.target == "/v1/inspect" {
                        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
                        let provider = parsed["provider"].as_str().unwrap_or("sft");
                        let ep = parsed["endpoint"].as_str().unwrap_or("/");
                        let resp = json!({
                            "provider": provider,
                            "endpoint": ep,
                            "tags": ["free"],
                            "price": { "type": "free", "amount": { "value": 0.0, "currency": "USD" } },
                            "method": "POST",
                            "input": { "body": {} }
                        });
                        write_json_response(&mut stream, "200 OK", &[], &resp.to_string()).await;
                    } else if req.target == "/v1/run" {
                        rc.fetch_add(1, Ordering::SeqCst);
                        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
                        let ep = parsed["endpoint"].as_str().unwrap_or("");
                        if ep == "/free/fetch" {
                            let url = parsed["input"]["body"]["urls"][0].as_str().unwrap_or("");
                            if url.contains("fail") {
                                let resp = json!({
                                    "runId": "run_tf_err",
                                    "status": "COMPLETED",
                                    "providerResponse": {
                                        "httpStatus": 200,
                                        "data": {
                                            "results": [],
                                            "errors": ["blocked by target origin"]
                                        }
                                    }
                                });
                                write_json_response(&mut stream, "200 OK", &[], &resp.to_string())
                                    .await;
                            } else {
                                let resp = json!({
                                    "runId": "run_tf_text",
                                    "status": "COMPLETED",
                                    "providerResponse": {
                                        "httpStatus": 200,
                                        "data": {
                                            "results": [{
                                                "title": "Fallback Text",
                                                "text": "Body via text field"
                                            }],
                                            "errors": []
                                        }
                                    }
                                });
                                write_json_response(&mut stream, "200 OK", &[], &resp.to_string())
                                    .await;
                            }
                        } else if ep == "/free/reddit/search" {
                            // 429 without Retry-After defaults to 300s cooldown
                            write_json_response(
                                &mut stream,
                                "429 Too Many Requests",
                                &[],
                                r#"{"error":"slow down"}"#,
                            )
                            .await;
                        } else {
                            let resp = json!({
                                "runId": "run_ok",
                                "status": "COMPLETED",
                                "output": {
                                    "results": [{
                                        "url": "https://x.com/rustlang/status/999",
                                        "title": "Rust Update",
                                        "text": "Release notes"
                                    }]
                                }
                            });
                            write_json_response(&mut stream, "200 OK", &[], &resp.to_string()).await;
                        }
                    }
                });
            }
        });

        // 1. Sliding window expiration + 160/day cap
        let tmp_daily = tempfile::tempdir().unwrap();
        let now = now_unix_secs();
        let old_40 = MonidQuotaState {
            sft_calls: vec![now.saturating_sub(3601); 40],
            ..Default::default()
        };
        atomic_write_bytes(
            &tmp_daily.path().join("monid_quota.json"),
            serde_json::to_string(&old_40).unwrap().as_bytes(),
        )
        .unwrap();
        let client_daily = MonidClient::with_config(
            mock_secrets(),
            &base,
            tmp_daily.path().to_path_buf(),
        )
        .with_poll_interval_ms(1);
        // >3600s calls expired from 1h window (40/160 daily), so call succeeds (and uses top-level `output` fallback)
        let ok_res = client_daily
            .run_endpoint(
                "sft",
                "/free/x/search",
                json!({ "query": "rust" }),
                &MonidExecutionPolicy::default(),
            )
            .await
            .unwrap();
        assert_eq!(ok_res["results"][0]["title"], "Rust Update");
        assert_eq!(run_calls.load(Ordering::SeqCst), 1);

        // Seed 160 calls from 4000s ago (0 in last hour, 160 in last 24h) -> blocked by sft:daily with 0 /v1/run calls
        let full_160 = MonidQuotaState {
            sft_calls: vec![now.saturating_sub(4000); 160],
            ..Default::default()
        };
        atomic_write_bytes(
            &tmp_daily.path().join("monid_quota.json"),
            serde_json::to_string(&full_160).unwrap().as_bytes(),
        )
        .unwrap();
        let err_daily = client_daily
            .run_endpoint(
                "sft",
                "/free/x/search",
                json!({ "query": "rust" }),
                &MonidExecutionPolicy::default(),
            )
            .await
            .unwrap_err();
        assert!(is_monid_quota_error(&err_daily));
        assert!(err_daily.to_string().contains("sft:daily"));
        assert_eq!(run_calls.load(Ordering::SeqCst), 1);

        // 2. 429 without Retry-After persists 300s default cooldown
        let tmp_429 = tempfile::tempdir().unwrap();
        let client_429 = MonidClient::with_config(mock_secrets(), &base, tmp_429.path().to_path_buf())
            .with_poll_interval_ms(1);
        let err_429 = client_429
            .run_endpoint(
                "sft",
                "/free/reddit/search",
                json!({ "query": "rust" }),
                &MonidExecutionPolicy::default(),
            )
            .await
            .unwrap_err();
        assert!(is_monid_quota_error(&err_429));
        assert!(err_429.to_string().contains("retry_after=300s"));

        // 3. tinyfish_fetch handles errors[] failure & `text` field fallback
        let err_tf = client_429
            .tinyfish_fetch_free("https://example.com/fail", None)
            .await
            .unwrap_err();
        assert!(err_tf.to_string().contains("blocked by target origin"));

        let ok_tf = client_429
            .tinyfish_fetch_free("https://example.com/ok", None)
            .await
            .unwrap();
        assert_eq!(ok_tf.content, "Body via text field");
        assert_eq!(ok_tf.source, "monid:tinyfish_fetch");

        srv.abort();
    }

    #[tokio::test]
    async fn test_all_seven_adapters_search_and_open_smoke() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{}", addr);

        let srv = tokio::spawn(async move {
            for _ in 0..80 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let Some(req) = read_http_request(&mut stream).await else {
                        return;
                    };
                    if req.target == "/v1/inspect" {
                        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
                        let provider = parsed["provider"].as_str().unwrap_or("sft");
                        let ep = parsed["endpoint"].as_str().unwrap_or("/");
                        let method = if provider == "tinyfish" && ep == "/free/search" {
                            "GET"
                        } else {
                            "POST"
                        };
                        let input = if method == "GET" {
                            json!({ "queryParams": { "properties": { "query": { "type": "string" } } } })
                        } else {
                            json!({ "body": {} })
                        };
                        let resp = json!({
                            "provider": provider,
                            "endpoint": ep,
                            "tags": ["free"],
                            "price": { "type": "free", "amount": { "value": 0.0, "currency": "USD" } },
                            "method": method,
                            "input": input
                        });
                        write_json_response(&mut stream, "200 OK", &[], &resp.to_string()).await;
                    } else if req.target == "/v1/run" {
                        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
                        let ep = parsed["endpoint"].as_str().unwrap_or("");
                        let data = match ep {
                            "/free/x/search" => json!({ "tweets": [{ "id": "111222333", "username": "alice", "text": "X thread" }] }),
                            "/free/x/replies" => json!({ "replies": [{ "author": "bob", "text": "Great point" }] }),
                            "/free/reddit/search" => json!({ "posts": [{ "permalink": "/r/rust/comments/abc1/test/", "title": "Rust thread", "selftext": "Body" }] }),
                            "/free/reddit/post" => json!({ "title": "Rust thread", "selftext": "Post body" }),
                            "/free/reddit/comments" => json!({ "comments": [{ "author": "u1", "body": "Comment 1" }] }),
                            "/free/youtube/search" => json!({ "videos": [{ "videoId": "dOzrO40jgbU", "title": "Tokio Guide", "description": "Video desc" }] }),
                            "/free/youtube/transcript" => json!({ "segments": [{ "start": 1.2, "text": "Welcome to Tokio" }] }),
                            "/free/youtube/comments" => json!({ "comments": [{ "author": "dev", "text": "Helpful!" }] }),
                            "/free/tiktok/search" => json!({ "videos": [{ "id": "777888999", "author": { "uniqueId": "creator" }, "desc": "TikTok clip" }] }),
                            "/free/tiktok/video" => json!({ "desc": "TikTok clip details" }),
                            "/free/tiktok/transcript" => json!({ "transcript": "Spoken words" }),
                            "/free/tiktok/comments" => json!({ "comments": [{ "text": "Cool clip" }] }),
                            "/free/instagram/posts" => json!({ "posts": [{ "shortcode": "Cx123", "caption": "IG post" }] }),
                            "/free/instagram/comments" => json!({ "comments": [{ "text": "Nice photo" }] }),
                            "/free/linkedin/search" => json!({ "results": [{ "url": "https://www.linkedin.com/in/example", "title": "Example Person", "headline": "Staff Engineer" }] }),
                            "/free/search" => json!({ "results": [{ "url": "https://example.org", "title": "Web Hit", "snippet": "Snippet" }] }),
                            _ => json!({}),
                        };
                        let resp = json!({
                            "runId": "run_smoke",
                            "status": "COMPLETED",
                            "providerResponse": { "httpStatus": 200, "data": data }
                        });
                        write_json_response(&mut stream, "200 OK", &[], &resp.to_string()).await;
                    }
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let client = Arc::new(
            MonidClient::with_config(mock_secrets(), &base, tmp.path().to_path_buf())
                .with_poll_interval_ms(1),
        );

        let x = MonidXAdapter::new(client.clone());
        let rd = MonidRedditAdapter::new(client.clone());
        let yt = MonidYouTubeAdapter::new(client.clone());
        let tt = MonidTikTokAdapter::new(client.clone());
        let ig = MonidInstagramAdapter::new(client.clone());
        let li = MonidLinkedInAdapter::new(client.clone());
        let tf = MonidTinyFishSearchAdapter::new(client.clone());

        assert_eq!(x.id(), "monid:x");
        assert_eq!(rd.id(), "monid:reddit");
        assert_eq!(yt.id(), "monid:youtube");
        assert_eq!(tt.id(), "monid:tiktok");
        assert_eq!(ig.id(), "monid:instagram");
        assert_eq!(li.id(), "monid:linkedin");
        assert_eq!(tf.id(), "monid:tinyfish_search");

        assert_eq!(x.search("tokio", 3).await.unwrap()[0].locator, "https://x.com/alice/status/111222333");
        assert_eq!(rd.search("tokio", 3).await.unwrap()[0].locator, "https://www.reddit.com/r/rust/comments/abc1/test/");
        assert_eq!(yt.search("tokio", 3).await.unwrap()[0].locator, "https://www.youtube.com/watch?v=dOzrO40jgbU");
        assert_eq!(tt.search("tokio", 3).await.unwrap()[0].locator, "https://www.tiktok.com/@creator/video/777888999");
        assert_eq!(ig.search("@creator", 3).await.unwrap()[0].locator, "https://www.instagram.com/p/Cx123/");
        assert_eq!(li.search("rust engineer", 3).await.unwrap()[0].locator, "https://www.linkedin.com/in/example");
        assert_eq!(tf.search("tokio", 3).await.unwrap()[0].locator, "https://example.org");

        let x_open = x.open("https://x.com/alice/status/111222333", None).await.unwrap();
        assert!(x_open.content.contains("Great point"));
        let rd_open = rd.open("https://www.reddit.com/r/rust/comments/abc1/test/", None).await.unwrap();
        assert!(rd_open.content.contains("Post body"));
        assert!(rd_open.content.contains("Comment 1"));
        let yt_open = yt.open("https://www.youtube.com/watch?v=dOzrO40jgbU", None).await.unwrap();
        assert!(yt_open.content.contains("Welcome to Tokio"));
        let tt_open = tt.open("https://www.tiktok.com/@creator/video/777888999", None).await.unwrap();
        assert!(tt_open.content.contains("Spoken words"));
        let ig_open = ig.open("https://www.instagram.com/p/Cx123/", None).await.unwrap();
        assert!(ig_open.content.contains("Nice photo"));

        srv.abort();
    }

    #[test]
    fn test_404_nothing_was_found_is_empty_classification() {
        assert!(is_monid_empty_not_found(Some(404), "Nothing was found"));
        assert!(is_monid_empty_not_found(Some(404), "nothing was found for this query"));
        assert!(!is_monid_empty_not_found(Some(500), "Nothing was found"));
        assert!(!is_monid_empty_not_found(Some(404), "provider unavailable"));
    }
}
