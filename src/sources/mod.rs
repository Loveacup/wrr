pub mod academic;
pub mod bilibili_public;
pub mod bridge;
pub mod composio;
pub mod exa;
pub mod github;
pub mod l0;
pub mod linear;
pub mod mcporter;
pub mod model_search;
pub mod hithink;
pub mod monid;
pub mod obsidian_qmd;
pub mod endpoint_guard;
pub mod opencli;
pub mod optional_local;
pub mod packages;
pub mod wave_a_apis;
pub mod web_apis;
pub mod web_extract;
pub mod x_public;
pub mod tech_code;

pub use web_extract::{
    extract_html_title, extract_markdown_heading_title, html_to_clean_text,
    is_plain_text_or_markdown_response,
};

use crate::decision::SourceDescriptor;
use crate::profile::{
    is_source_disabled_in, is_source_family_disabled_in, normalize_source_ids, resolve_binary,
    resolved_disabled_sources,
    resolved_mcporter_catalog_path,
};
use crate::provider::{classify_provider_fault, dynamic_channel_labels, ProviderRuntime};
use crate::remote::RemoteHubClient;
use crate::secrets::SecretStore;
use crate::types::{
    canonicalize_locator, now_rfc3339, strip_sensitive_query, EvidenceItem, EvidenceTier,
    HealthStatus, OpenDepth, OpenOptions, OpenResponse, ReadDepth,
};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions as RuntimeOpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};

#[cfg(unix)]
struct RuntimeFileLock(File);

#[cfg(windows)]
struct RuntimeFileLock {
    _file: File,
}

#[cfg(unix)]
impl RuntimeFileLock {
    fn acquire(path: &Path) -> Result<Self> {
        let file = RuntimeOpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(path)?;
        let rc = unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&file), libc::LOCK_EX) };
        if rc != 0 {
            return Err(anyhow!(
                "failed to lock provider runtime {}",
                path.display()
            ));
        }
        Ok(Self(file))
    }
}

#[cfg(windows)]
impl RuntimeFileLock {
    fn acquire(path: &Path) -> Result<Self> {
        let file = RuntimeOpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(path)?;
        file.lock()?;
        Ok(Self { _file: file })
    }
}

#[cfg(unix)]
impl Drop for RuntimeFileLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(std::os::fd::AsRawFd::as_raw_fd(&self.0), libc::LOCK_UN);
        }
    }
}

/// Raised by an adapter when the requested query cannot satisfy the command's strong
/// argument contract. Callers must treat this as a pre-spawn skip: no subprocess, no
/// source error, and no health/ok_rate sample.
#[derive(Debug, Clone)]
pub struct InvocationSkipped {
    pub marker: &'static str,
    pub detail: String,
}

impl std::fmt::Display for InvocationSkipped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.marker, self.detail)
    }
}

impl std::error::Error for InvocationSkipped {}

#[async_trait]
pub trait SourceAdapter: Send + Sync {
    fn id(&self) -> &str;
    fn display_name(&self) -> &str;
    fn dialect_hint(&self) -> &str;
    fn is_scout(&self) -> bool {
        false
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>>;

    async fn search_with_depth(
        &self,
        query: &str,
        max_results: usize,
        _deep: bool,
    ) -> Result<Vec<EvidenceItem>> {
        self.search(query, max_results).await
    }

    async fn credential_header(&self) -> Option<(&'static str, String)> {
        None
    }

    /// True when this adapter performs its own per-attempt budget reservation/commit inside
    /// the actual upstream send path (including retries and multi-tool calls). Generic callers
    /// must then not wrap the whole adapter invocation in a single outer reservation.
    fn reserves_paid_attempts_internally(&self) -> bool {
        false
    }

    /// True when this adapter itself appends the free execution record immediately after the
    /// subprocess/upstream launch succeeds, so generic wrappers must not record post-hoc.
    fn records_free_attempts_internally(&self) -> bool {
        false
    }

    async fn open(
        &self,
        _locator: &str,
        _line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        Err(anyhow!("source '{}' does not implement direct open()", self.id()))
    }
}

pub struct SourceRegistry {
    pub(crate) hub: RemoteHubClient,
    adapters: Vec<Arc<dyn SourceAdapter>>,
    by_id: HashMap<String, Arc<dyn SourceAdapter>>,
    dynamic_adapters: RwLock<Vec<Arc<dyn SourceAdapter>>>,
    health_map: HashMap<String, HealthStatus>,
    secrets: SecretStore,
    composio: Arc<composio::ComposioClient>,
    monid: Arc<monid::MonidClient>,
    x_public: Arc<x_public::XPublicClient>,
    bilibili_public: Arc<bilibili_public::BilibiliPublicClient>,
    allow_loopback_http: bool,
    http_stage1_override: Option<String>,
    http: reqwest::Client,
    /// Normalized `disabled_sources`: hard-blocked from routing, explicit sources, and `open`.
    disabled_sources: Vec<String>,
    /// Provider-scoped admission, breaker, and runtime accounting for every search channel.
    runtime: Arc<RwLock<HashMap<String, ProviderRuntime>>>,
    runtime_path: Arc<RwLock<Option<PathBuf>>>,
    channels: Arc<RwLock<Arc<crate::channels::ChannelsManager>>>,
    state_dir: Arc<RwLock<Option<PathBuf>>>,
    profile_override: Arc<RwLock<Option<crate::profile::ProfileConfig>>>,
}

/// Error message for a source blocked by `disabled_sources`.
pub fn disabled_source_error(id: &str) -> anyhow::Error {
    anyhow!(
        "source '{}' is disabled by profile disabled_sources (hard-blocked, no call made)",
        id
    )
}

#[derive(Debug, serde::Serialize)]
pub struct DynamicChannelEntry {
    pub id: String,
    pub channel_labels: [crate::provider::ChannelLabel; 4],
    pub health: Option<HealthStatus>,
    pub breaker_state: crate::provider::BreakerState,
    pub p90_latency_ms: u64,
    pub slow_demoted: bool,
    pub half_open_probe_due: bool,
    pub exploration_candidate: bool,
}

pub fn build_dynamic_channel_catalog(
    profile: &crate::profile::ProfileConfig,
    cache_dir: &Path,
    allowed_sources: Option<&[String]>,
    allow_paid: bool,
    now_ms: u128,
) -> Vec<DynamicChannelEntry> {
    use crate::provider::{load_provider_runtime_readonly, BreakerState};
    let mut runtime = load_provider_runtime_readonly(cache_dir);
    let mut health = HashMap::new();
    if let Some(report) = fs::read(cache_dir.join("health.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<crate::types::DoctorReport>(&bytes).ok())
    {
        for channel in report.channels {
            runtime.entry(channel.id.clone()).or_default();
            health.insert(channel.id, channel.status);
        }
    }
    let local = crate::profile::profile_locks_obsidian_scope(profile);
    let mut entries = Vec::new();
    for (id, r) in runtime {
        if id.is_empty()
            || id.starts_with("bridge:")
            || id.len() > 128
            || !id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_:-.".contains(&b))
            || is_source_disabled_in(&profile.disabled_sources, &id)
            || (local && id != "obsidian_qmd")
            || (id == "hithink" && allowed_sources.is_none())
            || allowed_sources.is_some_and(|ids| !ids.contains(&id))
            || (!allow_paid
                && (id == "monid" || id.starts_with("monid:") || r.accounting.total_cost_usd > 0.0))
            || matches!(health.get(&id), Some(HealthStatus::Disabled))
            || r.is_breaker_blocking_now(now_ms)
        {
            continue;
        }
        entries.push(DynamicChannelEntry {
            channel_labels: dynamic_channel_labels(&id, &id),
            health: health.remove(&id),
            id,
            breaker_state: r.state,
            p90_latency_ms: r.accounting.p90_latency_ms(),
            slow_demoted: r.slow_penalty_tier(now_ms) > 0,
            half_open_probe_due: matches!(r.state, BreakerState::Open | BreakerState::HalfOpen),
            exploration_candidate: r.accounting.attempts < 2,
        });
    }
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    entries
}


fn reserve_open_adapter(
    adapter: &dyn SourceAdapter,
    provider_id: &str,
    explicit_estimate_usd: Option<f64>,
) -> Result<Option<crate::usage_ledger::CostPermit>> {
    if adapter.reserves_paid_attempts_internally() {
        return Ok(None);
    }
    crate::usage_ledger::reserve_current_paid_call(provider_id, explicit_estimate_usd)
}

/// Swallows one fallback adapter failure into `source_errors`, except captcha/verification wall
/// (must abort immediately with zero further fallback calls) and cost-cap rejections (surfaced
/// to the caller so it can return the structured `cost_capped` response).
fn push_open_error_or_abort(
    e: anyhow::Error,
    errors: &mut Vec<String>,
    label: &str,
) -> Result<()> {
    let e = web_extract::normalize_captcha_error(e);
    if e.downcast_ref::<web_extract::CaptchaRequiredError>().is_some() {
        return Err(e);
    }
    errors.push(format!("{}: {}", label, crate::telemetry::sanitize_error_text(&e.to_string())));
    Ok(())
}

fn absorb_open_upstream<T>(
    res: Result<T>,
    errors: &mut Vec<String>,
    label: &str,
) -> Result<Option<T>> {
    match res {
        Ok(v) => Ok(Some(v)),
        Err(e) => {
            let e = web_extract::normalize_captcha_error(e);
            if e.downcast_ref::<web_extract::CaptchaRequiredError>().is_some() {
                return Err(e);
            }
            if e.downcast_ref::<crate::usage_ledger::CostCapBlocked>().is_some() {
                return Err(e);
            }
            errors.push(format!("{}: {}", label, e));
            Ok(None)
        }
    }
}

impl SourceRegistry {
    pub fn new(secrets: SecretStore, health_map: HashMap<String, HealthStatus>) -> Self {
        let remote_hub = RemoteHubClient::from_env_and_profile(secrets.clone());
        Self::with_remote_hub(secrets, health_map, remote_hub)
    }

    /// Construct a local-only `SourceRegistry` with remote hub forwarding disabled
    /// (used inside `wrr serve` to guarantee zero self-forwarding loops).
    pub fn new_local_only(secrets: SecretStore, health_map: HashMap<String, HealthStatus>) -> Self {
        let remote_hub = RemoteHubClient::disabled(secrets.clone());
        Self::with_remote_hub(secrets, health_map, remote_hub)
    }

    pub fn with_remote_hub(
        secrets: SecretStore,
        health_map: HashMap<String, HealthStatus>,
        remote_hub: RemoteHubClient,
    ) -> Self {
        let obs = Arc::new(obsidian_qmd::ObsidianQmdAdapter::new(remote_hub.legacy_adapter("obsidian_qmd")));
        let composio = Arc::new(composio::ComposioClient::new(secrets.clone()));
        let exa_adapter = Arc::new(exa::ExaDirectAdapter::new(secrets.clone()));
        let monid = Arc::new(monid::MonidClient::new(secrets.clone()));
        let x_public = Arc::new(x_public::XPublicClient::new());
        let bilibili_public = Arc::new(bilibili_public::BilibiliPublicClient::new());
        Self::build_with_components_full(
            secrets,
            health_map,
            remote_hub,
            obs,
            composio,
            exa_adapter,
            monid,
            x_public,
            bilibili_public,
            false,
        )
    }

    pub fn with_custom_obsidian(
        secrets: SecretStore,
        health_map: HashMap<String, HealthStatus>,
        remote_hub: RemoteHubClient,
        obsidian_adapter: obsidian_qmd::ObsidianQmdAdapter,
    ) -> Self {
        let composio = Arc::new(composio::ComposioClient::new(secrets.clone()));
        let exa_adapter = Arc::new(exa::ExaDirectAdapter::new(secrets.clone()));
        let monid = Arc::new(monid::MonidClient::new(secrets.clone()));
        let x_public = Arc::new(x_public::XPublicClient::new());
        let bilibili_public = Arc::new(bilibili_public::BilibiliPublicClient::new());
        Self::build_with_components_full(
            secrets,
            health_map,
            remote_hub,
            Arc::new(obsidian_adapter),
            composio,
            exa_adapter,
            monid,
            x_public,
            bilibili_public,
            true,
        )
    }

    pub fn with_composio_and_exa(
        secrets: SecretStore,
        health_map: HashMap<String, HealthStatus>,
        remote_hub: RemoteHubClient,
        composio: Arc<composio::ComposioClient>,
        exa_adapter: Arc<exa::ExaDirectAdapter>,
    ) -> Self {
        let obs = Arc::new(obsidian_qmd::ObsidianQmdAdapter::new(remote_hub.legacy_adapter("obsidian_qmd")));
        let monid = Arc::new(monid::MonidClient::new(secrets.clone()));
        let x_public = Arc::new(x_public::XPublicClient::new());
        let bilibili_public = Arc::new(bilibili_public::BilibiliPublicClient::new());
        Self::build_with_components_full(
            secrets,
            health_map,
            remote_hub,
            obs,
            composio,
            exa_adapter,
            monid,
            x_public,
            bilibili_public,
            true,
        )
    }

    #[allow(dead_code)]
    fn build_with_components(
        secrets: SecretStore,
        health_map: HashMap<String, HealthStatus>,
        remote_hub: RemoteHubClient,
        obsidian_adapter: Arc<dyn SourceAdapter>,
        composio: Arc<composio::ComposioClient>,
        exa_adapter: Arc<dyn SourceAdapter>,
    ) -> Self {
        let monid = Arc::new(monid::MonidClient::new(secrets.clone()));
        let x_public = Arc::new(x_public::XPublicClient::new());
        let bilibili_public = Arc::new(bilibili_public::BilibiliPublicClient::new());
        Self::build_with_components_full(
            secrets,
            health_map,
            remote_hub,
            obsidian_adapter,
            composio,
            exa_adapter,
            monid,
            x_public,
            bilibili_public,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_with_components_full(
        secrets: SecretStore,
        health_map: HashMap<String, HealthStatus>,
        remote_hub: RemoteHubClient,
        obsidian_adapter: Arc<dyn SourceAdapter>,
        composio: Arc<composio::ComposioClient>,
        exa_adapter: Arc<dyn SourceAdapter>,
        monid: Arc<monid::MonidClient>,
        x_public: Arc<x_public::XPublicClient>,
        bilibili_public: Arc<bilibili_public::BilibiliPublicClient>,
        allow_loopback_http: bool,
    ) -> Self {
        // Place paid primary Exa Direct REST early so bounded scorer slices never drop it.
        // Note: composio:firecrawl and monid:tinyfish_fetch are STRICTLY excluded from search adapters (open() fallback only).
        let runtime_path = Arc::new(RwLock::new(None));
        let profile_override = Arc::new(RwLock::new(None));
        let mut adapters: Vec<Arc<dyn SourceAdapter>> = vec![
            Arc::new(hithink::Adapter::new(secrets.clone(), runtime_path.clone())),
            exa_adapter,
            obsidian_adapter,
            Arc::new(web_apis::TavilyAdapter::new(secrets.clone())),
            Arc::new(web_apis::BraveAdapter::new(secrets.clone())),
            Arc::new(composio::ComposioYouSearchAdapter::new(composio.clone())),
            Arc::new(linear::LinearAdapter::new(secrets.clone(), remote_hub.legacy_adapter("linear"))),
            Arc::new(github::GitHubAdapter::new(secrets.clone()).with_shared_profile(profile_override.clone())),
            Arc::new(academic::AcademicAdapter::with_secrets(secrets.clone())),
            Arc::new(academic::OpenAlexAdapter::with_secrets(secrets.clone())),
            Arc::new(academic::ArxivAdapter::new()),
            Arc::new(wave_a_apis::LinkupAdapter::new(secrets.clone())),
            Arc::new(wave_a_apis::SerperAdapter::new(secrets.clone())),
            Arc::new(wave_a_apis::ValyuAdapter::new(secrets.clone())),
            Arc::new(packages::PackagesAdapter::new()),
            Arc::new(tech_code::DeepWikiAdapter::new()),
            Arc::new(tech_code::GrepAppAdapter::new()),
            Arc::new(tech_code::DepsDevAdapter::new()),
            Arc::new(tech_code::OsvAdapter::new()),
            Arc::new(web_apis::BochaAdapter::new(secrets.clone())),
            Arc::new(composio::ComposioRedditAdapter::new(composio.clone())),
            Arc::new(composio::ComposioYouTubeAdapter::new(composio.clone())),
            Arc::new(composio::ComposioKaggleAdapter::new(composio.clone())),
            Arc::new(composio::ComposioTwitterAdapter::new(composio.clone())),
            Arc::new(monid::MonidXAdapter::new(monid.clone())),
            Arc::new(monid::MonidRedditAdapter::new(monid.clone())),
            Arc::new(monid::MonidYouTubeAdapter::new(monid.clone())),
            Arc::new(monid::MonidTikTokAdapter::new(monid.clone())),
            Arc::new(monid::MonidInstagramAdapter::new(monid.clone())),
            Arc::new(monid::MonidLinkedInAdapter::new(monid.clone())),
            Arc::new(monid::MonidTinyFishSearchAdapter::new(monid.clone())),
            Arc::new(mcporter::Context7Adapter::new()),
            Arc::new(mcporter::TikHubAdapter::xiaohongshu()),
            Arc::new(mcporter::TikHubAdapter::bilibili()),
            Arc::new(mcporter::TikHubAdapter::zhihu()),
            Arc::new(mcporter::TikHubAdapter::reddit()),
            Arc::new(mcporter::TikHubAdapter::twitter()),
            Arc::new(mcporter::TikHubAdapter::youtube()),
            Arc::new(if remote_hub.local_only() || remote_hub.prefers("opencli") {
                opencli::OpenCliAdapter::local_only()
            } else {
                opencli::OpenCliAdapter::new()
            }),
            Arc::new(opencli::OpenCliWeixinAdapter::new().with_shared_profile(profile_override.clone())),
            Arc::new(opencli::AgentReachAdapter::new()),
            Arc::new(optional_local::SagAdapter::new(secrets.clone())),
            Arc::new(optional_local::HindsightAdapter::new()),
            Arc::new(model_search::GeminiSearchScout::new(secrets.clone())),
            Arc::new(model_search::GptSearchScout::new(secrets.clone())),
            Arc::new(model_search::DeepSeekScout::new(secrets.clone())),
            Arc::new(model_search::GrokScout::new(secrets.clone())),
        ];

        // M1: 16 independently verified anonymous Tier A OpenCLI sites only. The 6 forbidden
        // sites are never registered, so zero subprocess calls are possible.
        for site in opencli::TIER_A_VERIFIED_16_SITES {
            if let Ok(adapter) = opencli::OpenCliSiteAdapter::new(site) {
                adapters.push(Arc::new(adapter));
            }
        }

        // Keep stable order
        let mut by_id = HashMap::new();
        for a in &adapters {
            by_id.insert(a.id().to_string(), a.clone());
        }
        // Open-only vertical extractor: registered in `by_id` for `open_local()`, excluded from search descriptors.
        let wechat_extractor: Arc<dyn SourceAdapter> = Arc::new(mcporter::TikHubAdapter::wechat());
        by_id.insert(wechat_extractor.id().to_string(), wechat_extractor);
        let douyin_extractor: Arc<dyn SourceAdapter> = Arc::new(mcporter::TikHubAdapter::douyin());
        by_id.insert(douyin_extractor.id().to_string(), douyin_extractor);
        let initial_dynamic = composio
            .load_cached_snapshot_sync()
            .map(|snap| composio.build_dynamic_adapters_from_snapshot(&snap))
            .unwrap_or_default();

        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .user_agent(concat!("wrr/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_default();

        // Ensure deterministic order
        adapters.shrink_to_fit();
        Self {
            adapters,
            by_id,
            hub: remote_hub,
            dynamic_adapters: RwLock::new(initial_dynamic),
            health_map,
            secrets,
            composio,
            monid,
            x_public,
            bilibili_public,
            allow_loopback_http,
            http_stage1_override: None,
            http,
            disabled_sources: resolved_disabled_sources(),
            runtime: Arc::new(RwLock::new(HashMap::new())),
            runtime_path,
            channels: Arc::new(RwLock::new(Arc::new(
                crate::channels::ChannelsManager::from_env_and_profile(),
            ))),
            state_dir: Arc::new(RwLock::new(None)),
            profile_override,
        }
    }

    pub fn with_profile(mut self, profile: crate::profile::ProfileConfig) -> Self {
        if !profile.disabled_sources.is_empty() {
            for id in normalize_source_ids(profile.disabled_sources.clone()) {
                if !self.disabled_sources.contains(&id) {
                    self.disabled_sources.push(id);
                }
            }
        }
        if let Ok(mut g) = self.profile_override.write() {
            *g = Some(profile);
        }
        self
    }

    pub fn is_github_public_only(&self) -> bool {
        if let Some(p) = self
            .profile_override
            .read()
            .ok()
            .and_then(|g| g.clone())
        {
            p.effective_github_public_only()
        } else if let Some(p) = self.secrets.profile_override() {
            p.effective_github_public_only()
        } else {
            crate::profile::resolved_github_public_only()
        }
    }

    pub fn is_opencli_weixin_allowed(&self) -> bool {
        if let Some(p) = self
            .profile_override
            .read()
            .ok()
            .and_then(|g| g.clone())
        {
            p.allows_opencli_weixin()
        } else if let Some(p) = self.secrets.profile_override() {
            p.allows_opencli_weixin()
        } else {
            crate::profile::resolved_opencli_weixin_allowed()
        }
    }

    pub fn set_channels_manager(&self, mgr: Arc<crate::channels::ChannelsManager>) {
        if let Ok(mut g) = self.channels.write() {
            *g = mgr;
        }
    }

    pub fn channels_manager(&self) -> Arc<crate::channels::ChannelsManager> {
        self.channels
            .read()
            .expect("registry channels lock")
            .clone()
    }

    pub fn set_state_dir(&self, dir: PathBuf) {
        if let Ok(mut g) = self.state_dir.write() {
            *g = Some(dir);
        }
    }

    pub fn effective_state_dir(&self) -> PathBuf {
        self.state_dir
            .read()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(crate::profile::resolved_state_dir)
    }

    pub fn with_disabled_sources(mut self, ids: Vec<String>) -> Self {
        self.disabled_sources = normalize_source_ids(ids);
        self
    }

    pub fn is_disabled(&self, id: &str) -> bool {
        if is_source_disabled_in(&self.disabled_sources, id) {
            return true;
        }
        // Enterprise profile disabling `academic` also blocks isolated academic-family sources.
        matches!(
            id.trim().to_ascii_lowercase().as_str(),
            "openalex"
                | "arxiv"
                | "opencli:pubmed"
                | "opencli:semanticscholar"
                | "opencli:openreview"
                | "opencli:hf"
                | "valyu"
        ) && is_source_disabled_in(&self.disabled_sources, "academic")
    }

    pub fn disabled_sources(&self) -> &[String] {
        &self.disabled_sources
    }

    pub fn runtime_snapshot(&self, id: &str) -> ProviderRuntime {
        self.runtime
            .read()
            .ok()
            .and_then(|m| m.get(id).cloned())
            .unwrap_or_default()
    }

    fn runtime_file(&self) -> Option<PathBuf> {
        self.runtime_path.read().ok().and_then(|p| p.clone())
    }

    pub(crate) fn refresh_runtime_readonly(&self) {
        if let Some(path) = self.runtime_file() {
            let loaded = Self::load_runtime_locked(&path);
            if let Ok(mut guard) = self.runtime.write() {
                *guard = loaded;
            }
        }
    }

    pub(crate) fn blocked_skip_info(
        &self,
        id: &str,
        group: Option<&str>,
        now_ms: u128,
    ) -> Option<(&'static str, String, ProviderRuntime, u64)> {
        use crate::provider::BreakerState;
        for key in std::iter::once(id).chain(group) {
            let rt = self.runtime_snapshot(key);
            if rt.is_breaker_blocking_now(now_ms) {
                let skip_marker = if matches!(
                    rt.accounting.last_fault.as_str(),
                    "quota_exhausted" | "daily_limited"
                ) {
                    "skipped:quota_exhausted"
                } else {
                    "skipped:breaker_open"
                };
                let remaining_ms = match rt.state {
                    BreakerState::HalfOpen => rt
                        .opened_at_ms
                        .map(|t| t.saturating_add(30_000).saturating_sub(now_ms))
                        .unwrap_or(0),
                    BreakerState::Open => rt
                        .opened_at_ms
                        .map(|t| {
                            t.saturating_add(rt.config.cooldown.as_millis())
                                .saturating_sub(now_ms)
                        })
                        .unwrap_or(0),
                    BreakerState::Closed => 0,
                }
                .min(u64::MAX as u128) as u64;
                return Some((skip_marker, key.to_string(), rt, remaining_ms));
            }
        }
        None
    }

    pub fn breaker_config(id: &str, fault: &str) -> crate::provider::BreakerConfig {
        let norm = id.trim().to_ascii_lowercase();
        let bare = norm.strip_prefix("@quota:").unwrap_or(&norm);
        if bare == "hithink" && fault == "daily_limited" {
            crate::provider::BreakerConfig {
                failure_threshold: 1,
                cooldown: std::time::Duration::from_secs(
                    crate::health_ledger::COOLDOWN_DAILY_LIMITED_SECS,
                ),
            }
        } else if fault == "rate_limited" {
            crate::provider::BreakerConfig {
                failure_threshold: 1,
                cooldown: std::time::Duration::from_secs(
                    crate::health_ledger::rate_limit_cooldown_secs(id),
                ),
            }
        } else if fault == "quota_exhausted" {
            crate::provider::BreakerConfig {
                failure_threshold: 1,
                cooldown: std::time::Duration::from_secs(
                    crate::health_ledger::COOLDOWN_QUOTA_EXHAUSTED_SECS,
                ),
            }
        } else {
            crate::provider::BreakerConfig::default()
        }
    }

    fn load_runtime_locked(path: &Path) -> HashMap<String, ProviderRuntime> {
        let mut raw = String::new();
        let Ok(mut f) = File::open(path) else {
            return HashMap::new();
        };
        if f.read_to_string(&mut raw).is_err() {
            return HashMap::new();
        }
        let mut map: HashMap<String, ProviderRuntime> =
            serde_json::from_str(&raw).unwrap_or_default();
        for (id, runtime) in &mut map {
            runtime.config = Self::breaker_config(id, &runtime.accounting.last_fault);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_millis());
        for runtime in map.values_mut() {
            if runtime.state == crate::provider::BreakerState::Open {
                runtime.opened_at = match (runtime.opened_at_ms, now) {
                    (Some(opened), Some(now)) if opened <= now => {
                        let elapsed = now.saturating_sub(opened);
                        let cooldown_ms = runtime.config.cooldown.as_millis() as u128;
                        Some(if elapsed >= cooldown_ms {
                            std::time::Instant::now()
                                .checked_sub(runtime.config.cooldown)
                                .unwrap_or_else(std::time::Instant::now)
                        } else {
                            std::time::Instant::now()
                                .checked_sub(std::time::Duration::from_millis(elapsed as u64))
                                .unwrap_or_else(std::time::Instant::now)
                        })
                    }
                    _ => Some(std::time::Instant::now()),
                };
            }
        }
        map
    }

    fn update_file<T>(
        path: &Path,
        cache: Option<&RwLock<HashMap<String, ProviderRuntime>>>,
        update: impl FnOnce(&mut HashMap<String, ProviderRuntime>) -> T,
    ) -> Result<T> {
        #[cfg(any(unix, windows))]
        let _lock = RuntimeFileLock::acquire(&path.with_extension("json.lock"))?;
        let mut map = Self::load_runtime_locked(path);
        let output = update(&mut map);
        let tmp = path.with_extension("json.tmp");
        let mut file = File::create(&tmp)?;
        file.write_all(&serde_json::to_vec_pretty(&map)?)?;
        file.sync_all()?;
        drop(file);
        fs::rename(tmp, path)?;
        if let Some(mut guard) = cache.and_then(|c| c.write().ok()) {
            *guard = map;
        }
        Ok(output)
    }


    // Reserve both the source and its quota group in one cross-process transaction.
    // A crashed probe loses its lease after the maximum local adapter timeout.
    pub(crate) fn admit(&self, id: &str, group: Option<&str>) -> bool {
        let Some(path) = self.runtime_file() else { return false };
        let res: Result<bool> = (|| {
            use crate::provider::BreakerState;
            #[cfg(any(unix, windows))]
            let _lock = RuntimeFileLock::acquire(&path.with_extension("json.lock"))?;
            let mut map = Self::load_runtime_locked(&path);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            let keys = std::iter::once(id).chain(group);
            if keys
                .clone()
                .any(|key| map.get(key).is_some_and(|r| r.is_breaker_blocking_now(now)))
            {
                if let Ok(mut guard) = self.runtime.write() {
                    *guard = map;
                }
                return Ok(false);
            }
            let mut changed = false;
            for key in keys {
                if let Some(r) = map.get_mut(key) {
                    if r.state != BreakerState::Closed {
                        r.state = BreakerState::HalfOpen;
                        r.opened_at_ms = Some(now);
                        changed = true;
                    }
                }
            }
            if changed {
                let tmp = path.with_extension("json.tmp");
                let mut file = File::create(&tmp)?;
                file.write_all(&serde_json::to_vec_pretty(&map)?)?;
                file.sync_all()?;
                drop(file);
                fs::rename(tmp, &path)?;
            }
            if let Ok(mut guard) = self.runtime.write() {
                *guard = map;
            }
            Ok(true)
        })();
        res.unwrap_or(false)
    }

    /// Adds actual paid-attempt cost (from the request ledger) to the persisted runtime
    /// accounting totals so hop-delta metrics and ledger cost stay consistent.
    pub(crate) fn runtime_add_cost(&self, id: &str, cost_usd: f64) {
        if !cost_usd.is_finite() || cost_usd <= 0.0 {
            return;
        }
        let Some(path) = self.runtime_file() else { return };
        if Self::update_file(&path, Some(&self.runtime), |map| {
            let runtime = map.entry(id.to_owned()).or_default();
            runtime.accounting.total_cost_usd += cost_usd;
        })
        .is_err()
        {
            eprintln!("wrr: provider runtime persistence warning");
        }
    }

    pub(crate) fn runtime_record(
        &self, id: &str, group: Option<&str>, elapsed: std::time::Duration,
        result: &anyhow::Result<Vec<crate::types::EvidenceItem>>,
    ) {
        let Some(path) = self.runtime_file() else { return };
        let fault = result.as_ref().err().map(|e| classify_provider_fault(&e.to_string()));
        if fault.is_some_and(crate::provider::is_non_upstream_fault) {
            return;
        }
        let limited = matches!(fault, Some("rate_limited" | "quota_exhausted"));
        if Self::update_file(&path, Some(&self.runtime), |map| {
            use crate::provider::BreakerState;
            for key in std::iter::once(id).chain(group) {
                if key != id && !limited && !map.contains_key(key) { continue; }
                let runtime = map.entry(key.to_owned()).or_default();
                // Late successes and unrelated upstream faults cannot cancel an active limit.
                if runtime.state == BreakerState::Open && (fault != Some("quota_exhausted")
                    || runtime.accounting.last_fault == "quota_exhausted") { continue; }
                if key != id && !limited && runtime.state != BreakerState::HalfOpen { continue; }
                if let Some(fault) = fault.filter(|_| key == id || limited) {
                    runtime.config = Self::breaker_config(key, fault);
                    runtime.record_failure_classified(elapsed, fault);
                } else {
                    runtime.record_success(elapsed, 0.0, result.as_ref().is_ok_and(Vec::is_empty));
                }
            }
        }).is_err() { eprintln!("wrr: provider runtime persistence warning"); }
    }

    pub fn runtime_labels(&self, id: &str) -> serde_json::Value {
        serde_json::to_value(dynamic_channel_labels(id, id)).unwrap_or_default()
    }

    fn worst_breaker_state(current: &mut u8, runtime: &ProviderRuntime) {
        use crate::provider::BreakerState;
        let rank = match runtime.state {
            BreakerState::Open => 2,
            BreakerState::HalfOpen => 1,
            BreakerState::Closed => 0,
        };
        if rank > *current {
            *current = rank;
        }
    }

    /// Captures per-source lifetime counters before a hop so `runtime_metrics_since`
    /// can report only attempts/cost incurred during that hop.
    pub fn runtime_metric_baseline(&self, ids: &[String]) -> HashMap<String, (u64, f64)> {
        let mut baseline = HashMap::new();
        for id in ids {
            if baseline.contains_key(id) {
                continue;
            }
            let runtime = self.runtime_snapshot(id);
            baseline.insert(
                id.clone(),
                (
                    runtime.accounting.attempts,
                    runtime.accounting.total_cost_usd,
                ),
            );
        }
        baseline
    }

    /// Returns hop-local attempts/cost deltas and the worst breaker state
    /// (`open > half_open > closed`) across the selected sources.
    pub fn runtime_metrics_since(
        &self,
        before: &HashMap<String, (u64, f64)>,
        ids: &[String],
    ) -> (u64, f64, String) {
        let mut attempts = 0;
        let mut cost = 0.0;
        let mut worst = 0u8;
        let mut seen = HashSet::new();
        for id in ids {
            if !seen.insert(id.as_str()) {
                continue;
            }
            let runtime = self.runtime_snapshot(id);
            let (prev_attempts, prev_cost) = before.get(id).copied().unwrap_or((0, 0.0));
            attempts += runtime.accounting.attempts.saturating_sub(prev_attempts);
            let delta_cost = runtime.accounting.total_cost_usd - prev_cost;
            if delta_cost.is_finite() && delta_cost > 0.0 {
                cost += delta_cost;
            }
            Self::worst_breaker_state(&mut worst, &runtime);
        }
        let state = match worst {
            2 => "open",
            1 => "half_open",
            _ => "closed",
        };
        (attempts, cost, state.to_string())
    }

    /// Lifetime totals (kept for compatibility) with the worst breaker state across sources.
    pub fn runtime_metrics(&self, ids: &[String]) -> (u64, f64, String) {
        let mut attempts = 0;
        let mut cost = 0.0;
        let mut worst = 0u8;
        let mut seen = HashSet::new();
        for id in ids {
            if !seen.insert(id.as_str()) {
                continue;
            }
            let runtime = self.runtime_snapshot(id);
            attempts += runtime.accounting.attempts;
            cost += runtime.accounting.total_cost_usd;
            Self::worst_breaker_state(&mut worst, &runtime);
        }
        let state = match worst {
            2 => "open",
            1 => "half_open",
            _ => "closed",
        };
        (attempts, cost, state.to_string())
    }

    /// Hop-trace metrics: when executing inside a request-scoped query, report this request's
    /// actual attempts/cost; historical health counters remain in the runtime snapshot file.
    pub fn runtime_metrics_current(&self, ids: &[String]) -> (u64, f64, String) {
        let state = ids
            .iter()
            .map(|id| self.runtime_snapshot(id))
            .last()
            .map(|r| format!("{:?}", r.state).to_ascii_lowercase())
            .unwrap_or_else(|| "closed".to_string());
        if let Some((attempts, cost)) =
            crate::usage_ledger::current_request_source_metrics(ids)
        {
            return (attempts, cost, state);
        }
        self.runtime_metrics(ids)
    }

    /// Fails closed when any explicitly requested source ID is disabled.
    pub fn reject_disabled<'a>(&self, ids: impl IntoIterator<Item = &'a String>) -> Result<()> {
        let blocked: Vec<&str> = ids
            .into_iter()
            .map(|s| s.trim())
            .filter(|s| self.is_disabled(s))
            .collect();
        if blocked.is_empty() {
            return Ok(());
        }
        Err(anyhow!(
            "requested source(s) {} disabled by profile disabled_sources (hard-blocked, no call made)",
            blocked.join(", ")
        ))
    }

    /// Returns the adapter for an auto-detected `open` route, or a hard error when it is disabled.
    fn routed_adapter(&self, id: &str) -> Result<Option<Arc<dyn SourceAdapter>>> {
        if self.is_disabled(id) {
            return Err(disabled_source_error(id));
        }
        Ok(self.get(id))
    }

    pub fn with_allow_loopback_http(mut self, allow: bool) -> Self {
        self.allow_loopback_http = allow;
        self
    }

    /// Test-only loopback base override for Stage 1 HTTP fetches so offline tests can exercise
    /// host-aware verification-wall detection without external DNS/network calls.
    pub fn with_http_stage1_override(mut self, base: impl Into<String>) -> Self {
        self.http_stage1_override = Some(base.into());
        self.allow_loopback_http = true;
        self
    }

    pub fn with_adapter(mut self, adapter: Arc<dyn SourceAdapter>) -> Self {
        let id = adapter.id().to_string();
        if let Some(slot) = self.adapters.iter_mut().find(|a| a.id() == id) {
            *slot = adapter.clone();
        } else {
            self.adapters.push(adapter.clone());
        }
        self.by_id.insert(id, adapter);
        self
    }

    pub async fn openalex_request_header(
        &self,
        adapter: &Arc<dyn SourceAdapter>,
    ) -> Option<(&'static str, String)> {
        adapter.credential_header().await
    }

    pub fn with_monid(mut self, monid: Arc<monid::MonidClient>) -> Self {
        let replacement: Vec<Arc<dyn SourceAdapter>> = vec![
            Arc::new(monid::MonidXAdapter::new(monid.clone())),
            Arc::new(monid::MonidRedditAdapter::new(monid.clone())),
            Arc::new(monid::MonidYouTubeAdapter::new(monid.clone())),
            Arc::new(monid::MonidTikTokAdapter::new(monid.clone())),
            Arc::new(monid::MonidInstagramAdapter::new(monid.clone())),
            Arc::new(monid::MonidLinkedInAdapter::new(monid.clone())),
            Arc::new(monid::MonidTinyFishSearchAdapter::new(monid.clone())),
        ];
        for adapter in replacement {
            self = self.with_adapter(adapter);
        }
        self.monid = monid;
        self
    }

    pub fn with_x_public(mut self, x_public: Arc<x_public::XPublicClient>) -> Self {
        self.x_public = x_public;
        self
    }

    pub fn with_bilibili_public(
        mut self,
        bilibili_public: Arc<bilibili_public::BilibiliPublicClient>,
    ) -> Self {
        self.bilibili_public = bilibili_public;
        self
    }

    pub fn set_cache_dir(&self, dir: PathBuf) {
        self.composio.set_cache_dir(dir.clone());
        self.monid.set_cache_dir(dir.clone());
        let _ = fs::create_dir_all(&dir);
        let runtime_path = dir.join("provider_runtime.json");
        if let Ok(mut path) = self.runtime_path.write() {
            *path = Some(runtime_path.clone());
        }
        let lock_path = runtime_path.with_extension("json.lock");
        #[cfg(any(unix, windows))]
        if let Ok(_lock) = RuntimeFileLock::acquire(&lock_path) {
            let loaded = Self::load_runtime_locked(&runtime_path);
            if let Ok(mut map) = self.runtime.write() {
                *map = loaded.clone();
            }
            if let Ok(data) = serde_json::to_vec_pretty(&loaded) {
                let tmp = runtime_path.with_extension("json.tmp");
                if let Ok(mut f) = File::create(&tmp) {
                    if f.write_all(&data).is_ok() && f.sync_all().is_ok() {
                        drop(f);
                        if fs::rename(&tmp, runtime_path.clone()).is_err() {
                            #[cfg(windows)]
                            {
                                let _ = fs::remove_file(&runtime_path)
                                    .and_then(|_| fs::rename(&tmp, runtime_path.clone()));
                            }
                        }
                    }
                }
            }
        }
        let refreshed = self
            .composio
            .load_cached_snapshot_sync()
            .map(|snap| self.composio.build_dynamic_adapters_from_snapshot(&snap))
            .unwrap_or_default();
        if let Ok(mut guard) = self.dynamic_adapters.write() {
            *guard = refreshed;
        }
    }

    pub fn composio(&self) -> &Arc<composio::ComposioClient> {
        &self.composio
    }

    pub fn monid(&self) -> &Arc<monid::MonidClient> {
        &self.monid
    }

    fn has_exa_mcporter_fallback() -> bool {
        resolve_binary("mcporter").is_some() && resolved_mcporter_catalog_path().is_file()
    }

    fn composio_builtin_health(
        &self,
        id: &str,
        snap: Option<&composio::ComposioDiscoverySnapshot>,
    ) -> HealthStatus {
        let Some((tk, slug)) = (match id {
            "composio:yousearch" => Some(("yousearch", "YOUSEARCH_YOU_SEARCH")),
            "composio:reddit" => Some(("reddit", "REDDIT_SEARCH_ACROSS_SUBREDDITS")),
            "composio:youtube" => Some(("youtube", "YOUTUBE_SEARCH_YOU_TUBE")),
            "composio:kaggle" => Some(("kaggle", "KAGGLE_LIST_DATASETS")),
            "composio:twitter" => Some(("twitter", "TWITTER_RECENT_SEARCH")),
            _ => None,
        }) else {
            return HealthStatus::OptionalUnconfigured;
        };
        if let Some(s) = snap {
            return self.composio.toolkit_health_from_snapshot(tk, slug, s).0;
        }
        if self.composio.has_api_key_fast() {
            if tk == "twitter" {
                HealthStatus::OptionalUnconfigured
            } else {
                HealthStatus::Ok
            }
        } else {
            HealthStatus::OptionalUnconfigured
        }
    }

    pub fn descriptors(&self) -> Vec<SourceDescriptor> {
        let cached_snap = self.composio.load_cached_snapshot_sync();
        let mut all_adapters = self.adapters.clone();
        if let Ok(dyn_list) = self.dynamic_adapters.read() {
            for a in dyn_list.iter() {
                if !all_adapters.iter().any(|existing| existing.id() == a.id()) {
                    all_adapters.push(a.clone());
                }
            }
        }
        all_adapters
            .iter()
            .filter(|a| {
                !self.is_disabled(a.id())
                    && a.id() != "tikhub-wechat"
                    && a.id() != "tikhub-douyin"
                    && !(a.id() == "opencli:weixin" && !self.is_opencli_weixin_allowed())
            })
            .map(|a| {
                let default_health = match a.id() {
                    "hithink" => if self.secrets.has_fast(&[hithink::KEY]) {
                        HealthStatus::Ok
                    } else {
                        HealthStatus::OptionalUnconfigured
                    },
                    "exa" => {
                        if self.secrets.has_fast(&["EXA_API_KEY"])
                            || Self::has_exa_mcporter_fallback()
                        {
                            HealthStatus::Ok
                        } else {
                            HealthStatus::MissingConfig
                        }
                    }
                    "tavily" => {
                        if self.secrets.has_fast(&["TAVILY_API_KEY"]) {
                            HealthStatus::Ok
                        } else {
                            HealthStatus::MissingConfig
                        }
                    }
                    "brave" => {
                        if self
                            .secrets
                            .has_fast(&["BRAVE_API_KEY", "BRAVE_SEARCH_API_KEY"])
                        {
                            HealthStatus::Ok
                        } else {
                            HealthStatus::MissingConfig
                        }
                    }
                    "bocha" => {
                        if self.secrets.has_fast(&["BOCHA_API_KEY"]) {
                            HealthStatus::Ok
                        } else {
                            HealthStatus::OptionalUnconfigured
                        }
                    }
                    "deepwiki" | "grep_app" | "deps_dev" | "osv" => HealthStatus::Ok,
                    "linkup" => {
                        if self.secrets.has_fast(&["LINKUP_API_KEY"]) {
                            HealthStatus::Ok
                        } else {
                            HealthStatus::MissingConfig
                        }
                    }
                    "serper" => {
                        if self.secrets.has_fast(&["SERPER_API_KEY"]) {
                            HealthStatus::Ok
                        } else {
                            HealthStatus::MissingConfig
                        }
                    }
                    "valyu" => {
                        if self.secrets.has_fast(&[
                            "VALYU_API_KEY_WORK",
                            "VALYU_API_KEY_PERSONAL",
                            "VALYU_API_KEY",
                        ]) {
                            HealthStatus::Ok
                        } else {
                            HealthStatus::MissingConfig
                        }
                    }
                    "composio:yousearch"
                    | "composio:reddit"
                    | "composio:youtube"
                    | "composio:kaggle"
                    | "composio:twitter" => {
                        self.composio_builtin_health(a.id(), cached_snap.as_ref())
                    }
                    id if id.starts_with("composio:") => {
                        if self.composio.has_api_key_fast() {
                            HealthStatus::Ok
                        } else {
                            HealthStatus::OptionalUnconfigured
                        }
                    }
                    id if id.starts_with("monid:") => {
                        if self.monid.has_api_key_fast() {
                            HealthStatus::Ok
                        } else {
                            HealthStatus::OptionalUnconfigured
                        }
                    }
                    "model_search:deepseek" => {
                        if self.secrets.has_fast(&["DEEPSEEK_API_KEY"]) {
                            HealthStatus::Ok
                        } else {
                            HealthStatus::MissingConfig
                        }
                    }
                    "model_search:grok" => {
                        let has_xai = self.secrets.has_fast(&["XAI_API_KEY"]);
                        let has_relay = self
                            .secrets
                            .has_fast(&["GROK_RELAY_API_KEY", "AI_GPT_01A_API_KEY"])
                            && !crate::profile::resolved_grok_relay_urls().is_empty();
                        if has_xai || has_relay {
                            HealthStatus::Ok
                        } else {
                            HealthStatus::MissingConfig
                        }
                    }
                    "sag" => {
                        if std::env::var("WRR_SAG_URL")
                            .ok()
                            .filter(|s| !s.trim().is_empty())
                            .is_some()
                        {
                            HealthStatus::Ok
                        } else {
                            HealthStatus::OptionalUnconfigured
                        }
                    }
                    "hindsight" => {
                        if optional_local::HindsightAdapter::is_enabled() {
                            HealthStatus::Ok
                        } else {
                            HealthStatus::OptionalUnconfigured
                        }
                    }
                    _ => HealthStatus::Ok,
                };
                let health = self
                    .health_map
                    .get(a.id())
                    .copied()
                    .unwrap_or(default_health);
                SourceDescriptor {
                    id: a.id().to_string(),
                    display_name: a.display_name().to_string(),
                    dialect_hint: a.dialect_hint().to_string(),
                    is_scout: a.is_scout(),
                    health,
                }
            })
            .collect()
    }

    /// Resolves descriptors using cached `health.json` on the `0ms` hot path, lazily refreshes
    /// Composio dynamic discovery when `COMPOSIO_API_KEY` is configured and cache is missing/stale,
    /// and falls back to async `SecretStore` lookup (env -> `.env` -> SOPS) for keyed adapters.
    pub async fn descriptors_resolved(&self) -> Vec<SourceDescriptor> {
        // Discovery is skipped (zero network calls) when `composio:*` or any member is disabled;
        // the cached snapshot still serves the members that remain enabled.
        let composio_family_blocked =
            is_source_family_disabled_in(&self.disabled_sources, "composio");
        let composio_snap = if composio_family_blocked {
            self.composio.load_cached_snapshot_sync()
        } else if self.secrets.get_composio_api_key().await.is_some() {
            match self.composio.discover(false).await {
                Ok(snap) => {
                    let dyn_adapters = self.composio.build_dynamic_adapters_from_snapshot(&snap);
                    if let Ok(mut guard) = self.dynamic_adapters.write() {
                        *guard = dyn_adapters;
                    }
                    Some(snap)
                }
                Err(_) => self.composio.load_cached_snapshot_sync(),
            }
        } else {
            None
        };

        let mut descs = self.descriptors();
        for d in &mut descs {
            if d.id.starts_with("composio:") {
                if let Some(ref snap) = composio_snap {
                    match d.id.as_str() {
                        "composio:yousearch"
                        | "composio:reddit"
                        | "composio:youtube"
                        | "composio:kaggle"
                        | "composio:twitter" => {
                            d.health = self.composio_builtin_health(&d.id, Some(snap));
                        }
                        _ => {
                            d.health = HealthStatus::Ok;
                        }
                    }
                    continue;
                }
            }
            if self.health_map.contains_key(&d.id) {
                continue;
            }
            match d.id.as_str() {
                "exa" => {
                    d.health = if self.secrets.get_exa_api_key().await.is_some()
                        || Self::has_exa_mcporter_fallback()
                    {
                        HealthStatus::Ok
                    } else {
                        HealthStatus::MissingConfig
                    };
                }
                "tavily" => {
                    d.health = if self.secrets.get_tavily_api_key().await.is_some() {
                        HealthStatus::Ok
                    } else {
                        HealthStatus::MissingConfig
                    };
                }
                "brave" => {
                    d.health = if self.secrets.get_brave_api_key().await.is_some() {
                        HealthStatus::Ok
                    } else {
                        HealthStatus::MissingConfig
                    };
                }
                "bocha" => {
                    d.health = if self.secrets.get_bocha_api_key().await.is_some() {
                        HealthStatus::Ok
                    } else {
                        HealthStatus::OptionalUnconfigured
                    };
                }
                "linkup" => {
                    d.health = if self.secrets.get_linkup_api_key().await.is_some() {
                        HealthStatus::Ok
                    } else {
                        HealthStatus::MissingConfig
                    };
                }
                "serper" => {
                    d.health = if self.secrets.get_serper_api_key().await.is_some() {
                        HealthStatus::Ok
                    } else {
                        HealthStatus::MissingConfig
                    };
                }
                "valyu" => {
                    d.health = if !self.secrets.get_valyu_api_keys().await.is_empty() {
                        HealthStatus::Ok
                    } else {
                        HealthStatus::MissingConfig
                    };
                }
                "model_search:deepseek" => {
                    d.health = if self.secrets.get_deepseek_api_key().await.is_some() {
                        HealthStatus::Ok
                    } else {
                        HealthStatus::MissingConfig
                    };
                }
                "model_search:grok" => {
                    let has_xai = self.secrets.get_xai_api_key().await.is_some();
                    let has_relay = self.secrets.get_grok_relay_api_key().await.is_some()
                        && !crate::profile::resolved_grok_relay_urls().is_empty();
                    d.health = if has_xai || has_relay {
                        HealthStatus::Ok
                    } else {
                        HealthStatus::MissingConfig
                    };
                }
                id if id.starts_with("monid:") => {
                    d.health = if self.monid.has_api_key().await {
                        HealthStatus::Ok
                    } else {
                        HealthStatus::OptionalUnconfigured
                    };
                }
                _ => {}
            }
        }
        descs
    }

    /// Adapter lookup; disabled sources are never returned.
    pub fn get(&self, id: &str) -> Option<Arc<dyn SourceAdapter>> {
        if self.is_disabled(id) {
            return None;
        }
        if let Some(a) = self.by_id.get(id) {
            return Some(a.clone());
        }
        if let Ok(dyn_list) = self.dynamic_adapters.read() {
            if let Some(a) = dyn_list.iter().find(|a| a.id() == id) {
                return Some(a.clone());
            }
        }
        None
    }

    /// Universal locator opener (default options).
    pub async fn open_locator(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        self.open_locator_with_options(
            locator,
            OpenOptions {
                line_range,
                ..Default::default()
            },
        )
        .await
    }

    /// Universal locator opener with v0.3.0 options (`--l0-only`, `--depth`, `--layers`,
    /// `--source-status-id`, and explicit Monid paid/budget controls).
    ///
    /// Dispatches structured & `$0` vertical extractors FIRST (`Obsidian`, `Linear`, `Packages`,
    /// `GitHub`, `Academic`, `x_public` -> `monid:x`, `bilibili_public`, `composio:reddit` ->
    /// `monid:reddit` -> `tikhub-reddit`, `monid:youtube`, `monid:tiktok`, `monid:instagram`)
    /// before falling back to the 4-stage web waterfall:
    ///   Stage 1 (direct HTTP + verification-wall fail-closed circuit breaker)
    ///   -> Stage 1.5 (`$0` `monid:tinyfish /free/fetch`)
    ///   -> Stage 2 (`exa` `/contents`)
    ///   -> Stage 3 (`composio:firecrawl`).
    pub async fn open_locator_with_options(
        &self,
        locator: &str,
        mut opts: OpenOptions,
    ) -> Result<OpenResponse> {
        if crate::access::current().is_some(){drop(crate::access::output()?);}else{crate::vfs::AuthorizationContext::local(opts.caller_id.as_deref().unwrap_or("cli"),"open")?.check_legacy("open")?;}
        let loc = locator.trim();
        // Route classification is intentionally before any l0 redirect or DNS work.
        let id = classify_open_route_id(loc, opts.l0_only)?;
        if let Some(r) = crate::access::current().filter(|r| r.scoped_legacy()) {
            if r.delegated() {
                anyhow::ensure!(id == "obsidian_qmd" && !opts.allow_paid_extract
                    && !opts.allow_paid_monid && !opts.l0_only, "delegation_denied");
            }
            anyhow::ensure!(r.permits_route(&id), "route_denied");
            if r.auth.max_cost_micro_usd == 0 {
                anyhow::ensure!(!opts.allow_paid_extract && !opts.allow_paid_monid, "paid_denied");
                opts.caller_allow_paid = Some(false);
            }
        }
        if !opts.l0_only && self.is_disabled("tikhub-douyin") && opts.allow_paid_extract &&
            url::Url::parse(loc).ok().is_some_and(|u| u.host_str().is_some_and(|h| h=="douyin.com" || h.ends_with(".douyin.com"))) {
            anyhow::bail!("disabled douyin extractor");
        }
        let ch_state_gate = self.channels_manager().snapshot();
        let active_profile = crate::profile::load_profile();
        let is_isolated = active_profile.is_isolated()
            || crate::profile::resolved_obsidian_isolation_enabled();
        if is_isolated {
            let base_allowed = crate::channels::resolve_isolated_allow_paid(
                opts.caller_allow_paid.unwrap_or(false),
                active_profile.allow_paid_providers,
                ch_state_gate.config.default_paid_locked,
                true,
            );
            opts.caller_allow_paid = Some(base_allowed);
            opts.allow_paid_monid = opts.allow_paid_monid && base_allowed;
            opts.allow_paid_extract = opts.allow_paid_extract && base_allowed;
        }
        let cost_budget = match opts.cost_budget.clone() {
            Some(b) => b,
            None => {
                let deep = opts.depth == OpenDepth::Deep;
                let cap = crate::usage_ledger::resolve_cost_cap_usd(
                    opts.max_cost_usd,
                    deep,
                    ch_state_gate.config.cost_cap.as_ref(),
                )?;
                let ledger = crate::usage_ledger::UsageLedger::for_operation(
                    self.effective_state_dir(),
                    "open",
                    opts.caller_id.as_deref(),
                    std::env::var("WRR_PROFILE_NAME").ok().as_deref(),
                );
                crate::usage_ledger::CostBudget::new(cap, deep, ledger)?
                    .with_channels_config(&ch_state_gate.config)
            }
        };
        opts.cost_budget = Some(cost_budget.clone());
        if let Some(ref allowed_groups) = opts.allowed_groups {
            let has_wildcard = allowed_groups.iter().any(|g| g == "*");
            if !has_wildcard
                && !allowed_groups
                    .iter()
                    .any(|gid| ch_state_gate.config.group_allows_open_route(gid, &id, loc))
            {
                return Err(anyhow!("group_not_allowed"));
            }
        }
        self.reject_disabled([&id])?;
        let related_disabled = match id.as_str() {
            "x_public" => ["monid:x", "x_public"].as_slice(),
            "bilibili_public" => ["bilibili_public", "tikhub-bilibili"].as_slice(),
            "monid:reddit" => ["monid:reddit", "composio:reddit", "tikhub-reddit"].as_slice(),
            "monid:youtube" => ["monid:youtube", "composio:youtube", "tikhub-youtube"].as_slice(),
            "monid:tiktok" => ["monid:tiktok", "tikhub-tiktok"].as_slice(),
            "monid:instagram" => ["monid:instagram"].as_slice(),
            _ => [].as_slice(),
        };
        let related_disabled: Vec<String> = related_disabled.iter().map(|id| (*id).to_owned()).collect();
        self.reject_disabled(related_disabled.iter())?;
        let dispatch = async {
            if !self.hub.prefers(&id) {
                self.open_local(loc, opts.clone()).await
            } else {
                match self.hub.open_with_options(loc, &opts).await {
                    Ok(result) => Ok(result),
                    Err(e) if self.hub.may_fallback(&e) => {
                        let e = web_extract::normalize_captcha_error(e);
                        if e.downcast_ref::<web_extract::CaptchaRequiredError>().is_some() {
                            return Err(e);
                        }
                        let mut result = self.open_local(loc, opts.clone()).await
                            .map_err(|local| anyhow!("{id}: remote: {e}; local: {local}"))?;
                        mark_fallback(&mut result.metadata, &e);
                        Ok(result)
                    }
                    Err(e) => {
                        let e = web_extract::normalize_captcha_error(e);
                        if e.downcast_ref::<web_extract::CaptchaRequiredError>().is_some() {
                            Err(e)
                        } else {
                            Err(anyhow!("{id}: remote: {e}"))
                        }
                    }
                }
            }
        };
        let mut resp = match crate::usage_ledger::with_request_budget(cost_budget.clone(), dispatch).await {
            Ok(r) => r,
            Err(e) => {
                let e = crate::sources::web_extract::normalize_captcha_error(e);
                if e.downcast_ref::<web_extract::CaptchaRequiredError>().is_some() {
                    return Err(e);
                }
                if e.downcast_ref::<crate::usage_ledger::CostCapBlocked>().is_some()
                    && !l0::is_ssrf_error(&e)
                {
                    let safe_loc = strip_sensitive_query(loc);
                    let mut r = OpenResponse {
                        locator: safe_loc.clone(),
                        canonical_key: canonicalize_locator(&safe_loc),
                        source: "cost_capped".to_string(),
                        title: "cost_capped".to_string(),
                        tier: EvidenceTier::Primary,
                        read_depth: ReadDepth::SnippetOnly,
                        total_lines: 0,
                        content: String::new(),
                        metadata: serde_json::json!({"cost_capped": true}),
                        observed_at: now_rfc3339(),
                        ..Default::default()
                    };
                    r.apply_cost_budget(&cost_budget);
                    return Ok(r);
                }
                return Err(e);
            }
        };
        // Fail-closed verification-wall guard for every successful open response (Reddit MCP /
        // Composio / TikHub / web fallback content signals).
        if resp.metadata.get("has_captcha").and_then(|v| v.as_bool()) == Some(true)
            || resp.metadata.get("captcha_required").and_then(|v| v.as_bool()) == Some(true)
        {
            return Err(web_extract::CaptchaRequiredError {
                wall_kind: "captcha_required".to_string(),
                url: strip_sensitive_query(&resp.locator),
                reason: format!("{} reported captcha_required; aborting without fallback", resp.source),
            }
            .into());
        }
        if !matches!(
            resp.source.as_str(),
            "obsidian_qmd" | "linear" | "github" | "packages" | "hithink" | "raw_md"
        ) {
            if let Some(ce) = web_extract::detect_verification_wall(&resp.content, &resp.locator, 200) {
                return Err(ce.into());
            }
        }
        resp.apply_cost_budget(&cost_budget);
        // Monotonic Sticky Taint propagation on OpenResponse.metadata["restrictions"].
        let ch = self.channels_manager().snapshot();
        let mut labels = crate::profile::resolved_tenant_taint();
        labels.extend(opts.tenant_taint.clone());
        labels.extend(ch.config.provider_restrictions(&resp.source));
        if let Some(ext) = resp.metadata.get("extractor").and_then(|v| v.as_str()) {
            labels.extend(ch.config.provider_restrictions(ext));
        }
        if resp.source == "obsidian_qmd" && crate::profile::resolved_obsidian_isolation_enabled() {
            labels.push("vault:isolated".to_string());
        }
        if !labels.is_empty() {
            crate::types::apply_open_restrictions(&mut resp, labels);
        }
        Ok(resp)
    }

    async fn open_local(&self, loc: &str, opts: OpenOptions) -> Result<OpenResponse> {
        let line_range = opts.line_range;
        let route_id = classify_open_route_id(loc, opts.l0_only)?;
        self.reject_disabled([&route_id])?;
        if route_id == "hithink" {
            let res = self.get("hithink").ok_or_else(|| disabled_source_error("hithink"))?
                .open(loc, line_range).await;
            if res.is_ok() { crate::usage_ledger::record_free_attempt("hithink"); }
            return res;
        }
        let is_http_url = loc.starts_with("http://") || loc.starts_with("https://");
        if !is_http_url
            && (std::path::Path::new(loc).is_absolute()
                || loc.starts_with("obsidian://")
                || loc.ends_with(".md"))
        {
            if let Some(obs) = self.routed_adapter("obsidian_qmd")? {
                let res = obs.open(loc, line_range).await;
                if res.is_ok() { crate::usage_ledger::record_free_attempt("obsidian_qmd"); }
                return res;
            }
        }
        if linear::LinearAdapter::is_linear_locator(loc) {
            if let Some(lin) = self.routed_adapter("linear")? {
                let res = lin.open(loc, line_range).await;
                if res.is_ok() { crate::usage_ledger::record_free_attempt("linear"); }
                return res;
            }
        }
        if packages::PackagesAdapter::is_package_locator(loc) {
            if let Some(pkg) = self.routed_adapter("packages")? {
                let res = pkg.open(loc, line_range).await;
                if res.is_ok() { crate::usage_ledger::record_free_attempt("packages"); }
                return res;
            }
        }
        if tech_code::OsvAdapter::is_osv_locator(loc) {
            if self.channels_manager().snapshot().config.is_provider_disabled("osv") {
                return Err(disabled_source_error("osv"));
            }
            if let Some(adapter) = self.routed_adapter("osv")? {
                let res = adapter.open(loc, line_range).await;
                if res.is_ok() { crate::usage_ledger::record_free_attempt("osv"); }
                return res;
            }
        }
        if tech_code::DepsDevAdapter::is_deps_dev_locator(loc) {
            if self.channels_manager().snapshot().config.is_provider_disabled("deps_dev") {
                return Err(disabled_source_error("deps_dev"));
            }
            if let Some(adapter) = self.routed_adapter("deps_dev")? {
                let res = adapter.open(loc, line_range).await;
                if res.is_ok() { crate::usage_ledger::record_free_attempt("deps_dev"); }
                return res;
            }
        }
        if tech_code::DeepWikiAdapter::is_deepwiki_locator(loc) {
            if self.channels_manager().snapshot().config.is_provider_disabled("deepwiki") {
                return Err(disabled_source_error("deepwiki"));
            }
            if let Some(adapter) = self.routed_adapter("deepwiki")? {
                let res = adapter.open(loc, line_range).await;
                if res.is_ok() { crate::usage_ledger::record_free_attempt("deepwiki"); }
                return res;
            }
        }
        if tech_code::GrepAppAdapter::is_grep_app_locator(loc) {
            if self.channels_manager().snapshot().config.is_provider_disabled("grep_app") {
                return Err(disabled_source_error("grep_app"));
            }
            if let Some(adapter) = self.routed_adapter("grep_app")? {
                let res = adapter.open(loc, line_range).await;
                if res.is_ok() { crate::usage_ledger::record_free_attempt("grep_app"); }
                return res;
            }
        }
        if !is_http_url {
            if let Some((provider, endpoint)) = monid::parse_explicit_monid_endpoint(loc) {
                self.reject_disabled([&format!("monid:{}:{}", provider, endpoint)])?;
                let policy = monid::MonidExecutionPolicy::from_open_options(&opts);
                return self
                    .monid
                    .open_explicit_endpoint(&provider, &endpoint, line_range, &policy)
                    .await;
            }
        }

        if is_http_url {
            if opts.l0_only {
                let bypass_ssrf = self.allow_loopback_http && l0::is_loopback_literal(loc);
                if !bypass_ssrf {
                    l0::validate_public_url(loc, true)
                        .await
                        .map_err(|e| anyhow!("{}", e))?;
                }
                let rec = l0::recognize_url_for_open(loc, self.allow_loopback_http)
                    .await
                    .map_err(|e| anyhow!("{}", e))?;
                let content = rec.canonical_url.clone();
                return Ok(OpenResponse {
                    locator: rec.canonical_url.clone(),
                    canonical_key: canonicalize_locator(&rec.canonical_url),
                    source: "l0_normalize".to_string(),
                    title: format!("[{}] {}", rec.source_id, rec.canonical_id),
                    tier: EvidenceTier::Primary,
                    read_depth: ReadDepth::SnippetOnly,
                    line_range: Some((1, 1)),
                    total_lines: 1,
                    content,
                    vault_zone: None,
                    vault_status: None,
                    wikilinks: Vec::new(),
                    backlinks: Vec::new(),
                    extracted_leads: Vec::new(),
                    metadata: serde_json::json!({
                        "l0": rec.to_metadata_json(true),
                    }),
                    published_at: None,
                    updated_at: None,
                    observed_at: now_rfc3339(),
            ..Default::default()

                });
            }

            let rec = l0::recognize_url_for_open(loc, self.allow_loopback_http)
                .await
                .map_err(|e| anyhow!("{}", e))?;
            let effective_url = rec.fetch_url.clone();
            let public_locator = rec.canonical_url.clone();
            let sanitized_l0 = rec.to_metadata_json(false);

            let mut upstream_errors: Vec<String> = Vec::new();
            let ch_cfg = self.channels_manager().snapshot().config;
            let extract_group = opts
                .group
                .as_deref()
                .map(crate::channels::normalize_group_id)
                .unwrap_or_else(|| "group/extract".to_string());
            let caller_allow_paid = opts.caller_allow_paid.unwrap_or(true);
            let gh_host = url::Url::parse(&effective_url)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.trim_end_matches('.').to_ascii_lowercase()))
                .map(|h| h.strip_prefix("www.").unwrap_or(&h).to_string());
            let is_github_host = matches!(
                gh_host.as_deref(),
                Some("github.com" | "api.github.com" | "raw.githubusercontent.com")
            );
            if is_github_host {
                let is_api_or_raw = matches!(
                    gh_host.as_deref(),
                    Some("api.github.com" | "raw.githubusercontent.com")
                );
                if let Some(gh) = self.get("github") {
                    match gh.open(&effective_url, line_range).await {
                        Ok(res) => {
                            crate::usage_ledger::record_free_attempt("github");
                            return Ok(finalize_http_open_response(res, &public_locator, &sanitized_l0));
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            let unrecognized = msg.contains("unrecognized GitHub locator");
                            if (self.is_github_public_only() || is_api_or_raw) && !unrecognized {
                                return Err(e);
                            }
                            push_open_error_or_abort(e, &mut upstream_errors, "github")?;
                        }
                    }
                }
            }
            if academic::AcademicAdapter::is_academic_locator(&effective_url) {
                let is_arxiv = effective_url.to_ascii_lowercase().contains("arxiv.org");
                let preferred_id = if is_arxiv { "arxiv" } else { "openalex" };
                if !ch_cfg.is_provider_disabled(preferred_id) {
                    if let Some(ac) = self.get(preferred_id) {
                        match ac.open(&effective_url, line_range).await {
                            Ok(res) => {
                                crate::usage_ledger::record_free_attempt("academic");
                                return Ok(finalize_http_open_response(res, &public_locator, &sanitized_l0));
                            }
                            Err(e) => {
                                let e = web_extract::normalize_captcha_error(e);
                                if e.downcast_ref::<web_extract::CaptchaRequiredError>().is_some() {
                                    return Err(e);
                                }
                            }
                        }
                    }
                }
                if !self.is_disabled("openalex")
                    && !self.is_disabled("arxiv")
                    && !ch_cfg.is_provider_disabled("openalex")
                    && !ch_cfg.is_provider_disabled("arxiv")
                {
                    if let Some(ac) = self.get("academic") {
                        match ac.open(&effective_url, line_range).await {
                            Ok(res) => {
                                crate::usage_ledger::record_free_attempt("academic");
                                return Ok(finalize_http_open_response(res, &public_locator, &sanitized_l0));
                            }
                            Err(e) => {
                                let e = web_extract::normalize_captcha_error(e);
                                if e.downcast_ref::<web_extract::CaptchaRequiredError>().is_some() {
                                    return Err(e);
                                }
                            }
                        }
                    }
                }
            }

            // Vertical social & $0 public extractors
            match rec.source_id.as_str() {
                "x" => {
                    if !self.is_disabled("x_public")
                        && !ch_cfg.is_group_member_disabled(&extract_group, "x_public")
                    {
                        match self.x_public.open_x(&rec, &opts).await {
                            Ok(res) => {
                                crate::usage_ledger::record_free_attempt("x_public");
                                return Ok(res);
                            }
                            Err(e) => push_open_error_or_abort(e, &mut upstream_errors, "x_public")?,
                        }
                    }
                    if !ch_cfg.is_provider_disabled("monid:x") {
                        if let Some(mx) = self.get("monid:x") {
                            match mx.open(&effective_url, line_range).await {
                                Ok(res) => {
                                    return Ok(finalize_http_open_response(
                                        res,
                                        &public_locator,
                                        &sanitized_l0,
                                    ));
                                }
                                Err(e) => push_open_error_or_abort(e, &mut upstream_errors, "monid:x")?,
                            }
                        }
                    }
                }
                "bilibili" => {
                    if !self.is_disabled("bilibili_public")
                        && !ch_cfg.is_group_member_disabled(&extract_group, "bilibili_public")
                    {
                        match self.bilibili_public.open_bilibili(&rec, &opts).await {
                            Ok(res) => {
                                crate::usage_ledger::record_free_attempt("bilibili_public");
                                return Ok(res);
                            }
                            Err(e) => push_open_error_or_abort(e, &mut upstream_errors, "bilibili_public")?,
                        }
                    }
                }
                "wechat" => {
                    let tikhub_group_allowed = opts.allowed_groups.as_ref().is_none_or(|ag| {
                        ag.iter().any(|g| g == "*")
                            || ag.iter().any(|gid| {
                                ch_cfg.group_allows_open_route(gid, "tikhub-wechat", &public_locator)
                            })
                    });
                    if opts.allow_paid_extract
                        && caller_allow_paid
                        && tikhub_group_allowed
                        && !self.is_disabled("tikhub-wechat")
                        && !ch_cfg.is_provider_disabled("tikhub-wechat")
                        && !ch_cfg.is_group_member_disabled(&extract_group, "tikhub-wechat")
                    {
                        if let Some(tw) = self.get("tikhub-wechat") {
                            let permit = reserve_open_adapter(tw.as_ref(), "tikhub-wechat", None)?;
                            if let Some(permit) = permit {
                                permit.commit();
                            }
                            let t0 = std::time::Instant::now();
                            match tw.open(&effective_url, line_range).await {
                                Ok(res) => {
                                    let ms = t0.elapsed().as_millis() as u64;
                                    let qg = ch_cfg.provider_quota_group("tikhub-wechat");
                                    if res.metadata.get("has_captcha").and_then(|v| v.as_bool())
                                        == Some(true)
                                    {
                                        crate::health_ledger::record_outcome(
                                            &self.effective_state_dir(),
                                            "tikhub-wechat",
                                            &qg,
                                            ms,
                                            false,
                                            Some("captcha_required"),
                                        );
                                        return Err(web_extract::CaptchaRequiredError {
                                            wall_kind: "wechat_captcha".to_string(),
                                            url: strip_sensitive_query(&public_locator),
                                            reason: "tikhub-wechat reported has_captcha=true; aborting without bypass"
                                                .to_string(),
                                        }
                                        .into());
                                    }
                                    if let Some(mut ce) = web_extract::detect_verification_wall(
                                        &res.content,
                                        &public_locator,
                                        200,
                                    ) {
                                        ce.url = strip_sensitive_query(&ce.url);
                                        crate::health_ledger::record_outcome(
                                            &self.effective_state_dir(),
                                            "tikhub-wechat",
                                            &qg,
                                            ms,
                                            false,
                                            Some("captcha_required"),
                                        );
                                        return Err(ce.into());
                                    }
                                    crate::health_ledger::record_outcome(
                                        &self.effective_state_dir(),
                                        "tikhub-wechat",
                                        &qg,
                                        ms,
                                        true,
                                        None,
                                    );
                                    return Ok(finalize_http_open_response(
                                        res,
                                        &public_locator,
                                        &sanitized_l0,
                                    ));
                                }
                                Err(e) => {
                                    let e = web_extract::normalize_captcha_error(e);
                                    let ms = t0.elapsed().as_millis() as u64;
                                    let qg = ch_cfg.provider_quota_group("tikhub-wechat");
                                    let (_, rc) = crate::telemetry::classify_error(&e.to_string());
                                    crate::health_ledger::record_outcome(
                                        &self.effective_state_dir(),
                                        "tikhub-wechat",
                                        &qg,
                                        ms,
                                        false,
                                        Some(&rc),
                                    );
                                    if e.downcast_ref::<web_extract::CaptchaRequiredError>()
                                        .is_some()
                                    {
                                        return Err(e);
                                    }
                                    upstream_errors.push(format!(
                                        "tikhub-wechat: {}",
                                        crate::telemetry::sanitize_error_text(&e.to_string())
                                    ));
                                }
                            }
                        }
                    }
                }
                "douyin" => {
                    let tikhub_group_allowed = opts.allowed_groups.as_ref().is_none_or(|ag| {
                        ag.iter().any(|g| g == "*")
                            || ag.iter().any(|gid| {
                                ch_cfg.group_allows_open_route(gid, "tikhub-douyin", &public_locator)
                            })
                    });
                    if opts.allow_paid_extract
                        && caller_allow_paid
                        && tikhub_group_allowed
                        && !self.is_disabled("tikhub-douyin")
                        && !ch_cfg.is_provider_disabled("tikhub-douyin")
                        && !ch_cfg.is_group_member_disabled(&extract_group, "tikhub-douyin")
                    {
                        if let Some(td) = self.get("tikhub-douyin") {
                            if let Some(aweme_id) = mcporter::parse_douyin_aweme_id(&effective_url) {
                                let permit = reserve_open_adapter(td.as_ref(), "tikhub-douyin", None)?;
                                if let Some(permit) = permit {
                                    permit.commit();
                                }
                                let t0 = std::time::Instant::now();
                                match td.open(&effective_url, line_range).await {
                                    Ok(res) => {
                                        let ms = t0.elapsed().as_millis() as u64;
                                        let qg = ch_cfg.provider_quota_group("tikhub-douyin");
                                        if res.metadata.get("has_captcha").and_then(|v| v.as_bool())
                                            == Some(true)
                                        {
                                            crate::health_ledger::record_outcome(
                                                &self.effective_state_dir(),
                                                "tikhub-douyin",
                                                &qg,
                                                ms,
                                                false,
                                                Some("captcha_required"),
                                            );
                                            return Err(web_extract::CaptchaRequiredError {
                                                wall_kind: "douyin_captcha".to_string(),
                                                url: strip_sensitive_query(&public_locator),
                                                reason: "tikhub-douyin reported has_captcha=true; aborting without bypass"
                                                    .to_string(),
                                            }
                                            .into());
                                        }
                                        if let Some(mut ce) = web_extract::detect_verification_wall(
                                            &res.content,
                                            &public_locator,
                                            200,
                                        ) {
                                            ce.url = strip_sensitive_query(&ce.url);
                                            crate::health_ledger::record_outcome(
                                                &self.effective_state_dir(),
                                                "tikhub-douyin",
                                                &qg,
                                                ms,
                                                false,
                                                Some("captcha_required"),
                                            );
                                            return Err(ce.into());
                                        }
                                        if res.metadata.get("aweme_id").and_then(|v| v.as_str())
                                            != Some(aweme_id.as_str())
                                        {
                                            let e = anyhow!(
                                                "tikhub-douyin aweme_id mismatch (lossless string check failed)"
                                            );
                                            crate::health_ledger::record_outcome(
                                                &self.effective_state_dir(),
                                                "tikhub-douyin",
                                                &qg,
                                                ms,
                                                false,
                                                Some("invalid_response"),
                                            );
                                            upstream_errors.push(format!(
                                                "tikhub-douyin: {}",
                                                crate::telemetry::sanitize_error_text(&e.to_string())
                                            ));
                                        } else {
                                            crate::health_ledger::record_outcome(
                                                &self.effective_state_dir(),
                                                "tikhub-douyin",
                                                &qg,
                                                ms,
                                                true,
                                                None,
                                            );
                                            return Ok(finalize_http_open_response(
                                                res,
                                                &public_locator,
                                                &sanitized_l0,
                                            ));
                                        }
                                    }
                                    Err(e) => {
                                        let e = web_extract::normalize_captcha_error(e);
                                        let ms = t0.elapsed().as_millis() as u64;
                                        let qg = ch_cfg.provider_quota_group("tikhub-douyin");
                                        let (_, rc) = crate::telemetry::classify_error(&e.to_string());
                                        crate::health_ledger::record_outcome(
                                            &self.effective_state_dir(),
                                            "tikhub-douyin",
                                            &qg,
                                            ms,
                                            false,
                                            Some(&rc),
                                        );
                                        if e.downcast_ref::<web_extract::CaptchaRequiredError>()
                                            .is_some()
                                        {
                                            return Err(e);
                                        }
                                        upstream_errors.push(format!(
                                            "tikhub-douyin: {}",
                                            crate::telemetry::sanitize_error_text(&e.to_string())
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
                "reddit" => {
                    let reddit_loc = if composio::ComposioRedditAdapter::is_reddit_post_locator(loc)
                    {
                        strip_sensitive_query(loc)
                    } else {
                        effective_url.clone()
                    };
                    let composio_reddit_free = ch_cfg.provider_billing("composio:reddit")
                        != crate::channels::BillingMode::Paid;
                    if (caller_allow_paid || composio_reddit_free)
                        && composio::ComposioRedditAdapter::is_reddit_post_locator(&reddit_loc)
                    {
                        if let Some(reddit) = self.get("composio:reddit") {
                            let permit = reserve_open_adapter(reddit.as_ref(), "composio:reddit", None)?;
                            if let Some(permit) = permit {
                                permit.commit();
                            }
                            let reddit_res = reddit.open(&reddit_loc, line_range).await;
                            if reddit_res.is_ok() && composio_reddit_free {
                                crate::usage_ledger::record_free_attempt("composio:reddit");
                            }
                            if let Some(res) = absorb_open_upstream(
                                reddit_res,
                                &mut upstream_errors,
                                "composio:reddit",
                            )? {
                                return Ok(finalize_http_open_response(res, &public_locator, &sanitized_l0));
                            }
                        }
                    }
                    if let Some(mr) = self.get("monid:reddit") {
                        let mr_target = if composio::ComposioRedditAdapter::is_reddit_post_locator(
                            &reddit_loc,
                        ) {
                            reddit_loc.as_str()
                        } else {
                            effective_url.as_str()
                        };
                        if let Some(res) = absorb_open_upstream(
                            mr.open(mr_target, line_range).await,
                            &mut upstream_errors,
                            "monid:reddit",
                        )? {
                            return Ok(finalize_http_open_response(res, &public_locator, &sanitized_l0));
                        }
                    }
                    if caller_allow_paid
                        && !self.is_disabled("tikhub-reddit")
                        && !ch_cfg.is_provider_disabled("tikhub-reddit")
                        && !ch_cfg.is_group_member_disabled(&extract_group, "tikhub-reddit")
                        && composio::ComposioRedditAdapter::is_reddit_post_locator(&reddit_loc)
                    {
                        if let Some(tikhub_reddit) = self.get("tikhub-reddit") {
                            let permit = reserve_open_adapter(tikhub_reddit.as_ref(), "tikhub-reddit", None)?;
                            if let Some(permit) = permit {
                                permit.commit();
                            }
                            if let Some(res) = absorb_open_upstream(
                                tikhub_reddit.open(&reddit_loc, line_range).await,
                                &mut upstream_errors,
                                "tikhub-reddit",
                            )? {
                                return Ok(finalize_http_open_response(res, &public_locator, &sanitized_l0));
                            }
                        }
                    }
                }
                "youtube" => {
                    if let Some(my) = self.get("monid:youtube") {
                        if let Some(res) = absorb_open_upstream(
                            my.open(&effective_url, line_range).await,
                            &mut upstream_errors,
                            "monid:youtube",
                        )? {
                            return Ok(finalize_http_open_response(res, &public_locator, &sanitized_l0));
                        }
                    }
                }
                "tiktok" => {
                    if let Some(mt) = self.get("monid:tiktok") {
                        if let Some(res) = absorb_open_upstream(
                            mt.open(&effective_url, line_range).await,
                            &mut upstream_errors,
                            "monid:tiktok",
                        )? {
                            return Ok(finalize_http_open_response(res, &public_locator, &sanitized_l0));
                        }
                    }
                }
                "instagram" => {
                    if let Some(mi) = self.get("monid:instagram") {
                        if let Some(res) = absorb_open_upstream(
                            mi.open(&effective_url, line_range).await,
                            &mut upstream_errors,
                            "monid:instagram",
                        )? {
                            return Ok(finalize_http_open_response(res, &public_locator, &sanitized_l0));
                        }
                    }
                }
                _ => {
                    // Preserve legacy Reddit locator detection (including loopback mock URLs)
                    if composio::ComposioRedditAdapter::is_reddit_post_locator(loc) {
                        let safe_loc = strip_sensitive_query(loc);
                        let composio_reddit_free = ch_cfg.provider_billing("composio:reddit")
                            != crate::channels::BillingMode::Paid;
                        if caller_allow_paid || composio_reddit_free {
                        if let Some(reddit) = self.get("composio:reddit") {
                            let permit = reserve_open_adapter(reddit.as_ref(), "composio:reddit", None)?;
                            if let Some(permit) = permit {
                                permit.commit();
                            }
                            let reddit_res = reddit.open(&safe_loc, line_range).await;
                            if reddit_res.is_ok() && composio_reddit_free {
                                crate::usage_ledger::record_free_attempt("composio:reddit");
                            }
                            if let Some(res) = absorb_open_upstream(
                                reddit_res,
                                &mut upstream_errors,
                                "composio:reddit",
                            )? {
                                return Ok(finalize_http_open_response(res, &public_locator, &sanitized_l0));
                            }
                        }
                        }
                        if caller_allow_paid
                            && !self.is_disabled("tikhub-reddit")
                            && !ch_cfg.is_provider_disabled("tikhub-reddit")
                            && !ch_cfg.is_group_member_disabled(&extract_group, "tikhub-reddit")
                        {
                            if let Some(tikhub_reddit) = self.get("tikhub-reddit") {
                                let permit = reserve_open_adapter(tikhub_reddit.as_ref(), "tikhub-reddit", None)?;
                                if let Some(permit) = permit {
                                    permit.commit();
                                }
                                if let Some(res) = absorb_open_upstream(
                                    tikhub_reddit.open(&safe_loc, line_range).await,
                                    &mut upstream_errors,
                                    "tikhub-reddit",
                                )? {
                                    return Ok(finalize_http_open_response(res, &public_locator, &sanitized_l0));
                                }
                            }
                        }
                    } else if let Some(monid_id) =
                        detect_social_profile_adapter_id(&effective_url)
                    {
                        if let Some(adapter) = self.get(monid_id) {
                            if let Some(res) = absorb_open_upstream(
                                adapter.open(&effective_url, line_range).await,
                                &mut upstream_errors,
                                monid_id,
                            )? {
                                return Ok(finalize_http_open_response(res, &public_locator, &sanitized_l0));
                            }
                        }
                    }
                }
            }

            return match self.open_http_waterfall(&effective_url, &opts).await {
                Ok(res) => Ok(finalize_http_open_response(res, &public_locator, &sanitized_l0)),
                Err(http_err) => {
                    if http_err
                        .downcast_ref::<web_extract::CaptchaRequiredError>()
                        .is_some()
                        || l0::is_ssrf_error(&http_err)
                    {
                        return Err(http_err);
                    }
                    if upstream_errors.is_empty() {
                        Err(http_err)
                    } else {
                        Err(anyhow!(
                            "{}; upstream errors: {}",
                            http_err,
                            upstream_errors.join(" | ")
                        ))
                    }
                }
            };
        }

        // Fallback: try obsidian relative path
        if let Some(obs) = self.routed_adapter("obsidian_qmd")? {
            return obs.open(loc, line_range).await;
        }
        Err(anyhow!("unsupported locator '{}'", loc))
    }

    async fn fetch_stage1_http(&self, url: &str) -> Result<(reqwest::StatusCode, String, String, String)> {
        if self.allow_loopback_http {
            if let Some(ref override_base) = self.http_stage1_override {
                let parsed = url::Url::parse(url)?;
                let mut target = format!("{}{}", override_base.trim_end_matches('/'), parsed.path());
                if let Some(q) = parsed.query() {
                    target.push('?');
                    target.push_str(q);
                }
                let resp = self.http.get(&target).send().await?;
                let status = resp.status();
                let ct = resp
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let raw = resp.text().await.unwrap_or_default();
                return Ok((status, url.to_string(), ct, raw));
            }
        }
        if self.allow_loopback_http && l0::is_loopback_literal(url) {
            let resp = self.http.get(url).send().await?;
            let status = resp.status();
            let final_url = resp.url().to_string();
            let ct = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let raw = resp.text().await.unwrap_or_default();
            return Ok((status, final_url, ct, raw));
        }

        // SSRF-validated hop-by-hop HTTP fetch (max 8 hops, DNS+TUN checked on every hop)
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("wrr/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_default();
        let mut current = url.to_string();
        for hop in 0..=8 {
            l0::validate_public_url(&current, true)
                .await
                .map_err(|e| anyhow!("{}", e))?;
            let resp = client.get(&current).send().await?;
            let status = resp.status();
            if status.is_redirection() {
                if hop == 8 {
                    anyhow::bail!("too many HTTP redirects (> 8)");
                }
                let loc_hdr = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| anyhow!("redirect missing Location header"))?;
                let base = url::Url::parse(&current)?;
                let next = base.join(loc_hdr)?.to_string();
                l0::validate_public_url(&next, true)
                    .await
                    .map_err(|e| anyhow!("{}", e))?;
                current = next;
                continue;
            }
            let final_url = resp.url().to_string();
            let ct = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let raw = resp.text().await.unwrap_or_default();
            return Ok((status, final_url, ct, raw));
        }
        unreachable!()
    }

    /// 4-stage web page reader waterfall:
    ///   - Stage 1: direct HTTP fetch (plain-text/Markdown returned untouched whenever non-empty;
    ///     verification walls abort fail-closed immediately via `CaptchaRequiredError`;
    ///     HTML immediate success if cleaned text >= 240 chars, keep fallback if >= 180 chars)
    ///   - Stage 1.5: `$0` `monid:tinyfish /free/fetch` ONLY when Stage 1 failed or `< 180` chars
    ///     and no verification wall was detected
    ///   - Stage 2: paid `exa` `/contents` (`ExaDirectAdapter::open()`)
    ///   - Stage 3: `composio:firecrawl` (`FIRECRAWL_SCRAPE`) ONLY when active on Composio AND
    ///     Stages 1, 1.5 & 2 failed or yielded insufficient content (< 180 chars)
    async fn open_http_waterfall(
        &self,
        url: &str,
        opts: &OpenOptions,
    ) -> Result<OpenResponse> {
        if self.is_disabled("http_fetch") {
            return Err(disabled_source_error("http_fetch"));
        }
        let line_range = opts.line_range;
        let extract_group = opts
            .group
            .as_deref()
            .map(crate::channels::normalize_group_id)
            .unwrap_or_else(|| "group/extract".to_string());
        let mut http_fallback: Option<OpenResponse> = None;

        // Stage 1: Direct HTTP fetch (fast & zero extra quota)
        let stage1_result = self.fetch_stage1_http(url).await;
        crate::usage_ledger::record_free_attempt("http_fetch");
        match stage1_result {
            Ok((status, final_url, content_type_header, raw)) => {
                let mime = content_type_header
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();

                if web_extract::is_plain_text_or_markdown_response(&mime, url, &final_url, &raw) {
                    if !status.is_success() {
                        if let Some(mut captcha_err) =
                            web_extract::detect_verification_wall(&raw, &final_url, status.as_u16())
                        {
                            captcha_err.url = strip_sensitive_query(&captcha_err.url);
                            return Err(captcha_err.into());
                        }
                        if web_extract::looks_like_captcha_error_text(&raw) {
                            return Err(web_extract::CaptchaRequiredError {
                                wall_kind: "captcha_required".to_string(),
                                url: strip_sensitive_query(&final_url),
                                reason: crate::telemetry::sanitize_error_text(
                                    &raw.chars().take(240).collect::<String>(),
                                ),
                            }
                            .into());
                        }
                    }
                    let ch_state = self.channels_manager().snapshot();
                    if self.is_disabled("raw_md")
                        || ch_state.config.is_group_member_disabled(&extract_group, "raw_md")
                    {
                        return Err(disabled_source_error("raw_md"));
                    }
                    if status.is_success() {
                        let text = raw.replace("\r\n", "\n");
                        if !text.trim().is_empty() {
                            let title = web_extract::extract_markdown_heading_title(&text)
                                .unwrap_or_else(|| final_url.clone());
                            let (sliced, actual_range, total_lines, depth) =
                                slice_lines(&text, line_range, 160);
                            return Ok(OpenResponse {
                                locator: url.to_string(),
                                canonical_key: canonicalize_locator(url),
                                source: "http_fetch".to_string(),
                                title,
                                tier: EvidenceTier::Primary,
                                read_depth: depth,
                                line_range: Some(actual_range),
                                total_lines,
                                content: sliced,
                                vault_zone: None,
                                vault_status: None,
                                wikilinks: Vec::new(),
                                backlinks: Vec::new(),
                                extracted_leads: Vec::new(),
                                metadata: serde_json::json!({
                                    "content_type": if mime.is_empty() { "text/plain" } else { mime.as_str() },
                                    "plain_text": true
                                }),
                                published_at: None,
                                updated_at: None,
                                observed_at: now_rfc3339(),
            ..Default::default()

                            });
                        }
                    }
                } else {
                    // Fail-closed circuit breaker: abort immediately on WeChat / Cloudflare / CAPTCHA walls!
                    if let Some(mut captcha_err) =
                        web_extract::detect_verification_wall(&raw, &final_url, status.as_u16())
                    {
                        captcha_err.url = strip_sensitive_query(&captcha_err.url);
                        return Err(captcha_err.into());
                    }

                    if status.is_success() {
                        let ch_state = self.channels_manager().snapshot();
                        let mut html_order = ch_state
                            .config
                            .extract_html_order_for_group(&extract_group, &self.disabled_sources);
                        html_order.retain(|e| !web_extract::is_env_extractor_disabled(e));
                        if let Some(ref requested) = opts.extractor {
                            let req_low = requested.trim().to_ascii_lowercase();
                            if !req_low.is_empty() && req_low != "auto" {
                                if !matches!(req_low.as_str(), "webxtract" | "defuddle" | "html_parser") {
                                    anyhow::bail!(
                                        "unknown --extractor '{}'; expected auto|webxtract|defuddle|html_parser",
                                        requested
                                    );
                                }
                                if self.is_disabled(&req_low)
                                    || ch_state
                                        .config
                                        .is_group_member_disabled(&extract_group, &req_low)
                                    || web_extract::is_env_extractor_disabled(&req_low)
                                {
                                    return Err(disabled_source_error(&req_low));
                                }
                                if ch_state.config.group(&extract_group).is_some()
                                    && !html_order.iter().any(|e| e == &req_low)
                                {
                                    anyhow::bail!(
                                        "extractor '{}' is not enabled in {}",
                                        req_low,
                                        extract_group
                                    );
                                }
                                html_order = vec![req_low];
                            }
                        }
                        if !html_order.is_empty() {
                            let ext_t0 = std::time::Instant::now();
                            let doc = web_extract::extract_web_document_with_order(
                                &raw,
                                &final_url,
                                &html_order,
                            )
                            .await;
                            let ext_ms = ext_t0.elapsed().as_millis() as u64;
                            if doc.extractor != "none" {
                                let state_dir = self.effective_state_dir();
                                let qg = ch_state.config.provider_quota_group(&doc.extractor);
                                crate::health_ledger::record_outcome(
                                    &state_dir,
                                    &doc.extractor,
                                    &qg,
                                    ext_ms,
                                    !doc.content.trim().is_empty(),
                                    if doc.content.trim().is_empty() {
                                        Some("empty_output")
                                    } else {
                                        None
                                    },
                                );
                                let title = if doc.title.trim().is_empty() {
                                    final_url.clone()
                                } else {
                                    doc.title
                                };
                                let text = doc.content;
                                if text.chars().count() >= 180 {
                                    let (sliced, actual_range, total_lines, depth) =
                                        slice_lines(&text, line_range, 160);
                                    let mut meta = serde_json::json!({
                                        "extractor": doc.extractor,
                                    });
                                    if let Some(ref author) = doc.author {
                                        meta["author"] = serde_json::json!(author);
                                    }
                                    if let Some(ref mv) = doc.model_version {
                                        meta["model_version"] = serde_json::json!(mv);
                                    }
                                    if let Some(ia) = doc.is_article {
                                        meta["is_article"] = serde_json::json!(ia);
                                    }
                                    if let Some(iac) = doc.is_article_confidence {
                                        meta["is_article_confidence"] = serde_json::json!(iac);
                                    }
                                    if let Some(ref et) = doc.extractor_type {
                                        meta["extractor_type"] = serde_json::json!(et);
                                    }
                                    if let Some(ref pr) = doc.webxtract_published_at_raw {
                                        meta["webxtract_published_at_raw"] = serde_json::json!(pr);
                                    }
                                    let opened = OpenResponse {
                                        locator: url.to_string(),
                                        canonical_key: canonicalize_locator(url),
                                        source: "http_fetch".to_string(),
                                        title,
                                        tier: EvidenceTier::Primary,
                                        read_depth: depth,
                                        line_range: Some(actual_range),
                                        total_lines,
                                        content: sliced,
                                        vault_zone: None,
                                        vault_status: None,
                                        wikilinks: Vec::new(),
                                        backlinks: Vec::new(),
                                        extracted_leads: Vec::new(),
                                        metadata: meta,
                                        published_at: doc.published_at,
                                        updated_at: None,
                                        observed_at: now_rfc3339(),
            ..Default::default()

                                    };
                                    if text.chars().count() >= 240 {
                                        return Ok(opened);
                                    }
                                    http_fallback = Some(opened);
                                }
                            }
                        }
                    }
                }
            }
            Err(e) => {
                if l0::is_ssrf_error(&e) {
                    return Err(e);
                }
            }
        }

        let ch_cfg = self.channels_manager().snapshot().config;
        let caller_allow_paid = opts.caller_allow_paid.unwrap_or(true);

        // Stage 1.5: $0 Monid `tinyfish /free/fetch` first; optional paid `/fetch` ONLY when `opts.allow_paid_monid`
        let mut tinyfish_fallback: Option<OpenResponse> = None;
        if http_fallback.is_none()
            && !self.is_disabled("monid:tinyfish_fetch")
            && !ch_cfg.is_group_member_disabled(&extract_group, "monid:tinyfish_fetch")
            && self.monid.has_api_key().await
        {
            let tf_policy = monid::MonidExecutionPolicy::free_only();
            let tf_result = self.monid.tinyfish_fetch(url, line_range, &tf_policy).await;
            if tf_result.is_ok() {
                crate::usage_ledger::record_free_attempt("monid:tinyfish_fetch");
            }
            match tf_result {
                Ok(tf_resp) => {
                    if let Some(captcha_err) =
                        web_extract::detect_verification_wall(&tf_resp.content, url, 200)
                    {
                        return Err(captcha_err.into());
                    }
                    if tf_resp.content.trim().chars().count() >= 180 {
                        return Ok(tf_resp);
                    }
                    if !tf_resp.content.trim().is_empty() {
                        tinyfish_fallback = Some(tf_resp);
                    }
                }
                Err(e) => {
                    let e = web_extract::normalize_captcha_error(e);
                    if e.downcast_ref::<web_extract::CaptchaRequiredError>().is_some()
                        || e.downcast_ref::<crate::usage_ledger::CostCapBlocked>().is_some()
                    {
                        return Err(e);
                    }
                }
            }
            if opts.allow_paid_monid {
                let paid_policy = monid::MonidExecutionPolicy::from_open_options(opts);
                match self.monid.tinyfish_fetch_paid(url, line_range, &paid_policy).await {
                    Ok(paid_resp) => {
                        if let Some(captcha_err) =
                            web_extract::detect_verification_wall(&paid_resp.content, url, 200)
                        {
                            return Err(captcha_err.into());
                        }
                        if paid_resp.content.trim().chars().count() >= 180 {
                            return Ok(paid_resp);
                        }
                        if !paid_resp.content.trim().is_empty() && tinyfish_fallback.is_none() {
                            tinyfish_fallback = Some(paid_resp);
                        }
                    }
                    Err(e) => {
                        let e = web_extract::normalize_captcha_error(e);
                        if e.downcast_ref::<web_extract::CaptchaRequiredError>().is_some()
                            || e.downcast_ref::<crate::usage_ledger::CostCapBlocked>().is_some()
                        {
                            return Err(e);
                        }
                    }
                }
            }
        }

        // Stage 2: Paid Exa `/contents` (`ExaDirectAdapter::open()`)
        let mut exa_fallback: Option<OpenResponse> = None;
        let extract_permitted = caller_allow_paid
            && (!ch_cfg.default_paid_locked || opts.allow_paid_extract);
        if extract_permitted
            && !ch_cfg.is_group_member_disabled(&extract_group, "exa")
        {
            if let Some(exa) = self.get("exa") {
                let exa_paid = ch_cfg.provider_billing("exa") == crate::channels::BillingMode::Paid;
                let permit = reserve_open_adapter(exa.as_ref(), "exa", None)?;
                if let Some(permit) = permit {
                    permit.commit();
                }
                let exa_result = exa.open(url, line_range).await;
                if exa_result.is_ok() && !exa_paid {
                    crate::usage_ledger::record_free_attempt("exa");
                }
                match exa_result {
                    Ok(exa_resp) => {
                        if let Some(captcha_err) =
                            web_extract::detect_verification_wall(&exa_resp.content, url, 200)
                        {
                            return Err(captcha_err.into());
                        }
                        if exa_resp.content.trim().chars().count() >= 180 {
                            return Ok(exa_resp);
                        }
                        if !exa_resp.content.trim().is_empty() {
                            exa_fallback = Some(exa_resp);
                        }
                    }
                    Err(e) => {
                        let e = web_extract::normalize_captcha_error(e);
                        if e.downcast_ref::<web_extract::CaptchaRequiredError>().is_some()
                            || e.downcast_ref::<crate::usage_ledger::CostCapBlocked>().is_some()
                        {
                            return Err(e);
                        }
                    }
                }
            }
        }

        // If Stage 1 already met the >= 180 char threshold, return it without burning Firecrawl credits.
        if let Some(fb) = http_fallback {
            return Ok(fb);
        }

        // Stage 3: `composio:firecrawl` (`FIRECRAWL_SCRAPE`) ONLY when active on Composio AND
        // Stages 1, 1.5 & 2 failed or yielded insufficient content (< 180 chars).
        if extract_permitted
            && !self.is_disabled("composio:firecrawl")
            && !ch_cfg.is_group_member_disabled(&extract_group, "composio:firecrawl")
        {
            // composio:firecrawl reserves/commits internally inside execute_tool per attempt.
            let fc_paid = ch_cfg.provider_billing("composio:firecrawl")
                == crate::channels::BillingMode::Paid;
            let fc_result = self.composio.firecrawl_scrape(url, line_range).await;
            if fc_result.is_ok() && !fc_paid {
                crate::usage_ledger::record_free_attempt("composio:firecrawl");
            }
            match fc_result {
                Ok(fc_resp) => {
                    if let Some(captcha_err) =
                        web_extract::detect_verification_wall(&fc_resp.content, url, 200)
                    {
                        return Err(captcha_err.into());
                    }
                    if !fc_resp.content.trim().is_empty() {
                        return Ok(fc_resp);
                    }
                }
                Err(e) => {
                    let e = web_extract::normalize_captcha_error(e);
                    if e.downcast_ref::<web_extract::CaptchaRequiredError>().is_some()
                        || e.downcast_ref::<crate::usage_ledger::CostCapBlocked>().is_some()
                    {
                        return Err(e);
                    }
                }
            }
        }

        if let Some(fb) = tinyfish_fallback {
            return Ok(fb);
        }
        if let Some(fb) = exa_fallback {
            return Ok(fb);
        }
        Err(anyhow!(
            "failed to fetch primary document at {}",
            strip_sensitive_query(url)
        ))
    }
}

fn finalize_http_open_response(
    mut resp: OpenResponse,
    public_locator: &str,
    sanitized_l0: &serde_json::Value,
) -> OpenResponse {
    let safe_loc = strip_sensitive_query(public_locator);
    resp.locator = safe_loc.clone();
    resp.canonical_key = canonicalize_locator(&safe_loc);
    let mut meta = if resp.metadata.is_object() {
        resp.metadata
    } else {
        serde_json::json!({})
    };
    if let Some(obj) = meta.as_object_mut() {
        obj.entry("l0".to_string())
            .or_insert_with(|| sanitized_l0.clone());
    }
    resp.metadata = meta;
    resp
}

pub(crate) fn mark_fallback(meta: &mut serde_json::Value, error: &anyhow::Error) {
    if !meta.is_object() {
        *meta = serde_json::json!({});
    }
    meta["via_remote_hub"] = false.into();
    meta["remote_fallback"] = true.into();
    meta["remote_fallback_reason"] = error.to_string().into();
}
fn detect_social_profile_adapter_id(raw_url: &str) -> Option<&'static str> {
    let parsed = url::Url::parse(raw_url.trim()).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let bare = host.strip_prefix("www.").unwrap_or(&host);
    if matches!(bare, "x.com" | "twitter.com" | "mobile.x.com" | "mobile.twitter.com") {
        return Some("monid:x");
    }
    if bare == "reddit.com" || bare.ends_with(".reddit.com") {
        return Some("monid:reddit");
    }
    if matches!(bare, "youtube.com" | "m.youtube.com" | "music.youtube.com") {
        return Some("monid:youtube");
    }
    if bare == "tiktok.com" || bare == "m.tiktok.com" {
        return Some("monid:tiktok");
    }
    if bare == "instagram.com" || bare == "instagr.am" {
        return Some("monid:instagram");
    }
    None
}

/// Classifies an `open` locator using only its literal scheme, host, and path.
/// This function deliberately performs no redirect resolution or DNS lookup.
pub fn classify_open_route_id(locator: &str, l0_only: bool) -> Result<String> {
    let loc = locator.trim();
    if hithink::detail(loc).is_some() {
        return Ok("hithink".into());
    }
    let http = loc.starts_with("http://") || loc.starts_with("https://");
    if !http && (Path::new(loc).is_absolute() || loc.starts_with("obsidian://") || loc.ends_with(".md")) {
        return Ok("obsidian_qmd".to_owned());
    }
    if linear::LinearAdapter::is_linear_locator(loc) {
        return Ok("linear".to_owned());
    }
    if packages::PackagesAdapter::is_package_locator(loc) {
        return Ok("packages".to_owned());
    }
    if tech_code::OsvAdapter::is_osv_locator(loc) {
        return Ok("osv".to_owned());
    }
    if tech_code::DepsDevAdapter::is_deps_dev_locator(loc) {
        return Ok("deps_dev".to_owned());
    }
    if tech_code::DeepWikiAdapter::is_deepwiki_locator(loc) {
        return Ok("deepwiki".to_owned());
    }
    if tech_code::GrepAppAdapter::is_grep_app_locator(loc) {
        return Ok("grep_app".to_owned());
    }
    if let Some((provider, endpoint)) = monid::parse_explicit_monid_endpoint(loc) {
        return Ok(format!("monid:{provider}:{endpoint}"));
    }
    if !http {
        return Ok("obsidian_qmd".to_owned());
    }
    let parsed = url::Url::parse(loc)?;
    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    let bare = host.strip_prefix("www.").unwrap_or(&host);
    if l0_only {
        return Ok("l0_normalize".to_owned());
    }
    if matches!(bare, "github.com" | "api.github.com" | "raw.githubusercontent.com") {
        return Ok("github".to_owned());
    }
    if academic::AcademicAdapter::is_academic_locator(loc) {
        return Ok("academic".to_owned());
    }
    if bare == "bilibili.com" || bare.ends_with(".bilibili.com") {
        return Ok("bilibili_public".to_owned());
    }
    if matches!(bare, "x.com" | "twitter.com" | "mobile.x.com" | "mobile.twitter.com") {
        return Ok("x_public".to_owned());
    }
    if bare == "reddit.com" || bare.ends_with(".reddit.com") {
        return Ok("monid:reddit".to_owned());
    }
    if matches!(bare, "youtube.com" | "m.youtube.com" | "music.youtube.com") {
        return Ok("monid:youtube".to_owned());
    }
    if bare == "tiktok.com" || bare == "m.tiktok.com" {
        return Ok("monid:tiktok".to_owned());
    }
    if bare == "instagram.com" || bare == "instagr.am" {
        return Ok("monid:instagram".to_owned());
    }
    Ok("http_fetch".to_owned())
}

pub fn slice_lines(
    text: &str,
    line_range: Option<(usize, usize)>,
    default_max_lines: usize,
) -> (String, (usize, usize), usize, ReadDepth) {
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len();
    if total == 0 {
        return (String::new(), (1, 0), 0, ReadDepth::FullText);
    }
    let (start_1, end_1) = match line_range {
        Some((s, e)) => (s.max(1).min(total), e.max(s).min(total)),
        None => (1, total.min(default_max_lines)),
    };
    let sliced = lines[(start_1 - 1)..end_1].join("\n");
    let depth = if start_1 == 1 && end_1 == total {
        ReadDepth::FullText
    } else {
        ReadDepth::PartialWindow
    };
    (sliced, (start_1, end_1), total, depth)
}

/// Scans full raw text (prior to line-window truncation) for `https://github.com/<owner>/<repo>`
/// and external `https://...` URLs so follow-up hops can discover linked repos/URLs even if
/// they appear past line 80 of an Obsidian note or Linear issue.
pub fn extract_outbound_leads(raw: &str, self_locator: Option<&str>) -> Vec<String> {
    static RE_URL: OnceLock<Regex> = OnceLock::new();
    static RE_GH_REPO: OnceLock<Regex> = OnceLock::new();
    let re_url = RE_URL.get_or_init(|| Regex::new(r#"https?://[^\s\)\]>'"`,;]+"#).unwrap());
    let re_gh = RE_GH_REPO.get_or_init(|| {
        Regex::new(r"(?i)^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")
            .unwrap()
    });

    let self_ck = self_locator.map(canonicalize_locator);
    let mut seen = std::collections::HashSet::new();
    let mut gh_leads = Vec::new();
    let mut other_leads = Vec::new();

    for m in re_url.find_iter(raw) {
        let cleaned = m
            .as_str()
            .trim_end_matches(|c| matches!(c, '.' | ',' | ';' | ')' | ']' | '}' | ':' | '!' | '?'));
        if !cleaned.starts_with("https://") && !cleaned.starts_with("http://") {
            continue;
        }
        let ck = canonicalize_locator(cleaned);
        if self_ck.as_deref() == Some(ck.as_str()) {
            continue;
        }
        if re_gh.is_match(cleaned) {
            if seen.insert(ck) {
                gh_leads.push(cleaned.to_string());
            }
        } else if cleaned.starts_with("https://") {
            if seen.insert(ck) {
                other_leads.push(cleaned.to_string());
            }
        }
    }

    gh_leads.extend(other_leads);
    gh_leads.truncate(24);
    gh_leads
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classify_open_route_is_static_and_source_specific() {
        assert_eq!(classify_open_route_id("https://github.com/org/repo", false).unwrap(), "github");
        assert_eq!(classify_open_route_id("https://doi.org/10.1000/test", false).unwrap(), "academic");
        assert_eq!(classify_open_route_id("https://www.reddit.com/r/rust", false).unwrap(), "monid:reddit");
        assert_eq!(classify_open_route_id("https://example.invalid/path", false).unwrap(), "http_fetch");
        assert_eq!(classify_open_route_id("https://github.com/org/repo", true).unwrap(), "l0_normalize");
    }

    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct StubAdapter {
        id: &'static str,
        open_result: std::sync::Mutex<Option<Result<OpenResponse>>>,
    }

    impl StubAdapter {
        fn ok(id: &'static str, title: &str, content: &str) -> Arc<Self> {
            Arc::new(Self {
                id,
                open_result: std::sync::Mutex::new(Some(Ok(OpenResponse {
                    locator: "stub".to_string(),
                    canonical_key: "stub".to_string(),
                    source: id.to_string(),
                    title: title.to_string(),
                    tier: EvidenceTier::Primary,
                    read_depth: ReadDepth::FullText,
                    line_range: Some((1, 1)),
                    total_lines: 1,
                    content: content.to_string(),
                    vault_zone: None,
                    vault_status: None,
                    wikilinks: Vec::new(),
                    backlinks: Vec::new(),
                    extracted_leads: Vec::new(),
                    metadata: serde_json::Value::Null,
                    published_at: None,
                    updated_at: None,
                    observed_at: now_rfc3339(),
            ..Default::default()

                }))),
            })
        }

        fn err(id: &'static str, msg: &str) -> Arc<Self> {
            Arc::new(Self {
                id,
                open_result: std::sync::Mutex::new(Some(Err(anyhow!("{}", msg)))),
            })
        }
    }

    #[async_trait]
    impl SourceAdapter for StubAdapter {
        fn id(&self) -> &str {
            self.id
        }
        fn display_name(&self) -> &str {
            self.id
        }
        fn dialect_hint(&self) -> &str {
            ""
        }
        async fn search(&self, _query: &str, _max_results: usize) -> Result<Vec<EvidenceItem>> {
            Ok(Vec::new())
        }
        async fn open(
            &self,
            _locator: &str,
            _line_range: Option<(usize, usize)>,
        ) -> Result<OpenResponse> {
            self.open_result
                .lock()
                .unwrap()
                .take()
                .unwrap_or_else(|| Err(anyhow!("stub exhausted")))
        }
    }

    #[test]
    fn legacy_runtime_config_migrates_without_losing_state_or_accounting() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider_runtime.json");
        let mut ordinary = ProviderRuntime::default();
        ordinary.config.failure_threshold = 100;
        ordinary.config.cooldown = std::time::Duration::from_secs(900);
        ordinary.state = crate::provider::BreakerState::Open;
        ordinary.consecutive_failures = 2;
        ordinary.opened_at_ms = Some(1234);
        ordinary.accounting.attempts = 7;
        ordinary.accounting.last_fault = "upstream_error".into();
        let mut quota = ProviderRuntime::default();
        quota.config.failure_threshold = 100;
        quota.config.cooldown = std::time::Duration::from_secs(900);
        quota.state = crate::provider::BreakerState::Open;
        quota.consecutive_failures = 1;
        quota.opened_at_ms = Some(5678);
        quota.accounting.attempts = 3;
        quota.accounting.last_fault = "quota_exhausted".into();
        let map = std::collections::HashMap::from([
            ("ordinary".to_string(), ordinary),
            ("tavily".to_string(), quota),
        ]);
        std::fs::write(&path, serde_json::to_vec(&map).unwrap()).unwrap();

        let loaded = SourceRegistry::load_runtime_locked(&path);
        let ordinary = &loaded["ordinary"];
        assert_eq!(ordinary.config.failure_threshold, 3);
        assert_eq!(ordinary.config.cooldown, std::time::Duration::from_secs(30));
        assert_eq!(ordinary.consecutive_failures, 2);
        assert_eq!(ordinary.opened_at_ms, Some(1234));
        assert_eq!(ordinary.accounting.attempts, 7);
        let quota = &loaded["tavily"];
        assert_eq!(quota.config.failure_threshold, 1);
        assert_eq!(quota.config.cooldown, std::time::Duration::from_secs(21600));
        assert_eq!(quota.consecutive_failures, 1);
        assert_eq!(quota.opened_at_ms, Some(5678));
        assert_eq!(quota.accounting.attempts, 3);
    }

    #[test]
    fn test_plain_text_detection_and_markdown_title() {
        assert!(is_plain_text_or_markdown_response(
            "text/markdown",
            "https://example.com/doc",
            "https://example.com/doc",
            "# Hello\nworld"
        ));
        assert!(is_plain_text_or_markdown_response(
            "text/x-markdown",
            "https://example.com/doc",
            "https://example.com/doc",
            "plain body"
        ));
        assert!(is_plain_text_or_markdown_response(
            "application/octet-stream",
            "https://example.com/Cargo.toml?raw=1#top",
            "https://example.com/Cargo.toml?raw=1#top",
            "[package]\nname = \"wrr\""
        ));
        assert!(!is_plain_text_or_markdown_response(
            "text/plain",
            "https://example.com/README.md",
            "https://example.com/README.md",
            "  <!DOCTYPE html><html><body>not markdown</body></html>"
        ));
        assert!(!is_plain_text_or_markdown_response(
            "text/markdown",
            "https://example.com/README.md",
            "https://example.com/README.md",
            "\u{feff}<html><body>html page</body></html>"
        ));

        assert_eq!(
            extract_markdown_heading_title("```sh\n# ignored comment\n```\n# Real Title\nbody"),
            Some("Real Title".to_string())
        );
        assert_eq!(extract_markdown_heading_title("## Subheading\nbody"), None);
    }

    #[tokio::test]
    async fn test_open_locator_remote_md_not_hijacked_and_preserves_plain_text() {
        let exa_calls = Arc::new(AtomicUsize::new(0));
        let exa_c = exa_calls.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{}", addr);

        let srv = tokio::spawn(async move {
            for _ in 0..16 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let exa_c = exa_c.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let target = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");

                    let (status, ct, body) = if target == "/docs/short.md" {
                        (
                            "200 OK",
                            "text/markdown; charset=utf-8",
                            "# Short Guide\r\n\r\nUse <token> here:\r\n    let v: Vec<u8> = vec![];\r\n"
                                .to_string(),
                        )
                    } else if target == "/files/config.toml" {
                        (
                            "200 OK",
                            "application/octet-stream",
                            "[server]\r\nport = 8080\r\n".to_string(),
                        )
                    } else if target == "/html_disguised.md" {
                        let long = "Long rendered HTML paragraph text for verification. ".repeat(8);
                        (
                            "200 OK",
                            "text/html; charset=utf-8",
                            format!(
                                "<!DOCTYPE html><html><head><title>HTML Page</title></head><body><p>{}</p></body></html>",
                                long
                            ),
                        )
                    } else if target.starts_with("/exa/") {
                        exa_c.fetch_add(1, Ordering::SeqCst);
                        ("500 Internal Server Error", "application/json", "{}".to_string())
                    } else {
                        ("404 Not Found", "text/plain", "not found".to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        status,
                        ct,
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let tmp_vault = tempfile::tempdir().unwrap();
        let mut secret_map = HashMap::new();
        secret_map.insert("EXA_API_KEY".to_string(), "mock-exa-key".to_string());
        let secrets = SecretStore::from_in_memory(secret_map);
        let remote = RemoteHubClient::disabled(secrets.clone());
        let obs = Arc::new(obsidian_qmd::ObsidianQmdAdapter::with_vault_root_and_remote(
            Some(tmp_vault.path().to_path_buf()),
            remote.clone(),
        ));
        let composio = Arc::new(composio::ComposioClient::new(secrets.clone()));
        let exa = Arc::new(
            exa::ExaDirectAdapter::with_api_base(secrets.clone(), format!("{}/exa", base))
                .with_mcporter_fallback(false),
        );
        let registry = SourceRegistry::build_with_components(
            secrets,
            HashMap::new(),
            remote,
            obs,
            composio,
            exa,
        );

        // 1. Remote .md URL (< 180 chars) is NOT hijacked by Obsidian and preserves raw text without Exa call
        let md_url = format!("{}/docs/short.md", base);
        let r_md = registry.open_locator(&md_url, None).await.unwrap();
        assert_eq!(r_md.source, "http_fetch");
        assert_eq!(r_md.title, "Short Guide");
        assert!(r_md.content.contains("Use <token> here:"));
        assert!(r_md.content.contains("    let v: Vec<u8> = vec![];"));
        assert!(r_md.content.contains("\n\n"));
        assert_eq!(exa_calls.load(Ordering::SeqCst), 0);

        // 2. Remote .toml URL with generic Content-Type uses extension match & falls back title to final_url
        let toml_url = format!("{}/files/config.toml", base);
        let r_toml = registry.open_locator(&toml_url, None).await.unwrap();
        assert_eq!(r_toml.source, "http_fetch");
        assert_eq!(r_toml.title, toml_url);
        assert_eq!(r_toml.content, "[server]\nport = 8080");
        assert_eq!(exa_calls.load(Ordering::SeqCst), 0);

        // 3. HTML document served at a .md path still runs HTML cleaner
        let html_url = format!("{}/html_disguised.md", base);
        let r_html = registry.open_locator(&html_url, None).await.unwrap();
        assert_eq!(r_html.source, "http_fetch");
        assert_eq!(r_html.title, "HTML Page");
        assert!(!r_html.content.contains("<p>"));

        // 4. Local relative .md path still routes to obsidian_qmd (not HTTP)
        let local_err = registry
            .open_locator("does_not_exist.md", None)
            .await
            .unwrap_err();
        assert!(!local_err.to_string().contains("failed to fetch primary document"));

        srv.abort();
    }

    #[tokio::test]
    async fn test_open_locator_reddit_fallback_chain() {
        let secrets = SecretStore::from_in_memory(HashMap::new());
        let remote = RemoteHubClient::disabled(secrets.clone());
        let mut reg =
            SourceRegistry::with_remote_hub(secrets.clone(), HashMap::new(), remote)
                .with_allow_loopback_http(true);

        // Case 1: composio:reddit fails -> tikhub-reddit succeeds
        let c_fail: Arc<dyn SourceAdapter> =
            StubAdapter::err("composio:reddit", "composio reddit auth expired");
        let t_ok: Arc<dyn SourceAdapter> =
            StubAdapter::ok("tikhub-reddit", "TikHub Thread", "Fallback thread body");
        reg.by_id.insert("composio:reddit".to_string(), c_fail);
        reg.by_id.insert("tikhub-reddit".to_string(), t_ok);

        let ok_res = reg
            .open_locator(
                "https://www.reddit.com/r/rust/comments/abc123/async_patterns/",
                None,
            )
            .await
            .unwrap();
        assert_eq!(ok_res.source, "tikhub-reddit");
        assert_eq!(ok_res.content, "Fallback thread body");

        // Case 2: composio:reddit fails, tikhub-reddit fails, HTTP fallback also fails -> upstream errors surfaced
        let c_fail2: Arc<dyn SourceAdapter> =
            StubAdapter::err("composio:reddit", "composio 401 unauthorized");
        let t_fail2: Arc<dyn SourceAdapter> =
            StubAdapter::err("tikhub-reddit", "tikhub rate limited");
        reg.by_id.insert("composio:reddit".to_string(), c_fail2);
        reg.by_id.insert("tikhub-reddit".to_string(), t_fail2);

        // Bind then drop listener to get a guaranteed closed loopback port (zero external network)
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let err = reg
            .open_locator(
                &format!(
                    "http://127.0.0.1:{}/reddit.com/r/rust/comments/abc123/async_patterns/",
                    closed_port
                ),
                None,
            )
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("composio:reddit: composio 401 unauthorized"),
            "missing composio error in: {}",
            msg
        );
        assert!(
            msg.contains("tikhub-reddit: tikhub rate limited"),
            "missing tikhub error in: {}",
            msg
        );
    }
}

#[cfg(test)]
mod runtime_tests {
    use super::*;
    use crate::secrets::SecretStore;
    use std::collections::HashMap;
    use tempfile::tempdir;

    #[test]
    fn provider_runtime_persists_quota_breaker_across_instances() {
        let dir = tempdir().unwrap();
        let first = SourceRegistry::new(SecretStore::new(), HashMap::new());
        first.set_cache_dir(dir.path().to_path_buf());
        let err = Err(anyhow!("Tavily HTTP 432 quota_exhausted"));
        first.runtime_record("tavily", None, std::time::Duration::from_millis(3), &err);
        assert_eq!(
            first.runtime_snapshot("tavily").state,
            crate::provider::BreakerState::Open
        );
        let second = SourceRegistry::new(SecretStore::new(), HashMap::new());
        second.set_cache_dir(dir.path().to_path_buf());
        assert_eq!(
            second.runtime_snapshot("tavily").state,
            crate::provider::BreakerState::Open
        );
        assert!(!second.admit("tavily", None));
        assert!(dir.path().join("provider_runtime.json").is_file());
    }

    #[test]
    fn runtime_metrics_dedupes_ids_and_reports_hop_deltas_with_worst_breaker() {
        let dir = tempdir().unwrap();
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let registry = SourceRegistry::new(SecretStore::new(), HashMap::new());
        registry.set_cache_dir(dir.path().to_path_buf());
        let file = dir.path().join("provider_runtime.json");
        let opened = now_ms.saturating_sub(1_000);
        SourceRegistry::update_file(&file, None, |map| {
            let mut a = ProviderRuntime::default();
            a.state = crate::provider::BreakerState::Open;
            a.opened_at_ms = Some(opened);
            a.accounting.attempts = 4;
            a.accounting.total_cost_usd = 2.5;
            map.insert("a".to_string(), a.clone());
            map.insert("future".to_string(), a);
        })
        .unwrap();
        registry.refresh_runtime_readonly();

        let baseline = registry.runtime_metric_baseline(&["a".to_string(), "a".to_string()]);
        assert_eq!(baseline.len(), 1);
        let repeated = ["a".to_string(), "a".to_string()];
        let (attempts, cost, state) = registry.runtime_metrics(&repeated);
        assert_eq!(attempts, 4);
        assert_eq!(cost, 2.5);
        assert_eq!(state, "open");

        SourceRegistry::update_file(&file, None, |map| {
            let a = map.get_mut("a").unwrap();
            a.state = crate::provider::BreakerState::HalfOpen;
            a.opened_at_ms = Some(opened);
            a.accounting.attempts = 5;
            a.accounting.total_cost_usd = 3.0;
            let mut b = ProviderRuntime::default();
            b.accounting.attempts = 2;
            b.accounting.total_cost_usd = 1.0;
            map.insert("b".to_string(), b);
        })
        .unwrap();
        registry.refresh_runtime_readonly();
        let ids = ["a".to_string(), "b".to_string(), "a".to_string()];
        let (attempts, cost, state) = registry.runtime_metrics_since(&baseline, &ids);
        assert_eq!(attempts, 3);
        assert_eq!(cost, 1.5);
        assert_eq!(state, "half_open");

        SourceRegistry::update_file(&file, None, |map| {
            let b = map.get_mut("b").unwrap();
            b.state = crate::provider::BreakerState::Open;
            b.opened_at_ms = Some(opened);
        })
        .unwrap();
        registry.refresh_runtime_readonly();
        let (_, _, state) = registry.runtime_metrics_since(&baseline, &ids);
        assert_eq!(state, "open");
    }

    #[test]
    fn shared_limit_ignores_late_success_and_allows_one_recovery_probe() {
        let dir = tempdir().unwrap();
        let registry = SourceRegistry::new(SecretStore::new(), HashMap::new());
        registry.set_cache_dir(dir.path().to_owned());
        let group = Some("@quota:shared");
        let elapsed = std::time::Duration::ZERO;
        registry.runtime_record("bridge:a", group, elapsed, &Err(anyhow!("HTTP 429")));
        registry.runtime_record("bridge:a", group, elapsed, &Ok(vec![]));
        assert!(!registry.admit("bridge:a", group));
        assert!(!registry.admit("bridge:b", group));
        assert!(registry.admit("bridge:c", Some("@quota:other")));
        let file = dir.path().join("provider_runtime.json");
        SourceRegistry::update_file(&file, None, |map| {
            for runtime in map.values_mut() { runtime.opened_at_ms = Some(1); }
        }).unwrap();
        assert!(registry.admit("bridge:a", group));
        assert!(!registry.admit("bridge:b", group));
        registry.runtime_record("bridge:a", group, elapsed, &Ok(vec![]));
        assert!(registry.admit("bridge:b", group));
    }

    #[test]
    fn runtime_load_rejects_corrupt_future_and_missing_opened_at() {
        let mut valid = serde_json::to_value(crate::provider::ProviderRuntime { state: crate::provider::BreakerState::Open, ..Default::default() }).unwrap();
        valid["opened_at_ms"] = serde_json::json!(999999999999999999u128);
        let future = serde_json::json!({"tavily": valid});
        let mut missing = future.clone();
        missing["tavily"].as_object_mut().unwrap().remove("opened_at_ms");
        let cases = [
            ("{not-json".to_string(), crate::provider::BreakerState::Closed),
            (serde_json::to_string(&future).unwrap(), crate::provider::BreakerState::Open),
            (serde_json::to_string(&missing).unwrap(), crate::provider::BreakerState::Open),
        ];
        for (raw, expected_state) in cases {
            let dir = tempdir().unwrap();
            std::fs::write(dir.path().join("provider_runtime.json"), raw).unwrap();
            let registry = SourceRegistry::new(SecretStore::new(), HashMap::new());
            registry.set_cache_dir(dir.path().to_path_buf());
            assert_eq!(registry.runtime_snapshot("tavily").state, expected_state);
        }
    }

    #[test]
    fn runtime_load_recovers_half_open_after_elapsed_cooldown() {
        let dir = tempdir().unwrap();
        let opened = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_millis().saturating_sub(60_000);
        let mut runtime = crate::provider::ProviderRuntime { state: crate::provider::BreakerState::Open, opened_at_ms: Some(opened), ..Default::default() };
        runtime.config.cooldown = std::time::Duration::from_secs(1);
        let raw = serde_json::json!({"tavily": serde_json::to_value(runtime).unwrap()});
        std::fs::write(dir.path().join("provider_runtime.json"), serde_json::to_vec(&raw).unwrap()).unwrap();
        let registry = SourceRegistry::new(SecretStore::new(), HashMap::new());
        registry.set_cache_dir(dir.path().to_path_buf());
        assert_eq!(registry.runtime_snapshot("tavily").state, crate::provider::BreakerState::Open);
        assert!(registry.admit("tavily", None));
        assert!(!registry.admit("tavily", None));
        assert_eq!(registry.runtime_snapshot("tavily").state, crate::provider::BreakerState::HalfOpen);
    }

    #[test]
    fn blocked_skip_info_classifies_quota_daily_timeout_half_open_and_group() {
        let dir = tempdir().unwrap();
        let registry = SourceRegistry::new(SecretStore::new(), HashMap::new());
        registry.set_cache_dir(dir.path().to_path_buf());
        let file = dir.path().join("provider_runtime.json");
        let now = 100_000u128;

        let mut quota = crate::provider::ProviderRuntime::default();
        quota.state = crate::provider::BreakerState::Open;
        quota.opened_at_ms = Some(90_000);
        quota.accounting.last_fault = "quota_exhausted".into();

        let mut daily = crate::provider::ProviderRuntime::default();
        daily.state = crate::provider::BreakerState::Open;
        daily.opened_at_ms = None;
        daily.accounting.last_fault = "daily_limited".into();

        let mut timeout = crate::provider::ProviderRuntime::default();
        timeout.state = crate::provider::BreakerState::Open;
        timeout.opened_at_ms = Some(95_000);
        timeout.accounting.last_fault = "timeout".into();

        let mut half = crate::provider::ProviderRuntime::default();
        half.state = crate::provider::BreakerState::HalfOpen;
        half.opened_at_ms = Some(85_000);
        half.accounting.last_fault = "upstream_error".into();

        let map = HashMap::from([
            ("tavily".to_string(), quota),
            ("hithink".to_string(), daily),
            ("exa".to_string(), timeout),
            ("@quota:pool".to_string(), half),
        ]);
        std::fs::write(&file, serde_json::to_vec(&map).unwrap()).unwrap();
        registry.refresh_runtime_readonly();

        let (m, k, _, rem) = registry.blocked_skip_info("tavily", None, now).unwrap();
        assert_eq!(m, "skipped:quota_exhausted");
        assert_eq!(k, "tavily");
        assert_eq!(rem, 21_590_000);

        let (m, k, _, rem) = registry.blocked_skip_info("hithink", None, now).unwrap();
        assert_eq!(m, "skipped:quota_exhausted");
        assert_eq!(k, "hithink");
        assert_eq!(rem, 0);

        let (m, k, _, rem) = registry.blocked_skip_info("exa", None, now).unwrap();
        assert_eq!(m, "skipped:breaker_open");
        assert_eq!(k, "exa");
        assert_eq!(rem, 25_000);

        let (m, k, _, rem) = registry
            .blocked_skip_info("bridge:a", Some("@quota:pool"), now)
            .unwrap();
        assert_eq!(m, "skipped:breaker_open");
        assert_eq!(k, "@quota:pool");
        assert_eq!(rem, 15_000);
    }

    #[test]
    fn runtime_metrics_since_reports_hop_deltas_and_worst_breaker_state() {
        let dir = tempdir().unwrap();
        let registry = SourceRegistry::new(SecretStore::new(), HashMap::new());
        registry.set_cache_dir(dir.path().to_path_buf());
        let file = dir.path().join("provider_runtime.json");

        let mut closed = crate::provider::ProviderRuntime::default();
        closed.accounting.attempts = 5;
        closed.accounting.total_cost_usd = 2.5;
        let mut open = crate::provider::ProviderRuntime {
            state: crate::provider::BreakerState::Open,
            ..Default::default()
        };
        open.accounting.attempts = 4;
        open.accounting.total_cost_usd = 1.0;
        let mut half = crate::provider::ProviderRuntime {
            state: crate::provider::BreakerState::HalfOpen,
            ..Default::default()
        };
        half.accounting.attempts = 2;
        half.accounting.total_cost_usd = 0.5;
        let map = HashMap::from([
            ("closed_src".to_string(), closed),
            ("open_src".to_string(), open),
            ("half_src".to_string(), half),
        ]);
        std::fs::write(&file, serde_json::to_vec(&map).unwrap()).unwrap();
        registry.refresh_runtime_readonly();

        let ids = vec![
            "closed_src".to_string(),
            "open_src".to_string(),
            "half_src".to_string(),
        ];
        let baseline = registry.runtime_metric_baseline(&ids);
        SourceRegistry::update_file(&file, None, |map| {
            let closed = map.get_mut("closed_src").unwrap();
            closed.accounting.attempts += 3;
            closed.accounting.total_cost_usd += 0.75;
            let open = map.get_mut("open_src").unwrap();
            open.accounting.attempts += 1;
            open.accounting.total_cost_usd += 0.25;
            let half = map.get_mut("half_src").unwrap();
            half.accounting.attempts += 2;
            half.accounting.total_cost_usd += 0.5;
        })
        .unwrap();
        registry.refresh_runtime_readonly();

        let (attempts, cost, state) = registry.runtime_metrics_since(&baseline, &ids);
        assert_eq!(attempts, 6);
        assert!((cost - 1.5).abs() < 1e-9);
        assert_eq!(state, "open");

        let half_ids = vec!["closed_src".to_string(), "half_src".to_string()];
        let (_, _, half_state) = registry.runtime_metrics_since(&baseline, &half_ids);
        assert_eq!(half_state, "half_open");
        assert_eq!(registry.runtime_metrics(&half_ids).2, "half_open");
        assert_eq!(registry.runtime_metrics(&["closed_src".to_string()]).2, "closed");
    }
}
