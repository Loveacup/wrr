pub mod academic;
pub mod composio;
pub mod exa;
pub mod github;
pub mod linear;
pub mod mcporter;
pub mod model_search;
pub mod obsidian_qmd;
pub mod opencli;
pub mod optional_local;
pub mod packages;
pub mod web_apis;

use crate::decision::SourceDescriptor;
use crate::profile::{resolve_binary, resolved_mcporter_catalog_path};
use crate::remote::RemoteHubClient;
use crate::secrets::SecretStore;
use crate::types::{
    canonicalize_locator, now_rfc3339, EvidenceItem, EvidenceTier, HealthStatus, OpenResponse,
    ReadDepth,
};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use regex::Regex;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};

#[async_trait]
pub trait SourceAdapter: Send + Sync {
    fn id(&self) -> &str;
    fn display_name(&self) -> &str;
    fn dialect_hint(&self) -> &str;
    fn is_scout(&self) -> bool {
        false
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>>;

    async fn open(
        &self,
        _locator: &str,
        _line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        Err(anyhow!("source '{}' does not implement direct open()", self.id()))
    }
}

pub struct SourceRegistry {
    adapters: Vec<Arc<dyn SourceAdapter>>,
    by_id: HashMap<String, Arc<dyn SourceAdapter>>,
    dynamic_adapters: RwLock<Vec<Arc<dyn SourceAdapter>>>,
    health_map: HashMap<String, HealthStatus>,
    secrets: SecretStore,
    composio: Arc<composio::ComposioClient>,
    http: reqwest::Client,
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
        let obs = Arc::new(obsidian_qmd::ObsidianQmdAdapter::new(remote_hub.clone()));
        let composio = Arc::new(composio::ComposioClient::new(secrets.clone()));
        let exa_adapter = Arc::new(exa::ExaDirectAdapter::new(secrets.clone()));
        Self::build_with_components(secrets, health_map, remote_hub, obs, composio, exa_adapter)
    }

    pub fn with_custom_obsidian(
        secrets: SecretStore,
        health_map: HashMap<String, HealthStatus>,
        remote_hub: RemoteHubClient,
        obsidian_adapter: obsidian_qmd::ObsidianQmdAdapter,
    ) -> Self {
        let composio = Arc::new(composio::ComposioClient::new(secrets.clone()));
        let exa_adapter = Arc::new(exa::ExaDirectAdapter::new(secrets.clone()));
        Self::build_with_components(
            secrets,
            health_map,
            remote_hub,
            Arc::new(obsidian_adapter),
            composio,
            exa_adapter,
        )
    }

    pub fn with_composio_and_exa(
        secrets: SecretStore,
        health_map: HashMap<String, HealthStatus>,
        remote_hub: RemoteHubClient,
        composio: Arc<composio::ComposioClient>,
        exa_adapter: Arc<exa::ExaDirectAdapter>,
    ) -> Self {
        let obs = Arc::new(obsidian_qmd::ObsidianQmdAdapter::new(remote_hub.clone()));
        Self::build_with_components(secrets, health_map, remote_hub, obs, composio, exa_adapter)
    }

    fn build_with_components(
        secrets: SecretStore,
        health_map: HashMap<String, HealthStatus>,
        remote_hub: RemoteHubClient,
        obsidian_adapter: Arc<dyn SourceAdapter>,
        composio: Arc<composio::ComposioClient>,
        exa_adapter: Arc<dyn SourceAdapter>,
    ) -> Self {
        // Place paid primary Exa Direct REST early so bounded scorer slices never drop it.
        // Note: composio:firecrawl is STRICTLY excluded from search adapters (open() Stage 3 only).
        let mut adapters: Vec<Arc<dyn SourceAdapter>> = vec![
            exa_adapter,
            obsidian_adapter,
            Arc::new(web_apis::TavilyAdapter::new(secrets.clone())),
            Arc::new(web_apis::BraveAdapter::new(secrets.clone())),
            Arc::new(composio::ComposioYouSearchAdapter::new(composio.clone())),
            Arc::new(linear::LinearAdapter::new(secrets.clone(), remote_hub)),
            Arc::new(github::GitHubAdapter::new(secrets.clone())),
            Arc::new(academic::AcademicAdapter::new()),
            Arc::new(packages::PackagesAdapter::new()),
            Arc::new(web_apis::BochaAdapter::new(secrets.clone())),
            Arc::new(composio::ComposioRedditAdapter::new(composio.clone())),
            Arc::new(composio::ComposioYouTubeAdapter::new(composio.clone())),
            Arc::new(composio::ComposioKaggleAdapter::new(composio.clone())),
            Arc::new(composio::ComposioTwitterAdapter::new(composio.clone())),
            Arc::new(mcporter::Context7Adapter::new()),
            Arc::new(mcporter::TikHubAdapter::xiaohongshu()),
            Arc::new(mcporter::TikHubAdapter::bilibili()),
            Arc::new(mcporter::TikHubAdapter::zhihu()),
            Arc::new(mcporter::TikHubAdapter::reddit()),
            Arc::new(mcporter::TikHubAdapter::twitter()),
            Arc::new(mcporter::TikHubAdapter::youtube()),
            Arc::new(opencli::OpenCliAdapter::new()),
            Arc::new(opencli::AgentReachAdapter::new()),
            Arc::new(optional_local::SagAdapter::new(secrets.clone())),
            Arc::new(optional_local::HindsightAdapter::new()),
            Arc::new(model_search::GeminiSearchScout::new(secrets.clone())),
            Arc::new(model_search::GptSearchScout::new(secrets.clone())),
            Arc::new(model_search::DeepSeekScout::new(secrets.clone())),
            Arc::new(model_search::GrokScout::new(secrets.clone())),
        ];

        // Keep stable order
        let mut by_id = HashMap::new();
        for a in &adapters {
            by_id.insert(a.id().to_string(), a.clone());
        }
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
            dynamic_adapters: RwLock::new(initial_dynamic),
            health_map,
            secrets,
            composio,
            http,
        }
    }

    pub fn set_cache_dir(&self, dir: PathBuf) {
        self.composio.set_cache_dir(dir);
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
            .map(|a| {
                let default_health = match a.id() {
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
        let composio_snap = if self.secrets.get_composio_api_key().await.is_some() {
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
                _ => {}
            }
        }
        descs
    }

    pub fn get(&self, id: &str) -> Option<Arc<dyn SourceAdapter>> {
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

    /// Universal locator opener: dispatches structured vertical adapters FIRST
    /// (Obsidian, Linear, Packages, GitHub, Academic 4D, Composio Reddit / TikHub Reddit)
    /// before falling back to the 3-stage HTTP -> Exa `/contents` -> Composio Firecrawl waterfall.
    pub async fn open_locator(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let loc = locator.trim();
        let is_http_url = loc.starts_with("http://") || loc.starts_with("https://");
        if !is_http_url
            && (std::path::Path::new(loc).is_absolute()
                || loc.starts_with("obsidian://")
                || loc.ends_with(".md"))
        {
            if let Some(obs) = self.get("obsidian_qmd") {
                return obs.open(loc, line_range).await;
            }
        }
        if linear::LinearAdapter::is_linear_locator(loc) {
            if let Some(lin) = self.get("linear") {
                return lin.open(loc, line_range).await;
            }
        }
        if packages::PackagesAdapter::is_package_locator(loc) {
            if let Some(pkg) = self.get("packages") {
                return pkg.open(loc, line_range).await;
            }
        }
        let mut upstream_errors: Vec<String> = Vec::new();
        if loc.contains("github.com/") || loc.contains("raw.githubusercontent.com/") {
            if let Some(gh) = self.get("github") {
                match gh.open(loc, line_range).await {
                    Ok(res) => return Ok(res),
                    Err(e) => upstream_errors.push(format!("github: {}", e)),
                }
            }
        }
        if academic::AcademicAdapter::is_academic_locator(loc) {
            if let Some(ac) = self.get("academic") {
                if let Ok(res) = ac.open(loc, line_range).await {
                    return Ok(res);
                }
            }
        }
        if composio::ComposioRedditAdapter::is_reddit_post_locator(loc) {
            if let Some(reddit) = self.get("composio:reddit") {
                match reddit.open(loc, line_range).await {
                    Ok(res) => return Ok(res),
                    Err(e) => upstream_errors.push(format!("composio:reddit: {}", e)),
                }
            }
            if let Some(tikhub_reddit) = self.get("tikhub-reddit") {
                match tikhub_reddit.open(loc, line_range).await {
                    Ok(res) => return Ok(res),
                    Err(e) => upstream_errors.push(format!("tikhub-reddit: {}", e)),
                }
            }
        }
        if is_http_url {
            return match self.open_http_or_exa(loc, line_range).await {
                Ok(res) => Ok(res),
                Err(http_err) => {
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
        if !upstream_errors.is_empty() {
            return Err(anyhow!(
                "failed to open '{}'; upstream errors: {}",
                locator,
                upstream_errors.join(" | ")
            ));
        }
        // Fallback: try obsidian relative path
        if let Some(obs) = self.get("obsidian_qmd") {
            return obs.open(loc, line_range).await;
        }
        Err(anyhow!("unsupported locator '{}'", locator))
    }

    /// 3-stage web page reader waterfall:
    ///   - Stage 1: direct HTTP fetch (plain-text/Markdown returned untouched whenever non-empty;
    ///     HTML immediate success if cleaned text >= 240 chars, keep fallback if >= 180 chars)
    ///   - Stage 2: paid `exa` `/contents` (`ExaDirectAdapter::open()`)
    ///   - Stage 3: `composio:firecrawl` (`FIRECRAWL_SCRAPE`) ONLY when active on Composio AND
    ///     Stages 1 & 2 failed or yielded insufficient content (< 180 chars)
    async fn open_http_or_exa(
        &self,
        url: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let mut http_fallback: Option<OpenResponse> = None;

        // Stage 1: Direct HTTP fetch (fast & zero extra quota)
        if let Ok(resp) = self.http.get(url).send().await {
            if resp.status().is_success() {
                let final_url = resp.url().to_string();
                let content_type_header = resp
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let mime = content_type_header
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let raw = resp.text().await.unwrap_or_default();

                if is_plain_text_or_markdown_response(&mime, url, &final_url, &raw) {
                    let text = raw.replace("\r\n", "\n");
                    if !text.trim().is_empty() {
                        let title = extract_markdown_heading_title(&text)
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
                        });
                    }
                } else {
                    let title = extract_html_title(&raw).unwrap_or_else(|| final_url.clone());
                    let text = html_to_clean_text(&raw);
                    if text.len() >= 180 {
                        let (sliced, actual_range, total_lines, depth) =
                            slice_lines(&text, line_range, 160);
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
                            metadata: serde_json::Value::Null,
                            published_at: None,
                            updated_at: None,
                            observed_at: now_rfc3339(),
                        };
                        if text.len() >= 240 {
                            return Ok(opened);
                        }
                        http_fallback = Some(opened);
                    }
                }
            }
        }

        // Stage 2: Paid Exa `/contents` (`ExaDirectAdapter::open()`)
        let mut exa_fallback: Option<OpenResponse> = None;
        if let Some(exa) = self.get("exa") {
            if let Ok(exa_resp) = exa.open(url, line_range).await {
                if exa_resp.content.trim().len() >= 180 {
                    return Ok(exa_resp);
                }
                if !exa_resp.content.trim().is_empty() {
                    exa_fallback = Some(exa_resp);
                }
            }
        }

        // If Stage 1 already met the >= 180 char threshold, return it without burning Firecrawl credits.
        if let Some(fb) = http_fallback {
            return Ok(fb);
        }

        // Stage 3: `composio:firecrawl` (`FIRECRAWL_SCRAPE`) ONLY when active on Composio AND
        // Stages 1 & 2 failed or yielded insufficient content (< 180 chars).
        if let Ok(fc_resp) = self.composio.firecrawl_scrape(url, line_range).await {
            if !fc_resp.content.trim().is_empty() {
                return Ok(fc_resp);
            }
        }

        if let Some(fb) = exa_fallback {
            return Ok(fb);
        }
        Err(anyhow!("failed to fetch primary document at {}", url))
    }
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

pub fn extract_html_title(html: &str) -> Option<String> {
    static RE_TITLE: OnceLock<Regex> = OnceLock::new();
    let re = RE_TITLE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
    re.captures(html)
        .and_then(|c| c.get(1))
        .map(|m| collapse_ws(m.as_str()))
        .filter(|s| !s.is_empty())
}

fn looks_like_html_document(raw: &str) -> bool {
    let trimmed = raw.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let prefix: String = trimmed
        .chars()
        .take(32)
        .collect::<String>()
        .to_ascii_lowercase();
    prefix.starts_with("<!doctype html") || prefix.starts_with("<html")
}

fn has_plain_text_url_extension(url: &str) -> bool {
    const PLAIN_EXTS: &[&str] = &[
        ".md",
        ".markdown",
        ".txt",
        ".rst",
        ".toml",
        ".yaml",
        ".yml",
        ".json",
        ".rs",
        ".py",
        ".sh",
        ".patch",
    ];
    let path = url::Url::parse(url)
        .map(|u| u.path().to_ascii_lowercase())
        .unwrap_or_else(|_| {
            url.split(['?', '#'])
                .next()
                .unwrap_or("")
                .to_ascii_lowercase()
        });
    PLAIN_EXTS.iter().any(|ext| path.ends_with(ext))
}

fn is_plain_text_or_markdown_response(
    mime: &str,
    requested_url: &str,
    final_url: &str,
    raw: &str,
) -> bool {
    if looks_like_html_document(raw) {
        return false;
    }
    let is_plain_mime = matches!(mime, "text/plain" | "text/markdown" | "text/x-markdown");
    is_plain_mime
        || has_plain_text_url_extension(final_url)
        || has_plain_text_url_extension(requested_url)
}

fn extract_markdown_heading_title(text: &str) -> Option<String> {
    let mut in_fence = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            if let Some(rest) = trimmed.strip_prefix("# ") {
                let title = rest.trim();
                if !title.is_empty() {
                    return Some(title.to_string());
                }
            }
        }
    }
    None
}

pub fn html_to_clean_text(html: &str) -> String {
    static RE_SCRIPT: OnceLock<Regex> = OnceLock::new();
    static RE_STYLE: OnceLock<Regex> = OnceLock::new();
    static RE_BLOCK: OnceLock<Regex> = OnceLock::new();
    static RE_TAG: OnceLock<Regex> = OnceLock::new();

    let re_script = RE_SCRIPT.get_or_init(|| Regex::new(r"(?is)<script[^>]*>.*?</script>").unwrap());
    let re_style = RE_STYLE.get_or_init(|| Regex::new(r"(?is)<style[^>]*>.*?</style>").unwrap());
    let re_block = RE_BLOCK.get_or_init(|| Regex::new(r"(?i)</?(p|div|br|li|h[1-6]|tr|section|article|pre|blockquote)[^>]*>").unwrap());
    let re_tag = RE_TAG.get_or_init(|| Regex::new(r"(?s)<[^>]+>").unwrap());

    let no_script = re_script.replace_all(html, " ");
    let no_style = re_style.replace_all(&no_script, " ");
    let with_breaks = re_block.replace_all(&no_style, "\n");
    let stripped = re_tag.replace_all(&with_breaks, " ");
    let decoded = stripped
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ");

    decoded
        .lines()
        .map(collapse_ws)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Scans full raw text (prior to line-window truncation) for `https://github.com/<owner>/<repo>`
/// and external `https://...` URLs so follow-up hops can discover linked repos/URLs even if
/// they appear past line 80 of an Obsidian note or Linear issue.
pub fn extract_outbound_leads(raw: &str, self_locator: Option<&str>) -> Vec<String> {
    static RE_URL: OnceLock<Regex> = OnceLock::new();
    static RE_GH_REPO: OnceLock<Regex> = OnceLock::new();
    let re_url = RE_URL.get_or_init(|| Regex::new(r#"https?://[^\s\)\]>'"`,;]+"#).unwrap());
    let re_gh = RE_GH_REPO
        .get_or_init(|| Regex::new(r"(?i)^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)").unwrap());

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
        let mut reg = SourceRegistry::with_remote_hub(secrets.clone(), HashMap::new(), remote);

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
