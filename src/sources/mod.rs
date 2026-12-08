pub mod academic;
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
use std::sync::{Arc, OnceLock};

#[async_trait]
pub trait SourceAdapter: Send + Sync {
    fn id(&self) -> &'static str;
    fn display_name(&self) -> &'static str;
    fn dialect_hint(&self) -> &'static str;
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
    health_map: HashMap<String, HealthStatus>,
    secrets: SecretStore,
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
        Self::build_with_obsidian(secrets, health_map, remote_hub, obs)
    }

    pub fn with_custom_obsidian(
        secrets: SecretStore,
        health_map: HashMap<String, HealthStatus>,
        remote_hub: RemoteHubClient,
        obsidian_adapter: obsidian_qmd::ObsidianQmdAdapter,
    ) -> Self {
        Self::build_with_obsidian(secrets, health_map, remote_hub, Arc::new(obsidian_adapter))
    }

    fn build_with_obsidian(
        secrets: SecretStore,
        health_map: HashMap<String, HealthStatus>,
        remote_hub: RemoteHubClient,
        obsidian_adapter: Arc<dyn SourceAdapter>,
    ) -> Self {
        let mut adapters: Vec<Arc<dyn SourceAdapter>> = vec![
            obsidian_adapter,
            Arc::new(linear::LinearAdapter::new(secrets.clone(), remote_hub)),
            Arc::new(github::GitHubAdapter::new(secrets.clone())),
            Arc::new(academic::AcademicAdapter::new()),
            Arc::new(packages::PackagesAdapter::new()),
            Arc::new(web_apis::TavilyAdapter::new(secrets.clone())),
            Arc::new(web_apis::BraveAdapter::new(secrets.clone())),
            Arc::new(web_apis::BochaAdapter::new(secrets.clone())),
            Arc::new(opencli::OpenCliAdapter::new()),
            Arc::new(opencli::AgentReachAdapter::new()),
            Arc::new(optional_local::SagAdapter::new(secrets.clone())),
            Arc::new(optional_local::HindsightAdapter::new()),
            Arc::new(mcporter::ExaAdapter::new()),
            Arc::new(mcporter::Context7Adapter::new()),
            Arc::new(mcporter::TikHubAdapter::xiaohongshu()),
            Arc::new(mcporter::TikHubAdapter::bilibili()),
            Arc::new(mcporter::TikHubAdapter::zhihu()),
            Arc::new(mcporter::TikHubAdapter::reddit()),
            Arc::new(mcporter::TikHubAdapter::twitter()),
            Arc::new(mcporter::TikHubAdapter::youtube()),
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
            health_map,
            secrets,
            http,
        }
    }

    pub fn descriptors(&self) -> Vec<SourceDescriptor> {
        self.adapters
            .iter()
            .map(|a| {
                let default_health = match a.id() {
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

    /// Resolves descriptors using cached `health.json` on the `0ms` hot path, and falls back to
    /// async `SecretStore` lookup (env -> `.env` -> SOPS) for newly-added keyed adapters when
    /// no cached `health.json` entry exists yet.
    pub async fn descriptors_resolved(&self) -> Vec<SourceDescriptor> {
        let mut descs = self.descriptors();
        for d in &mut descs {
            if self.health_map.contains_key(&d.id) {
                continue;
            }
            match d.id.as_str() {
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
        self.by_id.get(id).cloned()
    }

    /// Universal locator opener: dispatches structured vertical adapters FIRST
    /// (Obsidian, Linear, Packages, Academic 4D, GitHub) before falling back to generic HTTP/Exa.
    pub async fn open_locator(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let loc = locator.trim();
        if std::path::Path::new(loc).is_absolute()
            || loc.starts_with("obsidian://")
            || loc.ends_with(".md")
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
        if loc.contains("github.com/") {
            if let Some(gh) = self.get("github") {
                if let Ok(res) = gh.open(loc, line_range).await {
                    return Ok(res);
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
        if loc.starts_with("http://") || loc.starts_with("https://") {
            return self.open_http_or_exa(loc, line_range).await;
        }
        // Fallback: try obsidian relative path
        if let Some(obs) = self.get("obsidian_qmd") {
            return obs.open(loc, line_range).await;
        }
        Err(anyhow!("unsupported locator '{}'", locator))
    }

    async fn open_http_or_exa(
        &self,
        url: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        // Attempt direct HTTP fetch first (fast & zero extra quota)
        if let Ok(resp) = self.http.get(url).send().await {
            if resp.status().is_success() {
                let final_url = resp.url().to_string();
                let raw = resp.text().await.unwrap_or_default();
                let title = extract_html_title(&raw).unwrap_or_else(|| final_url.clone());
                let text = html_to_clean_text(&raw);
                if text.len() >= 180 {
                    let (sliced, actual_range, total_lines, depth) = slice_lines(&text, line_range, 160);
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
                        metadata: serde_json::Value::Null,
                        published_at: None,
                        updated_at: None,
                        observed_at: now_rfc3339(),
                    });
                }
            }
        }

        // Fallback to Exa web_fetch_exa via mcporter
        if let Some(exa) = self.get("exa") {
            return exa.open(url, line_range).await;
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
