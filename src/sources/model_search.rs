use super::opencli::parse_first_json_value;
use super::SourceAdapter;
use crate::decision::heuristic_judge::HeuristicJudge;
use crate::profile::{
    resolve_binary, resolved_deepseek_anthropic_url, resolved_grok_allow_opencli_fallback,
    resolved_grok_prefer_opencli, resolved_grok_relay_model, resolved_grok_relay_urls,
    DEFAULT_DEEPSEEK_ANTHROPIC_URL,
};
use crate::secrets::{sanitize_child_env, SecretStore};
use crate::types::{canonicalize_locator, EvidenceItem, EvidenceTier, ReadDepth};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use tokio::process::Command;

/// Extract the provider-reported model from model-search evidence metadata.
pub fn model_from_metadata(metadata: &serde_json::Map<String, Value>) -> String {
    let model = metadata
        .get("actual_model")
        .and_then(Value::as_str)
        .or_else(|| metadata.get("model").and_then(Value::as_str))
        .map(str::trim)
        .filter(|model| !model.is_empty() && !model.eq_ignore_ascii_case("unknown"));
    model.unwrap_or("unknown").to_string()
}

pub const GEMINI_GROUNDING_MODEL: &str = "gemini-3.5-flash-lite";
pub const GPT_WEB_SEARCH_MODEL: &str = "gpt-5.4-mini";
pub const DEEPSEEK_SEARCH_MODEL: &str = "deepseek-chat";
pub const DEFAULT_XAI_RESPONSES_URL: &str = "https://api.x.ai/v1/responses";
pub const XAI_GROK_MODEL: &str = "grok-3-mini";
pub const GROK_RELAY_TIMEOUT_SECS: u64 = 8;

/// HARDCODED ECHO-CHAMBER DEFENSE:
/// Every item returned by a model-search scout MUST pass through this constructor (or
/// `build_grounded_scout_lead_item`), which unconditionally pins `tier = EvidenceTier::ScoutLead`
/// (`0` independent evidence votes) and surfaces extracted raw URLs in `extracted_leads` for
/// primary original readback.
pub fn build_scout_lead_item(
    source_id: &str,
    model: &str,
    query: &str,
    synthesis_text: &str,
    raw_citation_urls: Vec<String>,
    live_web_citations: bool,
) -> EvidenceItem {
    let mut leads = Vec::new();
    let mut seen_keys = HashSet::new();
    for u in raw_citation_urls {
        let trimmed = u.trim().to_string();
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            let ck = canonicalize_locator(&trimmed);
            if seen_keys.insert(ck) {
                leads.push(trimmed);
            }
        }
    }
    for u in HeuristicJudge::extract_urls(synthesis_text) {
        let ck = canonicalize_locator(&u);
        if seen_keys.insert(ck) {
            leads.push(u);
        }
    }

    let locator = format!("scout://{}/{}", source_id, model);
    let mut item = EvidenceItem::new(
        source_id,
        locator,
        format!("[ScoutLead / 0 votes] {} ({}) for: {}", source_id, model, query),
        synthesis_text.chars().take(600).collect::<String>(),
        EvidenceTier::ScoutLead,
        ReadDepth::SnippetOnly,
    );
    item.extracted_leads = leads;
    item.metadata = json!({
        "model": model,
        "live_web_citations": live_web_citations,
        "independent_evidence_votes": 0,
        "echo_chamber_guard": "scout_lead_only_fetch_primary_urls"
    });
    item
}

/// Builds a grounded per-URL `ScoutLead` record (unconditionally `tier = EvidenceTier::ScoutLead`,
/// `0` independent evidence votes) preserving the discovered URL & title while attaching synthesis context.
pub fn build_grounded_scout_lead_item(
    source_id: &str,
    model: &str,
    url: &str,
    title: &str,
    synthesis_context: &str,
    search_tool: &str,
) -> EvidenceItem {
    let clean_url = url.trim().to_string();
    let clean_title = if title.trim().is_empty() {
        clean_url.clone()
    } else {
        title.trim().to_string()
    };
    let snippet: String = if synthesis_context.trim().is_empty() {
        clean_title.chars().take(600).collect()
    } else {
        synthesis_context.chars().take(600).collect()
    };
    let mut item = EvidenceItem::new(
        source_id,
        &clean_url,
        format!("[ScoutLead / 0 votes] {}", clean_title),
        snippet,
        EvidenceTier::ScoutLead,
        ReadDepth::SnippetOnly,
    );
    item.extracted_leads = vec![clean_url];
    item.metadata = json!({
        "model": model,
        "search_tool": search_tool,
        "live_web_citations": true,
        "independent_evidence_votes": 0,
        "echo_chamber_guard": "scout_lead_only_fetch_primary_urls"
    });
    item
}

pub struct GeminiSearchScout {
    secrets: SecretStore,
    client: reqwest::Client,
    no_redirect: reqwest::Client,
}

impl GeminiSearchScout {
    pub fn new(secrets: SecretStore) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(25))
            .build()
            .unwrap_or_default();
        let no_redirect = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(6))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        Self {
            secrets,
            client,
            no_redirect,
        }
    }

    async fn resolve_grounding_redirect(&self, uri: &str) -> String {
        if !uri.contains("vertexaisearch.cloud.google.com/grounding-api-redirect/") {
            return uri.to_string();
        }
        if let Ok(resp) = self.no_redirect.head(uri).send().await {
            if let Some(loc) = resp.headers().get(reqwest::header::LOCATION) {
                if let Ok(s) = loc.to_str() {
                    if s.starts_with("http://") || s.starts_with("https://") {
                        return s.to_string();
                    }
                }
            }
        }
        if let Ok(resp) = self.no_redirect.get(uri).send().await {
            if let Some(loc) = resp.headers().get(reqwest::header::LOCATION) {
                if let Ok(s) = loc.to_str() {
                    if s.starts_with("http://") || s.starts_with("https://") {
                        return s.to_string();
                    }
                }
            }
        }
        uri.to_string()
    }
}

#[async_trait]
impl SourceAdapter for GeminiSearchScout {
    fn id(&self) -> &str {
        "model_search:gemini"
    }

    fn display_name(&self) -> &str {
        "Gemini Google Search Grounding (ScoutLead)"
    }

    fn dialect_hint(&self) -> &str {
        "Live Google Search grounding scout via gemini-3.5-flash-lite; returns synthesis (0 evidence votes) plus raw groundingChunks URLs to fetch as primary originals."
    }

    fn is_scout(&self) -> bool {
        true
    }

    async fn search(&self, query: &str, _max_results: usize) -> Result<Vec<EvidenceItem>> {
        let api_key = self.secrets.get_google_api_key().await?;
        let url = format!(
            "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
            GEMINI_GROUNDING_MODEL
        );
        let payload = json!({
            "contents": [{
                "parts": [{
                    "text": format!("Search the web for authoritative primary sources about: {}. Summarize concisely and cite specific primary pages.", query)
                }]
            }],
            "tools": [{"google_search": {}}]
        });
        let resp = self
            .client
            .post(&url)
            .header("x-goog-api-key", api_key)
            .header("Content-Type", "application/json")
            .json(&payload)
            .send()
            .await
            .context("Gemini grounding request failed")?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            if matches!(status, 402 | 432) {
                return Err(anyhow!("Gemini grounding HTTP {} quota_exhausted", status));
            }
            return Err(anyhow!("Gemini grounding HTTP {}", status));
        }
        let body: Value = resp.json().await?;
        let cand = body
            .pointer("/candidates/0")
            .ok_or_else(|| anyhow!("no candidates in Gemini grounding response"))?;
        let text = cand
            .pointer("/content/parts/0/text")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let raw_uris: Vec<String> = cand
            .pointer("/groundingMetadata/groundingChunks")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|c| c.pointer("/web/uri").and_then(|u| u.as_str()).map(String::from))
                    .take(6)
                    .collect()
            })
            .unwrap_or_default();

        // Resolve Google grounding redirect URLs concurrently so primary fetcher sees real canonical URLs!
        let resolved_urls = futures::future::join_all(
            raw_uris.iter().map(|u| self.resolve_grounding_redirect(u)),
        )
        .await;

        Ok(vec![build_scout_lead_item(
            self.id(),
            GEMINI_GROUNDING_MODEL,
            query,
            text,
            resolved_urls,
            true,
        )])
    }
}

pub struct GptSearchScout {
    secrets: SecretStore,
    client: reqwest::Client,
}

impl GptSearchScout {
    pub fn new(secrets: SecretStore) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .unwrap_or_default();
        Self { secrets, client }
    }
}

#[async_trait]
impl SourceAdapter for GptSearchScout {
    fn id(&self) -> &str {
        "model_search:gpt"
    }

    fn display_name(&self) -> &str {
        "GPT Responses Web Search (oaipro, ScoutLead)"
    }

    fn dialect_hint(&self) -> &str {
        "Live OpenAI Responses web_search scout via oaipro gpt-5.4-mini; returns synthesis (0 evidence votes) plus raw url_citation links to fetch as primary originals."
    }

    fn is_scout(&self) -> bool {
        true
    }

    async fn search(&self, query: &str, _max_results: usize) -> Result<Vec<EvidenceItem>> {
        let api_key = self
            .secrets
            .get_oaipro_api_key()
            .await
            .ok_or_else(|| anyhow!("missing OAIPRO_API_KEY"))?;
        let payload = json!({
            "model": GPT_WEB_SEARCH_MODEL,
            "tools": [{"type": "web_search"}],
            "input": format!("Search live web primary sources for: {}. Summarize key facts concisely and include citations.", query)
        });
        let resp = self
            .client
            .post("https://api.oaipro.com/v1/responses")
            .header("Authorization", format!("Bearer {}", api_key))
            .header("Content-Type", "application/json")
            .json(&payload)
            .send()
            .await
            .context("GPT web_search request failed")?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            if matches!(status, 402 | 432) {
                return Err(anyhow!("GPT web_search HTTP {} quota_exhausted", status));
            }
            return Err(anyhow!("GPT web_search HTTP {}", status));
        }
        let body: Value = resp.json().await?;
        let mut text_parts = Vec::new();
        let mut citation_urls = Vec::new();
        if let Some(outputs) = body.get("output").and_then(|v| v.as_array()) {
            for o in outputs {
                if o.get("type").and_then(|v| v.as_str()) == Some("message") {
                    if let Some(contents) = o.get("content").and_then(|v| v.as_array()) {
                        for c in contents {
                            if let Some(t) = c.get("text").and_then(|v| v.as_str()) {
                                text_parts.push(t.to_string());
                            }
                            if let Some(anns) = c.get("annotations").and_then(|v| v.as_array()) {
                                for a in anns {
                                    if a.get("type").and_then(|v| v.as_str()) == Some("url_citation") {
                                        if let Some(u) = a.get("url").and_then(|v| v.as_str()) {
                                            citation_urls.push(u.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let synthesis = text_parts.join("\n");
        Ok(vec![build_scout_lead_item(
            self.id(),
            GPT_WEB_SEARCH_MODEL,
            query,
            &synthesis,
            citation_urls,
            true,
        )])
    }
}

pub struct DeepSeekScout {
    secrets: SecretStore,
    client: reqwest::Client,
    anthropic_url: String,
    fallback_chat_url: Option<String>,
}

impl DeepSeekScout {
    pub fn new(secrets: SecretStore) -> Self {
        let anthropic_url = resolved_deepseek_anthropic_url();
        let fallback_chat_url = derive_custom_deepseek_fallback(&anthropic_url);
        Self::with_endpoints(secrets, anthropic_url, fallback_chat_url)
    }

    pub fn with_endpoints(
        secrets: SecretStore,
        anthropic_url: impl Into<String>,
        fallback_chat_url: Option<String>,
    ) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .unwrap_or_default();
        Self {
            secrets,
            client,
            anthropic_url: anthropic_url.into().trim_end_matches('/').to_string(),
            fallback_chat_url,
        }
    }

    fn is_official_endpoint(&self) -> bool {
        let low = self.anthropic_url.to_ascii_lowercase();
        low == DEFAULT_DEEPSEEK_ANTHROPIC_URL
            || low.starts_with("https://api.deepseek.com/")
    }

    /// Parses DeepSeek Anthropic-compatible Messages API responses containing
    /// `web_search_tool_result` -> `web_search_result` blocks and `text` blocks.
    /// Never stores `encrypted_content`, deduplicates URLs canonically, and pins EVERY
    /// output item strictly to `EvidenceTier::ScoutLead` (`0` independent evidence votes).
    pub fn parse_anthropic_response(
        query: &str,
        model: &str,
        body: &Value,
        max_results: usize,
    ) -> Vec<EvidenceItem> {
        let mut text_blocks: Vec<String> = Vec::new();
        let mut grounded_pairs: Vec<(String, String)> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();

        if let Some(content_arr) = body.get("content").and_then(|v| v.as_array()) {
            for block in content_arr {
                let btype = block.get("type").and_then(|v| v.as_str()).unwrap_or("");
                match btype {
                    "text" => {
                        if let Some(t) = block.get("text").and_then(|v| v.as_str()) {
                            let trimmed = t.trim();
                            if !trimmed.is_empty() {
                                text_blocks.push(trimmed.to_string());
                            }
                        }
                    }
                    "web_search_tool_result" => {
                        if let Some(results) = block.get("content").and_then(|v| v.as_array()) {
                            for res in results {
                                if res.get("type").and_then(|v| v.as_str())
                                    != Some("web_search_result")
                                {
                                    continue;
                                }
                                let Some(url) = res
                                    .get("url")
                                    .and_then(|v| v.as_str())
                                    .map(str::trim)
                                    .filter(|u| {
                                        u.starts_with("http://") || u.starts_with("https://")
                                    })
                                else {
                                    continue;
                                };
                                let title = res
                                    .get("title")
                                    .and_then(|v| v.as_str())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or(url);
                                let ck = canonicalize_locator(url);
                                if seen_keys.insert(ck) {
                                    grounded_pairs.push((title.to_string(), url.to_string()));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        let synthesis = text_blocks.join("\n\n");
        let mut extra_inline_urls: Vec<String> = Vec::new();
        for u in HeuristicJudge::extract_urls(&synthesis) {
            if u.starts_with("https://") || u.starts_with("http://") {
                let ck = canonicalize_locator(&u);
                if seen_keys.insert(ck) {
                    extra_inline_urls.push(u);
                }
            }
        }

        let cap = max_results.clamp(1, 10);
        let mut items = Vec::new();
        for (title, url) in grounded_pairs.into_iter().take(cap) {
            items.push(build_grounded_scout_lead_item(
                "model_search:deepseek",
                model,
                &url,
                &title,
                &synthesis,
                "deepseek_web_search",
            ));
        }

        if items.is_empty() {
            items.push(build_scout_lead_item(
                "model_search:deepseek",
                model,
                query,
                &synthesis,
                extra_inline_urls,
                true,
            ));
        } else if !extra_inline_urls.is_empty() {
            for u in extra_inline_urls {
                if items.len() < cap {
                    items.push(build_grounded_scout_lead_item(
                        "model_search:deepseek",
                        model,
                        &u,
                        &u,
                        &synthesis,
                        "deepseek_web_search",
                    ));
                } else if !items[0].extracted_leads.contains(&u) {
                    items[0].extracted_leads.push(u);
                }
            }
        }

        items
    }
}

fn derive_custom_deepseek_fallback(anthropic_url: &str) -> Option<String> {
    let trimmed = anthropic_url.trim().trim_end_matches('/');
    if trimmed.to_ascii_lowercase().starts_with("https://api.deepseek.com/") {
        return None;
    }
    if let Some(prefix) = trimmed.strip_suffix("/anthropic/v1/messages") {
        return Some(format!("{}/v1/chat/completions", prefix.trim_end_matches('/')));
    }
    if let Ok(parsed) = url::Url::parse(trimmed) {
        if let Some(host) = parsed.host_str() {
            let port = parsed
                .port()
                .map(|p| format!(":{}", p))
                .unwrap_or_default();
            return Some(format!(
                "{}://{}{}/v1/chat/completions",
                parsed.scheme(),
                host,
                port
            ));
        }
    }
    None
}

#[async_trait]
impl SourceAdapter for DeepSeekScout {
    fn id(&self) -> &str {
        "model_search:deepseek"
    }

    fn display_name(&self) -> &str {
        "DeepSeek Native Web Search (deepseek_web_search, ScoutLead)"
    }

    fn dialect_hint(&self) -> &str {
        "Official DeepSeek Anthropic Messages endpoint with deepseek_web_search native server tool; returns synthesis (0 evidence votes) plus grounded web_search_result URLs to fetch as primary originals."
    }

    fn is_scout(&self) -> bool {
        true
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let api_key = self
            .secrets
            .get_deepseek_api_key()
            .await
            .ok_or_else(|| anyhow!("missing_config: DEEPSEEK_API_KEY not configured"))?;
        let prompt = format!(
            "Search the web for authoritative primary sources about: {}. Summarize concisely and cite primary URLs.",
            query
        );
        let payload = json!({
            "model": DEEPSEEK_SEARCH_MODEL,
            "max_tokens": 1024,
            "tools": [{"type": "deepseek_web_search", "name": "deepseek_web_search"}],
            "messages": [{"role": "user", "content": prompt}]
        });
        let resp = self
            .client
            .post(&self.anthropic_url)
            .header("x-api-key", &api_key)
            .header("anthropic-version", "2023-06-01")
            .header("content-type", "application/json")
            .json(&payload)
            .send()
            .await
            .context("DeepSeek native web search request failed")?;

        if resp.status().as_u16() == 404 && !self.is_official_endpoint() {
            if let Some(ref chat_url) = self.fallback_chat_url {
                let fb_payload = json!({
                    "model": DEEPSEEK_SEARCH_MODEL,
                    "messages": [{"role": "user", "content": prompt}],
                    "max_tokens": 512
                });
                let fb_resp = self
                    .client
                    .post(chat_url)
                    .header("Authorization", format!("Bearer {}", api_key))
                    .header("Content-Type", "application/json")
                    .json(&fb_payload)
                    .send()
                    .await
                    .context("DeepSeek custom fallback chat/completions failed")?;
                if !fb_resp.status().is_success() {
                    let status = fb_resp.status().as_u16();
                    if matches!(status, 402 | 432) {
                        return Err(anyhow!("DeepSeek fallback HTTP {} quota_exhausted", status));
                    }
                    return Err(anyhow!("DeepSeek fallback HTTP {}", status));
                }
                let body: Value = fb_resp.json().await?;
                let text = body
                    .pointer("/choices/0/message/content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                return Ok(vec![build_scout_lead_item(
                    self.id(),
                    DEEPSEEK_SEARCH_MODEL,
                    query,
                    text,
                    Vec::new(),
                    false,
                )]);
            }
        }

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            if matches!(status, 402 | 432) {
                return Err(anyhow!("DeepSeek HTTP {} quota_exhausted", status));
            }
            return Err(anyhow!("DeepSeek HTTP {}", status));
        }
        let body: Value = resp
            .json()
            .await
            .context("invalid JSON from DeepSeek Anthropic Messages API")?;
        Ok(Self::parse_anthropic_response(
            query,
            DEEPSEEK_SEARCH_MODEL,
            &body,
            max_results,
        ))
    }
}

#[derive(Debug, Clone)]
pub struct GrokConfig {
    pub xai_responses_url: String,
    pub relay_urls: Vec<String>,
    pub relay_model: String,
    pub prefer_opencli: bool,
    pub allow_opencli_fallback: bool,
    pub opencli_bin: Option<String>,
}

impl GrokConfig {
    pub fn from_env_and_profile() -> Self {
        Self {
            xai_responses_url: DEFAULT_XAI_RESPONSES_URL.to_string(),
            relay_urls: resolved_grok_relay_urls(),
            relay_model: resolved_grok_relay_model(),
            prefer_opencli: resolved_grok_prefer_opencli(),
            allow_opencli_fallback: resolved_grok_allow_opencli_fallback(),
            opencli_bin: resolve_binary("opencli").map(|p| p.to_string_lossy().to_string()),
        }
    }
}

/// Parses `opencli grok status -f json` output and returns `true` ONLY when
/// `"Status": "Connected"` AND `"Login": "Yes"` are reported.
pub fn parse_opencli_grok_status(stdout: &str) -> bool {
    let Ok(val) = parse_first_json_value(stdout) else {
        return false;
    };
    check_grok_status_value(&val)
}

fn check_grok_status_value(val: &Value) -> bool {
    match val {
        Value::Object(map) => {
            let status_ok = map
                .get("Status")
                .or_else(|| map.get("status"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().eq_ignore_ascii_case("connected"))
                .unwrap_or(false);
            let login_ok = map
                .get("Login")
                .or_else(|| map.get("login"))
                .map(|v| {
                    v.as_bool() == Some(true)
                        || v.as_str()
                            .map(|s| s.trim().eq_ignore_ascii_case("yes"))
                            .unwrap_or(false)
                })
                .unwrap_or(false);
            if status_ok && login_ok {
                return true;
            }
            if let Some(data) = map.get("data") {
                return check_grok_status_value(data);
            }
            false
        }
        Value::Array(arr) => arr.iter().any(check_grok_status_value),
        _ => false,
    }
}

/// Extracts `(Option<title>, url)` pairs from Markdown links (including Grok relay's
/// `[🔗 "Title" domain](https://...)` and inline `[[N]](https://...)`) plus bare `https?://` URLs,
/// canonically deduplicated while preserving the richest title discovered for each URL.
pub fn extract_markdown_and_bare_links(text: &str) -> Vec<(Option<String>, String)> {
    static RE_MD_LINK: OnceLock<Regex> = OnceLock::new();
    let re_md = RE_MD_LINK.get_or_init(|| {
        Regex::new(r#"\[((?:\[[^\]]*\]|[^\]])+)\]\((https?://[^\s\)]+)\)"#).unwrap()
    });

    let mut order: Vec<String> = Vec::new();
    let mut by_key: HashMap<String, (Option<String>, String)> = HashMap::new();

    for cap in re_md.captures_iter(text) {
        let raw_label = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let raw_url = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        let clean_url = raw_url
            .trim()
            .trim_end_matches(|c| matches!(c, '.' | ',' | ';' | ')' | ']'))
            .to_string();
        if !clean_url.starts_with("http://") && !clean_url.starts_with("https://") {
            continue;
        }
        let title = clean_grok_link_label(raw_label);
        let ck = canonicalize_locator(&clean_url);
        if let Some(entry) = by_key.get_mut(&ck) {
            if entry.0.is_none() && title.is_some() {
                entry.0 = title;
            }
        } else {
            order.push(ck.clone());
            by_key.insert(ck, (title, clean_url));
        }
    }

    for bare in HeuristicJudge::extract_urls(text) {
        let ck = canonicalize_locator(&bare);
        if !by_key.contains_key(&ck) {
            order.push(ck.clone());
            by_key.insert(ck, (None, bare));
        }
    }

    order
        .into_iter()
        .filter_map(|k| by_key.remove(&k))
        .collect()
}

fn clean_grok_link_label(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    // Strip outer numeric citation brackets like `[1]`
    let stripped_brackets = s.trim_matches(|c| c == '[' || c == ']').trim();
    if stripped_brackets.is_empty() || stripped_brackets.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    // Strip leading link emoji(s) & whitespace
    s = s.trim_start_matches('🔗').trim();
    // If Grok formatted as `"Title" domain.com`, extract the quoted title cleanly
    if let Some(rest) = s.strip_prefix('"') {
        if let Some(end_q) = rest.find('"') {
            let quoted = rest[..end_q].trim();
            if !quoted.is_empty() {
                return Some(quoted.to_string());
            }
        }
    }
    let cleaned = s.trim_matches('"').trim();
    if cleaned.is_empty() || cleaned.chars().all(|c| c.is_ascii_digit()) {
        None
    } else {
        Some(cleaned.to_string())
    }
}

pub struct GrokScout {
    secrets: SecretStore,
    client: reqwest::Client,
    config: Option<GrokConfig>,
}

impl GrokScout {
    pub fn relay_timeout_secs() -> u64 {
        GROK_RELAY_TIMEOUT_SECS
    }

    pub fn new(secrets: SecretStore) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(GROK_RELAY_TIMEOUT_SECS))
            .build()
            .unwrap_or_default();
        Self {
            secrets,
            client,
            config: None,
        }
    }

    pub fn with_config(secrets: SecretStore, config: GrokConfig) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(GROK_RELAY_TIMEOUT_SECS))
            .build()
            .unwrap_or_default();
        Self {
            secrets,
            client,
            config: Some(config),
        }
    }

    fn effective_config(&self) -> GrokConfig {
        self.config
            .clone()
            .unwrap_or_else(GrokConfig::from_env_and_profile)
    }

    /// Parses official xAI `POST /v1/responses` output into `ScoutLead` records (0 votes).
    pub fn parse_xai_responses_output(query: &str, model: &str, body: &Value) -> Vec<EvidenceItem> {
        let mut text_parts = Vec::new();
        let mut urls = Vec::new();

        if let Some(outputs) = body.get("output").and_then(|v| v.as_array()) {
            for o in outputs {
                if let Some(contents) = o.get("content").and_then(|v| v.as_array()) {
                    for c in contents {
                        if let Some(t) = c.get("text").and_then(|v| v.as_str()) {
                            text_parts.push(t.to_string());
                        }
                        if let Some(anns) = c.get("annotations").and_then(|v| v.as_array()) {
                            for a in anns {
                                if let Some(u) = a.get("url").and_then(|v| v.as_str()) {
                                    urls.push(u.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(cites) = body.get("citations").and_then(|v| v.as_array()) {
            for c in cites {
                if let Some(u) = c.as_str() {
                    urls.push(u.to_string());
                } else if let Some(u) = c.get("url").and_then(|v| v.as_str()) {
                    urls.push(u.to_string());
                }
            }
        }
        let synthesis = text_parts.join("\n");
        vec![build_scout_lead_item(
            "model_search:grok",
            model,
            query,
            &synthesis,
            urls,
            true,
        )]
    }

    /// Parses OpenAI-compatible relay `chat/completions` output from BOTH
    /// `choices[0].message.reasoning_content` AND `choices[0].message.content`,
    /// deduplicating URLs canonically into `EvidenceTier::ScoutLead` (`0` votes).
    pub fn parse_relay_response(
        query: &str,
        model: &str,
        body: &Value,
        max_results: usize,
    ) -> Vec<EvidenceItem> {
        let reasoning = body
            .pointer("/choices/0/message/reasoning_content")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let content = body
            .pointer("/choices/0/message/content")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        // Parse reasoning_content first so `[🔗 "Title" domain](url)` titles populate before `[[N]](url)`
        let combined_for_links = format!("{}\n{}", reasoning, content);
        let links = extract_markdown_and_bare_links(&combined_for_links);
        let snippet_context = if !content.trim().is_empty() {
            content.trim()
        } else {
            reasoning.trim()
        };

        if links.is_empty() {
            return vec![build_scout_lead_item(
                "model_search:grok",
                model,
                query,
                snippet_context,
                Vec::new(),
                true,
            )];
        }

        let cap = max_results.clamp(1, 10);
        let mut items = Vec::new();
        for (title_opt, url) in links.into_iter().take(cap) {
            let title = title_opt.unwrap_or_else(|| url.clone());
            items.push(build_grounded_scout_lead_item(
                "model_search:grok",
                model,
                &url,
                &title,
                snippet_context,
                "grok_relay",
            ));
        }
        items
    }

    /// Parses `opencli grok ask ... -f json` output into `EvidenceTier::ScoutLead` (`0` votes).
    pub fn parse_opencli_ask_output(query: &str, stdout: &str) -> Result<Vec<EvidenceItem>> {
        let text = if let Ok(val) = parse_first_json_value(stdout) {
            if val.get("ok").and_then(|v| v.as_bool()) == Some(false) {
                let msg = val
                    .pointer("/error/message")
                    .or_else(|| val.get("error"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("opencli grok ask returned ok=false");
                return Err(anyhow!("{}", msg));
            }
            val.pointer("/data/response")
                .or_else(|| val.pointer("/data/answer"))
                .or_else(|| val.pointer("/data/content"))
                .or_else(|| val.pointer("/data/text"))
                .or_else(|| val.pointer("/data/0/response"))
                .or_else(|| val.pointer("/data/0/content"))
                .or_else(|| val.get("response"))
                .or_else(|| val.get("answer"))
                .or_else(|| val.get("content"))
                .or_else(|| val.get("text"))
                .or_else(|| val.get("data"))
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| stdout.trim().to_string())
        } else {
            stdout.trim().to_string()
        };

        if text.trim().is_empty() {
            return Err(anyhow!("opencli grok ask returned empty response"));
        }

        let links = extract_markdown_and_bare_links(&text);
        let urls: Vec<String> = links.into_iter().map(|(_, u)| u).collect();
        Ok(vec![build_scout_lead_item(
            "model_search:grok",
            "opencli-grok",
            query,
            &text,
            urls,
            true,
        )])
    }

    async fn check_opencli_grok_ready(opencli_bin: &str) -> bool {
        let mut cmd = Command::new(opencli_bin);
        sanitize_child_env(&mut cmd);
        cmd.args(["grok", "status", "-f", "json"]);
        match tokio::time::timeout(std::time::Duration::from_secs(10), cmd.output()).await {
            Ok(Ok(out)) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                parse_opencli_grok_status(&stdout)
            }
            _ => false,
        }
    }

    async fn run_opencli_grok_ask(opencli_bin: &str, prompt: &str, query: &str) -> Result<Vec<EvidenceItem>> {
        if !Self::check_opencli_grok_ready(opencli_bin).await {
            return Err(anyhow!("opencli grok not connected or not logged in"));
        }
        let mut cmd = Command::new(opencli_bin);
        sanitize_child_env(&mut cmd);
        cmd.args([
            "grok",
            "ask",
            prompt,
            "--new",
            "true",
            "--window",
            "background",
            "-f",
            "json",
        ]);
        let out = tokio::time::timeout(std::time::Duration::from_secs(45), cmd.output())
            .await
            .map_err(|_| anyhow!("opencli grok ask timed out"))?
            .context("failed to execute opencli grok ask")?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(anyhow!(
                "opencli grok ask failed (rc={:?}): {}",
                out.status.code(),
                if !stderr.trim().is_empty() {
                    stderr.trim().chars().take(180).collect::<String>()
                } else {
                    stdout.trim().chars().take(180).collect::<String>()
                }
            ));
        }
        Self::parse_opencli_ask_output(query, &stdout)
    }

    async fn query_xai_responses(&self, api_key: &str, xai_url: &str, query: &str, prompt: &str) -> Result<Vec<EvidenceItem>> {
        let payload = json!({
            "model": XAI_GROK_MODEL,
            "tools": [{"type": "web_search"}, {"type": "x_search"}],
            "input": prompt
        });
        let resp = self
            .client
            .post(xai_url)
            .header("Authorization", format!("Bearer {}", api_key))
            .header("Content-Type", "application/json")
            .json(&payload)
            .send()
            .await
            .context("Grok xAI responses request failed")?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            if matches!(status, 402 | 432) {
                return Err(anyhow!("Grok xAI HTTP {} quota_exhausted", status));
            }
            return Err(anyhow!("Grok xAI HTTP {}", status));
        }
        let body: Value = resp.json().await.context("invalid JSON from xAI")?;
        Ok(Self::parse_xai_responses_output(query, XAI_GROK_MODEL, &body))
    }

    async fn query_relay_with_failover(
        &self,
        api_key: &str,
        relay_urls: &[String],
        relay_model: &str,
        query: &str,
        prompt: &str,
        max_results: usize,
    ) -> Result<Vec<EvidenceItem>> {
        let mut last_err = anyhow!("no grok_relay_urls configured");
        for base in relay_urls {
            let trimmed = base.trim().trim_end_matches('/');
            if trimmed.is_empty() {
                continue;
            }
            let endpoint = if trimmed.ends_with("/chat/completions") {
                trimmed.to_string()
            } else {
                format!("{}/chat/completions", trimmed)
            };
            // IMPORTANT: Do NOT set a low `max_tokens` (like 400); relay grok-4.2 spends
            // search tokens in `reasoning_content` first and truncates `content` if capped low.
            let payload = json!({
                "model": relay_model,
                "messages": [{"role": "user", "content": prompt}]
            });
            match self
                .client
                .post(&endpoint)
                .header("Authorization", format!("Bearer {}", api_key))
                .header("Content-Type", "application/json")
                .json(&payload)
                .send()
                .await
            {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        match resp.json::<Value>().await {
                            Ok(body) => {
                                return Ok(Self::parse_relay_response(
                                    query,
                                    relay_model,
                                    &body,
                                    max_results,
                                ));
                            }
                            Err(e) => {
                                last_err = anyhow!("Grok relay invalid JSON: {}", e);
                                continue;
                            }
                        }
                    } else if status.is_server_error()
                        || status.as_u16() == 429
                        || status.as_u16() == 408
                    {
                        last_err = anyhow!("Grok relay HTTP {}", status.as_u16());
                        continue;
                    } else if matches!(status.as_u16(), 402 | 432) {
                        return Err(anyhow!("Grok relay HTTP {} quota_exhausted", status.as_u16()));
                    } else {
                        return Err(anyhow!("Grok relay HTTP {}", status.as_u16()));
                    }
                }
                Err(e) => {
                    last_err = anyhow!("Grok relay transport error: {}", e);
                    continue;
                }
            }
        }
        Err(last_err)
    }
}

#[async_trait]
impl SourceAdapter for GrokScout {
    fn id(&self) -> &str {
        "model_search:grok"
    }

    fn display_name(&self) -> &str {
        "Grok 3-Tier Adaptive Search (xAI / Relay / opencli, ScoutLead)"
    }

    fn dialect_hint(&self) -> &str {
        "Adaptive 3-tier Grok web & X/Twitter search scout (XAI_API_KEY Responses web_search+x_search, GROK_RELAY_API_KEY + grok_relay_urls failover, or local opencli grok); 0 evidence votes."
    }

    fn is_scout(&self) -> bool {
        true
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let cfg = self.effective_config();
        let prompt = format!(
            "Search the web and X/Twitter for authoritative primary sources about: {}. Summarize concisely and include exact source URLs.",
            query
        );
        let mut tried_opencli = false;
        let mut last_err: Option<anyhow::Error> = None;

        // Check 1: prefer opencli grok when explicitly enabled
        if cfg.prefer_opencli {
            if let Some(ref bin) = cfg.opencli_bin {
                tried_opencli = true;
                match Self::run_opencli_grok_ask(bin, &prompt, query).await {
                    Ok(items) => return Ok(items),
                    Err(e) => last_err = Some(e),
                }
            }
        }

        // Check 2: Official xAI Responses API (`XAI_API_KEY`)
        if let Some(xai_key) = self.secrets.get_xai_api_key().await {
            match self
                .query_xai_responses(&xai_key, &cfg.xai_responses_url, query, &prompt)
                .await
            {
                Ok(items) => return Ok(items),
                Err(e) => last_err = Some(e),
            }
        }

        // Check 3: Relay failover (`GROK_RELAY_API_KEY` / `AI_GPT_01A_API_KEY` + `grok_relay_urls`)
        if !cfg.relay_urls.is_empty() {
            if let Some(relay_key) = self.secrets.get_grok_relay_api_key().await {
                match self
                    .query_relay_with_failover(
                        &relay_key,
                        &cfg.relay_urls,
                        &cfg.relay_model,
                        query,
                        &prompt,
                        max_results,
                    )
                    .await
                {
                    Ok(items) => return Ok(items),
                    Err(e) => last_err = Some(e),
                }
            }
        }

        // Check 4: opencli grok fallback when allowed
        if cfg.allow_opencli_fallback && !tried_opencli {
            if let Some(ref bin) = cfg.opencli_bin {
                match Self::run_opencli_grok_ask(bin, &prompt, query).await {
                    Ok(items) => return Ok(items),
                    Err(e) => {
                        if last_err.is_none() {
                            last_err = Some(e);
                        }
                    }
                }
            }
        }

        match last_err {
            Some(e) => Err(e),
            None => Err(anyhow!(
                "missing_config: configure XAI_API_KEY, GROK_RELAY_API_KEY + grok_relay_urls, or authenticated opencli grok"
            )),
        }
    }
}
