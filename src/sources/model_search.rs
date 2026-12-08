use super::SourceAdapter;
use crate::decision::heuristic_judge::HeuristicJudge;
use crate::secrets::SecretStore;
use crate::types::{EvidenceItem, EvidenceTier, ReadDepth};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::collections::HashSet;

pub const GEMINI_GROUNDING_MODEL: &str = "gemini-3.5-flash-lite";
pub const GPT_WEB_SEARCH_MODEL: &str = "gpt-5.4-mini";

/// HARDCODED ECHO-CHAMBER DEFENSE:
/// Every item returned by a model-search scout MUST pass through this constructor, which
/// unconditionally pins `tier = EvidenceTier::ScoutLead` (`0` independent evidence votes)
/// and surfaces extracted raw URLs in `extracted_leads` for primary original readback.
pub fn build_scout_lead_item(
    source_id: &str,
    model: &str,
    query: &str,
    synthesis_text: &str,
    raw_citation_urls: Vec<String>,
    live_web_citations: bool,
) -> EvidenceItem {
    let mut leads = Vec::new();
    let mut seen = HashSet::new();
    for u in raw_citation_urls {
        let trimmed = u.trim().to_string();
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            if seen.insert(trimmed.clone()) {
                leads.push(trimmed);
            }
        }
    }
    for u in HeuristicJudge::extract_urls(synthesis_text) {
        if seen.insert(u.clone()) {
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
    fn id(&self) -> &'static str {
        "model_search:gemini"
    }

    fn display_name(&self) -> &'static str {
        "Gemini Google Search Grounding (ScoutLead)"
    }

    fn dialect_hint(&self) -> &'static str {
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
            return Err(anyhow!("Gemini grounding HTTP {}", resp.status().as_u16()));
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
    fn id(&self) -> &'static str {
        "model_search:gpt"
    }

    fn display_name(&self) -> &'static str {
        "GPT Responses Web Search (oaipro, ScoutLead)"
    }

    fn dialect_hint(&self) -> &'static str {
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
            return Err(anyhow!("GPT web_search HTTP {}", resp.status().as_u16()));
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
}

impl DeepSeekScout {
    pub fn new(secrets: SecretStore) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .unwrap_or_default();
        Self { secrets, client }
    }
}

#[async_trait]
impl SourceAdapter for DeepSeekScout {
    fn id(&self) -> &'static str {
        "model_search:deepseek"
    }

    fn display_name(&self) -> &'static str {
        "DeepSeek Official API (Degraded Non-Web ScoutLead)"
    }

    fn dialect_hint(&self) -> &'static str {
        "DeepSeek direct API (deepseek-flash); no native live web citations, strictly non-citation ScoutLead hint only (0 votes)."
    }

    fn is_scout(&self) -> bool {
        true
    }

    async fn search(&self, query: &str, _max_results: usize) -> Result<Vec<EvidenceItem>> {
        let api_key = self
            .secrets
            .get_deepseek_api_key()
            .await
            .ok_or_else(|| anyhow!("missing DEEPSEEK_API_KEY"))?;
        let payload = json!({
            "model": "deepseek-flash",
            "messages": [{"role": "user", "content": format!("List key technical terms, official project names, and counter-check angles for researching: {}. Keep under 120 words.", query)}],
            "max_tokens": 220
        });
        let resp = self
            .client
            .post("https://api.deepseek.com/v1/chat/completions")
            .header("Authorization", format!("Bearer {}", api_key))
            .header("Content-Type", "application/json")
            .json(&payload)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(anyhow!("DeepSeek HTTP {}", resp.status().as_u16()));
        }
        let body: Value = resp.json().await?;
        let text = body
            .pointer("/choices/0/message/content")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(vec![build_scout_lead_item(
            self.id(),
            "deepseek-flash",
            query,
            text,
            Vec::new(),
            false,
        )])
    }
}

pub struct GrokScout {
    secrets: SecretStore,
    client: reqwest::Client,
}

impl GrokScout {
    pub fn new(secrets: SecretStore) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .unwrap_or_default();
        Self { secrets, client }
    }
}

#[async_trait]
impl SourceAdapter for GrokScout {
    fn id(&self) -> &'static str {
        "model_search:grok"
    }

    fn display_name(&self) -> &'static str {
        "Grok xAI Search (ScoutLead)"
    }

    fn dialect_hint(&self) -> &'static str {
        "xAI Grok web_search / x_search scout (requires XAI_API_KEY)."
    }

    fn is_scout(&self) -> bool {
        true
    }

    async fn search(&self, query: &str, _max_results: usize) -> Result<Vec<EvidenceItem>> {
        let api_key = self
            .secrets
            .get_env_or_sops(&["XAI_API_KEY"])
            .await
            .ok_or_else(|| anyhow!("missing_config: XAI_API_KEY not configured"))?;
        let payload = json!({
            "model": "grok-3-mini",
            "search_parameters": {"mode": "on", "return_citations": true},
            "messages": [{"role": "user", "content": query}]
        });
        let resp = self
            .client
            .post("https://api.x.ai/v1/chat/completions")
            .header("Authorization", format!("Bearer {}", api_key))
            .header("Content-Type", "application/json")
            .json(&payload)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(anyhow!("Grok xAI HTTP {}", resp.status().as_u16()));
        }
        let body: Value = resp.json().await?;
        let text = body
            .pointer("/choices/0/message/content")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let citations: Vec<String> = body
            .get("citations")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        Ok(vec![build_scout_lead_item(
            self.id(),
            "grok-3-mini",
            query,
            text,
            citations,
            true,
        )])
    }
}
