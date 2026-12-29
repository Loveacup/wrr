use super::SourceAdapter;
use super::endpoint_guard::{credential_url_allowed, no_redirect_client, resolve_credential_base, NoRedirectClient};
use crate::secrets::SecretStore;
use crate::types::{
    normalize_partial_timestamp, EvidenceItem, EvidenceTier, ReadDepth,
};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};

pub const DEFAULT_TAVILY_API_BASE: &str = "https://api.tavily.com";
pub const DEFAULT_BRAVE_API_BASE: &str = "https://api.search.brave.com";
pub const DEFAULT_BOCHA_API_BASE: &str = "https://api.bochaai.com";

/// Hard-coded official production base for credential-bearing web search providers.
pub fn official_endpoint(provider: &str) -> Option<&'static str> {
    match provider.trim().to_ascii_lowercase().as_str() {
        "tavily" => Some(DEFAULT_TAVILY_API_BASE),
        "brave" => Some(DEFAULT_BRAVE_API_BASE),
        "bocha" => Some(DEFAULT_BOCHA_API_BASE),
        _ => None,
    }
}

fn is_quota_exhausted_response(status: u16, body: &str) -> bool {
    if matches!(status, 402 | 432) {
        return true;
    }
    let lower = body.to_ascii_lowercase();
    [
        "quota_exhausted",
        "quota exhausted",
        "payment required",
        "credit limit",
        "credits exhausted",
        "usage limit exceeded",
        "monthly quota",
        "insufficient credits",
        "insufficient balance",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

pub struct TavilyAdapter {
    secrets: SecretStore,
    client: NoRedirectClient,
    api_base: String,
}

impl TavilyAdapter {
    pub fn new(secrets: SecretStore) -> Self {
        Self::with_api_base(secrets, DEFAULT_TAVILY_API_BASE)
    }

    pub fn with_api_base(secrets: SecretStore, api_base: impl Into<String>) -> Self {
        let api_base = resolve_credential_base("tavily", &api_base.into(), DEFAULT_TAVILY_API_BASE);
        let client = no_redirect_client(20);
        Self {
            secrets,
            client,
            api_base,
        }
    }

    pub fn parse_response(body: &Value, max_results: usize) -> Vec<EvidenceItem> {
        let mut items = Vec::new();
        let Some(arr) = body.get("results").and_then(|v| v.as_array()) else {
            return items;
        };
        for entry in arr.iter().take(max_results.max(1)) {
            let Some(url) = entry
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
            else {
                continue;
            };
            let title = entry
                .get("title")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(url);
            let content = entry
                .get("content")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            let snippet: String = if content.is_empty() {
                title.chars().take(480).collect()
            } else {
                content.chars().take(480).collect()
            };
            let depth = if content.len() > 240 {
                ReadDepth::PartialWindow
            } else {
                ReadDepth::SnippetOnly
            };
            let mut item = EvidenceItem::new(
                "tavily",
                url,
                title,
                snippet,
                EvidenceTier::Primary,
                depth,
            );
            if !content.is_empty() {
                item.excerpt = Some(content.to_string());
            }
            item.published_at = normalize_partial_timestamp(
                entry.get("published_date").and_then(|v| v.as_str()),
            );
            if let Some(score) = entry.get("score").and_then(|v| v.as_f64()) {
                if score.is_finite() {
                    item.relevance_score = score.clamp(0.0, 1.0);
                }
            }
            item.metadata = json!({
                "provider": "tavily",
                "raw_score": entry.get("score").cloned().unwrap_or(Value::Null),
            });
            items.push(item);
        }
        items
    }
}

#[async_trait]
impl SourceAdapter for TavilyAdapter {
    fn id(&self) -> &str {
        "tavily"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Tavily Web Search API (Primary)"
    }

    fn dialect_hint(&self) -> &str {
        "Direct Tavily primary web search REST API (requires TAVILY_API_KEY); returns clean ranked snippets, URLs, and publication dates."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let api_key = self
            .secrets
            .get_tavily_api_key()
            .await
            .ok_or_else(|| anyhow!("missing_config: TAVILY_API_KEY not configured"))?;
        let url = format!("{}/search", self.api_base);
        if !credential_url_allowed("tavily", &url) {
            return Err(anyhow!("tavily_endpoint_rejected"));
        }
        let payload = json!({
            "query": query,
            "max_results": max_results.clamp(1, 10),
            "search_depth": "basic"
        });
        let permit = crate::usage_ledger::reserve_current_paid_call("tavily", None)?;
        let request = self
            .client
            .post(&url)?
            .header("Authorization", format!("Bearer {}", api_key))
            .header("Content-Type", "application/json")
            .json(&payload);
        if let Some(permit) = permit {
            permit.commit();
        }
        let resp = request
            .send()
            .await
            .context("Tavily search HTTP request failed")?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            if is_quota_exhausted_response(status, &body) {
                return Err(anyhow!("Tavily HTTP {} quota_exhausted", status));
            }
            return Err(anyhow!("Tavily HTTP {}", status));
        }
        let body: Value = resp.json().await.context("invalid JSON from Tavily")?;
        crate::quota_ledger::capture_tavily_usage_body(&body);
        Ok(Self::parse_response(&body, max_results))
    }
}

pub struct BraveAdapter {
    secrets: SecretStore,
    client: NoRedirectClient,
    api_base: String,
}

impl BraveAdapter {
    pub fn new(secrets: SecretStore) -> Self {
        Self::with_api_base(secrets, DEFAULT_BRAVE_API_BASE)
    }

    pub fn with_api_base(secrets: SecretStore, api_base: impl Into<String>) -> Self {
        let api_base = resolve_credential_base("brave", &api_base.into(), DEFAULT_BRAVE_API_BASE);
        let client = no_redirect_client(20);
        Self {
            secrets,
            client,
            api_base,
        }
    }

    pub fn parse_response(body: &Value, max_results: usize) -> Vec<EvidenceItem> {
        let mut items = Vec::new();
        let Some(arr) = body.pointer("/web/results").and_then(|v| v.as_array()) else {
            return items;
        };
        for entry in arr.iter().take(max_results.max(1)) {
            let Some(url) = entry
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
            else {
                continue;
            };
            let title = entry
                .get("title")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(url);
            let desc = entry
                .get("description")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            let mut full_text = desc.to_string();
            if let Some(extras) = entry.get("extra_snippets").and_then(|v| v.as_array()) {
                for ex in extras.iter().filter_map(|v| v.as_str()).take(3) {
                    let t = ex.trim();
                    if !t.is_empty() && !full_text.contains(t) {
                        if !full_text.is_empty() {
                            full_text.push('\n');
                        }
                        full_text.push_str(t);
                    }
                }
            }
            let snippet: String = if full_text.is_empty() {
                title.chars().take(480).collect()
            } else {
                full_text.chars().take(480).collect()
            };
            let depth = if full_text.len() > 240 {
                ReadDepth::PartialWindow
            } else {
                ReadDepth::SnippetOnly
            };
            let mut item = EvidenceItem::new(
                "brave",
                url,
                title,
                snippet,
                EvidenceTier::Primary,
                depth,
            );
            if !full_text.is_empty() {
                item.excerpt = Some(full_text);
            }
            item.published_at =
                normalize_partial_timestamp(entry.get("page_age").and_then(|v| v.as_str()));
            item.metadata = json!({
                "provider": "brave",
            });
            items.push(item);
        }
        items
    }
}

#[async_trait]
impl SourceAdapter for BraveAdapter {
    fn id(&self) -> &str {
        "brave"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Brave Search REST API (Primary)"
    }

    fn dialect_hint(&self) -> &str {
        "Direct Brave Search independent web index REST API (requires BRAVE_API_KEY); fast keyword and technical web search."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let api_key = self
            .secrets
            .get_brave_api_key()
            .await
            .ok_or_else(|| anyhow!("missing_config: BRAVE_API_KEY not configured"))?;
        let url = format!("{}/res/v1/web/search", self.api_base);
        if !credential_url_allowed("brave", &url) {
            return Err(anyhow!("brave_endpoint_rejected"));
        }
        let limit_s = max_results.clamp(1, 20).to_string();
        let permit = crate::usage_ledger::reserve_current_paid_call("brave", None)?;
        let request = self
            .client
            .get(&url)?
            .query(&[("q", query), ("count", limit_s.as_str())])
            .header("X-Subscription-Token", api_key)
            .header("Accept", "application/json");
        if let Some(permit) = permit {
            permit.commit();
        }
        let resp = request
            .send()
            .await
            .context("Brave Search HTTP request failed")?;
        crate::quota_ledger::capture_brave_headers(resp.headers());
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            if is_quota_exhausted_response(status, &body) {
                return Err(anyhow!("Brave Search HTTP {} quota_exhausted", status));
            }
            return Err(anyhow!("Brave Search HTTP {}", status));
        }
        let body: Value = resp.json().await.context("invalid JSON from Brave Search")?;
        Ok(Self::parse_response(&body, max_results))
    }
}

pub struct BochaAdapter {
    secrets: SecretStore,
    client: NoRedirectClient,
    api_base: String,
}

impl BochaAdapter {
    pub fn new(secrets: SecretStore) -> Self {
        Self::with_api_base(secrets, DEFAULT_BOCHA_API_BASE)
    }

    pub fn with_api_base(secrets: SecretStore, api_base: impl Into<String>) -> Self {
        let api_base = resolve_credential_base("bocha", &api_base.into(), DEFAULT_BOCHA_API_BASE);
        let client = no_redirect_client(20);
        Self {
            secrets,
            client,
            api_base,
        }
    }

    pub fn parse_response(body: &Value, max_results: usize) -> Vec<EvidenceItem> {
        let mut items = Vec::new();
        let Some(arr) = body
            .pointer("/data/webPages/value")
            .and_then(|v| v.as_array())
        else {
            return items;
        };
        for entry in arr.iter().take(max_results.max(1)) {
            let Some(url) = entry
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
            else {
                continue;
            };
            let title = entry
                .get("name")
                .or_else(|| entry.get("title"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(url);
            let summary = entry
                .get("summary")
                .or_else(|| entry.get("snippet"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            let snippet: String = if summary.is_empty() {
                title.chars().take(480).collect()
            } else {
                summary.chars().take(480).collect()
            };
            let depth = if summary.len() > 240 {
                ReadDepth::PartialWindow
            } else {
                ReadDepth::SnippetOnly
            };
            let mut item = EvidenceItem::new(
                "bocha",
                url,
                title,
                snippet,
                EvidenceTier::Primary,
                depth,
            );
            if !summary.is_empty() {
                item.excerpt = Some(summary.to_string());
            }
            item.published_at =
                normalize_partial_timestamp(entry.get("datePublished").and_then(|v| v.as_str()));
            item.metadata = json!({
                "provider": "bocha",
            });
            items.push(item);
        }
        items
    }
}

#[async_trait]
impl SourceAdapter for BochaAdapter {
    fn id(&self) -> &str {
        "bocha"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Bocha Web Search API (Optional Primary)"
    }

    fn dialect_hint(&self) -> &str {
        "Optional Bocha web search API (enabled when BOCHA_API_KEY is configured); strong Chinese and general web coverage with summaries."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let api_key = self
            .secrets
            .get_bocha_api_key()
            .await
            .ok_or_else(|| anyhow!("optional_unconfigured: BOCHA_API_KEY not configured"))?;
        let url = format!("{}/v1/web-search", self.api_base);
        if !credential_url_allowed("bocha", &url) {
            return Err(anyhow!("bocha_endpoint_rejected"));
        }
        let payload = json!({
            "query": query,
            "count": max_results.clamp(1, 10),
            "summary": true,
            "freshness": "noLimit"
        });
        let permit = crate::usage_ledger::reserve_current_paid_call("bocha", None)?;
        let request = self
            .client
            .post(&url)?
            .header("Authorization", format!("Bearer {}", api_key))
            .header("Content-Type", "application/json")
            .json(&payload);
        if let Some(permit) = permit {
            permit.commit();
        }
        let resp = request
            .send()
            .await
            .context("Bocha web-search HTTP request failed")?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            if is_quota_exhausted_response(status, &body) {
                return Err(anyhow!("Bocha HTTP {} quota_exhausted", status));
            }
            return Err(anyhow!("Bocha HTTP {}", status));
        }
        let body: Value = resp.json().await.context("invalid JSON from Bocha")?;
        Ok(Self::parse_response(&body, max_results))
    }
}
