use super::{mcporter, slice_lines, SourceAdapter};
use crate::secrets::SecretStore;
use crate::types::{
    canonicalize_locator, normalize_partial_timestamp, now_rfc3339, EvidenceItem, EvidenceTier,
    OpenResponse, ReadDepth,
};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};

pub const DEFAULT_EXA_API_BASE: &str = "https://api.exa.ai";

pub struct ExaDirectAdapter {
    secrets: SecretStore,
    client: reqwest::Client,
    api_base: String,
    allow_mcporter_fallback: bool,
}

impl ExaDirectAdapter {
    pub fn new(secrets: SecretStore) -> Self {
        Self::with_api_base(secrets, DEFAULT_EXA_API_BASE)
    }

    pub fn with_api_base(secrets: SecretStore, api_base: impl Into<String>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("wrr/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_default();
        Self {
            secrets,
            client,
            api_base: api_base.into().trim_end_matches('/').to_string(),
            allow_mcporter_fallback: true,
        }
    }

    pub fn with_mcporter_fallback(mut self, allow: bool) -> Self {
        self.allow_mcporter_fallback = allow;
        self
    }

    pub fn parse_search_response(body: &Value, max_results: usize) -> Vec<EvidenceItem> {
        let mut items = Vec::new();
        let Some(arr) = body.get("results").and_then(|v| v.as_array()) else {
            return items;
        };
        let resolved_search_type = body
            .get("resolvedSearchType")
            .cloned()
            .unwrap_or(Value::Null);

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

            let highlights: Vec<String> = entry
                .get("highlights")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            let highlights_joined = highlights.join("\n");
            let text = entry
                .get("text")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");

            let combined = match (highlights_joined.is_empty(), text.is_empty()) {
                (false, false) => {
                    if text.contains(&highlights_joined) {
                        text.to_string()
                    } else {
                        format!("{}\n\n{}", highlights_joined, text)
                    }
                }
                (false, true) => highlights_joined.clone(),
                (true, false) => text.to_string(),
                (true, true) => String::new(),
            };

            let snippet: String = if !highlights_joined.is_empty() {
                highlights_joined.chars().take(480).collect()
            } else if !text.is_empty() {
                text.chars().take(480).collect()
            } else {
                title.chars().take(480).collect()
            };

            let depth = if combined.len() >= 200 {
                ReadDepth::PartialWindow
            } else {
                ReadDepth::SnippetOnly
            };

            let mut item = EvidenceItem::new(
                "exa",
                url,
                title,
                snippet,
                EvidenceTier::Primary,
                depth,
            );
            if !combined.is_empty() {
                item.excerpt = Some(combined.chars().take(3000).collect());
            }
            item.published_at = normalize_partial_timestamp(
                entry
                    .get("publishedDate")
                    .or_else(|| entry.get("published_date"))
                    .and_then(|v| v.as_str()),
            );
            if let Some(score) = entry.get("score").and_then(|v| v.as_f64()) {
                if score.is_finite() {
                    item.relevance_score = score.clamp(0.0, 1.0);
                }
            }
            item.metadata = json!({
                "provider": "exa",
                "via": "direct_rest",
                "author": entry.get("author").cloned().unwrap_or(Value::Null),
                "score": entry.get("score").cloned().unwrap_or(Value::Null),
                "resolvedSearchType": resolved_search_type,
            });
            items.push(item);
        }
        items
    }

    pub fn parse_contents_response(
        locator: &str,
        body: &Value,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let first = body
            .get("results")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .ok_or_else(|| anyhow!("Exa /contents returned no results for {}", locator))?;

        let raw_text = first
            .get("text")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| {
                first
                    .get("highlights")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .filter(|s| !s.is_empty())
            })
            .ok_or_else(|| anyhow!("Exa /contents returned empty text for {}", locator))?;

        let title = first
            .get("title")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(locator)
            .to_string();

        let published_at = normalize_partial_timestamp(
            first
                .get("publishedDate")
                .or_else(|| first.get("published_date"))
                .and_then(|v| v.as_str()),
        );

        let (sliced, range, total_lines, read_depth) = slice_lines(&raw_text, line_range, 160);
        Ok(OpenResponse {
            locator: locator.to_string(),
            canonical_key: canonicalize_locator(locator),
            source: "exa_contents".to_string(),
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
                "provider": "exa",
                "via": "direct_rest",
                "author": first.get("author").cloned().unwrap_or(Value::Null),
            }),
            published_at,
            updated_at: None,
            observed_at: now_rfc3339(),
            ..Default::default()

        })
    }
}

#[async_trait]
impl SourceAdapter for ExaDirectAdapter {
    fn id(&self) -> &str {
        "exa"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Exa Neural & Keyword Primary Web Search (Paid Workhorse)"
    }

    fn dialect_hint(&self) -> &str {
        "paid primary high-recall neural + keyword web search engine; select FIRST by default for any external web, technical, research, docs, or news query"
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        if let Some(api_key) = self.secrets.get_exa_api_key().await {
            let url = format!("{}/search", self.api_base);
            let payload = json!({
                "query": query,
                "numResults": max_results.clamp(1, 10),
                "type": "auto",
                "contents": {
                    "highlights": { "numSentences": 3, "highlightsPerUrl": 2 },
                    "text": { "maxCharacters": 2000 }
                }
            });
            let permit = crate::usage_ledger::reserve_current_paid_call("exa", None)?;
            let request = self
                .client
                .post(&url)
                .header("x-api-key", &api_key)
                .header("Content-Type", "application/json")
                .json(&payload);
            if let Some(permit) = permit {
                permit.commit();
            }
            let resp = request
                .send()
                .await
                .context("Exa direct REST search HTTP request failed")?;
            let status = resp.status().as_u16();
            let raw = resp.text().await.unwrap_or_default();
            if let Some(wall) =
                crate::sources::web_extract::classify_verification_wall_text(&raw, &url, status)
            {
                return Err(wall.into());
            }
            if !(200..300).contains(&status) {
                if matches!(status, 402 | 432) {
                    return Err(anyhow!("Exa HTTP {} quota_exhausted", status));
                }
                return Err(anyhow!("Exa HTTP {}", status));
            }
            let body: Value = serde_json::from_str(&raw)
                .context("invalid JSON from Exa /search")?;
            return Ok(Self::parse_search_response(&body, max_results));
        }

        if self.allow_mcporter_fallback {
            return mcporter::ExaAdapter::new().search(query, max_results).await;
        }
        Err(anyhow!("missing_config: EXA_API_KEY not configured"))
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        if let Some(api_key) = self.secrets.get_exa_api_key().await {
            let url = format!("{}/contents", self.api_base);
            let payload = json!({
                "urls": [locator],
                "text": true,
                "livecrawl": "fallback"
            });
            let permit = crate::usage_ledger::reserve_current_paid_call("exa", None)?;
            let request = self
                .client
                .post(&url)
                .header("x-api-key", &api_key)
                .header("Content-Type", "application/json")
                .json(&payload);
            if let Some(permit) = permit {
                permit.commit();
            }
            let resp = request
                .send()
                .await
                .context("Exa direct REST contents HTTP request failed")?;
            let status = resp.status().as_u16();
            let raw = resp.text().await.unwrap_or_default();
            if let Some(wall) =
                crate::sources::web_extract::classify_verification_wall_text(&raw, &url, status)
            {
                return Err(wall.into());
            }
            if !(200..300).contains(&status) {
                if matches!(status, 402 | 432) {
                    return Err(anyhow!("Exa /contents HTTP {} quota_exhausted", status));
                }
                return Err(anyhow!("Exa /contents HTTP {}", status));
            }
            let body: Value = serde_json::from_str(&raw)
                .context("invalid JSON from Exa /contents")?;
            return Self::parse_contents_response(locator, &body, line_range);
        }

        if self.allow_mcporter_fallback {
            return mcporter::ExaAdapter::new().open(locator, line_range).await;
        }
        Err(anyhow!("missing_config: EXA_API_KEY not configured"))
    }
}
