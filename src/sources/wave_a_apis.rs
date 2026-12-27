//! M1 external search adapters: Linkup, Serper.dev and Valyu (dual-key pool).
//!
//! R2 trust boundary: credential-bearing requests only go to each provider's exact official
//! HTTPS endpoint (or a loopback test stub). Redirects are disabled so auth headers can never
//! be forwarded to another host.

use super::endpoint_guard::{
    no_redirect_client, resolve_credential_base, credential_url_allowed, NoRedirectClient,
};
use super::{SourceAdapter, slice_lines};
use crate::secrets::SecretStore;
use crate::types::{
    canonicalize_locator, normalize_partial_timestamp, EvidenceItem, EvidenceTier, OpenResponse,
    ReadDepth,
};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};

pub const DEFAULT_LINKUP_API_BASE: &str = "https://api.linkup.so";
pub const DEFAULT_SERPER_API_BASE: &str = "https://google.serper.dev";
pub const DEFAULT_VALYU_API_BASE: &str = "https://api.valyu.ai";

/// Hard-coded official production base for a credential-bearing provider.
pub fn official_endpoint(provider: &str) -> Option<&'static str> {
    match provider.trim().to_ascii_lowercase().as_str() {
        "linkup" => Some(DEFAULT_LINKUP_API_BASE),
        "serper" => Some(DEFAULT_SERPER_API_BASE),
        "valyu" => Some(DEFAULT_VALYU_API_BASE),
        "openalex" => Some("https://api.openalex.org"),
        "monid" => Some("https://api.monid.ai"),
        "composio" => Some("https://backend.composio.dev"),
        "exa" => Some("https://api.exa.ai"),
        "github" => Some("https://api.github.com"),
        "deepseek" => Some("https://api.deepseek.com"),
        "gemini" => Some("https://generativelanguage.googleapis.com"),
        "oaipro" => Some("https://api.oaipro.com"),
        "xai" => Some("https://api.x.ai"),
        _ => None,
    }
}

pub fn is_quota_status(status: u16) -> bool {
    matches!(status, 402 | 429)
}

/// Compatibility free function for pre-M1 tests; failover is stateless in M1.
pub fn reset_valyu_cooldowns_for_test() {}

fn make_item(
    provider: &str,
    url: &str,
    title: &str,
    content: &str,
    score: Option<f64>,
) -> EvidenceItem {
    let snippet: String = if content.trim().is_empty() {
        title.chars().take(480).collect()
    } else {
        content.trim().chars().take(480).collect()
    };
    let depth = if content.trim().len() > 240 {
        ReadDepth::PartialWindow
    } else {
        ReadDepth::SnippetOnly
    };
    let mut item = EvidenceItem::new(provider, url, title, snippet, EvidenceTier::Primary, depth);
    if !content.trim().is_empty() {
        item.excerpt = Some(content.trim().to_string());
    }
    if let Some(s) = score {
        if s.is_finite() {
            item.relevance_score = s.clamp(0.0, 1.0);
        }
    }
    item.metadata = json!({ "provider": provider });
    item
}

fn parse_common_results(provider: &str, body: &Value, max_results: usize) -> Vec<EvidenceItem> {
    let arr = body
        .get("results")
        .and_then(|v| v.as_array())
        .or_else(|| body.pointer("/data/results").and_then(|v| v.as_array()))
        .or_else(|| body.pointer("/data/items").and_then(|v| v.as_array()))
        .or_else(|| body.pointer("/web/results").and_then(|v| v.as_array()))
        .or_else(|| body.get("organic").and_then(|v| v.as_array()))
        .or_else(|| body.get("data").and_then(|v| v.as_array()));
    let Some(arr) = arr else { return Vec::new() };
    let mut out = Vec::new();
    for entry in arr.iter().take(max_results.max(1)) {
        let url = entry
            .get("url")
            .or_else(|| entry.get("link"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            continue;
        }
        let title = entry
            .get("title")
            .or_else(|| entry.get("name"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(url);
        let content = entry
            .get("content")
            .or_else(|| entry.get("snippet"))
            .or_else(|| entry.get("description"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let mut it = make_item(
            provider,
            url,
            title,
            content,
            entry.get("score").and_then(|v| v.as_f64()),
        );
        it.published_at = normalize_partial_timestamp(
            entry
                .get("published_date")
                .or_else(|| entry.get("date"))
                .and_then(|v| v.as_str()),
        );
        out.push(it);
    }
    out
}

// -------------------- Linkup --------------------
pub struct LinkupAdapter {
    secrets: SecretStore,
    client: NoRedirectClient,
    api_base: String,
    default_depth: &'static str,
}

impl LinkupAdapter {
    pub fn new(secrets: SecretStore) -> Self {
        Self::with_api_base(secrets, DEFAULT_LINKUP_API_BASE)
    }

    /// Public loopback test hook. Non-loopback or non-official hosts are clamped to official.
    pub fn with_api_base(secrets: SecretStore, base: impl Into<String>) -> Self {
        let official = DEFAULT_LINKUP_API_BASE;
        let api_base = resolve_credential_base("linkup", &base.into(), official);
        Self {
            secrets,
            client: no_redirect_client(20),
            api_base,
            default_depth: "standard",
        }
    }

    pub fn with_base(secrets: SecretStore, base: impl Into<String>) -> Self {
        Self::with_api_base(secrets, base)
    }

    /// Explicit deep search (`--deep`) uses Linkup's `deep` mode; default stays `standard`.
    pub fn with_deep(mut self, deep: bool) -> Self {
        self.default_depth = if deep { "deep" } else { "standard" };
        self
    }

    pub fn with_depth(mut self, depth: &str) -> Self {
        self.default_depth = if depth.eq_ignore_ascii_case("deep") { "deep" } else { "standard" };
        self
    }

    pub fn api_base(&self) -> &str {
        &self.api_base
    }

    pub fn parse_response(body: &Value, max_results: usize) -> Vec<EvidenceItem> {
        parse_common_results("linkup", body, max_results)
    }

    async fn search_with_depth_request(
        &self,
        query: &str,
        max_results: usize,
        deep: bool,
    ) -> Result<Vec<EvidenceItem>> {
        let key = self
            .secrets
            .get_linkup_api_key()
            .await
            .ok_or_else(|| anyhow!("missing_config: LINKUP_API_KEY not configured"))?;
        let url = format!("{}/v1/search", self.api_base);
        if !credential_url_allowed("linkup", &url) {
            return Err(anyhow!("linkup_endpoint_rejected"));
        }
        let depth = if deep { "deep" } else { "standard" };
        let permit = crate::usage_ledger::reserve_current_paid_call("linkup", None)?;
        let request = self
            .client
            .post(&url)?
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {}", key))
            .json(&json!({
                "q": query,
                "depth": depth,
                "outputType": "searchResults"
            }));
        if let Some(permit) = permit {
            permit.commit();
        }
        let resp = request
            .send()
            .await
            .context("Linkup search HTTP request failed")?;
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            if is_quota_status(status) {
                return Err(anyhow!("Linkup HTTP {} quota_exhausted", status));
            }
            return Err(anyhow!("Linkup HTTP {}", status));
        }
        let v: Value = serde_json::from_str(&body).context("invalid JSON from Linkup")?;
        Ok(Self::parse_response(&v, max_results))
    }
}

#[async_trait]
impl SourceAdapter for LinkupAdapter {
    fn id(&self) -> &str {
        "linkup"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Linkup Web Search API (Free Pool)"
    }

    fn dialect_hint(&self) -> &str {
        "Linkup REST web search (requires LINKUP_API_KEY); standard depth by default, deep only with --deep."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        self.search_with_depth_request(query, max_results, self.default_depth == "deep")
            .await
    }

    async fn search_with_depth(
        &self,
        query: &str,
        max_results: usize,
        deep: bool,
    ) -> Result<Vec<EvidenceItem>> {
        self.search_with_depth_request(query, max_results, deep).await
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let url = locator.trim();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(anyhow!("linkup: unsupported locator"));
        }
        let body = self
            .client
            .get(url)?
            .send()
            .await
            .context("Linkup open HTTP request failed")?
            .text()
            .await
            .unwrap_or_default();
        let total = body.lines().count();
        let (sliced, range, _total, depth) = slice_lines(&body, line_range, 80);
        Ok(OpenResponse {
            locator: url.to_string(),
            canonical_key: canonicalize_locator(url),
            source: "linkup".to_string(),
            title: url.to_string(),
            tier: EvidenceTier::Primary,
            read_depth: depth,
            content: sliced,
            line_range: Some(range),
            total_lines: total,
            vault_zone: None,
            vault_status: None,
            wikilinks: Vec::new(),
            backlinks: Vec::new(),
            extracted_leads: Vec::new(),
            metadata: json!({ "provider": "linkup" }),
            published_at: None,
            updated_at: None,
            observed_at: crate::types::now_rfc3339(),
            ..Default::default()

        })
    }
}

// -------------------- Serper.dev --------------------
pub struct SerperAdapter {
    secrets: SecretStore,
    client: NoRedirectClient,
    api_base: String,
}

impl SerperAdapter {
    pub fn new(secrets: SecretStore) -> Self {
        Self::with_api_base(secrets, DEFAULT_SERPER_API_BASE)
    }

    /// Public loopback test hook. Non-loopback or non-official hosts are clamped to official.
    pub fn with_api_base(secrets: SecretStore, base: impl Into<String>) -> Self {
        let official = DEFAULT_SERPER_API_BASE;
        let api_base = resolve_credential_base("serper", &base.into(), official);
        Self {
            secrets,
            client: no_redirect_client(20),
            api_base,
        }
    }

    pub fn with_base(secrets: SecretStore, base: impl Into<String>) -> Self {
        Self::with_api_base(secrets, base)
    }

    pub fn api_base(&self) -> &str {
        &self.api_base
    }

    pub fn parse_response(body: &Value, max_results: usize) -> Vec<EvidenceItem> {
        parse_common_results("serper", body, max_results)
    }
}

#[async_trait]
impl SourceAdapter for SerperAdapter {
    fn id(&self) -> &str {
        "serper"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Serper.dev Google SERP API"
    }

    fn dialect_hint(&self) -> &str {
        "Serper.dev Google SERP (requires SERPER_API_KEY); official https://google.serper.dev/search."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let key = self
            .secrets
            .get_serper_api_key()
            .await
            .ok_or_else(|| anyhow!("missing_config: SERPER_API_KEY not configured"))?;
        let url = format!("{}/search", self.api_base);
        if !credential_url_allowed("serper", &url) {
            return Err(anyhow!("serper_endpoint_rejected"));
        }
        let permit = crate::usage_ledger::reserve_current_paid_call("serper", None)?;
        let request = self
            .client
            .post(&url)?
            .header("X-API-KEY", key)
            .json(&json!({ "q": query, "num": max_results.clamp(1, 10) }));
        if let Some(permit) = permit {
            permit.commit();
        }
        let resp = request
            .send()
            .await
            .context("Serper search HTTP request failed")?;
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            if is_quota_status(status) {
                return Err(anyhow!("Serper HTTP {} quota_exhausted", status));
            }
            return Err(anyhow!("Serper HTTP {}", status));
        }
        let v: Value = serde_json::from_str(&body).context("invalid JSON from Serper")?;
        Ok(Self::parse_response(&v, max_results))
    }
}

// -------------------- Valyu dual-key failover --------------------
pub struct ValyuAdapter {
    secrets: SecretStore,
    client: NoRedirectClient,
    api_base: String,
}

impl ValyuAdapter {
    pub fn new(secrets: SecretStore) -> Self {
        Self::with_api_base(secrets, DEFAULT_VALYU_API_BASE)
    }

    /// Public loopback test hook. Non-loopback or non-official hosts are clamped to official.
    pub fn with_api_base(secrets: SecretStore, base: impl Into<String>) -> Self {
        let official = DEFAULT_VALYU_API_BASE;
        let api_base = resolve_credential_base("valyu", &base.into(), official);
        Self {
            secrets,
            client: no_redirect_client(20),
            api_base,
        }
    }

    pub fn with_base(secrets: SecretStore, base: impl Into<String>) -> Self {
        Self::with_api_base(secrets, base)
    }

    /// Compatibility no-op: M1 failover is same-call and stateless, so no cooldown state exists.
    pub fn reset_valyu_cooldowns_for_test() {}

    pub fn api_base(&self) -> &str {
        &self.api_base
    }

    pub fn parse_response(body: &Value, max_results: usize) -> Vec<EvidenceItem> {
        parse_common_results("valyu", body, max_results)
    }

    /// Same-call single-hop failover: tries work key first, then personal/legacy backup once on
    /// HTTP 402/429. Never returns or logs any key material.
    pub async fn search_with_slots(
        &self,
        query: &str,
        max_results: usize,
        slots: &[(String, String)],
    ) -> Result<Vec<EvidenceItem>> {
        if slots.is_empty() {
            return Err(anyhow!(
                "missing_config: VALYU_API_KEY_WORK / VALYU_API_KEY_PERSONAL not configured"
            ));
        }
        let url = format!("{}/v1/search", self.api_base);
        if !credential_url_allowed("valyu", &url) {
            return Err(anyhow!("valyu_endpoint_rejected"));
        }
        let mut last_err = anyhow!("valyu: no available key slot");
        for (idx, (_slot, key)) in slots.iter().enumerate() {
            let permit = crate::usage_ledger::reserve_current_paid_call("valyu", None)?;
            let request = self
                .client
                .post(&url)?
                .header("x-api-key", key)
                .json(&json!({
                    "query": query,
                    "max_num_results": max_results.clamp(1, 10)
                }));
            if let Some(permit) = permit {
                permit.commit();
            }
            let resp = request.send().await;
            match resp {
                Ok(r) => {
                    let status = r.status().as_u16();
                    let body = r.text().await.unwrap_or_default();
                    // Classify verification walls before success parsing, status remapping,
                    // key rotation, or any fallback. Applies to 429/422 and all other statuses.
                    if let Some(wall) = crate::sources::web_extract::classify_verification_wall_text(
                        &body, &url, status,
                    ) {
                        return Err(wall.into());
                    }
                    if (200..300).contains(&status) {
                        let v: Value =
                            serde_json::from_str(&body).context("invalid JSON from Valyu")?;
                        return Ok(Self::parse_response(&v, max_results));
                    }
                    if is_quota_status(status) {
                        last_err = anyhow!("Valyu HTTP {} quota_exhausted", status);
                        // Single hop to the backup key; after exhausting slots return error.
                        if idx + 1 < slots.len() {
                            continue;
                        }
                        return Err(last_err);
                    }
                    return Err(anyhow!("Valyu HTTP {}", status));
                }
                Err(_e) => {
                    // Only explicit 402/429 quota responses fail over; transport errors do not.
                    return Err(anyhow!("Valyu request failed"));
                }
            }
        }
        Err(last_err)
    }
}

#[async_trait]
impl SourceAdapter for ValyuAdapter {
    fn id(&self) -> &str {
        "valyu"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Valyu Deep Research Search (Dual-key Pool)"
    }

    fn dialect_hint(&self) -> &str {
        "Valyu search (VALYU_API_KEY_WORK primary -> VALYU_API_KEY_PERSONAL backup, same-call 402/429 failover; VALYU_API_KEY single-key fallback)."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let keys = self.secrets.get_valyu_api_keys().await;
        if keys.is_empty() {
            return Err(anyhow!(
                "missing_config: VALYU_API_KEY_WORK / VALYU_API_KEY_PERSONAL not configured"
            ));
        }
        let mut slots = Vec::new();
        if let Some(k) = keys.first() {
            slots.push(("work".to_string(), k.clone()));
        }
        if let Some(k) = keys.get(1) {
            slots.push(("personal".to_string(), k.clone()));
        }
        self.search_with_slots(query, max_results, &slots).await
    }
}
