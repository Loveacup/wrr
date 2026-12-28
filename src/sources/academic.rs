use super::endpoint_guard::{no_redirect_client, openalex_credential_url_allowed, resolve_loopback_or_official, NoRedirectClient};
use super::{slice_lines, SourceAdapter};
use crate::secrets::SecretStore;
use crate::telemetry::record_operation;
use crate::types::{
    canonicalize_locator, normalize_partial_timestamp, now_rfc3339, EvidenceItem, EvidenceTier,
    FaultClass, OpenResponse, ReadDepth,
};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::Instant;
use tokio::sync::Semaphore;

static OPENALEX_POLITE_POOL: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(1)));
const OPENALEX_MAX_429_RETRIES: usize = 1;
const OPENALEX_RETRY_BACKOFF_MS: u64 = 25;

pub fn openalex_retry_policy() -> (usize, u64) {
    (OPENALEX_MAX_429_RETRIES, OPENALEX_RETRY_BACKOFF_MS)
}

#[derive(Debug, Clone)]
pub struct CitationEdge {
    pub locator: String,
    pub title: String,
    pub year: Option<i64>,
    pub cited_by_count: u64,
}

pub struct AcademicAdapter {
    client: NoRedirectClient,
    secrets: SecretStore,
    openalex_base: String,
    arxiv_base: String,
}

impl AcademicAdapter {
    pub fn new() -> Self {
        Self::with_bases("https://api.openalex.org", "https://export.arxiv.org")
    }

    pub fn with_secrets(secrets: SecretStore) -> Self {
        Self::with_bases_and_secrets("https://api.openalex.org", "https://export.arxiv.org", secrets)
    }

    pub fn new_with_secrets(secrets: SecretStore) -> Self {
        Self::with_secrets(secrets)
    }

    pub fn openalex_base(&self) -> &str {
        &self.openalex_base
    }

    pub fn with_bases(openalex_base: impl Into<String>, arxiv_base: impl Into<String>) -> Self {
        Self::with_bases_and_secrets(
            openalex_base,
            arxiv_base,
            SecretStore::from_in_memory(std::collections::HashMap::new()),
        )
    }

    pub fn with_bases_and_secrets(
        openalex_base: impl Into<String>,
        arxiv_base: impl Into<String>,
        secrets: SecretStore,
    ) -> Self {
        let client = no_redirect_client(18);
        let openalex_base = resolve_loopback_or_official(
            "openalex",
            &openalex_base.into(),
            "https://api.openalex.org",
        );
        let arxiv_raw = arxiv_base.into();
        let arxiv_base = if super::endpoint_guard::is_loopback_url(&arxiv_raw) {
            arxiv_raw.trim_end_matches('/').to_string()
        } else {
            "https://export.arxiv.org".to_string()
        };
        Self {
            client,
            secrets,
            openalex_base,
            arxiv_base,
        }
    }

    /// Sends OpenAlex credentials only to the official OpenAlex origin (or a loopback test stub).
    async fn openalex_get(&self, url: &str) -> Result<reqwest::Response> {
        let mut req = self.client.get(url)?;
        if openalex_credential_url_allowed(url) {
            if let Some(key) = self.secrets.get_openalex_api_key().await {
                req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {}", key));
            }
        }
        let resp = req.send().await?;
        crate::quota_ledger::capture_openalex_headers(resp.headers());
        Ok(resp)
    }

    pub fn detect_doi(text: &str) -> Option<String> {
        static RE_DOI: OnceLock<Regex> = OnceLock::new();
        let re = RE_DOI
            .get_or_init(|| Regex::new(r"(?i)\b(10\.\d{4,9}/[-._;()/:A-Z0-9]+)\b").unwrap());
        re.captures(text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim_end_matches(|c| c == '.' || c == ',' || c == ')').to_string())
    }

    pub fn detect_arxiv_id(text: &str) -> Option<String> {
        static RE_ARXIV: OnceLock<Regex> = OnceLock::new();
        let re = RE_ARXIV.get_or_init(|| {
            Regex::new(r"(?i)(?:arxiv[:\s/]+|arxiv\.org/(?:abs|pdf)/)?(\d{4}\.\d{4,5}(?:v\d+)?)\b")
                .unwrap()
        });
        re.captures(text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
    }

    pub fn detect_openalex_id(text: &str) -> Option<String> {
        static RE_OA: OnceLock<Regex> = OnceLock::new();
        let re = RE_OA.get_or_init(|| {
            Regex::new(r"(?i)(?:https?://(?:api\.)?openalex\.org/(?:works/)?|\b)(W\d{6,})\b")
                .unwrap()
        });
        re.captures(text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_ascii_uppercase())
    }

    pub fn is_academic_locator(locator: &str) -> bool {
        let low = locator.trim().to_ascii_lowercase();
        low.contains("arxiv.org/")
            || low.starts_with("arxiv:")
            || low.contains("doi.org/")
            || low.starts_with("doi:")
            || low.starts_with("10.")
            || low.contains("openalex.org/")
            || Self::detect_openalex_id(locator).is_some()
    }

    /// Parses an OpenAlex Work JSON into a rich 4D `EvidenceItem`, preserving retraction flag,
    /// venue, cited_by_count, 3-state timestamps, and backward `referenced_works`.
    pub fn parse_openalex_work(
        w: &Value,
        forward_citations: Vec<CitationEdge>,
    ) -> Option<EvidenceItem> {
        let oa_id_url = w.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let doi_url = w.get("doi").and_then(|v| v.as_str()).unwrap_or("");
        let locator = if !doi_url.is_empty() {
            doi_url.to_string()
        } else if !oa_id_url.is_empty() {
            oa_id_url.to_string()
        } else {
            return None;
        };

        let raw_title = w
            .get("display_name")
            .or_else(|| w.get("title"))
            .and_then(|v| v.as_str())
            .unwrap_or(&locator);
        let retracted = w
            .get("is_retracted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let title = if retracted {
            format!("[RETRACTED] {}", raw_title)
        } else {
            raw_title.to_string()
        };

        let abstract_text = reconstruct_inverted_index(w.get("abstract_inverted_index"));
        let cited_by = w
            .get("cited_by_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let venue = w
            .pointer("/primary_location/source/display_name")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");

        let backward_refs: Vec<String> = w
            .get("referenced_works")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .take(8)
                    .collect()
            })
            .unwrap_or_default();

        let retracted_tag = if retracted { "[RETRACTED] " } else { "" };
        let snippet = if !abstract_text.is_empty() {
            format!(
                "{}[venue={}, cited_by={}, retracted={}] {}",
                retracted_tag,
                venue,
                cited_by,
                retracted,
                abstract_text.chars().take(480).collect::<String>()
            )
        } else {
            format!(
                "{}OpenAlex work (venue={}, cited_by={}, retracted={})",
                retracted_tag, venue, cited_by, retracted
            )
        };

        let mut item = EvidenceItem::new(
            "academic",
            &locator,
            title,
            snippet,
            EvidenceTier::Primary,
            if abstract_text.is_empty() {
                ReadDepth::SnippetOnly
            } else {
                ReadDepth::PartialWindow
            },
        );
        if !abstract_text.is_empty() {
            item.excerpt = Some(abstract_text);
        }
        // Lower base quality weight cleanly when retracted
        if retracted {
            item.relevance_score = 0.15;
        }

        // Three-state time separation: prefer exact publication_date, fallback to year-only WITHOUT fabricating month/day!
        item.published_at =
            normalize_partial_timestamp(w.get("publication_date").and_then(|v| v.as_str()))
                .or_else(|| {
                    w.get("publication_year")
                        .and_then(|v| v.as_i64())
                        .map(|y| y.to_string())
                });
        item.updated_at =
            normalize_partial_timestamp(w.get("updated_date").and_then(|v| v.as_str()));

        // Bidirectional citation leads: backward references + forward citing works
        let mut leads = Vec::new();
        let mut seen = HashSet::new();
        for f in &forward_citations {
            if seen.insert(f.locator.clone()) {
                leads.push(f.locator.clone());
            }
        }
        for r in &backward_refs {
            if seen.insert(r.clone()) {
                leads.push(r.clone());
            }
        }
        item.extracted_leads = leads;

        let fwd_json: Vec<Value> = forward_citations
            .iter()
            .map(|c| {
                json!({
                    "locator": c.locator,
                    "title": c.title,
                    "year": c.year,
                    "cited_by_count": c.cited_by_count
                })
            })
            .collect();

        item.metadata = json!({
            "provider": "openalex",
            "openalex_id": oa_id_url,
            "doi": doi_url,
            "venue": venue,
            "cited_by_count": cited_by,
            "is_retracted": retracted,
            "backward_references": backward_refs,
            "forward_citations": fwd_json,
        });
        Some(item)
    }

    async fn fetch_forward_citations(&self, openalex_short_id: &str) -> Vec<CitationEdge> {
        let url = format!(
            "{}/works?filter=cites:{}&sort=cited_by_count:desc&per-page=5",
            self.openalex_base,
            openalex_short_id
        );
        let t0 = Instant::now();
        let Ok(resp) = self.openalex_get(&url).await else {
            return Vec::new();
        };
        if resp.status().as_u16() == 429 {
            record_operation(
                "openalex",
                t0.elapsed().as_millis() as u64,
                false,
                FaultClass::UpstreamDegraded,
                "http_429_rate_limited",
                "OpenAlex forward citations HTTP 429",
            );
            return Vec::new();
        }
        if !resp.status().is_success() {
            return Vec::new();
        }
        let Ok(body) = resp.json::<Value>().await else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(arr) = body.get("results").and_then(|v| v.as_array()) {
            for w in arr.iter().take(5) {
                let loc = w
                    .get("id")
                    .and_then(|v| v.as_str())
                    .or_else(|| w.get("doi").and_then(|v| v.as_str()))
                    .unwrap_or("");
                if loc.is_empty() {
                    continue;
                }
                let title = w
                    .get("display_name")
                    .or_else(|| w.get("title"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(loc)
                    .to_string();
                let year = w.get("publication_year").and_then(|v| v.as_i64());
                let cited = w.get("cited_by_count").and_then(|v| v.as_u64()).unwrap_or(0);
                out.push(CitationEdge {
                    locator: loc.to_string(),
                    title,
                    year,
                    cited_by_count: cited,
                });
            }
        }
        out
    }

    async fn fetch_openalex_exact_work(&self, locator_or_query: &str) -> Result<Option<Value>> {
        let url = if let Some(wid) = Self::detect_openalex_id(locator_or_query) {
            format!("{}/works/{}", self.openalex_base, wid)
        } else if let Some(doi) = Self::detect_doi(locator_or_query) {
            format!("{}/works/https://doi.org/{}", self.openalex_base, doi)
        } else if let Some(aid) = Self::detect_arxiv_id(locator_or_query) {
            let clean_aid = aid.split('v').next().unwrap_or(&aid);
            format!(
                "{}/works/https://doi.org/10.48550/arXiv.{}",
                self.openalex_base,
                clean_aid
            )
        } else {
            return Ok(None);
        };

        let t0 = Instant::now();
        let mut resp = None;
        for attempt in 0..=OPENALEX_MAX_429_RETRIES {
            let candidate = self.openalex_get(&url).await?;
            if candidate.status().as_u16() != 429 || attempt == OPENALEX_MAX_429_RETRIES {
                resp = Some(candidate);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(OPENALEX_RETRY_BACKOFF_MS << attempt)).await;
        }
        let resp = resp.expect("OpenAlex bounded retry always records a response");
        let status = resp.status().as_u16();
        if status == 429 {
            record_operation(
                "openalex",
                t0.elapsed().as_millis() as u64,
                false,
                FaultClass::UpstreamDegraded,
                "http_429_rate_limited_after_retry",
                "OpenAlex exact work lookup HTTP 429 after bounded retry",
            );
            return Err(anyhow!("OpenAlex HTTP 429 rate limited after retry"));
        }
        if !resp.status().is_success() {
            return Ok(None);
        }
        let body: Value = resp.json().await?;
        if body.get("id").is_some() {
            Ok(Some(body))
        } else {
            Ok(None)
        }
    }

    pub async fn search_openalex_strict(
        &self,
        query: &str,
        max_results: usize,
    ) -> Result<Vec<EvidenceItem>> {
        // OpenAlex polite pool: one in-flight request per process avoids burst 429s.
        let _permit = OPENALEX_POLITE_POOL
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow!("OpenAlex polite pool closed"))?;
        if let Some(w) = self.fetch_openalex_exact_work(query).await? {
            let wid = w
                .get("id")
                .and_then(|v| v.as_str())
                .and_then(Self::detect_openalex_id);
            let fwd = match wid {
                Some(ref id) => self.fetch_forward_citations(id).await,
                None => Vec::new(),
            };
            return Ok(Self::parse_openalex_work(&w, fwd).into_iter().collect());
        }

        let encoded = url::form_urlencoded::byte_serialize(query.as_bytes()).collect::<String>();
        let url = format!(
            "{}/works?search={}&per-page={}",
            self.openalex_base,
            encoded,
            max_results.clamp(1, 5)
        );
        let t0 = Instant::now();
        let mut resp = None;
        for attempt in 0..=OPENALEX_MAX_429_RETRIES {
            let candidate = self.openalex_get(&url).await?;
            if candidate.status().as_u16() != 429 || attempt == OPENALEX_MAX_429_RETRIES {
                resp = Some(candidate);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(OPENALEX_RETRY_BACKOFF_MS << attempt)).await;
        }
        let resp = resp.expect("OpenAlex bounded retry always records a response");
        if resp.status().as_u16() == 429 {
            record_operation(
                "openalex",
                t0.elapsed().as_millis() as u64,
                false,
                FaultClass::UpstreamDegraded,
                "http_429_rate_limited_after_retry",
                "OpenAlex search HTTP 429 after bounded retry",
            );
            return Err(anyhow!("OpenAlex HTTP 429 rate limited after retry"));
        }
        if !resp.status().is_success() {
            return Ok(Vec::new());
        }
        let body: Value = resp.json().await?;
        let works = body
            .get("results")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let mut items = Vec::new();
        for (idx, w) in works.iter().enumerate() {
            // Fetch forward citations for top work during search to populate citation graph trails
            let fwd = if idx == 0 {
                if let Some(wid) = w
                    .get("id")
                    .and_then(|v| v.as_str())
                    .and_then(Self::detect_openalex_id)
                {
                    self.fetch_forward_citations(&wid).await
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
            if let Some(item) = Self::parse_openalex_work(w, fwd) {
                items.push(item);
            }
        }
        Ok(items)
    }

    async fn search_openalex(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        match self.search_openalex_strict(query, max_results).await {
            Ok(items) => Ok(items),
            Err(e) if e.to_string().contains("429") => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    async fn fetch_crossref_doi(&self, doi: &str) -> Result<Option<EvidenceItem>> {
        let url = format!("https://api.crossref.org/works/{}", doi);
        let t0 = Instant::now();
        let resp = self.client.get(&url)?.send().await?;
        if resp.status().as_u16() == 429 {
            record_operation(
                "academic",
                t0.elapsed().as_millis() as u64,
                false,
                FaultClass::UpstreamDegraded,
                "http_429_rate_limited",
                "Crossref HTTP 429",
            );
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Ok(None);
        }
        let body: Value = resp.json().await?;
        let Some(msg) = body.get("message") else {
            return Ok(None);
        };
        let title = msg
            .pointer("/title/0")
            .and_then(|v| v.as_str())
            .unwrap_or(doi)
            .to_string();
        let locator = msg
            .get("URL")
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_else(|| format!("https://doi.org/{}", doi));
        let venue = msg
            .pointer("/container-title/0")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let cited_by = msg
            .get("is-referenced-by-count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let abstract_raw = msg.get("abstract").and_then(|v| v.as_str()).unwrap_or("");
        let snippet = format!(
            "[Crossref | venue={}, cited_by={}] {}",
            venue,
            cited_by,
            abstract_raw.chars().take(420).collect::<String>()
        );
        let mut item = EvidenceItem::new(
            "academic",
            &locator,
            title,
            snippet,
            EvidenceTier::Primary,
            if abstract_raw.is_empty() {
                ReadDepth::SnippetOnly
            } else {
                ReadDepth::PartialWindow
            },
        );
        if !abstract_raw.is_empty() {
            item.excerpt = Some(abstract_raw.to_string());
        }
        if let Some(parts) = msg
            .pointer("/published/date-parts/0")
            .and_then(|v| v.as_array())
        {
            let nums: Vec<i64> = parts.iter().filter_map(|n| n.as_i64()).collect();
            let date_str = match nums.as_slice() {
                [y] => Some(format!("{:04}", y)),
                [y, m] => Some(format!("{:04}-{:02}", y, m)),
                [y, m, d, ..] => Some(format!("{:04}-{:02}-{:02}", y, m, d)),
                _ => None,
            };
            item.published_at = normalize_partial_timestamp(date_str.as_deref());
        }
        item.metadata = json!({
            "provider": "crossref",
            "doi": doi,
            "venue": venue,
            "cited_by_count": cited_by,
            "is_retracted": false
        });
        Ok(Some(item))
    }

    async fn fetch_semantic_scholar(&self, locator_or_query: &str) -> Result<Option<EvidenceItem>> {
        let paper_id = if let Some(doi) = Self::detect_doi(locator_or_query) {
            format!("DOI:{}", doi)
        } else if let Some(aid) = Self::detect_arxiv_id(locator_or_query) {
            let clean = aid.split('v').next().unwrap_or(&aid);
            format!("ARXIV:{}", clean)
        } else {
            return Ok(None);
        };
        let url = format!(
            "https://api.semanticscholar.org/graph/v1/paper/{}?fields=title,abstract,year,venue,citationCount,url",
            paper_id
        );
        let t0 = Instant::now();
        let resp = self.client.get(&url)?.send().await?;
        if resp.status().as_u16() == 429 {
            record_operation(
                "academic",
                t0.elapsed().as_millis() as u64,
                false,
                FaultClass::UpstreamDegraded,
                "http_429_rate_limited",
                "Semantic Scholar HTTP 429",
            );
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Ok(None);
        }
        let body: Value = resp.json().await?;
        let Some(title) = body.get("title").and_then(|v| v.as_str()) else {
            return Ok(None);
        };
        let abs = body.get("abstract").and_then(|v| v.as_str()).unwrap_or("");
        let venue = body.get("venue").and_then(|v| v.as_str()).unwrap_or("unknown");
        let cited = body.get("citationCount").and_then(|v| v.as_u64()).unwrap_or(0);
        let locator = body
            .get("url")
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_else(|| format!("https://www.semanticscholar.org/paper/{}", paper_id));
        let mut item = EvidenceItem::new(
            "academic",
            &locator,
            title,
            format!(
                "[SemanticScholar | venue={}, cited_by={}] {}",
                venue,
                cited,
                abs.chars().take(420).collect::<String>()
            ),
            EvidenceTier::Primary,
            if abs.is_empty() {
                ReadDepth::SnippetOnly
            } else {
                ReadDepth::PartialWindow
            },
        );
        if !abs.is_empty() {
            item.excerpt = Some(abs.to_string());
        }
        item.published_at = body
            .get("year")
            .and_then(|v| v.as_i64())
            .map(|y| y.to_string());
        item.metadata = json!({
            "provider": "semantic_scholar",
            "venue": venue,
            "cited_by_count": cited,
            "is_retracted": false
        });
        Ok(Some(item))
    }

    pub async fn search_arxiv_strict(
        &self,
        query: &str,
        max_results: usize,
    ) -> Result<Vec<EvidenceItem>> {
        let url = if let Some(aid) = Self::detect_arxiv_id(query) {
            format!("{}/api/query?id_list={}", self.arxiv_base, aid)
        } else {
            let encoded = url::form_urlencoded::byte_serialize(query.as_bytes()).collect::<String>();
            format!(
                "{}/api/query?search_query=all:{}&max_results={}",
                self.arxiv_base,
                encoded,
                max_results.clamp(1, 5)
            )
        };
        let t0 = Instant::now();
        let resp = self.client.get(&url)?.send().await?;
        if resp.status().as_u16() == 429 {
            record_operation(
                "arxiv",
                t0.elapsed().as_millis() as u64,
                false,
                FaultClass::UpstreamDegraded,
                "http_429_rate_limited",
                "arXiv HTTP 429",
            );
            return Err(anyhow!("arXiv HTTP 429 rate limited"));
        }
        if !resp.status().is_success() {
            return Ok(Vec::new());
        }
        let xml = resp.text().await?;
        let doc = roxmltree::Document::parse(&xml)?;
        let mut items = Vec::new();
        for node in doc.descendants().filter(|n| n.has_tag_name("entry")) {
            let id = child_text(&node, "id").unwrap_or_default();
            if id.is_empty() {
                continue;
            }
            let title = child_text(&node, "title")
                .map(|s| collapse_ws(&s))
                .unwrap_or_else(|| id.clone());
            let summary = child_text(&node, "summary")
                .map(|s| collapse_ws(&s))
                .unwrap_or_default();
            let published = child_text(&node, "published");
            let updated = child_text(&node, "updated");

            let mut item = EvidenceItem::new(
                "academic",
                &id,
                title,
                summary.chars().take(480).collect::<String>(),
                EvidenceTier::Primary,
                if summary.is_empty() {
                    ReadDepth::SnippetOnly
                } else {
                    ReadDepth::PartialWindow
                },
            );
            if !summary.is_empty() {
                item.excerpt = Some(summary);
            }
            item.published_at = normalize_partial_timestamp(published.as_deref());
            item.updated_at = normalize_partial_timestamp(updated.as_deref());
            item.metadata = json!({ "provider": "arxiv", "is_retracted": false });
            items.push(item);
        }
        Ok(items)
    }

    async fn search_arxiv(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        match self.search_arxiv_strict(query, max_results).await {
            Ok(items) => Ok(items),
            Err(e) if e.to_string().contains("429") => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    async fn resolve_backward_ref_titles(&self, ref_urls: &[String]) -> Vec<(String, String)> {
        let ids: Vec<String> = ref_urls
            .iter()
            .filter_map(|u| Self::detect_openalex_id(u))
            .take(5)
            .collect();
        if ids.is_empty() {
            return Vec::new();
        }
        let filter = ids.join("|");
        let url = format!(
            "{}/works?filter=openalex_id:{}&per-page=5",
            self.openalex_base,
            filter
        );
        let Ok(resp) = self.openalex_get(&url).await else {
            return ref_urls
                .iter()
                .take(5)
                .map(|u| (u.clone(), u.clone()))
                .collect();
        };
        if !resp.status().is_success() {
            return ref_urls
                .iter()
                .take(5)
                .map(|u| (u.clone(), u.clone()))
                .collect();
        }
        let Ok(body) = resp.json::<Value>().await else {
            return ref_urls
                .iter()
                .take(5)
                .map(|u| (u.clone(), u.clone()))
                .collect();
        };
        let mut resolved = Vec::new();
        if let Some(arr) = body.get("results").and_then(|v| v.as_array()) {
            for w in arr {
                let loc = w.get("id").and_then(|v| v.as_str()).unwrap_or("");
                let title = w
                    .get("display_name")
                    .or_else(|| w.get("title"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(loc);
                if !loc.is_empty() {
                    resolved.push((loc.to_string(), title.to_string()));
                }
            }
        }
        if resolved.is_empty() {
            ref_urls
                .iter()
                .take(5)
                .map(|u| (u.clone(), u.clone()))
                .collect()
        } else {
            resolved
        }
    }
}

fn child_text(node: &roxmltree::Node, tag: &str) -> Option<String> {
    node.children()
        .find(|n| n.has_tag_name(tag))
        .and_then(|n| n.text())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn reconstruct_inverted_index(val: Option<&Value>) -> String {
    let Some(obj) = val.and_then(|v| v.as_object()) else {
        return String::new();
    };
    let mut pairs: Vec<(usize, &str)> = Vec::new();
    for (word, positions) in obj {
        if let Some(arr) = positions.as_array() {
            for p in arr {
                if let Some(idx) = p.as_u64() {
                    pairs.push((idx as usize, word.as_str()));
                }
            }
        }
    }
    pairs.sort_by_key(|(idx, _)| *idx);
    pairs
        .into_iter()
        .map(|(_, w)| w)
        .collect::<Vec<_>>()
        .join(" ")
}

#[async_trait]
impl SourceAdapter for AcademicAdapter {
    fn id(&self) -> &str {
        "academic"
    }

    fn display_name(&self) -> &str {
        "Academic 4D (OpenAlex + arXiv + Crossref/S2 + Bidirectional Citations)"
    }

    fn dialect_hint(&self) -> &str {
        "Scholarly papers, DOI/arXiv/OpenAlex W-ID resolution, bidirectional citation graph (referenced_works + cites:), venue/year, and retraction checks."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let half = (max_results / 2).max(2);
        let (oa_res, ax_res) = tokio::join!(
            self.search_openalex(query, half),
            self.search_arxiv(query, half)
        );
        let mut items = Vec::new();
        if let Ok(mut v) = oa_res {
            items.append(&mut v);
        }
        if let Ok(mut v) = ax_res {
            items.append(&mut v);
        }

        // Crossref / Semantic Scholar fallback when OpenAlex+arXiv returned empty on an exact DOI/arXiv query
        if items.is_empty() {
            if let Some(doi) = Self::detect_doi(query) {
                if let Ok(Some(cr)) = self.fetch_crossref_doi(&doi).await {
                    items.push(cr);
                }
            }
            if items.is_empty() {
                if let Ok(Some(s2)) = self.fetch_semantic_scholar(query).await {
                    items.push(s2);
                }
            }
        }
        items.truncate(max_results);
        Ok(items)
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        // 1. Try OpenAlex exact lookup first (works for W-IDs, DOIs, AND arXiv via 10.48550/arXiv.<id>)
        let mut primary_item = match self.fetch_openalex_exact_work(locator).await {
            Ok(Some(work)) => {
                let wid = work
                    .get("id")
                    .and_then(|v| v.as_str())
                    .and_then(Self::detect_openalex_id);
                let fwd = match wid {
                    Some(ref id) => self.fetch_forward_citations(id).await,
                    None => Vec::new(),
                };
                Self::parse_openalex_work(&work, fwd)
            }
            _ => None,
        };

        // 2. If arXiv locator and OpenAlex had no abstract or wasn't found, also pull arXiv entry
        if Self::detect_arxiv_id(locator).is_some() {
            if let Ok(ax_items) = self.search_arxiv(locator, 1).await {
                if let Some(ax) = ax_items.into_iter().next() {
                    match primary_item {
                        Some(ref mut oa_item) => {
                            if oa_item.excerpt.is_none() && ax.excerpt.is_some() {
                                oa_item.excerpt = ax.excerpt;
                            }
                        }
                        None => primary_item = Some(ax),
                    }
                }
            }
        }

        // 3. Fallback to Crossref / Semantic Scholar for exact DOI/arXiv
        if primary_item.is_none() {
            if let Some(doi) = Self::detect_doi(locator) {
                if let Ok(Some(cr)) = self.fetch_crossref_doi(&doi).await {
                    primary_item = Some(cr);
                }
            }
        }
        if primary_item.is_none() {
            if let Ok(Some(s2)) = self.fetch_semantic_scholar(locator).await {
                primary_item = Some(s2);
            }
        }

        // 4. Last fallback: OpenAlex search
        if primary_item.is_none() {
            if let Ok(oa_items) = self.search_openalex(locator, 1).await {
                primary_item = oa_items.into_iter().next();
            }
        }

        let first = primary_item
            .ok_or_else(|| anyhow!("academic paper not found for {}", locator))?;

        let back_refs: Vec<String> = first
            .metadata
            .get("backward_references")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let resolved_back = self.resolve_backward_ref_titles(&back_refs).await;

        let fwd_lines: Vec<String> = first
            .metadata
            .get("forward_citations")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|c| {
                        format!(
                            "- {} ({}, cited_by={}) — {}",
                            c.get("title").and_then(|v| v.as_str()).unwrap_or("unknown"),
                            c.get("year")
                                .and_then(|v| v.as_i64())
                                .map(|y| y.to_string())
                                .unwrap_or_else(|| "?".into()),
                            c.get("cited_by_count").and_then(|v| v.as_u64()).unwrap_or(0),
                            c.get("locator").and_then(|v| v.as_str()).unwrap_or("")
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();

        let back_lines: Vec<String> = resolved_back
            .iter()
            .map(|(u, t)| format!("- {} — {}", t, u))
            .collect();

        let venue = first
            .metadata
            .get("venue")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let cited_by = first
            .metadata
            .get("cited_by_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let retracted = first
            .metadata
            .get("is_retracted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let mut full = format!(
            "# {}\nLocator: {}\nVenue: {}\nPublished: {}\nUpdated: {}\nCited By: {}\nIs Retracted: {}\n\n## Abstract\n{}\n",
            first.title,
            first.locator,
            venue,
            first.published_at.as_deref().unwrap_or("unknown"),
            first.updated_at.as_deref().unwrap_or("unknown"),
            cited_by,
            retracted,
            first.best_text()
        );
        if !back_lines.is_empty() {
            full.push_str("\n## Top Backward References (referenced_works)\n");
            full.push_str(&back_lines.join("\n"));
            full.push('\n');
        }
        if !fwd_lines.is_empty() {
            full.push_str("\n## Top Forward Citing Works (cites:)\n");
            full.push_str(&fwd_lines.join("\n"));
            full.push('\n');
        }

        let (sliced, range, total, depth) = slice_lines(&full, line_range, 160);
        Ok(OpenResponse {
            locator: first.locator.clone(),
            canonical_key: canonicalize_locator(&first.locator),
            source: "academic".to_string(),
            title: first.title,
            tier: EvidenceTier::Primary,
            read_depth: depth,
            line_range: Some(range),
            total_lines: total,
            content: sliced,
            vault_zone: None,
            vault_status: None,
            wikilinks: Vec::new(),
            backlinks: Vec::new(),
            extracted_leads: first.extracted_leads,
            metadata: first.metadata,
            published_at: first.published_at,
            updated_at: first.updated_at,
            observed_at: now_rfc3339(),
            ..Default::default()

        })
    }
}

/// Physically isolated OpenAlex adapter (`quota_group = "openalex"`).
/// HTTP 429 on OpenAlex opens ONLY `openalex` / `@quota:openalex` and never affects `arxiv`.
pub struct OpenAlexAdapter {
    inner: AcademicAdapter,
}

impl OpenAlexAdapter {
    pub fn new() -> Self {
        Self {
            inner: AcademicAdapter::new(),
        }
    }

    pub fn with_secrets(secrets: SecretStore) -> Self {
        Self {
            inner: AcademicAdapter::with_secrets(secrets),
        }
    }

    pub fn new_with_secrets(secrets: SecretStore) -> Self {
        Self::with_secrets(secrets)
    }

    pub fn with_base(openalex_base: impl Into<String>) -> Self {
        Self {
            inner: AcademicAdapter::with_bases(openalex_base, "https://export.arxiv.org"),
        }
    }

    pub fn with_base_and_secrets(
        openalex_base: impl Into<String>,
        secrets: SecretStore,
    ) -> Self {
        Self {
            inner: AcademicAdapter::with_bases_and_secrets(
                openalex_base,
                "https://export.arxiv.org",
                secrets,
            ),
        }
    }

    pub fn openalex_base(&self) -> &str {
        self.inner.openalex_base()
    }

    pub(crate) async fn openalex_request_header(&self) -> Option<(&'static str, String)> {
        let url = self.inner.openalex_base();
        if !openalex_credential_url_allowed(url) {
            return None;
        }
        self.inner
            .secrets
            .get_openalex_api_key()
            .await
            .map(|key| ("Authorization", format!("Bearer {}", key)))
    }
}

#[async_trait]
impl SourceAdapter for OpenAlexAdapter {
    fn id(&self) -> &str {
        "openalex"
    }

    fn display_name(&self) -> &str {
        "OpenAlex (isolated academic bucket)"
    }

    fn dialect_hint(&self) -> &str {
        "Scholarly papers, DOI/OpenAlex W-ID resolution, bidirectional citations, retraction flags."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let mut items = self.inner.search_openalex_strict(query, max_results).await?;
        for it in &mut items {
            it.source = "openalex".to_string();
        }
        Ok(items)
    }

    async fn credential_header(&self) -> Option<(&'static str, String)> {
        self.openalex_request_header().await
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let mut resp = self.inner.open(locator, line_range).await?;
        resp.source = "openalex".to_string();
        Ok(resp)
    }
}

/// Physically isolated arXiv adapter (`quota_group = "arxiv"`).
/// Completely unaffected by OpenAlex HTTP 429 cooldowns.
pub struct ArxivAdapter {
    inner: AcademicAdapter,
}

impl ArxivAdapter {
    pub fn new() -> Self {
        Self {
            inner: AcademicAdapter::new(),
        }
    }

    pub fn with_base(arxiv_base: impl Into<String>) -> Self {
        Self {
            inner: AcademicAdapter::with_bases("https://api.openalex.org", arxiv_base),
        }
    }
}

#[async_trait]
impl SourceAdapter for ArxivAdapter {
    fn id(&self) -> &str {
        "arxiv"
    }

    fn display_name(&self) -> &str {
        "arXiv (isolated academic bucket)"
    }

    fn dialect_hint(&self) -> &str {
        "Preprints by arXiv ID or keyword query."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let mut items = self.inner.search_arxiv_strict(query, max_results).await?;
        for it in &mut items {
            it.source = "arxiv".to_string();
        }
        Ok(items)
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let mut resp = self.inner.open(locator, line_range).await?;
        resp.source = "arxiv".to_string();
        Ok(resp)
    }
}
