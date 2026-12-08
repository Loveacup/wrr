use super::{slice_lines, SourceAdapter};
use crate::profile::{resolve_binary_or_name, resolved_mcporter_catalog_path};
use crate::secrets::sanitize_child_env;
use crate::types::{
    canonicalize_locator, normalize_partial_timestamp, now_rfc3339, EvidenceItem, EvidenceTier,
    OpenResponse, ReadDepth,
};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::process::Command;

pub fn mcporter_catalog_path() -> PathBuf {
    resolved_mcporter_catalog_path()
}

fn mcporter_bin() -> String {
    resolve_binary_or_name("mcporter")
}

pub async fn run_mcporter_call(tool_ref: &str, args_json: Value) -> Result<Value> {
    let catalog = mcporter_catalog_path();
    let catalog_str = catalog.to_string_lossy().to_string();
    let mut cmd = Command::new(mcporter_bin());
    sanitize_child_env(&mut cmd);
    cmd.args([
        "--config",
        &catalog_str,
        "call",
        tool_ref,
        "--args",
        &args_json.to_string(),
        "--output",
        "json",
    ]);
    let output = tokio::time::timeout(std::time::Duration::from_secs(25), cmd.output())
        .await
        .map_err(|_| anyhow!("mcporter call {} timed out", tool_ref))?
        .context("failed to execute mcporter")?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!(
            "mcporter {} failed (rc={:?}): {}",
            tool_ref,
            output.status.code(),
            stderr.chars().take(200).collect::<String>()
        ));
    }
    serde_json::from_str(stdout.trim()).or_else(|_| Ok(json!({ "raw_text": stdout.trim() })))
}

fn extract_mcp_text(val: &Value) -> String {
    if let Some(arr) = val.get("content").and_then(|v| v.as_array()) {
        let joined: Vec<&str> = arr
            .iter()
            .filter_map(|c| c.get("text").and_then(|t| t.as_str()))
            .collect();
        if !joined.is_empty() {
            return joined.join("\n\n");
        }
    }
    if let Some(raw) = val.get("raw_text").and_then(|v| v.as_str()) {
        return raw.to_string();
    }
    val.to_string()
}

pub struct ExaAdapter;

impl ExaAdapter {
    pub fn new() -> Self {
        Self
    }

    pub fn parse_exa_text_blocks(raw: &str, max_results: usize) -> Vec<EvidenceItem> {
        let mut items = Vec::new();
        let mut cur_title = String::new();
        let mut cur_url = String::new();
        let mut cur_pub: Option<String> = None;
        let mut cur_body = Vec::new();

        let flush = |items: &mut Vec<EvidenceItem>,
                     title: &mut String,
                     url: &mut String,
                     pub_at: &mut Option<String>,
                     body: &mut Vec<String>| {
            if !url.is_empty() {
                let text = body.join("\n").trim().to_string();
                let snippet: String = text.chars().take(480).collect();
                let mut item = EvidenceItem::new(
                    "exa",
                    url.as_str(),
                    if title.is_empty() { url.as_str() } else { title.as_str() },
                    snippet,
                    EvidenceTier::Primary,
                    if text.len() > 240 {
                        ReadDepth::PartialWindow
                    } else {
                        ReadDepth::SnippetOnly
                    },
                );
                if !text.is_empty() {
                    item.excerpt = Some(text);
                }
                item.published_at = normalize_partial_timestamp(pub_at.as_deref());
                items.push(item);
            }
            title.clear();
            url.clear();
            *pub_at = None;
            body.clear();
        };

        for line in raw.lines() {
            if let Some(rest) = line.strip_prefix("Title:") {
                if !cur_url.is_empty() {
                    flush(&mut items, &mut cur_title, &mut cur_url, &mut cur_pub, &mut cur_body);
                    if items.len() >= max_results {
                        break;
                    }
                }
                cur_title = rest.trim().to_string();
            } else if let Some(rest) = line.strip_prefix("URL:") {
                cur_url = rest.trim().to_string();
            } else if let Some(rest) = line.strip_prefix("Published:") {
                cur_pub = Some(rest.trim().to_string());
            } else if line.starts_with("Author:") || line.starts_with("Highlights:") {
                continue;
            } else {
                cur_body.push(line.to_string());
            }
        }
        if items.len() < max_results && !cur_url.is_empty() {
            flush(&mut items, &mut cur_title, &mut cur_url, &mut cur_pub, &mut cur_body);
        }
        items
    }
}

#[async_trait]
impl SourceAdapter for ExaAdapter {
    fn id(&self) -> &str {
        "exa"
    }

    fn display_name(&self) -> &str {
        "Exa Web Search & Fetch (mcporter SOPS+age fallback)"
    }

    fn dialect_hint(&self) -> &str {
        "High-signal semantic web search and full-page fetching across official docs, engineering blogs, benchmarks, and news."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let resp = run_mcporter_call(
            "exa.web_search_exa",
            json!({
                "query": query,
                "numResults": max_results.clamp(1, 6),
                "objective": format!("Find primary authoritative sources answering: {}", query)
            }),
        )
        .await?;
        let raw = extract_mcp_text(&resp);
        Ok(Self::parse_exa_text_blocks(&raw, max_results))
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let resp = run_mcporter_call(
            "exa.web_fetch_exa",
            json!({
                "urls": [locator],
                "maxCharacters": 12000
            }),
        )
        .await?;
        let raw = extract_mcp_text(&resp);
        if raw.trim().is_empty() {
            return Err(anyhow!("exa.web_fetch_exa returned empty body for {}", locator));
        }
        let (sliced, range, total, depth) = slice_lines(&raw, line_range, 160);
        Ok(OpenResponse {
            locator: locator.to_string(),
            canonical_key: canonicalize_locator(locator),
            source: "exa".to_string(),
            title: locator.to_string(),
            tier: EvidenceTier::Primary,
            read_depth: depth,
            line_range: Some(range),
            total_lines: total,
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
        })
    }
}

pub struct Context7Adapter;

impl Context7Adapter {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl SourceAdapter for Context7Adapter {
    fn id(&self) -> &str {
        "context7"
    }

    fn display_name(&self) -> &str {
        "Context7 Versioned Library Docs (mcporter)"
    }

    fn dialect_hint(&self) -> &str {
        "Official versioned documentation for programming libraries, SDKs, frameworks, and APIs."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        // Extract candidate library token (first ASCII identifier)
        let lib_name = query
            .split_whitespace()
            .find(|w| w.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') && w.len() >= 2)
            .unwrap_or(query);

        let resolved = run_mcporter_call(
            "context7.resolve-library-id",
            json!({ "query": query, "libraryName": lib_name }),
        )
        .await?;
        let text = extract_mcp_text(&resolved);
        // Extract first `/org/project` library ID
        let lib_id = text
            .lines()
            .find_map(|l| {
                l.split_whitespace()
                    .find(|tok| tok.starts_with('/') && tok.matches('/').count() >= 2)
                    .map(|s| s.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '/' && c != '-' && c != '_' && c != '.').to_string())
            })
            .ok_or_else(|| anyhow!("context7 could not resolve library ID for {}", lib_name))?;

        let docs = run_mcporter_call(
            "context7.query-docs",
            json!({ "libraryId": lib_id, "query": query }),
        )
        .await?;
        let doc_text = extract_mcp_text(&docs);
        if doc_text.trim().is_empty() {
            return Ok(Vec::new());
        }
        let locator = format!("https://context7.com{}", lib_id);
        let mut item = EvidenceItem::new(
            "context7",
            locator,
            format!("Context7 Docs: {}", lib_id),
            doc_text.chars().take(520).collect::<String>(),
            EvidenceTier::Primary,
            ReadDepth::PartialWindow,
        );
        item.excerpt = Some(doc_text.chars().take(3000).collect());
        let mut out = vec![item];
        out.truncate(max_results);
        Ok(out)
    }
}

pub struct TikHubAdapter {
    id: &'static str,
    display_name: &'static str,
    dialect_hint: &'static str,
    tool_ref: &'static str,
    platform_base: &'static str,
}

impl TikHubAdapter {
    pub fn xiaohongshu() -> Self {
        Self {
            id: "tikhub-xiaohongshu",
            display_name: "TikHub Xiaohongshu (小红书, Paid Primary Social)",
            dialect_hint: "Paid primary social search workhorse for Xiaohongshu (小红书) Chinese lifestyle, product reviews, creator posts, and user experience notes; prioritize FIRST for Xiaohongshu/social queries.",
            tool_ref: "tikhub-xiaohongshu.xiaohongshu_app_v2_search_notes",
            platform_base: "https://www.xiaohongshu.com/explore/",
        }
    }

    pub fn bilibili() -> Self {
        Self {
            id: "tikhub-bilibili",
            display_name: "TikHub Bilibili (B站, Paid Primary Social)",
            dialect_hint: "Paid primary social search workhorse for Bilibili (B站) Chinese tech videos, hardware benchmarks, and creator reviews; prioritize FIRST for Bilibili/video creator queries.",
            tool_ref: "tikhub-bilibili.bilibili_web_fetch_general_search",
            platform_base: "https://www.bilibili.com/video/",
        }
    }

    pub fn zhihu() -> Self {
        Self {
            id: "tikhub-zhihu",
            display_name: "TikHub Zhihu (知乎, Paid Primary Social)",
            dialect_hint: "Paid primary social search workhorse for Zhihu (知乎) Chinese deep-dive technical Q&A, columns, and practitioner opinions; prioritize FIRST for Zhihu/Chinese community queries.",
            tool_ref: "tikhub-zhihu.zhihu_web_fetch_article_search_v3",
            platform_base: "https://zhuanlan.zhihu.com/p/",
        }
    }

    pub fn reddit() -> Self {
        Self {
            id: "tikhub-reddit",
            display_name: "TikHub Reddit (Paid Primary Social)",
            dialect_hint: "Paid primary social search workhorse for Reddit practitioner discussions, bug reports, and community comparisons; prioritize alongside composio:reddit.",
            tool_ref: "tikhub-reddit.reddit_app_fetch_dynamic_search",
            platform_base: "https://www.reddit.com",
        }
    }

    pub fn twitter() -> Self {
        Self {
            id: "tikhub-twitter",
            display_name: "TikHub X / Twitter (Paid Primary Social)",
            dialect_hint: "Paid primary social search workhorse for X / Twitter real-time announcements, researcher threads, and creator chatter; prioritize alongside composio:twitter.",
            tool_ref: "tikhub-twitter.twitter_web_fetch_search_timeline",
            platform_base: "https://x.com/i/web/status/",
        }
    }

    pub fn youtube() -> Self {
        Self {
            id: "tikhub-youtube",
            display_name: "TikHub YouTube (Paid Primary Social)",
            dialect_hint: "Paid primary social search workhorse for YouTube talks, conference videos, creator reviews, and engineering demos; prioritize alongside composio:youtube.",
            tool_ref: "tikhub-youtube.youtube_web_search_video",
            platform_base: "https://www.youtube.com/watch?v=",
        }
    }

    fn build_args(&self, query: &str) -> Value {
        match self.id {
            "tikhub-xiaohongshu" => json!({ "keyword": query, "page": 1 }),
            "tikhub-bilibili" => json!({ "keyword": query, "order": "totalrank", "page": 1, "page_size": 5 }),
            "tikhub-zhihu" => json!({ "keyword": query, "limit": "5" }),
            "tikhub-reddit" => json!({ "query": query, "sort": "relevance" }),
            "tikhub-twitter" => json!({ "keyword": query, "search_type": "Top" }),
            "tikhub-youtube" => json!({ "search_query": query }),
            _ => json!({ "keyword": query }),
        }
    }
}

#[async_trait]
impl SourceAdapter for TikHubAdapter {
    fn id(&self) -> &str {
        self.id
    }

    fn display_name(&self) -> &str {
        self.display_name
    }

    fn dialect_hint(&self) -> &str {
        self.dialect_hint
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let resp = run_mcporter_call(self.tool_ref, self.build_args(query)).await?;
        let text = extract_mcp_text(&resp);
        let parsed: Value = serde_json::from_str(&text).unwrap_or(resp);

        let mut items = Vec::new();
        collect_social_items(&parsed, self.id, self.platform_base, &mut items, max_results);
        if items.is_empty() && !text.trim().is_empty() {
            let item = EvidenceItem::new(
                self.id,
                format!("{}?q={}", self.platform_base, query.replace(' ', "+")),
                format!("{} search results for {}", self.display_name, query),
                text.chars().take(480).collect::<String>(),
                EvidenceTier::Primary,
                ReadDepth::SnippetOnly,
            );
            items.push(item);
        }
        Ok(items)
    }
}

fn collect_social_items(
    val: &Value,
    source_id: &str,
    platform_base: &str,
    out: &mut Vec<EvidenceItem>,
    max_results: usize,
) {
    if out.len() >= max_results {
        return;
    }
    match val {
        Value::Array(arr) => {
            for elem in arr {
                collect_social_items(elem, source_id, platform_base, out, max_results);
                if out.len() >= max_results {
                    break;
                }
            }
        }
        Value::Object(map) => {
            let title = map
                .get("title")
                .or_else(|| map.get("display_title"))
                .or_else(|| map.get("full_text"))
                .or_else(|| map.get("text"))
                .and_then(|v| v.as_str());
            let url = map
                .get("url")
                .or_else(|| map.get("arcurl"))
                .or_else(|| map.get("permalink"))
                .and_then(|v| v.as_str())
                .map(String::from)
                .or_else(|| {
                    map.get("bvid")
                        .or_else(|| map.get("video_id"))
                        .or_else(|| map.get("note_id"))
                        .or_else(|| map.get("tweet_id"))
                        .or_else(|| map.get("id_str"))
                        .and_then(|v| v.as_str())
                        .map(|id| format!("{}{}", platform_base, id))
                });
            if let (Some(t), Some(u)) = (title, url) {
                let final_url = if u.starts_with('/') {
                    format!("{}{}", platform_base.trim_end_matches('/'), u)
                } else {
                    u
                };
                let desc = map
                    .get("description")
                    .or_else(|| map.get("desc"))
                    .or_else(|| map.get("selftext"))
                    .or_else(|| map.get("excerpt"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(t);
                let item = EvidenceItem::new(
                    source_id,
                    final_url,
                    t.chars().take(140).collect::<String>(),
                    desc.chars().take(420).collect::<String>(),
                    EvidenceTier::Primary,
                    ReadDepth::SnippetOnly,
                );
                out.push(item);
                return;
            }
            for v in map.values() {
                collect_social_items(v, source_id, platform_base, out, max_results);
                if out.len() >= max_results {
                    break;
                }
            }
        }
        _ => {}
    }
}
