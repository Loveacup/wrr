use super::composio::ComposioRedditAdapter;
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
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Stdio;
use tokio::process::Command;

pub fn mcporter_catalog_path() -> PathBuf {
    resolved_mcporter_catalog_path()
}

/// Offline catalog check: returns `true` when `catalog_path` is a valid JSON file containing
/// `server_id` under `mcpServers` or `servers` (zero network or paid API probes).
pub fn mcporter_catalog_has_server(catalog_path: &std::path::Path, server_id: &str) -> bool {
    let Ok(raw) = std::fs::read_to_string(catalog_path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    val.get("mcpServers")
        .and_then(|v| v.as_object())
        .is_some_and(|m| m.contains_key(server_id))
        || val
            .get("servers")
            .and_then(|v| v.as_object())
            .is_some_and(|m| m.contains_key(server_id))
}

fn mcporter_bin() -> String {
    resolve_binary_or_name("mcporter")
}

pub async fn run_mcporter_call(tool_ref: &str, args_json: Value) -> Result<Value> {
    let catalog = mcporter_catalog_path();
    if !catalog.is_file() {
        return Err(anyhow!("missing_config: mcporter catalog not found"));
    }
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
    let provider_id = tool_ref.split('.').next().unwrap_or("");
    let permit = if provider_id == "exa" || provider_id.starts_with("tikhub-") {
        crate::usage_ledger::reserve_current_paid_call(provider_id, None)?
    } else {
        None
    };
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    // Only commit the paid attempt after the tool subprocess has actually spawned.
    let child = cmd.spawn().context("failed to execute mcporter")?;
    if let Some(permit) = permit {
        permit.commit();
    }
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(25),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| anyhow!("mcporter call {} timed out", tool_ref))?
    .context("failed to execute mcporter")?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    // Verification walls are classified before status-code handling and before any retry,
    // key switch, paid follow-up tool, or fallback: scan both streams with the full classifier
    // (including HTML walls on stdout) and reject stderr HTTP 429 explicitly.
    let exit_code = output.status.code().unwrap_or(1);
    let status_code = u16::try_from(exit_code.max(0)).unwrap_or(1);
    for stream in [stdout.as_ref(), stderr.as_ref()] {
        if let Some(wall) = crate::sources::web_extract::classify_verification_wall_text(
            stream,
            tool_ref,
            status_code,
        ) {
            return Err(wall.into());
        }
    }
    let stderr_lower = stderr.to_ascii_lowercase();
    let stderr_http_429 = stderr_lower.contains("http 429")
        || stderr_lower
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .any(|pair| pair[0] == "http" && pair[1] == "429");
    if stderr_http_429 {
        return Err(crate::sources::web_extract::CaptchaRequiredError {
            wall_kind: "mcporter_http_429".to_string(),
            url: tool_ref.to_string(),
            reason: "HTTP 429 verification wall detected in mcporter stderr".to_string(),
        }
        .into());
    }
    if !output.status.success() {
        let safe_stderr = crate::telemetry::sanitize_error_text(&stderr);
        return Err(crate::sources::web_extract::normalize_captcha_error(anyhow!(
            "mcporter {} failed (rc={:?}): {}",
            tool_ref,
            output.status.code(),
            safe_stderr.chars().take(200).collect::<String>()
        )));
    }
    let val: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|_| json!({ "raw_text": stdout.trim() }));
    validate_mcporter_response(tool_ref, val)
        .map_err(crate::sources::web_extract::normalize_captcha_error)
}

/// Preserve typed fail-closed errors (verification wall / cost cap) while sanitizing and
/// normalizing generic subprocess failures.
fn preserve_typed_mcporter_error(err: anyhow::Error) -> anyhow::Error {
    if let Some(wall) = err.downcast_ref::<crate::sources::web_extract::CaptchaRequiredError>() {
        return wall.clone().into();
    }
    if let Some(cap) = err.downcast_ref::<crate::usage_ledger::CostCapBlocked>() {
        return cap.clone().into();
    }
    crate::sources::web_extract::normalize_captcha_error(err)
}

fn has_non_empty_result_list(val: &Value, depth: usize) -> bool {
    if depth > 6 {
        return false;
    }
    match val {
        Value::Array(arr) => !arr.is_empty(),
        Value::Object(map) => {
            for key in [
                "results",
                "items",
                "videos",
                "posts",
                "children",
                "edges",
                "postsInfoByIds",
                "trees",
                "comments",
            ] {
                if let Some(Value::Array(arr)) = map.get(key) {
                    if !arr.is_empty() {
                        return true;
                    }
                }
            }
            if let Some(data) = map.get("data") {
                if has_non_empty_result_list(data, depth + 1) {
                    return true;
                }
            }
            if depth > 0 {
                for (k, v) in map {
                    if matches!(
                        k.as_str(),
                        "detail" | "errors" | "error" | "telemetry" | "events" | "params"
                    ) {
                        continue;
                    }
                    if has_non_empty_result_list(v, depth + 1) {
                        return true;
                    }
                }
            }
            false
        }
        _ => false,
    }
}

fn detect_pydantic_detail_error(val: &Value) -> Option<String> {
    let arr = val
        .get("detail")
        .and_then(|v| v.as_array())
        .or_else(|| val.pointer("/detail/detail").and_then(|v| v.as_array()))?;
    if arr.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for entry in arr.iter().take(3) {
        if let Some(obj) = entry.as_object() {
            let err_type = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let msg = obj.get("msg").and_then(|v| v.as_str()).unwrap_or("");
            if !err_type.is_empty() || !msg.is_empty() || obj.contains_key("loc") {
                let loc = obj
                    .get("loc")
                    .and_then(|v| v.as_array())
                    .map(|l| {
                        l.iter()
                            .filter_map(|x| x.as_str().map(String::from).or_else(|| Some(x.to_string())))
                            .collect::<Vec<_>>()
                            .join(".")
                    })
                    .unwrap_or_default();
                let mut desc = String::new();
                if !err_type.is_empty() {
                    desc.push_str(err_type);
                }
                if !loc.is_empty() {
                    if !desc.is_empty() {
                        desc.push(' ');
                    }
                    desc.push_str(&format!("[{}]", loc));
                }
                if !msg.is_empty() {
                    if !desc.is_empty() {
                        desc.push_str(": ");
                    }
                    desc.push_str(msg);
                }
                if !desc.is_empty() {
                    parts.push(desc);
                }
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

fn detect_mcp_json_error(val: &Value) -> Option<String> {
    let map = val.as_object()?;

    if let Some(err_val) = map.get("error") {
        let has_err = match err_val {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::String(s) => {
                let t = s.trim();
                !t.is_empty()
                    && !t.eq_ignore_ascii_case("null")
                    && !t.eq_ignore_ascii_case("none")
                    && !t.eq_ignore_ascii_case("false")
                    && !t.eq_ignore_ascii_case("ok")
            }
            Value::Array(a) => !a.is_empty(),
            Value::Object(o) => !o.is_empty(),
            Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
        };
        if has_err {
            let err_str = err_val
                .as_str()
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| err_val.to_string());
            let msg = map
                .get("message")
                .or_else(|| map.get("msg"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let detail = detect_pydantic_detail_error(val);
            let mut summary = err_str;
            if let Some(m) = msg {
                summary.push_str(&format!(": {}", m));
            }
            if let Some(d) = detail {
                summary.push_str(&format!(" ({})", d));
            }
            return Some(summary.chars().take(280).collect());
        }
    }

    if let Some(detail_err) = detect_pydantic_detail_error(val) {
        return Some(format!("validation detail: {}", detail_err).chars().take(280).collect());
    }

    if let Some(code) = map.get("code").and_then(|v| v.as_i64()) {
        if code >= 400 && !has_non_empty_result_list(val, 0) {
            let msg = map
                .get("message")
                .or_else(|| map.get("msg"))
                .or_else(|| map.get("detail"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("upstream error");
            return Some(
                format!("code={}: {}", code, msg)
                    .chars()
                    .take(280)
                    .collect(),
            );
        }
    }

    None
}

/// Validates an MCP JSON response from `mcporter`, rejecting `isError: true`,
/// non-empty `"error"` fields, Pydantic validation `"detail"` arrays, or
/// numeric `"code" >= 400` without result lists.
pub fn validate_mcporter_response(tool_ref: &str, val: Value) -> Result<Value> {
    if val.get("isError") == Some(&Value::Bool(true)) {
        let snippet: String = extract_mcp_text(&val).chars().take(240).collect();
        return Err(anyhow!(
            "mcporter {} returned isError=true: {}",
            tool_ref,
            snippet
        ));
    }

    if let Some(reason) = detect_mcp_json_error(&val) {
        return Err(anyhow!("mcporter {} failed: {}", tool_ref, reason));
    }

    if val.get("content").is_some() || val.get("raw_text").is_some() {
        let text = extract_mcp_text(&val);
        if let Ok(inner) = serde_json::from_str::<Value>(text.trim()) {
            if let Some(reason) = detect_mcp_json_error(&inner) {
                return Err(anyhow!("mcporter {} failed: {}", tool_ref, reason));
            }
        }
    }

    Ok(val)
}

fn extract_mcp_json(val: &Value) -> Value {
    let text = extract_mcp_text(val);
    serde_json::from_str(text.trim()).unwrap_or_else(|_| val.clone())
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
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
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
            ..Default::default()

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
            tool_ref: "tikhub-youtube.youtube_web_v2_get_general_search_v2",
            platform_base: "https://www.youtube.com/watch?v=",
        }
    }

    pub fn wechat() -> Self {
        Self {
            id: "tikhub-wechat",
            display_name: "TikHub WeChat MP (微信公众号, Paid Vertical Extractor)",
            dialect_hint: "Paid vertical extractor for WeChat Official Account articles (mp.weixin.qq.com); requires explicit --allow-paid-extract.",
            tool_ref: "tikhub-wechat.wechat_mp_v2_fetch_article_detail_h5",
            platform_base: "https://mp.weixin.qq.com/s/",
        }
    }

    pub fn tool_ref(&self) -> &str {
        self.tool_ref
    }

    /// Stable diagnosis data for repeated HTTP 400 failures. This is safe to emit because it
    /// contains only the selected endpoint and input schema, never credentials or user tokens.
    pub fn diagnosis(&self) -> Value {
        json!({
            "provider": self.id,
            "endpoint": self.tool_ref,
            "input_schema": self.build_args("<query>"),
            "failure_class": "broken_input_http_400",
        })
    }

    pub fn diagnose_error(&self, err: &anyhow::Error) -> anyhow::Error {
        if let Some(wall) = err.downcast_ref::<crate::sources::web_extract::CaptchaRequiredError>() {
            return wall.clone().into();
        }
        if let Some(cap) = err.downcast_ref::<crate::usage_ledger::CostCapBlocked>() {
            return cap.clone().into();
        }
        anyhow!("{}; diagnosis={}", err, self.diagnosis())
    }

    pub fn build_args(&self, query: &str) -> Value {
        match self.id {
            "tikhub-xiaohongshu" => json!({ "keyword": query, "page": 1 }),
            "tikhub-bilibili" => json!({ "keyword": query, "order": "totalrank", "page": 1, "page_size": 5 }),
            "tikhub-zhihu" => json!({ "keyword": query, "limit": "5" }),
            "tikhub-reddit" => json!({ "query": query, "sort": "RELEVANCE" }),
            "tikhub-twitter" => json!({ "keyword": query, "search_type": "Top" }),
            "tikhub-youtube" => json!({ "keyword": query }),
            "tikhub-wechat" => json!({ "url": query, "raw": false }),
            _ => json!({ "keyword": query }),
        }
    }

    pub fn parse_search_payload(&self, val: &Value, max_results: usize) -> Vec<EvidenceItem> {
        let parsed = extract_mcp_json(val);
        let mut items = Vec::new();
        let mut seen = HashSet::new();
        collect_social_items(
            &parsed,
            self.id,
            self.platform_base,
            &mut items,
            &mut seen,
            max_results,
        );
        items
    }

    pub fn parse_reddit_open_response(
        locator: &str,
        fullname: &str,
        fallback_subreddit: Option<&str>,
        details: Option<&Value>,
        comments: Option<&Value>,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let post_obj = details.and_then(find_tikhub_reddit_post);
        let comment_post_obj = comments.and_then(|c| {
            c.pointer("/data/postInfoById")
                .or_else(|| c.get("postInfoById"))
        });

        let title = post_obj
            .and_then(|p| {
                p.get("postTitle")
                    .or_else(|| p.get("title"))
                    .and_then(|v| v.as_str())
            })
            .or_else(|| {
                comment_post_obj.and_then(|p| {
                    p.get("postTitle")
                        .or_else(|| p.get("title"))
                        .and_then(|v| v.as_str())
                })
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(locator)
            .to_string();

        let subreddit = post_obj
            .and_then(extract_reddit_subreddit)
            .or_else(|| comment_post_obj.and_then(extract_reddit_subreddit))
            .or_else(|| {
                fallback_subreddit.map(|s| {
                    if s.starts_with("r/") {
                        s.to_string()
                    } else {
                        format!("r/{}", s)
                    }
                })
            });

        let author = post_obj.and_then(extract_reddit_author);
        let score = post_obj
            .and_then(|p| p.get("score").or_else(|| p.get("ups")).and_then(|v| v.as_i64()));
        let comment_count = post_obj
            .and_then(|p| {
                p.get("commentCount")
                    .or_else(|| p.get("num_comments"))
                    .and_then(|v| v.as_u64())
            })
            .or_else(|| {
                comment_post_obj.and_then(|p| {
                    p.get("commentCount")
                        .or_else(|| p.get("num_comments"))
                        .and_then(|v| v.as_u64())
                })
            });

        let published_at = post_obj
            .and_then(|p| {
                p.get("createdAt")
                    .or_else(|| p.get("created_at"))
                    .and_then(|v| v.as_str())
            })
            .and_then(|raw| normalize_partial_timestamp(Some(raw)));

        let updated_at = post_obj
            .and_then(|p| {
                p.get("editedAt")
                    .or_else(|| p.get("updated_at"))
                    .and_then(|v| v.as_str())
            })
            .and_then(|raw| normalize_partial_timestamp(Some(raw)));

        let post_body = post_obj.and_then(extract_reddit_body);

        let mut comment_lines: Vec<String> = Vec::new();
        if let Some(cval) = comments {
            collect_tikhub_reddit_comments(cval, &mut comment_lines, 80);
        }

        let mut sections: Vec<String> = Vec::new();
        let has_real_title = title != locator;
        if has_real_title {
            sections.push(format!("# {}", title));
        }

        let mut meta_parts: Vec<String> = Vec::new();
        if let Some(ref sub) = subreddit {
            meta_parts.push(format!("Subreddit: {}", sub));
        }
        if let Some(ref auth) = author {
            meta_parts.push(format!("Author: u/{}", auth));
        }
        if let Some(sc) = score {
            meta_parts.push(format!("Score: {}", sc));
        }
        if let Some(cc) = comment_count {
            meta_parts.push(format!("Comments: {}", cc));
        }
        if !meta_parts.is_empty() && (has_real_title || post_body.is_some() || !comment_lines.is_empty()) {
            sections.push(meta_parts.join(" | "));
        }

        if let Some(body) = post_body {
            sections.push(body);
        }

        if !comment_lines.is_empty() {
            sections.push(format!("## Comments ({})", comment_lines.len()));
            sections.push(comment_lines.join("\n"));
        }

        let full = sections.join("\n\n");
        if full.trim().is_empty() {
            return Err(anyhow!(
                "tikhub-reddit returned empty post details and comments for {}",
                locator
            ));
        }

        let (sliced, range, total, read_depth) = slice_lines(&full, line_range, 160);
        Ok(OpenResponse {
            locator: locator.to_string(),
            canonical_key: canonicalize_locator(locator),
            source: "tikhub-reddit".to_string(),
            title,
            tier: EvidenceTier::Primary,
            read_depth,
            line_range: Some(range),
            total_lines: total,
            content: sliced,
            vault_zone: None,
            vault_status: None,
            wikilinks: Vec::new(),
            backlinks: Vec::new(),
            extracted_leads: Vec::new(),
            metadata: json!({
                "provider": "tikhub-reddit",
                "post_id": fullname,
                "tools": [
                    "reddit_app_fetch_post_details",
                    "reddit_app_fetch_post_comments"
                ],
                "subreddit": subreddit,
                "score": score,
                "comment_count": comment_count,
            }),
            published_at,
            updated_at,
            observed_at: now_rfc3339(),
            ..Default::default()

        })
    }
    /// Parses `tikhub-wechat.wechat_mp_v2_fetch_article_detail_h5` responses strictly:
    /// requires `code == 200`, `has_captcha == false`, a `data.content` dictionary, and passes
    /// both `content_noencode` and final body text through `detect_verification_wall`.
    /// Never logs or emits raw JSON payloads or sensitive query parameters.
    pub fn parse_wechat_open_response(
        locator: &str,
        payload: &Value,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let safe_locator = crate::types::strip_sensitive_query(locator);
        let root = extract_mcp_json(payload);
        let code = root.get("code").and_then(|v| v.as_i64());
        if code != Some(200) {
            return Err(anyhow!(
                "tikhub-wechat returned non-200 status (code={:?})",
                code
            ));
        }
        let data = root
            .get("data")
            .and_then(|v| v.as_object())
            .ok_or_else(|| anyhow!("tikhub-wechat response missing data object"))?;
        let content_obj = data.get("content").and_then(|v| v.as_object());
        let captcha_val = data
            .get("has_captcha")
            .or_else(|| content_obj.and_then(|c| c.get("has_captcha")))
            .or_else(|| root.get("has_captcha"));
        match captcha_val {
            Some(Value::Bool(false)) => {}
            Some(Value::Bool(true)) => {
                return Err(crate::sources::web_extract::CaptchaRequiredError {
                    wall_kind: "wechat_captcha".to_string(),
                    url: safe_locator,
                    reason: "tikhub-wechat reported has_captcha=true; aborting without bypass"
                        .to_string(),
                }
                .into());
            }
            Some(Value::Number(n)) if n.as_i64() == Some(1) => {
                return Err(crate::sources::web_extract::CaptchaRequiredError {
                    wall_kind: "wechat_captcha".to_string(),
                    url: safe_locator,
                    reason: "tikhub-wechat reported has_captcha=true; aborting without bypass"
                        .to_string(),
                }
                .into());
            }
            Some(Value::String(s)) if s.trim().eq_ignore_ascii_case("true") => {
                return Err(crate::sources::web_extract::CaptchaRequiredError {
                    wall_kind: "wechat_captcha".to_string(),
                    url: safe_locator,
                    reason: "tikhub-wechat reported has_captcha=true; aborting without bypass"
                        .to_string(),
                }
                .into());
            }
            _ => {
                return Err(anyhow!(
                    "tikhub-wechat validation failed: expected has_captcha == false"
                ));
            }
        }
        let content_map = content_obj
            .ok_or_else(|| anyhow!("tikhub-wechat response missing data.content dictionary"))?;

        let str_field = |map: &serde_json::Map<String, Value>, keys: &[&str]| -> Option<String> {
            for k in keys {
                if let Some(s) = map.get(*k).and_then(|v| v.as_str()).map(str::trim) {
                    if !s.is_empty() {
                        return Some(s.to_string());
                    }
                }
            }
            None
        };

        let title = str_field(content_map, &["title"]).unwrap_or_else(|| safe_locator.clone());
        let author = str_field(content_map, &["author"]);
        let nick_name = str_field(content_map, &["nick_name", "nickname"]);
        let published_at = parse_wechat_timestamp(
            content_map
                .get("create_time")
                .or_else(|| content_map.get("create_timestamp"))
                .or_else(|| data.get("create_time"))
                .or_else(|| data.get("create_timestamp")),
        );

        let raw_noencode = content_map
            .get("content_noencode")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let raw_text = content_map
            .get("content_text")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(raw_html) = raw_noencode {
            if let Some(mut ce) =
                crate::sources::web_extract::detect_verification_wall(raw_html, &safe_locator, 200)
            {
                ce.url = safe_locator;
                return Err(ce.into());
            }
        }

        let body = raw_text
            .map(String::from)
            .or_else(|| raw_noencode.map(crate::sources::web_extract::html_to_clean_text))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("tikhub-wechat returned empty article body"))?;

        if let Some(mut ce) =
            crate::sources::web_extract::detect_verification_wall(&body, &safe_locator, 200)
        {
            ce.url = safe_locator;
            return Err(ce.into());
        }

        let mut sections = Vec::new();
        if title != safe_locator {
            sections.push(format!("# {}", title));
        }
        let mut meta_parts = Vec::new();
        if let Some(ref nn) = nick_name {
            meta_parts.push(format!("Account: {}", nn));
        }
        if let Some(ref au) = author {
            meta_parts.push(format!("Author: {}", au));
        }
        if let Some(ref ts) = published_at {
            meta_parts.push(format!("Published: {}", ts));
        }
        if !meta_parts.is_empty() {
            sections.push(meta_parts.join(" | "));
        }
        sections.push(body);
        let full = sections.join("\n\n");
        let (sliced, range, total, read_depth) = slice_lines(&full, line_range, 160);

        let mut meta = json!({
            "provider": "tikhub-wechat",
            "extractor": "tikhub-wechat",
            "tool": "wechat_mp_v2_fetch_article_detail_h5",
            "has_captcha": false,
        });
        if let Some(obj) = meta.as_object_mut() {
            if let Some(ref au) = author {
                obj.insert("author".to_string(), json!(au));
            }
            if let Some(ref nn) = nick_name {
                obj.insert("nick_name".to_string(), json!(nn));
            }
        }

        Ok(OpenResponse {
            locator: safe_locator.clone(),
            canonical_key: canonicalize_locator(&safe_locator),
            source: "tikhub-wechat".to_string(),
            title,
            tier: EvidenceTier::Primary,
            read_depth,
            line_range: Some(range),
            total_lines: total,
            content: sliced,
            vault_zone: None,
            vault_status: None,
            wikilinks: Vec::new(),
            backlinks: Vec::new(),
            extracted_leads: Vec::new(),
            metadata: meta,
            published_at,
            updated_at: None,
            observed_at: now_rfc3339(),
            ..Default::default()

        })
    }
}

fn parse_wechat_timestamp(val: Option<&Value>) -> Option<String> {
    let val = val?;
    let epoch_opt = match val {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                trimmed.parse::<i64>().ok()
            } else {
                return normalize_partial_timestamp(Some(trimmed));
            }
        }
        _ => None,
    };
    let epoch = epoch_opt?;
    if epoch <= 0 {
        return None;
    }
    let dt = if epoch >= 10_000_000_000 {
        chrono::DateTime::<chrono::Utc>::from_timestamp_millis(epoch)
    } else {
        chrono::DateTime::<chrono::Utc>::from_timestamp(epoch, 0)
    }?;
    Some(dt.to_rfc3339())
}
#[async_trait]
impl SourceAdapter for TikHubAdapter {
    fn id(&self) -> &str {
        self.id
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        self.display_name
    }

    fn dialect_hint(&self) -> &str {
        self.dialect_hint
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        if self.id == "tikhub-wechat" {
            return Err(anyhow!(
                "source 'tikhub-wechat' is an open_extractor and does not support search()"
            ));
        }
        let resp = run_mcporter_call(self.tool_ref, self.build_args(query))
            .await
            .map_err(|err| self.diagnose_error(&err))?;
        Ok(self.parse_search_payload(&resp, max_results))
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        if self.id == "tikhub-wechat" {
            let resp = run_mcporter_call(
                self.tool_ref,
                json!({ "url": locator, "raw": false }),
            )
            .await
            .map_err(|e| {
                let norm = preserve_typed_mcporter_error(e);
                if norm
                    .downcast_ref::<crate::sources::web_extract::CaptchaRequiredError>()
                    .is_some()
                    || norm.downcast_ref::<crate::usage_ledger::CostCapBlocked>().is_some()
                {
                    norm
                } else {
                    anyhow!("{}", crate::telemetry::sanitize_error_text(&norm.to_string()))
                }
            })?;
            return Self::parse_wechat_open_response(locator, &resp, line_range);
        }
        if self.id != "tikhub-reddit" {
            return Err(anyhow!(
                "source '{}' does not implement direct open()",
                self.id
            ));
        }
        let Some((post_id, subreddit)) = ComposioRedditAdapter::extract_reddit_post_id(locator)
        else {
            return Err(anyhow!("not a Reddit post URL: {}", locator));
        };
        let normalized_id = post_id.to_ascii_lowercase();
        let fullname = if normalized_id.starts_with("t3_") {
            normalized_id
        } else {
            format!("t3_{}", normalized_id)
        };

        // Each tool call reserves/commits independently and sequentially: a verification wall
        // or cost cap on the first tool aborts before the second paid tool is ever scheduled.
        let details_res = run_mcporter_call(
            "tikhub-reddit.reddit_app_fetch_post_details",
            json!({ "post_id": fullname }),
        )
        .await;
        if let Err(e) = &details_res {
            if let Some(wall) = e.downcast_ref::<crate::sources::web_extract::CaptchaRequiredError>() {
                return Err(wall.clone().into());
            }
            if let Some(cap) = e.downcast_ref::<crate::usage_ledger::CostCapBlocked>() {
                return Err(cap.clone().into());
            }
        }
        // A verification wall embedded in a nominally successful details payload must abort
        // before the second paid comments tool is ever scheduled.
        if let Ok(v) = &details_res {
            let text = extract_mcp_text(v);
            if let Some(wall) =
                crate::sources::web_extract::detect_verification_wall(&text, locator, 200)
            {
                return Err(wall.into());
            }
        }
        let comments_res = run_mcporter_call(
            "tikhub-reddit.reddit_app_fetch_post_comments",
            json!({ "post_id": fullname }),
        )
        .await;
        if let Err(e) = &comments_res {
            if let Some(wall) = e.downcast_ref::<crate::sources::web_extract::CaptchaRequiredError>() {
                return Err(wall.clone().into());
            }
            if let Some(cap) = e.downcast_ref::<crate::usage_ledger::CostCapBlocked>() {
                return Err(cap.clone().into());
            }
        }
        if let Ok(v) = &comments_res {
            let text = extract_mcp_text(v);
            if let Some(wall) =
                crate::sources::web_extract::detect_verification_wall(&text, locator, 200)
            {
                return Err(wall.into());
            }
        }

        let details_val = details_res.as_ref().ok().map(extract_mcp_json);
        let comments_val = comments_res.as_ref().ok().map(extract_mcp_json);

        if details_val.is_none() && comments_val.is_none() {
            let d_err = details_res
                .err()
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string());
            let c_err = comments_res
                .err()
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string());
            return Err(anyhow!(
                "tikhub-reddit open failed for {} (details: {}; comments: {})",
                locator,
                d_err,
                c_err
            ));
        }

        Self::parse_reddit_open_response(
            locator,
            &fullname,
            subreddit.as_deref(),
            details_val.as_ref(),
            comments_val.as_ref(),
            line_range,
        )
    }
}

fn extract_content_field_text(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Object(map) => {
            for key in ["markdown", "preview", "text", "html"] {
                if let Some(s) = map.get(key).and_then(|v| v.as_str()).map(str::trim) {
                    if !s.is_empty() {
                        return Some(s.to_string());
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn find_tikhub_reddit_post(val: &Value) -> Option<&Value> {
    val.pointer("/data/postsInfoByIds/0")
        .or_else(|| val.pointer("/postsInfoByIds/0"))
        .or_else(|| val.pointer("/data/post"))
        .or_else(|| val.get("post"))
        .or_else(|| {
            let d = val.get("data")?;
            if d.get("postTitle").is_some()
                || d.get("title").is_some()
                || d.get("content").is_some()
                || d.get("selftext").is_some()
            {
                Some(d)
            } else {
                None
            }
        })
        .or_else(|| {
            if val.get("postTitle").is_some()
                || val.get("title").is_some()
                || val.get("content").is_some()
                || val.get("selftext").is_some()
            {
                Some(val)
            } else {
                None
            }
        })
}

fn extract_reddit_subreddit(obj: &Value) -> Option<String> {
    if let Some(sub) = obj.get("subreddit") {
        if let Some(s) = sub.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(if s.starts_with("r/") {
                s.to_string()
            } else {
                format!("r/{}", s)
            });
        }
        if let Some(prefixed) = sub
            .get("prefixedName")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(prefixed.to_string());
        }
        if let Some(name) = sub
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(if name.starts_with("r/") {
                name.to_string()
            } else {
                format!("r/{}", name)
            });
        }
    }
    None
}

fn extract_reddit_author(obj: &Value) -> Option<String> {
    obj.pointer("/authorInfo/name")
        .or_else(|| obj.get("author"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn extract_reddit_body(obj: &Value) -> Option<String> {
    if let Some(content) = obj.get("content") {
        if let Some(txt) = extract_content_field_text(content) {
            return Some(txt);
        }
    }
    for key in ["selftext", "body", "text", "description"] {
        if let Some(s) = obj
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
    }
    None
}

fn collect_tikhub_reddit_comments(val: &Value, out: &mut Vec<String>, max_comments: usize) {
    let trees = val
        .pointer("/data/postInfoById/commentForest/trees")
        .or_else(|| val.pointer("/postInfoById/commentForest/trees"))
        .or_else(|| val.pointer("/data/commentForest/trees"))
        .or_else(|| val.pointer("/data/comments"))
        .or_else(|| val.get("comments"))
        .and_then(|v| v.as_array());

    if let Some(arr) = trees {
        for entry in arr {
            if out.len() >= max_comments {
                break;
            }
            let depth = entry
                .get("depth")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            let node = match entry.get("node") {
                Some(Value::Object(_)) => entry.get("node").unwrap(),
                Some(Value::Null) => continue,
                _ => entry,
            };
            let Some(body) = extract_reddit_body(node) else {
                continue;
            };
            let author = extract_reddit_author(node).unwrap_or_else(|| "redditor".to_string());
            let score = node.get("score").and_then(|v| v.as_i64());
            let indent = "  ".repeat(depth.min(4));
            let line = match score {
                Some(sc) => format!("{}- u/{} (score={}): {}", indent, author, sc, body),
                None => format!("{}- u/{}: {}", indent, author, body),
            };
            out.push(line);
        }
    }
}

pub fn collect_social_items(
    val: &Value,
    source_id: &str,
    platform_base: &str,
    out: &mut Vec<EvidenceItem>,
    seen: &mut HashSet<String>,
    max_results: usize,
) {
    if out.len() >= max_results {
        return;
    }
    match val {
        Value::Array(arr) => {
            for elem in arr {
                collect_social_items(elem, source_id, platform_base, out, seen, max_results);
                if out.len() >= max_results {
                    break;
                }
            }
        }
        Value::Object(map) => {
            let title = map
                .get("postTitle")
                .or_else(|| map.get("title"))
                .or_else(|| map.get("display_title"))
                .or_else(|| map.get("full_text"))
                .or_else(|| map.get("text"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let url = if source_id == "tikhub-reddit" {
                map.get("permalink")
                    .or_else(|| map.get("url"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
            } else {
                map.get("url")
                    .or_else(|| map.get("arcurl"))
                    .or_else(|| map.get("permalink"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
            }
            .or_else(|| {
                map.get("bvid")
                    .or_else(|| map.get("video_id"))
                    .or_else(|| map.get("note_id"))
                    .or_else(|| map.get("tweet_id"))
                    .or_else(|| map.get("id_str"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|id| format!("{}{}", platform_base, id))
            });

            if let (Some(t), Some(u)) = (title, url) {
                let final_url = if u.starts_with('/') {
                    format!("{}{}", platform_base.trim_end_matches('/'), u)
                } else if source_id == "tikhub-reddit" && u.starts_with("r/") {
                    format!("{}/{}", platform_base.trim_end_matches('/'), u)
                } else {
                    u
                };
                let canonical = canonicalize_locator(&final_url);
                if seen.insert(canonical) {
                    let body_text = map
                        .get("description_snippet")
                        .or_else(|| map.get("description"))
                        .or_else(|| map.get("desc"))
                        .or_else(|| map.get("selftext"))
                        .or_else(|| map.get("excerpt"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .or_else(|| map.get("content").and_then(extract_content_field_text));

                    let desc_str = body_text.as_deref().unwrap_or(t);
                    let read_depth = if body_text.as_deref().map(|s| s.len() >= 200).unwrap_or(false)
                    {
                        ReadDepth::PartialWindow
                    } else {
                        ReadDepth::SnippetOnly
                    };
                    let mut item = EvidenceItem::new(
                        source_id,
                        final_url,
                        t.chars().take(140).collect::<String>(),
                        desc_str.chars().take(420).collect::<String>(),
                        EvidenceTier::Primary,
                        read_depth,
                    );
                    if let Some(body) = body_text {
                        if body.len() > 200 {
                            item.excerpt = Some(body.chars().take(2400).collect());
                        }
                    }
                    item.published_at = map
                        .get("createdAt")
                        .or_else(|| map.get("created_at"))
                        .or_else(|| map.get("published_at"))
                        .and_then(|v| v.as_str())
                        .and_then(|raw| normalize_partial_timestamp(Some(raw)));
                    out.push(item);
                }
                return;
            }

            for (k, v) in map {
                if matches!(
                    k.as_str(),
                    "telemetry"
                        | "trackingContext"
                        | "authorInfo"
                        | "thumbnails"
                        | "iconSmall"
                        | "newIcon"
                        | "media"
                        | "styles"
                        | "awardings"
                ) {
                    continue;
                }
                collect_social_items(v, source_id, platform_base, out, seen, max_results);
                if out.len() >= max_results {
                    break;
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tikhub_reddit_and_youtube_schemas() {
        let reddit = TikHubAdapter::reddit();
        assert_eq!(reddit.tool_ref(), "tikhub-reddit.reddit_app_fetch_dynamic_search");
        let r_args = reddit.build_args("MacBookPro Linux suspend");
        assert_eq!(r_args["query"], "MacBookPro Linux suspend");
        assert_eq!(r_args["sort"], "RELEVANCE");

        let yt = TikHubAdapter::youtube();
        assert_eq!(
            yt.tool_ref(),
            "tikhub-youtube.youtube_web_v2_get_general_search_v2"
        );
        let y_args = yt.build_args("Rust tokio tutorial");
        assert_eq!(y_args["keyword"], "Rust tokio tutorial");
        assert!(y_args.get("order_by").is_none());
        let diagnosis = TikHubAdapter::twitter().diagnosis();
        assert_eq!(diagnosis["failure_class"], "broken_input_http_400");
        assert!(diagnosis["endpoint"].as_str().unwrap().contains("twitter_web_fetch_search_timeline"));
        assert_eq!(diagnosis["input_schema"]["keyword"], "<query>");
        let wrapped = TikHubAdapter::twitter().diagnose_error(&anyhow!("HTTP 400 broken input"));
        assert!(wrapped.to_string().contains("diagnosis="));
        assert!(wrapped.to_string().contains("twitter_web_fetch_search_timeline"));
    }

    #[test]
    fn test_validate_mcporter_response_strict_errors() {
        assert!(validate_mcporter_response(
            "tikhub-reddit.search",
            json!({"isError": true, "content": [{"type": "text", "text": "boom"}]})
        )
        .is_err());

        assert!(validate_mcporter_response(
            "tikhub-reddit.search",
            json!({
                "error": "invalid_arguments",
                "message": "TikHub API rejected the arguments",
                "detail": {
                    "detail": [{
                        "type": "literal_error",
                        "loc": ["query", "sort"],
                        "msg": "Input should be 'RELEVANCE'"
                    }]
                }
            })
        )
        .is_err());

        assert!(validate_mcporter_response(
            "tikhub-reddit.search",
            json!({
                "content": [{
                    "type": "text",
                    "text": "{\"detail\":[{\"type\":\"validation_error\",\"loc\":[\"query\",\"post_id\"],\"msg\":\"invalid\"}]}"
                }]
            })
        )
        .is_err());

        assert!(validate_mcporter_response(
            "tikhub-youtube.search",
            json!({"code": 422, "message": "Unprocessable Entity", "data": null})
        )
        .is_err());

        assert!(validate_mcporter_response(
            "tikhub-youtube.search",
            json!({"code": 400, "data": {"videos": [{"video_id": "abc", "title": "ok"}]}})
        )
        .is_ok());

        assert!(validate_mcporter_response(
            "tikhub-youtube.search",
            json!({"code": 200, "data": {"videos": []}})
        )
        .is_ok());
    }

    #[test]
    fn test_parse_search_payload_reddit_youtube_and_no_fake_primary() {
        let reddit = TikHubAdapter::reddit();
        let reddit_payload = json!({
            "code": 200,
            "data": {
                "search": {
                    "dynamic": {
                        "components": {
                            "main": {
                                "edges": [{
                                    "node": {
                                        "children": [{
                                            "post": {
                                                "__typename": "SubredditPost",
                                                "postTitle": "MacBookPro14,2 Linux suspend notes",
                                                "permalink": "/r/linux_on_mac/comments/1uvc8w4/macbookpro142/",
                                                "url": "https://example.com/external-link",
                                                "createdAt": "2026-07-13T13:54:22.617000+0000",
                                                "content": {
                                                    "markdown": "Detailed suspend/resume checklist for Linux 7.x on MacBookPro14,2."
                                                }
                                            }
                                        }]
                                    }
                                }]
                            }
                        }
                    }
                }
            }
        });
        let items = reddit.parse_search_payload(&reddit_payload, 5);
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].locator,
            "https://www.reddit.com/r/linux_on_mac/comments/1uvc8w4/macbookpro142/"
        );
        assert_eq!(items[0].url.as_deref(), Some(items[0].locator.as_str()));
        assert_eq!(items[0].title, "MacBookPro14,2 Linux suspend notes");
        assert!(items[0].snippet.contains("Detailed suspend/resume checklist"));
        assert!(items[0].published_at.is_some());

        // Empty payload must NOT fabricate a fake ?q= Primary item
        let empty = reddit.parse_search_payload(&json!({"code": 200, "data": {"children": []}}), 5);
        assert!(empty.is_empty());

        let yt = TikHubAdapter::youtube();
        let yt_payload = json!({
            "code": 200,
            "data": {
                "videos": [{
                    "video_id": "dOzrO40jgbU",
                    "title": "Getting started with Tokio",
                    "description_snippet": "Async Rust starter guide with Tokio runtime.",
                    "url": "https://www.youtube.com/watch?v=dOzrO40jgbU"
                }]
            }
        });
        let yt_items = yt.parse_search_payload(&yt_payload, 5);
        assert_eq!(yt_items.len(), 1);
        assert_eq!(yt_items[0].locator, "https://www.youtube.com/watch?v=dOzrO40jgbU");
        assert!(yt_items[0].snippet.contains("Async Rust starter guide"));
    }

    #[test]
    fn test_parse_reddit_open_response_details_and_comments() {
        let details = json!({
            "code": 200,
            "data": {
                "postsInfoByIds": [{
                    "id": "t3_1uvc8w4",
                    "postTitle": "MacBookPro14,2 on Kubuntu 26.04",
                    "subreddit": { "name": "linux_on_mac", "prefixedName": "r/linux_on_mac" },
                    "authorInfo": { "name": "alice" },
                    "score": 9,
                    "commentCount": 2,
                    "createdAt": "2026-07-13T13:54:22.617000+0000",
                    "editedAt": "2026-08-27T20:35:16.199000+0000",
                    "content": { "markdown": "Wi-Fi and Touch Bar working cleanly." }
                }]
            }
        });
        let comments = json!({
            "code": 200,
            "data": {
                "postInfoById": {
                    "id": "t3_1uvc8w4",
                    "title": "MacBookPro14,2 on Kubuntu 26.04",
                    "commentForest": {
                        "trees": [
                            {
                                "depth": 0,
                                "node": {
                                    "authorInfo": { "name": "bob" },
                                    "score": 4,
                                    "content": { "markdown": "Thanks for sharing!" }
                                }
                            },
                            {
                                "depth": 1,
                                "node": {
                                    "authorInfo": { "name": "alice" },
                                    "score": 2,
                                    "content": { "markdown": "Glad it helped!" }
                                }
                            },
                            {
                                "depth": 0,
                                "node": null,
                                "more": { "count": 5 }
                            }
                        ]
                    }
                }
            }
        });

        let locator = "https://www.reddit.com/r/linux_on_mac/comments/1uvc8w4/macbookpro142/";
        let resp = TikHubAdapter::parse_reddit_open_response(
            locator,
            "t3_1uvc8w4",
            Some("linux_on_mac"),
            Some(&details),
            Some(&comments),
            None,
        )
        .expect("should parse reddit open response");

        assert_eq!(resp.source, "tikhub-reddit");
        assert_eq!(resp.title, "MacBookPro14,2 on Kubuntu 26.04");
        assert!(resp.content.contains("# MacBookPro14,2 on Kubuntu 26.04"));
        assert!(resp.content.contains("Wi-Fi and Touch Bar working cleanly."));
        assert!(resp.content.contains("- u/bob (score=4): Thanks for sharing!"));
        assert!(resp.content.contains("  - u/alice (score=2): Glad it helped!"));
        assert!(resp.published_at.is_some());
        assert!(resp.updated_at.is_some());
        assert_eq!(resp.metadata["post_id"], "t3_1uvc8w4");
    }

    #[tokio::test]
    async fn test_tikhub_wechat_parser_guards_and_catalog_check() {
        let adapter = TikHubAdapter::wechat();
        assert_eq!(adapter.id(), "tikhub-wechat");
        assert_eq!(
            adapter.tool_ref(),
            "tikhub-wechat.wechat_mp_v2_fetch_article_detail_h5"
        );
        assert!(adapter.search("anything", 3).await.is_err());

        let signed_url = "https://mp.weixin.qq.com/s?src=11&timestamp=1776000000&signature=WECHAT_SIG_SECRET&new=1";
        // 1. Normal data.content dict with content_text
        let ok_payload = json!({
            "code": 200,
            "data": {
                "has_captcha": false,
                "content": {
                    "title": "Sample WeChat Article",
                    "author": "Author Name",
                    "nick_name": "Public Account",
                    "create_timestamp": 1776000000,
                    "content_text": "Clean extracted body text for verification."
                }
            }
        });
        let resp = TikHubAdapter::parse_wechat_open_response(signed_url, &ok_payload, None).unwrap();
        assert_eq!(resp.source, "tikhub-wechat");
        assert_eq!(resp.title, "Sample WeChat Article");
        assert!(!resp.locator.contains("WECHAT_SIG_SECRET"));
        assert!(!resp.metadata.to_string().contains("WECHAT_SIG_SECRET"));
        assert!(!resp.content.contains("WECHAT_SIG_SECRET"));
        assert!(resp.content.contains("Account: Public Account"));
        assert!(resp.content.contains("Author: Author Name"));
        assert!(resp.content.contains("Clean extracted body text"));
        assert!(resp.published_at.is_some());
        assert_eq!(resp.metadata["has_captcha"], false);

        // 2. Fallback to HTML-stripped content_noencode when content_text is absent
        let html_fallback = json!({
            "code": 200,
            "data": {
                "has_captcha": false,
                "content": {
                    "title": "HTML Fallback",
                    "content_noencode": "<p>First paragraph.</p><script>bad()</script><p>Second paragraph.</p>"
                }
            }
        });
        let fb_resp =
            TikHubAdapter::parse_wechat_open_response(signed_url, &html_fallback, None).unwrap();
        assert!(fb_resp.content.contains("First paragraph."));
        assert!(fb_resp.content.contains("Second paragraph."));
        assert!(!fb_resp.content.contains("<p>"));
        assert!(!fb_resp.content.contains("bad()"));

        // 3. has_captcha == true rejects with CaptchaRequiredError and redacted URL
        let captcha_payload = json!({
            "code": 200,
            "data": {
                "has_captcha": true,
                "content": { "title": "Blocked", "content_text": "ignored" }
            }
        });
        let cap_err =
            TikHubAdapter::parse_wechat_open_response(signed_url, &captcha_payload, None)
                .unwrap_err();
        let ce = cap_err
            .downcast_ref::<crate::sources::web_extract::CaptchaRequiredError>()
            .expect("expected CaptchaRequiredError");
        assert!(!ce.url.contains("WECHAT_SIG_SECRET"));

        // 4. Missing has_captcha fails closed
        let missing_cap = json!({
            "code": 200,
            "data": { "content": { "title": "No Flag", "content_text": "body" } }
        });
        assert!(
            TikHubAdapter::parse_wechat_open_response(signed_url, &missing_cap, None).is_err()
        );

        // 5. Verification wall inside returned body (even with has_captcha: false) fails closed
        let wall_body = json!({
            "code": 200,
            "data": {
                "has_captcha": false,
                "content": {
                    "title": "Wall",
                    "content_text": "当前环境异常，完成验证后即可继续访问"
                }
            }
        });
        let wall_err =
            TikHubAdapter::parse_wechat_open_response(signed_url, &wall_body, None).unwrap_err();
        assert!(wall_err
            .downcast_ref::<crate::sources::web_extract::CaptchaRequiredError>()
            .is_some());

        // 6. Non-200 code fails closed without leaking raw JSON
        let bad_code = json!({ "code": 500, "data": { "secret_blob": "RAW_BODY_DO_NOT_LEAK" } });
        let code_err =
            TikHubAdapter::parse_wechat_open_response(signed_url, &bad_code, None).unwrap_err();
        assert!(!code_err.to_string().contains("RAW_BODY_DO_NOT_LEAK"));

        // 7. Offline catalog entry lookup
        let dir = tempfile::tempdir().unwrap();
        let cat = dir.path().join("catalog.json");
        std::fs::write(
            &cat,
            json!({ "mcpServers": { "tikhub-wechat": { "command": "npx" } } }).to_string(),
        )
        .unwrap();
        assert!(mcporter_catalog_has_server(&cat, "tikhub-wechat"));
        assert!(!mcporter_catalog_has_server(&cat, "other-server"));
    }
}
