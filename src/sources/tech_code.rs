//! R2 Wave B-1 GitHub / supply-chain `$0` adapters:
//! - `deepwiki` (stateless Streamable HTTP MCP `https://mcp.deepwiki.com/mcp`)
//! - `grep_app` (stateless Streamable HTTP MCP `https://mcp.grep.app`)
//! - `deps_dev` (`https://api.deps.dev/v3/...`)
//! - `osv` (`https://api.osv.dev/v1/...`)
//!
//! All four adapters are free, require zero credentials, never read or send
//! `GITHUB_TOKEN`/`GH_TOKEN` or any auth header, pin their official HTTPS hosts with redirects
//! disabled, and bound response sizes so malformed JSON/SSE/HTML checkpoints fail closed.

use super::{slice_lines, SourceAdapter};
use crate::sources::web_extract::{detect_verification_wall, looks_like_html_document, CaptchaRequiredError};
use crate::types::{
    canonicalize_locator, now_rfc3339, strip_sensitive_query, EvidenceItem, EvidenceTier,
    OpenResponse, ReadDepth,
};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;

pub const DEEPWIKI_MCP_ENDPOINT: &str = "https://mcp.deepwiki.com/mcp";
pub const GREP_APP_MCP_ENDPOINT: &str = "https://mcp.grep.app";
pub const DEPS_DEV_BASE: &str = "https://api.deps.dev";
pub const OSV_API_BASE: &str = "https://api.osv.dev";

pub const MAX_MCP_RESPONSE_BYTES: usize = 1024 * 1024;
pub const MAX_API_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

fn tech_http_client(timeout_secs: u64) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .user_agent(concat!("wrr/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|err| anyhow!("{}", err))
}

/// Reads a response body with a strict byte cap. Never trusts `Content-Length` alone and never
/// buffers an unbounded stream.
async fn read_bounded(mut resp: reqwest::Response, max_bytes: usize, provider: &str) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(anyhow!(
                "{} response too large (content-length {len} > cap {max_bytes})",
                provider
            ));
        }
    }
    let mut out: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| anyhow!("{} body read failed: {}", provider, e))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(anyhow!(
                "{} response body exceeded cap {} bytes",
                provider,
                max_bytes
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn is_challenge_text(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    low.contains("vercel security checkpoint")
        || low.contains("security checkpoint")
        || low.contains("just a moment")
        || low.contains("cf-challenge")
        || low.contains("challenge-platform")
        || low.contains("g-recaptcha")
        || low.contains("h-captcha")
        || low.contains("hcaptcha")
        || low.contains("turnstile")
}

fn reject_wall_or_html(provider: &str, url: &str, status: u16, body: &str) -> Result<()> {
    let low = body.to_ascii_lowercase();
    let explicit_checkpoint = low.contains("vercel security checkpoint")
        || low.contains("security checkpoint");
    let html_doc = looks_like_html_document(body);
    if explicit_checkpoint
        || (html_doc && is_challenge_text(body))
        || ((status == 403 || status == 429) && is_challenge_text(body))
    {
        if let Some(mut wall) = detect_verification_wall(body, url, status) {
            wall.url = strip_sensitive_query(url);
            return Err(wall.into());
        }
        return Err(CaptchaRequiredError {
            wall_kind: "tech_code_security_checkpoint".to_string(),
            url: strip_sensitive_query(url),
            reason: format!("{provider} returned a security challenge/checkpoint page"),
        }
        .into());
    }
    if html_doc {
        return Err(anyhow!(
            "{provider} returned an HTML document instead of JSON/SSE payload"
        ));
    }
    Ok(())
}

const MCP_REQUEST_ID: u64 = 1;

fn jsonrpc_error_message(provider: &str, err: &Value) -> Result<String> {
    let obj = err
        .as_object()
        .ok_or_else(|| anyhow!("{provider} JSON-RPC error must be an object"))?;
    let code = obj
        .get("code")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| anyhow!("{provider} JSON-RPC error missing integer code"))?;
    let msg = obj
        .get("message")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("{provider} JSON-RPC error missing message"))?;
    Err(anyhow!(
        "{provider} JSON-RPC error (code={}): {}",
        code,
        msg
    ))
}

fn validate_jsonrpc_response_for(provider: &str, val: &Value, expected_id: u64) -> Result<String> {
    let obj = val
        .as_object()
        .ok_or_else(|| anyhow!("{provider} JSON-RPC response is not an object"))?;
    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return Err(anyhow!(
            "{provider} JSON-RPC response missing or invalid jsonrpc=2.0"
        ));
    }
    let id_ok = obj
        .get("id")
        .and_then(|v| v.as_u64())
        .is_some_and(|id| id == expected_id);
    if !id_ok {
        return Err(anyhow!(
            "{provider} JSON-RPC response id does not match request id {}",
            expected_id
        ));
    }
    let has_result = obj.contains_key("result");
    let has_error = obj.contains_key("error");
    if has_result == has_error {
        return Err(anyhow!(
            "{provider} JSON-RPC response must contain exactly one of result/error"
        ));
    }
    if let Some(err) = obj.get("error") {
        return jsonrpc_error_message(provider, err);
    }
    let result = obj
        .get("result")
        .filter(|v| v.is_object())
        .ok_or_else(|| anyhow!("{provider} JSON-RPC result must be an object"))?;
    if result.get("isError").and_then(|v| v.as_bool()) == Some(true) {
        let snippet = extract_mcp_result_text(result).unwrap_or_else(|| "tool error".to_string());
        return Err(anyhow!(
            "{provider} MCP tool returned isError=true: {}",
            snippet.chars().take(240).collect::<String>()
        ));
    }
    let text = extract_mcp_result_text(result)
        .ok_or_else(|| anyhow!("{provider} MCP result has no text content"))?;
    if text.trim().is_empty() {
        return Err(anyhow!("{provider} MCP result text is empty"));
    }
    if let Some(mut wall) = detect_verification_wall(&text, provider, 200) {
        wall.url = provider.to_string();
        return Err(wall.into());
    }
    if looks_like_html_document(&text) {
        return Err(anyhow!(
            "{provider} MCP result contained an HTML page instead of evidence"
        ));
    }
    Ok(text)
}

fn extract_mcp_result_text(result: &Value) -> Option<String> {
    if let Some(arr) = result.get("content").and_then(|v| v.as_array()) {
        let mut parts = Vec::new();
        for c in arr {
            if let Some(s) = c.get("text").and_then(|v| v.as_str()) {
                if !s.trim().is_empty() {
                    parts.push(s.trim().to_string());
                }
            }
        }
        if !parts.is_empty() {
            return Some(parts.join("\n\n"));
        }
    }
    if let Some(s) = result.get("text").and_then(|v| v.as_str()) {
        if !s.trim().is_empty() {
            return Some(s.trim().to_string());
        }
    }
    if let Some(s) = result.get("structuredContent") {
        if !s.is_null() {
            return Some(s.to_string());
        }
    }
    None
}

fn is_jsonrpc_notification(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    obj.get("jsonrpc").and_then(|v| v.as_str()) == Some("2.0")
        && obj.get("method").and_then(|v| v.as_str()).is_some()
        && !obj.contains_key("id")
        && !obj.contains_key("result")
        && !obj.contains_key("error")
}

fn parse_single_jsonrpc_event(
    provider: &str,
    val: &Value,
    expected_id: u64,
) -> Result<Option<Value>> {
    if is_jsonrpc_notification(val) {
        return Ok(None);
    }
    let obj = val
        .as_object()
        .ok_or_else(|| anyhow!("{provider} JSON-RPC event is not an object"))?;
    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return Err(anyhow!(
            "{provider} JSON-RPC event missing or invalid jsonrpc=2.0"
        ));
    }
    if obj.get("method").is_some() {
        return Err(anyhow!(
            "{provider} malformed JSON-RPC notification (method with id/result/error)"
        ));
    }
    let id = obj
        .get("id")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| anyhow!("{provider} JSON-RPC response missing numeric id"))?;
    if id != expected_id {
        return Err(anyhow!(
            "{provider} JSON-RPC response id {} does not match request id {}",
            id,
            expected_id
        ));
    }
    let has_result = obj.contains_key("result");
    let has_error = obj.contains_key("error");
    if has_result == has_error {
        return Err(anyhow!(
            "{provider} JSON-RPC response must contain exactly one of result/error"
        ));
    }
    Ok(Some(val.clone()))
}

/// Parses a Streamable HTTP MCP response body (JSON or SSE) into the JSON-RPC response object.
pub fn parse_mcp_stream_response(content_type: &str, body: &str) -> Result<Value> {
    parse_mcp_stream_response_for("mcp", content_type, body, MCP_REQUEST_ID)
}

fn parse_mcp_stream_response_for(
    provider: &str,
    content_type: &str,
    body: &str,
    expected_id: u64,
) -> Result<Value> {
    let ct = content_type.to_ascii_lowercase();
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("{provider} empty MCP response body"));
    }
    if looks_like_html_document(trimmed) {
        return Err(anyhow!("{provider} HTML MCP response body rejected"));
    }
    let is_sse = ct.contains("text/event-stream")
        || trimmed.starts_with("data:")
        || trimmed.contains("\ndata:")
        || trimmed.contains("\r\ndata:");
    if is_sse {
        let mut events: Vec<String> = Vec::new();
        let mut cur: Vec<String> = Vec::new();
        for raw_line in trimmed.lines() {
            let line = raw_line.trim_end_matches('\r');
            if line.is_empty() {
                if !cur.is_empty() {
                    events.push(cur.join("\n"));
                    cur.clear();
                }
                continue;
            }
            if line.starts_with(':') || line.starts_with("event:") || line.starts_with("id:") || line.starts_with("retry:") {
                continue;
            }
            if let Some(rest) = line.strip_prefix("data:") {
                cur.push(rest.strip_prefix(' ').unwrap_or(rest).to_string());
            } else if !line.trim().is_empty() {
                return Err(anyhow!("{provider} malformed SSE line"));
            }
        }
        if !cur.is_empty() {
            events.push(cur.join("\n"));
        }
        let mut matched: Option<Value> = None;
        let mut saw_payload = false;
        for ev in events {
            let ev_trim = ev.trim();
            if ev_trim.is_empty() || ev_trim == "[DONE]" {
                continue;
            }
            saw_payload = true;
            let val: Value = serde_json::from_str(ev_trim)
                .map_err(|err| anyhow!("{provider} malformed SSE JSON payload: {}", err))?;
            if let Some(resp) = parse_single_jsonrpc_event(provider, &val, expected_id)? {
                if matched.is_some() {
                    return Err(anyhow!("{provider} duplicate JSON-RPC responses in SSE stream"));
                }
                matched = Some(resp);
            }
        }
        if !saw_payload {
            return Err(anyhow!("{provider} SSE response contained no JSON-RPC payload"));
        }
        return matched
            .ok_or_else(|| anyhow!("{provider} SSE response contained no matching JSON-RPC response"));
    }
    let val: Value = serde_json::from_str::<Value>(trimmed)
        .map_err(|e| anyhow!("{provider} malformed JSON response: {}", e))?;
    if is_jsonrpc_notification(&val) {
        return Err(anyhow!("{provider} JSON body contained only a notification"));
    }
    parse_single_jsonrpc_event(provider, &val, expected_id)?
        .ok_or_else(|| anyhow!("{provider} JSON-RPC response missing"))
}

/// Shared stateless Streamable HTTP MCP JSON-RPC 2.0 tools/call helper.
/// Sends no credential headers and enforces response size/HTML/JSON-RPC guards.
pub async fn streamable_http_mcp_call(
    client: &reqwest::Client,
    endpoint: &str,
    provider: &str,
    tool_name: &str,
    arguments: Value,
    max_bytes: usize,
) -> Result<String> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": MCP_REQUEST_ID,
        "method": "tools/call",
        "params": { "name": tool_name, "arguments": arguments }
    });
    let resp = client
        .post(endpoint)
        .header(reqwest::header::ACCEPT, "application/json, text/event-stream")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|e| anyhow!("{provider} request failed: {}", e))?;
    let status = resp.status();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = read_bounded(resp, max_bytes, provider).await?;
    let text = String::from_utf8_lossy(&bytes).to_string();
    reject_wall_or_html(provider, endpoint, status.as_u16(), &text)?;
    if !status.is_success() {
        return Err(anyhow!(
            "{provider} HTTP {} from official endpoint",
            status.as_u16()
        ));
    }
    let val = parse_mcp_stream_response_for(provider, &content_type, &text, MCP_REQUEST_ID)?;
    validate_jsonrpc_response_for(provider, &val, MCP_REQUEST_ID)
}

async fn http_get_bounded(
    client: &reqwest::Client,
    url: &str,
    provider: &str,
    max_bytes: usize,
) -> Result<Value> {
    let resp = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| anyhow!("{provider} request failed: {}", e))?;
    let status = resp.status();
    let bytes = read_bounded(resp, max_bytes, provider).await?;
    let text = String::from_utf8_lossy(&bytes).to_string();
    reject_wall_or_html(provider, url, status.as_u16(), &text)?;
    if !status.is_success() {
        return Err(anyhow!(
            "{provider} HTTP {} from official endpoint",
            status.as_u16()
        ));
    }
    serde_json::from_str::<Value>(&text).map_err(|e| anyhow!("{provider} malformed JSON: {}", e))
}

async fn http_post_json_bounded(
    client: &reqwest::Client,
    url: &str,
    provider: &str,
    payload: &Value,
    max_bytes: usize,
) -> Result<Value> {
    let resp = client
        .post(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .json(payload)
        .send()
        .await
        .map_err(|e| anyhow!("{provider} request failed: {}", e))?;
    let status = resp.status();
    let bytes = read_bounded(resp, max_bytes, provider).await?;
    let text = String::from_utf8_lossy(&bytes).to_string();
    reject_wall_or_html(provider, url, status.as_u16(), &text)?;
    if !status.is_success() {
        return Err(anyhow!(
            "{provider} HTTP {} from official endpoint",
            status.as_u16()
        ));
    }
    serde_json::from_str::<Value>(&text).map_err(|e| anyhow!("{provider} malformed JSON: {}", e))
}

fn clean_repo_component(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim().trim_end_matches(['.', ',', ';', ':', ']', '}', ')']);
    let (owner, rest) = trimmed.split_once('/')?;
    let repo = rest.split(['/', '#', '?']).next()?;
    let repo = repo.trim_end_matches(".git");
    let owner_ok = !owner.is_empty()
        && owner.len() <= 39
        && owner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !owner.starts_with('-')
        && !owner.ends_with('-');
    let repo_ok = !repo.is_empty()
        && repo.len() <= 100
        && repo
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && repo != "."
        && repo != "..";
    if owner_ok && repo_ok {
        Some((owner.to_string(), repo.to_string()))
    } else {
        None
    }
}

/// Extracts a strict `owner/repo` from a GitHub URL or explicit `owner/repo` token.
pub fn parse_owner_repo(input: &str) -> Option<(String, String)> {
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    let url_re = URL_RE.get_or_init(|| {
        Regex::new(r"(?i)https?://(?:www\.)?(?:github\.com|deepwiki\.com)/([A-Za-z0-9-]{1,39})/([A-Za-z0-9_.-]{1,100})")
            .unwrap()
    });
    if let Some(caps) = url_re.captures(input) {
        let joined = format!("{}/{}", &caps[1], &caps[2]);
        if let Some(pair) = clean_repo_component(&joined) {
            return Some(pair);
        }
    }
    for token in input.split_whitespace() {
        let token = token.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | ',' | ';'));
        if token.contains("://") {
            continue;
        }
        let candidate = token
            .strip_prefix("repo:")
            .or_else(|| token.strip_prefix("repo="))
            .unwrap_or(token);
        if candidate.matches('/').count() != 1 {
            continue;
        }
        if let Some(pair) = clean_repo_component(candidate) {
            let low_owner = pair.0.to_ascii_lowercase();
            let low_repo = pair.1.to_ascii_lowercase();
            if matches!(low_owner.as_str(), "http" | "https" | "and" | "or" | "the" | "a" | "an" | "to" | "of" | "in" | "on" | "for" | "with" | "vs" | "path" | "src" | "lib" | "docs" | "file" | "dir" | "tcp" | "ip" | "udp" | "dns" | "tls" | "ssl" | "os" | "ui" | "ux" | "ci" | "cd" | "wrr" | "json" | "yaml" | "grpc" | "rest" | "rust" | "go" | "python" | "node") {
                continue;
            }
            if matches!(low_repo.as_str(), "and" | "or" | "the" | "a" | "an" | "to" | "of" | "in" | "on" | "for" | "with" | "vs") {
                continue;
            }
            return Some(pair);
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageSpec {
    /// deps.dev system path segment (lower-case)
    pub system: String,
    /// OSV ecosystem name
    pub ecosystem: String,
    pub package: String,
    /// Optional explicit version parsed from `<spec>@<version>`.
    pub version: Option<String>,
}

fn valid_version_token(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
}

fn valid_package_for_system(system: &str, pkg: &str) -> bool {
    if pkg.is_empty() || pkg.len() > 256 || pkg.contains("://") || pkg.contains('%') {
        return false;
    }
    match system {
        "npm" => {
            let token_ok = |s: &str| {
                !s.is_empty()
                    && s.len() <= 128
                    && s != "."
                    && s != ".."
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            };
            if let Some(rest) = pkg.strip_prefix('@') {
                let Some((scope, name)) = rest.split_once('/') else {
                    return false;
                };
                token_ok(scope) && token_ok(name)
            } else {
                !pkg.contains('/')
                    && !pkg.contains('@')
                    && pkg.len() <= 214
                    && token_ok(pkg)
            }
        }
        "pypi" | "nuget" | "cargo" => pkg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            && pkg != "."
            && pkg != "..",
        "go" => pkg
            .split('/')
            .all(|seg| {
                !seg.is_empty()
                    && seg != "."
                    && seg != ".."
                    && seg
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            }),
        "maven" => {
            if let Some((group, artifact)) = pkg.split_once(':') {
                let ok = |s: &str| {
                    !s.is_empty()
                        && s.chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                };
                ok(group) && ok(artifact)
            } else {
                pkg.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            }
        }
        _ => false,
    }
}

fn package_from_prefix(prefix: &str, rest: &str) -> Option<PackageSpec> {
    let raw = rest
        .trim()
        .trim_matches(|c: char| matches!(c, ',' | ';' | ')' | ']' | '}' | '"' | '\''));
    if raw.is_empty() {
        return None;
    }
    let (system, ecosystem) = match prefix.to_ascii_lowercase().as_str() {
        "crate" | "cargo" | "crates" => ("cargo", "crates.io"),
        "pypi" => ("pypi", "PyPI"),
        "npm" => ("npm", "npm"),
        "go" | "golang" => ("go", "Go"),
        "maven" => ("maven", "Maven"),
        "nuget" => ("nuget", "NuGet"),
        _ => return None,
    };
    let (pkg_raw, version) = if system == "npm" && raw.starts_with('@') {
        if let Some(idx) = raw.rfind('@') {
            if idx > 0 {
                let (p, v) = raw.split_at(idx);
                (p, Some(v.trim_start_matches('@')))
            } else {
                (raw, None)
            }
        } else {
            (raw, None)
        }
    } else if let Some(idx) = raw.rfind('@') {
        if idx > 0 {
            let (p, v) = raw.split_at(idx);
            (p, Some(v.trim_start_matches('@')))
        } else {
            (raw, None)
        }
    } else {
        (raw, None)
    };
    if !valid_package_for_system(system, pkg_raw) {
        return None;
    }
    let version = match version {
        Some(v) if valid_version_token(v) => Some(v.to_string()),
        Some(_) => return None,
        None => None,
    };
    Some(PackageSpec {
        system: system.to_string(),
        ecosystem: ecosystem.to_string(),
        package: pkg_raw.to_string(),
        version,
    })
}

/// Parses package locators/queries prefixed by `crate:`, `pypi:`, `npm:`, `cargo:`,
/// `go:`, `maven:`, `nuget:` or common registry URLs. Optional `@version` is preserved
/// for deps.dev version selection; malformed empty/scoped-empty package ids are rejected.
pub fn parse_package_spec(input: &str) -> Option<PackageSpec> {
    let trimmed = input.trim();
    if let Ok(u) = url::Url::parse(trimmed) {
        let host = u.host_str().unwrap_or("").to_ascii_lowercase();
        let bare = host.strip_prefix("www.").unwrap_or(&host);
        let segs: Vec<&str> = u
            .path_segments()
            .map(|c| c.filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        if bare == "crates.io" && segs.len() >= 2 && segs[0] == "crates" {
            return package_from_prefix("crate", segs[1]);
        }
        if bare == "pypi.org" && segs.len() >= 2 && segs[0] == "project" {
            return package_from_prefix("pypi", segs[1]);
        }
        if bare == "npmjs.com" && segs.len() >= 2 && segs[0] == "package" {
            return package_from_prefix("npm", &segs[1..].join("/"));
        }
        if bare == "pkg.go.dev" && !segs.is_empty() {
            return package_from_prefix("go", &segs.join("/"));
        }
    }
    static SPACE_PREFIX_RE: OnceLock<Regex> = OnceLock::new();
    let space_re = SPACE_PREFIX_RE.get_or_init(|| {
        Regex::new(r"(?i)^\s*(crate|crates|cargo|pypi|npm|go|golang|maven|nuget)\s+(\S+)\s*$").unwrap()
    });
    if let Some(caps) = space_re.captures(trimmed) {
        return package_from_prefix(&caps[1], &caps[2]);
    }
    static PREFIX_RE: OnceLock<Regex> = OnceLock::new();
    let re = PREFIX_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|\s)(crate|crates|cargo|pypi|npm|go|golang|maven|nuget):([A-Za-z0-9_.\-/@:+]+)").unwrap()
    });
    if let Some(caps) = re.captures(trimmed) {
        return package_from_prefix(&caps[1], &caps[2]);
    }
    None
}

fn vuln_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:CVE|GHSA|RUSTSEC|PYSEC|OSV|ZDI|JLSEC|GO|DSA|RHSA|ALPINE|UBUNTU)-[A-Za-z0-9]{1,}(?:-[A-Za-z0-9]{1,})+\b").unwrap()
    })
}

fn looks_like_explicit_osv_request(input: &str) -> bool {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("osv:") || low.starts_with("osv://") {
        return true;
    }
    for prefix in ["cve-", "ghsa-", "rustsec-", "pysec-", "osv-", "zdi-", "jlsec-"] {
        if low.starts_with(prefix) {
            return true;
        }
    }
    let mut parts = trimmed.split_whitespace();
    let first = parts.next().unwrap_or("").to_ascii_lowercase();
    let first_trim = first.trim_end_matches(':');
    if matches!(
        first_trim,
        "crate" | "crates" | "cargo" | "pypi" | "npm" | "go" | "golang" | "maven" | "nuget"
    ) {
        // Explicit ecosystem syntax (with colon or whitespace) must parse or error honestly.
        return first.contains(':') || parts.next().is_some();
    }
    if trimmed.contains(':') && !trimmed.contains("://") {
        return true;
    }
    false
}

pub fn extract_vuln_id(input: &str) -> Option<String> {
    vuln_id_re().find(input).map(|m| {
        let raw = m.as_str();
        match raw.split_once('-') {
            Some((prefix, rest)) => format!("{}-{}", prefix.to_ascii_uppercase(), rest),
            None => raw.to_ascii_uppercase(),
        }
    })
}

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn sanitize_error_reason(msg: &str) -> String {
    let single = msg.replace('\n', " ").replace('\r', " ");
    truncate_chars(single.trim(), 240)
}

fn is_no_results_sentinel(text: &str) -> bool {
    let t = text.trim().trim_matches('"').trim();
    let low = t.to_ascii_lowercase();
    t.eq_ignore_ascii_case("No results found for your query.")
        || low == "no results found for your query"
        || low == "no results found"
        || low.starts_with("no results found for your query.")
        || low.starts_with("no results found for your query")
}

pub struct DeepWikiAdapter {
    client: Result<reqwest::Client>,
    endpoint: String,
}

impl DeepWikiAdapter {
    pub fn new() -> Self {
        Self {
            client: tech_http_client(20),
            endpoint: DEEPWIKI_MCP_ENDPOINT.to_string(),
        }
    }

    /// Test-only loopback seam, compiled only into library unit tests. Production constructors
    /// never accept an alternate base.
    #[cfg(test)]
    fn with_test_base(base: impl Into<String>) -> Self {
        let mut endpoint = base.into().trim_end_matches('/').to_string();
        if let Ok(u) = url::Url::parse(&endpoint) {
            if matches!(u.path(), "" | "/") {
                endpoint.push_str("/mcp");
            }
        }
        Self {
            client: tech_http_client(20),
            endpoint,
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    async fn call(&self, tool: &str, arguments: Value) -> Result<String> {
        let client = self.client.as_ref().map_err(|e| anyhow!("no_redirect_client_build_failed: {e}"))?;
        let fut = streamable_http_mcp_call(
            client,
            &self.endpoint,
            "deepwiki",
            tool,
            arguments,
            MAX_MCP_RESPONSE_BYTES,
        );
        match tokio::time::timeout(std::time::Duration::from_secs(18), fut).await {
            Ok(res) => res,
            Err(_) => Err(anyhow!("deepwiki mcp timed out after 18s")),
        }
    }

    pub async fn ask_wiki_question(&self, repo: &str, question: &str) -> Result<String> {
        self.call(
            "ask_wiki_question",
            json!({ "repoName": repo, "question": question }),
        )
        .await
    }

    pub async fn read_wiki_structure(&self, repo: &str) -> Result<String> {
        self.call("read_wiki_structure", json!({ "repoName": repo }))
            .await
    }

    pub async fn read_wiki_contents(&self, repo: &str) -> Result<String> {
        self.call("read_wiki_contents", json!({ "repoName": repo }))
            .await
    }

    pub fn is_deepwiki_locator(locator: &str) -> bool {
        let low = locator.trim().to_ascii_lowercase();
        low.starts_with("deepwiki:") || low.starts_with("deepwiki://") || low.starts_with("https://deepwiki.com/") || low.starts_with("http://deepwiki.com/")
    }

    fn evidence_from_text(
        &self,
        repo: &str,
        tool: &str,
        question: Option<&str>,
        text: &str,
    ) -> EvidenceItem {
        let locator = format!("https://github.com/{repo}");
        let title = format!("DeepWiki: {repo}");
        let mut item = EvidenceItem::new(
            "deepwiki",
            &locator,
            title,
            truncate_chars(text, 480),
            EvidenceTier::Primary,
            ReadDepth::PartialWindow,
        );
        item.source_family = format!("github:{}", repo.to_ascii_lowercase());
        item.excerpt = Some(text.to_string());
        item.metadata = json!({
            "provider": "deepwiki",
            "tool": tool,
            "repo": repo,
            "question": question,
            "endpoint": self.endpoint,
        });
        item
    }
}

#[async_trait]
impl SourceAdapter for DeepWikiAdapter {
    fn id(&self) -> &str {
        "deepwiki"
    }
    fn display_name(&self) -> &str {
        "DeepWiki (Free GitHub repository wiki)"
    }
    fn dialect_hint(&self) -> &str {
        "Free $0 DeepWiki MCP for repository architecture/usage Q&A; requires a valid owner/repo locator."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let Some((owner, repo)) = parse_owner_repo(query) else {
            return Ok(Vec::new());
        };
        if max_results == 0 {
            return Ok(Vec::new());
        }
        let repo_name = format!("{owner}/{repo}");
        let text = self.ask_wiki_question(&repo_name, query).await?;
        if is_no_results_sentinel(&text) {
            return Ok(Vec::new());
        }
        Ok(vec![self.evidence_from_text(
            &repo_name,
            "ask_wiki_question",
            Some(query),
            &text,
        )])
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let cleaned = locator
            .trim()
            .strip_prefix("deepwiki://")
            .or_else(|| locator.trim().strip_prefix("deepwiki:"))
            .unwrap_or(locator.trim());
        let safe_locator = strip_sensitive_query(cleaned);
        let Some((owner, repo)) = parse_owner_repo(cleaned) else {
            return Err(anyhow!("deepwiki locator has no valid owner/repo: {}", safe_locator));
        };
        let repo_name = format!("{owner}/{repo}");
        let text = self.read_wiki_contents(&repo_name).await?;
        let (sliced, range, total, read_depth) = slice_lines(&text, line_range, 160);
        let loc = format!("https://github.com/{repo_name}");
        Ok(OpenResponse {
            locator: loc.clone(),
            canonical_key: canonicalize_locator(&loc),
            source: "deepwiki".to_string(),
            title: format!("DeepWiki: {repo_name}"),
            tier: EvidenceTier::Primary,
            read_depth,
            line_range: Some(range),
            total_lines: total,
            content: sliced,
            metadata: json!({
                "provider": "deepwiki",
                "tool": "read_wiki_contents",
                "repo": repo_name,
                "endpoint": self.endpoint,
            }),
            observed_at: now_rfc3339(),
            ..Default::default()
        })
    }
}

pub struct GrepAppAdapter {
    client: Result<reqwest::Client>,
    endpoint: String,
}

impl GrepAppAdapter {
    pub fn new() -> Self {
        Self {
            client: tech_http_client(20),
            endpoint: GREP_APP_MCP_ENDPOINT.to_string(),
        }
    }

    #[cfg(test)]
    fn with_test_base(base: impl Into<String>) -> Self {
        Self {
            client: tech_http_client(20),
            endpoint: base.into().trim_end_matches('/').to_string(),
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn is_grep_app_locator(locator: &str) -> bool {
        let low = locator.trim().to_ascii_lowercase();
        low.starts_with("grep_app:") || low.starts_with("grep_app://")
    }

    async fn call_search(&self, query: &str) -> Result<String> {
        let client = self.client.as_ref().map_err(|e| anyhow!("no_redirect_client_build_failed: {e}"))?;
        let fut = streamable_http_mcp_call(
            client,
            &self.endpoint,
            "grep_app",
            "searchGitHub",
            json!({ "query": query }),
            MAX_MCP_RESPONSE_BYTES,
        );
        match tokio::time::timeout(std::time::Duration::from_secs(18), fut).await {
            Ok(res) => res,
            Err(_) => Err(anyhow!("grep_app mcp timed out after 18s")),
        }
    }

    fn items_from_text(&self, query: &str, text: &str, max_results: usize) -> Vec<EvidenceItem> {
        let cap = max_results.max(1);
        if is_no_results_sentinel(text) {
            return Vec::new();
        }
        let locator = format!("https://grep.app/search?q={}", url::form_urlencoded::byte_serialize(query.as_bytes()).collect::<String>());
        if let Ok(val) = serde_json::from_str::<Value>(text.trim()) {
            if val.pointer("/hits/total").and_then(|v| v.as_u64()) == Some(0) {
                return Vec::new();
            }
            if let Some(hits_val) = val.pointer("/hits/hits").or_else(|| val.get("hits")) {
                let Some(hits) = hits_val.as_array() else {
                    // Structured zero-hit envelopes (e.g. {"hits":{"total":0}}) are empty.
                    return Vec::new();
                };
                if hits.is_empty() {
                    return Vec::new();
                }
                let mut out = Vec::new();
                for hit in hits.iter().take(cap) {
                    let repo = hit
                        .get("repo")
                        .or_else(|| hit.get("repo_raw"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let path = hit
                        .get("path")
                        .or_else(|| hit.get("path_raw"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if repo.is_empty() && path.is_empty() {
                        continue;
                    }
                    let snippet = hit
                        .pointer("/content/snippet")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let loc = if !repo.is_empty() && !path.is_empty() {
                        format!("https://github.com/{}/blob/HEAD/{}", repo, path)
                    } else {
                        locator.clone()
                    };
                    let title = if !path.is_empty() {
                        format!("grep.app: {repo}/{path}")
                    } else {
                        format!("grep.app: {repo}")
                    };
                    let mut item = EvidenceItem::new(
                        "grep_app",
                        &loc,
                        title,
                        truncate_chars(snippet, 480),
                        EvidenceTier::Primary,
                        ReadDepth::SnippetOnly,
                    );
                    item.source_family = if repo.is_empty() {
                        "code:grep_app".to_string()
                    } else {
                        format!("github:{}", repo.to_ascii_lowercase())
                    };
                    item.excerpt = Some(snippet.to_string());
                    item.metadata = json!({
                        "provider": "grep_app",
                        "tool": "searchGitHub",
                        "query": query,
                        "repo": repo,
                        "path": path,
                        "endpoint": self.endpoint,
                    });
                    out.push(item);
                }
                return out;
            }
        }
        let mut item = EvidenceItem::new(
            "grep_app",
            &locator,
            format!("grep.app search: {query}"),
            truncate_chars(text, 480),
            EvidenceTier::Primary,
            ReadDepth::PartialWindow,
        );
        item.excerpt = Some(text.to_string());
        item.metadata = json!({
            "provider": "grep_app",
            "tool": "searchGitHub",
            "query": query,
            "endpoint": self.endpoint,
        });
        vec![item]
    }
}

#[async_trait]
impl SourceAdapter for GrepAppAdapter {
    fn id(&self) -> &str {
        "grep_app"
    }
    fn display_name(&self) -> &str {
        "grep.app (Free GitHub code search MCP)"
    }
    fn dialect_hint(&self) -> &str {
        "Free $0 grep.app MCP GitHub code search; official mcp.grep.app endpoint only (never grep.app/api/search)."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        if query.trim().is_empty() || max_results == 0 {
            return Ok(Vec::new());
        }
        let text = self.call_search(query).await?;
        Ok(self.items_from_text(query, &text, max_results))
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let trimmed = locator.trim();
        let query = if let Some(rest) = trimmed
            .strip_prefix("grep_app:")
            .or_else(|| trimmed.strip_prefix("grep_app://"))
        {
            rest.trim().to_string()
        } else if let Ok(u) = url::Url::parse(trimmed) {
            if u.host_str().map(|h| h.eq_ignore_ascii_case("grep.app")) == Some(true) {
                u.query_pairs()
                    .find(|(k, _)| k == "q")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default()
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        if query.trim().is_empty() {
            return Err(anyhow!("grep_app locator has no search query"));
        }
        let text = self.call_search(&query).await?;
        let items = self.items_from_text(&query, &text, 1);
        let item = items
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("grep_app returned no search results"))?;
        let body = item.excerpt.clone().unwrap_or(item.snippet.clone());
        let (sliced, range, total, read_depth) = slice_lines(&body, line_range, 160);
        Ok(OpenResponse {
            locator: item.locator.clone(),
            canonical_key: item.canonical_key.clone(),
            source: "grep_app".to_string(),
            title: item.title,
            tier: EvidenceTier::Primary,
            read_depth,
            line_range: Some(range),
            total_lines: total,
            content: sliced,
            metadata: item.metadata,
            observed_at: now_rfc3339(),
            ..Default::default()
        })
    }
}

fn encode_path_segment(input: &str) -> String {
    let mut out = String::new();
    for b in input.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn validate_package_response(spec: &PackageSpec, val: &Value) -> Result<()> {
    let Some(obj) = val.as_object() else {
        return Err(anyhow!("deps_dev package response is not an object"));
    };
    let key = obj
        .get("packageKey")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow!("deps_dev package response missing packageKey"))?;
    let sys = key
        .get("system")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("deps_dev packageKey missing system"))?;
    let name = key
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("deps_dev packageKey missing name"))?;
    if !sys.eq_ignore_ascii_case(&spec.system) || !name.eq_ignore_ascii_case(&spec.package) {
        return Err(anyhow!("deps_dev package response key mismatch"));
    }
    let versions = obj
        .get("versions")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("deps_dev package response missing versions"))?;
    if versions.is_empty() {
        return Err(anyhow!("deps_dev package response has no versions"));
    }
    for entry in versions {
        let entry_obj = entry
            .as_object()
            .ok_or_else(|| anyhow!("deps_dev version entry is not an object"))?;
        let vk = entry_obj
            .get("versionKey")
            .and_then(|v| v.as_object())
            .ok_or_else(|| anyhow!("deps_dev version entry missing versionKey"))?;
        let vsys = vk
            .get("system")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("deps_dev versionKey missing system"))?;
        let vname = vk
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("deps_dev versionKey missing name"))?;
        let version = vk
            .get("version")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("deps_dev versionKey missing version"))?;
        if !vsys.eq_ignore_ascii_case(&spec.system)
            || !vname.eq_ignore_ascii_case(&spec.package)
            || !valid_version_token(version)
        {
            return Err(anyhow!("deps_dev versionKey mismatch or invalid version"));
        }
        if let Some(is_default) = entry_obj.get("isDefault") {
            if !is_default.is_boolean() {
                return Err(anyhow!("deps_dev version isDefault is not boolean"));
            }
        }
    }
    Ok(())
}

fn select_package_version(spec: &PackageSpec, val: &Value) -> Result<String> {
    let versions = val
        .get("versions")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("deps_dev package response missing versions"))?;
    let mut defaults = Vec::new();
    for entry in versions {
        let Some(vk) = entry.get("versionKey") else {
            continue;
        };
        let Some(version) = vk.get("version").and_then(|v| v.as_str()) else {
            continue;
        };
        let is_default = entry.get("isDefault").and_then(|v| v.as_bool()) == Some(true);
        if let Some(wanted) = spec.version.as_deref() {
            if version == wanted {
                return Ok(version.to_string());
            }
        } else if is_default {
            defaults.push(version.to_string());
        }
    }
    if let Some(wanted) = spec.version.as_deref() {
        return Err(anyhow!("deps_dev package has no requested version {}", wanted));
    }
    match defaults.len() {
        1 => Ok(defaults.remove(0)),
        0 => Err(anyhow!("deps_dev package has no default version")),
        _ => Err(anyhow!("deps_dev package has multiple default versions")),
    }
}

fn validate_version_response(spec: &PackageSpec, version: &str, val: &Value) -> Result<()> {
    let obj = val
        .as_object()
        .ok_or_else(|| anyhow!("deps_dev version response is not an object"))?;
    let vk = obj
        .get("versionKey")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow!("deps_dev version response missing versionKey"))?;
    let vsys = vk.get("system").and_then(|v| v.as_str()).unwrap_or("");
    let vname = vk.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let vver = vk.get("version").and_then(|v| v.as_str()).unwrap_or("");
    if !vsys.eq_ignore_ascii_case(&spec.system)
        || !vname.eq_ignore_ascii_case(&spec.package)
        || vver != version
    {
        return Err(anyhow!("deps_dev version response key mismatch"));
    }
    if let Some(licenses) = obj.get("licenses") {
        let arr = licenses
            .as_array()
            .ok_or_else(|| anyhow!("deps_dev licenses is not an array"))?;
        if arr.iter().any(|v| !v.is_string()) {
            return Err(anyhow!("deps_dev licenses contains non-string"));
        }
    }
    for field in ["advisories", "advisoryKeys"] {
        if let Some(advisories) = obj.get(field) {
            let arr = advisories
                .as_array()
                .ok_or_else(|| anyhow!("deps_dev {} is not an array", field))?;
            for adv in arr {
                let adv_obj = adv
                    .as_object()
                    .ok_or_else(|| anyhow!("deps_dev {} entry is not an object", field))?;
                let id = adv_obj.get("id").or_else(|| adv_obj.get("advisoryKey").and_then(|k| k.get("id")));
                if let Some(id) = id {
                    if !id.is_string() {
                        return Err(anyhow!("deps_dev {} advisory id is not a string", field));
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_dependencies_response(val: &Value) -> Result<()> {
    let obj = val
        .as_object()
        .ok_or_else(|| anyhow!("deps_dev dependencies response is not an object"))?;
    let nodes = obj
        .get("nodes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("deps_dev dependencies response missing nodes"))?;
    let edges = obj
        .get("edges")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("deps_dev dependencies response missing edges"))?;
    for node in nodes {
        let node_obj = node
            .as_object()
            .ok_or_else(|| anyhow!("deps_dev dependency node is not an object"))?;
        if let Some(vk) = node_obj.get("versionKey") {
            let vk_obj = vk
                .as_object()
                .ok_or_else(|| anyhow!("deps_dev dependency versionKey is not an object"))?;
            for field in ["system", "name", "version"] {
                if !vk_obj.get(field).map(|v| v.is_string()).unwrap_or(false) {
                    return Err(anyhow!("deps_dev dependency versionKey missing {}", field));
                }
            }
        } else {
            return Err(anyhow!("deps_dev dependency node missing versionKey"));
        }
    }
    for edge in edges {
        let edge_obj = edge
            .as_object()
            .ok_or_else(|| anyhow!("deps_dev dependency edge is not an object"))?;
        for field in ["fromNode", "toNode"] {
            if !edge_obj.get(field).map(|v| v.is_u64()).unwrap_or(false) {
                return Err(anyhow!("deps_dev dependency edge missing {}", field));
            }
        }
    }
    Ok(())
}

fn summarize_dependencies(val: &Value) -> Vec<String> {
    let Some(nodes) = val.get("nodes").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for node in nodes {
        let relation = node.get("relation").and_then(|v| v.as_str()).unwrap_or("DIRECT");
        if relation.eq_ignore_ascii_case("SELF") {
            continue;
        }
        let Some(vk) = node.get("versionKey") else {
            continue;
        };
        let sys = vk.get("system").and_then(|v| v.as_str()).unwrap_or("");
        let name = vk.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let ver = vk.get("version").and_then(|v| v.as_str()).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let label = if sys.is_empty() {
            format!("{}@{}", name, ver)
        } else {
            format!("{}:{}@{}", sys.to_ascii_lowercase(), name, ver)
        };
        if !out.contains(&label) {
            out.push(label);
        }
    }
    out
}

fn validate_project_response(owner: &str, repo: &str, val: &Value) -> Result<()> {
    let obj = val
        .as_object()
        .ok_or_else(|| anyhow!("deps_dev project response is not an object"))?;
    let key = obj
        .get("projectKey")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow!("deps_dev project response missing projectKey"))?;
    let id = key
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("deps_dev projectKey missing id"))?;
    let expected = format!("github.com/{owner}/{repo}");
    if !id.eq_ignore_ascii_case(&expected) {
        return Err(anyhow!("deps_dev projectKey mismatch"));
    }
    if let Some(scorecard) = obj.get("scorecard") {
        let sc = scorecard
            .as_object()
            .ok_or_else(|| anyhow!("deps_dev scorecard is not an object"))?;
        if let Some(score) = sc.get("overallScore") {
            if !score.is_number() {
                return Err(anyhow!("deps_dev scorecard overallScore is not a number"));
            }
        }
    }
    Ok(())
}

pub struct DepsDevAdapter {
    client: Result<reqwest::Client>,
    base: String,
}

impl DepsDevAdapter {
    pub fn new() -> Self {
        Self {
            client: tech_http_client(20),
            base: DEPS_DEV_BASE.to_string(),
        }
    }

    #[cfg(test)]
    fn with_test_base(base: impl Into<String>) -> Self {
        Self {
            client: tech_http_client(20),
            base: base.into().trim_end_matches('/').to_string(),
        }
    }

    pub fn api_base(&self) -> &str {
        &self.base
    }

    pub fn is_deps_dev_locator(locator: &str) -> bool {
        let low = locator.trim().to_ascii_lowercase();
        low.starts_with("deps_dev:") || low.starts_with("depsdev:")
    }

    fn package_url(&self, spec: &PackageSpec) -> String {
        format!(
            "{}/v3/systems/{}/packages/{}",
            self.base,
            encode_path_segment(&spec.system),
            encode_path_segment(&spec.package)
        )
    }

    fn version_url(&self, spec: &PackageSpec, version: &str) -> String {
        format!("{}/versions/{}", self.package_url(spec), encode_path_segment(version))
    }

    fn dependencies_url(&self, spec: &PackageSpec, version: &str) -> String {
        format!("{}:dependencies", self.version_url(spec, version))
    }

    fn project_url(&self, owner: &str, repo: &str) -> String {
        let key = format!("github.com/{owner}/{repo}");
        format!("{}/v3/projects/{}", self.base, encode_path_segment(&key))
    }

    async fn fetch_package_value(&self, spec: &PackageSpec) -> Result<Value> {
        let client = self.client.as_ref().map_err(|e| anyhow!("no_redirect_client_build_failed: {e}"))?;
        let url = self.package_url(spec);
        let val = http_get_bounded(client, &url, "deps_dev", MAX_API_RESPONSE_BYTES).await?;
        validate_package_response(spec, &val)?;
        Ok(val)
    }

    async fn fetch_version_details(&self, spec: &PackageSpec, version: &str) -> Result<Value> {
        let client = self.client.as_ref().map_err(|e| anyhow!("no_redirect_client_build_failed: {e}"))?;
        let url = self.version_url(spec, version);
        let val = http_get_bounded(client, &url, "deps_dev", MAX_API_RESPONSE_BYTES).await?;
        validate_version_response(spec, version, &val)?;
        Ok(val)
    }

    async fn fetch_dependencies(&self, spec: &PackageSpec, version: &str) -> Result<Value> {
        let client = self.client.as_ref().map_err(|e| anyhow!("no_redirect_client_build_failed: {e}"))?;
        let url = self.dependencies_url(spec, version);
        let val = http_get_bounded(client, &url, "deps_dev", MAX_API_RESPONSE_BYTES).await?;
        validate_dependencies_response(&val)?;
        Ok(val)
    }

    async fn fetch_project_value(&self, owner: &str, repo: &str) -> Result<Value> {
        let client = self.client.as_ref().map_err(|e| anyhow!("no_redirect_client_build_failed: {e}"))?;
        let url = self.project_url(owner, repo);
        let val = http_get_bounded(client, &url, "deps_dev", MAX_API_RESPONSE_BYTES).await?;
        validate_project_response(owner, repo, &val)?;
        Ok(val)
    }

    async fn package_bundle(
        &self,
        spec: &PackageSpec,
    ) -> Result<(String, Value, Option<Value>, Option<Value>, Option<String>, Option<String>)> {
        let package_val = self.fetch_package_value(spec).await?;
        let version = select_package_version(spec, &package_val)?;
        let details = self.fetch_version_details(spec, &version).await;
        let deps = self.fetch_dependencies(spec, &version).await;
        match (details, deps) {
            (Err(details_err), Err(deps_err)) => Err(anyhow!(
                "deps_dev package enrichment unavailable: version details failed ({}); dependency graph failed ({})",
                sanitize_error_reason(&details_err.to_string()),
                sanitize_error_reason(&deps_err.to_string())
            )),
            (details, deps) => Ok((
                version,
                package_val,
                details.as_ref().ok().cloned(),
                deps.as_ref().ok().cloned(),
                details.err().map(|e| sanitize_error_reason(&e.to_string())),
                deps.err().map(|e| sanitize_error_reason(&e.to_string())),
            )),
        }
    }

    fn package_item(
        &self,
        spec: &PackageSpec,
        version: &str,
        package_val: &Value,
        details: Option<&Value>,
        deps: Option<&Value>,
        details_error: Option<&str>,
        dependencies_error: Option<&str>,
    ) -> EvidenceItem {
        let versions = package_val
            .get("versions")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let versions_total = versions.len();
        let mut version_entries: Vec<(String, String, bool, bool)> = Vec::new();
        let mut published_at: Option<String> = None;
        let mut is_default = false;
        let mut is_deprecated = false;
        let mut deprecated_reason = String::new();
        for entry in versions {
            let Some(vk) = entry.get("versionKey") else { continue };
            let Some(v) = vk.get("version").and_then(|v| v.as_str()) else { continue };
            let p = entry.get("publishedAt").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let default = entry.get("isDefault").and_then(|v| v.as_bool()) == Some(true);
            let deprecated = entry.get("isDeprecated").and_then(|v| v.as_bool()) == Some(true);
            if v == version {
                if published_at.is_none() && !p.is_empty() {
                    published_at = Some(p.clone());
                }
                is_default = default;
                is_deprecated = deprecated;
                deprecated_reason = entry
                    .get("deprecatedReason")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
            }
            version_entries.push((v.to_string(), p, default, deprecated));
        }
        if let Some(d) = details {
            if let Some(p) = d.get("publishedAt").and_then(|v| v.as_str()) {
                if !p.is_empty() {
                    published_at = Some(p.to_string());
                }
            }
            if let Some(b) = d.get("isDefault").and_then(|v| v.as_bool()) {
                is_default = b;
            }
            if let Some(b) = d.get("isDeprecated").and_then(|v| v.as_bool()) {
                is_deprecated = b;
            }
            if let Some(r) = d.get("deprecatedReason").and_then(|v| v.as_str()) {
                if !r.is_empty() {
                    deprecated_reason = r.to_string();
                }
            }
        }
        version_entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
        let recent_versions: Vec<String> = version_entries
            .iter()
            .filter(|(v, _, _, _)| v != version)
            .take(5)
            .map(|(v, _, _, _)| v.clone())
            .collect();
        let licenses = details
            .and_then(|v| v.get("licenses"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let mut advisories = Vec::new();
        let mut advisories_known = false;
        if let Some(details) = details {
            for field in ["advisories", "advisoryKeys"] {
                if let Some(arr) = details.get(field).and_then(|v| v.as_array()) {
                    advisories_known = true;
                    for a in arr {
                        if let Some(id) = a
                            .get("id")
                            .or_else(|| a.get("advisoryKey").and_then(|k| k.get("id")))
                            .and_then(|v| v.as_str())
                        {
                            let id = id.to_string();
                            if !advisories.contains(&id) {
                                advisories.push(id);
                            }
                        }
                    }
                }
            }
        }
        let dependencies_known = deps.is_some();
        let dependencies = deps.map(summarize_dependencies).unwrap_or_default();
        let slsa: Vec<Value> = details
            .and_then(|d| d.get("slsaProvenances"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|p| {
                        json!({
                            "source_repository": p.get("sourceRepository").and_then(|v| v.as_str()).unwrap_or(""),
                            "commit": p.get("commit").and_then(|v| v.as_str()).unwrap_or(""),
                            "verified": p.get("verified").and_then(|v| v.as_bool()).unwrap_or(false),
                            "url": p.get("url").and_then(|v| v.as_str()).unwrap_or(""),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let provenance_status = if slsa.is_empty() {
            "unknown"
        } else if slsa.iter().any(|p| p.get("verified").and_then(|v| v.as_bool()) == Some(true)) {
            "verified"
        } else {
            "unverified"
        };
        let source_repo = details
            .and_then(|d| d.get("links"))
            .and_then(|v| v.as_array())
            .and_then(|arr| {
                arr.iter().find(|l| l.get("label").and_then(|v| v.as_str()) == Some("SOURCE_REPO"))
            })
            .and_then(|l| l.get("url"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let scorecard = details.and_then(|d| d.get("scorecard")).cloned().unwrap_or(Value::Null);
        let scorecard_score = scorecard.get("overallScore").and_then(|v| v.as_f64());
        let scorecard_status = if scorecard.is_null() {
            "not_included"
        } else if scorecard_score.is_some() {
            "reported"
        } else {
            "unknown"
        };
        let advisories_label = if !advisories_known {
            "unknown".to_string()
        } else if advisories.is_empty() {
            "none".to_string()
        } else {
            advisories.join(", ")
        };
        let dependencies_label = if dependencies_known {
            dependencies.len().to_string()
        } else {
            "unknown".to_string()
        };
        let locator = format!("deps_dev:{}/{}", spec.system, spec.package);
        let mut content = format!(
            "# deps.dev {}:{} @ {}\nPublished: {}\nLicenses: {}\nAdvisories: {}\nDirect dependencies: {}\nProvenance/SLSA: {} ({})\nScorecard: {}\nVersions total: {}\nRecent versions: {}\n",
            spec.system,
            spec.package,
            version,
            published_at.as_deref().unwrap_or("unknown"),
            if licenses.is_empty() { "unknown".to_string() } else { licenses.join(", ") },
            advisories_label,
            dependencies_label,
            provenance_status,
            if source_repo.is_empty() { "unknown".to_string() } else { source_repo.to_string() },
            match scorecard_score { Some(s) => format!("{s}"), None => scorecard_status.to_string() },
            versions_total,
            if recent_versions.is_empty() { "none".to_string() } else { recent_versions.join(", ") },
        );
        if advisories_known && !advisories.is_empty() {
            content.push_str(&format!("Advisory IDs: {}\n", advisories.join(", ")));
        }
        if dependencies_known && !dependencies.is_empty() {
            content.push_str("Dependencies:\n");
            for dep in dependencies.iter().take(24) {
                content.push_str("- ");
                content.push_str(dep);
                content.push('\n');
            }
        }
        if let Some(err) = dependencies_error {
            content.push_str(&format!("Dependencies note: {}\n", err));
        }
        if let Some(err) = details_error {
            content.push_str(&format!("Version details note: {}\n", err));
        }
        if is_deprecated {
            content.push_str(&format!("Deprecated: {}\n", if deprecated_reason.is_empty() { "yes" } else { deprecated_reason.as_str() }));
        }
        let mut item = EvidenceItem::new(
            "deps_dev",
            &locator,
            format!("deps.dev {} {} ({})", spec.system, spec.package, version),
            truncate_chars(&content, 480),
            EvidenceTier::Primary,
            ReadDepth::PartialWindow,
        );
        item.source_family = format!("pkg:{}:{}", spec.system, spec.package.to_ascii_lowercase());
        item.published_at = published_at.clone();
        item.excerpt = Some(content);
        item.metadata = json!({
            "provider": "deps_dev",
            "package": spec.package,
            "package_name": spec.package,
            "ecosystem": spec.system,
            "osv_ecosystem": spec.ecosystem,
            "version": version,
            "target_version": version,
            "latest_version": version,
            "is_default": is_default,
            "is_deprecated": is_deprecated,
            "deprecated_reason": deprecated_reason,
            "published_at": published_at,
            "licenses": licenses,
            "advisory_ids": if advisories_known { json!(advisories) } else { Value::Null },
            "advisories_status": if !advisories_known { "unknown" } else if advisories.is_empty() { "none" } else { "reported" },
            "dependencies": if dependencies_known { json!(dependencies) } else { Value::Null },
            "dependencies_status": if dependencies_known { "reported" } else { "unknown" },
            "dependencies_error": dependencies_error,
            "details_error": details_error,
            "version_details": details.is_some(),
            "dependency_graph": deps.is_some(),
            "provenance_status": provenance_status,
            "slsa_provenances": slsa,
            "source_repository": source_repo,
            "scorecard": scorecard,
            "scorecard_status": scorecard_status,
            "versions_total": versions_total,
            "recent_versions": recent_versions,
            "endpoint": self.base,
        });
        item
    }

    fn project_item(&self, owner: &str, repo: &str, val: &Value) -> EvidenceItem {
        let locator = format!("https://github.com/{owner}/{repo}");
        let score = val
            .pointer("/scorecard/overallScore")
            .and_then(|v| v.as_f64());
        let score_date = val
            .pointer("/scorecard/scorecardDate")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let checks = val
            .pointer("/scorecard/checks")
            .and_then(|v| v.as_array())
            .map(Vec::len)
            .unwrap_or(0);
        let content = format!(
            "# deps.dev project github.com/{owner}/{repo}\nScorecard: {}\nScorecard date: {}\nChecks: {}\n",
            match score { Some(s) => format!("{s}"), None => "unknown".to_string() },
            if score_date.is_empty() { "unknown" } else { score_date },
            checks
        );
        let mut item = EvidenceItem::new(
            "deps_dev",
            &locator,
            format!("deps.dev project github.com/{owner}/{repo}"),
            truncate_chars(&content, 480),
            EvidenceTier::Primary,
            ReadDepth::PartialWindow,
        );
        item.source_family = format!("github:{}", format!("{owner}/{repo}").to_ascii_lowercase());
        item.excerpt = Some(content);
        item.metadata = json!({
            "provider": "deps_dev",
            "project": format!("github.com/{owner}/{repo}"),
            "scorecard": score,
            "scorecard_date": score_date,
            "scorecard_checks": checks,
            "scorecard_status": if score.is_some() { "reported" } else { "unknown" },
            "endpoint": self.base,
        });
        item
    }

    fn parse_locator(&self, locator: &str) -> Option<ResultKind> {
        let cleaned = locator
            .trim()
            .strip_prefix("deps_dev:")
            .or_else(|| locator.trim().strip_prefix("depsdev:"))
            .unwrap_or(locator.trim());
        let cleaned = cleaned.strip_prefix("deps-dev:").unwrap_or(cleaned);
        if let Some(spec) = parse_package_spec(cleaned) {
            return Some(ResultKind::Package(spec));
        }
        if let Some((system, pkg)) = cleaned.split_once('/') {
            if let Some(mut spec) = package_from_prefix(system, pkg) {
                spec.system = spec.system.to_ascii_lowercase();
                return Some(ResultKind::Package(spec));
            }
        }
        parse_owner_repo(cleaned).map(|(o, r)| ResultKind::Project { owner: o, repo: r })
    }
}

enum ResultKind {
    Package(PackageSpec),
    Project { owner: String, repo: String },
}

#[async_trait]
impl SourceAdapter for DepsDevAdapter {
    fn id(&self) -> &str {
        "deps_dev"
    }
    fn display_name(&self) -> &str {
        "deps.dev (Free package & Scorecard metadata)"
    }
    fn dialect_hint(&self) -> &str {
        "Free $0 deps.dev v3 API for package versions/dependencies/advisories and OpenSSF Scorecard; requires an explicit ecosystem+package or owner/repo."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        if max_results == 0 {
            return Ok(Vec::new());
        }
        if let Some(spec) = parse_package_spec(query) {
            let (version, package_val, details, deps, details_error, dependencies_error) =
                self.package_bundle(&spec).await?;
            return Ok(vec![self.package_item(
                &spec,
                &version,
                &package_val,
                details.as_ref(),
                deps.as_ref(),
                details_error.as_deref(),
                dependencies_error.as_deref(),
            )]);
        }
        let Some((owner, repo)) = parse_owner_repo(query) else {
            return Ok(Vec::new());
        };
        let val = self.fetch_project_value(&owner, &repo).await?;
        Ok(vec![self.project_item(&owner, &repo, &val)])
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let Some(kind) = self.parse_locator(locator) else {
            return Err(anyhow!("deps_dev locator has no package spec or owner/repo"));
        };
        match kind {
            ResultKind::Package(spec) => {
                let (version, package_val, details, deps, details_error, dependencies_error) =
                    self.package_bundle(&spec).await?;
                let item = self.package_item(
                    &spec,
                    &version,
                    &package_val,
                    details.as_ref(),
                    deps.as_ref(),
                    details_error.as_deref(),
                    dependencies_error.as_deref(),
                );
                self.item_to_open(item, line_range)
            }
            ResultKind::Project { owner, repo } => {
                let val = self.fetch_project_value(&owner, &repo).await?;
                let item = self.project_item(&owner, &repo, &val);
                self.item_to_open(item, line_range)
            }
        }
    }
}

impl DepsDevAdapter {
    fn item_to_open(&self, item: EvidenceItem, line_range: Option<(usize, usize)>) -> Result<OpenResponse> {
        let text = item.excerpt.unwrap_or(item.snippet);
        let (sliced, range, total, read_depth) = slice_lines(&text, line_range, 160);
        Ok(OpenResponse {
            locator: item.locator.clone(),
            canonical_key: item.canonical_key.clone(),
            source: "deps_dev".to_string(),
            title: item.title,
            tier: EvidenceTier::Primary,
            read_depth,
            line_range: Some(range),
            total_lines: total,
            content: sliced,
            metadata: item.metadata,
            observed_at: now_rfc3339(),
            ..Default::default()
        })
    }
}

pub struct OsvAdapter {
    client: Result<reqwest::Client>,
    base: String,
}

impl OsvAdapter {
    pub fn new() -> Self {
        Self {
            client: tech_http_client(20),
            base: OSV_API_BASE.to_string(),
        }
    }

    #[cfg(test)]
    fn with_test_base(base: impl Into<String>) -> Self {
        Self {
            client: tech_http_client(20),
            base: base.into().trim_end_matches('/').to_string(),
        }
    }

    pub fn api_base(&self) -> &str {
        &self.base
    }

    pub fn is_osv_locator(locator: &str) -> bool {
        let trimmed = locator.trim();
        let low = trimmed.to_ascii_lowercase();
        if low.starts_with("osv:") || low.starts_with("osv://") {
            return true;
        }
        // Bare native vulnerability IDs (GHSA-f82v-jwr5-mffw, CVE-..., RUSTSEC-..., PYSEC-...)
        // route directly to OSV without requiring the osv: prefix.
        if trimmed.chars().any(|c| c.is_whitespace() || c == '/' || c == '\\') {
            return false;
        }
        if let Some(m) = vuln_id_re().find(trimmed) {
            return m.start() == 0 && m.end() == trimmed.len();
        }
        false
    }

    async fn fetch_vuln(&self, id: &str) -> Result<Value> {
        let client = self.client.as_ref().map_err(|e| anyhow!("no_redirect_client_build_failed: {e}"))?;
        let url = format!("{}/v1/vulns/{}", self.base, id);
        http_get_bounded(client, &url, "osv", MAX_API_RESPONSE_BYTES).await
    }

    async fn query_package(&self, spec: &PackageSpec) -> Result<Value> {
        let client = self.client.as_ref().map_err(|e| anyhow!("no_redirect_client_build_failed: {e}"))?;
        let url = format!("{}/v1/query", self.base);
        let payload = json!({
            "package": { "name": spec.package, "ecosystem": spec.ecosystem }
        });
        http_post_json_bounded(client, &url, "osv", &payload, MAX_API_RESPONSE_BYTES).await
    }

    fn vuln_item(&self, val: &Value, fallback_locator: &str) -> EvidenceItem {
        let id = val
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN");
        let summary = val
            .get("summary")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| val.get("details").and_then(|v| v.as_str()))
            .unwrap_or("OSV vulnerability record");
        let locator = format!("https://osv.dev/vulnerability/{id}");
        let mut sections = vec![format!("# {}: {}", id, summary)];
        if let Some(details) = val.get("details").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
            sections.push(details.to_string());
        }
        if let Some(aliases) = val.get("aliases").and_then(|v| v.as_array()) {
            let al: Vec<&str> = aliases.iter().filter_map(|v| v.as_str()).collect();
            if !al.is_empty() {
                sections.push(format!("Aliases: {}", al.join(", ")));
            }
        }
        if let Some(affected) = val.get("affected").and_then(|v| v.as_array()) {
            let pkgs: Vec<String> = affected
                .iter()
                .filter_map(|a| {
                    let p = a.get("package")?;
                    Some(format!(
                        "{}:{}",
                        p.get("ecosystem").and_then(|v| v.as_str()).unwrap_or("?"),
                        p.get("name").and_then(|v| v.as_str()).unwrap_or("?")
                    ))
                })
                .collect();
            if !pkgs.is_empty() {
                sections.push(format!("Affected: {}", pkgs.join(", ")));
            }
        }
        if let Some(refs) = val.get("references").and_then(|v| v.as_array()) {
            let urls: Vec<&str> = refs
                .iter()
                .filter_map(|r| r.get("url").and_then(|v| v.as_str()))
                .collect();
            if !urls.is_empty() {
                sections.push(format!("References: {}", urls.join(", ")));
            }
        }
        let content = sections.join("\n\n");
        let mut item = EvidenceItem::new(
            "osv",
            &locator,
            format!("OSV {} — {}", id, truncate_chars(summary, 120)),
            truncate_chars(&content, 480),
            EvidenceTier::Primary,
            ReadDepth::PartialWindow,
        );
        item.source_family = format!("vuln:{}", id.to_ascii_lowercase());
        item.excerpt = Some(content);
        item.metadata = json!({
            "provider": "osv",
            "vulnerability_id": id,
            "locator_hint": fallback_locator,
            "endpoint": self.base,
        });
        item
    }

    fn item_to_open(&self, item: EvidenceItem, line_range: Option<(usize, usize)>) -> Result<OpenResponse> {
        let text = item.excerpt.unwrap_or(item.snippet);
        let (sliced, range, total, read_depth) = slice_lines(&text, line_range, 160);
        Ok(OpenResponse {
            locator: item.locator.clone(),
            canonical_key: item.canonical_key.clone(),
            source: "osv".to_string(),
            title: item.title,
            tier: EvidenceTier::Primary,
            read_depth,
            line_range: Some(range),
            total_lines: total,
            content: sliced,
            metadata: item.metadata,
            observed_at: now_rfc3339(),
            ..Default::default()
        })
    }
}

#[async_trait]
impl SourceAdapter for OsvAdapter {
    fn id(&self) -> &str {
        "osv"
    }
    fn display_name(&self) -> &str {
        "OSV.dev (Free vulnerability database)"
    }
    fn dialect_hint(&self) -> &str {
        "Free $0 OSV API for direct CVE/GHSA/RUSTSEC/PYSEC IDs and ecosystem+package vulnerability queries."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        if max_results == 0 {
            return Ok(Vec::new());
        }
        if let Some(id) = extract_vuln_id(query) {
            let val = self.fetch_vuln(&id).await?;
            return Ok(vec![self.vuln_item(&val, query)]);
        }
        let Some(spec) = parse_package_spec(query) else {
            if looks_like_explicit_osv_request(query) {
                return Err(anyhow!(
                    "osv query is not a valid vulnerability ID or package spec; use <ID> or <ecosystem>:<package> (for example npm:@scope/pkg)"
                ));
            }
            return Ok(Vec::new());
        };
        let val = self.query_package(&spec).await?;
        let mut out = Vec::new();
        if let Some(arr) = val.get("vulns").and_then(|v| v.as_array()) {
            for v in arr.iter().take(max_results) {
                out.push(self.vuln_item(v, query));
            }
        }
        Ok(out)
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let cleaned = locator
            .trim()
            .strip_prefix("osv://")
            .or_else(|| locator.trim().strip_prefix("osv:"))
            .unwrap_or(locator.trim());
        if let Some(id) = extract_vuln_id(cleaned) {
            let val = self.fetch_vuln(&id).await?;
            let item = self.vuln_item(&val, locator);
            return self.item_to_open(item, line_range);
        }
        if let Some(spec) = parse_package_spec(cleaned) {
            let val = self.query_package(&spec).await?;
            let arr = val
                .get("vulns")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let first = arr
                .first()
                .ok_or_else(|| anyhow!("osv returned no vulnerabilities for {}", spec.package))?;
            let item = self.vuln_item(first, locator);
            return self.item_to_open(item, line_range);
        }
        Err(anyhow!("osv locator has no vulnerability ID or ecosystem+package"))
    }
}

impl Default for DeepWikiAdapter {
    fn default() -> Self { Self::new() }
}
impl Default for GrepAppAdapter {
    fn default() -> Self { Self::new() }
}
impl Default for DepsDevAdapter {
    fn default() -> Self { Self::new() }
}
impl Default for OsvAdapter {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::{HashMap, VecDeque};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Debug, Clone)]
    struct Captured {
        method: String,
        path: String,
        headers: HashMap<String, String>,
        body: String,
    }

    #[derive(Clone)]
    struct Reply {
        status: u16,
        content_type: String,
        body: String,
        extra_headers: Vec<(String, String)>,
    }

    impl Reply {
        fn json(body: impl Into<String>) -> Self {
            Self { status: 200, content_type: "application/json".into(), body: body.into(), extra_headers: vec![] }
        }
        fn sse(body: impl Into<String>) -> Self {
            Self { status: 200, content_type: "text/event-stream".into(), body: body.into(), extra_headers: vec![] }
        }
        fn html(status: u16, body: impl Into<String>) -> Self {
            Self { status, content_type: "text/html".into(), body: body.into(), extra_headers: vec![] }
        }
    }

    struct StubState {
        replies: VecDeque<Reply>,
        last: Reply,
    }

    async fn spawn_stub(
        reply: Arc<Mutex<Reply>>,
        captured: Arc<Mutex<Vec<Captured>>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let state = Arc::new(Mutex::new(StubState {
            replies: VecDeque::new(),
            last: reply.lock().unwrap().clone(),
        }));
        let state_handle = state.clone();
        let reply_handle = reply.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let captured = captured.clone();
                let state = state_handle.clone();
                let reply = reply_handle.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let mut read = 0usize;
                    loop {
                        let n = stream.read(&mut buf[read..]).await.unwrap_or(0);
                        if n == 0 { break; }
                        read += n;
                        if let Some(pos) = buf[..read].windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                            let mut lines = head.lines();
                            let reqline = lines.next().unwrap_or("");
                            let mut parts = reqline.split_whitespace();
                            let method = parts.next().unwrap_or("").to_string();
                            let path = parts.next().unwrap_or("").to_string();
                            let mut headers = HashMap::new();
                            for line in lines {
                                if let Some((k, v)) = line.split_once(':') {
                                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                                }
                            }
                            let clen: usize = headers
                                .get("content-length")
                                .and_then(|v| v.parse().ok())
                                .unwrap_or(0);
                            let total_needed = pos + 4 + clen;
                            if read < total_needed {
                                buf.resize(total_needed.max(buf.len()), 0);
                                while read < total_needed {
                                    let n = stream.read(&mut buf[read..total_needed]).await.unwrap_or(0);
                                    if n == 0 { break; }
                                    read += n;
                                }
                            }
                            let body = String::from_utf8_lossy(&buf[pos + 4..total_needed.min(read)]).to_string();
                            captured.lock().unwrap().push(Captured { method, path, headers, body });
                            let r = {
                                let mut st = state.lock().unwrap();
                                if let Some(next) = st.replies.pop_front() {
                                    next
                                } else {
                                    st.last = reply.lock().unwrap().clone();
                                    st.last.clone()
                                }
                            };
                            let reason = match r.status {
                                200 => "OK", 302 => "Found", 403 => "Forbidden", 404 => "Not Found",
                                422 => "Unprocessable Entity", 429 => "Too Many Requests", _ => "ERROR",
                            };
                            let mut out = format!(
                                "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                                r.status, reason, r.content_type, r.body.len()
                            );
                            for (k, v) in &r.extra_headers {
                                out.push_str(&format!("{}: {}\r\n", k, v));
                            }
                            out.push_str("\r\n");
                            out.push_str(&r.body);
                            let _ = stream.write_all(out.as_bytes()).await;
                            let _ = stream.shutdown().await;
                            break;
                        }
                    }
                });
            }
        });
        (format!("http://{addr}"), handle)
    }

    async fn spawn_sequence_stub(
        replies: Vec<Reply>,
        captured: Arc<Mutex<Vec<Captured>>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let last = replies.last().cloned().unwrap_or_else(|| Reply::json("{}"));
        let state = Arc::new(Mutex::new(StubState { replies: VecDeque::from(replies), last }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let captured = captured.clone();
                let state = state.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let mut read = 0usize;
                    loop {
                        let n = stream.read(&mut buf[read..]).await.unwrap_or(0);
                        if n == 0 { break; }
                        read += n;
                        if let Some(pos) = buf[..read].windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                            let mut lines = head.lines();
                            let reqline = lines.next().unwrap_or("");
                            let mut parts = reqline.split_whitespace();
                            let method = parts.next().unwrap_or("").to_string();
                            let path = parts.next().unwrap_or("").to_string();
                            let mut headers = HashMap::new();
                            for line in lines {
                                if let Some((k, v)) = line.split_once(':') {
                                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                                }
                            }
                            let clen: usize = headers
                                .get("content-length")
                                .and_then(|v| v.parse().ok())
                                .unwrap_or(0);
                            let total_needed = pos + 4 + clen;
                            if read < total_needed {
                                buf.resize(total_needed.max(buf.len()), 0);
                                while read < total_needed {
                                    let n = stream.read(&mut buf[read..total_needed]).await.unwrap_or(0);
                                    if n == 0 { break; }
                                    read += n;
                                }
                            }
                            let body = String::from_utf8_lossy(&buf[pos + 4..total_needed.min(read)]).to_string();
                            captured.lock().unwrap().push(Captured { method, path, headers, body });
                            let r = {
                                let mut st = state.lock().unwrap();
                                st.replies.pop_front().unwrap_or_else(|| st.last.clone())
                            };
                            let reason = match r.status {
                                200 => "OK", 302 => "Found", 403 => "Forbidden", 404 => "Not Found",
                                422 => "Unprocessable Entity", 429 => "Too Many Requests", _ => "ERROR",
                            };
                            let mut out = format!(
                                "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                                r.status, reason, r.content_type, r.body.len()
                            );
                            for (k, v) in &r.extra_headers {
                                out.push_str(&format!("{}: {}\r\n", k, v));
                            }
                            out.push_str("\r\n");
                            out.push_str(&r.body);
                            let _ = stream.write_all(out.as_bytes()).await;
                            let _ = stream.shutdown().await;
                            break;
                        }
                    }
                });
            }
        });
        (format!("http://{addr}"), handle)
    }

    fn mcp_json_result(text: &str) -> String {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "content": [ { "type": "text", "text": text } ] }
        })
        .to_string()
    }

    fn assert_no_auth_headers(caps: &[Captured]) {
        for c in caps {
            for bad in ["authorization", "proxy-authorization", "cookie", "x-api-key", "gh_token", "github_token"] {
                assert!(!c.headers.contains_key(bad), "unexpected credential header {bad} in {:?}", c.headers);
            }
            assert!(!c.headers.keys().any(|k| k.contains("token")), "unexpected token header: {:?}", c.headers);
        }
    }

    #[test]
    fn tech_code_default_constructors_are_official_only() {
        assert_eq!(DeepWikiAdapter::new().endpoint(), DEEPWIKI_MCP_ENDPOINT);
        assert_eq!(GrepAppAdapter::new().endpoint(), GREP_APP_MCP_ENDPOINT);
        assert_eq!(DepsDevAdapter::new().api_base(), DEPS_DEV_BASE);
        assert_eq!(OsvAdapter::new().api_base(), OSV_API_BASE);
    }

    #[tokio::test]
    async fn tech_code_redirect_none_and_no_credentials_capture() {
        let target_reply = Arc::new(Mutex::new(Reply::json(mcp_json_result("should-not-be-reached"))));
        let target_caps = Arc::new(Mutex::new(Vec::new()));
        let (target_url, _target_handle) = spawn_stub(target_reply, target_caps.clone()).await;
        let source_reply = Arc::new(Mutex::new(Reply {
            status: 302,
            content_type: "text/html".into(),
            body: String::new(),
            extra_headers: vec![("Location".into(), format!("{target_url}/mcp"))],
        }));
        let source_caps = Arc::new(Mutex::new(Vec::new()));
        let (source_url, _source_handle) = spawn_stub(source_reply, source_caps.clone()).await;
        let dw = DeepWikiAdapter::with_test_base(format!("{source_url}/mcp"));
        let err = dw.search("rust-lang/rust architecture", 3).await.unwrap_err();
        assert!(err.to_string().contains("HTTP 302") || err.to_string().contains("redirect"), "err={err}");
        assert_eq!(target_caps.lock().unwrap().len(), 0, "redirect::Policy::none must block redirects");
        assert_no_auth_headers(&source_caps.lock().unwrap());

        // JSON success on DeepWiki MCP endpoint with no credential headers.
        let reply = Arc::new(Mutex::new(Reply::json(mcp_json_result("DeepWiki architecture answer"))));
        let caps = Arc::new(Mutex::new(Vec::new()));
        let (base, _h) = spawn_stub(reply.clone(), caps.clone()).await;
        let dw = DeepWikiAdapter::with_test_base(base.clone());
        let items = dw.search("Explain rust-lang/rust ownership internals", 5).await.unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].tier, EvidenceTier::Primary);
        {
            let c = &caps.lock().unwrap()[0];
            assert_eq!(c.method, "POST");
            assert_eq!(c.path, "/mcp");
            let accept = c.headers.get("accept").cloned().unwrap_or_default();
            assert!(accept.contains("application/json") && accept.contains("text/event-stream"));
            let body: Value = serde_json::from_str(&c.body).unwrap();
            assert_eq!(body["jsonrpc"], "2.0");
            assert_eq!(body["id"], 1);
            assert_eq!(body["method"], "tools/call");
            assert_eq!(body["params"]["name"], "ask_wiki_question");
            assert_eq!(body["params"]["arguments"]["repoName"], "rust-lang/rust");
        }

        // grep.app SSE success at host root (never /api/search) with no auth headers.
        *reply.lock().unwrap() = Reply::sse(format!(
            ": keepalive\n\nevent: message\ndata: {}\n\n",
            mcp_json_result("search hit snippet")
        ));
        let grep = GrepAppAdapter::with_test_base(base.clone());
        let hits = grep.search("fn main tokio", 4).await.unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].source, "grep_app");
        {
            let c = caps.lock().unwrap().last().cloned().unwrap();
            assert_eq!(c.path, "/");
            assert!(!c.path.contains("/api/search"));
            assert_eq!(c.headers.get("accept").map(String::as_str), Some("application/json, text/event-stream"));
        }
        assert_no_auth_headers(&caps.lock().unwrap());

        // deps.dev project successful capture with no auth headers.
        *reply.lock().unwrap() = Reply::json(json!({
            "projectKey": {"id":"github.com/acme/widget"},
            "scorecard": {"overallScore": 7.5}
        }).to_string());
        let deps = DepsDevAdapter::with_test_base(base.clone());
        let items = deps.search("acme/widget scorecard", 3).await.unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].metadata["scorecard"], 7.5);
        assert_eq!(caps.lock().unwrap().last().unwrap().path, "/v3/projects/github.com%2Facme%2Fwidget");

        // OSV direct vulnerability capture with no auth headers.
        *reply.lock().unwrap() = Reply::json(json!({
            "id": "CVE-2021-44228",
            "summary": "Log4Shell",
            "details": "Remote code execution in Log4j",
            "aliases": ["GHSA-jfh8-c2jp-5v3q"],
            "affected": [{"package":{"ecosystem":"Maven","name":"org.apache.logging.log4j:log4j-core"}}],
            "references": [{"url":"https://nvd.nist.gov/vuln/detail/CVE-2021-44228"}]
        }).to_string());
        let osv = OsvAdapter::with_test_base(base.clone());
        let items = osv.search("tell me about CVE-2021-44228", 3).await.unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].source, "osv");
        assert_eq!(caps.lock().unwrap().last().unwrap().path, "/v1/vulns/CVE-2021-44228");
        assert_no_auth_headers(&caps.lock().unwrap());
    }

    #[tokio::test]
    async fn tech_code_mcp_malformed_checkpoint_and_size_caps_fail_closed() {
        assert!(parse_mcp_stream_response("application/json", "{not json").is_err());
        assert!(parse_mcp_stream_response("text/event-stream", "data: {broken\n\n").is_err());
        assert!(parse_mcp_stream_response("application/json", "").is_err());
        assert!(parse_mcp_stream_response("application/json", "<html><body>no</body></html>").is_err());

        let reply = Arc::new(Mutex::new(Reply::json("{}")));
        let caps = Arc::new(Mutex::new(Vec::new()));
        let (base, _h) = spawn_stub(reply.clone(), caps.clone()).await;
        let dw = DeepWikiAdapter::with_test_base(base.clone());
        let grep = GrepAppAdapter::with_test_base(base.clone());

        *reply.lock().unwrap() = Reply::json(json!({
            "jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}
        }).to_string());
        let err = dw.search("rust-lang/rust", 3).await.unwrap_err().to_string();
        assert!(err.contains("JSON-RPC error"), "err={err}");

        *reply.lock().unwrap() = Reply::json(json!({
            "jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":"tool failed"}]}
        }).to_string());
        assert!(grep.search("foo bar", 3).await.is_err());

        *reply.lock().unwrap() = Reply::sse("data: {bad-json\n\n");
        assert!(grep.search("foo bar", 3).await.is_err());

        *reply.lock().unwrap() = Reply::html(
            200,
            "<!DOCTYPE html><html><head><title>Vercel Security Checkpoint</title></head><body>Just a moment...</body></html>",
        );
        assert!(grep.search("foo bar", 3).await.is_err());
        assert!(caps.lock().unwrap().len() >= 4);

        let huge = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]}}}}", "a".repeat(1_100_000));
        *reply.lock().unwrap() = Reply::json(huge);
        let err = dw.search("rust-lang/rust", 1).await.unwrap_err().to_string();
        assert!(err.contains("cap") || err.contains("too large") || err.contains("exceeded"), "err={err}");
        assert_no_auth_headers(&caps.lock().unwrap());
    }

    #[tokio::test]
    async fn tech_code_jsonrpc_strict_id_error_exclusion_and_notifications() {
        let reply = Arc::new(Mutex::new(Reply::json("{}")));
        let caps = Arc::new(Mutex::new(Vec::new()));
        let (base, _h) = spawn_stub(reply.clone(), caps.clone()).await;
        let dw = DeepWikiAdapter::with_test_base(base.clone());
        let grep = GrepAppAdapter::with_test_base(base.clone());

        // Request id=1 but SSE gives id=2 result(other) then id=1 error: must not produce Primary.
        *reply.lock().unwrap() = Reply::sse(format!(
            "data: {}\n\ndata: {}\n\n",
            json!({"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"other"}]}}),
            json!({"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}})
        ));
        let res = dw.search("acme/widget", 1).await;
        if let Ok(items) = res {
            for i in items {
                assert_ne!(i.tier, EvidenceTier::Primary, "excerpt={:?}", i.excerpt);
            }
        }

        // Mismatched JSON id, missing jsonrpc, both result/error, pure notification body.
        *reply.lock().unwrap() = Reply::json(json!({"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"other"}]}}).to_string());
        assert!(dw.search("acme/widget", 1).await.is_err());
        *reply.lock().unwrap() = Reply::json(json!({"id":1,"result":{"content":[{"type":"text","text":"missing version"}]}}).to_string());
        assert!(dw.search("acme/widget", 1).await.is_err());
        *reply.lock().unwrap() = Reply::json(json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]},"error":{"code":-1,"message":"both"}}).to_string());
        assert!(dw.search("acme/widget", 1).await.is_err());
        *reply.lock().unwrap() = Reply::json(json!({"jsonrpc":"2.0","method":"notifications/progress","params":{}}).to_string());
        assert!(dw.search("acme/widget", 1).await.is_err());

        // Valid notification followed by valid matching response in SSE succeeds.
        *reply.lock().unwrap() = Reply::sse(format!(
            "data: {}\n\ndata: {}\n\n",
            json!({"jsonrpc":"2.0","method":"notifications/message","params":{}}),
            json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"valid sse answer"}]}})
        ));
        let items = dw.search("acme/widget", 1).await.unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].tier, EvidenceTier::Primary);

        // Valid JSON response succeeds; valid matching JSON error fails.
        *reply.lock().unwrap() = Reply::json(mcp_json_result("valid json answer"));
        assert!(grep.search("foo bar", 1).await.is_ok());
        *reply.lock().unwrap() = Reply::json(json!({"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"boom"}}).to_string());
        assert!(grep.search("foo bar", 1).await.is_err());
        assert!(!caps.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn tech_code_invalid_identifiers_make_zero_requests() {
        let reply = Arc::new(Mutex::new(Reply::json("{}")));
        let caps = Arc::new(Mutex::new(Vec::new()));
        let (base, _h) = spawn_stub(reply, caps.clone()).await;
        let dw = DeepWikiAdapter::with_test_base(base.clone());
        let deps = DepsDevAdapter::with_test_base(base.clone());
        let osv = OsvAdapter::with_test_base(base.clone());
        assert!(dw.search("rust ownership and lifetimes explained", 5).await.unwrap().is_empty());
        assert!(deps.search("rust ownership and lifetimes explained", 5).await.unwrap().is_empty());
        for invalid in [
            "npm:@",
            "npm:@/missing",
            "npm:.",
            "npm:..",
            "npm:@scope/",
            "npm:@/pkg",
            "npm:@./pkg",
            "npm:@../pkg",
            "npm:@scope/.",
            "npm:@scope/..",
        ] {
            assert!(
                deps.search(invalid, 5).await.unwrap().is_empty(),
                "invalid npm spec {invalid} must be rejected locally"
            );
        }
        assert!(osv.search("rust ownership and lifetimes explained", 5).await.unwrap().is_empty());
        assert_eq!(caps.lock().unwrap().len(), 0, "invalid identifiers must trigger zero requests");
    }

    #[tokio::test]
    async fn tech_code_deps_dev_versions_details_dependencies_and_project() {
        let caps = Arc::new(Mutex::new(Vec::new()));
        let (base, _h) = spawn_sequence_stub(
            vec![
                Reply::json(json!({
                    "packageKey": {"system":"NPM","name":"left-pad"},
                    "versions": [
                        {"versionKey":{"system":"NPM","name":"left-pad","version":"2.0.0"},"isDefault":false},
                        {"versionKey":{"system":"NPM","name":"left-pad","version":"1.3.0"},"isDefault":true}
                    ]
                }).to_string()),
                Reply::json(json!({
                    "versionKey": {"system":"NPM","name":"left-pad","version":"1.3.0"},
                    "licenses": ["MIT"],
                    "advisoryKeys": [{"id":"GHSA-test-1234"}]
                }).to_string()),
                Reply::json(json!({
                    "nodes": [
                        {"versionKey":{"system":"NPM","name":"left-pad","version":"1.3.0"},"relation":"SELF"},
                        {"versionKey":{"system":"NPM","name":"foo","version":"2.0.0"},"relation":"DIRECT"}
                    ],
                    "edges": [{"fromNode":0,"toNode":1,"requirement":"^2"}]
                }).to_string()),
            ],
            caps.clone(),
        )
        .await;
        let deps = DepsDevAdapter::with_test_base(base.clone());
        let items = deps.search("npm:left-pad", 3).await.unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].metadata["version"], "1.3.0");
        assert_eq!(items[0].metadata["licenses"], json!(["MIT"]));
        assert_eq!(items[0].metadata["advisory_ids"], json!(["GHSA-test-1234"]));
        assert!(items[0].metadata["dependencies"].to_string().contains("npm:foo@2.0.0"));
        assert_eq!(items[0].metadata["version_details"], true);
        assert_eq!(items[0].metadata["dependency_graph"], true);
        let paths: Vec<String> = caps.lock().unwrap().iter().map(|c| c.path.clone()).collect();
        assert_eq!(paths, vec![
            "/v3/systems/npm/packages/left-pad",
            "/v3/systems/npm/packages/left-pad/versions/1.3.0",
            "/v3/systems/npm/packages/left-pad/versions/1.3.0:dependencies",
        ]);

        // Explicit version pins the version request path.
        let caps2 = Arc::new(Mutex::new(Vec::new()));
        let (base2, _h2) = spawn_sequence_stub(
            vec![
                Reply::json(json!({
                    "packageKey": {"system":"NPM","name":"left-pad"},
                    "versions": [
                        {"versionKey":{"system":"NPM","name":"left-pad","version":"1.3.0"},"isDefault":true},
                        {"versionKey":{"system":"NPM","name":"left-pad","version":"2.0.0"},"isDefault":false}
                    ]
                }).to_string()),
                Reply::json(json!({
                    "versionKey": {"system":"NPM","name":"left-pad","version":"2.0.0"},
                    "licenses": ["Apache-2.0"],
                    "advisories": []
                }).to_string()),
                Reply::json(json!({"nodes":[],"edges":[]}).to_string()),
            ],
            caps2.clone(),
        )
        .await;
        let deps2 = DepsDevAdapter::with_test_base(base2);
        let items2 = deps2.search("npm:left-pad@2.0.0", 3).await.unwrap();
        assert_eq!(items2[0].metadata["version"], "2.0.0");
        assert_eq!(caps2.lock().unwrap()[1].path, "/v3/systems/npm/packages/left-pad/versions/2.0.0");

        // Repeated package response shape (reviewer's single-response fixture) still resolves default version.
        let reply = Arc::new(Mutex::new(Reply::json(json!({
            "packageKey":{"system":"NPM","name":"left-pad"},
            "versions":[{"versionKey":{"system":"NPM","name":"left-pad","version":"1.3.0"},"isDefault":true}]
        }).to_string())));
        let caps3 = Arc::new(Mutex::new(Vec::new()));
        let (base3, _h3) = spawn_stub(reply, caps3.clone()).await;
        let deps3 = DepsDevAdapter::with_test_base(base3);
        // Every enrichment endpoint returning a wrong-shaped package body must fail closed,
        // never fabricating a Primary item with "no advisories"/"0 direct dependencies".
        assert!(deps3.search("npm:left-pad", 1).await.is_err());

        // Malformed package/project responses never produce Primary.
        let bad_reply = Arc::new(Mutex::new(Reply::json(json!({
            "versionKey":{"system":"NPM","name":"left-pad","version":"1.3.0"},
            "isDefault":true
        }).to_string())));
        let caps4 = Arc::new(Mutex::new(Vec::new()));
        let (base4, _h4) = spawn_stub(bad_reply.clone(), caps4.clone()).await;
        let deps4 = DepsDevAdapter::with_test_base(base4.clone());
        assert!(deps4.search("npm:left-pad", 1).await.is_err());
        *bad_reply.lock().unwrap() = Reply::json(json!({
            "packageKey":{"system":"NPM","name":"left-pad"},
            "versions":[]
        }).to_string());
        assert!(deps4.search("npm:left-pad", 1).await.is_err());
        *bad_reply.lock().unwrap() = Reply::json(json!({"projectKey": {}}).to_string());
        assert!(deps4.search("acme/widget", 1).await.is_err());
        *bad_reply.lock().unwrap() = Reply::json(json!({
            "projectKey":{"id":"github.com/acme/widget"},
            "scorecard":{"overallScore":"high"}
        }).to_string());
        assert!(deps4.search("acme/widget", 1).await.is_err());

        // Scorecard success path.
        *bad_reply.lock().unwrap() = Reply::json(json!({
            "projectKey":{"id":"github.com/acme/widget"},
            "scorecard":{"overallScore": 7.5}
        }).to_string());
        let proj = deps4.search("https://github.com/acme/widget scorecard", 1).await.unwrap();
        assert_eq!(proj[0].metadata["scorecard"], 7.5);
        assert_eq!(caps4.lock().unwrap().last().unwrap().path, "/v3/projects/github.com%2Facme%2Fwidget");
        assert_no_auth_headers(&caps4.lock().unwrap());
    }

    #[tokio::test]
    async fn tech_code_deps_dev_enrichment_failures_never_fabricate_empty() {
        let package_ok = json!({
            "packageKey": {"system":"NPM","name":"left-pad"},
            "versions": [{"versionKey":{"system":"NPM","name":"left-pad","version":"1.3.0"},"isDefault":true}]
        }).to_string();
        let details_empty = json!({
            "versionKey": {"system":"NPM","name":"left-pad","version":"1.3.0"},
            "licenses": ["MIT"],
            "advisoryKeys": []
        }).to_string();
        let deps_empty = json!({"nodes":[],"edges":[]}).to_string();
        let unavailable = || Reply {
            status: 503,
            content_type: "application/json".into(),
            body: "{\"error\":\"unavailable\"}".into(),
            extra_headers: vec![],
        };

        // Single-side failure: version details 503, dependency graph confirms empty.
        let caps = Arc::new(Mutex::new(Vec::new()));
        let (base, _h) = spawn_sequence_stub(
            vec![Reply::json(package_ok.clone()), unavailable(), Reply::json(deps_empty.clone())],
            caps.clone(),
        ).await;
        let deps = DepsDevAdapter::with_test_base(base);
        let items = deps.search("npm:left-pad", 1).await.unwrap();
        assert_eq!(items.len(), 1);
        let excerpt = items[0].excerpt.as_deref().unwrap();
        assert!(excerpt.contains("Advisories: unknown"), "excerpt={excerpt}");
        assert!(!excerpt.contains("Advisories: none"));
        assert!(excerpt.contains("Direct dependencies: 0"), "excerpt={excerpt}");
        assert!(items[0].metadata["advisory_ids"].is_null());
        assert_eq!(items[0].metadata["version_details"], false);
        assert_eq!(items[0].metadata["dependency_graph"], true);
        assert_eq!(items[0].metadata["dependencies"], json!([]));

        // Single-side failure: dependency graph 503, version details confirm empty advisories.
        let caps = Arc::new(Mutex::new(Vec::new()));
        let (base, _h) = spawn_sequence_stub(
            vec![Reply::json(package_ok.clone()), Reply::json(details_empty.clone()), unavailable()],
            caps.clone(),
        ).await;
        let deps = DepsDevAdapter::with_test_base(base);
        let items = deps.search("npm:left-pad", 1).await.unwrap();
        let excerpt = items[0].excerpt.as_deref().unwrap();
        assert!(excerpt.contains("Advisories: none"), "excerpt={excerpt}");
        assert!(excerpt.contains("Direct dependencies: unknown"), "excerpt={excerpt}");
        assert!(!excerpt.contains("Direct dependencies: 0"));
        assert_eq!(items[0].metadata["advisory_ids"], json!([]));
        assert!(items[0].metadata["dependencies"].is_null());
        assert_eq!(items[0].metadata["version_details"], true);
        assert_eq!(items[0].metadata["dependency_graph"], false);

        // JSON wrong type on one side must be treated as unknown, never as an empty set.
        let details_wrong_type = json!({
            "versionKey": {"system":"NPM","name":"left-pad","version":"1.3.0"},
            "licenses": ["MIT"],
            "advisoryKeys": "not-an-array"
        }).to_string();
        let caps = Arc::new(Mutex::new(Vec::new()));
        let (base, _h) = spawn_sequence_stub(
            vec![Reply::json(package_ok.clone()), Reply::json(details_wrong_type), Reply::json(deps_empty.clone())],
            caps.clone(),
        ).await;
        let deps = DepsDevAdapter::with_test_base(base);
        let items = deps.search("npm:left-pad", 1).await.unwrap();
        let excerpt = items[0].excerpt.as_deref().unwrap();
        assert!(excerpt.contains("Advisories: unknown"), "excerpt={excerpt}");
        assert!(excerpt.contains("Direct dependencies: 0"), "excerpt={excerpt}");

        let deps_wrong_type = json!({"nodes":"not-an-array","edges":[]}).to_string();
        let caps = Arc::new(Mutex::new(Vec::new()));
        let (base, _h) = spawn_sequence_stub(
            vec![Reply::json(package_ok.clone()), Reply::json(details_empty.clone()), Reply::json(deps_wrong_type)],
            caps.clone(),
        ).await;
        let deps = DepsDevAdapter::with_test_base(base);
        let items = deps.search("npm:left-pad", 1).await.unwrap();
        let excerpt = items[0].excerpt.as_deref().unwrap();
        assert!(excerpt.contains("Advisories: none"), "excerpt={excerpt}");
        assert!(excerpt.contains("Direct dependencies: unknown"), "excerpt={excerpt}");

        // Both sides 503 => clean error, no Primary evidence.
        let caps = Arc::new(Mutex::new(Vec::new()));
        let (base, _h) = spawn_sequence_stub(
            vec![Reply::json(package_ok.clone()), unavailable(), unavailable()],
            caps.clone(),
        ).await;
        let deps = DepsDevAdapter::with_test_base(base);
        let err = deps.search("npm:left-pad", 1).await.unwrap_err().to_string();
        assert!(err.contains("deps_dev"), "err={err}");
        assert!(!err.contains("Package response"), "clean error must not dump response bodies: {err}");

        // Both sides wrong type => clean error, no Primary evidence.
        let details_bad = json!({
            "versionKey": {"system":"NPM","name":"left-pad","version":"1.3.0"},
            "licenses": "not-an-array"
        }).to_string();
        let deps_bad = json!({"nodes":[],"edges":"not-an-array"}).to_string();
        let caps = Arc::new(Mutex::new(Vec::new()));
        let (base, _h) = spawn_sequence_stub(
            vec![Reply::json(package_ok.clone()), Reply::json(details_bad), Reply::json(deps_bad)],
            caps.clone(),
        ).await;
        let deps = DepsDevAdapter::with_test_base(base);
        assert!(deps.search("npm:left-pad", 1).await.is_err());

        // Explicit 200 OK empty arrays are the ONLY case allowed to report none / 0.
        let caps = Arc::new(Mutex::new(Vec::new()));
        let (base, _h) = spawn_sequence_stub(
            vec![Reply::json(package_ok), Reply::json(details_empty), Reply::json(deps_empty)],
            caps.clone(),
        ).await;
        let deps = DepsDevAdapter::with_test_base(base);
        let items = deps.search("npm:left-pad", 1).await.unwrap();
        let excerpt = items[0].excerpt.as_deref().unwrap();
        assert!(excerpt.contains("Advisories: none"), "excerpt={excerpt}");
        assert!(excerpt.contains("Direct dependencies: 0"), "excerpt={excerpt}");
        assert_eq!(items[0].metadata["advisory_ids"], json!([]));
        assert_eq!(items[0].metadata["dependencies"], json!([]));
        assert_eq!(items[0].tier, EvidenceTier::Primary);
    }

    #[tokio::test]
    async fn tech_code_osv_direct_and_ecosystem_queries() {
        let reply = Arc::new(Mutex::new(Reply::json("{}")));
        let caps = Arc::new(Mutex::new(Vec::new()));
        let (base, _h) = spawn_stub(reply.clone(), caps.clone()).await;
        let osv = OsvAdapter::with_test_base(base);
        *reply.lock().unwrap() = Reply::json(json!({
            "id": "CVE-2021-44228",
            "summary": "Log4Shell",
            "details": "Remote code execution in Log4j",
            "aliases": ["GHSA-jfh8-c2jp-5v3q"],
            "affected": [{"package":{"ecosystem":"Maven","name":"org.apache.logging.log4j:log4j-core"}}],
            "references": [{"url":"https://nvd.nist.gov/vuln/detail/CVE-2021-44228"}]
        }).to_string());
        let items = osv.search("CVE-2021-44228", 3).await.unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].source, "osv");
        assert_eq!(caps.lock().unwrap().last().unwrap().path, "/v1/vulns/CVE-2021-44228");

        *reply.lock().unwrap() = Reply::json(json!({
            "vulns": [{"id":"RUSTSEC-2024-0001","summary":"test vuln","details":"details"}]
        }).to_string());
        let items = osv.search("crate:log vulnerabilities", 3).await.unwrap();
        assert_eq!(items.len(), 1);
        let last = caps.lock().unwrap().last().cloned().unwrap();
        assert_eq!(last.method, "POST");
        assert_eq!(last.path, "/v1/query");
        let body: Value = serde_json::from_str(&last.body).unwrap();
        assert_eq!(body["package"]["name"], "log");
        assert_eq!(body["package"]["ecosystem"], "crates.io");
        assert_no_auth_headers(&caps.lock().unwrap());
    }
}
