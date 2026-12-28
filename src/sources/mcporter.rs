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
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;

pub const TIKHUB_DOUYIN_MCP_ENDPOINT: &str = "https://mcp.tikhub.io/douyin/mcp";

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

const MCPORTER_URL_KEYS: &[&str] = &["baseUrl", "base_url", "url", "serverUrl", "server_url"];

fn catalog_server_entry<'a>(val: &'a Value, server_id: &str) -> Option<&'a Value> {
    val.get("mcpServers")
        .and_then(|v| v.get(server_id))
        .or_else(|| val.get("servers").and_then(|v| v.get(server_id)))
}

fn official_endpoint_url_matches(raw: &str, official_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw.trim()) else {
        return false;
    };
    let Ok(official) = url::Url::parse(official_url) else {
        return false;
    };
    if parsed.scheme() != "https" || official.scheme() != "https" {
        return false;
    }
    if parsed.host_str() != official.host_str() {
        return false;
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    if parsed.path() != official.path() {
        return false;
    }
    match (parsed.port(), official.port()) {
        (None, None) => true,
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Validates that the catalog entry exists and that every URL alias resolves to the exact
/// official HTTPS endpoint (matching mcporter's baseUrl/url precedence).
pub fn mcporter_catalog_has_official_server(
    catalog_path: &Path,
    server_id: &str,
    official_url: &str,
) -> bool {
    let Ok(raw) = std::fs::read_to_string(catalog_path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    let Some(entry) = catalog_server_entry(&val, server_id) else {
        return false;
    };
    let Some(obj) = entry.as_object() else {
        return false;
    };
    let mut found_effective = false;
    for (idx, key) in MCPORTER_URL_KEYS.iter().enumerate() {
        if let Some(url_val) = obj.get(*key) {
            let Some(url_str) = url_val.as_str() else {
                return false;
            };
            if !official_endpoint_url_matches(url_str, official_url) {
                return false;
            }
            if idx == 0 {
                found_effective = true;
            }
        }
    }
    // mcporter checks keys in order; if baseUrl is absent the first present alias is effective.
    if !found_effective {
        found_effective = MCPORTER_URL_KEYS
            .iter()
            .any(|k| obj.get(*k).and_then(|v| v.as_str()).is_some());
    }
    found_effective
}

fn rewrite_catalog_for_relay(
    raw_val: &Value,
    server_id: &str,
    relay_url: &str,
) -> Result<Value> {
    let root = raw_val
        .as_object()
        .ok_or_else(|| anyhow!("mcporter catalog root is not an object"))?;
    let (server_key, servers) = if let Some(map) = root.get("mcpServers").and_then(|v| v.as_object()) {
        ("mcpServers", map)
    } else if let Some(map) = root.get("servers").and_then(|v| v.as_object()) {
        ("servers", map)
    } else {
        return Err(anyhow!("mcporter catalog missing mcpServers object"));
    };
    let entry = servers
        .get(server_id)
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow!("mcporter catalog missing {}", server_id))?;
    let mut rewritten_entry = entry.clone();
    for key in MCPORTER_URL_KEYS {
        rewritten_entry.remove(*key);
    }
    rewritten_entry.remove("command");
    rewritten_entry.remove("executable");
    rewritten_entry.remove("args");
    rewritten_entry.insert("url".to_string(), Value::String(relay_url.to_string()));

    // Never copy unrelated catalog entries or root secrets into the temp file: keep only the
    // target server entry (with its unexpanded references/headers intact).
    let mut servers_out = serde_json::Map::new();
    servers_out.insert(server_id.to_string(), Value::Object(rewritten_entry));
    let mut root_out = serde_json::Map::new();
    root_out.insert(server_key.to_string(), Value::Object(servers_out));
    Ok(Value::Object(root_out))
}

struct TempCatalogFile {
    path: PathBuf,
}

impl Drop for TempCatalogFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn write_private_temp_catalog(content: &[u8]) -> Result<TempCatalogFile> {
    let path = std::env::temp_dir().join(format!("wrr-mcporter-{}.json", uuid::Uuid::new_v4()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&path)
        .context("failed to create temporary mcporter catalog")?;
    file.write_all(content)
        .context("failed to write temporary mcporter catalog")?;
    file.sync_all().ok();
    Ok(TempCatalogFile { path })
}

struct RelayHandle {
    addr: SocketAddr,
    token: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for RelayHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn relay_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(10))
        .build()
        .context("failed to build pinned no-redirect relay client")
}

async fn start_official_relay(upstream_url: String) -> Result<RelayHandle> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .context("failed to bind localhost mcporter relay")?;
    let addr = listener.local_addr()?;
    let token = uuid::Uuid::new_v4().to_string();
    let client = relay_client()?;
    let token_for_task = token.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let client = client.clone();
            let token = token_for_task.clone();
            let upstream = upstream_url.clone();
            tokio::spawn(async move {
                let _ = handle_relay_connection(stream, &token, &upstream, &client).await;
            });
        }
    });
    Ok(RelayHandle { addr, token, task })
}

fn hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "upgrade"
            | "te"
            | "trailer"
            | "content-length"
            | "host"
            | "accept-encoding"
    )
}

fn http_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        502 => "Bad Gateway",
        _ => "Status",
    }
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    content_type: &str,
    body: &str,
) -> Result<()> {
    let out = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        http_reason(status),
        content_type,
        body.len(),
        body
    );
    stream.write_all(out.as_bytes()).await?;
    stream.shutdown().await.ok();
    Ok(())
}

async fn read_chunked_body(
    stream: &mut tokio::net::TcpStream,
    initial: &[u8],
) -> Result<Vec<u8>> {
    let mut buf = initial.to_vec();
    let mut out = Vec::new();
    loop {
        while !buf.windows(2).any(|w| w == b"\r\n") {
            let mut tmp = [0u8; 4096];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(anyhow!("truncated chunked request body"));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let pos = buf.windows(2).position(|w| w == b"\r\n").unwrap();
        let size_line = String::from_utf8_lossy(&buf[..pos]);
        let size = usize::from_str_radix(size_line.trim().split(';').next().unwrap_or(""), 16)
            .map_err(|_| anyhow!("invalid chunk size"))?;
        let mut remaining = buf[pos + 2..].to_vec();
        if size == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(size) > 2 * 1024 * 1024 {
            return Err(anyhow!("request body too large"));
        }
        while remaining.len() < size + 2 {
            let mut tmp = [0u8; 4096];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(anyhow!("truncated chunk data"));
            }
            remaining.extend_from_slice(&tmp[..n]);
        }
        out.extend_from_slice(&remaining[..size]);
        buf = remaining[size + 2..].to_vec();
    }
}

async fn handle_relay_connection(
    mut stream: tokio::net::TcpStream,
    token: &str,
    upstream_url: &str,
    client: &reqwest::Client,
) -> Result<()> {
    let mut buf = vec![0u8; 16 * 1024];
    let mut read = 0usize;
    let header_end = loop {
        if read == buf.len() {
            write_http_response(&mut stream, 413, "text/plain", "request headers too large").await?;
            return Ok(());
        }
        let n = stream.read(&mut buf[read..]).await?;
        if n == 0 {
            return Ok(());
        }
        read += n;
        if let Some(pos) = buf[..read].windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let reqline = lines.next().unwrap_or("");
    let mut parts = reqline.split_whitespace();
    let method_str = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let method = reqwest::Method::from_bytes(method_str.as_bytes())
        .map_err(|_| anyhow!("invalid relay method"))?;
    let expected_path = format!("/{}/douyin/mcp", token);
    if target != expected_path {
        write_http_response(&mut stream, 404, "text/plain", "not found").await?;
        return Ok(());
    }
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let content_length = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let is_chunked = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked"));
    let body_start = header_end + 4;
    let body = if is_chunked {
        read_chunked_body(&mut stream, &buf[body_start..read]).await?
    } else {
        if content_length > 2 * 1024 * 1024 {
            write_http_response(&mut stream, 413, "text/plain", "request body too large").await?;
            return Ok(());
        }
        let mut body = buf[body_start..read.min(body_start + content_length)].to_vec();
        while body.len() < content_length {
            let mut tmp = vec![0u8; 4096.min(content_length - body.len())];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_length);
        body
    };
    let mut req = client.request(method, upstream_url);
    for (k, v) in &headers {
        if hop_by_hop_header(k) {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            reqwest::header::HeaderName::from_bytes(k.as_bytes()),
            reqwest::header::HeaderValue::from_str(v),
        ) {
            req = req.header(name, value);
        }
    }
    if !body.is_empty() {
        req = req.body(body);
    }
    let resp = match req.send().await {
        Ok(r) => r,
        Err(_) => {
            write_http_response(&mut stream, 502, "text/plain", "upstream request failed").await?;
            return Ok(());
        }
    };
    let status = resp.status();
    if status.is_redirection() {
        write_http_response(
            &mut stream,
            502,
            "text/plain",
            "redirect blocked by pinned no-redirect transport",
        )
        .await?;
        return Ok(());
    }
    let code = status.as_u16();
    let mut header_lines = Vec::new();
    for (name, value) in resp.headers() {
        let lname = name.as_str().to_ascii_lowercase();
        if hop_by_hop_header(&lname) || lname == "content-encoding" {
            continue;
        }
        if let Ok(v) = value.to_str() {
            if v.contains('\r') || v.contains('\n') {
                continue;
            }
            header_lines.push(format!("{}: {}", name.as_str(), v));
        }
    }
    let head = format!(
        "HTTP/1.1 {} {}\r\n{}\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n",
        code,
        http_reason(code),
        header_lines.join("\r\n")
    );
    stream.write_all(head.as_bytes()).await?;
    let mut resp = resp;
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if chunk.is_empty() {
                    continue;
                }
                let prefix = format!("{:x}\r\n", chunk.len());
                stream.write_all(prefix.as_bytes()).await?;
                stream.write_all(&chunk).await?;
                stream.write_all(b"\r\n").await?;
                stream.flush().await.ok();
            }
            Ok(None) => break,
            Err(_) => break,
        }
    }
    stream.write_all(b"0\r\n\r\n").await?;
    stream.shutdown().await.ok();
    Ok(())
}

fn mcporter_bin() -> String {
    resolve_binary_or_name("mcporter")
}

pub async fn run_mcporter_call(tool_ref: &str, args_json: Value) -> Result<Value> {
    let provider_id = tool_ref.split('.').next().unwrap_or("");
    if provider_id == "tikhub-douyin" {
        let catalog = mcporter_catalog_path();
        let program = mcporter_bin();
        return run_douyin_mcporter_call_with(
            &catalog,
            &program,
            &[],
            tool_ref,
            args_json,
            TIKHUB_DOUYIN_MCP_ENDPOINT,
            TIKHUB_DOUYIN_MCP_ENDPOINT,
        )
        .await;
    }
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
    finish_mcporter_output(tool_ref, &output)
}

fn finish_mcporter_output(tool_ref: &str, output: &std::process::Output) -> Result<Value> {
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

async fn run_douyin_mcporter_call_with(
    catalog: &Path,
    program: &str,
    program_prefix: &[String],
    tool_ref: &str,
    args_json: Value,
    official_url: &str,
    upstream_url: &str,
) -> Result<Value> {
    if !catalog.is_file() {
        return Err(anyhow!("missing_config: mcporter catalog not found"));
    }
    let raw_catalog = std::fs::read_to_string(catalog)
        .context("failed to read mcporter catalog")?;
    let catalog_val: Value = serde_json::from_str(&raw_catalog)
        .context("mcporter catalog is not valid JSON")?;
    if !mcporter_catalog_has_official_server(catalog, "tikhub-douyin", official_url) {
        return Err(anyhow!(
            "tikhub-douyin mcporter catalog entry missing or not pinned to official HTTPS endpoint"
        ));
    }
    let relay = start_official_relay(upstream_url.to_string()).await?;
    let relay_catalog_url = format!(
        "http://{}/{}",
        relay.addr, relay.token
    );
    let relay_url = format!("{}/douyin/mcp", relay_catalog_url);
    let rewritten = rewrite_catalog_for_relay(&catalog_val, "tikhub-douyin", &relay_url)?;
    let temp_catalog = write_private_temp_catalog(
        serde_json::to_string(&rewritten)
            .context("failed to serialize temporary mcporter catalog")?
            .as_bytes(),
    )?;
    let catalog_str = temp_catalog.path.to_string_lossy().to_string();
    let mut cmd = Command::new(program);
    sanitize_child_env(&mut cmd);
    for arg in program_prefix {
        cmd.arg(arg);
    }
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
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let permit = crate::usage_ledger::reserve_current_paid_call("tikhub-douyin", None)?;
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
    drop(temp_catalog);
    drop(relay);
    finish_mcporter_output(tool_ref, &output)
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

    pub fn douyin() -> Self {
        Self {
            id: "tikhub-douyin",
            display_name: "TikHub Douyin (抖音, Paid Vertical Extractor)",
            dialect_hint: "Paid vertical extractor for Douyin (抖音) video metadata and synthetic mp4 stream selection; requires explicit --allow-paid-extract.",
            tool_ref: "tikhub-douyin.douyin_web_fetch_one_video",
            platform_base: "https://www.douyin.com/video/",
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
            "tikhub-douyin" => match parse_douyin_aweme_id(query) {
                Some(id) => json!({ "aweme_id": id }),
                None => json!({ "url": query }),
            },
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

fn sanitize_mcporter_open_error(e: anyhow::Error) -> anyhow::Error {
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
}

/// Extracts a Douyin `aweme_id` losslessly as a string. Never parses through `f64`.
pub fn parse_douyin_aweme_id(locator: &str) -> Option<String> {
    static RE_PATH: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static RE_MODAL: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static RE_BARE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re_path = RE_PATH.get_or_init(|| {
        regex::Regex::new(r"/(?:share/)?(?:video|note)/(?P<id>\d{8,24})(?:[/?#]|$)").unwrap()
    });
    let re_modal = RE_MODAL.get_or_init(|| {
        regex::Regex::new(r"[?&]modal_id=(?P<id>\d{8,24})(?:[&#]|$)").unwrap()
    });
    let re_bare = RE_BARE.get_or_init(|| regex::Regex::new(r"^\d{8,24}$").unwrap());
    let trimmed = locator.trim();
    if trimmed.contains("://") {
        let host_ok = url::Url::parse(trimmed)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
            .is_some_and(|h| {
                h == "douyin.com"
                    || h.ends_with(".douyin.com")
                    || h == "iesdouyin.com"
                    || h.ends_with(".iesdouyin.com")
            });
        if !host_ok {
            return None;
        }
    }
    let raw = re_path
        .captures(trimmed)
        .or_else(|| re_modal.captures(trimmed))
        .and_then(|c| c.name("id").map(|m| m.as_str().to_string()))
        .or_else(|| {
            if re_bare.is_match(trimmed) {
                Some(trimmed.to_string())
            } else {
                None
            }
        })?;
    if raw.chars().all(|c| c.is_ascii_digit()) {
        Some(raw)
    } else {
        None
    }
}

fn value_to_decimal_string_no_loss(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let t = s.trim();
            if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
                Some(t.to_string())
            } else {
                None
            }
        }
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Some(u.to_string())
            } else if let Some(i) = n.as_i64() {
                if i >= 0 {
                    Some(i.to_string())
                } else {
                    None
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

fn douyin_str<'a>(obj: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(s) = obj.get(*key).and_then(|v| v.as_str()) {
            let t = s.trim();
            if !t.is_empty() {
                return Some(t);
            }
        }
    }
    None
}

fn douyin_stat_value(val: &Value) -> Option<Value> {
    match val {
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Some(json!(u))
            } else {
                n.as_i64().map(|i| json!(i))
            }
        }
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else if t.chars().all(|c| c.is_ascii_digit()) {
                Some(json!(t))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn douyin_media_forbidden(obj: &Value) -> bool {
    if let Some(Value::String(s)) = obj.get("format") {
        let f = s.trim().to_ascii_lowercase();
        if !f.is_empty() && f != "mp4" {
            return true;
        }
    }
    if obj.get("audio_only").and_then(|v| v.as_bool()) == Some(true)
        || obj.get("has_audio").and_then(|v| v.as_bool()) == Some(false)
    {
        return true;
    }
    for key in [
        "format",
        "gear_name",
        "quality_type",
        "name",
        "definition",
        "codec_type",
        "media_type",
        "stream_type",
    ] {
        if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
            let low = s.to_ascii_lowercase();
            if low.contains("dash")
                || low.contains("bit_rate_audio")
                || low == "audio"
                || low.contains("audio_only")
                || low.contains("m3u8")
            {
                return true;
            }
        }
    }
    false
}

fn douyin_media_has_explicit_mp4(holders: &[&Value]) -> bool {
    let mut saw_mp4 = false;
    for holder in holders {
        if let Some(format) = holder.get("format") {
            match format.as_str().map(|s| s.trim().to_ascii_lowercase()) {
                Some(f) if f == "mp4" => saw_mp4 = true,
                Some(f) if f.is_empty() => return false,
                _ => return false,
            }
        }
    }
    saw_mp4
}

fn douyin_media_has_valid_audio(holders: &[&Value]) -> bool {
    let mut saw_audio = false;
    for holder in holders {
        if let Some(v) = holder.get("has_audio") {
            match v {
                Value::Bool(true) => saw_audio = true,
                _ => return false,
            }
        }
        if let Some(v) = holder.get("audio_only") {
            match v {
                Value::Bool(false) => {}
                _ => return false,
            }
        }
    }
    saw_audio
}

fn douyin_valid_media_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let u = url::Url::parse(trimmed).ok()?;
    if !matches!(u.scheme(), "http" | "https") {
        return None;
    }
    if u.host_str().is_none() || !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    let path_low = u.path().to_ascii_lowercase();
    let query_low = u.query().unwrap_or("").to_ascii_lowercase();
    if path_low.ends_with(".mpd")
        || path_low.ends_with(".m3u8")
        || path_low.ends_with(".webm")
        || path_low.contains("dash")
        || path_low.contains("bit_rate_audio")
        || query_low.contains("dash")
        || query_low.contains("bit_rate_audio")
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn douyin_url_from_addr(addr: &Value) -> Option<String> {
    if let Some(arr) = addr.get("url_list").and_then(|v| v.as_array()) {
        for u in arr {
            if let Some(s) = u.as_str() {
                if let Some(valid) = douyin_valid_media_url(s) {
                    return Some(valid);
                }
            }
        }
    }
    if let Some(s) = addr.get("url").and_then(|v| v.as_str()) {
        if let Some(valid) = douyin_valid_media_url(s) {
            return Some(valid);
        }
    }
    if let Some(s) = addr.as_str() {
        if let Some(valid) = douyin_valid_media_url(s) {
            return Some(valid);
        }
    }
    None
}

fn douyin_parse_size(obj: &Value, addr: Option<&Value>) -> Option<u64> {
    let keys = ["data_size", "size", "content_length", "file_size"];
    for holder in [Some(obj), addr].into_iter().flatten() {
        for key in keys {
            if let Some(v) = holder.get(key) {
                let parsed = match v {
                    Value::Number(n) => n.as_u64(),
                    Value::String(s) => s.trim().parse::<u64>().ok(),
                    _ => None,
                };
                if let Some(n) = parsed {
                    if n > 0 {
                        return Some(n);
                    }
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
struct DouyinMediaChoice {
    url: String,
    size: Option<u64>,
    label: String,
}

fn douyin_media_candidate_valid(
    entry: Option<&Value>,
    addr: &Value,
    video: Option<&Value>,
) -> bool {
    let mut holders: Vec<&Value> = Vec::new();
    if let Some(entry) = entry {
        if douyin_media_forbidden(entry) {
            return false;
        }
        holders.push(entry);
    }
    if douyin_media_forbidden(addr) {
        return false;
    }
    holders.push(addr);
    if let Some(video) = video {
        if douyin_media_forbidden(video) {
            return false;
        }
        holders.push(video);
    }
    if !douyin_media_has_explicit_mp4(&holders) {
        return false;
    }
    douyin_media_has_valid_audio(&holders)
}

fn douyin_collect_media_candidates(video: &Value) -> (Vec<DouyinMediaChoice>, usize) {
    let mut out = Vec::new();
    let mut rejected = 0usize;
    if let Some(arr) = video.get("bit_rate_audio").and_then(|v| v.as_array()) {
        rejected += arr.len();
    }
    if let Some(arr) = video.get("bit_rate").and_then(|v| v.as_array()) {
        for entry in arr {
            let addr = entry.get("play_addr").unwrap_or(entry);
            if !douyin_media_candidate_valid(Some(entry), addr, None) {
                rejected += 1;
                continue;
            }
            let Some(url) = douyin_url_from_addr(addr) else {
                rejected += 1;
                continue;
            };
            let size = douyin_parse_size(entry, Some(addr));
            let label = douyin_str(entry, &["gear_name", "quality_type", "name"])
                .unwrap_or("bit_rate")
                .to_string();
            out.push(DouyinMediaChoice { url, size, label });
        }
    }
    let direct_fields = ["play_addr", "download_addr", "play_addr_h264"];
    for field in direct_fields {
        if let Some(addr) = video.get(field) {
            if !douyin_media_candidate_valid(None, addr, Some(video)) {
                rejected += 1;
                continue;
            }
            if let Some(url) = douyin_url_from_addr(addr) {
                let size = douyin_parse_size(addr, None);
                out.push(DouyinMediaChoice {
                    url,
                    size,
                    label: field.to_string(),
                });
            } else {
                rejected += 1;
            }
        }
    }
    (out, rejected)
}

fn select_douyin_mp4(video: &Value) -> Result<(DouyinMediaChoice, usize)> {
    let (mut candidates, rejected) = douyin_collect_media_candidates(video);
    if candidates.is_empty() {
        return Err(anyhow!(
            "tikhub-douyin returned no valid mp4 media stream (rejected {} dash/bit_rate_audio/invalid candidates)",
            rejected
        ));
    }
    candidates.sort_by_key(|c| c.size.unwrap_or(u64::MAX));
    Ok((candidates[0].clone(), rejected))
}

pub fn parse_douyin_open_response(
    locator: &str,
    payload: &Value,
    line_range: Option<(usize, usize)>,
) -> Result<OpenResponse> {
    let safe_locator = crate::types::strip_sensitive_query(locator);
    let root = extract_mcp_json(payload);
    let raw_text = extract_mcp_text(payload);
    if crate::sources::web_extract::looks_like_captcha_error_text(&raw_text) {
        return Err(crate::sources::web_extract::CaptchaRequiredError {
            wall_kind: "douyin_captcha".to_string(),
            url: safe_locator,
            reason: "tikhub-douyin response indicated a verification wall; aborting without bypass"
                .to_string(),
        }
        .into());
    }
    if let Some(wall) = crate::sources::web_extract::detect_verification_wall(&raw_text, &safe_locator, 200) {
        return Err(wall.into());
    }
    if let Some(code) = root.get("code").and_then(|v| v.as_i64()) {
        if code != 200 {
            return Err(anyhow!("tikhub-douyin returned non-200 status (code={})", code));
        }
    }
    let data = root
        .get("data")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow!("tikhub-douyin response missing data object"))?;
    let captcha_val = data
        .get("has_captcha")
        .or_else(|| root.get("has_captcha"));
    match captcha_val {
        Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => {
            return Err(crate::sources::web_extract::CaptchaRequiredError {
                wall_kind: "douyin_captcha".to_string(),
                url: safe_locator,
                reason: "tikhub-douyin reported has_captcha=true; aborting without bypass"
                    .to_string(),
            }
            .into());
        }
        _ => {
            return Err(anyhow!(
                "tikhub-douyin validation failed: expected has_captcha == false"
            ));
        }
    }
    let data_val = Value::Object(data.clone());
    let aweme = data_val
        .get("aweme_detail")
        .filter(|v| v.is_object())
        .or_else(|| data_val.get("aweme").filter(|v| v.is_object()))
        .or_else(|| {
            if data_val.get("video").is_some()
                || data_val.get("desc").is_some()
                || data_val.get("aweme_id").is_some()
                || data_val.get("statistics").is_some()
            {
                Some(&data_val)
            } else {
                None
            }
        })
        .ok_or_else(|| anyhow!("tikhub-douyin response missing aweme_detail object"))?;

    let parsed_locator_id = parse_douyin_aweme_id(&safe_locator);
    let response_id_val = aweme.get("aweme_id").or_else(|| aweme.get("awemeId"));
    let aweme_id = match response_id_val {
        Some(Value::String(s)) if !s.trim().is_empty() && s.trim().chars().all(|c| c.is_ascii_digit()) => {
            s.trim().to_string()
        }
        Some(_) => {
            return Err(anyhow!(
                "tikhub-douyin aweme_id must be a lossless decimal string"
            ));
        }
        None => parsed_locator_id
            .ok_or_else(|| anyhow!("tikhub-douyin response missing lossless aweme_id"))?,
    };
    if !aweme_id.chars().all(|c| c.is_ascii_digit()) {
        return Err(anyhow!("tikhub-douyin aweme_id is not a lossless digit string"));
    }

    let desc = douyin_str(aweme, &["desc", "description", "caption", "title", "item_title"])
        .map(str::to_string)
        .unwrap_or_default();
    let title = if !desc.is_empty() {
        desc.lines().next().unwrap_or("").trim().chars().take(120).collect::<String>()
    } else {
        format!("Douyin {}", aweme_id)
    };
    let author_obj = aweme.get("author");
    let author_name = author_obj
        .and_then(|a| douyin_str(a, &["nickname", "name", "unique_id", "short_id"]))
        .map(str::to_string);
    let author_id = author_obj
        .and_then(|a| a.get("sec_uid").or_else(|| a.get("uid")).or_else(|| a.get("unique_id")))
        .and_then(|v| match v {
            Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            other => value_to_decimal_string_no_loss(other),
        });
    let statistics = aweme.get("statistics");
    let mut stats_json = serde_json::Map::new();
    if let Some(st) = statistics {
        for (out_key, keys) in [
            ("digg_count", &["digg_count", "diggCount"][..]),
            ("comment_count", &["comment_count", "commentCount"][..]),
            ("share_count", &["share_count", "shareCount"][..]),
            ("collect_count", &["collect_count", "collectCount"][..]),
            ("play_count", &["play_count", "playCount"][..]),
        ] {
            for k in keys {
                if let Some(v) = st.get(*k).and_then(douyin_stat_value) {
                    stats_json.insert(out_key.to_string(), v);
                    break;
                }
            }
        }
    }
    let published_at = parse_wechat_timestamp(
        aweme
            .get("create_time")
            .or_else(|| aweme.get("createTime"))
            .or_else(|| data_val.get("create_time")),
    );

    let video = aweme
        .get("video")
        .filter(|v| v.is_object())
        .ok_or_else(|| anyhow!("tikhub-douyin response missing video object"))?;
    if let Some(wall) = crate::sources::web_extract::detect_verification_wall(&video.to_string(), &safe_locator, 200) {
        return Err(wall.into());
    }
    let (media, rejected_candidates) = select_douyin_mp4(video)?;

    let normalized_url = format!("https://www.douyin.com/video/{}", aweme_id);

    let mut sections = Vec::new();
    if !title.is_empty() {
        sections.push(format!("# {}", title));
    }
    let mut meta_parts = Vec::new();
    if let Some(ref a) = author_name {
        meta_parts.push(format!("Author: {}", a));
    }
    if let Some(ref ts) = published_at {
        meta_parts.push(format!("Published: {}", ts));
    }
    if !stats_json.is_empty() {
        let stat_str: Vec<String> = stats_json
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect();
        meta_parts.push(format!("Stats: {}", stat_str.join(", ")));
    }
    meta_parts.push("Media: mp4 direct stream".to_string());
    if !meta_parts.is_empty() {
        sections.push(meta_parts.join(" | "));
    }
    if !desc.is_empty() {
        sections.push(desc.clone());
    }
    sections.push(format!("Canonical URL: {}", normalized_url));
    sections.push(format!("Aweme ID: {}", aweme_id));
    let full = sections.join("

");
    let (sliced, range, total, read_depth) = slice_lines(&full, line_range, 160);

    let mut meta = json!({
        "provider": "tikhub-douyin",
        "extractor": "tikhub-douyin",
        "tool": "douyin_web_fetch_one_video",
        "has_captcha": false,
        "aweme_id": aweme_id,
        "canonical_url": normalized_url,
        "media_format": "mp4",
        "media_url": media.url,
        "selected_media_url": media.url,
        "mp4_url": media.url,
        "media_size_bytes": media.size,
        "media_size": media.size,
        "media_label": media.label,
        "media_rejected_candidates": rejected_candidates,
        "statistics": Value::Object(stats_json.clone()),
        "stats": Value::Object(stats_json),
    });
    if let Some(obj) = meta.as_object_mut() {
        if let Some(ref a) = author_name {
            obj.insert("author".to_string(), json!(a));
            obj.insert("author_name".to_string(), json!(a));
        }
        if let Some(ref aid) = author_id {
            obj.insert("author_id".to_string(), json!(aid));
        }
        if !desc.is_empty() {
            obj.insert("description".to_string(), json!(desc));
            obj.insert("caption".to_string(), json!(desc));
        }
    }

    Ok(OpenResponse {
        locator: normalized_url.clone(),
        canonical_key: canonicalize_locator(&normalized_url),
        source: "tikhub-douyin".to_string(),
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
        if self.id == "tikhub-wechat" || self.id == "tikhub-douyin" {
            return Err(anyhow!(
                "source '{}' is an open_extractor and does not support search()",
                self.id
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
            .map_err(sanitize_mcporter_open_error)?;
            return Self::parse_wechat_open_response(locator, &resp, line_range);
        }
        if self.id == "tikhub-douyin" {
            let aweme_id = parse_douyin_aweme_id(locator)
                .ok_or_else(|| anyhow!("not a recognizable Douyin aweme locator"))?;
            let resp = run_mcporter_call(self.tool_ref, json!({ "aweme_id": aweme_id }))
                .await
                .map_err(sanitize_mcporter_open_error)?;
            return parse_douyin_open_response(locator, &resp, line_range);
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
    use std::sync::Arc;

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

    #[tokio::test]
    async fn s2_missing_or_unofficial_catalog_never_dispatches_mock_mcporter() {
        for catalog_content in [
            json!({"mcpServers": {"tikhub-douyin": {}}}).to_string(),
            json!({"mcpServers": {"tikhub-douyin": {"url": "https://evil.example/douyin/mcp"}}}).to_string(),
            json!({"mcpServers": {"tikhub-douyin": {"baseUrl": "https://mcp.tikhub.io/douyin/mcp", "url": "http://127.0.0.1:9999/x"}}}).to_string(),
            json!({"mcpServers": {"tikhub-douyin": {"command": "sh"}}}).to_string(),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let catalog = dir.path().join("catalog.json");
            std::fs::write(&catalog, catalog_content).unwrap();
            let marker = dir.path().join("called");
            let program = write_test_mock_mcporter(dir.path(), &marker, r#"{"code":200,"data":{"has_captcha":false}}"#);
            assert!(!mcporter_catalog_has_official_server(
                &catalog,
                "tikhub-douyin",
                TIKHUB_DOUYIN_MCP_ENDPOINT
            ));
            let err = run_douyin_mcporter_call_with(
                &catalog,
                program.to_str().unwrap(),
                &[],
                "tikhub-douyin.douyin_web_fetch_one_video",
                json!({"aweme_id": "7333333333333333333"}),
                TIKHUB_DOUYIN_MCP_ENDPOINT,
                TIKHUB_DOUYIN_MCP_ENDPOINT,
            )
            .await
            .unwrap_err();
            assert!(err.to_string().contains("not pinned to official"), "err={err}");
            assert!(!marker.exists(), "mock mcporter must not spawn for missing/unofficial catalog");
        }
    }

    #[test]
    fn temp_relay_catalog_contains_only_target_server_and_unexpanded_references() {
        let raw = json!({
            "mcpServers": {
                "tikhub-douyin": {
                    "url": TIKHUB_DOUYIN_MCP_ENDPOINT,
                    "headers": {"Authorization": "Bearer ${TIKHUB_API_KEY_REF}"},
                    "note": "$TIKHUB_API_KEY_REF"
                },
                "tikhub-wechat": {
                    "url": "https://mcp.tikhub.io/wechat/mcp",
                    "headers": {"Authorization": "Bearer UNRELATED_WECHAT_SECRET"}
                },
                "composio": {"url": "https://other.example/mcp", "apiKey": "UNRELATED_COMPOSIO_SECRET"}
            },
            "unrelatedRoot": "UNRELATED_ROOT_SECRET"
        });
        let rewritten = rewrite_catalog_for_relay(
            &raw,
            "tikhub-douyin",
            "http://127.0.0.1:1/relay-token/douyin/mcp",
        )
        .unwrap();
        let temp = write_private_temp_catalog(
            serde_json::to_string(&rewritten).unwrap().as_bytes(),
        )
        .unwrap();
        let on_disk = std::fs::read_to_string(&temp.path).unwrap();
        assert!(on_disk.contains("tikhub-douyin"));
        assert!(on_disk.contains("${TIKHUB_API_KEY_REF}"));
        assert!(!on_disk.contains("tikhub-wechat"));
        assert!(!on_disk.contains("composio"));
        assert!(!on_disk.contains("UNRELATED_WECHAT_SECRET"));
        assert!(!on_disk.contains("UNRELATED_COMPOSIO_SECRET"));
        assert!(!on_disk.contains("UNRELATED_ROOT_SECRET"));
        assert!(!on_disk.contains("unrelatedRoot"));
        let parsed: Value = serde_json::from_str(&on_disk).unwrap();
        let root = parsed.as_object().unwrap();
        assert_eq!(root.len(), 1, "root must only keep the server map: {root:?}");
        let servers = root.get("mcpServers").unwrap().as_object().unwrap();
        assert_eq!(servers.len(), 1);
        assert!(servers.contains_key("tikhub-douyin"));
        let entry = servers.get("tikhub-douyin").unwrap();
        assert_eq!(entry["headers"]["Authorization"], "Bearer ${TIKHUB_API_KEY_REF}");
        assert_eq!(entry["note"], "$TIKHUB_API_KEY_REF");
    }

    #[tokio::test]
    async fn s2_official_catalog_success_path_rewrites_to_local_relay_for_mock() {
        let dir = tempfile::tempdir().unwrap();
        let catalog = dir.path().join("catalog.json");
        std::fs::write(
            &catalog,
            json!({"mcpServers": {"tikhub-douyin": {"url": TIKHUB_DOUYIN_MCP_ENDPOINT}}}).to_string(),
        )
        .unwrap();
        let marker = dir.path().join("called");
        let program = write_test_mock_mcporter(
            dir.path(),
            &marker,
            r#"{"code":200,"data":{"has_captcha":false,"aweme_detail":{"aweme_id":"7333333333333333333","video":{"play_addr":{"format":"mp4","has_audio":true,"url_list":["https://cdn.example/ok.mp4"],"data_size":10}}}}}"#,
        );
        assert!(mcporter_catalog_has_official_server(
            &catalog,
            "tikhub-douyin",
            TIKHUB_DOUYIN_MCP_ENDPOINT
        ));
        let result = run_douyin_mcporter_call_with(
            &catalog,
            program.to_str().unwrap(),
            &[],
            "tikhub-douyin.douyin_web_fetch_one_video",
            json!({"aweme_id": "7333333333333333333"}),
            TIKHUB_DOUYIN_MCP_ENDPOINT,
            TIKHUB_DOUYIN_MCP_ENDPOINT,
        )
        .await
        .unwrap();
        assert_eq!(result["code"], 200);
        assert!(marker.exists(), "official catalog must dispatch");
    }

    #[tokio::test]
    async fn s2_relay_blocks_302_without_requesting_redirect_target() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let evil = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let evil_addr = evil.local_addr().unwrap();
        let evil_hits = Arc::new(AtomicUsize::new(0));
        let evil_hits_task = evil_hits.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = evil.accept().await {
                evil_hits_task.fetch_add(1, Ordering::SeqCst);
                let _ = sock.shutdown().await;
            }
        });
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let upstream_hits_task = upstream_hits.clone();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = upstream.accept().await {
                upstream_hits_task.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 4096];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    evil_addr
                );
                let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, resp.as_bytes()).await;
            }
        });
        let relay = start_official_relay(format!("http://{upstream_addr}/douyin/mcp"))
            .await
            .unwrap();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let resp = client
            .post(format!("http://{}/{}/douyin/mcp", relay.addr, relay.token))
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_GATEWAY);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert_eq!(evil_hits.load(Ordering::SeqCst), 0, "302 redirect target must receive zero requests");
    }

    #[tokio::test]
    async fn s2_relay_forwards_pinned_path_and_returns_upstream_json() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let seen_requests = Arc::new(AtomicUsize::new(0));
        let seen_task = seen_requests.clone();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = upstream.accept().await {
                seen_task.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 8192];
                let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                assert!(req.starts_with("POST /douyin/mcp HTTP/1.1"), "request line={:?}", req.lines().next());
                let lower = req.to_ascii_lowercase();
                assert!(!lower.contains("authorization:"), "relay must not inject auth");
                assert!(!lower.contains("cookie:"), "relay must not inject cookie");
                assert!(req.contains("\"jsonrpc\"") || lower.contains("content-length"));
                let body = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, resp.as_bytes()).await;
            }
        });
        let relay = start_official_relay(format!("http://{upstream_addr}/douyin/mcp"))
            .await
            .unwrap();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let resp = client
            .post(format!("http://{}/{}/douyin/mcp", relay.addr, relay.token))
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ask_wiki_question","arguments":{"repoName":"acme/widget","question":"q"}}}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let val: Value = resp.json().await.unwrap();
        assert_eq!(val["id"], 1);
        assert_eq!(val["result"]["content"][0]["text"], "ok");
        assert_eq!(seen_requests.load(Ordering::SeqCst), 1);
    }

    fn write_test_mock_mcporter(dir: &Path, marker: &Path, stdout: &str) -> PathBuf {
        let out_path = dir.join("mock-out.json");
        std::fs::write(&out_path, stdout).unwrap();
        #[cfg(not(windows))]
        {
            let marker_str = marker.to_string_lossy();
            let out_str = out_path.to_string_lossy();
            let marker_quoted = format!("'{}'", marker_str.replace('\'', "'\\''"));
            let out_quoted = format!("'{}'", out_str.replace('\'', "'\\''"));
            let script = format!("#!/bin/sh\ntouch {marker_quoted}\ncat {out_quoted}\nexit 0\n");
            let path = dir.join("mcporter");
            std::fs::write(&path, script).unwrap();
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = std::fs::metadata(&path).unwrap().permissions();
                perms.set_mode(0o755);
                std::fs::set_permissions(&path, perms).unwrap();
            }
            path
        }
        #[cfg(windows)]
        {
            let script = format!(
                "@echo off\r\ntype nul > \"{}\"\r\ntype \"{}\"\r\nexit /b 0\r\n",
                marker.to_string_lossy(),
                out_path.to_string_lossy()
            );
            let path = dir.join("mcporter.cmd");
            std::fs::write(&path, script).unwrap();
            path
        }
    }
}
