use crate::decision::JudgeMode;
use crate::doctor::run_local_doctor;
use crate::profile::load_profile;
use crate::secrets::SecretStore;
use crate::sources::web_extract::CaptchaRequiredError;
use crate::types::{DeliveryMode, OpenDepth, OpenOptions};
use crate::verify::{QueryOptions, ResearchEngine};
use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

pub const MAX_REQUEST_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_CONCURRENT_REQUESTS: usize = 16;

async fn error_json_redacted(secrets: &SecretStore, msg: impl AsRef<str>) -> Value {
    let redacted = secrets.redact(msg.as_ref()).await;
    json!({"error": crate::telemetry::sanitize_error_text(&redacted)})
}

async fn redact_json_strings(secrets: &SecretStore, root: &mut Value) {
    let mut stack: Vec<&mut Value> = vec![root];
    while let Some(node) = stack.pop() {
        match node {
            Value::String(s) => {
                let redacted = secrets.redact(s).await;
                *s = crate::telemetry::sanitize_error_text(&redacted);
            }
            Value::Array(items) => {
                for item in items {
                    stack.push(item);
                }
            }
            Value::Object(map) => {
                for val in map.values_mut() {
                    stack.push(val);
                }
            }
            _ => {}
        }
    }
}

/// Fail-closed bind security gate: non-loopback addresses MUST have a non-empty `WRR_SERVE_TOKEN`.
pub fn validate_serve_bind(addr: SocketAddr, token: Option<&str>) -> Result<()> {
    let has_token = token.map(|t| !t.trim().is_empty()).unwrap_or(false);
    if !addr.ip().is_loopback() && !has_token {
        anyhow::bail!(
            "refusing to bind non-loopback address {} without WRR_SERVE_TOKEN configured (fail-closed auth gate)",
            addr
        );
    }
    Ok(())
}

/// Constant-time byte comparison for Bearer token verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn check_bearer_auth(headers: &HashMap<String, String>, expected_token: Option<&str>) -> bool {
    let Some(expected) = expected_token.filter(|t| !t.trim().is_empty()) else {
        return true;
    };
    let Some(auth) = headers.get("authorization") else {
        return false;
    };
    let Some(provided) = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
    else {
        return false;
    };
    constant_time_eq(provided.trim().as_bytes(), expected.trim().as_bytes())
}

/// Resolve `WRR_SERVE_TOKEN` through `SecretStore` (process env -> `.env` -> SOPS+age -> 1P SA)
/// and enforce the fail-closed non-loopback bind gate.
pub async fn resolve_serve_token_and_validate(
    addr: SocketAddr,
    secrets: &SecretStore,
) -> Result<Option<String>> {
    let token = secrets.get("WRR_SERVE_TOKEN").await;
    validate_serve_bind(addr, token.as_deref())?;
    Ok(token)
}

pub struct ServeState {
    pub engine: ResearchEngine,
    pub token: Option<String>,
    pub semaphore: Arc<Semaphore>,
}

impl ServeState {
    pub fn new(token: Option<String>) -> Self {
        Self::with_engine(ResearchEngine::new_local_only(JudgeMode::Auto), token)
    }

    pub fn with_engine(engine: ResearchEngine, token: Option<String>) -> Self {
        let engine = if engine.sources().hub.is_configured() {
            ResearchEngine::new_local_only(engine.judge_mode())
        } else {
            engine
        };
        Self {
            engine,
            token: token.filter(|t| !t.trim().is_empty()),
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS)),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ServeQueryPayload {
    question: String,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    steering: Option<String>,
    #[serde(default)]
    judge: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    sources: Option<Vec<String>>,
    #[serde(default)]
    deep: bool,
    #[serde(default)]
    exclude_sources: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    max_hops: Option<usize>,
    #[serde(default)]
    allow_paid_monid: Option<bool>,
    #[serde(default)]
    max_monid_usd: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct ServeOpenPayload {
    locator: String,
    #[serde(default)]
    lines: Option<(usize, usize)>,
    #[serde(default)]
    l0_only: Option<bool>,
    #[serde(default)]
    depth: Option<String>,
    #[serde(default)]
    layers: Option<Vec<String>>,
    #[serde(default)]
    source_status_id: Option<String>,
    #[serde(default)]
    allow_paid_monid: Option<bool>,
    #[serde(default)]
    max_monid_usd: Option<f64>,
}

pub async fn run_serve(bind_str: &str) -> Result<()> {
    let addr: SocketAddr = bind_str
        .parse()
        .with_context(|| format!("invalid --bind socket address '{}'", bind_str))?;
    let profile = load_profile();
    let secrets = SecretStore::with_profile(profile);
    let token = resolve_serve_token_and_validate(addr, &secrets).await?;

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind {}", addr))?;
    eprintln!(
        "wrr {} listening on http://{} (auth={})",
        env!("CARGO_PKG_VERSION"),
        addr,
        if token.is_some() { "bearer_required" } else { "loopback_open" }
    );
    let state = Arc::new(ServeState::new(token));
    serve_listener(listener, state).await
}

pub async fn serve_listener(listener: TcpListener, state: Arc<ServeState>) -> Result<()> {
    loop {
        let (stream, _peer) = listener.accept().await?;
        let st = state.clone();
        tokio::spawn(async move {
            let _ = handle_connection(stream, st).await;
        });
    }
}

pub async fn handle_connection(mut stream: TcpStream, state: Arc<ServeState>) -> Result<()> {
    let mut audit = Audit {
        started: std::time::Instant::now(), route: "unknown",
        source: match stream.peer_addr() {
            Ok(addr) if addr.ip().is_loopback() => "loopback",
            Ok(_) => "remote",
            Err(_) => "unknown",
        },
    };
    let permit = match tokio::time::timeout(
        Duration::from_secs(5),
        state.semaphore.clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(p)) => p,
        _ => {
            audit.respond(
                &mut stream,
                503,
                "Service Unavailable",
                &json!({"error": "server busy (concurrency limit reached)"}),
            )
            .await?;
            return Ok(());
        }
    };

    let req = match tokio::time::timeout(Duration::from_secs(30), read_http_request(&mut stream))
        .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            let code = if e.to_string().contains("too large") {
                (413, "Payload Too Large")
            } else {
                (400, "Bad Request")
            };
            audit
                .respond(
                    &mut stream,
                    code.0,
                    code.1,
                    &error_json_redacted(state.engine.secrets(), e.to_string()).await,
                )
                .await?;
            drop(permit);
            return Ok(());
        }
        Err(_) => {
            audit.respond(
                &mut stream,
                408,
                "Request Timeout",
                &json!({"error": "request read timed out"}),
            )
            .await?;
            drop(permit);
            return Ok(());
        }
    };

    audit.route = match req.target.split('?').next().unwrap_or_default() {
        "/v1/health" => "/v1/health",
        "/v1/doctor" => "/v1/doctor",
        "/v1/query" | "/v1/query-direct-v1" => "/v1/query",
        "/v1/open" => "/v1/open",
        "/v1/hithink" => "/v1/hithink",
        _ => "unknown",
    };
    if !check_bearer_auth(&req.headers, state.token.as_deref()) {
        audit.respond(
            &mut stream,
            401,
            "Unauthorized",
            &json!({"error": "missing or invalid Bearer token"}),
        )
        .await?;
        drop(permit);
        return Ok(());
    }

    if let Some(raw) = req.headers.get("x-wrr-hop") {
        let invalid = raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit());
        if invalid || raw.parse::<u64>().unwrap_or(u64::MAX) >= 2 {
            let (code, message) = if invalid { (400, "Bad Request") } else { (508, "Loop Detected") };
            audit.respond(&mut stream, code, message, &json!({"error":"invalid X-WRR-Hop"})).await?;
            return Ok(());
        }
    }

    let (path, query_str) = req
        .target
        .split_once('?')
        .unwrap_or((req.target.as_str(), ""));

    let (status, reason, body_val) = match (req.method.as_str(), path) {
        ("GET", "/v1/health") => (
            200,
            "OK",
            json!({
                "status": "ok",
                "version": env!("CARGO_PKG_VERSION")
            }),
        ),
        ("GET", "/v1/doctor") => {
            let live = query_str
                .split('&')
                .any(|kv| kv == "live=1" || kv == "live=true");
            match run_local_doctor(live).await {
                Ok(rep) => (200, "OK", serde_json::to_value(&rep).unwrap_or_default()),
                Err(e) => (
                    500,
                    "Internal Server Error",
                    error_json_redacted(state.engine.secrets(), e.to_string()).await,
                ),
            }
        }
        ("POST", "/v1/hithink") => {
            use crate::sources::hithink::bridge;
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Payload { args: Vec<String> }
            if state.token.is_none() {
                (401, "Unauthorized", json!({"error":"WRR_SERVE_TOKEN required"}))
            } else if state.engine.sources().is_disabled("hithink") || bridge::enabled().is_err() {
                (403, "Forbidden", json!({"error":"hithink disabled"}))
            } else if let Ok(payload) = serde_json::from_slice::<Payload>(&req.body) {
                match bridge::local(state.engine.secrets(), &payload.args).await {
                    Ok(value) => (200, "OK", value),
                    Err(e) => (
                        400,
                        "Bad Request",
                        error_json_redacted(state.engine.secrets(), e.to_string()).await,
                    ),
                }
            } else {
                (400, "Bad Request", json!({"error":"invalid hithink payload"}))
            }
        }
        ("POST", "/v1/open") => match serde_json::from_slice::<ServeOpenPayload>(&req.body) {
            Ok(payload) => {
                let parsed_depth = match payload.depth.as_deref() {
                    Some(d) => match OpenDepth::from_str_cli(d) {
                        Ok(v) => Some(v),
                        Err(e) => {
                            audit.respond(
                                &mut stream,
                                400,
                                "Bad Request",
                                &error_json_redacted(state.engine.secrets(), e.to_string()).await,
                            )
                            .await?;
                            drop(permit);
                            return Ok(());
                        }
                    },
                    None => None,
                };
                let open_opts = OpenOptions {
                    line_range: payload.lines,
                    l0_only: payload.l0_only.unwrap_or(false),
                    depth: parsed_depth.unwrap_or(OpenDepth::Standard),
                    layers: payload.layers,
                    source_status_id: payload.source_status_id,
                    allow_paid_monid: payload.allow_paid_monid.unwrap_or(false),
                    max_monid_usd: payload.max_monid_usd.unwrap_or(0.05),
                };
                match state
                    .engine
                    .sources()
                    .open_locator_with_options(&payload.locator, open_opts)
                    .await
                {
                    Ok(opened) => (200, "OK", serde_json::to_value(&opened).unwrap_or_default()),
                    Err(e) => {
                        if let Some(ce) = e.downcast_ref::<CaptchaRequiredError>() {
                            let mut val = ce.to_error_json();
                            redact_json_strings(state.engine.secrets(), &mut val).await;
                            (422, "Unprocessable Entity", val)
                        } else {
                            (
                                422,
                                "Unprocessable Entity",
                                error_json_redacted(state.engine.secrets(), e.to_string()).await,
                            )
                        }
                    }
                }
            }
            Err(e) => (
                400,
                "Bad Request",
                error_json_redacted(state.engine.secrets(), format!("invalid JSON body: {}", e))
                    .await,
            ),
        },
        ("POST", "/v1/query" | "/v1/query-direct-v1") => match serde_json::from_slice::<ServeQueryPayload>(&req.body) {
            Ok(payload) => {
                let jmode = payload
                    .judge
                    .as_deref()
                    .map(JudgeMode::from_str_cli)
                    .transpose()
                    .unwrap_or(Some(JudgeMode::Auto))
                    .unwrap_or(JudgeMode::Auto);
                let dmode = payload
                    .mode
                    .as_deref()
                    .map(DeliveryMode::from_str_cli)
                    .transpose()
                    .unwrap_or(Some(DeliveryMode::Auto))
                    .unwrap_or(DeliveryMode::Auto);
                let engine = if jmode == state.engine.judge_mode() {
                    None
                } else {
                    Some(ResearchEngine::new_local_only(jmode))
                };
                let eng_ref = engine.as_ref().unwrap_or(&state.engine);
                let opts = QueryOptions {
                    question: payload.question,
                    context: payload.context,
                    session_id: payload.session_id,
                    steering: payload.steering,
                    judge_mode: jmode,
                    delivery_mode: dmode,
                    explicit_sources: payload.sources,
                    exclude_sources: payload.exclude_sources,
                    tags: payload.tags,
                    allow_paid_monid: payload.allow_paid_monid.unwrap_or(false),
                    max_monid_usd: payload.max_monid_usd.unwrap_or(0.05),
                    ..Default::default()
                }.with_depth(payload.deep, payload.max_hops);
                let direct = path == "/v1/query-direct-v1";
                if direct != eng_ref.direct_scope() || (direct && !crate::remote::direct_protocol()) {
                    (403, "Forbidden", json!({"error":"direct_protocol_required"}))
                } else { match eng_ref.run_query(opts).await {
                    Err(e) if e.downcast_ref::<crate::decision::DirectDenied>().is_some_and(|e| e.0 == 429) && direct =>
                        (429, "Too Many Requests", json!({"error":"direct_rate_limited"})),
                    Err(e) if e.is::<crate::decision::DirectDenied>() =>
                        (403, "Forbidden", json!({"error":"direct_access_denied"})),
                    Ok(resp) => (200, "OK", serde_json::to_value(&resp).unwrap_or_default()),
                    Err(e) => {
                        let r1 = eng_ref.secrets().redact(&e.to_string()).await;
                        (
                            500,
                            "Internal Server Error",
                            error_json_redacted(state.engine.secrets(), r1).await,
                        )
                    }
                } }
            }
            Err(e) => (
                400,
                "Bad Request",
                error_json_redacted(state.engine.secrets(), format!("invalid JSON body: {}", e))
                    .await,
            ),
        },
        _ => (404, "Not Found", json!({"error": "endpoint not found"})),
    };

    audit.respond(&mut stream, status, reason, &body_val).await?;
    drop(permit);
    Ok(())
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> Result<ParsedHttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(anyhow!("unexpected EOF while reading HTTP headers"));
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > MAX_REQUEST_BYTES + 16384 {
            return Err(anyhow!("request too large (exceeds 1 MiB)"));
        }
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let head_str = String::from_utf8_lossy(&buf[..header_end - 4]);
    let mut lines = head_str.lines();
    let req_line = lines
        .next()
        .ok_or_else(|| anyhow!("empty HTTP request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP method"))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP target"))?
        .to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            if key == "x-wrr-hop" && headers.contains_key(&key) {
                return Err(anyhow!("duplicate X-WRR-Hop"));
            }
            headers.insert(key, v.trim().to_string());
        }
    }

    let content_length: usize = headers
        .get("content-length")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > MAX_REQUEST_BYTES {
        return Err(anyhow!("request body too large (exceeds 1 MiB)"));
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > MAX_REQUEST_BYTES {
            return Err(anyhow!("request body too large (exceeds 1 MiB)"));
        }
    }
    body.truncate(content_length);

    Ok(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

struct Audit {
    started: std::time::Instant,
    route: &'static str,
    source: &'static str,
}

impl Audit {
async fn respond(
    &self,
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    payload: &Value,
) -> Result<()> {
    eprintln!("{}", json!({"timestamp": crate::types::now_rfc3339(), "route": self.route,
        "source": self.source, "status": status, "elapsed_ms": self.started.elapsed().as_millis()}));
    let body = serde_json::to_vec(payload)?;
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        reason,
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    Ok(())
}
}
