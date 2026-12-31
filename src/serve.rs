use crate::auth::{constant_time_bytes_eq, CallerAuthStore, CallerScope};
use crate::channels::{normalize_group_id, ChannelsManager};
use crate::decision::JudgeMode;
use crate::doctor::run_local_doctor_with_profile;
use crate::profile::load_profile;
use crate::secrets::SecretStore;
use crate::sources::web_extract::CaptchaRequiredError;
use crate::status::{build_status_report, StatusView};
use crate::types::{apply_open_restrictions, DeliveryMode, OpenDepth, OpenOptions};
use crate::verify::{QueryOptions, ResearchEngine};
use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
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

/// Constant-time byte comparison for Bearer token verification (backed by `ring::constant_time`).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    constant_time_bytes_eq(a, b)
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
    pub channels: Arc<ChannelsManager>,
    pub auth: Arc<CallerAuthStore>,
    pub state_dir: PathBuf,
}

impl ServeState {
    pub fn new(token: Option<String>) -> Self {
        Self::with_engine(ResearchEngine::new_local_only(JudgeMode::Auto), token)
    }

    pub fn with_engine(engine: ResearchEngine, token: Option<String>) -> Self {
        let channels = engine.channels_manager();
        let state_dir = engine.sources().effective_state_dir();
        engine.sources().hub.force_local_only();
        let clean_token = token.filter(|t| !t.trim().is_empty());
        let auth = Arc::new(CallerAuthStore::from_env_and_profile(clean_token.clone()));
        Self {
            engine,
            token: clean_token,
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS)),
            channels,
            auth,
            state_dir,
        }
    }

    pub fn with_channels_and_auth(
        mut self,
        channels: Arc<ChannelsManager>,
        auth: Arc<CallerAuthStore>,
        state_dir: PathBuf,
    ) -> Self {
        self.engine.sources().set_channels_manager(channels.clone());
        self.engine.sources().set_state_dir(state_dir.clone());
        self.channels = channels;
        self.auth = auth;
        self.state_dir = state_dir;
        self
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
    group: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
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
    #[serde(default)]
    max_cost_usd: Option<f64>,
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
    group: Option<String>,
    #[serde(default)]
    extractor: Option<String>,
    #[serde(default)]
    allow_paid_extract: Option<bool>,
    #[serde(default)]
    allow_paid_monid: Option<bool>,
    #[serde(default)]
    max_monid_usd: Option<f64>,
    #[serde(default)]
    max_cost_usd: Option<f64>,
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
    let state = Arc::new(ServeState::new(token));
    let auth_label = if state.auth.has_auth_configured() {
        "bearer_required"
    } else {
        "loopback_open"
    };
    eprintln!(
        "wrr {} listening on http://{} (auth={})",
        env!("CARGO_PKG_VERSION"),
        listener.local_addr()?,
        auth_label
    );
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

pub async fn handle_connection(stream:TcpStream,state:Arc<ServeState>)->Result<()> {crate::access::scoped(Box::pin(dispatch(stream,state))).await}
async fn dispatch(mut stream: TcpStream, state: Arc<ServeState>) -> Result<()> {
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

    let raw_path = req.target.split('?').next().unwrap_or_default();
    audit.route = match raw_path {
        "/v1/vfs/inspect" => "/v1/vfs/inspect",
        "/v1/health" => "/v1/health",
        "/v1/status" => "/v1/status",
        "/v1/doctor" => "/v1/doctor",
        "/v1/connectors/search" => "/v1/connectors/search",
        "/v1/query" | "/v1/query-direct-v1" => "/v1/query",
        "/v1/open" => "/v1/open",
        "/v1/hithink" => "/v1/hithink",
        p if p == "/v1/admin/channels" || p.starts_with("/v1/admin/channels/") => "/v1/admin/channels",
        p if p == "/ui" || p.starts_with("/ui/") => "/ui",
        _ => "unknown",
    };
    let is_reserved_admin = raw_path == "/v1/admin/channels"
        || raw_path.starts_with("/v1/admin/channels/")
        || raw_path == "/ui"
        || raw_path.starts_with("/ui/");

    let caller = match state
        .auth
        .authenticate(
            req.headers.get("authorization").map(String::as_str),
            state.engine.secrets(),
        )
        .await
    {
        Ok(c) => c,
        Err(()) => {
            audit
                .respond(
                    &mut stream,
                    401,
                    "Unauthorized",
                    &json!({"error": "missing or invalid Bearer token"}),
                )
                .await?;
            drop(permit);
            return Ok(());
        }
    };

    if is_reserved_admin {
        // Fail closed on reserved admin/UI routes: unauthenticated/no-auth returns 401;
        // authenticated non-admin returns 403; admin/owner returns 501 stub.
        if !state.auth.has_auth_configured() {
            audit
                .respond(
                    &mut stream,
                    401,
                    "Unauthorized",
                    &json!({"error": "missing or invalid Bearer token"}),
                )
                .await?;
        } else if !caller.has_scope(CallerScope::Admin) {
            audit
                .respond(
                    &mut stream,
                    403,
                    "Forbidden",
                    &json!({"error": "insufficient_scope", "required": "admin"}),
                )
                .await?;
        } else {
            audit
                .respond(
                    &mut stream,
                    501,
                    "Not Implemented",
                    &json!({"error": "admin_ui_not_enabled"}),
                )
                .await?;
        }
        drop(permit);
        return Ok(());
    }

    let isolation_profile = crate::profile::load_profile();
    let request_isolated = isolation_profile.is_isolated()
        || crate::profile::resolved_obsidian_isolation_enabled();
    let effective_allow_paid = crate::channels::resolve_isolated_allow_paid(
        caller.allow_paid,
        isolation_profile.allow_paid_providers,
        state.channels.snapshot().config.default_paid_locked,
        request_isolated,
    );

    let incoming_hop: u32 = if let Some(raw) = req.headers.get("x-wrr-hop") {
        let invalid = raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit());
        if invalid || raw.parse::<u64>().unwrap_or(u64::MAX) >= 2 {
            let (code, message) = if invalid { (400, "Bad Request") } else { (508, "Loop Detected") };
            audit.respond(&mut stream, code, message, &json!({"error":"invalid X-WRR-Hop"})).await?;
            return Ok(());
        }
        raw.parse::<u32>().unwrap_or(0)
    } else {
        0
    };

    let (path, query_str) = req
        .target
        .split_once('?')
        .unwrap_or((req.target.as_str(), ""));

    let action = match path {
        "/v1/query" | "/v1/query-direct-v1" | "/v1/connectors/search" => Some("query"),
        "/v1/open" => Some("open"), "/v1/hithink" => Some("hithink"),
        "/v1/status" => Some("status"), "/v1/doctor" => Some("doctor"), _ => None,
    };
    let action=action.or_else(||(path=="/v1/vfs/inspect").then_some("inspect"));
    if let Some(action)=action {
        let identity=if caller.is_owner {"cli"}else{&caller.id};
        if crate::vfs::AuthorizationContext::received(identity,action,req.headers.get("x-wrr-delegation").map(String::as_str)).and_then(|a|{a.check_legacy(action)?;crate::access::install(a,action)}).is_err(){
            audit.respond(&mut stream,401,"Unauthorized",&json!({"error":"authorization_denied"})).await?;
            return Ok(());
        }
    }
    let mut extra_headers: Vec<(String, String)> = Vec::new();
    let (status, reason, body_val) = match (req.method.as_str(), path) {
        ("GET", "/v1/vfs/inspect") => {
            use crate::vfs::{DiskStore,EvidenceStore,now};
            if !state.auth.has_auth_configured() || !caller.has_scope(CallerScope::Open) || caller.id=="loopback" {
                (401,"Unauthorized",json!({"error":"authorization_denied"}))
            } else {
                let read = || -> Result<Value> {
                    let a=crate::access::current().ok_or_else(||anyhow::anyhow!("missing_grant"))?.auth;
                    let pointer=url::form_urlencoded::parse(query_str.as_bytes()).find(|(k,_)|k=="pointer").ok_or_else(||anyhow::anyhow!("missing_pointer"))?.1;
                    let store=DiskStore::local(&a)?;
                    let blob=store.stat(&a,&pointer,now())?;
                    anyhow::ensure!(blob.doc.taint.public() && caller.tenant_taint.is_empty(),"vfs_blob_remote_only");
                    let value=serde_json::to_value(crate::access::Published::issue(blob)?)?;
                    Ok(value)
                };
                match read(){Ok(v)=>(200,"OK",v),Err(_)=>(404,"Not Found",json!({"error":"vfs_blob_remote_only"}))}
            }
        }
        ("GET", "/v1/health") => (
            200,
            "OK",
            json!({
                "status": "ok",
                "version": env!("CARGO_PKG_VERSION")
            }),
        ),
        ("GET", "/v1/status") => {
            if !caller.has_scope(CallerScope::Status) {
                (
                    403,
                    "Forbidden",
                    json!({"error": "insufficient_scope", "required": "status"}),
                )
            } else {
                let mut view_param: Option<String> = None;
                let mut group_param: Option<String> = None;
                for (k, v) in url::form_urlencoded::parse(query_str.as_bytes()) {
                    match k.as_ref() {
                        "view" => view_param = Some(v.into_owned()),
                        "group" => group_param = Some(v.into_owned()),
                        _ => {}
                    }
                }
                match StatusView::from_str_opt(view_param.as_deref()) {
                    Ok(view) => {
                        let ch_state = state.channels.snapshot();
                        let profile = state.engine.effective_profile();
                        let cache_dir =
                            crate::profile::resolved_quota_cache_dir_for_profile(&profile);
                        let report = build_status_report(
                            &ch_state,
                            &state.state_dir,
                            &cache_dir,
                            &profile,
                            state.engine.secrets(),
                            group_param.as_deref(),
                            view,
                        );
                        extra_headers.push((
                            "ETag".to_string(),
                            format!("\"{}\"", ch_state.config_revision),
                        ));
                        extra_headers.push(("Cache-Control".to_string(), "no-store".to_string()));
                        (200, "OK", serde_json::to_value(&report).unwrap_or_default())
                    }
                    Err(e) => (
                        400,
                        "Bad Request",
                        error_json_redacted(state.engine.secrets(), e.to_string()).await,
                    ),
                }
            }
        }
        ("GET", "/v1/doctor") => {
            if !caller.has_scope(CallerScope::Status) && !caller.has_scope(CallerScope::Admin) {
                (
                    403,
                    "Forbidden",
                    json!({"error": "insufficient_scope", "required": "status"}),
                )
            } else {
                let live = query_str
                    .split('&')
                    .any(|kv| kv == "live=1" || kv == "live=true");
                match run_local_doctor_with_profile(live, state.engine.effective_profile()).await {
                    Ok(rep) => (200, "OK", serde_json::to_value(&rep).unwrap_or_default()),
                    Err(e) => (
                        500,
                        "Internal Server Error",
                        error_json_redacted(state.engine.secrets(), e.to_string()).await,
                    ),
                }
            }
        }
        ("POST", "/v1/hithink") => {
            use crate::sources::hithink::bridge;
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Payload { args: Vec<String> }
            if !state.auth.has_auth_configured() {
                (401, "Unauthorized", json!({"error":"WRR_SERVE_TOKEN required"}))
            } else if !caller.has_scope(CallerScope::Query) {
                (403, "Forbidden", json!({"error":"insufficient_scope","required":"query"}))
            } else if !caller.is_owner
                && !caller.allows_source_under_groups("hithink", &state.channels.snapshot().config)
            {
                (403, "Forbidden", json!({"error":"group_not_allowed"}))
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
        ("POST", "/v1/open") => {
            if !caller.has_scope(CallerScope::Open) {
                (
                    403,
                    "Forbidden",
                    json!({"error": "insufficient_scope", "required": "open"}),
                )
            } else {
                match serde_json::from_slice::<ServeOpenPayload>(&req.body) {
                    Ok(payload)
                        if payload.max_cost_usd.is_some_and(|v| {
                            crate::usage_ledger::validate_explicit_max_cost_usd(v).is_err()
                        }) =>
                    {
                        let msg = crate::usage_ledger::validate_explicit_max_cost_usd(
                            payload.max_cost_usd.unwrap_or(0.0),
                        )
                        .err()
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "invalid max_cost_usd".to_string());
                        (
                            400,
                            "Bad Request",
                            json!({"error": "invalid_max_cost_usd", "message": msg}),
                        )
                    }
                    Ok(payload) => {
                        let ch_state = state.channels.snapshot();
                        let l0_only = payload.l0_only.unwrap_or(false);
                        let route_id = match crate::sources::classify_open_route_id(
                            &payload.locator,
                            l0_only,
                        ) {
                            Ok(r) => r,
                            Err(e) => {
                                audit
                                    .respond(
                                        &mut stream,
                                        422,
                                        "Unprocessable Entity",
                                        &error_json_redacted(state.engine.secrets(), e.to_string())
                                            .await,
                                    )
                                    .await?;
                                drop(permit);
                                return Ok(());
                            }
                        };
                        let explicit_group = payload
                            .group
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(normalize_group_id);
                        let target_allowed = caller.allows_open_route(
                            &route_id,
                            &payload.locator,
                            &ch_state.config,
                        );
                        let explicit_group_denied = explicit_group.as_ref().is_some_and(|gid| {
                            !caller.allows_group(gid)
                                || !ch_state
                                    .config
                                    .group_allows_open_route(gid, &route_id, &payload.locator)
                        });
                        let req_paid_extract = payload.allow_paid_extract.unwrap_or(false);
                        let req_paid_monid = payload.allow_paid_monid.unwrap_or(false);
                        let effective_allow_paid_extract =
                            crate::channels::resolve_effective_allow_paid_extract(
                                req_paid_extract,
                                isolation_profile.allow_paid_providers,
                                ch_state.config.default_paid_locked,
                                request_isolated,
                            );
                        if !target_allowed || explicit_group_denied {
                            let mut err = json!({"error": "group_not_allowed"});
                            if let Some(ref gid) = explicit_group {
                                err["group"] = json!(gid);
                            }
                            (403, "Forbidden", err)
                        } else if !caller.check_paid_allowed(req_paid_monid || req_paid_extract)
                            || (req_paid_monid && !effective_allow_paid)
                            || (req_paid_extract && !effective_allow_paid_extract)
                        {
                            (
                                403,
                                "Forbidden",
                                json!({"error": "paid_not_allowed"}),
                            )
                        } else {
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
                                l0_only,
                                depth: parsed_depth.unwrap_or(OpenDepth::Standard),
                                layers: payload.layers,
                                source_status_id: payload.source_status_id,
                                allow_paid_extract: req_paid_extract && effective_allow_paid_extract,
                                allow_paid_monid: req_paid_monid && effective_allow_paid,
                                max_monid_usd: payload.max_monid_usd.unwrap_or(0.05),
                                group: explicit_group,
                                extractor: payload.extractor,
                                caller_allow_paid: Some(effective_allow_paid_extract),
                                allowed_groups: caller.effective_allowed_groups(),
                                tenant_taint: caller.tenant_taint.clone(),
                                max_cost_usd: payload.max_cost_usd,
                                caller_id: Some(caller.id.clone()),
                                cost_budget: None,
                                ..Default::default()
                            };
                            match state
                                .engine
                                .sources()
                                .open_locator_with_options(&payload.locator, open_opts)
                                .await
                            {
                                Ok(mut opened) => {
                                    if !caller.tenant_taint.is_empty() {
                                        apply_open_restrictions(&mut opened, caller.tenant_taint.clone());
                                    }
                                    (200, "OK", serde_json::to_value(&opened).unwrap_or_default())
                                }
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
                    }
                    Err(e) => (
                        400,
                        "Bad Request",
                        error_json_redacted(state.engine.secrets(), format!("invalid JSON body: {}", e))
                            .await,
                    ),
                }
            }
        }
        ("POST", "/v1/connectors/search") => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Search { question: String, sources: Vec<String> }
            let snapshot = state.channels.snapshot();
            if snapshot.last_reload_error.is_some() {
                extra_headers.push(("X-WRR-Reload".into(), "retained".into()));
            }
            match serde_json::from_slice::<Search>(&req.body) {
                Ok(p) if caller.has_scope(CallerScope::Query) && caller.tenant_taint.is_empty()
                    && (1..=8).contains(&p.sources.len()) && p.sources.iter().all(|id|
                        snapshot.config.connector(id).is_some() && caller.allows_source_under_groups(id, &snapshot.config)) => {
                    match tokio::time::timeout(Duration::from_millis(2500),
                        crate::connectors::collect(&snapshot.config, &p.sources, &p.question, false)).await {
                        Ok(Ok(rows)) => (200, "OK", json!({"items":rows,"revision":snapshot.config_revision})),
                        Ok(Err(e)) if e.is::<CaptchaRequiredError>() =>
                            (422, "Unprocessable Entity", json!({"error":"captcha_required"})),
                        _ => (502, "Bad Gateway", json!({"error":"connector_unavailable"})),
                    }
                }
                Ok(_) => (403, "Forbidden", json!({"error":"connector_denied"})),
                Err(_) => (400, "Bad Request", json!({"error":"invalid_input"})),
            }
        }
        ("POST", "/v1/query" | "/v1/query-direct-v1") => {
            if !caller.has_scope(CallerScope::Query) {
                (
                    403,
                    "Forbidden",
                    json!({"error": "insufficient_scope", "required": "query"}),
                )
            } else {
                match serde_json::from_slice::<ServeQueryPayload>(&req.body) {
                    Ok(payload)
                        if payload.max_cost_usd.is_some_and(|v| {
                            crate::usage_ledger::validate_explicit_max_cost_usd(v).is_err()
                        }) =>
                    {
                        let msg = crate::usage_ledger::validate_explicit_max_cost_usd(
                            payload.max_cost_usd.unwrap_or(0.0),
                        )
                        .err()
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "invalid max_cost_usd".to_string());
                        (
                            400,
                            "Bad Request",
                            json!({"error": "invalid_max_cost_usd", "message": msg}),
                        )
                    }
                    Ok(payload) => {
                        let ch_state = state.channels.snapshot();
                        let mut req_groups = payload.groups;
                        if let Some(ref g) = payload.group {
                            if !g.trim().is_empty() {
                                req_groups.push(g.trim().to_string());
                            }
                        }
                        let caller_allowed_groups = caller.effective_allowed_groups();
                        let restricted_pool_empty = caller_allowed_groups.as_ref().is_some_and(|ag| {
                            !ag.iter().any(|g| g == "*")
                                && (ag.is_empty()
                                    || !ag.iter().any(|gid| {
                                        ch_state
                                            .config
                                            .group(gid)
                                            .is_some_and(|grp| grp.members.iter().any(|m| !m.disabled))
                                    }))
                        });
                        let group_denied = restricted_pool_empty
                            || req_groups.iter().any(|g| !caller.allows_group(g))
                            || payload.sources.as_ref().is_some_and(|srcs| {
                                srcs.iter()
                                    .any(|s| !caller.allows_source_under_groups(s, &ch_state.config))
                            });
                        let explicit_paid_denied = !caller.check_paid_allowed(
                            payload.allow_paid_monid.unwrap_or(false),
                        ) || (!effective_allow_paid
                            && (payload.allow_paid_monid.unwrap_or(false)
                                || payload.sources.as_ref().is_some_and(|srcs| {
                                    srcs.iter().any(|s| {
                                        !crate::channels::is_group_spec(s)
                                            && ch_state.config.provider_billing(s)
                                                == crate::channels::BillingMode::Paid
                                    })
                                })));
                        if group_denied {
                            (403, "Forbidden", json!({"error": "group_not_allowed"}))
                        } else if explicit_paid_denied {
                            (403, "Forbidden", json!({"error": "paid_not_allowed"}))
                        } else {
                            let jmode = payload
                                .judge
                                .as_deref()
                                .map(JudgeMode::from_str_cli)
                                .transpose()
                                .unwrap_or(Some(JudgeMode::Auto))
                                .unwrap_or(JudgeMode::Auto);
                            let jmode=if crate::access::restricted(){JudgeMode::Heuristic}else{jmode};
                            let mode_was_explicit = payload.mode.is_some();
                            let mut dmode = payload
                                .mode
                                .as_deref()
                                .map(DeliveryMode::from_str_cli)
                                .transpose()
                                .unwrap_or(Some(DeliveryMode::Auto))
                                .unwrap_or(DeliveryMode::Auto);
                            if !mode_was_explicit
                                && !payload.deep
                                && payload.max_hops.unwrap_or(1) <= 1
                                && !matches!(jmode, JudgeMode::Local | JudgeMode::Jev)
                                && dmode == DeliveryMode::Auto
                            {
                                dmode = DeliveryMode::Fast;
                            }
                            let engine = if jmode == state.engine.judge_mode() {
                                None
                            } else {
                                let mut alt = ResearchEngine::new_local_only(jmode)
                                    .with_channels_manager(state.channels.clone())
                                    .with_state_dir(state.state_dir.clone());
                                if let Some(p) = state.engine.profile_override() {
                                    alt = alt.with_profile(p);
                                }
                                Some(alt)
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
                                allow_paid_monid: payload.allow_paid_monid.unwrap_or(false)
                                    && effective_allow_paid,
                                max_monid_usd: payload.max_monid_usd.unwrap_or(0.05),
                                groups: req_groups,
                                tenant_taint: caller.tenant_taint.clone(),
                                allow_paid_providers: effective_allow_paid,
                                allowed_groups: caller_allowed_groups,
                                incoming_hop,
                                max_cost_usd: payload.max_cost_usd,
                                caller_id: Some(caller.id.clone()),
                                ..Default::default()
                            }
                            .with_depth(payload.deep, payload.max_hops);
                            let direct = path == "/v1/query-direct-v1";
                            if direct != eng_ref.direct_scope()
                                || (direct && !crate::remote::direct_protocol())
                            {
                                (403, "Forbidden", json!({"error":"direct_protocol_required"}))
                            } else {
                                match Box::pin(eng_ref.run_query(opts)).await {
                                    Err(e)
                                        if e.downcast_ref::<crate::decision::DirectDenied>()
                                            .is_some_and(|e| e.0 == 429)
                                            && direct =>
                                    {
                                        (429, "Too Many Requests", json!({"error":"direct_rate_limited"}))
                                    }
                                    Err(e) if e.is::<crate::decision::DirectDenied>() => {
                                        (403, "Forbidden", json!({"error":"direct_access_denied"}))
                                    }
                                    Ok(resp) => {
                                        (200, "OK", serde_json::to_value(&resp).unwrap_or_default())
                                    }
                                    Err(e) => {
                                        if let Some(ce) = e.downcast_ref::<CaptchaRequiredError>() {
                                            let mut val = ce.to_error_json();
                                            redact_json_strings(state.engine.secrets(), &mut val)
                                                .await;
                                            (422, "Unprocessable Entity", val)
                                        } else {
                                            let msg = e.to_string();
                                            if msg.contains("opencli:weixin refused")
                                                || msg.contains("disabled by profile disabled_sources")
                                            {
                                                (
                                                    403,
                                                    "Forbidden",
                                                    error_json_redacted(state.engine.secrets(), msg)
                                                        .await,
                                                )
                                            } else {
                                                let r1 = eng_ref.secrets().redact(&msg).await;
                                                (
                                                    500,
                                                    "Internal Server Error",
                                                    error_json_redacted(state.engine.secrets(), r1)
                                                        .await,
                                                )
                                            }
                                        }
                                    }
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
                }
            }
        }
        _ => (404, "Not Found", json!({"error": "endpoint not found"})),
    };

    let protected=crate::access::current().is_some();
    let response=audit.respond_with_headers(&mut stream,status,reason,&body_val,&extra_headers);
    if protected {
        tokio::time::timeout(Duration::from_millis(2500),response).await??;
    }else{response.await?;}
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
            if matches!(key.as_str(),"authorization"|"x-wrr-delegation") && headers.contains_key(&key){return Err(anyhow!("duplicate authorization"));}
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
        self.respond_with_headers(stream, status, reason, payload, &[])
            .await
    }

    async fn respond_with_headers(
        &self,
        stream: &mut TcpStream,
        status: u16,
        reason: &str,
        payload: &Value,
        extra_headers: &[(String, String)],
    ) -> Result<()> {
        eprintln!("{}", json!({"timestamp": crate::types::now_rfc3339(), "route": self.route,
            "source": self.source, "status": status, "elapsed_ms": self.started.elapsed().as_millis()}));
        let body = serde_json::to_vec(payload)?;
        let mut header = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            status,
            reason,
            body.len()
        );
        for (k, v) in extra_headers {
            if !k.contains('\r') && !k.contains('\n') && !v.contains('\r') && !v.contains('\n') {
                header.push_str(&format!("{}: {}\r\n", k, v));
            }
        }
        header.push_str("Connection: close\r\n\r\n");
        for mut bytes in [header.as_bytes(), body.as_slice()] {
            while !bytes.is_empty() {
                stream.writable().await?;
                let result = {
                    let _gate = crate::access::output()?;
                    stream.try_write(&bytes[..bytes.len().min(16384)])
                };
                match result {
                    Ok(0) => return Err(anyhow!("connection_closed")),
                    Ok(n) => bytes = &bytes[n..],
                    Err(e) if e.kind()==std::io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        stream.flush().await?;
        Ok(())
    }
}
