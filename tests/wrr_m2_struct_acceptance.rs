//! M2-Struct acceptance tests through real CLI/HTTP/engine entry points.
//! Self-contained and compilable against baseline 5fc95d1f for red/green comparison.
use async_trait::async_trait;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wrr::channels::ChannelsManager;
use wrr::decision::local_judge::LocalOpenAiJudge;
use wrr::decision::{DecisionRouter, JudgeMode};
use wrr::profile::ProfileConfig;
use wrr::provider::ProviderRuntime;
use wrr::remote::{RemoteHubClient, RemoteMode};
use wrr::secrets::SecretStore;
use wrr::serve::{serve_listener, ServeState};
use wrr::sources::{SourceAdapter, SourceRegistry};
use wrr::types::{
    DeliveryMode, EvidenceItem, EvidenceTier, HopTrace, OpenResponse, QueryResponse, ReadDepth,
};
use wrr::verify::{QueryOptions, ResearchEngine};

static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct EnvGuard {
    saved: Vec<(String, Option<std::ffi::OsString>)>,
}

impl EnvGuard {
    fn set(vars: &[(&str, &str)]) -> Self {
        let mut saved = Vec::new();
        for (k, v) in vars {
            saved.push(((*k).to_string(), std::env::var_os(k)));
            std::env::set_var(k, v);
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, v) in self.saved.drain(..) {
            match v {
                Some(val) => std::env::set_var(&k, val),
                None => std::env::remove_var(&k),
            }
        }
    }
}

type Handler = Arc<dyn Fn(&str, &str, &str) -> (u16, String) + Send + Sync>;

async fn spawn_server(handler: Handler) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let requests_srv = requests.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let handler = handler.clone();
            let requests_c = requests_srv.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = 0usize;
                loop {
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 { break; }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let first = head.lines().next().unwrap_or("");
                let method = first.split_whitespace().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("/");
                let len = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + len {
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 { break; }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = String::from_utf8_lossy(&buf[header_end.min(buf.len())..]).to_string();
                requests_c.lock().unwrap().push(format!("{method} {target}\n{body}"));
                let (status, payload) = handler(method, target, &head);
                let reason = match status {
                    200 => "OK",
                    422 => "Unprocessable Entity",
                    _ => "Status",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{}", addr), requests)
}

async fn spawn_thin_html_server() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut tmp = [0u8; 4096];
            let _ = stream.read(&mut tmp).await;
            let body = "<html><head><title>Thin</title></head><body><p>Short.</p></body></html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(), body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });
    format!("http://{}", addr)
}

fn ledger_events(state: &Path) -> Vec<Value> {
    std::fs::read_to_string(state.join("usage-ledger.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect()
}

fn executed_for(events: &[Value], provider: &str) -> usize {
    events
        .iter()
        .filter(|e| e.get("provider_id").and_then(Value::as_str) == Some(provider))
        .filter(|e| e.get("executed").and_then(Value::as_bool) == Some(true))
        .count()
}

fn executed_total(events: &[Value]) -> usize {
    events
        .iter()
        .filter(|e| e.get("executed").and_then(Value::as_bool) == Some(true))
        .count()
}

struct ThinExaStub {
    search_calls: Arc<AtomicUsize>,
    open_calls: Arc<AtomicUsize>,
}

struct ThinSearchStub {
    url: String,
    search_calls: Arc<AtomicUsize>,
}

#[async_trait]
impl SourceAdapter for ThinSearchStub {
    fn id(&self) -> &str { "http_fetch" }
    fn display_name(&self) -> &str { "ThinSearchStub" }
    fn dialect_hint(&self) -> &str { "web" }
    async fn search(&self, _query: &str, _max_results: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        self.search_calls.fetch_add(1, Ordering::SeqCst);
        Ok(vec![EvidenceItem::new(
            "http_fetch",
            &self.url,
            "Initial Search Result",
            "SEARCH_SNIPPET_PRESERVED",
            EvidenceTier::Primary,
            ReadDepth::SnippetOnly,
        )])
    }
    async fn open(&self, _locator: &str, _line_range: Option<(usize, usize)>) -> anyhow::Result<OpenResponse> {
        Err(anyhow::anyhow!("free search stub is not an opener"))
    }
}

#[async_trait]
impl SourceAdapter for ThinExaStub {
    fn id(&self) -> &str { "exa" }
    fn display_name(&self) -> &str { "ThinExaStub" }
    fn dialect_hint(&self) -> &str { "web" }
    async fn search(&self, _query: &str, _max_results: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        self.search_calls.fetch_add(1, Ordering::SeqCst);
        Err(anyhow::anyhow!("exa search must not be invoked; only paid auto-open"))
    }
    async fn open(
        &self,
        locator: &str,
        _line_range: Option<(usize, usize)>,
    ) -> anyhow::Result<OpenResponse> {
        self.open_calls.fetch_add(1, Ordering::SeqCst);
        let content = format!(
            "FINAL_EXA_OPENED_CONTENT {}",
            "substantive opened data ".repeat(20)
        );
        Ok(OpenResponse {
            locator: locator.to_string(),
            canonical_key: locator.to_string(),
            source: "exa".into(),
            title: "Opened Exa Article".into(),
            tier: EvidenceTier::Primary,
            read_depth: ReadDepth::FullText,
            line_range: Some((1, 2)),
            total_lines: 2,
            content,
            observed_at: "2026-12-25T00:00:00Z".into(),
            ..Default::default()
        })
    }
}

fn write_auto_open_channels(dir: &Path) -> PathBuf {
    let path = dir.join("auto-open-channels.json");
    std::fs::write(
        &path,
        json!({
            "schema_version": 1,
            "replace_defaults": true,
            "default_paid_locked": false,
            "providers": [
                {"id": "http_fetch", "kind": "web", "billing": "free"},
                {"id": "exa", "kind": "search", "billing": "paid"}
            ],
            "groups": []
        })
        .to_string(),
    )
    .unwrap();
    path
}

async fn auto_open_engine(
    dir: &Path,
    channels: &Path,
    search_calls: Arc<AtomicUsize>,
    open_calls: Arc<AtomicUsize>,
) -> ResearchEngine {
    let thin_url = spawn_thin_html_server().await;
    let secrets = SecretStore::new();
    let registry = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(ProfileConfig::default())
        .with_allow_loopback_http(true)
        .with_adapter(Arc::new(ThinSearchStub {
            url: thin_url.clone(),
            search_calls,
        }))
        .with_adapter(Arc::new(ThinExaStub {
            search_calls: Arc::new(AtomicUsize::new(0)),
            open_calls,
        }));
    ResearchEngine::with_components(JudgeMode::Heuristic, secrets, registry)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(Arc::new(ChannelsManager::from_path(Some(channels.to_path_buf()))))
        .with_state_dir(dir.join("state"))
        .with_cache_dir(dir.join("cache"))
}

fn query_auto_open(cap: f64) -> QueryOptions {
    QueryOptions {
        question: "rust ownership auto open".into(),
        judge_mode: JudgeMode::Heuristic,
        delivery_mode: DeliveryMode::Fast,
        explicit_sources: Some(vec!["http_fetch".into()]),
        max_hops: 1,
        allow_paid_providers: true,
        max_cost_usd: Some(cap),
        ..Default::default()
    }
}

fn assert_auto_open_surfaces(resp: &QueryResponse, state: &Path, expected_status: &str) {
    assert_eq!(resp.status, expected_status);
    assert!(!resp.cost_capped);
    assert!(resp.evidence.iter().any(|e| e.title == "Opened Exa Article"
        || e.excerpt.as_deref().unwrap_or("").contains("FINAL_EXA_OPENED_CONTENT")));
    assert!(resp.sources_used.iter().any(|s| s == "exa"), "sources={:?}", resp.sources_used);
    assert!(resp.sources_used.iter().any(|s| s == "http_fetch"), "sources={:?}", resp.sources_used);
    assert_eq!(resp.sources_used.len(), 2, "sources={:?}", resp.sources_used);
    assert_eq!(resp.hop_trace.first().map(|h| h.attempts), Some(3));
    let events = ledger_events(state);
    assert_eq!(executed_total(&events), 3, "events={events:?}");
    assert_eq!(executed_for(&events, "exa"), 1, "events={events:?}");
    assert_eq!(executed_for(&events, "http_fetch"), 2, "events={events:?}");
}

#[tokio::test]
async fn struct_paid_auto_open_ok_finalizes_sources_attempts_and_ledger() {
    let dir = tempdir().unwrap();
    let channels = write_auto_open_channels(dir.path());
    let search = Arc::new(AtomicUsize::new(0));
    let open = Arc::new(AtomicUsize::new(0));
    let engine = auto_open_engine(dir.path(), &channels, search.clone(), open.clone()).await;
    let resp = engine.run_query(query_auto_open(0.05)).await.unwrap();
    assert_eq!(search.load(Ordering::SeqCst), 1);
    assert_eq!(open.load(Ordering::SeqCst), 1);
    assert_auto_open_surfaces(&resp, &dir.path().join("state"), "ok");
}

async fn spawn_judge_server() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32768];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let content = if req.contains("research depth controller") {
                    r#"{"should_continue":false,"sufficient":false,"sufficiency":0.32,"answerable":0.4,"next_queries":[],"next_sources":[],"open_gaps":[],"checkpoint":{"type":"scope_fork","question":"Pick target","options":["A","B"],"rationale":"scope fork requested"},"rationale":"scope fork after auto-open"}"#
                } else if req.contains("evidence reranker") {
                    r#"{"scores":{},"dropped_injection_ids":[],"answerable":0.7}"#
                } else if req.contains("fact-verification judge") {
                    r#"{"supported":true,"contradicted":false,"confidence":0.8,"rationale":"ok"}"#
                } else if req.contains("multi-source QueryPlanner") {
                    r#"{"queries":{"exa":["rust ownership auto open"]}}"#
                } else if req.contains("Extract up to 3 core factual claims") || req.contains("Extract up to 3 factual claims") {
                    r#"{"claims":["rust ownership"],"leads":[],"gaps":[]}"#
                } else {
                    r#"{"selected_sources":["exa"],"rationale":"local mock"}"#
                };
                let body = json!({"choices": [{"message": {"content": content}}]}).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(), body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    format!("http://{}", addr)
}

#[tokio::test]
async fn struct_paid_auto_open_checkpoint_finalizes_sources_attempts_and_ledger() {
    let dir = tempdir().unwrap();
    let channels = write_auto_open_channels(dir.path());
    let thin_url = spawn_thin_html_server().await;
    let search = Arc::new(AtomicUsize::new(0));
    let open = Arc::new(AtomicUsize::new(0));
    let secrets = SecretStore::new();
    let registry = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(ProfileConfig::default())
        .with_allow_loopback_http(true)
        .with_adapter(Arc::new(ThinSearchStub {
            url: thin_url.clone(),
            search_calls: search.clone(),
        }))
        .with_adapter(Arc::new(ThinExaStub {
            search_calls: Arc::new(AtomicUsize::new(0)),
            open_calls: open.clone(),
        }));
    let judge_base = spawn_judge_server().await;
    let mut router = DecisionRouter::new(JudgeMode::Local, secrets.clone());
    let judge = Arc::new(LocalOpenAiJudge::with_endpoint(
        judge_base,
        "mock-judge",
        Some("mock-key".into()),
        secrets.clone(),
    ));
    router.local = judge.clone();
    router.planner = judge;
    let engine = ResearchEngine::with_components(JudgeMode::Local, secrets, registry)
        .with_router(router)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(Arc::new(ChannelsManager::from_path(Some(channels))))
        .with_state_dir(dir.path().join("state"))
        .with_cache_dir(dir.path().join("cache"));
    let resp = engine
        .run_query(QueryOptions {
            question: "rust ownership auto open".into(),
            judge_mode: JudgeMode::Local,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["http_fetch".into()]),
            max_hops: 1,
            allow_paid_providers: true,
            max_cost_usd: Some(0.05),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(search.load(Ordering::SeqCst), 1);
    assert_eq!(open.load(Ordering::SeqCst), 1);
    assert_eq!(resp.status, "checkpoint");
    assert!(resp.checkpoint.is_some(), "checkpoint missing");
    assert_eq!(resp.hops_executed, 1);
    assert_auto_open_surfaces(&resp, &dir.path().join("state"), "checkpoint");
}

#[tokio::test]
async fn struct_paid_auto_open_cost_capped_finalizes_sources_attempts_and_ledger() {
    let dir = tempdir().unwrap();
    let channels = write_auto_open_channels(dir.path());
    let search = Arc::new(AtomicUsize::new(0));
    let open = Arc::new(AtomicUsize::new(0));
    let engine = auto_open_engine(dir.path(), &channels, search.clone(), open.clone()).await;
    let resp = engine.run_query(query_auto_open(0.001)).await.unwrap();
    assert_eq!(search.load(Ordering::SeqCst), 1);
    assert_eq!(open.load(Ordering::SeqCst), 0, "cap-blocked auto-open must not invoke exa open");
    assert!(resp.cost_capped, "expected cost_capped exit, sources={:?}", resp.sources_used);
    assert!(resp.evidence.iter().any(|e| e.title == "Initial Search Result"
        || e.excerpt.as_deref().unwrap_or("").contains("SEARCH_SNIPPET_PRESERVED")),
        "search data must survive cost-capped auto-open: {:?}", resp.evidence);
    assert_eq!(resp.sources_used, vec!["http_fetch".to_string()], "cap-blocked paid open must not add source");
    assert_eq!(resp.hop_trace.first().map(|h| h.attempts), Some(2));
    let events = ledger_events(&dir.path().join("state"));
    assert_eq!(executed_total(&events), 2, "events={events:?}");
    assert_eq!(executed_for(&events, "exa"), 0, "events={events:?}");
    assert_eq!(executed_for(&events, "http_fetch"), 2, "events={events:?}");
    assert!(events.iter().any(|e| e.get("executed").and_then(Value::as_bool) == Some(false)
        && e.get("provider_id").and_then(Value::as_str) == Some("exa")
        && e.get("status").and_then(Value::as_str).map(|s| s.contains("cost_capped")).unwrap_or(false)),
        "cap-skipped open must append non-executed cost_capped line: {events:?}");
}

#[tokio::test]
async fn struct_remote_paid_free_merge_run_query_sources_attempts_ledger() {
    let mut remote_resp = QueryResponse::default();
    remote_resp.session_id = "remote-merge".into();
    remote_resp.question = "remote merge".into();
    remote_resp.judge_mode = "heuristic".into();
    remote_resp.delivery_mode = "fast".into();
    remote_resp.status = "ok".into();
    remote_resp.sources_used = vec!["composio:reddit".into(), "exa".into()];
    remote_resp.estimated_cost_usd = 0.005;
    remote_resp.evidence = vec![
        EvidenceItem::new(
            "composio:reddit",
            "https://reddit.example/r",
            "Remote Free Reddit",
            "free remote evidence body",
            EvidenceTier::Primary,
            ReadDepth::FullText,
        ),
        EvidenceItem::new(
            "exa",
            "https://exa.example/a",
            "Remote Paid Exa",
            "paid remote evidence body",
            EvidenceTier::Primary,
            ReadDepth::FullText,
        ),
    ];
    remote_resp.hop_trace = vec![HopTrace {
        hop: 1,
        judge_backend: "heuristic".into(),
        planner_backend: "heuristic".into(),
        selected_sources: vec!["composio:reddit".into()],
        dialect_queries: Default::default(),
        raw_candidates: 2,
        scout_leads_extracted: 0,
        primary_fetches: 2,
        new_primary_families: 2,
        total_primary_families: 2,
        open_gaps_remaining: 0,
        decision: "stop".into(),
        reason: "ok".into(),
        latency_ms: 1,
        plan_ms: 0,
        fetch_ms: 1,
        judge_ms: 0,
        cost_usd: 0.005,
        attempts: 3,
        breaker_state: "closed".into(),
        actual_model: "unknown".into(),
        result_class: "observed".into(),
    }];
    let body = serde_json::to_string(&remote_resp).unwrap();
    let (base, requests) = spawn_server(Arc::new(move |method, target, _head| {
        if method == "GET" && target.starts_with("/v1/health") {
            (200, "{}".to_string())
        } else if method == "POST" && target.starts_with("/v1/query") {
            (200, body.clone())
        } else {
            (200, "{}".to_string())
        }
    }))
    .await;
    let dir = tempdir().unwrap();
    let secrets = SecretStore::new();
    let hub = RemoteHubClient::configured(
        secrets.clone(),
        RemoteMode::PreferRemote,
        Some(base.as_str()),
    )
    .unwrap();
    let registry = SourceRegistry::with_remote_hub(secrets.clone(), HashMap::new(), hub);
    let engine = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, registry)
        .with_state_dir(dir.path().join("state"))
        .with_cache_dir(dir.path().join("cache"));
    let resp = engine
        .run_query(QueryOptions {
            question: "remote merge".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["composio:reddit".into()]),
            max_hops: 1,
            allow_paid_providers: true,
            max_cost_usd: Some(0.05),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(requests.lock().unwrap().iter().any(|r| r.starts_with("POST /v1/query")),
        "engine must call remote hub: {:?}", requests.lock().unwrap());
    for expected in ["composio:reddit", "exa"] {
        assert!(resp.sources_used.iter().any(|s| s == expected),
            "missing remote evidence source {expected}: {:?}", resp.sources_used);
    }
    assert_eq!(resp.evidence.len(), 1, "mapped remote evidence: {:?}", resp.evidence);
    assert!(resp.evidence.iter().all(|e| e.source == "composio:reddit"),
        "remote mapper binds returned evidence to requested source: {:?}", resp.evidence);
    assert!(resp.evidence.iter().any(|e| e.metadata.get("via_remote_hub").and_then(Value::as_bool) == Some(true)),
        "remote marker missing: {:?}", resp.evidence);
    assert_eq!(resp.sources_used.len(), 2, "sources={:?}", resp.sources_used);
    assert_eq!(resp.hop_trace.first().map(|h| h.attempts), Some(3));
    assert!((resp.hop_trace.first().map(|h| h.cost_usd).unwrap_or(0.0) - 0.005).abs() < 1e-9);
    let events = ledger_events(&dir.path().join("state"));
    assert_eq!(executed_total(&events), 3, "events={events:?}");
    assert_eq!(executed_for(&events, "composio:reddit"), 1, "events={events:?}");
    assert_eq!(executed_for(&events, "exa"), 2, "events={events:?}");
}

struct EmptyStub {
    id: String,
}

#[async_trait]
impl SourceAdapter for EmptyStub {
    fn id(&self) -> &str { &self.id }
    fn display_name(&self) -> &str { "EmptyStub" }
    fn dialect_hint(&self) -> &str { "stub" }
    async fn search(&self, _query: &str, _max_results: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        Ok(Vec::new())
    }
}

struct FailingFreeStub {
    id: String,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl SourceAdapter for FailingFreeStub {
    fn id(&self) -> &str { &self.id }
    fn display_name(&self) -> &str { "FailingFreeStub" }
    fn dialect_hint(&self) -> &str { "stub" }
    async fn search(&self, _query: &str, _max_results: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(anyhow::anyhow!("free social exhausted"))
    }
}

fn quote_sh(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn write_mcporter_program(dir: &Path, stdout: &str, stderr: &str, exit_code: i32) -> PathBuf {
    let out_path = dir.join("out.txt");
    let err_path = dir.join("err.txt");
    std::fs::write(&out_path, stdout).unwrap();
    std::fs::write(&err_path, stderr).unwrap();
    #[cfg(not(windows))]
    {
        let _ = (&out_path, &err_path);
        let script = format!(
            "#!/bin/sh\nprintf '%s' {} \nprintf '%s' {} >&2\nexit {}\n",
            quote_sh(stdout),
            quote_sh(stderr),
            exit_code
        );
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
            "@echo off\r\ntype \"{}\"\r\ntype \"{}\" 1>&2\r\nexit /b {}\r\n",
            out_path.to_string_lossy(),
            err_path.to_string_lossy(),
            exit_code
        );
        let path = dir.join("mcporter.cmd");
        std::fs::write(&path, script).unwrap();
        path
    }
}

fn write_broken_mcporter(dir: &Path) -> PathBuf {
    #[cfg(not(windows))]
    {
        let path = dir.join("mcporter");
        std::fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        path
    }
    #[cfg(windows)]
    {
        let path = dir.join("mcporter.exe");
        std::fs::write(&path, b"not-a-valid-pe-image").unwrap();
        path
    }
}

fn write_reddit_catalog(dir: &Path) -> PathBuf {
    let path = dir.join("catalog.json");
    std::fs::write(
        &path,
        json!({"mcpServers": {"tikhub-reddit": {}, "tikhub-youtube": {}, "context7": {}}}).to_string(),
    )
    .unwrap();
    path
}

struct InternalPaidExaStub {
    open_calls: Arc<AtomicUsize>,
}

#[async_trait]
impl SourceAdapter for InternalPaidExaStub {
    fn id(&self) -> &str { "exa" }
    fn display_name(&self) -> &str { "InternalPaidExaStub" }
    fn dialect_hint(&self) -> &str { "web" }
    fn reserves_paid_attempts_internally(&self) -> bool { true }
    async fn search(&self, _query: &str, _max_results: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        Err(anyhow::anyhow!("exa search must not be invoked; only internal paid auto-open"))
    }
    async fn open(
        &self,
        locator: &str,
        _line_range: Option<(usize, usize)>,
    ) -> anyhow::Result<OpenResponse> {
        self.open_calls.fetch_add(1, Ordering::SeqCst);
        let permit = wrr::usage_ledger::reserve_current_paid_call("exa", None)?;
        if let Some(permit) = permit {
            permit.commit();
        }
        let content = format!(
            "FINAL_EXA_OPENED_CONTENT {} ",
            "substantive internal paid data ".repeat(20)
        );
        Ok(OpenResponse {
            locator: locator.to_string(),
            canonical_key: locator.to_string(),
            source: "exa".into(),
            title: "Opened Exa Article".into(),
            tier: EvidenceTier::Primary,
            read_depth: ReadDepth::FullText,
            line_range: Some((1, 2)),
            total_lines: 2,
            content,
            observed_at: "2026-12-25T00:00:00Z".into(),
            ..Default::default()
        })
    }
}

async fn auto_open_engine_internal_exa(
    dir: &Path,
    channels: &Path,
    open_calls: Arc<AtomicUsize>,
) -> ResearchEngine {
    let thin_url = spawn_thin_html_server().await;
    let secrets = SecretStore::new();
    let registry = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(ProfileConfig::default())
        .with_allow_loopback_http(true)
        .with_adapter(Arc::new(ThinSearchStub {
            url: thin_url.clone(),
            search_calls: Arc::new(AtomicUsize::new(0)),
        }))
        .with_adapter(Arc::new(InternalPaidExaStub { open_calls }));
    ResearchEngine::with_components(JudgeMode::Heuristic, secrets, registry)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(Arc::new(ChannelsManager::from_path(Some(channels.to_path_buf()))))
        .with_state_dir(dir.join("state"))
        .with_cache_dir(dir.join("cache"))
}

#[tokio::test]
async fn struct_internal_paid_exa_auto_open_counts_three_attempts_three_rows_and_one_paid_exa() {
    let dir = tempdir().unwrap();
    let channels = write_auto_open_channels(dir.path());
    let open = Arc::new(AtomicUsize::new(0));
    let engine = auto_open_engine_internal_exa(dir.path(), &channels, open.clone()).await;
    let resp = engine.run_query(query_auto_open(0.05)).await.unwrap();
    assert_eq!(open.load(Ordering::SeqCst), 1);
    assert_auto_open_surfaces(&resp, &dir.path().join("state"), "ok");
    let events = ledger_events(&dir.path().join("state"));
    let exa_paid: Vec<&Value> = events
        .iter()
        .filter(|e| e.get("provider_id").and_then(Value::as_str) == Some("exa"))
        .filter(|e| e.get("executed").and_then(Value::as_bool) == Some(true))
        .collect();
    assert_eq!(exa_paid.len(), 1, "exa must have exactly one paid/executed row: {events:?}");
    assert_eq!(exa_paid[0].get("event").and_then(Value::as_str), Some("paid_attempt"));
    let exa_cost: f64 = exa_paid
        .iter()
        .filter_map(|e| e.get("estimated_cost_usd").and_then(Value::as_f64))
        .sum();
    assert!(exa_cost > 0.0, "internal Exa commit must carry paid cost: {events:?}");
}

const TOP_SEVEN: [&str; 7] = [
    "brave",
    "tavily",
    "linkup",
    "bocha",
    "monid:tinyfish_search",
    "obsidian_qmd",
    "github",
];

fn seed_provider_latency(root: &Path, id: &str, latencies: Vec<u64>) {
    let cache = root.join("cache");
    std::fs::create_dir_all(&cache).unwrap();
    let mut runtime = ProviderRuntime::default();
    runtime.accounting.recent_latencies_ms = latencies;
    let map = HashMap::from([(id.to_string(), runtime)]);
    std::fs::write(
        cache.join("provider_runtime.json"),
        serde_json::to_vec(&map).unwrap(),
    )
    .unwrap();
}

fn build_auto_over8_engine(
    dir: &Path,
    free_calls: Arc<AtomicUsize>,
) -> ResearchEngine {
    let secrets = SecretStore::from_in_memory(HashMap::from([
        ("MONID_API_KEY".to_string(), "dummy-monid-placeholder".to_string()),
        ("BRAVE_API_KEY".to_string(), "dummy-brave-placeholder".to_string()),
        ("LINKUP_API_KEY".to_string(), "dummy-linkup-placeholder".to_string()),
        ("TAVILY_API_KEY".to_string(), "dummy-tavily-placeholder".to_string()),
        ("BOCHA_API_KEY".to_string(), "dummy-bocha-placeholder".to_string()),
    ]));
    seed_provider_latency(dir, "monid:reddit", vec![50]);
    let mut registry = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(ProfileConfig::default());
    for id in TOP_SEVEN {
        registry = registry.with_adapter(Arc::new(EmptyStub { id: id.to_string() }));
    }
    registry = registry.with_adapter(Arc::new(FailingFreeStub {
        id: "monid:reddit".into(),
        calls: free_calls,
    }));
    ResearchEngine::with_components(JudgeMode::Heuristic, secrets, registry)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(Arc::new(ChannelsManager::builtin_only()))
        .with_state_dir(dir.join("state"))
        .with_cache_dir(dir.join("cache"))
}

#[tokio::test]
async fn struct_auto_over8_ninth_paid_launch_failure_zero_paid_source_attempt() {
    let _lock = ENV_LOCK.lock().await;
    let dir = tempdir().unwrap();
    let catalog = write_reddit_catalog(dir.path());
    let broken = write_broken_mcporter(dir.path());
    let path = dir.path().to_string_lossy().to_string();
    let _env = EnvGuard::set(&[
        ("WRR_MCPORTER_CATALOG", catalog.to_str().unwrap()),
        ("PATH", &path),
    ]);
    assert!(broken.is_file());
    let free_calls = Arc::new(AtomicUsize::new(0));
    let engine = build_auto_over8_engine(dir.path(), free_calls.clone());
    let resp = engine
        .run_query(QueryOptions {
            question: "reddit rust".into(),
            judge_mode: JudgeMode::Heuristic,
            allow_paid_providers: true,
            delivery_mode: DeliveryMode::Fast,
            max_hops: 1,
            ..Default::default()
        })
        .await
        .expect("query must complete even when ninth paid launch fails");
    let selected = &resp.hop_trace[0].selected_sources;
    assert_eq!(selected.len(), 8, "selected={selected:?}");
    for id in TOP_SEVEN { assert!(selected.iter().any(|s| s == id), "selected={selected:?}"); }
    assert!(selected.iter().any(|s| s == "monid:reddit"), "selected={selected:?}");
    assert!(!selected.iter().any(|s| s == "tikhub-reddit"), "paid ninth must be outside selected window: {selected:?}");
    assert_eq!(resp.sources_used.len(), 8, "sources={:?}", resp.sources_used);
    assert!(!resp.sources_used.iter().any(|s| s == "tikhub-reddit"), "sources={:?}", resp.sources_used);
    assert_eq!(resp.hop_trace[0].attempts, 8, "paid launch failure must add 0 attempts");
    assert!(
        resp.source_errors.contains_key("tikhub-reddit"),
        "ninth paid source must fail at actual launch attempt: {:?}",
        resp.source_errors
    );
    assert_eq!(free_calls.load(Ordering::SeqCst), 1);
    let events = ledger_events(&dir.path().join("state"));
    assert_eq!(executed_for(&events, "tikhub-reddit"), 0, "events={events:?}");
    assert_eq!(executed_total(&events), 8, "events={events:?}");
}

#[tokio::test]
async fn struct_auto_over8_ninth_paid_commit_includes_source_attempt_and_ledger() {
    let _lock = ENV_LOCK.lock().await;
    let dir = tempdir().unwrap();
    let catalog = write_reddit_catalog(dir.path());
    let program = write_mcporter_program(
        dir.path(),
        r#"{"results":[{"title":"Rust Reddit Thread","url":"https://www.reddit.com/r/rust/comments/abc/test/","description":"substantive reddit result"}]}"#,
        "",
        0,
    );
    let bin = dir.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let dest = bin.join(program.file_name().unwrap());
    std::fs::copy(&program, &dest).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&dest).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&dest, perms).unwrap();
    }
    let path = bin.to_string_lossy().to_string();
    let _env = EnvGuard::set(&[
        ("WRR_MCPORTER_CATALOG", catalog.to_str().unwrap()),
        ("PATH", &path),
    ]);
    let free_calls = Arc::new(AtomicUsize::new(0));
    let engine = build_auto_over8_engine(dir.path(), free_calls.clone());
    let resp = engine
        .run_query(QueryOptions {
            question: "reddit rust".into(),
            judge_mode: JudgeMode::Heuristic,
            allow_paid_providers: true,
            delivery_mode: DeliveryMode::Fast,
            max_hops: 1,
            exclude_sources: vec!["__test_no_auto_open__".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let selected = &resp.hop_trace[0].selected_sources;
    assert_eq!(selected.len(), 8, "selected={selected:?}");
    assert!(!selected.iter().any(|s| s == "tikhub-reddit"), "selected={selected:?}");
    assert_eq!(free_calls.load(Ordering::SeqCst), 1);
    assert!(resp.sources_used.iter().any(|s| s == "tikhub-reddit"), "sources={:?}", resp.sources_used);
    assert_eq!(resp.sources_used.len(), 9, "sources={:?}", resp.sources_used);
    assert_eq!(resp.hop_trace[0].attempts, 9);
    let events = ledger_events(&dir.path().join("state"));
    assert_eq!(executed_for(&events, "tikhub-reddit"), 1, "events={events:?}");
    assert_eq!(executed_total(&events), 9, "events={events:?}");
    assert!(resp.evidence.iter().any(|e| e.source == "tikhub-reddit"),
        "paid evidence missing: {:?}", resp.evidence);
}

fn wrr_cli_output(
    dir: &Path,
    profile: &Path,
    channels: &Path,
    fake_bin: &Path,
    catalog: &Path,
    args: &[&str],
) -> std::process::Output {
    let _ = std::fs::create_dir_all(dir.join("state"));
    let _ = std::fs::create_dir_all(dir.join("cache"));
    let _ = std::fs::create_dir_all(dir.join("appdata"));
    let _ = std::fs::create_dir_all(dir.join("localappdata"));
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_wrr"));
    cmd.args(args);
    cmd.env_clear();
    cmd.env("PATH", fake_bin)
        .env("HOME", dir)
        .env("USERPROFILE", dir)
        .env("APPDATA", dir.join("appdata"))
        .env("LOCALAPPDATA", dir.join("localappdata"))
        .env("TEMP", dir)
        .env("TMP", dir)
        .env("WRR_PROFILE_PATH", profile)
        .env("WRR_CHANNELS_FILE", channels)
        .env("WRR_STATE_DIR", dir.join("state"))
        .env("WRR_CACHE_DIR", dir.join("cache"))
        .env("WRR_MCPORTER_CATALOG", catalog);
    #[cfg(windows)]
    {
        for key in ["SystemRoot", "WINDIR", "ComSpec", "COMSPEC", "PATHEXT"] {
            if let Ok(v) = std::env::var(key) {
                cmd.env(key, v);
            }
        }
    }
    cmd.output().expect("spawn wrr")
}

fn local_engine_with_channels(
    dir: &Path,
    profile: ProfileConfig,
    channels_path: &Path,
) -> ResearchEngine {
    let secrets = SecretStore::new();
    let registry = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(profile.clone());
    ResearchEngine::with_components(JudgeMode::Heuristic, secrets, registry)
        .with_profile(profile)
        .with_channels_manager(Arc::new(ChannelsManager::from_path(Some(
            channels_path.to_path_buf(),
        ))))
        .with_state_dir(dir.join("state"))
        .with_cache_dir(dir.join("cache"))
}

async fn spawn_inprocess_serve(engine: ResearchEngine) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(ServeState::with_engine(engine, None));
    let handle = tokio::spawn(async move {
        let _ = serve_listener(listener, state).await;
    });
    (addr, handle)
}

async fn http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let payload = body.map(|v| v.to_string()).unwrap_or_default();
    let raw = if payload.is_empty() {
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        )
    };
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw.as_bytes()).await.unwrap();
    let mut out = String::new();
    stream.read_to_string(&mut out).await.unwrap();
    let (head, rest) = out.split_once("\r\n\r\n").unwrap();
    let code: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let parsed: Value = serde_json::from_str(rest).unwrap_or_else(|_| json!({"raw": rest}));
    (code, parsed)
}

fn write_label_channels(dir: &Path, samples: &[&str]) -> PathBuf {
    let path = dir.join("status-labels.json");
    let providers: Vec<Value> = samples
        .iter()
        .map(|s| json!({"id": s, "kind": s, "billing": "free", "quota_group": s}))
        .collect();
    let groups: Vec<Value> = samples
        .iter()
        .enumerate()
        .map(|(i, s)| {
            json!({
                "id": format!("group/g{i}"),
                "name": s,
                "routing": "order",
                "members": [{"provider_id": s, "priority": 10}]
            })
        })
        .collect();
    std::fs::write(
        &path,
        json!({
            "schema_version": 1,
            "replace_defaults": true,
            "providers": providers,
            "groups": groups
        })
        .to_string(),
    )
    .unwrap();
    path
}

async fn status_cli_and_http(dir: &Path, channels: &Path) -> (Value, Value) {
    let profile_path = dir.join("profile.json");
    std::fs::write(&profile_path, "{}").unwrap();
    let empty_bin = dir.join("empty-bin");
    std::fs::create_dir_all(&empty_bin).unwrap();
    let catalog = dir.join("catalog.json");
    std::fs::write(&catalog, r#"{"mcpServers":{}}"#).unwrap();

    let cli = wrr_cli_output(
        dir,
        &profile_path,
        channels,
        &empty_bin,
        &catalog,
        &["status", "--view", "full", "--json"],
    );
    assert!(
        cli.status.success(),
        "status CLI failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cli.stdout),
        String::from_utf8_lossy(&cli.stderr)
    );
    let cli_val: Value = serde_json::from_slice(&cli.stdout).expect("status CLI json");

    let channels_str = channels.to_string_lossy().to_string();
    let profile_str = profile_path.to_string_lossy().to_string();
    let state_str = dir.join("http-state").to_string_lossy().to_string();
    let cache_str = dir.join("http-cache").to_string_lossy().to_string();
    let _env = EnvGuard::set(&[
        ("WRR_CHANNELS_FILE", &channels_str),
        ("WRR_PROFILE_PATH", &profile_str),
        ("WRR_STATE_DIR", &state_str),
        ("WRR_CACHE_DIR", &cache_str),
    ]);
    let engine = local_engine_with_channels(dir, ProfileConfig::default(), channels);
    let (addr, handle) = spawn_inprocess_serve(engine).await;
    let (code, http_val) = http_json(addr, "GET", "/v1/status?view=full", None).await;
    handle.abort();
    assert_eq!(code, 200, "HTTP full status failed: body={http_val}");
    (cli_val, http_val)
}

fn assert_labels_accepted(report: &Value, samples: &[&str]) {
    let providers = report["providers"].as_array().expect("providers array");
    let groups = report["groups"].as_array().expect("groups array");
    for sample in samples {
        let p = providers
            .iter()
            .find(|p| p["id"].as_str() == Some(*sample))
            .unwrap_or_else(|| panic!("missing accepted provider id {sample}: {providers:?}"));
        assert_eq!(p["kind"].as_str(), Some(*sample), "accepted kind mismatch {sample}");
        assert_eq!(p["quota_group"].as_str(), Some(*sample), "accepted quota_group mismatch {sample}");
        let g = groups
            .iter()
            .find(|g| g["name"].as_str() == Some(*sample))
            .unwrap_or_else(|| panic!("missing accepted group name {sample}: {groups:?}"));
        let members = g["members"].as_array().expect("group members");
        assert!(members.iter().any(|m| m["provider_id"].as_str() == Some(*sample)),
            "accepted member missing {sample}: {g:?}");
    }
    assert!(!report.to_string().contains("[redacted]"), "accepted labels must not be redacted: {report}");
}

fn assert_labels_redacted(report: &Value, samples: &[&str]) {
    let providers = report["providers"].as_array().expect("providers array");
    let groups = report["groups"].as_array().expect("groups array");
    assert_eq!(providers.len(), samples.len(), "provider count: {providers:?}");
    assert_eq!(groups.len(), samples.len(), "group count: {groups:?}");
    for p in providers {
        assert_eq!(p["id"].as_str(), Some("[redacted]"), "provider id not whole-redacted: {p:?}");
        assert_eq!(p["kind"].as_str(), Some("[redacted]"), "provider kind not whole-redacted: {p:?}");
        assert_eq!(p["quota_group"].as_str(), Some("[redacted]"), "provider quota_group not whole-redacted: {p:?}");
    }
    for g in groups {
        assert_eq!(g["name"].as_str(), Some("[redacted]"), "group name not whole-redacted: {g:?}");
        let members = g["members"].as_array().expect("group members");
        for m in members {
            assert_eq!(m["provider_id"].as_str(), Some("[redacted]"),
                "group member not whole-redacted: {m:?}");
        }
        if let Some(active) = g.get("active_primary").and_then(Value::as_str) {
            assert_eq!(active, "[redacted]", "active_primary not whole-redacted: {g:?}");
        }
    }
    let text = report.to_string();
    for sample in samples {
        assert!(!text.contains(sample), "raw rejected label leaked: {sample} in {text}");
    }
    assert!(!text.contains("[redacted-ip]"), "partial IP masking leaked: {text}");
}

const ACCEPTED_LABELS: [&str; 8] = [
    "group/web",
    "group/cn-social",
    "opencli:mdn",
    "composio:reddit",
    "tikhub-wechat",
    "monid:x",
    "obsidian_qmd",
    "model_search:gpt",
];

const REJECTED_IPV4_LABELS: [&str; 8] = [
    "10.0.0.1",
    "_10.0.0.1",
    "foo_192.168.1.5_bar",
    "2026.10.0.0.1",
    "v1.172.16.0.1.suffix",
    "v2.192.168.1.9",
    "foo_10.0.0.1_bar",
    "127.0.0.1",
];

const REJECTED_URL_PATH_LABELS: [&str; 5] = [
    "team_https://10.0.0.1:8080/secret/path",
    "team_http://internal.corp:8443/admin",
    "team:private",
    "https://10.0.0.1/x",
    "corp.local/secret",
];

#[tokio::test]
async fn struct_status_accepted_labels_all_samples_cli_and_http_full_exact() {
    let dir = tempdir().unwrap();
    let channels = write_label_channels(dir.path(), &ACCEPTED_LABELS);
    let (cli, http) = status_cli_and_http(dir.path(), &channels).await;
    for (entry, report) in [("CLI", &cli), ("HTTP", &http)] {
        assert_eq!(report["source"].as_str().is_some(), true, "{entry} report shape");
        assert_labels_accepted(report, &ACCEPTED_LABELS);
    }
}

#[tokio::test]
async fn struct_status_rejected_ipv4_all_samples_cli_and_http_full_redacted() {
    let dir = tempdir().unwrap();
    let channels = write_label_channels(dir.path(), &REJECTED_IPV4_LABELS);
    let (cli, http) = status_cli_and_http(dir.path(), &channels).await;
    for (entry, report) in [("CLI", &cli), ("HTTP", &http)] {
        assert_eq!(report["source"].as_str().is_some(), true, "{entry} report shape");
        assert_labels_redacted(report, &REJECTED_IPV4_LABELS);
    }
}

#[tokio::test]
async fn struct_status_rejected_url_path_all_samples_cli_and_http_full_redacted() {
    let dir = tempdir().unwrap();
    let channels = write_label_channels(dir.path(), &REJECTED_URL_PATH_LABELS);
    let (cli, http) = status_cli_and_http(dir.path(), &channels).await;
    for (entry, report) in [("CLI", &cli), ("HTTP", &http)] {
        assert_eq!(report["source"].as_str().is_some(), true, "{entry} report shape");
        assert_labels_redacted(report, &REJECTED_URL_PATH_LABELS);
    }
}
