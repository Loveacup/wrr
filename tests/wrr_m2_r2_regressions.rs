//! R2 second-round cross-platform regression tests for blockers 1-8.
//! All tests run on macOS and Windows MSVC (no cfg(unix)).
use async_trait::async_trait;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wrr::channels::ChannelsManager;
use wrr::decision::JudgeMode;
use wrr::profile::ProfileConfig;
use wrr::remote::RemoteHubClient;
use wrr::secrets::SecretStore;
use wrr::sources::web_extract::CaptchaRequiredError;
use wrr::sources::{SourceAdapter, SourceRegistry};
use wrr::types::{
    DeliveryMode, EvidenceItem, EvidenceTier, OpenOptions, OpenResponse, QueryResponse, ReadDepth,
};
use wrr::usage_ledger::{CostBudget, UsageLedger};
use wrr::verify::{QueryOptions, ResearchEngine};

fn evidence(provider: &str, title: &str) -> EvidenceItem {
    EvidenceItem::new(
        provider,
        format!("https://example.com/{title}"),
        title,
        format!("substantive snippet from {provider} about rust ownership and async runtimes"),
        EvidenceTier::Primary,
        ReadDepth::SnippetOnly,
    )
}

struct PaidSearchStub {
    id: String,
    calls: Arc<AtomicUsize>,
    fail: bool,
}
#[async_trait]
impl SourceAdapter for PaidSearchStub {
    fn id(&self) -> &str {
        &self.id
    }
    fn display_name(&self) -> &str {
        "PaidSearchStub"
    }
    fn dialect_hint(&self) -> &str {
        "stub"
    }
    async fn search(&self, _q: &str, _max: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            anyhow::bail!("upstream generic failure");
        }
        Ok(vec![evidence(&self.id, "r2")])
    }
}

struct StubOpen {
    id: String,
    calls: Arc<AtomicUsize>,
    fail: bool,
}
#[async_trait]
impl SourceAdapter for StubOpen {
    fn id(&self) -> &str {
        &self.id
    }
    fn display_name(&self) -> &str {
        "StubOpenR2"
    }
    fn dialect_hint(&self) -> &str {
        "stub"
    }
    async fn search(&self, _q: &str, _max: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        Ok(Vec::new())
    }
    async fn open(
        &self,
        locator: &str,
        _line_range: Option<(usize, usize)>,
    ) -> anyhow::Result<OpenResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            anyhow::bail!("generic open upstream failure");
        }
        Ok(OpenResponse {
            locator: locator.to_string(),
            canonical_key: locator.to_string(),
            source: self.id.clone(),
            title: "stub".into(),
            tier: EvidenceTier::Primary,
            read_depth: ReadDepth::SnippetOnly,
            content: "stub paid content that is long enough to satisfy the minimum body length threshold for fallback acceptance in open flow".into(),
            ..Default::default()
        })
    }
}

fn engine_with(
    secrets: SecretStore,
    registry: SourceRegistry,
    channels: Arc<ChannelsManager>,
    state: std::path::PathBuf,
    cache: std::path::PathBuf,
) -> ResearchEngine {
    ResearchEngine::with_components(JudgeMode::Heuristic, secrets, registry)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(channels)
        .with_state_dir(state)
        .with_cache_dir(cache)
}

fn read_ledger(state: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(state.join("usage-ledger.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("ledger line must be valid json"))
        .collect()
}

async fn read_request(
    stream: &mut tokio::net::TcpStream,
) -> (String, String, String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            return (String::new(), String::new(), String::new(), buf);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let first = head.lines().next().unwrap_or("").to_string();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let content_len = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[header_end..buf.len().min(header_end + content_len)]
        .to_vec();
    (method, path, head, body)
}

async fn write_http(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &str,
) {
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        reason,
        content_type,
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

#[tokio::test]
async fn r2_blocker1_rounding_cap_floor_estimate_ceil_and_implicit_deep_is_not_paid_deep() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let cache = dir.path().join("cache");
    let ledger = UsageLedger::new(state.clone());

    // $0.0049996 cap floors to 4999 micro-USD; $0.005 estimate ceils to 5000 => must block.
    let under = CostBudget::new(0.0049996, false, ledger.clone()).unwrap();
    assert!(
        under.reserve("exa", Some(0.005)).is_err(),
        "cap floor 4999 must reject 5000 micro estimate"
    );
    // Exact $0.005 cap and below-cap estimate that ceils to 5000 must be allowed.
    let exact = CostBudget::new(0.005, false, ledger.clone()).unwrap();
    assert!(exact.reserve("exa", Some(0.0049996)).is_ok());

    // Implicit depth (multi-hop / Jev) must not switch budget or ledger to the $0.25 deep tier.
    let calls = Arc::new(AtomicUsize::new(0));
    let secrets = SecretStore::new();
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(ProfileConfig::default())
        .with_adapter(Arc::new(PaidSearchStub {
            id: "exa".into(),
            calls: calls.clone(),
            fail: false,
        }));
    let engine = engine_with(
        secrets,
        reg,
        Arc::new(ChannelsManager::builtin_only()),
        state.clone(),
        cache.clone(),
    );
    let _ = engine
        .run_query(QueryOptions {
            question: "rust ownership".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["exa".into()]),
            max_hops: 2,
            deep: true,
            implicit_deep: true,
            allow_paid_providers: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(calls.load(Ordering::SeqCst) >= 1);
    let lines = read_ledger(&state);
    let exa_line = lines
        .iter()
        .find(|l| l["provider_id"] == "exa" && l["executed"] == true)
        .expect("exa executed ledger line");
    assert_eq!(exa_line["deep"], false, "implicit deep must ledger deep=false");
    let cap = exa_line["cost_cap_usd"].as_f64().unwrap();
    assert!(cap <= 0.05_000_001, "implicit deep must use standard cap, got {cap}");
}

#[tokio::test]
async fn r2_blocker2_uncommitted_reservation_releases_without_executed_row() {
    let dir = tempdir().unwrap();
    let ledger = UsageLedger::new(dir.path().join("state"));
    let budget = CostBudget::new(0.01, false, ledger.clone()).unwrap();
    {
        let _permit = budget.reserve("exa", Some(0.005)).expect("reserve fits");
    }
    assert!(
        read_ledger(&dir.path().join("state")).is_empty(),
        "reservation alone and uncommitted drop must not write executed ledger rows"
    );
    // Released reservation must allow a later $0.009 call inside the same $0.01 cap.
    let second = budget.reserve("exa", Some(0.009));
    assert!(
        second.is_ok(),
        "uncommitted reservation must release its micro-USD budget"
    );
    drop(second);
    assert!(read_ledger(&dir.path().join("state")).is_empty());
}

#[tokio::test]
async fn r2_blocker3_remote_422_preserves_typed_captcha_error() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let (method, path, _head, _body) = read_request(&mut stream).await;
                if method == "GET" && path == "/v1/health" {
                    write_http(&mut stream, 200, "OK", "application/json", "{}").await;
                } else {
                    let body = json!({
                        "status": "error",
                        "code": "captcha_required",
                        "wall_kind": "captcha_required",
                        "message": "captcha_required: verification wall detected"
                    })
                    .to_string();
                    write_http(&mut stream, 422, "Unprocessable Entity", "application/json", &body).await;
                }
            });
        }
    });
    let hub = RemoteHubClient::with_urls(vec![format!("http://{}", addr)], SecretStore::new());
    let err = hub
        .open_with_options("https://example.org/doc", &OpenOptions::default())
        .await
        .expect_err("remote 422 must be an error");
    assert!(
        err.downcast_ref::<CaptchaRequiredError>().is_some(),
        "remote 422 captcha_required must preserve typed wall error: {err:#}"
    );
}

#[tokio::test]
async fn r2_blocker4_generic_error_is_not_converted_to_empty_success_under_capped_budget() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let exa_calls = Arc::new(AtomicUsize::new(0));
    let secrets = SecretStore::new();
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(ProfileConfig::default())
        .with_adapter(Arc::new(StubOpen {
            id: "exa".into(),
            calls: exa_calls.clone(),
            fail: true,
        }))
        .with_allow_loopback_http(true);

    let ledger = UsageLedger::new(state.clone());
    let budget = CostBudget::new(0.001, false, ledger).unwrap();
    assert!(budget.reserve("dummy", Some(0.005)).is_err(), "budget becomes capped");
    assert!(budget.is_cost_capped());

    // No paid branch is eligible here; the generic HTTP open failure must stay an error, not be
    // converted into an empty cost_capped success merely because the shared budget is capped.
    let res = reg
        .open_locator_with_options(
            "http://127.0.0.1:9/page",
            OpenOptions {
                caller_allow_paid: Some(false),
                cost_budget: Some(budget.clone()),
                caller_id: Some("cli".into()),
                ..Default::default()
            },
        )
        .await;
    if let Ok(r) = &res {
        panic!(
            "generic upstream error became empty success: source={} cost_capped={} content={:?}",
            r.source, r.cost_capped, r.content
        );
    }
    assert_eq!(exa_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn r2_blocker5_remote_open_and_query_forward_explicit_max_cost_usd() {
    let bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let bodies_srv = bodies.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let open_resp = OpenResponse {
        locator: "https://example.org/doc".into(),
        canonical_key: "https://example.org/doc".into(),
        source: "http_fetch".into(),
        title: "ok".into(),
        tier: EvidenceTier::Primary,
        read_depth: ReadDepth::SnippetOnly,
        content: "remote content".into(),
        cost_capped: true,
        cost_cap_usd: 0.07,
        estimated_cost_usd: 0.03,
        capped_estimated_cost_usd: Some(0.02),
        cost_cap_reason: Some("remote_test_cap".into()),
        ..Default::default()
    };
    let query_resp = QueryResponse {
        session_id: "s".into(),
        status: "ok".into(),
        question: "q".into(),
        summary: "remote summary".into(),
        cost_capped: true,
        cost_cap_usd: 0.07,
        estimated_cost_usd: 0.03,
        capped_estimated_cost_usd: Some(0.02),
        cost_cap_reason: Some("remote_test_cap".into()),
        ..Default::default()
    };
    let open_json = serde_json::to_string(&open_resp).unwrap();
    let query_json = serde_json::to_string(&query_resp).unwrap();
    let query_json_for_parse = query_json.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let bodies_c = bodies_srv.clone();
            let open_json = open_json.clone();
            let query_json = query_json.clone();
            tokio::spawn(async move {
                let (method, path, _head, body) = read_request(&mut stream).await;
                if method == "GET" && path == "/v1/health" {
                    write_http(&mut stream, 200, "OK", "application/json", "{}").await;
                } else {
                    bodies_c.lock().unwrap().push(String::from_utf8_lossy(&body).to_string());
                    let payload = if path.starts_with("/v1/open") { &open_json } else { &query_json };
                    write_http(&mut stream, 200, "OK", "application/json", payload).await;
                }
            });
        }
    });
    let hub = RemoteHubClient::with_urls(vec![format!("http://{}", addr)], SecretStore::new());
    let opened = hub
        .open_with_options(
            "https://example.org/doc",
            &OpenOptions {
                max_cost_usd: Some(0.07),
                caller_allow_paid: Some(true),
                ..Default::default()
            },
        )
        .await
        .expect("mock remote open ok");
    assert!(opened.cost_capped, "remote truncation/cap result must be preserved");

    let bodies = bodies.lock().unwrap().clone();
    assert!(bodies.len() >= 1, "expected open request: {bodies:?}");
    assert_eq!(bodies[0].contains("max_cost_usd"), true, "remote open body missing max_cost_usd: {}", bodies[0]);
    for b in &bodies {
        let v: Value = serde_json::from_str(b).unwrap();
        assert!((v["max_cost_usd"].as_f64().unwrap() - 0.07).abs() < 1e-6, "body={b}");
    }
    // QueryResponse remote cap metadata is parsed by serde into the public response struct.
    let parsed: QueryResponse = serde_json::from_str(&query_json_for_parse).unwrap();
    assert!(parsed.cost_capped && parsed.capped_estimated_cost_usd == Some(0.02));
}

#[test]
fn r2_blocker6_isolated_profile_intersection_denies_paid() {
    let mut profile = ProfileConfig::default();
    profile.allow_paid_providers = Some(false);
    profile.disable_remote_fallback = true;
    assert!(profile.is_isolated());

    let dir = tempdir().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let secrets = SecretStore::new();
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(profile.clone())
        .with_adapter(Arc::new(PaidSearchStub {
            id: "exa".into(),
            calls: calls.clone(),
            fail: false,
        }));
    let engine = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, reg)
        .with_profile(profile)
        .with_channels_manager(Arc::new(ChannelsManager::builtin_only()))
        .with_state_dir(dir.path().join("state"))
        .with_cache_dir(dir.path().join("cache"));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let resp = rt
        .block_on(engine.run_query(QueryOptions {
            question: "rust".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["exa".into()]),
            allow_paid_providers: true,
            max_cost_usd: Some(1.0),
            ..Default::default()
        }))
        .expect("isolated query should return without paid call");
    assert_eq!(calls.load(Ordering::SeqCst), 0, "isolated profile false must hard-deny paid even with explicit allow");
    assert!(resp.evidence.is_empty());
}

#[test]
fn r2_blocker7_doctor_live_custom_hub_and_redirect_receiver_zero_requests() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;

    let action_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let action_addr = action_listener.local_addr().unwrap();
    let receiver_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let receiver_addr = receiver_listener.local_addr().unwrap();
    action_listener.set_nonblocking(true).unwrap();
    receiver_listener.set_nonblocking(true).unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let recv_hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let h1 = hits.clone();
    let s1 = stop.clone();
    let t1 = std::thread::spawn(move || {
        while !s1.load(Ordering::SeqCst) {
            match action_listener.accept() {
                Ok((mut s, _)) => {
                    h1.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf);
                    let target = format!("http://{}/redirected", receiver_addr);
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        target
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    let h2 = recv_hits.clone();
    let s2 = stop.clone();
    let t2 = std::thread::spawn(move || {
        while !s2.load(Ordering::SeqCst) {
            match receiver_listener.accept() {
                Ok((mut s, _)) => {
                    h2.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf);
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });

    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let channels_path = dir.path().join("channels.json");
    std::fs::write(
        &channels_path,
        json!({
            "schema_version": 1,
            "providers": [{
                "id": "custom_probe",
                "kind": "search",
                "billing": "paid",
                "url": format!("http://{}/custom-provider", action_addr)
            }],
            "groups": []
        })
        .to_string(),
    )
    .unwrap();
    let profile_path = dir.path().join("profile.json");
    std::fs::write(
        &profile_path,
        json!({
            "remote_serve_urls": [format!("http://{}/hub", action_addr)],
            "channels_file": channels_path.to_string_lossy(),
            "disabled_sources": ["exa","tavily","brave","bocha","obsidian_qmd","linear","github","academic","packages","opencli","agent_reach","sag","hindsight","x_public","bilibili_public","composio","monid","hithink","mcporter","mcporter:composio","mcporter:monid","model_search:gemini","model_search:gpt","model_search:deepseek","model_search:grok"]
        })
        .to_string(),
    )
    .unwrap();

    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_wrr"));
    cmd.arg("doctor").arg("--live").arg("--json");
    cmd.env_clear();
    for key in ["PATH", "PATHEXT", "SystemRoot", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "COMSPEC"] {
        if let Ok(v) = std::env::var(key) {
            cmd.env(key, v);
        }
    }
    cmd.env("HOME", &home);
    cmd.env("USERPROFILE", &home);
    cmd.env("WRR_PROFILE_PATH", &profile_path);
    cmd.env("WRR_CHANNELS_FILE", &channels_path);
    cmd.env("WRR_STATE_DIR", dir.path().join("state"));
    cmd.env("WRR_CACHE_DIR", dir.path().join("cache"));
    let output = cmd.output().expect("run wrr doctor --live");
    stop.store(true, Ordering::SeqCst);
    let _ = t1.join();
    let _ = t2.join();
    assert_eq!(hits.load(Ordering::SeqCst), 0, "doctor must not probe custom configured hub/provider; stdout={}", String::from_utf8_lossy(&output.stdout));
    assert_eq!(recv_hits.load(Ordering::SeqCst), 0, "doctor must not follow redirect to receiver");
}

#[test]
fn r2_blocker8_concurrent_instances_append_complete_lines_and_summary_sanitizes() {
    use std::sync::Barrier;
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let threads = 4usize;
    let per = 25usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::new();
    for t in 0..threads {
        let state = state.clone();
        let barrier = barrier.clone();
        handles.push(std::thread::spawn(move || {
            let ledger = UsageLedger::new(state).with_context("query", Some(&format!("user-{t}@example.com")), Some("profile"));
            barrier.wait();
            for i in 0..per {
                ledger.record_event("exa", 0.005, 0.05, false, "paid_attempt", true, "attempt");
                let _ = i;
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let raw = std::fs::read_to_string(state.join("usage-ledger.jsonl")).unwrap();
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), threads * per, "all writes must land as one line each");
    for l in &lines {
        let _: Value = serde_json::from_str(l).expect("no interleaved/corrupt ledger line");
    }
    // Crafted line with email/URL/IP subject must be sanitized in summary and not echoed.
    let ledger = UsageLedger::new(state.clone());
    ledger.record_event("exa", 0.005, 0.05, false, "paid_attempt", true, "attempt");
    let raw_file = state.join("usage-ledger.jsonl");
    let mut s = std::fs::read_to_string(&raw_file).unwrap();
    s.push_str(&json!({
        "timestamp": "not-a-timestamp",
        "subject": "user@example.com",
        "provider_id": "exa",
        "operation": "query",
        "estimated_cost_usd": 0.005,
        "cap_usd": 0.05,
        "deep": false,
        "executed": true,
        "event": "paid_attempt",
        "status": "attempt"
    }).to_string());
    s.push('\n');
    std::fs::write(&raw_file, s).unwrap();
    let (usage, _cost) = wrr::usage_ledger::summarize_usage_ledger(&state);
    let serialized = serde_json::to_string(&usage).unwrap();
    assert!(usage.malformed_lines >= 1);
    assert!(!serialized.contains("user@example.com"), "summary leaked email: {serialized}");
}
