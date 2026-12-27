//! M2 R2 targeted patch regression tests (items 1-7).
//! Every test is intended to run on both macOS and Windows MSVC with no hidden platform gates.
use async_trait::async_trait;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wrr::channels::{parse_and_validate_channels, ChannelsManager};
use wrr::decision::JudgeMode;
use wrr::profile::ProfileConfig;
use wrr::remote::{RemoteHubClient, RemoteQueryRequest};
use wrr::secrets::SecretStore;
use wrr::serve::{serve_listener, ServeState};
use wrr::sources::composio::{ComposioClient, ComposioRedditAdapter};
use wrr::sources::exa::ExaDirectAdapter;
use wrr::sources::mcporter::{run_mcporter_call, TikHubAdapter};
use wrr::sources::opencli::{AgentReachAdapter, OpenCliAdapter, OpenCliWeixinAdapter};
use wrr::sources::wave_a_apis::ValyuAdapter;
use wrr::sources::web_extract::CaptchaRequiredError;
use wrr::sources::{SourceAdapter, SourceRegistry};
use wrr::status::{build_status_report, StatusView};
use wrr::types::{
    DeliveryMode, EvidenceItem, HopTrace, OpenOptions, OpenResponse, QueryResponse,
};
use wrr::usage_ledger::{
    current_request_source_metrics, scope_request_source_metrics, with_request_budget, CostBudget,
    CostCapBlocked, UsageLedger,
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
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let first = head.lines().next().unwrap_or("").to_string();
                let method = first.split_whitespace().next().unwrap_or("").to_string();
                let target = first.split_whitespace().nth(1).unwrap_or("/").to_string();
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
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = String::from_utf8_lossy(&buf[header_end.min(buf.len())..]).to_string();
                requests_c
                    .lock()
                    .unwrap()
                    .push(format!("{method} {target}\n{head}\n{body}"));
                let (status, payload) = handler(&method, &target, &head);
                let reason = match status {
                    200 => "OK",
                    404 => "Not Found",
                    422 => "Unprocessable Entity",
                    429 => "Too Many Requests",
                    502 => "Bad Gateway",
                    _ => "Status",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (format!("http://{}", addr), requests)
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

fn write_mcporter_broken_program(dir: &Path) -> PathBuf {
    #[cfg(not(windows))]
    {
        // Non-executable script: exists as a file, but Command::spawn fails with EACCES.
        let path = dir.join("mcporter");
        std::fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        path
    }
    #[cfg(windows)]
    {
        // Invalid PE executable: exists as a file, but CreateProcess fails.
        let path = dir.join("mcporter.exe");
        std::fs::write(&path, b"not-a-valid-pe-image").unwrap();
        path
    }
}

fn write_catalog(dir: &Path) -> PathBuf {
    let path = dir.join("catalog.json");
    std::fs::write(
        &path,
        json!({"mcpServers": {"tikhub-youtube": {}, "context7": {}}}).to_string(),
    )
    .unwrap();
    path
}

/* ------------------------------------------------------------------------- */
/* Item 1: remote 502 / transport failure must freeze unresolved allowance    */
/* ------------------------------------------------------------------------- */

async fn assert_remote_failure_freezes(mode: &str) {
    let (base, _requests) = spawn_server(Arc::new(|method, target, _head| {
        if method == "GET" && target.starts_with("/v1/health") {
            (200, "{}".to_string())
        } else {
            (502, json!({"error": "upstream bad gateway"}).to_string())
        }
    }))
    .await;
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let ledger = UsageLedger::new(state.clone());
    let budget = CostBudget::new(0.005, false, ledger).unwrap();
    let hub = RemoteHubClient::with_urls(vec![base], SecretStore::from_in_memory(HashMap::new()));

    let failed = if mode == "query" {
        let req = RemoteQueryRequest {
            question: "q".into(),
            context: None,
            session_id: None,
            steering: None,
            judge: Some("heuristic".into()),
            mode: Some("fast".into()),
            sources: None,
            max_hops: Some(1),
            allow_paid_monid: Some(false),
            max_monid_usd: None,
            max_cost_usd: Some(0.005),
        };
        with_request_budget(budget.clone(), hub.query(&req)).await.is_err()
    } else {
        with_request_budget(
            budget.clone(),
            hub.open_with_options("https://example.com/a", &OpenOptions::default()),
        )
        .await
        .is_err()
    };
    assert!(failed, "remote {mode} must fail on HTTP 502");
    assert_eq!(
        budget.remaining_micros(),
        0,
        "remote {mode} failure must keep the $0.005 reservation frozen (no local reuse)"
    );
    assert!(
        budget.reserve("exa", Some(0.005)).is_err(),
        "local paid call must not reuse allowance after remote {mode} failure"
    );
}

#[tokio::test]
async fn patch_item1_remote_502_freezes_unsettled_allowance_query_and_open() {
    assert_remote_failure_freezes("query").await;
    assert_remote_failure_freezes("open").await;
}

async fn assert_remote_cancel_freezes(mode: &str) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let signal = std::sync::Arc::new(tokio::sync::Mutex::new(Some(tx)));
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let signal = signal.clone();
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
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("/");
                if method == "GET" && target.starts_with("/v1/health") {
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                        .await;
                    return;
                }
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
                if let Some(tx) = signal.lock().await.take() {
                    let _ = tx.send(());
                }
                // Hold the connection open without responding to simulate a cancelled request.
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            });
        }
    });
    let base = format!("http://{}", addr);
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let ledger = UsageLedger::new(state);
    let budget = CostBudget::new(0.005, false, ledger).unwrap();
    let hub = RemoteHubClient::with_urls(vec![base], SecretStore::from_in_memory(HashMap::new()));
    let mut fut: std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send>> =
        if mode == "query" {
            let req = RemoteQueryRequest {
                question: "cancel".into(),
                context: None,
                session_id: None,
                steering: None,
                judge: Some("heuristic".into()),
                mode: Some("fast".into()),
                sources: None,
                max_hops: Some(1),
                allow_paid_monid: Some(false),
                max_monid_usd: None,
                max_cost_usd: Some(0.005),
            };
            Box::pin(with_request_budget(budget.clone(), async move {
                hub.query(&req).await.map(|_| ())
            }))
        } else {
            Box::pin(with_request_budget(budget.clone(), async move {
                hub.open_with_options("https://example.com/cancel", &OpenOptions::default())
                    .await
                    .map(|_| ())
            }))
        };
    tokio::select! {
        sent = rx => {
            sent.expect("server must observe the dispatched POST before cancellation");
            drop(fut);
        }
        outcome = &mut fut => {
            panic!("remote {mode} should not complete before cancellation, got {outcome:?}");
        }
    }
    server.abort();
    assert_eq!(
        budget.remaining_micros(),
        0,
        "cancelled remote {mode} after send must keep $0.005 reservation frozen"
    );
    assert!(
        budget.reserve("exa", Some(0.005)).is_err(),
        "local paid fallback must not reuse cancelled remote {mode} allowance"
    );
}

#[tokio::test]
async fn patch_item1_remote_cancel_after_send_freezes_allowance_query_and_open() {
    assert_remote_cancel_freezes("query").await;
    assert_remote_cancel_freezes("open").await;
}

/* ------------------------------------------------------------------------- */
/* Item 2: mcporter commit-after-spawn + cost_capped preservation/counting    */
/* ------------------------------------------------------------------------- */

#[tokio::test]
async fn patch_item2_mcporter_multiple_successful_commits_count_incrementally() {
    let _lock = ENV_LOCK.lock().await;
    let dir = tempdir().unwrap();
    let catalog = write_catalog(dir.path());
    let program = write_mcporter_program(
        dir.path(),
        r#"{"results":[{"title":"Rust","url":"https://example.com/rust","description":"substantive result"}]}"#,
        "",
        0,
    );
    let path = dir.path().join("bin");
    std::fs::create_dir_all(&path).unwrap();
    let dest = path.join(program.file_name().unwrap());
    std::fs::copy(&program, &dest).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&dest).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&dest, perms).unwrap();
    }
    let path_str = path.to_string_lossy().to_string();
    let _env = EnvGuard::set(&[
        ("WRR_MCPORTER_CATALOG", catalog.to_str().unwrap()),
        ("PATH", &path_str),
    ]);
    let channels_cfg = ChannelsManager::builtin_only().snapshot().config;
    let state = dir.path().join("multi-state");
    let ledger = UsageLedger::new(state.clone());
    let budget = CostBudget::new(0.01, false, ledger)
        .unwrap()
        .with_channels_config(&channels_cfg);
    let ids = vec!["tikhub-youtube".to_string()];
    let (results, metrics, committed) = with_request_budget(budget.clone(), async {
        scope_request_source_metrics(async {
            let first = run_mcporter_call(
                "tikhub-youtube.search_video",
                json!({"keyword": "rust"}),
            )
            .await;
            let second = run_mcporter_call(
                "tikhub-youtube.search_video",
                json!({"keyword": "cargo"}),
            )
            .await;
            let metrics = current_request_source_metrics(&ids);
            (first.is_ok() && second.is_ok(), metrics, budget.committed_cost_usd())
        })
        .await
    })
    .await;
    assert!(results, "both fake mcporter calls must succeed");
    assert_eq!(
        metrics,
        Some((2, 0.01)),
        "two committed mcporter attempts must count +2 attempts and +$0.010 incrementally"
    );
    assert!((committed - 0.01).abs() < 1e-9, "committed cost must be $0.010, got {committed}");
    assert_eq!(
        budget.remaining_micros(),
        0,
        "remaining budget after two $0.005 commits must be zero"
    );
    let raw = std::fs::read_to_string(state.join("usage-ledger.jsonl")).unwrap_or_default();
    let paid_rows = raw
        .lines()
        .filter(|l| l.contains("\"event\":\"paid_attempt\""))
        .count();
    assert_eq!(paid_rows, 2, "two commits must append two paid_attempt ledger rows: {raw}");
}

#[tokio::test]
async fn patch_item2_mcporter_spawn_failure_does_not_commit_or_record_attempt() {
    let _lock = ENV_LOCK.lock().await;
    let dir = tempdir().unwrap();
    let catalog = write_catalog(dir.path());
    let broken = write_mcporter_broken_program(dir.path());
    let path = dir.path().to_string_lossy().to_string();
    let _env = EnvGuard::set(&[
        ("WRR_MCPORTER_CATALOG", catalog.to_str().unwrap()),
        ("PATH", &path),
    ]);
    assert!(broken.is_file());

    let channels_cfg = ChannelsManager::builtin_only().snapshot().config;
    let ledger = UsageLedger::new(dir.path().join("state"));
    let budget = CostBudget::new(0.05, false, ledger)
        .unwrap()
        .with_channels_config(&channels_cfg);
    let adapter = TikHubAdapter::youtube();
    let ids = vec!["tikhub-youtube".to_string()];
    let (_result, metrics) = with_request_budget(budget, async {
        scope_request_source_metrics(async {
            let result = adapter.search("rust ownership", 2).await;
            let metrics = current_request_source_metrics(&ids);
            (result, metrics)
        })
        .await
    })
    .await;
    assert_eq!(
        metrics,
        Some((0, 0.0)),
        "failed spawn must not count as attempted/completed request metrics"
    );
    let raw = std::fs::read_to_string(dir.path().join("state").join("usage-ledger.jsonl"))
        .unwrap_or_default();
    assert!(
        !raw.contains("\"event\":\"paid_attempt\"") && !raw.contains("\"executed\":true"),
        "mcporter spawn failure must not commit executed ledger event: {raw}"
    );
}

#[tokio::test]
async fn patch_item2_tikhub_cost_capped_type_preserved_and_verify_skips_cleanly() {
    let _lock = ENV_LOCK.lock().await;
    let dir = tempdir().unwrap();
    let catalog = write_catalog(dir.path());
    let _env = EnvGuard::set(&[("WRR_MCPORTER_CATALOG", catalog.to_str().unwrap())]);
    let channels_cfg = ChannelsManager::builtin_only().snapshot().config;

    // Direct adapter preserves typed CostCapBlocked and does not count attempt.
    let ledger = UsageLedger::new(dir.path().join("direct-state"));
    let tiny = CostBudget::new(0.001, false, ledger)
        .unwrap()
        .with_channels_config(&channels_cfg);
    let adapter = TikHubAdapter::youtube();
    let ids = vec!["tikhub-youtube".to_string()];
    let (err, metrics) = with_request_budget(tiny, async {
        scope_request_source_metrics(async {
            let err = adapter.search("rust", 2).await.err().unwrap();
            let metrics = current_request_source_metrics(&ids);
            (err, metrics)
        })
        .await
    })
    .await;
    assert!(
        err.downcast_ref::<CostCapBlocked>().is_some(),
        "TikHub cost_capped must remain typed CostCapBlocked, got: {err:#}"
    );
    assert_eq!(
        metrics,
        Some((0, 0.0)),
        "prevented paid call must not record attempted metrics"
    );

    // Verify-level: only skipped metadata, no sources_used, no attempts, no second call.
    let state = dir.path().join("state");
    let cache = dir.path().join("cache");
    let secrets = SecretStore::from_in_memory(HashMap::new());
    let registry = SourceRegistry::new_local_only(secrets.clone(), HashMap::new());
    let engine = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, registry)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(Arc::new(ChannelsManager::builtin_only()))
        .with_state_dir(state.clone())
        .with_cache_dir(cache);
    let response = engine
        .run_query(QueryOptions {
            question: "rust ownership".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["tikhub-youtube".into()]),
            max_hops: 1,
            allow_paid_providers: true,
            max_cost_usd: Some(0.001),
            ..Default::default()
        })
        .await
        .unwrap();
    let meta = response
        .source_metadata
        .get("tikhub-youtube")
        .cloned()
        .unwrap_or(Value::Null);
    assert_eq!(
        meta.get("skipped").and_then(Value::as_bool),
        Some(true),
        "TikHub cost_capped must be recorded as skipped metadata: {meta}"
    );
    assert_eq!(
        meta.get("status").and_then(Value::as_str),
        Some("skipped:cost_capped"),
        "TikHub cost_capped skip status mismatch: {meta}"
    );
    assert!(
        !response.sources_used.iter().any(|s| s == "tikhub-youtube"),
        "TikHub cost_capped skip must not enter sources_used: {:?}",
        response.sources_used
    );
    assert_eq!(
        response.hop_trace.first().map(|h| h.attempts).unwrap_or(0),
        0,
        "TikHub cost_capped skip must not increment attempts"
    );
    let raw = std::fs::read_to_string(state.join("usage-ledger.jsonl")).unwrap_or_default();
    assert!(
        !raw.contains("\"provider_id\":\"tikhub-youtube\",\"estimated_cost_usd\":0.005,\"cost_cap_usd\":0.001,\"deep\":false,\"event\":\"paid_attempt\""),
        "unexpected executed tikhub ledger row: {raw}"
    );
}

/* ------------------------------------------------------------------------- */
/* Item 3: free Composio Reddit must not be blocked by paid lock / tight cap  */
/* ------------------------------------------------------------------------- */

#[tokio::test]
async fn patch_item3_free_composio_reddit_succeeds_under_tight_paid_budget_lock() {
    let api_calls = Arc::new(AtomicUsize::new(0));
    let api_calls_srv = api_calls.clone();
    let (base, requests) = spawn_server(Arc::new(move |_method, target, _head| {
        api_calls_srv.fetch_add(1, Ordering::SeqCst);
        if target.starts_with("/connected_accounts") {
            (
                200,
                json!({
                    "items": [{
                        "id": "ca_reddit_1",
                        "user_id": "u1",
                        "status": "ACTIVE",
                        "created_at": "2026-12-08T01:00:00Z",
                        "toolkit": {"slug": "reddit"}
                    }]
                })
                .to_string(),
            )
        } else if target.contains("/tools/execute/REDDIT_RETRIEVE_POST_COMMENTS") {
            (
                200,
                json!({
                    "successful": true,
                    "data": {
                        "post": {
                            "id": "abc123",
                            "title": "Rust async thread",
                            "selftext": "Substantive post body about rust ownership, async runtimes and latency.",
                            "author": "poster",
                            "score": 12,
                            "num_comments": 1,
                            "subreddit": "rust",
                            "created_utc": 1700000000
                        },
                        "comments": [{
                            "id": "c1",
                            "body": "A substantive comment about rust ownership and async runtimes.",
                            "author": "commenter",
                            "score": 4
                        }]
                    }
                })
                .to_string(),
            )
        } else if target.starts_with("/tools/REDDIT_RETRIEVE_POST_COMMENTS") {
            (
                200,
                json!({
                    "slug": "REDDIT_RETRIEVE_POST_COMMENTS",
                    "version": "20260101_01",
                    "input_parameters": {
                        "properties": {"article": {"type": "string"}},
                        "required": ["article"]
                    }
                })
                .to_string(),
            )
        } else {
            (404, json!({"error": "not found"}).to_string())
        }
    }))
    .await;

    let dir = tempdir().unwrap();
    let secrets = SecretStore::from_in_memory(HashMap::from([(
        "COMPOSIO_API_KEY".to_string(),
        "test-composio-key".to_string(),
    )]));
    let composio = Arc::new(ComposioClient::with_config(
        secrets.clone(),
        &base,
        dir.path().join("cache"),
        ProfileConfig::default(),
    ));
    let mut registry =
        SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
            .with_allow_loopback_http(true)
            .with_adapter(Arc::new(ComposioRedditAdapter::new(composio)));
    let all_ids: Vec<String> = registry
        .descriptors()
        .into_iter()
        .map(|d| d.id.clone())
        .filter(|id| id != "composio:reddit")
        .collect();
    registry = registry.with_disabled_sources(all_ids);

    let channels_cfg = ChannelsManager::builtin_only().snapshot().config;
    let ledger = UsageLedger::new(dir.path().join("state"));
    let tight = CostBudget::new(0.000001, false, ledger)
        .unwrap()
        .with_channels_config(&channels_cfg);
    let locator = format!(
        "http://{}/reddit.com/r/rust/comments/abc123/async_thread/",
        base.trim_start_matches("http://")
    );
    let result = registry
        .open_locator_with_options(
            &locator,
            OpenOptions {
                caller_allow_paid: Some(false),
                cost_budget: Some(tight),
                ..Default::default()
            },
        )
        .await;
    let opened = result.unwrap_or_else(|e| panic!("free Composio Reddit must open under paid lock: {e:#}"));
    assert_eq!(opened.source, "composio:reddit");
    assert!(opened.content.contains("Rust async thread"));
    assert!(api_calls.load(Ordering::SeqCst) >= 2, "Composio API must be called");
    let raw = std::fs::read_to_string(dir.path().join("state").join("usage-ledger.jsonl"))
        .unwrap_or_default();
    assert!(
        !raw.contains("\"event\":\"paid_attempt\""),
        "free Composio Reddit must not emit paid ledger rows: {raw}"
    );
    let reqs = requests.lock().unwrap();
    assert!(
        reqs.iter().any(|r| r.to_ascii_lowercase().contains("x-api-key: test-composio-key")),
        "Composio mock should receive its key"
    );
}

/* ------------------------------------------------------------------------- */
/* Item 4: verification wall classification before key switch/retry/fallback  */
/* ------------------------------------------------------------------------- */

async fn valyu_wall_case(status: u16) {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = calls.clone();
    let keys_seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let keys_srv = keys_seen.clone();
    let (base, _requests) = spawn_server(Arc::new(move |_m, _t, head| {
        let n = calls_srv.fetch_add(1, Ordering::SeqCst);
        let key = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("x-api-key")
                    .then(|| v.trim().to_string())
            })
            .unwrap_or_default();
        keys_srv.lock().unwrap().push(key);
        if n == 0 {
            (
                status,
                json!({"error": "captcha_required: please complete human verification"}).to_string(),
            )
        } else {
            (
                200,
                json!({"results": [{"title": "ok", "url": "https://example.com/ok", "snippet": "ok result"}]})
                    .to_string(),
            )
        }
    }))
    .await;
    let secrets = SecretStore::from_in_memory(HashMap::from([
        ("VALYU_API_KEY_WORK".to_string(), "valyu-work-key".to_string()),
        (
            "VALYU_API_KEY_PERSONAL".to_string(),
            "valyu-personal-key".to_string(),
        ),
    ]));
    let adapter = ValyuAdapter::with_api_base(secrets, &base);
    let err = adapter.search("rust", 2).await.err().expect("wall must fail closed");
    assert!(
        err.downcast_ref::<CaptchaRequiredError>().is_some(),
        "Valyu HTTP {status} wall must be CaptchaRequiredError, got: {err:#}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1, "wall must not trigger key switch/retry");
    let seen = keys_seen.lock().unwrap().clone();
    assert_eq!(seen, vec!["valyu-work-key".to_string()]);
}

#[tokio::test]
async fn patch_item4_valyu_wall_429_and_422_no_key_switch() {
    valyu_wall_case(429).await;
    valyu_wall_case(422).await;
}

#[tokio::test]
async fn patch_item4_exa_wall_429_and_422_fail_closed_before_retry() {
    for status in [429u16, 422u16] {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_srv = calls.clone();
        let (base, _requests) = spawn_server(Arc::new(move |_m, _t, _h| {
            let n = calls_srv.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                (
                    status,
                    json!({"error": "captcha_required: verification wall"}).to_string(),
                )
            } else {
                (
                    200,
                    json!({"results": [{"url": "https://example.com/ok", "title": "ok", "text": "ok"}]})
                        .to_string(),
                )
            }
        }))
        .await;
        let secrets = SecretStore::from_in_memory(HashMap::from([(
            "EXA_API_KEY".to_string(),
            "exa-test-key".to_string(),
        )]));
        let adapter = ExaDirectAdapter::with_api_base(secrets, &base).with_mcporter_fallback(false);
        let err = adapter.search("rust", 2).await.err().expect("Exa wall must fail closed");
        assert!(
            err.downcast_ref::<CaptchaRequiredError>().is_some(),
            "Exa HTTP {status} wall must be CaptchaRequiredError, got: {err:#}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "Exa wall must not retry");
    }
}

#[tokio::test]
async fn patch_item4_mcporter_wall_scans_stderr_on_success_and_stdout_on_nonzero() {
    let _lock = ENV_LOCK.lock().await;
    let dir = tempdir().unwrap();
    let catalog = write_catalog(dir.path());

    // Case A: exit 0, valid JSON stdout, wall marker on stderr -> CaptchaRequiredError.
    let dir_a = tempdir().unwrap();
    let program_a = write_mcporter_program(
        dir_a.path(),
        r#"{"content":[{"type":"text","text":"{\"ok\":true}"}]}"#,
        "captcha_required: human verification required",
        0,
    );
    let path_a = dir_a.path().to_string_lossy().to_string();
    {
        let _env = EnvGuard::set(&[
            ("WRR_MCPORTER_CATALOG", catalog.to_str().unwrap()),
            ("PATH", &path_a),
        ]);
        assert!(program_a.is_file());
        let result = run_mcporter_call("context7.query-docs", json!({"query": "rust"})).await;
        let err = result.expect_err("stderr wall must fail even when exit code is 0");
        assert!(
            err.downcast_ref::<CaptchaRequiredError>().is_some(),
            "mcporter exit 0 stderr wall must be CaptchaRequiredError, got: {err:#}"
        );
    }

    // Case B: non-zero exit, wall marker on stdout -> CaptchaRequiredError (not generic error).
    let dir_b = tempdir().unwrap();
    let program_b = write_mcporter_program(
        dir_b.path(),
        "captcha_required: human verification required",
        "HTTP 429 rate limited",
        1,
    );
    let path_b = dir_b.path().to_string_lossy().to_string();
    {
        let _env = EnvGuard::set(&[
            ("WRR_MCPORTER_CATALOG", catalog.to_str().unwrap()),
            ("PATH", &path_b),
        ]);
        assert!(program_b.is_file());
        let result = run_mcporter_call("context7.query-docs", json!({"query": "rust"})).await;
        let err = result.expect_err("non-zero stdout wall must fail");
        assert!(
            err.downcast_ref::<CaptchaRequiredError>().is_some(),
            "mcporter non-zero stdout wall must be CaptchaRequiredError, got: {err:#}"
        );
    }
}

/* ------------------------------------------------------------------------- */
/* Item 5: micro-USD conservative rounding (cap floor / cost ceil)            */
/* ------------------------------------------------------------------------- */

#[tokio::test]
async fn patch_item5_micro_usd_cap_floors_and_cost_ceils() {
    let dir = tempdir().unwrap();
    let ledger = UsageLedger::new(dir.path().join("state"));
    let budget = CostBudget::new(0.0049999999999, false, ledger.clone()).unwrap();
    assert_eq!(
        budget.remaining_micros(),
        4999,
        "0.0049999999999 cap must floor to 4999 micro-USD, never 5000"
    );
    assert!(
        budget.reserve("exa", Some(0.005)).is_err(),
        "4999 cap must reject 5000 micro estimate"
    );

    let ledger2 = UsageLedger::new(dir.path().join("state2"));
    let budget2 = CostBudget::new(0.005, false, ledger2).unwrap();
    let _permit = budget2
        .reserve("exa", Some(0.0001230000001))
        .expect("tiny estimate should be allowed under $0.005 cap");
    assert_eq!(
        budget2.remaining_micros(),
        4876,
        "0.0001230000001 estimate must ceil to 124 micro-USD"
    );
}

/* ------------------------------------------------------------------------- */
/* Item 6: doctor judge probe bound to its own local endpoint, no cross-service */
/* ------------------------------------------------------------------------- */

#[tokio::test]
async fn patch_item6_doctor_local_judge_live_skips_without_request_or_auth() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = hits.clone();
    let auth_seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let auth_srv = auth_seen.clone();
    let (base, _requests) = spawn_server(Arc::new(move |_m, target, head| {
        if target.starts_with("/v1/models") {
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let auth = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("authorization")
                        .then(|| v.trim().to_string())
                })
                .unwrap_or_default();
            auth_srv.lock().unwrap().push(auth);
            (
                200,
                json!({"data": [{"id": "local-judge-model"}], "object": "list"}).to_string(),
            )
        } else {
            (404, json!({"error": "not found"}).to_string())
        }
    }))
    .await;

    let dir = tempdir().unwrap();
    let profile_path = dir.path().join("profile.json");
    let disabled = json!([
        "exa", "tavily", "brave", "bocha", "obsidian_qmd", "linear", "github",
        "academic", "packages", "opencli", "opencli:weixin", "agent_reach", "sag",
        "hindsight", "x_public", "bilibili_public", "webxtract", "tikhub-wechat",
        "composio", "monid", "mcporter", "hithink", "model_search:gemini",
        "model_search:gpt", "model_search:deepseek", "model_search:grok"
    ]);
    std::fs::write(
        &profile_path,
        json!({"disabled_sources": disabled, "remote_fallback_to_local": false}).to_string(),
    )
    .unwrap();
    let cache = dir.path().join("cache");
    let state = dir.path().join("state");
    let empty_bin = dir.path().join("empty-bin");
    std::fs::create_dir_all(&empty_bin).unwrap();

    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_wrr"));
    cmd.args(["doctor", "--live", "--json"]);
    cmd.env_clear();
    let base_for_env = format!("{}/v1", base);
    cmd.env("PATH", &empty_bin)
        .env("HOME", dir.path())
        .env("USERPROFILE", dir.path())
        .env("APPDATA", dir.path().join("appdata"))
        .env("LOCALAPPDATA", dir.path().join("localappdata"))
        .env("TEMP", dir.path())
        .env("TMP", dir.path())
        .env("WRR_PROFILE_PATH", &profile_path)
        .env("WRR_LOCAL_BASE_URL", &base_for_env)
        .env("WRR_LOCAL_API_KEY", "test-local-judge-key")
        .env("WRR_CACHE_DIR", &cache)
        .env("WRR_STATE_DIR", &state);
    #[cfg(windows)]
    {
        if let Ok(v) = std::env::var("SystemRoot") {
            cmd.env("SystemRoot", v);
        }
        if let Ok(v) = std::env::var("WINDIR") {
            cmd.env("WINDIR", v);
        }
        if let Ok(v) = std::env::var("ComSpec") {
            cmd.env("ComSpec", v);
        }
        if let Ok(v) = std::env::var("PATHEXT") {
            cmd.env("PATHEXT", v);
        }
    }
    let out = cmd.output().await.expect("spawn wrr doctor");
    assert!(
        out.status.success(),
        "doctor failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).expect("doctor json");
    let judge = doc
        .get("channels")
        .and_then(Value::as_array)
        .and_then(|arr| arr.iter().find(|c| c.get("id").and_then(Value::as_str) == Some("judge:local")))
        .cloned()
        .expect("judge:local entry");
    assert_eq!(
        judge.get("status").and_then(Value::as_str),
        Some("degraded"),
        "judge:local has no official HTTPS host, so live probe must be skipped: {judge}"
    );
    assert_eq!(
        judge.get("endpoint").and_then(Value::as_str),
        Some("[untrusted-endpoint-blocked]"),
        "skipped local judge live probe must not echo configured endpoint: {judge}"
    );
    assert!(
        judge
            .get("detail")
            .and_then(Value::as_str)
            .is_some_and(|d| d.contains("untrusted_endpoint_blocked")),
        "skipped local judge live probe must report trust-boundary skip: {judge}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "doctor --live must not send any request to local/private judge endpoint"
    );
    let auth = auth_seen.lock().unwrap().clone();
    assert!(
        auth.is_empty(),
        "doctor --live must never send judge Authorization to any local/private endpoint: {:?}",
        auth
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("test-local-judge-key"),
        "doctor output must not leak local judge key"
    );
}

/* ------------------------------------------------------------------------- */
/* Item 7: full status masks embedded private IPv4 in labels                  */
/* ------------------------------------------------------------------------- */

#[tokio::test]
async fn patch_item7_full_status_masks_embedded_private_ipv4_labels() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let cache = dir.path().join("cache");
    let channel_cfg = json!({
        "schema_version": 1,
        "replace_defaults": true,
        "providers": [{
            "id": "custom-10.0.0.5",
            "kind": "search-10.0.0.9",
            "billing": "free",
            "quota_group": "lan-192.168.1.23"
        }],
        "groups": [{
            "id": "group/private",
            "name": "Team 10.1.2.3 internal",
            "routing": "order",
            "members": [{"provider_id": "custom-10.0.0.5", "priority": 10}]
        }]
    });
    let parsed = parse_and_validate_channels(channel_cfg.to_string().as_bytes()).unwrap();
    let mut snapshot = ChannelsManager::builtin_only().snapshot();
    snapshot.config = parsed;
    let report = build_status_report(
        &snapshot,
        &state,
        &cache,
        &ProfileConfig::default(),
        &SecretStore::from_in_memory(HashMap::new()),
        None,
        StatusView::Full,
    );
    let serialized = serde_json::to_string(&report).unwrap();
    for ip in ["10.0.0.5", "10.0.0.9", "192.168.1.23", "10.1.2.3"] {
        assert!(
            !serialized.contains(ip),
            "full status leaked embedded private IPv4 {ip}: {serialized}"
        );
    }
}


/* ------------------------------------------------------------------------- */
/* Final M2 R2 narrow patch regressions (items 2, 4, 7; cross-platform)      */
/* ------------------------------------------------------------------------- */

struct ZeroCommitStub {
    id: String,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl SourceAdapter for ZeroCommitStub {
    fn id(&self) -> &str {
        &self.id
    }
    fn display_name(&self) -> &str {
        "ZeroCommitStub"
    }
    fn dialect_hint(&self) -> &str {
        "stub"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }
    async fn search(&self, _query: &str, _max_results: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(anyhow::anyhow!(
            "missing_config: simulated preflight refusal before launch"
        ))
    }
}

fn ledger_events(state: &Path) -> Vec<Value> {
    std::fs::read_to_string(state.join("usage-ledger.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid ledger jsonl"))
        .collect()
}

fn write_logging_mcporter_program(
    dir: &Path,
    stdout: &str,
    stderr: &str,
    exit_code: i32,
    log_path: &Path,
) -> PathBuf {
    let out_path = dir.join("log-out.txt");
    let err_path = dir.join("log-err.txt");
    std::fs::write(&out_path, stdout).unwrap();
    std::fs::write(&err_path, stderr).unwrap();
    let log = log_path.to_string_lossy().to_string();
    #[cfg(not(windows))]
    {
        let _ = (&out_path, &err_path);
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nprintf '%s' {}\nprintf '%s' {} >&2\nexit {}\n",
            quote_sh(&log),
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
            "@echo off\r\n(echo %*)>>\"{}\"\r\ntype \"{}\"\r\ntype \"{}\" 1>&2\r\nexit /b {}\r\n",
            log_path.display(),
            out_path.display(),
            err_path.display(),
            exit_code
        );
        let path = dir.join("mcporter.cmd");
        std::fs::write(&path, script).unwrap();
        path
    }
}

fn install_fake_mcporter(dir: &Path, program: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let dest = bin.join(program.file_name().unwrap());
    std::fs::copy(program, &dest).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&dest).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&dest, perms).unwrap();
    }
    bin
}

fn read_log_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn write_order_catalog(dir: &Path) -> PathBuf {
    let path = dir.join("order-catalog.json");
    std::fs::write(
        &path,
        json!({"mcpServers": {"tikhub-reddit": {}, "tikhub-youtube": {}, "context7": {}}})
            .to_string(),
    )
    .unwrap();
    path
}

fn write_order_channels(dir: &Path) -> PathBuf {
    let path = dir.join("channels.json");
    std::fs::write(
        &path,
        json!({
            "schema_version": 1,
            "groups": [{
                "id": "group/captcha",
                "name": "Captcha Order",
                "routing": "order",
                "members": [
                    {"provider_id": "tikhub-reddit", "priority": 10},
                    {"provider_id": "tikhub-youtube", "priority": 20}
                ]
            }]
        })
        .to_string(),
    )
    .unwrap();
    path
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

#[tokio::test]
async fn patch_item2_final_response_ninth_source_launch_failure_counts_only_committed_delta() {
    let _lock = ENV_LOCK.lock().await;
    let dir = tempdir().unwrap();
    let providers: Vec<Value> = (1..=8)
        .map(|i| {
            json!({
                "id": format!("s{i}"),
                "kind": "search",
                "billing": "paid",
                "url": format!("https://example.invalid/s{i}")
            })
        })
        .collect();
    let channels_path = dir.path().join("channels.json");
    std::fs::write(
        &channels_path,
        json!({"schema_version": 1, "providers": providers, "groups": []}).to_string(),
    )
    .unwrap();
    let catalog = write_catalog(dir.path());
    let broken = write_mcporter_broken_program(dir.path());
    assert!(broken.is_file());
    let dir_str = dir.path().to_string_lossy().to_string();
    let catalog_str = catalog.to_string_lossy().to_string();
    let _env = EnvGuard::set(&[("WRR_MCPORTER_CATALOG", &catalog_str), ("PATH", &dir_str)]);

    let secrets = SecretStore::new();
    let mut registry = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(ProfileConfig::default());
    let mut counts = Vec::new();
    for i in 1..=8 {
        let calls = Arc::new(AtomicUsize::new(0));
        counts.push(calls.clone());
        registry = registry.with_adapter(Arc::new(ZeroCommitStub {
            id: format!("s{i}"),
            calls,
        }));
    }
    let state = dir.path().join("state");
    let cache = dir.path().join("cache");
    let engine = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, registry)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(Arc::new(ChannelsManager::from_path(Some(
            channels_path.clone(),
        ))))
        .with_state_dir(state.clone())
        .with_cache_dir(cache);
    let mut explicit: Vec<String> = (1..=8).map(|i| format!("s{i}")).collect();
    explicit.push("tikhub-youtube".to_string());
    let response = engine
        .run_query(QueryOptions {
            question: "rust ownership".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(explicit),
            max_hops: 1,
            allow_paid_providers: true,
            max_cost_usd: Some(0.05),
            ..Default::default()
        })
        .await
        .unwrap();
    for (idx, calls) in counts.iter().enumerate() {
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "preflight stub s{} must be invoked exactly once",
            idx + 1
        );
    }
    assert_eq!(
        response.hop_trace.first().map(|h| h.attempts).unwrap_or(999),
        0,
        "ninth-source launch failure is uncommitted and must not increment attempts"
    );
    assert!(
        !response.sources_used.iter().any(|s| s == "tikhub-youtube"),
        "uncommitted launch failure must not enter sources_used: {:?}",
        response.sources_used
    );
    assert!(
        response.sources_used.is_empty(),
        "no source committed an attempt, so sources_used must be empty: {:?}",
        response.sources_used
    );
    let events = ledger_events(&state);
    let executed = events
        .iter()
        .filter(|e| e.get("executed").and_then(Value::as_bool) == Some(true))
        .count();
    assert_eq!(
        executed, 0,
        "uncommitted launch failure must leave zero executed ledger rows: {events:?}"
    );
}

#[tokio::test]
async fn patch_item2_final_response_valyu_double_commit_counts_two_and_aligns_ledger_sources() {
    let dir = tempdir().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = calls.clone();
    let (base, requests) = spawn_server(Arc::new(move |_m, _t, _h| {
        let n = calls_srv.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            (429, json!({"error": "rate_limited"}).to_string())
        } else {
            (
                200,
                json!({"results": [{"title": "ok", "url": "", "snippet": "ok result"}]})
                    .to_string(),
            )
        }
    }))
    .await;
    let secrets = SecretStore::from_in_memory(HashMap::from([
        ("VALYU_API_KEY_WORK".to_string(), "valyu-work-key".to_string()),
        (
            "VALYU_API_KEY_PERSONAL".to_string(),
            "valyu-personal-key".to_string(),
        ),
    ]));
    let channels_path = dir.path().join("valyu-channels.json");
    std::fs::write(
        &channels_path,
        json!({
            "schema_version": 1,
            "providers": [{"id": "valyu", "kind": "search", "billing": "paid"}],
            "groups": []
        })
        .to_string(),
    )
    .unwrap();
    let adapter = ValyuAdapter::with_api_base(secrets.clone(), &base);
    let registry = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(ProfileConfig::default())
        .with_adapter(Arc::new(adapter));
    let state = dir.path().join("state");
    let cache = dir.path().join("cache");
    let engine = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, registry)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(Arc::new(ChannelsManager::from_path(Some(channels_path))))
        .with_state_dir(state.clone())
        .with_cache_dir(cache);
    let response = engine
        .run_query(QueryOptions {
            question: "rust ownership".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["valyu".into()]),
            exclude_sources: vec!["__test_no_auto_open__".into()],
            max_hops: 1,
            allow_paid_providers: true,
            max_cost_usd: Some(0.05),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2, "both Valyu key slots must hit the offline stub");
    assert_eq!(requests.lock().unwrap().len(), 2, "real offline stub call count must be 2");
    assert_eq!(
        response.hop_trace.first().map(|h| h.attempts).unwrap_or(999),
        2,
        "two committed Valyu key attempts must report attempts == 2"
    );
    assert_eq!(
        response.sources_used.iter().filter(|s| *s == "valyu").count(),
        1,
        "sources_used must include valyu exactly once: {:?}",
        response.sources_used
    );
    assert_eq!(
        response.sources_used,
        vec!["valyu".to_string()],
        "sources_used must align exactly with the committed Valyu source: {:?}",
        response.sources_used
    );
    let events = ledger_events(&state);
    let executed: Vec<&Value> = events
        .iter()
        .filter(|e| e.get("executed").and_then(Value::as_bool) == Some(true))
        .collect();
    assert_eq!(executed.len(), 2, "two Valyu commits must have two executed ledger rows: {events:?}");
    assert!(executed.iter().all(|e| {
        e.get("provider_id").and_then(Value::as_str) == Some("valyu")
            && e.get("event").and_then(Value::as_str) == Some("paid_attempt")
    }));
}

#[tokio::test]
async fn patch_item2_final_response_commit_then_cap_skip_keeps_source_and_counts_one() {
    let dir = tempdir().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = calls.clone();
    let (base, requests) = spawn_server(Arc::new(move |_m, _t, _h| {
        let n = calls_srv.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            (429, json!({"error": "rate_limited"}).to_string())
        } else {
            (
                200,
                json!({"results": [{"title": "ok", "url": "", "snippet": "ok result"}]})
                    .to_string(),
            )
        }
    }))
    .await;
    let secrets = SecretStore::from_in_memory(HashMap::from([
        ("VALYU_API_KEY_WORK".to_string(), "valyu-work-key".to_string()),
        (
            "VALYU_API_KEY_PERSONAL".to_string(),
            "valyu-personal-key".to_string(),
        ),
    ]));
    let channels_path = dir.path().join("valyu-channels.json");
    std::fs::write(
        &channels_path,
        json!({
            "schema_version": 1,
            "providers": [{"id": "valyu", "kind": "search", "billing": "paid"}],
            "groups": []
        })
        .to_string(),
    )
    .unwrap();
    let adapter = ValyuAdapter::with_api_base(secrets.clone(), &base);
    let registry = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(ProfileConfig::default())
        .with_adapter(Arc::new(adapter));
    let state = dir.path().join("state");
    let cache = dir.path().join("cache");
    let engine = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, registry)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(Arc::new(ChannelsManager::from_path(Some(channels_path))))
        .with_state_dir(state.clone())
        .with_cache_dir(cache);
    let response = engine
        .run_query(QueryOptions {
            question: "rust ownership".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["valyu".into()]),
            exclude_sources: vec!["__test_no_auto_open__".into()],
            max_hops: 1,
            allow_paid_providers: true,
            max_cost_usd: Some(0.005),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(requests.lock().unwrap().len(), 1, "second key must be blocked before send");
    assert_eq!(
        response.hop_trace.first().map(|h| h.attempts).unwrap_or(999),
        1,
        "first commit followed by same-hop cap skip must report attempts == 1"
    );
    assert!(
        response.sources_used.iter().any(|s| s == "valyu"),
        "source committed before cap skip must remain in sources_used: {:?}",
        response.sources_used
    );
    let events = ledger_events(&state);
    assert_eq!(
        events
            .iter()
            .filter(|e| e.get("executed").and_then(Value::as_bool) == Some(true))
            .count(),
        1,
        "expected one executed ledger row: {events:?}"
    );
    let skipped_rows: Vec<&Value> = events
        .iter()
        .filter(|e| {
            e.get("executed").and_then(Value::as_bool) == Some(false)
                && e.get("event").and_then(Value::as_str) == Some("cost_capped")
        })
        .collect();
    assert_eq!(
        skipped_rows.len(),
        1,
        "expected one skipped cost_capped ledger row: {events:?}"
    );
    assert_eq!(
        skipped_rows[0].get("status").and_then(Value::as_str),
        Some("skipped_cost_capped"),
        "same-hop cap block must be recorded as skipped_cost_capped: {events:?}"
    );
}

#[tokio::test]
async fn patch_item4_nonzero_stdout_html_wall_cli_exit2_http422_zero_fallback() {
    let _lock = ENV_LOCK.lock().await;
    let dir = tempdir().unwrap();
    let catalog = write_order_catalog(dir.path());
    let log = dir.path().join("mcporter.log");
    let html_wall = "<html><head><title>Just a moment...</title></head><body><script src=\"challenge-platform\"></script><div id=\"_cf_chl_opt\"></div></body></html>";
    let program = write_logging_mcporter_program(dir.path(), html_wall, "", 1, &log);
    let bin = install_fake_mcporter(dir.path(), &program);
    let channels = write_order_channels(dir.path());
    let profile_path = dir.path().join("profile.json");
    std::fs::write(
        &profile_path,
        json!({"allow_paid_providers": true, "disable_remote_fallback": true}).to_string(),
    )
    .unwrap();

    let cli = wrr_cli_output(
        dir.path(),
        &profile_path,
        &channels,
        &bin,
        &catalog,
        &[
            "query",
            "rust",
            "--sources",
            "group/captcha",
            "--judge",
            "heuristic",
            "--mode",
            "fast",
            "--max-hops",
            "1",
            "--allow-paid",
            "--max-cost-usd",
            "0.05",
            "--json",
        ],
    );
    assert_eq!(
        cli.status.code(),
        Some(2),
        "CLI HTML wall must exit 2; stdout={} stderr={}",
        String::from_utf8_lossy(&cli.stdout),
        String::from_utf8_lossy(&cli.stderr)
    );
    let cli_json: Value = serde_json::from_slice(&cli.stdout).expect("captcha error json stdout");
    assert_eq!(cli_json.get("code").and_then(Value::as_str), Some("captcha_required"));
    let cli_lines = read_log_lines(&log);
    assert_eq!(cli_lines.len(), 1, "CLI wall must not trigger fallback calls: {cli_lines:?}");
    assert!(cli_lines[0].contains("tikhub-reddit"), "expected first order source: {cli_lines:?}");

    let _ = std::fs::remove_file(&log);
    let bin_str = bin.to_string_lossy().to_string();
    let catalog_str = catalog.to_string_lossy().to_string();
    let channels_str = channels.to_string_lossy().to_string();
    let profile_str = profile_path.to_string_lossy().to_string();
    let state_str = dir.path().join("http-state").to_string_lossy().to_string();
    let cache_str = dir.path().join("http-cache").to_string_lossy().to_string();
    let _env = EnvGuard::set(&[
        ("PATH", &bin_str),
        ("WRR_MCPORTER_CATALOG", &catalog_str),
        ("WRR_CHANNELS_FILE", &channels_str),
        ("WRR_PROFILE_PATH", &profile_str),
        ("WRR_STATE_DIR", &state_str),
        ("WRR_CACHE_DIR", &cache_str),
    ]);
    let http_dir = dir.path().join("http-run");
    std::fs::create_dir_all(&http_dir).unwrap();
    let engine = local_engine_with_channels(
        &http_dir,
        ProfileConfig {
            disable_remote_fallback: true,
            allow_paid_providers: Some(true),
            ..Default::default()
        },
        &channels,
    );
    let (addr, handle) = spawn_inprocess_serve(engine).await;
    let (code, body) = http_json(
        addr,
        "POST",
        "/v1/query",
        Some(json!({
            "question": "rust",
            "sources": ["group/captcha"],
            "judge": "heuristic",
            "mode": "fast",
            "max_hops": 1,
            "max_cost_usd": 0.05
        })),
    )
    .await;
    handle.abort();
    assert_eq!(code, 422, "HTTP HTML wall must return 422, body={body}");
    assert_eq!(body.get("code").and_then(Value::as_str), Some("captcha_required"));
    let http_lines = read_log_lines(&log);
    assert_eq!(http_lines.len(), 1, "HTTP wall must not trigger fallback calls: {http_lines:?}");
    assert!(http_lines[0].contains("tikhub-reddit"), "expected first order source: {http_lines:?}");
}

#[tokio::test]
async fn patch_item4_nonzero_stderr_http429_fail_closed_before_paid_comments_and_fallback() {
    let _lock = ENV_LOCK.lock().await;
    let dir = tempdir().unwrap();
    let catalog = write_order_catalog(dir.path());
    let log = dir.path().join("mcporter.log");
    let program = write_logging_mcporter_program(dir.path(), "", "upstream HTTP 429 Too Many Requests", 1, &log);
    let bin = install_fake_mcporter(dir.path(), &program);
    let channels = write_order_channels(dir.path());
    let profile_path = dir.path().join("profile.json");
    std::fs::write(
        &profile_path,
        json!({"allow_paid_providers": true, "disable_remote_fallback": true}).to_string(),
    )
    .unwrap();
    let bin_str = bin.to_string_lossy().to_string();
    let catalog_str = catalog.to_string_lossy().to_string();
    let channels_str = channels.to_string_lossy().to_string();
    let profile_str = profile_path.to_string_lossy().to_string();
    let state_str = dir.path().join("http-state").to_string_lossy().to_string();
    let cache_str = dir.path().join("http-cache").to_string_lossy().to_string();
    let _env = EnvGuard::set(&[
        ("PATH", &bin_str),
        ("WRR_MCPORTER_CATALOG", &catalog_str),
        ("WRR_CHANNELS_FILE", &channels_str),
        ("WRR_PROFILE_PATH", &profile_str),
        ("WRR_STATE_DIR", &state_str),
        ("WRR_CACHE_DIR", &cache_str),
    ]);

    let reddit_url = "https://www.reddit.com/r/rust/comments/abc123/async_patterns/";
    let open_err = TikHubAdapter::reddit()
        .open(reddit_url, None)
        .await
        .expect_err("stderr HTTP 429 must fail closed");
    assert!(
        open_err.downcast_ref::<CaptchaRequiredError>().is_some(),
        "stderr HTTP 429 must be typed CaptchaRequiredError: {open_err:#}"
    );
    let open_lines = read_log_lines(&log);
    assert_eq!(
        open_lines.len(),
        1,
        "details failure must abort before paid comments call: {open_lines:?}"
    );
    assert!(open_lines[0].contains("reddit_app_fetch_post_details"));
    assert!(
        !open_lines.iter().any(|l| l.contains("reddit_app_fetch_post_comments")),
        "paid comments tool must never be invoked: {open_lines:?}"
    );

    let _ = std::fs::remove_file(&log);
    let cli = wrr_cli_output(
        dir.path(),
        &profile_path,
        &channels,
        &bin,
        &catalog,
        &[
            "query",
            "rust",
            "--sources",
            "group/captcha",
            "--judge",
            "heuristic",
            "--mode",
            "fast",
            "--max-hops",
            "1",
            "--allow-paid",
            "--max-cost-usd",
            "0.05",
            "--json",
        ],
    );
    assert_eq!(
        cli.status.code(),
        Some(2),
        "CLI stderr HTTP 429 must exit 2; stdout={} stderr={}",
        String::from_utf8_lossy(&cli.stdout),
        String::from_utf8_lossy(&cli.stderr)
    );
    let cli_json: Value = serde_json::from_slice(&cli.stdout).expect("captcha error json stdout");
    assert_eq!(cli_json.get("code").and_then(Value::as_str), Some("captcha_required"));
    let cli_lines = read_log_lines(&log);
    assert_eq!(cli_lines.len(), 1, "CLI HTTP 429 must not trigger fallback: {cli_lines:?}");
    assert!(cli_lines[0].contains("tikhub-reddit"));

    let _ = std::fs::remove_file(&log);
    let http_dir = dir.path().join("http-run");
    std::fs::create_dir_all(&http_dir).unwrap();
    let engine = local_engine_with_channels(
        &http_dir,
        ProfileConfig {
            disable_remote_fallback: true,
            allow_paid_providers: Some(true),
            ..Default::default()
        },
        &channels,
    );
    let (addr, handle) = spawn_inprocess_serve(engine).await;
    let (code, body) = http_json(
        addr,
        "POST",
        "/v1/query",
        Some(json!({
            "question": "rust",
            "sources": ["group/captcha"],
            "judge": "heuristic",
            "mode": "fast",
            "max_hops": 1,
            "max_cost_usd": 0.05
        })),
    )
    .await;
    handle.abort();
    assert_eq!(code, 422, "HTTP stderr HTTP 429 must return 422, body={body}");
    assert_eq!(body.get("code").and_then(Value::as_str), Some("captcha_required"));
    let http_lines = read_log_lines(&log);
    assert_eq!(http_lines.len(), 1, "HTTP stderr HTTP 429 must not trigger fallback: {http_lines:?}");
    assert!(http_lines[0].contains("tikhub-reddit"));
}

fn write_status_privacy_channels(dir: &Path) -> PathBuf {
    let path = dir.join("status-channels.json");
    std::fs::write(
        &path,
        json!({
            "schema_version": 1,
            "providers": [
                {
                    "id": "foo_10.0.0.1_bar",
                    "kind": "net_192.168.1.5",
                    "billing": "free",
                    "quota_group": "foo_10.0.0.1_bar"
                },
                {
                    "id": "url_provider",
                    "kind": "https://10.0.0.1:8080/internal/path",
                    "billing": "free",
                    "quota_group": "https://10.0.0.1:8080/internal/path"
                }
            ],
            "groups": [{
                "id": "group/private",
                "name": "Team foo_10.0.0.1_bar net_192.168.1.5 https://10.0.0.1:8080/internal/path",
                "routing": "order",
                "members": [
                    {"provider_id": "foo_10.0.0.1_bar", "priority": 10},
                    {"provider_id": "url_provider", "priority": 20}
                ]
            }]
        })
        .to_string(),
    )
    .unwrap();
    path
}

#[tokio::test]
async fn patch_item7_full_status_underscore_adjacent_private_ipv4_masked_cli_http() {
    let dir = tempdir().unwrap();
    let channels = write_status_privacy_channels(dir.path());
    let profile_path = dir.path().join("profile.json");
    std::fs::write(&profile_path, "{}").unwrap();
    let empty_bin = dir.path().join("empty-bin");
    std::fs::create_dir_all(&empty_bin).unwrap();
    let catalog = write_catalog(dir.path());

    let cli = wrr_cli_output(
        dir.path(),
        &profile_path,
        &channels,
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
    let cli_val: Value = serde_json::from_slice(&cli.stdout).expect("status json");
    let cli_text = serde_json::to_string(&cli_val).unwrap();
    for forbidden in ["10.0.0.1", "192.168.1.5", "8080", "internal/path"] {
        assert!(
            !cli_text.contains(forbidden),
            "CLI full status leaked {forbidden}: {cli_text}"
        );
    }
    assert!(
        cli_text.contains("[redacted]"),
        "CLI full status must redact the whole unsafe label: {cli_text}"
    );
    assert!(
        !cli_text.contains("foo_") && !cli_text.contains("net_"),
        "CLI full status must not retain unsafe label fragments: {cli_text}"
    );

    let channels_str = channels.to_string_lossy().to_string();
    let profile_str = profile_path.to_string_lossy().to_string();
    let state_str = dir.path().join("http-state").to_string_lossy().to_string();
    let cache_str = dir.path().join("http-cache").to_string_lossy().to_string();
    let _env = EnvGuard::set(&[
        ("WRR_CHANNELS_FILE", &channels_str),
        ("WRR_PROFILE_PATH", &profile_str),
        ("WRR_STATE_DIR", &state_str),
        ("WRR_CACHE_DIR", &cache_str),
    ]);
    let engine = local_engine_with_channels(dir.path(), ProfileConfig::default(), &channels);
    let (addr, handle) = spawn_inprocess_serve(engine).await;
    let (code, body) = http_json(addr, "GET", "/v1/status?view=full", None).await;
    handle.abort();
    assert_eq!(code, 200, "HTTP full status failed: body={body}");
    let http_text = serde_json::to_string(&body).unwrap();
    for forbidden in ["10.0.0.1", "192.168.1.5", "8080", "internal/path"] {
        assert!(
            !http_text.contains(forbidden),
            "HTTP full status leaked {forbidden}: {http_text}"
        );
    }
    assert!(
        http_text.contains("[redacted]"),
        "HTTP full status must redact the whole unsafe label: {http_text}"
    );
    assert!(
        !http_text.contains("foo_") && !http_text.contains("net_"),
        "HTTP full status must not retain unsafe label fragments: {http_text}"
    );
}

#[tokio::test]
async fn patch_item7_full_status_url_with_ip_rejected_whole_cli_http() {
    let dir = tempdir().unwrap();
    let channels = write_status_privacy_channels(dir.path());
    let profile_path = dir.path().join("profile.json");
    std::fs::write(&profile_path, "{}").unwrap();
    let empty_bin = dir.path().join("empty-bin");
    std::fs::create_dir_all(&empty_bin).unwrap();
    let catalog = write_catalog(dir.path());
    let url_ip = "https://10.0.0.1:8080/internal/path";

    let cli = wrr_cli_output(
        dir.path(),
        &profile_path,
        &channels,
        &empty_bin,
        &catalog,
        &["status", "--view", "full", "--json"],
    );
    assert!(cli.status.success());
    let cli_val: Value = serde_json::from_slice(&cli.stdout).expect("status json");
    let cli_text = serde_json::to_string(&cli_val).unwrap();
    for forbidden in ["10.0.0.1", ":8080", "8080", "/internal/path", "internal/path"] {
        assert!(
            !cli_text.contains(forbidden),
            "CLI full status leaked URL fragment {forbidden}: {cli_text}"
        );
    }
    assert!(
        !cli_text.contains(url_ip) && !cli_text.contains("[redacted-ip]:8080"),
        "CLI full status must reject the entire IP-bearing URL label, not mask only host: {cli_text}"
    );

    let channels_str = channels.to_string_lossy().to_string();
    let profile_str = profile_path.to_string_lossy().to_string();
    let state_str = dir.path().join("http-state").to_string_lossy().to_string();
    let cache_str = dir.path().join("http-cache").to_string_lossy().to_string();
    let _env = EnvGuard::set(&[
        ("WRR_CHANNELS_FILE", &channels_str),
        ("WRR_PROFILE_PATH", &profile_str),
        ("WRR_STATE_DIR", &state_str),
        ("WRR_CACHE_DIR", &cache_str),
    ]);
    let engine = local_engine_with_channels(dir.path(), ProfileConfig::default(), &channels);
    let (addr, handle) = spawn_inprocess_serve(engine).await;
    let (code, body) = http_json(addr, "GET", "/v1/status?view=full", None).await;
    handle.abort();
    assert_eq!(code, 200, "HTTP full status failed: body={body}");
    let http_text = serde_json::to_string(&body).unwrap();
    for forbidden in ["10.0.0.1", ":8080", "8080", "/internal/path", "internal/path"] {
        assert!(
            !http_text.contains(forbidden),
            "HTTP full status leaked URL fragment {forbidden}: {http_text}"
        );
    }
    assert!(
        !http_text.contains(url_ip) && !http_text.contains("[redacted-ip]:8080"),
        "HTTP full status must reject the entire IP-bearing URL label, not mask only host: {http_text}"
    );
}

struct EmptyExaStub {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl SourceAdapter for EmptyExaStub {
    fn id(&self) -> &str {
        "exa"
    }
    fn display_name(&self) -> &str {
        "EmptyExaStub"
    }
    fn dialect_hint(&self) -> &str {
        "stub"
    }
    async fn search(&self, _query: &str, _max_results: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn struct_shared_exa_two_groups_keeps_first_commit_across_later_cap_skip() {
    let _lock = ENV_LOCK.lock().await;
    let dir = tempdir().unwrap();
    let channels_path = dir.path().join("shared-exa-channels.json");
    std::fs::write(
        &channels_path,
        json!({
            "schema_version": 1,
            "providers": [{"id": "exa", "kind": "search", "billing": "paid"}],
            "groups": [
                {"id": "group/a", "routing": "order", "members": [{"provider_id": "exa", "priority": 10}]},
                {"id": "group/b", "routing": "order", "members": [{"provider_id": "exa", "priority": 10}]}
            ]
        })
        .to_string(),
    )
    .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let secrets = SecretStore::new();
    let registry = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(ProfileConfig::default())
        .with_adapter(Arc::new(EmptyExaStub {
            calls: calls.clone(),
        }));
    let state = dir.path().join("state");
    let engine = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, registry)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(Arc::new(ChannelsManager::from_path(Some(
            channels_path,
        ))))
        .with_state_dir(state.clone())
        .with_cache_dir(dir.path().join("cache"));
    let response = engine
        .run_query(QueryOptions {
            question: "rust ownership".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["group/a".into(), "group/b".into()]),
            max_hops: 1,
            allow_paid_providers: true,
            max_cost_usd: Some(0.006),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1, "second shared exa call must be cap-blocked");
    assert_eq!(response.sources_used, vec!["exa".to_string()]);
    assert_eq!(response.hop_trace.first().map(|h| h.attempts), Some(1));
    let events = ledger_events(&state);
    let executed = events
        .iter()
        .filter(|e| e.get("executed").and_then(Value::as_bool) == Some(true))
        .count();
    assert_eq!(executed, 1, "one executed ledger row for one commit: {events:?}");
    assert!(
        events.iter().any(|e| e.get("event").and_then(Value::as_str) == Some("cost_capped")
            && e.get("executed").and_then(Value::as_bool) == Some(false)),
        "second group must be explicitly blocked by the cap before execution: {events:?}"
    );
}

#[tokio::test]
async fn struct_remote_free_evidence_merges_source_attempt_and_ledger() {
    let dir = tempdir().unwrap();
    let mut resp = wrr::types::QueryResponse::default();
    resp.session_id = "remote-s".into();
    resp.question = "q".into();
    resp.judge_mode = "heuristic".into();
    resp.sources_used = vec!["composio:reddit".into()];
    resp.evidence = vec![EvidenceItem::new(
        "composio:reddit",
        "https://example.invalid/r",
        "Remote Reddit",
        "remote free evidence body",
        wrr::types::EvidenceTier::Primary,
        wrr::types::ReadDepth::SnippetOnly,
    )];
    resp.hop_trace = vec![wrr::types::HopTrace {
        hop: 1,
        judge_backend: "heuristic".into(),
        planner_backend: "heuristic".into(),
        selected_sources: vec!["composio:reddit".into()],
        dialect_queries: Default::default(),
        raw_candidates: 1,
        scout_leads_extracted: 0,
        primary_fetches: 1,
        new_primary_families: 1,
        total_primary_families: 1,
        open_gaps_remaining: 0,
        decision: "stop".into(),
        reason: "ok".into(),
        latency_ms: 1,
        plan_ms: 0,
        fetch_ms: 1,
        judge_ms: 0,
        cost_usd: 0.0,
        attempts: 1,
        breaker_state: "closed".into(),
        actual_model: "unknown".into(),
        result_class: "observed".into(),
    }];
    let body = serde_json::to_string(&resp).unwrap();
    let (base, _requests) = spawn_server(Arc::new(move |_m, _t, _h| (200, body.clone()))).await;
    let secrets = SecretStore::new();
    let hub = RemoteHubClient::with_urls(vec![base], secrets);
    let state = dir.path().join("state");
    let ledger = UsageLedger::new(state.clone());
    let budget = CostBudget::new(0.05, false, ledger).unwrap();
    let (items, sources, attempts) = with_request_budget(budget, async {
        scope_request_source_metrics(async {
            let tracker = wrr::usage_ledger::current_attempt_tracker().unwrap();
            tracker.set_current_hop(1);
            let items = hub
                .query_source_evidence("composio:reddit", "q", 4)
                .await
                .unwrap();
            (
                items.len(),
                tracker.sources_used(),
                tracker.attempts_for_hop(1),
            )
        })
        .await
    })
    .await;
    assert_eq!(items, 1);
    assert!(sources.iter().any(|s| s == "composio:reddit"));
    assert!(attempts >= 1);
    let events = ledger_events(&state);
    let executed = events
        .iter()
        .filter(|e| e.get("executed").and_then(Value::as_bool) == Some(true))
        .count();
    assert_eq!(executed as u64, attempts, "ledger executed rows must match remote attempts: {events:?}");
}

fn structured_hop(hop: usize, attempts: u64, cost_usd: f64) -> HopTrace {
    HopTrace {
        hop,
        judge_backend: "heuristic".into(),
        planner_backend: "heuristic".into(),
        selected_sources: vec!["stub".into()],
        dialect_queries: Default::default(),
        raw_candidates: 0,
        scout_leads_extracted: 0,
        primary_fetches: 0,
        new_primary_families: 0,
        total_primary_families: 0,
        open_gaps_remaining: 0,
        decision: "stop".into(),
        reason: "ok".into(),
        latency_ms: 0,
        plan_ms: 0,
        fetch_ms: 0,
        judge_ms: 0,
        cost_usd,
        attempts,
        breaker_state: "closed".into(),
        actual_model: "unknown".into(),
        result_class: "observed".into(),
    }
}

fn remote_accounting_response(sources: Vec<&str>, attempts: u64, cost_usd: f64) -> QueryResponse {
    let mut resp = QueryResponse::default();
    resp.session_id = "remote-accounting".into();
    resp.question = "q".into();
    resp.judge_mode = "heuristic".into();
    resp.status = "ok".into();
    resp.sources_used = sources.into_iter().map(String::from).collect();
    resp.estimated_cost_usd = cost_usd;
    resp.hop_trace = vec![structured_hop(1, attempts, cost_usd)];
    resp
}

async fn run_remote_ledger_case(
    resp: QueryResponse,
    requested_source: &str,
) -> (Vec<String>, u64, f64, f64, Vec<Value>) {
    let dir = tempdir().unwrap();
    let body = serde_json::to_string(&resp).unwrap();
    let (base, _requests) = spawn_server(Arc::new(move |_m, _t, _h| (200, body.clone()))).await;
    let hub = RemoteHubClient::with_urls(vec![base], SecretStore::new());
    let state = dir.path().join("state");
    let budget = CostBudget::new(0.05, false, UsageLedger::new(state.clone())).unwrap();
    let (sources, attempts, reddit_cost, exa_cost) = with_request_budget(budget, async {
        scope_request_source_metrics(async {
            let tracker = wrr::usage_ledger::current_attempt_tracker().unwrap();
            tracker.set_current_hop(1);
            let _ = hub.query_source_evidence(requested_source, "q", 4).await;
            (
                tracker.sources_used(),
                tracker.attempts_for_hop(1),
                tracker.cost_for_provider("composio:reddit"),
                tracker.cost_for_provider("exa"),
            )
        })
        .await
    })
    .await;
    let events = ledger_events(&state);
    (sources, attempts, reddit_cost, exa_cost, events)
}

fn executed_rows_for<'a>(events: &'a [Value], provider: &str) -> Vec<&'a Value> {
    events
        .iter()
        .filter(|e| e.get("executed").and_then(Value::as_bool) == Some(true))
        .filter(|e| e.get("provider_id").and_then(Value::as_str) == Some(provider))
        .collect()
}

fn sum_event_cost(rows: &[&Value]) -> f64 {
    rows.iter()
        .filter_map(|e| e.get("estimated_cost_usd").and_then(Value::as_f64))
        .sum()
}

#[tokio::test]
async fn item2_remote_no_detail_mixed_and_single_source_conserve_micro_cost() {
    let mixed = remote_accounting_response(
        vec!["composio:reddit", "exa"],
        3,
        0.010,
    );
    let (sources, attempts, reddit_cost, exa_cost, events) =
        run_remote_ledger_case(mixed, "exa").await;
    assert!(sources.iter().any(|s| s == "composio:reddit"), "sources={sources:?}");
    assert!(sources.iter().any(|s| s == "exa"), "sources={sources:?}");
    assert_eq!(attempts, 3);
    assert!(reddit_cost.abs() < 1e-12, "mixed free Reddit must carry zero cost, got {reddit_cost}");
    assert!((exa_cost - 0.010).abs() < 1e-12, "paid Exa must carry full $0.010, got {exa_cost}");
    let reddit_rows = executed_rows_for(&events, "composio:reddit");
    let exa_rows = executed_rows_for(&events, "exa");
    assert_eq!(reddit_rows.len(), 1, "events={events:?}");
    assert_eq!(exa_rows.len(), 2, "events={events:?}");
    assert!(sum_event_cost(&reddit_rows).abs() < 1e-12, "events={events:?}");
    assert!((sum_event_cost(&exa_rows) - 0.010).abs() < 1e-12, "events={events:?}");
    assert_eq!(events.iter().filter(|e| e.get("executed").and_then(Value::as_bool) == Some(true)).count(), 3);
    let total_micros = (sum_event_cost(&reddit_rows) * 1_000_000.0).round() as i64
        + (sum_event_cost(&exa_rows) * 1_000_000.0).round() as i64;
    assert_eq!(total_micros, 10_000, "micro USD conservation failed: {events:?}");

    let single = remote_accounting_response(vec!["exa"], 2, 0.010);
    let (sources, attempts, _reddit_cost, exa_cost, events) =
        run_remote_ledger_case(single, "exa").await;
    assert_eq!(sources, vec!["exa".to_string()]);
    assert_eq!(attempts, 2);
    assert!((exa_cost - 0.010).abs() < 1e-12, "tracker must conserve $0.010, got {exa_cost}");
    let exa_rows = executed_rows_for(&events, "exa");
    assert_eq!(exa_rows.len(), 2, "events={events:?}");
    let row_sum = sum_event_cost(&exa_rows);
    assert!((row_sum - 0.010).abs() < 1e-12, "two rows must sum $0.010, got {row_sum}: {events:?}");
    assert_eq!((row_sum * 1_000_000.0).round() as i64, 10_000, "events={events:?}");
}

fn compile_failing_opencli(dir: &Path) -> PathBuf {
    let src = dir.join("mock_opencli_fail.rs");
    std::fs::write(
        &src,
        "fn main() { eprintln!(\"mock opencli business failure\"); std::process::exit(1); }\n",
    )
    .unwrap();
    let bin = dir.join(format!("mock-opencli{}", std::env::consts::EXE_SUFFIX));
    let status = std::process::Command::new("rustc")
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status()
        .expect("rustc must be available for cross-platform mock OpenCLI helper");
    assert!(status.success(), "rustc failed to build mock OpenCLI helper");
    bin
}

fn write_order_opencli_channels(dir: &Path) -> PathBuf {
    let path = dir.join("order-opencli-channels.json");
    std::fs::write(
        &path,
        json!({
            "schema_version": 1,
            "replace_defaults": true,
            "default_paid_locked": false,
            "providers": [{"id": "opencli", "kind": "social", "billing": "free"}],
            "groups": [{
                "id": "group/open",
                "name": "open",
                "routing": "order",
                "members": [{"provider_id": "opencli", "priority": 10}]
            }]
        })
        .to_string(),
    )
    .unwrap();
    path
}

fn opencli_engine(dir: &Path, bin: &Path, channels: Option<&Path>) -> ResearchEngine {
    let secrets = SecretStore::new();
    let registry = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(ProfileConfig::default())
        .with_adapter(Arc::new(OpenCliAdapter::with_bin(
            bin.to_string_lossy().to_string(),
        )));
    let manager = match channels {
        Some(path) => ChannelsManager::from_path(Some(path.to_path_buf())),
        None => ChannelsManager::builtin_only(),
    };
    ResearchEngine::with_components(JudgeMode::Heuristic, secrets, registry)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(Arc::new(manager))
        .with_state_dir(dir.join("state"))
        .with_cache_dir(dir.join("cache"))
}

#[tokio::test]
async fn item3_opencli_launch_failure_zero_and_post_launch_failure_one_for_search_and_escalation() {
    let _lock = ENV_LOCK.lock().await;
    let dir = tempdir().unwrap();
    let missing = dir.path().join(format!("missing-opencli{}", std::env::consts::EXE_SUFFIX));
    assert!(!missing.exists());
    let channels = write_order_opencli_channels(dir.path());
    for (label, explicit, channel_path) in [
        ("search", "opencli", None),
        ("escalation", "group/open", Some(channels.as_path())),
    ] {
        let case_dir = dir.path().join(format!("launch-fail-{label}"));
        std::fs::create_dir_all(&case_dir).unwrap();
        let engine = opencli_engine(&case_dir, &missing, channel_path);
        let resp = engine
            .run_query(QueryOptions {
                question: "hackernews rust".into(),
                judge_mode: JudgeMode::Heuristic,
                delivery_mode: DeliveryMode::Fast,
                explicit_sources: Some(vec![explicit.into()]),
                exclude_sources: vec!["__test_no_auto_open__".into()],
                max_hops: 1,
                allow_paid_providers: false,
                ..Default::default()
            })
            .await
            .unwrap();
        let events = ledger_events(&case_dir.join("state"));
        assert_eq!(resp.hop_trace.first().map(|h| h.attempts), Some(0), "{label}: resp={resp:?}");
        assert!(!resp.sources_used.iter().any(|s| s == "opencli"), "{label}: sources={:?}", resp.sources_used);
        assert!(events.iter().all(|e| e.get("executed").and_then(Value::as_bool) != Some(true)), "{label}: events={events:?}");
    }

    let failing = compile_failing_opencli(dir.path());
    for (label, explicit, channel_path) in [
        ("search", "opencli", None),
        ("escalation", "group/open", Some(channels.as_path())),
    ] {
        let case_dir = dir.path().join(format!("post-launch-fail-{label}"));
        std::fs::create_dir_all(&case_dir).unwrap();
        let engine = opencli_engine(&case_dir, &failing, channel_path);
        let resp = engine
            .run_query(QueryOptions {
                question: "hackernews rust".into(),
                judge_mode: JudgeMode::Heuristic,
                delivery_mode: DeliveryMode::Fast,
                explicit_sources: Some(vec![explicit.into()]),
                exclude_sources: vec!["__test_no_auto_open__".into()],
                max_hops: 1,
                allow_paid_providers: false,
                ..Default::default()
            })
            .await
            .unwrap();
        let events = ledger_events(&case_dir.join("state"));
        assert_eq!(resp.hop_trace.first().map(|h| h.attempts), Some(1), "{label}: resp={resp:?}");
        assert_eq!(resp.sources_used, vec!["opencli".to_string()], "{label}: sources={:?}", resp.sources_used);
        let rows = executed_rows_for(&events, "opencli");
        assert_eq!(rows.len(), 1, "{label}: events={events:?}");
        assert_eq!(events.iter().filter(|e| e.get("executed").and_then(Value::as_bool) == Some(true)).count(), 1, "{label}: events={events:?}");
    }
}

#[tokio::test]
async fn item4_remote_ok_empty_breaker_skip_zero_and_post_execution_source_errors_preserved() {
    let empty = QueryResponse::default();
    let dir = tempdir().unwrap();
    let body = serde_json::to_string(&empty).unwrap();
    let (base, requests) = spawn_server(Arc::new(move |_m, _t, _h| (200, body.clone()))).await;
    let hub = RemoteHubClient::with_urls(vec![base], SecretStore::new());
    let state = dir.path().join("state-empty");
    let budget = CostBudget::new(0.05, false, UsageLedger::new(state.clone())).unwrap();
    let (sources, attempts) = with_request_budget(budget, async {
        scope_request_source_metrics(async {
            let tracker = wrr::usage_ledger::current_attempt_tracker().unwrap();
            tracker.set_current_hop(1);
            let _ = hub.query_source_evidence("exa", "q", 4).await;
            (tracker.sources_used(), tracker.attempts_for_hop(1))
        })
        .await
    })
    .await;
    assert!(sources.is_empty(), "ok-empty must not invent source: {sources:?}");
    assert_eq!(attempts, 0);
    assert_eq!(requests.lock().unwrap().len(), 2, "one health probe plus one query");
    let events = ledger_events(&state);
    assert!(events.iter().all(|e| e.get("executed").and_then(Value::as_bool) != Some(true)), "events={events:?}");

    let breaker_dir = tempdir().unwrap();
    let (auth_base, auth_requests) = spawn_server(Arc::new(move |_m, _t, _h| {
        (401, json!({"error": "unauthorized"}).to_string())
    }))
    .await;
    let auth_hub = RemoteHubClient::with_urls(vec![auth_base], SecretStore::new());
    let auth_state = breaker_dir.path().join("state");
    let auth_budget = CostBudget::new(0.05, false, UsageLedger::new(auth_state.clone())).unwrap();
    let (sources, attempts) = with_request_budget(auth_budget, async {
        scope_request_source_metrics(async {
            let tracker = wrr::usage_ledger::current_attempt_tracker().unwrap();
            tracker.set_current_hop(1);
            let _ = auth_hub.query_source_evidence("exa", "q", 4).await;
            let _ = auth_hub.query_source_evidence("exa", "q", 4).await;
            (tracker.sources_used(), tracker.attempts_for_hop(1))
        })
        .await
    })
    .await;
    assert!(sources.is_empty(), "breaker-skip must not invent source: {sources:?}");
    assert_eq!(attempts, 0);
    assert_eq!(auth_requests.lock().unwrap().len(), 1, "breaker cooldown must skip second upstream HTTP");
    assert!(ledger_events(&auth_state).iter().all(|e| e.get("executed").and_then(Value::as_bool) != Some(true)));

    let errors_dir = tempdir().unwrap();
    let mut resp = QueryResponse::default();
    resp.status = "ok".into();
    resp.sources_used = vec!["exa".into()];
    resp.source_errors.insert("exa".into(), "post-execution upstream failure".into());
    resp.estimated_cost_usd = 0.007;
    resp.hop_trace = vec![structured_hop(1, 2, 0.007)];
    let errors_body = serde_json::to_string(&resp).unwrap();
    let (errors_base, _errors_requests) = spawn_server(Arc::new(move |_m, _t, _h| {
        (200, errors_body.clone())
    }))
    .await;
    let errors_hub = RemoteHubClient::with_urls(vec![errors_base], SecretStore::new());
    let errors_state = errors_dir.path().join("state");
    let errors_budget = CostBudget::new(0.05, false, UsageLedger::new(errors_state.clone())).unwrap();
    let (result_err, sources, attempts, exa_cost) = with_request_budget(errors_budget, async {
        scope_request_source_metrics(async {
            let tracker = wrr::usage_ledger::current_attempt_tracker().unwrap();
            tracker.set_current_hop(1);
            let err = errors_hub.query_source_evidence("exa", "q", 4).await.err();
            (
                err,
                tracker.sources_used(),
                tracker.attempts_for_hop(1),
                tracker.cost_for_provider("exa"),
            )
        })
        .await
    })
    .await;
    assert!(result_err.is_some(), "source_errors must still surface as error");
    assert_eq!(sources, vec!["exa".to_string()]);
    assert_eq!(attempts, 2);
    assert!((exa_cost - 0.007).abs() < 1e-12, "cost={exa_cost}");
    let errors_events = ledger_events(&errors_state);
    let rows = executed_rows_for(&errors_events, "exa");
    assert_eq!(rows.len(), 2, "post-execution errors must preserve two rows");
    let row_sum = sum_event_cost(&rows);
    assert!((row_sum - 0.007).abs() < 1e-12, "rows must sum $0.007, got {row_sum}");
    assert_eq!((row_sum * 1_000_000.0).round() as i64, 7_000);
}

struct SessionProbeStub;

#[async_trait]
impl SourceAdapter for SessionProbeStub {
    fn id(&self) -> &str { "probe" }
    fn display_name(&self) -> &str { "SessionProbeStub" }
    fn dialect_hint(&self) -> &str { "probe" }
    async fn search(&self, _query: &str, _max_results: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        Ok(Vec::new())
    }
    async fn open(&self, _locator: &str, _line_range: Option<(usize, usize)>) -> anyhow::Result<OpenResponse> {
        Err(anyhow::anyhow!("probe is search only"))
    }
}

fn session_reuse_engine(dir: &Path) -> ResearchEngine {
    let secrets = SecretStore::new();
    let registry = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(ProfileConfig::default())
        .with_adapter(Arc::new(SessionProbeStub));
    ResearchEngine::with_components(JudgeMode::Heuristic, secrets, registry)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(Arc::new(ChannelsManager::builtin_only()))
        .with_state_dir(dir.join("state"))
        .with_cache_dir(dir.join("cache"))
}

async fn run_session_reuse_case(session_id: &str, old_hops: Vec<HopTrace>) -> (QueryResponse, Vec<Value>) {
    let dir = tempdir().unwrap();
    let cache = dir.path().join("cache");
    let session_path = wrr::session::SessionLedger::session_path_in(&cache, session_id);
    std::fs::create_dir_all(session_path.parent().unwrap()).unwrap();
    let mut ledger = wrr::session::SessionLedger::new(session_id, "old question");
    ledger.hop_trace = old_hops;
    ledger.save_to(&session_path).unwrap();
    let engine = session_reuse_engine(dir.path());
    let state = dir.path().join("state");
    let resp = engine
        .run_query(QueryOptions {
            question: "rust ownership".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            session_id: Some(session_id.into()),
            explicit_sources: Some(vec!["probe".into()]),
            exclude_sources: vec!["__test_no_auto_open__".into()],
            max_hops: 1,
            allow_paid_providers: false,
            ..Default::default()
        })
        .await
        .unwrap();
    (resp, ledger_events(&state))
}

#[tokio::test]
async fn item6_session_reuse_keeps_old_hops_and_aligns_new_trace_with_ledger() {
    let (resp, events) = run_session_reuse_case("reuse-a", vec![structured_hop(1, 2, 0.010)]).await;
    let attempts: Vec<u64> = resp.hop_trace.iter().map(|h| h.attempts).collect();
    assert_eq!(attempts, vec![2, 1], "old hop must stay 2 and new hop must be 1");
    let new_trace = resp.hop_trace.last().unwrap();
    let probe_rows = executed_rows_for(&events, "probe");
    assert_eq!(probe_rows.len(), 1, "events={events:?}");
    assert_eq!(new_trace.attempts as usize, probe_rows.len());
    assert_eq!(resp.sources_used, vec!["probe".to_string()]);

    let (resp2, events2) = run_session_reuse_case(
        "reuse-b",
        vec![structured_hop(1, 2, 0.010), structured_hop(2, 3, 0.015)],
    )
    .await;
    let attempts2: Vec<u64> = resp2.hop_trace.iter().map(|h| h.attempts).collect();
    assert_eq!(attempts2, vec![2, 3, 1], "old trailing hops must remain unchanged and new hop appended as 1");
    let new_trace2 = resp2.hop_trace.last().unwrap();
    let probe_rows2 = executed_rows_for(&events2, "probe");
    assert_eq!(probe_rows2.len(), 1, "events={events2:?}");
    assert_eq!(new_trace2.attempts as usize, probe_rows2.len());
}

async fn run_remote_attempt_fix_case(
    sources: Vec<&str>,
    meta_pairs: Vec<(&str, Value)>,
    total_attempts: u64,
    total_cost_usd: f64,
) -> (
    Vec<String>,
    u64,
    f64,
    BTreeMap<String, (u64, f64)>,
    Vec<Value>,
) {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let ledger = UsageLedger::new(state.clone());
    let budget = CostBudget::new(0.05, false, ledger).unwrap();
    let source_vec: Vec<String> = sources.iter().map(|s| (*s).to_string()).collect();
    let metadata: BTreeMap<String, Value> = meta_pairs
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    let (used, attempts, cost, per_source) = with_request_budget(budget, async {
        scope_request_source_metrics(async {
            let tracker = wrr::usage_ledger::current_attempt_tracker().unwrap();
            tracker.set_current_hop(1);
            wrr::usage_ledger::with_attempt_phase(wrr::usage_ledger::AttemptPhase::Remote, async {
                wrr::usage_ledger::record_remote_attempts_with_metadata(
                    &source_vec,
                    &metadata,
                    total_attempts,
                    total_cost_usd,
                );
            })
            .await;
            let mut per = BTreeMap::new();
            for id in ["exa", "tikhub-reddit"] {
                per.insert(
                    id.to_string(),
                    (
                        tracker.attempts_for_provider(id),
                        tracker.cost_for_provider(id),
                    ),
                );
            }
            (
                tracker.sources_used(),
                tracker.attempts_for_hop(1),
                tracker.cost_for_hop(1),
                per,
            )
        })
        .await
    })
    .await;
    let events = ledger_events(&state);
    (used, attempts, cost, per_source, events)
}

#[tokio::test]
async fn m2_fix1_remote_paid_sources_order_independent_and_explicit_details_preserved() {
    let (fwd_used, fwd_attempts, fwd_cost, fwd_per, fwd_events) =
        run_remote_attempt_fix_case(vec!["exa", "tikhub-reddit"], vec![], 3, 0.009).await;
    let (rev_used, rev_attempts, rev_cost, rev_per, rev_events) =
        run_remote_attempt_fix_case(vec!["tikhub-reddit", "exa"], vec![], 3, 0.009).await;
    assert_eq!(
        fwd_attempts, 3,
        "forward attempts={fwd_attempts}; events={fwd_events:?}"
    );
    assert_eq!(
        rev_attempts, 3,
        "reverse attempts={rev_attempts}; events={rev_events:?}"
    );
    assert_eq!(
        fwd_per, rev_per,
        "per-source attempts/cost must be order independent: fwd={fwd_per:?} rev={rev_per:?}"
    );
    assert_eq!(fwd_used, rev_used, "sources_used must be order independent");
    assert!((fwd_cost - rev_cost).abs() < 1e-12);
    let fwd_micros: u64 = fwd_events
        .iter()
        .filter_map(|e| e.get("estimated_cost_usd").and_then(Value::as_f64))
        .map(|v| (v * 1_000_000.0).round() as u64)
        .sum();
    let rev_micros: u64 = rev_events
        .iter()
        .filter_map(|e| e.get("estimated_cost_usd").and_then(Value::as_f64))
        .map(|v| (v * 1_000_000.0).round() as u64)
        .sum();
    assert_eq!(fwd_micros, 9_000, "forward events={fwd_events:?}");
    assert_eq!(rev_micros, 9_000, "reverse events={rev_events:?}");
    for events in [&fwd_events, &rev_events] {
        let executed: Vec<&Value> = events
            .iter()
            .filter(|e| e.get("executed").and_then(Value::as_bool) == Some(true))
            .collect();
        assert_eq!(
            executed.len(),
            3,
            "executed rows must match attempts: {events:?}"
        );
        assert!(
            events.iter().all(|e| {
                let p = e.get("provider_id").and_then(Value::as_str).unwrap_or("");
                p == "exa" || p == "tikhub-reddit"
            }),
            "no fake source rows allowed: {events:?}"
        );
    }

    // Partial explicit metadata: last source reports 1 attempt and $0.003; must not be overwritten.
    let (_used, attempts, _cost, per, events) = run_remote_attempt_fix_case(
        vec!["exa", "tikhub-reddit"],
        vec![(
            "tikhub-reddit",
            json!({"attempts": 1, "estimated_cost_usd": 0.003}),
        )],
        3,
        0.009,
    )
    .await;
    assert_eq!(attempts, 3, "events={events:?}");
    let (exa_attempts, exa_cost) = per["exa"];
    let (tikhub_attempts, tikhub_cost) = per["tikhub-reddit"];
    assert_eq!(
        exa_attempts, 2,
        "remaining attempts must go to the unexplicit source: {per:?}"
    );
    assert_eq!(
        tikhub_attempts, 1,
        "explicit last source attempts=1 must stay 1: {per:?}"
    );
    assert!(
        (tikhub_cost - 0.003).abs() < 1e-12,
        "explicit amount must stay unchanged: {per:?}"
    );
    assert!(
        (exa_cost - 0.006).abs() < 1e-12,
        "reported remainder must conserve: {per:?}"
    );
    assert_eq!(
        executed_rows_for(&events, "exa").len(),
        2,
        "events={events:?}"
    );
    assert_eq!(
        executed_rows_for(&events, "tikhub-reddit").len(),
        1,
        "events={events:?}"
    );

    // All explicit amounts present with positive reported remainder: preserve both source
    // amounts and keep unattributed remainder in its own non-executed row.
    let (_used, attempts, cost, per, events) = run_remote_attempt_fix_case(
        vec!["exa", "tikhub-reddit"],
        vec![
            ("exa", json!({"attempts": 1, "estimated_cost_usd": 0.003})),
            (
                "tikhub-reddit",
                json!({"attempts": 1, "estimated_cost_usd": 0.003}),
            ),
        ],
        2,
        0.009,
    )
    .await;
    assert_eq!(
        attempts, 2,
        "explicit attempt sums must be preserved: {events:?}"
    );
    assert!(
        (cost - 0.009).abs() < 1e-12,
        "tracker total cost must stay conservative: {cost}"
    );
    let (exa_attempts, exa_cost) = per["exa"];
    let (tikhub_attempts, tikhub_cost) = per["tikhub-reddit"];
    assert_eq!(
        (exa_attempts, tikhub_attempts),
        (1, 1),
        "explicit attempts changed: {per:?}"
    );
    assert!(
        (exa_cost - 0.003).abs() < 1e-12,
        "explicit exa amount changed: {per:?}"
    );
    assert!(
        (tikhub_cost - 0.003).abs() < 1e-12,
        "explicit tikhub amount changed: {per:?}"
    );
    assert_eq!(
        executed_rows_for(&events, "exa").len(),
        1,
        "events={events:?}"
    );
    assert_eq!(
        executed_rows_for(&events, "tikhub-reddit").len(),
        1,
        "events={events:?}"
    );
    assert!(
        events.iter().any(|e| {
            e.get("executed").and_then(Value::as_bool) == Some(false)
                && e.get("provider_id").and_then(Value::as_str) != Some("exa")
                && e.get("provider_id").and_then(Value::as_str) != Some("tikhub-reddit")
                && (e
                    .get("estimated_cost_usd")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0)
                    * 1_000_000.0)
                    .round() as u64
                    == 3_000
        }),
        "positive unattributed cost remainder must be its own non-executed row: {events:?}"
    );
}

fn compile_slow_mock(dir: &Path, name: &str, sleep_ms: u64) -> PathBuf {
    let src = dir.join(format!("{name}.rs"));
    std::fs::write(
        &src,
        format!(
            "fn main() {{ std::thread::sleep(std::time::Duration::from_millis({sleep_ms})); }}\n"
        ),
    )
    .unwrap();
    let bin = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    let status = std::process::Command::new("rustc")
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status()
        .expect("rustc must be available for cross-platform mock CLI helper");
    assert!(
        status.success(),
        "rustc failed to build slow mock CLI helper"
    );
    bin
}

#[tokio::test]
async fn m2_fix2_opencli_spawn_boundary_records_timeout_cancel_all_launch_paths() {
    let _lock = ENV_LOCK.lock().await;
    let dir = tempdir().unwrap();
    let slow = compile_slow_mock(dir.path(), "slow-cli", 3_000);
    let slow_s = slow.to_string_lossy().to_string();

    // Tier A opencli adapter cancellation after spawn.
    let state_a = dir.path().join("state-tier-a");
    let budget_a = CostBudget::new(0.05, false, UsageLedger::new(state_a.clone())).unwrap();
    let (timed_out, sources, attempts) = with_request_budget(budget_a, async {
        scope_request_source_metrics(async {
            let tracker = wrr::usage_ledger::current_attempt_tracker().unwrap();
            let adapter = OpenCliAdapter::with_bin(slow_s.clone());
            let res = tokio::time::timeout(
                std::time::Duration::from_millis(800),
                adapter.search("rust", 2),
            )
            .await;
            (
                res.is_err(),
                tracker.sources_used(),
                tracker.attempts_for_hop(0),
            )
        })
        .await
    })
    .await;
    assert!(timed_out, "slow opencli must be cancelled by outer timeout");
    assert_eq!(
        attempts, 1,
        "spawned tier A process must be recorded before output wait"
    );
    assert_eq!(sources, vec!["opencli".to_string()]);
    assert_eq!(
        executed_rows_for(&ledger_events(&state_a), "opencli").len(),
        1
    );

    // OpenCLI WeChat Tier B launch path.
    let state_w = dir.path().join("state-weixin");
    let budget_w = CostBudget::new(0.05, false, UsageLedger::new(state_w.clone())).unwrap();
    let (timed_out, sources, attempts) = with_request_budget(budget_w, async {
        scope_request_source_metrics(async {
            let tracker = wrr::usage_ledger::current_attempt_tracker().unwrap();
            let profile = ProfileConfig {
                disable_remote_fallback: true,
                allow_opencli_weixin_in_isolated: true,
                ..Default::default()
            };
            let adapter = OpenCliWeixinAdapter::with_bin(slow_s.clone()).with_profile(profile);
            let res = tokio::time::timeout(
                std::time::Duration::from_millis(800),
                adapter.search("rust", 2),
            )
            .await;
            (
                res.is_err(),
                tracker.sources_used(),
                tracker.attempts_for_hop(0),
            )
        })
        .await
    })
    .await;
    assert!(timed_out, "slow weixin must be cancelled by outer timeout");
    assert_eq!(
        attempts, 1,
        "spawned weixin process must be recorded before output wait"
    );
    assert_eq!(sources, vec!["opencli:weixin".to_string()]);
    assert_eq!(
        executed_rows_for(&ledger_events(&state_w), "opencli:weixin").len(),
        1
    );

    // Agent-Reach launch path.
    let state_r = dir.path().join("state-agent-reach");
    let budget_r = CostBudget::new(0.05, false, UsageLedger::new(state_r.clone())).unwrap();
    let (timed_out, sources, attempts) = with_request_budget(budget_r, async {
        scope_request_source_metrics(async {
            let tracker = wrr::usage_ledger::current_attempt_tracker().unwrap();
            let adapter = AgentReachAdapter::with_bin(slow_s.clone());
            let res = tokio::time::timeout(
                std::time::Duration::from_millis(800),
                adapter.search("rust", 2),
            )
            .await;
            (
                res.is_err(),
                tracker.sources_used(),
                tracker.attempts_for_hop(0),
            )
        })
        .await
    })
    .await;
    assert!(
        timed_out,
        "slow agent-reach must be cancelled by outer timeout"
    );
    assert_eq!(
        attempts, 1,
        "spawned agent-reach process must be recorded before output wait"
    );
    assert_eq!(sources, vec!["agent_reach".to_string()]);
    assert_eq!(
        executed_rows_for(&ledger_events(&state_r), "agent_reach").len(),
        1
    );

    // Engine search and escalation paths both retain 1 attempt/1 row on cancellation.
    let channels = write_order_opencli_channels(dir.path());
    for (label, explicit, channel_path) in [
        ("search", "opencli", None),
        ("escalation", "group/open", Some(channels.as_path())),
    ] {
        let case_dir = dir.path().join(format!("cancel-{label}"));
        std::fs::create_dir_all(&case_dir).unwrap();
        let engine = opencli_engine(&case_dir, &slow, channel_path);
        let res = tokio::time::timeout(
            std::time::Duration::from_millis(800),
            engine.run_query(QueryOptions {
                question: "hackernews rust".into(),
                judge_mode: JudgeMode::Heuristic,
                delivery_mode: DeliveryMode::Fast,
                explicit_sources: Some(vec![explicit.into()]),
                exclude_sources: vec!["__test_no_auto_open__".into()],
                max_hops: 1,
                allow_paid_providers: false,
                ..Default::default()
            }),
        )
        .await;
        assert!(
            res.is_err(),
            "{label}: slow engine query must hit outer timeout"
        );
        let events = ledger_events(&case_dir.join("state"));
        let rows = executed_rows_for(&events, "opencli");
        assert_eq!(
            rows.len(),
            1,
            "{label}: spawned process must retain 1 row: {events:?}"
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| e.get("executed").and_then(Value::as_bool) == Some(true))
                .count(),
            1,
            "{label}: exactly one executed row expected: {events:?}"
        );
    }
}

fn write_remote_wrr_channels(dir: &Path, base: &str) -> PathBuf {
    let path = dir.join("channels-remote-wrr.json");
    std::fs::write(
        &path,
        json!({
            "schema_version": 1,
            "replace_defaults": true,
            "default_paid_locked": false,
            "providers": [{
                "id": "remote:mock-hub",
                "preset": "remote-wrr",
                "url": base
            }],
            "groups": [{
                "id": "group/remote",
                "routing": "order",
                "members": [{"provider_id": "remote:mock-hub", "priority": 10}]
            }]
        })
        .to_string(),
    )
    .unwrap();
    path
}

async fn run_remote_wrr_cascade_case(
    dir: &Path,
    body_resp: &QueryResponse,
    explicit: &str,
) -> (QueryResponse, Vec<Value>, Vec<String>) {
    let body = serde_json::to_string(body_resp).unwrap();
    let (base, requests) = spawn_server(Arc::new(move |method, target, _head| {
        if method == "GET" && target.starts_with("/v1/health") {
            (200, json!({"status": "ok", "version": "0.4.0"}).to_string())
        } else if method == "POST" && target.starts_with("/v1/query") {
            (200, body.clone())
        } else {
            (404, "{}".to_string())
        }
    }))
    .await;
    let channels = write_remote_wrr_channels(dir, &base);
    let secrets = SecretStore::new();
    let hub = RemoteHubClient::with_urls(vec![], secrets.clone());
    let registry = SourceRegistry::with_remote_hub(secrets.clone(), HashMap::new(), hub);
    let engine = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, registry)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(Arc::new(ChannelsManager::from_path(Some(channels))))
        .with_state_dir(dir.join("state"))
        .with_cache_dir(dir.join("cache"));
    let resp = engine
        .run_query(QueryOptions {
            question: "rust remote cascade".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec![explicit.into()]),
            exclude_sources: vec!["__test_no_auto_open__".into()],
            max_hops: 1,
            allow_paid_providers: true,
            max_cost_usd: Some(0.05),
            ..Default::default()
        })
        .await
        .unwrap();
    let events = ledger_events(&dir.join("state"));
    let captured = requests.lock().unwrap().clone();
    (resp, events, captured)
}

#[tokio::test]
async fn m2_fix3_remote_wrr_cascade_never_adds_wrapper_attempt_search_and_escalation() {
    let empty = {
        let mut r = QueryResponse::default();
        r.status = "ok".into();
        r.judge_mode = "heuristic".into();
        r.delivery_mode = "fast".into();
        r
    };
    let exa = {
        let mut r = QueryResponse::default();
        r.status = "ok".into();
        r.judge_mode = "heuristic".into();
        r.delivery_mode = "fast".into();
        r.sources_used = vec!["exa".into()];
        r.estimated_cost_usd = 0.005;
        r.hop_trace = vec![structured_hop(1, 1, 0.005)];
        r.evidence = vec![EvidenceItem::new(
            "exa",
            "https://exa.example/remote",
            "Remote Exa Result",
            "remote exa evidence body",
            wrr::types::EvidenceTier::Primary,
            wrr::types::ReadDepth::FullText,
        )];
        r
    };
    for (label, explicit) in [
        ("search", "remote:mock-hub"),
        ("escalation", "group/remote"),
    ] {
        let empty_dir = tempdir().unwrap();
        let (resp, events, requests) =
            run_remote_wrr_cascade_case(empty_dir.path(), &empty, explicit).await;
        assert!(
            requests.iter().any(|r| {
                let lower = r.to_ascii_lowercase();
                lower.starts_with("post /v1/query") && lower.contains("x-wrr-hop: 1")
            }),
            "{label}: empty case must actually cascade to remote hub: {requests:?}"
        );
        assert!(
            resp.sources_used.is_empty(),
            "{label}: empty remote response must have no sources: {:?}",
            resp.sources_used
        );
        assert_eq!(
            resp.hop_trace.iter().map(|h| h.attempts).sum::<u64>(),
            0,
            "{label}: empty remote response must have 0 attempts: {:?}",
            resp.hop_trace
        );
        assert!(
            events
                .iter()
                .all(|e| e.get("executed").and_then(Value::as_bool) != Some(true)),
            "{label}: empty remote response must write no executed rows: {events:?}"
        );

        let exa_dir = tempdir().unwrap();
        let (resp, events, requests) =
            run_remote_wrr_cascade_case(exa_dir.path(), &exa, explicit).await;
        assert!(
            requests.iter().any(|r| {
                let lower = r.to_ascii_lowercase();
                lower.starts_with("post /v1/query") && lower.contains("x-wrr-hop: 1")
            }),
            "{label}: exa case must actually cascade to remote hub: {requests:?}"
        );
        assert_eq!(
            resp.sources_used,
            vec!["exa".to_string()],
            "{label}: wrapper must not add a source: {:?}",
            resp.sources_used
        );
        assert_eq!(
            resp.hop_trace.iter().map(|h| h.attempts).sum::<u64>(),
            1,
            "{label}: only inner Exa attempt may be counted: {:?}",
            resp.hop_trace
        );
        let exa_rows = executed_rows_for(&events, "exa");
        assert_eq!(exa_rows.len(), 1, "{label}: events={events:?}");
        assert_eq!(
            events
                .iter()
                .filter(|e| e.get("executed").and_then(Value::as_bool) == Some(true))
                .count(),
            1,
            "{label}: exactly one executed row expected: {events:?}"
        );
        assert!(
            executed_rows_for(&events, "remote:mock-hub").is_empty(),
            "{label}: wrapper must never write its own attempt row: {events:?}"
        );
    }
}
