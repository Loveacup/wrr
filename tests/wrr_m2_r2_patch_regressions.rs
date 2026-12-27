//! M2 R2 targeted patch regression tests (items 1-7).
//! Every test is intended to run on both macOS and Windows MSVC with no hidden platform gates.
use serde_json::{json, Value};
use std::collections::HashMap;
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
use wrr::sources::composio::{ComposioClient, ComposioRedditAdapter};
use wrr::sources::exa::ExaDirectAdapter;
use wrr::sources::mcporter::{run_mcporter_call, TikHubAdapter};
use wrr::sources::wave_a_apis::ValyuAdapter;
use wrr::sources::web_extract::CaptchaRequiredError;
use wrr::sources::{SourceAdapter, SourceRegistry};
use wrr::status::{build_status_report, StatusView};
use wrr::types::{DeliveryMode, OpenOptions};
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
