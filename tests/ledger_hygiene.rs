//! Behavior-seam regression tests for ledger anti-pollution, isolated profile
//! `cache_dir` / `state_dir` precedence, and `fetch_bridge` half-open reprobe gating.
//! Fully offline and cross-platform (macOS + Windows MSVC).

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wrr::channels::ChannelsManager;
use wrr::decision::JudgeMode;
use wrr::health_ledger::{
    load_health_ledger, load_limit_notices, now_epoch_ms, record_outcome_at,
    BridgeFreshnessRecord, BRIDGE_EMPTY_SHELL_REPROBE_SECS,
};
use wrr::profile::ProfileConfig;
use wrr::provider::{load_provider_runtime_readonly, BreakerState, ProviderRuntime};
use wrr::secrets::SecretStore;
use wrr::sources::mcporter::run_mcporter_call;
use wrr::sources::{SourceAdapter, SourceRegistry};
use wrr::telemetry::read_operations_from;
use wrr::types::{DeliveryMode, EvidenceItem};
use wrr::verify::{QueryOptions, ResearchEngine};

static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct EnvGuard {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

impl EnvGuard {
    fn set(pairs: &[(&'static str, &str)]) -> Self {
        let mut saved = Vec::with_capacity(pairs.len());
        for &(k, v) in pairs {
            saved.push((k, std::env::var_os(k)));
            std::env::set_var(k, v);
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, prev) in self.saved.drain(..).rev() {
            match prev {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
}

struct StubErrAdapter {
    id: &'static str,
    err_msg: &'static str,
}

#[async_trait]
impl SourceAdapter for StubErrAdapter {
    fn id(&self) -> &str {
        self.id
    }

    fn display_name(&self) -> &str {
        self.id
    }

    fn dialect_hint(&self) -> &str {
        "stub adapter for offline regression test"
    }

    async fn search(&self, _query: &str, _max_results: usize) -> Result<Vec<EvidenceItem>> {
        Err(anyhow!("{}", self.err_msg))
    }
}

fn rfc3339_from_ms(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let nsecs = ((ms % 1000) * 1_000_000) as u32;
    DateTime::<Utc>::from_timestamp(secs, nsecs)
        .expect("valid timestamp")
        .to_rfc3339()
}

fn dir_stats(root: &Path) -> (usize, u64) {
    let mut entries = 0usize;
    let mut bytes = 0u64;
    let Ok(rd) = fs::read_dir(root) else {
        return (0, 0);
    };
    for entry in rd.flatten() {
        entries += 1;
        let p = entry.path();
        if p.is_dir() {
            let (sub_entries, sub_bytes) = dir_stats(&p);
            entries += sub_entries;
            bytes += sub_bytes;
        } else if let Ok(meta) = p.metadata() {
            bytes += meta.len();
        }
    }
    (entries, bytes)
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return buf;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 65536 {
            return buf;
        }
    }
    let headers = String::from_utf8_lossy(&buf[..header_end]);
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    buf
}

async fn spawn_mock_bridge(adapter_id: &'static str) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let counter = counter.clone();
            tokio::spawn(async move {
                let _req = read_http_request(&mut stream).await;
                counter.fetch_add(1, Ordering::SeqCst);
                let body = json!({
                    "id": adapter_id,
                    "items": [{
                        "url": "https://en.wikipedia.org/wiki/Rust_(programming_language)",
                        "title": "Rust",
                        "excerpt": "Systems programming language focused on safety and concurrency."
                    }]
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, hits)
}

fn load_bridge_profile(port: u16, dir: &Path, cache_dir: Option<&Path>, isolated: bool) -> ProfileConfig {
    let example_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/fetch_bridge_manifest.example.json");
    let raw = fs::read_to_string(&example_path).unwrap();
    let manifest_path = dir.join("manifest.json");
    fs::write(&manifest_path, &raw).unwrap();
    let entries: Vec<Value> = serde_json::from_str(&raw).unwrap();
    ProfileConfig {
        disable_remote_fallback: isolated,
        allow_anonymous_fetch_bridge: isolated,
        cache_dir: cache_dir.map(|p| p.to_string_lossy().to_string()),
        fetch_bridge: Some(
            serde_json::from_value(json!({
                "port": port,
                "manifest": manifest_path,
                "grants": entries
            }))
            .unwrap(),
        ),
        ..Default::default()
    }
}

#[tokio::test]
async fn test_non_upstream_local_config_failures_never_pollute_runtime_or_ledger() {
    let _env_guard = ENV_LOCK.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let missing_catalog = tmp.path().join("nonexistent-secret-segment").join("catalog.json");
    let _vars = EnvGuard::set(&[(
        "WRR_MCPORTER_CATALOG",
        missing_catalog.to_str().unwrap(),
    )]);

    // 1. Direct mcporter call fails fast with missing_config without spawning a subprocess or leaking path.
    let err = run_mcporter_call("exa.web_search_exa", json!({"query": "rust"}))
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(err, "missing_config: mcporter catalog not found");
    assert!(!err.contains("nonexistent-secret-segment"));

    // 2. Direct health ledger calls ignore non-upstream local/skip codes before locking or writing.
    let clean_state = tmp.path().join("clean_state");
    fs::create_dir_all(&clean_state).unwrap();
    let now = now_epoch_ms();
    for code in [
        "missing_config",
        "optional_unconfigured",
        "local_config",
        "skipped:breaker_open",
        "skipped:quota_exhausted",
    ] {
        for _ in 0..5 {
            record_outcome_at(&clean_state, "exa", "exa", 5, false, Some(code), now).unwrap();
        }
    }
    assert!(!clean_state.join("health-ledger.json").exists());
    assert!(!clean_state.join("limit-notices.json").exists());
    assert!(!clean_state.join("health-ledger.lock").exists());

    // 3. Full ResearchEngine loop: exa, brave, composio:yousearch, tavily fail 5 times each.
    let cache_dir = tmp.path().join("cache");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    let seeded_runtime = json!({
        "github": {
            "state": "closed",
            "consecutive_failures": 0,
            "opened_at_ms": null,
            "accounting": {
                "attempts": 4,
                "successes": 4,
                "failures": 0,
                "empty_results": 0,
                "timeout_count": 0,
                "total_latency_ms": 120,
                "total_cost_usd": 0.0,
                "slow_count": 0,
                "last_fault": "",
                "recent_latencies_ms": [30, 30, 30, 30],
                "last_attempted_ms": 1700000000000u64
            },
            "config": {
                "failure_threshold": 3,
                "cooldown": { "secs": 30, "nanos": 0 }
            }
        }
    });
    fs::write(
        cache_dir.join("provider_runtime.json"),
        serde_json::to_vec_pretty(&seeded_runtime).unwrap(),
    )
    .unwrap();

    let seeded_ledger = json!({
        "github": {
            "quota_group": "github",
            "samples_24h": [
                { "ts_ms": now.saturating_sub(2000), "latency_ms": 40, "ok": true },
                { "ts_ms": now.saturating_sub(1000), "latency_ms": 35, "ok": true }
            ],
            "last_ok_at": rfc3339_from_ms(now.saturating_sub(1000)),
            "last_error_at": null,
            "last_error_code": null,
            "consecutive_failures": 0,
            "limit_notice": null
        }
    });
    fs::write(
        state_dir.join("health-ledger.json"),
        serde_json::to_vec_pretty(&seeded_ledger).unwrap(),
    )
    .unwrap();

    let secrets = SecretStore::from_in_memory(HashMap::new());
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new());
    let eng = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, reg)
        .with_cache_dir(&cache_dir)
        .with_state_dir(&state_dir)
        .with_channels_manager(Arc::new(ChannelsManager::builtin_only()));

    // Snapshot after setup (with_cache_dir loads/rewrites provider_runtime.json once).
    let runtime_before = fs::read(cache_dir.join("provider_runtime.json")).unwrap();
    let ledger_before = fs::read(state_dir.join("health-ledger.json")).unwrap();

    for i in 0..5 {
        let resp = eng
            .run_query(QueryOptions {
                question: format!("rust local config anti pollution run {i}"),
                judge_mode: JudgeMode::Heuristic,
                delivery_mode: DeliveryMode::Fast,
                explicit_sources: Some(vec![
                    "exa".into(),
                    "brave".into(),
                    "composio:yousearch".into(),
                    "tavily".into(),
                ]),
                allow_paid_providers: true,
                max_hops: 1,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(resp.source_errors.get("exa").map(String::as_str), Some("missing_config"), "run {i}: {:?}", resp.source_errors);
        assert_eq!(resp.source_errors.get("brave").map(String::as_str), Some("missing_config"), "run {i}: {:?}", resp.source_errors);
        assert_eq!(resp.source_errors.get("tavily").map(String::as_str), Some("missing_config"), "run {i}: {:?}", resp.source_errors);
        assert_eq!(
            resp.source_errors.get("composio:yousearch").map(String::as_str),
            Some("optional_unconfigured"),
            "run {i}: {:?}",
            resp.source_errors
        );
    }

    assert_eq!(
        fs::read(cache_dir.join("provider_runtime.json")).unwrap(),
        runtime_before,
        "provider_runtime.json must not be rewritten by non-upstream failures"
    );
    let runtime = load_provider_runtime_readonly(&cache_dir);
    for id in ["exa", "brave", "composio:yousearch", "tavily"] {
        assert!(!runtime.contains_key(id), "{id} leaked into provider_runtime.json");
    }
    let gh_rt = runtime.get("github").expect("seeded github runtime preserved");
    assert_eq!(gh_rt.state, BreakerState::Closed);
    assert_eq!(gh_rt.accounting.attempts, 4);
    assert_eq!(gh_rt.accounting.successes, 4);
    assert_eq!(gh_rt.consecutive_failures, 0);

    assert_eq!(
        fs::read(state_dir.join("health-ledger.json")).unwrap(),
        ledger_before,
        "health-ledger.json must remain byte-for-byte identical"
    );
    let ledger = load_health_ledger(&state_dir);
    for id in ["exa", "brave", "composio:yousearch", "tavily"] {
        assert!(!ledger.contains_key(id), "{id} leaked into health-ledger.json");
    }
    let gh_led = ledger.get("github").expect("seeded github ledger preserved");
    assert_eq!(gh_led.samples_24h.len(), 2);
    assert_eq!(gh_led.consecutive_failures, 0);

    assert!(
        !state_dir.join("limit-notices.json").exists(),
        "limit-notices.json must not be created by non-upstream failures"
    );

    // Observability invariant: operations.jsonl still records the sanitized reason codes.
    let ops = read_operations_from(&cache_dir.join("operations.jsonl"));
    assert!(ops.iter().any(|e| e.channel == "exa" && e.reason_code == "missing_config"));
    assert!(ops.iter().any(|e| e.channel == "brave" && e.reason_code == "missing_config"));
    assert!(ops.iter().any(|e| e.channel == "tavily" && e.reason_code == "missing_config"));
    assert!(ops.iter().any(|e| e.channel == "composio:yousearch" && e.reason_code == "optional_unconfigured"));
}

#[tokio::test]
async fn test_real_upstream_faults_still_open_breakers_and_write_limit_notices() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("cache");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    let secrets = SecretStore::from_in_memory(HashMap::new());
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_adapter(Arc::new(StubErrAdapter {
            id: "tavily",
            err_msg: "Tavily HTTP 429 rate limited",
        }))
        .with_adapter(Arc::new(StubErrAdapter {
            id: "exa",
            err_msg: "Exa HTTP 402 quota_exhausted",
        }))
        .with_adapter(Arc::new(StubErrAdapter {
            id: "brave",
            err_msg: "source 'brave' timed out",
        }))
        .with_adapter(Arc::new(StubErrAdapter {
            id: "bocha",
            err_msg: "Bocha HTTP 503 service unavailable",
        }));

    let eng = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, reg)
        .with_cache_dir(&cache_dir)
        .with_state_dir(&state_dir)
        .with_channels_manager(Arc::new(ChannelsManager::builtin_only()));

    let run = |src: &'static str, idx: usize| {
        let eng = &eng;
        async move {
            eng.run_query(QueryOptions {
                question: format!("upstream fault regression {src} {idx}"),
                judge_mode: JudgeMode::Heuristic,
                delivery_mode: DeliveryMode::Fast,
                explicit_sources: Some(vec![src.into()]),
                allow_paid_providers: true,
                max_hops: 1,
                ..Default::default()
            })
            .await
            .unwrap()
        }
    };

    run("tavily", 0).await;
    run("exa", 0).await;
    for i in 0..3 {
        run("brave", i).await;
        run("bocha", i).await;
    }

    let now = now_epoch_ms();
    let runtime = load_provider_runtime_readonly(&cache_dir);
    let ledger = load_health_ledger(&state_dir);
    let notices = load_limit_notices(&state_dir);

    let tv_rt = runtime.get("tavily").unwrap();
    assert_eq!(tv_rt.state, BreakerState::Open);
    assert_eq!(tv_rt.accounting.last_fault, "rate_limited");
    let tv_notice = notices.get("tavily").unwrap();
    assert_eq!(tv_notice.kind, "cooldown_429");
    assert!(tv_notice.is_active(now));
    assert_eq!(ledger.get("tavily").unwrap().samples_24h.len(), 1);
    assert!(!ledger.get("tavily").unwrap().samples_24h[0].ok);

    let exa_rt = runtime.get("exa").unwrap();
    assert_eq!(exa_rt.state, BreakerState::Open);
    assert_eq!(exa_rt.accounting.last_fault, "quota_exhausted");
    let exa_notice = notices.get("exa").unwrap();
    assert_eq!(exa_notice.kind, "quota_exhausted");
    assert!(exa_notice.is_active(now));

    let brave_rt = runtime.get("brave").unwrap();
    assert_eq!(brave_rt.state, BreakerState::Open);
    assert_eq!(brave_rt.consecutive_failures, 3);
    assert_eq!(brave_rt.accounting.last_fault, "timeout");
    let brave_notice = notices.get("brave").unwrap();
    assert_eq!(brave_notice.kind, "cooldown_429");
    assert!(brave_notice.is_active(now));
    assert_eq!(ledger.get("brave").unwrap().samples_24h.len(), 3);
    assert!(ledger.get("brave").unwrap().samples_24h.iter().all(|s| !s.ok));

    let bocha_rt = runtime.get("bocha").unwrap();
    assert_eq!(bocha_rt.state, BreakerState::Open);
    assert_eq!(bocha_rt.consecutive_failures, 3);
    assert_eq!(bocha_rt.accounting.last_fault, "upstream_error");
    let bocha_notice = notices.get("bocha").unwrap();
    assert_eq!(bocha_notice.kind, "cooldown_429");
    assert!(bocha_notice.is_active(now));
    assert_eq!(ledger.get("bocha").unwrap().samples_24h.len(), 3);
    assert!(ledger.get("bocha").unwrap().samples_24h.iter().all(|s| !s.ok));
}

#[tokio::test]
async fn test_isolated_profile_cache_dir_beats_inherited_wrr_cache_dir_zero_prod_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let sim_prod_dir = tmp.path().join("sim_prod");
    let isolated_cache = tmp.path().join("isolated_cache");
    let empty_bin = tmp.path().join("empty_bin");
    for d in [&home, &sim_prod_dir, &isolated_cache, &empty_bin] {
        fs::create_dir_all(d).unwrap();
    }

    let (port, hits) = spawn_mock_bridge("bridge:wiki_en").await;
    let profile = load_bridge_profile(port, tmp.path(), Some(&isolated_cache), true);
    let profile_path = tmp.path().join("isolated-profile.json");
    fs::write(&profile_path, serde_json::to_vec_pretty(&profile).unwrap()).unwrap();

    let run_cli = |args: &[&'static str]| {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_wrr"));
        cmd.env_clear()
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("PATH", &empty_bin)
            .env("WRR_PROFILE_PATH", &profile_path)
            .env("WRR_CACHE_DIR", &sim_prod_dir)
            .env("WRR_CHANNELS_FILE", tmp.path().join("missing-channels.json"))
            .env("WRR_LOCAL_BASE_URL", "http://127.0.0.1:0")
            .args(args);
        for k in ["SystemRoot", "TEMP", "TMP", "PATHEXT"] {
            if let Some(v) = std::env::var_os(k) {
                cmd.env(k, v);
            }
        }
        cmd
    };

    let doc_out = run_cli(&["doctor", "--json"]).output().await.unwrap();
    assert!(
        doc_out.status.success(),
        "doctor failed: stderr={}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    let cache_path = PathBuf::from(doc_json["cache_path"].as_str().unwrap());
    assert!(
        cache_path.starts_with(&isolated_cache),
        "expected cache_path under {}, got {}",
        isolated_cache.display(),
        cache_path.display()
    );

    let q_out = run_cli(&[
        "query",
        "rust",
        "--sources",
        "bridge:wiki_en",
        "--judge",
        "heuristic",
        "--mode",
        "fast",
        "--json",
    ])
    .output()
    .await
    .unwrap();
    assert!(
        q_out.status.success(),
        "query failed: stderr={}",
        String::from_utf8_lossy(&q_out.stderr)
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "stdout={} stderr={}",
        String::from_utf8_lossy(&q_out.stdout),
        String::from_utf8_lossy(&q_out.stderr)
    );

    let (prod_entries, prod_bytes) = dir_stats(&sim_prod_dir);
    assert_eq!(prod_entries, 0, "simulated prod dir must have 0 entries");
    assert_eq!(prod_bytes, 0, "simulated prod dir must have 0 bytes written");

    for file in [
        "health.json",
        "provider_runtime.json",
        "operations.jsonl",
        "health-ledger.json",
    ] {
        assert!(
            isolated_cache.join(file).is_file(),
            "expected {} inside isolated cache_dir",
            file
        );
    }
}

#[tokio::test]
async fn test_bridge_freshness_is_blocking_now_and_half_open_reprobe_admission() {
    assert_eq!(BRIDGE_EMPTY_SHELL_REPROBE_SECS, 900);
    let base_ts = "2026-12-26T00:00:00Z";
    let base_ms = DateTime::parse_from_rfc3339(base_ts)
        .unwrap()
        .timestamp_millis() as u64;

    let blocked = BridgeFreshnessRecord {
        empty_shell_200: true,
        stale: false,
        last_checked_at: Some(base_ts.into()),
        ..Default::default()
    };
    assert!(blocked.is_blocking_now(base_ms + 899_999));
    assert!(!blocked.is_blocking_now(base_ms + 900_000));
    assert!(!blocked.is_blocking_now(base_ms + 900_001));

    let missing_ts = BridgeFreshnessRecord {
        empty_shell_200: true,
        stale: true,
        last_checked_at: None,
        ..Default::default()
    };
    assert!(missing_ts.is_blocking_now(base_ms + 10_000_000));

    let bad_ts = BridgeFreshnessRecord {
        empty_shell_200: false,
        stale: true,
        last_checked_at: Some("not-rfc3339".into()),
        ..Default::default()
    };
    assert!(bad_ts.is_blocking_now(base_ms + 10_000_000));

    let healthy_none = BridgeFreshnessRecord {
        empty_shell_200: false,
        stale: false,
        last_checked_at: None,
        ..Default::default()
    };
    assert!(!healthy_none.is_blocking_now(base_ms));
    let healthy_recent = BridgeFreshnessRecord {
        empty_shell_200: false,
        stale: false,
        last_checked_at: Some(base_ts.into()),
        ..Default::default()
    };
    assert!(!healthy_recent.is_blocking_now(base_ms + 1_000));

    // End-to-end admission test against a loopback counting mock bridge.
    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("cache");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    let (port, hits) = spawn_mock_bridge("bridge:wiki_en").await;
    let profile = load_bridge_profile(port, tmp.path(), None, false);
    let secrets = SecretStore::from_in_memory(HashMap::new());
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new());
    let eng = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, reg)
        .with_cache_dir(&cache_dir)
        .with_state_dir(&state_dir)
        .with_channels_manager(Arc::new(ChannelsManager::builtin_only()))
        .with_profile(profile);

    let now = now_epoch_ms();
    // Recent empty_shell_200 (60s ago) must block admission.
    fs::write(
        state_dir.join("bridge-freshness.json"),
        json!({
            "bridge:wiki_en": {
                "last_checked_at": rfc3339_from_ms(now.saturating_sub(60_000)),
                "empty_shell_200": true,
                "stale": true,
                "total_requests": 3,
                "success_count": 0,
                "consecutive_empty_200": 3
            }
        })
        .to_string(),
    )
    .unwrap();
    let blocked_resp = eng
        .run_query(QueryOptions {
            question: "rust".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["bridge:wiki_en".into()]),
            max_hops: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        blocked_resp.source_metadata["bridge:wiki_en"]["skip_reason"],
        "skipped:empty_shell"
    );
    assert_eq!(blocked_resp.status, "degraded");
    assert_eq!(blocked_resp.hop_trace[0].result_class, "empty_upstream_error");
    assert_eq!(blocked_resp.hop_trace[0].attempts, 0);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // Aged empty_shell_200 (901s ago) must allow a half-open reprobe.
    fs::write(
        state_dir.join("bridge-freshness.json"),
        json!({
            "bridge:wiki_en": {
                "last_checked_at": rfc3339_from_ms(now.saturating_sub(901_000)),
                "empty_shell_200": true,
                "stale": true,
                "total_requests": 3,
                "success_count": 0,
                "consecutive_empty_200": 3
            }
        })
        .to_string(),
    )
    .unwrap();
    let reprobe_resp = eng
        .run_query(QueryOptions {
            question: "rust".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["bridge:wiki_en".into()]),
            max_hops: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(
        reprobe_resp
            .evidence
            .iter()
            .any(|e| e.source == "bridge:wiki_en"),
        "expected half-open reprobe to succeed and return bridge:wiki_en evidence"
    );
}

#[tokio::test]
async fn test_explicit_unique_bridge_open_group_breaker_reports_open_zero_attempts() {
    let _env_guard = ENV_LOCK.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("cache");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    let (port, hits) = spawn_mock_bridge("bridge:wiki_en").await;
    let profile = load_bridge_profile(port, tmp.path(), None, false);
    let secrets = SecretStore::from_in_memory(HashMap::new());
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new());
    let eng = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, reg)
        .with_cache_dir(&cache_dir)
        .with_state_dir(&state_dir)
        .with_channels_manager(Arc::new(ChannelsManager::builtin_only()))
        .with_profile(profile);

    let now = now_epoch_ms() as u128;
    let mut runtime = ProviderRuntime::default();
    runtime.state = BreakerState::Open;
    runtime.opened_at_ms = Some(now);
    runtime.accounting.last_fault = "timeout".to_string();
    let map = HashMap::from([("@quota:wikimedia".to_string(), runtime)]);
    fs::write(
        cache_dir.join("provider_runtime.json"),
        serde_json::to_vec(&map).unwrap(),
    )
    .unwrap();

    let resp = eng
        .run_query(QueryOptions {
            question: "rust".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["bridge:wiki_en".into()]),
            max_hops: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(resp.status, "degraded");
    assert_eq!(
        resp.source_metadata["bridge:wiki_en"]["skip_reason"],
        "skipped:breaker_open"
    );
    let trace = &resp.hop_trace[0];
    assert_eq!(trace.attempts, 0);
    assert_eq!(trace.cost_usd, 0.0);
    assert_eq!(trace.breaker_state, "open");
    assert_eq!(trace.result_class, "empty_upstream_error");
}
