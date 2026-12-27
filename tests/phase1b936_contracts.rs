//! Offline TempDir regression contracts for phase1b936:
//! status/result_class compatibility, context-aware classification, and safe session GC.

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::tempdir;
use wrr::channels::ChannelsManager;
use wrr::decision::JudgeMode;
use wrr::provider::{BreakerState, ProviderRuntime};
use wrr::secrets::SecretStore;
use wrr::session::{acquire_file_lock, gc_cache};
use wrr::sources::{SourceAdapter, SourceRegistry};
use wrr::telemetry::{
    classify_error, read_operations_from, record_operation_to, rotate_operations_log_in,
    OPERATIONS_ROTATE_BYTES,
};
use wrr::types::{DeliveryMode, EvidenceItem, EvidenceTier, FaultClass, QueryResponse, ReadDepth};
use wrr::verify::{QueryOptions, ResearchEngine};

struct ErrAdapter {
    id: &'static str,
    msg: &'static str,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl SourceAdapter for ErrAdapter {
    fn id(&self) -> &str { self.id }
    fn display_name(&self) -> &str { self.id }
    fn dialect_hint(&self) -> &str { "offline test adapter" }
    async fn search(&self, _query: &str, _max_results: usize) -> Result<Vec<EvidenceItem>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(anyhow!("{}", self.msg))
    }
}

struct EmptyAdapter {
    id: &'static str,
}

#[async_trait]
impl SourceAdapter for EmptyAdapter {
    fn id(&self) -> &str { self.id }
    fn display_name(&self) -> &str { self.id }
    fn dialect_hint(&self) -> &str { "offline test adapter" }
    async fn search(&self, _query: &str, _max_results: usize) -> Result<Vec<EvidenceItem>> {
        Ok(Vec::new())
    }
}

struct EvidenceAdapter {
    id: &'static str,
}

#[async_trait]
impl SourceAdapter for EvidenceAdapter {
    fn id(&self) -> &str { self.id }
    fn display_name(&self) -> &str { self.id }
    fn dialect_hint(&self) -> &str { "offline test adapter" }
    async fn search(&self, _query: &str, _max_results: usize) -> Result<Vec<EvidenceItem>> {
        let mut item = EvidenceItem::new(
            self.id,
            "https://example.org/phase1b936/evidence",
            "Rust concurrency architecture comparison notes",
            "Rust ownership and Go goroutines differ in memory safety and scheduling architecture.",
            EvidenceTier::Primary,
            ReadDepth::SnippetOnly,
        );
        item.relevance_score = 0.95;
        Ok(vec![item])
    }
}

fn make_engine(
    cache: &Path,
    state: &Path,
    adapter: Arc<dyn SourceAdapter>,
) -> ResearchEngine {
    let secrets = SecretStore::from_in_memory(HashMap::new());
    let registry = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_adapter(adapter);
    ResearchEngine::with_components(JudgeMode::Heuristic, secrets, registry)
        .with_cache_dir(cache)
        .with_state_dir(state)
        .with_channels_manager(Arc::new(ChannelsManager::builtin_only()))
}

fn query_opts(question: &str, source: &str) -> QueryOptions {
    QueryOptions {
        question: question.to_string(),
        judge_mode: JudgeMode::Heuristic,
        delivery_mode: DeliveryMode::Fast,
        explicit_sources: Some(vec![source.to_string()]),
        max_hops: 1,
        ..Default::default()
    }
}

#[test]
fn classify_error_uses_word_boundary_and_context_and_rejects_negatives() {
    let positives: &[(&str, FaultClass, &str)] = &[
        ("missing LINEAR_API_KEY", FaultClass::MissingConfig, "missing_config"),
        ("provider binary not installed", FaultClass::MissingConfig, "missing_config"),
        ("HTTP 401 Unauthorized", FaultClass::ExpiredAuthOrSession, "expired_auth_or_session"),
        ("upstream returned status 403 forbidden", FaultClass::ExpiredAuthOrSession, "expired_auth_or_session"),
        ("session expired while refreshing", FaultClass::ExpiredAuthOrSession, "expired_auth_or_session"),
        ("extension auth failed", FaultClass::ExpiredAuthOrSession, "expired_auth_or_session"),
        ("bridge unreachable", FaultClass::UpstreamDegraded, "fetch_bridge_error"),
        ("extension session expired", FaultClass::ExpiredAuthOrSession, "expired_auth_or_session"),
        ("HTTP/1.1 429 Too Many Requests", FaultClass::UpstreamDegraded, "http_429_rate_limited"),
        ("HTTP 502 Bad Gateway", FaultClass::UpstreamDegraded, "upstream_http_5xx"),
        ("upstream status=503", FaultClass::UpstreamDegraded, "upstream_http_5xx"),
        ("HTTP 432 quota response", FaultClass::UpstreamDegraded, "quota_exhausted"),
        ("quota 432", FaultClass::UpstreamDegraded, "quota_exhausted"),
        ("request timed out after 30s", FaultClass::UpstreamDegraded, "timeout"),
    ];
    for (text, class, reason) in positives {
        let (got_class, got_reason) = classify_error(text);
        assert_eq!(got_class, *class, "text={text}");
        assert_eq!(got_reason, *reason, "text={text}");
    }

    let negatives = [
        "ordinary response mentions token budget 1234567890 and status ok",
        "see https://example.invalid/status/503/code/401 for docs",
        "trace id 401 403 429 502 503 without status context",
        "research session about bridge extension browser APIs",
        "quota sample 14321",
        "quota trace id 14321 completed",
        "missing evidence in this dataset",
        "HTTP 200 OK with healthy upstream",
    ];
    for text in negatives {
        let (class, reason) = classify_error(text);
        assert_eq!(class, FaultClass::LocalFault, "text={text}");
        assert_eq!(reason, "runtime_error", "text={text}");
    }
}

#[tokio::test]
async fn explicit_unique_open_breaker_is_filtered_but_reports_open_zero_attempts() {
    let root = tempdir().unwrap();
    let cache = root.path().join("cache");
    let state = root.path().join("state");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&state).unwrap();
    let now_ms = Utc::now().timestamp_millis().max(0) as u128;
    let mut runtime = ProviderRuntime::default();
    runtime.state = BreakerState::Open;
    runtime.opened_at_ms = Some(now_ms);
    runtime.accounting.last_fault = "timeout".to_string();
    let map = HashMap::from([("exa".to_string(), runtime)]);
    fs::write(
        cache.join("provider_runtime.json"),
        serde_json::to_vec(&map).unwrap(),
    )
    .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let engine = make_engine(
        &cache,
        &state,
        Arc::new(ErrAdapter {
            id: "exa",
            msg: "must not be called while breaker is open",
            calls: calls.clone(),
        }),
    );
    let resp = engine
        .run_query(query_opts("rust ownership open breaker", "exa"))
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0, "open breaker must make zero requests");
    assert_eq!(resp.status, "degraded");
    assert_eq!(
        resp.source_metadata["exa"]["skip_reason"],
        "skipped:breaker_open"
    );
    let trace = &resp.hop_trace[0];
    assert_eq!(trace.attempts, 0);
    assert_eq!(trace.cost_usd, 0.0);
    assert_eq!(trace.breaker_state, "open");
    assert_eq!(trace.result_class, "empty_upstream_error");
}

fn write_session(dir: &Path, name: &str, days_ago: i64) {
    let stamp = (Utc::now() - Duration::days(days_ago)).to_rfc3339();
    fs::write(
        dir.join(format!("{name}.json")),
        serde_json::to_vec_pretty(&json!({
            "session_id": name,
            "updated_at": stamp,
            "created_at": stamp,
            "ledger": {}
        }))
        .unwrap(),
    )
    .unwrap();
}

#[test]
fn gc_tempdir_mixed_state_dry_run_zero_mutation_then_apply_cleans_safely() {
    let root = tempdir().unwrap();
    let cache = root.path().join("cache");
    let sessions = cache.join("sessions");
    fs::create_dir_all(&sessions).unwrap();

    write_session(&sessions, "expired", 30);
    fs::write(sessions.join("expired.lock"), b"").unwrap();
    write_session(&sessions, "held", 30);
    write_session(&sessions, "fresh", 1);
    fs::write(sessions.join("fresh.lock"), b"").unwrap();
    fs::write(sessions.join("orphan.lock"), b"").unwrap();
    fs::write(sessions.join("active_orphan.lock"), b"").unwrap();
    fs::write(cache.join("operations.jsonl"), b"{\"event\":\"keep\"}\n").unwrap();

    let held_guard = acquire_file_lock(&sessions.join("held.lock")).unwrap();
    let active_orphan_guard = acquire_file_lock(&sessions.join("active_orphan.lock")).unwrap();

    let before: HashMap<String, Vec<u8>> = fs::read_dir(&sessions)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (e.file_name().to_string_lossy().to_string(), fs::read(e.path()).unwrap())
        })
        .collect();

    let dry = gc_cache(&cache, 14, false).unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.days, 14);
    assert_eq!(dry.sessions_scanned, 3);
    assert_eq!(dry.expired_sessions, 1);
    assert_eq!(dry.expired_sessions_removed, 0);
    assert_eq!(dry.skipped_held_sessions, 1);
    assert_eq!(dry.orphan_locks, 1);
    assert_eq!(dry.orphan_locks_removed, 0);
    assert_eq!(dry.skipped_active_locks, 1);
    assert!(!dry.operations_rotated);

    let after_dry: HashMap<String, Vec<u8>> = fs::read_dir(&sessions)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (e.file_name().to_string_lossy().to_string(), fs::read(e.path()).unwrap())
        })
        .collect();
    assert_eq!(before, after_dry, "dry-run must not modify any session/lock file");
    assert_eq!(fs::read(cache.join("operations.jsonl")).unwrap(), b"{\"event\":\"keep\"}\n");

    let applied = gc_cache(&cache, 14, true).unwrap();
    assert!(!applied.dry_run);
    assert_eq!(applied.expired_sessions, 1);
    assert_eq!(applied.expired_sessions_removed, 1);
    assert_eq!(applied.skipped_held_sessions, 1);
    assert_eq!(applied.orphan_locks, 1);
    assert_eq!(applied.orphan_locks_removed, 1);
    assert_eq!(applied.skipped_active_locks, 1);
    assert!(!sessions.join("expired.json").exists());
    assert!(!sessions.join("expired.lock").exists());
    assert!(!sessions.join("orphan.lock").exists());
    assert!(sessions.join("held.json").exists());
    assert!(sessions.join("held.lock").exists());
    assert!(sessions.join("fresh.json").exists());
    assert!(sessions.join("fresh.lock").exists());
    assert!(sessions.join("active_orphan.lock").exists());
    drop(held_guard);
    drop(active_orphan_guard);
}

#[test]
fn gc_rotates_operations_log_only_on_apply_and_preserves_bounded_archives() {
    let root = tempdir().unwrap();
    let cache = root.path().join("cache");
    fs::create_dir_all(&cache).unwrap();
    let big = vec![b'x'; (OPERATIONS_ROTATE_BYTES + 1) as usize];
    fs::write(cache.join("operations.jsonl"), &big).unwrap();
    fs::write(cache.join("operations.jsonl.1"), b"archive1").unwrap();
    fs::write(cache.join("operations.jsonl.2"), b"archive2").unwrap();
    fs::write(cache.join("operations.jsonl.3"), b"archive3").unwrap();

    let dry = rotate_operations_log_in(&cache, OPERATIONS_ROTATE_BYTES, false).unwrap();
    assert!(dry.rotated);
    assert_eq!(dry.bytes, big.len() as u64);
    assert_eq!(fs::read(cache.join("operations.jsonl")).unwrap(), big);
    assert_eq!(fs::read(cache.join("operations.jsonl.1")).unwrap(), b"archive1");

    let applied = gc_cache(&cache, 14, true).unwrap();
    assert!(applied.operations_rotated);
    assert_eq!(applied.operations_archive.as_deref(), Some("operations.jsonl.1"));
    assert_eq!(fs::metadata(cache.join("operations.jsonl")).unwrap().len(), 0);
    assert_eq!(fs::read(cache.join("operations.jsonl.1")).unwrap(), big);
    assert_eq!(fs::read(cache.join("operations.jsonl.2")).unwrap(), b"archive1");
    assert_eq!(fs::read(cache.join("operations.jsonl.3")).unwrap(), b"archive2");

    record_operation_to(
        &cache.join("operations.jsonl"),
        "exa",
        12,
        false,
        FaultClass::UpstreamDegraded,
        "timeout",
        "provider timed out",
    )
    .unwrap();
    let events = read_operations_from(&cache.join("operations.jsonl"));
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].reason_code, "timeout");
}

#[tokio::test]
async fn query_old_json_compatibility_and_status_result_class_distinctions() {
    assert_eq!(QueryResponse::status_for_outcome(&None, 2, false), "ok_with_gaps");
    assert_eq!(QueryResponse::status_for_outcome(&None, 0, true), "degraded");
    assert_eq!(QueryResponse::status_for_outcome(&None, 0, false), "ok");

    let root = tempdir().unwrap();
    let engine = make_engine(
        &root.path().join("cache"),
        &root.path().join("state"),
        Arc::new(EmptyAdapter { id: "exa" }),
    );
    let resp = engine
        .run_query(query_opts("rust ownership", "exa"))
        .await
        .unwrap();
    assert!(resp.hop_trace.iter().all(|h| h.result_class == "empty_verified"));
    let expected_status = if resp.open_gaps.is_empty() { "ok" } else { "ok_with_gaps" };
    assert_eq!(resp.status, expected_status);

    let mut legacy = serde_json::to_value(&resp).unwrap();
    legacy.as_object_mut().unwrap().remove("status");
    for trace in legacy.get_mut("hop_trace").unwrap().as_array_mut().unwrap() {
        trace.as_object_mut().unwrap().remove("result_class");
    }
    let decoded: QueryResponse = serde_json::from_value(legacy).unwrap();
    assert_eq!(decoded.status, "ok");
    assert!(decoded.hop_trace.iter().all(|h| h.result_class == "empty"));

    let mut old_status = serde_json::to_value(&resp).unwrap();
    old_status.as_object_mut().unwrap().insert("status".into(), Value::String("ok".into()));
    let decoded_old: QueryResponse = serde_json::from_value(old_status).unwrap();
    assert_eq!(decoded_old.status, "ok");
}

#[tokio::test]
async fn query_timeout_and_open_breaker_report_degraded_empty_upstream_error() {
    let root = tempdir().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let engine = make_engine(
        &root.path().join("cache"),
        &root.path().join("state"),
        Arc::new(ErrAdapter {
            id: "exa",
            msg: "provider request timed out after 30s",
            calls: calls.clone(),
        }),
    );
    let timeout_resp = engine
        .run_query(query_opts("rust ownership timeout", "exa"))
        .await
        .unwrap();
    assert_eq!(timeout_resp.status, "degraded");
    assert_eq!(timeout_resp.source_errors.get("exa").map(String::as_str), Some("timeout"));
    assert!(timeout_resp.hop_trace.iter().all(|h| h.result_class == "empty_upstream_error"));

    let mut last = timeout_resp;
    let mut saw_breaker_skip = false;
    for i in 0..4 {
        last = engine
            .run_query(query_opts(&format!("rust ownership breaker {i}"), "exa"))
            .await
            .unwrap();
        let metadata = serde_json::to_string(&last.source_metadata).unwrap();
        if metadata.contains("skipped:breaker_open") {
            saw_breaker_skip = true;
            break;
        }
    }
    assert!(saw_breaker_skip || calls.load(Ordering::SeqCst) >= 3);
    if saw_breaker_skip {
        assert_eq!(last.status, "degraded");
        assert!(last.hop_trace.iter().all(|h| h.result_class == "empty_upstream_error"));
    }
}

#[tokio::test]
async fn query_open_gaps_reports_ok_with_gaps_and_observed_trace() {
    let root = tempdir().unwrap();
    let engine = make_engine(
        &root.path().join("cache"),
        &root.path().join("state"),
        Arc::new(EvidenceAdapter { id: "github" }),
    );
    let mut opts = query_opts(
        "compare rust and go concurrency architecture differences",
        "github",
    );
    opts.max_hops = 2;
    opts.delivery_mode = DeliveryMode::Auto;
    opts.deep = true;
    let resp = engine.run_query(opts).await.unwrap();
    assert!(!resp.open_gaps.is_empty(), "expected unresolved gap for single-family complex comparison");
    assert_eq!(resp.status, "ok_with_gaps");
    assert!(resp.hop_trace.iter().any(|h| h.result_class == "observed"));
}

fn wrr_cli(root: &Path) -> Command {
    let config = root.join("profile.json");
    fs::write(&config, json!({}).to_string()).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wrr"));
    cmd.env_clear()
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("WRR_CACHE_DIR", root.join("cache"))
        .env("WRR_STATE_DIR", root.join("state"))
        .env("WRR_CHANNELS_FILE", root.join("missing-channels.json"))
        .env("WRR_CALLER_KEYS_FILE", root.join("missing-caller-keys.json"))
        .env("WRR_PROFILE_PATH", config);
    for key in ["SystemRoot", "TEMP", "TMP", "PATHEXT"] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    cmd
}

#[test]
fn cli_gc_defaults_to_dry_run_14_days_and_apply_is_explicit() {
    let root = tempdir().unwrap();
    let cache = root.path().join("cache");
    let sessions = cache.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    write_session(&sessions, "old20", 20);
    write_session(&sessions, "fresh10", 10);
    fs::write(sessions.join("orphan.lock"), b"").unwrap();

    let dry_out = wrr_cli(root.path()).args(["gc", "--json"]).output().unwrap();
    assert!(dry_out.status.success(), "stderr={}", String::from_utf8_lossy(&dry_out.stderr));
    let dry_report: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_report["dry_run"], true);
    assert_eq!(dry_report["days"], 14);
    assert!(sessions.join("old20.json").exists());
    assert!(sessions.join("orphan.lock").exists());

    let apply_out = wrr_cli(root.path()).args(["gc", "--apply", "--json"]).output().unwrap();
    assert!(apply_out.status.success(), "stderr={}", String::from_utf8_lossy(&apply_out.stderr));
    let apply_report: Value = serde_json::from_slice(&apply_out.stdout).unwrap();
    assert_eq!(apply_report["dry_run"], false);
    assert_eq!(apply_report["days"], 14);
    assert!(!sessions.join("old20.json").exists());
    assert!(!sessions.join("orphan.lock").exists());
    assert!(sessions.join("fresh10.json").exists());

    write_session(&sessions, "old2", 2);
    write_session(&sessions, "freshnow", 0);
    let custom = wrr_cli(root.path())
        .args(["gc", "--days", "1", "--apply", "--json"])
        .output()
        .unwrap();
    assert!(custom.status.success());
    assert!(!sessions.join("old2.json").exists());
    assert!(sessions.join("freshnow.json").exists());
}
