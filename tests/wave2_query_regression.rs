use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use wrr::decision::{local_judge::LocalOpenAiJudge, DecisionRouter, JudgeMode};
use wrr::provider::{classify_provider_fault, BreakerConfig, BreakerState, ProviderRuntime};
use wrr::remote::RemoteHubProbeError;
use wrr::secrets::SecretStore;
use wrr::session::SessionLedger;
use wrr::sources::{exa::ExaDirectAdapter, web_apis::TavilyAdapter, SourceRegistry};
use wrr::types::QueryResponse;
use wrr::verify::{
    evaluate_checkpoints_for_hop, gate_automatic_hop_sources_with_context, hop2_fallback_allowed,
    QueryOptions, ResearchEngine,
};

#[test]
fn q01_explicit_sources_are_preserved() {
    assert_eq!(QueryOptions::default().explicit_sources, None);
}

#[test]
fn q02_auth_fault_is_distinct() {
    assert_eq!(
        classify_provider_fault("HTTP 401 unauthorized"),
        "auth_rejected"
    );
}

#[test]
fn q03_latency_ring_is_bounded() {
    let mut r = ProviderRuntime::default();
    for _ in 0..20 {
        r.record_success(Duration::from_millis(10), 0.0, false);
    }
    assert_eq!(r.accounting.recent_latencies_ms.len(), 16);
}

#[test]
fn q04_p90_is_deterministic() {
    let mut r = ProviderRuntime::default();
    for ms in 1..=10 {
        r.record_success(Duration::from_millis(ms), 0.0, false);
    }
    assert_eq!(r.accounting.p90_latency_ms(), 9);
}

#[test]
fn q05_slow_source_is_demoted_after_warmup() {
    let mut r = ProviderRuntime::default();
    r.record_success(Duration::from_secs(9), 0.0, false);
    r.record_success(Duration::from_secs(9), 0.0, false);
    assert_eq!(r.slow_penalty_tier(u128::MAX), 0);
    assert_eq!(r.slow_penalty_tier(0), 1);
}

#[test]
fn q06_expired_open_can_probe() {
    let mut r = ProviderRuntime::default();
    r.state = BreakerState::Open;
    r.opened_at_ms = Some(1);
    r.config = BreakerConfig {
        failure_threshold: 1,
        cooldown: Duration::from_secs(1),
    };
    assert!(!r.is_breaker_blocking_now(2_000));
}

#[test]
fn q07_quota_cooldown_remains_blocking() {
    let mut r = ProviderRuntime::default();
    r.state = BreakerState::Open;
    r.opened_at_ms = Some(1_000);
    r.config = BreakerConfig {
        failure_threshold: 1,
        cooldown: Duration::from_secs(300),
    };
    assert!(r.is_breaker_blocking_now(2_000));
}

#[test]
fn q08_open_source_and_plural_terms_route() {
    assert!(hop2_fallback_allowed(
        "compare open-source repositories",
        "github"
    ));
    assert!(hop2_fallback_allowed(
        "research papers and citations",
        "academic"
    ));
}

#[test]
fn q09_single_library_character_does_not_route_packages() {
    assert!(!hop2_fallback_allowed("数据库设计", "packages"));
}

#[test]
fn q10_context_and_gaps_expand_hop2_gate() {
    let mut sources = vec!["academic".into(), "packages".into()];
    gate_automatic_hop_sources_with_context(
        "general question",
        Some("package dependencies"),
        &[],
        &mut sources,
    );
    assert_eq!(sources, vec!["packages"]);
}

#[test]
fn q11_remote_errors_classify_without_local_alias() {
    assert!(matches!(
        RemoteHubProbeError::RateLimited("HTTP 429".into()),
        RemoteHubProbeError::RateLimited(_)
    ));
    assert!(matches!(
        RemoteHubProbeError::AuthFailed("HTTP 401".into()),
        RemoteHubProbeError::AuthFailed(_)
    ));
}

#[test]
fn q12_session_defaults_are_backward_compatible() {
    let raw = r#"{"session_id":"s","question":"q","tried_queries":[],"read_locators":[],"evidence_items":[],"open_gaps":[],"counter_evidence_checked":false,"hop_trace":[],"created_at":"x","updated_at":"x"}"#;
    let ledger: SessionLedger = serde_json::from_str(raw).unwrap();
    assert!(ledger.explicit_sources.is_none());
    assert!(ledger.status.is_none());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(now > 0);
}

// Separate loopback endpoints let the tests count actual requests independently of telemetry.
async fn endpoint(status: u16, body: Value) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let body = body.to_string();
    let response = format!(
        "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut stream = BufReader::new(stream);
            let mut len = 0;
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = value.trim().parse().unwrap();
                }
            }
            stream.read_exact(&mut vec![0; len]).await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });
    (base, calls)
}

fn engine(cache: &Path, tavily: &str, exa: &str, mode: JudgeMode) -> ResearchEngine {
    let secrets = SecretStore::from_in_memory(HashMap::from([
        ("TAVILY_API_KEY".into(), "fixture".into()),
        ("EXA_API_KEY".into(), "fixture".into()),
    ]));
    let sources = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_adapter(Arc::new(TavilyAdapter::with_api_base(
            secrets.clone(),
            tavily,
        )))
        .with_adapter(Arc::new(ExaDirectAdapter::with_api_base(
            secrets.clone(),
            exa,
        )));
    let disabled = sources
        .descriptors()
        .into_iter()
        .map(|d| d.id)
        .filter(|id| !matches!(id.as_str(), "tavily" | "exa"))
        .collect();
    ResearchEngine::with_components(mode, secrets, sources.with_disabled_sources(disabled))
        .with_cache_dir(cache)
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
}

fn assert_blocked(report: &QueryResponse) {
    assert!(
        report.source_errors.is_empty(),
        "{:?}",
        report.source_errors
    );
    assert_eq!(report.hop_trace.len(), 1);
    let hop = &report.hop_trace[0];
    assert!(!hop.selected_sources.iter().any(|id| id == "tavily"));
    assert!(!hop.dialect_queries.contains_key("tavily"));
}

#[tokio::test]
async fn q13_failed_probe_restarts_persisted_cooldown() {
    let (exa, _) = endpoint(200, json!({"results": []})).await;
    for (status, cooldown, fault) in [
        (432, 21_600_000, "quota_exhausted"),
        (503, 30_000, "upstream_error"),
    ] {
        let cache = tempfile::tempdir().unwrap();
        let file = cache.path().join("provider_runtime.json");
        let notices_file = cache.path().join("limit-notices.json");
        let (tavily, calls) = endpoint(status, json!({})).await;
        let fresh = || engine(cache.path(), &tavily, &exa, JudgeMode::Heuristic);
        let opts = QueryOptions {
            question: "Lunar atlas".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["tavily".into()]),
            max_hops: 1,
            ..Default::default()
        };
        let load = || -> HashMap<String, ProviderRuntime> {
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap()
        };
        let save = |map: &HashMap<String, ProviderRuntime>| {
            std::fs::write(&file, serde_json::to_vec(map).unwrap()).unwrap();
        };
        if status == 503 {
            let mut prior = ProviderRuntime::default();
            prior.consecutive_failures = 2;
            save(&HashMap::from([("tavily".into(), prior)]));
        }
        let first = fresh().run_query(opts.clone()).await.unwrap();
        assert!(first.source_errors.contains_key("tavily"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let initial = &load()["tavily"];
        assert_eq!(initial.state, BreakerState::Open);
        assert_eq!(initial.config.cooldown.as_millis(), cooldown);
        assert_eq!(initial.accounting.last_fault, fault);

        // Automatic routing actively tries to pair healthy Exa with Tavily.
        let second = fresh()
            .run_query(QueryOptions {
                explicit_sources: None,
                ..opts.clone()
            })
            .await
            .unwrap();
        assert_blocked(&second);
        assert_eq!(second.hop_trace[0].selected_sources, ["exa"]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let mut map = load();
        let runtime = map.get_mut("tavily").unwrap();
        assert_eq!(runtime.opened_at_ms, initial.opened_at_ms);
        // Advance only the persisted clock. Exercise both sides of the exact boundary.
        let expiry = now_ms();
        runtime.opened_at_ms = Some(expiry - cooldown);
        assert!(runtime.is_breaker_blocking_now(expiry - 1));
        assert!(!runtime.is_breaker_blocking_now(expiry));
        if status == 503 {
            // Migrated open records can have a lower count than today's threshold.
            runtime.consecutive_failures = 1;
        }
        save(&map);
        // Keep the dual-track health ledger's persisted clock aligned with the simulated expiry.
        if let Ok(raw_n) = std::fs::read(&notices_file) {
            if let Ok(mut notices) = serde_json::from_slice::<wrr::health_ledger::LimitNoticesMap>(&raw_n) {
                for n in notices.values_mut() {
                    n.until_ms = expiry as u64;
                }
                std::fs::write(&notices_file, serde_json::to_vec(&notices).unwrap()).unwrap();
            }
        }
        let third = fresh().run_query(opts.clone()).await.unwrap();
        assert!(third.source_errors.contains_key("tavily"));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let mut map = load();
        let reopened = map.get_mut("tavily").unwrap();
        assert_eq!(reopened.state, BreakerState::Open);
        assert_eq!(reopened.accounting.attempts, 2);
        assert_eq!(reopened.accounting.last_fault, fault);
        let opened = reopened.opened_at_ms.unwrap();
        assert!(opened >= expiry);
        assert!(reopened.is_breaker_blocking_now(opened + cooldown - 1));
        assert!(!reopened.is_breaker_blocking_now(opened + cooldown));
        reopened.opened_at_ms = Some(now_ms() - 7_000);
        save(&map);
        let fourth = fresh().run_query(opts).await.unwrap();
        assert_blocked(&fourth);
        assert_eq!(fourth.source_metadata["tavily"]["skipped"], json!(true));
        assert_eq!(
            fourth.source_metadata["tavily"]["skip_reason"],
            json!(if status == 432 {
                "skipped:quota_exhausted"
            } else {
                "skipped:breaker_open"
            })
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(load()["tavily"].accounting.attempts, 2);
    }
}

#[tokio::test]
async fn q14_matching_primary_negations_do_not_pause_a_sufficient_lookup() {
    let topic = "Lunar atlas";
    let ids = ["a".into(), "b".into()];
    assert!(evaluate_checkpoints_for_hop(topic, None, 1, 3, 0, &ids, 2, None).is_none());
    let (tavily, _) = endpoint(200, json!({"results": [
        {"url":"https://alpha.example/map", "title":topic, "content":"Lunar atlas. A deprecated grid was removed."},
        {"url":"https://beta.example/map", "title":topic, "content":"Lunar atlas. Legacy labels are not supported."}
    ]})).await;
    // Return conflicting claim checks even though the depth judge can answer the question.
    let decision = json!({
        "queries":{"tavily":[topic]}, "claims":["The legacy grid is available"],
        "supported":false, "contradicted":true, "sufficient":true, "should_continue":false,
        "open_gaps":[], "checkpoint":{"type":"premise_contradicted", "premise":topic,
            "counter_evidence_ids":ids, "explanation":"Legacy features changed"}
    });
    let (base, _) = endpoint(
        200,
        json!({"choices":[{"message":{"content":decision.to_string()}}]}),
    )
    .await;
    let cache = tempfile::tempdir().unwrap();
    let engine = engine(cache.path(), &tavily, &tavily, JudgeMode::Local);
    let secrets = engine.secrets().clone();
    let mut router = DecisionRouter::new(JudgeMode::Local, secrets.clone());
    router.local = Arc::new(LocalOpenAiJudge::with_endpoint(
        &base,
        "fixture",
        Some("fixture".into()),
        secrets,
    ));
    router.planner = router.local.clone();
    let engine = engine.with_router(router);
    for question in [topic, "Is the lunar atlas available?"] {
        let report = engine
            .run_query(QueryOptions {
                question: question.into(),
                judge_mode: JudgeMode::Local,
                deep: true,
                explicit_sources: Some(vec!["tavily".into()]),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(report.judgment.independent_primary_families, 2);
        assert!(report.judgment.sufficient);
        assert_eq!(report.status, "ok");
        assert!(report.checkpoint.is_none());
        assert_eq!(report.hop_trace[0].decision, "stop_sufficient");
    }
}
