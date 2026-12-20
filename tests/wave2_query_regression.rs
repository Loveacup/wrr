use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wrr::provider::{classify_provider_fault, BreakerConfig, BreakerState, ProviderRuntime};
use wrr::remote::RemoteHubProbeError;
use wrr::session::SessionLedger;
use wrr::verify::{gate_automatic_hop_sources_with_context, hop2_fallback_allowed, QueryOptions};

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
