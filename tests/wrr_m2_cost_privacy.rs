//! M2 cross-platform behavioral contracts: integer micro-USD per-request cost caps,
//! append-only privacy-safe usage ledger, verification-wall fail-closed, and status privacy.
//! Every test here runs on both macOS and Windows MSVC (no cfg(unix) test hiding).

use async_trait::async_trait;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::tempdir;
use wrr::channels::{parse_and_validate_channels, ChannelsManager,};
use wrr::decision::JudgeMode;
use wrr::profile::ProfileConfig;
use wrr::secrets::SecretStore;
use wrr::sources::web_extract::CaptchaRequiredError;
use wrr::sources::{SourceAdapter, SourceRegistry};
use wrr::status::{build_status_report, StatusReport, StatusView};
use wrr::types::{DeliveryMode, EvidenceItem, EvidenceTier, OpenResponse, ReadDepth};
use wrr::usage_ledger::{
    resolve_cost_cap_usd, usd_to_micros_checked, validate_explicit_max_cost_usd,
    CostCapConfig, UsageLedger, DEFAULT_DEEP_COST_CAP_USD,
    DEFAULT_STANDARD_COST_CAP_USD, HARD_COST_CAP_USD,
};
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

struct StubSearch {
    id: String,
    calls: Arc<AtomicUsize>,
    result: StubSearchResult,
    delay_ms: u64,
}
enum StubSearchResult {
    Items,
    Captcha,
}
#[async_trait]
impl SourceAdapter for StubSearch {
    fn id(&self) -> &str {
        &self.id
    }
    fn display_name(&self) -> &str {
        "StubM2"
    }
    fn dialect_hint(&self) -> &str {
        "stub"
    }
    async fn search(&self, _q: &str, _max: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.delay_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(self.delay_ms)).await;
        }
        match self.result {
            StubSearchResult::Items => Ok(vec![evidence(&self.id, "cost-cap")]),
            StubSearchResult::Captcha => Err(anyhow::anyhow!(
                "captcha_required: verification wall from {}",
                self.id
            )),
        }
    }
}

struct StubOpen {
    id: String,
    calls: Arc<AtomicUsize>,
    captcha_metadata: bool,
}
#[async_trait]
impl SourceAdapter for StubOpen {
    fn id(&self) -> &str {
        &self.id
    }
    fn display_name(&self) -> &str {
        "StubOpenM2"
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
        Ok(OpenResponse {
            locator: locator.to_string(),
            canonical_key: locator.to_string(),
            source: self.id.clone(),
            title: "stub open".to_string(),
            tier: EvidenceTier::Primary,
            read_depth: ReadDepth::SnippetOnly,
            line_range: None,
            total_lines: 1,
            content: if self.captcha_metadata {
                "please complete the captcha challenge".to_string()
            } else {
                "stub paid content".to_string()
            },
            metadata: if self.captcha_metadata {
                json!({"has_captcha": true})
            } else {
                json!({})
            },
            ..Default::default()
        })
    }
}

fn engine_with(
    secrets: SecretStore,
    registry: SourceRegistry,
    channels: Arc<ChannelsManager>,
    state_dir: std::path::PathBuf,
    cache_dir: std::path::PathBuf,
) -> ResearchEngine {
    ResearchEngine::with_components(JudgeMode::Heuristic, secrets, registry)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(channels)
        .with_state_dir(state_dir)
        .with_cache_dir(cache_dir)
}

fn read_ledger_lines(state_dir: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(state_dir.join("usage-ledger.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid ledger jsonl"))
        .collect()
}

#[test]
fn m2_cost_cap_defaults_config_compat_and_explicit_validation() {
    // Code defaults and exact micro-USD integer conversion.
    assert_eq!(resolve_cost_cap_usd(None, false, None).unwrap(), DEFAULT_STANDARD_COST_CAP_USD);
    assert_eq!(DEFAULT_STANDARD_COST_CAP_USD, 0.05);
    assert_eq!(resolve_cost_cap_usd(None, true, None).unwrap(), DEFAULT_DEEP_COST_CAP_USD);
    assert_eq!(DEFAULT_DEEP_COST_CAP_USD, 0.25);
    assert_eq!(usd_to_micros_checked(0.05).unwrap(), 50_000);
    assert_eq!(usd_to_micros_checked(0.25).unwrap(), 250_000);
    assert_eq!(usd_to_micros_checked(1.0).unwrap(), 1_000_000);
    assert_eq!(usd_to_micros_checked(0.000_001).unwrap(), 1);

    // M1 channels.json without optional cost_cap block must remain valid with defaults.
    let m1 = br#"{"schema_version":1,"providers":[],"groups":[]}"#;
    let cfg_m1 = parse_and_validate_channels(m1).expect("M1 config without cost_cap");
    assert!(cfg_m1.cost_cap.is_none());
    assert_eq!(resolve_cost_cap_usd(None, false, cfg_m1.cost_cap.as_ref()).unwrap(), 0.05);
    assert_eq!(resolve_cost_cap_usd(None, true, cfg_m1.cost_cap.as_ref()).unwrap(), 0.25);

    // Optional cost_cap block accepts overrides and explicit --max-cost-usd takes precedence.
    let m2 = br#"{"schema_version":1,"providers":[],"groups":[],"cost_cap":{"standard_usd":0.02,"deep_usd":0.10,"max_usd":0.50}}"#;
    let cfg_m2 = parse_and_validate_channels(m2).expect("M2 cost_cap block");
    let cap = cfg_m2.cost_cap.as_ref().unwrap();
    assert_eq!(resolve_cost_cap_usd(None, false, Some(cap)).unwrap(), 0.02);
    assert_eq!(resolve_cost_cap_usd(None, true, Some(cap)).unwrap(), 0.10);
    assert_eq!(resolve_cost_cap_usd(Some(0.20), true, Some(cap)).unwrap(), 0.20);

    // Invalid --max-cost-usd values fail closed; exactly $1.00 is accepted.
    for bad in [0.0, -0.01, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1.0000001, 2.0] {
        assert!(validate_explicit_max_cost_usd(bad).is_err(), "must reject {bad}");
        assert!(resolve_cost_cap_usd(Some(bad), false, None).is_err());
    }
    assert_eq!(validate_explicit_max_cost_usd(HARD_COST_CAP_USD).unwrap(), 1.0);
    assert_eq!(resolve_cost_cap_usd(Some(1.0), false, None).unwrap(), 1.0);

    // Config cost_cap validation rejects non-positive / non-finite / above hard cap values.
    assert!(CostCapConfig { standard_usd: Some(0.0), ..Default::default() }.validate().is_err());
    assert!(CostCapConfig { deep_usd: Some(f64::NAN), ..Default::default() }.validate().is_err());
    assert!(CostCapConfig { max_usd: Some(2.0), ..Default::default() }.validate().is_err());
    assert!(CostCapConfig { standard_usd: Some(0.03), deep_usd: Some(0.2), max_usd: Some(1.0) }.validate().is_ok());
}

#[tokio::test]
async fn m2_query_atomic_micro_usd_cap_ledger_and_cross_platform() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let cache = dir.path().join("cache");
    let exa_calls = Arc::new(AtomicUsize::new(0));
    let reddit_calls = Arc::new(AtomicUsize::new(0));
    let secrets = SecretStore::new();
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(ProfileConfig::default())
        .with_adapter(Arc::new(StubSearch {
            id: "exa".into(),
            calls: exa_calls.clone(),
            result: StubSearchResult::Items,
            delay_ms: 40,
        }))
        .with_adapter(Arc::new(StubSearch {
            id: "tikhub-reddit".into(),
            calls: reddit_calls.clone(),
            result: StubSearchResult::Items,
            delay_ms: 40,
        }));
    let engine = engine_with(secrets, reg, Arc::new(ChannelsManager::builtin_only()), state.clone(), cache.clone());
    let resp = engine
        .run_query(QueryOptions {
            question: "rust ownership".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["exa".into(), "tikhub-reddit".into()]),
            max_hops: 1,
            max_cost_usd: Some(0.007),
            caller_id: Some("subject-test".into()),
            ..Default::default()
        })
        .await
        .unwrap();

    // Two concurrent paid calls each estimate $0.005; only one fits under $0.007.
    assert_eq!(exa_calls.load(Ordering::SeqCst) + reddit_calls.load(Ordering::SeqCst), 1);
    assert!(resp.cost_capped, "cap signal must be surfaced");
    assert_eq!(resp.cost_cap_usd, 0.007);
    assert!(resp.estimated_cost_usd >= 0.004_999 && resp.estimated_cost_usd <= 0.007_000_001);
    assert!(resp.cost_cap_hint.as_deref().unwrap_or("").contains("cost_capped"));
    assert!(resp.open_gaps.iter().any(|g| g.id == "cost_cap"));
    let json = serde_json::to_value(&resp).unwrap();
    for key in ["cost_capped", "cost_cap_usd", "estimated_cost_usd"] {
        assert!(json.get(key).is_some(), "missing JSON field {key}");
    }

    let lines = read_ledger_lines(&state);
    assert_eq!(lines.len(), 2, "one executed paid attempt + one non-executed cost_capped event");
    assert_eq!(lines.iter().filter(|l| l["executed"] == true).count(), 1);
    assert_eq!(lines.iter().filter(|l| l["event"] == "cost_capped").count(), 1);
    for l in &lines {
        let s = l.to_string();
        assert!(!s.contains("rust ownership"), "raw query must never be logged");
        assert!(!s.contains("example.com"), "raw URL must never be logged");
        assert_eq!(l["subject"], "subject-test");
    }
    let (usage, cost) = wrr::usage_ledger::summarize_usage_ledger(&state);
    assert_eq!(usage.attempts, 1);
    assert_eq!(cost.cost_capped_events, 1);
    assert!(cost.estimated_cost_usd <= 0.007_000_001);

    // Corrupt trailing line is tolerated by status summary (no crash).
    let mut raw = std::fs::read_to_string(state.join("usage-ledger.jsonl")).unwrap();
    raw.push_str("{not-json\n");
    std::fs::write(state.join("usage-ledger.jsonl"), raw).unwrap();
    let st = engine.channels_manager().snapshot();
    let profile = ProfileConfig::default();
    let report = build_status_report(
        &st,
        &state,
        &cache,
        &profile,
        &SecretStore::new(),
        None,
        StatusView::Summary,
    );
    assert_eq!(report.cost_summary.attempts, 1);
    assert!(report.usage_summary.malformed_lines >= 1);
}

#[tokio::test]
async fn m2_open_composite_paid_cap_no_upstream_and_structured_signal() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let cache = dir.path().join("cache");
    let exa_calls = Arc::new(AtomicUsize::new(0));
    let secrets = SecretStore::new();
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(ProfileConfig::default())
        .with_adapter(Arc::new(StubOpen {
            id: "exa".into(),
            calls: exa_calls.clone(),
            captcha_metadata: false,
        }))
        .with_allow_loopback_http(true);
    let engine = engine_with(secrets, reg, Arc::new(ChannelsManager::builtin_only()), state.clone(), cache.clone());
    let resp = engine
        .sources()
        .open_locator_with_options(
            "http://127.0.0.1:9/m2-cap",
            wrr::types::OpenOptions {
                max_cost_usd: Some(0.001),
                caller_id: Some("cli".into()),
                ..Default::default()
            },
        )
        .await
        .expect("cap should produce structured OpenResponse, not hard error");

    assert_eq!(exa_calls.load(Ordering::SeqCst), 0, "over-cap paid Exa call must not fire");
    assert!(resp.cost_capped);
    assert_eq!(resp.cost_cap_usd, 0.001);
    assert_eq!(resp.source, "cost_capped");
    let j = serde_json::to_value(&resp).unwrap();
    assert_eq!(j["cost_capped"], true);
    assert_eq!(j["cost_cap_usd"], 0.001);
    assert!(j.get("estimated_cost_usd").is_some());
    let lines = read_ledger_lines(&state);
    assert!(lines.iter().any(|l| l["event"] == "cost_capped" && l["executed"] == false));
}

#[tokio::test]
async fn m2_verification_wall_aborts_fallbacks_across_query_and_open() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let cache = dir.path().join("cache");
    let channels_json = json!({
        "schema_version": 1,
        "groups": [{
            "id": "group/captcha",
            "name": "Captcha Order",
            "routing": "order",
            "members": [
                {"provider_id": "tikhub-reddit", "priority": 10},
                {"provider_id": "exa", "priority": 20}
            ]
        }]
    });
    let ch_path = dir.path().join("channels.json");
    std::fs::write(&ch_path, channels_json.to_string()).unwrap();
    let channels = Arc::new(ChannelsManager::from_path(Some(ch_path)));

    // Query path: first ordered source hits verification wall -> typed error, later paid fallback 0 calls.
    let reddit_calls = Arc::new(AtomicUsize::new(0));
    let exa_calls = Arc::new(AtomicUsize::new(0));
    let secrets = SecretStore::new();
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_profile(ProfileConfig::default())
        .with_adapter(Arc::new(StubSearch {
            id: "tikhub-reddit".into(),
            calls: reddit_calls.clone(),
            result: StubSearchResult::Captcha,
            delay_ms: 0,
        }))
        .with_adapter(Arc::new(StubSearch {
            id: "exa".into(),
            calls: exa_calls.clone(),
            result: StubSearchResult::Items,
            delay_ms: 0,
        }));
    let engine = engine_with(secrets.clone(), reg, channels.clone(), state.clone(), cache.clone());
    let err = engine
        .run_query(QueryOptions {
            question: "rust".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["group/captcha".into()]),
            max_hops: 1,
            ..Default::default()
        })
        .await
        .expect_err("captcha must fail closed");
    assert!(err.downcast_ref::<CaptchaRequiredError>().is_some(), "typed captcha error required for exit 2 / HTTP 422: {err:#}");
    assert_eq!(reddit_calls.load(Ordering::SeqCst), 1);
    assert_eq!(exa_calls.load(Ordering::SeqCst), 0, "no fallback call after verification wall");

    // Open path: monid:reddit metadata has_captcha -> abort before composio reddit fallback.
    let target = "https://www.reddit.com/r/rust/comments/abc/test/";
    let composio_calls = Arc::new(AtomicUsize::new(0));
    let monid_calls = Arc::new(AtomicUsize::new(0));
    let reg2 = SourceRegistry::new_local_only(secrets, HashMap::new())
        .with_profile(ProfileConfig::default())
        .with_adapter(Arc::new(StubOpen {
            id: "composio:reddit".into(),
            calls: composio_calls.clone(),
            captcha_metadata: true,
        }))
        .with_adapter(Arc::new(StubOpen {
            id: "monid:reddit".into(),
            calls: monid_calls.clone(),
            captcha_metadata: false,
        }));
    let engine2 = engine_with(SecretStore::new(), reg2, channels, state, cache);
    let oerr = engine2
        .sources()
        .open_locator_with_options(target, wrr::types::OpenOptions::default())
        .await
        .expect_err("open verification wall must fail closed");
    assert!(oerr.downcast_ref::<CaptchaRequiredError>().is_some(), "typed open captcha error: {oerr:#}");
    assert_eq!(composio_calls.load(Ordering::SeqCst), 1);
    assert_eq!(monid_calls.load(Ordering::SeqCst), 0, "no fallback after open verification wall");
}

#[test]
fn m2_status_full_redacts_config_urls_paths_and_returns_usage_summary() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let cache = dir.path().join("cache");
    std::fs::create_dir_all(&state).unwrap();
    let secret_url = "https://secret-host.example/private/route";
    let channel_cfg = json!({
        "schema_version": 1,
        "providers": [{
            "id": "custom_private",
            "kind": "search",
            "billing": "paid",
            "url": secret_url
        }],
        "groups": [{
            "id": "group/privacy",
            "name": secret_url,
            "routing": "order",
            "members": [{"provider_id": "custom_private", "priority": 10}]
        }]
    });
    let parsed = parse_and_validate_channels(channel_cfg.to_string().as_bytes()).unwrap();
    let mut st = ChannelsManager::builtin_only().snapshot();
    st.config = parsed;
    let fake_vault = format!("/{}/example/private-vault/note.md", "Users");
    st.last_reload_error = Some(format!(
        "reload failed for {secret_url} at {fake_vault}"
    ));

    let ledger = UsageLedger::new(state.clone()).with_context("open", Some("cli"), Some("default"));
    ledger.record_event("exa", 0.005, 0.05, false, "paid_attempt", true, "executed");
    ledger.record_event("exa", 0.005, 0.05, false, "cost_capped", false, "skipped_cost_cap");

    let profile = ProfileConfig {
        remote_serve_urls: vec![secret_url.to_string()],
        remote_serve_url: Some(secret_url.to_string()),
        ..Default::default()
    };
    let report = build_status_report(
        &st,
        &state,
        &cache,
        &profile,
        &SecretStore::new(),
        None,
        StatusView::Full,
    );
    let serialized = serde_json::to_string(&report).unwrap();
    for forbidden in [
        "secret-host.example",
        "private/route",
        fake_vault.as_str(),
        "private-vault",
        "note.md",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "full status leaked forbidden value {forbidden}: {serialized}"
        );
    }
    assert_eq!(report.cost_summary.attempts, 1);
    assert_eq!(report.cost_summary.cost_capped_events, 1);
    assert!(report.usage_summary.total_entries >= 2);
    // Serialization contract remains a valid StatusReport object.
    let _: StatusReport = serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
}
