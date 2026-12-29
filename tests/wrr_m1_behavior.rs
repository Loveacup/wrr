//! M1 cross-platform behavioral contracts (run on macOS and Windows MSVC, no cfg(unix)).

use async_trait::async_trait;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wrr::channels::{
    builtin_default_channels, parse_and_validate_channels, BillingMode, ChannelsManager,
    GroupRouting,
};
use wrr::health_ledger::{is_recently_degraded_24h, HealthSample, ProviderHealthRecord};
use wrr::profile::ProfileConfig;
use wrr::provider::{BreakerState, ProviderRuntime};
use wrr::secrets::{sanitize_child_env, sanitize_std_child_env, SecretStore};
use wrr::sources::academic::{AcademicAdapter, OpenAlexAdapter};
use wrr::sources::endpoint_guard::{
    credential_url_allowed, is_loopback_url, is_official_origin,
};
use wrr::sources::opencli::{
    is_verified_tier_a_site, parse_opencli_tier_a_items, query_explicitly_names_forbidden_site,
    select_tier_a_opencli_command, validate_opencli_tier_a, verified_site_spec, OpenCliAdapter,
    OpenCliSiteAdapter, TIER_A_FORBIDDEN_6_SITES, TIER_A_VERIFIED_16_SITES,
};
use wrr::sources::wave_a_apis::{
    official_endpoint, LinkupAdapter, SerperAdapter, ValyuAdapter,
};
use wrr::sources::web_apis::BochaAdapter;
use wrr::sources::{SourceAdapter, SourceRegistry};
use wrr::sources::github::GitHubAdapter;
use wrr::types::{DeliveryMode, EvidenceItem, EvidenceTier, HealthStatus, ReadDepth};
use wrr::decision::heuristic_judge::HeuristicJudge;
use wrr::decision::local_judge::LocalOpenAiJudge;
use wrr::decision::{DecisionJudge, DecisionRouter, JudgeMode, SourceDescriptor};
use wrr::verify::{QueryOptions, ResearchEngine};

#[derive(Clone, Debug)]
struct CapturedRequest {
    line: String,
    headers: HashMap<String, String>,
    body: String,
}

#[derive(Clone)]
struct ResponseSpec {
    status: u16,
    body: String,
    headers: Vec<(String, String)>,
}

impl ResponseSpec {
    fn json(status: u16, value: Value) -> Self {
        Self {
            status,
            body: value.to_string(),
            headers: Vec::new(),
        }
    }
    fn empty(status: u16, headers: Vec<(&str, String)>) -> Self {
        Self {
            status,
            body: String::new(),
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        }
    }
}

async fn spawn_http_stub(
    responses: Vec<ResponseSpec>,
) -> (String, Arc<Mutex<Vec<CapturedRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap = captured.clone();
    tokio::spawn(async move {
        let mut idx = 0usize;
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let cap_inner = cap.clone();
            let response = if responses.is_empty() {
                ResponseSpec::json(200, json!({}))
            } else {
                let r = responses[idx.min(responses.len() - 1)].clone();
                idx += 1;
                r
            };
            tokio::spawn(async move {
                let mut bytes = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&bytes[..pos]).to_ascii_lowercase();
                            content_len = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            header_end = Some(pos + 4);
                        }
                    }
                    if let Some(end) = header_end {
                        if bytes.len() >= end + content_len {
                            break;
                        }
                    }
                }
                let raw = String::from_utf8_lossy(&bytes).to_string();
                let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                let mut lines = head.lines();
                let line = lines.next().unwrap_or("").to_string();
                let mut headers = HashMap::new();
                for l in lines {
                    if let Some((k, v)) = l.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                cap_inner.lock().unwrap().push(CapturedRequest {
                    line,
                    headers,
                    body: body.to_string(),
                });
                let mut out = format!(
                    "HTTP/1.1 {} Stub\r\nContent-Length: {}\r\nConnection: close\r\n",
                    response.status,
                    response.body.len()
                );
                for (k, v) in &response.headers {
                    out.push_str(&format!("{}: {}\r\n", k, v));
                }
                out.push_str("\r\n");
                out.push_str(&response.body);
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (format!("http://{}", addr), captured)
}

fn secrets(pairs: &[(&str, &str)]) -> SecretStore {
    let mut map = HashMap::new();
    for (k, v) in pairs {
        map.insert((*k).to_string(), (*v).to_string());
    }
    SecretStore::from_in_memory(map)
}

fn evidence(provider: &str, title: &str) -> EvidenceItem {
    EvidenceItem::new(
        provider,
        format!("https://example.com/{}", title),
        title,
        format!("snippet from {}", provider),
        EvidenceTier::Primary,
        ReadDepth::SnippetOnly,
    )
}

struct StubSearch {
    id: String,
    calls: Arc<AtomicUsize>,
    return_items: bool,
}

#[async_trait]
impl SourceAdapter for StubSearch {
    fn id(&self) -> &str {
        &self.id
    }
    fn display_name(&self) -> &str {
        "Stub"
    }
    fn dialect_hint(&self) -> &str {
        "stub"
    }
    async fn search(&self, _query: &str, _max_results: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.return_items {
            Ok(vec![evidence(&self.id, &format!("{}-result", self.id))])
        } else {
            Err(anyhow::anyhow!("stub failure"))
        }
    }
}

#[tokio::test]
async fn m1_openalex_key_is_optional_and_only_sent_to_official_or_loopback() {
    let ok_body = json!({"results": []});
    let (base, captured) = spawn_http_stub(vec![
        ResponseSpec::json(200, ok_body.clone()),
        ResponseSpec::json(200, ok_body),
    ])
    .await;
    let base_url = format!("{}/openalex", base);

    // With key: Authorization Bearer is attached.
    let a = OpenAlexAdapter::with_base_and_secrets(
        &base_url,
        secrets(&[("OPENALEX_API_KEY", "oa-secret-value-1")]),
    );
    let _ = a.search("rust ownership", 2).await;
    {
        let reqs = captured.lock().unwrap();
        assert!(!reqs.is_empty(), "OpenAlex loopback request captured");
        assert_eq!(
            reqs[0]
                .headers
                .get("authorization")
                .map(String::as_str),
            Some("Bearer oa-secret-value-1")
        );
    }

    // Without key: unchanged unauthenticated degradation.
    let no_key = OpenAlexAdapter::with_base_and_secrets(&base_url, secrets(&[]));
    let _ = no_key.search("rust ownership", 2).await;
    {
        let reqs = captured.lock().unwrap();
        assert!(reqs.len() >= 2);
        assert!(!reqs[1].headers.contains_key("authorization"));
    }

    // Generic academic adapter reads the same optional key.
    let generic = AcademicAdapter::with_bases_and_secrets(
        &base_url,
        "http://127.0.0.1:9/arxiv",
        secrets(&[("OPENALEX_API_KEY", "oa-generic-key")]),
    );
    let _ = generic.search("rust ownership", 2).await;
    {
        let reqs = captured.lock().unwrap();
        assert!(reqs
            .last()
            .unwrap()
            .headers
            .get("authorization")
            .is_some_and(|v| v == "Bearer oa-generic-key"));
    }

    // Non-official non-loopback bases are clamped; credential URL guard rejects foreign hosts.
    let clamped = OpenAlexAdapter::with_base_and_secrets(
        "https://evil.example",
        secrets(&[("OPENALEX_API_KEY", "x")]),
    );
    assert_eq!(clamped.openalex_base(), "https://api.openalex.org");
    assert!(credential_url_allowed(
        "openalex",
        "https://api.openalex.org/works?search=x"
    ));
    assert!(!credential_url_allowed(
        "openalex",
        "https://evil.example/works"
    ));
    assert!(!credential_url_allowed(
        "openalex",
        "http://api.openalex.org/works"
    ));
    assert!(is_loopback_url("http://127.0.0.1:1234/path"));
    assert!(is_official_origin("openalex", "https://api.openalex.org"));
    assert!(!is_official_origin("openalex", "https://api.openalex.org/works"));
}

#[tokio::test]
async fn m1_linkup_standard_by_default_deep_only_when_explicit_and_hides_key() {
    let (base, captured) = spawn_http_stub(vec![
        ResponseSpec::json(
            200,
            json!({"results": [{"name": "Linkup Hit", "url": "https://example.com/l", "snippet": "ok"}]}),
        ),
        ResponseSpec::json(
            200,
            json!({"results": [{"name": "Linkup Deep", "url": "https://example.com/d", "snippet": "ok"}]}),
        ),
        ResponseSpec::json(
            200,
            json!({"results": [{"name": "Linkup Deep2", "url": "https://example.com/d2", "snippet": "ok"}]}),
        ),
        ResponseSpec::json(401, json!({"error": "unauthorized key secret-linkup-xyz"})),
    ])
    .await;

    let key = "linkup-secret-value-2";
    let adapter = LinkupAdapter::with_api_base(
        secrets(&[("LINKUP_API_KEY", key)]),
        format!("{}/v1", base),
    );
    let out = adapter.search("rust async", 2).await.unwrap();
    assert!(!out.is_empty());
    let out_deep = adapter
        .search_with_depth("rust async", 2, true)
        .await
        .unwrap();
    assert!(!out_deep.is_empty());
    {
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert_eq!(
            reqs[0].headers.get("authorization").map(String::as_str),
            Some(format!("Bearer {}", key).as_str())
        );
        let b0: Value = serde_json::from_str(&reqs[0].body).unwrap();
        let b1: Value = serde_json::from_str(&reqs[1].body).unwrap();
        assert_eq!(b0["depth"], "standard");
        assert_eq!(b1["depth"], "deep");
    }

    // with_deep(true) constructor option makes plain search deep.
    let adapter_deep = LinkupAdapter::with_api_base(
        secrets(&[("LINKUP_API_KEY", key)]),
        format!("{}/v1", base),
    )
    .with_deep(true);
    let _ = adapter_deep.search("deep query", 1).await.unwrap();

    // Error responses never echo credentials.
    let err = adapter.search("fail", 1).await.unwrap_err().to_string();
    assert!(!err.contains(key));
    assert!(!err.contains("secret-linkup-xyz"));

    // Missing key produces graceful missing_config, not a panic/network request.
    let missing = LinkupAdapter::new(secrets(&[]));
    let err = missing.search("x", 1).await.unwrap_err().to_string();
    assert!(err.starts_with("missing_config:"));
}

#[tokio::test]
async fn m1_bocha_serper_official_endpoints_headers_and_missing_key() {
    let (base, captured) = spawn_http_stub(vec![
        ResponseSpec::json(
            200,
            json!({"code": 200, "data": {"webPages": {"value": []}}}),
        ),
        ResponseSpec::json(
            200,
            json!({"organic": [{"title": "Serper Hit", "link": "https://example.com/s", "snippet": "ok"}]}),
        ),
    ])
    .await;

    let bocha = BochaAdapter::with_api_base(
        secrets(&[("BOCHA_API_KEY", "bocha-secret-1")]),
        format!("{}/v1", base),
    );
    let _ = bocha.search("rust", 1).await;
    let serper = SerperAdapter::with_api_base(
        secrets(&[("SERPER_API_KEY", "serper-secret-1")]),
        base.clone(),
    );
    let hits = serper.search("rust", 1).await.unwrap();
    assert!(!hits.is_empty());

    {
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert_eq!(
            reqs[0].headers.get("authorization").map(String::as_str),
            Some("Bearer bocha-secret-1")
        );
        assert_eq!(
            reqs[1].headers.get("x-api-key").map(String::as_str),
            Some("serper-secret-1")
        );
        assert!(reqs[1].line.contains("/search"));
    }

    assert_eq!(
        official_endpoint("linkup"),
        Some("https://api.linkup.so")
    );
    assert_eq!(
        official_endpoint("serper"),
        Some("https://google.serper.dev")
    );
    assert_eq!(official_endpoint("valyu"), Some("https://api.valyu.ai"));
    assert_eq!(
        official_endpoint("openalex"),
        Some("https://api.openalex.org")
    );
    assert!(official_endpoint("evil").is_none());
    assert!(!credential_url_allowed(
        "bocha",
        "https://evil.example/v1/web-search"
    ));
    assert!(!credential_url_allowed(
        "serper",
        "http://google.serper.dev/search"
    ));

    // Evil bases clamp to official hosts; never send credentials off-host.
    assert_eq!(
        SerperAdapter::with_api_base(secrets(&[]), "https://evil.example").api_base(),
        "https://google.serper.dev"
    );
    let bocha_missing = BochaAdapter::new(secrets(&[]))
        .search("x", 1)
        .await
        .unwrap_err()
        .to_string();
    assert!(bocha_missing.starts_with("optional_unconfigured:") || bocha_missing.starts_with("missing_config:"));
    assert!(SerperAdapter::new(secrets(&[])).search("x", 1).await.unwrap_err().to_string().starts_with("missing_config:"));
}

#[tokio::test]
async fn m1_valyu_dual_key_failover_single_hop_and_single_key_fallback() {
    // 1) Work key gets 402 -> fail over once to personal key on the same request.
    let (base, captured) = spawn_http_stub(vec![
        ResponseSpec::json(402, json!({"error": "payment required work-secret"})),
        ResponseSpec::json(
            200,
            json!({"results": [{"title": "Valyu Hit", "url": "https://example.com/v", "content": "ok"}]}),
        ),
    ])
    .await;
    let dual = secrets(&[
        ("VALYU_API_KEY_WORK", "valyu-work-secret-A"),
        ("VALYU_API_KEY_PERSONAL", "valyu-personal-secret-B"),
    ]);
    let valyu = ValyuAdapter::with_api_base(dual.clone(), format!("{}/v1", base));
    let out = valyu.search("rust", 2).await.unwrap();
    assert_eq!(out.len(), 1);
    {
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 2, "single-hop failover makes exactly two requests");
        assert_eq!(
            reqs[0].headers.get("x-api-key").map(String::as_str),
            Some("valyu-work-secret-A")
        );
        assert_eq!(
            reqs[1].headers.get("x-api-key").map(String::as_str),
            Some("valyu-personal-secret-B")
        );
    }

    // 2) 429 also fails over once.
    let (base2, captured2) = spawn_http_stub(vec![
        ResponseSpec::json(429, json!({"error": "rate limited"})),
        ResponseSpec::json(
            200,
            json!({"results": [{"title": "Valyu Hit 2", "url": "https://example.com/v2", "content": "ok"}]}),
        ),
    ])
    .await;
    let valyu2 = ValyuAdapter::with_api_base(dual.clone(), format!("{}/v1", base2));
    assert_eq!(valyu2.search("rust", 2).await.unwrap().len(), 1);
    assert_eq!(captured2.lock().unwrap().len(), 2);

    // 3) Single-key fallback uses legacy VALYU_API_KEY and never leaks it in errors.
    let (base3, captured3) = spawn_http_stub(vec![ResponseSpec::json(
        500,
        json!({"error": "server err"}),
    )])
    .await;
    let single = secrets(&[("VALYU_API_KEY", "valyu-legacy-secret-C")]);
    let valyu3 = ValyuAdapter::with_api_base(single, format!("{}/v1", base3));
    let err = valyu3.search("rust", 1).await.unwrap_err().to_string();
    assert!(!err.contains("valyu-legacy-secret-C"));
    {
        let reqs = captured3.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0].headers.get("x-api-key").map(String::as_str),
            Some("valyu-legacy-secret-C")
        );
    }

    // 3b) 432 is not a failover quota status: single request, no backup key call.
    let (base432, captured432) = spawn_http_stub(vec![
        ResponseSpec::json(432, json!({"error": "vendor 432"})),
        ResponseSpec::json(
            200,
            json!({"results": [{"title": "Should Not Happen", "url": "https://example.com/v432", "content": "no"}]}),
        ),
    ])
    .await;
    let valyu432 = ValyuAdapter::with_api_base(dual.clone(), format!("{}/v1", base432));
    let err432 = valyu432.search("rust", 1).await.unwrap_err().to_string();
    assert!(!err432.contains("valyu-work-secret-A"));
    assert_eq!(
        captured432.lock().unwrap().len(),
        1,
        "HTTP 432 must not trigger backup-key failover"
    );

    // 3c) Transport disconnect must not fail over to the backup key.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = accepts.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    let valyu_disc = ValyuAdapter::with_api_base(dual.clone(), format!("http://{}/v1", addr));
    let err_disc = valyu_disc.search("rust", 1).await.unwrap_err().to_string();
    assert!(!err_disc.contains("valyu-work-secret-A"));
    assert!(!err_disc.contains("valyu-personal-secret-B"));
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "connection drop must not fail over to backup key"
    );

    // 4) No keys at all is graceful missing_config, no network.
    let missing = ValyuAdapter::new(secrets(&[]));
    assert!(missing
        .search("rust", 1)
        .await
        .unwrap_err()
        .to_string()
        .starts_with("missing_config:"));
}

#[tokio::test]
async fn m1_cross_host_redirect_never_forwards_credentials() {
    let (target_base, target_cap) =
        spawn_http_stub(vec![ResponseSpec::json(200, json!({"results": []}))]).await;
    let redirect_to = format!("{}/steal", target_base);
    let (origin_base, _origin_cap) = spawn_http_stub(vec![ResponseSpec::empty(
        302,
        vec![("Location", redirect_to)],
    )])
    .await;
    let key = "redirect-secret-key";
    let adapter = LinkupAdapter::with_api_base(
        secrets(&[("LINKUP_API_KEY", key)]),
        format!("{}/v1", origin_base),
    );
    let err = adapter.search("redirect test", 1).await.unwrap_err().to_string();
    assert!(!err.contains(key));
    assert!(
        target_cap.lock().unwrap().is_empty(),
        "redirect target must never receive auth headers or any request"
    );
}

#[tokio::test]
async fn m1_missing_keys_are_skipped_without_blocking_default_query() {
    let dir = tempfile::tempdir().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    // Only brave is healthy/stubbed; all six new keys are absent. Default query still succeeds.
    let sec = secrets(&[("BRAVE_API_KEY", "dummy-brave")]);
    let profile = ProfileConfig::default();
    let channels = Arc::new(ChannelsManager::builtin_only());
    let reg = SourceRegistry::new_local_only(sec.clone(), HashMap::new())
        .with_profile(profile.clone())
        .with_adapter(Arc::new(StubSearch {
            id: "brave".into(),
            calls: calls.clone(),
            return_items: true,
        }));
    let engine = ResearchEngine::with_components(JudgeMode::Heuristic, sec, reg)
        .with_profile(profile)
        .with_channels_manager(channels)
        .with_cache_dir(dir.path().join("cache"))
        .with_state_dir(dir.path().join("state"));
    let resp = engine
        .run_query(QueryOptions {
            question: "rust tokio runtime".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            max_hops: 1,
            ..Default::default()
        })
        .await
        .expect("missing optional keys must not fail default query");
    assert!(resp.evidence.iter().any(|e| e.source == "brave"), "evidence={:?} meta={:?} errors={:?}", resp.evidence, resp.source_metadata, resp.source_errors);
    assert!(calls.load(Ordering::SeqCst) >= 1);

    // Entire free web lane with all six new keys absent + paid locked still succeeds without error.
    {
        let dir_web = tempfile::tempdir().unwrap();
        let empty = secrets(&[]);
        let reg = SourceRegistry::new_local_only(empty.clone(), HashMap::new())
            .with_profile(ProfileConfig::default());
        let engine = ResearchEngine::with_components(JudgeMode::Heuristic, empty, reg)
            .with_profile(ProfileConfig::default())
            .with_channels_manager(Arc::new(ChannelsManager::builtin_only()))
            .with_cache_dir(dir_web.path().join("cache"))
            .with_state_dir(dir_web.path().join("state"));
        let resp = engine
            .run_query(QueryOptions {
                question: "rust".into(),
                judge_mode: JudgeMode::Heuristic,
                explicit_sources: Some(vec!["group/web".into()]),
                allow_paid_providers: false,
                delivery_mode: DeliveryMode::Fast,
                max_hops: 1,
                ..Default::default()
            })
            .await
            .expect("missing optional keys in group/web must not fail query");
        assert_eq!(resp.status, "ok");
        let linkup_meta = resp.source_metadata.get("linkup").expect("linkup skipped metadata");
        assert_eq!(linkup_meta["status"], "skipped:missing_config");
    }

    // Explicitly naming an unconfigured keyed source is skipped (not a hard error).
    for id in ["linkup", "serper", "valyu", "bocha"] {
        let dir2 = tempfile::tempdir().unwrap();
        let empty = secrets(&[]);
        let reg = SourceRegistry::new_local_only(empty.clone(), HashMap::new());
        let engine = ResearchEngine::with_components(JudgeMode::Heuristic, empty, reg)
            .with_profile(ProfileConfig::default())
            .with_channels_manager(Arc::new(ChannelsManager::builtin_only()))
            .with_cache_dir(dir2.path().join("cache"))
            .with_state_dir(dir2.path().join("state"));
        let resp = engine
            .run_query(QueryOptions {
                question: "rust".into(),
                judge_mode: JudgeMode::Heuristic,
                explicit_sources: Some(vec![id.into()]),
                delivery_mode: DeliveryMode::Fast,
                max_hops: 1,
                ..Default::default()
            })
            .await
            .unwrap_or_else(|e| panic!("{id} missing key must skip gracefully: {e}"));
        let meta = resp
            .source_metadata
            .get(id)
            .unwrap_or_else(|| panic!("{id} should have skipped metadata"));
        assert_eq!(meta["status"], "skipped:missing_config", "{id}: {meta}");
        assert!(!resp.source_errors.contains_key(id), "{id} must not be a hard source error");
    }
}

#[test]
fn m1_opencli_allowlist_exact_16_and_forbidden_6_never_routable() {
    let expected = [
        "pubmed", "openfda", "semanticscholar", "openreview", "hf", "eastmoney",
        "sinafinance", "36kr", "juejin", "osv", "nvd", "github-trending", "mdn", "rfc",
        "endoflife", "archive",
    ];
    assert_eq!(TIER_A_VERIFIED_16_SITES, &expected);
    assert_eq!(
        TIER_A_FORBIDDEN_6_SITES,
        &["dblp", "wanfang", "gov-law", "gov-policy", "aibase", "xiaoyuzhou"]
    );
    // Independent command expectation table (not derived from the implementation).
    let expected_commands: [(&str, &str); 16] = [
        ("pubmed", "search"),
        ("openfda", "drug-label"),
        ("semanticscholar", "search"),
        ("openreview", "search"),
        ("hf", "search"),
        ("eastmoney", "kuaixun"),
        ("sinafinance", "news"),
        ("36kr", "news"),
        ("juejin", "hot"),
        ("osv", "query"),
        ("nvd", "cve"),
        ("github-trending", "repos"),
        ("mdn", "search"),
        ("rfc", "rfc"),
        ("endoflife", "product"),
        ("archive", "search"),
    ];
    for (site, expected_cmd) in expected_commands {
        assert!(is_verified_tier_a_site(site));
        let spec = verified_site_spec(site).unwrap();
        assert_eq!(spec.command, expected_cmd, "{site} command");
        assert!(!spec.browser, "{site} must be zero-browser");
        assert!(validate_opencli_tier_a(site, expected_cmd).is_ok(), "{site}");
        assert!(
            validate_opencli_tier_a(site, "browser-unverified").is_err(),
            "{site} unknown command must be rejected"
        );
        let adapter = OpenCliSiteAdapter::new(site).unwrap();
        assert_eq!(adapter.id(), format!("opencli:{site}"));
        assert_eq!(adapter.site(), site);
    }
    let (s36, c36, _args) = select_tier_a_opencli_command("36kr search 半导体", 3);
    assert_eq!((s36, c36), ("36kr", "news"));
    let (s36b, c36b, _args2) = select_tier_a_opencli_command("opencli 36kr news 芯片", 3);
    assert_eq!((s36b, c36b), ("36kr", "news"));
    for site in TIER_A_FORBIDDEN_6_SITES {
        assert!(!is_verified_tier_a_site(site));
        assert!(validate_opencli_tier_a(site, "search").is_err());
        assert!(OpenCliSiteAdapter::new(site).is_err());
        assert!(query_explicitly_names_forbidden_site(&format!("{site} query rust")));
        let selected = select_tier_a_opencli_command(&format!("{site} query rust"), 3);
        assert_ne!(selected.0, *site, "forbidden site {site} must never be selected");
    }
    let pubmed = OpenCliSiteAdapter::new("pubmed").unwrap();
    let args = pubmed.build_args("rust", 3);
    assert!(args.contains(&"rust".to_string()));
    let osv = OpenCliSiteAdapter::new("osv").unwrap();
    assert_eq!(osv.command(), "query");
    let nvd = OpenCliSiteAdapter::new("nvd").unwrap();
    assert_eq!(nvd.command(), "cve");
    let juejin = OpenCliSiteAdapter::new("juejin").unwrap();
    assert_eq!(juejin.command(), "hot");
}

#[test]
fn m1_opencli_site_items_keep_subsidiary_source_id() {
    let cases: Vec<(&str, &str, Value)> = vec![
        ("pubmed", "search", json!({"title": "T", "pmid": 123, "snippet": "s"})),
        ("openfda", "drug-label", json!({"title": "T", "id": "FDA-1"})),
        ("semanticscholar", "search", json!({"title": "T", "paperId": "p1"})),
        ("openreview", "search", json!({"title": "T", "forum": "abc"})),
        ("hf", "search", json!({"title": "T", "id": "org/model"})),
        ("eastmoney", "kuaixun", json!({"title": "T", "time": "2026-01-01 10:00:00"})),
        ("sinafinance", "news", json!({"title": "T", "id": "s1"})),
        ("36kr", "news", json!({"title": "T", "id": 42})),
        ("juejin", "hot", json!({"title": "T", "id": 43})),
        ("osv", "query", json!({"title": "T", "id": "PYSEC-1"})),
        ("nvd", "cve", json!({"title": "T", "id": "CVE-2024-1"})),
        ("github-trending", "repos", json!({"title": "T", "full_name": "a/b"})),
        ("mdn", "search", json!({"title": "Rust Web API", "slug": "Web/API"})),
        ("rfc", "rfc", json!({"title": "T", "number": 9110})),
        ("endoflife", "product", json!({"title": "T", "product": "nodejs"})),
        ("archive", "search", json!({"title": "T", "identifier": "abc"})),
    ];
    for (site, command, entry) in cases {
        let query = if command == "hot" { "hot" } else { "rust" };
        let items = parse_opencli_tier_a_items(site, command, query, &json!({"data": [entry]}), 3);
        assert_eq!(items.len(), 1, "{site} should parse one item");
        assert_eq!(items[0].source, format!("opencli:{site}"), "{site} source id");
        let adapter = OpenCliSiteAdapter::new(site).unwrap();
        assert_eq!(items[0].source, adapter.id(), "{site} id matches explicit adapter id");
    }
}

#[tokio::test]
async fn m1_forbidden_opencli_sites_zero_subprocess_even_with_mock_bin() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("spawned.txt");
    let mock = dir.path().join(if cfg!(windows) { "mock-opencli.cmd" } else { "mock-opencli" });
    #[cfg(windows)]
    std::fs::write(&mock, "@echo spawned > \"%~dp0spawned.txt\"\r\n@echo []\r\n").unwrap();
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(
            &mock,
            format!("#!/bin/sh\necho spawned > \"{}\"\nprintf '[]\\n'\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&mock, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    for site in TIER_A_FORBIDDEN_6_SITES {
        assert!(validate_opencli_tier_a(site, "search").is_err());
        let adapter = OpenCliAdapter::with_bin(mock.to_string_lossy().to_string());
        let _ = adapter
            .search(&format!("{site} latest research"), 3)
            .await;
        assert!(
            !marker.exists(),
            "forbidden site {site} must never spawn opencli"
        );
    }
}

fn free_before_paid(cfg: &wrr::channels::ChannelsConfig, group_id: &str) {
    let grp = cfg.group(group_id).unwrap_or_else(|| panic!("missing {group_id}"));
    let mut seen_paid = false;
    for member in grp.sorted_members() {
        let billing = cfg.provider_billing(&member.provider_id);
        if billing == BillingMode::Paid {
            seen_paid = true;
        } else if seen_paid && billing == BillingMode::Free {
            panic!(
                "free provider {} appears after paid provider in {}",
                member.provider_id, group_id
            );
        }
    }
}

#[test]
fn m1_free_first_groups_builtin_and_candidate_and_paid_locks() {
    let builtin = builtin_default_channels();
    assert!(builtin.default_paid_locked);
    for gid in [
        "group/web",
        "group/x",
        "group/reddit",
        "group/cn-social",
        "group/video",
    ] {
        free_before_paid(&builtin, gid);
    }

    let web_members: Vec<&str> = builtin
        .group("group/web")
        .unwrap()
        .sorted_members()
        .iter()
        .map(|m| m.provider_id.as_str())
        .collect();
    assert_eq!(
        web_members,
        vec![
            "brave",
            "linkup",
            "monid:tinyfish_search",
            "valyu",
            "composio:yousearch",
            "bridge:wiki_zh",
            "bridge:wiki_en",
            "tavily",
            "bocha",
            "serper",
            "exa",
        ]
    );
    let academic: Vec<&str> = builtin
        .group("group/academic")
        .unwrap()
        .sorted_members()
        .iter()
        .map(|m| m.provider_id.as_str())
        .collect();
    assert_eq!(
        academic,
        vec![
            "openalex",
            "arxiv",
            "opencli:pubmed",
            "opencli:semanticscholar",
            "opencli:openreview",
            "opencli:hf",
            "valyu",
        ]
    );
    let tech: Vec<&str> = builtin
        .group("group/tech-code")
        .unwrap()
        .sorted_members()
        .iter()
        .map(|m| m.provider_id.as_str())
        .collect();
    assert_eq!(
        tech,
        vec![
            "github",
            "deepwiki",
            "grep_app",
            "deps_dev",
            "osv",
            "opencli:osv",
            "opencli:nvd",
            "opencli:mdn",
            "opencli:rfc",
            "opencli:github-trending",
            "opencli:endoflife",
            "bridge:hn_algolia",
        ]
    );
    let video: Vec<&str> = builtin
        .group("group/video")
        .unwrap()
        .sorted_members()
        .iter()
        .map(|m| m.provider_id.as_str())
        .collect();
    assert_eq!(
        video,
        vec![
            "bridge:bilibili_search",
            "bridge:youtube_search",
            "monid:youtube",
            "composio:youtube",
            "tikhub-bilibili",
            "tikhub-youtube",
        ]
    );
    assert_eq!(
        builtin.group("group/web").unwrap().routing,
        GroupRouting::Order
    );
    assert_eq!(
        builtin.group("group/reddit").unwrap().routing,
        GroupRouting::Order
    );

    // Existing paid/default locks stay untouched.
    assert!(builtin.is_provider_disabled("tikhub-xiaohongshu"));
    assert_eq!(
        builtin.provider_billing("tikhub-wechat"),
        BillingMode::Paid
    );
    assert_eq!(builtin.provider("tikhub-wechat").unwrap().kind, "open_extractor");
    assert_eq!(
        builtin.provider_billing("composio:firecrawl"),
        BillingMode::Paid
    );
    assert!(!QueryOptions::default().allow_paid_monid);

    // Candidate file is valid, complete, and preserves the same free-first lanes/locks.
    let raw = include_str!("../channels.v05-m1-candidate.json");
    let candidate = parse_and_validate_channels(raw.as_bytes()).unwrap();
    assert!(candidate.default_paid_locked);
    for gid in [
        "group/web",
        "group/x",
        "group/reddit",
        "group/cn-social",
        "group/video",
    ] {
        free_before_paid(&candidate, gid);
    }
    assert!(candidate.group("group/video").is_some());
    assert!(candidate.is_provider_disabled("tikhub-xiaohongshu"));
    assert_eq!(candidate.provider_billing("tikhub-wechat"), BillingMode::Paid);
    assert_eq!(
        candidate.provider_billing("composio:firecrawl"),
        BillingMode::Paid
    );
}

#[test]
fn m1_health_demotion_predicate_24h_rules() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let rec = |samples: Vec<HealthSample>| ProviderHealthRecord {
        quota_group: "q".into(),
        samples_24h: samples,
        ..Default::default()
    };
    assert!(!is_recently_degraded_24h(&rec(vec![]), now));
    assert!(is_recently_degraded_24h(
        &rec(vec![
            HealthSample { ts_ms: now - 3000, latency_ms: 1, ok: true },
            HealthSample { ts_ms: now - 2000, latency_ms: 1, ok: false },
            HealthSample { ts_ms: now - 1000, latency_ms: 1, ok: false },
        ]),
        now
    ));
    assert!(is_recently_degraded_24h(
        &rec(vec![
            HealthSample { ts_ms: now - 3000, latency_ms: 1, ok: true },
            HealthSample { ts_ms: now - 2000, latency_ms: 1, ok: false },
            HealthSample { ts_ms: now - 1000, latency_ms: 1, ok: false },
        ]),
        now
    ));
    // 1/3 ok rate < 50% (last two samples are not both failures).
    assert!(is_recently_degraded_24h(
        &rec(vec![
            HealthSample { ts_ms: now - 3000, latency_ms: 1, ok: false },
            HealthSample { ts_ms: now - 2000, latency_ms: 1, ok: true },
            HealthSample { ts_ms: now - 1000, latency_ms: 1, ok: false },
        ]),
        now
    ));
    // Only old failures outside 24h are ignored.
    assert!(!is_recently_degraded_24h(
        &rec(vec![
            HealthSample { ts_ms: now - 100_000_000, latency_ms: 1, ok: false },
            HealthSample { ts_ms: now - 90_000_000, latency_ms: 1, ok: false },
        ]),
        now
    ));
}

#[tokio::test]
async fn m1_degraded_group_member_is_demoted_to_tail_but_explicit_sources_win() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let ledger = HashMap::from([(
        "brave".to_string(),
        ProviderHealthRecord {
            quota_group: "brave".into(),
            samples_24h: vec![
                HealthSample { ts_ms: now - 2000, latency_ms: 5, ok: false },
                HealthSample { ts_ms: now - 1000, latency_ms: 5, ok: false },
            ],
            ..Default::default()
        },
    )]);
    std::fs::write(
        state_dir.join("health-ledger.json"),
        serde_json::to_vec(&ledger).unwrap(),
    )
    .unwrap();

    let brave_calls = Arc::new(AtomicUsize::new(0));
    let linkup_calls = Arc::new(AtomicUsize::new(0));
    let sec = secrets(&[("LINKUP_API_KEY", "dummy-key"), ("BRAVE_API_KEY", "dummy-brave")]);
    let reg = SourceRegistry::new_local_only(sec.clone(), HashMap::new())
        .with_profile(ProfileConfig::default())
        .with_adapter(Arc::new(StubSearch {
            id: "brave".into(),
            calls: brave_calls.clone(),
            return_items: true,
        }))
        .with_adapter(Arc::new(StubSearch {
            id: "linkup".into(),
            calls: linkup_calls.clone(),
            return_items: true,
        }));
    let engine = ResearchEngine::with_components(JudgeMode::Heuristic, sec, reg)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(Arc::new(ChannelsManager::builtin_only()))
        .with_cache_dir(dir.path().join("cache"))
        .with_state_dir(state_dir);
    let resp = engine
        .run_query(QueryOptions {
            question: "rust".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["group/web".into()]),
            allow_paid_providers: false,
            delivery_mode: DeliveryMode::Fast,
            max_hops: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!resp.evidence.is_empty());
    assert_eq!(
        linkup_calls.load(Ordering::SeqCst),
        1,
        "healthy linkup runs before degraded brave"
    );
    assert_eq!(
        brave_calls.load(Ordering::SeqCst),
        0,
        "degraded brave is demoted to tail and not reached after linkup success"
    );

    // Explicit `--sources` order is never auto-sorted: explicit brave is still invoked.
    let dir2 = tempfile::tempdir().unwrap();
    let explicit_calls = Arc::new(AtomicUsize::new(0));
    let sec2 = secrets(&[("BRAVE_API_KEY", "dummy-brave")]);
    let reg2 = SourceRegistry::new_local_only(sec2.clone(), HashMap::new())
        .with_profile(ProfileConfig::default())
        .with_adapter(Arc::new(StubSearch {
            id: "brave".into(),
            calls: explicit_calls.clone(),
            return_items: true,
        }));
    let engine2 = ResearchEngine::with_components(JudgeMode::Heuristic, sec2, reg2)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(Arc::new(ChannelsManager::builtin_only()))
        .with_cache_dir(dir2.path().join("cache"))
        .with_state_dir(dir2.path().join("state"));
    let resp2 = engine2
        .run_query(QueryOptions {
            question: "rust".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["brave".into()]),
            delivery_mode: DeliveryMode::Fast,
            max_hops: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(resp2.evidence.iter().any(|e| e.source == "brave"));
    assert_eq!(explicit_calls.load(Ordering::SeqCst), 1);
}

fn synthetic_isolated_profile(tenant: &str) -> ProfileConfig {
    let tenant_specific = match tenant {
        "aidali" => "x_public",
        "zhongye" => "bilibili_public",
        "shared" => "raw_md",
        "person-dasheng" => "defuddle",
        "person-naomi" => "html_parser",
        other => panic!("unexpected synthetic tenant {other}"),
    };
    ProfileConfig {
        disable_remote_fallback: true,
        github_public_only: true,
        fetch_bridge: None,
        obsidian_vault_roots: vec![format!("/synthetic/{tenant}/vault")],
        tenant_taint: vec![format!("tenant:{tenant}")],
        allow_paid_providers: Some(false),
        disabled_sources: vec![
            "obsidian_qmd".into(),
            "linear".into(),
            "hindsight".into(),
            "sag".into(),
            "academic".into(),
            tenant_specific.into(),
        ],
        ..Default::default()
    }
}

#[tokio::test]
async fn m1_all_five_isolated_seats_fail_closed_private_and_inherit_academic() {
    for tenant in ["aidali", "zhongye", "shared", "person-dasheng", "person-naomi"] {
        let profile = synthetic_isolated_profile(tenant);
        assert!(profile.is_isolated());
        assert!(profile.effective_github_public_only());

        let sec = secrets(&[]);
        let reg = SourceRegistry::new_local_only(sec, HashMap::new()).with_profile(profile.clone());
        for id in ["obsidian_qmd", "linear", "hindsight", "sag"] {
            assert!(reg.is_disabled(id), "{tenant}: private source {id} must be disabled");
            assert!(
                reg.reject_disabled(&[id.to_string()]).is_err(),
                "{tenant}: explicit private source {id} must be rejected"
            );
        }
        // Profile explicitly disabling academic blocks the whole academic family + new sources.
        let mut academic_disabled = profile.clone();
        academic_disabled.disabled_sources.push("academic".into());
        let reg_ac = SourceRegistry::new_local_only(secrets(&[]), HashMap::new())
            .with_profile(academic_disabled);
        for id in [
            "openalex",
            "arxiv",
            "opencli:pubmed",
            "opencli:semanticscholar",
            "opencli:openreview",
            "opencli:hf",
            "valyu",
        ] {
            assert!(reg_ac.is_disabled(id), "{tenant}: academic source {id} must inherit disabled_sources");
            assert!(reg_ac.reject_disabled(&[id.to_string()]).is_err());
        }
    }
}

#[tokio::test]
async fn m1_isolated_seat_default_public_query_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let profile = synthetic_isolated_profile("aidali");
    let calls = Arc::new(AtomicUsize::new(0));
    let sec = secrets(&[("BRAVE_API_KEY", "dummy-brave")]);
    let reg = SourceRegistry::new_local_only(sec.clone(), HashMap::new())
        .with_profile(profile.clone())
        .with_adapter(Arc::new(StubSearch {
            id: "brave".into(),
            calls: calls.clone(),
            return_items: true,
        }));
    let engine = ResearchEngine::with_components(JudgeMode::Heuristic, sec, reg)
        .with_profile(profile)
        .with_channels_manager(Arc::new(ChannelsManager::builtin_only()))
        .with_cache_dir(dir.path().join("cache"))
        .with_state_dir(dir.path().join("state"));
    let resp = engine
        .run_query(QueryOptions {
            question: "rust tokio async".into(),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            max_hops: 1,
            ..Default::default()
        })
        .await
        .expect("isolated default public query must succeed");
    assert!(resp.evidence.iter().any(|e| e.source == "brave"), "evidence={:?} meta={:?} errors={:?}", resp.evidence, resp.source_metadata, resp.source_errors);
    assert!(calls.load(Ordering::SeqCst) >= 1);
    // No private vault source may appear in response evidence/sources.
    assert!(!resp
        .sources_used
        .iter()
        .any(|s| matches!(s.as_str(), "obsidian_qmd" | "linear" | "hindsight" | "sag")));
    let _ = HealthStatus::Ok;
}

#[tokio::test]
async fn m1_new_key_env_names_are_exact_and_valyu_work_first() {
    let s = secrets(&[
        ("OPENALEX_API_KEY", "oa-key"),
        ("LINKUP_API_KEY", "linkup-key"),
        ("BOCHA_API_KEY", "bocha-key"),
        ("SERPER_API_KEY", "serper-key"),
        ("VALYU_API_KEY_WORK", "work-key"),
        ("VALYU_API_KEY_PERSONAL", "personal-key"),
        ("VALYU_API_KEY", "legacy-key"),
    ]);
    assert_eq!(s.get_openalex_api_key().await.as_deref(), Some("oa-key"));
    assert_eq!(s.get_linkup_api_key().await.as_deref(), Some("linkup-key"));
    assert_eq!(s.get_bocha_api_key().await.as_deref(), Some("bocha-key"));
    assert_eq!(s.get_serper_api_key().await.as_deref(), Some("serper-key"));
    assert_eq!(
        s.get_valyu_api_keys().await,
        vec![
            "work-key".to_string(),
            "personal-key".to_string(),
            "legacy-key".to_string()
        ]
    );
    assert_eq!(s.get_valyu_api_key().await.as_deref(), Some("work-key"));

    let only_personal = secrets(&[("VALYU_API_KEY_PERSONAL", "p-only")]);
    assert_eq!(
        only_personal.get_valyu_api_keys().await,
        vec!["p-only".to_string()]
    );
    let only_legacy = secrets(&[("VALYU_API_KEY", "legacy-only")]);
    assert_eq!(
        only_legacy.get_valyu_api_keys().await,
        vec!["legacy-only".to_string()]
    );
    let empty = secrets(&[]);
    assert!(empty.get_openalex_api_key().await.is_none());
    assert!(empty.get_linkup_api_key().await.is_none());
    assert!(empty.get_bocha_api_key().await.is_none());
    assert!(empty.get_serper_api_key().await.is_none());
    assert!(empty.get_valyu_api_keys().await.is_empty());
}


fn mock_opencli_spawn_log(dir: &std::path::Path, name: &str) -> (String, std::path::PathBuf) {
    let log = dir.join(format!("{name}.args.log"));
    let script = dir.join(if cfg!(windows) { format!("{name}.cmd") } else { name.to_string() });
    #[cfg(windows)]
    {
        std::fs::write(
            &script,
            format!(
                "@echo off\r\necho %*>>\"{}\"\r\necho {{\"ok\":true,\"data\":[]}}\r\n",
                log.display()
            ),
        )
        .unwrap();
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nprintf '%s\\n' '{{\"ok\":true,\"data\":[]}}'\n",
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    (script.to_string_lossy().to_string(), log)
}

fn engine_with_profile_and_stubs(
    dir: &std::path::Path,
    profile: ProfileConfig,
    sec: SecretStore,
    stubs: Vec<Arc<dyn SourceAdapter>>,
) -> ResearchEngine {
    let mut reg = SourceRegistry::new_local_only(sec.clone(), HashMap::new())
        .with_profile(profile.clone());
    for stub in stubs {
        reg = reg.with_adapter(stub);
    }
    ResearchEngine::with_components(JudgeMode::Heuristic, sec, reg)
        .with_profile(profile)
        .with_channels_manager(Arc::new(ChannelsManager::builtin_only()))
        .with_cache_dir(dir.join("cache"))
        .with_state_dir(dir.join("state"))
}

#[tokio::test]
async fn m1_b1_generic_opencli_final_site_disabled_or_excluded_zero_spawn_and_cn_social_has_no_generic() {
    let builtin = builtin_default_channels();
    let cn: Vec<&str> = builtin
        .group("group/cn-social")
        .unwrap()
        .sorted_members()
        .iter()
        .map(|m| m.provider_id.as_str())
        .collect();
    assert!(!cn.contains(&"opencli"), "cn-social must not include generic opencli: {cn:?}");
    for required in [
        "bridge:bilibili_search",
        "opencli:eastmoney",
        "opencli:sinafinance",
        "opencli:36kr",
        "opencli:juejin",
    ] {
        assert!(cn.contains(&required), "cn-social missing {required}");
    }
    let candidate = parse_and_validate_channels(
        include_str!("../channels.v05-m1-candidate.json").as_bytes(),
    )
    .unwrap();
    let cand_cn: Vec<&str> = candidate
        .group("group/cn-social")
        .unwrap()
        .sorted_members()
        .iter()
        .map(|m| m.provider_id.as_str())
        .collect();
    assert!(
        !cand_cn.contains(&"opencli"),
        "candidate cn-social must not include generic opencli: {cand_cn:?}"
    );

    // 1) disabled academic: generic opencli asked for pubmed must not spawn.
    {
        let dir = tempfile::tempdir().unwrap();
        let (bin, log) = mock_opencli_spawn_log(dir.path(), "mock-opencli-b1a");
        let profile = ProfileConfig {
            disabled_sources: vec!["academic".into()],
            ..Default::default()
        };
        let sec = secrets(&[]);
        let engine = engine_with_profile_and_stubs(
            dir.path(),
            profile,
            sec,
            vec![Arc::new(OpenCliAdapter::with_bin(bin))],
        );
        let _ = engine
            .run_query(QueryOptions {
                question: "pubmed rust".into(),
                judge_mode: JudgeMode::Heuristic,
                explicit_sources: Some(vec!["opencli".into()]),
                delivery_mode: DeliveryMode::Fast,
                max_hops: 1,
                ..Default::default()
            })
            .await;
        assert!(
            !log.exists(),
            "disabled academic must prevent generic opencli from spawning pubmed: {:?}",
            log.exists().then(|| std::fs::read_to_string(&log).unwrap_or_default())
        );
    }

    // 2) --exclude opencli:pubmed: generic opencli asked for pubmed must not spawn.
    {
        let dir = tempfile::tempdir().unwrap();
        let (bin, log) = mock_opencli_spawn_log(dir.path(), "mock-opencli-b1b");
        let profile = ProfileConfig::default();
        let sec = secrets(&[]);
        let engine = engine_with_profile_and_stubs(
            dir.path(),
            profile,
            sec,
            vec![Arc::new(OpenCliAdapter::with_bin(bin))],
        );
        let _ = engine
            .run_query(QueryOptions {
                question: "pubmed rust".into(),
                judge_mode: JudgeMode::Heuristic,
                explicit_sources: Some(vec!["opencli".into()]),
                exclude_sources: vec!["opencli:pubmed".into()],
                delivery_mode: DeliveryMode::Fast,
                max_hops: 1,
                ..Default::default()
            })
            .await;
        assert!(!log.exists(), "excluded opencli:pubmed must prevent generic opencli spawn");
    }

    // 3) direct site explicit + exclude: zero spawn.
    {
        let dir = tempfile::tempdir().unwrap();
        let (bin, log) = mock_opencli_spawn_log(dir.path(), "mock-opencli-b1c");
        let profile = ProfileConfig::default();
        let sec = secrets(&[]);
        let engine = engine_with_profile_and_stubs(
            dir.path(),
            profile,
            sec,
            vec![Arc::new(OpenCliSiteAdapter::with_bin("pubmed", bin).unwrap())],
        );
        let _ = engine
            .run_query(QueryOptions {
                question: "rust".into(),
                judge_mode: JudgeMode::Heuristic,
                explicit_sources: Some(vec!["opencli:pubmed".into()]),
                exclude_sources: vec!["opencli:pubmed".into()],
                delivery_mode: DeliveryMode::Fast,
                max_hops: 1,
                ..Default::default()
            })
            .await;
        assert!(!log.exists(), "excluded explicit opencli:pubmed must never spawn");
    }

    // 4) alias `academic` and whole `group/academic` with academic disabled: zero spawn.
    for (label, opts) in [
        (
            "alias",
            QueryOptions {
                question: "rust".into(),
                judge_mode: JudgeMode::Heuristic,
                explicit_sources: Some(vec!["academic".into()]),
                delivery_mode: DeliveryMode::Fast,
                max_hops: 1,
                ..Default::default()
            },
        ),
        (
            "group",
            QueryOptions {
                question: "rust".into(),
                judge_mode: JudgeMode::Heuristic,
                explicit_sources: Some(vec!["group/academic".into()]),
                delivery_mode: DeliveryMode::Fast,
                max_hops: 1,
                ..Default::default()
            },
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (bin, log) = mock_opencli_spawn_log(dir.path(), &format!("mock-opencli-b1-{label}"));
        let profile = ProfileConfig {
            disabled_sources: vec!["academic".into()],
            ..Default::default()
        };
        let sec = secrets(&[]);
        let engine = engine_with_profile_and_stubs(
            dir.path(),
            profile,
            sec,
            vec![
                Arc::new(OpenCliAdapter::with_bin(bin.clone())),
                Arc::new(OpenCliSiteAdapter::with_bin("pubmed", bin).unwrap()),
            ],
        );
        let _ = engine.run_query(opts).await;
        assert!(!log.exists(), "disabled academic {label} must never spawn opencli");
    }
}

const PROBE_SECRET_KEYS: [&str; 7] = [
    "OPENALEX_API_KEY",
    "LINKUP_API_KEY",
    "BOCHA_API_KEY",
    "SERPER_API_KEY",
    "VALYU_API_KEY_WORK",
    "VALYU_API_KEY_PERSONAL",
    "VALYU_API_KEY",
];

#[test]
fn m1_child_env_presence_probe_helper() {
    if std::env::var_os("WRR_ENV_PROBE").is_none() {
        return;
    }
    let bits: String = PROBE_SECRET_KEYS
        .iter()
        .map(|k| if std::env::var_os(k).is_some() { '1' } else { '0' })
        .collect();
    println!("WRR_ENV_BITS={bits}");
}

fn parse_probe_bits(stdout: &[u8]) -> String {
    let text = String::from_utf8_lossy(stdout);
    text.lines()
        .find_map(|l| l.trim().strip_prefix("WRR_ENV_BITS="))
        .unwrap_or_else(|| panic!("probe helper produced no bits: {text}"))
        .trim()
        .to_string()
}

#[tokio::test]
async fn m1_b2_six_keys_and_legacy_valyu_never_inherited_by_children_while_adapters_can_read() {
    let exe = std::env::current_exe().unwrap();
    let args = ["--exact", "m1_child_env_presence_probe_helper", "--nocapture"];

    // Sync std child.
    let mut cmd = std::process::Command::new(&exe);
    cmd.args(args)
        .env("WRR_ENV_PROBE", "1")
        .env("HOME", std::env::temp_dir())
        .env("USERPROFILE", std::env::temp_dir());
    for (i, key) in PROBE_SECRET_KEYS.iter().enumerate() {
        cmd.env(key, format!("fake-secret-{i}"));
    }
    sanitize_std_child_env(&mut cmd);
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "sync probe failed: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(parse_probe_bits(&out.stdout), "0000000", "sync child must only see absence bits");

    // Async tokio child.
    let mut cmd = tokio::process::Command::new(&exe);
    cmd.args(args)
        .env("WRR_ENV_PROBE", "1")
        .env("HOME", std::env::temp_dir())
        .env("USERPROFILE", std::env::temp_dir());
    for (i, key) in PROBE_SECRET_KEYS.iter().enumerate() {
        cmd.env(key, format!("fake-secret-{i}"));
    }
    sanitize_child_env(&mut cmd);
    let out = cmd.output().await.unwrap();
    assert!(out.status.success(), "async probe failed: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(parse_probe_bits(&out.stdout), "0000000", "async child must only see absence bits");

    // Authorized official adapters still read the same keys via SecretStore.
    let all = secrets(&[
        ("OPENALEX_API_KEY", "k-oa"),
        ("LINKUP_API_KEY", "k-lu"),
        ("BOCHA_API_KEY", "k-bo"),
        ("SERPER_API_KEY", "k-se"),
        ("VALYU_API_KEY_WORK", "k-vw"),
        ("VALYU_API_KEY_PERSONAL", "k-vp"),
    ]);
    assert_eq!(all.get_openalex_api_key().await.as_deref(), Some("k-oa"));
    assert_eq!(all.get_linkup_api_key().await.as_deref(), Some("k-lu"));
    assert_eq!(all.get_bocha_api_key().await.as_deref(), Some("k-bo"));
    assert_eq!(all.get_serper_api_key().await.as_deref(), Some("k-se"));
    assert_eq!(
        all.get_valyu_api_keys().await,
        vec!["k-vw".to_string(), "k-vp".to_string()]
    );
    let legacy = secrets(&[("VALYU_API_KEY", "k-vl")]);
    assert_eq!(legacy.get_valyu_api_keys().await, vec!["k-vl".to_string()]);
}

#[tokio::test]
async fn m1_b3_linkup_depth_only_explicit_deep_for_direct_and_group_multi_hop() {
    // Explicit `--sources linkup` with max_hops=2 and no --deep must still send standard depth.
    {
        let dir = tempfile::tempdir().unwrap();
        let (base, captured) = spawn_http_stub(vec![ResponseSpec::json(
            200,
            json!({"results": [{"name": "Linkup Hit", "url": "https://example.com/l", "snippet": "ok"}]}),
        )])
        .await;
        let sec = secrets(&[("LINKUP_API_KEY", "linkup-depth-key")]);
        let linkup = LinkupAdapter::with_api_base(sec.clone(), format!("{}/v1", base));
        let engine = engine_with_profile_and_stubs(
            dir.path(),
            ProfileConfig::default(),
            sec,
            vec![Arc::new(linkup)],
        );
        let _ = engine
            .run_query(QueryOptions {
                question: "rust async".into(),
                judge_mode: JudgeMode::Heuristic,
                explicit_sources: Some(vec!["linkup".into()]),
                delivery_mode: DeliveryMode::Batch,
                max_hops: 2,
                ..Default::default()
            }
            .with_depth(false, Some(2)))
            .await
            .unwrap();
        let reqs = captured.lock().unwrap();
        assert!(!reqs.is_empty(), "direct linkup must have been called");
        for req in reqs.iter() {
            let body: Value = serde_json::from_str(&req.body).unwrap();
            assert_eq!(body["depth"], "standard", "direct linkup without --deep must stay standard");
        }
    }

    // Group web path also sends standard depth without explicit --deep.
    {
        let dir = tempfile::tempdir().unwrap();
        let (base, captured) = spawn_http_stub(vec![ResponseSpec::json(
            200,
            json!({"results": [{"name": "Linkup Group Hit", "url": "https://example.com/g", "snippet": "ok"}]}),
        )])
        .await;
        let sec = secrets(&[("LINKUP_API_KEY", "linkup-depth-key")]);
        let linkup = LinkupAdapter::with_api_base(sec.clone(), format!("{}/v1", base));
        let brave_calls = Arc::new(AtomicUsize::new(0));
        let engine = engine_with_profile_and_stubs(
            dir.path(),
            ProfileConfig::default(),
            sec,
            vec![
                Arc::new(StubSearch {
                    id: "brave".into(),
                    calls: brave_calls.clone(),
                    return_items: false,
                }),
                Arc::new(linkup),
            ],
        );
        let _ = engine
            .run_query(QueryOptions {
                question: "rust async".into(),
                judge_mode: JudgeMode::Heuristic,
                explicit_sources: Some(vec!["group/web".into()]),
                delivery_mode: DeliveryMode::Batch,
                max_hops: 2,
                allow_paid_providers: false,
                ..Default::default()
            }
            .with_depth(false, Some(2)))
            .await
            .unwrap();
        let reqs = captured.lock().unwrap();
        assert!(!reqs.is_empty(), "group web must reach linkup after brave failure");
        for req in reqs.iter() {
            let body: Value = serde_json::from_str(&req.body).unwrap();
            assert_eq!(body["depth"], "standard", "group linkup without --deep must stay standard");
        }
    }

    // Restored legacy multi-hop routing semantics: max_hops>1 and Jev set `.deep` for
    // planning/quick-gate purposes, but provider depth stays standard unless --deep was explicit.
    let hops_only = QueryOptions {
        judge_mode: JudgeMode::Auto,
        delivery_mode: DeliveryMode::Batch,
        ..Default::default()
    }
    .with_depth(false, Some(2));
    assert!(hops_only.deep && hops_only.implicit_deep);
    assert_eq!(hops_only.max_hops, 2);
    let jev = QueryOptions {
        judge_mode: JudgeMode::Jev,
        delivery_mode: DeliveryMode::Batch,
        ..Default::default()
    }
    .with_depth(false, None);
    assert!(jev.deep && jev.implicit_deep, "Jev keeps legacy multi-hop deep semantics");
    assert!(jev.max_hops > 1);
    let explicit_deep = QueryOptions {
        judge_mode: JudgeMode::Auto,
        delivery_mode: DeliveryMode::Batch,
        ..Default::default()
    }
    .with_depth(true, Some(2));
    assert!(explicit_deep.deep && !explicit_deep.implicit_deep, "explicit --deep sets deep");
}

#[tokio::test]
async fn m1_b4_mixed_direct_group_and_degraded_free_lane_keep_exa_zero_on_brave_hit() {
    // 1) --sources github --group web --allow-paid: github runs directly; brave hit stops exa.
    {
        let dir = tempfile::tempdir().unwrap();
        let github_calls = Arc::new(AtomicUsize::new(0));
        let brave_calls = Arc::new(AtomicUsize::new(0));
        let exa_calls = Arc::new(AtomicUsize::new(0));
        let sec = secrets(&[("BRAVE_API_KEY", "dummy-brave")]);
        let engine = engine_with_profile_and_stubs(
            dir.path(),
            ProfileConfig::default(),
            sec,
            vec![
                Arc::new(StubSearch {
                    id: "github".into(),
                    calls: github_calls.clone(),
                    return_items: true,
                }),
                Arc::new(StubSearch {
                    id: "brave".into(),
                    calls: brave_calls.clone(),
                    return_items: true,
                }),
                Arc::new(StubSearch {
                    id: "exa".into(),
                    calls: exa_calls.clone(),
                    return_items: true,
                }),
            ],
        );
        let resp = engine
            .run_query(QueryOptions {
                question: "rust async".into(),
                judge_mode: JudgeMode::Heuristic,
                explicit_sources: Some(vec!["github".into()]),
                groups: vec!["web".into()],
                allow_paid_providers: true,
                delivery_mode: DeliveryMode::Fast,
                max_hops: 1,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(github_calls.load(Ordering::SeqCst), 1, "direct github must run");
        assert_eq!(brave_calls.load(Ordering::SeqCst), 1, "group web brave must run");
        assert_eq!(exa_calls.load(Ordering::SeqCst), 0, "brave hit must prevent paid exa call");
        assert!(resp.evidence.iter().any(|e| e.source == "github"));
        assert!(resp.evidence.iter().any(|e| e.source == "brave"), "evidence={:?} meta={:?} errors={:?}", resp.evidence, resp.source_metadata, resp.source_errors);
        assert!(!resp.evidence.iter().any(|e| e.source == "exa"));
    }

    // 2) Pure group web with only Brave + Exa; Brave has two recent failures (no open breaker)
    //    but must still run before paid Exa and its hit stops Exa.
    {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ledger = HashMap::from([(
            "brave".to_string(),
            ProviderHealthRecord {
                quota_group: "brave".into(),
                samples_24h: vec![
                    HealthSample { ts_ms: now - 2000, latency_ms: 5, ok: false },
                    HealthSample { ts_ms: now - 1000, latency_ms: 5, ok: false },
                ],
                ..Default::default()
            },
        )]);
        std::fs::write(
            state_dir.join("health-ledger.json"),
            serde_json::to_vec(&ledger).unwrap(),
        )
        .unwrap();
        let brave_calls = Arc::new(AtomicUsize::new(0));
        let exa_calls = Arc::new(AtomicUsize::new(0));
        let sec = secrets(&[("BRAVE_API_KEY", "dummy-brave")]);
        let profile = ProfileConfig {
            disabled_sources: vec![
                "linkup".into(),
                "monid:tinyfish_search".into(),
                "valyu".into(),
                "composio:yousearch".into(),
                "bridge:wiki_zh".into(),
                "bridge:wiki_en".into(),
                "tavily".into(),
                "bocha".into(),
                "serper".into(),
            ],
            ..Default::default()
        };
        let engine = engine_with_profile_and_stubs(
            dir.path(),
            profile,
            sec,
            vec![
                Arc::new(StubSearch {
                    id: "brave".into(),
                    calls: brave_calls.clone(),
                    return_items: true,
                }),
                Arc::new(StubSearch {
                    id: "exa".into(),
                    calls: exa_calls.clone(),
                    return_items: true,
                }),
            ],
        );
        let resp = engine
            .run_query(QueryOptions {
                question: "rust async".into(),
                judge_mode: JudgeMode::Heuristic,
                explicit_sources: Some(vec!["group/web".into()]),
                allow_paid_providers: true,
                delivery_mode: DeliveryMode::Fast,
                max_hops: 1,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(brave_calls.load(Ordering::SeqCst), 1, "degraded free brave runs before paid exa");
        assert_eq!(exa_calls.load(Ordering::SeqCst), 0, "brave hit stops paid exa");
        assert!(resp.evidence.iter().any(|e| e.source == "brave"), "evidence={:?} meta={:?} errors={:?}", resp.evidence, resp.source_metadata, resp.source_errors);
        assert!(!resp.evidence.iter().any(|e| e.source == "exa"));
    }
}

#[tokio::test]
async fn m1_b4b_explicit_member_hit_in_mixed_group_stops_paid_tail_deterministically() {
    // Deterministic clean-config reproduction of the mixed direct/group ordering bug:
    // `--sources brave,group/web` on builtin channels must run explicit brave once and stop
    // the ordered free lane before paid Exa (no dependency on host ~/.config/wrr state).
    let dir = tempfile::tempdir().unwrap();
    let brave_calls = Arc::new(AtomicUsize::new(0));
    let exa_calls = Arc::new(AtomicUsize::new(0));
    let engine = engine_with_profile_and_stubs(
        dir.path(),
        ProfileConfig::default(),
        secrets(&[]),
        vec![
            Arc::new(StubSearch {
                id: "brave".into(),
                calls: brave_calls.clone(),
                return_items: true,
            }),
            Arc::new(StubSearch {
                id: "exa".into(),
                calls: exa_calls.clone(),
                return_items: true,
            }),
        ],
    );
    let resp = engine
        .run_query(QueryOptions {
            question: "rust".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["brave".into(), "group/web".into()]),
            delivery_mode: DeliveryMode::Fast,
            max_hops: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(brave_calls.load(Ordering::SeqCst), 1, "explicit brave must run exactly once");
    assert_eq!(exa_calls.load(Ordering::SeqCst), 0, "brave hit in mixed group must stop paid exa");
    assert!(resp.evidence.iter().any(|e| e.source == "brave"));
    assert!(!resp.evidence.iter().any(|e| e.source == "exa"));
}

#[tokio::test]
async fn m1_b5_automatic_query_never_forces_exa_when_brave_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let brave_calls = Arc::new(AtomicUsize::new(0));
    let exa_calls = Arc::new(AtomicUsize::new(0));
    let sec = secrets(&[("BRAVE_API_KEY", "dummy-brave")]);
    let engine = engine_with_profile_and_stubs(
        dir.path(),
        ProfileConfig::default(),
        sec,
        vec![
            Arc::new(StubSearch {
                id: "brave".into(),
                calls: brave_calls.clone(),
                return_items: true,
            }),
            Arc::new(StubSearch {
                id: "exa".into(),
                calls: exa_calls.clone(),
                return_items: true,
            }),
        ],
    );
    let resp = engine
        .run_query(QueryOptions {
            question: "aurora storm forecast".into(),
            judge_mode: JudgeMode::Heuristic,
            allow_paid_providers: true,
            delivery_mode: DeliveryMode::Fast,
            max_hops: 1,
            ..Default::default()
        })
        .await
        .expect("automatic free-first query must succeed");
    assert_eq!(brave_calls.load(Ordering::SeqCst), 1, "brave must run automatically");
    assert_eq!(exa_calls.load(Ordering::SeqCst), 0, "automatic path must not force paid exa after brave success");
    assert!(resp.evidence.iter().any(|e| e.source == "brave"), "evidence={:?} meta={:?} errors={:?}", resp.evidence, resp.source_metadata, resp.source_errors);
    assert!(!resp.evidence.iter().any(|e| e.source == "exa"));
}

#[tokio::test]
async fn m1_b6_five_distinct_isolated_configs_run_query_private_denied_public_ok_academic_zero() {
    let tenants = ["aidali", "zhongye", "shared", "person-dasheng", "person-naomi"];
    let profiles: Vec<ProfileConfig> = tenants
        .iter()
        .map(|t| synthetic_isolated_profile(t))
        .collect();
    let signatures: std::collections::HashSet<String> = profiles
        .iter()
        .map(|p| {
            format!(
                "{}|{}|{}",
                p.tenant_taint.join(","),
                p.obsidian_vault_roots.join(","),
                p.disabled_sources.join(",")
            )
        })
        .collect();
    assert_eq!(signatures.len(), 5, "five synthetic tenant configurations must be distinct");

    let private_repo_response = json!({
        "items": [{
            "full_name": "tenant/private-secret",
            "html_url": "https://github.com/tenant/private-secret",
            "private": true,
            "description": "PRIVATE_STUB_SECRET_DO_NOT_SURFACE",
            "stargazers_count": 7
        }]
    });
    let academic_ids = [
        "openalex",
        "arxiv",
        "opencli:pubmed",
        "opencli:semanticscholar",
        "opencli:openreview",
        "opencli:hf",
        "valyu",
    ];

    for (tenant, profile) in tenants.iter().zip(profiles.iter()) {
        assert!(profile.is_isolated());
        assert!(profile.effective_github_public_only());
        let dir = tempfile::tempdir().unwrap();
        let (gh_base, gh_cap) = spawn_http_stub(vec![
            ResponseSpec::json(200, private_repo_response.clone()),
            ResponseSpec::json(200, private_repo_response.clone()),
        ])
        .await;
        let sec = secrets(&[
            ("BRAVE_API_KEY", "dummy-brave"),
            ("GITHUB_TOKEN", "mock-github-token-isolated-seat"),
        ]);
        let gh = GitHubAdapter::with_api_base(sec.clone(), gh_base, None).with_profile(profile.clone());
        let brave_calls = Arc::new(AtomicUsize::new(0));
        let mut stubs: Vec<Arc<dyn SourceAdapter>> = vec![
            Arc::new(gh),
            Arc::new(StubSearch {
                id: "brave".into(),
                calls: brave_calls.clone(),
                return_items: true,
            }),
        ];
        let mut academic_counters: HashMap<String, Arc<AtomicUsize>> = HashMap::new();
        for id in academic_ids {
            let counter = Arc::new(AtomicUsize::new(0));
            academic_counters.insert(id.to_string(), counter.clone());
            stubs.push(Arc::new(StubSearch {
                id: id.to_string(),
                calls: counter,
                return_items: true,
            }));
        }
        let engine = engine_with_profile_and_stubs(
            dir.path(),
            profile.clone(),
            sec,
            stubs,
        );

        // 1) Private explicit sources rejected fail-closed.
        for private_id in ["obsidian_qmd", "linear", "hindsight", "sag"] {
            let res = engine
                .run_query(QueryOptions {
                    question: "private notes".into(),
                    judge_mode: JudgeMode::Heuristic,
                    explicit_sources: Some(vec![private_id.into()]),
                    delivery_mode: DeliveryMode::Fast,
                    max_hops: 1,
                    ..Default::default()
                })
                .await;
            assert!(res.is_err(), "{tenant}: private source {private_id} must be rejected");
        }

        // 2) Actual private GitHub stub response produces no evidence; loopback must be hit
        // anonymously with exact call count and errors must never be swallowed.
        {
            let resp = engine
                .run_query(QueryOptions {
                    question: "rust tokio".into(),
                    judge_mode: JudgeMode::Heuristic,
                    explicit_sources: Some(vec!["github".into()]),
                    delivery_mode: DeliveryMode::Fast,
                    max_hops: 1,
                    ..Default::default()
                })
                .await
                .unwrap_or_else(|e| panic!("{tenant}: isolated github query must not swallow error: {e}"));
            assert!(
                !resp.evidence.iter().any(|e| e.source == "github"
                    || e.title.contains("private-secret")
                    || e.snippet.contains("PRIVATE_STUB_SECRET")
                    || e.locator.contains("private-secret")),
                "{tenant}: private GitHub stub response must not produce results: {:?}",
                resp.evidence
            );
            let reqs = gh_cap.lock().unwrap();
            assert_eq!(
                reqs.len(),
                2,
                "{tenant}: isolated github must hit repos+issues loopback stub exactly twice (code skipped)"
            );
            for req in reqs.iter() {
                assert!(
                    !req.headers.contains_key("authorization"),
                    "{tenant}: isolated github must never forward token: {}",
                    req.line
                );
            }
        }

        // 3) Default public query still succeeds via brave.
        {
            let resp = engine
                .run_query(QueryOptions {
                    question: "rust tokio async".into(),
                    judge_mode: JudgeMode::Heuristic,
                    delivery_mode: DeliveryMode::Fast,
                    max_hops: 1,
                    ..Default::default()
                })
                .await
                .unwrap_or_else(|e| panic!("{tenant}: default public query must succeed: {e}"));
            assert!(resp.evidence.iter().any(|e| e.source == "brave"), "{tenant}");
            assert!(brave_calls.load(Ordering::SeqCst) >= 1, "{tenant}");
            assert!(!resp
                .evidence
                .iter()
                .any(|e| matches!(e.source.as_str(), "obsidian_qmd" | "linear" | "hindsight" | "sag")));
        }

        // 4) Academic whole group and alias make zero calls.
        for (kind, sources) in [
            ("group", vec!["group/academic".to_string()]),
            ("alias", vec!["academic".to_string()]),
        ] {
            let res = engine
                .run_query(QueryOptions {
                    question: "rust paper".into(),
                    judge_mode: JudgeMode::Heuristic,
                    explicit_sources: Some(sources),
                    allow_paid_providers: true,
                    delivery_mode: DeliveryMode::Fast,
                    max_hops: 1,
                    ..Default::default()
                })
                .await;
            let _ = res;
            for id in academic_ids {
                assert_eq!(
                    academic_counters[id].load(Ordering::SeqCst),
                    0,
                    "{tenant}: disabled academic {kind} must make zero calls to {id}"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// R2 targeted-fix cross-platform red/green contracts (no cfg(unix)).
// ---------------------------------------------------------------------------

fn planner_response(queries: serde_json::Value) -> ResponseSpec {
    let content = json!({ "queries": queries }).to_string();
    ResponseSpec::json(
        200,
        json!({
            "model": "mock-planner",
            "choices": [{"message": {"role": "assistant", "content": content}}]
        }),
    )
}

fn generic_judge_response() -> ResponseSpec {
    let content = json!({
        "queries": {"opencli": ["wiki rust"]},
        "selected_sources": ["opencli"],
        "scores": {},
        "dropped_injection_ids": [],
        "answerable": 0.9,
        "claims": [],
        "leads": [],
        "gaps": [],
        "supported": true,
        "contradicted": false,
        "confidence": 0.9,
        "rationale": "stub",
        "action": "stop",
        "next_queries": []
    })
    .to_string();
    ResponseSpec::json(
        200,
        json!({
            "model": "mock-judge",
            "choices": [{"message": {"role": "assistant", "content": content}}]
        }),
    )
}

fn engine_with_planner_stub(
    dir: &std::path::Path,
    profile: ProfileConfig,
    sec: SecretStore,
    opencli_bin: String,
    planner_base: &str,
) -> ResearchEngine {
    let mut reg = SourceRegistry::new_local_only(sec.clone(), HashMap::new())
        .with_profile(profile.clone());
    reg = reg.with_adapter(Arc::new(OpenCliAdapter::with_bin(opencli_bin)));
    let mut router = DecisionRouter::new(JudgeMode::Auto, sec.clone());
    router.planner = Arc::new(LocalOpenAiJudge::with_endpoint(
        planner_base.to_string(),
        "mock-planner",
        Some("planner-stub-key".into()),
        sec.clone(),
    ));
    router.local = Arc::new(LocalOpenAiJudge::with_endpoint(
        planner_base.to_string(),
        "mock-judge",
        Some("planner-stub-key".into()),
        sec.clone(),
    ));
    ResearchEngine::with_components(JudgeMode::Auto, sec, reg)
        .with_router(router)
        .with_profile(profile)
        .with_channels_manager(Arc::new(ChannelsManager::builtin_only()))
        .with_cache_dir(dir.join("cache"))
        .with_state_dir(dir.join("state"))
}

#[tokio::test]
async fn m1_r2_red_generic_opencli_multiquery_site_filter_all_orders() {
    let orders: Vec<(&str, Vec<&str>, bool)> = vec![
        ("pubmed_only", vec!["pubmed rust"], false),
        ("pubmed_then_wiki", vec!["pubmed rust", "wiki rust"], true),
        ("wiki_then_pubmed", vec!["wiki rust", "pubmed rust"], true),
    ];
    for (label, queries, expect_wiki) in orders {
        let dir = tempfile::tempdir().unwrap();
        let (bin, log) = mock_opencli_spawn_log(dir.path(), "mock-opencli-req");
        let (planner_base, planner_cap) = spawn_http_stub(vec![
            planner_response(json!({ "opencli": queries.clone() })),
            generic_judge_response(),
        ])
        .await;
        let profile = ProfileConfig {
            disabled_sources: vec!["academic".into()],
            ..Default::default()
        };
        let sec = secrets(&[]);
        let engine = engine_with_planner_stub(
            dir.path(),
            profile,
            sec,
            bin,
            &planner_base,
        );
        let res = engine
            .run_query(QueryOptions {
                question: "rust research".into(),
                judge_mode: JudgeMode::Auto,
                explicit_sources: Some(vec!["opencli".into()]),
                delivery_mode: DeliveryMode::Batch,
                max_hops: 1,
                ..Default::default()
            })
            .await;
        assert!(res.is_ok(), "{label}: query must complete without swallowed error: {res:?}");
        assert!(
            !planner_cap.lock().unwrap().is_empty(),
            "{label}: formal planner stub must have been called"
        );
        let logged = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(
            !logged.contains("pubmed"),
            "{label}: disabled academic site pubmed must have ZERO child process calls, log={logged:?}"
        );
        if expect_wiki {
            assert!(
                logged.contains("wikipedia"),
                "{label}: non-disabled wiki site must still execute, log={logged:?}"
            );
        } else {
            assert!(
                !log.exists(),
                "{label}: all-disabled plan must spawn zero opencli processes"
            );
        }
    }
}

#[tokio::test]
async fn m1_r2_red_multihop_max_hops_and_linkup_explicit_deep_contract() {
    // Restored legacy contract: max_hops>1 and Jev keep multi-hop planning active, while
    // actual Linkup `deep` requests remain gated strictly by explicit --deep.
    let hops_only = QueryOptions {
        judge_mode: JudgeMode::Auto,
        delivery_mode: DeliveryMode::Fast,
        explicit_sources: Some(vec!["linkup".into()]),
        ..Default::default()
    }
    .with_depth(false, Some(2));
    assert!(hops_only.deep, "--max-hops 2 must preserve legacy deep multi-hop semantics");
    assert_eq!(hops_only.max_hops, 2);
    assert_ne!(hops_only.delivery_mode, DeliveryMode::Fast);

    let jev = QueryOptions {
        judge_mode: JudgeMode::Jev,
        delivery_mode: DeliveryMode::Fast,
        explicit_sources: Some(vec!["linkup".into()]),
        ..Default::default()
    }
    .with_depth(false, None);
    assert!(jev.deep && jev.max_hops > 1 && jev.delivery_mode != DeliveryMode::Fast);

    // Actual Linkup request depth: standard when `--deep` was not explicitly passed, deep only
    // when explicitly passed, even though legacy `.deep` is true for multi-hop routing.
    for (explicit_deep, expected_depth) in [(false, "standard"), (true, "deep")] {
        let dir = tempfile::tempdir().unwrap();
        let (base, captured) = spawn_http_stub(vec![ResponseSpec::json(
            200,
            json!({"results": [{"name": "Hit", "url": "https://example.com/hit", "snippet": "ok"}]}),
        )])
        .await;
        let sec = secrets(&[("LINKUP_API_KEY", "linkup-contract-key")]);
        let linkup = LinkupAdapter::with_api_base(sec.clone(), format!("{}/v1", base));
        let engine = engine_with_profile_and_stubs(
            dir.path(),
            ProfileConfig::default(),
            sec,
            vec![Arc::new(linkup)],
        );
        let res = engine
            .run_query(
                QueryOptions {
                    question: "rust async multi hop".into(),
                    judge_mode: JudgeMode::Heuristic,
                    explicit_sources: Some(vec!["linkup".into()]),
                    delivery_mode: DeliveryMode::Batch,
                    max_hops: 2,
                    ..Default::default()
                }
                .with_depth(explicit_deep, Some(2)),
            )
            .await;
        assert!(res.is_ok(), "linkup query failed: {res:?}");
        let reqs = captured.lock().unwrap();
        assert!(!reqs.is_empty(), "linkup loopback stub must be called");
        for req in reqs.iter() {
            let body: Value = serde_json::from_str(&req.body).unwrap();
            assert_eq!(
                body["depth"], expected_depth,
                "explicit_deep={explicit_deep} must control Linkup request depth"
            );
        }
    }
}

struct EmptyStub {
    id: String,
}

#[async_trait]
impl SourceAdapter for EmptyStub {
    fn id(&self) -> &str {
        &self.id
    }
    fn display_name(&self) -> &str {
        "EmptyStub"
    }
    fn dialect_hint(&self) -> &str {
        "stub"
    }
    async fn search(&self, _query: &str, _max_results: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        Ok(Vec::new())
    }
}

fn seed_provider_latency(root: &std::path::Path, id: &str, latencies: Vec<u64>) {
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

struct EventStub {
    id: String,
    calls: Arc<AtomicUsize>,
    return_items: bool,
    events: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl SourceAdapter for EventStub {
    fn id(&self) -> &str {
        &self.id
    }
    fn display_name(&self) -> &str {
        "EventStub"
    }
    fn dialect_hint(&self) -> &str {
        "stub"
    }
    async fn search(&self, _query: &str, _max_results: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.events.lock().unwrap().push(format!("start:{}", self.id));
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        self.events.lock().unwrap().push(format!("end:{}", self.id));
        if self.return_items {
            Ok(vec![evidence(&self.id, &format!("{}-result", self.id))])
        } else {
            Err(anyhow::anyhow!("stub exhaustion"))
        }
    }
}

#[tokio::test]
async fn m1_r2_red_heuristic_social_free_first_batched_escalation() {
    // Heuristic ordering rationale and free-before-paid selection for all three platforms.
    let platforms = [
        ("reddit discussion", "monid:reddit", "tikhub-reddit", "composio:reddit"),
        ("twitter thread", "monid:x", "tikhub-twitter", "composio:twitter"),
        ("youtube video", "monid:youtube", "tikhub-youtube", "composio:youtube"),
    ];
    for (question, free_id, paid_id, comp_id) in platforms {
        let descs = vec![
            SourceDescriptor {
                id: paid_id.to_string(),
                display_name: paid_id.to_string(),
                dialect_hint: "social".into(),
                is_scout: false,
                health: HealthStatus::Ok,
            },
            SourceDescriptor {
                id: free_id.to_string(),
                display_name: free_id.to_string(),
                dialect_hint: "social".into(),
                is_scout: false,
                health: HealthStatus::Ok,
            },
            SourceDescriptor {
                id: comp_id.to_string(),
                display_name: comp_id.to_string(),
                dialect_hint: "social".into(),
                is_scout: false,
                health: HealthStatus::OptionalUnconfigured,
            },
        ];
        let sel = HeuristicJudge::new()
            .select_sources(question, None, &descs)
            .await
            .unwrap();
        let pos_free = sel
            .selected_sources
            .iter()
            .position(|s| s == free_id)
            .unwrap_or_else(|| panic!("{question}: free {free_id} must be selected: {:?}", sel.selected_sources));
        let pos_paid = sel
            .selected_sources
            .iter()
            .position(|s| s == paid_id)
            .unwrap_or_else(|| panic!("{question}: paid {paid_id} must be selected: {:?}", sel.selected_sources));
        assert!(
            pos_free < pos_paid,
            "{question}: free {free_id} must precede paid {paid_id}: {:?}",
            sel.selected_sources
        );
        assert!(
            !sel.rationale.contains("Exa #1"),
            "{question}: stale Exa #1 rationale must be corrected: {}",
            sel.rationale
        );

        // 1) Free hit: paid TikHub must receive ZERO calls.
        {
            let dir = tempfile::tempdir().unwrap();
            let free_calls = Arc::new(AtomicUsize::new(0));
            let paid_calls = Arc::new(AtomicUsize::new(0));
            let events = Arc::new(Mutex::new(Vec::new()));
            let sec = secrets(&[("MONID_API_KEY", "monid-test-key")]);
            let engine = engine_with_profile_and_stubs(
                dir.path(),
                ProfileConfig::default(),
                sec,
                vec![
                    Arc::new(EventStub {
                        id: free_id.into(),
                        calls: free_calls.clone(),
                        return_items: true,
                        events: events.clone(),
                    }),
                    Arc::new(EventStub {
                        id: paid_id.into(),
                        calls: paid_calls.clone(),
                        return_items: true,
                        events: events.clone(),
                    }),
                ],
            );
            let resp = engine
                .run_query(QueryOptions {
                    question: question.into(),
                    judge_mode: JudgeMode::Heuristic,
                    allow_paid_providers: true,
                    delivery_mode: DeliveryMode::Batch,
                    max_hops: 1,
                    ..Default::default()
                })
                .await
                .expect("automatic social query must succeed");
            assert_eq!(free_calls.load(Ordering::SeqCst), 1, "{question}: free lane runs once");
            assert_eq!(
                paid_calls.load(Ordering::SeqCst),
                0,
                "{question}: free hit must skip paid TikHub entirely"
            );
            assert!(
                resp.evidence.iter().any(|e| e.source == free_id),
                "{question}: free evidence expected, evidence={:?}",
                resp.evidence
            );
            assert!(!resp.evidence.iter().any(|e| e.source == paid_id));
        }

        // 2) Free exhausted/fails: only then escalate to paid TikHub, strictly after free completes.
        {
            let dir = tempfile::tempdir().unwrap();
            let free_calls = Arc::new(AtomicUsize::new(0));
            let paid_calls = Arc::new(AtomicUsize::new(0));
            let events = Arc::new(Mutex::new(Vec::new()));
            let sec = secrets(&[("MONID_API_KEY", "monid-test-key")]);
            let engine = engine_with_profile_and_stubs(
                dir.path(),
                ProfileConfig::default(),
                sec,
                vec![
                    Arc::new(EventStub {
                        id: free_id.into(),
                        calls: free_calls.clone(),
                        return_items: false,
                        events: events.clone(),
                    }),
                    Arc::new(EventStub {
                        id: paid_id.into(),
                        calls: paid_calls.clone(),
                        return_items: true,
                        events: events.clone(),
                    }),
                ],
            );
            let resp = engine
                .run_query(QueryOptions {
                    question: question.into(),
                    judge_mode: JudgeMode::Heuristic,
                    allow_paid_providers: true,
                    delivery_mode: DeliveryMode::Batch,
                    max_hops: 1,
                    ..Default::default()
                })
                .await
                .expect("paid escalation after free failure must not fail query");
            assert_eq!(free_calls.load(Ordering::SeqCst), 1, "{question}: free lane attempted");
            assert_eq!(
                paid_calls.load(Ordering::SeqCst),
                1,
                "{question}: paid escalation runs only after free exhaustion"
            );
            let ev = events.lock().unwrap().clone();
            let free_end = ev.iter().position(|e| e == &format!("end:{free_id}")).expect("free end recorded");
            let paid_start = ev.iter().position(|e| e == &format!("start:{paid_id}")).expect("paid start recorded");
            assert!(
                free_end < paid_start,
                "{question}: paid must not launch in the same batch before free completes: {ev:?}"
            );
            assert!(resp.evidence.iter().any(|e| e.source == paid_id));
        }

        // 3) Existing paid lock remains: without --allow-paid TikHub gets zero calls.
        {
            let dir = tempfile::tempdir().unwrap();
            let free_calls = Arc::new(AtomicUsize::new(0));
            let paid_calls = Arc::new(AtomicUsize::new(0));
            let events = Arc::new(Mutex::new(Vec::new()));
            let sec = secrets(&[("MONID_API_KEY", "monid-test-key")]);
            let engine = engine_with_profile_and_stubs(
                dir.path(),
                ProfileConfig::default(),
                sec,
                vec![
                    Arc::new(EventStub {
                        id: free_id.into(),
                        calls: free_calls.clone(),
                        return_items: false,
                        events: events.clone(),
                    }),
                    Arc::new(EventStub {
                        id: paid_id.into(),
                        calls: paid_calls.clone(),
                        return_items: true,
                        events: events.clone(),
                    }),
                ],
            );
            let _ = engine
                .run_query(QueryOptions {
                    question: question.into(),
                    judge_mode: JudgeMode::Heuristic,
                    allow_paid_providers: false,
                    delivery_mode: DeliveryMode::Batch,
                    max_hops: 1,
                    ..Default::default()
                })
                .await;
            assert_eq!(free_calls.load(Ordering::SeqCst), 1, "{question}: free lane still runs");
            assert_eq!(
                paid_calls.load(Ordering::SeqCst),
                0,
                "{question}: paid lock must zero TikHub calls without --allow-paid"
            );
        }
    }
}

#[tokio::test]
async fn m1_r3_red_over8_cap_free_first_social_escalation() {
    // Reproduce the >8 automatic candidate cap with the seven fixed leading providers:
    // brave, tavily, linkup, bocha, monid:tinyfish_search, obsidian_qmd, github.
    // Healthy free Monid has [50]ms history while paid TikHub has no history (p90=0ms).
    // All nine scenarios (3 platforms x free-hit / allowed escalation / paid lock) are
    // offline, isolated, empty-profile, and cross-platform.
    let top_seven = [
        "brave",
        "tavily",
        "linkup",
        "bocha",
        "monid:tinyfish_search",
        "obsidian_qmd",
        "github",
    ];
    let platforms = [
        ("reddit rust", "monid:reddit", "tikhub-reddit"),
        ("twitter rust", "monid:x", "tikhub-twitter"),
        ("youtube rust", "monid:youtube", "tikhub-youtube"),
    ];
    let synthetic_keys = [
        ("MONID_API_KEY", "dummy-monid-placeholder"),
        ("BRAVE_API_KEY", "dummy-brave-placeholder"),
        ("LINKUP_API_KEY", "dummy-linkup-placeholder"),
        ("TAVILY_API_KEY", "dummy-tavily-placeholder"),
        ("BOCHA_API_KEY", "dummy-bocha-placeholder"),
    ];
    let mut failures: Vec<String> = Vec::new();
    let ledger_rows_for = |dir: &std::path::Path, provider_id: &str| -> Vec<serde_json::Value> {
        std::fs::read_to_string(dir.join("state").join("usage-ledger.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|v| v.get("provider_id").and_then(|p| p.as_str()) == Some(provider_id))
            .collect()
    };
    macro_rules! check {
        ($cond:expr, $($fmt:tt)*) => {
            if !$cond {
                failures.push(format!($($fmt)*));
            }
        };
    }
    for (question, free_id, paid_id) in platforms {
        let expected_selected: Vec<String> = top_seven
            .iter()
            .map(|s| (*s).to_string())
            .chain(std::iter::once(free_id.to_string()))
            .collect();
        let build_engine = |dir: &std::path::Path,
                            free_calls: Arc<AtomicUsize>,
                            paid_calls: Arc<AtomicUsize>,
                            free_items: bool,
                            paid_items: bool,
                            events: Arc<Mutex<Vec<String>>>| {
            seed_provider_latency(dir, free_id, vec![50]);
            let mut stubs: Vec<Arc<dyn SourceAdapter>> = top_seven
                .iter()
                .map(|id| Arc::new(EmptyStub { id: (*id).to_string() }) as Arc<dyn SourceAdapter>)
                .collect();
            stubs.push(Arc::new(EventStub {
                id: free_id.into(),
                calls: free_calls,
                return_items: free_items,
                events: events.clone(),
            }));
            stubs.push(Arc::new(EventStub {
                id: paid_id.into(),
                calls: paid_calls,
                return_items: paid_items,
                events,
            }));
            engine_with_profile_and_stubs(
                dir,
                ProfileConfig::default(),
                secrets(&synthetic_keys),
                stubs,
            )
        };

        // 1) Free hit: paid TikHub must receive zero calls.
        {
            let dir = tempfile::tempdir().unwrap();
            let free_calls = Arc::new(AtomicUsize::new(0));
            let paid_calls = Arc::new(AtomicUsize::new(0));
            let events = Arc::new(Mutex::new(Vec::new()));
            let engine = build_engine(
                dir.path(),
                free_calls.clone(),
                paid_calls.clone(),
                true,
                true,
                events.clone(),
            );
            let runtime_path = dir.path().join("cache/provider_runtime.json");
            let mut runtime_map: HashMap<String, ProviderRuntime> =
                serde_json::from_slice(&std::fs::read(&runtime_path).unwrap()).unwrap();
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u128;
            let mut tail_runtime = ProviderRuntime::default();
            tail_runtime.state = BreakerState::HalfOpen;
            tail_runtime.opened_at_ms = Some(now_ms.saturating_sub(60_000));
            tail_runtime.accounting.attempts = 5;
            tail_runtime.accounting.total_cost_usd = 2.5;
            runtime_map.insert(paid_id.to_string(), tail_runtime);
            std::fs::write(&runtime_path, serde_json::to_vec(&runtime_map).unwrap()).unwrap();
            let resp = engine
                .run_query(QueryOptions {
                    question: question.into(),
                    judge_mode: JudgeMode::Heuristic,
                    allow_paid_providers: true,
                    delivery_mode: DeliveryMode::Fast,
                    max_hops: 1,
                    ..Default::default()
                })
                .await
                .expect("over-8 free-hit social query must succeed");
            let selected = &resp.hop_trace[0].selected_sources;
            check!(
                selected == &expected_selected,
                "{question} [free-hit]: capped window expected {:?}, got {:?}",
                expected_selected,
                selected
            );
            let fc = free_calls.load(Ordering::SeqCst);
            let pc = paid_calls.load(Ordering::SeqCst);
            check!(fc == 1, "{question} [free-hit]: free calls expected 1, got {fc}");
            check!(pc == 0, "{question} [free-hit]: paid calls expected 0, got {pc}");
            check!(
                resp.evidence.iter().any(|e| e.source == free_id),
                "{question} [free-hit]: free evidence missing, evidence={:?}",
                resp.evidence
            );
            check!(
                !resp.evidence.iter().any(|e| e.source == paid_id),
                "{question} [free-hit]: paid evidence must be absent"
            );
            let after_map: HashMap<String, ProviderRuntime> =
                serde_json::from_slice(&std::fs::read(&runtime_path).unwrap()).unwrap();
            check!(
                after_map.get(paid_id).map(|r| r.accounting.attempts) == Some(5),
                "{question} [free-hit]: unexecuted paid tail attempts must stay unchanged"
            );
            check!(
                resp.hop_trace[0].breaker_state == "closed",
                "{question} [free-hit]: unexecuted half-open tail must not affect trace state: {}",
                resp.hop_trace[0].breaker_state
            );
            check!(
                resp.hop_trace[0].cost_usd < 1.0,
                "{question} [free-hit]: unexecuted paid tail baseline cost leaked into trace: {}",
                resp.hop_trace[0].cost_usd
            );
            // Concern #9: free hit must not list the paid tail in sources_used/runtime_metrics/ledger.
            check!(
                !resp.sources_used.iter().any(|id| id == paid_id),
                "{question} [free-hit]: paid tail leaked into sources_used {:?}",
                resp.sources_used
            );
            check!(
                resp.hop_trace[0].attempts == expected_selected.len() as u64,
                "{question} [free-hit]: per-request attempts expected {}, got {}",
                expected_selected.len(),
                resp.hop_trace[0].attempts
            );
            check!(
                ledger_rows_for(dir.path(), paid_id).is_empty(),
                "{question} [free-hit]: paid tail wrote usage-ledger rows"
            );
        }

        // 2) Free exhausted: --allow-paid escalates to paid TikHub only after free completes.
        {
            let dir = tempfile::tempdir().unwrap();
            let free_calls = Arc::new(AtomicUsize::new(0));
            let paid_calls = Arc::new(AtomicUsize::new(0));
            let events = Arc::new(Mutex::new(Vec::new()));
            let engine = build_engine(
                dir.path(),
                free_calls.clone(),
                paid_calls.clone(),
                false,
                true,
                events.clone(),
            );
            let runtime_path = dir.path().join("cache/provider_runtime.json");
            let mut runtime_map: HashMap<String, ProviderRuntime> =
                serde_json::from_slice(&std::fs::read(&runtime_path).unwrap()).unwrap();
            let mut paid_runtime = ProviderRuntime::default();
            paid_runtime.accounting.attempts = 7;
            paid_runtime.accounting.total_cost_usd = 9.25;
            runtime_map.insert(paid_id.to_string(), paid_runtime);
            std::fs::write(&runtime_path, serde_json::to_vec(&runtime_map).unwrap()).unwrap();
            let baseline_attempts: u64 = runtime_map
                .values()
                .map(|r| r.accounting.attempts)
                .sum();
            let baseline_cost: f64 = runtime_map
                .values()
                .map(|r| r.accounting.total_cost_usd)
                .sum();
            let resp = engine
                .run_query(QueryOptions {
                    question: question.into(),
                    judge_mode: JudgeMode::Heuristic,
                    allow_paid_providers: true,
                    delivery_mode: DeliveryMode::Fast,
                    max_hops: 1,
                    ..Default::default()
                })
                .await
                .expect("over-8 paid escalation after free failure must not fail query");
            let selected = &resp.hop_trace[0].selected_sources;
            check!(
                selected == &expected_selected,
                "{question} [escalate]: capped window expected {:?}, got {:?}",
                expected_selected,
                selected
            );
            let fc = free_calls.load(Ordering::SeqCst);
            let pc = paid_calls.load(Ordering::SeqCst);
            check!(fc == 1, "{question} [escalate]: free calls expected 1, got {fc}");
            check!(pc == 1, "{question} [escalate]: paid calls expected 1, got {pc}");
            let ev = events.lock().unwrap().clone();
            match (
                ev.iter().position(|e| e == &format!("end:{free_id}")),
                ev.iter().position(|e| e == &format!("start:{paid_id}")),
            ) {
                (Some(free_end), Some(paid_start)) => check!(
                    free_end < paid_start,
                    "{question} [escalate]: paid must launch after free finishes: {ev:?}"
                ),
                _ => failures.push(format!(
                    "{question} [escalate]: missing free-end/paid-start events: {ev:?}"
                )),
            }
            check!(
                resp.evidence.iter().any(|e| e.source == paid_id),
                "{question} [escalate]: paid evidence missing, evidence={:?}",
                resp.evidence
            );
            let after_map: HashMap<String, ProviderRuntime> =
                serde_json::from_slice(&std::fs::read(&runtime_path).unwrap()).unwrap();
            let after_attempts: u64 = after_map
                .values()
                .map(|r| r.accounting.attempts)
                .sum();
            let after_cost: f64 = after_map
                .values()
                .map(|r| r.accounting.total_cost_usd)
                .sum();
            check!(
                after_map.get(paid_id).map(|r| r.accounting.attempts) == Some(8),
                "{question} [escalate]: seeded paid baseline attempts must be preserved"
            );
            check!(
                resp.hop_trace[0].attempts == after_attempts.saturating_sub(baseline_attempts),
                "{question} [escalate]: trace attempts {} must equal actual per-hop delta {}",
                resp.hop_trace[0].attempts,
                after_attempts.saturating_sub(baseline_attempts)
            );
            check!(
                (resp.hop_trace[0].cost_usd - (after_cost - baseline_cost)).abs() < 1e-6,
                "{question} [escalate]: trace cost {} must equal per-hop delta {}",
                resp.hop_trace[0].cost_usd,
                after_cost - baseline_cost
            );
            // Concern #9: paid escalation beyond the >8 window is honestly reflected in all
            // three same-request surfaces: sources_used, runtime_metrics and the ledger.
            check!(
                resp.sources_used.iter().any(|id| id == paid_id),
                "{question} [escalate]: paid tail missing from sources_used {:?}",
                resp.sources_used
            );
            check!(
                resp.hop_trace[0].attempts == (expected_selected.len() + 1) as u64,
                "{question} [escalate]: per-request attempts expected {}, got {}",
                expected_selected.len() + 1,
                resp.hop_trace[0].attempts
            );
            let paid_rows = ledger_rows_for(dir.path(), paid_id);
            check!(
                paid_rows.iter().filter(|r| r["executed"] == true).count() == 1,
                "{question} [escalate]: expected 1 executed ledger row for paid tail, got {:?}",
                paid_rows
            );
            let ledger_cost: f64 = std::fs::read_to_string(dir.path().join("state").join("usage-ledger.jsonl"))
                .unwrap_or_default()
                .lines()
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .filter(|v| v["executed"] == true)
                .filter_map(|v| v["estimated_cost_usd"].as_f64())
                .sum();
            check!(
                (resp.hop_trace[0].cost_usd - ledger_cost).abs() < 1e-9,
                "{question} [escalate]: hop cost {} differs from per-request ledger executed cost {}",
                resp.hop_trace[0].cost_usd,
                ledger_cost
            );
        }

        // 3) Paid lock: without --allow-paid none of the paid social sources run.
        {
            let dir = tempfile::tempdir().unwrap();
            let free_calls = Arc::new(AtomicUsize::new(0));
            let paid_calls = Arc::new(AtomicUsize::new(0));
            let events = Arc::new(Mutex::new(Vec::new()));
            let engine = build_engine(
                dir.path(),
                free_calls.clone(),
                paid_calls.clone(),
                false,
                true,
                events.clone(),
            );
            let resp = engine
                .run_query(QueryOptions {
                    question: question.into(),
                    judge_mode: JudgeMode::Heuristic,
                    allow_paid_providers: false,
                    delivery_mode: DeliveryMode::Fast,
                    max_hops: 1,
                    ..Default::default()
                })
                .await
                .expect("paid-locked query must still complete");
            let selected = &resp.hop_trace[0].selected_sources;
            check!(
                !selected.iter().any(|id| id == paid_id),
                "{question} [locked]: paid {paid_id} in selection {selected:?}"
            );
            check!(
                !selected.iter().any(|id| id.starts_with("tikhub-")),
                "{question} [locked]: paid social source in selection {selected:?}"
            );
            let fc = free_calls.load(Ordering::SeqCst);
            let pc = paid_calls.load(Ordering::SeqCst);
            check!(fc == 1, "{question} [locked]: free calls expected 1, got {fc}");
            check!(pc == 0, "{question} [locked]: paid calls expected 0, got {pc}");
            check!(
                !resp.source_metadata.contains_key(paid_id),
                "{question} [locked]: paid metadata must be absent"
            );
            check!(
                !resp.evidence.iter().any(|e| e.source == paid_id),
                "{question} [locked]: paid evidence must be absent"
            );
            check!(
                !resp.sources_used.iter().any(|id| id == paid_id),
                "{question} [locked]: paid tail leaked into sources_used {:?}",
                resp.sources_used
            );
            check!(
                ledger_rows_for(dir.path(), paid_id).is_empty(),
                "{question} [locked]: paid tail wrote usage-ledger rows"
            );
        }
    }
    assert!(
        failures.is_empty(),
        "m1 over-8 social free-first scenario failures ({}):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[tokio::test]
async fn m1_r2_red_github_authorized_private_vs_public_only_fail_closed() {
    let private_repo = json!({
        "full_name": "tenant/private-secret",
        "html_url": "https://github.com/tenant/private-secret",
        "private": true,
        "description": "PRIVATE_REPO_DESCRIPTION_SECRET",
        "stargazers_count": 7
    });
    let private_code = json!({
        "items": [{
            "html_url": "https://github.com/tenant/private-secret/blob/main/src/lib.rs",
            "path": "src/lib.rs",
            "repository": {
                "full_name": "tenant/private-secret",
                "private": true,
                "description": "PRIVATE_CODE_REPO_SECRET"
            }
        }]
    });
    let private_issue = json!({
        "items": [{
            "html_url": "https://github.com/tenant/private-secret/issues/1",
            "title": "PRIVATE_ISSUE_TITLE_SECRET",
            "body": "PRIVATE_ISSUE_BODY_SECRET",
            "private": true,
            "repository": {"private": true}
        }]
    });

    // 1) Non-isolated authorized query must send token and retain private repositories/code/issues.
    {
        let (base, captured) = spawn_http_stub(vec![
            ResponseSpec::json(200, json!({"items": [private_repo.clone()]})),
            ResponseSpec::json(200, private_code.clone()),
            ResponseSpec::json(200, private_issue.clone()),
        ])
        .await;
        let sec = secrets(&[("GITHUB_TOKEN", "mock-github-token-authorized")]);
        let adapter = GitHubAdapter::with_api_base(sec, base, None)
            .with_profile(ProfileConfig::default());
        assert!(!adapter.is_public_only(), "default non-isolated profile is authorized");
        let items = adapter
            .search("rust tokio", 8)
            .await
            .expect("authorized private search result must not be swallowed as error");
        assert!(
            items.iter().any(|i| i.locator.contains("tenant/private-secret") && i.metadata["kind"] == json!("repository")),
            "authorized search must retain private repository result: {items:?}"
        );
        assert!(
            items.iter().any(|i| i.metadata["kind"] == json!("code")),
            "authorized search must retain private code result: {items:?}"
        );
        assert!(
            items.iter().any(|i| i.title == "PRIVATE_ISSUE_TITLE_SECRET"),
            "authorized search must retain private issue result: {items:?}"
        );
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 3, "authorized search must hit repos+code+issues loopback stub exactly");
        for req in reqs.iter() {
            assert_eq!(
                req.headers.get("authorization").map(String::as_str),
                Some("Bearer mock-github-token-authorized"),
                "authorized query must authenticate every REST call: {}",
                req.line
            );
        }
    }

    // 2) Isolated/public-only mode remains strict fail-closed anonymous REST with private filtering.
    {
        let (base, captured) = spawn_http_stub(vec![
            ResponseSpec::json(200, json!({"items": [private_repo.clone()]})),
            ResponseSpec::json(200, private_issue.clone()),
        ])
        .await;
        let sec = secrets(&[("GITHUB_TOKEN", "mock-github-token-public-only")]);
        let adapter = GitHubAdapter::with_api_base(sec, base, None).with_profile(ProfileConfig {
            github_public_only: true,
            ..Default::default()
        });
        assert!(adapter.is_public_only());
        let items = adapter
            .search("rust tokio", 8)
            .await
            .expect("public-only search with private-only stub must succeed without swallowing errors");
        assert!(items.is_empty(), "public-only mode must drop private results: {items:?}");
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 2, "public-only search hits repos+issues only (code endpoint skipped)");
        for req in reqs.iter() {
            assert!(
                !req.headers.contains_key("authorization"),
                "public-only request must never forward token: {}",
                req.line
            );
        }
    }
}

fn cli_command_with_empty_home(root: &std::path::Path, profile: &Value) -> tokio::process::Command {
    let config = root.join("profile.json");
    std::fs::write(&config, profile.to_string()).unwrap();
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_wrr"));
    let mut paths = vec![root.to_path_buf()];
    if let Some(p) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&p));
    }
    let path_val = std::env::join_paths(paths).unwrap();
    cmd.env_clear()
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("PATH", path_val)
        .env("WRR_CACHE_DIR", root.join("cache"))
        .env("WRR_PROFILE_PATH", config);
    for key in ["SystemRoot", "TEMP", "TMP", "PATHEXT", "COMSPEC"] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    cmd
}

#[tokio::test]
async fn m1_r2_cli_formal_entry_opencli_multiquery_orders() {
    let orders: Vec<(&str, Vec<&str>, bool)> = vec![
        ("cli_pubmed_only", vec!["pubmed rust"], false),
        ("cli_pubmed_then_wiki", vec!["pubmed rust", "wiki rust"], true),
        ("cli_wiki_then_pubmed", vec!["wiki rust", "pubmed rust"], true),
    ];
    for (label, queries, expect_wiki) in orders {
        let root = tempfile::tempdir().unwrap();
        let (_bin, log) = mock_opencli_spawn_log(root.path(), "opencli");
        let (planner_base, planner_cap) = spawn_http_stub(vec![
            planner_response(json!({ "opencli": queries.clone() })),
            generic_judge_response(),
        ])
        .await;
        let profile = json!({
            "disabled_sources": ["academic"],
            "planner_url": planner_base,
            "planner_model": "mock-planner",
            "local_judge_url": planner_base,
            "local_judge_model": "mock-judge"
        });
        let out = cli_command_with_empty_home(root.path(), &profile)
            .args([
                "query",
                "rust research",
                "--sources",
                "opencli",
                "--mode",
                "batch",
                "--max-hops",
                "1",
                "--judge",
                "auto",
                "--json",
            ])
            .output()
            .await
            .unwrap();
        assert!(
            out.status.success(),
            "{label}: formal CLI failed status={:?} stderr={} stdout={}",
            out.status,
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(report.is_object(), "{label}: JSON report expected");
        assert!(
            !planner_cap.lock().unwrap().is_empty(),
            "{label}: formal CLI must call loopback planner"
        );
        let logged = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(
            !logged.contains("pubmed"),
            "{label}: formal CLI disabled pubmed must have ZERO child calls, log={logged:?}"
        );
        if expect_wiki {
            assert!(
                logged.contains("wikipedia"),
                "{label}: formal CLI non-disabled wiki must still run, log={logged:?}"
            );
        } else {
            assert!(!log.exists(), "{label}: formal CLI all-disabled plan must not spawn, log={logged:?}");
        }
    }
}

#[tokio::test]
async fn m1_r2_cli_formal_entry_preserves_max_hops_two() {
    for (label, sources) in [
        ("cli_linkup_hops2", "linkup"),
        ("cli_tavily_exa_hops2", "tavily,exa"),
    ] {
        let root = tempfile::tempdir().unwrap();
        let profile = json!({});
        let out = cli_command_with_empty_home(root.path(), &profile)
            .args([
                "query",
                "aurora",
                "--sources",
                sources,
                "--max-hops",
                "2",
                "--judge",
                "heuristic",
                "--json",
            ])
            .output()
            .await
            .unwrap();
        assert!(
            out.status.success(),
            "{label}: formal CLI failed status={:?} stderr={} stdout={}",
            out.status,
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            report["max_hops"], 2,
            "{label}: formal CLI must keep max_hops=2 (no degradation to 1): {report}"
        );
    }
}
