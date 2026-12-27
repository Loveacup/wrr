use async_trait::async_trait;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wrr::auth::CallerAuthStore;
use wrr::channels::{
    builtin_default_channels, parse_and_validate_channels, sha256_hex, ChannelsManager,
};
use wrr::decision::JudgeMode;
use wrr::health_ledger::{
    active_limit_notice_for, load_limit_notices, now_epoch_ms, record_outcome_at,
};
use wrr::profile::ProfileConfig;
use wrr::remote::{
    map_remote_query_response_to_evidence, RemoteHubClient, RemoteHubProbeError,
};
use wrr::secrets::SecretStore;
use wrr::serve::{handle_connection, ServeState};
use wrr::session::SessionLedger;
use wrr::sources::academic::{ArxivAdapter, OpenAlexAdapter};
use wrr::sources::web_extract::{
    extract_web_document, webxtract_call_count, CaptchaRequiredError,
};
use wrr::sources::{SourceAdapter, SourceRegistry};
use wrr::status::{build_status_report, StatusView};
use wrr::types::{
    apply_open_restrictions, cache_eligible_for_shared, EvidenceItem, EvidenceTier, OpenOptions,
    OpenResponse, QueryResponse, ReadDepth,
};
use wrr::verify::{QueryOptions, ResearchEngine};

fn wrr_cli(root: &Path, profile: &Value) -> Command {
    let config = root.join("profile.json");
    fs::write(&config, profile.to_string()).unwrap();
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

async fn send_http(addr: SocketAddr, req: &str) -> (u16, HashMap<String, String>, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let raw = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    (status, headers, body.to_string())
}

async fn spawn_serve(state: Arc<ServeState>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let st = state.clone();
            tokio::spawn(async move {
                let _ = handle_connection(stream, st).await;
            });
        }
    });
    addr
}

async fn mock_response_server(status: &str, ct: &str, body: String) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = calls.clone();
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut tmp = [0u8; 4096];
            let _ = stream.read(&mut tmp).await;
            calls_srv.fetch_add(1, Ordering::SeqCst);
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });
    (format!("http://{addr}"), calls)
}

struct StubSearch {
    id: &'static str,
    calls: Arc<AtomicUsize>,
    fail_msg: Option<&'static str>,
}

#[async_trait]
impl SourceAdapter for StubSearch {
    fn id(&self) -> &str {
        self.id
    }
    fn display_name(&self) -> &str {
        self.id
    }
    fn dialect_hint(&self) -> &str {
        "stub"
    }
    async fn search(&self, _query: &str, _max_results: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(msg) = self.fail_msg {
            anyhow::bail!("{msg}");
        }
        Ok(vec![EvidenceItem::new(
            self.id,
            format!("https://example.org/{}", self.id),
            format!("Hit from {}", self.id),
            "Stub search result body text.",
            EvidenceTier::Primary,
            ReadDepth::SnippetOnly,
        )])
    }
}

#[test]
fn m11_pure_gateway_cli_strips_research_and_preserves_legacy_contracts() {
    let root = tempfile::tempdir().unwrap();
    let vault = root.path().join("vault");
    fs::create_dir_all(&vault).unwrap();
    fs::write(vault.join("note.md"), "# Gateway Note\nHello pure gateway.\n").unwrap();
    let profile = json!({"obsidian_vault_path": vault});

    // Version bumped to 0.4.0
    let ver = wrr_cli(root.path(), &profile).arg("--version").output().unwrap();
    assert!(ver.status.success());
    assert!(
        String::from_utf8_lossy(&ver.stdout).contains("0.4.0"),
        "stdout={}",
        String::from_utf8_lossy(&ver.stdout)
    );

    // `wrr research` stripped completely
    let res_cmd = wrr_cli(root.path(), &profile)
        .args(["research", "--help"])
        .output()
        .unwrap();
    assert!(!res_cmd.status.success(), "wrr research must be removed");

    // `wrr status --json` prints wrr.status.v1 with honest untested metrics
    let st = wrr_cli(root.path(), &profile)
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(st.status.success(), "stderr={}", String::from_utf8_lossy(&st.stderr));
    let st_json: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_json["schema_version"], "wrr.status.v1");
    assert_eq!(st_json["source"], "wrr");
    assert_eq!(st_json["version"], "0.4.0");
    assert_eq!(st_json["summary"]["default_paid_locked"], true);
    let providers = st_json["providers"].as_array().unwrap();
    let github = providers.iter().find(|p| p["id"] == "github").unwrap();
    assert_eq!(github["state"], "configured_untested");
    assert!(github["rolling_24h"]["ok_rate"].is_null(), "attempts==0 must yield ok_rate: null");

    // Legacy `--sources obsidian_qmd,linear` deterministic fast path
    let q = wrr_cli(root.path(), &profile)
        .args(["query", "Gateway", "--sources", "obsidian_qmd,linear", "--json"])
        .output()
        .unwrap();
    assert!(q.status.success(), "stderr={}", String::from_utf8_lossy(&q.stderr));
    let q_json: Value = serde_json::from_slice(&q.stdout).unwrap();
    assert_eq!(q_json["max_hops"], 1);
    assert_eq!(q_json["judgment"]["backend_used"], "heuristic");

    // Legacy `wrr open --l0-only --json`
    let l0 = wrr_cli(root.path(), &profile)
        .args(["open", "https://example.org/post?utm_source=test", "--l0-only", "--json"])
        .output()
        .unwrap();
    if l0.status.success() {
        let l0_json: Value = serde_json::from_slice(&l0.stdout).unwrap();
        assert_eq!(l0_json["source"], "l0_normalize");
    }
}

#[test]
fn m12_channels_defaults_secret_rejection_and_remote_wrr_validation() {
    let def = builtin_default_channels();
    assert_eq!(def.groups.len(), 10);
    assert!(def.group("group/wechat").is_some());
    assert!(def.provider("tikhub-wechat").is_some());
    assert!(def.provider("opencli:weixin").is_some());
    let xhs = def.provider("tikhub-xiaohongshu").unwrap();
    assert!(xhs.disabled);
    assert_eq!(
        xhs.disabled_reason.as_deref(),
        Some("0%_success_41_calls_quarantined")
    );
    assert_eq!(def.provider_quota_group("openalex"), "openalex");
    assert_eq!(def.provider_quota_group("arxiv"), "arxiv");

    // Reject plaintext secrets
    for bad in [
        r#"{"schema_version":1,"providers":[{"id":"x","api_key":"abc"}]}"#,
        r#"{"schema_version":1,"providers":[{"id":"x","token":"abc"}]}"#,
        r#"{"schema_version":1,"providers":[{"id":"x","disabled_reason":"sk-1234567890abcdef"}]}"#,
        r#"{"schema_version":1,"providers":[{"id":"r","preset":"remote-wrr","url":"https://user:pass@hub.example"}]}"#,
        r#"{"schema_version":1,"providers":[{"id":"r","preset":"remote-wrr","url":"https://hub.example?api_key=abc"}]}"#,
        r#"{"schema_version":1,"providers":[{"id":"r","preset":"remote-wrr"}]}"#,
    ] {
        assert!(
            parse_and_validate_channels(bad.as_bytes()).is_err(),
            "expected error for: {bad}"
        );
    }

    // Accept valid remote-wrr entry with restrictions
    let ok = r#"{"schema_version":1,"providers":[{"id":"remote:hub1","preset":"remote-wrr","url":"http://127.0.0.1:19999","restrictions":["remote:hub1","internal"]}]}"#;
    let parsed = parse_and_validate_channels(ok.as_bytes()).unwrap();
    let r = parsed.provider("remote:hub1").unwrap();
    assert_eq!(r.url.as_deref(), Some("http://127.0.0.1:19999"));
    assert_eq!(r.restrictions, vec!["internal", "remote:hub1"]);
}

#[tokio::test]
async fn m12_subsecond_hot_reload_and_malformed_json_failsafe() {
    let dir = tempfile::tempdir().unwrap();
    let ch_file = dir.path().join("channels.json");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    fs::write(
        &ch_file,
        json!({
            "schema_version": 1,
            "groups": [{
                "id": "group/tech-code",
                "name": "Tech & Code",
                "routing": "order",
                "members": [
                    {"provider_id": "github", "priority": 10},
                    {"provider_id": "packages", "priority": 20}
                ]
            }]
        })
        .to_string(),
    )
    .unwrap();

    let channels = Arc::new(ChannelsManager::from_path(Some(ch_file.clone())));
    let auth = Arc::new(CallerAuthStore::new(Some("owner-secret".into()), None));
    let engine = ResearchEngine::new_local_only(JudgeMode::Heuristic)
        .with_cache_dir(dir.path().join("cache"))
        .with_state_dir(state_dir.clone())
        .with_channels_manager(channels.clone());
    let serve_state = Arc::new(
        ServeState::with_engine(engine, Some("owner-secret".into())).with_channels_and_auth(
            channels,
            auth,
            state_dir,
        ),
    );
    let addr = spawn_serve(serve_state).await;

    let (st1, h1, b1) = send_http(
        addr,
        "GET /v1/status?view=full&group=tech-code HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer owner-secret\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st1, 200);
    let j1: Value = serde_json::from_str(&b1).unwrap();
    let rev1 = j1["config_revision"].as_str().unwrap().to_string();
    assert_eq!(h1["etag"], format!("\"{rev1}\""));
    assert_eq!(j1["groups"][0]["active_primary"], "github");

    // Hot edit within <1s (same mtime second possible) -> MUST detect via SHA-256 rehash
    fs::write(
        &ch_file,
        json!({
            "schema_version": 1,
            "groups": [{
                "id": "group/tech-code",
                "name": "Tech & Code",
                "routing": "order",
                "members": [
                    {"provider_id": "github", "priority": 10, "disabled": true},
                    {"provider_id": "packages", "priority": 20}
                ]
            }]
        })
        .to_string(),
    )
    .unwrap();

    let (st2, h2, b2) = send_http(
        addr,
        "GET /v1/status?view=full&group=tech-code HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer owner-secret\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st2, 200);
    let j2: Value = serde_json::from_str(&b2).unwrap();
    let rev2 = j2["config_revision"].as_str().unwrap().to_string();
    assert_ne!(rev2, rev1, "config_revision must monotonically increment on sub-second edit");
    assert_eq!(h2["etag"], format!("\"{rev2}\""));
    assert_eq!(j2["groups"][0]["active_primary"], "packages");
    assert_eq!(j2["groups"][0]["state"], "failover");

    // Malformed JSON -> fail-safe keeps rev2 & active_primary == packages, reports stale + error
    fs::write(&ch_file, "{ malformed json !!!").unwrap();
    let (st3, h3, b3) = send_http(
        addr,
        "GET /v1/status?view=full&group=tech-code HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer owner-secret\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st3, 200);
    let j3: Value = serde_json::from_str(&b3).unwrap();
    assert_eq!(j3["config_revision"], rev2);
    assert_eq!(h3["etag"], format!("\"{rev2}\""));
    assert_eq!(j3["groups"][0]["active_primary"], "packages");
    assert_eq!(j3["stale"], true);
    assert!(j3["config_reload_error"].as_str().is_some());
}

#[tokio::test]
async fn m12_order_failover_and_openalex_429_isolated_from_arxiv() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let cache_dir = dir.path().join("cache");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    // 1. Order group failover + exclude override
    let c1 = Arc::new(AtomicUsize::new(0));
    let c2 = Arc::new(AtomicUsize::new(0));
    let c3 = Arc::new(AtomicUsize::new(0));
    let ch_file = dir.path().join("channels.json");
    fs::write(
        &ch_file,
        json!({
            "schema_version": 1,
            "groups": [{
                "id": "group/custom",
                "name": "Custom Order",
                "routing": "order",
                "members": [
                    {"provider_id": "github", "priority": 10},
                    {"provider_id": "packages", "priority": 20},
                    {"provider_id": "brave", "priority": 30}
                ]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let ch_mgr = Arc::new(ChannelsManager::from_path(Some(ch_file)));
    let secrets = SecretStore::from_in_memory(HashMap::new());
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_adapter(Arc::new(StubSearch {
            id: "github",
            calls: c1.clone(),
            fail_msg: Some("HTTP 503 upstream"),
        }))
        .with_adapter(Arc::new(StubSearch {
            id: "packages",
            calls: c2.clone(),
            fail_msg: None,
        }))
        .with_adapter(Arc::new(StubSearch {
            id: "brave",
            calls: c3.clone(),
            fail_msg: None,
        }));
    let eng = ResearchEngine::with_components(JudgeMode::Heuristic, secrets.clone(), reg)
        .with_cache_dir(&cache_dir)
        .with_state_dir(&state_dir)
        .with_channels_manager(ch_mgr.clone());

    let resp = eng
        .run_query(QueryOptions {
            question: "rust".into(),
            judge_mode: JudgeMode::Heuristic,
            groups: vec!["custom".into()],
            exclude_sources: vec!["packages".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(c1.load(Ordering::SeqCst), 1);
    assert_eq!(c2.load(Ordering::SeqCst), 0, "--exclude must override group member");
    assert_eq!(c3.load(Ordering::SeqCst), 1, "must fail over to third member");
    assert!(resp.evidence.iter().any(|e| e.source == "brave"));

    // 2. OpenAlex 429 vs arXiv isolation (both group/academic AND legacy --sources academic)
    let (oa_url, _) = mock_response_server("429 Too Many Requests", "application/json", "{}".into()).await;
    let arxiv_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>http://arxiv.org/abs/2601.12345v1</id>
    <title>Isolated Arxiv Paper</title>
    <summary>Arxiv remains healthy when OpenAlex hits 429.</summary>
    <published>2026-01-10T00:00:00Z</published>
  </entry>
</feed>"#;
    let (ax_url, _) = mock_response_server("200 OK", "application/atom+xml", arxiv_xml.into()).await;

    let ac_state = dir.path().join("ac_state");
    let ac_cache = dir.path().join("ac_cache");
    let ac_ch = Arc::new(ChannelsManager::builtin_only());
    let ac_reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_adapter(Arc::new(OpenAlexAdapter::with_base(&oa_url)))
        .with_adapter(Arc::new(ArxivAdapter::with_base(&ax_url)));
    let ac_eng = ResearchEngine::with_components(JudgeMode::Heuristic, secrets.clone(), ac_reg)
        .with_cache_dir(&ac_cache)
        .with_state_dir(&ac_state)
        .with_channels_manager(ac_ch.clone());

    let r1 = ac_eng
        .run_query(QueryOptions {
            question: "attention".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["group/academic".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(r1.source_errors.contains_key("openalex"));
    assert!(!r1.source_errors.contains_key("arxiv"));
    assert!(r1.evidence.iter().any(|e| e.source == "arxiv"));

    // Legacy `--sources academic` also keeps arXiv alive while OpenAlex is in 429 cooldown
    let r2 = ac_eng
        .run_query(QueryOptions {
            question: "transformers".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["academic".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(r2.evidence.iter().any(|e| e.source == "arxiv"));
    assert_eq!(r2.source_metadata["openalex"]["skipped"], true);

    let st = build_status_report(
        &ac_ch.snapshot(),
        &ac_state,
        &ac_cache,
        &ProfileConfig::default(),
        &secrets,
        Some("academic"),
        StatusView::Full,
    );
    let provs = st.providers.unwrap();
    let oa_st = provs.iter().find(|p| p.id == "openalex").unwrap();
    let ax_st = provs.iter().find(|p| p.id == "arxiv").unwrap();
    assert_eq!(oa_st.state, "cooldown_429");
    assert_eq!(ax_st.state, "active_verified");
    assert_eq!(ax_st.rolling_24h.ok_rate, Some(1.0));
}

#[test]
fn m12_health_ledger_0600_privacy_expiry_and_freshness_fusion() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path();
    let cache_dir = dir.path().join("cache");
    let now = now_epoch_ms();

    // Past cooldown automatically expires and leaves pool clear
    record_outcome_at(
        state_dir,
        "openalex",
        "openalex",
        120,
        false,
        Some("http_429_rate_limited"),
        now.saturating_sub(120_000),
    )
    .unwrap();
    let notices = load_limit_notices(state_dir);
    assert!(
        active_limit_notice_for(&notices, "openalex", "openalex", now).is_none(),
        "expired notice must auto re-enter pool"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["health-ledger.json", "limit-notices.json"] {
            let mode = fs::metadata(state_dir.join(name)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name} must have mode 0600");
        }
    }

    // Zero privacy: no query/URL/secret leaked
    let ledger_raw = fs::read_to_string(state_dir.join("health-ledger.json")).unwrap();
    assert!(!ledger_raw.contains("http://") && !ledger_raw.contains("https://"));

    // Fuse bridge-freshness.json empty_shell_200
    fs::write(
        state_dir.join("bridge-freshness.json"),
        json!({
            "bridge:hn_algolia": {
                "last_checked_at": "2026-12-25T00:00:00Z",
                "last_http_status": 200,
                "last_latency_ms": 42,
                "total_requests": 4,
                "success_count": 1,
                "empty_shell_200_count": 3,
                "consecutive_empty_200": 3,
                "empty_shell_200": true,
                "stale": true,
                "last_outcome": "empty_shell_200"
            }
        })
        .to_string(),
    )
    .unwrap();
    let mut profile = ProfileConfig::default();
    let manifest_path = fs::canonicalize(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/fetch_bridge_manifest.example.json"),
    )
    .unwrap();
    let entries: Vec<Value> = serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    profile.fetch_bridge = Some(serde_json::from_value(json!({
        "port": 18995,
        "manifest": manifest_path,
        "grants": entries
    })).unwrap());
    let ch = ChannelsManager::builtin_only();
    let rep = build_status_report(
        &ch.snapshot(),
        state_dir,
        &cache_dir,
        &profile,
        &SecretStore::from_in_memory(HashMap::new()),
        None,
        StatusView::Full,
    );
    assert!(rep.stale);
    let hn = rep.providers.unwrap().into_iter().find(|p| p.id == "bridge:hn_algolia").unwrap();
    assert_eq!(hn.state, "empty_shell");
}

#[test]
fn m12_sticky_taint_monotonic_across_dedup_remote_open_and_cache() {
    let mut ledger = SessionLedger::new("s1", "q");
    let mut e1 = EvidenceItem::new(
        "obsidian_qmd",
        "obsidian://note.md",
        "Title",
        "Short",
        EvidenceTier::Primary,
        ReadDepth::SnippetOnly,
    );
    e1.restrictions = vec!["tenant:a".into(), "vault:isolated".into()];
    let mut e2 = e1.clone();
    e2.read_depth = ReadDepth::FullText;
    e2.excerpt = Some("Full text".into());
    e2.restrictions = vec!["vendor:restricted".into()];
    ledger.upsert_evidence(vec![e1]);
    ledger.upsert_evidence(vec![e2]);
    assert_eq!(
        ledger.evidence_items[0].restrictions,
        vec!["tenant:a", "vault:isolated", "vendor:restricted"]
    );
    assert!(cache_eligible_for_shared(&[]));
    assert!(!cache_eligible_for_shared(&ledger.evidence_items[0].restrictions));

    // Remote cascade preserves restrictions
    let mut rem_ev = EvidenceItem::new(
        "obsidian_qmd",
        "https://example.org/doc",
        "Doc",
        "Body",
        EvidenceTier::Primary,
        ReadDepth::PartialWindow,
    );
    rem_ev.metadata = json!({"restrictions": ["remote:hub1", "tenant:a"]});
    let qresp = QueryResponse {
        source_metadata: Default::default(),
        source_errors: Default::default(),
        session_id: "s".into(),
        status: "ok".into(),
        question: "q".into(),
        context: None,
        steering: None,
        judge_mode: "heuristic".into(),
        delivery_mode: "fast".into(),
        sources_used: vec!["obsidian_qmd".into()],
        hops_executed: 1,
        max_hops: 1,
        summary: "ok".into(),
        judgment: serde_json::from_value(json!({
            "backend_used": "heuristic",
            "planner_used": "heuristic",
            "screening": "local-only",
            "sufficient": true,
            "dropped_injection_ids": [],
            "independent_primary_families": 1,
            "scout_lead_count": 0,
            "rationale": "ok"
        }))
        .unwrap(),
        citations: vec![],
        evidence: vec![rem_ev],
        open_gaps: vec![],
        counter_evidence_checked: false,
        checkpoint: None,
        hop_trace: vec![],
        ledger_path: "".into(),
        ..Default::default()
    };
    let mapped = map_remote_query_response_to_evidence("obsidian_qmd", qresp, 4);
    assert_eq!(mapped[0].restrictions, vec!["remote:hub1", "tenant:a"]);

    let mut open_resp = OpenResponse {
        locator: "https://example.org/doc".into(),
        canonical_key: "https://example.org/doc".into(),
        source: "http_fetch".into(),
        title: "T".into(),
        tier: EvidenceTier::Primary,
        read_depth: ReadDepth::FullText,
        line_range: Some((1, 1)),
        total_lines: 1,
        content: "body".into(),
        vault_zone: None,
        vault_status: None,
        wikilinks: vec![],
        backlinks: vec![],
        extracted_leads: vec![],
        metadata: json!({"restrictions": ["existing"]}),
        published_at: None,
        updated_at: None,
        observed_at: "2026-12-25T00:00:00Z".into(),
        ..Default::default()
    };
    apply_open_restrictions(&mut open_resp, vec!["tenant:a".into(), "existing".into()]);
    assert_eq!(
        open_resp.metadata["restrictions"],
        json!(["existing", "tenant:a"])
    );
}

static WEBXTRACT_COUNT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn m13_webxtract_wall_zero_bypass_and_published_at_guard() {
    let _wx_lock = WEBXTRACT_COUNT_LOCK.lock().await;
    // 1. Live vendored webxtract extracts English + Chinese HTML cleanly
    let en_html = format!(
        r#"<html><head><title>Rust Gateway</title><meta name="date" content="January 2012"><meta property="og:updated_time" content="2026-11-11T00:00:00Z"><meta property="article:modified_time" content="2026-11-12T00:00:00Z"></head><body><article><h1>Rust Gateway</h1><p>{}</p></article></body></html>"#,
        "Declarative routing enables zero-restart failover across independent providers. ".repeat(10)
    );
    let doc_en = extract_web_document(&en_html, "https://example.org/rust-gateway").await;
    assert_eq!(doc_en.extractor, "webxtract");
    assert!(doc_en.model_version.is_some());
    assert!(doc_en.is_article.is_some());
    assert!(doc_en.is_article_confidence.is_some());
    assert!(doc_en.extractor_type.is_some());
    assert!(doc_en.content.contains("Declarative routing"));
    assert_eq!(
        doc_en.published_at, None,
        "January 2012 and og:updated_time/article:modified_time must NOT pollute published_at"
    );

    // 1b. Live vendored webxtract extracts Chinese HTML cleanly
    let zh_html = format!(
        r#"<!doctype html><html lang="zh-CN"><head><title>纯网关架构</title></head><body><article><h1>纯网关架构</h1><p>{}</p></article></body></html>"#,
        "声明式热配置与分域鉴权保障网关在生产环境中稳定运行。".repeat(10)
    );
    let doc_zh = extract_web_document(&zh_html, "https://example.org/zh-gateway").await;
    assert_eq!(doc_zh.extractor, "webxtract");
    assert!(doc_zh.content.contains("声明式热配置"));

    // 2. Verification walls MUST fail closed with 0 webxtract invocations
    let wechat_wall = "<html><body><div>环境异常</div><button id=\"js_verify\">验证</button></body></html>";
    let (wc_url, _) = mock_response_server("200 OK", "text/html; charset=utf-8", wechat_wall.into()).await;
    let cf_wall = "<html><head><title>Just a moment...</title></head><body><script>window._cf_chl_opt={};</script><div id=\"challenge-platform\">Checking if the site connection is secure</div></body></html>";
    let (cf_url, _) = mock_response_server("403 Forbidden", "text/html; charset=utf-8", cf_wall.into()).await;

    let secrets = SecretStore::from_in_memory(HashMap::new());
    let reg = SourceRegistry::with_remote_hub(
        secrets.clone(),
        HashMap::new(),
        RemoteHubClient::disabled(secrets),
    )
    .with_allow_loopback_http(true);

    let before = webxtract_call_count();
    for url in [wc_url, cf_url] {
        let err = reg
            .open_locator_with_options(&url, OpenOptions::default())
            .await
            .unwrap_err();
        assert!(
            err.downcast_ref::<CaptchaRequiredError>().is_some(),
            "expected CaptchaRequiredError for {url}, got: {err}"
        );
    }
    let after = webxtract_call_count();
    assert_eq!(after, before, "webxtract must be invoked 0 times on verification walls");
}

#[tokio::test]
async fn m14_status_api_caller_keys_401_403_501_contract() {
    let dir = tempfile::tempdir().unwrap();
    let keys_file = dir.path().join("caller-keys.json");
    let status_tok = "tok-status-readonly-01";
    let status_sha = sha256_hex(status_tok.as_bytes());
    let query_tok = "tok-query-acme-02";
    let admin_tok = "tok-admin-03";
    fs::write(
        &keys_file,
        json!({
            "keys": [
                {
                    "id": "readonly-ui",
                    "token_sha256": status_sha,
                    "scopes": ["status"],
                    "allow_paid": false
                },
                {
                    "id": "acme-query",
                    "token_env": "ACME_QUERY_TOKEN",
                    "scopes": ["query"],
                    "allowed_groups": ["group/tech-code"],
                    "allow_paid": false,
                    "tenant_taint": ["tenant:acme"]
                },
                {
                    "id": "ops-admin",
                    "token": admin_tok,
                    "scopes": ["admin", "status"]
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let secrets = SecretStore::from_in_memory(HashMap::from([(
        "ACME_QUERY_TOKEN".into(),
        query_tok.into(),
    )]));
    let ch = Arc::new(ChannelsManager::builtin_only());
    let auth = Arc::new(CallerAuthStore::new(Some("owner-tok".into()), Some(keys_file)));
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new());
    let engine = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, reg)
        .with_cache_dir(dir.path().join("cache"))
        .with_state_dir(&state_dir)
        .with_channels_manager(ch.clone());
    let state = Arc::new(
        ServeState::with_engine(engine, Some("owner-tok".into())).with_channels_and_auth(
            ch,
            auth,
            state_dir,
        ),
    );
    let addr = spawn_serve(state).await;

    // 1. Missing/invalid token -> 401 on all protected routes
    for req in [
        "GET /v1/status?view=full HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        "GET /v1/admin/channels HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer bad\r\nConnection: close\r\n\r\n",
        "GET /ui HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    ] {
        assert_eq!(send_http(addr, req).await.0, 401);
    }

    // 2. status-only key -> 200 on /v1/status?view=full with ETag & honest untested fields
    let (st, hdrs, body) = send_http(
        addr,
        &format!(
            "GET /v1/status?view=full HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {status_tok}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert!(hdrs.contains_key("etag"));
    assert!(!body.contains(status_tok));
    let j: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(j["schema_version"], "wrr.status.v1");
    assert_eq!(j["summary"]["default_paid_locked"], true);
    assert_eq!(j["topology"]["ui_capabilities"]["readonly_status_api"], true);
    assert_eq!(j["topology"]["ui_capabilities"]["admin_api_reserved"], "/v1/admin/channels");
    assert_eq!(j["topology"]["ui_capabilities"]["standalone_ui_mount_reserved"], "/ui");

    // Same status-only key -> 403 on query, open, admin, ui
    let q_body = json!({"question": "rust"}).to_string();
    let o_body = json!({"locator": "https://example.org"}).to_string();
    for req in [
        format!("POST /v1/query HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {status_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{q_body}", q_body.len()),
        format!("POST /v1/open HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {status_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{o_body}", o_body.len()),
        format!("GET /v1/admin/channels HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {status_tok}\r\nConnection: close\r\n\r\n"),
        format!("GET /ui HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {status_tok}\r\nConnection: close\r\n\r\n"),
    ] {
        assert_eq!(send_http(addr, &req).await.0, 403);
    }

    // 3. query-only key -> 403 on disallowed group, paid source, allow_paid_monid, open, admin, ui
    for payload in [
        json!({"question": "rust", "group": "web"}),
        json!({"question": "rust", "sources": ["exa"]}),
        json!({"question": "rust", "allow_paid_monid": true}),
    ] {
        let s = payload.to_string();
        let req = format!(
            "POST /v1/query HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {query_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{s}",
            s.len()
        );
        assert_eq!(send_http(addr, &req).await.0, 403, "payload={payload}");
    }

    // 4. owner token and admin key -> 501 {"error":"admin_ui_not_enabled"}
    for tok in ["owner-tok", admin_tok] {
        for path in ["/v1/admin/channels", "/ui"] {
            let (code, _, b) = send_http(
                addr,
                &format!(
                    "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert_eq!(code, 501);
            assert_eq!(
                serde_json::from_str::<Value>(&b).unwrap(),
                json!({"error": "admin_ui_not_enabled"})
            );
        }
    }
}

// ===========================================================================
// R2 Round-2 Blocker & Concern Regression Tests (B1-B9 + Concerns)
// ===========================================================================

struct StubOpen {
    id: &'static str,
    calls: Arc<AtomicUsize>,
    content: &'static str,
}

#[async_trait]
impl SourceAdapter for StubOpen {
    fn id(&self) -> &str {
        self.id
    }
    fn display_name(&self) -> &str {
        self.id
    }
    fn dialect_hint(&self) -> &str {
        "stub"
    }
    async fn search(&self, _query: &str, _max_results: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(vec![EvidenceItem::new(
            self.id,
            format!("https://example.org/{}", self.id),
            format!("Hit {}", self.id),
            "Stub search body.",
            EvidenceTier::Primary,
            ReadDepth::SnippetOnly,
        )])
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
            source: self.id.to_string(),
            title: format!("Opened {}", self.id),
            tier: EvidenceTier::Primary,
            read_depth: ReadDepth::FullText,
            line_range: Some((1, 1)),
            total_lines: 1,
            content: self.content.to_string(),
            vault_zone: None,
            vault_status: None,
            wikilinks: Vec::new(),
            backlinks: Vec::new(),
            extracted_leads: Vec::new(),
            metadata: json!({}),
            published_at: None,
            updated_at: None,
            observed_at: "2026-12-25T00:00:00Z".into(),
            ..Default::default()
        })
    }
}

async fn post_json(addr: SocketAddr, path: &str, token: Option<&str>, payload: &Value) -> (u16, Value) {
    let body = payload.to_string();
    let auth_line = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth_line}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let (code, _, resp_body) = send_http(addr, &req).await;
    let parsed = serde_json::from_str(&resp_body).unwrap_or(json!({"raw": resp_body}));
    (code, parsed)
}

#[tokio::test]
async fn r2_b1_query_allowed_groups_and_qmd_lookup_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let keys_file = dir.path().join("caller-keys.json");
    fs::write(
        &keys_file,
        json!({
            "keys": [
                {
                    "id": "tech-only",
                    "token": "tok-tech",
                    "scopes": ["query"],
                    "allowed_groups": ["group/tech-code"],
                    "allow_paid": false
                },
                {
                    "id": "empty-groups",
                    "token": "tok-empty",
                    "scopes": ["query"],
                    "allowed_groups": [],
                    "allow_paid": false
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let obs_calls = Arc::new(AtomicUsize::new(0));
    let lin_calls = Arc::new(AtomicUsize::new(0));
    let hs_calls = Arc::new(AtomicUsize::new(0));
    let brave_calls = Arc::new(AtomicUsize::new(0));
    let tav_calls = Arc::new(AtomicUsize::new(0));
    let gh_calls = Arc::new(AtomicUsize::new(0));
    let pkg_calls = Arc::new(AtomicUsize::new(0));

    let secrets = SecretStore::from_in_memory(HashMap::new());
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_adapter(Arc::new(StubSearch { id: "obsidian_qmd", calls: obs_calls.clone(), fail_msg: None }))
        .with_adapter(Arc::new(StubSearch { id: "linear", calls: lin_calls.clone(), fail_msg: None }))
        .with_adapter(Arc::new(StubSearch { id: "hindsight", calls: hs_calls.clone(), fail_msg: None }))
        .with_adapter(Arc::new(StubSearch { id: "brave", calls: brave_calls.clone(), fail_msg: None }))
        .with_adapter(Arc::new(StubSearch { id: "tavily", calls: tav_calls.clone(), fail_msg: None }))
        .with_adapter(Arc::new(StubSearch { id: "github", calls: gh_calls.clone(), fail_msg: None }))
        .with_adapter(Arc::new(StubSearch { id: "packages", calls: pkg_calls.clone(), fail_msg: None }));
    let ch = Arc::new(ChannelsManager::builtin_only());
    let auth = Arc::new(CallerAuthStore::new(Some("owner-b1".into()), Some(keys_file)));
    let eng = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, reg)
        .with_cache_dir(dir.path().join("cache"))
        .with_state_dir(&state_dir)
        .with_channels_manager(ch.clone());
    let addr = spawn_serve(Arc::new(
        ServeState::with_engine(eng, Some("owner-b1".into())).with_channels_and_auth(ch, auth, state_dir),
    ))
    .await;

    // 1. allowed_groups: [] -> 403
    let (code_empty, body_empty) = post_json(addr, "/v1/query", Some("tok-empty"), &json!({"question": "rust", "judge": "heuristic"})).await;
    assert_eq!(code_empty, 403);
    assert_eq!(body_empty["error"], "group_not_allowed");

    // 2. Restricted group/tech-code omitting group/sources with "ENG-123" -> never calls disallowed sources
    let (code_eng, _) = post_json(addr, "/v1/query", Some("tok-tech"), &json!({"question": "ENG-123", "judge": "heuristic"})).await;
    assert_eq!(code_eng, 200);

    // 3. "[[PrivateNote]]" with group: "tech-code" AND omitting group (restricted key) -> 0 obsidian_qmd calls
    let (code_wiki_g, _) = post_json(
        addr,
        "/v1/query",
        Some("tok-tech"),
        &json!({"question": "[[PrivateNote]]", "group": "tech-code", "judge": "heuristic"}),
    )
    .await;
    assert_eq!(code_wiki_g, 200);

    let (code_wiki_no_g, _) = post_json(
        addr,
        "/v1/query",
        Some("tok-tech"),
        &json!({"question": "[[PrivateNote]]", "judge": "heuristic"}),
    )
    .await;
    assert_eq!(code_wiki_no_g, 200);

    assert_eq!(obs_calls.load(Ordering::SeqCst), 0, "obsidian_qmd must never be called");
    assert_eq!(lin_calls.load(Ordering::SeqCst), 0, "linear must never be called");
    assert_eq!(hs_calls.load(Ordering::SeqCst), 0, "hindsight must never be called");
    assert_eq!(brave_calls.load(Ordering::SeqCst), 0, "brave must never be called");
    assert_eq!(tav_calls.load(Ordering::SeqCst), 0, "tavily must never be called");
    assert!(gh_calls.load(Ordering::SeqCst) + pkg_calls.load(Ordering::SeqCst) > 0);
}

#[tokio::test]
async fn r2_b2_open_locator_route_auth_and_tikhub_reddit_paid_gate() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let keys_file = dir.path().join("caller-keys.json");
    fs::write(
        &keys_file,
        json!({
            "keys": [
                {
                    "id": "extract-only",
                    "token": "tok-extract",
                    "scopes": ["open"],
                    "allowed_groups": ["group/extract"],
                    "allow_paid": false
                },
                {
                    "id": "tech-open",
                    "token": "tok-tech-open",
                    "scopes": ["open"],
                    "allowed_groups": ["group/tech-code"],
                    "allow_paid": false
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let tikhub_reddit_calls = Arc::new(AtomicUsize::new(0));
    let obs_calls = Arc::new(AtomicUsize::new(0));
    let lin_calls = Arc::new(AtomicUsize::new(0));

    let secrets = SecretStore::from_in_memory(HashMap::new());
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_allow_loopback_http(true)
        .with_adapter(Arc::new(StubOpen {
            id: "composio:reddit",
            calls: Arc::new(AtomicUsize::new(0)),
            content: "",
        }))
        .with_adapter(Arc::new(StubOpen {
            id: "tikhub-reddit",
            calls: tikhub_reddit_calls.clone(),
            content: "paid reddit thread",
        }))
        .with_adapter(Arc::new(StubOpen {
            id: "obsidian_qmd",
            calls: obs_calls.clone(),
            content: "secret",
        }))
        .with_adapter(Arc::new(StubOpen {
            id: "linear",
            calls: lin_calls.clone(),
            content: "secret issue",
        }));

    let ch = Arc::new(ChannelsManager::builtin_only());
    let auth = Arc::new(CallerAuthStore::new(Some("owner-b2".into()), Some(keys_file)));
    let eng = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, reg)
        .with_cache_dir(dir.path().join("cache"))
        .with_state_dir(&state_dir)
        .with_channels_manager(ch.clone());
    let serve_state = Arc::new(
        ServeState::with_engine(eng, Some("owner-b2".into())).with_channels_and_auth(ch, auth, state_dir),
    );
    let addr = spawn_serve(serve_state.clone()).await;
    let sources_ref = serve_state.engine.sources();

    // 1. allowed_groups: ["group/extract"] rejects obsidian://secret.md and ENG-123
    for loc in ["obsidian://secret.md", "ENG-123"] {
        let (code, body) = post_json(addr, "/v1/open", Some("tok-extract"), &json!({"locator": loc})).await;
        assert_eq!(code, 403, "locator={loc} body={body}");
        assert_eq!(body["error"], "group_not_allowed");
    }

    // 2. allowed_groups: ["group/tech-code"] rejects {"locator":"obsidian://secret.md","group":"tech-code"}
    let (code_mismatch, body_mismatch) = post_json(
        addr,
        "/v1/open",
        Some("tok-tech-open"),
        &json!({"locator": "obsidian://secret.md", "group": "tech-code"}),
    )
    .await;
    assert_eq!(code_mismatch, 403);
    assert_eq!(body_mismatch["error"], "group_not_allowed");
    assert_eq!(obs_calls.load(Ordering::SeqCst), 0);
    assert_eq!(lin_calls.load(Ordering::SeqCst), 0);

    // 3. open_local on Reddit URL with caller_allow_paid: Some(false) makes 0 calls to tikhub-reddit
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    let _ = sources_ref
        .open_locator_with_options(
            &format!("http://127.0.0.1:{closed_port}/reddit.com/r/rust/comments/abc123/test/"),
            OpenOptions {
                caller_allow_paid: Some(false),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(
        tikhub_reddit_calls.load(Ordering::SeqCst),
        0,
        "paid tikhub-reddit must not be called when caller_allow_paid is false"
    );

    // 4. channels.json disabling raw_md blocks plain-text Stage 1 open
    let (md_url, _) = mock_response_server("200 OK", "text/markdown; charset=utf-8", "# Hi\nbody\n".into()).await;
    let ch_file = dir.path().join("channels-raw-md.json");
    fs::write(
        &ch_file,
        json!({
            "schema_version": 1,
            "providers": [{"id": "raw_md", "disabled": true}]
        })
        .to_string(),
    )
    .unwrap();
    sources_ref.set_channels_manager(Arc::new(ChannelsManager::from_path(Some(ch_file))));
    let raw_err = sources_ref
        .open_locator_with_options(&md_url, OpenOptions::default())
        .await
        .unwrap_err();
    assert!(raw_err.to_string().contains("raw_md"), "err={raw_err}");
}

#[tokio::test]
async fn r2_b3_run_query_auto_open_propagates_paid_and_group_limits() {
    let dir = tempfile::tempdir().unwrap();
    let (thin_url, _) = mock_response_server(
        "200 OK",
        "text/html; charset=utf-8",
        "<html><head><title>Thin</title></head><body><p>Short.</p></body></html>".into(),
    )
    .await;

    struct ThinLeadSearch(String);
    #[async_trait]
    impl SourceAdapter for ThinLeadSearch {
        fn id(&self) -> &str {
            "http_fetch"
        }
        fn display_name(&self) -> &str {
            "http_fetch"
        }
        fn dialect_hint(&self) -> &str {
            "stub"
        }
        async fn search(&self, _q: &str, _max: usize) -> anyhow::Result<Vec<EvidenceItem>> {
            Ok(vec![EvidenceItem::new(
                "http_fetch",
                &self.0,
                "Thin Lead",
                "Short snippet.",
                EvidenceTier::Primary,
                ReadDepth::SnippetOnly,
            )])
        }
    }

    let exa_calls = Arc::new(AtomicUsize::new(0));
    let fc_calls = Arc::new(AtomicUsize::new(0));
    let fc_c = fc_calls.clone();
    let (mock_base, _) = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut tmp = [0u8; 4096];
                let _ = s.read(&mut tmp).await;
                fc_c.fetch_add(1, Ordering::SeqCst);
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                    .await;
            }
        });
        (format!("http://{addr}"), fc_calls.clone())
    };
    let mut secret_map = HashMap::new();
    secret_map.insert("EXA_API_KEY".into(), "mock-exa".into());
    secret_map.insert("COMPOSIO_API_KEY".into(), "mock-comp".into());
    let secrets = SecretStore::from_in_memory(secret_map);
    let remote = RemoteHubClient::disabled(secrets.clone());
    let composio = Arc::new(wrr::sources::composio::ComposioClient::with_config(
        secrets.clone(),
        mock_base.clone(),
        dir.path().join("cache"),
        ProfileConfig::default(),
    ));
    let exa = Arc::new(
        wrr::sources::exa::ExaDirectAdapter::with_api_base(secrets.clone(), format!("{mock_base}/exa"))
            .with_mcporter_fallback(false),
    );
    let reg = SourceRegistry::with_composio_and_exa(
        secrets.clone(),
        HashMap::new(),
        remote,
        composio,
        exa,
    )
    .with_allow_loopback_http(true)
    .with_adapter(Arc::new(ThinLeadSearch(thin_url)))
    .with_adapter(Arc::new(StubOpen {
        id: "exa",
        calls: exa_calls.clone(),
        content: "Paid exa content should never be fetched when allow_paid_providers is false.",
    }))
    .with_adapter(Arc::new(StubOpen {
        id: "composio:firecrawl",
        calls: fc_calls.clone(),
        content: "Paid firecrawl content should never be fetched.",
    }));
    let eng = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, reg)
        .with_cache_dir(dir.path().join("cache"))
        .with_state_dir(dir.path().join("state"));

    let _ = eng
        .run_query(QueryOptions {
            question: "thin page".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["http_fetch".into()]),
            allow_paid_providers: false,
            allow_paid_monid: false,
            ..Default::default()
        })
        .await
        .unwrap();

    assert_eq!(exa_calls.load(Ordering::SeqCst), 0, "auto-open must not call paid exa");
    assert_eq!(fc_calls.load(Ordering::SeqCst), 0, "auto-open must not call paid composio:firecrawl");
}

#[tokio::test]
async fn r2_b4_caller_auth_fail_closed_and_wildcard_group() {
    let dir = tempfile::tempdir().unwrap();
    let bad_keys = dir.path().join("bad-caller-keys.json");
    fs::write(&bad_keys, "{ malformed json !!!").unwrap();

    // 1. No WRR_SERVE_TOKEN + malformed caller-keys.json at startup -> fail-closed 401 (never loopback_open)
    let auth_bad = Arc::new(CallerAuthStore::new(None, Some(bad_keys)));
    assert!(auth_bad.has_auth_configured(), "explicit keys file must require auth even when malformed");
    let ch = Arc::new(ChannelsManager::builtin_only());
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let secrets = SecretStore::from_in_memory(HashMap::new());
    let eng = ResearchEngine::new_local_only(JudgeMode::Heuristic)
        .with_cache_dir(dir.path().join("cache"))
        .with_state_dir(&state_dir)
        .with_channels_manager(ch.clone());
    let addr_bad = spawn_serve(Arc::new(
        ServeState::with_engine(eng, None).with_channels_and_auth(ch.clone(), auth_bad, state_dir.clone()),
    ))
    .await;
    assert_eq!(
        send_http(addr_bad, "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .0,
        401
    );
    assert_eq!(
        send_http(
            addr_bad,
            "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n"
        )
        .await
        .0,
        401
    );

    // 2. Valid caller-keys.json deleted at runtime -> retain last valid snapshot & still deny unauth (401)
    let live_keys = dir.path().join("live-caller-keys.json");
    fs::write(
        &live_keys,
        json!({
            "keys": [{
                "id": "wild",
                "token": "tok-wild",
                "scopes": ["query", "open", "status"],
                "allowed_groups": ["*"],
                "allow_paid": false
            }]
        })
        .to_string(),
    )
    .unwrap();
    let auth_live = Arc::new(CallerAuthStore::new(None, Some(live_keys.clone())));
    let caller = auth_live
        .authenticate(Some("Bearer tok-wild"), &secrets)
        .await
        .expect("wildcard key must authenticate");
    assert!(caller.allows_group("group/tech-code"));
    assert!(caller.allows_group("group/vault"));
    assert!(caller.allows_source_under_groups("obsidian_qmd", &ch.snapshot().config));
    assert_eq!(wrr::channels::normalize_group_id("*"), "*");

    // Delete file at runtime
    fs::remove_file(&live_keys).unwrap();
    assert!(
        auth_live.authenticate(None, &secrets).await.is_err(),
        "deleting caller-keys.json must fail closed (never loopback_open)"
    );
    assert!(
        auth_live.authenticate(Some("Bearer tok-wild"), &secrets).await.is_ok(),
        "previous valid caller key snapshot must survive deletion"
    );
    assert!(auth_live.last_reload_error().is_some());
}

#[tokio::test]
async fn r2_b5_hithink_requires_owner_or_allowed_groups() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let keys_file = dir.path().join("caller-keys.json");
    fs::write(
        &keys_file,
        json!({
            "keys": [{
                "id": "tech-query",
                "token": "tok-tech-ht",
                "scopes": ["query"],
                "allowed_groups": ["group/tech-code"],
                "allow_paid": false
            }]
        })
        .to_string(),
    )
    .unwrap();

    let ch = Arc::new(ChannelsManager::builtin_only());
    let auth = Arc::new(CallerAuthStore::new(Some("owner-b5".into()), Some(keys_file)));
    let eng = ResearchEngine::new_local_only(JudgeMode::Heuristic)
        .with_cache_dir(dir.path().join("cache"))
        .with_state_dir(&state_dir)
        .with_channels_manager(ch.clone());
    let addr = spawn_serve(Arc::new(
        ServeState::with_engine(eng, Some("owner-b5".into())).with_channels_and_auth(ch, auth, state_dir),
    ))
    .await;

    let (code, body) = post_json(
        addr,
        "/v1/hithink",
        Some("tok-tech-ht"),
        &json!({"args": ["status"]}),
    )
    .await;
    assert_eq!(code, 403);
    assert_eq!(body["error"], "group_not_allowed");
}

#[tokio::test]
async fn r2_b6_sticky_taint_session_isolation_retroactive_taint_and_rerank_cache() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("cache");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    let secrets = SecretStore::from_in_memory(HashMap::new());
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new()).with_adapter(Arc::new(
        StubSearch {
            id: "github",
            calls: Arc::new(AtomicUsize::new(0)),
            fail_msg: None,
        },
    ));
    let eng = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, reg)
        .with_cache_dir(&cache_dir)
        .with_state_dir(&state_dir);

    // 1. Tenant A writes session "shared1" with tenant:a
    let resp_a = eng
        .run_query(QueryOptions {
            question: "rust".into(),
            session_id: Some("shared1".into()),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["github".into()]),
            tenant_taint: vec!["tenant:a".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!resp_a.evidence.is_empty());
    assert!(resp_a.evidence.iter().all(|e| e.restrictions.contains(&"tenant:a".to_string())));
    assert!(!SessionLedger::session_path_in(&cache_dir, "shared1").exists(), "tainted session must NOT touch shared untainted path");

    // 2. Tenant B (untainted [] and ["tenant:b"]) reads same session_id -> 0 items from A
    let untainted_empty = {
        let mut l = SessionLedger::load_or_create_at(
            &SessionLedger::session_path_in(&cache_dir, "shared1"),
            "shared1",
            "rust",
        );
        l.evidence_items.retain(|e| e.restrictions.contains(&"tenant:a".to_string()));
        l.evidence_items.len()
    };
    assert_eq!(untainted_empty, 0);

    let tenant_b_path = SessionLedger::session_path_for_taint_in(&cache_dir, "shared1", &["tenant:b".into()]);
    assert!(!tenant_b_path.exists());

    // 3. Untainted legacy session "legacy1" -> resumed by tainted caller retroactively taints ALL items
    //    without modifying the untainted legacy file.
    let legacy_path = SessionLedger::session_path_in(&cache_dir, "legacy1");
    let mut legacy = SessionLedger::new("legacy1", "old q");
    legacy.evidence_items.push(EvidenceItem::new(
        "github",
        "https://github.com/org/legacy-repo",
        "Legacy Repo",
        "Pre-existing untainted evidence item.",
        EvidenceTier::Primary,
        ReadDepth::SnippetOnly,
    ));
    legacy.save_to(&legacy_path).unwrap();
    let legacy_before = fs::read_to_string(&legacy_path).unwrap();

    let resp_tainted_resume = eng
        .run_query(QueryOptions {
            question: "rust".into(),
            session_id: Some("legacy1".into()),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["github".into()]),
            tenant_taint: vec!["tenant:a".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(resp_tainted_resume.evidence.len() >= 2);
    assert!(
        resp_tainted_resume
            .evidence
            .iter()
            .all(|e| e.restrictions.contains(&"tenant:a".to_string())),
        "all items including pre-existing legacy entries must carry tenant:a"
    );
    let legacy_after = fs::read_to_string(&legacy_path).unwrap();
    assert_eq!(legacy_before, legacy_after, "untainted legacy session file must stay unpolluted");
}

#[tokio::test]
async fn r2_b7_channels_disabled_autoroute_and_remote_wrr_cascade() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let cache_dir = dir.path().join("cache");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    // 1. Auto-route skips default-disabled tikhub-xiaohongshu and hot-disabled channel
    let xhs_calls = Arc::new(AtomicUsize::new(0));
    let brave_calls = Arc::new(AtomicUsize::new(0));
    let ch_file = dir.path().join("channels-b7.json");
    fs::write(
        &ch_file,
        json!({
            "schema_version": 1,
            "providers": [
                {"id": "brave", "disabled": true}
            ]
        })
        .to_string(),
    )
    .unwrap();
    let ch_mgr = Arc::new(ChannelsManager::from_path(Some(ch_file)));
    let secrets = SecretStore::from_in_memory(HashMap::new());
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_adapter(Arc::new(StubSearch { id: "tikhub-xiaohongshu", calls: xhs_calls.clone(), fail_msg: None }))
        .with_adapter(Arc::new(StubSearch { id: "brave", calls: brave_calls.clone(), fail_msg: None }));
    let eng_auto = ResearchEngine::with_components(JudgeMode::Heuristic, secrets.clone(), reg)
        .with_cache_dir(&cache_dir)
        .with_state_dir(&state_dir)
        .with_channels_manager(ch_mgr);
    let _ = eng_auto
        .run_query(QueryOptions {
            question: "小红书 种草".into(),
            judge_mode: JudgeMode::Heuristic,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(xhs_calls.load(Ordering::SeqCst), 0, "default-disabled tikhub-xiaohongshu must not run in auto-route");
    assert_eq!(brave_calls.load(Ordering::SeqCst), 0, "hot-disabled brave must not run in auto-route");

    // 2. Mock remote hub + remote-wrr cascade tests
    let seen_hops = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let hit_count = Arc::new(AtomicUsize::new(0));
    let seen_srv = seen_hops.clone();
    let hits_srv = hit_count.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen_c = seen_srv.clone();
            let hits_c = hits_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = raw.lines().next().unwrap_or("");
                if let Some(h) = raw
                    .lines()
                    .find_map(|l| l.to_ascii_lowercase().strip_prefix("x-wrr-hop:").map(|v| v.trim().to_string()))
                {
                    seen_c.lock().unwrap().push(h);
                }
                let body = if first_line.starts_with("GET /v1/health") {
                    json!({"status": "ok", "version": "0.4.0"}).to_string()
                } else {
                    hits_c.fetch_add(1, Ordering::SeqCst);
                    let mut ev = EvidenceItem::new(
                        "github",
                        "https://github.com/rust-lang/rust",
                        "Rust Remote",
                        "Evidence from mock remote hub.",
                        EvidenceTier::Primary,
                        ReadDepth::FullText,
                    );
                    ev.restrictions = vec!["remote:inner".into()];
                    json!({
                        "session_id": "rem1",
                        "status": "ok",
                        "question": "rust",
                        "judge_mode": "heuristic",
                        "delivery_mode": "fast",
                        "sources_used": ["github"],
                        "hops_executed": 1,
                        "max_hops": 1,
                        "summary": "ok",
                        "judgment": {
                            "backend_used": "heuristic",
                            "planner_used": "heuristic",
                            "screening": "local-only",
                            "sufficient": true,
                            "dropped_injection_ids": [],
                            "independent_primary_families": 1,
                            "scout_lead_count": 0,
                            "rationale": "ok"
                        },
                        "citations": [],
                        "evidence": [ev],
                        "open_gaps": [],
                        "counter_evidence_checked": false,
                        "hop_trace": [],
                        "ledger_path": ""
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });

    let remote_ch_file = dir.path().join("channels-remote.json");
    fs::write(
        &remote_ch_file,
        json!({
            "schema_version": 1,
            "providers": [
                {
                    "id": "remote:mock-hub",
                    "preset": "remote-wrr",
                    "url": format!("http://{mock_addr}"),
                    "restrictions": ["remote:mock-hub"]
                },
                {
                    "id": "remote:disabled-hub",
                    "preset": "remote-wrr",
                    "url": format!("http://{mock_addr}"),
                    "disabled": true,
                    "restrictions": ["remote:disabled-hub"]
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let remote_ch = Arc::new(ChannelsManager::from_path(Some(remote_ch_file)));

    // 2a. !local_only client hits mock hub with X-WRR-Hop: 1 and merges restrictions monotonically
    let client_hub = RemoteHubClient::with_urls(vec![], secrets.clone());
    let client_reg = SourceRegistry::with_remote_hub(secrets.clone(), HashMap::new(), client_hub);
    let client_eng = ResearchEngine::with_components(JudgeMode::Heuristic, secrets.clone(), client_reg)
        .with_cache_dir(&cache_dir)
        .with_state_dir(&state_dir)
        .with_channels_manager(remote_ch.clone());
    let rem_resp = client_eng
        .run_query(QueryOptions {
            question: "rust".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["remote:mock-hub".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(hit_count.load(Ordering::SeqCst), 1);
    assert!(seen_hops.lock().unwrap().iter().any(|h| h == "1"));
    assert_eq!(rem_resp.evidence.len(), 1);
    assert!(rem_resp.evidence[0].restrictions.contains(&"remote:mock-hub".to_string()));
    assert!(rem_resp.evidence[0].restrictions.contains(&"remote:inner".to_string()));

    // 2b. Disabled remote-wrr entry -> 0 HTTP calls
    let hits_before_dis = hit_count.load(Ordering::SeqCst);
    let _ = client_eng
        .run_query(QueryOptions {
            question: "rust".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["remote:disabled-hub".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(hit_count.load(Ordering::SeqCst), hits_before_dis);

    // 2c. local_only server skips remote-wrr with 0 outbound HTTP calls
    let srv_eng = ResearchEngine::new_local_only(JudgeMode::Heuristic)
        .with_cache_dir(&cache_dir)
        .with_state_dir(&state_dir)
        .with_channels_manager(remote_ch.clone());
    let srv_resp = srv_eng
        .run_query(QueryOptions {
            question: "rust".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["remote:mock-hub".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(hit_count.load(Ordering::SeqCst), hits_before_dis, "local_only server must never forward");
    assert_eq!(
        srv_resp.source_metadata["remote:mock-hub"]["skip_reason"],
        "skipped:server_local_only_no_forward"
    );

    // 2d. incoming_hop >= 1 refuses forwarding with 0 outbound HTTP calls
    let _ = client_eng
        .run_query(QueryOptions {
            question: "rust".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["remote:mock-hub".into()]),
            incoming_hop: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(hit_count.load(Ordering::SeqCst), hits_before_dis, "X-WRR-Hop >= 2 must refuse forwarding");
}

#[tokio::test]
async fn r2_b8_disabled_sources_fail_closed_html_extractors_and_academic() {
    let dir = tempfile::tempdir().unwrap();
    let html_body = format!(
        "<html><head><title>Test</title></head><body><article><p>{}</p></article></body></html>",
        "Declarative routing test body content. ".repeat(12)
    );
    let (page_url, _) = mock_response_server("200 OK", "text/html; charset=utf-8", html_body).await;

    // 1. CLI subprocess: disabled_sources: ["webxtract"] + WRR_HTML_EXTRACTOR=webxtract skips webxtract
    let out = wrr_cli(dir.path(), &json!({"disabled_sources": ["webxtract"]}))
        .env("WRR_HTML_EXTRACTOR", "webxtract")
        .args(["open", &page_url, "--json"])
        .output()
        .unwrap();
    if out.status.success() {
        let j: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_ne!(j["metadata"]["extractor"], "webxtract");
    }

    // 2. disabled_sources: ["openalex"] + --sources academic runs ONLY arxiv (never openalex / AcademicAdapter)
    let oa_calls = Arc::new(AtomicUsize::new(0));
    let ax_calls = Arc::new(AtomicUsize::new(0));
    let ac_calls = Arc::new(AtomicUsize::new(0));
    let secrets = SecretStore::from_in_memory(HashMap::new());
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_disabled_sources(vec!["openalex".into()])
        .with_adapter(Arc::new(StubSearch { id: "openalex", calls: oa_calls.clone(), fail_msg: None }))
        .with_adapter(Arc::new(StubSearch { id: "arxiv", calls: ax_calls.clone(), fail_msg: None }))
        .with_adapter(Arc::new(StubSearch { id: "academic", calls: ac_calls.clone(), fail_msg: None }));
    let eng = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, reg)
        .with_cache_dir(dir.path().join("cache"))
        .with_state_dir(dir.path().join("state"));
    let resp = eng
        .run_query(QueryOptions {
            question: "attention".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["academic".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(oa_calls.load(Ordering::SeqCst), 0, "disabled openalex must never be called");
    assert_eq!(ac_calls.load(Ordering::SeqCst), 0, "monolithic AcademicAdapter must never be called");
    assert_eq!(ax_calls.load(Ordering::SeqCst), 1, "arxiv must still run");
    assert!(resp.evidence.iter().any(|e| e.source == "arxiv"));
}

#[tokio::test]
async fn r2_b9_health_ledger_admission_cooldown_ssot_and_status_honesty() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let cache_dir = dir.path().join("cache");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    let now = now_epoch_ms();

    // 1. SSOT cooldown duration for openalex 429 (60s in both health_ledger and provider_runtime)
    assert_eq!(
        SourceRegistry::breaker_config("openalex", "rate_limited").cooldown.as_secs(),
        wrr::health_ledger::rate_limit_cooldown_secs("openalex")
    );
    assert_eq!(wrr::health_ledger::rate_limit_cooldown_secs("openalex"), 60);

    // 2. @quota:tikhub active quota_exhausted skips tikhub-zhihu and fails over to opencli;
    //    bridge-freshness.json empty_shell_200/stale skips bridge:bilibili_search;
    //    @quota:openalex active cooldown_429 skips openalex while arxiv runs.
    record_outcome_at(&state_dir, "tikhub-zhihu", "tikhub", 50, false, Some("quota_exhausted"), now).unwrap();
    // Subsequent shorter 429 must NOT downgrade quota_exhausted
    record_outcome_at(&state_dir, "tikhub-zhihu", "tikhub", 50, false, Some("http_429"), now).unwrap();
    record_outcome_at(&state_dir, "openalex", "openalex", 50, false, Some("http_429_rate_limited"), now).unwrap();
    fs::write(
        state_dir.join("bridge-freshness.json"),
        json!({
            "bridge:bilibili_search": {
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

    let zhihu_calls = Arc::new(AtomicUsize::new(0));
    let opencli_calls = Arc::new(AtomicUsize::new(0));
    let oa_calls = Arc::new(AtomicUsize::new(0));
    let ax_calls = Arc::new(AtomicUsize::new(0));

    let secrets = SecretStore::from_in_memory(HashMap::new());
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_adapter(Arc::new(StubSearch { id: "tikhub-zhihu", calls: zhihu_calls.clone(), fail_msg: None }))
        .with_adapter(Arc::new(StubSearch { id: "opencli:eastmoney", calls: opencli_calls.clone(), fail_msg: None }))
        .with_adapter(Arc::new(StubSearch { id: "openalex", calls: oa_calls.clone(), fail_msg: None }))
        .with_adapter(Arc::new(StubSearch { id: "arxiv", calls: ax_calls.clone(), fail_msg: None }));

    // Configure bridge:bilibili_search in profile override so group/cn-social includes it
    let manifest_path = fs::canonicalize(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/fetch_bridge_manifest.example.json"),
    )
    .unwrap();
    let entries: Vec<Value> = serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let mut profile = ProfileConfig::default();
    profile.fetch_bridge = Some(
        serde_json::from_value(json!({
            "port": 18996,
            "manifest": manifest_path,
            "grants": entries
        }))
        .unwrap(),
    );

    let ch = Arc::new(ChannelsManager::builtin_only());
    let eng = ResearchEngine::with_components(JudgeMode::Heuristic, secrets.clone(), reg)
        .with_cache_dir(&cache_dir)
        .with_state_dir(&state_dir)
        .with_channels_manager(ch.clone())
        .with_profile(profile);

    let cn_resp = eng
        .run_query(QueryOptions {
            question: "rust".into(),
            judge_mode: JudgeMode::Heuristic,
            groups: vec!["cn-social".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(zhihu_calls.load(Ordering::SeqCst), 0, "quota_exhausted @quota:tikhub must skip tikhub-zhihu");
    assert_eq!(opencli_calls.load(Ordering::SeqCst), 1, "must fail over to specific opencli:eastmoney");
    assert_eq!(cn_resp.source_metadata["tikhub-zhihu"]["skip_reason"], "skipped:quota_exhausted");
    assert_eq!(cn_resp.source_metadata["bridge:bilibili_search"]["skip_reason"], "skipped:empty_shell");

    let ac_resp = eng
        .run_query(QueryOptions {
            question: "attention".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["academic".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(oa_calls.load(Ordering::SeqCst), 0, "active @quota:openalex cooldown_429 must skip openalex");
    assert_eq!(ax_calls.load(Ordering::SeqCst), 1, "arxiv must remain unaffected");
    assert_eq!(ac_resp.source_metadata["openalex"]["skip_reason"], "skipped:cooldown_429");

    // 3. status.rs: attempts == 3 && ok_count == 0 (even with expired/absent limit notice)
    //    must NOT report configured_untested or healthy group
    let st_state = dir.path().join("st_state");
    fs::create_dir_all(&st_state).unwrap();
    fs::write(
        st_state.join("health-ledger.json"),
        json!({
            "github": {
                "quota_group": "github",
                "samples_24h": [
                    {"ts_ms": now.saturating_sub(3000), "latency_ms": 100, "ok": false},
                    {"ts_ms": now.saturating_sub(2000), "latency_ms": 120, "ok": false},
                    {"ts_ms": now.saturating_sub(1000), "latency_ms": 110, "ok": false}
                ],
                "consecutive_failures": 3,
                "last_error_code": "http_500"
            }
        })
        .to_string(),
    )
    .unwrap();
    // Also test quota bucket priority: tikhub-zhihu (quota_exhausted) + tikhub-twitter (cooldown_429)
    // must keep @quota:tikhub bucket at quota_exhausted.
    fs::write(
        st_state.join("limit-notices.json"),
        json!({
            "tikhub-zhihu": {
                "kind": "quota_exhausted",
                "reason_code": "quota_exhausted",
                "triggered_at": "2026-12-25T00:00:00Z",
                "until_ms": now.saturating_add(3_600_000),
                "until": "2099-01-01T00:00:00Z"
            },
            "tikhub-twitter": {
                "kind": "cooldown_429",
                "reason_code": "http_429",
                "triggered_at": "2026-12-25T00:00:00Z",
                "until_ms": now.saturating_add(30_000),
                "until": "2099-01-01T00:00:00Z"
            }
        })
        .to_string(),
    )
    .unwrap();
    let ch_st = Arc::new(ChannelsManager::from_path(Some({
        let p = dir.path().join("ch-status.json");
        fs::write(
            &p,
            json!({
                "schema_version": 1,
                "groups": [{
                    "id": "group/failcheck",
                    "name": "FailCheck",
                    "routing": "order",
                    "members": [{"provider_id": "github", "priority": 10}]
                }]
            })
            .to_string(),
        )
        .unwrap();
        p
    })));
    let rep = build_status_report(
        &ch_st.snapshot(),
        &st_state,
        &cache_dir,
        &ProfileConfig::default(),
        &secrets,
        Some("failcheck"),
        StatusView::Full,
    );
    let gh = rep.providers.unwrap().into_iter().find(|p| p.id == "github").unwrap();
    assert_eq!(gh.state, "degraded");
    assert_ne!(gh.state, "configured_untested");
    assert_eq!(rep.groups.unwrap()[0].state, "down");
    assert_eq!(rep.quotas.unwrap()["tikhub"].state, "quota_exhausted");

    // quota_exhausted dominates cooldown_429 in active_limit_notice_for
    let notice = active_limit_notice_for(&load_limit_notices(&state_dir), "tikhub-zhihu", "tikhub", now).unwrap();
    assert_eq!(notice.kind, "quota_exhausted");
}

#[tokio::test]
async fn r2_concerns_partial_overlay_deny_unknown_mixed_order_and_transient_retention() {
    let dir = tempfile::tempdir().unwrap();

    // 1. tools/channels.example.json passes strict deny_unknown_fields validation
    let example_raw = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/channels.example.json")).unwrap();
    assert!(parse_and_validate_channels(&example_raw).is_ok());

    // 2. Unknown fields rejected in channels.json & caller-keys.json
    let unknown_ch = r#"{"schema_version":1,"bogus_field":true}"#;
    assert!(parse_and_validate_channels(unknown_ch.as_bytes()).is_err());
    let bad_key_file = dir.path().join("unknown-keys.json");
    fs::write(&bad_key_file, r#"{"keys":[{"id":"k1","token":"t1","unknown":1}]}"#).unwrap();
    let bad_store = CallerAuthStore::new(None, Some(bad_key_file));
    assert!(bad_store.last_reload_error().is_some());

    // 3. Partial provider overlay preserves builtin billing & disabled
    let overlay_raw = json!({
        "schema_version": 1,
        "providers": [
            {"id": "exa", "restrictions": ["vendor:exa"]},
            {"id": "tikhub-xiaohongshu", "restrictions": ["quarantined"]}
        ]
    })
    .to_string();
    let overlaid = parse_and_validate_channels(overlay_raw.as_bytes()).unwrap();
    let exa = overlaid.provider("exa").unwrap();
    assert_eq!(exa.billing, wrr::channels::BillingMode::Paid, "partial overlay must keep Paid billing");
    assert_eq!(exa.restrictions, vec!["vendor:exa"]);
    let xhs = overlaid.provider("tikhub-xiaohongshu").unwrap();
    assert!(xhs.disabled, "partial overlay must keep disabled: true");
    assert_eq!(xhs.restrictions, vec!["quarantined"]);

    // 4. Transient delete on channels.json retains last valid config & revision
    let ch_file = dir.path().join("ch-transient.json");
    fs::write(&ch_file, overlay_raw.as_bytes()).unwrap();
    let mgr = ChannelsManager::from_path(Some(ch_file.clone()));
    let s1 = mgr.snapshot();
    assert!(!s1.using_builtin_default);
    fs::remove_file(&ch_file).unwrap();
    let s2 = mgr.snapshot();
    assert!(!s2.using_builtin_default, "must retain valid snapshot on transient delete");
    assert_eq!(s2.config_revision, s1.config_revision);
    assert!(s2.last_reload_error.is_some());

    // 5. Mixed `--sources brave,group/web`: explicit brave runs; free brave hit stops paid exa.
    let exa_calls = Arc::new(AtomicUsize::new(0));
    let brave_calls = Arc::new(AtomicUsize::new(0));
    let secrets = SecretStore::from_in_memory(HashMap::new());
    let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_adapter(Arc::new(StubSearch { id: "exa", calls: exa_calls.clone(), fail_msg: None }))
        .with_adapter(Arc::new(StubSearch { id: "brave", calls: brave_calls.clone(), fail_msg: None }));
    let eng = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, reg)
        .with_profile(ProfileConfig::default())
        .with_channels_manager(Arc::new(ChannelsManager::builtin_only()))
        .with_cache_dir(dir.path().join("cache"))
        .with_state_dir(dir.path().join("state"));
    let mixed = eng
        .run_query(QueryOptions {
            question: "rust".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["brave".into(), "group/web".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(exa_calls.load(Ordering::SeqCst), 0, "brave hit must stop paid exa");
    assert_eq!(brave_calls.load(Ordering::SeqCst), 1, "explicit brave must not be swallowed by group/web");
    assert!(mixed.evidence.iter().any(|e| e.source == "brave"));
    assert!(!mixed.evidence.iter().any(|e| e.source == "exa"));
}

#[tokio::test]
async fn m14a_remote_open_group_extractor_passthrough_and_server_gates() {
    let _wx_lock = WEBXTRACT_COUNT_LOCK.lock().await;
    let dir = tempfile::tempdir().unwrap();

    // 1. Capture POST /v1/open payloads from CLI --remote --group extract --extractor webxtract
    //    and from RemoteHubClient::open_with_options with group/extractor = None.
    let captured = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let cap_srv = captured.clone();
    let rec_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rec_addr = rec_listener.local_addr().unwrap();
    let rec_url = format!("http://{rec_addr}");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = rec_listener.accept().await {
            let cap_c = cap_srv.clone();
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
                                .and_then(|v| v.trim().parse().ok())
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
                let raw_req = String::from_utf8_lossy(&bytes);
                let first_line = raw_req.lines().next().unwrap_or("");
                let body = if first_line.starts_with("GET /v1/health") {
                    json!({"status": "ok", "version": "0.4.0"}).to_string()
                } else if first_line.starts_with("POST /v1/open") {
                    if let Some(end) = header_end {
                        let parsed: Value =
                            serde_json::from_slice(&bytes[end..]).unwrap_or_default();
                        cap_c.lock().unwrap().push(parsed);
                    }
                    json!({
                        "locator": "https://example.org/doc",
                        "canonical_key": "https://example.org/doc",
                        "source": "http_fetch",
                        "title": "Captured Open",
                        "tier": "primary",
                        "read_depth": "full_text",
                        "line_range": [1, 1],
                        "total_lines": 1,
                        "content": "Captured response body.",
                        "metadata": {"extractor": "webxtract"},
                        "observed_at": "2026-12-25T00:00:00Z"
                    })
                    .to_string()
                } else {
                    json!({"error": "not found"}).to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut cli_cmd = wrr_cli(dir.path(), &json!({}));
    cli_cmd.env("WRR_SERVE_TOKEN", "tok-rec").args([
        "open",
        "https://example.org/doc",
        "--remote",
        &rec_url,
        "--group",
        "extract",
        "--extractor",
        "webxtract",
        "--json",
    ]);
    let cli_out = tokio::process::Command::from(cli_cmd)
        .output()
        .await
        .unwrap();
    assert!(
        cli_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let cli_json: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    assert_eq!(cli_json["metadata"]["via_remote_hub"], true);

    let none_secrets = SecretStore::from_in_memory(HashMap::from([(
        "WRR_SERVE_TOKEN".into(),
        "tok-rec".into(),
    )]));
    let none_hub = RemoteHubClient::with_urls(vec![rec_url.clone()], none_secrets);
    let _ = none_hub
        .open_with_options("https://example.org/doc", &OpenOptions::default())
        .await
        .unwrap();

    let payloads = captured.lock().unwrap().clone();
    assert_eq!(payloads.len(), 2);
    assert_eq!(payloads[0]["group"], "extract");
    assert_eq!(payloads[0]["extractor"], "webxtract");
    assert!(payloads[1].get("group").is_none(), "None group must be omitted");
    assert!(
        payloads[1].get("extractor").is_none(),
        "None extractor must be omitted"
    );

    // 2. Real wrr serve (ServeState) end-to-end auth, disabled extractor, and verification-wall gates
    let html_page = format!(
        "<!doctype html><html><head><title>Remote Gate Test</title></head><body><article><h1>Remote Gate Test</h1><p>{}</p></article></body></html>",
        "Declarative gateway forwarding preserves group and extractor constraints cleanly. ".repeat(10)
    );
    let (page_url, _) =
        mock_response_server("200 OK", "text/html; charset=utf-8", html_page).await;
    let wall_html = "<html><body><div>环境异常</div><button id=\"js_verify\">验证</button></body></html>";
    let (wall_url, _) =
        mock_response_server("200 OK", "text/html; charset=utf-8", wall_html.into()).await;

    let keys_file = dir.path().join("caller-keys.json");
    fs::write(
        &keys_file,
        json!({
            "keys": [
                {
                    "id": "extract-caller",
                    "token": "tok-extract-ok",
                    "scopes": ["open"],
                    "allowed_groups": ["group/extract"],
                    "allow_paid": false
                },
                {
                    "id": "tech-caller",
                    "token": "tok-tech-only",
                    "scopes": ["open"],
                    "allowed_groups": ["group/tech-code"],
                    "allow_paid": false
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let ch_file = dir.path().join("channels-m14a.json");
    fs::write(&ch_file, json!({"schema_version": 1}).to_string()).unwrap();
    let ch = Arc::new(ChannelsManager::from_path(Some(ch_file.clone())));
    let auth = Arc::new(CallerAuthStore::new(Some("owner-m14a".into()), Some(keys_file.clone())));
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let srv_secrets = SecretStore::from_in_memory(HashMap::new());
    let srv_reg = SourceRegistry::new_local_only(srv_secrets.clone(), HashMap::new())
        .with_allow_loopback_http(true);
    let srv_eng = ResearchEngine::with_components(JudgeMode::Heuristic, srv_secrets, srv_reg)
        .with_cache_dir(dir.path().join("cache"))
        .with_state_dir(&state_dir)
        .with_channels_manager(ch.clone());
    let srv_addr = spawn_serve(Arc::new(
        ServeState::with_engine(srv_eng, Some("owner-m14a".into()))
            .with_channels_and_auth(ch, auth, state_dir),
    ))
    .await;
    let srv_url = format!("http://{srv_addr}");

    let extract_hub = RemoteHubClient::with_urls(
        vec![srv_url.clone()],
        SecretStore::from_in_memory(HashMap::from([(
            "WRR_SERVE_TOKEN".into(),
            "tok-extract-ok".into(),
        )])),
    );
    let tech_hub = RemoteHubClient::with_urls(
        vec![srv_url.clone()],
        SecretStore::from_in_memory(HashMap::from([(
            "WRR_SERVE_TOKEN".into(),
            "tok-tech-only".into(),
        )])),
    );
    let ext_opts = OpenOptions {
        group: Some("extract".into()),
        extractor: Some("webxtract".into()),
        ..Default::default()
    };

    // 2a. Authorized extract-caller succeeds with webxtract
    let ok_resp = extract_hub
        .open_with_options(&page_url, &ext_opts)
        .await
        .unwrap();
    assert_eq!(ok_resp.metadata["via_remote_hub"], true);
    assert_eq!(ok_resp.metadata["extractor"], "webxtract");

    // 2b. Unauthorized group returns 403 and fails closed (may_fallback == false)
    let err_tech = tech_hub
        .open_with_options(&page_url, &ext_opts)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err_tech.downcast_ref::<RemoteHubProbeError>(),
            Some(RemoteHubProbeError::AuthFailed(msg)) if msg.contains("403")
        ),
        "expected AuthFailed 403, got: {err_tech}"
    );
    assert!(!tech_hub.may_fallback(&err_tech));

    let (vault_code, vault_body) = post_json(
        srv_addr,
        "/v1/open",
        Some("tok-extract-ok"),
        &json!({"locator": "obsidian://secret.md", "group": "vault"}),
    )
    .await;
    assert_eq!(vault_code, 403);
    assert_eq!(vault_body["error"], "group_not_allowed");

    // 2c. Verification wall pre-gate returns 422 captcha_required with 0 webxtract calls
    let before_wall = webxtract_call_count();
    let (wall_code, wall_body) = post_json(
        srv_addr,
        "/v1/open",
        Some("tok-extract-ok"),
        &json!({"locator": wall_url, "group": "extract", "extractor": "webxtract"}),
    )
    .await;
    assert_eq!(wall_code, 422);
    assert_eq!(wall_body["status"], "error");
    assert_eq!(wall_body["code"], "captcha_required");
    assert_eq!(webxtract_call_count(), before_wall);

    // 2d. Hot-disabled webxtract in channels.json returns 422 fail-closed with 0 webxtract calls
    fs::write(
        &ch_file,
        json!({
            "schema_version": 1,
            "providers": [{"id": "webxtract", "disabled": true}]
        })
        .to_string(),
    )
    .unwrap();
    let before_dis = webxtract_call_count();
    let err_dis = extract_hub
        .open_with_options(&page_url, &ext_opts)
        .await
        .unwrap_err();
    assert!(err_dis.to_string().contains("422"), "err={err_dis}");
    assert!(!extract_hub.may_fallback(&err_dis));
    assert_eq!(webxtract_call_count(), before_dis);

    // 2e. profile/registry disabled_sources: ["webxtract"] also returns 422 fail-closed with 0 webxtract calls
    let ch2 = Arc::new(ChannelsManager::builtin_only());
    let auth2 = Arc::new(CallerAuthStore::new(Some("owner-m14a".into()), Some(keys_file)));
    let state2 = dir.path().join("state2");
    fs::create_dir_all(&state2).unwrap();
    let s2 = SecretStore::from_in_memory(HashMap::new());
    let r2 = SourceRegistry::new_local_only(s2.clone(), HashMap::new())
        .with_allow_loopback_http(true)
        .with_disabled_sources(vec!["webxtract".into()]);
    let e2 = ResearchEngine::with_components(JudgeMode::Heuristic, s2, r2)
        .with_cache_dir(dir.path().join("cache2"))
        .with_state_dir(&state2)
        .with_channels_manager(ch2.clone());
    let srv2_addr = spawn_serve(Arc::new(
        ServeState::with_engine(e2, Some("owner-m14a".into()))
            .with_channels_and_auth(ch2, auth2, state2),
    ))
    .await;
    let hub2 = RemoteHubClient::with_urls(
        vec![format!("http://{srv2_addr}")],
        SecretStore::from_in_memory(HashMap::from([(
            "WRR_SERVE_TOKEN".into(),
            "tok-extract-ok".into(),
        )])),
    );
    let before_prof_dis = webxtract_call_count();
    let err_prof_dis = hub2
        .open_with_options(&page_url, &ext_opts)
        .await
        .unwrap_err();
    assert!(err_prof_dis.to_string().contains("422"), "err={err_prof_dis}");
    assert!(!hub2.may_fallback(&err_prof_dis));
    assert_eq!(webxtract_call_count(), before_prof_dis);
}

#[test]
fn m14a_status_isolated_obsidian_qmd_vault_roots_and_env_isolation() {
    let root = tempfile::tempdir().unwrap();
    let tenant_vault = root.path().join("tenant-vault");
    let host_vault = root.path().join("host-vault");
    fs::create_dir_all(&tenant_vault).unwrap();
    fs::create_dir_all(&host_vault).unwrap();

    // 1. obsidian_vault_roots non-empty -> configured_untested
    let out_roots = wrr_cli(root.path(), &json!({"obsidian_vault_roots": [tenant_vault]}))
        .env("WRR_OBSIDIAN_VAULT", &host_vault)
        .args(["status", "--group", "vault", "--view", "full", "--json"])
        .output()
        .unwrap();
    assert!(
        out_roots.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_roots.stderr)
    );
    let j_roots: Value = serde_json::from_slice(&out_roots.stdout).unwrap();
    let obs_roots = j_roots["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "obsidian_qmd")
        .unwrap();
    assert_eq!(obs_roots["state"], "configured_untested");

    // 2. Isolated (disable_remote_fallback=true, empty obsidian_vault_roots) -> missing_config
    //    even when host sets WRR_OBSIDIAN_VAULT
    let iso_dir = tempfile::tempdir().unwrap();
    let out_iso = wrr_cli(
        iso_dir.path(),
        &json!({
            "disable_remote_fallback": true,
            "obsidian_vault_path": null,
            "obsidian_vault_roots": []
        }),
    )
    .env("WRR_OBSIDIAN_VAULT", &host_vault)
    .args(["status", "--group", "vault", "--view", "full", "--json"])
    .output()
    .unwrap();
    assert!(
        out_iso.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_iso.stderr)
    );
    let j_iso: Value = serde_json::from_slice(&out_iso.stdout).unwrap();
    let obs_iso = j_iso["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "obsidian_qmd")
        .unwrap();
    assert_eq!(obs_iso["state"], "missing_config");
}
