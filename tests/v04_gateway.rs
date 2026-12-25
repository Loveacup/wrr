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
use wrr::remote::{map_remote_query_response_to_evidence, RemoteHubClient};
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
    assert_eq!(def.groups.len(), 7);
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
    };
    apply_open_restrictions(&mut open_resp, vec!["tenant:a".into(), "existing".into()]);
    assert_eq!(
        open_resp.metadata["restrictions"],
        json!(["existing", "tenant:a"])
    );
}

#[tokio::test]
async fn m13_webxtract_wall_zero_bypass_and_published_at_guard() {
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
