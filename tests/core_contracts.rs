use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wrr::decision::google_decision::{
    build_decisions_request, parse_decisions_response, GoogleDecision1Judge, GoogleNoulQuestion,
};
use wrr::decision::heuristic_judge::HeuristicJudge;
use wrr::decision::jev_judge::JevJudge;
use wrr::decision::local_judge::LocalOpenAiJudge;
use wrr::decision::{DecisionJudge, HopDecisionState, JudgeMode, QueryPlanner, SourceDescriptor};
use wrr::doctor::{probe_github_with_base, probe_linear, probe_obsidian_qmd_with_local};
use wrr::feedback::{aggregate_feedback_events, render_issue_draft_markdown};
use wrr::profile::{
    load_profile_from, parse_op_secret_ref, resolve_binary_in_dirs,
    resolved_remote_serve_urls_from, ProfileConfig,
};
use wrr::remote::{RemoteHubClient, RemoteQueryRequest};
use wrr::secrets::SecretStore;
use wrr::serve::{
    check_bearer_auth, resolve_serve_token_and_validate, serve_listener, validate_serve_bind,
    ServeState,
};
use wrr::session::{count_independent_primary_families, SessionLedger};
use wrr::sources::academic::{AcademicAdapter, CitationEdge};
use wrr::sources::github::GitHubAdapter;
use wrr::sources::linear::LinearAdapter;
use wrr::sources::model_search::build_scout_lead_item;
use wrr::sources::obsidian_qmd::{extract_wikilinks, parse_yaml_frontmatter, ObsidianQmdAdapter};
use wrr::sources::opencli::{is_login_or_bridge_error, parse_first_json_value};
use wrr::sources::optional_local::SagAdapter;
use wrr::sources::packages::PackagesAdapter;
use wrr::sources::{SourceAdapter, SourceRegistry};
use wrr::telemetry::{
    classify_error, read_operations_from, record_operation_to, sanitize_feedback_text,
    OperationEvent,
};
use wrr::types::{
    canonicalize_locator, canonicalize_obsidian_source_family, derive_source_family,
    extract_linear_issue_key, normalize_partial_timestamp, DeliveryMode, EvidenceGap, EvidenceItem,
    EvidenceTier, FaultClass, HealthStatus, HostCheckpoint, ReadDepth, VaultStatus, VaultZone,
};
use wrr::verify::{
    build_staged_scout_event, build_verified_citations, evaluate_checkpoints,
    is_structured_vertical_locator, should_trigger_marginal_gain_breaker, QueryOptions,
    ResearchEngine,
};

async fn spawn_mock_json_server(response_body: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let body = response_body.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    format!("http://{}", addr)
}

#[test]
fn test_url_business_params_preserved_and_tracking_stripped() {
    let raw = "https://Example.COM/docs/page/?utm_source=openai&utm_medium=web&ref=v2&source=github&content=full&sessionid=abc123&fbclid=xyz#section";
    let key = canonicalize_locator(raw);

    // Pure tracking parameters stripped
    assert!(!key.contains("utm_source"), "utm_source should be stripped: {}", key);
    assert!(!key.contains("utm_medium"), "utm_medium should be stripped: {}", key);
    assert!(!key.contains("fbclid"), "fbclid should be stripped: {}", key);

    // ALL business parameters strictly preserved
    assert!(key.contains("ref=v2"), "ref must be preserved: {}", key);
    assert!(key.contains("source=github"), "source must be preserved: {}", key);
    assert!(key.contains("content=full"), "content must be preserved: {}", key);
    assert!(key.contains("sessionid=abc123"), "sessionid must be preserved: {}", key);

    // EvidenceItem keeps original locator untouched
    let item = EvidenceItem::new("exa", raw, "Doc", "Snippet", EvidenceTier::Primary, ReadDepth::SnippetOnly);
    assert_eq!(item.locator, raw);
    assert_eq!(item.canonical_key, key);
}

#[test]
fn test_three_state_timestamp_separation_never_fabricates_month_or_day() {
    assert_eq!(normalize_partial_timestamp(Some("2026")), Some("2026".to_string()));
    assert_eq!(normalize_partial_timestamp(Some("2026-11")), Some("2026-11".to_string()));
    assert_eq!(normalize_partial_timestamp(Some("2026-11-27")), Some("2026-11-27".to_string()));
    assert_eq!(normalize_partial_timestamp(Some("N/A")), None);
    assert_eq!(normalize_partial_timestamp(Some("")), None);
    assert_eq!(normalize_partial_timestamp(None), None);

    let item = EvidenceItem::new("academic", "https://arxiv.org/abs/2601.00001", "Paper", "Abs", EvidenceTier::Primary, ReadDepth::PartialWindow);
    assert!(item.published_at.is_none());
    assert!(item.updated_at.is_none());
    assert!(!item.observed_at.is_empty());
}

#[test]
fn test_google_decision_1_request_schema_uses_true_false_description() {
    let payload = build_decisions_request(
        "The server returned 200 OK.",
        &[GoogleNoulQuestion {
            id: "s0".to_string(),
            instructions: "Did the server succeed?".to_string(),
            true_description: "Server returned 2xx success.".to_string(),
            false_description: "Server failed or errored.".to_string(),
        }],
    );

    assert_eq!(payload["model"], "gemini-decision-1");
    let q = &payload["questions"]["s0"];
    assert_eq!(q["type"], "noul");
    assert_eq!(q["criteria"]["true_description"], "Server returned 2xx success.");
    assert_eq!(q["criteria"]["false_description"], "Server failed or errored.");
    // Strictly forbid legacy `true`/`false` keys that Google rejects with HTTP 400
    assert!(q["criteria"].get("true").is_none());
    assert!(q["criteria"].get("false").is_none());

    let parsed = parse_decisions_response(&json!({
        "answers": { "s0": { "type": "noul", "noul": 0.96, "confidence": 0.96 } }
    }))
    .unwrap();
    assert!((parsed["s0"] - 0.96).abs() < 1e-6);
}

#[tokio::test]
async fn test_google_decision_1_http_mock_verify_claim() {
    let mock_body = json!({
        "answers": {
            "supported": { "type": "noul", "noul": 0.94, "confidence": 0.94 },
            "contradicted": { "type": "noul", "noul": 0.03, "confidence": 0.03 }
        }
    })
    .to_string();
    let endpoint = spawn_mock_json_server(mock_body).await;
    // Inject temporary test key via env for mock call
    std::env::set_var("GOOGLE_API_KEY", "test-mock-key-not-real");
    let judge = GoogleDecision1Judge::with_endpoint(endpoint, SecretStore::new());
    let ver = judge
        .verify_claim_against_excerpt("Tokio is async", "Tokio is an async runtime for Rust.")
        .await
        .unwrap();
    std::env::remove_var("GOOGLE_API_KEY");
    assert!(ver.supported);
    assert!(!ver.contradicted);
    assert!(ver.confidence > 0.9);
}

#[tokio::test]
async fn test_local_openai_json_mock_judge_and_planner() {
    let select_resp = json!({
        "choices": [{
            "message": {
                "content": "{\"selected_sources\": [\"obsidian_qmd\", \"github\"], \"rationale\": \"cross-source mock\"}"
            }
        }]
    })
    .to_string();
    let base_select = spawn_mock_json_server(select_resp).await;
    let judge = LocalOpenAiJudge::with_endpoint(base_select, "Qwen3.5-27B", Some("mock-token".into()), SecretStore::new());
    let available = vec![
        SourceDescriptor {
            id: "obsidian_qmd".into(),
            display_name: "Obsidian".into(),
            dialect_hint: "vault".into(),
            is_scout: false,
            health: HealthStatus::Ok,
        },
        SourceDescriptor {
            id: "github".into(),
            display_name: "GitHub".into(),
            dialect_hint: "code".into(),
            is_scout: false,
            health: HealthStatus::Ok,
        },
    ];
    let sel = judge.select_sources("Check WRR repo", None, &available).await.unwrap();
    assert_eq!(sel.selected_sources, vec!["obsidian_qmd", "github"]);

    let plan_resp = json!({
        "choices": [{
            "message": {
                "content": "{\"queries\": {\"obsidian_qmd\": [\"WRR 架构\"], \"github\": [\"tokio work stealing\"]}}"
            }
        }]
    })
    .to_string();
    let base_plan = spawn_mock_json_server(plan_resp).await;
    let planner = LocalOpenAiJudge::with_endpoint(base_plan, "Qwen3.5-3B-Planner", Some("mock-token".into()), SecretStore::new());
    let queries = planner.plan_dialect_queries("WRR tokio", None, &available).await.unwrap();
    assert_eq!(queries["obsidian_qmd"], vec!["WRR 架构"]);
    assert_eq!(queries["github"], vec!["tokio work stealing"]);
}

#[test]
fn test_jev_rerank_and_search_parsing_with_echo_chamber_guard() {
    let rerank_json = json!({
        "status": "ok",
        "screening": "jev+local",
        "selected_ids": ["ev_1"],
        "dropped_injection_ids": ["ev_2"],
        "scores": { "ev_1": { "relevance": 0.96, "injection": 0.01 } },
        "answerable": 0.91
    });
    let rr = JevJudge::parse_rerank_response(&rerank_json).unwrap();
    assert_eq!(rr.screening, "jev+local");
    assert_eq!(rr.selected_ids, vec!["ev_1"]);
    assert_eq!(rr.dropped_injection_ids, vec!["ev_2"]);
    assert_eq!(rr.answerable, Some(0.91));

    // Even if jev search says sufficient=true, 0 independent primary families MUST force sufficient=false!
    let search_json = json!({
        "status": "ok",
        "decision": "answer",
        "sufficient": true,
        "sufficiency": 0.85,
        "answerable": 0.90,
        "evidence_thin": false
    });
    let state = HopDecisionState {
        question: "test".into(),
        context: None,
        steering: None,
        hop: 1,
        max_hops: 3,
        primary_items: vec![],
        scout_items: vec![],
        independent_primary_families: 0,
        open_gaps: vec![],
        counter_evidence_checked: false,
        tried_queries: vec![],
    };
    let dec = JevJudge::parse_search_decision(&search_json, &state).unwrap();
    assert!(!dec.sufficient, "0 primary families must NEVER be sufficient");
    assert!(dec.should_continue);
}

#[tokio::test]
async fn test_heuristic_exact_identifier_zero_ms_routing() {
    let h = HeuristicJudge::new();
    let avail = vec![
        SourceDescriptor { id: "academic".into(), display_name: "Academic".into(), dialect_hint: "".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "github".into(), display_name: "GitHub".into(), dialect_hint: "".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "obsidian_qmd".into(), display_name: "Obsidian".into(), dialect_hint: "".into(), is_scout: false, health: HealthStatus::Ok },
    ];
    let doi_sel = h.select_sources("Check paper 10.1145/3600006.3613165", None, &avail).await.unwrap();
    assert_eq!(doi_sel.selected_sources[0], "academic");

    let gh_sel = h.select_sources("Inspect https://github.com/tokio-rs/tokio", None, &avail).await.unwrap();
    assert_eq!(gh_sel.selected_sources[0], "github");

    let ob_sel = h.select_sources("Open [[WRR 架构决策台账]]", None, &avail).await.unwrap();
    assert_eq!(ob_sel.selected_sources[0], "obsidian_qmd");
}

#[test]
fn test_echo_chamber_defense_scout_leads_get_zero_evidence_votes() {
    let s1 = build_scout_lead_item(
        "model_search:gemini",
        "gemini-3.5-flash-lite",
        "Rust 1.100",
        "Rust 1.100 released per https://blog.rust-lang.org/2026/11/27/Rust-1.100.1/",
        vec!["https://blog.rust-lang.org/releases/".into()],
        true,
    );
    let s2 = build_scout_lead_item(
        "model_search:gpt",
        "gpt-5.4-mini",
        "Rust 1.100",
        "GPT says Rust 1.100 released",
        vec!["https://blog.rust-lang.org/2026/11/27/Rust-1.100.1/?utm_source=openai".into()],
        true,
    );
    assert_eq!(s1.tier, EvidenceTier::ScoutLead);
    assert_eq!(s2.tier, EvidenceTier::ScoutLead);
    assert_eq!(s1.extracted_leads.len(), 2);

    // Only scout leads => STRICTLY 0 independent primary families and 0 verified citations!
    let mut items = vec![s1, s2];
    assert_eq!(count_independent_primary_families(&items), 0);
    let cites = build_verified_citations(&mut items, 10);
    assert!(cites.is_empty(), "ScoutLead items must never receive [1..N] primary citations");

    // Add one real primary item => 1 family, 1 citation
    let mut p = EvidenceItem::new(
        "http_fetch",
        "https://blog.rust-lang.org/2026/11/27/Rust-1.100.1/",
        "Announcing Rust 1.100.1",
        "Rust 1.100.1 is now available.",
        EvidenceTier::Primary,
        ReadDepth::PartialWindow,
    );
    p.excerpt = Some("The Rust team is happy to announce Rust 1.100.1.".into());
    items.push(p);

    assert_eq!(count_independent_primary_families(&items), 1);
    let cites2 = build_verified_citations(&mut items, 10);
    assert_eq!(cites2.len(), 1);
    assert_eq!(cites2[0].index, 1);
    assert_eq!(cites2[0].source_family, "blog.rust-lang.org");
}

#[test]
fn test_marginal_gain_early_stop_circuit_breaker() {
    // Hop 1 never triggers breaker
    assert!(should_trigger_marginal_gain_breaker(1, 0, 0, 1, 1).is_none());
    // Hop 2 with 0 new primary families AND 0 resolved gaps => physically halts!
    let hit = should_trigger_marginal_gain_breaker(2, 2, 2, 1, 1);
    assert!(hit.is_some());
    assert!(hit.unwrap().contains("marginal_gain_zero_circuit_breaker"));
    // Hop 2 with +1 new primary family => continues
    assert!(should_trigger_marginal_gain_breaker(2, 2, 3, 1, 1).is_none());
    // Hop 2 with 1 resolved gap => continues
    assert!(should_trigger_marginal_gain_breaker(2, 2, 2, 2, 1).is_none());
}

#[test]
fn test_three_host_checkpoints_trigger_correctly() {
    // 1. ScopeFork
    let sf = evaluate_checkpoints(
        "Compare X",
        None,
        3,
        4,
        &[],
        Some(HostCheckpoint::ScopeFork {
            question: "Which target?".into(),
            options: vec!["A".into(), "B".into()],
            rationale: "Two distinct products share this name".into(),
        }),
    );
    assert!(matches!(sf, Some(HostCheckpoint::ScopeFork { .. })));

    // 2. PremiseContradicted
    let pc = evaluate_checkpoints("Why did X get removed?", None, 3, 4, &["ev_primary_1".into()], None);
    assert!(matches!(pc, Some(HostCheckpoint::PremiseContradicted { .. })));

    // 3. HeavyActionGate (triggers when max_hops > 6 without steering, cleared when steering provided)
    let hg = evaluate_checkpoints("Broad survey", None, 8, 5, &[], None);
    assert!(matches!(hg, Some(HostCheckpoint::HeavyActionGate { .. })));
    let hg_approved = evaluate_checkpoints("Broad survey", Some("proceed with deep scan"), 8, 5, &[], None);
    assert!(hg_approved.is_none());

    // Unused gap type check
    let _g = EvidenceGap {
        id: "g1".into(),
        description: "gap".into(),
        severity: "low".into(),
        suggested_queries: vec![],
        resolved: false,
    };
}

#[test]
fn test_obsidian_frontmatter_zones_wikilinks_and_backlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let area_dir = tmp.path().join("20-Areas/tech");
    std::fs::create_dir_all(&area_dir).unwrap();
    let target = area_dir.join("WRR_Design.md");
    std::fs::write(
        &target,
        "---\ntitle: WRR Next Architecture\nstatus: evergreen\ncreated: 2026-12-08\n---\n# WRR Next\nLinks to [[QMD_Index]] and [[Decision_Router|Router]].\n",
    )
    .unwrap();
    std::fs::write(
        area_dir.join("Overview.md"),
        "# Overview\nSee [[WRR_Design#Details]] for details.\n",
    )
    .unwrap();

    let adapter = ObsidianQmdAdapter::with_vault_root(tmp.path());
    let opened = adapter.read_note_window(&target, Some((1, 20)), true).unwrap();
    assert_eq!(opened.vault_zone, Some(VaultZone::Areas));
    assert_eq!(opened.vault_status, Some(VaultStatus::Evergreen));
    assert_eq!(opened.published_at, Some("2026-12-08".to_string()));
    assert_eq!(opened.wikilinks, vec!["QMD_Index", "Decision_Router"]);
    assert_eq!(opened.backlinks, vec!["20-Areas/tech/Overview.md"]);

    let fm = parse_yaml_frontmatter("---\nstatus: archived\n---\nbody");
    assert_eq!(fm.status, VaultStatus::Archived);
    assert_eq!(extract_wikilinks("See [[A|alias]] and [[B#sec]]"), vec!["A", "B"]);
}

// === Phase 2 + Phase 3 Contract Tests (v0.2.0) ===

#[tokio::test]
async fn test_linear_key_url_recognition_dedup_and_routing() {
    assert_eq!(
        extract_linear_issue_key("Inspect ENG-123 status"),
        Some("ENG-123".to_string())
    );
    assert!(LinearAdapter::is_linear_locator("ENG-123"));
    assert!(LinearAdapter::is_linear_locator(
        "https://linear.app/example-org/issue/ENG-123/wrr-next"
    ));
    assert!(!LinearAdapter::is_linear_locator("https://github.com/rust-lang/rust"));

    let issue_json = json!({
        "identifier": "ENG-123",
        "title": "WRR Next Refactor",
        "url": "https://linear.app/example-org/issue/ENG-123/wrr-next",
        "state": { "name": "In Progress", "type": "started" },
        "priorityLabel": "high",
        "project": { "name": "WRR" },
        "description": "Core refactor specification"
    });
    let ev1 = LinearAdapter::format_issue_evidence(&issue_json, "orca_linear").unwrap();
    let ev2 = EvidenceItem::new(
        "linear",
        "https://linear.app/example-org/issue/ENG-123/different-slug",
        "Same Issue",
        "Duplicate ref",
        EvidenceTier::Primary,
        ReadDepth::SnippetOnly,
    );
    assert_eq!(ev1.source_family, "linear:ENG-123");
    assert_eq!(ev2.source_family, "linear:ENG-123");
    assert_eq!(count_independent_primary_families(&[ev1, ev2]), 1);

    let h = HeuristicJudge::new();
    let avail = vec![
        SourceDescriptor { id: "linear".into(), display_name: "Linear".into(), dialect_hint: "".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "obsidian_qmd".into(), display_name: "Obsidian".into(), dialect_hint: "".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "github".into(), display_name: "GitHub".into(), dialect_hint: "".into(), is_scout: false, health: HealthStatus::Ok },
    ];
    let sel = h
        .select_sources("Check ENG-123 ADR-R08 architecture status", None, &avail)
        .await
        .unwrap();
    assert!(sel.selected_sources.contains(&"linear".to_string()));
    assert!(sel.selected_sources.contains(&"obsidian_qmd".to_string()));
}

#[test]
fn test_academic_bidirectional_citations_and_retraction_penalty() {
    assert_eq!(
        AcademicAdapter::detect_openalex_id("https://openalex.org/W2741809807"),
        Some("W2741809807".to_string())
    );
    assert_eq!(
        AcademicAdapter::detect_openalex_id("W2741809807"),
        Some("W2741809807".to_string())
    );
    assert!(AcademicAdapter::is_academic_locator("W2741809807"));
    assert!(AcademicAdapter::is_academic_locator("doi:10.1145/3600006.3613165"));
    assert!(AcademicAdapter::is_academic_locator("arxiv:1706.03762"));

    let normal_work = json!({
        "id": "https://openalex.org/W2626778328",
        "doi": "https://doi.org/10.48550/arxiv.1706.03762",
        "display_name": "Attention Is All You Need",
        "publication_date": "2017-06-12",
        "cited_by_count": 120000,
        "is_retracted": false,
        "primary_location": { "source": { "display_name": "NeurIPS" } },
        "abstract_inverted_index": { "The": [0], "Transformer": [1], "architecture": [2] },
        "referenced_works": ["https://openalex.org/W2130942839", "https://openalex.org/W2153579005"]
    });
    let forward = vec![CitationEdge {
        locator: "https://openalex.org/W2963403868".into(),
        title: "BERT: Pre-training of Deep Bidirectional Transformers".into(),
        year: Some(2019),
        cited_by_count: 90000,
    }];
    let mut good_item = AcademicAdapter::parse_openalex_work(&normal_work, forward).unwrap();
    good_item.relevance_score = 0.72;
    assert!(good_item.extracted_leads.contains(&"https://openalex.org/W2963403868".to_string()));
    assert!(good_item.extracted_leads.contains(&"https://openalex.org/W2130942839".to_string()));
    assert_eq!(good_item.metadata["forward_citations"].as_array().unwrap().len(), 1);
    assert_eq!(good_item.metadata["backward_references"].as_array().unwrap().len(), 2);

    let retracted_work = json!({
        "id": "https://openalex.org/W9999999999",
        "display_name": "Flawed Study",
        "publication_year": 2022,
        "cited_by_count": 50,
        "is_retracted": true,
        "abstract_inverted_index": { "Retracted": [0], "paper": [1] },
        "referenced_works": []
    });
    let mut bad_item = AcademicAdapter::parse_openalex_work(&retracted_work, vec![]).unwrap();
    bad_item.relevance_score = 0.85; // even with higher raw score, retraction penalty must demote it below good_item!
    assert!(bad_item.title.starts_with("[RETRACTED]"));
    assert_eq!(bad_item.metadata["is_retracted"], json!(true));

    let mut list = vec![bad_item, good_item];
    let cites = build_verified_citations(&mut list, 5);
    assert_eq!(cites[0].title, "Attention Is All You Need");
    assert!(cites[1].title.starts_with("[RETRACTED]"));
}

#[test]
fn test_sag_and_obsidian_qmd_share_identical_canonical_source_family() {
    let vault_root = "/Users/example-user/Documents/Obsidian/ExampleVault";
    let abs_path = "/Users/example-user/Documents/Obsidian/ExampleVault/10-Projects/WRR/DECISIONS.md";
    let rel_path = "10-Projects/WRR/DECISIONS.md";
    let uri_path = "obsidian://10-Projects/WRR/DECISIONS.md";

    let prev_vault = std::env::var("WRR_OBSIDIAN_VAULT").ok();
    std::env::set_var("WRR_OBSIDIAN_VAULT", vault_root);

    let f_abs = canonicalize_obsidian_source_family(abs_path, Some(vault_root)).unwrap();
    let f_rel = canonicalize_obsidian_source_family(rel_path, Some(vault_root)).unwrap();
    let f_uri = canonicalize_obsidian_source_family(uri_path, Some(vault_root)).unwrap();
    assert_eq!(f_abs, "obsidian:10-Projects/WRR/DECISIONS.md");
    assert_eq!(f_abs, f_rel);
    assert_eq!(f_abs, f_uri);

    let obs_item = EvidenceItem::new(
        "obsidian_qmd",
        abs_path,
        "WRR Decisions",
        "ADR-R08 decision record",
        EvidenceTier::Primary,
        ReadDepth::PartialWindow,
    );
    let sag_item = SagAdapter::build_sag_item(
        rel_path,
        "WRR Decisions (via SAG)",
        "ADR-R08 decision record from SAG graph",
        0.88,
        Some(vault_root),
    );

    if let Some(prev) = prev_vault {
        std::env::set_var("WRR_OBSIDIAN_VAULT", prev);
    } else {
        std::env::remove_var("WRR_OBSIDIAN_VAULT");
    }

    assert_eq!(obs_item.source_family, sag_item.source_family);
    assert_eq!(obs_item.source_family, "obsidian:10-Projects/WRR/DECISIONS.md");
    // Dual hits from obsidian_qmd + sag MUST collapse to exactly 1 independent primary family!
    assert_eq!(count_independent_primary_families(&[obs_item, sag_item]), 1);
}

#[tokio::test]
async fn test_optional_unconfigured_sources_skipped_by_default_routing() {
    let h = HeuristicJudge::new();
    let avail = vec![
        SourceDescriptor { id: "obsidian_qmd".into(), display_name: "Obsidian".into(), dialect_hint: "".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "sag".into(), display_name: "SAG".into(), dialect_hint: "".into(), is_scout: false, health: HealthStatus::OptionalUnconfigured },
        SourceDescriptor { id: "hindsight".into(), display_name: "Hindsight".into(), dialect_hint: "".into(), is_scout: false, health: HealthStatus::OptionalUnconfigured },
    ];
    let sel = h.select_sources("check project notes", None, &avail).await.unwrap();
    assert!(sel.selected_sources.contains(&"obsidian_qmd".to_string()));
    assert!(!sel.selected_sources.contains(&"sag".to_string()));
    assert!(!sel.selected_sources.contains(&"hindsight".to_string()));
}

#[test]
fn test_packages_locator_source_family_and_github_trending_detector() {
    assert_eq!(
        PackagesAdapter::parse_package_locator("crate:tokio"),
        Some(("crates", "tokio".to_string()))
    );
    assert_eq!(
        PackagesAdapter::parse_package_locator("https://pypi.org/project/httpx/"),
        Some(("pypi", "httpx".to_string()))
    );
    assert_eq!(
        PackagesAdapter::parse_package_locator("https://www.npmjs.com/package/@modelcontextprotocol/sdk"),
        Some(("npm", "@modelcontextprotocol/sdk".to_string()))
    );
    assert_eq!(
        derive_source_family("packages", "https://crates.io/crates/tokio", EvidenceTier::Primary),
        "pkg:crates:tokio"
    );
    assert_eq!(
        derive_source_family("packages", "pypi:requests", EvidenceTier::Primary),
        "pkg:pypi:requests"
    );
    assert!(GitHubAdapter::is_trending_query("trending rust async frameworks"));
    assert!(GitHubAdapter::is_trending_query("近期新热开源 agent 框架"));
    assert!(!GitHubAdapter::is_trending_query("tokio Mutex implementation"));
    assert!(is_structured_vertical_locator("crate:tokio"));
    assert!(is_structured_vertical_locator("ENG-123"));
    assert!(is_structured_vertical_locator("https://openalex.org/W2626778328"));
}

#[test]
fn test_opencli_json_parsing_and_expired_session_classification() {
    let noisy_stdout = "{\"ok\":true,\"data\":[{\"title\":\"HN Post\"}]}\n\n  Update available: v2.0.2 -> v2.0.3\n";
    let parsed = parse_first_json_value(noisy_stdout).unwrap();
    assert_eq!(parsed["ok"], json!(true));
    assert_eq!(parsed["data"][0]["title"], json!("HN Post"));

    assert!(is_login_or_bridge_error("Browser extension not connected; please login"));
    let (fc, rc) = classify_error("expired_auth_or_session: opencli bridge not connected");
    assert_eq!(fc, FaultClass::ExpiredAuthOrSession);
    assert_eq!(rc, "expired_auth_or_session");

    let (fc429, rc429) = classify_error("OpenAlex HTTP 429 rate limited");
    assert_eq!(fc429, FaultClass::UpstreamDegraded);
    assert_eq!(rc429, "http_429_rate_limited");
}

#[tokio::test]
async fn test_staged_ndjson_event_sequence_and_delivery_modes() {
    assert_eq!(DeliveryMode::from_str_cli("auto").unwrap(), DeliveryMode::Auto);
    assert_eq!(DeliveryMode::from_str_cli("fast").unwrap(), DeliveryMode::Fast);
    assert_eq!(DeliveryMode::from_str_cli("batch").unwrap(), DeliveryMode::Batch);
    assert_eq!(DeliveryMode::from_str_cli("staged").unwrap(), DeliveryMode::Staged);
    assert!(DeliveryMode::from_str_cli("invalid_mode").is_err());

    // Verify staged scout_leads event schema explicitly marks preliminary_unverified: true
    let scout = build_scout_lead_item(
        "model_search:gemini",
        "gemini-3.5-flash-lite",
        "tokio runtime",
        "See https://tokio.rs/",
        vec!["https://tokio.rs/".into()],
        true,
    );
    let scout_ev = build_staged_scout_event(1, &[&scout]);
    assert_eq!(scout_ev["event"], json!("scout_leads"));
    assert_eq!(scout_ev["preliminary_unverified"], json!(true));
    assert!(scout_ev["warning"].as_str().unwrap().contains("0 votes"));

    // Run an offline heuristic staged query (heavy gate triggers checkpoint + final_report cleanly with 0 network!)
    let tmp = tempfile::tempdir().unwrap();
    let prev_cache = std::env::var("WRR_CACHE_DIR").ok();
    std::env::set_var("WRR_CACHE_DIR", tmp.path());

    let engine = ResearchEngine::new(JudgeMode::Heuristic);
    let mut events = Vec::new();
    let resp = engine
        .run_query_with_emitter(
            QueryOptions {
                question: "offline staged test".into(),
                context: None,
                session_id: Some("staged_test_1".into()),
                steering: None,
                judge_mode: JudgeMode::Heuristic,
                delivery_mode: DeliveryMode::Staged,
                explicit_sources: Some(vec![]),
                max_hops: 1,
            },
            Some(&mut |ev| events.push(ev)),
        )
        .await
        .unwrap();

    if let Some(prev) = prev_cache {
        std::env::set_var("WRR_CACHE_DIR", prev);
    } else {
        std::env::remove_var("WRR_CACHE_DIR");
    }

    assert_eq!(resp.delivery_mode, "staged");
    assert_eq!(events.first().unwrap()["event"], json!("plan_ready"));
    assert!(events.iter().any(|e| e["event"] == json!("hop_complete")));
    let last = events.last().unwrap();
    assert_eq!(last["event"], json!("final_report"));
    assert_eq!(last["preliminary_unverified"], json!(false));
}

#[tokio::test]
async fn test_concurrent_session_read_modify_write_8_parallel_tasks_zero_corruption() {
    let tmp = tempfile::tempdir().unwrap();
    let ledger_path = tmp.path().join("sessions").join("parallel_session.json");

    let mut handles = Vec::new();
    for i in 0..8usize {
        let p = ledger_path.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            SessionLedger::update_locked_at(&p, "parallel_session", "concurrent test", |ledger| {
                ledger.record_query(&format!("query_task_{}", i));
                ledger.record_read_locator(&format!("https://example.org/doc/{}", i));
                let item = EvidenceItem::new(
                    "exa",
                    format!("https://example.org/doc/{}", i),
                    format!("Doc {}", i),
                    format!("Content from worker {}", i),
                    EvidenceTier::Primary,
                    ReadDepth::PartialWindow,
                );
                ledger.upsert_evidence(vec![item]);
            })
            .unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let raw = std::fs::read_to_string(&ledger_path).unwrap();
    let final_ledger: SessionLedger = serde_json::from_str(&raw).expect("valid non-corrupted JSON");
    assert_eq!(final_ledger.tried_queries.len(), 8);
    assert_eq!(final_ledger.read_locators.len(), 8);
    assert_eq!(final_ledger.evidence_items.len(), 8);
    for i in 0..8usize {
        assert!(final_ledger.tried_queries.contains(&format!("query_task_{}", i)));
    }
}

async fn send_raw_http(addr: SocketAddr, raw_req: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw_req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

#[tokio::test]
async fn test_serve_fail_closed_non_loopback_and_loopback_http_roundtrip() {
    // 1. Fail-closed gate: non-loopback bind MUST fail without WRR_SERVE_TOKEN
    let non_loopback: SocketAddr = "0.0.0.0:18991".parse().unwrap();
    assert!(validate_serve_bind(non_loopback, None).is_err());
    assert!(validate_serve_bind(non_loopback, Some("   ")).is_err());
    assert!(validate_serve_bind(non_loopback, Some("strong-test-token")).is_ok());
    let loopback: SocketAddr = "127.0.0.1:18991".parse().unwrap();
    assert!(validate_serve_bind(loopback, None).is_ok());

    // 2. Real loopback TCP server with Bearer auth enabled
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(ServeState::new(Some("unit-test-bearer-secret".to_string())));
    let server = tokio::spawn(async move {
        let _ = serve_listener(listener, state).await;
    });

    // Missing token => 401 Unauthorized
    let (st_unauth, _) = send_raw_http(
        addr,
        "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st_unauth, 401);

    // Valid Bearer token => 200 OK on /v1/health with version 0.2.1
    let (st_ok, body_ok) = send_raw_http(
        addr,
        "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer unit-test-bearer-secret\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st_ok, 200);
    let health_json: serde_json::Value = serde_json::from_str(&body_ok).unwrap();
    assert_eq!(health_json["status"], json!("ok"));
    assert_eq!(health_json["version"], json!("0.2.1"));

    // POST /v1/open on a temporary local .md file
    let tmp = tempfile::tempdir().unwrap();
    let note = tmp.path().join("serve_open_test.md");
    std::fs::write(&note, "# Serve Open Test\nLine two content\n").unwrap();
    let payload = json!({ "locator": note.to_string_lossy(), "lines": [1, 2] }).to_string();
    let post_req = format!(
        "POST /v1/open HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer unit-test-bearer-secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    let (st_open, body_open) = send_raw_http(addr, &post_req).await;
    assert_eq!(st_open, 200);
    let open_json: serde_json::Value = serde_json::from_str(&body_open).unwrap();
    assert_eq!(open_json["title"], json!("Serve Open Test"));
    assert!(open_json["content"].as_str().unwrap().contains("Line two content"));

    server.abort();
}

#[test]
fn test_feedback_desensitization_scrubber_and_dedup_aggregation() {
    // Construct synthetic planted credentials & RFC1918 hosts dynamically so no static scanner flags test literals
    let fake_sk = ["sk", "-projFakeSecretToken987654321"].concat();
    let fake_google = ["AIza", "SyFakeGoogleApiKey1234567890"].concat();
    let fake_gh = ["ghp", "_FakeGitHubToken1234567890ab"].concat();
    let fake_lin = ["lin_api", "_FakeLinearSecret987654"].concat();
    let fake_1p = ["op", "://ExampleVault/item123"].concat();
    let fake_lan1 = format!("{}.{}.{}.{}", 192, 168, 0, 42);
    let fake_lan2 = format!("{}.{}.{}.{}", 172, 16, 0, 10);
    let planted = format!(
        "Auth failed: Authorization: Bearer topSecretJwt12345 key={} gkey={} gh={} lin={} {} path=/Users/example-user/Documents/Obsidian/ExampleVault/Private_Diary.md win=C:\\Users\\example-user\\notes.md vol=/Volumes/TestDisk/projects/wrr ip={} lan2={}",
        fake_sk, fake_google, fake_gh, fake_lin, fake_1p, fake_lan1, fake_lan2
    );

    let scrubbed = sanitize_feedback_text(&planted);
    assert!(!scrubbed.contains(&fake_sk), "sk key leaked: {}", scrubbed);
    assert!(!scrubbed.contains(&fake_google), "AIza key leaked: {}", scrubbed);
    assert!(!scrubbed.contains(&fake_gh), "ghp token leaked: {}", scrubbed);
    assert!(!scrubbed.contains(&fake_lin), "linear key leaked: {}", scrubbed);
    assert!(!scrubbed.contains(&fake_1p), "1P ref leaked: {}", scrubbed);
    assert!(!scrubbed.contains("topSecretJwt12345"), "Bearer leaked: {}", scrubbed);
    assert!(!scrubbed.contains("example-user"), "username leaked: {}", scrubbed);
    assert!(!scrubbed.contains(&fake_lan1), "LAN IP leaked: {}", scrubbed);
    assert!(!scrubbed.contains(&fake_lan2), "LAN IP 2 leaked: {}", scrubbed);
    assert!(!scrubbed.contains("Private_Diary.md"), "vault .md filename leaked: {}", scrubbed);
    assert!(scrubbed.contains("<HOME>"));
    assert!(scrubbed.contains("<VOLUME>"));
    assert!(scrubbed.contains("<LAN_IP>"));

    // Verify telemetry logging scrubs before hitting disk
    let tmp = tempfile::tempdir().unwrap();
    let ops_path = tmp.path().join("operations.jsonl");
    record_operation_to(
        &ops_path,
        "opencli",
        120,
        false,
        FaultClass::ExpiredAuthOrSession,
        "expired_auth_or_session",
        &planted,
    )
    .unwrap();
    let second_msg = format!("second failure on {}", fake_lan1);
    record_operation_to(
        &ops_path,
        "opencli",
        95,
        false,
        FaultClass::ExpiredAuthOrSession,
        "expired_auth_or_session",
        &second_msg,
    )
    .unwrap();
    let raw_disk = std::fs::read_to_string(&ops_path).unwrap();
    assert!(!raw_disk.contains(&fake_sk));
    assert!(!raw_disk.contains(&fake_lan1));

    let ops: Vec<OperationEvent> = read_operations_from(&ops_path);
    assert_eq!(ops.len(), 2);
    let aggs = aggregate_feedback_events(&ops, None, 10);
    assert_eq!(aggs.len(), 1);
    assert_eq!(aggs[0].occurrences, 2);
    let md = render_issue_draft_markdown(&aggs[0]);
    assert!(md.contains("Never auto-submitted to GitHub"));
    assert!(!md.contains(&fake_lan1));
    assert!(!md.contains(&fake_google));
}

#[tokio::test]
async fn test_fast_mode_caps_single_hop_and_records_delivery_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let prev_cache = std::env::var("WRR_CACHE_DIR").ok();
    std::env::set_var("WRR_CACHE_DIR", tmp.path());

    let engine = ResearchEngine::new(JudgeMode::Heuristic);
    let resp = engine
        .run_query(QueryOptions {
            question: "Compare Rust vs Go architecture benchmark".into(),
            context: None,
            session_id: Some("fast_mode_test".into()),
            steering: None,
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec![]),
            max_hops: 5,
        })
        .await
        .unwrap();

    if let Some(prev) = prev_cache {
        std::env::set_var("WRR_CACHE_DIR", prev);
    } else {
        std::env::remove_var("WRR_CACHE_DIR");
    }

    assert_eq!(resp.delivery_mode, "fast");
    assert_eq!(resp.max_hops, 1);
    assert_eq!(resp.hops_executed, 1);
    assert_eq!(resp.hop_trace[0].decision, "fast_mode_single_hop");
}

#[test]
fn test_constant_time_bearer_auth_checks() {
    let mut headers = std::collections::HashMap::new();
    // Open loopback when no token configured
    assert!(check_bearer_auth(&headers, None));
    // Token configured => missing header rejected
    assert!(!check_bearer_auth(&headers, Some("secret-token-123")));
    // Wrong scheme rejected
    headers.insert("authorization".into(), "Basic secret-token-123".into());
    assert!(!check_bearer_auth(&headers, Some("secret-token-123")));
    // Wrong token rejected
    headers.insert("authorization".into(), "Bearer secret-token-999".into());
    assert!(!check_bearer_auth(&headers, Some("secret-token-123")));
    // Exact Bearer token accepted
    headers.insert("authorization".into(), "Bearer secret-token-123".into());
    assert!(check_bearer_auth(&headers, Some("secret-token-123")));
}

#[tokio::test]
async fn test_academic_retracted_downweighting_in_heuristic_rerank() {
    let h = HeuristicJudge::new();
    let mut good = EvidenceItem::new(
        "academic",
        "https://openalex.org/W1000001",
        "Transformer attention architecture",
        "Transformer attention architecture evaluation",
        EvidenceTier::Primary,
        ReadDepth::PartialWindow,
    );
    good.metadata = json!({ "is_retracted": false });

    let mut retracted = EvidenceItem::new(
        "academic",
        "https://openalex.org/W1000002",
        "[RETRACTED] Transformer attention architecture",
        "Transformer attention architecture evaluation",
        EvidenceTier::Primary,
        ReadDepth::PartialWindow,
    );
    retracted.metadata = json!({ "is_retracted": true });

    let rr = h
        .rerank_and_screen("Transformer attention architecture", &[retracted.clone(), good.clone()], 2)
        .await
        .unwrap();
    assert_eq!(rr.selected_ids[0], good.id);
    assert!(rr.scores[&good.id] > rr.scores[&retracted.id] * 1.8);
}

#[test]
fn test_profile_config_loading_and_op_secret_ref_parsing() {
    let tmp = tempfile::tempdir().unwrap();
    let p_path = tmp.path().join("profile.json");
    let synthetic_ref = ["op", "://ExampleVault/itemExampleId123/credential"].concat();
    let payload = json!({
        "obsidian_vault_path": "/Users/example-user/Vault",
        "obsidian_collections": ["vault-core", "vault-streams"],
        "local_judge_url": "http://127.0.0.1:9001/v1",
        "local_judge_model": "Qwen3-8B",
        "planner_url": "http://127.0.0.1:9002/v1",
        "planner_model": "Qwen3-4B",
        "magpie_url": "https://gateway.example.invalid/v1",
        "sops_bundle_path": "~/secrets.sops.json",
        "op_env_path": "~/op-sa.env",
        "op_secret_refs": {
            "GEMINI_API_KEY": synthetic_ref
        },
        "opencli_remote_ssh": "example-user@remote-host",
        "hindsight_url": "http://127.0.0.1:19999"
    });
    std::fs::write(&p_path, serde_json::to_string_pretty(&payload).unwrap()).unwrap();

    let cfg: ProfileConfig = load_profile_from(&p_path);
    assert_eq!(cfg.obsidian_vault_path.as_deref(), Some("/Users/example-user/Vault"));
    assert_eq!(cfg.obsidian_collections, vec!["vault-core", "vault-streams"]);
    assert_eq!(cfg.local_judge_url.as_deref(), Some("http://127.0.0.1:9001/v1"));
    assert_eq!(cfg.local_judge_model.as_deref(), Some("Qwen3-8B"));
    assert_eq!(cfg.planner_url.as_deref(), Some("http://127.0.0.1:9002/v1"));
    assert_eq!(cfg.planner_model.as_deref(), Some("Qwen3-4B"));
    assert_eq!(cfg.magpie_url.as_deref(), Some("https://gateway.example.invalid/v1"));
    assert_eq!(cfg.opencli_remote_ssh.as_deref(), Some("example-user@remote-host"));
    assert_eq!(cfg.hindsight_url.as_deref(), Some("http://127.0.0.1:19999"));

    let parsed = parse_op_secret_ref(cfg.op_secret_refs.get("GEMINI_API_KEY").unwrap()).unwrap();
    assert_eq!(parsed.0, "ExampleVault");
    assert_eq!(parsed.1, "itemExampleId123");
    assert_eq!(parsed.2.as_deref(), Some("credential"));

    // Missing profile returns clean default without error
    let missing = load_profile_from(&tmp.path().join("does-not-exist.json"));
    assert!(missing.obsidian_vault_path.is_none());
    assert!(missing.op_secret_refs.is_empty());
}

#[test]
fn test_cross_platform_binary_resolution_and_windows_obsidian_path_canonicalization() {
    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("bin_a");
    let dir_b = tmp.path().join("bin_b");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();

    #[cfg(windows)]
    let tool_name = "demo_tool.exe";
    #[cfg(not(windows))]
    let tool_name = "demo_tool";

    let expected = dir_b.join(tool_name);
    std::fs::write(&expected, b"#!/bin/sh\n").unwrap();

    let found = resolve_binary_in_dirs("demo_tool", &[dir_a.clone(), dir_b.clone()]);
    assert_eq!(found, Some(expected));
    assert_eq!(resolve_binary_in_dirs("nonexistent_tool_xyz", &[dir_a, dir_b]), None);

    // Cross-platform Windows & Unix Obsidian path normalization
    let win_root = r"C:\Users\example-user\Documents\Obsidian\ExampleVault";
    let win_note = r"c:\Users\example-user\Documents\Obsidian\ExampleVault\20-Areas\Guide.md";
    let unix_root = "/Users/example-user/Documents/Obsidian/ExampleVault";
    let unix_note = "/Users/example-user/Documents/Obsidian/ExampleVault/20-Areas/Guide.md";

    let fam_win = canonicalize_obsidian_source_family(win_note, Some(win_root)).unwrap();
    let fam_unix = canonicalize_obsidian_source_family(unix_note, Some(unix_root)).unwrap();
    assert_eq!(fam_win, "obsidian:20-Areas/Guide.md");
    assert_eq!(fam_win, fam_unix);
}

// === v0.2.1 Contract Tests: SecretStore Serve Auth, GitHub REST Direct, Remote Hub Bridge ===

#[tokio::test]
async fn test_serve_fail_closed_token_resolved_via_secret_store_profile_without_process_env() {
    let tmp = tempfile::tempdir().unwrap();
    let env_path = tmp.path().join("serve.env");
    std::fs::write(&env_path, "WRR_SERVE_TOKEN=secretstore-profile-token-021\n").unwrap();

    let profile = ProfileConfig {
        env_file_path: Some(env_path.to_string_lossy().to_string()),
        ..Default::default()
    };
    let secrets = SecretStore::with_profile_isolated(profile);
    assert_eq!(
        secrets.get("WRR_SERVE_TOKEN").await.as_deref(),
        Some("secretstore-profile-token-021")
    );

    let non_loopback: SocketAddr = "0.0.0.0:18991".parse().unwrap();
    let resolved = resolve_serve_token_and_validate(non_loopback, &secrets)
        .await
        .expect("non-loopback bind should succeed when SecretStore provides WRR_SERVE_TOKEN");
    assert_eq!(resolved.as_deref(), Some("secretstore-profile-token-021"));

    // Empty isolated SecretStore MUST fail closed on non-loopback while allowing loopback
    let empty_secrets = SecretStore::with_profile_isolated(ProfileConfig::default());
    assert!(resolve_serve_token_and_validate(non_loopback, &empty_secrets).await.is_err());
    let loopback: SocketAddr = "127.0.0.1:18991".parse().unwrap();
    assert_eq!(
        resolve_serve_token_and_validate(loopback, &empty_secrets).await.unwrap(),
        None
    );
}

async fn spawn_mock_github_rest_server(expected_token: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        for _ in 0..24 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let tok = expected_token.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let lower = req.to_ascii_lowercase();
                let auth_ok = req.contains(&format!("Bearer {}", tok))
                    || lower.contains(&format!("authorization: bearer {}", tok.to_ascii_lowercase()));
                let ua_ok = lower.contains("user-agent: wrr/0.2.1");

                let (status, content_type, body) = if !auth_ok || !ua_ok {
                    (
                        "401 Unauthorized",
                        "application/json",
                        json!({"message": "Bad credentials or missing User-Agent"}).to_string(),
                    )
                } else if target.starts_with("/user") || target.starts_with("/rate_limit") {
                    (
                        "200 OK",
                        "application/json",
                        json!({"login": "example-user", "resources": {"core": {"limit": 5000, "remaining": 4999}}}).to_string(),
                    )
                } else if target.starts_with("/search/repositories") {
                    (
                        "200 OK",
                        "application/json",
                        json!({
                            "items": [{
                                "full_name": "example-org/wrr-demo",
                                "html_url": "https://github.com/example-org/wrr-demo",
                                "description": "Direct GitHub REST test repository",
                                "stargazers_count": 321,
                                "license": { "spdx_id": "MIT" },
                                "created_at": "2026-01-10T00:00:00Z",
                                "pushed_at": "2026-12-01T00:00:00Z"
                            }]
                        })
                        .to_string(),
                    )
                } else if target.starts_with("/search/code") {
                    (
                        "200 OK",
                        "application/json",
                        json!({
                            "items": [{
                                "name": "router.rs",
                                "path": "src/router.rs",
                                "html_url": "https://github.com/example-org/wrr-demo/blob/main/src/router.rs",
                                "repository": {
                                    "full_name": "example-org/wrr-demo",
                                    "description": "Direct GitHub REST test repository"
                                }
                            }]
                        })
                        .to_string(),
                    )
                } else if target.starts_with("/search/issues") {
                    ("200 OK", "application/json", json!({"items": []}).to_string())
                } else if target == "/repos/example-org/wrr-demo" {
                    (
                        "200 OK",
                        "application/json",
                        json!({
                            "full_name": "example-org/wrr-demo",
                            "html_url": "https://github.com/example-org/wrr-demo",
                            "description": "Direct GitHub REST test repository",
                            "stargazers_count": 321,
                            "default_branch": "main",
                            "created_at": "2026-01-10T00:00:00Z",
                            "pushed_at": "2026-12-01T00:00:00Z"
                        })
                        .to_string(),
                    )
                } else if target == "/repos/example-org/wrr-demo/readme" {
                    (
                        "200 OK",
                        "text/plain",
                        "# WRR Demo\nDirect authenticated GitHub REST README content.\n".to_string(),
                    )
                } else if target.starts_with("/repos/example-org/wrr-demo/contents/src/lib.rs") {
                    ("200 OK", "text/plain", "pub fn router_ready() -> bool { true }\n".to_string())
                } else if target == "/repos/example-org/wrr-demo/issues/42" {
                    (
                        "200 OK",
                        "application/json",
                        json!({
                            "title": "REST mode verification",
                            "state": "open",
                            "body": "Confirmed direct REST works without gh CLI.",
                            "created_at": "2026-12-01T00:00:00Z",
                            "updated_at": "2026-12-05T00:00:00Z"
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", "application/json", json!({"message": "Not Found"}).to_string())
                };

                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    content_type,
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    format!("http://{}", addr)
}

#[tokio::test]
async fn test_github_direct_rest_adapter_and_doctor_without_gh_cli() {
    let mock_token = "mock-github-rest-token-v021";
    let api_base = spawn_mock_github_rest_server(mock_token.to_string()).await;

    let mut map = std::collections::HashMap::new();
    map.insert("GITHUB_TOKEN".to_string(), mock_token.to_string());
    let secrets = SecretStore::from_in_memory(map);

    // Explicitly pass gh_bin = None so ZERO `gh` CLI binary is available
    let adapter = GitHubAdapter::with_api_base(secrets.clone(), &api_base, None);

    // 1. Search repos + code directly via authenticated REST
    let items = adapter.search("wrr-demo", 4).await.unwrap();
    assert!(items.len() >= 2, "expected repo + code matches, got {}", items.len());
    assert_eq!(items[0].locator, "https://github.com/example-org/wrr-demo");
    assert_eq!(items[0].source_family, "github.com/example-org/wrr-demo");
    assert_eq!(items[0].metadata["provider"], json!("github_rest"));
    assert!(items.iter().any(|it| it.metadata["kind"] == json!("code")));

    // 2. Direct `wrr open` on repo README, blob, and issue via REST without `gh` CLI
    let readme = adapter
        .open("https://github.com/example-org/wrr-demo", Some((1, 10)))
        .await
        .unwrap();
    assert_eq!(readme.title, "example-org/wrr-demo README");
    assert!(readme.content.contains("Direct authenticated GitHub REST README"));
    assert_eq!(readme.metadata["provider"], json!("github_rest"));

    let blob = adapter
        .open("https://github.com/example-org/wrr-demo/blob/main/src/lib.rs", None)
        .await
        .unwrap();
    assert!(blob.content.contains("router_ready"));

    let issue = adapter
        .open("https://github.com/example-org/wrr-demo/issues/42", None)
        .await
        .unwrap();
    assert_eq!(issue.title, "REST mode verification");
    assert!(issue.content.contains("Confirmed direct REST works without gh CLI"));

    // 3. `wrr doctor --live` reports github ok (`rest_auth_ok=true`) without `gh` CLI
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let health = probe_github_with_base(true, &secrets, &client, &api_base, None).await;
    assert_eq!(health.status, HealthStatus::Ok);
    assert!(
        health.detail.contains("rest_auth_ok=true"),
        "expected rest_auth_ok=true in detail, got: {}",
        health.detail
    );

    // 4. Without token or `gh` CLI => MissingConfig
    let empty_secrets = SecretStore::from_in_memory(std::collections::HashMap::new());
    let missing = probe_github_with_base(true, &empty_secrets, &client, &api_base, None).await;
    assert_eq!(missing.status, HealthStatus::MissingConfig);
}

#[test]
fn test_profile_remote_serve_urls_merging_and_ordering() {
    let tmp = tempfile::tempdir().unwrap();
    let p_path = tmp.path().join("profile.json");
    let payload = json!({
        "remote_serve_url": "http://127.0.0.1:18991/",
        "remote_serve_urls": [
            "http://127.0.0.1:18991",
            "http://127.0.0.1:18992/",
            "http://localhost:18993"
        ]
    });
    std::fs::write(&p_path, serde_json::to_string_pretty(&payload).unwrap()).unwrap();

    let cfg = load_profile_from(&p_path);
    let merged = resolved_remote_serve_urls_from(&cfg);
    assert_eq!(
        merged,
        vec![
            "http://127.0.0.1:18991".to_string(),
            "http://127.0.0.1:18992".to_string(),
            "http://localhost:18993".to_string(),
        ]
    );
}

#[tokio::test]
async fn test_remote_hub_bridge_loopback_query_obsidian_fallback_and_closed_port_degradation() {
    // Prepare a synthetic Obsidian vault served by a real loopback `wrr serve` hub
    let hub_vault = tempfile::tempdir().unwrap();
    let note_dir = hub_vault.path().join("20-Areas/Architecture");
    std::fs::create_dir_all(&note_dir).unwrap();
    let note_path = note_dir.join("WRR_Hub_Note.md");
    std::fs::write(
        &note_path,
        "---\ntitle: WRR Remote Hub Architecture\nstatus: evergreen\ncreated: 2026-12-08\n---\n# WRR Remote Hub Architecture\nTransparent cross-device remote hub fallback preserves canonical source family.\n",
    )
    .unwrap();

    let hub_token = "loopback-hub-bearer-token-021";
    let hub_secrets = SecretStore::from_in_memory(std::collections::HashMap::new());
    let hub_obs = ObsidianQmdAdapter::with_vault_root_and_remote(
        Some(hub_vault.path().to_path_buf()),
        RemoteHubClient::disabled(hub_secrets.clone()),
    );
    let hub_sources = SourceRegistry::with_custom_obsidian(
        hub_secrets.clone(),
        std::collections::HashMap::new(),
        RemoteHubClient::disabled(hub_secrets.clone()),
        hub_obs,
    );
    let hub_engine = ResearchEngine::with_components(JudgeMode::Heuristic, hub_secrets, hub_sources);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = listener.local_addr().unwrap();
    let hub_url = format!("http://{}", hub_addr);
    let state = Arc::new(ServeState::with_engine(hub_engine, Some(hub_token.to_string())));
    let server = tokio::spawn(async move {
        let _ = serve_listener(listener, state).await;
    });

    // Reserve and drop a loopback listener to obtain a guaranteed closed port
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let closed_url = format!("http://{}", closed_addr);

    let mut client_secret_map = std::collections::HashMap::new();
    client_secret_map.insert("WRR_SERVE_TOKEN".to_string(), hub_token.to_string());
    let client_secrets = SecretStore::from_in_memory(client_secret_map);

    // Ordered failover list: closed port first, healthy hub second!
    let failover_hub = RemoteHubClient::with_urls(
        vec![closed_url.clone(), hub_url.clone()],
        client_secrets.clone(),
    );

    // (a) Explicit remote query forwarding (`POST /v1/query` with sources=["obsidian_qmd"])
    let remote_resp = failover_hub
        .query(&RemoteQueryRequest {
            question: "WRR Remote Hub Architecture".to_string(),
            context: None,
            session_id: None,
            steering: None,
            judge: Some("heuristic".to_string()),
            mode: Some("fast".to_string()),
            sources: Some(vec!["obsidian_qmd".to_string()]),
            max_hops: Some(1),
        })
        .await
        .unwrap();
    assert!(
        !remote_resp.citations.is_empty(),
        "expected citations from remote hub query"
    );
    assert_eq!(
        remote_resp.citations[0].source_family,
        "obsidian:20-Areas/Architecture/WRR_Hub_Note.md"
    );

    // (b) Transparent `obsidian_qmd` fallback when local vault is unset (`None`)
    let client_obs = ObsidianQmdAdapter::with_vault_root_and_remote(None, failover_hub.clone());
    let fallback_items = client_obs
        .search("WRR Remote Hub Architecture", 4)
        .await
        .unwrap();
    assert!(!fallback_items.is_empty());
    assert_eq!(fallback_items[0].source, "obsidian_qmd");
    assert_eq!(
        fallback_items[0].source_family,
        "obsidian:20-Areas/Architecture/WRR_Hub_Note.md"
    );
    assert_eq!(fallback_items[0].metadata["via_remote_hub"], json!(true));

    // Transparent `POST /v1/open` for Obsidian `.md` relative locator via remote hub
    let opened = client_obs
        .open("20-Areas/Architecture/WRR_Hub_Note.md", Some((1, 20)))
        .await
        .unwrap();
    assert_eq!(opened.title, "WRR Remote Hub Architecture");
    assert!(opened
        .content
        .contains("Transparent cross-device remote hub fallback"));
    assert_eq!(opened.metadata["via_remote_hub"], json!(true));

    // Verify end-to-end CLI `wrr query --remote <url>` & `wrr open --remote <url>` using profile `.env` (no process WRR_SERVE_TOKEN!)
    let cli_tmp = tempfile::tempdir().unwrap();
    let cli_env_file = cli_tmp.path().join("client.env");
    std::fs::write(&cli_env_file, format!("WRR_SERVE_TOKEN={}\n", hub_token)).unwrap();
    let cli_profile = cli_tmp.path().join("profile.json");
    std::fs::write(
        &cli_profile,
        serde_json::to_string_pretty(&json!({
            "env_file_path": cli_env_file.to_string_lossy(),
            "remote_serve_urls": [closed_url, hub_url]
        }))
        .unwrap(),
    )
    .unwrap();

    let cli_query = tokio::process::Command::new(env!("CARGO_BIN_EXE_wrr"))
        .env_remove("WRR_SERVE_TOKEN")
        .env_remove("WRR_REMOTE_URL")
        .env_remove("WRR_REMOTE_SERVE_URLS")
        .env("WRR_PROFILE_PATH", &cli_profile)
        .env("WRR_CACHE_DIR", cli_tmp.path())
        .args([
            "query",
            "WRR Remote Hub Architecture",
            "--remote",
            "--sources",
            "obsidian_qmd",
            "--mode",
            "fast",
            "--judge",
            "heuristic",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        cli_query.status.success(),
        "wrr query --remote failed: {}",
        String::from_utf8_lossy(&cli_query.stderr)
    );
    let cli_q_json: serde_json::Value = serde_json::from_slice(&cli_query.stdout).unwrap();
    assert_eq!(
        cli_q_json["citations"][0]["source_family"],
        json!("obsidian:20-Areas/Architecture/WRR_Hub_Note.md")
    );

    let cli_open = tokio::process::Command::new(env!("CARGO_BIN_EXE_wrr"))
        .env_remove("WRR_SERVE_TOKEN")
        .env("WRR_PROFILE_PATH", &cli_profile)
        .args([
            "open",
            "20-Areas/Architecture/WRR_Hub_Note.md",
            "--remote",
            &hub_url,
            "--lines",
            "1:20",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        cli_open.status.success(),
        "wrr open --remote <url> failed: {}",
        String::from_utf8_lossy(&cli_open.stderr)
    );
    let cli_o_json: serde_json::Value = serde_json::from_slice(&cli_open.stdout).unwrap();
    assert_eq!(cli_o_json["title"], json!("WRR Remote Hub Architecture"));

    // (c) Fast clean fallback when `remote_serve_urls` points ONLY to a closed/unreachable port
    let offline_hub = RemoteHubClient::with_urls(vec![closed_url], client_secrets.clone());
    let t0 = std::time::Instant::now();
    let offline_obs = ObsidianQmdAdapter::with_vault_root_and_remote(None, offline_hub.clone());
    assert!(offline_obs.search("WRR", 4).await.is_err());
    let offline_elapsed_ms = t0.elapsed().as_millis();
    assert!(
        offline_elapsed_ms < 2500,
        "closed port fallback should fail fast (<2500ms), took {}ms",
        offline_elapsed_ms
    );

    // Full ResearchEngine query with offline remote hub completes cleanly without crashing or hanging
    let offline_sources = SourceRegistry::with_custom_obsidian(
        client_secrets.clone(),
        std::collections::HashMap::new(),
        offline_hub.clone(),
        ObsidianQmdAdapter::with_vault_root_and_remote(None, offline_hub.clone()),
    );
    let offline_engine = ResearchEngine::with_components(
        JudgeMode::Heuristic,
        client_secrets.clone(),
        offline_sources,
    );
    let offline_resp = offline_engine
        .run_query(QueryOptions {
            question: "offline laptop fallback check".to_string(),
            context: None,
            session_id: None,
            steering: None,
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["obsidian_qmd".to_string()]),
            max_hops: 1,
        })
        .await
        .unwrap();
    assert_eq!(offline_resp.hops_executed, 1);

    // Doctor probe against reachable vs offline hub without mutating global env vars
    let doc_ok = probe_obsidian_qmd_with_local(true, None, None, &failover_hub).await;
    let doc_offline = probe_obsidian_qmd_with_local(true, None, None, &offline_hub).await;
    assert_eq!(doc_ok.status, HealthStatus::Ok);
    assert!(doc_ok.detail.contains("mode=remote_hub"));
    assert_eq!(doc_offline.status, HealthStatus::UpstreamError);
    assert!(doc_offline.detail.contains("mode=remote_hub"));

    // Verify LinearAdapter remote-only fallback path & probe_linear signature
    let offline_linear = LinearAdapter::with_remote_only(client_secrets.clone(), offline_hub.clone());
    assert!(offline_linear.search("ENG-123", 2).await.is_err());
    let _ = probe_linear(false, &client_secrets, &reqwest::Client::new(), &failover_hub).await;

    server.abort();
}

#[tokio::test]
async fn test_linear_remote_hub_fallback_preserves_canonical_source_family() {
    let token = "linear-hub-token-021";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hub_url = format!("http://{}", addr);

    let mock_query_resp = json!({
        "session_id": "lin_remote_1",
        "question": "ENG-404",
        "judge_mode": "heuristic",
        "delivery_mode": "fast",
        "hops_executed": 1,
        "max_hops": 1,
        "summary": "Linear issue summary",
        "judgment": {
            "backend_used": "heuristic",
            "planner_used": "heuristic",
            "screening": "local-only",
            "answerable": 0.9,
            "sufficient": true,
            "sufficiency": 0.9,
            "dropped_injection_ids": [],
            "independent_primary_families": 1,
            "scout_lead_count": 0,
            "early_stop_reason": null,
            "rationale": "ok"
        },
        "citations": [{
            "index": 1,
            "id": "ev_lin_404",
            "locator": "https://linear.app/example-org/issue/ENG-404/remote-bridge",
            "title": "ENG-404: Remote Hub Bridge [In Progress]",
            "source": "linear",
            "source_family": "linear:ENG-404",
            "tier": "primary",
            "read_depth": "partial_window",
            "published_at": "2026-12-01",
            "updated_at": "2026-12-08",
            "observed_at": "2026-12-08T00:00:00Z",
            "verbatim_quote": "[ENG-404] Remote Hub Bridge | State: In Progress"
        }],
        "evidence": [],
        "open_gaps": [],
        "counter_evidence_checked": false,
        "hop_trace": [],
        "ledger_path": ""
    })
    .to_string();

    let server = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let qbody = mock_query_resp.clone();
            let tok = token.to_string();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let auth_ok = req.contains(&format!("Bearer {}", tok));
                let (status, body) = if !auth_ok {
                    ("401 Unauthorized", json!({"error": "unauthorized"}).to_string())
                } else if target == "/v1/health" {
                    ("200 OK", json!({"status": "ok", "version": "0.2.1"}).to_string())
                } else if target == "/v1/query" {
                    ("200 OK", qbody)
                } else {
                    ("404 Not Found", json!({"error": "not found"}).to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut map = std::collections::HashMap::new();
    map.insert("WRR_SERVE_TOKEN".to_string(), token.to_string());
    let secrets = SecretStore::from_in_memory(map);
    let hub = RemoteHubClient::with_urls(vec![hub_url], secrets.clone());
    let linear = LinearAdapter::with_remote_only(secrets, hub);

    let items = linear.search("ENG-404", 3).await.unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].source, "linear");
    assert_eq!(items[0].source_family, "linear:ENG-404");
    assert_eq!(items[0].metadata["via_remote_hub"], json!(true));

    server.abort();
}
