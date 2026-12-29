use serde_json::json;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wrr::decision::google_decision::{
    build_decisions_request, parse_decisions_response, GoogleDecision1Judge, GoogleNoulQuestion,
};
use wrr::decision::heuristic_judge::HeuristicJudge;
use wrr::decision::jev_judge::JevJudge;
use wrr::decision::local_judge::LocalOpenAiJudge;
use wrr::decision::{
    enforce_exa_primary_priority, DecisionJudge, DecisionRouter, HopDecisionState, JudgeMode,
    QueryPlanner, SourceDescriptor,
};
use wrr::doctor::{
    probe_bocha_with_base, probe_brave_with_base, probe_deepseek_with_models_url,
    probe_exa_with_base, probe_github_with_base, probe_grok_with_config, probe_linear,
    probe_obsidian_qmd_with_local, probe_tavily_with_base,
};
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
use wrr::sources::composio::{
    extract_tool_version, inspect_composio_execute_response, ComposioClient, ComposioKaggleAdapter,
    ComposioRedditAdapter, ComposioRetryKind, ComposioTwitterAdapter, ComposioYouSearchAdapter,
    ComposioYouTubeAdapter,
};
use wrr::sources::exa::ExaDirectAdapter;
use wrr::sources::github::{parse_raw_github_locator, GitHubAdapter, RawGitHubLocator};
use wrr::sources::linear::LinearAdapter;
use wrr::sources::mcporter::{validate_mcporter_response, TikHubAdapter};
use wrr::sources::model_search::{
    build_scout_lead_item, extract_markdown_and_bare_links, parse_opencli_grok_status,
    DeepSeekScout, GrokConfig, GrokScout, GROK_RELAY_TIMEOUT_SECS,
};
use wrr::sources::obsidian_qmd::{build_relaxed_qmd_queries, extract_wikilinks, parse_yaml_frontmatter, ObsidianQmdAdapter};
use wrr::sources::opencli::{
    build_agent_reach_search_args, extract_cli_error_detail, is_login_or_bridge_error,
    parse_first_json_value,
};
use wrr::sources::optional_local::SagAdapter;
use wrr::sources::packages::PackagesAdapter;
use wrr::sources::web_apis::{BochaAdapter, BraveAdapter, TavilyAdapter};
use wrr::sources::{SourceAdapter, SourceRegistry};
use wrr::telemetry::{
    classify_error, read_operations_from, record_operation_to, sanitize_feedback_text,
    OperationEvent,
};
use wrr::types::{
    canonicalize_locator, canonicalize_obsidian_source_family, derive_source_family,
    extract_linear_issue_key, normalize_partial_timestamp, DeliveryMode, EvidenceGap, EvidenceItem,
    EvidenceTier, FaultClass, HealthStatus, HopTrace, HostCheckpoint, QueryResponse, ReadDepth,
    VaultStatus, VaultZone,
};
use wrr::verify::{
    build_staged_scout_event, build_verified_citations, corroborating_primary_families,
    evaluate_checkpoints, evaluate_checkpoints_for_hop, is_comparative_or_open_query,
    is_structured_vertical_locator, resolve_final_sufficiency,
    should_trigger_marginal_gain_breaker, QueryOptions, ResearchEngine,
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
    let pc = evaluate_checkpoints("Why did X get removed?", None, 3, 4, &["ev_primary_1".into(), "ev_primary_2".into()], None);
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
    assert_eq!(build_relaxed_qmd_queries("请解释 Rust v3 依赖管理的性能问题"), vec!["rust".to_string(), "v3".to_string()]);
    assert_eq!(build_relaxed_qmd_queries("依赖管理性能问题"), vec!["依赖管理".to_string(), "赖管理性".to_string()]);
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

    // Run an offline heuristic staged query with isolated cache_dir (0 network, 0 global cache writes)
    let tmp = tempfile::tempdir().unwrap();
    let engine = ResearchEngine::new(JudgeMode::Heuristic).with_cache_dir(tmp.path());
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
                ..Default::default()
            },
            Some(&mut |ev| events.push(ev)),
        )
        .await
        .unwrap();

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

    // 2. Real loopback TCP server with Bearer auth enabled and isolated cache_dir
    let tmp = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(ServeState::with_engine(
        ResearchEngine::new_local_only(JudgeMode::Auto).with_cache_dir(tmp.path()),
        Some("unit-test-bearer-secret".to_string()),
    ));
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
    for (token, hop, expected) in [
        ("wrong", "2", 401),
        ("unit-test-bearer-secret", "0", 200),
        ("unit-test-bearer-secret", "1", 200),
        ("unit-test-bearer-secret", "2", 508),
        ("unit-test-bearer-secret", "999", 508),
        ("unit-test-bearer-secret", "-1", 400),
        ("unit-test-bearer-secret", "abc", 400),
    ] {
        let request = format!("GET /v1/health HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nX-WRR-Hop: {hop}\r\n\r\n");
        assert_eq!(send_raw_http(addr, &request).await.0, expected);
    }

    // Valid Bearer token => 200 OK on /v1/health with current package version
    let (st_ok, body_ok) = send_raw_http(
        addr,
        "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer unit-test-bearer-secret\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st_ok, 200);
    let health_json: serde_json::Value = serde_json::from_str(&body_ok).unwrap();
    assert_eq!(health_json["status"], json!("ok"));
    assert_eq!(health_json["version"], json!(env!("CARGO_PKG_VERSION")));

    // POST /v1/open on a temporary local .md file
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
    let engine = ResearchEngine::new(JudgeMode::Heuristic).with_cache_dir(tmp.path());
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
            ..Default::default()
        })
        .await
        .unwrap();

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
                let ua_ok = lower.contains(&format!("user-agent: wrr/{}", env!("CARGO_PKG_VERSION")));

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
    let hub_cache = tempfile::tempdir().unwrap();
    let hub_engine = ResearchEngine::with_components(JudgeMode::Heuristic, hub_secrets, hub_sources)
        .with_cache_dir(hub_cache.path());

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
            allow_paid_monid: None,
            max_monid_usd: None,
            max_cost_usd: None,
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
        .env("WRR_CACHE_DIR", cli_tmp.path())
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
    let offline_cache = tempfile::tempdir().unwrap();
    let offline_engine = ResearchEngine::with_components(
        JudgeMode::Heuristic,
        client_secrets.clone(),
        offline_sources,
    )
    .with_cache_dir(offline_cache.path());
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
            ..Default::default()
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
                    ("200 OK", json!({"status": "ok", "version": "0.2.2"}).to_string())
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


// === v0.2.2 Contract Tests: Web APIs, DeepSeek Native, Grok 3-Tier, P2 Hotfixes ===

#[tokio::test]
async fn test_v022_web_apis_tavily_brave_bocha_parsing_and_doctor_status() {
    // 1. Mock HTTP server validating Tavily POST /search, Brave GET /res/v1/web/search, Bocha POST /v1/web-search
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{}", addr);

    let server = tokio::spawn(async move {
        for _ in 0..16 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("/");
                let lower = req.to_ascii_lowercase();

                let (status, body) = if method == "POST" && target == "/search" {
                    if !req.contains("Bearer mock-tavily-key") {
                        ("401 Unauthorized", json!({"error": "bad key"}).to_string())
                    } else {
                        (
                            "200 OK",
                            json!({
                                "results": [
                                    {
                                        "title": "Rust Async Book",
                                        "url": "https://rust-lang.github.io/async-book/",
                                        "content": "Asynchronous programming in Rust using tokio and futures.",
                                        "published_date": "2026-05-10",
                                        "score": 0.91
                                    },
                                    {
                                        "title": "Undated Reference",
                                        "url": "https://docs.rs/futures/latest/futures/",
                                        "content": "Futures crate docs",
                                        "published_date": "unknown",
                                        "score": 0.72
                                    }
                                ]
                            })
                            .to_string(),
                        )
                    }
                } else if method == "GET" && target.starts_with("/res/v1/web/search") {
                    if !lower.contains("x-subscription-token: mock-brave-key")
                        || !lower.contains("accept: application/json")
                    {
                        ("401 Unauthorized", json!({"error": "bad token"}).to_string())
                    } else {
                        (
                            "200 OK",
                            json!({
                                "web": {
                                    "results": [
                                        {
                                            "title": "Tokio Official Site",
                                            "url": "https://tokio.rs/",
                                            "description": "An asynchronous Rust runtime for reliable network applications.",
                                            "page_age": "2026-09-01T12:00:00Z"
                                        },
                                        {
                                            "title": "Relative Age Page",
                                            "url": "https://crates.io/crates/tokio",
                                            "description": "Tokio crate page",
                                            "page_age": "3 days ago"
                                        }
                                    ]
                                }
                            })
                            .to_string(),
                        )
                    }
                } else if method == "POST" && target == "/v1/web-search" {
                    if !req.contains("Bearer mock-bocha-key") {
                        ("401 Unauthorized", json!({"error": "bad key"}).to_string())
                    } else {
                        (
                            "200 OK",
                            json!({
                                "data": {
                                    "webPages": {
                                        "value": [
                                            {
                                                "name": "Rust 异步运行时详解",
                                                "url": "https://example.org/rust-async-zh",
                                                "summary": "深入解析 Tokio 工作窃取调度器设计与性能对比。",
                                                "datePublished": "2026-10-15T08:00:00Z"
                                            }
                                        ]
                                    }
                                }
                            })
                            .to_string(),
                        )
                    }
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

    let empty_secrets = SecretStore::from_in_memory(std::collections::HashMap::new());
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Unconfigured status contract:
    // - tavily & brave => MissingConfig
    // - bocha => OptionalUnconfigured (NEVER MissingConfig!)
    assert_eq!(
        probe_tavily_with_base(true, &empty_secrets, &client, &base)
            .await
            .status,
        HealthStatus::MissingConfig
    );
    assert_eq!(
        probe_brave_with_base(true, &empty_secrets, &client, &base)
            .await
            .status,
        HealthStatus::MissingConfig
    );
    assert_eq!(
        probe_bocha_with_base(true, &empty_secrets, &client, &base)
            .await
            .status,
        HealthStatus::OptionalUnconfigured
    );

    // Configured keys (including BRAVE_SEARCH_API_KEY fallback)
    let mut secret_map = std::collections::HashMap::new();
    secret_map.insert("TAVILY_API_KEY".to_string(), "mock-tavily-key".to_string());
    secret_map.insert(
        "BRAVE_SEARCH_API_KEY".to_string(),
        "mock-brave-key".to_string(),
    );
    secret_map.insert("BOCHA_API_KEY".to_string(), "mock-bocha-key".to_string());
    let secrets = SecretStore::from_in_memory(secret_map);

    let tavily = TavilyAdapter::with_api_base(secrets.clone(), &base);
    let t_items = tavily.search("rust async", 4).await.unwrap();
    assert_eq!(t_items.len(), 2);
    assert_eq!(t_items[0].tier, EvidenceTier::Primary);
    assert_eq!(t_items[0].source, "tavily");
    assert_eq!(t_items[0].published_at.as_deref(), Some("2026-05-10"));
    assert!(t_items[1].published_at.is_none(), "never fabricate published_at");
    assert!((t_items[0].relevance_score - 0.91).abs() < 1e-6);

    let brave = BraveAdapter::with_api_base(secrets.clone(), &base);
    let b_items = brave.search("tokio runtime", 4).await.unwrap();
    assert_eq!(b_items.len(), 2);
    assert_eq!(b_items[0].tier, EvidenceTier::Primary);
    assert_eq!(b_items[0].source, "brave");
    assert_eq!(
        b_items[0].published_at.as_deref(),
        Some("2026-09-01T12:00:00Z")
    );
    assert!(
        b_items[1].published_at.is_none(),
        "relative age must not fabricate published_at"
    );

    let bocha = BochaAdapter::with_api_base(secrets.clone(), &base);
    let c_items = bocha.search("Rust 异步", 4).await.unwrap();
    assert_eq!(c_items.len(), 1);
    assert_eq!(c_items[0].tier, EvidenceTier::Primary);
    assert_eq!(c_items[0].source, "bocha");
    assert_eq!(
        c_items[0].published_at.as_deref(),
        Some("2026-10-15T08:00:00Z")
    );

    // Live doctor probes all report Ok when keys are valid
    assert_eq!(
        probe_tavily_with_base(true, &secrets, &client, &base)
            .await
            .status,
        HealthStatus::Ok
    );
    assert_eq!(
        probe_brave_with_base(true, &secrets, &client, &base)
            .await
            .status,
        HealthStatus::Ok
    );
    assert_eq!(
        probe_bocha_with_base(true, &secrets, &client, &base)
            .await
            .status,
        HealthStatus::Ok
    );

    // Heuristic routing selects tavily/brave/bocha ONLY when healthy
    let h = HeuristicJudge::new();
    let avail_ok = vec![
        SourceDescriptor { id: "tavily".into(), display_name: "Tavily".into(), dialect_hint: "".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "brave".into(), display_name: "Brave".into(), dialect_hint: "".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "bocha".into(), display_name: "Bocha".into(), dialect_hint: "".into(), is_scout: false, health: HealthStatus::OptionalUnconfigured },
    ];
    let sel = h.select_sources("latest rust web frameworks", None, &avail_ok).await.unwrap();
    assert!(sel.selected_sources.contains(&"tavily".to_string()));
    assert!(sel.selected_sources.contains(&"brave".to_string()));
    assert!(!sel.selected_sources.contains(&"bocha".to_string()));

    let avail_with_bocha = vec![
        SourceDescriptor { id: "bocha".into(), display_name: "Bocha".into(), dialect_hint: "".into(), is_scout: false, health: HealthStatus::Ok },
    ];
    let sel2 = h.select_sources("latest rust web frameworks", None, &avail_with_bocha).await.unwrap();
    assert!(sel2.selected_sources.contains(&"bocha".to_string()));

    server.abort();
}

#[tokio::test]
async fn test_v022_deepseek_native_web_search_extraction_and_scout_zero_votes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{}", addr);

    let server = tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("/");
                let lower = req.to_ascii_lowercase();

                let (status, body) = if target == "/anthropic/v1/messages" {
                    let has_key = lower.contains("x-api-key: mock-deepseek-key");
                    let has_ver = lower.contains("anthropic-version: 2023-06-01");
                    let has_tool = req.contains("deepseek_web_search");
                    if !has_key || !has_ver || !has_tool {
                        ("400 Bad Request", json!({"error": "missing headers/tool"}).to_string())
                    } else {
                        (
                            "200 OK",
                            json!({
                                "id": "msg_ds_1",
                                "type": "message",
                                "content": [
                                    {
                                        "type": "web_search_tool_result",
                                        "content": [
                                            {
                                                "type": "web_search_result",
                                                "url": "https://blog.rust-lang.org/2026/release/",
                                                "title": "Rust Official Release Blog",
                                                "encrypted_content": "SUPER_OPAQUE_ENCRYPTED_BLOB_DO_NOT_STORE"
                                            },
                                            {
                                                "type": "web_search_result",
                                                "url": "https://github.com/rust-lang/rust",
                                                "title": "Rust Compiler Repository",
                                                "encrypted_content": "ANOTHER_ENCRYPTED_BLOB"
                                            }
                                        ]
                                    },
                                    {
                                        "type": "text",
                                        "text": "Rust released key updates per https://blog.rust-lang.org/2026/release/?utm_source=deepseek and docs at https://doc.rust-lang.org/stable/."
                                    }
                                ]
                            })
                            .to_string(),
                        )
                    }
                } else if target == "/models" {
                    (
                        "200 OK",
                        json!({"data": [{"id": "deepseek-chat"}, {"id": "deepseek-reasoner"}]})
                            .to_string(),
                    )
                } else if target == "/custom/anthropic/v1/messages" {
                    ("404 Not Found", json!({"error": "not found"}).to_string())
                } else if target == "/custom/v1/chat/completions" {
                    (
                        "200 OK",
                        json!({
                            "choices": [{"message": {"content": "Fallback custom chat completion hint."}}]
                        })
                        .to_string(),
                    )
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

    let mut secret_map = std::collections::HashMap::new();
    secret_map.insert("DEEPSEEK_API_KEY".to_string(), "mock-deepseek-key".to_string());
    let secrets = SecretStore::from_in_memory(secret_map);

    let ds = DeepSeekScout::with_endpoints(
        secrets.clone(),
        format!("{}/anthropic/v1/messages", base),
        None,
    );
    let mut items = ds.search("Rust release notes", 5).await.unwrap();
    // 2 web_search_result entries + 1 canonically distinct inline URL (UTM duplicate skipped!)
    assert_eq!(items.len(), 3);
    for it in &items {
        assert_eq!(it.tier, EvidenceTier::ScoutLead);
        assert_eq!(it.source, "model_search:deepseek");
        assert!(!it.snippet.contains("SUPER_OPAQUE_ENCRYPTED_BLOB"));
        assert!(!it.metadata.to_string().contains("SUPER_OPAQUE_ENCRYPTED_BLOB"));
        assert!(it.snippet.contains("Rust released key updates"));
    }
    assert!(items.iter().any(|it| it.locator == "https://blog.rust-lang.org/2026/release/"));
    assert!(items.iter().any(|it| it.locator == "https://github.com/rust-lang/rust"));
    assert!(items.iter().any(|it| it.locator == "https://doc.rust-lang.org/stable/"));

    // STRICT 0-vote ScoutLead echo-chamber invariant
    assert_eq!(corroborating_primary_families(&items), 0);
    assert!(build_verified_citations(&mut items, 10).is_empty());

    // doctor --live returns HealthStatus::Ok (NOT Degraded!)
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let health = probe_deepseek_with_models_url(
        true,
        &secrets,
        &client,
        &format!("{}/models", base),
        &format!("{}/anthropic/v1/messages", base),
    )
    .await;
    assert_eq!(health.status, HealthStatus::Ok);
    assert!(health.detail.contains("deepseek_web_search"));

    // Custom non-official base URL HTTP 404 falls back cleanly to /v1/chat/completions
    let custom_ds = DeepSeekScout::with_endpoints(
        secrets,
        format!("{}/custom/anthropic/v1/messages", base),
        Some(format!("{}/custom/v1/chat/completions", base)),
    );
    let fb_items = custom_ds.search("fallback test", 3).await.unwrap();
    assert_eq!(fb_items.len(), 1);
    assert_eq!(fb_items[0].tier, EvidenceTier::ScoutLead);
    assert!(fb_items[0].snippet.contains("Fallback custom chat completion"));

    server.abort();
}

#[tokio::test]
async fn test_v022_grok_3tier_relay_parsing_failover_opencli_status_and_doctor() {
    // 1. ProfileConfig defaults check
    let def = ProfileConfig::default();
    assert!(!def.grok_prefer_opencli);
    assert!(def.grok_allow_opencli_fallback);
    assert!(def.grok_relay_urls.is_empty());

    // 2. opencli grok status JSON parser
    assert!(parse_opencli_grok_status(r#"{"Status": "Connected", "Login": "Yes"}"#));
    assert!(parse_opencli_grok_status(
        "{\"ok\":true,\"data\":{\"Status\":\"Connected\",\"Login\":\"Yes\"}}\nUpdate available\n"
    ));
    assert!(!parse_opencli_grok_status(r#"{"Status": "Disconnected", "Login": "Yes"}"#));
    assert!(!parse_opencli_grok_status(r#"{"Status": "Connected", "Login": "No"}"#));

    // 3. Markdown + reasoning_content + content link extraction & canonical dedup
    let relay_body = json!({
        "choices": [{
            "message": {
                "reasoning_content": "Searching sources:\n- [🔗 \"Tokio Runtime Docs\" docs.rs](https://docs.rs/tokio/latest/tokio/)\n- [🔗 \"Rust Async Release\" blog.rust-lang.org](https://blog.rust-lang.org/2026/async/)",
                "content": "Tokio is the leading async runtime [[1]](https://docs.rs/tokio/latest/tokio/?utm_source=grok) and see also https://github.com/tokio-rs/tokio."
            }
        }]
    });
    let links = extract_markdown_and_bare_links(&format!(
        "{}\n{}",
        relay_body["choices"][0]["message"]["reasoning_content"].as_str().unwrap(),
        relay_body["choices"][0]["message"]["content"].as_str().unwrap()
    ));
    assert_eq!(links.len(), 3);
    assert_eq!(links[0].0.as_deref(), Some("Tokio Runtime Docs"));
    assert_eq!(links[0].1, "https://docs.rs/tokio/latest/tokio/");
    assert_eq!(links[1].0.as_deref(), Some("Rust Async Release"));
    assert_eq!(links[2].1, "https://github.com/tokio-rs/tokio");

    let mut parsed_items = GrokScout::parse_relay_response("tokio async", "grok-4.2", &relay_body, 5);
    assert_eq!(parsed_items.len(), 3);
    assert!(parsed_items.iter().all(|i| i.tier == EvidenceTier::ScoutLead));
    assert!(parsed_items[0].title.contains("Tokio Runtime Docs"));
    assert!(parsed_items[0].snippet.contains("leading async runtime"));
    assert_eq!(corroborating_primary_families(&parsed_items), 0);
    assert!(build_verified_citations(&mut parsed_items, 10).is_empty());

    // 4. Relay failover HTTP mock: relay #1 returns 502, relay #2 returns 200 (and verifies no low max_tokens!)
    let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = listener1.local_addr().unwrap();
    let relay1 = format!("http://{}/v1", addr1);
    let srv1 = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener1.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"error":"upstream 502"}"#;
                let resp = format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let relay2 = format!("http://{}/v1", addr2);
    let relay_body_clone = relay_body.clone();
    let srv2 = tokio::spawn(async move {
        for _ in 0..6 {
            let Ok((mut stream, _)) = listener2.accept().await else {
                break;
            };
            let rb = relay_body_clone.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("/");
                let (status, body) = if target == "/v1/models" {
                    (
                        "200 OK",
                        json!({"data": [{"id": "grok-4.2"}, {"id": "grok-3"}]}).to_string(),
                    )
                } else if target == "/v1/chat/completions" {
                    // Must NOT send a low max_tokens like 400
                    assert!(!req.contains("\"max_tokens\":400"));
                    ("200 OK", rb.to_string())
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

    let mut secret_map = std::collections::HashMap::new();
    secret_map.insert("GROK_RELAY_API_KEY".to_string(), "mock-relay-key".to_string());
    let secrets = SecretStore::from_in_memory(secret_map);
    let scout = GrokScout::with_config(
        secrets.clone(),
        GrokConfig {
            xai_responses_url: "http://127.0.0.1:1/unused".to_string(),
            relay_urls: vec![relay1.clone(), relay2.clone()],
            relay_model: "grok-4.2".to_string(),
            prefer_opencli: false,
            allow_opencli_fallback: false,
            opencli_bin: None,
        },
    );
    let res = scout.search("tokio async runtime", 5).await.unwrap();
    assert_eq!(res.len(), 3);
    assert!(res.iter().all(|i| i.tier == EvidenceTier::ScoutLead));

    // doctor --live for Grok reports Ok when relay /models lists grok*
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let doc_ok = probe_grok_with_config(
        true,
        &secrets,
        &client,
        "http://127.0.0.1:1/models",
        &[relay1, relay2],
        "grok-4.2",
        false,
        false,
        None,
    )
    .await;
    assert_eq!(doc_ok.status, HealthStatus::Ok);
    assert!(doc_ok.detail.contains("active_relays=1/2"));
    assert!(doc_ok.models.contains(&"grok-4.2".to_string()));

    // MissingConfig when none of the 3 tiers is configured/available
    let empty_secrets = SecretStore::from_in_memory(std::collections::HashMap::new());
    let doc_missing = probe_grok_with_config(
        true,
        &empty_secrets,
        &client,
        "http://127.0.0.1:1/models",
        &[],
        "grok-4.2",
        false,
        false,
        None,
    )
    .await;
    assert_eq!(doc_missing.status, HealthStatus::MissingConfig);

    srv1.abort();
    srv2.abort();
}

#[tokio::test]
async fn test_v022_agent_reach_flags_stdout_json_error_and_single_telemetry_write() {
    // 1. Supported flags check: NEVER emits invalid `--backend public-web`
    for q in ["rust async", "v2ex hot", "youtube rust", "bilibili rust"] {
        let args = build_agent_reach_search_args(q, 3);
        assert!(
            !args.iter().any(|a| a == "--backend" || a == "public-web"),
            "invalid --backend public-web found for query '{}': {:?}",
            q,
            args
        );
    }
    assert_eq!(
        build_agent_reach_search_args("rust async", 3),
        vec!["web", "search", "rust async", "--limit", "3"]
    );

    // 2. Stdout JSON error.message parsed when stderr is empty
    let json_err_stdout = r#"{"schema_version":1,"ok":false,"error":{"code":"BAD_INPUT","message":"the following arguments are required: query"}}"#;
    let extracted = extract_cli_error_detail(json_err_stdout, "");
    assert!(extracted.contains("BAD_INPUT"));
    assert!(extracted.contains("the following arguments are required: query"));

    // 3. Single telemetry record verification + real subprocess error extraction on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let fake_bin = tmp.path().join("fake-agent-reach");
        std::fs::write(
            &fake_bin,
            "#!/bin/sh\necho '{\"ok\":false,\"error\":{\"code\":\"EXA_DOWN\",\"message\":\"synthetic stdout json failure\"}}'\nexit 1\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&fake_bin).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms).unwrap();

        let adapter =
            wrr::sources::opencli::AgentReachAdapter::with_bin(fake_bin.to_string_lossy().to_string());
        let err = adapter.search("rust", 2).await.unwrap_err();
        let err_s = err.to_string();
        assert!(
            err_s.contains("synthetic stdout json failure"),
            "expected stdout JSON error.message, got: {}",
            err_s
        );
        // AgentReachAdapter itself must NOT write operations.jsonl directly (verify.rs writes once!)
        assert!(!tmp.path().join("operations.jsonl").exists());
    }

    // 4. Verify ResearchEngine records EXACTLY 1 operations.jsonl row for an explicit source invocation
    let tmp = tempfile::tempdir().unwrap();
    let empty_secrets = SecretStore::from_in_memory(std::collections::HashMap::new());
    let sources = SourceRegistry::new_local_only(empty_secrets.clone(), std::collections::HashMap::new());
    let engine = ResearchEngine::with_components(JudgeMode::Heuristic, empty_secrets, sources)
        .with_cache_dir(tmp.path());
    let _ = engine
        .run_query(QueryOptions {
            question: "single telemetry check".into(),
            context: None,
            session_id: Some("single_telemetry_1".into()),
            steering: None,
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["tavily".into()]),
            max_hops: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    let ops = read_operations_from(&tmp.path().join("operations.jsonl"));
    assert_eq!(
        ops.iter().filter(|e| e.channel == "tavily").count(),
        1,
        "expected exactly 1 operations.jsonl event per source invocation"
    );
}

#[tokio::test]
async fn test_v022_verify_premise_guard_sufficiency_fidelity_outbound_leads_noise_filter_and_isolation() {
    // 1. Comparative / multi-entity PremiseContradicted protection
    assert!(is_comparative_or_open_query("Rust vs Go concurrency"));
    assert!(is_comparative_or_open_query("Tokio versus async-std"));
    assert!(is_comparative_or_open_query("Redis 对比 Dragonfly 性能"));
    assert!(is_comparative_or_open_query("PostgreSQL or MySQL trade-off"));
    assert!(is_comparative_or_open_query("Qdrant、Milvus、Weaviate 区别"));
    assert!(!is_comparative_or_open_query("Why did feature X get removed?"));

    let judge_pc = Some(HostCheckpoint::PremiseContradicted {
        premise: "Rust vs Go".into(),
        counter_evidence_ids: vec!["ev_1".into()],
        explanation: "partial hop-1 counter".into(),
    });
    // Hop 1 on comparative prompt MUST NOT stop on PremiseContradicted
    assert!(evaluate_checkpoints_for_hop(
        "Rust vs Go performance",
        None,
        1,
        3,
        4,
        &["ev_1".into(), "ev_2".into()],
        2,
        judge_pc.clone(),
    )
    .is_none());
    // Hop 2 on comparative prompt with only 1 corroborating family MUST NOT stop
    assert!(evaluate_checkpoints_for_hop(
        "Rust vs Go performance",
        None,
        2,
        3,
        4,
        &["ev_1".into()],
        1,
        judge_pc.clone(),
    )
    .is_none());
    // Hop 2 on comparative prompt with >= 2 corroborating families IS allowed
    assert!(matches!(
        evaluate_checkpoints_for_hop(
            "Rust vs Go performance",
            None,
            2,
            3,
            4,
            &["ev_1".into(), "ev_2".into()],
            2,
            None,
        ),
        Some(HostCheckpoint::PremiseContradicted { .. })
    ));

    // 2. Judge sufficiency fidelity (outer override removed for active non-heuristic judges)
    assert!(!resolve_final_sufficiency("local:Qwen3.5-27B", false, 3, 0.95));
    assert!(!resolve_final_sufficiency("jev", false, 2, 0.90));
    assert!(!resolve_final_sufficiency("google-decision-1", false, 2, 0.90));
    assert!(resolve_final_sufficiency("local:Qwen3.5-27B", true, 1, 0.80));
    assert!(resolve_final_sufficiency("heuristic", false, 1, 0.80));
    assert!(!resolve_final_sufficiency("heuristic", false, 1, 0.30));

    // End-to-end ResearchEngine check: mock LocalOpenAiJudge says sufficient=false with 1 primary family
    let judge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let judge_addr = judge_listener.local_addr().unwrap();
    let judge_base = format!("http://{}", judge_addr);
    let decision_calls = Arc::new(AtomicUsize::new(0));
    let decision_calls_server = decision_calls.clone();
    let judge_srv = tokio::spawn(async move {
        for _ in 0..16 {
            let Ok((mut stream, _)) = judge_listener.accept().await else {
                break;
            };
            let decision_calls_connection = decision_calls_server.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("research depth controller") {
                    decision_calls_connection.fetch_add(1, Ordering::SeqCst);
                }
                let content = if req.contains("research depth controller") {
                    r#"{"should_continue":false,"sufficient":false,"sufficiency":0.32,"answerable":0.4,"next_queries":[],"next_sources":[],"open_gaps":[],"checkpoint":null,"rationale":"mock judge says insufficient"}"#
                } else if req.contains("evidence reranker") {
                    r#"{"scores":{},"dropped_injection_ids":[],"answerable":0.7}"#
                } else if req.contains("fact-verification judge") {
                    r#"{"supported":true,"contradicted":false,"confidence":0.8,"rationale":"ok"}"#
                } else if req.contains("multi-source QueryPlanner") {
                    r#"{"queries":{"obsidian_qmd":["WRR fidelity"]}}"#
                } else if req.contains("Extract up to 3 core factual claims") {
                    r#"{"claims":["WRR fidelity check"],"leads":[],"gaps":[]}"#
                } else {
                    r#"{"selected_sources":["obsidian_qmd"],"rationale":"local mock"}"#
                };
                let body = json!({"choices": [{"message": {"content": content}}]}).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let vault_tmp = tempfile::tempdir().unwrap();
    let cache_tmp = tempfile::tempdir().unwrap();
    let mut long_note = String::from("---\ntitle: WRR Fidelity Long Note\nstatus: active\n---\n# WRR Fidelity\n");
    for i in 1..=95 {
        long_note.push_str(&format!("Line {} WRR fidelity content padding.\n", i));
    }
    long_note.push_str("Linked repo past line 80: https://github.com/tokio-rs/tokio\n");
    long_note.push_str("External spec past line 80: https://docs.rs/tokio/latest/tokio/\n");
    let note_path = vault_tmp.path().join("20-Areas/WRR_Fidelity.md");
    std::fs::create_dir_all(note_path.parent().unwrap()).unwrap();
    std::fs::write(&note_path, &long_note).unwrap();

    // 3. Pre-truncation outbound URL/repo extraction past line 80 (Obsidian + Linear)
    let obs_adapter = ObsidianQmdAdapter::with_vault_root_and_remote(
        Some(vault_tmp.path().to_path_buf()),
        RemoteHubClient::disabled(SecretStore::from_in_memory(std::collections::HashMap::new())),
    );
    let opened_note = obs_adapter.read_note_window(&note_path, Some((1, 40)), false).unwrap();
    assert_eq!(opened_note.read_depth, ReadDepth::PartialWindow);
    assert!(!opened_note.content.contains("github.com/tokio-rs/tokio"));
    assert_eq!(
        opened_note.extracted_leads.first().map(String::as_str),
        Some("https://github.com/tokio-rs/tokio")
    );
    assert!(opened_note
        .extracted_leads
        .contains(&"https://docs.rs/tokio/latest/tokio".to_string())
        || opened_note
            .extracted_leads
            .contains(&"https://docs.rs/tokio/latest/tokio/".to_string()));

    let mut long_linear_desc = String::new();
    for i in 1..=95 {
        long_linear_desc.push_str(&format!("Issue line {} details.\n", i));
    }
    long_linear_desc.push_str("See implementation at https://github.com/rust-lang/cargo and https://doc.rust-lang.org/cargo/.\n");
    let linear_issue = json!({
        "identifier": "ENG-900",
        "title": "Long Linear Issue",
        "url": "https://linear.app/example-org/issue/ENG-900/long-issue",
        "state": {"name": "In Progress", "type": "started"},
        "description": long_linear_desc
    });
    let lin_item = LinearAdapter::format_issue_evidence(&linear_issue, "linear_graphql").unwrap();
    assert!(lin_item
        .extracted_leads
        .contains(&"https://github.com/rust-lang/cargo".to_string()));
    assert!(lin_item
        .extracted_leads
        .contains(&"https://doc.rust-lang.org/cargo/".to_string()));
    assert!(
        !lin_item
            .extracted_leads
            .iter()
            .any(|u| u.contains("linear.app/example-org/issue/ENG-900")),
        "self linear URL must not be emitted as outbound lead"
    );

    // Use a dedicated offline vault note without external links for the deterministic mock-judge query
    let offline_vault_tmp = tempfile::tempdir().unwrap();
    let offline_note_path = offline_vault_tmp.path().join("20-Areas/WRR_Offline_Fidelity.md");
    std::fs::create_dir_all(offline_note_path.parent().unwrap()).unwrap();
    std::fs::write(
        &offline_note_path,
        "---\ntitle: WRR Fidelity Check\nstatus: active\n---\n# WRR Fidelity\nOffline local note for verifying judge sufficiency fidelity.\n",
    )
    .unwrap();
    let offline_obs = ObsidianQmdAdapter::with_vault_root_and_remote(
        Some(offline_vault_tmp.path().to_path_buf()),
        RemoteHubClient::disabled(SecretStore::from_in_memory(std::collections::HashMap::new())),
    );

    // Run end-to-end query with mock local judge returning sufficient=false despite 1 primary family
    let empty_secrets = SecretStore::from_in_memory(std::collections::HashMap::new());
    let sources = SourceRegistry::with_custom_obsidian(
        empty_secrets.clone(),
        std::collections::HashMap::new(),
        RemoteHubClient::disabled(empty_secrets.clone()),
        offline_obs,
    );
    let mut router = DecisionRouter::new(JudgeMode::Local, empty_secrets.clone());
    let mock_local = Arc::new(LocalOpenAiJudge::with_endpoint(
        &judge_base,
        "MockJudge-27B",
        Some("mock-key".into()),
        empty_secrets.clone(),
    ));
    router.local = mock_local.clone();
    router.planner = mock_local;
    let engine = ResearchEngine::with_components(JudgeMode::Local, empty_secrets, sources)
        .with_router(router)
        .with_cache_dir(cache_tmp.path());

    let resp = engine
        .run_query(QueryOptions {
            question: "WRR fidelity".into(),
            context: None,
            session_id: Some("fidelity_check_1".into()),
            steering: None,
            judge_mode: JudgeMode::Local,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["obsidian_qmd".into()]),
            max_hops: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(resp.judgment.independent_primary_families, 1);
    assert!(decision_calls.load(Ordering::SeqCst) >= 1, "explicit local judge must execute one terminal decision");
    assert!(
        !resp.judgment.sufficient,
        "local judge sufficient=false MUST NOT be overridden to true by primary_families >= 1"
    );
    // Telemetry stayed strictly inside isolated cache_tmp
    assert!(cache_tmp.path().join("operations.jsonl").is_file());
    assert!(resp.ledger_path.starts_with(&cache_tmp.path().to_string_lossy().to_string()));

    // 4. Low-score (< 0.25) noise exclusion in corroborating_primary_families
    let mut good = EvidenceItem::new(
        "tavily",
        "https://docs.rs/tokio",
        "Tokio Docs",
        "Authoritative docs",
        EvidenceTier::Primary,
        ReadDepth::PartialWindow,
    );
    good.relevance_score = 0.82;
    let mut noise1 = EvidenceItem::new(
        "brave",
        "https://noise-site-one.example/page",
        "Noise 1",
        "Irrelevant hit",
        EvidenceTier::Primary,
        ReadDepth::SnippetOnly,
    );
    noise1.relevance_score = 0.24;
    let mut noise2 = EvidenceItem::new(
        "exa",
        "https://noise-site-two.example/page",
        "Noise 2",
        "Off-topic hit",
        EvidenceTier::Primary,
        ReadDepth::SnippetOnly,
    );
    noise2.relevance_score = 0.10;
    assert_eq!(corroborating_primary_families(&[good, noise1, noise2]), 1);

    judge_srv.abort();
}

// === v0.2.3 Contract Tests: Exa Paid #1 Direct REST, 3-Stage Open Waterfall, Dynamic Composio, Grok Timeout ===

#[test]
fn test_v023_grok_scout_relay_timeout_under_12s_and_secret_has_fast_env_sops() {
    assert!(
        GROK_RELAY_TIMEOUT_SECS <= 12,
        "GrokScout per-relay timeout must be <= 12s, got {}",
        GROK_RELAY_TIMEOUT_SECS
    );
    assert!(GrokScout::relay_timeout_secs() <= 12);

    // Verify SecretStore::has_fast detects EXA_API_KEY and COMPOSIO_API_KEY in .env AND top-level SOPS JSON keys
    let tmp = tempfile::tempdir().unwrap();
    let env_path = tmp.path().join("mock.env");
    std::fs::write(&env_path, "EXA_API_KEY=mock-exa-env-key\n").unwrap();

    let sops_path = tmp.path().join("mock.sops.json");
    std::fs::write(
        &sops_path,
        json!({
            "COMPOSIO_API_KEY": "ENC[AES256_GCM,data:mock_encrypted_blob]",
            "sops": { "version": "3.9.0" }
        })
        .to_string(),
    )
    .unwrap();

    let mut profile = ProfileConfig::default();
    profile.env_file_path = Some(env_path.to_string_lossy().to_string());
    profile.sops_bundle_path = Some(sops_path.to_string_lossy().to_string());
    let store = SecretStore::with_profile_isolated(profile);

    assert!(store.has_fast(&["EXA_API_KEY"]));
    assert!(store.has_fast(&["COMPOSIO_API_KEY"]));
    assert!(!store.has_fast(&["NON_EXISTENT_SECRET_KEY"]));
    assert!(!store.has_fast(&["sops"]));
}

#[tokio::test]
async fn test_v023_exa_direct_rest_adapter_and_number_one_routing_priority() {
    // 1. Mock Exa REST server validating POST /search and POST /contents with x-api-key
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{}", addr);

    let srv = tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("/");
                let lower = req.to_ascii_lowercase();
                let key_ok = lower.contains("x-api-key: mock-exa-key");
                let body_part = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");

                let (status, resp_body) = if !key_ok {
                    ("401 Unauthorized", json!({"error": "missing x-api-key"}).to_string())
                } else if target == "/search" {
                    let parsed: serde_json::Value =
                        serde_json::from_str(body_part).unwrap_or_default();
                    assert_eq!(parsed["type"], json!("auto"));
                    assert!(parsed["numResults"].as_u64().unwrap_or(0) >= 1);
                    let long_text = "Tokio CancellationToken enables structured graceful shutdown across spawned async tasks in Rust. ".repeat(4);
                    (
                        "200 OK",
                        json!({
                            "resolvedSearchType": "neural",
                            "results": [
                                {
                                    "title": "Tokio Graceful Shutdown Guide",
                                    "url": "https://tokio.rs/tokio/topics/shutdown",
                                    "publishedDate": "2026-06-15",
                                    "author": "Tokio Maintainers",
                                    "score": 0.94,
                                    "highlights": ["Use CancellationToken for cooperative task cancellation."],
                                    "text": long_text
                                },
                                {
                                    "title": "Short Entry",
                                    "url": "https://docs.rs/tokio-util/latest/tokio_util/sync/struct.CancellationToken.html",
                                    "highlights": ["Brief API note."],
                                    "text": ""
                                }
                            ]
                        })
                        .to_string(),
                    )
                } else if target == "/contents" {
                    let parsed: serde_json::Value =
                        serde_json::from_str(body_part).unwrap_or_default();
                    assert_eq!(parsed["text"], json!(true));
                    assert_eq!(parsed["livecrawl"], json!("fallback"));
                    (
                        "200 OK",
                        json!({
                            "results": [{
                                "title": "Tokio Shutdown Full Content",
                                "url": "https://tokio.rs/tokio/topics/shutdown",
                                "publishedDate": "2026-06-15",
                                "author": "Tokio Team",
                                "text": "Line 1: Graceful shutdown\nLine 2: CancellationToken\nLine 3: TaskTracker"
                            }]
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", json!({"error": "not found"}).to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut map = std::collections::HashMap::new();
    map.insert("EXA_API_KEY".to_string(), "mock-exa-key".to_string());
    let secrets = SecretStore::from_in_memory(map);

    let exa = ExaDirectAdapter::with_api_base(secrets.clone(), &base).with_mcporter_fallback(false);
    assert_eq!(exa.id(), "exa");
    assert!(exa.display_name().contains("Paid Workhorse"));
    assert!(exa.dialect_hint().contains("FIRST"));

    let items = exa
        .search("Rust tokio CancellationToken best practices", 4)
        .await
        .unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].source, "exa");
    assert_eq!(items[0].tier, EvidenceTier::Primary);
    assert_eq!(items[0].read_depth, ReadDepth::PartialWindow);
    assert_eq!(items[0].published_at, Some("2026-06-15".to_string()));
    assert_eq!(items[0].metadata["via"], json!("direct_rest"));
    assert_eq!(items[0].metadata["resolvedSearchType"], json!("neural"));
    assert_eq!(items[0].metadata["author"], json!("Tokio Maintainers"));
    assert_eq!(items[1].read_depth, ReadDepth::SnippetOnly);

    let opened = exa
        .open("https://tokio.rs/tokio/topics/shutdown", Some((1, 2)))
        .await
        .unwrap();
    assert_eq!(opened.source, "exa_contents");
    assert_eq!(opened.tier, EvidenceTier::Primary);
    assert_eq!(opened.total_lines, 3);
    assert!(opened.content.contains("CancellationToken"));

    // Doctor direct REST probe for Exa
    let client = reqwest::Client::new();
    let doc_exa = probe_exa_with_base(true, &secrets, &client, &base).await;
    assert_eq!(doc_exa.status, HealthStatus::Ok);
    assert!(doc_exa.detail.contains("direct REST"));

    // 2. Exa #1 routing priority across Heuristic, LocalOpenAiJudge, GoogleDecision1Judge, and fast/auto modes
    let available = vec![
        SourceDescriptor { id: "obsidian_qmd".into(), display_name: "Obsidian".into(), dialect_hint: "vault".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "tavily".into(), display_name: "Tavily".into(), dialect_hint: "web".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "brave".into(), display_name: "Brave".into(), dialect_hint: "web".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "composio:yousearch".into(), display_name: "YouSearch".into(), dialect_hint: "web".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "github".into(), display_name: "GitHub".into(), dialect_hint: "code".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "academic".into(), display_name: "Academic".into(), dialect_hint: "papers".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "packages".into(), display_name: "Packages".into(), dialect_hint: "pkg".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "opencli".into(), display_name: "OpenCLI".into(), dialect_hint: "hn".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "agent_reach".into(), display_name: "AgentReach".into(), dialect_hint: "cli".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "composio:kaggle".into(), display_name: "Kaggle".into(), dialect_hint: "datasets".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "tikhub-reddit".into(), display_name: "TikHub Reddit".into(), dialect_hint: "paid social".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "composio:reddit".into(), display_name: "Composio Reddit".into(), dialect_hint: "reddit".into(), is_scout: false, health: HealthStatus::Ok },
        SourceDescriptor { id: "exa".into(), display_name: "Exa".into(), dialect_hint: "paid #1".into(), is_scout: false, health: HealthStatus::Ok },
    ];

    let h = HeuristicJudge::new();
    let sel_tech = h
        .select_sources("Rust tokio runtime cancellation token best practices", None, &available)
        .await
        .unwrap();
    assert_eq!(sel_tech.selected_sources[0], "brave", "free web lane must be #1");
    assert!(!sel_tech.selected_sources.contains(&"exa".to_string()));
    assert!(sel_tech.selected_sources.contains(&"tavily".to_string()));
    assert!(sel_tech.selected_sources.contains(&"brave".to_string()));
    assert!(sel_tech.selected_sources.contains(&"composio:yousearch".to_string()));

    let sel_dataset = h
        .select_sources("open LLM evaluation benchmark dataset", None, &available)
        .await
        .unwrap();
    assert_eq!(sel_dataset.selected_sources[0], "brave");
    assert!(!sel_dataset.selected_sources.contains(&"exa".to_string()));
    assert!(sel_dataset.selected_sources.contains(&"composio:kaggle".to_string()));

    let sel_social = h
        .select_sources("tokio async rust reddit community discussion", None, &available)
        .await
        .unwrap();
    assert_eq!(sel_social.selected_sources[0], "brave");
    assert!(!sel_social.selected_sources.contains(&"exa".to_string()));
    assert!(sel_social.selected_sources.contains(&"tikhub-reddit".to_string()));
    assert!(sel_social.selected_sources.contains(&"composio:reddit".to_string()));

    // Automatic routing never injects or promotes paid "exa" ahead of free selections.
    let mut mock_selected = vec!["brave".to_string(), "tavily".to_string(), "github".to_string()];
    enforce_exa_primary_priority(&mut mock_selected, &available);
    assert_eq!(mock_selected[0], "brave");
    assert!(!mock_selected.contains(&"exa".to_string()));
    assert!(mock_selected.contains(&"tavily".to_string()));
    assert!(mock_selected.contains(&"brave".to_string()));

    // Mock LocalOpenAiJudge returning ["brave", "github"] keeps free order and is not forced to exa.
    let llm_resp = json!({
        "choices": [{
            "message": {
                "content": "{\"selected_sources\": [\"brave\", \"github\"], \"rationale\": \"mock\"}"
            }
        }]
    })
    .to_string();
    let llm_base = spawn_mock_json_server(llm_resp).await;
    let local_judge = LocalOpenAiJudge::with_endpoint(
        llm_base,
        "MockJudge",
        Some("mock-tok".into()),
        secrets.clone(),
    );
    let llm_sel = local_judge
        .select_sources("Rust async cancellation best practices", None, &available)
        .await
        .unwrap();
    assert_eq!(
        llm_sel.selected_sources[0], "brave",
        "LocalOpenAiJudge free selection must not be displaced by paid exa"
    );
    assert!(!llm_sel.selected_sources.contains(&"exa".to_string()));

    // Heuristic next-hop escalation is free-first too
    let dec = h
        .decide_next_hop(&HopDecisionState {
            question: "Compare Tokio vs async-std tradeoffs".into(),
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
        })
        .await
        .unwrap();
    assert!(dec.should_continue);
    assert_eq!(dec.next_sources.first().map(String::as_str), Some("brave"));

    srv.abort();
}

#[tokio::test]
async fn test_v023_three_stage_open_waterfall_and_firecrawl_credit_guard() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let exa_calls = Arc::new(AtomicUsize::new(0));
    let firecrawl_calls = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{}", addr);

    let exa_calls_srv = exa_calls.clone();
    let fc_calls_srv = firecrawl_calls.clone();
    let srv = tokio::spawn(async move {
        for _ in 0..32 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let exa_c = exa_calls_srv.clone();
            let fc_c = fc_calls_srv.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("/");
                let body_part = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");

                let (status, content_type, resp_body) = if target == "/rich" {
                    let body = format!(
                        "<html><head><title>Rich Static Page</title></head><body><p>{}</p></body></html>",
                        "Rich static documentation paragraph with plenty of verified content. ".repeat(6)
                    );
                    ("200 OK", "text/html", body)
                } else if target == "/medium" {
                    // Between 180 and 239 chars clean text -> Stage 1 saves fallback, Stage 2 fails, returns Stage 1 without burning Firecrawl!
                    let body = format!(
                        "<html><head><title>Medium Page</title></head><body><p>{}</p></body></html>",
                        "Medium static documentation text block. ".repeat(5)
                    );
                    ("200 OK", "text/html", body)
                } else if target == "/js-shell" || target == "/js-blocked" {
                    (
                        "200 OK",
                        "text/html",
                        "<html><head><title>SPA</title></head><body>Loading...</body></html>".to_string(),
                    )
                } else if target == "/exa/contents" {
                    exa_c.fetch_add(1, Ordering::SeqCst);
                    if body_part.contains("/js-shell") {
                        let exa_text = "Exa direct contents retrieved the full technical article cleanly. ".repeat(5);
                        (
                            "200 OK",
                            "application/json",
                            json!({
                                "results": [{
                                    "title": "Exa Rendered SPA",
                                    "url": "http://mock/js-shell",
                                    "text": exa_text
                                }]
                            })
                            .to_string(),
                        )
                    } else {
                        (
                            "200 OK",
                            "application/json",
                            json!({ "results": [{ "title": "Empty", "text": "" }] }).to_string(),
                        )
                    }
                } else if target.starts_with("/composio/connected_accounts") {
                    (
                        "200 OK",
                        "application/json",
                        json!({
                            "items": [{
                                "id": "ca_mock_firecrawl_1",
                                "user_id": "user_mock_1",
                                "status": "ACTIVE",
                                "created_at": "2026-12-08T00:00:00Z",
                                "toolkit": { "slug": "firecrawl" }
                            }]
                        })
                        .to_string(),
                    )
                } else if target == "/composio/tools/FIRECRAWL_SCRAPE" {
                    (
                        "200 OK",
                        "application/json",
                        json!({
                            "slug": "FIRECRAWL_SCRAPE",
                            "version": "20261201_01"
                        })
                        .to_string(),
                    )
                } else if target == "/composio/tools/execute/FIRECRAWL_SCRAPE" {
                    fc_c.fetch_add(1, Ordering::SeqCst);
                    let md = "# Firecrawl JS Fallback\nFull rendered dynamic markdown content retrieved on Stage 3.";
                    (
                        "200 OK",
                        "application/json",
                        json!({
                            "successful": true,
                            "data": {
                                "data": {
                                    "markdown": md,
                                    "metadata": { "title": "Firecrawl Rendered Page" }
                                }
                            }
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", "application/json", json!({"error": "not found"}).to_string())
                };

                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    content_type,
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let mut map = std::collections::HashMap::new();
    map.insert("EXA_API_KEY".to_string(), "mock-exa-key".to_string());
    map.insert("COMPOSIO_API_KEY".to_string(), "mock-composio-key".to_string());
    let secrets = SecretStore::from_in_memory(map);

    let composio = Arc::new(ComposioClient::with_config(
        secrets.clone(),
        format!("{}/composio", base),
        tmp.path().to_path_buf(),
        ProfileConfig::default(),
    ));
    let exa = Arc::new(
        ExaDirectAdapter::with_api_base(secrets.clone(), format!("{}/exa", base))
            .with_mcporter_fallback(false),
    );
    let registry = SourceRegistry::with_composio_and_exa(
        secrets.clone(),
        std::collections::HashMap::new(),
        RemoteHubClient::disabled(secrets.clone()),
        composio.clone(),
        exa,
    );

    // STRICT CREDIT GUARD: composio:firecrawl MUST NEVER be offered as a query source!
    assert!(registry.get("composio:firecrawl").is_none());
    assert!(!registry
        .descriptors_resolved()
        .await
        .iter()
        .any(|d| d.id == "composio:firecrawl"));

    // Doctor reports composio:firecrawl strictly under category "open_fallback"
    let doc_channels = composio.probe_doctor_channels(true).await;
    let fc_doc = doc_channels
        .iter()
        .find(|c| c.id == "composio:firecrawl")
        .expect("firecrawl doctor channel");
    assert_eq!(fc_doc.category, "open_fallback");
    assert_eq!(fc_doc.status, HealthStatus::Ok);
    assert!(fc_doc.detail.contains("excluded from query fan-out"));

    // Stage 1 success (>= 240 chars): neither Exa nor Firecrawl called
    let r1 = registry
        .open_locator(&format!("{}/rich", base), None)
        .await
        .unwrap();
    assert_eq!(r1.source, "http_fetch");
    assert_eq!(exa_calls.load(Ordering::SeqCst), 0);
    assert_eq!(firecrawl_calls.load(Ordering::SeqCst), 0);

    // Default paid lock: without explicit --allow-paid-extract no paid stage runs.
    let locked_err = registry
        .open_locator(&format!("{}/js-shell", base), None)
        .await;
    assert!(locked_err.is_err(), "default paid lock must block Exa/Firecrawl");
    assert_eq!(exa_calls.load(Ordering::SeqCst), 0);
    assert_eq!(firecrawl_calls.load(Ordering::SeqCst), 0);

    // Stage 2 success (HTTP < 180 chars, Exa /contents >= 180 chars): Exa called once, Firecrawl NOT called!
    let r2 = registry
        .open_locator_with_options(
            &format!("{}/js-shell", base),
            wrr::types::OpenOptions { allow_paid_extract: true, ..Default::default() },
        )
        .await
        .unwrap();
    assert_eq!(r2.source, "exa_contents");
    assert_eq!(exa_calls.load(Ordering::SeqCst), 1);
    assert_eq!(firecrawl_calls.load(Ordering::SeqCst), 0);

    // Stage 1 fallback preservation (HTTP 180..239 chars, Exa fails): returns http_fetch WITHOUT burning Firecrawl!
    let r_med = registry
        .open_locator_with_options(
            &format!("{}/medium", base),
            wrr::types::OpenOptions { allow_paid_extract: true, ..Default::default() },
        )
        .await
        .unwrap();
    assert_eq!(r_med.source, "http_fetch");
    assert_eq!(exa_calls.load(Ordering::SeqCst), 2);
    assert_eq!(firecrawl_calls.load(Ordering::SeqCst), 0);

    // Stage 3 fallback (HTTP < 180 chars AND Exa fails): Firecrawl called once and succeeds!
    let r3 = registry
        .open_locator_with_options(
            &format!("{}/js-blocked", base),
            wrr::types::OpenOptions { allow_paid_extract: true, ..Default::default() },
        )
        .await
        .unwrap();
    assert_eq!(r3.source, "composio:firecrawl");
    assert!(r3.content.contains("Firecrawl JS Fallback"));
    assert_eq!(exa_calls.load(Ordering::SeqCst), 3);
    assert_eq!(firecrawl_calls.load(Ordering::SeqCst), 1);

    srv.abort();
}

#[tokio::test]
async fn test_v023_composio_dynamic_discovery_denylist_twitter_activation_and_self_healing_retry() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let twitter_active = Arc::new(AtomicBool::new(false));
    let drifted_version = Arc::new(AtomicBool::new(true));
    let yousearch_exec_count = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{}", addr);

    let tw_flag = twitter_active.clone();
    let drift_flag = drifted_version.clone();
    let ys_exec = yousearch_exec_count.clone();

    let srv = tokio::spawn(async move {
        for _ in 0..80 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let tw = tw_flag.clone();
            let dr = drift_flag.clone();
            let ys = ys_exec.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("/");
                let lower = req.to_ascii_lowercase();
                let body_part = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");

                // Enforce Cloudflare WAF browser User-Agent & x-api-key on ALL Composio v3 calls!
                if !lower.contains("user-agent: mozilla/5.0")
                    || !lower.contains("x-api-key: mock-composio-key")
                {
                    let err_body = json!({"error": "cloudflare waf or auth rejected"}).to_string();
                    let resp = format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        err_body.len(),
                        err_body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }

                let (status, resp_body) = if target.starts_with("/connected_accounts") {
                    let tw_status = if tw.load(Ordering::SeqCst) {
                        "ACTIVE"
                    } else {
                        "EXPIRED"
                    };
                    let ys_ca = if dr.load(Ordering::SeqCst) {
                        "ca_mock_yousearch_v1"
                    } else {
                        "ca_mock_yousearch_v2"
                    };
                    (
                        "200 OK",
                        json!({
                            "items": [
                                { "id": ys_ca, "user_id": "user_mock_1", "status": "ACTIVE", "created_at": "2026-12-08T01:00:00Z", "toolkit": { "slug": "yousearch" } },
                                { "id": "ca_mock_reddit_1", "user_id": "user_mock_1", "status": "ACTIVE", "created_at": "2026-12-08T01:00:00Z", "toolkit": { "slug": "reddit" } },
                                { "id": "ca_mock_youtube_1", "user_id": "user_mock_1", "status": "ACTIVE", "created_at": "2026-12-08T01:00:00Z", "toolkit": { "slug": "youtube" } },
                                { "id": "ca_mock_kaggle_1", "user_id": "user_mock_1", "status": "ACTIVE", "created_at": "2026-12-08T01:00:00Z", "toolkit": { "slug": "kaggle" } },
                                { "id": "ca_mock_twitter_1", "user_id": "user_mock_1", "status": tw_status, "created_at": "2026-12-08T01:00:00Z", "toolkit": { "slug": "twitter" } },
                                { "id": "ca_mock_gmail_1", "user_id": "user_mock_1", "status": "ACTIVE", "created_at": "2026-12-08T01:00:00Z", "toolkit": { "slug": "gmail" } },
                                { "id": "ca_mock_cf_1", "user_id": "user_mock_1", "status": "ACTIVE", "created_at": "2026-12-08T01:00:00Z", "toolkit": { "slug": "cloudflare" } },
                                { "id": "ca_mock_exa_1", "user_id": "user_mock_1", "status": "ACTIVE", "created_at": "2026-12-08T01:00:00Z", "toolkit": { "slug": "exa" } },
                                { "id": "ca_mock_tavily_1", "user_id": "user_mock_1", "status": "ACTIVE", "created_at": "2026-12-08T01:00:00Z", "toolkit": { "slug": "tavily" } },
                                { "id": "ca_mock_brave_1", "user_id": "user_mock_1", "status": "ACTIVE", "created_at": "2026-12-08T01:00:00Z", "toolkit": { "slug": "brave_search" } },
                                { "id": "ca_mock_news_1", "user_id": "user_mock_1", "status": "ACTIVE", "created_at": "2026-12-08T01:00:00Z", "toolkit": { "slug": "newsapi_mock" } }
                            ]
                        })
                        .to_string(),
                    )
                } else if target == "/tools/YOUSEARCH_YOU_SEARCH" {
                    let ver = if dr.load(Ordering::SeqCst) {
                        "20260101_01"
                    } else {
                        "20261208_02"
                    };
                    ("200 OK", json!({ "slug": "YOUSEARCH_YOU_SEARCH", "version": ver }).to_string())
                } else if target == "/tools/REDDIT_SEARCH_ACROSS_SUBREDDITS" {
                    ("200 OK", json!({ "slug": "REDDIT_SEARCH_ACROSS_SUBREDDITS", "version": "20261201_01" }).to_string())
                } else if target == "/tools/REDDIT_RETRIEVE_POST_COMMENTS" {
                    (
                        "200 OK",
                        json!({
                            "slug": "REDDIT_RETRIEVE_POST_COMMENTS",
                            "version": "20261201_01",
                            "input_parameters": {
                                "properties": { "article": { "type": "string" } },
                                "required": ["article"]
                            }
                        })
                        .to_string(),
                    )
                } else if target == "/tools/YOUTUBE_SEARCH_YOU_TUBE" {
                    ("200 OK", json!({ "slug": "YOUTUBE_SEARCH_YOU_TUBE", "version": "20261201_01" }).to_string())
                } else if target == "/tools/KAGGLE_LIST_DATASETS" {
                    ("200 OK", json!({ "slug": "KAGGLE_LIST_DATASETS", "version": "20261201_01" }).to_string())
                } else if target == "/tools/TWITTER_RECENT_SEARCH" {
                    ("200 OK", json!({ "slug": "TWITTER_RECENT_SEARCH", "version": "20261201_01" }).to_string())
                } else if target.starts_with("/tools?toolkit_slug=newsapi_mock") {
                    (
                        "200 OK",
                        json!({
                            "items": [
                                {
                                    "slug": "NEWSAPI_MOCK_DELETE_SEARCH_INDEX",
                                    "version": "20261201_01",
                                    "description": "Mutating delete tool must be rejected",
                                    "input_parameters": {
                                        "properties": { "query": { "type": "string" } },
                                        "required": ["query"]
                                    }
                                },
                                {
                                    "slug": "NEWSAPI_MOCK_SEARCH_ARTICLES",
                                    "version": "20261201_01",
                                    "description": "Search recent mock news articles",
                                    "input_parameters": {
                                        "properties": {
                                            "query": { "type": "string" },
                                            "limit": { "type": "integer" }
                                        },
                                        "required": ["query"]
                                    }
                                }
                            ]
                        })
                        .to_string(),
                    )
                } else if target == "/tools/execute/YOUSEARCH_YOU_SEARCH" {
                    let parsed: serde_json::Value =
                        serde_json::from_str(body_part).unwrap_or_default();
                    let ver = parsed["version"].as_str().unwrap_or("");
                    assert_eq!(parsed["user_id"], json!("user_mock_1"));
                    assert_eq!(parsed["arguments"]["query"], format!("{}{}", "tokio ".repeat(49), "界".repeat(106)));
                    ys.fetch_add(1, Ordering::SeqCst);
                    if ver == "20260101_01" {
                        // Simulate stale version returning HTTP 200 with inner Forbidden -> triggers cache invalidation + 1x retry!
                        dr.store(false, Ordering::SeqCst);
                        (
                            "200 OK",
                            json!({
                                "successful": true,
                                "data": { "results": { "message": "Forbidden" } }
                            })
                            .to_string(),
                        )
                    } else {
                        assert_eq!(ver, "20261208_02");
                        assert_eq!(parsed["connected_account_id"], json!("ca_mock_yousearch_v2"));
                        (
                            "200 OK",
                            json!({
                                "successful": true,
                                "data": {
                                    "results": {
                                        "web": [{
                                            "title": "YouSearch Rust Tokio",
                                            "url": "https://example.org/yousearch-tokio",
                                            "snippets": ["Tokio runtime cancellation patterns explained."],
                                            "page_age": "2026-11-10"
                                        }],
                                        "news": [{
                                            "title": "Tokio Release News",
                                            "url": "https://example.org/tokio-news",
                                            "description": "Latest Tokio release highlights."
                                        }]
                                    }
                                }
                            })
                            .to_string(),
                        )
                    }
                } else if target == "/tools/execute/REDDIT_SEARCH_ACROSS_SUBREDDITS" {
                    (
                        "200 OK",
                        json!({
                            "successful": true,
                            "data": {
                                "search_results": {
                                    "data": {
                                        "children": [{
                                            "data": {
                                                "title": "Best Tokio cancellation patterns?",
                                                "permalink": "/r/rust/comments/abc123/best_tokio_patterns/",
                                                "subreddit": "rust",
                                                "selftext": "How do you structure graceful shutdown in Tokio?",
                                                "score": 142,
                                                "num_comments": 31
                                            }
                                        }]
                                    }
                                }
                            }
                        })
                        .to_string(),
                    )
                } else if target == "/tools/execute/REDDIT_RETRIEVE_POST_COMMENTS" {
                    let parsed: serde_json::Value =
                        serde_json::from_str(body_part).unwrap_or_default();
                    assert_eq!(parsed["arguments"]["article"], json!("abc123"));
                    (
                        "200 OK",
                        json!({
                            "successful": true,
                            "data": {
                                "comments": [{
                                    "author": "rustacean_mock",
                                    "score": 55,
                                    "body": "Use tokio_util::sync::CancellationToken with TaskTracker."
                                }]
                            }
                        })
                        .to_string(),
                    )
                } else if target == "/tools/execute/YOUTUBE_SEARCH_YOU_TUBE" {
                    (
                        "200 OK",
                        json!({
                            "successful": true,
                            "data": {
                                "response_data": {
                                    "items": [{
                                        "id": { "videoId": "dQw4w9Mock1" },
                                        "snippet": {
                                            "title": "Async Rust & Tokio Deep Dive",
                                            "description": "Conference talk on async cancellation.",
                                            "channelTitle": "RustConf Mock",
                                            "publishedAt": "2026-09-01T12:00:00Z"
                                        }
                                    }]
                                }
                            }
                        })
                        .to_string(),
                    )
                } else if target == "/tools/execute/KAGGLE_LIST_DATASETS" {
                    (
                        "200 OK",
                        json!({
                            "successful": true,
                            "data": {
                                "data": [{
                                    "ref": "mockorg/llm-eval-bench",
                                    "title": "Open LLM Eval Benchmark",
                                    "subtitle": "Curated evaluation corpus for reasoning models",
                                    "downloadCount": 4200,
                                    "usabilityRating": 0.94,
                                    "licenseName": "MIT",
                                    "lastUpdated": "2026-10-15"
                                }]
                            }
                        })
                        .to_string(),
                    )
                } else if target == "/tools/execute/TWITTER_RECENT_SEARCH" {
                    (
                        "200 OK",
                        json!({
                            "successful": true,
                            "data": {
                                "data": [{
                                    "id": "1900000000000000001",
                                    "text": "Tokio 1.x CancellationToken works great for clean shutdown.",
                                    "created_at": "2026-12-07T08:00:00Z"
                                }]
                            }
                        })
                        .to_string(),
                    )
                } else if target == "/tools/execute/NEWSAPI_MOCK_SEARCH_ARTICLES" {
                    let parsed: serde_json::Value =
                        serde_json::from_str(body_part).unwrap_or_default();
                    assert_eq!(parsed["version"], json!("20261201_01"));
                    assert_eq!(parsed["connected_account_id"], json!("ca_mock_news_1"));
                    (
                        "200 OK",
                        json!({
                            "successful": true,
                            "data": {
                                "articles": [{
                                    "title": "Dynamic Composio News Hit",
                                    "url": "https://news.example.org/dynamic-hit",
                                    "description": "Returned via auto-discovered composio:newsapi_mock."
                                }]
                            }
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", json!({"error": "not found"}).to_string())
                };

                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Inner error inspection & version extraction unit checks
    assert_eq!(
        extract_tool_version(&json!({
            "version": "00000000_00",
            "available_versions": ["20261111_01", "20261104_00", "00000000_00"]
        })),
        Some("20261111_01".to_string()),
        "extract_tool_version must prefer latest real version over 00000000_00 sentinel"
    );
    assert!(inspect_composio_execute_response(200, &json!({"successful": false, "error": "boom"})).is_err());
    assert!(inspect_composio_execute_response(200, &json!({"successful": null})).is_err());
    assert!(inspect_composio_execute_response(200, &json!({"successful": true, "data": {"results": {"message": "Forbidden"}}})).is_err());
    assert!(inspect_composio_execute_response(200, &json!({"successful": true, "data": {"error": "quota exceeded"}})).is_err());

    let tmp = tempfile::tempdir().unwrap();
    let mut map = std::collections::HashMap::new();
    map.insert("COMPOSIO_API_KEY".to_string(), "mock-composio-key".to_string());
    let secrets = SecretStore::from_in_memory(map);

    let composio = Arc::new(ComposioClient::with_config(
        secrets.clone(),
        &base,
        tmp.path().to_path_buf(),
        ProfileConfig::default(),
    ));
    let exa = Arc::new(ExaDirectAdapter::new(secrets.clone()).with_mcporter_fallback(false));
    let registry = SourceRegistry::with_composio_and_exa(
        secrets.clone(),
        std::collections::HashMap::new(),
        RemoteHubClient::disabled(secrets.clone()),
        composio.clone(),
        exa,
    );

    // 1. Dynamic discovery registers unknown search toolkit, skips direct-first overlap, blocks private denylist
    let descs = registry.descriptors_resolved().await;
    assert!(
        descs.iter().any(|d| d.id == "composio:newsapi_mock" && d.health == HealthStatus::Ok),
        "unknown active search toolkit should auto-register as composio:newsapi_mock"
    );
    assert!(registry.get("composio:newsapi_mock").is_some());
    assert!(registry.get("composio:gmail").is_none(), "gmail MUST be blocked by denylist");
    assert!(registry.get("composio:cloudflare").is_none(), "cloudflare MUST be blocked by denylist");
    assert!(registry.get("composio:exa").is_none(), "exa overlap MUST be skipped");
    assert!(registry.get("composio:tavily").is_none(), "tavily overlap MUST be skipped");
    assert!(registry.get("composio:brave_search").is_none(), "brave_search overlap MUST be skipped");

    // Discovery cache written strictly inside isolated tmp cache_dir
    assert!(tmp.path().join("composio_discovery.json").is_file());

    // 2. Dynamic auto-discovered adapter executes cleanly
    let dyn_hits = registry
        .get("composio:newsapi_mock")
        .unwrap()
        .search("rust", 3)
        .await
        .unwrap();
    assert_eq!(dyn_hits.len(), 1);
    assert_eq!(dyn_hits[0].source, "composio:newsapi_mock");
    assert_eq!(dyn_hits[0].locator, "https://news.example.org/dynamic-hit");

    // 3. Built-in YouSearch triggers version-drift self-healing cache invalidation + 1x retry!
    let ys_adapter = ComposioYouSearchAdapter::new(composio.clone());
    let long_query = format!("{}{} ignored", "tokio ".repeat(49), "界".repeat(120));
    let ys_hits = ys_adapter.search(&long_query, 5).await.unwrap();
    assert_eq!(ys_hits.len(), 2);
    assert_eq!(ys_hits[0].source, "composio:yousearch");
    assert_eq!(ys_hits[0].tier, EvidenceTier::Primary);
    assert_eq!(
        yousearch_exec_count.load(Ordering::SeqCst),
        2,
        "expected 1st stale-version Forbidden + 1x cache-invalidated self-healing retry"
    );

    // 4. Built-in Reddit search + open() comments, YouTube, Kaggle
    let reddit = ComposioRedditAdapter::new(composio.clone());
    let r_hits = reddit.search("tokio", 3).await.unwrap();
    assert_eq!(r_hits.len(), 1);
    assert_eq!(
        r_hits[0].locator,
        "https://www.reddit.com/r/rust/comments/abc123/best_tokio_patterns/"
    );
    let r_opened = registry
        .open_locator(&r_hits[0].locator, None)
        .await
        .unwrap();
    assert_eq!(r_opened.source, "composio:reddit");
    assert!(r_opened.content.contains("CancellationToken"));

    let yt = ComposioYouTubeAdapter::new(composio.clone());
    let yt_hits = yt.search("tokio", 3).await.unwrap();
    assert_eq!(yt_hits.len(), 1);
    assert_eq!(yt_hits[0].locator, "https://www.youtube.com/watch?v=dQw4w9Mock1");

    let kaggle = ComposioKaggleAdapter::new(composio.clone());
    let k_hits = kaggle.search("llm eval", 3).await.unwrap();
    assert_eq!(k_hits.len(), 1);
    assert_eq!(k_hits[0].locator, "https://www.kaggle.com/datasets/mockorg/llm-eval-bench");

    // 5. Twitter EXPIRED -> OptionalUnconfigured -> flip to ACTIVE -> auto-activates with 0 code changes!
    let tw_before = descs
        .iter()
        .find(|d| d.id == "composio:twitter")
        .expect("twitter descriptor");
    assert_eq!(tw_before.health, HealthStatus::OptionalUnconfigured);

    twitter_active.store(true, Ordering::SeqCst);
    composio.invalidate_cache();
    let descs_after = registry.descriptors_resolved().await;
    let tw_after = descs_after
        .iter()
        .find(|d| d.id == "composio:twitter")
        .expect("twitter descriptor after activation");
    assert_eq!(tw_after.health, HealthStatus::Ok);

    let tw_adapter = ComposioTwitterAdapter::new(composio.clone());
    let tw_hits = tw_adapter.search("tokio", 3).await.unwrap();
    assert_eq!(tw_hits.len(), 1);
    assert_eq!(tw_hits[0].locator, "https://x.com/i/web/status/1900000000000000001");

    srv.abort();
}

// === v0.2.4 Contract Tests: Open Guard, Raw GitHub, Plain-Text Stage 1, Reddit, TikHub, JSON Ergonomics ===

#[tokio::test]
async fn test_v024_open_locator_md_guard_and_stage1_plain_text_preservation() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let exa_calls = Arc::new(AtomicUsize::new(0));
    let firecrawl_calls = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{}", addr);

    let exa_srv = exa_calls.clone();
    let fc_srv = firecrawl_calls.clone();
    let srv = tokio::spawn(async move {
        for _ in 0..24 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let exa_c = exa_srv.clone();
            let fc_c = fc_srv.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                let (status, ct, body) = if target == "/docs/note.md" {
                    // Intentionally < 180 chars with <tag> placeholders, indentation, blank lines, and CRLF
                    (
                        "200 OK",
                        "text/markdown; charset=utf-8",
                        "# Sleep Checklist\r\n\r\nPass <device> to helper:\r\n    fn wake<T>(x: T) {}\r\n"
                            .to_string(),
                    )
                } else if target == "/files/settings.toml" {
                    (
                        "200 OK",
                        "application/octet-stream",
                        "[power]\r\nsleep_mode = \"deep\"\r\n".to_string(),
                    )
                } else if target == "/disguised.md" {
                    let long = "Rendered HTML body paragraph with enough text for Stage 1. ".repeat(6);
                    (
                        "200 OK",
                        "text/html; charset=utf-8",
                        format!(
                            "<!DOCTYPE html><html><head><title>Not Markdown</title></head><body><p>{}</p></body></html>",
                            long
                        ),
                    )
                } else if target.starts_with("/exa/") {
                    exa_c.fetch_add(1, Ordering::SeqCst);
                    ("500 Internal Server Error", "application/json", "{}".to_string())
                } else if target.starts_with("/composio/") {
                    fc_c.fetch_add(1, Ordering::SeqCst);
                    ("500 Internal Server Error", "application/json", "{}".to_string())
                } else {
                    ("404 Not Found", "text/plain", "not found".to_string())
                };

                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    ct,
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 1. Remote http://.../*.md MUST NOT be hijacked by Obsidian and MUST preserve plain Markdown (< 180 chars, 0 Exa/Firecrawl calls)
    let tmp = tempfile::tempdir().unwrap();
    let mut secret_map = std::collections::HashMap::new();
    secret_map.insert("EXA_API_KEY".to_string(), "mock-exa-key".to_string());
    secret_map.insert("COMPOSIO_API_KEY".to_string(), "mock-composio-key".to_string());
    let secrets = SecretStore::from_in_memory(secret_map);
    let composio = Arc::new(ComposioClient::with_config(
        secrets.clone(),
        format!("{}/composio", base),
        tmp.path().to_path_buf(),
        ProfileConfig::default(),
    ));
    let exa = Arc::new(
        ExaDirectAdapter::with_api_base(secrets.clone(), format!("{}/exa", base))
            .with_mcporter_fallback(false),
    );
    let registry = SourceRegistry::with_composio_and_exa(
        secrets.clone(),
        std::collections::HashMap::new(),
        RemoteHubClient::disabled(secrets.clone()),
        composio,
        exa,
    );

    let md_url = format!("{}/docs/note.md", base);
    let opened_md = registry.open_locator(&md_url, None).await.unwrap();
    assert_eq!(opened_md.source, "http_fetch");
    assert_eq!(opened_md.title, "Sleep Checklist");
    assert!(opened_md.content.contains("Pass <device> to helper:"));
    assert!(opened_md.content.contains("    fn wake<T>(x: T) {}"));
    assert!(opened_md.content.contains("\n\n"));
    assert!(!opened_md.content.contains("\r\n"));
    assert_eq!(exa_calls.load(Ordering::SeqCst), 0);
    assert_eq!(firecrawl_calls.load(Ordering::SeqCst), 0);

    // Extension-matched plain-text (.toml) with no `# ` heading falls back title to final_url
    let toml_url = format!("{}/files/settings.toml", base);
    let opened_toml = registry.open_locator(&toml_url, None).await.unwrap();
    assert_eq!(opened_toml.source, "http_fetch");
    assert_eq!(opened_toml.title, toml_url);
    assert_eq!(opened_toml.content, "[power]\nsleep_mode = \"deep\"");
    assert_eq!(exa_calls.load(Ordering::SeqCst), 0);

    // HTML payload served at a .md path still goes through HTML cleanup
    let html_url = format!("{}/disguised.md", base);
    let opened_html = registry.open_locator(&html_url, None).await.unwrap();
    assert_eq!(opened_html.source, "http_fetch");
    assert_eq!(opened_html.title, "Not Markdown");
    assert!(!opened_html.content.contains("<p>"));

    // 2. Local .md file still dispatches to obsidian_qmd, while remote .md with identical basename still fetches over HTTP
    let vault_tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        vault_tmp.path().join("note.md"),
        "# Vault Note\nLocal vault body.\n",
    )
    .unwrap();
    let obs = ObsidianQmdAdapter::with_vault_root_and_remote(
        Some(vault_tmp.path().to_path_buf()),
        RemoteHubClient::disabled(secrets.clone()),
    );
    let obs_registry = SourceRegistry::with_custom_obsidian(
        secrets.clone(),
        std::collections::HashMap::new(),
        RemoteHubClient::disabled(secrets),
        obs,
    );
    let local_opened = obs_registry.open_locator("note.md", None).await.unwrap();
    assert_eq!(local_opened.source, "obsidian_qmd");
    assert!(local_opened.content.contains("Local vault body."));

    let remote_opened = obs_registry.open_locator(&md_url, None).await.unwrap();
    assert_eq!(remote_opened.source, "http_fetch");
    assert_eq!(remote_opened.title, "Sleep Checklist");

    srv.abort();
}

#[tokio::test]
async fn test_v024_raw_githubusercontent_parsing_and_rest_open() {
    // Both /refs/(heads|tags)/<ref>/<path> and /<ref>/<path> with optional ?query & #fragment
    assert_eq!(
        parse_raw_github_locator(
            "https://raw.githubusercontent.com/olofd/omarchy-macbookpro-a1706/refs/heads/main/docs/05-sleep.md?raw=1#top"
        ),
        Some(RawGitHubLocator {
            owner: "olofd".into(),
            repo: "omarchy-macbookpro-a1706".into(),
            git_ref: "main".into(),
            path: "docs/05-sleep.md".into(),
        })
    );
    assert_eq!(
        parse_raw_github_locator(
            "https://raw.githubusercontent.com/acme/wrr/refs/tags/v0.2.4/README.md#install"
        ),
        Some(RawGitHubLocator {
            owner: "acme".into(),
            repo: "wrr".into(),
            git_ref: "v0.2.4".into(),
            path: "README.md".into(),
        })
    );
    assert_eq!(
        parse_raw_github_locator(
            "https://raw.githubusercontent.com/olofd/omarchy-macbookpro-a1706/main/docs/05-sleep.md?token=mock#L5"
        ),
        Some(RawGitHubLocator {
            owner: "olofd".into(),
            repo: "omarchy-macbookpro-a1706".into(),
            git_ref: "main".into(),
            path: "docs/05-sleep.md".into(),
        })
    );
    assert!(parse_raw_github_locator(
        "https://raw.githubusercontent.com/acme/wrr/refs/heads/main/"
    )
    .is_none());
    assert!(parse_raw_github_locator("https://github.com/acme/wrr/blob/main/README.md").is_none());

    // Mock GitHub REST Contents raw endpoint verifies Accept header & metadata.kind = "raw_file"
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let api_base = format!("http://{}", addr);

    let srv = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let low = req.to_ascii_lowercase();
                let ok = low.contains("accept: application/vnd.github.raw+json")
                    && low.contains("authorization: bearer mock-gh-token")
                    && target == "/repos/acme/wrr/contents/docs/05-sleep.md?ref=main";
                let (status, body) = if ok {
                    (
                        "200 OK",
                        "# Sleep Notes\r\n\r\nUse <kernel_param> in GRUB:\r\n    mem_sleep_default=deep\r\n",
                    )
                } else {
                    ("404 Not Found", "unexpected request")
                };
                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut map = std::collections::HashMap::new();
    map.insert("GITHUB_TOKEN".to_string(), "mock-gh-token".to_string());
    let secrets = SecretStore::from_in_memory(map);
    let gh = GitHubAdapter::with_api_base(secrets, &api_base, None);

    let opened = gh
        .open(
            "https://raw.githubusercontent.com/acme/wrr/main/docs/05-sleep.md?raw=1#L1",
            None,
        )
        .await
        .unwrap();
    assert_eq!(opened.source, "github");
    assert_eq!(opened.metadata["kind"], json!("raw_file"));
    assert_eq!(opened.metadata["owner"], json!("acme"));
    assert_eq!(opened.metadata["repo"], json!("wrr"));
    assert_eq!(opened.metadata["git_ref"], json!("main"));
    assert_eq!(opened.metadata["path"], json!("docs/05-sleep.md"));
    assert!(opened.content.contains("<kernel_param>"));
    assert!(opened.content.contains("    mem_sleep_default=deep"));
    assert!(!opened.content.contains("\r\n"));

    srv.abort();
}

#[tokio::test]
async fn test_v024_composio_reddit_listings_restrict_sr_and_429_cache_preserving_backoff() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. Composio v3 post_listing + comments_listing parsing (t3 + created_utc, t1 + nested replies, skip "more")
    let post_url = "https://www.reddit.com/r/linux_on_mac/comments/1uvc8w4/macbookpro142_suspend/";
    let listing_payload = json!({
        "successful": true,
        "data": {
            "post_listing": {
                "kind": "Listing",
                "data": {
                    "children": [{
                        "kind": "t3",
                        "data": {
                            "title": "MacBookPro14,2 Kubuntu 26.04 suspend",
                            "subreddit": "linux_on_mac",
                            "subreddit_name_prefixed": "r/linux_on_mac",
                            "author": "mac_dev",
                            "score": 64,
                            "num_comments": 12,
                            "selftext": "Deep sleep works after disabling wake triggers.",
                            "created_utc": 1733688000.0
                        }
                    }]
                }
            },
            "comments_listing": {
                "kind": "Listing",
                "data": {
                    "children": [
                        {
                            "kind": "t1",
                            "data": {
                                "author": "kernel_hacker",
                                "score": 21,
                                "body": "Verify /proc/acpi/wakeup for XHC1.",
                                "replies": {
                                    "kind": "Listing",
                                    "data": {
                                        "children": [
                                            {
                                                "kind": "t1",
                                                "data": {
                                                    "author": "mac_dev",
                                                    "score": 8,
                                                    "body": "Disabling XHC1 fixed instant wake!",
                                                    "replies": ""
                                                }
                                            },
                                            {
                                                "kind": "more",
                                                "data": { "count": 4, "children": ["ignored_more_1"] }
                                            }
                                        ]
                                    }
                                }
                            }
                        },
                        {
                            "kind": "more",
                            "data": { "count": 9, "children": ["ignored_more_2"] }
                        }
                    ]
                }
            }
        }
    });
    let parsed =
        ComposioRedditAdapter::parse_comments_open_response(post_url, &listing_payload, None)
            .unwrap();
    assert_eq!(parsed.source, "composio:reddit");
    assert_eq!(parsed.title, "MacBookPro14,2 Kubuntu 26.04 suspend");
    assert_eq!(
        parsed.published_at.as_deref(),
        Some("2024-12-08T20:00:00+00:00")
    );
    assert!(parsed.content.contains("# MacBookPro14,2 Kubuntu 26.04 suspend"));
    assert!(parsed
        .content
        .contains("r/linux_on_mac | u/mac_dev | score=64 | comments=12"));
    assert!(parsed
        .content
        .contains("Deep sleep works after disabling wake triggers."));
    assert!(parsed
        .content
        .contains("- u/kernel_hacker (score=21): Verify /proc/acpi/wakeup for XHC1."));
    assert!(parsed
        .content
        .contains("  - u/mac_dev (score=8): Disabling XHC1 fixed instant wake!"));
    assert!(!parsed.content.contains("ignored_more_1"));
    assert!(!parsed.content.contains("ignored_more_2"));

    // Backward compatibility with legacy flat mock payload
    let legacy_payload = json!({
        "successful": true,
        "data": {
            "comments": [{
                "author": "legacy_user",
                "score": 7,
                "body": "Legacy mock format still works."
            }]
        }
    });
    let parsed_legacy =
        ComposioRedditAdapter::parse_comments_open_response(post_url, &legacy_payload, None)
            .unwrap();
    assert_eq!(parsed_legacy.title, post_url);
    assert!(parsed_legacy
        .content
        .contains("- u/legacy_user (score=7): Legacy mock format still works."));

    // 2. Retry classification distinguishes 429 rate-limit from discovery refresh & fatal errors
    assert_eq!(
        inspect_composio_execute_response(429, &json!({"error": "Too Many Requests"}))
            .unwrap_err()
            .0,
        ComposioRetryKind::RateLimitBackoff
    );
    assert_eq!(
        inspect_composio_execute_response(
            200,
            &json!({"successful": false, "error": "rate limit exceeded"})
        )
        .unwrap_err()
        .0,
        ComposioRetryKind::RateLimitBackoff
    );
    assert_eq!(
        inspect_composio_execute_response(
            200,
            &json!({"successful": true, "data": {"results": {"message": "Forbidden"}}})
        )
        .unwrap_err()
        .0,
        ComposioRetryKind::RefreshDiscovery
    );
    assert_eq!(
        inspect_composio_execute_response(200, &json!({"successful": false, "error": "fatal"}))
            .unwrap_err()
            .0,
        ComposioRetryKind::None
    );

    // 3. End-to-end mock server: search sends restrict_sr: false, retries once on 429 WITHOUT invalidating discovery cache,
    //    and open_locator dispatches Reddit URL directly to composio:reddit
    let connected_accounts_calls = Arc::new(AtomicUsize::new(0));
    let search_calls = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{}", addr);

    let ca_srv = connected_accounts_calls.clone();
    let s_srv = search_calls.clone();
    let open_payload_srv = listing_payload.to_string();
    let srv = tokio::spawn(async move {
        for _ in 0..24 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let ca = ca_srv.clone();
            let sc = s_srv.clone();
            let open_body = open_payload_srv.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body_part = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");

                let (status, resp_body) = if target.starts_with("/connected_accounts") {
                    ca.fetch_add(1, Ordering::SeqCst);
                    (
                        "200 OK",
                        json!({
                            "items": [{
                                "id": "acct_mock_reddit_v024",
                                "user_id": "user_mock_v024",
                                "status": "ACTIVE",
                                "created_at": "2026-12-08T01:00:00Z",
                                "toolkit": { "slug": "reddit" }
                            }]
                        })
                        .to_string(),
                    )
                } else if target == "/tools/REDDIT_SEARCH_ACROSS_SUBREDDITS" {
                    (
                        "200 OK",
                        json!({ "slug": "REDDIT_SEARCH_ACROSS_SUBREDDITS", "version": "20261201_01" })
                            .to_string(),
                    )
                } else if target == "/tools/REDDIT_RETRIEVE_POST_COMMENTS" {
                    (
                        "200 OK",
                        json!({
                            "slug": "REDDIT_RETRIEVE_POST_COMMENTS",
                            "version": "20261201_01",
                            "input_parameters": {
                                "properties": { "article": { "type": "string" } },
                                "required": ["article"]
                            }
                        })
                        .to_string(),
                    )
                } else if target == "/tools/execute/REDDIT_SEARCH_ACROSS_SUBREDDITS" {
                    let parsed: serde_json::Value =
                        serde_json::from_str(body_part).unwrap_or_default();
                    assert_eq!(parsed["arguments"]["restrict_sr"], json!(false));
                    if sc.fetch_add(1, Ordering::SeqCst) == 0 {
                        (
                            "429 Too Many Requests",
                            json!({ "error": "Too Many Requests" }).to_string(),
                        )
                    } else {
                        (
                            "200 OK",
                            json!({
                                "successful": true,
                                "data": {
                                    "search_results": {
                                        "data": {
                                            "children": [{
                                                "data": {
                                                    "title": "MacBookPro14,2 Linux suspend",
                                                    "permalink": "/r/linux_on_mac/comments/1uvc8w4/macbookpro142_suspend/",
                                                    "subreddit": "linux_on_mac",
                                                    "selftext": "Deep sleep guide.",
                                                    "score": 64,
                                                    "num_comments": 12,
                                                    "created_utc": 1733688000
                                                }
                                            }]
                                        }
                                    }
                                }
                            })
                            .to_string(),
                        )
                    }
                } else if target == "/tools/execute/REDDIT_RETRIEVE_POST_COMMENTS" {
                    ("200 OK", open_body)
                } else {
                    ("404 Not Found", json!({"error": "not found"}).to_string())
                };

                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let mut map = std::collections::HashMap::new();
    map.insert("COMPOSIO_API_KEY".to_string(), "mock-composio-key".to_string());
    let secrets = SecretStore::from_in_memory(map);
    let composio = Arc::new(ComposioClient::with_config(
        secrets.clone(),
        &base,
        tmp.path().to_path_buf(),
        ProfileConfig::default(),
    ));
    let exa = Arc::new(ExaDirectAdapter::new(secrets.clone()).with_mcporter_fallback(false));
    let registry = SourceRegistry::with_composio_and_exa(
        secrets.clone(),
        std::collections::HashMap::new(),
        RemoteHubClient::disabled(secrets),
        composio.clone(),
        exa,
    );

    let reddit = ComposioRedditAdapter::new(composio);
    let hits = reddit
        .search("MacBookPro14,2 Linux suspend", 3)
        .await
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].locator, post_url);
    assert_eq!(hits[0].url.as_deref(), Some(post_url));
    assert_eq!(search_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        connected_accounts_calls.load(Ordering::SeqCst),
        1,
        "429 backoff must NOT invalidate discovery cache"
    );

    let opened_via_registry = registry.open_locator(post_url, None).await.unwrap();
    assert_eq!(opened_via_registry.source, "composio:reddit");
    assert_eq!(
        opened_via_registry.published_at.as_deref(),
        Some("2024-12-08T20:00:00+00:00")
    );
    assert!(opened_via_registry
        .content
        .contains("Disabling XHC1 fixed instant wake!"));

    srv.abort();
}

#[tokio::test]
async fn test_v024_tikhub_schemas_strict_mcp_errors_no_fake_primary_and_reddit_open() {
    // 1. TikHub Reddit uppercase RELEVANCE + non-time-locked TikHub YouTube
    let reddit = TikHubAdapter::reddit();
    assert_eq!(reddit.tool_ref(), "tikhub-reddit.reddit_app_fetch_dynamic_search");
    let r_args = reddit.build_args("MacBookPro14,2 Linux suspend");
    assert_eq!(r_args["sort"], json!("RELEVANCE"));
    assert_eq!(r_args["query"], json!("MacBookPro14,2 Linux suspend"));

    let youtube = TikHubAdapter::youtube();
    assert_eq!(
        youtube.tool_ref(),
        "tikhub-youtube.youtube_web_v2_get_general_search_v2"
    );
    let y_args = youtube.build_args("Linux suspend MacBookPro");
    assert_eq!(y_args["keyword"], json!("Linux suspend MacBookPro"));
    assert!(y_args.get("order_by").is_none());

    // 2. Strict MCP error interception (isError, "error", Pydantic "detail", "code" >= 400)
    assert!(validate_mcporter_response(
        "tikhub-reddit.reddit_app_fetch_dynamic_search",
        json!({"isError": true, "content": [{"type": "text", "text": "upstream failure"}]})
    )
    .is_err());
    assert!(validate_mcporter_response(
        "tikhub-reddit.reddit_app_fetch_dynamic_search",
        json!({"error": "invalid_arguments", "message": "bad sort"})
    )
    .is_err());
    assert!(validate_mcporter_response(
        "tikhub-reddit.reddit_app_fetch_dynamic_search",
        json!({
            "detail": {
                "detail": [{
                    "type": "literal_error",
                    "loc": ["query", "sort"],
                    "msg": "Input should be 'RELEVANCE'"
                }]
            }
        })
    )
    .is_err());
    assert!(validate_mcporter_response(
        "tikhub-reddit.reddit_app_fetch_post_details",
        json!({
            "content": [{
                "type": "text",
                "text": "{\"detail\":[{\"type\":\"validation_error\",\"loc\":[\"query\",\"post_id\"],\"msg\":\"invalid\"}]}"
            }]
        })
    )
    .is_err());
    assert!(validate_mcporter_response(
        "tikhub-youtube.youtube_web_v2_get_general_search_v2",
        json!({"code": 422, "message": "Unprocessable Entity", "data": null})
    )
    .is_err());
    assert!(validate_mcporter_response(
        "tikhub-youtube.youtube_web_v2_get_general_search_v2",
        json!({"code": 200, "data": {"videos": []}})
    )
    .is_ok());

    // 3. Search payload extraction & NO fabricated ?q= Primary item on empty results
    let search_payload = json!({
        "code": 200,
        "data": {
            "edges": [{
                "node": {
                    "post": {
                        "postTitle": "MacBookPro14,2 suspend tips",
                        "permalink": "/r/linux_on_mac/comments/1uvc8w4/macbookpro142/",
                        "createdAt": "2026-07-13T13:54:22.617000+0000",
                        "content": { "markdown": "Disable XHC1 wakeup before s2idle." }
                    }
                }
            }]
        }
    });
    let items = reddit.parse_search_payload(&search_payload, 5);
    assert_eq!(items.len(), 1);
    assert_eq!(
        items[0].locator,
        "https://www.reddit.com/r/linux_on_mac/comments/1uvc8w4/macbookpro142/"
    );
    assert_eq!(items[0].url.as_deref(), Some(items[0].locator.as_str()));
    assert_eq!(items[0].title, "MacBookPro14,2 suspend tips");
    assert!(items[0].snippet.contains("Disable XHC1 wakeup"));

    let empty_items = reddit.parse_search_payload(&json!({"code": 200, "data": {"edges": []}}), 5);
    assert!(
        empty_items.is_empty(),
        "empty search must NEVER fabricate ?q= Primary evidence"
    );

    // 4. tikhub-reddit::open parsing + adapter guards
    assert!(youtube
        .open("https://www.reddit.com/r/rust/comments/abc123/test/", None)
        .await
        .is_err());
    assert!(reddit.open("https://example.com/not-a-reddit-post", None).await.is_err());

    let details = json!({
        "code": 200,
        "data": {
            "postsInfoByIds": [{
                "id": "t3_1uvc8w4",
                "postTitle": "MacBookPro14,2 on Kubuntu 26.04",
                "subreddit": { "prefixedName": "r/linux_on_mac" },
                "authorInfo": { "name": "alice" },
                "score": 14,
                "commentCount": 2,
                "createdAt": "2026-07-13T13:54:22.617000+0000",
                "content": { "markdown": "Wi-Fi and suspend verified on Linux 7.x." }
            }]
        }
    });
    let comments = json!({
        "code": 200,
        "data": {
            "postInfoById": {
                "commentForest": {
                    "trees": [
                        {
                            "depth": 0,
                            "node": {
                                "authorInfo": { "name": "bob" },
                                "score": 6,
                                "content": { "markdown": "Confirmed working on 14,2." }
                            }
                        },
                        { "depth": 0, "node": null, "more": { "count": 3 } }
                    ]
                }
            }
        }
    });
    let opened = TikHubAdapter::parse_reddit_open_response(
        "https://www.reddit.com/r/linux_on_mac/comments/1uvc8w4/macbookpro142/",
        "t3_1uvc8w4",
        Some("linux_on_mac"),
        Some(&details),
        Some(&comments),
        None,
    )
    .unwrap();
    assert_eq!(opened.source, "tikhub-reddit");
    assert_eq!(opened.title, "MacBookPro14,2 on Kubuntu 26.04");
    assert_eq!(opened.metadata["post_id"], json!("t3_1uvc8w4"));
    assert!(opened.content.contains("Wi-Fi and suspend verified on Linux 7.x."));
    assert!(opened.content.contains("- u/bob (score=6): Confirmed working on 14,2."));
    assert!(opened.published_at.is_some());
}

#[tokio::test]
async fn test_v024_evidence_item_url_and_query_response_status_and_sources_used() {
    // 1. EvidenceItem.url is Some for http(s):// and None (omitted in JSON) otherwise, keeping locator untouched
    let https_item = EvidenceItem::new(
        "exa",
        "https://example.org/spec?v=2",
        "Spec",
        "Snippet",
        EvidenceTier::Primary,
        ReadDepth::SnippetOnly,
    );
    assert_eq!(https_item.locator, "https://example.org/spec?v=2");
    assert_eq!(https_item.url.as_deref(), Some("https://example.org/spec?v=2"));
    assert_eq!(
        serde_json::to_value(&https_item).unwrap()["url"],
        json!("https://example.org/spec?v=2")
    );

    let http_item = EvidenceItem::new(
        "http_fetch",
        "http://example.org/plain.md",
        "Plain",
        "Snippet",
        EvidenceTier::Primary,
        ReadDepth::FullText,
    );
    assert_eq!(http_item.url.as_deref(), Some("http://example.org/plain.md"));

    let obs_item = EvidenceItem::new(
        "obsidian_qmd",
        "obsidian://20-Areas/note.md",
        "Note",
        "Snippet",
        EvidenceTier::Primary,
        ReadDepth::PartialWindow,
    );
    assert_eq!(obs_item.locator, "obsidian://20-Areas/note.md");
    assert_eq!(obs_item.url, None);
    assert!(serde_json::to_value(&obs_item).unwrap().get("url").is_none());

    let linear_item = EvidenceItem::new(
        "linear",
        "ENG-123",
        "Issue",
        "Snippet",
        EvidenceTier::Primary,
        ReadDepth::SnippetOnly,
    );
    assert_eq!(linear_item.url, None);

    // 2. QueryResponse.sources_used ordered dedup union + status helpers
    let trace = vec![
        HopTrace {
            hop: 1,
            judge_backend: "heuristic".into(),
            planner_backend: "heuristic".into(),
            selected_sources: vec!["tikhub-reddit".into(), "composio:reddit".into()],
            dialect_queries: std::collections::BTreeMap::new(),
            raw_candidates: 2,
            scout_leads_extracted: 0,
            primary_fetches: 2,
            new_primary_families: 2,
            total_primary_families: 2,
            open_gaps_remaining: 0,
            decision: "continue".into(),
            reason: "ok".into(),
            latency_ms: 5,
            plan_ms: 0,
            fetch_ms: 5,
            judge_ms: 0,
            cost_usd: 0.0,
            attempts: 1,
            breaker_state: "closed".into(),
            actual_model: "unknown".into(),
            result_class: "observed".into(),
        },
        HopTrace {
            hop: 2,
            judge_backend: "heuristic".into(),
            planner_backend: "heuristic".into(),
            selected_sources: vec!["composio:reddit".into(), "github".into(), "tikhub-reddit".into()],
            dialect_queries: std::collections::BTreeMap::new(),
            raw_candidates: 1,
            scout_leads_extracted: 0,
            primary_fetches: 1,
            new_primary_families: 1,
            total_primary_families: 3,
            open_gaps_remaining: 0,
            decision: "stop".into(),
            reason: "sufficient".into(),
            latency_ms: 6,
            plan_ms: 0,
            fetch_ms: 6,
            judge_ms: 0,
            cost_usd: 0.0,
            attempts: 1,
            breaker_state: "closed".into(),
            actual_model: "unknown".into(),
            result_class: "observed".into(),
        },
    ];
    assert_eq!(
        QueryResponse::collect_sources_used(&trace),
        vec!["tikhub-reddit", "composio:reddit", "github"]
    );
    assert_eq!(QueryResponse::status_for_checkpoint(&None), "ok");
    assert_eq!(
        QueryResponse::status_for_checkpoint(&Some(HostCheckpoint::HeavyActionGate {
            action: "deep".into(),
            estimated_scope: "8 hops".into(),
            rationale: "gate".into(),
        })),
        "checkpoint"
    );

    // 3. End-to-end offline ResearchEngine verifies serialized status ("ok" vs "checkpoint") and sources_used
    let tmp = tempfile::tempdir().unwrap();
    let engine = ResearchEngine::new(JudgeMode::Heuristic).with_cache_dir(tmp.path());

    let ok_resp = engine
        .run_query_with_emitter(
            QueryOptions {
                question: "offline v024 ok test".into(),
                context: None,
                session_id: Some("v024_ok_session".into()),
                steering: None,
                judge_mode: JudgeMode::Heuristic,
                delivery_mode: DeliveryMode::Batch,
                explicit_sources: Some(vec![]),
                max_hops: 1,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status, "ok");
    assert!(ok_resp.checkpoint.is_none());
    assert!(ok_resp.sources_used.is_empty());

    let cp_resp = engine
        .run_query_with_emitter(
            QueryOptions {
                question: "offline v024 heavy checkpoint test".into(),
                context: None,
                session_id: Some("v024_cp_session".into()),
                steering: None,
                judge_mode: JudgeMode::Heuristic,
                delivery_mode: DeliveryMode::Batch,
                explicit_sources: Some(vec![]),
                max_hops: 8,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(cp_resp.status, "checkpoint");
    assert!(matches!(
        cp_resp.checkpoint,
        Some(HostCheckpoint::HeavyActionGate { .. })
    ));
}

// === v0.3.0 Contract Tests: L0/SSRF, FxEmbed x_public, bilibili_public, web_extract guard, Monid REST ===

async fn read_mock_http_request(stream: &mut TcpStream) -> (String, String) {
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 2048];
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;

    loop {
        match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    if buf.len() >= end + content_len {
                        break;
                    }
                }
            }
        }
    }

    let raw = String::from_utf8_lossy(&buf).into_owned();
    let target = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();
    let body = header_end
        .map(|end| {
            let body_end = (end + content_len).min(buf.len());
            String::from_utf8_lossy(&buf[end..body_end]).into_owned()
        })
        .unwrap_or_default();
    (target, body)
}

#[tokio::test]
async fn test_v030_l0_22_platforms_ssrf_tun_and_sensitive_param_redaction() {
    use wrr::sources::l0;
    use wrr::types::OpenOptions;

    async fn mock_short_resolver(url: String) -> Result<String, l0::L0Error> {
        if url.contains("b23.tv/demo123") {
            Ok("https://www.bilibili.com/video/BV1GJ411x7h7?p=2&vd_source=secret_track".into())
        } else if url.contains("substack.com/home/post/") {
            Ok("https://stratechery.substack.com/p/ai-and-hardware?utm_source=digest".into())
        } else {
            Err(l0::L0Error::RedirectFailed("offline resolver".into()))
        }
    }

    // 1. All 22 platforms recognition + Substack + X article + Bilibili ?p=
    let cases = [
        ("https://www.bilibili.com/video/BV1GJ411x7h7?p=2&vd_source=abc&spm_id_from=333", "bilibili", "BV1GJ411x7h7", "https://www.bilibili.com/video/BV1GJ411x7h7?p=2"),
        ("https://b23.tv/demo123", "bilibili", "BV1GJ411x7h7", "https://www.bilibili.com/video/BV1GJ411x7h7?p=2"),
        ("https://www.douyin.com/video/7312345678901234567", "douyin", "7312345678901234567", "https://www.douyin.com/video/7312345678901234567"),
        ("https://www.instagram.com/p/DUajw4YkorV/?igshid=track", "instagram", "DUajw4YkorV", "https://www.instagram.com/p/DUajw4YkorV/"),
        ("https://www.kuaishou.com/short-video/3x73wr9tdt7nxqy?shareMethod=copy", "kuaishou", "3x73wr9tdt7nxqy", "https://www.kuaishou.com/short-video/3x73wr9tdt7nxqy"),
        ("https://www.lemon8-app.com/7361926875709129222", "lemon8", "7361926875709129222", "https://www.lemon8-app.com/7361926875709129222"),
        ("https://www.linkedin.com/posts/satyanadella_copilot-activity-7042173521503830016-yQJl", "linkedin", "posts/satyanadella_copilot-activity-7042173521503830016-yQJl", "https://www.linkedin.com/posts/satyanadella_copilot-activity-7042173521503830016-yQJl/"),
        ("https://arxiv.org/pdf/2401.00001.pdf?utm_source=x", "pdf", "https://arxiv.org/pdf/2401.00001.pdf", "https://arxiv.org/pdf/2401.00001.pdf"),
        ("https://h5.pipix.com/item/7411193113223371043", "pipixia", "7411193113223371043", "https://h5.pipix.com/item/7411193113223371043"),
        ("https://old.reddit.com/r/rust/comments/1ojnh50/title/?utm_medium=web", "reddit", "1ojnh50", "https://www.reddit.com/comments/1ojnh50"),
        ("https://t.me/durov/510", "telegram", "durov/510", "https://t.me/durov/510"),
        ("https://www.threads.com/@taylorswift/post/DPVUglOjOUu", "threads", "DPVUglOjOUu", "https://www.threads.com/post/DPVUglOjOUu"),
        ("https://www.tiktok.com/@angelinazhq/video/7339393672959757570?utm_source=t", "tiktok", "7339393672959757570", "https://www.tiktok.com/@_/video/7339393672959757570"),
        ("https://www.toutiao.com/article/7450114952884503059/", "toutiao", "7450114952884503059", "https://www.toutiao.com/article/7450114952884503059/"),
        ("https://mp.weixin.qq.com/s/TSNQKkRpN1qbKsT7BvzqIw?utm_source=wx#rd", "wechat", "TSNQKkRpN1qbKsT7BvzqIw", "https://mp.weixin.qq.com/s/TSNQKkRpN1qbKsT7BvzqIw"),
        ("https://channels.weixin.qq.com/platform/post/feed/14941130915890399732", "wechat_channels", "14941130915890399732", "https://channels.weixin.qq.com/platform/post/feed/14941130915890399732"),
        ("https://weibo.com/1404376560/z0JH2lOMb?utm_source=wb", "weibo", "z0JH2lOMb", "https://m.weibo.cn/status/z0JH2lOMb"),
        ("https://x.com/alice/status/1900000000000000001?s=20&twclid=99", "x", "1900000000000000001", "https://x.com/i/web/status/1900000000000000001"),
        ("https://www.xiaohongshu.com/discovery/item/64a1b2c3d4e5f60718293a4b?xsec_token=SECRET_XHS_TOK&xsec_source=pc_share&utm_source=share", "xiaohongshu", "64a1b2c3d4e5f60718293a4b", "https://www.xiaohongshu.com/explore/64a1b2c3d4e5f60718293a4b"),
        ("https://www.ixigua.com/7354954305222377999", "xigua", "7354954305222377999", "https://www.ixigua.com/7354954305222377999"),
        ("https://youtu.be/dQw4w9WgXcQ?si=track123", "youtube", "dQw4w9WgXcQ", "https://www.youtube.com/watch?v=dQw4w9WgXcQ"),
        ("https://zhuanlan.zhihu.com/p/678901234?utm_psn=123", "zhihu", "article:678901234", "https://zhuanlan.zhihu.com/p/678901234"),
        ("https://open.substack.com/pub/stratechery/p/ai-and-hardware?utm_source=newsletter", "generic_web", "https://stratechery.substack.com/p/ai-and-hardware", "https://stratechery.substack.com/p/ai-and-hardware"),
    ];
    let mut seen_platforms = std::collections::HashSet::new();
    for (raw, expected_src, expected_id, expected_canon) in cases {
        let rec = l0::recognize_url_with_resolver(raw, true, mock_short_resolver)
            .await
            .unwrap();
        assert_eq!(rec.source_id, expected_src, "mismatch for {}", raw);
        assert_eq!(rec.canonical_id, expected_id, "id mismatch for {}", raw);
        assert_eq!(rec.canonical_url, expected_canon, "canon mismatch for {}", raw);
        seen_platforms.insert(rec.source_id);
    }
    assert_eq!(seen_platforms.len(), 22, "expected all 22 L0 platforms");

    // 2. XHS sensitive params isolated from canonical_url/disk metadata, retained ONLY in ephemeral fetch_url
    let xhs_rec = l0::recognize_url_with_resolver(
        "https://www.xiaohongshu.com/discovery/item/64a1b2c3d4e5f60718293a4b?xsec_token=SECRET_XHS_TOK&xsec_source=pc_share&utm_source=x",
        false,
        mock_short_resolver,
    )
    .await
    .unwrap();
    assert!(xhs_rec.has_sensitive_params);
    assert!(xhs_rec.fetch_url.contains("xsec_token=SECRET_XHS_TOK"));
    assert!(!xhs_rec.fetch_url.contains("utm_source"));
    let disk_meta = xhs_rec.to_metadata_json(false);
    assert!(!disk_meta.to_string().contains("SECRET_XHS_TOK"));
    assert!(!disk_meta.to_string().contains("xsec_source"));
    let ephemeral_meta = xhs_rec.to_metadata_json(true);
    assert!(ephemeral_meta["fetch_url"]
        .as_str()
        .unwrap()
        .contains("SECRET_XHS_TOK"));

    // 3. SSRF blocking vs TUN 198.18.0.0/15 allowance + single-label block
    for bad in [
        "http://127.0.0.1/secret",
        "http://localhost:18991/v1/health",
        "http://internal-nas/admin",
        "https://user:pass@x.com/alice/status/1",
        "http://169.254.169.254/latest/meta-data",
    ] {
        assert!(
            matches!(l0::validate_public_url_sync(bad), Err(l0::L0Error::SsrfBlocked(_))),
            "expected SSRF block for {}",
            bad
        );
    }
    assert!(l0::is_tun_fake_ip("198.18.0.1".parse().unwrap()));
    assert!(!l0::is_public_ip("198.18.0.1".parse().unwrap()));

    // 4. `open_locator_with_options` with `--l0-only` returns `source: "l0_normalize"` and zero network body fetch
    let empty_secrets = SecretStore::from_in_memory(std::collections::HashMap::new());
    let reg = SourceRegistry::new_local_only(empty_secrets.clone(), std::collections::HashMap::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let loopback_url = format!("http://{}/article?xsec_token=TOP_SECRET&keep=1", listener.local_addr().unwrap());
    assert!(
        reg.open_locator_with_options(
            "http://127.0.0.1:18991/private",
            OpenOptions {
                l0_only: true,
                ..Default::default()
            }
        )
        .await
        .is_err(),
        "production SourceRegistry must block loopback SSRF even in --l0-only"
    );
    let test_reg = SourceRegistry::new_local_only(
        empty_secrets,
        std::collections::HashMap::new(),
    )
    .with_allow_loopback_http(true);
    let l0_resp = test_reg
        .open_locator_with_options(
            &loopback_url,
            OpenOptions {
                l0_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(l0_resp.source, "l0_normalize");
    assert!(!l0_resp.locator.contains("TOP_SECRET"));
    assert!(!l0_resp.canonical_key.contains("TOP_SECRET"));
    assert_eq!(l0_resp.metadata["l0"]["source_id"], json!("generic_web"));
    assert_eq!(l0_resp.metadata["l0"]["has_sensitive_params"], json!(true));
    assert!(l0_resp.metadata["l0"]["canonical_url"]
        .as_str()
        .unwrap()
        .contains("keep=1"));
    assert!(!l0_resp.metadata["l0"]["fetch_url"]
        .as_str()
        .unwrap()
        .contains("TOP_SECRET"));

    // 5. Feedback sanitizer scrubs monid keys + xsec_token/xsec_source + bearer tokens
    let scrubbed = sanitize_feedback_text(
        "Failed with Authorization: Bearer monid_secret_mock_token_12345 on https://www.xiaohongshu.com/explore/abc?xsec_token=SECRET_TK&xsec_source=pc_feed",
    );
    assert!(!scrubbed.contains("monid_secret_mock_token_12345"));
    assert!(!scrubbed.contains("SECRET_TK"));
    assert!(!scrubbed.contains("pc_feed"));
}

#[tokio::test]
async fn test_v030_x_public_5_layers_draftjs_and_identity_binding() {
    use wrr::sources::x_public::{
        XPublicClient, FXEMBED_COMPLETENESS_PROOF, FXEMBED_EVIDENCE_SEMANTICS,
    };
    use wrr::types::{OpenDepth, OpenOptions};

    let tid = "2131293738903433657";
    let aid = "987654321000";
    let wrong_aid = "111111111111";

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());

    let srv = tokio::spawn(async move {
        for _ in 0..24 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (target, _) = read_mock_http_request(&mut stream).await;
                let (status, body) = if target == format!("/2/status/{}", tid) {
                    (
                        "200 OK",
                        json!({
                            "code": 200,
                            "status": {
                                "id": tid,
                                "url": format!("https://x.com/alice_dev/status/{}", tid),
                                "text": "Full architectural analysis.",
                                "author": {
                                    "id": "42",
                                    "name": "Alice Dev",
                                    "screen_name": "alice_dev",
                                    "avatar_url": "https://pbs.twimg.com/profile_images/1/a.jpg"
                                },
                                "replies": 12,
                                "reposts": 5,
                                "likes": 88,
                                "views": 4200,
                                "created_at": "Fri Dec 11 04:02:14 +0000 2026",
                                "created_timestamp": 1765425734,
                                "article": {
                                    "id": aid,
                                    "title": "Rust WRR Social Fusion Architecture",
                                    "content": {
                                        "blocks": [
                                            {"type": "header-one", "text": "Overview", "entityRanges": []},
                                            {
                                                "type": "unstyled",
                                                "text": "🚀 Bold link here.",
                                                "entityRanges": [{"offset": 8, "length": 4, "key": 0}],
                                                "inlineStyleRanges": [{"offset": 3, "length": 4, "style": "BOLD"}]
                                            }
                                        ],
                                        "entityMap": [
                                            {"key": "0", "value": {"type": "LINK", "data": {"url": "https://example.org/wrr"}}}
                                        ]
                                    }
                                }
                            }
                        })
                        .to_string(),
                    )
                } else if target.starts_with(&format!("/2/conversation/{}", tid)) {
                    (
                        "200 OK",
                        json!({
                            "code": 200,
                            "replies": [
                                {"id": "701", "text": "Great writeup!", "author": {"id": "91", "name": "Bob", "screen_name": "bob_reader"}, "likes": 9}
                            ]
                        })
                        .to_string(),
                    )
                } else if target == "/2/profile/alice_dev" {
                    (
                        "200 OK",
                        json!({
                            "code": 200,
                            "user": {
                                "id": "42",
                                "screen_name": "alice_dev",
                                "name": "Alice Dev",
                                "description": "Systems engineer.",
                                "followers": 3200,
                                "following": 140,
                                "verification": {"verified": true}
                            }
                        })
                        .to_string(),
                    )
                } else if target.starts_with("/2/profile/alice_dev/statuses") {
                    (
                        "200 OK",
                        json!({
                            "code": 200,
                            "results": [
                                {"id": "801", "text": "Earlier systems note", "author": {"id": "42", "screen_name": "alice_dev"}, "likes": 15}
                            ]
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", json!({"code": 404}).to_string())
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

    let empty_secrets = SecretStore::from_in_memory(std::collections::HashMap::new());
    let xp = Arc::new(XPublicClient::with_mock_base(&base));
    let reg = SourceRegistry::new_local_only(empty_secrets, std::collections::HashMap::new())
        .with_x_public(xp.clone());

    // 1. Standard depth opens detail + article + page-1 comments
    let std_resp = reg
        .open_locator_with_options(
            &format!("https://x.com/alice_dev/status/{}", tid),
            OpenOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(std_resp.source, "x_public");
    assert_eq!(std_resp.metadata["provider"], json!("x_public"));
    assert_eq!(std_resp.metadata["platform"], json!("x"));
    assert_eq!(std_resp.metadata["depth"], json!("standard"));
    assert!(std_resp.metadata["layers"].get("detail").is_some());
    assert!(std_resp.metadata["layers"].get("article").is_some());
    assert!(std_resp.metadata["layers"].get("comments").is_some());
    assert!(std_resp.metadata["layers"].get("author_profile").is_none());
    assert_eq!(
        std_resp.metadata["layers"]["article"]["coverage"]["evidence_semantics"],
        json!(FXEMBED_EVIDENCE_SEMANTICS)
    );
    assert_eq!(
        std_resp.metadata["layers"]["article"]["coverage"]["completeness_proof"],
        json!(FXEMBED_COMPLETENESS_PROOF)
    );
    assert!(std_resp.content.contains("**Bold**"));
    assert!(std_resp.content.contains("[link](https://example.org/wrr)"));
    assert!(std_resp.content.contains("Great writeup!"));

    // 2. Deep depth fetches all 5 layers
    let deep_resp = reg
        .open_locator_with_options(
            &format!("https://x.com/i/status/{}", tid),
            OpenOptions {
                depth: OpenDepth::Deep,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(deep_resp.metadata["depth"], json!("deep"));
    for layer in [
        "detail",
        "article",
        "comments",
        "author_profile",
        "author_works",
    ] {
        assert!(
            deep_resp.metadata["layers"].get(layer).is_some(),
            "missing deep layer {}",
            layer
        );
    }
    assert!(deep_resp.content.contains("Earlier systems note"));

    // 3. Opaque `/i/article/{id}` with explicit `--source-status-id` succeeds for matching ID, rejects mismatch
    let art_ok = reg
        .open_locator_with_options(
            &format!("https://x.com/i/article/{}", aid),
            OpenOptions {
                layers: Some(vec!["article".to_string()]),
                source_status_id: Some(tid.to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(art_ok.metadata["layers"].get("article").is_some());

    let art_mismatch = reg
        .open_locator_with_options(
            &format!("https://x.com/i/article/{}", wrong_aid),
            OpenOptions {
                layers: Some(vec!["article".to_string()]),
                source_status_id: Some(tid.to_string()),
                ..Default::default()
            },
        )
        .await;
    assert!(
        art_mismatch.is_err(),
        "mismatched article_id MUST fail closed"
    );

    srv.abort();
}

#[tokio::test]
async fn test_v030_bilibili_public_multipart_and_fallback() {
    use wrr::sources::bilibili_public::BilibiliPublicClient;
    use wrr::types::OpenOptions;

    let bvid_ok = "BV1GJ411x7h7";
    let bvid_fail = "BV1xx411c7mD";

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());

    let srv = tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (target, _) = read_mock_http_request(&mut stream).await;
                let (status, ct, body) = if target.contains(bvid_ok) {
                    (
                        "200 OK",
                        "application/json",
                        json!({
                            "code": 0,
                            "data": {
                                "bvid": bvid_ok,
                                "aid": 170001,
                                "cid": 1001,
                                "title": "Bilibili Multi-Part Demo",
                                "desc": "Public video description",
                                "pubdate": 1700000000,
                                "duration": 210,
                                "owner": { "mid": 555, "name": "UP_Master" },
                                "pages": [
                                    { "page": 1, "cid": 1001, "part": "Intro", "duration": 90 },
                                    { "page": 2, "cid": 1002, "part": "Deep Dive", "duration": 120 }
                                ],
                                "stat": {
                                    "view": 9000,
                                    "like": 400,
                                    "reply": 35,
                                    "favorite": 120,
                                    "share": 18,
                                    "danmaku": 60,
                                    "coin": 85
                                }
                            }
                        })
                        .to_string(),
                    )
                } else if target.contains(bvid_fail) {
                    (
                        "200 OK",
                        "application/json",
                        json!({ "code": -404, "message": "not found" }).to_string(),
                    )
                } else {
                    (
                        "200 OK",
                        "text/plain",
                        "<html><body><h1>Fallback Body</h1><p>This is a fallback response used when API fails.</p></body></html>".to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: {}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    ct,
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let empty_secrets = SecretStore::from_in_memory(std::collections::HashMap::new());
    let bp = Arc::new(BilibiliPublicClient::with_api_base(&base));
    let reg = SourceRegistry::new_local_only(empty_secrets, std::collections::HashMap::new())
        .with_bilibili_public(bp.clone());

    let res = reg
        .open_locator_with_options(
            &format!("https://www.bilibili.com/video/{}?p=2&vd_source=track", bvid_ok),
            OpenOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(res.source, "bilibili_public");
    assert_eq!(res.metadata["provider"], json!("bilibili_public"));
    assert_eq!(res.metadata["platform"], json!("bilibili"));
    assert_eq!(res.metadata["layers"]["detail"]["kind"], json!("video"));
    assert_eq!(res.metadata["layers"]["detail"]["part"]["number"], json!(2));
    assert_eq!(res.metadata["layers"]["detail"]["part"]["cid"], json!(1002));
    assert_eq!(res.metadata["layers"]["detail"]["parts"], json!(2));
    assert_eq!(res.metadata["layers"]["detail"]["ids"]["aid"], json!(170001));
    assert!(res.content.contains("Deep Dive"));

    // Non-zero Bilibili JSON code must fail cleanly without panicking (and never write private secrets)
    let err_res = bp
        .open_bilibili(
            &wrr::sources::l0::L0Recognition {
                source_id: "bilibili".into(),
                canonical_id: bvid_fail.into(),
                canonical_url: format!("https://www.bilibili.com/video/{}", bvid_fail),
                fetch_url: format!("https://www.bilibili.com/video/{}", bvid_fail),
                content_kind: "video".into(),
                resolved_from: String::new(),
                has_sensitive_params: false,
            },
            &OpenOptions::default(),
        )
        .await;
    assert!(err_res.is_err());

    srv.abort();
}

#[tokio::test]
async fn test_v030_web_extract_verification_wall_fail_closed_and_no_og_updated_time() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wrr::sources::monid::MonidClient;
    use wrr::sources::web_extract::{parse_html_document, CaptchaRequiredError};
    use wrr::types::OpenOptions;

    // 1. Strict published_at precedence: NEVER adopt `og:updated_time` or `article:modified_time`
    let html_updated_only = r#"
        <html><head>
            <meta property="og:title" content="Strict Time Test">
            <meta property="og:updated_time" content="2026-12-10T10:00:00Z">
            <meta property="article:modified_time" content="2026-12-11T10:00:00Z">
        </head><body><article><p>Body text long enough for article extraction checks.</p></article></body></html>
    "#;
    let doc = parse_html_document(html_updated_only, "https://example.org/posts/note");
    assert_eq!(doc.published_at, None, "og:updated_time MUST NEVER be adopted as published_at");

    // 2. Verification wall fail-closed: 0 calls to Monid tinyfish, Exa, or Composio Firecrawl
    let monid_calls = Arc::new(AtomicUsize::new(0));
    let exa_calls = Arc::new(AtomicUsize::new(0));
    let fc_calls = Arc::new(AtomicUsize::new(0));
    let mc = monid_calls.clone();
    let ec = exa_calls.clone();
    let fcc = fc_calls.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());

    let srv = tokio::spawn(async move {
        for _ in 0..16 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mc = mc.clone();
            let ec = ec.clone();
            let fcc = fcc.clone();
            tokio::spawn(async move {
                let (target, _) = read_mock_http_request(&mut stream).await;
                let (status, ct, body) = if target == "/wechat-wall" {
                    (
                        "200 OK",
                        "text/html",
                        "<html><head><title>验证</title></head><body><div class='weui-msg'>当前环境异常，完成验证后即可继续访问。wappoc_appmsgcaptcha</div></body></html>".to_string(),
                    )
                } else if target.starts_with("/monid/") {
                    mc.fetch_add(1, Ordering::SeqCst);
                    ("500 Internal Server Error", "application/json", "{}".to_string())
                } else if target.starts_with("/exa/") {
                    ec.fetch_add(1, Ordering::SeqCst);
                    ("500 Internal Server Error", "application/json", "{}".to_string())
                } else if target.starts_with("/composio/") {
                    fcc.fetch_add(1, Ordering::SeqCst);
                    ("500 Internal Server Error", "application/json", "{}".to_string())
                } else {
                    ("404 Not Found", "text/plain", "not found".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: {}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    ct,
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let mut map = std::collections::HashMap::new();
    map.insert("EXA_API_KEY".into(), "mock-exa-key".into());
    map.insert("COMPOSIO_API_KEY".into(), "mock-composio-key".into());
    map.insert("MONID_API_KEY".into(), "monid_mock_key_0001".into());
    let secrets = SecretStore::from_in_memory(map);

    let monid = Arc::new(MonidClient::with_config(
        secrets.clone(),
        format!("{}/monid", base),
        tmp.path().to_path_buf(),
    ));
    let composio = Arc::new(ComposioClient::with_config(
        secrets.clone(),
        format!("{}/composio", base),
        tmp.path().to_path_buf(),
        ProfileConfig::default(),
    ));
    let exa = Arc::new(
        ExaDirectAdapter::with_api_base(secrets.clone(), format!("{}/exa", base))
            .with_mcporter_fallback(false),
    );
    let reg = SourceRegistry::with_composio_and_exa(
        secrets.clone(),
        std::collections::HashMap::new(),
        RemoteHubClient::disabled(secrets),
        composio,
        exa,
    )
    .with_monid(monid);

    let err = reg
        .open_locator_with_options(&format!("{}/wechat-wall", base), OpenOptions::default())
        .await
        .unwrap_err();
    assert!(
        err.downcast_ref::<CaptchaRequiredError>().is_some(),
        "expected CaptchaRequiredError, got {:?}",
        err
    );
    assert_eq!(monid_calls.load(Ordering::SeqCst), 0, "tinyfish must NOT run after captcha wall");
    assert_eq!(exa_calls.load(Ordering::SeqCst), 0, "Exa must NOT run after captcha wall");
    assert_eq!(fc_calls.load(Ordering::SeqCst), 0, "Firecrawl must NOT run after captcha wall");

    srv.abort();
}

#[tokio::test]
async fn test_v030_monid_zero_silent_spend_paid_gate_quota_stage15_and_routing() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wrr::decision::filter_unrequested_monid_fanout;
    use wrr::sources::monid::MonidClient;
    use wrr::types::OpenOptions;

    let run_calls = Arc::new(AtomicUsize::new(0));
    let free_fetch_calls = Arc::new(AtomicUsize::new(0));
    let exa_calls = Arc::new(AtomicUsize::new(0));
    let fc_calls = Arc::new(AtomicUsize::new(0));
    let rc = run_calls.clone();
    let ffc = free_fetch_calls.clone();
    let ec = exa_calls.clone();
    let fcc = fc_calls.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());

    let srv = tokio::spawn(async move {
        for _ in 0..40 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let rc = rc.clone();
            let ffc = ffc.clone();
            let ec = ec.clone();
            let fcc = fcc.clone();
            tokio::spawn(async move {
                let (target, body_part) = read_mock_http_request(&mut stream).await;
                let (status, ct, body) = if target == "/monid/v1/inspect" {
                    let parsed: serde_json::Value =
                        serde_json::from_str(&body_part).unwrap_or_default();
                    let ep = parsed["endpoint"].as_str().unwrap_or("");
                    if ep == "/free/fetch" {
                        (
                            "200 OK",
                            "application/json",
                            json!({
                                "provider": "tinyfish",
                                "endpoint": "/free/fetch",
                                "tags": ["free", "web"],
                                "price": { "type": "fixed", "amount": { "value": 0.0, "currency": "USD" } },
                                "method": "POST",
                                "input": { "body": { "properties": { "url": { "type": "string" } } } }
                            })
                            .to_string(),
                        )
                    } else {
                        (
                            "200 OK",
                            "application/json",
                            json!({
                                "provider": "tinyfish",
                                "endpoint": ep,
                                "tags": ["paid", "web"],
                                "price": { "type": "fixed", "amount": { "value": 0.03, "currency": "USD" } },
                                "method": "GET",
                                "input": { "queryParams": { "properties": { "query": { "type": "string" } } } }
                            })
                            .to_string(),
                        )
                    }
                } else if target == "/monid/v1/wallet/balance" {
                    (
                        "200 OK",
                        "application/json",
                        json!({
                            "balance": { "value": 1.0, "currency": "USD" },
                            "held": { "value": 0.0, "currency": "USD" }
                        })
                        .to_string(),
                    )
                } else if target == "/monid/v1/run" {
                    let parsed: serde_json::Value =
                        serde_json::from_str(&body_part).unwrap_or_default();
                    let ep = parsed["endpoint"].as_str().unwrap_or("");
                    if ep == "/free/fetch" {
                        ffc.fetch_add(1, Ordering::SeqCst);
                        (
                            "200 OK",
                            "application/json",
                            json!({
                                "runId": "run_tf_free_1",
                                "status": "COMPLETED",
                                "providerResponse": {
                                    "httpStatus": 200,
                                    "data": {
                                        "results": [{
                                            "title": "Rendered JS SPA",
                                            "markdown": "This is rich JavaScript-rendered page content recovered by Stage 1.5 tinyfish free fetch exceeding the 180-character completeness gate without consuming paid Exa or Firecrawl credits during open execution."
                                        }]
                                    }
                                }
                            })
                            .to_string(),
                        )
                    } else {
                        rc.fetch_add(1, Ordering::SeqCst);
                        ("200 OK", "application/json", json!({"runId": "run_unexpected", "status": "FAILED"}).to_string())
                    }
                } else if target == "/spa-thin" {
                    (
                        "200 OK",
                        "text/html",
                        "<html><body><div id='app'>Loading...</div></body></html>".to_string(),
                    )
                } else if target == "/rich.md" {
                    (
                        "200 OK",
                        "text/markdown",
                        "# Plain Markdown\n\nShort\n".to_string(),
                    )
                } else if target.starts_with("/exa/") {
                    ec.fetch_add(1, Ordering::SeqCst);
                    ("500 Internal Server Error", "application/json", "{}".to_string())
                } else if target.starts_with("/composio/") {
                    fcc.fetch_add(1, Ordering::SeqCst);
                    ("500 Internal Server Error", "application/json", "{}".to_string())
                } else {
                    ("404 Not Found", "text/plain", "not found".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: {}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    ct,
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let mut map = std::collections::HashMap::new();
    map.insert("EXA_API_KEY".into(), "mock-exa-key".into());
    map.insert("COMPOSIO_API_KEY".into(), "mock-composio-key".into());
    map.insert("MONID_API_KEY".into(), "monid_mock_key_0002".into());
    let secrets = SecretStore::from_in_memory(map);

    let monid = Arc::new(
        MonidClient::with_config(secrets.clone(), format!("{}/monid", base), tmp.path().to_path_buf())
            .with_poll_interval_ms(5),
    );
    let composio = Arc::new(ComposioClient::with_config(
        secrets.clone(),
        format!("{}/composio", base),
        tmp.path().to_path_buf(),
        ProfileConfig::default(),
    ));
    let exa = Arc::new(
        ExaDirectAdapter::with_api_base(secrets.clone(), format!("{}/exa", base))
            .with_mcporter_fallback(false),
    );
    let reg = SourceRegistry::with_composio_and_exa(
        secrets.clone(),
        std::collections::HashMap::new(),
        RemoteHubClient::disabled(secrets.clone()),
        composio,
        exa,
    )
    .with_monid(monid);

    // 1. monid:tinyfish_fetch & composio:firecrawl must NEVER appear in query source descriptors
    let desc_ids: Vec<String> = reg.descriptors().into_iter().map(|d| d.id).collect();
    assert!(!desc_ids.contains(&"monid:tinyfish_fetch".to_string()));
    assert!(!desc_ids.contains(&"composio:firecrawl".to_string()));
    assert!(desc_ids.contains(&"monid:x".to_string()));

    // 2. filter_unrequested_monid_fanout blocks indiscriminate fanout on generic/broad-social queries, preserves explicit platform cues
    let mut broad = vec![
        "exa".to_string(),
        "tikhub-xiaohongshu".to_string(),
        "monid:x".to_string(),
        "monid:reddit".to_string(),
        "monid:youtube".to_string(),
        "monid:tiktok".to_string(),
        "monid:instagram".to_string(),
        "monid:linkedin".to_string(),
        "monid:tinyfish_fetch".to_string(),
    ];
    filter_unrequested_monid_fanout("最新社交媒体出海运营总结", None, &mut broad);
    assert_eq!(broad, vec!["exa", "tikhub-xiaohongshu"]);

    let mut targeted = vec!["exa".to_string(), "monid:youtube".to_string(), "monid:tiktok".to_string()];
    filter_unrequested_monid_fanout("YouTube keynote comparison", None, &mut targeted);
    assert_eq!(targeted, vec!["exa", "monid:youtube"]);

    // 3. Explicit paid Monid endpoint without `--allow-paid-monid` pauses at HeavyActionGate (0 `/v1/run` calls)
    let engine = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, reg)
        .with_cache_dir(tmp.path());
    for spec in ["monid:tinyfish:/search", "monid:tinyfish:search"] {
        let cp = engine
            .run_query(QueryOptions {
                question: "rust async".into(),
                session_id: Some("monid_paid_gate_1".into()),
                judge_mode: JudgeMode::Heuristic,
                delivery_mode: DeliveryMode::Fast,
                explicit_sources: Some(vec![spec.into()]),
                max_hops: 1,
                allow_paid_monid: false,
                max_monid_usd: 0.05,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(cp.status, "checkpoint");
        assert_eq!(cp.hops_executed, 0);
        assert!(matches!(cp.checkpoint, Some(HostCheckpoint::HeavyActionGate { .. })));
        let summary_text = cp.summary;
        assert!(summary_text.contains("$1.0000 USD"));
    }

    // 4. `allow_paid_monid: true` with budget cap below endpoint price ALSO pauses at HeavyActionGate
    let cp_budget = engine
        .run_query(QueryOptions {
            question: "rust async".into(),
            session_id: Some("monid_paid_gate_2".into()),
            judge_mode: JudgeMode::Heuristic,
            delivery_mode: DeliveryMode::Fast,
            explicit_sources: Some(vec!["monid:tinyfish:/search".into()]),
            max_hops: 1,
            allow_paid_monid: true,
            max_monid_usd: 0.01,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(cp_budget.status, "checkpoint");
    assert_eq!(run_calls.load(Ordering::SeqCst), 0);

    // 5. Plain-text `.md` short doc skips Stage 1.5 tinyfish; thin SPA HTML triggers Stage 1.5 without Exa/Firecrawl
    let md_resp = engine
        .sources()
        .open_locator_with_options(&format!("{}/rich.md", base), OpenOptions::default())
        .await
        .unwrap();
    assert_eq!(md_resp.source, "http_fetch");
    assert_eq!(free_fetch_calls.load(Ordering::SeqCst), 0);

    let spa_resp = engine
        .sources()
        .open_locator_with_options(&format!("{}/spa-thin", base), OpenOptions::default())
        .await
        .unwrap();
    assert_eq!(spa_resp.source, "monid:tinyfish_fetch");
    assert_eq!(free_fetch_calls.load(Ordering::SeqCst), 1);
    assert_eq!(exa_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fc_calls.load(Ordering::SeqCst), 0);

    srv.abort();
}

#[tokio::test]
async fn test_v030_redteam_hop2_filter_nan_price_and_open_paid_monid_gates() {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use wrr::sources::monid::{
        is_monid_budget_exceeded, is_monid_paid_blocked, MonidClient, MonidExecutionPolicy,
    };
    use wrr::sources::web_extract::CaptchaRequiredError;
    use wrr::types::OpenOptions;

    // Shared mock server covering judge + Monid REST + Stage 1 pages + Exa/Composio error counters
    let monid_search_run_calls = Arc::new(AtomicUsize::new(0));
    let monid_sft_run_calls = Arc::new(AtomicUsize::new(0));
    let free_fetch_calls = Arc::new(AtomicUsize::new(0));
    let paid_fetch_calls = Arc::new(AtomicUsize::new(0));
    let hop_num_seen = Arc::new(AtomicUsize::new(0));
    let allow_free_fetch = Arc::new(AtomicBool::new(false));

    let msr = monid_search_run_calls.clone();
    let msft = monid_sft_run_calls.clone();
    let ffc = free_fetch_calls.clone();
    let pfc = paid_fetch_calls.clone();
    let hns = hop_num_seen.clone();
    let aff = allow_free_fetch.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());

    let srv = tokio::spawn(async move {
        for _ in 0..80 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let msr = msr.clone();
            let msft = msft.clone();
            let ffc = ffc.clone();
            let pfc = pfc.clone();
            let hns = hns.clone();
            let aff = aff.clone();
            tokio::spawn(async move {
                let (target, body_part) = read_mock_http_request(&mut stream).await;
                let (status, ct, body) = if target.ends_with("/chat/completions") {
                    let content = if body_part.contains("research depth controller") {
                        let hop_call = hns.fetch_add(1, Ordering::SeqCst);
                        if hop_call == 0 {
                            r#"{"should_continue":true,"sufficient":false,"sufficiency":0.35,"answerable":0.45,"next_queries":["hop2 followup query"],"next_sources":["monid:tinyfish_fetch","composio:firecrawl","monid:tiktok","monid:instagram","obsidian_qmd"],"open_gaps":[],"checkpoint":null,"rationale":"need hop2"}"#
                        } else {
                            r#"{"should_continue":false,"sufficient":true,"sufficiency":0.88,"answerable":0.90,"next_queries":[],"next_sources":[],"open_gaps":[],"checkpoint":null,"rationale":"verified on hop2"}"#
                        }
                    } else if body_part.contains("evidence reranker") {
                        r#"{"scores":{},"dropped_injection_ids":[],"answerable":0.85}"#
                    } else if body_part.contains("fact-verification judge") {
                        r#"{"supported":true,"contradicted":false,"confidence":0.85,"rationale":"supported"}"#
                    } else if body_part.contains("multi-source QueryPlanner") {
                        r#"{"queries":{"obsidian_qmd":["local note topic"]}}"#
                    } else if body_part.contains("Extract up to 3 core factual claims") {
                        r#"{"claims":["Local architecture note check"],"leads":[],"gaps":[]}"#
                    } else {
                        r#"{"selected_sources":["obsidian_qmd"],"rationale":"local primary only"}"#
                    };
                    (
                        "200 OK",
                        "application/json",
                        json!({"choices": [{"message": {"content": content}}]}).to_string(),
                    )
                } else if target == "/monid/v1/inspect" {
                    let parsed: serde_json::Value =
                        serde_json::from_str(&body_part).unwrap_or_default();
                    let provider = parsed["provider"].as_str().unwrap_or("");
                    let ep = parsed["endpoint"].as_str().unwrap_or("");
                    if ep == "/nan-price" {
                        (
                            "200 OK",
                            "application/json",
                            json!({
                                "provider": "tinyfish",
                                "endpoint": "/nan-price",
                                "tags": ["paid", "web"],
                                "price": { "type": "fixed", "amount": { "value": null, "currency": "USD" } },
                                "method": "POST",
                                "input": { "body": { "properties": { "query": { "type": "string" } } } }
                            })
                            .to_string(),
                        )
                    } else if ep == "/neg-price" {
                        (
                            "200 OK",
                            "application/json",
                            json!({
                                "provider": "tinyfish",
                                "endpoint": "/neg-price",
                                "tags": ["paid", "web"],
                                "price": { "type": "fixed", "amount": { "value": -0.05, "currency": "USD" } },
                                "method": "POST",
                                "input": { "body": { "properties": { "query": { "type": "string" } } } }
                            })
                            .to_string(),
                        )
                    } else if ep == "/eur-price" {
                        (
                            "200 OK",
                            "application/json",
                            json!({
                                "provider": "tinyfish",
                                "endpoint": "/eur-price",
                                "tags": ["paid", "web"],
                                "price": { "type": "fixed", "amount": { "value": 0.01, "currency": "EUR" } },
                                "method": "POST",
                                "input": { "body": { "properties": { "query": { "type": "string" } } } }
                            })
                            .to_string(),
                        )
                    } else if ep == "/free/fetch" {
                        (
                            "200 OK",
                            "application/json",
                            json!({
                                "provider": "tinyfish",
                                "endpoint": "/free/fetch",
                                "tags": ["free", "web"],
                                "price": { "type": "fixed", "amount": { "value": 0.0, "currency": "USD" } },
                                "method": "POST",
                                "input": { "body": { "properties": { "urls": { "type": "array" }, "format": { "type": "string" } } } }
                            })
                            .to_string(),
                        )
                    } else if ep == "/fetch" {
                        (
                            "200 OK",
                            "application/json",
                            json!({
                                "provider": "tinyfish",
                                "endpoint": "/fetch",
                                "tags": ["paid", "web"],
                                "price": { "type": "fixed", "amount": { "value": 0.03, "currency": "USD" } },
                                "method": "POST",
                                "input": { "body": { "properties": { "urls": { "type": "array" }, "format": { "type": "string" } } } }
                            })
                            .to_string(),
                        )
                    } else {
                        (
                            "200 OK",
                            "application/json",
                            json!({
                                "provider": provider,
                                "endpoint": ep,
                                "tags": ["paid", "web"],
                                "price": { "type": "fixed", "amount": { "value": 0.03, "currency": "USD" } },
                                "method": "GET",
                                "input": { "queryParams": { "properties": { "query": { "type": "string" } } } }
                            })
                            .to_string(),
                        )
                    }
                } else if target == "/monid/v1/wallet/balance" {
                    (
                        "200 OK",
                        "application/json",
                        json!({
                            "balance": { "value": 1.0, "currency": "USD" },
                            "held": { "value": 0.0, "currency": "USD" }
                        })
                        .to_string(),
                    )
                } else if target == "/monid/v1/run" {
                    let parsed: serde_json::Value =
                        serde_json::from_str(&body_part).unwrap_or_default();
                    let provider = parsed["provider"].as_str().unwrap_or("");
                    let ep = parsed["endpoint"].as_str().unwrap_or("");
                    if provider == "sft" {
                        msft.fetch_add(1, Ordering::SeqCst);
                    }
                    if ep == "/free/fetch" {
                        ffc.fetch_add(1, Ordering::SeqCst);
                        if aff.load(Ordering::SeqCst) {
                            (
                                "200 OK",
                                "application/json",
                                json!({
                                    "runId": "run_tf_free_ok",
                                    "status": "COMPLETED",
                                    "providerResponse": {
                                        "httpStatus": 200,
                                        "data": {
                                            "results": [{
                                                "title": "Free SPA Ok",
                                                "markdown": "Free Stage 1.5 tinyfish fetch succeeded with well over 180 characters of substantive primary markdown so that paid /fetch fallback must never be invoked afterward even when allow_paid_monid is enabled."
                                            }]
                                        }
                                    }
                                })
                                .to_string(),
                            )
                        } else {
                            (
                                "200 OK",
                                "application/json",
                                json!({
                                    "runId": "run_tf_free_fail",
                                    "status": "FAILED",
                                    "error": "free quota temporarily exhausted"
                                })
                                .to_string(),
                            )
                        }
                    } else if ep == "/fetch" {
                        pfc.fetch_add(1, Ordering::SeqCst);
                        (
                            "200 OK",
                            "application/json",
                            json!({
                                "runId": "run_tf_paid_ok",
                                "status": "COMPLETED",
                                "providerResponse": {
                                    "httpStatus": 200,
                                    "data": {
                                        "results": [{
                                            "title": "Paid TinyFish Fetch Result",
                                            "markdown": "Paid Stage 1.5 tinyfish /fetch returned complete rendered content well beyond 180 characters after explicit --allow-paid-monid authorization and budget check passed cleanly."
                                        }]
                                    }
                                }
                            })
                            .to_string(),
                        )
                    } else if ep == "/search" {
                        msr.fetch_add(1, Ordering::SeqCst);
                        let q_echo = parsed
                            .pointer("/input/queryParams/query")
                            .or_else(|| parsed.pointer("/input/body/query"))
                            .or_else(|| parsed.pointer("/input/query"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("default");
                        (
                            "200 OK",
                            "application/json",
                            json!({
                                "runId": "run_tf_search_ok",
                                "status": "COMPLETED",
                                "providerResponse": {
                                    "httpStatus": 200,
                                    "data": {
                                        "results": [{
                                            "url": "https://example.org/monid-search",
                                            "title": format!("Explicit Search {}", q_echo),
                                            "description": "Authorized explicit paid Monid open execution result."
                                        }]
                                    }
                                }
                            })
                            .to_string(),
                        )
                    } else {
                        (
                            "500 Internal Server Error",
                            "application/json",
                            json!({"error": "unexpected endpoint run"}).to_string(),
                        )
                    }
                } else if target == "/spa-thin" {
                    (
                        "200 OK",
                        "text/html",
                        "<html><body><div id='app'>Loading...</div></body></html>".to_string(),
                    )
                } else if target == "/wechat-wall" {
                    (
                        "200 OK",
                        "text/html",
                        "<html><body>当前环境异常，完成验证后即可继续访问 wappoc_appmsgcaptcha</body></html>".to_string(),
                    )
                } else {
                    ("500 Internal Server Error", "application/json", "{}".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: {}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    ct,
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    std::fs::create_dir_all(vault_dir.join("20-Areas")).unwrap();
    std::fs::write(
        vault_dir.join("20-Areas/Local_Note.md"),
        "---\ntitle: Local Architecture Note\n---\n# Local Note\nOffline primary evidence for hop-2 filter test.\n",
    )
    .unwrap();

    let mut secret_map = HashMap::new();
    secret_map.insert("MONID_API_KEY".into(), "monid_mock_key_redteam".into());
    let secrets = SecretStore::from_in_memory(secret_map);

    let monid = Arc::new(
        MonidClient::with_config(secrets.clone(), format!("{}/monid", base), tmp.path().join("cache"))
            .with_poll_interval_ms(5),
    );
    let obs = ObsidianQmdAdapter::with_vault_root_and_remote(
        Some(vault_dir),
        RemoteHubClient::disabled(secrets.clone()),
    );
    let mut health_map = HashMap::new();
    for id in [
        "exa",
        "tavily",
        "brave",
        "composio:yousearch",
        "github",
        "academic",
        "packages",
        "linear",
        "model_search:gemini",
        "model_search:gpt",
        "model_search:deepseek",
        "model_search:grok",
    ] {
        health_map.insert(id.to_string(), HealthStatus::UpstreamError);
    }
    let reg = SourceRegistry::with_custom_obsidian(
        secrets.clone(),
        health_map,
        RemoteHubClient::disabled(secrets.clone()),
        obs,
    )
    .with_monid(monid.clone());

    let mut router = DecisionRouter::new(JudgeMode::Local, secrets.clone());
    let mock_local = Arc::new(LocalOpenAiJudge::with_endpoint(
        &base,
        "MockRedTeamJudge",
        Some("mock-judge-key".into()),
        secrets.clone(),
    ));
    router.local = mock_local.clone();
    router.planner = mock_local;

    let engine = ResearchEngine::with_components(JudgeMode::Local, secrets, reg)
        .with_router(router)
        .with_cache_dir(tmp.path().join("cache"));

    // 1. Hop-2 `next_sources` filtering: strip `monid:tinyfish_fetch`, `composio:firecrawl`, and unrequested `monid:sft` channels
    let hop2_resp = engine
        .run_query(QueryOptions {
            question: "local architecture topic".into(),
            session_id: Some("redteam_hop2_filter".into()),
            judge_mode: JudgeMode::Local,
            delivery_mode: DeliveryMode::Batch,
            explicit_sources: None,
            max_hops: 2,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(hop2_resp.hops_executed, 2);
    let hop2_selected = &hop2_resp.hop_trace[1].selected_sources;
    assert!(!hop2_selected.contains(&"monid:tinyfish_fetch".to_string()));
    assert!(!hop2_selected.contains(&"composio:firecrawl".to_string()));
    assert!(!hop2_selected.contains(&"monid:tiktok".to_string()));
    assert!(!hop2_selected.contains(&"monid:instagram".to_string()));
    assert_eq!(monid_sft_run_calls.load(Ordering::SeqCst), 0);

    // 2. NaN / non-USD / negative pricing MUST fail-closed at HeavyActionGate even with allow_paid_monid=true & large max_monid_usd
    for (idx, bad_spec) in [
        "monid:tinyfish:/nan-price",
        "monid:tinyfish:/eur-price",
        "monid:tinyfish:/neg-price",
    ]
    .iter()
    .enumerate()
    {
        let cp = engine
            .run_query(QueryOptions {
                question: "explicit bad price check".into(),
                session_id: Some(format!("redteam_bad_price_{}", idx)),
                judge_mode: JudgeMode::Heuristic,
                delivery_mode: DeliveryMode::Fast,
                explicit_sources: Some(vec![(*bad_spec).to_string()]),
                max_hops: 1,
                allow_paid_monid: true,
                max_monid_usd: 1.0,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(cp.status, "checkpoint", "failed for {}", bad_spec);
        assert_eq!(cp.hops_executed, 0);
        assert!(matches!(cp.checkpoint, Some(HostCheckpoint::HeavyActionGate { .. })));
    }
    assert_eq!(monid_search_run_calls.load(Ordering::SeqCst), 0);

    // 3. `wrr open` explicit `monid:tinyfish:/search?query=rust`:
    //    - allow_paid_monid=false => MonidPaidGateError (0 /v1/run calls)
    let open_paid_err = engine
        .sources()
        .open_locator_with_options(
            "monid:tinyfish:/search?query=rust",
            OpenOptions::default(),
        )
        .await
        .unwrap_err();
    assert!(is_monid_paid_blocked(&open_paid_err));
    assert_eq!(monid_search_run_calls.load(Ordering::SeqCst), 0);

    //    - allow_paid_monid=true & max_monid_usd=0.01 (< $0.03) => MonidBudgetExceededError (0 /v1/run calls)
    let open_budget_err = engine
        .sources()
        .open_locator_with_options(
            "monid:tinyfish:/search?query=rust",
            OpenOptions {
                allow_paid_monid: true,
                max_monid_usd: 0.01,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(is_monid_budget_exceeded(&open_budget_err));
    assert_eq!(monid_search_run_calls.load(Ordering::SeqCst), 0);

    //    - allow_paid_monid=true & max_monid_usd=0.05 => executes /search once and keeps locator free of query params
    let open_ok = engine
        .sources()
        .open_locator_with_options(
            "monid:tinyfish:/search?query=rust",
            OpenOptions {
                allow_paid_monid: true,
                max_monid_usd: 0.05,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(open_ok.source, "monid:tinyfish:/search");
    assert_eq!(open_ok.locator, "monid:tinyfish:/search");
    assert_eq!(open_ok.metadata["allow_paid_monid"], json!(true));
    assert!(open_ok.content.contains("Explicit Search rust"));
    assert_eq!(monid_search_run_calls.load(Ordering::SeqCst), 1);

    // 4. Stage 1.5 paid `/fetch` gate in `open_http_waterfall`:
    //    - Without --allow-paid-monid, failed `/free/fetch` must NOT call paid `/fetch`
    let free_only_res = engine
        .sources()
        .open_locator_with_options(&format!("{}/spa-thin", base), OpenOptions::default())
        .await;
    assert!(free_only_res.is_err());
    assert_eq!(free_fetch_calls.load(Ordering::SeqCst), 1);
    assert_eq!(paid_fetch_calls.load(Ordering::SeqCst), 0);

    //    - `tinyfish_fetch_paid` direct unit guard also blocks when allow_paid=false
    let direct_paid_block = monid
        .tinyfish_fetch_paid(
            &format!("{}/spa-thin", base),
            None,
            &MonidExecutionPolicy::free_only(),
        )
        .await
        .unwrap_err();
    assert!(is_monid_paid_blocked(&direct_paid_block));
    assert_eq!(paid_fetch_calls.load(Ordering::SeqCst), 0);

    //    - With allow_paid_monid=true & max_monid_usd=0.05, failed `/free/fetch` falls back to paid `/fetch` once
    let paid_stage15 = engine
        .sources()
        .open_locator_with_options(
            &format!("{}/spa-thin", base),
            OpenOptions {
                allow_paid_monid: true,
                max_monid_usd: 0.05,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(paid_stage15.source, "monid:tinyfish_fetch");
    assert_eq!(paid_stage15.metadata["endpoint"], json!("/fetch"));
    assert_eq!(paid_stage15.metadata["paid_monid"], json!(true));
    assert_eq!(free_fetch_calls.load(Ordering::SeqCst), 2);
    assert_eq!(paid_fetch_calls.load(Ordering::SeqCst), 1);

    //    - If `/free/fetch` already yields >= 180 chars, paid `/fetch` must NOT be called even when allow_paid_monid=true
    allow_free_fetch.store(true, Ordering::SeqCst);
    let free_wins = engine
        .sources()
        .open_locator_with_options(
            &format!("{}/spa-thin", base),
            OpenOptions {
                allow_paid_monid: true,
                max_monid_usd: 0.05,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(free_wins.metadata["endpoint"], json!("/free/fetch"));
    assert_eq!(paid_fetch_calls.load(Ordering::SeqCst), 1);

    //    - Verification wall on Stage 1 MUST still abort fail-closed with CaptchaRequiredError before Stage 1.5 even with allow_paid_monid=true
    let captcha_err = engine
        .sources()
        .open_locator_with_options(
            &format!("{}/wechat-wall", base),
            OpenOptions {
                allow_paid_monid: true,
                max_monid_usd: 0.05,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(captcha_err.downcast_ref::<CaptchaRequiredError>().is_some());
    assert_eq!(free_fetch_calls.load(Ordering::SeqCst), 3);
    assert_eq!(paid_fetch_calls.load(Ordering::SeqCst), 1);

    srv.abort();
}

#[cfg(unix)]
mod wechat_opencli_paid_lock_contracts {
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wrr::auth::CallerAuthStore;
    use wrr::channels::ChannelsManager;
    use wrr::serve::{handle_connection, ServeState};
    use wrr::sources::opencli::{
        classify_opencli_command, validate_opencli_tier_a, OpenCliAdapter, OpenCliTier,
        OpenCliWeixinAdapter,
    };
    use wrr::sources::web_extract::CaptchaRequiredError;
    use wrr::types::OpenOptions;

    fn write_exec(path: &Path, body: &str) {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[tokio::test]
    async fn track_a_tikhub_wechat_mock_mcporter_locked_default_and_http_gate() {
        use wrr::types::{OpenResponse, ReadDepth};
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let cache_dir = dir.path().join("cache");
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

        let catalog = dir.path().join("catalog.json");
        std::fs::write(
            &catalog,
            json!({ "mcpServers": { "tikhub-wechat": { "command": "mock" } } }).to_string(),
        )
        .unwrap();
        let mcporter_log = dir.path().join("mcporter.log");
        let mcporter_mode = dir.path().join("mcporter.mode");
        let mcporter_bin = bin_dir.join("mcporter");
        write_exec(
            &mcporter_bin,
            &format!(
                r#"#!/bin/sh
echo "$*" >> '{log}'
mode=$(cat '{mode}' 2>/dev/null || echo ok)
case "$mode" in
  ok)
    echo '{{"code":200,"data":{{"has_captcha":false,"content":{{"title":"Mock WeChat Title","author":"TestAuthor","nick_name":"TestMP","create_timestamp":1776000000,"content_text":"Verified body from mocked tikhub-wechat extractor."}}}}}}'
    ;;
  captcha)
    echo '{{"code":200,"data":{{"has_captcha":true,"content":{{"title":"Wall","content_text":"ignored"}}}}}}'
    ;;
  wall_body)
    echo '{{"code":200,"data":{{"has_captcha":false,"content":{{"title":"Wall","content_text":"当前环境异常，完成验证后即可继续访问"}}}}}}'
    ;;
esac
"#,
                log = mcporter_log.display(),
                mode = mcporter_mode.display()
            ),
        );
        let profile_path = dir.path().join("profile.json");
        std::fs::write(
            &profile_path,
            json!({ "mcporter_catalog_path": catalog }).to_string(),
        )
        .unwrap();

        let base_cmd = |extra_args: &[&str]| {
            let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_wrr"));
            cmd.env_clear()
                .env("HOME", dir.path())
                .env("PATH", format!("{}:/usr/bin:/bin", bin_dir.display()))
                .env("WRR_CACHE_DIR", &cache_dir)
                .env("WRR_STATE_DIR", &state_dir)
                .env("WRR_PROFILE_PATH", &profile_path)
                .env("WRR_MCPORTER_CATALOG", &catalog)
                .env("WRR_CHANNELS_FILE", dir.path().join("missing-channels.json"))
                .args(extra_args);
            cmd
        };

        // 1. Mocked --allow-paid-extract succeeds on Sogou signed link without leaking signature
        std::fs::write(&mcporter_mode, "ok").unwrap();
        let signed = "https://mp.weixin.qq.com/s?src=11&timestamp=1776000000&ver=6635&signature=SECRET_SIG_TOKEN_42&new=1";
        let ok_out = base_cmd(&["open", signed, "--allow-paid-extract", "--json"])
            .output()
            .unwrap();
        assert!(
            ok_out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&ok_out.stderr)
        );
        let ok_stdout = String::from_utf8_lossy(&ok_out.stdout);
        assert!(!ok_stdout.contains("SECRET_SIG_TOKEN_42"));
        let ok_json: serde_json::Value = serde_json::from_str(&ok_stdout).unwrap();
        assert_eq!(ok_json["source"], "tikhub-wechat");
        assert_eq!(ok_json["title"], "Mock WeChat Title");
        let logged = std::fs::read_to_string(&mcporter_log).unwrap();
        assert!(logged.contains("tikhub-wechat.wechat_mp_v2_fetch_article_detail_h5"));
        assert!(logged.contains("SECRET_SIG_TOKEN_42"), "full fetch_url must be sent to extractor");

        // 2. has_captcha=true -> exit 2 + captcha_required
        std::fs::write(&mcporter_mode, "captcha").unwrap();
        let cap_out = base_cmd(&["open", signed, "--allow-paid-extract", "--json"])
            .output()
            .unwrap();
        assert_eq!(cap_out.status.code(), Some(2));
        let cap_json: serde_json::Value = serde_json::from_slice(&cap_out.stdout).unwrap();
        assert_eq!(cap_json["code"], "captcha_required");
        assert!(!String::from_utf8_lossy(&cap_out.stdout).contains("SECRET_SIG_TOKEN_42"));

        // 3. detect_verification_wall on returned body -> exit 2 + captcha_required
        std::fs::write(&mcporter_mode, "wall_body").unwrap();
        let wall_out = base_cmd(&["open", signed, "--allow-paid-extract", "--json"])
            .output()
            .unwrap();
        assert_eq!(wall_out.status.code(), Some(2));
        let wall_json: serde_json::Value = serde_json::from_slice(&wall_out.stdout).unwrap();
        assert_eq!(wall_json["code"], "captcha_required");

        // 4. Offline doctor & status check tikhub-wechat catalog entry with ZERO extra mcporter calls
        let calls_before_doc = std::fs::read_to_string(&mcporter_log).unwrap().lines().count();
        let doc_out = base_cmd(&["doctor", "--live", "--json"]).output().unwrap();
        assert!(doc_out.status.success());
        let doc_json: serde_json::Value = serde_json::from_slice(&doc_out.stdout).unwrap();
        let tw_doc = doc_json["channels"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "tikhub-wechat")
            .unwrap();
        assert_eq!(tw_doc["status"], "ok");
        assert_eq!(tw_doc["category"], "open_extractor");
        assert!(
            std::fs::read_to_string(&mcporter_log)
                .unwrap()
                .lines()
                .skip(calls_before_doc)
                .all(|l| !l.contains("tikhub-wechat")),
            "doctor --live must perform zero mcporter probes for tikhub-wechat"
        );
        let st_out = base_cmd(&["status", "--json"]).output().unwrap();
        assert!(st_out.status.success());
        let st_json: serde_json::Value = serde_json::from_slice(&st_out.stdout).unwrap();
        let tw_st = st_json["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == "tikhub-wechat")
            .unwrap();
        assert_eq!(tw_st["state"], "active_verified");
        assert_eq!(tw_st["rolling_24h"]["attempts"], 3);
        assert_eq!(tw_st["rolling_24h"]["ok_count"], 1);

        // 5. Locked default (allow_paid_extract=false) returns CaptchaRequiredError with 0 tikhub-wechat calls
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wall_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let body = "<html><body><div>当前环境异常，完成验证后即可继续访问</div><button id=\"js_verify\">验证</button></body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        struct CountingWechat(Arc<AtomicUsize>);
        #[async_trait::async_trait]
        impl SourceAdapter for CountingWechat {
            fn id(&self) -> &str {
                "tikhub-wechat"
            }
            fn display_name(&self) -> &str {
                "tikhub-wechat"
            }
            fn dialect_hint(&self) -> &str {
                ""
            }
            async fn search(&self, _q: &str, _max: usize) -> anyhow::Result<Vec<EvidenceItem>> {
                Ok(vec![])
            }
            async fn open(
                &self,
                loc: &str,
                _lr: Option<(usize, usize)>,
            ) -> anyhow::Result<OpenResponse> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(OpenResponse {
                    locator: loc.to_string(),
                    canonical_key: loc.to_string(),
                    source: "tikhub-wechat".to_string(),
                    title: "stub".to_string(),
                    tier: EvidenceTier::Primary,
                    read_depth: ReadDepth::FullText,
                    line_range: Some((1, 1)),
                    total_lines: 1,
                    content: "ok".to_string(),
                    vault_zone: None,
                    vault_status: None,
                    wikilinks: vec![],
                    backlinks: vec![],
                    extracted_leads: vec![],
                    metadata: json!({"has_captcha": false}),
                    published_at: None,
                    updated_at: None,
                    observed_at: "2026-12-25T00:00:00Z".to_string(),
                    ..Default::default()
                })
            }
        }
        let tw_calls = Arc::new(AtomicUsize::new(0));
        let secrets = SecretStore::from_in_memory(HashMap::new());
        let reg = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
            .with_http_stage1_override(format!("http://{}", wall_addr))
            .with_adapter(Arc::new(CountingWechat(tw_calls.clone())));
        let err = reg
            .open_locator_with_options(signed, OpenOptions::default())
            .await
            .unwrap_err();
        let ce = err
            .downcast_ref::<CaptchaRequiredError>()
            .expect("locked default must return CaptchaRequiredError");
        assert!(!ce.url.contains("SECRET_SIG_TOKEN_42"));
        assert_eq!(tw_calls.load(Ordering::SeqCst), 0);

        // 6. HTTP POST /v1/open with allow_paid: false caller sending allow_paid_extract: true -> 403
        let keys_file = dir.path().join("caller-keys.json");
        std::fs::write(
            &keys_file,
            json!({
                "keys": [{
                    "id": "free-extract",
                    "token": "tok-free-only",
                    "scopes": ["open"],
                    "allowed_groups": ["group/extract"],
                    "allow_paid": false
                }]
            })
            .to_string(),
        )
        .unwrap();
        let ch = Arc::new(ChannelsManager::builtin_only());
        let auth = Arc::new(CallerAuthStore::new(Some("owner-tok".into()), Some(keys_file)));
        let eng = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, reg)
            .with_cache_dir(&cache_dir)
            .with_state_dir(&state_dir)
            .with_channels_manager(ch.clone());
        let srv_state = Arc::new(
            ServeState::with_engine(eng, Some("owner-tok".into()))
                .with_channels_and_auth(ch, auth, state_dir),
        );
        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = srv_listener.accept().await {
                let st = srv_state.clone();
                tokio::spawn(async move {
                    let _ = handle_connection(stream, st).await;
                });
            }
        });
        let payload = json!({ "locator": signed, "allow_paid_extract": true }).to_string();
        let req = format!(
            "POST /v1/open HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok-free-only\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let mut stream = TcpStream::connect(srv_addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw_resp = String::new();
        stream.read_to_string(&mut raw_resp).await.unwrap();
        assert!(raw_resp.starts_with("HTTP/1.1 403"), "resp={raw_resp}");
        assert!(raw_resp.contains("paid_not_allowed"), "resp={raw_resp}");
        assert_eq!(tw_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn track_b_opencli_tiers_weixin_isolation_and_sogou_block() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("opencli.log");
        let mode_path = dir.path().join("opencli.mode");
        let mock_bin = dir.path().join("opencli");
        write_exec(
            &mock_bin,
            &format!(
                r#"#!/bin/sh
echo "$*" >> '{log}'
if [ "$1" = "weixin" ] && [ "$2" = "search" ]; then
  mode=$(cat '{mode}' 2>/dev/null || echo ok)
  if [ "$mode" = "blocked" ]; then
    echo '{{"ok":false,"error":{{"code":"BLOCKED","message":"sogou.com/antispider captcha"}}}}'
    exit 1
  fi
  echo '{{"ok":true,"data":[{{"title":"WeChat Result","url":"https://mp.weixin.qq.com/s?src=11&timestamp=1776000000&signature=HIDDEN_SIG&new=1","summary":"Summary","publish_time":"2026-12-01"}}]}}'
  exit 0
fi
echo '{{"ok":true,"data":[{{"title":"Tier A Hit","url":"https://example.org/hit","snippet":"Public HTTP item"}}]}}'
"#,
                log = log_path.display(),
                mode = mode_path.display()
            ),
        );

        let a = OpenCliAdapter::with_bin(mock_bin.to_string_lossy().to_string());
        for q in [
            "wikipedia rust",
            "arxiv llm",
            "stackoverflow tokio",
            "crates serde",
            "npm vite",
            "substack systems",
            "bluesky rust",
            "hackernews top",
            "v2ex hot",
        ] {
            let items = a.search(q, 2).await.unwrap();
            assert_eq!(items.len(), 1, "q={q}");
            assert_eq!(items[0].metadata["tier"], "tier_a_public_http");
        }
        assert!(validate_opencli_tier_a("gmail", "search").is_err());
        assert_eq!(
            classify_opencli_command("weixin", "download"),
            OpenCliTier::PersonalCookie
        );

        std::fs::write(&mode_path, "ok").unwrap();
        let wc = OpenCliWeixinAdapter::with_bin(mock_bin.to_string_lossy().to_string())
            .with_profile(ProfileConfig::default());
        let wc_items = wc.search("Rust", 3).await.unwrap();
        assert_eq!(wc_items.len(), 1);
        assert!(!wc_items[0].locator.contains("HIDDEN_SIG"));
        let log_txt = std::fs::read_to_string(&log_path).unwrap();
        assert!(log_txt.contains("weixin search Rust --limit 3 --site-session ephemeral -f json"));

        std::fs::write(&mode_path, "blocked").unwrap();
        let block_err = wc.search("Rust", 3).await.unwrap_err();
        assert!(block_err.downcast_ref::<CaptchaRequiredError>().is_some());

        // Isolated profile must NEVER invoke mock opencli binary
        let before_iso = std::fs::read_to_string(&log_path).unwrap().lines().count();
        let wc_iso = OpenCliWeixinAdapter::with_bin(mock_bin.to_string_lossy().to_string())
            .with_profile(ProfileConfig {
                disable_remote_fallback: true,
                ..Default::default()
            });
        assert!(wc_iso.search("Rust", 3).await.is_err());
        assert_eq!(
            std::fs::read_to_string(&log_path).unwrap().lines().count(),
            before_iso
        );

        // HeuristicJudge routes WeChat queries to opencli:weixin
        let avail = vec![
            SourceDescriptor {
                id: "opencli:weixin".into(),
                display_name: "WeChat".into(),
                dialect_hint: "".into(),
                is_scout: false,
                health: HealthStatus::Ok,
            },
            SourceDescriptor {
                id: "exa".into(),
                display_name: "Exa".into(),
                dialect_hint: "".into(),
                is_scout: false,
                health: HealthStatus::Ok,
            },
        ];
        let sel = HeuristicJudge::new()
            .select_sources("微信公众号 Rust 异步架构", None, &avail)
            .await
            .unwrap();
        assert!(sel.selected_sources.iter().any(|s| s == "opencli:weixin"));
    }

    #[tokio::test]
    async fn decision3_cli_default_paid_locked_and_isolated_anonymous_bridge() {
        use std::io::{BufRead, BufReader};
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let cache_dir = dir.path().join("cache");
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

        // Mock opencli + mcporter that log calls
        let calls_log = dir.path().join("paid_and_free.log");
        write_exec(
            &bin_dir.join("opencli"),
            &format!(
                "#!/bin/sh\necho \"opencli $*\" >> '{}'\necho '{{\"ok\":true,\"data\":[{{\"title\":\"Free OpenCLI\",\"url\":\"https://example.org/free\",\"snippet\":\"Free hit\"}}]}}'\n",
                calls_log.display()
            ),
        );
        write_exec(
            &bin_dir.join("mcporter"),
            &format!(
                "#!/bin/sh\necho \"mcporter $*\" >> '{}'\necho '{{\"code\":200,\"data\":[]}}'\n",
                calls_log.display()
            ),
        );
        let catalog = dir.path().join("catalog.json");
        std::fs::write(&catalog, json!({"mcpServers": {"tikhub-zhihu": {}}}).to_string()).unwrap();

        // Mock remote hub that must stay untouched in isolated profiles
        let hub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hub_url = format!("http://{}", hub_listener.local_addr().unwrap());
        let hub_hits = Arc::new(AtomicUsize::new(0));
        let hub_hits_srv = hub_hits.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = hub_listener.accept().await {
                hub_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                    .await;
            }
        });

        // Start mock anonymous fetch_bridge server
        let bridge_py = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tools")
            .join("fetch_bridge_server.py");
        let runner = dir.path().join("mock_bridge.py");
        std::fs::write(
            &runner,
            r#"
import importlib.util, json, sys
from pathlib import Path
from urllib.parse import urlsplit
spec = importlib.util.spec_from_file_location("fb", sys.argv[1])
fb = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = fb
spec.loader.exec_module(fb)
class MockT(fb.UpstreamTransport):
    def fetch(self, url, *, allowed_hosts, timeout, headers=None, max_body_bytes=0, max_decompressed_bytes=0):
        host = (urlsplit(url).hostname or "").lower()
        if host == "hn.algolia.com":
            return fb.UpstreamResponse(200, {"content-type": "application/json"}, json.dumps({"hits":[{"objectID":"1","url":"https://example.org/hn","title":"HN Bridge Hit","author":"alice","points":10,"num_comments":2}]}).encode())
        return fb.UpstreamResponse(200, {"content-type": "application/json"}, json.dumps({"pages":[{"key":"Rust","title":"Rust","excerpt":"Wiki bridge hit"}]}).encode())
srv = fb.create_server(host="127.0.0.1", port=0, timeout=2.0, ledger_path=Path(sys.argv[2]), transport=MockT())
print(srv.server_address[1], flush=True)
srv.serve_forever()
"#,
        )
        .unwrap();
        let mut child = std::process::Command::new("python3")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .arg("-B")
            .arg(&runner)
            .arg(&bridge_py)
            .arg(dir.path().join("bridge-ledger.json"))
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut port_line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut port_line)
            .unwrap();
        let bridge_port: u16 = port_line.trim().parse().unwrap();

        let vault = dir.path().join("vault");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&vault).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(vault.join("in.md"), "# In\ninside").unwrap();
        std::fs::write(outside.join("out.md"), "# Out\nsecret").unwrap();

        let manifest_path = dir.path().join("manifest.json");
        let free_entry = json!({
            "id": "bridge:hn_algolia",
            "cost": "free_capped",
            "quota_group": "hn_algolia",
            "capabilities": ["search"],
            "tags": ["hn", "rust"]
        });
        let wiki_entry = json!({
            "id": "bridge:wiki_zh",
            "cost": "free_capped",
            "quota_group": "wikimedia",
            "capabilities": ["search"],
            "tags": ["wiki"]
        });
        let paid_entry = json!({
            "id": "bridge:paid_demo",
            "cost": "paid_explicit",
            "quota_group": "paid_demo",
            "capabilities": ["search"],
            "tags": ["paid"]
        });
        let self_entry = json!({
            "id": "bridge:self_demo",
            "cost": "self_hosted",
            "quota_group": "self_demo",
            "capabilities": ["search"],
            "tags": ["self"]
        });
        std::fs::write(
            &manifest_path,
            json!([free_entry, wiki_entry, paid_entry, self_entry]).to_string(),
        )
        .unwrap();

        let ch_locked = dir.path().join("channels-locked.json");
        std::fs::write(&ch_locked, json!({"schema_version": 1, "default_paid_locked": true}).to_string()).unwrap();

        let profile_locked = dir.path().join("profile-locked.json");
        std::fs::write(
            &profile_locked,
            json!({
                "mcporter_catalog_path": catalog,
                "fetch_bridge": {
                    "port": bridge_port,
                    "manifest": manifest_path,
                    "grants": [free_entry, wiki_entry]
                }
            })
            .to_string(),
        )
        .unwrap();

        let run_cli = |prof: &Path, ch: &Path, args: &[&str]| {
            std::process::Command::new(env!("CARGO_BIN_EXE_wrr"))
                .env_clear()
                .env("HOME", dir.path())
                .env("PATH", format!("{}:/usr/bin:/bin", bin_dir.display()))
                .env("WRR_CACHE_DIR", &cache_dir)
                .env("WRR_STATE_DIR", &state_dir)
                .env("WRR_PROFILE_PATH", prof)
                .env("WRR_CHANNELS_FILE", ch)
                .env("WRR_MCPORTER_CATALOG", &catalog)
                .env("WRR_REMOTE_URL", &hub_url)
                .args(args)
                .output()
                .unwrap()
        };

        // 1. Default paid locked: group/web skips exa & routes to free bridge:wiki_zh; group/cn-social skips tikhub-zhihu & routes to opencli
        let web_locked = run_cli(&profile_locked, &ch_locked, &["query", "rust", "--group", "web", "--json"]);
        assert!(web_locked.status.success(), "stderr={}", String::from_utf8_lossy(&web_locked.stderr));
        let web_j: serde_json::Value = serde_json::from_slice(&web_locked.stdout).unwrap();
        assert_eq!(web_j["source_metadata"]["exa"]["skip_reason"], "skipped:paid_locked");
        assert!(web_j["sources_used"].as_array().unwrap().iter().any(|s| s == "bridge:wiki_zh"));

        let cn_locked = run_cli(&profile_locked, &ch_locked, &["query", "rust", "--group", "cn-social", "--json"]);
        assert!(cn_locked.status.success(), "stderr={}", String::from_utf8_lossy(&cn_locked.stderr));
        let cn_j: serde_json::Value = serde_json::from_slice(&cn_locked.stdout).unwrap();
        assert_eq!(cn_j["source_metadata"]["tikhub-zhihu"]["skip_reason"], "skipped:paid_locked");
        assert!(
            cn_j["sources_used"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s.as_str().is_some_and(|id| id.starts_with("opencli:"))),
            "cn-social must route to a specific verified opencli site, not generic opencli: {}",
            cn_j["sources_used"]
        );
        assert!(!std::fs::read_to_string(&calls_log).unwrap_or_default().contains("tikhub-zhihu"));

        // 2. --allow-paid unlocks paid tikhub-zhihu on CLI
        let cn_unlocked = run_cli(
            &profile_locked,
            &ch_locked,
            &["query", "rust", "--sources", "tikhub-zhihu", "--allow-paid", "--json"],
        );
        assert!(cn_unlocked.status.success());
        assert!(std::fs::read_to_string(&calls_log).unwrap().contains("tikhub-zhihu"));

        // 3. Profile opt-in allow_paid_providers: true unlocks without flag
        let profile_opt_in = dir.path().join("profile-optin.json");
        std::fs::write(
            &profile_opt_in,
            json!({
                "allow_paid_providers": true,
                "mcporter_catalog_path": catalog
            })
            .to_string(),
        )
        .unwrap();
        let optin_out = run_cli(
            &profile_opt_in,
            &ch_locked,
            &["query", "rust", "--sources", "tikhub-zhihu", "--json"],
        );
        assert!(optin_out.status.success());
        let optin_j: serde_json::Value = serde_json::from_slice(&optin_out.stdout).unwrap();
        assert!(optin_j["source_metadata"].get("tikhub-zhihu").is_some());
        assert_ne!(optin_j["source_metadata"]["tikhub-zhihu"]["skip_reason"], "skipped:paid_locked");

        // 4. Isolated profile with allow_anonymous_fetch_bridge=false vs true
        let iso_no_bridge = dir.path().join("iso-no-bridge.json");
        std::fs::write(
            &iso_no_bridge,
            json!({
                "disable_remote_fallback": true,
                "obsidian_vault_roots": [vault],
                "allow_anonymous_fetch_bridge": false,
                "fetch_bridge": {
                    "port": bridge_port,
                    "manifest": manifest_path,
                    "grants": [free_entry, paid_entry, self_entry]
                }
            })
            .to_string(),
        )
        .unwrap();
        let d_off = run_cli(&iso_no_bridge, &ch_locked, &["doctor", "--json"]);
        assert!(d_off.status.success());
        let d_off_j: serde_json::Value = serde_json::from_slice(&d_off.stdout).unwrap();
        assert_eq!(
            d_off_j["channels"].as_array().unwrap().iter().filter(|c| c["category"] == "fetch_bridge").count(),
            0
        );

        let iso_with_bridge = dir.path().join("iso-with-bridge.json");
        std::fs::write(
            &iso_with_bridge,
            json!({
                "disable_remote_fallback": true,
                "obsidian_vault_roots": [vault],
                "allow_anonymous_fetch_bridge": true,
                "fetch_bridge": {
                    "port": bridge_port,
                    "manifest": manifest_path,
                    "grants": [free_entry, paid_entry, self_entry]
                }
            })
            .to_string(),
        )
        .unwrap();
        let d_on = run_cli(&iso_with_bridge, &ch_locked, &["doctor", "--json"]);
        assert!(d_on.status.success());
        let d_on_j: serde_json::Value = serde_json::from_slice(&d_on.stdout).unwrap();
        let loaded_bridges: Vec<&str> = d_on_j["channels"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["category"] == "fetch_bridge")
            .filter_map(|c| c["id"].as_str())
            .collect();
        assert_eq!(loaded_bridges, vec!["bridge:hn_algolia"], "isolated anonymous bridge must only allow free_capped entries");

        // Isolated anonymous bridge answers query while vault escape, --remote, and opencli:weixin stay blocked
        let q_iso = run_cli(&iso_with_bridge, &ch_locked, &["query", "rust", "--sources", "bridge:hn_algolia", "--json"]);
        assert!(q_iso.status.success());
        let q_iso_j: serde_json::Value = serde_json::from_slice(&q_iso.stdout).unwrap();
        assert_eq!(q_iso_j["evidence"].as_array().unwrap().len(), 1);

        let esc_out = run_cli(&iso_with_bridge, &ch_locked, &["open", outside.join("out.md").to_str().unwrap()]);
        assert!(!esc_out.status.success());
        assert!(String::from_utf8_lossy(&esc_out.stderr).contains("isolation"));

        let rem_out = run_cli(&iso_with_bridge, &ch_locked, &["query", "rust", "--remote"]);
        assert!(!rem_out.status.success());
        assert_eq!(hub_hits.load(Ordering::SeqCst), 0);

        let wc_iso_out = run_cli(&iso_with_bridge, &ch_locked, &["query", "rust", "--group", "wechat", "--json"]);
        assert!(wc_iso_out.status.success());
        let wc_iso_j: serde_json::Value = serde_json::from_slice(&wc_iso_out.stdout).unwrap();
        assert_eq!(
            wc_iso_j["source_metadata"]["opencli:weixin"]["skip_reason"],
            "skipped:isolated_profile_tier_b_blocked"
        );

        let _ = child.kill();
        let _ = child.wait();
    }

    #[tokio::test]
    async fn decision4_sogou_link_redacted_in_operations_log_and_feedback() {
        let dir = tempfile::tempdir().unwrap();
        let signed = "https://mp.weixin.qq.com/s?src=11&timestamp=1776000000&ver=6635&signature=SENSITIVE_SIG_VALUE_999&new=1";
        let rec = wrr::sources::l0::recognize_url_with_resolver(signed, false, |_| async {
            panic!("unexpected redirect")
        })
        .await
        .unwrap();
        assert!(rec.has_sensitive_params);
        assert!(rec.fetch_url.contains("SENSITIVE_SIG_VALUE_999"));
        assert!(!rec.canonical_url.contains("SENSITIVE_SIG_VALUE_999"));
        assert!(!rec.to_metadata_json(false).to_string().contains("SENSITIVE_SIG_VALUE_999"));

        let ops_path = dir.path().join("operations.jsonl");
        record_operation_to(
            &ops_path,
            "tikhub-wechat",
            42,
            false,
            FaultClass::UpstreamDegraded,
            "captcha_required",
            &format!("fetch failed for {signed}"),
        )
        .unwrap();
        let raw_ops = std::fs::read_to_string(&ops_path).unwrap();
        assert!(!raw_ops.contains("SENSITIVE_SIG_VALUE_999"));
        assert!(raw_ops.contains("signature=<REDACTED>"));

        let events = read_operations_from(&ops_path);
        let aggs = aggregate_feedback_events(&events, None, 5);
        assert_eq!(aggs.len(), 1);
        let md = render_issue_draft_markdown(&aggs[0]);
        assert!(!md.contains("SENSITIVE_SIG_VALUE_999"));
        assert!(md.contains("signature=<REDACTED>"));
    }
}
