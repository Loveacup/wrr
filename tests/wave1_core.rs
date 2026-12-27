use async_trait::async_trait;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use wrr::decision::local_judge::LocalOpenAiJudge;
use wrr::decision::{DecisionRouter, JudgeMode};
use wrr::secrets::SecretStore;
use wrr::sources::exa::ExaDirectAdapter;
use wrr::sources::web_apis::{BochaAdapter, BraveAdapter, TavilyAdapter};
use wrr::sources::{SourceAdapter, SourceRegistry};
use wrr::types::{DeliveryMode, EvidenceItem, EvidenceTier, ReadDepth};
use wrr::verify::{is_explicit_fast_sources, QueryOptions, ResearchEngine};

fn cli_isolated(root: &Path, profile: Value) -> Command {
    let config = root.join("profile.json");
    fs::write(&config, profile.to_string()).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wrr"));
    cmd.env_clear()
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("PATH", root)
        .env("WRR_CACHE_DIR", root.join("cache"))
        .env("WRR_PROFILE_PATH", config);
    for key in ["SystemRoot", "TEMP", "TMP", "PATHEXT"] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    cmd
}

async fn mock_http(status: u16, body: Value) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let body_str = body.to_string();
    let response = format!(
        "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
        body_str.len()
    );
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut stream = BufReader::new(stream);
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = value.trim().parse().unwrap_or(0);
                }
            }
            if len > 0 {
                let mut buf = vec![0u8; len];
                let _ = stream.read_exact(&mut buf).await;
            }
            count.fetch_add(1, Ordering::SeqCst);
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    (base, calls)
}

async fn mock_llm_server(reply_content: Value) -> (String, Arc<AtomicUsize>) {
    let payload = json!({
        "choices": [{
            "message": {
                "content": reply_content.to_string()
            },
            "finish_reason": "stop"
        }],
        "model": "mock-planner-judge"
    });
    mock_http(200, payload).await
}

struct StaticSearchAdapter {
    id: &'static str,
    calls: Arc<AtomicUsize>,
    items: Vec<EvidenceItem>,
}

#[async_trait]
impl SourceAdapter for StaticSearchAdapter {
    fn id(&self) -> &str {
        self.id
    }
    fn display_name(&self) -> &str {
        self.id
    }
    fn dialect_hint(&self) -> &str {
        "static mock search adapter"
    }
    async fn search(&self, _query: &str, _max_results: usize) -> anyhow::Result<Vec<EvidenceItem>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.items.clone())
    }
}

fn build_engine_with_mock_llm(
    cache: &Path,
    tavily_url: &str,
    exa_url: &str,
    brave_url: &str,
    bocha_url: &str,
    llm_url: &str,
    judge_mode: JudgeMode,
) -> (ResearchEngine, Arc<AtomicUsize>) {
    let secrets = SecretStore::from_in_memory(HashMap::from([
        ("TAVILY_API_KEY".into(), "fixture".into()),
        ("EXA_API_KEY".into(), "fixture".into()),
        ("BRAVE_API_KEY".into(), "fixture".into()),
        ("BOCHA_API_KEY".into(), "fixture".into()),
        ("DEEPSEEK_API_KEY".into(), "fixture".into()),
    ]));
    let ds_calls = Arc::new(AtomicUsize::new(0));
    let ds_item = EvidenceItem::new(
        "model_search:deepseek",
        "scout://deepseek/test",
        "[ScoutLead / 0 votes] mock",
        "mock scout lead",
        EvidenceTier::ScoutLead,
        ReadDepth::SnippetOnly,
    );
    let sources = SourceRegistry::new_local_only(secrets.clone(), HashMap::new())
        .with_adapter(Arc::new(TavilyAdapter::with_api_base(
            secrets.clone(),
            tavily_url,
        )))
        .with_adapter(Arc::new(ExaDirectAdapter::with_api_base(
            secrets.clone(),
            exa_url,
        )))
        .with_adapter(Arc::new(BraveAdapter::with_api_base(
            secrets.clone(),
            brave_url,
        )))
        .with_adapter(Arc::new(BochaAdapter::with_api_base(
            secrets.clone(),
            bocha_url,
        )))
        .with_adapter(Arc::new(StaticSearchAdapter {
            id: "model_search:deepseek",
            calls: ds_calls.clone(),
            items: vec![ds_item],
        }));
    let disabled: Vec<String> = sources
        .descriptors()
        .into_iter()
        .map(|d| d.id)
        .filter(|id| {
            !matches!(
                id.as_str(),
                "tavily" | "exa" | "brave" | "bocha" | "model_search:deepseek"
            )
        })
        .collect();
    let mut router = DecisionRouter::new(judge_mode, secrets.clone());
    let mock_judge = Arc::new(LocalOpenAiJudge::with_endpoint(
        llm_url,
        "mock-planner-judge",
        Some("fixture".into()),
        secrets.clone(),
    ));
    router.local = mock_judge.clone();
    router.planner = mock_judge;
    let engine = ResearchEngine::with_components(
        judge_mode,
        secrets,
        sources.with_disabled_sources(disabled),
    )
    .with_cache_dir(cache)
    .with_router(router);
    (engine, ds_calls)
}

#[test]
fn w11_is_explicit_fast_sources_dedups_and_rejects_scouts_or_four_plus() {
    assert!(!is_explicit_fast_sources(None));
    assert!(!is_explicit_fast_sources(Some(&[])));
    assert!(!is_explicit_fast_sources(Some(&[
        "".into(),
        "   ".into()
    ])));
    assert!(is_explicit_fast_sources(Some(&["tavily".into()])));
    assert!(is_explicit_fast_sources(Some(&[
        "tavily".into(),
        "exa".into()
    ])));
    assert!(is_explicit_fast_sources(Some(&[
        "tavily".into(),
        "exa".into(),
        "brave".into()
    ])));
    assert!(is_explicit_fast_sources(Some(&[
        " tavily ".into(),
        "TAVILY".into(),
        "exa".into(),
        "BRAVE".into(),
        "brave".into()
    ])));
    assert!(!is_explicit_fast_sources(Some(&[
        "tavily".into(),
        "exa".into(),
        "brave".into(),
        "bocha".into()
    ])));
    assert!(!is_explicit_fast_sources(Some(&[
        "model_search:deepseek".into()
    ])));
    assert!(!is_explicit_fast_sources(Some(&[
        "tavily".into(),
        "MODEL_SEARCH:deepseek".into()
    ])));
}

#[tokio::test]
async fn w11_explicit_one_to_three_sources_take_fast_path_without_llm_calls() {
    let (tavily, _) = mock_http(
        200,
        json!({"results":[{"url":"https://tavily.example/1","title":"Rust","content":"Rust ownership and borrowing guide."}]}),
    )
    .await;
    let (exa, _) = mock_http(
        200,
        json!({"results":[{"url":"https://exa.example/1","title":"Rust","highlights":["Rust memory safety."]}]}),
    )
    .await;
    let (brave, _) = mock_http(
        200,
        json!({"web":{"results":[{"url":"https://brave.example/1","title":"Rust","description":"Rust docs."}]}}),
    )
    .await;
    let (bocha, _) = mock_http(200, json!({"data":{"webPages":{"value":[]}}})).await;
    let (llm, llm_calls) = mock_llm_server(json!({
        "selected_sources": ["exa"],
        "queries": {"tavily": ["rust"], "exa": ["rust"], "brave": ["rust"]},
        "should_continue": false,
        "sufficient": true,
        "open_gaps": []
    }))
    .await;

    for sources in [
        vec!["tavily".to_string()],
        vec!["tavily".to_string(), "exa".to_string()],
        vec!["tavily".to_string(), "exa".to_string(), "brave".to_string()],
    ] {
        let cache = tempfile::tempdir().unwrap();
        llm_calls.store(0, Ordering::SeqCst);
        let (engine, _) = build_engine_with_mock_llm(
            cache.path(),
            &tavily,
            &exa,
            &brave,
            &bocha,
            &llm,
            JudgeMode::Auto,
        );
        let resp = engine
            .run_query(QueryOptions {
                question: "rust ownership".into(),
                judge_mode: JudgeMode::Auto,
                delivery_mode: DeliveryMode::Auto,
                explicit_sources: Some(sources.clone()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(resp.max_hops, 1, "sources={sources:?}");
        assert_eq!(resp.hops_executed, 1, "sources={sources:?}");
        assert_eq!(resp.judgment.planner_used, "heuristic", "sources={sources:?}");
        assert_eq!(resp.judgment.backend_used, "heuristic", "sources={sources:?}");
        assert_eq!(
            llm_calls.load(Ordering::SeqCst),
            0,
            "expected zero LLM planner/judge calls for {sources:?}"
        );
    }
}

#[tokio::test]
async fn w11_multi_hop_preserved_for_four_sources_scouts_deep_modes_and_open_queries() {
    let (tavily, _) = mock_http(
        200,
        json!({"results":[{"url":"https://tavily.example/1","title":"Aurora","content":"Aurora guide."}]}),
    )
    .await;
    let (exa, _) = mock_http(
        200,
        json!({"results":[{"url":"https://exa.example/1","title":"Aurora","highlights":["Aurora notes."]}]}),
    )
    .await;
    let (brave, _) = mock_http(
        200,
        json!({"web":{"results":[{"url":"https://brave.example/1","title":"Aurora","description":"Aurora info."}]}}),
    )
    .await;
    let (bocha, _) = mock_http(
        200,
        json!({"data":{"webPages":{"value":[{"url":"https://bocha.example/1","name":"Aurora","summary":"Aurora summary."}]}}}),
    )
    .await;
    let (llm, llm_calls) = mock_llm_server(json!({
        "selected_sources": ["exa", "tavily"],
        "queries": {
            "tavily": ["aurora"],
            "exa": ["aurora"],
            "brave": ["aurora"],
            "bocha": ["aurora"],
            "model_search:deepseek": ["aurora"]
        },
        "should_continue": false,
        "sufficient": true,
        "open_gaps": []
    }))
    .await;

    let cases: Vec<(&str, QueryOptions)> = vec![
        (
            "4_explicit",
            QueryOptions {
                question: "aurora".into(),
                explicit_sources: Some(vec![
                    "tavily".into(),
                    "exa".into(),
                    "brave".into(),
                    "bocha".into(),
                ]),
                ..Default::default()
            },
        ),
        (
            "scout_alone",
            QueryOptions {
                question: "aurora".into(),
                explicit_sources: Some(vec!["model_search:deepseek".into()]),
                ..Default::default()
            },
        ),
        (
            "scout_paired",
            QueryOptions {
                question: "aurora".into(),
                explicit_sources: Some(vec!["tavily".into(), "model_search:deepseek".into()]),
                ..Default::default()
            },
        ),
        (
            "deep_flag",
            QueryOptions {
                question: "aurora".into(),
                explicit_sources: Some(vec!["tavily".into(), "exa".into()]),
                ..Default::default()
            }
            .with_depth(true, None),
        ),
        (
            "max_hops_2",
            QueryOptions {
                question: "aurora".into(),
                explicit_sources: Some(vec!["tavily".into(), "exa".into()]),
                ..Default::default()
            }
            .with_depth(false, Some(2)),
        ),
        (
            "batch_mode",
            QueryOptions {
                question: "aurora".into(),
                delivery_mode: DeliveryMode::Batch,
                explicit_sources: Some(vec!["tavily".into(), "exa".into()]),
                ..Default::default()
            },
        ),
        (
            "staged_mode",
            QueryOptions {
                question: "aurora".into(),
                delivery_mode: DeliveryMode::Staged,
                explicit_sources: Some(vec!["tavily".into(), "exa".into()]),
                ..Default::default()
            },
        ),
        (
            "open_query",
            QueryOptions {
                question: "aurora".into(),
                explicit_sources: None,
                ..Default::default()
            },
        ),
    ];

    for (label, opts) in cases {
        let cache = tempfile::tempdir().unwrap();
        llm_calls.store(0, Ordering::SeqCst);
        let (engine, _) = build_engine_with_mock_llm(
            cache.path(),
            &tavily,
            &exa,
            &brave,
            &bocha,
            &llm,
            JudgeMode::Auto,
        );
        let resp = engine.run_query(opts).await.unwrap();
        assert!(resp.max_hops > 1, "case={label} expected max_hops > 1, got {}", resp.max_hops);
        assert!(
            llm_calls.load(Ordering::SeqCst) > 0,
            "case={label} expected mock LLM planner/judge to be called"
        );
    }
}

#[tokio::test]
async fn w11_judge_local_keeps_terminal_judge_and_direct_denied_propagates() {
    let (tavily, _) = mock_http(
        200,
        json!({"results":[{"url":"https://tavily.example/1","title":"Aurora","content":"Aurora guide."}]}),
    )
    .await;
    let (exa, _) = mock_http(
        200,
        json!({"results":[{"url":"https://exa.example/1","title":"Aurora","highlights":["Aurora notes."]}]}),
    )
    .await;
    let (brave, _) = mock_http(200, json!({"web":{"results":[]}})).await;
    let (bocha, _) = mock_http(200, json!({"data":{"webPages":{"value":[]}}})).await;
    let (llm, llm_calls) = mock_llm_server(json!({
        "queries": {"tavily": ["aurora"], "exa": ["aurora"]},
        "should_continue": false,
        "sufficient": true,
        "open_gaps": [],
        "rationale": "local judge complete"
    }))
    .await;

    let cache = tempfile::tempdir().unwrap();
    let (engine, _) = build_engine_with_mock_llm(
        cache.path(),
        &tavily,
        &exa,
        &brave,
        &bocha,
        &llm,
        JudgeMode::Local,
    );
    let resp = engine
        .run_query(QueryOptions {
            question: "aurora".into(),
            judge_mode: JudgeMode::Local,
            delivery_mode: DeliveryMode::Auto,
            explicit_sources: Some(vec!["tavily".into(), "exa".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(resp.max_hops, 3);
    assert_eq!(resp.hops_executed, 1);
    assert_eq!(resp.judgment.planner_used, "local");
    assert_eq!(resp.judgment.backend_used, "local:mock-planner-judge");
    assert!(llm_calls.load(Ordering::SeqCst) >= 2);

    // 917 check_direct_query rejects invalid direct query env even with multi-source explicit fast path
    let root = tempfile::tempdir().unwrap();
    let out = cli_isolated(root.path(), json!({}))
        .env("WRR_DIRECT_HUB_KEY", "fake")
        .env("WRR_DIRECT_PROTOCOL", "v0")
        .args([
            "query",
            "aurora",
            "--sources",
            "tavily,exa",
            "--judge",
            "local",
            "--remote-mode",
            "local-only",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("direct_access_denied"));

    // 917 blocked_override propagates DirectDenied without falling back to heuristic in quick mode
    let root2 = tempfile::tempdir().unwrap();
    let vault = root2.path().join("vault");
    fs::create_dir_all(&vault).unwrap();
    fs::write(vault.join("aurora.md"), "# Aurora\nAurora details.\n").unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wrr"));
    cmd.env_clear()
        .env("HOME", root2.path())
        .env("USERPROFILE", root2.path())
        .env("PATH", root2.path())
        .env("WRR_CACHE_DIR", root2.path().join("cache"))
        .env("WRR_OBSIDIAN_VAULT", &vault)
        .env("WRR_DIRECT_QWEN_SOURCE_URL", "http://127.0.0.1:8088/v1")
        .env("WRR_LOCAL_BASE_URL", "http://127.0.0.1:3425/v1")
        .env("WRR_LOCAL_MODEL", "group/lllm")
        .env("WRR_PLANNER_BASE_URL", "http://127.0.0.1:3425/v1")
        .env("WRR_PLANNER_MODEL", "group/lllm")
        .args([
            "query",
            "aurora",
            "--sources",
            "obsidian_qmd,packages",
            "--judge",
            "local",
            "--json",
        ]);
    for key in ["SystemRoot", "TEMP", "TMP", "PATHEXT"] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let out2 = cmd.output().unwrap();
    assert!(!out2.status.success());
    assert!(
        String::from_utf8_lossy(&out2.stderr).contains("direct_access_denied"),
        "stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );

    // --judge jev preserves multi-hop contract
    let jev_opts = QueryOptions {
        judge_mode: JudgeMode::Jev,
        delivery_mode: DeliveryMode::Fast,
        explicit_sources: Some(vec!["tavily".into(), "exa".into()]),
        ..Default::default()
    }
    .with_depth(false, None);
    assert!(jev_opts.deep && jev_opts.max_hops > 1 && jev_opts.delivery_mode != DeliveryMode::Fast);
}

#[tokio::test]
async fn w14a_cold_cache_dynamic_composio_resolves_in_quick_mode_while_builtin_and_regular_skip_discovery() {
    use wrr::profile::ProfileConfig;
    use wrr::remote::RemoteHubClient;
    use wrr::sources::composio::ComposioClient;

    let ca_calls = Arc::new(AtomicUsize::new(0));
    let ca_calls_srv = ca_calls.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let composio_base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let ca = ca_calls_srv.clone();
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut req_line = String::new();
                if stream.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let target = req_line.split_whitespace().nth(1).unwrap_or("/");
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    if stream.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = value.trim().parse().unwrap_or(0);
                    }
                }
                if len > 0 {
                    let mut buf = vec![0u8; len];
                    let _ = stream.read_exact(&mut buf).await;
                }
                let (status, body) = if target.starts_with("/connected_accounts") {
                    ca.fetch_add(1, Ordering::SeqCst);
                    (
                        "200 OK",
                        json!({
                            "items": [
                                {"id": "ca_reddit_1", "user_id": "u1", "status": "ACTIVE", "created_at": "2026-12-08T01:00:00Z", "toolkit": {"slug": "reddit"}},
                                {"id": "ca_news_1", "user_id": "u1", "status": "ACTIVE", "created_at": "2026-12-08T01:00:00Z", "toolkit": {"slug": "newsapi_mock"}}
                            ]
                        })
                        .to_string(),
                    )
                } else if target == "/tools/REDDIT_SEARCH_ACROSS_SUBREDDITS" {
                    ("200 OK", json!({"slug": "REDDIT_SEARCH_ACROSS_SUBREDDITS", "version": "20261201_01"}).to_string())
                } else if target == "/tools/REDDIT_RETRIEVE_POST_COMMENTS" {
                    ("200 OK", json!({"slug": "REDDIT_RETRIEVE_POST_COMMENTS", "version": "20261201_01"}).to_string())
                } else if target.starts_with("/tools?toolkit_slug=newsapi_mock") {
                    (
                        "200 OK",
                        json!({
                            "items": [{
                                "slug": "NEWSAPI_MOCK_SEARCH_ARTICLES",
                                "version": "20261201_01",
                                "description": "Search recent mock news articles",
                                "input_parameters": {
                                    "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}},
                                    "required": ["query"]
                                }
                            }]
                        })
                        .to_string(),
                    )
                } else if target == "/tools/execute/NEWSAPI_MOCK_SEARCH_ARTICLES" {
                    (
                        "200 OK",
                        json!({
                            "successful": true,
                            "data": {
                                "results": [{
                                    "title": "Dynamic Composio Hit",
                                    "url": "https://news.example/dyn-1",
                                    "snippet": "Cold cache dynamic composio result."
                                }]
                            }
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", json!({"error": "not found"}).to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let (exa_url, _) = mock_http(
        200,
        json!({"results":[{"url":"https://exa.example/1","title":"Rust","highlights":["Rust guide."]}]}),
    )
    .await;

    let cases = [
        ("regular_exa_github", vec!["exa".into(), "github".into()], 0usize, false),
        ("builtin_composio_reddit", vec!["exa".into(), "composio:reddit".into()], 0usize, false),
        ("dynamic_composio_cold", vec!["exa".into(), "composio:newsapi_mock".into()], 1usize, true),
    ];

    for (label, explicit, expected_ca_calls, expect_dynamic_used) in cases {
        let cache = tempfile::tempdir().unwrap();
        ca_calls.store(0, Ordering::SeqCst);
        let secrets = SecretStore::from_in_memory(HashMap::from([
            ("EXA_API_KEY".into(), "fixture".into()),
            ("COMPOSIO_API_KEY".into(), "fixture".into()),
        ]));
        let composio = Arc::new(ComposioClient::with_config(
            secrets.clone(),
            &composio_base,
            cache.path().to_path_buf(),
            ProfileConfig::default(),
        ));
        let exa = Arc::new(ExaDirectAdapter::with_api_base(secrets.clone(), &exa_url));
        let gh_calls = Arc::new(AtomicUsize::new(0));
        let reddit_calls = Arc::new(AtomicUsize::new(0));
        let sources = SourceRegistry::with_composio_and_exa(
            secrets.clone(),
            HashMap::new(),
            RemoteHubClient::disabled(secrets.clone()),
            composio,
            exa,
        )
        .with_adapter(Arc::new(StaticSearchAdapter {
            id: "github",
            calls: gh_calls,
            items: vec![EvidenceItem::new(
                "github",
                "https://github.com/rust-lang/rust",
                "rust",
                "rust repo",
                EvidenceTier::Primary,
                ReadDepth::SnippetOnly,
            )],
        }))
        .with_adapter(Arc::new(StaticSearchAdapter {
            id: "composio:reddit",
            calls: reddit_calls,
            items: vec![EvidenceItem::new(
                "composio:reddit",
                "https://www.reddit.com/r/rust/comments/abc/test/",
                "rust thread",
                "reddit summary",
                EvidenceTier::Primary,
                ReadDepth::SnippetOnly,
            )],
        }));
        let engine = ResearchEngine::with_components(JudgeMode::Auto, secrets, sources)
            .with_cache_dir(cache.path());
        let resp = engine
            .run_query(QueryOptions {
                question: "rust news".into(),
                judge_mode: JudgeMode::Auto,
                delivery_mode: DeliveryMode::Auto,
                explicit_sources: Some(explicit),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(resp.max_hops, 1, "case={label}");
        assert_eq!(
            ca_calls.load(Ordering::SeqCst),
            expected_ca_calls,
            "case={label} unexpected connected_accounts call count"
        );
        if expect_dynamic_used {
            assert!(
                resp.sources_used.iter().any(|s| s == "composio:newsapi_mock"),
                "case={label} expected composio:newsapi_mock in sources_used={:?} errors={:?}",
                resp.sources_used,
                resp.source_errors
            );
        }
    }
}

// =========================================================================
// Cycle 2 — W1.1.2 + W1.1.3: quota_exhausted 6h cooldown & admission skip
// =========================================================================

#[test]
fn w11_fault_classification_distinguishes_quota_exhausted_and_rate_limited() {
    use wrr::provider::classify_provider_fault;
    use wrr::telemetry::classify_error;
    use wrr::types::FaultClass;

    for msg in [
        "quota_exhausted",
        "Quota exhausted for billing period",
        "HTTP 402",
        "status 402",
        "HTTP 432",
        "status 432",
        "Payment Required",
        "exceeded credit limit",
        "credits exhausted",
        "usage limit exceeded",
        "monthly quota reached",
        "insufficient credits",
        "insufficient balance",
    ] {
        assert_eq!(
            classify_provider_fault(msg),
            "quota_exhausted",
            "expected quota_exhausted for: {msg}"
        );
    }

    for msg in [
        "HTTP 429",
        "rate limited by upstream",
        "rate_limit exceeded",
        "Too Many Requests",
    ] {
        assert_eq!(
            classify_provider_fault(msg),
            "rate_limited",
            "expected rate_limited for: {msg}"
        );
    }

    for msg in [
        "quota_exhausted",
        "quota exhausted",
        "HTTP 402",
        "status 402",
        "HTTP 432",
        "status 432",
        "HTTP 429 quota_exhausted",
        "HTTP 429 insufficient credits",
        "payment required",
        "credit limit",
        "credits exhausted",
        "usage limit exceeded",
        "monthly quota",
        "insufficient credits",
        "insufficient balance",
    ] {
        let (fc, rc) = classify_error(msg);
        assert_eq!(fc, FaultClass::UpstreamDegraded, "msg={msg}");
        assert_eq!(rc, "quota_exhausted", "msg={msg}");
    }
    assert_eq!(
        classify_error("HTTP 429 Too Many Requests"),
        (FaultClass::UpstreamDegraded, "http_429_rate_limited".to_string())
    );
    assert_eq!(
        classify_error("skipped:quota_exhausted"),
        (FaultClass::UpstreamDegraded, "skipped:quota_exhausted".to_string())
    );
    assert_eq!(
        classify_error("skipped:breaker_open"),
        (FaultClass::UpstreamDegraded, "skipped:breaker_open".to_string())
    );
}

#[tokio::test]
async fn w11_adapters_map_402_432_and_quota_phrases_to_6h_cooldown_vs_429_30s() {
    use wrr::provider::{BreakerState, ProviderRuntime};
    use wrr::sources::model_search::DeepSeekScout;

    let (srv_402, _) = mock_http(402, json!({"error":"payment required"})).await;
    let (srv_432, _) = mock_http(432, json!({"error":"limit"})).await;
    let (srv_phrase, _) = mock_http(403, json!({"error":"insufficient credits for workspace"})).await;
    let (srv_429, _) = mock_http(429, json!({"error":"slow down"})).await;
    let secrets = SecretStore::from_in_memory(HashMap::from([
        ("TAVILY_API_KEY".into(), "fixture".into()),
        ("BRAVE_API_KEY".into(), "fixture".into()),
        ("BOCHA_API_KEY".into(), "fixture".into()),
        ("EXA_API_KEY".into(), "fixture".into()),
        ("DEEPSEEK_API_KEY".into(), "fixture".into()),
    ]));

    for url in [&srv_402, &srv_432] {
        for err in [
            TavilyAdapter::with_api_base(secrets.clone(), url)
                .search("q", 2)
                .await
                .unwrap_err()
                .to_string(),
            BraveAdapter::with_api_base(secrets.clone(), url)
                .search("q", 2)
                .await
                .unwrap_err()
                .to_string(),
            BochaAdapter::with_api_base(secrets.clone(), url)
                .search("q", 2)
                .await
                .unwrap_err()
                .to_string(),
            ExaDirectAdapter::with_api_base(secrets.clone(), url)
                .with_mcporter_fallback(false)
                .search("q", 2)
                .await
                .unwrap_err()
                .to_string(),
            DeepSeekScout::with_endpoints(
                secrets.clone(),
                format!("{url}/anthropic/v1/messages"),
                None,
            )
            .search("q", 2)
            .await
            .unwrap_err()
            .to_string(),
        ] {
            assert!(
                err.contains("quota_exhausted"),
                "expected quota_exhausted in adapter error: {err}"
            );
        }
    }

    // Quota phrase in body on Tavily, Brave, Bocha even without 402/432
    for err in [
        TavilyAdapter::with_api_base(secrets.clone(), &srv_phrase)
            .search("q", 2)
            .await
            .unwrap_err()
            .to_string(),
        BraveAdapter::with_api_base(secrets.clone(), &srv_phrase)
            .search("q", 2)
            .await
            .unwrap_err()
            .to_string(),
        BochaAdapter::with_api_base(secrets.clone(), &srv_phrase)
            .search("q", 2)
            .await
            .unwrap_err()
            .to_string(),
    ] {
        assert!(
            err.contains("quota_exhausted"),
            "expected quota_exhausted for body phrase: {err}"
        );
    }

    // Bridge HTTP 402 opens breaker with quota_exhausted 21600s cooldown
    let root = tempfile::tempdir().unwrap();
    let manifest_path = root.path().join("manifest.json");
    let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_port = bridge_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = bridge_listener.accept().await {
            let mut stream = BufReader::new(stream);
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = value.trim().parse().unwrap_or(0);
                }
            }
            if len > 0 {
                let mut buf = vec![0u8; len];
                let _ = stream.read_exact(&mut buf).await;
            }
            let body = r#"{"error":"payment required"}"#;
            let resp = format!(
                "HTTP/1.1 402 Payment Required\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });
    let entry = json!({
        "id": "bridge:papers",
        "cost": "free_capped",
        "quota_group": "pool",
        "capabilities": ["search"],
        "tags": ["paper"]
    });
    fs::write(&manifest_path, json!([entry]).to_string()).unwrap();
    let profile = json!({
        "fetch_bridge": {
            "port": bridge_port,
            "manifest": manifest_path,
            "grants": [entry]
        }
    });
    let config_path = root.path().join("profile.json");
    fs::write(&config_path, profile.to_string()).unwrap();
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_wrr"));
    cmd.env_clear()
        .env("HOME", root.path())
        .env("USERPROFILE", root.path())
        .env("PATH", root.path())
        .env("WRR_CACHE_DIR", root.path().join("cache"))
        .env("WRR_PROFILE_PATH", &config_path);
    for key in ["SystemRoot", "TEMP", "TMP", "PATHEXT"] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let out = cmd
        .args(["query", "aurora", "--sources", "bridge:papers", "--json"])
        .output()
        .await
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["source_errors"]["bridge:papers"], "quota_exhausted");
    let rt_map: HashMap<String, ProviderRuntime> =
        serde_json::from_slice(&fs::read(root.path().join("cache/provider_runtime.json")).unwrap())
            .unwrap();
    assert_eq!(rt_map["bridge:papers"].state, BreakerState::Open);
    assert_eq!(rt_map["bridge:papers"].accounting.last_fault, "quota_exhausted");
    assert_eq!(rt_map["bridge:papers"].config.cooldown.as_secs(), 21_600);

    // HTTP 429 opens breaker with rate_limited 30s cooldown
    let cache_429 = tempfile::tempdir().unwrap();
    let (exa_ok, _) = mock_http(200, json!({"results":[]})).await;
    let (llm, _) = mock_llm_server(json!({})).await;
    let (eng_429, _) = build_engine_with_mock_llm(
        cache_429.path(),
        &srv_429,
        &exa_ok,
        &exa_ok,
        &exa_ok,
        &llm,
        JudgeMode::Heuristic,
    );
    let r429 = eng_429
        .run_query(QueryOptions {
            question: "aurora".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["tavily".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(r429.source_errors["tavily"], "http_429_rate_limited");
    let rt_429: HashMap<String, ProviderRuntime> =
        serde_json::from_slice(&fs::read(cache_429.path().join("provider_runtime.json")).unwrap())
            .unwrap();
    assert_eq!(rt_429["tavily"].state, BreakerState::Open);
    assert_eq!(rt_429["tavily"].accounting.last_fault, "rate_limited");
    assert_eq!(rt_429["tavily"].config.cooldown.as_secs(), 30);
}

#[tokio::test]
async fn w11_admission_short_circuits_open_breakers_in_metadata_only_and_handles_race() {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use wrr::provider::{BreakerConfig, BreakerState, ProviderRuntime};

    let now_ms = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
    };

    let (tavily, tavily_calls) = mock_http(
        200,
        json!({"results":[{"url":"https://tavily.example/1","title":"Aurora","content":"Tavily content."}]}),
    )
    .await;
    let (exa, exa_calls) = mock_http(
        200,
        json!({"results":[{"url":"https://exa.example/1","title":"Aurora","highlights":["Aurora primary evidence text about solar winds."]}]}),
    )
    .await;
    let (llm, _) = mock_llm_server(json!({})).await;

    // 1. Cross-process refresh: construct engine BEFORE writing open quota_exhausted breaker to disk
    let cache = tempfile::tempdir().unwrap();
    let (engine, _) = build_engine_with_mock_llm(
        cache.path(),
        &tavily,
        &exa,
        &exa,
        &exa,
        &llm,
        JudgeMode::Heuristic,
    );
    let mut quota_rt = ProviderRuntime::default();
    quota_rt.state = BreakerState::Open;
    quota_rt.consecutive_failures = 1;
    quota_rt.opened_at_ms = Some(now_ms());
    quota_rt.accounting.last_fault = "quota_exhausted".into();
    quota_rt.config = BreakerConfig {
        failure_threshold: 1,
        cooldown: Duration::from_secs(21_600),
    };
    fs::write(
        cache.path().join("provider_runtime.json"),
        serde_json::to_vec(&HashMap::from([("tavily", quota_rt.clone())])).unwrap(),
    )
    .unwrap();

    let resp = engine
        .run_query(QueryOptions {
            question: "aurora solar winds".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["tavily".into(), "exa".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(tavily_calls.load(Ordering::SeqCst), 0);
    assert_eq!(exa_calls.load(Ordering::SeqCst), 1);
    let meta = &resp.source_metadata["tavily"];
    assert_eq!(meta["status"], "skipped:quota_exhausted");
    assert_eq!(meta["skipped"], true);
    assert_eq!(meta["skip_reason"], "skipped:quota_exhausted");
    assert_eq!(meta["breaker_state"], "open");
    assert_eq!(meta["last_fault"], "quota_exhausted");
    assert_eq!(meta["blocked_by"], "tavily");
    assert_eq!(meta["cooldown_secs"], 21_600);
    assert!(meta["remaining_cooldown_ms"].as_u64().unwrap() > 0);
    assert!(!resp.sources_used.iter().any(|s| s == "tavily"));
    assert!(resp.sources_used.iter().any(|s| s == "exa"));
    assert!(resp.source_errors.is_empty(), "source_errors={:?}", resp.source_errors);

    // 2. Generic open breaker (timeout) records skipped:breaker_open in metadata only
    let mut timeout_rt = ProviderRuntime::default();
    timeout_rt.state = BreakerState::Open;
    timeout_rt.consecutive_failures = 3;
    timeout_rt.opened_at_ms = Some(now_ms());
    timeout_rt.accounting.last_fault = "timeout".into();
    timeout_rt.config = BreakerConfig {
        failure_threshold: 3,
        cooldown: Duration::from_secs(30),
    };
    fs::write(
        cache.path().join("provider_runtime.json"),
        serde_json::to_vec(&HashMap::from([("tavily", timeout_rt)])).unwrap(),
    )
    .unwrap();
    let resp_timeout = engine
        .run_query(QueryOptions {
            question: "aurora".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["tavily".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(tavily_calls.load(Ordering::SeqCst), 0);
    assert_eq!(resp_timeout.source_metadata["tavily"]["skipped"], true);
    assert_eq!(resp_timeout.source_metadata["tavily"]["status"], "skipped:breaker_open");
    assert_eq!(resp_timeout.source_metadata["tavily"]["skip_reason"], "skipped:breaker_open");
    assert!(resp_timeout.sources_used.is_empty());
    assert!(resp_timeout.source_errors.is_empty());
    assert!(!resp_timeout.judgment.sufficient);

    // 3. All-skipped explicit multi-source query never reports sufficient: true
    fs::write(
        cache.path().join("provider_runtime.json"),
        serde_json::to_vec(&HashMap::from([
            ("tavily", quota_rt.clone()),
            ("exa", quota_rt),
        ]))
        .unwrap(),
    )
    .unwrap();
    exa_calls.store(0, Ordering::SeqCst);
    let resp_all = engine
        .run_query(QueryOptions {
            question: "aurora".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["tavily".into(), "exa".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(tavily_calls.load(Ordering::SeqCst), 0);
    assert_eq!(exa_calls.load(Ordering::SeqCst), 0);
    assert!(resp_all.sources_used.is_empty());
    assert!(resp_all.source_errors.is_empty());
    assert!(!resp_all.judgment.sufficient);
    assert_eq!(resp_all.source_metadata["tavily"]["skip_reason"], "skipped:quota_exhausted");
    assert_eq!(resp_all.source_metadata["exa"]["skip_reason"], "skipped:quota_exhausted");

    // 4. Cross-process race inside search_source: query #1 trips quota breaker on disk before query #2
    struct RaceObsidianAdapter {
        runtime_path: std::path::PathBuf,
        calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl SourceAdapter for RaceObsidianAdapter {
        fn id(&self) -> &str {
            "obsidian_qmd"
        }
        fn display_name(&self) -> &str {
            "Race Obsidian"
        }
        fn dialect_hint(&self) -> &str {
            "race test"
        }
        async fn search(&self, _q: &str, _max: usize) -> anyhow::Result<Vec<EvidenceItem>> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                let mut rt = ProviderRuntime::default();
                rt.state = BreakerState::Open;
                rt.consecutive_failures = 1;
                rt.opened_at_ms = Some(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_millis(),
                );
                rt.accounting.last_fault = "quota_exhausted".into();
                rt.config = BreakerConfig {
                    failure_threshold: 1,
                    cooldown: Duration::from_secs(21_600),
                };
                fs::write(
                    &self.runtime_path,
                    serde_json::to_vec(&HashMap::from([("obsidian_qmd", rt)])).unwrap(),
                )
                .unwrap();
            }
            Ok(vec![])
        }
    }

    let race_cache = tempfile::tempdir().unwrap();
    let race_calls = Arc::new(AtomicUsize::new(0));
    let (race_llm, _) = mock_llm_server(json!({
        "queries": {"obsidian_qmd": ["q1", "q2"]},
        "should_continue": false,
        "sufficient": false,
        "open_gaps": []
    }))
    .await;
    let race_secrets = SecretStore::from_in_memory(HashMap::new());
    let race_sources = SourceRegistry::new_local_only(race_secrets.clone(), HashMap::new())
        .with_adapter(Arc::new(RaceObsidianAdapter {
            runtime_path: race_cache.path().join("provider_runtime.json"),
            calls: race_calls.clone(),
        }));
    let mut race_router = DecisionRouter::new(JudgeMode::Local, race_secrets.clone());
    let race_judge = Arc::new(LocalOpenAiJudge::with_endpoint(
        &race_llm,
        "mock-planner-judge",
        Some("fixture".into()),
        race_secrets.clone(),
    ));
    race_router.local = race_judge.clone();
    race_router.planner = race_judge;
    let race_engine = ResearchEngine::with_components(JudgeMode::Local, race_secrets, race_sources)
        .with_cache_dir(race_cache.path())
        .with_router(race_router);

    let race_resp = race_engine
        .run_query(QueryOptions {
            question: "aurora race".into(),
            judge_mode: JudgeMode::Local,
            deep: true,
            explicit_sources: Some(vec!["obsidian_qmd".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(race_calls.load(Ordering::SeqCst), 1, "query #2 must not run after admit() fails");
    assert_eq!(race_resp.source_metadata["obsidian_qmd"]["skipped"], true);
    assert_eq!(
        race_resp.source_metadata["obsidian_qmd"]["skip_reason"],
        "skipped:quota_exhausted"
    );
    assert!(
        race_resp.source_errors.is_empty(),
        "race skip must not enter source_errors: {:?}",
        race_resp.source_errors
    );
    assert!(
        race_resp.sources_used.iter().any(|s| s == "obsidian_qmd"),
        "first executed query must remain recorded even when second query is breaker-skipped: {:?}",
        race_resp.sources_used
    );
    let race_attempts: u64 = race_resp.hop_trace.iter().map(|h| h.attempts).sum();
    assert_eq!(race_attempts, 1, "only the first executed query counts; skipped second query is 0");
    assert!(!race_resp.judgment.sufficient);
}

// =========================================================================
// Cycle 3 — W1.2.1: Offline doctor local SOPS+age & SecretStore::redact
// =========================================================================

fn compile_mock_sops_and_op_bins() -> tempfile::TempDir {
    static BINS: std::sync::LazyLock<tempfile::TempDir> = std::sync::LazyLock::new(|| {
        let dir = tempfile::tempdir().unwrap();
        let sops_src = dir.path().join("mock_sops.rs");
        fs::write(
            &sops_src,
            r##"
use std::fs;
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let bundle = args.last().expect("bundle arg").clone();
    let count_path = format!("{bundle}.called");
    let prev: u32 = fs::read_to_string(&count_path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    fs::write(&count_path, (prev + 1).to_string()).unwrap();

    for forbidden in [
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
        "http_proxy", "https_proxy", "all_proxy",
        "OP_SERVICE_ACCOUNT_TOKEN", "WRR_SERVE_TOKEN",
    ] {
        assert!(std::env::var_os(forbidden).is_none(), "forbidden env leaked: {}", forbidden);
    }
    assert!(
        std::env::var_os("SOPS_AGE_KEY").is_some()
            || std::env::var_os("SOPS_AGE_KEY_FILE").is_some(),
        "expected SOPS_AGE_KEY or SOPS_AGE_KEY_FILE"
    );
    if let Some(key_file) = std::env::var_os("SOPS_AGE_KEY_FILE") {
        let kf = key_file.to_string_lossy();
        assert!(!kf.starts_with('~'), "SOPS_AGE_KEY_FILE must be expanded before spawn: {}", kf);
        assert!(std::path::Path::new(kf.as_ref()).is_file(), "SOPS_AGE_KEY_FILE missing: {}", kf);
    }
    if fs::metadata(format!("{bundle}.fail")).is_ok() {
        eprintln!("mock sops decrypt error");
        std::process::exit(1);
    }
    let plain = fs::read_to_string(format!("{bundle}.plain.json")).unwrap();
    print!("{plain}");
}
"##,
        )
        .unwrap();
        let op_src = dir.path().join("mock_op.rs");
        fs::write(
            &op_src,
            r##"
use std::fs;
fn main() {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    let sentinel = std::path::PathBuf::from(home).join("op_called.sentinel");
    let _ = fs::write(sentinel, "called");
    std::process::exit(1);
}
"##,
        )
        .unwrap();
        for (src, out_name) in [
            (&sops_src, format!("sops{}", std::env::consts::EXE_SUFFIX)),
            (&op_src, format!("op{}", std::env::consts::EXE_SUFFIX)),
        ] {
            let status = Command::new("rustc")
                .arg(src)
                .arg("-o")
                .arg(dir.path().join(out_name))
                .status()
                .unwrap();
            assert!(status.success(), "rustc failed for {src:?}");
        }
        dir
    });
    let copy = tempfile::tempdir().unwrap();
    for name in [
        format!("sops{}", std::env::consts::EXE_SUFFIX),
        format!("op{}", std::env::consts::EXE_SUFFIX),
    ] {
        let src = BINS.path().join(&name);
        let dst = copy.path().join(&name);
        fs::copy(&src, &dst).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    copy
}

fn find_channel_status(report: &Value, id: &str) -> String {
    report["channels"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap()["status"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn w12_offline_doctor_decrypts_local_age_only_sops_without_op_or_leaks() {
    let bins = compile_mock_sops_and_op_bins();
    let root = tempfile::tempdir().unwrap();
    let keys_dir = root.path().join(".config/sops/age");
    fs::create_dir_all(&keys_dir).unwrap();
    fs::write(
        keys_dir.join("keys.txt"),
        "AGE-SECRET-KEY-1MOCKFAKEKEY0000000000000000000000000000000000000000000\n",
    )
    .unwrap();

    let fake_secret = ["sk", "-mock-deepseek-sops-99887766"].concat();
    let bundle = root.path().join("secrets.sops.json");
    fs::write(
        &bundle,
        json!({
            "DEEPSEEK_API_KEY": "ENC[AES256_GCM,data:mock]",
            "sops": {
                "age": [{"recipient": "age1mockrecipient"}],
                "version": "3.9.0"
            }
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        format!("{}.plain.json", bundle.display()),
        json!({"DEEPSEEK_API_KEY": fake_secret}).to_string(),
    )
    .unwrap();

    let profile = json!({
        "sops_bundle_path": bundle,
        "op_secret_refs": {
            "DEEPSEEK_API_KEY": "Vault/item_ds/credential",
            "EXA_API_KEY": "Vault/item_exa/credential"
        }
    });
    let config = root.path().join("profile.json");
    fs::write(&config, profile.to_string()).unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wrr"));
    cmd.env_clear()
        .env("HOME", root.path())
        .env("USERPROFILE", root.path())
        .env("PATH", bins.path())
        .env("WRR_CACHE_DIR", root.path().join("cache"))
        .env("WRR_PROFILE_PATH", &config)
        .env("HTTP_PROXY", "http://127.0.0.1:9999")
        .env("HTTPS_PROXY", "http://127.0.0.1:9999")
        .env("ALL_PROXY", "http://127.0.0.1:9999")
        .env("http_proxy", "http://127.0.0.1:9999")
        .env("https_proxy", "http://127.0.0.1:9999")
        .env("all_proxy", "http://127.0.0.1:9999")
        .env("OP_SERVICE_ACCOUNT_TOKEN", "ops_mock_token_1234567890")
        .env("WRR_SERVE_TOKEN", "mock_serve_token");
    for key in ["SystemRoot", "TEMP", "TMP", "PATHEXT"] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let out = cmd.args(["doctor", "--json"]).output().unwrap();
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!stdout.contains(&fake_secret), "secret leaked to stdout");
    let health_disk = fs::read_to_string(root.path().join("cache/health.json")).unwrap();
    assert!(!health_disk.contains(&fake_secret), "secret leaked to health.json");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(find_channel_status(&report, "model_search:deepseek"), "ok");
    assert_eq!(
        fs::read_to_string(format!("{}.called", bundle.display())).unwrap(),
        "1",
        "sops must be invoked exactly once"
    );
    assert!(!root.path().join("op_called.sentinel").exists(), "op must never be called offline");
}

#[test]
fn w12_offline_doctor_degrades_gracefully_for_missing_key_kms_hybrid_and_corrupt_sops() {
    let bins = compile_mock_sops_and_op_bins();
    let fake_secret = ["sk", "-mock-ds-should-not-load-11223344"].concat();

    // Cases: (label, write_age_key, sops_meta, fail_sops, expect_sops_called)
    let cases = [
        (
            "missing_age_key",
            false,
            json!({"age": [{"recipient": "age1mock"}]}),
            false,
            false,
        ),
        (
            "kms_only",
            true,
            json!({"kms": [{"arn": "arn:aws:kms:us-east-1:1:key/k"}]}),
            false,
            false,
        ),
        (
            "hybrid_age_and_gcp_kms",
            true,
            json!({"age": [{"recipient": "age1mock"}], "gcp_kms": [{"resource_id": "projects/p"}]}),
            false,
            false,
        ),
        (
            "corrupt_sops_exit_1",
            true,
            json!({"age": [{"recipient": "age1mock"}]}),
            true,
            true,
        ),
        (
            "pgp_present",
            true,
            json!({"age": [{"recipient": "age1mock"}], "pgp": [{"fp": "ABC"}]}),
            false,
            false,
        ),
        (
            "key_groups_present",
            true,
            json!({"age": [{"recipient": "age1mock"}], "key_groups": [{"age": ["age1mock"]}]}),
            false,
            false,
        ),
        (
            "shamir_threshold_gt_1",
            true,
            json!({"age": [{"recipient": "age1mock"}], "shamir_threshold": 2}),
            false,
            false,
        ),
    ];

    for (label, write_key, meta, fail_sops, expect_called) in cases {
        let root = tempfile::tempdir().unwrap();
        if write_key {
            let keys_dir = root.path().join(".config/sops/age");
            fs::create_dir_all(&keys_dir).unwrap();
            fs::write(keys_dir.join("keys.txt"), "AGE-SECRET-KEY-1MOCK\n").unwrap();
        }
        let bundle = root.path().join("secrets.sops.json");
        fs::write(&bundle, json!({"sops": meta}).to_string()).unwrap();
        fs::write(
            format!("{}.plain.json", bundle.display()),
            json!({"DEEPSEEK_API_KEY": fake_secret}).to_string(),
        )
        .unwrap();
        if fail_sops {
            fs::write(format!("{}.fail", bundle.display()), "fail").unwrap();
        }
        let config = root.path().join("profile.json");
        fs::write(
            &config,
            json!({
                "sops_bundle_path": bundle,
                "op_secret_refs": {"DEEPSEEK_API_KEY": "Vault/item/credential"}
            })
            .to_string(),
        )
        .unwrap();

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_wrr"));
        cmd.env_clear()
            .env("HOME", root.path())
            .env("USERPROFILE", root.path())
            .env("PATH", bins.path())
            .env("WRR_CACHE_DIR", root.path().join("cache"))
            .env("WRR_PROFILE_PATH", &config);
        for key in ["SystemRoot", "TEMP", "TMP", "PATHEXT"] {
            if let Some(v) = std::env::var_os(key) {
                cmd.env(key, v);
            }
        }
        let out = cmd.args(["doctor", "--json"]).output().unwrap();
        assert!(out.status.success(), "case={label} stderr={}", String::from_utf8_lossy(&out.stderr));
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            find_channel_status(&report, "model_search:deepseek"),
            "missing_config",
            "case={label}"
        );
        assert_eq!(
            Path::new(&format!("{}.called", bundle.display())).exists(),
            expect_called,
            "case={label}"
        );
        assert!(!root.path().join("op_called.sentinel").exists(), "case={label}");
    }
}

#[tokio::test]
async fn w12_isolated_offline_store_blocks_op_and_redacts_overlapping_secrets() {
    use wrr::profile::ProfileConfig;

    let mut profile = ProfileConfig::default();
    profile
        .op_secret_refs
        .insert("DEEPSEEK_API_KEY".into(), "Vault/item123/credential".into());
    profile
        .op_secret_refs
        .insert("MANAGED_KEY".into(), "op://Vault/item123/token".into());

    let store = SecretStore::with_profile_isolated_offline(profile.clone());
    assert!(
        store
            .get_op_ref_for_names(&["DEEPSEEK_API_KEY"])
            .await
            .unwrap_err()
            .to_string()
            .contains("offline configuration only")
    );
    assert!(store.get_managed_ref("MANAGED_KEY").await.is_err());

    let short_secret = ["wrr", "_fake_tok_1234"].concat();
    let long_secret = format!("{short_secret}_extended_99");

    // Run in isolated child subprocess so PATH/HOME/SOPS_AGE_KEY_FILE stay hermetic
    if std::env::var_os("TEST_WRR_W12_REDACT_CHILD").is_none() {
        let root = tempfile::tempdir().unwrap();
        let bins = compile_mock_sops_and_op_bins();
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.env_clear()
            .env("HOME", root.path())
            .env("USERPROFILE", root.path())
            .env("PATH", bins.path())
            .env("TEST_WRR_W12_REDACT_CHILD", "1")
            .env("TEST_WRR_W12_ROOT", root.path())
            .args([
                "--exact",
                "w12_isolated_offline_store_blocks_op_and_redacts_overlapping_secrets",
            ]);
        for key in ["SystemRoot", "TEMP", "TMP", "PATHEXT"] {
            if let Some(v) = std::env::var_os(key) {
                cmd.env(key, v);
            }
        }
        let status = cmd.status().unwrap();
        assert!(status.success());
        return;
    }

    let child_root = Path::new(&std::env::var("TEST_WRR_W12_ROOT").unwrap()).to_path_buf();
    let child_env = child_root.join("short.env");
    let child_bundle = child_root.join("long.sops.json");
    let mut cprof = ProfileConfig::default();
    cprof.env_file_path = Some(child_env.to_string_lossy().to_string());
    cprof.sops_bundle_path = Some(child_bundle.to_string_lossy().to_string());
    fs::write(&child_env, format!("SHORT_KEY={short_secret}\n")).unwrap();
    fs::write(
        &child_bundle,
        json!({"LONG_KEY": "ENC[mock]", "sops": {"age": [{"recipient": "age1mock"}]}}).to_string(),
    )
    .unwrap();
    fs::write(
        format!("{}.plain.json", child_bundle.display()),
        json!({"LONG_KEY": long_secret}).to_string(),
    )
    .unwrap();
    let child_keys = child_root.join(".config/sops/age");
    fs::create_dir_all(&child_keys).unwrap();
    fs::write(child_keys.join("keys.txt"), "AGE-SECRET-KEY-1MOCK\n").unwrap();

    let rstore = SecretStore::with_profile_isolated_offline(cprof);
    // Load SHORT_KEY into cache, and trigger sops_map load via an unset key so LONG_KEY stays only in sops_map
    assert_eq!(rstore.get_env_or_sops(&["SHORT_KEY"]).await, Some(short_secret.clone()));
    assert_eq!(rstore.get_env_or_sops(&["MISSING_KEY"]).await, None);
    let redacted = rstore.redact(&format!("err long={long_secret} short={short_secret}")).await;
    assert_eq!(redacted, "err long=<REDACTED> short=<REDACTED>");
    assert!(!redacted.contains("_extended_99"));
    assert!(!redacted.contains(&short_secret));
}

#[test]
fn w14a_offline_sops_expands_tilde_key_file_and_loads_extra_bundles() {
    let bins = compile_mock_sops_and_op_bins();
    let root = tempfile::tempdir().unwrap();
    let keys_dir = root.path().join("custom_age");
    fs::create_dir_all(&keys_dir).unwrap();
    fs::write(
        keys_dir.join("keys.txt"),
        "AGE-SECRET-KEY-1MOCKFAKEKEY0000000000000000000000000000000000000000000\n",
    )
    .unwrap();

    let fake_secret = ["sk", "-mock-extra-bundle-ds-44556677"].concat();
    let extra_bundle = root.path().join("extra.sops.json");
    fs::write(
        &extra_bundle,
        json!({
            "DEEPSEEK_API_KEY": "ENC[AES256_GCM,data:mock]",
            "sops": {
                "age": [{"recipient": "age1mockrecipient"}],
                "version": "3.9.0"
            }
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        format!("{}.plain.json", extra_bundle.display()),
        json!({"DEEPSEEK_API_KEY": fake_secret}).to_string(),
    )
    .unwrap();

    let config = root.path().join("profile.json");
    fs::write(
        &config,
        json!({
            "extra_sops_bundle_paths": [extra_bundle],
            "op_secret_refs": {"DEEPSEEK_API_KEY": "Vault/item_ds/credential"}
        })
        .to_string(),
    )
    .unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wrr"));
    cmd.env_clear()
        .env("HOME", root.path())
        .env("USERPROFILE", root.path())
        .env("PATH", bins.path())
        .env("WRR_CACHE_DIR", root.path().join("cache"))
        .env("WRR_PROFILE_PATH", &config)
        .env("SOPS_AGE_KEY_FILE", "~/custom_age/keys.txt");
    for key in ["SystemRoot", "TEMP", "TMP", "PATHEXT"] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let out = cmd.args(["doctor", "--json"]).output().unwrap();
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!stdout.contains(&fake_secret), "secret leaked to stdout");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(find_channel_status(&report, "model_search:deepseek"), "ok");
    assert_eq!(
        fs::read_to_string(format!("{}.called", extra_bundle.display())).unwrap(),
        "1"
    );
    assert!(!root.path().join("op_called.sentinel").exists());
}

// =========================================================================
// Cycle 4 — W1.2.2: Unified error URL redaction & linear-time regex audit
// =========================================================================

#[test]
fn w12_sanitize_error_and_feedback_redact_all_params_fragments_and_url_creds() {
    use wrr::telemetry::{
        read_operations_from, record_operation_to, sanitize_error_text, sanitize_feedback_text,
    };
    use wrr::types::FaultClass;

    let params = [
        "key",
        "api_key",
        "apikey",
        "api-key",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "secret",
        "secret_key",
        "client_secret",
        "sig",
        "signature",
        "password",
        "passwd",
        "pwd",
        "auth",
        "authorization",
        "auth_token",
        "xsec_token",
        "xsec_source",
        "cookie",
        "x-api-key",
        "x-goog-api-key",
    ];

    let mut sentinels = Vec::new();
    let mut query_parts = Vec::new();
    let mut kv_parts = Vec::new();
    for (idx, p) in params.iter().enumerate() {
        let s_q = format!("SNTLQ{idx}XYZ9");
        let s_kv = format!("SNTLK{idx}ABC8");
        sentinels.push(s_q.clone());
        sentinels.push(s_kv.clone());
        query_parts.push(format!("{p}={s_q}"));
        kv_parts.push(format!("{p}:{s_kv}"));
    }

    let frag_secret = ["SNTL", "FRAG", "98765"].concat();
    let https_pw = ["SNTL", "HTTPSPW", "54321"].concat();
    let http_pw = ["SNTL", "HTTPPW", "67890"].concat();
    sentinels.push(frag_secret.clone());
    sentinels.push(https_pw.clone());
    sentinels.push(http_pw.clone());

    let raw = format!(
        "request failed https://alice:{https_pw}@api.example.com/v1?{}#access_token={frag_secret} and http://bob:{http_pw}@other.example.com/path?email=user@example.com and https://tokonly123@t.example.com/a and https://:passonly456@p.example.com/b and https://example.com/@handle {}",
        query_parts.join("&"),
        kv_parts.join(" ")
    );

    let out_err = sanitize_error_text(&raw);
    let out_fb = sanitize_feedback_text(&raw);
    assert_eq!(out_err, out_fb);
    assert!(out_err.contains("REDACTED"), "out={out_err}");
    assert!(out_err.contains("https://<REDACTED>@api.example.com/v1"), "out={out_err}");
    assert!(out_err.contains("http://<REDACTED>@other.example.com/path"), "out={out_err}");
    assert!(out_err.contains("https://<REDACTED>@t.example.com/a"), "out={out_err}");
    assert!(out_err.contains("https://<REDACTED>@p.example.com/b"), "out={out_err}");
    assert!(out_err.contains("https://example.com/@handle"), "path @handle must survive: {out_err}");
    assert!(out_err.contains("email=user@example.com"), "non-cred @ in query must survive: {out_err}");
    for s in ["tokonly123", "passonly456"] {
        assert!(!out_err.contains(s), "sentinel {s} leaked in: {out_err}");
    }
    for s in &sentinels {
        assert!(!out_err.contains(s), "sentinel {s} leaked in: {out_err}");
    }

    // Exact short reason codes remain unchanged
    for code in [
        "skipped:quota_exhausted",
        "skipped:breaker_open",
        "http_429_rate_limited",
        "quota_exhausted",
        "missing_config",
        "runtime_error",
    ] {
        assert_eq!(sanitize_error_text(code), code);
    }

    // record_operation_to writes sanitized error_summary to operations.jsonl
    let tmp = tempfile::tempdir().unwrap();
    let ops = tmp.path().join("operations.jsonl");
    record_operation_to(
        &ops,
        "tavily",
        42,
        false,
        FaultClass::UpstreamDegraded,
        "runtime_error",
        &raw,
    )
    .unwrap();
    let raw_disk = fs::read_to_string(&ops).unwrap();
    for s in &sentinels {
        assert!(!raw_disk.contains(s), "sentinel {s} leaked on disk");
    }
    let events = read_operations_from(&ops);
    assert_eq!(events.len(), 1);
    assert!(events[0].error_summary.contains("REDACTED"));
}

#[tokio::test]
async fn w12_source_errors_and_serve_error_json_sanitize_url_secrets() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wrr::serve::{handle_connection, ServeState};
    use wrr::telemetry::read_operations_from;

    struct SecretUrlFailAdapter {
        url_err: String,
    }
    #[async_trait]
    impl SourceAdapter for SecretUrlFailAdapter {
        fn id(&self) -> &str {
            "tavily"
        }
        fn display_name(&self) -> &str {
            "Secret Fail"
        }
        fn dialect_hint(&self) -> &str {
            "test"
        }
        async fn search(&self, _q: &str, _max: usize) -> anyhow::Result<Vec<EvidenceItem>> {
            Err(anyhow::anyhow!("{}", self.url_err))
        }
    }

    let s1 = "SNTLSRCK112233";
    let s2 = "SNTLSRCT445566";
    let s3 = "SNTLSRCF778899";
    let s4 = "SNTLSRCP001122";
    let cache = tempfile::tempdir().unwrap();
    let secrets = SecretStore::from_in_memory(HashMap::new());
    let sources = SourceRegistry::new_local_only(secrets.clone(), HashMap::new()).with_adapter(
        Arc::new(SecretUrlFailAdapter {
            url_err: format!(
                "GET https://u:{s4}@api.example.com/search?api_key={s1}&token={s2}#access_token={s3} failed"
            ),
        }),
    );
    let engine = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, sources)
        .with_cache_dir(cache.path());
    let resp = engine
        .run_query(QueryOptions {
            question: "redact check".into(),
            judge_mode: JudgeMode::Heuristic,
            explicit_sources: Some(vec!["tavily".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    let err_json = serde_json::to_string(&resp.source_errors).unwrap();
    let ops = read_operations_from(&cache.path().join("operations.jsonl"));
    let ops_json = serde_json::to_string(&ops).unwrap();
    for s in [s1, s2, s3, s4] {
        assert!(!err_json.contains(s), "source_errors leaked {s}: {err_json}");
        assert!(!ops_json.contains(s), "operations.jsonl leaked {s}: {ops_json}");
    }

    // serve.rs error JSON payload redaction (depth parse error echoes caller value)
    let open_key = "SNTLOPENKEY12345";
    let open_tok = "SNTLOPENTOK67890";
    let req_body = json!({
        "locator": format!("https://example.com/page?api_key={open_key}&token={open_tok}"),
        "depth": format!("https://example.com/page?api_key={open_key}&token={open_tok}")
    })
    .to_string();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(ServeState::new(None));
    let server = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let _ = handle_connection(stream, state).await;
        }
    });

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST /v1/open HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
        req_body.len()
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut raw_resp = String::new();
    client.read_to_string(&mut raw_resp).await.unwrap();
    server.await.unwrap();
    let json_part = raw_resp.split_once("\r\n\r\n").unwrap().1;
    let parsed: Value = serde_json::from_str(json_part).unwrap();
    let err_msg = parsed["error"].as_str().unwrap();
    assert!(!err_msg.contains(open_key), "serve leaked open_key: {err_msg}");
    assert!(!err_msg.contains(open_tok), "serve leaked open_tok: {err_msg}");
    assert!(err_msg.contains("REDACTED"), "expected REDACTED in serve error: {err_msg}");
}

#[tokio::test]
async fn w14a_serve_error_json_and_captcha_redact_opaque_env_and_cache_secrets() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wrr::profile::ProfileConfig;
    use wrr::serve::{handle_connection, ServeState};
    use wrr::sources::web_extract::CaptchaRequiredError;
    use wrr::types::OpenResponse;

    let opaque_env = "zxq987654321opaqueenv";
    let tmp = tempfile::tempdir().unwrap();
    let env_file = tmp.path().join("opaque.env");
    fs::write(&env_file, format!("OPAQUE_ENV_SECRET={opaque_env}\n")).unwrap();

    let mut profile = ProfileConfig::default();
    profile.env_file_path = Some(env_file.to_string_lossy().to_string());
    let secrets = SecretStore::with_profile_isolated(profile);
    // Do NOT pre-fetch OPAQUE_ENV_SECRET into cache; redact() must cover env_file_map directly.

    struct CaptchaStubAdapter {
        wall_url: String,
        wall_reason: String,
    }
    #[async_trait]
    impl SourceAdapter for CaptchaStubAdapter {
        fn id(&self) -> &str {
            "obsidian_qmd"
        }
        fn display_name(&self) -> &str {
            "Captcha Stub"
        }
        fn dialect_hint(&self) -> &str {
            "test"
        }
        async fn search(&self, _q: &str, _max: usize) -> anyhow::Result<Vec<EvidenceItem>> {
            Ok(vec![])
        }
        async fn open(
            &self,
            _locator: &str,
            _line_range: Option<(usize, usize)>,
        ) -> anyhow::Result<OpenResponse> {
            Err(CaptchaRequiredError {
                wall_kind: "cloudflare".into(),
                url: self.wall_url.clone(),
                reason: self.wall_reason.clone(),
            }
            .into())
        }
    }

    let sources = SourceRegistry::new_local_only(secrets.clone(), HashMap::new()).with_adapter(
        Arc::new(CaptchaStubAdapter {
            wall_url: format!("https://example.com/item/{opaque_env}"),
            wall_reason: format!("challenge embedded {opaque_env}"),
        }),
    );
    let engine = ResearchEngine::with_components(JudgeMode::Heuristic, secrets, sources)
        .with_cache_dir(tmp.path());
    let state = Arc::new(ServeState::with_engine(engine, None));

    // 1. /v1/open depth parse error echoes caller value -> opaque .env secret must be redacted
    let req_body = json!({"locator": "obsidian://note", "depth": opaque_env}).to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st1 = state.clone();
    let s1 = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let _ = handle_connection(stream, st1).await;
        }
    });
    let mut c1 = tokio::net::TcpStream::connect(addr).await.unwrap();
    let raw1 = format!(
        "POST /v1/open HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
        req_body.len()
    );
    c1.write_all(raw1.as_bytes()).await.unwrap();
    let mut resp1 = String::new();
    c1.read_to_string(&mut resp1).await.unwrap();
    s1.await.unwrap();
    let body1 = resp1.split_once("\r\n\r\n").unwrap().1;
    assert!(!body1.contains(opaque_env), "depth error leaked opaque .env secret: {body1}");
    assert!(body1.contains("<REDACTED>"), "expected <REDACTED> in depth error: {body1}");

    // 2. /v1/open CaptchaRequiredError JSON string values must redact opaque .env secret
    let cap_body = json!({"locator": "obsidian://captcha-check"}).to_string();
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let st2 = state.clone();
    let s2 = tokio::spawn(async move {
        if let Ok((stream, _)) = listener2.accept().await {
            let _ = handle_connection(stream, st2).await;
        }
    });
    let mut c2 = tokio::net::TcpStream::connect(addr2).await.unwrap();
    let raw2 = format!(
        "POST /v1/open HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cap_body}",
        cap_body.len()
    );
    c2.write_all(raw2.as_bytes()).await.unwrap();
    let mut resp2 = String::new();
    c2.read_to_string(&mut resp2).await.unwrap();
    s2.await.unwrap();
    let body2 = resp2.split_once("\r\n\r\n").unwrap().1;
    assert!(!body2.contains(opaque_env), "captcha JSON leaked opaque .env secret: {body2}");
    assert!(body2.contains("<REDACTED>"), "expected <REDACTED> in captcha JSON: {body2}");
}

#[test]
fn w12_static_regex_audit_and_linear_time_adversarial_bound() {
    use regex::Regex;
    use std::time::Instant;
    use wrr::telemetry::sanitize_error_text;

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml = fs::read_to_string(manifest_dir.join("Cargo.toml")).unwrap();
    for banned in ["fancy-regex", "pcre2", "onig"] {
        assert!(!cargo_toml.contains(banned), "banned backtracking crate {banned} in Cargo.toml");
    }

    fn walk_rs(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk_rs(&path, out);
            } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    let mut files = Vec::new();
    walk_rs(&manifest_dir.join("src"), &mut files);
    let call_re = Regex::new(r"Regex(?:Builder)?::new\s*\(\s*").unwrap();
    let mut total = 0usize;
    for file in files {
        let text = fs::read_to_string(&file).unwrap();
        for m in call_re.find_iter(&text) {
            total += 1;
            let rest = &text[m.end()..];
            assert!(
                rest.starts_with('"') || rest.starts_with("r\"") || rest.starts_with("r#"),
                "non-literal regex in {}: {}",
                file.display(),
                &rest[..rest.len().min(60)]
            );
        }
    }
    assert!(total > 0, "expected to audit Regex::new calls in src/");

    let payloads = [
        "?key=".repeat(20_000),
        "https://u:p".repeat(10_000),
        "Authorization: Bearer ".repeat(5_000),
        "a".repeat(100_000),
    ];
    let t0 = Instant::now();
    for p in &payloads {
        let _ = sanitize_error_text(p);
    }
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(
        elapsed_ms < 500,
        "sanitize_error_text took {elapsed_ms}ms on 100KB adversarial payloads"
    );
}
