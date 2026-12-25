//! Contract tests for isolated zero-token public-only GitHub REST mode (`github_public_only`)
//! and isolated opt-in ephemeral `opencli:weixin` (`allow_opencli_weixin_in_isolated`).
#![cfg(unix)]

use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wrr::channels::ChannelsManager;
use wrr::decision::JudgeMode;
use wrr::doctor::{probe_github_with_profile, probe_opencli_weixin_with_profile};
use wrr::profile::{validate_profile_file, ProfileConfig};
use wrr::provider::classify_provider_fault;
use wrr::secrets::SecretStore;
use wrr::serve::{serve_listener, ServeState};
use wrr::sources::github::{parse_api_github_locator, GitHubAdapter};
use wrr::sources::opencli::{
    classify_opencli_command, validate_opencli_tier_b, OpenCliTier, OpenCliWeixinAdapter,
};
use wrr::sources::web_extract::CaptchaRequiredError;
use wrr::sources::{classify_open_route_id, SourceAdapter, SourceRegistry};
use wrr::status::{build_status_report, StatusView};
use wrr::types::HealthStatus;
use wrr::verify::ResearchEngine;

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvGuard {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

impl EnvGuard {
    fn set(pairs: &[(&'static str, &str)]) -> Self {
        let mut saved = Vec::with_capacity(pairs.len());
        for &(k, v) in pairs {
            saved.push((k, std::env::var_os(k)));
            std::env::set_var(k, v);
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, prev) in self.saved.drain(..).rev() {
            match prev {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
}

fn write_executable(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[derive(Default)]
struct RecordedRequests {
    entries: Mutex<Vec<(String, bool)>>,
    code_search_hits: AtomicUsize,
}

async fn spawn_mock_github() -> (String, Arc<RecordedRequests>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{}", addr);
    let rec = Arc::new(RecordedRequests::default());
    let rec_srv = rec.clone();
    let base_srv = base.clone();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let rec_c = rec_srv.clone();
            let base_c = base_srv.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let target = first_line.split_whitespace().nth(1).unwrap_or("");
                let has_auth = req
                    .lines()
                    .skip(1)
                    .any(|l| l.to_ascii_lowercase().starts_with("authorization:"));
                rec_c.entries.lock().unwrap().push((target.to_string(), has_auth));

                let (status, extra_hdrs, ct, body): (&str, String, &str, String) =
                    if target == "/rate_limit" {
                        (
                            "200 OK",
                            String::new(),
                            "application/json",
                            json!({"resources": {"core": {"limit": 60, "remaining": 57}}}).to_string(),
                        )
                    } else if target == "/user" {
                        if has_auth {
                            ("200 OK", String::new(), "application/json", json!({"login": "mock-user"}).to_string())
                        } else {
                            ("401 Unauthorized", String::new(), "application/json", json!({"message": "Requires authentication"}).to_string())
                        }
                    } else if target == "/repos/acme-org/pub-repo" {
                        (
                            "200 OK",
                            String::new(),
                            "application/json",
                            json!({
                                "full_name": "acme-org/pub-repo",
                                "html_url": "https://github.com/acme-org/pub-repo",
                                "description": "Public sample repository",
                                "stargazers_count": 42,
                                "default_branch": "main",
                                "license": {"spdx_id": "MIT"}
                            })
                            .to_string(),
                        )
                    } else if target == "/repos/acme-org/pub-repo/readme" {
                        (
                            "200 OK",
                            String::new(),
                            "text/plain; charset=utf-8",
                            "# pub-repo\nPublic README body.\n".to_string(),
                        )
                    } else if target.starts_with("/repos/acme-org/pub-repo/contents/src/main.rs") {
                        (
                            "200 OK",
                            String::new(),
                            "text/plain; charset=utf-8",
                            "fn main() {}\n".to_string(),
                        )
                    } else if target.starts_with("/repos/acme-org/pub-repo/contents/src") {
                        (
                            "200 OK",
                            String::new(),
                            "application/json",
                            json!([{"type": "file", "name": "main.rs"}]).to_string(),
                        )
                    } else if target == "/repos/acme-org/pub-repo/issues/7" {
                        (
                            "200 OK",
                            String::new(),
                            "application/json",
                            json!({"title": "Sample issue", "state": "open", "body": "Public issue body"}).to_string(),
                        )
                    } else if target.starts_with("/repos/acme-org/redir-repo/contents/README.md") {
                        (
                            "302 Found",
                            format!("Location: {}/redirected-target/README.md\r\n", base_c),
                            "text/plain",
                            String::new(),
                        )
                    } else if target == "/redirected-target/README.md" {
                        (
                            "200 OK",
                            String::new(),
                            "text/plain; charset=utf-8",
                            "# Redirected README\nNo auth header leaked.\n".to_string(),
                        )
                    } else if target.starts_with("/repos/acme-org/priv-repo") {
                        (
                            "404 Not Found",
                            String::new(),
                            "application/json",
                            json!({"message": "Not Found"}).to_string(),
                        )
                    } else if target.starts_with("/repos/acme-org/rl403") {
                        (
                            "403 Forbidden",
                            "X-RateLimit-Limit: 60\r\nX-RateLimit-Remaining: 0\r\nX-RateLimit-Reset: 1900000000\r\n".to_string(),
                            "application/json",
                            json!({"message": "API rate limit exceeded"}).to_string(),
                        )
                    } else if target.starts_with("/repos/acme-org/rl429") {
                        (
                            "429 Too Many Requests",
                            "Retry-After: 42\r\nX-RateLimit-Remaining: 0\r\n".to_string(),
                            "application/json",
                            json!({"message": "Too many requests"}).to_string(),
                        )
                    } else if target.starts_with("/search/repositories") {
                        (
                            "200 OK",
                            String::new(),
                            "application/json",
                            json!({
                                "items": [{
                                    "full_name": "acme-org/pub-repo",
                                    "html_url": "https://github.com/acme-org/pub-repo",
                                    "description": "Public sample repository",
                                    "stargazers_count": 42,
                                    "license": {"spdx_id": "MIT"}
                                }]
                            })
                            .to_string(),
                        )
                    } else if target.starts_with("/search/issues") {
                        (
                            "200 OK",
                            String::new(),
                            "application/json",
                            json!({
                                "items": [{
                                    "title": "Public issue hit",
                                    "html_url": "https://github.com/acme-org/pub-repo/issues/7",
                                    "body": "Issue details",
                                    "state": "open"
                                }]
                            })
                            .to_string(),
                        )
                    } else if target.starts_with("/search/code") {
                        rec_c.code_search_hits.fetch_add(1, Ordering::SeqCst);
                        if has_auth {
                            (
                                "200 OK",
                                String::new(),
                                "application/json",
                                json!({
                                    "items": [{
                                        "html_url": "https://github.com/acme-org/pub-repo/blob/main/src/main.rs",
                                        "path": "src/main.rs",
                                        "repository": {"full_name": "acme-org/pub-repo", "description": "desc"}
                                    }]
                                })
                                .to_string(),
                            )
                        } else {
                            (
                                "401 Unauthorized",
                                String::new(),
                                "application/json",
                                json!({"message": "Requires authentication"}).to_string(),
                            )
                        }
                    } else {
                        ("404 Not Found", String::new(), "application/json", json!({"message": "Not Found"}).to_string())
                    };

                let resp = format!(
                    "HTTP/1.1 {status}\r\n{extra_hdrs}Content-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (base, rec)
}

#[tokio::test]
async fn test_github_public_only_explicit_and_isolated_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let gh_log = dir.path().join("gh.log");
    let fake_gh = dir.path().join("gh");
    write_executable(
        &fake_gh,
        &format!("#!/bin/sh\necho \"$*\" >> '{}'\nexit 1\n", gh_log.display()),
    );

    let (api_base, rec) = spawn_mock_github().await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let profiles = [
        ProfileConfig {
            github_public_only: true,
            ..Default::default()
        },
        // Fail-closed: isolated profile with explicit github_public_only: false
        ProfileConfig {
            disable_remote_fallback: true,
            github_public_only: false,
            ..Default::default()
        },
    ];

    for (idx, profile) in profiles.iter().enumerate() {
        rec.entries.lock().unwrap().clear();
        rec.code_search_hits.store(0, Ordering::SeqCst);
        assert!(profile.effective_github_public_only(), "case {idx}");

        // SecretStore refuses to resolve GITHUB_TOKEN / GH_TOKEN in public-only / isolated mode
        let isolated_store = SecretStore::with_profile_isolated(profile.clone());
        assert!(isolated_store.get_github_token().await.is_none(), "case {idx}");

        // Even with tokens pre-populated in memory AND fake gh CLI passed, adapter stays zero-token & zero-gh
        let mut mem = HashMap::new();
        mem.insert("GITHUB_TOKEN".to_string(), "mock-token-value-alpha".to_string());
        mem.insert("GH_TOKEN".to_string(), "mock-token-value-beta".to_string());
        let secrets = SecretStore::from_in_memory(mem);
        let adapter = GitHubAdapter::with_api_base(
            secrets.clone(),
            &api_base,
            Some(fake_gh.to_string_lossy().to_string()),
        )
        .with_profile(profile.clone());
        assert!(adapter.is_public_only());

        // Search skips /search/code and annotates degradation metadata
        let items = adapter.search("acme-org", 6).await.unwrap();
        assert!(!items.is_empty());
        assert_eq!(rec.code_search_hits.load(Ordering::SeqCst), 0);
        for it in &items {
            assert_eq!(it.metadata["auth_mode"], json!("unauthenticated_public_only"));
            assert_eq!(it.metadata["code_search_degraded"], json!(true));
            assert_eq!(it.metadata["degraded_endpoints"], json!(["search/code"]));
        }

        // Open public README, api.github.com metadata, blob, tree, issue, raw, and 302 redirect target
        let readme = adapter.open("https://github.com/acme-org/pub-repo", None).await.unwrap();
        assert!(readme.content.contains("Public README body."));
        assert_eq!(readme.metadata["auth_mode"], json!("unauthenticated_public_only"));

        let api_meta = adapter
            .open("https://api.github.com/repos/acme-org/pub-repo", None)
            .await
            .unwrap();
        assert_eq!(api_meta.metadata["kind"], json!("repository_metadata"));
        assert!(api_meta.content.contains("Public sample repository"));

        let blob = adapter
            .open("https://github.com/acme-org/pub-repo/blob/main/src/main.rs", None)
            .await
            .unwrap();
        assert!(blob.content.contains("fn main()"));

        let tree = adapter
            .open("https://github.com/acme-org/pub-repo/tree/main/src", None)
            .await
            .unwrap();
        assert_eq!(tree.metadata["kind"], json!("tree_contents"));
        assert!(tree.content.contains("main.rs"));

        let issue = adapter
            .open("https://github.com/acme-org/pub-repo/issues/7", None)
            .await
            .unwrap();
        assert!(issue.content.contains("Public issue body"));

        let raw_redir = adapter
            .open(
                "https://raw.githubusercontent.com/acme-org/redir-repo/main/README.md",
                None,
            )
            .await
            .unwrap();
        assert!(raw_redir.content.contains("No auth header leaked."));

        // api.github.com/search/code degrades cleanly without hitting upstream
        let code_err = adapter
            .open("https://api.github.com/search/code?q=secret", None)
            .await
            .unwrap_err()
            .to_string();
        assert!(code_err.contains("github_public_auth_required"), "got: {code_err}");
        assert_eq!(rec.code_search_hits.load(Ordering::SeqCst), 0);

        // Private repo returns 404 without token/gh fallback
        let priv_err = adapter
            .open("https://github.com/acme-org/priv-repo", None)
            .await
            .unwrap_err()
            .to_string();
        assert!(priv_err.contains("HTTP 404"), "got: {priv_err}");

        // 403 rate limit & 429 rate limit produce structured diagnostics classified as rate_limited
        for (loc, expected_code) in [
            ("https://api.github.com/repos/acme-org/rl403", "status=403"),
            ("https://api.github.com/repos/acme-org/rl429", "status=429"),
        ] {
            let rl_err = adapter.open(loc, None).await.unwrap_err().to_string();
            assert!(rl_err.contains("github_public_rate_limited"), "got: {rl_err}");
            assert!(rl_err.contains(expected_code), "got: {rl_err}");
            assert_eq!(classify_provider_fault(&rl_err), "rate_limited");
        }

        // ZERO Authorization headers across ALL requests including redirect target
        let seen = rec.entries.lock().unwrap().clone();
        assert!(seen.iter().any(|(p, _)| p == "/redirected-target/README.md"));
        assert!(
            seen.iter().all(|(_, has_auth)| !has_auth),
            "case {idx}: unexpected Authorization header in {seen:?}"
        );
        assert!(!gh_log.exists(), "case {idx}: gh CLI must never be invoked");

        // Honest doctor (offline & live)
        let d_off = probe_github_with_profile(
            false,
            &secrets,
            &client,
            &api_base,
            Some(fake_gh.clone()),
            profile,
        )
        .await;
        assert_eq!(d_off.status, HealthStatus::Ok);
        assert_eq!(d_off.models, vec!["rest-public-only"]);
        assert!(d_off.detail.contains("unauthenticated public-only REST"));
        assert!(d_off.detail.contains("zero GITHUB_TOKEN"));
        assert!(d_off.detail.contains("private repos inaccessible"));
        assert!(!d_off.detail.contains("rest_auth_ok=true"));

        let d_live = probe_github_with_profile(
            true,
            &secrets,
            &client,
            &api_base,
            Some(fake_gh.clone()),
            profile,
        )
        .await;
        assert_eq!(d_live.status, HealthStatus::Ok);
        assert_eq!(d_live.models, vec!["rest-public-only"]);
        assert!(d_live.detail.contains("core_remaining=57/60"));
        assert!(!d_live.detail.contains("rest_auth_ok=true"));
        assert!(!gh_log.exists());

        // Honest status
        let ch = ChannelsManager::builtin_only().snapshot();
        let st = build_status_report(
            &ch,
            dir.path(),
            dir.path(),
            profile,
            &secrets,
            Some("tech-code"),
            StatusView::Full,
        );
        let gh_st = st.providers.unwrap().into_iter().find(|p| p.id == "github").unwrap();
        assert_eq!(gh_st.auth_mode.as_deref(), Some("unauthenticated_public_only"));
        assert!(gh_st
            .detail
            .as_deref()
            .unwrap()
            .contains("unauthenticated public-only REST"));
    }

    // Non-isolated regression: Authorization header IS sent and /search/code works
    rec.entries.lock().unwrap().clear();
    rec.code_search_hits.store(0, Ordering::SeqCst);
    let mut mem = HashMap::new();
    mem.insert("GITHUB_TOKEN".to_string(), "mock-token-regression".to_string());
    let secrets = SecretStore::from_in_memory(mem);
    let adapter = GitHubAdapter::with_api_base(secrets.clone(), &api_base, None);
    let items = adapter.search("acme-org", 6).await.unwrap();
    assert!(items.iter().any(|it| it.metadata["kind"] == json!("code")));
    assert_eq!(rec.code_search_hits.load(Ordering::SeqCst), 1);
    assert!(rec.entries.lock().unwrap().iter().all(|(_, auth)| *auth));
    let d_reg = probe_github_with_profile(
        true,
        &secrets,
        &client,
        &api_base,
        None,
        &ProfileConfig::default(),
    )
    .await;
    assert_eq!(d_reg.status, HealthStatus::Ok);
    assert!(d_reg.detail.contains("rest_auth_ok=true"));
}

#[test]
fn test_classify_open_route_covers_all_github_hosts() {
    for url in [
        "https://github.com/acme-org/pub-repo",
        "https://api.github.com/repos/acme-org/pub-repo",
        "https://raw.githubusercontent.com/acme-org/pub-repo/main/README.md",
    ] {
        assert_eq!(classify_open_route_id(url, false).unwrap(), "github", "{url}");
    }
    let parsed = parse_api_github_locator("https://api.github.com/repos/acme-org/pub-repo/contents/src?ref=main").unwrap();
    assert_eq!(parsed.path, "repos/acme-org/pub-repo/contents/src");
    assert_eq!(parsed.query_pairs, vec![("ref".to_string(), "main".to_string())]);
}

async fn spawn_serve(state: ServeState) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = Arc::new(state);
    tokio::spawn(async move {
        let _ = serve_listener(listener, st).await;
    });
    addr
}

async fn http_req(addr: SocketAddr, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    let payload = body.map(|v| v.to_string()).unwrap_or_default();
    let raw = if payload.is_empty() {
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        )
    };
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw.as_bytes()).await.unwrap();
    let mut out = String::new();
    stream.read_to_string(&mut out).await.unwrap();
    let (head, rest) = out.split_once("\r\n\r\n").unwrap();
    let code: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let parsed: Value = serde_json::from_str(rest).unwrap_or_else(|_| json!({"raw": rest}));
    (code, parsed)
}

#[tokio::test]
async fn test_opencli_weixin_isolated_opt_in_disabled_sources_and_serve() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let bin_dir = dir.path().join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let log_path = dir.path().join("opencli.log");
    let mode_path = dir.path().join("opencli.mode");
    let mock_bin = bin_dir.join("opencli");
    write_executable(
        &mock_bin,
        &format!(
            r#"#!/bin/sh
echo "$*" >> '{log}'
mode=$(/bin/cat '{mode}' 2>/dev/null || echo ok)
if [ "$mode" = "blocked" ]; then
  echo '{{"ok":false,"error":{{"code":"BLOCKED","message":"sogou.com/antispider captcha"}}}}'
  exit 1
fi
echo '{{"ok":true,"data":[{{"title":"WeChat Public Post","url":"https://mp.weixin.qq.com/s?src=11&timestamp=1776000000&signature=SOGOU_SECRET_99&new=1","summary":"Summary","publish_time":"2026-12-01"}}]}}'
"#,
            log = log_path.display(),
            mode = mode_path.display()
        ),
    );
    let _env = EnvGuard::set(&[("PATH", bin_dir.to_str().unwrap())]);

    // 1. Direct validator & adapter matrix
    let iso_omitted = ProfileConfig {
        disable_remote_fallback: true,
        ..Default::default()
    };
    let iso_false = ProfileConfig {
        disable_remote_fallback: true,
        allow_opencli_weixin_in_isolated: false,
        ..Default::default()
    };
    let iso_true = ProfileConfig {
        disable_remote_fallback: true,
        allow_opencli_weixin_in_isolated: true,
        ..Default::default()
    };
    for blocked in [&iso_omitted, &iso_false] {
        assert!(validate_opencli_tier_b("weixin", "search", blocked).is_err());
        let ad = OpenCliWeixinAdapter::with_bin(mock_bin.to_string_lossy().to_string())
            .with_profile(blocked.clone());
        assert!(ad.search("rust", 2).await.is_err());
        let d = probe_opencli_weixin_with_profile(blocked, Some(mock_bin.clone()));
        assert_eq!(d.status, HealthStatus::Disabled);
        let reg = SourceRegistry::new_local_only(SecretStore::from_in_memory(HashMap::new()), HashMap::new())
            .with_profile(blocked.clone());
        assert!(reg.descriptors().iter().all(|desc| desc.id != "opencli:weixin"));
    }
    assert!(!log_path.exists());

    // Opt-in + disabled_sources still blocks
    for dis in [["opencli:weixin"], ["opencli:*"], ["opencli"]] {
        let mut p = iso_true.clone();
        p.disabled_sources = vec![dis[0].to_string()];
        assert!(validate_opencli_tier_b("weixin", "search", &p).is_err());
        let ad = OpenCliWeixinAdapter::with_bin(mock_bin.to_string_lossy().to_string())
            .with_profile(p.clone());
        assert!(ad.search("rust", 2).await.is_err());
        assert_eq!(probe_opencli_weixin_with_profile(&p, Some(mock_bin.clone())).status, HealthStatus::Disabled);
    }
    assert!(!log_path.exists());

    // Tier C weixin download remains strictly blocked even with opt-in
    assert_eq!(classify_opencli_command("weixin", "download"), OpenCliTier::PersonalCookie);
    assert!(validate_opencli_tier_b("weixin", "download", &iso_true).is_err());

    // Opt-in allowed executes locked ephemeral args & strips signature
    std::fs::write(&mode_path, "ok").unwrap();
    let ad_ok = OpenCliWeixinAdapter::with_bin(mock_bin.to_string_lossy().to_string())
        .with_profile(iso_true.clone());
    let items = ad_ok.search("Rust", 3).await.unwrap();
    assert_eq!(items.len(), 1);
    assert!(!items[0].locator.contains("SOGOU_SECRET_99"));
    assert!(std::fs::read_to_string(&log_path)
        .unwrap()
        .contains("weixin search Rust --limit 3 --site-session ephemeral -f json"));

    // Captcha wall fails closed
    std::fs::write(&mode_path, "blocked").unwrap();
    let err = ad_ok.search("Rust", 3).await.unwrap_err();
    assert!(err.downcast_ref::<CaptchaRequiredError>().is_some());

    // 2. Serve propagation checks
    // Case A: isolated without opt-in
    let eng_blocked = ResearchEngine::new_local_only(JudgeMode::Heuristic)
        .with_cache_dir(dir.path().join("c1"))
        .with_profile(iso_false.clone());
    let addr_b = spawn_serve(ServeState::with_engine(eng_blocked, None)).await;
    let (sc, st_b) = http_req(addr_b, "GET", "/v1/status?view=full", None).await;
    assert_eq!(sc, 200);
    let provs_b = st_b["providers"].as_array().unwrap();
    assert_eq!(
        provs_b.iter().find(|p| p["id"] == "github").unwrap()["auth_mode"],
        "unauthenticated_public_only"
    );
    assert_eq!(
        provs_b.iter().find(|p| p["id"] == "opencli:weixin").unwrap()["state"],
        "disabled"
    );
    let (dc, doc_b) = http_req(addr_b, "GET", "/v1/doctor", None).await;
    assert_eq!(dc, 200);
    let chans_b = doc_b["channels"].as_array().unwrap();
    assert!(chans_b
        .iter()
        .find(|c| c["id"] == "github")
        .unwrap()["detail"]
        .as_str()
        .unwrap()
        .contains("unauthenticated public-only REST"));
    assert_eq!(
        chans_b.iter().find(|c| c["id"] == "opencli:weixin").unwrap()["status"],
        "disabled"
    );
    let (qc, _) = http_req(
        addr_b,
        "POST",
        "/v1/query",
        Some(json!({"question": "rust", "sources": ["opencli:weixin"], "judge": "heuristic"})),
    )
    .await;
    assert_eq!(qc, 403);

    // Case B: isolated WITH opt-in (ok -> 200, captcha -> 422)
    std::fs::write(&mode_path, "ok").unwrap();
    let eng_ok = ResearchEngine::new_local_only(JudgeMode::Heuristic)
        .with_cache_dir(dir.path().join("c2"))
        .with_profile(iso_true.clone());
    let addr_ok = spawn_serve(ServeState::with_engine(eng_ok, None)).await;
    let (_, st_ok) = http_req(addr_ok, "GET", "/v1/status?view=full", None).await;
    assert_eq!(
        st_ok["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == "opencli:weixin")
            .unwrap()["state"],
        "configured_untested"
    );
    let (_, doc_ok) = http_req(addr_ok, "GET", "/v1/doctor", None).await;
    assert_eq!(
        doc_ok["channels"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "opencli:weixin")
            .unwrap()["status"],
        "ok"
    );
    let (qc_ok, qbody_ok) = http_req(
        addr_ok,
        "POST",
        "/v1/query",
        Some(json!({"question": "rust", "sources": ["opencli:weixin"], "judge": "heuristic"})),
    )
    .await;
    assert_eq!(qc_ok, 200, "body={qbody_ok}");

    std::fs::write(&mode_path, "blocked").unwrap();
    let (qc_cap, qbody_cap) = http_req(
        addr_ok,
        "POST",
        "/v1/query",
        Some(json!({"question": "rust-cap", "sources": ["opencli:weixin"], "judge": "heuristic"})),
    )
    .await;
    assert_eq!(qc_cap, 422, "body={qbody_cap}");
    assert_eq!(qbody_cap["code"], "captcha_required");

    // Case C: disabled_sources blocks both github and opencli:weixin
    let iso_dis = ProfileConfig {
        disable_remote_fallback: true,
        allow_opencli_weixin_in_isolated: true,
        disabled_sources: vec!["github".to_string(), "opencli:weixin".to_string()],
        ..Default::default()
    };
    let eng_dis = ResearchEngine::new_local_only(JudgeMode::Heuristic)
        .with_cache_dir(dir.path().join("c3"))
        .with_profile(iso_dis);
    let addr_dis = spawn_serve(ServeState::with_engine(eng_dis, None)).await;
    let (oc_dis, _) = http_req(
        addr_dis,
        "POST",
        "/v1/open",
        Some(json!({"locator": "https://api.github.com/repos/acme-org/pub-repo"})),
    )
    .await;
    assert_eq!(oc_dis, 422);
    let (_, doc_dis) = http_req(addr_dis, "GET", "/v1/doctor", None).await;
    for id in ["github", "opencli:weixin"] {
        assert_eq!(
            doc_dis["channels"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["id"] == id)
                .unwrap()["status"],
            "disabled"
        );
    }
}

#[tokio::test]
async fn test_cli_isolated_github_disabled_and_weixin_captcha_exit_2() {
    let dir = tempfile::tempdir().unwrap();
    let bin_dir = dir.path().join("bin");
    let cache = dir.path().join("cache");
    let state = dir.path().join("state");
    for d in [&bin_dir, &cache, &state] {
        std::fs::create_dir_all(d).unwrap();
    }
    let log_path = dir.path().join("opencli.log");
    write_executable(
        &bin_dir.join("opencli"),
        &format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\necho '{{\"ok\":false,\"error\":{{\"code\":\"BLOCKED\",\"message\":\"sogou.com/antispider captcha\"}}}}'\nexit 1\n",
            log_path.display()
        ),
    );
    let run_cli = |prof: &Path, args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_wrr"))
            .env_clear()
            .env("HOME", dir.path())
            .env("PATH", format!("{}:/usr/bin:/bin", bin_dir.display()))
            .env("WRR_CACHE_DIR", &cache)
            .env("WRR_STATE_DIR", &state)
            .env("WRR_PROFILE_PATH", prof)
            .args(args)
            .output()
            .unwrap()
    };

    // Strict profile validation rejects typos and bad types
    let typo = dir.path().join("typo.json");
    std::fs::write(&typo, json!({"github_public_onli": true}).to_string()).unwrap();
    assert!(validate_profile_file(&typo).is_err());
    let bad_bool = dir.path().join("bad-bool.json");
    std::fs::write(&bad_bool, json!({"allow_opencli_weixin_in_isolated": "true"}).to_string()).unwrap();
    assert!(validate_profile_file(&bad_bool).is_err());

    // 1. disabled_sources: ["github"] + allow_opencli_weixin_in_isolated: false
    let p_dis = dir.path().join("iso-dis.json");
    std::fs::write(
        &p_dis,
        json!({
            "disable_remote_fallback": true,
            "disabled_sources": ["github"],
            "allow_opencli_weixin_in_isolated": false
        })
        .to_string(),
    )
    .unwrap();
    let d_out = run_cli(&p_dis, &["doctor", "--json"]);
    assert!(d_out.status.success());
    let dj: Value = serde_json::from_slice(&d_out.stdout).unwrap();
    assert_eq!(dj["channels"].as_array().unwrap().iter().find(|c| c["id"] == "github").unwrap()["status"], "disabled");
    assert_eq!(dj["channels"].as_array().unwrap().iter().find(|c| c["id"] == "opencli:weixin").unwrap()["status"], "disabled");

    let q_gh = run_cli(&p_dis, &["query", "rust", "--sources", "github", "--judge", "heuristic"]);
    assert!(!q_gh.status.success());
    assert!(String::from_utf8_lossy(&q_gh.stderr).contains("disabled"));

    let o_api = run_cli(&p_dis, &["open", "https://api.github.com/repos/acme-org/pub-repo"]);
    assert!(!o_api.status.success());
    assert!(String::from_utf8_lossy(&o_api.stderr).contains("disabled"));

    let q_wx_off = run_cli(&p_dis, &["query", "rust", "--sources", "opencli:weixin", "--judge", "heuristic"]);
    assert!(!q_wx_off.status.success());
    assert!(!log_path.exists());

    // 2. allow_opencli_weixin_in_isolated: true + captcha -> exit code 2
    let p_on = dir.path().join("iso-on.json");
    std::fs::write(
        &p_on,
        json!({
            "disable_remote_fallback": true,
            "allow_opencli_weixin_in_isolated": true
        })
        .to_string(),
    )
    .unwrap();
    let q_wx_cap = run_cli(&p_on, &["query", "rust", "--sources", "opencli:weixin", "--judge", "heuristic", "--json"]);
    assert_eq!(q_wx_cap.status.code(), Some(2), "stdout={} stderr={}", String::from_utf8_lossy(&q_wx_cap.stdout), String::from_utf8_lossy(&q_wx_cap.stderr));
    let cj: Value = serde_json::from_slice(&q_wx_cap.stdout).unwrap();
    assert_eq!(cj["code"], "captcha_required");
    assert_eq!(cj["wall_kind"], "sogou_weixin_captcha");
}
