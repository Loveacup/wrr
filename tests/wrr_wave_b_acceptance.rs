//! Wave B-1 offline, cross-platform (Mac + Windows) acceptance tests.
//! Every network stub is loopback-only (`#[cfg(test)]` integration harness), zero external calls.

use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wrr::channels::{builtin_default_channels, parse_and_validate_channels, BillingMode};
use wrr::secrets::SecretStore;
use wrr::sources::mcporter::{parse_douyin_aweme_id, parse_douyin_open_response, TikHubAdapter};
use wrr::sources::tech_code::{
    parse_mcp_stream_response, parse_owner_repo, parse_package_spec, DeepWikiAdapter, DepsDevAdapter,
    GrepAppAdapter, OsvAdapter, DEPS_DEV_BASE, DEEPWIKI_MCP_ENDPOINT, GREP_APP_MCP_ENDPOINT,
    OSV_API_BASE,
};
use wrr::sources::{SourceAdapter, SourceRegistry};
use wrr::types::OpenOptions;

#[test]
fn waveb_official_https_host_pinning_defaults_only() {
    // Production library constructors expose only the four official HTTPS endpoints.
    // Loopback capture/migration tests live in `src/sources/tech_code.rs` `#[cfg(test)]`.
    assert_eq!(DeepWikiAdapter::new().endpoint(), DEEPWIKI_MCP_ENDPOINT);
    assert_eq!(GrepAppAdapter::new().endpoint(), GREP_APP_MCP_ENDPOINT);
    assert_eq!(DepsDevAdapter::new().api_base(), DEPS_DEV_BASE);
    assert_eq!(OsvAdapter::new().api_base(), OSV_API_BASE);
}

#[test]
fn waveb_deepwiki_and_grep_app_mcp_json_and_sse_without_credentials() {
    let json_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": { "content": [ { "type": "text", "text": "DeepWiki architecture answer" } ] }
    }).to_string();
    let parsed = parse_mcp_stream_response("application/json", &json_body).unwrap();
    assert_eq!(parsed["id"], 1);
    assert_eq!(parsed["jsonrpc"], "2.0");

    let sse_body = format!(
        ": keepalive\n\ndata: {}\n\nevent: message\ndata: {}\n\n",
        json!({"jsonrpc":"2.0","method":"notifications/message","params":{}}),
        json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"search hit snippet"}]}})
    );
    let parsed = parse_mcp_stream_response("text/event-stream", &sse_body).unwrap();
    assert_eq!(parsed["id"], 1);
    assert_eq!(parsed["result"]["content"][0]["text"], "search hit snippet");
}

#[test]
fn waveb_mcp_malformed_sse_jsonrpc_error_checkpoint_and_size_caps_fail_closed() {
    assert!(parse_mcp_stream_response("application/json", "{not json").is_err());
    assert!(parse_mcp_stream_response("text/event-stream", "data: {broken\n\n").is_err());
    assert!(parse_mcp_stream_response("application/json", "").is_err());
    assert!(parse_mcp_stream_response("application/json", "<html><body>no</body></html>").is_err());
    assert!(parse_mcp_stream_response("text/event-stream", ": comment only\n\n").is_err());
    assert!(parse_mcp_stream_response("text/event-stream", "data: {}\n\ndata: {}\n\n").is_err());
    let mismatch = json!({
        "jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"other"}]}
    }).to_string();
    assert!(parse_mcp_stream_response("application/json", &mismatch).is_err());
}

#[tokio::test]
async fn waveb_zero_requests_without_valid_identifiers_and_api_paths() {
    // Invalid identifiers return empty before any HTTP request is attempted.
    assert!(DeepWikiAdapter::new()
        .search("rust ownership and lifetimes explained", 5)
        .await
        .unwrap()
        .is_empty());
    assert!(DepsDevAdapter::new()
        .search("rust ownership and lifetimes explained", 5)
        .await
        .unwrap()
        .is_empty());
    assert!(DepsDevAdapter::new()
        .search("npm:@", 5)
        .await
        .unwrap()
        .is_empty());
    assert!(OsvAdapter::new()
        .search("rust ownership and lifetimes explained", 5)
        .await
        .unwrap()
        .is_empty());
}

#[test]
fn waveb_identifier_parsers_are_strict() {
    assert_eq!(parse_owner_repo("rust-lang/rust").unwrap(), ("rust-lang".into(), "rust".into()));
    assert_eq!(parse_owner_repo("https://github.com/acme/widget.git").unwrap(), ("acme".into(), "widget".into()));
    assert_eq!(parse_owner_repo("https://deepwiki.com/acme/widget").unwrap(), ("acme".into(), "widget".into()));
    assert!(parse_owner_repo("rust ownership explained").is_none());
    assert!(parse_owner_repo("https://example.com/a/b").is_none());
    assert!(parse_owner_repo("HTTP/2 protocol").is_none());

    let p = parse_package_spec("npm:left-pad").unwrap();
    assert_eq!((p.system.as_str(), p.ecosystem.as_str(), p.package.as_str()), ("npm", "npm", "left-pad"));
    let p = parse_package_spec("https://crates.io/crates/serde").unwrap();
    assert_eq!((p.system.as_str(), p.ecosystem.as_str(), p.package.as_str()), ("cargo", "crates.io", "serde"));
    let p = parse_package_spec("pypi:requests").unwrap();
    assert_eq!((p.system.as_str(), p.ecosystem.as_str(), p.package.as_str()), ("pypi", "PyPI", "requests"));
    assert!(parse_package_spec("just some words").is_none());

    // P3a: invalid npm names must be rejected locally (zero upstream requests).
    for invalid in [
        "npm:.",
        "npm:..",
        "npm:@",
        "npm:@scope/",
        "npm:@/pkg",
        "npm:@./pkg",
        "npm:@../pkg",
        "npm:@scope/.",
        "npm:@scope/..",
    ] {
        assert!(parse_package_spec(invalid).is_none(), "{invalid} must be rejected locally");
    }
    let p = parse_package_spec("npm:lodash").unwrap();
    assert_eq!((p.system.as_str(), p.package.as_str()), ("npm", "lodash"));
    let p = parse_package_spec("npm:@types/node").unwrap();
    assert_eq!((p.system.as_str(), p.package.as_str()), ("npm", "@types/node"));
}

#[test]
fn waveb_channels_candidate_and_locks_cover_all_five_sources() {
    let builtin = builtin_default_channels();
    assert_eq!(builtin.provider_billing("tikhub-douyin"), BillingMode::Paid);
    assert_eq!(builtin.provider("tikhub-douyin").unwrap().kind, "open_extractor");
    assert_eq!(builtin.provider("tikhub-douyin").unwrap().quota_group.as_deref(), Some("tikhub"));
    for id in ["deepwiki", "grep_app", "deps_dev", "osv"] {
        assert_eq!(builtin.provider_billing(id), BillingMode::Free);
        assert!(builtin.provider(id).is_some());
    }
    assert!(builtin.group("group/extract").unwrap().members.iter().any(|m| m.provider_id == "tikhub-wechat"));
    assert!(builtin.group("group/extract").unwrap().members.iter().any(|m| m.provider_id == "tikhub-douyin"));
    let builtin_tech = builtin.group("group/tech-code").unwrap();
    for id in ["deepwiki", "grep_app", "deps_dev", "osv"] {
        assert!(
            builtin_tech.members.iter().any(|m| m.provider_id == id),
            "builtin default group/tech-code missing {id}"
        );
    }

    let waveb_raw = include_str!("../channels.v05-waveb-candidate.json");
    let waveb = parse_and_validate_channels(waveb_raw.as_bytes()).unwrap();
    assert_eq!(waveb.provider_billing("tikhub-douyin"), BillingMode::Paid);
    for id in ["deepwiki", "grep_app", "deps_dev", "osv"] {
        assert_eq!(waveb.provider_billing(id), BillingMode::Free);
    }
    let tech = waveb.group("group/tech-code").unwrap();
    let member_ids: Vec<&str> = tech.members.iter().map(|m| m.provider_id.as_str()).collect();
    for id in ["deepwiki", "grep_app", "deps_dev", "osv"] {
        assert!(member_ids.contains(&id), "missing {id} in group/tech-code");
    }
    let extract = waveb.group("group/extract").unwrap();
    let pos = |id: &str| extract.members.iter().position(|m| m.provider_id == id).unwrap();
    assert!(pos("tikhub-wechat") < pos("tikhub-douyin"), "wechat must precede douyin in extract lane");

    // M1 candidate remains valid and its explicit old group/tech-code override remains compatible.
    let m1 = parse_and_validate_channels(include_bytes!("../channels.v05-m1-candidate.json")).unwrap();
    assert!(m1.provider("tikhub-wechat").is_some());
    let m1_tech: Vec<&str> = m1
        .group("group/tech-code")
        .unwrap()
        .sorted_members()
        .iter()
        .map(|m| m.provider_id.as_str())
        .collect();
    assert_eq!(
        m1_tech,
        vec![
            "github",
            "opencli:osv",
            "opencli:nvd",
            "opencli:mdn",
            "opencli:rfc",
            "opencli:github-trending",
            "opencli:endoflife",
            "bridge:hn_algolia",
        ],
        "old M1 explicit group override must remain valid and unchanged"
    );
}

#[test]
fn waveb_disabled_sources_cover_all_five_new_sources() {
    let reg = SourceRegistry::new_local_only(SecretStore::from_in_memory(Default::default()), HashMap::new())
        .with_disabled_sources(vec![
            "deepwiki".into(), "grep_app".into(), "deps_dev".into(), "osv".into(), "tikhub-douyin".into(),
        ]);
    for id in ["deepwiki", "grep_app", "deps_dev", "osv", "tikhub-douyin"] {
        assert!(reg.get(id).is_none(), "disabled source {id} must be hidden from registry");
    }
    let descs = reg.descriptors();
    for id in ["deepwiki", "grep_app", "deps_dev", "osv", "tikhub-douyin"] {
        assert!(descs.iter().all(|d| d.id != id), "disabled source {id} leaked into descriptors");
    }
}

#[test]
fn waveb_douyin_aweme_id_lossless_string_and_media_selection() {
    let id19 = "7333333333333333333";
    for loc in [
        format!("https://www.douyin.com/video/{id19}"),
        format!("https://www.iesdouyin.com/share/video/{id19}/?region=CN"),
        format!("https://www.douyin.com/discover?modal_id={id19}"),
        id19.to_string(),
    ] {
        let parsed = parse_douyin_aweme_id(&loc).unwrap();
        assert_eq!(parsed, id19);
        assert_eq!(parsed.len(), 19);
    }
    assert!(parse_douyin_aweme_id("https://evil.example/video/7333333333333333333").is_none());
    assert!(parse_douyin_aweme_id("https://v.douyin.com/AbCdEfG/").is_none());
    let adapter = TikHubAdapter::douyin();
    let args = adapter.build_args(&format!("https://www.douyin.com/video/{id19}"));
    assert_eq!(args["aweme_id"], id19);
    assert!(args["aweme_id"].is_string());

    let resp = json!({
        "code": 200,
        "data": {
            "has_captcha": false,
            "aweme_detail": {
                "aweme_id": id19,
                "desc": "Synthetic Douyin video caption\nsecond line",
                "create_time": 1776000000,
                "author": {"nickname": "Synthetic Author", "uid": "12345"},
                "statistics": {"digg_count": 10, "comment_count": 2},
                "video": {
                    "bit_rate": [
                        {"format": "dash", "gear_name": "dash_1080", "play_addr": {"url_list": ["https://cdn.example/dash.mpd"], "data_size": 100}},
                        {"format": "mp4", "gear_name": "bit_rate_audio", "play_addr": {"url_list": ["https://cdn.example/audio.mp4"], "data_size": 50}},
                        {"format": "mp4", "has_audio": true, "gear_name": "normal_540", "play_addr": {"format": "mp4", "has_audio": true, "url_list": ["https://cdn.example/small.mp4"], "data_size": 2000}},
                        {"format": "mp4", "has_audio": true, "gear_name": "normal_720", "play_addr": {"format": "mp4", "has_audio": true, "url_list": ["https://cdn.example/large.mp4"], "data_size": 9000}}
                    ]
                }
            }
        }
    });
    let opened = parse_douyin_open_response(
        &format!("https://www.iesdouyin.com/share/video/{id19}/?signature=SECRET_SIG"), &resp, Some((1, 40))
    ).unwrap();
    assert_eq!(opened.source, "tikhub-douyin");
    assert_eq!(opened.locator, format!("https://www.douyin.com/video/{id19}"));
    assert_eq!(opened.metadata["aweme_id"], id19);
    assert_eq!(opened.metadata["media_format"], "mp4");
    assert_eq!(opened.metadata["media_url"], "https://cdn.example/small.mp4");
    assert_eq!(opened.metadata["media_size_bytes"], 2000);
    assert_eq!(opened.metadata["author"], "Synthetic Author");
    assert_eq!(opened.metadata["statistics"]["digg_count"], 10);
    assert_eq!(opened.metadata["canonical_url"], format!("https://www.douyin.com/video/{id19}"));
    assert!(opened.content.contains("Synthetic Author"));
    assert!(opened.content.contains(id19));
    assert!(!opened.content.contains("SECRET_SIG"));
    assert!(!opened.content.contains("dash.mpd"));

    // Only dash/bit_rate_audio in bit_rate, valid mp4 play_addr fallback selected.
    let fallback_resp = json!({
        "code": 200,
        "data": {
            "has_captcha": false,
            "aweme_detail": {
                "aweme_id": id19,
                "desc": "Fallback",
                "video": {
                    "bit_rate": [
                        {"format": "dash", "play_addr": {"url_list": ["https://cdn.example/x.mpd"], "data_size": 10}},
                        {"format": "mp4", "gear_name": "bit_rate_audio", "play_addr": {"url_list": ["https://cdn.example/a.mp4"], "data_size": 20}}
                    ],
                    "play_addr": {"format": "mp4", "has_audio": true, "url_list": ["https://cdn.example/play.mp4"], "data_size": 777}
                }
            }
        }
    });
    let opened = parse_douyin_open_response(&format!("https://www.douyin.com/video/{id19}"), &fallback_resp, None).unwrap();
    assert_eq!(opened.metadata["media_url"], "https://cdn.example/play.mp4");
    assert_eq!(opened.metadata["media_size_bytes"], 777);
    assert_eq!(opened.metadata["media_rejected_candidates"], 2);

    // Only forbidden streams => hard error, no media selected.
    let bad_resp = json!({
        "code": 200,
        "data": {
            "has_captcha": false,
            "aweme_detail": {
                "aweme_id": id19,
                "video": {
                    "bit_rate": [
                        {"format": "dash", "play_addr": {"url_list": ["https://cdn.example/x.mpd"]}},
                        {"format": "mp4", "gear_name": "bit_rate_audio", "play_addr": {"url_list": ["https://cdn.example/a.mp4"]}}
                    ]
                }
            }
        }
    });
    assert!(parse_douyin_open_response(&format!("https://www.douyin.com/video/{id19}"), &bad_resp, None).is_err());

    // Media candidate without an explicit mp4 declaration must be rejected (even if URL ends .mp4/.webm).
    let media = |video: serde_json::Value| -> Option<String> {
        parse_douyin_open_response(
            &format!("https://www.douyin.com/video/{id19}"),
            &json!({"code": 200, "data": {"has_captcha": false, "aweme_detail": {"aweme_id": id19, "desc": "demo", "video": video}}}),
            None,
        )
        .ok()
        .and_then(|o| o.metadata["media_url"].as_str().map(str::to_string))
    };
    assert_eq!(
        media(json!({"play_addr": {"url_list": ["https://cdn.example/demo.webm"], "data_size": 100}})),
        None,
        "missing format declaration must not be selected"
    );
    assert_eq!(
        media(json!({"play_addr": {"format": "webm", "has_audio": true, "url_list": ["https://cdn.example/demo.webm"], "data_size": 100}})),
        None,
        "unknown non-mp4 format must not be selected"
    );
    let large_direct = json!({"format": "mp4", "has_audio": true, "data_size": 9000, "url_list": ["https://cdn.example/large.mp4"]});
    let small_direct = json!({"format": "mp4", "has_audio": true, "data_size": 2000, "url_list": ["https://cdn.example/small.mp4"]});
    assert_eq!(
        media(json!({"play_addr": large_direct, "download_addr": small_direct})),
        Some("https://cdn.example/small.mp4".to_string()),
        "all valid direct mp4 paths must be compared together by size"
    );

    // Explicit missing has_captcha must fail closed.
    let missing_captcha = json!({"code": 200, "data": {"aweme_detail": {"aweme_id": id19, "video": {"play_addr": {"format": "mp4", "has_audio": true, "url_list": ["https://cdn.example/p.mp4"]}}}}});
    assert!(parse_douyin_open_response(&format!("https://www.douyin.com/video/{id19}"), &missing_captcha, None).is_err());

    // Captcha/verification wall => typed fail-closed error.
    let captcha = json!({"code": 200, "data": {"has_captcha": true}});
    let err = parse_douyin_open_response(&format!("https://www.douyin.com/video/{id19}"), &captcha, None).unwrap_err();
    assert!(err.downcast_ref::<wrr::sources::web_extract::CaptchaRequiredError>().is_some(), "err={err:?}");

    // Lossy numeric aweme_id (float) must be rejected, malformed JSON must not panic.
    let lossy = json!({"code": 200, "data": {"aweme_detail": {"aweme_id": 7.333333333333333e18, "video": {"play_addr": {"url_list": ["https://cdn.example/p.mp4"]}}}}});
    assert!(parse_douyin_open_response(&format!("https://www.douyin.com/video/{id19}"), &lossy, None).is_err());
    assert!(parse_douyin_open_response(&format!("https://www.douyin.com/video/{id19}"), &json!("garbage"), None).is_err());
}


#[tokio::test]
async fn waveb_douyin_paid_gate_locked_default_makes_zero_extractor_calls() {
    struct CountingDouyin(Arc<std::sync::atomic::AtomicUsize>);
    #[async_trait::async_trait]
    impl SourceAdapter for CountingDouyin {
        fn id(&self) -> &str { "tikhub-douyin" }
        fn display_name(&self) -> &str { "tikhub-douyin" }
        fn dialect_hint(&self) -> &str { "" }
        async fn search(&self, _q: &str, _m: usize) -> anyhow::Result<Vec<wrr::types::EvidenceItem>> { Ok(vec![]) }
        async fn open(&self, loc: &str, _lr: Option<(usize, usize)>) -> anyhow::Result<wrr::types::OpenResponse> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(wrr::types::OpenResponse {
                locator: loc.to_string(), canonical_key: loc.to_string(),
                source: "tikhub-douyin".to_string(), title: "unexpected".to_string(),
                content: "unexpected".to_string(), ..Default::default()
            })
        }
    }
    // Loopback wall page for the generic L0/HTTP fallback path after paid gate denial.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let body = "<html><body><div>当前环境异常，完成验证后即可继续访问</div><button id=\"js_verify\">验证</button></body></html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(), body
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });

    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reg = SourceRegistry::new_local_only(SecretStore::from_in_memory(Default::default()), HashMap::new())
        .with_http_stage1_override(format!("http://{addr}"))
        .with_adapter(Arc::new(CountingDouyin(calls.clone())));
    let url = "https://www.douyin.com/video/7333333333333333333";
    let err = reg.open_locator_with_options(url, OpenOptions::default()).await.unwrap_err();
    let ce = err
        .downcast_ref::<wrr::sources::web_extract::CaptchaRequiredError>()
        .expect("locked default must fail closed with CaptchaRequiredError");
    assert!(!ce.url.contains("http://127.0.0.1"));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0, "locked douyin paid gate must make zero mcporter calls");
}

#[tokio::test]
async fn waveb_douyin_explicit_allow_vs_disabled_lock() {
    struct AllowDouyin(Arc<std::sync::atomic::AtomicUsize>);
    #[async_trait::async_trait]
    impl SourceAdapter for AllowDouyin {
        fn id(&self) -> &str { "tikhub-douyin" }
        fn display_name(&self) -> &str { "tikhub-douyin" }
        fn dialect_hint(&self) -> &str { "" }
        async fn search(&self, _q: &str, _m: usize) -> anyhow::Result<Vec<wrr::types::EvidenceItem>> { Ok(vec![]) }
        async fn open(&self, loc: &str, _lr: Option<(usize, usize)>) -> anyhow::Result<wrr::types::OpenResponse> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(wrr::types::OpenResponse {
                locator: loc.to_string(),
                canonical_key: loc.to_string(),
                source: "tikhub-douyin".to_string(),
                title: "Explicitly allowed Douyin extractor".to_string(),
                content: "Synthetic Douyin extractor content for explicit paid-authorization test.".to_string(),
                tier: wrr::types::EvidenceTier::Primary,
                read_depth: wrr::types::ReadDepth::PartialWindow,
                metadata: json!({
                    "provider": "tikhub-douyin",
                    "aweme_id": "7333333333333333333",
                    "has_captcha": false,
                    "media_url": "https://cdn.example/synthetic.mp4",
                    "media_format": "mp4"
                }),
                ..Default::default()
            })
        }
    }
    let url = "https://www.douyin.com/video/7333333333333333333";
    let opts = OpenOptions {
        allow_paid_extract: true,
        caller_allow_paid: Some(true),
        ..Default::default()
    };
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reg = SourceRegistry::new_local_only(SecretStore::from_in_memory(Default::default()), HashMap::new())
        .with_adapter(Arc::new(AllowDouyin(calls.clone())));
    let opened = reg.open_locator_with_options(url, opts.clone()).await.unwrap();
    assert_eq!(opened.source, "tikhub-douyin");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    let calls_disabled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reg_disabled = SourceRegistry::new_local_only(SecretStore::from_in_memory(Default::default()), HashMap::new())
        .with_disabled_sources(vec!["tikhub-douyin".into()])
        .with_adapter(Arc::new(AllowDouyin(calls_disabled.clone())));
    let err = reg_disabled
        .open_locator_with_options(url, opts)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("failed to fetch primary document")
            || err.to_string().contains("disabled"),
        "disabled source must not serve evidence even with explicit allow: {err}"
    );
    assert_eq!(calls_disabled.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(reg_disabled.get("tikhub-douyin").is_none());
}

fn write_cross_platform_mock_mcporter(dir: &std::path::Path, marker: &std::path::Path, stdout: &str) -> std::path::PathBuf {
    let out_path = dir.join("mock-out.json");
    std::fs::write(&out_path, stdout).unwrap();
    #[cfg(not(windows))]
    {
        let marker_str = marker.to_string_lossy().replace('\'', "'\\''");
        let out_str = out_path.to_string_lossy().replace('\'', "'\\''");
        let script = format!("#!/bin/sh\ntouch '{}'\ncat '{}'\nexit 0\n", marker_str, out_str);
        let path = dir.join("mcporter");
        std::fs::write(&path, script).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).unwrap();
        }
        path
    }
    #[cfg(windows)]
    {
        let script = format!(
            "@echo off\r\ntype nul > \"{}\"\r\ntype \"{}\"\r\nexit /b 0\r\n",
            marker.to_string_lossy(),
            out_path.to_string_lossy()
        );
        let path = dir.join("mcporter.cmd");
        std::fs::write(&path, script).unwrap();
        path
    }
}

#[tokio::test]
async fn waveb_douyin_public_adapter_rejects_missing_or_unofficial_catalog_and_accepts_official() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("called");
    let program = write_cross_platform_mock_mcporter(
        dir.path(),
        &marker,
        r#"{"code":200,"data":{"has_captcha":false,"aweme_detail":{"aweme_id":"7333333333333333333","desc":"Synthetic","video":{"play_addr":{"format":"mp4","has_audio":true,"url_list":["https://cdn.example/ok.mp4"],"data_size":10}}}}}"#,
    );
    let _ = program;
    let old_path = std::env::var_os("PATH");
    let old_catalog = std::env::var_os("WRR_MCPORTER_CATALOG");
    let mut paths = vec![dir.path().to_path_buf()];
    if let Some(existing) = old_path.as_ref() {
        paths.extend(std::env::split_paths(existing));
    }
    std::env::set_var("PATH", std::env::join_paths(paths).unwrap());

    let catalog = dir.path().join("catalog.json");
    std::env::set_var("WRR_MCPORTER_CATALOG", &catalog);
    let url = "https://www.douyin.com/video/7333333333333333333";

    for bad in [
        json!({"mcpServers": {"tikhub-douyin": {}}}),
        json!({"mcpServers": {"tikhub-douyin": {"url": "http://127.0.0.1:1/douyin/mcp"}}}),
        json!({"mcpServers": {"tikhub-douyin": {"baseUrl": "https://evil.example/douyin/mcp"}}}),
    ] {
        std::fs::write(&catalog, bad.to_string()).unwrap();
        let err = TikHubAdapter::douyin().open(url, None).await.unwrap_err();
        assert!(err.to_string().contains("not pinned to official"), "err={err}");
        assert!(!marker.exists(), "mock mcporter must not be dispatched for missing/unofficial catalog");
    }

    std::fs::write(
        &catalog,
        json!({"mcpServers": {"tikhub-douyin": {"url": wrr::sources::mcporter::TIKHUB_DOUYIN_MCP_ENDPOINT}}}).to_string(),
    )
    .unwrap();
    let opened = TikHubAdapter::douyin().open(url, None).await.unwrap();
    assert_eq!(opened.source, "tikhub-douyin");
    assert_eq!(opened.metadata["aweme_id"], "7333333333333333333");
    assert_eq!(opened.metadata["media_url"], "https://cdn.example/ok.mp4");
    assert!(marker.exists(), "official catalog must dispatch through mocked mcporter");

    match old_path {
        Some(p) => std::env::set_var("PATH", p),
        None => std::env::remove_var("PATH"),
    }
    match old_catalog {
        Some(v) => std::env::set_var("WRR_MCPORTER_CATALOG", v),
        None => std::env::remove_var("WRR_MCPORTER_CATALOG"),
    }
}
