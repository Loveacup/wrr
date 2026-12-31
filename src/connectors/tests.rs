use super::*;
use crate::channels::{parse_and_validate_channels, ChannelsManager};
#[tokio::test]
async fn offline_transports() {
    use crate::public_egress::RESPONSES;
    if std::env::var_os("WRR_WIRE_CHILD").is_none() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let policy = root.join("approved.json");
        let mut manifest = fixture();
        let mut mcp = manifest["connectors"][0].clone();
        mcp["id"] = json!("public:mcp_search");
        mcp["transport"] = json!({"template":"streamable-mcp","endpoint":"https://service.example/mcp","tool":"search"});
        manifest["connectors"].as_array_mut().unwrap().push(mcp);
        fs::write(&policy, manifest.to_string()).unwrap();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "connectors::tests::offline_transports"])
            .env("HOME", root)
            .env("USERPROFILE", root)
            .env("WRR_WIRE_CHILD", "1")
            .env("WRR_CONNECTOR_POLICY", &policy)
            .env("WRR_STATE_DIR", root.join("state"))
            .env("WRR_CACHE_DIR", root.join("cache"))
            .env("WRR_PROFILE_PATH", root.join("profile.json"))
            .status()
            .unwrap();
        assert!(result.success());
        return;
    }
    let cfg = parse_and_validate_channels(
        &fs::read(std::env::var_os("WRR_CONNECTOR_POLICY").unwrap()).unwrap(),
    )
    .unwrap();
    let response = |status: u16, mime: &str, body: &str| -> reqwest::Response {
        http::Response::builder()
            .status(status)
            .header("Content-Type", mime)
            .header("Mcp-Session-Id", "one")
            .body(body.to_string())
            .unwrap()
            .into()
    };
    let init = || {
        response(
            200,
            "application/json",
            r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}}"#,
        )
    };
    let ack = || response(202, "application/json", "");
    let call = |body: &str| response(200, "text/event-stream", body);
    access::scoped(async{
        access::install(crate::vfs::AuthorizationContext::local("cli","ask").unwrap(),"ask").unwrap();
        for id in ["public:hn", "public:mcp_search"] {
            let ids = [id.to_owned(), "public:wiki_en".to_owned()];
            for status in [403, 429, 400] {
                for ipv6 in [false, true] {
                    let err = crate::public_egress::without_dispatch(
                        status, ipv6, collect(&cfg, &ids, "Earth", false),
                    ).await.unwrap_err();
                    if status == 400 {
                        assert_eq!(format!("{err:#}"), "connector_transport");
                    } else {
                        assert!(err.is::<web_extract::CaptchaRequiredError>(), "{id} {status} ipv6={ipv6}");
                    }
                }
            }
        }
        let run=|id:&'static str,frames:Vec<reqwest::Response>|{let cfg=&cfg;RESPONSES.scope(std::cell::RefCell::new(frames.into()),async move {collect(cfg,&[id.to_owned()],"Earth",false).await})};
        let rows=run("public:hn",vec![response(200,"application/json",r#"{"hits":[{"title":"Rust","objectID":"100"}]}"#)]).await.unwrap();assert_eq!(rows.len(),1);
        let rows=run("public:wiki_en",vec![response(200,"application/json",r#"{"pages":[{"title":"Earth","key":"Earth","excerpt":"Planet"}]}"#)]).await.unwrap();assert_eq!(rows.len(),1);
        let frame=concat!(r#"data: {"jsonrpc":"2.0","id":2,"result":{"structuredContent":{"hits":[{"title":"Rust","objectID":"777"}]}}}"#,"\n\n");
        assert_eq!(run("public:mcp_search",vec![init(),ack(),call(frame)]).await.unwrap().len(),1);
        for (id,frames) in [("public:mcp_search",vec![init(),ack(),call("data: captcha\n\n")]),("public:hn",vec![response(200,"application/json","验证码")]),("public:hn",vec![response(403,"application/json","")])]{assert!(run(id,frames).await.unwrap_err().is::<web_extract::CaptchaRequiredError>());}
        assert_eq!(run("public:hn",vec![response(302,"text/plain","")]).await.unwrap_err().to_string(),"redirect_blocked");
    }).await;
}
fn fixture() -> Value {
    serde_json::from_str(PUBLIC).unwrap()
}
#[test]
fn reload_three_public_sources_then_revoke_independently() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("channels");
    let policy = tmp.path().join("policy");
    let manager = ChannelsManager::from_path(Some(file.clone()));
    let original = manager.snapshot();
    fs::write(&file, PUBLIC).unwrap();
    fs::write(&policy, PUBLIC).unwrap();
    let valid = manager.snapshot();
    assert_ne!(original.config_revision, valid.config_revision);
    assert!(original.config.connectors.is_empty());
    assert_eq!(valid.config.connectors.len(), 3);
    for c in &valid.config.connectors {
        c.approved(None).unwrap();
        let u = c.rest_url("a&host=bad#x +", 4).unwrap();
        assert_eq!(
            u.query_pairs()
                .find(|(_, v)| v == "a&host=bad#x +")
                .unwrap()
                .1,
            "a&host=bad#x +"
        );
        let v = if c.id == "public:hn" {
            json!({"hits":[{"title":"Rust","objectID":"123"}]})
        } else {
            json!({"pages":[{"title":"Earth","key":"Earth","excerpt":"planet"}]})
        };
        assert_eq!(c.extract(&v, 4).unwrap().len(), 1);
    }
    let mut bad = fixture();
    bad["connectors"][0]["transport"]["method"] = json!("POST");
    fs::write(&file, bad.to_string()).unwrap();
    let stale = manager.snapshot();
    assert_eq!(stale.config_revision, valid.config_revision);
    assert!(stale.last_reload_error.is_some());
    let old = &stale.config.connectors[0];
    old.approved(Some(&policy)).unwrap();
    fs::write(&policy, r#"{"schema_version":2,"connectors":[]}"#).unwrap();
    assert!(old.approved(Some(&policy)).is_err());
}
#[test]
fn fixed_origin_typed_fields_and_no_control_in_response() {
    let c = parse_and_validate_channels(PUBLIC.as_bytes())
        .unwrap()
        .connectors
        .remove(0);
    for field in ["method", "host", "Authorization", "headers", "tool"] {
        let mut v = fixture();
        v["connectors"][0]["transport"][field] = json!("x");
        assert!(parse_and_validate_channels(v.to_string().as_bytes()).is_err());
        let mut row = json!({"objectID":"1","title":"ok"});
        row[field] = json!("x");
        assert!(c.extract(&json!({"hits":[row]}), 1).is_err());
    }
    for p in ["/title/a/b/c/d/e/f/g/h", "/../title", "/host", "/x/*"] {
        let mut v = fixture();
        v["connectors"][0]["output"]["title"] = json!(p);
        assert!(parse_and_validate_channels(v.to_string().as_bytes()).is_err());
    }
    for bad in [
        json!({}),
        json!({"hits":[{"title":"x"}]}),
        json!({"hits":[{"title":null,"objectID":"x"}]}),
        json!({"hits":vec![json!({});21]}),
    ] {
        assert!(c.extract(&bad, 1).is_err());
    }
    let mut v = fixture();
    v["connectors"][0]["transport"]["endpoint"] = json!("https://other.example/search");
    let changed = parse_and_validate_channels(v.to_string().as_bytes()).unwrap();
    assert!(changed.connectors[0].approved(None).is_err());
    for price in ["free", "unknown", "paid"] {
        v["connectors"][0]["price"] = json!(price);
        assert!(parse_and_validate_channels(v.to_string().as_bytes()).is_err());
    }
}
#[test]
fn weekly_controls_only_and_half_open_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("control");
    let c = parse_and_validate_channels(PUBLIC.as_bytes())
        .unwrap()
        .connectors
        .remove(0);
    for _ in 0..4 {
        assert!(c.extract(&json!({"hits":[]}), 4).unwrap().is_empty());
    }
    assert!(!p.exists());
    for (t, ok, n) in [(0, false, 1), (WEEK, false, 2), (2 * WEEK, true, 0)] {
        assert!(claim(&p, t).unwrap());
        assert!(!claim(&p, t + 1).unwrap());
        record(&p, t, ok).unwrap();
        assert!(record(&p, t, ok).is_err());
        let h: Health = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        assert_eq!(h.failures, n);
    }
}
#[test]
fn templates_validate_and_fail_closed() {
    let mut v = fixture();
    let c = &mut v["connectors"][0];
    for transport in [
        json!({"template":"streamable-mcp","endpoint":"https://service.example/mcp","tool":"search"}),
        json!({"template":"opencli-json","program":std::env::temp_dir().join("opencli"),"site":"example","sha256":"0".repeat(64),"command":"search"}),
    ] {
        c["transport"] = transport;
        let definition: Connector = serde_json::from_value(c.clone()).unwrap();
        definition.validate().unwrap();
        assert!(definition.approved(None).is_err());
    }
}
#[test]
fn walls_override_status_and_parser() {
    for (status, body) in [
        (200, "验证码"),
        (500, "captcha"),
        (403, ""),
        (429, ""),
        (200, "verification_wall"),
    ] {
        assert!(wall(body.as_bytes(), status)
            .unwrap_err()
            .is::<web_extract::CaptchaRequiredError>());
    }
}
