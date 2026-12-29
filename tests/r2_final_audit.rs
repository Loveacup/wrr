use serde_json::json;
use wrr::channels::{
    resolve_effective_allow_paid_extract, ChannelsManager,
};
use wrr::profile::ProfileConfig;
use wrr::quota_ledger::normalize_reset_at_with_anchor;
use wrr::secrets::SecretStore;
use wrr::sources::monid::parse_tinyfish_fetch_response;
use wrr::sources::opencli::parse_opencli_tier_a_items;
use wrr::sources::packages::PackagesAdapter;
use wrr::sources::tech_code::{
    parse_package_spec, DeepWikiAdapter, GrepAppAdapter, OsvAdapter,
};
use wrr::status::{build_status_report, StatusView};

#[test]
fn r2_paid_extract_lock_and_tinyfish_douyin_wall() {
    // Default locked: non-isolated profile allow_paid_providers=true cannot widen extraction.
    assert!(!resolve_effective_allow_paid_extract(false, Some(true), true, false));
    assert!(!resolve_effective_allow_paid_extract(false, Some(true), true, true));
    // Explicit --allow-paid-extract unlocks non-isolated locked default, but isolation still intersects.
    assert!(resolve_effective_allow_paid_extract(true, Some(true), true, false));
    assert!(!resolve_effective_allow_paid_extract(true, Some(false), true, true));
    assert!(!resolve_effective_allow_paid_extract(true, None, true, true));
    assert!(resolve_effective_allow_paid_extract(true, Some(true), true, true));

    let wall = json!({
        "results": [{
            "title": "Douyin video",
            "markdown": "Log in to Douyin\nScan to Log In"
        }]
    });
    let err = parse_tinyfish_fetch_response(
        "https://www.douyin.com/video/7300000000000000000",
        &wall,
        None,
    )
    .unwrap_err()
    .to_string();
    assert!(err.to_ascii_lowercase().contains("douyin"), "err={err}");
}

#[test]
fn r2_opencli_parsers_match_real_json_shapes() {
    let nvd = json!({
        "ok": true,
        "data": [{
            "id": "CVE-2021-44228",
            "published": "2021-12-10",
            "severity": "CRITICAL",
            "description": "Log4j JNDI issue"
        }]
    });
    let items = parse_opencli_tier_a_items("nvd", "cve", "CVE-2021-44228", &nvd, 5);
    assert_eq!(items.len(), 1);
    assert!(items[0].title.contains("CVE-2021-44228"));
    assert!(items[0].locator.contains("nvd.nist.gov"));

    let osv = json!({
        "ok": true,
        "data": [{"id": "GHSA-f82v-jwr5-mffw", "summary": "Next.js auth bypass", "severity": "CRITICAL"}]
    });
    let items = parse_opencli_tier_a_items("osv", "query", "next", &osv, 5);
    assert_eq!(items.len(), 1);
    assert!(items[0].title.contains("GHSA-f82v-jwr5-mffw"));

    let rfc = json!({"ok": true, "data": [{"rfc": 9110, "title": "HTTP Semantics"}]});
    let items = parse_opencli_tier_a_items("rfc", "rfc", "9110", &rfc, 5);
    assert_eq!(items.len(), 1);
    assert!(items[0].locator.contains("rfc9110"));

    let eol = json!({"ok": true, "data": [{"product": "postgresql", "cycle": "16", "latest": "16.4"}]});
    let items = parse_opencli_tier_a_items("endoflife", "product", "postgresql", &eol, 5);
    assert_eq!(items.len(), 1);
    assert!(items[0].title.contains("postgresql"));

    let juejin = json!({"ok": true, "data": [{
        "article_id": "7722382025471541299",
        "title": "Rust notes",
        "url": "https://juejin.cn/post/7722382025471541299"
    }]});
    let items = parse_opencli_tier_a_items("juejin", "hot", "rust", &juejin, 5);
    assert_eq!(items.len(), 1);
    assert!(items[0].locator.contains("juejin.cn"));

    let sina = json!({"ok": true, "data": [{"id": 5308464, "time": "2026-12-29 14:29:36", "content": "市场消息正文"}]});
    let items = parse_opencli_tier_a_items("sinafinance", "news", "市场", &sina, 5);
    assert_eq!(items.len(), 1);
    assert!(items[0].locator.contains("5308464"));

    let mdn_irrelevant = json!({"ok": true, "data": [{"title": "Web APIs", "slug": "Web/API", "summary": "Browser APIs"}]});
    let items = parse_opencli_tier_a_items("mdn", "search", "quarkus", &mdn_irrelevant, 5);
    assert!(items.is_empty(), "irrelevant MDN results must be filtered");

    let empty = json!({"ok": true, "data": []});
    assert!(parse_opencli_tier_a_items("pubmed", "search", "zzzz", &empty, 5).is_empty());
}

#[test]
fn r2_pkg_locator_osv_ids_and_reset_normalization() {
    assert_eq!(
        PackagesAdapter::parse_package_locator("pkg:npm:@dbos-inc/dbos-sdk"),
        Some(("npm", "@dbos-inc/dbos-sdk".to_string()))
    );
    assert_eq!(
        PackagesAdapter::parse_package_locator("npm:@dbos-inc/dbos-sdk"),
        Some(("npm", "@dbos-inc/dbos-sdk".to_string()))
    );
    let spec = parse_package_spec("npm @dbos-inc/dbos-sdk").expect("space-separated npm spec");
    assert_eq!(spec.ecosystem, "npm");
    assert_eq!(spec.package, "@dbos-inc/dbos-sdk");
    assert!(parse_package_spec("npm:").is_none());

    for id in [
        "GHSA-f82v-jwr5-mffw",
        "CVE-2021-44228",
        "RUSTSEC-2024-0001",
        "PYSEC-2024-1",
    ] {
        assert!(OsvAdapter::is_osv_locator(id), "direct OSV locator {id}");
        assert!(OsvAdapter::is_osv_locator(&format!("osv:{id}")));
    }
    assert!(DeepWikiAdapter::is_deepwiki_locator("deepwiki:owner/repo"));
    assert!(GrepAppAdapter::is_grep_app_locator("grep_app:query"));

    let anchor = "2026-01-01T00:00:00Z";
    assert_eq!(
        normalize_reset_at_with_anchor("30", anchor).as_deref(),
        Some("2026-01-01T00:00:30Z")
    );
    assert_eq!(
        normalize_reset_at_with_anchor("30s", anchor).as_deref(),
        Some("2026-01-01T00:00:30Z")
    );
    assert_eq!(
        normalize_reset_at_with_anchor("1m30s", anchor).as_deref(),
        Some("2026-01-01T00:01:30Z")
    );
    assert_eq!(
        normalize_reset_at_with_anchor("1900000000", anchor).as_deref(),
        Some("2030-03-17T17:46:40Z")
    );
    assert_eq!(
        normalize_reset_at_with_anchor("2026-01-01T08:00:00+08:00", anchor).as_deref(),
        Some("2026-01-01T00:00:00Z")
    );
}

#[test]
fn r2_status_group_filters_providers_and_keeps_opencli_36kr() {
    let state = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let ch = ChannelsManager::builtin_only();
    let report = build_status_report(
        &ch.snapshot(),
        state.path(),
        cache.path(),
        &ProfileConfig::default(),
        &SecretStore::new(),
        Some("cn-social"),
        StatusView::Full,
    );
    let providers = report.providers.expect("full status providers");
    assert!(providers.iter().all(|p| !p.id.is_empty()));
    assert!(providers.iter().any(|p| p.id == "opencli:36kr"), "36kr must be listed");
    assert!(providers.iter().all(|p| p.id != "exa" && p.id != "brave"), "group filter must restrict providers");
    let groups = report.groups.expect("full status groups");
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].id, "group/cn-social");
}
