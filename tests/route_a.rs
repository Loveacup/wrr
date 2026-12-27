use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

fn cli(root: &Path, profile: Value) -> Command {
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

#[test]
fn doctor_exposes_quota_without_changing_runtime() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = wrr::provider::ProviderRuntime::default();
    runtime.config.failure_threshold = 1;
    runtime.record_failure_classified(std::time::Duration::ZERO, "quota_exhausted");
    let raw = json!({"tavily": runtime}).to_string();
    let path = root.path().join("cache/provider_runtime.json");
    fs::create_dir(path.parent().unwrap()).unwrap();
    fs::write(&path, &raw).unwrap();
    let output = cli(root.path(), json!({}))
        .env("TAVILY_API_KEY", "fixture")
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let route = &report["source_routes"]["tavily"];
    assert_eq!(route["configuration"], "ok");
    assert_eq!(route["breaker_state"], "open");
    assert_eq!(route["quota_exhausted"], true);
    assert_eq!(route["last_fault"], "quota_exhausted");
    assert_eq!(fs::read_to_string(path).unwrap(), raw);
    assert!(report["channels"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["id"] == "tavily" && c["status"] != "ok"));
}

#[test]
fn bridge_filters_and_profile_locks_apply_before_dispatch() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("manifest");
    let entry = |id: &str, cost: &str| json!({"id":id,"cost":cost,"quota_group":"pool","capabilities":["search"],"tags":["paper"]});
    let free = entry("bridge:papers", "free_capped");
    let paid = entry("bridge:meter", "paid_explicit");
    fs::write(
        &path,
        json!([free, paid, entry("bridge:alien", "self_hosted")]).to_string(),
    )
    .unwrap();
    let p = json!({"fetch_bridge":{"port":1,"manifest":path,"grants":[free,paid]}});
    for id in ["bridge:alien", "bridge:meter"] {
        let out = cli(root.path(), p.clone())
            .args(["query", "aurora", "--sources", id, "--allow-paid-monid"])
            .output()
            .unwrap();
        assert!(!out.status.success());
    }
    let out = cli(root.path(), p)
        .args([
            "query",
            "aurora",
            "--mode",
            "fast",
            "--tags",
            "paper,search",
            "--exclude-sources",
            "bridge:papers",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["hop_trace"][0]["selected_sources"], json!([]));
}

#[test]
fn cargo_tests_never_write_inherited_cache() {
    let cache = wrr::session::cache_root();
    assert!(cache.starts_with(std::env::temp_dir()));
    assert_ne!(
        Some(cache.as_os_str()),
        std::env::var_os("WRR_CACHE_DIR").as_deref()
    );
}

#[test]
fn deep_overrides_fast_and_single_source() {
    use wrr::{decision::JudgeMode, types::DeliveryMode, verify::QueryOptions};
    let explicit_deep = QueryOptions {
        judge_mode: JudgeMode::Auto,
        delivery_mode: DeliveryMode::Fast,
        explicit_sources: Some(vec!["obsidian_qmd".into()]),
        ..Default::default()
    }
    .with_depth(true, None);
    assert!(
        explicit_deep.deep
            && explicit_deep.max_hops > 1
            && explicit_deep.delivery_mode != DeliveryMode::Fast
    );

    let max_hops_only = QueryOptions {
        judge_mode: JudgeMode::Auto,
        delivery_mode: DeliveryMode::Fast,
        explicit_sources: Some(vec!["obsidian_qmd".into()]),
        ..Default::default()
    }
    .with_depth(false, Some(2));
    assert!(!max_hops_only.deep && max_hops_only.max_hops == 2);

    let jev_multihop = QueryOptions {
        judge_mode: JudgeMode::Jev,
        delivery_mode: DeliveryMode::Fast,
        explicit_sources: Some(vec!["obsidian_qmd".into()]),
        ..Default::default()
    }
    .with_depth(false, None);
    assert!(!jev_multihop.deep, "only explicit --deep may set deep");
}

#[test]
fn explicit_single_source_is_a_deterministic_lookup() {
    let root = tempfile::tempdir().unwrap();
    let output = cli(root.path(), json!({"local_judge_url":"http://127.0.0.1:0"}))
        .args(["query", "aurora", "--sources", "obsidian_qmd", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["max_hops"], 1);
    assert_eq!(report["judgment"]["backend_used"], "heuristic");
    assert_eq!(report["judgment"]["planner_used"], "heuristic");
}
