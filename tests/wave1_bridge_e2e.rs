use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn manifest_example_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tools")
        .join("fetch_bridge_manifest.example.json")
}

fn wrr_cli(root: &Path, profile: &Value) -> Command {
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
fn w1_bridge_manifest_example_contract_and_isolation_gates() {
    let manifest_path = manifest_example_path();
    let raw = fs::read_to_string(&manifest_path).unwrap();
    let entries: Vec<Value> = serde_json::from_str(&raw).unwrap();
    assert_eq!(entries.len(), 5, "expected exact 5 default bridge entries");

    let expected_ids: BTreeSet<&str> = [
        "bridge:bilibili_search",
        "bridge:hn_algolia",
        "bridge:wiki_zh",
        "bridge:wiki_en",
        "bridge:youtube_search",
    ]
    .into_iter()
    .collect();
    let expected_keys: BTreeSet<&str> = ["capabilities", "cost", "id", "quota_group", "tags"]
        .into_iter()
        .collect();

    let mut actual_ids = BTreeSet::new();
    let mut wiki_zh_group = None;
    let mut wiki_en_group = None;
    for entry in &entries {
        let obj = entry.as_object().expect("manifest entry must be object");
        let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(keys, expected_keys, "entry keys must match exact 5 fields");
        let id = obj["id"].as_str().unwrap();
        actual_ids.insert(id);
        let qg = obj["quota_group"].as_str().unwrap();
        if id == "bridge:wiki_zh" {
            wiki_zh_group = Some(qg);
        } else if id == "bridge:wiki_en" {
            wiki_en_group = Some(qg);
        }
    }
    assert_eq!(actual_ids, expected_ids);
    assert_eq!(wiki_zh_group, Some("wikimedia"));
    assert_eq!(wiki_en_group, Some("wikimedia"));

    // Verify bridge::catalog via real wrr binary (offline doctor --json, zero network)
    let root = tempfile::tempdir().unwrap();
    let abs_manifest = fs::canonicalize(&manifest_path).unwrap();
    let full_profile = json!({
        "fetch_bridge": {
            "port": 18995,
            "manifest": abs_manifest,
            "grants": entries
        }
    });
    let out = wrr_cli(root.path(), &full_profile)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let loaded_ids: BTreeSet<&str> = report["channels"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["category"] == "fetch_bridge" && c["status"] == "ok")
        .filter_map(|c| c["id"].as_str())
        .collect();
    assert_eq!(loaded_ids, expected_ids);
    assert_eq!(
        report["source_routes"]["bridge:wiki_zh"]["source"]["quota_group"],
        "wikimedia"
    );
    assert_eq!(
        report["source_routes"]["bridge:wiki_en"]["source"]["quota_group"],
        "wikimedia"
    );

    // Enterprise isolation profiles must yield an empty bridge catalog
    let vault_dir = root.path().join("vault");
    fs::create_dir_all(&vault_dir).unwrap();
    for (label, mut profile) in [
        ("obsidian_vault_roots", full_profile.clone()),
        ("disable_remote_fallback", full_profile.clone()),
        ("disabled_sources_bridge", full_profile.clone()),
    ] {
        match label {
            "obsidian_vault_roots" => {
                profile["obsidian_vault_roots"] = json!([vault_dir]);
            }
            "disable_remote_fallback" => {
                profile["disable_remote_fallback"] = json!(true);
            }
            "disabled_sources_bridge" => {
                profile["disabled_sources"] = json!(["bridge"]);
            }
            _ => unreachable!(),
        }
        let iso_root = tempfile::tempdir().unwrap();
        let out = wrr_cli(iso_root.path(), &profile)
            .args(["doctor", "--json"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "case={label} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
        let bridge_count = rep["channels"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["category"] == "fetch_bridge")
            .count();
        assert_eq!(bridge_count, 0, "case={label} must yield empty bridge catalog");
    }
}

#[cfg(unix)]
mod loopback_e2e {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Stdio};

    struct BridgeChild(Child);

    impl Drop for BridgeChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn read_counts(path: &Path) -> Value {
        let raw = fs::read_to_string(path).unwrap_or_else(|_| "{}".to_string());
        serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
    }

    fn host_count(counts: &Value, host: &str) -> u64 {
        counts.get(host).and_then(|v| v.as_u64()).unwrap_or(0)
    }

    fn start_mock_bridge(tmp: &Path) -> (BridgeChild, u16, PathBuf) {
        let server_py = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tools")
            .join("fetch_bridge_server.py");
        let runner_py = tmp.join("run_mock_bridge.py");
        let counts_path = tmp.join("counts.json");
        let ledger_path = tmp.join("ledger.json");

        let script = r##"
import importlib.util
import json
import os
import sys
import threading
from pathlib import Path
from urllib.parse import urlsplit

server_py = Path(sys.argv[1])
counts_path = Path(sys.argv[2])
ledger_path = Path(sys.argv[3])

spec = importlib.util.spec_from_file_location("fetch_bridge_server", server_py)
fb = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = fb
spec.loader.exec_module(fb)

lock = threading.Lock()
counts = {}

def record_host(host):
    with lock:
        counts[host] = counts.get(host, 0) + 1
        tmp_path = counts_path.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(counts), encoding="utf-8")
        os.replace(tmp_path, counts_path)

class OfflineMockTransport(fb.UpstreamTransport):
    def fetch(
        self,
        url,
        *,
        allowed_hosts,
        timeout,
        headers=None,
        max_body_bytes=fb.DEFAULT_UPSTREAM_BODY_BYTES,
        max_decompressed_bytes=fb.DEFAULT_MAX_DECOMPRESSED_BYTES,
    ):
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        assert host in allowed_hosts, f"unexpected host {host} not in {allowed_hosts}"
        record_host(host)

        if host == "hn.algolia.com":
            payload = {
                "hits": [{
                    "objectID": "42424242",
                    "url": "https://example.org/ai-agent",
                    "title": ("中文测试标题" * 40) + " AI Agent",
                    "story_text": "",
                    "author": "alice",
                    "points": 128,
                    "num_comments": 45,
                    "created_at": "2026-12-20T10:00:00Z",
                }]
            }
            return fb.UpstreamResponse(200, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8"))

        if host == "api.bilibili.com":
            if parts.path == "/x/frontend/finger/spi":
                payload = {"code": 0, "data": {"b_3": "ABC12345", "b_4": "DEF67890"}}
                return fb.UpstreamResponse(200, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8"))
            payload = {"code": -412, "message": "blocked", "data": {"v_voucher": "mock_voucher_1"}}
            return fb.UpstreamResponse(200, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8"))

        if host == "zh.wikipedia.org":
            return fb.UpstreamResponse(432, {"content-type": "application/json"}, b'{"error":"quota"}')

        if host == "en.wikipedia.org":
            payload = {"pages": [{"key": "Test", "title": "Test", "excerpt": "English wiki test"}]}
            return fb.UpstreamResponse(200, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8"))

        raise AssertionError(f"unhandled host: {host}")

srv = fb.create_server(
    host="127.0.0.1",
    port=0,
    timeout=2.5,
    ledger_path=ledger_path,
    transport=OfflineMockTransport(),
)
print(srv.server_address[1], flush=True)
try:
    srv.serve_forever()
finally:
    srv.server_close()
"##;
        fs::write(&runner_py, script).unwrap();

        let mut child = Command::new("python3")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .arg("-B")
            .arg(&runner_py)
            .arg(&server_py)
            .arg(&counts_path)
            .arg(&ledger_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn python3 mock fetch bridge");

        let mut line = String::new();
        let stdout = child.stdout.take().expect("bridge stdout piped");
        let n = BufReader::new(stdout).read_line(&mut line).unwrap();
        let guard = BridgeChild(child);
        assert!(n > 0, "mock fetch bridge exited before printing bound port");
        let port: u16 = line.trim().parse().expect("invalid bridge port");
        (guard, port, counts_path)
    }

    #[test]
    fn w1_bridge_e2e_loopback_fast_path_breakers_isolation_and_config_validator() {
        let tmp = tempfile::tempdir().unwrap();
        let (_bridge, port, counts_path) = start_mock_bridge(tmp.path());

        let manifest_path = fs::canonicalize(manifest_example_path()).unwrap();
        let entries: Vec<Value> =
            serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        let profile = json!({
            "fetch_bridge": {
                "port": port,
                "manifest": manifest_path,
                "grants": entries
            }
        });
        let profile_path = tmp.path().join("profile.json");
        fs::write(&profile_path, profile.to_string()).unwrap();

        // 1. HN Algolia fast path + multibyte CJK title UTF-8 byte truncation + synthesized excerpt
        let out_hn = wrr_cli(tmp.path(), &profile)
            .args(["query", "AI agent", "--sources", "bridge:hn_algolia", "--json"])
            .output()
            .unwrap();
        assert!(
            out_hn.status.success(),
            "hn query failed: {}",
            String::from_utf8_lossy(&out_hn.stderr)
        );
        let rep_hn: Value = serde_json::from_slice(&out_hn.stdout).unwrap();
        assert_eq!(rep_hn["hops_executed"], 1);
        assert_eq!(rep_hn["max_hops"], 1);
        assert!(rep_hn["sources_used"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "bridge:hn_algolia"));
        let evidence = rep_hn["evidence"].as_array().unwrap();
        assert_eq!(evidence.len(), 1);
        let title = evidence[0]["title"].as_str().unwrap();
        assert!(!title.is_empty() && title.len() <= 512, "title bytes={}", title.len());
        let excerpt = evidence[0]["excerpt"].as_str().unwrap_or("");
        assert!(!excerpt.trim().is_empty(), "expected synthesized non-empty excerpt");
        assert!(excerpt.contains("HN discussion by alice"));
        let counts_after_hn = read_counts(&counts_path);
        assert_eq!(host_count(&counts_after_hn, "hn.algolia.com"), 1);

        // 2. Bilibili -412 / v_voucher -> bridge HTTP 429 -> Rust breaker -> skipped:breaker_open
        let out_b1 = wrr_cli(tmp.path(), &profile)
            .args([
                "query",
                "test",
                "--sources",
                "bridge:bilibili_search",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            out_b1.status.success(),
            "bili #1 failed: {}",
            String::from_utf8_lossy(&out_b1.stderr)
        );
        let rep_b1: Value = serde_json::from_slice(&out_b1.stdout).unwrap();
        assert_eq!(
            rep_b1["source_errors"]["bridge:bilibili_search"],
            "http_429_rate_limited"
        );
        let bili_calls_after_first = host_count(&read_counts(&counts_path), "api.bilibili.com");
        assert!(bili_calls_after_first >= 1);

        let out_b2 = wrr_cli(tmp.path(), &profile)
            .args([
                "query",
                "test",
                "--sources",
                "bridge:bilibili_search",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            out_b2.status.success(),
            "bili #2 failed: {}",
            String::from_utf8_lossy(&out_b2.stderr)
        );
        let rep_b2: Value = serde_json::from_slice(&out_b2.stdout).unwrap();
        assert_eq!(
            rep_b2["source_metadata"]["bridge:bilibili_search"]["skipped"],
            true
        );
        assert_eq!(
            rep_b2["source_metadata"]["bridge:bilibili_search"]["skip_reason"],
            "skipped:breaker_open"
        );
        assert!(
            rep_b2.get("source_errors").is_none()
                || rep_b2["source_errors"].as_object().unwrap().is_empty(),
            "source_errors must be empty on skipped call: {}",
            rep_b2
        );
        assert!(!rep_b2["sources_used"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "bridge:bilibili_search"));
        assert_eq!(
            host_count(&read_counts(&counts_path), "api.bilibili.com"),
            bili_calls_after_first,
            "second bilibili query must make 0 new upstream calls"
        );

        // 3. Shared quota_group "wikimedia": wiki_zh HTTP 432 -> @quota:wikimedia 6h -> wiki_en skipped
        let out_wzh = wrr_cli(tmp.path(), &profile)
            .args(["query", "test", "--sources", "bridge:wiki_zh", "--json"])
            .output()
            .unwrap();
        assert!(
            out_wzh.status.success(),
            "wiki_zh failed: {}",
            String::from_utf8_lossy(&out_wzh.stderr)
        );
        let rep_wzh: Value = serde_json::from_slice(&out_wzh.stdout).unwrap();
        assert_eq!(rep_wzh["source_errors"]["bridge:wiki_zh"], "quota_exhausted");
        let rt_raw = fs::read_to_string(tmp.path().join("cache/provider_runtime.json")).unwrap();
        let rt_json: Value = serde_json::from_str(&rt_raw).unwrap();
        assert_eq!(
            rt_json["@quota:wikimedia"]["config"]["cooldown"]["secs"],
            21_600
        );

        let out_wen = wrr_cli(tmp.path(), &profile)
            .args(["query", "test", "--sources", "bridge:wiki_en", "--json"])
            .output()
            .unwrap();
        assert!(
            out_wen.status.success(),
            "wiki_en failed: {}",
            String::from_utf8_lossy(&out_wen.stderr)
        );
        let rep_wen: Value = serde_json::from_slice(&out_wen.stdout).unwrap();
        assert_eq!(rep_wen["source_metadata"]["bridge:wiki_en"]["skipped"], true);
        assert_eq!(
            rep_wen["source_metadata"]["bridge:wiki_en"]["skip_reason"],
            "skipped:quota_exhausted"
        );
        assert_eq!(
            rep_wen["source_metadata"]["bridge:wiki_en"]["blocked_by"],
            "@quota:wikimedia"
        );
        assert!(
            rep_wen.get("source_errors").is_none()
                || rep_wen["source_errors"].as_object().unwrap().is_empty(),
            "source_errors must be empty on skipped call: {}",
            rep_wen
        );
        assert!(!rep_wen["sources_used"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "bridge:wiki_en"));
        assert_eq!(
            host_count(&read_counts(&counts_path), "en.wikipedia.org"),
            0,
            "wiki_en must make 0 upstream calls while @quota:wikimedia is open"
        );

        // 4. Enterprise isolation profiles fail closed with 0 new bridge/upstream calls
        let vault_dir = tmp.path().join("vault");
        fs::create_dir_all(&vault_dir).unwrap();
        for (label, mut iso_profile) in [
            ("obsidian_vault_roots", profile.clone()),
            ("disable_remote_fallback", profile.clone()),
            ("disabled_sources_bridge", profile.clone()),
        ] {
            match label {
                "obsidian_vault_roots" => iso_profile["obsidian_vault_roots"] = json!([vault_dir]),
                "disable_remote_fallback" => iso_profile["disable_remote_fallback"] = json!(true),
                "disabled_sources_bridge" => iso_profile["disabled_sources"] = json!(["bridge"]),
                _ => unreachable!(),
            }
            let iso_tmp = tempfile::tempdir().unwrap();
            let out_iso = wrr_cli(iso_tmp.path(), &iso_profile)
                .args(["query", "AI agent", "--sources", "bridge:hn_algolia", "--json"])
                .output()
                .unwrap();
            assert!(
                !out_iso.status.success(),
                "isolation case={label} must fail closed"
            );
        }
        assert_eq!(
            host_count(&read_counts(&counts_path), "hn.algolia.com"),
            1,
            "isolated queries must make 0 new calls to hn.algolia.com"
        );

        // 5. Bridge config validator parity check
        let server_py = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tools")
            .join("fetch_bridge_server.py");
        let val_out = Command::new("python3")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .arg("-B")
            .arg(&server_py)
            .args([
                "--validate-config",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--profile",
                profile_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            val_out.status.success(),
            "validate-config failed: {}",
            String::from_utf8_lossy(&val_out.stderr)
        );
        assert!(String::from_utf8_lossy(&val_out.stdout).contains("config ok"));
    }
}
