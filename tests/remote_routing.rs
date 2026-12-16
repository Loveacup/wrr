use serde_json::{json, Value};
use std::process::Output;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;
use wrr::profile::ProfileConfig;
use wrr::remote::RemoteHubClient;
use wrr::secrets::SecretStore;
use wrr::sources::{obsidian_qmd::ObsidianQmdAdapter, SourceAdapter};
use wrr::types::{EvidenceItem, EvidenceTier, ReadDepth};

struct Hub {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Hub {
    async fn start(health: u16, rpc: u16, delay: &str) -> Self {
        Self::with_response(health, rpc, delay, json!({})).await
    }

    async fn with_response(health: u16, rpc: u16, delay: &str, fields: Value) -> Self {
        let fields = Arc::new(fields);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = requests.clone();
        let delay = delay.to_owned();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let log = log.clone();
                let delay = delay.clone();
                let fields = fields.clone();
                tokio::spawn(async move {
                    let mut bytes = Vec::new();
                    let mut buf = [0; 4096];
                    loop {
                        let n = socket.read(&mut buf).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        bytes.extend_from_slice(&buf[..n]);
                        let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&bytes[..end]).to_ascii_lowercase();
                        let len: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length: "))
                            .unwrap_or("0")
                            .parse()
                            .unwrap();
                        if bytes.len() >= end + 4 + len {
                            break;
                        }
                    }
                    let raw = String::from_utf8(bytes).unwrap();
                    let probe = raw.starts_with("GET ");
                    log.lock().unwrap().push(raw.to_ascii_lowercase());
                    if delay == (if probe { "health" } else { "rpc" }) {
                        tokio::time::sleep(Duration::from_millis(1800)).await;
                    }
                    let status = if probe { health } else { rpc };
                    let body = if probe || status != 200 { json!({"detail":"fixture-private"}) } else {
                        let mut response = json!({"session_id":"fixture", "question":"topic", "judge_mode":"heuristic", "delivery_mode":"fast",
                            "hops_executed":1, "max_hops":1, "summary":"empty", "judgment":{
                                "backend_used":"heuristic", "planner_used":"heuristic", "screening":"local-only",
                                "sufficient":false, "dropped_injection_ids":[], "independent_primary_families":0,
                                "scout_lead_count":0, "rationale":"empty"}, "citations":[], "evidence":[],
                            "open_gaps":[], "counter_evidence_checked":false, "hop_trace":[], "ledger_path":"",
                            "source_errors": if delay == "error" { json!({"obsidian_qmd":"fixture-private"}) } else { json!({}) }});
                        response.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
                        response
                    }.to_string();
                    let _ = socket.write_all(format!("HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
                });
            }
        });
        Self { url, requests }
    }
}

struct Fixture(tempfile::TempDir);
impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("note.md"), "# Topic\nTopic 检索结果").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for bin in ["qmd", "orca", "linear", "jev"] {
                let path = dir.path().join(bin);
                std::fs::write(&path, "#!/bin/sh\nexit 1\n").unwrap();
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        Self(dir)
    }
    fn cmd(&self, profile: Value) -> Command {
        let home = self.0.path();
        let path = home.join("profile.json");
        std::fs::write(&path, profile.to_string()).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_wrr"));
        cmd.env_clear()
            .current_dir(home)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("WRR_PROFILE_PATH", path)
            .env("WRR_CACHE_DIR", home.join("cache"))
            .env("WRR_SERVE_TOKEN", "fixture-access")
            .env("PATH", home);
        for key in ["SystemRoot", "TEMP", "TMP", "PATHEXT"] {
            if let Some(v) = std::env::var_os(key) {
                cmd.env(key, v);
            }
        }
        cmd
    }
    fn profile(&self, url: &str) -> Value {
        json!({"remote_serve_urls":[url], "remote_preferred_sources":["obsidian_qmd"], "obsidian_vault_path":self.0.path()})
    }
}
fn query<'a>(cmd: &'a mut Command, ids: &str) -> &'a mut Command {
    cmd.args([
        "query",
        "topic",
        "--judge",
        "heuristic",
        "--mode",
        "fast",
        "--json",
        "--sources",
        ids,
    ]);
    cmd
}
fn success(out: Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[tokio::test]
async fn authenticated_parallel_fanout_and_slow_empty_success() {
    let defaults: ProfileConfig = serde_json::from_str("{}").unwrap();
    assert!(defaults.remote_preferred_sources.is_empty() && defaults.remote_fallback_to_local);
    let f = Fixture::new();
    let hub = Hub::start(200, 200, "rpc").await;
    let ids = "opencli,agent_reach,obsidian_qmd,linear,monid:x,monid:reddit";
    let out = query(
        f.cmd(f.profile(&hub.url)).env(
            "WRR_REMOTE_PREFERRED_SOURCES",
            "OpenCLI, agent_reach, obsidian_qmd, linear, MONID:*",
        ),
        ids,
    )
    .output()
    .await
    .unwrap();
    let report = success(out);
    assert_eq!(report["evidence"], json!([]));
    for id in ids.split(',') {
        assert_eq!(
            report["source_metadata"][id]["via_remote_hub"], true,
            "{report}"
        );
    }
    let log = hub.requests.lock().unwrap();
    assert_eq!(log.iter().filter(|s| s.starts_with("get ")).count(), 1);
    for req in log.iter() {
        assert!(
            req.contains("authorization: bearer fixture-access\r\n")
                && req.contains("x-wrr-hop: 1\r\n")
        );
    }
    for id in ids.split(',') {
        assert!(log
            .iter()
            .any(|s| s.contains(&format!("\"sources\":[\"{id}\"]"))));
    }
}

#[tokio::test]
async fn remote_primary_evidence_survives_only_advisory_checkpoints() {
    let premise = json!({"type":"premise_contradicted", "premise":"topic",
        "counter_evidence_ids":[], "explanation":"contradiction"});
    let scope = json!({"type":"scope_fork", "question":"which topic?",
        "options":["one", "two"], "rationale":"ambiguous"});
    let gate = json!({"type":"heavy_action_gate", "action":"search",
        "estimated_scope":"large", "rationale":"requires approval"});
    for source in ["obsidian_qmd", "agent_reach"] {
        let item = EvidenceItem::new(
            source,
            "https://example.org/topic",
            "Remote topic",
            "Topic evidence from the hub",
            EvidenceTier::Primary,
            ReadDepth::FullText,
        );
        for (status, checkpoint, error, accepted) in [
            ("ok", &Value::Null, false, true),
            ("checkpoint", &premise, false, true),
            ("checkpoint", &scope, false, true),
            ("checkpoint", &gate, false, false),
            ("checkpoint", &Value::Null, false, false),
            ("checkpoint", &premise, true, false),
            ("ok", &Value::Null, true, false),
            ("unknown", &scope, false, false),
        ] {
            let f = Fixture::new();
            let fields = json!({"status":status, "checkpoint":checkpoint, "evidence":[item],
                "source_errors": if error { json!({"other":"fixture-private"}) } else { json!({}) }});
            let hub = Hub::with_response(200, 200, "", fields).await;
            let mut profile = f.profile(&hub.url);
            profile["remote_preferred_sources"] = json!([source]);
            let out = query(&mut f.cmd(profile), source).output().await.unwrap();
            if accepted {
                let report = success(out);
                let evidence = &report["evidence"][0];
                assert_eq!(evidence["source"], source, "{report}");
                assert_eq!(evidence["snippet"], item.snippet);
                assert_eq!(evidence["tier"], "primary");
                assert_eq!(evidence["metadata"]["via_remote_hub"], true);
                assert_eq!(report["source_metadata"][source]["via_remote_hub"], true);
            } else {
                let err = String::from_utf8_lossy(&out.stderr);
                assert!(
                    !out.status.success(),
                    "{source} {status} {checkpoint} {error}"
                );
                assert!(err.contains("failed or requires authorization"), "{err}");
                assert!(!err.contains("local:") && !err.contains("fixture-private"));
            }
        }
    }
}

#[tokio::test]
async fn transient_failures_fall_back_once_and_rejections_never_do() {
    let f = Fixture::new();
    for (health, rpc, delay) in [(200, 503, ""), (502, 200, ""), (200, 200, "health")] {
        let hub = Hub::start(health, rpc, delay).await;
        let data = success(
            query(&mut f.cmd(f.profile(&hub.url)), "obsidian_qmd")
                .output()
                .await
                .unwrap(),
        );
        let meta = &data["evidence"][0]["metadata"];
        assert_eq!(meta["via_remote_hub"], false, "{data}");
        assert_eq!(meta["remote_fallback"], true);
        assert_eq!(meta["search_backend"], "vault_direct_scan");
        let reason = meta["remote_fallback_reason"].as_str().unwrap();
        assert!(!reason.contains("fixture") && !reason.contains("://"));
        assert_eq!(
            hub.requests.lock().unwrap().len(),
            if health == 200 && delay.is_empty() {
                2
            } else {
                1
            }
        );
    }
    for (health, rpc, delay) in [
        (401, 200, ""),
        (200, 403, ""),
        (200, 400, ""),
        (200, 200, "error"),
    ] {
        let hub = Hub::start(health, rpc, delay).await;
        let out = query(&mut f.cmd(f.profile(&hub.url)), "obsidian_qmd")
            .output()
            .await
            .unwrap();
        assert!(!out.status.success());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("fixture-private"));
    }
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    drop(socket);
    let mut p = f.profile(&url);
    p["remote_fallback_to_local"] = false.into();
    for args in [
        vec![],
        vec!["--remote"],
        vec!["--remote", &url, "--remote-mode", "remote-only"],
    ] {
        assert!(!query(&mut f.cmd(p.clone()), "obsidian_qmd")
            .args(args)
            .output()
            .await
            .unwrap()
            .status
            .success());
    }
    let data = success(
        f.cmd(p.clone())
            .env("WRR_REMOTE_FALLBACK_TO_LOCAL", "true")
            .args(["open", "note.md", "--remote", "--json"])
            .output()
            .await
            .unwrap(),
    );
    assert_eq!(data["metadata"]["remote_fallback"], true);
    p["remote_fallback_to_local"] = true.into();
    for mode in ["prefer-remote", "remote-only"] {
        let out = query(&mut f.cmd(p.clone()), "obsidian_qmd")
            .args(["--remote-mode", mode])
            .output()
            .await
            .unwrap();
        assert_eq!(out.status.success(), mode == "prefer-remote");
    }
    let out = query(&mut f.cmd(p.clone()), "opencli")
        .arg("--remote")
        .output()
        .await
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success()
            && err.contains("opencli")
            && err.contains("remote:")
            && err.contains("local:"),
        "{err}"
    );
}

#[tokio::test]
async fn local_only_and_isolation_never_contact_hub() {
    let f = Fixture::new();
    let hub = Hub::start(200, 200, "").await;
    for lock in ["disable_remote_fallback", "obsidian_vault_roots", ""] {
        let mut p = json!({"remote_serve_urls":[hub.url], "remote_preferred_sources":["linear","obsidian_qmd"]});
        if !lock.is_empty() {
            p[lock] = if lock.starts_with("obsidian") {
                json!([f.0.path().join("missing")])
            } else {
                true.into()
            };
        }
        let command = || {
            let mut c = f.cmd(p.clone());
            c.env("WRR_REMOTE_URL", &hub.url)
                .env("WRR_REMOTE_SERVE_URLS", &hub.url)
                .env("WRR_REMOTE_PREFERRED_SOURCES", "linear,obsidian_qmd")
                .env("WRR_REMOTE_FALLBACK_TO_LOCAL", "true");
            c
        };
        if !lock.is_empty() {
            let doc = success(command().args(["doctor", "--json"]).output().await.unwrap());
            assert_eq!(doc["remote_hub"]["count"], 0);
            assert_eq!(doc["remote_hub"]["isolation_locked"], true);
            success(
                query(&mut command(), "linear,obsidian_qmd")
                    .output()
                    .await
                    .unwrap(),
            );
        }
        success(
            query(&mut command(), "linear,obsidian_qmd")
                .args(["--remote-mode", "local-only"])
                .output()
                .await
                .unwrap(),
        );
        for args in [
            vec![
                "query",
                "topic",
                "--judge",
                "heuristic",
                "--sources",
                "linear",
            ],
            vec!["open", "note.md"],
            vec!["open", "ABC-1"],
        ] {
            let mut extra = vec![
                vec!["--remote-mode", "local-only", "--remote"],
                vec!["--remote", &hub.url, "--remote-mode", "local-only"],
            ];
            if !lock.is_empty() {
                extra.extend([
                    vec!["--remote"],
                    vec!["--remote", hub.url.as_str()],
                    vec!["--remote-mode", "prefer-remote"],
                    vec!["--remote-mode", "remote-only"],
                ]);
            }
            for flags in extra {
                assert!(!command()
                    .args(&args)
                    .args(flags)
                    .output()
                    .await
                    .unwrap()
                    .status
                    .success());
            }
        }
    }
    assert!(hub.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn doctor_redacts_and_shares_health_and_incremented_hop() {
    let hub = Hub::start(200, 200, "").await;
    let f = Fixture::new();
    let p = json!({"remote_serve_urls":[format!("{}/hidden-path",hub.url)],"remote_preferred_sources":["opencli","obsidian_qmd"]});
    let doc = success(
        f.cmd(p.clone())
            .args(["doctor", "--json"])
            .output()
            .await
            .unwrap(),
    );
    assert!(!doc.to_string().contains("hidden-path"));
    assert_eq!(doc["remote_hub"]["reachable"], true);
    assert_eq!(doc["remote_hub"]["probe_timeout_ms"], 1500);
    assert_eq!(doc["source_routes"]["opencli"]["hub_ready"], true);
    assert_eq!(
        doc["source_routes"]["obsidian_qmd"]["local_backend"],
        "unavailable"
    );
    assert!(doc["channels"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["id"] == "opencli" && c["status"] == "ok"));
    assert_eq!(hub.requests.lock().unwrap().len(), 1);
    let out = f.cmd(p).arg("doctor").output().await.unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("remote_preferred") && !text.contains("hidden-path"));
    RemoteHubClient::with_urls(
        vec![hub.url.clone()],
        SecretStore::from_in_memory(Default::default()),
    )
    .with_incoming_hop(1)
    .probe_reachable_hub()
    .await
    .unwrap();
    assert!(hub
        .requests
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .contains("x-wrr-hop: 2"));
}

#[tokio::test]
async fn serve_stays_local_even_with_preferences_and_no_hop() {
    let f = Fixture::new();
    let hub = Hub::start(200, 200, "").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let mut server = f
        .cmd(f.profile(&hub.url))
        .args(["serve", "--bind", &addr.to_string()])
        .kill_on_drop(true)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use tokio::io::AsyncBufReadExt;
    let mut log = tokio::io::BufReader::new(server.stderr.take().unwrap()).lines();
    let banner = tokio::time::timeout(Duration::from_secs(10), log.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(banner.contains("listening"), "{banner}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    for hop in [None, Some(0), Some(1)] {
        for (path, body) in [
            (
                "query",
                json!({"question":"topic","judge":"heuristic","mode":"fast","sources":["obsidian_qmd"]}),
            ),
            ("open", json!({"locator":"note.md"})),
            ("doctor", Value::Null),
        ] {
            let url = format!("http://{addr}/v1/{path}");
            let mut req = if body.is_null() {
                client.get(url)
            } else {
                client.post(url).json(&body)
            };
            if let Some(n) = hop {
                req = req.header("X-WRR-Hop", n.to_string());
            }
            let resp = req.bearer_auth("fixture-access").send().await.unwrap();
            assert_eq!(resp.status(), 200);
            let val: Value = resp.json().await.unwrap();
            match path {
                "doctor" => assert_eq!(val["remote_hub"]["count"], 0),
                "query" => assert_eq!(val["evidence"][0]["metadata"]["via_remote_hub"], false),
                _ => assert!(val["content"].as_str().unwrap().contains("Topic")),
            }
        }
    }
    server.kill().await.unwrap();
    assert!(hub.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn open_modes_preserve_local_default_and_fail_closed() {
    let f = Fixture::new();
    let hub = Hub::start(200, 503, "").await;
    let p = f.profile(&hub.url);
    for mode in ["auto", "prefer-remote", "local-only", "remote-only"] {
        let out = f
            .cmd(p.clone())
            .args(["open", "note.md", "--json", "--remote-mode", mode])
            .output()
            .await
            .unwrap();
        if mode == "remote-only" {
            assert!(!out.status.success());
            continue;
        }
        let result = success(out);
        assert_eq!(
            result["metadata"]["remote_fallback"] == true,
            mode != "local-only"
        );
    }
    assert_eq!(hub.requests.lock().unwrap().len(), 6);
    let data = success(
        f.cmd(p.clone())
            .env("WRR_REMOTE_PREFERRED_SOURCES", "linear")
            .args(["open", "note.md", "--json"])
            .output()
            .await
            .unwrap(),
    );
    assert_ne!(data["metadata"]["via_remote_hub"], true);
    assert_eq!(hub.requests.lock().unwrap().len(), 6);
    for args in [vec!["--remote"], vec!["--remote", hub.url.as_str()]] {
        let out = f
            .cmd(p.clone())
            .env("WRR_REMOTE_FALLBACK_TO_LOCAL", "false")
            .args(["open", "note.md"])
            .args(args)
            .output()
            .await
            .unwrap();
        assert!(!out.status.success());
    }
    let rejected = Hub::start(200, 401, "").await;
    let out = f
        .cmd(f.profile(&rejected.url))
        .args(["open", "note.md"])
        .output()
        .await
        .unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("401"));
    let out = f
        .cmd(p)
        .args(["open", "missing.md"])
        .output()
        .await
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("remote:") && err.contains("local:"));
}

#[tokio::test]
async fn direct_scan_confines_cjk_and_ascii_matches() {
    let f = Fixture::new();
    let root = f.0.path();
    let outside = Fixture::new();
    for name in [".obsidian", ".git", ".trash"] {
        std::fs::create_dir(root.join(name)).unwrap();
        std::fs::write(root.join(name).join("ignored.md"), "topic 检索结果").unwrap();
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.0.path(), root.join("escape")).unwrap();
        std::os::unix::fs::symlink(outside.0.path().join("note.md"), root.join("escape.md"))
            .unwrap();
    }
    assert_ne!(root, outside.0.path());
    let obs = ObsidianQmdAdapter::with_vault_root_and_remote(
        Some(root.to_owned()),
        RemoteHubClient::disabled(SecretStore::new()),
    );
    for q in ["如何检索笔记", "tOpIC"] {
        let hits = obs.search(q, 5).await.unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].metadata["search_backend"], "vault_direct_scan");
        assert!(hits[0].excerpt.as_ref().unwrap().contains("检索结果"));
    }
}
