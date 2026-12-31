use std::{
    fs,
    io::{BufRead, BufReader, Read},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use wrr::{access, vfs::*};

fn cmd(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_wrr"));
    c.env("HOME", dir)
        .env("USERPROFILE", dir)
        .env("WRR_PROFILE_PATH", dir.join("profile.json"))
        .env("WRR_CACHE_DIR", dir.join("cache"))
        .env("WRR_STATE_DIR", dir.join("state"))
        .env_remove("WRR_DIRECT_HUB_KEY");
    c
}
fn run(c: &mut Command) -> String {
    let o = c.output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}
fn child(dir: &Path, name: &str) -> Command {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args(["--exact", name, "--nocapture"])
        .env("WRR_PATH_TEST", name)
        .env("HOME", dir)
        .env("USERPROFILE", dir)
        .env("WRR_PROFILE_PATH", dir.join("profile.json"))
        .env("WRR_CACHE_DIR", dir.join("cache"))
        .env("WRR_STATE_DIR", dir.join("state"));
    c
}
fn fixture() -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path();
    let notes = dir.join("notes");
    fs::create_dir(&notes).unwrap();
    fs::write(notes.join("sample.md"), "sample 12.340 kg\n").unwrap();
    fs::write(dir.join("profile.json"),serde_json::to_vec(&serde_json::json!({"obsidian_vault_roots":[notes],"disable_remote_fallback":true,"github_public_only":true,"allow_paid_providers":false})).unwrap()).unwrap();
    t
}
fn public_doc() -> Document {
    let mut d = Document {
        source: "https://example.org/manual".into(),
        original: "sample 12.341 kg".into(),
        text: "sample 12.341 kg".into(),
        extractor_version: "text@1".into(),
        representation_variant: "raw".into(),
        observed_at: chrono::Utc::now().to_rfc3339(),
        complete: true,
        ..Default::default()
    };
    d.taint.origins.insert(d.source.clone());
    d
}
fn operator(caller: &str) -> (AuthorizationContext, DiskStore) {
    let mut a = AuthorizationContext::local(caller, "ask").unwrap();
    a.allowed_actions
        .extend(["inspect", "revoke", "erase", "compact", "rebuild"].map(String::from));
    let s = DiskStore::local(&a).unwrap();
    (a, s)
}
fn files(root: &Path) -> Vec<std::path::PathBuf> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(root).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            paths.extend(files(&p))
        } else {
            paths.push(p)
        }
    }
    paths
}
#[test]
fn actual_dependencies_after_crash() {
    let name = "actual_dependencies_after_crash";
    if std::env::var("WRR_PATH_TEST").as_deref() != Ok(name) {
        let t = fixture();
        let dir = t.path();
        let result = child(dir, name)
            .env("WRR_TEST_PHASE", "create")
            .output()
            .unwrap();
        assert_eq!(
            result.status.code(),
            Some(73),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        run(&mut child(dir, name));
        return;
    }
    let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
    let (a, s) = operator("cli");
    let (b, other) = operator("second");
    let data = home
        .join(".cache/wrr-vfs")
        .join(digest(a.subject_id.as_bytes()));
    if std::env::var_os("WRR_TEST_PHASE").is_some() {
        let second = other.commit(&b, public_doc(), now()).unwrap();
        fs::write(home.join("second"), second.pointer().unwrap()).unwrap();
        let note = s.index_note(&a, &home.join("notes/sample.md")).unwrap();
        let mut derived = public_doc();
        derived.taint.parents.insert(note.pointer().unwrap());
        assert!(!s.commit(&a, derived, now()).unwrap().independent());
        let public = s.commit(&a, public_doc(), now()).unwrap();
        let pin = home.join("pin");
        access::operate(access::Operator::PublicKey { out: pin.clone() }).unwrap();
        let p = public.pointer().unwrap();
        let signed = access::Published::issue(public).unwrap();
        assert!(s
            .published(&a, "replica", &p, &fs::read(pin).unwrap(), Some(signed))
            .unwrap()
            .is_some());
        assert_eq!(s.rebuild(&a).unwrap(), 3);
        assert_eq!(
            s.hit(&a, "https://example.org/manual")
                .unwrap()
                .unwrap()
                .pointer()
                .unwrap(),
            p
        );
        let direct = run(cmd(&home).args(["ask", "https://example.org/manual", "--raw"]));
        let raw: serde_json::Value = serde_json::from_str(&direct).unwrap();
        assert_eq!(raw["pointers"][0], p);
        assert!(
            raw["source_metadata"]["direct"]["latency_ms"]
                .as_u64()
                .unwrap()
                < 500
        );
        for (query, url) in [
            (
                "pkg:cargo/sample@1.0.0",
                "https://api.deps.dev/v3alpha/purl/pkg:cargo%2Fsample@1.0.0",
            ),
            (
                "CVE-2026-1234",
                "https://cveawg.mitre.org/api/cve/CVE-2026-1234",
            ),
            ("DEMO-17", "https://example.org/tickets/DEMO-17"),
        ] {
            let mut doc = public_doc();
            doc.source = url.into();
            doc.taint.origins = [url.into()].into();
            let ptr = s.commit(&a, doc, now()).unwrap().pointer().unwrap();
            let result = run(cmd(&home)
                .env("WRR_TICKET_BASE_URL", "https://example.org/tickets/")
                .args(["ask", query, "--raw"]));
            let json: serde_json::Value = serde_json::from_str(&result).unwrap();
            assert_eq!(json["pointers"][0], ptr);
            assert!(
                json["source_metadata"]["direct"]["latency_ms"]
                    .as_u64()
                    .unwrap()
                    < 500
            );
        }
        let raw = run(cmd(&home).args([
            "ask",
            "sample",
            "--sources",
            "obsidian_qmd",
            "--no-brain",
            "--raw",
        ]));
        assert!(raw.contains("12.340 kg"));
        run(cmd(&home).args([
            "query",
            "sample",
            "--session",
            "fixture",
            "--sources",
            "obsidian_qmd",
            "--judge",
            "heuristic",
            "--max-hops",
            "1",
            "--remote-mode",
            "local-only",
            "--json",
        ]));
        let paths = files(&data);
        for part in ["sessions", "published", "index.json"] {
            assert!(
                paths
                    .iter()
                    .any(|p| p.components().any(|c| c.as_os_str() == part)),
                "missing {part}"
            );
        }
        let fence = home
            .join(".local/state/wrr/vfs-fences")
            .join(digest(a.subject_id.as_bytes()));
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(fence.join("lock"))
            .unwrap();
        lock.lock().unwrap();
        let start = Instant::now();
        let out = cmd(&home).args(["inspect", &p]).output().unwrap();
        assert!(
            !out.status.success()
                && out.stdout.is_empty()
                && String::from_utf8_lossy(&out.stderr).contains("fence_busy")
        );
        assert!(start.elapsed() < Duration::from_secs(3));
        let receipt = run(cmd(&home).args(["access", "revoke"]));
        assert!(receipt.contains("\"blocked\":true"));
        std::process::exit(73);
    }
    assert_eq!(a.grant_generation, 2);
    assert!(files(&data).len() >= 6);
    let r = s.erase(&a).unwrap();
    assert!(r.local_only && r.through == 1 && r.removed > 0);
    assert!(files(&data).is_empty());
    assert_eq!(s.rebuild(&a).unwrap(), 0);
    assert_eq!(s.compact(&a).unwrap(), 0);
    let second = fs::read_to_string(home.join("second")).unwrap();
    assert_eq!(other.read_span(&b, &second).unwrap(), "sample 12.341 kg");
    assert_eq!(
        fs::read_to_string(home.join("notes/sample.md")).unwrap(),
        "sample 12.340 kg\n"
    );
}

#[test]
fn slow_pipe_stops_on_revoke() {
    let name = "slow_pipe_stops_on_revoke";
    if std::env::var("WRR_PATH_TEST").as_deref() == Ok(name) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(access::scoped(async {
            let a = AuthorizationContext::local("cli", "inspect").unwrap();
            access::install(a, "inspect").unwrap();
            let error = wrr::delivery::emit(&"Z".repeat(8 * 1024 * 1024)).unwrap_err();
            assert_eq!(error.to_string(), "revoked");
        }));
        return;
    }
    let t = fixture();
    let dir = t.path();
    let mut bridge = cmd(dir)
        .args(["access", "bridge", "--bind", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let addr = BufReader::new(bridge.stdout.take().unwrap())
        .lines()
        .next()
        .unwrap()
        .unwrap();
    let ticket = dir.join("reader");
    run(cmd(dir)
        .args([
            "access",
            "issue",
            "--actions",
            "inspect",
            "--bridge",
            &addr,
            "--out",
        ])
        .arg(&ticket));
    let mut proc = child(dir, name)
        .env("WRR_MANAGED_BRIDGE", &addr)
        .env("WRR_AUTHORIZATION_FILE", &ticket)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pipe = BufReader::new(proc.stdout.take().unwrap());
    let mut buf = Vec::new();
    pipe.read_until(b'Z', &mut buf).unwrap();
    assert_eq!(buf.last(), Some(&b'Z'));
    std::thread::sleep(Duration::from_millis(180));
    let r = run(cmd(dir).args(["access", "revoke"]));
    let parsed: serde_json::Value = serde_json::from_str(&r).unwrap();
    assert!(parsed["commit_to_ack_us"].as_u64().unwrap() <= 100000);
    std::thread::sleep(Duration::from_millis(40));
    let mut tail = Vec::new();
    pipe.read_to_end(&mut tail).unwrap();
    bridge.kill().unwrap();
    bridge.wait().unwrap();
    assert!(proc.wait().unwrap().success());
    assert!(tail.len() < 8 * 1024 * 1024);
    eprintln!(
        "slow_pipe request_to_commit_us={} commit_to_ack_us={}",
        parsed["request_to_commit_us"], parsed["commit_to_ack_us"]
    );
}

#[test]
fn shared_dual_and_distinct_ticket_scopes() {
    let mut host = AuthorizationContext::local("shared", "ask").unwrap();
    host.allowed_roots = ["first".into(), "second".into()].into();
    host.allowed_collections = ["alpha".into(), "beta".into()].into();
    let mut dual = host.clone();
    dual.allowed_roots.remove(Path::new("first"));
    dual.allowed_collections.remove("alpha");
    dual.max_cost_micro_usd = 0;
    let mut receiver = host.clone();
    receiver.egress_policy.clear();
    receiver.allowed_actions = ["ask".into()].into();
    let layers = [
        host.clone(),
        dual.clone(),
        receiver,
        host.clone(),
        host.clone(),
        host.clone(),
    ];
    let granted = AuthorizationContext::intersect(layers.clone(), "ask").unwrap();
    assert_eq!(granted.allowed_roots, dual.allowed_roots);
    assert_eq!(granted.allowed_collections, dual.allowed_collections);
    assert!(
        granted.egress_policy.is_empty()
            && granted.max_cost_micro_usd == 0
            && granted.check("open").is_err()
    );
    let mut foreign = layers;
    foreign[1] = AuthorizationContext::local("separate", "ask").unwrap();
    assert!(AuthorizationContext::intersect(foreign, "ask").is_err());
    let t = fixture();
    let dir = t.path();
    let ticket = dir.join("delegated");
    run(cmd(dir)
        .args([
            "access",
            "issue",
            "--caller",
            "separate",
            "--actions",
            "ask",
            "--out",
        ])
        .arg(&ticket));
    let out = cmd(dir)
        .env("WRR_AUTHORIZATION_FILE", ticket)
        .args(["ask", "sample", "--sources", "obsidian_qmd"])
        .output()
        .unwrap();
    assert!(!out.status.success() && out.stdout.is_empty());
}
