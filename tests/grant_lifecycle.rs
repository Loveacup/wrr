use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Barrier},
    time::{Duration, Instant},
};
use wrr::vfs::*;
fn cmd(root: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_wrr"));
    c.env("HOME", root)
        .env("USERPROFILE", root)
        .env("WRR_PROFILE_PATH", root.join("profile.json"))
        .env("WRR_CACHE_DIR", root.join("cache"))
        .env("WRR_STATE_DIR", root.join("state"))
        .env_remove("WRR_DIRECT_HUB_KEY");
    c
}
fn fixture() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let notes = root.join("notes");
    fs::create_dir(&notes).unwrap();
    fs::write(notes.join("sample.md"), "sample\nonly local 42.010 kg\n").unwrap();
    fs::write(
        root.join("profile.json"),
        serde_json::to_vec(
            &serde_json::json!({"obsidian_vault_roots":[notes],"disable_remote_fallback":true}),
        )
        .unwrap(),
    )
    .unwrap();
    tmp
}
fn ok(c: &mut Command) -> String {
    let out = c.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}
fn denied(c: &mut Command) {
    let out = c.output().unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
}
#[test]
fn open_delivers_both_lines_before_parent_reads() {
    let tmp = fixture();
    let mut child = cmd(tmp.path())
        .arg("open")
        .arg(tmp.path().join("notes/sample.md"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Keep the title in the pipe while the child emits the body.
    child.wait().unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    let (title, body) = text.split_once('\n').unwrap();
    assert!(
        title.starts_with("# sample") && title.ends_with(')'),
        "{title}"
    );
    assert_eq!(body, "sample\nonly local 42.010 kg\n");
}

#[test]
fn issued_ticket_bridge_and_operator_receipts() {
    let tmp = fixture();
    let root = tmp.path();
    let ticket = root.join("ticket");
    let mut bridge = cmd(root)
        .args(["access", "bridge", "--bind", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let addr = BufReader::new(bridge.stdout.take().unwrap())
        .lines()
        .next()
        .unwrap()
        .unwrap();
    let issue = |p: &Path| {
        ok(cmd(root)
            .args([
                "access",
                "issue",
                "--bridge",
                &addr,
                "--actions",
                "ask,inspect,query,open",
                "--out",
            ])
            .arg(p))
    };
    issue(&ticket);
    let run = |args: &[&str]| {
        let mut c = cmd(root);
        c.env("WRR_MANAGED_BRIDGE", &addr)
            .env("WRR_AUTHORIZATION_FILE", &ticket)
            .args(args);
        c
    };
    let ask = [
        "ask",
        "sample",
        "--sources",
        "obsidian_qmd",
        "--tags",
        "notes",
        "--no-brain",
    ];
    let brief = ok(&mut run(&ask));
    let pointer = brief.split_whitespace().next().unwrap();
    assert!(ok(&mut run(&["inspect", pointer])).contains("42.010 kg"));
    assert!(ok(run(&["open"]).arg(root.join("notes/sample.md"))).contains("42.010 kg"));
    assert!(ok(&mut run(&[
        "query",
        "sample",
        "--sources",
        "obsidian_qmd",
        "--judge",
        "heuristic",
        "--max-hops",
        "1",
        "--json"
    ]))
    .contains("sample"));
    for args in [
        &["status"][..],
        &["query", "sample", "--sources", "brave"],
        &["access", "revoke"],
        &["open", "https://example.org"],
    ] {
        denied(&mut run(args));
    }
    let outside = root.join("outside.md");
    fs::write(&outside, "out of scope").unwrap();
    denied(run(&["open"]).arg(&outside));
    let bytes = fs::read(&ticket).unwrap();
    let mut tampered: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    tampered["grant"]["max_cost_micro_usd"] = 1.into();
    fs::write(&ticket, tampered.to_string()).unwrap();
    denied(&mut run(&ask));
    fs::write(&ticket, &bytes).unwrap();
    let receipt = ok(cmd(root).args(["access", "revoke"]));
    assert!(receipt.contains("\"blocked\":true"));
    denied(&mut run(&["inspect", pointer]));
    denied(&mut run(&ask));
    let erase = ok(cmd(root).args(["access", "erase"]));
    assert!(erase.contains("\"through\":1"));
    assert!(erase.contains("\"local_only\":true"));
    assert_eq!(
        fs::read_to_string(root.join("notes/sample.md")).unwrap(),
        "sample\nonly local 42.010 kg\n"
    );
    fs::remove_file(&ticket).unwrap();
    issue(&ticket);
    denied(&mut run(&["inspect", pointer]));
    ok(&mut run(&ask));
    bridge.kill().unwrap();
    bridge.wait().unwrap();
    denied(&mut run(&ask));
}
fn setup() -> (tempfile::TempDir, AuthorizationContext, DiskStore, Document) {
    let tmp = tempfile::tempdir().unwrap();
    let mut a = AuthorizationContext::local("subject", "ask").unwrap();
    a.allowed_actions
        .extend(["inspect", "revoke", "erase", "rebuild", "compact"].map(String::from));
    let store = DiskStore::open(&tmp.path().join("data"), &tmp.path().join("fence"), &a).unwrap();
    let doc = Document {
        source: "https://example.org".into(),
        original: "sample".into(),
        text: "sample".into(),
        complete: true,
        observed_at: chrono::Utc::now().to_rfc3339(),
        extractor_version: "text@1".into(),
        representation_variant: "raw".into(),
        ..Default::default()
    };
    (tmp, a, store, doc)
}
#[test]
fn in_flight_barrier_rebuild_and_erase() {
    let (tmp, mut a, s, d) = setup();
    let p = s.commit(&a, d.clone(), now()).unwrap().pointer().unwrap();
    let dir = s.session_dir(&a).unwrap();
    for sub in [
        "temporary",
        "sessions",
        "tasks",
        "logs",
        "pending",
        "segments",
        "wal",
        "snapshots",
    ] {
        let dep = dir.join(sub);
        fs::create_dir(&dep).unwrap();
        fs::write(dep.join("record"), "sample").unwrap();
    }
    assert_eq!(s.rebuild(&a).unwrap(), 1);
    assert_eq!(s.indexed(&a, &d.source).unwrap().len(), 1);
    let barrier = Arc::new(Barrier::new(5));
    let mut threads = Vec::new();
    for _ in 0..4 {
        let (b, a, s, p, d) = (barrier.clone(), a.clone(), s.clone(), p.clone(), d.clone());
        threads.push(std::thread::spawn(move || {
            let text = s.read_span(&a, &p).unwrap();
            b.wait();
            b.wait();
            let mut output = String::new();
            assert!(s
                .guarded(&a, "inspect", || {
                    output.push_str(&text);
                    Ok(())
                })
                .is_err());
            assert!(output.is_empty());
            assert!(s.commit(&a, d, now()).is_err());
            assert!(s.rebuild(&a).is_err());
            assert!(s.stat(&a, &p, now()).is_err());
            assert!(s.hit(&a, "https://example.org").is_err());
        }));
    }
    barrier.wait();
    let start = Instant::now();
    let r = s.revoke(&a).unwrap();
    let ack = start.elapsed().as_millis();
    barrier.wait();
    for t in threads {
        t.join().unwrap();
    }
    println!("block_ack_ms={ack} accepted_outputs=0 accepted_commits=0");
    assert!(ack <= 100);
    a.grant_generation = r.generation;
    let restarted =
        DiskStore::open(&tmp.path().join("data"), &tmp.path().join("fence"), &a).unwrap();
    let receipt = restarted.erase(&a).unwrap();
    assert!(receipt.local_only);
    assert_eq!(receipt.through, 1);
    assert!(!dir.exists());
    assert_eq!(
        fs::read_dir(
            tmp.path()
                .join("data")
                .join(digest(a.subject_id.as_bytes()))
        )
        .unwrap()
        .count(),
        0
    );
}
#[test]
fn delegated_http_scope_expiry_and_generation() {
    let tmp = fixture();
    let root = tmp.path();
    let ticket = root.join("ticket");
    ok(cmd(root)
        .args(["access", "issue", "--actions", "open", "--out"])
        .arg(&ticket));
    let key = uuid::Uuid::new_v4().to_string();
    let mut server = cmd(root)
        .env("WRR_SERVE_TOKEN", &key)
        .args(["serve", "--bind", "127.0.0.1:0"])
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    struct Cleanup(std::process::Child);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut lines = BufReader::new(server.stderr.take().unwrap()).lines();
    let _guard = Cleanup(server);
    let banner = lines.next().unwrap().unwrap();
    let addr = regex::Regex::new(r"127[.]0[.]0[.]1:[0-9]+")
        .unwrap()
        .find(&banner)
        .unwrap()
        .as_str();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let request = |path: &str, grant: &Path| {
        rt.block_on(async {
            let header = fs::read(grant)
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(2))
                .build()
                .unwrap()
                .post(format!("http://{addr}/v1/{path}"))
                .bearer_auth(&key)
                .header("X-WRR-Delegation", header)
                .json(&serde_json::json!({"locator":root.join("notes/sample.md")}))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        })
    };
    assert_eq!(request("open", &ticket), 200);
    assert_eq!(request("query", &ticket), 401);
    let expired = root.join("expired");
    ok(cmd(root)
        .args([
            "access",
            "issue",
            "--actions",
            "open",
            "--ttl-ms",
            "250",
            "--out",
        ])
        .arg(&expired));
    std::thread::sleep(Duration::from_millis(260));
    assert_eq!(request("open", &expired), 401);
    ok(cmd(root).args(["access", "revoke"]));
    assert_eq!(request("open", &ticket), 401);
}
#[test]
fn byte_exact_claim_boundaries() {
    use wrr::brief::{render, Mode};
    let (_tmp, a, s, d) = setup();
    let mut b = s.commit(&a, d, now()).unwrap();
    for (mode, len) in [
        (Mode::Quick, 1535),
        (Mode::Quick, 2560),
        (Mode::Structured, 4096),
        (Mode::Research, 6144),
    ] {
        b.doc.text = "a".into();
        let overhead = render(mode, &[b.clone()], &[]).unwrap().len() - 1;
        let n = len - overhead;
        let full = format!("{}{}。", "字".repeat(n / 3 - 1), "x".repeat(n % 3));
        b.doc.text = full.clone();
        let out = render(mode, &[b.clone()], &[]).unwrap();
        assert_eq!(out.len(), len);
        assert!(out.ends_with('\n') && out.contains(&full));
        b.doc.text.push_str(&"超".repeat(3000));
        let out = render(mode, &[b.clone()], &[]).unwrap();
        assert!(out.contains(&full) && !out.contains('超'));
    }
}
#[test]
fn paired_judge_and_bm25() {
    let (_tmp, a, s, mut d) = setup();
    d.text = "Volume 42.010 kg".into();
    let left = s.commit(&a, d.clone(), now()).unwrap();
    d.taint.level = 2;
    for (value, expected) in [
        ("42.010", "no conflict detected"),
        ("42.011", "possible conflict"),
    ] {
        d.text = format!("Volume {value} kg");
        let right = s.commit(&a, d.clone(), now()).unwrap();
        let output = wrr::brief::render(
            wrr::brief::Mode::Structured,
            &[left.clone(), right.clone()],
            &[],
        )
        .unwrap();
        for term in [
            left.pointer().unwrap(),
            right.pointer().unwrap(),
            expected.into(),
            format!("{value} kg"),
        ] {
            assert!(output.contains(&term));
        }
    }
    let mut docs = [d.clone(), d];
    docs[1].text = "Volume 42.010 kg unique".into();
    wrr::ranking::rank("volume unique", &mut docs);
    assert!(docs[0].text.contains("unique"));
}
#[test]
fn status_and_selectors_never_contact_remote() {
    let tmp = fixture();
    let root = tmp.path();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let run = |args: &[&str]| {
        let mut c = cmd(root);
        c.env("WRR_REMOTE_URL", &url)
            .env("WRR_RERANK_URL", &url)
            .env("WRR_LOCAL_BASE_URL", &url)
            .args(args);
        c
    };
    let start = Instant::now();
    ok(&mut run(&["status", "--json"]));
    assert!(start.elapsed() < Duration::from_secs(3));
    let raw = ok(&mut run(&[
        "ask",
        "sample",
        "--sources",
        "obsidian_qmd",
        "--exclude",
        "brave",
        "--tags",
        "local",
        "--raw",
    ]));
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let metadata = v["source_metadata"].as_object().unwrap();
    assert_eq!(metadata.len(), 1);
    assert_eq!(metadata["obsidian_qmd"]["status"], "ok");
    denied(&mut run(&[
        "ask",
        "sample",
        "--sources",
        "obsidian_qmd",
        "--exclude",
        "obsidian_qmd",
    ]));
    denied(&mut run(&[
        "ask",
        "sample",
        "--sources",
        "obsidian_qmd",
        "--group",
        "nonexistent",
    ]));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let status = ok(&mut run(&["status", "--json"]));
    let v: serde_json::Value = serde_json::from_str(&status).unwrap();
    let counts = v["usage_summary"]["brief_counts"].as_object().unwrap();
    assert_eq!(counts.len(), 1);
    assert_eq!(counts.values().next().unwrap(), 1);
    assert!(!root.join("state/usage-ledger.jsonl").exists());
}
