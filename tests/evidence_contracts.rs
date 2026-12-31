use std::{fs, path::Path, process::Command};
use wrr::{
    brief::{render, Mode},
    types::{VaultStatus, VaultZone},
    vfs::*,
};
fn grant(id: &str) -> AuthorizationContext {
    let mut a = AuthorizationContext::local(id, "ask").unwrap();
    a.allowed_actions
        .extend(["inspect", "compact", "rebuild", "erase", "revoke"].map(String::from));
    a
}
fn store(root: &Path, a: &AuthorizationContext) -> DiskStore {
    DiskStore::open(&root.join("data"), &root.join("state"), a).unwrap()
}
fn doc() -> Document {
    Document {
        source: "https://example.org/primary".into(),
        original: "sample\n42.010 kg\n反例".into(),
        text: "sample\n42.010 kg\n反例".into(),
        extractor_version: "text@1".into(),
        representation_variant: "raw".into(),
        observed_at: chrono::Utc::now().to_rfc3339(),
        complete: true,
        ..Default::default()
    }
}
#[test]
fn lifecycle_two_subjects() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path();
    let mut a = grant("a");
    let b = grant("b");
    let sa = store(root, &a);
    let sb = store(root, &b);
    let mut d = doc();
    d.zone = Some(VaultZone::SelfZone);
    assert!(sa.commit(&a, d.clone(), now()).is_err());
    d.zone = Some(VaultZone::Wiki);
    d.status = Some(VaultStatus::Active);
    d.wikilinks.push("forward".into());
    d.backlinks.push("reverse".into());
    d.taint.level = 2;
    let note = root.join("note.md");
    fs::write(&note, &d.original).unwrap();
    let p = sa.commit(&a, d.clone(), now()).unwrap().pointer().unwrap();
    let pb = sb.commit(&b, d.clone(), now()).unwrap().pointer().unwrap();
    assert_ne!(p, pb);
    assert!(sb.read_span(&b, &p).is_err());
    assert!(sa.read_span(&b, &p).is_err());
    assert_eq!(sa.compact(&a).unwrap(), 1);
    let dir = root.join("data").join(digest(a.subject_id.as_bytes()));
    let file = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
    let old = fs::read(&file).unwrap();
    let fence = root
        .join("state")
        .join(digest(a.subject_id.as_bytes()))
        .join("fence");
    let snapshot = fs::read(&fence).unwrap();
    let receipt = sa.revoke(&a).unwrap();
    let high_water = fs::read(&fence).unwrap();
    fs::write(&fence, snapshot).unwrap();
    assert!(DiskStore::open(&root.join("data"), &root.join("state"), &a).is_err());
    fs::write(&fence, high_water).unwrap();
    assert_eq!(receipt.generation, 2);
    let mut emitted = false;
    assert!(sa
        .guarded(&a, "ask", || {
            emitted = true;
            Ok(())
        })
        .is_err());
    assert!(!emitted);
    assert!(sa.commit(&a, d.clone(), now()).is_err());
    assert!(sa.read_span(&a, &p).is_err());
    assert!(DiskStore::open(&root.join("data"), &root.join("state"), &a).is_err());
    a.grant_generation = 2;
    let restarted = store(root, &a);
    assert_eq!(restarted.erase(&a).unwrap().through, 1);
    assert!(!file.exists());
    fs::write(&file, old).unwrap();
    assert_eq!(store(root, &a).rebuild(&a).unwrap(), 0);
    assert!(!file.exists());
    assert_eq!(store(root, &b).read_span(&b, &pb).unwrap(), d.text);
    assert_eq!(fs::read_to_string(note).unwrap(), d.original);
}
#[test]
fn ttl_span_and_corruption() {
    let t = tempfile::tempdir().unwrap();
    let a = grant("a");
    let s = store(t.path(), &a);
    let at = now();
    let b = s.commit(&a, doc(), at).unwrap();
    let p = b.pointer().unwrap();
    assert!(s.stat(&a, &p, at + 604799999).is_ok());
    assert!(s.stat(&a, &p, at + 604800000).is_err());
    assert!(s.stat(&a, &p, at + 604800001).is_err());
    assert_eq!(
        s.read_span(&a, &format!("{p}#L2-3")).unwrap(),
        "42.010 kg\n反例"
    );
    for f in ["L0-1", "L2-1", "L1-4", "chunk=bad", "t=0-1", "page=2"] {
        assert!(s.read_span(&a, &format!("{p}#{f}")).is_err())
    }
    let path = fs::read_dir(t.path().join("data").join(digest(a.subject_id.as_bytes())))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let dup = path.with_extension("dup");
    fs::copy(&path, &dup).unwrap();
    assert_eq!(
        s.stat(&a, &p, at).unwrap_err().to_string(),
        "ambiguous_pointer"
    );
    fs::remove_file(dup).unwrap();
    let mut changed = b;
    changed.doc.text = "replacement".into();
    fs::write(path, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(s.read_span(&a, &p).is_err());
}
#[test]
fn ancestry_and_negative_pages() {
    let t = tempfile::tempdir().unwrap();
    let a = grant("a");
    let s = store(t.path(), &a);
    let mut d = doc();
    d.complete = false;
    assert!(s.commit(&a, d, now()).is_err());
    let mut d = doc();
    d.original = "<html>g-recaptcha</html>".into();
    d.source = "https://example.org/mp/verifycode".into();
    assert!(s.commit(&a, d, now()).is_err());
    let mut d = doc();
    d.taint.restrictions.insert("internal".into());
    d.taint.level = 2;
    d.taint.injection = true;
    let b = s.commit(&a, d, now()).unwrap();
    let mut child = doc();
    child.source = "https://example.org/second".into();
    child.taint.parents.insert(b.pointer().unwrap());
    let c = s.commit(&a, child, now()).unwrap();
    assert!(!c.doc.taint.public());
    assert!(c.doc.taint.injection);
    assert_eq!(c.doc.taint.level, 2);
    assert_eq!(c.doc.taint.origins.len(), 2);
    assert_eq!(b.cache_expires_at, c.cache_expires_at);
    assert!(c.doc.taint.restrictions.contains("internal"));
}
#[test]
fn six_layers() {
    let a = grant("reader");
    let mut layers = [a.clone(), a.clone(), a.clone(), a.clone(), a.clone(), a];
    layers[2].allowed_actions.remove("ask");
    layers[3].egress_policy.clear();
    layers[4].excluded_zones.insert("extra".into());
    assert!(AuthorizationContext::intersect(layers.clone(), "ask").is_err());
    let result = AuthorizationContext::intersect(layers.clone(), "inspect").unwrap();
    assert!(result.egress_policy.is_empty());
    assert!(result.excluded_zones.contains("extra"));
    layers[1].expires_at = now();
    assert!(AuthorizationContext::intersect(layers, "inspect").is_err());
}
#[test]
fn utf8_caps_and_counterevidence() {
    let t = tempfile::tempdir().unwrap();
    let a = grant("a");
    let s = store(t.path(), &a);
    let mut d = doc();
    d.text
        .push_str(&format!("\n{}\n", "字".repeat(511)).repeat(32));
    let b = s.commit(&a, d.clone(), now()).unwrap();
    d.taint.level = 2;
    d.text = "not sample".into();
    let other = s.commit(&a, d, now()).unwrap();
    for (mode, limit) in [
        (Mode::Quick, 2560),
        (Mode::Research, 6144),
        (Mode::Structured, 4096),
    ] {
        let output = render(mode, &[b.clone(), other.clone()], &[]).unwrap();
        assert!(output.len() <= limit && output.ends_with('\n'));
        assert!(
            output.contains("42.010 kg")
                && output.contains("反例")
                && output.contains("possible conflict")
        );
        assert_eq!(
            output
                .lines()
                .rev()
                .nth(2)
                .unwrap()
                .split_whitespace()
                .next(),
            Some("trace_footer:")
        );
        assert!(!output.contains("latency_ms"))
    }
}
#[test]
fn labels_and_cache() {
    use wrr::{quota_ledger::*, status::sanitize_group_name};
    for name in ["Web Search", "X / Twitter", "Tech & Code"] {
        assert_eq!(sanitize_group_name(name), name)
    }
    for name in ["token abc", "https://example.org", "a@b", "bad\nname"] {
        assert_eq!(sanitize_group_name(name), "[redacted]")
    }
    let t = tempfile::tempdir().unwrap();
    let mut cache = QuotaCache::default();
    for id in ["tavily", "github"] {
        let entry:QuotaEntry=serde_json::from_value(serde_json::json!({"provider":id,"source_kind":"official_api","fetched_at":"1970-01-01T00:00:00+00:00","ttl_seconds":900,"cooldown_seconds":900,"last_attempt_at_unix":if id=="github"{1}else{quota_now_unix_secs()}})).unwrap();
        cache.entries.insert(id.into(), entry);
    }
    save_quota_cache(t.path(), &cache).unwrap();
    let lease = wrr::session::acquire_file_lock(
        &t.path().join(format!("probe-{}.lock", digest(b"github"))),
    )
    .unwrap();
    assert_eq!(load_quota_cache(t.path()).entries.len(), 2);
    drop(lease);
    let one = load_quota_cache(t.path());
    assert_eq!(one.entries.len(), 1);
    assert!(one.entries.contains_key("tavily"));
    assert_eq!(one, load_quota_cache(t.path()));
}
#[test]
fn authorized_index_rebuild() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("vault");
    fs::create_dir_all(root.join("30-Wiki")).unwrap();
    fs::create_dir_all(root.join("50-Self")).unwrap();
    let path = root.join("30-Wiki/sample.md");
    let raw = "---\nstatus: active\n---\n[[next]]\n";
    fs::write(&path, raw).unwrap();
    fs::write(root.join("next.md"), "[[sample]]").unwrap();
    let excluded = root.join("50-Self/private.md");
    fs::write(&excluded, "[[sample]]").unwrap();
    let mut a = grant("writer");
    a.allowed_roots = [root.clone()].into();
    let s = store(t.path(), &a);
    let b = s.index_note(&a, &path).unwrap();
    assert_eq!(b.doc.zone, Some(VaultZone::Wiki));
    assert_eq!(b.doc.status, Some(VaultStatus::Active));
    assert_eq!(b.doc.backlinks.len(), 1);
    assert_eq!(b.doc.wikilinks.len(), 1);
    assert!(s.index_note(&a, &excluded).is_err());
    assert_eq!(store(t.path(), &a).rebuild(&a).unwrap(), 1);
    assert_eq!(fs::read_to_string(path).unwrap(), raw);
}
#[test]
fn only_public_replicas() {
    let t = tempfile::tempdir().unwrap();
    let a = grant("first");
    let s = store(t.path(), &a);
    let mut d = doc();
    d.taint.origins.insert(d.source.clone());
    let b = s.commit(&a, d.clone(), now()).unwrap();
    let p = b.pointer().unwrap();
    let client = store(&t.path().join("client"), &a);
    let key = digest(p.as_bytes());
    let pin = t.path().join("pin");
    wrr::access::operate(wrr::access::Operator::PublicKey { out: pin.clone() }).unwrap();
    let pin = fs::read(pin).unwrap();
    let signed = wrr::access::Published::issue(b).unwrap();
    assert!(client
        .published(&a, &key, &p, &pin, Some(signed))
        .unwrap()
        .is_some());
    assert!(client
        .published(&a, &key, &p, &pin, None)
        .unwrap()
        .is_some());
    assert!(client.published(&a, &key, &p, &[0; 32], None).is_err());
    d.taint.level = 2;
    let private = s.commit(&a, d, now()).unwrap();
    assert!(wrr::access::Published::issue(private).is_err());
}
#[test]
fn managed_and_unverified_are_denied() {
    let t = tempfile::tempdir().unwrap();
    for args in [
        ["ask", "sample"],
        ["inspect", "ev://unknown/000000000000"],
        ["query", "sample"],
        ["open", "note.md"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_wrr"))
            .env("HOME", t.path())
            .env("USERPROFILE", t.path())
            .env("WRR_MANAGED_BRIDGE", "offline")
            .args(args)
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("managed_bridge_unavailable"));
    }
    for b in [18, 19] {
        assert!(!wrr::sources::l0::is_public_ip(
            std::net::Ipv4Addr::new(198, b, 0, 1).into()
        ));
    }
}
#[test]
fn authenticated_replica_round_trip() {
    let t = tempfile::tempdir().unwrap();
    if std::env::var_os("WRR_FIXTURE_CHILD").is_none() {
        let out = Command::new(std::env::current_exe().unwrap())
            .env("HOME", t.path())
            .env("USERPROFILE", t.path())
            .env("WRR_FIXTURE_CHILD", "1")
            .args(["--exact", "authenticated_replica_round_trip"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        return;
    }
    let a = AuthorizationContext::local("cli", "ask").unwrap();
    let store = DiskStore::local(&a).unwrap();
    let mut note = doc();
    note.taint.origins.insert(note.source.clone());
    let public = store
        .commit(&a, note.clone(), now())
        .unwrap()
        .pointer()
        .unwrap();
    note.taint.level = 2;
    let protected = store.commit(&a, note, now()).unwrap().pointer().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let _entered = rt.enter();
    let token = uuid::Uuid::new_v4().to_string();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = rt.spawn(wrr::serve::serve_listener(
        listener,
        std::sync::Arc::new(wrr::serve::ServeState::new(Some(token.clone()))),
    ));
    let pin = t.path().join("pin");
    wrr::access::operate(wrr::access::Operator::PublicKey { out: pin.clone() }).unwrap();
    let run = |p: &str, key: &str| {
        Command::new(env!("CARGO_BIN_EXE_wrr"))
            .env("HOME", t.path())
            .env("USERPROFILE", t.path())
            .env("WRR_PUBLIC_KEY_FILE", &pin)
            .env("WRR_REMOTE_URL", &url)
            .env("WRR_SERVE_TOKEN", key)
            .args(["inspect", p])
            .output()
            .unwrap()
    };
    assert!(!run(&public, "invalid").status.success());
    assert!(!run(&protected, &token).status.success());
    let online = run(&public, &token);
    assert!(
        online.status.success(),
        "{}",
        String::from_utf8_lossy(&online.stderr)
    );
    server.abort();
    let _ = rt.block_on(server);
    let offline = run(&public, &token);
    assert!(offline.status.success());
    assert_eq!(offline.stdout, online.stdout);
    fs::write(&pin, [42; 32]).unwrap();
    assert!(!run(&public, &token).status.success());
    assert!(!run(&protected, &token).status.success());
}
#[test]
fn offline_cli_batch() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path();
    let notes = root.join("notes");
    fs::create_dir(&notes).unwrap();
    fs::write(notes.join("sample.md"), "# sample\nvalue 42\nvalue 73\n").unwrap();
    let profile = root.join("profile.json");
    fs::write(&profile,serde_json::to_vec(&serde_json::json!({"obsidian_vault_roots":[notes],"disable_remote_fallback":true,"state_dir":root.join("state")})).unwrap()).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_wrr"))
            .env("HOME", root)
            .env("USERPROFILE", root)
            .env("WRR_PROFILE_PATH", &profile)
            .env("WRR_CACHE_DIR", root.join("cache"))
            .env_remove("WRR_DIRECT_HUB_KEY")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let answer = run(&["ask", "sample", "--sources", "obsidian_qmd", "--no-brain"]);
    let p = answer.split_whitespace().next().unwrap();
    assert!(p.starts_with("ev://"));
    let out = run(&["inspect", p, p, "--grep", "42", "--context-lines", "1"]);
    assert_eq!(out.matches("value 42").count(), 2);
    assert!(out.contains("value 73"));
}
