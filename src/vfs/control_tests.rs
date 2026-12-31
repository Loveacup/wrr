use super::*;
use std::{
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

fn fixture() -> (tempfile::TempDir, AuthorizationContext, DiskStore, Document) {
    let root = tempfile::tempdir().unwrap();
    let mut a = AuthorizationContext::local("test-reader", "ask").unwrap();
    a.allowed_actions
        .extend(["inspect", "revoke", "erase", "rebuild"].map(String::from));
    let store = DiskStore::open(&root.path().join("data"), &root.path().join("state"), &a).unwrap();
    let mut d = Document {
        source: "https://example.org/sample".into(),
        text: "record".into(),
        original: "record".into(),
        observed_at: chrono::Utc::now().to_rfc3339(),
        complete: true,
        extractor_version: "text@1".into(),
        representation_variant: "raw".into(),
        ..Default::default()
    };
    d.taint.origins.insert(d.source.clone());
    (root, a, store, d)
}

#[test]
fn revoke_across_busy_storage_and_ready_output() {
    let (_root, a, s, d) = fixture();
    let p = s.commit(&a, d, now()).unwrap().pointer().unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (step_tx, step_rx) = mpsc::channel();
    let (result_tx, result_rx) = mpsc::channel();
    let worker = thread::spawn({
        let a = a.clone();
        let s = s.clone();
        move || {
            let text = s.read_span(&a, &p).unwrap();
            let _data = s.data_guard(&a, "ask").unwrap();
            let target = s.data.join("must-not-publish");
            let temp = [s.data.join(".stage-a"), s.data.join(".stage-b")];
            for path in &temp {
                save(path, text.as_bytes()).unwrap();
            }
            ready_tx.send(()).unwrap();
            for path in temp {
                step_rx.recv_timeout(Duration::from_secs(3)).unwrap();
                let mut sent = 0;
                let out = s.guarded(&a, "inspect", || {
                    sent += text.len();
                    Ok(())
                });
                let commit = s.commit_staged(&a, "ask", path, &target);
                result_tx
                    .send((
                        sent,
                        out.unwrap_err().to_string(),
                        commit.unwrap_err().to_string(),
                        target.exists(),
                    ))
                    .unwrap();
            }
        }
    });
    ready_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    thread::sleep(Duration::from_millis(180));
    let attempt = || {
        step_tx.send(()).unwrap();
        assert_eq!(
            result_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            (0, "revoked".into(), "revoked".into(), false)
        );
    };
    let start = Instant::now();
    let r = s
        .revoke_inner(&a, start, || {
            assert!(!s.state.join("blocked.json").exists());
            attempt();
        })
        .unwrap();
    assert!(s.state.join("blocked.json").exists());
    attempt();
    worker.join().unwrap();
    assert!(r.commit_to_ack_us <= 100_000);
    eprintln!("held_ms=180 request_to_commit_us={} commit_to_block_us={} commit_to_ack_us={} attempts=4 accepted=0",r.request_to_commit_us,r.commit_to_block_us,r.commit_to_ack_us);
}
#[test]
fn publication_timeout_is_not_revocation() {
    let (_root, a, s, _) = fixture();
    let held = s.control().unwrap();
    let start = Instant::now();
    assert_eq!(s.revoke(&a).unwrap_err().to_string(), "fence_busy");
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(!s.state.join("blocked.json").exists());
    drop(held);
    assert_eq!(s.fence().unwrap().generation, a.grant_generation);
    assert!(s.revoke(&a).unwrap().blocked);
}
#[test]
fn receiver_rechecks_original_even_with_clean_labels() {
    let (_root, a, s, d) = fixture();
    let b = s.commit(&a, d, now()).unwrap();
    assert!(b.replica_eligible());
    let mut mismatch = b.clone();
    mismatch.doc.text = "different".into();
    mismatch.text_sha256 = digest(b"different");
    let mut mixed = b.clone();
    mixed
        .doc
        .taint
        .origins
        .insert("https://example.org/second".into());
    let mut partial = b.clone();
    partial.doc.truncated_ratio = Some(0.7);
    let mut unknown = b.clone();
    unknown.doc.extractor_version = "opaque".into();
    for record in [mismatch, mixed, partial, unknown] {
        assert!(record.independent());
        assert!(!record.replica_eligible());
    }
}
