use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    process::Command,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use wrr::vfs::*;
struct Lab {
    root: tempfile::TempDir,
    calls: Arc<Mutex<Vec<(String, Value)>>>,
    policy: Value,
    key: Ed25519KeyPair,
    grant: AuthorizationContext,
}
fn ok(c: &mut Command) -> Value {
    let o = c.output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap_or(Value::Null)
}
fn denied(c: &mut Command) -> String {
    let o = c.output().unwrap();
    assert!(!o.status.success());
    String::from_utf8(o.stderr).unwrap()
}
impl Lab {
    fn cmd(&self, args: &[&str]) -> Command {
        let root = self.root.path();
        let mut c = Command::new(env!("CARGO_BIN_EXE_wrr"));
        c.env("HOME", root)
            .env("USERPROFILE", root)
            .env("WRR_PROFILE_PATH", root.join("profile.json"))
            .env("WRR_CACHE_DIR", root.join("cache"))
            .env("WRR_STATE_DIR", root.join("state"))
            .env("WRR_ENABLE_HINDSIGHT", "1")
            .env("WRR_MEMORY_READER", "synthetic")
            .env("WRR_MEMORY_ADMIN", "wrong")
            .args(args);
        c
    }
    fn new(role: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let notes = root.path().join("notes");
        fs::create_dir(&notes).unwrap();
        fs::write(notes.join("sample.md"), "sample local 42 kg").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let calls = Arc::new(Mutex::new(vec![]));
        let log = Arc::clone(&calls);
        std::thread::spawn(move || {
            for mut socket in listener.incoming().flatten() {
                let mut reader = BufReader::new(&socket);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let path = line.split_whitespace().nth(1).unwrap().to_owned();
                let mut size = 0;
                let mut auth = false;
                loop {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    let s = line.trim().to_lowercase();
                    if s.is_empty() {
                        break;
                    }
                    if let Some(len) = s.strip_prefix("content-length: ") {
                        size = len.parse().unwrap()
                    }
                    auth |= s == "authorization: bearer synthetic";
                }
                assert!(auth);
                let mut buf = vec![0; size];
                reader.read_exact(&mut buf).unwrap();
                let body: Value = serde_json::from_slice(&buf).unwrap_or_default();
                log.lock().unwrap().push((path.clone(), body));
                if path.ends_with("/stall") {
                    std::thread::sleep(Duration::from_secs(4));
                    continue;
                }
                let history = log.lock().unwrap();
                let last = history
                    .iter()
                    .rev()
                    .find(|(p, _)| p.ends_with("/memories"))
                    .map(|(_, b)| b.clone())
                    .unwrap_or_default();
                let item = &last["items"][0];
                let out=json!({"results":[{"text":"sample 9 kg","id":"m"}],"text":"reflection 8 kg","operation_id":last["operation_id"],"status":"completed","success":true,"id":item["document_id"],"bank_id":"sample","original_text":item["content"],"tags":item["tags"]}).to_string();
                let _ = write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                    out.len()
                );
            }
        });
        let profile = root.path().join("profile.json");
        fs::write(&profile,json!({"obsidian_vault_roots":[notes],"disable_remote_fallback":true,"hindsight_bank":"sample","hindsight_url":endpoint}).to_string()).unwrap();
        let ticket = root.path().join("fixture");
        ok(Command::new(env!("CARGO_BIN_EXE_wrr"))
            .env("HOME", root.path())
            .env("USERPROFILE", root.path())
            .env("WRR_PROFILE_PATH", profile)
            .args(["access", "issue", "--actions", "ask,open", "--out"])
            .arg(&ticket));
        let t: Value = serde_json::from_slice(&fs::read(ticket).unwrap()).unwrap();
        let mut grant: AuthorizationContext = serde_json::from_value(t["grant"].clone()).unwrap();
        let key = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let pin = key.public_key().as_ref();
        let limits = json!({"actions":["ask","inspect","open","remember"],"roots":grant.allowed_roots,"collections":grant.allowed_collections,"excluded_zones":[],"tags":[],"egress":[],"max_cost_micro_usd":0,"read_bank":"sample"});
        let policy = json!({"subject_id":grant.subject_id,"receiver":"cli","ticket_key":pin,"intent_key":pin,"require_ticket":false,"bridge":null,"limits":limits,"parents":{"reader":limits},"memory":{"bank":"sample","role":role,"slot":"READER","entity":"demo","endpoint":endpoint},"retired":["retired"],"finance":false});
        grant.bank_role = digest(&serde_json::to_vec(&policy).unwrap());
        grant.parent_delegation = "delegator/reader".into();
        let lab = Self {
            root,
            calls,
            policy,
            key,
            grant,
        };
        lab.save();
        lab
    }
    fn save(&self) {
        fs::write(
            self.root
                .path()
                .join(".local/state/wrr/authority/policy.json"),
            self.policy.to_string(),
        )
        .unwrap()
    }
    fn sign(&self, action: &str, id: &str) -> String {
        let nonce = uuid::Uuid::new_v4().to_string();
        let at = now();
        let end = at + 30000;
        let msg = serde_json::to_vec(&(
            "wrr-intent-v1",
            action,
            id,
            &self.grant.bank_role,
            &nonce,
            at,
            end,
        ))
        .unwrap();
        json!({"nonce":nonce,"issued_at":at,"expires_at":end,"signature":self.key.sign(&msg).as_ref()}).to_string()
    }
    fn ticket(&self) -> String {
        let msg = serde_json::to_vec(&("wrr-grant-v1", &self.grant, Value::Null)).unwrap();
        json!({"grant":self.grant,"bridge":null,"signature":self.key.sign(&msg).as_ref()})
            .to_string()
    }
}
#[test]
fn routes_tags_and_strict_sources() {
    let l = Lab::new("personal_ro");
    for (raw, target) in [
        ("pages", "pages/tree"),
        ("pages/n-1", "pages/n-1"),
        ("pages?q=sample", "pages/search?q=sample"),
        ("mental-models", "mental-models"),
        ("mental-models/m1", "mental-models/m1"),
    ] {
        ok(&mut l.cmd(&["open", &format!("hindsight://sample/{raw}")]));
        assert_eq!(
            l.calls.lock().unwrap().last().unwrap().0,
            format!("/v1/default/banks/sample/{target}")
        );
    }
    for raw in [
        "other/pages",
        "sample/pages/nodes/n1",
        "sample/pages/..",
        "sample/pages/%2f",
        "sample/admin",
        "sample/pages?q=x&b=y",
    ] {
        denied(&mut l.cmd(&["open", &format!("hindsight://{raw}")]));
    }
    for reflect in [false, true] {
        let mut c = l.cmd(&[
            "ask",
            "sample",
            "--sources",
            "hindsight",
            "--tags",
            "entity:demo",
            "--tags-match",
            "any_strict",
            "--raw",
        ]);
        if reflect {
            c.arg("--synthesize");
        }
        let result = ok(&mut c);
        assert_eq!(result["source_metadata"].as_object().unwrap().len(), 1);
        let calls = l.calls.lock().unwrap();
        let (path, b) = calls.last().unwrap();
        assert!(path.ends_with(if reflect {
            "/reflect"
        } else {
            "/memories/recall"
        }));
        assert_eq!(b["tags_match"], "any_strict");
        assert_eq!(b["tags"], json!(["entity:demo"]));
    }
    let result = ok(&mut l.cmd(&["ask", "sample", "--sources", "obsidian_qmd", "--raw"]));
    assert_eq!(result["source_metadata"].as_object().unwrap().len(), 1);
    assert_eq!(l.calls.lock().unwrap().len(), 7);
    let result = ok(&mut l.cmd(&["ask", "sample", "--raw"]));
    assert_eq!(result["source_metadata"].as_object().unwrap().len(), 3);
    assert_eq!(result["source_metadata"]["hindsight"]["status"], "ok");
    assert_eq!(result["source_metadata"]["obsidian_qmd"]["status"], "ok");
}
#[test]
fn six_roles_and_missing_slot() {
    for role in [
        "admin",
        "enterprise_ro",
        "personal_ro",
        "personal_rw",
        "enterprise_curated",
        "scoped_curated",
    ] {
        let mut l = Lab::new(role);
        let open = ["open", "hindsight://sample/pages"];
        denied(l.cmd(&open).env_remove("WRR_MEMORY_READER"));
        denied(l.cmd(&open).env("WRR_HINDSIGHT_BANK", "other"));
        let err = denied(&mut l.cmd(&[
            "remember",
            "claim",
            "--kind",
            "decision",
            "--document-id",
            "d",
        ]));
        assert_eq!(
            err.contains("pending_curation"),
            !role.ends_with("_ro") && role != "admin"
        );
        assert!(l.calls.lock().unwrap().is_empty());
        if role == "admin" {
            denied(&mut l.cmd(&open));
        } else {
            ok(&mut l.cmd(&open));
        }
        l.policy["retired"] = json!(["sample"]);
        l.save();
        denied(&mut l.cmd(&open));
    }
}
#[test]
fn delegated_once_and_no_fallback() {
    let mut l = Lab::new("personal_ro");
    let open = ["open", "hindsight://sample/pages/n1"];
    let ticket = l.ticket();
    denied(l.cmd(&open).env("WRR_MANAGED_BRIDGE", "127.0.0.1:1"));
    denied(
        l.cmd(&open)
            .env("WRR_CAPABILITY_TICKET", ticket.replace("reader", "edited")),
    );
    ok(l.cmd(&open).env("WRR_CAPABILITY_TICKET", &ticket));
    denied(l.cmd(&open).env("WRR_CAPABILITY_TICKET", ticket));
    l.grant.task_id = "next".into();
    l.grant.grant_generation += 1;
    denied(l.cmd(&open).env("WRR_CAPABILITY_TICKET", l.ticket()));
    l.grant.grant_generation -= 1;
    l.grant.expires_at = now() - 1;
    denied(l.cmd(&open).env("WRR_CAPABILITY_TICKET", l.ticket()));
    assert_eq!(l.calls.lock().unwrap().len(), 1);
}
#[test]
fn approval_replay_and_wait() {
    let l = Lab::new("personal_rw");
    let args = [
        "remember",
        "claim",
        "--kind",
        "preference",
        "--document-id",
        "record",
        "--tags",
        "sample",
        "--wait",
    ];
    denied(&mut l.cmd(&args));
    let pending = ok(&mut l.cmd(&["remember", "--pending"]));
    let id = pending[0]["id"].as_str().unwrap();
    assert!(l.calls.lock().unwrap().is_empty());
    let approval = l.sign("approve", id);
    denied(l.cmd(&args).env("WRR_HUMAN_INTENT", &approval));
    let result = ok(l
        .cmd(&["remember", "--approve", id, "--wait"])
        .env("WRR_HUMAN_INTENT", approval));
    assert_eq!(result["completed"], true);
    let direct = l.sign("remember", id);
    ok(l.cmd(&args).env("WRR_HUMAN_INTENT", &direct));
    denied(l.cmd(&args).env("WRR_HUMAN_INTENT", direct));
    ok(l.cmd(&["remember", "--reject", id])
        .env("WRR_HUMAN_INTENT", l.sign("reject", id)));
    assert_eq!(ok(&mut l.cmd(&["remember", "--pending"])), json!([]));
    let log = l.calls.lock().unwrap();
    assert_eq!(log.len(), 3);
    assert!(log[0].0.ends_with("/memories"));
    assert_eq!(
        log[0].1["items"][0]["tags"],
        json!(["entity:demo", "sample"])
    );
    assert!(log[1].0.ends_with(&format!(
        "/operations/{}",
        log[0].1["operation_id"].as_str().unwrap()
    )));
    assert!(log[2].0.ends_with("/documents/record"));
}
#[test]
fn mixed_provenance_stays_pending() {
    if let Some(path) = std::env::var_os("WRR_SYNTHETIC_POINTER") {
        let a = AuthorizationContext::local("cli", "ask").unwrap();
        let store = DiskStore::local(&a).unwrap();
        let mut doc = Document {
            source: "https://example.org/".into(),
            text: "external".into(),
            original: "external".into(),
            extractor_version: "test".into(),
            representation_variant: "text".into(),
            complete: true,
            ..Default::default()
        };
        doc.taint.level = 1;
        doc.taint.origins.insert("web".into());
        fs::write(
            path,
            store.commit(&a, doc, now()).unwrap().pointer().unwrap(),
        )
        .unwrap();
        return;
    }
    let l = Lab::new("enterprise_curated");
    let root = l.root.path();
    let file = root.join("test-pointer");
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "mixed_provenance_stays_pending"])
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("WRR_PROFILE_PATH", root.join("profile.json"))
        .env("WRR_SYNTHETIC_POINTER", &file)
        .status()
        .unwrap();
    assert!(status.success());
    let external = fs::read_to_string(file).unwrap();
    let local = ok(&mut l.cmd(&["ask", "sample", "--sources", "obsidian_qmd", "--raw"]));
    let ptr = local["pointers"][0].as_str().unwrap();
    for mixed in [true, false] {
        let refs = if mixed {
            format!("{ptr},{external}")
        } else {
            ptr.into()
        };
        let args = [
            "remember",
            "claim",
            "--kind",
            "meeting_minutes",
            "--document-id",
            "d",
            "--source-ref",
            &refs,
            "--wait",
        ];
        let err = denied(&mut l.cmd(&args));
        assert!(err.contains("pending_curation"), "{err}");
        let id = err.split_whitespace().last().unwrap();
        let mut c = l.cmd(&args);
        c.env("WRR_HUMAN_INTENT", l.sign("remember", id));
        if mixed {
            denied(&mut c);
            assert!(l.calls.lock().unwrap().is_empty());
        } else {
            ok(&mut c);
        }
    }
    let pending = ok(&mut l.cmd(&["remember", "--pending"]));
    assert_eq!(pending.as_array().unwrap().len(), 1);
    assert_eq!(
        pending[0]["claim"]["taint"]["parents"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}
#[test]
fn policy_and_receiver_never_expand() {
    let mut l = Lab::new("personal_ro");
    let open = ["open", "hindsight://sample/pages"];
    l.policy["require_ticket"] = json!(true);
    l.save();
    denied(&mut l.cmd(&open));
    for (field, value) in [
        ("actions", json!(["ask"])),
        ("tags", json!(["limited"])),
        ("read_bank", json!("other")),
    ] {
        let old = l.policy["parents"]["reader"][field].clone();
        l.policy["parents"]["reader"][field] = value;
        l.save();
        l.grant.bank_role = digest(&serde_json::to_vec(&l.policy).unwrap());
        l.grant.task_id = uuid::Uuid::new_v4().to_string();
        denied(l.cmd(&open).env("WRR_CAPABILITY_TICKET", l.ticket()));
        l.policy["parents"]["reader"][field] = old;
    }
    l.policy["require_ticket"] = json!(false);
    l.save();
    denied(&mut l.cmd(&["hithink", "capabilities"]));
    l.policy["receiver"] = json!("other");
    l.save();
    denied(&mut l.cmd(&open));
    assert!(l.calls.lock().unwrap().is_empty());
}
const NORMALIZE: &[&str] = &[
    "open",
    "https://1.1.1.1/sample",
    "--l0-only",
    "--json",
    "--remote-mode",
    "local-only",
];
const MIXED_QUERY: &[&str] = &[
    "query",
    "sample",
    "--sources",
    "obsidian_qmd,linear",
    "--judge",
    "heuristic",
    "--json",
    "--remote-mode",
    "local-only",
];
fn gateway_lab() -> Lab {
    let mut l = Lab::new("personal_ro");
    let limits = &mut l.policy["limits"];
    limits["actions"] = json!(["ask", "open", "query", "remember"]);
    limits["egress"] = json!(["public"]);
    l.policy["parents"]["reader"] = l.policy["limits"].clone();
    l.grant.allowed_actions.insert("query".into());
    l.grant.bank_role = digest(&serde_json::to_vec(&l.policy).unwrap());
    l.save();
    l
}
#[test]
fn local_policy_preserves_free_gateway_routes() {
    let l = gateway_lab();
    assert_eq!(ok(&mut l.cmd(NORMALIZE))["source"], "l0_normalize");
    let q = ok(&mut l.cmd(MIXED_QUERY));
    assert_eq!(q["judgment"]["backend_used"], "heuristic");
    assert_eq!(q["max_hops"], 1);
    assert!(q["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["source"] == "obsidian_qmd"));
    assert!(l.calls.lock().unwrap().is_empty());
}
#[test]
fn local_policy_enforces_gateway_limits() {
    let mut l = gateway_lab();
    // Let the opt-in pass the profile gate so the zero grant is decisive.
    let path = l.root.path().join("profile.json");
    let mut profile: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    profile["allow_paid_providers"] = json!(true);
    fs::write(path, profile.to_string()).unwrap();
    for (args, flag) in [
        (NORMALIZE, "--allow-paid-extract"),
        (MIXED_QUERY, "--allow-paid"),
    ] {
        assert!(denied(l.cmd(args).arg(flag)).contains("paid_denied"));
        assert!(denied(l.cmd(args).arg("--allow-paid-monid")).contains("paid_denied"));
    }
    l.policy["limits"]["egress"] = json!([]);
    l.save();
    for args in [NORMALIZE, MIXED_QUERY] {
        assert!(denied(&mut l.cmd(args)).contains("route_denied"));
    }
    let vault = [
        "query",
        "sample",
        "--sources",
        "obsidian_qmd",
        "--json",
        "--remote-mode",
        "local-only",
    ];
    assert_eq!(
        ok(&mut l.cmd(&vault))["evidence"][0]["source"],
        "obsidian_qmd"
    );
    let note = ["open", "sample.md", "--json", "--remote-mode", "local-only"];
    assert_eq!(ok(&mut l.cmd(&note))["source"], "obsidian_qmd");
    for (key, value) in [
        ("tags", json!(["limited"])),
        ("excluded_zones", json!(["private"])),
        ("roots", json!([])),
    ] {
        let previous = l.policy["limits"][key].clone();
        l.policy["limits"][key] = value;
        l.policy["limits"]["egress"] = json!(["public"]);
        l.save();
        for args in [note.as_slice(), MIXED_QUERY] {
            assert!(denied(&mut l.cmd(args)).contains("route_denied"));
        }
        l.policy["limits"][key] = previous;
    }
    assert!(l.calls.lock().unwrap().is_empty());
}
#[test]
fn delegated_gateway_stays_vault_only() {
    let mut l = gateway_lab();
    for args in [NORMALIZE, MIXED_QUERY] {
        l.grant.task_id = uuid::Uuid::new_v4().to_string();
        assert!(denied(l.cmd(args).env("WRR_CAPABILITY_TICKET", l.ticket()))
            .contains("delegation_denied"));
    }
    l.grant.task_id = uuid::Uuid::new_v4().to_string();
    let result = ok(l.cmd(&[
        "query",
        "sample",
        "--sources",
        "obsidian_qmd",
        "--remote-mode",
        "local-only",
        "--json",
    ])
    .env("WRR_CAPABILITY_TICKET", l.ticket()));
    assert_eq!(result["evidence"][0]["source"], "obsidian_qmd");
    assert_eq!(result["max_hops"], 1);
    assert!(l.calls.lock().unwrap().is_empty());
}
#[test]
fn disconnected_memory_is_bounded() {
    let l = Lab::new("personal_ro");
    let start = Instant::now();
    denied(&mut l.cmd(&["open", "hindsight://sample/pages/stall"]));
    assert!(start.elapsed() < Duration::from_secs(3));
}
