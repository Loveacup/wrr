use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
};

struct Lab {
    root: tempfile::TempDir,
    exe: PathBuf,
    registry: Value,
    policy: Value,
    calls: Arc<Mutex<Vec<String>>>,
    receiver: Arc<Mutex<Value>>,
    marker: String,
}
fn save(path: &Path, v: &Value) {
    fs::write(path, v.to_string()).unwrap()
}
impl Lab {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let exe = dir.join(format!("client{}", std::env::consts::EXE_SUFFIX));
        fs::copy(env!("CARGO_BIN_EXE_wrr"), &exe).unwrap();
        let program = dir.join(format!("reader{}", std::env::consts::EXE_SUFFIX));

        let source = dir.join("fixture.rs");
        fs::write(&source,r##"fn main(){
     let a:Vec<_>=std::env::args().skip(1).collect();assert_eq!(&a[..3],["--decrypt","--output-type","json"]);
     assert!(std::env::var_os("WRR_MEMORY_READ").is_none());
     let token=std::env::current_exe().unwrap().parent().unwrap().file_name().unwrap().to_string_lossy().chars().rev().collect::<String>();
     let value=std::fs::read_to_string(&a[3]).unwrap();eprintln!("{token}");
     match value.as_str(){"ok"=>println!("{{\"read_one\":\"{token}\"}}"),"absent"=>println!("{{\"other\":\"{token}\"}}"),"bad"=>println!("{token}"),_=>std::process::exit(1)}
    }"##).unwrap();
        assert!(Command::new("rustc")
            .arg(&source)
            .arg("-o")
            .arg(&program)
            .status()
            .unwrap()
            .success());
        let id = dir.join("identity");
        fs::write(&id, "fixture").unwrap();
        let bundle = dir.join("sealed");
        fs::write(&bundle, "ok").unwrap();
        let marker = dir
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .chars()
            .rev()
            .collect::<String>();
        let expected = marker.clone();
        let memory = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", memory.local_addr().unwrap());
        let calls = Arc::new(Mutex::new(vec![]));
        let log = calls.clone();
        std::thread::spawn(move || {
            for mut socket in memory.incoming().flatten() {
                let mut r = BufReader::new(&socket);
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                let route = line.trim().to_owned();
                let mut good = false;
                let mut size = 0;
                loop {
                    line.clear();
                    r.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    let (name, value) = line.split_once(':').unwrap();
                    if name.eq_ignore_ascii_case("authorization") {
                        good = value.trim() == format!("Bearer {expected}")
                    }
                    if name.eq_ignore_ascii_case("content-length") {
                        size = value.trim().parse().unwrap()
                    }
                }
                r.read_exact(&mut vec![0; size]).unwrap();
                let response = if route.contains("/echo ") {
                    json!({"text":expected})
                } else {
                    json!({"results":[{"text":"sample 42 kg","id":"p"}]})
                }
                .to_string();
                log.lock()
                    .unwrap()
                    .push(if good { route } else { "incorrect".to_string() });
                let _ = write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                    response.len(),
                    response
                );
            }
        });
        let broker = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = broker.local_addr().unwrap();
        let key = Ed25519KeyPair::from_seed_unchecked(&[33; 32]).unwrap();
        let public = key.public_key().as_ref().to_vec();
        let receiver = Arc::new(Mutex::new(json!("seat-one")));
        let choice = receiver.clone();
        std::thread::spawn(move || {
            for mut stream in broker.incoming().flatten() {
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let req: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(req[0], "wrr-seat-v1");
                let seat = choice.lock().unwrap().clone();
                let signature = key.sign(&serde_json::to_vec(&(req, &seat)).unwrap());
                writeln!(
                    stream,
                    "{}",
                    json!({"receiver":seat,"signature":signature.as_ref()})
                )
                .unwrap()
            }
        });
        let profile = dir.join("profile.json");
        save(
            &profile,
            &json!({"hindsight_bank":"sample","hindsight_url":endpoint,"disable_remote_fallback":true}),
        );
        let limits = json!({"actions":["open","query","ask","remember"],"roots":[],"collections":[],"excluded_zones":[],"tags":[],"egress":[],"max_cost_micro_usd":0,"read_bank":"sample"});
        let subject = wrr::vfs::digest(
            &serde_json::to_vec(&json!(["seat-one", profile, [], ["profile:isolated"]])).unwrap(),
        );
        let registry = json!({"broker":addr,"verification_key":public,"seats":{"seat-one":{"home":dir,"profile":profile,"policy":dir.join("one.json"),"ceiling":limits,"parent":limits}}});
        let policy = json!({"subject_id":subject,"receiver":"seat-one","ticket_key":public,"intent_key":public,"require_ticket":false,"limits":limits,"parents":{},"retired":[],"finance":false,"memory":{"bank":"sample","role":"personal_ro","slot":"READ","entity":"sample","endpoint":endpoint,"read_store":{"program":program,"sha256":wrr::channels::sha256_hex(&fs::read(&program).unwrap()),"bundle":bundle,"identity_file":id,"field":"read_one"}}});
        save(&dir.join("wrr-seats.json"), &registry);
        save(&dir.join("one.json"), &policy);
        Self {
            root,
            exe,
            registry,
            policy,
            calls,
            receiver,
            marker,
        }
    }
    fn command(&self, args: &[&str]) -> Command {
        let root = self.root.path();
        let mut c = Command::new(&self.exe);
        c.env_clear()
            .current_dir(root)
            .env("HOME", root)
            .env("USERPROFILE", root)
            .env("WRR_PROFILE_PATH", root.join("profile.json"))
            .args(args);
        for k in ["SystemRoot", "TMPDIR", "TEMP", "TMP"] {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        c
    }
    fn run(&self, cmd: &mut Command, ok: bool) -> Vec<u8> {
        let out = cmd.output().unwrap();
        let text = [out.stdout, out.stderr].concat();
        let msg = String::from_utf8_lossy(&text);
        assert!(!msg.contains(&self.marker));
        assert_eq!(out.status.success(), ok, "{}", msg);
        text
    }
    fn open(&self, ok: bool) {
        self.run(&mut self.command(&["open", "hindsight://sample/pages"]), ok);
    }
}
#[test]
fn signed_seat_read_and_no_writes() {
    let lab = Lab::new();
    for path in ["pages", "pages/n1", "pages?q=cat", "mental-models"] {
        lab.run(
            &mut lab.command(&["open", &format!("hindsight://sample/{path}")]),
            true,
        );
    }
    lab.run(
        &mut lab.command(&["ask", "sample", "--sources", "hindsight", "--raw"]),
        true,
    );
    let err = lab.run(&mut lab.command(&["remember", "sample"]), false);
    assert!(String::from_utf8_lossy(&err).contains("role_denied"));
    fn no_marker(dir: &Path, marker: &str) {
        for entry in fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                no_marker(&p, marker)
            } else if p.metadata().unwrap().len() < 4194304 {
                assert!(!String::from_utf8_lossy(&fs::read(p).unwrap()).contains(marker))
            }
        }
    }
    no_marker(lab.root.path(), &lab.marker);
    let requests = lab.calls.lock().unwrap().clone();
    assert_eq!(requests.len(), 5);
    for (line, path) in requests.iter().zip([
        "pages/tree",
        "pages/n1",
        "pages/search?q=cat",
        "mental-models",
        "memories/recall",
    ]) {
        assert!(line.contains(&format!("/banks/sample/{path} ")))
    }
    lab.run(
        &mut lab.command(&["open", "hindsight://sample/pages/echo"]),
        false,
    );
}
#[test]
fn host_only_and_no_downgrade() {
    let lab = Lab::new();
    let path = lab.root.path().join("wrr-seats.json");
    lab.run(
        lab.command(&["open", "hindsight://sample/pages"])
            .env("HOME", "untrusted")
            .env("WRR_MEMORY_READ", "wrong")
            .env("WRR_PROFILE_PATH", "untrusted")
            .env("WRR_SEAT", "seat-two"),
        true,
    );
    assert_ne!(lab.calls.lock().unwrap()[0], "incorrect");
    lab.run(
        &mut lab.command(&[
            "--profile",
            "profile.json",
            "open",
            "hindsight://sample/pages",
        ]),
        false,
    );
    lab.run(
        lab.command(&["open", "hindsight://sample/pages"])
            .env("WRR_CAPABILITY_TICKET", "invalid"),
        false,
    );
    let mut reg = lab.registry.clone();
    reg["seats"]["seat-one"]["parent"]["read_bank"] = json!("other");
    save(&path, &reg);
    lab.open(false);
    reg = lab.registry.clone();
    reg["seats"]["seat-one"]["ceiling"]["actions"] = json!(["ask"]);
    save(&path, &reg);
    lab.open(false);
    reg["verification_key"] = json!([0]);
    save(&path, &reg);
    lab.open(false);
    save(&path, &lab.registry);
    *lab.receiver.lock().unwrap() = json!("seat-two");
    lab.open(false);
    *lab.receiver.lock().unwrap() = json!("seat-one");
    fs::remove_file(lab.root.path().join("one.json")).unwrap();
    lab.open(false);
    fs::write(&path, "{").unwrap();
    lab.open(false);
    assert_eq!(lab.calls.lock().unwrap().len(), 1);
    *lab.receiver.lock().unwrap() = Value::Null;
    for args in [["open", "hindsight://sample/pages"], ["query", "sample"]] {
        let run = || {
            let mut c = lab.command(&args);
            if args[0] == "query" {
                c.args(["--sources", "hindsight", "--judge", "heuristic"]);
            }
            c.output().unwrap()
        };
        fs::remove_file(&path).unwrap();
        let a = run();
        save(&path, &lab.registry);
        let b = run();
        assert_eq!(
            (a.status, a.stdout, a.stderr),
            (b.status, b.stdout, b.stderr)
        );
    }
}
#[test]
fn unbound_explicit_override_is_policy_gated() {
    let lab = Lab::new();
    let dir = lab.root.path();
    *lab.receiver.lock().unwrap() = Value::Null;
    let authority = dir.join(".local/state/wrr/authority");
    fs::create_dir_all(&authority).unwrap();
    let mut p = lab.policy.clone();
    p["receiver"] = json!("cli");
    p["subject_id"] = json!(wrr::vfs::digest(
        &serde_json::to_vec(&json!([
            "cli",
            dir.join("profile.json"),
            [],
            ["profile:isolated"]
        ]))
        .unwrap()
    ));
    let file = authority.join("policy.json");
    save(&file, &p);
    let run = |expected| {
        lab.run(
            lab.command(&["open", "hindsight://sample/pages"])
                .env("WRR_ENABLE_HINDSIGHT", "1")
                .env("WRR_MEMORY_READ", &lab.marker),
            expected,
        )
    };
    let a = run(true);
    fs::remove_file(dir.join("wrr-seats.json")).unwrap();
    assert_eq!(a, run(true));
    fs::remove_file(dir.join("sealed")).unwrap();
    run(false);
    p["memory"]["read_store"]["allow_environment"] = json!(true);
    save(&file, &p);
    assert_eq!(a, run(true));
    let calls = lab.calls.lock().unwrap();
    assert_eq!(calls.len(), 3);
    assert!(calls.iter().all(|s| s != "incorrect"));
}
#[test]
fn read_slot_failures_are_local() {
    let lab = Lab::new();
    let root = lab.root.path();
    let policy = root.join("one.json");
    for (ptr, value) in [
        ("/memory/slot", "WRITE"),
        ("/memory/slot", "ADMIN"),
        ("/memory/role", "personal_rw"),
        ("/memory/role", "admin"),
        ("/memory/read_store/field", "read_admin"),
        ("/memory/read_store/field", "write_one"),
        ("/memory/read_store/sha256", "bad"),
        ("/receiver", "cli"),
        ("/subject_id", "other"),
    ] {
        let mut p = lab.policy.clone();
        *p.pointer_mut(ptr).unwrap() = json!(value);
        save(&policy, &p);
        lab.open(false);
    }
    save(&policy, &lab.policy);
    let bundle = root.join("sealed");
    for mode in ["absent", "bad", "decrypt-failure"] {
        fs::write(&bundle, mode).unwrap();
        lab.run(
            lab.command(&["open", "hindsight://sample/pages"])
                .env("WRR_MEMORY_READ", "wrong"),
            false,
        );
    }
    fs::remove_file(&bundle).unwrap();
    lab.open(false);
    fs::create_dir(&bundle).unwrap();
    lab.open(false);
    assert!(lab.calls.lock().unwrap().is_empty());
}
