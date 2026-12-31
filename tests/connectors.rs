use serde_json::json;
use std::{
    fs,
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    time::Duration,
};

#[tokio::test]
async fn pinned_process_cli_http_revoke_and_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let source = root.join("fixture.rs");
    let exe = root.join(format!("opencli{}", std::env::consts::EXE_SUFFIX));
    fs::write(&source,r##"fn main(){
 let a:Vec<_>=std::env::args().skip(1).collect();let me=std::env::current_exe().unwrap();let dir=me.parent().unwrap();
 if a[0]=="child"{std::thread::sleep(std::time::Duration::from_millis(3000));std::fs::write(dir.join("late"),"").unwrap();return}
 assert_eq!(&a[7..],["--site-session","ephemeral"]);assert!(std::env::var_os("WRR_SERVE_TOKEN").is_none());
 if a[0]=="next"{std::fs::write(dir.join("fallback"),"").unwrap();}
 match a[2].as_str(){"stream"=>eprintln!("验证码"),"output"=>println!("captcha"),"stall"=>{std::process::Command::new(&me).arg("child").spawn().unwrap();std::thread::sleep(std::time::Duration::from_secs(10));},_=>()}
 print!("{}",r#"{"hits":[{"title":"Example result", "objectID":"1"}]}"#);
}"##).unwrap();
    assert!(Command::new("rustc")
        .arg(&source)
        .arg("-o")
        .arg(&exe)
        .status()
        .unwrap()
        .success());
    let hash = wrr::channels::sha256_hex(&fs::read(&exe).unwrap());
    let defs=["first","next"].map(|site|json!({"id":format!("public:{site}"),"price":"verified-free","control":"example","transport":{"template":"opencli-json","program":exe,"sha256":hash,"site":site,"command":"search"},"output":{"rows":"/hits","title":"/title","key":"/objectID","link":"https://example.org/item/"}}));
    let channels = root.join("channels.json");
    let policy = root.join("approval.json");
    let raw = json!({"schema_version":2,"connectors":defs}).to_string();
    fs::write(&channels, &raw).unwrap();
    fs::write(&policy, &raw).unwrap();
    let key = uuid::Uuid::new_v4().to_string();
    let cmd = || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_wrr"));
        c.env_clear()
            .current_dir(root)
            .env("HOME", root)
            .env("USERPROFILE", root)
            .env("WRR_CACHE_DIR", root)
            .env("WRR_STATE_DIR", root.join("state"))
            .env("WRR_CHANNELS_FILE", &channels)
            .env("WRR_CONNECTOR_POLICY", &policy)
            .env("WRR_SERVE_TOKEN", &key);
        for k in ["SystemRoot", "TMP", "TEMP", "TMPDIR"] {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        c
    };
    let ask = |q: &str| {
        cmd()
            .args(["ask", q, "--sources", "public:first,public:next", "--raw"])
            .output()
            .unwrap()
    };
    for q in ["stream", "output"] {
        let output = ask(q);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let mut child = cmd()
        .args(["serve", "--bind", "127.0.0.1:0"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    struct Guard(std::process::Child);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _guard = Guard(child);
    let banner = lines.next().unwrap().unwrap();
    let url = banner
        .split_whitespace()
        .find(|s| s.starts_with("http://"))
        .unwrap();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .no_proxy()
        .build()
        .unwrap();
    let http = |q: &str| {
        client
            .post(format!("{url}/v1/connectors/search"))
            .bearer_auth(&key)
            .json(&json!({"question":q,"sources":["public:first","public:next"]}))
            .send()
    };
    for q in ["stream", "output"] {
        assert_eq!(http(q).await.unwrap().status(), 422);
    }
    assert!(!root.join("fallback").exists());
    assert_eq!(http("--unsafe").await.unwrap().status(), 502);
    assert!(!root.join("fallback").exists());
    assert_eq!(http("valid").await.unwrap().status(), 200);
    assert!(root.join("fallback").exists());
    fs::write(&channels, "{").unwrap();
    let old = http("valid").await.unwrap();
    assert_eq!(old.status(), 200);
    assert_eq!(old.headers()["x-wrr-reload"], "retained");
    fs::write(&policy, r#"{"schema_version":2,"connectors":[]}"#).unwrap();
    assert_eq!(http("valid").await.unwrap().status(), 502);
    fs::write(&channels, &raw).unwrap();
    fs::write(&policy, &raw).unwrap();
    assert!(!ask("stall").status.success());
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert!(!root.join("late").exists());
}
