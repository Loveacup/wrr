use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    process::{Child, Command, Output},
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};
use tempfile::{tempdir, TempDir};
const KEY: &str = "HITHINK_FINANCE_API_KEY";
const RUN: &[&str] = &[
    "hithink", "run", "--json", "--", "symbol", "search", "--q", "finance",
];
const OPEN: &[&str] = &["open", "hithink://notice/60833551", "--json"];
static BIN: LazyLock<TempDir> = LazyLock::new(|| {
    let d = tempdir().unwrap();
    let src = d.path().join("fake.rs");
    fs::write(&src,r##"fn main(){
 let a:Vec<_>=std::env::args().skip(1).collect();
 if a[0]=="--decrypt" {print!("{}",std::fs::read_to_string(a.last().unwrap()).unwrap());return}
 assert_eq!(a[a.len()-3..],["--format","json","--no-input"]);
 for k in ["WRR_SERVE_TOKEN","SOPS_AGE_KEY","HITHINK_FINANCE_CONFIG","OTHER_SECRET"]{assert!(std::env::var_os(k).is_none())}
 assert!(std::env::var_os("HITHINK_FINANCE_API_KEY").is_none());
 if a[0]=="symbol"{assert_eq!(a[a.len()-4],"--api-key-stdin");assert_eq!(std::io::read_to_string(std::io::stdin()).unwrap(),"fixture-finance")}
 std::fs::write("called",a.join(" ")).unwrap();
 let s=std::fs::read_to_string("reply").unwrap_or_else(|_|r#"{"ok":true,"fixture":42}"#.into());
 if s=="slow"{std::thread::sleep(std::time::Duration::from_secs(45));std::fs::write("late","").unwrap()}
 print!("{}",s);
}"##).unwrap();
    assert!(Command::new("rustc")
        .arg(src)
        .arg("--out-dir")
        .arg(d.path())
        .status()
        .unwrap()
        .success());
    d
});
struct Fixture(TempDir, Value);
impl Fixture {
    fn new() -> Self {
        let dir = tempdir().unwrap();
        let bin = BIN
            .path()
            .join(format!("fake{}", std::env::consts::EXE_SUFFIX));
        Self(dir, json!({"hithink_cli_path":bin}))
    }
    fn cmd(&self, args: &[&str]) -> Command {
        let home = self.0.path();
        let p = home.join("profile.json");
        fs::write(&p, self.1.to_string()).unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_wrr"));
        c.env_clear()
            .current_dir(home)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("PATH", home)
            .env("WRR_PROFILE_PATH", p)
            .env("WRR_CACHE_DIR", home)
            .env("WRR_SERVE_TOKEN", "fixture-access")
            .env(KEY, "fixture-finance")
            .env("OTHER_SECRET", "fixture-private")
            .env("HITHINK_FINANCE_CONFIG", "bad")
            .args(args);
        for k in ["SystemRoot", "TEMP", "TMP", "PATHEXT"] {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        c
    }
    fn run(&self, args: &[&str]) -> Value {
        success(self.cmd(args).output().unwrap())
    }
    fn query(&self, q: &str) -> Value {
        self.run(&[
            "query",
            q,
            "--sources",
            "hithink",
            "--judge",
            "heuristic",
            "--mode",
            "fast",
            "--json",
        ])
    }
}
fn success(out: Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}
fn api(f: &mut Fixture) -> Arc<Mutex<Vec<String>>> {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    f.1["hithink_api_base"] = json!(url);
    let calls = Arc::new(Mutex::new(vec![]));
    let log = calls.clone();
    std::thread::spawn(move || {
        for mut stream in l.incoming().flatten() {
            let mut r = BufReader::new(&stream);
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let path = line.split_whitespace().nth(1).unwrap().to_owned();
            let mut headers = String::new();
            loop {
                line.clear();
                if r.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
                headers.push_str(&line);
            }
            log.lock().unwrap().push(path.clone());
            let endpoint = path.split('?').next().unwrap();
            let mut status = 200;
            if endpoint.starts_with("/api/") {
                assert!(headers
                    .to_lowercase()
                    .contains("x-api-key: fixture-finance"));
            }
            let data = match endpoint {
                "/api/meta/tickers/search" if path.contains("%E8%8C%85") => json!({"item":[]}),
                "/api/meta/tickers/search" => {
                    json!({"item":[{"thscode":"885789.TI"},{"thscode":"300750.SZ","asset_type":"a-share"}]})
                }
                "/api/news/notice/list" => {
                    json!({"items":[{"seq":"60833551","title":"宁德时代公告","date":"2026-01-01","pc_url":"https://news.10jqka.com.cn/field/sn/a/60833551.shtml"}]})
                }
                "/api/news/stock/timeline-list" => {
                    json!({"items":[{"title":"宁德时代时间线","source":"wire","summary":"text","publish_time_ms":1700000000123i64,"jump_url":"https://example.org/time"}]})
                }
                "/api/news/anomaly/analysis" => {
                    json!({"items":[{"tag_name":"宁德时代异动","analysis_content":"why","link_url":"https://example.org/move"}]})
                }
                "/api/news/flash/list" => {
                    json!({"items":[{"title":"flash","summary":"text","encoded_url":"https://example.org/flash","tags":[{"name":"A股"}],"create_time_ms":1700000000123i64}]})
                }
                "/api/news/topic/hot-list" => {
                    json!({"items":[{"title":"hot","propagation_chain":"chain","url":"https://example.org/hot","source_created_at":"2026-02-02"}]})
                }
                "/api/news/notice/detail" => {
                    json!({"title":"公告","summary":null,"monthly_report_interpretation":null})
                }
                "/api/news/article/detail" => {
                    json!({"title":"article","content":"<b>clean</b>","source":"wire","publish_time_ms":1700000000123i64})
                }
                "/v1/health" => json!({"status":"ok"}),
                _ => {
                    status = 404;
                    Value::Null
                }
            };
            let body = match path.as_str() {
                "/api/news/notice/detail?seq=1" => {
                    status = 429;
                    json!({"code":4001,"message":"daily_limited"})
                }
                "/api/news/notice/detail?seq=2" => json!({"code":4001,"message":"rate_limited"}),
                "/api/news/notice/detail?seq=3" => json!({"code":2001}),
                "/api/news/notice/detail?seq=4" => {
                    status = 429;
                    Value::Null
                }
                _ => json!({"code":0,"data":data,"status":"ok"}),
            }
            .to_string();
            let _=write!(stream,"HTTP/1.1 {status} Response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
        }
    });
    calls
}
#[test]
fn secret_precedence() {
    let mut f = Fixture::new();
    let dir = f.0.path();
    fs::copy(
        BIN.path()
            .join(format!("fake{}", std::env::consts::EXE_SUFFIX)),
        dir.join(format!("sops{}", std::env::consts::EXE_SUFFIX)),
    )
    .unwrap();
    let primary = dir.join("primary.json");
    let extra = dir.join("extra.json");
    let env = dir.join("fixture.env");
    f.1["sops_bundle_path"] = json!(primary);
    f.1["extra_sops_bundle_paths"] = json!([extra]);
    f.1["env_file_path"] = json!(env);
    for source in 0..4 {
        let value = |index| {
            if source == index {
                "fixture-finance"
            } else {
                "fixture-wrong"
            }
        };
        fs::write(&extra, json!({(KEY):value(3)}).to_string()).unwrap();
        fs::write(
            &primary,
            if source > 2 {
                "{}".to_owned()
            } else {
                json!({(KEY):value(2)}).to_string()
            },
        )
        .unwrap();
        fs::write(
            &env,
            if source > 1 {
                String::new()
            } else {
                format!("{KEY}={}", value(1))
            },
        )
        .unwrap();
        let mut cmd = f.cmd(RUN);
        if source != 0 {
            cmd.env_remove(KEY);
        }
        assert_eq!(success(cmd.output().unwrap())["fixture"], 42);
    }
}
#[test]
fn bridge_and_limits() {
    let mut f = Fixture::new();
    let calls = api(&mut f);
    for args in [
        RUN,
        &["hithink", "capabilities", "--json"],
        &["hithink", "schema", "symbol.search", "--remote-mode", "off"],
    ] {
        assert_eq!(f.run(args)["fixture"], 42)
    }
    let reply = f.0.path().join("reply");
    fs::write(&reply, "invalid").unwrap();
    assert!(!f.cmd(RUN).output().unwrap().status.success());
    fs::write(
        reply,
        r#"{"ok":false,"error":{"code":"FUYAO_4001","message":"daily_limited"}}"#,
    )
    .unwrap();
    assert!(!f.cmd(RUN).output().unwrap().status.success());
    let o = f.cmd(OPEN).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stderr).contains("daily_limited"));
    assert!(calls.lock().unwrap().is_empty());
}
#[test]
fn rest_circuit_breaks_cli() {
    for (seq, fault) in [
        (1, "daily_limited"),
        (2, "rate_limited"),
        (3, "2001"),
        (4, "rate_limited"),
    ] {
        let mut f = Fixture::new();
        let calls = api(&mut f);
        let out = f
            .cmd(&["open", &format!("hithink://notice/{seq}"), "--json"])
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&out.stderr).contains(fault));
        assert_eq!(calls.lock().unwrap().len(), 1);
        if seq != 3 {
            let out = f.cmd(RUN).output().unwrap();
            assert!(String::from_utf8_lossy(&out.stderr).contains(fault));
            assert!(!f.0.path().join("called").exists());
        }
    }
}
#[test]
fn offline_health() {
    let mut f = Fixture::new();
    let calls = api(&mut f);
    for (configured, expected) in [(false, "optional_unconfigured"), (true, "ok")] {
        let mut cmd = f.cmd(&["doctor", "--json"]);
        if !configured {
            cmd.env_remove(KEY);
        }
        let report = success(cmd.output().unwrap());
        assert_eq!(report["live_probed"], false);
        assert!(report["channels"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["id"] == "hithink" && v["status"] == expected));
    }
    assert!(calls.lock().unwrap().is_empty());
    assert!(!f.0.path().join("called").exists());
}
#[test]
fn cli_short_limit() {
    let mut f = Fixture::new();
    let calls = api(&mut f);
    fs::write(
        f.0.path().join("reply"),
        r#"{"ok":false,"code":4001,"message":"rate_limited"}"#,
    )
    .unwrap();
    assert!(!f.cmd(RUN).output().unwrap().status.success());
    let o = f.cmd(OPEN).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stderr).contains("rate_limited"));
    assert!(calls.lock().unwrap().is_empty());
}
#[test]
fn timeout() {
    let f = Fixture::new();
    fs::write(f.0.path().join("reply"), "slow").unwrap();
    let o = f.cmd(RUN).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stderr).contains("timeout"));
}
#[test]
fn disabled() {
    for id in ["hithink", "hithink:*"] {
        let mut f = Fixture::new();
        let calls = api(&mut f);
        f.1["disabled_sources"] = json!([id]);
        for args in [
            RUN,
            OPEN,
            &[
                "query",
                "股票",
                "--sources",
                "hithink",
                "--judge",
                "heuristic",
            ],
            &["hithink", "capabilities", "--remote", "http://127.0.0.1:1"],
        ] {
            let o = f.cmd(args).output().unwrap();
            assert!(
                String::from_utf8_lossy(&o.stderr).contains("disabled"),
                "{o:?}"
            )
        }
        let d = f.run(&["doctor", "--json"]);
        assert_eq!(d["live_probed"], false);
        assert!(d["channels"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["id"] == "hithink" && x["status"] == "disabled"));
        assert!(!f.0.path().join("called").exists());
        assert!(calls.lock().unwrap().is_empty());
    }
}
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[tokio::test]
async fn remote() {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    for disabled in [false, true] {
        let mut f = Fixture::new();
        if disabled {
            f.1["disabled_sources"] = json!(["hithink:*"])
        }
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string();
        let url = format!("http://{addr}");
        let _server = Server(f.cmd(&["serve", "--bind", &addr]).spawn().unwrap());
        for _ in 0..100 {
            if client.get(format!("{url}/v1/health")).send().await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        for (token, args, status) in [
            ("wrong", json!(["capabilities"]), 401),
            ("fixture-access", json!(["auth", "login"]), 400),
            (
                "fixture-access",
                json!(["symbol", "search", "--output=x"]),
                400,
            ),
            ("fixture-access", json!(["capabilities"]), 200),
        ] {
            let resp = client
                .post(format!("{url}/v1/hithink"))
                .bearer_auth(token)
                .json(&json!({"args":args}))
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status().as_u16(),
                if disabled && status != 401 {
                    403
                } else {
                    status
                }
            );
        }
        if !disabled {
            let mut c = Fixture::new();
            c.1 = json!({"remote_serve_urls":[url]});
            assert_eq!(
                success(c.cmd(RUN).env_remove(KEY).output().unwrap())["fixture"],
                42
            );
            c.1["disable_remote_fallback"] = json!(true);
            assert!(!c
                .cmd(&["hithink", "capabilities", "--remote", &url])
                .output()
                .unwrap()
                .status
                .success());
        }
    }
    let mut f = Fixture::new();
    let _calls = api(&mut f);
    let o = f
        .cmd(&[
            "hithink",
            "capabilities",
            "--remote",
            f.1["hithink_api_base"].as_str().unwrap(),
            "--remote-mode",
            "only",
        ])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&o.stderr).contains("404"), "{o:?}");
}
#[test]
fn native() {
    let mut f = Fixture::new();
    let calls = api(&mut f);
    let r = f.query("宁德时代");
    assert_eq!(r["evidence"].as_array().unwrap().len(), 3, "{r}");
    assert!(r.to_string().contains("2023-11-14T22:13:20.123"));
    for e in r["evidence"].as_array().unwrap() {
        assert_eq!(e["source_family"], "hithink");
        assert_eq!(e["metadata"]["attribution"], "同花顺金融数据 API")
    }
    f.query("600519");
    let market = f.query("贵州茅台");
    assert!(market.to_string().contains("keyword_fallback"), "{market}");
    assert!(market.to_string().contains("chain"));
    for (word, tag) in [
        ("公告", "34843"),
        ("期货", "33775"),
        ("异动", "21111"),
        ("港股", "21105"),
        ("美股", "21107"),
        ("A股", "21103"),
    ] {
        f.query(&format!("{word}快讯"));
        assert!(calls
            .lock()
            .unwrap()
            .iter()
            .rev()
            .nth(1)
            .unwrap()
            .ends_with(tag));
    }
    let notice = f.run(OPEN);
    assert!(notice["content"].as_str().unwrap().contains("60833551"));
    assert!(notice["published_at"].is_null());
    let article = f.run(&["open", "https://news.10jqka.com.cn/a/abc_X.shtml", "--json"]);
    assert_eq!(article["content"], "clean");
    assert_eq!(article["metadata"]["source"], "wire");
    let log = calls.lock().unwrap().join("\n");
    for expected in [
        "thscode=300750.SZ",
        "thscode=600519.SH",
        "limit=5",
        "offset=first&size=5",
        "begin_date=",
        "end_date=",
        "seq=0&tag_id=21103",
        "client_type=WEB&encoded_seq=abc_X",
        "seq=60833551",
    ] {
        assert!(log.contains(expected), "{log}")
    }
}
