use serde_json::{json, Value};
use std::{fs, process::Command, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::timeout,
};

#[tokio::test]
async fn rerank_walls_stop_before_publication() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = root.join("source.rs");
    let exe = root.join(format!("opencli{}", std::env::consts::EXE_SUFFIX));
    fs::write(
        &src,
        r##"fn main() {
        if std::env::args().nth(3).unwrap() == "blocked" { eprintln!("captcha"); }
        println!("{}", r#"{"hits":[{"title":"Example result","objectID":"1"}]}"#);
    }"##,
    )
    .unwrap();
    assert!(Command::new("rustc")
        .arg(src)
        .arg("-o")
        .arg(&exe)
        .status()
        .unwrap()
        .success());
    let hash = wrr::channels::sha256_hex(&fs::read(&exe).unwrap());
    let manifest = json!({"schema_version":2,"connectors":[{
        "id":"public:sample","price":"verified-free","control":"Earth",
        "transport":{"template":"opencli-json","program":exe,"sha256":hash,"site":"sample","command":"search"},
        "output":{"rows":"/hits","title":"/title","key":"/objectID","link":"https://example.org/item/"}
    }]});
    for name in ["channels", "policy"] {
        fs::write(root.join(name), manifest.to_string()).unwrap();
    }
    for (query, status, body, wall) in [
        ("blocked", 200, "{}", true),
        ("Mars", 403, "{}", true),
        ("Sun", 200, r#"{"error":"verify you are human"}"#, true),
        ("Star", 503, "captcha", true),
        ("Moon", 503, "{}", false),
        (
            "Earth",
            200,
            r#"{"results":[{"index":0,"score":1}]}"#,
            false,
        ),
    ] {
        let home = tempfile::tempdir_in(root).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_wrr"));
        cmd.env_clear()
            .current_dir(home.path())
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env("WRR_STATE_DIR", home.path().join("state"))
            .env("WRR_CACHE_DIR", home.path().join("cache"))
            .env("WRR_CHANNELS_FILE", root.join("channels"))
            .env("WRR_CONNECTOR_POLICY", root.join("policy"))
            .env(
                "WRR_RERANK_URL",
                format!("http://{}/rerank", listener.local_addr().unwrap()),
            )
            .args(["ask", query, "--sources", "public:sample", "--raw"])
            .kill_on_drop(true);
        for k in ["SystemRoot", "TMP", "TEMP", "TMPDIR"] {
            if let Some(v) = std::env::var_os(k) {
                cmd.env(k, v);
            }
        }
        let reply = async {
            if query == "blocked" {
                return;
            }
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert!(stream.read_line(&mut headers).await.unwrap() > 0);
            }
            let size = headers
                .to_ascii_lowercase()
                .lines()
                .find_map(|l| l.strip_prefix("content-length: ")?.parse::<usize>().ok())
                .unwrap();
            let mut request = vec![0; size];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&request).unwrap()["query"],
                query
            );
            stream.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
        };
        let (output, ()) = timeout(Duration::from_secs(8), async {
            tokio::join!(cmd.output(), reply)
        })
        .await
        .unwrap();
        let output = output.unwrap();
        assert!(timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err());
        assert_eq!(
            output.status.code(),
            Some(if wall { 2 } else { 0 }),
            "{query}"
        );
        let published = fs::read_dir(home.path().join(".cache/wrr-vfs"))
            .unwrap()
            .flat_map(|d| fs::read_dir(d.unwrap().path()).unwrap())
            .count();
        if wall {
            assert!(output.stdout.is_empty());
            assert_eq!(
                String::from_utf8_lossy(&output.stderr).trim(),
                "verification_wall"
            );
            assert_eq!(published, 0);
        } else {
            assert!(published > 0);
            let raw: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(raw["evidence"].as_array().unwrap().len(), 1);
            assert_eq!(
                raw["open_gaps"].to_string().contains("rerank unavailable"),
                status == 503
            );
        }
    }
}
