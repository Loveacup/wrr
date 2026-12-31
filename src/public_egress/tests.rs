use super::*;
use std::sync::Mutex;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

const V4: &str = "1.1.1.1";
const V6: &str = "2606:4700:4700::1111";
const FAKE: &str = "198.18.0.2";
const URL: &str = "https://sample.example:8443/private?secret=1";

pub(super) struct Stub {
    system: Vec<IpAddr>,
    lookups: Mutex<Vec<String>>,
    queries: Arc<Mutex<Vec<String>>>,
    sent: Mutex<Vec<(reqwest::Request, Vec<SocketAddr>)>>,
    endpoints: [String; 2],
}
impl Stub {
    pub(super) fn endpoint(&self, endpoint: &str) -> &str {
        &self.endpoints[usize::from(endpoint == SECONDARY)]
    }
    pub(super) fn lookup(&self, name: &str) -> Vec<IpAddr> {
        self.lookups.lock().unwrap().push(name.into());
        if name == "blocked.example" {
            return vec!["127.0.0.1".parse().unwrap()];
        }
        self.system.clone()
    }
    pub(super) fn send(
        &self,
        request: reqwest::Request,
        addresses: Vec<SocketAddr>,
    ) -> Result<Response> {
        self.sent.lock().unwrap().push((request, addresses));
        anyhow::bail!("target_intercepted")
    }
}
fn answer(ip: &str) -> String {
    serde_json::json!({"Status":0,"Answer":[{"type":if ip.contains(':'){28}else{1},"data":ip}]})
        .to_string()
}
async fn fixture(system: &[&str], a: String, aaaa: String) -> Resolver {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let stub = Stub {
        system: system.iter().map(|s| s.parse().unwrap()).collect(),
        lookups: Mutex::default(),
        queries: Arc::default(),
        sent: Mutex::default(),
        endpoints: [format!("{base}/primary"), format!("{base}/backup")],
    };
    let queries = stub.queries.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            while !line.ends_with("\r\n\r\n") {
                if stream.read_line(&mut line).await.unwrap() == 0 {
                    return;
                }
            }
            queries.lock().unwrap().push(line.clone());
            let body = if line.contains("/backup") {
                answer(V4)
            } else if line.contains("type=AAAA") {
                aaaa.clone()
            } else {
                a.clone()
            };
            tokio::spawn(async move {
                if body == "stall" {
                    tokio::time::sleep(Duration::from_secs(4)).await;
                    return;
                }
                let status = body.parse::<u16>().unwrap_or(200);
                let _=stream.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: /backup\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",body.len()).as_bytes()).await;
            });
        }
    });
    Resolver { stub: Some(stub) }
}
tokio::task_local! {
    pub(super) static CONNECTOR_RESOLVER: Arc<Resolver>;
}

pub(crate) async fn without_dispatch<T>(
    status: u16,
    ipv6: bool,
    work: impl std::future::Future<Output = T>,
) -> T {
    let (a, aaaa) = if ipv6 {
        (answer(V4), status.to_string())
    } else {
        (status.to_string(), answer(V6))
    };
    let resolver = Arc::new(fixture(&[FAKE], a, aaaa).await);
    let result = CONNECTOR_RESOLVER.scope(resolver.clone(), work).await;
    let log = resolver.log();
    assert_eq!(log.lookups.lock().unwrap().len(), 1, "successor lookup");
    assert!(log.sent.lock().unwrap().is_empty());
    let queries = log.queries.lock().unwrap();
    assert!(!queries.is_empty() && queries.iter().all(|q| q.starts_with("GET /primary?")));
    result
}

#[tokio::test]
async fn doh_wall_survives_stalled_sibling() {
    for (a, aaaa) in [("403", "stall"), ("stall", "429")] {
        let r = fixture(&[FAKE], a.into(), aaaa.into()).await;
        let err = r.get(URL.parse().unwrap()).await.unwrap_err();
        assert!(err.is::<crate::sources::web_extract::CaptchaRequiredError>());
        assert!(r.log().sent.lock().unwrap().is_empty());
    }
}

impl Resolver {
    fn log(&self) -> &Stub {
        self.stub.as_ref().unwrap()
    }
    async fn attempt(&self, url: &str) -> String {
        self.get(Url::parse(url).unwrap())
            .await
            .unwrap_err()
            .to_string()
    }
}
#[tokio::test]
async fn local_denial_precedes_all_network() {
    let r = fixture(&[V4], answer(V4), answer(V6)).await;
    for host in [
        "localhost",
        "host.local",
        "host.internal.",
        "single",
        "198.19.13.162",
        FAKE,
        "127.0.0.1",
        "10.0.0.1",
        "100.64.0.1",
        "169.254.169.254",
        "[::1]",
        "[::ffff:1.1.1.1]",
        "[fc00::1]",
        "[fe80::1]",
        "[3fff::1]",
    ] {
        r.attempt(&format!("http://{host}/")).await;
    }
    assert!(r.log().lookups.lock().unwrap().is_empty());
    assert!(r.log().queries.lock().unwrap().is_empty());
    assert!(r.log().sent.lock().unwrap().is_empty());
}
#[tokio::test]
async fn mixed_and_empty_dns_stop_before_doh() {
    for ips in [
        vec![],
        vec![V4, "10.0.0.1"],
        vec![FAKE, "100.64.0.1"],
        vec![FAKE, "::1"],
        vec![FAKE, "169.254.1.1"],
    ] {
        let r = fixture(&ips, answer(V4), answer(V6)).await;
        assert_eq!(r.attempt(URL).await, "unverified_address");
        assert!(r.log().queries.lock().unwrap().is_empty());
        assert!(r.log().sent.lock().unwrap().is_empty());
    }
}
#[tokio::test]
async fn public_and_fake_paths_pin_both_families() {
    for (system, count) in [(vec![V6, V4], 0), (vec![FAKE, "223.5.5.5"], 2)] {
        let r = fixture(&system, answer(V4), answer(V6)).await;
        assert_eq!(r.attempt(URL).await, "target_intercepted");
        let log = r.log();
        assert_eq!(*log.lookups.lock().unwrap(), ["sample.example"]);
        let queries = log.queries.lock().unwrap();
        assert_eq!(queries.len(), count);
        if count > 0 {
            for kind in ["A", "AAAA"] {
                assert!(queries.iter().any(|q| q.starts_with(&format!(
                    "GET /primary?name=sample.example&type={kind} HTTP/"
                )) && q
                    .to_lowercase()
                    .contains("accept: application/dns-json")
                    && !q.contains("secret")));
            }
        }
        let sent = log.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0.url().as_str(), URL);
        assert_eq!(
            sent[0].1,
            [
                SocketAddr::new(V4.parse().unwrap(), 8443),
                SocketAddr::new(V6.parse().unwrap(), 8443)
            ]
        );
    }
}
#[tokio::test]
async fn connector_fake_dns_private_has_no_dispatch() {
    let resolver = fixture(&[FAKE], answer("10.0.0.1"), answer(V6)).await;
    for body in [None, Some(serde_json::json!({"method":"tools/call"}))] {
        let outcome = resolver
            .connector(URL.parse().unwrap(), body.as_ref(), None, || {
                panic!("unexpected dispatch")
            })
            .await;
        assert_eq!(outcome.unwrap_err().to_string(), "unverified_address");
    }
    assert!(resolver.log().sent.lock().unwrap().is_empty());
}
#[tokio::test]
async fn unsafe_doh_never_retries_or_connects() {
    let empty = r#"{"Status":0}"#;
    for (a, aaaa) in [
        (answer("10.0.0.1"), answer(V6)),
        (answer("100.64.0.1"), answer(V6)),
        (answer("127.0.0.1"), answer(V6)),
        (answer(FAKE), answer(V6)),
        (answer(V4), answer("::1")),
        (answer(V4), answer(FAKE)),
        (answer(V4), r#"{"Status":3}"#.into()),
        (empty.into(), empty.into()),
        ("302".into(), answer(V6)),
        ("503".into(), answer("::1")),
        ("stall".into(), answer(V6)),
    ] {
        let r = fixture(&[FAKE], a, aaaa).await;
        assert_eq!(r.attempt(URL).await, "unverified_address");
        assert_eq!(r.log().queries.lock().unwrap().len(), 2);
        assert!(r.log().sent.lock().unwrap().is_empty());
    }
}
#[tokio::test]
async fn fallback_only_for_unavailability() {
    for status in ["403", "429", "503"] {
        let r = fixture(&[FAKE], status.into(), status.into()).await;
        let err = r.get(URL.parse().unwrap()).await.unwrap_err();
        let fallback = status == "503";
        assert_eq!(
            err.is::<crate::sources::web_extract::CaptchaRequiredError>(),
            !fallback
        );
        assert_eq!(
            r.log().queries.lock().unwrap().len(),
            if fallback { 4 } else { 2 }
        );
        assert_eq!(r.log().sent.lock().unwrap().len(), usize::from(fallback));
    }
}
#[tokio::test]
async fn pinned_transport_preserves_authority_and_stops_redirects() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let url: Url = format!("http://sample.invalid:{}/", address.port())
        .parse()
        .unwrap();
    let client = pinned(&url, &[address]).unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = server.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut raw = String::new();
        while !raw.ends_with("\r\n\r\n") {
            assert_ne!(stream.read_line(&mut raw).await.unwrap(), 0);
        }
        assert!(raw
            .to_lowercase()
            .contains(&format!("host: sample.invalid:{}", address.port())));
        stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
    });
    let response = timeout(Duration::from_secs(2), client.get(url).send())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), 302);
    task.await.unwrap();
}
#[tokio::test]
async fn explicit_navigation_rechecks_and_rebuilds() {
    let r = fixture(&[V4], answer(V4), answer(V6)).await;
    r.attempt(URL).await;
    {
        let mut sent = r.log().sent.lock().unwrap();
        for h in ["authorization", "cookie", "referer", "proxy-authorization"] {
            sent[0].0.headers_mut().insert(h, "sample".parse().unwrap());
        }
    }
    r.attempt("https://next.example/").await;
    assert_eq!(
        r.attempt("https://blocked.example/").await,
        "unverified_address"
    );
    assert_eq!(
        *r.log().lookups.lock().unwrap(),
        ["sample.example", "next.example", "blocked.example"]
    );
    let sent = r.log().sent.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1].0.headers().len(), 1);
    assert!(sent[1].0.headers().contains_key("accept"));
}
