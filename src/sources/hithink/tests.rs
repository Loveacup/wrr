use super::*;
#[test]
fn boundaries() {
    for q in ["金融快讯", "快讯"] {
        assert!(intent(q));
    }
    for q in ["普通天气", "项目公告", "1234567", "abc600519", "test"] {
        assert!(!intent(q))
    }
    for q in ["A股公告", "市场快讯", "宁德时代", "贵州茅台股价"] {
        assert!(intent(q))
    }
    for (q, id) in [
        ("600519公告", "600519.SH"),
        ("300750", "300750.SZ"),
        ("920001.BJ", "920001.BJ"),
        ("600519.sh", "600519.SH"),
        ("000001.SZ", "000001.SZ"),
    ] {
        assert_eq!(code(q).unwrap(), id)
    }
    for loc in [
        "https://news.10jqka.com.cn.invalid/field/sn/a/1.shtml",
        "https://news.10jqka.com.cn/field/sn/a/x.shtml",
        "hithink://notice/1/2",
    ] {
        assert!(detail(loc).is_none())
    }
    assert_eq!(
        detail("https://news.10jqka.com.cn/field/sn/2026/60833551.shtml")
            .unwrap()
            .0,
        "notice"
    );
    assert_eq!(published(&json!({"publish_time_ms":null})), None);
}
#[test]
fn limits_survive_races() {
    assert_eq!(
        SourceRegistry::breaker_config("other", "rate_limited").failure_threshold,
        3
    );
    for (status, code, msg, secs) in [
        (429, 0, "", 60),
        (429, 4001, "rate_limited", 60),
        (200, 4001, "rate_limited", 60),
        (200, 4001, "", 43200),
        (429, 4001, "daily_limited", 43200),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider_runtime.json");
        assert!(limit(&path, status, code, msg).is_err());
        assert!(admit(&path).is_err());
        assert_eq!(
            SourceRegistry::load_runtime_locked(&path)["hithink"]
                .config
                .cooldown
                .as_secs(),
            secs
        );
        std::thread::scope(|s| {
            for msg in ["daily_limited", "rate_limited", "rate_limited"] {
                let p = &path;
                s.spawn(move || assert!(limit(p, 429, 4001, msg).is_err()));
            }
        });
        assert_eq!(
            SourceRegistry::load_runtime_locked(&path)["hithink"]
                .accounting
                .last_fault,
            "daily_limited"
        );
    }
    for c in 1001..=2004 {
        assert!(limit(Path::new(""), 200, c, "").is_err())
    }
}
fn valid(s: &str) -> bool {
    bridge::validate(&s.split_whitespace().map(String::from).collect::<Vec<_>>()).is_ok()
}
#[test]
fn official_inventory() {
    let mut ids = std::collections::HashSet::new();
    let mut domains = std::collections::HashSet::new();
    let mut allowed = 0;
    for line in include_str!("capabilities.txt").lines() {
        let (id, flags) = line.split_once(' ').unwrap();
        assert!(ids.insert(id));
        let cmd = id.replace('.', " ");
        assert_eq!(valid(&cmd), flags != "DENY");
        assert_eq!(valid(&format!("schema {id}")), flags != "DENY");
        if flags != "DENY" {
            domains.insert(id.split('.').next().unwrap());
            allowed += 1;
        }
    }
    assert_eq!(ids.len(), 137);
    assert_eq!(domains.len(), 11);
    assert_eq!(allowed, 115);
    assert!(valid("capabilities"));
}
#[test]
fn denied_variants() {
    assert!(!valid("market calendar NONE anything"));
    for domain in [
        "auth",
        "config",
        "update",
        "uninstall",
        "skills",
        "worker",
        "data",
        "db",
        "unknown",
    ] {
        assert!(!valid(&format!("{domain} status")))
    }
    let mut seed = 748u32;
    for f in [
        "--output",
        "-o",
        "-ofoo",
        "--file-format",
        "--config",
        "--db",
        "--api-key-stdin",
        "--api-key",
        "--yes",
        "--profile",
        "--format",
        "--no-input",
        "--",
    ] {
        for suffix in ["", "=x", " x"] {
            for _ in 0..8 {
                let mut args = vec!["symbol", "search", "--q", "abc"];
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                let bad = format!("{f}{suffix}");
                args.insert(seed as usize % 5, &bad);
                assert!(!valid(&args.join(" ")));
            }
        }
    }
    assert!(!valid("symbol search --q=foo --q bar"));
    assert!(valid("symbol search --q=宁德时代"));
}
