use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use wrr::channels::ChannelsManager;
use wrr::profile::ProfileConfig;
use wrr::quota_ledger::{
    capture_brave_headers_in, capture_composio_headers_in, capture_openalex_headers_in,
    capture_tavily_usage_credits_in, load_quota_cache, quota_cache_path, refresh_quotas_with_bases,
    save_quota_cache, MonidFreePool, QuotaCache, QuotaEntry, QuotaProbeBases,
    SOURCE_DASHBOARD_ONLY, SOURCE_ISOLATED_SUPPRESSED,
};
use wrr::secrets::SecretStore;
use wrr::status::{build_status_report, StatusView};
use wrr::usage_ledger::{
    current_attempt_tracker, record_remote_attempts_with_metadata, scope_request_source_metrics,
    with_attempt_phase, with_request_budget, AttemptPhase, CostBudget, UsageLedger,
};

fn env_mutex() -> &'static tokio::sync::Mutex<()> {
    static M: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    M.get_or_init(|| tokio::sync::Mutex::new(()))
}

struct EnvGuard {
    key: &'static str,
    prev: Option<OsString>,
}

impl EnvGuard {
    fn set(key: &'static str, val: &str) -> Self {
        let prev = std::env::var_os(key);
        std::env::set_var(key, val);
        Self { key, prev }
    }
    fn remove(key: &'static str) -> Self {
        let prev = std::env::var_os(key);
        std::env::remove_var(key);
        Self { key, prev }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        if let Some(ref v) = self.prev {
            std::env::set_var(self.key, v);
        } else {
            std::env::remove_var(self.key);
        }
    }
}

fn clear_secret_env() -> Vec<EnvGuard> {
    [
        "MONID_API_KEY",
        "TIKHUB_API_KEY",
        "TAVILY_API_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "BRAVE_API_KEY",
        "BRAVE_SEARCH_API_KEY",
        "OPENALEX_API_KEY",
    ]
    .into_iter()
    .map(EnvGuard::remove)
    .collect()
}

#[derive(Debug, Clone)]
struct Captured {
    method: String,
    path: String,
    headers: HashMap<String, String>,
}

async fn spawn_stub<F>(handler: F) -> (String, Arc<StdMutex<Vec<Captured>>>, JoinHandle<()>)
where
    F: Fn(&Captured) -> (u16, Vec<(String, String)>, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(StdMutex::new(Vec::new()));
    let requests_for_task = requests.clone();
    let handler = Arc::new(handler);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let requests = requests_for_task.clone();
            let handler = handler.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    if buf.len() > 64 * 1024 {
                        return;
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                let mut lines = text.split("\r\n");
                let first = lines.next().unwrap_or_default();
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                let mut headers = HashMap::new();
                for line in lines {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let cap = Captured {
                    method,
                    path,
                    headers,
                };
                requests.lock().unwrap().push(cap.clone());
                let (status, extra_headers, body) = handler(&cap);
                let reason = match status {
                    200 => "OK",
                    302 => "Found",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    429 => "Too Many Requests",
                    _ => "Status",
                };
                let mut resp = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n",
                    status,
                    reason,
                    body.len()
                );
                for (k, v) in extra_headers {
                    resp.push_str(&format!("{}: {}\r\n", k, v));
                }
                resp.push_str("\r\n");
                resp.push_str(&body);
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            });
        }
    });
    (format!("http://{}", addr), requests, handle)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn sample_entry(provider: &str, kind: &str) -> QuotaEntry {
    QuotaEntry {
        provider: provider.to_string(),
        source_kind: kind.to_string(),
        remaining: Some(12.0),
        limit: Some(100.0),
        balance_usd: Some(4.5),
        held_usd: Some(0.25),
        free_credit_usd: Some(1.0),
        credits_used: Some(3.0),
        reset_at: None,
        fetched_at: chrono::Utc::now().to_rfc3339(),
        fetched_at_unix: now_unix(),
        ttl_seconds: 300,
        cooldown_seconds: 0,
        last_attempt_at_unix: None,
        free_pool: Some(MonidFreePool {
            sft_hourly_used: 2,
            sft_hourly_limit: 40,
            sft_daily_used: 5,
            sft_daily_limit: 160,
            linkedin_daily_used: 1,
            linkedin_daily_limit: 4,
        }),
        error_code: None,
    }
}

#[test]
fn m3_cache_schema_roundtrip_atomic_permissions_and_corruption_degrade() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path();
    let mut cache = QuotaCache::default();
    cache
        .entries
        .insert("monid".to_string(), sample_entry("monid", "official_api"));
    cache.entries.insert(
        "brave".to_string(),
        sample_entry("brave", "passive_headers"),
    );
    save_quota_cache(cache_dir, &cache).unwrap();

    let loaded = load_quota_cache(cache_dir);
    assert_eq!(loaded.entries.len(), 2);
    assert_eq!(loaded.entries["monid"].free_pool.as_ref().unwrap().sft_hourly_used, 2);
    assert_eq!(loaded.entries["monid"].balance_usd, Some(4.5));

    // Writer and reader share the same schema/validation: unsafe labels never survive read.
    let mut tampered = cache.clone();
    tampered.entries.insert(
        "tavily".to_string(),
        QuotaEntry {
            source_kind: "https://evil.example/path".to_string(),
            ..sample_entry("tavily", "official_api")
        },
    );
    save_quota_cache(cache_dir, &tampered).unwrap();
    let loaded = load_quota_cache(cache_dir);
    assert!(!loaded.entries.contains_key("tavily"));
    assert_eq!(loaded.entries.len(), 2);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(quota_cache_path(cache_dir)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    // Corrupt JSON degrades safely to empty cache.
    std::fs::write(quota_cache_path(cache_dir), b"{not json").unwrap();
    let empty = load_quota_cache(cache_dir);
    assert!(empty.entries.is_empty());

    // TTL expiry and stale flag are deterministic.
    let old_ts = now_unix().saturating_sub(400);
    let mut stale_cache = QuotaCache::default();
    let mut stale_entry = sample_entry("brave", "passive_headers");
    stale_entry.fetched_at = chrono::DateTime::<chrono::Utc>::from_timestamp(old_ts as i64, 0)
        .unwrap()
        .to_rfc3339();
    stale_entry.fetched_at_unix = old_ts;
    stale_entry.ttl_seconds = 300;
    stale_cache.entries.insert("brave".to_string(), stale_entry);
    save_quota_cache(cache_dir, &stale_cache).unwrap();
    let loaded = load_quota_cache(cache_dir);
    assert!(wrr::quota_ledger::entry_is_stale(
        &loaded.entries["brave"],
        now_unix()
    ));
}

#[tokio::test]
async fn m3_formal_status_reads_cache_without_network_and_cli_cross_process() {
    let _guard = env_mutex().lock().await;
    let _secrets = clear_secret_env();
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("cache");
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&cache_dir).unwrap();
    std::fs::create_dir_all(&state_dir).unwrap();
    let mut cache = QuotaCache::default();
    cache.entries.insert(
        "brave".to_string(),
        sample_entry("brave", "passive_headers"),
    );
    cache.entries.insert(
        "tavily".to_string(),
        sample_entry("tavily", "official_api"),
    );
    save_quota_cache(&cache_dir, &cache).unwrap();
    let before = std::fs::read(quota_cache_path(&cache_dir)).unwrap();

    // Independent child process: default `wrr status` must read local cache only and merge
    // quotas.* without any live probe.
    let bin = env!("CARGO_BIN_EXE_wrr");
    let profile_path = dir.path().join("profile.json");
    std::fs::write(
        &profile_path,
        serde_json::json!({"disabled_sources": ["monid", "tikhub", "github"]}).to_string(),
    )
    .unwrap();
    let output = Command::new(bin)
        .args(["status", "--json", "--view", "full"])
        .env("WRR_CACHE_DIR", &cache_dir)
        .env("WRR_STATE_DIR", &state_dir)
        .env("WRR_PROFILE_PATH", &profile_path)
        .env_remove("WRR_CHANNELS_FILE")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    let quotas = json["quotas"].as_object().unwrap();
    assert_eq!(quotas["brave"]["remaining"], "12");
    assert_eq!(quotas["brave"]["limit"], "100");
    assert_eq!(quotas["brave"]["source_kind"], "passive_headers");
    assert_eq!(quotas["brave"]["stale"], false);
    assert_eq!(quotas["exa"]["source_kind"], SOURCE_DASHBOARD_ONLY);
    assert!(quotas["exa"].get("balance_usd").is_none());
    assert_eq!(quotas["tavily"]["balance_usd"], 4.5);

    // Default status wrote nothing and performed no refresh.
    let after = std::fs::read(quota_cache_path(&cache_dir)).unwrap();
    assert_eq!(before, after);

    // Explicit --refresh-quotas respects the fresh TTL: the fresh Tavily entry is untouched
    // without any active re-probe (no key/network needed because fresh creates a zero-network skip).
    let before_tavily = load_quota_cache(&cache_dir).entries["tavily"].clone();
    let output2 = Command::new(bin)
        .args(["status", "--json", "--view", "full", "--refresh-quotas"])
        .env("WRR_CACHE_DIR", &cache_dir)
        .env("WRR_STATE_DIR", &state_dir)
        .env("WRR_PROFILE_PATH", &profile_path)
        .env_remove("WRR_CHANNELS_FILE")
        .output()
        .unwrap();
    assert!(output2.status.success());
    let after_cache = load_quota_cache(&cache_dir);
    assert_eq!(
        after_cache.entries["tavily"], before_tavily,
        "fresh TTL/cooldown must skip active re-probe"
    );
    assert_eq!(after_cache.entries["brave"].remaining, Some(12.0));

    // Corrupt cache file must not crash the formal status entry.
    std::fs::write(quota_cache_path(&cache_dir), b"{broken").unwrap();
    let output3 = Command::new(bin)
        .args(["status", "--json", "--view", "full"])
        .env("WRR_CACHE_DIR", &cache_dir)
        .env("WRR_STATE_DIR", &state_dir)
        .env("WRR_PROFILE_PATH", &profile_path)
        .env_remove("WRR_CHANNELS_FILE")
        .output()
        .unwrap();
    assert!(output3.status.success());
    let json3: Value = serde_json::from_slice(&output3.stdout).unwrap();
    assert_eq!(
        json3["quotas"]["exa"]["source_kind"],
        SOURCE_DASHBOARD_ONLY
    );

    // Missing cache likewise degrades safely.
    let missing_cache = dir.path().join("missing-cache");
    let output4 = Command::new(bin)
        .args(["status", "--json", "--view", "full"])
        .env("WRR_CACHE_DIR", &missing_cache)
        .env("WRR_STATE_DIR", &state_dir)
        .env("WRR_PROFILE_PATH", &profile_path)
        .env_remove("WRR_CHANNELS_FILE")
        .output()
        .unwrap();
    assert!(output4.status.success());
}

#[tokio::test]
async fn m3_active_probes_official_https_guard_zero_secret_and_redirect_block() {
    let _guard = env_mutex().lock().await;
    let _secrets = clear_secret_env();
    let _tik = EnvGuard::set("TIKHUB_API_KEY", "secret-tikhub-token");
    let _tav = EnvGuard::set("TAVILY_API_KEY", "secret-tavily-token");
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path();

    let (base, reqs, handle) = spawn_stub(|cap| match cap.path.as_str() {
        "/api/v1/tikhub/user/get_user_info" => (
            200,
            vec![],
            serde_json::json!({"code": 200, "data": {"balance": 7.25, "free_credit": 1.5}})
                .to_string(),
        ),
        "/usage" => (
            200,
            vec![],
            serde_json::json!({"remaining": 97, "key": {"usage": 3, "limit": 100}}).to_string(),
        ),
        "/rate_limit" => (
            200,
            vec![],
            serde_json::json!({"resources": {"core": {"remaining": 57, "limit": 60, "reset": 1_900_000_000}}}).to_string(),
        ),
        "/redirect" => (
            302,
            vec![("Location".to_string(), "/rate_limit".to_string())],
            "".to_string(),
        ),
        _ => (404, vec![], "{}".to_string()),
    })
    .await;

    // Public-only GitHub profile never sends Authorization even though GITHUB_TOKEN exists.
    let _gh = EnvGuard::set("GITHUB_TOKEN", "secret-github-token");
    let profile = ProfileConfig {
        github_public_only: true,
        disabled_sources: vec!["monid".to_string()],
        ..Default::default()
    };
    let secrets = SecretStore::with_profile(profile.clone());
    let bases = QuotaProbeBases::loopback_test_hooks(&base, &base, &base, &base);
    let now = now_unix();
    let outcome = refresh_quotas_with_bases(&profile, &secrets, cache_dir, &bases, now).await;
    assert!(outcome.errors.is_empty(), "errors={:?}", outcome.errors);
    let cache = load_quota_cache(cache_dir);
    assert_eq!(cache.entries["tikhub"].balance_usd, Some(7.25));
    assert_eq!(cache.entries["tikhub"].free_credit_usd, Some(1.5));
    assert_eq!(cache.entries["tavily"].remaining, Some(97.0));
    assert_eq!(cache.entries["tavily"].limit, Some(100.0));
    assert_eq!(cache.entries["tavily"].source_kind, "official_api");
    assert_eq!(cache.entries["github"].remaining, Some(57.0));
    assert_eq!(cache.entries["github"].source_kind, "official_api_anonymous");
    assert_eq!(cache.entries["exa"].source_kind, SOURCE_DASHBOARD_ONLY);
    assert!(cache.entries["exa"].balance_usd.is_none());

    let captured = reqs.lock().unwrap().clone();
    let tik = captured
        .iter()
        .find(|r| r.path == "/api/v1/tikhub/user/get_user_info")
        .unwrap();
    assert_eq!(tik.method, "GET");
    assert_eq!(
        tik.headers.get("authorization").map(String::as_str),
        Some("Bearer secret-tikhub-token")
    );
    let tav = captured.iter().find(|r| r.path == "/usage").unwrap();
    assert_eq!(tav.method, "GET");
    assert_eq!(
        tav.headers.get("authorization").map(String::as_str),
        Some("Bearer secret-tavily-token")
    );
    let gh = captured.iter().find(|r| r.path == "/rate_limit").unwrap();
    assert!(!gh.headers.contains_key("authorization"));
    assert!(
        !captured.iter().any(|r| r.path.starts_with("/v1/wallet")),
        "disabled Monid must not be probed"
    );

    // Serialized cache never contains tokens/full URLs/paths.
    let raw = std::fs::read_to_string(quota_cache_path(cache_dir)).unwrap();
    for forbidden in [
        "secret-tikhub-token",
        "secret-tavily-token",
        "secret-github-token",
        "https://",
        &std::net::Ipv4Addr::LOCALHOST.to_string(),
    ] {
        assert!(!raw.contains(forbidden), "leaked {forbidden} in cache: {raw}");
    }

    // Tavily TTL/cooldown >= 900s: repeated refresh inside window makes no new request.
    let before_tavily = captured
        .iter()
        .filter(|r| r.path == "/usage")
        .count();
    let _ = refresh_quotas_with_bases(&profile, &secrets, cache_dir, &bases, now + 899).await;
    let after_tavily = reqs
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path == "/usage")
        .count();
    assert_eq!(
        before_tavily, after_tavily,
        "Tavily must not be re-probed inside 900s cooldown"
    );
    let _ = refresh_quotas_with_bases(&profile, &secrets, cache_dir, &bases, now + 901).await;
    let after_tavily2 = reqs
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path == "/usage")
        .count();
    assert_eq!(after_tavily2, after_tavily + 1);

    // Redirect is never followed and auth is never forwarded to the redirect target.
    let (redir_base, redir_reqs, redir_handle) = spawn_stub(|cap| match cap.path.as_str() {
        "/api/v1/tikhub/user/get_user_info" => (
            302,
            vec![("Location".to_string(), "/rate_limit".to_string())],
            String::new(),
        ),
        "/rate_limit" => (
            200,
            vec![],
            serde_json::json!({"resources": {"core": {"remaining": 1, "limit": 1}}}).to_string(),
        ),
        _ => (404, vec![], "{}".to_string()),
    })
    .await;
    let redirect_bases = QuotaProbeBases::loopback_test_hooks(
        &redir_base,
        &redir_base,
        &redir_base,
        &redir_base,
    );
    let profile2 = ProfileConfig {
        disabled_sources: vec![
            "monid".into(),
            "tavily".into(),
            "github".into(),
            "exa".into(),
        ],
        ..Default::default()
    };
    let dir2 = tempfile::tempdir().unwrap();
    let out2 = refresh_quotas_with_bases(
        &profile2,
        &secrets,
        dir2.path(),
        &redirect_bases,
        now_unix(),
    )
    .await;
    assert_eq!(
        out2.errors.get("tikhub").map(String::as_str),
        Some("redirect_blocked")
    );
    let captured_redir = redir_reqs.lock().unwrap().clone();
    assert_eq!(captured_redir.len(), 1, "redirect target must never be requested");
    assert_eq!(captured_redir[0].path, "/api/v1/tikhub/user/get_user_info");
    redir_handle.abort();

    // Untrusted non-loopback official-host bypass is rejected before any request.
    let evil = QuotaProbeBases {
        monid: "https://evil.example".into(),
        tikhub: "http://api.tikhub.io".into(),
        tavily: "https://api.tavily.com.evil.example".into(),
        github: "https://api.github.com/path".into(),
        allow_loopback: false,
    };
    let dir3 = tempfile::tempdir().unwrap();
    let profile3 = ProfileConfig {
        disabled_sources: vec!["monid".into(), "tavily".into(), "github".into(), "exa".into()],
        ..Default::default()
    };
    // TikHub is enabled and key is present; untrusted HTTP base must be rejected.
    let out3 =
        refresh_quotas_with_bases(&profile3, &secrets, dir3.path(), &evil, now_unix()).await;
    assert_eq!(
        out3.errors.get("tikhub").map(String::as_str),
        Some("untrusted_endpoint_blocked")
    );
    assert!(load_quota_cache(dir3.path())
        .entries
        .get("tikhub")
        .and_then(|e| e.balance_usd)
        .is_none());

    handle.abort();
}

#[tokio::test]
async fn m3_monid_probe_syncs_balance_held_and_free_pool_counts() {
    let _guard = env_mutex().lock().await;
    let _secrets = clear_secret_env();
    let _monid = EnvGuard::set("MONID_API_KEY", "secret-monid-token");
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path();
    let ts = now_unix();
    std::fs::write(
        cache_dir.join("monid_quota.json"),
        serde_json::json!({"sft_calls": [ts, ts], "linkedin_calls": [ts]}).to_string(),
    )
    .unwrap();
    let (base, reqs, handle) = spawn_stub(|cap| {
        if cap.path == "/v1/wallet/balance" {
            (
                200,
                vec![],
                serde_json::json!({
                    "balance": {"value": 4.25, "currency": "USD"},
                    "held": {"value": 0.10, "currency": "USD"}
                })
                .to_string(),
            )
        } else {
            (404, vec![], "{}".to_string())
        }
    })
    .await;
    let profile = ProfileConfig {
        disabled_sources: vec!["tikhub".into(), "tavily".into(), "github".into(), "exa".into()],
        ..Default::default()
    };
    let secrets = SecretStore::with_profile(profile.clone());
    let bases = QuotaProbeBases::loopback_test_hooks(&base, &base, &base, &base);
    let outcome = refresh_quotas_with_bases(&profile, &secrets, cache_dir, &bases, ts).await;
    assert!(outcome.errors.is_empty(), "errors={:?}", outcome.errors);
    let cache = load_quota_cache(cache_dir);
    let monid = &cache.entries["monid"];
    assert_eq!(monid.balance_usd, Some(4.25));
    assert_eq!(monid.held_usd, Some(0.10));
    assert_eq!(monid.remaining, Some(38.0));
    assert_eq!(monid.limit, Some(40.0));
    let pool = monid.free_pool.as_ref().unwrap();
    assert_eq!(pool.sft_hourly_used, 2);
    assert_eq!(pool.sft_hourly_limit, 40);
    assert_eq!(pool.linkedin_daily_used, 1);
    assert_eq!(pool.linkedin_daily_limit, 4);
    let captured = reqs.lock().unwrap().clone();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].method, "GET");
    assert_eq!(captured[0].path, "/v1/wallet/balance");
    assert_eq!(
        captured[0].headers.get("authorization").map(String::as_str),
        Some("Bearer secret-monid-token")
    );
    handle.abort();
}

#[tokio::test]
async fn m3_isolated_profile_suppresses_personal_wallets_and_never_reads_personal_cache() {
    let _guard = env_mutex().lock().await;
    let _secrets = clear_secret_env();
    let _monid = EnvGuard::set("MONID_API_KEY", "secret-monid-token");
    let _tik = EnvGuard::set("TIKHUB_API_KEY", "secret-tikhub-token");
    let _tav = EnvGuard::set("TAVILY_API_KEY", "secret-tavily-token");
    let _gh = EnvGuard::set("GITHUB_TOKEN", "secret-github-token");
    let personal = tempfile::tempdir().unwrap();
    let isolated = tempfile::tempdir().unwrap();
    let personal_cache_dir = personal.path();

    // Personal cache has sensitive wallet data that must not leak into isolated profile status.
    let mut personal_cache = QuotaCache::default();
    personal_cache
        .entries
        .insert("monid".to_string(), sample_entry("monid", "official_api"));
    personal_cache
        .entries
        .insert("tikhub".to_string(), sample_entry("tikhub", "official_api"));
    personal_cache
        .entries
        .insert("tavily".to_string(), sample_entry("tavily", "official_api"));
    save_quota_cache(personal_cache_dir, &personal_cache).unwrap();

    let (base, reqs, handle) = spawn_stub(|cap| match cap.path.as_str() {
        "/rate_limit" => (
            200,
            vec![],
            serde_json::json!({"resources": {"core": {"remaining": 57, "limit": 60, "reset": 1_900_000_000}}}).to_string(),
        ),
        _ => (500, vec![], "{}".to_string()),
    })
    .await;

    let profile = ProfileConfig {
        disable_remote_fallback: true,
        cache_dir: Some(isolated.path().to_string_lossy().to_string()),
        ..Default::default()
    };
    assert!(profile.is_isolated());
    assert_eq!(
        wrr::profile::resolved_quota_cache_dir_for_profile(&profile),
        isolated.path()
    );
    let secrets = SecretStore::with_profile(profile.clone());
    let bases = QuotaProbeBases::loopback_test_hooks(&base, &base, &base, &base);
    let outcome = refresh_quotas_with_bases(&profile, &secrets, isolated.path(), &bases, now_unix()).await;
    assert!(outcome.errors.is_empty(), "errors={:?}", outcome.errors);
    let captured = reqs.lock().unwrap().clone();
    assert!(
        captured.iter().all(|r| r.path == "/rate_limit"),
        "isolated profile must not probe personal wallets: {captured:?}"
    );
    let gh = captured.iter().find(|r| r.path == "/rate_limit").unwrap();
    assert!(!gh.headers.contains_key("authorization"), "isolated GitHub must be anonymous");
    let iso_cache = load_quota_cache(isolated.path());
    for provider in ["monid", "tikhub", "tavily"] {
        let e = &iso_cache.entries[provider];
        assert_eq!(e.source_kind, SOURCE_ISOLATED_SUPPRESSED);
        assert!(e.balance_usd.is_none());
        assert!(e.free_credit_usd.is_none());
        assert!(e.free_pool.is_none());
    }

    // Status report for isolated profile points at isolated cache only and strips personal fields.
    let channels = ChannelsManager::builtin_only();
    let ch_state = channels.snapshot();
    let report = build_status_report(
        &ch_state,
        &isolated.path().join("state"),
        personal_cache_dir,
        &profile,
        &secrets,
        None,
        StatusView::Full,
    );
    let quotas = report.quotas.as_ref().unwrap();
    for provider in ["monid", "monid_sft", "tikhub", "tavily"] {
        let qb = &quotas[provider];
        assert!(qb.balance_usd.is_none(), "{provider} leaked balance");
        assert!(qb.free_credit_usd.is_none(), "{provider} leaked free credit");
        assert!(qb.held_usd.is_none());
        assert!(qb.free_pool.is_none());
        assert_eq!(qb.source_kind.as_deref(), Some(SOURCE_ISOLATED_SUPPRESSED));
    }
    let text = serde_json::to_string(&report).unwrap();
    for forbidden in ["4.5", "secret-monid-token", "secret-tikhub-token", "secret-tavily-token"] {
        assert!(!text.contains(forbidden), "isolated status leaked {forbidden}");
    }
    handle.abort();
}

#[tokio::test]
async fn m3_missing_tikhub_key_graceful_unconfigured_and_disabled_sources_no_network() {
    let _guard = env_mutex().lock().await;
    let _secrets = clear_secret_env();
    let dir = tempfile::tempdir().unwrap();
    let (base, reqs, handle) = spawn_stub(|_cap| (200, vec![], "{}".to_string())).await;
    let profile = ProfileConfig {
        disabled_sources: vec!["monid".into(), "github".into(), "exa".into()],
        ..Default::default()
    };
    let secrets = SecretStore::with_profile(profile.clone());
    let bases = QuotaProbeBases::loopback_test_hooks(&base, &base, &base, &base);
    let outcome = refresh_quotas_with_bases(&profile, &secrets, dir.path(), &bases, now_unix()).await;
    assert!(outcome.errors.is_empty(), "errors={:?}", outcome.errors);
    assert!(reqs.lock().unwrap().is_empty(), "no keys => zero requests");
    let cache = load_quota_cache(dir.path());
    assert_eq!(cache.entries["tikhub"].source_kind, "unconfigured");
    assert!(cache.entries["tikhub"].balance_usd.is_none());
    assert_eq!(cache.entries["tavily"].source_kind, "unconfigured");

    // disabled_sources blocks probes even when keys exist.
    let _tik = EnvGuard::set("TIKHUB_API_KEY", "fake-tikhub");
    let _tav = EnvGuard::set("TAVILY_API_KEY", "fake-tavily");
    let _monid = EnvGuard::set("MONID_API_KEY", "fake-monid");
    let _gh = EnvGuard::set("GITHUB_TOKEN", "fake-gh");
    let profile_all_disabled = ProfileConfig {
        disabled_sources: vec![
            "monid".into(),
            "tikhub".into(),
            "tavily".into(),
            "github".into(),
            "exa".into(),
        ],
        ..Default::default()
    };
    let dir2 = tempfile::tempdir().unwrap();
    let out2 = refresh_quotas_with_bases(
        &profile_all_disabled,
        &secrets,
        dir2.path(),
        &bases,
        now_unix(),
    )
    .await;
    assert!(reqs.lock().unwrap().is_empty(), "disabled_sources must block probes");
    assert!(out2.skipped.iter().any(|s| s.starts_with("tikhub:disabled")));
    handle.abort();
}

#[test]
fn m3_passive_capture_headers_body_and_dashboard_only_no_balance_fabrication() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path();

    let mut brave = reqwest::header::HeaderMap::new();
    brave.insert("x-ratelimit-remaining", "123".parse().unwrap());
    brave.insert("x-ratelimit-limit", "200".parse().unwrap());
    brave.insert("x-ratelimit-reset", "1900000000".parse().unwrap());
    capture_brave_headers_in(cache_dir, &brave);

    let mut openalex = reqwest::header::HeaderMap::new();
    openalex.insert("x-ratelimit-limit", "100000".parse().unwrap());
    openalex.insert("x-ratelimit-remaining", "99990".parse().unwrap());
    openalex.insert("x-ratelimit-credits-used", "10".parse().unwrap());
    openalex.insert("x-ratelimit-reset", "1900000000".parse().unwrap());
    capture_openalex_headers_in(cache_dir, &openalex);

    let mut composio = reqwest::header::HeaderMap::new();
    composio.insert("x-ratelimit-remaining", "42".parse().unwrap());
    composio.insert("x-ratelimit-window-size", "100".parse().unwrap());
    capture_composio_headers_in(cache_dir, &composio);

    capture_tavily_usage_credits_in(cache_dir, 7.0);

    let cache = load_quota_cache(cache_dir);
    let b = &cache.entries["brave"];
    assert_eq!(b.source_kind, "passive_headers");
    assert_eq!(b.remaining, Some(123.0));
    assert_eq!(b.limit, Some(200.0));
    assert!(b.reset_at.as_deref().unwrap().starts_with("2030-"));
    let oa = &cache.entries["openalex"];
    assert_eq!(oa.remaining, Some(99990.0));
    assert_eq!(oa.limit, Some(100000.0));
    assert_eq!(oa.credits_used, Some(10.0));
    let co = &cache.entries["composio"];
    assert_eq!(co.remaining, Some(42.0));
    assert_eq!(co.limit, Some(100.0));
    let tv = &cache.entries["tavily"];
    assert_eq!(tv.source_kind, "response_body");
    assert_eq!(tv.credits_used, Some(7.0));
    assert!(tv.remaining.is_none());
    assert!(tv.balance_usd.is_none());

    let exa = QuotaEntry {
        balance_usd: None,
        free_credit_usd: None,
        remaining: None,
        limit: None,
        ..sample_entry("exa", SOURCE_DASHBOARD_ONLY)
    };
    let mut cache2 = QuotaCache::default();
    cache2.entries.insert("exa".to_string(), exa);
    save_quota_cache(cache_dir, &cache2).unwrap();
    let loaded = load_quota_cache(cache_dir);
    assert_eq!(loaded.entries["exa"].source_kind, SOURCE_DASHBOARD_ONLY);
    assert!(loaded.entries["exa"].balance_usd.is_none());
}

fn ledger_events(dir: &Path) -> Vec<Value> {
    let path = dir.join(wrr::usage_ledger::USAGE_LEDGER_FILENAME);
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect()
}

async fn run_remote_case(
    sources: Vec<&str>,
    meta_entries: Vec<(&str, Value)>,
    total_attempts: u64,
    total_cost_usd: f64,
) -> (Vec<String>, u64, f64, BTreeMap<String, (u64, f64)>, Vec<Value>) {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let ledger = UsageLedger::new(state.clone());
    let budget = CostBudget::new(0.25, false, ledger).unwrap();
    let sources_vec: Vec<String> = sources.iter().map(|s| s.to_string()).collect();
    let metadata: BTreeMap<String, Value> = meta_entries
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    let (used, attempts, cost, per_source) = with_request_budget(budget, async {
        scope_request_source_metrics(async {
            let tracker = current_attempt_tracker().unwrap();
            tracker.set_current_hop(1);
            with_attempt_phase(AttemptPhase::Remote, async {
                record_remote_attempts_with_metadata(
                    &sources_vec,
                    &metadata,
                    total_attempts,
                    total_cost_usd,
                );
            })
            .await;
            let mut per = BTreeMap::new();
            for id in ["composio:reddit", "exa"] {
                per.insert(
                    id.to_string(),
                    (
                        tracker.attempts_for_provider(id),
                        tracker.cost_for_provider(id),
                    ),
                );
            }
            (
                tracker.sources_used(),
                tracker.attempts_for_hop(1),
                tracker.cost_for_hop(1),
                per,
            )
        })
        .await
    })
    .await;
    let events = ledger_events(&state);
    (used, attempts, cost, per_source, events)
}

#[tokio::test]
async fn m3_usage_ledger_free_source_positive_remote_cost_is_unattributed_and_order_invariant() {
    // (a) Free-only source with remote positive cost: 1 executed free row cost 0 plus one
    // independent non-executed unattributed remote-cost row; total conserved.
    let (used, attempts, cost, per, events) = run_remote_case(
        vec!["composio:reddit"],
        vec![(
            "composio:reddit",
            serde_json::json!({"attempts": 1, "estimated_cost_usd": 0.005}),
        )],
        1,
        0.005,
    )
    .await;
    assert_eq!(used, vec!["composio:reddit".to_string()]);
    assert_eq!(attempts, 1);
    assert_eq!(per["composio:reddit"].0, 1);
    assert_eq!(per["composio:reddit"].1, 0.0);
    assert!((cost - 0.005).abs() < 1e-12, "total must be conserved: {cost}");
    let executed: Vec<&Value> = events
        .iter()
        .filter(|e| e["executed"].as_bool() == Some(true))
        .collect();
    assert_eq!(executed.len(), 1);
    assert_eq!(executed[0]["provider_id"], "composio:reddit");
    assert_eq!(executed[0]["estimated_cost_usd"].as_f64(), Some(0.0));
    let unattr: Vec<&Value> = events
        .iter()
        .filter(|e| e["executed"].as_bool() == Some(false))
        .collect();
    assert_eq!(unattr.len(), 1);
    assert_ne!(unattr[0]["provider_id"], "composio:reddit");
    assert_eq!(unattr[0]["status"], "unattributed_remote_cost");
    assert!((unattr[0]["estimated_cost_usd"].as_f64().unwrap() - 0.005).abs() < 1e-12);
    let total: f64 = events
        .iter()
        .map(|e| e["estimated_cost_usd"].as_f64().unwrap_or(0.0))
        .sum();
    assert!((total - 0.005).abs() < 1e-12);

    // Mixed free (positive reported) + paid (unexplicit), forward/reverse order invariant.
    for sources in [
        vec!["composio:reddit", "exa"],
        vec!["exa", "composio:reddit"],
    ] {
        let (_used, attempts, cost, per, events) = run_remote_case(
            sources,
            vec![(
                "composio:reddit",
                serde_json::json!({"attempts": 1, "estimated_cost_usd": 0.005}),
            )],
            2,
            0.015,
        )
        .await;
        assert_eq!(attempts, 2);
        assert_eq!(per["composio:reddit"], (1, 0.0));
        assert!((per["exa"].1 - 0.010).abs() < 1e-12, "per={per:?}");
        assert!((cost - 0.015).abs() < 1e-12, "cost={cost}");
        let total: f64 = events
            .iter()
            .map(|e| e["estimated_cost_usd"].as_f64().unwrap_or(0.0))
            .sum();
        assert!((total - 0.015).abs() < 1e-12, "events={events:?}");
        assert!(events.iter().all(|e| {
            let p = e["provider_id"].as_str().unwrap_or("");
            p == "composio:reddit" || p == "exa" || p == "unattributed"
        }));
    }
}

#[tokio::test]
async fn m3_usage_ledger_evidence_without_attempts_keeps_one_execution_and_empty_stays_zero() {
    // (b) Evidenced source with omitted/0 attempts gets 1 execution/1 row.
    let (used, attempts, cost, per, events) =
        run_remote_case(vec!["composio:reddit"], vec![], 0, 0.0).await;
    assert_eq!(used, vec!["composio:reddit".to_string()]);
    assert_eq!(attempts, 1);
    assert_eq!(per["composio:reddit"].0, 1);
    assert_eq!(cost, 0.0);
    let executed: Vec<&Value> = events
        .iter()
        .filter(|e| e["executed"].as_bool() == Some(true))
        .collect();
    assert_eq!(executed.len(), 1);
    assert_eq!(executed[0]["provider_id"], "composio:reddit");

    let (_used, attempts, _cost, per, events) = run_remote_case(
        vec!["composio:reddit"],
        vec![("composio:reddit", serde_json::json!({"attempts": 0}))],
        0,
        0.0,
    )
    .await;
    assert_eq!(attempts, 1);
    assert_eq!(per["composio:reddit"].0, 1);
    assert_eq!(
        events
            .iter()
            .filter(|e| e["executed"].as_bool() == Some(true))
            .count(),
        1
    );

    // Explicit non-zero attempts are never overwritten.
    let (_used, attempts, _cost, per, _events) = run_remote_case(
        vec!["composio:reddit", "exa"],
        vec![
            ("composio:reddit", serde_json::json!({"attempts": 1})),
            ("exa", serde_json::json!({"attempts": 3})),
        ],
        1,
        0.0,
    )
    .await;
    assert_eq!(attempts, 4);
    assert_eq!(per["composio:reddit"].0, 1);
    assert_eq!(per["exa"].0, 3);

    // True empty response remains 0 attempts / 0 rows.
    let (used, attempts, cost, _per, events) =
        run_remote_case(vec![], vec![], 0, 0.0).await;
    assert!(used.is_empty());
    assert_eq!(attempts, 0);
    assert_eq!(cost, 0.0);
    assert!(events.is_empty());
}

// ---------------------------------------------------------------------------
// R2 first-review blocker regressions (cross-platform, real entry points)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r2_isolated_monid_probe_zero_wallet_and_personal_reuses_cooldown() {
    let _guard = env_mutex().lock().await;
    let _secrets = clear_secret_env();
    let _monid = EnvGuard::set("MONID_API_KEY", "fixture-monid");
    let dir = tempfile::tempdir().unwrap();
    let (base, reqs, handle) = spawn_stub(|cap| {
        if cap.path == "/v1/wallet/balance" {
            (
                200,
                vec![],
                serde_json::json!({
                    "balance": {"value": 4.25, "currency": "USD"},
                    "held": {"value": 0.10, "currency": "USD"}
                })
                .to_string(),
            )
        } else {
            (200, vec![], serde_json::json!({"results": []}).to_string())
        }
    })
    .await;

    // Isolated profile: direct Monid doctor probe entry must issue zero wallet requests and
    // must not print the personal wallet balance in any channel detail.
    let iso_cache = dir.path().join("iso-cache");
    let p_iso = ProfileConfig {
        disable_remote_fallback: true,
        disabled_sources: vec!["github".into(), "tikhub".into(), "tavily".into()],
        cache_dir: Some(iso_cache.display().to_string()),
        ..Default::default()
    };
    assert!(p_iso.is_isolated());
    let s_iso = SecretStore::with_profile(p_iso.clone());
    let c_iso = wrr::sources::monid::MonidClient::with_config(
        s_iso,
        base.clone(),
        iso_cache.clone(),
    );
    let rows = c_iso.probe_doctor_channels(true).await;
    let wallet = reqs
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path == "/v1/wallet/balance")
        .count();
    assert_eq!(wallet, 0, "isolated Monid probe must make zero wallet requests");
    assert!(
        rows.iter().all(|r| !r.detail.contains("4.2500") && !r.detail.contains("balance=$")),
        "isolated Monid probe leaked balance details: {rows:?}"
    );

    // Personal profile: a fresh quota-ledger result (just refreshed) is reused by the live
    // doctor probe; no duplicate wallet balance request is made.
    let personal_cache = dir.path().join("personal-cache");
    std::fs::create_dir_all(&personal_cache).unwrap();
    let now = now_unix();
    let mut cache = QuotaCache::default();
    let mut entry = sample_entry("monid", "official_api");
    entry.balance_usd = Some(4.25);
    entry.held_usd = Some(0.10);
    entry.remaining = Some(38.0);
    entry.limit = Some(40.0);
    entry.fetched_at = chrono::DateTime::<chrono::Utc>::from_timestamp(now as i64, 0)
        .unwrap()
        .to_rfc3339();
    entry.fetched_at_unix = now;
    entry.ttl_seconds = 300;
    entry.cooldown_seconds = 60;
    entry.last_attempt_at_unix = Some(now);
    entry.error_code = None;
    cache.entries.insert("monid".to_string(), entry);
    save_quota_cache(&personal_cache, &cache).unwrap();
    let p_personal = ProfileConfig {
        disabled_sources: vec!["github".into(), "tikhub".into(), "tavily".into()],
        cache_dir: Some(personal_cache.display().to_string()),
        ..Default::default()
    };
    assert!(!p_personal.is_isolated());
    let s_personal = SecretStore::with_profile(p_personal.clone());
    let c_personal = wrr::sources::monid::MonidClient::with_config(
        s_personal,
        base.clone(),
        personal_cache.clone(),
    );
    reqs.lock().unwrap().clear();
    let rows_personal = c_personal.probe_doctor_channels(true).await;
    let wallet_personal = reqs
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path == "/v1/wallet/balance")
        .count();
    assert_eq!(
        wallet_personal, 0,
        "personal live doctor must reuse fresh/cooldown ledger result instead of re-probing"
    );
    assert!(
        rows_personal.iter().any(|r| r.detail.contains("4.2500")),
        "cached balance should be surfaced from the ledger: {rows_personal:?}"
    );
    handle.abort();
}

#[tokio::test]
async fn r2_github_doctor_reuses_refresh_cache_and_stays_anonymous() {
    let _guard = env_mutex().lock().await;
    let _secrets = clear_secret_env();
    let _gh = EnvGuard::set("GITHUB_TOKEN", "fixture-github-token");
    let dir = tempfile::tempdir().unwrap();
    let now = now_unix();
    let mut cache = QuotaCache::default();
    let mut entry = sample_entry("github", "official_api_anonymous");
    entry.remaining = Some(57.0);
    entry.limit = Some(60.0);
    entry.fetched_at = chrono::DateTime::<chrono::Utc>::from_timestamp(now as i64, 0)
        .unwrap()
        .to_rfc3339();
    entry.fetched_at_unix = now;
    entry.ttl_seconds = 300;
    entry.cooldown_seconds = 60;
    entry.last_attempt_at_unix = Some(now);
    cache.entries.insert("github".to_string(), entry);
    save_quota_cache(dir.path(), &cache).unwrap();

    let (base, reqs, handle) = spawn_stub(|cap| {
        if cap.path == "/rate_limit" {
            (
                200,
                vec![],
                serde_json::json!({"resources": {"core": {"remaining": 55, "limit": 60, "reset": 1_900_000_000}}})
                    .to_string(),
            )
        } else {
            (404, vec![], "{}".to_string())
        }
    })
    .await;
    let profile = ProfileConfig {
        disable_remote_fallback: true,
        cache_dir: Some(dir.path().display().to_string()),
        ..Default::default()
    };
    assert!(profile.is_isolated());
    let secrets = SecretStore::with_profile(profile.clone());
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let health = wrr::doctor::probe_github_with_profile(
        true,
        &secrets,
        &client,
        &base,
        None,
        &profile,
    )
    .await;
    assert_eq!(health.status, wrr::types::HealthStatus::Ok);
    assert_eq!(
        reqs.lock().unwrap().len(),
        0,
        "doctor must reuse fresh quota probe instead of issuing a second /rate_limit request"
    );
    assert!(health.detail.contains("core_remaining=57/60"), "detail={}", health.detail);

    // Without cache, isolated live doctor probe is anonymous and carries no Authorization.
    let dir2 = tempfile::tempdir().unwrap();
    let profile2 = ProfileConfig {
        disable_remote_fallback: true,
        cache_dir: Some(dir2.path().display().to_string()),
        ..Default::default()
    };
    let secrets2 = SecretStore::with_profile(profile2.clone());
    reqs.lock().unwrap().clear();
    let health2 = wrr::doctor::probe_github_with_profile(
        true,
        &secrets2,
        &client,
        &base,
        None,
        &profile2,
    )
    .await;
    assert_eq!(health2.status, wrr::types::HealthStatus::Ok);
    let captured = reqs.lock().unwrap().clone();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].path, "/rate_limit");
    assert!(!captured[0].headers.contains_key("authorization"));
    handle.abort();
}

#[tokio::test]
async fn r2_concurrent_refresh_single_probe_keeps_failure_cooldown_and_closes_on_write_error() {
    let _guard = env_mutex().lock().await;
    let _secrets = clear_secret_env();
    let _tav = EnvGuard::set("TAVILY_API_KEY", "fixture-tavily");
    let dir = tempfile::tempdir().unwrap();
    let profile = ProfileConfig {
        disabled_sources: vec!["github".into(), "monid".into(), "tikhub".into()],
        ..Default::default()
    };
    let secrets = SecretStore::with_profile(profile.clone());
    let (url, requests, _server) = spawn_stub(|_| (429, vec![], "{}".into())).await;
    let bases = QuotaProbeBases::loopback_test_hooks(&url, &url, &url, &url);
    let now = now_unix();
    let mut tasks = vec![];
    for _ in 0..11 {
        let (p, s, b, path) = (profile.clone(), secrets.clone(), bases.clone(), dir.path().to_owned());
        tasks.push(tokio::spawn(async move {
            refresh_quotas_with_bases(&p, &s, &path, &b, now).await
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let usage_count = || {
        requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.path == "/usage")
            .count()
    };
    assert_eq!(
        usage_count(),
        1,
        "11 concurrent refreshes sharing an empty dir must make exactly one /usage probe"
    );
    let cache = load_quota_cache(dir.path());
    let tavily = &cache.entries["tavily"];
    assert_eq!(tavily.error_code.as_deref(), Some("rate_limited"));
    assert!(wrr::quota_ledger::entry_is_stale(tavily, now));
    // Failure also consumes the cooldown window.
    let _ = refresh_quotas_with_bases(&profile, &secrets, dir.path(), &bases, now + 1).await;
    assert_eq!(usage_count(), 1, "429 cooldown must persist across processes");

    // Persistence failure closes the probe: an un-writable cache location must send zero requests.
    let bad_cache = dir.path().join("bad-cache-is-a-file");
    std::fs::write(&bad_cache, b"not a directory").unwrap();
    requests.lock().unwrap().clear();
    let outcome = refresh_quotas_with_bases(&profile, &secrets, &bad_cache, &bases, now).await;
    assert_eq!(
        usage_count(),
        0,
        "failed cache persistence must block the upstream request"
    );
    assert_eq!(
        outcome.errors.get("tavily").map(String::as_str),
        Some("cache_persistence_failed")
    );
}

#[tokio::test]
async fn r2_probe_error_preserves_success_time_and_passive_rules() {
    let _guard = env_mutex().lock().await;
    let _secrets = clear_secret_env();
    let _tav = EnvGuard::set("TAVILY_API_KEY", "fixture-tavily");
    let dir = tempfile::tempdir().unwrap();
    let profile = ProfileConfig {
        disabled_sources: vec!["github".into(), "monid".into(), "tikhub".into()],
        ..Default::default()
    };
    let secrets = SecretStore::with_profile(profile.clone());
    let now = now_unix();
    let first_success = now.saturating_sub(1000);
    for (t, status) in [(first_success, 200), (now, 429), (now + 1, 429)] {
        let (u, req, _server) =
            spawn_stub(move |_| (status, vec![], "{\"remaining\":97}".into())).await;
        let bases = QuotaProbeBases::loopback_test_hooks(&u, &u, &u, &u);
        refresh_quotas_with_bases(&profile, &secrets, dir.path(), &bases, t).await;
        let count = req.lock().unwrap().len();
        if t == now + 1 {
            assert_eq!(count, 0, "retry at next second must stay inside failure cooldown");
        }
    }
    let cache = load_quota_cache(dir.path());
    let entry = &cache.entries["tavily"];
    assert_eq!(entry.remaining, Some(97.0));
    assert_eq!(
        entry.fetched_at_unix, first_success,
        "error attempts must not rewrite the last success timestamp"
    );
    assert_eq!(entry.error_code.as_deref(), Some("rate_limited"));
    assert!(wrr::quota_ledger::entry_is_stale(entry, now));
    let channels = ChannelsManager::builtin_only().snapshot();
    let report = build_status_report(
        &channels,
        dir.path(),
        dir.path(),
        &profile,
        &secrets,
        None,
        StatusView::Full,
    );
    let qb = &report.quotas.as_ref().unwrap()["tavily"];
    assert!(qb.stale, "status must flag stale after a failed re-probe");
    let fetched = qb.fetched_at.as_deref().unwrap();
    let ts = chrono::DateTime::parse_from_rfc3339(fetched)
        .unwrap()
        .timestamp() as u64;
    assert_eq!(ts, first_success, "status fetched_at must keep last success time");

    // Passive capture with no valid rate-limit headers must not touch timestamps.
    let passive_dir = tempfile::tempdir().unwrap();
    let mut old = QuotaCache::default();
    let mut brave = sample_entry("brave", "passive_headers");
    brave.fetched_at = chrono::DateTime::<chrono::Utc>::from_timestamp((now - 500) as i64, 0)
        .unwrap()
        .to_rfc3339();
    brave.fetched_at_unix = now - 500;
    old.entries.insert("brave".to_string(), brave.clone());
    save_quota_cache(passive_dir.path(), &old).unwrap();
    let mut empty_headers = reqwest::header::HeaderMap::new();
    empty_headers.insert("content-type", "application/json".parse().unwrap());
    capture_brave_headers_in(passive_dir.path(), &empty_headers);
    assert_eq!(load_quota_cache(passive_dir.path()).entries["brave"], brave);

    // Brave comma-separated multi-window headers are parsed conservatively (first window)
    // rather than dropped.
    let window_dir = tempfile::tempdir().unwrap();
    let mut multi = reqwest::header::HeaderMap::new();
    multi.insert("x-ratelimit-remaining", "1, 998".parse().unwrap());
    multi.insert("x-ratelimit-limit", "2, 1000".parse().unwrap());
    multi.insert("x-ratelimit-reset", "1, 300".parse().unwrap());
    capture_brave_headers_in(window_dir.path(), &multi);
    let b = &load_quota_cache(window_dir.path()).entries["brave"];
    assert_eq!(b.remaining, Some(1.0));
    assert_eq!(b.limit, Some(2.0));
    assert!(b.reset_at.is_some());

    // Passive Tavily credits update credits_used only and must not refresh an active balance
    // entry's success timestamp.
    let tav_dir = tempfile::tempdir().unwrap();
    let mut tx = QuotaCache::default();
    let mut active = sample_entry("tavily", "official_api");
    let old_ts = now - 5000;
    active.fetched_at = chrono::DateTime::<chrono::Utc>::from_timestamp(old_ts as i64, 0)
        .unwrap()
        .to_rfc3339();
    active.fetched_at_unix = old_ts;
    active.balance_usd = Some(4.5);
    active.remaining = Some(97.0);
    active.credits_used = None;
    tx.entries.insert("tavily".to_string(), active.clone());
    save_quota_cache(tav_dir.path(), &tx).unwrap();
    capture_tavily_usage_credits_in(tav_dir.path(), 7.0);
    let after = &load_quota_cache(tav_dir.path()).entries["tavily"];
    assert_eq!(after.fetched_at_unix, old_ts);
    assert_eq!(after.fetched_at, active.fetched_at);
    assert_eq!(after.balance_usd, Some(4.5));
    assert_eq!(after.remaining, Some(97.0));
    assert_eq!(after.credits_used, Some(7.0));
    assert_eq!(after.source_kind, "official_api");
}

#[tokio::test]
async fn r2_isolated_profiles_without_dirs_do_not_share_quota_cache() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let bin = env!("CARGO_BIN_EXE_wrr");
    let run = |name: &str, refresh: bool| -> Value {
        let profile = dir.path().join(format!("{name}.json"));
        if !profile.exists() {
            std::fs::write(
                &profile,
                serde_json::json!({
                    "disable_remote_fallback": true,
                    "disabled_sources": ["github", "monid", "tikhub", "tavily", "exa"],
                    "tenant_taint": [name]
                })
                .to_string(),
            )
            .unwrap();
        }
        let mut cmd = Command::new(bin);
        cmd.args([
            "--profile",
            profile.to_str().unwrap(),
            "status",
            "--json",
            "--view",
            "full",
        ]);
        if refresh {
            cmd.arg("--refresh-quotas");
        }
        cmd.current_dir(&home)
            .env_clear()
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("LOCALAPPDATA", home.join("localappdata"))
            .env("TMPDIR", dir.path())
            .env("TEMP", dir.path())
            .env("TMP", dir.path())
            .env(
                "PATH",
                std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()),
            );
        if let Some(sysroot) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", sysroot);
        }
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "status failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let kind = |v: &Value| -> Option<String> {
        v["quotas"]
            .get("monid")
            .and_then(|m| m.get("source_kind"))
            .and_then(|s| s.as_str())
            .map(str::to_string)
    };
    let b_first = kind(&run("b", false));
    let a_refreshed = kind(&run("a", true));
    let b_last = kind(&run("b", false));
    assert_eq!(
        a_refreshed.as_deref(),
        Some("isolated_suppressed"),
        "isolated refresh should record suppression only in its own cache"
    );
    assert_eq!(
        b_first, b_last,
        "profile A refresh must not change profile B's default status (first={b_first:?}, last={b_last:?})"
    );
}

#[tokio::test]
async fn r2_remote_cost_explicit_details_floor_includes_free_source() {
    let mut sums = vec![];
    for (a, b) in [("composio:reddit", "exa"), ("exa", "composio:reddit")] {
        let (_used, attempts, cost, per, events) = run_remote_case(
            vec![a, b],
            vec![
                (
                    "composio:reddit",
                    serde_json::json!({"attempts":1,"estimated_cost_usd":0.005}),
                ),
                (
                    "exa",
                    serde_json::json!({"attempts":1,"estimated_cost_usd":0.01}),
                ),
            ],
            2,
            0.0,
        )
        .await;
        assert_eq!(attempts, 2);
        assert_eq!(per["composio:reddit"].0, 1);
        assert_eq!(per["composio:reddit"].1, 0.0);
        assert!((per["exa"].1 - 0.010).abs() < 1e-12, "per={per:?}");
        let sum: f64 = events
            .iter()
            .map(|r| r["estimated_cost_usd"].as_f64().unwrap_or_default())
            .sum();
        assert!((cost - 0.015).abs() < 1e-12, "cost={cost} events={events:?}");
        assert!((sum - 0.015).abs() < 1e-12, "sum={sum} events={events:?}");
        let executed_free = events
            .iter()
            .filter(|e| e["provider_id"] == "composio:reddit" && e["executed"].as_bool() == Some(true))
            .collect::<Vec<_>>();
        assert_eq!(executed_free.len(), 1);
        assert_eq!(executed_free[0]["estimated_cost_usd"].as_f64(), Some(0.0));
        let unattr = events
            .iter()
            .filter(|e| e["executed"].as_bool() == Some(false))
            .collect::<Vec<_>>();
        assert_eq!(unattr.len(), 1);
        assert_eq!(unattr[0]["status"], "unattributed_remote_cost");
        assert!((unattr[0]["estimated_cost_usd"].as_f64().unwrap() - 0.005).abs() < 1e-12);
        sums.push(sum);
    }
    assert!(sums.iter().all(|x| (x - 0.015).abs() < 1e-12));
}

#[tokio::test]
async fn r2_tavily_attempt_time_monotonic_same_second_and_reverse_arrivals() {
    let _guard = env_mutex().lock().await;
    let _secrets = clear_secret_env();
    let _tav = EnvGuard::set("TAVILY_API_KEY", "fixture-tavily");
    let profile = ProfileConfig {
        disabled_sources: vec!["github".into(), "monid".into(), "tikhub".into()],
        ..Default::default()
    };
    let secrets = SecretStore::with_profile(profile.clone());
    let now = now_unix();

    // Same-second concurrent 429 refreshes: exactly one /usage probe and one attempt timestamp.
    let dir_same = tempfile::tempdir().unwrap();
    let (url_same, reqs_same, _server_same) = spawn_stub(|_| (429, vec![], "{}".into())).await;
    let bases_same = QuotaProbeBases::loopback_test_hooks(&url_same, &url_same, &url_same, &url_same);
    let mut tasks = vec![];
    for _ in 0..11 {
        let (p, s, b, path) = (
            profile.clone(),
            secrets.clone(),
            bases_same.clone(),
            dir_same.path().to_owned(),
        );
        tasks.push(tokio::spawn(async move {
            refresh_quotas_with_bases(&p, &s, &path, &b, now).await
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let same_usage = reqs_same
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path == "/usage")
        .count();
    assert_eq!(
        same_usage, 1,
        "11 same-second concurrent refreshes must issue exactly one /usage probe"
    );
    let same_cache = load_quota_cache(dir_same.path());
    assert_eq!(
        same_cache.entries["tavily"].last_attempt_at_unix,
        Some(now),
        "same-second attempts must persist one stable attempt timestamp"
    );

    // Out-of-order arrivals: later-initiated tasks arrive first with newer timestamps; older
    // timestamps arriving later must stay conservatively cooling and never regress last_attempt.
    let dir_rev = tempfile::tempdir().unwrap();
    let (url_rev, reqs_rev, _server_rev) = spawn_stub(|_| (429, vec![], "{}".into())).await;
    let bases_rev = QuotaProbeBases::loopback_test_hooks(&url_rev, &url_rev, &url_rev, &url_rev);
    let newest = now + 20;
    for delay in 0..11 {
        let ts = newest - delay;
        let out = refresh_quotas_with_bases(&profile, &secrets, dir_rev.path(), &bases_rev, ts).await;
        if delay == 0 {
            assert_eq!(out.errors.get("tavily").map(String::as_str), Some("rate_limited"));
        } else {
            assert!(
                !out.errors.contains_key("tavily"),
                "older timestamps must be cooled/skipped, not recorded as fresh errors: {out:?}"
            );
        }
    }
    let rev_usage = reqs_rev
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path == "/usage")
        .count();
    assert_eq!(
        rev_usage, 1,
        "11 reverse-order timestamps (429) must issue exactly one /usage probe"
    );
    let rev_cache = load_quota_cache(dir_rev.path());
    let tavily = &rev_cache.entries["tavily"];
    assert_eq!(
        tavily.last_attempt_at_unix,
        Some(newest),
        "late older arrivals must never write last_attempt backwards"
    );
    assert_eq!(tavily.error_code.as_deref(), Some("rate_limited"));
    assert!(wrr::quota_ledger::entry_is_stale(tavily, newest + 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_interleaved_older_refresh_cools_without_regressing_attempt_time() {
    let _guard = env_mutex().lock().await;
    let _secrets = clear_secret_env();
    let _tav = EnvGuard::set("TAVILY_API_KEY", "fixture-tavily");
    let dir = tempfile::tempdir().unwrap();
    let profile = ProfileConfig {
        disabled_sources: vec!["github".into(), "monid".into(), "tikhub".into()],
        ..Default::default()
    };
    let secrets = SecretStore::with_profile(profile.clone());
    let (url, requests, _server) = spawn_stub(|_| (429, vec![], "{}".into())).await;
    let bases = QuotaProbeBases::loopback_test_hooks(&url, &url, &url, &url);
    let now = now_unix();
    let older = now.saturating_sub(5);
    let newer = now;

    let gate = Arc::new(tokio::sync::Notify::new());
    let older_gate = gate.clone();
    let (p1, s1, b1, path1) = (
        profile.clone(),
        secrets.clone(),
        bases.clone(),
        dir.path().to_owned(),
    );
    let older_task = tokio::spawn(async move {
        older_gate.notified().await;
        refresh_quotas_with_bases(&p1, &s1, &path1, &b1, older).await
    });
    // Let the earlier-initiated task reach the wait gate before the later task claims the slot.
    tokio::task::yield_now().await;
    refresh_quotas_with_bases(&profile, &secrets, dir.path(), &bases, newer).await;
    gate.notify_one();
    older_task.await.unwrap();

    let usage = requests
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path == "/usage")
        .count();
    assert_eq!(
        usage, 1,
        "an older task arriving after a newer 429 must not issue a second /usage probe"
    );
    let cache = load_quota_cache(dir.path());
    let tavily = &cache.entries["tavily"];
    assert_eq!(tavily.last_attempt_at_unix, Some(newer));
    assert_eq!(tavily.error_code.as_deref(), Some("rate_limited"));
}

#[tokio::test]
async fn r2_doctor_cache_persistence_failure_blocks_monid_probe_and_normal_cache_reuses() {
    let _guard = env_mutex().lock().await;
    let _secrets = clear_secret_env();
    let _monid = EnvGuard::set("MONID_API_KEY", "fixture-monid");
    let (base, reqs, handle) = spawn_stub(|cap| {
        if cap.path == "/v1/wallet/balance" {
            (
                200,
                vec![],
                serde_json::json!({
                    "balance": {"value": 4.25, "currency": "USD"},
                    "held": {"value": 0.10, "currency": "USD"}
                })
                .to_string(),
            )
        } else {
            (200, vec![], serde_json::json!({"results": []}).to_string())
        }
    })
    .await;
    let bases = QuotaProbeBases::loopback_test_hooks(&base, &base, &base, &base);

    // Case 1: personal cache directory is occupied by a regular file. The refresh reports
    // cache_persistence_failed without issuing any request, and the doctor Monid live branch
    // must not discard that failure to fall back to a direct wallet balance call.
    let bad_parent = tempfile::tempdir().unwrap();
    let bad_cache = bad_parent.path().join("plain-file-cache");
    std::fs::write(&bad_cache, b"not a directory").unwrap();
    let p_bad = ProfileConfig {
        cache_dir: Some(bad_cache.display().to_string()),
        disabled_sources: vec!["github".into(), "tavily".into(), "tikhub".into()],
        ..Default::default()
    };
    assert!(!p_bad.is_isolated());
    let s_bad = SecretStore::with_profile(p_bad.clone());
    let out_bad = refresh_quotas_with_bases(&p_bad, &s_bad, &bad_cache, &bases, now_unix()).await;
    assert_eq!(
        out_bad.errors.get("monid").map(String::as_str),
        Some("cache_persistence_failed")
    );
    assert!(
        reqs.lock().unwrap().is_empty(),
        "failed cache persistence must close the probe before any request"
    );
    let c_bad = wrr::sources::monid::MonidClient::with_config(
        s_bad,
        base.clone(),
        bad_cache.clone(),
    );
    let rows_bad = c_bad.probe_doctor_channels(true).await;
    let wallet_bad = reqs
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path == "/v1/wallet/balance")
        .count();
    assert_eq!(
        wallet_bad, 0,
        "doctor live probe must not fall back to Monid wallet without a cooldown slot"
    );
    assert!(
        rows_bad.iter().all(|r| !r.detail.contains("4.2500")),
        "failed probe must not fabricate or leak a balance: {rows_bad:?}"
    );
    assert!(
        rows_bad.iter().any(|r| r.detail.contains("cache_persistence_failed")),
        "refresh failure must be carried through doctor rows: {rows_bad:?}"
    );

    // Case 2: normal writable personal cache directory. The refresh probes once and the doctor
    // branch reuses the persisted result without a second wallet request.
    let good_cache = tempfile::tempdir().unwrap();
    let p_good = ProfileConfig {
        cache_dir: Some(good_cache.path().display().to_string()),
        disabled_sources: vec!["github".into(), "tavily".into(), "tikhub".into()],
        ..Default::default()
    };
    assert!(!p_good.is_isolated());
    let s_good = SecretStore::with_profile(p_good.clone());
    reqs.lock().unwrap().clear();
    let out_good =
        refresh_quotas_with_bases(&p_good, &s_good, good_cache.path(), &bases, now_unix()).await;
    assert!(
        out_good.errors.is_empty(),
        "normal writable cache must refresh cleanly: {:?}",
        out_good.errors
    );
    let wallet_after_refresh = reqs
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path == "/v1/wallet/balance")
        .count();
    assert_eq!(wallet_after_refresh, 1);
    let c_good = wrr::sources::monid::MonidClient::with_config(
        s_good,
        base.clone(),
        good_cache.path().to_owned(),
    );
    let rows_good = c_good.probe_doctor_channels(true).await;
    let wallet_total = reqs
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path == "/v1/wallet/balance")
        .count();
    assert_eq!(
        wallet_total, 1,
        "doctor must reuse the fresh ledger result for a normal cache directory"
    );
    assert!(
        rows_good.iter().any(|r| r.detail.contains("4.2500")),
        "cached balance should surface for a normal cache directory: {rows_good:?}"
    );

    // Case 3: normal writable cache directory with a direct live doctor probe (no refresh first)
    // still acquires its cooldown slot and performs exactly one wallet request.
    let direct_cache = tempfile::tempdir().unwrap();
    let p_direct = ProfileConfig {
        cache_dir: Some(direct_cache.path().display().to_string()),
        disabled_sources: vec!["github".into(), "tavily".into(), "tikhub".into()],
        ..Default::default()
    };
    assert!(!p_direct.is_isolated());
    let s_direct = SecretStore::with_profile(p_direct);
    reqs.lock().unwrap().clear();
    let c_direct = wrr::sources::monid::MonidClient::with_config(
        s_direct,
        base.clone(),
        direct_cache.path().to_owned(),
    );
    let rows_direct = c_direct.probe_doctor_channels(true).await;
    let wallet_direct = reqs
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path == "/v1/wallet/balance")
        .count();
    assert_eq!(
        wallet_direct, 1,
        "a normal writable cache directory should permit one live wallet probe"
    );
    assert!(
        rows_direct.iter().any(|r| r.detail.contains("4.2500")),
        "live balance should surface for a normal cache directory: {rows_direct:?}"
    );
    handle.abort();
}
