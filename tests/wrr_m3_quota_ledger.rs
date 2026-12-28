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
