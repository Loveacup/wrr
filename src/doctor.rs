use crate::decision::google_decision::{
    build_decisions_request, GoogleNoulQuestion, GOOGLE_DECISIONS_ENDPOINT,
};
use crate::profile::{
    is_source_disabled_in, is_source_family_disabled_in, resolve_binary, resolve_orca_binary,
    resolved_deepseek_anthropic_url, resolved_grok_allow_opencli_fallback,
    resolved_grok_prefer_opencli, resolved_grok_relay_model, resolved_grok_relay_urls,
    resolved_local_judge_model, resolved_local_judge_url, resolved_magpie_url,
    resolved_mcporter_catalog_path, resolved_obsidian_collections,
    resolved_obsidian_isolation_enabled, resolved_obsidian_vault_roots,
};
use crate::remote::{RemoteHubClient, RemoteHubProbeError};
use crate::secrets::{sanitize_child_env, SecretStore};
use crate::session::{atomic_write_bytes, cache_root};
use crate::sources::bilibili_public::DEFAULT_BILIBILI_API_BASE;
use crate::sources::composio::ComposioClient;
use crate::sources::exa::DEFAULT_EXA_API_BASE;
use crate::sources::github::{DEFAULT_GITHUB_API_BASE, GITHUB_USER_AGENT};
use crate::sources::model_search::{
    parse_opencli_grok_status, DEEPSEEK_SEARCH_MODEL, DEFAULT_XAI_RESPONSES_URL,
    GEMINI_GROUNDING_MODEL, GPT_WEB_SEARCH_MODEL, XAI_GROK_MODEL,
};
use crate::sources::monid::MonidClient;
use crate::sources::optional_local::HindsightAdapter;
use crate::sources::web_apis::{
    DEFAULT_BOCHA_API_BASE, DEFAULT_BRAVE_API_BASE, DEFAULT_TAVILY_API_BASE,
};
use crate::sources::x_public::FXEMBED_BASE_URL;
use crate::types::{now_rfc3339, ChannelHealth, DoctorReport, HealthStatus};
use anyhow::Result;
use serde_json::Value;
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Instant;
use tokio::process::Command;


/// Official trusted HTTPS host allowlist for live doctor probes. Configuration/env-injected
/// custom endpoints must never receive HTTP requests or credentials.
fn trusted_official_probe_url(raw: &str) -> bool {
    let Ok(u) = url::Url::parse(raw.trim()) else { return false; };
    if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() {
        return false;
    }
    if u.port().is_some_and(|p| p != 443) {
        return false;
    }
    let Some(host) = u.host_str() else { return false; };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        host.as_str(),
        "api.exa.ai"
            | "api.tavily.com"
            | "api.search.brave.com"
            | "api.bochaai.com"
            | "api.github.com"
            | "api.deepseek.com"
            | "api.x.ai"
            | "generativelanguage.googleapis.com"
            | "api.oaipro.com"
            | "api.openalex.org"
            | "export.arxiv.org"
            | "api.linear.app"
            | "crates.io"
            | "pypi.org"
            | "registry.npmjs.org"
            | "api.monid.ai"
            | "backend.composio.dev"
            | "api.fxtwitter.com"
            | "api.bilibili.com"
            | "mcp.deepwiki.com"
            | "mcp.grep.app"
            | "api.deps.dev"
            | "api.osv.dev"
    )
}

/// Per-provider official HTTPS origin binding. Production probes must match the provider's own
/// official host; only explicit test hook entry points may additionally target loopback stubs.
fn trusted_provider_probe_url(raw: &str, allowed_hosts: &[&str], allow_loopback: bool) -> bool {
    if allow_loopback && crate::sources::endpoint_guard::is_loopback_url(raw) {
        return true;
    }
    let Ok(u) = url::Url::parse(raw.trim()) else { return false; };
    if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() {
        return false;
    }
    if u.port().is_some_and(|p| p != 443) {
        return false;
    }
    let Some(host) = u.host_str() else { return false; };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    allowed_hosts.iter().any(|h| host == *h)
}

fn no_redirect_probe_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(12))
        .user_agent(GITHUB_USER_AGENT)
        .build()
        .unwrap_or_default()
}

fn untrusted_probe_health(id: &str, category: &str) -> ChannelHealth {
    ChannelHealth {
        id: id.to_string(),
        category: category.to_string(),
        status: HealthStatus::Degraded,
        latency_ms: Some(0),
        endpoint: Some("[untrusted-endpoint-blocked]".to_string()),
        models: vec![],
        detail: "untrusted_endpoint_blocked: doctor only probes whitelisted official HTTPS hosts (custom config/env endpoints are never contacted and receive no credentials)".to_string(),
    }
}

fn monid_doctor_probe_live(live: bool, effective_isolation: bool, disabled: &[String]) -> bool {
    live && !effective_isolation && !is_source_family_disabled_in(disabled, "monid")
}

fn disabled_channel(id: &str, category: &str) -> ChannelHealth {
    ChannelHealth {
        id: id.to_string(),
        category: category.to_string(),
        status: HealthStatus::Disabled,
        latency_ms: None,
        endpoint: None,
        models: vec![],
        detail: "disabled by profile disabled_sources (hard-blocked; not probed)".to_string(),
    }
}

/// Runs `probe` only when `id` is not in `disabled_sources`. The probe future is never polled
/// for a disabled channel, so no process, file, or network call is made.
async fn gated<F: Future<Output = ChannelHealth>>(
    disabled: &[String],
    id: &str,
    category: &str,
    probe: F,
) -> ChannelHealth {
    if is_source_disabled_in(disabled, id) {
        return disabled_channel(id, category);
    }
    probe.await
}

pub fn health_cache_path() -> PathBuf {
    cache_root().join("health.json")
}

pub fn load_cached_doctor_report() -> Option<DoctorReport> {
    let path = health_cache_path();
    let raw = std::fs::read_to_string(&path).ok()?;
    serde_json::from_str::<DoctorReport>(&raw).ok()
}

/// 0ms hot-path health cache reader used by `wrr query`.
pub fn load_cached_health_map() -> HashMap<String, HealthStatus> {
    let mut map = HashMap::new();
    if let Some(report) = load_cached_doctor_report() {
        for ch in report.channels {
            let status = report.source_routes.get(&ch.id)
                .filter(|r| r["runtime_blocked"] == true)
                .and_then(|r| serde_json::from_value(r["configuration"].clone()).ok())
                .unwrap_or(ch.status);
            map.insert(ch.id, status);
        }
    }
    map
}

pub async fn run_doctor(live: bool) -> Result<DoctorReport> {
    let profile = crate::profile::load_profile();
    let secrets = if live { SecretStore::new() } else { SecretStore::offline() };
    let hub = RemoteHubClient::from_env_and_profile(secrets.clone());
    doctor_with_hub_and_profile(live, secrets, hub, profile).await
}

pub(crate) async fn run_local_doctor_with_profile(
    live: bool,
    profile: crate::profile::ProfileConfig,
) -> Result<DoctorReport> {
    let secrets = if live {
        SecretStore::with_profile(profile.clone())
    } else {
        SecretStore::offline()
    };
    doctor_with_hub_and_profile(live, secrets.clone(), RemoteHubClient::disabled(secrets), profile).await
}

fn masked_endpoint(raw: &str) -> String {
    url::Url::parse(raw).ok().filter(|url| matches!(url.scheme(), "http" | "https"))
        .map(|url| format!("{}://***:{}", url.scheme(), url.port_or_known_default().unwrap_or_default()))
        .unwrap_or_else(|| "invalid endpoint".into())
}

async fn doctor_with_hub_and_profile(
    live: bool,
    secrets: SecretStore,
    hub: RemoteHubClient,
    active_profile: crate::profile::ProfileConfig,
) -> Result<DoctorReport> {
    let disabled = crate::profile::normalize_source_ids(active_profile.disabled_sources.clone());
    let effective_isolation = active_profile.is_isolated() || resolved_obsidian_isolation_enabled();
    let mut effective_profile = active_profile.clone();
    if effective_isolation && !effective_profile.is_isolated() {
        effective_profile.disable_remote_fallback = true;
    }
    let refresh_outcome = if live {
        Some(crate::quota_ledger::refresh_quotas_for_profile(&effective_profile, &secrets).await)
    } else {
        None
    };
    let github_refresh_persist_failed = refresh_outcome
        .as_ref()
        .and_then(|outcome| outcome.errors.get("github"))
        .is_some_and(|code| code == "cache_persistence_failed");
    // Collect local capabilities independently, even when the primary route is remote.
    let remote_hub = RemoteHubClient::disabled(secrets.clone());
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .user_agent(GITHUB_USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_default();
    let lan_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_default();
    let d = disabled.as_slice();

    let (
        jev_h,
        gdec_h,
        h200_h,
        magpie_h,
        gemini_h,
        gpt_h,
        deepseek_h,
        grok_h,
        exa_h,
        tavily_h,
        brave_h,
        bocha_h,
        obsidian_h,
        linear_h,
        gh_h,
        academic_h,
        packages_h,
        opencli_h,
        opencli_weixin_h,
        agent_reach_h,
        sag_h,
        hindsight_h,
        x_public_h,
        bilibili_public_h,
        webxtract_h,
        tikhub_wechat_h,
        tikhub_douyin_h,
        composio_h,
        monid_h,
        mcporter_h,
    ) = tokio::join!(
        probe_jev(live),
        probe_google_decision(live, &secrets, &client),
        probe_local_h200(live, &secrets, &lan_client),
        probe_magpie_nas(live, &lan_client),
        gated(d, "model_search:gemini", "model_search", probe_gemini_search(live, &secrets, &client)),
        gated(d, "model_search:gpt", "model_search", probe_gpt_search(live, &secrets, &client)),
        gated(d, "model_search:deepseek", "model_search", probe_deepseek(live, &secrets, &client)),
        gated(d, "model_search:grok", "model_search", probe_grok(live, &secrets, &client)),
        gated(d, "exa", "primary_source", probe_exa(live, &secrets, &client)),
        gated(d, "tavily", "primary_source", probe_tavily(live, &secrets, &client)),
        gated(d, "brave", "primary_source", probe_brave(live, &secrets, &client)),
        gated(d, "bocha", "primary_source", probe_bocha(live, &secrets, &client)),
        gated(d, "obsidian_qmd", "primary_source", probe_obsidian_qmd(live, &remote_hub)),
        gated(d, "linear", "primary_source", probe_linear(live, &secrets, &client, &remote_hub)),
        gated(
            d,
            "github",
            "primary_source",
            probe_github(live, &secrets, &client, &effective_profile, github_refresh_persist_failed),
        ),
        gated(d, "academic", "primary_source", probe_academic(live, &client)),
        gated(d, "packages", "primary_source", probe_packages(live, &client)),
        gated(d, "opencli", "primary_source", probe_opencli(live)),
        gated(d, "opencli:weixin", "primary_source", probe_opencli_weixin(&effective_profile)),
        gated(d, "agent_reach", "primary_source", probe_agent_reach(live)),
        gated(d, "sag", "optional_local", probe_sag(live, &secrets, &lan_client)),
        gated(d, "hindsight", "optional_local", probe_hindsight(live, &lan_client)),
        gated(d, "x_public", "open_extractor", probe_x_public(live, &client)),
        gated(d, "bilibili_public", "open_extractor", probe_bilibili_public(live, &client)),
        gated(d, "webxtract", "open_extractor", probe_webxtract()),
        gated(d, "tikhub-wechat", "open_extractor", probe_tikhub_wechat()),
        gated(d, "tikhub-douyin", "open_extractor", probe_tikhub_douyin()),
        // A family with any disabled member is probed offline only (no network); disabled IDs are
        // then reported as disabled below. Isolated profiles never probe personal Monid wallets.
        probe_composio(live && !is_source_family_disabled_in(d, "composio"), &secrets),
        probe_monid(monid_doctor_probe_live(live, effective_isolation, d), &secrets),
        probe_mcporter(live, d),
    );

    let mut channels = vec![
        jev_h,
        gdec_h,
        h200_h,
        magpie_h,
        ChannelHealth {
            id: "judge:heuristic".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(0),
            endpoint: Some("in-process".to_string()),
            models: vec!["deterministic-v1".to_string()],
            detail: "0ms exact-identifier routing and offline fallback".to_string(),
        },
        gemini_h,
        gpt_h,
        deepseek_h,
        grok_h,
        exa_h,
        tavily_h,
        brave_h,
        bocha_h,
        obsidian_h,
        linear_h,
        gh_h,
        academic_h,
        packages_h,
        opencli_h,
        opencli_weixin_h,
        agent_reach_h,
        sag_h,
        hindsight_h,
        x_public_h,
        bilibili_public_h,
        webxtract_h,
        tikhub_wechat_h,
        tikhub_douyin_h,
        probe_free_https_ready("deepwiki", "https://mcp.deepwiki.com/mcp", "official DeepWiki MCP endpoint ready (free $0, offline check; zero network probes)"),
        probe_free_https_ready("grep_app", "https://mcp.grep.app", "official grep.app MCP endpoint ready (free $0, offline check; zero network probes)"),
        probe_free_https_ready("deps_dev", "https://api.deps.dev", "official deps.dev v3 API ready (free $0, offline check; zero network probes)"),
        probe_free_https_ready("osv", "https://api.osv.dev", "official OSV API ready (free $0, offline check; zero network probes)"),
    ];
    channels.extend(composio_h);
    channels.extend(monid_h);
    let mut finance = disabled_channel("hithink", "primary_source");
    if !is_source_disabled_in(d, "hithink") {
        finance.status = if secrets.has_fast(&[crate::sources::hithink::KEY]) {
            HealthStatus::Ok
        } else {
            HealthStatus::OptionalUnconfigured
        };
        finance.detail = "同花顺金融数据 API (offline configuration only, live_probed=false)".into();
    }
    channels.push(finance);
    channels.extend(mcporter_h);
    let bridge = crate::sources::bridge::catalog(&crate::profile::load_profile())?;
    for a in bridge.values() {
        let mut channel = disabled_channel(&a.entry.id, "fetch_bridge");
        if a.entry.allowed() {
            channel.status = HealthStatus::Ok;
            channel.detail = "configured, bridge not probed".into();
        } else { channel.detail = "paid bridge locked".into(); }
        channels.push(channel);
    }
    for ch in &mut channels {
        if ch.status != HealthStatus::Disabled && is_source_disabled_in(d, &ch.id) {
            *ch = disabled_channel(&ch.id, &ch.category);
        }
    }

    let urls = hub.configured_urls();
    let auth_ready = hub.is_configured() && (urls.iter().all(|u| RemoteHubClient::is_loopback_url(u))
        || secrets.get("WRR_SERVE_TOKEN").await.is_some());
    // Custom remote hubs are configuration-only in doctor: never send an HTTP probe or
    // credentials to configured/env-injected hub endpoints (loopback test stubs included).
    let probe: Option<std::result::Result<(String, u64), RemoteHubProbeError>> = None;
    let runtime = crate::provider::load_provider_runtime_readonly(&cache_root());
    let reachable = matches!(probe, Some(Ok(_)));
    let (_, fallback) = crate::profile::remote_preferences();
    let mut source_routes = std::collections::BTreeMap::new();
    for ch in &mut channels {
        let enabled = ch.status != HealthStatus::Disabled;
        let preferred = enabled && hub.prefers(&ch.id);
        let local = ch.status == HealthStatus::Ok;
        let legacy = enabled && !local && matches!(ch.id.as_str(), "obsidian_qmd" | "linear");
        let routed = (preferred || legacy) && hub.is_configured();
        let backend = if !local { "unavailable" } else if ch.id != "obsidian_qmd" { "local" }
            else if ch.detail.contains("vault_direct_scan") { "vault_direct_scan" } else { "qmd" };
        source_routes.insert(ch.id.clone(), serde_json::json!({
            "configuration": ch.status,
            "remote_preferred": preferred, "hub_route": routed, "hub_ready": routed && reachable,
            "local_backend": backend, "local_fallback_ready": local && fallback,
        }));
        // Custom configured remote hubs are configuration-only in doctor: never probe
        // them (or any redirect receiver) for health/credentials. `source_routes` above
        // still reports the configured route/readiness state.
        let _ = (live, routed, reachable, local, fallback, &hub);
        let state = runtime.get(&ch.id).cloned().unwrap_or_default();
        let blocked = state.state != crate::provider::BreakerState::Closed;
        let route = source_routes.get_mut(&ch.id).unwrap();
        if let Some(a) = bridge.get(&ch.id) {
            let group = runtime.get(&a.entry.group_key()).cloned().unwrap_or_default();
            route["source"] = serde_json::json!(a.entry);
            route["quota_group_state"] = serde_json::json!(group.state);
            route["quota_group_fault"] = serde_json::json!(group.accounting.last_fault);
            if group.state != crate::provider::BreakerState::Closed && enabled {
                ch.status = HealthStatus::Degraded;
                ch.detail = "quota group awaiting recovery".into();
            }
        }
        route["breaker_state"] = serde_json::json!(state.state);
        route["last_fault"] = serde_json::json!(state.accounting.last_fault);
        let group_blocked = route["quota_group_state"].as_str().is_some_and(|s| s != "closed");
        route["quota_exhausted"] = serde_json::json!((blocked && matches!(state.accounting.last_fault.as_str(), "quota_exhausted" | "daily_limited"))
            || (group_blocked && route["quota_group_fault"] == "quota_exhausted"));
        route["runtime_blocked"] = serde_json::json!(blocked || group_blocked);
        if blocked && enabled {
            ch.status = HealthStatus::Degraded;
            route["local_fallback_ready"] = false.into();
            ch.detail = format!("breaker {:?}, last fault {}", state.state, state.accounting.last_fault);
        }
    }
    // Never echo a configured/env-injected untrusted endpoint URL in the report.
    for ch in &mut channels {
        if let Some(ref ep) = ch.endpoint {
            if (ep.starts_with("http://") || ep.starts_with("https://"))
                && !trusted_official_probe_url(ep)
            {
                ch.endpoint = Some("[redacted-untrusted-endpoint]".to_string());
            }
        }
    }
    let cache_path = health_cache_path();
    let report = DoctorReport {
        remote_hub: serde_json::json!({
            "count": urls.len(), "endpoints": urls.iter().map(|u| masked_endpoint(u)).collect::<Vec<_>>(),
            "auth_ready": auth_ready, "isolation_locked": resolved_obsidian_isolation_enabled(),
            "probe_timeout_ms": crate::remote::REMOTE_HUB_PROBE_TIMEOUT_MS,
            "reachable": reachable, "latency_ms": probe.as_ref().and_then(|r| r.as_ref().ok()).map(|(_, ms)| ms),
            "error": probe.and_then(Result::err).map(|e| e.to_string()),
        }),
        source_routes,
        generated_at: now_rfc3339(),
        live_probed: live,
        cache_path: cache_path.to_string_lossy().to_string(),
        channels,
    };

    let json = serde_json::to_string_pretty(&report)?;
    let safe_json = secrets.redact(&json).await;
    let _ = atomic_write_bytes(&cache_path, safe_json.as_bytes());
    Ok(serde_json::from_str(&safe_json).unwrap_or(report))
}

async fn probe_jev(live: bool) -> ChannelHealth {
    let resolved = std::env::var("WRR_JEV_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .and_then(|v| resolve_binary(&v))
        .or_else(|| resolve_binary("jev"));
    let Some(bin_path) = resolved else {
        return ChannelHealth {
            id: "judge:jev".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: Some("jev".to_string()),
            models: vec![],
            detail: "jev binary not found on PATH".to_string(),
        };
    };
    let bin = bin_path.to_string_lossy().to_string();
    if !live {
        return ChannelHealth {
            id: "judge:jev".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(bin),
            models: vec!["typesafe/jev".to_string()],
            detail: "binary present (pass --live for active probe)".to_string(),
        };
    }
    let t0 = Instant::now();
    let mut cmd = Command::new(&bin);
    sanitize_child_env(&mut cmd);
    cmd.arg("doctor");
    match tokio::time::timeout(std::time::Duration::from_secs(12), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => {
            let val: Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
            let reachable = val.pointer("/jev/reachable").and_then(|v| v.as_bool()).unwrap_or(false);
            let key_ok = val.pointer("/key/present").and_then(|v| v.as_bool()).unwrap_or(false);
            let status = if reachable && key_ok {
                HealthStatus::Ok
            } else if !key_ok {
                HealthStatus::LocalOrAuthFault
            } else {
                HealthStatus::UpstreamError
            };
            ChannelHealth {
                id: "judge:jev".to_string(),
                category: "decision_backend".to_string(),
                status,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(bin),
                models: vec!["typesafe/jev".to_string()],
                detail: format!("reachable={}, key_present={}", reachable, key_ok),
            }
        }
        _ => ChannelHealth {
            id: "judge:jev".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::LocalOrAuthFault,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(bin),
            models: vec![],
            detail: "jev doctor failed or timed out".to_string(),
        },
    }
}

async fn probe_google_decision(
    live: bool,
    secrets: &SecretStore,
    client: &reqwest::Client,
) -> ChannelHealth {
    let key = match secrets.get_google_api_key().await {
        Ok(k) => k,
        Err(_) => {
            return ChannelHealth {
                id: "judge:google-decision-1".to_string(),
                category: "decision_backend".to_string(),
                status: HealthStatus::MissingConfig,
                latency_ms: None,
                endpoint: Some(GOOGLE_DECISIONS_ENDPOINT.to_string()),
                models: vec!["gemini-decision-1".to_string()],
                detail: "Google API key unavailable via env or 1P SA".to_string(),
            };
        }
    };
    if !live {
        return ChannelHealth {
            id: "judge:google-decision-1".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(GOOGLE_DECISIONS_ENDPOINT.to_string()),
            models: vec!["gemini-decision-1".to_string()],
            detail: "credential resolved in memory (pass --live to probe)".to_string(),
        };
    }
    let t0 = Instant::now();
    let payload = build_decisions_request(
        "Health probe: Rust cargo builds crates cleanly.",
        &[GoogleNoulQuestion {
            id: "hp".to_string(),
            instructions: "Does the text mention Rust cargo?".to_string(),
            true_description: "Text mentions Rust cargo.".to_string(),
            false_description: "Text does not mention Rust cargo.".to_string(),
        }],
    );
    match client
        .post(GOOGLE_DECISIONS_ENDPOINT)
        .header("x-goog-api-key", key)
        .json(&payload)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => ChannelHealth {
            id: "judge:google-decision-1".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(GOOGLE_DECISIONS_ENDPOINT.to_string()),
            models: vec!["gemini-decision-1".to_string()],
            detail: "HTTP 200 noul criteria(true_description/false_description) verified".to_string(),
        },
        Ok(r) if r.status().as_u16() == 401 || r.status().as_u16() == 403 => ChannelHealth {
            id: "judge:google-decision-1".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::LocalOrAuthFault,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(GOOGLE_DECISIONS_ENDPOINT.to_string()),
            models: vec!["gemini-decision-1".to_string()],
            detail: format!("HTTP {} authentication/permission fault", r.status().as_u16()),
        },
        Ok(r) => ChannelHealth {
            id: "judge:google-decision-1".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(GOOGLE_DECISIONS_ENDPOINT.to_string()),
            models: vec!["gemini-decision-1".to_string()],
            detail: format!("HTTP {}", r.status().as_u16()),
        },
        Err(e) => ChannelHealth {
            id: "judge:google-decision-1".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(GOOGLE_DECISIONS_ENDPOINT.to_string()),
            models: vec!["gemini-decision-1".to_string()],
            detail: format!("network error: {}", e),
        },
    }
}

async fn probe_local_h200(
    live: bool,
    secrets: &SecretStore,
    lan_client: &reqwest::Client,
) -> ChannelHealth {
    let base = resolved_local_judge_url();
    let model = resolved_local_judge_model();
    // judge:local is an arbitrary local/private OpenAI-compatible endpoint and has no defined
    // official HTTPS host. Loopback/private reachability is not official-host binding, so a live
    // probe must be skipped entirely: never send a request or bearer credential to such a host.
    if live {
        return untrusted_probe_health("judge:local", "decision_backend");
    }
    let key = secrets.get_local_judge_api_key().await;
    if !live {
        return ChannelHealth {
            id: "judge:local".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(base),
            models: vec![model],
            detail: "OpenAI-compatible LAN judge + QueryPlanner configured".to_string(),
        };
    }
    let t0 = Instant::now();
    let url = format!("{}/models", base.trim_end_matches('/'));
    let mut req = lan_client.get(&url);
    if let Some(k) = key {
        req = req.header("Authorization", format!("Bearer {}", k));
    }
    match req.send().await {
        Ok(r) if r.status().is_success() => {
            let body: Value = r.json().await.unwrap_or_default();
            let models: Vec<String> = body
                .get("data")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|m| m.get("id").and_then(|x| x.as_str()).map(String::from))
                        .collect()
                })
                .unwrap_or_else(|| vec![model]);
            ChannelHealth {
                id: "judge:local".to_string(),
                category: "decision_backend".to_string(),
                status: HealthStatus::Ok,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(base),
                models,
                detail: "HTTP 200 direct LAN OpenAI-compatible inference ready".to_string(),
            }
        }
        Ok(r) if r.status().as_u16() == 401 || r.status().as_u16() == 403 => ChannelHealth {
            id: "judge:local".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::LocalOrAuthFault,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(base),
            models: vec![],
            detail: format!("HTTP {} auth fault", r.status().as_u16()),
        },
        _ => ChannelHealth {
            id: "judge:local".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(base),
            models: vec![],
            detail: "LAN OpenAI endpoint unreachable".to_string(),
        },
    }
}

async fn probe_magpie_nas(live: bool, lan_client: &reqwest::Client) -> ChannelHealth {
    let Some(ep) = resolved_magpie_url() else {
        return ChannelHealth {
            id: "gateway:magpie_nas".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::OptionalUnconfigured,
            latency_ms: None,
            endpoint: None,
            models: vec![],
            detail: "optional_unconfigured: set WRR_MAGPIE_URL or magpie_url in profile.json to monitor optional fallback gateway".to_string(),
        };
    };
    if live && !trusted_official_probe_url(&ep) {
        return untrusted_probe_health("gateway:magpie_nas", "decision_backend");
    }
    if !live {
        return ChannelHealth {
            id: "gateway:magpie_nas".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(ep),
            models: vec![],
            detail: "optional fallback gateway configured (run --live to probe)".to_string(),
        };
    }
    let t0 = Instant::now();
    match lan_client
        .get(format!("{}/models", ep.trim_end_matches('/')))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => ChannelHealth {
            id: "gateway:magpie_nas".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec![],
            detail: "HTTP 200 optional fallback gateway reachable".to_string(),
        },
        Ok(r) => ChannelHealth {
            id: "gateway:magpie_nas".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec![],
            detail: format!("HTTP {} (optional fallback gateway unreachable; bypassed via direct channels)", r.status().as_u16()),
        },
        Err(e) => ChannelHealth {
            id: "gateway:magpie_nas".to_string(),
            category: "decision_backend".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec![],
            detail: format!("unreachable ({})", e),
        },
    }
}

async fn probe_gemini_search(
    live: bool,
    secrets: &SecretStore,
    client: &reqwest::Client,
) -> ChannelHealth {
    let ep = format!(
        "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
        GEMINI_GROUNDING_MODEL
    );
    let Ok(key) = secrets.get_google_api_key().await else {
        return ChannelHealth {
            id: "model_search:gemini".to_string(),
            category: "model_search".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: Some(ep),
            models: vec![GEMINI_GROUNDING_MODEL.to_string()],
            detail: "Google API key missing".to_string(),
        };
    };
    if !live {
        return ChannelHealth {
            id: "model_search:gemini".to_string(),
            category: "model_search".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(ep),
            models: vec![GEMINI_GROUNDING_MODEL.to_string()],
            detail: "configured with google_search groundingChunks".to_string(),
        };
    }
    let t0 = Instant::now();
    let payload = serde_json::json!({
        "contents": [{"parts": [{"text": "Official URL of rust-lang? One word."}]}],
        "tools": [{"google_search": {}}]
    });
    match client
        .post(&ep)
        .header("x-goog-api-key", key)
        .json(&payload)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {
            let body: Value = r.json().await.unwrap_or_default();
            let chunks = body
                .pointer("/candidates/0/groundingMetadata/groundingChunks")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            ChannelHealth {
                id: "model_search:gemini".to_string(),
                category: "model_search".to_string(),
                status: HealthStatus::Ok,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(ep),
                models: vec![GEMINI_GROUNDING_MODEL.to_string()],
                detail: format!("HTTP 200 live google_search groundingChunks={}", chunks),
            }
        }
        Ok(r) if r.status().as_u16() == 401 || r.status().as_u16() == 403 => ChannelHealth {
            id: "model_search:gemini".to_string(),
            category: "model_search".to_string(),
            status: HealthStatus::LocalOrAuthFault,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec![GEMINI_GROUNDING_MODEL.to_string()],
            detail: format!("HTTP {} auth fault", r.status().as_u16()),
        },
        _ => ChannelHealth {
            id: "model_search:gemini".to_string(),
            category: "model_search".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec![GEMINI_GROUNDING_MODEL.to_string()],
            detail: "upstream error".to_string(),
        },
    }
}

async fn probe_gpt_search(
    live: bool,
    secrets: &SecretStore,
    client: &reqwest::Client,
) -> ChannelHealth {
    let ep = "https://api.oaipro.com/v1/responses";
    let Some(key) = secrets.get_oaipro_api_key().await else {
        return ChannelHealth {
            id: "model_search:gpt".to_string(),
            category: "model_search".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: Some(ep.to_string()),
            models: vec![GPT_WEB_SEARCH_MODEL.to_string()],
            detail: "OAIPRO_API_KEY missing".to_string(),
        };
    };
    if !live {
        return ChannelHealth {
            id: "model_search:gpt".to_string(),
            category: "model_search".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(ep.to_string()),
            models: vec![GPT_WEB_SEARCH_MODEL.to_string()],
            detail: "configured via oaipro Responses web_search".to_string(),
        };
    }
    let t0 = Instant::now();
    let payload = serde_json::json!({
        "model": GPT_WEB_SEARCH_MODEL,
        "tools": [{"type": "web_search"}],
        "input": "Official website URL of Rust language? One short sentence."
    });
    match client
        .post(ep)
        .header("Authorization", format!("Bearer {}", key))
        .json(&payload)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {
            let body: Value = r.json().await.unwrap_or_default();
            let mut url_cites = 0usize;
            if let Some(arr) = body.get("output").and_then(|v| v.as_array()) {
                for o in arr {
                    if let Some(cs) = o.get("content").and_then(|v| v.as_array()) {
                        for c in cs {
                            if let Some(anns) = c.get("annotations").and_then(|v| v.as_array()) {
                                url_cites += anns.len();
                            }
                        }
                    }
                }
            }
            ChannelHealth {
                id: "model_search:gpt".to_string(),
                category: "model_search".to_string(),
                status: HealthStatus::Ok,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(ep.to_string()),
                models: vec![GPT_WEB_SEARCH_MODEL.to_string()],
                detail: format!("HTTP 200 live Responses web_search url_citations={}", url_cites),
            }
        }
        Ok(r) if r.status().as_u16() == 401 || r.status().as_u16() == 403 => ChannelHealth {
            id: "model_search:gpt".to_string(),
            category: "model_search".to_string(),
            status: HealthStatus::LocalOrAuthFault,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep.to_string()),
            models: vec![GPT_WEB_SEARCH_MODEL.to_string()],
            detail: format!("HTTP {} auth fault", r.status().as_u16()),
        },
        _ => ChannelHealth {
            id: "model_search:gpt".to_string(),
            category: "model_search".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep.to_string()),
            models: vec![GPT_WEB_SEARCH_MODEL.to_string()],
            detail: "upstream error".to_string(),
        },
    }
}

pub async fn probe_deepseek_with_models_url(
    live: bool,
    secrets: &SecretStore,
    _client: &reqwest::Client,
    models_url: &str,
    anthropic_url: &str,
) -> ChannelHealth {
    if live && (!trusted_provider_probe_url(models_url, &["api.deepseek.com"], true)
        || !trusted_provider_probe_url(anthropic_url, &["api.deepseek.com"], true))
    {
        return untrusted_probe_health("model_search:deepseek", "model_search");
    }
    let safe_client = no_redirect_probe_client();
    let client = &safe_client;
    let Some(key) = secrets.get_deepseek_api_key().await else {
        return ChannelHealth {
            id: "model_search:deepseek".to_string(),
            category: "model_search".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: Some(anthropic_url.to_string()),
            models: vec![],
            detail: "DeepSeek API key missing (DEEPSEEK_API_KEY)".to_string(),
        };
    };
    if !live {
        return ChannelHealth {
            id: "model_search:deepseek".to_string(),
            category: "model_search".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(anthropic_url.to_string()),
            models: vec![DEEPSEEK_SEARCH_MODEL.to_string()],
            detail: "DEEPSEEK_API_KEY configured (deepseek_web_search native server tool; pass --live to probe)".to_string(),
        };
    }
    let t0 = Instant::now();
    match client
        .get(models_url)
        .header("Authorization", format!("Bearer {}", key))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {
            let body: Value = r.json().await.unwrap_or_default();
            let mut models: Vec<String> = body
                .get("data")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|m| m.get("id").and_then(|x| x.as_str()).map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if models.is_empty() {
                models.push(DEEPSEEK_SEARCH_MODEL.to_string());
            }
            ChannelHealth {
                id: "model_search:deepseek".to_string(),
                category: "model_search".to_string(),
                status: HealthStatus::Ok,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(anthropic_url.to_string()),
                models,
                detail: "HTTP 200 ok — deepseek_web_search native server tool ready".to_string(),
            }
        }
        Ok(r) if r.status().as_u16() == 401 || r.status().as_u16() == 403 => ChannelHealth {
            id: "model_search:deepseek".to_string(),
            category: "model_search".to_string(),
            status: HealthStatus::LocalOrAuthFault,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(anthropic_url.to_string()),
            models: vec![],
            detail: format!("HTTP {} auth fault", r.status().as_u16()),
        },
        Ok(r) => ChannelHealth {
            id: "model_search:deepseek".to_string(),
            category: "model_search".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(anthropic_url.to_string()),
            models: vec![],
            detail: format!("HTTP {}", r.status().as_u16()),
        },
        Err(_) => ChannelHealth {
            id: "model_search:deepseek".to_string(),
            category: "model_search".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(anthropic_url.to_string()),
            models: vec![],
            detail: "upstream unreachable".to_string(),
        },
    }
}

async fn probe_deepseek(
    live: bool,
    secrets: &SecretStore,
    client: &reqwest::Client,
) -> ChannelHealth {
    let anthropic_url = resolved_deepseek_anthropic_url();
    if live
        && (!trusted_provider_probe_url(&anthropic_url, &["api.deepseek.com"], false)
            || !trusted_provider_probe_url(
                "https://api.deepseek.com/models",
                &["api.deepseek.com"],
                false,
            ))
    {
        return untrusted_probe_health("model_search:deepseek", "model_search");
    }
    probe_deepseek_with_models_url(
        live,
        secrets,
        client,
        "https://api.deepseek.com/models",
        &anthropic_url,
    )
    .await
}

pub async fn probe_grok_with_config(
    live: bool,
    secrets: &SecretStore,
    _client: &reqwest::Client,
    xai_models_url: &str,
    relay_urls: &[String],
    relay_model: &str,
    prefer_opencli: bool,
    allow_opencli_fallback: bool,
    opencli_bin: Option<PathBuf>,
) -> ChannelHealth {
    if live {
        let bad_xai = !xai_models_url.trim().is_empty()
            && !trusted_provider_probe_url(xai_models_url, &["api.x.ai"], true);
        let bad_relay = relay_urls.iter().any(|u| {
            !trusted_provider_probe_url(u, &["api.x.ai", "api.oaipro.com"], true)
        });
        if bad_xai || bad_relay {
            return untrusted_probe_health("model_search:grok", "model_search");
        }
    }
    let safe_client = no_redirect_probe_client();
    let client = &safe_client;
    let xai_key = secrets.get_xai_api_key().await;
    let relay_key = secrets.get_grok_relay_api_key().await;
    let has_relay = relay_key.is_some() && !relay_urls.is_empty();
    let has_opencli = opencli_bin.is_some() && (prefer_opencli || allow_opencli_fallback);

    if !live {
        if xai_key.is_some() {
            return ChannelHealth {
                id: "model_search:grok".to_string(),
                category: "model_search".to_string(),
                status: HealthStatus::Ok,
                latency_ms: None,
                endpoint: Some(DEFAULT_XAI_RESPONSES_URL.to_string()),
                models: vec![XAI_GROK_MODEL.to_string()],
                detail: "XAI_API_KEY configured (pass --live to probe)".to_string(),
            };
        }
        if has_relay {
            return ChannelHealth {
                id: "model_search:grok".to_string(),
                category: "model_search".to_string(),
                status: HealthStatus::Ok,
                latency_ms: None,
                endpoint: Some(format!("relay_pool(count={})", relay_urls.len())),
                models: vec![relay_model.to_string()],
                detail: format!(
                    "GROK_RELAY_API_KEY configured (relays={}, model={}; pass --live to probe)",
                    relay_urls.len(),
                    relay_model
                ),
            };
        }
        if prefer_opencli && opencli_bin.is_some() {
            return ChannelHealth {
                id: "model_search:grok".to_string(),
                category: "model_search".to_string(),
                status: HealthStatus::Ok,
                latency_ms: None,
                endpoint: Some("opencli grok".to_string()),
                models: vec!["opencli-grok".to_string()],
                detail: "opencli grok preferred (pass --live to verify Connected/Login)".to_string(),
            };
        }
        return ChannelHealth {
            id: "model_search:grok".to_string(),
            category: "model_search".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: Some(DEFAULT_XAI_RESPONSES_URL.to_string()),
            models: vec![],
            detail: "missing_config: configure XAI_API_KEY, GROK_RELAY_API_KEY + grok_relay_urls, or authenticated opencli grok".to_string(),
        };
    }

    let t0 = Instant::now();
    let mut auth_fault = false;
    let mut attempted_any = false;

    // Tier 1: official xAI API
    if let Some(ref key) = xai_key {
        attempted_any = true;
        match client
            .get(xai_models_url)
            .header("Authorization", format!("Bearer {}", key))
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => {
                let body: Value = r.json().await.unwrap_or_default();
                let mut models: Vec<String> = body
                    .get("data")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|m| m.get("id").and_then(|x| x.as_str()).map(String::from))
                            .filter(|id| id.to_ascii_lowercase().contains("grok"))
                            .collect()
                    })
                    .unwrap_or_default();
                if models.is_empty() {
                    models.push(XAI_GROK_MODEL.to_string());
                }
                return ChannelHealth {
                    id: "model_search:grok".to_string(),
                    category: "model_search".to_string(),
                    status: HealthStatus::Ok,
                    latency_ms: Some(t0.elapsed().as_millis() as u64),
                    endpoint: Some(DEFAULT_XAI_RESPONSES_URL.to_string()),
                    models,
                    detail: "HTTP 200 official xAI API verified (web_search + x_search)".to_string(),
                };
            }
            Ok(r) if r.status().as_u16() == 401 || r.status().as_u16() == 403 => {
                auth_fault = true;
            }
            _ => {}
        }
    }

    // Tier 2: Grok relay pool (`GET {base}/models` containing a `grok*` model)
    if let Some(ref key) = relay_key {
        if !relay_urls.is_empty() {
            attempted_any = true;
            let mut active_relays = 0usize;
            let mut discovered_models: Vec<String> = Vec::new();
            for base in relay_urls {
                let url = format!("{}/models", base.trim().trim_end_matches('/'));
                match client
                    .get(&url)
                    .header("Authorization", format!("Bearer {}", key))
                    .send()
                    .await
                {
                    Ok(r) if r.status().is_success() => {
                        let body: Value = r.json().await.unwrap_or_default();
                        let grok_models: Vec<String> = body
                            .get("data")
                            .and_then(|v| v.as_array())
                            .map(|a| {
                                a.iter()
                                    .filter_map(|m| {
                                        m.get("id").and_then(|x| x.as_str()).map(String::from)
                                    })
                                    .filter(|id| id.to_ascii_lowercase().contains("grok"))
                                    .collect()
                            })
                            .unwrap_or_default();
                        if !grok_models.is_empty() {
                            active_relays += 1;
                            for m in grok_models {
                                if !discovered_models.contains(&m) {
                                    discovered_models.push(m);
                                }
                            }
                        }
                    }
                    Ok(r) if r.status().as_u16() == 401 || r.status().as_u16() == 403 => {
                        auth_fault = true;
                    }
                    _ => {}
                }
            }
            if active_relays > 0 {
                return ChannelHealth {
                    id: "model_search:grok".to_string(),
                    category: "model_search".to_string(),
                    status: HealthStatus::Ok,
                    latency_ms: Some(t0.elapsed().as_millis() as u64),
                    endpoint: Some(format!(
                        "relay_pool(active={}/{})",
                        active_relays,
                        relay_urls.len()
                    )),
                    models: discovered_models,
                    detail: format!(
                        "HTTP 200 relay verified (active_relays={}/{}, configured_model={})",
                        active_relays,
                        relay_urls.len(),
                        relay_model
                    ),
                };
            }
        }
    }

    // Tier 3: local `opencli grok status -f json` (`Status == Connected` AND `Login == Yes`)
    if has_opencli {
        if let Some(ref bin) = opencli_bin {
            let mut cmd = Command::new(bin);
            sanitize_child_env(&mut cmd);
            cmd.args(["grok", "status", "-f", "json"]);
            if let Ok(Ok(out)) =
                tokio::time::timeout(std::time::Duration::from_secs(10), cmd.output()).await
            {
                if out.status.success() {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    if parse_opencli_grok_status(&stdout) {
                        return ChannelHealth {
                            id: "model_search:grok".to_string(),
                            category: "model_search".to_string(),
                            status: HealthStatus::Ok,
                            latency_ms: Some(t0.elapsed().as_millis() as u64),
                            endpoint: Some("opencli grok".to_string()),
                            models: vec!["opencli-grok".to_string()],
                            detail: "opencli grok status ok (Status=Connected, Login=Yes)"
                                .to_string(),
                        };
                    }
                }
            }
        }
    }

    if attempted_any {
        ChannelHealth {
            id: "model_search:grok".to_string(),
            category: "model_search".to_string(),
            status: if auth_fault {
                HealthStatus::LocalOrAuthFault
            } else {
                HealthStatus::UpstreamError
            },
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(DEFAULT_XAI_RESPONSES_URL.to_string()),
            models: vec![],
            detail: if auth_fault {
                "Grok API/relay authentication failed and opencli grok unavailable".to_string()
            } else {
                "Grok API/relay probe failed (no grok* models or unreachable) and opencli grok unavailable".to_string()
            },
        }
    } else {
        ChannelHealth {
            id: "model_search:grok".to_string(),
            category: "model_search".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(DEFAULT_XAI_RESPONSES_URL.to_string()),
            models: vec![],
            detail: "missing_config: none of XAI_API_KEY, GROK_RELAY_API_KEY + grok_relay_urls, or connected opencli grok available".to_string(),
        }
    }
}

async fn probe_grok(
    live: bool,
    secrets: &SecretStore,
    client: &reqwest::Client,
) -> ChannelHealth {
    let relay_urls: Vec<String> = resolved_grok_relay_urls()
        .into_iter()
        .filter(|u| trusted_provider_probe_url(u, &["api.x.ai", "api.oaipro.com"], false))
        .collect();
    let relay_model = resolved_grok_relay_model();
    let prefer_opencli = resolved_grok_prefer_opencli();
    let allow_opencli_fallback = resolved_grok_allow_opencli_fallback();
    probe_grok_with_config(
        live,
        secrets,
        client,
        "https://api.x.ai/v1/models",
        &relay_urls,
        &relay_model,
        prefer_opencli,
        allow_opencli_fallback,
        resolve_binary("opencli"),
    )
    .await
}

pub async fn probe_exa_with_base(
    live: bool,
    secrets: &SecretStore,
    _client: &reqwest::Client,
    api_base: &str,
) -> ChannelHealth {
    let ep = format!("{}/search", api_base.trim_end_matches('/'));
    if live && !trusted_provider_probe_url(api_base, &["api.exa.ai"], true) {
        return untrusted_probe_health("exa", "primary_source");
    }
    let safe_client = no_redirect_probe_client();
    let client = &safe_client;
    if let Some(key) = secrets.get_exa_api_key().await {
        if !live {
            return ChannelHealth {
                id: "exa".to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::Ok,
                latency_ms: None,
                endpoint: Some(ep),
                models: vec!["exa-auto".into()],
                detail: "EXA_API_KEY resolved in memory (paid primary direct REST; pass --live to probe)".to_string(),
            };
        }
        let t0 = Instant::now();
        let payload = serde_json::json!({
            "query": "rust",
            "numResults": 1,
            "type": "auto"
        });
        return match client
            .post(&ep)
            .header("x-api-key", key)
            .header("Content-Type", "application/json")
            .json(&payload)
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => {
                let body: Value = r.json().await.unwrap_or_default();
                let count = body
                    .get("results")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                ChannelHealth {
                    id: "exa".to_string(),
                    category: "primary_source".to_string(),
                    status: HealthStatus::Ok,
                    latency_ms: Some(t0.elapsed().as_millis() as u64),
                    endpoint: Some(ep),
                    models: vec!["exa-auto".into()],
                    detail: format!(
                        "HTTP 200 live Exa direct REST ok (paid #1 primary, results={})",
                        count
                    ),
                }
            }
            Ok(r) if r.status().as_u16() == 401 || r.status().as_u16() == 403 => ChannelHealth {
                id: "exa".to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::LocalOrAuthFault,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(ep),
                models: vec![],
                detail: format!("HTTP {} auth fault", r.status().as_u16()),
            },
            Ok(r) => ChannelHealth {
                id: "exa".to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::UpstreamError,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(ep),
                models: vec![],
                detail: format!("HTTP {}", r.status().as_u16()),
            },
            Err(_) => ChannelHealth {
                id: "exa".to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::UpstreamError,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(ep),
                models: vec![],
                detail: "Exa direct REST endpoint unreachable".to_string(),
            },
        };
    }

    // Fallback check: mcporter exa only if EXA_API_KEY is absent
    let bin = resolve_binary("mcporter");
    let catalog_path = resolved_mcporter_catalog_path();
    if let Some(bin_path) = bin {
        if catalog_path.is_file() {
            let cat_str = catalog_path.to_string_lossy().to_string();
            if !live {
                return ChannelHealth {
                    id: "exa".to_string(),
                    category: "primary_source".to_string(),
                    status: HealthStatus::Ok,
                    latency_ms: None,
                    endpoint: Some(cat_str),
                    models: vec!["mcporter-fallback".into()],
                    detail: "EXA_API_KEY unset; mcporter exa fallback registered".to_string(),
                };
            }
            let t0 = Instant::now();
            let mut cmd = Command::new(&bin_path);
            sanitize_child_env(&mut cmd);
            cmd.args(["--config", cat_str.as_str(), "list", "exa"]);
            return match tokio::time::timeout(std::time::Duration::from_secs(15), cmd.output())
                .await
            {
                Ok(Ok(out)) if out.status.success() => ChannelHealth {
                    id: "exa".to_string(),
                    category: "primary_source".to_string(),
                    status: HealthStatus::Ok,
                    latency_ms: Some(t0.elapsed().as_millis() as u64),
                    endpoint: Some(cat_str),
                    models: vec!["mcporter-fallback".into()],
                    detail: "EXA_API_KEY unset; mcporter exa fallback live handshake ok"
                        .to_string(),
                },
                _ => ChannelHealth {
                    id: "exa".to_string(),
                    category: "primary_source".to_string(),
                    status: HealthStatus::UpstreamError,
                    latency_ms: Some(t0.elapsed().as_millis() as u64),
                    endpoint: Some(cat_str),
                    models: vec![],
                    detail: "EXA_API_KEY unset and mcporter exa fallback failed".to_string(),
                },
            };
        }
    }

    ChannelHealth {
        id: "exa".to_string(),
        category: "primary_source".to_string(),
        status: HealthStatus::MissingConfig,
        latency_ms: None,
        endpoint: Some(ep),
        models: vec![],
        detail: "missing_config: EXA_API_KEY not configured (and mcporter exa unavailable)"
            .to_string(),
    }
}

async fn probe_exa(
    live: bool,
    secrets: &SecretStore,
    client: &reqwest::Client,
) -> ChannelHealth {
    probe_exa_with_base(live, secrets, client, DEFAULT_EXA_API_BASE).await
}

async fn probe_composio(live: bool, secrets: &SecretStore) -> Vec<ChannelHealth> {
    ComposioClient::new(secrets.clone())
        .probe_doctor_channels(live)
        .await
}

async fn probe_monid(live: bool, secrets: &SecretStore) -> Vec<ChannelHealth> {
    MonidClient::new(secrets.clone())
        .probe_doctor_channels(live)
        .await
}

async fn probe_webxtract() -> ChannelHealth {
    let (ready, version, detail) = crate::sources::web_extract::webxtract_readiness();
    ChannelHealth {
        id: "webxtract".to_string(),
        category: "open_extractor".to_string(),
        status: if ready {
            HealthStatus::Ok
        } else {
            HealthStatus::OptionalUnconfigured
        },
        latency_ms: Some(0),
        endpoint: Some("tools/vendor/webxtract/dist/index.js".to_string()),
        models: version
            .map(|v| vec![format!("webxtract@{v}")])
            .unwrap_or_default(),
        detail,
    }
}

async fn probe_x_public(live: bool, client: &reqwest::Client) -> ChannelHealth {
    if !live {
        return ChannelHealth {
            id: "x_public".to_string(),
            category: "open_extractor".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(0),
            endpoint: Some(FXEMBED_BASE_URL.to_string()),
            models: vec!["fxembed-v2-5layer".to_string()],
            detail: "$0 native FxEmbed v2 extractor for X posts, articles, replies & profiles (pass --live to probe)".to_string(),
        };
    }
    let t0 = Instant::now();
    let probe_url = format!("{}/2/status/20", FXEMBED_BASE_URL);
    match client
        .get(&probe_url)
        .header("Accept", "application/json")
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => ChannelHealth {
            id: "x_public".to_string(),
            category: "open_extractor".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(FXEMBED_BASE_URL.to_string()),
            models: vec!["fxembed-v2-5layer".to_string()],
            detail: "HTTP 200 FxEmbed v2 public endpoint reachable ($0)".to_string(),
        },
        Ok(r) => ChannelHealth {
            id: "x_public".to_string(),
            category: "open_extractor".to_string(),
            status: HealthStatus::Degraded,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(FXEMBED_BASE_URL.to_string()),
            models: vec!["fxembed-v2-5layer".to_string()],
            detail: format!("FxEmbed v2 probe returned HTTP {}", r.status().as_u16()),
        },
        Err(e) => ChannelHealth {
            id: "x_public".to_string(),
            category: "open_extractor".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(FXEMBED_BASE_URL.to_string()),
            models: vec![],
            detail: format!("FxEmbed v2 unreachable: {}", e),
        },
    }
}

async fn probe_bilibili_public(live: bool, client: &reqwest::Client) -> ChannelHealth {
    let ep = format!("{}/x/web-interface/view", DEFAULT_BILIBILI_API_BASE);
    if !live {
        return ChannelHealth {
            id: "bilibili_public".to_string(),
            category: "open_extractor".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(0),
            endpoint: Some(ep),
            models: vec!["bilibili-web-interface".to_string()],
            detail: "$0 native Bilibili public video detail extractor (pass --live to probe)".to_string(),
        };
    }
    let t0 = Instant::now();
    let probe_url = format!("{}?bvid=BV1GJ411x7h7", ep);
    match client
        .get(&probe_url)
        .header("Referer", "https://www.bilibili.com/")
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => ChannelHealth {
            id: "bilibili_public".to_string(),
            category: "open_extractor".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec!["bilibili-web-interface".to_string()],
            detail: "HTTP 200 Bilibili public API reachable ($0)".to_string(),
        },
        Ok(r) => ChannelHealth {
            id: "bilibili_public".to_string(),
            category: "open_extractor".to_string(),
            status: HealthStatus::Degraded,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec!["bilibili-web-interface".to_string()],
            detail: format!("Bilibili public API probe returned HTTP {}", r.status().as_u16()),
        },
        Err(e) => ChannelHealth {
            id: "bilibili_public".to_string(),
            category: "open_extractor".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec![],
            detail: format!("Bilibili public API unreachable: {}", e),
        },
    }
}

pub async fn probe_tavily_with_base(
    live: bool,
    secrets: &SecretStore,
    _client: &reqwest::Client,
    api_base: &str,
) -> ChannelHealth {
    let ep = format!("{}/search", api_base.trim_end_matches('/'));
    if live && !trusted_provider_probe_url(api_base, &["api.tavily.com"], true) {
        return untrusted_probe_health("tavily", "primary_source");
    }
    let safe_client = no_redirect_probe_client();
    let client = &safe_client;
    let Some(key) = secrets.get_tavily_api_key().await else {
        return ChannelHealth {
            id: "tavily".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: Some(ep),
            models: vec![],
            detail: "missing_config: TAVILY_API_KEY not configured".to_string(),
        };
    };
    if !live {
        return ChannelHealth {
            id: "tavily".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(ep),
            models: vec!["tavily-basic".into()],
            detail: "TAVILY_API_KEY resolved in memory (pass --live to probe)".to_string(),
        };
    }
    let t0 = Instant::now();
    let payload = serde_json::json!({
        "query": "rust",
        "max_results": 1,
        "search_depth": "basic"
    });
    match client
        .post(&ep)
        .header("Authorization", format!("Bearer {}", key))
        .header("Content-Type", "application/json")
        .json(&payload)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {
            let body: Value = r.json().await.unwrap_or_default();
            let count = body
                .get("results")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            ChannelHealth {
                id: "tavily".to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::Ok,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(ep),
                models: vec!["tavily-basic".into()],
                detail: format!("HTTP 200 live Tavily search ok (results={})", count),
            }
        }
        Ok(r) if r.status().as_u16() == 401 || r.status().as_u16() == 403 => ChannelHealth {
            id: "tavily".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::LocalOrAuthFault,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec![],
            detail: format!("HTTP {} auth fault", r.status().as_u16()),
        },
        Ok(r) => ChannelHealth {
            id: "tavily".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec![],
            detail: format!("HTTP {}", r.status().as_u16()),
        },
        Err(_) => ChannelHealth {
            id: "tavily".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec![],
            detail: "Tavily endpoint unreachable".to_string(),
        },
    }
}

async fn probe_tavily(
    live: bool,
    secrets: &SecretStore,
    client: &reqwest::Client,
) -> ChannelHealth {
    probe_tavily_with_base(live, secrets, client, DEFAULT_TAVILY_API_BASE).await
}

pub async fn probe_brave_with_base(
    live: bool,
    secrets: &SecretStore,
    _client: &reqwest::Client,
    api_base: &str,
) -> ChannelHealth {
    let ep = format!("{}/res/v1/web/search", api_base.trim_end_matches('/'));
    if live && !trusted_provider_probe_url(api_base, &["api.search.brave.com"], true) {
        return untrusted_probe_health("brave", "primary_source");
    }
    let safe_client = no_redirect_probe_client();
    let client = &safe_client;
    let Some(key) = secrets.get_brave_api_key().await else {
        return ChannelHealth {
            id: "brave".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: Some(ep),
            models: vec![],
            detail: "missing_config: BRAVE_API_KEY (or BRAVE_SEARCH_API_KEY) not configured"
                .to_string(),
        };
    };
    if !live {
        return ChannelHealth {
            id: "brave".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(ep),
            models: vec!["brave-web".into()],
            detail: "BRAVE_API_KEY resolved in memory (pass --live to probe)".to_string(),
        };
    }
    let t0 = Instant::now();
    match client
        .get(&ep)
        .query(&[("q", "rust"), ("count", "1")])
        .header("X-Subscription-Token", key)
        .header("Accept", "application/json")
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {
            let body: Value = r.json().await.unwrap_or_default();
            let count = body
                .pointer("/web/results")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            ChannelHealth {
                id: "brave".to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::Ok,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(ep),
                models: vec!["brave-web".into()],
                detail: format!("HTTP 200 live Brave Search ok (results={})", count),
            }
        }
        Ok(r) if r.status().as_u16() == 401 || r.status().as_u16() == 403 => ChannelHealth {
            id: "brave".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::LocalOrAuthFault,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec![],
            detail: format!("HTTP {} auth fault", r.status().as_u16()),
        },
        Ok(r) => ChannelHealth {
            id: "brave".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec![],
            detail: format!("HTTP {}", r.status().as_u16()),
        },
        Err(_) => ChannelHealth {
            id: "brave".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec![],
            detail: "Brave Search endpoint unreachable".to_string(),
        },
    }
}

async fn probe_brave(
    live: bool,
    secrets: &SecretStore,
    client: &reqwest::Client,
) -> ChannelHealth {
    probe_brave_with_base(live, secrets, client, DEFAULT_BRAVE_API_BASE).await
}

pub async fn probe_bocha_with_base(
    live: bool,
    secrets: &SecretStore,
    _client: &reqwest::Client,
    api_base: &str,
) -> ChannelHealth {
    let ep = format!("{}/v1/web-search", api_base.trim_end_matches('/'));
    if live && !trusted_provider_probe_url(api_base, &["api.bochaai.com"], true) {
        return untrusted_probe_health("bocha", "primary_source");
    }
    let safe_client = no_redirect_probe_client();
    let client = &safe_client;
    let Some(key) = secrets.get_bocha_api_key().await else {
        return ChannelHealth {
            id: "bocha".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::OptionalUnconfigured,
            latency_ms: None,
            endpoint: Some(ep),
            models: vec![],
            detail: "optional_unconfigured: set BOCHA_API_KEY to enable optional Bocha web search"
                .to_string(),
        };
    };
    if !live {
        return ChannelHealth {
            id: "bocha".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(ep),
            models: vec!["bocha-web".into()],
            detail: "BOCHA_API_KEY resolved in memory (pass --live to probe)".to_string(),
        };
    }
    let t0 = Instant::now();
    let payload = serde_json::json!({
        "query": "rust",
        "count": 1,
        "summary": true,
        "freshness": "noLimit"
    });
    match client
        .post(&ep)
        .header("Authorization", format!("Bearer {}", key))
        .header("Content-Type", "application/json")
        .json(&payload)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {
            let body: Value = r.json().await.unwrap_or_default();
            let count = body
                .pointer("/data/webPages/value")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            ChannelHealth {
                id: "bocha".to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::Ok,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(ep),
                models: vec!["bocha-web".into()],
                detail: format!("HTTP 200 live Bocha search ok (results={})", count),
            }
        }
        Ok(r) if r.status().as_u16() == 401 || r.status().as_u16() == 403 => ChannelHealth {
            id: "bocha".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::LocalOrAuthFault,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec![],
            detail: format!("HTTP {} auth fault", r.status().as_u16()),
        },
        Ok(r) => ChannelHealth {
            id: "bocha".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec![],
            detail: format!("HTTP {}", r.status().as_u16()),
        },
        Err(_) => ChannelHealth {
            id: "bocha".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(ep),
            models: vec![],
            detail: "Bocha endpoint unreachable".to_string(),
        },
    }
}

async fn probe_bocha(
    live: bool,
    secrets: &SecretStore,
    client: &reqwest::Client,
) -> ChannelHealth {
    probe_bocha_with_base(live, secrets, client, DEFAULT_BOCHA_API_BASE).await
}

async fn probe_remote_hub_channel(
    id: &str,
    live: bool,
    remote_hub: &RemoteHubClient,
) -> Option<ChannelHealth> {
    if !remote_hub.is_configured() {
        return None;
    }
    let endpoints = remote_hub.configured_urls().iter().map(|u| masked_endpoint(u)).collect::<Vec<_>>().join(", ");
    if !live {
        return Some(ChannelHealth {
            id: id.to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(endpoints),
            models: vec!["remote_hub".into()],
            detail: "mode=remote_hub (remote wrr serve configured; pass --live to probe)"
                .to_string(),
        });
    }
    match remote_hub.probe_reachable_hub().await {
        Ok((hub_url, ms)) => Some(ChannelHealth {
            id: id.to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(ms),
            endpoint: Some(masked_endpoint(&hub_url)),
            models: vec!["remote_hub".into()],
            detail: "mode=remote_hub (reachable remote wrr serve hub)".to_string(),
        }),
        Err(RemoteHubProbeError::AuthFailed(msg)) => Some(ChannelHealth {
            id: id.to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::LocalOrAuthFault,
            latency_ms: None,
            endpoint: Some(endpoints),
            models: vec!["remote_hub".into()],
            detail: format!("mode=remote_hub auth failed ({})", msg),
        }),
        Err(RemoteHubProbeError::Unreachable(msg)) => Some(ChannelHealth {
            id: id.to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: None,
            endpoint: Some(endpoints),
            models: vec!["remote_hub".into()],
            detail: format!("mode=remote_hub unreachable (non-fatal offline fallback: {})", msg),
        }),
        Err(RemoteHubProbeError::RateLimited(msg)) => Some(ChannelHealth {
            id: id.to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: None,
            endpoint: Some(endpoints),
            models: vec!["remote_hub".into()],
            detail: format!("mode=remote_hub rate limited (non-fatal offline fallback: {})", msg),
        }),
        Err(RemoteHubProbeError::NotConfigured) => None,
    }
}

pub async fn probe_obsidian_qmd_with_local(
    live: bool,
    vault_root: Option<String>,
    qmd_bin: Option<PathBuf>,
    remote_hub: &RemoteHubClient,
) -> ChannelHealth {
    let vault_ok = vault_root
        .as_deref()
        .map(|p| Path::new(p).is_dir())
        .unwrap_or(false);
    let qmd_ok = qmd_bin.is_some();
    let collections = resolved_obsidian_collections();
    if vault_ok && !qmd_ok {
        return ChannelHealth {
            id: "obsidian_qmd".into(), category: "primary_source".into(),
            status: HealthStatus::Ok, latency_ms: None, endpoint: vault_root,
            models: collections, detail: "vault_direct_scan ready (read-only)".into(),
        };
    }
    if !vault_ok {
        if let Some(remote_h) = probe_remote_hub_channel("obsidian_qmd", live, remote_hub).await {
            return remote_h;
        }
        return ChannelHealth {
            id: "obsidian_qmd".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: vault_root,
            models: vec![],
            detail: format!(
                "vault_ok={}, qmd_bin_ok={} (set WRR_OBSIDIAN_VAULT / obsidian_vault_path or remote_serve_urls in profile.json)",
                vault_ok, qmd_ok
            ),
        };
    }
    if !live {
        return ChannelHealth {
            id: "obsidian_qmd".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: vault_root,
            models: collections,
            detail: "Obsidian vault + QMD ready (read-only)".to_string(),
        };
    }
    let t0 = Instant::now();
    let mut cmd = Command::new(qmd_bin.unwrap());
    sanitize_child_env(&mut cmd);
    cmd.args(["status"]);
    match tokio::time::timeout(std::time::Duration::from_secs(10), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => ChannelHealth {
            id: "obsidian_qmd".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: vault_root,
            models: collections,
            detail: "qmd status ok + direct read-only .md access verified".to_string(),
        },
        _ => ChannelHealth {
            id: "obsidian_qmd".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: vault_root,
            models: vec![],
            detail: "qmd status failed; vault_direct_scan ready".to_string(),
        },
    }
}

pub async fn probe_obsidian_qmd(live: bool, remote_hub: &RemoteHubClient) -> ChannelHealth {
    // Probe the first allowed root present on disk (`obsidian_vault_path`, then `obsidian_vault_roots`).
    let roots = resolved_obsidian_vault_roots();
    let vault_root = roots
        .iter()
        .find(|r| r.is_dir())
        .or_else(|| roots.first())
        .map(|r| r.to_string_lossy().to_string());
    // Isolation mode never falls back to (or probes) a remote hub for Obsidian.
    let no_hub;
    let hub = if resolved_obsidian_isolation_enabled() {
        no_hub = RemoteHubClient::disabled(SecretStore::new());
        &no_hub
    } else {
        remote_hub
    };
    probe_obsidian_qmd_with_local(live, vault_root, resolve_binary("qmd"), hub).await
}

fn format_quota_number(v: Option<f64>) -> Option<String> {
    v.map(|x| {
        if x.fract() == 0.0 {
            format!("{:.0}", x)
        } else {
            format!("{}", x)
        }
    })
}

fn github_cache_persistence_failed(base: &str, public_only: bool) -> ChannelHealth {
    let (models, detail) = if public_only {
        (
            vec!["rest-public-only".to_string()],
            "unauthenticated public-only REST cached probe failure (cache_persistence_failed; zero GITHUB_TOKEN; zero gh CLI; private repos inaccessible; no /rate_limit request issued)".to_string(),
        )
    } else {
        (
            vec!["rest-api".to_string()],
            "GitHub REST live probe skipped (cache_persistence_failed; no cooldown slot acquired; no /rate_limit request issued)".to_string(),
        )
    };
    ChannelHealth {
        id: "github".to_string(),
        category: "primary_source".to_string(),
        status: HealthStatus::Degraded,
        latency_ms: Some(0),
        endpoint: Some(base.to_string()),
        models,
        detail,
    }
}

pub async fn probe_github_with_profile(
    live: bool,
    secrets: &SecretStore,
    _client: &reqwest::Client,
    api_base: &str,
    gh_bin: Option<PathBuf>,
    profile: &crate::profile::ProfileConfig,
) -> ChannelHealth {
    let base = api_base.trim_end_matches('/');
    if live && !trusted_provider_probe_url(base, &["api.github.com"], true) {
        return untrusted_probe_health("github", "primary_source");
    }
    let safe_client = no_redirect_probe_client();
    let client = &safe_client;
    if profile.effective_github_public_only() {
        if !live {
            return ChannelHealth {
                id: "github".to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::Ok,
                latency_ms: None,
                endpoint: Some(base.to_string()),
                models: vec!["rest-public-only".to_string()],
                detail: "unauthenticated public-only REST (zero GITHUB_TOKEN; zero gh CLI; private repos inaccessible; pass --live to probe)".to_string(),
            };
        }
        let quota_cache_dir = crate::profile::resolved_quota_cache_dir_for_profile(profile);
        match crate::quota_ledger::cached_probe_reuse(
            &quota_cache_dir,
            "github",
            crate::quota_ledger::quota_now_unix_secs(),
        ) {
            Some(Ok(entry)) => {
                let rem =
                    format_quota_number(entry.remaining).unwrap_or_else(|| "unknown".to_string());
                let lim =
                    format_quota_number(entry.limit).unwrap_or_else(|| "60".to_string());
                return ChannelHealth {
                    id: "github".to_string(),
                    category: "primary_source".to_string(),
                    status: HealthStatus::Ok,
                    latency_ms: Some(0),
                    endpoint: Some(base.to_string()),
                    models: vec!["rest-public-only".to_string()],
                    detail: format!(
                        "unauthenticated public-only REST ok (zero GITHUB_TOKEN; zero gh CLI; private repos inaccessible; core_remaining={}/{})",
                        rem, lim
                    ),
                };
            }
            Some(Err(code)) => {
                return ChannelHealth {
                    id: "github".to_string(),
                    category: "primary_source".to_string(),
                    status: HealthStatus::Degraded,
                    latency_ms: Some(0),
                    endpoint: Some(base.to_string()),
                    models: vec!["rest-public-only".to_string()],
                    detail: format!(
                        "unauthenticated public-only REST cached probe failure ({}; zero GITHUB_TOKEN; zero gh CLI; private repos inaccessible)",
                        code
                    ),
                };
            }
            None => {
                if !crate::quota_ledger::quota_cache_writable(&quota_cache_dir) {
                    return github_cache_persistence_failed(base, true);
                }
            }
        }
        let t0 = Instant::now();
        let url = format!("{}/rate_limit", base);
        return match client
            .get(&url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header("User-Agent", GITHUB_USER_AGENT)
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => {
                let body: Value = r.json().await.unwrap_or_default();
                let rem = body
                    .pointer("/resources/core/remaining")
                    .and_then(|v| v.as_u64())
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                let lim = body
                    .pointer("/resources/core/limit")
                    .and_then(|v| v.as_u64())
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "60".to_string());
                ChannelHealth {
                    id: "github".to_string(),
                    category: "primary_source".to_string(),
                    status: HealthStatus::Ok,
                    latency_ms: Some(t0.elapsed().as_millis() as u64),
                    endpoint: Some(base.to_string()),
                    models: vec!["rest-public-only".to_string()],
                    detail: format!(
                        "unauthenticated public-only REST ok (zero GITHUB_TOKEN; zero gh CLI; private repos inaccessible; core_remaining={}/{})",
                        rem, lim
                    ),
                }
            }
            Ok(r) if r.status().as_u16() == 403 || r.status().as_u16() == 429 => ChannelHealth {
                id: "github".to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::Degraded,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(base.to_string()),
                models: vec!["rest-public-only".to_string()],
                detail: format!(
                    "unauthenticated public-only REST rate-limited (HTTP {}; zero GITHUB_TOKEN; zero gh CLI; private repos inaccessible)",
                    r.status().as_u16()
                ),
            },
            _ => ChannelHealth {
                id: "github".to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::UpstreamError,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(base.to_string()),
                models: vec!["rest-public-only".to_string()],
                detail: "unauthenticated public-only REST unreachable/error (zero GITHUB_TOKEN; zero gh CLI; private repos inaccessible)".to_string(),
            },
        };
    }

    let token = secrets.get_github_token().await;
    if let Some(tok) = token {
        if !live {
            let mut models = vec!["rest-api".to_string()];
            if gh_bin.is_some() {
                models.push("gh-cli".to_string());
            }
            return ChannelHealth {
                id: "github".to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::Ok,
                latency_ms: None,
                endpoint: Some(base.to_string()),
                models,
                detail: "GITHUB_TOKEN/GH_TOKEN resolved in memory (REST direct mode; pass --live to probe)".to_string(),
            };
        }
        let t0 = Instant::now();
        let mut rest_ok = false;
        let mut rest_auth_fault = false;
        let mut last_status: Option<u16> = None;
        let quota_cache_dir = crate::profile::resolved_quota_cache_dir_for_profile(profile);
        if crate::quota_ledger::cached_probe_reuse(
            &quota_cache_dir,
            "github",
            crate::quota_ledger::quota_now_unix_secs(),
        )
        .is_none()
            && !crate::quota_ledger::quota_cache_writable(&quota_cache_dir)
        {
            return github_cache_persistence_failed(base, false);
        }
        for path in ["user", "rate_limit"] {
            if path == "rate_limit" {
                match crate::quota_ledger::cached_probe_reuse(
                    &quota_cache_dir,
                    "github",
                    crate::quota_ledger::quota_now_unix_secs(),
                ) {
                    Some(Ok(_)) => {
                        rest_ok = true;
                        break;
                    }
                    Some(Err(_)) => {
                        // The active refresh already probed /rate_limit; reuse its failure
                        // instead of issuing a duplicate request in the same doctor run.
                        last_status = Some(429);
                        break;
                    }
                    None => {}
                }
            }
            let url = format!("{}/{}", base, path);
            match client
                .get(&url)
                .header("Authorization", format!("Bearer {}", tok))
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .header("User-Agent", GITHUB_USER_AGENT)
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => {
                    rest_ok = true;
                    break;
                }
                Ok(r) => {
                    let code = r.status().as_u16();
                    last_status = Some(code);
                    if code == 401 {
                        rest_auth_fault = true;
                        break;
                    }
                    // 403 on /user can happen with scoped fine-grained tokens; retry /rate_limit
                }
                Err(_) => {}
            }
        }
        if rest_ok {
            return ChannelHealth {
                id: "github".to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::Ok,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(base.to_string()),
                models: vec!["rest-api".to_string()],
                detail: "GitHub REST auth ok (rest_auth_ok=true)".to_string(),
            };
        }
        // If REST auth failed or errored and no gh CLI is installed, report exact status
        if gh_bin.is_none() {
            let (status, detail) = if rest_auth_fault || last_status == Some(403) {
                (
                    HealthStatus::LocalOrAuthFault,
                    format!(
                        "GitHub REST auth failed (rest_auth_ok=false, HTTP {})",
                        last_status.unwrap_or(401)
                    ),
                )
            } else {
                (
                    HealthStatus::UpstreamError,
                    format!(
                        "GitHub REST probe unreachable/error (rest_auth_ok=false, HTTP {:?})",
                        last_status
                    ),
                )
            };
            return ChannelHealth {
                id: "github".to_string(),
                category: "primary_source".to_string(),
                status,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(base.to_string()),
                models: vec![],
                detail,
            };
        }
    }

    let Some(gh_path) = gh_bin else {
        return ChannelHealth {
            id: "github".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: Some(base.to_string()),
            models: vec![],
            detail: "gh CLI not installed and no GITHUB_TOKEN/GH_TOKEN in SecretStore".to_string(),
        };
    };
    if !live {
        return ChannelHealth {
            id: "github".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(base.to_string()),
            models: vec!["gh-cli".to_string()],
            detail: "gh CLI present".to_string(),
        };
    }
    let t0 = Instant::now();
    let mut cmd = Command::new(&gh_path);
    sanitize_child_env(&mut cmd);
    cmd.args(["auth", "status"]);
    match tokio::time::timeout(std::time::Duration::from_secs(10), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => ChannelHealth {
            id: "github".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(base.to_string()),
            models: vec!["gh-cli".to_string()],
            detail: "gh auth status ok".to_string(),
        },
        _ => ChannelHealth {
            id: "github".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::LocalOrAuthFault,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(base.to_string()),
            models: vec![],
            detail: "gh auth status failed (set GITHUB_TOKEN/GH_TOKEN or run `gh auth login`)".to_string(),
        },
    }
}

pub async fn probe_github_with_base(
    live: bool,
    secrets: &SecretStore,
    client: &reqwest::Client,
    api_base: &str,
    gh_bin: Option<PathBuf>,
) -> ChannelHealth {
    let profile = secrets
        .profile_override()
        .unwrap_or_else(crate::profile::load_profile);
    probe_github_with_profile(live, secrets, client, api_base, gh_bin, &profile).await
}

async fn probe_github(
    live: bool,
    secrets: &SecretStore,
    client: &reqwest::Client,
    profile: &crate::profile::ProfileConfig,
    refresh_persist_failed: bool,
) -> ChannelHealth {
    if live && refresh_persist_failed {
        return github_cache_persistence_failed(
            DEFAULT_GITHUB_API_BASE,
            profile.effective_github_public_only(),
        );
    }
    let gh_bin = if profile.effective_github_public_only() {
        None
    } else {
        resolve_binary("gh")
    };
    probe_github_with_profile(live, secrets, client, DEFAULT_GITHUB_API_BASE, gh_bin, profile).await
}

async fn probe_academic(live: bool, client: &reqwest::Client) -> ChannelHealth {
    let ep = "https://api.openalex.org/works + https://export.arxiv.org/api/query";
    if !live {
        return ChannelHealth {
            id: "academic".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(ep.to_string()),
            models: vec!["openalex".into(), "arxiv".into()],
            detail: "OpenAlex + arXiv public REST APIs".to_string(),
        };
    }
    let t0 = Instant::now();
    let oa = client
        .get("https://api.openalex.org/works?search=rust&per-page=1")
        .send()
        .await;
    let ax = client
        .get("https://export.arxiv.org/api/query?search_query=all:rust&max_results=1")
        .send()
        .await;
    let oa_ok = oa.map(|r| r.status().is_success()).unwrap_or(false);
    let ax_ok = ax.map(|r| r.status().is_success()).unwrap_or(false);
    let status = if oa_ok && ax_ok {
        HealthStatus::Ok
    } else if oa_ok || ax_ok {
        HealthStatus::Degraded
    } else {
        HealthStatus::UpstreamError
    };
    ChannelHealth {
        id: "academic".to_string(),
        category: "primary_source".to_string(),
        status,
        latency_ms: Some(t0.elapsed().as_millis() as u64),
        endpoint: Some(ep.to_string()),
        models: vec!["openalex".into(), "arxiv".into()],
        detail: format!("openalex_ok={}, arxiv_ok={}", oa_ok, ax_ok),
    }
}

async fn probe_mcporter(live: bool, disabled: &[String]) -> Vec<ChannelHealth> {
    let bin = resolve_binary("mcporter");
    let catalog_path = resolved_mcporter_catalog_path();
    let catalog_str = catalog_path.to_string_lossy().to_string();
    let catalog_ok = catalog_path.is_file();
    let all_targets = [
        "context7",
        "tikhub-xiaohongshu",
        "tikhub-bilibili",
        "tikhub-zhihu",
        "tikhub-reddit",
        "tikhub-twitter",
        "tikhub-youtube",
    ];
    // Disabled servers are never listed live; they are reported as disabled by `run_doctor`.
    let mut out_disabled: Vec<ChannelHealth> = Vec::new();
    let targets: Vec<&str> = all_targets
        .iter()
        .copied()
        .filter(|id| {
            let off = is_source_disabled_in(disabled, id);
            if off {
                out_disabled.push(disabled_channel(id, "primary_source"));
            }
            !off
        })
        .collect();
    let mut out = probe_mcporter_targets(live, bin, catalog_str, catalog_ok, &targets).await;
    out.extend(out_disabled);
    out
}

const MCPORTER_CATALOG_REGISTERED_DETAIL: &str =
    "registered in mcporter catalog (offline injection)";
const MCPORTER_LIVE_HANDSHAKE_OK_DETAIL: &str =
    "mcporter live handshake ok (offline injection)";

fn classify_mcporter_error(stderr: &str) -> HealthStatus {
    if stderr.contains("SOPS")
        || stderr.contains("401")
        || stderr.contains("auth")
        || stderr.contains("blocked ")
    {
        HealthStatus::LocalOrAuthFault
    } else {
        HealthStatus::UpstreamError
    }
}

async fn probe_mcporter_targets(
    live: bool,
    bin: Option<PathBuf>,
    catalog_str: String,
    catalog_ok: bool,
    targets: &[&str],
) -> Vec<ChannelHealth> {
    let Some(bin_path) = bin else {
        return targets
            .iter()
            .map(|id| ChannelHealth {
                id: (*id).to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::MissingConfig,
                latency_ms: None,
                endpoint: Some(catalog_str.clone()),
                models: vec![],
                detail: "mcporter binary not found on PATH".to_string(),
            })
            .collect();
    };
    if !catalog_ok {
        return targets
            .iter()
            .map(|id| ChannelHealth {
                id: (*id).to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::MissingConfig,
                latency_ms: None,
                endpoint: Some(catalog_str.clone()),
                models: vec![],
                detail: "mcporter catalog.json missing".to_string(),
            })
            .collect();
    }
    if !live {
        return targets
            .iter()
            .map(|id| ChannelHealth {
                id: (*id).to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::Ok,
                latency_ms: None,
                endpoint: Some(catalog_str.clone()),
                models: vec![],
                detail: MCPORTER_CATALOG_REGISTERED_DETAIL.to_string(),
            })
            .collect();
    }

    // Live probe concurrently with mcporter list <server>
    let bin_ref = &bin_path;
    let cat_ref = &catalog_str;
    let futs = targets.iter().map(|srv| async move {
        let t0 = Instant::now();
        let mut cmd = Command::new(bin_ref);
        sanitize_child_env(&mut cmd);
        cmd.args(["--config", cat_ref.as_str(), "list", srv]);
        match tokio::time::timeout(std::time::Duration::from_secs(15), cmd.output()).await {
            Ok(Ok(out)) if out.status.success() => ChannelHealth {
                id: (*srv).to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::Ok,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(cat_ref.clone()),
                models: vec![],
                detail: MCPORTER_LIVE_HANDSHAKE_OK_DETAIL.to_string(),
            },
            Ok(Ok(out)) => {
                let err = String::from_utf8_lossy(&out.stderr);
                let status = classify_mcporter_error(&err);
                ChannelHealth {
                    id: (*srv).to_string(),
                    category: "primary_source".to_string(),
                    status,
                    latency_ms: Some(t0.elapsed().as_millis() as u64),
                    endpoint: Some(cat_ref.clone()),
                    models: vec![],
                    detail: format!("mcporter list failed (rc={:?})", out.status.code()),
                }
            }
            _ => ChannelHealth {
                id: (*srv).to_string(),
                category: "primary_source".to_string(),
                status: HealthStatus::UpstreamError,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                endpoint: Some(cat_ref.clone()),
                models: vec![],
                detail: "mcporter list timed out".to_string(),
            },
        }
    });
    futures::future::join_all(futs).await
}

pub async fn probe_linear(
    live: bool,
    secrets: &SecretStore,
    client: &reqwest::Client,
    remote_hub: &RemoteHubClient,
) -> ChannelHealth {
    let linear_bin = resolve_binary("linear");
    let orca_bin = resolve_orca_binary();
    let has_key = secrets.get_linear_api_key().await.is_some();
    let has_linear_cli = linear_bin.is_some();
    let has_orca = orca_bin.is_some();
    let orca_str = orca_bin
        .as_ref()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "orca".to_string());

    if !has_key && !has_linear_cli && !has_orca {
        if let Some(remote_h) = probe_remote_hub_channel("linear", live, remote_hub).await {
            return remote_h;
        }
        return ChannelHealth {
            id: "linear".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: Some("https://api.linear.app/graphql".to_string()),
            models: vec![],
            detail: "missing LINEAR_API_KEY, linear CLI, orca CLI, and remote_serve_urls".to_string(),
        };
    }
    if !live {
        return ChannelHealth {
            id: "linear".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(if has_key {
                "https://api.linear.app/graphql".to_string()
            } else {
                orca_str
            }),
            models: vec!["graphql".into(), "linear-cli".into(), "orca-linear".into()],
            detail: format!(
                "ready (api_key={}, linear_cli={}, orca_cli={})",
                has_key, has_linear_cli, has_orca
            ),
        };
    }

    let t0 = Instant::now();
    if let Some(key) = secrets.get_linear_api_key().await {
        if let Ok(r) = client
            .post("https://api.linear.app/graphql")
            .header("Authorization", key)
            .json(&serde_json::json!({ "query": "{ viewer { id name } }" }))
            .send()
            .await
        {
            if r.status().is_success() {
                return ChannelHealth {
                    id: "linear".to_string(),
                    category: "primary_source".to_string(),
                    status: HealthStatus::Ok,
                    latency_ms: Some(t0.elapsed().as_millis() as u64),
                    endpoint: Some("https://api.linear.app/graphql".to_string()),
                    models: vec!["graphql".into()],
                    detail: "Linear GraphQL live auth ok".to_string(),
                };
            }
        }
    }

    if has_orca {
        let mut cmd = Command::new(&orca_str);
        sanitize_child_env(&mut cmd);
        cmd.args(["linear", "search", "WRR", "--limit", "1", "--json"]);
        if let Ok(Ok(out)) = tokio::time::timeout(std::time::Duration::from_secs(12), cmd.output()).await {
            if out.status.success() {
                return ChannelHealth {
                    id: "linear".to_string(),
                    category: "primary_source".to_string(),
                    status: HealthStatus::Ok,
                    latency_ms: Some(t0.elapsed().as_millis() as u64),
                    endpoint: Some(orca_str),
                    models: vec!["orca-linear".into()],
                    detail: "orca linear search live probe ok".to_string(),
                };
            }
        }
    }

    if let Some(remote_h) = probe_remote_hub_channel("linear", live, remote_hub).await {
        return remote_h;
    }

    ChannelHealth {
        id: "linear".to_string(),
        category: "primary_source".to_string(),
        status: HealthStatus::LocalOrAuthFault,
        latency_ms: Some(t0.elapsed().as_millis() as u64),
        endpoint: Some(orca_str),
        models: vec![],
        detail: "Linear live probe failed (no LINEAR_API_KEY and orca linear failed)".to_string(),
    }
}

async fn probe_packages(live: bool, client: &reqwest::Client) -> ChannelHealth {
    let ep = "https://crates.io/api/v1/crates + https://pypi.org/pypi + https://registry.npmjs.org";
    if !live {
        return ChannelHealth {
            id: "packages".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(ep.to_string()),
            models: vec!["crates.io".into(), "pypi".into(), "npm".into()],
            detail: "Official zero-key REST package registries".to_string(),
        };
    }
    let t0 = Instant::now();
    let (cr, py, np) = tokio::join!(
        client.get("https://crates.io/api/v1/crates/serde").send(),
        client.get("https://pypi.org/pypi/requests/json").send(),
        client.get("https://registry.npmjs.org/typescript").send()
    );
    let cr_ok = cr.map(|r| r.status().is_success()).unwrap_or(false);
    let py_ok = py.map(|r| r.status().is_success()).unwrap_or(false);
    let np_ok = np.map(|r| r.status().is_success()).unwrap_or(false);
    let status = if cr_ok && py_ok && np_ok {
        HealthStatus::Ok
    } else if cr_ok || py_ok || np_ok {
        HealthStatus::Degraded
    } else {
        HealthStatus::UpstreamError
    };
    ChannelHealth {
        id: "packages".to_string(),
        category: "primary_source".to_string(),
        status,
        latency_ms: Some(t0.elapsed().as_millis() as u64),
        endpoint: Some(ep.to_string()),
        models: vec!["crates.io".into(), "pypi".into(), "npm".into()],
        detail: format!("crates_ok={}, pypi_ok={}, npm_ok={}", cr_ok, py_ok, np_ok),
    }
}

async fn probe_opencli(live: bool) -> ChannelHealth {
    let Some(bin_path) = resolve_binary("opencli") else {
        return ChannelHealth {
            id: "opencli".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: Some("opencli".to_string()),
            models: vec!["tier_a:public_http".into()],
            detail: "opencli binary not found on PATH (Tier A public HTTP)".to_string(),
        };
    };
    let bin = bin_path.to_string_lossy().to_string();
    let tier_a_models = vec![
        "tier_a:public_http".into(),
        "hackernews".into(),
        "v2ex".into(),
        "wikipedia".into(),
        "arxiv".into(),
        "stackoverflow".into(),
        "crates".into(),
        "npm".into(),
        "substack".into(),
        "bluesky".into(),
    ];
    if !live {
        return ChannelHealth {
            id: "opencli".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(bin),
            models: tier_a_models,
            detail: "opencli Tier A anonymous public HTTP adapters ready (browser=false; Tier C blocked)".to_string(),
        };
    }
    let t0 = Instant::now();
    let mut cmd = Command::new(&bin);
    sanitize_child_env(&mut cmd);
    cmd.args(["hackernews", "top", "--limit", "1", "-f", "json"]);
    match tokio::time::timeout(std::time::Duration::from_secs(12), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => ChannelHealth {
            id: "opencli".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(bin),
            models: tier_a_models,
            detail: "opencli Tier A public HTTP probe ok (hackernews top, browser=false)".to_string(),
        },
        _ => ChannelHealth {
            id: "opencli".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Degraded,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(bin),
            models: vec!["tier_a:public_http".into()],
            detail: "opencli Tier A probe failed or timed out".to_string(),
        },
    }
}

/// Offline readiness check for Tier B `opencli:weixin` (zero browser launch during doctor).
pub fn probe_opencli_weixin_with_profile(
    profile: &crate::profile::ProfileConfig,
    opencli_bin: Option<PathBuf>,
) -> ChannelHealth {
    let disabled = crate::profile::normalize_source_ids(profile.disabled_sources.clone());
    if is_source_disabled_in(&disabled, "opencli:weixin") {
        return disabled_channel("opencli:weixin", "primary_source");
    }
    if !profile.allows_opencli_weixin() {
        return ChannelHealth {
            id: "opencli:weixin".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Disabled,
            latency_ms: None,
            endpoint: Some("opencli weixin search".to_string()),
            models: vec!["tier_b:public_browser".into(), "weixin:search".into()],
            detail: "Tier B public browser adapter hard-blocked in isolated profile (allow_opencli_weixin_in_isolated=false)".to_string(),
        };
    }
    let Some(bin_path) = opencli_bin else {
        return ChannelHealth {
            id: "opencli:weixin".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: Some("opencli weixin search".to_string()),
            models: vec!["tier_b:public_browser".into()],
            detail: "opencli binary not found on PATH (Tier B public browser)".to_string(),
        };
    };
    let detail = if profile.is_isolated() {
        "Tier B public browser adapter ready (isolated opt-in; weixin search --site-session ephemeral; zero host browser cookies; zero live browser probe; weixin download excluded)"
    } else {
        "Tier B public browser adapter ready (weixin search --site-session ephemeral; zero live browser probe; weixin download excluded)"
    };
    ChannelHealth {
        id: "opencli:weixin".to_string(),
        category: "primary_source".to_string(),
        status: HealthStatus::Ok,
        latency_ms: Some(0),
        endpoint: Some(bin_path.to_string_lossy().to_string()),
        models: vec!["tier_b:public_browser".into(), "weixin:search".into()],
        detail: detail.to_string(),
    }
}

async fn probe_opencli_weixin(profile: &crate::profile::ProfileConfig) -> ChannelHealth {
    probe_opencli_weixin_with_profile(profile, resolve_binary("opencli"))
}

fn probe_free_https_ready(id: &str, endpoint: &str, detail: &str) -> ChannelHealth {
    ChannelHealth {
        id: id.to_string(),
        category: "primary_source".to_string(),
        status: HealthStatus::Ok,
        latency_ms: Some(0),
        endpoint: Some(endpoint.to_string()),
        models: vec![],
        detail: detail.to_string(),
    }
}

async fn probe_tikhub_douyin() -> ChannelHealth {
    let catalog_path = resolved_mcporter_catalog_path();
    let catalog_str = catalog_path.to_string_lossy().to_string();
    if resolve_binary("mcporter").is_none() {
        return ChannelHealth {
            id: "tikhub-douyin".to_string(),
            category: "open_extractor".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: Some(catalog_str),
            models: vec![],
            detail: "mcporter binary not found on PATH (offline check; zero paid probes)".to_string(),
        };
    }
    if !catalog_path.is_file() {
        return ChannelHealth {
            id: "tikhub-douyin".to_string(),
            category: "open_extractor".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: Some(catalog_str),
            models: vec![],
            detail: "mcporter catalog.json missing (offline check; zero paid probes)".to_string(),
        };
    }
    if crate::sources::mcporter::mcporter_catalog_has_official_server(
        &catalog_path,
        "tikhub-douyin",
        crate::sources::mcporter::TIKHUB_DOUYIN_MCP_ENDPOINT,
    ) {
        ChannelHealth {
            id: "tikhub-douyin".to_string(),
            category: "open_extractor".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(0),
            endpoint: Some(crate::sources::mcporter::TIKHUB_DOUYIN_MCP_ENDPOINT.to_string()),
            models: vec!["douyin_web_fetch_one_video".into()],
            detail: "mcporter catalog entry pinned to official HTTPS endpoint (offline check; paid, requires --allow-paid-extract; zero paid probes)".to_string(),
        }
    } else {
        ChannelHealth {
            id: "tikhub-douyin".to_string(),
            category: "open_extractor".to_string(),
            status: HealthStatus::OptionalUnconfigured,
            latency_ms: Some(0),
            endpoint: Some(catalog_str),
            models: vec![],
            detail: "tikhub-douyin entry absent or not pinned to official HTTPS endpoint (offline check; zero paid probes)".to_string(),
        }
    }
}

/// Offline readiness check for paid `tikhub-wechat` extractor (zero paid probes even under `--live`).
async fn probe_tikhub_wechat() -> ChannelHealth {
    let catalog_path = resolved_mcporter_catalog_path();
    let catalog_str = catalog_path.to_string_lossy().to_string();
    if resolve_binary("mcporter").is_none() {
        return ChannelHealth {
            id: "tikhub-wechat".to_string(),
            category: "open_extractor".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: Some(catalog_str),
            models: vec![],
            detail: "mcporter binary not found on PATH (offline check; zero paid probes)".to_string(),
        };
    }
    if !catalog_path.is_file() {
        return ChannelHealth {
            id: "tikhub-wechat".to_string(),
            category: "open_extractor".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: Some(catalog_str),
            models: vec![],
            detail: "mcporter catalog.json missing (offline check; zero paid probes)".to_string(),
        };
    }
    if crate::sources::mcporter::mcporter_catalog_has_server(&catalog_path, "tikhub-wechat") {
        ChannelHealth {
            id: "tikhub-wechat".to_string(),
            category: "open_extractor".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(0),
            endpoint: Some(catalog_str),
            models: vec!["wechat_mp_v2_fetch_article_detail_h5".into()],
            detail: "mcporter catalog entry present (offline check; paid, requires --allow-paid-extract; zero paid probes)".to_string(),
        }
    } else {
        ChannelHealth {
            id: "tikhub-wechat".to_string(),
            category: "open_extractor".to_string(),
            status: HealthStatus::OptionalUnconfigured,
            latency_ms: Some(0),
            endpoint: Some(catalog_str),
            models: vec![],
            detail: "tikhub-wechat entry absent from mcporter catalog (offline check; zero paid probes)".to_string(),
        }
    }
}

async fn probe_agent_reach(live: bool) -> ChannelHealth {
    let Some(bin_path) = resolve_binary("agent-reach") else {
        return ChannelHealth {
            id: "agent_reach".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::MissingConfig,
            latency_ms: None,
            endpoint: Some("agent-reach".to_string()),
            models: vec![],
            detail: "agent-reach binary not found on PATH".to_string(),
        };
    };
    let bin = bin_path.to_string_lossy().to_string();
    if !live {
        return ChannelHealth {
            id: "agent_reach".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(bin),
            models: vec!["youtube".into(), "bilibili".into(), "v2ex".into(), "web".into()],
            detail: "agent-reach present (non-interactive CLI channels)".to_string(),
        };
    }
    let t0 = Instant::now();
    let mut cmd = Command::new(&bin);
    sanitize_child_env(&mut cmd);
    cmd.args(["channels"]);
    match tokio::time::timeout(std::time::Duration::from_secs(10), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => ChannelHealth {
            id: "agent_reach".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(bin),
            models: vec!["youtube".into(), "bilibili".into(), "v2ex".into(), "web".into()],
            detail: "agent-reach channels ok".to_string(),
        },
        _ => ChannelHealth {
            id: "agent_reach".to_string(),
            category: "primary_source".to_string(),
            status: HealthStatus::LocalOrAuthFault,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(bin),
            models: vec![],
            detail: "agent-reach channels probe failed".to_string(),
        },
    }
}

async fn probe_sag(live: bool, secrets: &SecretStore, lan_client: &reqwest::Client) -> ChannelHealth {
    let Some(url) = secrets.get_sag_url().await else {
        return ChannelHealth {
            id: "sag".to_string(),
            category: "optional_local".to_string(),
            status: HealthStatus::OptionalUnconfigured,
            latency_ms: None,
            endpoint: None,
            models: vec![],
            detail: "optional_unconfigured: set WRR_SAG_URL to enable Zleap-AI/SAG read-only slot".to_string(),
        };
    };
    if !live {
        return ChannelHealth {
            id: "sag".to_string(),
            category: "optional_local".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(url),
            models: vec!["sag-readonly".into()],
            detail: "WRR_SAG_URL configured (shared obsidian source_family dedup enabled)".to_string(),
        };
    }
    if !trusted_official_probe_url(&url) {
        return untrusted_probe_health("sag", "optional_local");
    }
    let t0 = Instant::now();
    match lan_client.get(&url).send().await {
        Ok(r) if r.status().as_u16() < 500 => ChannelHealth {
            id: "sag".to_string(),
            category: "optional_local".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(url),
            models: vec!["sag-readonly".into()],
            detail: format!("SAG endpoint reachable (HTTP {})", r.status().as_u16()),
        },
        _ => ChannelHealth {
            id: "sag".to_string(),
            category: "optional_local".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(url),
            models: vec![],
            detail: "WRR_SAG_URL unreachable".to_string(),
        },
    }
}

async fn probe_hindsight(live: bool, lan_client: &reqwest::Client) -> ChannelHealth {
    if !HindsightAdapter::is_enabled() {
        return ChannelHealth {
            id: "hindsight".to_string(),
            category: "optional_local".to_string(),
            status: HealthStatus::OptionalUnconfigured,
            latency_ms: None,
            endpoint: Some(HindsightAdapter::base_url()),
            models: vec![],
            detail: "optional_unconfigured: disabled by default per ADR-R06 (set WRR_ENABLE_HINDSIGHT=1 to opt in)".to_string(),
        };
    }
    let url = HindsightAdapter::base_url();
    if !live {
        return ChannelHealth {
            id: "hindsight".to_string(),
            category: "optional_local".to_string(),
            status: HealthStatus::Ok,
            latency_ms: None,
            endpoint: Some(url),
            models: vec!["hindsight-readonly".into()],
            detail: "WRR_ENABLE_HINDSIGHT=1 opt-in enabled".to_string(),
        };
    }
    if !trusted_official_probe_url(&url) {
        return untrusted_probe_health("hindsight", "optional_local");
    }
    let t0 = Instant::now();
    match lan_client.get(format!("{}/health", url.trim_end_matches('/'))).send().await {
        Ok(r) if r.status().is_success() => ChannelHealth {
            id: "hindsight".to_string(),
            category: "optional_local".to_string(),
            status: HealthStatus::Ok,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(url),
            models: vec!["hindsight-readonly".into()],
            detail: "Hindsight /health ok".to_string(),
        },
        _ => ChannelHealth {
            id: "hindsight".to_string(),
            category: "optional_local".to_string(),
            status: HealthStatus::UpstreamError,
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            endpoint: Some(url),
            models: vec![],
            detail: "Hindsight endpoint unreachable".to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcporter_error_classification_and_neutral_labels() {
        for err in [
            "blocked expired",
            "blocked revoked",
            "blocked stopped",
            "blocked offline",
            "local offline bridge: blocked expired",
            "SOPS decryption failed",
            "HTTP 401 Unauthorized",
            "invalid auth token",
        ] {
            assert_eq!(
                classify_mcporter_error(err),
                HealthStatus::LocalOrAuthFault,
                "expected LocalOrAuthFault for: {err}"
            );
        }

        for err in ["503 Service Unavailable", "connection reset by peer"] {
            assert_eq!(
                classify_mcporter_error(err),
                HealthStatus::UpstreamError,
                "expected UpstreamError for: {err}"
            );
        }

        assert_eq!(
            MCPORTER_CATALOG_REGISTERED_DETAIL,
            "registered in mcporter catalog (offline injection)"
        );
        assert!(MCPORTER_CATALOG_REGISTERED_DETAIL.contains("offline injection"));
        assert!(!MCPORTER_CATALOG_REGISTERED_DETAIL.contains("SOPS+age"));

        assert_eq!(
            MCPORTER_LIVE_HANDSHAKE_OK_DETAIL,
            "mcporter live handshake ok (offline injection)"
        );
        assert!(MCPORTER_LIVE_HANDSHAKE_OK_DETAIL.contains("offline injection"));
        assert!(!MCPORTER_LIVE_HANDSHAKE_OK_DETAIL.contains("SOPS+age"));
    }

    #[test]
    fn r2_doctor_monid_gate_blocks_isolated_and_disabled() {
        let none: &[String] = &[];
        assert!(monid_doctor_probe_live(true, false, none));
        assert!(!monid_doctor_probe_live(false, false, none));
        assert!(!monid_doctor_probe_live(true, true, none));
        let disabled = vec!["monid".to_string()];
        assert!(!monid_doctor_probe_live(true, false, &disabled));
    }

    #[tokio::test]
    async fn probe_mcporter_targets_non_live_uses_neutral_offline_injection_label() {
        let results = probe_mcporter_targets(
            false,
            Some(PathBuf::from("/usr/bin/true")),
            "/tmp/catalog.json".to_string(),
            true,
            &["context7"],
        )
        .await;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].status, HealthStatus::Ok);
        assert_eq!(results[0].detail, MCPORTER_CATALOG_REGISTERED_DETAIL);
        assert!(results[0].detail.contains("offline injection"));
        assert!(!results[0].detail.contains("SOPS+age"));
    }
}
