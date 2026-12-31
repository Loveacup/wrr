//! Web-ready status contract (`wrr.status.v1`), compatible with Home vNext Snapshot Envelope v1.
//!
//! Honest numbers invariant: `attempts == 0` MUST report `state: "configured_untested"`
//! and `rolling_24h.ok_rate: null` (NEVER fake 100%).
//! Zero-privacy invariant: NEVER emits API keys, tokens, queries, URLs, titles, or local user paths.

use crate::channels::{BillingMode, ChannelsState, GroupConfig};
use crate::health_ledger::{
    active_limit_notice_for, compute_rolling_24h, load_bridge_freshness, load_health_ledger,
    load_limit_notices, now_epoch_ms, Rolling24hStats,
};
use crate::profile::{is_source_disabled_in, normalize_source_ids, resolve_binary, ProfileConfig};
use crate::provider::load_provider_runtime_readonly;
use crate::secrets::SecretStore;
use crate::sources::web_extract::webxtract_readiness;
use crate::types::now_rfc3339;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusView {
    Summary,
    Full,
}

impl StatusView {
    pub fn from_str_opt(raw: Option<&str>) -> anyhow::Result<Self> {
        match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            None | Some("") | Some("full") => Ok(Self::Full),
            Some("summary") => Ok(Self::Summary),
            Some(other) => anyhow::bail!("unknown status view '{}'; expected summary|full", other),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusSummary {
    pub active_verified: usize,
    pub configured_untested: usize,
    pub degraded: usize,
    pub cooldown_429: usize,
    pub quota_exhausted: usize,
    pub empty_shell: usize,
    pub disabled: usize,
    pub missing_config: usize,
    pub total_providers: usize,
    pub total_groups: usize,
    pub healthy_groups: usize,
    pub failover_groups: usize,
    pub degraded_groups: usize,
    pub down_groups: usize,
    pub default_paid_locked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupMemberStatus {
    pub provider_id: String,
    pub state: String,
    pub priority: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupStatus {
    pub id: String,
    pub name: String,
    pub routing: String,
    pub state: String, // "healthy" | "failover" | "degraded" | "down"
    pub active_primary: Option<String>,
    pub members: Vec<GroupMemberStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderStatus {
    pub id: String,
    pub kind: String,
    pub billing: String,
    pub quota_group: String,
    pub state: String,
    pub cooldown_until: Option<String>,
    pub rolling_24h: Rolling24hStats,
    pub last_ok_at: Option<String>,
    pub last_error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaBucketStatus {
    pub state: String,
    pub cooldown_until: Option<String>,
    pub attempts_24h: u64,
    pub remaining: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balance_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_credit_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credits_used: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched_at: Option<String>,
    #[serde(default)]
    pub stale: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_pool: Option<crate::quota_ledger::MonidFreePool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractChainEntry {
    pub id: String,
    pub ready: bool,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeTopology {
    pub configured: bool,
    pub healthy: bool,
    pub adapters_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiCapabilities {
    pub readonly_status_api: bool,
    pub config_revision_etag: bool,
    pub admin_api_reserved: String,
    pub standalone_ui_mount_reserved: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusTopology {
    pub role: String, // "hub" | "edge"
    pub remote_upstreams: Vec<String>,
    pub extract_chain: Vec<ExtractChainEntry>,
    pub bridge: BridgeTopology,
    pub ui_capabilities: UiCapabilities,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReport {
    pub schema_version: String,
    pub produced_at: String,
    pub source: String,
    pub version: String,
    pub stale: bool,
    pub config_revision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_reload_error: Option<String>,
    pub summary: StatusSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<GroupStatus>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub providers: Option<Vec<ProviderStatus>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quotas: Option<BTreeMap<String, QuotaBucketStatus>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub topology: Option<StatusTopology>,
    /// Privacy-safe per-subject usage/cost summary from the append-only M2 ledger.
    #[serde(default)]
    pub usage_summary: crate::usage_ledger::UsageSummary,
    #[serde(default)]
    pub cost_summary: crate::usage_ledger::CostSummary,
}


/// Pure whitelist sanitizer for every display label in CLI/HTTP full status. The entire label
/// is accepted verbatim only when it is a bounded safe identifier/group slug/built-in
/// adapter:subtool form and contains no URL, path, credential, percent/base64 marker, traversal,
/// or embedded IPv4-like dotted quad (including underscore/prefix/suffix adjacent quads).
/// Anything else is redacted as a whole string.
pub fn sanitize_display_label(raw: &str) -> String {
    sanitize_identifier(raw)
}

pub fn sanitize_group_name(raw: &str) -> String {
    let label = raw.trim_matches(' ');
    if label.is_empty() || label.len() > 64 || label.split(' ').any(|part| {
        !matches!(part, "/" | "&" | "+") && sanitize_identifier(part) != part
    }) || !label.starts_with(|c: char| c.is_ascii_alphanumeric()) || !label.ends_with(|c: char| c.is_ascii_alphanumeric()) {
        return "[redacted]".into();
    }
    label.to_owned()
}

fn sanitize_identifier(raw: &str) -> String {
    const REDACTED: &str = "[redacted]";
    let t = raw.trim();
    if t.is_empty() || t.len() > 64 {
        return REDACTED.to_string();
    }
    let low_t = t.to_ascii_lowercase();
    if t.contains("://")
        || t.contains('\\')
        || t.contains("..")
        || t.contains('?')
        || t.contains('#')
        || t.contains('@')
        || t.contains('%')
        || t.starts_with('~')
        || t.starts_with('/')
        || low_t.starts_with("sk-")
        || low_t.starts_with("pk-")
        || low_t.starts_with("ghp_")
        || low_t.starts_with("gho_")
        || low_t.starts_with("github_pat_")
        || low_t.starts_with("xoxb-")
        || low_t.starts_with("xoxp-")
        || low_t.starts_with("akia")
        || low_t.contains("bearer")
        || low_t.contains("apikey")
        || low_t.contains("api_key")
        || low_t.contains("secret")
        || low_t.contains("token")
        || low_t.contains("password")
        || low_t.starts_with("-----begin")
    {
        return REDACTED.to_string();
    }
    let is_safe_component = |part: &str| -> bool {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    };
    const BUILTIN_COLON_ADAPTERS: &[&str] = &[
        "bridge",
        "composio",
        "monid",
        "opencli",
        "model_search",
    ];
    let form_ok = if let Some(slug) = t.strip_prefix("group/") {
        is_safe_component(slug)
    } else if t.contains('/') {
        false
    } else if let Some((adapter, subtool)) = t.split_once(':') {
        if !BUILTIN_COLON_ADAPTERS.contains(&adapter)
            || subtool.contains(':')
            || subtool.starts_with('/')
        {
            false
        } else {
            is_safe_component(adapter) && is_safe_component(subtool)
        }
    } else {
        is_safe_component(t)
    };
    if !form_ok {
        return REDACTED.to_string();
    }
    // Reject any dotted IPv4 wherever it appears inside the label. Split on '.', slide a
    // 4-segment window, trim leading non-digits from the first segment and trailing non-digits
    // from the last segment; if all four numeric values are 0..=255 reject the whole label.
    let segments: Vec<&str> = t.split('.').collect();
    if segments.len() >= 4 {
        for window in segments.windows(4) {
            let first = window[0].trim_start_matches(|c: char| !c.is_ascii_digit());
            let last = window[3].trim_end_matches(|c: char| !c.is_ascii_digit());
            if first.is_empty()
                || last.is_empty()
                || !first.chars().all(|c| c.is_ascii_digit())
                || !last.chars().all(|c| c.is_ascii_digit())
            {
                continue;
            }
            let mut values = [0u16; 4];
            let mut ok = true;
            for (idx, part) in [first, window[1], window[2], last].iter().enumerate() {
                if idx > 0 && idx < 3 && !part.chars().all(|c| c.is_ascii_digit()) {
                    ok = false;
                    break;
                }
                match part.parse::<u16>() {
                    Ok(v) if v <= 255 => values[idx] = v,
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && values.iter().all(|v| *v <= 255) {
                return REDACTED.to_string();
            }
        }
    }
    t.to_string()
}

fn masked_remote_endpoint(raw: &str) -> String {
    url::Url::parse(raw)
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .map(|u| {
            // Scheme-free masked marker: status must never echo a URL-shaped configured endpoint.
            format!(
                "redacted-endpoint:{}",
                u.port_or_known_default().unwrap_or_default()
            )
        })
        .unwrap_or_else(|| "invalid".to_string())
}

fn billing_str(b: BillingMode) -> String {
    match b {
        BillingMode::Free => "free",
        BillingMode::Paid => "paid",
        BillingMode::SelfHosted => "self_hosted",
    }
    .to_string()
}

fn is_provider_configured(
    id: &str,
    profile: &ProfileConfig,
    secrets: &SecretStore,
    bridge_ids: &[String],
    wx_ready: bool,
    channels_state: &ChannelsState,
) -> bool {
    if let Some(p) = channels_state.config.provider(id) {
        if p.preset.as_deref() == Some("remote-wrr") {
            return p.url.is_some();
        }
    }
    match id {
        "exa" => {
            secrets.has_fast(&["EXA_API_KEY"])
                || (resolve_binary("mcporter").is_some()
                    && crate::profile::resolved_mcporter_catalog_path().is_file())
        }
        "brave" => secrets.has_fast(&["BRAVE_API_KEY", "BRAVE_SEARCH_API_KEY"]),
        "tavily" => secrets.has_fast(&["TAVILY_API_KEY"]),
        "bocha" => secrets.has_fast(&["BOCHA_API_KEY"]),
        "linkup" => secrets.has_fast(&["LINKUP_API_KEY"]),
        "serper" => secrets.has_fast(&["SERPER_API_KEY"]),
        "valyu" => secrets.has_fast(&[
            "VALYU_API_KEY_WORK",
            "VALYU_API_KEY_PERSONAL",
            "VALYU_API_KEY",
        ]),
        "github" | "packages" | "openalex" | "arxiv" | "academic" | "x_public"
        | "bilibili_public" | "raw_md" | "html_parser" | "deepwiki" | "grep_app"
        | "deps_dev" | "osv" => true,
        "webxtract" => wx_ready,
        "defuddle" => {
            std::env::var("WRR_DISABLE_DEFUDDLE")
                .ok()
                .as_deref()
                .map(str::trim)
                != Some("1")
                && resolve_binary("defuddle").is_some()
        }
        "opencli" => resolve_binary("opencli").is_some(),
        "opencli:weixin" => profile.allows_opencli_weixin() && resolve_binary("opencli").is_some(),
        s if s.starts_with("opencli:") => resolve_binary("opencli").is_some(),
        "tikhub-wechat" => {
            resolve_binary("mcporter").is_some()
                && crate::sources::mcporter::mcporter_catalog_has_server(
                    &crate::profile::resolved_mcporter_catalog_path(),
                    id,
                )
        }
        "tikhub-douyin" => {
            resolve_binary("mcporter").is_some()
                && crate::sources::mcporter::mcporter_catalog_has_official_server(
                    &crate::profile::resolved_mcporter_catalog_path(),
                    id,
                    crate::sources::mcporter::TIKHUB_DOUYIN_MCP_ENDPOINT,
                )
        }
        "obsidian_qmd" => {
            let has_profile_vault = profile
                .obsidian_vault_path
                .as_deref()
                .is_some_and(|p| !p.trim().is_empty())
                || profile
                    .obsidian_vault_roots
                    .iter()
                    .any(|r| !r.trim().is_empty());
            if profile.is_isolated() {
                has_profile_vault
            } else {
                has_profile_vault
                    || resolve_binary("qmd").is_some()
                    || std::env::var_os("WRR_OBSIDIAN_VAULT")
                        .is_some_and(|v| !v.to_string_lossy().trim().is_empty())
                    || std::env::var_os("WRR_OBSIDIAN_VAULT_ROOTS")
                        .is_some_and(|v| !v.to_string_lossy().trim().is_empty())
            }
        }
        "linear" => {
            secrets.has_fast(&["LINEAR_API_KEY"])
                || resolve_binary("linear").is_some()
                || crate::profile::resolve_orca_binary().is_some()
        }
        "hindsight" => crate::sources::optional_local::HindsightAdapter::is_enabled(),
        s if s.starts_with("composio:") => secrets.has_fast(&["COMPOSIO_API_KEY"]),
        s if s.starts_with("monid:") => secrets.has_fast(&["MONID_API_KEY"]),
        s if s.starts_with("tikhub-") || s == "context7" => {
            resolve_binary("mcporter").is_some()
                && crate::profile::resolved_mcporter_catalog_path().is_file()
        }
        s if s.starts_with("bridge:") => bridge_ids.iter().any(|b| b == s),
        _ => false,
    }
}

fn rfc3339_from_ms(ms: u128) -> String {
    let secs = (ms / 1000) as i64;
    let nsecs = ((ms % 1000) * 1_000_000) as u32;
    chrono::DateTime::<chrono::Utc>::from_timestamp(secs, nsecs)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(now_rfc3339)
}

fn compute_group_state(routing: &str, members: &[GroupMemberStatus]) -> (String, Option<String>) {
    let usable = |s: &str| matches!(s, "active_verified" | "configured_untested");
    let primary_candidate = members.first().map(|m| m.state.as_str());
    let active_primary = members
        .iter()
        .find(|m| usable(&m.state))
        .map(|m| m.provider_id.clone());
    let usable_count = members.iter().filter(|m| usable(&m.state)).count();

    let state = if usable_count == 0 {
        "down"
    } else if routing == "order" {
        if primary_candidate.is_some_and(usable) {
            "healthy"
        } else {
            "failover"
        }
    } else if usable_count == members.len() {
        "healthy"
    } else {
        "degraded"
    };
    (state.to_string(), active_primary)
}

pub fn build_status_report(
    channels_state: &ChannelsState,
    state_dir: &Path,
    cache_dir: &Path,
    profile: &ProfileConfig,
    secrets: &SecretStore,
    group_filter: Option<&str>,
    view: StatusView,
) -> StatusReport {
    let now_ms = now_epoch_ms();
    let now_u128 = now_ms as u128;
    let ledger = load_health_ledger(state_dir);
    let notices = load_limit_notices(state_dir);
    let freshness = load_bridge_freshness(state_dir);
    let runtime = load_provider_runtime_readonly(cache_dir);
    let disabled_profile = normalize_source_ids(profile.disabled_sources.clone());
    let bridge_cat = crate::sources::bridge::catalog(profile).unwrap_or_default();
    let bridge_ids: Vec<String> = bridge_cat.keys().cloned().collect();
    let (wx_ready, wx_ver, _wx_detail) = webxtract_readiness();

    // Collect union of all known provider IDs from channels config and groups.
    let mut provider_ids: Vec<String> = channels_state
        .config
        .providers
        .iter()
        .map(|p| p.id.clone())
        .collect();
    for g in &channels_state.config.groups {
        for m in &g.members {
            if !provider_ids.contains(&m.provider_id) {
                provider_ids.push(m.provider_id.clone());
            }
        }
    }

    let mut provider_map: BTreeMap<String, ProviderStatus> = BTreeMap::new();
    let mut any_freshness_stale = false;
    let mut quotas: BTreeMap<String, QuotaBucketStatus> = BTreeMap::new();
    let mut quota_until_ms: BTreeMap<String, u128> = BTreeMap::new();

    for pid in provider_ids {
        let pcfg = channels_state.config.provider(&pid);
        let kind = pcfg.map(|p| p.kind.clone()).unwrap_or_else(|| "search".to_string());
        let billing = billing_str(channels_state.config.provider_billing(&pid));
        let qg_raw = channels_state.config.provider_quota_group(&pid);
        let qg = sanitize_display_label(&qg_raw);
        let pid_out = sanitize_display_label(&pid);
        let qkey = format!("@quota:{}", qg_raw);

        let academic_family = matches!(
            pid.as_str(),
            "openalex"
                | "arxiv"
                | "opencli:pubmed"
                | "opencli:semanticscholar"
                | "opencli:openreview"
                | "opencli:hf"
                | "valyu"
        );
        let prof_disabled = is_source_disabled_in(&disabled_profile, &pid)
            || (academic_family && is_source_disabled_in(&disabled_profile, "academic"))
            || (pid == "opencli:weixin" && !profile.allows_opencli_weixin());
        let ch_disabled = channels_state.config.is_provider_disabled(&pid);
        let configured = is_provider_configured(&pid, profile, secrets, &bridge_ids, wx_ready, channels_state);

        let rec = ledger.get(&pid);
        let mut rolling = rec
            .map(|r| compute_rolling_24h(&r.samples_24h, now_ms))
            .unwrap_or_else(Rolling24hStats::untested);
        let mut last_ok_at = rec.and_then(|r| r.last_ok_at.clone());
        let mut last_error_code = rec.and_then(|r| r.last_error_code.clone());
        let mut cooldown_until: Option<String> = None;

        // Fuse bridge-freshness.json into status and rolling counts when health ledger has no samples.
        let bridge_fresh = freshness.get(&pid);
        if let Some(bf) = bridge_fresh {
            if bf.stale {
                any_freshness_stale = true;
            }
            if rolling.attempts == 0 && bf.total_requests > 0 {
                let ok_rate =
                    ((bf.success_count as f64 / bf.total_requests as f64) * 10_000.0).round()
                        / 10_000.0;
                rolling = Rolling24hStats {
                    attempts: bf.total_requests,
                    ok_count: bf.success_count,
                    ok_rate: Some(ok_rate),
                    p50_ms: bf.last_latency_ms,
                    p90_ms: bf.last_latency_ms,
                };
            }
            if last_ok_at.is_none() && bf.success_count > 0 && !bf.empty_shell_200 {
                last_ok_at = bf.last_checked_at.clone();
            }
            if last_error_code.is_none() && bf.empty_shell_200 {
                last_error_code = Some("empty_shell_200".to_string());
            }
        }

        // Fuse active limit-notices.json AND provider_runtime.json breakers (strictly isolated by quota_group).
        // `quota_exhausted` strictly dominates shorter `cooldown_429` notices.
        let active_notice = active_limit_notice_for(&notices, &pid, &qg, now_ms);
        let rt_blocked_key = [pid.as_str(), qkey.as_str()]
            .into_iter()
            .find(|k| runtime.get(*k).is_some_and(|r| r.is_breaker_blocking_now(now_u128)));
        let rt_blocked_info = rt_blocked_key.and_then(|k| runtime.get(k));

        let mut limit_state: Option<(&'static str, Option<u128>, Option<String>, Option<String>)> = None;
        if let Some(ref notice) = active_notice {
            let st = if notice.kind == "quota_exhausted" {
                "quota_exhausted"
            } else {
                "cooldown_429"
            };
            limit_state = Some((
                st,
                Some(notice.until_ms as u128),
                Some(notice.until.clone()),
                Some(notice.reason_code.clone()),
            ));
        }
        if let Some(rt) = rt_blocked_info {
            let rt_st = if matches!(
                rt.accounting.last_fault.as_str(),
                "quota_exhausted" | "daily_limited"
            ) {
                "quota_exhausted"
            } else {
                "cooldown_429"
            };
            let rt_until_ms = rt
                .opened_at_ms
                .map(|opened| opened.saturating_add(rt.config.cooldown.as_millis()));
            let rt_until_str = rt_until_ms.map(rfc3339_from_ms);
            let rt_err = (!rt.accounting.last_fault.is_empty())
                .then(|| rt.accounting.last_fault.clone());
            let rank = |s: &str| if s == "quota_exhausted" { 2u8 } else { 1u8 };
            let replace = match limit_state {
                None => true,
                Some((cur_st, cur_until, _, _)) => {
                    rank(rt_st) > rank(cur_st)
                        || (rank(rt_st) == rank(cur_st)
                            && rt_until_ms.unwrap_or(0) > cur_until.unwrap_or(0))
                }
            };
            if replace {
                limit_state = Some((rt_st, rt_until_ms, rt_until_str, rt_err));
            }
        }
        let mut selected_until_ms: Option<u128> = None;

        let state = if prof_disabled || ch_disabled {
            "disabled"
        } else if let Some((st, until_ms, until_str, err_code)) = limit_state {
            selected_until_ms = until_ms;
            cooldown_until = until_str;
            if last_error_code.is_none() {
                last_error_code = err_code;
            }
            st
        } else if !configured {
            "missing_config"
        } else if bridge_fresh.is_some_and(|bf| bf.empty_shell_200 || bf.stale) {
            "empty_shell"
        } else if rolling.attempts == 0 {
            // Honest numbers invariant: NEVER report active_verified or 100% when attempts == 0.
            rolling.ok_rate = None;
            rolling.p50_ms = None;
            rolling.p90_ms = None;
            "configured_untested"
        } else if rolling.ok_count > 0 {
            "active_verified"
        } else {
            // attempts > 0 && ok_count == 0 MUST NOT masquerade as configured_untested / healthy.
            "degraded"
        };

        let qb = quotas.entry(qg.clone()).or_insert_with(|| QuotaBucketStatus {
            state: "ok".to_string(),
            cooldown_until: None,
            attempts_24h: 0,
            remaining: "unknown".to_string(),
            limit: None,
            balance_usd: None,
            held_usd: None,
            free_credit_usd: None,
            credits_used: None,
            reset_at: None,
            source_kind: None,
            fetched_at: None,
            stale: false,
            free_pool: None,
        });
        qb.attempts_24h = qb.attempts_24h.saturating_add(rolling.attempts);
        if matches!(state, "quota_exhausted" | "cooldown_429") {
            let bucket_rank = |s: &str| match s {
                "quota_exhausted" => 2u8,
                "cooldown_429" => 1u8,
                _ => 0u8,
            };
            let new_r = bucket_rank(state);
            let cur_r = bucket_rank(&qb.state);
            let prev_until = quota_until_ms.get(&qg).copied().unwrap_or(0);
            let new_until = selected_until_ms.unwrap_or(0);
            if new_r > cur_r || (new_r == cur_r && new_until > prev_until) {
                qb.state = state.to_string();
                qb.cooldown_until = cooldown_until.clone();
                if new_until > 0 {
                    quota_until_ms.insert(qg.clone(), new_until);
                }
            }
        }

        let (auth_mode, detail) = if pid == "github"
            && !prof_disabled
            && !ch_disabled
            && profile.effective_github_public_only()
        {
            (
                Some("unauthenticated_public_only".to_string()),
                Some(
                    "unauthenticated public-only REST (zero GITHUB_TOKEN; zero gh CLI; private repos inaccessible)"
                        .to_string(),
                ),
            )
        } else if pid == "opencli:weixin" && profile.is_isolated() {
            if !prof_disabled && !ch_disabled {
                (
                    Some("ephemeral_isolated_opt_in".to_string()),
                    Some(
                        "isolated opt-in ephemeral session (weixin search --site-session ephemeral; zero host browser cookies; weixin download excluded)"
                            .to_string(),
                    ),
                )
            } else if !profile.allows_opencli_weixin() {
                (
                    None,
                    Some(
                        "hard-blocked in isolated profile (allow_opencli_weixin_in_isolated=false)"
                            .to_string(),
                    ),
                )
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        provider_map.insert(
            pid.clone(),
            ProviderStatus {
                id: pid_out,
                kind: sanitize_display_label(&kind),
                billing,
                quota_group: qg,
                state: state.to_string(),
                cooldown_until,
                rolling_24h: rolling,
                last_ok_at,
                last_error_code,
                auth_mode,
                detail,
            },
        );
    }

    let filter_norm = group_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(crate::channels::normalize_group_id);

    let filtered_groups: Vec<&GroupConfig> = channels_state
        .config
        .groups
        .iter()
        .filter(|g| filter_norm.as_deref().is_none_or(|f| g.id == f))
        .collect();

    let mut groups_out = Vec::with_capacity(filtered_groups.len());
    let mut healthy_groups = 0usize;
    let mut failover_groups = 0usize;
    let mut degraded_groups = 0usize;
    let mut down_groups = 0usize;
    for grp in &filtered_groups {
        let routing_str = match grp.routing {
            crate::channels::GroupRouting::Order => "order",
            crate::channels::GroupRouting::Parallel => "parallel",
        };
        let mut members_out = Vec::new();
        for mem in grp.sorted_members() {
            let member_state = if mem.disabled {
                "disabled".to_string()
            } else {
                provider_map
                    .get(&mem.provider_id)
                    .map(|p| p.state.clone())
                    .unwrap_or_else(|| "missing_config".to_string())
            };
            members_out.push(GroupMemberStatus {
                provider_id: sanitize_display_label(&mem.provider_id),
                state: member_state,
                priority: mem.priority,
            });
        }
        let (gstate, active_primary) = compute_group_state(routing_str, &members_out);
        match gstate.as_str() {
            "healthy" => healthy_groups += 1,
            "failover" => failover_groups += 1,
            "degraded" => degraded_groups += 1,
            _ => down_groups += 1,
        }
        groups_out.push(GroupStatus {
            id: sanitize_display_label(&grp.id),
            name: sanitize_group_name(&grp.name),
            routing: routing_str.to_string(),
            state: gstate,
            active_primary: active_primary.map(|p| sanitize_display_label(&p)),
            members: members_out,
        });
    }

    let allowed_provider_ids: Option<HashSet<String>> = filter_norm.as_ref().map(|_| {
        filtered_groups
            .iter()
            .flat_map(|g| g.sorted_members().into_iter().map(|m| m.provider_id.clone()))
            .collect::<HashSet<String>>()
    });
    let providers_out: Vec<ProviderStatus> = provider_map
        .into_iter()
        .filter(|(id, _)| {
            allowed_provider_ids
                .as_ref()
                .is_none_or(|allowed| allowed.contains(id))
        })
        .map(|(_, v)| v)
        .collect();
    let mut summary = StatusSummary {
        active_verified: 0,
        configured_untested: 0,
        degraded: 0,
        cooldown_429: 0,
        quota_exhausted: 0,
        empty_shell: 0,
        disabled: 0,
        missing_config: 0,
        total_providers: providers_out.len(),
        total_groups: groups_out.len(),
        healthy_groups,
        failover_groups,
        degraded_groups,
        down_groups,
        default_paid_locked: channels_state.config.default_paid_locked,
    };
    for p in &providers_out {
        match p.state.as_str() {
            "active_verified" => summary.active_verified += 1,
            "configured_untested" => summary.configured_untested += 1,
            "degraded" => summary.degraded += 1,
            "cooldown_429" => summary.cooldown_429 += 1,
            "quota_exhausted" => summary.quota_exhausted += 1,
            "empty_shell" => summary.empty_shell += 1,
            "disabled" => summary.disabled += 1,
            _ => summary.missing_config += 1,
        }
    }

    let mut remote_upstreams: Vec<String> = crate::profile::resolved_remote_serve_urls_from(profile)
        .into_iter()
        .map(|u| masked_remote_endpoint(&u))
        .collect();
    for (_id, u) in channels_state.config.remote_wrr_upstreams() {
        let masked = masked_remote_endpoint(&u);
        if !remote_upstreams.contains(&masked) {
            remote_upstreams.push(masked);
        }
    }
    let role = if remote_upstreams.is_empty() {
        "hub"
    } else {
        "edge"
    };
    let defuddle_ready = resolve_binary("defuddle").is_some()
        && std::env::var("WRR_DISABLE_DEFUDDLE").ok().as_deref() != Some("1");
    let bridge_configured = profile.fetch_bridge.is_some();
    let bridge_healthy = bridge_configured
        && !bridge_cat.is_empty()
        && !freshness
            .values()
            .any(|bf| bf.stale || bf.consecutive_empty_200 >= 3);

    let topology = StatusTopology {
        role: role.to_string(),
        remote_upstreams,
        extract_chain: vec![
            ExtractChainEntry {
                id: "webxtract".to_string(),
                ready: wx_ready,
                version: wx_ver,
            },
            ExtractChainEntry {
                id: "defuddle".to_string(),
                ready: defuddle_ready,
                version: None,
            },
            ExtractChainEntry {
                id: "html_parser".to_string(),
                ready: true,
                version: Some("builtin".to_string()),
            },
        ],
        bridge: BridgeTopology {
            configured: bridge_configured,
            healthy: bridge_healthy,
            adapters_count: bridge_cat.len(),
        },
        ui_capabilities: UiCapabilities {
            readonly_status_api: true,
            config_revision_etag: true,
            admin_api_reserved: "/v1/admin/channels".to_string(),
            standalone_ui_mount_reserved: "/ui".to_string(),
        },
    };

    let stale = channels_state.last_reload_error.is_some() || any_freshness_stale;
    let is_full = view == StatusView::Full;
    if is_full {
        let quota_cache_dir = if let Some(explicit) = profile.cache_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let mut p = profile.clone();
            p.cache_dir = Some(explicit.to_string());
            crate::quota_ledger::quota_cache_dir_for_profile(&p)
        } else if profile.is_isolated() && !crate::profile::is_test_harness() {
            crate::quota_ledger::quota_cache_dir_for_profile(profile)
        } else {
            cache_dir.to_path_buf()
        };
        merge_quota_cache_into_status(&mut quotas, profile, &quota_cache_dir);
    }
    let (usage_summary, cost_summary) = crate::usage_ledger::summarize_usage_ledger(state_dir);

    StatusReport {
        schema_version: "wrr.status.v1".to_string(),
        produced_at: now_rfc3339(),
        source: "wrr".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        stale,
        config_revision: channels_state.config_revision.clone(),
        config_reload_error: channels_state
            .last_reload_error
            .as_deref()
            .map(sanitize_display_label),
        summary,
        groups: is_full.then_some(groups_out),
        providers: is_full.then_some(providers_out),
        quotas: is_full.then_some(quotas),
        topology: is_full.then_some(topology),
        usage_summary,
        cost_summary,
    }
}

fn format_quota_number(value: f64) -> String {
    if !value.is_finite() {
        return "unknown".to_string();
    }
    let v = value.max(0.0);
    if (v - v.round()).abs() < 1e-9 {
        format!("{}", v.round() as i64)
    } else {
        let s = format!("{:.4}", v);
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

fn merge_quota_cache_into_status(
    quotas: &mut BTreeMap<String, QuotaBucketStatus>,
    profile: &ProfileConfig,
    cache_dir: &std::path::Path,
) {
    if let Some(exa) = quotas.get_mut("exa") {
        if exa.source_kind.is_none() {
            exa.source_kind = Some(crate::quota_ledger::SOURCE_DASHBOARD_ONLY.to_string());
        }
    }
    let cache = crate::quota_ledger::load_quota_cache(cache_dir);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for (key, entry) in cache.entries {
        let targets: Vec<String> = match key.as_str() {
            "monid" => vec![
                "monid".to_string(),
                "monid_sft".to_string(),
                "monid_tinyfish".to_string(),
            ],
            other => vec![other.to_string()],
        };
        let suppressed = profile.is_isolated()
            && crate::quota_ledger::PERSONAL_WALLET_PROVIDERS.contains(&key.as_str());
        for target in targets {
            let qb = quotas.entry(target).or_insert_with(|| QuotaBucketStatus {
                state: "ok".to_string(),
                cooldown_until: None,
                attempts_24h: 0,
                remaining: "unknown".to_string(),
                limit: None,
                balance_usd: None,
                held_usd: None,
                free_credit_usd: None,
                credits_used: None,
                reset_at: None,
                source_kind: None,
                fetched_at: None,
                stale: false,
                free_pool: None,
            });
            if suppressed {
                qb.remaining = "unknown".to_string();
                qb.limit = None;
                qb.balance_usd = None;
                qb.held_usd = None;
                qb.free_credit_usd = None;
                qb.credits_used = None;
                qb.reset_at = None;
                qb.free_pool = None;
                qb.source_kind = Some(crate::quota_ledger::SOURCE_ISOLATED_SUPPRESSED.to_string());
                qb.fetched_at = None;
                qb.stale = false;
                continue;
            }
            if let Some(v) = entry.remaining {
                qb.remaining = format_quota_number(v);
            }
            if let Some(v) = entry.limit {
                qb.limit = Some(format_quota_number(v));
            }
            if entry.balance_usd.is_some() {
                qb.balance_usd = entry.balance_usd;
            }
            if entry.held_usd.is_some() {
                qb.held_usd = entry.held_usd;
            }
            if entry.free_credit_usd.is_some() {
                qb.free_credit_usd = entry.free_credit_usd;
            }
            if entry.credits_used.is_some() {
                qb.credits_used = entry.credits_used;
            }
            if entry
                .reset_at
                .as_deref()
                .is_some_and(|r| chrono::DateTime::parse_from_rfc3339(r).is_ok())
            {
                qb.reset_at = entry.reset_at.clone();
            }
            if crate::quota_ledger::ALLOWED_SOURCE_KINDS.contains(&entry.source_kind.as_str()) {
                qb.source_kind = Some(entry.source_kind.clone());
            }
            if entry.fetched_at_unix > 0
                && chrono::DateTime::parse_from_rfc3339(&entry.fetched_at).is_ok()
            {
                qb.fetched_at = Some(entry.fetched_at.clone());
            }
            qb.free_pool = entry.free_pool.clone();
            qb.stale = crate::quota_ledger::entry_is_stale(&entry, now_unix);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channels::ChannelsManager;
    use std::collections::HashMap;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl EnvGuard {
        fn set(key: &'static str, val: &str) -> Self {
            let prev = std::env::var_os(key);
            std::env::set_var(key, val);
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

    #[test]
    fn test_sanitize_display_label_whitelist_and_ipv4_sliding_rejection() {
        for raw in [
            "group/web",
            "group/cn-social",
            "opencli:mdn",
            "composio:reddit",
            "tikhub-wechat",
            "monid:x",
            "obsidian_qmd",
            "model_search:gpt",
        ] {
            assert_eq!(sanitize_display_label(raw), raw, "must preserve {raw}");
        }
        for raw in [
            "10.0.0.1",
            "_10.0.0.1",
            "foo_192.168.1.5_bar",
            "2026.10.0.0.1",
            "v1.172.16.0.1.suffix",
            "v2.192.168.1.9",
            "foo_10.0.0.1_bar",
            "127.0.0.1",
            "team_https://10.0.0.1:8080/secret/path",
            "team_http://internal.corp:8443/admin",
            "team:private",
            "https://10.0.0.1/x",
            "corp.local/secret",
            "foo:12",
            "foo:/x",
            "a/b",
            "~home",
            "foo..bar",
            "alice@example.com",
            "percent%20value",
            "",
        ] {
            assert_eq!(sanitize_display_label(raw), "[redacted]", "must redact {raw}");
        }
    }

    #[test]
    fn test_obsidian_qmd_configured_with_non_empty_vault_roots() {
        let _lock = ENV_LOCK.lock().unwrap();
        let profile = ProfileConfig {
            obsidian_vault_path: None,
            obsidian_vault_roots: vec!["/data/vaults/tenant-a".to_string()],
            ..Default::default()
        };
        assert!(profile.is_isolated());
        let ch_state = ChannelsManager::builtin_only().snapshot();
        let secrets = SecretStore::from_in_memory(HashMap::new());
        assert!(is_provider_configured(
            "obsidian_qmd",
            &profile,
            &secrets,
            &[],
            false,
            &ch_state,
        ));

        let dir = tempfile::tempdir().unwrap();
        let report = build_status_report(
            &ch_state,
            dir.path(),
            dir.path(),
            &profile,
            &secrets,
            Some("vault"),
            StatusView::Full,
        );
        let obs = report
            .providers
            .unwrap()
            .into_iter()
            .find(|p| p.id == "obsidian_qmd")
            .unwrap();
        assert_eq!(obs.state, "configured_untested");
    }

    #[test]
    fn test_obsidian_qmd_isolated_empty_roots_ignores_host_env_vault() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _g1 = EnvGuard::set("WRR_OBSIDIAN_VAULT", "/tmp/host-vault");
        let _g2 = EnvGuard::set("WRR_OBSIDIAN_VAULT_ROOTS", "/tmp/host-vault-root");
        let ch_state = ChannelsManager::builtin_only().snapshot();
        let secrets = SecretStore::from_in_memory(HashMap::new());

        let isolated = ProfileConfig {
            disable_remote_fallback: true,
            obsidian_vault_path: None,
            obsidian_vault_roots: Vec::new(),
            ..Default::default()
        };
        assert!(isolated.is_isolated());
        assert!(!is_provider_configured(
            "obsidian_qmd",
            &isolated,
            &secrets,
            &[],
            false,
            &ch_state,
        ));

        let dir = tempfile::tempdir().unwrap();
        let report = build_status_report(
            &ch_state,
            dir.path(),
            dir.path(),
            &isolated,
            &secrets,
            Some("vault"),
            StatusView::Full,
        );
        let obs = report
            .providers
            .unwrap()
            .into_iter()
            .find(|p| p.id == "obsidian_qmd")
            .unwrap();
        assert_eq!(obs.state, "missing_config");

        let non_isolated = ProfileConfig::default();
        assert!(!non_isolated.is_isolated());
        assert!(is_provider_configured(
            "obsidian_qmd",
            &non_isolated,
            &secrets,
            &[],
            false,
            &ch_state,
        ));
    }

    #[test]
    fn test_status_distinguishes_opencli_tiers_and_tikhub_wechat_catalog() {
        let _lock = ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        for name in ["opencli", "mcporter"] {
            let p = bin_dir.join(name);
            std::fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
        }
        let cat = dir.path().join("catalog.json");
        std::fs::write(
            &cat,
            serde_json::json!({ "mcpServers": { "tikhub-wechat": {} } }).to_string(),
        )
        .unwrap();
        let _g_path = EnvGuard::set("PATH", bin_dir.to_str().unwrap());
        let _g_cat = EnvGuard::set("WRR_MCPORTER_CATALOG", cat.to_str().unwrap());

        let ch_state = ChannelsManager::builtin_only().snapshot();
        let secrets = SecretStore::from_in_memory(HashMap::new());

        let normal = ProfileConfig::default();
        let r_normal = build_status_report(
            &ch_state,
            dir.path(),
            dir.path(),
            &normal,
            &secrets,
            None,
            StatusView::Full,
        );
        let provs_n = r_normal.providers.unwrap();
        assert_eq!(
            provs_n.iter().find(|p| p.id == "opencli").unwrap().state,
            "configured_untested"
        );
        assert_eq!(
            provs_n
                .iter()
                .find(|p| p.id == "opencli:weixin")
                .unwrap()
                .state,
            "configured_untested"
        );
        assert_eq!(
            provs_n
                .iter()
                .find(|p| p.id == "tikhub-wechat")
                .unwrap()
                .state,
            "configured_untested"
        );

        let isolated = ProfileConfig {
            disable_remote_fallback: true,
            ..Default::default()
        };
        let r_iso = build_status_report(
            &ch_state,
            dir.path(),
            dir.path(),
            &isolated,
            &secrets,
            None,
            StatusView::Full,
        );
        let provs_i = r_iso.providers.unwrap();
        assert_eq!(
            provs_i.iter().find(|p| p.id == "opencli").unwrap().state,
            "configured_untested"
        );
        assert_eq!(
            provs_i
                .iter()
                .find(|p| p.id == "opencli:weixin")
                .unwrap()
                .state,
            "disabled"
        );
    }
}
