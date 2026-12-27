//! Dual-track zero-privacy health ledger (`health-ledger.json`, `limit-notices.json`)
//! fused with `bridge-freshness.json` and bounded 24h rolling observations.
//!
//! Privacy invariant: NEVER persists query text, URLs, titles, excerpts, or credentials.

use crate::session::{acquire_file_lock, atomic_write_bytes_mode_0600};
use crate::types::now_rfc3339;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const WINDOW_24H_MS: u64 = 86_400_000;
const MAX_SAMPLES_PER_PROVIDER: usize = 256;
pub const COOLDOWN_429_SECS: u64 = 30;
pub const COOLDOWN_OPENALEX_429_SECS: u64 = 60;
pub const COOLDOWN_QUOTA_EXHAUSTED_SECS: u64 = 21_600;
pub const COOLDOWN_DAILY_LIMITED_SECS: u64 = 43_200;
pub const BRIDGE_EMPTY_SHELL_REPROBE_SECS: u64 = 900;
pub const CONSECUTIVE_FAIL_THRESHOLD: u32 = 3;

pub fn is_non_upstream_error_code(code: &str) -> bool {
    let norm = sanitize_error_code(code);
    matches!(
        norm.as_str(),
        "missing_config" | "optional_unconfigured" | "local_config" | "skipped"
    ) || norm.starts_with("skipped:")
}

/// Single source of truth for per-provider/quota-group 429 cooldown duration.
pub fn rate_limit_cooldown_secs(id_or_quota_group: &str) -> u64 {
    let norm = id_or_quota_group.trim().to_ascii_lowercase();
    let bare = norm.strip_prefix("@quota:").unwrap_or(&norm);
    if matches!(bare, "openalex" | "hithink") {
        COOLDOWN_OPENALEX_429_SECS
    } else {
        COOLDOWN_429_SECS
    }
}

fn notice_priority(kind: &str) -> u8 {
    if kind == "quota_exhausted" {
        2
    } else {
        1
    }
}

fn upsert_notice(notices: &mut LimitNoticesMap, key: String, incoming: LimitNotice, now_ms: u64) {
    if let Some(existing) = notices.get(&key) {
        if existing.is_active(now_ms) {
            let ep = notice_priority(&existing.kind);
            let ip = notice_priority(&incoming.kind);
            if ep > ip || (ep == ip && existing.until_ms > incoming.until_ms) {
                return;
            }
        }
    }
    notices.insert(key, incoming);
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

fn rfc3339_from_ms(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let nsecs = ((ms % 1000) * 1_000_000) as u32;
    DateTime::<Utc>::from_timestamp(secs, nsecs)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(now_rfc3339)
}

/// Sanitize error code strictly to a short slug (never leaking queries/URLs/tokens).
pub fn sanitize_error_code(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    let trimmed = cleaned.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "unknown_error".to_string()
    } else {
        trimmed
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthSample {
    pub ts_ms: u64,
    pub latency_ms: u64,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitNotice {
    pub kind: String, // "cooldown_429" | "quota_exhausted"
    pub reason_code: String,
    pub triggered_at: String,
    pub until_ms: u64,
    pub until: String,
}

impl LimitNotice {
    pub fn is_active(&self, now_ms: u64) -> bool {
        now_ms < self.until_ms
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProviderHealthRecord {
    pub quota_group: String,
    #[serde(default)]
    pub samples_24h: Vec<HealthSample>,
    #[serde(default)]
    pub last_ok_at: Option<String>,
    #[serde(default)]
    pub last_error_at: Option<String>,
    #[serde(default)]
    pub last_error_code: Option<String>,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default)]
    pub limit_notice: Option<LimitNotice>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rolling24hStats {
    pub attempts: u64,
    pub ok_count: u64,
    pub ok_rate: Option<f64>,
    pub p50_ms: Option<u64>,
    pub p90_ms: Option<u64>,
}

impl Rolling24hStats {
    /// Honest untested representation: NEVER report 1.0 / 100% when attempts == 0.
    pub fn untested() -> Self {
        Self {
            attempts: 0,
            ok_count: 0,
            ok_rate: None,
            p50_ms: None,
            p90_ms: None,
        }
    }
}

pub fn compute_rolling_24h(samples: &[HealthSample], now_ms: u64) -> Rolling24hStats {
    let cutoff = now_ms.saturating_sub(WINDOW_24H_MS);
    let mut latencies = Vec::new();
    let mut ok_count = 0u64;
    for s in samples {
        if s.ts_ms >= cutoff {
            latencies.push(s.latency_ms);
            if s.ok {
                ok_count += 1;
            }
        }
    }
    let attempts = latencies.len() as u64;
    if attempts == 0 {
        return Rolling24hStats::untested();
    }
    latencies.sort_unstable();
    let p50_idx = ((latencies.len() as f64) * 0.50).ceil() as usize;
    let p90_idx = ((latencies.len() as f64) * 0.90).ceil() as usize;
    let ok_rate = ((ok_count as f64 / attempts as f64) * 10_000.0).round() / 10_000.0;
    Rolling24hStats {
        attempts,
        ok_count,
        ok_rate: Some(ok_rate),
        p50_ms: Some(latencies[p50_idx.saturating_sub(1).min(latencies.len() - 1)]),
        p90_ms: Some(latencies[p90_idx.saturating_sub(1).min(latencies.len() - 1)]),
    }
}

/// M1 free-first lane demotion predicate: within a routing group, a source is moved to the
/// tail when its last 24h rolling window has `ok_rate < 50%` or its two most recent samples in
/// that window are both failures. Untested sources are never demoted.
pub fn is_recently_degraded_24h(record: &ProviderHealthRecord, now_ms: u64) -> bool {
    let cutoff = now_ms.saturating_sub(WINDOW_24H_MS);
    let recent: Vec<&HealthSample> = record
        .samples_24h
        .iter()
        .filter(|s| s.ts_ms >= cutoff)
        .collect();
    if recent.is_empty() {
        return false;
    }
    let stats = compute_rolling_24h(&record.samples_24h, now_ms);
    if stats.ok_rate.is_some_and(|r| r < 0.5) {
        return true;
    }
    recent.len() >= 2 && recent[recent.len() - 2..].iter().all(|s| !s.ok)
}

pub type HealthLedgerMap = BTreeMap<String, ProviderHealthRecord>;
pub type LimitNoticesMap = BTreeMap<String, LimitNotice>;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BridgeFreshnessRecord {
    #[serde(default)]
    pub last_checked_at: Option<String>,
    #[serde(default)]
    pub last_http_status: Option<u16>,
    #[serde(default)]
    pub last_latency_ms: Option<u64>,
    #[serde(default)]
    pub total_requests: u64,
    #[serde(default)]
    pub success_count: u64,
    #[serde(default)]
    pub empty_shell_200_count: u64,
    #[serde(default)]
    pub consecutive_empty_200: u64,
    #[serde(default)]
    pub error_count: u64,
    #[serde(default)]
    pub empty_shell_200: bool,
    #[serde(default)]
    pub stale: bool,
    #[serde(default)]
    pub last_outcome: Option<String>,
}

impl BridgeFreshnessRecord {
    /// Returns `true` while an `empty_shell_200` or `stale` record is within its
    /// `BRIDGE_EMPTY_SHELL_REPROBE_SECS` cooldown window; allows a half-open reprobe once
    /// elapsed. Fails closed (`true`) when `last_checked_at` is missing or unparseable.
    pub fn is_blocking_now(&self, now_ms: u64) -> bool {
        if !(self.empty_shell_200 || self.stale) {
            return false;
        }
        let Some(raw) = self.last_checked_at.as_deref() else {
            return true;
        };
        let Ok(dt) = chrono::DateTime::parse_from_rfc3339(raw.trim()) else {
            return true;
        };
        let checked_ms = dt.timestamp_millis().max(0) as u64;
        now_ms < checked_ms.saturating_add(BRIDGE_EMPTY_SHELL_REPROBE_SECS * 1000)
    }
}

pub fn health_ledger_path(state_dir: &Path) -> std::path::PathBuf {
    state_dir.join("health-ledger.json")
}

pub fn limit_notices_path(state_dir: &Path) -> std::path::PathBuf {
    state_dir.join("limit-notices.json")
}

pub fn bridge_freshness_path(state_dir: &Path) -> std::path::PathBuf {
    state_dir.join("bridge-freshness.json")
}

pub fn load_health_ledger(state_dir: &Path) -> HealthLedgerMap {
    std::fs::read(health_ledger_path(state_dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn load_limit_notices(state_dir: &Path) -> LimitNoticesMap {
    std::fs::read(limit_notices_path(state_dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn load_bridge_freshness(state_dir: &Path) -> BTreeMap<String, BridgeFreshnessRecord> {
    std::fs::read(bridge_freshness_path(state_dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Returns active (unexpired) limit notice for a provider or its isolated quota group.
/// Prefers `quota_exhausted` over shorter `cooldown_429` notices (tie-break: later `until_ms`).
pub fn active_limit_notice_for(
    notices: &LimitNoticesMap,
    provider_id: &str,
    quota_group: &str,
    now_ms: u64,
) -> Option<LimitNotice> {
    let pid = provider_id.trim().to_ascii_lowercase();
    let qg = quota_group.trim().to_ascii_lowercase();
    let qkey = format!("@quota:{}", qg);
    let mut best: Option<&LimitNotice> = None;
    for key in [pid.as_str(), qkey.as_str()] {
        if let Some(n) = notices.get(key) {
            if n.is_active(now_ms) {
                let replace = match best {
                    None => true,
                    Some(cur) => {
                        let np = notice_priority(&n.kind);
                        let cp = notice_priority(&cur.kind);
                        np > cp || (np == cp && n.until_ms > cur.until_ms)
                    }
                };
                if replace {
                    best = Some(n);
                }
            }
        }
    }
    best.cloned()
}

/// Records a zero-privacy outcome sample and updates passive `limit-notices.json` atomically (`0o600`).
pub fn record_outcome(
    state_dir: &Path,
    provider_id: &str,
    quota_group: &str,
    latency_ms: u64,
    ok: bool,
    error_code: Option<&str>,
) {
    let _ = record_outcome_at(
        state_dir,
        provider_id,
        quota_group,
        latency_ms,
        ok,
        error_code,
        now_epoch_ms(),
    );
}

pub fn record_outcome_at(
    state_dir: &Path,
    provider_id: &str,
    quota_group: &str,
    latency_ms: u64,
    ok: bool,
    error_code: Option<&str>,
    now_ms: u64,
) -> anyhow::Result<()> {
    if !ok
        && error_code
            .map(sanitize_error_code)
            .is_some_and(|code| is_non_upstream_error_code(&code))
    {
        return Ok(());
    }
    let lock_path = state_dir.join("health-ledger.lock");
    let _guard = acquire_file_lock(&lock_path)?;
    let ledger_p = health_ledger_path(state_dir);
    let notices_p = limit_notices_path(state_dir);

    let mut ledger = load_health_ledger(state_dir);
    let mut notices = load_limit_notices(state_dir);
    let cutoff = now_ms.saturating_sub(WINDOW_24H_MS);
    let now_iso = rfc3339_from_ms(now_ms);
    let prov = provider_id.trim().to_ascii_lowercase();
    let qg = quota_group.trim().to_ascii_lowercase();
    let qkey = format!("@quota:{}", qg);

    // Prune expired notices on write so files remain compact & self-healing.
    notices.retain(|_, n| n.is_active(now_ms));

    let rec = ledger.entry(prov.clone()).or_default();
    rec.quota_group = qg.clone();
    rec.samples_24h.retain(|s| s.ts_ms >= cutoff);
    rec.samples_24h.push(HealthSample {
        ts_ms: now_ms,
        latency_ms,
        ok,
    });
    if rec.samples_24h.len() > MAX_SAMPLES_PER_PROVIDER {
        let excess = rec.samples_24h.len() - MAX_SAMPLES_PER_PROVIDER;
        rec.samples_24h.drain(..excess);
    }

    if ok {
        rec.consecutive_failures = 0;
        rec.last_ok_at = Some(now_iso);
        rec.limit_notice = None;
        notices.remove(&prov);
        if let Some(n) = notices.get(&qkey) {
            if !n.is_active(now_ms) {
                notices.remove(&qkey);
            }
        }
    } else {
        rec.consecutive_failures = rec.consecutive_failures.saturating_add(1);
        rec.last_error_at = Some(now_iso.clone());
        let code = sanitize_error_code(error_code.unwrap_or("upstream_error"));
        rec.last_error_code = Some(code.clone());

        let notice = if matches!(
            code.as_str(),
            "quota_exhausted" | "daily_limited" | "http_402" | "http_432"
        ) {
            let until_ms = now_ms.saturating_add(COOLDOWN_QUOTA_EXHAUSTED_SECS * 1000);
            Some(LimitNotice {
                kind: "quota_exhausted".to_string(),
                reason_code: code,
                triggered_at: now_iso,
                until_ms,
                until: rfc3339_from_ms(until_ms),
            })
        } else if code.contains("429") || code.contains("rate_limit") {
            let secs = rate_limit_cooldown_secs(&qg);
            let until_ms = now_ms.saturating_add(secs * 1000);
            Some(LimitNotice {
                kind: "cooldown_429".to_string(),
                reason_code: code,
                triggered_at: now_iso,
                until_ms,
                until: rfc3339_from_ms(until_ms),
            })
        } else if rec.consecutive_failures >= CONSECUTIVE_FAIL_THRESHOLD {
            let until_ms = now_ms.saturating_add(COOLDOWN_429_SECS * 1000);
            Some(LimitNotice {
                kind: "cooldown_429".to_string(),
                reason_code: code,
                triggered_at: now_iso,
                until_ms,
                until: rfc3339_from_ms(until_ms),
            })
        } else {
            None
        };

        if let Some(n) = notice {
            rec.limit_notice = match rec.limit_notice.take() {
                Some(existing)
                    if existing.is_active(now_ms)
                        && (notice_priority(&existing.kind) > notice_priority(&n.kind)
                            || (notice_priority(&existing.kind) == notice_priority(&n.kind)
                                && existing.until_ms > n.until_ms)) =>
                {
                    Some(existing)
                }
                _ => Some(n.clone()),
            };
            upsert_notice(&mut notices, prov.clone(), n.clone(), now_ms);
            if matches!(n.kind.as_str(), "quota_exhausted")
                || n.reason_code.contains("429")
                || n.reason_code.contains("rate_limit")
            {
                upsert_notice(&mut notices, qkey, n, now_ms);
            }
        }
    }

    let ledger_bytes = serde_json::to_vec_pretty(&ledger)?;
    let notices_bytes = serde_json::to_vec_pretty(&notices)?;
    atomic_write_bytes_mode_0600(&ledger_p, &ledger_bytes)?;
    atomic_write_bytes_mode_0600(&notices_p, &notices_bytes)?;
    Ok(())
}
