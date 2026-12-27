//! M2 per-process cost cap (integer micro-USD) and privacy-safe append-only usage ledger.
//!
//! This is intentionally lightweight bookkeeping only: no cross-process hard budget lock, no
//! active balance polling, and no raw query/URL/header/secret/path/IP values are written.

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub const MICROS_PER_USD: u64 = 1_000_000;
pub const DEFAULT_STANDARD_COST_CAP_USD: f64 = 0.05;
pub const DEFAULT_DEEP_COST_CAP_USD: f64 = 0.25;
pub const HARD_COST_CAP_USD: f64 = 1.00;
pub const USAGE_LEDGER_FILENAME: &str = "usage-ledger.jsonl";

/// Optional backward-compatible `cost_cap` block in channels.json. Any omitted field falls
/// back to code defaults, so existing M1 channels.json files need no migration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct CostCapConfig {
    #[serde(
        default,
        alias = "default_usd",
        alias = "standard",
        alias = "standard_max_usd"
    )]
    pub standard_usd: Option<f64>,
    #[serde(default, alias = "deep", alias = "deep_max_usd")]
    pub deep_usd: Option<f64>,
    #[serde(
        default,
        alias = "hard_cap_usd",
        alias = "safety_max_usd",
        alias = "maximum_usd",
        alias = "hard_max_usd"
    )]
    pub max_usd: Option<f64>,
}

impl CostCapConfig {
    pub fn validate(&self) -> Result<()> {
        for (name, value) in [
            ("standard_usd", self.standard_usd),
            ("deep_usd", self.deep_usd),
            ("max_usd", self.max_usd),
        ] {
            if let Some(v) = value {
                if !v.is_finite() || v <= 0.0 || v > HARD_COST_CAP_USD {
                    bail!(
                        "invalid channels cost_cap.{}: must be finite and in (0, {}]",
                        name,
                        HARD_COST_CAP_USD
                    );
                }
            }
        }
        let max_usd = self.max_usd.unwrap_or(HARD_COST_CAP_USD);
        if let Some(v) = self.standard_usd {
            if v > max_usd {
                bail!("invalid channels cost_cap: standard_usd exceeds max_usd");
            }
        }
        if let Some(v) = self.deep_usd {
            if v > max_usd {
                bail!("invalid channels cost_cap: deep_usd exceeds max_usd");
            }
        }
        Ok(())
    }
}

/// Validates an explicit `--max-cost-usd` / HTTP `max_cost_usd` override.
pub fn validate_explicit_max_cost_usd(value: f64) -> Result<f64> {
    if !value.is_finite() || value <= 0.0 {
        bail!("invalid --max-cost-usd: must be a finite positive USD amount");
    }
    if value > HARD_COST_CAP_USD {
        bail!(
            "invalid --max-cost-usd: exceeds hard safety cap of ${:.2}",
            HARD_COST_CAP_USD
        );
    }
    Ok(value.min(HARD_COST_CAP_USD))
}

/// Resolves the effective cap with precedence: explicit override > `--deep` default > standard
/// default, all overridable by the optional channels `cost_cap` block.
pub fn resolve_cost_cap_usd(
    explicit: Option<f64>,
    deep: bool,
    cfg: Option<&CostCapConfig>,
) -> Result<f64> {
    if let Some(v) = cfg {
        v.validate()?;
    }
    if let Some(v) = explicit {
        return validate_explicit_max_cost_usd(v);
    }
    let standard = cfg
        .and_then(|c| c.standard_usd)
        .unwrap_or(DEFAULT_STANDARD_COST_CAP_USD);
    let deep_cap = cfg
        .and_then(|c| c.deep_usd)
        .unwrap_or(DEFAULT_DEEP_COST_CAP_USD);
    let hard = cfg.and_then(|c| c.max_usd).unwrap_or(HARD_COST_CAP_USD);
    let chosen = if deep { deep_cap } else { standard }.min(hard);
    validate_explicit_max_cost_usd(chosen)
}

pub fn usd_to_micros_checked(usd: f64) -> Result<u64> {
    if !usd.is_finite() || usd <= 0.0 {
        bail!("invalid estimated cost USD: must be finite and strictly positive");
    }
    let micros = (usd * MICROS_PER_USD as f64).round();
    if !micros.is_finite() || micros < 1.0 || micros > u64::MAX as f64 / 2.0 {
        bail!("invalid estimated cost USD: out of micro-USD range");
    }
    Ok(micros as u64)
}

/// Built-in fail-closed per-call price estimates (USD). Explicit dynamic prices (e.g. Monid
/// endpoint metadata) take precedence. Missing/NaN/negative paid prices are rejected.
pub fn builtin_paid_estimate_usd(provider_id: &str) -> Option<f64> {
    let id = provider_id.trim().to_ascii_lowercase();
    if id.is_empty() {
        return None;
    }
    if id.starts_with("tikhub") {
        return Some(0.005);
    }
    if id.starts_with("composio") {
        return Some(0.01);
    }
    if id.starts_with("monid") {
        return None; // dynamic endpoint metadata must provide an explicit positive price
    }
    match id.as_str() {
        "exa" | "linkup" | "serper" | "valyu" | "tavily" | "brave" | "bocha" | "firecrawl" => {
            Some(0.005)
        }
        _ => None,
    }
}

pub fn estimate_paid_call_usd(provider_id: &str, explicit: Option<f64>) -> Result<f64> {
    let usd = match explicit {
        Some(v) => {
            if !v.is_finite() || v <= 0.0 {
                bail!(
                    "invalid paid estimate for '{}': finite positive estimated_cost_usd required",
                    provider_id
                );
            }
            v
        }
        None => builtin_paid_estimate_usd(provider_id).ok_or_else(|| {
            anyhow!(
                "missing estimated_cost_usd for paid provider/tool '{}'",
                provider_id
            )
        })?,
    };
    let _ = usd_to_micros_checked(usd)?;
    Ok(usd)
}

fn is_safe_identifier(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || t.len() > 64 {
        return false;
    }
    if t.contains('@') || t.contains('/') || t.contains('\\') || t.contains('.') {
        return false;
    }
    t.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':'))
}

/// Privacy-safe subject/profile label: safe opaque IDs pass, anything else is irreversibly
/// replaced by a short non-reversible fingerprint (never raw path/email/URL/IP).
pub fn sanitize_ledger_label(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if is_safe_identifier(trimmed) {
        return trimmed.to_string();
    }
    if trimmed.is_empty() {
        return fallback.to_string();
    }
    let hash = crate::types::fnv1a_64(trimmed.as_bytes());
    format!("anon_{:08x}", (hash ^ (hash >> 32)) as u32)
}

fn sanitized_provider(raw: &str) -> String {
    let t = raw.trim().to_ascii_lowercase();
    if !t.is_empty()
        && t.len() <= 64
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':'))
    {
        t
    } else {
        "unknown".to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageLedgerEntry {
    pub timestamp: String,
    pub subject: String,
    pub profile: String,
    pub operation: String,
    pub event: String,
    pub executed: bool,
    pub provider_id: String,
    pub estimated_cost_usd: f64,
    pub cost_cap_usd: f64,
    pub deep: bool,
    pub status: String,
}

#[derive(Clone)]
pub struct UsageLedger {
    state_dir: PathBuf,
    operation: String,
    subject: String,
    profile: String,
    write_lock: Arc<Mutex<()>>,
}

impl std::fmt::Debug for UsageLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsageLedger")
            .field("state_dir", &self.state_dir)
            .finish()
    }
}

impl UsageLedger {
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            operation: "cli".to_string(),
            subject: "cli".to_string(),
            profile: "default".to_string(),
            write_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn for_operation(state_dir: PathBuf, operation: &str, subject: Option<&str>, profile: Option<&str>) -> Self {
        Self::new(state_dir)
            .with_context(operation, subject, profile)
    }

    pub fn with_context(mut self, operation: &str, subject: Option<&str>, profile: Option<&str>) -> Self {
        self.operation = match operation {
            "query" | "open" | "serve" => operation.to_string(),
            _ => "cli".to_string(),
        };
        self.subject = sanitize_ledger_label(subject.unwrap_or("cli"), "cli");
        self.profile = sanitize_ledger_label(profile.unwrap_or("default"), "default");
        self
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn path(&self) -> PathBuf {
        self.state_dir.join(USAGE_LEDGER_FILENAME)
    }

    fn append_entry(&self, entry: &UsageLedgerEntry) {
        let _g = match self.write_lock.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let result: Result<()> = (|| {
            std::fs::create_dir_all(&self.state_dir)?;
            let path = self.path();
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file: File = opts.open(&path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
            let line = serde_json::to_string(entry)?;
            file.write_all(line.as_bytes())?;
            file.write_all(b"\n")?;
            file.flush()?;
            Ok(())
        })();
        // Lightweight bookkeeping must not break queries; persistence failures are non-fatal.
        let _ = result;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_event(
        &self,
        provider_id: &str,
        estimated_cost_usd: f64,
        cost_cap_usd: f64,
        deep: bool,
        event: &str,
        executed: bool,
        status: &str,
    ) {
        let entry = UsageLedgerEntry {
            timestamp: crate::types::now_rfc3339(),
            subject: self.subject.clone(),
            profile: self.profile.clone(),
            operation: self.operation.clone(),
            event: event.to_string(),
            executed,
            provider_id: sanitized_provider(provider_id),
            estimated_cost_usd: if estimated_cost_usd.is_finite() && estimated_cost_usd >= 0.0 {
                estimated_cost_usd
            } else {
                0.0
            },
            cost_cap_usd,
            deep,
            status: status.to_string(),
        };
        self.append_entry(&entry);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UsageSubjectSummary {
    pub attempts: u64,
    pub cost_capped_events: u64,
    pub estimated_cost_usd: f64,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UsageSummary {
    pub ledger_file: String,
    pub total_entries: u64,
    pub malformed_lines: u64,
    pub attempts: u64,
    pub cost_capped_events: u64,
    pub estimated_cost_usd: f64,
    pub by_subject: BTreeMap<String, UsageSubjectSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CostSummary {
    pub currency: String,
    pub estimated_cost_usd: f64,
    pub attempts: u64,
    pub cost_capped_events: u64,
}

/// Read-only, tolerant aggregator used by `wrr status` / `GET /v1/status`. Corrupt or partial
/// lines are skipped and counted; a missing file is a clean zero summary.
pub fn summarize_usage_ledger(state_dir: &Path) -> (UsageSummary, CostSummary) {
    let path = state_dir.join(USAGE_LEDGER_FILENAME);
    let mut summary = UsageSummary {
        ledger_file: USAGE_LEDGER_FILENAME.to_string(),
        ..Default::default()
    };
    let mut cost = CostSummary {
        currency: "USD".to_string(),
        ..Default::default()
    };
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return (summary, cost);
    };
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        match serde_json::from_str::<UsageLedgerEntry>(t) {
            Ok(entry) => {
                summary.total_entries += 1;
                let by = summary.by_subject.entry(entry.subject.clone()).or_default();
                if entry.executed {
                    let usd = if entry.estimated_cost_usd.is_finite()
                        && entry.estimated_cost_usd > 0.0
                    {
                        entry.estimated_cost_usd
                    } else {
                        0.0
                    };
                    summary.attempts += 1;
                    summary.estimated_cost_usd += usd;
                    cost.attempts += 1;
                    cost.estimated_cost_usd += usd;
                    by.attempts += 1;
                    by.estimated_cost_usd += usd;
                }
                if entry.event == "cost_capped" || entry.status.contains("cost_capped") {
                    summary.cost_capped_events += 1;
                    cost.cost_capped_events += 1;
                    by.cost_capped_events += 1;
                }
                if by
                    .last_used_at
                    .as_ref()
                    .is_none_or(|last| entry.timestamp.as_str() > last.as_str())
                {
                    by.last_used_at = Some(entry.timestamp.clone());
                }
            }
            Err(_) => summary.malformed_lines += 1,
        }
    }
    (summary, cost)
}

#[derive(Debug, Clone)]
pub struct CostCapBlocked {
    pub provider_id: String,
    pub cap_usd: f64,
    pub estimated_cost_usd: f64,
    pub reason: String,
    pub invalid_price: bool,
}

impl std::fmt::Display for CostCapBlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cost_capped: provider='{}' estimated_cost_usd={:.6} cost_cap_usd={:.6} reason={}",
            self.provider_id, self.estimated_cost_usd, self.cap_usd, self.reason
        )
    }
}

impl std::error::Error for CostCapBlocked {}

#[derive(Debug, Default)]
struct BudgetState {
    spent_micros: u64,
    reserved_micros: u64,
    capped: bool,
    blocked_estimated_micros: u64,
    blocked_provider: Option<String>,
    blocked_reason: Option<String>,
}

struct BudgetInner {
    cap_micros: u64,
    cap_usd: f64,
    deep: bool,
    ledger: UsageLedger,
    state: Mutex<BudgetState>,
    any_capped: AtomicBool,
}

/// Shared per-request budget. All reservations use integer micro-USD and are checked atomically
/// under a mutex, so concurrent fan-out never exceeds the cap.
pub struct CostBudget {
    inner: Arc<BudgetInner>,
}

impl Clone for CostBudget {
    fn clone(&self) -> Self { Self { inner: self.inner.clone() } }
}
impl std::fmt::Debug for CostBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CostBudget").field("cap_usd", &self.inner.cap_usd).finish()
    }
}

/// RAII reservation: once reserved, the estimated cost counts as spent even if the call fails
/// or is cancelled, matching "every actually initiated paid attempt" bookkeeping.
pub struct CostPermit {
    inner: Arc<BudgetInner>,
    micros: u64,
    provider_id: String,
    estimated_usd: f64,
    committed: bool,
}

impl std::fmt::Debug for CostPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CostPermit")
            .field("provider_id", &self.provider_id)
            .field("micros", &self.micros)
            .finish()
    }
}

impl Drop for CostPermit {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let Ok(mut st) = self.inner.state.lock() {
            st.reserved_micros = st.reserved_micros.saturating_sub(self.micros);
            st.spent_micros = st.spent_micros.saturating_add(self.micros);
        }
        self.committed = true;
    }
}

impl CostPermit {
    pub fn estimated_cost_usd(&self) -> f64 {
        self.estimated_usd
    }
    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }
}

impl CostBudget {
    pub fn new(cap_usd: f64, deep: bool, ledger: UsageLedger) -> Result<Self> {
        let validated = validate_explicit_max_cost_usd(cap_usd)?;
        let cap_micros = usd_to_micros_checked(validated)?;
        Ok(Self {
            inner: Arc::new(BudgetInner {
                cap_micros,
                cap_usd: validated,
                deep,
                ledger,
                state: Mutex::new(BudgetState::default()),
                any_capped: AtomicBool::new(false),
            }),
        })
    }

    pub fn cap_usd(&self) -> f64 {
        self.inner.cap_usd
    }

    pub fn deep(&self) -> bool {
        self.inner.deep
    }

    pub fn ledger(&self) -> &UsageLedger {
        &self.inner.ledger
    }

    pub fn is_cost_capped(&self) -> bool {
        self.inner.any_capped.load(Ordering::SeqCst)
            || self.inner.state.lock().map(|s| s.capped).unwrap_or(false)
    }

    fn mark_blocked_locked(&self, st: &mut BudgetState, blocked: &CostCapBlocked, micros: u64) {
        st.capped = true;
        st.blocked_estimated_micros = st.blocked_estimated_micros.saturating_add(micros);
        if st.blocked_provider.is_none() {
            st.blocked_provider = Some(blocked.provider_id.clone());
            st.blocked_reason = Some(blocked.reason.clone());
        }
        self.inner.any_capped.store(true, Ordering::SeqCst);
    }

    /// Reserves estimated cost for one paid upstream attempt. Returns a permit when the attempt
    /// fits within `spent + reserved + estimated <= cap`; otherwise records a distinct
    /// non-executed `cost_capped` ledger line and fails closed.
    pub fn reserve(
        &self,
        provider_id: &str,
        explicit_estimate_usd: Option<f64>,
    ) -> std::result::Result<CostPermit, CostCapBlocked> {
        let provider = sanitized_provider(provider_id);
        let explicit = match explicit_estimate_usd {
            Some(v) if !v.is_finite() || v <= 0.0 => {
                let blocked = CostCapBlocked {
                    provider_id: provider.clone(),
                    cap_usd: self.inner.cap_usd,
                    estimated_cost_usd: 0.0,
                    reason: "invalid_or_missing_estimated_cost".to_string(),
                    invalid_price: true,
                };
                let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
                self.mark_blocked_locked(&mut st, &blocked, 0);
                drop(st);
                self.inner.ledger.record_event(
                    &provider,
                    0.0,
                    self.inner.cap_usd,
                    self.inner.deep,
                    "cost_capped",
                    false,
                    "invalid_or_missing_estimated_price",
                );
                return Err(blocked);
            }
            other => other,
        };
        let usd = match estimate_paid_call_usd(&provider, explicit) {
            Ok(v) => v,
            Err(_) => {
                let blocked = CostCapBlocked {
                    provider_id: provider.clone(),
                    cap_usd: self.inner.cap_usd,
                    estimated_cost_usd: 0.0,
                    reason: "missing_or_invalid_estimated_cost".to_string(),
                    invalid_price: true,
                };
                let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
                self.mark_blocked_locked(&mut st, &blocked, 0);
                drop(st);
                self.inner.ledger.record_event(
                    &provider,
                    0.0,
                    self.inner.cap_usd,
                    self.inner.deep,
                    "cost_capped",
                    false,
                    "missing_or_invalid_estimated_price",
                );
                return Err(blocked);
            }
        };
        let micros = match usd_to_micros_checked(usd) {
            Ok(m) => m,
            Err(_) => {
                let blocked = CostCapBlocked {
                    provider_id: provider.clone(),
                    cap_usd: self.inner.cap_usd,
                    estimated_cost_usd: usd,
                    reason: "invalid_micro_usd_estimate".to_string(),
                    invalid_price: true,
                };
                let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
                self.mark_blocked_locked(&mut st, &blocked, 0);
                drop(st);
                self.inner.ledger.record_event(
                    &provider,
                    usd,
                    self.inner.cap_usd,
                    self.inner.deep,
                    "cost_capped",
                    false,
                    "invalid_micro_usd_estimate",
                );
                return Err(blocked);
            }
        };

        let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        let required = st
            .spent_micros
            .saturating_add(st.reserved_micros)
            .saturating_add(micros);
        if st.capped || required > self.inner.cap_micros {
            let reason = if st.capped {
                "already_capped_in_request"
            } else {
                "spent_plus_reserved_plus_estimate_exceeds_cap"
            };
            let blocked = CostCapBlocked {
                provider_id: provider.clone(),
                cap_usd: self.inner.cap_usd,
                estimated_cost_usd: usd,
                reason: reason.to_string(),
                invalid_price: false,
            };
            self.mark_blocked_locked(&mut st, &blocked, micros);
            drop(st);
            self.inner.ledger.record_event(
                &provider,
                usd,
                self.inner.cap_usd,
                self.inner.deep,
                "cost_capped",
                false,
                "skipped_cost_capped",
            );
            return Err(blocked);
        }
        st.reserved_micros = st.reserved_micros.saturating_add(micros);
        drop(st);
        // Logged just before the actual upstream request is about to be issued.
        self.inner.ledger.record_event(
            &provider,
            usd,
            self.inner.cap_usd,
            self.inner.deep,
            "paid_attempt",
            true,
            "attempt",
        );
        Ok(CostPermit {
            inner: self.inner.clone(),
            micros,
            provider_id: provider,
            estimated_usd: usd,
            committed: false,
        })
    }

    /// Total estimated cost reserved/committed by executed attempts (never exceeds the cap).
    pub fn estimated_cost_usd(&self) -> f64 {
        let st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        // Cost actually reserved/spent by executed attempts (blocked estimates are exposed
        // separately via `blocked_estimated_cost_usd` and never inflate reported spend).
        let total = st.spent_micros.saturating_add(st.reserved_micros);
        total as f64 / MICROS_PER_USD as f64
    }

    pub fn committed_cost_usd(&self) -> f64 {
        let st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        (st.spent_micros.saturating_add(st.reserved_micros)) as f64 / MICROS_PER_USD as f64
    }

    pub fn blocked_estimated_cost_usd(&self) -> Option<f64> {
        let st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        (st.blocked_estimated_micros > 0)
            .then(|| st.blocked_estimated_micros as f64 / MICROS_PER_USD as f64)
    }

    pub fn blocked_reason(&self) -> Option<String> {
        let st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        st.blocked_reason.clone()
    }
}


tokio::task_local! {
    static REQUEST_COST_BUDGET: CostBudget;
}

/// Runs a request future with the shared per-request cost budget visible to nested adapters
/// (e.g. Monid paid endpoints, auto-open fallbacks) without threading extra arguments.
pub async fn with_request_budget<F: std::future::Future>(budget: CostBudget, fut: F) -> F::Output {
    REQUEST_COST_BUDGET.scope(budget, fut).await
}

pub fn current_request_budget() -> Option<CostBudget> {
    REQUEST_COST_BUDGET.try_with(|b| b.clone()).ok()
}

/// Reserves a paid call using the current task-local budget when present. Adapters invoked
/// directly in legacy unit tests (no request scope) remain pass-through; every formal CLI/HTTP
/// entry point installs a budget at the request boundary.
pub fn reserve_current_paid_call(
    provider_id: &str,
    explicit_estimate_usd: Option<f64>,
) -> anyhow::Result<Option<CostPermit>> {
    match current_request_budget() {
        Some(budget) => budget
            .reserve(provider_id, explicit_estimate_usd)
            .map(Some)
            .map_err(anyhow::Error::new),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_and_explicit_validation() {
        assert_eq!(resolve_cost_cap_usd(None, false, None).unwrap(), 0.05);
        assert_eq!(resolve_cost_cap_usd(None, true, None).unwrap(), 0.25);
        assert!(validate_explicit_max_cost_usd(1.0001).is_err());
        assert!(validate_explicit_max_cost_usd(f64::NAN).is_err());
        assert!(validate_explicit_max_cost_usd(0.0).is_err());
        assert!(validate_explicit_max_cost_usd(-1.0).is_err());
        assert!(validate_explicit_max_cost_usd(f64::INFINITY).is_err());
        let cfg = CostCapConfig {
            standard_usd: Some(0.01),
            deep_usd: Some(0.02),
            max_usd: Some(0.5),
        };
        assert_eq!(resolve_cost_cap_usd(None, false, Some(&cfg)).unwrap(), 0.01);
        assert_eq!(resolve_cost_cap_usd(None, true, Some(&cfg)).unwrap(), 0.02);
        assert_eq!(resolve_cost_cap_usd(Some(0.1), false, Some(&cfg)).unwrap(), 0.1);
    }
}
