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

fn usd_to_micros_exact(usd: f64, round_up: bool) -> Result<u64> {
    if !usd.is_finite() || usd <= 0.0 {
        bail!("invalid USD amount: must be finite and strictly positive");
    }
    // Convert the shortest round-tripping decimal representation exactly (no fixed-width
    // decimal formatting that can round a sub-micro cap up to the next micro-USD).
    if usd > 1.0e12 {
        bail!("invalid USD amount: out of micro-USD range");
    }
    let raw = format!("{}", usd);
    let (mantissa, exp10): (&str, i32) = match raw.split_once(['e', 'E']) {
        Some((m, e)) => (
            m,
            e.parse::<i32>()
                .map_err(|_| anyhow!("invalid USD decimal representation"))?,
        ),
        None => (raw.as_str(), 0),
    };
    let (whole_s, frac_s) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if !whole_s.chars().all(|c| c.is_ascii_digit())
        || !frac_s.chars().all(|c| c.is_ascii_digit())
    {
        bail!("invalid USD decimal representation");
    }
    let digits = format!("{}{}", whole_s, frac_s);
    // Decimal point position relative to the digit string: whole_digits + exponent.
    let point = whole_s.len() as i32 + exp10;
    let digit_at = |idx: i32| -> char {
        if idx < 0 || idx as usize >= digits.len() {
            '0'
        } else {
            digits.as_bytes()[idx as usize] as char
        }
    };
    let mut whole_digits = String::new();
    if point > 0 {
        for i in 0..point {
            whole_digits.push(digit_at(i));
        }
    }
    // Fractional digits at positions 0..6 after the decimal point.
    let mut frac6 = String::new();
    for k in 0..6 {
        frac6.push(digit_at(point + k));
    }
    // Any nonzero digit beyond 6 fractional places (or an implicit trailing position) is a remainder.
    let mut remainder_nonzero = false;
    let first_tail = point + 6;
    if first_tail < 0 {
        // Decimal point is to the right of the digit string; implicit fractional digits are zero.
        remainder_nonzero = false;
    } else {
        for idx in first_tail.max(0)..digits.len() as i32 {
            if digits.as_bytes()[idx as usize] != b'0' {
                remainder_nonzero = true;
                break;
            }
        }
    }
    let whole: u128 = if whole_digits.is_empty() {
        0
    } else {
        whole_digits
            .parse()
            .map_err(|_| anyhow!("invalid USD decimal representation"))?
    };
    let micro_part: u128 = frac6
        .parse()
        .map_err(|_| anyhow!("invalid USD decimal representation"))?;
    let mut micros = whole
        .checked_mul(MICROS_PER_USD as u128)
        .and_then(|v| v.checked_add(micro_part))
        .ok_or_else(|| anyhow!("invalid USD amount: out of micro-USD range"))?;
    if round_up && remainder_nonzero {
        micros = micros.saturating_add(1);
    }
    if micros == 0 || micros > (u64::MAX / 2) as u128 {
        bail!("invalid USD amount: not representable in micro-USD");
    }
    Ok(micros as u64)
}

/// Converts an estimated price to integer micro-USD, rounding UP so a sub-micro price can
/// never undercount a charge (and rejected if unrepresentable/zero after conversion).
pub fn usd_to_micros_checked(usd: f64) -> Result<u64> {
    usd_to_micros_exact(usd, true)
}

/// Converts a budget cap to integer micro-USD, rounding DOWN so the hard cap can never be
/// relaxed by binary/rounding drift. Caps below 1 micro-USD are rejected as unrepresentable.
pub fn cap_usd_to_micros_checked(usd: f64) -> Result<u64> {
    usd_to_micros_exact(usd, false)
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
    write_error: Arc<Mutex<Option<String>>>,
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
            write_error: Arc::new(Mutex::new(None)),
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
            // Cross-process / cross-instance coordination by file: acquire an OS file lock
            // (flock on Unix, LockFileEx on Windows) around the complete single-write append.
            let lock_path = self.state_dir.join(format!("{}.lock", USAGE_LEDGER_FILENAME));
            let mut lock_opts = OpenOptions::new();
            lock_opts.create(true).read(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                lock_opts.mode(0o600);
            }
            let lock_file: File = lock_opts.open(&lock_path)?;
            lock_file
                .lock()
                .map_err(|e| anyhow!("lock failed: {}", e))?;
            let append_result: Result<()> = (|| {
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
                let mut line = serde_json::to_string(entry)?;
                line.push('\n');
                file.write_all(line.as_bytes())?;
                file.flush()?;
                Ok(())
            })();
            let _ = lock_file.unlock();
            append_result
        })();
        if let Err(err) = result {
            // Persistence failures are non-fatal to queries, but never silently swallowed:
            // expose a sanitized signal without paths, URLs, subjects or raw error text.
            let kind = err
                .downcast_ref::<std::io::Error>()
                .map(|e| format!("{:?}", e.kind()))
                .unwrap_or_else(|| "internal".to_string());
            let signal = format!("usage_ledger_write_failed:{}", kind);
            if let Ok(mut slot) = self.write_error.lock() {
                *slot = Some(signal.clone());
            }
            eprintln!("wrr: {}", signal);
        }
    }

    /// Sanitized last write error class (never contains a path, subject, URL or raw error text).
    pub fn last_write_error(&self) -> Option<String> {
        self.write_error.lock().ok().and_then(|g| g.clone())
    }

    /// Returns and clears the last sanitized write error signal.
    pub fn take_write_error(&self) -> Option<String> {
        self.write_error.lock().ok().and_then(|mut g| g.take())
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
                // Validate timestamp strictly and re-sanitize subject even for tampered/crafted
                // ledger lines so summary output can never echo emails/paths/URLs/IPs.
                let Ok(parsed_ts) = chrono::DateTime::parse_from_rfc3339(entry.timestamp.trim())
                else {
                    summary.malformed_lines += 1;
                    continue;
                };
                let safe_subject = sanitize_ledger_label(&entry.subject, "cli");
                summary.total_entries += 1;
                let by = summary.by_subject.entry(safe_subject).or_default();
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
                let ts_norm = parsed_ts.with_timezone(&chrono::Utc).to_rfc3339();
                if by
                    .last_used_at
                    .as_ref()
                    .and_then(|last| chrono::DateTime::parse_from_rfc3339(last).ok())
                    .is_none_or(|last| parsed_ts > last)
                {
                    by.last_used_at = Some(ts_norm);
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
    billing_config: Option<crate::channels::ChannelsConfig>,
    state: Mutex<BudgetState>,
    any_capped: AtomicBool,
    /// Serializes delegated remote-hub requests sharing this request budget so each allocation
    /// sees the remaining cap after prior remote spend settles. Tokio mutex is safe to hold
    /// across the remote HTTP await without blocking the runtime.
    remote_gate: Arc<tokio::sync::Mutex<()>>,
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

/// RAII reservation. `commit()` must be called immediately before actually issuing the paid
/// upstream request; uncommitted permits release their reservation without an executed row.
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
        // Never initiated: release the reservation without recording an executed attempt.
        if let Ok(mut st) = self.inner.state.lock() {
            st.reserved_micros = st.reserved_micros.saturating_sub(self.micros);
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

    /// Called immediately before actually issuing the paid upstream call. Atomically moves the
    /// reservation into spent and appends the executed ledger line. Dropping an uncommitted
    /// permit (config/quota refusal, cancelled branch) releases it with zero ledger rows.
    pub fn commit(mut self) {
        if self.committed {
            return;
        }
        {
            let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
            st.reserved_micros = st.reserved_micros.saturating_sub(self.micros);
            st.spent_micros = st.spent_micros.saturating_add(self.micros);
        }
        self.committed = true;
        self.inner.ledger.record_event(
            &self.provider_id,
            self.estimated_usd,
            self.inner.cap_usd,
            self.inner.deep,
            "paid_attempt",
            true,
            "attempt",
        );
        record_request_source_metric(&self.provider_id, true, self.estimated_usd);
    }
}

impl CostBudget {
    pub fn new(cap_usd: f64, deep: bool, ledger: UsageLedger) -> Result<Self> {
        let validated = validate_explicit_max_cost_usd(cap_usd)?;
        let cap_micros = cap_usd_to_micros_checked(validated)?;
        Ok(Self {
            inner: Arc::new(BudgetInner {
                cap_micros,
                cap_usd: validated,
                deep,
                ledger,
                billing_config: None,
                state: Mutex::new(BudgetState::default()),
                any_capped: AtomicBool::new(false),
                remote_gate: Arc::new(tokio::sync::Mutex::new(())),
            }),
        })
    }

    /// Attach the request's configuration snapshot so adapter-level reservations honor the
    /// effective configured billing mode (paid providers charge; free/disabled do not).
    pub fn with_channels_config(mut self, cfg: &crate::channels::ChannelsConfig) -> Self {
        self.inner = Arc::new(BudgetInner {
            cap_micros: self.inner.cap_micros,
            cap_usd: self.inner.cap_usd,
            deep: self.inner.deep,
            ledger: self.inner.ledger.clone(),
            billing_config: Some(cfg.clone()),
            state: Mutex::new(BudgetState::default()),
            any_capped: AtomicBool::new(false),
            remote_gate: self.inner.remote_gate.clone(),
        });
        self
    }

    pub fn provider_configured_paid(&self, provider_id: &str) -> bool {
        match &self.inner.billing_config {
            Some(cfg) => cfg.provider_billing(provider_id) == crate::channels::BillingMode::Paid,
            None => true,
        }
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
        // The executed ledger line is written only by CostPermit::commit immediately before
        // the actual upstream request is issued; uncommitted permits release on drop.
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

    pub fn remaining_micros(&self) -> u64 {
        let st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        if st.capped {
            return 0;
        }
        let used = st.spent_micros.saturating_add(st.reserved_micros);
        self.inner.cap_micros.saturating_sub(used)
    }

    pub fn remaining_usd(&self) -> f64 {
        self.remaining_micros() as f64 / MICROS_PER_USD as f64
    }

    /// Atomically allocate the remaining request allowance to a delegated remote request.
    /// Concurrent remote/local paid branches cannot double-spend the same remaining budget.
    /// Per-request async gate that serializes remote delegation allocations and their settle.
    pub async fn lock_remote_gate(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.inner.remote_gate.clone().lock_owned().await
    }

    pub fn allocate_remote_allowance(&self) -> std::result::Result<RemoteAllowance, CostCapBlocked> {
        let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        let used = st.spent_micros.saturating_add(st.reserved_micros);
        let available = if st.capped {
            0
        } else {
            self.inner.cap_micros.saturating_sub(used)
        };
        if available == 0 {
            let blocked = CostCapBlocked {
                provider_id: "remote".to_string(),
                cap_usd: self.inner.cap_usd,
                estimated_cost_usd: 0.0,
                reason: if st.capped {
                    "already_capped_in_request".to_string()
                } else {
                    "remote_budget_exhausted".to_string()
                },
                invalid_price: false,
            };
            self.mark_blocked_locked(&mut st, &blocked, 0);
            drop(st);
            return Err(blocked);
        }
        st.reserved_micros = st.reserved_micros.saturating_add(available);
        Ok(RemoteAllowance {
            inner: self.inner.clone(),
            allocated_micros: available,
            settled: false,
            dispatched: false,
        })
    }
}

/// RAII allocation of the remaining local cap to one remote delegated request. The caller sends
/// `allocated_micros / 1e6` as `max_cost_usd`; `settle` records the remote-reported actual spend
/// and truncation status. Drop releases the allocation only if the remote request was never
/// dispatched; once dispatched, a dropped/cancelled future keeps the unresolved reservation frozen.
pub struct RemoteAllowance {
    inner: Arc<BudgetInner>,
    allocated_micros: u64,
    settled: bool,
    dispatched: bool,
}

impl RemoteAllowance {
    pub fn allocated_usd(&self) -> f64 {
        self.allocated_micros as f64 / MICROS_PER_USD as f64
    }

    /// Mark that the network request is about to be issued. From this point any drop or
    /// cancellation freezes the unresolved reservation instead of releasing it for local fallback.
    pub(crate) fn mark_dispatched(&mut self) {
        self.dispatched = true;
    }

    /// Keep the unresolved reservation frozen after a request may already have reached the
    /// remote side (e.g. HTTP 502 / transport failure). It is never released back for local
    /// fallback use because remote spend may still have occurred.
    pub fn freeze(mut self) {
        self.settled = true;
    }

    pub fn settle(
        mut self,
        used_usd: f64,
        capped: bool,
        capped_estimate_usd: Option<f64>,
        reason: Option<String>,
    ) {
        let used_micros = if used_usd.is_finite() && used_usd > 0.0 {
            usd_to_micros_checked(used_usd).unwrap_or(self.allocated_micros)
        } else {
            0
        };
        let capped_micros = capped_estimate_usd
            .filter(|v| v.is_finite() && *v > 0.0)
            .and_then(|v| usd_to_micros_checked(v).ok())
            .unwrap_or(0);
        {
            let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
            st.reserved_micros = st.reserved_micros.saturating_sub(self.allocated_micros);
            st.spent_micros = st.spent_micros.saturating_add(used_micros);
            if capped || used_micros > self.allocated_micros {
                st.capped = true;
                self.inner.any_capped.store(true, Ordering::SeqCst);
                st.blocked_estimated_micros =
                    st.blocked_estimated_micros.saturating_add(capped_micros);
                if st.blocked_reason.is_none() {
                    st.blocked_reason = Some(
                        reason.unwrap_or_else(|| "remote_cost_capped".to_string()),
                    );
                }
            }
        }
        self.settled = true;
    }
}

impl Drop for RemoteAllowance {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        if !self.dispatched {
            if let Ok(mut st) = self.inner.state.lock() {
                st.reserved_micros = st.reserved_micros.saturating_sub(self.allocated_micros);
            }
        }
        self.settled = true;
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

/// Request execution phase for a single appended attempt. Phases are bookkeeping only; every
/// record shares the same append-only request tracker so later skips can never erase history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptPhase {
    Search,
    Escalation,
    AutoOpen,
    Remote,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AttemptRecord {
    pub phase: AttemptPhase,
    pub hop: usize,
    pub provider_id: String,
    pub attempts: u64,
    pub cost_usd: f64,
}

#[derive(Debug, Default)]
struct AttemptTrackerState {
    current_hop: usize,
    records: Vec<AttemptRecord>,
}

/// The sole per-request append-only execution record. Every real upstream submission is
/// appended exactly once (paid after permit commit, free after the call executes); attempts,
/// sources_used and hop runtime_metrics are derived from this history at finalization.
#[derive(Debug, Default)]
pub struct AttemptTracker {
    state: Mutex<AttemptTrackerState>,
}

impl AttemptTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_current_hop(&self, hop: usize) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.current_hop = hop;
    }

    pub fn current_hop(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .current_hop
    }

    pub fn record(
        &self,
        phase: AttemptPhase,
        provider_id: &str,
        attempts: u64,
        cost_usd: f64,
    ) {
        if attempts == 0 {
            return;
        }
        let hop = self.current_hop();
        self.record_at_hop(phase, hop, provider_id, attempts, cost_usd);
    }

    pub fn record_at_hop(
        &self,
        phase: AttemptPhase,
        hop: usize,
        provider_id: &str,
        attempts: u64,
        cost_usd: f64,
    ) {
        if attempts == 0 {
            return;
        }
        let safe_id = sanitized_provider(provider_id);
        let cost = if cost_usd.is_finite() && cost_usd > 0.0 {
            cost_usd
        } else {
            0.0
        };
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.records.push(AttemptRecord {
            phase,
            hop,
            provider_id: safe_id,
            attempts,
            cost_usd: cost,
        });
    }

    pub fn records(&self) -> Vec<AttemptRecord> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .records
            .clone()
    }

    /// Unique committed source IDs in first-commit order (never removed by later skips).
    pub fn sources_used(&self) -> Vec<String> {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let mut out = Vec::new();
        for rec in &st.records {
            if rec.attempts == 0 {
                continue;
            }
            if !out.iter().any(|existing| existing == &rec.provider_id) {
                out.push(rec.provider_id.clone());
            }
        }
        out
    }

    pub fn attempts_for_hop(&self, hop: usize) -> u64 {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.records
            .iter()
            .filter(|r| r.hop == hop)
            .map(|r| r.attempts)
            .sum()
    }

    pub fn cost_for_hop(&self, hop: usize) -> f64 {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.records
            .iter()
            .filter(|r| r.hop == hop)
            .map(|r| r.cost_usd)
            .sum()
    }

    pub fn attempts_for_provider_hop(&self, provider_id: &str, hop: usize) -> u64 {
        let key = sanitized_provider(provider_id);
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.records
            .iter()
            .filter(|r| r.hop == hop && r.provider_id == key)
            .map(|r| r.attempts)
            .sum()
    }

    pub fn attempts_by_source_for_hop(&self, hop: usize) -> BTreeMap<String, u64> {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let mut out = BTreeMap::new();
        for rec in &st.records {
            if rec.hop == hop {
                *out.entry(rec.provider_id.clone()).or_insert(0) += rec.attempts;
            }
        }
        out
    }

    pub fn attempts_for_provider(&self, provider_id: &str) -> u64 {
        let key = sanitized_provider(provider_id);
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.records
            .iter()
            .filter(|r| r.provider_id == key)
            .map(|r| r.attempts)
            .sum()
    }

    pub fn cost_for_provider(&self, provider_id: &str) -> f64 {
        let key = sanitized_provider(provider_id);
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.records
            .iter()
            .filter(|r| r.provider_id == key)
            .map(|r| r.cost_usd)
            .sum()
    }
}

tokio::task_local! {
    /// Per-request append-only attempt history shared by search/escalation/auto-open/remote.
    static REQUEST_ATTEMPT_TRACKER: Arc<AttemptTracker>;
    static REQUEST_ATTEMPT_PHASE: AttemptPhase;
}

pub async fn scope_request_source_metrics<F: std::future::Future>(fut: F) -> F::Output {
    REQUEST_ATTEMPT_TRACKER
        .scope(Arc::new(AttemptTracker::new()), fut)
        .await
}

pub async fn with_attempt_phase<F: std::future::Future>(
    phase: AttemptPhase,
    fut: F,
) -> F::Output {
    REQUEST_ATTEMPT_PHASE.scope(phase, fut).await
}

pub fn current_attempt_phase() -> AttemptPhase {
    REQUEST_ATTEMPT_PHASE
        .try_with(|phase| *phase)
        .unwrap_or(AttemptPhase::Search)
}

pub fn current_attempt_tracker() -> Option<Arc<AttemptTracker>> {
    REQUEST_ATTEMPT_TRACKER.try_with(Arc::clone).ok()
}

pub fn record_current_attempt(provider_id: &str, attempts: u64, cost_usd: f64) {
    if let Some(tracker) = current_attempt_tracker() {
        tracker.record(
            current_attempt_phase(),
            provider_id,
            attempts,
            cost_usd,
        );
    }
}

pub fn record_request_source_metric(provider_id: &str, attempted: bool, cost_usd: f64) {
    if attempted {
        record_current_attempt(provider_id, 1, cost_usd);
    }
}

/// Records a free provider attempt only after the actual call completed/issued. It appends the
/// matching executed ledger line and the tracker record; launch skips never call this helper.
pub fn record_free_attempt(provider_id: &str) {
    record_free_attempt_phase(current_attempt_phase(), provider_id);
}

pub fn record_free_attempt_phase(phase: AttemptPhase, provider_id: &str) {
    if let Some(tracker) = current_attempt_tracker() {
        tracker.record(phase, provider_id, 1, 0.0);
    }
    if let Some(budget) = current_request_budget() {
        budget.ledger().record_event(
            provider_id,
            0.0,
            budget.cap_usd(),
            budget.deep(),
            "free_attempt",
            true,
            "executed",
        );
    }
}

/// Merge a successful remote response into the local request history and ledger. Every remote
/// source (requested, reported, or returned in evidence) gets at least one attempt; extra
/// reported attempts are assigned deterministically while preserving the total.
pub fn record_remote_attempts(sources: &[String], total_attempts: u64, total_cost_usd: f64) {
    let mut unique: Vec<String> = Vec::new();
    for raw in sources {
        let id = sanitized_provider(raw);
        if id == "unknown" {
            continue;
        }
        if !unique.iter().any(|existing| existing == &id) {
            unique.push(id);
        }
    }
    if unique.is_empty() {
        return;
    }
    let attempts = total_attempts.max(unique.len() as u64);
    let cost = if total_cost_usd.is_finite() && total_cost_usd > 0.0 {
        total_cost_usd
    } else {
        0.0
    };
    if let Some(tracker) = current_attempt_tracker() {
        let mut remaining = attempts;
        for (idx, source) in unique.iter().enumerate() {
            let is_last = idx + 1 == unique.len();
            let count = if is_last {
                remaining.max(1)
            } else {
                remaining.min(1)
            };
            remaining = remaining.saturating_sub(count);
            let share = if idx == 0 { cost } else { 0.0 };
            tracker.record(AttemptPhase::Remote, source, count, share);
        }
    }
    if let Some(budget) = current_request_budget() {
        let mut remaining = attempts;
        for (idx, source) in unique.iter().enumerate() {
            let is_last = idx + 1 == unique.len();
            let count = if is_last {
                remaining.max(1)
            } else {
                remaining.min(1)
            };
            remaining = remaining.saturating_sub(count);
            for _ in 0..count {
                budget.ledger().record_event(
                    source,
                    if idx == 0 { cost } else { 0.0 },
                    budget.cap_usd(),
                    budget.deep(),
                    "remote_attempt",
                    true,
                    "executed",
                );
            }
        }
    }
}

pub fn current_request_source_metrics(ids: &[String]) -> Option<(u64, f64)> {
    let tracker = current_attempt_tracker()?;
    if ids.is_empty() {
        return Some((0, 0.0));
    }
    let mut attempts = 0u64;
    let mut cost = 0.0f64;
    for id in ids {
        attempts = attempts.saturating_add(tracker.attempts_for_provider(id));
        cost += tracker.cost_for_provider(id);
    }
    Some((attempts, cost))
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
        Some(budget) => {
            // Explicit dynamic prices (e.g. paid Monid endpoints) are gated by their own
            // paid-policy check before reaching here; otherwise honor configured billing.
            if explicit_estimate_usd.is_none()
                && !budget.provider_configured_paid(provider_id)
            {
                return Ok(None);
            }
            budget
                .reserve(provider_id, explicit_estimate_usd)
                .map(Some)
                .map_err(anyhow::Error::new)
        }
        None => Ok(None),
    }
}

/// Reserve a paid call only when the configured billing mode says Paid; returns Ok(None) for
/// free providers (used by open/waterfall branches that know the provider id).
pub fn reserve_configured_paid_call(
    provider_id: &str,
    explicit_estimate_usd: Option<f64>,
) -> anyhow::Result<Option<CostPermit>> {
    reserve_current_paid_call(provider_id, explicit_estimate_usd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn attempt_tracker_is_append_only_and_derives_sources_hops_ledger() {
        let dir = std::env::temp_dir().join(format!(
            "wrr-tracker-test-{}",
            uuid::Uuid::new_v4()
        ));
        let ledger = UsageLedger::new(dir.clone());
        let budget = CostBudget::new(0.05, false, ledger).unwrap();
        let summary = with_request_budget(budget.clone(), async {
            scope_request_source_metrics(async {
                let tracker = current_attempt_tracker().unwrap();
                tracker.set_current_hop(1);
                with_attempt_phase(AttemptPhase::Search, async {
                    record_free_attempt("seed");
                    reserve_current_paid_call("exa", Some(0.005))
                        .unwrap()
                        .unwrap()
                        .commit();
                })
                .await;
                tracker.set_current_hop(2);
                // A later skip/cap must never deduct prior hop records.
                record_free_attempt("seed");
                record_remote_attempts(
                    &["composio:reddit".to_string()],
                    1,
                    0.0,
                );
                (
                    tracker.sources_used(),
                    tracker.attempts_for_hop(1),
                    tracker.attempts_for_hop(2),
                    tracker.cost_for_hop(1),
                )
            })
            .await
        })
        .await;
        assert_eq!(
            summary.0,
            vec![
                "seed".to_string(),
                "exa".to_string(),
                "composio:reddit".to_string()
            ]
        );
        assert_eq!(summary.1, 2);
        assert_eq!(summary.2, 2);
        assert!((summary.3 - 0.005).abs() < 1e-9);
        let raw = std::fs::read_to_string(dir.join(USAGE_LEDGER_FILENAME)).unwrap();
        let rows: Vec<serde_json::Value> = raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(rows.len(), 4, "one executed row per tracked attempt: {raw}");
        assert_eq!(
            rows.iter()
                .filter(|r| r["executed"].as_bool() == Some(true))
                .count(),
            4
        );
        let _ = std::fs::remove_dir_all(dir);
    }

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
