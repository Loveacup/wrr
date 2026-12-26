//! Unified provider contract and runtime controls used by the routing layer.
//!
//! The contract is deliberately independent from concrete source adapters. A new provider can
//! expose one `Provider` implementation without modifying the router's selection logic.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelLayer {
    L0,
    L1,
    L2,
    L3,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChannelLabel {
    pub provider: String,
    pub channel: String,
    pub layer: ChannelLayer,
}

impl ChannelLabel {
    pub fn new(
        provider: impl Into<String>,
        channel: impl Into<String>,
        layer: ChannelLayer,
    ) -> Self {
        Self {
            provider: provider.into(),
            channel: channel.into(),
            layer,
        }
    }

    pub fn is_fast_path(&self) -> bool {
        matches!(self.layer, ChannelLayer::L0 | ChannelLayer::L1)
    }

    pub fn key(&self) -> String {
        format!("{}:{}:{:?}", self.provider, self.channel, self.layer).to_ascii_lowercase()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderRequest {
    pub query: String,
    pub max_results: usize,
    pub label: ChannelLabel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderResponse<T> {
    pub value: T,
    pub label: ChannelLabel,
    pub latency_ms: u64,
    pub cost_usd: f64,
}

#[async_trait]
pub trait Provider: Send + Sync {
    fn id(&self) -> &str;
    fn labels(&self) -> &[ChannelLabel];
    async fn query(
        &self,
        request: ProviderRequest,
    ) -> anyhow::Result<ProviderResponse<serde_json::Value>>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeAccounting {
    pub attempts: u64,
    pub successes: u64,
    pub failures: u64,
    pub empty_results: u64,
    pub timeout_count: u64,
    pub total_latency_ms: u64,
    pub total_cost_usd: f64,
    #[serde(default)]
    pub slow_count: u64,
    #[serde(default)]
    pub last_fault: String,
    /// A bounded latency ring keeps routing decisions stable without unbounded runtime files.
    #[serde(default)]
    pub recent_latencies_ms: Vec<u64>,
    #[serde(default)]
    pub last_attempted_ms: Option<u128>,
}

impl Default for RuntimeAccounting {
    fn default() -> Self {
        Self {
            attempts: 0,
            successes: 0,
            failures: 0,
            empty_results: 0,
            timeout_count: 0,
            total_latency_ms: 0,
            total_cost_usd: 0.0,
            slow_count: 0,
            last_fault: String::new(),
            recent_latencies_ms: Vec::new(),
            last_attempted_ms: None,
        }
    }
}

impl RuntimeAccounting {
    const LATENCY_RING_CAPACITY: usize = 16;
    const SLOW_LATENCY_MS: u64 = 8_000;
    const REPROBE_INTERVAL_MS: u128 = 600_000;

    fn record_latency(&mut self, latency: Duration) {
        let millis = latency.as_millis().min(u64::MAX as u128) as u64;
        self.recent_latencies_ms.push(millis);
        if self.recent_latencies_ms.len() > Self::LATENCY_RING_CAPACITY {
            let excess = self.recent_latencies_ms.len() - Self::LATENCY_RING_CAPACITY;
            self.recent_latencies_ms.drain(..excess);
        }
        self.last_attempted_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|duration| duration.as_millis());
    }

    pub fn p90_latency_ms(&self) -> u64 {
        if self.recent_latencies_ms.is_empty() {
            return 0;
        }
        let mut values = self.recent_latencies_ms.clone();
        values.sort_unstable();
        let rank = ((values.len() as f64) * 0.90).ceil() as usize;
        values[rank.saturating_sub(1).min(values.len() - 1)]
    }

    pub fn recent_slow_ratio(&self) -> f64 {
        if self.recent_latencies_ms.is_empty() {
            return 0.0;
        }
        let slow = self
            .recent_latencies_ms
            .iter()
            .filter(|latency| **latency >= Self::SLOW_LATENCY_MS)
            .count();
        slow as f64 / self.recent_latencies_ms.len() as f64
    }

    pub fn recent_timeout_ratio(&self) -> f64 {
        if self.attempts == 0 {
            return 0.0;
        }
        self.timeout_count as f64 / self.attempts as f64
    }

    pub fn slow_reprobe_due(&self, now_ms: u128) -> bool {
        self.last_attempted_ms
            .map(|last| now_ms >= last.saturating_add(Self::REPROBE_INTERVAL_MS))
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakerConfig {
    pub failure_threshold: u32,
    pub cooldown: Duration,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            cooldown: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderRuntime {
    pub state: BreakerState,
    pub consecutive_failures: u32,
    pub opened_at_ms: Option<u128>,
    pub accounting: RuntimeAccounting,
    #[serde(skip)]
    pub(crate) opened_at: Option<Instant>,
    #[serde(default)]
    pub config: BreakerConfig,
}

impl Default for ProviderRuntime {
    fn default() -> Self {
        Self {
            state: BreakerState::Closed,
            consecutive_failures: 0,
            opened_at_ms: None,
            accounting: RuntimeAccounting::default(),
            opened_at: None,
            config: BreakerConfig::default(),
        }
    }
}

impl ProviderRuntime {
    pub fn can_attempt(&mut self) -> bool {
        if self.state != BreakerState::Open {
            return true;
        }
        if self
            .opened_at
            .map(|t| t.elapsed() >= self.config.cooldown)
            .unwrap_or(false)
        {
            self.state = BreakerState::HalfOpen;
            return true;
        }
        false
    }

    pub fn record_success(&mut self, latency: Duration, cost_usd: f64, empty: bool) {
        self.accounting.attempts += 1;
        self.accounting.successes += 1;
        self.accounting.last_fault.clear();
        self.accounting.total_latency_ms += latency.as_millis() as u64;
        self.accounting.record_latency(latency);
        if latency >= Duration::from_secs(8) {
            self.accounting.slow_count += 1;
        }
        if cost_usd.is_finite() && cost_usd >= 0.0 {
            self.accounting.total_cost_usd += cost_usd;
        }
        if empty {
            self.accounting.empty_results += 1;
        }
        self.consecutive_failures = 0;
        self.state = BreakerState::Closed;
        self.opened_at = None;
        self.opened_at_ms = None;
    }

    pub fn is_breaker_blocking_now(&self, now_ms: u128) -> bool {
        if self.state == BreakerState::HalfOpen {
            return self.opened_at_ms.is_some_and(|t| now_ms < t.saturating_add(30_000));
        }
        if self.state != BreakerState::Open {
            return false;
        }
        let Some(opened) = self.opened_at_ms else {
            return true;
        };
        now_ms < opened.saturating_add(self.config.cooldown.as_millis())
    }

    pub fn slow_penalty_tier(&self, now_ms: u128) -> u8 {
        if self.accounting.attempts < 2 {
            return 0;
        }
        let slow = self.accounting.p90_latency_ms() >= 8_000
            || self.accounting.recent_slow_ratio() >= 0.5
            || self.accounting.recent_timeout_ratio() >= 0.5;
        if !slow || self.accounting.slow_reprobe_due(now_ms) {
            0
        } else {
            1
        }
    }

    pub fn record_failure(&mut self, latency: Duration, timeout: bool) {
        self.record_failure_classified(latency, if timeout { "timeout" } else { "upstream_error" });
    }

    pub fn record_failure_classified(&mut self, latency: Duration, fault: &str) {
        self.accounting.attempts += 1;
        self.accounting.failures += 1;
        self.accounting.total_latency_ms += latency.as_millis() as u64;
        self.accounting.record_latency(latency);
        self.accounting.last_fault = fault.to_string();
        if fault == "timeout" {
            self.accounting.timeout_count += 1;
        }
        if latency >= Duration::from_secs(8) {
            self.accounting.slow_count += 1;
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.state == BreakerState::HalfOpen
            || self.consecutive_failures >= self.config.failure_threshold
        {
            self.state = BreakerState::Open;
            self.opened_at = Some(Instant::now());
            self.opened_at_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|duration| duration.as_millis());
        }
    }
}

pub fn is_non_upstream_fault(fault: &str) -> bool {
    let norm = fault.trim().to_ascii_lowercase();
    matches!(
        norm.as_str(),
        "local_config" | "missing_config" | "optional_unconfigured" | "skipped"
    ) || norm.starts_with("skipped:")
}

pub fn classify_provider_fault(message: &str) -> &'static str {
    let lower = message.to_ascii_lowercase();
    if lower.contains("skipped:") {
        "skipped"
    } else if lower.contains("missing_config") || lower.contains("optional_unconfigured") {
        "local_config"
    } else if lower.contains("quota_exhausted")
        || lower.contains("quota exhausted")
        || lower.contains("http 402")
        || lower.contains("status 402")
        || lower.contains("http 432")
        || lower.contains("status 432")
        || lower.contains("payment required")
        || lower.contains("credit limit")
        || lower.contains("credits exhausted")
        || lower.contains("usage limit exceeded")
        || lower.contains("monthly quota")
        || lower.contains("insufficient credits")
        || lower.contains("insufficient balance")
        || (lower.contains("432") && lower.contains("quota"))
    {
        "quota_exhausted"
    } else if lower.contains("429")
        || lower.contains("rate limited")
        || lower.contains("rate_limit")
        || lower.contains("rate limit")
        || lower.contains("too many requests")
    {
        "rate_limited"
    } else if lower.contains("auth failed")
        || lower.contains("http 401")
        || lower.contains("http 403")
        || lower.contains("unauthorized")
    {
        "auth_rejected"
    } else if lower.contains("404") && lower.contains("nothing was found") {
        "empty"
    } else if lower.contains("400")
        && (lower.contains("tikhub") || lower.contains("invalid") || lower.contains("broken"))
    {
        "broken_input"
    } else if lower.contains("timed out") || lower.contains("timeout") {
        "timeout"
    } else if lower.contains("not configured") || lower.contains("not installed") {
        "local_config"
    } else {
        "upstream_error"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionPrimitiveInput {
    pub question: String,
    pub candidates: Vec<ChannelLabel>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionPrimitiveOutput {
    pub selected: Vec<ChannelLabel>,
    pub rationale: String,
}

#[async_trait]
pub trait DecisionPrimitive: Send + Sync {
    async fn select(
        &self,
        input: DecisionPrimitiveInput,
    ) -> anyhow::Result<DecisionPrimitiveOutput>;
}

/// Deterministic production primitive used as the narrow L0-L3 routing seam.
/// It preserves the router's candidate order while hard-selecting direct locators to L0.
pub struct LayeredDecisionPrimitive;

#[async_trait]
impl DecisionPrimitive for LayeredDecisionPrimitive {
    async fn select(
        &self,
        input: DecisionPrimitiveInput,
    ) -> anyhow::Result<DecisionPrimitiveOutput> {
        let direct = input.question.contains("http://")
            || input.question.contains("https://")
            || input.question.to_ascii_lowercase().contains("doi:");
        let selected = if direct {
            input
                .candidates
                .into_iter()
                .filter(|c| c.layer == ChannelLayer::L0)
                .collect()
        } else {
            input.candidates
        };
        Ok(DecisionPrimitiveOutput {
            selected,
            rationale: if direct {
                "L0 direct locator routing"
            } else {
                "L1-L3 policy, dialect, and gap routing"
            }
            .to_string(),
        })
    }
}

/// Produces the canonical labels for a provider channel. Labels are data, so adding a provider
/// does not require a router branch or a fixed provider list.
pub fn dynamic_channel_labels(provider: &str, channel: &str) -> [ChannelLabel; 4] {
    [
        ChannelLabel::new(provider, channel, ChannelLayer::L0),
        ChannelLabel::new(provider, channel, ChannelLayer::L1),
        ChannelLabel::new(provider, channel, ChannelLayer::L2),
        ChannelLabel::new(provider, channel, ChannelLayer::L3),
    ]
}

/// An advisory snapshot. Never participate in the registry's writer lock or migration.
pub fn load_provider_runtime_readonly(
    cache_dir: &std::path::Path,
) -> HashMap<String, ProviderRuntime> {
    let mut map: HashMap<String, ProviderRuntime> =
        std::fs::read(cache_dir.join("provider_runtime.json"))
            .ok()
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default();
    for (id, runtime) in &mut map {
        runtime.config =
            crate::sources::SourceRegistry::breaker_config(id, &runtime.accounting.last_fault);
    }
    map
}

pub fn runtime_map() -> HashMap<String, ProviderRuntime> {
    HashMap::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_labels_and_breaker_transitions_are_provider_scoped() {
        let label = ChannelLabel::new("monid", "tinyfish_search", ChannelLayer::L1);
        assert_eq!(label.key(), "monid:tinyfish_search:l1");
        let mut runtime = ProviderRuntime {
            config: BreakerConfig {
                failure_threshold: 2,
                cooldown: Duration::from_secs(60),
            },
            ..Default::default()
        };
        runtime.record_failure(Duration::from_millis(4), true);
        assert_eq!(runtime.state, BreakerState::Closed);
        runtime.record_failure(Duration::from_millis(5), true);
        assert_eq!(runtime.state, BreakerState::Open);
        assert!(!runtime.can_attempt());
        assert!(runtime.opened_at_ms.unwrap_or(0) > 1_000_000_000_000);
        assert_eq!(runtime.accounting.timeout_count, 2);
    }

    #[test]
    fn success_closes_half_open_breaker_and_accounts_empty() {
        let mut runtime = ProviderRuntime {
            state: BreakerState::HalfOpen,
            ..Default::default()
        };
        runtime.record_success(Duration::from_millis(7), 0.0, true);
        assert_eq!(runtime.state, BreakerState::Closed);
        assert_eq!(runtime.accounting.empty_results, 1);
        assert_eq!(runtime.accounting.total_cost_usd, 0.0);
    }

    #[test]
    fn provider_faults_cover_required_stopgap_classes() {
        assert_eq!(
            classify_provider_fault("HTTP 432 quota_exhausted"),
            "quota_exhausted"
        );
        assert_eq!(
            classify_provider_fault("HTTP 429 rate limited"),
            "rate_limited"
        );
        assert_eq!(
            classify_provider_fault("HTTP 404 Nothing was found"),
            "empty"
        );
        assert_eq!(
            classify_provider_fault("TikHub HTTP 400 invalid input"),
            "broken_input"
        );
        assert_eq!(classify_provider_fault("request timed out"), "timeout");
    }

    #[test]
    fn non_upstream_local_and_skipped_faults_are_classified_separately() {
        for msg in [
            "missing_config: mcporter catalog not found",
            "optional_unconfigured: COMPOSIO_API_KEY not configured",
            "TAVILY_API_KEY not configured",
            "gh CLI not installed",
        ] {
            let fault = classify_provider_fault(msg);
            assert_eq!(fault, "local_config", "msg={msg}");
            assert!(is_non_upstream_fault(fault), "msg={msg}");
        }
        for msg in [
            "skipped:quota_exhausted",
            "skipped:breaker_open",
            "skipped:cooldown_429",
        ] {
            let fault = classify_provider_fault(msg);
            assert_eq!(fault, "skipped", "msg={msg}");
            assert!(is_non_upstream_fault(fault), "msg={msg}");
            assert!(is_non_upstream_fault(msg), "msg={msg}");
        }
        for fault in ["missing_config", "optional_unconfigured", "local_config", "skipped"] {
            assert!(is_non_upstream_fault(fault), "fault={fault}");
        }
        for fault in ["quota_exhausted", "rate_limited", "timeout", "upstream_error"] {
            assert!(!is_non_upstream_fault(fault), "fault={fault}");
        }
    }
}
