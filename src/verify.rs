use crate::decision::{
    enforce_exa_primary_priority, is_source_healthy, ClaimsAndLeads, DecisionJudge, DecisionRouter, HopDecisionState, JudgeMode,
    NextHopDecision, SourceDescriptor,
};
use crate::decision::heuristic_judge::HeuristicJudge;
use crate::doctor::load_cached_health_map;
use crate::secrets::SecretStore;
use crate::session::{
    count_independent_primary_families, SessionLedger, MIN_CORROBORATING_SCORE,
};
use crate::provider::{DecisionPrimitive, DecisionPrimitiveInput, LayeredDecisionPrimitive, dynamic_channel_labels};
use crate::sources::academic::AcademicAdapter;
use crate::sources::linear::LinearAdapter;
use crate::sources::model_search;
use crate::sources::packages::PackagesAdapter;
use crate::sources::monid::{
    parse_explicit_monid_endpoint, MonidDynamicEndpointAdapter, MonidExecutionPolicy,
};
use crate::sources::{classify_open_route_id, SourceAdapter, SourceRegistry};
use crate::profile::resolved_obsidian_isolation_enabled;
use crate::telemetry::{classify_error, record_operation, record_operation_to, sanitize_error_text};
use crate::types::{
    canonicalize_locator, strip_sensitive_query, CitationEntry, DeliveryMode, EvidenceItem,
    EvidenceTier, FaultClass, HopTrace, HostCheckpoint, JudgmentSummary, QueryResponse, ReadDepth, fnv1a_64,
};
use anyhow::Result;
use futures::StreamExt;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Upper bound for automatic hop>=2 provider fan-out. Explicit `--sources` remains authoritative.
pub const MAX_AUTOMATIC_HOP_PROVIDER_FANOUT: usize = 8;
const MAX_DELTA_RERANK_CANDIDATES: usize = 8;

#[derive(Debug)]
struct BreakerSkippedError {
    skip_marker: &'static str,
    blocked_key: String,
    runtime: crate::provider::ProviderRuntime,
    remaining_cooldown_ms: u64,
}

impl std::fmt::Display for BreakerSkippedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.skip_marker)
    }
}

impl std::error::Error for BreakerSkippedError {}

fn executed_sources_for_trace(
    tracker: &crate::usage_ledger::AttemptTracker,
    hop: usize,
    selected: &[String],
) -> Vec<String> {
    let attempted = tracker.attempts_by_source_for_hop(hop);
    selected
        .iter()
        .filter(|id| attempted.contains_key(*id))
        .cloned()
        .collect()
}

fn is_upstream_degradation_reason(reason: &str) -> bool {
    !matches!(
        reason,
        "missing_config" | "optional_unconfigured" | "skipped:missing_config" | "skipped:invalid_args"
    )
}

fn hop_result_class(raw_candidates: usize, upstream_failure: bool) -> String {
    if raw_candidates > 0 {
        "observed".to_string()
    } else if upstream_failure {
        "empty_upstream_error".to_string()
    } else {
        "empty_verified".to_string()
    }
}


fn build_skipped_source_metadata(
    skip_marker: &'static str,
    blocked_key: &str,
    runtime: &crate::provider::ProviderRuntime,
    remaining_cooldown_ms: u64,
    bridge_entry: Option<&Value>,
) -> Value {
    let mut meta = json!({
        "status": skip_marker,
        "skipped": true,
        "skip_reason": skip_marker,
        "breaker_state": runtime.state,
        "last_fault": runtime.accounting.last_fault,
        "blocked_by": blocked_key,
        "cooldown_secs": runtime.config.cooldown.as_secs(),
        "remaining_cooldown_ms": remaining_cooldown_ms,
    });
    if let (Some(obj), Some(entry)) = (meta.as_object_mut(), bridge_entry) {
        obj.insert("source".to_string(), entry.clone());
    }
    meta
}

#[derive(Debug, Clone, Copy)]
struct CachedRerank { score: f64, injection_flagged: bool }

fn rerank_cache_key(item: &EvidenceItem) -> (String, u8, u8, u64, u64) {
    let id = if item.id.trim().is_empty() { canonicalize_locator(&item.locator) } else { item.id.clone() };
    let tier = match item.tier { EvidenceTier::Primary => 0, EvidenceTier::ScoutLead => 1 };
    let depth = match item.read_depth { ReadDepth::SnippetOnly => 0, ReadDepth::PartialWindow => 1, ReadDepth::FullText => 2 };
    let taint_hash = fnv1a_64(item.restrictions.join("\x1f").as_bytes());
    (id, tier, depth, fnv1a_64(item.best_text().as_bytes()), taint_hash)
}

fn cjk_lexical_score(question: &str, text: &str) -> f64 {
    let mut q = HashSet::new();
    let mut t = HashSet::new();
    let collect_ascii = |value: &str, set: &mut HashSet<String>| {
        for token in value.split(|c: char| !c.is_ascii_alphanumeric()) {
            if token.len() >= 2 { set.insert(token.to_ascii_lowercase()); }
        }
    };
    collect_ascii(question, &mut q);
    collect_ascii(text, &mut t);
    let q_chars: Vec<char> = question.chars().filter(|c| ('㐀'..='鿿').contains(c)).collect();
    let t_chars: Vec<char> = text.chars().filter(|c| ('㐀'..='鿿').contains(c)).collect();
    for window in q_chars.windows(2) { q.insert(window.iter().collect::<String>()); }
    for window in t_chars.windows(2) { t.insert(window.iter().collect::<String>()); }
    if q.is_empty() { return HeuristicJudge::lexical_overlap_score(question, text); }
    let overlap = q.iter().filter(|token| t.contains(*token)).count() as f64 / q.len() as f64;
    (0.15 + overlap * 0.85).min(0.99).max(HeuristicJudge::lexical_overlap_score(question, text))
}

fn lexical_relevance(question: &str, item: &EvidenceItem) -> f64 {
    let text = format!("{} {}", item.title, item.best_text());
    let lexical = cjk_lexical_score(question, &text);
    let primary_bonus = if item.tier == EvidenceTier::Primary { 0.2 } else { 0.0 };
    (primary_bonus + lexical * 0.8).clamp(0.0, 1.0)
}

fn delta_rerank_order(question: &str, items: &[EvidenceItem]) -> Vec<usize> {
    let mut indices: Vec<usize> = (0..items.len()).collect();
    indices.sort_by(|&a, &b| {
        let a_primary = items[a].tier == EvidenceTier::Primary;
        let b_primary = items[b].tier == EvidenceTier::Primary;
        b_primary.cmp(&a_primary)
            .then_with(|| lexical_relevance(question, &items[b]).partial_cmp(&lexical_relevance(question, &items[a])).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| rerank_cache_key(&items[a]).cmp(&rerank_cache_key(&items[b])))
            .then_with(|| items[a].id.cmp(&items[b].id))
    });
    indices
}

pub fn cap_delta_rerank_candidates(question: &str, items: &[EvidenceItem]) -> Vec<EvidenceItem> {
    delta_rerank_order(question, items).into_iter().take(MAX_DELTA_RERANK_CANDIDATES).map(|idx| items[idx].clone()).collect()
}

fn uncached_delta_rerank_candidates(question: &str, items: &[EvidenceItem], cache: &HashMap<(String, u8, u8, u64, u64), CachedRerank>) -> Vec<EvidenceItem> {
    let uncached: Vec<EvidenceItem> = items
        .iter()
        .filter(|item| {
            !crate::types::cache_eligible_for_shared(&item.restrictions)
                || !cache.contains_key(&rerank_cache_key(item))
        })
        .cloned()
        .collect();
    cap_delta_rerank_candidates(question, &uncached)
}

fn should_run_delta_rerank(hop: usize, max_hops: usize) -> bool { hop < max_hops }

#[derive(Debug, Clone, Copy)]
enum AutoOpenQueue { Scout, Trail, Snippet }

struct AutoOpenPolicy {
    explicit_sources: Option<Vec<String>>,
    allowed_groups: Option<Vec<String>>,
    local_only: bool,
    internal_only: bool,
    trail_budget: usize,
}

impl AutoOpenPolicy {
    fn new(opts: &QueryOptions, selected_sources: &[String], local_only: bool) -> Self {
        let internal_only = selected_sources.iter().all(|id| matches!(
            id.as_str(), "obsidian_qmd" | "linear" | "sag" | "hindsight"
        ));
        Self {
            explicit_sources: opts.explicit_sources.clone(),
            allowed_groups: opts.allowed_groups.clone(),
            local_only,
            internal_only,
            trail_budget: 2,
        }
    }

    fn allowed(
        &mut self,
        origin: &str,
        locator: &str,
        queue: AutoOpenQueue,
        channels_cfg: &crate::channels::ChannelsConfig,
    ) -> bool {
        let route = match classify_open_route_id(locator, false) {
            Ok(route) => route,
            Err(_) => return false,
        };
        if let Some(ref ag) = self.allowed_groups {
            if !ag.iter().any(|g| g == "*")
                && !ag
                    .iter()
                    .any(|gid| channels_cfg.group_allows_open_route(gid, &route, locator))
            {
                return false;
            }
        }
        if self.local_only && origin == "obsidian_qmd" && locator.starts_with("http") {
            return false;
        }
        if let Some(explicit) = &self.explicit_sources {
            if !explicit.iter().any(|id| id.trim() == route) {
                return false;
            }
        } else if self.internal_only {
            return false;
        } else if matches!(queue, AutoOpenQueue::Snippet) && route == "http_fetch" {
            // Automatic snippet upgrades are restricted to an explicitly authorized source.
            return false;
        }
        if matches!(queue, AutoOpenQueue::Trail) {
            if self.trail_budget == 0 { return false; }
            self.trail_budget -= 1;
        }
        true
    }
}

fn auto_open_queue(origin: &str, trail: bool, snippet: bool) -> AutoOpenQueue {
    if origin == "scout_verified_primary" || origin.starts_with("model_search:") {
        AutoOpenQueue::Scout
    } else if trail {
        AutoOpenQueue::Trail
    } else if snippet {
        AutoOpenQueue::Snippet
    } else {
        AutoOpenQueue::Trail
    }
}

pub fn deterministic_rerank_score(question: &str, item: &EvidenceItem) -> f64 { lexical_relevance(question, item) }

pub fn cap_automatic_hop_provider_fanout(
    mut sources: Vec<String>,
    explicit_sources: bool,
) -> Vec<String> {
    if !explicit_sources {
        sources.truncate(MAX_AUTOMATIC_HOP_PROVIDER_FANOUT);
    }
    sources
}

pub fn hop2_fallback_allowed(question: &str, provider: &str) -> bool {
    hop2_fallback_allowed_with_context(question, None, &[], provider)
}

pub fn hop2_fallback_allowed_with_context(
    question: &str,
    context: Option<&str>,
    open_gaps: &[crate::types::EvidenceGap],
    provider: &str,
) -> bool {
    let mut corpus = question.to_ascii_lowercase();
    if let Some(context) = context {
        corpus.push(' ');
        corpus.push_str(&context.to_ascii_lowercase());
    }
    for gap in open_gaps {
        corpus.push(' ');
        corpus.push_str(&gap.description.to_ascii_lowercase());
    }
    let words: Vec<&str> = corpus
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let has = |term: &str| {
        let term = term.to_ascii_lowercase();
        if term == "open-source" {
            return corpus.contains("open-source") || corpus.contains("opensource");
        }
        words.iter().any(|word| {
            *word == term || (term.len() > 4 && word.strip_suffix('s') == Some(term.as_str()))
        }) || (term.chars().any(|c| !c.is_ascii_alphanumeric()) && corpus.contains(&term))
    };
    match provider {
        "academic" => ["paper", "papers", "academic", "citation", "citations", "benchmark", "research", "论文", "学术", "引用", "基准"].iter().any(|x| has(x)),
        "packages" => ["package", "packages", "dependency", "dependencies", "library", "libraries", "crate", "npm", "pypi", "依赖", "依赖库", "第三方库", "开源库", "包管理", "版本依赖", "编程"].iter().any(|x| has(x)),
        "github" => ["code", "repository", "repositories", "repo", "repos", "issue", "issues", "open-source", "developer", "github", "代码", "仓库", "开源", "开发"].iter().any(|x| has(x)),
        _ => true,
    }
}

/// Apply the one automatic hop>=2 source policy immediately before dispatch.
/// Explicit `--sources` bypasses this function and remains byte-for-byte intact.
pub fn gate_automatic_hop_sources(question: &str, sources: &mut Vec<String>) {
    gate_automatic_hop_sources_with_context(question, None, &[], sources);
}

pub fn gate_automatic_hop_sources_with_context(
    question: &str,
    context: Option<&str>,
    open_gaps: &[crate::types::EvidenceGap],
    sources: &mut Vec<String>,
) {
    sources.retain(|source| hop2_fallback_allowed_with_context(question, context, open_gaps, source));
}

fn generic_opencli_final_source_id(query: &str) -> String {
    let (site, _, _) =
        crate::sources::opencli::select_tier_a_opencli_command(query, 4);
    format!("opencli:{site}")
}

fn generic_opencli_final_site_blocked(
    sources: &SourceRegistry,
    channels_cfg: &crate::channels::ChannelsConfig,
    exclude_sources: &[String],
    query: &str,
) -> bool {
    let final_id = generic_opencli_final_source_id(query);
    sources.is_disabled(&final_id)
        || channels_cfg.is_provider_disabled(&final_id)
        || crate::profile::is_source_disabled_in(exclude_sources, &final_id)
}

fn order_automatic_sources(
    sources: &mut Vec<String>,
    descriptors: &[SourceDescriptor],
    registry: &SourceRegistry,
    channels_cfg: &crate::channels::ChannelsConfig,
    now_ms: u128,
) {
    // Blocked scouts must not displace available scouts under the two-scout cap.
    sources.retain(|source| !registry.runtime_snapshot(source).is_breaker_blocking_now(now_ms));
    let mut original = HashMap::new();
    for (idx, source) in sources.iter().enumerate() {
        original.insert(source.clone(), idx);
    }
    sources.sort_by(|a, b| {
        let ar = registry.runtime_snapshot(a);
        let br = registry.runtime_snapshot(b);
        let apaid = channels_cfg.provider_billing(a) == crate::channels::BillingMode::Paid;
        let bpaid = channels_cfg.provider_billing(b) == crate::channels::BillingMode::Paid;
        let ascout = descriptors.iter().find(|d| d.id == *a).map(|d| d.is_scout).unwrap_or(false);
        let bscout = descriptors.iter().find(|d| d.id == *b).map(|d| d.is_scout).unwrap_or(false);
        // Free lanes sort strictly before paid upgrade lanes, so an unmeasured 0ms paid
        // provider can never displace a healthy measured free peer out of the cap window.
        apaid.cmp(&bpaid)
            .then_with(|| ar.slow_penalty_tier(now_ms).cmp(&br.slow_penalty_tier(now_ms)))
            .then_with(|| ascout.cmp(&bscout))
            .then_with(|| ar.accounting.p90_latency_ms().cmp(&br.accounting.p90_latency_ms()))
            .then_with(|| original[a].cmp(&original[b]))
    });
    let has_fast_scout = sources.iter().any(|source| {
        let is_scout = descriptors.iter().find(|d| d.id == *source).map(|d| d.is_scout).unwrap_or(false);
        is_scout && registry.runtime_snapshot(source).slow_penalty_tier(now_ms) == 0
    });
    if has_fast_scout {
        sources.retain(|source| {
            let is_scout = descriptors.iter().find(|d| d.id == *source).map(|d| d.is_scout).unwrap_or(false);
            !is_scout || registry.runtime_snapshot(source).slow_penalty_tier(now_ms) == 0
        });
    }
    let mut scouts = 0usize;
    sources.retain(|source| {
        let is_scout = descriptors.iter().find(|d| d.id == *source).map(|d| d.is_scout).unwrap_or(false);
        if is_scout { scouts += 1; scouts <= 2 } else { true }
    });
}

pub fn model_from_metadata(metadata: &serde_json::Map<String, Value>) -> String {
    model_search::model_from_metadata(metadata)
}

/// Merge successful backend-reported model IDs in sorted order. Unknown never overrides evidence.
pub fn merge_actual_model(current: &str, reported: &str) -> String {
    let mut models: Vec<String> = current
        .split('|')
        .chain(reported.split('|'))
        .map(str::trim)
        .filter(|model| !model.is_empty() && !model.eq_ignore_ascii_case("unknown"))
        .map(ToOwned::to_owned)
        .collect();
    models.sort_unstable();
    models.dedup();
    if models.is_empty() { "unknown".to_string() } else { models.join("|") }
}

#[derive(Debug, Clone)]
pub struct QueryOptions {
    pub question: String,
    pub context: Option<String>,
    pub session_id: Option<String>,
    pub steering: Option<String>,
    pub judge_mode: JudgeMode,
    pub delivery_mode: DeliveryMode,
    pub explicit_sources: Option<Vec<String>>,
    pub deep: bool,
    /// True when `deep` was derived from max_hops>1/Jev rather than explicit `--deep`.
    /// Used only to keep provider depth flags (e.g. Linkup) standard unless --deep was explicit.
    pub implicit_deep: bool,
    pub exclude_sources: Vec<String>,
    pub tags: Vec<String>,
    pub max_hops: usize,
    pub allow_paid_monid: bool,
    pub max_monid_usd: f64,
    /// Optional Magpie semantic groups (`x`, `group/web`, `tech-code`, etc.).
    pub groups: Vec<String>,
    /// Caller/tenant Sticky Taint labels monotonically unioned onto all returned evidence.
    pub tenant_taint: Vec<String>,
    /// Whether paid providers in `channels.json` are permitted (false for unprivileged caller keys).
    pub allow_paid_providers: bool,
    /// Server-enforced group allowlist (`None` = unrestricted owner; `Some([])` = deny all).
    /// Callers MUST NOT populate this from untrusted request JSON.
    pub allowed_groups: Option<Vec<String>>,
    /// Incoming `X-WRR-Hop` count from HTTP request headers (used to block cascade loops).
    pub incoming_hop: u32,
    /// Explicit per-request USD paid cost cap (`--max-cost-usd` / HTTP `max_cost_usd`).
    pub max_cost_usd: Option<f64>,
    /// Privacy-safe caller identifier for the lightweight usage ledger.
    pub caller_id: Option<String>,
}

/// Returns true when 1..=3 distinct non-empty explicit source IDs are requested
/// and none of them is a `model_search:*` scout (ASCII case-insensitive).
pub fn is_explicit_fast_sources(explicit: Option<&[String]>) -> bool {
    let Some(sources) = explicit else {
        return false;
    };
    let mut deduped: HashSet<String> = HashSet::new();
    for raw in sources {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("model_search:") {
            return false;
        }
        deduped.insert(lower);
    }
    (1..=3).contains(&deduped.len())
}

impl QueryOptions {
    pub fn with_depth(mut self, deep: bool, hops: Option<usize>) -> Self {
        let implicit = !deep
            && (hops.is_some_and(|v| v > 1) || self.judge_mode == JudgeMode::Jev);
        self.implicit_deep = implicit;
        self.deep = deep || implicit;
        self.max_hops = hops.unwrap_or(3);
        if self.deep && self.delivery_mode == DeliveryMode::Fast {
            self.delivery_mode = DeliveryMode::Auto;
        }
        self
    }

    fn qmd_lookup(&self) -> bool {
        if self.explicit_sources.is_some() || !self.groups.is_empty() {
            return false;
        }
        let q = self.question.trim().to_ascii_lowercase();
        resolved_obsidian_isolation_enabled() || q.contains("[[") || q.starts_with("obsidian://")
            || q.ends_with(".md") || q.starts_with("qmd ") || q.starts_with("obsidian ")
            || crate::profile::resolved_obsidian_vault_path().is_some_and(|p| q.starts_with(&p.to_ascii_lowercase()))
    }
}

impl Default for QueryOptions {
    fn default() -> Self {
        Self {
            question: String::new(),
            context: None,
            session_id: None,
            steering: None,
            judge_mode: JudgeMode::Auto,
            delivery_mode: DeliveryMode::Auto,
            explicit_sources: None,
            deep: false,
            implicit_deep: false,
            exclude_sources: Vec::new(),
            tags: Vec::new(),
            max_hops: 3,
            allow_paid_monid: false,
            max_monid_usd: 0.05,
            groups: Vec::new(),
            tenant_taint: Vec::new(),
            allow_paid_providers: true,
            allowed_groups: None,
            incoming_hop: 0,
            max_cost_usd: None,
            caller_id: None,
        }
    }
}

fn source_allowed_by_groups(
    id: &str,
    allowed_groups: Option<&[String]>,
    channels_cfg: &crate::channels::ChannelsConfig,
) -> bool {
    let Some(allowed) = allowed_groups else {
        return true;
    };
    if allowed.iter().any(|g| g == "*") {
        return true;
    }
    if allowed.is_empty() {
        return false;
    }
    let norm_src = id.trim().to_ascii_lowercase();
    if crate::channels::is_group_spec(&norm_src) {
        let norm_g = crate::channels::normalize_group_id(&norm_src);
        return allowed
            .iter()
            .any(|g| crate::channels::normalize_group_id(g) == norm_g);
    }
    if norm_src == "academic" {
        return source_allowed_by_groups("openalex", Some(allowed), channels_cfg)
            || source_allowed_by_groups("arxiv", Some(allowed), channels_cfg);
    }
    allowed.iter().any(|gid| {
        channels_cfg
            .group(gid)
            .is_some_and(|grp| grp.members.iter().any(|m| !m.disabled && m.provider_id == norm_src))
    })
}

/// Pure marginal-gain early-stop circuit breaker:
/// Starting from hop 2, if a hop adds 0 new independent primary source families AND resolves 0
/// open gaps, physically halt the loop immediately to prevent wasted tokens/hops.
pub fn should_trigger_marginal_gain_breaker(
    hop: usize,
    prev_primary_families: usize,
    cur_primary_families: usize,
    prev_unresolved_gaps: usize,
    cur_unresolved_gaps: usize,
) -> Option<String> {
    if hop >= 2
        && cur_primary_families <= prev_primary_families
        && cur_unresolved_gaps >= prev_unresolved_gaps
    {
        return Some(format!(
            "marginal_gain_zero_circuit_breaker (hop={}, delta_primary_families=0, delta_gaps_resolved=0)",
            hop
        ));
    }
    None
}

/// Counts corroborating independent primary source families, strictly excluding
/// `ScoutLead` items, prompt-injected items, and low-score noise hits (`relevance_score < 0.25`).
pub fn corroborating_primary_families(items: &[EvidenceItem]) -> usize {
    count_independent_primary_families(items)
}

/// Detects comparative, trade-off, or multi-entity open prompts where a single hop or single
/// counter-hit must NOT trigger an early `PremiseContradicted` stop.
pub fn is_comparative_or_open_query(question: &str) -> bool {
    let low = question.to_lowercase();
    let zh_cues = [
        "对比",
        "比较",
        "区别",
        "权衡",
        "优缺点",
        "还是",
        "差异",
        "哪个好",
        "选型",
    ];
    if zh_cues.iter().any(|c| low.contains(c)) {
        return true;
    }

    static RE_EN_COMPARE: OnceLock<Regex> = OnceLock::new();
    let re_en = RE_EN_COMPARE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:vs\.?|versus|compare|comparison|differences?|trade-?offs?|pros\s+and\s+cons|or)\b",
        )
        .unwrap()
    });
    if re_en.is_match(question) {
        return true;
    }

    // Detect multi-entity patterns such as `A / B` (outside URLs/paths) or `EntityA, EntityB, EntityC`
    if !low.contains("http://") && !low.contains("https://") {
        static RE_SLASH_ENTITIES: OnceLock<Regex> = OnceLock::new();
        let re_slash = RE_SLASH_ENTITIES
            .get_or_init(|| Regex::new(r"[A-Za-z0-9\u{4e00}-\u{9fff}]\s+/\s+[A-Za-z0-9\u{4e00}-\u{9fff}]").unwrap());
        if re_slash.is_match(question) {
            return true;
        }
        // Multiple comma/Chinese-enumeration separated distinct entities (at least 2 separators)
        let sep_count = question.matches('、').count() + question.matches(',').count();
        if sep_count >= 2 {
            return true;
        }
    }

    false
}

// Short topic labels have no stated premise. A claim extracted from a search hit
// can be refuted without contradicting the user's query.
fn is_short_topic_lookup(question: &str) -> bool {
    let topic = question.trim();
    if topic.chars().count() > 32 || topic.split_whitespace().count() > 4 {
        return false;
    }
    static CLAIM_CUE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:why|how|is|are|was|were|has|have|had|do|does|did|can|will|never|not|supports?|removed|deprecated)\b|[?？。!！=<>]|为什么|为何|是否|已经|不再|支持|移除|废弃|是|有").unwrap()
    });
    !CLAIM_CUE.is_match(topic)
}

/// Resolves final `judgment.sufficient`:
/// - For active LLM / decision judges (`local`, `local:*`, `jev`, `google-decision-1`), faithfully
///   preserves the judge's `last_sufficient` decision without blindly overriding `false` to `true`.
/// - Only applies the deterministic `(primary_families / score)` fallback when the active backend
///   is `heuristic` (or `none`).
pub fn resolve_final_sufficiency(
    judge_backend: &str,
    last_sufficient: bool,
    primary_families: usize,
    top_primary_score: f64,
) -> bool {
    if judge_backend == "heuristic" || judge_backend == "none" {
        last_sufficient || (primary_families >= 1 && top_primary_score >= 0.55)
    } else {
        last_sufficient
    }
}

/// Evaluates the three HostCheckpoint gates with hop & corroboration awareness:
///   1. `HeavyActionGate`: excessive hop budget or massive fan-out without `--steering` confirmation
///   2. `PremiseContradicted`: primary evidence directly contradicts the core premise — suppressed
///      on Hop 1 for comparative/open prompts or single-hop partial evidence; comparative prompts
///      strictly require `hop >= 2` AND `>= 2` corroborating primary families.
///   3. `ScopeFork`: genuinely ambiguous multi-branch scope flagged by judge or explicit fork prompt
pub fn evaluate_checkpoints_for_hop(
    question: &str,
    steering: Option<&str>,
    hop: usize,
    max_hops: usize,
    planned_fetches: usize,
    contradicted_evidence_ids: &[String],
    corroborating_contradiction_families: usize,
    judge_checkpoint: Option<HostCheckpoint>,
) -> Option<HostCheckpoint> {
    let comparative = is_comparative_or_open_query(question);
    // A contradiction is a pause only when two independent families corroborate it and a later
    // hop still exists. Evidence wording alone never satisfies this gate.
    let allow_premise_contradicted = hop < max_hops
        && corroborating_contradiction_families >= 2
        && !contradicted_evidence_ids.is_empty()
        && if comparative {
            hop >= 2
        } else {
            !is_short_topic_lookup(question)
        };

    if let Some(cp) = judge_checkpoint {
        match cp {
            HostCheckpoint::PremiseContradicted { .. } => {
                if allow_premise_contradicted {
                    return Some(cp);
                }
            }
            other => return Some(other),
        }
    }
    if !contradicted_evidence_ids.is_empty() && allow_premise_contradicted {
        return Some(HostCheckpoint::PremiseContradicted {
            premise: question.to_string(),
            counter_evidence_ids: contradicted_evidence_ids.to_vec(),
            explanation:
                "Primary verified evidence directly contradicts a premise stated in the query."
                    .to_string(),
        });
    }
    if steering.is_none() && ((hop == 0 && max_hops > 6) || planned_fetches > 15) {
        return Some(HostCheckpoint::HeavyActionGate {
            action: format!(
                "Deep multi-hop fan-out (max_hops={}, planned_fetches={})",
                max_hops, planned_fetches
            ),
            estimated_scope: format!("{} hops / {} fetches", max_hops, planned_fetches),
            rationale: "Exceeds autonomous budget threshold; re-run with --steering to approve."
                .to_string(),
        });
    }
    None
}

/// Evaluates the three HostCheckpoint gates for a pre-dispatch plan. HeavyActionGate is therefore
/// evaluated at hop 0, while contradiction safety still requires a later hop and two families.
pub fn clear_redundant_checkpoint(
    checkpoint: Option<HostCheckpoint>,
    sufficient: bool,
    unresolved_gaps: usize,
    contradicted_families: usize,
) -> Option<HostCheckpoint> {
    if !sufficient || unresolved_gaps != 0 {
        return checkpoint;
    }
    match checkpoint {
        Some(HostCheckpoint::HeavyActionGate {
            action,
            estimated_scope,
            rationale,
        }) => Some(HostCheckpoint::HeavyActionGate {
            action,
            estimated_scope,
            rationale,
        }),
        Some(HostCheckpoint::PremiseContradicted {
            premise,
            counter_evidence_ids,
            explanation,
        }) if contradicted_families >= 2 => Some(HostCheckpoint::PremiseContradicted {
            premise,
            counter_evidence_ids,
            explanation,
        }),
        _ => None,
    }
}

pub fn evaluate_checkpoints(
    question: &str,
    steering: Option<&str>,
    max_hops: usize,
    planned_fetches: usize,
    contradicted_evidence_ids: &[String],
    judge_checkpoint: Option<HostCheckpoint>,
) -> Option<HostCheckpoint> {
    evaluate_checkpoints_for_hop(
        question,
        steering,
        0,
        max_hops,
        planned_fetches,
        contradicted_evidence_ids,
        contradicted_evidence_ids.len(),
        judge_checkpoint,
    )
}

/// Assigns `[1..N]` verbatim citations STRICTLY to non-injected `EvidenceTier::Primary` items.
/// `ScoutLead` items are NEVER given primary citation numbers (0 independent evidence votes).
/// Retracted academic papers are cleanly penalized in ranking so non-retracted works take priority.
pub fn build_verified_citations(
    items: &mut [EvidenceItem],
    max_citations: usize,
) -> Vec<CitationEntry> {
    let effective_score = |it: &EvidenceItem| -> f64 {
        let depth_bonus = match it.read_depth {
            ReadDepth::FullText => 0.04,
            ReadDepth::PartialWindow => 0.03,
            ReadDepth::SnippetOnly => 0.0,
        };
        let retracted_penalty = if it
            .metadata
            .get("is_retracted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            -0.35
        } else {
            0.0
        };
        (it.relevance_score + depth_bonus + retracted_penalty).max(0.0)
    };

    items.sort_by(|a, b| {
        let rank = |it: &EvidenceItem| -> (u8, u8) {
            let inj = if it.injection_flagged { 1 } else { 0 };
            let tier = match it.tier {
                EvidenceTier::Primary => 0,
                EvidenceTier::ScoutLead => 1,
            };
            (inj, tier)
        };
        rank(a).cmp(&rank(b)).then_with(|| {
            effective_score(b)
                .partial_cmp(&effective_score(a))
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    });

    let mut citations = Vec::new();
    let mut next_idx = 1usize;
    for item in items.iter_mut() {
        item.citation_index = None;
        if item.tier != EvidenceTier::Primary || item.injection_flagged {
            continue;
        }
        if item.relevance_score < 0.25 && !citations.is_empty() {
            continue;
        }
        if citations.len() >= max_citations {
            continue;
        }
        item.citation_index = Some(next_idx);
        let quote: String = item
            .best_text()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("---"))
            .take(5)
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(280)
            .collect();
        citations.push(CitationEntry {
            index: next_idx,
            id: item.id.clone(),
            locator: item.locator.clone(),
            title: item.title.clone(),
            source: item.source.clone(),
            source_family: item.source_family.clone(),
            tier: item.tier,
            read_depth: item.read_depth,
            published_at: item.published_at.clone(),
            updated_at: item.updated_at.clone(),
            observed_at: item.observed_at.clone(),
            verbatim_quote: quote,
        });
        next_idx += 1;
    }
    citations
}

/// Builds a standardized `scout_leads` staged NDJSON event with `preliminary_unverified: true`.
pub fn build_staged_scout_event(hop: usize, scout_items: &[&EvidenceItem]) -> Value {
    let mut lead_urls = Vec::new();
    let mut seen = HashSet::new();
    let mut scouts = Vec::new();
    for it in scout_items {
        for u in &it.extracted_leads {
            if seen.insert(u.clone()) {
                lead_urls.push(u.clone());
            }
        }
        scouts.push(json!({
            "source": it.source,
            "title": it.title,
            "snippet": it.snippet.chars().take(240).collect::<String>(),
            "extracted_leads": it.extracted_leads,
            "independent_evidence_votes": 0
        }));
    }
    json!({
        "event": "scout_leads",
        "hop": hop,
        "preliminary_unverified": true,
        "warning": "Preliminary unverified model-search leads (0 votes); await verification.",
        "scout_count": scouts.len(),
        "lead_urls": lead_urls,
        "scouts": scouts,
    })
}

/// Returns true if a lead locator should be routed preferentially through a structured vertical
/// `open_locator` adapter (OpenAlex, arXiv, DOI, Linear, GitHub, Packages).
pub fn is_structured_vertical_locator(locator: &str) -> bool {
    let loc = locator.trim();
    LinearAdapter::is_linear_locator(loc)
        || PackagesAdapter::is_package_locator(loc)
        || AcademicAdapter::is_academic_locator(loc)
        || loc.contains("github.com/")
        || loc.contains("api.github.com/")
        || loc.contains("raw.githubusercontent.com/")
}

pub struct ResearchEngine {
    secrets: SecretStore,
    sources: SourceRegistry,
    router: DecisionRouter,
    cache_dir: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    state_dir_explicit: bool,
    profile_override: Option<crate::profile::ProfileConfig>,
}

impl ResearchEngine {
    pub fn routed(judge_mode: JudgeMode, mode: crate::remote::RemoteMode, target: Option<&str>) -> Result<Self> {
        let secrets = SecretStore::new();
        let hub = crate::remote::RemoteHubClient::configured(secrets.clone(), mode, target)?;
        let sources = SourceRegistry::with_remote_hub(secrets.clone(), load_cached_health_map(), hub);
        Ok(Self::with_components(judge_mode, secrets, sources))
    }

    pub fn new(judge_mode: JudgeMode) -> Self {
        let secrets = SecretStore::new();
        let health_map = load_cached_health_map();
        let sources = SourceRegistry::new(secrets.clone(), health_map);
        Self::with_components(judge_mode, secrets, sources)
    }

    /// Construct a `ResearchEngine` with remote hub fallback disabled (used by `wrr serve`).
    pub fn new_local_only(judge_mode: JudgeMode) -> Self {
        let secrets = SecretStore::new();
        let health_map = load_cached_health_map();
        let sources = SourceRegistry::new_local_only(secrets.clone(), health_map);
        Self::with_components(judge_mode, secrets, sources)
    }

    /// Construct a `ResearchEngine` with explicit `SecretStore` and `SourceRegistry`.
    pub fn with_components(
        judge_mode: JudgeMode,
        secrets: SecretStore,
        sources: SourceRegistry,
    ) -> Self {
        let router = DecisionRouter::for_engine(judge_mode, secrets.clone());
        let cache_dir = crate::profile::resolved_cache_dir();
        let state_dir = crate::profile::resolved_state_dir();
        sources.set_cache_dir(cache_dir.clone());
        sources.set_state_dir(state_dir.clone());
        Self {
            secrets,
            sources,
            router,
            cache_dir: Some(cache_dir),
            state_dir: Some(state_dir),
            state_dir_explicit: false,
            profile_override: None,
        }
    }

    pub fn with_profile(mut self, profile: crate::profile::ProfileConfig) -> Self {
        self.sources = self.sources.with_profile(profile.clone());
        self.profile_override = Some(profile);
        self
    }

    pub fn profile_override(&self) -> Option<crate::profile::ProfileConfig> {
        self.profile_override.clone()
    }

    pub fn effective_profile(&self) -> crate::profile::ProfileConfig {
        self.profile_override
            .clone()
            .unwrap_or_else(crate::profile::load_profile)
    }

    pub fn with_channels_manager(self, mgr: Arc<crate::channels::ChannelsManager>) -> Self {
        self.sources.set_channels_manager(mgr);
        self
    }

    pub fn with_state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        let dir_buf = dir.into();
        self.sources.set_state_dir(dir_buf.clone());
        self.state_dir = Some(dir_buf);
        self.state_dir_explicit = true;
        self
    }

    pub fn channels_manager(&self) -> Arc<crate::channels::ChannelsManager> {
        self.sources.channels_manager()
    }

    /// Bind an explicit isolated cache directory (for sessions, `composio_discovery.json`,
    /// and `operations.jsonl`), preventing tests or isolated runs from writing into default workspace/user `.cache/`.
    pub fn with_cache_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        let dir_buf = dir.into();
        self.sources.set_cache_dir(dir_buf.clone());
        if !self.state_dir_explicit
            && (crate::profile::is_test_harness()
                || std::env::var_os("WRR_STATE_DIR").filter(|v| !v.is_empty()).is_none())
        {
            self.sources.set_state_dir(dir_buf.clone());
            self.state_dir = Some(dir_buf.clone());
        }
        self.cache_dir = Some(dir_buf);
        self
    }

    /// Override the `DecisionRouter` (useful for deterministic mock-judge verification tests).
    pub fn with_router(mut self, router: DecisionRouter) -> Self {
        self.router = router;
        self
    }

    fn load_session_ledger(
        &self,
        session_id: &str,
        question: &str,
        base_taint: &[String],
    ) -> Result<SessionLedger> {
        let _guard=crate::access::data()?;
        let dir = self
            .cache_dir
            .clone()
            .unwrap_or_else(crate::session::cache_root);
        let dir=crate::access::session_dir(dir)?;
        let primary_path = SessionLedger::session_path_for_taint_in(&dir, session_id, base_taint);
        let untainted_path = SessionLedger::session_path_in(&dir, session_id);
        let mut ledger = if primary_path.is_file() {
            SessionLedger::load_or_create_at(&primary_path, session_id, question)
        } else if crate::access::current().is_none() && !base_taint.is_empty() && untainted_path.is_file() {
            // Read-only seed from untainted legacy session; writes go strictly to tainted namespace.
            SessionLedger::load_or_create_at(&untainted_path, session_id, question)
        } else {
            SessionLedger::new(session_id, question)
        };
        if !SessionLedger::is_restrictions_subset(&ledger.session_restrictions, base_taint) {
            return Ok(SessionLedger::new(session_id, question));
        }
        ledger
            .evidence_items
            .retain(|it| SessionLedger::is_restrictions_subset(&it.restrictions, base_taint));
        if !base_taint.is_empty() {
            crate::types::merge_restrictions(
                &mut ledger.session_restrictions,
                base_taint.iter().cloned(),
            );
            for item in &mut ledger.evidence_items {
                crate::types::merge_restrictions(
                    &mut item.restrictions,
                    base_taint.iter().cloned(),
                );
            }
        }
        drop(crate::access::output()?);
        Ok(ledger)
    }

    fn save_session_ledger(
        &self,
        ledger: &mut SessionLedger,
        base_taint: &[String],
    ) -> Result<PathBuf> {
        if !base_taint.is_empty() {
            crate::types::merge_restrictions(
                &mut ledger.session_restrictions,
                base_taint.iter().cloned(),
            );
            for item in &mut ledger.evidence_items {
                crate::types::merge_restrictions(
                    &mut item.restrictions,
                    base_taint.iter().cloned(),
                );
            }
        }
        let mut save_taint = base_taint.to_vec();
        if save_taint.is_empty() {
            for item in &ledger.evidence_items {
                if !item.restrictions.is_empty() {
                    crate::types::merge_restrictions(&mut save_taint, item.restrictions.clone());
                }
            }
            if !save_taint.is_empty() {
                crate::types::merge_restrictions(
                    &mut ledger.session_restrictions,
                    save_taint.clone(),
                );
            }
        }
        let dir = self
            .cache_dir
            .clone()
            .unwrap_or_else(crate::session::cache_root);
        let _guard=crate::access::data()?;
        let dir=crate::access::session_dir(dir)?;
        let path = SessionLedger::session_path_for_taint_in(&dir, &ledger.session_id, &save_taint);
        if let Some(r)=crate::access::current() {
            ledger.updated_at=crate::types::now_rfc3339();
            r.store.publish(&r.auth,"query",&path,&serde_json::to_vec_pretty(&ledger)?)?;
        } else { ledger.save_to(&path)?; }
        Ok(path)
    }

    fn record_op(
        cache_dir: Option<&PathBuf>,
        channel: &str,
        latency_ms: u64,
        ok: bool,
        fault_class: FaultClass,
        reason_code: &str,
        raw_error_summary: &str,
    ) {
        match cache_dir {
            Some(dir) => {
                let path = dir.join("operations.jsonl");
                let _ = record_operation_to(
                    &path,
                    channel,
                    latency_ms,
                    ok,
                    fault_class,
                    reason_code,
                    raw_error_summary,
                );
            }
            None => record_operation(
                channel,
                latency_ms,
                ok,
                fault_class,
                reason_code,
                raw_error_summary,
            ),
        }
    }

    pub fn sources(&self) -> &SourceRegistry {
        &self.sources
    }

    pub fn secrets(&self) -> &SecretStore {
        &self.secrets
    }

    pub(crate) fn direct_scope(&self) -> bool {
        self.router.mode != JudgeMode::Heuristic && (self.router.local.is_scoped() || self.router.planner.is_scoped())
    }

    pub fn judge_mode(&self) -> JudgeMode {
        self.router.mode
    }

    #[allow(clippy::too_many_arguments)]
    async fn search_source(
        &self,
        adapter: &Arc<dyn SourceAdapter>,
        query: &str,
        timeout: Duration,
        group: Option<&str>,
        quota_group_label: &str,
        is_remote_cascade: bool,
        deep: bool,
    ) -> Result<(Vec<EvidenceItem>, Value)> {
        let id = adapter.id();
        let hub = &self.sources.hub;
        let state_dir = self
            .state_dir
            .clone()
            .unwrap_or_else(|| self.sources.effective_state_dir());
        let local = async {
            if !self.sources.admit(id, group) {
                self.sources.refresh_runtime_readonly();
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis();
                if let Some((skip_marker, blocked_key, runtime, remaining_cooldown_ms)) =
                    self.sources.blocked_skip_info(id, group, now_ms)
                {
                    return Err(BreakerSkippedError {
                        skip_marker,
                        blocked_key,
                        runtime,
                        remaining_cooldown_ms,
                    }
                    .into());
                }
                let runtime = self.sources.runtime_snapshot(id);
                let skip_marker = if matches!(
                    runtime.accounting.last_fault.as_str(),
                    "quota_exhausted" | "daily_limited"
                ) {
                    "skipped:quota_exhausted"
                } else {
                    "skipped:breaker_open"
                };
                return Err(BreakerSkippedError {
                    skip_marker,
                    blocked_key: id.to_string(),
                    runtime,
                    remaining_cooldown_ms: 0,
                }
                .into());
            }
            if let Some((_header_name, header_value)) =
                self.sources.openalex_request_header(adapter).await
            {
                if header_value.contains('\r') || header_value.contains('\n') {
                    return Err(BreakerSkippedError {
                        skip_marker: "skipped:credential_header_rejected",
                        blocked_key: id.to_string(),
                        runtime: self.sources.runtime_snapshot(id),
                        remaining_cooldown_ms: 0,
                    }
                    .into());
                }
            }
            let started = Instant::now();
            let request_cost_before = crate::usage_ledger::current_request_source_metrics(&[id.to_string()])
                .map(|(_, cost)| cost)
                .unwrap_or(0.0);
            // Adapters with internal per-attempt reservation/commit (including retries and
            // multi-tool calls) own their budget; opaque adapters (e.g. test stubs) are
            // reserved and committed here at the actual invocation boundary.
            let is_paid_configured = self
                .sources
                .channels_manager()
                .snapshot()
                .config
                .provider_billing(&id)
                == crate::channels::BillingMode::Paid;
            let outer_permit = if !adapter.reserves_paid_attempts_internally()
                && is_paid_configured
                && !id.to_ascii_lowercase().starts_with("monid:")
            {
                crate::usage_ledger::reserve_current_paid_call(&id, None)?
            } else {
                None
            };
            if let Some(permit) = outer_permit {
                permit.commit();
            }
            let result: anyhow::Result<Vec<EvidenceItem>> =
                tokio::time::timeout(timeout, adapter.search_with_depth(query, 4, deep))
                    .await
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("source '{id}' timed out")));
            let result = result.map_err(crate::sources::web_extract::normalize_captcha_error);
            if let Some(skipped) = result
                .as_ref()
                .err()
                .and_then(|e| e.downcast_ref::<crate::sources::InvocationSkipped>())
            {
                return Err(BreakerSkippedError {
                    skip_marker: skipped.marker,
                    blocked_key: id.to_string(),
                    runtime: self.sources.runtime_snapshot(id),
                    remaining_cooldown_ms: 0,
                }
                .into());
            }
            let request_cost_after = crate::usage_ledger::current_request_source_metrics(&[id.to_string()])
                .map(|(_, cost)| cost)
                .unwrap_or(0.0);
            let request_cost_delta = (request_cost_after - request_cost_before).max(0.0);
            if request_cost_delta > 0.0 {
                self.sources.runtime_add_cost(id, request_cost_delta);
            }
            if matches!(id, "linkup" | "serper" | "valyu" | "bocha")
                && result.as_ref().err().is_some_and(|e| {
                    let s = e.to_string();
                    s.starts_with("missing_config:") || s.starts_with("optional_unconfigured:")
                })
            {
                return Err(BreakerSkippedError {
                    skip_marker: "skipped:missing_config",
                    blocked_key: id.to_string(),
                    runtime: self.sources.runtime_snapshot(id),
                    remaining_cooldown_ms: 0,
                }
                .into());
            }
            if !is_paid_configured
                && !is_remote_cascade
                && !adapter.records_free_attempts_internally()
            {
                let skip_like = result.as_ref().err().is_some_and(|e| {
                    let msg = e.to_string();
                    e.downcast_ref::<crate::usage_ledger::CostCapBlocked>().is_some()
                        || e.downcast_ref::<BreakerSkippedError>().is_some()
                        || msg.starts_with("missing_config:")
                        || msg.starts_with("optional_unconfigured:")
                });
                if !skip_like {
                    // Free provider actually invoked: record at the real execution boundary,
                    // including post-launch business errors, never as a post-hoc result patch.
                    crate::usage_ledger::record_free_attempt_phase(
                        crate::usage_ledger::current_attempt_phase(),
                        id,
                    );
                }
            }
            let elapsed = started.elapsed();
            self.sources.runtime_record(id, group, elapsed, &result);
            let (ok, err_code) = match &result {
                Ok(_) => (true, None),
                Err(e) => {
                    let (_, rc) = classify_error(&e.to_string());
                    (false, Some(rc))
                }
            };
            crate::health_ledger::record_outcome(
                &state_dir,
                id,
                quota_group_label,
                elapsed.as_millis() as u64,
                ok,
                err_code.as_deref(),
            );
            result
        };
        if is_remote_cascade || group.is_some() || !hub.prefers(id) {
            return Ok((local.await?, Value::Null));
        }
        match hub.query_source_evidence(id, query, 4).await {
            Ok(items) => {
                crate::health_ledger::record_outcome(&state_dir, id, quota_group_label, 0, true, None);
                Ok((items, json!({"via_remote_hub": true})))
            }
            Err(e) if hub.may_fallback(&e) => {
                let e = crate::sources::web_extract::normalize_captcha_error(e);
                if e.downcast_ref::<crate::sources::web_extract::CaptchaRequiredError>().is_some() {
                    return Err(e);
                }
                let local_res = local.await.map_err(|err| {
                    crate::sources::web_extract::normalize_captcha_error(anyhow::anyhow!(
                        "remote: {e}; local: {err}"
                    ))
                })?;
                if local_res.is_empty() {
                    // Keep existing behavior (fallback metadata attached even for empty).
                }
                let mut meta = json!({});
                crate::sources::mark_fallback(&mut meta, &e);
                let mut items = local_res;
                for item in &mut items {
                    crate::sources::mark_fallback(&mut item.metadata, &e);
                }
                Ok((items, meta))
            }
            Err(e) => {
                let e = crate::sources::web_extract::normalize_captcha_error(e);
                if e.downcast_ref::<crate::sources::web_extract::CaptchaRequiredError>().is_some() {
                    Err(e)
                } else {
                    Err(anyhow::anyhow!("remote: {e}"))
                }
            }
        }
    }
    /// Single unified finalizer for every QueryResponse exit. Sources and hop attempts/costs
    /// are derived exclusively from the request-level append-only AttemptTracker after all
    /// search, escalation, auto-open and remote work completed; no post-hoc patching.
    fn finalize_query_response(
        &self,
        mut resp: QueryResponse,
        tracker: &crate::usage_ledger::AttemptTracker,
        budget: &crate::usage_ledger::CostBudget,
        prior_trace_len: usize,
    ) -> QueryResponse {
        resp.sources_used = tracker.sources_used();
        // Only traces appended by this request are refreshed from the current tracker; historic
        // hop traces loaded from a reused session stay byte-for-byte unchanged.
        for trace in resp.hop_trace.iter_mut().skip(prior_trace_len) {
            trace.attempts = tracker.attempts_for_hop(trace.hop);
            trace.cost_usd = tracker.cost_for_hop(trace.hop);
        }
        resp.apply_cost_budget(budget);
        resp
    }

    pub async fn run_query(&self, opts: QueryOptions) -> Result<QueryResponse> {
        self.run_query_with_emitter(opts, None).await
    }

    /// Executes the full multi-source research & verification pipeline.
    /// When `emitter` is provided (used by `--mode staged` and tests), emits progressive NDJSON events:
    ///   `plan_ready` -> `scout_leads` (`preliminary_unverified: true`) -> `hop_complete` / `checkpoint` -> `final_report` (`preliminary_unverified: false`).
    pub async fn run_query_with_emitter(
        &self,
        opts: QueryOptions,
        emitter: Option<&mut (dyn FnMut(Value) + Send)>,
    ) -> Result<QueryResponse> {
        crate::usage_ledger::scope_request_source_metrics(
            self.run_query_with_emitter_inner(opts, emitter),
        )
        .await
    }

    async fn run_query_with_emitter_inner(
        &self,
        opts: QueryOptions,
        mut emitter: Option<&mut (dyn FnMut(Value) + Send)>,
    ) -> Result<QueryResponse> {
        let mut opts = opts;
        let request = crate::access::current();
        let scoped = request.as_ref().filter(|r| r.scoped_legacy());
        if let Some(r) = &request {
            r.auth.check("query")?;
            drop(crate::access::output()?);
            if r.delegated() {
                anyhow::ensure!(
                    opts.explicit_sources.as_ref().is_some_and(|ids| ids == &["obsidian_qmd"])
                        && opts.groups.is_empty() && !opts.deep && !opts.allow_paid_monid
                        && !r.auth.allowed_roots.is_empty(),
                    "delegation_denied"
                );
                opts.allow_paid_providers = false;
                opts.max_cost_usd = None;
                opts.max_hops = 1;
            }
            if r.scoped_legacy() {
                opts.judge_mode = JudgeMode::Heuristic;
                anyhow::ensure!(r.auth.max_cost_micro_usd > 0
                    || (!opts.allow_paid_providers && !opts.allow_paid_monid), "paid_denied");
            }
        }else{crate::vfs::AuthorizationContext::local(opts.caller_id.as_deref().unwrap_or("cli"),"query")?.check_legacy("query")?;}
        opts.exclude_sources = crate::profile::normalize_source_ids(opts.exclude_sources);
        anyhow::ensure!(opts.tags.iter().all(|s| !s.trim().is_empty()), "empty tag");
        opts.tags = crate::profile::normalize_source_ids(opts.tags);
        let channels_state = self.channels_manager().snapshot();
        let channels_cfg = &channels_state.config;
        let budget_state_dir = self
            .state_dir
            .clone()
            .unwrap_or_else(|| self.sources.effective_state_dir());
        let paid_deep = opts.deep && !opts.implicit_deep;
        let cost_budget = crate::usage_ledger::CostBudget::new(
            crate::usage_ledger::resolve_cost_cap_usd(
                opts.max_cost_usd,
                paid_deep,
                channels_cfg.cost_cap.as_ref(),
            )?,
            paid_deep,
            crate::usage_ledger::UsageLedger::for_operation(
                budget_state_dir,
                "query",
                opts.caller_id.as_deref(),
                std::env::var("WRR_PROFILE_NAME").ok().as_deref(),
            ),
        )?
        .with_channels_config(channels_cfg);
        let attempt_tracker = crate::usage_ledger::current_attempt_tracker()
            .expect("run_query must be scoped by scope_request_source_metrics");
        let active_profile = self
            .profile_override
            .clone()
            .unwrap_or_else(crate::profile::load_profile);
        let is_profile_isolated = active_profile.is_isolated()
            || (self.profile_override.is_none() && resolved_obsidian_isolation_enabled());
        let opencli_weixin_blocked_by_isolation =
            is_profile_isolated && !active_profile.allow_opencli_weixin_in_isolated;
        let effective_allow_paid_providers = crate::channels::resolve_isolated_allow_paid(
            opts.allow_paid_providers,
            active_profile.allow_paid_providers,
            channels_cfg.default_paid_locked,
            is_profile_isolated,
        );
        let effective_allow_paid_monid = if is_profile_isolated {
            opts.allow_paid_monid && effective_allow_paid_providers
        } else {
            opts.allow_paid_monid
        };
        let mut base_taint = crate::profile::resolved_tenant_taint();
        crate::types::merge_restrictions(&mut base_taint, opts.tenant_taint.clone());
        if opts.qmd_lookup()
            && source_allowed_by_groups("obsidian_qmd", opts.allowed_groups.as_deref(), channels_cfg)
        {
            opts.explicit_sources = Some(vec!["obsidian_qmd".into()]);
        }

        if let Some(r) = scoped {
            // Automatic discovery may itself consult external catalogs.
            anyhow::ensure!(r.permits_public() || opts.explicit_sources.is_some(), "route_denied");
        }

        // Split explicit sources & --group flags into semantic groups vs direct single sources.
        let mut requested_groups: Vec<String> = Vec::new();
        let mut order_group_plans: Vec<(String, Vec<String>)> = Vec::new();
        let mut remote_wrr_adapters: HashMap<String, Arc<dyn SourceAdapter>> = HashMap::new();
        let mut group_member_to_group: HashMap<String, String> = HashMap::new();
        let mut direct_explicit_ids: HashSet<String> = HashSet::new();
        let mut source_metadata = BTreeMap::new();
        let mut source_errors = BTreeMap::new();
        let has_group_flags = !opts.groups.is_empty();
        for g in &opts.groups {
            let gid = crate::channels::normalize_group_id(g);
            if !requested_groups.contains(&gid) {
                requested_groups.push(gid);
            }
        }
        if let Some(ref raw_explicit) = opts.explicit_sources {
            let mut direct_ids: Vec<String> = Vec::new();
            for raw in raw_explicit {
                let t = raw.trim();
                if t.is_empty() {
                    continue;
                }
                if crate::channels::is_group_spec(t) {
                    let gid = crate::channels::normalize_group_id(t);
                    if !requested_groups.contains(&gid) {
                        requested_groups.push(gid);
                    }
                } else {
                    direct_ids.push(t.to_string());
                }
            }
            if !requested_groups.is_empty() || !direct_ids.is_empty() {
                opts.explicit_sources = Some(direct_ids);
            }
        } else if has_group_flags {
            opts.explicit_sources = Some(Vec::new());
        }

        // Validate requested direct explicit sources before any expansion or network call.
        if let Some(ref direct) = opts.explicit_sources {
            if !direct.is_empty() {
                self.sources.reject_disabled(direct)?;
                if opencli_weixin_blocked_by_isolation
                    && direct
                        .iter()
                        .any(|s| s.trim().eq_ignore_ascii_case("opencli:weixin"))
                {
                    return Err(anyhow::anyhow!(
                        "opencli:weixin refused: Tier B browser adapter is hard-blocked in isolated profiles (allow_opencli_weixin_in_isolated=false)"
                    ));
                }
            }
        }

        // Always split `--sources academic` into isolated `openalex` + `arxiv` buckets BEFORE
        // group expansion or routing, so disabling `openalex` keeps `arxiv` running and never
        // falls back to monolithic `AcademicAdapter`.
        if let Some(ref mut direct) = opts.explicit_sources {
            if let Some(pos) = direct.iter().position(|id| id.eq_ignore_ascii_case("academic")) {
                direct.remove(pos);
                let oa_prof_dis = self.sources.is_disabled("openalex");
                let ax_prof_dis = self.sources.is_disabled("arxiv");
                if oa_prof_dis && ax_prof_dis {
                    return Err(crate::sources::disabled_source_error("academic"));
                }
                for sub in ["arxiv", "openalex"] {
                    if !self.sources.is_disabled(sub)
                        && !channels_cfg.is_provider_disabled(sub)
                        && !crate::profile::is_source_disabled_in(&opts.exclude_sources, sub)
                        && source_allowed_by_groups(sub, opts.allowed_groups.as_deref(), channels_cfg)
                        && !direct.iter().any(|x| x.eq_ignore_ascii_case(sub))
                    {
                        direct.insert(pos, sub.to_string());
                    }
                }
            }
            for d in direct.iter() {
                direct_explicit_ids.insert(d.trim().to_ascii_lowercase());
            }
        }

        // Pre-load bridge catalog so group expansion gracefully skips unconfigured bridge members,
        // while direct explicit `--sources bridge:<id>` remains strictly fail-closed.
        let needs_bridge = !requested_groups.is_empty()
            || opts
                .explicit_sources
                .as_ref()
                .is_none_or(|ids| ids.iter().any(|id| id.starts_with("bridge:")));
        let bridge = if !needs_bridge
            || crate::profile::is_source_disabled_in(&opts.exclude_sources, "bridge")
        {
            Default::default()
        } else {
            crate::sources::bridge::catalog(&active_profile)?
        };
        // Reject unknown or disallowed group IDs and expand group members.
        let group_state_dir = self
            .state_dir
            .clone()
            .unwrap_or_else(|| self.sources.effective_state_dir());
        let group_health_ledger = crate::health_ledger::load_health_ledger(&group_state_dir);
        let group_now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        if !requested_groups.is_empty() {
            let mut expanded = opts.explicit_sources.take().unwrap_or_default();
            for gid in &requested_groups {
                if !source_allowed_by_groups(gid, opts.allowed_groups.as_deref(), channels_cfg) {
                    anyhow::bail!("group_not_allowed");
                }
                let grp = channels_cfg
                    .group(gid)
                    .ok_or_else(|| anyhow::anyhow!("unknown routing group '{}'", gid))?;
                let mut group_eligible: Vec<String> = Vec::new();
                for mem in grp.sorted_members() {
                    let pid = mem.provider_id.as_str();
                    if mem.disabled
                        || channels_cfg.is_provider_disabled(pid)
                        || self.sources.is_disabled(pid)
                        || crate::profile::is_source_disabled_in(&opts.exclude_sources, pid)
                    {
                        continue;
                    }
                    if !source_allowed_by_groups(pid, opts.allowed_groups.as_deref(), channels_cfg) {
                        continue;
                    }
                    if pid.starts_with("bridge:") && !bridge.get(pid).is_some_and(|a| a.entry.allowed()) {
                        continue;
                    }
                    if !effective_allow_paid_providers
                        && channels_cfg.provider_billing(pid) == crate::channels::BillingMode::Paid
                    {
                        source_metadata.insert(
                            pid.to_string(),
                            json!({
                                "status": "skipped:paid_locked",
                                "skipped": true,
                                "skip_reason": "skipped:paid_locked"
                            }),
                        );
                        continue;
                    }
                    if pid == "opencli:weixin" && opencli_weixin_blocked_by_isolation {
                        source_metadata.insert(
                            pid.to_string(),
                            json!({
                                "status": "skipped:isolated_profile_tier_b_blocked",
                                "skipped": true,
                                "skip_reason": "skipped:isolated_profile_tier_b_blocked"
                            }),
                        );
                        continue;
                    }
                    // Skip extraction-only synthetic entries in query routing.
                    if matches!(pid, "raw_md" | "webxtract" | "defuddle" | "html_parser" | "tikhub-wechat" | "tikhub-douyin") {
                        continue;
                    }
                    group_member_to_group.insert(pid.to_string(), gid.clone());
                    if !group_eligible.contains(&pid.to_string()) {
                        group_eligible.push(pid.to_string());
                    }
                }
                // Free-first base order comes from group priorities; degraded recent-health
                // members are stably demoted to the tail (`ok_rate < 50%` or last 2 failures
                // within 24h).
                // Degraded members are demoted to the tail of their own free/paid lane;
                // free lanes always run before paid escalation lanes.
                let mut free_ready = Vec::new();
                let mut free_degraded = Vec::new();
                let mut paid_ready = Vec::new();
                let mut paid_degraded = Vec::new();
                for pid in group_eligible.drain(..) {
                    let is_paid = channels_cfg.provider_billing(&pid)
                        == crate::channels::BillingMode::Paid;
                    let degraded = group_health_ledger
                        .get(&pid)
                        .is_some_and(|r| crate::health_ledger::is_recently_degraded_24h(r, group_now_ms));
                    match (is_paid, degraded) {
                        (false, false) => free_ready.push(pid),
                        (false, true) => free_degraded.push(pid),
                        (true, false) => paid_ready.push(pid),
                        (true, true) => paid_degraded.push(pid),
                    }
                }
                group_eligible = free_ready;
                group_eligible.extend(free_degraded);
                group_eligible.extend(paid_ready);
                group_eligible.extend(paid_degraded);
                for pid in &group_eligible {
                    if !expanded.contains(pid) {
                        expanded.push(pid.clone());
                    }
                }
                if grp.routing == crate::channels::GroupRouting::Order
                    && !group_eligible.is_empty()
                {
                    order_group_plans.push((gid.clone(), group_eligible));
                }
            }
            opts.explicit_sources = Some(expanded);
        }

        if let (Some(r), Some(ids)) = (scoped, &opts.explicit_sources) {
            anyhow::ensure!(ids.iter().all(|id| r.permits_route(id)), "route_denied");
        }

        // Materialize enabled `preset: "remote-wrr"` cascade adapters referenced by explicit/group sources.
        // Server mode (`hub.local_only() == true`) MUST NEVER instantiate or forward to another hub.
        if let Some(ref explicit) = opts.explicit_sources {
            for pid in explicit {
                if let Some(pcfg) = channels_cfg.provider(pid) {
                    if pcfg.preset.as_deref() == Some("remote-wrr") {
                        anyhow::ensure!(scoped.is_none(), "remote_denied");
                        if pcfg.disabled
                            || self.sources.is_disabled(&pcfg.id)
                            || crate::profile::is_source_disabled_in(&opts.exclude_sources, &pcfg.id)
                            || !source_allowed_by_groups(&pcfg.id, opts.allowed_groups.as_deref(), channels_cfg)
                        {
                            continue;
                        }
                        if self.sources.hub.local_only() {
                            source_metadata.insert(
                                pid.clone(),
                                json!({
                                    "status": "skipped:server_local_only_no_forward",
                                    "skipped": true,
                                    "skip_reason": "skipped:server_local_only_no_forward"
                                }),
                            );
                            continue;
                        }
                        if let Some(ref remote_url) = pcfg.url {
                            if resolved_obsidian_isolation_enabled() {
                                return Err(anyhow::anyhow!(
                                    "remote-wrr provider '{}' refused by isolation mode",
                                    pid
                                ));
                            }
                            remote_wrr_adapters.insert(
                                pid.clone(),
                                Arc::new(RemoteWrrCascadeAdapter {
                                    id: pid.clone(),
                                    url: remote_url.clone(),
                                    secrets: self.secrets.clone(),
                                    restrictions: pcfg.restrictions.clone(),
                                    incoming_hop: opts.incoming_hop,
                                }),
                            );
                        }
                    }
                }
            }
        }

        let explicit_fast = is_explicit_fast_sources(opts.explicit_sources.as_deref());
        let quick = !opts.deep
            && !matches!(opts.judge_mode, JudgeMode::Jev | JudgeMode::Local)
            && (opts.delivery_mode == DeliveryMode::Fast
                || (opts.delivery_mode == DeliveryMode::Auto
                    && (!opts.tags.is_empty() || explicit_fast || !requested_groups.is_empty())));
        let mut router = self.router.clone();
        if quick || crate::access::restricted() || crate::profile::resolved_obsidian_isolation_enabled() || !opts.tenant_taint.is_empty() { router.mode = JudgeMode::Heuristic; }
        // Hard-block explicitly requested `disabled_sources` before any routing or network call.
        if let Some(explicit) = &opts.explicit_sources {
            self.sources.reject_disabled(explicit)?;
            for id in explicit.iter().filter(|id| id.starts_with("bridge:")) {
                anyhow::ensure!(bridge.get(id).is_some_and(|a| a.entry.allowed()), "bridge source unauthorized or paid");
            }
        }
        let eligible = |id: &str| {
            if scoped.is_some_and(|r| !r.permits_route(id)) {
                return false;
            }
            if !source_allowed_by_groups(id, opts.allowed_groups.as_deref(), channels_cfg) {
                return false;
            }
            if channels_cfg.is_provider_disabled(id) {
                return false;
            }
            if self.sources.is_disabled(id) || crate::profile::is_source_disabled_in(&opts.exclude_sources, id) {
                return false;
            }
            if id.eq_ignore_ascii_case("academic")
                && (self.sources.is_disabled("openalex")
                    || self.sources.is_disabled("arxiv")
                    || channels_cfg.is_provider_disabled("openalex")
                    || channels_cfg.is_provider_disabled("arxiv"))
            {
                return false;
            }
            if !effective_allow_paid_providers
                && channels_cfg.provider_billing(id) == crate::channels::BillingMode::Paid
            {
                return false;
            }
            if id.eq_ignore_ascii_case("tikhub-wechat") || id.eq_ignore_ascii_case("tikhub-douyin") {
                return false;
            }
            if id.eq_ignore_ascii_case("opencli:weixin") && opencli_weixin_blocked_by_isolation {
                return false;
            }
            if let Some((provider, endpoint)) = parse_explicit_monid_endpoint(id) {
                if crate::profile::is_source_disabled_in(&opts.exclude_sources, &format!("monid:{provider}:{endpoint}")) { return false; }
            }
            if id.starts_with("bridge:") {
                return bridge.get(id).is_some_and(|a| a.entry.allowed() && a.entry.matches(&opts.tags));
            }
            if remote_wrr_adapters.contains_key(id) {
                return opts.tags.is_empty();
            }
            opts.tags.is_empty() || (id == "obsidian_qmd" && opts.tags.iter().all(|t| matches!(t.as_str(), "local" | "notes" | "search")))
        };
        if let Some(ids) = &mut opts.explicit_sources {
            for id in ids.iter() {
                if !effective_allow_paid_providers
                    && channels_cfg.provider_billing(id) == crate::channels::BillingMode::Paid
                {
                    source_metadata.entry(id.clone()).or_insert_with(|| {
                        json!({
                            "status": "skipped:paid_locked",
                            "skipped": true,
                            "skip_reason": "skipped:paid_locked"
                        })
                    });
                } else if id.eq_ignore_ascii_case("opencli:weixin") && opencli_weixin_blocked_by_isolation {
                    source_metadata.entry(id.clone()).or_insert_with(|| {
                        json!({
                            "status": "skipped:isolated_profile_tier_b_blocked",
                            "skipped": true,
                            "skip_reason": "skipped:isolated_profile_tier_b_blocked"
                        })
                    });
                }
            }
            ids.retain(|id| eligible(id));
        }
        let session_id = opts
            .session_id
            .clone()
            .unwrap_or_else(|| format!("wrr_{}", &Uuid::new_v4().to_string()[..8]));
        let mut ledger = self.load_session_ledger(&session_id, &opts.question, &base_taint)?;
        let prior_trace_len = ledger.hop_trace.len();
        if ledger.evidence_items.iter().any(|it| !eligible(&it.source) || opts.explicit_sources.as_ref().is_some_and(|ids| !ids.contains(&it.source))) {
            anyhow::bail!("session contains evidence outside current source scope");
        }
        let hub = &self.sources.hub;
        let effective_max_hops = if quick { 1 } else { opts.max_hops.clamp(1, 10) };
        let source_timeout = if quick || opts.delivery_mode == DeliveryMode::Fast {
            Duration::from_secs(8)
        } else {
            Duration::from_secs(28)
        };

        // Pre-flight HeavyActionGate check
        if let Some(cp) = evaluate_checkpoints_for_hop(
            &opts.question,
            opts.steering.as_deref(),
            0,
            effective_max_hops,
            0,
            &[],
            0,
            None,
        ) {
            if let Some(ref mut emit) = emitter {
                emit(json!({
                    "event": "checkpoint",
                    "hop": 0,
                    "checkpoint": cp
                }));
            }
            let ledger_path = self
                .save_session_ledger(&mut ledger, &base_taint)?
                .to_string_lossy()
                .to_string();
            let resp = QueryResponse {
                source_metadata,
                source_errors,
                session_id,
                status: "checkpoint".to_string(),
                question: opts.question,
                context: opts.context,
                steering: opts.steering,
                judge_mode: opts.judge_mode.as_str().to_string(),
                delivery_mode: opts.delivery_mode.as_str().to_string(),
                sources_used: Vec::new(),
                hops_executed: 0,
                max_hops: effective_max_hops,
                summary: "Paused at HostCheckpoint (HeavyActionGate) before executing heavy multi-hop research.".to_string(),
                judgment: JudgmentSummary {
                    backend_used: self.router.mode.as_str().to_string(),
                    planner_used: "none".to_string(),
                    screening: "none".to_string(),
                    answerable: None,
                    sufficient: false,
                    sufficiency: None,
                    dropped_injection_ids: Vec::new(),
                    independent_primary_families: ledger.independent_primary_families(),
                    scout_lead_count: 0,
                    early_stop_reason: Some("host_checkpoint_pause".to_string()),
                    rationale: "HeavyActionGate triggered".to_string(),
                },
                citations: Vec::new(),
                evidence: ledger.evidence_items,
                open_gaps: ledger.open_gaps,
                counter_evidence_checked: ledger.counter_evidence_checked,
                checkpoint: Some(cp),
                hop_trace: ledger.hop_trace,
                ledger_path,

                ..Default::default()
            };
            let resp = self.finalize_query_response(resp, attempt_tracker.as_ref(), &cost_budget, prior_trace_len);
            if let Some(ref mut emit) = emitter {
                emit(json!({
                    "event": "final_report",
                    "preliminary_unverified": false,
                    "report": resp
                }));
            }
            return Ok(resp);
        }

        // Pre-flight explicit Monid endpoint inspection & HeavyActionGate (zero silent spend)
        let mut explicit_monid_adapters: HashMap<String, Arc<dyn SourceAdapter>> = HashMap::new();
        if let Some(ref explicit) = opts.explicit_sources {
            let mut paid_specs: Vec<(String, String, String, f64)> = Vec::new();
            let mut total_estimated_usd = 0.0_f64;
            let mut has_invalid_price = false;
            let mut candidate_specs: Vec<(String, String, String)> = Vec::new();

            for raw_spec in explicit {
                if let Some((provider, endpoint)) = parse_explicit_monid_endpoint(raw_spec) {
                    // Refuse before `inspect`: a disabled endpoint/provider/family gets zero calls.
                    let norm_id = format!("monid:{}:{}", provider, endpoint);
                    if self.sources.is_disabled(&norm_id) {
                        return Err(crate::sources::disabled_source_error(&norm_id));
                    }
                    if hub.prefers(&norm_id) {
                        // Local fallback remains subject to the endpoint's own execution policy.
                        candidate_specs.push((raw_spec.trim().to_string(), provider, endpoint));
                        continue;
                    }
                    let meta = self
                        .sources
                        .monid()
                        .inspect_endpoint(&provider, &endpoint)
                        .await?;
                    if !meta.price_usd.is_finite() || meta.price_usd < 0.0 {
                        has_invalid_price = true;
                    } else {
                        total_estimated_usd += meta.price_usd;
                    }
                    if !meta.is_strictly_free() {
                        paid_specs.push((
                            raw_spec.trim().to_string(),
                            provider.clone(),
                            endpoint.clone(),
                            meta.price_usd,
                        ));
                    }
                    candidate_specs.push((raw_spec.trim().to_string(), provider, endpoint));
                }
            }

            let exceeds_budget = has_invalid_price
                || !opts.max_monid_usd.is_finite()
                || opts.max_monid_usd < 0.0
                || total_estimated_usd > opts.max_monid_usd;

            if !paid_specs.is_empty() && (!effective_allow_paid_monid || exceeds_budget) {
                let balance_str = match self.sources.monid().get_balance().await {
                    Ok(b) => format!("${:.4} {}", b.balance_usd, b.currency),
                    Err(_) => "unavailable".to_string(),
                };
                let endpoints_summary: Vec<String> = paid_specs
                    .iter()
                    .map(|(_, p, e, price)| {
                        if price.is_finite() && *price >= 0.0 {
                            format!("{}:{} (${:.5}/call)", p, e, price)
                        } else {
                            format!("{}:{} (unknown/invalid price)", p, e)
                        }
                    })
                    .collect();
                let estimated_total_str = if has_invalid_price {
                    "unknown/invalid USD".to_string()
                } else {
                    format!("${:.5} USD", total_estimated_usd)
                };
                let cp = HostCheckpoint::HeavyActionGate {
                    action: format!(
                        "Paid Monid endpoint authorization required: {}",
                        endpoints_summary.join(", ")
                    ),
                    estimated_scope: format!(
                        "estimated_total={}, max_monid_usd=${:.5} USD, wallet_balance={}",
                        estimated_total_str, opts.max_monid_usd, balance_str
                    ),
                    rationale: if !effective_allow_paid_monid {
                        "Paid Monid endpoints are fail-closed by default; pass --allow-paid-monid within --max-monid-usd (and confirm via --steering) to execute."
                            .to_string()
                    } else if has_invalid_price {
                        "Monid endpoint returned unknown/non-finite/negative pricing; failing closed at HeavyActionGate."
                            .to_string()
                    } else {
                        "Estimated Monid call cost exceeds --max-monid-usd cap; raise --max-monid-usd (and confirm via --steering) to execute."
                            .to_string()
                    },
                };
                if let Some(ref mut emit) = emitter {
                    emit(json!({
                        "event": "checkpoint",
                        "hop": 0,
                        "checkpoint": cp
                    }));
                }
                let ledger_path = self
                    .save_session_ledger(&mut ledger, &base_taint)?
                    .to_string_lossy()
                    .to_string();
                let resp = QueryResponse {
                    source_metadata,
                    source_errors,
                    session_id,
                    status: "checkpoint".to_string(),
                    question: opts.question,
                    context: opts.context,
                    steering: opts.steering,
                    judge_mode: opts.judge_mode.as_str().to_string(),
                    delivery_mode: opts.delivery_mode.as_str().to_string(),
                    sources_used: Vec::new(),
                    hops_executed: 0,
                    max_hops: effective_max_hops,
                    summary: format!(
                        "Paused at HostCheckpoint (HeavyActionGate) before running paid Monid endpoint(s): {} (wallet_balance={}).",
                        endpoints_summary.join(", "),
                        balance_str
                    ),
                    judgment: JudgmentSummary {
                        backend_used: self.router.mode.as_str().to_string(),
                        planner_used: "none".to_string(),
                        screening: "none".to_string(),
                        answerable: None,
                        sufficient: false,
                        sufficiency: None,
                        dropped_injection_ids: Vec::new(),
                        independent_primary_families: ledger.independent_primary_families(),
                        scout_lead_count: 0,
                        early_stop_reason: Some("monid_paid_heavy_action_gate".to_string()),
                        rationale: "Paid Monid endpoint blocked pending explicit --allow-paid-monid authorization".to_string(),
                    },
                    citations: Vec::new(),
                    evidence: ledger.evidence_items,
                    open_gaps: ledger.open_gaps,
                    counter_evidence_checked: ledger.counter_evidence_checked,
                    checkpoint: Some(cp),
                    hop_trace: ledger.hop_trace,
                    ledger_path,

                ..Default::default()
            };
            let resp = self.finalize_query_response(resp, attempt_tracker.as_ref(), &cost_budget, prior_trace_len);
                if let Some(ref mut emit) = emitter {
                    emit(json!({
                        "event": "final_report",
                        "preliminary_unverified": false,
                        "report": resp
                    }));
                }
                return Ok(resp);
            }

            let policy = MonidExecutionPolicy {
                allow_paid: effective_allow_paid_monid,
                max_usd: opts.max_monid_usd,
            };
            for (raw_spec, provider, endpoint) in candidate_specs {
                let adapter: Arc<dyn SourceAdapter> = Arc::new(MonidDynamicEndpointAdapter::new(
                    self.sources.monid().clone(),
                    provider,
                    endpoint,
                    policy,
                ));
                let norm_id = adapter.id().to_string();
                if self.sources.is_disabled(&norm_id) {
                    return Err(crate::sources::disabled_source_error(&norm_id));
                }
                explicit_monid_adapters.insert(raw_spec, adapter.clone());
                explicit_monid_adapters.insert(norm_id, adapter);
            }
        }

        let finance = opts.explicit_sources.as_ref().map_or_else(
            || crate::sources::hithink::intent(&opts.question),
            |ids| ids.iter().any(|id| id == "hithink"),
        );
        let needs_explicit_composio_resolve = opts.explicit_sources.as_ref().is_some_and(|ids| {
            ids.iter().any(|raw| {
                let low = raw.trim().to_ascii_lowercase();
                low.starts_with("composio:")
                    && !hub.prefers("composio:*")
                    && !hub.prefers(&low)
                    && self.sources.get(&low).is_none()
            })
        });
        let mut all_descriptors = if !needs_explicit_composio_resolve
            && (quick
                || !opts.tags.is_empty()
                || !opts.exclude_sources.is_empty()
                || hub.prefers("composio:*")
                || opts.explicit_sources.as_ref().is_some_and(|ids| {
                    ids.iter().all(|id| !id.starts_with("composio:") || hub.prefers(id))
                }))
        {
            self.sources.descriptors()
        } else {
            self.sources.descriptors_resolved().await
        };
        all_descriptors.extend(bridge.values().map(|a| SourceDescriptor {
            id: a.entry.id.clone(), display_name: a.entry.id.clone(), dialect_hint: a.dialect_hint().into(),
            is_scout: false, health: crate::types::HealthStatus::Ok,
        }));
        all_descriptors.extend(remote_wrr_adapters.values().map(|a| SourceDescriptor {
            id: a.id().to_string(),
            display_name: a.display_name().to_string(),
            dialect_hint: a.dialect_hint().to_string(),
            is_scout: false,
            health: crate::types::HealthStatus::Ok,
        }));
        all_descriptors.retain(|d| eligible(&d.id) && (d.id != "hithink" || finance));
        for d in &mut all_descriptors {
            if hub.prefers(&d.id) && hub.is_configured() {
                d.health = crate::types::HealthStatus::Ok;
            }
        }
        let mut last_judge_backend = router.mode.as_str().to_string();
        let mut last_actual_model = "unknown".to_string();
        let mut last_planner_backend = "heuristic".to_string();
        let mut last_screening = "local-only".to_string();
        let mut last_answerable: Option<f64> = None;
        let mut last_sufficiency: Option<f64> = None;
        let mut last_sufficient = false;
        let mut last_rationale = String::new();
        let mut dropped_injections: Vec<String> = Vec::new();
        let mut early_stop_reason: Option<String> = None;
        let mut active_checkpoint: Option<HostCheckpoint> = None;
        let mut pending_next_queries: Vec<String> = Vec::new();
        let mut pending_next_sources: Vec<String> = Vec::new();
        let mut response_degraded = false;
        let mut rerank_cache: HashMap<(String, u8, u8, u64, u64), CachedRerank> = HashMap::new();
        let mut tried_source_queries: HashSet<(String, String)> = ledger
            .hop_trace
            .iter()
            .flat_map(|trace| {
                trace.dialect_queries.iter().flat_map(|(source, queries)| {
                    queries.iter().map(|query| (source.clone(), query.clone()))
                })
            })
            .collect();
        ledger.explicit_sources = opts.explicit_sources.clone();

        for hop in 1..=effective_max_hops {
            attempt_tracker.set_current_hop(hop);
            let hop_t0 = Instant::now();
            let mut hop_upstream_failure = false;
            let plan_t0 = Instant::now();
            let mut judge_ms: u64;
            let prev_families = ledger.independent_primary_families();
            let prev_unresolved_gaps = ledger.unresolved_gap_count();

            // 1. Choose sources for this hop
            let mut selected_source_ids: Vec<String> = if hop == 1 {
                if let Some(ref explicit) = opts.explicit_sources {
                    explicit
                        .iter()
                        .filter(|id| {
                            self.sources.get(id).is_some()
                                || bridge.contains_key(id.as_str())
                                || remote_wrr_adapters.contains_key(id.as_str())
                                || explicit_monid_adapters.contains_key(id.as_str())
                        })
                        .cloned()
                        .collect()
                } else {
                    let sel = router
                        .checked_select_sources(&opts.question, opts.context.as_deref(), &all_descriptors)
                        .await?;
                    sel.selected_sources
                }
            } else if let Some(ref explicit) = opts.explicit_sources {
                explicit.clone()
            } else {
                let mut srcs = pending_next_sources.clone();
                srcs.retain(|s| {
                    !self.sources.is_disabled(s)
                        && (hop < 2 || hop2_fallback_allowed(&opts.question, s))
                });
                crate::decision::filter_unrequested_monid_fanout(
                    &opts.question,
                    opts.context.as_deref(),
                    &mut srcs,
                );
                for fallback in [
                    "exa",
                    "tavily",
                    "brave",
                    "composio:yousearch",
                    "github",
                    "academic",
                    "packages",
                ] {
                    let healthy = all_descriptors
                        .iter()
                        .any(|d| d.id == fallback && is_source_healthy(d));
                    if healthy
                        && !srcs.iter().any(|s| s == fallback)
                        && self.sources.get(fallback).is_some()
                    {
                        srcs.push(fallback.to_string());
                    }
                }
                enforce_exa_primary_priority(&mut srcs, &all_descriptors);
                cap_automatic_hop_provider_fanout(srcs, opts.explicit_sources.is_some())
            };

            // Unified automatic hop>=2 gate. Explicit `--sources` is intentionally untouched.
            if hop >= 2 && opts.explicit_sources.is_none() {
                gate_automatic_hop_sources(&opts.question, &mut selected_source_ids);
            }

            // Delivery mode source adjustments on hop 1 when caller did not pass explicit --sources
            if hop == 1 && opts.explicit_sources.is_none() {
                match opts.delivery_mode {
                    DeliveryMode::Fast => {
                        // Latency-first: drop model_search:* scouts unless explicitly requested
                        selected_source_ids.retain(|id| !id.starts_with("model_search:"));
                        if selected_source_ids.is_empty() {
                            if all_descriptors
                                .iter()
                                .any(|d| d.id == "exa" && is_source_healthy(d))
                            {
                                selected_source_ids.push("exa".to_string());
                            } else if all_descriptors
                                .iter()
                                .any(|d| d.id == "obsidian_qmd" && is_source_healthy(d))
                            {
                                selected_source_ids.push("obsidian_qmd".to_string());
                            } else if let Some(first) = all_descriptors
                                .iter()
                                .find(|d| !d.is_scout && is_source_healthy(d))
                            {
                                selected_source_ids.push(first.id.clone());
                            }
                        }
                        enforce_exa_primary_priority(&mut selected_source_ids, &all_descriptors);
                    }
                    DeliveryMode::Batch | DeliveryMode::Staged => {
                        // Ensure at least one healthy live model-search scout participates in full/staged runs
                        let has_scout = selected_source_ids
                            .iter()
                            .any(|id| id.starts_with("model_search:"));
                        if !has_scout {
                            for candidate_scout in [
                                "model_search:gemini",
                                "model_search:gpt",
                                "model_search:deepseek",
                                "model_search:grok",
                            ] {
                                let ok = all_descriptors.iter().any(|d| {
                                    d.id == candidate_scout
                                        && d.health == crate::types::HealthStatus::Ok
                                });
                                if ok {
                                    selected_source_ids.push(candidate_scout.to_string());
                                    break;
                                }
                            }
                        }
                    }
                    DeliveryMode::Auto => {}
                }
            }

            if hop == 1 && opts.explicit_sources.is_none() {
                let primitive = LayeredDecisionPrimitive;
                let candidates = selected_source_ids
                    .iter()
                    .flat_map(|id| dynamic_channel_labels(id, id))
                    .collect();
                if let Ok(output) = primitive.select(DecisionPrimitiveInput {
                    question: opts.question.clone(),
                    candidates,
                }).await {
                    let mut layered_ids = Vec::new();
                    for label in output.selected {
                        if !layered_ids.iter().any(|id| id == &label.provider) {
                            layered_ids.push(label.provider);
                        }
                    }
                    if !layered_ids.is_empty() {
                        selected_source_ids = layered_ids;
                    }
                }
            }

            if hop >= 2 && opts.explicit_sources.is_none() {
                gate_automatic_hop_sources_with_context(
                    &opts.question,
                    opts.context.as_deref(),
                    &ledger.open_gaps,
                    &mut selected_source_ids,
                );
            }
            self.sources.refresh_runtime_readonly();
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            let now_ms_u64 = now_ms.min(u64::MAX as u128) as u64;
            let state_dir_admission = self
                .state_dir
                .clone()
                .unwrap_or_else(|| self.sources.effective_state_dir());
            let limit_notices = crate::health_ledger::load_limit_notices(&state_dir_admission);
            let bridge_freshness = crate::health_ledger::load_bridge_freshness(&state_dir_admission);
            let admission_qg = |id: &str| -> String {
                if let Some(b) = bridge.get(id) {
                    b.entry.quota_group.clone()
                } else {
                    channels_cfg.provider_quota_group(id)
                }
            };
            let bridge_stale_or_empty = |id: &str| -> bool {
                id.starts_with("bridge:")
                    && bridge_freshness
                        .get(id)
                        .is_some_and(|bf| bf.is_blocking_now(now_ms_u64))
            };
            if opts.explicit_sources.is_none() {
                selected_source_ids.retain(|id| {
                    let qg = admission_qg(id);
                    crate::health_ledger::active_limit_notice_for(&limit_notices, id, &qg, now_ms_u64)
                        .is_none()
                        && !bridge_stale_or_empty(id)
                });
                order_automatic_sources(
                    &mut selected_source_ids,
                    &all_descriptors,
                    &self.sources,
                    channels_cfg,
                    now_ms,
                );
                enforce_exa_primary_priority(&mut selected_source_ids, &all_descriptors);
                // Automatic routing is free-first: never force paid Exa alongside a healthy
                // free web search provider. Exa remains eligible only when no free web source
                // was selected (paid use requires allow_paid_providers).
                let has_free_web = selected_source_ids.iter().any(|id| {
                    matches!(
                        id.as_str(),
                        "brave"
                            | "linkup"
                            | "tavily"
                            | "bocha"
                            | "serper"
                            | "valyu"
                            | "composio:yousearch"
                            | "monid:tinyfish_search"
                            | "bridge:wiki_zh"
                            | "bridge:wiki_en"
                    )
                });
                if has_free_web {
                    selected_source_ids.retain(|id| id != "exa");
                }
                // If every free web source was filtered out (e.g. breaker already open),
                // allow healthy paid Exa as the remaining automatic fallback when permitted.
                if selected_source_ids.is_empty()
                    && all_descriptors
                        .iter()
                        .any(|d| d.id == "exa" && is_source_healthy(d))
                    && !self
                        .sources
                        .runtime_snapshot("exa")
                        .is_breaker_blocking_now(now_ms)
                {
                    selected_source_ids.push("exa".to_string());
                }
            }
            // Apply admission after all source additions, including Exa's companion and explicit IDs.
            if opts.explicit_sources.is_none() {
                selected_source_ids.retain(|id| id != "hithink");
                if finance && all_descriptors.iter().any(|d| d.id == "hithink" && is_source_healthy(d)) {
                    selected_source_ids.insert(0, "hithink".into());
                }
            }
            let mut explicit_skipped_metric_ids: Vec<String> = Vec::new();
            if opts.explicit_sources.is_some() {
                for id in &selected_source_ids {
                    if !eligible(id) {
                        continue;
                    }
                    let group = bridge
                        .get(id)
                        .map(|a| a.entry.group_key())
                        .or_else(|| {
                            matches!(id.as_str(), "openalex" | "arxiv")
                                .then(|| format!("@quota:{id}"))
                        });
                    if let Some((skip_marker, blocked_key, rt, remaining_ms)) =
                        self.sources.blocked_skip_info(id, group.as_deref(), now_ms)
                    {
                        if !explicit_skipped_metric_ids
                            .iter()
                            .any(|existing| existing == id)
                        {
                            explicit_skipped_metric_ids.push(id.clone());
                        }
                        if !explicit_skipped_metric_ids
                            .iter()
                            .any(|existing| existing == &blocked_key)
                        {
                            explicit_skipped_metric_ids.push(blocked_key.clone());
                        }
                        if skip_marker != "skipped:missing_config" {
                            hop_upstream_failure = true;
                        }
                        let bridge_entry = bridge
                            .get(id)
                            .and_then(|a| serde_json::to_value(&a.entry).ok());
                        source_metadata.insert(
                            id.clone(),
                            build_skipped_source_metadata(
                                skip_marker,
                                &blocked_key,
                                &rt,
                                remaining_ms,
                                bridge_entry.as_ref(),
                            ),
                        );
                        continue;
                    }
                    let qg = admission_qg(id);
                    if let Some(notice) =
                        crate::health_ledger::active_limit_notice_for(&limit_notices, id, &qg, now_ms_u64)
                    {
                        let skip_marker = if notice.kind == "quota_exhausted" {
                            "skipped:quota_exhausted"
                        } else {
                            "skipped:cooldown_429"
                        };
                        let remaining_ms = notice.until_ms.saturating_sub(now_ms_u64);
                        hop_upstream_failure = true;
                        source_metadata.insert(
                            id.clone(),
                            json!({
                                "status": skip_marker,
                                "skipped": true,
                                "skip_reason": skip_marker,
                                "blocked_by": format!("@quota:{qg}"),
                                "last_fault": notice.reason_code,
                                "cooldown_until": notice.until,
                                "remaining_cooldown_ms": remaining_ms,
                            }),
                        );
                        continue;
                    }
                    if bridge_stale_or_empty(id) {
                        hop_upstream_failure = true;
                        let bf = bridge_freshness.get(id);
                        source_metadata.insert(
                            id.clone(),
                            json!({
                                "status": "skipped:empty_shell",
                                "skipped": true,
                                "skip_reason": "skipped:empty_shell",
                                "empty_shell_200": bf.is_some_and(|r| r.empty_shell_200),
                                "stale": bf.is_some_and(|r| r.stale),
                            }),
                        );
                    }
                }
            }
            let ready = |id: &str| {
                let qg = admission_qg(id);
                eligible(id)
                    && !self.sources.runtime_snapshot(id).is_breaker_blocking_now(now_ms)
                    && !bridge.get(id).is_some_and(|a| {
                        self.sources
                            .runtime_snapshot(&a.entry.group_key())
                            .is_breaker_blocking_now(now_ms)
                    })
                    && !(matches!(id, "openalex" | "arxiv")
                        && self
                            .sources
                            .runtime_snapshot(&format!("@quota:{id}"))
                            .is_breaker_blocking_now(now_ms))
                    && crate::health_ledger::active_limit_notice_for(
                        &limit_notices,
                        id,
                        &qg,
                        now_ms_u64,
                    )
                    .is_none()
                    && !bridge_stale_or_empty(id)
            };
            selected_source_ids.retain(|id| ready(id));
            if opts.explicit_sources.is_none() {
                // Only the registry may nominate a bridge source. Reprobe expired limits first,
                // then rotate least-recently attempted peers within the matching topic.
                selected_source_ids.retain(|id| !id.starts_with("bridge:"));
                let topic = opts.question.to_ascii_lowercase();
                let candidate = bridge.values().filter(|a| ready(a.id()) && (!opts.tags.is_empty()
                    || a.entry.matches_topic(&topic))).min_by_key(|a| {
                        let r = self.sources.runtime_snapshot(a.id());
                        (r.state == crate::provider::BreakerState::Closed, r.consecutive_failures, r.accounting.last_attempted_ms)
                    });
                if let Some(a) = candidate { selected_source_ids.insert(0, a.id().to_owned()); }
            }
            let social_lanes = [
                ("reddit", &["monid:reddit", "composio:reddit"][..], "tikhub-reddit"),
                ("twitter", &["monid:x", "composio:twitter"][..], "tikhub-twitter"),
                ("youtube", &["monid:youtube", "composio:youtube"][..], "tikhub-youtube"),
            ];
            let uncapped_source_ids = selected_source_ids.clone();
            selected_source_ids = cap_automatic_hop_provider_fanout(
                selected_source_ids,
                opts.explicit_sources.is_some(),
            );
            // Paid social escalation is sequential (ordered lane after its free peer), not
            // parallel fan-out. Preserve a ready paid tail beyond the parallel cap only when
            // its free peer survived the cap; cap size itself remains unchanged.
            let mut social_escalation_tail_ids: HashSet<String> = HashSet::new();
            if opts.explicit_sources.is_none() {
                for &(_, free_ids, paid_id) in &social_lanes {
                    let free_selected = free_ids
                        .iter()
                        .any(|free_id| selected_source_ids.iter().any(|id| id == free_id));
                    let paid_ready = uncapped_source_ids.iter().any(|id| id == paid_id);
                    if free_selected && paid_ready {
                        social_escalation_tail_ids.insert(paid_id.to_string());
                    }
                }
            }

            let mut selected_descs: Vec<SourceDescriptor> = all_descriptors
                .iter()
                .filter(|d| selected_source_ids.contains(&d.id))
                .cloned()
                .collect();
            for id in &selected_source_ids {
                if !selected_descs.iter().any(|d| &d.id == id) {
                    if let Some(adapter) = explicit_monid_adapters
                        .get(id)
                        .or_else(|| remote_wrr_adapters.get(id))
                    {
                        selected_descs.push(SourceDescriptor {
                            id: id.clone(),
                            display_name: adapter.display_name().to_string(),
                            dialect_hint: adapter.dialect_hint().to_string(),
                            is_scout: adapter.is_scout(),
                            health: crate::types::HealthStatus::Ok,
                        });
                    }
                }
            }
            for id in &social_escalation_tail_ids {
                if !selected_source_ids.iter().any(|selected| selected == id)
                    && !selected_descs.iter().any(|d| &d.id == id)
                {
                    if let Some(desc) = all_descriptors.iter().find(|d| &d.id == id) {
                        selected_descs.push(desc.clone());
                    }
                }
            }

            // 2. Plan dialect queries via decoupled QueryPlanner
            let dialect_queries: BTreeMap<String, Vec<String>> = if hop == 1 {
                let (p_name, map) = router
                    .checked_plan_dialect_queries(&opts.question, opts.context.as_deref(), &selected_descs)
                    .await?;
                last_planner_backend = p_name;
                map
            } else {
                let mut counter_qs = pending_next_queries.clone();
                if counter_qs.is_empty() {
                    counter_qs = self
                        .router
                        .checked_propose_counter_queries(
                            &opts.question,
                            &ledger.open_gaps,
                            &ledger.tried_queries,
                        )
                        .await?;
                }
                ledger.counter_evidence_checked = true;
                let mut map = BTreeMap::new();
                // Keep counter-evidence queries provider-specific. Reusing one identical query
                // across a fixed provider round creates redundant fan-out and defeats dialects.
                for (idx, s) in selected_descs.iter().enumerate() {
                    let q = counter_qs
                        .get(idx % counter_qs.len().max(1))
                        .cloned()
                        .unwrap_or_else(|| {
                            if opts.question.chars().any(|c| c as u32 >= 0x4e00) {
                                opts.question.clone()
                            } else {
                                format!("{} limitations tradeoffs", opts.question)
                            }
                        });
                    map.insert(s.id.clone(), vec![q]);
                }
                map
            };

            let mut novel_queries = BTreeMap::new();
            for (source, queries) in dialect_queries {
                // A planner may return extra keys, including sources excluded by cooldown.
                if !selected_source_ids.contains(&source)
                    && !social_escalation_tail_ids.contains(&source)
                {
                    continue;
                }
                let novel: Vec<String> = queries
                    .into_iter()
                    .filter(|query| tried_source_queries.insert((source.clone(), query.clone())))
                    .collect();
                if !novel.is_empty() {
                    novel_queries.insert(source, novel);
                }
            }
            let dialect_queries = novel_queries;
            if hop >= 2 && dialect_queries.is_empty() {
                early_stop_reason = Some("early_stop_no_novel_plan".to_string());
                last_rationale =
                    "No novel (source, query) plan remained after hop-2 deduplication.".to_string();
                break;
            }

            if hop == 1 {
                if let Some(ref mut emit) = emitter {
                    emit(json!({
                        "event": "plan_ready",
                        "session_id": session_id,
                        "hop": hop,
                        "delivery_mode": opts.delivery_mode.as_str(),
                        "judge_mode": opts.judge_mode.as_str(),
                        "planner": last_planner_backend,
                        "selected_sources": selected_source_ids,
                        "dialect_queries": dialect_queries,
                    }));
                }
            }

            // 3. Concurrent source search fan-out (+ sequential failover for `order` groups)
            let plan_ms = plan_t0.elapsed().as_millis() as u64;
            let fetch_t0 = Instant::now();
            // Automatic social lanes escalate in ordered batches: free Monid/Composio first,
            // paid TikHub only after the free lane is exhausted (never same-batch fan-out).
            let mut hop_order_group_plans = order_group_plans.clone();
            if opts.explicit_sources.is_none() {
                for &(platform, free_ids, paid_id) in &social_lanes {
                    if !selected_source_ids.iter().any(|id| id == paid_id)
                        && !social_escalation_tail_ids.contains(paid_id)
                    {
                        continue;
                    }
                    let mut lane: Vec<String> = Vec::new();
                    for free_id in free_ids {
                        if selected_source_ids.iter().any(|id| id == free_id)
                            && !lane.iter().any(|id| id == free_id)
                        {
                            lane.push((*free_id).to_string());
                        }
                    }
                    if !lane.is_empty() {
                        lane.push(paid_id.to_string());
                        hop_order_group_plans.push((format!("social:{platform}"), lane));
                    }
                }
            }
            let order_member_set: HashSet<String> = hop_order_group_plans
                .iter()
                .flat_map(|(_, members)| members.iter().cloned())
                .collect();
            let explicit_deep = opts.deep && !opts.implicit_deep;
            let resolve_adapter = |src_id: &str| -> Option<Arc<dyn SourceAdapter>> {
                self.sources
                    .get(src_id)
                    .or_else(|| bridge.get(src_id).map(|a| a.clone() as Arc<dyn SourceAdapter>))
                    .or_else(|| remote_wrr_adapters.get(src_id).cloned())
                    .or_else(|| explicit_monid_adapters.get(src_id).cloned())
            };
            let resolve_quota_key = |src_id: &str| -> (Option<String>, String) {
                if let Some(b) = bridge.get(src_id) {
                    (Some(b.entry.group_key()), b.entry.quota_group.clone())
                } else if matches!(src_id, "openalex" | "arxiv") {
                    (Some(format!("@quota:{src_id}")), src_id.to_string())
                } else {
                    (None, channels_cfg.provider_quota_group(src_id))
                }
            };

            let mut hop_executed_metric_ids: Vec<String> = Vec::new();
            let mut search_outputs: Vec<(String, Result<(Vec<EvidenceItem>, Value)>)> = Vec::new();
            let mut search_futs = Vec::new();
            for (src_id, qs) in &dialect_queries {
                if order_member_set.contains(src_id)
                    && !direct_explicit_ids.contains(&src_id.to_ascii_lowercase())
                {
                    continue;
                }
                let filtered_queries: Vec<String>;
                let candidate_queries: &[String] = if src_id.eq_ignore_ascii_case("opencli") {
                    filtered_queries = qs
                        .iter()
                        .filter(|q| {
                            !generic_opencli_final_site_blocked(
                                &self.sources,
                                channels_cfg,
                                &opts.exclude_sources,
                                q,
                            )
                        })
                        .cloned()
                        .collect();
                    if filtered_queries.is_empty() {
                        continue;
                    }
                    &filtered_queries
                } else {
                    qs
                };
                if let Some(adapter) = resolve_adapter(src_id) {
                    let query_limit = if src_id == "obsidian_qmd" { 2 } else { 1 };
                    let queries: Vec<String> = candidate_queries.iter().take(query_limit).cloned().collect();
                    if let Some(first) = queries.first() {
                        ledger.record_query(first);
                    }
                    let a_clone = adapter.clone();
                    let timeout_dur = source_timeout;
                    let op_cache_dir = self.cache_dir.clone();
                    let (group_key, quota_label) = resolve_quota_key(src_id);
                    let is_remote_cascade = remote_wrr_adapters.contains_key(src_id);
                    let search_budget = cost_budget.clone();
                    search_futs.push(async move {
                        let started = Instant::now();
                        let id = a_clone.id();
                        let mut last_error = None;
                        for (idx, query) in queries.iter().enumerate() {
                            let st0 = Instant::now();
                            let res = crate::usage_ledger::with_request_budget(
                                search_budget.clone(),
                                crate::usage_ledger::with_attempt_phase(
                                    crate::usage_ledger::AttemptPhase::Search,
                                    async {
                                        self.search_source(
                                            &a_clone,
                                            query,
                                            timeout_dur,
                                            group_key.as_deref(),
                                            &quota_label,
                                            is_remote_cascade,
                                            explicit_deep,
                                        )
                                        .await
                                        .map_err(crate::sources::web_extract::normalize_captcha_error)
                                    },
                                ),
                            )
                            .await;
                            let elapsed = st0.elapsed().as_millis() as u64;
                            match &res {
                                Ok((items, _)) if !items.is_empty() || idx + 1 == queries.len() => {
                                    Self::record_op(op_cache_dir.as_ref(), id, elapsed, true, FaultClass::None, "ok", "");
                                    return (id.to_owned(), res, started.elapsed());
                                }
                                Ok(_) => {
                                    Self::record_op(op_cache_dir.as_ref(), id, elapsed, true, FaultClass::None, "ok", "");
                                }
                                Err(e) => {
                                    let msg = e.to_string();
                                    let (fc, rc) = classify_error(&msg);
                                    Self::record_op(op_cache_dir.as_ref(), id, elapsed, false, fc, &rc, &msg);
                                    last_error = Some(res);
                                }
                            }
                        }
                        let final_res = last_error.unwrap_or_else(|| Ok((Vec::new(), Value::Null)));
                        (id.to_owned(), final_res, started.elapsed())
                    });
                }
            }
            // Poll completed branches as they finish: the first typed verification wall aborts
            // immediately and dropping the stream cancels every unfinished branch.
            let mut search_stream = futures::stream::FuturesUnordered::new();
            for fut in search_futs {
                search_stream.push(fut);
            }
            let mut parallel_outputs: Vec<(String, Result<(Vec<EvidenceItem>, Value)>)> = Vec::new();
            let mut timings = std::collections::HashMap::new();
            while let Some((src, res, elapsed)) = search_stream.next().await {
                timings.insert(src.clone(), elapsed.as_millis());
                if let Err(err) = &res {
                    if let Some(ce) = err.downcast_ref::<crate::sources::web_extract::CaptchaRequiredError>() {
                        return Err(ce.clone().into());
                    }
                }
                parallel_outputs.push((src, res));
            }
            let mut parallel_ran_got_items: HashMap<String, bool> = HashMap::new();
            for (src, res) in &parallel_outputs {
                if !hop_executed_metric_ids.iter().any(|id| id == src) {
                    hop_executed_metric_ids.push(src.clone());
                }
                let got_items = matches!(res, Ok((items, _)) if !items.is_empty());
                parallel_ran_got_items.insert(src.clone(), got_items);
            }
            search_outputs.extend(parallel_outputs);

            // Execute `order` groups sequentially with automatic failover to the next ready member.
            for (_gid, members) in &hop_order_group_plans {
                for src_id in members {
                    if let Some(&got) = parallel_ran_got_items.get(src_id) {
                        if got {
                            break;
                        }
                        continue;
                    }
                    let Some(qs) = dialect_queries.get(src_id) else {
                        continue;
                    };
                    let Some(adapter) = resolve_adapter(src_id) else {
                        continue;
                    };
                    let Some(query) = qs.iter().find(|q| {
                        !(src_id.eq_ignore_ascii_case("opencli")
                            && generic_opencli_final_site_blocked(
                                &self.sources,
                                channels_cfg,
                                &opts.exclude_sources,
                                q,
                            ))
                    }) else {
                        continue;
                    };
                    ledger.record_query(query);
                    let (group_key, quota_label) = resolve_quota_key(src_id);
                    let is_remote_cascade = remote_wrr_adapters.contains_key(src_id);
                    let executed_id = adapter.id().to_owned();
                    if !hop_executed_metric_ids
                        .iter()
                        .any(|id| id == &executed_id)
                    {
                        hop_executed_metric_ids.push(executed_id);
                    }
                    let st0 = Instant::now();
                    let res = crate::usage_ledger::with_request_budget(
                        cost_budget.clone(),
                        crate::usage_ledger::with_attempt_phase(
                            crate::usage_ledger::AttemptPhase::Escalation,
                            async {
                                self.search_source(
                                    &adapter,
                                    query,
                                    source_timeout,
                                    group_key.as_deref(),
                                    &quota_label,
                                    is_remote_cascade,
                                    explicit_deep,
                                )
                                .await
                                .map_err(crate::sources::web_extract::normalize_captcha_error)
                            },
                        ),
                    )
                    .await;
                    if let Err(ref err) = res {
                        if let Some(ce) = err.downcast_ref::<crate::sources::web_extract::CaptchaRequiredError>() {
                            return Err(ce.clone().into());
                        }
                    }
                    let elapsed = st0.elapsed().as_millis() as u64;
                    let got_items = matches!(&res, Ok((items, _)) if !items.is_empty());
                    match &res {
                        Ok(_) => {
                            Self::record_op(self.cache_dir.as_ref(), src_id, elapsed, true, FaultClass::None, "ok", "");
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            let (fc, rc) = classify_error(&msg);
                            Self::record_op(self.cache_dir.as_ref(), src_id, elapsed, false, fc, &rc, &msg);
                        }
                    }
                    search_outputs.push((src_id.clone(), res));
                    if got_items {
                        break;
                    }
                }
            }
            let mut trace_metric_ids = hop_executed_metric_ids.clone();
            for id in &explicit_skipped_metric_ids {
                if !trace_metric_ids.iter().any(|existing| existing == id) {
                    trace_metric_ids.push(id.clone());
                }
            }
            let mut hop_raw_items = Vec::new();
            let mut first_captcha_err: Option<crate::sources::web_extract::CaptchaRequiredError> =
                None;
            for (src, res) in search_outputs {
                let key = src.clone();
                let status = if res.is_ok() {"ok"} else {"error"};
                match res {
                    Ok((mut items, meta)) => {
                        let mut meta = if meta.is_null() { json!({}) } else { meta };
                        if let Some(obj) = meta.as_object_mut() {
                            obj.insert("channel_labels".to_string(), self.sources.runtime_labels(&src));
                            if let Some(a) = bridge.get(&src) { obj.insert("source".into(), json!(a.entry)); }
                            if let Some(gid) = group_member_to_group.get(&src) {
                                obj.insert("group".to_string(), json!(gid));
                                obj.insert("config_revision".to_string(), json!(channels_state.config_revision));
                            }
                            let runtime = self.sources.runtime_snapshot(&src);
                            obj.insert("breaker_state".to_string(), json!(runtime.state));
                            obj.insert("attempts".to_string(), json!(runtime.accounting.attempts));
                            obj.insert("empty_results".to_string(), json!(runtime.accounting.empty_results));
                            let now_ms = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .ok()
                                .map(|duration| duration.as_millis())
                                .unwrap_or_default();
                            obj.insert(
                                "slow_count".to_string(),
                                json!(runtime.accounting.slow_count),
                            );
                            obj.insert(
                                "p90_latency_ms".to_string(),
                                json!(runtime.accounting.p90_latency_ms()),
                            );
                            obj.insert(
                                "slow_demoted".to_string(),
                                json!(runtime.slow_penalty_tier(now_ms) > 0),
                            );
                        }
                        if src.starts_with("model_search:") {
                            let reported = model_from_metadata(meta.as_object().unwrap_or(&serde_json::Map::new()));
                            last_actual_model = merge_actual_model(&last_actual_model, &reported);
                            for item in &items {
                                if let Some(metadata) = item.metadata.as_object() {
                                    let reported = model_from_metadata(metadata);
                                    last_actual_model = merge_actual_model(&last_actual_model, &reported);
                                }
                            }
                        }
                        source_metadata.insert(src, meta);
                        hop_raw_items.append(&mut items);
                    }
                    Err(e) if hub.prefers(&src) && !bridge.contains_key(&src) => {
                        return Err(anyhow::anyhow!("{src}: {}", sanitize_error_text(&e.to_string())));
                    }
                    Err(e) => {
                        if let Some(skipped) = e.downcast_ref::<BreakerSkippedError>() {
                            if skipped.skip_marker != "skipped:missing_config"
                                && skipped.skip_marker != "skipped:invalid_args"
                            {
                                hop_upstream_failure = true;
                            }
                            let bridge_entry = bridge
                                .get(&src)
                                .and_then(|a| serde_json::to_value(&a.entry).ok());
                            source_metadata.insert(
                                src.clone(),
                                build_skipped_source_metadata(
                                    skipped.skip_marker,
                                    &skipped.blocked_key,
                                    &skipped.runtime,
                                    skipped.remaining_cooldown_ms,
                                    bridge_entry.as_ref(),
                                ),
                            );
                            if attempt_tracker.attempts_for_provider_hop(&src, hop) == 0 {
                                selected_source_ids.retain(|id| id != &src);
                            }
                        } else if let Some(cap) = e.downcast_ref::<crate::usage_ledger::CostCapBlocked>() {
                            let runtime = self.sources.runtime_snapshot(&src);
                            source_metadata.insert(
                                src.clone(),
                                json!({
                                    "status": "skipped:cost_capped",
                                    "skipped": true,
                                    "skip_reason": "skipped:cost_capped",
                                    "blocked_by": cap.provider_id,
                                    "estimated_cost_usd": cap.estimated_cost_usd,
                                    "cost_cap_usd": cap.cap_usd,
                                    "reason": cap.reason,
                                    "breaker_state": runtime.state,
                                    "last_fault": runtime.accounting.last_fault,
                                }),
                            );
                            if attempt_tracker.attempts_for_provider_hop(&src, hop) == 0 {
                                selected_source_ids.retain(|id| id != &src);
                            }
                        } else {
                            if first_captcha_err.is_none() {
                                if let Some(ce) =
                                    e.downcast_ref::<crate::sources::web_extract::CaptchaRequiredError>()
                                {
                                    first_captcha_err = Some(ce.clone());
                                }
                            }
                            let (_, reason) = classify_error(&e.to_string());
                            if is_upstream_degradation_reason(&reason) {
                                hop_upstream_failure = true;
                            }
                            if let Some(adapter) = bridge.get(&src) {
                                let state = self.sources.runtime_snapshot(&src);
                                source_metadata.insert(src.clone(), json!({
                                    "source": adapter.entry, "breaker_state": state.state,
                                    "last_fault": state.accounting.last_fault,
                                }));
                            }
                            source_errors.insert(src, sanitize_error_text(&reason));
                        }
                    }
                }
                if let Some(ms) = timings.get(&key) {
                    let meta = source_metadata.entry(key).or_insert_with(|| json!({}));
                    if let Some(map) = meta.as_object_mut() {
                        map.insert("latency_ms".into(), json!(ms));
                        map.entry("status").or_insert(json!(status));
                    }
                }
            }
            if hop_upstream_failure {
                response_degraded = true;
            }
            if let Some(ce) = first_captcha_err {
                // Fail-closed on any verification wall: abort immediately, zero fallback calls.
                return Err(ce.into());
            }
            let raw_candidates_count = hop_raw_items.len();

            // Emit staged preliminary scout_leads BEFORE primary verification fetch!
            let scout_refs: Vec<&EvidenceItem> = hop_raw_items
                .iter()
                .filter(|it| it.tier == EvidenceTier::ScoutLead)
                .collect();
            if !scout_refs.is_empty() {
                if let Some(ref mut emit) = emitter {
                    emit(build_staged_scout_event(hop, &scout_refs));
                }
            }

            // 4. Active Trail Following & Echo-Chamber Defense:
            //    Harvest URLs/IDs from BOTH ScoutLeads AND Primary structured trails
            //    (e.g. OpenAlex referenced_works / cites:, package repo GitHub URLs, Linear keys)
            //    and route them through structured vertical `open_locator` adapters FIRST!
            let mut scout_lead_urls: Vec<String> = Vec::new();
            let mut primary_trail_leads: Vec<String> = Vec::new();
            let mut seen_lead_keys = HashSet::new();
            let obsidian_isolation = resolved_obsidian_isolation_enabled() || hub.local_only();
            for it in &hop_raw_items {
                if it.tier == EvidenceTier::ScoutLead {
                    for u in &it.extracted_leads {
                        let ck = canonicalize_locator(u);
                        if !ledger.read_locators.contains(&ck) && seen_lead_keys.insert(ck) {
                            scout_lead_urls.push(u.clone());
                        }
                    }
                } else if it.tier == EvidenceTier::Primary {
                    let allow_https_outbound = it.source == "obsidian_qmd" || it.source == "linear";
                    for u in &it.extracted_leads {
                        if is_structured_vertical_locator(u)
                            || (allow_https_outbound && u.starts_with("https://"))
                        {
                            if obsidian_isolation && it.source == "obsidian_qmd" && u.starts_with("http") {
                                continue;
                            }
                            let ck = canonicalize_locator(u);
                            if !ledger.read_locators.contains(&ck) && seen_lead_keys.insert(ck) {
                                primary_trail_leads.push(u.clone());
                            }
                        }
                    }
                }
            }
            let scout_leads_extracted = scout_lead_urls.len();

            // Prioritize structured vertical locators inside both scout and primary trail leads
            scout_lead_urls.sort_by_key(|u| if is_structured_vertical_locator(u) { 0 } else { 1 });
            primary_trail_leads
                .sort_by_key(|u| if is_structured_vertical_locator(u) { 0 } else { 1 });

            let max_fetches = if quick || opts.delivery_mode == DeliveryMode::Fast {
                2
            } else {
                5
            };
            let mut to_open_urls: Vec<(String, String)> = scout_lead_urls
                .into_iter()
                .take(3)
                .map(|u| ("scout_verified_primary".to_string(), u))
                .collect();
            for u in primary_trail_leads {
                if to_open_urls.len() >= max_fetches {
                    break;
                }
                to_open_urls.push(("trail_verified_primary".to_string(), u));
            }
            for it in &hop_raw_items {
                if to_open_urls.len() >= max_fetches {
                    break;
                }
                if it.tier == EvidenceTier::Primary
                    && it.read_depth == ReadDepth::SnippetOnly
                    && (it.locator.starts_with("http://")
                        || it.locator.starts_with("https://")
                        || is_structured_vertical_locator(&it.locator))
                {
                    let ck = canonicalize_locator(&it.locator);
                    if !ledger.read_locators.contains(&ck) && seen_lead_keys.insert(ck) {
                        to_open_urls.push((it.source.clone(), it.locator.clone()));
                    }
                }
            }

            let mut open_policy = AutoOpenPolicy::new(
                &opts,
                &selected_source_ids,
                obsidian_isolation,
            );
            let permitted = to_open_urls.into_iter().filter(|(origin, url)| {
                let queue = auto_open_queue(
                    origin,
                    origin == "trail_verified_primary",
                    origin != "trail_verified_primary" && origin != "scout_verified_primary",
                );
                // The general locator waterfall can cross provider boundaries.
                opts.tags.is_empty() && opts.exclude_sources.is_empty()
                    && open_policy.allowed(origin, url, queue, channels_cfg)
            });
            let open_allow_paid_monid = effective_allow_paid_monid;
            let open_max_monid_usd = opts.max_monid_usd;
            let open_caller_allow_paid = effective_allow_paid_providers;
            let open_allowed_groups = opts.allowed_groups.clone();
            let open_tenant_taint = base_taint.clone();
            let open_cost_budget = cost_budget.clone();
            let open_max_cost_usd = opts.max_cost_usd;
            let open_caller_id = opts.caller_id.clone();
            let mut open_stream = futures::stream::FuturesUnordered::new();
            for (origin, url) in permitted {
                let open_opts = crate::types::OpenOptions {
                    line_range: Some((1, 80)),
                    allow_paid_monid: open_allow_paid_monid,
                    max_monid_usd: open_max_monid_usd,
                    caller_allow_paid: Some(open_caller_allow_paid),
                    allowed_groups: open_allowed_groups.clone(),
                    tenant_taint: open_tenant_taint.clone(),
                    max_cost_usd: open_max_cost_usd,
                    caller_id: open_caller_id.clone(),
                    cost_budget: Some(open_cost_budget.clone()),
                    ..Default::default()
                };
                open_stream.push(async move {
                    let res = tokio::time::timeout(
                        source_timeout,
                        crate::usage_ledger::with_attempt_phase(
                            crate::usage_ledger::AttemptPhase::AutoOpen,
                            self.sources.open_locator_with_options(&url, open_opts),
                        ),
                    )
                    .await;
                    (origin, url, res)
                });
            }
            let mut opened_results = Vec::new();
            while let Some((origin, url, res)) = open_stream.next().await {
                match res {
                    Ok(Ok(opened)) => opened_results.push((origin, url, opened)),
                    Ok(Err(err)) => {
                        let err = crate::sources::web_extract::normalize_captcha_error(err);
                        if let Some(ce) = err.downcast_ref::<crate::sources::web_extract::CaptchaRequiredError>() {
                            return Err(ce.clone().into());
                        }
                    }
                    Err(_) => {}
                }
            }
            let fetch_ms = fetch_t0.elapsed().as_millis() as u64;
            let judge_t0 = Instant::now();
            let mut primary_fetches = 0usize;
            for (origin, _url, opened) in opened_results {
                // Over-cap placeholders only carry the structured cost hint; they never count
                // as fetched primary evidence nor enter the read-locator set.
                if opened.source == "cost_capped"
                    || opened
                        .metadata
                        .get("cost_capped")
                        .and_then(|v| v.as_bool())
                        == Some(true)
                {
                    continue;
                }
                {
                    primary_fetches += 1;
                    ledger.record_read_locator(&opened.canonical_key);
                    let src_name = if origin == "scout_verified_primary"
                        || origin == "trail_verified_primary"
                    {
                        opened.source.clone()
                    } else {
                        origin
                    };
                    let mut p_item = EvidenceItem::new(
                        src_name,
                        opened.locator.clone(),
                        opened.title.clone(),
                        opened.content.chars().take(420).collect::<String>(),
                        EvidenceTier::Primary,
                        opened.read_depth,
                    );
                    p_item.excerpt = Some(opened.content);
                    p_item.published_at = opened.published_at;
                    p_item.updated_at = opened.updated_at;
                    p_item.vault_zone = opened.vault_zone;
                    p_item.vault_status = opened.vault_status;
                    p_item.wikilinks = opened.wikilinks;
                    p_item.backlinks = opened.backlinks;
                    p_item.extracted_leads = opened.extracted_leads;
                    let mut meta = if opened.metadata.is_object() {
                        opened.metadata
                    } else {
                        json!({})
                    };
                    if let Some(obj) = meta.as_object_mut() {
                        if let Some(l0_obj) = obj.get_mut("l0").and_then(|v| v.as_object_mut()) {
                            if let Some(fu) = l0_obj.get("fetch_url").and_then(|v| v.as_str()).map(String::from) {
                                l0_obj.insert("fetch_url".to_string(), json!(strip_sensitive_query(&fu)));
                            }
                            if let Some(rf) = l0_obj.get("resolved_from").and_then(|v| v.as_str()).map(String::from) {
                                l0_obj.insert("resolved_from".to_string(), json!(strip_sensitive_query(&rf)));
                            }
                        }
                        obj.insert("upgraded_via_open".to_string(), json!(true));
                        obj.insert("line_range".to_string(), json!(opened.line_range));
                        obj.insert("total_lines".to_string(), json!(opened.total_lines));
                    }
                    p_item.metadata = meta;
                    if let Some(r_arr) = p_item.metadata.get("restrictions").and_then(|v| v.as_array()) {
                        let r_labels: Vec<String> = r_arr
                            .iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect();
                        crate::types::merge_restrictions(&mut p_item.restrictions, r_labels);
                    }
                    hop_raw_items.push(p_item);
                }
            }

            // Record already-opened items as read locators
            for it in &hop_raw_items {
                if it.read_depth != ReadDepth::SnippetOnly {
                    ledger.record_read_locator(&it.canonical_key);
                }
            }

            // Apply monotonic Sticky Taint to every evidence item before upsert/dedup.
            for it in &mut hop_raw_items {
                let mut labels = base_taint.clone();
                labels.extend(channels_cfg.provider_restrictions(&it.source));
                if it.source == "obsidian_qmd" && obsidian_isolation {
                    labels.push("vault:isolated".to_string());
                }
                if !labels.is_empty() {
                    crate::types::merge_restrictions(&mut it.restrictions, labels);
                }
            }

            ledger.upsert_evidence(hop_raw_items);

            // Screen newly fetched evidence before any early-stop branch, including terminal and fast hops.
            for item in &mut ledger.evidence_items {
                let evidence_text = format!("{} {}", item.title, item.best_text());
                if HeuristicJudge::is_prompt_injection(&evidence_text) {
                    item.injection_flagged = true;
                    if !dropped_injections.contains(&item.id) { dropped_injections.push(item.id.clone()); }
                }
            }
            // A hop with no new independent primary family cannot improve the answer. Stop before
            // rerank, claim verification, and next-hop synthesis while retaining all evidence.
            let pre_rerank_families = ledger.independent_primary_families();
            let pre_rerank_new_families = pre_rerank_families.saturating_sub(prev_families);
            if hop >= 2 && pre_rerank_new_families == 0 {
                let reason = format!(
                    "marginal_gain_zero_circuit_breaker (hop={}, delta_primary_families=0, delta_gaps_resolved=0)",
                    hop
                );
                early_stop_reason = Some(reason.clone());
                last_rationale = reason.clone();
                last_sufficient = pre_rerank_families >= 1;
                let (runtime_attempts, runtime_cost, runtime_state) = {
                    let mut metrics_ids = trace_metric_ids.clone();
                    for id in attempt_tracker.attempts_by_source_for_hop(hop).keys() {
                        if !metrics_ids.iter().any(|existing| existing == id) {
                            metrics_ids.push(id.clone());
                        }
                    }
                    let (_, _, state) = self.sources.runtime_metrics_current(&metrics_ids);
                    let attempts = attempt_tracker.attempts_for_hop(hop);
                    let cost = attempt_tracker.cost_for_hop(hop);
                    (attempts, cost, state)
                };
                let trace = HopTrace {
                    hop,
                    judge_backend: last_judge_backend.clone(),
                    planner_backend: last_planner_backend.clone(),
                    selected_sources: executed_sources_for_trace(attempt_tracker.as_ref(), hop, &selected_source_ids),
                    dialect_queries,
                    raw_candidates: raw_candidates_count,
                    scout_leads_extracted,
                    primary_fetches,
                    new_primary_families: 0,
                    total_primary_families: pre_rerank_families,
                    open_gaps_remaining: ledger.unresolved_gap_count(),
                    decision: "early_stop_breaker".to_string(),
                    reason,
                    latency_ms: hop_t0.elapsed().as_millis() as u64,
                    plan_ms,
                    fetch_ms,
                    judge_ms: judge_t0.elapsed().as_millis() as u64,
                    cost_usd: runtime_cost,
                    attempts: runtime_attempts,
                    breaker_state: runtime_state,
                    actual_model: last_actual_model.clone(),
                    result_class: hop_result_class(raw_candidates_count, hop_upstream_failure),
                };
                if let Some(ref mut emit) = emitter {
                    emit(json!({ "event": "hop_complete", "hop": hop, "trace": trace }));
                }
                ledger.hop_trace.push(trace);
                break;
            }

            // 5. Delta rerank and injection screening. Cached evidence is retained while only new candidates enter the batch.
            let rerank_candidates = uncached_delta_rerank_candidates(&opts.question, &ledger.evidence_items, &rerank_cache);
            let mut rerank_scores: HashMap<String, f64> = HashMap::new();
            let mut rerank_injections: HashSet<String> = HashSet::new();
            if should_run_delta_rerank(hop, effective_max_hops) && !rerank_candidates.is_empty() {
                let rerank = router.checked_rerank_and_screen(&opts.question, &rerank_candidates, 12).await?;
                last_judge_backend = rerank.backend.clone();
                last_actual_model = merge_actual_model(&last_actual_model, &rerank.actual_model);
                last_screening = rerank.screening.clone();
                last_answerable = rerank.answerable;
                for inj_id in &rerank.dropped_injection_ids {
                    rerank_injections.insert(inj_id.clone());
                    if !dropped_injections.contains(inj_id) { dropped_injections.push(inj_id.clone()); }
                }
                rerank_scores = rerank.scores;
            }
            for item in &mut ledger.evidence_items {
                // Local screening always covers every evidence item, including uncapped and fast paths.
                let evidence_text = format!("{} {}", item.title, item.best_text());
                let local_injection = HeuristicJudge::is_prompt_injection(&evidence_text);
                let key = rerank_cache_key(item);
                let cacheable = crate::types::cache_eligible_for_shared(&item.restrictions);
                let cached = if cacheable {
                    rerank_cache.get(&key).copied()
                } else {
                    None
                };
                let judge_score = rerank_scores.get(&item.id).copied();
                let score = cached.map(|entry| entry.score).or(judge_score).unwrap_or_else(|| deterministic_rerank_score(&opts.question, item));
                let injection_flagged = local_injection || cached.map(|entry| entry.injection_flagged).unwrap_or(false) || rerank_injections.contains(&item.id);
                // Cache only untagged scores returned by the actual reranker.
                // Tainted entries MUST NEVER enter or hit untagged shared cache.
                if let Some(judge_score) = judge_score {
                    if cacheable {
                        rerank_cache.entry(key).or_insert(CachedRerank {
                            score: judge_score,
                            injection_flagged: rerank_injections.contains(&item.id),
                        });
                    }
                }
                if injection_flagged {
                    item.injection_flagged = true;
                    item.relevance_score = 0.0;
                } else {
                    let lexical = cjk_lexical_score(&opts.question, item.best_text());
                    let base_score = score.max(lexical);
                    let retracted = item.metadata.get("is_retracted").and_then(|v| v.as_bool()).unwrap_or(false);
                    item.relevance_score = if retracted { base_score * 0.45 } else { base_score };
                }
            }

            // 6. Extract claims & open gaps, and verify top claim against top primary excerpt
            let extracted = if hop == effective_max_hops {
                ClaimsAndLeads { backend: "skipped_terminal_hop".to_string(), claims: Vec::new(), leads: Vec::new(), gaps: Vec::new() }
            } else {
                self.router
                    .checked_extract_claims_and_leads(&opts.question, &ledger.evidence_items)
                    .await?
            };
            if hop == 1 {
                ledger.open_gaps = extracted.gaps;
            } else {
                let now_fams = ledger.independent_primary_families();
                if now_fams > prev_families {
                    for g in &mut ledger.open_gaps {
                        g.resolved = true;
                    }
                }
                for ng in extracted.gaps {
                    if !ledger.open_gaps.iter().any(|g| g.id == ng.id) && now_fams <= prev_families
                    {
                        ledger.open_gaps.push(ng);
                    }
                }
            }

            let mut contradicted_ids = Vec::new();
            let mut contradicted_families: HashSet<String> = HashSet::new();
            if let Some(top_claim) = extracted.claims.first() {
                // Verify against top distinct-family primary items (score >= 0.25) so multi-family
                // corroboration is measured accurately before any PremiseContradicted stop.
                let mut candidate_indices: Vec<usize> = ledger
                    .evidence_items
                    .iter()
                    .enumerate()
                    .filter(|(_, i)| {
                        i.tier == EvidenceTier::Primary
                            && !i.injection_flagged
                            && i.relevance_score >= MIN_CORROBORATING_SCORE
                    })
                    .map(|(idx, _)| idx)
                    .collect();
                candidate_indices.sort_by(|&a, &b| {
                    ledger.evidence_items[b]
                        .relevance_score
                        .partial_cmp(&ledger.evidence_items[a].relevance_score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                });
                let mut checks = Vec::new();
                let mut checked_fams: HashSet<String> = HashSet::new();
                for idx in candidate_indices {
                    if checked_fams.len() >= 3 {
                        break;
                    }
                    let fam = ledger.evidence_items[idx].source_family.clone();
                    if checked_fams.insert(fam) {
                        checks.push((idx, ledger.evidence_items[idx].best_text().to_string()));
                    }
                }
                let verifications = if router.local.is_scoped() && router.mode != JudgeMode::Heuristic {
                    let mut checked = Vec::with_capacity(checks.len());
                    for (_, excerpt) in &checks {
                        checked.push(router.checked_verify_claim_against_excerpt(top_claim, excerpt).await?);
                    }
                    checked
                } else {
                    futures::future::try_join_all(checks.iter().map(|(_, excerpt)| {
                        router.checked_verify_claim_against_excerpt(top_claim, excerpt)
                    })).await?
                };
                for ((idx, _), ver) in checks.into_iter().zip(verifications) {
                    let item_mut = &mut ledger.evidence_items[idx];
                    if ver.supported && !item_mut.verified_claims.contains(top_claim) {
                        item_mut.verified_claims.push(top_claim.clone());
                    }
                    if ver.contradicted && !matches!(ver.backend.as_str(), "heuristic" | "none") {
                        contradicted_ids.push(item_mut.id.clone());
                        contradicted_families.insert(item_mut.source_family.clone());
                    }
                }
            }

            let cur_families = ledger.independent_primary_families();
            let cur_unresolved_gaps = ledger.unresolved_gap_count();
            let new_families = cur_families.saturating_sub(prev_families);

            // 7. Marginal-gain early-stop circuit breaker
            judge_ms = judge_t0.elapsed().as_millis() as u64;
            if let Some(breaker_reason) = should_trigger_marginal_gain_breaker(
                hop,
                prev_families,
                cur_families,
                prev_unresolved_gaps,
                cur_unresolved_gaps,
            ) {
                early_stop_reason = Some(breaker_reason.clone());
                if last_judge_backend == "heuristic" || last_judge_backend == "none" {
                    last_sufficient = cur_families >= 1;
                }
                last_rationale = breaker_reason.clone();
                let (runtime_attempts, runtime_cost, runtime_state) = {
                    let mut metrics_ids = trace_metric_ids.clone();
                    for id in attempt_tracker.attempts_by_source_for_hop(hop).keys() {
                        if !metrics_ids.iter().any(|existing| existing == id) {
                            metrics_ids.push(id.clone());
                        }
                    }
                    let (_, _, state) = self.sources.runtime_metrics_current(&metrics_ids);
                    let attempts = attempt_tracker.attempts_for_hop(hop);
                    let cost = attempt_tracker.cost_for_hop(hop);
                    (attempts, cost, state)
                };
                let trace = HopTrace {
                    hop,
                    judge_backend: last_judge_backend.clone(),
                    planner_backend: last_planner_backend.clone(),
                    selected_sources: executed_sources_for_trace(attempt_tracker.as_ref(), hop, &selected_source_ids),
                    dialect_queries,
                    raw_candidates: raw_candidates_count,
                    scout_leads_extracted,
                    primary_fetches,
                    new_primary_families: new_families,
                    total_primary_families: cur_families,
                    open_gaps_remaining: cur_unresolved_gaps,
                    decision: "early_stop_breaker".to_string(),
                    reason: breaker_reason,
                    latency_ms: hop_t0.elapsed().as_millis() as u64,
                    plan_ms,
                    fetch_ms,
                    judge_ms,
                    cost_usd: runtime_cost,
                    attempts: runtime_attempts,
                    breaker_state: runtime_state,
                    actual_model: last_actual_model.clone(),
                    result_class: hop_result_class(raw_candidates_count, hop_upstream_failure),
                };
                if let Some(ref mut emit) = emitter {
                    emit(json!({ "event": "hop_complete", "hop": hop, "trace": trace }));
                }
                ledger.hop_trace.push(trace);
                break;
            }

            // 8. Autonomous escalation / stop decision
            let primary_items: Vec<EvidenceItem> = ledger
                .evidence_items
                .iter()
                .filter(|i| i.tier == EvidenceTier::Primary && !i.injection_flagged)
                .cloned()
                .collect();
            let scout_items: Vec<EvidenceItem> = ledger
                .evidence_items
                .iter()
                .filter(|i| i.tier == EvidenceTier::ScoutLead)
                .cloned()
                .collect();

            let hop_state = HopDecisionState {
                question: opts.question.clone(),
                context: opts.context.clone(),
                steering: opts.steering.clone(),
                hop,
                max_hops: effective_max_hops,
                primary_items,
                scout_items,
                independent_primary_families: cur_families,
                open_gaps: ledger.open_gaps.clone(),
                counter_evidence_checked: ledger.counter_evidence_checked,
                tried_queries: ledger.tried_queries.clone(),
            };
            let next_dec = if hop == effective_max_hops
                && opts.delivery_mode == DeliveryMode::Fast
                && matches!(opts.judge_mode, JudgeMode::Auto | JudgeMode::Heuristic)
            {
                NextHopDecision {
                    backend: last_judge_backend.clone(),
                    should_continue: false,
                    sufficient: if last_judge_backend == "heuristic" || last_judge_backend == "none" {
                        cur_families > 0 && ledger.unresolved_gap_count() == 0
                    } else {
                        last_sufficient
                    },
                    sufficiency: None,
                    answerable: last_answerable,
                    next_queries: Vec::new(),
                    next_sources: Vec::new(),
                    open_gaps: ledger.open_gaps.clone(),
                    checkpoint: None,
                    rationale: "terminal max_hops reached without follow-up synthesis".to_string(),
                    actual_model: last_actual_model.clone(),
                }
            } else if quick {
                // Honor a requested terminal judge without falling through to Jev.
                let judge: &dyn DecisionJudge = match opts.judge_mode {
                    JudgeMode::Local => router.local.as_ref(),
                    JudgeMode::GoogleDecision1 => router.google.as_ref(),
                    _ => router.heuristic.as_ref(),
                };
                match judge.decide_next_hop(&hop_state).await {
                    Ok(decision) => decision,
                    Err(e) if e.is::<crate::decision::DirectDenied>() => return Err(e),
                    Err(_) => router.checked_decide_next_hop(&hop_state).await?,
                }
            } else {
                router.checked_decide_next_hop(&hop_state).await?
            };
            last_judge_backend = next_dec.backend.clone();
            last_actual_model = merge_actual_model(&last_actual_model, &next_dec.actual_model);
            last_sufficient = next_dec.sufficient;
            last_sufficiency = next_dec.sufficiency;
            if next_dec.answerable.is_some() {
                last_answerable = next_dec.answerable;
            }
            last_rationale = next_dec.rationale.clone();
            ledger.open_gaps = next_dec.open_gaps.clone();

            let planned_fetches = if next_dec.should_continue {
                next_dec.next_sources.len().max(next_dec.next_queries.len())
            } else {
                0
            };
            active_checkpoint = evaluate_checkpoints_for_hop(
                &opts.question,
                opts.steering.as_deref(),
                hop,
                effective_max_hops,
                planned_fetches,
                // No follow-up remains to pause when the depth judge has answered the query.
                if next_dec.sufficient && !next_dec.should_continue {
                    &[]
                } else {
                    &contradicted_ids
                },
                contradicted_families.len(),
                match (next_dec.should_continue, next_dec.checkpoint.clone()) {
                    (false, Some(HostCheckpoint::HeavyActionGate { .. })) => None,
                    (_, checkpoint) => checkpoint,
                },
            );
            judge_ms = judge_t0.elapsed().as_millis() as u64;
            active_checkpoint = clear_redundant_checkpoint(
                active_checkpoint.take(),
                next_dec.sufficient,
                ledger.unresolved_gap_count(),
                contradicted_families.len(),
            );

            let is_complex_q = is_complex_research_question(&opts.question);
            let should_continue = if active_checkpoint.is_some()
                || opts.delivery_mode == DeliveryMode::Fast
            {
                false
            } else if hop == 1
                && effective_max_hops >= 2
                && is_complex_q
                && !ledger.counter_evidence_checked
            {
                true
            } else {
                next_dec.should_continue && hop < effective_max_hops
            };

            let decision_label = if active_checkpoint.is_some() {
                "checkpoint_pause"
            } else if should_continue {
                "escalate_next_hop"
            } else if opts.delivery_mode == DeliveryMode::Fast {
                "fast_mode_single_hop"
            } else if next_dec.sufficient && cur_families > 0 {
                "stop_sufficient"
            } else if cur_families == 0 {
                "stop_empty"
            } else if hop == effective_max_hops {
                "stop_max_hops"
            } else {
                "stop_insufficient"
            };

            let (runtime_attempts, runtime_cost, runtime_state) = {
                let mut metrics_ids = trace_metric_ids.clone();
                for id in attempt_tracker.attempts_by_source_for_hop(hop).keys() {
                    if !metrics_ids.iter().any(|existing| existing == id) {
                        metrics_ids.push(id.clone());
                    }
                }
                let (_, _, state) = self.sources.runtime_metrics_current(&metrics_ids);
                let attempts = attempt_tracker.attempts_for_hop(hop);
                let cost = attempt_tracker.cost_for_hop(hop);
                (attempts, cost, state)
            };
            let trace = HopTrace {
                hop,
                judge_backend: last_judge_backend.clone(),
                planner_backend: last_planner_backend.clone(),
                selected_sources: executed_sources_for_trace(attempt_tracker.as_ref(), hop, &selected_source_ids),
                dialect_queries,
                raw_candidates: raw_candidates_count,
                scout_leads_extracted,
                primary_fetches,
                new_primary_families: new_families,
                total_primary_families: cur_families,
                open_gaps_remaining: ledger.unresolved_gap_count(),
                decision: decision_label.to_string(),
                reason: next_dec.rationale.clone(),
                latency_ms: hop_t0.elapsed().as_millis() as u64,
                plan_ms,
                fetch_ms,
                judge_ms,
                cost_usd: runtime_cost,
                attempts: runtime_attempts,
                breaker_state: runtime_state,
                actual_model: last_actual_model.clone(),
                result_class: hop_result_class(raw_candidates_count, hop_upstream_failure),
            };
            if let Some(ref mut emit) = emitter {
                if let Some(ref cp) = active_checkpoint {
                    emit(json!({ "event": "checkpoint", "hop": hop, "checkpoint": cp }));
                }
                emit(json!({ "event": "hop_complete", "hop": hop, "trace": trace }));
            }
            ledger.hop_trace.push(trace);

            if !should_continue {
                break;
            }
            pending_next_queries = next_dec.next_queries;
            pending_next_sources = next_dec.next_sources;
        }

        // Build verified [1..N] primary-only citation ledger
        let citations = build_verified_citations(&mut ledger.evidence_items, 10);
        let primary_families = corroborating_primary_families(&ledger.evidence_items);
        let top_primary_score = ledger
            .evidence_items
            .iter()
            .filter(|i| i.tier == EvidenceTier::Primary && !i.injection_flagged)
            .map(|i| i.relevance_score)
            .fold(0.0_f64, f64::max);
        let mut final_sufficient = resolve_final_sufficiency(
            &last_judge_backend,
            last_sufficient,
            primary_families,
            top_primary_score,
        );
        if opts.explicit_sources.is_some()
            && primary_families == 0
            && !source_metadata.is_empty()
            && source_metadata
                .values()
                .all(|m| m.get("skipped").and_then(|v| v.as_bool()) == Some(true))
        {
            final_sufficient = false;
        }
        let scout_lead_count = ledger
            .evidence_items
            .iter()
            .filter(|i| i.tier == EvidenceTier::ScoutLead)
            .count();

        let summary = build_grounded_summary(
            &opts.question,
            &citations,
            primary_families,
            scout_lead_count,
            ledger.hop_trace.len(),
            &early_stop_reason,
            &active_checkpoint,
        );
        let safe_summary = self.secrets.redact(&summary).await;
        let degraded = response_degraded
            || source_errors.values().any(|r| is_upstream_degradation_reason(r))
            || ledger
                .hop_trace
                .iter()
                .any(|t| t.result_class == "empty_upstream_error");
        if degraded {
            for (src, reason) in &source_errors {
                if !is_upstream_degradation_reason(reason) {
                    continue;
                }
                let gap_id = format!("source_error:{src}");
                if !ledger.open_gaps.iter().any(|g| g.id == gap_id) {
                    ledger.open_gaps.push(crate::types::EvidenceGap {
                        id: gap_id,
                        description: format!("source {src} degraded during execution: {reason}"),
                        severity: "medium".to_string(),
                        suggested_queries: Vec::new(),
                        resolved: false,
                    });
                }
            }
        }
        let unresolved_gaps = ledger.unresolved_gap_count();
        let status = QueryResponse::status_for_outcome(&active_checkpoint, unresolved_gaps, degraded);
        ledger.status = Some(status.clone());
        let ledger_path = self
            .save_session_ledger(&mut ledger, &base_taint)?
            .to_string_lossy()
            .to_string();

        let resp = QueryResponse {
            source_metadata,
            source_errors,
            session_id,
            status,
            question: opts.question,
            context: opts.context,
            steering: opts.steering,
            judge_mode: opts.judge_mode.as_str().to_string(),
            delivery_mode: opts.delivery_mode.as_str().to_string(),
            sources_used: Vec::new(),
            hops_executed: ledger.hop_trace.len(),
            max_hops: effective_max_hops,
            summary: safe_summary,
            judgment: JudgmentSummary {
                backend_used: last_judge_backend,
                planner_used: last_planner_backend,
                screening: last_screening,
                answerable: last_answerable,
                sufficient: final_sufficient,
                sufficiency: last_sufficiency,
                dropped_injection_ids: dropped_injections,
                independent_primary_families: primary_families,
                scout_lead_count,
                early_stop_reason,
                rationale: last_rationale,
            },
            citations,
            evidence: ledger.evidence_items,
            open_gaps: ledger.open_gaps,
            counter_evidence_checked: ledger.counter_evidence_checked,
            checkpoint: active_checkpoint,
            hop_trace: ledger.hop_trace,
            ledger_path,

                ..Default::default()
            };
        let resp = self.finalize_query_response(resp, attempt_tracker.as_ref(), &cost_budget, prior_trace_len);

        if let Some(ref mut emit) = emitter {
            emit(json!({
                "event": "final_report",
                "preliminary_unverified": false,
                "report": resp
            }));
        }

        Ok(resp)
    }
}

fn is_complex_research_question(q: &str) -> bool {
    let low = q.to_lowercase();
    let cues = [
        "对比",
        "比较",
        "权衡",
        "优缺点",
        "局限",
        "反证",
        "深入",
        "深研",
        "架构",
        "vs",
        "compare",
        "comparison",
        "tradeoff",
        "trade-off",
        "limitation",
        "benchmark",
        "architecture",
        "evaluation",
    ];
    cues.iter().any(|c| low.contains(c))
}

fn build_grounded_summary(
    question: &str,
    citations: &[CitationEntry],
    primary_families: usize,
    scout_lead_count: usize,
    hops: usize,
    early_stop_reason: &Option<String>,
    checkpoint: &Option<HostCheckpoint>,
) -> String {
    if citations.is_empty() {
        return format!(
            "No verified primary sources found for '{}' across {} hop(s) (scout_leads={}, 0 primary evidence votes).",
            question, hops, scout_lead_count
        );
    }
    let mut lines = vec![format!(
        "Verified {} primary source(s) across {} independent source families in {} hop(s) (scout_leads={} excluded from evidence votes).",
        citations.len(),
        primary_families,
        hops,
        scout_lead_count
    )];
    for c in citations.iter().take(5) {
        lines.push(format!(
            "[{}] {} ({}, {:?}) — {}",
            c.index,
            c.title,
            c.source_family,
            c.read_depth,
            c.verbatim_quote.chars().take(160).collect::<String>()
        ));
    }
    if let Some(reason) = early_stop_reason {
        lines.push(format!("Early-stop breaker: {}", reason));
    }
    if let Some(cp) = checkpoint {
        lines.push(format!("HostCheckpoint triggered: {:?}", cp));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::{
        cap_automatic_hop_provider_fanout, cap_delta_rerank_candidates, clear_redundant_checkpoint,
        deterministic_rerank_score, gate_automatic_hop_sources, hop2_fallback_allowed,
        merge_actual_model, model_from_metadata, should_run_delta_rerank,
        uncached_delta_rerank_candidates, CachedRerank, MAX_AUTOMATIC_HOP_PROVIDER_FANOUT,
    };
    use crate::types::{EvidenceItem, EvidenceTier, HostCheckpoint, ReadDepth};
    use std::collections::HashMap;

    #[test]
    fn sufficient_empty_evidence_clears_meaningless_checkpoint() {
        let cp = HostCheckpoint::ScopeFork {
            question: "irrelevant".into(),
            options: vec!["judge".into()],
            rationale: "judge".into(),
        };
        assert!(clear_redundant_checkpoint(Some(cp), true, 0, 0).is_none());
    }

    #[test]
    fn genuine_heavy_gate_and_premise_conflict_remain() {
        let heavy = HostCheckpoint::HeavyActionGate {
            action: "deep".into(),
            estimated_scope: "x".into(),
            rationale: "approval".into(),
        };
        assert!(clear_redundant_checkpoint(Some(heavy), true, 0, 0).is_some());
        let premise = HostCheckpoint::PremiseContradicted {
            premise: "p".into(),
            counter_evidence_ids: vec!["a".into(), "b".into()],
            explanation: "x".into(),
        };
        assert!(clear_redundant_checkpoint(Some(premise), true, 0, 2).is_some());
    }

    #[test]
    fn automatic_hop_cap_is_bounded_but_explicit_sources_are_preserved() {
        let sources = (0..(MAX_AUTOMATIC_HOP_PROVIDER_FANOUT + 2))
            .map(|i| format!("provider:{i}"))
            .collect::<Vec<_>>();
        assert_eq!(
            cap_automatic_hop_provider_fanout(sources.clone(), false).len(),
            MAX_AUTOMATIC_HOP_PROVIDER_FANOUT
        );
        assert_eq!(cap_automatic_hop_provider_fanout(sources.clone(), true), sources);
    }

    #[test]
    fn hop2_fallback_requires_word_boundaries_for_verticals() {
        assert!(hop2_fallback_allowed("compare research papers", "academic"));
        assert!(!hop2_fallback_allowed("researcher tooling", "academic"));
        assert!(hop2_fallback_allowed("crate dependency", "packages"));
        assert!(!hop2_fallback_allowed("librarylike behavior", "packages"));
        assert!(hop2_fallback_allowed("github issue", "github"));
        assert!(!hop2_fallback_allowed("githubish behavior", "github"));
    }

    #[test]
    fn automatic_hop_gate_excludes_unrelated_verticals_and_keeps_applicable_sources() {
        let mut sources = vec!["exa".into(), "academic".into(), "packages".into(), "github".into()];
        gate_automatic_hop_sources("student class schedule 3A", &mut sources);
        assert_eq!(sources, vec!["exa"]);
        let mut technical = vec!["academic".into(), "packages".into(), "github".into()];
        gate_automatic_hop_sources("compare research papers and package code", &mut technical);
        assert_eq!(technical, vec!["academic", "packages", "github"]);
    }

    #[test]
    fn actual_model_merge_is_order_independent_and_ignores_unknown() {
        assert_eq!(merge_actual_model("unknown", "qwen"), "qwen");
        assert_eq!(merge_actual_model("qwen", "local"), "local|qwen");
        assert_eq!(merge_actual_model("local|qwen", "qwen"), "local|qwen");
        assert_eq!(merge_actual_model("qwen", "unknown"), "qwen");
        let metadata = serde_json::json!({"model": "gemini-3.5-flash-lite"});
        assert_eq!(model_from_metadata(metadata.as_object().unwrap()), "gemini-3.5-flash-lite");
        assert_eq!(merge_actual_model("unknown", &model_from_metadata(metadata.as_object().unwrap())), "gemini-3.5-flash-lite");
    }

    #[test]
    fn delta_rerank_is_cached_capped_and_terminal_skips_calls() {
        let items: Vec<EvidenceItem> = (0..10).map(|i| EvidenceItem::new(
            "exa", format!("https://example.test/{i}"), format!("Rust result {i}"),
            "Rust architecture evidence", EvidenceTier::Primary, ReadDepth::FullText,
        )).collect();
        let mut cache = HashMap::new();
        cache.insert(super::rerank_cache_key(&items[0]), CachedRerank { score: 0.9, injection_flagged: false });
        let first = uncached_delta_rerank_candidates("Rust architecture", &items, &cache);
        assert_eq!(first.len(), 8);
        assert!(!first.iter().any(|item| item.canonical_key == items[0].canonical_key));
        let ordered = cap_delta_rerank_candidates("Rust architecture", &items);
        assert_eq!(ordered.iter().map(|item| item.id.clone()).collect::<Vec<_>>(), cap_delta_rerank_candidates("Rust architecture", &items).iter().map(|item| item.id.clone()).collect::<Vec<_>>());
        assert!(deterministic_rerank_score("Rust architecture", &items[0]) > 0.0);
        assert!(!should_run_delta_rerank(2, 2));
        assert!(should_run_delta_rerank(1, 2));
    }
}

/// Cascading `preset: "remote-wrr"` provider adapter declared in `channels.json`.
/// Forwards query to a remote WRR hub with incremented `X-WRR-Hop` and monotonically preserves `restrictions`.
struct RemoteWrrCascadeAdapter {
    id: String,
    url: String,
    secrets: SecretStore,
    restrictions: Vec<String>,
    incoming_hop: u32,
}

#[async_trait::async_trait]
impl SourceAdapter for RemoteWrrCascadeAdapter {
    fn id(&self) -> &str {
        &self.id
    }

    fn display_name(&self) -> &str {
        &self.id
    }

    fn dialect_hint(&self) -> &str {
        "remote WRR hub cascade"
    }

    fn records_free_attempts_internally(&self) -> bool {
        // The remote response carries its own per-source attempts/cost; the cascade wrapper
        // itself must never add an extra free attempt or synthetic provider row.
        true
    }

    async fn search(&self, query: &str, _max_results: usize) -> Result<Vec<EvidenceItem>> {
        if resolved_obsidian_isolation_enabled() {
            anyhow::bail!("remote-wrr provider '{}' refused by isolation mode", self.id);
        }
        let outgoing_hop = self.incoming_hop.saturating_add(1);
        if outgoing_hop >= 2 {
            anyhow::bail!(
                "remote-wrr hop limit exceeded (X-WRR-Hop={})",
                outgoing_hop
            );
        }
        let client = crate::remote::RemoteHubClient::with_urls(
            vec![self.url.clone()],
            self.secrets.clone(),
        )
        .with_incoming_hop(self.incoming_hop);
        let req = crate::remote::RemoteQueryRequest {
            question: query.to_string(),
            context: None,
            session_id: None,
            steering: None,
            judge: Some("heuristic".to_string()),
            mode: Some("fast".to_string()),
            sources: None,
            max_hops: Some(1),
            allow_paid_monid: Some(false),
            max_monid_usd: None,
            max_cost_usd: None,
        };
        let resp = client.query(&req).await?;
        let mut items = resp.evidence;
        for it in &mut items {
            let remote_source = it.source.clone();
            if !it.metadata.is_object() {
                it.metadata = json!({});
            }
            if let Some(obj) = it.metadata.as_object_mut() {
                obj.insert("remote_source".to_string(), json!(remote_source));
                obj.insert("via_remote_hub".to_string(), json!(true));
                obj.insert("via_remote_wrr".to_string(), json!(self.id.clone()));
            }
            it.source = self.id.clone();
            if !self.restrictions.is_empty() {
                crate::types::merge_restrictions(&mut it.restrictions, self.restrictions.clone());
            }
            if let Some(meta_r) = it.metadata.get("restrictions").and_then(|v| v.as_array()) {
                let labels: Vec<String> = meta_r
                    .iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect();
                crate::types::merge_restrictions(&mut it.restrictions, labels);
            }
        }
        Ok(items)
    }
}
