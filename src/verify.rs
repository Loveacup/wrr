use crate::decision::{
    enforce_exa_primary_priority, is_source_healthy, DecisionRouter, HopDecisionState, JudgeMode,
    SourceDescriptor,
};
use crate::doctor::load_cached_health_map;
use crate::secrets::SecretStore;
use crate::session::{
    count_independent_primary_families, SessionLedger, MIN_CORROBORATING_SCORE,
};
use crate::sources::academic::AcademicAdapter;
use crate::sources::linear::LinearAdapter;
use crate::sources::packages::PackagesAdapter;
use crate::sources::monid::{
    parse_explicit_monid_endpoint, MonidDynamicEndpointAdapter, MonidExecutionPolicy,
};
use crate::sources::{SourceAdapter, SourceRegistry};
use crate::telemetry::{classify_error, record_operation, record_operation_to};
use crate::types::{
    canonicalize_locator, strip_sensitive_query, CitationEntry, DeliveryMode, EvidenceItem,
    EvidenceTier, FaultClass, HopTrace, HostCheckpoint, JudgmentSummary, QueryResponse, ReadDepth,
};
use anyhow::Result;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct QueryOptions {
    pub question: String,
    pub context: Option<String>,
    pub session_id: Option<String>,
    pub steering: Option<String>,
    pub judge_mode: JudgeMode,
    pub delivery_mode: DeliveryMode,
    pub explicit_sources: Option<Vec<String>>,
    pub max_hops: usize,
    pub allow_paid_monid: bool,
    pub max_monid_usd: f64,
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
            max_hops: 3,
            allow_paid_monid: false,
            max_monid_usd: 0.05,
        }
    }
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
    let allow_premise_contradicted = if comparative {
        hop >= 2 && corroborating_contradiction_families >= 2
    } else if hop <= 1 && max_hops > 1 {
        corroborating_contradiction_families >= 2
    } else {
        corroborating_contradiction_families >= 1 || !contradicted_evidence_ids.is_empty()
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
    if steering.is_none() && (max_hops > 6 || planned_fetches > 15) {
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

/// Evaluates the three HostCheckpoint gates (backward-compatible helper assuming hop >= 2 when
/// called outside the hop loop, while still enforcing comparative multi-corroboration protection).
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
        2,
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
}

pub struct ResearchEngine {
    secrets: SecretStore,
    sources: SourceRegistry,
    router: DecisionRouter,
    cache_dir: Option<PathBuf>,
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
        let router = DecisionRouter::new(judge_mode, secrets.clone());
        Self {
            secrets,
            sources,
            router,
            cache_dir: None,
        }
    }

    /// Construct a `ResearchEngine` with remote hub fallback disabled (used by `wrr serve`).
    pub fn new_local_only(judge_mode: JudgeMode) -> Self {
        let secrets = SecretStore::new();
        let health_map = load_cached_health_map();
        let sources = SourceRegistry::new_local_only(secrets.clone(), health_map);
        let router = DecisionRouter::new(judge_mode, secrets.clone());
        Self {
            secrets,
            sources,
            router,
            cache_dir: None,
        }
    }

    /// Construct a `ResearchEngine` with explicit `SecretStore` and `SourceRegistry`.
    pub fn with_components(
        judge_mode: JudgeMode,
        secrets: SecretStore,
        sources: SourceRegistry,
    ) -> Self {
        let router = DecisionRouter::new(judge_mode, secrets.clone());
        Self {
            secrets,
            sources,
            router,
            cache_dir: None,
        }
    }

    /// Bind an explicit isolated cache directory (for sessions, `composio_discovery.json`,
    /// and `operations.jsonl`), preventing tests or isolated runs from writing into default workspace/user `.cache/`.
    pub fn with_cache_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        let dir_buf = dir.into();
        self.sources.set_cache_dir(dir_buf.clone());
        self.cache_dir = Some(dir_buf);
        self
    }

    /// Override the `DecisionRouter` (useful for deterministic mock-judge verification tests).
    pub fn with_router(mut self, router: DecisionRouter) -> Self {
        self.router = router;
        self
    }

    fn load_session_ledger(&self, session_id: &str, question: &str) -> SessionLedger {
        match self.cache_dir {
            Some(ref dir) => {
                let path = SessionLedger::session_path_in(dir, session_id);
                SessionLedger::load_or_create_at(&path, session_id, question)
            }
            None => SessionLedger::load_or_create(session_id, question),
        }
    }

    fn save_session_ledger(&self, ledger: &mut SessionLedger) -> Result<PathBuf> {
        match self.cache_dir {
            Some(ref dir) => {
                let path = SessionLedger::session_path_in(dir, &ledger.session_id);
                ledger.save_to(&path)?;
                Ok(path)
            }
            None => ledger.save(),
        }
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

    pub fn judge_mode(&self) -> JudgeMode {
        self.router.mode
    }

    async fn search_source(&self, adapter: &Arc<dyn SourceAdapter>, query: &str, timeout: Duration) -> Result<(Vec<EvidenceItem>, Value)> {
        let id = adapter.id();
        let hub = &self.sources.hub;
        let local = async {
            tokio::time::timeout(timeout, adapter.search(query, 4)).await
                .map_err(|_| anyhow::anyhow!("source '{id}' timed out"))?
        };
        if !hub.prefers(id) {
            return Ok((local.await?, Value::Null));
        }
        match hub.query_source_evidence(id, query, 4).await {
            Ok(items) => Ok((items, json!({"via_remote_hub": true}))),
            Err(e) if hub.may_fallback(&e) => {
                let mut items = local.await.map_err(|err| anyhow::anyhow!("remote: {e}; local: {err}"))?;
                let mut meta = json!({});
                crate::sources::mark_fallback(&mut meta, &e);
                for item in &mut items {
                    crate::sources::mark_fallback(&mut item.metadata, &e);
                }
                Ok((items, meta))
            }
            Err(e) => Err(anyhow::anyhow!("remote: {e}")),
        }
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
        mut emitter: Option<&mut (dyn FnMut(Value) + Send)>,
    ) -> Result<QueryResponse> {
        // Hard-block explicitly requested `disabled_sources` before any routing or network call.
        if let Some(explicit) = &opts.explicit_sources {
            self.sources.reject_disabled(explicit)?;
        }
        let session_id = opts
            .session_id
            .clone()
            .unwrap_or_else(|| format!("wrr_{}", &Uuid::new_v4().to_string()[..8]));
        let mut ledger = self.load_session_ledger(&session_id, &opts.question);
        let mut source_metadata = BTreeMap::new();
        let mut source_errors = BTreeMap::new();
        let hub = &self.sources.hub;
        let effective_max_hops = match opts.delivery_mode {
            DeliveryMode::Fast => 1,
            _ => opts.max_hops.clamp(1, 10),
        };
        let source_timeout = match opts.delivery_mode {
            DeliveryMode::Fast => Duration::from_secs(8),
            _ => Duration::from_secs(28),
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
                .save_session_ledger(&mut ledger)?
                .to_string_lossy()
                .to_string();
            let sources_used = QueryResponse::collect_sources_used(&ledger.hop_trace);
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
                sources_used,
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
            };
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

            if !paid_specs.is_empty() && (!opts.allow_paid_monid || exceeds_budget) {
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
                    rationale: if !opts.allow_paid_monid {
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
                    .save_session_ledger(&mut ledger)?
                    .to_string_lossy()
                    .to_string();
                let sources_used = QueryResponse::collect_sources_used(&ledger.hop_trace);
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
                    sources_used,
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
                };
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
                allow_paid: opts.allow_paid_monid,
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

        let mut all_descriptors = if hub.prefers("composio:*") || opts.explicit_sources.as_ref()
            .is_some_and(|ids| ids.iter().all(|id| hub.prefers(id))) {
            self.sources.descriptors()
        } else {
            self.sources.descriptors_resolved().await
        };
        for d in &mut all_descriptors {
            if hub.prefers(&d.id) && hub.is_configured() {
                d.health = crate::types::HealthStatus::Ok;
            }
        }
        let mut last_judge_backend = self.router.mode.as_str().to_string();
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

        for hop in 1..=effective_max_hops {
            let hop_t0 = Instant::now();
            let prev_families = ledger.independent_primary_families();
            let prev_unresolved_gaps = ledger.unresolved_gap_count();

            // 1. Choose sources for this hop
            let mut selected_source_ids: Vec<String> = if hop == 1 {
                if let Some(ref explicit) = opts.explicit_sources {
                    explicit
                        .iter()
                        .filter(|id| {
                            self.sources.get(id).is_some()
                                || explicit_monid_adapters.contains_key(id.as_str())
                        })
                        .cloned()
                        .collect()
                } else {
                    let sel = self
                        .router
                        .select_sources(&opts.question, opts.context.as_deref(), &all_descriptors)
                        .await;
                    sel.selected_sources
                }
            } else {
                let mut srcs = pending_next_sources.clone();
                srcs.retain(|s| !self.sources.is_disabled(s));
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
                srcs.truncate(4);
                srcs
            };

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
                            } else {
                                selected_source_ids.push("obsidian_qmd".to_string());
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

            let mut selected_descs: Vec<SourceDescriptor> = all_descriptors
                .iter()
                .filter(|d| selected_source_ids.contains(&d.id))
                .cloned()
                .collect();
            for id in &selected_source_ids {
                if !selected_descs.iter().any(|d| &d.id == id) {
                    if let Some(adapter) = explicit_monid_adapters.get(id) {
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

            // 2. Plan dialect queries via decoupled QueryPlanner
            let dialect_queries: BTreeMap<String, Vec<String>> = if hop == 1 {
                let (p_name, map) = self
                    .router
                    .plan_dialect_queries(&opts.question, opts.context.as_deref(), &selected_descs)
                    .await;
                last_planner_backend = p_name;
                map
            } else {
                let mut counter_qs = pending_next_queries.clone();
                if counter_qs.is_empty() {
                    counter_qs = self
                        .router
                        .propose_counter_queries(
                            &opts.question,
                            &ledger.open_gaps,
                            &ledger.tried_queries,
                        )
                        .await;
                }
                ledger.counter_evidence_checked = true;
                let mut map = BTreeMap::new();
                for s in &selected_descs {
                    let q = counter_qs
                        .first()
                        .cloned()
                        .unwrap_or_else(|| format!("{} limitations tradeoffs", opts.question));
                    map.insert(s.id.clone(), vec![q]);
                }
                map
            };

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

            // 3. Concurrent source search fan-out with timeout + sanitized telemetry recording
            let mut search_futs = Vec::new();
            for (src_id, qs) in &dialect_queries {
                if let Some(adapter) = self
                    .sources
                    .get(src_id)
                    .or_else(|| explicit_monid_adapters.get(src_id).cloned())
                {
                    for q in qs.iter().take(1) {
                        ledger.record_query(q);
                        let q_owned = q.clone();
                        let a_clone = adapter.clone();
                        let timeout_dur = source_timeout;
                        let op_cache_dir = self.cache_dir.clone();
                        search_futs.push(async move {
                            let st0 = Instant::now();
                            let id = a_clone.id();
                            let res = self.search_source(&a_clone, &q_owned, timeout_dur).await;
                            let elapsed = st0.elapsed().as_millis() as u64;
                            if let Err(e) = &res {
                                let msg = e.to_string();
                                let (fc, rc) = classify_error(&msg);
                                Self::record_op(op_cache_dir.as_ref(), id, elapsed, false, fc, &rc, &msg);
                            } else {
                                Self::record_op(op_cache_dir.as_ref(), id, elapsed, true, FaultClass::None, "ok", "");
                            }
                            (id.to_owned(), res)
                        });
                    }
                }
            }
            let search_outputs = futures::future::join_all(search_futs).await;
            let mut hop_raw_items = Vec::new();
            for (src, res) in search_outputs {
                match res {
                    Ok((mut items, meta)) => {
                        if !meta.is_null() { source_metadata.insert(src, meta); }
                        hop_raw_items.append(&mut items);
                    }
                    Err(e) if hub.prefers(&src) => return Err(anyhow::anyhow!("{src}: {e}")),
                    Err(e) => {
                        let (_, reason) = classify_error(&e.to_string());
                        source_errors.insert(src, reason);
                    }
                }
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

            let max_fetches = match opts.delivery_mode {
                DeliveryMode::Fast => 2,
                _ => 5,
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

            let open_futs = to_open_urls.into_iter().map(|(origin, url)| async move {
                let res =
                    tokio::time::timeout(source_timeout, self.sources.open_locator(&url, Some((1, 80))))
                        .await;
                (origin, url, res)
            });
            let opened_results = futures::future::join_all(open_futs).await;
            let mut primary_fetches = 0usize;
            for (origin, _url, res) in opened_results {
                if let Ok(Ok(opened)) = res {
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
                    hop_raw_items.push(p_item);
                }
            }

            // Record already-opened items as read locators
            for it in &hop_raw_items {
                if it.read_depth != ReadDepth::SnippetOnly {
                    ledger.record_read_locator(&it.canonical_key);
                }
            }

            ledger.upsert_evidence(hop_raw_items);

            // 5. Rerank & Injection Screening via DecisionRouter
            let rerank = self
                .router
                .rerank_and_screen(&opts.question, &ledger.evidence_items, 12)
                .await;
            last_judge_backend = rerank.backend.clone();
            last_screening = rerank.screening.clone();
            last_answerable = rerank.answerable;
            for inj_id in &rerank.dropped_injection_ids {
                if !dropped_injections.contains(inj_id) {
                    dropped_injections.push(inj_id.clone());
                }
            }
            for item in &mut ledger.evidence_items {
                if rerank.dropped_injection_ids.contains(&item.id) {
                    item.injection_flagged = true;
                    item.relevance_score = 0.0;
                } else if let Some(&sc) = rerank.scores.get(&item.id) {
                    let retracted = item
                        .metadata
                        .get("is_retracted")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    item.relevance_score = if retracted { sc * 0.45 } else { sc };
                }
            }

            // 6. Extract claims & open gaps, and verify top claim against top primary excerpt
            let extracted = self
                .router
                .extract_claims_and_leads(&opts.question, &ledger.evidence_items)
                .await;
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
                let mut checked_fams: HashSet<String> = HashSet::new();
                for idx in candidate_indices {
                    if checked_fams.len() >= 3 {
                        break;
                    }
                    let fam = ledger.evidence_items[idx].source_family.clone();
                    if !checked_fams.insert(fam.clone()) {
                        continue;
                    }
                    let excerpt_owned = ledger.evidence_items[idx].best_text().to_string();
                    let ver = self
                        .router
                        .verify_claim_against_excerpt(top_claim, &excerpt_owned)
                        .await;
                    let item_mut = &mut ledger.evidence_items[idx];
                    if ver.supported && !item_mut.verified_claims.contains(top_claim) {
                        item_mut.verified_claims.push(top_claim.clone());
                    }
                    if ver.contradicted {
                        contradicted_ids.push(item_mut.id.clone());
                        contradicted_families.insert(fam);
                    }
                }
            }

            let cur_families = ledger.independent_primary_families();
            let cur_unresolved_gaps = ledger.unresolved_gap_count();
            let new_families = cur_families.saturating_sub(prev_families);

            // 7. Marginal-gain early-stop circuit breaker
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
                let trace = HopTrace {
                    hop,
                    judge_backend: last_judge_backend.clone(),
                    planner_backend: last_planner_backend.clone(),
                    selected_sources: selected_source_ids,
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
            let next_dec = self.router.decide_next_hop(&hop_state).await;
            last_judge_backend = next_dec.backend.clone();
            last_sufficient = next_dec.sufficient;
            last_sufficiency = next_dec.sufficiency;
            if next_dec.answerable.is_some() {
                last_answerable = next_dec.answerable;
            }
            last_rationale = next_dec.rationale.clone();
            ledger.open_gaps = next_dec.open_gaps.clone();

            active_checkpoint = evaluate_checkpoints_for_hop(
                &opts.question,
                opts.steering.as_deref(),
                hop,
                effective_max_hops,
                raw_candidates_count,
                &contradicted_ids,
                contradicted_families.len(),
                next_dec.checkpoint.clone(),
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
            } else {
                "stop_sufficient"
            };

            let trace = HopTrace {
                hop,
                judge_backend: last_judge_backend.clone(),
                planner_backend: last_planner_backend.clone(),
                selected_sources: selected_source_ids,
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
        let final_sufficient = resolve_final_sufficiency(
            &last_judge_backend,
            last_sufficient,
            primary_families,
            top_primary_score,
        );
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
        let ledger_path = self
            .save_session_ledger(&mut ledger)?
            .to_string_lossy()
            .to_string();

        let status = QueryResponse::status_for_checkpoint(&active_checkpoint);
        let sources_used = QueryResponse::collect_sources_used(&ledger.hop_trace);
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
            sources_used,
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
        };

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
