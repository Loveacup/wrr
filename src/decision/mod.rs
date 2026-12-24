pub mod google_decision;
pub mod heuristic_judge;
pub mod jev_judge;
pub mod local_judge;

use crate::secrets::SecretStore;
use crate::types::{EvidenceGap, EvidenceItem, HealthStatus, HostCheckpoint};
use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JudgeMode {
    Auto,
    Local,
    Jev,
    GoogleDecision1,
    Heuristic,
}

impl JudgeMode {
    pub fn from_str_cli(s: &str) -> Result<Self> {
        match s.trim().to_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "local" => Ok(Self::Local),
            "jev" => Ok(Self::Jev),
            "google-decision-1" | "google" | "gemini-decision-1" => Ok(Self::GoogleDecision1),
            "heuristic" => Ok(Self::Heuristic),
            other => anyhow::bail!(
                "unknown --judge backend '{}'; expected auto|local|jev|google-decision-1|heuristic",
                other
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Local => "local",
            Self::Jev => "jev",
            Self::GoogleDecision1 => "google-decision-1",
            Self::Heuristic => "heuristic",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceDescriptor {
    pub id: String,
    pub display_name: String,
    pub dialect_hint: String,
    pub is_scout: bool,
    pub health: HealthStatus,
}

pub fn is_source_healthy(desc: &SourceDescriptor) -> bool {
    !matches!(
        desc.health,
        HealthStatus::MissingConfig
            | HealthStatus::UpstreamError
            | HealthStatus::LocalOrAuthFault
            | HealthStatus::OptionalUnconfigured
            | HealthStatus::Disabled
    )
}

fn is_internal_only_source(id: &str) -> bool {
    matches!(id, "obsidian_qmd" | "linear" | "sag" | "hindsight")
}

/// Guarantees that whenever external web/research search is selected and paid `"exa"` is healthy,
/// `"exa"` is ALWAYS placed `#1` (index 0) and paired with at least one healthy independent
/// companion web engine (`"tavily"`, `"brave"`, `"composio:yousearch"`) if none was selected yet.
/// Internal-only selections (e.g. strictly `obsidian_qmd`/`linear`) are preserved untouched.
pub fn enforce_exa_primary_priority(
    selected: &mut Vec<String>,
    available: &[SourceDescriptor],
) {
    let has_healthy = |id: &str| available.iter().any(|s| s.id == id && is_source_healthy(s));
    if !has_healthy("exa") {
        return;
    }
    let involves_external = selected.iter().any(|id| !is_internal_only_source(id));
    if !involves_external {
        return;
    }

    // Deduplicate while preserving order, moving "exa" strictly to position 0 (#1).
    let mut deduped: Vec<String> = Vec::with_capacity(selected.len() + 2);
    deduped.push("exa".to_string());
    for id in selected.drain(..) {
        if id != "exa" && !deduped.contains(&id) {
            deduped.push(id);
        }
    }

    // Ensure multi-family independent web corroboration when companion web APIs are healthy.
    let companions = ["tavily", "brave", "composio:yousearch"];
    let has_companion = deduped
        .iter()
        .any(|id| companions.contains(&id.as_str()));
    if !has_companion {
        for comp in companions {
            if has_healthy(comp) {
                deduped.insert(1, comp.to_string());
                break;
            }
        }
    }

    *selected = deduped;
}

/// Drops `open_fallback`-only adapters (`monid:tinyfish_fetch`, `composio:firecrawl`) and
/// prevents any LLM or heuristic router from blindly fanning out shared-quota Monid `sft`
/// channels (`monid:x`, `monid:reddit`, `monid:youtube`, `monid:tiktok`, `monid:instagram`,
/// `monid:linkedin`) when the query/context does not explicitly name the target platform or domain.
pub fn filter_unrequested_monid_fanout(
    question: &str,
    context: Option<&str>,
    selected: &mut Vec<String>,
) {
    let combined = format!("{} {}", question, context.unwrap_or("")).to_ascii_lowercase();
    let allow_x = combined.contains("twitter")
        || combined.contains("x.com")
        || combined.contains("推特")
        || combined.contains("tweet")
        || combined.contains("fxtwitter");
    let allow_reddit = combined.contains("reddit")
        || combined.contains("subreddit")
        || combined.contains("r/")
        || combined.contains("redd.it")
        || combined.contains("discussion")
        || combined.contains("社区讨论");
    let allow_youtube = combined.contains("youtube")
        || combined.contains("youtu.be")
        || combined.contains("youtuber")
        || combined.contains("conference talk")
        || combined.contains("video demo");
    let allow_tiktok = combined.contains("tiktok")
        || combined.contains("vm.tiktok.com")
        || combined.contains("vt.tiktok.com");
    let allow_instagram = combined.contains("instagram")
        || combined.contains("instagr.am")
        || combined.contains("reels");
    let allow_linkedin = combined.contains("linkedin") || combined.contains("领英");

    selected.retain(|id| match id.as_str() {
        "monid:tinyfish_fetch" | "composio:firecrawl" => false,
        "monid:x" => allow_x,
        "monid:reddit" => allow_reddit,
        "monid:youtube" => allow_youtube,
        "monid:tiktok" => allow_tiktok,
        "monid:instagram" => allow_instagram,
        "monid:linkedin" => allow_linkedin,
        _ => true,
    });
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceSelection {
    pub backend: String,
    pub selected_sources: Vec<String>,
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RerankOutcome {
    pub backend: String,
    pub screening: String,
    pub selected_ids: Vec<String>,
    pub dropped_injection_ids: Vec<String>,
    pub scores: HashMap<String, f64>,
    pub answerable: Option<f64>,
    #[serde(default)]
    pub actual_model: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimVerification {
    pub backend: String,
    pub claim: String,
    pub supported: bool,
    pub confidence: f64,
    pub contradicted: bool,
    pub rationale: String,
}

#[derive(Debug, Clone)]
pub struct HopDecisionState {
    pub question: String,
    pub context: Option<String>,
    pub steering: Option<String>,
    pub hop: usize,
    pub max_hops: usize,
    pub primary_items: Vec<EvidenceItem>,
    pub scout_items: Vec<EvidenceItem>,
    pub independent_primary_families: usize,
    pub open_gaps: Vec<EvidenceGap>,
    pub counter_evidence_checked: bool,
    pub tried_queries: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NextHopDecision {
    pub backend: String,
    pub should_continue: bool,
    pub sufficient: bool,
    pub sufficiency: Option<f64>,
    pub answerable: Option<f64>,
    pub next_queries: Vec<String>,
    pub next_sources: Vec<String>,
    pub open_gaps: Vec<EvidenceGap>,
    pub checkpoint: Option<HostCheckpoint>,
    pub rationale: String,
    #[serde(default)]
    pub actual_model: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimsAndLeads {
    pub backend: String,
    pub claims: Vec<String>,
    pub leads: Vec<String>,
    pub gaps: Vec<EvidenceGap>,
}

#[async_trait]
pub trait DecisionJudge: Send + Sync {
    fn name(&self) -> &'static str;

    async fn select_sources(
        &self,
        question: &str,
        context: Option<&str>,
        available: &[SourceDescriptor],
    ) -> Result<SourceSelection>;

    async fn rerank_and_screen(
        &self,
        question: &str,
        candidates: &[EvidenceItem],
        top_k: usize,
    ) -> Result<RerankOutcome>;

    async fn verify_claim_against_excerpt(
        &self,
        claim: &str,
        excerpt: &str,
    ) -> Result<ClaimVerification>;

    async fn decide_next_hop(&self, state: &HopDecisionState) -> Result<NextHopDecision>;
}

#[async_trait]
pub trait QueryPlanner: Send + Sync {
    fn name(&self) -> &'static str;

    async fn plan_dialect_queries(
        &self,
        question: &str,
        context: Option<&str>,
        sources: &[SourceDescriptor],
    ) -> Result<BTreeMap<String, Vec<String>>>;

    async fn extract_claims_and_leads(
        &self,
        question: &str,
        items: &[EvidenceItem],
    ) -> Result<ClaimsAndLeads>;

    async fn propose_counter_queries(
        &self,
        question: &str,
        open_gaps: &[EvidenceGap],
        tried_queries: &[String],
    ) -> Result<Vec<String>>;
}

/// Phase-affinity multi-backend decision & query planning router with automatic failover.
#[derive(Debug)]
pub(crate) struct DirectDenied(pub u16);

impl std::fmt::Display for DirectDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0 == 429 { "direct_rate_limited" } else { "direct_access_denied" })
    }
}
impl std::error::Error for DirectDenied {}

pub(crate) fn fallback_allowed<T>(outcome: Result<T>) -> Result<Option<T>> {
    match outcome {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.is::<DirectDenied>() => Err(e),
        Err(_) => Ok(None),
    }
}

#[derive(Clone)]
pub struct DecisionRouter {
    pub mode: JudgeMode,
    pub local: Arc<local_judge::LocalOpenAiJudge>,
    pub planner: Arc<local_judge::LocalOpenAiJudge>,
    planner_failed: Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    pub jev: Arc<jev_judge::JevJudge>,
    pub google: Arc<google_decision::GoogleDecision1Judge>,
    pub heuristic: Arc<heuristic_judge::HeuristicJudge>,
}

impl DecisionRouter {
    pub fn new(mode: JudgeMode, secrets: SecretStore) -> Self {
        Self::build(mode, secrets, false)
    }

    pub(crate) fn for_engine(mode: JudgeMode, secrets: SecretStore) -> Self {
        Self::build(mode, secrets, true)
    }

    fn build(mode: JudgeMode, secrets: SecretStore, managed: bool) -> Self {
        let local = Arc::new(local_judge::LocalOpenAiJudge::managed_from_env(secrets.clone(), managed));
        let planner = Arc::new(local_judge::LocalOpenAiJudge::managed_planner_from_env(secrets.clone(), managed));
        let jev = Arc::new(jev_judge::JevJudge::new());
        let google = Arc::new(google_decision::GoogleDecision1Judge::new(secrets));
        let heuristic = Arc::new(heuristic_judge::HeuristicJudge::new());
        Self {
            mode,
            local,
            planner,
            planner_failed: Default::default(),
            jev,
            google,
            heuristic,
        }
    }

    fn ordered_judges_for_stage(&self, stage: &str) -> Vec<Arc<dyn DecisionJudge>> {
        match self.mode {
            JudgeMode::Local => vec![
                self.local.clone(),
                self.jev.clone(),
                self.google.clone(),
                self.heuristic.clone(),
            ],
            JudgeMode::Jev => vec![
                self.jev.clone(),
                self.local.clone(),
                self.google.clone(),
                self.heuristic.clone(),
            ],
            JudgeMode::GoogleDecision1 => vec![
                self.google.clone(),
                self.jev.clone(),
                self.local.clone(),
                self.heuristic.clone(),
            ],
            JudgeMode::Heuristic => vec![self.heuristic.clone()],
            JudgeMode::Auto => match stage {
                "select_sources" => vec![
                    self.local.clone(),
                    self.google.clone(),
                    self.jev.clone(),
                    self.heuristic.clone(),
                ],
                "rerank_and_screen" => vec![
                    self.jev.clone(),
                    self.google.clone(),
                    self.local.clone(),
                    self.heuristic.clone(),
                ],
                "verify_claim" => vec![
                    self.google.clone(),
                    self.local.clone(),
                    self.jev.clone(),
                    self.heuristic.clone(),
                ],
                "decide_next_hop" => vec![
                    self.jev.clone(),
                    self.local.clone(),
                    self.google.clone(),
                    self.heuristic.clone(),
                ],
                _ => vec![
                    self.local.clone(),
                    self.jev.clone(),
                    self.google.clone(),
                    self.heuristic.clone(),
                ],
            },
        }
    }

    pub async fn select_sources(
        &self,
        question: &str,
        context: Option<&str>,
        available: &[SourceDescriptor],
    ) -> SourceSelection {
        self.checked_select_sources(question, context, available).await.expect("public router cannot contain scoped judges")
    }

    pub async fn rerank_and_screen(
        &self,
        question: &str,
        candidates: &[EvidenceItem],
        top_k: usize,
    ) -> RerankOutcome {
        self.checked_rerank_and_screen(question, candidates, top_k).await.expect("public router cannot contain scoped judges")
    }

    pub async fn verify_claim_against_excerpt(
        &self,
        claim: &str,
        excerpt: &str,
    ) -> ClaimVerification {
        self.checked_verify_claim_against_excerpt(claim, excerpt).await.expect("public router cannot contain scoped judges")
    }

    pub async fn decide_next_hop(&self, state: &HopDecisionState) -> NextHopDecision {
        self.checked_decide_next_hop(state).await.expect("public router cannot contain scoped judges")
    }

    pub async fn plan_dialect_queries(
        &self,
        question: &str,
        context: Option<&str>,
        sources: &[SourceDescriptor],
    ) -> (String, BTreeMap<String, Vec<String>>) {
        self.checked_plan_dialect_queries(question, context, sources).await.expect("public router cannot contain scoped judges")
    }

    pub async fn extract_claims_and_leads(
        &self,
        question: &str,
        items: &[EvidenceItem],
    ) -> ClaimsAndLeads {
        self.checked_extract_claims_and_leads(question, items).await.expect("public router cannot contain scoped judges")
    }

    pub async fn propose_counter_queries(
        &self,
        question: &str,
        open_gaps: &[EvidenceGap],
        tried_queries: &[String],
    ) -> Vec<String> {
        self.checked_propose_counter_queries(question, open_gaps, tried_queries).await.expect("public router cannot contain scoped judges")
    }

    pub(crate) async fn checked_select_sources(
        &self,
        question: &str,
        context: Option<&str>,
        available: &[SourceDescriptor],
    ) -> Result<SourceSelection> {
        // 0ms fast-path if heuristic detects explicit exact identifier (DOI / arXiv / GitHub URL / Obsidian path)
        if self.mode == JudgeMode::Auto {
            if let Some(exact) = self.heuristic.detect_exact_identifier_selection(question, available) {
                return Ok(exact);
            }
        }
        for judge in self.ordered_judges_for_stage("select_sources") {
            if let Some(mut sel) = fallback_allowed(judge.select_sources(question, context, available).await)? {
                filter_unrequested_monid_fanout(question, context, &mut sel.selected_sources);
                if !sel.selected_sources.is_empty() {
                    enforce_exa_primary_priority(&mut sel.selected_sources, available);
                    return Ok(sel);
                }
            }
        }
        let mut sel = self
            .heuristic
            .select_sources(question, context, available)
            .await
            .unwrap();
        filter_unrequested_monid_fanout(question, context, &mut sel.selected_sources);
        enforce_exa_primary_priority(&mut sel.selected_sources, available);
        Ok(sel)
    }

    pub(crate) async fn checked_rerank_and_screen(
        &self,
        question: &str,
        candidates: &[EvidenceItem],
        top_k: usize,
    ) -> Result<RerankOutcome> {
        if candidates.is_empty() {
            return Ok(RerankOutcome {
                backend: "none".to_string(),
                screening: "none".to_string(),
                selected_ids: Vec::new(),
                dropped_injection_ids: Vec::new(),
                scores: HashMap::new(),
                answerable: None,
                actual_model: "unknown".to_string(),
            });
        }
        for judge in self.ordered_judges_for_stage("rerank_and_screen") {
            if let Some(out) = fallback_allowed(judge.rerank_and_screen(question, candidates, top_k).await)? {
                return Ok(out);
            }
        }
        self.heuristic
            .rerank_and_screen(question, candidates, top_k)
            .await
    }

    pub(crate) async fn checked_verify_claim_against_excerpt(
        &self,
        claim: &str,
        excerpt: &str,
    ) -> Result<ClaimVerification> {
        for judge in self.ordered_judges_for_stage("verify_claim") {
            if let Some(v) = fallback_allowed(judge.verify_claim_against_excerpt(claim, excerpt).await)? {
                return Ok(v);
            }
        }
        self.heuristic
            .verify_claim_against_excerpt(claim, excerpt)
            .await
    }

    pub(crate) async fn checked_decide_next_hop(&self, state: &HopDecisionState) -> Result<NextHopDecision> {
        for judge in self.ordered_judges_for_stage("decide_next_hop") {
            if let Some(dec) = fallback_allowed(judge.decide_next_hop(state).await)? {
                return Ok(dec);
            }
        }
        self.heuristic.decide_next_hop(state).await
    }

    async fn try_planner<T>(&self, call: impl Future<Output = Result<T>>) -> Result<Option<T>> {
        use std::time::{Duration, Instant};
        if self.mode == JudgeMode::Heuristic || self.planner_failed.lock().ok().is_none_or(|last| last.is_some_and(|t| t.elapsed() < Duration::from_secs(30))) {
            return Ok(None);
        }
        match tokio::time::timeout(Duration::from_secs(3), call).await {
            Ok(Ok(value)) => Ok(Some(value)),
            Ok(Err(e)) if e.is::<DirectDenied>() => Err(e),
            _ => {
                if let Ok(mut failed) = self.planner_failed.lock() { *failed = Some(Instant::now()); }
                Ok(None)
            }
        }
    }

    pub(crate) async fn checked_plan_dialect_queries(
        &self,
        question: &str,
        context: Option<&str>,
        sources: &[SourceDescriptor],
    ) -> Result<(String, BTreeMap<String, Vec<String>>)> {
        if sources.is_empty() { return Ok(("heuristic".into(), BTreeMap::new())); }
        if let Some(map) = self.try_planner(self.planner.plan_dialect_queries(question, context, sources)).await? {
            return Ok((QueryPlanner::name(self.planner.as_ref()).to_string(), map));
        }
        let map = self
            .heuristic
            .plan_dialect_queries(question, context, sources)
            .await
            .unwrap_or_default();
        Ok((QueryPlanner::name(self.heuristic.as_ref()).to_string(), map))
    }

    pub(crate) async fn checked_extract_claims_and_leads(
        &self,
        question: &str,
        items: &[EvidenceItem],
    ) -> Result<ClaimsAndLeads> {
        if let Some(cl) = self.try_planner(self.planner.extract_claims_and_leads(question, items)).await? {
            return Ok(cl);
        }
        self.heuristic
            .extract_claims_and_leads(question, items)
            .await
    }

    pub(crate) async fn checked_propose_counter_queries(
        &self,
        question: &str,
        open_gaps: &[EvidenceGap],
        tried_queries: &[String],
    ) -> Result<Vec<String>> {
        if let Some(qs) = self.try_planner(self.planner.propose_counter_queries(question, open_gaps, tried_queries)).await? {
            if !qs.is_empty() { return Ok(qs); }
        }
        Ok(self.heuristic
            .propose_counter_queries(question, open_gaps, tried_queries)
            .await
            .unwrap_or_default())
    }
}
