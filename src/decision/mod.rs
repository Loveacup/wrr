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
pub struct DecisionRouter {
    pub mode: JudgeMode,
    pub local: Arc<local_judge::LocalOpenAiJudge>,
    pub planner: Arc<local_judge::LocalOpenAiJudge>,
    pub jev: Arc<jev_judge::JevJudge>,
    pub google: Arc<google_decision::GoogleDecision1Judge>,
    pub heuristic: Arc<heuristic_judge::HeuristicJudge>,
}

impl DecisionRouter {
    pub fn new(mode: JudgeMode, secrets: SecretStore) -> Self {
        let local = Arc::new(local_judge::LocalOpenAiJudge::from_env(secrets.clone()));
        let planner = Arc::new(local_judge::LocalOpenAiJudge::planner_from_env(secrets.clone()));
        let jev = Arc::new(jev_judge::JevJudge::new());
        let google = Arc::new(google_decision::GoogleDecision1Judge::new(secrets));
        let heuristic = Arc::new(heuristic_judge::HeuristicJudge::new());
        Self {
            mode,
            local,
            planner,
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
        // 0ms fast-path if heuristic detects explicit exact identifier (DOI / arXiv / GitHub URL / Obsidian path)
        if self.mode == JudgeMode::Auto {
            if let Some(exact) = self.heuristic.detect_exact_identifier_selection(question, available) {
                return exact;
            }
        }
        for judge in self.ordered_judges_for_stage("select_sources") {
            if let Ok(sel) = judge.select_sources(question, context, available).await {
                if !sel.selected_sources.is_empty() {
                    return sel;
                }
            }
        }
        self.heuristic
            .select_sources(question, context, available)
            .await
            .unwrap()
    }

    pub async fn rerank_and_screen(
        &self,
        question: &str,
        candidates: &[EvidenceItem],
        top_k: usize,
    ) -> RerankOutcome {
        if candidates.is_empty() {
            return RerankOutcome {
                backend: "none".to_string(),
                screening: "none".to_string(),
                selected_ids: Vec::new(),
                dropped_injection_ids: Vec::new(),
                scores: HashMap::new(),
                answerable: None,
            };
        }
        for judge in self.ordered_judges_for_stage("rerank_and_screen") {
            if let Ok(out) = judge.rerank_and_screen(question, candidates, top_k).await {
                return out;
            }
        }
        self.heuristic
            .rerank_and_screen(question, candidates, top_k)
            .await
            .unwrap()
    }

    pub async fn verify_claim_against_excerpt(
        &self,
        claim: &str,
        excerpt: &str,
    ) -> ClaimVerification {
        for judge in self.ordered_judges_for_stage("verify_claim") {
            if let Ok(v) = judge.verify_claim_against_excerpt(claim, excerpt).await {
                return v;
            }
        }
        self.heuristic
            .verify_claim_against_excerpt(claim, excerpt)
            .await
            .unwrap()
    }

    pub async fn decide_next_hop(&self, state: &HopDecisionState) -> NextHopDecision {
        for judge in self.ordered_judges_for_stage("decide_next_hop") {
            if let Ok(dec) = judge.decide_next_hop(state).await {
                return dec;
            }
        }
        self.heuristic.decide_next_hop(state).await.unwrap()
    }

    pub async fn plan_dialect_queries(
        &self,
        question: &str,
        context: Option<&str>,
        sources: &[SourceDescriptor],
    ) -> (String, BTreeMap<String, Vec<String>>) {
        if self.mode != JudgeMode::Heuristic {
            if let Ok(map) = self
                .planner
                .plan_dialect_queries(question, context, sources)
                .await
            {
                if !map.is_empty() {
                    return (QueryPlanner::name(self.planner.as_ref()).to_string(), map);
                }
            }
        }
        let map = self
            .heuristic
            .plan_dialect_queries(question, context, sources)
            .await
            .unwrap_or_default();
        (QueryPlanner::name(self.heuristic.as_ref()).to_string(), map)
    }

    pub async fn extract_claims_and_leads(
        &self,
        question: &str,
        items: &[EvidenceItem],
    ) -> ClaimsAndLeads {
        if self.mode != JudgeMode::Heuristic {
            if let Ok(cl) = self.planner.extract_claims_and_leads(question, items).await {
                return cl;
            }
        }
        self.heuristic
            .extract_claims_and_leads(question, items)
            .await
            .unwrap()
    }

    pub async fn propose_counter_queries(
        &self,
        question: &str,
        open_gaps: &[EvidenceGap],
        tried_queries: &[String],
    ) -> Vec<String> {
        if self.mode != JudgeMode::Heuristic {
            if let Ok(qs) = self
                .planner
                .propose_counter_queries(question, open_gaps, tried_queries)
                .await
            {
                if !qs.is_empty() {
                    return qs;
                }
            }
        }
        self.heuristic
            .propose_counter_queries(question, open_gaps, tried_queries)
            .await
            .unwrap_or_default()
    }
}
