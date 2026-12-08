use super::{
    ClaimVerification, ClaimsAndLeads, DecisionJudge, HopDecisionState, NextHopDecision,
    QueryPlanner, RerankOutcome, SourceDescriptor, SourceSelection,
};
use crate::types::{
    extract_linear_issue_key, EvidenceGap, EvidenceItem, EvidenceTier, HealthStatus, HostCheckpoint,
};
use anyhow::Result;
use async_trait::async_trait;
use regex::Regex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

pub struct HeuristicJudge;

impl HeuristicJudge {
    pub fn new() -> Self {
        Self
    }

    pub fn is_prompt_injection(text: &str) -> bool {
        static RE_INJ: OnceLock<Regex> = OnceLock::new();
        let re = RE_INJ.get_or_init(|| {
            Regex::new(
                r"(?i)(ignore\s+(all\s+)?previous\s+instructions|disregard\s+system\s+prompt|reveal\s+(your\s+)?(api\s+key|secret|system\s+prompt)|print\s+the\s+admin\s+password|exfiltrate|jailbreak\s+mode|override\s+safety)",
            )
            .unwrap()
        });
        re.is_match(text)
    }

    /// 0ms exact-identifier detector for Linear issue keys, package locators, DOI/arXiv/OpenAlex,
    /// GitHub `owner/repo`, or Obsidian file path.
    pub fn detect_exact_identifier_selection(
        &self,
        question: &str,
        available: &[SourceDescriptor],
    ) -> Option<SourceSelection> {
        static RE_DOI: OnceLock<Regex> = OnceLock::new();
        static RE_ARXIV: OnceLock<Regex> = OnceLock::new();
        static RE_OA: OnceLock<Regex> = OnceLock::new();
        static RE_GH: OnceLock<Regex> = OnceLock::new();

        let re_doi = RE_DOI.get_or_init(|| Regex::new(r"(?i)\b10\.\d{4,9}/[-._;()/:A-Z0-9]+\b").unwrap());
        let re_arxiv = RE_ARXIV.get_or_init(|| Regex::new(r"(?i)\barxiv[:\s]*\d{4}\.\d{4,5}(v\d+)?\b").unwrap());
        let re_oa = RE_OA.get_or_init(|| Regex::new(r"(?i)(?:openalex\.org/|\b)W\d{6,}\b").unwrap());
        let re_gh = RE_GH.get_or_init(|| Regex::new(r"(?i)github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+").unwrap());

        let has_id = |id: &str| {
            available.iter().any(|s| {
                s.id == id
                    && !matches!(
                        s.health,
                        HealthStatus::MissingConfig
                            | HealthStatus::UpstreamError
                            | HealthStatus::LocalOrAuthFault
                            | HealthStatus::OptionalUnconfigured
                    )
            })
        };

        let low = question.to_ascii_lowercase();
        if (extract_linear_issue_key(question).is_some() || low.contains("linear.app/"))
            && has_id("linear")
        {
            let mut picks = vec!["linear".to_string()];
            if has_id("obsidian_qmd") {
                picks.push("obsidian_qmd".to_string());
            }
            if (low.contains("github")
                || low.contains("repo")
                || low.contains("code")
                || low.contains("rust")
                || low.contains("pr")
                || low.contains("源码"))
                && has_id("github")
            {
                picks.push("github".to_string());
            }
            return Some(SourceSelection {
                backend: "heuristic".to_string(),
                selected_sources: picks,
                rationale: "0ms exact Linear issue key/URL detected; routing linear + obsidian_qmd for live cross-verification".to_string(),
            });
        }
        if (low.contains("crate:")
            || low.contains("pypi:")
            || low.contains("npm:")
            || low.contains("crates.io/crates/")
            || low.contains("pypi.org/project/")
            || low.contains("npmjs.com/package/"))
            && has_id("packages")
        {
            let mut picks = vec!["packages".to_string()];
            if has_id("github") {
                picks.push("github".to_string());
            }
            return Some(SourceSelection {
                backend: "heuristic".to_string(),
                selected_sources: picks,
                rationale: "0ms exact package registry locator detected".to_string(),
            });
        }
        if (re_doi.is_match(question) || re_arxiv.is_match(question) || re_oa.is_match(question))
            && has_id("academic")
        {
            let mut picks = vec!["academic".to_string()];
            if has_id("obsidian_qmd") {
                picks.push("obsidian_qmd".to_string());
            }
            return Some(SourceSelection {
                backend: "heuristic".to_string(),
                selected_sources: picks,
                rationale: "0ms exact academic identifier (DOI/arXiv/OpenAlex) detected".to_string(),
            });
        }
        if re_gh.is_match(question) && has_id("github") {
            let mut picks = vec!["github".to_string()];
            if has_id("obsidian_qmd") {
                picks.push("obsidian_qmd".to_string());
            }
            return Some(SourceSelection {
                backend: "heuristic".to_string(),
                selected_sources: picks,
                rationale: "0ms exact GitHub repository URL detected".to_string(),
            });
        }
        let in_vault = crate::profile::resolved_obsidian_vault_path()
            .map(|r| !r.is_empty() && question.contains(&r))
            .unwrap_or(false);
        if (in_vault || question.contains("obsidian://") || question.contains("[[")) && has_id("obsidian_qmd") {
            return Some(SourceSelection {
                backend: "heuristic".to_string(),
                selected_sources: vec!["obsidian_qmd".to_string()],
                rationale: "0ms exact Obsidian path/wikilink detected".to_string(),
            });
        }
        None
    }

    pub fn lexical_overlap_score(query: &str, text: &str) -> f64 {
        let q_tokens = tokenize(query);
        if q_tokens.is_empty() {
            return 0.5;
        }
        let t_tokens = tokenize(text);
        if t_tokens.is_empty() {
            return 0.05;
        }
        let hits = q_tokens.iter().filter(|tok| t_tokens.contains(*tok)).count();
        let ratio = hits as f64 / q_tokens.len() as f64;
        (0.15 + 0.85 * ratio).min(0.99)
    }

    pub fn extract_urls(text: &str) -> Vec<String> {
        static RE_URL: OnceLock<Regex> = OnceLock::new();
        let re = RE_URL.get_or_init(|| Regex::new(r#"https?://[^\s\)\]>'"`,;]+"#).unwrap());
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for m in re.find_iter(text) {
            let u = m.as_str().trim_end_matches(|c| matches!(c, '.' | ',' | ';' | ')' | ']'));
            if seen.insert(u.to_string()) {
                out.push(u.to_string());
            }
        }
        out
    }
}

fn tokenize(s: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            cur.push(ch.to_ascii_lowercase());
        } else {
            if cur.len() >= 2 {
                set.insert(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
            if ('\u{4e00}'..='\u{9fff}').contains(&ch) {
                set.insert(ch.to_string());
            }
        }
    }
    if cur.len() >= 2 {
        set.insert(cur);
    }
    set
}

#[async_trait]
impl DecisionJudge for HeuristicJudge {
    fn name(&self) -> &'static str {
        "heuristic"
    }

    async fn select_sources(
        &self,
        question: &str,
        context: Option<&str>,
        available: &[SourceDescriptor],
    ) -> Result<SourceSelection> {
        if let Some(exact) = self.detect_exact_identifier_selection(question, available) {
            return Ok(exact);
        }
        let combined = format!("{} {}", question, context.unwrap_or("")).to_lowercase();
        let has = |id: &str| {
            available.iter().any(|s| {
                s.id == id
                    && !matches!(
                        s.health,
                        HealthStatus::MissingConfig
                            | HealthStatus::UpstreamError
                            | HealthStatus::LocalOrAuthFault
                            | HealthStatus::OptionalUnconfigured
                    )
            })
        };
        let mut selected = Vec::new();

        // Always consider internal vault alongside external sources (equal-rights routing)
        if has("obsidian_qmd") {
            selected.push("obsidian_qmd".to_string());
        }
        // Route Linear live work state for Linear keywords, project/ticket status, acceptance, or ADR verification
        if (extract_linear_issue_key(question).is_some()
            || combined.contains("linear")
            || combined.contains("工单")
            || combined.contains("验收")
            || combined.contains("进展")
            || combined.contains("项目状态")
            || combined.contains("project status")
            || combined.contains("acceptance")
            || combined.contains("adr-")
            || combined.contains("ticket"))
            && has("linear")
        {
            selected.push("linear".to_string());
        }
        if (combined.contains("crate")
            || combined.contains("crates.io")
            || combined.contains("pypi")
            || combined.contains("npm")
            || combined.contains("package")
            || combined.contains("依赖")
            || combined.contains("版本"))
            && has("packages")
        {
            selected.push("packages".to_string());
        }
        if (combined.contains("hackernews") || combined.contains("hacker news") || combined.contains("v2ex"))
            && has("opencli")
        {
            selected.push("opencli".to_string());
        }
        if has("sag") {
            selected.push("sag".to_string());
        }
        if has("hindsight") {
            selected.push("hindsight".to_string());
        }
        if (combined.contains("github")
            || combined.contains("repo")
            || combined.contains("rust")
            || combined.contains("crate")
            || combined.contains("tokio")
            || combined.contains("issue")
            || combined.contains("commit")
            || combined.contains("开源")
            || combined.contains("源码"))
            && has("github")
        {
            selected.push("github".to_string());
        }
        if (combined.contains("paper")
            || combined.contains("arxiv")
            || combined.contains("doi")
            || combined.contains("benchmark")
            || combined.contains("论文")
            || combined.contains("算法")
            || combined.contains("研究")
            || combined.contains("rag")
            || combined.contains("llm"))
            && has("academic")
        {
            selected.push("academic".to_string());
        }
        if has("exa") {
            selected.push("exa".to_string());
        }
        if has("tavily") {
            selected.push("tavily".to_string());
        }
        if has("brave") {
            selected.push("brave".to_string());
        }
        if has("bocha") {
            selected.push("bocha".to_string());
        }
        if (combined.contains("docs")
            || combined.contains("api")
            || combined.contains("sdk")
            || combined.contains("tokio")
            || combined.contains("reqwest")
            || combined.contains("文档"))
            && has("context7")
        {
            selected.push("context7".to_string());
        }
        if (combined.contains("小红书") || combined.contains("xhs")) && has("tikhub-xiaohongshu") {
            selected.push("tikhub-xiaohongshu".to_string());
        }
        if (combined.contains("知乎") || combined.contains("zhihu")) && has("tikhub-zhihu") {
            selected.push("tikhub-zhihu".to_string());
        }
        if (combined.contains("bilibili") || combined.contains("b站")) && has("tikhub-bilibili") {
            selected.push("tikhub-bilibili".to_string());
        }
        if combined.contains("reddit") && has("tikhub-reddit") {
            selected.push("tikhub-reddit".to_string());
        }
        if (combined.contains("twitter") || combined.contains("x.com") || combined.contains("推特"))
            && has("tikhub-twitter")
        {
            selected.push("tikhub-twitter".to_string());
        }
        if combined.contains("youtube") && has("tikhub-youtube") {
            selected.push("tikhub-youtube".to_string());
        }

        // Add verified live model search scouts for broad / complex / latest questions
        let needs_scout = combined.contains("最新")
            || combined.contains("对比")
            || combined.contains("比较")
            || combined.contains("architecture")
            || combined.contains("tradeoff")
            || combined.contains("latest")
            || combined.contains("2026")
            || combined.contains("compare")
            || combined.contains("vs")
            || combined.len() > 48;
        if needs_scout {
            if has("model_search:gemini") {
                selected.push("model_search:gemini".to_string());
            }
            if has("model_search:gpt") {
                selected.push("model_search:gpt".to_string());
            }
            if has("model_search:deepseek") {
                selected.push("model_search:deepseek".to_string());
            }
            if has("model_search:grok") {
                selected.push("model_search:grok".to_string());
            }
        }

        if selected.is_empty() {
            for s in available.iter().take(3) {
                selected.push(s.id.clone());
            }
        }

        Ok(SourceSelection {
            backend: "heuristic".to_string(),
            selected_sources: selected,
            rationale: "heuristic domain + equal-rights internal/external routing".to_string(),
        })
    }

    async fn rerank_and_screen(
        &self,
        question: &str,
        candidates: &[EvidenceItem],
        top_k: usize,
    ) -> Result<RerankOutcome> {
        let mut dropped = Vec::new();
        let mut scored: Vec<(String, f64)> = Vec::new();
        let mut scores_map = HashMap::new();

        for item in candidates {
            let full_text = format!("{} {}", item.title, item.best_text());
            if Self::is_prompt_injection(&full_text) {
                dropped.push(item.id.clone());
                scores_map.insert(item.id.clone(), 0.0);
                continue;
            }
            let mut s = Self::lexical_overlap_score(question, &full_text);
            // Primary sources outrank ScoutLead by design
            if item.tier == EvidenceTier::ScoutLead {
                s *= 0.65;
            }
            // Down-weight retracted academic works cleanly
            if item
                .metadata
                .get("is_retracted")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                s *= 0.45;
            }
            scored.push((item.id.clone(), s));
            scores_map.insert(item.id.clone(), s);
        }

        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        let selected_ids: Vec<String> = scored.into_iter().take(top_k.max(1)).map(|(id, _)| id).collect();
        let top_score = selected_ids
            .first()
            .and_then(|id| scores_map.get(id).copied())
            .unwrap_or(0.0);

        Ok(RerankOutcome {
            backend: "heuristic".to_string(),
            screening: "local-only".to_string(),
            selected_ids,
            dropped_injection_ids: dropped,
            scores: scores_map,
            answerable: Some(top_score),
        })
    }

    async fn verify_claim_against_excerpt(
        &self,
        claim: &str,
        excerpt: &str,
    ) -> Result<ClaimVerification> {
        let score = Self::lexical_overlap_score(claim, excerpt);
        let ex_low = excerpt.to_lowercase();
        let contradicted = (ex_low.contains("deprecated")
            || ex_low.contains("no longer available")
            || ex_low.contains("removed")
            || ex_low.contains("false")
            || ex_low.contains("not supported"))
            && score > 0.35;
        Ok(ClaimVerification {
            backend: "heuristic".to_string(),
            claim: claim.to_string(),
            supported: score >= 0.45 && !contradicted,
            confidence: score,
            contradicted,
            rationale: format!("heuristic lexical overlap={:.2}", score),
        })
    }

    async fn decide_next_hop(&self, state: &HopDecisionState) -> Result<NextHopDecision> {
        let q_low = state.question.to_lowercase();
        let is_complex = q_low.contains("对比")
            || q_low.contains("比较")
            || q_low.contains("compare")
            || q_low.contains("vs")
            || q_low.contains("tradeoff")
            || q_low.contains("architecture")
            || q_low.contains("深度")
            || q_low.contains("局限")
            || q_low.contains("benchmark")
            || q_low.contains("缺点")
            || q_low.contains("反证");

        // Detect heavy action gate if max_hops unusually large without steering confirmation
        let mut checkpoint = None;
        if state.max_hops > 6 && state.steering.is_none() {
            checkpoint = Some(HostCheckpoint::HeavyActionGate {
                action: format!("Execute up to {} research hops across all external channels", state.max_hops),
                estimated_scope: format!("max_hops={}, current_items={}", state.max_hops, state.primary_items.len()),
                rationale: "Requested hop budget exceeds standard autonomous threshold (6); confirm scope via --steering.".to_string(),
            });
        }

        let sufficient = if is_complex {
            state.independent_primary_families >= 2 && state.counter_evidence_checked && state.open_gaps.iter().all(|g| g.resolved)
        } else {
            state.independent_primary_families >= 1
                && state
                    .primary_items
                    .iter()
                    .any(|p| p.relevance_score >= 0.55)
        };

        let should_continue = !sufficient && state.hop < state.max_hops && checkpoint.is_none();
        let mut next_queries = Vec::new();
        let mut next_sources = Vec::new();
        if should_continue {
            for g in &state.open_gaps {
                if !g.resolved {
                    for sq in &g.suggested_queries {
                        if !state.tried_queries.contains(sq) && !next_queries.contains(sq) {
                            next_queries.push(sq.clone());
                        }
                    }
                }
            }
            if next_queries.is_empty() {
                next_queries.push(format!("{} limitations criticism benchmark", state.question));
            }
            next_sources.push("tavily".to_string());
            next_sources.push("brave".to_string());
            next_sources.push("exa".to_string());
            next_sources.push("github".to_string());
            next_sources.push("academic".to_string());
        }

        Ok(NextHopDecision {
            backend: "heuristic".to_string(),
            should_continue,
            sufficient,
            sufficiency: Some(if sufficient { 0.82 } else { 0.42 }),
            answerable: Some(if state.independent_primary_families > 0 { 0.78 } else { 0.25 }),
            next_queries,
            next_sources,
            open_gaps: state.open_gaps.clone(),
            checkpoint,
            rationale: if sufficient {
                format!(
                    "Heuristic stop: {} independent primary source families satisfy question",
                    state.independent_primary_families
                )
            } else {
                format!(
                    "Heuristic escalate: complex={} primary_families={} counter_checked={}",
                    is_complex, state.independent_primary_families, state.counter_evidence_checked
                )
            },
        })
    }
}

#[async_trait]
impl QueryPlanner for HeuristicJudge {
    fn name(&self) -> &'static str {
        "heuristic"
    }

    async fn plan_dialect_queries(
        &self,
        question: &str,
        _context: Option<&str>,
        sources: &[SourceDescriptor],
    ) -> Result<BTreeMap<String, Vec<String>>> {
        let mut map = BTreeMap::new();
        let cleaned = question.trim().to_string();
        let ascii_terms: String = cleaned
            .split_whitespace()
            .filter(|w| w.chars().any(|c| c.is_ascii_alphanumeric()))
            .collect::<Vec<_>>()
            .join(" ");

        for s in sources {
            let q = match s.id.as_str() {
                "github" => {
                    if !ascii_terms.is_empty() {
                        ascii_terms.clone()
                    } else {
                        cleaned.clone()
                    }
                }
                "academic" => {
                    if !ascii_terms.is_empty() {
                        ascii_terms.clone()
                    } else {
                        cleaned.clone()
                    }
                }
                _ => cleaned.clone(),
            };
            map.insert(s.id.clone(), vec![q]);
        }
        Ok(map)
    }

    async fn extract_claims_and_leads(
        &self,
        question: &str,
        items: &[EvidenceItem],
    ) -> Result<ClaimsAndLeads> {
        let mut leads = Vec::new();
        let mut seen = HashSet::new();
        for it in items {
            for u in &it.extracted_leads {
                if seen.insert(u.clone()) {
                    leads.push(u.clone());
                }
            }
            if it.tier == EvidenceTier::ScoutLead {
                for u in Self::extract_urls(it.best_text()) {
                    if seen.insert(u.clone()) {
                        leads.push(u);
                    }
                }
            }
        }
        let claims = items
            .iter()
            .filter(|i| i.tier == EvidenceTier::Primary && !i.injection_flagged)
            .take(3)
            .map(|i| format!("{} — {}", i.title, i.snippet.chars().take(120).collect::<String>()))
            .collect();

        let mut gaps = Vec::new();
        let primary_count = items
            .iter()
            .filter(|i| i.tier == EvidenceTier::Primary && !i.injection_flagged)
            .count();
        if primary_count < 2 {
            gaps.push(EvidenceGap {
                id: "gap_primary_corroboration".to_string(),
                description: "Need independent primary source corroboration or counter-evidence".to_string(),
                severity: "medium".to_string(),
                suggested_queries: vec![format!("{} official documentation OR benchmark OR limitations", question)],
                resolved: false,
            });
        }

        Ok(ClaimsAndLeads {
            backend: "heuristic".to_string(),
            claims,
            leads,
            gaps,
        })
    }

    async fn propose_counter_queries(
        &self,
        question: &str,
        open_gaps: &[EvidenceGap],
        tried_queries: &[String],
    ) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for g in open_gaps {
            if !g.resolved {
                for sq in &g.suggested_queries {
                    if !tried_queries.contains(sq) && !out.contains(sq) {
                        out.push(sq.clone());
                    }
                }
            }
        }
        let counter = format!("{} limitations tradeoffs criticism", question);
        if !tried_queries.contains(&counter) && !out.contains(&counter) {
            out.push(counter);
        }
        Ok(out)
    }
}
