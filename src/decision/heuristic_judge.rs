use super::{
    enforce_exa_primary_priority, is_source_healthy, ClaimVerification, ClaimsAndLeads,
    DecisionJudge, HopDecisionState, NextHopDecision, QueryPlanner, RerankOutcome,
    SourceDescriptor, SourceSelection,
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
                            | HealthStatus::Disabled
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
        let has = |id: &str| available.iter().any(|s| s.id == id && is_source_healthy(s));
        let mut selected = Vec::new();
        let push_unique = |list: &mut Vec<String>, id: &str| {
            if !list.iter().any(|existing| existing == id) {
                list.push(id.to_string());
            }
        };

        // Free-first external web/research search companions. Paid Exa is only a fallback
        // when no healthy free web source exists; it is never injected ahead of free lanes.
        if has("brave") {
            push_unique(&mut selected, "brave");
        }
        if has("tavily") {
            push_unique(&mut selected, "tavily");
        }
        if has("linkup") {
            push_unique(&mut selected, "linkup");
        }
        if has("valyu") {
            push_unique(&mut selected, "valyu");
        }
        if has("composio:yousearch") {
            push_unique(&mut selected, "composio:yousearch");
        }
        if has("bocha") {
            push_unique(&mut selected, "bocha");
        }
        if has("serper") {
            push_unique(&mut selected, "serper");
        }
        if has("monid:tinyfish_search") {
            push_unique(&mut selected, "monid:tinyfish_search");
        }
        if !has("brave")
            && !has("tavily")
            && !has("linkup")
            && !has("valyu")
            && !has("composio:yousearch")
            && !has("bocha")
            && !has("serper")
            && !has("monid:tinyfish_search")
            && has("exa")
        {
            push_unique(&mut selected, "exa");
        }

        // Always consider internal vault alongside external sources (equal-rights routing)
        if has("obsidian_qmd") {
            push_unique(&mut selected, "obsidian_qmd");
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
            push_unique(&mut selected, "linear");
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
            push_unique(&mut selected, "packages");
        }
        if (combined.contains("hackernews")
            || combined.contains("hacker news")
            || combined.contains("v2ex")
            || combined.contains("stackoverflow")
            || combined.contains("stack overflow")
            || combined.contains("substack")
            || combined.contains("bluesky")
            || combined.contains("bsky")
            || combined.contains("wikipedia")
            || combined.contains("维基"))
            && has("opencli")
        {
            push_unique(&mut selected, "opencli");
        }
        if has("sag") {
            push_unique(&mut selected, "sag");
        }
        if has("hindsight") {
            push_unique(&mut selected, "hindsight");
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
            push_unique(&mut selected, "github");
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
            push_unique(&mut selected, "academic");
        }
        if (combined.contains("kaggle")
            || combined.contains("dataset")
            || combined.contains("datasets")
            || combined.contains("benchmark")
            || combined.contains("corpus")
            || combined.contains("corpora")
            || combined.contains("tabular")
            || combined.contains("数据集")
            || combined.contains("评测集"))
            && has("composio:kaggle")
        {
            push_unique(&mut selected, "composio:kaggle");
        }
        if (combined.contains("docs")
            || combined.contains("api")
            || combined.contains("sdk")
            || combined.contains("tokio")
            || combined.contains("reqwest")
            || combined.contains("文档"))
            && has("context7")
        {
            push_unique(&mut selected, "context7");
        }

        // Paid primary TikHub social search workhorses prioritized whenever social/creator/community
        // platforms are relevant, alongside dynamic Composio social adapters.
        let mut matched_social_platform = false;
        if combined.contains("小红书")
            || combined.contains("xhs")
            || combined.contains("xiaohongshu")
            || combined.contains("种草")
        {
            matched_social_platform = true;
            if has("tikhub-xiaohongshu") {
                push_unique(&mut selected, "tikhub-xiaohongshu");
            }
        }
        if combined.contains("知乎") || combined.contains("zhihu") {
            matched_social_platform = true;
            if has("tikhub-zhihu") {
                push_unique(&mut selected, "tikhub-zhihu");
            }
        }
        if combined.contains("微信公众号")
            || combined.contains("公众号")
            || combined.contains("搜狗微信")
            || combined.contains("mp.weixin.qq.com")
            || combined.contains("微信")
            || combined.contains("wechat")
            || combined.contains("weixin")
        {
            matched_social_platform = true;
            if has("opencli:weixin") {
                push_unique(&mut selected, "opencli:weixin");
            }
        }
        if combined.contains("bilibili") || combined.contains("b站") || combined.contains("up主") {
            matched_social_platform = true;
            if has("tikhub-bilibili") {
                push_unique(&mut selected, "tikhub-bilibili");
            }
        }
        if combined.contains("reddit")
            || combined.contains("subreddit")
            || combined.contains("r/")
            || combined.contains("redd.it")
            || combined.contains("discussion")
            || combined.contains("社区讨论")
        {
            matched_social_platform = true;
            if has("monid:reddit") {
                push_unique(&mut selected, "monid:reddit");
            }
            if has("composio:reddit") {
                push_unique(&mut selected, "composio:reddit");
            }
            if has("tikhub-reddit") {
                push_unique(&mut selected, "tikhub-reddit");
            }
        }
        if combined.contains("twitter")
            || combined.contains("x.com")
            || combined.contains("推特")
            || combined.contains("tweet")
        {
            matched_social_platform = true;
            if has("monid:x") {
                push_unique(&mut selected, "monid:x");
            }
            if has("composio:twitter") {
                push_unique(&mut selected, "composio:twitter");
            }
            if has("tikhub-twitter") {
                push_unique(&mut selected, "tikhub-twitter");
            }
        }
        if combined.contains("youtube")
            || combined.contains("youtu.be")
            || combined.contains("youtuber")
            || combined.contains("conference talk")
            || combined.contains("video demo")
        {
            matched_social_platform = true;
            if has("monid:youtube") {
                push_unique(&mut selected, "monid:youtube");
            }
            if has("composio:youtube") {
                push_unique(&mut selected, "composio:youtube");
            }
            if has("tikhub-youtube") {
                push_unique(&mut selected, "tikhub-youtube");
            }
        }
        if combined.contains("tiktok")
            || combined.contains("vm.tiktok.com")
            || combined.contains("vt.tiktok.com")
        {
            matched_social_platform = true;
            if has("monid:tiktok") {
                push_unique(&mut selected, "monid:tiktok");
            }
        }
        if combined.contains("instagram")
            || combined.contains("instagr.am")
            || combined.contains("reels")
        {
            matched_social_platform = true;
            if has("monid:instagram") {
                push_unique(&mut selected, "monid:instagram");
            }
        }
        if combined.contains("linkedin") || combined.contains("领英") {
            matched_social_platform = true;
            if has("monid:linkedin") {
                push_unique(&mut selected, "monid:linkedin");
            }
        }
        let broad_social_cue = combined.contains("social media")
            || combined.contains("creator")
            || combined.contains("community")
            || combined.contains("社交媒体")
            || combined.contains("博主")
            || combined.contains("网友")
            || combined.contains("社区");
        if broad_social_cue && !matched_social_platform {
            for free_social in [
                "monid:reddit",
                "monid:x",
                "monid:youtube",
                "monid:tiktok",
                "monid:instagram",
                "monid:linkedin",
            ] {
                if has(free_social) {
                    push_unique(&mut selected, free_social);
                }
            }
            for comp_social in ["composio:reddit", "composio:youtube", "composio:twitter"] {
                if has(comp_social) {
                    push_unique(&mut selected, comp_social);
                }
            }
            for paid_social in [
                "tikhub-twitter",
                "tikhub-reddit",
                "tikhub-xiaohongshu",
                "tikhub-zhihu",
                "tikhub-youtube",
                "tikhub-bilibili",
            ] {
                if has(paid_social) {
                    push_unique(&mut selected, paid_social);
                }
            }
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
                push_unique(&mut selected, "model_search:gemini");
            }
            if has("model_search:gpt") {
                push_unique(&mut selected, "model_search:gpt");
            }
            if has("model_search:deepseek") {
                push_unique(&mut selected, "model_search:deepseek");
            }
            if has("model_search:grok") {
                push_unique(&mut selected, "model_search:grok");
            }
        }

        if selected.is_empty() {
            for s in available.iter().filter(|s| is_source_healthy(s)).take(3) {
                push_unique(&mut selected, &s.id);
            }
        }
        enforce_exa_primary_priority(&mut selected, available);

        Ok(SourceSelection {
            backend: "heuristic".to_string(),
            selected_sources: selected,
            rationale: "heuristic domain + free-first web lanes + free Monid before paid TikHub social escalation + equal-rights internal/external routing".to_string(),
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
            actual_model: "unknown".to_string(),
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
            next_sources.push("brave".to_string());
            next_sources.push("tavily".to_string());
            next_sources.push("composio:yousearch".to_string());
            next_sources.push("linkup".to_string());
            next_sources.push("valyu".to_string());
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
            actual_model: "unknown".to_string(),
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
