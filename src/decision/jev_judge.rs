use super::heuristic_judge::HeuristicJudge;
use super::{
    enforce_exa_primary_priority, is_source_healthy, ClaimVerification, DecisionJudge,
    HopDecisionState, NextHopDecision, RerankOutcome, SourceDescriptor, SourceSelection,
};
use crate::profile::resolve_binary_or_name;
use crate::secrets::sanitize_child_env;
use crate::types::{EvidenceItem, EvidenceTier};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

pub struct JevJudge {
    bin_path: String,
}

impl JevJudge {
    pub fn new() -> Self {
        let bin_path = std::env::var("WRR_JEV_BIN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| resolve_binary_or_name("jev"));
        Self { bin_path }
    }

    pub fn with_bin(bin_path: impl Into<String>) -> Self {
        Self {
            bin_path: bin_path.into(),
        }
    }

    async fn run_jev(&self, args: &[&str], stdin_json: &Value) -> Result<Value> {
        let mut cmd = Command::new(&self.bin_path);
        sanitize_child_env(&mut cmd);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().context("failed to spawn jev CLI")?;
        if let Some(mut stdin) = child.stdin.take() {
            let payload = serde_json::to_vec(stdin_json)?;
            stdin.write_all(&payload).await?;
            stdin.shutdown().await?;
        }
        let output = tokio::time::timeout(std::time::Duration::from_secs(20), child.wait_with_output())
            .await
            .map_err(|_| anyhow!("jev CLI timed out"))??;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let parsed: Value = serde_json::from_str(stdout.trim()).with_context(|| {
            format!(
                "jev {:?} returned non-JSON (rc={:?}): {}",
                args,
                output.status.code(),
                stdout.chars().take(240).collect::<String>()
            )
        })?;
        if let Some(err) = parsed.get("error").and_then(|v| v.as_str()) {
            return Err(anyhow!("jev {:?} error: {}", args, err));
        }
        Ok(parsed)
    }

    pub fn parse_rerank_response(parsed: &Value) -> Result<RerankOutcome> {
        let screening = parsed
            .get("screening")
            .and_then(|v| v.as_str())
            .unwrap_or("local-only")
            .to_string();
        let selected_ids = parsed
            .get("selected_ids")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let dropped_injection_ids = parsed
            .get("dropped_injection_ids")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let mut scores = HashMap::new();
        if let Some(obj) = parsed.get("scores").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                let rel = v
                    .get("relevance")
                    .and_then(|x| x.as_f64())
                    .or_else(|| v.as_f64())
                    .unwrap_or(0.5);
                scores.insert(k.clone(), rel);
            }
        }
        let answerable = parsed.get("answerable").and_then(|v| v.as_f64());

        Ok(RerankOutcome {
            backend: "jev".to_string(),
            screening,
            selected_ids,
            dropped_injection_ids,
            scores,
            answerable,
            actual_model: parsed.get("model").and_then(Value::as_str).filter(|m| !m.trim().is_empty()).unwrap_or("jev").to_string(),
        })
    }

    pub fn parse_search_decision(parsed: &Value, state: &HopDecisionState) -> Result<NextHopDecision> {
        let decision = parsed
            .get("decision")
            .and_then(|v| v.as_str())
            .unwrap_or("answer");
        let sufficient = parsed
            .get("sufficient")
            .and_then(|v| v.as_bool())
            .unwrap_or(decision == "answer");
        let sufficiency = parsed.get("sufficiency").and_then(|v| v.as_f64());
        let answerable = parsed.get("answerable").and_then(|v| v.as_f64());
        let evidence_thin = parsed
            .get("evidence_thin")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let next_query = parsed
            .get("next_query")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(String::from);

        let mut next_queries = Vec::new();
        if let Some(nq) = next_query {
            next_queries.push(nq);
        }
        for g in &state.open_gaps {
            if !g.resolved {
                for sq in &g.suggested_queries {
                    if !state.tried_queries.contains(sq) && !next_queries.contains(sq) {
                        next_queries.push(sq.clone());
                    }
                }
            }
        }

        // Enforce echo-chamber rule: 0 primary source families is NEVER sufficient
        let effective_sufficient = sufficient && !evidence_thin && state.independent_primary_families >= 1;
        let should_continue = !effective_sufficient && state.hop < state.max_hops;

        let mut next_sources = Vec::new();
        if should_continue {
            next_sources.push("exa".to_string());
            next_sources.push("tavily".to_string());
            next_sources.push("brave".to_string());
            next_sources.push("composio:yousearch".to_string());
            next_sources.push("github".to_string());
            next_sources.push("academic".to_string());
        }

        Ok(NextHopDecision {
            backend: "jev".to_string(),
            should_continue,
            sufficient: effective_sufficient,
            sufficiency,
            answerable,
            next_queries,
            next_sources,
            open_gaps: state.open_gaps.clone(),
            checkpoint: None,
            rationale: format!(
                "jev search decision={} sufficient={} sufficiency={:?} answerable={:?} evidence_thin={} primary_families={}",
                decision, sufficient, sufficiency, answerable, evidence_thin, state.independent_primary_families
            ),
            actual_model: parsed.get("model").and_then(Value::as_str).filter(|m| !m.trim().is_empty()).unwrap_or("jev").to_string(),
        })
    }
}

#[async_trait]
impl DecisionJudge for JevJudge {
    fn name(&self) -> &'static str {
        "jev"
    }

    async fn select_sources(
        &self,
        question: &str,
        context: Option<&str>,
        available: &[SourceDescriptor],
    ) -> Result<SourceSelection> {
        let candidates: Vec<Value> = available
            .iter()
            .filter(|s| is_source_healthy(s))
            .map(|s| {
                json!({
                    "id": s.id,
                    "text": format!("{} ({}): {}", s.display_name, if s.is_scout { "model scout" } else { "primary source" }, s.dialect_hint)
                })
            })
            .collect();
        if candidates.is_empty() {
            return Err(anyhow!("no healthy sources available for jev selection"));
        }
        let q = match context {
            Some(c) if !c.trim().is_empty() => format!("{} (context: {})", question, c),
            _ => question.to_string(),
        };
        let payload = json!({
            "query": format!("Which information sources should be queried to answer: {}", q),
            "top_k": 5,
            "candidates": candidates,
        });
        let resp = self.run_jev(&["rerank"], &payload).await?;
        let parsed = Self::parse_rerank_response(&resp)?;
        let mut selected: Vec<String> = parsed
            .selected_ids
            .into_iter()
            .filter(|id| parsed.scores.get(id).copied().unwrap_or(0.5) >= 0.25)
            .take(5)
            .collect();
        if selected.is_empty() {
            selected = available
                .iter()
                .filter(|s| is_source_healthy(s))
                .take(3)
                .map(|s| s.id.clone())
                .collect();
        }
        enforce_exa_primary_priority(&mut selected, available);
        Ok(SourceSelection {
            backend: "jev".to_string(),
            selected_sources: selected,
            rationale: format!(
                "jev rerank source selection (screening={}, answerable={:?})",
                parsed.screening, parsed.answerable
            ),
        })
    }

    async fn rerank_and_screen(
        &self,
        question: &str,
        candidates: &[EvidenceItem],
        top_k: usize,
    ) -> Result<RerankOutcome> {
        let cands: Vec<Value> = candidates
            .iter()
            .map(|c| {
                let text = format!(
                    "[{} | {:?}] {} — {}",
                    c.source,
                    c.tier,
                    c.title,
                    c.best_text().chars().take(800).collect::<String>()
                );
                json!({ "id": c.id, "text": text })
            })
            .collect();
        let payload = json!({
            "query": question,
            "top_k": top_k.max(1),
            "candidates": cands,
        });
        let resp = self.run_jev(&["rerank"], &payload).await?;
        let mut outcome = Self::parse_rerank_response(&resp)?;
        // Also ensure local pattern check catches any missed injection
        for c in candidates {
            if HeuristicJudge::is_prompt_injection(c.best_text())
                && !outcome.dropped_injection_ids.contains(&c.id)
            {
                outcome.dropped_injection_ids.push(c.id.clone());
                outcome.selected_ids.retain(|id| id != &c.id);
            }
        }
        Ok(outcome)
    }

    async fn verify_claim_against_excerpt(
        &self,
        claim: &str,
        excerpt: &str,
    ) -> Result<ClaimVerification> {
        let state = format!(
            "Claim: {}\n\nPrimary excerpt:\n{}",
            claim,
            excerpt.chars().take(1200).collect::<String>()
        );
        let payload = json!({
            "state": state,
            "questions": [
                {
                    "id": "supported",
                    "type": "noul",
                    "instructions": "The primary excerpt directly supports the claim with factual evidence.",
                    "criteria": {
                        "true": "The excerpt clearly confirms the claim.",
                        "false": "The excerpt does not confirm or is unrelated to the claim."
                    }
                },
                {
                    "id": "contradicted",
                    "type": "noul",
                    "instructions": "The primary excerpt directly contradicts or refutes the claim.",
                    "criteria": {
                        "true": "The excerpt explicitly negates or refutes the claim.",
                        "false": "The excerpt does not contradict the claim."
                    }
                }
            ]
        });
        let resp = self.run_jev(&["ask"], &payload).await?;
        let sup = resp
            .pointer("/answers/supported/noul")
            .or_else(|| resp.pointer("/supported/noul"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.5);
        let con = resp
            .pointer("/answers/contradicted/noul")
            .or_else(|| resp.pointer("/contradicted/noul"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        Ok(ClaimVerification {
            backend: "jev".to_string(),
            claim: claim.to_string(),
            supported: sup >= 0.55 && con < 0.55,
            confidence: sup,
            contradicted: con >= 0.65,
            rationale: format!("jev ask noul supported={:.2}, contradicted={:.2}", sup, con),
        })
    }

    async fn decide_next_hop(&self, state: &HopDecisionState) -> Result<NextHopDecision> {
        let mut results = Vec::new();
        for item in &state.primary_items {
            if item.injection_flagged {
                continue;
            }
            results.push(json!({
                "id": item.id,
                "title": format!("[Primary:{}] {}", item.source_family, item.title),
                "snippet": item.best_text().chars().take(600).collect::<String>(),
            }));
        }
        // Explicitly mark scout items as unverified leads if primary list is empty
        if results.is_empty() {
            for item in state.scout_items.iter().take(4) {
                results.push(json!({
                    "id": item.id,
                    "title": format!("[UNVERIFIED SCOUT LEAD - 0 EVIDENCE VOTES] {}", item.title),
                    "snippet": item.snippet.chars().take(400).collect::<String>(),
                }));
            }
        }
        let payload = json!({
            "question": state.question,
            "results": results,
        });
        let round_s = state.hop.to_string();
        let max_s = state.max_hops.to_string();
        let resp = self
            .run_jev(
                &["search", "--round", &round_s, "--max-rounds", &max_s, "--top-k", "6"],
                &payload,
            )
            .await?;
        let mut dec = Self::parse_search_decision(&resp, state)?;
        // Never allow ScoutLead-only results to pass as sufficient
        if state.primary_items.iter().filter(|i| i.tier == EvidenceTier::Primary && !i.injection_flagged).count() == 0 {
            dec.sufficient = false;
            dec.should_continue = state.hop < state.max_hops;
        }
        Ok(dec)
    }
}
