use super::*;
use std::time::Duration;

pub(super) fn wall_limit(grant: &Grant) -> Duration {
    let env = std::env::var("WRR_RESEARCH_MAX_WALL_SECS")
        .ok()
        .and_then(|s| s.parse().ok());
    Duration::from_secs(
        grant
            .max_wall_secs
            .unwrap_or(600)
            .min(env.unwrap_or(600))
            .clamp(5, 600),
    )
}

fn duplicate(action: &Action, old: &Value) -> bool {
    match action {
        Action::Search { source, query } => {
            old["action"] == "search"
                && old["source"] == *source
                && old["query"]
                    .as_str()
                    .is_some_and(|q| q.trim().to_lowercase() == query.trim().to_lowercase())
        }
        Action::Read { source, start, end } => {
            old["action"] == "read"
                && old["source"] == *source
                && old["start"] == *start
                && old["end"] == *end
        }
        Action::Judge { claim, cite, .. } => {
            old["action"] == "judge"
                && old["claim"]
                    .as_str()
                    .is_some_and(|c| norm_claim(c) == norm_claim(claim))
                && old["cite"]["reference"] == cite.reference
                && old["cite"]["quote"] == cite.quote
        }
        Action::Finish { .. } => false,
    }
}

impl Run {
    pub(super) fn block_duplicate(&mut self) -> bool {
        let Some(action) = self.pending.as_ref() else {
            return false;
        };
        if !self
            .actions
            .iter()
            .any(|entry| duplicate(action, &entry["action"]))
        {
            self.consecutive_duplicates = 0;
            return false;
        }
        self.pending = None;
        self.consecutive_proposal_rejections = 0;
        self.consecutive_duplicates += 1;
        self.reject_proposal(
            "duplicate",
            "Already executed. Change source, search term or range, or finish.",
        );
        if self.consecutive_duplicates >= 2 {
            self.stop_reason = Some("no_progress_duplicate_action".into());
        }
        true
    }

    pub(super) fn track_gain(&mut self, before: usize, windows: usize, handles: usize) {
        let Some(entry) = self.actions.get(before) else {
            return;
        };
        if entry.get("rejected").is_some() {
            return;
        }
        self.consecutive_proposal_rejections = 0;
        let old = &self.actions[..before];
        let result = &entry["result"];
        let gained = self.windows.len() > windows
            || self.handles.len() > handles
            || entry["action"]["action"] == "judge"
            || ["lines", "hits"].iter().any(|key| {
                result[key].as_array().is_some_and(|items| {
                    items.iter().any(|item| {
                        !old.iter().any(|prior| {
                            prior["action"]["source"] == entry["action"]["source"]
                                && prior["result"][key]
                                    .as_array()
                                    .is_some_and(|v| v.contains(item))
                        })
                    })
                })
            });
        self.consecutive_zero_gain = if gained {
            0
        } else {
            self.consecutive_zero_gain + 1
        };
        if self.consecutive_zero_gain >= 3 {
            self.stop_reason = Some("no_progress_zero_evidence_gain".into());
        }
    }

    pub(super) async fn converge(
        &mut self,
        dir: &Path,
        grant: &Grant,
        drive: &Drive,
    ) -> Result<()> {
        self.pending = None;
        let reason = self
            .stop_reason
            .get_or_insert_with(|| "budget_exhausted".into())
            .clone();
        let mut gaps = vec![if reason == "budget_exhausted" {
            "research budget exhausted before a verified conclusion".to_owned()
        } else {
            format!("Research stopped before a verified conclusion ({reason})")
        }];
        if self.library_gap(grant) {
            gaps.push(evidence::library::GAP.into());
        }
        if let Some(entry) = self.actions.last().filter(|a| a["rejected"] == "search") {
            gaps.push(
                entry["gap"]
                    .as_str()
                    .context("missing search gap")?
                    .to_owned(),
            );
        }
        if grant.allow_models
            && !drive.local
            && !drive.cancel
            && !self.closing_attempted
            && self.stopped.is_none()
            && self.handoff.is_none()
        {
            self.recheck_replies(dir, grant)?;
            self.closing_attempted = true;
            Box::pin(self.finish_only_turn(dir, grant, drive)).await?;
        }
        if self.delivery.is_none() {
            if self
                .actions
                .last()
                .is_some_and(|a| a["rejected"] == "finish")
            {
                gaps.push(INVALID_FINDING.into());
            }
            self.receipts
                .push(json!({"event":reason,"at":Local::now()}));
            self.delivery = Some(json!({"findings":[],"gaps":gaps}));
        }
        Ok(())
    }
}
