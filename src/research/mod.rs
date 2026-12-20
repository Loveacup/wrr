mod evidence;
#[cfg(test)]
mod gateway_tests;
#[cfg(test)]
mod library_tests;
mod notify;
mod progress;
mod replies;
mod roles;

use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, FixedOffset, Local};
use evidence::{hash, DecisionPolicy, Grant, Window};
use roles::{Response, Role};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;
use wrr::profile::ProfileConfig;
use wrr::secrets::SecretStore;
use wrr::session::{acquire_file_lock, atomic_write_bytes, cache_root};

#[derive(clap::Args, Debug)]
pub(super) struct Args {
    /// Explicit local authority file. Required except for cancellation.
    #[arg(long)]
    grant: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand, Debug)]
enum Command {
    /// Create an isolated session. --prepare selects cards and parks before any model call.
    Start {
        goal: String,
        #[arg(long)]
        prepare: bool,
    },
    /// Continue the same Pi task, respecting unresolved requests.
    Resume { id: String },
    /// Inspect a prepared session's authorized source without invoking a model.
    Search {
        id: String,
        source: String,
        query: String,
    },
    /// Attach a local line window to a prepared session without invoking a model.
    Read {
        id: String,
        source: String,
        start: usize,
        end: usize,
    },
    /// Return the compact delivery or pending status.
    Status { id: String },
    /// Read a verified original window by reference.
    Cite { id: String, reference: String },
    /// Local execution receipts, distinct from the compact delivery.
    Audit { id: String },
    /// Claim one temporarily unavailable role and return its request.
    Accept { id: String, ticket: String },
    /// Complete the accepted role with a native JSON response on stdin.
    Answer { id: String, ticket: String },
    /// Permanently fence late results and abort the Pi task.
    Cancel { id: String },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Search {
        source: String,
        query: String,
    },
    Read {
        source: String,
        start: usize,
        end: usize,
    },
    Judge {
        claim: String,
        question: String,
        cite: Citation,
        #[serde(default, deserialize_with = "null_or_vec")]
        context_refs: Vec<String>,
    },
    Finish {
        findings: Vec<Finding>,
        gaps: Vec<String>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Finding {
    claim: String,
    conditions: String,
    support: Vec<Citation>,
    #[serde(default, deserialize_with = "null_or_vec")]
    counterexamples: Vec<Citation>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Citation {
    reference: String,
    quote: String,
}

#[derive(Serialize, Deserialize)]
struct Handoff {
    role: Role,
    ticket: String,
    accepted: bool,
}

#[derive(Serialize, Deserialize)]
struct Run {
    id: String,
    goal: String,
    clock: DateTime<FixedOffset>,
    grant: PathBuf,
    revision: String,
    #[serde(default = "uuid")]
    group_key: String,
    profile: Option<PathBuf>,
    had_profile: bool,
    seq: u64,
    last: Value,
    spent: u32,
    #[serde(default)]
    budget_limit: u32,
    selection: Value,
    actions: Vec<Value>,
    receipts: Vec<Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    handles: BTreeMap<String, String>,
    windows: BTreeMap<String, Window>,
    pending: Option<Action>,
    handoff: Option<Handoff>,
    in_flight: Option<String>,
    stopped: Option<String>,
    #[serde(default)]
    stop_reason: Option<String>,
    #[serde(default)]
    notified_event: Option<String>,
    #[serde(default)]
    consecutive_plan_rejections: u32,
    #[serde(default)]
    consecutive_proposal_rejections: u32,
    #[serde(default)]
    consecutive_duplicates: u32,
    #[serde(default)]
    consecutive_zero_gain: u32,
    #[serde(default)]
    closing_attempted: bool,
    delivery: Option<Value>,
}

fn uuid() -> String {
    Uuid::new_v4().to_string()
}

const DELIVERY_LIMIT: usize = 12288;

// Deterministic adoption rule for group/decision noul scores. All four scores are in [0,1].
// A finding is supported only when the cited text is relevant and supportive, without a
// contradiction or insufficiency flag. 0.5 is the neutral binary boundary for a noul score.
const JUDGMENT_RULE: &str = "relevant>=0.5,supports>=0.5,contradicts<0.5,insufficient<0.5";
const FINISH_REQUIRED_JUDGMENT: &str = "finding requires group/decision judgment before delivery: use judge with the exact claim and a support citation";
const FINISH_CONFLICT_JUDGMENT: &str = "conflicting finding with counterexamples requires group/decision judgment before delivery: use judge with the exact claim and a support citation";
const FINISH_JUDGMENT_CONTRADICTED: &str = "group/decision did not support finding: contradicted; keep cited originals and report a gap, or continue research";
const FINISH_JUDGMENT_INSUFFICIENT: &str = "group/decision did not support finding: insufficient; keep cited originals and report a gap, or continue research";
const FINISH_JUDGMENT_IRRELEVANT: &str = "group/decision did not support finding: irrelevant; keep cited originals and report a gap, or continue research";
const FINISH_JUDGMENT_UNSUPPORTED: &str = "group/decision did not support finding: unsupported; keep cited originals and report a gap, or continue research";

fn judge_verdict(result: &Value) -> &'static str {
    let score = |key: &str| result[key].as_f64().unwrap_or(0.0);
    if score("relevant") < 0.5 {
        "irrelevant"
    } else if score("insufficient") >= 0.5 {
        "insufficient"
    } else if score("contradicts") >= 0.5 {
        "contradicted"
    } else if score("supports") < 0.5 {
        "unsupported"
    } else {
        "accepted"
    }
}

fn null_or_vec<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<T>, D::Error> {
    Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
}

fn norm_claim(s: &str) -> String {
    s.trim_matches(|c: char| c.is_whitespace() || matches!(c, '.' | '。'))
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn judgment_covers(action: &Value, finding: &Finding) -> bool {
    action["claim"]
        .as_str()
        .is_some_and(|s| norm_claim(s) == norm_claim(&finding.claim))
        && finding.support.iter().any(|cite| {
            action["cite"]["reference"].as_str() == Some(cite.reference.as_str())
                && action["cite"]["quote"].as_str() == Some(cite.quote.as_str())
        })
}

// Keep the complete claim, scope, gaps and both citation lists together. A byte
// range is relative to the exact UTF-8 text returned by cite, never a preview.
fn fits_delivery(run: &Run, grant: &Grant, delivery: &mut Value) -> Result<bool> {
    if serde_json::to_vec(delivery)?.len() <= DELIVERY_LIMIT {
        return Ok(true);
    }
    for finding in delivery["findings"].as_array_mut().unwrap() {
        for key in ["support", "counterexamples"] {
            for cite in finding[key].as_array_mut().unwrap() {
                let Some(quote) = cite["quote"].as_str() else {
                    continue;
                };
                let window = &run.windows[cite["reference"].as_str().unwrap()];
                let start = grant
                    .excerpt(window)?
                    .find(quote)
                    .context("invalid citation")?;
                let range = json!([start, start + quote.len()]);
                if range.to_string().len() + "_bytes".len() < cite["quote"].to_string().len() {
                    cite.as_object_mut().unwrap().remove("quote");
                    cite["quote_bytes"] = range;
                }
            }
        }
    }
    delivery["omitted"] = json!(true);
    if serde_json::to_vec(delivery)?.len() > DELIVERY_LIMIT
        && !delivery["findings"].as_array().unwrap().is_empty()
    {
        delivery["gaps"].as_array_mut().unwrap().push(json!(
            "Additional verified findings omitted due to 12288-byte delivery limit"
        ));
        while delivery["findings"].as_array_mut().unwrap().pop().is_some() {
            if serde_json::to_vec(delivery)?.len() <= DELIVERY_LIMIT {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    Ok(serde_json::to_vec(delivery)?.len() <= DELIVERY_LIMIT)
}

const INVALID_FINDING: &str = "Unverified finding omitted";
const GAP_ATTRIBUTION_OMITTED: &str = "Unverified attribution omitted";

fn gap_has_unverified_attribution(gap: &str, grant: &Grant) -> bool {
    static MARKERS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"(?i)[@"'“”‘’「」『』《》]|\d+\.\d|\bv\d|(?:version|版本)\s*\d"#)
            .unwrap()
    });
    MARKERS.is_match(gap)
        || grant.sources.keys().any(|id| {
            let id = id.to_lowercase();
            gap.match_indices(&id).any(|(pos, _)| {
                let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
                !gap[..pos].ends_with(word) && !gap[pos + id.len()..].starts_with(word)
            })
        })
}

fn gap_restates_excerpt(gap: &str, excerpt: &str) -> bool {
    let normalize = |s: &str| {
        s.chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect::<String>()
    };
    let gap = normalize(gap);
    let text = normalize(excerpt);
    if text.is_empty() {
        return false;
    }
    if gap.contains(&text) || (gap.chars().count() >= 6 && text.contains(&gap)) {
        return true;
    }
    gap.char_indices()
        .zip(gap.char_indices().skip(11))
        .any(|((a, _), (b, c))| text.contains(&gap[a..b + c.len_utf8()]))
}

fn sanitize_model_gaps(run: &Run, grant: &Grant, gaps: &mut Vec<String>) -> Result<()> {
    gaps.retain(|g| !g.trim().is_empty());
    if gaps.is_empty() {
        return Ok(());
    }
    let excerpts = run
        .windows
        .values()
        .map(|w| grant.excerpt(w))
        .collect::<Result<Vec<_>>>()?;
    for gap in gaps {
        if gap_has_unverified_attribution(&gap.to_lowercase(), grant)
            || excerpts.iter().any(|text| gap_restates_excerpt(gap, text))
        {
            *gap = GAP_ATTRIBUTION_OMITTED.into();
        }
    }
    Ok(())
}
impl Run {
    fn new(id: String, goal: String, grant: PathBuf) -> Result<Self> {
        ensure!(
            !goal.trim().is_empty() && goal.len() <= 4000,
            "invalid goal"
        );
        let profile = wrr::profile::profile_path();
        let had_profile = profile.as_ref().is_some_and(|p| p.exists());
        Ok(Self {
            id,
            goal,
            clock: Local::now().fixed_offset(),
            revision: hash(&fs::read(&grant)?),
            group_key: uuid(),
            grant,
            profile,
            had_profile,
            seq: 0,
            last: Value::Null,
            spent: 0,
            budget_limit: 0,
            selection: Value::Null,
            actions: vec![],
            receipts: vec![],
            handles: BTreeMap::new(),
            windows: BTreeMap::new(),
            pending: None,
            handoff: None,
            in_flight: None,
            stopped: None,
            stop_reason: None,
            notified_event: None,
            consecutive_plan_rejections: 0,
            consecutive_proposal_rejections: 0,
            consecutive_duplicates: 0,
            consecutive_zero_gain: 0,
            closing_attempted: false,
            delivery: None,
        })
    }

    fn save(&self, dir: &Path) -> Result<()> {
        atomic_write_bytes(&dir.join("state.json"), &serde_json::to_vec(self)?)
    }

    fn authorize(&self, dir: &Path) -> Result<Grant> {
        self.check_access(dir, || Self::revoke(dir))
    }

    fn revoke(dir: &Path) {
        // A restored grant must not resurrect a previously revoked task.
        let _ = atomic_write_bytes(&dir.join("revoked"), b"revoked");
    }

    fn check_access(&self, dir: &Path, revoke: impl FnOnce()) -> Result<Grant> {
        ensure!(!dir.join("cancelled").try_exists()?, "research cancelled");
        ensure!(!dir.join("revoked").try_exists()?, "research grant revoked");
        let grant = Grant::load(&self.grant, self).inspect_err(|_| revoke())?;
        for window in self.windows.values() {
            grant.excerpt(window)?;
        }
        Ok(grant)
    }

    fn completed_judgment_indices(&self) -> Vec<usize> {
        self.actions
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                entry["action"]["action"] == "judge" && entry["result"].is_object()
            })
            .map(|(index, _)| index)
            .collect()
    }

    fn latest_judgment(&self, finding: &Finding) -> Option<usize> {
        self.completed_judgment_indices()
            .into_iter()
            .rev()
            .find(|index| judgment_covers(&self.actions[*index]["action"], finding))
    }

    fn judgment_issue(&self, grant: &Grant, finding: &Finding) -> Option<&'static str> {
        let required = grant.decision_policy == DecisionPolicy::Required;
        // Offline/manual grants with allow_models=false keep legacy cited delivery behavior.
        let conflict = grant.allow_models && !finding.counterexamples.is_empty();
        if !required && !conflict {
            return None;
        }
        let Some(index) = self.latest_judgment(finding) else {
            return Some(if required {
                FINISH_REQUIRED_JUDGMENT
            } else {
                FINISH_CONFLICT_JUDGMENT
            });
        };
        match judge_verdict(&self.actions[index]["result"]) {
            "accepted" => None,
            "contradicted" => Some(FINISH_JUDGMENT_CONTRADICTED),
            "insufficient" => Some(FINISH_JUDGMENT_INSUFFICIENT),
            "irrelevant" => Some(FINISH_JUDGMENT_IRRELEVANT),
            _ => Some(FINISH_JUDGMENT_UNSUPPORTED),
        }
    }

    fn judgment_records(&self) -> Vec<Value> {
        let delivered: Vec<Finding> = self
            .delivery
            .as_ref()
            .and_then(|delivery| delivery["findings"].as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| serde_json::from_value(item.clone()).ok())
                    .collect()
            })
            .unwrap_or_default();
        let latest: Vec<Option<usize>> = delivered
            .iter()
            .map(|finding| self.latest_judgment(finding))
            .collect();
        let mut records = Vec::new();
        for index in self.completed_judgment_indices() {
            let entry = &self.actions[index];
            let action = &entry["action"];
            let result = &entry["result"];
            let verdict = judge_verdict(result);
            let accepted = verdict == "accepted";
            let adopted: Vec<usize> = if accepted {
                delivered
                    .iter()
                    .enumerate()
                    .filter(|(finding_index, finding)| {
                        judgment_covers(action, finding) && latest[*finding_index] == Some(index)
                    })
                    .map(|(finding_index, _)| finding_index)
                    .collect()
            } else {
                Vec::new()
            };
            let mut record = json!({
                "ticket": entry["ticket"],
                "claim": action["claim"],
                "question": action["question"],
                "cite": action["cite"],
                "context_refs": action
                    .get("context_refs")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
                "result": result,
                "verdict": verdict,
                "accepted": accepted,
                "rule": JUDGMENT_RULE,
            });
            record["adopted_findings"] = json!(adopted);
            records.push(record);
        }
        records
    }

    fn planning_judgments(&self) -> Vec<Value> {
        self.judgment_records()
            .into_iter()
            .map(|record| {
                json!({
                    "ticket": record["ticket"],
                    "claim": record["claim"],
                    "question": record["question"],
                    "reference": record["cite"]["reference"],
                    "result": record["result"],
                    "verdict": record["verdict"],
                    "accepted": record["accepted"],
                    "rule": record["rule"],
                })
            })
            .collect()
    }

    fn bounded_judgments(&self) -> (Vec<Value>, bool) {
        let mut records = Vec::new();
        let mut used = 0usize;
        let mut omitted = false;
        for record in self.judgment_records() {
            let size = serde_json::to_vec(&record)
                .map(|bytes| bytes.len() + 1)
                .unwrap_or(usize::MAX);
            if used + size > DELIVERY_LIMIT {
                omitted = true;
                break;
            }
            used += size;
            records.push(record);
        }
        (records, omitted)
    }

    // A read verifies the original text only. Never promote a search hit, a pending
    // proposal or an assessment to a finding when the planner did not finish.
    fn status(&self, grant: &Grant) -> Result<Value> {
        let mut out = json!({"id":self.id,"spent":self.spent});
        grant.include_cutoff(self, &mut out);
        if let Some(reason) = &self.stop_reason {
            out["stop_reason"] = json!(reason);
        }
        if let Some(reason) = &self.stopped {
            out["stopped"] = json!(reason);
        } else if let Some(ticket) = &self.in_flight {
            out["reconciliation_required"] = json!(ticket);
        } else if let Some(h) = &self.handoff {
            out["waiting_for_host"] = json!(h);
        } else if let Some(delivery) = &self.delivery {
            out["delivery"] = delivery.clone();
        } else {
            out["ready"] = json!(true);
        }
        grant.replies.review(self, grant, &mut out)?;
        grant.summarize_sources(self, &mut out);
        let (judgments, judgments_omitted) = self.bounded_judgments();
        if !judgments.is_empty() || judgments_omitted {
            out["judgments"] = json!(judgments);
            if judgments_omitted {
                out["judgments_omitted"] = json!(true);
            }
        }
        if !out["delivery"].is_null() {
            let outcome = delivery_outcome(&out["delivery"]);
            if outcome != "unresolved" {
                out["outcome"] = json!(outcome);
                return Ok(out);
            }
        }
        let mut evidence = Vec::new();
        let mut assessments = Vec::new();
        let mut remaining = 12288;
        let mut omitted = false;
        for (reference, window) in &self.windows {
            let Some(item) = grant.preview(self, reference, window)? else {
                continue;
            };
            let size = serde_json::to_vec(&item)?.len() + 1;
            if size > remaining {
                omitted = true;
                break;
            }
            remaining -= size;
            evidence.push(item);
        }
        for entry in self.actions.iter().rev() {
            let action = &entry["action"];
            if action["action"] != "judge" {
                continue;
            }
            let cite: Citation = serde_json::from_value(action["cite"].clone())?;
            ensure!(grant.verify(self, &cite)?, "invalid assessment citation");
            let size = serde_json::to_vec(entry)?.len() + 1;
            if size > remaining {
                omitted = true;
                break;
            }
            remaining -= size;
            assessments.push(entry);
        }
        if !evidence.is_empty() || !assessments.is_empty() || omitted {
            out["outcome"] = json!("partial");
            out["partial"] = json!({"unresolved_goal":self.goal,"as_of":grant.as_of,
                "evidence":evidence,"assessments":assessments,"omitted":omitted});
        } else {
            out["outcome"] = json!("unresolved");
            out["unresolved_goal"] = json!(self.goal);
        }
        Ok(out)
    }

    fn charge(&mut self, grant: &Grant) -> Result<()> {
        ensure!(self.spent < grant.budget, "research budget exhausted");
        self.spent += 1;
        Ok(())
    }

    fn recheck_replies(&self, dir: &Path, grant: &Grant) -> Result<()> {
        ensure!(
            self.authorize(dir)?.replies == grant.replies,
            "reply authorization changed"
        );
        Ok(())
    }

    async fn request_drive(
        &mut self,
        dir: &Path,
        grant: &Grant,
        role: Role,
        drive: &mut Drive,
    ) -> Result<()> {
        let timeout = drive_timeout(drive);
        if let Some((profile, secrets)) = take_gateway(drive) {
            let call = ModelCall {
                profile: &profile,
                secrets: &secrets,
                timeout,
            };
            self.request_with_timeout(dir, grant, role, drive.answer.take(), &call)
                .await
        } else {
            let profile = wrr::profile::load_profile();
            let secrets = SecretStore::with_profile(profile.clone());
            let call = ModelCall {
                profile: &profile,
                secrets: &secrets,
                timeout,
            };
            self.request_with_timeout(dir, grant, role, drive.answer.take(), &call)
                .await
        }
    }

    #[cfg(test)]
    async fn request_with(
        &mut self,
        dir: &Path,
        grant: &Grant,
        role: Role,
        answer: Option<Value>,
        profile: &ProfileConfig,
        secrets: &SecretStore,
    ) -> Result<()> {
        let call = ModelCall {
            profile,
            secrets,
            timeout: roles::CALL_TIMEOUT,
        };
        self.request_with_timeout(dir, grant, role, answer, &call)
            .await
    }

    async fn request_with_timeout(
        &mut self,
        dir: &Path,
        grant: &Grant,
        role: Role,
        mut answer: Option<Value>,
        call: &ModelCall<'_>,
    ) -> Result<()> {
        ensure!(grant.allow_models, "model use disabled");
        loop {
            let host = answer.is_some();
            let (ticket, response) = if let Some(value) = answer.take() {
                let handoff = self.handoff.as_ref().context("no pending handoff")?;
                ensure!(handoff.accepted && handoff.role == role, "wrong role");
                (handoff.ticket.clone(), roles::host_answer(value))
            } else {
                ensure!(self.handoff.is_none(), "waiting for host");
                let payload = role.request(self, grant)?;
                let requested = role.model(grant);
                let gateway = match roles::Gateway::resolve(call.profile, call.secrets).await {
                    Ok(gateway) => gateway,
                    Err(error) => {
                        self.receipts.push(json!({"event":"not_configured","role":role,"requested":requested,"at":Local::now()}));
                        bail!("{error}");
                    }
                };
                self.charge(grant)?;
                let ticket = uuid();
                self.in_flight = Some(ticket.clone());
                self.receipts.push(json!({"event":"request","ticket":ticket,"role":role,"requested":role.model(grant),"at":Local::now(),"input_sha256":hash(&serde_json::to_vec(&payload)?)}));
                self.save(dir)?;
                if let Err(error) = self.recheck_replies(dir, grant) {
                    // Nothing was sent. Release the reservation before drive saves the stop.
                    self.in_flight = None;
                    self.spent -= 1;
                    self.receipts.pop();
                    return Err(error);
                }
                let result =
                    roles::call_with_timeout(role, payload, &ticket, &gateway, call.timeout)
                        .await?;
                (ticket, result)
            };
            self.authorize(dir)?;
            self.in_flight = None;
            match response {
                Response::Stop(reason) => {
                    self.stopped = Some(reason.into());
                    self.pending = None;
                    self.receipts
                        .push(json!({"event":"stop","ticket":ticket,"role":role,"reason":reason}));
                    bail!("{reason}");
                }
                Response::Temporary(reason) if !host => {
                    self.receipts.push(json!({"event":"handoff_requested","role":role,"ticket":ticket,"reason":reason}));
                    self.handoff = Some(Handoff {
                        role,
                        ticket,
                        accepted: false,
                    });
                    return Ok(());
                }
                Response::Temporary(_) => bail!("host did not complete the requested role"),
                Response::Answer(data) => match role {
                    Role::Planner => match roles::decode_planner(&data, grant, host, false)? {
                        roles::PlanOutcome::Action(action) => {
                            self.consecutive_plan_rejections = 0;
                            self.pending = Some(action);
                            self.receipts.push(json!({"event":"completed","role":role,"ticket":ticket,"host":host,"served":data["model"],"at":Local::now()}));
                            self.handoff = None;
                            return Ok(());
                        }
                        roles::PlanOutcome::Rejected(issue) => {
                            let mut receipt = json!({
                                "event": "plan_rejected",
                                "role": role,
                                "ticket": ticket,
                                "host": host,
                                "served": data["model"],
                                "category": issue.category,
                                "at": Local::now(),
                            });
                            if let Some(field) = issue.field {
                                receipt["field"] = json!(field);
                            }
                            self.receipts.push(receipt);
                            if host {
                                bail!("{}", issue.feedback());
                            }
                            // Record only the sanitized classification in planner-visible history and
                            // retry within the existing budget. The malformed reply is never an action.
                            self.reject_proposal("plan", &issue.feedback());
                            self.pending = None;
                            self.consecutive_plan_rejections += 1;
                            self.consecutive_duplicates = 0;
                            self.consecutive_proposal_rejections = 0;
                            if self.consecutive_plan_rejections >= 3 {
                                self.stop_reason = Some("no_progress_malformed_plan".into());
                                return Ok(());
                            }
                            if self.spent >= grant.budget {
                                // Let step record the existing budget-exhaustion gap.
                                return Ok(());
                            }
                        }
                    },
                    Role::Decision => {
                        let answer = roles::decode_decision(&data)?;
                        self.actions.push(
                            json!({"action":self.pending.take(),"result":answer,"ticket":ticket}),
                        );
                        self.receipts.push(json!({"event":"completed","role":role,"ticket":ticket,"host":host,"served":data["model"],"at":Local::now()}));
                        self.handoff = None;
                        return Ok(());
                    }
                },
            }
        }
    }

    fn reject_proposal(&mut self, action: &str, reason: &str) {
        if !matches!(action, "plan" | "duplicate") && !self.closing_attempted {
            self.consecutive_proposal_rejections += 1;
            if self.consecutive_proposal_rejections >= 3 {
                self.stop_reason = Some("no_progress_repeated_rejection".into());
            }
        }
        // Let the planner repair its proposal or report the gap. Never feed an unverified claim
        // back as evidence, and never turn an authorization failure into a planning retry.
        self.actions
            .push(json!({"rejected":action,"gap":reason,"at":Local::now()}));
    }

    fn library_gap(&self, grant: &Grant) -> bool {
        grant.library.is_some()
            && self
                .actions
                .iter()
                .any(|entry| entry["result"]["gap"] == evidence::library::GAP)
    }

    fn finish(
        &mut self,
        grant: &Grant,
        findings: Vec<Finding>,
        mut gaps: Vec<String>,
    ) -> Result<()> {
        sanitize_model_gaps(self, grant, &mut gaps)?;
        if self.library_gap(grant) && !gaps.iter().any(|g| g == evidence::library::GAP) {
            gaps.push(evidence::library::GAP.into());
        }
        if findings.is_empty() && gaps.iter().all(|g| g.trim().is_empty()) {
            self.reject_proposal("finish", "no findings or gaps");
            return Ok(());
        }
        if let Some(reason) = self.stop_reason.as_deref().filter(|r| *r != "budget_exhausted") {
            gaps.push(format!("Research stopped early ({reason})"));
        }
        let mut verified = Vec::new();
        let mut rejected = None;
        for f in findings {
            let mut issue = None;
            if norm_claim(&f.claim).is_empty()
                || f.conditions.trim().is_empty()
                || f.support.is_empty()
            {
                issue = Some("uncited or unqualified finding");
            } else {
                for cite in f.support.iter().chain(&f.counterexamples) {
                    if !grant.verify(self, cite)? {
                        issue = Some("use only read references and exact quotes up to 800 bytes");
                        break;
                    }
                }
            }
            if let Some(reason) = issue.or_else(|| self.judgment_issue(grant, &f)) {
                if !self.closing_attempted {
                    self.reject_proposal("finish", reason);
                    return Ok(());
                }
                rejected = Some(reason);
            } else {
                verified.push(f);
            }
        }
        if let Some(reason) = rejected {
            if verified.is_empty() && gaps.is_empty() {
                self.reject_proposal("finish", reason);
                return Ok(());
            }
            gaps.push(INVALID_FINDING.into());
        }
        let mut delivery = json!({"findings":verified,"gaps":gaps});
        if !fits_delivery(self, grant, &mut delivery)? {
            self.reject_proposal("finish", "reduce delivery to 12288 bytes");
            return Ok(());
        }
        let count = delivery["findings"].as_array().unwrap().len();
        let event = if count == 0 {
            "unresolved"
        } else {
            "verified_delivery"
        };
        self.receipts.push(
            json!({"event":event,"at":Local::now(),"findings":count,"gaps":delivery["gaps"].as_array().unwrap().len()}),
        );
        self.delivery = Some(delivery);
        Ok(())
    }

    fn finish_only_receipt(
        &mut self,
        ticket: &str,
        served: Option<&str>,
        accepted: bool,
        category: &str,
        field: Option<&str>,
    ) {
        let mut receipt = json!({
            "event": "finish_only",
            "ticket": ticket,
            "role": Role::Planner,
            "accepted": accepted,
            "category": category,
            "at": Local::now(),
        });
        if let Some(served) = served {
            receipt["served"] = json!(served);
        }
        if let Some(field) = field {
            receipt["field"] = json!(field);
        }
        self.receipts.push(receipt);
    }

    // One unpaid finish-only planning turn after the action budget is spent. It cannot
    // charge or execute a non-finish action, and never retries on a rejected reply.
    async fn finish_only_turn(&mut self, dir: &Path, grant: &Grant, drive: &Drive) -> Result<()> {
        ensure!(grant.allow_models, "model use disabled");
        let payload = roles::closing_request(self, grant)?;
        let (profile, secrets) = match take_gateway(drive) {
            Some(pair) => pair,
            None => {
                let profile = wrr::profile::load_profile();
                let secrets = SecretStore::with_profile(profile.clone());
                (profile, secrets)
            }
        };
        let gateway = match roles::Gateway::resolve(&profile, &secrets).await {
            Ok(gateway) => gateway,
            Err(error) => {
                self.receipts.push(json!({
                    "event": "not_configured",
                    "role": Role::Planner,
                    "requested": grant.planner,
                    "at": Local::now(),
                    "mode": "finish_only",
                }));
                bail!("{error}");
            }
        };
        let ticket = uuid();
        self.in_flight = Some(ticket.clone());
        self.receipts.push(json!({
            "event": "request",
            "ticket": ticket,
            "role": Role::Planner,
            "requested": grant.planner,
            "at": Local::now(),
            "input_sha256": hash(&serde_json::to_vec(&payload)?),
            "mode": "finish_only",
        }));
        self.save(dir)?;
        if let Err(error) = self.recheck_replies(dir, grant) {
            self.in_flight = None;
            self.receipts.pop();
            return Err(error);
        }
        let response = roles::call_with_timeout(
            Role::Planner,
            payload,
            &ticket,
            &gateway,
            drive_timeout(drive),
        )
        .await?;
        self.authorize(dir)?;
        self.in_flight = None;
        match response {
            Response::Stop(reason) => {
                self.stopped = Some(reason.into());
                self.receipts.push(json!({
                    "event": "stop",
                    "ticket": ticket,
                    "role": Role::Planner,
                    "reason": reason,
                    "mode": "finish_only",
                }));
                bail!("{reason}");
            }
            Response::Temporary(_) => {
                self.finish_only_receipt(&ticket, None, false, "temporary_unavailable", None);
            }
            Response::Answer(data) => match roles::decode_planner(&data, grant, false, true) {
                Ok(roles::PlanOutcome::Action(Action::Finish { findings, gaps })) => {
                    self.finish(grant, findings, gaps)?;
                    let served = data["model"].as_str();
                    if self.delivery.is_some() {
                        self.finish_only_receipt(&ticket, served, true, "finish_accepted", None);
                    } else {
                        let category = self
                            .actions
                            .last()
                            .and_then(|entry| entry["gap"].as_str())
                            .map(finish_rejection_category)
                            .unwrap_or("finish_rejected");
                        self.finish_only_receipt(&ticket, served, false, category, None);
                    }
                }
                Ok(roles::PlanOutcome::Action(action)) => {
                    let category = match action {
                        Action::Search { .. } => "non_finish_search",
                        Action::Read { .. } => "non_finish_read",
                        Action::Judge { .. } => "non_finish_judge",
                        Action::Finish { .. } => unreachable!(),
                    };
                    self.finish_only_receipt(
                        &ticket,
                        data["model"].as_str(),
                        false,
                        category,
                        None,
                    );
                }
                Ok(roles::PlanOutcome::Rejected(issue)) => {
                    self.finish_only_receipt(
                        &ticket,
                        data["model"].as_str(),
                        false,
                        issue.category,
                        issue.field,
                    );
                }
                Err(_) => {
                    self.finish_only_receipt(&ticket, None, false, "invalid_response", None);
                }
            },
        }
        Ok(())
    }

    fn source_action(&mut self, grant: &Grant, action: Action, local: bool) -> Result<()> {
        self.apply_source_action(grant, action, local, None)
    }

    fn apply_source_action(
        &mut self,
        grant: &Grant,
        action: Action,
        local: bool,
        text: Option<String>,
    ) -> Result<()> {
        let source = match &action {
            Action::Search { source, .. } | Action::Read { source, .. } => source,
            _ => bail!("invalid source action"),
        };
        ensure!(grant.sources.contains_key(source), "source not authorized");
        if self.delivery.is_some() {
            ensure!(
                grant.replies.needs(self, &action),
                "reply no longer authorized"
            );
        }
        self.charge(grant)?;
        let read_text = || text.map_or_else(|| grant.text(source), Ok);
        let result = match &action {
            Action::Search { query, .. } if query.len() > Grant::MAX_QUERY_BYTES => {
                self.reject_proposal(
                    "search",
                    &format!(
                        "Search skipped ({} UTF-8 bytes). Use a term of at most {} UTF-8 bytes or report the gap.",
                        query.len(), Grant::MAX_QUERY_BYTES
                    ),
                );
                return Ok(());
            }
            Action::Search { query, .. } => Grant::search_text(&read_text()?, query)?,
            Action::Read { source, start, end } => {
                grant.read_text(self, source.clone(), *start, *end, read_text()?)?
            }
            _ => unreachable!(),
        };
        self.actions.push(json!({"action":action,"result":result,"at":Local::now(),"origin":if local {"caller"}else{"planner"}}));
        Ok(())
    }

    async fn step(&mut self, dir: &Path, phase: &str, drive: &mut Drive) -> Result<Value> {
        let grant = self.authorize(dir)?;
        ensure!(self.stopped.is_none(), "session closed");
        ensure!(
            !drive.local || matches!(phase, "cards" | "plan" | "search" | "read"),
            "local inspection cannot run model roles"
        );
        if self.delivery.is_some() {
            return Ok(json!({
                "action": null,
                "waiting": false,
                "pause": false,
                "terminal": self.delivery.as_ref().map(delivery_outcome),
            }));
        }
        let before = (self.actions.len(), self.windows.len(), self.handles.len());
        let mut selected = None;
        let mut pause = false;
        match phase {
            "cards" => {
                self.selection = roles::cards(dir, self, &grant).await?;
                pause = drive.local;
            }
            "plan" => {
                if drive.local {
                    self.pending = Some(drive.manual.take().context("missing local read")?);
                } else if self.handoff.is_none() && self.spent >= grant.budget {
                    // No charged planner call beyond the original action budget.
                } else {
                    Box::pin(self.request_drive(dir, &grant, Role::Planner, drive)).await?;
                    if self.block_duplicate() {
                        selected = Some("plan");
                    }
                }
                if let Some(action) = &self.pending {
                    selected = Some(match action {
                        Action::Search { .. } => "search",
                        Action::Read { .. } => "read",
                        Action::Judge { .. } => "judge",
                        Action::Finish { .. } => "finish",
                    });
                }
            }
            "judge" => {
                let Some(Action::Judge {
                    cite, context_refs, ..
                }) = &self.pending
                else {
                    bail!("missing judgment target")
                };
                if !grant.verify(self, cite)?
                    || context_refs.iter().any(|id| !self.windows.contains_key(id))
                {
                    self.pending = None;
                    self.reject_proposal(
                        "judge",
                        "judgment needs verified references and an exact original quote",
                    );
                } else {
                    Box::pin(self.request_drive(dir, &grant, Role::Decision, drive)).await?;
                }
            }
            "search" | "read" => {
                let action = self.pending.take().context("missing action")?;
                if let (Some(library), Action::Search { source, query }) = (&grant.library, &action)
                {
                    ensure!(source == &library.collection, "source not authorized");
                    self.charge(&grant)?;
                    let cutoff = grant.as_of.unwrap_or(self.clock).min(self.clock);
                    let result = if query.trim().is_empty() || query.len() > Grant::MAX_QUERY_BYTES
                    {
                        json!({"gap":"Use a nonblank search term of at most 256 UTF-8 bytes"})
                    } else {
                        library
                            .discover(self, query, cutoff)
                            .await
                            .unwrap_or_else(|_| json!({"hits":[],"gap":evidence::library::GAP}))
                    };
                    self.actions.push(json!({"action":action,"result":result,"at":Local::now(),"origin":if drive.local {"caller"}else{"planner"}}));
                } else {
                    ensure!(self.spent < grant.budget, "research budget exhausted");
                    let text = match &action {
                        Action::Search { query, .. } if query.len() > Grant::MAX_QUERY_BYTES => {
                            None
                        }
                        Action::Search { source, .. } | Action::Read { source, .. } => {
                            Some(grant.action_text(source).await?)
                        }
                        _ => bail!("invalid source action"),
                    };
                    self.apply_source_action(&grant, action, drive.local, text)?;
                }
                pause = drive.local;
            }
            "finish" => {
                let Some(Action::Finish { findings, gaps }) = self.pending.take() else {
                    bail!("missing delivery")
                };
                self.finish(&grant, findings, gaps)?;
            }
            _ => bail!("unknown durable phase"),
        }
        if !drive.local && matches!(phase, "search" | "read" | "judge") {
            self.track_gain(before.0, before.1, before.2);
        }
        if !drive.local
            && self.delivery.is_none()
            && self.handoff.is_none()
            && (self.stop_reason.is_some() || self.spent >= grant.budget)
            && !matches!(self.pending, Some(Action::Finish { .. }))
        {
            Box::pin(self.converge(dir, &grant, drive)).await?;
        }
        Ok(
            json!({"action":selected,"waiting":self.handoff.is_some(),"pause":pause,"terminal":self.delivery.as_ref().map(delivery_outcome)}),
        )
    }
}

fn finish_rejection_category(reason: &str) -> &'static str {
    match reason {
        "no findings or gaps" => "finish_empty",
        "uncited or unqualified finding" => "finish_unqualified",
        "use only read references and exact quotes up to 800 bytes" => "finish_unverified_citation",
        "reduce delivery to 12288 bytes" => "finish_too_large",
        FINISH_REQUIRED_JUDGMENT => "finish_judgment_required",
        FINISH_CONFLICT_JUDGMENT => "finish_conflict_judgment_required",
        FINISH_JUDGMENT_CONTRADICTED => "finish_judgment_contradicted",
        FINISH_JUDGMENT_INSUFFICIENT => "finish_judgment_insufficient",
        FINISH_JUDGMENT_IRRELEVANT => "finish_judgment_irrelevant",
        FINISH_JUDGMENT_UNSUPPORTED => "finish_judgment_unsupported",
        _ => "finish_rejected",
    }
}

fn delivery_outcome(delivery: &Value) -> &'static str {
    if delivery["findings"].as_array().is_none_or(Vec::is_empty) {
        "unresolved"
    } else if delivery["gaps"].as_array().is_some_and(|g| !g.is_empty()) {
        "partial"
    } else {
        "delivered"
    }
}

struct ModelCall<'a> {
    profile: &'a ProfileConfig,
    secrets: &'a SecretStore,
    timeout: std::time::Duration,
}

#[derive(Default)]
struct Drive {
    local: bool,
    manual: Option<Action>,
    answer: Option<Value>,
    cancel: bool,
    #[cfg(test)]
    gateway: Option<(ProfileConfig, SecretStore)>,
    #[cfg(test)]
    timeout: Option<std::time::Duration>,
}

fn take_gateway(drive: &Drive) -> Option<(ProfileConfig, SecretStore)> {
    #[cfg(test)]
    {
        drive.gateway.clone()
    }
    #[cfg(not(test))]
    {
        let _ = drive;
        None
    }
}

fn drive_timeout(drive: &Drive) -> std::time::Duration {
    #[cfg(test)]
    {
        drive.timeout.unwrap_or(roles::CALL_TIMEOUT)
    }
    #[cfg(not(test))]
    {
        let _ = drive;
        roles::CALL_TIMEOUT
    }
}

const WAIT_LIMIT: std::time::Duration = std::time::Duration::from_secs(15);

// A synchronous file read can outlive its deadline. Keep all writes on the lock
// holder and avoid Tokio's blocking pool, which runtime shutdown would join.
async fn delivered_read(dir: &Path, mut run: Run, action: Action) -> Result<Value> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let folder = dir.to_owned();
    std::thread::Builder::new().spawn(move || {
        let mut revoked = false;
        let result = (|| -> Result<_> {
            let grant = run.check_access(&folder, || revoked = true)?;
            if grant.library.is_some() {
                ensure!(matches!(&action, Action::Read {source,..} if grant.sources.contains_key(source)), "source not authorized");
            }
            let needed = run.stopped.is_none() && grant.replies.needs(&run, &action);
            let output = if needed {
                run.source_action(&grant, action, true)?;
                json!({"id":run.id,"result":run.actions.last().context("missing read")?["result"]})
            } else {
                run.status(&grant)?
            };
            let current = run.check_access(&folder, || revoked = true)?;
            ensure!(
                current.replies == grant.replies,
                "reply authorization changed"
            );
            Ok((output, needed.then_some(run)))
        })();
        let _ = tx.send((result, revoked));
    })?;
    let (result, revoked) = tokio::time::timeout(WAIT_LIMIT, rx)
        .await
        .context("research read timed out")??;
    if revoked {
        Run::revoke(dir);
    }
    let (output, updated) = result?;
    ensure!(!dir.join("cancelled").try_exists()?, "research cancelled");
    if let Some(updated) = updated {
        updated.save(dir)?;
    }
    Ok(output)
}

async fn drive(dir: &Path, run: &mut Run, mut drive: Drive) -> Result<()> {
    let limit = if drive.cancel {
        WAIT_LIMIT
    } else {
        progress::wall_limit(&run.authorize(dir)?)
    };
    let result = tokio::time::timeout(limit, Box::pin(drive_pi(dir, run, &mut drive))).await;
    Box::pin(settle_drive(dir, run, &drive, result)).await
}

async fn settle_drive(
    dir: &Path,
    run: &mut Run,
    drive: &Drive,
    result: Result<Result<()>, tokio::time::error::Elapsed>,
) -> Result<()> {
    let error = match result {
        Ok(Ok(())) => return Ok(()),
        Ok(Err(error)) => error,
        Err(error) => error.into(),
    };
    if drive.cancel
        || run.stopped.is_some()
        || run.delivery.is_some()
        || run.handoff.is_some()
        || !error.is::<tokio::time::error::Elapsed>()
    {
        return Err(error);
    }
    Box::pin(wall_timeout(dir, run, drive)).await
}

async fn wall_timeout(dir: &Path, run: &mut Run, drive: &Drive) -> Result<()> {
    let grant = run.authorize(dir)?;
    run.stop_reason = Some("wall_timeout".into());
    if let Some(ticket) = run.in_flight.take() {
        run.receipts
            .push(json!({"event":"interrupted","ticket":ticket}));
    }
    let result = Box::pin(run.converge(dir, &grant, drive)).await;
    if let Err(error) = &result {
        run.stopped = Some(error.to_string());
    }
    run.save(dir)?;
    result
}

async fn send_pi(pipe: &mut tokio::process::ChildStdin, value: &Value) -> Result<()> {
    tokio::time::timeout(WAIT_LIMIT, pipe.write_all(format!("{value}\n").as_bytes())).await??;
    Ok(())
}

async fn drive_pi(dir: &Path, run: &mut Run, drive: &mut Drive) -> Result<()> {
    let runtime = std::env::var_os("WRR_PI_RUNTIME")
        .context("set WRR_PI_RUNTIME to a project containing pi-durable 1.10.0")?;
    let planner = if drive.cancel {
        String::new()
    } else {
        run.authorize(dir)?.planner
    };
    let node = wrr::profile::resolve_binary("node")
        .context("Node.js unavailable")?
        .canonicalize()?;
    let mut child = tokio::process::Command::new(node)
        .env_clear()
        .env("HOME", dir)
        .current_dir(runtime)
        .args(["--input-type=module", "-e", include_str!("session.mjs")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("cannot start Node in WRR_PI_RUNTIME")?;
    let mut pipe = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let init = json!({"run":run.id,"database":dir.join("pi.sqlite"),"planner":planner,"instructions":roles::INSTRUCTIONS,"cancel":drive.cancel});
    send_pi(&mut pipe, &init).await?;
    loop {
        let line = tokio::time::timeout(WAIT_LIMIT, lines.next_line())
            .await??
            .context("Pi session interrupted")?;
        let event: Value = serde_json::from_str(&line)?;
        if event["settled"].is_string() {
            drop(pipe);
            let status = match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                child.wait(),
            )
            .await
            {
                Ok(status) => status?,
                Err(timeout) => {
                    child.kill().await?;
                    return Err(timeout.into());
                }
            };
            ensure!(status.success(), "Pi session did not close");
            return Ok(());
        }
        ensure!(!drive.cancel && event["run"] == run.id, "unexpected Pi run");
        let seq = event["seq"].as_u64().context("missing Pi checkpoint")?;
        if seq == run.seq {
            ensure!(
                run.in_flight.is_none(),
                "unconfirmed action requires reconciliation"
            );
            let phase = event["phase"].as_str().context("missing Pi phase")?;
            run.last = match Box::pin(run.step(dir, phase, drive)).await {
                Ok(value) => value,
                Err(error) => {
                    run.stopped = Some(error.to_string());
                    json!({"terminal":"stopped"})
                }
            };
            run.seq += 1;
            run.save(dir)?;
        } else {
            ensure!(seq + 1 == run.seq, "Pi checkpoint mismatch");
            // The previous process may have saved the receipt immediately before Pi parked.
            // Replay the receipt, then consume this invocation's authorized input exactly once.
            if (run.last["waiting"] == true && drive.answer.is_some()) || run.last["pause"] == true
            {
                let mut replay = run.last.clone();
                replay["continue_after_replay"] = json!(true);
                send_pi(&mut pipe, &replay).await?;
                continue;
            }
        }
        send_pi(&mut pipe, &run.last).await?;
    }
}

pub(super) async fn run(args: Args) -> Result<()> {
    use Command::*;
    let root = cache_root().join("research");
    let id = match &args.command {
        Start { .. } => uuid(),
        Resume { id }
        | Search { id, .. }
        | Read { id, .. }
        | Status { id }
        | Audit { id }
        | Cite { id, .. }
        | Accept { id, .. }
        | Answer { id, .. }
        | Cancel { id } => Uuid::parse_str(id)?.to_string(),
    };
    let dir = root.join(&id);
    if matches!(args.command, Start { .. }) {
        fs::create_dir_all(&root)?;
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
    }
    ensure!(dir.is_dir() && !dir.is_symlink(), "unknown session");
    let dir = dir.canonicalize()?;
    let cancelled = dir.join("cancelled");
    if matches!(args.command, Cancel { .. }) {
        atomic_write_bytes(&cancelled, b"cancelled")?;
    }
    let _lock = if matches!(args.command, Status { .. } | Cancel { .. }) {
        wrr::session::acquire_file_lock_timeout(&dir.join("lock"))?
    } else {
        acquire_file_lock(&dir.join("lock"))?
    };
    let load =
        || -> Result<Run> { Ok(serde_json::from_slice(&fs::read(dir.join("state.json"))?)?) };
    if matches!(args.command, Cancel { .. }) {
        let mut run = load()?;
        ensure!(run.id == id, "session scope mismatch");
        let result = Box::pin(drive(
            &dir,
            &mut run,
            Drive {
                cancel: true,
                ..Drive::default()
            },
        ))
        .await;
        let settings = notify::Settings::load(&run);
        let budget = run.budget_limit;
        Box::pin(notify::emit(&dir, &mut run, budget, &settings)).await;
        result?;
        println!("{}", json!({"id":id,"cancelled":true}));
        return Ok(());
    }
    let path = args.grant.context("--grant is required")?;
    let path = if path.exists() {
        path.canonicalize()?
    } else {
        std::path::absolute(path)?
    };
    let mut run = if let Start { goal, .. } = &args.command {
        Run::new(id.clone(), goal.clone(), path.clone())?
    } else {
        load()?
    };
    ensure!(run.id == id && run.grant == path, "session scope mismatch");
    if run.delivery.is_some() {
        if let Read {
            source, start, end, ..
        } = args.command
        {
            let action = Action::Read { source, start, end };
            println!("{}", delivered_read(&dir, run, action).await?);
            return Ok(());
        }
    }
    let grant = run.authorize(&dir)?;
    run.budget_limit = grant.budget;
    let mut output = None;
    let mut mode = Drive::default();
    let mut execute = true;
    let accepting = matches!(args.command, Accept { .. });
    match args.command {
        Start { prepare, .. } => {
            ensure!(
                prepare || grant.allow_models,
                "models disabled, use --prepare for local evidence"
            );
            mode.local = prepare;
            run.save(&dir)?;
            eprintln!("research {}", run.id);
        }
        Search { source, query, .. } => {
            mode.local = true;
            mode.manual = Some(Action::Search { source, query });
        }
        Read {
            source, start, end, ..
        } => {
            mode.local = true;
            mode.manual = Some(Action::Read { source, start, end });
        }
        Status { .. } => execute = false,
        Audit { .. } => {
            execute = false;
            output = Some(
                json!({"id":id,"selection":run.selection,"receipts":run.receipts,"actions":run.actions,"spent":run.spent}),
            );
        }
        Cite { reference, .. } => {
            execute = false;
            output = Some(grant.inspect(&run, &reference)?);
        }
        Accept { ticket, .. } | Answer { ticket, .. } => {
            ensure!(
                run.stopped.is_none() && run.delivery.is_none() && run.in_flight.is_none(),
                "session closed"
            );
            let h = run
                .handoff
                .as_mut()
                .filter(|h| h.ticket == ticket)
                .context("inactive ticket")?;
            let role = h.role;
            if accepting {
                execute = false;
                if !h.accepted {
                    h.accepted = true;
                    run.receipts
                        .push(json!({"event":"accepted","ticket":ticket,"role":role}));
                    run.save(&dir)?;
                }
                output =
                    Some(json!({"role":role,"ticket":ticket,"request":role.request(&run,&grant)?}));
            } else {
                ensure!(h.accepted, "accept the role before answering");
                mode.answer = Some(serde_json::from_reader(std::io::stdin().lock())?);
            }
        }
        Resume { .. } => {
            if !grant.allow_models {
                // A process may have exited before the first checkpoint or during a local read.
                mode.local = true;
                execute = run.seq == 0 || run.pending.is_some();
            }
        }
        Cancel { .. } => unreachable!(),
    }
    if execute
        && run.stopped.is_none()
        && run.delivery.is_none()
        && run.in_flight.is_none()
        && (run.handoff.is_none() || mode.answer.is_some())
    {
        let manual = mode.manual.is_some();
        if manual {
            ensure!(
                run.pending.is_none() && run.last["pause"] == true,
                "session not parked for local inspection"
            );
        }
        let result = Box::pin(drive(&dir, &mut run, mode)).await;
        if run.delivery.is_some() || run.stopped.is_some() || run.handoff.is_some() {
            let settings = notify::Settings::load(&run);
            Box::pin(notify::emit(&dir, &mut run, grant.budget, &settings)).await;
        }
        result?;
        if manual && run.stopped.is_none() {
            let entry = run.actions.last().context("missing action")?;
            output = Some(json!({"id":id,"result":entry.get("result").unwrap_or(entry)}));
        }
    }
    let output = match output {
        Some(value) => value,
        // A single drive can discover handles and read them after the initial authorization.
        None if grant.library.is_some() && grant.sources.len() != run.handles.len() => {
            run.status(&run.authorize(&dir)?)?
        }
        None => run.status(&grant)?,
    };
    run.recheck_replies(&dir, &grant)?;
    println!("{output}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn verified_finding_survives_an_unresolved_gap() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let file = dir.join("source");
        let line = "Weekdays: opens at 09:00";
        fs::write(&file, format!("Hours\n{line}"))?;
        let path = dir.join("grant");
        fs::write(
            &path,
            json!({"owner":"test","expires":"2099-01-01T00:00:00Z","budget":2,
            "sources":{"doc":{"collection":"manual","path":file,"description":"hours",
                "available_at":"2020-01-01T00:00:00Z","disclose":true}}})
            .to_string(),
        )?;
        let claim = "Opens at 09:00";
        for (gaps, outcome) in [
            (vec![], "delivered"),
            (vec!["Holiday hours unknown".to_owned()], "partial"),
        ] {
            let mut run = Run::new(uuid(), "Opening hours?".into(), path.clone())?;
            let grant = run.authorize(&dir)?;
            let read = grant.read(&mut run, "doc".into(), 2, 2)?;
            let reference = read["reference"].as_str().unwrap();
            run.pending = Some(Action::Finish {
                findings: vec![Finding {
                    claim: claim.into(),
                    conditions: "Weekdays".into(),
                    support: vec![Citation {
                        reference: reference.into(),
                        quote: line.into(),
                    }],
                    counterexamples: vec![],
                }],
                gaps: gaps.clone(),
            });
            run.step(&dir, "finish", &mut Drive::default()).await?;
            let status = run.status(&grant)?;
            assert_eq!(status["outcome"], outcome);
            assert!(status.get("as_of").is_none());
            assert!(grant.inspect(&run, reference)?.get("as_of").is_none());
            let delivery = &status["delivery"];
            assert_eq!(delivery["gaps"], json!(gaps));
            let finding = &delivery["findings"][0];
            assert_eq!(finding["claim"], claim);
            assert_eq!(finding["conditions"], "Weekdays");
            let cite = &finding["support"][0];
            assert_eq!(cite["reference"], reference);
            assert_eq!(cite["quote"], line);
            assert_eq!(
                grant.inspect(&run, cite["reference"].as_str().unwrap())?["text"],
                line
            );
        }
        Ok(())
    }

    #[test]
    fn cutoff_survives_delivery_and_original_lookup() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let path = dir.join("grant");
        let cutoff = "2024-05-01T00:00:00+08:00";
        let mut sources = json!({});
        for (id, collection, at, text) in [
            (
                "first",
                "archive",
                "2019-02-01T00:00:00Z",
                "2019-01-30 首发",
            ),
            (
                "copy",
                "news",
                "2024-04-30T16:00:00Z",
                "转载 2019-01-30 首发",
            ),
            ("log", "lab", "2024-04-30T15:00:00Z", "2024-04-21 使用记录"),
            ("note", "lab", "2024-04-30T14:00:00Z", "使用记录，日期未知"),
        ] {
            fs::write(dir.join(id), text)?;
            sources[id] = json!({"collection":collection,"path":dir.join(id),"description":id,
                "available_at":at,"disclose":true});
        }
        let mut policy = json!({"owner":"test","expires":"2099-01-01T00:00:00Z","budget":5,
            "allow_models":true,"as_of":cutoff,"sources":sources});
        fs::write(&path, policy.to_string())?;
        let goal = "何时首发，近期是否仍在用？";
        let mut run = Run::new(uuid(), goal.into(), path.clone())?;
        let grant = run.authorize(&dir)?;
        for id in ["first", "copy", "log", "note"] {
            let read = Action::Read {
                source: id.into(),
                start: 1,
                end: 1,
            };
            run.source_action(&grant, read, false)?;
        }
        let request = Role::Planner.request(&run, &grant)?;
        let ctx: Value = serde_json::from_str(request["messages"][1]["content"].as_str().unwrap())?;
        assert_eq!(ctx["goal"], goal);
        assert_eq!(ctx["as_of"], cutoff);
        assert_eq!(ctx["clock"], json!(run.clock));
        assert_eq!(ctx["evidence"]["copy@1-1"], "转载 2019-01-30 首发");
        assert_eq!(ctx["evidence"]["note@1-1"], "使用记录，日期未知");
        assert_eq!(run.status(&grant)?["partial"]["as_of"], cutoff);
        let findings = serde_json::from_value(json!([
            {"claim":"首发","conditions":"2019-01-30","counterexamples":[],
             "support":[{"reference":"first@1-1","quote":"2019-01-30 首发"}]},
            {"claim":"使用","conditions":"2024-04-21","counterexamples":[],
             "support":[{"reference":"log@1-1","quote":"2024-04-21 使用记录"}]}
        ]))?;
        run.finish(&grant, findings, vec![])?;
        let status = run.status(&grant)?;
        assert_eq!(status["outcome"], "delivered");
        assert_eq!(status["as_of"], cutoff);
        assert_eq!(status["clock"], ctx["clock"]);
        assert_eq!(
            status["source_counts"][0],
            json!({"findings":[0],"known":0,"independent":0,"unknown":true})
        );
        for (reference, window) in &run.windows {
            let original = grant.inspect(&run, reference)?;
            assert_eq!(original["as_of"], cutoff);
            assert_eq!(original["clock"], ctx["clock"]);
            assert_eq!(original["text"], ctx["evidence"][reference]);
            assert!(original.get("path").is_none());
            for field in ["group", "version", "published_at", "updated_at"] {
                assert!(original[field].is_null());
            }
            let source = &policy["sources"][&window.source];
            assert_eq!(
                ctx["sources"][&window.source]["available_at"],
                source["available_at"]
            );
            assert_eq!(original["available_at"], source["available_at"]);
            assert_eq!(original["collection"], source["collection"]);
        }
        assert_eq!(run.spent, 4);
        policy["sources"]["copy"]["available_at"] = json!("2024-04-30T16:00:01Z");
        fs::write(&path, policy.to_string())?;
        let late = Run::new(uuid(), goal.into(), path)?;
        assert_eq!(
            Grant::load(&late.grant, &late).err().unwrap().to_string(),
            "source outside time window"
        );
        Ok(())
    }

    #[test]
    fn planner_reuses_checked_originals_without_copying_replies() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let source = dir.join("manual");
        let replies = dir.join("cleared");
        let path = dir.join("grant");
        let at = "2020-01-01T00:00:00Z";
        fs::write(&source, "Imports work\nOffline import failed")?;
        fs::write(
            &path,
            json!({"owner":"lab","expires":"2099-01-01T00:00:00Z","budget":4,"allow_models":true,
            "reply_review":{"collection":"review","version":"A","path":replies},
            "sources":{"doc":{"collection":"manual","path":source,"description":"test",
            "available_at":at,"disclose":true}}})
            .to_string(),
        )?;
        let mut run = Run::new(uuid(), "Features?".into(), path)?;
        let empty = run.authorize(&dir)?;
        let plan = |run: &Run, grant: &Grant| -> Result<Value> {
            let payload = Role::Planner.request(run, grant)?;
            Ok(serde_json::from_str(
                payload["messages"][1]["content"].as_str().unwrap(),
            )?)
        };
        let fact = json!({"excerpt":"private report","at":at,"conditions":"private scope","kind":{"fact":{
            "source":"doc","start":2,"end":2,"quote":"Offline import failed",
            "counter_to":{"claim":"Imports work","conditions":"offline"}}}});
        let mut lead = fact.clone();
        lead["kind"]["fact"] = json!({"source":"doc","start":1,"end":1,"quote":"Imports work"});
        fs::write(
            &replies,
            json!([{"owner":"lab","goal":"Features?","version":"A","disclose":true,
                "available_at":at,"items":[fact,lead,fact]}])
            .to_string(),
        )?;
        let grant = run.authorize(&dir)?;
        let baseline = plan(&run, &empty)?;
        assert!(baseline.get("unread_originals").is_none());
        let unread = plan(&run, &grant)?;
        assert_eq!(
            unread["unread_originals"]["windows"],
            json!([{"source":"doc","start":1,"end":1},{"source":"doc","start":2,"end":2}])
        );
        assert!(unread.get("known_originals").is_none());
        assert_eq!(unread["evidence"], json!({}));
        assert_eq!(unread["history"], json!([]));
        assert_eq!(unread["remaining_actions"], baseline["remaining_actions"]);
        let serialized = unread.to_string();
        for private in [
            "private report",
            "private scope",
            "Imports work",
            "offline",
            "Offline import failed",
        ] {
            assert!(!serialized.contains(private));
        }
        for line in [1, 2] {
            run.source_action(
                &grant,
                Action::Read {
                    source: "doc".into(),
                    start: line,
                    end: line,
                },
                true,
            )?;
        }
        run.source_action(
            &grant,
            Action::Search {
                source: "doc".into(),
                query: "online".into(),
            },
            false,
        )?;
        let context = plan(&run, &grant)?;
        assert_eq!(
            context["known_originals"]["by_origin"],
            json!([{"doc@1-1":false,"doc@2-2":true}])
        );
        assert!(context.get("unread_originals").is_none());
        assert_eq!(context["history"][2]["action"]["query"], "online");
        assert_eq!(context["evidence"]["doc@2-2"], "Offline import failed");
        assert_eq!(context["remaining_actions"], 0);
        for text in [context.to_string(), serde_json::to_string(&run)?] {
            assert!(!text.contains("private report"));
            assert!(!text.contains("private scope"));
        }
        fs::write(&replies, "[]")?;
        assert!(run.recheck_replies(&dir, &grant).is_err());
        assert_eq!(plan(&run, &run.authorize(&dir)?)?, plan(&run, &empty)?);
        run.charge(&grant)?;
        assert!(plan(&run, &grant).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn delivery_limit_preserves_the_claim_and_both_originals() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let file = dir.join("source");
        let support = "可用".repeat(110);
        let full = format!("{}{support}", "甲".repeat(40));
        let contrary = "不可用".repeat(86);
        fs::write(&file, format!("{full}\n乙{contrary}"))?;
        let path = dir.join("grant");
        fs::write(
            &path,
            json!({"owner":"test","expires":"2099-01-01T00:00:00Z","budget":2,
            "sources":{"doc":{"collection":"manual","path":file,"description":"test",
                "available_at":"2020-01-01T00:00:00Z","disclose":true}}})
            .to_string(),
        )?;
        let mut run = Run::new(uuid(), "Features?".into(), path)?;
        let grant = run.authorize(&dir)?;
        for start in [1, 2] {
            run.source_action(
                &grant,
                Action::Read {
                    source: "doc".into(),
                    start,
                    end: start,
                },
                false,
            )?;
        }
        let mut finding = json!({"claim":"可用","conditions":"离线",
            "support":[{"reference":"doc@1-1","quote":support}],
            "counterexamples":[{"reference":"doc@2-2","quote":contrary}]});
        let gaps = vec!["版本未知"];
        let size = json!({"findings":[finding],"gaps":gaps}).to_string().len();
        let padding = 12288 - size;
        finding["claim"] = json!(format!(
            "可用{}{}",
            "例".repeat(padding / 3),
            "x".repeat(padding % 3)
        ));
        for over in [false, true] {
            if over {
                finding["support"][0]["quote"] = json!(full);
                assert!(finding.to_string().len() > 12288);
            }
            run.delivery = None;
            run.pending = Some(serde_json::from_value(
                json!({"action":"finish","findings":[finding],"gaps":gaps}),
            )?);
            run.step(&dir, "finish", &mut Drive::default()).await?;
            let status = run.status(&run.authorize(&dir)?)?;
            let delivery = &status["delivery"];
            assert_eq!(status["outcome"], "partial");
            assert_eq!(status["spent"], 2);
            assert_eq!(delivery["gaps"], json!(gaps));
            let shown = &delivery["findings"][0];
            assert_eq!(shown["claim"], finding["claim"]);
            assert_eq!(shown["conditions"], finding["conditions"]);
            if over {
                assert!(delivery.to_string().len() <= 12288);
                assert_eq!(delivery["omitted"], true);
            } else {
                assert_eq!(delivery.to_string().len(), 12288);
                assert_eq!(shown, &finding);
            }
            for (key, text) in [
                ("support", full.clone()),
                ("counterexamples", format!("乙{contrary}")),
            ] {
                let cite = &shown[key][0];
                let original = run
                    .authorize(&dir)?
                    .inspect(&run, cite["reference"].as_str().unwrap())?;
                assert_eq!(original["text"], text);
                if over {
                    let range = &cite["quote_bytes"];
                    let start = range[0].as_u64().unwrap() as usize;
                    let end = range[1].as_u64().unwrap() as usize;
                    assert_eq!(&text[start..end], finding[key][0]["quote"]);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn malformed_attribution_does_not_echo_private_values() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let path = dir.join("grant");
        fs::write(&path,json!({"owner":"lab","expires":"2099-01-01T00:00:00Z","budget":3,
            "sources":{"doc":{"path":dir.join("doc"),"collection":"lab","description":"test","disclose":true,
            "available_at":"2020-01-01T00:00:00Z","attribution":{"independent":"private-source"}}}}).to_string())?;
        let run = Run::new(uuid(), "test".into(), path)?;
        let error = run
            .authorize(&dir)
            .err()
            .context("malformed grant accepted")?;
        assert!(!format!("{error:#}").contains("private-source"));
        Ok(())
    }

    #[test]
    fn source_counts_combine_repeated_claims_only_in_the_same_scope() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let path = dir.join("grant");
        let mut sources = json!({});
        for alias in ["a", "b", "c"] {
            fs::write(dir.join(alias), "works")?;
            sources[alias] = json!({"path":dir.join(alias),"collection":"lab","description":"test","disclose":true,
                "available_at":"2020-01-01T00:00:00Z","attribution":{"source":alias,"independent":true,"disclose":["group","independent"]}});
        }
        fs::write(
            &path,
            json!({"owner":"lab","expires":"2099-01-01T00:00:00Z","budget":3,"sources":sources})
                .to_string(),
        )?;
        let mut run = Run::new(uuid(), "test".into(), path)?;
        let grant = run.authorize(&dir)?;
        for alias in ["a", "b", "c"] {
            run.source_action(
                &grant,
                Action::Read {
                    source: alias.into(),
                    start: 1,
                    end: 1,
                },
                true,
            )?;
        }
        let findings = [
            ("offline", "a"),
            ("online", "c"),
            ("offline", "b"),
            ("offline", "a"),
        ]
        .into_iter()
        .map(|(condition, alias)| Finding {
            claim: "works".into(),
            conditions: condition.into(),
            support: vec![Citation {
                reference: format!("{alias}@1-1"),
                quote: "works".into(),
            }],
            counterexamples: vec![],
        })
        .collect();
        run.finish(&grant, findings, vec![])?;
        assert_eq!(
            run.status(&grant)?["source_counts"],
            json!([
            {"findings":[0,2,3],"known":2,"independent":2,"unknown":false},
            {"findings":[1],"known":1,"independent":1,"unknown":false}])
        );
        Ok(())
    }

    #[test]
    fn identical_reply_corrections_preserve_each_verified_version() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let path = dir.join("grant");
        let replies = dir.join("replies");
        let at = "2020-01-01T00:00:00Z";
        let mut sources = json!({});
        let mut items = Vec::new();
        for (alias, group) in [
            ("base", "A"),
            ("copy", "A"),
            ("update", "A"),
            ("field", "B"),
        ] {
            fs::write(
                dir.join(alias),
                if alias == "base" { "works" } else { "fails" },
            )?;
            sources[alias] = json!({"path":dir.join(alias),"collection":"lab","description":"test","disclose":true,
                "available_at":at,"attribution":{"source":group,"independent":true,"disclose":["group","independent"]}});
            if alias != "base" {
                items.push(json!({"excerpt":"correction","at":at,"conditions":"offline","kind":{"fact":{
                    "source":alias,"start":1,"end":1,"quote":"fails","counter_to":{"claim":"works","conditions":"offline"}}}}));
            }
        }
        fs::write(
            &path,
            json!({"owner":"lab","expires":"2099-01-01T00:00:00Z","budget":4,"sources":sources,
            "reply_review":{"collection":"lab","version":"A","path":replies}})
            .to_string(),
        )?;
        let mut run = Run::new(uuid(), "test".into(), path)?;
        let grant = run.authorize(&dir)?;
        for alias in ["base", "copy", "update", "field"] {
            run.source_action(
                &grant,
                Action::Read {
                    source: alias.into(),
                    start: 1,
                    end: 1,
                },
                true,
            )?;
        }
        run.finish(&grant,serde_json::from_value(json!([{"claim":"works","conditions":"offline","support":[{"reference":"base@1-1","quote":"works"}],"counterexamples":[]}]))?,vec![])?;
        let base = run.status(&grant)?;
        fs::write(&replies,json!([{"owner":"lab","goal":"test","version":"A","disclose":true,"available_at":at,"items":items}]).to_string())?;
        let updated = run.status(&run.authorize(&dir)?)?;
        assert_eq!(updated["source_counts"][0]["independent"], 2);
        assert_eq!(
            updated["delivery"]["findings"][0]["counterexamples"],
            json!([
            {"reference":"copy@1-1","quote":"fails"},{"reference":"update@1-1","quote":"fails"},{"reference":"field@1-1","quote":"fails"}])
        );
        assert_eq!(updated["outcome"], "partial");
        fs::write(&replies, "[]")?;
        assert_eq!(run.status(&run.authorize(&dir)?)?, base);
        Ok(())
    }

    #[tokio::test]
    async fn late_counterexample_is_scoped_and_revocable() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let source = dir.join("manual");
        let replies = dir.join("cleared");
        let path = dir.join("grant");
        let at = "2020-01-01T00:00:00Z";
        fs::write(&source, "Imports work\nExports work\nOffline import failed")?;
        fs::write(
            &path,
            json!({"owner":"lab","expires":"2099-01-01T00:00:00Z","budget":3,
            "reply_review":{"collection":"lab","version":"A","path":replies},
            "sources":{"doc":{"collection":"manual","path":source,"description":"test",
            "available_at":at,"disclose":true}}})
            .to_string(),
        )?;
        let mut run = Run::new(uuid(), "Features?".into(), path)?;
        let grant = run.authorize(&dir)?;
        grant.read(&mut run, "doc".into(), 1, 2)?;
        let findings = [
            ("Imports work", "offline"),
            ("Exports work", "offline"),
            ("Imports work", "online"),
        ]
        .into_iter()
        .map(|(claim, conditions)| Finding {
            claim: claim.into(),
            conditions: conditions.into(),
            support: vec![Citation {
                reference: "doc@1-2".into(),
                quote: claim.into(),
            }],
            counterexamples: vec![],
        })
        .collect();
        run.pending = Some(Action::Finish {
            findings,
            gaps: vec![],
        });
        run.step(&dir, "finish", &mut Drive::default()).await?;
        let base = run.status(&grant)?;
        assert_eq!(base["outcome"], "delivered");
        assert!(base.get("reply_warning").is_none());
        for invalid in ["x".repeat(8193), "[broken".into(), "[{}]".into()] {
            fs::write(&replies, invalid)?;
            let mut status = run.status(&run.authorize(&dir)?)?;
            assert!(status
                .as_object_mut()
                .unwrap()
                .remove("reply_warning")
                .is_some());
            assert_eq!(status, base);
        }
        let fact = json!({"excerpt":"contrary report","at":at,"conditions":"offline","kind":{"fact":{
            "source":"doc","start":3,"end":3,"quote":"Offline import failed",
            "counter_to":{"claim":"Imports work","conditions":"offline"}}}});
        let mut record = json!({"owner":"lab","goal":"Features?","version":"A","disclose":true,
            "available_at":at,"items":[fact,{"excerpt":"invalid sibling"},fact]});
        fs::write(&replies, json!([record]).to_string())?;
        let pending = run.status(&run.authorize(&dir)?)?;
        assert_eq!(
            pending["delivery"]["findings"],
            base["delivery"]["findings"]
        );
        assert_eq!(pending["outcome"], "partial");
        assert!(pending["reply_warning"].is_string());
        assert!(!pending.to_string().contains("invalid sibling"));
        let read = || Action::Read {
            source: "doc".into(),
            start: 3,
            end: 3,
        };
        let output = delivered_read(&dir, run, read()).await?;
        assert_eq!(output["result"]["reference"], "doc@3-3");
        let saved = fs::read(dir.join("state.json"))?;
        let repeated = delivered_read(&dir, serde_json::from_slice(&saved)?, read()).await?;
        assert_eq!(repeated["spent"], 1);
        assert_eq!(fs::read(dir.join("state.json"))?, saved);
        let run: Run = serde_json::from_slice(&saved)?;
        let grant = run.authorize(&dir)?;
        let result = run.status(&grant)?;
        let updated = &result["delivery"]["findings"];
        assert_eq!(updated[0]["status"], "disputed");
        assert_eq!(
            updated[0]["counterexamples"],
            json!([{"reference":"doc@3-3","quote":"Offline import failed"}])
        );
        assert_eq!(updated[1], base["delivery"]["findings"][1]);
        assert_eq!(updated[2], base["delivery"]["findings"][2]);
        assert_eq!(
            grant.inspect(&run, "doc@3-3")?["text"],
            "Offline import failed"
        );
        assert_eq!(
            grant.inspect(&run, "doc@1-2")?["text"],
            "Imports work\nExports work"
        );
        assert_eq!(
            result["reply_review"]["changes"].as_array().unwrap().len(),
            1
        );
        assert!(!serde_json::to_string(&run)?.contains("contrary report"));
        record["disclose"] = json!(false);
        fs::write(&replies, json!([record]).to_string())?;
        let restored = run.status(&run.authorize(&dir)?)?;
        assert_eq!(restored["delivery"], base["delivery"]);
        assert!(restored.get("reply_review").is_none());
        assert!(restored.get("reply_warning").is_none());
        Ok(())
    }

    #[tokio::test]
    async fn long_search_can_be_revised_after_reload_within_budget() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let path = dir.join("grant");
        let line = "小区自助洗衣房允许夜间烘衣。";
        let term = format!("{}a", "字".repeat(85));
        fs::write(dir.join("notice"), format!("{term}\n{line}"))?;
        fs::write(
            &path,
            json!({"owner":"test","expires":"2099-01-01T00:00:00Z","budget":7,"allow_models":true,
            "sources":{"notice":{"collection":"manual","path":dir.join("notice"),"description":"洗衣房",
                "available_at":"2020-01-01T00:00:00Z","disclose":true}}})
            .to_string(),
        )?;
        let new_run = || Run::new(uuid(), "夜间烘衣？".into(), path.clone());
        let search = |query: &str| json!({"action":"search","source":"notice","query":query});
        let long = search(&format!("{term}b"));
        let short = search("烘衣");
        let read = json!({"action":"read","source":"notice","start":2,"end":2});
        let finish = json!({"action":"finish","findings":[{"claim":"允许夜间烘衣","conditions":"按使用说明",
            "support":[{"reference":"notice@2-2","quote":line}],"counterexamples":[]}],"gaps":[]});
        let bad_closing = super::gateway_tests::planner_body(
            &json!({"secret": "synthetic-closing-failure"}).to_string(),
        );
        let (closing_url, closing_requests) =
            super::gateway_tests::scripted_gateway(vec![bad_closing]).await;
        let closing_profile = super::gateway_tests::profile(&format!("{closing_url}/v1"))?;
        let closing_secrets = super::gateway_tests::secrets(closing_profile.clone());
        for actions in [
            [&long, &short, &read, &finish],
            [&read, &long, &long, &long],
        ] {
            let mut run = new_run()?;
            for (i, action) in actions.into_iter().enumerate() {
                let grant = run.authorize(&dir)?;
                let request = Role::Planner.request(&run, &grant)?;
                let ctx: Value =
                    serde_json::from_str(request["messages"][1]["content"].as_str().unwrap())?;
                assert_eq!(ctx["remaining_actions"], 6 - 2 * i);
                if i > 0 && actions[i - 1] == &long {
                    let entry = &ctx["history"][i - 1];
                    assert_eq!(entry["rejected"], "search");
                    assert!(entry.get("result").is_none());
                    let gap = entry["gap"].as_str().unwrap();
                    assert!(gap.contains("257 UTF-8 bytes") && gap.contains("256 UTF-8 bytes"));
                }
                run.charge(&grant)?;
                run.handoff = Some(Handoff {
                    role: Role::Planner,
                    ticket: uuid(),
                    accepted: true,
                });
                assert_eq!(Role::Planner.request(&run, &grant)?, request);
                let mut drive =
                    super::gateway_tests::gateway_drive(&closing_profile, &closing_secrets);
                drive.answer = Some(
                    json!({"model":"synthetic","choices":[{"finish_reason":"stop",
                    "message":{"content":action.to_string()}}]}),
                );
                let plan = run.step(&dir, "plan", &mut drive).await?;
                assert_eq!(run.spent as usize, 2 * i + 1);
                if plan["terminal"].is_null() {
                    run.step(&dir, plan["action"].as_str().unwrap(), &mut drive)
                        .await?;
                }
                if action == &short {
                    assert_eq!(run.actions[i]["result"]["lines"], json!([2]));
                }
                run.save(&dir)?;
                run = serde_json::from_slice(&fs::read(dir.join("state.json"))?)?;
            }
            let grant = run.authorize(&dir)?;
            let status = run.status(&grant)?;
            assert_eq!(status["spent"], 7);
            assert!(Role::Planner.request(&run, &grant).is_err());
            assert_eq!(grant.inspect(&run, "notice@2-2")?["text"], line);
            if actions[3] == &finish {
                assert_eq!(status["outcome"], "delivered");
            } else {
                assert_eq!(status["outcome"], "partial");
                assert_eq!(status["delivery"]["findings"], json!([]));
                assert_eq!(status["delivery"]["gaps"][1], run.actions[2]["gap"]);
                assert_eq!(run.actions.len(), 3);
            }
        }
        assert_eq!(closing_requests.lock().unwrap().len(), 1);
        let (url, exhausted_requests) =
            super::gateway_tests::scripted_gateway(vec![super::gateway_tests::planner_body(
                &json!({"secret":"synthetic-exhausted-closing"}).to_string(),
            )])
            .await;
        let configured = super::gateway_tests::profile(&format!("{url}/v1"))?;
        let stored = super::gateway_tests::secrets(configured.clone());
        let mut exhausted = new_run()?;
        exhausted.spent = 6;
        exhausted.pending = Some(serde_json::from_value(long.clone())?);
        let result = exhausted
            .step(
                &dir,
                "search",
                &mut super::gateway_tests::gateway_drive(&configured, &stored),
            )
            .await?;
        assert_eq!(result["terminal"], "unresolved");
        assert_eq!(exhausted.spent, 7);
        assert_eq!(
            exhausted.delivery.unwrap()["gaps"][1],
            exhausted.actions[0]["gap"]
        );
        assert_eq!(exhausted_requests.lock().unwrap().len(), 1);

        let mut run = new_run()?;
        let mut local = Drive {
            local: true,
            ..Drive::default()
        };
        for query in [&long, &search(&term)] {
            run.pending = Some(serde_json::from_value(query.clone())?);
            assert_eq!(run.step(&dir, "search", &mut local).await?["pause"], true);
        }
        assert_eq!(run.actions[0]["rejected"], "search");
        assert_eq!(run.actions[1]["result"]["lines"], json!([1]));
        run.pending = Some(Action::Search {
            source: "other".into(),
            query: format!("{term}b"),
        });
        let err = run.step(&dir, "search", &mut local).await.unwrap_err();
        assert_eq!(err.to_string(), "source not authorized");
        fs::write(dir.join("cancelled"), "cancelled")?;
        run.pending = Some(serde_json::from_value(long)?);
        let err = run.step(&dir, "search", &mut local).await.unwrap_err();
        assert_eq!(err.to_string(), "research cancelled");
        assert_eq!(run.spent, 2);
        assert_eq!(run.actions.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn exhausted_search_and_read_have_distinct_evidence() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let file = dir.join("source");
        let text = "例".repeat(300);
        fs::write(&file, &text)?;
        let path = dir.join("grant");
        fs::write(
            &path,
            json!({"owner":"test","expires":"2099-01-01T00:00:00Z","budget":1,
            "sources":{"doc":{"collection":"manual","path":file,"description":"test",
                "available_at":"2020-01-01T00:00:00Z","disclose":true}}})
            .to_string(),
        )?;
        for phase in ["search", "read"] {
            let mut run = Run::new(uuid(), "scope?".into(), path.clone())?;
            run.pending = Some(if phase == "search" {
                Action::Search {
                    source: "doc".into(),
                    query: "例".into(),
                }
            } else {
                Action::Read {
                    source: "doc".into(),
                    start: 1,
                    end: 1,
                }
            });
            let result = run.step(&dir, phase, &mut Drive::default()).await?;
            assert_eq!(result["terminal"], "unresolved");
            let grant = run.authorize(&dir)?;
            assert!(run.charge(&grant).is_err());
            let status = run.status(&grant)?;
            assert_eq!(status["spent"], 1);
            assert_eq!(status["delivery"]["findings"], json!([]));
            if phase == "search" {
                assert_eq!(status["outcome"], "unresolved");
                assert_eq!(status["unresolved_goal"], "scope?");
                assert!(status.get("partial").is_none());
                assert!(grant.inspect(&run, "doc@1-1").is_err());
            } else {
                assert_eq!(status["outcome"], "partial");
                let item = &status["partial"]["evidence"][0];
                assert_eq!(item["quote"], "例".repeat(266));
                assert_eq!(item["truncated"], true);
                assert_eq!(
                    grant.inspect(&run, item["reference"].as_str().unwrap())?["text"],
                    text
                );
            }
        }
        Ok(())
    }
}
