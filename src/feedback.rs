use crate::doctor::{load_cached_doctor_report, run_doctor};
use crate::session::{atomic_write_bytes, cache_root};
use crate::telemetry::{operations_log_path, read_operations_from, sanitize_feedback_text, OperationEvent};
use crate::types::{fnv1a_64, now_rfc3339, DoctorReport, FaultClass, HealthStatus};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackAggregate {
    pub fingerprint: String,
    pub channel: String,
    pub fault_class: FaultClass,
    pub reason_code: String,
    pub occurrences: usize,
    pub last_seen: String,
    pub sanitized_summary: String,
    pub draft_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackReport {
    pub generated_at: String,
    pub version: String,
    pub auto_submitted: bool,
    pub aggregates: Vec<FeedbackAggregate>,
    pub draft_files: Vec<String>,
}

pub fn aggregate_feedback_events(
    ops: &[OperationEvent],
    doctor: Option<&DoctorReport>,
    limit: usize,
) -> Vec<FeedbackAggregate> {
    let mut buckets: BTreeMap<(String, String, String), (FaultClass, usize, String, String)> =
        BTreeMap::new();

    for ev in ops {
        if ev.ok || ev.fault_class == FaultClass::None || ev.fault_class == FaultClass::OptionalUnconfigured {
            continue;
        }
        let fc_str = serde_json::to_string(&ev.fault_class).unwrap_or_else(|_| "unknown".into());
        let key = (ev.channel.clone(), fc_str, ev.reason_code.clone());
        let clean = sanitize_feedback_text(&ev.error_summary);
        buckets
            .entry(key)
            .and_modify(|(_, count, last_seen, summary)| {
                *count += 1;
                if ev.timestamp > *last_seen {
                    *last_seen = ev.timestamp.clone();
                    if !clean.is_empty() {
                        *summary = clean.clone();
                    }
                }
            })
            .or_insert_with(|| (ev.fault_class, 1, ev.timestamp.clone(), clean));
    }

    if let Some(doc) = doctor {
        for ch in &doc.channels {
            let (fc, rc) = match ch.status {
                HealthStatus::Ok | HealthStatus::OptionalUnconfigured | HealthStatus::Disabled => {
                    continue
                }
                HealthStatus::MissingConfig => (FaultClass::MissingConfig, "doctor_missing_config"),
                HealthStatus::LocalOrAuthFault => {
                    (FaultClass::ExpiredAuthOrSession, "doctor_auth_or_local_fault")
                }
                HealthStatus::Degraded => (FaultClass::UpstreamDegraded, "doctor_degraded"),
                HealthStatus::UpstreamError => (FaultClass::UpstreamDegraded, "doctor_upstream_error"),
            };
            let fc_str = serde_json::to_string(&fc).unwrap_or_else(|_| "unknown".into());
            let key = (ch.id.clone(), fc_str, rc.to_string());
            let clean = sanitize_feedback_text(&ch.detail);
            buckets
                .entry(key)
                .and_modify(|(_, count, last_seen, summary)| {
                    *count += 1;
                    if doc.generated_at > *last_seen {
                        *last_seen = doc.generated_at.clone();
                    }
                    if summary.is_empty() {
                        *summary = clean.clone();
                    }
                })
                .or_insert_with(|| (fc, 1, doc.generated_at.clone(), clean));
        }
    }

    let mut list: Vec<FeedbackAggregate> = buckets
        .into_iter()
        .map(|((channel, fc_str, reason_code), (fault_class, occurrences, last_seen, summary))| {
            let fp = format!(
                "{:012x}",
                fnv1a_64(format!("{}|{}|{}", channel, fc_str, reason_code).as_bytes()) & 0xffff_ffff_ffff
            );
            FeedbackAggregate {
                fingerprint: fp,
                channel,
                fault_class,
                reason_code,
                occurrences,
                last_seen,
                sanitized_summary: sanitize_feedback_text(&summary),
                draft_path: String::new(),
            }
        })
        .collect();

    list.sort_by(|a, b| {
        b.occurrences
            .cmp(&a.occurrences)
            .then_with(|| a.channel.cmp(&b.channel))
    });
    list.truncate(limit.max(1));
    list
}

pub fn render_issue_draft_markdown(agg: &FeedbackAggregate) -> String {
    let body = format!(
        "# [wrr {}] Channel `{}` fault: `{:?}` (`{}`)\n\n\
         > **Note**: Auto-generated local desensitized feedback draft. Never auto-submitted to GitHub.\n\n\
         - **Fingerprint**: `{}`\n\
         - **Channel**: `{}`\n\
         - **Fault Class**: `{:?}`\n\
         - **Reason Code**: `{}`\n\
         - **Occurrences**: `{}`\n\
         - **Last Seen**: `{}`\n\n\
         ## Sanitized Diagnostic Summary\n\n\
         ```text\n\
         {}\n\
         ```\n\n\
         ## Suggested Next Steps\n\n\
         1. Run `wrr setup --channel {} --json` to inspect local remediation.\n\
         2. Re-run `wrr doctor --live --json` after applying configuration updates.\n",
        env!("CARGO_PKG_VERSION"),
        agg.channel,
        agg.fault_class,
        agg.reason_code,
        agg.fingerprint,
        agg.channel,
        agg.fault_class,
        agg.reason_code,
        agg.occurrences,
        agg.last_seen,
        agg.sanitized_summary,
        agg.channel,
    );
    // Final defense-in-depth scrub across the entire rendered Markdown
    sanitize_feedback_text(&body)
}

pub async fn run_feedback(limit: usize, out_path: Option<&Path>) -> Result<FeedbackReport> {
    let ops = read_operations_from(&operations_log_path());
    let doc = match load_cached_doctor_report() {
        Some(cached) => Some(cached),
        None => run_doctor(false).await.ok(),
    };
    let mut aggregates = aggregate_feedback_events(&ops, doc.as_ref(), limit);

    let feedback_dir = cache_root().join("feedback");
    let mut draft_files = Vec::new();

    if let Some(single_out) = out_path {
        let mut combined = String::from("# WRR Sanitized Feedback Digest\n\n");
        for agg in &mut aggregates {
            agg.draft_path = single_out.to_string_lossy().to_string();
            combined.push_str(&render_issue_draft_markdown(agg));
            combined.push_str("\n---\n\n");
        }
        let safe = sanitize_feedback_text(&combined);
        atomic_write_bytes(single_out, safe.as_bytes())?;
        draft_files.push(single_out.to_string_lossy().to_string());
    } else {
        for agg in &mut aggregates {
            let p: PathBuf = feedback_dir.join(format!("issue-{}.md", agg.fingerprint));
            let md = render_issue_draft_markdown(agg);
            atomic_write_bytes(&p, md.as_bytes())?;
            let ps = p.to_string_lossy().to_string();
            agg.draft_path = ps.clone();
            draft_files.push(ps);
        }
    }

    Ok(FeedbackReport {
        generated_at: now_rfc3339(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        auto_submitted: false,
        aggregates,
        draft_files,
    })
}
