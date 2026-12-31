//! Read-only, build-embedded skill documentation viewer.
//!
//! Topic content is sliced directly from the repository's active documentation
//! (`README.md` and `docs/channel-matrix.md`) via `include_str!`. Nothing is
//! copied into Rust string literals, so `wrr skill show` cannot drift from the
//! single source of truth. This module never installs a skill, touches user
//! state, reads secrets, or performs network I/O.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

pub const SKILL_SCHEMA_VERSION: &str = "wrr.skill.v1";
pub const SKILL_INSTALLED: bool = false;

/// Active repository docs compiled into the binary as the single source.
pub const README_DOC: &str = include_str!("../README.md");
pub const CHANNEL_MATRIX_DOC: &str = include_str!("../docs/channel-matrix.md");

pub const TOPIC_IDS: &[&str] = &[
    "overview",
    "groups-and-status",
    "channels-and-waterfall",
    "cli-and-json",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillTopicSummary {
    pub id: String,
    pub title: String,
    pub description: String,
    pub source_docs: Vec<String>,
    pub content_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillListReport {
    pub schema_version: String,
    pub installed: bool,
    pub topics: Vec<SkillTopicSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillShowReport {
    pub schema_version: String,
    pub topic: String,
    pub title: String,
    pub description: String,
    pub source_docs: Vec<String>,
    pub content_bytes: usize,
    pub content: String,
    pub installed: bool,
}

struct TopicMeta {
    id: &'static str,
    title: &'static str,
    description: &'static str,
    source_docs: &'static [&'static str],
}

const TOPIC_META: &[TopicMeta] = &[
    TopicMeta {
        id: "overview",
        title: "WRR overview",
        description: "Architecture, routing groups, extraction gate, status, and configuration from README.md.",
        source_docs: &["README.md"],
    },
    TopicMeta {
        id: "groups-and-status",
        title: "Groups and status contract",
        description: "Declarative semantic routing groups and the wrr.status.v1 health/status contract.",
        source_docs: &["docs/channel-matrix.md"],
    },
    TopicMeta {
        id: "channels-and-waterfall",
        title: "Channels and extraction waterfall",
        description: "Provider registry, quota buckets, and the fail-closed extraction waterfall and paid gate.",
        source_docs: &["docs/channel-matrix.md", "README.md"],
    },
    TopicMeta {
        id: "cli-and-json",
        title: "CLI and JSON contracts",
        description: "Core CLI commands, delivery modes, JSON/ETag status contract, and paid-gate guarantees.",
        source_docs: &["README.md", "docs/channel-matrix.md"],
    },
];

fn topic_meta(id: &str) -> Result<&'static TopicMeta> {
    TOPIC_META.iter().find(|meta| meta.id == id).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown skill topic '{}'; available topics: {}",
            id,
            TOPIC_IDS.join(", ")
        )
    })
}

/// Normalize a user-supplied topic name while keeping the public ids stable.
pub fn normalize_topic(raw: Option<&str>) -> Result<&'static str> {
    let candidate = raw.map(str::trim).unwrap_or("");
    let candidate = if candidate.is_empty() {
        "overview"
    } else {
        candidate
    };
    let lowered = candidate.to_ascii_lowercase();
    let id = TOPIC_IDS
        .iter()
        .copied()
        .find(|id| *id == lowered)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "unknown skill topic '{}'; available topics: {}",
                candidate,
                TOPIC_IDS.join(", ")
            )
        })?;
    Ok(id)
}

/// Extract a Markdown section starting at an exact heading prefix, stopping at
/// the next heading of the same or higher level.
fn extract_heading_section<'a>(doc: &'a str, heading_prefix: &str) -> &'a str {
    let Some(start) = doc.find(heading_prefix) else {
        return "";
    };
    // Only accept the prefix at the beginning of a line.
    if start > 0 && !doc[..start].ends_with('\n') {
        return "";
    }
    let rest = &doc[start..];
    let level = rest.bytes().take_while(|b| *b == b'#').count();
    if level == 0 {
        return "";
    }
    let mut offset = rest.find('\n').map(|i| i + 1).unwrap_or(rest.len());
    while offset < rest.len() {
        let line_end = rest[offset..]
            .find('\n')
            .map(|i| offset + i + 1)
            .unwrap_or(rest.len());
        let line = rest[offset..line_end].trim_end_matches(['\r', '\n']);
        let hashes = line.bytes().take_while(|b| *b == b'#').count();
        if hashes > 0 && hashes <= level && line.as_bytes().get(hashes).copied() == Some(b' ') {
            return rest[..offset].trim_end();
        }
        offset = line_end;
    }
    rest.trim_end()
}

/// Extract a top-level Markdown bullet block (including indented sub-bullets)
/// beginning with `marker`.
fn extract_bullet_block<'a>(doc: &'a str, marker: &str) -> &'a str {
    let Some(start) = doc.find(marker) else {
        return "";
    };
    if start > 0 && !doc[..start].ends_with('\n') {
        return "";
    }
    let rest = &doc[start..];
    let mut offset = rest.find('\n').map(|i| i + 1).unwrap_or(rest.len());
    while offset < rest.len() {
        let line_end = rest[offset..]
            .find('\n')
            .map(|i| offset + i + 1)
            .unwrap_or(rest.len());
        let line = rest[offset..line_end].trim_end_matches(['\r', '\n']);
        if line.starts_with("- ") || line.starts_with('#') {
            return rest[..offset].trim_end();
        }
        offset = line_end;
    }
    rest.trim_end()
}

fn require_section<'a>(part: &'a str, topic: &str, label: &str) -> Result<&'a str> {
    let mut lines = part.lines();
    let heading = lines.next().unwrap_or("").trim();
    let has_body = lines.any(|line| !line.trim().is_empty());
    if heading.is_empty() || !has_body {
        bail!(
            "embedded documentation section for topic '{}' is missing or empty: {}",
            topic,
            label
        );
    }
    Ok(part)
}

fn join_sections(parts: &[&str]) -> String {
    parts.join("\n\n---\n\n")
}

fn topic_content_from_docs(id: &str, readme_doc: &str, channel_matrix_doc: &str) -> Result<String> {
    let content = match id {
        "overview" => readme_doc.trim().to_string(),
        "groups-and-status" => {
            let groups = require_section(
                extract_heading_section(channel_matrix_doc, "## 1."),
                id,
                "docs/channel-matrix.md ## 1.",
            )?;
            let status = require_section(
                extract_heading_section(channel_matrix_doc, "## 4."),
                id,
                "docs/channel-matrix.md ## 4.",
            )?;
            join_sections(&[groups, status])
        }
        "channels-and-waterfall" => {
            let registry = require_section(
                extract_heading_section(channel_matrix_doc, "## 2."),
                id,
                "docs/channel-matrix.md ## 2.",
            )?;
            let extraction = require_section(
                extract_bullet_block(readme_doc, "- **Content Extraction & Verification-Wall"),
                id,
                "README.md Content Extraction & Verification-Wall",
            )?;
            let gate = require_section(
                extract_heading_section(readme_doc, "### `wrr open` & Paid-Gate Guarantees"),
                id,
                "README.md ### `wrr open` & Paid-Gate Guarantees",
            )?;
            join_sections(&[registry, extraction, gate])
        }
        "cli-and-json" => {
            let cli = require_section(
                extract_heading_section(readme_doc, "## Core CLI Reference"),
                id,
                "README.md ## Core CLI Reference",
            )?;
            let status = require_section(
                extract_heading_section(channel_matrix_doc, "## 4."),
                id,
                "docs/channel-matrix.md ## 4.",
            )?;
            join_sections(&[cli, status])
        }
        other => bail!(
            "unknown skill topic '{}'; available topics: {}",
            other,
            TOPIC_IDS.join(", ")
        ),
    };
    if content.trim().is_empty() {
        bail!("embedded documentation section for topic '{}' is empty", id);
    }
    Ok(content)
}

/// Return the topic content sourced exclusively from embedded repository docs.
pub fn topic_content(topic: &str) -> Result<String> {
    let id = normalize_topic(Some(topic))?;
    topic_content_from_docs(id, README_DOC, CHANNEL_MATRIX_DOC)
}

pub fn list_topics() -> Result<Vec<SkillTopicSummary>> {
    TOPIC_IDS
        .iter()
        .map(|id| {
            let meta = topic_meta(id)?;
            let content = topic_content(id)?;
            Ok(SkillTopicSummary {
                id: (*id).to_string(),
                title: meta.title.to_string(),
                description: meta.description.to_string(),
                source_docs: meta.source_docs.iter().map(|s| (*s).to_string()).collect(),
                content_bytes: content.len(),
            })
        })
        .collect()
}

pub fn list_report() -> Result<SkillListReport> {
    Ok(SkillListReport {
        schema_version: SKILL_SCHEMA_VERSION.to_string(),
        installed: SKILL_INSTALLED,
        topics: list_topics()?,
    })
}

pub fn show_report(topic: Option<&str>) -> Result<SkillShowReport> {
    let id = normalize_topic(topic)?;
    let meta = topic_meta(id)?;
    let content = topic_content(id)?;
    Ok(SkillShowReport {
        schema_version: SKILL_SCHEMA_VERSION.to_string(),
        topic: id.to_string(),
        title: meta.title.to_string(),
        description: meta.description.to_string(),
        source_docs: meta.source_docs.iter().map(|s| (*s).to_string()).collect(),
        content_bytes: content.len(),
        content,
        installed: SKILL_INSTALLED,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_exactly_the_four_public_topics() {
        let report = list_report().unwrap();
        assert_eq!(report.schema_version, "wrr.skill.v1");
        assert!(!report.installed);
        let ids: Vec<&str> = report.topics.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "overview",
                "groups-and-status",
                "channels-and-waterfall",
                "cli-and-json"
            ]
        );
        for topic in &report.topics {
            assert!(topic.content_bytes > 0, "topic {} empty", topic.id);
            assert!(!topic.source_docs.is_empty());
        }
    }

    #[test]
    fn every_topic_contains_expected_domain_markers() {
        let markers: &[(&str, &[&str])] = &[
            (
                "overview",
                &["WRR", "Architecture Highlights", "channels.json"],
            ),
            (
                "groups-and-status",
                &["group/web", "wrr.status.v1", "configured_untested"],
            ),
            (
                "channels-and-waterfall",
                &[
                    "exa",
                    "Quota Group",
                    "webxtract",
                    "detect_verification_wall",
                    "default_paid_locked",
                ],
            ),
            (
                "cli-and-json",
                &["wrr query", "wrr open", "--json", "wrr.status.v1", "ETag"],
            ),
        ];
        for (topic, needles) in markers {
            let content = topic_content(topic).unwrap();
            for needle in *needles {
                assert!(
                    content.contains(needle),
                    "topic {topic} missing marker {needle}"
                );
            }
        }
    }

    #[test]
    fn topic_content_is_sourced_from_active_docs_not_copied_literals() {
        assert_eq!(topic_content("overview").unwrap(), README_DOC.trim());
        let groups = topic_content("groups-and-status").unwrap();
        assert!(groups.contains("## 1. Declarative Semantic Routing Groups"));
        assert!(groups.contains("## 4. Health & Status Contract"));
        assert!(!groups.contains("## 2. Provider Registry"));
        let waterfall = topic_content("channels-and-waterfall").unwrap();
        assert!(waterfall.contains("## 2. Provider Registry & Quota Buckets"));
        assert!(waterfall.contains("Content Extraction & Verification-Wall"));
        let cli = topic_content("cli-and-json").unwrap();
        assert!(cli.contains("## Core CLI Reference"));
        assert!(cli.contains("## 4. Health & Status Contract"));
    }

    #[test]
    fn default_topic_is_overview_and_unknown_topic_is_rejected() {
        assert_eq!(normalize_topic(None).unwrap(), "overview");
        assert_eq!(normalize_topic(Some("")).unwrap(), "overview");
        assert_eq!(normalize_topic(Some(" OVERVIEW ")).unwrap(), "overview");
        let err = normalize_topic(Some("nope")).unwrap_err().to_string();
        assert!(err.contains("unknown skill topic 'nope'"));
        assert!(err.contains("groups-and-status"));
        assert!(err.contains("cli-and-json"));
        assert!(topic_content("nope").is_err());
    }

    #[test]
    fn show_report_serializes_structured_json_contract() {
        let report = show_report(Some("overview")).unwrap();
        assert_eq!(report.schema_version, "wrr.skill.v1");
        assert_eq!(report.topic, "overview");
        assert!(!report.installed);
        assert_eq!(report.content_bytes, report.content.len());
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["schema_version"], "wrr.skill.v1");
        assert_eq!(value["installed"], false);
        assert_eq!(value["topic"], "overview");
        assert!(value["content"].as_str().unwrap().contains("WRR"));
        let list = serde_json::to_value(list_report().unwrap()).unwrap();
        assert_eq!(list["topics"].as_array().unwrap().len(), 4);
    }

    fn blank_section_body(doc: &str, heading: &str) -> String {
        let start = doc.find(heading).expect("heading exists");
        let rest = &doc[start..];
        let level = rest.bytes().take_while(|b| *b == b'#').count();
        let first_end = rest.find('\n').map(|i| start + i + 1).unwrap_or(doc.len());
        let mut end = doc.len();
        let mut offset = first_end;
        while offset < doc.len() {
            let line_end = doc[offset..]
                .find('\n')
                .map(|i| offset + i + 1)
                .unwrap_or(doc.len());
            let line = &doc[offset..line_end];
            let hashes = line.bytes().take_while(|b| *b == b'#').count();
            if hashes > 0 && hashes <= level && line.as_bytes().get(hashes) == Some(&b' ') {
                end = offset;
                break;
            }
            offset = line_end;
        }
        format!("{}{}\n{}", &doc[..start], heading, &doc[end..])
    }

    fn blank_bullet_block_body(doc: &str, marker: &str) -> String {
        let start = doc.find(marker).expect("bullet marker exists");
        let first_end = doc[start..]
            .find('\n')
            .map(|i| start + i + 1)
            .unwrap_or(doc.len());
        let mut end = doc.len();
        let mut offset = first_end;
        while offset < doc.len() {
            let line_end = doc[offset..]
                .find('\n')
                .map(|i| offset + i + 1)
                .unwrap_or(doc.len());
            let line = &doc[offset..line_end];
            if line.starts_with("- ") || line.starts_with('#') {
                end = offset;
                break;
            }
            offset = line_end;
        }
        format!("{}{}\n{}", &doc[..start], marker, &doc[end..])
    }

    #[test]
    fn every_topic_required_section_heading_is_present_and_non_empty() {
        let cases: &[(&str, &str, &str, bool)] = &[
            ("groups-and-status", "matrix", "## 1.", false),
            ("groups-and-status", "matrix", "## 4.", false),
            ("channels-and-waterfall", "matrix", "## 2.", false),
            (
                "channels-and-waterfall",
                "readme",
                "- **Content Extraction & Verification-Wall",
                true,
            ),
            (
                "channels-and-waterfall",
                "readme",
                "### `wrr open` & Paid-Gate Guarantees",
                false,
            ),
            ("cli-and-json", "readme", "## Core CLI Reference", false),
            ("cli-and-json", "matrix", "## 4.", false),
        ];
        for (topic, which, marker, bullet) in cases {
            // Missing heading must fail instead of silently dropping that section.
            let (readme, matrix) = if *which == "readme" {
                (
                    README_DOC.replace(marker, "## Missing Heading"),
                    CHANNEL_MATRIX_DOC.to_string(),
                )
            } else {
                (
                    README_DOC.to_string(),
                    CHANNEL_MATRIX_DOC.replace(marker, "## Missing Heading"),
                )
            };
            let err = topic_content_from_docs(topic, &readme, &matrix)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(topic) && err.contains("missing or empty"),
                "missing topic={topic} marker={marker} err={err}"
            );

            // Heading present but body empty must fail as well.
            let (readme, matrix) = if *which == "readme" {
                let mutated = if *bullet {
                    blank_bullet_block_body(README_DOC, marker)
                } else {
                    blank_section_body(README_DOC, marker)
                };
                (mutated, CHANNEL_MATRIX_DOC.to_string())
            } else {
                (
                    README_DOC.to_string(),
                    blank_section_body(CHANNEL_MATRIX_DOC, marker),
                )
            };
            let err = topic_content_from_docs(topic, &readme, &matrix)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(topic) && err.contains("missing or empty"),
                "empty topic={topic} marker={marker} err={err}"
            );
        }

        // Overview has no section headings, but an empty source doc must fail.
        let err = topic_content_from_docs("overview", "  \n\n", CHANNEL_MATRIX_DOC)
            .unwrap_err()
            .to_string();
        assert!(err.contains("overview"), "err={err}");
    }
}
