use super::{slice_lines, SourceAdapter};
use crate::profile::{resolve_binary_or_name, resolved_opencli_remote_ssh};
use crate::secrets::sanitize_child_env;
use crate::telemetry::record_operation;
use crate::types::{
    canonicalize_locator, now_rfc3339, EvidenceItem, EvidenceTier, FaultClass, OpenResponse,
    ReadDepth,
};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::time::Instant;
use tokio::process::Command;

/// Extracts the first JSON object/array from CLI stdout (ignoring trailing update notices).
pub fn parse_first_json_value(stdout: &str) -> Result<Value> {
    let trimmed = stdout.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Ok(v);
    }
    for line in trimmed.lines() {
        let l = line.trim();
        if (l.starts_with('{') && l.ends_with('}')) || (l.starts_with('[') && l.ends_with(']')) {
            if let Ok(v) = serde_json::from_str::<Value>(l) {
                return Ok(v);
            }
        }
    }
    // Fallback: serde streaming deserializer from first `{` or `[`
    if let Some(idx) = trimmed.find(|c| c == '{' || c == '[') {
        let mut de = serde_json::Deserializer::from_str(&trimmed[idx..]).into_iter::<Value>();
        if let Some(Ok(v)) = de.next() {
            return Ok(v);
        }
    }
    Err(anyhow!("CLI output did not contain valid JSON"))
}

pub fn is_login_or_bridge_error(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    low.contains("extension")
        || low.contains("bridge")
        || low.contains("not connected")
        || low.contains("login")
        || low.contains("unauthorized")
        || low.contains("session")
        || low.contains("cookie")
        || low.contains("daemon")
        || low.contains("browser")
}

pub struct OpenCliAdapter {
    opencli_bin: String,
    remote_ssh: Option<String>,
}

impl OpenCliAdapter {
    pub fn new() -> Self {
        let opencli_bin = resolve_binary_or_name("opencli");
        let remote_ssh = resolved_opencli_remote_ssh();
        Self {
            opencli_bin,
            remote_ssh,
        }
    }

    pub async fn run_opencli_json(&self, args: &[&str]) -> Result<Value> {
        let t0 = Instant::now();
        let mut full_args: Vec<&str> = args.to_vec();
        if !full_args.contains(&"-f") && !full_args.contains(&"--format") {
            full_args.push("-f");
            full_args.push("json");
        }

        let mut cmd = Command::new(&self.opencli_bin);
        sanitize_child_env(&mut cmd);
        cmd.args(&full_args);
        let out = tokio::time::timeout(std::time::Duration::from_secs(15), cmd.output())
            .await
            .map_err(|_| anyhow!("opencli timed out"))?
            .context("failed to execute opencli")?;

        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.success() {
            if let Ok(val) = parse_first_json_value(&stdout) {
                if val.get("ok").and_then(|v| v.as_bool()) != Some(false) {
                    record_operation(
                        "opencli",
                        t0.elapsed().as_millis() as u64,
                        true,
                        FaultClass::None,
                        "ok",
                        "",
                    );
                    return Ok(val);
                }
            }
        }

        let combined_err = format!("{} {}", stderr, stdout);
        if is_login_or_bridge_error(&combined_err) {
            // Cross-device login-state fallback via SSH if WRR_OPENCLI_REMOTE_SSH is configured
            if let Some(ref target) = self.remote_ssh {
                let mut ssh = Command::new("ssh");
                sanitize_child_env(&mut ssh);
                ssh.args([
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "ConnectTimeout=4",
                    target.as_str(),
                    "opencli",
                ]);
                ssh.args(&full_args);
                if let Ok(Ok(rem_out)) =
                    tokio::time::timeout(std::time::Duration::from_secs(15), ssh.output()).await
                {
                    if rem_out.status.success() {
                        let rem_stdout = String::from_utf8_lossy(&rem_out.stdout);
                        if let Ok(val) = parse_first_json_value(&rem_stdout) {
                            record_operation(
                                "opencli",
                                t0.elapsed().as_millis() as u64,
                                true,
                                FaultClass::None,
                                "remote_ssh_fallback_ok",
                                "",
                            );
                            return Ok(val);
                        }
                    }
                }
            }
            let msg = "expired_auth_or_session: opencli local browser extension/session unavailable; configure WRR_OPENCLI_REMOTE_SSH or run `opencli doctor`";
            record_operation(
                "opencli",
                t0.elapsed().as_millis() as u64,
                false,
                FaultClass::ExpiredAuthOrSession,
                "expired_auth_or_session",
                msg,
            );
            return Err(anyhow!("{}", msg));
        }

        let msg = format!(
            "opencli failed (rc={:?}): {}",
            out.status.code(),
            stderr.chars().take(180).collect::<String>()
        );
        record_operation(
            "opencli",
            t0.elapsed().as_millis() as u64,
            false,
            FaultClass::UpstreamDegraded,
            "opencli_command_failed",
            &msg,
        );
        Err(anyhow!("{}", msg))
    }
}

#[async_trait]
impl SourceAdapter for OpenCliAdapter {
    fn id(&self) -> &'static str {
        "opencli"
    }

    fn display_name(&self) -> &'static str {
        "OpenCLI Public Site Adapters (HackerNews / V2EX / cross-device SSH fallback)"
    }

    fn dialect_hint(&self) -> &'static str {
        "Public-first non-interactive site adapters via opencli (e.g. Hacker News top/discussions, V2EX hot) with cross-device WRR_OPENCLI_REMOTE_SSH fallback for login-gated sessions."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let limit_s = max_results.clamp(1, 8).to_string();
        let low = query.to_ascii_lowercase();
        let val = if low.contains("v2ex") {
            self.run_opencli_json(&["v2ex", "hot", "--limit", &limit_s])
                .await?
        } else {
            // Public-first Hacker News top stories (filtered by query tokens when possible)
            self.run_opencli_json(&["hackernews", "top", "--limit", "15"])
                .await?
        };

        let mut items = Vec::new();
        let data = val
            .get("data")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let q_tokens: Vec<String> = low
            .split_whitespace()
            .filter(|w| w.len() >= 3)
            .map(String::from)
            .collect();

        // First pass: matching items; second pass: top items if query was generic ("hackernews top")
        let mut matched = Vec::new();
        let mut fallback = Vec::new();
        for entry in data {
            let title = entry.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let url = entry
                .get("url")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(String::from)
                .or_else(|| {
                    entry
                        .get("id")
                        .and_then(|v| v.as_u64())
                        .map(|id| format!("https://news.ycombinator.com/item?id={}", id))
                })
                .unwrap_or_default();
            if title.is_empty() || url.is_empty() {
                continue;
            }
            let score = entry.get("score").and_then(|v| v.as_u64()).unwrap_or(0);
            let comments = entry.get("comments").and_then(|v| v.as_u64()).unwrap_or(0);
            let author = entry.get("author").and_then(|v| v.as_str()).unwrap_or("");
            let mut item = EvidenceItem::new(
                "opencli",
                &url,
                title,
                format!("{} (score={}, comments={}, author={})", title, score, comments, author),
                EvidenceTier::Primary,
                ReadDepth::SnippetOnly,
            );
            item.metadata = json!({
                "adapter": "opencli",
                "score": score,
                "comments": comments,
                "author": author
            });
            let title_low = title.to_ascii_lowercase();
            if !q_tokens.is_empty() && q_tokens.iter().any(|t| title_low.contains(t)) {
                matched.push(item);
            } else {
                fallback.push(item);
            }
        }
        items.extend(matched);
        if items.is_empty() && (low.contains("hackernews") || low.contains("hn") || low.contains("v2ex") || low.contains("top") || low.contains("hot")) {
            items.extend(fallback);
        }
        items.truncate(max_results);
        Ok(items)
    }
}

pub struct AgentReachAdapter {
    bin: String,
}

impl AgentReachAdapter {
    pub fn new() -> Self {
        let bin = resolve_binary_or_name("agent-reach");
        Self { bin }
    }

    /// Always enforces `--backend public-web` so NO interactive browser popup or CAPTCHA is ever triggered.
    pub async fn run_public_web(&self, args: &[&str]) -> Result<Value> {
        let t0 = Instant::now();
        let mut full_args: Vec<&str> = args.to_vec();
        if !full_args.contains(&"--backend") {
            full_args.push("--backend");
            full_args.push("public-web");
        }
        let mut cmd = Command::new(&self.bin);
        sanitize_child_env(&mut cmd);
        cmd.args(&full_args);
        let out = tokio::time::timeout(std::time::Duration::from_secs(18), cmd.output())
            .await
            .map_err(|_| anyhow!("agent-reach timed out"))?
            .context("failed to execute agent-reach")?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() {
            let msg = format!(
                "agent-reach failed (rc={:?}): {}",
                out.status.code(),
                stderr.chars().take(180).collect::<String>()
            );
            let fc = if is_login_or_bridge_error(&msg) {
                FaultClass::ExpiredAuthOrSession
            } else {
                FaultClass::UpstreamDegraded
            };
            record_operation(
                "agent_reach",
                t0.elapsed().as_millis() as u64,
                false,
                fc,
                "agent_reach_error",
                &msg,
            );
            return Err(anyhow!("{}", msg));
        }
        let val = parse_first_json_value(&stdout)?;
        record_operation(
            "agent_reach",
            t0.elapsed().as_millis() as u64,
            true,
            FaultClass::None,
            "ok",
            "",
        );
        Ok(val)
    }
}

#[async_trait]
impl SourceAdapter for AgentReachAdapter {
    fn id(&self) -> &'static str {
        "agent_reach"
    }

    fn display_name(&self) -> &'static str {
        "Agent-Reach Public-Web Reader (YouTube / Bilibili / V2EX / Web)"
    }

    fn dialect_hint(&self) -> &'static str {
        "Non-interactive public-web search and URL reader via agent-reach --backend public-web (YouTube, Bilibili, V2EX, web pages); never opens browser login popups."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let low = query.to_ascii_lowercase();
        let limit_s = max_results.clamp(1, 5).to_string();
        let val = if low.contains("v2ex") {
            self.run_public_web(&["v2ex", "hot", "--limit", &limit_s])
                .await?
        } else if low.contains("youtube") {
            self.run_public_web(&["youtube", "search", query, "--limit", &limit_s])
                .await?
        } else if low.contains("bilibili") || low.contains("b站") {
            self.run_public_web(&["bilibili", "search", query, "--limit", &limit_s])
                .await?
        } else {
            self.run_public_web(&["web", "search", query, "--limit", &limit_s])
                .await?
        };

        let mut items = Vec::new();
        collect_agent_reach_items(&val, &mut items, max_results);
        Ok(items)
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let val = self.run_public_web(&["read", locator]).await?;
        let title = val
            .pointer("/data/title")
            .or_else(|| val.get("title"))
            .and_then(|v| v.as_str())
            .unwrap_or(locator)
            .to_string();
        let body = val
            .pointer("/data/content")
            .or_else(|| val.pointer("/data/text"))
            .or_else(|| val.pointer("/data/description"))
            .or_else(|| val.get("content"))
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_else(|| serde_json::to_string_pretty(&val).unwrap_or_default());
        let (sliced, range, total, depth) = slice_lines(&body, line_range, 160);
        Ok(OpenResponse {
            locator: locator.to_string(),
            canonical_key: canonicalize_locator(locator),
            source: "agent_reach".to_string(),
            title,
            tier: EvidenceTier::Primary,
            read_depth: depth,
            line_range: Some(range),
            total_lines: total,
            content: sliced,
            vault_zone: None,
            vault_status: None,
            wikilinks: Vec::new(),
            backlinks: Vec::new(),
            extracted_leads: Vec::new(),
            metadata: json!({ "backend": "public-web" }),
            published_at: None,
            updated_at: None,
            observed_at: now_rfc3339(),
        })
    }
}

fn collect_agent_reach_items(val: &Value, out: &mut Vec<EvidenceItem>, max_results: usize) {
    if out.len() >= max_results {
        return;
    }
    match val {
        Value::Array(arr) => {
            for elem in arr {
                collect_agent_reach_items(elem, out, max_results);
                if out.len() >= max_results {
                    break;
                }
            }
        }
        Value::Object(map) => {
            let title = map.get("title").and_then(|v| v.as_str());
            let url = map
                .get("url")
                .or_else(|| map.get("link"))
                .and_then(|v| v.as_str());
            if let (Some(t), Some(u)) = (title, url) {
                if u.starts_with("http://") || u.starts_with("https://") {
                    let desc = map
                        .get("description")
                        .or_else(|| map.get("snippet"))
                        .or_else(|| map.get("content"))
                        .and_then(|v| v.as_str())
                        .unwrap_or(t);
                    out.push(EvidenceItem::new(
                        "agent_reach",
                        u,
                        t,
                        desc.chars().take(420).collect::<String>(),
                        EvidenceTier::Primary,
                        ReadDepth::SnippetOnly,
                    ));
                    return;
                }
            }
            for v in map.values() {
                collect_agent_reach_items(v, out, max_results);
                if out.len() >= max_results {
                    break;
                }
            }
        }
        _ => {}
    }
}
