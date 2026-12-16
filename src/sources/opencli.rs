use super::{slice_lines, SourceAdapter};
use crate::profile::{resolve_binary_or_name, resolved_opencli_remote_ssh};
use crate::secrets::sanitize_child_env;
use crate::types::{
    canonicalize_locator, now_rfc3339, EvidenceItem, EvidenceTier, OpenResponse, ReadDepth,
};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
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

    pub(super) fn local_only() -> Self {
        Self { opencli_bin: resolve_binary_or_name("opencli"), remote_ssh: None }
    }
    pub async fn run_opencli_json(&self, args: &[&str]) -> Result<Value> {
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
                            return Ok(val);
                        }
                    }
                }
            }
            let msg = "expired_auth_or_session: opencli local browser extension/session unavailable; configure WRR_OPENCLI_REMOTE_SSH or run `opencli doctor`";
            return Err(anyhow!("{}", msg));
        }

        let detail = extract_cli_error_detail(&stdout, &stderr);
        let msg = format!(
            "opencli failed (rc={:?}): {}",
            out.status.code(),
            detail
        );
        Err(anyhow!("{}", msg))
    }
}

#[async_trait]
impl SourceAdapter for OpenCliAdapter {
    fn id(&self) -> &str {
        "opencli"
    }

    fn display_name(&self) -> &str {
        "OpenCLI Public Site Adapters (HackerNews / V2EX / cross-device SSH fallback)"
    }

    fn dialect_hint(&self) -> &str {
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

/// Extracts a non-empty human-readable error message from CLI `stderr` and structured JSON `stdout`
/// (e.g. `{"ok": false, "error": {"code": "...", "message": "..."}}` when `stderr` is empty).
pub fn extract_cli_error_detail(stdout: &str, stderr: &str) -> String {
    if let Ok(val) = parse_first_json_value(stdout) {
        let msg = val
            .pointer("/error/message")
            .and_then(|v| v.as_str())
            .or_else(|| val.get("error").and_then(|v| v.as_str()))
            .or_else(|| val.get("message").and_then(|v| v.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(m) = msg {
            let code = val
                .pointer("/error/code")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let formatted = match code {
                Some(c) => format!("[{}] {}", c, m),
                None => m.to_string(),
            };
            return formatted.chars().take(240).collect();
        }
    }
    let err_trim = stderr.trim();
    if !err_trim.is_empty() {
        return err_trim.chars().take(240).collect();
    }
    let out_trim = stdout.trim();
    if !out_trim.is_empty() {
        return out_trim.chars().take(240).collect();
    }
    "command exited with non-zero status and no output".to_string()
}

/// Builds verified `agent-reach` CLI arguments for a search query without invalid flags
/// (note: `agent-reach web search`, `v2ex hot`, `youtube search`, `bilibili search` reject
/// `--backend public-web` with `BAD_INPUT`).
pub fn build_agent_reach_search_args(query: &str, max_results: usize) -> Vec<String> {
    let low = query.to_ascii_lowercase();
    let limit_s = max_results.clamp(1, 5).to_string();
    if low.contains("v2ex") {
        vec!["v2ex".into(), "hot".into(), "--limit".into(), limit_s]
    } else if low.contains("youtube") {
        vec![
            "youtube".into(),
            "search".into(),
            query.into(),
            "--limit".into(),
            limit_s,
        ]
    } else if low.contains("bilibili") || low.contains("b站") {
        vec![
            "bilibili".into(),
            "search".into(),
            query.into(),
            "--limit".into(),
            limit_s,
        ]
    } else {
        vec![
            "web".into(),
            "search".into(),
            query.into(),
            "--limit".into(),
            limit_s,
        ]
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

    pub fn with_bin(bin: impl Into<String>) -> Self {
        Self { bin: bin.into() }
    }

    /// Executes `agent-reach` using strictly supported CLI flags, parsing JSON `error.message`
    /// from `stdout` whenever `stderr` is empty. Telemetry is recorded once by `verify.rs`.
    pub async fn run_command(&self, args: &[&str]) -> Result<Value> {
        let mut cmd = Command::new(&self.bin);
        sanitize_child_env(&mut cmd);
        cmd.args(args);
        let out = tokio::time::timeout(std::time::Duration::from_secs(18), cmd.output())
            .await
            .map_err(|_| anyhow!("agent-reach timed out"))?
            .context("failed to execute agent-reach")?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() {
            let detail = extract_cli_error_detail(&stdout, &stderr);
            let msg = format!("agent-reach failed (rc={:?}): {}", out.status.code(), detail);
            return Err(anyhow!("{}", msg));
        }
        let val = parse_first_json_value(&stdout)?;
        if val.get("ok").and_then(|v| v.as_bool()) == Some(false) {
            let detail = extract_cli_error_detail(&stdout, &stderr);
            return Err(anyhow!("agent-reach error: {}", detail));
        }
        Ok(val)
    }
}

#[async_trait]
impl SourceAdapter for AgentReachAdapter {
    fn id(&self) -> &str {
        "agent_reach"
    }

    fn display_name(&self) -> &str {
        "Agent-Reach CLI Reader (YouTube / Bilibili / V2EX / Web)"
    }

    fn dialect_hint(&self) -> &str {
        "Non-interactive search and URL reader via agent-reach CLI (YouTube, Bilibili, V2EX, web search/read)."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let args = build_agent_reach_search_args(query, max_results);
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let val = self.run_command(&arg_refs).await?;

        let mut items = Vec::new();
        collect_agent_reach_items(&val, &mut items, max_results);
        Ok(items)
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let val = self.run_command(&["read", locator]).await?;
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
            metadata: json!({ "provider": "agent_reach" }),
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
