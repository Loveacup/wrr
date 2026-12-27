use super::{slice_lines, SourceAdapter};
use crate::profile::{resolve_binary, resolve_orca_binary, resolved_disable_remote_fallback};
use crate::remote::RemoteHubClient;
use crate::secrets::{sanitize_child_env, SecretStore};
use crate::types::{
    canonicalize_locator, extract_linear_issue_key, normalize_partial_timestamp, now_rfc3339,
    EvidenceItem, EvidenceTier, OpenResponse, ReadDepth,
};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::process::Command;

pub const LINEAR_GRAPHQL_ENDPOINT: &str = "https://api.linear.app/graphql";

pub struct LinearAdapter {
    secrets: SecretStore,
    client: reqwest::Client,
    linear_bin: Option<String>,
    orca_bin: Option<String>,
    remote_hub: RemoteHubClient,
    disable_remote_fallback: bool,
}

impl LinearAdapter {
    pub fn new(secrets: SecretStore, remote_hub: RemoteHubClient) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .user_agent(concat!("wrr/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_default();
        let linear_bin = resolve_binary("linear").map(|p| p.to_string_lossy().to_string());
        let orca_bin = resolve_orca_binary().map(|p| p.to_string_lossy().to_string());
        Self {
            secrets,
            client,
            linear_bin,
            orca_bin,
            remote_hub,
            disable_remote_fallback: resolved_disable_remote_fallback(),
        }
    }

    pub fn with_disable_remote_fallback(mut self, disable: bool) -> Self {
        self.disable_remote_fallback = disable;
        self
    }

    fn remote_fallback_allowed(&self) -> bool {
        !self.disable_remote_fallback && self.remote_hub.is_configured()
    }

    fn fail_closed(&self, local_err: anyhow::Error) -> anyhow::Error {
        if self.disable_remote_fallback {
            local_err.context(
                "linear local backends unreachable; disable_remote_fallback=true blocks remote hub fallback (fail-closed)",
            )
        } else {
            local_err
        }
    }

    /// Construct a `LinearAdapter` with no local CLI binaries (for testing transparent remote hub fallback).
    pub fn with_remote_only(secrets: SecretStore, remote_hub: RemoteHubClient) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .user_agent(concat!("wrr/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_default();
        Self {
            secrets,
            client,
            linear_bin: None,
            orca_bin: None,
            remote_hub,
            disable_remote_fallback: false,
        }
    }

    pub fn is_linear_locator(locator: &str) -> bool {
        let trimmed = locator.trim();
        if trimmed.contains("linear.app/") {
            return true;
        }
        // Standalone issue key like ENG-123
        if let Some(key) = extract_linear_issue_key(trimmed) {
            if key == trimmed {
                return true;
            }
        }
        false
    }

    async fn graphql_query(&self, query: &str, variables: Value) -> Result<Value> {
        let key = self
            .secrets
            .get_linear_api_key()
            .await
            .ok_or_else(|| anyhow!("missing LINEAR_API_KEY"))?;
        let resp = self
            .client
            .post(LINEAR_GRAPHQL_ENDPOINT)
            .header("Authorization", key)
            .header("Content-Type", "application/json")
            .json(&json!({ "query": query, "variables": variables }))
            .send()
            .await
            .context("Linear GraphQL request failed")?;
        if !resp.status().is_success() {
            return Err(anyhow!("Linear GraphQL HTTP {}", resp.status().as_u16()));
        }
        let body: Value = resp.json().await?;
        if let Some(errs) = body.get("errors").and_then(|v| v.as_array()) {
            if !errs.is_empty() {
                return Err(anyhow!("Linear GraphQL returned errors"));
            }
        }
        Ok(body)
    }

    async fn fetch_issue_graphql(&self, key: &str) -> Result<Value> {
        let gql = r#"
            query IssueById($id: String!) {
                issue(id: $id) {
                    id
                    identifier
                    title
                    url
                    description
                    priority
                    priorityLabel
                    createdAt
                    updatedAt
                    state { name type }
                    project { name }
                    assignee { name displayName }
                    team { key name }
                    comments(first: 6) {
                        nodes {
                            body
                            createdAt
                            user { name }
                        }
                    }
                }
            }
        "#;
        let body = self.graphql_query(gql, json!({ "id": key })).await?;
        body.pointer("/data/issue")
            .filter(|v| !v.is_null())
            .cloned()
            .ok_or_else(|| anyhow!("Linear GraphQL issue {} not found", key))
    }

    async fn search_graphql(&self, query: &str, max_results: usize) -> Result<Vec<Value>> {
        let gql = r#"
            query SearchIssues($term: String!, $first: Int!) {
                searchIssues(term: $term, first: $first) {
                    nodes {
                        id
                        identifier
                        title
                        url
                        description
                        priority
                        priorityLabel
                        createdAt
                        updatedAt
                        state { name type }
                        project { name }
                        assignee { name displayName }
                        team { key name }
                    }
                }
            }
        "#;
        let body = self
            .graphql_query(gql, json!({ "term": query, "first": max_results.clamp(1, 8) }))
            .await?;
        let nodes = body
            .pointer("/data/searchIssues/nodes")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(nodes)
    }

    async fn run_cmd_json(&self, bin: &str, args: &[&str], timeout_secs: u64) -> Result<Value> {
        let mut cmd = Command::new(bin);
        sanitize_child_env(&mut cmd);
        cmd.args(args);
        let out = tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), cmd.output())
            .await
            .map_err(|_| anyhow!("{} {:?} timed out", bin, args))?
            .with_context(|| format!("failed to execute {}", bin))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(anyhow!(
                "{} failed (rc={:?}): {}",
                bin,
                out.status.code(),
                err.chars().take(180).collect::<String>()
            ));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        serde_json::from_str(stdout.trim())
            .with_context(|| format!("{} returned non-JSON", bin))
    }

    async fn fetch_issue_via_chain(&self, key: &str) -> Result<(Value, &'static str)> {
        // 1. Direct Linear GraphQL if LINEAR_API_KEY resolved
        if let Ok(issue) = self.fetch_issue_graphql(key).await {
            return Ok((issue, "linear_graphql"));
        }
        // 2. Local `linear` CLI
        if let Some(ref linear_bin) = self.linear_bin {
            if let Ok(val) = self
                .run_cmd_json(linear_bin, &["issue", "view", key, "--json"], 8)
                .await
            {
                if val.get("identifier").is_some() || val.get("title").is_some() {
                    return Ok((val, "linear_cli"));
                }
            }
        }
        // 3. `orca linear issue <ID> --json`
        let Some(ref orca_bin) = self.orca_bin else {
            return Err(anyhow!(
                "Linear unavailable locally (no LINEAR_API_KEY, linear CLI, or orca CLI)"
            ));
        };
        let val = self
            .run_cmd_json(orca_bin, &["linear", "issue", key, "--json"], 12)
            .await?;
        let issue = val
            .pointer("/result/issue")
            .filter(|v| !v.is_null())
            .cloned()
            .ok_or_else(|| anyhow!("orca linear issue {} returned empty issue", key))?;
        // Attach comments from result.comments if present outside issue object
        let mut issue_obj = issue;
        if let Some(comments) = val.pointer("/result/comments").cloned() {
            if let Some(map) = issue_obj.as_object_mut() {
                map.entry("comments").or_insert(comments);
            }
        }
        Ok((issue_obj, "orca_linear"))
    }

    async fn search_via_chain(&self, query: &str, max_results: usize) -> Result<(Vec<Value>, &'static str)> {
        // If the query explicitly names a Linear issue key (e.g. ENG-123), fetch it directly first!
        let mut results = Vec::new();
        let mut backend = "orca_linear";
        if let Some(key) = extract_linear_issue_key(query) {
            if let Ok((issue, used)) = self.fetch_issue_via_chain(&key).await {
                results.push(issue);
                backend = used;
            }
        }

        // Also run text search for broader context if room remains
        let remaining = max_results.saturating_sub(results.len());
        if remaining > 0 {
            let search_term = extract_clean_linear_search_term(query);
            if !search_term.is_empty() {
                let extra = if let Ok(nodes) = self.search_graphql(&search_term, remaining).await {
                    backend = "linear_graphql";
                    nodes
                } else if let Some(ref orca_bin) = self.orca_bin {
                    if let Ok(val) = self
                        .run_cmd_json(
                            orca_bin,
                            &[
                                "linear",
                                "search",
                                &search_term,
                                "--limit",
                                &remaining.clamp(1, 8).to_string(),
                                "--json",
                            ],
                            12,
                        )
                        .await
                    {
                        backend = "orca_linear";
                        val.pointer("/result/issues")
                            .and_then(|v| v.as_array())
                            .cloned()
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };

                for iss in extra {
                    let id_key = iss
                        .get("identifier")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if !results
                        .iter()
                        .any(|r| r.get("identifier").and_then(|v| v.as_str()) == Some(id_key))
                    {
                        results.push(iss);
                    }
                }
            }
        }
        results.truncate(max_results);
        if results.is_empty() {
            return Err(anyhow!("no Linear issues found for '{}'", query));
        }
        Ok((results, backend))
    }

    pub fn format_issue_evidence(issue: &Value, backend: &str) -> Option<EvidenceItem> {
        let identifier = issue
            .get("identifier")
            .and_then(|v| v.as_str())
            .or_else(|| issue.get("id").and_then(|v| v.as_str()))?;
        let title = issue
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or(identifier);
        let url = issue
            .get("url")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("https://linear.app/issue/{}", identifier));

        let state = issue
            .pointer("/state/name")
            .or_else(|| issue.get("state"))
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown");
        let state_type = issue
            .pointer("/state/type")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let priority = issue
            .get("priorityLabel")
            .and_then(|v| v.as_str())
            .unwrap_or("none");
        let project = issue
            .pointer("/project/name")
            .and_then(|v| v.as_str())
            .unwrap_or("none");
        let assignee = issue
            .pointer("/assignee/name")
            .or_else(|| issue.pointer("/assignee/displayName"))
            .and_then(|v| v.as_str())
            .unwrap_or("unassigned");
        let desc = issue
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        // Scan FULL raw description + full comments BEFORE snippet/line-window truncation
        // so outbound GitHub repos and external HTTPS URLs past line 80 are discovered!
        let mut lead_scan_buf = String::from(desc);
        if let Some(arr) = issue
            .pointer("/comments/nodes")
            .or_else(|| issue.get("comments"))
            .and_then(|v| v.as_array())
        {
            for c in arr {
                if let Some(cb) = c.get("body").and_then(|v| v.as_str()) {
                    lead_scan_buf.push('\n');
                    lead_scan_buf.push_str(cb);
                }
            }
        }
        let extracted_leads = super::extract_outbound_leads(&lead_scan_buf, Some(&url));

        let comments_summary = extract_comments_excerpt(issue, 3);
        let mut full_body = format!(
            "[{}] {} | State: {} ({}) | Priority: {} | Project: {} | Assignee: {}\nURL: {}\n\n{}",
            identifier, title, state, state_type, priority, project, assignee, url, desc
        );
        if !comments_summary.is_empty() {
            full_body.push_str("\n\n## Recent Comments\n");
            full_body.push_str(&comments_summary);
        }

        let snippet: String = full_body.chars().take(520).collect();
        let depth = if desc.is_empty() && comments_summary.is_empty() {
            ReadDepth::SnippetOnly
        } else {
            ReadDepth::PartialWindow
        };

        let mut item = EvidenceItem::new(
            "linear",
            &url,
            format!("{}: {} [{}]", identifier, title, state),
            snippet,
            EvidenceTier::Primary,
            depth,
        );
        // Guarantee canonical source_family = "linear:<issue_key>"
        item.source_family = format!("linear:{}", identifier);
        item.excerpt = Some(full_body);
        item.extracted_leads = extracted_leads;
        item.published_at =
            normalize_partial_timestamp(issue.get("createdAt").and_then(|v| v.as_str()));
        item.updated_at =
            normalize_partial_timestamp(issue.get("updatedAt").and_then(|v| v.as_str()));
        item.metadata = json!({
            "provider": backend,
            "identifier": identifier,
            "state": state,
            "state_type": state_type,
            "priority": priority,
            "project": project,
            "assignee": assignee,
        });
        Some(item)
    }
}

fn extract_clean_linear_search_term(query: &str) -> String {
    // Keep concise high-signal tokens (removing punctuation) for Linear search
    let tokens: Vec<&str> = query
        .split_whitespace()
        .filter(|t| t.len() >= 2)
        .take(5)
        .collect();
    if tokens.is_empty() {
        query.trim().to_string()
    } else {
        tokens.join(" ")
    }
}

fn extract_comments_excerpt(issue: &Value, max_comments: usize) -> String {
    let nodes = issue
        .pointer("/comments/nodes")
        .or_else(|| issue.get("comments"))
        .and_then(|v| v.as_array());
    let Some(arr) = nodes else {
        return String::new();
    };
    let mut parts = Vec::new();
    for c in arr.iter().take(max_comments) {
        let body = c.get("body").and_then(|v| v.as_str()).unwrap_or("").trim();
        if body.is_empty() {
            continue;
        }
        let created = c.get("createdAt").and_then(|v| v.as_str()).unwrap_or("");
        let excerpt: String = body.chars().take(600).collect();
        parts.push(format!("- [{}] {}", created, excerpt));
    }
    parts.join("\n")
}

#[async_trait]
impl SourceAdapter for LinearAdapter {
    fn id(&self) -> &str {
        "linear"
    }

    fn display_name(&self) -> &str {
        "Linear Live Work State (GraphQL / linear CLI / orca linear)"
    }

    fn dialect_hint(&self) -> &str {
        "Live Linear issues, project status, acceptance state, workflow states, and ticket comments (e.g. ENG-123); cross-check against Obsidian notes."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        match self.search_via_chain(query, max_results).await {
            Ok((issues, backend)) => {
                let items = issues
                    .iter()
                    .filter_map(|iss| Self::format_issue_evidence(iss, backend))
                    .collect();
                Ok(items)
            }
            Err(local_err) => {
                if self.remote_fallback_allowed() {
                    return self
                        .remote_hub
                        .query_source_evidence("linear", query, max_results)
                        .await;
                }
                Err(self.fail_closed(local_err))
            }
        }
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let key = extract_linear_issue_key(locator)
            .ok_or_else(|| anyhow!("no Linear issue key found in '{}'", locator))?;
        let (issue, backend) = match self.fetch_issue_via_chain(&key).await {
            Ok(res) => res,
            Err(local_err) => {
                if self.remote_fallback_allowed() {
                    return self.remote_hub.open(locator, line_range).await;
                }
                return Err(self.fail_closed(local_err));
            }
        };
        let item = Self::format_issue_evidence(&issue, backend)
            .ok_or_else(|| anyhow!("failed to parse Linear issue {}", key))?;
        let full = item.excerpt.unwrap_or(item.snippet);
        let (sliced, range, total, depth) = slice_lines(&full, line_range, 160);
        Ok(OpenResponse {
            locator: item.locator.clone(),
            canonical_key: canonicalize_locator(&item.locator),
            source: "linear".to_string(),
            title: item.title,
            tier: EvidenceTier::Primary,
            read_depth: depth,
            line_range: Some(range),
            total_lines: total,
            content: sliced,
            vault_zone: None,
            vault_status: None,
            wikilinks: Vec::new(),
            backlinks: Vec::new(),
            extracted_leads: item.extracted_leads,
            metadata: item.metadata,
            published_at: item.published_at,
            updated_at: item.updated_at,
            observed_at: now_rfc3339(),
            ..Default::default()

        })
    }
}
