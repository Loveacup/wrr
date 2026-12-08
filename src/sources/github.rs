use super::{slice_lines, SourceAdapter};
use crate::profile::resolve_binary_or_name;
use crate::secrets::sanitize_child_env;
use crate::types::{
    canonicalize_locator, normalize_partial_timestamp, now_rfc3339, EvidenceItem, EvidenceTier,
    OpenResponse, ReadDepth,
};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;
use tokio::process::Command;

pub struct GitHubAdapter {
    gh_bin: String,
}

impl GitHubAdapter {
    pub fn new() -> Self {
        let gh_bin = resolve_binary_or_name("gh");
        Self { gh_bin }
    }

    pub fn is_trending_query(query: &str) -> bool {
        let low = query.to_ascii_lowercase();
        let cues = [
            "trending",
            "hot",
            "rising",
            "new repo",
            "new tool",
            "recent repo",
            "新热",
            "热门",
            "近期开源",
            "最新开源",
            "飙升",
            "rising stars",
        ];
        cues.iter().any(|c| low.contains(c))
    }

    async fn search_trending_repos(&self, query: &str, limit: usize) -> Vec<EvidenceItem> {
        let clean_q: String = query
            .split_whitespace()
            .filter(|w| {
                let wl = w.to_ascii_lowercase();
                !matches!(wl.as_str(), "trending" | "hot" | "rising" | "new" | "recent" | "repos" | "repo" | "github")
            })
            .collect::<Vec<_>>()
            .join(" ");
        let effective_q = if clean_q.trim().is_empty() {
            "stars:>50".to_string()
        } else {
            clean_q
        };
        let created_cutoff = (chrono::Utc::now() - chrono::Duration::days(180))
            .format("%Y-%m-%d")
            .to_string();
        let pushed_cutoff = (chrono::Utc::now() - chrono::Duration::days(30))
            .format("%Y-%m-%d")
            .to_string();
        let created_arg = format!(">{}", created_cutoff);
        let pushed_arg = format!(">{}", pushed_cutoff);
        let limit_s = limit.clamp(1, 6).to_string();

        let out = self
            .run_gh(&[
                "search",
                "repos",
                &effective_q,
                "--created",
                &created_arg,
                "--sort",
                "stars",
                "--order",
                "desc",
                "--limit",
                &limit_s,
                "--json",
                "fullName,url,description,stargazersCount,updatedAt,createdAt,license",
            ])
            .await
            .or_else(|_| Err(anyhow!("retry with pushed")))
            .ok();

        let raw = match out {
            Some(s) if s.trim() != "[]" && !s.trim().is_empty() => s,
            _ => match self
                .run_gh(&[
                    "search",
                    "repos",
                    &effective_q,
                    "--updated",
                    &pushed_arg,
                    "--sort",
                    "stars",
                    "--order",
                    "desc",
                    "--limit",
                    &limit_s,
                    "--json",
                    "fullName,url,description,stargazersCount,updatedAt,createdAt,license",
                ])
                .await
            {
                Ok(s) => s,
                Err(_) => return Vec::new(),
            },
        };

        let mut items = Vec::new();
        if let Ok(Value::Array(arr)) = serde_json::from_str(&raw) {
            for r in arr {
                let url = r.get("url").and_then(|v| v.as_str()).unwrap_or("");
                if url.is_empty() {
                    continue;
                }
                let full_name = r.get("fullName").and_then(|v| v.as_str()).unwrap_or(url);
                let desc = r.get("description").and_then(|v| v.as_str()).unwrap_or("");
                let stars = r.get("stargazersCount").and_then(|v| v.as_u64()).unwrap_or(0);
                let license = r
                    .pointer("/license/spdxId")
                    .or_else(|| r.pointer("/license/name"))
                    .or_else(|| r.get("license"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let created_at = r.get("createdAt").and_then(|v| v.as_str());
                let updated_at = r.get("updatedAt").and_then(|v| v.as_str());

                let mut item = EvidenceItem::new(
                    "github",
                    url,
                    format!("[Trending] {} (★{}, {})", full_name, stars, license),
                    format!(
                        "Trending repository {} (stars={}, license={}, created={}, updated={}): {}",
                        full_name,
                        stars,
                        license,
                        created_at.unwrap_or("?"),
                        updated_at.unwrap_or("?"),
                        desc
                    ),
                    EvidenceTier::Primary,
                    ReadDepth::SnippetOnly,
                );
                item.published_at = normalize_partial_timestamp(created_at);
                item.updated_at = normalize_partial_timestamp(updated_at);
                item.metadata = serde_json::json!({
                    "full_name": full_name,
                    "stargazers_count": stars,
                    "created_at": created_at,
                    "pushed_at": updated_at,
                    "license": license,
                    "kind": "trending_repository"
                });
                items.push(item);
            }
        }
        items
    }

    async fn run_gh(&self, args: &[&str]) -> Result<String> {
        let mut cmd = Command::new(&self.gh_bin);
        sanitize_child_env(&mut cmd);
        cmd.args(args);
        let output = tokio::time::timeout(std::time::Duration::from_secs(20), cmd.output())
            .await
            .map_err(|_| anyhow!("gh {:?} timed out", args))?
            .context("failed to execute gh CLI")?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow!(
                "gh failed (rc={:?}): {}",
                output.status.code(),
                err.chars().take(200).collect::<String>()
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

#[async_trait]
impl SourceAdapter for GitHubAdapter {
    fn id(&self) -> &'static str {
        "github"
    }

    fn display_name(&self) -> &'static str {
        "GitHub CLI / API (repos, code, issues, commit SHA)"
    }

    fn dialect_hint(&self) -> &'static str {
        "GitHub repositories, source code, issues, PRs, and commit SHA file inspection; concise English keywords or owner/repo names work best."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let limit_s = max_results.clamp(1, 8).to_string();
        let mut items = Vec::new();

        // 0. Hot / Newly Trending Repository Discovery when trending cues are detected
        if Self::is_trending_query(query) {
            let trending = self.search_trending_repos(query, max_results.clamp(1, 4)).await;
            items.extend(trending);
        }

        // 1. Search repositories
        if items.len() < max_results {
            if let Ok(out) = self
                .run_gh(&[
                    "search",
                    "repos",
                    query,
                    "--limit",
                    &limit_s,
                    "--json",
                    "fullName,url,description,stargazersCount,updatedAt,createdAt,license",
                ])
                .await
            {
                if let Ok(Value::Array(arr)) = serde_json::from_str(&out) {
                    for r in arr {
                        let url = r.get("url").and_then(|v| v.as_str()).unwrap_or("");
                        if url.is_empty() || items.iter().any(|x| x.locator == url) {
                            continue;
                        }
                        let full_name = r.get("fullName").and_then(|v| v.as_str()).unwrap_or(url);
                        let desc = r.get("description").and_then(|v| v.as_str()).unwrap_or("");
                        let stars = r.get("stargazersCount").and_then(|v| v.as_u64()).unwrap_or(0);
                        let license = r
                            .pointer("/license/spdxId")
                            .or_else(|| r.pointer("/license/name"))
                            .or_else(|| r.get("license"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");
                        let created_at = r.get("createdAt").and_then(|v| v.as_str());
                        let updated_at = r.get("updatedAt").and_then(|v| v.as_str());
                        let mut item = EvidenceItem::new(
                            "github",
                            url,
                            format!("{} (★{})", full_name, stars),
                            format!("Repository {} (license={}): {}", full_name, license, desc),
                            EvidenceTier::Primary,
                            ReadDepth::SnippetOnly,
                        );
                        item.published_at = normalize_partial_timestamp(created_at);
                        item.updated_at = normalize_partial_timestamp(updated_at);
                        item.metadata = serde_json::json!({
                            "full_name": full_name,
                            "stargazers_count": stars,
                            "created_at": created_at,
                            "pushed_at": updated_at,
                            "license": license,
                            "kind": "repository"
                        });
                        items.push(item);
                    }
                }
            }
        }

        // 2. Also search issues/PRs if we still have room (strip bare 4-digit years so GitHub doesn't match issue #2025/#2026!)
        if items.len() < max_results {
            let issue_query: String = query
                .split_whitespace()
                .filter(|tok| !(tok.len() == 4 && tok.chars().all(|c| c.is_ascii_digit())))
                .collect::<Vec<_>>()
                .join(" ");
            let rem = (max_results - items.len()).min(3).to_string();
            if !issue_query.is_empty() {
                if let Ok(out) = self
                    .run_gh(&[
                        "search",
                        "issues",
                        &issue_query,
                        "--limit",
                        &rem,
                        "--json",
                        "title,url,body,createdAt,updatedAt,state",
                    ])
                    .await
                {
                if let Ok(Value::Array(arr)) = serde_json::from_str(&out) {
                    for iss in arr {
                        let url = iss.get("url").and_then(|v| v.as_str()).unwrap_or("");
                        if url.is_empty() {
                            continue;
                        }
                        let title = iss.get("title").and_then(|v| v.as_str()).unwrap_or(url);
                        let body = iss.get("body").and_then(|v| v.as_str()).unwrap_or("");
                        let snippet: String = body.chars().take(420).collect();
                        let mut item = EvidenceItem::new(
                            "github",
                            url,
                            title,
                            snippet,
                            EvidenceTier::Primary,
                            ReadDepth::SnippetOnly,
                        );
                        item.published_at = normalize_partial_timestamp(
                            iss.get("createdAt").and_then(|v| v.as_str()),
                        );
                        item.updated_at = normalize_partial_timestamp(
                            iss.get("updatedAt").and_then(|v| v.as_str()),
                        );
                        item.metadata = serde_json::json!({
                            "kind": "issue",
                            "state": iss.get("state")
                        });
                        items.push(item);
                    }
                }
            }
            }
        }

        Ok(items)
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        static RE_BLOB: OnceLock<Regex> = OnceLock::new();
        static RE_ISSUE: OnceLock<Regex> = OnceLock::new();
        static RE_REPO: OnceLock<Regex> = OnceLock::new();

        let re_blob = RE_BLOB.get_or_init(|| {
            Regex::new(r"^https?://github\.com/([^/]+)/([^/]+)/blob/([^/]+)/(.+?)(?:#.*)?$").unwrap()
        });
        let re_issue = RE_ISSUE.get_or_init(|| {
            Regex::new(r"^https?://github\.com/([^/]+)/([^/]+)/(?:issues|pull)/(\d+)").unwrap()
        });
        let re_repo = RE_REPO.get_or_init(|| {
            Regex::new(r"^https?://github\.com/([^/]+)/([^/?#]+)/?$").unwrap()
        });

        if let Some(cap) = re_blob.captures(locator) {
            let (owner, repo, git_ref, path) = (&cap[1], &cap[2], &cap[3], &cap[4]);
            let api_path = format!("repos/{}/{}/contents/{}?ref={}", owner, repo, path, git_ref);
            let raw = self
                .run_gh(&["api", "-H", "Accept: application/vnd.github.raw+json", &api_path])
                .await?;
            let (sliced, range, total, depth) = slice_lines(&raw, line_range, 160);
            return Ok(OpenResponse {
                locator: locator.to_string(),
                canonical_key: canonicalize_locator(locator),
                source: "github".to_string(),
                title: format!("{}/{}@{} ({})", owner, repo, git_ref, path),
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
                metadata: serde_json::Value::Null,
                published_at: None,
                updated_at: None,
                observed_at: now_rfc3339(),
            });
        }

        if let Some(cap) = re_issue.captures(locator) {
            let (owner, repo, num) = (&cap[1], &cap[2], &cap[3]);
            let api_path = format!("repos/{}/{}/issues/{}", owner, repo, num);
            let raw = self.run_gh(&["api", &api_path]).await?;
            let val: Value = serde_json::from_str(&raw)?;
            let title = val.get("title").and_then(|v| v.as_str()).unwrap_or(locator).to_string();
            let body = val.get("body").and_then(|v| v.as_str()).unwrap_or("");
            let full = format!("# {}\nState: {}\n\n{}", title, val.get("state").and_then(|v| v.as_str()).unwrap_or("unknown"), body);
            let (sliced, range, total, depth) = slice_lines(&full, line_range, 160);
            return Ok(OpenResponse {
                locator: locator.to_string(),
                canonical_key: canonicalize_locator(locator),
                source: "github".to_string(),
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
                metadata: serde_json::json!({ "kind": "issue", "state": val.get("state") }),
                published_at: normalize_partial_timestamp(val.get("created_at").and_then(|v| v.as_str())),
                updated_at: normalize_partial_timestamp(val.get("updated_at").and_then(|v| v.as_str())),
                observed_at: now_rfc3339(),
            });
        }

        if let Some(cap) = re_repo.captures(locator) {
            let (owner, repo) = (&cap[1], &cap[2]);
            let api_path = format!("repos/{}/{}/readme", owner, repo);
            let raw = self
                .run_gh(&["api", "-H", "Accept: application/vnd.github.raw+json", &api_path])
                .await?;
            let (sliced, range, total, depth) = slice_lines(&raw, line_range, 160);
            return Ok(OpenResponse {
                locator: locator.to_string(),
                canonical_key: canonicalize_locator(locator),
                source: "github".to_string(),
                title: format!("{}/{} README", owner, repo),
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
                metadata: serde_json::json!({ "kind": "repository_readme", "owner": owner, "repo": repo }),
                published_at: None,
                updated_at: None,
                observed_at: now_rfc3339(),
            });
        }

        Err(anyhow!("unrecognized GitHub locator: {}", locator))
    }
}
