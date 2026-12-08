use super::{slice_lines, SourceAdapter};
use crate::profile::resolve_binary;
use crate::secrets::{sanitize_child_env, SecretStore};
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

pub const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";
pub const GITHUB_USER_AGENT: &str = concat!("wrr/", env!("CARGO_PKG_VERSION"));
const GITHUB_ACCEPT_JSON: &str = "application/vnd.github+json";
const GITHUB_ACCEPT_RAW: &str = "application/vnd.github.raw+json";
const GITHUB_API_VERSION: &str = "2022-11-28";

pub struct GitHubAdapter {
    secrets: SecretStore,
    client: reqwest::Client,
    api_base: String,
    gh_bin: Option<String>,
}

impl GitHubAdapter {
    pub fn new(secrets: SecretStore) -> Self {
        let gh_bin = resolve_binary("gh").map(|p| p.to_string_lossy().to_string());
        Self::with_api_base(secrets, DEFAULT_GITHUB_API_BASE, gh_bin)
    }

    pub fn with_api_base(
        secrets: SecretStore,
        api_base: impl Into<String>,
        gh_bin: Option<String>,
    ) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .user_agent(GITHUB_USER_AGENT)
            .build()
            .unwrap_or_default();
        Self {
            secrets,
            client,
            api_base: api_base.into().trim_end_matches('/').to_string(),
            gh_bin,
        }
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

    fn detect_explicit_owner_repo(query: &str) -> Option<(String, String)> {
        static RE_GH_URL: OnceLock<Regex> = OnceLock::new();
        let re_url = RE_GH_URL.get_or_init(|| {
            Regex::new(r"https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)").unwrap()
        });
        if let Some(cap) = re_url.captures(query) {
            let owner = cap[1].to_string();
            let repo = cap[2].trim_end_matches(".git").to_string();
            return Some((owner, repo));
        }
        None
    }

    async fn rest_get_json(
        &self,
        path: &str,
        query_params: &[(&str, String)],
        token: &str,
    ) -> Result<Value> {
        let url = format!("{}/{}", self.api_base, path.trim_start_matches('/'));
        let mut req = self
            .client
            .get(&url)
            .header("Authorization", format!("Bearer {}", token))
            .header("Accept", GITHUB_ACCEPT_JSON)
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header("User-Agent", GITHUB_USER_AGENT);
        if !query_params.is_empty() {
            req = req.query(query_params);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("GitHub REST GET {} failed", path))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!(
                "GitHub REST {} returned HTTP {}: {}",
                path,
                status.as_u16(),
                body.chars().take(180).collect::<String>()
            ));
        }
        resp.json::<Value>()
            .await
            .with_context(|| format!("invalid JSON from GitHub REST {}", path))
    }

    async fn rest_get_raw(&self, path: &str, token: &str) -> Result<String> {
        let url = format!("{}/{}", self.api_base, path.trim_start_matches('/'));
        let resp = self
            .client
            .get(&url)
            .header("Authorization", format!("Bearer {}", token))
            .header("Accept", GITHUB_ACCEPT_RAW)
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header("User-Agent", GITHUB_USER_AGENT)
            .send()
            .await
            .with_context(|| format!("GitHub REST raw GET {} failed", path))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!(
                "GitHub REST raw {} returned HTTP {}: {}",
                path,
                status.as_u16(),
                body.chars().take(180).collect::<String>()
            ));
        }
        resp.text()
            .await
            .with_context(|| format!("failed to read text from GitHub REST {}", path))
    }

    fn repo_json_to_evidence(r: &Value, is_trending: bool, provider: &str) -> Option<EvidenceItem> {
        let url = r
            .get("html_url")
            .or_else(|| r.get("url"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())?;
        let full_name = r
            .get("full_name")
            .or_else(|| r.get("fullName"))
            .and_then(|v| v.as_str())
            .unwrap_or(url);
        let desc = r.get("description").and_then(|v| v.as_str()).unwrap_or("");
        let stars = r
            .get("stargazers_count")
            .or_else(|| r.get("stargazersCount"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let license = r
            .pointer("/license/spdx_id")
            .or_else(|| r.pointer("/license/spdxId"))
            .or_else(|| r.pointer("/license/name"))
            .or_else(|| r.get("license"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let created_at = r
            .get("created_at")
            .or_else(|| r.get("createdAt"))
            .and_then(|v| v.as_str());
        let updated_at = r
            .get("pushed_at")
            .or_else(|| r.get("updated_at"))
            .or_else(|| r.get("updatedAt"))
            .and_then(|v| v.as_str());

        let (title, snippet, kind) = if is_trending {
            (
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
                "trending_repository",
            )
        } else {
            (
                format!("{} (★{})", full_name, stars),
                format!("Repository {} (license={}): {}", full_name, license, desc),
                "repository",
            )
        };

        let mut item = EvidenceItem::new(
            "github",
            url,
            title,
            snippet,
            EvidenceTier::Primary,
            ReadDepth::SnippetOnly,
        );
        item.published_at = normalize_partial_timestamp(created_at);
        item.updated_at = normalize_partial_timestamp(updated_at);
        item.metadata = serde_json::json!({
            "provider": provider,
            "full_name": full_name,
            "stargazers_count": stars,
            "created_at": created_at,
            "pushed_at": updated_at,
            "license": license,
            "kind": kind
        });
        Some(item)
    }

    async fn search_via_rest(
        &self,
        query: &str,
        max_results: usize,
        token: &str,
    ) -> Result<Vec<EvidenceItem>> {
        let mut items: Vec<EvidenceItem> = Vec::new();
        let mut any_request_ok = false;
        let mut last_err: Option<anyhow::Error> = None;

        // 0a. Direct repository lookup when query names a github.com/<owner>/<repo> URL
        if let Some((owner, repo)) = Self::detect_explicit_owner_repo(query) {
            match self
                .rest_get_json(&format!("repos/{}/{}", owner, repo), &[], token)
                .await
            {
                Ok(val) => {
                    any_request_ok = true;
                    if let Some(item) = Self::repo_json_to_evidence(&val, false, "github_rest") {
                        items.push(item);
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }

        // 0b. Trending repositories when trending cues are detected
        if Self::is_trending_query(query) && items.len() < max_results {
            let clean_q: String = query
                .split_whitespace()
                .filter(|w| {
                    let wl = w.to_ascii_lowercase();
                    !matches!(
                        wl.as_str(),
                        "trending" | "hot" | "rising" | "new" | "recent" | "repos" | "repo" | "github"
                    )
                })
                .collect::<Vec<_>>()
                .join(" ");
            let base_q = if clean_q.trim().is_empty() {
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
            let per_page = max_results.clamp(1, 4).to_string();

            let primary_q = format!("{} created:>{}", base_q, created_cutoff);
            let mut trending_val = self
                .rest_get_json(
                    "search/repositories",
                    &[
                        ("q", primary_q),
                        ("sort", "stars".to_string()),
                        ("order", "desc".to_string()),
                        ("per_page", per_page.clone()),
                    ],
                    token,
                )
                .await;
            if matches!(
                &trending_val,
                Ok(v) if v.get("items").and_then(|x| x.as_array()).map(|a| a.is_empty()).unwrap_or(true)
            ) || trending_val.is_err()
            {
                let fallback_q = format!("{} pushed:>{}", base_q, pushed_cutoff);
                if let Ok(v2) = self
                    .rest_get_json(
                        "search/repositories",
                        &[
                            ("q", fallback_q),
                            ("sort", "stars".to_string()),
                            ("order", "desc".to_string()),
                            ("per_page", per_page),
                        ],
                        token,
                    )
                    .await
                {
                    trending_val = Ok(v2);
                }
            }
            match trending_val {
                Ok(val) => {
                    any_request_ok = true;
                    if let Some(arr) = val.get("items").and_then(|v| v.as_array()) {
                        for r in arr {
                            if let Some(item) =
                                Self::repo_json_to_evidence(r, true, "github_rest")
                            {
                                if !items.iter().any(|x| x.locator == item.locator) {
                                    items.push(item);
                                }
                            }
                        }
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }

        // 1. Search repositories via /search/repositories
        if items.len() < max_results {
            let per_page = (max_results - items.len()).clamp(1, 8).to_string();
            match self
                .rest_get_json(
                    "search/repositories",
                    &[("q", query.to_string()), ("per_page", per_page)],
                    token,
                )
                .await
            {
                Ok(val) => {
                    any_request_ok = true;
                    if let Some(arr) = val.get("items").and_then(|v| v.as_array()) {
                        for r in arr {
                            if let Some(item) =
                                Self::repo_json_to_evidence(r, false, "github_rest")
                            {
                                if !items.iter().any(|x| x.locator == item.locator) {
                                    items.push(item);
                                }
                            }
                        }
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }

        // 2. Search code via /search/code (authenticated REST unlocks code search)
        if items.len() < max_results {
            let rem = (max_results - items.len()).min(2).to_string();
            if let Ok(val) = self
                .rest_get_json(
                    "search/code",
                    &[("q", query.to_string()), ("per_page", rem)],
                    token,
                )
                .await
            {
                any_request_ok = true;
                if let Some(arr) = val.get("items").and_then(|v| v.as_array()) {
                    for hit in arr {
                        let url = hit.get("html_url").and_then(|v| v.as_str()).unwrap_or("");
                        if url.is_empty() || items.iter().any(|x| x.locator == url) {
                            continue;
                        }
                        let path = hit.get("path").and_then(|v| v.as_str()).unwrap_or(url);
                        let repo_name = hit
                            .pointer("/repository/full_name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("github");
                        let repo_desc = hit
                            .pointer("/repository/description")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let mut item = EvidenceItem::new(
                            "github",
                            url,
                            format!("{}: {}", repo_name, path),
                            format!("Code match in {} at {}: {}", repo_name, path, repo_desc),
                            EvidenceTier::Primary,
                            ReadDepth::SnippetOnly,
                        );
                        item.metadata = serde_json::json!({
                            "provider": "github_rest",
                            "kind": "code",
                            "repository": repo_name,
                            "path": path
                        });
                        items.push(item);
                    }
                }
            }
        }

        // 3. Search issues/PRs if room remains
        if items.len() < max_results {
            let issue_query: String = query
                .split_whitespace()
                .filter(|tok| !(tok.len() == 4 && tok.chars().all(|c| c.is_ascii_digit())))
                .collect::<Vec<_>>()
                .join(" ");
            let rem = (max_results - items.len()).min(3).to_string();
            if !issue_query.is_empty() {
                if let Ok(val) = self
                    .rest_get_json(
                        "search/issues",
                        &[("q", issue_query), ("per_page", rem)],
                        token,
                    )
                    .await
                {
                    any_request_ok = true;
                    if let Some(arr) = val.get("items").and_then(|v| v.as_array()) {
                        for iss in arr {
                            let url = iss.get("html_url").and_then(|v| v.as_str()).unwrap_or("");
                            if url.is_empty() || items.iter().any(|x| x.locator == url) {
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
                                iss.get("created_at").and_then(|v| v.as_str()),
                            );
                            item.updated_at = normalize_partial_timestamp(
                                iss.get("updated_at").and_then(|v| v.as_str()),
                            );
                            item.metadata = serde_json::json!({
                                "provider": "github_rest",
                                "kind": "issue",
                                "state": iss.get("state")
                            });
                            items.push(item);
                        }
                    }
                }
            }
        }

        items.truncate(max_results);
        if !any_request_ok {
            if let Some(e) = last_err {
                return Err(e);
            }
        }
        Ok(items)
    }

    async fn open_via_rest(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
        token: &str,
    ) -> Result<OpenResponse> {
        let (re_blob, re_issue, re_repo) = github_locator_regexes();

        if let Some(cap) = re_blob.captures(locator) {
            let (owner, repo, git_ref, path) = (&cap[1], &cap[2], &cap[3], &cap[4]);
            let api_path = format!("repos/{}/{}/contents/{}?ref={}", owner, repo, path, git_ref);
            let raw = self.rest_get_raw(&api_path, token).await?;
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
                metadata: serde_json::json!({ "provider": "github_rest", "kind": "blob" }),
                published_at: None,
                updated_at: None,
                observed_at: now_rfc3339(),
            });
        }

        if let Some(cap) = re_issue.captures(locator) {
            let (owner, repo, num) = (&cap[1], &cap[2], &cap[3]);
            let api_path = format!("repos/{}/{}/issues/{}", owner, repo, num);
            let val = self.rest_get_json(&api_path, &[], token).await?;
            let title = val
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or(locator)
                .to_string();
            let body = val.get("body").and_then(|v| v.as_str()).unwrap_or("");
            let full = format!(
                "# {}\nState: {}\n\n{}",
                title,
                val.get("state").and_then(|v| v.as_str()).unwrap_or("unknown"),
                body
            );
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
                metadata: serde_json::json!({
                    "provider": "github_rest",
                    "kind": "issue",
                    "state": val.get("state")
                }),
                published_at: normalize_partial_timestamp(
                    val.get("created_at").and_then(|v| v.as_str()),
                ),
                updated_at: normalize_partial_timestamp(
                    val.get("updated_at").and_then(|v| v.as_str()),
                ),
                observed_at: now_rfc3339(),
            });
        }

        if let Some(cap) = re_repo.captures(locator) {
            let (owner, repo) = (&cap[1], &cap[2]);
            let repo_meta = self
                .rest_get_json(&format!("repos/{}/{}", owner, repo), &[], token)
                .await
                .ok();
            let readme_res = self
                .rest_get_raw(&format!("repos/{}/{}/readme", owner, repo), token)
                .await;

            let (raw_content, title, kind) = match readme_res {
                Ok(readme) => (
                    readme,
                    format!("{}/{} README", owner, repo),
                    "repository_readme",
                ),
                Err(_) => {
                    let meta = repo_meta.as_ref().ok_or_else(|| {
                        anyhow!(
                            "failed to fetch repository metadata or README for {}/{}",
                            owner,
                            repo
                        )
                    })?;
                    let desc = meta
                        .get("description")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let stars = meta
                        .get("stargazers_count")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    let default_branch = meta
                        .get("default_branch")
                        .and_then(|v| v.as_str())
                        .unwrap_or("main");
                    let summary = format!(
                        "# {}/{}\nStars: {} | Default Branch: {}\n\n{}",
                        owner, repo, stars, default_branch, desc
                    );
                    (
                        summary,
                        format!("{}/{}", owner, repo),
                        "repository_metadata",
                    )
                }
            };

            let (sliced, range, total, depth) = slice_lines(&raw_content, line_range, 160);
            let published_at = repo_meta
                .as_ref()
                .and_then(|m| m.get("created_at").and_then(|v| v.as_str()))
                .and_then(|s| normalize_partial_timestamp(Some(s)));
            let updated_at = repo_meta
                .as_ref()
                .and_then(|m| {
                    m.get("pushed_at")
                        .or_else(|| m.get("updated_at"))
                        .and_then(|v| v.as_str())
                })
                .and_then(|s| normalize_partial_timestamp(Some(s)));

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
                metadata: serde_json::json!({
                    "provider": "github_rest",
                    "kind": kind,
                    "owner": owner,
                    "repo": repo,
                    "stargazers_count": repo_meta.as_ref().and_then(|m| m.get("stargazers_count")),
                }),
                published_at,
                updated_at,
                observed_at: now_rfc3339(),
            });
        }

        Err(anyhow!("unrecognized GitHub locator: {}", locator))
    }

    async fn search_trending_repos_gh(&self, query: &str, limit: usize) -> Vec<EvidenceItem> {
        let clean_q: String = query
            .split_whitespace()
            .filter(|w| {
                let wl = w.to_ascii_lowercase();
                !matches!(
                    wl.as_str(),
                    "trending" | "hot" | "rising" | "new" | "recent" | "repos" | "repo" | "github"
                )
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
                if let Some(item) = Self::repo_json_to_evidence(&r, true, "gh_cli") {
                    items.push(item);
                }
            }
        }
        items
    }

    async fn run_gh(&self, args: &[&str]) -> Result<String> {
        let gh_bin = self
            .gh_bin
            .as_deref()
            .ok_or_else(|| anyhow!("gh CLI not installed and no GITHUB_TOKEN/GH_TOKEN resolved"))?;
        let mut cmd = Command::new(gh_bin);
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

fn github_locator_regexes() -> (&'static Regex, &'static Regex, &'static Regex) {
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
    (re_blob, re_issue, re_repo)
}

#[async_trait]
impl SourceAdapter for GitHubAdapter {
    fn id(&self) -> &'static str {
        "github"
    }

    fn display_name(&self) -> &'static str {
        "GitHub REST API / CLI (repos, code, issues, commit SHA)"
    }

    fn dialect_hint(&self) -> &'static str {
        "GitHub repositories, source code, issues, PRs, and commit SHA file inspection; concise English keywords or owner/repo names work best."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        // Prefer direct authenticated GitHub REST when GITHUB_TOKEN / GH_TOKEN is available in SecretStore
        if let Some(token) = self.secrets.get_github_token().await {
            match self.search_via_rest(query, max_results, &token).await {
                Ok(items) => return Ok(items),
                Err(rest_err) => {
                    if self.gh_bin.is_none() {
                        return Err(rest_err);
                    }
                }
            }
        }

        let limit_s = max_results.clamp(1, 8).to_string();
        let mut items = Vec::new();

        // 0. Hot / Newly Trending Repository Discovery when trending cues are detected
        if Self::is_trending_query(query) {
            let trending = self
                .search_trending_repos_gh(query, max_results.clamp(1, 4))
                .await;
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
                        if let Some(item) = Self::repo_json_to_evidence(&r, false, "gh_cli") {
                            if !items.iter().any(|x| x.locator == item.locator) {
                                items.push(item);
                            }
                        }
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
                                "provider": "gh_cli",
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
        // Direct authenticated GitHub REST when token is resolved in SecretStore
        if let Some(token) = self.secrets.get_github_token().await {
            match self.open_via_rest(locator, line_range, &token).await {
                Ok(opened) => return Ok(opened),
                Err(rest_err) => {
                    if self.gh_bin.is_none() {
                        return Err(rest_err);
                    }
                }
            }
        }

        let (re_blob, re_issue, re_repo) = github_locator_regexes();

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
                metadata: serde_json::json!({ "provider": "gh_cli", "kind": "blob" }),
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
            let title = val
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or(locator)
                .to_string();
            let body = val.get("body").and_then(|v| v.as_str()).unwrap_or("");
            let full = format!(
                "# {}\nState: {}\n\n{}",
                title,
                val.get("state").and_then(|v| v.as_str()).unwrap_or("unknown"),
                body
            );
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
                metadata: serde_json::json!({
                    "provider": "gh_cli",
                    "kind": "issue",
                    "state": val.get("state")
                }),
                published_at: normalize_partial_timestamp(
                    val.get("created_at").and_then(|v| v.as_str()),
                ),
                updated_at: normalize_partial_timestamp(
                    val.get("updated_at").and_then(|v| v.as_str()),
                ),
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
                metadata: serde_json::json!({
                    "provider": "gh_cli",
                    "kind": "repository_readme",
                    "owner": owner,
                    "repo": repo
                }),
                published_at: None,
                updated_at: None,
                observed_at: now_rfc3339(),
            });
        }

        Err(anyhow!("unrecognized GitHub locator: {}", locator))
    }
}
