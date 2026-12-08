use super::{slice_lines, SourceAdapter};
use crate::profile::{
    resolve_binary, resolved_obsidian_collections, resolved_obsidian_vault_path,
};
use crate::remote::RemoteHubClient;
use crate::secrets::{sanitize_child_env, SecretStore};
use crate::types::{
    canonicalize_locator, canonicalize_obsidian_source_family, normalize_partial_timestamp,
    now_rfc3339, EvidenceItem, EvidenceTier, OpenResponse, ReadDepth, VaultStatus, VaultZone,
};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use tokio::process::Command;

pub struct ObsidianQmdAdapter {
    vault_root: Option<PathBuf>,
    collections: Vec<String>,
    qmd_bin: Option<String>,
    remote_hub: RemoteHubClient,
}

impl ObsidianQmdAdapter {
    pub fn new(remote_hub: RemoteHubClient) -> Self {
        let vault_root = resolved_obsidian_vault_path().map(PathBuf::from);
        let collections = resolved_obsidian_collections();
        let qmd_bin = resolve_binary("qmd").map(|p| p.to_string_lossy().to_string());
        Self {
            vault_root,
            collections,
            qmd_bin,
            remote_hub,
        }
    }

    pub fn with_vault_root(vault_root: impl Into<PathBuf>) -> Self {
        Self {
            vault_root: Some(vault_root.into()),
            collections: resolved_obsidian_collections(),
            qmd_bin: resolve_binary("qmd").map(|p| p.to_string_lossy().to_string()),
            remote_hub: RemoteHubClient::disabled(SecretStore::new()),
        }
    }

    pub fn with_vault_root_and_remote(
        vault_root: Option<PathBuf>,
        remote_hub: RemoteHubClient,
    ) -> Self {
        Self {
            vault_root,
            collections: vec!["default".to_string()],
            qmd_bin: None,
            remote_hub,
        }
    }

    pub fn has_local_vault(&self) -> bool {
        self.vault_root
            .as_deref()
            .map(|p| p.is_dir())
            .unwrap_or(false)
    }

    /// Strictly READ-ONLY `qmd search` or `qmd vsearch`. Never writes to `~/.cache/qmd`.
    async fn run_qmd_query(
        &self,
        subcmd: &str,
        query: &str,
        collection: &str,
        limit: usize,
    ) -> Result<Vec<Value>> {
        let Some(ref qmd_bin) = self.qmd_bin else {
            return Err(anyhow!("qmd binary not found"));
        };
        let mut cmd = Command::new(qmd_bin);
        sanitize_child_env(&mut cmd);
        cmd.args([
            subcmd,
            query,
            "-c",
            collection,
            "-n",
            &limit.to_string(),
            "--format",
            "json",
            "--full-path",
        ]);
        let output = tokio::time::timeout(std::time::Duration::from_secs(20), cmd.output())
            .await
            .map_err(|_| anyhow!("qmd {} timed out", subcmd))?
            .context("failed to execute qmd")?;

        if !output.status.success() {
            return Err(anyhow!(
                "qmd {} exited with {:?}",
                subcmd,
                output.status.code()
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let trimmed = stdout.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let parsed: Value = serde_json::from_str(trimmed).unwrap_or(Value::Array(Vec::new()));
        Ok(parsed.as_array().cloned().unwrap_or_default())
    }

    /// Bounded read-only local `.md` fallback used ONLY when `vault_root` exists on disk
    /// and local `qmd` is unavailable or fails to query a collection.
    fn scan_local_vault_readonly(&self, query: &str, max_results: usize) -> Vec<EvidenceItem> {
        let Some(ref root) = self.vault_root else {
            return Vec::new();
        };
        if !root.is_dir() {
            return Vec::new();
        }
        let tokens: Vec<String> = query
            .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s.len() >= 2)
            .collect();

        let mut scored: Vec<(usize, PathBuf, usize)> = Vec::new();
        let mut stack = vec![root.clone()];
        let mut scanned = 0usize;
        while let Some(dir) = stack.pop() {
            if scanned >= 500 {
                break;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    if name.starts_with('.') {
                        continue;
                    }
                }
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().and_then(|e| e.to_str()) == Some("md") {
                    scanned += 1;
                    if let Ok(content) = std::fs::read_to_string(&p) {
                        let low = content.to_ascii_lowercase();
                        let fname_low = p.to_string_lossy().to_ascii_lowercase();
                        let mut score = 0usize;
                        let mut matched_line = 1usize;
                        for tok in &tokens {
                            if fname_low.contains(tok) {
                                score += 3;
                            }
                            if low.contains(tok) {
                                score += 2;
                                if matched_line == 1 {
                                    if let Some((idx, _)) = content
                                        .lines()
                                        .enumerate()
                                        .find(|(_, l)| l.to_ascii_lowercase().contains(tok))
                                    {
                                        matched_line = idx + 1;
                                    }
                                }
                            }
                        }
                        if score > 0 {
                            scored.push((score, p, matched_line));
                        }
                    }
                }
            }
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        let mut items = Vec::new();
        for (score, path, hit_line) in scored.into_iter().take(max_results) {
            let start = hit_line.saturating_sub(12).max(1);
            let end = hit_line + 38;
            if let Ok(opened) = self.read_note_window(&path, Some((start, end)), items.len() < 2) {
                let mut item = EvidenceItem::new(
                    "obsidian_qmd",
                    &opened.locator,
                    &opened.title,
                    opened.content.chars().take(360).collect::<String>(),
                    EvidenceTier::Primary,
                    opened.read_depth,
                );
                if let Some(fam) = canonicalize_obsidian_source_family(
                    &opened.locator,
                    self.vault_root.as_deref().and_then(|p| p.to_str()),
                ) {
                    item.source_family = fam;
                }
                item.relevance_score = (0.55 + (score as f64 * 0.05)).min(0.95);
                item.excerpt = Some(opened.content);
                item.vault_zone = opened.vault_zone;
                item.vault_status = opened.vault_status;
                item.wikilinks = opened.wikilinks;
                item.backlinks = opened.backlinks;
                item.extracted_leads = opened.extracted_leads;
                item.published_at = opened.published_at;
                item.updated_at = opened.updated_at;
                item.metadata = serde_json::json!({
                    "line_range": opened.line_range,
                    "total_lines": opened.total_lines,
                    "matched_line": hit_line,
                    "vault_rel_path": opened.metadata.get("vault_rel_path"),
                    "mode": "local_md_scan"
                });
                items.push(item);
            }
        }
        items
    }

    fn primary_collection(&self) -> String {
        self.collections
            .iter()
            .find(|c| c.ends_with("-core") || c.eq_ignore_ascii_case("core"))
            .or_else(|| self.collections.first())
            .cloned()
            .unwrap_or_else(|| "default".to_string())
    }

    fn choose_collections(&self, query: &str) -> Vec<String> {
        let q = query.to_lowercase();
        let mut cols = vec![self.primary_collection()];
        let push_matching = |cols: &mut Vec<String>, suffix: &str| {
            for c in &self.collections {
                if (c.ends_with(suffix) || c.eq_ignore_ascii_case(suffix.trim_start_matches('-')))
                    && !cols.contains(c)
                {
                    cols.push(c.clone());
                }
            }
        };
        if q.contains("剪藏") || q.contains("stream") || q.contains("inbox") || q.contains("视频") || q.contains("文章") {
            push_matching(&mut cols, "-streams");
        }
        if q.contains("日记") || q.contains("复盘") || q.contains("家庭") || q.contains("健康") || q.contains("self") {
            push_matching(&mut cols, "-self");
        }
        if q.contains("归档") || q.contains("历史") || q.contains("archive") || q.contains("旧版") {
            push_matching(&mut cols, "-archive");
        }
        cols
    }

    /// Directly reads an Obsidian `.md` source file read-only, parses YAML frontmatter,
    /// v3 9-zone classification, `[[wikilinks]]`, and backlinks.
    pub fn read_note_window(
        &self,
        path: &Path,
        line_range: Option<(usize, usize)>,
        include_backlinks: bool,
    ) -> Result<OpenResponse> {
        let resolved = if path.is_absolute() {
            path.to_path_buf()
        } else if let Some(ref root) = self.vault_root {
            root.join(path)
        } else {
            path.to_path_buf()
        };
        let raw = std::fs::read_to_string(&resolved)
            .with_context(|| format!("failed to read Obsidian markdown file {}", resolved.display()))?;

        let rel = self
            .vault_root
            .as_ref()
            .and_then(|root| resolved.strip_prefix(root).ok())
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|| resolved.to_string_lossy().replace('\\', "/"));
        let zone = VaultZone::from_vault_rel_path(&rel);
        let fm = parse_yaml_frontmatter(&raw);
        let wikilinks = extract_wikilinks(&raw);
        // Scan FULL raw note BEFORE line-window truncation so outbound GitHub repos & HTTPS URLs
        // past line 80 are always preserved for follow-up hops!
        let extracted_leads = super::extract_outbound_leads(&raw, None);

        let title = fm
            .title
            .or_else(|| extract_h1_title(&raw))
            .unwrap_or_else(|| {
                resolved
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Untitled")
                    .to_string()
            });

        let backlinks = if include_backlinks {
            self.find_backlinks(&resolved, 12)
        } else {
            Vec::new()
        };

        let (sliced, actual_range, total_lines, read_depth) = slice_lines(&raw, line_range, 120);
        let locator = resolved.to_string_lossy().to_string();

        Ok(OpenResponse {
            canonical_key: canonicalize_locator(&locator),
            locator,
            source: "obsidian_qmd".to_string(),
            title,
            tier: EvidenceTier::Primary,
            read_depth,
            line_range: Some(actual_range),
            total_lines,
            content: sliced,
            vault_zone: Some(zone),
            vault_status: Some(fm.status),
            wikilinks,
            backlinks,
            extracted_leads,
            metadata: serde_json::json!({ "vault_rel_path": rel }),
            published_at: fm.published_at,
            updated_at: fm.updated_at,
            observed_at: now_rfc3339(),
        })
    }

    fn find_backlinks(&self, target: &Path, limit: usize) -> Vec<String> {
        let Some(ref vault_root) = self.vault_root else {
            return Vec::new();
        };
        let Some(stem) = target.file_stem().and_then(|s| s.to_str()) else {
            return Vec::new();
        };
        if stem.len() < 2 {
            return Vec::new();
        }
        let needle_exact = format!("[[{}]]", stem);
        let needle_pipe = format!("[[{}|", stem);
        let needle_hash = format!("[[{}#", stem);

        let mut results = Vec::new();
        let mut stack = vec![vault_root.clone()];
        let mut scanned = 0usize;
        while let Some(dir) = stack.pop() {
            if results.len() >= limit || scanned > 1800 {
                break;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    if name.starts_with('.') {
                        continue;
                    }
                }
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().and_then(|e| e.to_str()) == Some("md") && p != target {
                    scanned += 1;
                    if let Ok(content) = std::fs::read_to_string(&p) {
                        if content.contains(&needle_exact)
                            || content.contains(&needle_pipe)
                            || content.contains(&needle_hash)
                        {
                            let rel = p
                                .strip_prefix(vault_root)
                                .map(|x| x.to_string_lossy().replace('\\', "/"))
                                .unwrap_or_else(|_| p.to_string_lossy().replace('\\', "/"));
                            results.push(rel);
                            if results.len() >= limit {
                                break;
                            }
                        }
                    }
                }
            }
        }
        results
    }
}

pub struct FrontmatterMeta {
    pub title: Option<String>,
    pub status: VaultStatus,
    pub published_at: Option<String>,
    pub updated_at: Option<String>,
}

pub fn parse_yaml_frontmatter(raw: &str) -> FrontmatterMeta {
    let mut meta = FrontmatterMeta {
        title: None,
        status: VaultStatus::Unknown,
        published_at: None,
        updated_at: None,
    };
    let mut lines = raw.lines();
    if lines.next().map(str::trim) != Some("---") {
        return meta;
    }
    for line in lines {
        let trimmed = line.trim();
        if trimmed == "---" {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            match key.as_str() {
                "title" if !val.is_empty() => meta.title = Some(val.to_string()),
                "status" => meta.status = VaultStatus::from_str_loose(val),
                "created" | "date" | "published" | "published_at" => {
                    if meta.published_at.is_none() {
                        meta.published_at = normalize_partial_timestamp(Some(val));
                    }
                }
                "updated" | "modified" | "updated_at" | "last_updated" => {
                    meta.updated_at = normalize_partial_timestamp(Some(val));
                }
                _ => {}
            }
        }
    }
    meta
}

fn extract_h1_title(raw: &str) -> Option<String> {
    for line in raw.lines().take(40) {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("# ") {
            let clean = rest.trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

pub fn extract_wikilinks(raw: &str) -> Vec<String> {
    static RE_WIKI: OnceLock<Regex> = OnceLock::new();
    let re = RE_WIKI.get_or_init(|| Regex::new(r"\[\[([^\[\]]+)\]\]").unwrap());
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for cap in re.captures_iter(raw) {
        if let Some(m) = cap.get(1) {
            let target = m
                .as_str()
                .split('|')
                .next()
                .unwrap_or("")
                .split('#')
                .next()
                .unwrap_or("")
                .trim();
            if !target.is_empty() && seen.insert(target.to_string()) {
                out.push(target.to_string());
            }
        }
    }
    out
}

#[async_trait]
impl SourceAdapter for ObsidianQmdAdapter {
    fn id(&self) -> &'static str {
        "obsidian_qmd"
    }

    fn display_name(&self) -> &'static str {
        "Obsidian Vault + QMD (Read-Only)"
    }

    fn dialect_hint(&self) -> &'static str {
        "Internal Obsidian knowledge vault via QMD BM25/vsearch + direct read-only .md line-window readback; short keywords in Chinese or English work best."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        // Transparent remote hub fallback when local Obsidian vault is unset or missing on disk
        if !self.has_local_vault() && self.remote_hub.is_configured() {
            return self
                .remote_hub
                .query_source_evidence("obsidian_qmd", query, max_results)
                .await;
        }

        let collections = self.choose_collections(query);
        let mut raw_hits: Vec<Value> = Vec::new();
        let mut qmd_succeeded = false;
        for col in &collections {
            if let Ok(mut hits) = self.run_qmd_query("search", query, col, max_results).await {
                qmd_succeeded = true;
                raw_hits.append(&mut hits);
            }
        }

        // Semantic fallback (`vsearch`) if BM25 returned fewer than 2 hits
        if raw_hits.len() < 2 {
            let primary_col = self.primary_collection();
            if let Ok(mut vhits) = self
                .run_qmd_query("vsearch", query, &primary_col, max_results)
                .await
            {
                qmd_succeeded = true;
                raw_hits.append(&mut vhits);
            }
        }

        if raw_hits.is_empty() && !qmd_succeeded && self.has_local_vault() {
            return Ok(self.scan_local_vault_readonly(query, max_results));
        }

        let mut seen_paths = HashSet::new();
        let mut items = Vec::new();
        for hit in raw_hits {
            let Some(file_path) = hit.get("file").and_then(|v| v.as_str()) else {
                continue;
            };
            if !seen_paths.insert(file_path.to_string()) {
                continue;
            }
            let hit_line = hit.get("line").and_then(|v| v.as_u64()).unwrap_or(1) as usize;
            let score = hit.get("score").and_then(|v| v.as_f64()).unwrap_or(0.5);
            let title = hit
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or(file_path)
                .to_string();
            let snippet = hit
                .get("snippet")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            let mut item = EvidenceItem::new(
                "obsidian_qmd",
                file_path,
                title,
                snippet,
                EvidenceTier::Primary,
                ReadDepth::SnippetOnly,
            );
            if let Some(fam) = canonicalize_obsidian_source_family(
                file_path,
                self.vault_root.as_deref().and_then(|p| p.to_str()),
            ) {
                item.source_family = fam;
            }
            item.relevance_score = score.clamp(0.0, 1.0);

            // Direct read-only `.md` source file window readback (never relies solely on qmd snippet!)
            let p = Path::new(file_path);
            if p.is_file() {
                let start = hit_line.saturating_sub(12).max(1);
                let end = hit_line + 38;
                if let Ok(opened) = self.read_note_window(p, Some((start, end)), items.len() < 2) {
                    item.title = opened.title;
                    item.excerpt = Some(opened.content);
                    item.read_depth = opened.read_depth;
                    item.vault_zone = opened.vault_zone;
                    item.vault_status = opened.vault_status;
                    item.wikilinks = opened.wikilinks;
                    item.backlinks = opened.backlinks;
                    item.extracted_leads = opened.extracted_leads;
                    item.published_at = opened.published_at;
                    item.updated_at = opened.updated_at;
                    item.metadata = serde_json::json!({
                        "line_range": opened.line_range,
                        "total_lines": opened.total_lines,
                        "matched_line": hit_line,
                        "vault_rel_path": opened.metadata.get("vault_rel_path")
                    });
                }
            }
            items.push(item);
            if items.len() >= max_results {
                break;
            }
        }
        Ok(items)
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let cleaned = locator
            .strip_prefix("obsidian://")
            .unwrap_or(locator)
            .trim();
        match self.read_note_window(Path::new(cleaned), line_range, true) {
            Ok(opened) => Ok(opened),
            Err(local_err) => {
                if !self.has_local_vault() && self.remote_hub.is_configured() {
                    return self.remote_hub.open(locator, line_range).await;
                }
                Err(local_err)
            }
        }
    }
}
