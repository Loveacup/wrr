use super::{slice_lines, SourceAdapter};
use crate::profile::{
    resolve_binary, resolved_disable_remote_fallback, resolved_obsidian_collections,
    resolved_obsidian_isolation_enabled, resolved_obsidian_query_all_collections,
    resolved_obsidian_vault_roots,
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

const REMOTE_FALLBACK_BLOCKED: &str =
    "disable_remote_fallback=true blocks remote hub fallback (fail-closed)";

pub struct ObsidianQmdAdapter {
    /// Allowed vault roots in priority order (first = primary `obsidian_vault_path`).
    vault_roots: Vec<PathBuf>,
    /// Isolation mode: every note read is canonicalized and confined to `vault_roots`.
    isolated: bool,
    query_all_collections: bool,
    disable_remote_fallback: bool,
    collections: Vec<String>,
    qmd_bin: Option<String>,
    remote_hub: RemoteHubClient,
}

impl ObsidianQmdAdapter {
    pub fn new(remote_hub: RemoteHubClient) -> Self {
        Self {
            vault_roots: resolved_obsidian_vault_roots(),
            isolated: resolved_obsidian_isolation_enabled(),
            query_all_collections: resolved_obsidian_query_all_collections(),
            disable_remote_fallback: resolved_disable_remote_fallback(),
            collections: resolved_obsidian_collections(),
            qmd_bin: resolve_binary("qmd").map(|p| p.to_string_lossy().to_string()),
            remote_hub,
        }
    }

    pub fn with_vault_root(vault_root: impl Into<PathBuf>) -> Self {
        Self {
            vault_roots: vec![vault_root.into()],
            isolated: false,
            query_all_collections: false,
            disable_remote_fallback: false,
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
            vault_roots: vault_root.into_iter().collect(),
            isolated: false,
            query_all_collections: false,
            disable_remote_fallback: false,
            collections: vec!["default".to_string()],
            qmd_bin: None,
            remote_hub,
        }
    }

    /// Replaces the allowed roots and enables isolation mode (strict canonical containment).
    pub fn with_isolated_vault_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.vault_roots = roots;
        self.isolated = true;
        self
    }

    /// `true` also enables isolation mode, mirroring the profile semantics.
    pub fn with_disable_remote_fallback(mut self, disable: bool) -> Self {
        self.disable_remote_fallback = disable;
        self.isolated |= disable;
        self
    }

    pub fn with_query_all_collections(mut self, all: bool) -> Self {
        self.query_all_collections = all;
        self
    }

    pub fn with_collections(mut self, collections: Vec<String>) -> Self {
        self.collections = collections;
        self
    }

    pub fn with_qmd_bin(mut self, qmd_bin: Option<String>) -> Self {
        self.qmd_bin = qmd_bin;
        self
    }

    fn primary_root(&self) -> Option<&Path> {
        self.vault_roots.first().map(PathBuf::as_path)
    }

    pub fn has_local_vault(&self) -> bool {
        self.vault_roots.iter().any(|p| p.is_dir())
    }

    /// Canonicalized allowed roots; roots that do not resolve on disk are dropped.
    fn canonical_roots(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = Vec::new();
        for root in &self.vault_roots {
            if let Ok(c) = std::fs::canonicalize(root) {
                if c.is_dir() && !out.contains(&c) {
                    out.push(c);
                }
            }
        }
        out
    }

    /// Isolation-mode confinement: canonicalizes `candidate` and returns it with the canonical
    /// root containing it. Containment is component-wise (`Path::starts_with`), so a sibling
    /// directory sharing a string prefix with a root never matches. Unresolvable paths fail.
    fn confine(candidate: &Path, roots: &[PathBuf]) -> Option<(PathBuf, PathBuf)> {
        let canon = std::fs::canonicalize(candidate).ok()?;
        roots
            .iter()
            .find(|r| canon.starts_with(r))
            .map(|r| (canon.clone(), r.clone()))
    }

    /// Resolves a note locator to `(path to read, root used for vault-relative paths)`.
    fn resolve_note_path(&self, path: &Path) -> Result<(PathBuf, Option<PathBuf>)> {
        if !self.isolated && !crate::access::restricted() {
            let resolved = if path.is_absolute() {
                path.to_path_buf()
            } else if let Some(root) = self.primary_root() {
                root.join(path)
            } else {
                path.to_path_buf()
            };
            return Ok((resolved, self.primary_root().map(Path::to_path_buf)));
        }
        let roots = self.canonical_roots();
        if roots.is_empty() {
            return Err(anyhow!(
                "obsidian_qmd isolation: no allowed vault root exists on disk; refusing {} (fail-closed)",
                path.display()
            ));
        }
        let candidates: Vec<PathBuf> = if path.is_absolute() {
            vec![path.to_path_buf()]
        } else {
            self.vault_roots.iter().map(|r| r.join(path)).collect()
        };
        for cand in &candidates {
            if let Some((canon, root)) = Self::confine(cand, &roots) {
                return Ok((canon, Some(root)));
            }
        }
        Err(anyhow!(
            "obsidian_qmd isolation: refusing {} (does not resolve inside the allowed vault roots)",
            path.display()
        ))
    }

    /// Canonical `obsidian:<relative_path>` family relative to whichever allowed root contains `locator`.
    fn source_family_for(&self, locator: &str, roots: &[PathBuf]) -> Option<String> {
        let p = Path::new(locator);
        let root = roots.iter().find(|r| p.starts_with(r));
        canonicalize_obsidian_source_family(locator, root.and_then(|r| r.to_str()))
    }

    /// Roots used for scans and source families: canonical roots in isolation mode, else the primary root.
    fn scan_roots(&self) -> Vec<PathBuf> {
        if self.isolated {
            self.canonical_roots()
        } else {
            self.primary_root().map(Path::to_path_buf).into_iter().collect()
        }
    }

    fn local_unreachable_error(&self) -> anyhow::Error {
        anyhow!(
            "obsidian_qmd local vault unreachable (no allowed vault root exists on disk); {}",
            REMOTE_FALLBACK_BLOCKED
        )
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
        cmd.kill_on_drop(true);
        let output = tokio::time::timeout(std::time::Duration::from_secs(3), cmd.output())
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
        serde_json::from_str(trimmed).context("invalid qmd results")
    }

    /// Deterministic, bounded read-only local `.md` fallback. Stage A indexes paths only,
    /// then Stage B reads at most 500 candidate notes when path matches are insufficient.
    fn scan_local_vault_readonly(&self, query: &str, max_results: usize) -> Vec<EvidenceItem> {
        let roots = self.canonical_roots();
        if roots.is_empty() || max_results == 0 { return Vec::new(); }
        let ascii: Vec<String> = query.split(|c: char| !c.is_ascii_alphanumeric())
            .map(str::to_ascii_lowercase).filter(|s| (2..=12).contains(&s.len())).collect();
        let chinese: Vec<char> = query.chars().filter(|c| ('㐀'..='鿿').contains(c))
            .filter(|c| !matches!(c, '的' | '了' | '和' | '与' | '中' | '于' | '是' | '在' | '有' | '及')).collect();
        let mut terms = ascii.clone();
        for width in 2..=4 { terms.extend(chinese.windows(width).map(|w| w.iter().collect::<String>())); }
        terms.sort(); terms.dedup();
        if terms.is_empty() { return Vec::new(); }
        fn excluded_dir(name: &str) -> bool { matches!(name, ".git" | ".obsidian" | ".trash" | "node_modules") || name.eq_ignore_ascii_case("50-Self") }

        let deadline=std::time::Instant::now()+std::time::Duration::from_millis(1400);
        let mut limited=false;
        let mut visited=0usize;
        let mut budget=||{
            visited+=1;
            visited<=12_000 && std::time::Instant::now()<deadline
                && (visited%64!=0 || crate::access::output().is_ok())
        };
        let mut candidates: Vec<(usize, PathBuf, PathBuf)> = Vec::new();
        let mut stack = roots.clone();
        let mut scanned = 0usize;
        'names: while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else { continue; };
            for entry in entries.flatten() {
                if !budget() || scanned>=4000 {limited=true;break 'names;}
                let p = entry.path();
                let Ok(ft) = entry.file_type() else { continue; };
                if ft.is_symlink() { continue; }
                let Some(name) = p.file_name().and_then(|s| s.to_str()) else { continue; };
                if ft.is_dir() { if !excluded_dir(name) { stack.push(p); } continue; }
                if !ft.is_file() || !p.extension().is_some_and(|e| e.eq_ignore_ascii_case("md")) { continue; }
                scanned += 1;
                let Some((confined, root)) = Self::confine(&p, &roots) else { continue; };
                let rel = confined.strip_prefix(&root).unwrap_or(&confined).to_string_lossy().to_ascii_lowercase();
                let score = terms.iter().filter_map(|term| rel.contains(term).then_some(if term.is_ascii() { 4 } else { 2 })).sum();
                if score > 0 { candidates.push((score, confined, root)); }
            }
        }
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        if candidates.len() < max_results {
            let mut body_stack = roots.clone();
            let mut body_scanned = 0usize;
            'body: while let Some(dir) = body_stack.pop() {
                let Ok(entries) = std::fs::read_dir(&dir) else { continue; };
                for entry in entries.flatten() {
                    if !budget(){limited=true;break 'body;}
                    let p = entry.path();
                    let Ok(ft) = entry.file_type() else { continue; };
                    if ft.is_symlink() { continue; }
                    let Some(name) = p.file_name().and_then(|s| s.to_str()) else { continue; };
                    if ft.is_dir() { if !excluded_dir(name) { body_stack.push(p); } continue; }
                    if body_scanned >= 500 { limited=true;break 'body; }
                    if !ft.is_file() || !p.extension().is_some_and(|e| e.eq_ignore_ascii_case("md")) { continue; }
                    body_scanned += 1;
                    let Some((confined, root)) = Self::confine(&p, &roots) else { continue; };
                    if candidates.iter().any(|(_, existing, _)| existing == &confined) { continue; }
                    if !confined.metadata().is_ok_and(|m|m.len()<=2_000_000){limited=true;continue;}
                    let Ok(raw) = std::fs::read_to_string(&confined) else { continue; };
                    let lower = raw.to_lowercase();
                    let score = terms.iter().filter_map(|term| lower.contains(term).then_some(if term.is_ascii() { 5 } else { 3 })).sum();
                    if score > 0 { candidates.push((score, confined, root)); }
                }
            }
            candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        }

        let truncated_ratio = candidates.len().saturating_sub(max_results) as f64 / candidates.len().max(1) as f64;
        candidates.into_iter().take(max_results).filter_map(|(score, path, root)| {
            if !budget() || path.metadata().ok()?.len()>2_000_000{return None;}
            let raw = std::fs::read_to_string(&path).ok()?;
            let lower = raw.to_lowercase();
            let hit = terms.iter().filter_map(|term| lower.find(term)).min().unwrap_or(0);
            let line = lower[..hit].chars().filter(|c| *c == '\n').count() + 1;
            let opened = self.read_note_window(&path, Some((line.saturating_sub(12).max(1), line + 38)), false).ok()?;
            let mut item = EvidenceItem::new("obsidian_qmd", &opened.locator, &opened.title,
                opened.content.chars().take(360).collect::<String>(), EvidenceTier::Primary, opened.read_depth);
            item.source_family = self.source_family_for(&opened.locator, &roots).or_else(|| self.source_family_for(&opened.locator, std::slice::from_ref(&root))).unwrap_or(item.source_family);
            item.relevance_score = (0.55 + score as f64 * 0.05).min(0.95);
            item.excerpt = Some(opened.content); item.vault_zone = opened.vault_zone; item.vault_status = opened.vault_status;
            item.wikilinks = opened.wikilinks; item.backlinks = opened.backlinks; item.extracted_leads = opened.extracted_leads;
            item.published_at = opened.published_at; item.updated_at = opened.updated_at;
            item.metadata = serde_json::json!({"line_range": opened.line_range, "total_lines": opened.total_lines,
                "matched_line": line, "vault_rel_path": opened.metadata.get("vault_rel_path"), "mode": "local_md_scan", "truncated_ratio": truncated_ratio, "scan_limit_reached": limited || scanned >= 4000,
                "via_remote_hub": false, "search_backend": "vault_direct_scan"});
            Some(item)
        }).collect()
    }

    fn primary_collection(&self) -> String {
        self.collections
            .iter()
            .find(|c| c.ends_with("-core") || c.eq_ignore_ascii_case("core"))
            .or_else(|| self.collections.first())
            .cloned()
            .unwrap_or_else(|| "default".to_string())
    }

    /// Every configured collection, deduplicated in order.
    fn all_collections(&self) -> Vec<String> {
        let mut cols: Vec<String> = Vec::new();
        for c in &self.collections {
            if !cols.contains(c) {
                cols.push(c.clone());
            }
        }
        if cols.is_empty() {
            cols.push(self.primary_collection());
        }
        cols
    }

    fn choose_collections(&self, query: &str) -> Vec<String> {
        if self.query_all_collections {
            return self.all_collections();
        }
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
        let (resolved, rel_root) = self.resolve_note_path(path)?;
        if let Some(r)=crate::access::current(){
            drop(crate::access::output()?);
            if crate::access::restricted(){
                anyhow::ensure!(r.auth.allowed_tags.is_empty() && r.auth.excluded_zones.iter().all(|z|z=="50-Self"),"unsupported_vault_scope");
                anyhow::ensure!(r.auth.allowed_roots.iter().any(|root|root.canonicalize().is_ok_and(|dir|resolved.starts_with(dir))) && resolved.extension().is_some_and(|ext|ext.eq_ignore_ascii_case("md")),"outside_vault");
            }
        }
        anyhow::ensure!(!resolved.components().any(|part|part.as_os_str().eq_ignore_ascii_case("50-Self")), "zone_excluded");
        let raw = std::fs::read_to_string(&resolved)
            .with_context(|| format!("failed to read Obsidian markdown file {}", resolved.display()))?;

        let rel = rel_root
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
            ..Default::default()

        })
    }

    fn find_backlinks(&self, target: &Path, limit: usize) -> Vec<String> {
        let roots = self.scan_roots();
        if roots.is_empty() {
            return Vec::new();
        }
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
        let mut stack = roots.clone();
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
                    if name.starts_with('.') || name.eq_ignore_ascii_case("50-Self") {
                        continue;
                    }
                }
                if entry.file_type().map(|t| t.is_symlink()).unwrap_or(true) {
                    continue;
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
                            let rel = roots
                                .iter()
                                .find_map(|r| p.strip_prefix(r).ok())
                                .map(|x| x.to_string_lossy().replace('\\', "/"))
                                .unwrap_or_else(|| p.to_string_lossy().replace('\\', "/"));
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

pub fn build_relaxed_qmd_queries(query: &str) -> Vec<String> {
    const STOP: &[char] = &['的', '了', '和', '与', '中', '于', '是', '在', '有', '及', '请'];
    let mut out = Vec::new();
    for token in query.split(|c: char| !c.is_ascii_alphanumeric()) {
        let token = token.to_ascii_lowercase();
        if (2..=12).contains(&token.len()) && !out.contains(&token) {
            out.push(token);
            if out.len() == 2 { return out; }
        }
    }
    let chars: Vec<char> = query.chars().filter(|ch| ('㐀'..='鿿').contains(ch) && !STOP.contains(ch)).collect();
    for width in (2..=4).rev() {
        for window in chars.windows(width) {
            let phrase: String = window.iter().collect();
            if !out.contains(&phrase) {
                out.push(phrase);
                if out.len() == 2 { return out; }
            }
        }
    }
    out
}

#[async_trait]
impl SourceAdapter for ObsidianQmdAdapter {
    fn id(&self) -> &str {
        "obsidian_qmd"
    }

    fn display_name(&self) -> &str {
        "Obsidian Vault + QMD (Read-Only)"
    }

    fn dialect_hint(&self) -> &str {
        "Internal Obsidian knowledge vault via QMD BM25/vsearch + direct read-only .md line-window readback; short keywords in Chinese or English work best."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        if !self.has_local_vault() {
            if self.disable_remote_fallback {
                return Err(self.local_unreachable_error());
            }
            // Isolation never forwards: the hub's content is outside the allowed roots.
            if self.isolated {
                return Err(anyhow!(
                    "obsidian_qmd isolation: no allowed vault root exists on disk (fail-closed, no remote fallback)"
                ));
            }
            if self.remote_hub.is_configured() {
                return self.remote_hub.query_source_evidence("obsidian_qmd", query, max_results).await;
            }
            if self.qmd_bin.is_none() {
                return Err(anyhow!("no local vault or qmd available"));
            }
        }

        if crate::access::restricted(){
            let r=crate::access::current().ok_or_else(||anyhow!("missing_grant"))?;
            anyhow::ensure!(r.auth.allowed_tags.is_empty() && r.auth.excluded_zones.iter().all(|z|z=="50-Self"),"unsupported_vault_scope");
            anyhow::ensure!(!r.auth.allowed_roots.is_empty() && self.vault_roots.iter().all(|root|r.auth.allowed_roots.contains(root)) && self.collections.iter().all(|col|r.auth.allowed_collections.contains(col)),"outside_vault");
        }
        let collections = self.choose_collections(query);
        let mut qmd_succeeded = false;
        let bm25 = futures::future::join_all(
            collections.iter().map(|col| self.run_qmd_query("search", query, col, max_results)),
        ).await;
        let mut per_collection: Vec<Vec<Value>> = Vec::with_capacity(bm25.len());
        for res in bm25 {
            if let Ok(hits) = res { qmd_succeeded = true; per_collection.push(hits); }
        }
        let mut qmd_hits = per_collection.iter().map(Vec::len).sum::<usize>();
        if qmd_hits < 2 {
            let relaxed = build_relaxed_qmd_queries(query);
            let relaxed_runs = futures::future::join_all(relaxed.iter().flat_map(|relaxed_query| {
                collections.iter().map(move |col| self.run_qmd_query("search", relaxed_query, col, max_results))
            })).await;
            for res in relaxed_runs {
                if let Ok(hits) = res {
                    qmd_succeeded = true;
                    per_collection.push(hits);
                }
            }
        }
        // Count distinct files so repeated relaxed-query hits do not suppress the semantic fallback.
        qmd_hits = per_collection
            .iter()
            .flat_map(|hits| hits.iter())
            .filter_map(|hit| hit.get("file").and_then(|file| file.as_str()))
            .collect::<HashSet<_>>()
            .len();
        // Avoid the slow semantic query once deterministic relaxed searches found enough hits.
        if qmd_hits < 2 {
            let vsearch_cols = if self.query_all_collections { collections.clone() } else { vec![self.primary_collection()] };
            let vres = futures::future::join_all(vsearch_cols.iter().map(|col| self.run_qmd_query("vsearch", query, col, max_results))).await;
            for res in vres {
                if let Ok(hits) = res { qmd_succeeded = true; per_collection.push(hits); }
            }
        }

        // Query-all: round-robin interleave so every collection with hits survives the `max_results` cut.
        let raw_hits: Vec<Value> = if self.query_all_collections {
            let mut iters: Vec<std::vec::IntoIter<Value>> = per_collection.into_iter().map(Vec::into_iter).collect();
            let mut out = Vec::new();
            loop {
                let mut progressed = false;
                for it in iters.iter_mut() {
                    if let Some(v) = it.next() { out.push(v); progressed = true; }
                }
                if !progressed { break; }
            }
            out
        } else { per_collection.into_iter().flatten().collect() };

        if (!qmd_succeeded || raw_hits.is_empty()) && self.has_local_vault() {
            return Ok(self.scan_local_vault_readonly(query, max_results));
        }
        if !qmd_succeeded {
            return Err(anyhow!("qmd unavailable and no local vault exists"));
        }

        let family_roots = self.scan_roots();
        let mut seen_paths = HashSet::new();
        let mut items = Vec::new();
        for hit in raw_hits {
            let Some(hit_path) = hit.get("file").and_then(|v| v.as_str()) else {
                continue;
            };
            // Isolation: drop every hit that does not canonicalize inside an allowed root.
            let confined_path;
            let file_path: &str = if self.isolated || crate::access::restricted() {
                let Some((canon, _)) = Self::confine(Path::new(hit_path), &family_roots) else {
                    continue;
                };
                confined_path = canon.to_string_lossy().to_string();
                &confined_path
            } else {
                hit_path
            };
            if Path::new(file_path).components().any(|part|part.as_os_str().eq_ignore_ascii_case("50-Self")) {continue;}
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
            if let Some(fam) = self.source_family_for(file_path, &family_roots) {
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
            item.metadata["via_remote_hub"] = false.into();
            item.metadata["search_backend"] = "qmd".into();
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
                if !self.has_local_vault() {
                    if self.disable_remote_fallback {
                        return Err(local_err.context(self.local_unreachable_error()));
                    }
                    if !self.isolated && self.remote_hub.is_configured() {
                        return self.remote_hub.open(locator, line_range).await;
                    }
                }
                Err(local_err)
            }
        }
    }
}
