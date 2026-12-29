use super::{slice_lines, SourceAdapter};
use crate::types::{
    canonicalize_locator, normalize_partial_timestamp, now_rfc3339, EvidenceItem, EvidenceTier,
    OpenResponse, ReadDepth,
};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use serde_json::{json, Value};

pub struct PackagesAdapter {
    client: reqwest::Client,
}

impl PackagesAdapter {
    pub fn new() -> Self {
        // Descriptive User-Agent per crates.io crawler policy
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(12))
            .user_agent("wrr-next/0.2 (research-router; contact: local-wrr)")
            .build()
            .unwrap_or_default();
        Self { client }
    }

    pub fn is_package_locator(locator: &str) -> bool {
        let low = locator.trim().to_ascii_lowercase();
        low.starts_with("pkg:")
            || low.starts_with("crate:")
            || low.starts_with("pypi:")
            || low.starts_with("npm:")
            || low.contains("crates.io/crates/")
            || low.contains("pypi.org/project/")
            || low.contains("npmjs.com/package/")
    }

    pub fn parse_package_locator(locator: &str) -> Option<(&'static str, String)> {
        let trimmed = locator.trim();
        let low = trimmed.to_ascii_lowercase();
        if low.starts_with("pkg:") {
            let rest = &trimmed[4..];
            let (eco_raw, name_raw) = rest
                .split_once(':')
                .or_else(|| rest.split_once('/'))?;
            let eco = match eco_raw.to_ascii_lowercase().as_str() {
                "crate" | "crates" | "cargo" => "crates",
                "pypi" => "pypi",
                "npm" => "npm",
                _ => return None,
            };
            let decoded = name_raw
                .replace("%40", "@")
                .replace("%2f", "/")
                .replace("%2F", "/");
            let name = if eco == "npm" {
                decoded.trim().trim_matches('/').to_string()
            } else {
                decoded.trim().trim_matches('/').to_ascii_lowercase()
            };
            if name.is_empty() || name == "@" {
                return None;
            }
            if eco == "npm" && name.starts_with('@') {
                let Some((scope, pkg)) = name.split_once('/') else {
                    return None;
                };
                if scope.len() < 2 || pkg.is_empty() || pkg.contains('/') {
                    return None;
                }
            }
            return Some((eco, name));
        }
        if let Some(rest) = low.strip_prefix("crate:") {
            let name = rest.trim().trim_matches('/');
            if !name.is_empty() {
                return Some(("crates", name.to_string()));
            }
        }
        if let Some(rest) = low.strip_prefix("pypi:") {
            let name = rest.trim().trim_matches('/');
            if !name.is_empty() {
                return Some(("pypi", name.to_string()));
            }
        }
        if low.starts_with("npm:") {
            let name = trimmed[4..].trim().trim_matches('/');
            if !name.is_empty() {
                return Some(("npm", name.to_string()));
            }
        }
        if let Ok(u) = url::Url::parse(trimmed) {
            let host = u.host_str().unwrap_or("").to_ascii_lowercase();
            let segs: Vec<&str> = u
                .path_segments()
                .map(|c| c.filter(|s| !s.is_empty()).collect())
                .unwrap_or_default();
            if host.ends_with("crates.io") && segs.len() >= 2 && segs[0] == "crates" {
                return Some(("crates", segs[1].to_string()));
            }
            if host.ends_with("pypi.org") && segs.len() >= 2 && segs[0] == "project" {
                return Some(("pypi", segs[1].to_string()));
            }
            if host.ends_with("npmjs.com") && segs.len() >= 2 && segs[0] == "package" {
                return Some(("npm", segs[1..].join("/")));
            }
        }
        None
    }

    async fn fetch_crate_exact(&self, name: &str) -> Result<EvidenceItem> {
        let url = format!("https://crates.io/api/v1/crates/{}", name);
        let resp = self.client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!("crates.io HTTP {} for {}", resp.status().as_u16(), name));
        }
        let body: Value = resp.json().await?;
        let c = body
            .get("crate")
            .ok_or_else(|| anyhow!("missing crate object"))?;
        let cname = c.get("id").and_then(|v| v.as_str()).unwrap_or(name);
        let desc = c.get("description").and_then(|v| v.as_str()).unwrap_or("");
        let max_ver = c
            .get("max_stable_version")
            .or_else(|| c.get("newest_version"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let downloads = c.get("downloads").and_then(|v| v.as_u64()).unwrap_or(0);
        let recent_dl = c.get("recent_downloads").and_then(|v| v.as_u64()).unwrap_or(0);
        let repo = c.get("repository").and_then(|v| v.as_str()).unwrap_or("");
        let docs = c.get("documentation").and_then(|v| v.as_str()).unwrap_or("");
        let homepage = c.get("homepage").and_then(|v| v.as_str()).unwrap_or("");
        let license = body
            .pointer("/versions/0/license")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");

        let locator = format!("https://crates.io/crates/{}", cname);
        let full = format!(
            "# crates.io: {} v{}\nDescription: {}\nDownloads: {} (recent 90d: {})\nLicense: {}\nRepository: {}\nDocumentation: {}\nHomepage: {}\n",
            cname, max_ver, desc, downloads, recent_dl, license, repo, docs, homepage
        );
        let mut item = EvidenceItem::new(
            "packages",
            &locator,
            format!("crate {} v{} (downloads={})", cname, max_ver, downloads),
            full.chars().take(480).collect::<String>(),
            EvidenceTier::Primary,
            ReadDepth::PartialWindow,
        );
        item.source_family = format!("pkg:crates:{}", cname.to_ascii_lowercase());
        item.excerpt = Some(full);
        item.published_at =
            normalize_partial_timestamp(c.get("created_at").and_then(|v| v.as_str()));
        item.updated_at =
            normalize_partial_timestamp(c.get("updated_at").and_then(|v| v.as_str()));
        if repo.starts_with("http://") || repo.starts_with("https://") {
            item.extracted_leads.push(repo.to_string());
        }
        item.metadata = json!({
            "ecosystem": "crates",
            "package": cname,
            "version": max_ver,
            "downloads": downloads,
            "recent_downloads": recent_dl,
            "license": license,
            "repository": repo,
        });
        Ok(item)
    }

    async fn search_crates(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let encoded = url::form_urlencoded::byte_serialize(query.as_bytes()).collect::<String>();
        let url = format!(
            "https://crates.io/api/v1/crates?q={}&per_page={}",
            encoded,
            max_results.clamp(1, 5)
        );
        let resp = self.client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Ok(Vec::new());
        }
        let body: Value = resp.json().await?;
        let mut out = Vec::new();
        if let Some(arr) = body.get("crates").and_then(|v| v.as_array()) {
            for c in arr.iter().take(max_results) {
                let cname = c.get("id").and_then(|v| v.as_str()).unwrap_or("");
                if cname.is_empty() {
                    continue;
                }
                let desc = c.get("description").and_then(|v| v.as_str()).unwrap_or("");
                let ver = c
                    .get("max_stable_version")
                    .or_else(|| c.get("newest_version"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let dl = c.get("downloads").and_then(|v| v.as_u64()).unwrap_or(0);
                let repo = c.get("repository").and_then(|v| v.as_str()).unwrap_or("");
                let locator = format!("https://crates.io/crates/{}", cname);
                let mut item = EvidenceItem::new(
                    "packages",
                    &locator,
                    format!("crate {} v{} (downloads={})", cname, ver, dl),
                    format!("{} — repo: {}", desc, repo),
                    EvidenceTier::Primary,
                    ReadDepth::SnippetOnly,
                );
                item.source_family = format!("pkg:crates:{}", cname.to_ascii_lowercase());
                item.published_at =
                    normalize_partial_timestamp(c.get("created_at").and_then(|v| v.as_str()));
                item.updated_at =
                    normalize_partial_timestamp(c.get("updated_at").and_then(|v| v.as_str()));
                if repo.starts_with("http://") || repo.starts_with("https://") {
                    item.extracted_leads.push(repo.to_string());
                }
                item.metadata = json!({
                    "ecosystem": "crates",
                    "package": cname,
                    "version": ver,
                    "downloads": dl,
                    "repository": repo,
                });
                out.push(item);
            }
        }
        Ok(out)
    }

    async fn fetch_pypi_exact(&self, name: &str) -> Result<EvidenceItem> {
        let url = format!("https://pypi.org/pypi/{}/json", name);
        let resp = self.client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!("PyPI HTTP {} for {}", resp.status().as_u16(), name));
        }
        let body: Value = resp.json().await?;
        let info = body
            .get("info")
            .ok_or_else(|| anyhow!("missing info object in PyPI response"))?;
        let pname = info.get("name").and_then(|v| v.as_str()).unwrap_or(name);
        let ver = info.get("version").and_then(|v| v.as_str()).unwrap_or("unknown");
        let summary = info.get("summary").and_then(|v| v.as_str()).unwrap_or("");
        let license = info.get("license").and_then(|v| v.as_str()).unwrap_or("unknown");
        let requires_python = info.get("requires_python").and_then(|v| v.as_str()).unwrap_or("");

        let mut repo = String::new();
        if let Some(urls) = info.get("project_urls").and_then(|v| v.as_object()) {
            for (k, v) in urls {
                let kl = k.to_ascii_lowercase();
                if let Some(u) = v.as_str() {
                    if (kl.contains("source") || kl.contains("repo") || kl.contains("github") || u.contains("github.com/"))
                        && (u.starts_with("http://") || u.starts_with("https://"))
                    {
                        repo = u.to_string();
                        break;
                    }
                }
            }
        }
        if repo.is_empty() {
            if let Some(hp) = info.get("home_page").and_then(|v| v.as_str()) {
                if hp.starts_with("http://") || hp.starts_with("https://") {
                    repo = hp.to_string();
                }
            }
        }

        let locator = format!("https://pypi.org/project/{}/", pname);
        let full = format!(
            "# PyPI: {} v{}\nSummary: {}\nLicense: {}\nRequires-Python: {}\nRepository: {}\n",
            pname, ver, summary, license, requires_python, repo
        );
        let mut item = EvidenceItem::new(
            "packages",
            &locator,
            format!("pypi {} v{}", pname, ver),
            full.chars().take(480).collect::<String>(),
            EvidenceTier::Primary,
            ReadDepth::PartialWindow,
        );
        item.source_family = format!("pkg:pypi:{}", pname.to_ascii_lowercase());
        item.excerpt = Some(full);
        if let Some(upload_time) = body
            .pointer("/urls/0/upload_time_iso_8601")
            .and_then(|v| v.as_str())
        {
            item.updated_at = normalize_partial_timestamp(Some(upload_time));
        }
        if !repo.is_empty() {
            item.extracted_leads.push(repo.clone());
        }
        item.metadata = json!({
            "ecosystem": "pypi",
            "package": pname,
            "version": ver,
            "license": license,
            "repository": repo,
        });
        Ok(item)
    }

    async fn fetch_npm_exact(&self, name: &str) -> Result<EvidenceItem> {
        let encoded = url::form_urlencoded::byte_serialize(name.as_bytes()).collect::<String>();
        let tags_url = format!("https://registry.npmjs.org/-/package/{}/dist-tags", encoded);
        let tags_resp = self.client.get(&tags_url).send().await?;
        if !tags_resp.status().is_success() {
            return Err(anyhow!("npm tags HTTP {} for {}", tags_resp.status().as_u16(), name));
        }
        let tags: Value = tags_resp.json().await?;
        let ver = tags
            .get("latest")
            .and_then(|v| v.as_str())
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| anyhow!("npm dist-tags missing latest for {}", name))?
            .to_string();
        let ver_encoded = url::form_urlencoded::byte_serialize(ver.as_bytes()).collect::<String>();
        let url = format!("https://registry.npmjs.org/{}/{}", encoded, ver_encoded);
        let resp = self.client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!("npm HTTP {} for {}@{}", resp.status().as_u16(), name, ver));
        }
        let body: Value = resp.json().await?;
        let pname = body.get("name").and_then(|v| v.as_str()).unwrap_or(name);
        let desc = body.get("description").and_then(|v| v.as_str()).unwrap_or("");
        let license = body
            .get("license")
            .and_then(|v| v.as_str())
            .or_else(|| body.pointer("/license/type").and_then(|v| v.as_str()))
            .unwrap_or("unknown");
        let raw_repo = body
            .pointer("/repository/url")
            .or_else(|| body.get("repository"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let repo = normalize_git_repo_url(raw_repo);

        let locator = format!("https://www.npmjs.com/package/{}", pname);
        let full = format!(
            "# npm: {} v{}\nDescription: {}\nLicense: {}\nRepository: {}\n",
            pname, ver, desc, license, repo
        );
        let mut item = EvidenceItem::new(
            "packages",
            &locator,
            format!("npm {} v{}", pname, ver),
            full.chars().take(480).collect::<String>(),
            EvidenceTier::Primary,
            ReadDepth::PartialWindow,
        );
        item.source_family = format!("pkg:npm:{}", pname.to_ascii_lowercase());
        item.excerpt = Some(full);
        if !repo.is_empty() {
            item.extracted_leads.push(repo.clone());
        }
        item.metadata = json!({
            "ecosystem": "npm",
            "package": pname,
            "version": ver,
            "license": license,
            "repository": repo,
        });
        Ok(item)
    }

    async fn search_npm(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let encoded = url::form_urlencoded::byte_serialize(query.as_bytes()).collect::<String>();
        let url = format!(
            "https://registry.npmjs.org/-/v1/search?text={}&size={}",
            encoded,
            max_results.clamp(1, 5)
        );
        let resp = self.client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Ok(Vec::new());
        }
        let body: Value = resp.json().await?;
        let mut out = Vec::new();
        if let Some(arr) = body.get("objects").and_then(|v| v.as_array()) {
            for obj in arr.iter().take(max_results) {
                let Some(pkg) = obj.get("package") else { continue };
                let pname = pkg.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if pname.is_empty() {
                    continue;
                }
                let ver = pkg.get("version").and_then(|v| v.as_str()).unwrap_or("unknown");
                let desc = pkg.get("description").and_then(|v| v.as_str()).unwrap_or("");
                let raw_repo = pkg
                    .pointer("/links/repository")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let repo = normalize_git_repo_url(raw_repo);
                let locator = pkg
                    .pointer("/links/npm")
                    .and_then(|v| v.as_str())
                    .map(String::from)
                    .unwrap_or_else(|| format!("https://www.npmjs.com/package/{}", pname));
                let mut item = EvidenceItem::new(
                    "packages",
                    &locator,
                    format!("npm {} v{}", pname, ver),
                    format!("{} — repo: {}", desc, repo),
                    EvidenceTier::Primary,
                    ReadDepth::SnippetOnly,
                );
                item.source_family = format!("pkg:npm:{}", pname.to_ascii_lowercase());
                item.updated_at =
                    normalize_partial_timestamp(pkg.get("date").and_then(|v| v.as_str()));
                if !repo.is_empty() {
                    item.extracted_leads.push(repo.clone());
                }
                item.metadata = json!({
                    "ecosystem": "npm",
                    "package": pname,
                    "version": ver,
                    "repository": repo,
                });
                out.push(item);
            }
        }
        Ok(out)
    }
}

fn normalize_git_repo_url(raw: &str) -> String {
    let s = raw
        .trim()
        .trim_start_matches("git+")
        .trim_end_matches(".git");
    if s.starts_with("http://") || s.starts_with("https://") {
        s.to_string()
    } else if let Some(rest) = s.strip_prefix("git://") {
        format!("https://{}", rest)
    } else {
        String::new()
    }
}

#[async_trait]
impl SourceAdapter for PackagesAdapter {
    fn id(&self) -> &str {
        "packages"
    }

    fn display_name(&self) -> &str {
        "Official Package Registries (crates.io + PyPI + npm)"
    }

    fn dialect_hint(&self) -> &str {
        "Official Rust crates.io, Python PyPI, and Node npm package metadata, latest versions, licenses, downloads, and upstream GitHub repository URLs."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        if let Some((eco, name)) = Self::parse_package_locator(query) {
            let item = match eco {
                "crates" => self.fetch_crate_exact(&name).await?,
                "pypi" => self.fetch_pypi_exact(&name).await?,
                "npm" => self.fetch_npm_exact(&name).await?,
                _ => return Err(anyhow!("unsupported ecosystem {}", eco)),
            };
            return Ok(vec![item]);
        }

        let low = query.to_ascii_lowercase();
        let pkg_token = query
            .split_whitespace()
            .find(|w| {
                let wl = w.to_ascii_lowercase();
                !matches!(wl.as_str(), "crate" | "rust" | "pypi" | "python" | "pip" | "npm" | "node" | "package" | "version" | "latest")
                    && w.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '@' || c == '/')
                    && w.len() >= 2
            })
            .unwrap_or("");

        let want_crates = low.contains("rust") || low.contains("crate") || low.contains("cargo");
        let want_pypi = low.contains("python") || low.contains("pypi") || low.contains("pip");
        let want_npm = low.contains("npm") || low.contains("node") || low.contains("typescript") || low.contains("javascript");
        let all = !want_crates && !want_pypi && !want_npm;

        let mut items = Vec::new();
        let (cr_res, py_res, npm_res) = tokio::join!(
            async {
                if want_crates || all {
                    self.search_crates(if !pkg_token.is_empty() { pkg_token } else { query }, 2).await.unwrap_or_default()
                } else {
                    Vec::new()
                }
            },
            async {
                if (want_pypi || all) && !pkg_token.is_empty() {
                    self.fetch_pypi_exact(pkg_token).await.into_iter().collect::<Vec<_>>()
                } else {
                    Vec::new()
                }
            },
            async {
                if want_npm || all {
                    self.search_npm(if !pkg_token.is_empty() { pkg_token } else { query }, 2).await.unwrap_or_default()
                } else {
                    Vec::new()
                }
            }
        );
        items.extend(cr_res);
        items.extend(py_res);
        items.extend(npm_res);
        items.truncate(max_results);
        Ok(items)
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let (eco, name) = Self::parse_package_locator(locator)
            .ok_or_else(|| anyhow!("unrecognized package locator '{}'", locator))?;
        let item = match eco {
            "crates" => self.fetch_crate_exact(&name).await?,
            "pypi" => self.fetch_pypi_exact(&name).await?,
            "npm" => self.fetch_npm_exact(&name).await?,
            _ => return Err(anyhow!("unsupported ecosystem {}", eco)),
        };
        let full = item.excerpt.unwrap_or(item.snippet);
        let (sliced, range, total, depth) = slice_lines(&full, line_range, 160);
        Ok(OpenResponse {
            locator: item.locator.clone(),
            canonical_key: canonicalize_locator(&item.locator),
            source: "packages".to_string(),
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
