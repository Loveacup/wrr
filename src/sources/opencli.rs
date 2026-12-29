use super::{slice_lines, SourceAdapter};
use crate::profile::{resolve_binary_or_name, resolved_opencli_remote_ssh, ProfileConfig};
use crate::secrets::sanitize_child_env;
use crate::sources::web_extract::CaptchaRequiredError;
use crate::types::{
    canonicalize_locator, normalize_partial_timestamp, now_rfc3339, strip_sensitive_query,
    url_has_sensitive_params, EvidenceItem, EvidenceTier, OpenResponse, ReadDepth,
};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::process::Command;

/// Compile-time security tier for OpenCLI site commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenCliTier {
    /// Tier A: Anonymous public HTTP adapters (`browser: false`).
    PublicHttp,
    /// Tier B: Non-login public browser-backed adapters (`browser: true`, ephemeral session).
    PublicBrowser,
    /// Tier C: Personal cookie / login-required / write / download adapters — hard-rejected.
    PersonalCookie,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenCliCommandSpec {
    pub site: &'static str,
    pub command: &'static str,
    pub tier: OpenCliTier,
    pub browser: bool,
}

/// Compile-time allowlist for Tier A anonymous public HTTP search adapters (`browser: false`).
pub const TIER_A_PUBLIC_HTTP_ALLOWLIST: &[OpenCliCommandSpec] = &[
    OpenCliCommandSpec {
        site: "hackernews",
        command: "top",
        tier: OpenCliTier::PublicHttp,
        browser: false,
    },
    OpenCliCommandSpec {
        site: "hackernews",
        command: "search",
        tier: OpenCliTier::PublicHttp,
        browser: false,
    },
    OpenCliCommandSpec {
        site: "v2ex",
        command: "hot",
        tier: OpenCliTier::PublicHttp,
        browser: false,
    },
    OpenCliCommandSpec {
        site: "wikipedia",
        command: "search",
        tier: OpenCliTier::PublicHttp,
        browser: false,
    },
    OpenCliCommandSpec {
        site: "arxiv",
        command: "search",
        tier: OpenCliTier::PublicHttp,
        browser: false,
    },
    OpenCliCommandSpec {
        site: "stackoverflow",
        command: "search",
        tier: OpenCliTier::PublicHttp,
        browser: false,
    },
    OpenCliCommandSpec {
        site: "crates",
        command: "search",
        tier: OpenCliTier::PublicHttp,
        browser: false,
    },
    OpenCliCommandSpec {
        site: "npm",
        command: "search",
        tier: OpenCliTier::PublicHttp,
        browser: false,
    },
    OpenCliCommandSpec {
        site: "substack",
        command: "search",
        tier: OpenCliTier::PublicHttp,
        browser: false,
    },
    OpenCliCommandSpec {
        site: "bluesky",
        command: "search",
        tier: OpenCliTier::PublicHttp,
        browser: false,
    },
    // M1: 16 independently verified zero-browser / anonymous `opencli 2.2.0` Tier A sites.
    OpenCliCommandSpec { site: "pubmed", command: "search", tier: OpenCliTier::PublicHttp, browser: false },
    OpenCliCommandSpec { site: "openfda", command: "drug-label", tier: OpenCliTier::PublicHttp, browser: false },
    OpenCliCommandSpec { site: "semanticscholar", command: "search", tier: OpenCliTier::PublicHttp, browser: false },
    OpenCliCommandSpec { site: "openreview", command: "search", tier: OpenCliTier::PublicHttp, browser: false },
    OpenCliCommandSpec { site: "hf", command: "search", tier: OpenCliTier::PublicHttp, browser: false },
    OpenCliCommandSpec { site: "eastmoney", command: "kuaixun", tier: OpenCliTier::PublicHttp, browser: false },
    OpenCliCommandSpec { site: "sinafinance", command: "news", tier: OpenCliTier::PublicHttp, browser: false },
    OpenCliCommandSpec { site: "36kr", command: "news", tier: OpenCliTier::PublicHttp, browser: false },
    OpenCliCommandSpec { site: "juejin", command: "hot", tier: OpenCliTier::PublicHttp, browser: false },
    OpenCliCommandSpec { site: "osv", command: "query", tier: OpenCliTier::PublicHttp, browser: false },
    OpenCliCommandSpec { site: "nvd", command: "cve", tier: OpenCliTier::PublicHttp, browser: false },
    OpenCliCommandSpec { site: "github-trending", command: "repos", tier: OpenCliTier::PublicHttp, browser: false },
    OpenCliCommandSpec { site: "mdn", command: "search", tier: OpenCliTier::PublicHttp, browser: false },
    OpenCliCommandSpec { site: "rfc", command: "rfc", tier: OpenCliTier::PublicHttp, browser: false },
    OpenCliCommandSpec { site: "endoflife", command: "product", tier: OpenCliTier::PublicHttp, browser: false },
    OpenCliCommandSpec { site: "archive", command: "search", tier: OpenCliTier::PublicHttp, browser: false },
];

/// The 16 verified sites permitted for M1 integration (no browser, no cookie).
pub const TIER_A_VERIFIED_16_SITES: &[&str] = &[
    "pubmed", "openfda", "semanticscholar", "openreview", "hf", "eastmoney",
    "sinafinance", "36kr", "juejin", "osv", "nvd", "github-trending", "mdn", "rfc",
    "endoflife", "archive",
];

/// Explicitly forbidden sites: never registered, never spawnable.
pub const TIER_A_FORBIDDEN_6_SITES: &[&str] = &[
    "dblp", "wanfang", "gov-law", "gov-policy", "aibase", "xiaoyuzhou",
];

/// Full 22-site vertical evaluation roster (16 enabled + 6 forbidden gaps).
pub const TIER_A_VERTICAL_22_SITES: &[&str] = &[
    "pubmed", "openfda", "semanticscholar", "openreview", "hf", "eastmoney",
    "sinafinance", "36kr", "juejin", "osv", "nvd", "github-trending", "mdn", "rfc",
    "endoflife", "archive", "dblp", "wanfang", "gov-law", "gov-policy", "aibase",
    "xiaoyuzhou",
];

pub fn is_verified_tier_a_site(site: &str) -> bool {
    let s = site.trim().to_ascii_lowercase();
    TIER_A_VERIFIED_16_SITES.contains(&s.as_str())
}

/// True when the query explicitly names one of the 6 forbidden M1 sites. Callers must
/// return without spawning any subprocess.
pub fn query_explicitly_names_forbidden_site(query: &str) -> bool {
    let low = query.trim().to_ascii_lowercase();
    let has_word = |w: &str| {
        low.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            .any(|tok| tok == w)
    };
    TIER_A_FORBIDDEN_6_SITES
        .iter()
        .any(|s| has_word(s) || low.contains(&format!("{}:", s)))
}

pub fn verified_site_spec(site: &str) -> Option<&'static OpenCliCommandSpec> {
    let s = site.trim().to_ascii_lowercase();
    TIER_A_PUBLIC_HTTP_ALLOWLIST
        .iter()
        .find(|spec| spec.site == s && TIER_A_VERIFIED_16_SITES.contains(&spec.site))
}

/// Compile-time allowlist for Tier B public non-login browser adapters (`browser: true`).
/// `weixin download` is intentionally excluded from WRR.
pub const TIER_B_PUBLIC_BROWSER_ALLOWLIST: &[OpenCliCommandSpec] = &[OpenCliCommandSpec {
    site: "weixin",
    command: "search",
    tier: OpenCliTier::PublicBrowser,
    browser: true,
}];

/// Default-deny classifier: anything outside Tier A and Tier B is classified as Tier C (`PersonalCookie`).
pub fn classify_opencli_command(site: &str, command: &str) -> OpenCliTier {
    let s = site.trim().to_ascii_lowercase();
    let c = command.trim().to_ascii_lowercase();
    if TIER_A_PUBLIC_HTTP_ALLOWLIST
        .iter()
        .any(|spec| spec.site == s && spec.command == c)
    {
        return OpenCliTier::PublicHttp;
    }
    if TIER_B_PUBLIC_BROWSER_ALLOWLIST
        .iter()
        .any(|spec| spec.site == s && spec.command == c)
    {
        return OpenCliTier::PublicBrowser;
    }
    OpenCliTier::PersonalCookie
}

/// Validates that `(site, command)` belongs strictly to Tier A (`PublicHttp`, `browser: false`).
pub fn validate_opencli_tier_a(site: &str, command: &str) -> Result<OpenCliCommandSpec> {
    let s = site.trim().to_ascii_lowercase();
    let c = command.trim().to_ascii_lowercase();
    if let Some(spec) = TIER_A_PUBLIC_HTTP_ALLOWLIST
        .iter()
        .find(|spec| spec.site == s && spec.command == c)
    {
        return Ok(*spec);
    }
    match classify_opencli_command(&s, &c) {
        OpenCliTier::PublicBrowser => Err(anyhow!(
            "opencli tier policy rejected '{s} {c}': Tier B browser adapter is not allowed in Tier A search"
        )),
        OpenCliTier::PersonalCookie => Err(anyhow!(
            "opencli tier policy rejected '{s} {c}': Tier C personal/login-required or unallowlisted command"
        )),
        OpenCliTier::PublicHttp => unreachable!(),
    }
}

/// Validates that `(site, command)` belongs strictly to Tier B (`PublicBrowser`) AND that the
/// caller's profile permits it (non-isolated OR explicit `allow_opencli_weixin_in_isolated: true`)
/// AND that `opencli:weixin` is not blocked by `disabled_sources`.
pub fn validate_opencli_tier_b(
    site: &str,
    command: &str,
    profile: &ProfileConfig,
) -> Result<OpenCliCommandSpec> {
    if !profile.allows_opencli_weixin() {
        return Err(anyhow!(
            "opencli:weixin refused: Tier B browser adapter is hard-blocked in isolated profiles (allow_opencli_weixin_in_isolated=false)"
        ));
    }
    let disabled = crate::profile::normalize_source_ids(profile.disabled_sources.clone());
    if crate::profile::is_source_disabled_in(&disabled, "opencli:weixin") {
        return Err(crate::sources::disabled_source_error("opencli:weixin"));
    }
    let s = site.trim().to_ascii_lowercase();
    let c = command.trim().to_ascii_lowercase();
    if let Some(spec) = TIER_B_PUBLIC_BROWSER_ALLOWLIST
        .iter()
        .find(|spec| spec.site == s && spec.command == c)
    {
        return Ok(*spec);
    }
    Err(anyhow!(
        "opencli tier policy rejected '{s} {c}': command is not in Tier B public browser allowlist"
    ))
}

fn strip_routing_prefix_tokens(query: &str, remove_phrases: &[&str]) -> String {
    let mut cleaned = query.trim().to_string();
    for phrase in remove_phrases {
        let low = cleaned.to_ascii_lowercase();
        let needle = phrase.to_ascii_lowercase();
        if let Some(pos) = low.find(&needle) {
            // Only strip complete prefix/token occurrences for ASCII phrases, or exact matches for CJK.
            let end = pos + needle.len();
            let is_cjk = !needle.is_ascii();
            let left_ok = is_cjk
                || pos == 0
                || !cleaned.as_bytes()[pos - 1].is_ascii_alphanumeric();
            let right_ok = is_cjk
                || end >= cleaned.len()
                || !cleaned.as_bytes()[end].is_ascii_alphanumeric();
            if left_ok && right_ok {
                let mut next = String::with_capacity(cleaned.len());
                next.push_str(&cleaned[..pos]);
                next.push(' ');
                next.push_str(&cleaned[end..]);
                cleaned = next;
            }
        }
    }
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim_matches(|c: char| matches!(c, ':' | ',' | ';' | '：' | '，'));
    if trimmed.trim().is_empty() {
        query.trim().to_string()
    } else {
        trimmed.trim().to_string()
    }
}

fn valid_osv_ecosystems() -> &'static [(&'static str, &'static str)] {
    &[
        ("npm", "npm"),
        ("pypi", "PyPI"),
        ("pip", "PyPI"),
        ("crates.io", "crates.io"),
        ("crates", "crates.io"),
        ("cargo", "crates.io"),
        ("go", "Go"),
        ("golang", "Go"),
        ("maven", "Maven"),
        ("nuget", "NuGet"),
        ("rubygems", "RubyGems"),
        ("packagist", "Packagist"),
    ]
}

fn extract_cve_id(query: &str) -> Option<String> {
    for raw in query.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')) {
        let t = raw.trim();
        let low = t.to_ascii_lowercase();
        if let Some(rest) = low.strip_prefix("cve-") {
            let mut parts = rest.split('-');
            let year = parts.next().unwrap_or("");
            let seq = parts.next().unwrap_or("");
            if year.len() == 4 && year.chars().all(|c| c.is_ascii_digit())
                && seq.len() >= 4 && seq.chars().all(|c| c.is_ascii_digit())
            {
                return Some(format!("CVE-{}-{}", year, seq));
            }
        }
    }
    None
}

/// Validates the strong argument contract for a Tier A site command against opencli 2.2.0.
/// Returns `Err(())` when the query cannot be mapped to valid argv; callers must skip
/// before spawning any subprocess.
pub fn tier_a_args_checked(site: &str, query: &str, max_results: usize) -> std::result::Result<Vec<String>, &'static str> {
    let limit = max_results.clamp(1, 10).to_string();
    let q_raw = strip_routing_prefix_tokens(query, &[site]);
    let q = if q_raw.trim().is_empty() { query.trim().to_string() } else { q_raw };
    let q = q.trim();
    match site {
        "hf" => {
            // opencli 2.2.0 `hf` has no `search` command (datasets/models/paper/spaces/top).
            Err("unsupported hf search command in opencli 2.2.0")
        }
        "nvd" => {
            let id = extract_cve_id(q).ok_or("nvd cve requires a CVE-YYYY-NNNN id")?;
            Ok(vec![id])
        }
        "osv" => {
            let mut parts: Vec<&str> = q.split_whitespace().collect();
            if parts.first().is_some_and(|p| {
                let l = p.to_ascii_lowercase();
                l == "query" || l == "vulnerability" || l == "vuln"
            }) {
                parts.remove(0);
            }
            let mut package = String::new();
            let mut ecosystem: Option<&'static str> = None;
            for part in parts {
                let l = part.to_ascii_lowercase();
                if let Some((_, eco)) = valid_osv_ecosystems().iter().find(|(k, _)| *k == l) {
                    ecosystem = Some(*eco);
                    continue;
                }
                if l == "--ecosystem" || l == "--version" || l == "--limit" {
                    continue;
                }
                if package.is_empty() {
                    package = part.trim_matches(|c: char| c == '"' || c == '\'').to_string();
                }
            }
            if package.is_empty()
                || package.starts_with('-')
                || package.contains('/')
                    && !package.starts_with('@') && !package.contains("://")
                || !package.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '/' | '.' | '_' | '-' | ':' | '+'))
            {
                return Err("osv query requires a single valid package name");
            }
            // Allow scoped npm package org/pkg while rejecting path-like inputs.
            if package.contains('/') && !package.starts_with('@') && !package.contains("://") {
                return Err("osv query package must be a single package identifier");
            }
            let mut args = vec![package];
            if let Some(eco) = ecosystem {
                args.push("--ecosystem".into());
                args.push(eco.into());
            }
            Ok(args)
        }
        "rfc" => {
            let mut t = q.trim();
            if let Some(rest) = t.to_ascii_lowercase().strip_prefix("rfc") {
                let off = q.len() - rest.len();
                t = q[off..].trim().trim_start_matches(|c: char| c == '-' || c == ':' || c == ' ');
            }
            let number = t.split_whitespace().next().unwrap_or("");
            if number.is_empty() || !number.chars().all(|c| c.is_ascii_digit()) {
                return Err("rfc rfc requires a numeric RFC number");
            }
            Ok(vec![number.to_string()])
        }
        "endoflife" => {
            let mut parts = q.split_whitespace().peekable();
            let mut product = "";
            while let Some(p) = parts.next() {
                if p.eq_ignore_ascii_case("product") { continue; }
                product = p;
                break;
            }
            let product = product.trim().to_ascii_lowercase();
            if product.is_empty()
                || !product.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            {
                return Err("endoflife product requires a single product slug");
            }
            Ok(vec![product])
        }
        "pubmed" | "openfda" => {
            let mut words = q.split_whitespace().peekable();
            if words.peek().is_some_and(|w| w.eq_ignore_ascii_case("search")) {
                words.next();
            }
            let term = words.collect::<Vec<_>>().join(" ");
            if term.trim().is_empty() || term.eq_ignore_ascii_case(site) {
                return Err("search query must be non-empty");
            }
            Ok(vec![term, "--limit".into(), limit])
        }
        "semanticscholar" | "openreview" | "archive" | "mdn" => {
            let mut words = q.split_whitespace().peekable();
            if words.peek().is_some_and(|w| w.eq_ignore_ascii_case("search")) {
                words.next();
            }
            let term = words.collect::<Vec<_>>().join(" ");
            if term.trim().is_empty() || term.eq_ignore_ascii_case(site) {
                return Err("search query must be non-empty");
            }
            Ok(vec![term, "--limit".into(), limit])
        }
        "eastmoney" => Ok(vec!["--limit".into(), limit]),
        "juejin" => {
            let mut args = vec!["--limit".into(), limit];
            // Only a recognized opencli 2.2.0 category slug or numeric category id is valid.
            let candidate = q.split_whitespace().next().unwrap_or("").trim();
            let low = candidate.to_ascii_lowercase();
            let valid_slug = matches!(low.as_str(), "backend" | "frontend" | "android" | "ios" | "ai");
            let valid_numeric = !candidate.is_empty() && candidate.chars().all(|c| c.is_ascii_digit());
            if (valid_slug || valid_numeric) && !candidate.eq_ignore_ascii_case("hot") {
                args.splice(0..0, ["--category".into(), low]);
            }
            Ok(args)
        }
        "sinafinance" | "36kr" | "github-trending" => {
            Ok(vec!["--limit".into(), limit])
        }
        _ => Ok(vec![q.to_string(), "--limit".into(), limit]),
    }
}

fn tier_a_args_for_site(site: &str, query: &str, max_results: usize) -> Vec<String> {
    tier_a_args_checked(site, query, max_results).unwrap_or_default()
}

/// Routes a query to one of the compile-time allowlisted Tier A (`PublicHttp`) OpenCLI commands.
pub fn select_tier_a_opencli_command(
    query: &str,
    max_results: usize,
) -> (&'static str, &'static str, Vec<String>) {
    let trimmed = query.trim();
    let low = trimmed.to_ascii_lowercase();
    let limit_s = max_results.clamp(1, 8).to_string();
    let has_word = |w: &str| {
        low.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            .any(|tok| tok == w)
    };

    for site in TIER_A_VERIFIED_16_SITES {
        let phrase = site.replace('-', " ");
        if has_word(site) || low.contains(&format!("{}:", site)) || low.contains(&phrase) {
            let spec = verified_site_spec(site).expect("verified site spec exists");
            return (spec.site, spec.command, tier_a_args_for_site(spec.site, trimmed, max_results));
        }
    }
    // Explicitly forbidden sites are never routed or spawned.
    if TIER_A_FORBIDDEN_6_SITES.iter().any(|s| has_word(s) || low.contains(&format!("{}:", s))) {
        return (
            "hackernews",
            "search",
            vec![trimmed.to_string(), "--limit".into(), limit_s],
        );
    }

    if has_word("v2ex") {
        return ("v2ex", "hot", vec!["--limit".into(), limit_s]);
    }
    if low.contains("维基") || has_word("wikipedia") || has_word("wiki") {
        let q = strip_routing_prefix_tokens(trimmed, &["wikipedia", "wiki", "维基百科", "维基"]);
        let lang = if q.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)) {
            "zh"
        } else {
            "en"
        };
        return (
            "wikipedia",
            "search",
            vec![q, "--limit".into(), limit_s, "--lang".into(), lang.into()],
        );
    }
    if low.contains("论文") || has_word("arxiv") || has_word("paper") || has_word("papers") {
        let q = strip_routing_prefix_tokens(trimmed, &["arxiv", "papers", "paper", "论文"]);
        return ("arxiv", "search", vec![q, "--limit".into(), limit_s]);
    }
    if low.contains("stack overflow") || has_word("stackoverflow") {
        let q = strip_routing_prefix_tokens(trimmed, &["stackoverflow", "stack overflow"]);
        return ("stackoverflow", "search", vec![q, "--limit".into(), limit_s]);
    }
    if low.contains("crates.io") || low.contains("crate:") || has_word("crates") {
        let q = strip_routing_prefix_tokens(trimmed, &["crates.io", "crates", "crate:"]);
        return ("crates", "search", vec![q, "--limit".into(), limit_s]);
    }
    if has_word("npm") || has_word("npmjs") {
        let q = strip_routing_prefix_tokens(trimmed, &["npmjs", "npm"]);
        return ("npm", "search", vec![q, "--limit".into(), limit_s]);
    }
    if has_word("substack") || has_word("newsletter") {
        let q = strip_routing_prefix_tokens(trimmed, &["substack", "newsletter"]);
        return ("substack", "search", vec![q, "--limit".into(), limit_s]);
    }
    if has_word("bluesky") || has_word("bsky") {
        let q = strip_routing_prefix_tokens(trimmed, &["bluesky", "bsky"]);
        return ("bluesky", "search", vec![q, "--limit".into(), limit_s]);
    }
    if low.contains("hacker news") || has_word("hackernews") || has_word("hn") {
        let q = strip_routing_prefix_tokens(trimmed, &["hackernews", "hacker news", "hn"]);
        if has_word("top")
            || q.eq_ignore_ascii_case("hackernews")
            || q.eq_ignore_ascii_case("hacker news")
            || q.eq_ignore_ascii_case("hn")
        {
            return ("hackernews", "top", vec!["--limit".into(), "15".into()]);
        }
        return ("hackernews", "search", vec![q, "--limit".into(), limit_s]);
    }
    if has_word("top") || has_word("hot") {
        return ("hackernews", "top", vec!["--limit".into(), "15".into()]);
    }
    ("hackernews", "search", vec![trimmed.to_string(), "--limit".into(), limit_s])
}

fn entry_url_for_tier_a(site: &str, entry: &Value) -> String {
    if let Some(u) = entry
        .get("url")
        .or_else(|| entry.get("link"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return u.to_string();
    }
    match site {
        "hackernews" => entry
            .get("id")
            .and_then(|v| v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(String::from)))
            .map(|id| format!("https://news.ycombinator.com/item?id={}", id))
            .unwrap_or_default(),
        "v2ex" => entry
            .get("id")
            .and_then(|v| v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(String::from)))
            .map(|id| format!("https://www.v2ex.com/t/{}", id))
            .unwrap_or_default(),
        "arxiv" => entry
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|id| {
                if id.starts_with("http://") || id.starts_with("https://") {
                    id.to_string()
                } else {
                    format!("https://arxiv.org/abs/{}", id)
                }
            })
            .unwrap_or_default(),
        "stackoverflow" => entry
            .get("id")
            .and_then(|v| v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(String::from)))
            .map(|id| format!("https://stackoverflow.com/questions/{}", id))
            .unwrap_or_default(),
        "crates" => entry
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|name| format!("https://crates.io/crates/{}", name))
            .unwrap_or_default(),
        "npm" => entry
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|name| format!("https://www.npmjs.com/package/{}", name))
            .unwrap_or_default(),
        "bluesky" => entry
            .get("handle")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|handle| format!("https://bsky.app/profile/{}", handle.trim_start_matches('@')))
            .unwrap_or_default(),
        "openfda" => entry
            .get("id")
            .and_then(|v| v.as_str())
            .map(|id| format!("https://open.fda.gov/record/{}", id))
            .unwrap_or_default(),
        "hf" => entry
            .get("id")
            .or_else(|| entry.get("name"))
            .and_then(|v| v.as_str())
            .map(|id| format!("https://huggingface.co/{}", id.trim_start_matches('/')))
            .unwrap_or_default(),
        "eastmoney" => {
            let time = entry.get("time").and_then(|v| v.as_str()).unwrap_or("");
            if !time.is_empty() {
                format!("https://kuaixun.eastmoney.com/7x24.html?time={}", time.replace(' ', "T"))
            } else {
                "https://kuaixun.eastmoney.com/".to_string()
            }
        },
        "sinafinance" => entry
            .get("id")
            .and_then(|v| v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(String::from)))
            .map(|id| format!("https://finance.sina.com.cn/{}", id))
            .unwrap_or_default(),
        "osv" => entry
            .get("id")
            .and_then(|v| v.as_str())
            .map(|id| format!("https://osv.dev/vulnerability/{}", id))
            .unwrap_or_default(),
        "nvd" => entry
            .get("id")
            .and_then(|v| v.as_str())
            .map(|id| format!("https://nvd.nist.gov/vuln/detail/{}", id))
            .unwrap_or_default(),
        "github-trending" => entry
            .get("full_name")
            .or_else(|| entry.get("repo"))
            .or_else(|| entry.get("name"))
            .and_then(|v| v.as_str())
            .map(|name| format!("https://github.com/{}", name))
            .unwrap_or_default(),
        "mdn" => entry
            .get("slug")
            .or_else(|| entry.get("path"))
            .and_then(|v| v.as_str())
            .map(|slug| format!("https://developer.mozilla.org/en-US/docs/{}", slug.trim_start_matches('/')))
            .unwrap_or_default(),
        "rfc" => entry
            .get("number")
            .or_else(|| entry.get("rfc"))
            .or_else(|| entry.get("id"))
            .and_then(|v| v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(String::from)))
            .map(|n| format!("https://www.rfc-editor.org/rfc/rfc{}.html", n.trim_start_matches("rfc")))
            .unwrap_or_default(),
        "archive" => entry
            .get("identifier")
            .and_then(|v| v.as_str())
            .map(|id| format!("https://archive.org/details/{}", id))
            .unwrap_or_default(),
        "semanticscholar" => entry
            .get("paperId")
            .or_else(|| entry.get("paper_id"))
            .and_then(|v| v.as_str())
            .map(|id| format!("https://www.semanticscholar.org/paper/{}", id))
            .unwrap_or_default(),
        "openreview" => entry
            .get("forum")
            .and_then(|v| v.as_str())
            .map(|id| format!("https://openreview.net/forum?id={}", id))
            .unwrap_or_default(),
        "pubmed" => entry
            .get("pmid")
            .or_else(|| entry.get("id"))
            .and_then(|v| v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(String::from)))
            .map(|id| format!("https://pubmed.ncbi.nlm.nih.gov/{}/", id.trim_start_matches("pmid:")))
            .unwrap_or_default(),
        "36kr" => entry
            .get("id")
            .and_then(|v| v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(String::from)))
            .map(|id| format!("https://36kr.com/newsflashes/{}", id))
            .unwrap_or_default(),
        "juejin" => entry
            .get("id")
            .and_then(|v| v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(String::from)))
            .map(|id| format!("https://juejin.cn/post/{}", id))
            .unwrap_or_default(),
        "endoflife" => entry
            .get("product")
            .or_else(|| entry.get("slug"))
            .and_then(|v| v.as_str())
            .map(|p| format!("https://endoflife.date/{}", p))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

/// Parses structured JSON output from any Tier A OpenCLI adapter into primary `EvidenceItem`s.
pub fn parse_opencli_tier_a_items(
    site: &str,
    command: &str,
    query: &str,
    val: &Value,
    max_results: usize,
) -> Vec<EvidenceItem> {
    let data = val
        .get("data")
        .and_then(|v| v.as_array())
        .or_else(|| val.as_array())
        .cloned()
        .unwrap_or_default();
    let low = query.to_ascii_lowercase();
    let q_tokens: Vec<String> = low
        .split_whitespace()
        .filter(|w| w.len() >= 3)
        .map(String::from)
        .collect();
    let is_feed = command == "top" || command == "hot";

    let mut matched = Vec::new();
    let mut fallback = Vec::new();
    for entry in data {
        let site_title = match site {
            "endoflife" => {
                let product = entry.get("product").and_then(|v| v.as_str()).unwrap_or("");
                let cycle = entry.get("cycle").and_then(|v| v.as_str()).unwrap_or("");
                if product.is_empty() && cycle.is_empty() {
                    None
                } else {
                    Some(format!("{} {}", product, cycle).trim().to_string())
                }
            }
            "nvd" | "osv" => entry
                .get("id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from),
            "sinafinance" => entry
                .get("content")
                .or_else(|| entry.get("text"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.chars().take(80).collect::<String>()),
            "openfda" => entry
                .get("brandName")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .or_else(|| {
                    entry
                        .get("genericName")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                }),
            _ => None,
        };
        let raw_title = entry
            .get("title")
            .or_else(|| entry.get("name"))
            .or_else(|| entry.get("handle"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let title = if !raw_title.is_empty() {
            raw_title
        } else if let Some(t) = site_title.as_deref() {
            t
        } else {
            continue;
        };
        let url = entry_url_for_tier_a(site, &entry);
        if title.is_empty() || url.is_empty() {
            continue;
        }
        if site == "mdn" {
            let mut meaningful: Vec<String> = low
                .split(|c: char| !(c.is_ascii_alphanumeric() || ('\u{4e00}'..='\u{9fff}').contains(&c)))
                .filter(|w| !w.is_empty() && w.len() >= 2 && *w != "mdn" && *w != "search")
                .map(String::from)
                .collect();
            if !meaningful.is_empty() {
                let hay = format!(
                    "{} {} {} {}",
                    title,
                    entry.get("slug").and_then(|v| v.as_str()).unwrap_or(""),
                    entry.get("summary").and_then(|v| v.as_str()).unwrap_or(""),
                    url
                )
                .to_ascii_lowercase();
                let matched_any = meaningful.iter().any(|t| hay.contains(t));
                if !matched_any {
                    continue;
                }
            }
            meaningful.clear();
        }
        let score = entry.get("score").and_then(|v| v.as_u64()).unwrap_or(0);
        let comments = entry
            .get("comments")
            .or_else(|| entry.get("replies"))
            .or_else(|| entry.get("answers"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let author = entry
            .get("author")
            .or_else(|| entry.get("authors"))
            .or_else(|| entry.get("publisher"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let site_desc_owned = match site {
            "endoflife" => {
                let latest = entry.get("latest").and_then(|v| v.as_str()).unwrap_or("");
                let eol = entry.get("eol").and_then(|v| v.as_str()).unwrap_or("");
                let status = entry.get("eolStatus").and_then(|v| v.as_str()).unwrap_or("");
                let lts = entry.get("lts").and_then(|v| v.as_bool().map(|b| b.to_string()).or_else(|| v.as_str().map(String::from))).unwrap_or_default();
                Some(format!("latest={} lts={} eol={} status={}", latest, lts, eol, status))
            }
            "openfda" => entry
                .get("indications")
                .or_else(|| entry.get("purpose"))
                .and_then(|v| v.as_str())
                .map(String::from),
            _ => None,
        };
        let desc = entry
            .get("snippet")
            .or_else(|| entry.get("description"))
            .or_else(|| entry.get("summary"))
            .or_else(|| entry.get("brief"))
            .or_else(|| entry.get("abstract"))
            .or_else(|| entry.get("content"))
            .or_else(|| entry.get("text"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(site_desc_owned.as_deref().map(str::trim).filter(|s| !s.is_empty()));
        let snippet = if let Some(d) = desc {
            d.chars().take(420).collect::<String>()
        } else {
            format!(
                "{} (score={}, comments={}, author={})",
                title, score, comments, author
            )
        };
        let mut item = EvidenceItem::new(
            format!("opencli:{site}"),
            &url,
            title,
            snippet,
            EvidenceTier::Primary,
            ReadDepth::SnippetOnly,
        );
        item.published_at = entry
            .get("published")
            .or_else(|| entry.get("date"))
            .or_else(|| entry.get("time"))
            .or_else(|| entry.get("updated"))
            .or_else(|| entry.get("creation_date"))
            .and_then(|v| v.as_str())
            .and_then(|s| normalize_partial_timestamp(Some(s)));
        item.metadata = json!({
            "adapter": "opencli",
            "tier": "tier_a_public_http",
            "site": site,
            "command": command,
            "score": score,
            "comments": comments,
            "author": author
        });
        if is_feed {
            let title_low = title.to_ascii_lowercase();
            if !q_tokens.is_empty() && q_tokens.iter().any(|t| title_low.contains(t)) {
                matched.push(item);
            } else {
                fallback.push(item);
            }
        } else {
            matched.push(item);
        }
    }
    let mut items = matched;
    if is_feed
        && items.is_empty()
        && (low.contains("hackernews")
            || low.contains("hn")
            || low.contains("v2ex")
            || low.contains("juejin")
            || low.contains("top")
            || low.contains("hot"))
    {
        items.extend(fallback);
    }
    items.truncate(max_results);
    items
}

/// Extracts the first JSON object/array from CLI stdout (ignoring trailing update notices).
fn unwrap_mcp_json_value(mut val: Value) -> Value {
    for _ in 0..2 {
        if let Some(text) = val
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(|c| c.as_array())
            .and_then(|arr| arr.iter().find_map(|item| {
                item.get("text").and_then(|t| t.as_str())
            }))
            .map(str::to_string)
        {
            if let Ok(inner) = serde_json::from_str::<Value>(text.trim()) {
                val = inner;
                continue;
            }
        }
        if val.get("jsonrpc").is_some() {
            if let Some(result) = val.get("result").cloned() {
                val = result;
                continue;
            }
        }
        break;
    }
    val
}

pub fn parse_first_json_value(stdout: &str) -> Result<Value> {
    let trimmed = stdout.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Ok(unwrap_mcp_json_value(v));
    }
    for line in trimmed.lines() {
        let l = line.trim();
        if (l.starts_with('{') && l.ends_with('}')) || (l.starts_with('[') && l.ends_with(']')) {
            if let Ok(v) = serde_json::from_str::<Value>(l) {
                return Ok(unwrap_mcp_json_value(v));
            }
        }
    }
    // Fallback: serde streaming deserializer from first `{` or `[`
    if let Some(idx) = trimmed.find(|c| c == '{' || c == '[') {
        let mut de = serde_json::Deserializer::from_str(&trimmed[idx..]).into_iter::<Value>();
        if let Some(Ok(v)) = de.next() {
            return Ok(unwrap_mcp_json_value(v));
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

    pub fn with_bin(bin: impl Into<String>) -> Self {
        Self {
            opencli_bin: bin.into(),
            remote_ssh: None,
        }
    }

    pub(super) fn local_only() -> Self {
        Self { opencli_bin: resolve_binary_or_name("opencli"), remote_ssh: None }
    }

    /// Executes a compile-time allowlisted Tier A (`PublicHttp`, `browser: false`) command.
    /// Rejects Tier B and Tier C commands before spawning any subprocess and never uses personal SSH fallback.
    pub async fn run_opencli_tier_a_json(
        &self,
        site: &str,
        command: &str,
        extra_args: &[&str],
    ) -> Result<Value> {
        self.run_opencli_tier_a_json_for("opencli", site, command, extra_args)
            .await
    }

    async fn run_opencli_tier_a_json_for(
        &self,
        adapter_id: &str,
        site: &str,
        command: &str,
        extra_args: &[&str],
    ) -> Result<Value> {
        validate_opencli_tier_a(site, command)?;
        let mut full_args: Vec<&str> = Vec::with_capacity(extra_args.len() + 4);
        full_args.push(site);
        full_args.push(command);
        full_args.extend_from_slice(extra_args);
        if !full_args.contains(&"-f") && !full_args.contains(&"--format") {
            full_args.push("-f");
            full_args.push("json");
        }
        let mut cmd = Command::new(&self.opencli_bin);
        sanitize_child_env(&mut cmd);
        cmd.args(&full_args);
        cmd.kill_on_drop(true);
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let child = cmd.spawn().context("failed to execute opencli")?;
        // The subprocess actually launched: record immediately at the spawn boundary so
        // timeouts, cancellations, non-zero exits and business errors still keep one row,
        // while a spawn failure above stays 0/0.
        crate::usage_ledger::record_free_attempt(adapter_id);
        let out = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            child.wait_with_output(),
        )
        .await
        .map_err(|_| anyhow!("opencli timed out"))?
        .context("failed to wait for opencli")?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if let Ok(val) = parse_first_json_value(&stdout) {
            if val.get("ok").and_then(|v| v.as_bool()) == Some(false) {
                let code = val
                    .pointer("/error/code")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if matches!(code, "EMPTY_RESULT" | "NO_DATA") {
                    // A clean upstream "no matching results" is empty verification, not a source error.
                    return Ok(json!({"ok": true, "data": []}));
                }
            } else if out.status.success() {
                return Ok(val);
            }
        }
        let detail = extract_cli_error_detail(&stdout, &stderr);
        let combined = format!("{} {}", stdout, stderr).to_ascii_lowercase();
        if combined.contains("captcha") || combined.contains("verify you are human") {
            return Err(CaptchaRequiredError {
                wall_kind: "opencli_anonymous_http".to_string(),
                url: entry_url_for_tier_a(site, &json!({})),
                reason: "anonymous opencli endpoint requested human verification".to_string(),
            }
            .into());
        }
        Err(anyhow!(
            "opencli {} {} failed (rc={:?}): {}",
            site,
            command,
            out.status.code(),
            crate::telemetry::sanitize_error_text(&detail)
        ))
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

    fn records_free_attempts_internally(&self) -> bool {
        true
    }

    fn display_name(&self) -> &str {
        "OpenCLI Tier A Public HTTP Adapters (HN / V2EX / Wikipedia / arXiv / SO / crates / npm / Substack / Bluesky)"
    }

    fn dialect_hint(&self) -> &str {
        "Anonymous Tier A public HTTP search adapters (browser: false) via compile-time allowlist: hackernews, v2ex, wikipedia, arxiv, stackoverflow, crates, npm, substack, bluesky."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        if query_explicitly_names_forbidden_site(query) {
            return Ok(Vec::new());
        }
        let (site, command, _args) = select_tier_a_opencli_command(query, max_results);
        let args = tier_a_args_checked(site, query, max_results).map_err(|reason| {
            crate::sources::InvocationSkipped {
                marker: "skipped:invalid_args",
                detail: reason.to_string(),
            }
        })?;
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let val = self.run_opencli_tier_a_json(site, command, &arg_refs).await?;
        Ok(parse_opencli_tier_a_items(
            site,
            command,
            query,
            &val,
            max_results,
        ))
    }
}

/// Detects Sogou WeChat verification / anti-spider / CAPTCHA output fail-closed.
pub fn detect_sogou_weixin_block(stdout: &str, stderr: &str) -> Option<CaptchaRequiredError> {
    let combined = format!("{}\n{}", stderr, stdout);
    let low = combined.to_ascii_lowercase();
    const BLOCK_ASCII: &[&str] = &[
        "antispider",
        "sogou.com/antispider",
        "wappoc_appmsgcaptcha",
        "secitptpage/verify",
        "seccode",
        "verifycode",
        "captcha_required",
        "risk_control",
        "captcha",
    ];
    const BLOCK_CJK: &[&str] = &[
        "请输入验证码",
        "验证码",
        "访问过于频繁",
        "您的访问过于频繁",
        "异常访问",
        "当前环境异常",
        "环境异常",
        "完成验证后即可继续访问",
        "人机验证",
        "安全验证",
    ];
    let hit = BLOCK_ASCII
        .iter()
        .copied()
        .find(|m| low.contains(m))
        .or_else(|| BLOCK_CJK.iter().copied().find(|m| combined.contains(m)))?;
    Some(CaptchaRequiredError {
        wall_kind: "sogou_weixin_captcha".to_string(),
        url: "https://weixin.sogou.com/".to_string(),
        reason: format!(
            "Sogou WeChat search blocked by verification wall ({}); aborting without bypass",
            hit
        ),
    })
}

fn item_shows_sogou_block(url: &str, title: &str, summary: &str) -> Option<CaptchaRequiredError> {
    let low_url = url.to_ascii_lowercase();
    const URL_MARKERS: &[&str] = &[
        "antispider",
        "seccode",
        "verifycode",
        "wappoc_appmsgcaptcha",
        "secitptpage/verify",
        "captcha",
    ];
    if let Some(m) = URL_MARKERS.iter().copied().find(|m| low_url.contains(m)) {
        return Some(CaptchaRequiredError {
            wall_kind: "sogou_weixin_captcha".to_string(),
            url: strip_sensitive_query(url),
            reason: format!(
                "Sogou WeChat result redirected to verification wall ({}); aborting without bypass",
                m
            ),
        });
    }
    let text = format!("{}\n{}", title, summary);
    const TEXT_MARKERS: &[&str] = &[
        "请输入验证码",
        "访问过于频繁",
        "您的访问过于频繁",
        "异常访问",
        "当前环境异常",
        "完成验证后即可继续访问",
        "人机验证",
        "安全验证",
    ];
    if let Some(m) = TEXT_MARKERS.iter().copied().find(|m| text.contains(m)) {
        return Some(CaptchaRequiredError {
            wall_kind: "sogou_weixin_captcha".to_string(),
            url: strip_sensitive_query(url),
            reason: format!(
                "Sogou WeChat result indicates verification wall ({}); aborting without bypass",
                m
            ),
        });
    }
    None
}

/// Parses `opencli weixin search <query> --limit <n> --site-session ephemeral -f json` output.
pub fn parse_weixin_search_output(stdout: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
    let val = match parse_first_json_value(stdout) {
        Ok(v) => v,
        Err(_) => {
            if let Some(ce) = detect_sogou_weixin_block(stdout, "") {
                return Err(ce.into());
            }
            return Err(anyhow!("opencli:weixin output did not contain valid JSON"));
        }
    };
    if val.get("ok").and_then(|v| v.as_bool()) == Some(false) {
        let err_str = val.to_string();
        if let Some(ce) = detect_sogou_weixin_block(&err_str, "") {
            return Err(ce.into());
        }
        let detail = extract_cli_error_detail(stdout, "");
        return Err(anyhow!(
            "opencli:weixin failed: {}",
            crate::telemetry::sanitize_error_text(&detail)
        ));
    }

    let data = val
        .get("data")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut items = Vec::new();
    for entry in data {
        let title = entry
            .get("title")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let url = entry
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let summary = entry
            .get("summary")
            .or_else(|| entry.get("snippet"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if let Some(ce) = item_shows_sogou_block(url, title, summary) {
            return Err(ce.into());
        }
        if title.is_empty() || url.is_empty() {
            continue;
        }
        let has_sensitive = url_has_sensitive_params(url);
        let mut item = EvidenceItem::new(
            "opencli:weixin",
            url,
            title,
            summary.chars().take(420).collect::<String>(),
            EvidenceTier::Primary,
            ReadDepth::SnippetOnly,
        );
        item.published_at = entry
            .get("publish_time")
            .or_else(|| entry.get("published_at"))
            .and_then(|v| v.as_str())
            .and_then(|s| normalize_partial_timestamp(Some(s)));
        item.metadata = json!({
            "adapter": "opencli:weixin",
            "tier": "tier_b_public_browser",
            "site": "weixin",
            "command": "search",
            "site_session": "ephemeral",
            "has_sensitive_params": has_sensitive,
        });
        items.push(item);
        if items.len() >= max_results {
            break;
        }
    }
    if items.is_empty() {
        if let Some(ce) = detect_sogou_weixin_block(stdout, "") {
            return Err(ce.into());
        }
    }
    Ok(items)
}

/// Tier B (`PublicBrowser`, `browser: true`) adapter for `opencli weixin search`.
/// Hard-blocked in isolated profiles so external profiles never touch the host Chrome session.
/// `opencli weixin download` is intentionally kept outside WRR.
pub struct OpenCliWeixinAdapter {
    opencli_bin: String,
    profile_override: Option<ProfileConfig>,
    shared_profile: Option<std::sync::Arc<std::sync::RwLock<Option<ProfileConfig>>>>,
}

impl OpenCliWeixinAdapter {
    pub fn new() -> Self {
        Self {
            opencli_bin: resolve_binary_or_name("opencli"),
            profile_override: None,
            shared_profile: None,
        }
    }

    pub fn with_bin(bin: impl Into<String>) -> Self {
        Self {
            opencli_bin: bin.into(),
            profile_override: None,
            shared_profile: None,
        }
    }

    pub fn with_profile(mut self, profile: ProfileConfig) -> Self {
        self.profile_override = Some(profile);
        self
    }

    pub(crate) fn with_shared_profile(
        mut self,
        shared: std::sync::Arc<std::sync::RwLock<Option<ProfileConfig>>>,
    ) -> Self {
        self.shared_profile = Some(shared);
        self
    }
}

#[async_trait]
impl SourceAdapter for OpenCliWeixinAdapter {
    fn id(&self) -> &str {
        "opencli:weixin"
    }

    fn records_free_attempts_internally(&self) -> bool {
        true
    }

    fn display_name(&self) -> &str {
        "OpenCLI WeChat MP Search (Tier B Public Browser, ephemeral session)"
    }

    fn dialect_hint(&self) -> &str {
        "Tier B public non-login browser search for WeChat Official Accounts (微信公众号 / Sogou WeChat); ephemeral session only; opt-in required in isolated profiles (allow_opencli_weixin_in_isolated=true)."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let (profile, allowed) = match &self.profile_override {
            Some(p) => (p.clone(), p.allows_opencli_weixin()),
            None => match self
                .shared_profile
                .as_ref()
                .and_then(|lock| lock.read().ok().and_then(|g| g.clone()))
            {
                Some(p) => {
                    let allowed = p.allows_opencli_weixin();
                    (p, allowed)
                }
                None => {
                    let p = crate::profile::load_profile();
                    let iso =
                        p.is_isolated() || crate::profile::resolved_obsidian_isolation_enabled();
                    let allowed = !iso || p.allow_opencli_weixin_in_isolated;
                    (p, allowed)
                }
            },
        };
        if !allowed {
            return Err(anyhow!(
                "opencli:weixin refused: Tier B browser adapter is hard-blocked in isolated profiles (allow_opencli_weixin_in_isolated=false)"
            ));
        }
        validate_opencli_tier_b("weixin", "search", &profile)?;

        let limit_s = max_results.clamp(1, 10).to_string();
        let mut cmd = Command::new(&self.opencli_bin);
        sanitize_child_env(&mut cmd);
        cmd.args([
            "weixin",
            "search",
            query,
            "--limit",
            &limit_s,
            "--site-session",
            "ephemeral",
            "-f",
            "json",
        ]);
        cmd.kill_on_drop(true);
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let child = cmd
            .spawn()
            .context("failed to execute opencli weixin search")?;
        crate::usage_ledger::record_free_attempt("opencli:weixin");
        let out = tokio::time::timeout(
            std::time::Duration::from_secs(25),
            child.wait_with_output(),
        )
        .await
        .map_err(|_| anyhow!("opencli:weixin timed out"))?
        .context("failed to wait for opencli weixin search")?;

        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() {
            if let Some(ce) = detect_sogou_weixin_block(&stdout, &stderr) {
                return Err(ce.into());
            }
            let detail = extract_cli_error_detail(&stdout, &stderr);
            return Err(anyhow!(
                "opencli:weixin failed (rc={:?}): {}",
                out.status.code(),
                crate::telemetry::sanitize_error_text(&detail)
            ));
        }
        if let Some(ce) = detect_sogou_weixin_block("", &stderr) {
            return Err(ce.into());
        }
        parse_weixin_search_output(&stdout, max_results)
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
    /// from `stdout` whenever `stderr` is empty. A free attempt is recorded once the subprocess
    /// actually spawns, including when it later times out, exits non-zero, or returns an error.
    pub async fn run_command(&self, args: &[&str]) -> Result<Value> {
        let mut cmd = Command::new(&self.bin);
        sanitize_child_env(&mut cmd);
        cmd.args(args);
        cmd.kill_on_drop(true);
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let child = cmd.spawn().context("failed to execute agent-reach")?;
        crate::usage_ledger::record_free_attempt("agent_reach");
        let out = tokio::time::timeout(
            std::time::Duration::from_secs(18),
            child.wait_with_output(),
        )
        .await
        .map_err(|_| anyhow!("agent-reach timed out"))?
        .context("failed to wait for agent-reach")?;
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

    fn records_free_attempts_internally(&self) -> bool {
        true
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
            ..Default::default()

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

/// Per-site Tier A adapter (zero browser, zero cookie; no login-state SSH fallback).
pub struct OpenCliSiteAdapter {
    site: &'static str,
    command: &'static str,
    inner: OpenCliAdapter,
}

impl OpenCliSiteAdapter {
    pub fn new(site: &str) -> Result<Self> {
        let spec = verified_site_spec(site)
            .ok_or_else(|| anyhow!("opencli site is not a verified M1 Tier A site: {}", site))?;
        Ok(Self {
            site: spec.site,
            command: spec.command,
            inner: OpenCliAdapter::local_only(),
        })
    }

    pub fn with_bin(site: &str, bin: impl Into<String>) -> Result<Self> {
        let spec = verified_site_spec(site)
            .ok_or_else(|| anyhow!("opencli site is not a verified M1 Tier A site: {}", site))?;
        Ok(Self {
            site: spec.site,
            command: spec.command,
            inner: OpenCliAdapter::with_bin(bin),
        })
    }

    pub fn site(&self) -> &'static str {
        self.site
    }

    pub fn command(&self) -> &'static str {
        self.command
    }

    pub fn adapter_id(&self) -> String {
        format!("opencli:{}", self.site)
    }

    pub fn build_args(&self, query: &str, max_results: usize) -> Vec<String> {
        tier_a_args_for_site(self.site, query, max_results)
    }
}

#[async_trait]
impl SourceAdapter for OpenCliSiteAdapter {
    fn id(&self) -> &str {
        match self.site {
            "pubmed" => "opencli:pubmed",
            "openfda" => "opencli:openfda",
            "semanticscholar" => "opencli:semanticscholar",
            "openreview" => "opencli:openreview",
            "hf" => "opencli:hf",
            "eastmoney" => "opencli:eastmoney",
            "sinafinance" => "opencli:sinafinance",
            "36kr" => "opencli:36kr",
            "juejin" => "opencli:juejin",
            "osv" => "opencli:osv",
            "nvd" => "opencli:nvd",
            "github-trending" => "opencli:github-trending",
            "mdn" => "opencli:mdn",
            "rfc" => "opencli:rfc",
            "endoflife" => "opencli:endoflife",
            "archive" => "opencli:archive",
            _ => "opencli",
        }
    }

    fn display_name(&self) -> &str {
        match self.site {
            "pubmed" => "OpenCLI PubMed (Anonymous HTTP)",
            "openfda" => "OpenCLI OpenFDA (Anonymous HTTP)",
            "semanticscholar" => "OpenCLI Semantic Scholar (Anonymous HTTP)",
            "openreview" => "OpenCLI OpenReview (Anonymous HTTP)",
            "hf" => "OpenCLI Hugging Face (Anonymous HTTP)",
            "eastmoney" => "OpenCLI Eastmoney Finance News (Anonymous HTTP)",
            "sinafinance" => "OpenCLI Sina Finance News (Anonymous HTTP)",
            "36kr" => "OpenCLI 36Kr News (Anonymous HTTP)",
            "juejin" => "OpenCLI Juejin Hot (Anonymous HTTP)",
            "osv" => "OpenCLI OSV (Anonymous HTTP)",
            "nvd" => "OpenCLI NVD (Anonymous HTTP)",
            "github-trending" => "OpenCLI GitHub Trending (Anonymous HTTP)",
            "mdn" => "OpenCLI MDN (Anonymous HTTP)",
            "rfc" => "OpenCLI RFC Editor (Anonymous HTTP)",
            "endoflife" => "OpenCLI EndOfLife.date (Anonymous HTTP)",
            "archive" => "OpenCLI Internet Archive (Anonymous HTTP)",
            _ => "OpenCLI Anonymous HTTP Site",
        }
    }

    fn dialect_hint(&self) -> &str {
        "opencli 2.2.0 Tier A anonymous HTTP site (no browser, no cookie)."
    }

    fn records_free_attempts_internally(&self) -> bool {
        true
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let spec = validate_opencli_tier_a(self.site, self.command)?;
        let args = tier_a_args_checked(spec.site, query, max_results).map_err(|reason| {
            crate::sources::InvocationSkipped {
                marker: "skipped:invalid_args",
                detail: reason.to_string(),
            }
        })?;
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let val = self
            .inner
            .run_opencli_tier_a_json_for(self.id(), spec.site, spec.command, &refs)
            .await?;
        Ok(parse_opencli_tier_a_items(
            spec.site,
            spec.command,
            query,
            &val,
            max_results,
        ))
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let url = locator.trim();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(anyhow!("opencli: unsupported locator"));
        }
        let html = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .user_agent(concat!("wrr/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_default()
            .get(url)
            .header(reqwest::header::ACCEPT, "text/html,application/xhtml+xml")
            .send()
            .await?
            .text()
            .await
            .unwrap_or_default();
        let body = html;
        let total = body.lines().count();
        let (sliced, range, _total, depth) = slice_lines(&body, line_range, 80);
        Ok(OpenResponse {
            locator: url.to_string(),
            canonical_key: canonicalize_locator(url),
            source: self.id().to_string(),
            title: url.to_string(),
            tier: EvidenceTier::Primary,
            read_depth: depth,
            content: sliced,
            line_range: Some(range),
            total_lines: total,
            vault_zone: None,
            vault_status: None,
            wikilinks: Vec::new(),
            backlinks: Vec::new(),
            extracted_leads: Vec::new(),
            metadata: json!({"tier": "tier_a_public_http", "site": self.site, "command": self.command}),
            published_at: None,
            updated_at: None,
            observed_at: now_rfc3339(),
            ..Default::default()

        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_opencli_tier_allowlist_and_static_rejection() {
        // Tier A public HTTP
        for (site, cmd) in [
            ("hackernews", "top"),
            ("hackernews", "search"),
            ("v2ex", "hot"),
            ("wikipedia", "search"),
            ("arxiv", "search"),
            ("stackoverflow", "search"),
            ("crates", "search"),
            ("npm", "search"),
            ("substack", "search"),
            ("bluesky", "search"),
        ] {
            assert_eq!(classify_opencli_command(site, cmd), OpenCliTier::PublicHttp);
            let spec = validate_opencli_tier_a(site, cmd).unwrap();
            assert!(!spec.browser);
        }

        // Tier B public browser
        assert_eq!(
            classify_opencli_command("weixin", "search"),
            OpenCliTier::PublicBrowser
        );
        assert!(validate_opencli_tier_a("weixin", "search").is_err());
        let normal = ProfileConfig::default();
        assert!(validate_opencli_tier_b("weixin", "search", &normal).unwrap().browser);
        let isolated = ProfileConfig {
            disable_remote_fallback: true,
            ..Default::default()
        };
        assert!(validate_opencli_tier_b("weixin", "search", &isolated).is_err());

        // Tier C static rejection (including weixin download, personal/login adapters)
        for (site, cmd) in [
            ("weixin", "download"),
            ("gmail", "search"),
            ("xiaohongshu", "search"),
            ("zhihu", "search"),
            ("v2ex", "me"),
            ("twitter", "bookmarks"),
            ("browser", "eval"),
        ] {
            assert_eq!(
                classify_opencli_command(site, cmd),
                OpenCliTier::PersonalCookie,
                "{site} {cmd} must be Tier C"
            );
            assert!(validate_opencli_tier_a(site, cmd).is_err());
            assert!(validate_opencli_tier_b(site, cmd, &normal).is_err());
        }
    }

    #[test]
    fn test_select_tier_a_routing_and_parse_items() {
        let (s, c, a) = select_tier_a_opencli_command("wikipedia Rust programming", 4);
        assert_eq!((s, c), ("wikipedia", "search"));
        assert_eq!(a, vec!["Rust programming", "--limit", "4", "--lang", "en"]);

        let (s_zh, c_zh, a_zh) = select_tier_a_opencli_command("维基 量子计算", 3);
        assert_eq!((s_zh, c_zh), ("wikipedia", "search"));
        assert_eq!(a_zh, vec!["量子计算", "--limit", "3", "--lang", "zh"]);

        assert_eq!(select_tier_a_opencli_command("arxiv transformers", 5).0, "arxiv");
        assert_eq!(select_tier_a_opencli_command("stackoverflow async rust", 5).0, "stackoverflow");
        assert_eq!(select_tier_a_opencli_command("crates serde", 5).0, "crates");
        assert_eq!(select_tier_a_opencli_command("npm react", 5).0, "npm");
        assert_eq!(select_tier_a_opencli_command("substack ai engineering", 5).0, "substack");
        assert_eq!(select_tier_a_opencli_command("bluesky rustlang", 5).0, "bluesky");
        assert_eq!(select_tier_a_opencli_command("v2ex hot", 5).0, "v2ex");
        assert_eq!(select_tier_a_opencli_command("hackernews top", 5).1, "top");
        assert_eq!(select_tier_a_opencli_command("hackernews rust", 5).1, "search");

        let bsky_items = parse_opencli_tier_a_items(
            "bluesky",
            "search",
            "bluesky rustlang",
            &json!({"ok": true, "data": [{"handle": "alice.bsky.social", "name": "Alice", "description": "Rust dev"}]}),
            3,
        );
        assert_eq!(bsky_items.len(), 1);
        assert_eq!(bsky_items[0].locator, "https://bsky.app/profile/alice.bsky.social");
        assert_eq!(bsky_items[0].metadata["tier"], "tier_a_public_http");
    }

    #[test]
    fn test_parse_weixin_search_output_and_sogou_block_fail_closed() {
        let ok_stdout = json!({
            "ok": true,
            "data": [{
                "rank": 1,
                "page": 1,
                "title": "Rust Gateway Design",
                "url": "https://mp.weixin.qq.com/s?src=11&timestamp=1776000000&signature=SOGOU_SIG_SECRET&new=1",
                "summary": "Public summary text.",
                "publish_time": "2026-12-01"
            }]
        })
        .to_string();
        let items = parse_weixin_search_output(&ok_stdout, 5).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].source, "opencli:weixin");
        assert_eq!(items[0].metadata["tier"], "tier_b_public_browser");
        assert_eq!(items[0].metadata["has_sensitive_params"], true);
        assert!(!items[0].locator.contains("SOGOU_SIG_SECRET"));
        assert!(!items[0].metadata.to_string().contains("SOGOU_SIG_SECRET"));
        assert_eq!(items[0].published_at.as_deref(), Some("2026-12-01"));

        for blocked in [
            r#"{"ok":false,"error":{"code":"BLOCKED","message":"sogou.com/antispider triggered"}}"#,
            r#"{"ok":true,"data":[{"title":"请输入验证码","url":"https://weixin.sogou.com/antispider/?from=1","summary":""}]}"#,
            "<html><body>您的访问过于频繁，请完成安全验证</body></html>",
        ] {
            let err = parse_weixin_search_output(blocked, 5).unwrap_err();
            assert!(
                err.downcast_ref::<CaptchaRequiredError>().is_some(),
                "expected CaptchaRequiredError for: {blocked}, got: {err}"
            );
        }
    }

    #[tokio::test]
    async fn test_opencli_weixin_hard_blocked_in_isolated_profile() {
        let adapter = OpenCliWeixinAdapter::with_bin("/nonexistent/should-never-run")
            .with_profile(ProfileConfig {
                disable_remote_fallback: true,
                ..Default::default()
            });
        let err = adapter.search("test query", 3).await.unwrap_err();
        assert!(err.to_string().contains("isolated"), "err={err}");
    }
}
