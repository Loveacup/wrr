use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::OnceLock;
use url::Url;

/// Pure tracking query parameters allowed to be stripped when computing canonical URLs / `canonical_key`.
/// Business parameters like `ref`, `source`, `content`, `sessionid`, `id`, `v`, `q`, `page`
/// are strictly preserved in both `locator` and `canonical_key`.
const TRACKING_PARAMS: &[&str] = &[
    "r",
    "fbclid",
    "gclid",
    "mc_cid",
    "mc_eid",
    "triedredirect",
    "igshid",
    "si",
    "spm",
    "_hsenc",
    "_hsmi",
    "mkt_tok",
    "ref_src",
    "ref_url",
    "yclid",
    "msclkid",
    "dclid",
    "twclid",
    "s_cid",
    "vd_source",
    "_ga",
    "_gl",
];

/// Sensitive query parameters that MUST NEVER persist into `canonical_url`, `canonical_key`,
/// `EvidenceItem.locator`, `operations.jsonl`, logs, or `wrr feedback`.
pub const SENSITIVE_PARAMS: &[&str] = &[
    "key",
    "api_key",
    "apikey",
    "api-key",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "secret",
    "secret_key",
    "client_secret",
    "sig",
    "signature",
    "password",
    "passwd",
    "pwd",
    "auth",
    "authorization",
    "auth_token",
    "xsec_token",
    "xsec_source",
    "cookie",
    "x-api-key",
    "x-goog-api-key",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenDepth {
    #[default]
    Standard,
    Deep,
}

impl OpenDepth {
    pub fn from_str_cli(s: &str) -> anyhow::Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "standard" => Ok(Self::Standard),
            "deep" => Ok(Self::Deep),
            other => anyhow::bail!("unknown --depth '{}'; expected standard|deep", other),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Deep => "deep",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenOptions {
    pub line_range: Option<(usize, usize)>,
    pub l0_only: bool,
    pub depth: OpenDepth,
    pub layers: Option<Vec<String>>,
    pub source_status_id: Option<String>,
    pub allow_paid_extract: bool,
    pub allow_paid_monid: bool,
    pub max_monid_usd: f64,
    pub group: Option<String>,
    pub extractor: Option<String>,
    pub caller_allow_paid: Option<bool>,
    #[serde(skip)]
    pub allowed_groups: Option<Vec<String>>,
    #[serde(skip)]
    pub tenant_taint: Vec<String>,
    /// Optional explicit per-request USD cap (`--max-cost-usd` / HTTP `max_cost_usd`).
    #[serde(default, skip_serializing)]
    pub max_cost_usd: Option<f64>,
    /// Caller/opaque identity used only in privacy-safe usage ledger attribution.
    #[serde(default, skip_serializing)]
    pub caller_id: Option<String>,
    /// Shared per-request cost budget (when invoked by `wrr query` auto-open).
    #[serde(skip)]
    pub cost_budget: Option<crate::usage_ledger::CostBudget>,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self {
            line_range: None,
            l0_only: false,
            depth: OpenDepth::Standard,
            layers: None,
            source_status_id: None,
            allow_paid_extract: false,
            allow_paid_monid: false,
            max_monid_usd: 0.05,
            group: None,
            extractor: None,
            caller_allow_paid: None,
            allowed_groups: None,
            tenant_taint: Vec::new(),
            max_cost_usd: None,
            caller_id: None,
            cost_budget: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultClass {
    None,
    MissingConfig,
    ExpiredAuthOrSession,
    UpstreamDegraded,
    OptionalUnconfigured,
    LocalFault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryMode {
    Auto,
    Fast,
    Batch,
    Staged,
}

impl DeliveryMode {
    pub fn from_str_cli(s: &str) -> anyhow::Result<Self> {
        match s.trim().to_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "fast" => Ok(Self::Fast),
            "batch" => Ok(Self::Batch),
            "staged" => Ok(Self::Staged),
            other => anyhow::bail!(
                "unknown --mode '{}'; expected auto|fast|batch|staged",
                other
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Fast => "fast",
            Self::Batch => "batch",
            Self::Staged => "staged",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceTier {
    Primary,
    ScoutLead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadDepth {
    SnippetOnly,
    PartialWindow,
    FullText,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultZone {
    Inbox,
    Projects,
    Areas,
    Wiki,
    Resources,
    SelfZone,
    Streams,
    Archives,
    System,
    Root,
}

impl VaultZone {
    pub fn from_vault_rel_path(rel_path: &str) -> Self {
        let p = rel_path.trim_start_matches('/');
        if p.starts_with("00-Inbox/") {
            Self::Inbox
        } else if p.starts_with("10-Projects/") {
            Self::Projects
        } else if p.starts_with("20-Areas/") {
            Self::Areas
        } else if p.starts_with("30-Wiki/") {
            Self::Wiki
        } else if p.starts_with("40-Resources/") {
            Self::Resources
        } else if p.starts_with("50-Self/") {
            Self::SelfZone
        } else if p.starts_with("60-Streams/") {
            Self::Streams
        } else if p.starts_with("80-Archives/") {
            Self::Archives
        } else if p.starts_with("99-System/") {
            Self::System
        } else {
            Self::Root
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultStatus {
    Active,
    Evergreen,
    Stream,
    Archived,
    Unknown,
}

impl VaultStatus {
    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().trim_matches('"').trim_matches('\'').to_lowercase().as_str() {
            "active" | "in_progress" | "in-progress" | "ongoing" => Self::Active,
            "evergreen" | "stable" | "published" | "canonical" => Self::Evergreen,
            "stream" | "inbox" | "clipping" | "draft" => Self::Stream,
            "archived" | "archive" | "deprecated" | "retired" => Self::Archived,
            _ => Self::Unknown,
        }
    }
}

/// Normalizes a partial or full publication/update timestamp without EVER fabricating missing
/// month or day components. Returns `None` if input is empty, "N/A", "unknown", or invalid.
pub fn normalize_partial_timestamp(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim().trim_matches('"').trim_matches('\'');
    if s.is_empty()
        || s.eq_ignore_ascii_case("n/a")
        || s.eq_ignore_ascii_case("none")
        || s.eq_ignore_ascii_case("null")
        || s.eq_ignore_ascii_case("unknown")
    {
        return None;
    }

    static RE_YEAR: OnceLock<Regex> = OnceLock::new();
    static RE_YM: OnceLock<Regex> = OnceLock::new();
    static RE_YMD: OnceLock<Regex> = OnceLock::new();

    let re_year = RE_YEAR.get_or_init(|| Regex::new(r"^\d{4}$").unwrap());
    let re_ym = RE_YM.get_or_init(|| Regex::new(r"^\d{4}-\d{2}$").unwrap());
    let re_ymd = RE_YMD.get_or_init(|| Regex::new(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})?)?$").unwrap());

    if re_year.is_match(s) || re_ym.is_match(s) || re_ymd.is_match(s) {
        return Some(s.to_string());
    }

    // Attempt RFC3339 or RFC2822 parsing
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
        return Some(dt.to_rfc3339());
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(s) {
        return Some(dt.to_rfc3339());
    }
    None
}

pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}

pub fn url_has_sensitive_params(raw: &str) -> bool {
    let Ok(parsed) = Url::parse(raw.trim()) else {
        return false;
    };
    parsed
        .query_pairs()
        .any(|(k, _)| SENSITIVE_PARAMS.contains(&k.to_ascii_lowercase().as_str()))
}

/// Strips sensitive auth/session query parameters from HTTP(S) URLs before persisting.
/// Preserves non-sensitive URLs byte-for-byte (apart from outer whitespace trimming).
pub fn strip_sensitive_query(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return trimmed.to_string();
    }
    if !url_has_sensitive_params(trimmed) {
        return trimmed.to_string();
    }
    let Ok(mut parsed) = Url::parse(trimmed) else {
        return trimmed.to_string();
    };
    let kept: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| !SENSITIVE_PARAMS.contains(&k.to_ascii_lowercase().as_str()))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if kept.is_empty() {
        parsed.set_query(None);
    } else {
        let mut pairs = parsed.query_pairs_mut();
        pairs.clear();
        for (k, v) in kept {
            pairs.append_pair(&k, &v);
        }
    }
    parsed.to_string()
}

/// Computes a deduplication key for a locator (URL or file path).
/// Preserves ALL business query parameters (`ref`, `source`, `content`, `sessionid`, etc.);
/// strips ONLY `utm_*`, known pure ad/analytics tracking params, and sensitive auth/session params.
pub fn canonicalize_locator(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(mut parsed) = Url::parse(trimmed) {
        let scheme = parsed.scheme().to_ascii_lowercase();
        let _ = parsed.set_scheme(&scheme);
        if let Some(host) = parsed.host_str() {
            let lower_host = host.to_ascii_lowercase();
            let _ = parsed.set_host(Some(&lower_host));
        }

        // Filter pure tracking and sensitive parameters; keep all business params intact!
        let mut kept: Vec<(String, String)> = parsed
            .query_pairs()
            .filter(|(k, _)| {
                let kl = k.to_ascii_lowercase();
                !kl.starts_with("utm_")
                    && !TRACKING_PARAMS.contains(&kl.as_str())
                    && !SENSITIVE_PARAMS.contains(&kl.as_str())
            })
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        kept.sort();

        if kept.is_empty() {
            parsed.set_query(None);
        } else {
            let mut pairs = parsed.query_pairs_mut();
            pairs.clear();
            for (k, v) in kept {
                pairs.append_pair(&k, &v);
            }
        }
        parsed.set_fragment(None);

        let mut s = parsed.to_string();
        if parsed.query().is_none() && parsed.path().len() > 1 && s.ends_with('/') {
            s.pop();
        }
        s
    } else {
        // Local file path or opaque locator
        trimmed.to_string()
    }
}

/// Maps any Obsidian vault locator (absolute path, `obsidian://`, or relative `.md` path)
/// to a single canonical `obsidian:<relative_path>` source family using the configured vault root.
/// Shared by both `obsidian_qmd` and `sag` so dual hits on the same note count as 1 family.
pub fn canonicalize_obsidian_source_family(locator: &str, vault_root: Option<&str>) -> Option<String> {
    let trimmed = locator.trim().replace('\\', "/");
    let configured_root = crate::profile::resolved_obsidian_vault_path();
    let roots: Vec<String> = [vault_root, configured_root.as_deref()]
        .into_iter()
        .flatten()
        .map(|r| r.trim().replace('\\', "/").trim_end_matches('/').to_string())
        .filter(|r| !r.is_empty())
        .collect();

    if let Some(rest) = trimmed.strip_prefix("obsidian://") {
        let rel = rest.trim_start_matches('/');
        if !rel.is_empty() {
            return Some(format!("obsidian:{}", rel));
        }
    }
    for root in &roots {
        if let Some(rest) = strip_path_prefix_portable(&trimmed, root) {
            let rel = rest.trim_start_matches('/');
            if !rel.is_empty() {
                return Some(format!("obsidian:{}", rel));
            }
        }
    }
    let is_windows_abs = trimmed.len() >= 3
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
        && trimmed.as_bytes()[2] == b'/';
    if !trimmed.starts_with('/')
        && !is_windows_abs
        && !trimmed.starts_with("http://")
        && !trimmed.starts_with("https://")
        && trimmed.ends_with(".md")
    {
        let rel = trimmed.trim_start_matches("./");
        if !rel.is_empty() {
            return Some(format!("obsidian:{}", rel));
        }
    }
    None
}

fn strip_path_prefix_portable<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    if let Some(rest) = path.strip_prefix(root) {
        if rest.is_empty() || rest.starts_with('/') {
            return Some(rest);
        }
    }
    // Handle case-insensitive Windows drive letter prefix (e.g. `c:/Users/...` vs `C:/Users/...`)
    if path.len() >= root.len()
        && root.len() >= 2
        && root.as_bytes()[1] == b':'
        && path.as_bytes()[1] == b':'
        && path.as_bytes()[0].eq_ignore_ascii_case(&root.as_bytes()[0])
    {
        let tail = &path[root.len()..];
        if path[1..root.len()] == root[1..] && (tail.is_empty() || tail.starts_with('/')) {
            return Some(tail);
        }
    }
    None
}

/// Extracts an uppercase Linear issue key (`[A-Z]{2,10}-\d+`) from a key, URL, or query.
pub fn extract_linear_issue_key(text: &str) -> Option<String> {
    static RE_LINEAR_KEY: OnceLock<Regex> = OnceLock::new();
    let re = RE_LINEAR_KEY.get_or_init(|| Regex::new(r"\b([A-Z]{2,10}-\d+)\b").unwrap());
    re.captures(text)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

/// Derives a canonical `source_family` string for independent corroboration counting.
/// Scout leads are explicitly prefixed with `scout:` and are NEVER counted as independent
/// primary source families.
pub fn derive_source_family(source: &str, locator: &str, tier: EvidenceTier) -> String {
    if tier == EvidenceTier::ScoutLead {
        return format!("scout:{}", source);
    }
    // Shared Obsidian vault canonicalization across obsidian_qmd AND sag
    let in_configured_vault = crate::profile::resolved_obsidian_vault_path()
        .map(|root| {
            let norm_loc = locator.trim().replace('\\', "/");
            let norm_root = root.trim().replace('\\', "/");
            strip_path_prefix_portable(&norm_loc, norm_root.trim_end_matches('/')).is_some()
        })
        .unwrap_or(false);
    if source == "obsidian_qmd"
        || source == "sag"
        || in_configured_vault
        || locator.starts_with("obsidian://")
    {
        if let Some(obs_fam) = canonicalize_obsidian_source_family(locator, None) {
            return obs_fam;
        }
        if source == "obsidian_qmd" {
            return "obsidian:vault".to_string();
        }
        if source == "sag" {
            return "internal:sag".to_string();
        }
    }
    if source == "hindsight" {
        return "internal:hindsight".to_string();
    }
    if source == "linear" || locator.contains("linear.app/") {
        if let Some(key) = extract_linear_issue_key(locator) {
            return format!("linear:{}", key);
        }
        return format!("linear:{}", locator.trim());
    }
    if source == "packages" {
        let low = locator.trim().to_ascii_lowercase();
        if let Some(name) = low.strip_prefix("crate:") {
            return format!("pkg:crates:{}", name.trim());
        }
        if let Some(name) = low.strip_prefix("pypi:") {
            return format!("pkg:pypi:{}", name.trim());
        }
        if let Some(name) = low.strip_prefix("npm:") {
            return format!("pkg:npm:{}", name.trim());
        }
        if let Ok(u) = Url::parse(locator) {
            if let Some(host) = u.host_str() {
                let h = host.to_ascii_lowercase();
                let segs: Vec<&str> = u.path_segments().map(|c| c.collect()).unwrap_or_default();
                if h.ends_with("crates.io") && segs.len() >= 2 && segs[0] == "crates" {
                    return format!("pkg:crates:{}", segs[1].to_ascii_lowercase());
                }
                if h.ends_with("pypi.org") && segs.len() >= 2 && segs[0] == "project" {
                    return format!("pkg:pypi:{}", segs[1].to_ascii_lowercase());
                }
                if h.ends_with("npmjs.com") && segs.len() >= 2 && segs[0] == "package" {
                    let pkg = segs[1..].join("/");
                    return format!("pkg:npm:{}", pkg.to_ascii_lowercase());
                }
            }
        }
    }
    if let Ok(u) = Url::parse(locator) {
        if let Some(host) = u.host_str() {
            let h = host.to_ascii_lowercase();
            let h = h.strip_prefix("www.").unwrap_or(&h);
            if h == "github.com" {
                let segs: Vec<&str> = u.path_segments().map(|c| c.collect()).unwrap_or_default();
                if segs.len() >= 2 && !segs[0].is_empty() && !segs[1].is_empty() {
                    return format!("github.com/{}/{}", segs[0].to_lowercase(), segs[1].to_lowercase());
                }
            }
            return h.to_string();
        }
    }
    format!("source:{}", source)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub id: String,
    pub citation_index: Option<usize>,
    pub source: String,
    pub source_family: String,
    /// Full original locator (URL or file path) with all business query parameters preserved.
    pub locator: String,
    /// Convenience URL mirror populated when `locator` is an HTTP(S) URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Deduplication key with ONLY pure tracking parameters stripped.
    pub canonical_key: String,
    pub title: String,
    pub snippet: String,
    pub excerpt: Option<String>,
    pub tier: EvidenceTier,
    pub read_depth: ReadDepth,
    /// Three-state separated timestamps: published / updated may be None or partial year/month;
    /// observed_at is always populated with the exact observation timestamp.
    pub published_at: Option<String>,
    pub updated_at: Option<String>,
    pub observed_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_zone: Option<VaultZone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_status: Option<VaultStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wikilinks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backlinks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extracted_leads: Vec<String>,
    pub relevance_score: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_claims: Vec<String>,
    pub injection_flagged: bool,
    /// Monotonic Sticky Taint labels (strictly unioned; never removed across dedup/cache/remote).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restrictions: Vec<String>,
    #[serde(default)]
    pub metadata: serde_json::Value,
}

/// Monotonic Sticky Taint union: trims, drops empty entries, sorts, deduplicates,
/// and never removes any label already present in `target`.
pub fn merge_restrictions(target: &mut Vec<String>, incoming: impl IntoIterator<Item = String>) {
    let mut set: std::collections::BTreeSet<String> = target
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    for raw in incoming {
        let t = raw.trim();
        if !t.is_empty() {
            set.insert(t.to_string());
        }
    }
    *target = set.into_iter().collect();
}

/// Monotonically unions Sticky Taint labels into `OpenResponse.metadata["restrictions"]`.
pub fn apply_open_restrictions(resp: &mut OpenResponse, labels: impl IntoIterator<Item = String>) {
    let mut current: Vec<String> = resp
        .metadata
        .get("restrictions")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let before_len = current.len();
    merge_restrictions(&mut current, labels);
    if current.is_empty() && before_len == 0 {
        return;
    }
    if !resp.metadata.is_object() {
        resp.metadata = serde_json::json!({});
    }
    if let Some(obj) = resp.metadata.as_object_mut() {
        obj.insert("restrictions".to_string(), serde_json::json!(current));
    }
}

/// Tainted entries MUST NEVER enter or hit an untagged shared cache.
pub fn cache_eligible_for_shared(restrictions: &[String]) -> bool {
    restrictions.is_empty()
}

impl EvidenceItem {
    pub fn new(
        source: impl Into<String>,
        locator: impl Into<String>,
        title: impl Into<String>,
        snippet: impl Into<String>,
        tier: EvidenceTier,
        read_depth: ReadDepth,
    ) -> Self {
        let source_s = source.into();
        let locator_s = strip_sensitive_query(&locator.into());
        let url = if locator_s.starts_with("http://") || locator_s.starts_with("https://") {
            Some(locator_s.clone())
        } else {
            None
        };
        let canonical_key = canonicalize_locator(&locator_s);
        let source_family = derive_source_family(&source_s, &locator_s, tier);
        let id = format!("ev_{:016x}", fnv1a_64(format!("{}|{}", source_s, canonical_key).as_bytes()));
        Self {
            id,
            citation_index: None,
            source: source_s,
            source_family,
            locator: locator_s,
            url,
            canonical_key,
            title: title.into(),
            snippet: snippet.into(),
            excerpt: None,
            tier,
            read_depth,
            published_at: None,
            updated_at: None,
            observed_at: now_rfc3339(),
            vault_zone: None,
            vault_status: None,
            wikilinks: Vec::new(),
            backlinks: Vec::new(),
            extracted_leads: Vec::new(),
            relevance_score: 0.5,
            verified_claims: Vec::new(),
            injection_flagged: false,
            restrictions: Vec::new(),
            metadata: serde_json::json!({}),
        }
    }

    pub fn best_text(&self) -> &str {
        self.excerpt
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.snippet)
    }
}

pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceGap {
    pub id: String,
    pub description: String,
    pub severity: String,
    pub suggested_queries: Vec<String>,
    pub resolved: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostCheckpoint {
    ScopeFork {
        question: String,
        options: Vec<String>,
        rationale: String,
    },
    PremiseContradicted {
        premise: String,
        counter_evidence_ids: Vec<String>,
        explanation: String,
    },
    HeavyActionGate {
        action: String,
        estimated_scope: String,
        rationale: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JudgmentSummary {
    pub backend_used: String,
    pub planner_used: String,
    pub screening: String,
    pub answerable: Option<f64>,
    pub sufficient: bool,
    pub sufficiency: Option<f64>,
    pub dropped_injection_ids: Vec<String>,
    pub independent_primary_families: usize,
    pub scout_lead_count: usize,
    pub early_stop_reason: Option<String>,
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CitationEntry {
    pub index: usize,
    pub id: String,
    pub locator: String,
    pub title: String,
    pub source: String,
    pub source_family: String,
    pub tier: EvidenceTier,
    pub read_depth: ReadDepth,
    pub published_at: Option<String>,
    pub updated_at: Option<String>,
    pub observed_at: String,
    pub verbatim_quote: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HopTrace {
    pub hop: usize,
    pub judge_backend: String,
    pub planner_backend: String,
    pub selected_sources: Vec<String>,
    pub dialect_queries: BTreeMap<String, Vec<String>>,
    pub raw_candidates: usize,
    pub scout_leads_extracted: usize,
    pub primary_fetches: usize,
    pub new_primary_families: usize,
    pub total_primary_families: usize,
    pub open_gaps_remaining: usize,
    pub decision: String,
    pub reason: String,
    pub latency_ms: u64,
    #[serde(default)]
    pub plan_ms: u64,
    #[serde(default)]
    pub fetch_ms: u64,
    #[serde(default)]
    pub judge_ms: u64,
    #[serde(default)]
    pub cost_usd: f64,
    #[serde(default)]
    pub attempts: u64,
    #[serde(default)]
    pub breaker_state: String,
    #[serde(default = "default_unknown_model")]
    pub actual_model: String,
    #[serde(default = "default_result_class")]
    pub result_class: String,
}

fn default_unknown_model() -> String { "unknown".to_string() }
fn default_result_class() -> String { "empty".to_string() }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryResponse {
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub source_metadata: std::collections::BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub source_errors: std::collections::BTreeMap<String, String>,
    pub session_id: String,
    #[serde(default = "default_query_status_str")]
    pub status: String,
    pub question: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub steering: Option<String>,
    pub judge_mode: String,
    #[serde(default = "default_delivery_mode_str")]
    pub delivery_mode: String,
    #[serde(default)]
    pub sources_used: Vec<String>,
    pub hops_executed: usize,
    pub max_hops: usize,
    pub summary: String,
    pub judgment: JudgmentSummary,
    pub citations: Vec<CitationEntry>,
    pub evidence: Vec<EvidenceItem>,
    pub open_gaps: Vec<EvidenceGap>,
    pub counter_evidence_checked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<HostCheckpoint>,
    pub hop_trace: Vec<HopTrace>,
    pub ledger_path: String,
    /// M2 per-process cost cap signal (always safe structured JSON fields).
    #[serde(default)]
    pub cost_capped: bool,
    #[serde(default)]
    pub cost_cap_usd: f64,
    #[serde(default)]
    pub estimated_cost_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capped_estimated_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_cap_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_cap_hint: Option<String>,
}

impl Default for QueryResponse {
    fn default() -> Self {
        Self {
            source_metadata: Default::default(),
            source_errors: Default::default(),
            session_id: String::new(),
            status: "ok".to_string(),
            question: String::new(),
            context: None,
            steering: None,
            judge_mode: "auto".to_string(),
            delivery_mode: "auto".to_string(),
            sources_used: Vec::new(),
            hops_executed: 0,
            max_hops: 0,
            summary: String::new(),
            judgment: JudgmentSummary {
                backend_used: String::new(),
                planner_used: String::new(),
                screening: String::new(),
                answerable: None,
                sufficient: false,
                sufficiency: None,
                dropped_injection_ids: Vec::new(),
                independent_primary_families: 0,
                scout_lead_count: 0,
                early_stop_reason: None,
                rationale: String::new(),
            },
            citations: Vec::new(),
            evidence: Vec::new(),
            open_gaps: Vec::new(),
            counter_evidence_checked: false,
            checkpoint: None,
            hop_trace: Vec::new(),
            ledger_path: String::new(),
            cost_capped: false,
            cost_cap_usd: 0.0,
            estimated_cost_usd: 0.0,
            capped_estimated_cost_usd: None,
            cost_cap_reason: None,
            cost_cap_hint: None,
        }
    }
}

impl QueryResponse {
    pub fn collect_sources_used(hop_trace: &[HopTrace]) -> Vec<String> {
        let mut out = Vec::new();
        for hop in hop_trace {
            for src in &hop.selected_sources {
                if !out.contains(src) {
                    out.push(src.clone());
                }
            }
        }
        out
    }

    pub fn status_for_checkpoint(checkpoint: &Option<HostCheckpoint>) -> String {
        Self::status_for_outcome(checkpoint, 0, false)
    }

    /// Outcome-aware status while preserving legacy checkpoint/ok behavior.
    /// `degraded` covers upstream errors, timeouts and breaker skips; `ok_with_gaps`
    /// flags unresolved gaps without hiding them behind a plain `ok`.
    pub fn status_for_outcome(
        checkpoint: &Option<HostCheckpoint>,
        unresolved_gaps: usize,
        degraded: bool,
    ) -> String {
        if checkpoint.is_some() {
            "checkpoint".to_string()
        } else if degraded {
            "degraded".to_string()
        } else if unresolved_gaps > 0 {
            "ok_with_gaps".to_string()
        } else {
            "ok".to_string()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenResponse {
    pub locator: String,
    pub canonical_key: String,
    pub source: String,
    pub title: String,
    pub tier: EvidenceTier,
    pub read_depth: ReadDepth,
    pub line_range: Option<(usize, usize)>,
    pub total_lines: usize,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_zone: Option<VaultZone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_status: Option<VaultStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wikilinks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backlinks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extracted_leads: Vec<String>,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub metadata: serde_json::Value,
    pub published_at: Option<String>,
    pub updated_at: Option<String>,
    pub observed_at: String,
    #[serde(default)]
    pub cost_capped: bool,
    #[serde(default)]
    pub cost_cap_usd: f64,
    #[serde(default)]
    pub estimated_cost_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capped_estimated_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_cap_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_cap_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_gaps: Vec<EvidenceGap>,
}

impl Default for OpenResponse {
    fn default() -> Self {
        Self {
            locator: String::new(),
            canonical_key: String::new(),
            source: String::new(),
            title: String::new(),
            tier: EvidenceTier::Primary,
            read_depth: ReadDepth::SnippetOnly,
            line_range: None,
            total_lines: 0,
            content: String::new(),
            vault_zone: None,
            vault_status: None,
            wikilinks: Vec::new(),
            backlinks: Vec::new(),
            extracted_leads: Vec::new(),
            metadata: serde_json::Value::Null,
            published_at: None,
            updated_at: None,
            observed_at: String::new(),
            cost_capped: false,
            cost_cap_usd: 0.0,
            estimated_cost_usd: 0.0,
            capped_estimated_cost_usd: None,
            cost_cap_reason: None,
            cost_cap_hint: None,
            open_gaps: Vec::new(),
        }
    }
}

fn cost_cap_hint_text(cap_usd: f64) -> String {
    format!(
        "cost_capped: estimated paid cost reached the ${:.2} per-request cap; skipped further paid calls. Consider --deep or --max-cost-usd (up to $1.00) for deeper paid coverage.",
        cap_usd
    )
}

impl QueryResponse {
    pub fn apply_cost_budget(&mut self, budget: &crate::usage_ledger::CostBudget) {
        self.cost_capped = budget.is_cost_capped();
        self.cost_cap_usd = budget.cap_usd();
        self.estimated_cost_usd = budget.estimated_cost_usd();
        self.capped_estimated_cost_usd = budget.blocked_estimated_cost_usd();
        self.cost_cap_reason = budget.blocked_reason();
        if self.cost_capped {
            let hint = cost_cap_hint_text(self.cost_cap_usd);
            self.cost_cap_hint = Some(hint.clone());
            if !self.open_gaps.iter().any(|g| g.id == "cost_cap") {
                self.open_gaps.push(EvidenceGap {
                    id: "cost_cap".to_string(),
                    description: hint,
                    severity: "info".to_string(),
                    suggested_queries: vec![
                        "rerun with --deep or a higher --max-cost-usd (up to $1.00)".to_string(),
                    ],
                    resolved: false,
                });
            }
            if !self.summary.contains("cost_capped") {
                if !self.summary.trim().is_empty() {
                    self.summary.push(' ');
                }
                self.summary.push_str(&format!("[cost_capped at ${:.2}]", self.cost_cap_usd));
            }
        }
    }
}

impl OpenResponse {
    pub fn apply_cost_budget(&mut self, budget: &crate::usage_ledger::CostBudget) {
        self.cost_capped = budget.is_cost_capped();
        self.cost_cap_usd = budget.cap_usd();
        self.estimated_cost_usd = budget.estimated_cost_usd();
        self.capped_estimated_cost_usd = budget.blocked_estimated_cost_usd();
        self.cost_cap_reason = budget.blocked_reason();
        if self.cost_capped {
            let hint = cost_cap_hint_text(self.cost_cap_usd);
            self.cost_cap_hint = Some(hint.clone());
            if self.metadata.is_null() || !self.metadata.is_object() {
                self.metadata = serde_json::json!({});
            }
            if let Some(obj) = self.metadata.as_object_mut() {
                obj.insert("cost_capped".to_string(), serde_json::json!(true));
                obj.insert("cost_cap_usd".to_string(), serde_json::json!(self.cost_cap_usd));
                obj.insert("estimated_cost_usd".to_string(), serde_json::json!(self.estimated_cost_usd));
                obj.insert("cost_cap_hint".to_string(), serde_json::json!(hint));
            }
            if !self.open_gaps.iter().any(|g| g.id == "cost_cap") {
                self.open_gaps.push(EvidenceGap {
                    id: "cost_cap".to_string(),
                    description: hint,
                    severity: "info".to_string(),
                    suggested_queries: vec![
                        "rerun with --deep or a higher --max-cost-usd (up to $1.00)".to_string(),
                    ],
                    resolved: false,
                });
            }
        }
    }
}

fn default_delivery_mode_str() -> String {
    "auto".to_string()
}

fn default_query_status_str() -> String {
    "ok".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Ok,
    Degraded,
    MissingConfig,
    LocalOrAuthFault,
    UpstreamError,
    OptionalUnconfigured,
    /// Hard-blocked by profile `disabled_sources`; never probed or called.
    Disabled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelHealth {
    pub id: String,
    pub category: String,
    pub status: HealthStatus,
    pub latency_ms: Option<u64>,
    pub endpoint: Option<String>,
    pub models: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    #[serde(default)]
    pub remote_hub: serde_json::Value,
    #[serde(default)]
    pub source_routes: std::collections::BTreeMap<String, serde_json::Value>,
    pub generated_at: String,
    pub live_probed: bool,
    pub cache_path: String,
    pub channels: Vec<ChannelHealth>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evidence_item_url_field_for_http_and_non_http() {
        let web = EvidenceItem::new(
            "exa",
            "https://example.com/docs?ref=1",
            "Docs",
            "Snippet",
            EvidenceTier::Primary,
            ReadDepth::SnippetOnly,
        );
        assert_eq!(web.locator, "https://example.com/docs?ref=1");
        assert_eq!(web.url.as_deref(), Some("https://example.com/docs?ref=1"));
        let web_json = serde_json::to_value(&web).unwrap();
        assert_eq!(web_json["url"], "https://example.com/docs?ref=1");

        let http_item = EvidenceItem::new(
            "exa",
            "http://example.org/plain",
            "Plain",
            "Snippet",
            EvidenceTier::Primary,
            ReadDepth::SnippetOnly,
        );
        assert_eq!(http_item.url.as_deref(), Some("http://example.org/plain"));

        let local = EvidenceItem::new(
            "obsidian_qmd",
            "obsidian://30-Wiki/Note.md",
            "Note",
            "Snippet",
            EvidenceTier::Primary,
            ReadDepth::SnippetOnly,
        );
        assert_eq!(local.locator, "obsidian://30-Wiki/Note.md");
        assert_eq!(local.url, None);
        let local_json = serde_json::to_value(&local).unwrap();
        assert!(local_json.get("url").is_none());
    }

    #[test]
    fn test_query_response_status_and_sources_used_helpers() {
        let trace = vec![
            HopTrace {
                hop: 1,
                judge_backend: "heuristic".into(),
                planner_backend: "heuristic".into(),
                selected_sources: vec!["tikhub-reddit".into(), "composio:reddit".into()],
                dialect_queries: BTreeMap::new(),
                raw_candidates: 2,
                scout_leads_extracted: 0,
                primary_fetches: 2,
                new_primary_families: 2,
                total_primary_families: 2,
                open_gaps_remaining: 0,
                decision: "continue".into(),
                reason: "ok".into(),
                latency_ms: 10,
                plan_ms: 0,
                fetch_ms: 10,
                judge_ms: 0,
                cost_usd: 0.0,
                attempts: 1,
                breaker_state: "closed".into(),
                actual_model: "unknown".into(),
                result_class: "observed".into(),
            },
            HopTrace {
                hop: 2,
                judge_backend: "heuristic".into(),
                planner_backend: "heuristic".into(),
                selected_sources: vec!["composio:reddit".into(), "github".into()],
                dialect_queries: BTreeMap::new(),
                raw_candidates: 1,
                scout_leads_extracted: 0,
                primary_fetches: 1,
                new_primary_families: 1,
                total_primary_families: 3,
                open_gaps_remaining: 0,
                decision: "stop".into(),
                reason: "sufficient".into(),
                latency_ms: 12,
                plan_ms: 0,
                fetch_ms: 12,
                judge_ms: 0,
                cost_usd: 0.0,
                attempts: 1,
                breaker_state: "closed".into(),
                actual_model: "unknown".into(),
                result_class: "observed".into(),
            },
        ];

        assert_eq!(
            QueryResponse::collect_sources_used(&trace),
            vec!["tikhub-reddit", "composio:reddit", "github"]
        );
        assert_eq!(QueryResponse::status_for_checkpoint(&None), "ok");
        assert_eq!(QueryResponse::status_for_outcome(&None, 2, false), "ok_with_gaps");
        assert_eq!(QueryResponse::status_for_outcome(&None, 2, true), "degraded");
        assert_eq!(QueryResponse::status_for_checkpoint(&Some(HostCheckpoint::HeavyActionGate {
                action: "deep".into(),
                estimated_scope: "10".into(),
                rationale: "gate".into(),
            })),
            "checkpoint"
        );
    }
}
