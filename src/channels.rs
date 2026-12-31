//! Declarative Magpie-isomorphic `Providers x Groups` control plane (`channels.json`)
//! with atomic `RwLock<ChannelsState>` hot-reload, sub-second SHA-256 change detection,
//! fail-safe retention on malformed configs, and zero-plaintext-secret enforcement.

use crate::profile::{is_source_disabled_in, normalize_source_ids};
use crate::types::{now_rfc3339, url_has_sensitive_params};
use anyhow::{anyhow, ensure, Context, Result};
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};
use url::Url;

pub const MAX_CHANNELS_FILE_BYTES: usize = 512 * 1024;
const SUBSECOND_REHASH_WINDOW: Duration = Duration::from_secs(2);

const FORBIDDEN_SECRET_KEYS: &[&str] = &[
    "api_key",
    "apikey",
    "api-key",
    "token",
    "access_token",
    "refresh_token",
    "secret",
    "secret_key",
    "client_secret",
    "password",
    "passwd",
    "authorization",
    "bearer",
    "private_key",
    "credential",
    "credentials",
];

const FORBIDDEN_SECRET_PREFIXES: &[&str] = &[
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "AIza",
    "xai-",
    "lin_api_",
    "ops_",
    "monid_",
    "Bearer ",
    "bearer ",
];

pub fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest(&SHA256, bytes);
    let mut out = String::with_capacity(d.as_ref().len() * 2);
    for b in d.as_ref() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupRouting {
    Order,
    Parallel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingMode {
    Free,
    Paid,
    SelfHosted,
}

/// Built-in billing defaults used when no channels snapshot is attached (remote attribution and
/// default configuration share the exact same rule table).
pub fn builtin_provider_billing(raw_id: &str) -> BillingMode {
    let norm = raw_id.trim().to_ascii_lowercase();
    if matches!(norm.as_str(), "exa" | "composio:firecrawl") || norm.starts_with("tikhub-") {
        BillingMode::Paid
    } else if matches!(norm.as_str(), "obsidian_qmd" | "hindsight") {
        BillingMode::SelfHosted
    } else {
        BillingMode::Free
    }
}

impl Default for BillingMode {
    fn default() -> Self {
        Self::Free
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    pub id: String,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default = "default_provider_kind")]
    pub kind: String,
    #[serde(default)]
    pub billing: BillingMode,
    #[serde(default)]
    pub quota_group: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub disabled_reason: Option<String>,
    #[serde(default)]
    pub restrictions: Vec<String>,
}

fn default_provider_kind() -> String {
    "search".to_string()
}

impl ProviderConfig {
    pub fn effective_quota_group(&self) -> String {
        self.quota_group
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| self.id.to_ascii_lowercase())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupMemberConfig {
    pub provider_id: String,
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub disabled_reason: Option<String>,
}

fn default_priority() -> i32 {
    100
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub routing: GroupRouting,
    #[serde(default)]
    pub members: Vec<GroupMemberConfig>,
}

impl GroupConfig {
    pub fn sorted_members(&self) -> Vec<&GroupMemberConfig> {
        let mut out: Vec<&GroupMemberConfig> = self.members.iter().collect();
        out.sort_by_key(|m| (m.priority, m.provider_id.as_str()));
        out
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelsConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connectors: Vec<crate::connectors::Connector>,
    #[serde(default = "default_true")]
    pub default_paid_locked: bool,
    #[serde(default)]
    pub replace_defaults: bool,
    #[serde(default)]
    pub providers: Vec<ProviderConfig>,
    #[serde(default)]
    pub groups: Vec<GroupConfig>,
    /// Optional M2 per-process cost cap overrides. Missing block => code defaults.
    #[serde(
        default,
        alias = "cost_limits",
        alias = "cost_caps",
        skip_serializing_if = "Option::is_none"
    )]
    pub cost_cap: Option<crate::usage_ledger::CostCapConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProviderOverlay {
    id: String,
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    billing: Option<BillingMode>,
    #[serde(default)]
    quota_group: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    disabled: Option<bool>,
    #[serde(default)]
    disabled_reason: Option<String>,
    #[serde(default)]
    restrictions: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChannelsFile {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    connectors: Vec<crate::connectors::Connector>,
    #[serde(default)]
    default_paid_locked: Option<bool>,
    #[serde(default)]
    replace_defaults: bool,
    #[serde(default)]
    providers: Vec<RawProviderOverlay>,
    #[serde(default)]
    groups: Vec<GroupConfig>,
    #[serde(default, alias = "cost_limits", alias = "cost_caps")]
    cost_cap: Option<crate::usage_ledger::CostCapConfig>,
}

fn default_schema_version() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

/// Resolves whether CLI query calls may invoke paid providers under `channels.default_paid_locked`.
/// Precedence: explicit CLI flag > `ProfileConfig.allow_paid_providers` > `!default_paid_locked`.
pub fn resolve_cli_allow_paid_providers(
    cli_allow_paid: bool,
    profile_allow_paid: Option<bool>,
    default_paid_locked: bool,
) -> bool {
    if cli_allow_paid {
        true
    } else if let Some(v) = profile_allow_paid {
        v
    } else {
        !default_paid_locked
    }
}

/// Isolation-aware paid permission intersection. Outside isolation this preserves the legacy
/// precedence exactly. Inside an isolated profile an explicit CLI/HTTP allow can never override
/// `profile.allow_paid_providers: false`; every permission layer must allow paid execution.
pub fn resolve_isolated_allow_paid(
    cli_allow_paid: bool,
    profile_allow_paid: Option<bool>,
    default_paid_locked: bool,
    isolated: bool,
) -> bool {
    if !isolated {
        // Outside isolation this helper is used on already-resolved request permissions;
        // explicit caller denial stays denied. Legacy CLI precedence lives in
        // `resolve_cli_allow_paid_providers` / `resolve_effective_cli_allow_paid`.
        return cli_allow_paid;
    }
    match profile_allow_paid {
        Some(false) => false,
        Some(true) => cli_allow_paid,
        None => cli_allow_paid && !default_paid_locked,
    }
}

/// CLI boundary helper: preserves legacy precedence outside isolation and applies strict
/// permission intersection inside isolated profiles.
pub fn resolve_effective_cli_allow_paid(
    cli_allow_paid: bool,
    profile_allow_paid: Option<bool>,
    default_paid_locked: bool,
    isolated: bool,
) -> bool {
    if isolated {
        resolve_isolated_allow_paid(cli_allow_paid, profile_allow_paid, default_paid_locked, true)
    } else {
        resolve_cli_allow_paid_providers(cli_allow_paid, profile_allow_paid, default_paid_locked)
    }
}

/// Resolves whether open calls may invoke paid extractors under `channels.default_paid_locked`.
/// When the default paid lock is enabled, only an explicit `--allow-paid-extract` / request flag
/// can unlock paid extraction: a non-isolated profile opt-in cannot widen extraction.
pub fn resolve_cli_allow_paid_extract(
    cli_allow_paid_extract: bool,
    profile_allow_paid: Option<bool>,
    default_paid_locked: bool,
) -> bool {
    if default_paid_locked {
        // Under the locked default, a non-isolated profile allow_paid_providers=true
        // cannot widen paid extraction; only the explicit --allow-paid-extract flag can.
        cli_allow_paid_extract
    } else {
        resolve_cli_allow_paid_providers(
            cli_allow_paid_extract,
            profile_allow_paid,
            default_paid_locked,
        )
    }
}

/// Isolation-aware paid-extract permission. Preserves the isolated-profile invariant
/// (`profile.allow_paid_providers: false` always denies; `None` requires the global lock open)
/// while enforcing that a locked default requires the explicit extract flag.
pub fn resolve_effective_allow_paid_extract(
    cli_allow_paid_extract: bool,
    profile_allow_paid: Option<bool>,
    default_paid_locked: bool,
    isolated: bool,
) -> bool {
    if isolated {
        match profile_allow_paid {
            Some(false) => false,
            Some(true) => cli_allow_paid_extract,
            None => cli_allow_paid_extract && !default_paid_locked,
        }
    } else {
        resolve_cli_allow_paid_extract(
            cli_allow_paid_extract,
            profile_allow_paid,
            default_paid_locked,
        )
    }
}

pub fn normalize_group_id(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed == "*" {
        return "*".to_string();
    }
    let stripped = trimmed.strip_prefix("group/").unwrap_or(&trimmed);
    format!("group/{}", stripped)
}

pub fn is_group_spec(raw: &str) -> bool {
    raw.trim().to_ascii_lowercase().starts_with("group/")
}

fn p(
    id: &str,
    kind: &str,
    billing: BillingMode,
    quota_group: &str,
    disabled: bool,
    disabled_reason: Option<&str>,
) -> ProviderConfig {
    ProviderConfig {
        id: id.to_string(),
        preset: None,
        kind: kind.to_string(),
        billing,
        quota_group: Some(quota_group.to_string()),
        url: None,
        disabled,
        disabled_reason: disabled_reason.map(String::from),
        restrictions: Vec::new(),
    }
}

fn m(id: &str, priority: i32) -> GroupMemberConfig {
    GroupMemberConfig {
        provider_id: id.to_string(),
        priority,
        disabled: false,
        disabled_reason: None,
    }
}

fn m_disabled(id: &str, priority: i32, reason: &str) -> GroupMemberConfig {
    GroupMemberConfig {
        provider_id: id.to_string(),
        priority,
        disabled: true,
        disabled_reason: Some(reason.to_string()),
    }
}

/// Complete built-in default registry synthesized in memory when no `channels.json` exists.
pub fn builtin_default_channels() -> ChannelsConfig {
    let providers = vec![
        p("composio:twitter", "social", BillingMode::Free, "composio", false, None),
        p("tikhub-twitter", "social", BillingMode::Paid, "tikhub", false, None),
        p("monid:x", "social", BillingMode::Free, "monid_sft", false, None),
        p("bridge:bilibili_search", "fetch_bridge", BillingMode::Free, "bilibili_anon", false, None),
        p("tikhub-zhihu", "social", BillingMode::Paid, "tikhub", false, None),
        p("opencli", "social", BillingMode::Free, "opencli", false, None),
        p("opencli:weixin", "social_browser", BillingMode::Free, "opencli_browser", false, None),
        p(
            "tikhub-xiaohongshu",
            "social",
            BillingMode::Paid,
            "tikhub",
            true,
            Some("0%_success_41_calls_quarantined"),
        ),
        p("exa", "search", BillingMode::Paid, "exa", false, None),
        p("brave", "search", BillingMode::Free, "brave", false, None),
        p("composio:yousearch", "search", BillingMode::Free, "composio", false, None),
        p("bridge:wiki_zh", "fetch_bridge", BillingMode::Free, "wikimedia", false, None),
        p("bridge:wiki_en", "fetch_bridge", BillingMode::Free, "wikimedia", false, None),
        p("tavily", "search", BillingMode::Free, "tavily", false, None),
        p("bocha", "search", BillingMode::Free, "bocha", false, None),
        p("linkup", "search", BillingMode::Free, "linkup", false, None),
        p("serper", "search", BillingMode::Free, "serper", false, None),
        p("valyu", "search", BillingMode::Free, "valyu", false, None),
        p("monid:tinyfish_search", "search", BillingMode::Free, "monid_tinyfish", false, None),
        p("monid:reddit", "social", BillingMode::Free, "monid_sft", false, None),
        p("monid:youtube", "social", BillingMode::Free, "monid_sft", false, None),
        p("composio:reddit", "social", BillingMode::Free, "composio", false, None),
        p("composio:youtube", "social", BillingMode::Free, "composio", false, None),
        p("tikhub-reddit", "social", BillingMode::Paid, "tikhub", false, None),
        p("tikhub-bilibili", "social", BillingMode::Paid, "tikhub", false, None),
        p("tikhub-youtube", "social", BillingMode::Paid, "tikhub", false, None),
        p("bridge:youtube_search", "fetch_bridge", BillingMode::Free, "youtube_anon", false, None),
        p("opencli:pubmed", "academic", BillingMode::Free, "opencli", false, None),
        p("opencli:semanticscholar", "academic", BillingMode::Free, "opencli", false, None),
        p("opencli:openreview", "academic", BillingMode::Free, "opencli", false, None),
        p("opencli:hf", "academic", BillingMode::Free, "opencli", false, None),
        p("opencli:eastmoney", "social", BillingMode::Free, "opencli", false, None),
        p("opencli:sinafinance", "social", BillingMode::Free, "opencli", false, None),
        p("opencli:36kr", "social", BillingMode::Free, "opencli", false, None),
        p("opencli:juejin", "social", BillingMode::Free, "opencli", false, None),
        p("opencli:osv", "code", BillingMode::Free, "opencli", false, None),
        p("opencli:nvd", "code", BillingMode::Free, "opencli", false, None),
        p("opencli:mdn", "code", BillingMode::Free, "opencli", false, None),
        p("opencli:rfc", "code", BillingMode::Free, "opencli", false, None),
        p("opencli:github-trending", "code", BillingMode::Free, "opencli", false, None),
        p("opencli:endoflife", "code", BillingMode::Free, "opencli", false, None),
        p("opencli:openfda", "academic", BillingMode::Free, "opencli", false, None),
        p("opencli:archive", "academic", BillingMode::Free, "opencli", false, None),
        p("github", "code", BillingMode::Free, "github", false, None),
        p("deepwiki", "code", BillingMode::Free, "deepwiki", false, None),
        p("grep_app", "code", BillingMode::Free, "grep_app", false, None),
        p("deps_dev", "code", BillingMode::Free, "deps_dev", false, None),
        p("osv", "code", BillingMode::Free, "osv", false, None),
        p("bridge:hn_algolia", "fetch_bridge", BillingMode::Free, "hn_algolia", false, None),
        p("packages", "code", BillingMode::Free, "packages", false, None),
        p("openalex", "academic", BillingMode::Free, "openalex", false, None),
        p("arxiv", "academic", BillingMode::Free, "arxiv", false, None),
        p("x_public", "open_extractor", BillingMode::Free, "x_public", false, None),
        p("bilibili_public", "open_extractor", BillingMode::Free, "bilibili_public", false, None),
        p("raw_md", "open_extractor", BillingMode::Free, "local_extract", false, None),
        p("webxtract", "open_extractor", BillingMode::Free, "local_extract", false, None),
        p("defuddle", "open_extractor", BillingMode::Free, "local_extract", false, None),
        p("html_parser", "open_extractor", BillingMode::Free, "local_extract", false, None),
        p("monid:tinyfish_fetch", "open_extractor", BillingMode::Free, "monid_tinyfish", false, None),
        p("tikhub-wechat", "open_extractor", BillingMode::Paid, "tikhub", false, None),
        p("tikhub-douyin", "open_extractor", BillingMode::Paid, "tikhub", false, None),
        p("composio:firecrawl", "open_extractor", BillingMode::Paid, "composio", false, None),
        p("obsidian_qmd", "vault", BillingMode::SelfHosted, "obsidian_qmd", false, None),
        p("linear", "vault", BillingMode::Free, "linear", false, None),
        p("hindsight", "vault", BillingMode::SelfHosted, "hindsight", false, None),
    ];

    let groups = vec![
        GroupConfig {
            id: "group/x".to_string(),
            name: "X / Twitter".to_string(),
            routing: GroupRouting::Order,
            members: vec![
                m("composio:twitter", 10),
                m("monid:x", 20),
                m("tikhub-twitter", 30),
            ],
        },
        GroupConfig {
            id: "group/reddit".to_string(),
            name: "Reddit".to_string(),
            routing: GroupRouting::Order,
            members: vec![
                m("monid:reddit", 10),
                m("composio:reddit", 20),
                m("tikhub-reddit", 30),
            ],
        },
        GroupConfig {
            id: "group/cn-social".to_string(),
            name: "Chinese Social".to_string(),
            routing: GroupRouting::Order,
            members: vec![
                m("bridge:bilibili_search", 10),
                m("opencli:eastmoney", 20),
                m("opencli:sinafinance", 30),
                m("opencli:36kr", 40),
                m("opencli:juejin", 50),
                m("tikhub-zhihu", 60),
                m_disabled("tikhub-xiaohongshu", 70, "0%_success_41_calls_quarantined"),
            ],
        },
        GroupConfig {
            id: "group/web".to_string(),
            name: "Web Search".to_string(),
            routing: GroupRouting::Order,
            members: vec![
                m("brave", 10),
                m("linkup", 20),
                m("monid:tinyfish_search", 30),
                m("valyu", 40),
                m("composio:yousearch", 50),
                m("bridge:wiki_zh", 60),
                m("bridge:wiki_en", 70),
                m("tavily", 80),
                m("bocha", 90),
                m("serper", 100),
                m("exa", 110),
            ],
        },
        GroupConfig {
            id: "group/tech-code".to_string(),
            name: "Tech & Code".to_string(),
            routing: GroupRouting::Parallel,
            members: vec![
                m("github", 10),
                m("deepwiki", 11),
                m("grep_app", 12),
                m("deps_dev", 13),
                m("osv", 14),
                m("opencli:osv", 20),
                m("opencli:nvd", 30),
                m("opencli:mdn", 40),
                m("opencli:rfc", 50),
                m("opencli:github-trending", 60),
                m("opencli:endoflife", 70),
                m("bridge:hn_algolia", 80),
            ],
        },
        GroupConfig {
            id: "group/academic".to_string(),
            name: "Academic Papers".to_string(),
            routing: GroupRouting::Parallel,
            members: vec![
                m("openalex", 10),
                m("arxiv", 20),
                m("opencli:pubmed", 30),
                m("opencli:semanticscholar", 40),
                m("opencli:openreview", 50),
                m("opencli:hf", 60),
                m("valyu", 70),
            ],
        },
        GroupConfig {
            id: "group/video".to_string(),
            name: "Video".to_string(),
            routing: GroupRouting::Order,
            members: vec![
                m("bridge:bilibili_search", 10),
                m("bridge:youtube_search", 20),
                m("monid:youtube", 30),
                m("composio:youtube", 40),
                m("tikhub-bilibili", 50),
                m("tikhub-youtube", 60),
            ],
        },
        GroupConfig {
            id: "group/extract".to_string(),
            name: "Document Extract Waterfall".to_string(),
            routing: GroupRouting::Order,
            members: vec![
                m("x_public", 1),
                m("bilibili_public", 2),
                m("raw_md", 3),
                m("webxtract", 10),
                m("defuddle", 20),
                m("html_parser", 30),
                m("monid:tinyfish_fetch", 40),
                m("tikhub-wechat", 45),
                m("tikhub-douyin", 46),
                m("exa", 50),
                m("composio:firecrawl", 60),
            ],
        },
        GroupConfig {
            id: "group/wechat".to_string(),
            name: "WeChat Official Accounts".to_string(),
            routing: GroupRouting::Order,
            members: vec![m("opencli:weixin", 10)],
        },
        GroupConfig {
            id: "group/vault".to_string(),
            name: "Private Vault & Work".to_string(),
            routing: GroupRouting::Parallel,
            members: vec![
                m("obsidian_qmd", 10),
                m("linear", 20),
                m("hindsight", 30),
            ],
        },
    ];

    ChannelsConfig {
        schema_version: 1,
        connectors: Vec::new(),
        default_paid_locked: true,
        replace_defaults: false,
        providers,
        groups,
        cost_cap: None,
    }
}

fn scan_for_plaintext_secrets(val: &serde_json::Value, path: &str) -> Result<()> {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let kl = k.trim().to_ascii_lowercase();
                if FORBIDDEN_SECRET_KEYS.contains(&kl.as_str()) {
                    return Err(anyhow!(
                        "plaintext secret field '{}' is forbidden in channels.json (at {})",
                        k,
                        path
                    ));
                }
                scan_for_plaintext_secrets(v, &format!("{}.{}", path, k))?;
            }
        }
        serde_json::Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                scan_for_plaintext_secrets(item, &format!("{}[{}]", path, idx))?;
            }
        }
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if FORBIDDEN_SECRET_PREFIXES
                .iter()
                .any(|prefix| trimmed.starts_with(prefix))
            {
                return Err(anyhow!(
                    "suspected plaintext credential value forbidden in channels.json (at {})",
                    path
                ));
            }
            if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
                && url_has_sensitive_params(trimmed)
            {
                return Err(anyhow!(
                    "URL with sensitive query parameter forbidden in channels.json (at {})",
                    path
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_remote_wrr_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed).map_err(|_| anyhow!("invalid remote-wrr url"))?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "remote-wrr url must use http or https"
    );
    ensure!(
        parsed.host_str().is_some_and(|h| !h.is_empty()),
        "remote-wrr url must include host"
    );
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "remote-wrr url must not contain embedded credentials"
    );
    ensure!(
        !url_has_sensitive_params(trimmed),
        "remote-wrr url must not contain sensitive query parameters"
    );
    Ok(trimmed.to_string())
}

/// Strictly parses, secret-scans, validates, and overlays a `channels.json` document
/// onto `builtin_default_channels()` (unless `replace_defaults == true`).
pub fn parse_and_validate_channels(raw: &[u8]) -> Result<ChannelsConfig> {
    ensure!(
        raw.len() <= MAX_CHANNELS_FILE_BYTES,
        "channels.json exceeds {} bytes limit",
        MAX_CHANNELS_FILE_BYTES
    );
    let val: serde_json::Value = serde_json::from_slice(raw)
        .context("channels.json is not valid JSON")?;
    ensure!(val.is_object(), "channels.json root must be a JSON object");
    scan_for_plaintext_secrets(&val, "$")?;

    let incoming: RawChannelsFile = serde_json::from_slice(raw)
        .context("channels.json failed schema validation")?;
    ensure!(
        (incoming.schema_version == 1 && incoming.connectors.is_empty()) || incoming.schema_version == 2,
        "unsupported channels.json schema_version {} (expected 1 or 2)",
        incoming.schema_version
    );
    if let Some(ref cap) = incoming.cost_cap {
        cap.validate().context("invalid channels cost_cap block")?;
    }

    let validate_provider = |prov: &mut ProviderConfig| -> Result<()> {
        prov.restrictions = normalize_source_ids(std::mem::take(&mut prov.restrictions));
        prov.restrictions.sort();
        prov.restrictions.dedup();
        if prov.preset.as_deref() == Some("remote-wrr") {
            let u = prov
                .url
                .as_deref()
                .ok_or_else(|| anyhow!("remote-wrr provider '{}' missing url", prov.id))?;
            prov.url = Some(validate_remote_wrr_url(u)?);
        } else if let Some(ref u) = prov.url {
            if !u.trim().is_empty() {
                prov.url = Some(validate_remote_wrr_url(u)?);
            }
        }
        Ok(())
    };

    let mut seen_providers = BTreeSet::new();
    let mut overlays = Vec::with_capacity(incoming.providers.len());
    for mut overlay in incoming.providers {
        overlay.id = overlay.id.trim().to_ascii_lowercase();
        ensure!(!overlay.id.is_empty(), "provider id must not be empty");
        ensure!(
            !overlay.id.chars().any(char::is_whitespace),
            "provider id '{}' must not contain whitespace",
            overlay.id
        );
        ensure!(
            seen_providers.insert(overlay.id.clone()),
            "duplicate provider id '{}'",
            overlay.id
        );
        overlays.push(overlay);
    }

    for c in &incoming.connectors {
        c.validate()?;
        ensure!(seen_providers.insert(c.id.clone()), "duplicate connector");
    }
    let mut groups = incoming.groups;
    let mut seen_groups = BTreeSet::new();
    for grp in &mut groups {
        grp.id = normalize_group_id(&grp.id);
        ensure!(
            grp.id != "*" && grp.id.starts_with("group/") && grp.id.len() > "group/".len(),
            "group id must not be empty or wildcard"
        );
        ensure!(
            seen_groups.insert(grp.id.clone()),
            "duplicate group id '{}'",
            grp.id
        );
        if grp.name.trim().is_empty() {
            grp.name = grp.id.clone();
        }
        let mut seen_members = BTreeSet::new();
        for mem in &mut grp.members {
            mem.provider_id = mem.provider_id.trim().to_ascii_lowercase();
            ensure!(
                !mem.provider_id.is_empty(),
                "group '{}' member provider_id must not be empty",
                grp.id
            );
            ensure!(
                seen_members.insert(mem.provider_id.clone()),
                "duplicate member '{}' in group '{}'",
                mem.provider_id,
                grp.id
            );
        }
        grp.members.sort_by_key(|m| (m.priority, m.provider_id.clone()));
    }

    if incoming.replace_defaults {
        let mut providers = Vec::with_capacity(overlays.len());
        for overlay in overlays {
            let mut prov = ProviderConfig {
                id: overlay.id,
                preset: overlay.preset,
                kind: overlay.kind.unwrap_or_else(default_provider_kind),
                billing: overlay.billing.unwrap_or_default(),
                quota_group: overlay.quota_group,
                url: overlay.url,
                disabled: overlay.disabled.unwrap_or(false),
                disabled_reason: overlay.disabled_reason,
                restrictions: overlay.restrictions.unwrap_or_default(),
            };
            validate_provider(&mut prov)?;
            providers.push(prov);
        }
        return Ok(ChannelsConfig {
            schema_version: incoming.schema_version,
            connectors: incoming.connectors,
            default_paid_locked: incoming.default_paid_locked.unwrap_or(true),
            replace_defaults: true,
            providers,
            groups,
            cost_cap: incoming.cost_cap,
        });
    }

    // Partial overlay onto built-in defaults by ID so overriding e.g. `restrictions`
    // preserves built-in `billing`, `disabled`, `disabled_reason`, `quota_group`, and `kind`.
    let mut base = builtin_default_channels();
    base.schema_version = incoming.schema_version;
    base.connectors = incoming.connectors;
    if incoming.cost_cap.is_some() {
        base.cost_cap = incoming.cost_cap.clone();
    }
    if let Some(locked) = incoming.default_paid_locked {
        base.default_paid_locked = locked;
    }
    let mut prov_map: BTreeMap<String, ProviderConfig> = base
        .providers
        .into_iter()
        .map(|it| (it.id.clone(), it))
        .collect();
    for overlay in overlays {
        let mut prov = prov_map.remove(&overlay.id).unwrap_or_else(|| ProviderConfig {
            id: overlay.id.clone(),
            preset: None,
            kind: default_provider_kind(),
            billing: BillingMode::default(),
            quota_group: None,
            url: None,
            disabled: false,
            disabled_reason: None,
            restrictions: Vec::new(),
        });
        if overlay.preset.is_some() {
            prov.preset = overlay.preset;
        }
        if let Some(kind) = overlay.kind {
            prov.kind = kind;
        }
        if let Some(billing) = overlay.billing {
            prov.billing = billing;
        }
        if overlay.quota_group.is_some() {
            prov.quota_group = overlay.quota_group;
        }
        if overlay.url.is_some() {
            prov.url = overlay.url;
        }
        if let Some(disabled) = overlay.disabled {
            prov.disabled = disabled;
        }
        if overlay.disabled_reason.is_some() {
            prov.disabled_reason = overlay.disabled_reason;
        }
        if let Some(restrictions) = overlay.restrictions {
            prov.restrictions = restrictions;
        }
        validate_provider(&mut prov)?;
        prov_map.insert(prov.id.clone(), prov);
    }
    let mut group_order: Vec<String> = base.groups.iter().map(|g| g.id.clone()).collect();
    let mut group_map: BTreeMap<String, GroupConfig> = base
        .groups
        .into_iter()
        .map(|g| (g.id.clone(), g))
        .collect();
    for grp in groups {
        if !group_map.contains_key(&grp.id) {
            group_order.push(grp.id.clone());
        }
        group_map.insert(grp.id.clone(), grp);
    }
    base.providers = prov_map.into_values().collect();
    base.groups = group_order
        .into_iter()
        .filter_map(|id| group_map.remove(&id))
        .collect();
    Ok(base)
}

impl ChannelsConfig {
    pub fn group(&self, raw_id: &str) -> Option<&GroupConfig> {
        let norm = normalize_group_id(raw_id);
        self.groups.iter().find(|g| g.id == norm)
    }

    pub fn provider(&self, raw_id: &str) -> Option<&ProviderConfig> {
        let norm = raw_id.trim().to_ascii_lowercase();
        self.providers.iter().find(|p| p.id == norm)
    }

    pub fn is_provider_disabled(&self, raw_id: &str) -> bool {
        self.provider(raw_id).is_some_and(|p| p.disabled)
    }

    pub fn provider_restrictions(&self, raw_id: &str) -> Vec<String> {
        self.provider(raw_id)
            .map(|p| p.restrictions.clone())
            .unwrap_or_default()
    }

    pub fn provider_quota_group(&self, raw_id: &str) -> String {
        let norm = raw_id.trim().to_ascii_lowercase();
        if let Some(p) = self.provider(&norm) {
            return p.effective_quota_group();
        }
        if norm == "openalex" {
            "openalex".to_string()
        } else if norm == "arxiv" {
            "arxiv".to_string()
        } else if norm.starts_with("tikhub-") {
            "tikhub".to_string()
        } else if norm.starts_with("composio:") {
            "composio".to_string()
        } else if norm.starts_with("monid:") {
            "monid_sft".to_string()
        } else {
            norm
        }
    }

    pub fn provider_billing(&self, raw_id: &str) -> BillingMode {
        let norm = raw_id.trim().to_ascii_lowercase();
        if let Some(p) = self.provider(&norm) {
            return p.billing;
        }
        builtin_provider_billing(&norm)
    }

    pub fn is_group_member_disabled(&self, group_id: &str, provider_id: &str) -> bool {
        if self.is_provider_disabled(provider_id) {
            return true;
        }
        let norm_p = provider_id.trim().to_ascii_lowercase();
        self.group(group_id)
            .and_then(|g| g.members.iter().find(|m| m.provider_id == norm_p))
            .is_some_and(|m| m.disabled)
    }

    /// Returns enabled HTML extractors from `group_id` in configured priority order.
    pub fn extract_html_order_for_group(
        &self,
        group_id: &str,
        profile_disabled: &[String],
    ) -> Vec<String> {
        let candidates = ["webxtract", "defuddle", "html_parser"];
        let mut out = Vec::new();
        let norm_gid = normalize_group_id(group_id);
        if let Some(grp) = self.group(&norm_gid) {
            for mem in grp.sorted_members() {
                if !candidates.contains(&mem.provider_id.as_str()) {
                    continue;
                }
                if mem.disabled
                    || self.is_provider_disabled(&mem.provider_id)
                    || is_source_disabled_in(profile_disabled, &mem.provider_id)
                {
                    continue;
                }
                if !out.contains(&mem.provider_id) {
                    out.push(mem.provider_id.clone());
                }
            }
            return out;
        }
        for c in candidates {
            if !self.is_provider_disabled(c) && !is_source_disabled_in(profile_disabled, c) {
                out.push(c.to_string());
            }
        }
        out
    }

    /// Returns enabled HTML extractors from `group/extract` in configured priority order.
    pub fn extract_html_order(&self, profile_disabled: &[String]) -> Vec<String> {
        self.extract_html_order_for_group("group/extract", profile_disabled)
    }

    /// Checks whether `group_id` authorizes opening an item classified as `route_id`.
    pub fn group_allows_open_route(&self, group_id: &str, route_id: &str, locator: &str) -> bool {
        let gid = normalize_group_id(group_id);
        let rid = route_id.trim().to_ascii_lowercase();
        if gid == "*" {
            return true;
        }
        let Some(grp) = self.group(&gid) else {
            return false;
        };
        match rid.as_str() {
            "http_fetch" | "l0_normalize" | "raw_md" => {
                gid == "group/extract"
                    || grp.members.iter().any(|m| {
                        !m.disabled
                            && matches!(
                                m.provider_id.as_str(),
                                "raw_md" | "webxtract" | "defuddle" | "html_parser" | "http_fetch"
                            )
                    })
            }
            "academic" => {
                if locator.to_ascii_lowercase().contains("arxiv") {
                    grp.members
                        .iter()
                        .any(|m| !m.disabled && matches!(m.provider_id.as_str(), "arxiv" | "academic"))
                } else {
                    grp.members.iter().any(|m| {
                        !m.disabled
                            && matches!(m.provider_id.as_str(), "openalex" | "arxiv" | "academic")
                    })
                }
            }
            s if s.starts_with("monid:") => {
                let mut parts = s.splitn(3, ':');
                let base_provider = match (parts.next(), parts.next()) {
                    (Some("monid"), Some(p)) if !p.is_empty() => format!("monid:{p}"),
                    _ => s.to_string(),
                };
                grp.members.iter().any(|m| {
                    !m.disabled && (m.provider_id == s || m.provider_id == base_provider)
                })
            }
            other => grp.members.iter().any(|m| !m.disabled && m.provider_id == other),
        }
    }

    /// Returns enabled `preset: "remote-wrr"` entries `(id, url)`.
    pub fn remote_wrr_upstreams(&self) -> Vec<(String, String)> {
        self.providers
            .iter()
            .filter(|p| !p.disabled && p.preset.as_deref() == Some("remote-wrr"))
            .filter_map(|p| p.url.as_ref().map(|u| (p.id.clone(), u.clone())))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    mtime: Option<SystemTime>,
    size: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileStamp {
    fn from_meta(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let ino = {
            use std::os::unix::fs::MetadataExt;
            meta.ino()
        };
        Self {
            mtime: meta.modified().ok(),
            size: meta.len(),
            #[cfg(unix)]
            ino,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ChannelsState {
    pub config: ChannelsConfig,
    pub seq: u64,
    pub content_sha256: String,
    pub config_revision: String,
    pub source_path: Option<PathBuf>,
    pub using_builtin_default: bool,
    pub loaded_at_rfc3339: String,
    pub last_reload_error: Option<String>,
    last_seen_sha256: String,
    last_stamp: Option<FileStamp>,
    last_change_at: Instant,
}

impl ChannelsState {
    fn builtin(source_path: Option<PathBuf>, seq: u64) -> Self {
        let cfg = builtin_default_channels();
        let canonical = serde_json::to_vec(&cfg).unwrap_or_default();
        let hash = sha256_hex(&canonical);
        let rev = format!("rev-{}-{}", seq, &hash[..12]);
        Self {
            config: cfg,
            seq,
            content_sha256: hash,
            config_revision: rev,
            source_path,
            using_builtin_default: true,
            loaded_at_rfc3339: now_rfc3339(),
            last_reload_error: None,
            last_seen_sha256: String::new(),
            last_stamp: None,
            last_change_at: Instant::now() - SUBSECOND_REHASH_WINDOW - Duration::from_secs(1),
        }
    }
}

/// Thread-safe hot-reloading channels registry backed by `RwLock<ChannelsState>`.
pub struct ChannelsManager {
    path: Option<PathBuf>,
    inner: RwLock<ChannelsState>,
    reload: std::sync::Mutex<()>,
}

impl ChannelsManager {
    pub fn from_path(path: Option<PathBuf>) -> Self {
        let initial = ChannelsState::builtin(path.clone(), 0);
        let mgr = Self {
            path,
            inner: RwLock::new(initial),
            reload: Default::default(),
        };
        let _ = mgr.snapshot();
        mgr
    }

    pub fn from_env_and_profile() -> Self {
        Self::from_path(crate::profile::resolved_channels_file())
    }

    pub fn builtin_only() -> Self {
        Self {
            path: None,
            inner: RwLock::new(ChannelsState::builtin(None, 0)),
            reload: Default::default(),
        }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Returns a consistent snapshot, atomically reloading if the file changed.
    /// Within `2s` of the last check (or whenever stat changes), re-reads and re-hashes SHA-256
    /// so sub-second edits under 1s mtime filesystems are never missed.
    /// Malformed or invalid updates are strictly fail-safe: previous valid config & revision survive.
    pub fn snapshot(&self) -> ChannelsState {
        let Some(ref path) = self.path else {
            return self.inner.read().expect("channels lock").clone();
        };

        let _reload = self.reload.lock().expect("channels reload lock");
        let meta_res = std::fs::metadata(path);
        let (stat_changed, was_builtin, existing_seen_hash, current_stamp) = {
            let guard = self.inner.read().expect("channels lock");
            match meta_res {
                Ok(ref meta) if meta.is_file() => {
                    let stamp = FileStamp::from_meta(meta);
                    let stat_changed = guard.last_stamp.as_ref() != Some(&stamp);
                    let mtime_recent = stamp
                        .mtime
                        .and_then(|m| SystemTime::now().duration_since(m).ok())
                        .is_some_and(|age| age <= SUBSECOND_REHASH_WINDOW);
                    let within_subsecond =
                        guard.last_change_at.elapsed() <= SUBSECOND_REHASH_WINDOW || mtime_recent;
                    let needs_read = stat_changed || within_subsecond || guard.using_builtin_default;
                    if !needs_read {
                        return guard.clone();
                    }
                    (
                        stat_changed,
                        guard.using_builtin_default,
                        guard.last_seen_sha256.clone(),
                        Some(stamp),
                    )
                }
                Ok(_) => {
                    drop(guard);
                    let mut w = self.inner.write().expect("channels lock");
                    w.last_reload_error = Some(crate::telemetry::sanitize_error_text(
                        "channels file unavailable: path is not a regular file",
                    ));
                    w.last_stamp = None;
                    w.last_change_at = Instant::now();
                    return w.clone();
                }
                Err(ref e) => {
                    let is_not_found = e.kind() == std::io::ErrorKind::NotFound;
                    if guard.using_builtin_default && is_not_found {
                        if guard.last_reload_error.is_none() {
                            return guard.clone();
                        }
                        drop(guard);
                        let mut w = self.inner.write().expect("channels lock");
                        w.last_reload_error = None;
                        w.last_stamp = None;
                        return w.clone();
                    }
                    let msg = format!("channels file unavailable: {}", e);
                    drop(guard);
                    let mut w = self.inner.write().expect("channels lock");
                    // Retain previous valid config & revision on transient stat/delete errors.
                    w.last_reload_error = Some(crate::telemetry::sanitize_error_text(&msg));
                    w.last_stamp = None;
                    w.last_change_at = Instant::now();
                    return w.clone();
                }
            }
        };

        let Some(stamp) = current_stamp else {
            return self.inner.read().expect("channels lock").clone();
        };

        let raw = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) => {
                let mut guard = self.inner.write().expect("channels lock");
                // Retain previous valid config & revision on read error.
                guard.last_reload_error = Some(crate::telemetry::sanitize_error_text(&format!(
                    "failed to read channels file: {}",
                    e
                )));
                guard.last_stamp = None;
                guard.last_change_at = Instant::now();
                return guard.clone();
            }
        };
        let hash = sha256_hex(&raw);
        if !stat_changed && !was_builtin && hash == existing_seen_hash {
            // Pure read-path fast return: avoid taking write lock or extending sub-second window.
            return self.inner.read().expect("channels lock").clone();
        }

        let mut guard = self.inner.write().expect("channels lock");
        if hash == guard.content_sha256 && !guard.using_builtin_default {
            guard.last_stamp = Some(stamp);
            guard.last_seen_sha256 = hash;
            guard.last_reload_error = None;
            return guard.clone();
        }

        match parse_and_validate_channels(&raw).and_then(|config| {
            config.check_approval(path)?;
            Ok(config)
        }) {
            Ok(cfg) => {
                let next_seq = guard.seq.saturating_add(1);
                let rev = format!("rev-{}-{}", next_seq, &hash[..12]);
                *guard = ChannelsState {
                    config: cfg,
                    seq: next_seq,
                    content_sha256: hash.clone(),
                    config_revision: rev,
                    source_path: Some(path.clone()),
                    using_builtin_default: false,
                    loaded_at_rfc3339: now_rfc3339(),
                    last_reload_error: None,
                    last_seen_sha256: hash,
                    last_stamp: Some(stamp),
                    last_change_at: Instant::now(),
                };
            }
            Err(err) => {
                // Fail-safe: keep previous valid config, seq, content_sha256, and config_revision.
                guard.last_reload_error = Some(crate::telemetry::sanitize_error_text(&err.to_string()));
                guard.last_stamp = Some(stamp);
                guard.last_seen_sha256 = hash;
                guard.last_change_at = Instant::now();
            }
        }
        guard.clone()
    }
}

pub fn shared_channels_manager() -> Arc<ChannelsManager> {
    Arc::new(ChannelsManager::from_env_and_profile())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_paid_lock_truth_table_and_new_wechat_defaults() {
        // Explicit CLI flag wins over profile and channels default
        assert!(resolve_cli_allow_paid_providers(true, Some(false), true));
        assert!(resolve_cli_allow_paid_providers(true, None, true));
        // Profile opt-in/opt-out wins over channels.default_paid_locked
        assert!(resolve_cli_allow_paid_providers(false, Some(true), true));
        assert!(!resolve_cli_allow_paid_providers(false, Some(false), false));
        // Otherwise channels.default_paid_locked decides
        assert!(!resolve_cli_allow_paid_providers(false, None, true));
        assert!(resolve_cli_allow_paid_providers(false, None, false));
        assert!(!resolve_cli_allow_paid_extract(false, None, true));
        assert!(resolve_cli_allow_paid_extract(true, None, true));
        assert!(!resolve_cli_allow_paid_extract(false, Some(true), true));
        assert!(resolve_cli_allow_paid_extract(true, Some(false), true));
        assert!(resolve_cli_allow_paid_extract(false, Some(true), false));
        assert!(!resolve_effective_allow_paid_extract(false, Some(true), true, false));
        assert!(!resolve_effective_allow_paid_extract(true, Some(false), true, true));
        assert!(!resolve_effective_allow_paid_extract(true, None, true, true));
        assert!(resolve_effective_allow_paid_extract(true, Some(true), true, true));

        let def = builtin_default_channels();
        let tw = def.provider("tikhub-wechat").unwrap();
        assert_eq!(tw.kind, "open_extractor");
        assert_eq!(tw.billing, BillingMode::Paid);
        assert_eq!(tw.effective_quota_group(), "tikhub");
        let ext = def.group("group/extract").unwrap();
        let tw_prio = ext
            .members
            .iter()
            .find(|m| m.provider_id == "tikhub-wechat")
            .unwrap()
            .priority;
        let tiny_prio = ext
            .members
            .iter()
            .find(|m| m.provider_id == "monid:tinyfish_fetch")
            .unwrap()
            .priority;
        let exa_prio = ext
            .members
            .iter()
            .find(|m| m.provider_id == "exa")
            .unwrap()
            .priority;
        assert!(tw_prio > tiny_prio && tw_prio < exa_prio);

        let wc = def.group("group/wechat").unwrap();
        assert_eq!(wc.routing, GroupRouting::Order);
        assert_eq!(wc.members.len(), 1);
        assert_eq!(wc.members[0].provider_id, "opencli:weixin");
        assert!(!def
            .group("group/cn-social")
            .unwrap()
            .members
            .iter()
            .any(|m| m.provider_id == "opencli:weixin"));
    }
}
