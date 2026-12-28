use super::{slice_lines, SourceAdapter};
use crate::profile::{
    load_profile, ComposioCustomSourceConfig, ProfileConfig, DEFAULT_COMPOSIO_DISCOVERY_TTL_SECS,
};
use crate::secrets::SecretStore;
use super::endpoint_guard::is_loopback_url;
use crate::session::{atomic_write_bytes, cache_root};
use crate::types::{
    canonicalize_locator, normalize_partial_timestamp, now_rfc3339, ChannelHealth, EvidenceItem,
    EvidenceTier, HealthStatus, OpenResponse, ReadDepth,
};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_COMPOSIO_API_BASE: &str = "https://backend.composio.dev/api/v3";
/// Browser-like User-Agent required by Cloudflare WAF in front of Composio v3 endpoints.
pub const COMPOSIO_USER_AGENT: &str = "Mozilla/5.0";

/// Direct-first overlap toolkits skipped by default unless listed in `composio_force_enable_toolkits`.
pub const DIRECT_FIRST_SKIP_TOOLKITS: &[&str] = &[
    "exa",
    "tavily",
    "brave_search",
    "context7_mcp",
    "tik_hub",
    "linear",
    "github",
];

/// Private/non-search toolkits blocked from generic auto-discovery unless explicitly configured in `composio_custom_sources`.
pub const NON_SEARCH_PRIVATE_DENYLIST: &[&str] = &[
    "gmail",
    "outlook",
    "agent_mail",
    "googledrive",
    "onedrive",
    "dropbox",
    "cloudflare",
    "figma",
    "groqcloud",
    "slack",
    "discord",
    "telegram",
    "whatsapp",
    "stripe",
    "supabase",
    "postgres",
    "mysql",
];

pub const BUILTIN_COMPOSIO_TOOLKITS: &[&str] = &[
    "yousearch",
    "reddit",
    "youtube",
    "kaggle",
    "twitter",
    "firecrawl",
];

const MUTATING_SLUG_DENY_TOKENS: &[&str] = &[
    "CREATE", "UPDATE", "DELETE", "SEND", "POST", "WRITE", "ADD", "REMOVE", "UPLOAD", "TRIGGER",
    "MONITOR", "REPLY", "FORWARD",
];

const QUERY_ARG_CANDIDATES: &[&str] = &["query", "q", "search_query", "search", "keyword"];
const LIMIT_ARG_CANDIDATES: &[&str] = &[
    "limit",
    "count",
    "max_results",
    "maxResults",
    "num_results",
    "per_page",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposioConnectionInfo {
    pub toolkit: String,
    pub connected_account_id: String,
    pub user_id: String,
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposioToolVersionInfo {
    pub tool_slug: String,
    pub version: String,
    #[serde(default)]
    pub required_args: Vec<String>,
    #[serde(default)]
    pub property_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposioDynamicToolInfo {
    pub id: String,
    pub toolkit: String,
    pub tool_slug: String,
    pub version: String,
    pub query_arg: String,
    #[serde(default)]
    pub limit_arg: Option<String>,
    #[serde(default)]
    pub max_limit: Option<usize>,
    #[serde(default)]
    pub dialect_hint: String,
    #[serde(default)]
    pub is_scout: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ComposioDiscoverySnapshot {
    pub fetched_at_unix: u64,
    pub fetched_at: String,
    pub connections: BTreeMap<String, ComposioConnectionInfo>,
    pub tool_versions: BTreeMap<String, ComposioToolVersionInfo>,
    pub dynamic_tools: Vec<ComposioDynamicToolInfo>,
    #[serde(default)]
    pub skipped_toolkits: Vec<String>,
    #[serde(default)]
    pub denied_toolkits: Vec<String>,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct ComposioClient {
    secrets: SecretStore,
    client: reqwest::Client,
    api_base: String,
    cache_dir: RwLock<Option<PathBuf>>,
    profile_override: Option<ProfileConfig>,
    memory_cache: RwLock<Option<ComposioDiscoverySnapshot>>,
    allow_loopback_test_base: bool,
}

impl ComposioClient {
    pub fn new(secrets: SecretStore) -> Self {
        let api_base = std::env::var("WRR_COMPOSIO_API_BASE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_COMPOSIO_API_BASE.to_string());
        Self::build(secrets, api_base, None, None, false)
    }

    pub fn with_config(
        secrets: SecretStore,
        api_base: impl Into<String>,
        cache_dir: PathBuf,
        profile: ProfileConfig,
    ) -> Self {
        let base = api_base.into();
        let allow_loopback = is_loopback_url(&base);
        Self::build(secrets, base, Some(cache_dir), Some(profile), allow_loopback)
    }

    fn build(
        secrets: SecretStore,
        api_base: String,
        cache_dir: Option<PathBuf>,
        profile_override: Option<ProfileConfig>,
        allow_loopback_test_base: bool,
    ) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(25))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(COMPOSIO_USER_AGENT)
            .build()
            .unwrap_or_default();
        Self {
            secrets,
            client,
            api_base: api_base.trim_end_matches('/').to_string(),
            cache_dir: RwLock::new(cache_dir),
            profile_override,
            memory_cache: RwLock::new(None),
            allow_loopback_test_base,
        }
    }

    pub fn set_cache_dir(&self, dir: PathBuf) {
        if let Ok(mut guard) = self.cache_dir.write() {
            *guard = Some(dir);
        }
        if let Ok(mut mem) = self.memory_cache.write() {
            *mem = None;
        }
    }

    pub fn api_base(&self) -> &str {
        &self.api_base
    }

    fn endpoint_trusted(&self) -> bool {
        let trimmed = self.api_base.trim().trim_end_matches('/');
        trimmed == DEFAULT_COMPOSIO_API_BASE
            || (self.allow_loopback_test_base && is_loopback_url(trimmed))
    }

    fn ensure_trusted_endpoint(&self) -> Result<()> {
        if self.endpoint_trusted() {
            Ok(())
        } else {
            Err(anyhow!(
                "untrusted_endpoint_blocked: Composio base must be the official HTTPS endpoint or an allowed loopback test stub"
            ))
        }
    }

    fn effective_profile(&self) -> ProfileConfig {
        self.profile_override
            .clone()
            .unwrap_or_else(load_profile)
    }

    fn effective_ttl_secs(&self) -> u64 {
        if let Some(ref p) = self.profile_override {
            return p
                .composio_discovery_ttl_secs
                .unwrap_or(DEFAULT_COMPOSIO_DISCOVERY_TTL_SECS);
        }
        crate::profile::resolved_composio_discovery_ttl_secs()
    }

    pub fn discovery_cache_path(&self) -> PathBuf {
        let base = self
            .cache_dir
            .read()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(cache_root);
        base.join("composio_discovery.json")
    }

    pub fn is_snapshot_fresh(&self, snap: &ComposioDiscoverySnapshot) -> bool {
        let ttl = self.effective_ttl_secs();
        if ttl == 0 {
            return false;
        }
        now_unix_secs().saturating_sub(snap.fetched_at_unix) < ttl
    }

    pub fn load_cached_snapshot_sync(&self) -> Option<ComposioDiscoverySnapshot> {
        if let Ok(guard) = self.memory_cache.read() {
            if let Some(ref snap) = *guard {
                return Some(snap.clone());
            }
        }
        let path = self.discovery_cache_path();
        let raw = std::fs::read_to_string(&path).ok()?;
        let snap = serde_json::from_str::<ComposioDiscoverySnapshot>(&raw).ok()?;
        if let Ok(mut guard) = self.memory_cache.write() {
            *guard = Some(snap.clone());
        }
        Some(snap)
    }

    pub fn invalidate_cache(&self) {
        if let Ok(mut guard) = self.memory_cache.write() {
            *guard = None;
        }
        let path = self.discovery_cache_path();
        let _ = std::fs::remove_file(&path);
    }

    fn save_snapshot(&self, snap: &ComposioDiscoverySnapshot) {
        if let Ok(mut guard) = self.memory_cache.write() {
            *guard = Some(snap.clone());
        }
        let path = self.discovery_cache_path();
        if let Ok(bytes) = serde_json::to_vec_pretty(snap) {
            let _ = atomic_write_bytes(&path, &bytes);
        }
    }

    pub fn has_api_key_fast(&self) -> bool {
        self.secrets.has_fast(&["COMPOSIO_API_KEY"])
    }

    pub async fn has_api_key(&self) -> bool {
        self.secrets.get_composio_api_key().await.is_some()
    }

    fn builtin_tool_slugs_for_toolkit(toolkit: &str) -> &'static [&'static str] {
        match toolkit {
            "yousearch" => &["YOUSEARCH_YOU_SEARCH"],
            "reddit" => &[
                "REDDIT_SEARCH_ACROSS_SUBREDDITS",
                "REDDIT_RETRIEVE_POST_COMMENTS",
            ],
            "youtube" => &["YOUTUBE_SEARCH_YOU_TUBE"],
            "kaggle" => &["KAGGLE_LIST_DATASETS"],
            "twitter" => &["TWITTER_RECENT_SEARCH"],
            "firecrawl" => &["FIRECRAWL_SCRAPE"],
            _ => &[],
        }
    }

    async fn fetch_json_get(&self, api_key: &str, url: &str) -> Result<(u16, Value)> {
        self.ensure_trusted_endpoint()?;
        let resp = self
            .client
            .get(url)
            .header("User-Agent", COMPOSIO_USER_AGENT)
            .header("x-api-key", api_key)
            .header("Accept", "application/json")
            .send()
            .await
            .with_context(|| format!("Composio GET {} failed", url))?;
        crate::quota_ledger::capture_composio_headers(resp.headers());
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        let val = serde_json::from_str::<Value>(&text)
            .unwrap_or_else(|_| json!({ "raw_text": text }));
        Ok((status, val))
    }

    async fn fetch_tool_version_info(
        &self,
        api_key: &str,
        tool_slug: &str,
    ) -> Option<ComposioToolVersionInfo> {
        let url = format!("{}/tools/{}", self.api_base, tool_slug);
        let (status, body) = self.fetch_json_get(api_key, &url).await.ok()?;
        if !(200..300).contains(&status) {
            return None;
        }
        let version = extract_tool_version(&body)?;
        let (required_args, property_names) = extract_schema_args(&body);
        Some(ComposioToolVersionInfo {
            tool_slug: tool_slug.to_string(),
            version,
            required_args,
            property_names,
        })
    }

    pub async fn discover(&self, force_refresh: bool) -> Result<ComposioDiscoverySnapshot> {
        if !force_refresh {
            if let Some(cached) = self.load_cached_snapshot_sync() {
                if self.is_snapshot_fresh(&cached) {
                    return Ok(cached);
                }
            }
        }

        let api_key = self
            .secrets
            .get_composio_api_key()
            .await
            .ok_or_else(|| anyhow!("optional_unconfigured: COMPOSIO_API_KEY not configured"))?;

        let profile = self.effective_profile();
        let disabled: HashSet<String> = profile
            .composio_disabled_toolkits
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let force_enabled: HashSet<String> = profile
            .composio_force_enable_toolkits
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let account_pins: BTreeMap<String, String> = profile
            .composio_account_pins
            .iter()
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
            .collect();

        // 1. Fetch all connected accounts with pagination
        let mut raw_accounts: Vec<Value> = Vec::new();
        let mut cursor: Option<String> = None;
        for _page in 0..10 {
            let url = match cursor {
                Some(ref c) if !c.is_empty() => format!(
                    "{}/connected_accounts?limit=100&cursor={}",
                    self.api_base,
                    url::form_urlencoded::byte_serialize(c.as_bytes()).collect::<String>()
                ),
                _ => format!("{}/connected_accounts?limit=100", self.api_base),
            };
            let (status, body) = self.fetch_json_get(&api_key, &url).await?;
            if status == 401 || status == 403 {
                return Err(anyhow!(
                    "Composio HTTP {} authentication/WAF fault on /connected_accounts",
                    status
                ));
            }
            if !(200..300).contains(&status) {
                return Err(anyhow!(
                    "Composio HTTP {} on /connected_accounts",
                    status
                ));
            }
            if let Some(arr) = body
                .get("items")
                .and_then(|v| v.as_array())
                .or_else(|| body.as_array())
            {
                raw_accounts.extend(arr.iter().cloned());
            }
            cursor = body
                .get("next_cursor")
                .or_else(|| body.get("nextCursor"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            if cursor.is_none() {
                break;
            }
        }

        // Group accounts by toolkit slug and select best connection per toolkit
        let mut grouped: BTreeMap<String, Vec<ComposioConnectionInfo>> = BTreeMap::new();
        for acc in &raw_accounts {
            if let Some(info) = parse_connected_account(acc) {
                grouped.entry(info.toolkit.clone()).or_default().push(info);
            }
        }
        let mut connections: BTreeMap<String, ComposioConnectionInfo> = BTreeMap::new();
        for (toolkit, mut list) in grouped {
            // Sort newest created_at first
            list.sort_by(|a, b| b.created_at.cmp(&a.created_at));
            let chosen = if let Some(pin_id) = account_pins.get(&toolkit) {
                list.iter()
                    .find(|c| c.connected_account_id == *pin_id)
                    .cloned()
                    .or_else(|| {
                        list.iter()
                            .find(|c| c.status.eq_ignore_ascii_case("ACTIVE"))
                            .cloned()
                    })
                    .or_else(|| list.into_iter().next())
            } else {
                list.iter()
                    .find(|c| c.status.eq_ignore_ascii_case("ACTIVE"))
                    .cloned()
                    .or_else(|| list.into_iter().next())
            };
            if let Some(c) = chosen {
                connections.insert(toolkit, c);
            }
        }

        // 2. Resolve versions for active built-in tools
        let mut slugs_to_fetch: Vec<String> = Vec::new();
        for tk in BUILTIN_COMPOSIO_TOOLKITS {
            if disabled.contains(*tk) {
                continue;
            }
            if let Some(conn) = connections.get(*tk) {
                if conn.status.eq_ignore_ascii_case("ACTIVE") {
                    for slug in Self::builtin_tool_slugs_for_toolkit(tk) {
                        slugs_to_fetch.push((*slug).to_string());
                    }
                }
            }
        }
        // Also resolve versions for configured custom sources
        for custom in &profile.composio_custom_sources {
            let tk = custom.toolkit.trim().to_ascii_lowercase();
            if disabled.contains(&tk) {
                continue;
            }
            if let Some(conn) = connections.get(&tk) {
                if conn.status.eq_ignore_ascii_case("ACTIVE")
                    && !slugs_to_fetch.iter().any(|s| s == &custom.tool_slug)
                {
                    slugs_to_fetch.push(custom.tool_slug.clone());
                }
            }
        }

        let version_futs = slugs_to_fetch
            .iter()
            .map(|slug| self.fetch_tool_version_info(&api_key, slug));
        let version_results = futures::future::join_all(version_futs).await;
        let mut tool_versions: BTreeMap<String, ComposioToolVersionInfo> = BTreeMap::new();
        for info in version_results.into_iter().flatten() {
            tool_versions.insert(info.tool_slug.clone(), info);
        }

        // 3. Build dynamic tools from custom sources + generic auto-discovery for other ACTIVE toolkits
        let mut dynamic_tools: Vec<ComposioDynamicToolInfo> = Vec::new();
        let mut custom_source_toolkits: HashSet<String> = HashSet::new();
        for custom in &profile.composio_custom_sources {
            let tk = custom.toolkit.trim().to_ascii_lowercase();
            custom_source_toolkits.insert(tk.clone());
            if disabled.contains(&tk) {
                continue;
            }
            let Some(conn) = connections.get(&tk) else {
                continue;
            };
            if !conn.status.eq_ignore_ascii_case("ACTIVE") {
                continue;
            }
            if let Some(vinfo) = tool_versions.get(&custom.tool_slug) {
                dynamic_tools.push(build_custom_dynamic_tool(custom, &tk, &vinfo.version));
            }
        }

        let mut skipped_toolkits = Vec::new();
        let mut denied_toolkits = Vec::new();
        let mut generic_candidates: Vec<String> = Vec::new();

        for (tk, conn) in &connections {
            if !conn.status.eq_ignore_ascii_case("ACTIVE") {
                continue;
            }
            if BUILTIN_COMPOSIO_TOOLKITS.contains(&tk.as_str()) || disabled.contains(tk) {
                continue;
            }
            if DIRECT_FIRST_SKIP_TOOLKITS.contains(&tk.as_str()) && !force_enabled.contains(tk) {
                skipped_toolkits.push(tk.clone());
                continue;
            }
            if NON_SEARCH_PRIVATE_DENYLIST.contains(&tk.as_str()) {
                if !custom_source_toolkits.contains(tk) {
                    denied_toolkits.push(tk.clone());
                }
                continue;
            }
            if custom_source_toolkits.contains(tk) {
                continue;
            }
            generic_candidates.push(tk.clone());
        }

        let generic_futs = generic_candidates
            .iter()
            .map(|tk| self.discover_generic_search_tool(&api_key, tk));
        let generic_results = futures::future::join_all(generic_futs).await;
        for dyn_tool in generic_results.into_iter().flatten() {
            tool_versions
                .entry(dyn_tool.tool_slug.clone())
                .or_insert_with(|| ComposioToolVersionInfo {
                    tool_slug: dyn_tool.tool_slug.clone(),
                    version: dyn_tool.version.clone(),
                    required_args: vec![dyn_tool.query_arg.clone()],
                    property_names: {
                        let mut p = vec![dyn_tool.query_arg.clone()];
                        if let Some(ref l) = dyn_tool.limit_arg {
                            p.push(l.clone());
                        }
                        p
                    },
                });
            dynamic_tools.push(dyn_tool);
        }

        let snapshot = ComposioDiscoverySnapshot {
            fetched_at_unix: now_unix_secs(),
            fetched_at: now_rfc3339(),
            connections,
            tool_versions,
            dynamic_tools,
            skipped_toolkits,
            denied_toolkits,
        };
        self.save_snapshot(&snapshot);
        Ok(snapshot)
    }

    async fn discover_generic_search_tool(
        &self,
        api_key: &str,
        toolkit: &str,
    ) -> Option<ComposioDynamicToolInfo> {
        let url = format!(
            "{}/tools?toolkit_slug={}&limit=25",
            self.api_base,
            url::form_urlencoded::byte_serialize(toolkit.as_bytes()).collect::<String>()
        );
        let (status, body) = self.fetch_json_get(api_key, &url).await.ok()?;
        if !(200..300).contains(&status) {
            return None;
        }
        let items = body
            .get("items")
            .and_then(|v| v.as_array())
            .or_else(|| body.as_array())?;

        let mut candidate = select_best_readonly_search_tool(toolkit, items)?;
        if candidate.version.is_empty() {
            if let Some(vinfo) = self
                .fetch_tool_version_info(api_key, &candidate.tool_slug)
                .await
            {
                candidate.version = vinfo.version;
            }
        }
        if candidate.version.is_empty() {
            return None;
        }
        Some(candidate)
    }

    pub fn toolkit_health_from_snapshot(
        &self,
        toolkit: &str,
        tool_slug: &str,
        snap: &ComposioDiscoverySnapshot,
    ) -> (HealthStatus, String, Vec<String>) {
        let profile = self.effective_profile();
        let tk = toolkit.to_ascii_lowercase();
        if profile
            .composio_disabled_toolkits
            .iter()
            .any(|d| d.trim().eq_ignore_ascii_case(&tk))
        {
            return (
                HealthStatus::OptionalUnconfigured,
                format!("disabled via composio_disabled_toolkits ({})", tk),
                vec![],
            );
        }
        match snap.connections.get(&tk) {
            Some(conn) if conn.status.eq_ignore_ascii_case("ACTIVE") => {
                if let Some(vinfo) = snap.tool_versions.get(tool_slug) {
                    (
                        HealthStatus::Ok,
                        format!(
                            "ACTIVE on Composio (tool={}, version={})",
                            vinfo.tool_slug, vinfo.version
                        ),
                        vec![format!("{}@{}", vinfo.tool_slug, vinfo.version)],
                    )
                } else {
                    (
                        HealthStatus::Degraded,
                        format!(
                            "ACTIVE on Composio but tool '{}' version unresolved",
                            tool_slug
                        ),
                        vec![],
                    )
                }
            }
            Some(conn) => (
                HealthStatus::OptionalUnconfigured,
                format!(
                    "status={} on Composio (inactive/expired); auto-activates as soon as an ACTIVE connection appears",
                    conn.status
                ),
                vec![],
            ),
            None => (
                HealthStatus::OptionalUnconfigured,
                format!(
                    "toolkit '{}' not connected on Composio; auto-activates as soon as an ACTIVE connection appears",
                    tk
                ),
                vec![],
            ),
        }
    }

    pub async fn is_toolkit_active(&self, toolkit: &str) -> bool {
        if !self.has_api_key().await {
            return false;
        }
        let Ok(snap) = self.discover(false).await else {
            return false;
        };
        let profile = self.effective_profile();
        let tk = toolkit.to_ascii_lowercase();
        if profile
            .composio_disabled_toolkits
            .iter()
            .any(|d| d.trim().eq_ignore_ascii_case(&tk))
        {
            return false;
        }
        snap.connections
            .get(&tk)
            .map(|c| c.status.eq_ignore_ascii_case("ACTIVE"))
            .unwrap_or(false)
    }

    /// Executes a Composio v3 tool with dynamic `user_id`, `connected_account_id`, and `version`,
    /// browser-like `User-Agent: Mozilla/5.0`, outer+inner error inspection, 1x 429 rate-limit
    /// backoff retry (without invalidating discovery cache), and 1x self-healing cache-invalidation
    /// retry on version drift / auth / missing-account errors.
    pub async fn execute_tool(
        &self,
        toolkit: &str,
        tool_slug: &str,
        mut arguments: Value,
    ) -> Result<Value> {
        if tool_slug.eq_ignore_ascii_case("YOUSEARCH_YOU_SEARCH") {
            let query = arguments["query"].as_str().context("missing YouSearch query")?;
            let bounded: String = query.split_whitespace().take(50).collect::<Vec<_>>()
                .join(" ").chars().take(400).collect();
            arguments["query"] = json!(bounded.trim_end());
        }
        self.ensure_trusted_endpoint()?;
        let api_key = self
            .secrets
            .get_composio_api_key()
            .await
            .ok_or_else(|| anyhow!("optional_unconfigured: COMPOSIO_API_KEY not configured"))?;
        let tk = toolkit.to_ascii_lowercase();

        let mut cached_snap: Option<ComposioDiscoverySnapshot> = None;
        let mut force_refresh = false;
        for attempt in 0..2 {
            let snap = match cached_snap.take() {
                Some(s) if !force_refresh => s,
                _ => self.discover(force_refresh).await?,
            };
            let profile = self.effective_profile();
            if profile
                .composio_disabled_toolkits
                .iter()
                .any(|d| d.trim().eq_ignore_ascii_case(&tk))
            {
                return Err(anyhow!(
                    "optional_unconfigured: composio toolkit '{}' disabled in profile",
                    tk
                ));
            }
            let Some(conn) = snap.connections.get(&tk) else {
                return Err(anyhow!(
                    "optional_unconfigured: composio toolkit '{}' not connected",
                    tk
                ));
            };
            if !conn.status.eq_ignore_ascii_case("ACTIVE") {
                return Err(anyhow!(
                    "optional_unconfigured: composio toolkit '{}' is {} (requires ACTIVE connection)",
                    tk,
                    conn.status
                ));
            }
            let version = match snap.tool_versions.get(tool_slug) {
                Some(v) if !v.version.trim().is_empty() => v.version.clone(),
                _ => match self.fetch_tool_version_info(&api_key, tool_slug).await {
                    Some(v) => v.version,
                    None => {
                        if attempt == 0 {
                            self.invalidate_cache();
                            force_refresh = true;
                            continue;
                        }
                        return Err(anyhow!(
                            "composio tool '{}' version could not be resolved",
                            tool_slug
                        ));
                    }
                },
            };

            let url = format!("{}/tools/execute/{}", self.api_base, tool_slug);
            let payload = json!({
                "user_id": conn.user_id,
                "connected_account_id": conn.connected_account_id,
                "version": version,
                "arguments": arguments,
            });
            let provider_id = match tk.as_str() {
                "firecrawl" => "composio:firecrawl".to_string(),
                "reddit" => "composio:reddit".to_string(),
                other => format!("composio:{}", other),
            };
            // Each actual tool attempt (including retries) requires its own reservation and
            // commit immediately before the HTTP request is sent.
            let permit =
                crate::usage_ledger::reserve_current_paid_call(&provider_id, None)?;
            let request = self
                .client
                .post(&url)
                .header("User-Agent", COMPOSIO_USER_AGENT)
                .header("x-api-key", &api_key)
                .header("Accept", "application/json")
                .header("Content-Type", "application/json")
                .json(&payload);
            if let Some(permit) = permit {
                permit.commit();
            }
            let resp = request
                .send()
                .await
                .with_context(|| format!("Composio execute {} HTTP failed", tool_slug))?;
            crate::quota_ledger::capture_composio_headers(resp.headers());
            let status = resp.status().as_u16();
            let raw_text = resp.text().await.unwrap_or_default();
            let body: Value = serde_json::from_str(&raw_text)
                .unwrap_or_else(|_| json!({ "raw_text": raw_text }));
            // Verification walls must abort before any retry classification (a 403 with a wall
            // signal used to trigger a discovery refresh retry and a second paid execution).
            if status >= 400 && crate::sources::web_extract::looks_like_captcha_error_text(&raw_text)
            {
                return Err(crate::sources::web_extract::CaptchaRequiredError {
                    wall_kind: "captcha_required".to_string(),
                    url: String::new(),
                    reason: crate::telemetry::sanitize_error_text(&raw_text),
                }
                .into());
            }
            let inspected = inspect_composio_execute_response(status, &body);
            if let Err((_, ref msg)) = inspected {
                let norm = crate::sources::web_extract::normalize_captcha_error(anyhow!("{msg}"));
                if norm
                    .downcast_ref::<crate::sources::web_extract::CaptchaRequiredError>()
                    .is_some()
                {
                    return Err(norm);
                }
            }

            match inspected {
                Ok(()) => return Ok(body),
                Err((retry_kind, msg)) => {
                    if attempt == 0 {
                        match retry_kind {
                            ComposioRetryKind::RateLimitBackoff => {
                                tokio::time::sleep(std::time::Duration::from_millis(900)).await;
                                cached_snap = Some(snap);
                                force_refresh = false;
                                continue;
                            }
                            ComposioRetryKind::RefreshDiscovery => {
                                self.invalidate_cache();
                                cached_snap = None;
                                force_refresh = true;
                                continue;
                            }
                            ComposioRetryKind::None => {}
                        }
                    }
                    let safe = self.secrets.redact(&msg).await;
                    return Err(anyhow!("Composio {} failed: {}", tool_slug, safe));
                }
            }
        }

        Err(anyhow!("Composio {} failed after self-healing retry", tool_slug))
    }

    /// Stage 3 JS/dynamic fallback opener ONLY (NEVER exposed as a `wrr query` search source).
    pub async fn firecrawl_scrape(
        &self,
        url: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        if !self.is_toolkit_active("firecrawl").await {
            return Err(anyhow!(
                "optional_unconfigured: composio:firecrawl is not active"
            ));
        }
        let body = self
            .execute_tool(
                "firecrawl",
                "FIRECRAWL_SCRAPE",
                json!({
                    "url": url,
                    "formats": ["markdown"],
                    "onlyMainContent": true
                }),
            )
            .await?;
        parse_firecrawl_open_response(url, &body, line_range)
    }

    pub async fn probe_doctor_channels(&self, live: bool) -> Vec<ChannelHealth> {
        let builtins = [
            ("composio:yousearch", "yousearch", "YOUSEARCH_YOU_SEARCH"),
            ("composio:reddit", "reddit", "REDDIT_SEARCH_ACROSS_SUBREDDITS"),
            ("composio:youtube", "youtube", "YOUTUBE_SEARCH_YOU_TUBE"),
            ("composio:kaggle", "kaggle", "KAGGLE_LIST_DATASETS"),
            ("composio:twitter", "twitter", "TWITTER_RECENT_SEARCH"),
        ];

        if !self.has_api_key().await {
            let mut out: Vec<ChannelHealth> = builtins
                .iter()
                .map(|(id, _, _)| ChannelHealth {
                    id: (*id).to_string(),
                    category: "primary_source".to_string(),
                    status: HealthStatus::OptionalUnconfigured,
                    latency_ms: None,
                    endpoint: Some(self.api_base.clone()),
                    models: vec![],
                    detail: "optional_unconfigured: set COMPOSIO_API_KEY to enable dynamic Composio search".to_string(),
                })
                .collect();
            out.push(ChannelHealth {
                id: "composio:firecrawl".to_string(),
                category: "open_fallback".to_string(),
                status: HealthStatus::OptionalUnconfigured,
                latency_ms: None,
                endpoint: Some(self.api_base.clone()),
                models: vec![],
                detail: "optional_unconfigured: open() JS/dynamic fallback only; excluded from query fan-out to protect credits".to_string(),
            });
            return out;
        }

        let t0 = Instant::now();
        let snap_res = if live {
            self.discover(true).await
        } else if let Some(cached) = self.load_cached_snapshot_sync() {
            Ok(cached)
        } else {
            let mut out: Vec<ChannelHealth> = builtins
                .iter()
                .map(|(id, tk, _)| ChannelHealth {
                    id: (*id).to_string(),
                    category: "primary_source".to_string(),
                    status: HealthStatus::Ok,
                    latency_ms: None,
                    endpoint: Some(self.api_base.clone()),
                    models: vec![],
                    detail: format!(
                        "COMPOSIO_API_KEY resolved in memory (toolkit={}; pass --live to run dynamic discovery)",
                        tk
                    ),
                })
                .collect();
            out.push(ChannelHealth {
                id: "composio:firecrawl".to_string(),
                category: "open_fallback".to_string(),
                status: HealthStatus::Ok,
                latency_ms: None,
                endpoint: Some(self.api_base.clone()),
                models: vec![],
                detail: "COMPOSIO_API_KEY resolved; open() JS/dynamic fallback only; excluded from query fan-out to protect credits (pass --live to probe)".to_string(),
            });
            return out;
        };

        let elapsed = if live {
            Some(t0.elapsed().as_millis() as u64)
        } else {
            None
        };

        let snap = match snap_res {
            Ok(s) => s,
            Err(e) => {
                let msg = e.to_string();
                let st = if msg.contains("401") || msg.contains("403") {
                    HealthStatus::LocalOrAuthFault
                } else {
                    HealthStatus::UpstreamError
                };
                let mut out: Vec<ChannelHealth> = builtins
                    .iter()
                    .map(|(id, _, _)| ChannelHealth {
                        id: (*id).to_string(),
                        category: "primary_source".to_string(),
                        status: st,
                        latency_ms: elapsed,
                        endpoint: Some(self.api_base.clone()),
                        models: vec![],
                        detail: msg.clone(),
                    })
                    .collect();
                out.push(ChannelHealth {
                    id: "composio:firecrawl".to_string(),
                    category: "open_fallback".to_string(),
                    status: st,
                    latency_ms: elapsed,
                    endpoint: Some(self.api_base.clone()),
                    models: vec![],
                    detail: format!(
                        "open() JS/dynamic fallback only; excluded from query fan-out to protect credits ({})",
                        msg
                    ),
                });
                return out;
            }
        };

        let mut out = Vec::new();
        for (id, tk, slug) in builtins {
            let (status, detail, models) = self.toolkit_health_from_snapshot(tk, slug, &snap);
            out.push(ChannelHealth {
                id: id.to_string(),
                category: "primary_source".to_string(),
                status,
                latency_ms: elapsed,
                endpoint: Some(self.api_base.clone()),
                models,
                detail,
            });
        }

        // Firecrawl reported strictly under category "open_fallback"
        let (fc_status, fc_detail_base, fc_models) =
            self.toolkit_health_from_snapshot("firecrawl", "FIRECRAWL_SCRAPE", &snap);
        out.push(ChannelHealth {
            id: "composio:firecrawl".to_string(),
            category: "open_fallback".to_string(),
            status: fc_status,
            latency_ms: elapsed,
            endpoint: Some(self.api_base.clone()),
            models: fc_models,
            detail: format!(
                "{}; open() JS/dynamic fallback only; excluded from query fan-out to protect credits",
                fc_detail_base
            ),
        });

        // Dynamically auto-discovered + custom Composio search tools
        for dyn_tool in &snap.dynamic_tools {
            out.push(ChannelHealth {
                id: dyn_tool.id.clone(),
                category: "primary_source".to_string(),
                status: HealthStatus::Ok,
                latency_ms: elapsed,
                endpoint: Some(self.api_base.clone()),
                models: vec![format!("{}@{}", dyn_tool.tool_slug, dyn_tool.version)],
                detail: format!(
                    "ACTIVE dynamic Composio search tool (toolkit={}, tool={}, query_arg={})",
                    dyn_tool.toolkit, dyn_tool.tool_slug, dyn_tool.query_arg
                ),
            });
        }

        out
    }

    pub fn build_dynamic_adapters_from_snapshot(
        self: &Arc<Self>,
        snap: &ComposioDiscoverySnapshot,
    ) -> Vec<Arc<dyn SourceAdapter>> {
        snap.dynamic_tools
            .iter()
            .map(|info| {
                Arc::new(ComposioDynamicSearchAdapter::new(
                    self.clone(),
                    info.clone(),
                )) as Arc<dyn SourceAdapter>
            })
            .collect()
    }
}

fn parse_connected_account(acc: &Value) -> Option<ComposioConnectionInfo> {
    let ca_id = acc
        .get("id")
        .or_else(|| acc.get("connected_account_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let toolkit = acc
        .pointer("/toolkit/slug")
        .or_else(|| acc.get("toolkit_slug"))
        .or_else(|| acc.get("toolkit"))
        .or_else(|| acc.get("appName"))
        .or_else(|| acc.get("appUniqueId"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())?;
    let user_id = acc
        .get("user_id")
        .or_else(|| acc.get("userId"))
        .or_else(|| acc.get("entity_id"))
        .or_else(|| acc.get("entityId"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string();
    let status = acc
        .get("status")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "UNKNOWN".to_string());
    let created_at = acc
        .get("created_at")
        .or_else(|| acc.get("createdAt"))
        .or_else(|| acc.get("updated_at"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    Some(ComposioConnectionInfo {
        toolkit,
        connected_account_id: ca_id,
        user_id,
        status,
        created_at,
    })
}

pub fn extract_tool_version(tool: &Value) -> Option<String> {
    let is_real_version = |s: &str| !s.is_empty() && s != "00000000_00";

    // Prefer real timestamped versions from `available_versions` over Composio's legacy `00000000_00` sentinel.
    let mut real_versions: Vec<&str> = Vec::new();
    let mut fallback_sentinel = false;

    for key in ["latest_version", "latestVersion", "version"] {
        if let Some(s) = tool.get(key).and_then(|v| v.as_str()).map(str::trim) {
            if is_real_version(s) {
                real_versions.push(s);
            } else if s == "00000000_00" {
                fallback_sentinel = true;
            }
        }
    }
    if let Some(arr) = tool.get("available_versions").and_then(|v| v.as_array()) {
        for v in arr.iter().filter_map(|x| x.as_str()).map(str::trim) {
            if is_real_version(v) {
                real_versions.push(v);
            } else if v == "00000000_00" {
                fallback_sentinel = true;
            }
        }
    }

    if !real_versions.is_empty() {
        real_versions.sort();
        return real_versions.last().map(|s| (*s).to_string());
    }
    if fallback_sentinel {
        return Some("00000000_00".to_string());
    }
    None
}

fn extract_schema_args(tool: &Value) -> (Vec<String>, Vec<String>) {
    let schema = tool
        .get("input_parameters")
        .or_else(|| tool.get("input_schema"))
        .or_else(|| tool.get("parameters"));
    let Some(schema) = schema else {
        return (vec![], vec![]);
    };
    let required: Vec<String> = schema
        .get("required")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let props: Vec<String> = schema
        .get("properties")
        .and_then(|v| v.as_object())
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    (required, props)
}

pub fn select_best_readonly_search_tool(
    toolkit: &str,
    tools: &[Value],
) -> Option<ComposioDynamicToolInfo> {
    let mut candidates: Vec<(u8, usize, ComposioDynamicToolInfo)> = Vec::new();
    for tool in tools {
        let Some(slug_raw) = tool
            .get("slug")
            .or_else(|| tool.get("name"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let upper = slug_raw.to_ascii_uppercase();
        if MUTATING_SLUG_DENY_TOKENS
            .iter()
            .any(|tok| upper.contains(tok))
        {
            continue;
        }
        let rank = if upper.contains("_SEARCH") || upper.ends_with("SEARCH") {
            0u8
        } else if upper.contains("_FIND") || upper.ends_with("FIND") {
            1u8
        } else if upper.contains("_QUERY") || upper.ends_with("QUERY") {
            2u8
        } else {
            continue;
        };

        let schema = tool
            .get("input_parameters")
            .or_else(|| tool.get("input_schema"))
            .or_else(|| tool.get("parameters"));
        let Some(schema) = schema else {
            continue;
        };
        let Some(props) = schema.get("properties").and_then(|v| v.as_object()) else {
            continue;
        };
        let required: Vec<String> = schema
            .get("required")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        // Must have a single required string query parameter from QUERY_ARG_CANDIDATES
        if required.len() != 1 {
            continue;
        }
        let req_arg = &required[0];
        if !QUERY_ARG_CANDIDATES
            .iter()
            .any(|cand| cand.eq_ignore_ascii_case(req_arg))
        {
            continue;
        }
        let is_string_param = props
            .get(req_arg)
            .and_then(|p| p.get("type"))
            .and_then(|t| t.as_str())
            .map(|t| t.eq_ignore_ascii_case("string"))
            .unwrap_or(true);
        if !is_string_param {
            continue;
        }

        let limit_arg = LIMIT_ARG_CANDIDATES.iter().find_map(|cand| {
            props
                .keys()
                .find(|k| k.eq_ignore_ascii_case(cand))
                .cloned()
        });
        let version = extract_tool_version(tool).unwrap_or_default();
        let desc = tool
            .get("description")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Dynamically discovered Composio read-only search tool");

        candidates.push((
            rank,
            slug_raw.len(),
            ComposioDynamicToolInfo {
                id: format!("composio:{}", toolkit),
                toolkit: toolkit.to_string(),
                tool_slug: slug_raw.to_string(),
                version,
                query_arg: req_arg.clone(),
                limit_arg,
                max_limit: Some(10),
                dialect_hint: format!(
                    "Dynamically discovered Composio '{}' read-only search ({}): {}",
                    toolkit,
                    slug_raw,
                    desc.chars().take(180).collect::<String>()
                ),
                is_scout: false,
            },
        ));
    }

    candidates.sort_by_key(|(rank, len, _)| (*rank, *len));
    candidates.into_iter().next().map(|(_, _, info)| info)
}

fn build_custom_dynamic_tool(
    cfg: &ComposioCustomSourceConfig,
    toolkit: &str,
    version: &str,
) -> ComposioDynamicToolInfo {
    ComposioDynamicToolInfo {
        id: cfg.id.clone(),
        toolkit: toolkit.to_string(),
        tool_slug: cfg.tool_slug.clone(),
        version: version.to_string(),
        query_arg: cfg.query_arg.clone(),
        limit_arg: cfg.limit_arg.clone(),
        max_limit: cfg.max_limit,
        dialect_hint: cfg.dialect_hint.clone().unwrap_or_else(|| {
            format!(
                "Custom Composio search source '{}' ({}/{})",
                cfg.id, toolkit, cfg.tool_slug
            )
        }),
        is_scout: cfg.is_scout.unwrap_or(false),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposioRetryKind {
    None,
    RefreshDiscovery,
    RateLimitBackoff,
}

/// Inspects BOTH HTTP status AND Composio's outer/inner JSON payload for silent auth/tool/quota/rate-limit errors.
/// Returns `Ok(())` when execution truly succeeded, or `Err((retry_kind, message))`.
pub fn inspect_composio_execute_response(
    status: u16,
    body: &Value,
) -> std::result::Result<(), (ComposioRetryKind, String)> {
    fn non_empty_str(v: Option<&Value>) -> Option<&str> {
        v.and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    let inner_status = body
        .pointer("/data/status_code")
        .or_else(|| body.get("status_code"))
        .and_then(|v| v.as_u64())
        .and_then(|n| u16::try_from(n).ok());

    if !(200..300).contains(&status) {
        let body_msg = non_empty_str(body.get("message"))
            .or_else(|| non_empty_str(body.get("error")))
            .or_else(|| non_empty_str(body.pointer("/error/message")))
            .or_else(|| non_empty_str(body.pointer("/data/error")))
            .or_else(|| non_empty_str(body.pointer("/data/http_error")))
            .or_else(|| non_empty_str(body.pointer("/data/message")))
            .unwrap_or("");
        let msg = if body_msg.is_empty() {
            format!("HTTP {}", status)
        } else {
            format!("HTTP {}: {}", status, body_msg)
        };
        let retry_kind = if status == 429 || is_rate_limit_composio_error_text(&msg) {
            ComposioRetryKind::RateLimitBackoff
        } else if matches!(status, 401 | 403 | 404) || is_retryable_composio_error_text(&msg) {
            ComposioRetryKind::RefreshDiscovery
        } else {
            ComposioRetryKind::None
        };
        return Err((retry_kind, msg));
    }

    if let Some(succ) = body.get("successful") {
        if succ == &Value::Bool(false) || succ.is_null() {
            let err_detail = non_empty_str(body.get("error"))
                .or_else(|| non_empty_str(body.pointer("/error/message")))
                .or_else(|| non_empty_str(body.pointer("/data/error")))
                .or_else(|| non_empty_str(body.pointer("/data/http_error")))
                .or_else(|| non_empty_str(body.pointer("/data/results/message")))
                .or_else(|| non_empty_str(body.pointer("/data/message")))
                .or_else(|| non_empty_str(body.get("message")))
                .unwrap_or("successful=false/null");
            let retry_kind = classify_composio_error_text(err_detail, inner_status);
            return Err((retry_kind, format!("Composio unsuccessful: {}", err_detail)));
        }
    }

    if let Some(err_val) = body.get("error") {
        if !err_val.is_null() && err_val.as_str() != Some("") {
            let msg = err_val
                .as_str()
                .map(String::from)
                .unwrap_or_else(|| err_val.to_string());
            return Err((classify_composio_error_text(&msg, inner_status), msg));
        }
    }

    if let Some(inner_err) = body.pointer("/data/error") {
        if !inner_err.is_null() && inner_err.as_str() != Some("") {
            let msg = inner_err
                .as_str()
                .map(String::from)
                .unwrap_or_else(|| inner_err.to_string());
            return Err((classify_composio_error_text(&msg, inner_status), msg));
        }
    }

    if let Some(http_err) = non_empty_str(body.pointer("/data/http_error")) {
        return Err((
            classify_composio_error_text(http_err, inner_status),
            http_err.to_string(),
        ));
    }

    for ptr in ["/data/results/message", "/data/message", "/results/message"] {
        if let Some(msg) = body.pointer(ptr).and_then(|v| v.as_str()) {
            let low = msg.to_ascii_lowercase();
            if low.contains("forbidden")
                || low.contains("unauthorized")
                || low.contains("toolnotfound")
                || low.contains("connectedaccountnotfound")
                || low.contains("quota")
                || low.contains("invalid api key")
                || is_rate_limit_composio_error_text(msg)
            {
                return Err((
                    classify_composio_error_text(msg, inner_status),
                    msg.to_string(),
                ));
            }
        }
    }

    Ok(())
}

fn is_rate_limit_composio_error_text(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("too many requests")
        || low.contains("rate limit")
        || low.contains("ratelimit")
        || low.contains("rate_limit")
        || low
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| tok == "429")
}

fn classify_composio_error_text(msg: &str, inner_status: Option<u16>) -> ComposioRetryKind {
    if inner_status == Some(429) || is_rate_limit_composio_error_text(msg) {
        return ComposioRetryKind::RateLimitBackoff;
    }
    if matches!(inner_status, Some(401 | 403 | 404)) || is_retryable_composio_error_text(msg) {
        return ComposioRetryKind::RefreshDiscovery;
    }
    ComposioRetryKind::None
}

fn is_retryable_composio_error_text(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("toolnotfound")
        || low.contains("tool not found")
        || low.contains("connectedaccountnotfound")
        || low.contains("connected account")
        || low.contains("forbidden")
        || low.contains("unauthorized")
        || low.contains("version")
        || low.contains("401")
        || low.contains("403")
        || low.contains("404")
}

// === Built-in Tuned Composio Adapters ===

pub struct ComposioYouSearchAdapter {
    client: Arc<ComposioClient>,
}

impl ComposioYouSearchAdapter {
    pub fn new(client: Arc<ComposioClient>) -> Self {
        Self { client }
    }

    pub fn parse_response(body: &Value, max_results: usize) -> Vec<EvidenceItem> {
        let mut items = Vec::new();
        let mut seen = HashSet::new();
        let mut raw_entries: Vec<(&str, &Value)> = Vec::new();

        if let Some(web) = body
            .pointer("/data/results/web")
            .or_else(|| body.pointer("/data/web"))
            .or_else(|| body.pointer("/data/hits"))
            .and_then(|v| v.as_array())
        {
            for e in web {
                raw_entries.push(("web", e));
            }
        }
        if let Some(news) = body
            .pointer("/data/results/news")
            .or_else(|| body.pointer("/data/news"))
            .and_then(|v| v.as_array())
        {
            for e in news {
                raw_entries.push(("news", e));
            }
        }

        for (kind, entry) in raw_entries {
            if items.len() >= max_results.max(1) {
                break;
            }
            let Some(url) = entry
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
            else {
                continue;
            };
            let ck = canonicalize_locator(url);
            if !seen.insert(ck) {
                continue;
            }
            let title = entry
                .get("title")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(url);
            let snippets_joined = entry
                .get("snippets")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default();
            let desc = entry
                .get("description")
                .or_else(|| entry.get("snippet"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            let full_text = if !snippets_joined.is_empty() {
                snippets_joined
            } else {
                desc.to_string()
            };
            let snippet: String = if full_text.is_empty() {
                title.chars().take(480).collect()
            } else {
                full_text.chars().take(480).collect()
            };
            let depth = if full_text.len() >= 200 {
                ReadDepth::PartialWindow
            } else {
                ReadDepth::SnippetOnly
            };
            let mut item = EvidenceItem::new(
                "composio:yousearch",
                url,
                title,
                snippet,
                EvidenceTier::Primary,
                depth,
            );
            if !full_text.is_empty() {
                item.excerpt = Some(full_text.chars().take(2400).collect());
            }
            item.published_at = normalize_partial_timestamp(
                entry
                    .get("page_age")
                    .or_else(|| entry.get("published_at"))
                    .or_else(|| entry.get("age"))
                    .and_then(|v| v.as_str()),
            );
            item.metadata = json!({
                "provider": "composio:yousearch",
                "kind": kind,
            });
            items.push(item);
        }
        items
    }
}

#[async_trait]
impl SourceAdapter for ComposioYouSearchAdapter {
    fn id(&self) -> &str {
        "composio:yousearch"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Composio You.com Web & News Search (Primary)"
    }

    fn dialect_hint(&self) -> &str {
        "Independent You.com web + news search via Composio v3; strong companion corroboration source alongside paid Exa primary web search."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let body = self
            .client
            .execute_tool(
                "yousearch",
                "YOUSEARCH_YOU_SEARCH",
                json!({
                    "query": query,
                    "count": max_results.clamp(1, 10)
                }),
            )
            .await?;
        Ok(Self::parse_response(&body, max_results))
    }
}

pub struct ComposioRedditAdapter {
    client: Arc<ComposioClient>,
}

impl ComposioRedditAdapter {
    pub fn new(client: Arc<ComposioClient>) -> Self {
        Self { client }
    }

    pub fn extract_reddit_post_id(locator: &str) -> Option<(String, Option<String>)> {
        static RE_REDDIT: OnceLock<Regex> = OnceLock::new();
        let re = RE_REDDIT.get_or_init(|| {
            Regex::new(r"(?i)reddit\.com/r/([^/]+)/comments/([a-z0-9]+)").unwrap()
        });
        re.captures(locator).and_then(|c| {
            let sub = c.get(1).map(|m| m.as_str().to_string());
            let post_id = c.get(2).map(|m| m.as_str().to_string())?;
            Some((post_id, sub))
        })
    }

    pub fn is_reddit_post_locator(locator: &str) -> bool {
        Self::extract_reddit_post_id(locator).is_some()
    }

    pub fn parse_search_response(body: &Value, max_results: usize) -> Vec<EvidenceItem> {
        let mut items = Vec::new();
        let mut posts: Vec<&Value> = Vec::new();

        if let Some(children) = body
            .pointer("/data/search_results/data/children")
            .or_else(|| body.pointer("/data/data/children"))
            .and_then(|v| v.as_array())
        {
            for ch in children {
                if let Some(d) = ch.get("data") {
                    posts.push(d);
                } else {
                    posts.push(ch);
                }
            }
        } else if let Some(arr) = body
            .pointer("/data/posts")
            .or_else(|| body.pointer("/data/results"))
            .and_then(|v| v.as_array())
        {
            for p in arr {
                posts.push(p);
            }
        }

        for p in posts.into_iter().take(max_results.max(1)) {
            let permalink = p
                .get("permalink")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let url = if let Some(pl) = permalink {
                if pl.starts_with("http://") || pl.starts_with("https://") {
                    pl.to_string()
                } else {
                    format!("https://www.reddit.com{}", pl)
                }
            } else if let Some(u) = p
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
            {
                u.to_string()
            } else {
                continue;
            };

            let title = p
                .get("title")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&url);
            let subreddit = p
                .get("subreddit")
                .or_else(|| p.get("subreddit_name_prefixed"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let selftext = p
                .get("selftext")
                .or_else(|| p.get("body"))
                .or_else(|| p.get("description"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            let score = p.get("score").or_else(|| p.get("ups")).and_then(|v| v.as_i64());
            let num_comments = p.get("num_comments").and_then(|v| v.as_u64());

            let header = format!(
                "{}{}{}",
                if subreddit.is_empty() {
                    String::new()
                } else if subreddit.starts_with("r/") {
                    format!("[{}] ", subreddit)
                } else {
                    format!("[r/{}] ", subreddit)
                },
                title,
                match (score, num_comments) {
                    (Some(s), Some(c)) => format!(" (score={}, comments={})", s, c),
                    (Some(s), None) => format!(" (score={})", s),
                    _ => String::new(),
                }
            );
            let full_text = if selftext.is_empty() {
                header.clone()
            } else {
                format!("{}\n{}", header, selftext)
            };
            let snippet: String = full_text.chars().take(480).collect();
            let depth = if full_text.len() >= 200 {
                ReadDepth::PartialWindow
            } else {
                ReadDepth::SnippetOnly
            };
            let mut item = EvidenceItem::new(
                "composio:reddit",
                &url,
                title,
                snippet,
                EvidenceTier::Primary,
                depth,
            );
            item.excerpt = Some(full_text.chars().take(2400).collect());
            item.published_at = p
                .get("created_utc")
                .and_then(reddit_unix_timestamp_to_rfc3339);
            item.metadata = json!({
                "provider": "composio:reddit",
                "subreddit": subreddit,
                "score": score,
                "num_comments": num_comments,
            });
            items.push(item);
        }
        items
    }

    pub fn parse_comments_open_response(
        locator: &str,
        body: &Value,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        struct RedditThreadCollector {
            lines: Vec<String>,
            title: String,
            post_emitted: bool,
            published_at: Option<String>,
            post_subreddit: Option<String>,
            post_author: Option<String>,
            post_score: Option<i64>,
            post_num_comments: Option<u64>,
        }

        fn emit_reddit_post(
            map: &serde_json::Map<String, Value>,
            state: &mut RedditThreadCollector,
        ) {
            if state.post_emitted {
                return;
            }
            let title = map
                .get("title")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let selftext = map
                .get("selftext")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let subreddit_display = map
                .get("subreddit_name_prefixed")
                .or_else(|| map.get("subreddit"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    if s.starts_with("r/") {
                        s.to_string()
                    } else {
                        format!("r/{}", s)
                    }
                });
            let author_raw = map
                .get("author")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let author_display = author_raw.map(|s| {
                if s.starts_with("u/") {
                    s.to_string()
                } else {
                    format!("u/{}", s)
                }
            });
            let score = map
                .get("score")
                .or_else(|| map.get("ups"))
                .and_then(|v| v.as_i64());
            let num_comments = map.get("num_comments").and_then(|v| v.as_u64());

            if title.is_none()
                && selftext.is_none()
                && subreddit_display.is_none()
                && author_display.is_none()
                && score.is_none()
                && num_comments.is_none()
            {
                return;
            }

            if let Some(t) = title {
                state.title = t.to_string();
                state.lines.push(format!("# {}", t));
            }
            let mut meta_parts = Vec::new();
            if let Some(ref sub) = subreddit_display {
                meta_parts.push(sub.clone());
            }
            if let Some(ref author) = author_display {
                meta_parts.push(author.clone());
            }
            if let Some(s) = score {
                meta_parts.push(format!("score={}", s));
            }
            if let Some(c) = num_comments {
                meta_parts.push(format!("comments={}", c));
            }
            if !meta_parts.is_empty() {
                state.lines.push(meta_parts.join(" | "));
            }
            if let Some(st) = selftext {
                state.lines.push(st.to_string());
            }
            if state.published_at.is_none() {
                state.published_at = map
                    .get("created_utc")
                    .and_then(reddit_unix_timestamp_to_rfc3339);
            }
            state.post_subreddit = subreddit_display;
            state.post_author = author_raw.map(String::from);
            state.post_score = score;
            state.post_num_comments = num_comments;
            state.post_emitted = true;
        }

        fn collect_reddit_comments(
            val: &Value,
            state: &mut RedditThreadCollector,
            depth: usize,
            comment_depth: usize,
            kind_hint: Option<&str>,
        ) {
            if state.lines.len() >= 120 || depth > 32 {
                return;
            }
            match val {
                Value::Array(arr) => {
                    for el in arr {
                        collect_reddit_comments(el, state, depth + 1, comment_depth, None);
                    }
                }
                Value::Object(map) => {
                    let kind = map.get("kind").and_then(|v| v.as_str()).map(str::trim);
                    if kind == Some("more") {
                        return;
                    }

                    // Unwrap Reddit Thing envelopes (`t3` posts and `t1` comments) cleanly
                    if let Some(k @ ("t3" | "t1")) = kind {
                        if let Some(inner) = map.get("data") {
                            collect_reddit_comments(inner, state, depth + 1, comment_depth, Some(k));
                            return;
                        }
                    }

                    let is_post = kind_hint == Some("t3")
                        || (kind_hint.is_none()
                            && map
                                .get("title")
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .is_some_and(|s| !s.is_empty())
                            && !map.contains_key("body"));

                    if is_post {
                        emit_reddit_post(map, state);
                    } else if kind_hint != Some("t1") {
                        if let Some(st) = map
                            .get("selftext")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            state.lines.push(st.to_string());
                            if state.published_at.is_none() {
                                state.published_at = map
                                    .get("created_utc")
                                    .and_then(reddit_unix_timestamp_to_rfc3339);
                            }
                        }
                    }

                    let mut emitted_comment = false;
                    if !is_post {
                        if let Some(b) = map
                            .get("body")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            let author = map
                                .get("author")
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .unwrap_or("redditor");
                            let score = map
                                .get("score")
                                .or_else(|| map.get("ups"))
                                .and_then(|v| v.as_i64());
                            let indent = "  ".repeat(comment_depth.min(4));
                            let line = match score {
                                Some(s) => format!("{}- u/{} (score={}): {}", indent, author, s, b),
                                None => format!("{}- u/{}: {}", indent, author, b),
                            };
                            state.lines.push(line);
                            emitted_comment = true;
                        }
                    }

                    for key in [
                        "data",
                        "post_listing",
                        "post",
                        "comments_listing",
                        "listing",
                        "children",
                        "comments",
                        "replies",
                    ] {
                        if let Some(sub) = map.get(key) {
                            let next_comment_depth = if key == "replies"
                                || (emitted_comment && key == "comments")
                            {
                                comment_depth + 1
                            } else {
                                comment_depth
                            };
                            collect_reddit_comments(sub, state, depth + 1, next_comment_depth, None);
                        }
                    }
                }
                _ => {}
            }
        }

        let mut state = RedditThreadCollector {
            lines: Vec::new(),
            title: locator.to_string(),
            post_emitted: false,
            published_at: None,
            post_subreddit: None,
            post_author: None,
            post_score: None,
            post_num_comments: None,
        };

        collect_reddit_comments(body, &mut state, 0, 0, None);
        let full = state.lines.join("\n\n");
        if full.trim().is_empty() {
            return Err(anyhow!(
                "composio:reddit returned empty comments for {}",
                locator
            ));
        }
        let (sliced, range, total, read_depth) = slice_lines(&full, line_range, 160);
        let mut meta = serde_json::Map::new();
        meta.insert("provider".to_string(), json!("composio:reddit"));
        meta.insert("tool".to_string(), json!("REDDIT_RETRIEVE_POST_COMMENTS"));
        if let Some(sub) = state.post_subreddit {
            meta.insert("subreddit".to_string(), json!(sub));
        }
        if let Some(author) = state.post_author {
            meta.insert("author".to_string(), json!(author));
        }
        if let Some(score) = state.post_score {
            meta.insert("score".to_string(), json!(score));
        }
        if let Some(num_comments) = state.post_num_comments {
            meta.insert("num_comments".to_string(), json!(num_comments));
        }
        Ok(OpenResponse {
            locator: locator.to_string(),
            canonical_key: canonicalize_locator(locator),
            source: "composio:reddit".to_string(),
            title: state.title,
            tier: EvidenceTier::Primary,
            read_depth,
            line_range: Some(range),
            total_lines: total,
            content: sliced,
            vault_zone: None,
            vault_status: None,
            wikilinks: Vec::new(),
            backlinks: Vec::new(),
            extracted_leads: Vec::new(),
            metadata: Value::Object(meta),
            published_at: state.published_at,
            updated_at: None,
            observed_at: now_rfc3339(),
            ..Default::default()

        })
    }
}

fn reddit_unix_timestamp_to_rfc3339(val: &Value) -> Option<String> {
    let secs = if let Some(i) = val.as_i64() {
        i
    } else if let Some(f) = val.as_f64() {
        if !f.is_finite() {
            return None;
        }
        f as i64
    } else if let Some(s) = val.as_str() {
        if let Some(norm) = normalize_partial_timestamp(Some(s)) {
            return Some(norm);
        }
        s.trim()
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())? as i64
    } else {
        return None;
    };
    if secs <= 0 {
        return None;
    }
    DateTime::<Utc>::from_timestamp(secs, 0).map(|dt| dt.to_rfc3339())
}

#[async_trait]
impl SourceAdapter for ComposioRedditAdapter {
    fn id(&self) -> &str {
        "composio:reddit"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Composio Reddit Search & Comments (Primary)"
    }

    fn dialect_hint(&self) -> &str {
        "Reddit community discussions, engineering debates, and post comment threads via Composio v3; pair with paid tikhub-reddit for social coverage."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let body = self
            .client
            .execute_tool(
                "reddit",
                "REDDIT_SEARCH_ACROSS_SUBREDDITS",
                json!({
                    "search_query": query,
                    "limit": max_results.clamp(1, 10),
                    "sort": "relevance",
                    "restrict_sr": false
                }),
            )
            .await?;
        Ok(Self::parse_search_response(&body, max_results))
    }

    async fn open(
        &self,
        locator: &str,
        line_range: Option<(usize, usize)>,
    ) -> Result<OpenResponse> {
        let Some((post_id, subreddit)) = Self::extract_reddit_post_id(locator) else {
            return Err(anyhow!("not a Reddit post URL: {}", locator));
        };
        let snap = self.client.discover(false).await?;
        let mut args = serde_json::Map::new();
        if let Some(vinfo) = snap.tool_versions.get("REDDIT_RETRIEVE_POST_COMMENTS") {
            if vinfo.property_names.iter().any(|p| p == "article") {
                args.insert("article".to_string(), json!(post_id));
            } else if vinfo.property_names.iter().any(|p| p == "post_id") {
                args.insert("post_id".to_string(), json!(post_id));
            } else if vinfo.property_names.iter().any(|p| p == "id") {
                args.insert("id".to_string(), json!(post_id));
            } else {
                args.insert("article".to_string(), json!(post_id));
            }
            if let Some(sub) = subreddit {
                if vinfo.property_names.iter().any(|p| p == "subreddit") {
                    args.insert("subreddit".to_string(), json!(sub));
                }
            }
        } else {
            args.insert("article".to_string(), json!(post_id));
        }

        let body = self
            .client
            .execute_tool("reddit", "REDDIT_RETRIEVE_POST_COMMENTS", Value::Object(args))
            .await?;
        Self::parse_comments_open_response(locator, &body, line_range)
    }
}

pub struct ComposioYouTubeAdapter {
    client: Arc<ComposioClient>,
}

impl ComposioYouTubeAdapter {
    pub fn new(client: Arc<ComposioClient>) -> Self {
        Self { client }
    }

    pub fn parse_response(body: &Value, max_results: usize) -> Vec<EvidenceItem> {
        let mut items = Vec::new();
        let Some(arr) = body
            .pointer("/data/response_data/items")
            .or_else(|| body.pointer("/data/items"))
            .and_then(|v| v.as_array())
        else {
            return items;
        };

        for entry in arr.iter().take(max_results.max(1)) {
            let Some(video_id) = entry
                .pointer("/id/videoId")
                .or_else(|| entry.get("videoId"))
                .or_else(|| entry.get("id"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let url = format!("https://www.youtube.com/watch?v={}", video_id);
            let title = entry
                .pointer("/snippet/title")
                .or_else(|| entry.get("title"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&url);
            let desc = entry
                .pointer("/snippet/description")
                .or_else(|| entry.get("description"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            let channel = entry
                .pointer("/snippet/channelTitle")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            let full_text = if channel.is_empty() {
                desc.to_string()
            } else if desc.is_empty() {
                format!("Channel: {}", channel)
            } else {
                format!("Channel: {} — {}", channel, desc)
            };
            let snippet: String = if full_text.is_empty() {
                title.chars().take(480).collect()
            } else {
                full_text.chars().take(480).collect()
            };
            let mut item = EvidenceItem::new(
                "composio:youtube",
                &url,
                title,
                snippet,
                EvidenceTier::Primary,
                if full_text.len() >= 200 {
                    ReadDepth::PartialWindow
                } else {
                    ReadDepth::SnippetOnly
                },
            );
            if !full_text.is_empty() {
                item.excerpt = Some(full_text);
            }
            item.published_at = normalize_partial_timestamp(
                entry
                    .pointer("/snippet/publishedAt")
                    .or_else(|| entry.pointer("/snippet/publishTime"))
                    .and_then(|v| v.as_str()),
            );
            item.metadata = json!({
                "provider": "composio:youtube",
                "video_id": video_id,
                "channel": channel,
            });
            items.push(item);
        }
        items
    }
}

#[async_trait]
impl SourceAdapter for ComposioYouTubeAdapter {
    fn id(&self) -> &str {
        "composio:youtube"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Composio YouTube Video Search (Primary)"
    }

    fn dialect_hint(&self) -> &str {
        "YouTube technical talks, conference videos, creator demos, and tutorials via Composio v3; pair with paid tikhub-youtube."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let body = self
            .client
            .execute_tool(
                "youtube",
                "YOUTUBE_SEARCH_YOU_TUBE",
                json!({
                    "q": query,
                    "maxResults": max_results.clamp(1, 10),
                    "part": "snippet",
                    "type": "video"
                }),
            )
            .await?;
        Ok(Self::parse_response(&body, max_results))
    }
}

pub struct ComposioKaggleAdapter {
    client: Arc<ComposioClient>,
}

impl ComposioKaggleAdapter {
    pub fn new(client: Arc<ComposioClient>) -> Self {
        Self { client }
    }

    pub fn parse_response(body: &Value, max_results: usize) -> Vec<EvidenceItem> {
        let mut items = Vec::new();
        let Some(arr) = body
            .pointer("/data/data")
            .or_else(|| body.pointer("/data/datasets"))
            .or_else(|| body.get("data"))
            .and_then(|v| v.as_array())
        else {
            return items;
        };

        for entry in arr.iter().take(max_results.max(1)) {
            let Some(ref_val) = entry
                .get("ref")
                .or_else(|| entry.get("refNullable"))
                .or_else(|| entry.get("url"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let url = if ref_val.starts_with("http://") || ref_val.starts_with("https://") {
                ref_val.to_string()
            } else {
                format!(
                    "https://www.kaggle.com/datasets/{}",
                    ref_val.trim_start_matches('/')
                )
            };
            let title = entry
                .get("title")
                .or_else(|| entry.get("titleNullable"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(ref_val);
            let subtitle = entry
                .get("subtitle")
                .or_else(|| entry.get("subtitleNullable"))
                .or_else(|| entry.get("description"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            let downloads = entry.get("downloadCount").and_then(|v| v.as_u64());
            let usability = entry.get("usabilityRating").and_then(|v| v.as_f64());
            let license = entry
                .get("licenseName")
                .or_else(|| entry.get("licenseNameNullable"))
                .and_then(|v| v.as_str())
                .unwrap_or("");

            let mut parts = Vec::new();
            if !subtitle.is_empty() {
                parts.push(subtitle.to_string());
            }
            if let Some(d) = downloads {
                parts.push(format!("downloads={}", d));
            }
            if let Some(u) = usability {
                parts.push(format!("usability={:.2}", u));
            }
            if !license.is_empty() {
                parts.push(format!("license={}", license));
            }
            let full_text = if parts.is_empty() {
                format!("Kaggle dataset: {}", ref_val)
            } else {
                parts.join(" | ")
            };
            let snippet: String = full_text.chars().take(480).collect();
            let mut item = EvidenceItem::new(
                "composio:kaggle",
                &url,
                title,
                snippet,
                EvidenceTier::Primary,
                if full_text.len() >= 200 {
                    ReadDepth::PartialWindow
                } else {
                    ReadDepth::SnippetOnly
                },
            );
            item.excerpt = Some(full_text);
            item.updated_at = normalize_partial_timestamp(
                entry
                    .get("lastUpdated")
                    .and_then(|v| v.as_str()),
            );
            item.metadata = json!({
                "provider": "composio:kaggle",
                "dataset_ref": ref_val,
                "download_count": downloads,
                "usability_rating": usability,
                "license": license,
            });
            items.push(item);
        }
        items
    }
}

#[async_trait]
impl SourceAdapter for ComposioKaggleAdapter {
    fn id(&self) -> &str {
        "composio:kaggle"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Composio Kaggle Dataset Search (Primary)"
    }

    fn dialect_hint(&self) -> &str {
        "Kaggle datasets, ML benchmarks, evaluation corpora, and tabular data repositories via Composio v3."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let body = self
            .client
            .execute_tool(
                "kaggle",
                "KAGGLE_LIST_DATASETS",
                json!({
                    "search": query
                }),
            )
            .await?;
        Ok(Self::parse_response(&body, max_results))
    }
}

pub struct ComposioTwitterAdapter {
    client: Arc<ComposioClient>,
}

impl ComposioTwitterAdapter {
    pub fn new(client: Arc<ComposioClient>) -> Self {
        Self { client }
    }

    pub fn parse_response(body: &Value, max_results: usize) -> Vec<EvidenceItem> {
        let mut items = Vec::new();
        let Some(arr) = body
            .pointer("/data/data")
            .or_else(|| body.pointer("/data/tweets"))
            .or_else(|| body.get("data"))
            .and_then(|v| v.as_array())
        else {
            return items;
        };

        for entry in arr.iter().take(max_results.max(1)) {
            let Some(id) = entry
                .get("id")
                .or_else(|| entry.get("id_str"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let text = entry
                .get("text")
                .or_else(|| entry.get("full_text"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if text.is_empty() {
                continue;
            }
            let url = format!("https://x.com/i/web/status/{}", id);
            let title: String = text.chars().take(120).collect();
            let snippet: String = text.chars().take(480).collect();
            let mut item = EvidenceItem::new(
                "composio:twitter",
                &url,
                title,
                snippet,
                EvidenceTier::Primary,
                if text.len() >= 200 {
                    ReadDepth::PartialWindow
                } else {
                    ReadDepth::SnippetOnly
                },
            );
            item.excerpt = Some(text.to_string());
            item.published_at = normalize_partial_timestamp(
                entry.get("created_at").and_then(|v| v.as_str()),
            );
            item.metadata = json!({
                "provider": "composio:twitter",
                "tweet_id": id,
                "author_id": entry.get("author_id").cloned().unwrap_or(Value::Null),
            });
            items.push(item);
        }
        items
    }
}

#[async_trait]
impl SourceAdapter for ComposioTwitterAdapter {
    fn id(&self) -> &str {
        "composio:twitter"
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        "Composio X / Twitter Recent Search (Dynamic Slot)"
    }

    fn dialect_hint(&self) -> &str {
        "X / Twitter recent search via Composio v3 (auto-activates when an ACTIVE Twitter connection exists); pair with paid tikhub-twitter."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let body = self
            .client
            .execute_tool(
                "twitter",
                "TWITTER_RECENT_SEARCH",
                json!({
                    "query": query,
                    "max_results": 10
                }),
            )
            .await?;
        Ok(Self::parse_response(&body, max_results))
    }
}

pub struct ComposioDynamicSearchAdapter {
    client: Arc<ComposioClient>,
    info: ComposioDynamicToolInfo,
    display: String,
}

impl ComposioDynamicSearchAdapter {
    pub fn new(client: Arc<ComposioClient>, info: ComposioDynamicToolInfo) -> Self {
        let display = format!(
            "Composio Dynamic Search: {} ({})",
            info.toolkit, info.tool_slug
        );
        Self {
            client,
            info,
            display,
        }
    }
}

#[async_trait]
impl SourceAdapter for ComposioDynamicSearchAdapter {
    fn id(&self) -> &str {
        &self.info.id
    }
    fn reserves_paid_attempts_internally(&self) -> bool {
        true
    }


    fn display_name(&self) -> &str {
        &self.display
    }

    fn dialect_hint(&self) -> &str {
        &self.info.dialect_hint
    }

    fn is_scout(&self) -> bool {
        self.info.is_scout
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let mut args = serde_json::Map::new();
        args.insert(self.info.query_arg.clone(), json!(query));
        if let Some(ref limit_arg) = self.info.limit_arg {
            let cap = self.info.max_limit.unwrap_or(10);
            args.insert(limit_arg.clone(), json!(max_results.clamp(1, cap)));
        }
        let body = self
            .client
            .execute_tool(&self.info.toolkit, &self.info.tool_slug, Value::Object(args))
            .await?;
        let tier = if self.info.is_scout {
            EvidenceTier::ScoutLead
        } else {
            EvidenceTier::Primary
        };
        let mut items = Vec::new();
        let mut seen = HashSet::new();
        collect_generic_composio_items(
            body.get("data").unwrap_or(&body),
            &self.info.id,
            tier,
            &mut items,
            &mut seen,
            max_results.max(1),
            0,
        );
        Ok(items)
    }
}

fn collect_generic_composio_items(
    val: &Value,
    source_id: &str,
    tier: EvidenceTier,
    out: &mut Vec<EvidenceItem>,
    seen: &mut HashSet<String>,
    max_results: usize,
    depth: usize,
) {
    if out.len() >= max_results || depth > 8 {
        return;
    }
    match val {
        Value::Array(arr) => {
            for elem in arr {
                collect_generic_composio_items(
                    elem,
                    source_id,
                    tier,
                    out,
                    seen,
                    max_results,
                    depth + 1,
                );
                if out.len() >= max_results {
                    break;
                }
            }
        }
        Value::Object(map) => {
            let url = map
                .get("url")
                .or_else(|| map.get("link"))
                .or_else(|| map.get("href"))
                .or_else(|| map.get("html_url"))
                .or_else(|| map.get("web_url"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|u| u.starts_with("http://") || u.starts_with("https://"));

            if let Some(u) = url {
                let ck = canonicalize_locator(u);
                if seen.insert(ck) {
                    let title = map
                        .get("title")
                        .or_else(|| map.get("name"))
                        .or_else(|| map.get("headline"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(u);
                    let body_text = map
                        .get("snippet")
                        .or_else(|| map.get("description"))
                        .or_else(|| map.get("summary"))
                        .or_else(|| map.get("content"))
                        .or_else(|| map.get("text"))
                        .or_else(|| map.get("body"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or(title);
                    let snippet: String = body_text.chars().take(480).collect();
                    let read_depth = if body_text.len() >= 200 {
                        ReadDepth::PartialWindow
                    } else {
                        ReadDepth::SnippetOnly
                    };
                    let mut item =
                        EvidenceItem::new(source_id, u, title, snippet, tier, read_depth);
                    if !body_text.is_empty() {
                        item.excerpt = Some(body_text.chars().take(2400).collect());
                    }
                    item.published_at = normalize_partial_timestamp(
                        map.get("published_at")
                            .or_else(|| map.get("publishedAt"))
                            .or_else(|| map.get("date"))
                            .or_else(|| map.get("created_at"))
                            .and_then(|v| v.as_str()),
                    );
                    item.metadata = json!({
                        "provider": source_id,
                        "dynamic_composio": true,
                    });
                    out.push(item);
                    return;
                }
            }
            for v in map.values() {
                collect_generic_composio_items(
                    v,
                    source_id,
                    tier,
                    out,
                    seen,
                    max_results,
                    depth + 1,
                );
                if out.len() >= max_results {
                    break;
                }
            }
        }
        _ => {}
    }
}

pub fn parse_firecrawl_open_response(
    url: &str,
    body: &Value,
    line_range: Option<(usize, usize)>,
) -> Result<OpenResponse> {
    let markdown = body
        .pointer("/data/data/markdown")
        .or_else(|| body.pointer("/data/markdown"))
        .or_else(|| body.pointer("/data/data/content"))
        .or_else(|| body.pointer("/data/content"))
        .or_else(|| body.get("markdown"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("composio:firecrawl returned empty markdown for {}", url))?;

    let title = body
        .pointer("/data/data/metadata/title")
        .or_else(|| body.pointer("/data/metadata/title"))
        .or_else(|| body.pointer("/data/title"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(url)
        .to_string();

    let (sliced, range, total_lines, read_depth) = slice_lines(markdown, line_range, 160);
    Ok(OpenResponse {
        locator: url.to_string(),
        canonical_key: canonicalize_locator(url),
        source: "composio:firecrawl".to_string(),
        title,
        tier: EvidenceTier::Primary,
        read_depth,
        line_range: Some(range),
        total_lines,
        content: sliced,
        vault_zone: None,
        vault_status: None,
        wikilinks: Vec::new(),
        backlinks: Vec::new(),
        extracted_leads: Vec::new(),
        metadata: json!({
            "provider": "composio:firecrawl",
            "tool": "FIRECRAWL_SCRAPE",
            "open_fallback_stage": 3
        }),
        published_at: None,
        updated_at: None,
        observed_at: now_rfc3339(),
            ..Default::default()

    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_parse_reddit_comments_post_listing_and_comments_listing() {
        let locator = "https://www.reddit.com/r/linux_on_mac/comments/1uvc8w4/macbookpro_suspend/";
        let payload = json!({
            "successful": true,
            "data": {
                "post_listing": {
                    "kind": "Listing",
                    "data": {
                        "children": [
                            {
                                "kind": "t3",
                                "data": {
                                    "title": "MacBookPro14,2 on Linux suspend notes",
                                    "subreddit": "linux_on_mac",
                                    "subreddit_name_prefixed": "r/linux_on_mac",
                                    "author": "op_dev",
                                    "score": 87,
                                    "num_comments": 24,
                                    "selftext": "Suspend works reliably with deep sleep enabled.",
                                    "created_utc": 1733688000.0
                                }
                            }
                        ]
                    }
                },
                "comments_listing": {
                    "kind": "Listing",
                    "data": {
                        "children": [
                            {
                                "kind": "t1",
                                "data": {
                                    "author": "helper_one",
                                    "score": 19,
                                    "body": "Set mem_sleep_default=deep in GRUB.",
                                    "created_utc": 1733690000,
                                    "replies": {
                                        "kind": "Listing",
                                        "data": {
                                            "children": [
                                                {
                                                    "kind": "t1",
                                                    "data": {
                                                        "author": "op_dev",
                                                        "score": 5,
                                                        "body": "Confirmed, resume works cleanly now!",
                                                        "replies": ""
                                                    }
                                                },
                                                {
                                                    "kind": "more",
                                                    "data": {
                                                        "count": 3,
                                                        "children": ["stub1", "stub2"]
                                                    }
                                                }
                                            ]
                                        }
                                    }
                                }
                            },
                            {
                                "kind": "more",
                                "data": {
                                    "count": 10,
                                    "children": ["stub3", "stub4"]
                                }
                            }
                        ]
                    }
                }
            }
        });

        let resp =
            ComposioRedditAdapter::parse_comments_open_response(locator, &payload, None).unwrap();
        assert_eq!(resp.source, "composio:reddit");
        assert_eq!(resp.title, "MacBookPro14,2 on Linux suspend notes");
        assert_eq!(
            resp.published_at.as_deref(),
            Some("2024-12-08T20:00:00+00:00")
        );
        assert!(resp.content.contains("# MacBookPro14,2 on Linux suspend notes"));
        assert!(resp
            .content
            .contains("r/linux_on_mac | u/op_dev | score=87 | comments=24"));
        assert!(resp
            .content
            .contains("Suspend works reliably with deep sleep enabled."));
        assert!(resp
            .content
            .contains("- u/helper_one (score=19): Set mem_sleep_default=deep in GRUB."));
        assert!(resp
            .content
            .contains("  - u/op_dev (score=5): Confirmed, resume works cleanly now!"));
        assert!(!resp.content.contains("stub1"));
        assert!(!resp.content.contains("stub3"));
    }

    #[test]
    fn test_parse_reddit_comments_backward_compatible_mock_payload() {
        let locator = "https://www.reddit.com/r/rust/comments/abc123/tokio/";
        let payload = json!({
            "successful": true,
            "data": {
                "comments": [{
                    "author": "rustacean_mock",
                    "score": 55,
                    "body": "Use CancellationToken with TaskTracker."
                }]
            }
        });

        let resp =
            ComposioRedditAdapter::parse_comments_open_response(locator, &payload, None).unwrap();
        assert_eq!(resp.title, locator);
        assert!(resp.published_at.is_none());
        assert!(resp
            .content
            .contains("- u/rustacean_mock (score=55): Use CancellationToken with TaskTracker."));
    }

    #[test]
    fn test_inspect_composio_execute_response_classifies_rate_limit_vs_refresh() {
        assert_eq!(
            inspect_composio_execute_response(429, &json!({"message": "Too Many Requests"}))
                .unwrap_err()
                .0,
            ComposioRetryKind::RateLimitBackoff
        );
        assert_eq!(
            inspect_composio_execute_response(
                200,
                &json!({"successful": false, "error": "429 Client Error: Too Many Requests"})
            )
            .unwrap_err()
            .0,
            ComposioRetryKind::RateLimitBackoff
        );
        assert_eq!(
            inspect_composio_execute_response(
                200,
                &json!({"successful": true, "data": {"message": "Rate limit exceeded"}})
            )
            .unwrap_err()
            .0,
            ComposioRetryKind::RateLimitBackoff
        );
        assert_eq!(
            inspect_composio_execute_response(
                200,
                &json!({"successful": true, "data": {"results": {"message": "Forbidden"}}})
            )
            .unwrap_err()
            .0,
            ComposioRetryKind::RefreshDiscovery
        );
        assert_eq!(
            inspect_composio_execute_response(
                200,
                &json!({"successful": false, "error": "Invalid tool version"})
            )
            .unwrap_err()
            .0,
            ComposioRetryKind::RefreshDiscovery
        );
        assert_eq!(
            inspect_composio_execute_response(
                200,
                &json!({"successful": false, "error": "boom"})
            )
            .unwrap_err()
            .0,
            ComposioRetryKind::None
        );
    }

    #[tokio::test]
    async fn test_reddit_search_passes_restrict_sr_false_and_429_backoff_preserves_cache() {
        let connected_accounts_calls = Arc::new(AtomicUsize::new(0));
        let execute_calls = Arc::new(AtomicUsize::new(0));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{}", addr);

        let ca_cnt = connected_accounts_calls.clone();
        let ex_cnt = execute_calls.clone();

        let srv = tokio::spawn(async move {
            for _ in 0..20 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let ca = ca_cnt.clone();
                let ex = ex_cnt.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let mut n = stream.read(&mut buf).await.unwrap_or(0);
                    let header_end = loop {
                        if let Some(pos) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") { break pos + 4; }
                        if n == buf.len() { buf.resize(buf.len() * 2, 0); }
                        let read_n = stream.read(&mut buf[n..]).await.unwrap_or(0);
                        if read_n == 0 { break n; }
                        n += read_n;
                    };
                    let header_text = String::from_utf8_lossy(&buf[..header_end]);
                    let content_length = header_text.lines().find_map(|line| {
                        line.split_once(':').and_then(|(name, value)| {
                            name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().ok()).flatten()
                        })
                    }).unwrap_or(0);
                    while n < header_end + content_length && n < buf.len() {
                        let read_n = stream.read(&mut buf[n..]).await.unwrap_or(0);
                        if read_n == 0 { break; }
                        n += read_n;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let target = first.split_whitespace().nth(1).unwrap_or("/");
                    let body_part = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");

                    let (status, resp_body) = if target.starts_with("/connected_accounts") {
                        ca.fetch_add(1, Ordering::SeqCst);
                        (
                            "200 OK",
                            json!({
                                "items": [
                                    {
                                        "id": "acct_mock_reddit_1",
                                        "user_id": "user_mock_1",
                                        "status": "ACTIVE",
                                        "created_at": "2026-12-08T01:00:00Z",
                                        "toolkit": { "slug": "reddit" }
                                    }
                                ]
                            })
                            .to_string(),
                        )
                    } else if target == "/tools/REDDIT_SEARCH_ACROSS_SUBREDDITS" {
                        (
                            "200 OK",
                            json!({
                                "slug": "REDDIT_SEARCH_ACROSS_SUBREDDITS",
                                "version": "20261201_01"
                            })
                            .to_string(),
                        )
                    } else if target == "/tools/REDDIT_RETRIEVE_POST_COMMENTS" {
                        (
                            "200 OK",
                            json!({
                                "slug": "REDDIT_RETRIEVE_POST_COMMENTS",
                                "version": "20261201_01"
                            })
                            .to_string(),
                        )
                    } else if target == "/tools/execute/REDDIT_SEARCH_ACROSS_SUBREDDITS" {
                        let parsed: Value = serde_json::from_str(body_part).unwrap_or_default();
                        assert_eq!(parsed["arguments"]["restrict_sr"], json!(false));
                        let attempt_idx = ex.fetch_add(1, Ordering::SeqCst);
                        if attempt_idx == 0 {
                            (
                                "429 Too Many Requests",
                                json!({ "error": "Too Many Requests" }).to_string(),
                            )
                        } else {
                            (
                                "200 OK",
                                json!({
                                    "successful": true,
                                    "data": {
                                        "search_results": {
                                            "data": {
                                                "children": [{
                                                    "data": {
                                                        "title": "MacBookPro14,2 Linux suspend",
                                                        "permalink": "/r/linux_on_mac/comments/xyz789/suspend/",
                                                        "subreddit": "linux_on_mac",
                                                        "selftext": "Works with deep sleep.",
                                                        "score": 42,
                                                        "num_comments": 7,
                                                        "created_utc": 1733688000
                                                    }
                                                }]
                                            }
                                        }
                                    }
                                })
                                .to_string(),
                            )
                        }
                    } else {
                        ("404 Not Found", json!({"error": "not found"}).to_string())
                    };

                    let resp = format!(
                        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        status,
                        resp_body.len(),
                        resp_body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let mut map = std::collections::HashMap::new();
        map.insert("COMPOSIO_API_KEY".to_string(), "mock-composio-key".to_string());
        let secrets = SecretStore::from_in_memory(map);

        let composio = Arc::new(ComposioClient::with_config(
            secrets,
            &base,
            tmp.path().to_path_buf(),
            ProfileConfig::default(),
        ));
        let adapter = ComposioRedditAdapter::new(composio.clone());

        let t0 = Instant::now();
        let hits = adapter.search("MacBookPro14,2 Linux suspend", 3).await.unwrap();
        let elapsed_ms = t0.elapsed().as_millis();

        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].locator,
            "https://www.reddit.com/r/linux_on_mac/comments/xyz789/suspend/"
        );
        assert_eq!(execute_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            connected_accounts_calls.load(Ordering::SeqCst),
            1,
            "429 backoff retry must NOT invalidate discovery cache or re-call /connected_accounts"
        );
        assert!(
            elapsed_ms >= 800,
            "429 backoff retry should sleep ~900ms, got {}ms",
            elapsed_ms
        );
        assert!(
            tmp.path().join("composio_discovery.json").is_file(),
            "discovery cache file must remain intact after 429 retry"
        );

        srv.abort();
    }
}
