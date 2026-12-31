use crate::profile::{
    is_source_disabled_in, remote_preferences, resolved_obsidian_isolation_enabled,
    resolved_remote_serve_urls,
};
use crate::provider::{BreakerState, ProviderRuntime};
use crate::secrets::SecretStore;
use crate::types::{
    canonicalize_obsidian_source_family, extract_linear_issue_key, EvidenceItem, EvidenceTier,
    HostCheckpoint, OpenOptions, OpenResponse, QueryResponse,
};
use anyhow::{anyhow, Result};
use serde::Serialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use url::Url;

pub const REMOTE_HUB_CONNECT_TIMEOUT_MS: u64 = 1500;
pub const REMOTE_HUB_PROBE_TIMEOUT_MS: u64 = REMOTE_HUB_CONNECT_TIMEOUT_MS;
pub const REMOTE_HUB_RPC_TIMEOUT_SECS: u64 = 60;
const WRR_USER_AGENT: &str = concat!("wrr/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, Serialize)]
pub struct RemoteQueryRequest {
    pub question: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub steering: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub judge: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_hops: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_paid_monid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_monid_usd: Option<f64>,
    /// Effective per-request remaining budget delegated by the caller (USD).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_cost_usd: Option<f64>,
}

#[derive(Debug, Clone)]
pub enum RemoteHubProbeError {
    NotConfigured,
    AuthFailed(String),
    RateLimited(String),
    Unreachable(String),
}

impl std::fmt::Display for RemoteHubProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotConfigured => write!(f, "no remote wrr serve hub URLs configured"),
            Self::AuthFailed(msg) => write!(f, "remote hub auth failed: {}", msg),
            Self::RateLimited(msg) => write!(f, "remote hub rate limited: {}", msg),
            Self::Unreachable(msg) => write!(f, "remote hub unreachable: {}", msg),
        }
    }
}

impl std::error::Error for RemoteHubProbeError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum RemoteMode {
    Auto,
    #[value(alias = "prefer")]
    PreferRemote,
    #[value(alias = "off")]
    LocalOnly,
    #[value(alias = "only")]
    RemoteOnly,
}

fn transport_error(e: reqwest::Error) -> anyhow::Error {
    if e.is_timeout() || e.is_connect() || e.is_request() || e.is_body() {
        RemoteHubProbeError::Unreachable(
            if e.is_timeout() {
                "timeout"
            } else {
                "connection failed"
            }
            .into(),
        )
        .into()
    } else {
        anyhow!("invalid hub response")
    }
}

pub(crate) fn direct_protocol() -> bool {
    std::env::var("WRR_DIRECT_PROTOCOL").as_deref() == Ok("v1")
}

async fn decode<T: serde::de::DeserializeOwned>(req: reqwest::RequestBuilder) -> Result<T> {
    decode_response(req.send().await.map_err(transport_error)?).await
}

async fn decode_response<T: serde::de::DeserializeOwned>(response: reqwest::Response) -> Result<T> {
    let status = response.status();
    if status.is_server_error() {
        return Err(RemoteHubProbeError::Unreachable(format!("HTTP {}", status.as_u16())).into());
    }
    if status.as_u16() == 422 {
        let body = response.bytes().await.map_err(transport_error)?;
        let val: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        let code = val.get("code").and_then(|v| v.as_str()).unwrap_or("");
        let wall_kind = val.get("wall_kind").and_then(|v| v.as_str()).unwrap_or("");
        let message = val.get("message").and_then(|v| v.as_str()).unwrap_or("");
        if code.eq_ignore_ascii_case("captcha_required")
            || wall_kind.contains("captcha")
            || wall_kind.contains("verification")
            || (!message.is_empty()
                && crate::sources::web_extract::looks_like_captcha_error_text(message))
        {
            return Err(crate::sources::web_extract::CaptchaRequiredError {
                wall_kind: if wall_kind.is_empty() {
                    "captcha_required".to_string()
                } else {
                    wall_kind.to_string()
                },
                url: String::new(),
                reason: crate::telemetry::sanitize_error_text(message),
            }
            .into());
        }
        anyhow::bail!("remote hub HTTP 422");
    }
    match status.as_u16() {
        401 | 403 => {
            return Err(RemoteHubProbeError::AuthFailed(format!("HTTP {}", status.as_u16())).into())
        }
        429 => return Err(RemoteHubProbeError::RateLimited("HTTP 429".to_string()).into()),
        _ if !status.is_success() => anyhow::bail!("remote hub HTTP {}", status.as_u16()),
        _ => {}
    }
    let body = response.bytes().await.map_err(transport_error)?;
    serde_json::from_slice(&body).map_err(|_| anyhow!("invalid hub response"))
}

#[derive(Clone)]
pub struct RemoteHubClient {
    mode: RemoteMode,
    forced_local_only: Arc<std::sync::atomic::AtomicBool>,
    preferred: Vec<String>,
    fallback: bool,
    hop: u32,
    urls: Vec<String>,
    secrets: SecretStore,
    probe_client: reqwest::Client,
    rpc_client: reqwest::Client,
    cached_probe: Arc<RwLock<Option<std::result::Result<(String, u64), RemoteHubProbeError>>>>,
    /// Remote breakers are keyed by `remote:<source_id>` and never share local source state.
    remote_runtime: Arc<RwLock<HashMap<String, ProviderRuntime>>>,
}

impl RemoteHubClient {
    /// Configured hubs from env/profile; always disabled when `disable_remote_fallback=true`
    /// (environment `WRR_REMOTE_URL` / `WRR_REMOTE_SERVE_URLS` cannot re-enable it).
    pub fn from_env_and_profile(secrets: SecretStore) -> Self {
        Self::configured(secrets, RemoteMode::Auto, None).expect("auto mode permits isolation")
    }

    pub fn configured(
        secrets: SecretStore,
        mut mode: RemoteMode,
        target: Option<&str>,
    ) -> Result<Self> {
        if target.is_some() && mode == RemoteMode::LocalOnly {
            anyhow::bail!("--remote conflicts with --remote-mode local-only");
        }
        if target.is_some() && mode == RemoteMode::Auto {
            mode = RemoteMode::PreferRemote;
        }
        if resolved_obsidian_isolation_enabled() {
            if matches!(mode, RemoteMode::RemoteOnly | RemoteMode::PreferRemote) {
                let lock = if crate::profile::resolved_disable_remote_fallback() {
                    "disable_remote_fallback"
                } else {
                    "obsidian_vault_roots"
                };
                anyhow::bail!("--remote refused by {lock} (isolation mode)");
            }
            mode = RemoteMode::LocalOnly;
        }
        if mode == RemoteMode::LocalOnly {
            return Ok(Self::disabled(secrets));
        }
        let urls = target
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|url| vec![url.to_owned()])
            .unwrap_or_else(resolved_remote_serve_urls);
        let mut hub = Self::with_urls(urls, secrets);
        if mode != RemoteMode::Auto && !hub.is_configured() {
            anyhow::bail!("no remote hub configured");
        }
        hub.mode = mode;
        (hub.preferred, hub.fallback) = remote_preferences();
        Ok(hub)
    }

    pub fn force_local_only(&self) {
        self.forced_local_only
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn local_only(&self) -> bool {
        self.mode == RemoteMode::LocalOnly
            || self
                .forced_local_only
                .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn prefers(&self, id: &str) -> bool {
        if self.local_only() {
            return false;
        }
        match self.mode {
            RemoteMode::Auto => is_source_disabled_in(&self.preferred, id),
            RemoteMode::PreferRemote | RemoteMode::RemoteOnly => true,
            RemoteMode::LocalOnly => false,
        }
    }

    pub fn may_fallback(&self, error: &anyhow::Error) -> bool {
        if crate::access::restricted() || std::env::var_os("WRR_REMOTE_DELEGATION_FILE").is_some(){return false;}
        self.fallback
            && self.mode != RemoteMode::RemoteOnly
            && matches!(
                error.downcast_ref::<RemoteHubProbeError>(),
                Some(RemoteHubProbeError::Unreachable(_))
                    | Some(RemoteHubProbeError::RateLimited(_))
            )
    }

    async fn remote_can_attempt(&self, source_id: &str) -> bool {
        let key = format!("remote:{}", source_id);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|duration| duration.as_millis())
            .unwrap_or_default();
        let mut runtimes = self.remote_runtime.write().await;
        let runtime = runtimes.entry(key).or_default();
        if runtime.is_breaker_blocking_now(now_ms) {
            return false;
        }
        runtime.can_attempt()
    }

    async fn record_remote_result(&self, source_id: &str, elapsed: Duration, result: &Result<()>) {
        let key = format!("remote:{}", source_id);
        let mut runtimes = self.remote_runtime.write().await;
        let runtime = runtimes.entry(key).or_default();
        match result {
            Ok(()) => runtime.record_success(elapsed, 0.0, false),
            Err(error) => {
                let (fault, threshold, cooldown) = match error.downcast_ref::<RemoteHubProbeError>()
                {
                    Some(RemoteHubProbeError::AuthFailed(_)) => ("auth_rejected", 1, 30),
                    Some(RemoteHubProbeError::RateLimited(_)) => ("rate_limited", 2, 60),
                    _ => ("upstream_error", 3, 30),
                };
                runtime.config.failure_threshold = threshold;
                runtime.config.cooldown = Duration::from_secs(cooldown);
                runtime.record_failure_classified(elapsed, fault);
            }
        }
    }

    pub async fn remote_breaker_state(&self, source_id: &str) -> BreakerState {
        self.remote_runtime
            .read()
            .await
            .get(&format!("remote:{}", source_id))
            .map(|runtime| runtime.state)
            .unwrap_or(BreakerState::Closed)
    }

    pub fn legacy_adapter(&self, id: &str) -> Self {
        if self.prefers(id) {
            Self::disabled(self.secrets.clone())
        } else {
            self.clone()
        }
    }

    pub fn with_incoming_hop(mut self, hop: u32) -> Self {
        self.hop = hop.saturating_add(1);
        self.cached_probe = Arc::new(RwLock::new(None));
        self
    }

    pub fn disabled(secrets: SecretStore) -> Self {
        let mut hub = Self::with_urls(Vec::new(), secrets);
        hub.mode = RemoteMode::LocalOnly;
        hub.forced_local_only
            .store(true, std::sync::atomic::Ordering::SeqCst);
        hub
    }

    pub fn with_urls(raw_urls: Vec<String>, secrets: SecretStore) -> Self {
        let mut urls = Vec::new();
        for u in raw_urls {
            let trimmed = u.trim().trim_end_matches('/');
            if !trimmed.is_empty() && !urls.iter().any(|x| x == trimmed) {
                urls.push(trimmed.to_string());
            }
        }
        let probe_client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_millis(REMOTE_HUB_CONNECT_TIMEOUT_MS))
            .timeout(Duration::from_millis(REMOTE_HUB_PROBE_TIMEOUT_MS))
            .user_agent(WRR_USER_AGENT)
            .build()
            .unwrap_or_default();
        let rpc_client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_millis(REMOTE_HUB_CONNECT_TIMEOUT_MS))
            .timeout(Duration::from_secs(REMOTE_HUB_RPC_TIMEOUT_SECS))
            .user_agent(WRR_USER_AGENT)
            .build()
            .unwrap_or_default();
        Self {
            mode: RemoteMode::Auto,
            forced_local_only: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            preferred: Vec::new(),
            fallback: true,
            hop: 1,
            urls,
            secrets,
            probe_client,
            rpc_client,
            cached_probe: Arc::new(RwLock::new(None)),
            remote_runtime: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn is_configured(&self) -> bool {
        !self.urls.is_empty()
    }

    pub fn configured_urls(&self) -> &[String] {
        &self.urls
    }

    pub fn is_loopback_url(raw: &str) -> bool {
        let Ok(parsed) = Url::parse(raw) else {
            return false;
        };
        let Some(host) = parsed.host_str() else {
            return false;
        };
        if host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
        unbracketed
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
    }

    /// Probes the configured `remote_serve_urls` in order using a tight `1.5s` connect timeout
    /// on `GET /v1/health`, caching the active hub URL for the lifetime of this client.
    pub async fn probe_reachable_hub(
        &self,
    ) -> std::result::Result<(String, u64), RemoteHubProbeError> {
        if crate::access::restricted() || crate::access::output().is_err(){return Err(RemoteHubProbeError::AuthFailed("authorization_denied".into()));}
        if self.urls.is_empty() {
            return Err(RemoteHubProbeError::NotConfigured);
        }
        let mut cache = self.cached_probe.write().await;
        if let Some(cached) = cache.clone() {
            return cached;
        }

        let token = self.secrets.get("WRR_SERVE_TOKEN").await;
        let mut auth_errors = Vec::new();
        let mut rate_errors = Vec::new();
        let mut net_errors = Vec::new();

        for base in &self.urls {
            if !Self::is_loopback_url(base) && token.is_none() {
                auth_errors.push("missing WRR_SERVE_TOKEN".to_owned());
                continue;
            }
            let health_url = format!("{}/v1/health", base);
            let t0 = Instant::now();
            let mut req = self
                .probe_client
                .get(&health_url)
                .header("X-WRR-Hop", self.hop);
            if let Some(ref tok) = token {
                req = req.header("Authorization", format!("Bearer {}", tok));
            }
            match req.send().await {
                Ok(resp) if resp.status().is_success() => {
                    let ms = t0.elapsed().as_millis() as u64;
                    let ok = Ok((base.clone(), ms));
                    *cache = Some(ok.clone());
                    return ok;
                }
                Ok(resp) if resp.status().as_u16() == 401 || resp.status().as_u16() == 403 => {
                    auth_errors.push(format!("HTTP {}", resp.status().as_u16()));
                }
                Ok(resp) if resp.status().as_u16() == 429 => {
                    rate_errors.push("HTTP 429".to_string());
                }
                Ok(resp) if resp.status().is_server_error() => {
                    net_errors.push(format!("HTTP {}", resp.status().as_u16()))
                }
                Ok(resp) => {
                    auth_errors.push(format!("request rejected HTTP {}", resp.status().as_u16()))
                }
                Err(e) => net_errors.push(
                    if e.is_timeout() {
                        "timeout"
                    } else {
                        "connection failed"
                    }
                    .into(),
                ),
            }
        }
        let err = if !auth_errors.is_empty() {
            RemoteHubProbeError::AuthFailed(auth_errors.join("; "))
        } else if !rate_errors.is_empty() {
            RemoteHubProbeError::RateLimited(rate_errors.join("; "))
        } else {
            RemoteHubProbeError::Unreachable(net_errors.join("; "))
        };
        *cache = Some(Err(err.clone()));
        Err(err)
    }

    pub async fn hithink(&self, args: &[String]) -> Result<serde_json::Value> {
        crate::access::remote("hithink")?;
        crate::sources::hithink::bridge::enabled()?;
        crate::sources::hithink::bridge::validate(args)?;
        if crate::profile::resolved_disable_remote_fallback() {
            anyhow::bail!("hithink remote refused by disable_remote_fallback");
        }
        let (hub, _) = self.probe_reachable_hub().await?;
        let mut req = self.rpc_client.post(format!("{hub}/v1/hithink"))
            .header("X-WRR-Hop", self.hop).json(&serde_json::json!({"args": args}));
        if let Some(token) = self.secrets.get("WRR_SERVE_TOKEN").await {
            req = req.bearer_auth(token);
        }
        let response = crate::access::attach(req,&hub)?.send().await.map_err(transport_error)?;
        if response.status().as_u16() == 404 {
            anyhow::bail!("HTTP 404: remote hub does not support /v1/hithink");
        }
        if !response.status().is_success() {
            anyhow::bail!("hithink remote HTTP {}", response.status());
        }
        Ok(response.json().await?)
    }

    /// Forward a full `POST /v1/query` request to the first reachable remote `wrr serve` hub.
    pub async fn query(&self, payload: &RemoteQueryRequest) -> Result<QueryResponse> {
        self.query_inner(payload, true).await
    }

    async fn query_inner(
        &self,
        payload: &RemoteQueryRequest,
        track_remote: bool,
    ) -> Result<QueryResponse> {
        crate::access::remote("query")?;
        let (hub, _) = self.probe_reachable_hub().await?;
        let token = self.secrets.get("WRR_SERVE_TOKEN").await;
        let direct = direct_protocol() && payload.judge.as_deref() != Some("heuristic");
        let path = if direct { "/v1/query-direct-v1" } else { "/v1/query" };
        let url = format!("{hub}{path}");
        let remote_budget = crate::usage_ledger::current_request_budget();
        let _remote_gate = match &remote_budget {
            Some(budget) => Some(budget.lock_remote_gate().await),
            None => None,
        };
        let mut allowance = match remote_budget {
            Some(budget) => Some(budget.allocate_remote_allowance().map_err(anyhow::Error::new)?),
            None => None,
        };
        let mut body = serde_json::to_value(payload)?;
        if let Some(obj) = body.as_object_mut() {
            let cap = match &allowance {
                Some(a) => a.allocated_usd(),
                None => match payload.max_cost_usd {
                    Some(v) => crate::usage_ledger::validate_explicit_max_cost_usd(v)?,
                    None => crate::usage_ledger::resolve_cost_cap_usd(None, false, None)?,
                },
            };
            obj.insert("max_cost_usd".to_string(), json!(cap));
        }
        let mut req = self
            .rpc_client
            .post(&url)
            .header("X-WRR-Hop", self.hop)
            .json(&body);
        if let Some(ref tok) = token {
            req = req.header("Authorization", format!("Bearer {}", tok));
        }
        if let Some(a) = allowance.as_mut() {
            a.mark_dispatched();
        }
        let req=crate::access::attach(req,&hub)?;
        let decoded: Result<QueryResponse> = if !direct {
            decode(req).await
        } else {
            async {
                let response = req.send().await.map_err(transport_error)?;
                match response.status().as_u16() {
                    429 => anyhow::bail!("direct_rate_limited"),
                    404 => anyhow::bail!("direct_protocol_unavailable"),
                    401 | 403 => anyhow::bail!("direct_access_denied"),
                    _ => decode_response(response).await,
                }
            }
            .await
        };
        let resp = match decoded {
            Ok(resp) => resp,
            Err(err) => {
                if let Some(allowance) = allowance {
                    allowance.freeze();
                }
                return Err(err);
            }
        };
        if let Some(allowance) = allowance {
            allowance.settle(
                resp.estimated_cost_usd,
                resp.cost_capped,
                resp.capped_estimated_cost_usd,
                resp.cost_cap_reason.clone(),
            );
        }
        if track_remote {
            record_remote_query_result(&resp);
        }
        Ok(resp)
    }

    /// Forward a `POST /v1/open` locator request to the first reachable remote `wrr serve` hub.
    pub async fn open(&self, locator: &str, lines: Option<(usize, usize)>) -> Result<OpenResponse> {
        self.open_with_options(
            locator,
            &OpenOptions {
                line_range: lines,
                ..Default::default()
            },
        )
        .await
    }

    pub async fn open_with_options(
        &self,
        locator: &str,
        opts: &OpenOptions,
    ) -> Result<OpenResponse> {
        crate::access::remote("open")?;
        let (hub, _) = self.probe_reachable_hub().await?;
        let token = self.secrets.get("WRR_SERVE_TOKEN").await;
        let url = format!("{}/v1/open", hub);
        let mut body_obj = serde_json::Map::new();
        body_obj.insert("locator".to_string(), json!(locator));
        body_obj.insert("lines".to_string(), json!(opts.line_range));
        if opts.l0_only {
            body_obj.insert("l0_only".to_string(), json!(true));
        }
        if opts.depth != crate::types::OpenDepth::Standard {
            body_obj.insert("depth".to_string(), json!(opts.depth.as_str()));
        }
        if let Some(ref layers) = opts.layers {
            body_obj.insert("layers".to_string(), json!(layers));
        }
        if let Some(ref sid) = opts.source_status_id {
            body_obj.insert("source_status_id".to_string(), json!(sid));
        }
        if let Some(ref group) = opts.group {
            body_obj.insert("group".to_string(), json!(group));
        }
        if let Some(ref extractor) = opts.extractor {
            body_obj.insert("extractor".to_string(), json!(extractor));
        }
        if opts.allow_paid_extract {
            body_obj.insert("allow_paid_extract".to_string(), json!(true));
        }
        if opts.allow_paid_monid {
            body_obj.insert("allow_paid_monid".to_string(), json!(true));
            body_obj.insert("max_monid_usd".to_string(), json!(opts.max_monid_usd));
        }
        // Allocate and forward this request's remaining budget; never delegate paid work
        // without a concrete explicit cap when the local budget is exhausted.
        let remote_budget = crate::usage_ledger::current_request_budget();
        let _remote_gate = match &remote_budget {
            Some(budget) => Some(budget.lock_remote_gate().await),
            None => None,
        };
        let mut allowance = match remote_budget {
            Some(budget) => Some(budget.allocate_remote_allowance().map_err(anyhow::Error::new)?),
            None => None,
        };
        let delegated_cap = match &allowance {
            Some(a) => a.allocated_usd(),
            None => match opts.max_cost_usd {
                Some(v) => crate::usage_ledger::validate_explicit_max_cost_usd(v)?,
                None => crate::usage_ledger::resolve_cost_cap_usd(
                    None,
                    opts.depth == crate::types::OpenDepth::Deep,
                    None,
                )?,
            },
        };
        body_obj.insert("max_cost_usd".to_string(), json!(delegated_cap));
        let mut req = self
            .rpc_client
            .post(&url)
            .header("X-WRR-Hop", self.hop)
            .json(&serde_json::Value::Object(body_obj));
        if let Some(ref tok) = token {
            req = req.header("Authorization", format!("Bearer {}", tok));
        }
        if let Some(a) = allowance.as_mut() {
            a.mark_dispatched();
        }
        let req=crate::access::attach(req,&hub)?;
        let mut opened: OpenResponse = match decode(req).await {
            Ok(opened) => opened,
            Err(err) => {
                if let Some(allowance) = allowance {
                    allowance.freeze();
                }
                return Err(err);
            }
        };
        if let Some(allowance) = allowance {
            allowance.settle(
                opened.estimated_cost_usd,
                opened.cost_capped,
                opened.capped_estimated_cost_usd,
                opened.cost_cap_reason.clone(),
            );
        }
        let mut meta = if opened.metadata.is_object() {
            opened.metadata
        } else {
            json!({})
        };
        if let Some(obj) = meta.as_object_mut() {
            obj.insert("via_remote_hub".to_string(), json!(true));
        }
        opened.metadata = meta;
        let existing_taint: Vec<String> = opened
            .metadata
            .get("restrictions")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        if !existing_taint.is_empty() {
            crate::types::apply_open_restrictions(&mut opened, existing_taint);
        }
        if !opened.cost_capped && !opened.source.trim().is_empty() && opened.source != "cost_capped" {
            crate::usage_ledger::record_remote_attempts(
                &[opened.source.clone()],
                1,
                opened.estimated_cost_usd,
            );
        }
        Ok(opened)
    }

    /// Per-source routing for any selected adapter.
    /// forwards `POST <hub>/v1/query` with `sources: [source_id]`, `mode: "fast"`, `max_hops: 1`,
    /// `judge: "heuristic"`, and maps returned citations/evidence into `EvidenceItem`s while
    /// preserving canonical `obsidian:<relative_path>` / `linear:<key>` `source_family`.
    pub async fn query_source_evidence(
        &self,
        source_id: &str,
        query: &str,
        max_results: usize,
    ) -> Result<Vec<EvidenceItem>> {
        let payload = RemoteQueryRequest {
            question: query.to_string(),
            context: None,
            session_id: None,
            steering: None,
            judge: Some("heuristic".to_string()),
            mode: Some("fast".to_string()),
            sources: Some(vec![source_id.to_string()]),
            max_hops: Some(1),
            allow_paid_monid: None,
            max_monid_usd: None,
            max_cost_usd: None,
        };
        if !self.remote_can_attempt(source_id).await {
            return Err(RemoteHubProbeError::Unreachable(format!(
                "remote:{} breaker cooldown active",
                source_id
            ))
            .into());
        }
        let started = Instant::now();
        let result: Result<Vec<EvidenceItem>> = async {
            let resp = self.query_inner(&payload, false).await?;
            // Record execution evidence before validating status/source_errors so an executed
            // remote attempt that later reports an error stays in the append-only history.
            record_remote_query_result(&resp);
            let advisory_checkpoint = resp.status == "checkpoint"
                && matches!(
                    resp.checkpoint,
                    Some(
                        HostCheckpoint::PremiseContradicted { .. }
                            | HostCheckpoint::ScopeFork { .. }
                    )
                );
            if !resp.source_errors.is_empty() || (resp.status != "ok" && !advisory_checkpoint) {
                anyhow::bail!("hub source {source_id} failed or requires authorization");
            }
            Ok(map_remote_query_response_to_evidence(
                source_id,
                resp,
                max_results,
            ))
        }
        .await;
        let accounting_result = result
            .as_ref()
            .map(|_| ())
            .map_err(|error| anyhow!(error.to_string()));
        self.record_remote_result(source_id, started.elapsed(), &accounting_result)
            .await;
        result
    }
}

fn record_remote_query_result(resp: &QueryResponse) {
    let attempts: u64 = resp
        .hop_trace
        .iter()
        .map(|trace| trace.attempts)
        .sum::<u64>();
    let has_evidence = !resp.evidence.is_empty();
    let has_citations = !resp.citations.is_empty();
    let has_used = !resp.sources_used.is_empty();
    if resp.cost_capped && !has_used && !has_evidence && !has_citations {
        return;
    }
    if !has_used && !has_evidence && !has_citations && attempts == 0 {
        // A breaker skip or empty ok response has no executed source: record nothing (0/0).
        return;
    }
    let mut sources: Vec<String> = resp.sources_used.clone();
    for item in &resp.evidence {
        if !item.source.trim().is_empty() {
            sources.push(item.source.clone());
        }
    }
    if !has_used && !has_evidence && !has_citations && attempts > 0 {
        // Only executed-then-error responses may fall back to response-reported error source
        // keys; request-side source names are never injected.
        for key in resp.source_errors.keys() {
            if !key.trim().is_empty() {
                sources.push(key.clone());
            }
        }
    }
    if sources.is_empty() {
        return;
    }
    let cost = if resp.estimated_cost_usd.is_finite() {
        resp.estimated_cost_usd.max(0.0)
    } else {
        0.0
    };
    crate::usage_ledger::record_remote_attempts_with_metadata(
        &sources,
        &resp.source_metadata,
        attempts,
        cost,
    );
}

fn normalize_preserved_source_family(
    source_id: &str,
    existing_family: &str,
    locator: &str,
    metadata: &serde_json::Value,
) -> String {
    if source_id == "obsidian_qmd" {
        if existing_family.starts_with("obsidian:") && existing_family != "obsidian:vault" {
            return existing_family.to_string();
        }
        if let Some(rel) = metadata
            .get("vault_rel_path")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            return format!("obsidian:{}", rel.trim_start_matches('/'));
        }
        if let Some(fam) = canonicalize_obsidian_source_family(locator, None) {
            return fam;
        }
    } else if source_id == "linear" {
        if existing_family.starts_with("linear:") {
            return existing_family.to_string();
        }
        if let Some(key) = extract_linear_issue_key(locator) {
            return format!("linear:{}", key);
        }
    }
    existing_family.to_string()
}

pub fn map_remote_query_response_to_evidence(
    source_id: &str,
    resp: QueryResponse,
    max_results: usize,
) -> Vec<EvidenceItem> {
    let mut by_id: HashMap<String, EvidenceItem> = resp
        .evidence
        .into_iter()
        .filter(|it| !it.injection_flagged)
        .map(|it| (it.id.clone(), it))
        .collect();

    let mut out = Vec::new();
    let mut seen_ids = HashSet::new();

    // 1. Walk ranked citations first so citation ordering & verbatim quotes are preserved.
    for cite in resp.citations {
        if out.len() >= max_results {
            break;
        }
        if cite.tier != EvidenceTier::Primary {
            continue;
        }
        if !seen_ids.insert(cite.id.clone()) {
            continue;
        }
        let mut item = if let Some(mut ev) = by_id.remove(&cite.id) {
            ev.source = source_id.to_string();
            ev.source_family = normalize_preserved_source_family(
                source_id,
                &cite.source_family,
                &ev.locator,
                &ev.metadata,
            );
            // Preserve Sticky Taint restrictions from remote hub (monotonic union).
            if let Some(meta_r) = ev.metadata.get("restrictions").and_then(|v| v.as_array()) {
                let labels: Vec<String> = meta_r
                    .iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect();
                crate::types::merge_restrictions(&mut ev.restrictions, labels);
            }
            ev
        } else {
            let mut ev = EvidenceItem::new(
                source_id,
                &cite.locator,
                &cite.title,
                &cite.verbatim_quote,
                cite.tier,
                cite.read_depth,
            );
            ev.source_family = normalize_preserved_source_family(
                source_id,
                &cite.source_family,
                &cite.locator,
                &ev.metadata,
            );
            ev.excerpt = Some(cite.verbatim_quote);
            ev.published_at = cite.published_at;
            ev.updated_at = cite.updated_at;
            ev.observed_at = cite.observed_at;
            ev
        };
        annotate_remote_hub_meta(&mut item);
        out.push(item);
    }

    // 2. Include any remaining matching primary evidence items if room remains.
    if out.len() < max_results {
        for (id, mut ev) in by_id {
            if out.len() >= max_results {
                break;
            }
            if !seen_ids.insert(id) {
                continue;
            }
            if ev.source != source_id
                && !(source_id == "obsidian_qmd" && ev.source_family.starts_with("obsidian:"))
                && !(source_id == "linear" && ev.source_family.starts_with("linear:"))
            {
                continue;
            }
            ev.source = source_id.to_string();
            ev.source_family = normalize_preserved_source_family(
                source_id,
                &ev.source_family,
                &ev.locator,
                &ev.metadata,
            );
            // Preserve Sticky Taint restrictions from remote hub (monotonic union).
            if let Some(meta_r) = ev.metadata.get("restrictions").and_then(|v| v.as_array()) {
                let labels: Vec<String> = meta_r
                    .iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect();
                crate::types::merge_restrictions(&mut ev.restrictions, labels);
            }
            annotate_remote_hub_meta(&mut ev);
            out.push(ev);
        }
    }

    out
}

fn annotate_remote_hub_meta(item: &mut EvidenceItem) {
    let mut meta = if item.metadata.is_object() {
        item.metadata.clone()
    } else {
        json!({})
    };
    if let Some(obj) = meta.as_object_mut() {
        obj.insert("via_remote_hub".to_string(), json!(true));
    }
    item.metadata = meta;
}
