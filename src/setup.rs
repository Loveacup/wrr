use crate::doctor::{load_cached_doctor_report, run_doctor};
use crate::types::{now_rfc3339, ChannelHealth, FaultClass, HealthStatus};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetupActionItem {
    pub channel: String,
    pub category: String,
    pub status: HealthStatus,
    pub fault_class: FaultClass,
    pub detail: String,
    pub remediation: Vec<String>,
    pub env_slots: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetupReport {
    pub generated_at: String,
    pub version: String,
    pub filter_channel: Option<String>,
    pub ready_channels: Vec<String>,
    pub missing_config: Vec<SetupActionItem>,
    pub expired_auth_or_session: Vec<SetupActionItem>,
    pub upstream_degraded: Vec<SetupActionItem>,
    pub optional_unconfigured: Vec<SetupActionItem>,
    /// Channels hard-blocked by profile `disabled_sources`.
    #[serde(default)]
    pub disabled: Vec<String>,
}

pub async fn run_setup(filter_channel: Option<&str>) -> Result<SetupReport> {
    // Run fast non-live readiness check and overlay recent live status if cached
    let mut doc = run_doctor(false).await?;
    if let Some(cached) = load_cached_doctor_report() {
        if cached.live_probed {
            let cached_map: HashMap<String, ChannelHealth> = cached
                .channels
                .into_iter()
                .map(|c| (c.id.clone(), c))
                .collect();
            for ch in &mut doc.channels {
                if let Some(prev) = cached_map.get(&ch.id) {
                    if ch.status == HealthStatus::Ok && prev.status != HealthStatus::Ok {
                        ch.status = prev.status;
                        ch.detail = format!("{} (from last live probe)", prev.detail);
                    }
                }
            }
        }
    }

    let mut ready_channels = Vec::new();
    let mut missing_config = Vec::new();
    let mut expired_auth_or_session = Vec::new();
    let mut upstream_degraded = Vec::new();
    let mut disabled = Vec::new();
    let mut optional_unconfigured = Vec::new();

    for ch in doc.channels {
        if let Some(f) = filter_channel {
            if ch.id != f && !ch.id.contains(f) {
                continue;
            }
        }
        let (remediation, env_slots) = guidance_for_channel(&ch.id);
        match ch.status {
            HealthStatus::Ok => ready_channels.push(ch.id),
            HealthStatus::Disabled => disabled.push(ch.id),
            HealthStatus::MissingConfig => missing_config.push(SetupActionItem {
                channel: ch.id,
                category: ch.category,
                status: ch.status,
                fault_class: FaultClass::MissingConfig,
                detail: ch.detail,
                remediation,
                env_slots,
            }),
            HealthStatus::LocalOrAuthFault => expired_auth_or_session.push(SetupActionItem {
                channel: ch.id,
                category: ch.category,
                status: ch.status,
                fault_class: FaultClass::ExpiredAuthOrSession,
                detail: ch.detail,
                remediation,
                env_slots,
            }),
            HealthStatus::Degraded | HealthStatus::UpstreamError => {
                upstream_degraded.push(SetupActionItem {
                    channel: ch.id,
                    category: ch.category,
                    status: ch.status,
                    fault_class: FaultClass::UpstreamDegraded,
                    detail: ch.detail,
                    remediation,
                    env_slots,
                })
            }
            HealthStatus::OptionalUnconfigured => optional_unconfigured.push(SetupActionItem {
                channel: ch.id,
                category: ch.category,
                status: ch.status,
                fault_class: FaultClass::OptionalUnconfigured,
                detail: ch.detail,
                remediation,
                env_slots,
            }),
        }
    }

    Ok(SetupReport {
        generated_at: now_rfc3339(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        filter_channel: filter_channel.map(String::from),
        ready_channels,
        missing_config,
        expired_auth_or_session,
        upstream_degraded,
        optional_unconfigured,
        disabled,
    })
}

fn guidance_for_channel(id: &str) -> (Vec<String>, Vec<String>) {
    match id {
        "exa" => (
            vec![
                "Add `EXA_API_KEY` to your environment, `.env`, or configured SOPS+age bundle for native direct REST paid primary web search.".into(),
                "Verify with `wrr doctor --live --json` (falls back to mcporter `exa` only when `EXA_API_KEY` is absent).".into(),
            ],
            vec!["EXA_API_KEY".into()],
        ),
        _ if id.starts_with("composio:") => (
            vec![
                "Set `COMPOSIO_API_KEY` via env, `.env`, or configured SOPS+age bundle and connect/refresh the corresponding app in Composio.".into(),
                "Run `wrr doctor --live --json` to refresh dynamic Composio discovery cache (auto-activates as soon as an ACTIVE connection appears).".into(),
            ],
            vec!["COMPOSIO_API_KEY".into()],
        ),
        "monid:tinyfish_fetch" => (
            vec![
                "Configure `MONID_API_KEY` via env, `.env`, configured SOPS+age bundle, or `op_secret_refs` (never persist plaintext keys to ~/.config/monid/credentials.yaml).".into(),
                "This channel runs ONLY as $0 Stage 1.5 open() fallback (`tinyfish /free/fetch`) and is strictly excluded from query fan-out.".into(),
            ],
            vec!["MONID_API_KEY".into()],
        ),
        _ if id.starts_with("monid:") => (
            vec![
                "Configure `MONID_API_KEY` via env, `.env`, configured SOPS+age bundle, or `op_secret_refs` (never persist plaintext keys to ~/.config/monid/credentials.yaml).".into(),
                "Default execution is fail-closed $0 free-tier only (`tags` contains `free` and price == $0). Paid Monid endpoints require explicit `--allow-paid-monid --max-monid-usd <USD>`.".into(),
                "Run `wrr doctor --live --json` to probe wallet balance, discovery cache, and shared `sft` quota counters.".into(),
            ],
            vec!["MONID_API_KEY".into()],
        ),
        "x_public" | "bilibili_public" => (
            vec![
                "Built-in $0 public extractor; requires no API keys, cookies, or browser automation.".into(),
            ],
            vec![],
        ),
        "webxtract" => (
            vec![
                "Vendored $0 offline HTML extractor (`tools/vendor/webxtract/`); requires Node.js >= 20 on PATH (falls back to `defuddle` / `html_parser` automatically if absent).".into(),
            ],
            vec!["WRR_WEBXTRACT_DIR".into(), "WRR_DISABLE_WEBXTRACT".into()],
        ),
        "tavily" => (
            vec![
                "Add `TAVILY_API_KEY` to your environment, `.env`, or configured SOPS+age bundle.".into(),
                "Verify with `wrr doctor --live --json`.".into(),
            ],
            vec!["TAVILY_API_KEY".into()],
        ),
        "brave" => (
            vec![
                "Add `BRAVE_API_KEY` (or `BRAVE_SEARCH_API_KEY`) to your environment, `.env`, or configured SOPS+age bundle.".into(),
                "Verify with `wrr doctor --live --json`.".into(),
            ],
            vec!["BRAVE_API_KEY".into(), "BRAVE_SEARCH_API_KEY".into()],
        ),
        "bocha" => (
            vec![
                "Optional slot (non-blocking): add `BOCHA_API_KEY` to your environment, `.env`, or SOPS+age bundle to enable Bocha web search.".into(),
            ],
            vec!["BOCHA_API_KEY".into()],
        ),
        "model_search:grok" => (
            vec![
                "Configure any of 3 adaptive Grok tiers: (1) `XAI_API_KEY` for official xAI Responses (`web_search` + `x_search`), (2) `GROK_RELAY_API_KEY` + `grok_relay_urls` in `~/.config/wrr/profile.json` (or `GROK_RELAY_BASE_URL`), or (3) authenticated local `opencli grok`.".into(),
                "Verify with `wrr doctor --live --json`.".into(),
            ],
            vec!["XAI_API_KEY".into(), "GROK_RELAY_API_KEY".into(), "GROK_RELAY_BASE_URL".into()],
        ),
        "model_search:deepseek" => (
            vec![
                "Add `DEEPSEEK_API_KEY` via env, SOPS+age bundle, or `op_secret_refs` in `~/.config/wrr/profile.json` to enable official `deepseek_web_search` native server tool (`ScoutLead`, 0 votes).".into(),
                "Verify with `wrr doctor --live --json`.".into(),
            ],
            vec!["DEEPSEEK_API_KEY".into(), "DEEPSEEK_ANTHROPIC_URL".into()],
        ),
        "model_search:gemini" | "judge:google-decision-1" => (
            vec![
                "Verify GOOGLE_API_KEY / GEMINI_API_KEY via env, SOPS bundle, or non-interactive 1Password Service Account (`op_env_path` + `op_secret_refs` in `~/.config/wrr/profile.json`).".into(),
                "Run `wrr doctor --live` to test `gemini-decision-1` and `gemini-3.5-flash-lite` grounding.".into(),
            ],
            vec!["GOOGLE_API_KEY".into(), "GEMINI_API_KEY".into(), "OP_SERVICE_ACCOUNT_TOKEN".into()],
        ),
        "model_search:gpt" => (
            vec![
                "Verify OAIPRO_API_KEY (or OPENAI_API_KEY) via env, configured `env_file_path`, or SOPS bundle.".into(),
                "Run `wrr doctor --live` to verify `gpt-5.4-mini` Responses web_search.".into(),
            ],
            vec!["OAIPRO_API_KEY".into(), "OPENAI_API_KEY".into()],
        ),
        "github" => (
            vec![
                "Provide `GITHUB_TOKEN` (or `GH_TOKEN`) via env or SOPS+age bundle for direct authenticated REST mode, OR run `gh auth login`.".into(),
                "Set `github_public_only: true` for zero-token unauthenticated public-only REST (automatically forced in isolated profiles even if set to `false`; private repos inaccessible; zero `gh` CLI fallback).".into(),
            ],
            vec!["GITHUB_TOKEN".into(), "GH_TOKEN".into()],
        ),
        "linear" => (
            vec![
                "Verify `orca linear search WRR --limit 1 --json`, set `LINEAR_API_KEY` via env/SOPS+age, or configure `remote_serve_urls` + `WRR_SERVE_TOKEN` to bridge via a remote `wrr serve` hub.".into(),
                "Optionally install/authenticate the `linear` CLI on your PATH.".into(),
            ],
            vec!["LINEAR_API_KEY".into(), "ORCA_CLI_COMMAND".into(), "WRR_REMOTE_URL".into(), "WRR_SERVE_TOKEN".into()],
        ),
        "opencli" => (
            vec![
                "Tier A anonymous public HTTP adapters (browser=false): hackernews, v2ex, wikipedia, arxiv, stackoverflow, crates, npm, substack, bluesky.".into(),
                "Run `opencli doctor` to inspect local OpenCLI installation; Tier C personal/login-required adapters remain hard-blocked.".into(),
            ],
            vec![],
        ),
        "opencli:weixin" => (
            vec![
                "Tier B public browser adapter (`opencli weixin search --site-session ephemeral -f json`); hard-blocked in isolated profiles unless `allow_opencli_weixin_in_isolated: true` and not listed in `disabled_sources`.".into(),
                "`opencli weixin download` is intentionally kept outside WRR.".into(),
            ],
            vec![],
        ),
        "tikhub-douyin" => (
            vec![
                "Register `tikhub-douyin` (`douyin_web_fetch_one_video`) in your mcporter catalog with Dimpane offline secret injection.".into(),
                "Paid extractor locked by default: pass `--allow-paid-extract` on `wrr open` (or `allow_paid_extract: true` on `POST /v1/open`) when authorized.".into(),
            ],
            vec!["SOPS_AGE_KEY_FILE".into()],
        ),
        "deepwiki" => (
            vec!["Free $0 builtin DeepWiki MCP adapter (official mcp.deepwiki.com only, no credentials); supply a valid owner/repo query or deepwiki:locator.".into()],
            vec![],
        ),
        "grep_app" => (
            vec!["Free $0 builtin grep.app MCP adapter (official mcp.grep.app only, no credentials).".into()],
            vec![],
        ),
        "deps_dev" => (
            vec!["Free $0 builtin deps.dev adapter (official api.deps.dev only, no credentials); query with an explicit ecosystem:package or owner/repo.".into()],
            vec![],
        ),
        "osv" => (
            vec!["Free $0 builtin OSV adapter (official api.osv.dev only, no credentials); query with a CVE/GHSA/RUSTSEC/PYSEC ID or ecosystem:package.".into()],
            vec![],
        ),
        "tikhub-wechat" => (
            vec![
                "Register `tikhub-wechat` (`wechat_mp_v2_fetch_article_detail_h5`) in your mcporter catalog with SOPS+age offline secret injection.".into(),
                "Paid extractor locked by default: pass `--allow-paid-extract` on `wrr open` (or `allow_paid_extract: true` on `POST /v1/open`) when authorized.".into(),
            ],
            vec!["SOPS_AGE_KEY_FILE".into()],
        ),
        "agent_reach" => (
            vec![
                "Run `agent-reach doctor` or `agent-reach channels` to verify available CLI search/read channels.".into(),
            ],
            vec![],
        ),
        "sag" => (
            vec![
                "Optional slot (non-blocking): set `WRR_SAG_URL=http://<host>:<port>` (and optional `WRR_SAG_TOKEN` / `WRR_SAG_MODE=dify|search`) to enable Zleap-AI/SAG read-only retrieval.".into(),
            ],
            vec!["WRR_SAG_URL".into(), "WRR_SAG_TOKEN".into(), "WRR_SAG_MODE".into()],
        ),
        "hindsight" => (
            vec![
                "Optional opt-in slot disabled by default per ADR-R06: set `WRR_ENABLE_HINDSIGHT=1` (and optional `WRR_HINDSIGHT_URL`) for external CLIs without native Hindsight MCP.".into(),
            ],
            vec!["WRR_ENABLE_HINDSIGHT".into(), "WRR_HINDSIGHT_URL".into(), "WRR_HINDSIGHT_BANK".into()],
        ),
        "gateway:magpie_nas" => (
            vec![
                "Optional fallback gateway (`magpie_url` in `~/.config/wrr/profile.json`); WRR automatically bypasses via direct LAN/API channels.".into(),
            ],
            vec!["WRR_MAGPIE_URL".into(), "WRR_LOCAL_BASE_URL".into()],
        ),
        "judge:jev" => (
            vec![
                "Run `jev doctor` and verify `TYPESAFE_API_KEY` / OS secret store.".into(),
            ],
            vec!["TYPESAFE_API_KEY".into()],
        ),
        "obsidian_qmd" => (
            vec![
                "Run `qmd status` and verify `WRR_OBSIDIAN_VAULT` (or `obsidian_vault_path` in `~/.config/wrr/profile.json`) is readable, OR configure `remote_serve_urls` + `WRR_SERVE_TOKEN` for transparent remote hub access.".into(),
            ],
            vec!["WRR_OBSIDIAN_VAULT".into(), "WRR_REMOTE_URL".into(), "WRR_SERVE_TOKEN".into()],
        ),
        _ if id.starts_with("tikhub-") || id == "context7" => (
            vec![
                format!("Run `mcporter --config ~/.mcporter/catalog.json list {}` to verify SOPS+age offline secret injection.", id),
            ],
            vec!["SOPS_AGE_KEY_FILE".into()],
        ),
        _ => (
            vec!["Run `wrr doctor --live --json` to verify channel status.".into()],
            vec![],
        ),
    }
}
