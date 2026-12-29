use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use std::io::{self, Write};
use std::path::PathBuf;
use wrr::channels::ChannelsManager;
use wrr::decision::JudgeMode;
use wrr::doctor::run_doctor;
use wrr::feedback::run_feedback;
use wrr::profile::{
    install_explicit_profile, load_profile, reject_blank_explicit_profile, resolved_cache_dir,
    resolved_state_dir,
};
use wrr::remote::RemoteMode;
use wrr::secrets::SecretStore;
use wrr::serve::run_serve;
use wrr::setup::run_setup;
use wrr::sources::web_extract::CaptchaRequiredError;
use wrr::status::{build_status_report, StatusView};
use wrr::types::{DeliveryMode, OpenDepth, OpenOptions, OpenResponse, QueryResponse};
use wrr::verify::{QueryOptions, ResearchEngine};

#[derive(Parser, Debug)]
#[command(
    name = "wrr",
    version,
    about = "WRR Magpie: Declarative pure-gateway web & local information router"
)]
struct Cli {
    /// Profile JSON path (equivalent to WRR_PROFILE_PATH; takes precedence over it).
    /// An explicit profile is validated strictly and never falls back to the default profile.
    #[arg(long, global = true, value_name = "PATH")]
    profile: Option<PathBuf>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Read-only financial data through hithink-finance
    Hithink(wrr::sources::hithink::bridge::Args),
    /// Run a verified gateway query (deterministic fast-path by default)
    Query {
        /// Question or exact identifier (DOI, arXiv ID, OpenAlex W-ID, Linear key, crate/pypi/npm, GitHub URL, Obsidian note)
        question: String,
        /// Optional background context for routing & planning
        #[arg(long)]
        context: Option<String>,
        /// Resume or bind a persistent session ledger ID
        #[arg(long)]
        session: Option<String>,
        /// Host steering / checkpoint approval instruction
        #[arg(long)]
        steering: Option<String>,
        /// Decision judge backend: auto|local|jev|google-decision-1|heuristic
        #[arg(long, default_value = "auto")]
        judge: String,
        /// Delivery mode: auto|fast|batch|staged
        #[arg(long, default_value = "auto")]
        mode: String,
        /// Optional comma-separated list of explicit source IDs or group specs (e.g. obsidian_qmd,linear or group/x,group/web)
        #[arg(long)]
        sources: Option<String>,
        /// Optional semantic routing group(s) (e.g. x, web, tech-code, academic, vault)
        #[arg(long, value_delimiter = ',')]
        group: Vec<String>,
        /// Exclude source IDs or families on every hop
        #[arg(long, visible_alias = "exclude", value_delimiter = ',')]
        exclude_sources: Vec<String>,
        /// Require all listed topic and capability tags
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        /// Use full planning and judgment, including for single-source lookups
        #[arg(long)]
        deep: bool,
        /// Maximum autonomous escalation hops (explicit values above one request deep research)
        #[arg(long)]
        max_hops: Option<usize>,
        /// Explicitly authorize paid query providers when `channels.default_paid_locked` is true
        #[arg(long, visible_alias = "allow-paid-providers", default_value_t = false)]
        allow_paid: bool,
        /// Explicitly authorize paid Monid endpoints (default: false; fail-closed $0 free-only)
        #[arg(long, default_value_t = false)]
        allow_paid_monid: bool,
        /// Per-run USD spend cap when executing Monid endpoints
        #[arg(long, default_value_t = 0.05)]
        max_monid_usd: f64,
        /// Per-request paid cost cap in USD (default $0.05, --deep $0.25; hard maximum $1.00)
        #[arg(long, allow_hyphen_values = true)]
        max_cost_usd: Option<f64>,
        /// Forward query to a remote `wrr serve` hub (`--remote` uses configured `remote_serve_urls`; `--remote <URL>` targets an explicit hub)
        #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "URL")]
        remote: Option<String>,
        #[arg(long, value_enum, default_value = "auto")]
        remote_mode: RemoteMode,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Open and read a primary locator (Obsidian .md, Linear ENG-123, crate/pypi/npm, OpenAlex/DOI/arXiv, GitHub URL, or HTTP URL)
    Open {
        /// File path, identifier, or URL locator
        locator: String,
        /// Optional 1-based inclusive line window formatted as start:end (e.g., 1:60)
        #[arg(long)]
        lines: Option<String>,
        /// Perform L0 URL normalization & short-link resolution ONLY (zero body fetch, zero paid calls)
        #[arg(long, default_value_t = false)]
        l0_only: bool,
        /// Extraction depth for vertical public extractors (e.g. x_public): standard|deep
        #[arg(long, default_value = "standard")]
        depth: String,
        /// Explicit CSV subset of layers (detail,article,comments,author_profile,author_works)
        #[arg(long)]
        layers: Option<String>,
        /// Optional enclosing X status ID (for resolving opaque /i/article/{id} URLs)
        #[arg(long)]
        source_status_id: Option<String>,
        /// Optional extraction group (defaults to group/extract)
        #[arg(long)]
        group: Option<String>,
        /// Preferred HTML extractor: auto|webxtract|defuddle|html_parser
        #[arg(long, default_value = "auto")]
        extractor: String,
        /// Explicitly authorize paid vertical extractors (e.g. tikhub-wechat); default false
        #[arg(long, default_value_t = false)]
        allow_paid_extract: bool,
        /// Explicitly authorize paid Monid endpoints (default: false; fail-closed $0 free-only)
        #[arg(long, default_value_t = false)]
        allow_paid_monid: bool,
        /// Per-run USD spend cap when executing Monid endpoints
        #[arg(long, default_value_t = 0.05)]
        max_monid_usd: f64,
        /// Per-request paid cost cap in USD (default $0.05, --deep $0.25; hard maximum $1.00)
        #[arg(long, allow_hyphen_values = true)]
        max_cost_usd: Option<f64>,
        /// Forward open request to a remote `wrr serve` hub (`--remote` uses configured `remote_serve_urls`; `--remote <URL>` targets an explicit hub)
        #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "URL")]
        remote: Option<String>,
        #[arg(long, value_enum, default_value = "auto")]
        remote_mode: RemoteMode,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Inspect health of all decision backends, model scouts, and vertical primary sources
    Doctor {
        /// Perform active live probes against every configured channel
        #[arg(long)]
        live: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Show Web-Ready gateway status (wrr.status.v1) with groups, providers, quotas, and topology
    Status {
        /// Optional semantic group filter (e.g. tech-code, group/web, academic)
        #[arg(long)]
        group: Option<String>,
        /// View detail level: summary|full
        #[arg(long, default_value = "full")]
        view: String,
        /// Explicitly refresh local quota cache via $0 official probes (TTL/cooldown gated)
        #[arg(long)]
        refresh_quotas: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Run lightweight multi-CLI & cross-device HTTP JSON server (fail-closed auth on non-loopback)
    Serve {
        /// Socket address to bind (non-loopback requires WRR_SERVE_TOKEN)
        #[arg(long, default_value = "127.0.0.1:18991")]
        bind: String,
    },
    /// Show zero-plaintext setup and recovery guidance grouped by fault class
    Setup {
        /// Optional channel filter (e.g., linear, opencli, sag, model_search:grok)
        #[arg(long)]
        channel: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Aggregate operational faults into desensitized local GitHub Issue drafts (never auto-submitted)
    Feedback {
        /// Maximum number of aggregated fault fingerprints to include
        #[arg(long, default_value_t = 10)]
        limit: usize,
        /// Optional single output Markdown file path (default: .cache/feedback/issue-<fp>.md)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Garbage-collect expired sessions/orphan locks and safely rotate operations.jsonl
    Gc {
        /// Retention window in days for inactive session ledgers
        #[arg(long, default_value_t = 14)]
        days: u64,
        /// Explicitly delete expired entries and rotate the operations log (default: dry-run)
        #[arg(long, default_value_t = false)]
        apply: bool,
        /// Explicitly request read-only dry-run mode (the default; conflicts with --apply)
        #[arg(long, default_value_t = false, conflicts_with = "apply")]
        dry_run: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
}

fn parse_line_range(raw: &str) -> Result<(usize, usize)> {
    let (s, e) = raw
        .split_once(':')
        .ok_or_else(|| anyhow!("--lines must be formatted as start:end (e.g. 1:60)"))?;
    let start: usize = s.trim().parse()?;
    let end: usize = e.trim().parse()?;
    if start == 0 || end < start {
        anyhow::bail!(
            "invalid line range {}:{} (must be 1-based and start <= end)",
            start,
            end
        );
    }
    Ok((start, end))
}

fn parse_open_layers(raw: &str) -> Result<Vec<String>> {
    const ALLOWED: &[&str] = &[
        "detail",
        "article",
        "comments",
        "author_profile",
        "author_works",
    ];
    let mut out = Vec::new();
    for part in raw.split(',') {
        let name = part.trim().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        if !ALLOWED.contains(&name.as_str()) {
            anyhow::bail!(
                "unknown --layers entry '{}'; expected subset of detail,article,comments,author_profile,author_works",
                name
            );
        }
        if !out.contains(&name) {
            out.push(name);
        }
    }
    if out.is_empty() {
        anyhow::bail!("--layers must specify at least one valid layer");
    }
    Ok(out)
}

fn validate_max_monid_usd(max_monid_usd: f64) -> Result<f64> {
    if !max_monid_usd.is_finite() || max_monid_usd < 0.0 {
        anyhow::bail!("--max-monid-usd must be a non-negative finite USD amount");
    }
    Ok(max_monid_usd)
}

fn print_query_response(resp: &QueryResponse, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(resp)?);
    } else {
        println!(
            "Session: {} (mode={}, hops={}/{}, judge={})",
            resp.session_id,
            resp.delivery_mode,
            resp.hops_executed,
            resp.max_hops,
            resp.judgment.backend_used
        );
        println!("{}", resp.summary);
        for (id, route) in &resp.source_metadata {
            println!("  {id} {route}");
        }
        for (id, error) in &resp.source_errors {
            eprintln!("  {id} {error}");
        }
        println!("\nCitations ({}):", resp.citations.len());
        for c in &resp.citations {
            println!(
                "  [{}] {} — {} ({})",
                c.index, c.title, c.locator, c.source_family
            );
        }
    }
    Ok(())
}

fn print_open_response(resp: &OpenResponse, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(resp)?);
    } else {
        println!(
            "# {} ({}, depth={:?}, lines={:?}/{})",
            resp.title, resp.source, resp.read_depth, resp.line_range, resp.total_lines
        );
        println!("{}", resp.content);
    }
    Ok(())
}

// Narrow only the existing per-query path. Matching configuration cannot prove
// that a bearer was issued for this purpose or has exclusive group access.
fn check_direct_query(cli: &Cli) -> Option<()> {
    use std::env::{var, var_os};
    use wrr::profile;
    if var_os("WRR_DIRECT_HUB_KEY").is_none() || matches!(cli.command, Commands::Serve { .. }) {
        return Some(());
    }
    let Commands::Query { judge, remote, remote_mode, .. } = &cli.command else {
        return None;
    };
    for (name, _) in std::env::vars_os() {
        let name = name.to_string_lossy();
        if name.starts_with("WRR_DIRECT_") && !matches!(name.as_ref(),
            "WRR_DIRECT_PROTOCOL" | "WRR_DIRECT_QWEN_SOURCE_URL" | "WRR_DIRECT_HUB_KEY")
        {
            return None;
        }
    }
    if cli.profile.is_some() || var_os("WRR_PROFILE_PATH").is_some()
        || judge != "local" || remote.is_some() || *remote_mode != RemoteMode::LocalOnly
        || var("WRR_DIRECT_PROTOCOL").ok()? != "v1"
    {
        return None;
    }
    let key = var("WRR_DIRECT_HUB_KEY").ok()?;
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let source = var("WRR_DIRECT_QWEN_SOURCE_URL").ok()?;
    let host: std::net::Ipv4Addr = source.strip_prefix("http://")?
        .strip_suffix(":8088/v1")?.parse().ok()?;
    if !(host.is_loopback() || host.is_private())
        || profile::resolved_local_judge_url() != source || profile::resolved_planner_url() != source
        || profile::resolved_local_judge_model() != "qwen" || profile::resolved_planner_model() != "qwen"
    {
        return None;
    }
    for (name, expected) in [("WRR_LOCAL_MODEL", "qwen"), ("WRR_PLANNER_MODEL", "qwen"),
        ("WRR_LOCAL_BASE_URL", source.as_str()), ("WRR_PLANNER_BASE_URL", source.as_str())]
    {
        if var_os(name).is_some_and(|v| v != expected) {
            return None;
        }
    }
    let p = match profile::profile_path() {
        Some(path) if path.try_exists().ok()? => profile::validate_profile_file(&path).ok()?,
        _ => profile::ProfileConfig::default(),
    };
    if ["h200/qwen", "group/lllm", "gateway:magpie_nas"].iter()
        .any(|id| profile::is_source_disabled_in(&p.disabled_sources, id))
        || p.remote_serve_url.is_some() || !p.remote_serve_urls.is_empty()
        || !p.remote_preferred_sources.is_empty() || p.opencli_remote_ssh.is_some()
        || profile::remote_preferences().1
        || var_os("WRR_REMOTE_FALLBACK_TO_LOCAL").is_some_and(|v| !matches!(v.to_str(), Some("false" | "0" | "off" | "no")))
        || ["WRR_REMOTE_URL", "WRR_REMOTE_SERVE_URLS", "WRR_REMOTE_PREFERRED_SOURCES",
            "WRR_OPENCLI_REMOTE_SSH", "WRR_LOCAL_API_KEY", "WRR_PLANNER_API_KEY"]
            .iter().any(|name| var_os(name).is_some())
    {
        return None;
    }
    Some(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    check_direct_query(&cli).ok_or_else(|| anyhow!("direct_access_denied"))?;
    // Set before the async runtime starts so no other thread observes the environment change.
    if let Some(p) = &cli.profile {
        reject_blank_explicit_profile(Some(p.as_os_str()))?;
        std::env::set_var("WRR_PROFILE_PATH", p);
    }
    install_explicit_profile()?;
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    // Unoptimized query and doctor futures exceed the default MSVC main stack.
    #[cfg(all(windows, debug_assertions))]
    runtime.thread_stack_size(8 * 1024 * 1024);
    let runtime = runtime.enable_all().build()?;
    #[cfg(all(windows, debug_assertions))]
    {
        return std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(move || runtime.block_on(run(cli)))?
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
    }
    #[cfg(not(all(windows, debug_assertions)))]
    runtime.block_on(run(cli))
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Hithink(args) => args.run().await?,
        Commands::Query {
            question,
            context,
            session,
            steering,
            judge,
            mode,
            sources,
            group,
            exclude_sources,
            tags,
            deep,
            max_hops,
            allow_paid,
            allow_paid_monid,
            max_monid_usd,
            max_cost_usd,
            remote,
            remote_mode,
            json,
        } => {
            let max_cost_usd = match max_cost_usd {
                Some(v) => Some(wrr::usage_ledger::validate_explicit_max_cost_usd(v)?),
                None => None,
            };
            let judge_mode = JudgeMode::from_str_cli(&judge)?;
            let mut delivery_mode = DeliveryMode::from_str_cli(&mode)?;
            if !deep
                && !matches!(judge_mode, JudgeMode::Local | JudgeMode::Jev)
                && max_hops.unwrap_or(1) <= 1
                && delivery_mode == DeliveryMode::Auto
            {
                delivery_mode = DeliveryMode::Fast;
            }
            let max_monid_usd = validate_max_monid_usd(max_monid_usd)?;
            let explicit_sources = sources.map(|csv| {
                csv.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            });

            let engine = ResearchEngine::routed(judge_mode, remote_mode, remote.as_deref())?;
            let profile = load_profile();
            let default_paid_locked = engine
                .channels_manager()
                .snapshot()
                .config
                .default_paid_locked;
            let is_isolated = profile.is_isolated()
                || wrr::profile::resolved_obsidian_isolation_enabled();
            let allow_paid_providers = wrr::channels::resolve_effective_cli_allow_paid(
                allow_paid,
                profile.allow_paid_providers,
                default_paid_locked,
                is_isolated,
            );
            let opts = QueryOptions {
                question,
                context,
                session_id: session,
                steering,
                judge_mode,
                delivery_mode,
                explicit_sources,
                exclude_sources,
                tags,
                allow_paid_monid,
                max_monid_usd,
                groups: group,
                allow_paid_providers,
                max_cost_usd,
                caller_id: Some("cli".to_string()),
                ..Default::default()
            }
            .with_depth(deep, max_hops);

            if delivery_mode == DeliveryMode::Staged {
                let mut stdout = io::stdout();
                let mut emit = |ev: serde_json::Value| {
                    if let Ok(line) = serde_json::to_string(&ev) {
                        let _ = writeln!(stdout, "{}", line);
                        let _ = stdout.flush();
                    }
                };
                if let Err(err) = engine.run_query_with_emitter(opts, Some(&mut emit)).await {
                    if let Some(ce) = err.downcast_ref::<CaptchaRequiredError>() {
                        println!("{}", serde_json::to_string(&ce.to_error_json())?);
                        std::process::exit(2);
                    }
                    return Err(err);
                }
            } else {
                match engine.run_query(opts).await {
                    Ok(resp) => print_query_response(&resp, json)?,
                    Err(err) => {
                        if let Some(ce) = err.downcast_ref::<CaptchaRequiredError>() {
                            if json {
                                println!("{}", serde_json::to_string_pretty(&ce.to_error_json())?);
                            } else {
                                eprintln!("{}", wrr::telemetry::sanitize_error_text(&ce.to_string()));
                            }
                            std::process::exit(2);
                        }
                        return Err(err);
                    }
                }
            }
        }
        Commands::Open {
            locator,
            lines,
            l0_only,
            depth,
            layers,
            source_status_id,
            group,
            extractor,
            allow_paid_extract,
            allow_paid_monid,
            max_monid_usd,
            max_cost_usd,
            remote,
            remote_mode,
            json,
        } => {
            let max_cost_usd = match max_cost_usd {
                Some(v) => Some(wrr::usage_ledger::validate_explicit_max_cost_usd(v)?),
                None => None,
            };
            let line_range = match lines {
                Some(ref s) => Some(parse_line_range(s)?),
                None => None,
            };
            let parsed_depth = OpenDepth::from_str_cli(&depth)?;
            let parsed_layers = match layers {
                Some(ref s) => Some(parse_open_layers(s)?),
                None => None,
            };
            let max_monid_usd = validate_max_monid_usd(max_monid_usd)?;
            let engine = ResearchEngine::routed(JudgeMode::Heuristic, remote_mode, remote.as_deref())?;
            let profile = load_profile();
            let default_paid_locked = engine
                .channels_manager()
                .snapshot()
                .config
                .default_paid_locked;
            let is_isolated = profile.is_isolated()
                || wrr::profile::resolved_obsidian_isolation_enabled();
            let caller_allow_paid = wrr::channels::resolve_effective_allow_paid_extract(
                allow_paid_extract,
                profile.allow_paid_providers,
                default_paid_locked,
                is_isolated,
            );
            let open_opts = OpenOptions {
                line_range,
                l0_only,
                depth: parsed_depth,
                layers: parsed_layers,
                source_status_id: source_status_id
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                allow_paid_extract: caller_allow_paid,
                allow_paid_monid,
                max_monid_usd,
                group,
                extractor: Some(extractor),
                caller_allow_paid: Some(caller_allow_paid),
                allowed_groups: None,
                tenant_taint: Vec::new(),
                max_cost_usd,
                caller_id: Some("cli".to_string()),
                cost_budget: None,
            };
            let res = engine.sources().open_locator_with_options(&locator, open_opts).await;
            match res {
                Ok(resp) => print_open_response(&resp, json)?,
                Err(err) => {
                    if let Some(ce) = err.downcast_ref::<CaptchaRequiredError>() {
                        if json {
                            println!("{}", serde_json::to_string_pretty(&ce.to_error_json())?);
                        } else {
                            eprintln!("{}", wrr::telemetry::sanitize_error_text(&ce.to_string()));
                        }
                        std::process::exit(2);
                    }
                    return Err(err);
                }
            }
        }
        Commands::Status { group, view, refresh_quotas, json } => {
            let view_mode = StatusView::from_str_opt(Some(&view))?;
            let channels = ChannelsManager::from_env_and_profile();
            let ch_state = channels.snapshot();
            let profile = load_profile();
            let secrets = SecretStore::new();
            if refresh_quotas {
                let _ = wrr::quota_ledger::refresh_quotas_for_profile(&profile, &secrets).await;
            }
            let quota_cache_dir = wrr::profile::resolved_quota_cache_dir_for_profile(&profile);
            let report = build_status_report(
                &ch_state,
                &resolved_state_dir(),
                &quota_cache_dir,
                &profile,
                &secrets,
                group.as_deref(),
                view_mode,
            );
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "WRR Status (schema={}, v={}, rev={}, stale={}):",
                    report.schema_version, report.version, report.config_revision, report.stale
                );
                println!(
                    "  providers: total={} active_verified={} configured_untested={} degraded={} cooldown_429={} quota_exhausted={} empty_shell={} disabled={} missing_config={}",
                    report.summary.total_providers,
                    report.summary.active_verified,
                    report.summary.configured_untested,
                    report.summary.degraded,
                    report.summary.cooldown_429,
                    report.summary.quota_exhausted,
                    report.summary.empty_shell,
                    report.summary.disabled,
                    report.summary.missing_config,
                );
                println!(
                    "  groups: total={} healthy={} failover={} degraded={} down={} default_paid_locked={}",
                    report.summary.total_groups,
                    report.summary.healthy_groups,
                    report.summary.failover_groups,
                    report.summary.degraded_groups,
                    report.summary.down_groups,
                    report.summary.default_paid_locked,
                );
                if let Some(ref groups) = report.groups {
                    for g in groups {
                        println!(
                            "  - {} ({}, {}): primary={}",
                            g.id,
                            g.routing,
                            g.state,
                            g.active_primary.as_deref().unwrap_or("-")
                        );
                    }
                }
                if let Some(ref providers) = report.providers {
                    for p in providers {
                        if let Some(ref detail) = p.detail {
                            println!("  * {} [{}]: {}", p.id, p.state, detail);
                        }
                    }
                }
            }
        }
        Commands::Doctor { live, json } => {
            let report = run_doctor(live).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "WRR Doctor (live={}, cache={}):",
                    report.live_probed, report.cache_path
                );
                println!("Remote hub {}", report.remote_hub);
                for (id, route) in &report.source_routes {
                    println!("  {id} {route}");
                }
                for ch in &report.channels {
                    println!(
                        "  [{:?}] {:<24} {:<16} {}ms — {}",
                        ch.status,
                        ch.id,
                        ch.category,
                        ch.latency_ms
                            .map(|m| m.to_string())
                            .unwrap_or_else(|| "-".into()),
                        ch.detail
                    );
                }
            }
        }
        Commands::Serve { bind } => {
            run_serve(&bind).await?;
        }
        Commands::Setup { channel, json } => {
            let report = run_setup(channel.as_deref()).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("WRR Setup (v{}):", report.version);
                println!("  Ready ({}): {}", report.ready_channels.len(), report.ready_channels.join(", "));
                let groups = [
                    ("missing_config", &report.missing_config),
                    ("expired_auth_or_session", &report.expired_auth_or_session),
                    ("upstream_degraded", &report.upstream_degraded),
                    ("optional_unconfigured", &report.optional_unconfigured),
                ];
                for (name, items) in groups {
                    if !items.is_empty() {
                        println!("\n[{}] ({}):", name, items.len());
                        for it in items {
                            println!("  - {}: {}", it.channel, it.detail);
                            for step in &it.remediation {
                                println!("      * {}", step);
                            }
                        }
                    }
                }
            }
        }
        Commands::Feedback { limit, out, json } => {
            let report = run_feedback(limit, out.as_deref()).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "WRR Feedback (v{}, auto_submitted={}, drafts={}):",
                    report.version,
                    report.auto_submitted,
                    report.draft_files.len()
                );
                for agg in &report.aggregates {
                    println!(
                        "  [{}] {} ({:?}/{}) x{} -> {}",
                        agg.fingerprint,
                        agg.channel,
                        agg.fault_class,
                        agg.reason_code,
                        agg.occurrences,
                        agg.draft_path
                    );
                }
            }
        }
        Commands::Gc { days, apply, dry_run, json } => {
            if dry_run && apply {
                anyhow::bail!("--dry-run and --apply are mutually exclusive");
            }
            let cache_dir = resolved_cache_dir();
            let report = wrr::session::gc_cache(&cache_dir, days, apply)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "WRR GC (dry_run={}, days={}): sessions_scanned={} expired_sessions={} removed_sessions={} orphan_locks={} removed_orphan_locks={} skipped_active_locks={} skipped_held_sessions={} operations_bytes={} operations_rotated={} archive={}",
                    report.dry_run,
                    report.days,
                    report.sessions_scanned,
                    report.expired_sessions,
                    report.expired_sessions_removed,
                    report.orphan_locks,
                    report.orphan_locks_removed,
                    report.skipped_active_locks,
                    report.skipped_held_sessions,
                    report.operations_bytes,
                    report.operations_rotated,
                    report.operations_archive.as_deref().unwrap_or("-")
                );
            }
        }
    }
    Ok(())
}
