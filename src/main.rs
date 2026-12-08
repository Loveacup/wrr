use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use std::io::{self, Write};
use std::path::PathBuf;
use wrr::decision::JudgeMode;
use wrr::doctor::run_doctor;
use wrr::feedback::run_feedback;
use wrr::serve::run_serve;
use wrr::setup::run_setup;
use wrr::types::DeliveryMode;
use wrr::verify::{QueryOptions, ResearchEngine};

#[derive(Parser, Debug)]
#[command(
    name = "wrr",
    version,
    about = "WRR Next: Multi-backend decision-driven research router"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run a multi-source verified research query with autonomous depth escalation
    Query {
        /// Research question or exact identifier (DOI, arXiv ID, OpenAlex W-ID, Linear key, crate/pypi/npm, GitHub URL, Obsidian note)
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
        /// Optional comma-separated list of explicit source IDs to query
        #[arg(long)]
        sources: Option<String>,
        /// Maximum autonomous escalation hops
        #[arg(long, default_value_t = 3)]
        max_hops: usize,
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

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Query {
            question,
            context,
            session,
            steering,
            judge,
            mode,
            sources,
            max_hops,
            json,
        } => {
            let judge_mode = JudgeMode::from_str_cli(&judge)?;
            let delivery_mode = DeliveryMode::from_str_cli(&mode)?;
            let explicit_sources = sources.map(|csv| {
                csv.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            });
            let engine = ResearchEngine::new(judge_mode);
            let opts = QueryOptions {
                question,
                context,
                session_id: session,
                steering,
                judge_mode,
                delivery_mode,
                explicit_sources,
                max_hops,
            };

            if delivery_mode == DeliveryMode::Staged {
                let mut stdout = io::stdout();
                let mut emit = |ev: serde_json::Value| {
                    if let Ok(line) = serde_json::to_string(&ev) {
                        let _ = writeln!(stdout, "{}", line);
                        let _ = stdout.flush();
                    }
                };
                let _ = engine.run_query_with_emitter(opts, Some(&mut emit)).await?;
            } else {
                let resp = engine.run_query(opts).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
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
                    println!("\nCitations ({}):", resp.citations.len());
                    for c in &resp.citations {
                        println!(
                            "  [{}] {} — {} ({})",
                            c.index, c.title, c.locator, c.source_family
                        );
                    }
                }
            }
        }
        Commands::Open {
            locator,
            lines,
            json,
        } => {
            let line_range = match lines {
                Some(ref s) => Some(parse_line_range(s)?),
                None => None,
            };
            let engine = ResearchEngine::new(JudgeMode::Heuristic);
            let resp = engine.sources().open_locator(&locator, line_range).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!(
                    "# {} ({}, depth={:?}, lines={:?}/{})",
                    resp.title, resp.source, resp.read_depth, resp.line_range, resp.total_lines
                );
                println!("{}", resp.content);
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
    }
    Ok(())
}
