use crate::{
    profile,
    secrets::SecretStore,
    sources::{l0, web_extract, SourceRegistry},
    types::EvidenceItem,
    vfs::*,
};
use anyhow::{anyhow, bail, ensure, Result};
use clap::{Args, ValueEnum};
use futures::{stream::FuturesUnordered, StreamExt};
use serde_json::json;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
use tokio::time::timeout;
#[derive(Args, Debug)]
pub struct Ask {
    pub question: String,
    /// Run the selected connector's due free positive control instead of a search.
    #[arg(long)]
    pub weekly_probe: bool,
    #[arg(long, value_enum, default_value = "quick")]
    pub brief: Mode,
    #[arg(long, value_delimiter = ',')]
    pub sources: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    pub group: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    pub exclude: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    pub tags: Vec<String>,
    #[arg(long,value_parser=["any_strict"])]
    pub tags_match: Option<String>,
    #[arg(long)]
    pub synthesize: bool,
    #[arg(long)]
    pub no_brain: bool,
    #[arg(long)]
    pub raw: bool,
}
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Mode {
    Quick,
    Structured,
    Research,
}
#[derive(Args, Debug)]
pub struct Inspect {
    #[arg(required = true)]
    pub pointers: Vec<String>,
    #[arg(long)]
    pub grep: Option<String>,
    #[arg(long, default_value_t = 0)]
    pub context_lines: usize,
    #[arg(long, default_value_t = 8192)]
    pub max_bytes: usize,
}
fn print_guarded(
    store: &DiskStore,
    a: &AuthorizationContext,
    action: &str,
    s: &str,
    raw: bool,
) -> Result<()> {
    drop(store.output_guard(a, action)?);
    crate::delivery::emit(s)?;
    {
        let dir = profile::resolved_state_dir();
        if std::fs::create_dir_all(&dir).is_err() {
            return Ok(());
        }
        let path = dir.join("usage-aggregate.json");
        if let Ok(Some(_guard)) =
            crate::session::try_acquire_file_lock(&dir.join("usage-aggregate.lock"))
        {
            let mut counts = crate::usage_ledger::read_brief_counts(&dir);
            let key = format!(
                "{}:{}:{}:{}",
                env!("CARGO_PKG_VERSION"),
                if a.egress_policy.contains("hub") {
                    "standard"
                } else {
                    "isolated"
                },
                action,
                raw
            );
            let count = counts.entry(key).or_default();
            *count = count.saturating_add(1);
            let _ =
                crate::session::atomic_write_bytes_mode_0600(&path, &serde_json::to_vec(&counts)?);
        }
        Ok(())
    }
}
pub async fn inspect(args: Inspect) -> Result<()> {
    ensure!(
        args.max_bytes > 0 && args.max_bytes <= 8192,
        "invalid_max_bytes"
    );
    let a = crate::access::current()
        .ok_or_else(|| anyhow!("missing_grant"))?
        .auth;
    a.check("inspect")?;
    let store = DiskStore::local(&a)?;
    let pattern = args.grep;
    let mut out = String::new();
    let deadline =
        tokio::time::Instant::now() + crate::access::remaining(Duration::from_millis(2400))?;
    for p in args.pointers {
        let text = match store.read_span(&a, &p) {
            Ok(t) => t,
            Err(e)
                if matches!(
                    e.to_string().as_str(),
                    "scope_denied" | "vfs_blob_remote_only"
                ) =>
            {
                tokio::time::timeout_at(deadline, remote_read(&store, &a, &p))
                    .await
                    .map_err(|_| anyhow!("revocation_freshness_unverifiable"))??
            }
            Err(e) => return Err(e),
        };
        let lines: Vec<_> = text.lines().collect();
        let mut selected = vec![pattern.is_none(); lines.len()];
        if let Some(re) = &pattern {
            for (i, l) in lines.iter().enumerate() {
                if l.contains(re) {
                    let end = i.saturating_add(args.context_lines).min(lines.len() - 1);
                    selected[i.saturating_sub(args.context_lines)..=end].fill(true);
                }
            }
        }
        let header = format!("{p}\n");
        ensure!(
            out.len() + header.len() <= args.max_bytes,
            "inspect_budget_exceeded"
        );
        out.push_str(&header);
        for (i, l) in lines.iter().enumerate() {
            if selected[i] {
                let line = format!("{} {l}\n", i + 1);
                if out.len() + line.len() > args.max_bytes {
                    break;
                }
                out.push_str(&line)
            }
        }
    }
    print_guarded(&store, &a, "inspect", &out, false)
}
async fn remote_read(store: &DiskStore, a: &AuthorizationContext, p: &str) -> Result<String> {
    ensure!(a.egress_policy.contains("hub"), "vfs_blob_remote_only");
    let base = profile::resolved_remote_serve_urls()
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("vfs_blob_remote_only"))?;
    let token = std::env::var("WRR_SERVE_TOKEN")
        .map_err(|_| anyhow!("revocation_freshness_unverifiable"))?;
    ensure!(!token.trim().is_empty(), "authorization_denied");
    let pointer = p.split('#').next().unwrap();
    ensure!(
        regex::Regex::new(r"^ev://[0-9a-f]{24}/[0-9a-f]{12}$")?.is_match(pointer),
        "invalid_pointer"
    );
    let pin = std::fs::read(
        std::env::var_os("WRR_PUBLIC_KEY_FILE")
            .ok_or_else(|| anyhow!("revocation_freshness_unverifiable"))?,
    )?;
    ensure!(pin.len() == 32, "invalid_pin");
    ensure!(
        std::env::var_os("WRR_REMOTE_DELEGATION_FILE").is_none(),
        "vfs_blob_remote_only"
    );
    let key = digest(&serde_json::to_vec(&(&base, &token, pointer, &pin))?);
    if let Some(b) = store.published(a, &key, pointer, &pin, None)? {
        return b.span(p);
    }
    let endpoint = url::Url::parse(&base)?.join("/v1/vfs/inspect")?;

    let r = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()?
        .get(endpoint)
        .bearer_auth(token)
        .query(&[("pointer", pointer)])
        .send()
        .await
        .map_err(|_| anyhow!("revocation_freshness_unverifiable"))?;
    ensure!(r.status().as_u16() != 404, "vfs_blob_remote_only");
    ensure!(r.status().is_success(), "remote_inspect_denied");
    let b = r.json::<crate::access::Published>().await?;
    store
        .published(a, &key, pointer, &pin, Some(b))?
        .ok_or_else(|| anyhow!("vfs_blob_remote_only"))?
        .span(p)
}

async fn fetch(url: &str) -> Result<Document> {
    let parsed = l0::validate_public_url_sync(url)?;
    let target = if parsed.path() == "/" && parsed.query().is_none() {
        parsed.join("/llms.txt")?
    } else {
        parsed.clone()
    };
    let mut r = crate::public_egress::get(target.clone()).await?;
    if target != parsed && r.status().as_u16() == 404 {
        let mut body = Vec::new();
        while let Some(chunk) = r.chunk().await? {
            ensure!(body.len() + chunk.len() <= 2_000_000, "truncated_body");
            body.extend_from_slice(&chunk);
        }
        if let Some(w) = web_extract::detect_verification_wall(
            &String::from_utf8_lossy(&body),
            target.as_str(),
            404,
        ) {
            return Err(w.into());
        }
        r = crate::public_egress::get(parsed.clone()).await?;
    }
    let status = r.status();
    let mut data = Vec::new();
    while let Some(chunk) = r.chunk().await? {
        ensure!(data.len() + chunk.len() <= 2_000_000, "truncated_body");
        data.extend_from_slice(&chunk)
    }
    if let Some(w) =
        web_extract::detect_verification_wall(&String::from_utf8_lossy(&data), url, status.as_u16())
    {
        return Err(w.into());
    }
    ensure!(
        status.is_success() && status.as_u16() != 206,
        "upstream_status_{status}"
    );
    let original = String::from_utf8(data)?;
    let (text, extractor_version, published_at) =
        if web_extract::looks_like_html_document(&original) {
            let d = web_extract::extract_web_document_with_order(
                &original,
                url,
                &["webxtract".into(), "html_parser".into()],
            )
            .await;
            (
                d.content,
                if d.extractor == "webxtract" {
                    "webxtract@0.0.7".to_owned()
                } else {
                    d.extractor
                },
                d.published_at,
            )
        } else {
            (original.clone(), "raw_md@1".into(), None)
        };
    let mut taint = Taint::default();
    taint.origins.insert(r.url().to_string());
    taint.restrictions.extend(profile::resolved_tenant_taint());
    if parsed.scheme() != "https" {
        taint.level = 1;
    }
    Ok(Document {
        source: url.into(),
        text,
        original,
        extractor_version,
        representation_variant: "text".into(),
        published_at,
        observed_at: chrono::Utc::now().to_rfc3339(),
        taint,
        complete: true,
        ..Default::default()
    })
}
fn from_item(i: EvidenceItem) -> Document {
    let text = i.excerpt.unwrap_or(i.snippet);
    let mut taint = Taint {
        level: if matches!(i.source.as_str(), "obsidian_qmd" | "hindsight") {
            2
        } else {
            1
        },
        injection: i.injection_flagged,
        ..Default::default()
    };
    taint.restrictions.extend(i.restrictions);
    taint.restrictions.extend(profile::resolved_tenant_taint());
    taint.origins.insert(i.source);
    Document {
        source: i.locator,
        original: text.clone(),
        text,
        extractor_version: "search@1".into(),
        representation_variant: "excerpt".into(),
        published_at: i.published_at,
        updated_at: i.updated_at,
        observed_at: i.observed_at,
        event_at: None,
        taint,
        truncated_ratio: i.metadata["truncated_ratio"].as_f64(),
        zone: i.vault_zone,
        status: i.vault_status,
        wikilinks: i.wikilinks,
        backlinks: i.backlinks,
        complete: i.metadata.get("truncated").and_then(|v| v.as_bool()) != Some(true),
    }
}
fn selectors(args: &Ask, cfg: &crate::channels::ChannelsConfig) -> Result<Vec<String>> {
    use crate::channels::BillingMode;
    ensure!(
        args.sources
            .iter()
            .chain(&args.group)
            .chain(&args.exclude)
            .chain(&args.tags)
            .all(|s| !s.is_empty()
                && s.len() <= 96
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_-:/".contains(c))),
        "invalid_selector"
    );
    let mut ids = Vec::new();
    let explicit = !args.sources.is_empty();
    let expand = |name: &str| -> Result<Vec<String>> {
        let g = cfg.group(name).ok_or_else(|| anyhow!("unknown_group"))?;
        Ok(g.members
            .iter()
            .filter(|m| !m.disabled)
            .map(|m| m.provider_id.clone())
            .collect())
    };
    for name in &args.sources {
        if let Some(group) = name.strip_prefix("group/") {
            ids.extend(expand(group)?)
        } else {
            ids.push(name.clone())
        }
    }
    if !args.group.is_empty() {
        let mut pool = Vec::new();
        for name in &args.group {
            pool.extend(expand(name)?)
        }
        if explicit {
            ensure!(
                ids.iter().all(|id| pool.contains(id)),
                "conflicting_selectors"
            );
        } else {
            ids = pool;
        }
    } else if !explicit {
        ids = vec!["brave".into(), "obsidian_qmd".into()];
        if !cfg.is_provider_disabled("hindsight")
            && !profile::is_source_disabled_in(
                &profile::load_profile().disabled_sources,
                "hindsight",
            )
        {
            ids.push("hindsight".into());
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    ids.retain(|id| seen.insert(id.clone()));
    let keep = |id: &String| {
        !args.exclude.contains(id)
            && (id == "hindsight"
                && !args
                    .tags
                    .iter()
                    .any(|t| matches!(t.as_str(), "web" | "notes"))
                || args.tags.iter().all(|t| {
                    matches!(t.as_str(), "notes" | "local") && id == "obsidian_qmd"
                        || t == "search"
                        || t == "web" && id != "obsidian_qmd" && id != "hindsight"
                }))
    };
    if explicit {
        ensure!(ids.iter().all(keep), "conflicting_selectors");
    } else {
        ids.retain(keep);
    }
    ensure!(!ids.is_empty(), "empty_selection");
    ensure!(
        (!args.synthesize && args.tags_match.is_none()) || ids.iter().any(|s| s == "hindsight"),
        "hindsight_required"
    );
    for id in &ids {
        ensure!(
            cfg.provider_billing(id) != BillingMode::Paid
                && !cfg.is_provider_disabled(id)
                && !profile::is_source_disabled_in(&profile::load_profile().disabled_sources, id),
            "source_denied"
        );
    }
    Ok(ids)
}
#[cfg(test)]
mod deadlines {
    use super::*;
    #[test]
    fn package_contract() {
        for (a, b, tail) in [
            ("npm:lodash", "npm/lodash", "/lodash/latest"),
            (
                "npm:@types/node",
                "npm/%40types/node",
                "/@types%2Fnode/latest",
            ),
            ("pypi:sample", "pypi/sample", "pkg:pypi%2Fsample"),
            ("cargo:sample", "cargo/sample", "pkg:cargo%2Fsample"),
        ] {
            let url = package_url(a).unwrap();
            assert_eq!(url, package_url(b).unwrap());
            assert!(url.ends_with(tail));
        }
        for eco in ["npm", "pypi", "cargo"] {
            for separator in [":", "/"] {
                for bad in [
                    ".",
                    "..",
                    ".hidden",
                    "_bad",
                    "../x",
                    "%2e%2e",
                    "@scope/.bad",
                    "%40_bad/x",
                    "x%2F..",
                    "x@../y",
                    "",
                ] {
                    assert_eq!(
                        gear_zero(&format!("pkg:{eco}{separator}{bad}"))
                            .unwrap_err()
                            .to_string(),
                        "invalid_package"
                    );
                }
            }
        }
    }
    #[test]
    fn offline_identifiers() {
        assert_eq!(
            gear_zero("pkg:cargo/sample@1.0.0").unwrap().unwrap(),
            "https://api.deps.dev/v3alpha/purl/pkg:cargo%2Fsample@1.0.0"
        );
        assert_eq!(
            gear_zero("CVE-2026-1234").unwrap().unwrap(),
            "https://cveawg.mitre.org/api/cve/CVE-2026-1234"
        );
        assert!(gear_zero("pkg:../sample").is_err());
    }
    #[tokio::test]
    async fn isolated_three_way_default() {
        use crate::types::{EvidenceTier, ReadDepth};
        struct Static(&'static str, &'static str);
        #[async_trait::async_trait]
        impl crate::sources::SourceAdapter for Static {
            fn id(&self) -> &str {
                self.0
            }
            fn display_name(&self) -> &str {
                self.0
            }
            fn dialect_hint(&self) -> &str {
                ""
            }
            async fn search(&self, _: &str, _: usize) -> Result<Vec<EvidenceItem>> {
                Ok(vec![EvidenceItem::new(
                    self.0,
                    self.0,
                    "sample",
                    self.1,
                    EvidenceTier::Primary,
                    ReadDepth::FullText,
                )])
            }
        }
        if std::env::var_os("WRR_TRIPLE_CHILD").is_none() {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path();
            let file = dir.join("profile.json");
            std::fs::write(
                &file,
                json!({"obsidian_vault_roots":[dir],"disable_remote_fallback":true}).to_string(),
            )
            .unwrap();
            let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            trap.set_nonblocking(true).unwrap();
            let url = format!("http://{}", trap.local_addr().unwrap());
            let o = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "brief::deadlines::isolated_three_way_default",
                    "--nocapture",
                ])
                .env("HOME", dir)
                .env("USERPROFILE", dir)
                .env("WRR_PROFILE_PATH", file)
                .env("WRR_TRIPLE_CHILD", "1")
                .env("WRR_RERANK_URL", &url)
                .env("WRR_LOCAL_BASE_URL", &url)
                .output()
                .unwrap();
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
            let text = String::from_utf8_lossy(&o.stdout);
            assert!(
                text.contains("web/vault possible conflict")
                    && text.contains("web/memory no conflict detected")
                    && text.contains("vault/memory")
                    && text.contains("3 sources"),
                "{text}"
            );
            assert!(trap.accept().is_err());
            return;
        }
        crate::access::scoped(async {
            let a = AuthorizationContext::local("cli", "ask").unwrap();
            assert!(!a.egress_policy.contains("hub"));
            crate::access::install(a, "ask").unwrap();
            let args = Ask {
                question: "sample".into(),
                weekly_probe: false,
                brief: Mode::Quick,
                sources: vec![],
                group: vec![],
                tags: vec![],
                tags_match: None,
                synthesize: false,
                exclude: vec![],
                no_brain: false,
                raw: false,
            };
            ask_with(args, || {
                SourceRegistry::new_local_only(SecretStore::new(), Default::default())
                    .with_adapter(std::sync::Arc::new(Static("brave", "sample 10 kg")))
                    .with_adapter(std::sync::Arc::new(Static("obsidian_qmd", "sample 20 kg")))
                    .with_adapter(std::sync::Arc::new(Static("hindsight", "sample 10 kg")))
            })
            .await
            .unwrap();
        })
        .await;
    }
    #[tokio::test]
    async fn isolated_pair_with_stalled_source() {
        use crate::types::{EvidenceTier, ReadDepth};
        struct Fixture(&'static str);
        #[async_trait::async_trait]
        impl crate::sources::SourceAdapter for Fixture {
            fn id(&self) -> &str {
                self.0
            }
            fn display_name(&self) -> &str {
                self.0
            }
            fn dialect_hint(&self) -> &str {
                ""
            }
            async fn search(&self, _: &str, _: usize) -> Result<Vec<EvidenceItem>> {
                if self.0 == "openalex" {
                    return std::future::pending().await;
                }
                Ok(vec![EvidenceItem::new(
                    self.0,
                    "https://example.org/report",
                    "sample",
                    "sample 15.67 kg",
                    EvidenceTier::Primary,
                    ReadDepth::FullText,
                )])
            }
        }
        if std::env::var_os("WRR_PAIR_CHILD").is_none() {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path();
            let notes = dir.join("notes");
            std::fs::create_dir(&notes).unwrap();
            std::fs::write(notes.join("sample.md"), "sample 12.34 kg").unwrap();
            let profile = dir.join("profile.json");
            std::fs::write(&profile,json!({"obsidian_vault_roots":[notes],"disable_remote_fallback":true,"allow_paid_providers":false}).to_string()).unwrap();
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "brief::deadlines::isolated_pair_with_stalled_source",
                    "--nocapture",
                ])
                .env("WRR_PAIR_CHILD", "1")
                .env("HOME", dir)
                .env("USERPROFILE", dir)
                .env("WRR_PROFILE_PATH", profile)
                .env("WRR_CACHE_DIR", dir.join("cache"))
                .env("WRR_STATE_DIR", dir.join("state"))
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let text = String::from_utf8(result.stdout).unwrap();
            for expected in [
                "12.34 kg",
                "15.67 kg",
                "possible conflict",
                "degraded_offline openalex timeout",
                "trace_footer: 2 sources",
            ] {
                assert!(text.contains(expected), "{text}");
            }
            return;
        }
        crate::access::scoped(async {
            let a = AuthorizationContext::local("cli", "ask").unwrap();
            crate::access::install(a, "ask").unwrap();
            let args = Ask {
                question: "sample".into(),
                weekly_probe: false,
                brief: Mode::Quick,
                sources: ["brave", "obsidian_qmd", "openalex"]
                    .map(String::from)
                    .to_vec(),
                group: vec![],
                tags: vec![],
                tags_match: None,
                synthesize: false,
                exclude: vec![],
                no_brain: false,
                raw: false,
            };
            let start = Instant::now();
            ask_with(args, || {
                SourceRegistry::new_local_only(SecretStore::new(), Default::default())
                    .with_adapter(std::sync::Arc::new(Fixture("brave")))
                    .with_adapter(std::sync::Arc::new(Fixture("openalex")))
            })
            .await
            .unwrap();
            assert!(start.elapsed() < Duration::from_secs(3));
        })
        .await;
    }
    #[tokio::test]
    async fn parallel_stalls_do_not_serialize() {
        let start = tokio::time::Instant::now();
        let stall = |id| bounded(start, id, std::future::pending::<()>());
        let (slow, fast, notes, ready) = tokio::join!(
            stall("openalex"),
            stall("brave"),
            stall("obsidian_qmd"),
            bounded(start, "github", async { 42 })
        );
        assert!(slow.is_err() && fast.is_err() && notes.is_err());
        assert_eq!(ready.unwrap(), 42);
        assert!(
            start.elapsed() >= Duration::from_millis(2200)
                && start.elapsed() < Duration::from_millis(2900)
        );
    }
    #[tokio::test]
    async fn rerank_formats_and_stall() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for body in [
            r#"{"results":[{"index":0,"relevance_score":0.75}]}"#,
            r#"{"data":[{"index":0,"score":0.75}]}"#,
            "",
        ] {
            let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/rerank", server.local_addr().unwrap());
            let handle = tokio::spawn(async move {
                let (mut conn, _) = server.accept().await.unwrap();
                let mut buf = [0; 4096];
                assert!(conn.read(&mut buf).await.unwrap() > 0);
                if body.is_empty() {
                    std::future::pending::<()>().await;
                }
                conn.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            });
            let rank = CompatibleReranker(url.parse().unwrap());
            let docs = [Document::default()];
            let res = timeout(Duration::from_millis(200), rank.rank("sample", &docs)).await;
            handle.abort();
            if body.is_empty() {
                assert!(res.is_err())
            } else {
                assert_eq!(res.unwrap().unwrap(), vec![0.75])
            }
        }
    }
}
fn branch_ms(id: &str) -> u64 {
    match id {
        "obsidian_qmd" => 2200,
        "openalex" | "linkup" => 1000,
        _ => 1500,
    }
}
async fn bounded<T>(
    start: tokio::time::Instant,
    id: &str,
    work: impl std::future::Future<Output = T>,
) -> Result<T, tokio::time::error::Elapsed> {
    tokio::time::timeout_at(start + Duration::from_millis(branch_ms(id)), work).await
}
#[async_trait::async_trait]
pub trait Reranker: Sync {
    async fn rank(&self, q: &str, docs: &[Document]) -> Result<Vec<f64>>;
}
pub struct CompatibleReranker(pub url::Url);
#[async_trait::async_trait]
impl Reranker for CompatibleReranker {
    async fn rank(&self, q: &str, docs: &[Document]) -> Result<Vec<f64>> {
        ensure!(
            matches!(self.0.host(),Some(url::Host::Ipv4(ip)) if ip.is_private() || ip.is_loopback()),
            "reranker_not_local"
        );
        ensure!(
            matches!(self.0.scheme(), "http" | "https")
                && self.0.username().is_empty()
                && self.0.password().is_none()
                && !profile::resolved_obsidian_isolation_enabled()
                && docs.iter().all(|d| d.taint.level < 2
                    && !d.taint.injection
                    && d.taint.restrictions.is_empty()),
            "rerank_denied"
        );
        let body = json!({"model":"bge-reranker-v2-m3","query":q,"documents":docs.iter().map(|d|&d.text).collect::<Vec<_>>()});
        let mut response = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()?
            .post(self.0.clone())
            .json(&body)
            .send()
            .await?;
        let status = response.status();
        crate::connectors::wall(&[], status.as_u16())?;
        if response.headers().get("cf-mitigated").is_some_and(|v| v == "challenge") {
            crate::connectors::wall(b"captcha", status.as_u16())?;
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            let start = bytes.len().saturating_sub(1024);
            let remaining = crate::connectors::MAX_BYTES - bytes.len();
            bytes.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
            crate::connectors::wall(&bytes[start..], status.as_u16())?;
            ensure!(chunk.len() <= remaining, "rerank_response_limit");
        }
        crate::connectors::wall(&bytes, status.as_u16())?;
        let data: serde_json::Value = serde_json::from_slice(&bytes)?;
        crate::connectors::wall(&serde_json::to_vec(&data)?, status.as_u16())?;
        ensure!(status.is_success(), "rerank_unavailable");
        let mut scores = vec![None; docs.len()];
        for row in data
            .get("results")
            .or_else(|| data.get("data"))
            .unwrap_or(&serde_json::Value::Null)
            .as_array()
            .ok_or_else(|| anyhow!("invalid_results"))?
        {
            let i = row["index"]
                .as_u64()
                .ok_or_else(|| anyhow!("missing_index"))? as usize;
            ensure!(i < scores.len(), "bad_index");
            ensure!(scores[i].is_none(), "duplicate_index");
            scores[i] = Some(
                row["relevance_score"]
                    .as_f64()
                    .or_else(|| row["score"].as_f64())
                    .ok_or_else(|| anyhow!("missing_score"))?,
            );
        }
        scores
            .into_iter()
            .collect::<Option<_>>()
            .ok_or_else(|| anyhow!("incomplete_ranking"))
    }
}
fn package_url(spec: &str) -> Result<String> {
    let invalid = || anyhow!("invalid_package");
    let (eco, raw) = spec.split_once([':', '/']).ok_or_else(invalid)?;
    let eco = match eco.to_ascii_lowercase().as_str() {
        "cargo" | "crate" | "crates" => "cargo",
        "npm" => "npm",
        "pypi" => "pypi",
        _ => return Err(invalid()),
    };
    let decoded = raw
        .replace("%40", "@")
        .replace("%2f", "/")
        .replace("%2F", "/");
    let (name, version) = match decoded.rsplit_once('@') {
        Some((name, v)) if !name.is_empty() => {
            ensure!(
                regex::Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")?.is_match(v),
                "invalid_package"
            );
            (name, Some(v))
        }
        _ => (decoded.as_str(), None),
    };
    let token = match eco {
        "cargo" => regex::Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$"),
        "pypi" => regex::Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$"),
        _ => regex::Regex::new(r"^[A-Za-z0-9-][A-Za-z0-9._-]*$"),
    }?;
    ensure!(
        name.len() <= 214 && !decoded.contains(".."),
        "invalid_package"
    );
    if let Some(scoped) = name.strip_prefix('@') {
        let (scope, package) = scoped.split_once('/').ok_or_else(invalid)?;
        ensure!(
            eco == "npm" && token.is_match(scope) && token.is_match(package),
            "invalid_package"
        );
    } else {
        ensure!(token.is_match(name), "invalid_package");
    }
    if eco == "npm" {
        let mut url = url::Url::parse("https://registry.npmjs.org/")?;
        url.path_segments_mut()
            .unwrap()
            .pop_if_empty()
            .push(name)
            .push(version.unwrap_or("latest"));
        return Ok(url.into());
    }
    let mut url = url::Url::parse("https://api.deps.dev/v3alpha/purl/")?;
    url.path_segments_mut()
        .unwrap()
        .pop_if_empty()
        .push(&format!("pkg:{eco}/{decoded}"));
    Ok(url.into())
}
fn gear_zero(q: &str) -> Result<Option<String>> {
    if q.starts_with("https://") || q.starts_with("http://") {
        return Ok(Some(q.into()));
    }
    if regex::Regex::new(r"^CVE-\d{4}-\d{4,}$")?.is_match(q) {
        return Ok(Some(format!("https://cveawg.mitre.org/api/cve/{q}")));
    }
    if let Some(spec) = q.strip_prefix("pkg:") {
        return Ok(Some(package_url(spec)?));
    }
    if regex::Regex::new(r"^[A-Z][A-Z0-9]+-\d+$")?.is_match(q) {
        let base = std::env::var("WRR_TICKET_BASE_URL")
            .map_err(|_| anyhow!("ticket_source_unconfigured"))?;
        return Ok(Some(url::Url::parse(&base)?.join(q)?.into()));
    }
    Ok(None)
}
pub async fn ask(args: Ask) -> Result<()> {
    ask_with(args, || {
        SourceRegistry::new_local_only(SecretStore::new(), Default::default())
    })
    .await
}
async fn ask_with(args: Ask, registry: impl FnOnce() -> SourceRegistry) -> Result<()> {
    let request = crate::access::current().ok_or_else(|| anyhow!("missing_grant"))?;
    let root = request.budget;
    let a = request.auth;
    a.check("ask")?;
    ensure!(
        a.allowed_tags.is_empty()
            || (!args.tags.is_empty() && args.tags.iter().all(|t| a.allowed_tags.contains(t))),
        "tag_denied"
    );
    let store = DiskStore::local(&a)?;
    let q = args.question.trim();
    ensure!(!q.is_empty(), "empty_question");
    let mut metadata = BTreeMap::new();
    let mut blobs = Vec::new();
    let mut gaps = Vec::new();
    ensure!(!args.weekly_probe || args.sources.len() == 1, "probe_requires_one_connector");
    let direct = if args.sources.is_empty()
        && args.group.is_empty()
        && !args.synthesize
        && args.tags_match.is_none()
        && args.tags.is_empty()
    {
        gear_zero(q)?
    } else {
        if q.starts_with("pkg:") {
            gear_zero(q)?;
        }
        None
    };
    if let Some(url) = direct {
        let started = Instant::now();
        ensure!(a.egress_policy.contains("public"), "egress_denied");
        ensure!(
            args.tags.is_empty() && args.exclude.is_empty(),
            "unsupported_direct_filter"
        );
        if let Some(b) = store.hit(&a, &url)? {
            blobs.push(b)
        } else {
            let d = timeout(
                crate::access::remaining(Duration::from_millis(2500))?,
                root.free(fetch(&url)),
            )
            .await
            .map_err(|_| anyhow!("degraded_offline"))??;
            blobs.push(store.commit(&a, d, now())?);
        }
        metadata.insert(
            "direct".to_owned(),
            json!({"latency_ms":started.elapsed().as_millis(),"status":"ok"}),
        );
    } else {
        let snapshot = crate::channels::ChannelsManager::from_env_and_profile().snapshot();
        if snapshot.last_reload_error.is_some() { eprintln!("channels_reload_failed"); }
        let ids = selectors(&args, &snapshot.config)?;
        if args.weekly_probe {
            ensure!(ids.len() == 1 && snapshot.config.connector(&ids[0]).is_some(), "probe_requires_one_connector");
            let rows = crate::connectors::collect(&snapshot.config, &ids, q, true).await?;
            return print_guarded(&store, &a, "ask", &json!({"control_hits":rows.len(),"cost_micro_usd":0}).to_string(), args.raw);
        }
        let registry = registry();
        let mut docs = Vec::new();
        let terms = crate::ranking::arm_a(q);
        let mut jobs = FuturesUnordered::new();
        let query = if args.no_brain { q } else { &terms };
        let fanout = tokio::time::Instant::now();
        let deadline = fanout + crate::access::remaining(Duration::from_millis(2200))?;
        for id in ids {
            if snapshot.config.connector(&id).is_some() {
                let start = Instant::now();
                let items = tokio::time::timeout_at(deadline, crate::connectors::collect(
                    &snapshot.config, std::slice::from_ref(&id), q, false,
                )).await.map_err(|_|anyhow!("connector_timeout"))??;
                let status = if items.is_empty() { "empty" } else { "ok" };
                metadata.insert(id, json!({"status":status,"latency_ms":start.elapsed().as_millis(),"revision":snapshot.config_revision}));
                for item in items {
                    let mut doc = from_item(item);
                    doc.taint.injection |= crate::decision::heuristic_judge::HeuristicJudge::is_prompt_injection(&doc.text);
                    docs.push(doc);
                }
                continue;
            }
            let local = id == "obsidian_qmd";
            let available = matches!(
                id.as_str(),
                "brave"
                    | "hindsight"
                    | "linkup"
                    | "obsidian_qmd"
                    | "openalex"
                    | "osv"
                    | "deps_dev"
                    | "grep_app"
                    | "deepwiki"
                    | "github"
            );
            if !available
                || (!local && id != "hindsight" && !a.egress_policy.contains("public"))
                || (id != "hindsight" && !a.allowed_tags.is_empty())
                || (local
                    && (a.allowed_roots.is_empty()
                        || a.excluded_zones.iter().any(|z| z != "50-Self")
                        || a.allowed_roots
                            != profile::resolved_obsidian_vault_roots()
                                .into_iter()
                                .collect()
                        || a.allowed_collections
                            != profile::resolved_obsidian_collections()
                                .into_iter()
                                .collect()))
            {
                gaps.push(format!("{id} unavailable"));
                metadata.insert(id, json!({"status":"unavailable","latency_ms":0}));
                continue;
            }
            let Some(adapter) = registry.get(&id) else {
                gaps.push(format!("{id} disabled"));
                metadata.insert(id, json!({"status":"disabled","latency_ms":0}));
                continue;
            };
            let adapter: std::sync::Arc<dyn crate::sources::SourceAdapter> =
                if id == "hindsight" && (args.synthesize || !args.tags.is_empty()) {
                    std::sync::Arc::new(crate::sources::optional_local::HindsightAdapter {
                        tags: args.tags.clone(),
                        synthesize: args.synthesize,
                    })
                } else {
                    adapter
                };
            let branch = root.clone();
            jobs.push(async move {
                let start = Instant::now();
                let result = tokio::time::timeout_at(
                    deadline,
                    bounded(fanout, &id, branch.free(adapter.search(query, 4))),
                )
                .await
                .and_then(|v| v);
                (id, result, start.elapsed().as_millis())
            });
        }
        while let Some((id, res, ms)) = jobs.next().await {
            let status = match res {
                Ok(Ok(items)) => {
                    let before = docs.len();
                    for i in items {
                        if i.vault_zone != Some(crate::types::VaultZone::SelfZone) {
                            let mut d = from_item(i);
                            d.taint.injection |= crate::decision::heuristic_judge::HeuristicJudge::is_prompt_injection(&d.text);
                            if d.complete && !d.text.trim().is_empty() {
                                docs.push(d)
                            }
                        }
                    }
                    if before == docs.len() {
                        "empty"
                    } else {
                        "ok"
                    }
                }
                Ok(Err(e)) => {
                    if id == "hindsight"
                        && !matches!(
                            e.to_string().as_str(),
                            "memory_offline"
                                | "memory_http_500"
                                | "memory_http_503"
                                | "memory_http_502"
                                | "memory_http_504"
                        )
                        && (!args.sources.is_empty() || args.synthesize || a.bank_role != "none")
                    {
                        return Err(e);
                    }
                    let e = web_extract::normalize_captcha_error(e);
                    if e.is::<web_extract::CaptchaRequiredError>() {
                        return Err(e);
                    }
                    "error"
                }
                Err(_) => "timeout",
            };
            if status != "ok" {
                gaps.push(format!("degraded_offline {id} {status}"))
            }
            metadata.insert(id, json!({"latency_ms":ms,"status":status}));
        }
        crate::ranking::rank(q, &mut docs);
        if !args.no_brain && !docs.is_empty() && a.egress_policy.contains("rerank") {
            if let Ok(url) = std::env::var("WRR_RERANK_URL") {
                store.guarded(&a, "ask", || Ok(()))?;
                let budget = Duration::from_millis(2400)
                    .saturating_sub(fanout.elapsed())
                    .min(Duration::from_millis(200));
                let rerank = async { CompatibleReranker(url.parse()?).rank(q, &docs).await };
                match timeout(crate::access::remaining(budget)?, root.free(rerank)).await {
                    Ok(Ok(scores)) => {
                        let mut ranked: Vec<_> = scores.into_iter().zip(docs).collect();
                        ranked.sort_by(|a, b| b.0.total_cmp(&a.0));
                        docs = ranked.into_iter().map(|(_, d)| d).collect()
                    }
                    Ok(Err(e)) if e.is::<web_extract::CaptchaRequiredError>() => return Err(e),
                    _ => gaps.push("degraded_offline rerank unavailable".into()),
                }
            }
        }
        // Retain the best opposing source before filling the remaining space.
        if let Some(first) = docs.first() {
            if let Some(pos) = docs
                .iter()
                .position(|d| (d.taint.level == 2) != (first.taint.level == 2))
            {
                docs.swap(1, pos);
            }
        }
        for doc in docs {
            blobs.push(store.commit(&a, doc, now())?)
        }
    }
    if blobs.is_empty() {
        store.guarded(&a, "ask", || Ok(()))?;
        bail!("degraded_offline: {}", gaps.join(", "))
    }
    let s = if args.raw {
        format!(
            "{}\n",
            json!({"evidence":blobs,"pointers":blobs.iter().map(Blob::pointer).collect::<Result<Vec<_>>>()?,"open_gaps":gaps,"source_metadata":metadata})
        )
    } else {
        render(args.brief, &blobs, &gaps)?
    };
    print_guarded(&store, &a, "ask", &s, args.raw)
}
pub fn render(mode: Mode, blobs: &[Blob], gaps: &[String]) -> Result<String> {
    let cap = match mode {
        Mode::Quick => 2560,
        Mode::Structured => 4096,
        Mode::Research => 6144,
    };
    let mut out = String::new();
    let local = blobs.iter().find(|b| b.doc.taint.level == 2);
    let web = blobs.iter().find(|b| b.doc.taint.level != 2);
    let memory = blobs
        .iter()
        .find(|b| b.doc.taint.origins.contains("hindsight"));
    let vault = blobs
        .iter()
        .find(|b| b.doc.taint.origins.contains("obsidian_qmd"));
    let compare = if let (Some(m), Some(v), Some(w)) = (memory, vault, web) {
        format!(
            "web {} vault {} memory {} web/vault {} web/memory {} vault/memory {}",
            w.pointer()?,
            v.pointer()?,
            m.pointer()?,
            crate::ranking::judge3(&w.doc, &v.doc),
            crate::ranking::judge3(&w.doc, &m.doc),
            crate::ranking::judge3(&v.doc, &m.doc)
        )
    } else if let (Some(l), Some(w)) = (local, web) {
        format!(
            "{} {} {}",
            crate::ranking::judge3(&l.doc, &w.doc),
            w.pointer()?,
            l.pointer()?
        )
    } else {
        "insufficient paired evidence".to_string()
    };
    let footer=format!("trace_footer: {} sources · {compare}\nopen_gaps: {}\nwrr inspect <ev://…> | wrr ask … --raw\n",blobs.len(),if gaps.is_empty(){"none".into()}else{gaps.join(", ")});
    ensure!(footer.len() < cap, "too_many_gaps");
    for b in blobs {
        let d = &b.doc;
        let mut header = format!(
            "{} published_at={} updated_at={} observed_at={}\n",
            b.pointer()?,
            d.published_at.as_deref().unwrap_or("?"),
            d.updated_at.as_deref().unwrap_or("?"),
            d.observed_at
        );
        if matches!(mode, Mode::Structured) {
            header.push_str("| Original values, units and dates |\n|---|\n");
        }
        if out.len() + footer.len() + header.len() > cap {
            break;
        }
        out.push_str(&header);
        if let Some(ratio) = d.truncated_ratio {
            let label = format!("truncated_ratio={ratio:.4}\n");
            if out.len() + label.len() + footer.len() <= cap {
                out.push_str(&label)
            }
        }
        let mut claims = crate::ranking::claims(&d.text);
        claims.sort_by_key(|line| match mode {
            Mode::Structured => !crate::ranking::numeric(line),
            Mode::Research => !(crate::ranking::counter(line) || line.contains(['“', '"'])),
            Mode::Quick => !crate::ranking::counter(line),
        });
        let mut remaining = if matches!(mode, Mode::Quick) { 3 } else { 16 };
        for line in claims {
            if remaining == 0 {
                break;
            }
            let claim = match mode {
                Mode::Quick => format!("{line}\n"),
                Mode::Structured => format!("| {line} |\n"),
                Mode::Research => format!("> {line}\n"),
            };
            if out.len() + footer.len() + claim.len() <= cap {
                out.push_str(&claim);
                remaining -= 1;
            }
        }
    }
    out.push_str(&footer);
    Ok(out)
}
