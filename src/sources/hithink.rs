//! Financial-API news contract (Hithink-Tech-Org/Financial-API, MIT).
use super::{html_to_clean_text, RuntimeFileLock, SourceAdapter, SourceRegistry};
use crate::{
    profile,
    secrets::SecretStore,
    types::{
        canonicalize_locator, now_rfc3339, EvidenceItem, EvidenceTier, OpenResponse, ReadDepth,
    },
};
use anyhow::{bail, ensure, Context, Result};
use chrono::{Duration as Days, Utc};
use regex::Regex;
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, RwLock},
    time::Duration,
};

pub mod bridge;
#[cfg(test)]
mod tests;
pub const KEY: &str = "HITHINK_FINANCE_API_KEY";
const CREDIT: &str = "同花顺金融数据 API";
static CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[^a-z0-9])([0-9]{6})(?:\.(SH|SZ|BJ))?(?:$|[^a-z0-9.])").unwrap()
});
fn code(q: &str) -> Option<String> {
    let c = CODE.captures(q)?;
    let suffix = c
        .get(2)
        .map(|s| s.as_str())
        .unwrap_or_else(|| match c[1].as_bytes()[0] {
            b'6' | b'5' => "SH",
            b'4' | b'8' | b'9' => "BJ",
            _ => "SZ",
        });
    Some(format!("{}.{}", &c[1], suffix.to_ascii_uppercase()))
}
const TAGS: [(&str, &str); 6] = [
    ("公告", "34843"),
    ("期货", "33775"),
    ("异动", "21111"),
    ("港股", "21105"),
    ("美股", "21107"),
    ("A股", "21103"),
];
pub(crate) fn intent(q: &str) -> bool {
    CODE.is_match(q)
        || q.trim() == "快讯"
        || [
            "A股",
            "港股",
            "美股",
            "期货",
            "股价",
            "股票",
            "个股",
            "财报",
            "证券快讯",
            "市场快讯",
            "金融快讯",
            "财经快讯",
            "同花顺",
            "宁德时代",
            "贵州茅台",
        ]
        .iter()
        .any(|s| q.contains(s))
}
fn keyword(q: &str) -> String {
    let mut s = q.to_owned();
    for word in [
        "同花顺",
        "最新",
        "近期",
        "今日",
        "今天",
        "近三日",
        "市场",
        "财经",
        "快讯",
        "专题",
        "股票",
        "股价",
        "新闻",
        "公告",
        "异动",
        "A股",
        "港股",
        "美股",
        "期货",
        "查询",
        "的",
    ] {
        s = s.replace(word, "");
    }
    s.trim().to_string()
}
pub(super) fn detail(loc: &str) -> Option<(&'static str, String)> {
    let u = url::Url::parse(loc).ok()?;
    if !u.username().is_empty() || u.password().is_some() || u.port().is_some() {
        return None;
    }
    let (notice, seq) = match (u.scheme(), u.host_str()?) {
        ("hithink", "notice") => (true, u.path().strip_prefix('/')?),
        ("https" | "http", "news.10jqka.com.cn") => (
            u.path().starts_with("/field/sn/"),
            u.path().rsplit('/').next()?.strip_suffix(".shtml")?,
        ),
        _ => return None,
    };
    if seq.is_empty()
        || !seq.bytes().all(|b| {
            b.is_ascii_digit() || (!notice && (b.is_ascii_alphabetic() || b"-_=".contains(&b)))
        })
    {
        return None;
    }
    Some((if notice { "notice" } else { "article" }, seq.to_owned()))
}

pub(super) fn admit(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path.parent().context("missing runtime directory")?)?;
    let _lock = RuntimeFileLock::acquire(&path.with_extension("json.lock"))?;
    if let Some(r) = SourceRegistry::load_runtime_locked(path).get_mut("hithink") {
        ensure!(
            r.can_attempt(),
            "hithink cooldown: {}",
            r.accounting.last_fault
        );
    }
    Ok(())
}
fn limit(path: &Path, http: u16, code: i64, message: &str) -> Result<()> {
    let daily = message.contains("daily_limited");
    if http == 429 || code == 4001 || daily || message.contains("rate_limited") {
        let fault = if daily || (code == 4001 && !message.contains("rate_limited")) {
            "daily_limited"
        } else {
            "rate_limited"
        };
        SourceRegistry::update_file(path, None, |map| {
            let r = map.entry("hithink".into()).or_default();
            if r.accounting.last_fault == "daily_limited" && !r.can_attempt() {
                return;
            }
            r.config = SourceRegistry::breaker_config("hithink", fault);
            r.record_failure_classified(Duration::ZERO, fault);
        })?;
        bail!("hithink {fault}")
    }
    ensure!(
        !(1001..=2004).contains(&code),
        "hithink request rejected ({code})"
    );
    Ok(())
}

pub(super) struct Adapter {
    secrets: SecretStore,
    path: Arc<RwLock<Option<PathBuf>>>,
    client: reqwest::Client,
}
impl Adapter {
    pub(super) fn new(secrets: SecretStore, path: Arc<RwLock<Option<PathBuf>>>) -> Self {
        Self {
            secrets,
            path,
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(7))
                .build()
                .expect("finance client"),
        }
    }
    async fn get(&self, endpoint: &str, params: &[(&str, &str)]) -> Result<Value> {
        crate::policy::finance()?;
        let cfg = profile::load_profile();
        ensure!(
            !profile::is_source_disabled_in(&cfg.disabled_sources, "hithink"),
            "hithink disabled"
        );
        let path = self
            .path
            .read()
            .unwrap()
            .clone()
            .unwrap_or_else(|| profile::resolved_cache_dir().join("provider_runtime.json"));
        admit(&path)?;
        let key = self
            .secrets
            .get_env_or_sops(&[KEY])
            .await
            .context("hithink unconfigured")?;
        let base = cfg
            .hithink_api_base
            .as_deref()
            .unwrap_or("https://fuyao.aicubes.cn")
            .trim_end_matches('/');
        let url = url::Url::parse(base)?;
        ensure!(
            url.scheme() == "https" || crate::remote::RemoteHubClient::is_loopback_url(base),
            "insecure hithink base"
        );
        let response = self
            .client
            .get(format!("{base}/api/{endpoint}"))
            .query(params)
            .header("X-Api-Key", &key)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("hithink transport failed"))?;
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        let mut env: Value = serde_json::from_str(&body).unwrap_or_default();
        let code = env["code"]
            .as_i64()
            .or_else(|| env["code"].as_str()?.parse().ok())
            .unwrap_or(-1);
        limit(
            &path,
            status.as_u16(),
            code,
            env["message"]
                .as_str()
                .or(env["msg"].as_str())
                .unwrap_or(&body),
        )?;
        ensure!(
            status.is_success() && code == 0,
            "hithink HTTP {status} code {code}"
        );
        let data = env["data"].take();
        ensure!(!body.contains(&key), "unexpected credential in response");
        Ok(data)
    }
    async fn ticker(&self, q: &str, word: &str) -> Result<Option<String>> {
        if q.contains("专题") || q.contains("市场快讯") {
            return Ok(None);
        }
        if let Some(id) = code(q) {
            return Ok(Some(id));
        }
        if word.is_empty() || q.contains("快讯") {
            return Ok(None);
        }
        let data = self.get("meta/tickers/search", &[("q", word)]).await?;
        Ok(rows(&data)
            .iter()
            .filter_map(|v| Some((v["asset_type"] != "a-share", v["thscode"].as_str()?)))
            .min_by_key(|x| x.0)
            .map(|x| x.1.to_string()))
    }
}
fn rows(data: &Value) -> &[Value] {
    data.as_array()
        .or_else(|| data["items"].as_array())
        .or_else(|| data["item"].as_array())
        .map(Vec::as_slice)
        .unwrap_or_default()
}
fn text<'a>(v: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter()
        .find_map(|k| v[k].as_str().filter(|s| !s.is_empty()))
        .unwrap_or_default()
}
fn published(v: &Value) -> Option<String> {
    for k in [
        "publish_time_ms",
        "create_time_ms",
        "first_publish_time",
        "create_time",
    ] {
        if let Some(ms) = v[k].as_i64() {
            return chrono::DateTime::from_timestamp_millis(ms).map(|t| t.to_rfc3339());
        }
    }
    let date = text(v, &["date", "source_created_at"]);
    (!date.is_empty()).then(|| date.to_string())
}
fn item(v: &Value) -> EvidenceItem {
    let mut loc = text(v, &["pc_url", "encoded_url", "jump_url", "url", "link_url"]).to_owned();
    if loc.is_empty() {
        loc = format!("hithink://notice/{}", text(v, &["seq"]))
    }
    let mut e = EvidenceItem::new(
        "hithink",
        loc,
        text(v, &["title", "tag_name", "anomaly_type"]),
        text(
            v,
            &["summary", "propagation_chain", "analysis_content", "title"],
        ),
        EvidenceTier::Primary,
        ReadDepth::SnippetOnly,
    );
    e.source_family = "hithink".into();
    e.metadata = v.clone();
    e.metadata["attribution"] = json!(CREDIT);
    e.published_at = published(v);
    e
}
#[async_trait::async_trait]
impl SourceAdapter for Adapter {
    fn id(&self) -> &str {
        "hithink"
    }
    fn display_name(&self) -> &str {
        CREDIT
    }
    fn dialect_hint(&self) -> &str {
        "A股代码、证券名称、市场快讯或公告"
    }
    async fn search(&self, q: &str, max: usize) -> Result<Vec<EvidenceItem>> {
        let word = keyword(q);
        let pages = if let Some(id) = self.ticker(q, &word).await? {
            let end = (Utc::now() + Days::hours(8)).date_naive();
            let start = (end - Days::days(2)).to_string();
            let end = end.to_string();
            let notice = [("thscode", id.as_str()), ("limit", "5")];
            let (a, b, c) = tokio::join!(
                self.get("news/notice/list", &notice),
                async {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    self.get(
                        "news/stock/timeline-list",
                        &[("thscode", &id), ("offset", "first"), ("size", "5")],
                    )
                    .await
                },
                async {
                    tokio::time::sleep(Duration::from_millis(160)).await;
                    self.get(
                        "news/anomaly/analysis",
                        &[("thscode", &id), ("begin_date", &start), ("end_date", &end)],
                    )
                    .await
                }
            );
            vec![a?, b?, c?]
        } else {
            let tag = TAGS
                .iter()
                .find(|(k, _)| q.contains(k))
                .map_or("21103", |t| t.1);
            let flash = self
                .get("news/flash/list", &[("seq", "0"), ("tag_id", tag)])
                .await?;
            tokio::time::sleep(Duration::from_millis(80)).await;
            vec![
                flash,
                self.get("news/topic/hot-list", &[("limit", "5")]).await?,
            ]
        };
        // Interleave pages so a full notice page cannot crowd out the other feeds.
        let mut items = Vec::new();
        for i in 0..pages.iter().map(|p| rows(p).len()).max().unwrap_or(0) {
            items.extend(
                pages
                    .iter()
                    .filter_map(|p| rows(p).get(i))
                    .filter(|v| v.is_object())
                    .map(item),
            );
        }
        if !word.is_empty() {
            let matches = |e: &EvidenceItem| {
                e.title.contains(&word)
                    || e.snippet.contains(&word)
                    || e.metadata["tags"].to_string().contains(&word)
            };
            if items.iter().any(matches) {
                items.retain(matches)
            } else {
                for e in &mut items {
                    e.metadata["keyword_fallback"] = json!("无关键词匹配，保留最新资讯");
                }
            }
        }
        items.truncate(max);
        Ok(items)
    }
    async fn open(&self, loc: &str, _: Option<(usize, usize)>) -> Result<OpenResponse> {
        let (kind, seq) = detail(loc).context("invalid hithink locator")?;
        let mut data = if kind == "notice" {
            self.get("news/notice/detail", &[("seq", &seq)]).await?
        } else {
            self.get(
                "news/article/detail",
                &[("client_type", "WEB"), ("encoded_seq", &seq)],
            )
            .await?
        };
        ensure!(data.is_object(), "invalid hithink detail");
        let title = text(&data, &["title"]).to_owned();
        let mut content = html_to_clean_text(text(&data, &["content", "summary"]));
        for s in rows(&data["summary"]) {
            content.push_str(&format!(
                "\n{} {}",
                text(s, &["title"]),
                text(s, &["content"])
            ))
        }
        if let Some(html) = data["monthly_report_interpretation"]["summary_html"].as_str() {
            content.push_str(&html_to_clean_text(html))
        }
        if content.trim().is_empty() {
            content = format!("{title}\n{loc}");
        }
        data.as_object_mut().unwrap().remove("content");
        data["attribution"] = json!(CREDIT);
        data["original_url"] = json!(loc);
        Ok(OpenResponse {
            locator: loc.into(),
            canonical_key: canonicalize_locator(loc),
            source: "hithink".into(),
            title,
            tier: EvidenceTier::Primary,
            read_depth: ReadDepth::FullText,
            line_range: None,
            total_lines: content.lines().count(),
            content,
            vault_zone: None,
            vault_status: None,
            wikilinks: vec![],
            backlinks: vec![],
            extracted_leads: vec![],
            published_at: published(&data),
            metadata: data,
            updated_at: None,
            observed_at: now_rfc3339(),
            ..Default::default()

        })
    }
}
