//! Declarative search. The request supplies only a string and a bounded integer.
//! Independent operator approval pins the complete definition, including the price.
use crate::{
    access,
    budget::{transaction, Price},
    channels::{sha256_hex, ChannelsConfig},
    profile,
    sources::{l0, web_extract},
    types::{EvidenceItem, EvidenceTier, ReadDepth},
};
use anyhow::{anyhow, bail, ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use url::Url;
mod process;
#[cfg(test)]
mod tests;
mod wire;
const PUBLIC: &str = include_str!("../../tools/channels.v2.example.json");
pub(crate) const MAX_BYTES: usize = 512 * 1024;
const WEEK: i64 = 7 * 86400;
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connector {
    pub id: String,
    price: String,
    control: String,
    transport: Transport,
    output: Output,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "template", rename_all = "kebab-case", deny_unknown_fields)]
enum Transport {
    RestJson {
        endpoint: String,
        query: String,
        limit: String,
        #[serde(default)]
        fixed: BTreeMap<String, String>,
    },
    StreamableMcp {
        endpoint: String,
        tool: String,
    },
    OpencliJson {
        program: PathBuf,
        sha256: String,
        site: String,
        command: String,
    },
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Output {
    rows: String,
    title: String,
    key: String,
    text: Option<String>,
    link: String,
}
fn name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
        && !reserved(s)
}
fn reserved(k: &str) -> bool {
    matches!(
        k.to_ascii_lowercase().as_str(),
        "host"
            | "method"
            | "authorization"
            | "headers"
            | "proxy-authorization"
            | "endpoint"
            | "_method"
            | "tool"
            | "tools"
    )
}
fn official(s: &str) -> Result<Url> {
    let u = l0::validate_public_url_sync(s)?;
    ensure!(
        u.scheme() == "https"
            && u.domain().is_some_and(|s| s.contains('.'))
            && u.port().is_none()
            && u.fragment().is_none()
            && u.query().is_none()
            && !s.contains(['{', '}', '\\']),
        "invalid_endpoint"
    );
    Ok(u)
}
fn input(q: &str, n: usize) -> Result<()> {
    ensure!(
        !q.trim().is_empty()
            && q.len() <= 1024
            && !q.chars().any(char::is_control)
            && (1..=20).contains(&n),
        "invalid_input"
    );
    Ok(())
}
impl Connector {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.id.strip_prefix("public:").is_some_and(name) && self.price == "verified-free",
            "invalid_connector_or_price"
        );
        input(&self.control, 1)?;
        let o = &self.output;
        for p in [&o.rows, &o.title, &o.key].into_iter().chain(o.text.iter()) {
            ensure!(
                p.starts_with('/')
                    && p.len() <= 256
                    && p[1..].split('/').count() <= 8
                    && p[1..].split('/').all(name),
                "invalid_pointer"
            );
        }
        let link = o.link.strip_suffix("?id=").unwrap_or(&o.link);
        official(link)?;
        ensure!(
            o.link.ends_with('/') || o.link.ends_with("?id="),
            "invalid_link"
        );
        match &self.transport {
            Transport::RestJson {
                endpoint,
                query,
                limit,
                fixed,
            } => {
                official(endpoint)?;
                ensure!(
                    name(query)
                        && name(limit)
                        && !query.eq_ignore_ascii_case(limit)
                        && fixed.len() <= 8
                        && fixed.iter().all(|(k, v)| name(k)
                            && !k.eq_ignore_ascii_case(query)
                            && !k.eq_ignore_ascii_case(limit)
                            && v.len() <= 128),
                    "invalid_parameters"
                );
            }
            Transport::StreamableMcp { endpoint, tool } => {
                official(endpoint)?;
                ensure!(name(tool), "invalid_tool");
            }
            Transport::OpencliJson {
                program,
                sha256,
                site,
                command,
            } => {
                ensure!(
                    program.is_absolute()
                        && matches!(
                            program.file_name().and_then(|n| n.to_str()),
                            Some("opencli" | "opencli.exe")
                        )
                        && sha256.len() == 64
                        && sha256.bytes().all(|b| b.is_ascii_hexdigit())
                        && name(site)
                        && command == "search"
                        && !self.control.trim_start().starts_with('-'),
                    "invalid_program"
                );
            }
        }
        Ok(())
    }
    fn approved(&self, policy: Option<&Path>) -> Result<()> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Policy {
            schema_version: u32,
            connectors: Vec<Connector>,
        }
        let bytes = match policy {
            Some(p) => fs::read(p)?,
            None => PUBLIC.as_bytes().to_vec(),
        };
        ensure!(bytes.len() <= MAX_BYTES, "policy_size");
        let pins: Policy = serde_json::from_slice(&bytes)?;
        ensure!(
            pins.schema_version == 2
                && pins
                    .connectors
                    .iter()
                    .filter(|c| c.id == self.id)
                    .eq([self]),
            "connector_revoked"
        );
        Ok(())
    }
    fn check(&self) -> Result<access::Request> {
        let req = access::current().ok_or_else(|| anyhow!("missing_grant"))?;
        ensure!(
            req.permits_public()
                && !profile::is_source_disabled_in(
                    &profile::load_profile().disabled_sources,
                    &self.id
                ),
            "egress_denied"
        );
        self.approved(
            std::env::var_os("WRR_CONNECTOR_POLICY")
                .as_deref()
                .map(Path::new),
        )?;
        drop(access::output()?);
        Ok(req)
    }
    fn send(&self) -> Result<Attempt> {
        let r = self.check()?;
        let id = uuid::Uuid::new_v4().to_string();
        ensure!(
            r.budget.reserve(&id, Price::VerifiedFree)? && r.budget.dispatch(&id)?,
            "attempt_replay"
        );
        Ok(Attempt { root: r.budget, id })
    }
    fn rest_url(&self, q: &str, n: usize) -> Result<Url> {
        input(q, n)?;
        let Transport::RestJson {
            endpoint,
            query,
            limit,
            fixed,
        } = &self.transport
        else {
            bail!("not_rest")
        };
        let mut u = official(endpoint)?;
        u.query_pairs_mut()
            .extend_pairs(fixed)
            .append_pair(query, q)
            .append_pair(limit, &n.to_string());
        Ok(u)
    }
    fn extract(&self, v: &Value, n: usize) -> Result<Vec<EvidenceItem>> {
        inspect(v, 0)?;
        let o = &self.output;
        let rows = v
            .pointer(&o.rows)
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("missing_rows"))?;
        ensure!(rows.len() <= 20, "too_many_rows");
        rows.iter()
            .take(n)
            .map(|row| {
                let field = |p: &str| {
                    row.pointer(p)
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty() && s.len() <= 8192)
                        .ok_or_else(|| anyhow!("invalid_field"))
                };
                let title = field(&o.title)?;
                let key = field(&o.key)?;
                ensure!(
                    !matches!(key, "." | "..") && key.len() <= 512,
                    "invalid_key"
                );
                let mut url = Url::parse(&o.link)?;
                if o.link.ends_with("?id=") {
                    url.set_query(None);
                    url.query_pairs_mut().append_pair("id", key);
                } else {
                    url.path_segments_mut()
                        .map_err(|_| anyhow!("invalid_link"))?
                        .pop_if_empty()
                        .push(key);
                }
                let snippet = match &o.text {
                    Some(p) => field(p)?,
                    None => title,
                };
                Ok(EvidenceItem::new(
                    &self.id,
                    url.as_str(),
                    title,
                    snippet,
                    EvidenceTier::ScoutLead,
                    ReadDepth::SnippetOnly,
                ))
            })
            .collect()
    }
    async fn run(&self, q: &str, n: usize) -> Result<Vec<EvidenceItem>> {
        input(q, n)?;
        let req = self.check()?;
        let data = match &self.transport {
            Transport::RestJson { .. } => self.http(self.rest_url(q, n)?, None, None).await?.0,
            Transport::StreamableMcp { endpoint, tool } => {
                self.mcp(&req.auth.subject_id, official(endpoint)?, tool, q, n)
                    .await?
            }
            Transport::OpencliJson {
                program,
                sha256,
                site,
                command,
            } => process::execute(self, program, sha256, site, command, q, n).await?,
        };
        self.check()?;
        self.extract(&data, n)
    }
    async fn search(&self, q: &str, weekly: bool) -> Result<Vec<EvidenceItem>> {
        let req = self.check()?;
        let dir = profile::resolved_state_dir().join("control-v2");
        fs::create_dir_all(&dir)?;
        let path = dir.join(sha256_hex(&serde_json::to_vec(&(
            &req.auth.subject_id,
            self,
        ))?));
        let now = chrono::Utc::now().timestamp();
        if weekly {
            ensure!(claim(&path, now)?, "probe_not_due");
        } else if path.try_exists()? {
            let h: Health = serde_json::from_slice(&fs::read(&path)?)?;
            ensure!(h.failures < 2, "empty_shell");
        }
        let result = tokio::time::timeout(
            access::remaining(Duration::from_millis(2100))?,
            self.run(if weekly { &self.control } else { q }, 4),
        )
        .await
        .map_err(|_| anyhow!("connector_timeout"))?;
        if weekly {
            if let Ok(rows) = &result {
                record(&path, now, !rows.is_empty())?;
            }
        }
        result
    }
}
struct Attempt {
    root: crate::budget::Root,
    id: String,
}
impl Attempt {
    fn settle(self) -> Result<()> {
        self.root.settle(&self.id)?;
        Ok(())
    }
}
#[derive(Default, Serialize, Deserialize)]
struct Health {
    last: Option<i64>,
    pending: bool,
    failures: u8,
}
fn claim(path: &Path, now: i64) -> Result<bool> {
    transaction(path, |old: Option<Health>| {
        let mut h = old.unwrap_or_default();
        let due = h.last.is_none_or(|t| now.saturating_sub(t) >= WEEK);
        if due {
            h.last = Some(now);
            h.pending = true;
        }
        Ok((h, due))
    })
}
fn record(path: &Path, now: i64, success: bool) -> Result<()> {
    transaction(path, |old: Option<Health>| {
        let mut h = old.ok_or_else(|| anyhow!("no_probe"))?;
        ensure!(h.pending && h.last == Some(now), "probe_replay");
        h.pending = false;
        h.failures = if success {
            0
        } else {
            h.failures.saturating_add(1)
        };
        Ok((h, ()))
    })
}
fn inspect(v: &Value, depth: usize) -> Result<()> {
    ensure!(depth <= 24, "response_depth");
    match v {
        Value::Object(map) => {
            for (k, x) in map {
                ensure!(!reserved(k), "response_control");
                inspect(x, depth + 1)?
            }
        }
        Value::Array(a) => {
            for x in a {
                inspect(x, depth + 1)?
            }
        }
        Value::String(s) => wall(s.as_bytes(), 200)?,
        _ => (),
    }
    Ok(())
}
pub(crate) fn wall(bytes: &[u8], status: u16) -> Result<()> {
    let text = String::from_utf8_lossy(bytes);
    let lower = text.to_ascii_lowercase();
    if matches!(status, 403 | 429)
        || [
            "captcha",
            "验证码",
            "人机验证",
            "verify you are human",
            "cf-chl-",
            "challenge-platform",
            "quota_exhausted",
        ]
        .iter()
        .any(|m| lower.contains(m))
        || web_extract::classify_verification_wall_text(&text, "", status).is_some()
    {
        return Err(web_extract::CaptchaRequiredError {
            wall_kind: "verification_wall".into(),
            url: String::new(),
            reason: "connector stopped".into(),
        }
        .into());
    }
    Ok(())
}
impl ChannelsConfig {
    pub(crate) fn check_approval(&self, path: &Path) -> Result<()> {
        if self.connectors.is_empty() {
            return Ok(());
        }
        let policy = std::env::var_os("WRR_CONNECTOR_POLICY").map(PathBuf::from);
        if let Some(p) = &policy {
            ensure!(
                p.canonicalize()? != path.canonicalize()?,
                "independent_policy_required"
            );
        }
        for c in &self.connectors {
            c.approved(policy.as_deref())
                .map_err(|_| anyhow!("connector_approval_missing"))?;
        }
        Ok(())
    }
    pub(crate) fn connector(&self, id: &str) -> Option<&Connector> {
        self.connectors.iter().find(|c| c.id == id)
    }
}
/// Sequential within a selection so a challenge never dispatches a successor.
pub(crate) async fn collect(
    cfg: &ChannelsConfig,
    ids: &[String],
    q: &str,
    weekly: bool,
) -> Result<Vec<EvidenceItem>> {
    let mut items = Vec::new();
    ensure!(!ids.is_empty(), "empty_selection");
    for id in ids {
        let c = cfg
            .connector(id)
            .ok_or_else(|| anyhow!("unknown_connector"))?;
        items.extend(c.search(q, weekly).await?);
    }
    Ok(items)
}
