//! One operator-controlled loopback service. Neither wire format carries executable instructions.
use super::{EvidenceItem, EvidenceTier, ReadDepth, SourceAdapter};
use crate::profile::{is_source_disabled_in, profile_locks_obsidian_scope, ProfileConfig};
use anyhow::{ensure, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io::Read, path::PathBuf, sync::Arc, time::Duration};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    port: u16,
    manifest: PathBuf,
    grants: Vec<Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Cost {
    FreeCapped,
    SelfHosted,
    PaidExplicit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub id: String,
    cost: Cost,
    pub quota_group: String,
    capabilities: Vec<String>,
    tags: Vec<String>,
}

fn slug(s: &str) -> bool {
    (1..=48).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
}

impl Entry {
    pub fn allowed(&self) -> bool {
        self.cost != Cost::PaidExplicit
    }
    pub fn matches(&self, tags: &[String]) -> bool {
        tags.iter()
            .all(|t| self.tags.contains(t) || self.capabilities.contains(t))
    }
    pub fn matches_topic(&self, topic: &str) -> bool {
        topic
            .split(|c: char| !c.is_alphanumeric())
            .any(|word| self.tags.iter().any(|t| t == word))
    }
    pub fn group_key(&self) -> String {
        format!("@quota:{}", self.quota_group)
    }
}

pub(crate) struct Adapter {
    pub entry: Entry,
    port: u16,
    client: reqwest::Client,
}

pub(crate) type Catalog = BTreeMap<String, Arc<Adapter>>;

pub(crate) fn catalog(profile: &ProfileConfig) -> Result<Catalog> {
    let mut catalog = Catalog::new();
    let Some(config) = &profile.fetch_bridge else {
        return Ok(catalog);
    };
    let isolated = profile_locks_obsidian_scope(profile)
        || crate::profile::resolved_obsidian_isolation_enabled();
    if is_source_disabled_in(&profile.disabled_sources, "bridge") {
        return Ok(catalog);
    }
    if isolated && !profile.allow_anonymous_fetch_bridge {
        return Ok(catalog);
    }
    ensure!(
        config.port != 0 && config.manifest.is_absolute(),
        "invalid bridge configuration"
    );
    let file = std::fs::File::open(&config.manifest)?;
    ensure!(file.metadata()?.is_file(), "invalid bridge manifest");
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 65536, "oversized bridge manifest");
    let entries: Vec<Entry> =
        serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("invalid bridge manifest"))?;
    ensure!(entries.len() <= 128, "too many bridge sources");
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(4))
        .build()?;
    let mut seen = std::collections::HashSet::new();
    for entry in entries {
        ensure!(
            entry.id.strip_prefix("bridge:").is_some_and(slug)
                && slug(&entry.quota_group)
                && entry.capabilities.iter().any(|v| v == "search")
                && entry
                    .tags
                    .iter()
                    .chain(&entry.capabilities)
                    .all(|s| slug(s))
                && seen.insert(entry.id.clone()),
            "invalid or duplicate bridge entry"
        );
        if is_source_disabled_in(&profile.disabled_sources, &entry.id) {
            continue;
        }
        if isolated && entry.cost != Cost::FreeCapped {
            continue;
        }
        let mut grants = config.grants.iter().filter(|g| g.id == entry.id);
        if grants.next() != Some(&entry) || grants.next().is_some() {
            continue;
        }
        catalog.insert(
            entry.id.clone(),
            Arc::new(Adapter {
                entry,
                port: config.port,
                client: client.clone(),
            }),
        );
    }
    Ok(catalog)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    id: String,
    items: Vec<Hit>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hit {
    url: String,
    title: String,
    excerpt: String,
}

#[async_trait]
impl SourceAdapter for Adapter {
    fn id(&self) -> &str {
        &self.entry.id
    }
    fn display_name(&self) -> &str {
        self.id()
    }
    fn dialect_hint(&self) -> &str {
        "short keyword search"
    }
    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        ensure!(
            self.entry.allowed() && query.len() <= 8192,
            "bridge request denied"
        );
        let limit = max_results.min(8);
        let mut response = self
            .client
            .post(format!("http://127.0.0.1:{}/v1/search", self.port))
            .json(&serde_json::json!({"id":self.id(),"query":query,"limit":limit}))
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("bridge unavailable"))?;
        match response.status().as_u16() {
            200 => (),
            429 => anyhow::bail!("bridge HTTP 429"),
            402 | 432 => anyhow::bail!("bridge quota_exhausted"),
            _ => anyhow::bail!("bridge upstream error"),
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                bytes.len() + chunk.len() <= 131072,
                "oversized bridge response"
            );
            bytes.extend_from_slice(&chunk);
        }
        let body: Response =
            serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("invalid bridge data"))?;
        ensure!(
            body.id == self.id() && body.items.len() <= limit,
            "bridge response mismatch"
        );
        body.items
            .into_iter()
            .map(|hit| {
                let url = url::Url::parse(&hit.url)?;
                ensure!(
                    url.scheme() == "https"
                        && url.username().is_empty()
                        && url.password().is_none()
                        && hit.url.len() <= 2048
                        && hit.title.len() <= 512
                        && !hit.excerpt.trim().is_empty()
                        && hit.excerpt.len() <= 8192,
                    "invalid bridge hit"
                );
                let mut item = EvidenceItem::new(
                    self.id(),
                    url.as_str(),
                    hit.title,
                    "",
                    EvidenceTier::Primary,
                    ReadDepth::PartialWindow,
                );
                item.excerpt = Some(hit.excerpt);
                Ok(item)
            })
            .collect()
    }
}
