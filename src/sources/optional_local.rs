use super::SourceAdapter;
use crate::profile::{resolved_hindsight_url, DEFAULT_PUBLIC_HINDSIGHT_URL};
use crate::secrets::SecretStore;
use crate::types::{canonicalize_obsidian_source_family, EvidenceItem, EvidenceTier, ReadDepth};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use serde_json::{json, Value};

pub const DEFAULT_HINDSIGHT_URL: &str = DEFAULT_PUBLIC_HINDSIGHT_URL;

/// Pluggable read-only Zleap-AI/SAG adapter.
/// Active ONLY when `WRR_SAG_URL` is configured; silently skipped otherwise.
/// Maps any returned Obsidian vault file path to the EXACT same `obsidian:<relative_path>`
/// `source_family` produced by `obsidian_qmd` to prevent double-counting.
pub struct SagAdapter {
    secrets: SecretStore,
    client: reqwest::Client,
}

impl SagAdapter {
    pub fn new(secrets: SecretStore) -> Self {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_secs(10))
            .user_agent("wrr-next/0.2")
            .build()
            .unwrap_or_default();
        Self { secrets, client }
    }

    pub async fn is_configured(&self) -> bool {
        self.secrets.get_sag_url().await.is_some()
    }

    /// Builds a normalized `EvidenceItem` from a SAG hit, sharing canonical Obsidian
    /// `source_family` whenever the document refers to an Obsidian vault `.md` file.
    pub fn build_sag_item(
        path_or_url: &str,
        title: &str,
        content: &str,
        score: f64,
        vault_root: Option<&str>,
    ) -> EvidenceItem {
        let mut item = EvidenceItem::new(
            "sag",
            path_or_url,
            title,
            content.chars().take(480).collect::<String>(),
            EvidenceTier::Primary,
            if content.len() > 200 {
                ReadDepth::PartialWindow
            } else {
                ReadDepth::SnippetOnly
            },
        );
        if let Some(obs_fam) = canonicalize_obsidian_source_family(path_or_url, vault_root) {
            item.source_family = obs_fam;
        } else {
            item.source_family = "internal:sag".to_string();
        }
        if !content.is_empty() {
            item.excerpt = Some(content.to_string());
        }
        item.relevance_score = score.clamp(0.0, 1.0);
        item.metadata = json!({ "provider": "sag", "readonly": true });
        item
    }
}

#[async_trait]
impl SourceAdapter for SagAdapter {
    fn id(&self) -> &str {
        "sag"
    }

    fn display_name(&self) -> &str {
        "Zleap-AI SAG Graph Memory (Optional Read-Only Slot)"
    }

    fn dialect_hint(&self) -> &str {
        "Optional read-only Zleap-AI/SAG retrieval endpoint (enabled when WRR_SAG_URL is set); deduplicates Obsidian hits via shared canonical source_family."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        let Some(base) = self.secrets.get_sag_url().await else {
            return Err(anyhow!("optional_unconfigured: WRR_SAG_URL is not set"));
        };
        let mode = std::env::var("WRR_SAG_MODE")
            .unwrap_or_else(|_| "search".to_string())
            .to_ascii_lowercase();
        let base_trim = base.trim_end_matches('/');
        let (endpoint, payload) = if mode == "dify" || base_trim.ends_with("/dify/retrieval") {
            let ep = if base_trim.ends_with("/retrieval") {
                base_trim.to_string()
            } else {
                format!("{}/api/v1/dify/retrieval", base_trim)
            };
            (
                ep,
                json!({
                    "query": query,
                    "retrieval_setting": { "top_k": max_results.clamp(1, 8) }
                }),
            )
        } else {
            let ep = if base_trim.ends_with("/search") {
                base_trim.to_string()
            } else {
                format!("{}/api/v1/search", base_trim)
            };
            (
                ep,
                json!({ "query": query, "top_k": max_results.clamp(1, 8) }),
            )
        };

        let mut req = self.client.post(&endpoint).json(&payload);
        if let Some(tok) = self.secrets.get_sag_token().await {
            req = req.header("Authorization", format!("Bearer {}", tok));
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!("SAG HTTP {}", resp.status().as_u16()));
        }
        let body: Value = resp.json().await?;
        let records = body
            .get("records")
            .or_else(|| body.get("results"))
            .or_else(|| body.get("data"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let mut items = Vec::new();
        for rec in records.iter().take(max_results) {
            let content = rec
                .get("content")
                .or_else(|| rec.get("text"))
                .or_else(|| rec.get("snippet"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let title = rec
                .get("title")
                .or_else(|| rec.pointer("/metadata/title"))
                .and_then(|v| v.as_str())
                .unwrap_or("SAG Memory Hit");
            let path = rec
                .pointer("/metadata/path")
                .or_else(|| rec.pointer("/metadata/file_path"))
                .or_else(|| rec.get("path"))
                .or_else(|| rec.get("source"))
                .and_then(|v| v.as_str())
                .unwrap_or("sag://memory");
            let score = rec.get("score").and_then(|v| v.as_f64()).unwrap_or(0.6);
            items.push(Self::build_sag_item(path, title, content, score, None));
        }
        Ok(items)
    }
}

pub(crate) async fn memory_bearer(
    builder: reqwest::RequestBuilder,
    memory: &crate::policy::Memory,
) -> Result<(reqwest::RequestBuilder, String)> {
    let slot = &memory.slot;
    if memory.role.read_only() && !matches!(slot.as_str(), "READ" | "READER") {
        return Err(anyhow!("role_denied"));
    }
    let explicit = || std::env::var_os(format!("WRR_MEMORY_{slot}"));
    let token = if let Some(store) = &memory.read_store {
        if !memory.role.read_only() || slot != "READ" {
            return Err(anyhow!("role_denied"));
        }
        if let Some(value) =
            explicit().filter(|_| store.allow_environment && crate::seat::ceiling().is_none())
        {
            value
                .into_string()
                .map_err(|_| anyhow!("missing_role_slot"))?
        } else {
            crate::secrets::SecretStore::memory_read(store).await?
        }
    } else {
        explicit()
            .and_then(|v| v.into_string().ok())
            .ok_or_else(|| anyhow!("missing_role_slot"))?
    };
    if token.is_empty() || token.len() > 8192 || token.bytes().any(|b| !b.is_ascii_graphic()) {
        return Err(anyhow!("missing_role_slot"));
    }
    Ok((builder.bearer_auth(&token), token))
}
#[derive(Default)]
pub struct HindsightAdapter {
    pub(crate) tags: Vec<String>,
    pub(crate) synthesize: bool,
}
impl HindsightAdapter {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn is_enabled() -> bool {
        matches!(
            std::env::var("WRR_ENABLE_HINDSIGHT").as_deref(),
            Ok("1") | Ok("true") | Ok("TRUE") | Ok("yes")
        )
    }

    pub fn base_url() -> String {
        resolved_hindsight_url()
    }
}

#[async_trait]
impl SourceAdapter for HindsightAdapter {
    fn id(&self) -> &str {
        "hindsight"
    }

    fn display_name(&self) -> &str {
        "Hindsight Coding-Agent Memory (Optional Opt-In Read-Only Slot)"
    }

    fn dialect_hint(&self) -> &str {
        "Optional opt-in read-only Hindsight memory recall (enabled only when WRR_ENABLE_HINDSIGHT=1 per ADR-R06)."
    }

    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<EvidenceItem>> {
        if !Self::is_enabled() {
            return Err(anyhow!(
                "optional_unconfigured: Hindsight slot disabled by default (set WRR_ENABLE_HINDSIGHT=1 to opt in)"
            ));
        }
        let (bank, mut body) = crate::memory::recall(query, &self.tags, self.synthesize).await?;
        if self.synthesize {
            body = json!({"results":[{"text":body["text"],"id":"reflection"}]});
        }
        let results = body
            .get("results")
            .or_else(|| body.get("memories"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let mut items = Vec::new();
        for (idx, r) in results.iter().take(max_results).enumerate() {
            let text = r
                .get("text")
                .or_else(|| r.get("content"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if text.trim().is_empty() {
                continue;
            }
            let id = r
                .get("id")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| format!("mem_{}", idx));
            let locator = format!("hindsight://{}/{}", bank, id);
            let mut item = EvidenceItem::new(
                "hindsight",
                &locator,
                format!(
                    "Hindsight [{}]: {}",
                    bank,
                    text.chars().take(64).collect::<String>()
                ),
                text.chars().take(480).collect::<String>(),
                EvidenceTier::Primary,
                ReadDepth::PartialWindow,
            );
            item.source_family = "internal:hindsight".to_string();
            item.excerpt = Some(text.to_string());
            item.metadata = json!({ "provider": "hindsight", "bank": bank, "readonly": true });
            items.push(item);
        }
        Ok(items)
    }
}
