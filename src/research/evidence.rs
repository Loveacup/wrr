pub(super) mod library;
use super::*;
use chrono::{DateTime, FixedOffset, Utc};
use ring::digest::{digest, SHA256};
use std::collections::BTreeMap;
use std::io::Read;
use wrr::profile::{
    is_source_disabled_in, normalize_source_ids, profile_path, validate_profile_file,
};
use wrr::sources::slice_lines;

pub(super) fn hash(bytes: &[u8]) -> String {
    digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    pub owner: String,
    pub expires: DateTime<FixedOffset>,
    pub as_of: Option<DateTime<FixedOffset>>,
    pub budget: u32,
    #[serde(default)]
    pub allow_models: bool,
    #[serde(default = "default_planner")]
    pub planner: String,
    #[serde(default)]
    pub sources: BTreeMap<String, Source>,
    pub library: Option<library::Library>,
    reply_review: Option<replies::Policy>,
    #[serde(skip)]
    pub replies: replies::Material,
}

fn default_planner() -> String {
    "h200/qwen".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Source {
    collection: String,
    pub(super) path: PathBuf,
    origin: Option<String>,
    description: String,
    available_at: DateTime<FixedOffset>,
    disclose: bool,
    #[serde(skip)]
    snapshot: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Window {
    pub source: String,
    pub start: usize,
    pub end: usize,
    pub snapshot: String,
}

// Every grant names individual public snapshots. No directory walking, implicit collections,
// model-provided paths, command execution, vault fallback, or remote routing.
impl Grant {
    pub fn load(path: &Path, run: &Run) -> Result<Self> {
        let bytes = fs::read(path).context("grant missing")?;
        ensure!(
            path == run.grant && hash(&bytes) == run.revision,
            "grant changed or revoked"
        );
        let mut grant: Self = serde_json::from_slice(&bytes).context("invalid research grant")?;
        ensure!(
            !grant.owner.trim().is_empty() && grant.expires > Utc::now(),
            "expired grant"
        );
        ensure!(
            (1..=128).contains(&grant.budget) && !grant.planner.trim().is_empty(),
            "invalid budget or planner"
        );
        ensure!(profile_path() == run.profile, "profile changed");
        let mut profile = match &run.profile {
            Some(path) if run.had_profile || path.exists() => validate_profile_file(path)?,
            _ => Default::default(),
        };
        let disabled = normalize_source_ids(std::mem::take(&mut profile.disabled_sources));
        for role in [
            "research",
            "dcard",
            "gateway:magpie_nas",
            &grant.planner,
            "group/decision",
        ] {
            ensure!(
                !is_source_disabled_in(&disabled, role),
                "research role disabled"
            );
        }
        if let Some(library) = &grant.library {
            ensure!(
                grant.sources.is_empty() && grant.reply_review.is_none(),
                "mixed library scope"
            );
            library.validate(&profile, &disabled)?;
            grant.sources =
                library.restore(run, grant.as_of.unwrap_or(run.clock).min(run.clock))?;
        }
        ensure!(
            (grant.library.is_some() || !grant.sources.is_empty()) && grant.sources.len() <= 64,
            "invalid source count"
        );
        for (id, s) in &grant.sources {
            ensure!(
                !id.is_empty() && !s.collection.trim().is_empty() && s.disclose,
                "source disclosure denied"
            );
            ensure!(
                !is_source_disabled_in(&disabled, id)
                    && !is_source_disabled_in(&disabled, &s.collection),
                "source disabled"
            );
            ensure!(
                s.available_at <= grant.as_of.unwrap_or(run.clock).min(run.clock),
                "source outside time window"
            );
            ensure!(
                s.path.is_absolute() && s.path.canonicalize()? == s.path && s.path.is_file(),
                "expected canonical file"
            );
        }
        if let Some(policy) = &grant.reply_review {
            if !is_source_disabled_in(&disabled, &policy.collection) {
                grant.replies = policy.load(run, &grant);
            }
        }
        Ok(grant)
    }

    pub fn origin<'a>(&'a self, window: &'a Window) -> &'a str {
        self.sources[&window.source]
            .origin
            .as_deref()
            .unwrap_or(&window.snapshot)
    }

    pub fn source_info(&self, id: &str) -> Value {
        let source = &self.sources[id];
        let mut info = json!({"collection":source.collection,"description":source.description,"available_at":source.available_at});
        if let Some(origin) = &source.origin {
            info["origin"] = json!(origin);
        }
        if self.replies.suggests(id) {
            info["reply_lead"] =
                json!("Check the original and exceptions. A lead is not evidence.");
        }
        info
    }

    pub fn catalog(&self) -> Value {
        Value::Object(
            self.sources
                .keys()
                .map(|id| (id.clone(), self.source_info(id)))
                .collect(),
        )
    }

    fn text(&self, source: &str) -> Result<String> {
        let src = self.sources.get(source).context("source not authorized")?;
        let mut text = String::new();
        const LIMIT: u64 = 4 * 1024 * 1024;
        fs::File::open(&src.path)?
            .take(LIMIT + 1)
            .read_to_string(&mut text)?;
        ensure!(text.len() <= LIMIT as usize, "source exceeds 4 MiB");
        #[cfg(test)]
        if self.library.is_some() {
            super::library_tests::record_read(&src.path);
        }
        Ok(text)
    }

    pub(super) const MAX_QUERY_BYTES: usize = 256;

    pub fn search(&self, source: &str, query: &str) -> Result<Value> {
        ensure!(
            !query.trim().is_empty() && query.len() <= Self::MAX_QUERY_BYTES,
            "invalid search term"
        );
        let needle = query.to_lowercase();
        let text = self.text(source)?;
        let mut hits = text
            .lines()
            .enumerate()
            .filter(|(_, l)| l.to_lowercase().contains(&needle))
            .map(|(i, _)| i + 1);
        let lines: Vec<_> = hits.by_ref().take(24).collect();
        Ok(
            json!({"lines":lines,"more":hits.next().is_some(),"total_lines":text.lines().count(),"snapshot":hash(text.as_bytes())}),
        )
    }

    pub fn read(&self, run: &mut Run, source: String, start: usize, end: usize) -> Result<Value> {
        let text = self.text(&source)?;
        let snapshot = hash(text.as_bytes());
        if let Some(expected) = &self.sources[&source].snapshot {
            ensure!(
                &snapshot == expected,
                "source changed, start a new research session"
            );
        }
        let total = text.lines().count();
        if start == 0 || start > end || start > total || end - start >= 80 {
            return Ok(json!({"gap":"invalid window, request 1..80 lines", "total_lines": total}));
        }
        let end = end.min(total);
        let reference = format!("{}@{}-{}", source, start, end);
        let excerpt = slice_lines(&text, Some((start, end)), 80).0;
        if excerpt.len() > 8192 {
            return Ok(json!({"gap":"window exceeds 8192 bytes, narrow it"}));
        }
        run.windows.insert(
            reference.clone(),
            Window {
                source,
                start,
                end,
                snapshot,
            },
        );
        Ok(json!({"reference":reference,"total_lines":total}))
    }

    pub fn excerpt(&self, window: &Window) -> Result<String> {
        let text = self.text(&window.source)?;
        ensure!(
            hash(text.as_bytes()) == window.snapshot,
            "source changed, start a new research session"
        );
        Ok(slice_lines(&text, Some((window.start, window.end)), 80).0)
    }

    // A citation mistake is correctable by the planner. A changed original is a hard stop.
    pub fn verify(&self, run: &Run, cite: &Citation) -> Result<bool> {
        let Some(window) = run.windows.get(&cite.reference) else {
            return Ok(false);
        };
        Ok(!cite.quote.trim().is_empty()
            && cite.quote.len() <= 800
            && self.excerpt(window)?.contains(&cite.quote))
    }

    pub fn preview(&self, reference: &str, window: &Window) -> Result<Option<Value>> {
        let original = self.excerpt(window)?;
        let text = original.trim();
        if text.is_empty() {
            return Ok(None);
        }
        let quote = &text[..text.floor_char_boundary(800)];
        let src = &self.sources[&window.source];
        Ok(Some(
            json!({"reference":reference,"quote":quote,"truncated":quote.len()<text.len(),
            "source":window.source,"collection":src.collection,"available_at":src.available_at}),
        ))
    }

    pub fn include_cutoff(&self, run: &Run, out: &mut Value) {
        if let Some(as_of) = self.as_of {
            out["as_of"] = json!(as_of);
            out["clock"] = json!(run.clock);
        }
    }

    pub fn inspect(&self, run: &Run, reference: &str) -> Result<Value> {
        let window = run.windows.get(reference).context("unknown reference")?;
        let src = &self.sources[&window.source];
        let mut out = json!({"reference":reference,"window":window,"collection":src.collection,"path":src.path,
            "available_at":src.available_at,"text":self.excerpt(window)?});
        self.include_cutoff(run, &mut out);
        Ok(out)
    }
}
