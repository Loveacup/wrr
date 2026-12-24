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

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum DecisionPolicy {
    #[default]
    Optional,
    Required,
}
impl DecisionPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Optional => "optional",
            Self::Required => "required",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    pub owner: String,
    pub expires: DateTime<FixedOffset>,
    pub as_of: Option<DateTime<FixedOffset>>,
    pub budget: u32,
    #[serde(default)]
    pub max_wall_secs: Option<u64>,
    #[serde(default)]
    pub channel_catalog: bool,
    #[serde(default)]
    pub allowed_channels: Option<Vec<String>>,
    #[serde(default)]
    pub allow_models: bool,
    #[serde(default)]
    pub decision_policy: DecisionPolicy,
    #[serde(default = "default_planner")]
    pub planner: String,
    #[serde(skip)]
    pub daily_scope: bool,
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
    attribution: Option<Attribution>,
    description: String,
    available_at: DateTime<FixedOffset>,
    disclose: bool,
    #[serde(skip)]
    snapshot: Option<String>,
}

#[derive(Clone, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Disclosure {
    Group,
    Independent,
    PublishedAt,
    UpdatedAt,
    Version,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attribution {
    source: Option<String>,
    published_at: Option<DateTime<FixedOffset>>,
    updated_at: Option<DateTime<FixedOffset>>,
    version: Option<String>,
    #[serde(default)]
    independent: bool,
    #[serde(default)]
    disclose: Vec<Disclosure>,
}

#[derive(Serialize)]
struct Group {
    id: String,
    independent: bool,
}

impl Source {
    fn group(&self, run: &Run) -> Option<Group> {
        use ring::hmac;
        let (source, independent) = self.approved_source()?;
        // The public session ID would allow dictionary guesses of private source names.
        let key = hmac::Key::new(hmac::HMAC_SHA256, run.group_key.as_bytes());
        let tag = hmac::sign(&key, source.as_bytes());
        let id = Uuid::from_slice(&tag.as_ref()[..16]).unwrap();
        Some(Group {
            id: id.to_string(),
            independent,
        })
    }

    fn approved_source(&self) -> Option<(&str, bool)> {
        let info = self.attribution.as_ref()?;
        let source = info.source.as_deref()?.trim();
        if source.is_empty() || !info.disclose.contains(&Disclosure::Group) {
            return None;
        }
        Some((
            source,
            info.independent && info.disclose.contains(&Disclosure::Independent),
        ))
    }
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
        // Serde's diagnostics can quote private identifiers and undisclosed values.
        let mut grant: Self = serde_json::from_slice(&bytes).map_err(|err| {
            anyhow::anyhow!(
                "invalid research grant at line {} column {}",
                err.line(),
                err.column()
            )
        })?;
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
        // Reserved personal daily profile. Re-evaluate on every authorization.
        if let (Some(home), Some(active)) = (wrr::profile::user_home_dir(), run.profile.as_ref()) {
            let reserved = home.join(".config/wrr/research-profile.json");
            grant.daily_scope = *active == reserved || (reserved.is_file()
                && active.is_file() && fs::canonicalize(active)? == fs::canonicalize(&reserved)?);
            #[cfg(unix)]
            if !grant.daily_scope && reserved.is_file() && active.is_file() {
                use std::os::unix::fs::MetadataExt;
                let (a, b) = (fs::metadata(active)?, fs::metadata(&reserved)?);
                grant.daily_scope = a.dev() == b.dev() && a.ino() == b.ino();
            }
        }
        if grant.daily_scope {
            ensure!(run.had_profile && grant.budget <= 12 && grant.max_wall_secs.unwrap_or(900) <= 900,
                "invalid daily scope");
            ensure!(!grant.allow_models || grant.planner == "group/lllm", "explicit daily planner required");
            for id in ["h200/qwen", "group/lllm"] {
                ensure!(!is_source_disabled_in(&disabled, id), "daily route disabled");
            }
        }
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
                !(if grant.daily_scope { id.trim() } else { id }).is_empty() && !s.collection.trim().is_empty() && s.disclose,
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

    // A reply may repeat a quote across distinct authorized versions. Keep each version
    // for inspection. Legacy reply deduplication is never used as a source count.
    pub fn reply_key<'a>(&'a self, window: &'a Window) -> (bool, &'a str) {
        let source = &self.sources[&window.source];
        if source.approved_source().is_some() {
            (true, &window.source)
        } else {
            (false, self.origin(window))
        }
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

    fn start_text(
        &self,
        source: &str,
        send: impl FnOnce(Result<String>) + Send + 'static,
    ) -> Result<()> {
        let path = self
            .sources
            .get(source)
            .context("source not authorized")?
            .path
            .clone();
        #[cfg(test)]
        if self.library.is_some() {
            super::library_tests::record_read(&path);
        }
        std::thread::Builder::new().spawn(move || {
            let read = || -> Result<String> {
                const LIMIT: u64 = 4 * 1024 * 1024;
                let mut text = String::new();
                fs::File::open(path)?
                    .take(LIMIT + 1)
                    .read_to_string(&mut text)?;
                ensure!(text.len() <= LIMIT as usize, "source exceeds 4 MiB");
                Ok(text)
            };
            send(read());
        })?;
        Ok(())
    }

    pub(super) fn text(&self, source: &str) -> Result<String> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.start_text(source, move |result| {
            let _ = tx.send(result);
        })?;
        rx.recv_timeout(WAIT_LIMIT)
            .context("research read timed out")?
    }

    pub(super) async fn action_text(&self, source: &str) -> Result<String> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.start_text(source, move |result| {
            let _ = tx.send(result);
        })?;
        tokio::time::timeout(WAIT_LIMIT, rx)
            .await
            .context("research read timed out")??
    }

    pub(super) const MAX_QUERY_BYTES: usize = 256;

    pub(super) fn search_text(text: &str, query: &str) -> Result<Value> {
        ensure!(
            !query.trim().is_empty() && query.len() <= Self::MAX_QUERY_BYTES,
            "invalid search term"
        );
        let needle = query.to_lowercase();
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

    #[cfg(test)]
    pub fn read(&self, run: &mut Run, source: String, start: usize, end: usize) -> Result<Value> {
        let text = self.text(&source)?;
        self.read_text(run, source, start, end, text)
    }

    pub(super) fn read_text(
        &self,
        run: &mut Run,
        source: String,
        start: usize,
        end: usize,
        text: String,
    ) -> Result<Value> {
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

    pub fn preview(&self, run: &Run, reference: &str, window: &Window) -> Result<Option<Value>> {
        let original = self.excerpt(window)?;
        let text = original.trim();
        if text.is_empty() {
            return Ok(None);
        }
        let quote = &text[..text.floor_char_boundary(800)];
        let src = &self.sources[&window.source];
        let mut preview = json!({"reference":reference,"quote":quote,"truncated":quote.len()<text.len(),
            "source":window.source,"collection":src.collection,"available_at":src.available_at});
        if let Some(group) = src.group(run) {
            preview["group"] = json!(group);
        }
        Ok(Some(preview))
    }

    pub fn include_cutoff(&self, run: &Run, out: &mut Value) {
        if let Some(as_of) = self.as_of {
            out["as_of"] = json!(as_of);
            out["clock"] = json!(run.clock);
        }
    }

    // Project the current, reviewed delivery without changing its size, hash or saved state.
    pub fn summarize_sources(&self, run: &Run, out: &mut Value) {
        let Some(findings) = out["delivery"]["findings"].as_array() else {
            return;
        };
        if findings.is_empty() {
            return;
        }
        #[derive(Default)]
        struct Scope {
            findings: Vec<usize>,
            known: BTreeMap<String, bool>,
            unknown: bool,
        }
        let mut groups = BTreeMap::new();
        let mut indices = BTreeMap::new();
        let mut scopes = Vec::new();
        for (index, finding) in findings.iter().enumerate() {
            let key = (
                finding["claim"].as_str().unwrap(),
                finding["conditions"].as_str().unwrap(),
            );
            let position = indices.entry(key).or_insert_with(|| {
                scopes.push(Scope::default());
                scopes.len() - 1
            });
            let scope = &mut scopes[*position];
            scope.findings.push(index);
            for side in ["support", "counterexamples"] {
                for cite in finding[side].as_array().unwrap() {
                    let reference = cite["reference"].as_str().unwrap();
                    let group = groups
                        .entry(reference)
                        .or_insert_with(|| self.sources[&run.windows[reference].source].group(run));
                    if let Some(group) = group {
                        *scope.known.entry(group.id.clone()).or_default() |= group.independent;
                    } else {
                        scope.unknown = true;
                    }
                }
            }
        }
        out["source_groups"] = json!(groups);
        out["source_counts"] = scopes.into_iter().map(|scope| {
            let independent = scope.known.values().filter(|v| **v).count();
            json!({"findings":scope.findings,"known":scope.known.len(),"independent":independent,"unknown":scope.unknown})
        }).collect();
    }

    pub fn inspect(&self, run: &Run, reference: &str) -> Result<Value> {
        let window = run.windows.get(reference).context("unknown reference")?;
        let src = &self.sources[&window.source];
        let mut out = json!({"reference":reference,"window":window,"collection":src.collection,
            "available_at":src.available_at,"text":self.excerpt(window)?});
        out["group"] = json!(src.group(run));
        if let Some(info) = &src.attribution {
            for (field, permission, time) in [
                ("published_at", Disclosure::PublishedAt, info.published_at),
                ("updated_at", Disclosure::UpdatedAt, info.updated_at),
            ] {
                if info.disclose.contains(&permission)
                    && time.is_some_and(|t| t <= src.available_at)
                {
                    out[field] = json!(time);
                }
            }
            if info.disclose.contains(&Disclosure::Version)
                && info.version.as_ref().is_some_and(|v| !v.trim().is_empty())
            {
                out["version"] = json!(info.version);
            }
        }
        self.include_cutoff(run, &mut out);
        Ok(out)
    }
}
