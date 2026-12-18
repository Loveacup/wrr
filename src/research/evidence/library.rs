use super::*;
use wrr::profile::{profile_locks_obsidian_scope, ProfileConfig};

pub(in crate::research) const GAP: &str = "Some evidence unavailable";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::research) struct Library {
    pub(in crate::research) collection: String,
    root: PathBuf,
    index: PathBuf,
    map_sha256: String,
    #[serde(default)]
    read: Vec<PathBuf>,
    #[serde(default)]
    disclose: Vec<PathBuf>,
    #[serde(default)]
    attributions: BTreeMap<String, Attribution>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    path: PathBuf,
    line: usize,
    snapshot: String,
    available_at: DateTime<FixedOffset>,
}

#[derive(Deserialize)]
struct Hit {
    file: String,
}

impl Library {
    pub(super) fn validate(&self, profile: &ProfileConfig, disabled: &[String]) -> Result<()> {
        ensure!(
            !self.collection.is_empty()
                && self
                    .collection
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                && !is_source_disabled_in(disabled, "obsidian_qmd")
                && !is_source_disabled_in(disabled, &self.collection),
            "library disabled"
        );
        ensure!(
            self.root.is_absolute()
                && self.root.canonicalize()? == self.root
                && self.root.is_dir()
                && self.index.is_absolute()
                && !self.index.starts_with(&self.root)
                && !self.root.starts_with(&self.index),
            "invalid library scope"
        );
        if profile_locks_obsidian_scope(profile) {
            ensure!(
                profile
                    .obsidian_vault_path
                    .iter()
                    .chain(&profile.obsidian_vault_roots)
                    .any(|p| Path::new(p) == self.root)
                    && (profile.obsidian_collections.is_empty()
                        || profile.obsidian_collections.contains(&self.collection)),
                "library outside profile"
            );
        }
        Ok(())
    }

    fn rows(&self) -> Result<BTreeMap<String, Row>> {
        let file = self.index.join("map.json");
        ensure!(
            file.canonicalize()? == file && file.is_file(),
            "invalid map"
        );
        let bytes = fs::read(file)?;
        ensure!(hash(&bytes) == self.map_sha256, "invalid map");
        Ok(serde_json::from_slice(&bytes)?)
    }

    // Only host-owned rows can become file grants. Check permissions before touching file metadata.
    fn approve(&self, row: &Row, cutoff: DateTime<FixedOffset>) -> Option<Source> {
        let parent = row.path.parent()?;
        if !self.read.iter().any(|dir| dir == parent)
            || !self.disclose.iter().any(|dir| dir == parent)
            || row.available_at > cutoff
            || row.line == 0
            || !row
                .path
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)))
        {
            return None;
        }
        let path = self.root.join(&row.path);
        if path.canonicalize().ok()? != path || !path.is_file() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if path.metadata().ok()?.nlink() != 1 {
                return None;
            }
        }
        Some(Source {
            collection: self.collection.clone(),
            path,
            origin: None,
            attribution: self.attributions.get(row.path.to_str()?).cloned(),
            description: "Authorized library snapshot".into(),
            available_at: row.available_at,
            disclose: true,
            snapshot: Some(row.snapshot.clone()),
        })
    }

    pub(super) fn restore(
        &self,
        run: &Run,
        cutoff: DateTime<FixedOffset>,
    ) -> Result<BTreeMap<String, Source>> {
        if run.handles.is_empty() {
            return Ok(BTreeMap::new());
        }
        let rows = self.rows()?;
        run.handles
            .iter()
            .map(|(handle, key)| {
                let source = rows
                    .get(key)
                    .and_then(|row| self.approve(row, cutoff))
                    .context("library access revoked")?;
                Ok((handle.clone(), source))
            })
            .collect()
    }

    // Ordinary vault search opens originals, follows links and can fall back to a root scan.
    // Here QMD sees only a separate, owner-built token index and a hashed term.
    async fn lookup(&self, query: &str) -> Result<Vec<Hit>> {
        let db = self.index.join("index.sqlite");
        ensure!(db.canonicalize()? == db && db.is_file(), "missing index");
        let cli = PathBuf::from(std::env::var_os("WRR_RESEARCH_QMD_JS").context("missing QMD")?);
        ensure!(cli.is_absolute(), "invalid QMD");
        let node = wrr::profile::resolve_binary("node")
            .context("missing node")?
            .canonicalize()?;
        #[cfg(test)]
        eprintln!("QMD search -c {} -n 24", self.collection);
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            tokio::process::Command::new(node)
                .arg(cli)
                .env_clear()
                .env("HOME", &self.index)
                .env("INDEX_PATH", db)
                .env("QMD_CONFIG_DIR", &self.index)
                .current_dir(&self.index)
                .args([
                    "search",
                    &hash(query.trim().to_lowercase().as_bytes()),
                    "-c",
                    &self.collection,
                    "-n",
                    "24",
                    "--format",
                    "json",
                ])
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        ensure!(output.status.success(), "index unavailable");
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    pub(in crate::research) async fn discover(
        &self,
        run: &mut Run,
        query: &str,
        cutoff: DateTime<FixedOffset>,
    ) -> Result<Value> {
        let rows = self.rows()?;
        let hits = self.lookup(query).await?;
        let prefix = format!("qmd://{}/", self.collection);
        let mut found = Vec::new();
        let mut gap = false;
        for hit in hits.into_iter().take(24) {
            let Some((key, row)) = hit
                .file
                .strip_prefix(&prefix)
                .and_then(|key| rows.get_key_value(key))
            else {
                gap = true;
                continue;
            };
            if self.approve(row, cutoff).is_none() {
                gap = true;
                continue;
            }
            let handle = if let Some((id, _)) =
                run.handles.iter().find(|(_, k)| rows[*k].path == row.path)
            {
                id.clone()
            } else {
                if run.handles.len() >= 64 {
                    gap = true;
                    continue;
                }
                let id = uuid();
                run.handles.insert(id.clone(), key.clone());
                id
            };
            found.push(json!({"source":handle,"line":row.line}));
        }
        let mut result = json!({"hits":found});
        if gap {
            result["gap"] = json!(GAP);
        }
        Ok(result)
    }
}
