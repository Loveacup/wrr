//! Subject-local evidence. The fence lives outside restorable data.
use crate::{
    profile,
    session::atomic_write_bytes_mode_0600 as save,
    types::{VaultStatus, VaultZone},
};
use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet as Set,
    fs,
    path::{Path, PathBuf},
};

pub fn digest(s: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, s)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
pub fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationContext {
    pub issuer: String,
    pub target_service: String,
    pub subject_id: String,
    pub caller_id: String,
    pub parent_delegation: String,
    pub task_id: String,
    pub allowed_actions: Set<String>,
    pub allowed_roots: Set<PathBuf>,
    pub allowed_collections: Set<String>,
    pub excluded_zones: Set<String>,
    pub bank_role: String,
    pub allowed_tags: Set<String>,
    pub egress_policy: Set<String>,
    pub max_cost_micro_usd: u64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub grant_generation: u64,
}
impl AuthorizationContext {
    pub fn intersect(layers: [Self; 6], action: &str) -> Result<Self> {
        let mut a = layers[0].clone();
        for b in layers {
            b.check(action)?;
            ensure!(
                a.subject_id == b.subject_id
                    && a.issuer == b.issuer
                    && a.caller_id == b.caller_id
                    && a.target_service == b.target_service
                    && a.parent_delegation == b.parent_delegation
                    && a.task_id == b.task_id
                    && a.bank_role == b.bank_role
                    && a.grant_generation == b.grant_generation,
                "delegation_mismatch"
            );
            a.allowed_actions.retain(|x| b.allowed_actions.contains(x));
            a.allowed_roots.retain(|x| b.allowed_roots.contains(x));
            a.allowed_collections
                .retain(|x| b.allowed_collections.contains(x));
            // Empty means no tag restriction on an unscoped host only.
            if !b.allowed_tags.is_empty() {
                if a.allowed_tags.is_empty() {
                    a.allowed_tags = b.allowed_tags.clone();
                } else {
                    a.allowed_tags.retain(|x| b.allowed_tags.contains(x));
                    ensure!(!a.allowed_tags.is_empty(), "tag_denied");
                }
            }
            a.egress_policy.retain(|x| b.egress_policy.contains(x));
            a.excluded_zones.extend(b.excluded_zones);
            a.max_cost_micro_usd = a.max_cost_micro_usd.min(b.max_cost_micro_usd);
            a.expires_at = a.expires_at.min(b.expires_at);
            a.issued_at = a.issued_at.max(b.issued_at);
        }
        a.check(action)?;
        Ok(a)
    }
    pub fn check(&self, action: &str) -> Result<()> {
        ensure!(
            self.allowed_actions.iter().all(|s| matches!(
                s.as_str(),
                "ask"
                    | "remember"
                    | "inspect"
                    | "query"
                    | "open"
                    | "status"
                    | "serve"
                    | "doctor"
                    | "setup"
                    | "feedback"
                    | "gc"
                    | "hithink"
                    | "revoke"
                    | "erase"
                    | "compact"
                    | "rebuild"
            )) && self
                .egress_policy
                .iter()
                .all(|s| matches!(s.as_str(), "public" | "hub" | "rerank")),
            "unknown_capability"
        );
        ensure!(
            self.issuer == "host"
                && self.target_service == "wrr"
                && self.grant_generation > 0
                && !self.subject_id.is_empty()
                && !self.caller_id.is_empty()
                && !self.task_id.is_empty()
                && !self.parent_delegation.is_empty()
                && (self.bank_role == "none"
                    || (self.bank_role.len() == 64
                        && self.bank_role.bytes().all(|c| c.is_ascii_hexdigit())))
                && self.allowed_actions.contains(action)
                && self.issued_at <= now()
                && now() < self.expires_at,
            "authorization_denied"
        );
        Ok(())
    }
    pub fn local(caller: &str, action: &str) -> Result<Self> {
        Self::received(caller, action, None)
    }
    pub fn received(caller: &str, action: &str, header: Option<&str>) -> Result<Self> {
        let delegated = crate::access::delegation(header)?;
        if let Some(path) = profile::profile_path() {
            if path.try_exists()? {
                profile::validate_profile_file(&path)?;
            }
        }
        let p = profile::load_profile();
        let roots: Set<_> = profile::resolved_obsidian_vault_roots()
            .into_iter()
            .collect();
        let subject_id = digest(&serde_json::to_vec(&(
            caller,
            profile::profile_path(),
            &roots,
            profile::resolved_tenant_taint(),
        ))?);
        let generation = DiskStore::local_generation(&subject_id)?;
        let actions: Set<_> = [
            "ask", "inspect", "query", "open", "serve", "status", "feedback", "doctor", "setup",
            "gc", "hithink", "remember",
        ]
        .map(String::from)
        .into();
        let mut host = Self {
            issuer: "host".into(),
            target_service: "wrr".into(),
            subject_id,
            caller_id: caller.into(),
            parent_delegation: "local".into(),
            task_id: uuid::Uuid::new_v4().to_string(),
            allowed_actions: actions,
            allowed_roots: roots,
            allowed_collections: profile::resolved_obsidian_collections()
                .into_iter()
                .collect(),
            excluded_zones: ["50-Self".into()].into(),
            bank_role: "none".into(),
            allowed_tags: Set::new(),
            egress_policy: ["public".into(), "hub".into(), "rerank".into()].into(),
            max_cost_micro_usd: 1_000_000,
            issued_at: now(),
            expires_at: now() + 3600000,
            grant_generation: generation,
        };
        if p.is_isolated() || profile::resolved_obsidian_isolation_enabled() {
            host.egress_policy.retain(|x| x == "public");
        }
        let mut receiver = host.clone();
        let mut policy = host.clone();
        let mut profile_limit = host.clone();
        if p.is_isolated() || profile::resolved_obsidian_isolation_enabled() {
            profile_limit.egress_policy.remove("hub");
            profile_limit.egress_policy.remove("rerank");
        }
        if p.allow_paid_providers == Some(false) {
            policy.max_cost_micro_usd = 0;
        }
        if delegated.is_some() {
            receiver
                .allowed_actions
                .retain(|id| matches!(id.as_str(), "query" | "open" | "ask" | "inspect"));
            receiver.egress_policy.clear();
            receiver.max_cost_micro_usd = 0;
        }
        let mut layers = [
            host.clone(),
            host.clone(),
            receiver,
            policy,
            profile_limit,
            host.clone(),
        ];
        let layers_delegated = delegated.is_some();
        if let Some(grant) = delegated {
            ensure!(grant.grant_generation == generation, "revoked");
            ensure!(
                grant.caller_id == caller && grant.subject_id == host.subject_id,
                "wrong_caller"
            );
            for layer in &mut layers {
                layer.subject_id = grant.subject_id.clone();
                layer.parent_delegation = grant.parent_delegation.clone();
                layer.task_id = grant.task_id.clone();
            }
            layers[1] = grant;
        }
        if let Some(p) = crate::policy::load()? {
            p.apply(&mut layers, layers_delegated)?;
        }
        layers[5].allowed_actions = [action.to_owned()].into();
        if matches!(action, "ask" | "inspect") {
            layers[5].max_cost_micro_usd = 0;
        }
        Self::intersect(layers, action)
    }
    // An older transport cannot carry a narrowed delegation to a second host.
    // Refuse it before opening a session or consulting a shared cache.
    pub fn check_legacy(&self, action: &str) -> Result<()> {
        self.check(action)?;
        if self.parent_delegation != "local"
            && !matches!(action, "ask" | "inspect" | "query" | "open")
        {
            bail!("delegation_requires_scoped_transport");
        }
        Ok(())
    }
    fn scope(&self) -> Result<String> {
        let legacy = serde_json::to_vec(&(
            &self.subject_id,
            &self.caller_id,
            &self.parent_delegation,
            (self.parent_delegation != "local").then_some(&self.task_id),
            &self.allowed_roots,
            &self.allowed_collections,
            &self.excluded_zones,
            &self.allowed_tags,
            &self.egress_policy,
            self.grant_generation,
        ))?;
        if self.bank_role == "none" {
            return Ok(digest(&legacy));
        }
        Ok(digest(
            &[legacy.as_slice(), self.bank_role.as_bytes()].concat(),
        ))
    }
}
pub(crate) fn private_dir(path: &Path) -> Result<()> {
    ensure!(!path.is_symlink(), "invalid_store_path");
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    crate::windows_acl::owner_only(path)?;
    Ok(())
}
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Taint {
    pub restrictions: Set<String>,
    pub origins: Set<String>,
    pub parents: Set<String>,
    pub injection: bool,
    pub level: u8,
}
impl Taint {
    pub fn inherit(&mut self, parent: &Self) {
        self.restrictions.extend(parent.restrictions.clone());
        self.origins.extend(parent.origins.clone());
        self.parents.extend(parent.parents.clone());
        self.injection |= parent.injection;
        self.level = self.level.max(parent.level);
    }
    pub fn public(&self) -> bool {
        self.level == 0
            && !self.injection
            && self.restrictions.is_empty()
            && !self.origins.is_empty()
            && self.origins.iter().all(|s| {
                s.starts_with("https://")
                    && crate::sources::l0::validate_public_url_sync(s)
                        .is_ok_and(|u| u.query().is_none() && u.fragment().is_none())
            })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EventTime {
    pub value: String,
    pub source: String,
    pub precision: String,
    pub timezone: Option<String>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Document {
    pub source: String,
    pub original: String,
    pub text: String,
    pub extractor_version: String,
    pub representation_variant: String,
    pub published_at: Option<String>,
    pub updated_at: Option<String>,
    pub observed_at: String,
    pub event_at: Option<EventTime>,
    pub taint: Taint,
    pub zone: Option<VaultZone>,
    pub status: Option<VaultStatus>,
    pub wikilinks: Vec<String>,
    pub backlinks: Vec<String>,
    pub complete: bool,
    pub truncated_ratio: Option<f64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Blob {
    pub doc: Document,
    pub raw_sha256: String,
    pub text_sha256: String,
    pub auth_scope: String,
    pub scope_tag: String,
    pub grant_generation: u64,
    pub policy_version: u32,
    pub cache_expires_at: i64,
    pub encoding: String,
    pub lines: usize,
}
impl Blob {
    // A pinned signature identifies the issuer. The receiver independently
    // derives eligibility from the original bytes and the local policy, never
    // from a signed "public" bit or a remote extractor's prose.
    pub fn replica_eligible(&self) -> bool {
        let d = &self.doc;
        self.independent()
            && self.encoding == "UTF-8"
            && self.policy_version == 1
            && self.grant_generation > 0
            && self.lines == d.text.lines().count()
            && d.taint.origins.len() == 1
            && d.truncated_ratio.is_none()
            && d.original == d.text
            && d.original.len() <= 2_000_000
            && matches!(
                (
                    d.extractor_version.as_str(),
                    d.representation_variant.as_str()
                ),
                ("text@1", "raw") | ("raw_md@1", "text")
            )
            && !d.original.contains('\0')
            && !crate::sources::web_extract::looks_like_html_document(&d.original)
            && !crate::decision::heuristic_judge::HeuristicJudge::is_prompt_injection(&d.original)
            && crate::sources::web_extract::detect_verification_wall(&d.original, &d.source, 200)
                .is_none()
            && chrono::DateTime::parse_from_rfc3339(&d.observed_at).is_ok_and(|date| {
                let observed = date.timestamp_millis();
                observed <= now() && self.cache_expires_at <= observed.saturating_add(604801000)
            })
    }
    pub fn independent(&self) -> bool {
        self.doc.taint.public()
            && self.doc.taint.parents.is_empty()
            && self.doc.taint.origins.contains(&self.doc.source)
            && self.doc.zone.is_none()
            && self.doc.status.is_none()
            && self.doc.complete
            && !self.doc.text.trim().is_empty()
            && self.cache_expires_at > now()
            && self.cache_expires_at <= now() + 604800000
            && self.doc.wikilinks.is_empty()
            && self.doc.backlinks.is_empty()
            && self.raw_sha256 == digest(self.doc.original.as_bytes())
            && self.text_sha256 == digest(self.doc.text.as_bytes())
    }
    fn key(&self) -> Result<String> {
        Ok(digest(&serde_json::to_vec(self)?))
    }
    pub fn pointer(&self) -> Result<String> {
        Ok(format!("ev://{}/{}", &self.scope_tag, &self.key()?[..12]))
    }
    fn validate(&self, a: &AuthorizationContext, at: i64) -> Result<()> {
        ensure!(
            self.auth_scope == a.scope()?
                && self.grant_generation == a.grant_generation
                && self.policy_version == 1,
            "scope_denied"
        );
        ensure!(at < self.cache_expires_at, "evidence_expired");
        ensure!(
            self.doc.complete
                && !self.doc.text.trim().is_empty()
                && !self.doc.original.is_empty()
                && self.lines == self.doc.text.lines().count()
                && self.raw_sha256 == digest(self.doc.original.as_bytes())
                && self.text_sha256 == digest(self.doc.text.as_bytes()),
            "invalid_evidence"
        );
        ensure!(
            !(self.doc.zone == Some(VaultZone::SelfZone) && a.excluded_zones.contains("50-Self")),
            "zone_excluded"
        );
        for text in [&self.doc.original, &self.doc.text] {
            if let Some(w) =
                crate::sources::web_extract::detect_verification_wall(text, &self.doc.source, 200)
            {
                return Err(w.into());
            }
        }
        Ok(())
    }
    pub fn span(&self, pointer: &str) -> Result<String> {
        let Some((_, f)) = pointer.split_once('#') else {
            return Ok(self.doc.text.clone());
        };
        if f.starts_with("page=") || f.starts_with("t=") {
            bail!("unsupported_fragment_modality")
        }
        if let Some(chunk) = f.strip_prefix("chunk=") {
            ensure!(chunk == self.text_sha256, "unknown_chunk");
            return Ok(self.doc.text.clone());
        }
        let (l, r) = f
            .strip_prefix('L')
            .and_then(|s| s.split_once('-'))
            .ok_or_else(|| anyhow::anyhow!("invalid_fragment"))?;
        let (l, r) = (l.parse::<usize>()?, r.parse::<usize>()?);
        ensure!(l > 0 && l <= r && r <= self.lines, "line_out_of_range");
        Ok(self
            .doc
            .text
            .lines()
            .skip(l - 1)
            .take(r - l + 1)
            .collect::<Vec<_>>()
            .join("\n"))
    }
}
#[derive(Debug, Serialize, Deserialize)]
pub struct RevocationFence {
    pub generation: u64,
    namespace: String,
    pub tombstones: Set<u64>,
}
#[derive(Debug, Serialize)]
pub struct BlockReceipt {
    pub subject: String,
    pub blocked: bool,
    pub generation: u64,
    pub at: i64,
    pub request_to_commit_us: u64,
    pub commit_to_block_us: u64,
    pub commit_to_ack_us: u64,
}
#[derive(Debug, Serialize)]
pub struct ErasureReceipt {
    pub subject: String,
    pub removed: usize,
    pub through: u64,
    pub local_only: bool,
}
#[derive(Clone)]
pub struct DiskStore {
    data: PathBuf,
    state: PathBuf,
    subject: String,
}
pub trait EvidenceStore {
    fn commit(&self, a: &AuthorizationContext, doc: Document, at: i64) -> Result<Blob>;
    fn stat(&self, a: &AuthorizationContext, p: &str, at: i64) -> Result<Blob>;
    fn read_span(&self, a: &AuthorizationContext, p: &str) -> Result<String>;
}
pub trait VaultIndexBackend {
    fn index_note(&self, a: &AuthorizationContext, path: &Path) -> Result<Blob>;
    fn compact(&self, a: &AuthorizationContext) -> Result<usize>;
    fn rebuild(&self, a: &AuthorizationContext) -> Result<usize>;
}
#[cfg(test)]
mod control_tests;
impl DiskStore {
    fn fence_dir() -> Result<PathBuf> {
        Ok(profile::user_home_dir()
            .ok_or_else(|| anyhow::anyhow!("home_missing"))?
            .join(".local/state/wrr/vfs-fences"))
    }
    fn local_generation(subject: &str) -> Result<u64> {
        let p = Self::fence_dir()?
            .join(digest(subject.as_bytes()))
            .join("fence");
        if !p.try_exists()? {
            return Ok(1);
        }
        let f: RevocationFence = serde_json::from_slice(&fs::read(p)?)?;
        Ok(f.generation)
    }
    pub(crate) fn provenance(&self, a: &AuthorizationContext, p: &str) -> Result<Blob> {
        self.data_operation(a, "remember", || {
            let blob = self.find(a, p, now())?;
            blob.span(p)?;
            Ok(blob)
        })
    }
    pub fn session_dir(&self, a: &AuthorizationContext) -> Result<PathBuf> {
        let dir = self
            .data
            .join(format!("generation-{}", a.grant_generation))
            .join(a.scope()?);
        private_dir(dir.parent().unwrap())?;
        private_dir(&dir)?;
        Ok(dir)
    }
    pub fn local(a: &AuthorizationContext) -> Result<Self> {
        let home = profile::user_home_dir().ok_or_else(|| anyhow::anyhow!("home_missing"))?;
        Self::open(&home.join(".cache/wrr-vfs"), &Self::fence_dir()?, a)
    }
    pub fn open(data: &Path, state: &Path, a: &AuthorizationContext) -> Result<Self> {
        ensure!(
            a.allowed_actions.iter().any(|x| a.check(x).is_ok()),
            "authorization_denied"
        );
        let subject = digest(a.subject_id.as_bytes());
        let s = Self {
            data: data.join(&subject),
            state: state.join(&subject),
            subject,
        };
        private_dir(&s.state)?;
        let path = s.state.join("fence");
        if !path.try_exists()? {
            let _init = s.lock("init.lock", 250)?;
            if !path.try_exists()? {
                ensure!(
                    !s.data.try_exists()? && a.grant_generation == 1,
                    "fence_missing"
                );
                save(
                    &path,
                    &serde_json::to_vec(&RevocationFence {
                        generation: 1,
                        namespace: uuid::Uuid::new_v4().to_string(),
                        tombstones: Set::new(),
                    })?,
                )?;
            }
        }
        s.verify(a)?;
        private_dir(&s.data)?;
        Ok(s)
    }
    pub fn published(
        &self,
        a: &AuthorizationContext,
        key: &str,
        pointer: &str,
        pin: &[u8],
        incoming: Option<crate::access::Published>,
    ) -> Result<Option<Blob>> {
        self.data_operation(a, "inspect", || {
            let dir = self.session_dir(a)?.join("published");
            private_dir(&dir)?;
            let path = dir.join(digest(key.as_bytes()));
            let put = incoming.is_some();
            let record = match incoming {
                Some(r) => r,
                None if path.try_exists()? => serde_json::from_slice(&fs::read(&path)?)?,
                None => return Ok(None),
            };
            record.verify(pin)?;
            ensure!(
                record.blob.pointer()? == pointer
                    && record.blob.policy_version == 1
                    && record.blob.lines == record.blob.doc.text.lines().count(),
                "invalid_public_replica"
            );
            if put {
                self.publish(a, "inspect", &path, &serde_json::to_vec(&record)?)?;
            }
            Ok(Some(record.blob))
        })
    }
    // Data operations serialize with erasure, never with revocation. Only a
    // final rename or one ready output write shares the publication gate.
    fn control(&self) -> Result<fs::File> {
        self.lock("publish.lock", 75)
    }
    pub(crate) fn data_guard(&self, a: &AuthorizationContext, action: &str) -> Result<fs::File> {
        a.check(action)?;
        crate::access::live(a)?;
        let guard = self.lock("lock", 250)?;
        self.verify(a)?;
        Ok(guard)
    }
    pub(crate) fn publish(
        &self,
        a: &AuthorizationContext,
        action: &str,
        path: &Path,
        bytes: &[u8],
    ) -> Result<()> {
        let staged = path.with_file_name(format!(".stage-{}", uuid::Uuid::new_v4()));
        save(&staged, bytes)?;
        self.commit_staged(a, action, staged, path)
    }
    fn commit_staged(
        &self,
        a: &AuthorizationContext,
        action: &str,
        staged: PathBuf,
        path: &Path,
    ) -> Result<()> {
        let result = (|| {
            let _guard = self.output_guard(a, action)?;
            fs::rename(&staged, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(staged);
        }
        result
    }
    fn lock(&self, name: &str, wait_ms: u64) -> Result<fs::File> {
        let mut options = fs::File::options();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let f = options
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.state.join(name))?;
        let deadline = std::time::Instant::now()
            + crate::access::remaining(std::time::Duration::from_millis(wait_ms))?;
        loop {
            match f.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(2))
                }
                Err(_) => bail!("fence_busy"),
            }
        }
        Ok(f)
    }
    fn fence(&self) -> Result<RevocationFence> {
        let f: RevocationFence = serde_json::from_slice(&fs::read(self.state.join("fence"))?)?;
        ensure!(
            f.generation > 0 && f.tombstones.iter().copied().eq(1..f.generation),
            "invalid_fence"
        );
        let receipt = self.state.join("blocked.json");
        if receipt.try_exists()? {
            let r: serde_json::Value = serde_json::from_slice(&fs::read(receipt)?)?;
            ensure!(
                r["generation"].as_u64().is_some_and(|v| v <= f.generation),
                "fence_rollback"
            );
        }
        Ok(f)
    }
    fn tag(&self, a: &AuthorizationContext) -> Result<String> {
        Ok(digest(&serde_json::to_vec(&(self.fence()?.namespace, a.scope()?))?)[..24].to_owned())
    }
    fn verify(&self, a: &AuthorizationContext) -> Result<()> {
        let f = self.fence()?;
        ensure!(
            digest(a.subject_id.as_bytes()) == self.subject
                && f.generation == a.grant_generation
                && !f.tombstones.contains(&a.grant_generation),
            "revoked"
        );
        Ok(())
    }
    pub fn output_guard(&self, a: &AuthorizationContext, action: &str) -> Result<fs::File> {
        a.check(action)?;
        crate::access::live(a)?;
        let guard = self.control()?;
        self.verify(a)?;
        a.check(action)?;
        Ok(guard)
    }
    pub fn guarded<T>(
        &self,
        a: &AuthorizationContext,
        action: &str,
        op: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let _gate = self.output_guard(a, action)?;
        op()
    }
    fn data_operation<T>(
        &self,
        a: &AuthorizationContext,
        action: &str,
        op: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let _data = self.data_guard(a, action)?;
        let result = op()?;
        drop(self.output_guard(a, action)?);
        Ok(result)
    }
    pub fn revoke(&self, a: &AuthorizationContext) -> Result<BlockReceipt> {
        self.revoke_inner(a, std::time::Instant::now(), || {})
    }
    pub(crate) fn revoke_inner(
        &self,
        a: &AuthorizationContext,
        start: std::time::Instant,
        after_commit: impl FnOnce(),
    ) -> Result<BlockReceipt> {
        a.check("revoke")?;
        crate::access::live(a)?;
        let _writer = self.lock("revoke.lock", 75)?;
        self.verify(a)?;
        let mut f = self.fence()?;
        f.tombstones.insert(f.generation);
        f.generation = f
            .generation
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("generation_overflow"))?;
        let staged = self.state.join("next-fence");
        save(&staged, &serde_json::to_vec(&f)?)?;
        // Preflush an independent high-water mark. Only its rename after
        // the fence replacement records a successful block. Timings belong
        // to the returned receipt, never to a prediction persisted before t0.
        let watermark = self.state.join("next-watermark");
        save(
            &watermark,
            &serde_json::to_vec(
                &serde_json::json!({"subject":self.subject,"generation":f.generation,"blocked":true}),
            )?,
        )?;
        let gate = self.control()?;
        self.verify(a)?;
        a.check("revoke")?;
        // The atomic replacement is t0. It invalidates every old generation
        // before the publication gate reopens, independently of receipt I/O.
        fs::rename(staged, self.state.join("fence"))?;
        let t0 = std::time::Instant::now();
        let at = now();
        drop(gate);
        ensure!(
            self.fence()?.generation == f.generation,
            "fence_unconfirmed"
        );
        let block_us = t0.elapsed().as_micros() as u64;
        after_commit();
        let mut r = BlockReceipt {
            subject: self.subject.clone(),
            blocked: true,
            generation: f.generation,
            at,
            request_to_commit_us: t0.duration_since(start).as_micros() as u64,
            commit_to_block_us: block_us,
            commit_to_ack_us: t0.elapsed().as_micros() as u64,
        };
        fs::rename(watermark, self.state.join("blocked.json"))?;
        r.commit_to_ack_us = t0.elapsed().as_micros() as u64;
        ensure!(
            t0.elapsed() <= std::time::Duration::from_millis(100),
            "block_receipt_deadline_exceeded"
        );
        Ok(r)
    }
    pub fn erase(&self, a: &AuthorizationContext) -> Result<ErasureReceipt> {
        self.data_operation(a, "erase", || {
            ensure!(a.grant_generation > 1, "nothing_revoked");
            let before = fs::read_dir(&self.data)?.count();
            self.clean(a)?;
            let r = ErasureReceipt {
                subject: self.subject.clone(),
                removed: before.saturating_sub(fs::read_dir(&self.data)?.count()),
                through: a.grant_generation - 1,
                local_only: true,
            };
            self.publish(
                a,
                "erase",
                &self.state.join("erased.json"),
                &serde_json::to_vec(&r)?,
            )?;
            Ok(r)
        })
    }
    fn clean(&self, a: &AuthorizationContext) -> Result<usize> {
        let mut count = 0;
        for entry in fs::read_dir(&self.data)? {
            let p = entry?.path();
            if p.is_symlink() {
                fs::remove_file(p)?;
                continue;
            }
            if p.is_dir() {
                if p == self.data.join(format!("generation-{}", a.grant_generation)) {
                    continue;
                }
                fs::remove_dir_all(p)?;
                continue;
            }
            let record = fs::read(&p)
                .ok()
                .and_then(|b| serde_json::from_slice::<Blob>(&b).ok());
            if let Some(b) = record {
                if b.grant_generation == a.grant_generation
                    && b.cache_expires_at > now()
                    && p == self.data.join(b.key()?)
                {
                    if b.auth_scope != a.scope()? {
                        continue;
                    }
                    if self.load(&p, a, now()).is_ok() {
                        count += 1;
                        continue;
                    }
                }
            }
            fs::remove_file(p)?;
        }
        Ok(count)
    }
    fn load(&self, p: &Path, a: &AuthorizationContext, at: i64) -> Result<Blob> {
        ensure!(!p.is_symlink(), "invalid_blob");
        let b: Blob = serde_json::from_slice(&fs::read(p)?)?;
        ensure!(p == self.data.join(b.key()?), "digest_mismatch");
        ensure!(b.scope_tag == self.tag(a)?, "scope_denied");
        b.validate(a, at)?;
        Ok(b)
    }
    fn find(&self, a: &AuthorizationContext, p: &str, at: i64) -> Result<Blob> {
        let id = p
            .split('#')
            .next()
            .unwrap()
            .strip_prefix(&format!("ev://{}/", self.tag(a)?))
            .ok_or_else(|| anyhow::anyhow!("scope_denied"))?;
        ensure!(
            id.len() == 12 && id.bytes().all(|c| c.is_ascii_hexdigit()),
            "invalid_pointer"
        );
        let mut found = None;
        for entry in fs::read_dir(&self.data)? {
            let e = entry?;
            crate::access::remaining(std::time::Duration::MAX)?;
            if e.file_name().to_string_lossy().starts_with(id) {
                ensure!(found.is_none(), "ambiguous_pointer");
                found = Some(e.path())
            }
        }
        self.load(
            &found.ok_or_else(|| anyhow::anyhow!("vfs_blob_remote_only"))?,
            a,
            at,
        )
    }
    fn write_index(&self, a: &AuthorizationContext) -> Result<usize> {
        let mut entries = std::collections::BTreeMap::new();
        for entry in fs::read_dir(&self.data)? {
            if let Ok(b) = self.load(&entry?.path(), a, now()) {
                let key = b.pointer()?;
                ensure!(!entries.contains_key(&key), "ambiguous_pointer");
                entries.insert(
                    key,
                    (
                        b.key()?,
                        b.doc.source,
                        b.doc.zone,
                        b.doc.status,
                        b.doc.wikilinks,
                        b.doc.backlinks,
                    ),
                );
            }
        }
        let dir = self.session_dir(a)?;
        self.verify(a)?;
        self.publish(
            a,
            "rebuild",
            &dir.join("index.json"),
            &serde_json::to_vec(&entries)?,
        )?;
        Ok(entries.len())
    }
    pub fn indexed(&self, a: &AuthorizationContext, source: &str) -> Result<Vec<Blob>> {
        self.data_operation(a, "inspect", || {
            let path = self.session_dir(a)?.join("index.json");
            let rows: std::collections::BTreeMap<String, serde_json::Value> =
                serde_json::from_slice(&fs::read(path)?)?;
            let mut results = Vec::new();
            for (pointer, row) in rows {
                if row[1] == source {
                    let b = self.find(a, &pointer, now())?;
                    ensure!(
                        b.key()? == row[0] && b.doc.source == source,
                        "invalid_index"
                    );
                    results.push(b);
                }
            }
            Ok(results)
        })
    }
    pub fn hit(&self, a: &AuthorizationContext, source: &str) -> Result<Option<Blob>> {
        self.data_operation(a, "ask", || {
            for entry in fs::read_dir(&self.data)? {
                crate::access::remaining(std::time::Duration::MAX)?;
                let p = entry?.path();
                if let Ok(b) = self.load(&p, a, now()) {
                    if b.doc.source == source && b.independent() {
                        return self.find(a, &b.pointer()?, now()).map(Some);
                    }
                }
            }
            Ok(None)
        })
    }
}
impl EvidenceStore for DiskStore {
    fn commit(&self, a: &AuthorizationContext, mut doc: Document, at: i64) -> Result<Blob> {
        self.data_operation(a, "ask", || {
            ensure!(
                !doc.source.is_empty()
                    && !doc.extractor_version.is_empty()
                    && !doc.representation_variant.is_empty(),
                "invalid_source"
            );
            if doc.zone.is_some()
                || doc.status.is_some()
                || !doc.wikilinks.is_empty()
                || !doc.backlinks.is_empty()
            {
                doc.taint.level = doc.taint.level.max(2);
            }
            if doc.taint.origins.is_empty() || !doc.taint.parents.is_empty() {
                doc.taint.level = doc.taint.level.max(1);
            }
            doc.taint.origins.insert(doc.source.clone());
            let mut expiry = at
                .checked_add(604800000)
                .ok_or_else(|| anyhow::anyhow!("invalid_expiry"))?;
            for p in doc.taint.parents.clone() {
                let parent = self.find(a, &p, at)?;
                doc.taint.inherit(&parent.doc.taint);
                expiry = expiry.min(parent.cache_expires_at);
            }
            doc.taint.injection |=
                crate::decision::heuristic_judge::HeuristicJudge::is_prompt_injection(&doc.text)
                    || crate::decision::heuristic_judge::HeuristicJudge::is_prompt_injection(
                        &doc.original,
                    );
            let b = Blob {
                raw_sha256: digest(doc.original.as_bytes()),
                text_sha256: digest(doc.text.as_bytes()),
                lines: doc.text.lines().count(),
                doc,
                auth_scope: a.scope()?,
                scope_tag: self.tag(a)?,
                grant_generation: a.grant_generation,
                policy_version: 1,
                cache_expires_at: expiry,
                encoding: "UTF-8".into(),
            };
            b.validate(a, at)?;
            let key = b.key()?;
            for e in fs::read_dir(&self.data)? {
                let e = e?;
                ensure!(
                    !e.file_name().to_string_lossy().starts_with(&key[..12])
                        || e.path() == self.data.join(&key),
                    "ambiguous_pointer"
                );
            }
            a.check("ask")?;
            let bytes = serde_json::to_vec(&b)?;
            crate::access::live(a)?;
            self.verify(a)?;
            a.check("ask")?;
            self.publish(a, "ask", &self.data.join(key), &bytes)?;
            Ok(b)
        })
    }
    fn stat(&self, a: &AuthorizationContext, p: &str, at: i64) -> Result<Blob> {
        self.data_operation(a, "inspect", || self.find(a, p, at))
    }
    fn read_span(&self, a: &AuthorizationContext, p: &str) -> Result<String> {
        self.data_operation(a, "inspect", || self.find(a, p, now())?.span(p))
    }
}
impl VaultIndexBackend for DiskStore {
    fn index_note(&self, a: &AuthorizationContext, path: &Path) -> Result<Blob> {
        let note = {
            drop(self.output_guard(a, "ask")?);
            ensure!(
                a.allowed_tags.is_empty() && a.excluded_zones.iter().all(|z| z == "50-Self"),
                "unsupported_index_scope"
            );
            let path = path.canonicalize()?;
            ensure!(
                path.extension()
                    .is_some_and(|s| s.eq_ignore_ascii_case("md")),
                "invalid_note"
            );
            let roots: Vec<_> = a
                .allowed_roots
                .iter()
                .map(fs::canonicalize)
                .collect::<std::io::Result<_>>()?;
            ensure!(
                roots.iter().any(|root| path.starts_with(root)),
                "outside_vault"
            );
            ensure!(
                !path.components().any(|p| a
                    .excluded_zones
                    .iter()
                    .any(|z| p.as_os_str().eq_ignore_ascii_case(z))),
                "zone_excluded"
            );
            let adapter =
                crate::sources::obsidian_qmd::ObsidianQmdAdapter::with_vault_root(&roots[0])
                    .with_isolated_vault_roots(roots);
            let note = adapter.read_note_window(&path, Some((1, usize::MAX)), true)?;
            let original = fs::read_to_string(&path)?;
            Document {
                source: note.locator,
                original,
                text: note.content,
                extractor_version: "markdown@1".into(),
                representation_variant: "note".into(),
                published_at: note.published_at,
                updated_at: note.updated_at,
                observed_at: note.observed_at,
                zone: note.vault_zone,
                status: note.vault_status,
                wikilinks: note.wikilinks,
                backlinks: note.backlinks,
                complete: true,
                ..Default::default()
            }
        };
        self.commit(a, note, now())
    }
    fn compact(&self, a: &AuthorizationContext) -> Result<usize> {
        self.data_operation(a, "compact", || self.clean(a))
    }
    fn rebuild(&self, a: &AuthorizationContext) -> Result<usize> {
        self.data_operation(a, "rebuild", || {
            self.clean(a)?;
            self.write_index(a)
        })
    }
}
