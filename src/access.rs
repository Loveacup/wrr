//! Local authority, scoped request lifetime and explicit operator actions.
use crate::{session::atomic_write_bytes_mode_0600 as save, vfs::*};
use anyhow::{anyhow, ensure, Result};
use ring::{
    rand::SystemRandom,
    signature::{self, Ed25519KeyPair, KeyPair},
};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(clap::Subcommand, Debug)]
pub enum Operator {
    /// Issue a read-only capability to the active profile. No paid or delegated network calls.
    Issue {
        #[arg(long, value_delimiter = ',')]
        actions: Vec<String>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 60000)]
        ttl_ms: i64,
        #[arg(long)]
        bridge: Option<SocketAddr>,
        #[arg(long, default_value = "cli")]
        caller: String,
    },
    /// Revoke one subject and persist the next generation before acknowledgment.
    Revoke {
        #[arg(long, default_value = "cli")]
        caller: String,
    },
    /// Remove data for blocked generations. Never deletes an original note.
    Erase {
        #[arg(long, default_value = "cli")]
        caller: String,
    },
    /// Serve local challenges on loopback only.
    Bridge {
        #[arg(long)]
        bind: SocketAddr,
    },
    /// Export a public verification key for a separate reader.
    PublicKey {
        #[arg(long)]
        out: PathBuf,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ticket {
    grant: AuthorizationContext,
    bridge: Option<SocketAddr>,
    signature: Vec<u8>,
}
pub(crate) fn authority() -> Result<PathBuf> {
    Ok(crate::profile::user_home_dir()
        .ok_or_else(|| anyhow!("home_missing"))?
        .join(".local/state/wrr/authority"))
}
fn signer(create: bool) -> Result<Ed25519KeyPair> {
    let root = authority()?;
    let path = root.join("issuer.pk8");
    if create && !path.try_exists()? {
        private_dir(&root)?;
        let _guard = crate::session::acquire_file_lock(&root.join("issue.lock"))?;
        if !path.try_exists()? {
            let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .map_err(|_| anyhow!("key_generation"))?;
            save(&path, key.as_ref())?;
        }
    }
    ensure!(!path.is_symlink(), "issuer_unavailable");
    Ed25519KeyPair::from_pkcs8(&fs::read(path).map_err(|_| anyhow!("issuer_unavailable"))?)
        .map_err(|_| anyhow!("issuer_unavailable"))
}
pub(crate) fn verify(key: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    signature::UnparsedPublicKey::new(&signature::ED25519, key)
        .verify(msg, sig)
        .map_err(|_| anyhow!("invalid_signature"))
}
fn ticket_message(a: &AuthorizationContext, bridge: Option<SocketAddr>) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&("wrr-grant-v1", a, bridge))?)
}
fn grant_file() -> Option<PathBuf> {
    std::env::var_os("WRR_AUTHORIZATION_FILE").map(PathBuf::from)
}
fn read_ticket(bytes: &[u8]) -> Result<Ticket> {
    ensure!(bytes.len() <= 32768, "grant_too_large");
    let ticket: Ticket = serde_json::from_slice(bytes).map_err(|_| anyhow!("invalid_grant"))?;
    let key = signer(false)?;
    verify(
        key.public_key().as_ref(),
        &ticket_message(&ticket.grant, ticket.bridge)?,
        &ticket.signature,
    )?;
    Ok(ticket)
}
fn challenge(addr: SocketAddr) -> Result<()> {
    challenge_key(addr, signer(false)?.public_key().as_ref())
}
fn challenge_key(addr: SocketAddr, key: &[u8]) -> Result<()> {
    ensure!(addr.ip().is_loopback(), "bridge_must_be_local");
    let limit = Duration::from_millis(30);
    let mut socket = TcpStream::connect_timeout(&addr, limit)?;
    socket.set_read_timeout(Some(limit))?;
    socket.set_write_timeout(Some(limit))?;
    let nonce = uuid::Uuid::new_v4();
    socket.write_all(nonce.as_bytes())?;
    let mut sig = [0; 64];
    socket.read_exact(&mut sig)?;
    verify(
        key,
        &[b"wrr-bridge-v1".as_slice(), nonce.as_bytes()].concat(),
        &sig,
    )
}
pub(crate) fn live(a: &AuthorizationContext) -> Result<()> {
    if a.parent_delegation.starts_with("delegator/") || a.bank_role != "none" {
        let p = crate::policy::load()?.ok_or_else(|| anyhow!("missing_policy"))?;
        ensure!(
            a.bank_role == "none" || a.bank_role == p.scope()?,
            "policy_changed"
        );
        if let Some(addr) = p.bridge {
            challenge_key(addr, &p.ticket_key)
                .map_err(|_| anyhow!("managed_bridge_unavailable"))?;
        }
    }
    if let Some(raw) = a.parent_delegation.strip_prefix("bridge/") {
        challenge(raw.parse()?).map_err(|_| anyhow!("managed_bridge_unavailable"))?;
    }
    Ok(())
}
pub(crate) fn delegation(header: Option<&str>) -> Result<Option<AuthorizationContext>> {
    let policy = crate::policy::load()?;
    if let Some(raw) = std::env::var_os("WRR_CAPABILITY_TICKET") {
        ensure!(
            header.is_none() && grant_file().is_none(),
            "ambiguous_grant"
        );
        let p = policy.ok_or_else(|| anyhow!("missing_policy"))?;
        let raw = raw.to_str().ok_or_else(|| anyhow!("invalid_grant"))?;
        ensure!(raw.len() <= 32768, "grant_too_large");
        let t: Ticket = serde_json::from_str(raw).map_err(|_| anyhow!("invalid_grant"))?;
        verify(
            &p.ticket_key,
            &ticket_message(&t.grant, t.bridge)?,
            &t.signature,
        )?;
        ensure!(
            t.bridge == p.bridge
                && t.grant.parent_delegation.starts_with("delegator/")
                && t.grant.expires_at.saturating_sub(t.grant.issued_at) <= 3600000,
            "invalid_grant"
        );
        if let Some(addr) = std::env::var_os("WRR_MANAGED_BRIDGE") {
            ensure!(
                t.bridge
                    .is_some_and(|b| addr == std::ffi::OsStr::new(&b.to_string())),
                "managed_bridge_unavailable"
            );
        }
        live(&t.grant)?;
        return Ok(Some(t.grant));
    }
    ensure!(
        !policy.is_some_and(|p| p.require_ticket || p.bridge.is_some()),
        "managed_bridge_unavailable"
    );
    let path = grant_file();
    let managed = std::env::var_os("WRR_MANAGED_BRIDGE");
    ensure!(path.is_none() || header.is_none(), "ambiguous_grant");
    let t = if let Some(s) = header {
        let raw = hex_decode(s)?;
        read_ticket(&raw)?
    } else if let Some(p) = path {
        read_ticket(&fs::read(p)?)?
    } else {
        ensure!(managed.is_none(), "managed_bridge_unavailable");
        return Ok(None);
    };
    if let Some(raw) = managed {
        ensure!(
            t.bridge
                .is_some_and(|b| raw == std::ffi::OsStr::new(&b.to_string())),
            "managed_bridge_unavailable"
        );
    }
    live(&t.grant)?;
    Ok(Some(t.grant))
}
fn hex_decode(s: &str) -> Result<Vec<u8>> {
    ensure!(
        s.len() <= 65536 && s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid_grant"
    );
    (0..s.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&s[i..i + 2], 16)?))
        .collect()
}
/// The server signs and verifies its own read-only ticket. A client must never
/// widen a failed ticket into a local fallback, or send it to an alternate hub.
pub fn attach(req: reqwest::RequestBuilder, hub: &str) -> Result<reqwest::RequestBuilder> {
    drop(output()?);
    let Some(path) = std::env::var_os("WRR_REMOTE_DELEGATION_FILE") else {
        return Ok(req);
    };
    ensure!(
        !restricted() && std::env::var("WRR_DELEGATION_AUDIENCE").as_deref() == Ok(hub),
        "wrong_audience"
    );
    let data = fs::read(path)?;
    ensure!(!data.is_empty() && data.len() <= 32768, "invalid_grant");
    let mut value = reqwest::header::HeaderValue::from_str(
        &data.iter().map(|v| format!("{v:02x}")).collect::<String>(),
    )?;
    value.set_sensitive(true);
    Ok(req.header("X-WRR-Delegation", value))
}
pub(crate) fn consume(id: &str) -> Result<()> {
    let dir = authority()?.join("consumed");
    private_dir(&dir)?;
    export(&dir.join(digest(id.as_bytes())), b"used").map_err(|_| anyhow!("already_consumed"))
}
fn export(path: &Path, data: &[u8]) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    #[cfg(windows)]
    crate::windows_acl::owner_only(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}
pub fn operate(op: Operator) -> Result<()> {
    ensure!(delegation(None)?.is_none(), "operator_requires_local_host");
    match op {
        Operator::Bridge { bind } => {
            ensure!(bind.ip().is_loopback(), "bridge_must_be_local");
            let key = signer(true)?;
            let server = TcpListener::bind(bind)?;
            println!("{}", server.local_addr()?);
            std::io::stdout().flush()?;
            for mut stream in server.incoming().flatten() {
                let timeout = Some(Duration::from_millis(40));
                stream.set_read_timeout(timeout)?;
                stream.set_write_timeout(timeout)?;
                let mut nonce = [0; 16];
                if stream.read_exact(&mut nonce).is_ok() {
                    let msg = [b"wrr-bridge-v1".as_slice(), &nonce].concat();
                    let _ = stream.write_all(key.sign(&msg).as_ref());
                }
            }
        }
        Operator::PublicKey { out } => export(&out, signer(true)?.public_key().as_ref())?,
        Operator::Issue {
            actions,
            out,
            ttl_ms,
            bridge,
            caller,
        } => {
            ensure!(
                !actions.is_empty()
                    && actions
                        .iter()
                        .all(|v| matches!(v.as_str(), "ask" | "inspect" | "open" | "query"))
                    && (1..=3600000).contains(&ttl_ms),
                "invalid_delegation"
            );
            let mut a = AuthorizationContext::local(&caller, &actions[0])?;
            a.allowed_actions = actions.into_iter().collect();
            a.expires_at = a.expires_at.min(a.issued_at + ttl_ms);
            a.max_cost_micro_usd = 0;
            a.egress_policy.clear();
            a.parent_delegation = bridge
                .map(|b| format!("bridge/{b}"))
                .unwrap_or_else(|| format!("host/{}", a.task_id));
            live(&a)?;
            let store = DiskStore::local(&a)?;
            drop(store.output_guard(&a, a.allowed_actions.first().unwrap())?);
            let signature = signer(true)?
                .sign(&ticket_message(&a, bridge)?)
                .as_ref()
                .to_vec();
            export(
                &out,
                &serde_json::to_vec(&Ticket {
                    grant: a,
                    bridge,
                    signature,
                })?,
            )?;
        }
        Operator::Revoke { caller } => {
            let start = std::time::Instant::now();
            let mut a = AuthorizationContext::local(&caller, "inspect")?;
            a.allowed_actions.insert("revoke".into());
            let s = DiskStore::local(&a)?;
            let r = s.revoke_inner(&a, start, || {})?;
            println!("{}", serde_json::to_string(&r)?);
        }
        Operator::Erase { caller } => {
            let mut a = AuthorizationContext::local(&caller, "inspect")?;
            a.allowed_actions.insert("erase".into());
            let s = DiskStore::local(&a)?;
            let r = s.erase(&a)?;
            println!("{}", serde_json::to_string(&r)?);
        }
    }
    Ok(())
}
#[derive(Clone)]
pub struct Request {
    pub auth: AuthorizationContext,
    pub store: DiskStore,
    pub(crate) budget: crate::budget::Root,
    action: String,
    started: std::time::Instant,
    legacy_policy: bool,
}
impl Request {
    pub(crate) fn delegated(&self) -> bool {
        self.auth.parent_delegation != "local"
    }

    // Legacy transports cannot carry a narrower scope to a hub or judge.
    // Keep those sinks restricted even for authorized local routes.
    pub(crate) fn scoped_legacy(&self) -> bool {
        self.legacy_policy || self.delegated()
    }

    pub(crate) fn permits_public(&self) -> bool {
        !self.delegated()
            && self.auth.allowed_tags.is_empty()
            && self.auth.egress_policy.contains("public")
    }

    pub(crate) fn permits_route(&self, id: &str) -> bool {
        if !self.scoped_legacy() {
            return true;
        }
        if !self.auth.allowed_tags.is_empty() {
            return false;
        }
        match id {
            "obsidian_qmd" => {
                !self.auth.allowed_roots.is_empty()
                    && self.auth.excluded_zones.iter().all(|z| z == "50-Self")
            }
            "hindsight" => !self.delegated() && self.auth.bank_role != "none",
            "sag" => false, // No scoped graph memory grant.
            _ => self.permits_public(),
        }
    }
}
tokio::task_local! { static REQUEST:RefCell<Option<Request>>; }
pub async fn scoped<F: std::future::Future>(f: F) -> F::Output {
    REQUEST.scope(RefCell::new(None), f).await
}
pub fn install(auth: AuthorizationContext, action: &str) -> Result<()> {
    let started = std::time::Instant::now();
    auth.check(action)?;
    let store = DiskStore::local(&auth)?;
    let legacy_policy = crate::seat::ceiling().is_some() || (matches!(action, "query" | "open") && crate::policy::load()?.is_some());
    if auth.parent_delegation.starts_with("delegator/") {
        drop(store.output_guard(&auth, action)?);
        consume(&auth.task_id)?;
    }
    // Recovered work uses the same subject/task ledger. No automatic paid authority.
    let budget = if action == "ask" {
        let dir = crate::profile::resolved_state_dir().join("task-budgets");
        std::fs::create_dir_all(&dir)?;
        let key = crate::channels::sha256_hex(&serde_json::to_vec(&(&auth.subject_id, &auth.task_id))?);
        crate::budget::Root::open(&dir.join(key), auth.max_cost_micro_usd)?
    } else {
        crate::budget::Root::new(auth.max_cost_micro_usd)
    }.automatic();
    REQUEST.with(|slot| {
        *slot.borrow_mut() = Some(Request {
            budget,
            auth,
            store,
            action: action.into(),
            started,
            legacy_policy,
        })
    });
    Ok(())
}
pub fn current() -> Option<Request> {
    REQUEST.try_with(|s| s.borrow().clone()).ok().flatten()
}
pub(crate) fn remaining(cap: Duration) -> Result<Duration> {
    if let Some(r) = current().filter(|r| matches!(r.action.as_str(), "ask" | "inspect")) {
        let left = Duration::from_millis(2750).saturating_sub(r.started.elapsed());
        ensure!(!left.is_zero(), "degraded_offline: request deadline");
        return Ok(cap.min(left));
    }
    Ok(cap)
}
pub fn data() -> Result<Option<fs::File>> {
    current()
        .map(|r| r.store.data_guard(&r.auth, &r.action))
        .transpose()
}
pub fn output() -> Result<Option<fs::File>> {
    current()
        .map(|r| r.store.output_guard(&r.auth, &r.action))
        .transpose()
}
pub fn restricted() -> bool {
    current().is_some_and(|r| r.scoped_legacy())
}
pub fn remote(action: &str) -> Result<()> {
    if let Some(r) = current() {
        ensure!(
            r.auth.egress_policy.contains("hub") && !restricted(),
            "remote_denied"
        );
        drop(output()?);
    } else {
        let a = AuthorizationContext::local(crate::seat::caller(), action)?;
        ensure!(a.egress_policy.contains("hub"), "remote_denied");
    }
    Ok(())
}
pub fn session_dir(default: PathBuf) -> Result<PathBuf> {
    if let Some(r) = current() {
        r.store.session_dir(&r.auth)
    } else {
        Ok(default)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Published {
    pub blob: Blob,
    signature: Vec<u8>,
}
impl Published {
    fn message(blob: &Blob) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&("wrr-public-v1", blob))?)
    }
    pub fn issue(blob: Blob) -> Result<Self> {
        ensure!(blob.replica_eligible(), "vfs_blob_remote_only");
        let signature = signer(true)?.sign(&Self::message(&blob)?).as_ref().to_vec();
        Ok(Self { blob, signature })
    }
    pub fn verify(&self, pin: &[u8]) -> Result<()> {
        verify(pin, &Self::message(&self.blob)?, &self.signature)?;
        ensure!(self.blob.replica_eligible(), "vfs_blob_remote_only");
        Ok(())
    }
}
