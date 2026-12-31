//! Optional installed-host integration. The registry lives beside the trusted
//! binary, outside caller-selected HOME, profiles and working directories.
use crate::policy::{Limits, Policy};
use anyhow::{anyhow, ensure, Result};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    sync::OnceLock,
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    broker: SocketAddr,
    verification_key: Vec<u8>,
    seats: BTreeMap<String, Binding>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    home: PathBuf,
    profile: PathBuf,
    policy: PathBuf,
    ceiling: Limits,
    parent: Limits,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    receiver: Option<String>,
    signature: Vec<u8>,
}
struct Bound {
    receiver: String,
    binding: Binding,
    revision: String,
}
static BOUND: OnceLock<Bound> = OnceLock::new();
fn read(path: &Path) -> Result<Vec<u8>> {
    ensure!(
        path.is_absolute()
            && !path.is_symlink()
            && path.is_file()
            && path.metadata()?.len() <= 262144,
        "invalid_host_file"
    );
    Ok(fs::read(path)?)
}
fn resolve(path: &Path) -> Result<Option<Bound>> {
    if !path.is_symlink() && !path.try_exists()? {
        return Ok(None);
    }
    let mut registry: Registry = serde_json::from_slice(&read(path)?)?;
    ensure!(registry.broker.ip().is_loopback(), "invalid_broker");
    let wait = Duration::from_millis(600);
    let mut conn = TcpStream::connect_timeout(&registry.broker, wait)?;
    conn.set_read_timeout(Some(wait))?;
    conn.set_write_timeout(Some(wait))?;
    let request = (
        "wrr-seat-v1",
        std::process::id(),
        uuid::Uuid::new_v4().to_string(),
    );
    writeln!(conn, "{}", serde_json::to_string(&request)?)?;
    let mut bytes = Vec::new();
    conn.take(4097).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 4096, "invalid_reply");
    let reply: Reply = serde_json::from_slice(&bytes)?;
    crate::access::verify(
        &registry.verification_key,
        &serde_json::to_vec(&(request, &reply.receiver))?,
        &reply.signature,
    )?;
    let Some(receiver) = reply.receiver else {
        return Ok(None);
    };
    ensure!(
        receiver.starts_with("seat-")
            && receiver.len() > 5
            && receiver
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "invalid_receiver"
    );
    let binding = registry
        .seats
        .remove(&receiver)
        .ok_or_else(|| anyhow!("unknown_receiver"))?;
    ensure!(
        binding.home.is_absolute() && binding.home.is_dir() && !binding.home.is_symlink(),
        "invalid_home"
    );
    let revision = crate::vfs::digest(&read(&binding.policy)?);
    read(&binding.profile)?;
    Ok(Some(Bound {
        receiver,
        binding,
        revision,
    }))
}
/// Called once before the CLI creates any worker threads.
pub fn initialize() -> Result<bool> {
    let path = std::env::current_exe()?.with_file_name("wrr-seats.json");
    let Some(bound) = resolve(&path).map_err(|_| anyhow!("seat_denied"))? else {
        return Ok(false);
    };
    let home = &bound.binding.home;
    ensure!(
        std::env::var_os("WRR_AUTHORIZATION_FILE").is_none(),
        "seat_denied"
    );
    // No path or capability supplied by the invoking environment participates
    // in a managed invocation. In particular never inherit a local ticket.
    for (key, _) in std::env::vars_os() {
        if !matches!(
            key.to_str(),
            Some(
                "SystemRoot"
                    | "SYSTEMROOT"
                    | "WINDIR"
                    | "WRR_CAPABILITY_TICKET"
                    | "WRR_MANAGED_BRIDGE"
            )
        ) {
            std::env::remove_var(key)
        }
    }
    for k in ["HOME", "USERPROFILE"] {
        std::env::set_var(k, home)
    }
    std::env::set_var("WRR_PROFILE_PATH", &bound.binding.profile);
    std::env::set_var("WRR_ENABLE_HINDSIGHT", "1");
    BOUND.set(bound).map_err(|_| anyhow!("seat_denied"))?;
    Ok(true)
}
pub fn caller() -> &'static str {
    BOUND.get().map_or("cli", |b| &b.receiver)
}
pub(crate) fn policy() -> Result<Option<Policy>> {
    let Some(b) = BOUND.get() else {
        return Ok(None);
    };
    let raw = read(&b.binding.policy).map_err(|_| anyhow!("seat_denied"))?;
    ensure!(crate::vfs::digest(&raw) == b.revision, "seat_denied");
    let p: Policy = serde_json::from_slice(&raw).map_err(|_| anyhow!("seat_denied"))?;
    ensure!(
        p.receiver == b.receiver
            && !p.finance
            && p.memory
                .as_ref()
                .is_none_or(|m| m.role.read_only() && m.read_store.is_some()),
        "seat_denied"
    );
    Ok(Some(p))
}
pub(crate) fn parent() -> Option<&'static Limits> {
    BOUND.get().map(|b| &b.binding.parent)
}
pub(crate) fn ceiling() -> Option<&'static Limits> {
    BOUND.get().map(|b| &b.binding.ceiling)
}
