use super::{admit, limit, profile, SecretStore, KEY};
use crate::{
    remote::{RemoteHubClient, RemoteMode},
    secrets::sanitize_child_env,
};
use anyhow::{bail, ensure, Context, Result};
use serde_json::Value;
use std::{collections::HashSet, process::Stdio, time::Duration};
use tokio::process::Command;

// Official 0.2.11 `capabilities --format json` in order, flags from remoteCapabilities.
// 114 remote + market.adjustment-factors. market.panel requires --output, and
// the other 21 are worker/data/db/skills/auth. Keep denials visible for upgrades.
const MANIFEST: &str = include_str!("capabilities.txt");
fn flags(id: &str) -> Result<&'static str> {
    MANIFEST
        .lines()
        .filter_map(|l| l.split_once(' '))
        .find_map(|(name, flags)| (name == id && flags != "DENY").then_some(flags))
        .context("hithink command not allowed")
}
pub fn validate(args: &[String]) -> Result<()> {
    let [domain, action, rest @ ..] = args else {
        ensure!(args == ["capabilities"], "invalid hithink command");
        return Ok(());
    };
    if domain == "schema" {
        ensure!(rest.is_empty(), "invalid schema arguments");
        flags(action)?;
        return Ok(());
    }
    let allowed = flags(&format!("{domain}.{action}"))?;
    let mut seen = HashSet::new();
    let mut it = rest.iter();
    while let Some(arg) = it.next() {
        let (key, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(k, v)| (k, Some(v)));
        ensure!(
            key.starts_with("--")
                && allowed.split_ascii_whitespace().any(|s| s == key)
                && seen.insert(key),
            "forbidden or duplicate hithink option"
        );
        let value = inline
            .or_else(|| it.next().map(String::as_str))
            .context("missing option value")?;
        ensure!(
            !value.trim().is_empty()
                && !value.trim_start().starts_with('-')
                && !value.chars().any(char::is_control),
            "invalid hithink option value"
        );
    }
    Ok(())
}
pub fn enabled() -> Result<()> {
    crate::policy::finance()?;
    ensure!(
        !profile::is_source_disabled_in(&profile::resolved_disabled_sources(), "hithink"),
        "hithink disabled"
    );
    Ok(())
}
#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    action: Action,
    #[arg(long,global=true,num_args=0..=1,default_missing_value="")]
    remote: Option<String>,
    #[arg(long, global = true, value_enum, default_value = "auto")]
    remote_mode: RemoteMode,
    #[arg(long, global = true)]
    json: bool,
}
#[derive(Debug, clap::Subcommand)]
enum Action {
    Capabilities,
    Schema {
        id: String,
    },
    Run {
        #[arg(last=true,required=true,num_args=1..)]
        args: Vec<String>,
    },
}
impl Args {
    pub async fn run(self) -> Result<()> {
        let args = match self.action {
            Action::Capabilities => vec!["capabilities".into()],
            Action::Schema { id } => vec!["schema".into(), id],
            Action::Run { args } => args,
        };
        enabled()?;
        validate(&args)?;
        let secrets = SecretStore::new();
        let hub =
            RemoteHubClient::configured(secrets.clone(), self.remote_mode, self.remote.as_deref())?;
        let value = if hub.is_configured()
            && (hub.prefers("hithink") || !secrets.has_fast(&[KEY]) || !installed())
        {
            match hub.hithink(&args).await {
                Err(e) if hub.may_fallback(&e) => local(&secrets, &args).await?,
                result => result?,
            }
        } else {
            local(&secrets, &args).await?
        };
        let text=if self.json {value.to_string()} else {serde_json::to_string_pretty(&value)?};
        crate::delivery::emit(&format!("{text}\n"))
    }
}
fn installed() -> bool {
    profile::load_profile().hithink_cli_path.map_or_else(
        || profile::resolve_binary("hithink-finance").is_some(),
        |p| profile::expand_tilde(&p).is_file(),
    )
}
pub async fn local(secrets: &SecretStore, args: &[String]) -> Result<Value> {
    enabled()?;
    validate(args)?;
    let path = profile::resolved_cache_dir().join("provider_runtime.json");
    let needs_key = !matches!(args[0].as_str(), "schema" | "capabilities")
        && args.get(1).map(String::as_str) != Some("adjustment-factors");
    let bin = profile::load_profile()
        .hithink_cli_path
        .map(|p| profile::expand_tilde(&p))
        .unwrap_or_else(|| profile::resolve_binary_or_name("hithink-finance").into());
    #[cfg(windows)]
    let mut cmd = if bin
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"))
    {
        // npm's Windows shim is a shell script. Invoke its installed JS entry directly.
        let entry = bin
            .with_file_name("node_modules")
            .join("@hithink-tech/hithink-finance-cli/dist/cli/main.js");
        ensure!(entry.is_file(), "shell launchers are forbidden");
        let mut node =
            Command::new(profile::resolve_binary("node.exe").context("node unavailable")?);
        node.arg(entry);
        node
    } else {
        Command::new(bin)
    };
    #[cfg(not(windows))]
    let mut cmd = Command::new(bin);
    sanitize_child_env(&mut cmd);
    cmd.env_clear();
    for name in [
        "PATH",
        "SystemRoot",
        "WINDIR",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "LANG",
    ] {
        if let Some(v) = std::env::var_os(name) {
            cmd.env(name, v);
        }
    }
    cmd.env("HITHINK_FINANCE_NO_WORKER", "1")
        .env("HITHINK_FINANCE_NO_UPDATE_CHECK", "1")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // The CLI can import an environment key into its persistent credential store.
    // Only WRR can attach this pipe. Neither argv nor child environment carries the key.
    let key = if needs_key {
        admit(&path)?;
        cmd.arg("--api-key-stdin").stdin(Stdio::piped());
        Some(
            secrets
                .get_env_or_sops(&[KEY])
                .await
                .context("hithink unconfigured")?,
        )
    } else {
        None
    };
    cmd.args(["--format", "json", "--no-input"]);
    let mut child = cmd.spawn().context("cannot launch hithink-finance")?;
    let collect = async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        if let Some(key) = &key {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(key.as_bytes())
                .await?;
        }
        let (status, _, _) = tokio::try_join!(
            child.wait(),
            stdout.read_to_end(&mut out),
            stderr.read_to_end(&mut err)
        )?;
        Ok::<_, std::io::Error>((status, out, err))
    };
    let (status, stdout, stderr) =
        match tokio::time::timeout(Duration::from_secs(30), collect).await {
            Ok(result) => result?,
            Err(_) => {
                let _ = child.kill().await;
                bail!("hithink timeout")
            }
        };
    let raw = secrets.redact(&String::from_utf8_lossy(&stdout)).await;
    ensure!(
        !key.is_some_and(|s| raw.contains(&s)),
        "unexpected credential in output"
    );
    let value: Value = serde_json::from_str(&raw).unwrap_or_default();
    let error = if value["error"].is_object() {
        &value["error"]
    } else {
        &value
    };
    let code = error["code"]
        .as_i64()
        .or_else(|| {
            error["code"]
                .as_str()?
                .trim_start_matches("FUYAO_")
                .parse()
                .ok()
        })
        .unwrap_or_default();
    if !status.success()
        || value["ok"] == false
        || code != 0
        || value["error"].is_object()
        || raw.contains("daily_limited")
        || raw.contains("rate_limited")
    {
        let msg = format!("{error} {}", String::from_utf8_lossy(&stderr));
        limit(
            &path,
            if msg.contains("HTTP_429") { 429 } else { 0 },
            if msg.contains("4001") { 4001 } else { code },
            &msg,
        )?;
        bail!("hithink command failed")
    }
    ensure!(
        value.is_object() || value.is_array(),
        "invalid hithink JSON"
    );
    Ok(value)
}
