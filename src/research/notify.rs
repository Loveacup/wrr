use super::*;
use ring::hmac;
use std::io::Write;
use std::time::Duration;
use tokio::time::timeout;
use url::{Host, Url};
use wrr::sources::l0;

const TIMEOUT: Duration = Duration::from_secs(5);
const TOKEN: &str = "RESEARCH_WEBHOOK_TOKEN";

pub(super) struct Settings {
    pub url: Option<String>,
    pub token: Option<String>,
    pub events: Option<PathBuf>,
    pub profile: ProfileConfig,
}

impl Settings {
    pub(super) fn load(run: &Run) -> Self {
        let profile = match &run.profile {
            Some(path) if run.had_profile || path.exists() => {
                wrr::profile::validate_profile_file(path).ok()
            }
            _ => Some(ProfileConfig::default()),
        };
        let Some(profile) = profile.filter(|_| run.profile == wrr::profile::profile_path()) else {
            return Self {
                url: None,
                token: None,
                events: None,
                profile: ProfileConfig::default(),
            };
        };
        let url = std::env::var("WRR_RESEARCH_WEBHOOK_URL")
            .ok()
            .or_else(|| profile.research_webhook_url.clone());
        Self {
            token: url
                .as_ref()
                .and_then(|_| std::env::var("WRR_RESEARCH_WEBHOOK_TOKEN").ok()),
            url,
            events: std::env::var_os("WRR_RESEARCH_EVENTS_FILE")
                .map(PathBuf::from)
                .or_else(|| profile.research_events_path.as_ref().map(PathBuf::from)),
            profile,
        }
    }
}

async fn destination(raw: &str, local_only: bool) -> Result<(reqwest::Client, Url)> {
    let url = Url::parse(raw)?;
    let mut client = reqwest::Client::builder()
        .timeout(TIMEOUT)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never());
    let port = url.port_or_known_default().context("port")?;
    if url.scheme() == "http" && l0::is_loopback_literal(raw) {
        if let Some(name) = url.domain() {
            client = client.resolve(name, ([127, 0, 0, 1], port).into());
        }
    } else {
        ensure!(!local_only && url.scheme() == "https", "blocked");
        l0::validate_public_url(raw, true).await?;
        match url.host().context("host")? {
            Host::Domain(host) => {
                let addrs: Vec<_> = tokio::net::lookup_host((host, port)).await?.collect();
                ensure!(
                    !addrs.is_empty() && addrs.iter().all(|a| l0::is_public_ip(a.ip())),
                    "blocked"
                );
                client = client.resolve_to_addrs(host, &addrs);
            }
            Host::Ipv4(ip) => ensure!(l0::is_public_ip(ip.into()), "blocked"),
            Host::Ipv6(ip) => ensure!(l0::is_public_ip(ip.into()), "blocked"),
        }
    }
    Ok((client.build()?, url))
}

fn receipt(attempts: u8, status: Option<u16>, class: &str) -> Value {
    json!({"event":"notify","channel":"webhook","ok":class=="ok","status_code":status,"attempts":attempts,"error_class":class,"at":Local::now()})
}

async fn post(settings: &Settings, raw: &str, key: &str, body: &[u8]) -> Value {
    let Ok(Ok((client, url))) = timeout(
        TIMEOUT,
        destination(raw, settings.profile.disable_remote_fallback),
    )
    .await
    else {
        return receipt(0, None, "blocked");
    };
    let managed;
    let token = if let Some(token) = &settings.token {
        Some(token.as_str())
    } else if settings.profile.op_secret_refs.contains_key(TOKEN) {
        let store = SecretStore::with_profile(settings.profile.clone());
        let Ok(Ok(value)) = timeout(TIMEOUT, store.get_managed_ref(TOKEN)).await else {
            return receipt(0, None, "credential");
        };
        managed = value;
        Some(managed.as_str())
    } else {
        None
    };
    let mut request = client
        .post(url)
        .header("Content-Type", "application/json")
        .header("Idempotency-Key", key)
        .body(body.to_vec());
    if let Some(token) = token {
        if token.trim().is_empty() {
            return receipt(0, None, "credential");
        }
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, token.as_bytes()), body);
        let signature: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        request = request
            .bearer_auth(token)
            .header("X-WRR-Signature-256", format!("sha256={signature}"));
    }
    for attempt in 1..=2 {
        let Some(call) = request.try_clone() else {
            return receipt(0, None, "configuration");
        };
        let (code, class) = match call.send().await {
            Ok(response) => {
                let status = response.status();
                let code = Some(status.as_u16());
                if !status.is_server_error() {
                    return receipt(
                        attempt,
                        code,
                        if status.is_success() {
                            "ok"
                        } else if status.is_client_error() {
                            "http_4xx"
                        } else {
                            "redirect"
                        },
                    );
                }
                (code, "http_5xx")
            }
            Err(e) if e.is_builder() => return receipt(0, None, "configuration"),
            Err(e) if e.is_timeout() => (None, "timeout"),
            Err(_) => (None, "network"),
        };
        if attempt == 2 {
            return receipt(attempt, code, class);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    unreachable!()
}

fn append(path: &Path, dir: &Path, bytes: &[u8]) -> Result<()> {
    let path = std::path::absolute(path)?;
    let parent = path.parent().context("events directory")?;
    fs::create_dir_all(parent)?;
    ensure!(
        !parent.canonicalize()?.starts_with(dir) && !path.is_symlink(),
        "reserved path"
    );
    let mut lock = path.as_os_str().to_owned();
    lock.push(".lock");
    let _guard = wrr::session::acquire_file_lock_timeout(Path::new(&lock))?;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.write_all(b"\n")?;
    Ok(())
}

pub(super) async fn emit(dir: &Path, run: &mut Run, budget: u32, settings: &Settings) {
    let canceled = dir.join("cancelled").exists();
    let (status, outcome) = if canceled {
        ("canceled", "canceled")
    } else if run.stopped.is_some() {
        ("failed", "stopped")
    } else if run.handoff.is_some() {
        ("waiting_for_host", "waiting_for_host")
    } else if let Some(delivery) = &run.delivery {
        match delivery_outcome(delivery) {
            "delivered" => ("completed", "delivered"),
            "unresolved" if run.windows.is_empty() => ("unresolved", "unresolved"),
            _ => ("partial", "partial"),
        }
    } else {
        return;
    };
    let key = format!("wrr-research-{}-{status}", run.id);
    if run.notified_event.as_ref() == Some(&key) {
        return;
    }
    let count = |field: &str| {
        run.delivery
            .as_ref()
            .and_then(|d| d.get(field))
            .and_then(Value::as_array)
            .map_or(0, Vec::len)
    };
    let reason = match run.stop_reason.as_deref() {
        Some(
            s @ ("budget_exhausted"
            | "wall_timeout"
            | "no_progress_malformed_plan"
            | "no_progress_repeated_rejection"
            | "no_progress_duplicate_action"
            | "no_progress_zero_evidence_gain"),
        ) if !canceled => s,
        _ => outcome,
    };
    let payload = json!({"schema_version":1,"event":if status=="waiting_for_host"{"research.handoff"}else{"research.finished"},"run_id":run.id,"status":status,"outcome":outcome,"stop_reason":reason,"findings_count":count("findings"),"open_gaps_count":count("gaps"),"judgments_count":run.completed_judgment_indices().len(),"budget_spent":run.spent,"budget_limit":budget,"artifact_ref":format!("research/{}/state.json",run.id),"finished_at":Local::now()});
    let bytes = payload.to_string().into_bytes();
    let _ = atomic_write_bytes(&dir.join("terminal.json"), &bytes);
    run.notified_event = Some(key.clone());
    let _ = run.save(dir);
    if let Some(path) = &settings.events {
        let _ = append(path, dir, &bytes);
    }
    if let Some(url) = &settings.url {
        let result = Box::pin(post(settings, url, &key, &bytes)).await;
        run.receipts.push(result);
        let _ = run.save(dir);
    }
}
