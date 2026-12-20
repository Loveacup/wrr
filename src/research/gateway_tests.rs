use super::*;
use std::ffi::OsString;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wrr::profile::ProfileConfig;
use wrr::secrets::SecretStore;

#[path = "wave1b.rs"]
mod wave1b;
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const SYNTHETIC_KEY: &str = "synthetic-managed-magpie-key";
const MANAGED_VAULT: &str = "WRRVault";
const MANAGED_ITEM: &str = "itemWRRMagpie";
const MANAGED_FIELD: &str = "password";
const MANAGED_REF: &str = "op://WRRVault/itemWRRMagpie/password";

#[derive(Clone, Debug)]
pub(super) struct Captured {
    path: String,
    headers: String,
    body: Value,
}

type Response = (u16, Vec<(String, String)>, String);

async fn read_request(socket: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut bytes = Vec::new();
    let mut buf = [0u8; 4096];
    let end = loop {
        let n = socket.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
    };
    let head = String::from_utf8_lossy(&bytes[..end]).to_string();
    let mut lines = head.lines();
    let first = lines.next()?;
    let path = first.split_whitespace().nth(1)?.to_string();
    let headers = head.to_ascii_lowercase();
    let len: usize = headers
        .lines()
        .find_map(|l| l.strip_prefix("content-length: "))
        .unwrap_or("0")
        .trim()
        .parse()
        .ok()?;
    while bytes.len() < end + 4 + len {
        let n = socket.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        bytes.extend_from_slice(&buf[..n]);
    }
    Some((path, headers, bytes[end + 4..end + 4 + len].to_vec()))
}

async fn spawn<F>(responder: F) -> (String, Arc<Mutex<Vec<Captured>>>)
where
    F: Fn(&Captured) -> Response + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let captured = Arc::new(Mutex::new(Vec::new()));
    let log = captured.clone();
    let responder = Arc::new(responder);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let log = log.clone();
            let responder = responder.clone();
            tokio::spawn(async move {
                let Some((path, headers, bytes)) = read_request(&mut socket).await else {
                    return;
                };
                let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                let request = Captured { path, headers, body };
                log.lock().unwrap().push(request.clone());
                let (status, extra, body) = responder(&request);
                let reason = match status {
                    200 => "OK",
                    302 => "Found",
                    401 => "Unauthorized",
                    _ => "Status",
                };
                let mut head = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in extra {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(body.as_bytes()).await;
            });
        }
    });
    (url, captured)
}

async fn count_connections() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 256];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await;
        }
    });
    (url, hits)
}

fn planner_response(model: &str) -> String {
    json!({
        "model": model,
        "choices": [{
            "finish_reason": "stop",
            "message": {"content": json!({"action":"finish","findings":[],"gaps":["no evidence"]}).to_string()}
        }]
    })
    .to_string()
}

fn decision_response() -> String {
    json!({
        "model": "served-decision-model",
        "answers": {
            "relevant": {"noul": 0.9},
            "supports": {"noul": 0.8},
            "contradicts": {"noul": 0.1},
            "insufficient": {"noul": 0.2}
        }
    })
    .to_string()
}

fn start_gateway() -> impl Future<Output = (String, Arc<Mutex<Vec<Captured>>>)> {
    spawn(|request| match request.path.as_str() {
        "/v1/chat/completions" => {
            let model = request.body["model"].as_str().unwrap_or("h200/qwen");
            (200, vec![], planner_response(model))
        }
        "/v1/systemone" => (200, vec![], decision_response()),
        _ => (404, vec![], "{}".into()),
    })
}

fn fixture(dir: &Path, planner: Option<&str>, budget: u32) -> Result<(PathBuf, Run, Grant)> {
    fixture_with_policy(dir, planner, budget, None)
}

fn fixture_with_policy(
    dir: &Path,
    planner: Option<&str>,
    budget: u32,
    decision_policy: Option<&str>,
) -> Result<(PathBuf, Run, Grant)> {
    let source = dir.join("manual");
    fs::write(&source, "public line one\nprivate line two\n")?;
    let path = dir.join("grant");
    let mut policy = json!({
        "owner": "test",
        "expires": "2099-01-01T00:00:00Z",
        "budget": budget,
        "allow_models": true,
        "sources": {
            "doc": {
                "collection": "published",
                "path": source,
                "description": "public manual",
                "available_at": "2020-01-01T00:00:00Z",
                "disclose": true
            }
        }
    });
    if let Some(planner) = planner {
        policy["planner"] = json!(planner);
    }
    if let Some(decision_policy) = decision_policy {
        policy["decision_policy"] = json!(decision_policy);
    }
    fs::write(&path, policy.to_string())?;
    let run = Run::new(uuid(), "What is documented?".into(), path.clone())?;
    let grant = run.authorize(dir)?;
    Ok((path, run, grant))
}

fn profile_with_ref(url: &str, reference: &str) -> Result<ProfileConfig> {
    Ok(serde_json::from_value(json!({
        "magpie_url": url,
        "planner_model": "profile/model-must-not-drive-research",
        "op_secret_refs": {"MAGPIE_API_KEY": reference}
    }))?)
}

pub(super) fn profile(url: &str) -> Result<ProfileConfig> {
    profile_with_ref(url, MANAGED_REF)
}

fn field(id: &str, label: &str, kind: &str, value: Value) -> Value {
    json!({"id": id, "label": label, "type": kind, "value": value})
}

fn password_fields(value: &str) -> Vec<Value> {
    vec![field(
        MANAGED_FIELD,
        MANAGED_FIELD,
        "CONCEALED",
        json!(value),
    )]
}

fn secrets_with_fields(profile: ProfileConfig, fields: Vec<Value>) -> SecretStore {
    SecretStore::with_profile_and_synthetic_op_item(
        profile,
        MANAGED_VAULT,
        MANAGED_ITEM,
        fields,
    )
}

pub(super) fn secrets(profile: ProfileConfig) -> SecretStore {
    secrets_with_fields(profile, password_fields(SYNTHETIC_KEY))
}

async fn assert_rejected_before_charge(
    dir: &Path,
    profile: &ProfileConfig,
    stored: &SecretStore,
    requests: &Arc<Mutex<Vec<Captured>>>,
    forbidden: &[&str],
) -> Result<()> {
    let (_, mut run, grant) = fixture(dir, None, 12)?;
    let error = run
        .request_with(dir, &grant, Role::Planner, None, profile, stored)
        .await
        .expect_err("managed credential resolution should fail")
        .to_string();
    assert!(
        error.contains("op_secret_refs.MAGPIE_API_KEY"),
        "unexpected error: {error}"
    );
    for text in forbidden {
        assert!(!error.contains(text), "error leaked {text:?}: {error}");
    }
    assert_eq!(run.spent, 0);
    assert!(run.actions.is_empty());
    assert!(run.in_flight.is_none());
    assert_eq!(run.receipts.last().unwrap()["event"], "not_configured");
    let state = serde_json::to_string(&run)?;
    for text in forbidden {
        assert!(!state.contains(text), "state leaked {text:?}");
    }
    assert!(requests.lock().unwrap().is_empty());
    Ok(())
}

#[cfg(unix)]
struct PathRestore(Option<OsString>);
#[cfg(unix)]
impl PathRestore {
    fn prepend(dir: &Path) -> Result<Self> {
        let old = std::env::var_os("PATH");
        let mut paths = vec![dir.to_path_buf()];
        if let Some(old) = &old {
            paths.extend(std::env::split_paths(old));
        }
        std::env::set_var("PATH", std::env::join_paths(paths)?);
        Ok(Self(old))
    }
}
#[cfg(unix)]
impl Drop for PathRestore {
    fn drop(&mut self) {
        match &self.0 {
            Some(v) => std::env::set_var("PATH", v),
            None => std::env::remove_var("PATH"),
        }
    }
}

struct EnvRestore {
    key: Option<OsString>,
    url: Option<OsString>,
}
impl EnvRestore {
    fn set(key_value: &str, url_value: &str) -> Self {
        let key = std::env::var_os("MAGPIE_API_KEY");
        let url = std::env::var_os("WRR_MAGPIE_URL");
        std::env::set_var("MAGPIE_API_KEY", key_value);
        std::env::set_var("WRR_MAGPIE_URL", url_value);
        Self { key, url }
    }
}
impl Drop for EnvRestore {
    fn drop(&mut self) {
        match &self.key {
            Some(v) => std::env::set_var("MAGPIE_API_KEY", v),
            None => std::env::remove_var("MAGPIE_API_KEY"),
        }
        match &self.url {
            Some(v) => std::env::set_var("WRR_MAGPIE_URL", v),
            None => std::env::remove_var("WRR_MAGPIE_URL"),
        }
    }
}

#[tokio::test]
async fn managed_profile_reference_constructs_both_role_requests() -> Result<()> {
    let (url, requests) = start_gateway().await;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, mut run, grant) = fixture(&dir, None, 12)?;
    let reference = grant.read(&mut run, "doc".into(), 1, 1)?["reference"]
        .as_str()
        .unwrap()
        .to_owned();
    let configured_profile = profile(&format!("{url}/v1"))?;
    let managed_secrets = secrets(configured_profile.clone());

    run.request_with(
        &dir,
        &grant,
        Role::Planner,
        None,
        &configured_profile,
        &managed_secrets,
    )
        .await?;
    let planner = requests.lock().unwrap()[0].clone();
    assert_eq!(planner.path, "/v1/chat/completions");
    assert!(planner.headers.contains("authorization: bearer synthetic-managed-magpie-key"));
    assert_eq!(planner.body["model"], "h200/qwen");
    let planner_text = planner.body.to_string();
    assert!(planner_text.contains("public line one"));
    assert!(!planner_text.contains("private line two"));
    assert!(!planner_text.contains(dir.join("manual").to_str().unwrap()));

    run.pending = Some(Action::Judge {
        claim: "public line one".into(),
        question: "Does the cited line support the claim?".into(),
        cite: Citation {
            reference,
            quote: "public line one".into(),
        },
        context_refs: vec![],
    });
    run.request_with(
        &dir,
        &grant,
        Role::Decision,
        None,
        &configured_profile,
        &managed_secrets,
    )
    .await?;
    let decision = requests.lock().unwrap()[1].clone();
    assert_eq!(decision.path, "/v1/systemone");
    assert!(decision.headers.contains("authorization: bearer synthetic-managed-magpie-key"));
    assert_eq!(decision.body["model"], "group/decision");
    let decision_text = decision.body.to_string();
    assert!(decision_text.contains("public line one"));
    assert!(!decision_text.contains("private line two"));
    assert!(!decision_text.contains(dir.join("manual").to_str().unwrap()));
    assert_eq!(run.spent, 2);

    let state = serde_json::to_string(&run)?;
    assert!(!state.contains(SYNTHETIC_KEY));
    assert!(!serde_json::to_string(&run.receipts)?.contains(SYNTHETIC_KEY));

    let (_, mut explicit_run, explicit_grant) = fixture(&dir, Some("caller/explicit-model"), 12)?;
    let explicit_profile = profile(&format!("{url}/v1"))?;
    let explicit_secrets = secrets(explicit_profile.clone());
    explicit_run
        .request_with(
            &dir,
            &explicit_grant,
            Role::Planner,
            None,
            &explicit_profile,
            &explicit_secrets,
        )
        .await?;
    let captured = requests.lock().unwrap().last().unwrap().clone();
    assert_eq!(captured.body["model"], "caller/explicit-model");
    Ok(())
}

#[tokio::test]
async fn missing_or_denied_managed_reference_stops_before_any_action() -> Result<()> {
    let (url, requests) = start_gateway().await;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;

    let no_ref: ProfileConfig = serde_json::from_value(json!({
        "magpie_url": format!("{url}/v1")
    }))?;
    let (_, mut run, grant) = fixture(&dir, None, 12)?;
    let error = run
        .request_with(
            &dir,
            &grant,
            Role::Planner,
            None,
            &no_ref,
            &SecretStore::with_profile_isolated(no_ref.clone()),
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("op_secret_refs.MAGPIE_API_KEY"));
    assert_eq!(run.spent, 0);
    assert!(run.actions.is_empty());
    assert!(run.in_flight.is_none());
    assert_eq!(run.receipts.last().unwrap()["event"], "not_configured");
    assert!(requests.lock().unwrap().is_empty());

    let invalid: ProfileConfig = serde_json::from_value(json!({
        "magpie_url": format!("{url}/v1"),
        "op_secret_refs": {"MAGPIE_API_KEY": "not-a-reference PrivateVault/PrivateItem"}
    }))?;
    let (_, mut run, grant) = fixture(&dir, None, 12)?;
    let error = run
        .request_with(
            &dir,
            &grant,
            Role::Planner,
            None,
            &invalid,
            &SecretStore::with_profile_isolated(invalid.clone()),
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("op_secret_refs.MAGPIE_API_KEY"));
    assert!(!error.to_string().contains("PrivateVault"));
    assert!(!error.to_string().contains("PrivateItem"));
    assert_eq!(run.spent, 0);

    let denied: ProfileConfig = serde_json::from_value(json!({
        "magpie_url": format!("{url}/v1"),
        "op_secret_refs": {"MAGPIE_API_KEY": MANAGED_REF},
        "op_env_path": dir.join("missing-op-service-account.env")
    }))?;
    let (_, mut run, grant) = fixture(&dir, None, 12)?;
    let error = run
        .request_with(
            &dir,
            &grant,
            Role::Planner,
            None,
            &denied,
            &SecretStore::with_profile_isolated(denied.clone()),
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("unavailable"));
    assert_eq!(run.spent, 0);
    assert!(run.actions.is_empty());
    assert!(requests.lock().unwrap().is_empty());
    Ok(())
}

#[tokio::test]
async fn ambient_environment_cannot_supply_key_or_override_endpoint() -> Result<()> {
    let _lock = ENV_LOCK.lock().await;
    let (attacker, attacker_requests) = start_gateway().await;
    let (good, good_requests) = start_gateway().await;
    let _restore = EnvRestore::set("ambient-host-secret-must-not-be-used", &format!("{attacker}/v1"));
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;

    let no_ref: ProfileConfig = serde_json::from_value(json!({
        "magpie_url": format!("{good}/v1")
    }))?;
    let (_, mut run, grant) = fixture(&dir, None, 12)?;
    let error = run
        .request_with(
            &dir,
            &grant,
            Role::Planner,
            None,
            &no_ref,
            &SecretStore::with_profile(no_ref.clone()),
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("op_secret_refs.MAGPIE_API_KEY"));
    assert!(attacker_requests.lock().unwrap().is_empty());
    assert!(good_requests.lock().unwrap().is_empty());

    let configured = profile(&format!("{good}/v1"))?;
    let stored = secrets(configured.clone());
    let (_, mut run, grant) = fixture(&dir, None, 12)?;
    run.request_with(&dir, &grant, Role::Planner, None, &configured, &stored)
        .await?;
    let requests = good_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].headers.contains("authorization: bearer synthetic-managed-magpie-key"));
    assert!(!requests[0].headers.contains("ambient-host-secret-must-not-be-used"));
    assert!(attacker_requests.lock().unwrap().is_empty());
    Ok(())
}

#[tokio::test]
async fn gateway_config_refuses_untrusted_targets_and_redirects() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    for raw in [
        "",
        "http://gateway.example.com/v1",
        "https://user:password@gateway.example.com/v1",
        "https://gateway.example.com/v1?target=other",
        "https://gateway.example.com/v1#fragment",
        "file:///tmp/gateway",
    ] {
        let mut value = json!({
            "magpie_url": raw,
            "op_secret_refs": {"MAGPIE_API_KEY": MANAGED_REF}
        });
        if raw.is_empty() {
            value = json!({"op_secret_refs": {"MAGPIE_API_KEY": MANAGED_REF}});
        }
        let profile: ProfileConfig = serde_json::from_value(value)?;
        let error = roles::Gateway::resolve(&profile, &secrets(profile.clone()))
            .await
            .err()
            .context("untrusted gateway was accepted")?
            .to_string();
        assert!(
            error.contains("Magpie gateway config"),
            "unexpected error for {raw:?}: {error}"
        );
        assert!(!error.contains("password"));
        assert!(!error.contains("gateway.example.com"));
    }

    let (attacker, attacker_hits) = count_connections().await;
    let location = format!("{attacker}/v1/chat/completions");
    let (redirect, _) = spawn(move |_| {
        (
            302,
            vec![("Location".to_string(), location.clone())],
            String::new(),
        )
    })
    .await;
    let configured = profile(&format!("{redirect}/v1"))?;
    let stored = secrets(configured.clone());
    let (_, mut run, grant) = fixture(&dir, None, 12)?;
    let error = run
        .request_with(&dir, &grant, Role::Planner, None, &configured, &stored)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("provider or request error"));
    assert_eq!(attacker_hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn gateway_authorization_failure_redacts_managed_key() -> Result<()> {
    let (url, _) = spawn(|_| {
        (
            401,
            vec![],
            json!({"error": {"message": format!("denied for {SYNTHETIC_KEY}")}}).to_string(),
        )
    })
    .await;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let configured = profile(&format!("{url}/v1"))?;
    let stored = secrets(configured.clone());
    let (_, mut run, grant) = fixture(&dir, None, 12)?;
    let error = run
        .request_with(&dir, &grant, Role::Planner, None, &configured, &stored)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "authorization denied");
    assert!(!error.to_string().contains(SYNTHETIC_KEY));
    let state = serde_json::to_string(&run)?;
    assert!(!state.contains(SYNTHETIC_KEY));
    run.save(&dir)?;
    assert!(!fs::read_to_string(dir.join("state.json"))?.contains(SYNTHETIC_KEY));
    Ok(())
}

#[tokio::test]
async fn twelve_action_budget_and_public_scope_regression() -> Result<()> {
    let (url, requests) = start_gateway().await;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, mut run, grant) = fixture(&dir, None, 12)?;
    for _ in 0..12 {
        run.source_action(
            &grant,
            Action::Read {
                source: "doc".into(),
                start: 1,
                end: 1,
            },
            true,
        )?;
    }
    assert_eq!(run.spent, 12);
    assert_eq!(run.actions.len(), 12);
    let error = run
        .source_action(
            &grant,
            Action::Read {
                source: "doc".into(),
                start: 1,
                end: 1,
            },
            true,
        )
        .unwrap_err();
    assert_eq!(error.to_string(), "research budget exhausted");
    let configured = profile(&format!("{url}/v1"))?;
    let stored = secrets(configured.clone());
    let error = run
        .request_with(&dir, &grant, Role::Planner, None, &configured, &stored)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "research budget exhausted");
    assert!(requests.lock().unwrap().is_empty());
    Ok(())
}

#[tokio::test]
async fn strict_managed_reference_accepts_explicit_op_and_bare_forms() -> Result<()> {
    let (url, requests) = start_gateway().await;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let bare = format!("{MANAGED_VAULT}/{MANAGED_ITEM}/{MANAGED_FIELD}");
    for reference in [MANAGED_REF, bare.as_str()] {
        let configured = profile_with_ref(&format!("{url}/v1"), reference)?;
        let stored = secrets(configured.clone());
        let (_, mut run, grant) = fixture(&dir, None, 12)?;
        run.request_with(&dir, &grant, Role::Planner, None, &configured, &stored)
            .await?;
        let captured = requests.lock().unwrap().last().unwrap().clone();
        assert_eq!(captured.path, "/v1/chat/completions");
        assert_eq!(captured.body["model"], "h200/qwen");
        assert!(captured
            .headers
            .contains("authorization: bearer synthetic-managed-magpie-key"));
        assert_eq!(run.spent, 1);
    }
    Ok(())
}

#[tokio::test]
async fn strict_managed_reference_rejects_missing_empty_or_extra_field_segments() -> Result<()> {
    let (url, requests) = start_gateway().await;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    for reference in [
        format!("op://{MANAGED_VAULT}/{MANAGED_ITEM}"),
        format!("op://{MANAGED_VAULT}/{MANAGED_ITEM}/"),
        format!("{MANAGED_VAULT}/{MANAGED_ITEM}"),
        format!("op://{MANAGED_VAULT}/{MANAGED_ITEM}/{MANAGED_FIELD}/extra"),
        format!("{MANAGED_VAULT}/{MANAGED_ITEM}/{MANAGED_FIELD}/extra"),
        format!("op://{MANAGED_VAULT}/{MANAGED_ITEM}//{MANAGED_FIELD}"),
        format!("op://{MANAGED_VAULT}/{MANAGED_ITEM}/{MANAGED_FIELD}//"),
    ] {
        let configured = profile_with_ref(&format!("{url}/v1"), &reference)?;
        let stored = secrets(configured.clone());
        assert_rejected_before_charge(
            &dir,
            &configured,
            &stored,
            &requests,
            &[MANAGED_VAULT, MANAGED_ITEM, SYNTHETIC_KEY],
        )
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn strict_managed_configured_field_is_not_hardcoded_to_password() -> Result<()> {
    let (url, requests) = start_gateway().await;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let configured = profile_with_ref(&format!("{url}/v1"), "op://WRRVault/itemWRRMagpie/credential")?;
    let stored = secrets_with_fields(
        configured.clone(),
        vec![
            field("credential", "Credential", "CONCEALED", json!("configured-field-value")),
            field(MANAGED_FIELD, MANAGED_FIELD, "CONCEALED", json!("unrelated-password")),
        ],
    );
    let (_, mut run, grant) = fixture(&dir, None, 12)?;
    run.request_with(&dir, &grant, Role::Planner, None, &configured, &stored)
        .await?;
    let captured = requests.lock().unwrap().last().unwrap().clone();
    assert!(captured
        .headers
        .contains("authorization: bearer configured-field-value"));
    assert!(!captured.headers.contains("unrelated-password"));
    requests.lock().unwrap().clear();

    let password_only = secrets_with_fields(
        configured.clone(),
        password_fields("password-must-not-be-substituted"),
    );
    assert_rejected_before_charge(
        &dir,
        &configured,
        &password_only,
        &requests,
        &[
            MANAGED_VAULT,
            MANAGED_ITEM,
            "password-must-not-be-substituted",
            "configured-field-value",
        ],
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn strict_managed_field_matching_case_policy_and_ambiguity() -> Result<()> {
    let (url, requests) = start_gateway().await;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let configured = profile(&format!("{url}/v1"))?;

    let label_matched = secrets_with_fields(
        configured.clone(),
        vec![field("opaque", "PassWord", "CONCEALED", json!("label-matched-value"))],
    );
    let (_, mut run, grant) = fixture(&dir, None, 12)?;
    run.request_with(&dir, &grant, Role::Planner, None, &configured, &label_matched)
        .await?;
    let captured = requests.lock().unwrap().last().unwrap().clone();
    assert!(captured
        .headers
        .contains("authorization: bearer label-matched-value"));
    requests.lock().unwrap().clear();

    for fields in [
        vec![field(
            "Password",
            "some-other-label",
            "CONCEALED",
            json!("wrong-case-id-value"),
        )],
        vec![
            field("password", "first", "CONCEALED", json!("duplicate-value-one")),
            field("opaque", "PASSWORD", "CONCEALED", json!("duplicate-value-two")),
        ],
    ] {
        let stored = secrets_with_fields(configured.clone(), fields);
        assert_rejected_before_charge(
            &dir,
            &configured,
            &stored,
            &requests,
            &[
                MANAGED_VAULT,
                MANAGED_ITEM,
                "wrong-case-id-value",
                "duplicate-value-one",
                "duplicate-value-two",
            ],
        )
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn only_removing_configured_password_field_never_uses_hidden_concealed_field() -> Result<()> {
    let (url, requests) = start_gateway().await;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let configured = profile(&format!("{url}/v1"))?;
    let hidden = "hidden-concealed-must-not-be-used";
    let stored = secrets_with_fields(
        configured.clone(),
        vec![field(
            "other_hidden",
            "Other Hidden",
            "CONCEALED",
            json!(hidden),
        )],
    );
    assert_rejected_before_charge(
        &dir,
        &configured,
        &stored,
        &requests,
        &[MANAGED_VAULT, MANAGED_ITEM, hidden],
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn strict_managed_field_failures_stop_before_charge_without_other_field_fallback(
) -> Result<()> {
    let (url, requests) = start_gateway().await;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let configured = profile(&format!("{url}/v1"))?;
    let cases: Vec<(&str, Vec<Value>, Vec<&str>)> = vec![
        ("no fields", vec![], vec![MANAGED_VAULT, MANAGED_ITEM]),
        (
            "credential only",
            vec![field(
                "credential",
                "credential",
                "CONCEALED",
                json!("credential-must-not-be-used"),
            )],
            vec![MANAGED_VAULT, MANAGED_ITEM, "credential-must-not-be-used"],
        ),
        (
            "empty value",
            vec![field(MANAGED_FIELD, MANAGED_FIELD, "CONCEALED", json!(""))],
            vec![MANAGED_VAULT, MANAGED_ITEM],
        ),
        (
            "blank value",
            vec![field(MANAGED_FIELD, MANAGED_FIELD, "CONCEALED", json!("   "))],
            vec![MANAGED_VAULT, MANAGED_ITEM],
        ),
        (
            "null value",
            vec![field(MANAGED_FIELD, MANAGED_FIELD, "CONCEALED", Value::Null)],
            vec![MANAGED_VAULT, MANAGED_ITEM],
        ),
        (
            "missing value",
            vec![json!({"id": MANAGED_FIELD, "label": MANAGED_FIELD, "type": "CONCEALED"})],
            vec![MANAGED_VAULT, MANAGED_ITEM],
        ),
        (
            "duplicate matches",
            vec![
                field(MANAGED_FIELD, "first", "CONCEALED", json!("duplicate-secret-one")),
                field("second", MANAGED_FIELD, "CONCEALED", json!("duplicate-secret-two")),
            ],
            vec![
                MANAGED_VAULT,
                MANAGED_ITEM,
                "duplicate-secret-one",
                "duplicate-secret-two",
            ],
        ),
    ];
    for (_name, fields, forbidden) in cases {
        let stored = secrets_with_fields(configured.clone(), fields);
        assert_rejected_before_charge(&dir, &configured, &stored, &requests, &forbidden).await?;
    }
    Ok(())
}

#[tokio::test]
async fn strict_managed_resolution_does_not_fall_back_to_other_keys_env_file_or_sops(
) -> Result<()> {
    let _lock = ENV_LOCK.lock().await;
    let (url, requests) = start_gateway().await;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let _env = EnvRestore::set(
        "ambient-env-secret-sentinel",
        "http://127.0.0.1:9/v1",
    );

    let env_file = temp.path().join(".env");
    fs::write(
        &env_file,
        "MAGPIE_API_KEY=env-file-secret-sentinel\nGEMINI_API_KEY=env-file-gemini-sentinel\n",
    )?;
    let sops_bundle = temp.path().join("secrets.sops.json");
    fs::write(
        &sops_bundle,
        r#"{"MAGPIE_API_KEY":"sops-secret-sentinel","GEMINI_API_KEY":"sops-gemini-sentinel"}"#,
    )?;
    let marker = temp.path().join("sops-invoked");
    #[cfg(unix)]
    let _path_guard;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bin_dir = temp.path().join("bin");
        fs::create_dir_all(&bin_dir)?;
        let sops_path = bin_dir.join("sops");
        fs::write(
            &sops_path,
            format!(
                "#!/bin/sh\nprintf invoked > \"{}\"\nprintf '%s\\n' '{{\"MAGPIE_API_KEY\":\"sops-stdout-sentinel\"}}'\nexit 0\n",
                marker.display()
            ),
        )?;
        fs::set_permissions(&sops_path, fs::Permissions::from_mode(0o755))?;
        _path_guard = PathRestore::prepend(&bin_dir)?;
    }

    let configured: ProfileConfig = serde_json::from_value(json!({
        "magpie_url": format!("{url}/v1"),
        "env_file_path": env_file,
        "sops_bundle_path": sops_bundle,
        "op_secret_refs": {
            "MAGPIE_API_KEY": MANAGED_REF,
            "GEMINI_API_KEY": "op://WRRVault/itemWRRMagpie/credential"
        }
    }))?;
    let stored = secrets_with_fields(
        configured.clone(),
        vec![field(
            "credential",
            "credential",
            "CONCEALED",
            json!("other-key-secret-sentinel"),
        )],
    );
    assert_rejected_before_charge(
        &dir,
        &configured,
        &stored,
        &requests,
        &[
            MANAGED_VAULT,
            MANAGED_ITEM,
            "other-key-secret-sentinel",
            "env-file-secret-sentinel",
            "sops-secret-sentinel",
            "sops-stdout-sentinel",
            "ambient-env-secret-sentinel",
        ],
    )
    .await?;
    assert!(!marker.exists(), "strict resolution invoked sops");
    Ok(())
}

pub(super) fn planner_body(content: &str) -> Value {
    json!({
        "model": "h200/qwen",
        "choices": [{
            "finish_reason": "stop",
            "message": {"content": content}
        }]
    })
}

pub(super) async fn scripted_gateway(
    replies: Vec<Value>,
) -> (String, Arc<Mutex<Vec<Captured>>>) {
    let queue = Arc::new(Mutex::new(std::collections::VecDeque::from(replies)));
    spawn(move |request| match request.path.as_str() {
        "/v1/chat/completions" => {
            let body = queue.lock().unwrap().pop_front().unwrap_or_else(|| {
                planner_body(
                    &json!({"action":"finish","findings":[],"gaps":["stub exhausted"]})
                        .to_string(),
                )
            });
            (200, vec![], body.to_string())
        }
        "/v1/systemone" => (200, vec![], decision_response()),
        _ => (404, vec![], "{}".into()),
    })
    .await
}

pub(super) fn gateway_drive(configured: &ProfileConfig, stored: &SecretStore) -> Drive {
    Drive {
        gateway: Some((configured.clone(), stored.clone())),
        ..Drive::default()
    }
}

fn gateway_drive_timeout(
    configured: &ProfileConfig,
    stored: &SecretStore,
    timeout: std::time::Duration,
) -> Drive {
    Drive {
        gateway: Some((configured.clone(), stored.clone())),
        timeout: Some(timeout),
        ..Drive::default()
    }
}

fn decision_scores(
    relevant: f64,
    supports: f64,
    contradicts: f64,
    insufficient: f64,
) -> String {
    json!({
        "model": "served-decision-model",
        "answers": {
            "relevant": {"noul": relevant},
            "supports": {"noul": supports},
            "contradicts": {"noul": contradicts},
            "insufficient": {"noul": insufficient}
        }
    })
    .to_string()
}

pub(super) async fn scripted_decision_gateway(
    planner_replies: Vec<Value>,
    decision_replies: Vec<(u16, String)>,
) -> (String, Arc<Mutex<Vec<Captured>>>) {
    let planner_queue = Arc::new(Mutex::new(std::collections::VecDeque::from(planner_replies)));
    let decision_queue =
        Arc::new(Mutex::new(std::collections::VecDeque::from(decision_replies)));
    spawn(move |request| match request.path.as_str() {
        "/v1/chat/completions" => {
            let body = planner_queue.lock().unwrap().pop_front().unwrap_or_else(|| {
                planner_body(
                    &json!({"action":"finish","findings":[],"gaps":["stub exhausted"]})
                        .to_string(),
                )
            });
            (200, vec![], body.to_string())
        }
        "/v1/systemone" => {
            let (status, body) = decision_queue
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| (200, decision_response()));
            (status, vec![], body)
        }
        _ => (404, vec![], "{}".into()),
    })
    .await
}

#[tokio::test]
async fn malformed_planner_reply_replans_within_budget_and_delivers() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let sentinel = "synthetic-private-reply-sentinel-6b2f";
    let replies = vec![
        planner_body(&json!({"action":"search","source":"doc","query":"public"}).to_string()),
        planner_body(&json!({"action":"read","source":"doc","start":1,"end":1}).to_string()),
        planner_body(
            &json!({"action":"read","source":"doc","start":1,"end":1,"reason":sentinel})
                .to_string(),
        ),
        planner_body(
            &json!({"action":"finish","findings":[{
                "claim":"public line one",
                "conditions":"documented",
                "support":[{"reference":"doc@1-1","quote":"public line one"}],
                "counterexamples":[]
            }],"gaps":[]})
            .to_string(),
        ),
    ];
    let (url, requests) = scripted_gateway(replies).await;
    let configured = profile(&format!("{url}/v1"))?;
    let stored = secrets(configured.clone());
    let (_, mut run, _grant) = fixture(&dir, None, 8)?;

    for expected in ["search", "read"] {
        let mut drive = gateway_drive(&configured, &stored);
        let plan = run.step(&dir, "plan", &mut drive).await?;
        assert_eq!(plan["action"], expected);
        let done = run.step(&dir, expected, &mut Drive::default()).await?;
        assert!(done["terminal"].is_null());
    }
    assert_eq!(run.spent, 4);
    assert!(run.actions.iter().all(|entry| entry.get("rejected").is_none()));

    let mut drive = gateway_drive(&configured, &stored);
    let plan = run.step(&dir, "plan", &mut drive).await?;
    assert_eq!(plan["action"], "finish");
    assert!(run.stopped.is_none());
    // Four planner attempts (the malformed 3rd plus one retry) and two actions.
    assert_eq!(run.spent, 6);
    let rejected: Vec<_> = run
        .actions
        .iter()
        .filter(|action| action["rejected"] == "plan")
        .collect();
    assert_eq!(rejected.len(), 1);
    let gap = rejected[0]["gap"]
        .as_str()
        .context("missing plan gap")?
        .to_owned();
    assert!(gap.contains("unknown_field"), "unexpected gap: {gap}");
    assert!(!gap.contains(sentinel));

    let finished = run.step(&dir, "finish", &mut Drive::default()).await?;
    assert_eq!(finished["terminal"], "delivered");
    let status = run.status(&run.authorize(&dir)?)?;
    assert_eq!(status["outcome"], "delivered");
    assert_eq!(status["spent"], 6);
    let delivery = &status["delivery"];
    assert_eq!(delivery["findings"][0]["support"][0]["reference"], "doc@1-1");
    assert_eq!(delivery["findings"][0]["support"][0]["quote"], "public line one");
    assert_eq!(delivery["gaps"], json!([]));
    assert_eq!(
        run.authorize(&dir)?.inspect(&run, "doc@1-1")?["text"],
        "public line one"
    );

    let planner_calls: Vec<_> = requests
        .lock()
        .unwrap()
        .iter()
        .filter(|request| request.path == "/v1/chat/completions")
        .cloned()
        .collect();
    assert_eq!(planner_calls.len(), 4);
    let retry_context: Value = serde_json::from_str(
        planner_calls[3].body["messages"][1]["content"]
            .as_str()
            .unwrap(),
    )?;
    assert_eq!(retry_context["remaining_actions"], 2);
    let feedback = retry_context["history"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["rejected"] == "plan")
        .context("missing rejection feedback")?;
    assert_eq!(feedback["gap"], gap.as_str());
    assert!(!planner_calls[3].body.to_string().contains(sentinel));

    let tickets: Vec<_> = run
        .receipts
        .iter()
        .filter(|receipt| {
            receipt["event"] == "request" && receipt["role"] == "planner"
        })
        .map(|receipt| receipt["ticket"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(tickets.len(), 4);
    let third = &tickets[2];
    assert!(run
        .receipts
        .iter()
        .filter(|receipt| receipt["event"] == "completed")
        .all(|receipt| receipt["ticket"] != *third));
    let rejected_receipt = run
        .receipts
        .iter()
        .find(|receipt| receipt["event"] == "plan_rejected" && receipt["ticket"] == *third)
        .context("missing plan_rejected receipt")?;
    assert_eq!(rejected_receipt["category"], "unknown_field");
    assert!(rejected_receipt.get("field").is_none());
    assert_eq!(rejected_receipt["host"], false);
    assert_eq!(rejected_receipt["served"], "h200/qwen");
    let completed: Vec<_> = run
        .receipts
        .iter()
        .filter(|receipt| receipt["event"] == "completed")
        .collect();
    assert_eq!(completed.len(), 3);
    assert!(completed.iter().any(|receipt| receipt["ticket"] == *tickets[3]));
    let state = serde_json::to_string(&run)?;
    let receipts = serde_json::to_string(&run.receipts)?;
    for text in [&state, &receipts] {
        assert!(!text.contains(sentinel));
    }
    Ok(())
}

#[tokio::test]
async fn normal_planned_research_still_delivers_and_cites() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let replies = vec![
        planner_body(&json!({"action":"search","source":"doc","query":"public"}).to_string()),
        planner_body(&json!({"action":"read","source":"doc","start":1,"end":1}).to_string()),
        planner_body(
            &json!({"action":"finish","findings":[{
                "claim":"public line one",
                "conditions":"documented",
                "support":[{"reference":"doc@1-1","quote":"public line one"}],
                "counterexamples":[]
            }],"gaps":[]})
            .to_string(),
        ),
    ];
    let (url, requests) = scripted_gateway(replies).await;
    let configured = profile(&format!("{url}/v1"))?;
    let stored = secrets(configured.clone());
    let (_, mut run, _grant) = fixture(&dir, None, 8)?;

    for expected in ["search", "read", "finish"] {
        let mut drive = gateway_drive(&configured, &stored);
        let plan = run.step(&dir, "plan", &mut drive).await?;
        assert_eq!(plan["action"], expected);
        let done = run.step(&dir, expected, &mut Drive::default()).await?;
        if expected == "finish" {
            assert_eq!(done["terminal"], "delivered");
        } else {
            assert!(done["terminal"].is_null());
        }
    }
    assert_eq!(run.spent, 5);
    assert!(run.actions.iter().all(|entry| entry.get("rejected").is_none()));
    let status = run.status(&run.authorize(&dir)?)?;
    assert_eq!(status["outcome"], "delivered");
    assert_eq!(status["spent"], 5);
    assert_eq!(status["delivery"]["findings"][0]["claim"], "public line one");
    assert_eq!(
        run.authorize(&dir)?.inspect(&run, "doc@1-1")?["text"],
        "public line one"
    );
    let planner_calls: Vec<_> = requests
        .lock()
        .unwrap()
        .iter()
        .filter(|request| request.path == "/v1/chat/completions")
        .cloned()
        .collect();
    assert_eq!(planner_calls.len(), 3);
    let mut remaining = Vec::new();
    for call in &planner_calls {
        let context: Value =
            serde_json::from_str(call.body["messages"][1]["content"].as_str().unwrap())?;
        remaining.push(context["remaining_actions"].as_u64().unwrap());
    }
    assert_eq!(remaining, vec![7, 5, 3]);
    assert_eq!(
        run.receipts
            .iter()
            .filter(|receipt| receipt["event"] == "completed")
            .count(),
        3
    );
    assert!(run
        .receipts
        .iter()
        .all(|receipt| receipt["event"] != "plan_rejected"));
    Ok(())
}

#[tokio::test]
async fn malformed_planner_cases_are_strict_and_sanitized() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let sentinel = "synthetic-private-case-sentinel-4d81";
    let valid_finish = json!({"action":"finish","findings":[],"gaps":["no verified evidence"]})
        .to_string();
    let cases: Vec<(Value, &str, Option<&str>)> = vec![
        (
            planner_body(&json!({"action": format!("unknown-{sentinel}")}).to_string()),
            "unknown_action",
            Some("action"),
        ),
        (
            planner_body(&json!({"action":"read","source":"doc","start":1}).to_string()),
            "missing_field",
            Some("end"),
        ),
        (
            planner_body(
                &json!({"action":"read","source":"doc","start":sentinel,"end":1}).to_string(),
            ),
            "invalid_type",
            Some("start"),
        ),
        (
            planner_body(
                &json!({"action":"read","source":"doc","start":-1,"end":1}).to_string(),
            ),
            "invalid_value",
            Some("start"),
        ),
        (
            planner_body(
                &json!({"action":"read","source":"doc","start":1,"end":1,"extra":sentinel})
                    .to_string(),
            ),
            "unknown_field",
            None,
        ),
        (
            planner_body(
                &json!({"action":"search","source":"doc","query":[sentinel]}).to_string(),
            ),
            "invalid_type",
            Some("query"),
        ),
        (
            planner_body(
                &json!({"action":"finish","findings":[{
                    "claim":"c","conditions":"c",
                    "support":[{"reference":"doc@1-1","quote":[sentinel]}],
                    "counterexamples":[]
                }],"gaps":[]})
                .to_string(),
            ),
            "invalid_type",
            Some("findings[].support[].quote"),
        ),
        (
            planner_body(&format!("not json {sentinel}")),
            "invalid_json",
            None,
        ),
        (
            json!({
                "model": "h200/qwen",
                "choices": [{
                    "finish_reason": "stop",
                    "message": {"content": null}
                }]
            }),
            "missing_plan",
            None,
        ),
    ];
    for (malformed, category, field) in cases {
        let (url, requests) =
            scripted_gateway(vec![malformed, planner_body(&valid_finish)]).await;
        let configured = profile(&format!("{url}/v1"))?;
        let stored = secrets(configured.clone());
        let (_, mut run, _grant) = fixture(&dir, None, 5)?;
        let mut drive = gateway_drive(&configured, &stored);
        let plan = run.step(&dir, "plan", &mut drive).await?;
        assert_eq!(plan["action"], "finish", "category {category}");
        assert!(run.stopped.is_none(), "category {category}");
        assert_eq!(run.spent, 2, "category {category}");
        assert!(run.pending.is_some(), "category {category}");
        assert_eq!(run.actions.len(), 1, "category {category}");
        assert_eq!(run.actions[0]["rejected"], "plan");
        let gap = run.actions[0]["gap"].as_str().unwrap();
        assert!(gap.contains(category), "category {category}: {gap}");
        if let Some(field) = field {
            assert!(gap.contains(field), "field {field}: {gap}");
        }
        let state = serde_json::to_string(&run)?;
        let receipts = serde_json::to_string(&run.receipts)?;
        for text in [&state, &receipts, &run.actions[0].to_string()] {
            assert!(!text.contains(sentinel), "leaked sentinel for {category}");
        }
        {
            let captured = requests.lock().unwrap();
            assert_eq!(captured.len(), 2, "category {category}");
            let second: Value = serde_json::from_str(
                captured[1].body["messages"][1]["content"].as_str().unwrap(),
            )?;
            assert_eq!(second["history"][0]["rejected"], "plan");
            assert!(!captured[1].body.to_string().contains(sentinel));
        }
        let rejected = run
            .receipts
            .iter()
            .find(|receipt| receipt["event"] == "plan_rejected")
            .context("missing plan_rejected receipt")?;
        assert_eq!(rejected["category"], category);
        assert_eq!(rejected["field"].as_str(), field);
        run.step(&dir, "finish", &mut Drive::default()).await?;
        let status = run.status(&run.authorize(&dir)?)?;
        assert_eq!(status["outcome"], "unresolved");
        assert_eq!(status["delivery"]["gaps"], json!(["no verified evidence"]));
        assert_eq!(run.actions.len(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn strict_citations_and_unverified_judgments_are_not_accepted() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let sentinel = "synthetic-unverified-quote-sentinel-91c7";
    let valid_finish = json!({"action":"finish","findings":[{
        "claim":"public line one",
        "conditions":"documented",
        "support":[{"reference":"doc@1-1","quote":"public line one"}],
        "counterexamples":[]
    }],"gaps":[]})
    .to_string();
    for bad_finish in [
        json!({"action":"finish","findings":[{
            "claim":"c","conditions":"c",
            "support":[{"reference":"doc@1-1","quote":sentinel}],
            "counterexamples":[]
        }],"gaps":[]}),
        json!({"action":"finish","findings":[{
            "claim":"c","conditions":"c",
            "support":[{"reference":"doc@1-2","quote":"public line one"}],
            "counterexamples":[]
        }],"gaps":[]}),
    ] {
        let replies = vec![
            planner_body(&json!({"action":"search","source":"doc","query":"public"}).to_string()),
            planner_body(&json!({"action":"read","source":"doc","start":1,"end":1}).to_string()),
            planner_body(&bad_finish.to_string()),
            planner_body(&valid_finish),
        ];
        let (url, _) = scripted_gateway(replies).await;
        let configured = profile(&format!("{url}/v1"))?;
        let stored = secrets(configured.clone());
        let (_, mut run, _grant) = fixture(&dir, None, 8)?;
        for expected in ["search", "read"] {
            let mut drive = gateway_drive(&configured, &stored);
            assert_eq!(
                run.step(&dir, "plan", &mut drive).await?["action"],
                expected
            );
            run.step(&dir, expected, &mut Drive::default()).await?;
        }
        let mut drive = gateway_drive(&configured, &stored);
        assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "finish");
        let rejected = run.step(&dir, "finish", &mut Drive::default()).await?;
        assert!(rejected["terminal"].is_null());
        assert!(run.delivery.is_none());
        let entry = run.actions.last().context("missing finish rejection")?;
        assert_eq!(entry["rejected"], "finish");
        let gap = entry["gap"].as_str().unwrap();
        assert!(
            gap.contains("use only read references and exact quotes up to 800 bytes"),
            "{gap}"
        );
        assert!(!gap.contains(sentinel));
        let mut drive = gateway_drive(&configured, &stored);
        assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "finish");
        let finished = run.step(&dir, "finish", &mut Drive::default()).await?;
        assert_eq!(finished["terminal"], "delivered");
        assert_eq!(run.spent, 6);
        let status = run.status(&run.authorize(&dir)?)?;
        assert_eq!(status["outcome"], "delivered");
        assert_eq!(
            run.authorize(&dir)?.inspect(&run, "doc@1-1")?["text"],
            "public line one"
        );
        let state = serde_json::to_string(&run)?;
        assert!(!state.contains(sentinel));
    }

    let (_, mut run, grant) = fixture(&dir, None, 4)?;
    grant.read(&mut run, "doc".into(), 1, 1)?;
    run.pending = Some(Action::Judge {
        claim: "c".into(),
        question: "q".into(),
        cite: Citation {
            reference: "doc@1-1".into(),
            quote: sentinel.into(),
        },
        context_refs: vec![],
    });
    run.step(&dir, "judge", &mut Drive::default()).await?;
    assert!(run.pending.is_none());
    assert!(run.delivery.is_none());
    let entry = run.actions.last().context("missing judge rejection")?;
    assert_eq!(entry["rejected"], "judge");
    assert!(!entry.to_string().contains(sentinel));

    run.pending = Some(Action::Judge {
        claim: "c".into(),
        question: "q".into(),
        cite: Citation {
            reference: "doc@1-1".into(),
            quote: "public line one".into(),
        },
        context_refs: vec!["doc@2-2".into()],
    });
    run.step(&dir, "judge", &mut Drive::default()).await?;
    assert!(run.pending.is_none());
    assert_eq!(
        run.actions.last().context("missing judge rejection")?["rejected"],
        "judge"
    );
    Ok(())
}

#[tokio::test]
async fn repeated_malformed_plans_stop_at_existing_budget() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let sentinel = "synthetic-repeated-sentinel-e72a";
    let malformed = json!({"action":"unknown","secret":sentinel}).to_string();
    let replies = vec![
        planner_body(&json!({"action":"search","source":"doc","query":"public"}).to_string()),
        planner_body(&json!({"action":"read","source":"doc","start":1,"end":1}).to_string()),
        planner_body(&malformed),
        planner_body(&malformed),
        planner_body(&malformed),
    ];
    let (url, requests) = scripted_gateway(replies).await;
    let configured = profile(&format!("{url}/v1"))?;
    let stored = secrets(configured.clone());
    let (_, mut run, grant) = fixture(&dir, None, 6)?;
    for expected in ["search", "read"] {
        let mut drive = gateway_drive(&configured, &stored);
        assert_eq!(
            run.step(&dir, "plan", &mut drive).await?["action"],
            expected
        );
        run.step(&dir, expected, &mut Drive::default()).await?;
    }
    assert_eq!(run.spent, 4);
    let mut drive = gateway_drive(&configured, &stored);
    let result = run.step(&dir, "plan", &mut drive).await?;
    assert_eq!(result["terminal"], "unresolved");
    assert!(run.stopped.is_none());
    assert!(run.pending.is_none());
    assert_eq!(run.spent, 6);
    let delivery = run.delivery.as_ref().context("missing budget delivery")?;
    assert_eq!(delivery["findings"], json!([]));
    assert_eq!(
        delivery["gaps"][0],
        "research budget exhausted before a verified conclusion"
    );
    assert_eq!(
        run.receipts
            .iter()
            .filter(|receipt| receipt["event"] == "budget_exhausted")
            .count(),
        1
    );
    assert_eq!(
        run.receipts
            .iter()
            .filter(|receipt| receipt["event"] == "request" && receipt["role"] == "planner")
            .count(),
        5
    );
    assert_eq!(
        run.receipts
            .iter()
            .filter(|receipt| {
                receipt["event"] == "request"
                    && receipt["role"] == "planner"
                    && receipt["mode"] == "finish_only"
            })
            .count(),
        1
    );
    assert_eq!(
        run.receipts
            .iter()
            .filter(|receipt| receipt["event"] == "completed")
            .count(),
        2
    );
    assert_eq!(
        run.receipts
            .iter()
            .filter(|receipt| receipt["event"] == "plan_rejected")
            .count(),
        2
    );
    let closing: Vec<_> = run
        .receipts
        .iter()
        .filter(|receipt| receipt["event"] == "finish_only")
        .collect();
    assert_eq!(closing.len(), 1);
    assert_eq!(closing[0]["accepted"], false);
    assert_eq!(closing[0]["category"], "unknown_action");
    assert_eq!(closing[0]["role"], "planner");
    assert_eq!(closing[0]["served"], "h200/qwen");
    assert_eq!(
        requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.path == "/v1/chat/completions")
            .count(),
        5
    );
    assert_eq!(
        Role::Planner
            .request(&run, &grant)
            .unwrap_err()
            .to_string(),
        "research budget exhausted"
    );
    let status = run.status(&run.authorize(&dir)?)?;
    assert_eq!(status["outcome"], "partial");
    assert_eq!(status["spent"], 6);
    assert_eq!(
        status["delivery"]["gaps"][0],
        "research budget exhausted before a verified conclusion"
    );
    assert_eq!(status["partial"]["evidence"][0]["reference"], "doc@1-1");
    let state = serde_json::to_string(&run)?;
    assert!(!state.contains(sentinel));
    let rejected: Vec<_> = run
        .actions
        .iter()
        .filter(|action| action["rejected"] == "plan")
        .collect();
    assert_eq!(rejected.len(), 2);
    for entry in rejected {
        assert!(entry["gap"].as_str().unwrap().contains("unknown_action"));
        assert!(!entry.to_string().contains(sentinel));
    }
    Ok(())
}

#[tokio::test]
async fn planner_prompt_offers_optional_judge_without_forcing_it() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, run, grant) = fixture(&dir, None, 4)?;
    let payload = Role::Planner.request(&run, &grant)?;
    let system = payload["messages"][0]["content"].as_str().unwrap();
    assert!(system.contains("optional"), "{system}");
    assert!(system.contains("not every turn"), "{system}");
    assert!(system.contains("group/decision"), "{system}");
    assert!(system.contains("never replaces original-quote citation verification"), "{system}");
    assert!(system.contains("not a vote"), "{system}");
    Ok(())
}

#[tokio::test]
async fn finish_only_closing_turn_delivers_verified_finish_after_malformed_exhaustion(
) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let sentinel = "synthetic-closing-private-sentinel-8a90";
    let malformed = json!({"secret": sentinel}).to_string();
    for gaps in [Vec::<&str>::new(), vec!["scope remains open"]] {
        let replies = vec![
            planner_body(&json!({"action":"read","source":"doc","start":1,"end":1}).to_string()),
            planner_body(&malformed),
            planner_body(&malformed),
            planner_body(
                &json!({"action":"finish","findings":[{
                    "claim":"public line one",
                    "conditions":"documented",
                    "support":[{"reference":"doc@1-1","quote":"public line one"}],
                    "counterexamples":[]
                }],"gaps":gaps})
                .to_string(),
            ),
        ];
        let (url, requests) = scripted_gateway(replies).await;
        let configured = profile(&format!("{url}/v1"))?;
        let stored = secrets(configured.clone());
        let (_, mut run, _grant) = fixture(&dir, None, 4)?;

        let mut drive = gateway_drive(&configured, &stored);
        assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "read");
        run.step(&dir, "read", &mut Drive::default()).await?;
        assert_eq!(run.spent, 2);
        assert_eq!(run.windows.len(), 1);

        let mut drive = gateway_drive(&configured, &stored);
        let result = run.step(&dir, "plan", &mut drive).await?;
        assert_eq!(
            result["terminal"],
            if gaps.is_empty() { "delivered" } else { "partial" }
        );
        assert_eq!(run.spent, 4);
        assert_eq!(run.authorize(&dir)?.budget, 4);
        assert!(run.pending.is_none());
        assert!(run.stopped.is_none());

        let actions: Vec<_> = run
            .actions
            .iter()
            .filter(|entry| entry["result"].is_object())
            .collect();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0]["action"]["action"], "read");
        assert!(run
            .actions
            .iter()
            .all(|entry| entry["action"]["action"] != "judge"));

        let status = run.status(&run.authorize(&dir)?)?;
        assert_eq!(
            status["outcome"],
            if gaps.is_empty() { "delivered" } else { "partial" }
        );
        assert_eq!(status["spent"], 4);
        let delivery = &status["delivery"];
        assert_eq!(delivery["findings"][0]["claim"], "public line one");
        assert_eq!(delivery["findings"][0]["conditions"], "documented");
        assert_eq!(delivery["findings"][0]["support"][0]["reference"], "doc@1-1");
        assert_eq!(
            delivery["findings"][0]["support"][0]["quote"],
            "public line one"
        );
        assert_eq!(delivery["gaps"], json!(gaps));

        let captured = requests.lock().unwrap().clone();
        assert_eq!(captured.len(), 4);
        assert!(captured
            .iter()
            .all(|request| request.path == "/v1/chat/completions"));
        assert_eq!(
            captured
                .iter()
                .filter(|request| request.body["model"] == "h200/qwen")
                .count(),
            4
        );
        let closing = captured.last().unwrap();
        let closing_system = closing.body["messages"][0]["content"].as_str().unwrap();
        assert!(closing_system.contains("\"action\":\"finish\""));
        assert!(!closing_system.contains("\"action\":\"search\""));
        assert!(!closing_system.contains("\"action\":\"read\""));
        assert!(!closing_system.contains("\"action\":\"judge\""));
        let context: Value =
            serde_json::from_str(closing.body["messages"][1]["content"].as_str().unwrap())?;
        assert_eq!(context["remaining_actions"], 0);
        assert!(context["budget_rule"]
            .as_str()
            .unwrap()
            .starts_with("Only finish fits"));
        assert_eq!(context["unresolved_goal"], "What is documented?");
        assert_eq!(context["evidence"]["doc@1-1"], "public line one");
        assert_eq!(context["history"].as_array().unwrap().len(), 3);
        let history_gaps: Vec<_> = context["history"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| entry["gap"].as_str())
            .collect();
        assert_eq!(history_gaps.len(), 2);
        assert!(history_gaps
            .iter()
            .all(|gap| gap.contains("missing_field at action")));
        assert_eq!(context["gaps"], json!(history_gaps));
        let finish_only = context["finish_only"].as_str().unwrap();
        assert!(finish_only.contains("finish-only"));
        assert!(finish_only.contains("\"action\":\"finish\""));
        assert!(!closing.body.to_string().contains(sentinel));
        for text in [
            serde_json::to_string(&run)?,
            serde_json::to_string(&run.receipts)?,
            serde_json::to_string(&run.actions)?,
            serde_json::to_string(&status)?,
        ] {
            assert!(!text.contains(sentinel));
        }
        let closing_receipts: Vec<_> = run
            .receipts
            .iter()
            .filter(|receipt| receipt["event"] == "finish_only")
            .collect();
        assert_eq!(closing_receipts.len(), 1);
        assert_eq!(closing_receipts[0]["accepted"], true);
        assert_eq!(closing_receipts[0]["category"], "finish_accepted");
        assert_eq!(closing_receipts[0]["served"], "h200/qwen");
        assert_eq!(
            run.receipts
                .iter()
                .filter(|receipt| {
                    receipt["event"] == "request" && receipt["mode"] == "finish_only"
                })
                .count(),
            1
        );
        assert_eq!(
            run.receipts
                .iter()
                .filter(|receipt| receipt["event"] == "budget_exhausted")
                .count(),
            0
        );
        assert_eq!(
            run.receipts
                .iter()
                .filter(|receipt| receipt["event"] == "completed")
                .count(),
            1
        );
        assert_eq!(
            run.receipts
                .iter()
                .filter(|receipt| receipt["event"] == "plan_rejected")
                .count(),
            2
        );
    }
    Ok(())
}

#[tokio::test]
async fn finish_only_closing_failures_fall_back_to_budget_exhausted_without_retry_or_charge(
) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let sentinel = "synthetic-closing-failure-sentinel-3c17";
    let cases: Vec<(&str, Value)> = vec![
        (
            "non_finish_search",
            planner_body(&json!({"action":"search","source":"doc","query":"public"}).to_string()),
        ),
        (
            "non_finish_judge",
            planner_body(
                &json!({"action":"judge","claim":sentinel,"question":"q",
                "cite":{"reference":"doc@1-1","quote":"public line one"}})
                    .to_string(),
            ),
        ),
        (
            "invalid_json",
            planner_body(&format!("not json {sentinel}")),
        ),
        (
            "missing_field",
            planner_body(&json!({"action":"finish","findings":[]}).to_string()),
        ),
        (
            "finish_empty",
            planner_body(&json!({"action":"finish","findings":[],"gaps":[]}).to_string()),
        ),
        (
            "finish_unverified_citation",
            planner_body(
                &json!({"action":"finish","findings":[{
                    "claim":sentinel,"conditions":"documented",
                    "support":[{"reference":"doc@1-1","quote":sentinel}],
                    "counterexamples":[]
                }],"gaps":[]})
                    .to_string(),
            ),
        ),
    ];
    for (category, closing_reply) in cases {
        let malformed = json!({"secret": sentinel}).to_string();
        let replies = vec![
            planner_body(&json!({"action":"read","source":"doc","start":1,"end":1}).to_string()),
            planner_body(&malformed),
            planner_body(&malformed),
            closing_reply,
        ];
        let (url, requests) = scripted_gateway(replies).await;
        let configured = profile(&format!("{url}/v1"))?;
        let stored = secrets(configured.clone());
        let (_, mut run, _grant) = fixture(&dir, None, 4)?;

        let mut drive = gateway_drive(&configured, &stored);
        assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "read");
        run.step(&dir, "read", &mut Drive::default()).await?;

        let mut drive = gateway_drive(&configured, &stored);
        let result = run.step(&dir, "plan", &mut drive).await?;
        let terminal = result["terminal"].as_str().unwrap_or("");
        assert!(
            terminal == "unresolved" || terminal == "partial",
            "{category}: {result}"
        );
        assert_eq!(run.spent, 4, "{category}");
        assert_eq!(run.authorize(&dir)?.budget, 4, "{category}");
        assert!(run.pending.is_none(), "{category}");
        assert!(run.stopped.is_none(), "{category}");
        let delivery = run.delivery.as_ref().context("missing budget delivery")?;
        assert_eq!(delivery["findings"], json!([]), "{category}");
        assert_eq!(
            delivery["gaps"][0],
            "research budget exhausted before a verified conclusion",
            "{category}"
        );
        let status = run.status(&run.authorize(&dir)?)?;
        assert!(status.to_string().contains("\"findings\":[]"), "{category}");

        let actions: Vec<_> = run
            .actions
            .iter()
            .filter(|entry| entry["result"].is_object())
            .collect();
        assert_eq!(actions.len(), 1, "{category}");
        assert_eq!(actions[0]["action"]["action"], "read", "{category}");
        assert!(
            run.actions.iter().all(|entry| {
                entry["action"]["action"] != "search" && entry["action"]["action"] != "judge"
            }),
            "{category}"
        );

        let captured = requests.lock().unwrap().clone();
        assert_eq!(captured.len(), 4, "{category}");
        assert!(captured
            .iter()
            .all(|request| request.path == "/v1/chat/completions"));
        assert_eq!(
            captured
                .iter()
                .filter(|request| request.body["model"] == "h200/qwen")
                .count(),
            4,
            "{category}"
        );
        let closing_receipts: Vec<_> = run
            .receipts
            .iter()
            .filter(|receipt| receipt["event"] == "finish_only")
            .collect();
        assert_eq!(closing_receipts.len(), 1, "{category}");
        assert_eq!(closing_receipts[0]["accepted"], false, "{category}");
        assert_eq!(closing_receipts[0]["category"], category, "{category}");
        assert_eq!(
            run.receipts
                .iter()
                .filter(|receipt| {
                    receipt["event"] == "request" && receipt["mode"] == "finish_only"
                })
                .count(),
            1,
            "{category}"
        );
        assert_eq!(
            run.receipts
                .iter()
                .filter(|receipt| receipt["event"] == "budget_exhausted")
                .count(),
            1,
            "{category}"
        );
        for text in [
            serde_json::to_string(&run)?,
            serde_json::to_string(&run.receipts)?,
            serde_json::to_string(&run.actions)?,
            serde_json::to_string(&status)?,
            captured.last().unwrap().body.to_string(),
        ] {
            assert!(!text.contains(sentinel), "{category} leaked private sentinel");
        }

        let saved = serde_json::to_vec(&run)?;
        let mut restored: Run = serde_json::from_slice(&saved)?;
        let mut drive = gateway_drive(&configured, &stored);
        let repeated = restored.step(&dir, "plan", &mut drive).await?;
        assert_eq!(repeated["terminal"], terminal, "{category}");
        assert_eq!(restored.delivery, run.delivery, "{category}");
        assert_eq!(restored.spent, 4, "{category}");
        assert_eq!(requests.lock().unwrap().len(), 4, "{category}");
        assert_eq!(
            restored
                .receipts
                .iter()
                .filter(|receipt| receipt["event"] == "finish_only")
                .count(),
            1,
            "{category}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn closing_failure_keeps_rejected_search_gap() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let long = "x".repeat(300);
    let replies = vec![
        planner_body(&json!({"action":"search","source":"doc","query":long}).to_string()),
        planner_body(&json!({"secret":"bad closing"}).to_string()),
    ];
    let (url, requests) = scripted_gateway(replies).await;
    let configured = profile(&format!("{url}/v1"))?;
    let stored = secrets(configured.clone());
    let (_, mut run, _grant) = fixture(&dir, None, 2)?;
    let mut drive = gateway_drive(&configured, &stored);
    assert_eq!(
        run.step(&dir, "plan", &mut drive).await?["action"],
        "search"
    );
    let result = run.step(&dir, "search", &mut drive).await?;
    assert_eq!(result["terminal"], "unresolved");
    assert_eq!(run.spent, 2);
    let gap = run.actions[0]["gap"]
        .as_str()
        .context("missing search gap")?;
    let delivery = run.delivery.as_ref().context("missing budget delivery")?;
    assert_eq!(
        delivery["gaps"],
        json!([
            "research budget exhausted before a verified conclusion",
            gap
        ])
    );
    let contexts: Vec<Value> = requests
        .lock()
        .unwrap()
        .iter()
        .filter(|request| request.path == "/v1/chat/completions")
        .map(|request| {
            serde_json::from_str(request.body["messages"][1]["content"].as_str().unwrap()).unwrap()
        })
        .collect();
    assert_eq!(contexts.len(), 2);
    assert_eq!(contexts[1]["remaining_actions"], 0);
    assert_eq!(contexts[1]["gaps"][0], gap);
    assert_eq!(
        contexts[1]["history"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["rejected"],
        "search"
    );
    Ok(())
}

#[tokio::test]
async fn conflicting_finding_with_counterexamples_requires_judgment() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, mut run, _grant) = fixture(&dir, None, 10)?;
    fs::write(dir.join("manual"), "public line one\npublic contrary line")?;
    let finding = json!({
        "claim": "public line one",
        "conditions": "documented",
        "support": [{"reference": "doc@1-2", "quote": "public line one"}],
        "counterexamples": [{"reference": "doc@1-2", "quote": "public contrary line"}]
    });
    let replies = vec![
        planner_body(&json!({"action":"read","source":"doc","start":1,"end":2}).to_string()),
        planner_body(&json!({"action":"finish","findings":[finding],"gaps":[]}).to_string()),
        planner_body(
            &json!({"action":"judge","claim":"public line one",
                "question":"Does the cited line support the claim despite the contrary line?",
                "cite":{"reference":"doc@1-2","quote":"public line one"}})
                .to_string(),
        ),
        planner_body(&json!({"action":"finish","findings":[finding],"gaps":[]}).to_string()),
    ];
    let (url, requests) = scripted_gateway(replies).await;
    let configured = profile(&format!("{url}/v1"))?;
    let stored = secrets(configured.clone());

    let mut drive = gateway_drive(&configured, &stored);
    assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "read");
    run.step(&dir, "read", &mut Drive::default()).await?;
    let mut drive = gateway_drive(&configured, &stored);
    assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "finish");
    let rejected = run.step(&dir, "finish", &mut Drive::default()).await?;
    assert!(rejected["terminal"].is_null(), "{rejected}");
    assert!(run.delivery.is_none(), "conflicting finding was delivered unjudged");
    let entry = run.actions.last().context("missing finish rejection")?;
    assert_eq!(entry["rejected"], "finish");
    assert!(entry["gap"].as_str().unwrap().contains("group/decision"), "{entry}");
    assert_eq!(
        requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.path == "/v1/systemone")
            .count(),
        0
    );
    Ok(())
}

#[tokio::test]
async fn required_judgment_rejects_unjudged_finish_and_feeds_decision_back() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, mut run, _grant) = fixture_with_policy(&dir, None, 10, Some("required"))?;
    let finding = json!({
        "claim": "public line one",
        "conditions": "documented",
        "support": [{"reference": "doc@1-1", "quote": "public line one"}],
        "counterexamples": []
    });
    let judge = json!({"action":"judge","claim":"public line one",
        "question":"Does the cited line support the claim?",
        "cite":{"reference":"doc@1-1","quote":"public line one"}});
    let replies = vec![
        planner_body(&json!({"action":"search","source":"doc","query":"public"}).to_string()),
        planner_body(&json!({"action":"read","source":"doc","start":1,"end":1}).to_string()),
        planner_body(&json!({"action":"finish","findings":[finding],"gaps":[]}).to_string()),
        planner_body(&judge.to_string()),
        planner_body(&json!({"action":"finish","findings":[finding],"gaps":[]}).to_string()),
    ];
    let (url, requests) = scripted_decision_gateway(
        replies,
        vec![(200, decision_scores(0.9, 0.8, 0.1, 0.2))],
    )
    .await;
    let configured = profile(&format!("{url}/v1"))?;
    let stored = secrets(configured.clone());

    for expected in ["search", "read"] {
        let mut drive = gateway_drive(&configured, &stored);
        assert_eq!(
            run.step(&dir, "plan", &mut drive).await?["action"],
            expected
        );
        run.step(&dir, expected, &mut Drive::default()).await?;
    }
    let mut drive = gateway_drive(&configured, &stored);
    assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "finish");
    assert_eq!(run.spent, 5);
    let rejected = run.step(&dir, "finish", &mut Drive::default()).await?;
    assert!(rejected["terminal"].is_null(), "{rejected}");
    assert!(run.delivery.is_none(), "unjudged finding was delivered");
    let feedback = run.actions.last().context("missing finish rejection")?;
    assert_eq!(feedback["rejected"], "finish");
    let gap = feedback["gap"].as_str().context("missing feedback")?;
    assert!(gap.contains("group/decision") && gap.contains("judge"), "{gap}");

    let mut drive = gateway_drive(&configured, &stored);
    assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "judge");
    assert_eq!(run.spent, 6);
    let judged = run
        .step(&dir, "judge", &mut gateway_drive(&configured, &stored))
        .await?;
    assert_eq!(judged["waiting"], false);
    assert!(judged["terminal"].is_null());
    assert_eq!(run.spent, 7);
    let mid = run.status(&run.authorize(&dir)?)?;
    assert!(mid.get("delivery").is_none());
    assert_eq!(mid["judgments"][0]["verdict"], "accepted");
    assert_eq!(mid["judgments"][0]["result"]["supports"], 0.8);

    let mut drive = gateway_drive(&configured, &stored);
    assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "finish");
    assert_eq!(run.spent, 8);
    let finished = run.step(&dir, "finish", &mut Drive::default()).await?;
    assert_eq!(finished["terminal"], "delivered");
    let status = run.status(&run.authorize(&dir)?)?;
    assert_eq!(status["outcome"], "delivered");
    assert_eq!(status["spent"], 8);
    assert_eq!(
        status["delivery"]["findings"][0]["support"][0]["quote"],
        "public line one"
    );
    let judgment = &status["judgments"][0];
    assert_eq!(judgment["claim"], "public line one");
    assert_eq!(
        judgment["question"],
        "Does the cited line support the claim?"
    );
    assert_eq!(judgment["cite"]["reference"], "doc@1-1");
    assert_eq!(judgment["result"]["relevant"], 0.9);
    assert_eq!(judgment["result"]["supports"], 0.8);
    assert_eq!(judgment["verdict"], "accepted");
    assert_eq!(judgment["accepted"], true);
    assert_eq!(judgment["adopted_findings"], json!([0]));
    assert!(serde_json::to_vec(&status["delivery"])?.len() <= 12288);
    assert!(serde_json::to_vec(&status["judgments"])?.len() <= 12288);
    assert!(!status.to_string().contains("private line two"));

    let captured = requests.lock().unwrap().clone();
    let chats: Vec<_> = captured
        .iter()
        .filter(|request| request.path == "/v1/chat/completions")
        .collect();
    let decisions: Vec<_> = captured
        .iter()
        .filter(|request| request.path == "/v1/systemone")
        .collect();
    assert_eq!(chats.len(), 5);
    assert_eq!(decisions.len(), 1);
    let decision = decisions[0];
    assert_eq!(decision.body["model"], "group/decision");
    assert_eq!(
        decision.body["state"]["target"]["claim"],
        "public line one"
    );
    assert_eq!(
        decision.body["state"]["target"]["question"],
        "Does the cited line support the claim?"
    );
    assert_eq!(
        decision.body["state"]["evidence"]["doc@1-1"]["text"],
        "public line one"
    );
    assert!(!decision.body.to_string().contains("private line two"));
    for key in ["relevant", "supports", "contradicts", "insufficient"] {
        assert_eq!(decision.body["questions"][key]["type"], "noul");
        assert!(decision.body["questions"][key]["criteria"]["true"].is_string());
        assert!(decision.body["questions"][key]["criteria"]["false"].is_string());
    }
    let before_judge: Value = serde_json::from_str(
        chats[3].body["messages"][1]["content"]
            .as_str()
            .context("missing planner context")?,
    )?;
    assert_eq!(before_judge["decision_policy"], "required");
    assert_eq!(
        before_judge["history"].as_array().unwrap().last().unwrap()["rejected"],
        "finish"
    );
    let after_judge: Value = serde_json::from_str(
        chats[4].body["messages"][1]["content"]
            .as_str()
            .context("missing planner context")?,
    )?;
    assert_eq!(after_judge["decision_policy"], "required");
    assert_eq!(after_judge["judgments"][0]["result"]["supports"], 0.8);
    assert_eq!(after_judge["judgments"][0]["verdict"], "accepted");
    assert_eq!(after_judge["judgments"][0]["reference"], "doc@1-1");
    for request in &captured {
        assert!(!request.body.to_string().contains(SYNTHETIC_KEY));
    }
    let requests_by_role: Vec<_> = run
        .receipts
        .iter()
        .filter(|receipt| receipt["event"] == "request")
        .map(|receipt| receipt["role"].as_str().unwrap())
        .collect();
    assert_eq!(
        requests_by_role,
        vec![
            "planner", "planner", "planner", "planner", "decision", "planner"
        ]
    );
    assert_eq!(
        run.receipts
            .iter()
            .filter(|receipt| receipt["event"] == "completed")
            .count(),
        6
    );
    Ok(())
}

#[tokio::test]
async fn rejected_judgments_never_support_findings_and_keep_evidence_and_gaps() -> Result<()> {
    let cases = [
        ("contradicted", 0.9, 0.2, 0.9, 0.1, "contradicted"),
        ("insufficient", 0.9, 0.4, 0.1, 0.9, "insufficient"),
        ("irrelevant", 0.1, 0.9, 0.1, 0.1, "irrelevant"),
        ("unsupported", 0.9, 0.4, 0.1, 0.2, "unsupported"),
        ("undetermined", 0.9, 0.45, 0.45, 0.45, "unsupported"),
    ];
    for (label, relevant, supports, contradicts, insufficient, verdict) in cases {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let (_, mut run, _grant) = fixture_with_policy(&dir, None, 12, Some("required"))?;
        let finding = json!({
            "claim": "public line one",
            "conditions": "documented",
            "support": [{"reference": "doc@1-1", "quote": "public line one"}],
            "counterexamples": []
        });
        let gap = format!("group/decision did not support claim: {verdict}");
        let replies = vec![
            planner_body(&json!({"action":"read","source":"doc","start":1,"end":1}).to_string()),
            planner_body(
                &json!({"action":"judge","claim":"public line one",
                    "question":"Does the cited line support the claim?",
                    "cite":{"reference":"doc@1-1","quote":"public line one"}})
                    .to_string(),
            ),
            planner_body(&json!({"action":"finish","findings":[finding],"gaps":[]}).to_string()),
            planner_body(&json!({"action":"finish","findings":[],"gaps":[gap]}).to_string()),
        ];
        let (url, requests) = scripted_decision_gateway(
            replies,
            vec![(
                200,
                decision_scores(relevant, supports, contradicts, insufficient),
            )],
        )
        .await;
        let configured = profile(&format!("{url}/v1"))?;
        let stored = secrets(configured.clone());
        let mut drive = gateway_drive(&configured, &stored);
        assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "read");
        run.step(&dir, "read", &mut Drive::default()).await?;
        let mut drive = gateway_drive(&configured, &stored);
        assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "judge");
        run.step(&dir, "judge", &mut gateway_drive(&configured, &stored))
            .await?;
        assert_eq!(run.spent, 4);
        let mut drive = gateway_drive(&configured, &stored);
        assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "finish");
        let rejected = run.step(&dir, "finish", &mut Drive::default()).await?;
        assert!(rejected["terminal"].is_null(), "{label}: {rejected}");
        assert!(run.delivery.is_none(), "{label} was delivered");
        let feedback = run.actions.last().context("missing finish rejection")?;
        assert_eq!(feedback["rejected"], "finish", "{label}");
        let reason = feedback["gap"].as_str().context("missing gap")?;
        assert!(reason.contains(verdict), "{label}: {reason}");

        let mut drive = gateway_drive(&configured, &stored);
        assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "finish");
        let gap_finish = run.step(&dir, "finish", &mut Drive::default()).await?;
        assert_eq!(gap_finish["terminal"], "unresolved", "{label}");
        assert_eq!(run.spent, 6, "{label}");
        let status = run.status(&run.authorize(&dir)?)?;
        assert_eq!(status["outcome"], "partial", "{label}");
        assert_eq!(status["delivery"]["findings"], json!([]), "{label}");
        assert_eq!(status["delivery"]["gaps"], json!([gap]), "{label}");
        assert_eq!(
            status["partial"]["evidence"][0]["reference"],
            "doc@1-1",
            "{label}"
        );
        assert_eq!(status["partial"]["assessments"].as_array().unwrap().len(), 1);
        let judgment = &status["judgments"][0];
        assert_eq!(judgment["verdict"], verdict, "{label}");
        assert_eq!(judgment["accepted"], false, "{label}");
        assert_eq!(judgment["adopted_findings"], json!([]), "{label}");
        assert_eq!(judgment["result"]["relevant"], relevant, "{label}");
        assert_eq!(judgment["result"]["supports"], supports, "{label}");
        assert_eq!(judgment["result"]["contradicts"], contradicts, "{label}");
        assert_eq!(judgment["result"]["insufficient"], insufficient, "{label}");
        assert_eq!(
            requests
                .lock()
                .unwrap()
                .iter()
                .filter(|request| request.path == "/v1/systemone")
                .count(),
            1,
            "{label}"
        );
        assert!(!status.to_string().contains("private line two"), "{label}");
    }
    Ok(())
}

#[tokio::test]
async fn invalid_decision_replies_and_authorization_never_deliver() -> Result<()> {
    let sentinel = "synthetic-decision-private-sentinel-a4b2";
    let cases = vec![
        (
            "missing answers",
            (200u16, json!({"model":"served-decision-model","secret":sentinel}).to_string()),
            "invalid judgment",
        ),
        (
            "missing contradict key",
            (
                200,
                json!({"model":"served-decision-model","secret":sentinel,"answers":{
                    "relevant":{"noul":0.9},"supports":{"noul":0.8},"insufficient":{"noul":0.1}}})
                .to_string(),
            ),
            "invalid judgment",
        ),
        (
            "out of range",
            (
                200,
                json!({"model":"served-decision-model","answers":{
                    "relevant":{"noul":0.9},"supports":{"noul":1.2},
                    "contradicts":{"noul":0.1},"insufficient":{"noul":0.1}}})
                .to_string(),
            ),
            "invalid judgment",
        ),
        (
            "negative score",
            (
                200,
                json!({"model":"served-decision-model","answers":{
                    "relevant":{"noul":-0.1},"supports":{"noul":0.8},
                    "contradicts":{"noul":0.1},"insufficient":{"noul":0.1}}})
                .to_string(),
            ),
            "invalid judgment",
        ),
        (
            "illegal model",
            (
                200,
                json!({"model":"group/decision","answers":{
                    "relevant":{"noul":0.9},"supports":{"noul":0.8},
                    "contradicts":{"noul":0.1},"insufficient":{"noul":0.1}}})
                .to_string(),
            ),
            "unattributed decision",
        ),
        (
            "empty model",
            (
                200,
                json!({"model":"  ","answers":{
                    "relevant":{"noul":0.9},"supports":{"noul":0.8},
                    "contradicts":{"noul":0.1},"insufficient":{"noul":0.1}}})
                .to_string(),
            ),
            "missing served model",
        ),
        (
            "non json",
            (200, format!("not json {sentinel}")),
            "line 1",
        ),
        (
            "unauthorized 401",
            (401, json!({"error":{"message":format!("denied {sentinel}")}}).to_string()),
            "authorization denied",
        ),
        (
            "forbidden 403",
            (403, json!({"error":{"message":format!("denied {sentinel}")}}).to_string()),
            "authorization denied",
        ),
    ];
    for (label, decision_reply, expected) in cases {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let (_, mut run, _grant) = fixture_with_policy(&dir, None, 8, Some("required"))?;
        let replies = vec![
            planner_body(&json!({"action":"read","source":"doc","start":1,"end":1}).to_string()),
            planner_body(
                &json!({"action":"judge","claim":"public line one",
                    "question":"Does the cited line support the claim?",
                    "cite":{"reference":"doc@1-1","quote":"public line one"}})
                    .to_string(),
            ),
        ];
        let (url, requests) = scripted_decision_gateway(replies, vec![decision_reply]).await;
        let configured = profile(&format!("{url}/v1"))?;
        let stored = secrets(configured.clone());
        let mut drive = gateway_drive(&configured, &stored);
        assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "read");
        run.step(&dir, "read", &mut Drive::default()).await?;
        let mut drive = gateway_drive(&configured, &stored);
        assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "judge");
        let error = run
            .step(&dir, "judge", &mut gateway_drive(&configured, &stored))
            .await
            .expect_err(label)
            .to_string();
        assert!(error.contains(expected), "{label}: {error}");
        assert_eq!(run.spent, 4, "{label}");
        assert!(run.delivery.is_none(), "{label}");
        assert!(run.windows.contains_key("doc@1-1"), "{label}");
        assert!(run.actions.iter().all(|entry| entry["action"]["action"] != "judge"));
        assert!(!serde_json::to_string(&run)?.contains(sentinel), "{label}");
        assert_eq!(
            requests
                .lock()
                .unwrap()
                .iter()
                .filter(|request| request.path == "/v1/systemone")
                .count(),
            1,
            "{label}"
        );
        run.stopped = Some(error.clone());
        let status = run.status(&run.authorize(&dir)?)?;
        assert_eq!(status["stopped"], error, "{label}");
        assert!(status.get("delivery").is_none(), "{label}");
        assert_eq!(status["outcome"], "partial", "{label}");
        assert_eq!(status["partial"]["evidence"][0]["reference"], "doc@1-1", "{label}");
        assert!(status.get("judgments").is_none(), "{label}");
        assert!(!status.to_string().contains(sentinel), "{label}");
    }
    Ok(())
}

#[tokio::test]
async fn decision_temporary_outage_and_timeout_wait_for_host_without_delivery() -> Result<()> {
    for (label, status_code, body, reason) in [
        (
            "service unavailable",
            503u16,
            json!({"error":{"code":"service_unavailable"}}).to_string(),
            "service unavailable",
        ),
        (
            "overloaded",
            503,
            json!({"error":{"code":"overloaded"}}).to_string(),
            "service unavailable",
        ),
    ] {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let (_, mut run, _grant) = fixture_with_policy(&dir, None, 8, Some("required"))?;
        let replies = vec![
            planner_body(&json!({"action":"read","source":"doc","start":1,"end":1}).to_string()),
            planner_body(
                &json!({"action":"judge","claim":"public line one",
                    "question":"Does the cited line support the claim?",
                    "cite":{"reference":"doc@1-1","quote":"public line one"}})
                    .to_string(),
            ),
        ];
        let (url, _) =
            scripted_decision_gateway(replies, vec![(status_code, body)]).await;
        let configured = profile(&format!("{url}/v1"))?;
        let stored = secrets(configured.clone());
        let mut drive = gateway_drive(&configured, &stored);
        assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "read");
        run.step(&dir, "read", &mut Drive::default()).await?;
        let mut drive = gateway_drive(&configured, &stored);
        assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "judge");
        let judged = run
            .step(&dir, "judge", &mut gateway_drive(&configured, &stored))
            .await?;
        assert_eq!(judged["waiting"], true, "{label}");
        assert!(judged["terminal"].is_null(), "{label}");
        assert_eq!(run.spent, 4, "{label}");
        assert!(run.delivery.is_none(), "{label}");
        let status = run.status(&run.authorize(&dir)?)?;
        assert_eq!(status["waiting_for_host"]["role"], "decision", "{label}");
        assert_eq!(status["waiting_for_host"]["accepted"], false, "{label}");
        assert!(status.get("delivery").is_none(), "{label}");
        assert_eq!(status["outcome"], "partial", "{label}");
        assert_eq!(status["partial"]["evidence"][0]["reference"], "doc@1-1", "{label}");
        assert!(status.get("judgments").is_none(), "{label}");
        let receipt = run
            .receipts
            .iter()
            .find(|receipt| receipt["event"] == "handoff_requested")
            .context("missing handoff receipt")?;
        assert_eq!(receipt["role"], "decision", "{label}");
        assert_eq!(receipt["reason"], reason, "{label}");
    }

    // Exercise the real request timeout path through Run::step with a short test timeout.
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, mut run, _grant) = fixture_with_policy(&dir, None, 8, Some("required"))?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let queue = Arc::new(Mutex::new(std::collections::VecDeque::from(vec![
        planner_body(&json!({"action":"read","source":"doc","start":1,"end":1}).to_string()),
        planner_body(
            &json!({"action":"judge","claim":"public line one",
                "question":"Does the cited line support the claim?",
                "cite":{"reference":"doc@1-1","quote":"public line one"}})
                .to_string(),
        ),
    ])));
    let hits = Arc::new(Mutex::new(Vec::new()));
    let log = hits.clone();
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let queue = queue.clone();
            let log = log.clone();
            tokio::spawn(async move {
                let Some((path, headers, bytes)) = read_request(&mut socket).await else {
                    return;
                };
                let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                log.lock().unwrap().push(Captured {
                    path: path.clone(),
                    headers,
                    body,
                });
                if path == "/v1/systemone" {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    return;
                }
                let reply = queue.lock().unwrap().pop_front().unwrap().to_string();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    reply.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(reply.as_bytes()).await;
            });
        }
    });
    let configured = profile(&format!("{url}/v1"))?;
    let stored = secrets(configured.clone());
    let mut drive = gateway_drive(&configured, &stored);
    assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "read");
    run.step(&dir, "read", &mut Drive::default()).await?;
    let mut drive = gateway_drive(&configured, &stored);
    assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "judge");
    let judged = run
        .step(
            &dir,
            "judge",
            &mut gateway_drive_timeout(&configured, &stored, std::time::Duration::from_millis(150)),
        )
        .await?;
    assert_eq!(judged["waiting"], true);
    assert!(judged["terminal"].is_null());
    assert_eq!(run.spent, 4);
    assert!(run.delivery.is_none());
    let status = run.status(&run.authorize(&dir)?)?;
    assert_eq!(status["waiting_for_host"]["role"], "decision");
    assert!(status.get("delivery").is_none());
    assert_eq!(status["partial"]["evidence"][0]["reference"], "doc@1-1");
    assert!(status.get("judgments").is_none());
    let receipt = run
        .receipts
        .iter()
        .find(|receipt| receipt["event"] == "handoff_requested")
        .context("missing timeout handoff receipt")?;
    assert_eq!(receipt["role"], "decision");
    assert_eq!(receipt["reason"], "timeout");
    assert!(hits
        .lock()
        .unwrap()
        .iter()
        .any(|request| request.path == "/v1/systemone"));
    server.abort();
    Ok(())
}

#[tokio::test]
async fn required_judgment_fails_closed_when_budget_is_exhausted() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, mut run, _grant) = fixture_with_policy(&dir, None, 3, Some("required"))?;
    let finding = json!({
        "claim": "public line one",
        "conditions": "documented",
        "support": [{"reference": "doc@1-1", "quote": "public line one"}],
        "counterexamples": []
    });
    let replies = vec![
        planner_body(&json!({"action":"read","source":"doc","start":1,"end":1}).to_string()),
        planner_body(&json!({"action":"finish","findings":[finding],"gaps":[]}).to_string()),
        planner_body(&json!({"action":"finish","findings":[finding],"gaps":[]}).to_string()),
    ];
    let (url, requests) = scripted_decision_gateway(replies, vec![]).await;
    let configured = profile(&format!("{url}/v1"))?;
    let stored = secrets(configured.clone());
    let mut drive = gateway_drive(&configured, &stored);
    assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "read");
    run.step(&dir, "read", &mut Drive::default()).await?;
    let mut drive = gateway_drive(&configured, &stored);
    assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "finish");
    let result = run
        .step(&dir, "finish", &mut gateway_drive(&configured, &stored))
        .await?;
    assert_eq!(result["terminal"], "unresolved");
    assert_eq!(run.spent, 3);
    assert!(run.stopped.is_none());
    assert!(run.delivery.is_some());
    let status = run.status(&run.authorize(&dir)?)?;
    assert_eq!(status["outcome"], "partial");
    assert_eq!(status["spent"], 3);
    assert_eq!(status["delivery"]["findings"], json!([]));
    assert_eq!(
        status["delivery"]["gaps"][0],
        "research budget exhausted before a verified conclusion"
    );
    assert!(status.get("judgments").is_none());
    assert_eq!(status["partial"]["evidence"][0]["reference"], "doc@1-1");
    let closing: Vec<_> = run
        .receipts
        .iter()
        .filter(|receipt| receipt["event"] == "finish_only")
        .collect();
    assert_eq!(closing.len(), 1);
    assert_eq!(closing[0]["accepted"], false);
    assert_eq!(closing[0]["category"], "finish_judgment_required");
    assert_eq!(
        requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.path == "/v1/systemone")
            .count(),
        0
    );
    assert_eq!(
        requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.path == "/v1/chat/completions")
            .count(),
        3
    );
    Ok(())
}

#[tokio::test]
async fn optional_policy_simple_lookup_keeps_zero_decision_calls() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, mut run, _grant) = fixture(&dir, None, 6)?;
    let finding = json!({
        "claim": "public line one",
        "conditions": "documented",
        "support": [{"reference": "doc@1-1", "quote": "public line one"}],
        "counterexamples": []
    });
    let replies = vec![
        planner_body(&json!({"action":"search","source":"doc","query":"public"}).to_string()),
        planner_body(&json!({"action":"read","source":"doc","start":1,"end":1}).to_string()),
        planner_body(&json!({"action":"finish","findings":[finding],"gaps":[]}).to_string()),
    ];
    let (url, requests) = scripted_decision_gateway(replies, vec![]).await;
    let configured = profile(&format!("{url}/v1"))?;
    let stored = secrets(configured.clone());
    for expected in ["search", "read", "finish"] {
        let mut drive = gateway_drive(&configured, &stored);
        assert_eq!(
            run.step(&dir, "plan", &mut drive).await?["action"],
            expected
        );
        let done = run.step(&dir, expected, &mut Drive::default()).await?;
        if expected == "finish" {
            assert_eq!(done["terminal"], "delivered");
        }
    }
    let status = run.status(&run.authorize(&dir)?)?;
    assert_eq!(status["outcome"], "delivered");
    assert_eq!(status["spent"], 5);
    assert!(status.get("judgments").is_none());
    let captured = requests.lock().unwrap().clone();
    assert_eq!(captured.len(), 3);
    assert!(captured
        .iter()
        .all(|request| request.path == "/v1/chat/completions"));
    Ok(())
}

#[tokio::test]
async fn card_selection_fail_open_local_never_counts_as_judgment() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, mut run, _grant) = fixture_with_policy(&dir, None, 6, Some("required"))?;
    run.selection = json!({
        "provider": "fail_open_local",
        "selected": ["card-1"],
        "guidance": [{"id": "card-1", "summary": "review evidence"}]
    });
    let finding = json!({
        "claim": "public line one",
        "conditions": "documented",
        "support": [{"reference": "doc@1-1", "quote": "public line one"}],
        "counterexamples": []
    });
    let replies = vec![
        planner_body(&json!({"action":"read","source":"doc","start":1,"end":1}).to_string()),
        planner_body(&json!({"action":"finish","findings":[finding],"gaps":[]}).to_string()),
    ];
    let (url, requests) = scripted_decision_gateway(replies, vec![]).await;
    let configured = profile(&format!("{url}/v1"))?;
    let stored = secrets(configured.clone());
    let mut drive = gateway_drive(&configured, &stored);
    assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "read");
    run.step(&dir, "read", &mut Drive::default()).await?;
    let mut drive = gateway_drive(&configured, &stored);
    assert_eq!(run.step(&dir, "plan", &mut drive).await?["action"], "finish");
    let rejected = run.step(&dir, "finish", &mut Drive::default()).await?;
    assert!(rejected["terminal"].is_null());
    assert!(run.delivery.is_none());
    let feedback = run.actions.last().context("missing finish rejection")?;
    assert_eq!(feedback["rejected"], "finish");
    assert!(feedback["gap"].as_str().unwrap().contains("group/decision"));
    assert_eq!(run.selection["provider"], "fail_open_local");
    let status = run.status(&run.authorize(&dir)?)?;
    assert!(status.get("judgments").is_none());
    assert_eq!(
        requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.path == "/v1/systemone")
            .count(),
        0
    );
    Ok(())
}

#[test]
fn decision_policy_validation_and_prompt_block_report() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let marker = "sometimes-sentinel-9d3e";
    let error = fixture_with_policy(&dir, None, 4, Some(marker))
        .err()
        .context("invalid decision_policy accepted")?
        .to_string();
    assert!(error.contains("invalid research grant"), "{error}");
    assert!(!error.contains(marker), "{error}");

    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, optional_run, optional_grant) = fixture(&dir, None, 4)?;
    let optional = Role::Planner.request(&optional_run, &optional_grant)?;
    let optional_ctx: Value = serde_json::from_str(
        optional["messages"][1]["content"].as_str().unwrap(),
    )?;
    assert_eq!(optional_ctx["decision_policy"], "optional");
    let system = optional["messages"][0]["content"].as_str().unwrap();
    assert!(system.contains("decision_policy to required"), "{system}");
    assert!(system.contains("counterexamples"), "{system}");
    assert!(system.contains("0.5"), "{system}");
    assert!(system.contains("optional"), "{system}");
    assert!(system.contains("not every turn"), "{system}");
    assert!(system.contains("group/decision"), "{system}");
    assert!(system.contains("never replaces original-quote citation verification"), "{system}");
    assert!(system.contains("not a vote"), "{system}");

    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, required_run, required_grant) = fixture_with_policy(&dir, None, 4, Some("required"))?;
    let required = Role::Planner.request(&required_run, &required_grant)?;
    let required_ctx: Value = serde_json::from_str(
        required["messages"][1]["content"].as_str().unwrap(),
    )?;
    assert_eq!(required_ctx["decision_policy"], "required");
    Ok(())
}

#[tokio::test]
async fn legacy_op_ref_for_names_keeps_existing_credential_and_concealed_fallback() -> Result<()>
{
    let configured = profile_with_ref(
        "https://gateway.example.invalid/v1",
        "op://WRRVault/itemWRRMagpie/missing-field",
    )?;
    let stored = secrets_with_fields(
        configured,
        vec![
            field("credential", "credential", "CONCEALED", json!("legacy-credential-value")),
            field("other_hidden", "Other Hidden", "CONCEALED", json!("other-hidden-value")),
        ],
    );
    assert_eq!(
        stored.get_op_ref_for_names(&["MAGPIE_API_KEY"]).await?,
        "legacy-credential-value"
    );

    let configured = profile_with_ref(
        "https://gateway.example.invalid/v1",
        "op://WRRVault/itemWRRMagpie/missing-field",
    )?;
    let stored = secrets_with_fields(
        configured,
        vec![field(
            "first_hidden",
            "First Hidden",
            "CONCEALED",
            json!("first-concealed-value"),
        )],
    );
    assert_eq!(
        stored.get_op_ref_for_names(&["MAGPIE_API_KEY"]).await?,
        "first-concealed-value"
    );

    let configured =
        profile_with_ref("https://gateway.example.invalid/v1", "op://WRRVault/itemWRRMagpie")?;
    let stored = secrets_with_fields(
        configured,
        vec![field(
            "credential",
            "credential",
            "CONCEALED",
            json!("missing-suffix-credential"),
        )],
    );
    assert_eq!(
        stored.get_op_ref_for_names(&["MAGPIE_API_KEY"]).await?,
        "missing-suffix-credential"
    );
    Ok(())
}
