//! Constrained loopback memory transport and independent curation approval.
use crate::{
    access,
    policy::{self, Policy},
    profile,
    session::atomic_write_bytes_mode_0600 as save,
    vfs::*,
};
use anyhow::{anyhow, bail, ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, time::Duration};

fn atom(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 160
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
fn request() -> Result<access::Request> {
    access::current().ok_or_else(|| anyhow!("missing_grant"))
}
fn authorize(write: bool) -> Result<Policy> {
    let a = request()?.auth;
    let p = policy::load()?.ok_or_else(|| anyhow!("missing_policy"))?;
    ensure!(
        a.bank_role == p.scope()? && a.subject_id == p.subject_id && a.caller_id == p.receiver,
        "memory_denied"
    );
    let m = p.memory.as_ref().ok_or_else(|| anyhow!("missing_memory"))?;
    ensure!(
        crate::sources::optional_local::HindsightAdapter::is_enabled()
            && !profile::is_source_disabled_in(
                &profile::load_profile().disabled_sources,
                "hindsight"
            )
            && !crate::channels::ChannelsManager::from_env_and_profile()
                .snapshot()
                .config
                .is_provider_disabled("hindsight"),
        "memory_disabled"
    );
    ensure!(
        atom(&m.bank)
            && !m.bank.eq_ignore_ascii_case("default")
            && !p.retired.iter().any(|b| b.eq_ignore_ascii_case(&m.bank))
            && m.bank == profile::resolved_hindsight_bank(),
        "bank_denied"
    );
    ensure!(
        m.role != policy::Role::Admin && (!write || (m.role.writable() && !access::restricted())),
        "role_denied"
    );
    ensure!(
        atom(&m.slot) && !m.slot.to_ascii_lowercase().contains("admin") && atom(&m.entity),
        "invalid_slot"
    );
    ensure!(
        m.endpoint == profile::resolved_hindsight_url(),
        "endpoint_denied"
    );
    let u = url::Url::parse(&m.endpoint).map_err(|_| anyhow!("endpoint_denied"))?;
    ensure!(
        u.scheme() == "http"
            && matches!(u.host(),Some(url::Host::Ipv4(ip)) if ip.is_loopback())
            && u.username().is_empty()
            && u.password().is_none()
            && u.path() == "/"
            && u.query().is_none()
            && u.fragment().is_none(),
        "endpoint_denied"
    );
    drop(access::output()?);
    Ok(p)
}
async fn send(p: &Policy, path: &str, body: Option<Value>) -> Result<Value> {
    let m = p.memory.as_ref().unwrap();
    let url = format!(
        "{}/v1/default/banks/{}/{}",
        m.endpoint.trim_end_matches('/'),
        m.bank,
        path
    );
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(1500))
        .build()?;
    let builder = match body {
        Some(v) => client.post(url).json(&v),
        None => client.get(url),
    };
    let (builder, token) = crate::sources::optional_local::memory_bearer(builder, m).await?;
    drop(access::output()?);
    let mut resp = builder
        .send()
        .await
        .map_err(|_| anyhow!("memory_offline"))?;
    ensure!(
        resp.status().is_success(),
        "memory_http_{}",
        resp.status().as_u16()
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| anyhow!("memory_offline"))? {
        ensure!(
            bytes.len() + chunk.len() <= 4 * 1024 * 1024,
            "memory_response_limit"
        );
        bytes.extend_from_slice(&chunk);
    }
    drop(access::output()?);
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid_memory_response"))?;
    fn echoes(v: &Value, t: &str) -> bool {
        match v {
            Value::Object(obj) => obj.iter().any(|(k, v)| k.contains(t) || echoes(v, t)),
            Value::Array(rows) => rows.iter().any(|r| echoes(r, t)),
            Value::String(s) => s.contains(t),
            _ => false,
        }
    }
    ensure!(!echoes(&value, &token), "invalid_memory_response");
    Ok(value)
}
pub async fn open(locator: &str) -> Result<()> {
    let p = authorize(false)?;
    ensure!(request()?.auth.allowed_tags.is_empty(), "tag_denied");
    let m = p.memory.as_ref().unwrap();
    let raw = locator
        .strip_prefix(&format!("hindsight://{}/", m.bank))
        .ok_or_else(|| anyhow!("bank_denied"))?;
    let path = if raw == "pages" {
        "pages/tree".into()
    } else if let Some(q) = raw.strip_prefix("pages?q=") {
        ensure!(!q.is_empty() && !q.contains(['&', '#']), "invalid_search");
        let kw = url::form_urlencoded::parse(format!("q={q}").as_bytes())
            .next()
            .unwrap()
            .1
            .into_owned();
        format!(
            "pages/search?{}",
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("q", &kw)
                .finish()
        )
    } else {
        match raw.split('/').collect::<Vec<_>>().as_slice() {
            ["mental-models"] => {}
            ["pages" | "mental-models", id] if atom(id) => {}
            _ => bail!("invalid_memory_locator"),
        };
        raw.into()
    };
    let value = send(&p, &path, None).await?;
    crate::delivery::emit(&format!("{value}\n"))
}
pub(crate) async fn recall(
    query: &str,
    tags: &[String],
    synthesize: bool,
) -> Result<(String, Value)> {
    let p = authorize(false)?;
    let a = request()?.auth;
    ensure!(
        a.allowed_tags.is_empty()
            || (!tags.is_empty() && tags.iter().all(|t| a.allowed_tags.contains(t))),
        "tag_denied"
    );
    let mut body = json!({"query":query,"budget":"low","max_tokens":1200});
    if !tags.is_empty() {
        body["tags"] = json!(tags);
        body["tags_match"] = json!("any_strict");
    }
    let v = send(
        &p,
        if synthesize {
            "reflect"
        } else {
            "memories/recall"
        },
        Some(body),
    )
    .await?;
    Ok((p.memory.unwrap().bank, v))
}

#[derive(clap::Args, Debug)]
pub struct Remember {
    text: Option<String>,
    #[arg(long,value_parser=["curated_fact","meeting_minutes","diary","preference","decision"])]
    kind: Option<String>,
    #[arg(long, value_delimiter = ',')]
    source_ref: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    tags: Vec<String>,
    #[arg(long)]
    document_id: Option<String>,
    #[arg(long)]
    wait: bool,
    #[arg(long, group = "review")]
    pending: bool,
    #[arg(long, group = "review")]
    approve: Option<String>,
    #[arg(long, group = "review")]
    reject: Option<String>,
}
#[derive(Serialize, Deserialize)]
struct Claim {
    subject_id: String,
    grant_generation: u64,
    bank: String,
    document_id: String,
    kind: String,
    text: String,
    tags: Vec<String>,
    source_ref: Vec<String>,
    taint: Taint,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    nonce: String,
    issued_at: i64,
    expires_at: i64,
    signature: Vec<u8>,
}
fn confirm(p: &Policy, id: &str, action: &str) -> Result<bool> {
    let Ok(raw) = std::env::var("WRR_HUMAN_INTENT") else {
        return Ok(false);
    };
    let Ok(t) = serde_json::from_str::<Intent>(&raw) else {
        return Ok(false);
    };
    let at = now();
    if !atom(&t.nonce)
        || t.issued_at > at
        || t.expires_at <= at
        || t.expires_at.saturating_sub(t.issued_at) > 60000
    {
        return Ok(false);
    }
    let msg = serde_json::to_vec(&(
        "wrr-intent-v1",
        action,
        id,
        p.scope()?,
        &t.nonce,
        t.issued_at,
        t.expires_at,
    ))?;
    if access::verify(&p.intent_key, &msg, &t.signature).is_err() {
        return Ok(false);
    }
    Ok(access::consume(&format!("intent/{}", t.nonce)).is_ok())
}
fn claim(args: Remember, p: &Policy) -> Result<(Claim, bool)> {
    let r = request()?;
    let a = &r.auth;
    let m = p.memory.as_ref().unwrap();
    let mut tags = args.tags;
    ensure!(tags.iter().all(|t| atom(t)), "invalid_tag");
    tags.push(format!("entity:{}", m.entity));
    tags.sort();
    tags.dedup();
    ensure!(
        a.allowed_tags.is_empty() || tags.iter().all(|t| a.allowed_tags.contains(t)),
        "tag_denied"
    );
    let text = args
        .text
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("missing_text"))?;
    let document_id = args
        .document_id
        .filter(|s| atom(s))
        .ok_or_else(|| anyhow!("missing_document_id"))?;
    let kind = args.kind.ok_or_else(|| anyhow!("missing_kind"))?;
    ensure!(
        !args.source_ref.is_empty() || matches!(kind.as_str(), "preference" | "decision"),
        "missing_source_ref"
    );
    let mut taint = Taint::default();
    let mut unsafe_source = false;
    for ptr in &args.source_ref {
        let b = r.store.provenance(a, ptr)?;
        let t = &b.doc.taint;
        unsafe_source |= t.injection
            || t.level != 2
            || !t.origins.contains("obsidian_qmd")
            || !t.parents.is_empty()
            || t.origins
                .iter()
                .any(|o| o != "obsidian_qmd" && o != &b.doc.source);
        taint.inherit(t);
        taint.parents.insert(ptr.clone());
    }
    taint.injection |= crate::decision::heuristic_judge::HeuristicJudge::is_prompt_injection(&text);
    unsafe_source |= taint.injection;
    Ok((
        Claim {
            subject_id: a.subject_id.clone(),
            grant_generation: a.grant_generation,
            bank: m.bank.clone(),
            document_id,
            kind,
            text,
            tags,
            source_ref: args.source_ref,
            taint,
        },
        unsafe_source,
    ))
}
pub async fn remember(args: Remember) -> Result<()> {
    let p = authorize(true)?;
    let r = request()?;
    let a = &r.auth;
    let wait = args.wait;
    let dir = r.store.session_dir(a)?.join("pending_curation");
    private_dir(&dir)?;
    if args.pending {
        let mut rows = vec![];
        for entry in fs::read_dir(&dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|s| s == "json") && !path.is_symlink() {
                let c: Claim = serde_json::from_slice(&fs::read(path)?)?;
                rows.push(json!({"id":digest(&serde_json::to_vec(&c)?),"claim":c}));
            }
        }
        return crate::delivery::emit(&format!("{}\n", json!(rows)));
    }
    let review = args.approve.clone().or_else(|| args.reject.clone());
    let (c, unsafe_source) = if let Some(id) = &review {
        ensure!(atom(id) && id.len() == 64, "invalid_id");
        let path = dir.join(format!("{id}.json"));
        ensure!(!path.is_symlink(), "invalid_path");
        let bytes = fs::read(&path)?;
        ensure!(digest(&bytes) == *id, "claim_changed");
        let c: Claim = serde_json::from_slice(&bytes)?;
        ensure!(
            c.subject_id == a.subject_id
                && c.grant_generation == a.grant_generation
                && c.bank == p.memory.as_ref().unwrap().bank,
            "scope_denied"
        );
        if args.reject.is_some() {
            ensure!(confirm(&p, id, "reject")?, "confirmation_required");
            r.store
                .guarded(a, "remember", || Ok(fs::remove_file(path)?))?;
            return crate::delivery::emit("rejected\n");
        }
        (c, false)
    } else {
        claim(args, &p)?
    };
    let bytes = serde_json::to_vec(&c)?;
    let id = digest(&bytes);
    let path = dir.join(format!("{id}.json"));
    if unsafe_source
        || !confirm(
            &p,
            &id,
            if review.is_some() {
                "approve"
            } else {
                "remember"
            },
        )?
    {
        if review.is_none() {
            r.store.guarded(a, "remember", || save(&path, &bytes))?;
        }
        bail!("confirmation_required pending_curation {id}");
    }
    let receipts = dir.parent().unwrap().join("retained");
    private_dir(&receipts)?;
    let key = digest(c.document_id.as_bytes());
    let _lock = crate::session::try_acquire_file_lock(&receipts.join(format!("{key}.lock")))?
        .ok_or_else(|| anyhow!("document_busy"))?;
    let receipt = receipts.join(key);
    let mut state = if receipt.try_exists()? {
        serde_json::from_slice(&fs::read(&receipt)?)?
    } else {
        Value::Null
    };
    if state["id"] != id {
        state = json!({"id":id,"operation_id":uuid::Uuid::new_v4().to_string(),"accepted":false,"completed":false});
        r.store.guarded(a, "remember", || {
            save(&receipt, &serde_json::to_vec(&state)?)
        })?;
    }
    if state["accepted"] != true {
        let body = json!({"async":true,"operation_id":state["operation_id"],"items":[{"content":c.text,"document_id":c.document_id,"update_mode":"replace","tags":c.tags,"context":c.kind,"metadata":{"provenance":serde_json::to_string(&c.source_ref)?,"taint":serde_json::to_string(&c.taint)?}}]});
        let v = send(&p, "memories", Some(body)).await?;
        ensure!(
            v["operation_id"] == state["operation_id"] && v["success"] == true,
            "operation_mismatch"
        );
        state["accepted"] = json!(true);
        r.store.guarded(a, "remember", || {
            save(&receipt, &serde_json::to_vec(&state)?)
        })?;
    }
    if wait && state["completed"] != true {
        let op = state["operation_id"]
            .as_str()
            .ok_or_else(|| anyhow!("missing_operation"))?;
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let v = send(&p, &format!("operations/{op}"), None).await?;
                ensure!(v["operation_id"].as_str() == Some(op), "operation_mismatch");
                match v["status"].as_str() {
                    Some("completed") => return Ok(()),
                    Some("pending" | "running" | "processing" | "queued") => {
                        tokio::time::sleep(Duration::from_millis(150)).await
                    }
                    _ => bail!("operation_failed"),
                }
            }
        })
        .await
        .map_err(|_| anyhow!("operation_timeout"))??;
        let doc = send(&p, &format!("documents/{}", c.document_id), None).await?;
        ensure!(
            doc["id"] == c.document_id
                && doc["bank_id"] == c.bank
                && doc["original_text"] == c.text
                && c.tags.iter().all(|t| doc["tags"]
                    .as_array()
                    .is_some_and(|tags| tags.iter().any(|tag| tag == t))),
            "readback_mismatch"
        );
        state["completed"] = json!(true);
        r.store.guarded(a, "remember", || {
            save(&receipt, &serde_json::to_vec(&state)?)
        })?;
    }
    if state["completed"] == true && path.try_exists()? {
        r.store
            .guarded(a, "remember", || Ok(fs::remove_file(path)?))?;
    }
    crate::delivery::emit(&format!("{state}\n"))
}
