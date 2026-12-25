use crate::session::{acquire_file_lock, cache_root};
use crate::types::{now_rfc3339, FaultClass};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationEvent {
    pub timestamp: String,
    pub channel: String,
    pub latency_ms: u64,
    pub ok: bool,
    pub fault_class: FaultClass,
    pub reason_code: String,
    pub error_summary: String,
}

pub fn operations_log_path() -> PathBuf {
    cache_root().join("operations.jsonl")
}

/// Unified error/log desensitization scrubber backed by `sanitize_feedback_text`.
pub fn sanitize_error_text(input: &str) -> String {
    sanitize_feedback_text(input)
}

/// Strict desensitization scrubber used by both `.cache/operations.jsonl` and `wrr feedback`.
/// Redacts API keys, Bearer headers, URL credentials/sensitive query+fragment params,
/// 1Password references/IDs, user/volume paths, LAN IPs, and Obsidian `.md` vault file names
/// so zero secrets or private info ever leak.
pub fn sanitize_feedback_text(input: &str) -> String {
    static RE_URL_CREDS: OnceLock<Regex> = OnceLock::new();
    static RE_AUTH_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_SK: OnceLock<Regex> = OnceLock::new();
    static RE_GH: OnceLock<Regex> = OnceLock::new();
    static RE_GOOGLE: OnceLock<Regex> = OnceLock::new();
    static RE_XAI: OnceLock<Regex> = OnceLock::new();
    static RE_LINEAR: OnceLock<Regex> = OnceLock::new();
    static RE_OPS: OnceLock<Regex> = OnceLock::new();
    static RE_OP_URI: OnceLock<Regex> = OnceLock::new();
    static RE_OP_ID_KV: OnceLock<Regex> = OnceLock::new();
    static RE_KV_SECRET: OnceLock<Regex> = OnceLock::new();
    static RE_USERS_PATH: OnceLock<Regex> = OnceLock::new();
    static RE_VOLUMES_PATH: OnceLock<Regex> = OnceLock::new();
    static RE_LAN_IP: OnceLock<Regex> = OnceLock::new();
    static RE_MD_FILE: OnceLock<Regex> = OnceLock::new();
    static RE_MONID: OnceLock<Regex> = OnceLock::new();
    static RE_SENSITIVE_PARAM: OnceLock<Regex> = OnceLock::new();

    let re_url_creds = RE_URL_CREDS.get_or_init(|| {
        Regex::new(r#"(?i)(https?://)[^\s/?#@'"\x22,;)]+@"#).unwrap()
    });
    let re_auth_bearer = RE_AUTH_BEARER.get_or_init(|| {
        Regex::new(r"(?i)Authorization\s*:\s*(?:Bearer|Basic|Token)\s+[^\s,;'\x22]+").unwrap()
    });
    let re_bearer =
        RE_BEARER.get_or_init(|| Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{6,}").unwrap());
    let re_sk = RE_SK.get_or_init(|| Regex::new(r"\bsk-[A-Za-z0-9_-]{8,}\b").unwrap());
    let re_gh = RE_GH.get_or_init(|| {
        Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{10,}\b|\bgithub_pat_[A-Za-z0-9_]{10,}\b")
            .unwrap()
    });
    let re_google = RE_GOOGLE.get_or_init(|| Regex::new(r"\bAIza[A-Za-z0-9_-]{12,}\b").unwrap());
    let re_xai = RE_XAI.get_or_init(|| Regex::new(r"\bxai-[A-Za-z0-9_-]{8,}\b").unwrap());
    let re_linear = RE_LINEAR.get_or_init(|| Regex::new(r"\blin_api_[A-Za-z0-9_-]{8,}\b").unwrap());
    let re_ops = RE_OPS.get_or_init(|| Regex::new(r"\bops_[A-Za-z0-9_-]{12,}\b").unwrap());
    let re_op_uri = RE_OP_URI.get_or_init(|| Regex::new(r#"\bop:[\\/]{2}[^\s'"`,;)]+"#).unwrap());
    let re_op_id_kv = RE_OP_ID_KV
        .get_or_init(|| Regex::new(r"(?i)\b(item|item_id|vault_item)\s*[=:]\s*[a-z2-7]{26}\b").unwrap());
    let re_sensitive_param = RE_SENSITIVE_PARAM.get_or_init(|| {
        Regex::new(
            r#"(?i)([?&#])(x-goog-api-key|x-api-key|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|xsec_token|xsec_source|secret[_-]?key|client_secret|authorization|signature|password|passwd|secret|token|cookie|auth|sig|pwd|key)=[^&#\s'"\x22,;)]+"#,
        )
        .unwrap()
    });
    let re_kv_secret = RE_KV_SECRET.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(x-goog-api-key|x-api-key|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|xsec_token|xsec_source|secret[_-]?key|client_secret|authorization|signature|password|passwd|secret|token|cookie|auth|sig|pwd|key)\s*[=:]\s*[^\s&#'"\x22,;)]+"#,
        )
        .unwrap()
    });
    let re_users = RE_USERS_PATH.get_or_init(|| {
        Regex::new(r"(?:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)").unwrap()
    });
    let re_volumes = RE_VOLUMES_PATH.get_or_init(|| Regex::new(r"/Volumes/[A-Za-z0-9._-]+").unwrap());
    let re_lan_ip = RE_LAN_IP.get_or_init(|| {
        Regex::new(r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
            .unwrap()
    });
    let re_md_file = RE_MD_FILE.get_or_init(|| Regex::new(r"[^\s/\\'\x22]+\.md\b").unwrap());
    let re_monid = RE_MONID.get_or_init(|| Regex::new(r"\bmonid_[A-Za-z0-9_-]{8,}\b").unwrap());

    let s = re_url_creds.replace_all(input, "${1}<REDACTED>@");
    let s = re_auth_bearer.replace_all(&s, "Authorization: <REDACTED>");
    let s = re_bearer.replace_all(&s, "Bearer <REDACTED>");
    let s = re_sk.replace_all(&s, "<REDACTED_KEY>");
    let s = re_gh.replace_all(&s, "<REDACTED_GH_TOKEN>");
    let s = re_google.replace_all(&s, "<REDACTED_GOOGLE_KEY>");
    let s = re_xai.replace_all(&s, "<REDACTED_XAI_KEY>");
    let s = re_linear.replace_all(&s, "<REDACTED_LINEAR_KEY>");
    let s = re_ops.replace_all(&s, "<REDACTED_OP_TOKEN>");
    let s = re_op_uri.replace_all(&s, "<REDACTED_1P_REF>");
    let s = re_op_id_kv.replace_all(&s, "$1=<REDACTED_OP_ID>");
    let s = re_sensitive_param.replace_all(&s, "$1$2=<REDACTED>");
    let s = re_kv_secret.replace_all(&s, "$1=<REDACTED>");
    let s = re_users.replace_all(&s, "<HOME>");
    let s = re_volumes.replace_all(&s, "<VOLUME>");
    let s = re_lan_ip.replace_all(&s, "<LAN_IP>");
    let s = re_md_file.replace_all(&s, "<NOTE.md>");
    let s = re_monid.replace_all(&s, "<REDACTED_MONID_KEY>");
    s.into_owned()
}

pub fn classify_error(err_text: &str) -> (FaultClass, String) {
    let low = err_text.to_ascii_lowercase();
    if low.contains("captcha_required") || low.contains("verification wall") {
        return (FaultClass::UpstreamDegraded, "captcha_required".to_string());
    }
    if low.contains("optional_unconfigured") || low.contains("not configured (optional)") {
        return (FaultClass::OptionalUnconfigured, "optional_unconfigured".to_string());
    }
    if low.contains("missing_config") || low.contains("missing ") || low.contains("not installed") {
        return (FaultClass::MissingConfig, "missing_config".to_string());
    }
    if low.contains("skipped:quota_exhausted") {
        return (FaultClass::UpstreamDegraded, "skipped:quota_exhausted".to_string());
    }
    if low.contains("skipped:breaker_open") {
        return (FaultClass::UpstreamDegraded, "skipped:breaker_open".to_string());
    }
    if low.contains("quota_exhausted")
        || low.contains("quota exhausted")
        || low.contains("http 402")
        || low.contains("status 402")
        || low.contains("http 432")
        || low.contains("status 432")
        || low.contains("payment required")
        || low.contains("credit limit")
        || low.contains("credits exhausted")
        || low.contains("usage limit exceeded")
        || low.contains("monthly quota")
        || low.contains("insufficient credits")
        || low.contains("insufficient balance")
        || (low.contains("432") && low.contains("quota"))
    {
        return (FaultClass::UpstreamDegraded, "quota_exhausted".to_string());
    }
    if low.contains("429") || low.contains("rate limit") || low.contains("too many requests") {
        return (FaultClass::UpstreamDegraded, "http_429_rate_limited".to_string());
    }
    if low.starts_with("bridge ") || low.starts_with("invalid bridge ") {
        return (FaultClass::UpstreamDegraded, "fetch_bridge_error".to_string());
    }
    if low.contains("expired_auth_or_session")
        || low.contains("401")
        || low.contains("403")
        || low.contains("unauthorized")
        || low.contains("login")
        || low.contains("session")
        || low.contains("extension")
        || low.contains("bridge")
        || low.contains("cookie")
    {
        return (
            FaultClass::ExpiredAuthOrSession,
            "expired_auth_or_session".to_string(),
        );
    }
    if low.contains("timed out") || low.contains("timeout") {
        return (FaultClass::UpstreamDegraded, "timeout".to_string());
    }
    if low.contains("http 5") || low.contains("502") || low.contains("503") || low.contains("unreachable") {
        return (FaultClass::UpstreamDegraded, "upstream_http_5xx".to_string());
    }
    (FaultClass::LocalFault, "runtime_error".to_string())
}

/// Appends a sanitized operational telemetry event to `.cache/operations.jsonl` under an advisory lock.
pub fn record_operation(
    channel: &str,
    latency_ms: u64,
    ok: bool,
    fault_class: FaultClass,
    reason_code: &str,
    raw_error_summary: &str,
) {
    let path = operations_log_path();
    let _ = record_operation_to(&path, channel, latency_ms, ok, fault_class, reason_code, raw_error_summary);
}

pub fn record_operation_to(
    path: &Path,
    channel: &str,
    latency_ms: u64,
    ok: bool,
    fault_class: FaultClass,
    reason_code: &str,
    raw_error_summary: &str,
) -> anyhow::Result<()> {
    let lock_path = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("operations.lock");
    let _guard = acquire_file_lock(&lock_path)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let clean_summary: String = sanitize_error_text(raw_error_summary)
        .chars()
        .take(240)
        .collect();
    let ev = OperationEvent {
        timestamp: now_rfc3339(),
        channel: channel.to_string(),
        latency_ms,
        ok,
        fault_class,
        reason_code: reason_code.to_string(),
        error_summary: clean_summary,
    };
    let line = serde_json::to_string(&ev)?;
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "{}", line)?;
    Ok(())
}

pub fn read_operations_from(path: &Path) -> Vec<OperationEvent> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|l| serde_json::from_str::<OperationEvent>(l.trim()).ok())
        .collect()
}
