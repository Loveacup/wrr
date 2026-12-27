//! Zero-cost public X provider using FxEmbed v2 endpoints.
//!
//! FxEmbed v2 API endpoint practice references `Jonnyhlkw/muse-xkit` (MIT License),
//! natively reimplemented here using Rust reqwest/tokio/serde_json primitives.
//! Strictly forbids PoW solvers, Tor proxies, X login/cookie state, search/trends/hot/watch
//! scraping, subprocess wrappers, and browser automation.

use crate::sources::l0::{is_public_ip, is_tun_fake_ip, L0Recognition};
use crate::sources::slice_lines;
use crate::types::{
    canonicalize_locator, now_rfc3339, EvidenceTier, OpenDepth, OpenOptions, OpenResponse,
};
use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;
use url::Url;

pub const FXEMBED_HOST: &str = "api.fxtwitter.com";
pub const FXEMBED_BASE_URL: &str = "https://api.fxtwitter.com";
pub const MAX_RESPONSE_BYTES: usize = 5 * 1024 * 1024;
pub const ALLOWED_MEDIA_HOSTS: &[&str] = &["pbs.twimg.com", "video.twimg.com", "abs.twimg.com"];
pub const FXEMBED_EVIDENCE_SEMANTICS: &str = "x_public_fxembed_v2_blocks_v1";
pub const FXEMBED_COMPLETENESS_PROOF: &str = "fxembed_v2_article_content_blocks_v1";

const DEFAULT_TIMEOUT_SECS: u64 = 20;
const DEFAULT_PAGE_DELAY_MS: u64 = 500;
const MAX_REDIRECT_HOPS: usize = 3;
const DEFAULT_OPEN_MAX_LINES: usize = 240;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FxEmbedError {
    SecurityStop(String),
    RateLimit(String),
    Risk(String),
    NotFound(String),
    Other(String),
}

impl FxEmbedError {
    pub fn is_security_stop(&self) -> bool {
        matches!(self, Self::SecurityStop(_))
    }

    pub fn is_no_fallback(&self) -> bool {
        matches!(
            self,
            Self::SecurityStop(_) | Self::RateLimit(_) | Self::Risk(_)
        )
    }

    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound(_))
    }

    pub fn stop_kind_label(&self) -> &'static str {
        match self {
            Self::SecurityStop(_) => "SecurityStop",
            Self::RateLimit(_) => "RateLimitStop",
            Self::Risk(_) => "RiskStop",
            Self::NotFound(_) => "NotFoundStop",
            Self::Other(_) => "AcquisitionStop",
        }
    }
}

impl fmt::Display for FxEmbedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecurityStop(msg)
            | Self::RateLimit(msg)
            | Self::Risk(msg)
            | Self::NotFound(msg)
            | Self::Other(msg) => write!(f, "{}", msg),
        }
    }
}

impl std::error::Error for FxEmbedError {}

fn is_fxembed_security_err(err: &anyhow::Error) -> bool {
    err.downcast_ref::<FxEmbedError>()
        .map(FxEmbedError::is_security_stop)
        .unwrap_or(false)
}

fn is_fxembed_no_fallback_err(err: &anyhow::Error) -> bool {
    err.downcast_ref::<FxEmbedError>()
        .map(FxEmbedError::is_no_fallback)
        .unwrap_or(false)
}

fn is_fxembed_not_found_err(err: &anyhow::Error) -> bool {
    err.downcast_ref::<FxEmbedError>()
        .map(FxEmbedError::is_not_found)
        .unwrap_or(false)
}

fn stop_kind_for_err(err: &anyhow::Error) -> &'static str {
    err.downcast_ref::<FxEmbedError>()
        .map(FxEmbedError::stop_kind_label)
        .unwrap_or("AcquisitionStop")
}

fn classify_status_code(code: u16, message: &str) -> FxEmbedError {
    let suffix = if message.trim().is_empty() {
        String::new()
    } else {
        format!(" ({})", message.trim())
    };
    match code {
        429 => FxEmbedError::RateLimit(format!("FxEmbed rate limit exceeded: HTTP 429{}", suffix)),
        401 | 403 => FxEmbedError::Risk(format!(
            "FxEmbed access blocked: HTTP {}{}",
            code, suffix
        )),
        404 => FxEmbedError::NotFound(format!("FxEmbed resource not found: HTTP 404{}", suffix)),
        _ => FxEmbedError::Other(format!("FxEmbed request failed: HTTP {}{}", code, suffix)),
    }
}

fn raw_authority_has_at(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    if let Some(idx) = trimmed.find("://") {
        let after = &trimmed[idx + 3..];
        let authority_end = after.find(['/', '?', '#']).unwrap_or(after.len());
        after[..authority_end].contains('@')
    } else {
        false
    }
}

fn validate_resolved_ips(ips: impl IntoIterator<Item = IpAddr>) -> Result<()> {
    let mut saw_any = false;
    for ip in ips {
        saw_any = true;
        if !(is_public_ip(ip) || is_tun_fake_ip(ip)) {
            return Err(FxEmbedError::SecurityStop(format!(
                "FxEmbed host resolved to blocked private or non-global IP: {}",
                ip
            ))
            .into());
        }
    }
    if !saw_any {
        return Err(FxEmbedError::SecurityStop(
            "FxEmbed DNS resolution returned no addresses".to_string(),
        )
        .into());
    }
    Ok(())
}

/// Ensures every FxEmbed request targets HTTPS `api.fxtwitter.com` on public or TUN fake IPs only.
pub async fn validate_fxembed_url(url: &str, resolve_dns: bool) -> Result<Url> {
    let trimmed = url.trim();
    if trimmed.is_empty() || raw_authority_has_at(trimmed) {
        return Err(FxEmbedError::SecurityStop("Unsafe FxEmbed URL blocked".to_string()).into());
    }
    let mut parsed = Url::parse(trimmed)
        .map_err(|_| anyhow!(FxEmbedError::SecurityStop("Unsafe FxEmbed URL blocked".to_string())))?;

    let host = parsed
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default();
    let port_ok = matches!(parsed.port(), None | Some(443));
    let creds_empty = parsed.username().is_empty() && parsed.password().is_none();
    let has_fragment = parsed.fragment().is_some();

    if parsed.scheme() != "https" || host != FXEMBED_HOST || !port_ok || !creds_empty || has_fragment
    {
        let label = if host.is_empty() { "invalid" } else { &host };
        return Err(FxEmbedError::SecurityStop(format!(
            "Unsafe or off-host FxEmbed URL blocked: {}",
            label
        ))
        .into());
    }
    let _ = parsed.set_host(Some(&host));
    let _ = parsed.set_port(None);

    if resolve_dns {
        let target_port = parsed.port().unwrap_or(443);
        let addrs = tokio::net::lookup_host((FXEMBED_HOST, target_port))
            .await
            .map_err(|e| {
                anyhow!(FxEmbedError::SecurityStop(format!(
                    "FxEmbed DNS resolution failed: {}",
                    e
                )))
            })?;
        validate_resolved_ips(addrs.map(|a| a.ip()))?;
    }

    Ok(parsed)
}

/// Whitelists ONLY `pbs.twimg.com`, `video.twimg.com`, and `abs.twimg.com` over HTTPS port 443.
pub fn clean_media_url(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || raw_authority_has_at(trimmed) {
        return None;
    }
    let mut parsed = Url::parse(trimmed).ok()?;
    let host = parsed
        .host_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if parsed.scheme() != "https"
        || !ALLOWED_MEDIA_HOSTS.contains(&host.as_str())
        || !matches!(parsed.port(), None | Some(443))
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    let _ = parsed.set_host(Some(&host));
    let _ = parsed.set_port(None);
    parsed.set_fragment(None);
    Some(parsed.to_string())
}

/// Redacts email addresses and Chinese mobile phone numbers to `[联系方式省略]`.
pub fn safe_bio(value: &str) -> String {
    static RE_EMAIL: OnceLock<Regex> = OnceLock::new();
    static RE_CN_MOBILE: OnceLock<Regex> = OnceLock::new();

    let re_email = RE_EMAIL.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap()
    });
    let re_mobile =
        RE_CN_MOBILE.get_or_init(|| Regex::new(r"(?:\+?86[- ]?)?1[3-9]\d{9}").unwrap());

    let after_email = re_email.replace_all(value, "[联系方式省略]");
    let text = after_email.as_ref();

    // Emulate `(?<!\d)(?:\+?86[- ]?)?1[3-9]\d{9}(?!\d)` without lookaround (unsupported by `regex`).
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut search_from = 0usize;

    while let Some(m) = re_mobile.find_at(text, search_from) {
        let prev_is_digit = text[..m.start()]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_digit());
        let next_is_digit = text[m.end()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit());
        if !prev_is_digit && !next_is_digit {
            out.push_str(&text[cursor..m.start()]);
            out.push_str("[联系方式省略]");
            cursor = m.end();
            search_from = m.end();
        } else {
            let step = text[m.start()..]
                .chars()
                .next()
                .map_or(1, char::len_utf8);
            search_from = m.start() + step;
        }
    }
    out.push_str(&text[cursor..]);
    out
}

fn clean_http_link(value: Option<&Value>) -> Option<String> {
    let raw = value.and_then(|v| v.as_str())?.trim();
    if raw.is_empty() || raw_authority_has_at(raw) {
        return None;
    }
    let parsed = Url::parse(raw).ok()?;
    let host = parsed.host_str()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || host.is_empty()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    Some(parsed.to_string())
}

fn clean_id_str(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn clean_id(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::Number(n) => n.as_u64().map(|u| u.to_string()),
        Value::String(s) => clean_id_str(s),
        _ => None,
    }
}

fn clean_handle_str(s: &str) -> Option<String> {
    static RE_HANDLE: OnceLock<Regex> = OnceLock::new();
    let re = RE_HANDLE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_]{1,30}$").unwrap());
    let cleaned = s.trim().trim_start_matches('@');
    if re.is_match(cleaned) {
        Some(cleaned.to_string())
    } else {
        None
    }
}

fn clean_handle(val: Option<&Value>) -> Option<String> {
    val.and_then(|v| v.as_str()).and_then(clean_handle_str)
}

fn clean_count(val: Option<&Value>) -> Option<u64> {
    match val? {
        Value::Bool(_) | Value::Null => None,
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Some(u)
            } else if let Some(i) = n.as_i64() {
                if i >= 0 {
                    Some(i as u64)
                } else {
                    None
                }
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() && f >= 0.0 {
                    Some(f as u64)
                } else {
                    None
                }
            } else {
                None
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                trimmed.parse::<u64>().ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

fn clean_positive_f64(val: Option<&Value>) -> Option<f64> {
    match val? {
        Value::Number(n) => {
            let f = n.as_f64()?;
            if f.is_finite() && f > 0.0 {
                Some(f)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn clean_iso_datetime(created_at: Option<&Value>, created_timestamp: Option<&Value>) -> Option<String> {
    if let Some(text) = created_at
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(dt) = DateTime::parse_from_str(text, "%a %b %d %H:%M:%S %z %Y") {
            return Some(
                dt.with_timezone(&Utc)
                    .to_rfc3339_opts(SecondsFormat::Secs, false),
            );
        }
        if let Ok(dt) = DateTime::parse_from_rfc3339(text) {
            return Some(
                dt.with_timezone(&Utc)
                    .to_rfc3339_opts(SecondsFormat::Secs, false),
            );
        }
        for fmt_str in ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"] {
            if let Ok(naive) = NaiveDateTime::parse_from_str(text, fmt_str) {
                let dt: DateTime<Utc> = DateTime::from_naive_utc_and_offset(naive, Utc);
                return Some(dt.to_rfc3339_opts(SecondsFormat::Secs, false));
            }
        }
    }
    if let Some(ts_f) = clean_positive_f64(created_timestamp) {
        let mut ts = ts_f as i64;
        if ts > 1_000_000_000_000 {
            ts /= 1000;
        }
        if let Some(dt) = DateTime::<Utc>::from_timestamp(ts, 0) {
            return Some(dt.to_rfc3339_opts(SecondsFormat::Secs, false));
        }
    }
    None
}

fn parse_article_url(value: &str) -> Option<(String, String)> {
    static RE_ARTICLE_PATH: OnceLock<Regex> = OnceLock::new();
    let re = RE_ARTICLE_PATH
        .get_or_init(|| Regex::new(r"^/(i|[A-Za-z0-9_]+)/article/([0-9]+)/?$").unwrap());
    let trimmed = value.trim();
    if trimmed.is_empty() || raw_authority_has_at(trimmed) {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    let host = parsed
        .host_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if parsed.scheme() != "https"
        || !matches!(
            host.as_str(),
            "x.com" | "www.x.com" | "twitter.com" | "www.twitter.com"
        )
        || !matches!(parsed.port(), None | Some(443))
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    let caps = re.captures(parsed.path())?;
    Some((caps.get(1)?.as_str().to_string(), caps.get(2)?.as_str().to_string()))
}

fn canonical_article_url(value: &str) -> Option<String> {
    let (_, aid) = parse_article_url(value)?;
    Some(format!("https://x.com/i/article/{}", aid))
}

fn extract_article_url(status: &Map<String, Value>, text: &str) -> Option<String> {
    static RE_ARTICLE_TEXT: OnceLock<Regex> = OnceLock::new();
    let re_article_text = RE_ARTICLE_TEXT.get_or_init(|| {
        Regex::new(r"https?://(?:www\.)?(?:x|twitter)\.com/(?:i|[^/\s?#]+)/article/([0-9]+)")
            .unwrap()
    });

    if let Some(article) = status.get("article").and_then(|v| v.as_object()) {
        if let Some(aid) = clean_id(article.get("id")) {
            return Some(format!("https://x.com/i/article/{}", aid));
        }
    }

    let mut candidates: Vec<&str> = Vec::new();
    if let Some(facets) = status
        .get("raw_text")
        .and_then(|v| v.get("facets"))
        .and_then(|v| v.as_array())
    {
        for facet in facets {
            if let Some(obj) = facet.as_object() {
                for key in ["replacement", "original", "display"] {
                    if let Some(val) = obj.get(key).and_then(|v| v.as_str()) {
                        candidates.push(val);
                    }
                }
            }
        }
    }
    if !text.is_empty() {
        for m in re_article_text.find_iter(text) {
            candidates.push(m.as_str());
        }
    }
    for candidate in candidates {
        if let Some(normalized) = canonical_article_url(candidate) {
            return Some(normalized);
        }
    }
    None
}

fn extract_media(status: &Map<String, Value>) -> (Vec<String>, Option<String>, Option<f64>) {
    let Some(media) = status.get("media").and_then(|v| v.as_object()) else {
        return (Vec::new(), None, None);
    };

    let mut images: Vec<String> = Vec::new();
    let mut seen_images: HashSet<String> = HashSet::new();

    if let Some(photos) = media.get("photos").and_then(|v| v.as_array()) {
        for photo in photos {
            if let Some(url) = photo
                .get("url")
                .and_then(|v| v.as_str())
                .and_then(clean_media_url)
            {
                if seen_images.insert(url.clone()) {
                    images.push(url);
                }
            }
        }
    }
    if images.is_empty() {
        if let Some(all) = media.get("all").and_then(|v| v.as_array()) {
            for item in all {
                if item.get("type").and_then(|v| v.as_str()) == Some("photo") {
                    if let Some(url) = item
                        .get("url")
                        .and_then(|v| v.as_str())
                        .and_then(clean_media_url)
                    {
                        if seen_images.insert(url.clone()) {
                            images.push(url);
                        }
                    }
                }
            }
        }
    }

    let video_items: Vec<&Value> = match media.get("videos").and_then(|v| v.as_array()) {
        Some(vids) if !vids.is_empty() => vids.iter().collect(),
        _ => media
            .get("all")
            .and_then(|v| v.as_array())
            .map(|all| {
                all.iter()
                    .filter(|item| {
                        matches!(
                            item.get("type").and_then(|v| v.as_str()),
                            Some("video" | "gif" | "animated_gif")
                        )
                    })
                    .collect()
            })
            .unwrap_or_default(),
    };

    let mut media_url: Option<String> = None;
    let mut duration_s: Option<f64> = None;

    for video in video_items {
        let Some(vobj) = video.as_object() else {
            continue;
        };
        if let Some(d) = clean_positive_f64(vobj.get("duration")) {
            duration_s = Some(d);
        }
        let mut best: Option<(u64, String)> = None;
        if let Some(direct) = vobj
            .get("url")
            .and_then(|v| v.as_str())
            .and_then(clean_media_url)
        {
            best = Some((0, direct));
        }
        if let Some(variants) = vobj.get("variants").and_then(|v| v.as_array()) {
            for variant in variants {
                let Some(var_obj) = variant.as_object() else {
                    continue;
                };
                let ct_ok = match var_obj.get("content_type") {
                    None | Some(Value::Null) => true,
                    Some(Value::String(s)) => s == "video/mp4",
                    _ => false,
                };
                if !ct_ok {
                    continue;
                }
                if let Some(vurl) = var_obj
                    .get("url")
                    .and_then(|v| v.as_str())
                    .and_then(clean_media_url)
                {
                    let br = clean_count(var_obj.get("bitrate")).unwrap_or(0);
                    let replace = match &best {
                        None => true,
                        Some((best_br, _)) => br > *best_br,
                    };
                    if replace {
                        best = Some((br, vurl));
                    }
                }
            }
        }
        if let Some((_, chosen)) = best {
            media_url = Some(chosen);
            break;
        }
    }

    (images, media_url, duration_s)
}

fn extract_quote(quote_val: Option<&Value>) -> Option<Value> {
    let quote_obj = quote_val.and_then(|v| v.as_object())?;
    let qid = clean_id(quote_obj.get("id"));
    let qtext = quote_obj
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let qauthor = quote_obj.get("author").and_then(|v| v.as_object());
    let qhandle = clean_handle(qauthor.and_then(|a| a.get("screen_name")));
    let qname = qauthor
        .and_then(|a| a.get("name"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| qhandle.clone())
        .unwrap_or_default();
    let (qimages, _, _) = extract_media(quote_obj);
    if qid.is_none() && qtext.is_empty() && qimages.is_empty() {
        return None;
    }
    Some(json!({
        "id": qid,
        "text": qtext,
        "author": {
            "id": clean_id(qauthor.and_then(|a| a.get("id"))),
            "name": qname,
            "screen_name": qhandle,
        },
        "published_at": clean_iso_datetime(
            quote_obj.get("created_at"),
            quote_obj.get("created_timestamp"),
        ),
        "images": qimages,
    }))
}

fn is_tco_only(text: &str) -> bool {
    static RE_TCO_ONLY: OnceLock<Regex> = OnceLock::new();
    let re = RE_TCO_ONLY.get_or_init(|| Regex::new(r"^https://t\.co/[A-Za-z0-9]+$").unwrap());
    re.is_match(text)
}

fn value_is_nonempty_object(val: Option<&Value>) -> bool {
    val.and_then(|v| v.as_object())
        .map(|o| !o.is_empty())
        .unwrap_or(false)
}

fn value_is_truthy(val: Option<&Value>) -> bool {
    match val {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

fn normalize_status_detail(status_val: &Value, tid: &str) -> Result<Value> {
    let status = status_val
        .as_object()
        .ok_or_else(|| anyhow!(FxEmbedError::Other("FxEmbed status must be a JSON object".into())))?;

    if let Some(sid) = clean_id(status.get("id")) {
        if sid != tid {
            return Err(FxEmbedError::Other(
                "FxEmbed returned status ID mismatch".to_string(),
            )
            .into());
        }
    }

    let author_obj = status.get("author").and_then(|v| v.as_object());
    let handle = clean_handle(author_obj.and_then(|a| a.get("screen_name")));
    let author_id = clean_id(author_obj.and_then(|a| a.get("id")));
    let author_name = author_obj
        .and_then(|a| a.get("name"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| handle.clone())
        .unwrap_or_default();
    let avatar_url = author_obj
        .and_then(|a| a.get("avatar_url"))
        .and_then(|v| v.as_str())
        .and_then(clean_media_url);

    let mut text = status
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if text.is_empty() {
        if let Some(raw_text) = status
            .get("raw_text")
            .and_then(|v| v.get("text"))
            .and_then(|v| v.as_str())
        {
            text = raw_text.to_string();
        }
    }
    let text = text.trim().to_string();

    let (images, media_url, duration_s) = extract_media(status);
    let quote = extract_quote(status.get("quote"));
    let art_url = extract_article_url(status, &text);
    let has_article = value_is_nonempty_object(status.get("article")) || art_url.is_some();

    if text.is_empty() && images.is_empty() && media_url.is_none() && !has_article {
        return Err(FxEmbedError::Other(
            "FxEmbed status returned no text, media, or article metadata".to_string(),
        )
        .into());
    }

    let unresolved_tco =
        is_tco_only(&text) && images.is_empty() && media_url.is_none() && !has_article;
    let complete =
        (!text.is_empty() || !images.is_empty() || media_url.is_some()) && !has_article && !unresolved_tco;

    let kind = if media_url.is_some() {
        "video"
    } else {
        "thread"
    };

    let shares = clean_count(status.get("reposts")).or_else(|| clean_count(status.get("retweets")));
    let mut stats = Map::new();
    for (key, val) in [
        ("likes", clean_count(status.get("likes"))),
        ("shares", shares),
        ("comments", clean_count(status.get("replies"))),
        ("views", clean_count(status.get("views"))),
        ("bookmarks", clean_count(status.get("bookmarks"))),
        ("quotes", clean_count(status.get("quotes"))),
    ] {
        if let Some(v) = val {
            stats.insert(key.to_string(), Value::from(v));
        }
    }

    let mut title_source = status
        .get("article")
        .and_then(|a| a.get("title"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_default();
    if title_source.is_empty() {
        if !text.is_empty() {
            title_source = text.chars().take(100).collect();
        } else {
            title_source = format!("Post {}", tid);
        }
    }

    let mut ids = Map::new();
    if let Some(ref aid) = author_id {
        ids.insert("rest_id".to_string(), Value::String(aid.clone()));
    }
    if let Some(ref h) = handle {
        ids.insert("screen_name".to_string(), Value::String(h.clone()));
    }
    ids.insert(
        "source_status_id".to_string(),
        Value::String(tid.to_string()),
    );
    if let Some(ref u) = art_url {
        if let Some(aid) = u.rsplit('/').next() {
            ids.insert("article_id".to_string(), Value::String(aid.to_string()));
        }
    }

    let mut author_map = Map::new();
    author_map.insert(
        "id".to_string(),
        author_id.map(Value::String).unwrap_or(Value::Null),
    );
    author_map.insert("name".to_string(), Value::String(author_name));
    if let Some(av) = avatar_url {
        author_map.insert("avatar_url".to_string(), Value::String(av));
    }

    let language = status
        .get("lang")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| Value::String(s.to_string()))
        .unwrap_or(Value::Null);

    let mut detail = Map::new();
    detail.insert("kind".to_string(), Value::String(kind.to_string()));
    detail.insert("title".to_string(), Value::String(title_source));
    detail.insert("description".to_string(), Value::String(text.clone()));
    detail.insert(
        "body".to_string(),
        json!({ "text": text, "complete": complete }),
    );
    detail.insert("author".to_string(), Value::Object(author_map));
    detail.insert(
        "published_at".to_string(),
        clean_iso_datetime(status.get("created_at"), status.get("created_timestamp"))
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    detail.insert("language".to_string(), language);
    detail.insert("stats".to_string(), Value::Object(stats));
    detail.insert("ids".to_string(), Value::Object(ids));
    detail.insert(
        "images".to_string(),
        Value::Array(images.into_iter().map(Value::String).collect()),
    );

    if let Some(murl) = media_url {
        detail.insert("media_url".to_string(), Value::String(murl));
    }
    if let Some(dur) = duration_s {
        detail.insert("duration_s".to_string(), Value::from(dur));
    }
    if let Some(q) = quote {
        detail.insert("quote".to_string(), q);
    }
    if has_article {
        detail.insert("acquisition_incomplete".to_string(), Value::Bool(true));
        detail.insert("body".to_string(), json!({ "text": text, "complete": false }));
        detail.insert(
            "gap_reason".to_string(),
            Value::String(
                "X Article body must be fetched and verified via the article layer before publishing"
                    .to_string(),
            ),
        );
        if let Some(u) = art_url {
            detail.insert("article_url".to_string(), Value::String(u));
        }
    } else if unresolved_tco {
        detail.insert("acquisition_incomplete".to_string(), Value::Bool(true));
        detail.insert("body".to_string(), json!({ "text": text, "complete": false }));
        detail.insert(
            "gap_reason".to_string(),
            Value::String(
                "Link-only post has an unresolved short URL; destination and substantive body are unknown"
                    .to_string(),
            ),
        );
    }

    Ok(Value::Object(detail))
}

fn value_key_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn entity_map_lookup(raw_entity_map: Option<&Value>) -> HashMap<String, Map<String, Value>> {
    let mut lookup = HashMap::new();
    match raw_entity_map {
        Some(Value::Object(map)) => {
            for (k, v) in map {
                if let Some(obj) = v.as_object() {
                    lookup.insert(k.clone(), obj.clone());
                }
            }
        }
        Some(Value::Array(items)) => {
            for item in items {
                if let Some(obj) = item.as_object() {
                    if let (Some(key), Some(val)) = (
                        obj.get("key").and_then(value_key_string),
                        obj.get("value").and_then(|v| v.as_object()),
                    ) {
                        lookup.insert(key, val.clone());
                    }
                }
            }
        }
        _ => {}
    }
    lookup
}

fn media_entities_lookup(media_entities: Option<&Value>) -> HashMap<String, String> {
    let mut media_urls = HashMap::new();
    let Some(items) = media_entities.and_then(|v| v.as_array()) else {
        return media_urls;
    };
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let info = obj.get("media_info").and_then(|v| v.as_object());
        let mut url = info
            .and_then(|i| i.get("original_img_url"))
            .or_else(|| obj.get("url"))
            .and_then(|v| v.as_str())
            .and_then(clean_media_url);

        if url.is_none() {
            if let Some(variants) = info
                .and_then(|i| i.get("variants"))
                .and_then(|v| v.as_array())
            {
                let mut best: Option<(u64, String)> = None;
                for variant in variants {
                    let Some(vobj) = variant.as_object() else {
                        continue;
                    };
                    let ct_ok = match vobj.get("content_type") {
                        None | Some(Value::Null) => true,
                        Some(Value::String(s)) => s == "video/mp4",
                        _ => false,
                    };
                    if !ct_ok {
                        continue;
                    }
                    if let Some(vurl) = vobj
                        .get("url")
                        .and_then(|v| v.as_str())
                        .and_then(clean_media_url)
                    {
                        let br = clean_count(
                            vobj.get("bit_rate").or_else(|| vobj.get("bitrate")),
                        )
                        .unwrap_or(0);
                        if best.as_ref().is_none_or(|(b, _)| br > *b) {
                            best = Some((br, vurl));
                        }
                    }
                }
                url = best.map(|(_, u)| u);
            }
        }

        let Some(clean_url) = url else {
            continue;
        };
        for key_name in ["media_id", "mediaId", "id"] {
            if let Some(mid) = obj.get(key_name).and_then(value_key_string) {
                media_urls.insert(mid, clean_url.clone());
            }
        }
    }
    media_urls
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum InlineStyle {
    Bold,
    Italic,
    Code,
}

impl InlineStyle {
    fn from_draft_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_uppercase().as_str() {
            "BOLD" => Some(Self::Bold),
            "ITALIC" => Some(Self::Italic),
            "CODE" => Some(Self::Code),
            _ => None,
        }
    }

    fn marker(self) -> &'static str {
        match self {
            Self::Bold => "**",
            Self::Italic => "*",
            Self::Code => "`",
        }
    }
}

#[derive(Debug, Clone)]
struct StyleSpan {
    start: usize,
    end: usize,
    style: InlineStyle,
}

fn parse_valid_u16_range(
    obj: &Map<String, Value>,
    total_units: usize,
) -> Option<(usize, usize)> {
    let offset = match obj.get("offset")? {
        Value::Number(n) => n.as_u64()? as usize,
        _ => return None,
    };
    let length = match obj.get("length")? {
        Value::Number(n) => n.as_u64()? as usize,
        _ => return None,
    };
    if length == 0 || offset.checked_add(length).is_none_or(|end| end > total_units) {
        return None;
    }
    Some((offset, offset + length))
}

fn trim_u16_whitespace(u16_units: &[u16], mut start: usize, mut end: usize) -> Option<(usize, usize)> {
    let is_u16_ws = |unit: u16| -> bool {
        char::from_u32(unit as u32).is_some_and(char::is_whitespace)
    };
    while start < end && is_u16_ws(u16_units[start]) {
        start += 1;
    }
    while end > start && is_u16_ws(u16_units[end - 1]) {
        end -= 1;
    }
    if start < end {
        Some((start, end))
    } else {
        None
    }
}

fn merge_same_style_spans(mut spans: Vec<StyleSpan>) -> Vec<StyleSpan> {
    if spans.is_empty() {
        return spans;
    }
    spans.sort_by_key(|s| (s.style, s.start, s.end));
    let mut merged: Vec<StyleSpan> = Vec::with_capacity(spans.len());
    for span in spans {
        if let Some(last) = merged.last_mut() {
            if last.style == span.style && span.start <= last.end {
                last.end = last.end.max(span.end);
                continue;
            }
        }
        merged.push(span);
    }
    merged
}

fn render_u16_segment_with_styles(
    u16_units: &[u16],
    seg_start: usize,
    seg_end: usize,
    all_styles: &[StyleSpan],
) -> String {
    if seg_start >= seg_end {
        return String::new();
    }

    let mut clipped: Vec<StyleSpan> = Vec::new();
    for s in all_styles {
        let cs = s.start.max(seg_start);
        let ce = s.end.min(seg_end);
        if cs < ce {
            if let Some((ts, te)) = trim_u16_whitespace(u16_units, cs, ce) {
                clipped.push(StyleSpan {
                    start: ts,
                    end: te,
                    style: s.style,
                });
            }
        }
    }
    let clipped = merge_same_style_spans(clipped);
    if clipped.is_empty() {
        return String::from_utf16_lossy(&u16_units[seg_start..seg_end]);
    }

    // Order openings outermost-first: earlier start, longer span, then Bold < Italic < Code.
    let mut ordered = clipped;
    ordered.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| b.end.cmp(&a.end))
            .then_with(|| a.style.cmp(&b.style))
    });

    let mut boundaries: Vec<usize> = Vec::with_capacity(ordered.len() * 2 + 2);
    boundaries.push(seg_start);
    boundaries.push(seg_end);
    for s in &ordered {
        boundaries.push(s.start);
        boundaries.push(s.end);
    }
    boundaries.sort_unstable();
    boundaries.dedup();

    let mut out = String::new();
    let mut stack: Vec<(InlineStyle, usize)> = Vec::new();

    for win in boundaries.windows(2) {
        let p = win[0];
        let q = win[1];

        // Close any styles on stack that ended at or before `p`, preserving LIFO nesting.
        if let Some(deepest_end_idx) = stack.iter().position(|&(_, end)| end <= p) {
            let mut reopen = Vec::new();
            while stack.len() > deepest_end_idx {
                let (style, end) = stack.pop().unwrap();
                out.push_str(style.marker());
                if end > p {
                    reopen.push((style, end));
                }
            }
            for &(style, end) in reopen.iter().rev() {
                out.push_str(style.marker());
                stack.push((style, end));
            }
        }

        // Open styles starting at `p`; ignore Bold/Italic transitions while inside Code.
        for s in &ordered {
            if s.start == p {
                let already_open = stack.iter().any(|&(st, _)| st == s.style);
                let in_code = stack.iter().any(|&(st, _)| st == InlineStyle::Code);
                if !already_open && (!in_code || s.style == InlineStyle::Code) {
                    out.push_str(s.style.marker());
                    stack.push((s.style, s.end));
                }
            }
        }

        if q > p {
            out.push_str(&String::from_utf16_lossy(&u16_units[p..q]));
        }
    }

    while let Some((style, _)) = stack.pop() {
        out.push_str(style.marker());
    }

    out
}

fn apply_utf16_formatting(
    text: &str,
    entity_ranges: Option<&Value>,
    inline_style_ranges: Option<&Value>,
    entity_lookup: &HashMap<String, Map<String, Value>>,
) -> String {
    if text.is_empty() {
        return String::new();
    }

    let u16_units: Vec<u16> = text.encode_utf16().collect();
    let total_units = u16_units.len();

    let mut link_spans: Vec<(usize, usize, String)> = Vec::new();
    if let Some(ranges) = entity_ranges.and_then(|v| v.as_array()) {
        for er in ranges {
            let Some(obj) = er.as_object() else {
                continue;
            };
            let Some((start, end)) = parse_valid_u16_range(obj, total_units) else {
                continue;
            };
            let Some(key) = obj.get("key").and_then(value_key_string) else {
                continue;
            };
            let Some(ent) = entity_lookup.get(&key) else {
                continue;
            };
            let ent_type = ent
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_uppercase();
            if ent_type == "LINK" {
                let href = ent
                    .get("data")
                    .and_then(|d| d.get("url"))
                    .and_then(|u| clean_http_link(Some(u)));
                if let Some(h) = href {
                    link_spans.push((start, end, h));
                }
            }
        }
    }
    link_spans.sort_by_key(|(s, e, _)| (*s, *e));

    let mut style_spans: Vec<StyleSpan> = Vec::new();
    if let Some(ranges) = inline_style_ranges.and_then(|v| v.as_array()) {
        for sr in ranges {
            let Some(obj) = sr.as_object() else {
                continue;
            };
            let Some((start, end)) = parse_valid_u16_range(obj, total_units) else {
                continue;
            };
            let Some(style) = obj
                .get("style")
                .and_then(|v| v.as_str())
                .and_then(InlineStyle::from_draft_name)
            else {
                continue;
            };
            style_spans.push(StyleSpan { start, end, style });
        }
    }

    if link_spans.is_empty() {
        return render_u16_segment_with_styles(&u16_units, 0, total_units, &style_spans);
    }

    let mut parts = String::new();
    let mut pos = 0usize;
    for (start, end, href) in link_spans {
        if start < pos {
            continue;
        }
        if start > pos {
            parts.push_str(&render_u16_segment_with_styles(
                &u16_units,
                pos,
                start,
                &style_spans,
            ));
        }
        let raw_label = String::from_utf16_lossy(&u16_units[start..end]);
        if raw_label.trim().is_empty() {
            parts.push_str(&href);
        } else {
            let styled_label =
                render_u16_segment_with_styles(&u16_units, start, end, &style_spans);
            parts.push_str(&format!("[{}]({})", styled_label, href));
        }
        pos = end;
    }
    if pos < total_units {
        parts.push_str(&render_u16_segment_with_styles(
            &u16_units,
            pos,
            total_units,
            &style_spans,
        ));
    }
    parts
}

fn render_article_blocks(article: &Map<String, Value>) -> Result<(String, usize)> {
    let content = article
        .get("content")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow!(FxEmbedError::Other("FxEmbed article missing content object".into())))?;
    let blocks = content
        .get("blocks")
        .and_then(|v| v.as_array())
        .filter(|b| !b.is_empty())
        .ok_or_else(|| {
            anyhow!(FxEmbedError::Other(
                "FxEmbed article content blocks missing or empty".into()
            ))
        })?;

    let entity_lookup = entity_map_lookup(content.get("entityMap"));
    let media_urls = media_entities_lookup(article.get("media_entities"));

    let mut rendered_lines: Vec<String> = Vec::new();
    if let Some(cover_media) = article.get("cover_media").and_then(|v| v.as_object()) {
        let cover_url = cover_media
            .get("media_info")
            .and_then(|i| i.get("original_img_url"))
            .or_else(|| cover_media.get("url"))
            .and_then(|v| v.as_str())
            .and_then(clean_media_url);
        if let Some(cu) = cover_url {
            rendered_lines.push(format!("![cover]({})", cu));
        }
    }

    let mut ordered_counter: usize = 0;
    let mut in_code_block = false;
    let mut code_lines: Vec<String> = Vec::new();
    let mut valid_block_count: usize = 0;

    let flush_code = |in_code: &mut bool, lines: &mut Vec<String>, out: &mut Vec<String>| {
        if *in_code {
            out.push(format!("```\n{}\n```", lines.join("\n")));
            lines.clear();
            *in_code = false;
        }
    };

    for block_val in blocks {
        let Some(block) = block_val.as_object() else {
            continue;
        };
        valid_block_count += 1;
        let btype = block
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("unstyled");
        let raw_text = block.get("text").and_then(|v| v.as_str()).unwrap_or("");

        if btype == "code-block" {
            ordered_counter = 0;
            in_code_block = true;
            code_lines.push(raw_text.to_string());
            continue;
        }
        flush_code(&mut in_code_block, &mut code_lines, &mut rendered_lines);

        if btype == "ordered-list-item" {
            ordered_counter += 1;
        } else {
            ordered_counter = 0;
        }

        if btype == "atomic" {
            let mut atomic_parts: Vec<String> = Vec::new();
            if let Some(ranges) = block.get("entityRanges").and_then(|v| v.as_array()) {
                for er in ranges {
                    let Some(key) = er.get("key").and_then(value_key_string) else {
                        continue;
                    };
                    let Some(ent) = entity_lookup.get(&key) else {
                        continue;
                    };
                    let ent_type = ent
                        .get("type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_ascii_uppercase();
                    let data = ent.get("data").and_then(|v| v.as_object());
                    match ent_type.as_str() {
                        "DIVIDER" => atomic_parts.push("---".to_string()),
                        "MEDIA" => {
                            if let Some(items) = data
                                .and_then(|d| d.get("mediaItems"))
                                .and_then(|v| v.as_array())
                            {
                                for item in items {
                                    let Some(item_obj) = item.as_object() else {
                                        continue;
                                    };
                                    let mid = item_obj
                                        .get("mediaId")
                                        .or_else(|| item_obj.get("media_id"))
                                        .and_then(value_key_string);
                                    if let Some(m) = mid {
                                        if let Some(u) = media_urls.get(&m) {
                                            atomic_parts.push(format!("![media]({})", u));
                                        }
                                    }
                                }
                            }
                        }
                        "MARKDOWN" => {
                            if let Some(md) = data
                                .and_then(|d| d.get("markdown"))
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                atomic_parts.push(md.to_string());
                            }
                        }
                        "TWEET" => {
                            if let Some(tid) =
                                clean_id(data.and_then(|d| d.get("tweetId")))
                            {
                                atomic_parts
                                    .push(format!("https://x.com/i/web/status/{}", tid));
                            }
                        }
                        _ => {}
                    }
                }
            }
            if !atomic_parts.is_empty() {
                rendered_lines.extend(atomic_parts);
            } else if !raw_text.trim().is_empty() {
                rendered_lines.push(raw_text.trim().to_string());
            }
            continue;
        }

        let formatted = apply_utf16_formatting(
            raw_text,
            block.get("entityRanges"),
            block.get("inlineStyleRanges"),
            &entity_lookup,
        );
        let stripped = formatted.trim();
        if stripped.is_empty() {
            continue;
        }
        match btype {
            "header-one" => rendered_lines.push(format!("# {}", stripped)),
            "header-two" => rendered_lines.push(format!("## {}", stripped)),
            "header-three" => rendered_lines.push(format!("### {}", stripped)),
            "unordered-list-item" => rendered_lines.push(format!("- {}", stripped)),
            "ordered-list-item" => {
                rendered_lines.push(format!("{}. {}", ordered_counter, stripped))
            }
            "blockquote" => {
                let bq = formatted
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|l| format!("> {}", l))
                    .collect::<Vec<_>>()
                    .join("\n");
                if !bq.is_empty() {
                    rendered_lines.push(bq);
                }
            }
            _ => rendered_lines.push(stripped.to_string()),
        }
    }

    flush_code(&mut in_code_block, &mut code_lines, &mut rendered_lines);

    let body_text = rendered_lines
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
        .trim()
        .to_string();

    if body_text.is_empty() || valid_block_count == 0 {
        return Err(FxEmbedError::Other(
            "FxEmbed article blocks rendered empty body".to_string(),
        )
        .into());
    }
    if let Some(preview) = article
        .get("preview_text")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if body_text == preview && valid_block_count <= 1 {
            return Err(FxEmbedError::Other(
                "FxEmbed article returned preview text only without full blocks".to_string(),
            )
            .into());
        }
    }

    Ok((body_text, valid_block_count))
}

fn normalize_article_from_status(
    status_val: &Value,
    source_status_id: &str,
    expected_article_url: Option<&str>,
) -> Result<Value> {
    let clean_sid = clean_id_str(source_status_id).ok_or_else(|| {
        anyhow!(FxEmbedError::Other(
            "FxEmbed article acquisition requires valid source_status_id".into()
        ))
    })?;
    let status = status_val.as_object().ok_or_else(|| {
        anyhow!(FxEmbedError::Other(
            "FxEmbed v2 status missing for X Article".into()
        ))
    })?;

    if let Some(raw_id) = status.get("id").filter(|v| !v.is_null()) {
        let returned_tid = clean_id(Some(raw_id)).ok_or_else(|| {
            anyhow!(FxEmbedError::Other(
                "FxEmbed X Article status ID mismatch".into()
            ))
        })?;
        if returned_tid != clean_sid {
            return Err(FxEmbedError::Other(
                "FxEmbed X Article status ID mismatch".to_string(),
            )
            .into());
        }
    }

    let article = status
        .get("article")
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            anyhow!(FxEmbedError::Other(
                "FxEmbed v2 status contains no article payload".into()
            ))
        })?;

    let aid = clean_id(article.get("id")).ok_or_else(|| {
        anyhow!(FxEmbedError::Other(
            "FxEmbed X Article missing numeric article id".into()
        ))
    })?;
    let canonical = format!("https://x.com/i/article/{}", aid);

    if let Some(exp) = expected_article_url {
        if let Some(expected_canon) = canonical_article_url(exp) {
            if expected_canon != canonical {
                return Err(FxEmbedError::Other(
                    "FxEmbed X Article ID does not match expected article URL".to_string(),
                )
                .into());
            }
        }
    }

    let (body_text, block_count) = render_article_blocks(article)?;
    let title = article
        .get("title")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    let author_obj = status.get("author").and_then(|v| v.as_object());
    let handle = clean_handle(author_obj.and_then(|a| a.get("screen_name")));
    let author_id = clean_id(author_obj.and_then(|a| a.get("id")));
    let author_name = author_obj
        .and_then(|a| a.get("name"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| handle.clone())
        .unwrap_or_default();

    let author_url = handle
        .as_ref()
        .map(|h| format!("https://x.com/{}", h))
        .unwrap_or_default();

    let mut ids_payload = Map::new();
    ids_payload.insert("article_id".to_string(), Value::String(aid));
    ids_payload.insert("source_status_id".to_string(), Value::String(clean_sid.clone()));
    if let Some(ref rest) = author_id {
        ids_payload.insert("rest_id".to_string(), Value::String(rest.clone()));
    }
    if let Some(ref h) = handle {
        ids_payload.insert("screen_name".to_string(), Value::String(h.clone()));
    }

    Ok(json!({
        "kind": "article",
        "title": title,
        "body": { "text": body_text, "complete": true },
        "author": {
            "id": author_id,
            "name": author_name,
            "url": author_url,
        },
        "ids": Value::Object(ids_payload),
        "article_url": canonical,
        "acquisition_incomplete": false,
        "gap_reason": "",
        "coverage": {
            "body_source": "fxembed_v2_article_blocks",
            "page_chrome_excluded": true,
            "complete": true,
            "partial": false,
            "stop_reason": "",
            "block_count": block_count,
            "requested_url": canonical,
            "final_url": canonical,
            "canonical_url": canonical,
            "source_status_id": clean_sid,
            "evidence_semantics": FXEMBED_EVIDENCE_SEMANTICS,
            "completeness_proof": FXEMBED_COMPLETENESS_PROOF,
        }
    }))
}

fn normalize_comment_node(
    node: &Value,
    tid: &str,
    root_author_id: Option<&str>,
    root_handle: Option<&str>,
) -> Option<Value> {
    let obj = node.as_object()?;
    let cid = clean_id(obj.get("id"))?;
    let text = obj.get("text").and_then(|v| v.as_str())?.trim().to_string();
    if cid == tid || text.is_empty() {
        return None;
    }

    let author = obj.get("author").and_then(|v| v.as_object());
    let handle = clean_handle(author.and_then(|a| a.get("screen_name")));
    let author_id = clean_id(author.and_then(|a| a.get("id")));
    let author_name = author
        .and_then(|a| a.get("name"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| handle.clone())
        .unwrap_or_default();

    let reply_parent = obj
        .get("replying_to")
        .and_then(|v| v.as_object())
        .and_then(|r| clean_id(r.get("status")));
    let reply_to = match reply_parent {
        Some(ref p) if p == tid => None,
        other => other,
    };

    let is_author = match (root_author_id, author_id.as_deref()) {
        (Some(rid), Some(aid)) => Some(rid == aid),
        _ => match (root_handle, handle.as_deref()) {
            (Some(rh), Some(h)) => Some(rh.eq_ignore_ascii_case(h)),
            _ => None,
        },
    };

    let mut row = Map::new();
    row.insert("id".to_string(), Value::String(cid));
    row.insert("author".to_string(), Value::String(author_name));
    row.insert("text".to_string(), Value::String(text));
    row.insert(
        "likes".to_string(),
        Value::from(clean_count(obj.get("likes")).unwrap_or(0)),
    );
    row.insert(
        "reply_to".to_string(),
        reply_to.map(Value::String).unwrap_or(Value::Null),
    );
    row.insert(
        "published_at".to_string(),
        clean_iso_datetime(obj.get("created_at"), obj.get("created_timestamp"))
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    if let Some(flag) = is_author {
        row.insert("is_author".to_string(), Value::Bool(flag));
    }
    Some(Value::Object(row))
}

fn normalize_work_status(item: &Value, target_handle: &str, include_replies: bool) -> Option<Value> {
    let obj = item.as_object()?;
    if value_is_truthy(obj.get("reposted_by")) {
        return None;
    }
    let wid = clean_id(obj.get("id"))?;
    let author = obj.get("author").and_then(|v| v.as_object());
    let handle = clean_handle(author.and_then(|a| a.get("screen_name")));
    if let Some(ref h) = handle {
        if !h.eq_ignore_ascii_case(target_handle) {
            return None;
        }
    }

    if !include_replies {
        if let Some(replying_to) = obj.get("replying_to").and_then(|v| v.as_object()) {
            if let Some(reply_to_handle) = clean_handle(replying_to.get("screen_name")) {
                if !reply_to_handle.eq_ignore_ascii_case(target_handle) {
                    return None;
                }
            }
        }
    }

    let text = obj
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    let article_obj = obj
        .get("article")
        .and_then(|v| v.as_object())
        .filter(|a| !a.is_empty());

    let mut title = article_obj
        .and_then(|a| a.get("title"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_default();
    if title.is_empty() {
        title = if !text.is_empty() {
            text.chars().take(100).collect()
        } else {
            format!("Post {}", wid)
        };
    }

    let shares = clean_count(obj.get("reposts")).or_else(|| clean_count(obj.get("retweets")));
    let mut stats = Map::new();
    for (k, val) in [
        ("likes", clean_count(obj.get("likes"))),
        ("shares", shares),
        ("comments", clean_count(obj.get("replies"))),
        ("views", clean_count(obj.get("views"))),
    ] {
        if let Some(v) = val {
            stats.insert(k.to_string(), Value::from(v));
        }
    }

    Some(json!({
        "id": wid,
        "url": format!("https://x.com/{}/status/{}", target_handle, wid),
        "kind": if article_obj.is_some() { "article" } else { "thread" },
        "title": title,
        "text": text,
        "author_id": clean_id(author.and_then(|a| a.get("id"))),
        "screen_name": handle.unwrap_or_else(|| target_handle.to_string()),
        "published_at": clean_iso_datetime(obj.get("created_at"), obj.get("created_timestamp")),
        "stats": Value::Object(stats),
    }))
}

fn normalize_author_profile_user(
    user_val: Option<&Value>,
    handle: &str,
    require_returned_handle: bool,
) -> Result<Value> {
    let user = user_val
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            anyhow!(FxEmbedError::Other(
                "FxEmbed profile payload missing user object".into()
            ))
        })?;

    let returned_handle = clean_handle(user.get("screen_name"));
    if require_returned_handle && returned_handle.is_none() {
        return Err(FxEmbedError::Other("FxEmbed profile screen_name mismatch".into()).into());
    }
    if let Some(ref rh) = returned_handle {
        if !rh.eq_ignore_ascii_case(handle) {
            return Err(FxEmbedError::Other("FxEmbed profile screen_name mismatch".into()).into());
        }
    }

    let final_handle = returned_handle.unwrap_or_else(|| handle.to_string());
    let name = user
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| final_handle.clone());
    let bio = user
        .get("description")
        .and_then(|v| v.as_str())
        .map(|s| safe_bio(s).trim().to_string())
        .unwrap_or_default();

    let verified = match user.get("verification").and_then(|v| v.as_object()) {
        Some(ver) if ver.contains_key("verified") => value_is_truthy(ver.get("verified")),
        _ => value_is_truthy(user.get("verified")),
    };
    let location = user
        .get("location")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    Ok(json!({
        "id": clean_id(user.get("id")),
        "name": name,
        "screen_name": final_handle,
        "bio": bio,
        "followers": clean_count(user.get("followers")),
        "following": clean_count(user.get("following")),
        "verified": verified,
        "avatar": user
            .get("avatar_url")
            .and_then(|v| v.as_str())
            .and_then(clean_media_url),
        "location": location,
        "joined": clean_iso_datetime(user.get("joined"), None),
    }))
}

#[derive(Debug, Clone)]
pub struct XPublicClient {
    http: reqwest::Client,
    api_base: String,
    strict_host: bool,
    page_delay_ms: u64,
}

impl Default for XPublicClient {
    fn default() -> Self {
        Self::new()
    }
}

impl XPublicClient {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("wrr/x-public-fxembed")
            .build()
            .unwrap_or_default();
        Self {
            http,
            api_base: FXEMBED_BASE_URL.to_string(),
            strict_host: true,
            page_delay_ms: DEFAULT_PAGE_DELAY_MS,
        }
    }

    pub fn with_mock_base(api_base: impl Into<String>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent("wrr/x-public-fxembed")
            .build()
            .unwrap_or_default();
        Self {
            http,
            api_base: api_base.into().trim_end_matches('/').to_string(),
            strict_host: false,
            page_delay_ms: 0,
        }
    }

    async fn sleep_page_delay(&self) {
        if self.page_delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(self.page_delay_ms)).await;
        }
    }

    async fn validate_request_url(&self, raw_url: &str) -> Result<Url> {
        if self.strict_host {
            return validate_fxembed_url(raw_url, true).await;
        }
        let trimmed = raw_url.trim();
        if trimmed.is_empty() || raw_authority_has_at(trimmed) {
            return Err(FxEmbedError::SecurityStop("Unsafe mock FxEmbed URL blocked".into()).into());
        }
        let parsed = Url::parse(trimmed)
            .map_err(|_| anyhow!(FxEmbedError::SecurityStop("Invalid mock FxEmbed URL".into())))?;
        let base = Url::parse(&self.api_base)
            .map_err(|_| anyhow!(FxEmbedError::SecurityStop("Invalid mock api_base".into())))?;

        let parsed_host = parsed
            .host_str()
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
            .unwrap_or_default();
        let base_host = base
            .host_str()
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
            .unwrap_or_default();

        if parsed.scheme() != base.scheme()
            || parsed_host != base_host
            || parsed.port_or_known_default() != base.port_or_known_default()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(FxEmbedError::SecurityStop(format!(
                "Unsafe or off-host redirect blocked: {}",
                parsed_host
            ))
            .into());
        }
        Ok(parsed)
    }

    async fn http_get_json(&self, url: &str) -> Result<Value> {
        let mut current = self.validate_request_url(url).await?;

        for hop in 0..=MAX_REDIRECT_HOPS {
            let mut resp = self
                .http
                .get(current.as_str())
                .header("Accept", "application/json")
                .send()
                .await
                .map_err(|e| FxEmbedError::Other(format!("FxEmbed network error: {}", e)))?;

            let status = resp.status();
            let code = status.as_u16();
            if matches!(code, 301 | 302 | 303 | 307 | 308) {
                if hop == MAX_REDIRECT_HOPS {
                    return Err(FxEmbedError::SecurityStop(
                        "FxEmbed exceeded maximum redirect hops".to_string(),
                    )
                    .into());
                }
                let loc = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow!(FxEmbedError::SecurityStop(
                            "FxEmbed redirect missing Location header".into()
                        ))
                    })?;
                let next_url = current.join(loc).map_err(|_| {
                    anyhow!(FxEmbedError::SecurityStop(
                        "FxEmbed redirect invalid Location URL".into()
                    ))
                })?;
                current = self.validate_request_url(next_url.as_str()).await?;
                continue;
            }

            if !status.is_success() {
                return Err(
                    classify_status_code(code, status.canonical_reason().unwrap_or("")).into(),
                );
            }

            if let Some(len) = resp.content_length() {
                if len > MAX_RESPONSE_BYTES as u64 {
                    return Err(FxEmbedError::SecurityStop(format!(
                        "FxEmbed response exceeded {} byte limit",
                        MAX_RESPONSE_BYTES
                    ))
                    .into());
                }
            }

            let mut buf = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| FxEmbedError::Other(format!("FxEmbed stream read error: {}", e)))?
            {
                if buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                    return Err(FxEmbedError::SecurityStop(format!(
                        "FxEmbed response exceeded {} byte limit",
                        MAX_RESPONSE_BYTES
                    ))
                    .into());
                }
                buf.extend_from_slice(&chunk);
            }

            let payload: Value = serde_json::from_slice(&buf).map_err(|e| {
                FxEmbedError::Other(format!("FxEmbed invalid JSON response: {}", e))
            })?;
            if !payload.is_object() {
                return Err(FxEmbedError::Other(
                    "FxEmbed response root must be a JSON object".to_string(),
                )
                .into());
            }

            if let Some(json_code) = payload.get("code").and_then(|v| v.as_i64()) {
                if json_code != 200 {
                    let msg = payload
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let clamped_code = u16::try_from(json_code).unwrap_or(500);
                    return Err(classify_status_code(clamped_code, msg).into());
                }
            }

            return Ok(payload);
        }

        Err(FxEmbedError::SecurityStop("FxEmbed exceeded maximum redirect hops".into()).into())
    }

    async fn fetch_v2_status_raw(&self, tid: &str) -> Result<Value> {
        let clean_tid = clean_id_str(tid)
            .ok_or_else(|| anyhow!(FxEmbedError::Other("FxEmbed requires valid numeric status ID".into())))?;
        let url = format!("{}/2/status/{}", self.api_base, clean_tid);
        let payload = self.http_get_json(&url).await?;
        let status = payload
            .get("status")
            .filter(|v| v.is_object())
            .cloned()
            .ok_or_else(|| anyhow!(FxEmbedError::Other("FxEmbed v2 payload missing status object".into())))?;
        Ok(status)
    }

    /// Fetches post detail from `/2/status/{tid}` with `/status/{tid}` v1 fallback on non-security/non-401/403/429 failures.
    pub async fn fetch_detail(&self, tid: &str) -> Result<Value> {
        let (detail, _) = self.fetch_detail_with_v2_status(tid).await?;
        Ok(detail)
    }

    async fn fetch_detail_with_v2_status(&self, tid: &str) -> Result<(Value, Option<Value>)> {
        let clean_tid = clean_id_str(tid)
            .ok_or_else(|| anyhow!(FxEmbedError::Other("FxEmbed detail requires valid numeric status ID".into())))?;
        let v2_url = format!("{}/2/status/{}", self.api_base, clean_tid);

        let mut cached_v2_status: Option<Value> = None;
        let status = match self.http_get_json(&v2_url).await {
            Ok(payload) => {
                if let Some(candidate) = payload.get("status").filter(|v| v.is_object()).cloned() {
                    cached_v2_status = Some(candidate.clone());
                    Some(candidate)
                } else {
                    None
                }
            }
            Err(err) => {
                if is_fxembed_no_fallback_err(&err) {
                    return Err(err);
                }
                None
            }
        };

        let status = match status {
            Some(s) => s,
            None => {
                let v1_url = format!("{}/status/{}", self.api_base, clean_tid);
                let payload_v1 = self.http_get_json(&v1_url).await?;
                payload_v1
                    .get("tweet")
                    .filter(|v| v.is_object())
                    .cloned()
                    .ok_or_else(|| {
                        anyhow!(FxEmbedError::Other(
                            "FxEmbed status payload missing both v2 status and v1 tweet".into()
                        ))
                    })?
            }
        };

        let detail = normalize_status_detail(&status, &clean_tid)?;
        Ok((detail, cached_v2_status))
    }

    /// Fetches and renders full X Article blocks via `/2/status/{source_status_id}` with identity binding.
    pub async fn fetch_article(
        &self,
        source_status_id: &str,
        expected_article_url: Option<&str>,
    ) -> Result<Value> {
        let clean_sid = clean_id_str(source_status_id).ok_or_else(|| {
            anyhow!(FxEmbedError::Other(
                "FxEmbed article acquisition requires valid source_status_id".into()
            ))
        })?;
        let status = self.fetch_v2_status_raw(&clean_sid).await?;
        normalize_article_from_status(&status, &clean_sid, expected_article_url)
    }

    /// Fetches paginated replies from `/2/conversation/{tid}` with cursor loop protection.
    pub async fn fetch_comments(&self, tid: &str, pages: usize, count: usize) -> Result<Value> {
        let clean_tid = clean_id_str(tid).ok_or_else(|| {
            anyhow!(FxEmbedError::Other(
                "FxEmbed comments requires valid numeric status ID".into()
            ))
        })?;
        let page_budget = pages.clamp(1, 10);
        let page_count = count.clamp(1, 100);

        let mut collected: Vec<Value> = Vec::new();
        let mut seen_ids: HashSet<String> = HashSet::new();
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut cursor: Option<String> = None;
        let mut reported_total: Option<u64> = None;
        let mut root_author_id: Option<String> = None;
        let mut root_handle: Option<String> = None;
        let mut pages_fetched: usize = 0;
        let mut has_more_cursor = false;
        let mut stop_reason = "page_cap";

        for page_idx in 0..page_budget {
            let base = format!("{}/2/conversation/{}", self.api_base, clean_tid);
            let mut url = Url::parse(&base)
                .map_err(|e| FxEmbedError::Other(format!("Invalid conversation URL: {}", e)))?;
            {
                let mut pairs = url.query_pairs_mut();
                pairs.append_pair("count", &page_count.to_string());
                if let Some(ref cur) = cursor {
                    pairs.append_pair("cursor", cur);
                }
            }

            let payload = match self.http_get_json(url.as_str()).await {
                Ok(p) => p,
                Err(err) => {
                    if pages_fetched == 0 || is_fxembed_security_err(&err) {
                        return Err(err);
                    }
                    stop_reason = stop_kind_for_err(&err);
                    has_more_cursor = true;
                    break;
                }
            };

            pages_fetched += 1;
            if let Some(root_status) = payload.get("status").and_then(|v| v.as_object()) {
                if reported_total.is_none() {
                    reported_total = clean_count(root_status.get("replies"));
                }
                if let Some(root_author) = root_status.get("author").and_then(|v| v.as_object()) {
                    if root_author_id.is_none() {
                        root_author_id = clean_id(root_author.get("id"));
                    }
                    if root_handle.is_none() {
                        root_handle = clean_handle(root_author.get("screen_name"));
                    }
                }
            }

            let mut nodes: Vec<&Value> = Vec::new();
            for bucket in ["thread", "replies"] {
                if let Some(arr) = payload.get(bucket).and_then(|v| v.as_array()) {
                    nodes.extend(arr.iter());
                }
            }

            let mut added_here = 0usize;
            for node in nodes {
                if let Some(row) = normalize_comment_node(
                    node,
                    &clean_tid,
                    root_author_id.as_deref(),
                    root_handle.as_deref(),
                ) {
                    if let Some(cid) = row.get("id").and_then(|v| v.as_str()) {
                        if seen_ids.insert(cid.to_string()) {
                            collected.push(row);
                            added_here += 1;
                        }
                    }
                }
            }

            let next_cursor = payload
                .get("cursor")
                .and_then(|c| c.get("bottom"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            has_more_cursor = next_cursor.is_some();
            let Some(nc) = next_cursor else {
                stop_reason = "no_more";
                break;
            };
            if cursor.as_deref() == Some(nc.as_str()) || seen_cursors.contains(&nc) {
                stop_reason = "cursor_loop";
                break;
            }
            if page_idx + 1 >= page_budget {
                stop_reason = "page_cap";
                break;
            }
            if added_here == 0 && page_idx > 0 {
                stop_reason = "no_new_records";
                break;
            }
            seen_cursors.insert(nc.clone());
            cursor = Some(nc);
            self.sleep_page_delay().await;
        }

        let fetched_count = collected.len();
        Ok(json!({
            "comments": collected,
            "reported_total": reported_total,
            "coverage": {
                "mode": "selected",
                "complete": false,
                "partial": true,
                "fetched_count": fetched_count,
                "reported_reply_count": reported_total,
                "pages_fetched": pages_fetched,
                "has_more_cursor": has_more_cursor,
                "stop_reason": stop_reason,
            }
        }))
    }

    /// Fetches author profile from `/2/profile/{handle}` with 1x 404 retry and `/2/status/{status_id}` fallback.
    pub async fn fetch_author_profile(
        &self,
        screen_name: &str,
        status_id: Option<&str>,
    ) -> Result<Value> {
        let handle = clean_handle_str(screen_name).ok_or_else(|| {
            anyhow!(FxEmbedError::Other(
                "FxEmbed author_profile requires a valid X screen_name".into()
            ))
        })?;
        let clean_status_id = status_id.and_then(clean_id_str);
        let url = format!("{}/2/profile/{}", self.api_base, handle);

        let mut require_returned_handle = false;
        let user_val: Option<Value> = match self.http_get_json(&url).await {
            Ok(payload) => payload.get("user").cloned(),
            Err(err) if is_fxembed_not_found_err(&err) => {
                self.sleep_page_delay().await;
                match self.http_get_json(&url).await {
                    Ok(payload) => payload.get("user").cloned(),
                    Err(err2) if is_fxembed_not_found_err(&err2) => {
                        let Some(sid) = clean_status_id else {
                            return Err(err2);
                        };
                        let status_url = format!("{}/2/status/{}", self.api_base, sid);
                        let status_payload = self.http_get_json(&status_url).await?;
                        require_returned_handle = true;
                        status_payload
                            .get("status")
                            .and_then(|s| s.get("author"))
                            .or_else(|| status_payload.get("author"))
                            .cloned()
                    }
                    Err(err2) => return Err(err2),
                }
            }
            Err(err) => return Err(err),
        };

        normalize_author_profile_user(user_val.as_ref(), &handle, require_returned_handle)
    }

    /// Fetches recent author works from `/2/profile/{handle}/statuses` with 1x 404 retry and repost/reply filtering.
    pub async fn fetch_author_works(
        &self,
        screen_name: &str,
        count: usize,
        include_replies: bool,
    ) -> Result<Value> {
        let handle = clean_handle_str(screen_name).ok_or_else(|| {
            anyhow!(FxEmbedError::Other(
                "FxEmbed author_works requires a valid X screen_name".into()
            ))
        })?;
        let requested = count.clamp(1, 50);
        let url = format!(
            "{}/2/profile/{}/statuses?count={}&with_replies=1",
            self.api_base, handle, requested
        );

        let payload = match self.http_get_json(&url).await {
            Ok(p) => p,
            Err(err) if is_fxembed_not_found_err(&err) => {
                self.sleep_page_delay().await;
                self.http_get_json(&url).await?
            }
            Err(err) => return Err(err),
        };

        let results = payload
            .get("results")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                anyhow!(FxEmbedError::Other(
                    "FxEmbed profile statuses payload missing results list".into()
                ))
            })?;

        let mut works: Vec<Value> = Vec::new();
        let mut seen_ids: HashSet<String> = HashSet::new();
        for item in results {
            if let Some(work) = normalize_work_status(item, &handle, include_replies) {
                if let Some(wid) = work.get("id").and_then(|v| v.as_str()) {
                    if seen_ids.insert(wid.to_string()) {
                        works.push(work);
                        if works.len() >= requested {
                            break;
                        }
                    }
                }
            }
        }

        let has_more = payload
            .get("cursor")
            .and_then(|c| c.get("bottom"))
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        let returned_unique = works.len();
        let stop_reason = if returned_unique >= requested {
            "sample_cap"
        } else if has_more {
            "first_page_only"
        } else {
            "no_more"
        };

        Ok(json!({
            "works": works,
            "coverage": {
                "requested": requested,
                "returned_unique": returned_unique,
                "sample_only": true,
                "has_more": has_more,
                "partial": has_more || returned_unique < requested,
                "stop_reason": stop_reason,
                "with_replies": true,
                "include_replies": include_replies,
            }
        }))
    }

    /// Orchestrates FxEmbed layers (`Standard` / `Deep` / explicit `opts.layers`) into an `OpenResponse`.
    pub async fn open_x(&self, rec: &L0Recognition, opts: &OpenOptions) -> Result<OpenResponse> {
        if rec.source_id != "x" {
            bail!("open_x requires L0Recognition with source_id='x', got '{}'", rec.source_id);
        }

        if opts.l0_only {
            let summary = format!(
                "# {}\n\n- **Source:** x_public (L0 only)\n- **Content Kind:** {}\n- **Canonical ID:** {}",
                rec.canonical_url, rec.content_kind, rec.canonical_id
            );
            let (sliced, range, total_lines, read_depth) =
                slice_lines(&summary, opts.line_range, DEFAULT_OPEN_MAX_LINES);
            return Ok(OpenResponse {
                locator: rec.canonical_url.clone(),
                canonical_key: canonicalize_locator(&rec.canonical_url),
                source: "x_public".to_string(),
                title: rec.canonical_url.clone(),
                tier: EvidenceTier::Primary,
                read_depth,
                line_range: Some(range),
                total_lines,
                content: sliced,
                vault_zone: None,
                vault_status: None,
                wikilinks: Vec::new(),
                backlinks: Vec::new(),
                extracted_leads: Vec::new(),
                metadata: json!({
                    "provider": "x_public",
                    "platform": "x",
                    "depth": opts.depth.as_str(),
                    "l0": rec.to_metadata_json(false),
                    "layers": {},
                }),
                published_at: None,
                updated_at: None,
                observed_at: now_rfc3339(),
            ..Default::default()

            });
        }

        let is_article_rec = rec.content_kind == "article";
        let status_tid = if is_article_rec {
            opts.source_status_id
                .as_deref()
                .and_then(clean_id_str)
                .ok_or_else(|| {
                    anyhow!(
                        "FxEmbed cannot resolve X Article '{}' without source_status_id",
                        rec.canonical_url
                    )
                })?
        } else {
            clean_id_str(&rec.canonical_id).ok_or_else(|| {
                anyhow!("Invalid X canonical_id '{}' for x_public", rec.canonical_id)
            })?
        };

        let explicit_layers: Option<Vec<String>> = match &opts.layers {
            Some(list) if !list.is_empty() => {
                let mut normalized = Vec::new();
                for raw in list {
                    let layer = raw.trim().to_ascii_lowercase();
                    if !matches!(
                        layer.as_str(),
                        "detail" | "article" | "comments" | "author_profile" | "author_works"
                    ) {
                        bail!(
                            "unknown X layer '{}'; expected detail|article|comments|author_profile|author_works",
                            raw
                        );
                    }
                    if !normalized.contains(&layer) {
                        normalized.push(layer);
                    }
                }
                Some(normalized)
            }
            _ => None,
        };

        let has_explicit = explicit_layers.is_some();
        let want_layer = |name: &str| -> bool {
            match &explicit_layers {
                Some(list) => list.iter().any(|l| l == name),
                None => match opts.depth {
                    OpenDepth::Standard => matches!(name, "detail" | "comments"),
                    OpenDepth::Deep => {
                        matches!(name, "detail" | "comments" | "author_profile" | "author_works")
                    }
                },
            }
        };

        let want_detail = want_layer("detail");
        let want_article_explicit = explicit_layers
            .as_ref()
            .is_some_and(|l| l.iter().any(|x| x == "article"));
        let want_comments = want_layer("comments");
        let want_author_profile = want_layer("author_profile");
        let want_author_works = want_layer("author_works");

        let mut layers_map = Map::new();
        let mut layer_errors = Map::new();
        let mut cached_v2_status: Option<Value> = None;
        let mut detail_val: Option<Value> = None;

        if want_detail {
            let (detail, v2_status) = self.fetch_detail_with_v2_status(&status_tid).await?;
            cached_v2_status = v2_status;
            detail_val = Some(detail.clone());
            layers_map.insert("detail".to_string(), detail);
        }

        let article_detected_in_detail = detail_val
            .as_ref()
            .is_some_and(|d| {
                d.get("article_url").is_some()
                    || d.pointer("/ids/article_id").is_some()
                    || d.get("acquisition_incomplete").and_then(|v| v.as_bool()) == Some(true)
                        && d.get("gap_reason")
                            .and_then(|v| v.as_str())
                            .is_some_and(|g| g.contains("article layer"))
            })
            || cached_v2_status
                .as_ref()
                .is_some_and(|s| value_is_nonempty_object(s.get("article")));

        let should_fetch_article = want_article_explicit
            || (!has_explicit && (is_article_rec || article_detected_in_detail));

        let mut article_val: Option<Value> = None;
        if should_fetch_article {
            let expected_art_url = if is_article_rec {
                Some(rec.canonical_url.as_str())
            } else {
                detail_val
                    .as_ref()
                    .and_then(|d| d.get("article_url"))
                    .and_then(|v| v.as_str())
            };

            let article_res = if let Some(ref v2_status) = cached_v2_status {
                normalize_article_from_status(v2_status, &status_tid, expected_art_url)
            } else {
                self.fetch_article(&status_tid, expected_art_url).await
            };

            match article_res {
                Ok(art) => {
                    article_val = Some(art.clone());
                    layers_map.insert("article".to_string(), art);
                }
                Err(err) => {
                    if want_article_explicit || is_article_rec || is_fxembed_security_err(&err) {
                        return Err(err);
                    }
                    layer_errors.insert("article".to_string(), Value::String(err.to_string()));
                }
            }
        }

        let mut comments_val: Option<Value> = None;
        if want_comments {
            let pages = match opts.depth {
                OpenDepth::Standard => 1,
                OpenDepth::Deep => 3,
            };
            match self.fetch_comments(&status_tid, pages, 20).await {
                Ok(c) => {
                    comments_val = Some(c.clone());
                    layers_map.insert("comments".to_string(), c);
                }
                Err(err) => {
                    if has_explicit || is_fxembed_security_err(&err) {
                        return Err(err);
                    }
                    layer_errors.insert("comments".to_string(), Value::String(err.to_string()));
                }
            }
        }

        let mut resolved_handle = detail_val
            .as_ref()
            .and_then(|d| d.pointer("/ids/screen_name"))
            .and_then(|v| v.as_str())
            .and_then(clean_handle_str)
            .or_else(|| {
                article_val
                    .as_ref()
                    .and_then(|a| a.pointer("/ids/screen_name"))
                    .and_then(|v| v.as_str())
                    .and_then(clean_handle_str)
            })
            .or_else(|| extract_handle_from_x_url(&rec.fetch_url))
            .or_else(|| extract_handle_from_x_url(&rec.canonical_url));

        if (want_author_profile || want_author_works) && resolved_handle.is_none() {
            if let Some(ref s) = cached_v2_status {
                resolved_handle = clean_handle(s.pointer("/author/screen_name"));
            } else if let Ok(s) = self.fetch_v2_status_raw(&status_tid).await {
                resolved_handle = clean_handle(s.pointer("/author/screen_name"));
            }
        }

        let mut profile_val: Option<Value> = None;
        if want_author_profile {
            let handle = resolved_handle.as_deref().ok_or_else(|| {
                anyhow!("FxEmbed author_profile requires screen_name for status {}", status_tid)
            });
            match handle {
                Ok(h) => match self.fetch_author_profile(h, Some(&status_tid)).await {
                    Ok(p) => {
                        profile_val = Some(p.clone());
                        layers_map.insert("author_profile".to_string(), p);
                    }
                    Err(err) => {
                        if has_explicit || is_fxembed_security_err(&err) {
                            return Err(err);
                        }
                        layer_errors
                            .insert("author_profile".to_string(), Value::String(err.to_string()));
                    }
                },
                Err(err) => {
                    if has_explicit {
                        return Err(err);
                    }
                    layer_errors
                        .insert("author_profile".to_string(), Value::String(err.to_string()));
                }
            }
        }

        let mut works_val: Option<Value> = None;
        if want_author_works {
            let handle = resolved_handle.as_deref().ok_or_else(|| {
                anyhow!("FxEmbed author_works requires screen_name for status {}", status_tid)
            });
            match handle {
                Ok(h) => match self.fetch_author_works(h, 20, false).await {
                    Ok(w) => {
                        works_val = Some(w.clone());
                        layers_map.insert("author_works".to_string(), w);
                    }
                    Err(err) => {
                        if has_explicit || is_fxembed_security_err(&err) {
                            return Err(err);
                        }
                        layer_errors
                            .insert("author_works".to_string(), Value::String(err.to_string()));
                    }
                },
                Err(err) => {
                    if has_explicit {
                        return Err(err);
                    }
                    layer_errors
                        .insert("author_works".to_string(), Value::String(err.to_string()));
                }
            }
        }

        let title = article_val
            .as_ref()
            .and_then(|a| a.get("title"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                detail_val
                    .as_ref()
                    .and_then(|d| d.get("title"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .or_else(|| {
                profile_val.as_ref().and_then(|p| {
                    let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let sn = p.get("screen_name").and_then(|v| v.as_str()).unwrap_or("");
                    if !sn.is_empty() && !name.is_empty() {
                        Some(format!("@{} ({})", sn, name))
                    } else if !sn.is_empty() {
                        Some(format!("@{}", sn))
                    } else {
                        None
                    }
                })
            })
            .unwrap_or_else(|| rec.canonical_url.clone());

        let published_at = detail_val
            .as_ref()
            .and_then(|d| d.get("published_at"))
            .and_then(|v| v.as_str())
            .map(str::to_string);

        let markdown = render_open_markdown(
            &title,
            rec,
            detail_val.as_ref(),
            article_val.as_ref(),
            comments_val.as_ref(),
            profile_val.as_ref(),
            works_val.as_ref(),
        );
        let (sliced, range, total_lines, read_depth) =
            slice_lines(&markdown, opts.line_range, DEFAULT_OPEN_MAX_LINES);

        let mut metadata = Map::new();
        metadata.insert("provider".to_string(), Value::String("x_public".to_string()));
        metadata.insert("platform".to_string(), Value::String("x".to_string()));
        metadata.insert(
            "depth".to_string(),
            Value::String(opts.depth.as_str().to_string()),
        );
        metadata.insert("l0".to_string(), rec.to_metadata_json(false));
        metadata.insert("layers".to_string(), Value::Object(layers_map));
        if !layer_errors.is_empty() {
            metadata.insert("layer_errors".to_string(), Value::Object(layer_errors));
        }

        Ok(OpenResponse {
            locator: rec.canonical_url.clone(),
            canonical_key: canonicalize_locator(&rec.canonical_url),
            source: "x_public".to_string(),
            title,
            tier: EvidenceTier::Primary,
            read_depth,
            line_range: Some(range),
            total_lines,
            content: sliced,
            vault_zone: None,
            vault_status: None,
            wikilinks: Vec::new(),
            backlinks: Vec::new(),
            extracted_leads: Vec::new(),
            metadata: Value::Object(metadata),
            published_at,
            updated_at: None,
            observed_at: now_rfc3339(),
            ..Default::default()

        })
    }
}

fn extract_handle_from_x_url(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw.trim()).ok()?;
    let host = parsed
        .host_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !matches!(
        host.as_str(),
        "x.com" | "www.x.com" | "twitter.com" | "www.twitter.com"
    ) {
        return None;
    }
    let mut segs = parsed.path_segments()?;
    let owner = segs.next()?;
    let second = segs.next()?;
    if owner.eq_ignore_ascii_case("i") || !matches!(second, "status" | "article") {
        return None;
    }
    clean_handle_str(owner)
}

fn render_open_markdown(
    title: &str,
    rec: &L0Recognition,
    detail: Option<&Value>,
    article: Option<&Value>,
    comments: Option<&Value>,
    profile: Option<&Value>,
    works: Option<&Value>,
) -> String {
    let mut sections: Vec<String> = Vec::new();
    sections.push(format!("# {}", title));

    if let Some(d) = detail.filter(|v| v.is_object()) {
        let mut meta_lines: Vec<String> = Vec::new();
        let author_name = d
            .pointer("/author/name")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let screen_name = d
            .pointer("/ids/screen_name")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !author_name.is_empty() && !screen_name.is_empty() {
            meta_lines.push(format!("**Author:** {} (@{})", author_name, screen_name));
        } else if !author_name.is_empty() {
            meta_lines.push(format!("**Author:** {}", author_name));
        } else if !screen_name.is_empty() {
            meta_lines.push(format!("**Author:** @{}", screen_name));
        }
        if let Some(pub_at) = d.get("published_at").and_then(|v| v.as_str()) {
            meta_lines.push(format!("**Published:** {}", pub_at));
        }
        if let Some(kind) = d.get("kind").and_then(|v| v.as_str()) {
            meta_lines.push(format!("**Kind:** {}", kind));
        }
        meta_lines.push(format!("**URL:** {}", rec.canonical_url));

        if let Some(stats) = d.get("stats").and_then(|v| v.as_object()) {
            let mut stat_parts = Vec::new();
            for (k, label) in [
                ("likes", "likes"),
                ("shares", "shares"),
                ("comments", "comments"),
                ("views", "views"),
                ("bookmarks", "bookmarks"),
                ("quotes", "quotes"),
            ] {
                if let Some(n) = stats.get(k).and_then(|v| v.as_u64()) {
                    stat_parts.push(format!("{} {}", n, label));
                }
            }
            if !stat_parts.is_empty() {
                meta_lines.push(format!("**Engagement:** {}", stat_parts.join(" · ")));
            }
        }
        sections.push(meta_lines.join("\n"));

        if let Some(body_text) = d
            .pointer("/body/text")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            sections.push(body_text.to_string());
        }

        if d.get("acquisition_incomplete").and_then(|v| v.as_bool()) == Some(true) && article.is_none()
        {
            if let Some(gap) = d
                .get("gap_reason")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                sections.push(format!("> **Incomplete Notice:** {}", gap));
            }
        }

        if let Some(images) = d.get("images").and_then(|v| v.as_array()) {
            let img_lines: Vec<String> = images
                .iter()
                .filter_map(|v| v.as_str())
                .map(|u| format!("![image]({})", u))
                .collect();
            if !img_lines.is_empty() {
                sections.push(img_lines.join("\n"));
            }
        }

        if let Some(murl) = d.get("media_url").and_then(|v| v.as_str()) {
            let dur = d
                .get("duration_s")
                .and_then(|v| v.as_f64())
                .map(|s| format!(" ({:.1}s)", s))
                .unwrap_or_default();
            sections.push(format!("**Video:** {}{}", murl, dur));
        }

        if let Some(q) = d.get("quote").filter(|v| v.is_object()) {
            let qname = q.pointer("/author/name").and_then(|v| v.as_str()).unwrap_or("");
            let qhandle = q
                .pointer("/author/screen_name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let qtext = q.get("text").and_then(|v| v.as_str()).unwrap_or("");
            let who = match (qname.is_empty(), qhandle.is_empty()) {
                (false, false) => format!("{} (@{})", qname, qhandle),
                (false, true) => qname.to_string(),
                (true, false) => format!("@{}", qhandle),
                (true, true) => "Quoted post".to_string(),
            };
            let mut quote_lines = vec![format!("> **Quoted {}:**", who)];
            for line in qtext.lines() {
                quote_lines.push(format!("> {}", line));
            }
            sections.push(quote_lines.join("\n"));
        }
    }

    if let Some(a) = article.filter(|v| v.is_object()) {
        let art_title = a
            .get("title")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let heading = match art_title {
            Some(t) => format!("## Article: {}", t),
            None => "## Article".to_string(),
        };
        let mut art_lines = vec![heading];
        if let Some(au) = a.get("article_url").and_then(|v| v.as_str()) {
            art_lines.push(format!("**Article URL:** {}", au));
        }
        if let Some(body_text) = a
            .pointer("/body/text")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            art_lines.push(String::new());
            art_lines.push(body_text.to_string());
        }
        sections.push(art_lines.join("\n"));
    }

    if let Some(c) = comments.and_then(|v| v.as_object()) {
        let items = c
            .get("comments")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let total_str = c
            .get("reported_total")
            .and_then(|v| v.as_u64())
            .map(|n| n.to_string())
            .unwrap_or_else(|| "?".to_string());
        let mut lines = vec![format!("## Comments ({}/{})", items.len(), total_str)];
        if items.is_empty() {
            lines.push("_No comments returned._".to_string());
        } else {
            for item in items {
                let author = item.get("author").and_then(|v| v.as_str()).unwrap_or("");
                let text = item.get("text").and_then(|v| v.as_str()).unwrap_or("");
                let likes = item.get("likes").and_then(|v| v.as_u64()).unwrap_or(0);
                let is_author = item
                    .get("is_author")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let badge = if is_author { " [Author]" } else { "" };
                let likes_tag = if likes > 0 {
                    format!(" ({} likes)", likes)
                } else {
                    String::new()
                };
                let reply_tag = item
                    .get("reply_to")
                    .and_then(|v| v.as_str())
                    .map(|r| format!(" -> {}", r))
                    .unwrap_or_default();
                lines.push(format!(
                    "- **{}**{}{}{}: {}",
                    author, badge, likes_tag, reply_tag, text
                ));
            }
        }
        if let Some(cov) = c.get("coverage").and_then(|v| v.as_object()) {
            let pages = cov
                .get("pages_fetched")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let reason = cov
                .get("stop_reason")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            lines.push(format!("_Coverage: pages={}, stop_reason={}_", pages, reason));
        }
        sections.push(lines.join("\n"));
    }

    if let Some(p) = profile.and_then(|v| v.as_object()) {
        let mut lines = vec!["## Author Profile".to_string()];
        let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let sn = p.get("screen_name").and_then(|v| v.as_str()).unwrap_or("");
        let verified = p
            .get("verified")
            .and_then(|v| v.as_bool())
            .filter(|b| *b)
            .map(|_| " [Verified]")
            .unwrap_or("");
        lines.push(format!("- **Name:** {} (@{}){}", name, sn, verified));
        if let Some(bio) = p
            .get("bio")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            lines.push(format!("- **Bio:** {}", bio));
        }
        let followers = p.get("followers").and_then(|v| v.as_u64());
        let following = p.get("following").and_then(|v| v.as_u64());
        if followers.is_some() || following.is_some() {
            lines.push(format!(
                "- **Followers:** {} | **Following:** {}",
                followers
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "?".to_string()),
                following
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "?".to_string())
            ));
        }
        if let Some(loc) = p
            .get("location")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            lines.push(format!("- **Location:** {}", loc));
        }
        if let Some(joined) = p.get("joined").and_then(|v| v.as_str()) {
            lines.push(format!("- **Joined:** {}", joined));
        }
        sections.push(lines.join("\n"));
    }

    if let Some(w) = works.and_then(|v| v.as_object()) {
        let items = w
            .get("works")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut lines = vec![format!("## Recent Author Works ({})", items.len())];
        if items.is_empty() {
            lines.push("_No works returned._".to_string());
        } else {
            for item in items {
                let kind = item
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .unwrap_or("thread");
                let wtitle = item.get("title").and_then(|v| v.as_str()).unwrap_or("");
                let wurl = item.get("url").and_then(|v| v.as_str()).unwrap_or("");
                let wpub = item
                    .get("published_at")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                lines.push(format!("- [{}] **{}** ({}) — {}", kind, wtitle, wpub, wurl));
            }
        }
        sections.push(lines.join("\n"));
    }

    sections.join("\n\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ReadDepth;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    type MockHandler =
        Arc<dyn Fn(&str) -> (u16, Vec<(String, String)>, Vec<u8>) + Send + Sync + 'static>;

    async fn spawn_mock_server(handler: MockHandler) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{}", addr);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let target = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_string();
                    let (status, headers, body) = handler(&target);
                    let reason = match status {
                        200 => "OK",
                        301 => "Moved Permanently",
                        302 => "Found",
                        401 => "Unauthorized",
                        403 => "Forbidden",
                        404 => "Not Found",
                        429 => "Too Many Requests",
                        502 => "Bad Gateway",
                        _ => "Status",
                    };
                    let mut raw = format!(
                        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                        status,
                        reason,
                        body.len()
                    );
                    for (k, v) in headers {
                        raw.push_str(&format!("{}: {}\r\n", k, v));
                    }
                    raw.push_str("\r\n");
                    let _ = stream.write_all(raw.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                });
            }
        });

        (base, handle)
    }

    fn json_resp(status: u16, val: Value) -> (u16, Vec<(String, String)>, Vec<u8>) {
        (status, Vec::new(), serde_json::to_vec(&val).unwrap())
    }

    fn sample_article(aid: &str) -> Value {
        json!({
            "id": aid,
            "title": "Deep Dive into FxEmbed Architecture",
            "preview_text": "Short preview text.",
            "cover_media": {
                "media_info": {
                    "__typename": "ApiImage",
                    "original_img_url": "https://pbs.twimg.com/media/cover123.jpg"
                }
            },
            "media_entities": [
                {
                    "media_id": "m_inline_1",
                    "media_info": {
                        "__typename": "ApiImage",
                        "original_img_url": "https://pbs.twimg.com/media/inline1.png"
                    }
                },
                {
                    "media_id": "m_bad_host",
                    "media_info": {
                        "__typename": "ApiImage",
                        "original_img_url": "https://evil.example/tracker.png"
                    }
                }
            ],
            "content": {
                "blocks": [
                    {"type": "header-one", "text": "Introduction", "entityRanges": []},
                    {
                        "type": "unstyled",
                        "text": "🚀 Check docs here for bold italic code.",
                        "entityRanges": [{"offset": 9, "length": 4, "key": 0}],
                        "inlineStyleRanges": [
                            {"offset": 23, "length": 4, "style": "BOLD"},
                            {"offset": 28, "length": 6, "style": "ITALIC"},
                            {"offset": 35, "length": 4, "style": "CODE"}
                        ]
                    },
                    {"type": "header-two", "text": "Steps", "entityRanges": []},
                    {"type": "ordered-list-item", "text": "First step", "entityRanges": []},
                    {"type": "ordered-list-item", "text": "Second step", "entityRanges": []},
                    {"type": "unordered-list-item", "text": "Bullet point", "entityRanges": []},
                    {"type": "blockquote", "text": "Key takeaway line", "entityRanges": []},
                    {"type": "code-block", "text": "x = 1", "entityRanges": []},
                    {"type": "code-block", "text": "y = 2", "entityRanges": []},
                    {"type": "atomic", "text": " ", "entityRanges": [{"offset": 0, "length": 1, "key": 1}]},
                    {"type": "atomic", "text": " ", "entityRanges": [{"offset": 0, "length": 1, "key": 2}]},
                    {"type": "atomic", "text": " ", "entityRanges": [{"offset": 0, "length": 1, "key": 3}]},
                    {"type": "atomic", "text": " ", "entityRanges": [{"offset": 0, "length": 1, "key": 4}]},
                    {"type": "atomic", "text": " ", "entityRanges": [{"offset": 0, "length": 1, "key": 5}]}
                ],
                "entityMap": [
                    {"key": "0", "value": {"type": "LINK", "data": {"url": "https://example.org/spec"}}},
                    {"key": "1", "value": {"type": "DIVIDER", "data": {}}},
                    {"key": "2", "value": {"type": "MEDIA", "data": {"mediaItems": [{"mediaId": "m_inline_1"}]}}},
                    {"key": "3", "value": {"type": "MEDIA", "data": {"mediaItems": [{"mediaId": "m_bad_host"}]}}},
                    {"key": "4", "value": {"type": "MARKDOWN", "data": {"markdown": "**Embedded table**"}}},
                    {"key": "5", "value": {"type": "TWEET", "data": {"tweetId": "1234567890"}}}
                ]
            }
        })
    }

    fn sample_v2_status(tid: &str, article: Option<Value>) -> Value {
        json!({
            "code": 200,
            "message": "OK",
            "status": {
                "id": tid,
                "url": format!("https://x.com/alice_dev/status/{}", tid),
                "text": "Hello world from FxEmbed v2",
                "author": {
                    "id": "999000111",
                    "name": "Alice Dev",
                    "screen_name": "alice_dev",
                    "avatar_url": "https://pbs.twimg.com/profile_images/1/avatar.jpg"
                },
                "replies": 42,
                "reposts": 18,
                "likes": 320,
                "bookmarks": 55,
                "quotes": 7,
                "views": 12400,
                "created_at": "Fri Dec 11 04:02:14 +0000 2026",
                "created_timestamp": 1765425734,
                "lang": "en",
                "media": {
                    "photos": [{"url": "https://pbs.twimg.com/media/p1.jpg"}],
                    "videos": [{
                        "type": "video",
                        "duration": 42.5,
                        "variants": [
                            {"content_type": "video/mp4", "bitrate": 320000, "url": "https://video.twimg.com/low.mp4"},
                            {"content_type": "video/mp4", "bitrate": 2176000, "url": "https://video.twimg.com/high.mp4"}
                        ]
                    }]
                },
                "quote": {
                    "id": "1999999999999999000",
                    "text": "Original thesis",
                    "author": {"id": "777", "name": "Bob", "screen_name": "bob_q"},
                    "created_at": "Thu Dec 10 10:00:00 +0000 2026",
                    "media": {"photos": [{"url": "https://pbs.twimg.com/media/q1.jpg"}]}
                },
                "article": article
            }
        })
    }

    fn make_rec(tid: &str, canonical_url: &str, fetch_url: &str, content_kind: &str) -> L0Recognition {
        L0Recognition {
            source_id: "x".to_string(),
            canonical_id: tid.to_string(),
            canonical_url: canonical_url.to_string(),
            fetch_url: fetch_url.to_string(),
            content_kind: content_kind.to_string(),
            resolved_from: canonical_url.to_string(),
            has_sensitive_params: false,
        }
    }

    #[tokio::test]
    async fn test_validate_fxembed_url_and_resolved_ips() {
        for bad in [
            "http://api.fxtwitter.com/2/status/123",
            "https://evil.example/2/status/123",
            "https://127.0.0.1/2/status/123",
            "https://user:pass@api.fxtwitter.com/2/status/123",
            "https://@api.fxtwitter.com/2/status/123",
            "https://api.fxtwitter.com:8443/2/status/123",
            "https://api.fxtwitter.com/2/status/123#frag",
            "https://api.fxtwitter.com/2/status/123#",
        ] {
            let err = validate_fxembed_url(bad, false).await.unwrap_err();
            assert!(is_fxembed_security_err(&err), "expected security stop for {}", bad);
        }

        let ok = validate_fxembed_url("https://API.FXTWITTER.COM.:443/2/status/123", false)
            .await
            .unwrap();
        assert_eq!(ok.host_str(), Some("api.fxtwitter.com"));

        for blocked in [
            "127.0.0.1",
            "10.0.0.5",
            "169.254.169.254",
            "192.168.1.10",
            "172.16.0.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(validate_resolved_ips([ip]).is_err(), "expected {} blocked", blocked);
        }

        for allowed in ["104.21.16.42", "198.18.0.42", "198.19.255.10"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(validate_resolved_ips([ip]).is_ok(), "expected {} allowed", allowed);
        }
        assert!(validate_resolved_ips([]).is_err());
    }

    #[test]
    fn test_clean_media_url_and_safe_bio() {
        assert_eq!(
            clean_media_url("https://pbs.twimg.com:443/media/good.jpg?name=orig#frag").as_deref(),
            Some("https://pbs.twimg.com/media/good.jpg?name=orig")
        );
        assert_eq!(
            clean_media_url("https://video.twimg.com/v/clip.mp4").as_deref(),
            Some("https://video.twimg.com/v/clip.mp4")
        );
        assert_eq!(
            clean_media_url("https://abs.twimg.com/emoji/v2/72x72/1f680.png").as_deref(),
            Some("https://abs.twimg.com/emoji/v2/72x72/1f680.png")
        );
        for bad in [
            "http://pbs.twimg.com/a.jpg",
            "https://evil.example/a.jpg",
            "https://user:pw@pbs.twimg.com/a.jpg",
            "https://@pbs.twimg.com/a.jpg",
            "https://pbs.twimg.com:8443/a.jpg",
        ] {
            assert!(clean_media_url(bad).is_none(), "expected None for {}", bad);
        }

        assert_eq!(
            safe_bio("Reach alice.dev+1@example.org or +86-13800138000 / 13900139000!"),
            "Reach [联系方式省略] or [联系方式省略] / [联系方式省略]!"
        );
        assert_eq!(safe_bio("ID 123456789012 untouched"), "ID 123456789012 untouched");
        assert_eq!(safe_bio("9+86-13800138000"), "9+[联系方式省略]");
    }

    #[tokio::test]
    async fn test_detail_v2_and_v1_fallback_and_no_fallback_on_429_403() {
        let tid = "2000000000000000101";
        let tid_v1 = "2000000000000000102";
        let tid_429 = "2000000000000000103";
        let tid_403 = "2000000000000000104";
        let v1_calls_for_429 = Arc::new(AtomicUsize::new(0));
        let v1_calls_c = v1_calls_for_429.clone();

        let (base, srv) = spawn_mock_server(Arc::new(move |target| {
            if target == format!("/2/status/{}", tid) {
                json_resp(200, sample_v2_status(tid, None))
            } else if target == format!("/2/status/{}", tid_v1) {
                json_resp(404, json!({"code": 404, "message": "Not Found"}))
            } else if target == format!("/status/{}", tid_v1) {
                json_resp(
                    200,
                    json!({
                        "code": 200,
                        "tweet": {
                            "id": tid_v1,
                            "text": "Fallback v1 body",
                            "author": {"id": "888", "name": "V1 Author", "screen_name": "v1_auth"},
                            "retweets": 12,
                            "likes": 99,
                            "replies": 3,
                            "created_timestamp": 1765425734
                        }
                    }),
                )
            } else if target == format!("/2/status/{}", tid_429) {
                json_resp(429, json!({"code": 429, "message": "Rate limit"}))
            } else if target == format!("/status/{}", tid_429) {
                v1_calls_c.fetch_add(1, Ordering::SeqCst);
                json_resp(200, json!({"code": 200}))
            } else if target == format!("/2/status/{}", tid_403) {
                json_resp(403, json!({"code": 403, "message": "Forbidden"}))
            } else {
                json_resp(404, json!({"code": 404}))
            }
        }))
        .await;

        let client = XPublicClient::with_mock_base(&base);

        let d = client.fetch_detail(tid).await.unwrap();
        assert_eq!(d["kind"], "video");
        assert_eq!(d["published_at"], "2026-12-11T04:02:14+00:00");
        assert_eq!(d["media_url"], "https://video.twimg.com/high.mp4");
        assert_eq!(d["images"], json!(["https://pbs.twimg.com/media/p1.jpg"]));
        assert_eq!(d["stats"]["shares"], 18);
        assert_eq!(d["quote"]["id"], "1999999999999999000");

        let d1 = client.fetch_detail(tid_v1).await.unwrap();
        assert_eq!(d1["body"]["text"], "Fallback v1 body");
        assert_eq!(d1["body"]["complete"], true);
        assert_eq!(d1["stats"]["shares"], 12);

        let err_429 = client.fetch_detail(tid_429).await.unwrap_err();
        assert!(matches!(
            err_429.downcast_ref::<FxEmbedError>(),
            Some(FxEmbedError::RateLimit(_))
        ));
        assert_eq!(v1_calls_for_429.load(Ordering::SeqCst), 0);

        let err_403 = client.fetch_detail(tid_403).await.unwrap_err();
        assert!(matches!(
            err_403.downcast_ref::<FxEmbedError>(),
            Some(FxEmbedError::Risk(_))
        ));

        srv.abort();
    }

    #[tokio::test]
    async fn test_article_utf16_entities_inline_styles_and_preview_rejection() {
        let tid = "2131293738903433657";
        let aid = "2130848839448076288";
        let tid_prev = "2000000000000000200";

        let (base, srv) = spawn_mock_server(Arc::new(move |target| {
            if target == format!("/2/status/{}", tid) {
                json_resp(200, sample_v2_status(tid, Some(sample_article(aid))))
            } else if target == format!("/2/status/{}", tid_prev) {
                json_resp(
                    200,
                    sample_v2_status(
                        tid_prev,
                        Some(json!({
                            "id": "111",
                            "title": "Preview Only",
                            "preview_text": "Only preview",
                            "content": {
                                "blocks": [{"type": "unstyled", "text": "Only preview", "entityRanges": []}],
                                "entityMap": []
                            }
                        })),
                    ),
                )
            } else {
                json_resp(404, json!({"code": 404}))
            }
        }))
        .await;

        let client = XPublicClient::with_mock_base(&base);
        let art = client
            .fetch_article(tid, Some(&format!("https://x.com/i/article/{}", aid)))
            .await
            .unwrap();
        let body = art["body"]["text"].as_str().unwrap();
        assert!(body.contains("![cover](https://pbs.twimg.com/media/cover123.jpg)"));
        assert!(body.contains("# Introduction"));
        assert!(body.contains("🚀 Check [docs](https://example.org/spec) here for **bold** *italic* `code`."));
        assert!(body.contains("1. First step"));
        assert!(body.contains("2. Second step"));
        assert!(body.contains("- Bullet point"));
        assert!(body.contains("> Key takeaway line"));
        assert!(body.contains("```\nx = 1\ny = 2\n```"));
        assert!(body.contains("---"));
        assert!(body.contains("![media](https://pbs.twimg.com/media/inline1.png)"));
        assert!(body.contains("**Embedded table**"));
        assert!(body.contains("https://x.com/i/web/status/1234567890"));
        assert!(!body.contains("evil.example"));
        assert_eq!(art["coverage"]["evidence_semantics"], FXEMBED_EVIDENCE_SEMANTICS);
        assert_eq!(art["coverage"]["completeness_proof"], FXEMBED_COMPLETENESS_PROOF);

        // Article ID mismatch rejected
        assert!(client
            .fetch_article(tid, Some("https://x.com/i/article/9999999"))
            .await
            .is_err());

        // Preview-only article rejected
        assert!(client.fetch_article(tid_prev, None).await.is_err());

        srv.abort();
    }

    #[tokio::test]
    async fn test_comments_pagination_and_author_layers() {
        let tid = "2000000000000000300";
        let profile_calls = Arc::new(AtomicUsize::new(0));
        let prof_c = profile_calls.clone();
        let works_calls = Arc::new(AtomicUsize::new(0));
        let works_c = works_calls.clone();

        let (base, srv) = spawn_mock_server(Arc::new(move |target| {
            if target == format!("/2/conversation/{}?count=20", tid) {
                json_resp(
                    200,
                    json!({
                        "code": 200,
                        "status": {"id": tid, "replies": 25, "author": {"id": "10", "screen_name": "op_user"}},
                        "thread": [
                            {"id": tid, "text": "root skip", "author": {"id": "10", "screen_name": "op_user"}},
                            {"id": "501", "text": "Self thread", "author": {"id": "10", "screen_name": "op_user"}, "likes": 11, "replying_to": {"status": tid}}
                        ],
                        "replies": [
                            {"id": "502", "text": "Top reply", "author": {"id": "20", "name": "C20", "screen_name": "c20"}, "likes": 3, "replying_to": null}
                        ],
                        "cursor": {"bottom": "CUR_1"}
                    }),
                )
            } else if target == format!("/2/conversation/{}?count=20&cursor=CUR_1", tid) {
                json_resp(
                    200,
                    json!({
                        "code": 200,
                        "replies": [
                            {"id": "504", "text": "Page 2 reply", "author": {"id": "30", "name": "C30"}, "likes": 1},
                            {"id": "502", "text": "Dup skip", "author": {"id": "20", "name": "C20"}, "likes": 99}
                        ],
                        "cursor": {"bottom": "CUR_1"}
                    }),
                )
            } else if target == "/2/profile/op_user" {
                let n = prof_c.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    json_resp(404, json!({"code": 404}))
                } else {
                    json_resp(
                        200,
                        json!({
                            "code": 200,
                            "user": {
                                "id": "10",
                                "screen_name": "op_user",
                                "name": "OP Name",
                                "description": "Contact me@example.com or 13800138000",
                                "followers": 5400,
                                "following": 180,
                                "verification": {"verified": true},
                                "avatar_url": "https://evil.example/av.jpg",
                                "location": "Tokyo",
                                "joined": "Mon Feb 01 04:04:01 +0000 2021"
                            }
                        }),
                    )
                }
            } else if target == "/2/profile/fallback_user" {
                json_resp(404, json!({"code": 404}))
            } else if target == format!("/2/status/{}", tid) {
                json_resp(
                    200,
                    json!({
                        "code": 200,
                        "status": {
                            "id": tid,
                            "author": {
                                "id": "77",
                                "screen_name": "fallback_user",
                                "name": "Fallback",
                                "followers": 99,
                                "following": 5,
                                "avatar_url": "https://pbs.twimg.com/profile_images/1/ok.jpg"
                            }
                        }
                    }),
                )
            } else if target == "/2/profile/op_user/statuses?count=20&with_replies=1" {
                let n = works_c.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    json_resp(404, json!({"code": 404}))
                } else {
                    json_resp(
                        200,
                        json!({
                            "code": 200,
                            "results": [
                                {"id": "101", "text": "Own post", "author": {"id": "10", "screen_name": "op_user"}, "likes": 10},
                                {"id": "102", "text": "Self reply", "author": {"id": "10", "screen_name": "op_user"}, "replying_to": {"screen_name": "op_user"}},
                                {"id": "103", "text": "Other reply", "author": {"id": "10", "screen_name": "op_user"}, "replying_to": {"screen_name": "other"}},
                                {"id": "104", "text": "Repost", "author": {"id": "99", "screen_name": "someone"}, "reposted_by": {"screen_name": "op_user"}},
                                {"id": "105", "text": "Promo", "author": {"id": "10", "screen_name": "op_user"}, "article": {"id": "555", "title": "My Article"}}
                            ],
                            "cursor": {"bottom": "NEXT_1"}
                        }),
                    )
                }
            } else {
                json_resp(404, json!({"code": 404}))
            }
        }))
        .await;

        let client = XPublicClient::with_mock_base(&base);

        let comments = client.fetch_comments(tid, 5, 20).await.unwrap();
        let ids: Vec<&str> = comments["comments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["501", "502", "504"]);
        assert_eq!(comments["comments"][0]["is_author"], true);
        assert_eq!(comments["coverage"]["stop_reason"], "cursor_loop");
        assert_eq!(comments["coverage"]["pages_fetched"], 2);

        let prof = client.fetch_author_profile("op_user", None).await.unwrap();
        assert_eq!(prof["bio"], "Contact [联系方式省略] or [联系方式省略]");
        assert_eq!(prof["avatar"], Value::Null);
        assert_eq!(prof["joined"], "2021-02-01T04:04:01+00:00");
        assert_eq!(profile_calls.load(Ordering::SeqCst), 2);

        let fb_prof = client
            .fetch_author_profile("fallback_user", Some(tid))
            .await
            .unwrap();
        assert_eq!(fb_prof["name"], "Fallback");
        assert_eq!(
            fb_prof["avatar"],
            "https://pbs.twimg.com/profile_images/1/ok.jpg"
        );

        let works = client.fetch_author_works("op_user", 20, false).await.unwrap();
        let wids: Vec<&str> = works["works"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["id"].as_str().unwrap())
            .collect();
        assert_eq!(wids, vec!["101", "102", "105"]);
        assert_eq!(works["works"][2]["kind"], "article");
        assert_eq!(works_calls.load(Ordering::SeqCst), 2);

        srv.abort();
    }

    #[tokio::test]
    async fn test_security_redirects_and_5mib_ceiling() {
        let (base, srv) = spawn_mock_server(Arc::new(move |target| {
            if target == "/2/status/10" {
                (
                    302,
                    vec![("Location".into(), "https://evil.example/2/status/10".into())],
                    Vec::new(),
                )
            } else if target.starts_with("/2/status/20") {
                (
                    302,
                    vec![("Location".into(), "/2/status/20?hop=next".into())],
                    Vec::new(),
                )
            } else if target == "/2/status/30" {
                (200, Vec::new(), vec![b'a'; MAX_RESPONSE_BYTES + 1])
            } else if target == "/2/status/40" {
                (
                    302,
                    vec![("Location".into(), "/2/status/41".into())],
                    Vec::new(),
                )
            } else if target == "/2/status/41" {
                json_resp(200, sample_v2_status("40", None))
            } else {
                json_resp(404, json!({"code": 404}))
            }
        }))
        .await;

        let client = XPublicClient::with_mock_base(&base);

        // Cross-host redirect blocked
        let cross_err = client.fetch_detail("10").await.unwrap_err();
        assert!(is_fxembed_security_err(&cross_err));

        // > 3 redirects blocked
        let loop_err = client.fetch_detail("20").await.unwrap_err();
        assert!(is_fxembed_security_err(&loop_err));

        // > 5 MiB body blocked
        let big_err = client.fetch_detail("30").await.unwrap_err();
        assert!(is_fxembed_security_err(&big_err));

        // Same-host redirect within 3 hops succeeds
        let ok = client.fetch_detail("40").await.unwrap();
        assert_eq!(ok["ids"]["source_status_id"], "40");

        srv.abort();
    }

    #[tokio::test]
    async fn test_open_x_standard_deep_reuses_status_payload_and_respects_layers() {
        let tid = "2131293738903433657";
        let aid = "2130848839448076288";
        let status_hits = Arc::new(AtomicUsize::new(0));
        let status_c = status_hits.clone();

        let (base, srv) = spawn_mock_server(Arc::new(move |target| {
            if target == format!("/2/status/{}", tid) {
                status_c.fetch_add(1, Ordering::SeqCst);
                json_resp(200, sample_v2_status(tid, Some(sample_article(aid))))
            } else if target == format!("/2/conversation/{}?count=20", tid) {
                json_resp(
                    200,
                    json!({
                        "code": 200,
                        "status": {"id": tid, "replies": 1, "author": {"id": "999000111", "screen_name": "alice_dev"}},
                        "replies": [{"id": "701", "text": "Great article!", "author": {"id": "2", "name": "Bob"}, "likes": 3}]
                    }),
                )
            } else if target == "/2/profile/alice_dev" {
                json_resp(
                    200,
                    json!({
                        "code": 200,
                        "user": {
                            "id": "999000111",
                            "screen_name": "alice_dev",
                            "name": "Alice Dev",
                            "description": "Email alice@example.com",
                            "followers": 100,
                            "following": 10,
                            "verified": true
                        }
                    }),
                )
            } else if target == "/2/profile/alice_dev/statuses?count=20&with_replies=1" {
                json_resp(
                    200,
                    json!({
                        "code": 200,
                        "results": [{"id": "801", "text": "Earlier work", "author": {"id": "999000111", "screen_name": "alice_dev"}}]
                    }),
                )
            } else {
                json_resp(404, json!({"code": 404}))
            }
        }))
        .await;

        let client = XPublicClient::with_mock_base(&base);
        let rec = make_rec(
            tid,
            &format!("https://x.com/i/web/status/{}", tid),
            &format!("https://x.com/alice_dev/status/{}", tid),
            "thread",
        );

        // Standard depth: detail + article (reusing /2/status/{tid}) + 1 page comments
        let std_resp = client.open_x(&rec, &OpenOptions::default()).await.unwrap();
        assert_eq!(status_hits.load(Ordering::SeqCst), 1);
        assert_eq!(std_resp.source, "x_public");
        assert_eq!(std_resp.locator, rec.canonical_url);
        assert_eq!(std_resp.metadata["provider"], "x_public");
        assert_eq!(std_resp.metadata["platform"], "x");
        assert_eq!(std_resp.metadata["depth"], "standard");
        assert!(std_resp.metadata["layers"]["detail"].is_object());
        assert!(std_resp.metadata["layers"]["article"].is_object());
        assert!(std_resp.metadata["layers"]["comments"].is_object());
        assert!(std_resp.metadata["layers"]["author_profile"].is_null());
        assert!(std_resp.content.contains("## Article: Deep Dive into FxEmbed Architecture"));
        assert!(std_resp.content.contains("Great article!"));

        // Deep depth: all 5 layers
        status_hits.store(0, Ordering::SeqCst);
        let deep_opts = OpenOptions {
            depth: OpenDepth::Deep,
            line_range: Some((1, 5)),
            ..OpenOptions::default()
        };
        let deep_resp = client.open_x(&rec, &deep_opts).await.unwrap();
        assert_eq!(status_hits.load(Ordering::SeqCst), 1);
        assert_eq!(deep_resp.metadata["depth"], "deep");
        assert_eq!(deep_resp.line_range, Some((1, 5)));
        assert_eq!(deep_resp.read_depth, ReadDepth::PartialWindow);
        assert!(deep_resp.metadata["layers"]["author_profile"].is_object());
        assert!(deep_resp.metadata["layers"]["author_works"].is_object());
        assert_eq!(
            deep_resp.metadata["layers"]["author_profile"]["bio"],
            "Email [联系方式省略]"
        );

        // /i/article/{aid} with source_status_id succeeds; without source_status_id fails closed
        let art_rec = make_rec(
            aid,
            &format!("https://x.com/i/article/{}", aid),
            &format!("https://x.com/i/article/{}", aid),
            "article",
        );
        assert!(client.open_x(&art_rec, &OpenOptions::default()).await.is_err());

        let art_opts = OpenOptions {
            layers: Some(vec!["article".to_string()]),
            source_status_id: Some(tid.to_string()),
            ..OpenOptions::default()
        };
        let art_resp = client.open_x(&art_rec, &art_opts).await.unwrap();
        assert!(art_resp.metadata["layers"]["article"].is_object());
        assert!(art_resp.metadata["layers"]["detail"].is_null());

        srv.abort();
    }

    #[test]
    fn test_utf16_inline_style_combinations_and_nested_links() {
        let mut entity_map = HashMap::new();
        let mut link_ent = Map::new();
        link_ent.insert("type".to_string(), Value::String("LINK".to_string()));
        link_ent.insert(
            "data".to_string(),
            json!({"url": "https://example.org/spec"}),
        );
        entity_map.insert("0".to_string(), link_ent);

        // Both bold + italic, bold wrapping code, italic wrapping bold, whitespace trimming, bold link
        let rendered = apply_utf16_formatting(
            "Both and run code and bold link ",
            Some(&json!([{"offset": 27, "length": 4, "key": 0}])),
            Some(&json!([
                {"offset": 0, "length": 4, "style": "BOLD"},
                {"offset": 0, "length": 4, "style": "ITALIC"},
                {"offset": 9, "length": 8, "style": "BOLD"},
                {"offset": 13, "length": 4, "style": "CODE"},
                {"offset": 22, "length": 10, "style": "BOLD"}
            ])),
            &entity_map,
        );
        assert_eq!(
            rendered,
            "***Both*** and **run `code`** and **bold** [**link**](https://example.org/spec) "
        );

        // Bold inside Code must not inject `**` inside backticks
        let code_only = apply_utf16_formatting(
            "use_fn_name",
            None,
            Some(&json!([
                {"offset": 0, "length": 11, "style": "CODE"},
                {"offset": 4, "length": 2, "style": "BOLD"}
            ])),
            &entity_map,
        );
        assert_eq!(code_only, "`use_fn_name`");
    }

    #[tokio::test]
    async fn test_detail_edge_cases_comments_partial_and_open_x_errors() {
        let tid_mismatch = "2000000000000000601";
        let tid_tco = "2000000000000000602";
        let tid_partial_c = "2000000000000000603";
        let tid_plain = "2000000000000000604";

        let (base, srv) = spawn_mock_server(Arc::new(move |target| {
            if target == format!("/2/status/{}", tid_mismatch) {
                json_resp(200, sample_v2_status("9999999999999999999", None))
            } else if target == format!("/2/status/{}", tid_tco) {
                json_resp(
                    200,
                    json!({
                        "code": 200,
                        "status": {
                            "id": tid_tco,
                            "text": "https://t.co/xyz987",
                            "author": {"id": "1", "name": "A", "screen_name": "a"}
                        }
                    }),
                )
            } else if target == format!("/2/conversation/{}?count=20", tid_partial_c) {
                json_resp(
                    200,
                    json!({
                        "code": 200,
                        "status": {"id": tid_partial_c, "replies": 50, "author": {"id": "10", "screen_name": "op"}},
                        "replies": [{"id": "601", "text": "First page comment", "author": {"name": "A"}}],
                        "cursor": {"bottom": "CUR_P2"}
                    }),
                )
            } else if target == format!("/2/conversation/{}?count=20&cursor=CUR_P2", tid_partial_c) {
                json_resp(429, json!({"code": 429, "message": "Rate Limit"}))
            } else if target == format!("/2/status/{}", tid_plain) {
                json_resp(
                    200,
                    json!({
                        "code": 200,
                        "status": {
                            "id": tid_plain,
                            "text": "Plain status post",
                            "author": {"id": "10", "name": "Alice", "screen_name": "alice_dev"},
                            "media": {
                                "photos": [
                                    {"url": "https://evil.example/bad.jpg"},
                                    {"url": "https://pbs.twimg.com/media/ok.jpg"}
                                ]
                            }
                        }
                    }),
                )
            } else if target == format!("/2/conversation/{}?count=20", tid_plain) {
                json_resp(429, json!({"code": 429, "message": "Rate limit"}))
            } else if target == "/2/profile/wrong_author" {
                json_resp(404, json!({"code": 404}))
            } else if target == "/2/profile/alice_dev/statuses?count=10&with_replies=1" {
                json_resp(
                    200,
                    json!({
                        "code": 200,
                        "results": [
                            {"id": "101", "text": "Own", "author": {"id": "10", "screen_name": "alice_dev"}},
                            {"id": "103", "text": "Reply", "author": {"id": "10", "screen_name": "alice_dev"}, "replying_to": {"screen_name": "other"}},
                            {"id": "104", "text": "Repost", "author": {"id": "99", "screen_name": "other"}, "reposted_by": {"screen_name": "alice_dev"}}
                        ]
                    }),
                )
            } else {
                json_resp(404, json!({"code": 404}))
            }
        }))
        .await;

        let client = XPublicClient::with_mock_base(&base);

        // Status ID mismatch rejected
        let mismatch_err = client.fetch_detail(tid_mismatch).await.unwrap_err();
        assert!(mismatch_err.to_string().contains("mismatch"));

        // t.co-only tweet marked incomplete
        let tco = client.fetch_detail(tid_tco).await.unwrap();
        assert_eq!(tco["acquisition_incomplete"], true);
        assert_eq!(tco["body"]["complete"], false);

        // Page 2 comments 429 returns honest partial coverage
        let partial_c = client.fetch_comments(tid_partial_c, 3, 20).await.unwrap();
        assert_eq!(partial_c["coverage"]["pages_fetched"], 1);
        assert_eq!(partial_c["coverage"]["has_more_cursor"], true);
        assert_eq!(partial_c["coverage"]["stop_reason"], "RateLimitStop");
        assert_eq!(partial_c["coverage"]["complete"], false);

        // Status fallback belonging to another author fails closed
        let wrong_prof = client
            .fetch_author_profile("wrong_author", Some(tid_plain))
            .await
            .unwrap_err();
        assert!(wrong_prof.to_string().contains("screen_name mismatch"));

        // include_replies=true includes replies to others while still excluding reposts
        let works_inc = client
            .fetch_author_works("alice_dev", 10, true)
            .await
            .unwrap();
        let wids: Vec<&str> = works_inc["works"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["id"].as_str().unwrap())
            .collect();
        assert_eq!(wids, vec!["101", "103"]);

        // open_x l0_only skips network and produces L0 metadata
        let rec_plain = make_rec(
            tid_plain,
            &format!("https://x.com/i/web/status/{}", tid_plain),
            &format!("https://x.com/alice_dev/status/{}", tid_plain),
            "thread",
        );
        let l0_resp = client
            .open_x(
                &rec_plain,
                &OpenOptions {
                    l0_only: true,
                    ..OpenOptions::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(l0_resp.source, "x_public");
        assert_eq!(l0_resp.metadata["layers"], json!({}));

        // open_x Standard tolerates secondary comments 429 while keeping detail & layer_errors
        let std_plain = client
            .open_x(&rec_plain, &OpenOptions::default())
            .await
            .unwrap();
        assert_eq!(
            std_plain.metadata["layers"]["detail"]["images"],
            json!(["https://pbs.twimg.com/media/ok.jpg"])
        );
        assert!(std_plain.metadata["layers"]["article"].is_null());
        assert!(std_plain.metadata["layer_errors"]["comments"].is_string());

        // open_x rejects unknown layer names & non-x source_id
        assert!(client
            .open_x(
                &rec_plain,
                &OpenOptions {
                    layers: Some(vec!["bogus".to_string()]),
                    ..OpenOptions::default()
                },
            )
            .await
            .is_err());

        let mut bad_rec = rec_plain.clone();
        bad_rec.source_id = "reddit".to_string();
        assert!(client
            .open_x(&bad_rec, &OpenOptions::default())
            .await
            .is_err());

        srv.abort();
    }
}
