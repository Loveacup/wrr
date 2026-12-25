use crate::types::{strip_sensitive_query, url_has_sensitive_params, SENSITIVE_PARAMS};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use std::time::Duration;
use url::{Host, Position, Url};

const MOBILE_UA: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1";
const DEFAULT_UA: &str = "Mozilla/5.0";
const MOBILE_SHORT_HOSTS: &[&str] = &["xhslink.cn", "xhslink.com", "xhs.cn"];
const MAX_REDIRECT_HOPS: usize = 8;
const MAX_HTML_SNIFF_BYTES: usize = 64 * 1024;
const REDIRECT_TIMEOUT_SECS: u64 = 10;

/// Pure tracking query parameters stripped from canonical URLs while keeping business parameters.
const TRACKING_PARAMS: &[&str] = &[
    "r",
    "fbclid",
    "gclid",
    "mc_cid",
    "mc_eid",
    "triedredirect",
    "igshid",
    "si",
    "spm",
    "_hsenc",
    "_hsmi",
    "mkt_tok",
    "ref_src",
    "ref_url",
    "yclid",
    "msclkid",
    "dclid",
    "twclid",
    "s_cid",
    "vd_source",
    "_ga",
    "_gl",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L0Error {
    SsrfBlocked(String),
    InvalidUrl(String),
    RedirectFailed(String),
    NoContentId { source_id: String, message: String },
}

impl fmt::Display for L0Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SsrfBlocked(msg) => write!(f, "ssrf_blocked: {}", msg),
            Self::InvalidUrl(msg) => write!(f, "invalid_url: {}", msg),
            Self::RedirectFailed(msg) => write!(f, "redirect_failed: {}", msg),
            Self::NoContentId { source_id, message } => {
                write!(f, "no_content_id ({}): {}", source_id, message)
            }
        }
    }
}

impl std::error::Error for L0Error {}

/// Returns `true` when `err` (or any error in its cause chain) is an SSRF block.
pub fn is_ssrf_error(err: &anyhow::Error) -> bool {
    if err
        .chain()
        .any(|cause| matches!(cause.downcast_ref::<L0Error>(), Some(L0Error::SsrfBlocked(_))))
    {
        return true;
    }
    err.to_string()
        .to_ascii_lowercase()
        .contains("ssrf_blocked")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L0Recognition {
    pub source_id: String,
    pub canonical_id: String,
    pub canonical_url: String,
    pub fetch_url: String,
    pub content_kind: String,
    pub resolved_from: String,
    pub has_sensitive_params: bool,
}

impl L0Recognition {
    /// Serializes recognition metadata for persistence or ephemeral execution.
    ///
    /// When `!include_ephemeral_fetch_url && self.has_sensitive_params`, `fetch_url` is stripped
    /// via `crate::types::strip_sensitive_query` so sensitive parameters never reach disk logs.
    pub fn to_metadata_json(&self, include_ephemeral_fetch_url: bool) -> serde_json::Value {
        let fetch_url = if !include_ephemeral_fetch_url
            && (self.has_sensitive_params || url_has_sensitive_params(&self.fetch_url))
        {
            strip_sensitive_query(&self.fetch_url)
        } else {
            self.fetch_url.clone()
        };
        let resolved_from = if !include_ephemeral_fetch_url
            && url_has_sensitive_params(&self.resolved_from)
        {
            strip_sensitive_query(&self.resolved_from)
        } else {
            self.resolved_from.clone()
        };
        serde_json::json!({
            "source_id": self.source_id,
            "canonical_id": self.canonical_id,
            "canonical_url": self.canonical_url,
            "fetch_url": fetch_url,
            "content_kind": self.content_kind,
            "resolved_from": resolved_from,
            "has_sensitive_params": self.has_sensitive_params,
        })
    }
}

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    if v4.is_unspecified()
        || a == 0
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_documentation()
        || (a == 100 && (64..=127).contains(&b))
        || (a == 198 && (b == 18 || b == 19))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 88 && c == 99)
        || a >= 240
    {
        return false;
    }
    true
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
        return false;
    }
    let s = v6.segments();
    // IPv4-mapped IPv6 ::ffff:0:0/96
    if s[0..5] == [0, 0, 0, 0, 0] && s[5] == 0xffff {
        let v4 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
        return is_public_ipv4(v4);
    }
    // Deprecated IPv4-compatible ::/96 (covers ::, ::1, ::127.0.0.1, etc.)
    if s[0..6] == [0, 0, 0, 0, 0, 0] {
        return false;
    }
    // IPv4-translated ::ffff:0:0:0/96
    if s[0..4] == [0, 0, 0, 0] && s[4] == 0xffff && s[5] == 0 {
        let v4 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
        return is_public_ipv4(v4);
    }
    // Unique local addresses fc00::/7
    if (s[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local fe80::/10
    if (s[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Deprecated site-local fec0::/10
    if (s[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // Discard-only 100::/64
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return false;
    }
    // NAT64 local-use 64:ff9b:1::/48 and well-known 64:ff9b::/96
    if s[0] == 0x0064 && s[1] == 0xff9b {
        if s[2] == 0x0001 {
            return false;
        }
        if s[2..6] == [0, 0, 0, 0] {
            let v4 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
            return is_public_ipv4(v4);
        }
    }
    // Documentation 2001:db8::/32
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return false;
    }
    // Benchmarking 2001:2::/48
    if s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000 {
        return false;
    }
    // Teredo 2001::/32
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return false;
    }
    // 6to4 2002::/16 (check embedded IPv4)
    if s[0] == 0x2002 {
        let v4 = Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8);
        return is_public_ipv4(v4);
    }
    // Only Global Unicast 2000::/3 is public
    (s[0] & 0xe000) == 0x2000
}

/// Returns `true` only if `ip` is a globally routable public IP address.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

/// Returns `true` for RFC 2544 IPv4 addresses (`198.18.0.0/15`) used by local TUN fake-IP proxies.
pub fn is_tun_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            a == 198 && (b == 18 || b == 19)
        }
        IpAddr::V6(_) => false,
    }
}

fn raw_has_authority_at(raw: &str) -> bool {
    let trimmed = raw.trim();
    if let Some(idx) = trimmed.find("://") {
        let after_scheme = &trimmed[idx + 3..];
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        return authority.contains('@');
    }
    false
}

fn has_userinfo(raw: &str, parsed: &Url) -> bool {
    !parsed.username().is_empty()
        || parsed.password().is_some()
        || !parsed[Position::BeforeUsername..Position::BeforeHost].is_empty()
        || raw_has_authority_at(raw)
}

/// Returns `true` only if `raw` is an HTTP(S) URL without userinfo whose host is strictly
/// `localhost`, `127.0.0.1`, or `::1`.
pub fn is_loopback_literal(raw: &str) -> bool {
    let Ok(parsed) = Url::parse(raw.trim()) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") || has_userinfo(raw, &parsed) {
        return false;
    }
    match parsed.host() {
        Some(Host::Domain(d)) => d.trim_end_matches('.').eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(v4)) => v4 == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(v6)) => v6 == Ipv6Addr::LOCALHOST,
        None => false,
    }
}

/// Synchronous SSRF check on scheme, credentials, host labels, and literal IP addresses.
pub fn validate_public_url_sync(raw: &str) -> Result<Url, L0Error> {
    let parsed =
        Url::parse(raw.trim()).map_err(|_| L0Error::InvalidUrl("malformed URL".into()))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(L0Error::SsrfBlocked(
            "only safe public HTTP(S) URLs are allowed".into(),
        ));
    }
    if has_userinfo(raw, &parsed) {
        return Err(L0Error::SsrfBlocked(
            "URL username/password credentials are not allowed".into(),
        ));
    }
    let Some(host_enum) = parsed.host() else {
        return Err(L0Error::InvalidUrl("URL host is empty".into()));
    };
    match host_enum {
        Host::Ipv4(v4) => {
            if !is_public_ip(IpAddr::V4(v4)) {
                return Err(L0Error::SsrfBlocked(
                    "private or non-global IP address is not allowed".into(),
                ));
            }
        }
        Host::Ipv6(v6) => {
            if !is_public_ip(IpAddr::V6(v6)) {
                return Err(L0Error::SsrfBlocked(
                    "private or non-global IPv6 address is not allowed".into(),
                ));
            }
        }
        Host::Domain(dom) => {
            let host = dom.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() {
                return Err(L0Error::InvalidUrl("URL host is empty".into()));
            }
            if host == "localhost"
                || host.ends_with(".localhost")
                || host.ends_with(".local")
                || host.ends_with(".internal")
            {
                return Err(L0Error::SsrfBlocked(
                    "private or local network host is not allowed".into(),
                ));
            }
            if let Ok(ip) = host.parse::<IpAddr>() {
                if !is_public_ip(ip) {
                    return Err(L0Error::SsrfBlocked(
                        "private or non-global IP address is not allowed".into(),
                    ));
                }
                return Ok(parsed);
            }
            if !host.contains('.') {
                return Err(L0Error::SsrfBlocked(
                    "single-label hostname is not allowed".into(),
                ));
            }
        }
    }
    Ok(parsed)
}

/// Validates a URL synchronously and, when `resolve_dns` is true for a dotted hostname,
/// resolves DNS and ensures every returned IP satisfies `is_public_ip(ip) || is_tun_fake_ip(ip)`.
pub async fn validate_public_url(raw: &str, resolve_dns: bool) -> Result<Url, L0Error> {
    let parsed = validate_public_url_sync(raw)?;
    if !resolve_dns {
        return Ok(parsed);
    }
    let host = match parsed.host() {
        Some(Host::Domain(dom)) => {
            let trimmed = dom.trim_end_matches('.');
            if trimmed.parse::<IpAddr>().is_ok() {
                return Ok(parsed);
            }
            trimmed.to_string()
        }
        _ => return Ok(parsed),
    };
    let port = parsed.port_or_known_default().unwrap_or(443);
    let ips: Vec<IpAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| {
            L0Error::RedirectFailed(format!("DNS resolution failed for {}: {}", host, e))
        })?
        .map(|addr| addr.ip())
        .collect();
    check_resolved_ips(&ips)?;
    Ok(parsed)
}

fn check_resolved_ips(ips: &[IpAddr]) -> Result<(), L0Error> {
    if ips.is_empty() {
        return Err(L0Error::RedirectFailed(
            "DNS resolution returned no addresses".into(),
        ));
    }
    for &ip in ips {
        if !is_public_ip(ip) && !is_tun_fake_ip(ip) {
            return Err(L0Error::SsrfBlocked(
                "host resolved to private or non-global IP address".into(),
            ));
        }
    }
    Ok(())
}

fn host_matches(host: &str, suffixes: &[&str]) -> bool {
    let clean = host
        .trim_end_matches('.')
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if clean.is_empty() {
        return false;
    }
    suffixes.iter().any(|&s| {
        clean == s
            || (clean.len() > s.len()
                && clean.ends_with(s)
                && clean.as_bytes()[clean.len() - s.len() - 1] == b'.')
    })
}

fn select_user_agent(host: &str) -> &'static str {
    if host_matches(host, MOBILE_SHORT_HOSTS) {
        MOBILE_UA
    } else {
        DEFAULT_UA
    }
}

fn strip_tracking_and_sensitive_params(raw: &str) -> String {
    let trimmed = raw.trim();
    let Ok(mut parsed) = Url::parse(trimmed) else {
        return trimmed.to_string();
    };
    let kept: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| {
            let kl = k.to_ascii_lowercase();
            !kl.starts_with("utm_")
                && !TRACKING_PARAMS.contains(&kl.as_str())
                && !SENSITIVE_PARAMS.contains(&kl.as_str())
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if kept.is_empty() {
        parsed.set_query(None);
    } else {
        let mut pairs = parsed.query_pairs_mut();
        pairs.clear();
        for (k, v) in kept {
            pairs.append_pair(&k, &v);
        }
    }
    parsed.set_fragment(None);
    parsed.to_string()
}

fn html_unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx..];
        if let Some(semi_idx) = after_amp.find(';') {
            let entity = &after_amp[1..semi_idx];
            let decoded_char = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded_char {
                out.push(ch);
                rest = &after_amp[semi_idx + 1..];
                continue;
            }
        }
        out.push('&');
        rest = &rest[amp_idx + 1..];
    }
    out.push_str(rest);
    out
}

fn is_substack_home_post(parsed: &Url) -> bool {
    static RE_HOME: OnceLock<Regex> = OnceLock::new();
    let re = RE_HOME.get_or_init(|| Regex::new(r"^/home/post/p-\d+(?:/|$)").unwrap());
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    matches!(host.as_str(), "substack.com" | "www.substack.com") && re.is_match(parsed.path())
}

/// Canonicalizes `open.substack.com/pub/<pub>/p/<slug>` and `<pub>.substack.com/p/<slug>` URLs,
/// stripping tracking and sensitive parameters.
pub fn canonicalize_substack_url(url: &str) -> Option<String> {
    static RE_OPEN: OnceLock<Regex> = OnceLock::new();
    let re_open = RE_OPEN
        .get_or_init(|| Regex::new(r"^/pub/(?P<pub>[A-Za-z0-9_-]+)/p/(?P<slug>[^/?#]+)/?$").unwrap());

    let parsed = Url::parse(url.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    if host == "open.substack.com" {
        if let Some(caps) = re_open.captures(parsed.path()) {
            let pub_name = caps.name("pub")?.as_str().to_ascii_lowercase();
            let slug = caps.name("slug")?.as_str();
            let mut rebuilt = Url::parse(&format!("https://{}.substack.com/p/{}", pub_name, slug)).ok()?;
            rebuilt.set_query(parsed.query());
            return Some(strip_tracking_and_sensitive_params(rebuilt.as_str()));
        }
    }
    if host.ends_with(".substack.com")
        && !matches!(host.as_str(), "open.substack.com" | "www.substack.com" | "substack.com")
    {
        let trimmed_path = parsed.path().trim_end_matches('/');
        if let Some(slug) = trimmed_path.strip_prefix("/p/") {
            if !slug.is_empty() {
                let mut rebuilt = Url::parse(&format!("https://{}{}", host, trimmed_path)).ok()?;
                rebuilt.set_query(parsed.query());
                return Some(strip_tracking_and_sensitive_params(rebuilt.as_str()));
            }
        }
    }
    None
}

/// Extracts `<meta http-equiv="refresh">` or JS `location.replace` / `window.location` redirect
/// target from HTML, validating SSRF safety synchronously before returning.
pub fn extract_html_redirect_target(html: &str, base_url: &str) -> Option<String> {
    static RE_META_1: OnceLock<Regex> = OnceLock::new();
    static RE_META_2: OnceLock<Regex> = OnceLock::new();
    static RE_JS: OnceLock<Regex> = OnceLock::new();

    let re_meta_1 = RE_META_1.get_or_init(|| {
        Regex::new(r#"(?i)<meta\b[^>]*\bhttp-equiv\s*=\s*["']?refresh["']?[^>]*\bcontent\s*=\s*["'][^"']*?url\s*=\s*([^"';>\s]+)"#).unwrap()
    });
    let re_meta_2 = RE_META_2.get_or_init(|| {
        Regex::new(r#"(?i)<meta\b[^>]*\bcontent\s*=\s*["'][^"']*?url\s*=\s*([^"';>\s]+)[^>]*\bhttp-equiv\s*=\s*["']?refresh["']?"#).unwrap()
    });
    let re_js = RE_JS.get_or_init(|| {
        Regex::new(r#"(?i)(?:location\.replace\(\s*|window\.location(?:\.href)?\s*=\s*)["']([^"']+)["']"#).unwrap()
    });

    let base = Url::parse(base_url.trim()).ok()?;
    for re in [re_meta_1, re_meta_2] {
        if let Some(caps) = re.captures(html) {
            let raw = html_unescape(caps.get(1)?.as_str()).trim().to_string();
            if !raw.is_empty() {
                if let Ok(joined) = base.join(&raw) {
                    let candidate = joined.to_string();
                    if validate_public_url_sync(&candidate).is_ok() {
                        return Some(candidate);
                    }
                }
            }
        }
    }
    if let Some(caps) = re_js.captures(html) {
        let raw = html_unescape(caps.get(1)?.as_str())
            .replace("\\/", "/")
            .trim()
            .to_string();
        if !raw.is_empty() {
            if let Ok(joined) = base.join(&raw) {
                let candidate = joined.to_string();
                if validate_public_url_sync(&candidate).is_ok() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

/// Extracts Substack canonical URL from `<meta property="og:url">` or `<link rel="canonical">`.
pub fn extract_substack_canonical(html: &str, base_url: &str) -> Option<String> {
    static RE_OG_1: OnceLock<Regex> = OnceLock::new();
    static RE_OG_2: OnceLock<Regex> = OnceLock::new();
    static RE_CAN_1: OnceLock<Regex> = OnceLock::new();
    static RE_CAN_2: OnceLock<Regex> = OnceLock::new();

    let re_og_1 = RE_OG_1.get_or_init(|| {
        Regex::new(r#"(?i)<meta\b[^>]*\bproperty\s*=\s*["']og:url["'][^>]*\bcontent\s*=\s*["']([^"']+)["']"#).unwrap()
    });
    let re_og_2 = RE_OG_2.get_or_init(|| {
        Regex::new(r#"(?i)<meta\b[^>]*\bcontent\s*=\s*["']([^"']+)["'][^>]*\bproperty\s*=\s*["']og:url["']"#).unwrap()
    });
    let re_can_1 = RE_CAN_1.get_or_init(|| {
        Regex::new(r#"(?i)<link\b[^>]*\brel\s*=\s*["']canonical["'][^>]*\bhref\s*=\s*["']([^"']+)["']"#).unwrap()
    });
    let re_can_2 = RE_CAN_2.get_or_init(|| {
        Regex::new(r#"(?i)<link\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*\brel\s*=\s*["']canonical["']"#).unwrap()
    });

    let base = Url::parse(base_url.trim()).ok()?;
    for re in [re_og_1, re_og_2, re_can_1, re_can_2] {
        if let Some(caps) = re.captures(html) {
            let raw = html_unescape(caps.get(1)?.as_str()).trim().to_string();
            if !raw.is_empty() {
                if let Ok(joined) = base.join(&raw) {
                    let candidate = joined.to_string();
                    if validate_public_url_sync(&candidate).is_ok() {
                        return Some(
                            canonicalize_substack_url(&candidate)
                                .unwrap_or_else(|| strip_tracking_and_sensitive_params(&candidate)),
                        );
                    }
                }
            }
        }
    }
    None
}

async fn read_body_prefix(mut resp: reqwest::Response, max_bytes: usize) -> Result<String, L0Error> {
    let mut buf = Vec::with_capacity(max_bytes.min(16 * 1024));
    while buf.len() < max_bytes {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = max_bytes - buf.len();
                let take = chunk.len().min(remaining);
                buf.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                return Err(L0Error::RedirectFailed(format!(
                    "failed reading redirect HTML body: {}",
                    e.without_url()
                )));
            }
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Resolves redirects hop-by-hop with manual SSRF + DNS checks on every hop (max 8 hops).
pub async fn follow_redirects(url: &str) -> Result<String, L0Error> {
    follow_redirects_inner(url, true).await
}

async fn follow_redirects_inner(url: &str, enforce_ssrf: bool) -> Result<String, L0Error> {
    let initial_parsed = if enforce_ssrf {
        validate_public_url(url, true).await?
    } else {
        let parsed =
            Url::parse(url.trim()).map_err(|_| L0Error::InvalidUrl("malformed URL".into()))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host().is_none() {
            return Err(L0Error::InvalidUrl("only HTTP(S) URLs are supported".into()));
        }
        parsed
    };
    let initial_host = initial_parsed
        .host_str()
        .unwrap_or("")
        .to_ascii_lowercase();
    let initial_is_tco = host_matches(&initial_host, &["t.co"]);
    let initial_is_substack_home = is_substack_home_post(&initial_parsed);

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(REDIRECT_TIMEOUT_SECS))
        .build()
        .map_err(|e| L0Error::RedirectFailed(format!("failed creating HTTP client: {}", e)))?;

    let mut current_parsed = initial_parsed;
    for hop in 0..=MAX_REDIRECT_HOPS {
        let current_host = current_parsed
            .host_str()
            .unwrap_or("")
            .to_ascii_lowercase();
        let ua = if host_matches(&initial_host, MOBILE_SHORT_HOSTS)
            || host_matches(&current_host, MOBILE_SHORT_HOSTS)
        {
            MOBILE_UA
        } else {
            select_user_agent(&current_host)
        };

        let resp = client
            .get(current_parsed.as_str())
            .header(reqwest::header::USER_AGENT, ua)
            .send()
            .await
            .map_err(|e| {
                L0Error::RedirectFailed(format!(
                    "redirect request failed for {}: {}",
                    current_host,
                    e.without_url()
                ))
            })?;

        let status = resp.status();
        if status.is_redirection() {
            if hop == MAX_REDIRECT_HOPS {
                return Err(L0Error::RedirectFailed(format!(
                    "maximum redirect limit ({}) exceeded",
                    MAX_REDIRECT_HOPS
                )));
            }
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    L0Error::RedirectFailed(
                        "redirect response missing valid Location header".into(),
                    )
                })?;
            let next_url = current_parsed
                .join(location)
                .map_err(|_| L0Error::RedirectFailed("invalid redirect Location URL".into()))?;
            current_parsed = if enforce_ssrf {
                validate_public_url(next_url.as_str(), true).await?
            } else {
                next_url
            };
            continue;
        }

        if !status.is_success() {
            return Err(L0Error::RedirectFailed(format!(
                "HTTP {} while resolving {}",
                status.as_u16(),
                current_host
            )));
        }

        let final_url = current_parsed.to_string();
        let final_host = current_parsed
            .host_str()
            .unwrap_or("")
            .to_ascii_lowercase();
        let need_tco = initial_is_tco && host_matches(&final_host, &["t.co"]);
        let need_substack = initial_is_substack_home && is_substack_home_post(&current_parsed);
        if need_tco || need_substack {
            let body = read_body_prefix(resp, MAX_HTML_SNIFF_BYTES).await?;
            if need_tco {
                if let Some(target) = extract_html_redirect_target(&body, &final_url) {
                    if enforce_ssrf {
                        validate_public_url(&target, true).await?;
                    }
                    return Ok(target);
                }
            } else if need_substack {
                if let Some(target) = extract_substack_canonical(&body, &final_url) {
                    if enforce_ssrf {
                        validate_public_url(&target, true).await?;
                    }
                    return Ok(target);
                }
            }
        }
        return Ok(final_url);
    }

    Err(L0Error::RedirectFailed(format!(
        "maximum redirect limit ({}) exceeded",
        MAX_REDIRECT_HOPS
    )))
}

fn percent_decode_once(input: &str) -> Result<String, L0Error> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = (bytes[i + 1] as char).to_digit(16);
            let h2 = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                out.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).map_err(|_| L0Error::RedirectFailed("invalid XHS login target".into()))
}

/// Unwraps up to 3 nested `xiaohongshu.com/login?redirectPath=...` wrappers (4th hop rejected).
/// Strictly requires HTTP(S), `xiaohongshu.com` host (or subdomain), and zero userinfo credentials.
pub fn unwrap_xhs_login_target(url: &str) -> Result<String, L0Error> {
    let mut current = url.trim().to_string();
    for depth in 0..4 {
        let parsed = Url::parse(&current)
            .map_err(|_| L0Error::RedirectFailed("invalid XHS login target".into()))?;
        let host = parsed.host_str().unwrap_or("");
        if !matches!(parsed.scheme(), "http" | "https")
            || !host_matches(host, &["xiaohongshu.com"])
            || has_userinfo(&current, &parsed)
        {
            return Err(L0Error::RedirectFailed("untrusted XHS login target".into()));
        }
        if parsed.path().trim_end_matches('/') != "/login" {
            return Ok(current);
        }
        if depth == 3 {
            return Err(L0Error::RedirectFailed(
                "XHS login redirect nesting limit exceeded".into(),
            ));
        }
        let values: Vec<String> = parsed
            .query_pairs()
            .filter(|(k, _)| k == "redirectPath")
            .map(|(_, v)| v.into_owned())
            .collect();
        if values.len() != 1 || values[0].is_empty() || values[0].len() > 8192 {
            return Err(L0Error::RedirectFailed(
                "invalid XHS login redirect; public content requires login".into(),
            ));
        }
        let mut target = values[0].clone();
        // query_pairs already decoded once; permit one additional encoded URL wrapper.
        if !target.starts_with('/')
            && !target.starts_with("http://")
            && !target.starts_with("https://")
        {
            target = percent_decode_once(&target)?;
        }
        if (!target.starts_with('/')
            && !target.starts_with("http://")
            && !target.starts_with("https://"))
            || target.contains('\\')
        {
            return Err(L0Error::RedirectFailed("invalid XHS login target".into()));
        }
        current = parsed
            .join(&target)
            .map_err(|_| L0Error::RedirectFailed("invalid XHS login target".into()))?
            .to_string();
    }
    Err(L0Error::RedirectFailed(
        "XHS login redirect nesting limit exceeded".into(),
    ))
}

#[derive(Clone, Copy)]
enum PlatformId {
    Bilibili,
    Douyin,
    Instagram,
    Kuaishou,
    Lemon8,
    LinkedIn,
    Pipixia,
    Reddit,
    Telegram,
    Threads,
    TikTok,
    Toutiao,
    WeChat,
    WeChatChannels,
    Weibo,
    X,
    Xiaohongshu,
    Xigua,
    YouTube,
    Zhihu,
}

struct PlatformSpec {
    id: PlatformId,
    source_id: &'static str,
    label: &'static str,
    hosts: &'static [&'static str],
    short_hosts: &'static [&'static str],
}

const PLATFORMS: &[PlatformSpec] = &[
    PlatformSpec {
        id: PlatformId::Bilibili,
        source_id: "bilibili",
        label: "B站",
        hosts: &["bilibili.com"],
        short_hosts: &["b23.tv"],
    },
    PlatformSpec {
        id: PlatformId::Douyin,
        source_id: "douyin",
        label: "抖音",
        hosts: &["douyin.com", "iesdouyin.com"],
        short_hosts: &["v.douyin.com"],
    },
    PlatformSpec {
        id: PlatformId::Instagram,
        source_id: "instagram",
        label: "Instagram",
        hosts: &["instagram.com"],
        short_hosts: &[],
    },
    PlatformSpec {
        id: PlatformId::Kuaishou,
        source_id: "kuaishou",
        label: "快手",
        hosts: &["kuaishou.com", "gifshow.com"],
        short_hosts: &["v.kuaishou.com"],
    },
    PlatformSpec {
        id: PlatformId::Lemon8,
        source_id: "lemon8",
        label: "Lemon8",
        hosts: &["lemon8-app.com"],
        short_hosts: &[],
    },
    PlatformSpec {
        id: PlatformId::LinkedIn,
        source_id: "linkedin",
        label: "LinkedIn",
        hosts: &["linkedin.com"],
        short_hosts: &[],
    },
    PlatformSpec {
        id: PlatformId::Pipixia,
        source_id: "pipixia",
        label: "皮皮虾",
        hosts: &["pipix.com", "pipixia.com"],
        short_hosts: &[],
    },
    PlatformSpec {
        id: PlatformId::Reddit,
        source_id: "reddit",
        label: "Reddit",
        hosts: &["reddit.com"],
        short_hosts: &["redd.it"],
    },
    PlatformSpec {
        id: PlatformId::Telegram,
        source_id: "telegram",
        label: "Telegram",
        hosts: &["t.me", "telegram.me"],
        short_hosts: &[],
    },
    PlatformSpec {
        id: PlatformId::Threads,
        source_id: "threads",
        label: "Threads",
        hosts: &["threads.net", "threads.com"],
        short_hosts: &[],
    },
    PlatformSpec {
        id: PlatformId::TikTok,
        source_id: "tiktok",
        label: "TikTok",
        hosts: &["tiktok.com"],
        short_hosts: &["vm.tiktok.com", "vt.tiktok.com"],
    },
    PlatformSpec {
        id: PlatformId::Toutiao,
        source_id: "toutiao",
        label: "今日头条",
        hosts: &["toutiao.com"],
        short_hosts: &[],
    },
    PlatformSpec {
        id: PlatformId::WeChat,
        source_id: "wechat",
        label: "微信公众号",
        hosts: &["mp.weixin.qq.com"],
        short_hosts: &[],
    },
    PlatformSpec {
        id: PlatformId::WeChatChannels,
        source_id: "wechat_channels",
        label: "视频号",
        hosts: &["channels.weixin.qq.com", "finder.video.qq.com"],
        short_hosts: &[],
    },
    PlatformSpec {
        id: PlatformId::Weibo,
        source_id: "weibo",
        label: "微博",
        hosts: &["weibo.com", "weibo.cn"],
        short_hosts: &["t.cn"],
    },
    PlatformSpec {
        id: PlatformId::X,
        source_id: "x",
        label: "X",
        hosts: &["x.com", "twitter.com"],
        short_hosts: &["t.co"],
    },
    PlatformSpec {
        id: PlatformId::Xiaohongshu,
        source_id: "xiaohongshu",
        label: "小红书",
        hosts: &["xiaohongshu.com"],
        short_hosts: &["xhslink.com", "xhslink.cn", "xhs.cn"],
    },
    PlatformSpec {
        id: PlatformId::Xigua,
        source_id: "xigua",
        label: "西瓜视频",
        hosts: &["ixigua.com"],
        short_hosts: &[],
    },
    PlatformSpec {
        id: PlatformId::YouTube,
        source_id: "youtube",
        label: "YouTube",
        hosts: &["youtube.com", "youtu.be"],
        short_hosts: &[],
    },
    PlatformSpec {
        id: PlatformId::Zhihu,
        source_id: "zhihu",
        label: "知乎",
        hosts: &["zhihu.com"],
        short_hosts: &[],
    },
];

fn find_platform_for_host(host: &str) -> Option<(&'static PlatformSpec, bool)> {
    for spec in PLATFORMS {
        if host_matches(host, spec.short_hosts) {
            return Some((spec, true));
        }
        if host_matches(host, spec.hosts) {
            return Some((spec, false));
        }
    }
    None
}

fn is_short_path_for(id: PlatformId, path: &str) -> bool {
    match id {
        PlatformId::Kuaishou => path.starts_with("/f/"),
        PlatformId::TikTok => path.starts_with("/t/"),
        _ => false,
    }
}

fn first_capture_id(patterns: &[&Regex], target: &str) -> Option<String> {
    for re in patterns {
        if let Some(caps) = re.captures(target) {
            if let Some(m) = caps.name("id") {
                return Some(m.as_str().to_string());
            }
        }
    }
    None
}

fn encode_query_pairs(pairs: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for &(k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

fn normalize_x(raw_url: &str, parsed: &Url) -> Result<(String, String, String, String), L0Error> {
    static RE_ID: OnceLock<Regex> = OnceLock::new();
    static RE_ARTICLE: OnceLock<Regex> = OnceLock::new();
    static RE_TRUSTED_PATH: OnceLock<Regex> = OnceLock::new();

    let re_id = RE_ID.get_or_init(|| {
        Regex::new(r"/(?:[^/?#]+/status|i/web/status|i/article|[^/?#]+/article)/(?P<id>\d+)(?:[/?#]|$)").unwrap()
    });
    let re_article =
        RE_ARTICLE.get_or_init(|| Regex::new(r"^/(?:i|[^/]+)/article/\d+/?$").unwrap());
    let re_trusted_path =
        RE_TRUSTED_PATH.get_or_init(|| Regex::new(r"^/(i|[A-Za-z0-9_]+)/article/([0-9]+)/?$").unwrap());

    let Some(caps) = re_id.captures(parsed.path()) else {
        return Err(L0Error::NoContentId {
            source_id: "x".into(),
            message: "X link has no recognisable content ID".into(),
        });
    };
    let canonical_id = caps.name("id").unwrap().as_str().to_string();
    if re_article.is_match(parsed.path()) {
        let canonical_url = format!("https://x.com/i/article/{}", canonical_id);
        let trusted_fetch = {
            let host = parsed.host_str().unwrap_or("");
            let trusted_host = matches!(
                host,
                "x.com" | "www.x.com" | "twitter.com" | "www.twitter.com"
            );
            let trusted_port = matches!(parsed.port(), None | Some(443));
            if parsed.scheme() == "https"
                && trusted_host
                && trusted_port
                && !has_userinfo(raw_url, parsed)
            {
                re_trusted_path.captures(parsed.path()).and_then(|c| {
                    let matched_id = c.get(2)?.as_str();
                    if matched_id == canonical_id {
                        let owner_raw = c.get(1)?.as_str();
                        let owner = if owner_raw.eq_ignore_ascii_case("i") {
                            "i"
                        } else {
                            owner_raw
                        };
                        Some(format!("https://x.com/{}/article/{}", owner, canonical_id))
                    } else {
                        None
                    }
                })
            } else {
                None
            }
        };
        let fetch_url = trusted_fetch.unwrap_or_else(|| canonical_url.clone());
        return Ok((canonical_id, canonical_url, fetch_url, "article".into()));
    }
    let canonical_url = format!("https://x.com/i/web/status/{}", canonical_id);
    Ok((
        canonical_id,
        canonical_url.clone(),
        canonical_url,
        "thread".into(),
    ))
}

fn normalize_wechat(parsed: &Url) -> Result<(String, String, String, String), L0Error> {
    static RE_SHORT: OnceLock<Regex> = OnceLock::new();
    let re_short = RE_SHORT.get_or_init(|| Regex::new(r"^/s/([A-Za-z0-9_-]+)$").unwrap());
    let path = parsed.path().trim_end_matches('/');
    if let Some(caps) = re_short.captures(path) {
        let id = caps.get(1).unwrap().as_str().to_string();
        let canonical = format!("https://mp.weixin.qq.com/s/{}", id);
        return Ok((id, canonical.clone(), canonical, "article".into()));
    }
    if path != "/s" {
        return Err(L0Error::NoContentId {
            source_id: "wechat".into(),
            message: "公众号 link must identify /s/ARTICLE or __biz, mid, and idx".into(),
        });
    }
    let mut biz: Option<String> = None;
    let mut mid: Option<String> = None;
    let mut idx: Option<String> = None;
    let mut sn: Option<String> = None;
    let mut chksm: Option<String> = None;
    let mut sogou_src: Option<String> = None;
    let mut sogou_timestamp: Option<String> = None;
    let mut sogou_signature: Option<String> = None;
    for (k, v) in parsed.query_pairs() {
        let val = v.into_owned();
        if val.is_empty() {
            continue;
        }
        match k.as_ref() {
            "__biz" if biz.is_none() => biz = Some(val),
            "mid" if mid.is_none() => mid = Some(val),
            "idx" if idx.is_none() => idx = Some(val),
            "sn" if sn.is_none() => sn = Some(val),
            "chksm" if chksm.is_none() => chksm = Some(val),
            "src" if sogou_src.is_none() => sogou_src = Some(val),
            "timestamp" if sogou_timestamp.is_none() => sogou_timestamp = Some(val),
            "signature" if sogou_signature.is_none() => sogou_signature = Some(val),
            _ => {}
        }
    }
    if let (Some(biz), Some(mid), Some(idx)) = (biz, mid, idx) {
        if !mid.bytes().all(|b| b.is_ascii_digit()) || !idx.bytes().all(|b| b.is_ascii_digit()) {
            return Err(L0Error::NoContentId {
                source_id: "wechat".into(),
                message: "公众号 mid and idx must be numeric".into(),
            });
        }
        let canonical = format!(
            "https://mp.weixin.qq.com/s?{}",
            encode_query_pairs(&[("__biz", &biz), ("mid", &mid), ("idx", &idx)])
        );
        let mut fetch_pairs: Vec<(&str, &str)> = vec![("__biz", &biz), ("mid", &mid), ("idx", &idx)];
        if let Some(ref sn_val) = sn {
            fetch_pairs.push(("sn", sn_val));
        }
        if let Some(ref chksm_val) = chksm {
            fetch_pairs.push(("chksm", chksm_val));
        }
        let fetch_url = format!(
            "https://mp.weixin.qq.com/s?{}",
            encode_query_pairs(&fetch_pairs)
        );
        let cid = format!("{}:{}:{}", biz, mid, idx);
        return Ok((cid, canonical, fetch_url, "article".into()));
    }
    if sogou_src.as_deref() == Some("11") {
        let Some(timestamp) = sogou_timestamp
            .filter(|ts| !ts.is_empty() && ts.bytes().all(|b| b.is_ascii_digit()))
        else {
            return Err(L0Error::NoContentId {
                source_id: "wechat".into(),
                message: "公众号 Sogou link must include src=11, numeric timestamp, and signature"
                    .into(),
            });
        };
        let Some(sig) = sogou_signature.filter(|s| !s.is_empty()) else {
            return Err(L0Error::NoContentId {
                source_id: "wechat".into(),
                message: "公众号 Sogou link must include src=11, numeric timestamp, and signature"
                    .into(),
            });
        };
        let mut fetch_owned: Vec<(String, String)> = Vec::new();
        let mut canonical_owned: Vec<(String, String)> = Vec::new();
        for (k, v) in parsed.query_pairs() {
            let key = k.into_owned();
            if key.is_empty() {
                continue;
            }
            let kl = key.to_ascii_lowercase();
            if kl.starts_with("utm_") || TRACKING_PARAMS.contains(&kl.as_str()) {
                continue;
            }
            let val = v.into_owned();
            fetch_owned.push((key.clone(), val.clone()));
            if !SENSITIVE_PARAMS.contains(&kl.as_str()) {
                canonical_owned.push((key, val));
            }
        }
        let fetch_pairs: Vec<(&str, &str)> = fetch_owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let canonical_pairs: Vec<(&str, &str)> = canonical_owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let fetch_url = format!(
            "https://mp.weixin.qq.com/s?{}",
            encode_query_pairs(&fetch_pairs)
        );
        let canonical_url = format!(
            "https://mp.weixin.qq.com/s?{}",
            encode_query_pairs(&canonical_pairs)
        );
        let sig_hash = &crate::channels::sha256_hex(sig.as_bytes())[..16];
        let cid = format!("sogou:11:{}:{}", timestamp, sig_hash);
        return Ok((cid, canonical_url, fetch_url, "article".into()));
    }
    Err(L0Error::NoContentId {
        source_id: "wechat".into(),
        message: "公众号 link must identify /s/ARTICLE or __biz, mid, and idx".into(),
    })
}

fn normalize_zhihu(parsed: &Url) -> Result<(String, String, String, String), L0Error> {
    static RE_ANSWER: OnceLock<Regex> = OnceLock::new();
    static RE_ARTICLE: OnceLock<Regex> = OnceLock::new();
    static RE_QUESTION: OnceLock<Regex> = OnceLock::new();

    let re_answer =
        RE_ANSWER.get_or_init(|| Regex::new(r"^(?:/question/\d+)?/answer/(\d+)$").unwrap());
    let re_article = RE_ARTICLE.get_or_init(|| Regex::new(r"^/p/(\d+)$").unwrap());
    let re_question = RE_QUESTION.get_or_init(|| Regex::new(r"^/question/(\d+)$").unwrap());

    let path = parsed.path().trim_end_matches('/');
    if let Some(caps) = re_answer.captures(path) {
        let cid = format!("answer:{}", caps.get(1).unwrap().as_str());
        let canonical = format!("https://www.zhihu.com{}", path);
        return Ok((cid, canonical.clone(), canonical, "article".into()));
    }
    if let Some(caps) = re_article.captures(path) {
        let cid = format!("article:{}", caps.get(1).unwrap().as_str());
        let canonical = format!("https://zhuanlan.zhihu.com{}", path);
        return Ok((cid, canonical.clone(), canonical, "article".into()));
    }
    if let Some(caps) = re_question.captures(path) {
        let cid = format!("question:{}", caps.get(1).unwrap().as_str());
        let canonical = format!("https://www.zhihu.com{}", path);
        return Ok((cid, canonical.clone(), canonical, "thread".into()));
    }
    Err(L0Error::NoContentId {
        source_id: "zhihu".into(),
        message: "知乎 link must identify an article, answer, or question".into(),
    })
}

fn normalize_standard_platform(
    spec: &PlatformSpec,
    parsed: &Url,
    raw_url: &str,
) -> Result<(String, String, String, String), L0Error> {
    let cid = match spec.id {
        PlatformId::Bilibili => {
            static RE_BV: OnceLock<Regex> = OnceLock::new();
            static RE_AV: OnceLock<Regex> = OnceLock::new();
            let re_bv = RE_BV.get_or_init(|| Regex::new(r"/video/(?P<id>BV[0-9A-Za-z]{10})").unwrap());
            let re_av = RE_AV.get_or_init(|| Regex::new(r"(?i)/video/(?P<id>av\d+)").unwrap());
            first_capture_id(&[re_bv, re_av], raw_url)
        }
        PlatformId::Douyin => {
            static RE_PATH: OnceLock<Regex> = OnceLock::new();
            static RE_MODAL: OnceLock<Regex> = OnceLock::new();
            let re_path = RE_PATH.get_or_init(|| {
                Regex::new(r"/(?:video|note|share/video|share/note)/(?P<id>\d{8,})").unwrap()
            });
            let re_modal = RE_MODAL.get_or_init(|| Regex::new(r"[?&]modal_id=(?P<id>\d{8,})").unwrap());
            first_capture_id(&[re_path, re_modal], raw_url)
        }
        PlatformId::Instagram => {
            static RE_IG: OnceLock<Regex> = OnceLock::new();
            let re_ig = RE_IG.get_or_init(|| Regex::new(r"/(?:p|reel|reels|tv)/(?P<id>[0-9A-Za-z_-]+)").unwrap());
            first_capture_id(&[re_ig], raw_url)
        }
        PlatformId::Kuaishou => {
            static RE_KS_PATH: OnceLock<Regex> = OnceLock::new();
            static RE_KS_QUERY: OnceLock<Regex> = OnceLock::new();
            let re_path = RE_KS_PATH.get_or_init(|| {
                Regex::new(r"/(?:short-video|photo)/(?P<id>[0-9A-Za-z_-]{8,})(?:[/?#]|$)").unwrap()
            });
            let re_query = RE_KS_QUERY.get_or_init(|| {
                Regex::new(r"[?&](?:photoId|photo_id)=(?P<id>[0-9A-Za-z_-]{8,})(?:[&#]|$)").unwrap()
            });
            first_capture_id(&[re_path, re_query], raw_url)
        }
        PlatformId::Lemon8 => {
            static RE_L8: OnceLock<Regex> = OnceLock::new();
            let re_l8 = RE_L8.get_or_init(|| Regex::new(r"/(?:@[^/]+/)?(?P<id>\d{10,})").unwrap());
            first_capture_id(&[re_l8], raw_url)
        }
        PlatformId::LinkedIn => {
            static RE_LI: OnceLock<Regex> = OnceLock::new();
            let re_li = RE_LI.get_or_init(|| {
                Regex::new(r"/(?P<id>(?:posts|pulse)/[^/?#]+|feed/update/urn:li:activity:\d+)").unwrap()
            });
            first_capture_id(&[re_li], raw_url)
        }
        PlatformId::Pipixia => {
            static RE_PPX: OnceLock<Regex> = OnceLock::new();
            let re_ppx =
                RE_PPX.get_or_init(|| Regex::new(r"/(?:item|share/item)/(?P<id>\d+)").unwrap());
            first_capture_id(&[re_ppx], raw_url)
        }
        PlatformId::Reddit => {
            static RE_RD: OnceLock<Regex> = OnceLock::new();
            let re_rd = RE_RD
                .get_or_init(|| Regex::new(r"(?i)/comments/(?P<id>[a-z0-9]+)(?:[/?#]|$)").unwrap());
            first_capture_id(&[re_rd], raw_url)
        }
        PlatformId::Telegram => {
            static RE_TG: OnceLock<Regex> = OnceLock::new();
            let re_tg =
                RE_TG.get_or_init(|| Regex::new(r"/(?:s/)?(?P<id>[A-Za-z][0-9A-Za-z_]{3,}/\d+)").unwrap());
            first_capture_id(&[re_tg], raw_url)
        }
        PlatformId::Threads => {
            static RE_TH: OnceLock<Regex> = OnceLock::new();
            let re_th = RE_TH
                .get_or_init(|| Regex::new(r"/(?:@[^/]+/)?post/(?P<id>[0-9A-Za-z_-]+)").unwrap());
            first_capture_id(&[re_th], raw_url)
        }
        PlatformId::TikTok => {
            static RE_TT_PATH: OnceLock<Regex> = OnceLock::new();
            static RE_TT_QUERY: OnceLock<Regex> = OnceLock::new();
            let re_path = RE_TT_PATH.get_or_init(|| {
                Regex::new(r"/(?:video|photo|embed(?:/v2)?)/(?P<id>\d{8,})(?:[/?#]|$)").unwrap()
            });
            let re_query = RE_TT_QUERY.get_or_init(|| {
                Regex::new(r"[?&](?:item_id|share_item_id)=(?P<id>\d{8,})(?:[&#]|$)").unwrap()
            });
            first_capture_id(&[re_path, re_query], raw_url)
        }
        PlatformId::Toutiao => {
            static RE_TOU: OnceLock<Regex> = OnceLock::new();
            let re_tou =
                RE_TOU.get_or_init(|| Regex::new(r"/(?:article|video)/(?P<id>\d+)").unwrap());
            first_capture_id(&[re_tou], raw_url)
        }
        PlatformId::WeChatChannels => {
            static RE_WC: OnceLock<Regex> = OnceLock::new();
            let re_wc = RE_WC.get_or_init(|| {
                Regex::new(r"(?:[?&](?:objectId|object_id|feedId)=|/feed/)(?P<id>\d+)").unwrap()
            });
            first_capture_id(&[re_wc], raw_url)
        }
        PlatformId::Weibo => {
            static RE_WB_1: OnceLock<Regex> = OnceLock::new();
            static RE_WB_2: OnceLock<Regex> = OnceLock::new();
            static RE_WB_3: OnceLock<Regex> = OnceLock::new();
            let re_1 = RE_WB_1.get_or_init(|| {
                Regex::new(r"/(?:detail|status)/(?P<id>[0-9A-Za-z]{6,})(?:[/?#]|$)").unwrap()
            });
            let re_2 = RE_WB_2.get_or_init(|| {
                Regex::new(r"/\d{5,}/(?P<id>[0-9A-Za-z]{6,})(?:[/?#]|$)").unwrap()
            });
            let re_3 = RE_WB_3
                .get_or_init(|| Regex::new(r"[?&](?:id|mid)=(?P<id>\d{8,})(?:[&#]|$)").unwrap());
            first_capture_id(&[re_1, re_2, re_3], raw_url)
        }
        PlatformId::Xiaohongshu => {
            static RE_XHS_1: OnceLock<Regex> = OnceLock::new();
            static RE_XHS_2: OnceLock<Regex> = OnceLock::new();
            let re_1 = RE_XHS_1.get_or_init(|| {
                Regex::new(r"/(?:explore|discovery/item)/(?P<id>[0-9a-f]{24})").unwrap()
            });
            let re_2 = RE_XHS_2.get_or_init(|| Regex::new(r"noteId=(?P<id>[0-9a-f]{24})").unwrap());
            let mut id_target = parsed.path().to_string();
            if let Some(q) = parsed.query() {
                id_target.push('?');
                id_target.push_str(q);
            }
            first_capture_id(&[re_1, re_2], &id_target)
        }
        PlatformId::Xigua => {
            static RE_XG: OnceLock<Regex> = OnceLock::new();
            let re_xg = RE_XG.get_or_init(|| Regex::new(r"/(?P<id>\d{10,})").unwrap());
            first_capture_id(&[re_xg], raw_url)
        }
        PlatformId::YouTube => {
            static RE_YT_V: OnceLock<Regex> = OnceLock::new();
            static RE_YT_PATH: OnceLock<Regex> = OnceLock::new();
            static RE_YT_SHORT: OnceLock<Regex> = OnceLock::new();
            let re_v =
                RE_YT_V.get_or_init(|| Regex::new(r"[?&]v=(?P<id>[0-9A-Za-z_-]{11})").unwrap());
            let re_path = RE_YT_PATH.get_or_init(|| {
                Regex::new(r"/(?:shorts|live|embed)/(?P<id>[0-9A-Za-z_-]{11})").unwrap()
            });
            let re_short =
                RE_YT_SHORT.get_or_init(|| Regex::new(r"youtu\.be/(?P<id>[0-9A-Za-z_-]{11})").unwrap());
            first_capture_id(&[re_v, re_path, re_short], raw_url)
        }
        PlatformId::WeChat | PlatformId::X | PlatformId::Zhihu => unreachable!(),
    }
    .ok_or_else(|| L0Error::NoContentId {
        source_id: spec.source_id.to_string(),
        message: format!("{} link has no recognisable content ID", spec.label),
    })?;

    let path = parsed.path();
    let content_kind = match spec.id {
        PlatformId::Douyin => {
            static RE_DY_NOTE: OnceLock<Regex> = OnceLock::new();
            let re = RE_DY_NOTE.get_or_init(|| Regex::new(r"/(?:share/)?note/").unwrap());
            if re.is_match(path) {
                "image_post"
            } else {
                "video"
            }
        }
        PlatformId::TikTok => {
            if path.contains("/photo/") {
                "image_post"
            } else {
                "video"
            }
        }
        PlatformId::Bilibili
        | PlatformId::Kuaishou
        | PlatformId::Pipixia
        | PlatformId::WeChatChannels
        | PlatformId::Xigua
        | PlatformId::YouTube => "video",
        PlatformId::Instagram | PlatformId::Lemon8 | PlatformId::Xiaohongshu => "image_post",
        PlatformId::LinkedIn | PlatformId::Reddit | PlatformId::Telegram | PlatformId::Threads => {
            "thread"
        }
        PlatformId::Toutiao | PlatformId::Weibo => "article",
        PlatformId::WeChat | PlatformId::X | PlatformId::Zhihu => unreachable!(),
    };

    let mut canonical_url = match (spec.id, content_kind) {
        (PlatformId::Bilibili, _) => format!("https://www.bilibili.com/video/{}", cid),
        (PlatformId::Douyin, "image_post") => format!("https://www.douyin.com/note/{}", cid),
        (PlatformId::Douyin, _) => format!("https://www.douyin.com/video/{}", cid),
        (PlatformId::Instagram, _) => format!("https://www.instagram.com/p/{}/", cid),
        (PlatformId::Kuaishou, _) => format!("https://www.kuaishou.com/short-video/{}", cid),
        (PlatformId::Lemon8, _) => format!("https://www.lemon8-app.com/{}", cid),
        (PlatformId::LinkedIn, _) => format!("https://www.linkedin.com/{}/", cid),
        (PlatformId::Pipixia, _) => format!("https://h5.pipix.com/item/{}", cid),
        (PlatformId::Reddit, _) => format!("https://www.reddit.com/comments/{}", cid),
        (PlatformId::Telegram, _) => format!("https://t.me/{}", cid),
        (PlatformId::Threads, _) => format!("https://www.threads.com/post/{}", cid),
        (PlatformId::TikTok, "image_post") => format!("https://www.tiktok.com/@_/photo/{}", cid),
        (PlatformId::TikTok, _) => format!("https://www.tiktok.com/@_/video/{}", cid),
        (PlatformId::Toutiao, _) => format!("https://www.toutiao.com/article/{}/", cid),
        (PlatformId::WeChatChannels, _) => {
            format!("https://channels.weixin.qq.com/platform/post/feed/{}", cid)
        }
        (PlatformId::Weibo, _) => format!("https://m.weibo.cn/status/{}", cid),
        (PlatformId::Xiaohongshu, _) => format!("https://www.xiaohongshu.com/explore/{}", cid),
        (PlatformId::Xigua, _) => format!("https://www.ixigua.com/{}", cid),
        (PlatformId::YouTube, _) => format!("https://www.youtube.com/watch?v={}", cid),
        (PlatformId::WeChat | PlatformId::X | PlatformId::Zhihu, _) => unreachable!(),
    };

    let mut fetch_url = canonical_url.clone();

    if matches!(spec.id, PlatformId::Bilibili) {
        static RE_BILIBILI_PAGE: OnceLock<Regex> = OnceLock::new();
        let re_page = RE_BILIBILI_PAGE.get_or_init(|| Regex::new(r"^[1-9][0-9]*$").unwrap());
        let p_vals: Vec<String> = parsed
            .query_pairs()
            .filter(|(k, _)| k == "p")
            .map(|(_, v)| v.into_owned())
            .collect();
        if !p_vals.is_empty() {
            if p_vals.len() != 1 || !re_page.is_match(&p_vals[0]) {
                return Err(L0Error::InvalidUrl(
                    "Invalid or ambiguous Bilibili page".into(),
                ));
            }
            let suffix = format!("?{}", encode_query_pairs(&[("p", &p_vals[0])]));
            canonical_url.push_str(&suffix);
            fetch_url.push_str(&suffix);
        }
    } else if matches!(spec.id, PlatformId::Xiaohongshu) {
        let mut xsec_token: Option<String> = None;
        let mut xsec_source: Option<String> = None;
        for (k, v) in parsed.query_pairs() {
            if k == "xsec_token" && xsec_token.is_none() && !v.is_empty() {
                xsec_token = Some(v.into_owned());
            } else if k == "xsec_source" && xsec_source.is_none() && !v.is_empty() {
                xsec_source = Some(v.into_owned());
            }
        }
        let mut kept: Vec<(&str, &str)> = Vec::new();
        if let Some(ref tok) = xsec_token {
            kept.push(("xsec_token", tok));
        }
        if let Some(ref src) = xsec_source {
            kept.push(("xsec_source", src));
        }
        if !kept.is_empty() {
            fetch_url.push('?');
            fetch_url.push_str(&encode_query_pairs(&kept));
        }
    }

    Ok((cid, canonical_url, fetch_url, content_kind.to_string()))
}

fn generic_fallback_recognition(
    raw_url: &str,
    parsed: &Url,
    resolved_from_override: Option<&str>,
    original_had_sensitive: bool,
) -> L0Recognition {
    let source_id = if parsed.path().to_ascii_lowercase().ends_with(".pdf") {
        "pdf"
    } else {
        "generic_web"
    };
    let content_kind = if source_id == "pdf" {
        "document"
    } else {
        "article"
    };
    let mut raw_no_frag = parsed.clone();
    raw_no_frag.set_fragment(None);
    let canonical = strip_tracking_and_sensitive_params(raw_url);
    let resolved_from = match resolved_from_override {
        Some(r) => r.to_string(),
        None => {
            if canonical != raw_no_frag.as_str() {
                raw_url.to_string()
            } else {
                String::new()
            }
        }
    };
    let has_sensitive = original_had_sensitive
        || url_has_sensitive_params(raw_url)
        || url_has_sensitive_params(&resolved_from);
    L0Recognition {
        source_id: source_id.to_string(),
        canonical_id: canonical.clone(),
        canonical_url: canonical.clone(),
        fetch_url: canonical,
        content_kind: content_kind.to_string(),
        resolved_from,
        has_sensitive_params: has_sensitive,
    }
}

/// Recognizes a URL locally and optionally resolves short links via `follow_redirects`.
pub async fn recognize_url(url: &str, resolve_short: bool) -> Result<L0Recognition, L0Error> {
    recognize_url_with_resolver(url, resolve_short, |u| async move {
        follow_redirects(&u).await
    })
    .await
}

/// Recognizes a URL using an injectable async short-link resolver (for offline tests).
pub async fn recognize_url_with_resolver<F, Fut>(
    url: &str,
    resolve_short: bool,
    mut resolver: F,
) -> Result<L0Recognition, L0Error>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<String, L0Error>>,
{
    validate_public_url_sync(url)?;
    Ok(recognize_url_inner(url, resolve_short, &mut resolver)
        .await?
        .0)
}

/// Internal recognition helper that also tracks the latest resolved public URL when a
/// platform URL fails with `NoContentId` (so `recognize_url_for_open` can fall back cleanly).
async fn recognize_url_inner<F, Fut>(
    url: &str,
    resolve_short: bool,
    resolver: &mut F,
) -> Result<(L0Recognition, String), L0Error>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<String, L0Error>>,
{
    let initial_trimmed = url.trim().to_string();
    let initial_parsed = Url::parse(&initial_trimmed)
        .map_err(|_| L0Error::InvalidUrl("only absolute HTTP(S) links are supported".into()))?;
    let initial_host = initial_parsed.host_str().unwrap_or("").to_ascii_lowercase();
    if !matches!(initial_parsed.scheme(), "http" | "https") || initial_host.is_empty() {
        return Err(L0Error::InvalidUrl(
            "only absolute HTTP(S) links are supported".into(),
        ));
    }

    let original_has_sensitive = url_has_sensitive_params(&initial_trimmed);
    let mut current_url = initial_trimmed.clone();
    let mut current_parsed = initial_parsed;
    let mut current_host = initial_host;
    let mut resolved_from = String::new();
    let mut from_tco = false;

    if host_matches(&current_host, &["t.co"]) {
        if !resolve_short {
            let rec = generic_fallback_recognition(
                &current_url,
                &current_parsed,
                Some(""),
                original_has_sensitive,
            );
            return Ok((rec, current_url));
        }
        match resolver(current_url.clone()).await {
            Ok(resolved) => {
                validate_public_url_sync(&resolved)?;
                let resolved_parsed = Url::parse(&resolved)
                    .map_err(|_| L0Error::InvalidUrl("resolved URL is malformed".into()))?;
                let resolved_host = resolved_parsed
                    .host_str()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if host_matches(&resolved_host, &["t.co"]) {
                    let rec = generic_fallback_recognition(
                        &current_url,
                        &current_parsed,
                        Some(""),
                        original_has_sensitive,
                    );
                    return Ok((rec, current_url));
                }
                resolved_from = strip_sensitive_query(&current_url);
                current_url = resolved;
                current_parsed = resolved_parsed;
                current_host = resolved_host;
                from_tco = true;
            }
            Err(L0Error::SsrfBlocked(msg)) => return Err(L0Error::SsrfBlocked(msg)),
            Err(_) => {
                let rec = generic_fallback_recognition(
                    &current_url,
                    &current_parsed,
                    Some(""),
                    original_has_sensitive,
                );
                return Ok((rec, current_url));
            }
        }
    }

    let Some((spec, mut is_short)) = find_platform_for_host(&current_host) else {
        if is_substack_home_post(&current_parsed) && !from_tco && resolve_short {
            match resolver(current_url.clone()).await {
                Ok(resolved) if !resolved.is_empty() && resolved != current_url => {
                    validate_public_url_sync(&resolved)?;
                    let canonical = canonicalize_substack_url(&resolved)
                        .unwrap_or_else(|| strip_tracking_and_sensitive_params(&resolved));
                    let has_sensitive = original_has_sensitive
                        || url_has_sensitive_params(&resolved)
                        || url_has_sensitive_params(&current_url);
                    return Ok((
                        L0Recognition {
                            source_id: "generic_web".into(),
                            canonical_id: canonical.clone(),
                            canonical_url: canonical.clone(),
                            fetch_url: canonical,
                            content_kind: "article".into(),
                            resolved_from: strip_sensitive_query(&current_url),
                            has_sensitive_params: has_sensitive,
                        },
                        resolved,
                    ));
                }
                Ok(_) => {}
                Err(L0Error::SsrfBlocked(msg)) => return Err(L0Error::SsrfBlocked(msg)),
                Err(_) => {
                    let rec = generic_fallback_recognition(
                        &current_url,
                        &current_parsed,
                        Some(""),
                        original_has_sensitive,
                    );
                    return Ok((rec, current_url));
                }
            }
        }

        if let Some(substack_canonical) = canonicalize_substack_url(&current_url) {
            let rf = if !resolved_from.is_empty() {
                strip_sensitive_query(&resolved_from)
            } else if substack_canonical != current_url {
                strip_sensitive_query(&current_url)
            } else {
                String::new()
            };
            let has_sensitive = original_has_sensitive
                || url_has_sensitive_params(&current_url)
                || url_has_sensitive_params(&rf);
            return Ok((
                L0Recognition {
                    source_id: "generic_web".into(),
                    canonical_id: substack_canonical.clone(),
                    canonical_url: substack_canonical.clone(),
                    fetch_url: substack_canonical,
                    content_kind: "article".into(),
                    resolved_from: rf,
                    has_sensitive_params: has_sensitive,
                },
                current_url,
            ));
        }

        let rf_override = if resolved_from.is_empty() {
            None
        } else {
            Some(resolved_from.as_str())
        };
        let rec = generic_fallback_recognition(
            &current_url,
            &current_parsed,
            rf_override,
            original_has_sensitive,
        );
        return Ok((rec, current_url));
    };

    is_short = is_short || is_short_path_for(spec.id, current_parsed.path());
    if is_short {
        if !resolve_short {
            return Err(L0Error::RedirectFailed(format!(
                "short link resolution disabled for {}",
                spec.label
            )));
        }
        if resolved_from.is_empty() {
            resolved_from = strip_sensitive_query(&current_url);
        }
        let resolved = resolver(current_url).await.map_err(|e| match e {
            L0Error::SsrfBlocked(_) => e,
            _ => L0Error::RedirectFailed(format!("could not resolve {} short link", spec.label)),
        })?;
        let next_parsed = validate_public_url_sync(&resolved)?;
        let next_host = next_parsed.host_str().unwrap_or("").to_ascii_lowercase();
        if !host_matches(&next_host, spec.hosts) {
            return Err(L0Error::RedirectFailed(format!(
                "short link resolved outside {}",
                spec.label
            )));
        }
        current_url = resolved;
        current_parsed = next_parsed;
    }

    if matches!(spec.id, PlatformId::Xiaohongshu) {
        current_url = unwrap_xhs_login_target(&current_url)?;
        current_parsed = Url::parse(&current_url)
            .map_err(|_| L0Error::InvalidUrl("invalid unwrapped XHS URL".into()))?;
    }

    let (canonical_id, canonical_url, fetch_url, content_kind) = match spec.id {
        PlatformId::X => normalize_x(&current_url, &current_parsed),
        PlatformId::WeChat => normalize_wechat(&current_parsed),
        PlatformId::Zhihu => normalize_zhihu(&current_parsed),
        _ => normalize_standard_platform(spec, &current_parsed, &current_url),
    }?;

    let has_sensitive_params = original_has_sensitive
        || url_has_sensitive_params(&fetch_url)
        || url_has_sensitive_params(&current_url)
        || url_has_sensitive_params(&resolved_from);

    Ok((
        L0Recognition {
            source_id: spec.source_id.to_string(),
            canonical_id,
            canonical_url,
            fetch_url,
            content_kind,
            resolved_from,
            has_sensitive_params,
        },
        current_url,
    ))
}

/// Recognizes a URL for `wrr open`: enforces SSRF unless `allow_loopback && is_loopback_literal(url)`.
/// If a known platform URL (e.g. `x.com/NASA` or `instagram.com/natgeo`) yields `NoContentId`,
/// falls back cleanly to `generic_web` with `strip_sensitive_query` applied to `canonical_url`.
pub async fn recognize_url_for_open(
    url: &str,
    allow_loopback: bool,
) -> Result<L0Recognition, L0Error> {
    let trimmed = url.trim();
    let bypass_ssrf = allow_loopback && is_loopback_literal(trimmed);
    if !bypass_ssrf {
        validate_public_url_sync(trimmed)?;
    }

    let mut resolver = |u: String| async move { follow_redirects(&u).await };
    match recognize_url_inner(trimmed, true, &mut resolver).await {
        Ok((rec, _)) => Ok(rec),
        Err(L0Error::NoContentId { .. }) => {
            let parsed = Url::parse(trimmed)
                .map_err(|_| L0Error::InvalidUrl("malformed URL".into()))?;
            let has_sensitive = url_has_sensitive_params(trimmed);
            let stripped = strip_tracking_and_sensitive_params(trimmed);
            let canonical_url = strip_sensitive_query(&stripped);
            let content_kind = if parsed.path().to_ascii_lowercase().ends_with(".pdf") {
                "document"
            } else {
                "article"
            };
            Ok(L0Recognition {
                source_id: "generic_web".into(),
                canonical_id: canonical_url.clone(),
                canonical_url: canonical_url.clone(),
                fetch_url: canonical_url,
                content_kind: content_kind.into(),
                resolved_from: String::new(),
                has_sensitive_params: has_sensitive,
            })
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn no_network(_url: String) -> Result<String, L0Error> {
        panic!("unexpected network resolution call");
    }

    #[test]
    fn test_all_22_platforms_recognition_and_idempotency() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let cases: &[(&str, &str, &str, &str, &str)] = &[
            (
                "https://www.bilibili.com/video/BV1xx411c7mD?p=2&vd_source=abc&spm_id_from=333.999",
                "bilibili",
                "BV1xx411c7mD",
                "https://www.bilibili.com/video/BV1xx411c7mD?p=2",
                "video",
            ),
            (
                "https://www.bilibili.com/video/av170001",
                "bilibili",
                "av170001",
                "https://www.bilibili.com/video/av170001",
                "video",
            ),
            (
                "https://www.douyin.com/video/7312345678901234567",
                "douyin",
                "7312345678901234567",
                "https://www.douyin.com/video/7312345678901234567",
                "video",
            ),
            (
                "https://www.douyin.com/note/7312345678901234567",
                "douyin",
                "7312345678901234567",
                "https://www.douyin.com/note/7312345678901234567",
                "image_post",
            ),
            (
                "https://www.instagram.com/p/DUajw4YkorV/?igshid=xyz",
                "instagram",
                "DUajw4YkorV",
                "https://www.instagram.com/p/DUajw4YkorV/",
                "image_post",
            ),
            (
                "https://www.kuaishou.com/short-video/3x73wr9tdt7nxqy?shareMethod=copy",
                "kuaishou",
                "3x73wr9tdt7nxqy",
                "https://www.kuaishou.com/short-video/3x73wr9tdt7nxqy",
                "video",
            ),
            (
                "https://www.gifshow.com/photo/5213479667346575810",
                "kuaishou",
                "5213479667346575810",
                "https://www.kuaishou.com/short-video/5213479667346575810",
                "video",
            ),
            (
                "https://www.kuaishou.com/?photoId=3x73wr9tdt7nxqy&foo=1",
                "kuaishou",
                "3x73wr9tdt7nxqy",
                "https://www.kuaishou.com/short-video/3x73wr9tdt7nxqy",
                "video",
            ),
            (
                "https://www.lemon8-app.com/7361926875709129222",
                "lemon8",
                "7361926875709129222",
                "https://www.lemon8-app.com/7361926875709129222",
                "image_post",
            ),
            (
                "https://www.linkedin.com/posts/satyanadella_introducing-microsoft-365-copilot-activity-7042173521503830016-yQJl",
                "linkedin",
                "posts/satyanadella_introducing-microsoft-365-copilot-activity-7042173521503830016-yQJl",
                "https://www.linkedin.com/posts/satyanadella_introducing-microsoft-365-copilot-activity-7042173521503830016-yQJl/",
                "thread",
            ),
            (
                "https://arxiv.org/pdf/2401.00001.pdf?utm_source=x",
                "pdf",
                "https://arxiv.org/pdf/2401.00001.pdf",
                "https://arxiv.org/pdf/2401.00001.pdf",
                "document",
            ),
            (
                "https://h5.pipix.com/item/7411193113223371043",
                "pipixia",
                "7411193113223371043",
                "https://h5.pipix.com/item/7411193113223371043",
                "video",
            ),
            (
                "https://old.reddit.com/r/example/comments/1ojnh50/a_title/?share_id=x",
                "reddit",
                "1ojnh50",
                "https://www.reddit.com/comments/1ojnh50",
                "thread",
            ),
            (
                "https://t.me/durov/510",
                "telegram",
                "durov/510",
                "https://t.me/durov/510",
                "thread",
            ),
            (
                "https://www.threads.com/@taylorswift/post/DPVUglOjOUu",
                "threads",
                "DPVUglOjOUu",
                "https://www.threads.com/post/DPVUglOjOUu",
                "thread",
            ),
            (
                "https://www.tiktok.com/@angelinazhq/video/7339393672959757570?is_from_webapp=1",
                "tiktok",
                "7339393672959757570",
                "https://www.tiktok.com/@_/video/7339393672959757570",
                "video",
            ),
            (
                "https://www.tiktok.com/@author/photo/7339393672959757570",
                "tiktok",
                "7339393672959757570",
                "https://www.tiktok.com/@_/photo/7339393672959757570",
                "image_post",
            ),
            (
                "https://www.toutiao.com/article/7450114952884503059/",
                "toutiao",
                "7450114952884503059",
                "https://www.toutiao.com/article/7450114952884503059/",
                "article",
            ),
            (
                "https://mp.weixin.qq.com/s/TSNQKkRpN1qbKsT7BvzqIw?scene=1&from=share#rd",
                "wechat",
                "TSNQKkRpN1qbKsT7BvzqIw",
                "https://mp.weixin.qq.com/s/TSNQKkRpN1qbKsT7BvzqIw",
                "article",
            ),
            (
                "https://channels.weixin.qq.com/platform/post/feed/14941130915890399732",
                "wechat_channels",
                "14941130915890399732",
                "https://channels.weixin.qq.com/platform/post/feed/14941130915890399732",
                "video",
            ),
            (
                "https://weibo.com/1404376560/z0JH2lOMb?from=page",
                "weibo",
                "z0JH2lOMb",
                "https://m.weibo.cn/status/z0JH2lOMb",
                "article",
            ),
            (
                "https://x.com/alice/status/1808168603721650364?s=20",
                "x",
                "1808168603721650364",
                "https://x.com/i/web/status/1808168603721650364",
                "thread",
            ),
            (
                "https://www.xiaohongshu.com/explore/64a1b2c3d4e5f60718293a4b",
                "xiaohongshu",
                "64a1b2c3d4e5f60718293a4b",
                "https://www.xiaohongshu.com/explore/64a1b2c3d4e5f60718293a4b",
                "image_post",
            ),
            (
                "https://www.ixigua.com/7354954305222377999",
                "xigua",
                "7354954305222377999",
                "https://www.ixigua.com/7354954305222377999",
                "video",
            ),
            (
                "https://youtu.be/dQw4w9WgXcQ?si=xyz",
                "youtube",
                "dQw4w9WgXcQ",
                "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
                "video",
            ),
            (
                "https://zhuanlan.zhihu.com/p/669214677?utm_source=share",
                "zhihu",
                "article:669214677",
                "https://zhuanlan.zhihu.com/p/669214677",
                "article",
            ),
            (
                "https://example.com/posts/hello?id=42&utm_source=newsletter",
                "generic_web",
                "https://example.com/posts/hello?id=42",
                "https://example.com/posts/hello?id=42",
                "article",
            ),
        ];

        rt.block_on(async {
            for &(url, expected_source, expected_id, expected_canonical, expected_kind) in cases {
                let rec = recognize_url_with_resolver(url, false, no_network)
                    .await
                    .unwrap_or_else(|e| panic!("failed recognizing {}: {}", url, e));
                assert_eq!(rec.source_id, expected_source, "url={}", url);
                assert_eq!(rec.canonical_id, expected_id, "url={}", url);
                assert_eq!(rec.canonical_url, expected_canonical, "url={}", url);
                assert_eq!(rec.content_kind, expected_kind, "url={}", url);

                let again = recognize_url_with_resolver(&rec.canonical_url, false, no_network)
                    .await
                    .unwrap();
                assert_eq!(again.canonical_id, rec.canonical_id);
                assert_eq!(again.canonical_url, rec.canonical_url);
            }
        });
    }

    #[test]
    fn test_short_links_all_platforms_and_cross_host_rejection() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let short_cases = [
                (
                    "https://b23.tv/AbCd123",
                    "https://www.bilibili.com/video/BV1xx411c7mD?p=2&vd_source=abc",
                    "bilibili",
                    "BV1xx411c7mD",
                ),
                (
                    "https://v.douyin.com/abc/",
                    "https://www.douyin.com/video/7312345678901234567",
                    "douyin",
                    "7312345678901234567",
                ),
                (
                    "https://v.kuaishou.com/ABC",
                    "https://www.kuaishou.com/short-video/3x73wr9tdt7nxqy",
                    "kuaishou",
                    "3x73wr9tdt7nxqy",
                ),
                (
                    "https://www.kuaishou.com/f/X-f2k5KJpiXN1SY",
                    "https://www.kuaishou.com/short-video/3x73wr9tdt7nxqy",
                    "kuaishou",
                    "3x73wr9tdt7nxqy",
                ),
                (
                    "https://redd.it/1ojnh50",
                    "https://www.reddit.com/comments/1ojnh50",
                    "reddit",
                    "1ojnh50",
                ),
                (
                    "https://vm.tiktok.com/ABC/",
                    "https://www.tiktok.com/@a/video/7339393672959757570",
                    "tiktok",
                    "7339393672959757570",
                ),
                (
                    "https://vt.tiktok.com/ABC/",
                    "https://www.tiktok.com/@a/photo/7339393672959757570",
                    "tiktok",
                    "7339393672959757570",
                ),
                (
                    "https://www.tiktok.com/t/ABC/",
                    "https://www.tiktok.com/@a/video/7339393672959757570",
                    "tiktok",
                    "7339393672959757570",
                ),
                (
                    "https://t.cn/ABC",
                    "https://weibo.com/1404376560/z0JH2lOMb",
                    "weibo",
                    "z0JH2lOMb",
                ),
            ];
            for (short_url, target, platform, cid) in short_cases {
                let target_owned = target.to_string();
                let rec = recognize_url_with_resolver(short_url, true, move |_| {
                    let t = target_owned.clone();
                    async move { Ok(t) }
                })
                .await
                .unwrap();
                assert_eq!(rec.source_id, platform);
                assert_eq!(rec.canonical_id, cid);
                assert_eq!(rec.resolved_from, short_url);
            }

            // Cross-host resolution outside expected platform must be rejected
            let err = recognize_url_with_resolver("https://b23.tv/abc", true, |_| async {
                Ok("https://evil.example/video/BV1xx411c7mD".to_string())
            })
            .await
            .unwrap_err();
            assert!(matches!(err, L0Error::RedirectFailed(_)));
            assert!(err.to_string().contains("outside"));
        });
    }

    #[test]
    fn test_wechat_long_url_and_zhihu_variants() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let first = "https://mp.weixin.qq.com/s?scene=1&sn=secret&idx=1&mid=2247483745&__biz=Mzk3NTA0MzM5NA%3D%3D&chksm=checksum#rd";
            let second = "https://mp.weixin.qq.com/s?__biz=Mzk3NTA0MzM5NA%3D%3D&mid=2247483745&idx=1&sn=other";
            let a = recognize_url_with_resolver(first, false, no_network)
                .await
                .unwrap();
            let b = recognize_url_with_resolver(second, false, no_network)
                .await
                .unwrap();
            assert_eq!(a.canonical_id, "Mzk3NTA0MzM5NA==:2247483745:1");
            assert_eq!(a.canonical_id, b.canonical_id);
            assert_eq!(a.canonical_url, b.canonical_url);
            assert!(!a.canonical_url.contains("sn="));
            assert!(!a.canonical_url.contains("chksm="));
            assert!(a.fetch_url.contains("sn=secret"));
            assert!(a.fetch_url.contains("chksm=checksum"));
            assert!(!a.fetch_url.contains("scene="));

            let ans = recognize_url_with_resolver(
                "https://www.zhihu.com/question/37811449/answer/2054145988235880002?utm_source=share",
                false,
                no_network,
            )
            .await
            .unwrap();
            assert_eq!(ans.canonical_id, "answer:2054145988235880002");
            assert_eq!(ans.content_kind, "article");

            let q = recognize_url_with_resolver(
                "https://www.zhihu.com/question/37811449",
                false,
                no_network,
            )
            .await
            .unwrap();
            assert_eq!(q.canonical_id, "question:37811449");
            assert_eq!(q.content_kind, "thread");
        });
    }

    #[test]
    fn test_x_article_trusted_fetch_url_and_untrusted_fallbacks() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            for (url, expected_fetch) in [
                (
                    "https://x.com/example/article/123456789",
                    "https://x.com/example/article/123456789",
                ),
                (
                    "https://www.x.com/Example_1/article/123456789?s=20#frag",
                    "https://x.com/Example_1/article/123456789",
                ),
                (
                    "https://twitter.com/example/article/123456789?s=20#frag",
                    "https://x.com/example/article/123456789",
                ),
                (
                    "https://x.com:443/example/article/123456789?s=20",
                    "https://x.com/example/article/123456789",
                ),
                (
                    "https://x.com/I/article/123456789",
                    "https://x.com/i/article/123456789",
                ),
            ] {
                let rec = recognize_url_with_resolver(url, false, no_network)
                    .await
                    .unwrap();
                assert_eq!(rec.source_id, "x");
                assert_eq!(rec.canonical_id, "123456789");
                assert_eq!(rec.canonical_url, "https://x.com/i/article/123456789");
                assert_eq!(rec.fetch_url, expected_fetch);
                assert_eq!(rec.content_kind, "article");
            }

            for untrusted in [
                "http://x.com/example/article/123456789",
                "https://mobile.x.com/example/article/123456789",
                "https://sub.twitter.com/example/article/123456789",
                "https://x.com:8443/example/article/123456789",
                "https://x.com/bad-owner/article/123456789",
            ] {
                let rec = recognize_url_with_resolver(untrusted, false, no_network)
                    .await
                    .unwrap();
                assert_eq!(rec.canonical_url, "https://x.com/i/article/123456789");
                assert_eq!(rec.fetch_url, "https://x.com/i/article/123456789");
            }

            // URLs carrying userinfo/@ must be blocked by SSRF at L0 entry AND rejected by normalize_x trusted_fetch.
            for userinfo_url in [
                "https://user:pass@x.com/example/article/123456789",
                "https://@x.com/example/article/123456789",
            ] {
                let err = recognize_url_with_resolver(userinfo_url, false, no_network)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(err, L0Error::SsrfBlocked(_)),
                    "expected SSRF error for {}: {:?}",
                    userinfo_url,
                    err
                );

                let parsed = Url::parse(userinfo_url).unwrap();
                let (_, canonical_url, fetch_url, _) = normalize_x(userinfo_url, &parsed).unwrap();
                assert_eq!(canonical_url, "https://x.com/i/article/123456789");
                assert_eq!(fetch_url, "https://x.com/i/article/123456789");
            }
        });
    }

    #[test]
    fn test_xhs_login_unwrap_and_xsec_token_isolation() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let direct = "https://www.xiaohongshu.com/discovery/item/64a1b2c3d4e5f60718293a4b?xsec_token=ABC%3D&xsec_source=pc_share&utm_source=x";
            let rec = recognize_url_with_resolver(direct, false, no_network)
                .await
                .unwrap();
            assert_eq!(
                rec.canonical_url,
                "https://www.xiaohongshu.com/explore/64a1b2c3d4e5f60718293a4b"
            );
            assert!(rec.has_sensitive_params);
            assert!(rec.fetch_url.contains("xsec_token=ABC%3D"));
            assert!(!rec.fetch_url.contains("utm_source"));

            let disk_meta = rec.to_metadata_json(false);
            let mem_meta = rec.to_metadata_json(true);
            assert!(!disk_meta.to_string().contains("xsec_token"));
            assert!(!disk_meta.to_string().contains("xsec_source"));
            assert!(mem_meta["fetch_url"]
                .as_str()
                .unwrap()
                .contains("xsec_token=ABC%3D"));

            // Nested 3 wrappers succeed, 4 reject
            let mut wrapped =
                "https://www.xiaohongshu.com/explore/64a1b2c3d4e5f60718293a4b?xsec_token=SECRET"
                    .to_string();
            for _ in 0..3 {
                let encoded = encode_query_pairs(&[("redirectPath", &wrapped)]);
                wrapped = format!("https://www.xiaohongshu.com/login?{}", encoded);
            }
            let ok_rec = recognize_url_with_resolver(&wrapped, false, no_network)
                .await
                .unwrap();
            assert_eq!(ok_rec.canonical_id, "64a1b2c3d4e5f60718293a4b");
            assert!(ok_rec.fetch_url.contains("xsec_token=SECRET"));

            let four_encoded = encode_query_pairs(&[("redirectPath", &wrapped)]);
            let too_deep = format!("https://www.xiaohongshu.com/login?{}", four_encoded);
            let err = unwrap_xhs_login_target(&too_deep).unwrap_err();
            assert!(err.to_string().contains("nesting limit"));
            assert!(!err.to_string().contains("SECRET"));

            // Evil login redirect targets must fail without leaking secrets
            for bad_target in [
                "https://evil.example/explore/64a1b2c3d4e5f60718293a4b?xsec_token=secret",
                "//evil.example/explore/64a1b2c3d4e5f60718293a4b",
                "https://www.xiaohongshu.com@evil.example/explore/64a1b2c3d4e5f60718293a4b",
                "/login?redirectPath=%252525252Fexplore%252525252F64a1b2c3d4e5f60718293a4b",
            ] {
                let q = encode_query_pairs(&[("redirectPath", bad_target), ("xsec_token", "secret")]);
                let login = format!("https://www.xiaohongshu.com/login?{}", q);
                let err = unwrap_xhs_login_target(&login).unwrap_err();
                let s = err.to_string();
                assert!(!s.contains("secret") && !s.contains("redirectPath="));
            }
        });
    }

    #[test]
    fn test_ssrf_and_tun_ip_rules() {
        for pub_ip in ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "::ffff:8.8.8.8"] {
            let ip: IpAddr = pub_ip.parse().unwrap();
            assert!(is_public_ip(ip), "expected public: {}", pub_ip);
            assert!(!is_tun_fake_ip(ip));
        }

        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "224.0.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "100.64.0.1",
            "198.18.0.42",
            "198.19.255.10",
            "192.0.2.1",
            "192.0.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:198.18.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_public_ip(ip), "expected non-public: {}", blocked);
        }

        assert!(is_tun_fake_ip("198.18.0.1".parse().unwrap()));
        assert!(is_tun_fake_ip("198.19.255.254".parse().unwrap()));
        assert!(!is_tun_fake_ip("198.20.0.1".parse().unwrap()));
        assert!(!is_tun_fake_ip("::ffff:198.18.0.1".parse().unwrap()));

        for bad_url in [
            "http://127.0.0.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/internal",
            "http://192.168.1.1/router",
            "http://198.18.229.16/direct-fake-ip",
            "http://localhost:8080/secret",
            "http://sub.localhost/secret",
            "http://printer.local/status",
            "http://service.internal/api",
            "http://intranet/secret",
            "http://[::1]/loopback",
            "http://[::ffff:127.0.0.1]/mapped",
            "file:///etc/passwd",
            "ftp://example.com/file",
            "https://user:pass@example.org/auth",
            "https://@example.org/auth",
        ] {
            let err = validate_public_url_sync(bad_url).unwrap_err();
            assert!(
                matches!(err, L0Error::SsrfBlocked(_)),
                "url={} err={:?}",
                bad_url,
                err
            );
            let aerr = anyhow::Error::new(err);
            assert!(is_ssrf_error(&aerr), "url={}", bad_url);
        }

        assert!(is_loopback_literal("http://127.0.0.1:8080/a"));
        assert!(is_loopback_literal("http://localhost:3000/a"));
        assert!(is_loopback_literal("http://[::1]:9000/a"));
        assert!(!is_loopback_literal("http://127.0.0.2:8080/a"));
        assert!(!is_loopback_literal("http://sub.localhost:8080/a"));
        assert!(!is_loopback_literal("file://localhost/etc/passwd"));
        assert!(!is_loopback_literal("http://user:pass@localhost/a"));
    }

    #[test]
    fn test_tco_redirect_extraction_and_substack_canonicalization() {
        let html_meta = r#"<html><head><meta http-equiv="refresh" content="0;URL=https://example.org/deep-post"></head></html>"#;
        assert_eq!(
            extract_html_redirect_target(html_meta, "https://t.co/abc").as_deref(),
            Some("https://example.org/deep-post")
        );

        let html_js = r#"<script>location.replace("https:\/\/example.org\/js-target");</script>"#;
        assert_eq!(
            extract_html_redirect_target(html_js, "https://t.co/abc").as_deref(),
            Some("https://example.org/js-target")
        );

        let html_ssrf = r#"<meta http-equiv="refresh" content="0;URL=http://169.254.169.254/latest/meta-data/">"#;
        assert_eq!(extract_html_redirect_target(html_ssrf, "https://t.co/abc"), None);

        let sub_html = r#"<meta property="og:url" content="https://open.substack.com/pub/myblog/p/hello-world?r=123&amp;utm_source=x">"#;
        assert_eq!(
            extract_substack_canonical(sub_html, "https://substack.com/home/post/p-1").as_deref(),
            Some("https://myblog.substack.com/p/hello-world")
        );

        assert_eq!(
            canonicalize_substack_url(
                "https://open.substack.com/pub/stratechery/p/the-ai-shift?r=99abc&utm_source=email&token=sec&keep=1"
            )
            .as_deref(),
            Some("https://stratechery.substack.com/p/the-ai-shift?keep=1")
        );

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let rec_tco_x = recognize_url_with_resolver("https://t.co/x123", true, |_| async {
                Ok("https://x.com/alice/status/1234567890".to_string())
            })
            .await
            .unwrap();
            assert_eq!(rec_tco_x.source_id, "x");
            assert_eq!(rec_tco_x.canonical_id, "1234567890");
            assert_eq!(rec_tco_x.resolved_from, "https://t.co/x123");

            let rec_tco_sub = recognize_url_with_resolver("https://t.co/w123", true, |_| async {
                Ok("https://open.substack.com/pub/foo/p/bar?r=1".to_string())
            })
            .await
            .unwrap();
            assert_eq!(rec_tco_sub.source_id, "generic_web");
            assert_eq!(rec_tco_sub.canonical_url, "https://foo.substack.com/p/bar");
            assert_eq!(rec_tco_sub.resolved_from, "https://t.co/w123");

            let rec_tco_off = recognize_url_with_resolver("https://t.co/off", true, |_| async {
                Err(L0Error::RedirectFailed("offline".into()))
            })
            .await
            .unwrap();
            assert_eq!(rec_tco_off.source_id, "generic_web");
            assert_eq!(rec_tco_off.canonical_url, "https://t.co/off");

            let ssrf_err = recognize_url_with_resolver("https://t.co/bad", true, |_| async {
                Ok("http://127.0.0.1/status/123".to_string())
            })
            .await
            .unwrap_err();
            assert!(matches!(ssrf_err, L0Error::SsrfBlocked(_)));
        });
    }

    #[test]
    fn test_tracking_and_sensitive_param_stripping() {
        let raw = "https://example.com/item?q=rust&page=2&ref=hn&source=docs&id=99&r=1&fbclid=2&gclid=3&mc_cid=4&mc_eid=5&triedredirect=1&igshid=6&si=7&spm=8&_hsenc=9&_hsmi=10&mkt_tok=11&ref_src=12&ref_url=13&yclid=14&msclkid=15&dclid=16&twclid=17&s_cid=18&vd_source=19&_ga=20&_gl=21&utm_source=a&utm_campaign=b&xsec_token=s1&xsec_source=s2&token=s3&access_token=s4&sig=s5&signature=s6&cookie=s7#frag";
        let stripped = strip_tracking_and_sensitive_params(raw);
        assert_eq!(
            stripped,
            "https://example.com/item?q=rust&page=2&ref=hn&source=docs&id=99"
        );
    }

    #[test]
    fn test_recognize_url_for_open_ssrf_loopback_and_nocontentid_fallback() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            // Loopback blocked when allow_loopback=false, allowed when allow_loopback=true
            let blocked = recognize_url_for_open("http://127.0.0.1:8080/article", false)
                .await
                .unwrap_err();
            assert!(matches!(blocked, L0Error::SsrfBlocked(_)));

            let allowed = recognize_url_for_open("http://127.0.0.1:8080/article?id=1", true)
                .await
                .unwrap();
            assert_eq!(allowed.source_id, "generic_web");
            assert_eq!(allowed.canonical_url, "http://127.0.0.1:8080/article?id=1");

            // Non-loopback private IP still blocked even when allow_loopback=true
            let still_blocked = recognize_url_for_open("http://169.254.169.254/latest", true)
                .await
                .unwrap_err();
            assert!(matches!(still_blocked, L0Error::SsrfBlocked(_)));

            // Known platform URLs without content ID fall back cleanly to generic_web
            for profile_url in [
                "https://x.com/NASA?token=secret",
                "https://www.instagram.com/natgeo?igshid=123&token=secret",
            ] {
                let rec = recognize_url_for_open(profile_url, false).await.unwrap();
                assert_eq!(rec.source_id, "generic_web");
                assert_eq!(rec.content_kind, "article");
                assert!(!rec.canonical_url.contains("token="));
                assert!(rec.has_sensitive_params);
            }
        });
    }

    #[test]
    fn test_follow_redirects_blocks_private_initial_and_handles_http_hops() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            assert!(matches!(
                follow_redirects("http://127.0.0.1:8080/a").await,
                Err(L0Error::SsrfBlocked(_))
            ));
            assert!(matches!(
                follow_redirects("http://198.18.0.1/a").await,
                Err(L0Error::SsrfBlocked(_))
            ));

            // Offline TcpListener testing Policy::none manual hop loop + 64 KiB read cap + max 8 hops
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                loop {
                    let Ok((mut socket, _)) = listener.accept().await else {
                        break;
                    };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let n = socket.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        let resp = if path == "/start" {
                            "HTTP/1.1 302 Found\r\nLocation: /hop1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        } else if path == "/hop1" {
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string()
                        } else if path.starts_with("/loop") {
                            "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        } else {
                            let big = "a".repeat(100_000);
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", big.len(), big)
                        };
                        let _ = socket.write_all(resp.as_bytes()).await;
                    });
                }
                #[allow(unreachable_code)]
                Ok::<(), Infallible>(())
            });

            let resolved = follow_redirects_inner(&format!("http://127.0.0.1:{}/start", port), false)
                .await
                .unwrap();
            assert_eq!(resolved, format!("http://127.0.0.1:{}/hop1", port));

            let loop_err = follow_redirects_inner(&format!("http://127.0.0.1:{}/loop", port), false)
                .await
                .unwrap_err();
            assert!(matches!(loop_err, L0Error::RedirectFailed(_)));
            assert!(loop_err.to_string().contains("maximum redirect limit"));

            let client = reqwest::Client::new();
            let big_resp = client
                .get(format!("http://127.0.0.1:{}/big", port))
                .send()
                .await
                .unwrap();
            let prefix = read_body_prefix(big_resp, MAX_HTML_SNIFF_BYTES).await.unwrap();
            assert_eq!(prefix.len(), MAX_HTML_SNIFF_BYTES);
        });
    }

    #[test]
    fn test_dns_check_tun_mixed_ips_ua_selection_and_error_variants() {
        // Public and TUN fake-IPs allowed when DNS resolves for dotted hostnames
        assert!(check_resolved_ips(&["104.21.16.42".parse().unwrap()]).is_ok());
        assert!(check_resolved_ips(&["198.18.0.42".parse().unwrap()]).is_ok());
        assert!(check_resolved_ips(&["198.19.255.10".parse().unwrap()]).is_ok());
        // Mixed public + private IP must be blocked
        assert!(matches!(
            check_resolved_ips(&[
                "104.21.16.42".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
            ]),
            Err(L0Error::SsrfBlocked(_))
        ));
        for bad in ["169.254.169.254", "10.0.0.1", "100.64.0.1", "::1", "fc00::1", "::ffff:127.0.0.1"] {
            assert!(matches!(
                check_resolved_ips(&[bad.parse().unwrap()]),
                Err(L0Error::SsrfBlocked(_))
            ));
        }
        assert!(matches!(
            check_resolved_ips(&[]),
            Err(L0Error::RedirectFailed(_))
        ));

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            // Literal TUN IP must be rejected even when resolve_dns=true
            assert!(matches!(
                validate_public_url("https://198.18.229.16/s/test", true).await,
                Err(L0Error::SsrfBlocked(_))
            ));
            // Invalid Bilibili ?p= values rejected
            for bad_bili in [
                "https://www.bilibili.com/video/BV1xx411c7mD?p=0",
                "https://www.bilibili.com/video/BV1xx411c7mD?p=abc",
                "https://www.bilibili.com/video/BV1xx411c7mD?p=1&p=2",
                "https://www.bilibili.com/video/BV1xx411c7mD?p=",
            ] {
                assert!(matches!(
                    recognize_url_with_resolver(bad_bili, false, no_network).await,
                    Err(L0Error::InvalidUrl(_))
                ));
            }
            // Invalid profile / malformed platform URLs fail with NoContentId
            for no_id_url in [
                "https://www.tiktok.com/@user/video/7339393672959757570evil",
                "https://weibo.com/u/1404376560",
                "https://www.kuaishou.com/profile/3xz63mn6fngqtiq",
                "https://www.zhihu.com/people/example",
                "https://mp.weixin.qq.com/s?__biz=a&mid=x&idx=1",
                "https://x.com/NASA",
            ] {
                assert!(matches!(
                    recognize_url_with_resolver(no_id_url, false, no_network).await,
                    Err(L0Error::NoContentId { .. })
                ));
            }
            // Query parameter ending in .pdf does not misclassify as pdf
            let view = recognize_url_with_resolver("https://example.com/view?file=a.pdf", false, no_network)
                .await
                .unwrap();
            assert_eq!(view.source_id, "generic_web");

            // Substack home/post/p-* offline fallback + resolver canonicalization
            let sub_off = recognize_url_with_resolver(
                "https://substack.com/home/post/p-123456789?r=xyz&utm_source=s",
                true,
                |_| async { Err(L0Error::RedirectFailed("offline".into())) },
            )
            .await
            .unwrap();
            assert_eq!(sub_off.source_id, "generic_web");
            assert_eq!(sub_off.canonical_url, "https://substack.com/home/post/p-123456789");

            let sub_ok = recognize_url_with_resolver(
                "https://substack.com/home/post/p-123456789?r=xyz",
                true,
                |_| async {
                    Ok("https://open.substack.com/pub/examplepub/p/great-essay?r=xyz&utm_source=app".to_string())
                },
            )
            .await
            .unwrap();
            assert_eq!(sub_ok.canonical_url, "https://examplepub.substack.com/p/great-essay");
            assert_eq!(sub_ok.resolved_from, "https://substack.com/home/post/p-123456789?r=xyz");
        });

        // UA selection
        assert_eq!(select_user_agent("xhslink.cn"), MOBILE_UA);
        assert_eq!(select_user_agent("xhslink.com"), MOBILE_UA);
        assert_eq!(select_user_agent("xhs.cn"), MOBILE_UA);
        assert_eq!(select_user_agent("b23.tv"), DEFAULT_UA);
        assert_eq!(select_user_agent("t.co"), DEFAULT_UA);

        // is_ssrf_error across error chain & non-SSRF errors
        let wrapped_ssrf = anyhow::Error::new(L0Error::SsrfBlocked("blocked".into()))
            .context("opening external link");
        assert!(is_ssrf_error(&wrapped_ssrf));
        assert!(!is_ssrf_error(&anyhow::Error::new(L0Error::InvalidUrl("bad".into()))));
        assert!(!is_ssrf_error(&anyhow::Error::new(L0Error::RedirectFailed("err".into()))));
        assert!(!is_ssrf_error(&anyhow::Error::new(L0Error::NoContentId {
            source_id: "x".into(),
            message: "none".into(),
        })));
    }

    #[tokio::test]
    async fn test_wechat_sogou_temporary_signed_link_normalization_and_redaction() {
        let https_url = "https://mp.weixin.qq.com/s?src=11&timestamp=1776000000&ver=6635&signature=FAKE_SIG_SECRET_XYZ&new=1&utm_source=sogou#rd";
        let rec = recognize_url_with_resolver(https_url, false, no_network)
            .await
            .unwrap();
        assert_eq!(rec.source_id, "wechat");
        assert_eq!(rec.content_kind, "article");
        assert!(rec.has_sensitive_params);
        assert!(rec.canonical_id.starts_with("sogou:11:1776000000:"));
        assert!(!rec.canonical_id.contains("FAKE_SIG_SECRET_XYZ"));
        assert!(!rec.canonical_url.contains("signature="));
        assert!(!rec.canonical_url.contains("FAKE_SIG_SECRET_XYZ"));
        assert!(!rec.canonical_url.contains("utm_source"));
        assert!(rec.canonical_url.contains("src=11"));
        assert!(rec.canonical_url.contains("timestamp=1776000000"));
        assert!(rec.canonical_url.contains("new=1"));
        assert!(rec.fetch_url.contains("signature=FAKE_SIG_SECRET_XYZ"));
        assert!(!rec.fetch_url.contains("utm_source"));
        let disk_meta = rec.to_metadata_json(false).to_string();
        assert!(!disk_meta.contains("FAKE_SIG_SECRET_XYZ"));
        assert!(!disk_meta.contains("signature="));
        let mem_meta = rec.to_metadata_json(true);
        assert!(mem_meta["fetch_url"]
            .as_str()
            .unwrap()
            .contains("signature=FAKE_SIG_SECRET_XYZ"));

        let http_url =
            "http://mp.weixin.qq.com/s?new=1&signature=HTTP_SIG_987&timestamp=1776000001&src=11";
        let rec_http = recognize_url_with_resolver(http_url, false, no_network)
            .await
            .unwrap();
        assert_eq!(rec_http.source_id, "wechat");
        assert!(rec_http.has_sensitive_params);
        assert!(rec_http.fetch_url.starts_with("https://mp.weixin.qq.com/s?"));
        assert!(rec_http.fetch_url.contains("signature=HTTP_SIG_987"));
        assert!(!rec_http.canonical_url.contains("HTTP_SIG_987"));

        for invalid in [
            "https://mp.weixin.qq.com/s?src=11&timestamp=notnumeric&signature=LEAK_ME&new=1",
            "https://mp.weixin.qq.com/s?src=11&timestamp=1776000000&new=1",
            "https://mp.weixin.qq.com/s?src=11&signature=LEAK_ME&new=1",
        ] {
            let err = recognize_url_with_resolver(invalid, false, no_network)
                .await
                .unwrap_err();
            assert!(matches!(err, L0Error::NoContentId { .. }), "url={invalid}");
            assert!(!err.to_string().contains("LEAK_ME"));
        }
    }
}
