use chrono::{DateTime, NaiveDate, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

/// Fail-closed error raised when an upstream web response presents an anti-bot,
/// Cloudflare, or WeChat verification wall instead of public article content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptchaRequiredError {
    pub wall_kind: String,
    pub url: String,
    pub reason: String,
}

impl std::fmt::Display for CaptchaRequiredError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "captcha_required ({}): {}", self.wall_kind, self.reason)
    }
}

impl std::error::Error for CaptchaRequiredError {}

pub fn looks_like_captcha_error_text(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("captcha_required")
        || lower.contains("captcha required")
        || lower.contains("verification wall")
        || lower.contains("verification_wall")
        || lower.contains("verification_required")
        || lower.contains("cloudflare challenge")
        || lower.contains("人机验证")
        || lower.contains("验证码")
}

/// Normalizes any captcha/verification-wall error (including provider error strings such as
/// `captcha_required` from TikHub/Reddit MCP/opencli:weixin) into a typed CaptchaRequiredError
/// so CLI exits 2 and HTTP returns 422 fail-closed.
pub fn normalize_captcha_error(err: anyhow::Error) -> anyhow::Error {
    if err.downcast_ref::<CaptchaRequiredError>().is_some() {
        return err;
    }
    let msg = err.to_string();
    if looks_like_captcha_error_text(&msg) {
        let wall_kind = if msg.to_ascii_lowercase().contains("weixin") || msg.to_ascii_lowercase().contains("wechat") {
            "wechat_captcha"
        } else {
            "captcha_required"
        };
        return CaptchaRequiredError {
            wall_kind: wall_kind.to_string(),
            url: String::new(),
            reason: crate::telemetry::sanitize_error_text(&msg),
        }
        .into();
    }
    err
}

impl CaptchaRequiredError {
    pub fn to_error_json(&self) -> serde_json::Value {
        serde_json::json!({
            "status": "error",
            "code": "captcha_required",
            "wall_kind": self.wall_kind,
            "url": crate::telemetry::sanitize_error_text(&self.url),
            "message": crate::telemetry::sanitize_error_text(&self.to_string()),
        })
    }
}

/// Extracted web document metadata and body content.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtractedWebDoc {
    pub title: String,
    pub content: String,
    pub author: Option<String>,
    pub published_at: Option<String>,
    pub extractor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_article: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_article_confidence: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extractor_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webxtract_published_at_raw: Option<String>,
}

fn is_wechat_host_url(raw_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw_url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "mp.weixin.qq.com"
        || h.ends_with(".mp.weixin.qq.com")
        || h == "weixin.qq.com"
        || h.ends_with(".weixin.qq.com")
}

fn has_js_content_id(html: &str) -> bool {
    static RE_JS_CONTENT: OnceLock<Regex> = OnceLock::new();
    let re = RE_JS_CONTENT.get_or_init(|| Regex::new(r#"(?i)\bid\s*=\s*["']js_content["']"#).unwrap());
    re.is_match(html)
}

fn has_js_verify_id(html: &str) -> bool {
    static RE_JS_VERIFY: OnceLock<Regex> = OnceLock::new();
    let re = RE_JS_VERIFY.get_or_init(|| Regex::new(r#"(?i)\bid\s*=\s*["']js_verify["']"#).unwrap());
    re.is_match(html)
}

/// Fail-closed detection of WeChat, Cloudflare, and generic human-verification interstitials.
///
/// Designed to avoid false positives on normal WeChat articles (with `id="js_content"`)
/// and substantive technical articles that mention Cloudflare or CAPTCHAs in prose.
/// Unified fail-closed wall classifier for HTTP bodies and subprocess output. Explicit wall
/// markers are checked first so JSON/plain-text walls are caught even on 200/429/422 responses.
pub fn classify_verification_wall_text(
    text: &str,
    url: &str,
    status_code: u16,
) -> Option<CaptchaRequiredError> {
    if looks_like_captcha_error_text(text) {
        return Some(CaptchaRequiredError {
            wall_kind: "verification_wall".to_string(),
            url: url.to_string(),
            reason: "verification wall marker detected; aborting fail-closed".to_string(),
        });
    }
    detect_verification_wall(text, url, status_code)
}

pub fn detect_verification_wall(
    html: &str,
    final_url: &str,
    status_code: u16,
) -> Option<CaptchaRequiredError> {
    let low_url = final_url.to_ascii_lowercase();
    let low_html = html.to_ascii_lowercase();

    // 1. WeChat verification wall URLs & explicit challenge markers.
    for url_marker in ["wappoc_appmsgcaptcha", "/mp/verifycode", "secitptpage/verify"] {
        if low_url.contains(url_marker) {
            return Some(CaptchaRequiredError {
                wall_kind: "wechat_captcha".to_string(),
                url: final_url.to_string(),
                reason: format!(
                    "WeChat verification wall detected in URL ({}); aborting without bypass",
                    url_marker
                ),
            });
        }
    }

    for html_marker in ["wappoc_appmsgcaptcha", "secitptpage/verify"] {
        if low_html.contains(html_marker) {
            return Some(CaptchaRequiredError {
                wall_kind: "wechat_captcha".to_string(),
                url: final_url.to_string(),
                reason: format!(
                    "WeChat verification wall detected ({}); aborting without bypass",
                    html_marker
                ),
            });
        }
    }

    if has_js_verify_id(html) {
        return Some(CaptchaRequiredError {
            wall_kind: "wechat_captcha".to_string(),
            url: final_url.to_string(),
            reason: "WeChat verification wall detected (js_verify); aborting without bypass"
                .to_string(),
        });
    }

    let parsed = parse_html_internal(html, final_url);
    let substantive_body = has_substantive_body(&parsed, status_code);
    let has_js_content = has_js_content_id(html);

    if !has_js_content {
        let wechat_markers = [
            "当前环境异常",
            "完成验证后即可继续访问",
            "访问过于频繁",
            "环境异常",
            "去验证",
        ];
        if let Some(marker) = wechat_markers.iter().find(|&&m| html.contains(m)) {
            let is_wechat_context = is_wechat_host_url(final_url)
                || final_url.trim().is_empty()
                || low_html.contains("weui-msg")
                || low_html.contains("mp.weixin.qq.com");
            if is_wechat_context || !substantive_body {
                return Some(CaptchaRequiredError {
                    wall_kind: "wechat_captcha".to_string(),
                    url: final_url.to_string(),
                    reason: format!(
                        "WeChat verification/risk wall detected ({}); aborting without bypass",
                        marker
                    ),
                });
            }
        }
    }

    // 1b. Douyin login / scan-login walls returned by extractors or upstream HTML.
    if low_html.contains("log in to douyin") || low_html.contains("scan to log in") {
        return Some(CaptchaRequiredError {
            wall_kind: "douyin_login_wall".to_string(),
            url: final_url.to_string(),
            reason: "Douyin login/scan wall detected; aborting without bypass".to_string(),
        });
    }

    // 2. Cloudflare JS challenge ("Just a moment..." + Cloudflare challenge token).
    if let Some(ref title) = parsed.html_title {
        if title.trim().eq_ignore_ascii_case("just a moment...") {
            const CF_TOKENS: &[&str] = &[
                "_cf_chl_opt",
                "challenge-platform",
                "cf-browser-verification",
                "cf-turnstile",
                "checking if the site connection is secure",
            ];
            if let Some(tok) = CF_TOKENS.iter().find(|&&t| low_html.contains(t)) {
                return Some(CaptchaRequiredError {
                    wall_kind: "cloudflare_challenge".to_string(),
                    url: final_url.to_string(),
                    reason: format!(
                        "Cloudflare verification wall detected (Just a moment... / {}); aborting without bypass",
                        tok
                    ),
                });
            }
        }
    }

    // 3. Cloudflare block page ("Attention Required! | Cloudflare" + "cf-error-details").
    if low_html.contains("attention required! | cloudflare")
        && low_html.contains("cf-error-details")
    {
        return Some(CaptchaRequiredError {
            wall_kind: "cloudflare_block".to_string(),
            url: final_url.to_string(),
            reason:
                "Cloudflare verification/block wall detected (Attention Required!); aborting without bypass"
                    .to_string(),
        });
    }

    // 4. Generic human-verification interstitial when lacking substantive article body.
    if !substantive_body {
        const INTERSTITIAL_ASCII: &[&str] = &[
            "verify you are human",
            "g-recaptcha",
            "h-captcha",
            "cf-turnstile",
        ];
        if let Some(marker) = INTERSTITIAL_ASCII.iter().find(|&&m| low_html.contains(m)) {
            return Some(CaptchaRequiredError {
                wall_kind: "captcha_interstitial".to_string(),
                url: final_url.to_string(),
                reason: format!(
                    "Human verification wall detected ({}); aborting without bypass",
                    marker
                ),
            });
        }
        const INTERSTITIAL_CJK: &[&str] = &["请完成安全验证", "人机验证"];
        if let Some(marker) = INTERSTITIAL_CJK.iter().find(|&&m| html.contains(m)) {
            return Some(CaptchaRequiredError {
                wall_kind: "captcha_interstitial".to_string(),
                url: final_url.to_string(),
                reason: format!(
                    "Human verification wall detected ({}); aborting without bypass",
                    marker
                ),
            });
        }
    }

    None
}

fn has_substantive_body(parsed: &ParsedHtmlInternal, status_code: u16) -> bool {
    const MIN_SUBSTANTIVE_CHARS: usize = 500;
    if parsed.saw_focus_tag {
        return parsed.focus_clean.chars().count() >= MIN_SUBSTANTIVE_CHARS;
    }
    if matches!(status_code, 403 | 429 | 503) {
        return false;
    }
    parsed.all_clean.chars().count() >= MIN_SUBSTANTIVE_CHARS
}

// ---------------------------------------------------------------------------
// Plain-text / Markdown pass-through helpers (v0.2.4 behavior preserved)
// ---------------------------------------------------------------------------

pub fn looks_like_html_document(raw: &str) -> bool {
    let trimmed = raw.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let prefix: String = trimmed
        .chars()
        .take(32)
        .collect::<String>()
        .to_ascii_lowercase();
    prefix.starts_with("<!doctype html") || prefix.starts_with("<html")
}

pub fn has_plain_text_url_extension(url: &str) -> bool {
    const PLAIN_EXTS: &[&str] = &[
        ".md",
        ".markdown",
        ".txt",
        ".rst",
        ".toml",
        ".yaml",
        ".yml",
        ".json",
        ".rs",
        ".py",
        ".sh",
        ".patch",
    ];
    let path = url::Url::parse(url)
        .map(|u| u.path().to_ascii_lowercase())
        .unwrap_or_else(|_| {
            url.split(['?', '#'])
                .next()
                .unwrap_or("")
                .to_ascii_lowercase()
        });
    PLAIN_EXTS.iter().any(|ext| path.ends_with(ext))
}

pub fn is_plain_text_or_markdown_response(
    mime: &str,
    requested_url: &str,
    final_url: &str,
    raw: &str,
) -> bool {
    if looks_like_html_document(raw) {
        return false;
    }
    let clean_mime = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let is_plain_mime = matches!(
        clean_mime.as_str(),
        "text/plain" | "text/markdown" | "text/x-markdown"
    );
    is_plain_mime
        || has_plain_text_url_extension(final_url)
        || has_plain_text_url_extension(requested_url)
}

pub fn extract_markdown_heading_title(text: &str) -> Option<String> {
    let mut in_fence = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            if let Some(rest) = trimmed.strip_prefix("# ") {
                let title = rest.trim();
                if !title.is_empty() {
                    return Some(title.to_string());
                }
            }
        }
    }
    None
}

pub fn extract_html_title(html: &str) -> Option<String> {
    static RE_TITLE: OnceLock<Regex> = OnceLock::new();
    let re = RE_TITLE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
    re.captures(html)
        .and_then(|c| c.get(1))
        .map(|m| collapse_ws(m.as_str()))
        .filter(|s| !s.is_empty())
}

pub fn html_to_clean_text(html: &str) -> String {
    static RE_SCRIPT: OnceLock<Regex> = OnceLock::new();
    static RE_STYLE: OnceLock<Regex> = OnceLock::new();
    static RE_BLOCK: OnceLock<Regex> = OnceLock::new();
    static RE_TAG: OnceLock<Regex> = OnceLock::new();

    let re_script =
        RE_SCRIPT.get_or_init(|| Regex::new(r"(?is)<script[^>]*>.*?</script>").unwrap());
    let re_style = RE_STYLE.get_or_init(|| Regex::new(r"(?is)<style[^>]*>.*?</style>").unwrap());
    let re_block = RE_BLOCK.get_or_init(|| {
        Regex::new(r"(?i)</?(p|div|br|li|h[1-6]|tr|section|article|pre|blockquote)[^>]*>").unwrap()
    });
    let re_tag = RE_TAG.get_or_init(|| Regex::new(r"(?s)<[^>]+>").unwrap());

    let no_script = re_script.replace_all(html, " ");
    let no_style = re_style.replace_all(&no_script, " ");
    let with_breaks = re_block.replace_all(&no_style, "\n");
    let stripped = re_tag.replace_all(&with_breaks, " ");
    let decoded = stripped
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ");

    decoded
        .lines()
        .map(collapse_ws)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

// ---------------------------------------------------------------------------
// Upgraded HTML extractor (focus blocks, chrome stripping, JSON-LD, Substack,
// WeChat metadata, strict published_at precedence)
// ---------------------------------------------------------------------------

struct OpenElement {
    tag: String,
    is_skip: bool,
    is_focus: bool,
    in_activity_name: bool,
    in_js_name: bool,
    in_svg: bool,
}

struct ParsedHtmlInternal {
    focus_clean: String,
    all_clean: String,
    saw_focus_tag: bool,
    og_title: Option<String>,
    twitter_title: Option<String>,
    html_title: Option<String>,
    activity_name: Option<String>,
    js_name: Option<String>,
    meta_authors: Vec<String>,
    primary_publish_meta: Vec<String>,
    fallback_publish_meta: Vec<String>,
    article_times: Vec<String>,
    doc_times: Vec<String>,
    jsonld_blocks: Vec<String>,
    script_blocks: Vec<String>,
}

const VOID_TAGS: &[&str] = &[
    "area", "base", "br", "col", "command", "embed", "hr", "img", "input", "keygen", "link",
    "menuitem", "meta", "param", "source", "track", "wbr",
];

const SKIP_TAGS: &[&str] = &[
    "script", "style", "nav", "footer", "header", "aside", "noscript", "form",
];

const BLOCK_BREAK_TAGS: &[&str] = &[
    "p",
    "br",
    "div",
    "section",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "li",
    "tr",
    "blockquote",
    "pre",
    "article",
    "main",
    "hr",
];

const PRIMARY_PUBLISH_META: &[&str] = &["article:published_time", "og:article:published_time"];

const FALLBACK_PUBLISH_META: &[&str] = &[
    "date",
    "pubdate",
    "publish_date",
    "publish-date",
    "datepublished",
    "publishdate",
    "dc.date.issued",
    "dcterms.created",
    "og:published_time",
];

const AUTHOR_META_KEYS: &[&str] = &[
    "author",
    "parsely-author",
    "article:author",
    "og:article:author",
];

fn is_url_like(s: &str) -> bool {
    let low = s.trim().to_ascii_lowercase();
    low.starts_with("http://") || low.starts_with("https://")
}

fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let search_end = (i + 16).min(bytes.len());
            let mut semi = None;
            let mut j = i + 1;
            while j < search_end {
                let b = bytes[j];
                if b == b';' {
                    semi = Some(j);
                    break;
                }
                if b == b'&' || b == b'<' || b.is_ascii_whitespace() {
                    break;
                }
                j += 1;
            }
            if let Some(end) = semi {
                let entity = &input[i + 1..end];
                if let Some(decoded) = resolve_entity(entity) {
                    out.push_str(&decoded);
                    i = end + 1;
                    continue;
                }
            }
            out.push('&');
            i += 1;
        } else {
            let rest = &input[i..];
            let next_amp = rest.find('&').unwrap_or(rest.len());
            out.push_str(&rest[..next_amp]);
            i += next_amp;
        }
    }
    out
}

fn resolve_entity(entity: &str) -> Option<String> {
    if let Some(hex) = entity
        .strip_prefix("#x")
        .or_else(|| entity.strip_prefix("#X"))
    {
        if !hex.is_empty() {
            if let Ok(code) = u32::from_str_radix(hex, 16) {
                if code != 0 {
                    if let Some(ch) = char::from_u32(code) {
                        return Some(ch.to_string());
                    }
                }
            }
        }
        return None;
    }
    if let Some(dec) = entity.strip_prefix('#') {
        if !dec.is_empty() {
            if let Ok(code) = dec.parse::<u32>() {
                if code != 0 {
                    if let Some(ch) = char::from_u32(code) {
                        return Some(ch.to_string());
                    }
                }
            }
        }
        return None;
    }
    let ch = match entity {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        "nbsp" | "ensp" | "emsp" | "thinsp" => " ",
        "mdash" => "—",
        "ndash" => "–",
        "hellip" => "…",
        "lsquo" => "‘",
        "rsquo" => "’",
        "ldquo" => "“",
        "rdquo" => "”",
        "laquo" => "«",
        "raquo" => "»",
        "middot" => "·",
        "bull" => "•",
        "copy" => "©",
        "reg" => "®",
        "trade" => "™",
        "times" => "×",
        "divide" => "÷",
        "plusmn" => "±",
        _ => return None,
    };
    Some(ch.to_string())
}

fn find_tag_close(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut quote: Option<u8> = None;
    let mut after_eq = false;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => {
                if after_eq && (b == b'"' || b == b'\'') {
                    quote = Some(b);
                    after_eq = false;
                } else if b == b'=' {
                    after_eq = true;
                } else if b == b'>' {
                    return Some(i);
                } else if !b.is_ascii_whitespace() {
                    after_eq = false;
                }
            }
        }
        i += 1;
    }
    None
}

fn find_raw_end_tag(html: &str, from: usize, tag_name: &str) -> Option<(usize, usize)> {
    let bytes = html.as_bytes();
    let needle_len = tag_name.len();
    let mut i = from;
    while i + 2 + needle_len < bytes.len() {
        if bytes[i] == b'<'
            && bytes[i + 1] == b'/'
            && bytes[i + 2..i + 2 + needle_len].eq_ignore_ascii_case(tag_name.as_bytes())
        {
            let mut j = i + 2 + needle_len;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'>' {
                return Some((i, j + 1));
            }
        }
        i += 1;
    }
    None
}

fn parse_tag_attrs(raw_attrs: &str) -> (Vec<(String, String)>, bool) {
    let bytes = raw_attrs.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut attrs = Vec::new();
    let mut self_closing = false;

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        if bytes[i] == b'/' {
            let mut k = i + 1;
            while k < len && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if k == len {
                self_closing = true;
                break;
            }
            i += 1;
            continue;
        }

        let name_start = i;
        while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' && bytes[i] != b'/' {
            i += 1;
        }
        if i == name_start {
            i += 1;
            continue;
        }
        let name = raw_attrs[name_start..i].to_ascii_lowercase();

        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }

        let val = if i < len && bytes[i] == b'=' {
            i += 1;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let v_start = i;
                while i < len && bytes[i] != q {
                    i += 1;
                }
                let raw_val = &raw_attrs[v_start..i];
                if i < len && bytes[i] == q {
                    i += 1;
                }
                decode_html_entities(raw_val)
            } else {
                let v_start = i;
                while i < len && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                decode_html_entities(&raw_attrs[v_start..i])
            }
        } else {
            String::new()
        };

        attrs.push((name, val));
    }

    (attrs, self_closing)
}

fn attr_val<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn normalize_extracted_text(raw: &str) -> String {
    static RE_MULTI_NL: OnceLock<Regex> = OnceLock::new();
    let re_nl = RE_MULTI_NL.get_or_init(|| Regex::new(r"\n{3,}").unwrap());
    let per_line = raw
        .lines()
        .map(collapse_ws)
        .collect::<Vec<_>>()
        .join("\n");
    re_nl.replace_all(&per_line, "\n\n").trim().to_string()
}

fn parse_html_internal(html: &str, _url: &str) -> ParsedHtmlInternal {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut pos = 0;

    let mut stack: Vec<OpenElement> = Vec::new();
    let mut focus_buf = String::new();
    let mut all_buf = String::new();
    let mut saw_focus_tag = false;

    let mut og_title: Option<String> = None;
    let mut twitter_title: Option<String> = None;
    let mut html_title: Option<String> = None;
    let mut activity_name_buf = String::new();
    let mut activity_name_done = false;
    let mut js_name_buf = String::new();
    let mut js_name_done = false;

    let mut meta_authors = Vec::new();
    let mut primary_publish_meta = Vec::new();
    let mut fallback_publish_meta = Vec::new();
    let mut article_times = Vec::new();
    let mut doc_times = Vec::new();
    let mut jsonld_blocks = Vec::new();
    let mut script_blocks = Vec::new();

    let emit_text = |text: &str,
                     stack: &[OpenElement],
                     all_buf: &mut String,
                     focus_buf: &mut String,
                     activity_name_buf: &mut String,
                     activity_name_done: bool,
                     js_name_buf: &mut String,
                     js_name_done: bool| {
        if !activity_name_done && stack.iter().any(|e| e.in_activity_name) {
            activity_name_buf.push_str(text);
        }
        if !js_name_done && stack.iter().any(|e| e.in_js_name) {
            js_name_buf.push_str(text);
        }
        if !stack.iter().any(|e| e.is_skip) {
            all_buf.push_str(text);
            if stack.iter().any(|e| e.is_focus) {
                focus_buf.push_str(text);
            }
        }
    };

    while pos < len {
        let Some(rel_lt) = html[pos..].find('<') else {
            let chunk = decode_html_entities(&html[pos..]);
            emit_text(
                &chunk,
                &stack,
                &mut all_buf,
                &mut focus_buf,
                &mut activity_name_buf,
                activity_name_done,
                &mut js_name_buf,
                js_name_done,
            );
            break;
        };

        if rel_lt > 0 {
            let chunk = decode_html_entities(&html[pos..pos + rel_lt]);
            emit_text(
                &chunk,
                &stack,
                &mut all_buf,
                &mut focus_buf,
                &mut activity_name_buf,
                activity_name_done,
                &mut js_name_buf,
                js_name_done,
            );
            pos += rel_lt;
        }

        // Now bytes[pos] == b'<'
        if pos + 1 >= len {
            emit_text(
                "<",
                &stack,
                &mut all_buf,
                &mut focus_buf,
                &mut activity_name_buf,
                activity_name_done,
                &mut js_name_buf,
                js_name_done,
            );
            break;
        }

        // Comment <!-- ... -->
        if html[pos..].starts_with("<!--") {
            if let Some(end_rel) = html[pos + 4..].find("-->") {
                pos = pos + 4 + end_rel + 3;
            } else {
                break;
            }
            continue;
        }

        // Declaration <!...> or Processing instruction <?...>
        if bytes[pos + 1] == b'!' || bytes[pos + 1] == b'?' {
            if let Some(gt) = find_tag_close(bytes, pos + 2) {
                pos = gt + 1;
            } else {
                break;
            }
            continue;
        }

        // Closing tag </name>
        if bytes[pos + 1] == b'/' {
            let name_start = pos + 2;
            let mut name_end = name_start;
            while name_end < len
                && (bytes[name_end].is_ascii_alphanumeric()
                    || bytes[name_end] == b'-'
                    || bytes[name_end] == b':'
                    || bytes[name_end] == b'_')
            {
                name_end += 1;
            }
            if name_end == name_start {
                // Stray "</"
                emit_text(
                    "</",
                    &stack,
                    &mut all_buf,
                    &mut focus_buf,
                    &mut activity_name_buf,
                    activity_name_done,
                    &mut js_name_buf,
                    js_name_done,
                );
                pos += 2;
                continue;
            }
            let close_tag = html[name_start..name_end].to_ascii_lowercase();
            let gt = find_tag_close(bytes, name_end).unwrap_or(len - 1);
            pos = gt + 1;

            if BLOCK_BREAK_TAGS.contains(&close_tag.as_str()) {
                emit_text(
                    "\n",
                    &stack,
                    &mut all_buf,
                    &mut focus_buf,
                    &mut activity_name_buf,
                    activity_name_done,
                    &mut js_name_buf,
                    js_name_done,
                );
            }

            if let Some(idx) = stack.iter().rposition(|e| e.tag == close_tag) {
                let popped = stack.drain(idx..).collect::<Vec<_>>();
                for el in popped {
                    if el.in_activity_name && !activity_name_buf.trim().is_empty() {
                        activity_name_done = true;
                    }
                    if el.in_js_name && !js_name_buf.trim().is_empty() {
                        js_name_done = true;
                    }
                }
            }
            continue;
        }

        // Must start with ASCII tag name; otherwise treat '<' as literal text
        if !bytes[pos + 1].is_ascii_alphabetic() {
            emit_text(
                "<",
                &stack,
                &mut all_buf,
                &mut focus_buf,
                &mut activity_name_buf,
                activity_name_done,
                &mut js_name_buf,
                js_name_done,
            );
            pos += 1;
            continue;
        }

        let tag_start = pos + 1;
        let mut tag_end = tag_start;
        while tag_end < len
            && (bytes[tag_end].is_ascii_alphanumeric()
                || bytes[tag_end] == b'-'
                || bytes[tag_end] == b':'
                || bytes[tag_end] == b'_')
        {
            tag_end += 1;
        }
        let tag_name = html[tag_start..tag_end].to_ascii_lowercase();

        let Some(gt) = find_tag_close(bytes, tag_end) else {
            // Unclosed '<tag...' at EOF
            break;
        };

        let raw_attrs = &html[tag_end..gt];
        let (attrs, self_closing) = parse_tag_attrs(raw_attrs);
        pos = gt + 1;

        // Raw-text elements: <script>, <style>, <title>
        if tag_name == "script" {
            let script_body = if self_closing {
                String::new()
            } else if let Some((end_start, after_close)) = find_raw_end_tag(html, pos, "script") {
                let body = &html[pos..end_start];
                pos = after_close;
                body.to_string()
            } else {
                let body = &html[pos..];
                pos = len;
                body.to_string()
            };

            let script_type = attr_val(&attrs, "type")
                .unwrap_or("")
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if script_type == "application/ld+json" || script_type == "application/json" {
                if !script_body.trim().is_empty() {
                    jsonld_blocks.push(script_body);
                }
            } else if script_body.contains("_preloads")
                || script_body.contains("publishedBylines")
                || script_body.contains("msg_title")
                || script_body.contains("nickname")
                || script_body.contains("create_time")
                || script_body.contains("var ct")
                || script_body.contains("ct=")
                || script_body.contains("ct =")
            {
                script_blocks.push(script_body);
            }
            continue;
        }

        if tag_name == "style" {
            if !self_closing {
                if let Some((_, after_close)) = find_raw_end_tag(html, pos, "style") {
                    pos = after_close;
                } else {
                    pos = len;
                }
            }
            continue;
        }

        if tag_name == "title" {
            let title_body = if self_closing {
                String::new()
            } else if let Some((end_start, after_close)) = find_raw_end_tag(html, pos, "title") {
                let body = &html[pos..end_start];
                pos = after_close;
                body.to_string()
            } else {
                let body = &html[pos..];
                pos = len;
                body.to_string()
            };
            let in_svg = stack.iter().any(|e| e.in_svg);
            if !in_svg && html_title.is_none() {
                let cleaned = collapse_ws(&decode_html_entities(&title_body));
                if !cleaned.is_empty() {
                    html_title = Some(cleaned);
                }
            }
            continue;
        }

        // Metadata extraction on <meta> and <time> regardless of skip tags
        if tag_name == "meta" {
            let key = attr_val(&attrs, "name")
                .or_else(|| attr_val(&attrs, "property"))
                .or_else(|| attr_val(&attrs, "itemprop"))
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let content = attr_val(&attrs, "content").unwrap_or("").trim();
            if !key.is_empty() && !content.is_empty() {
                if key == "og:title" && og_title.is_none() {
                    let c = collapse_ws(content);
                    if !c.is_empty() {
                        og_title = Some(c);
                    }
                } else if key == "twitter:title" && twitter_title.is_none() {
                    let c = collapse_ws(content);
                    if !c.is_empty() {
                        twitter_title = Some(c);
                    }
                } else if AUTHOR_META_KEYS.contains(&key.as_str()) {
                    if !is_url_like(content) {
                        meta_authors.push(content.to_string());
                    }
                } else if PRIMARY_PUBLISH_META.contains(&key.as_str()) {
                    primary_publish_meta.push(content.to_string());
                } else if FALLBACK_PUBLISH_META.contains(&key.as_str()) {
                    fallback_publish_meta.push(content.to_string());
                }
                // STRICTLY FORBIDDEN: og:updated_time, article:modified_time, etc. are never collected.
            }
        } else if tag_name == "time" {
            if let Some(dt_raw) = attr_val(&attrs, "datetime") {
                let dt_trimmed = dt_raw.trim();
                if !dt_trimmed.is_empty() {
                    if stack.iter().any(|e| e.is_focus) {
                        article_times.push(dt_trimmed.to_string());
                    } else {
                        doc_times.push(dt_trimmed.to_string());
                    }
                }
            }
        }

        // Auto-close adjacent unclosed <p>
        if tag_name == "p" && stack.last().map(|e| e.tag.as_str()) == Some("p") {
            stack.pop();
        }

        let elem_id = attr_val(&attrs, "id").map(|s| s.trim()).unwrap_or("");
        let is_skip = SKIP_TAGS.contains(&tag_name.as_str());
        let is_focus = tag_name == "article"
            || tag_name == "main"
            || elem_id.eq_ignore_ascii_case("js_content");
        if is_focus {
            saw_focus_tag = true;
        }
        let in_activity_name = tag_name == "h1" && elem_id.eq_ignore_ascii_case("activity-name");
        let in_js_name = tag_name == "a" && elem_id.eq_ignore_ascii_case("js_name");
        let in_svg = tag_name == "svg";

        let is_void = VOID_TAGS.contains(&tag_name.as_str());
        if !is_void && !self_closing {
            stack.push(OpenElement {
                tag: tag_name.clone(),
                is_skip,
                is_focus,
                in_activity_name,
                in_js_name,
                in_svg,
            });
        }

        if BLOCK_BREAK_TAGS.contains(&tag_name.as_str()) {
            emit_text(
                "\n",
                &stack,
                &mut all_buf,
                &mut focus_buf,
                &mut activity_name_buf,
                activity_name_done,
                &mut js_name_buf,
                js_name_done,
            );
        }
    }

    let activity_name = {
        let cleaned = collapse_ws(&activity_name_buf);
        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        }
    };
    let js_name = {
        let cleaned = collapse_ws(&js_name_buf);
        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        }
    };

    ParsedHtmlInternal {
        focus_clean: normalize_extracted_text(&focus_buf),
        all_clean: normalize_extracted_text(&all_buf),
        saw_focus_tag,
        og_title,
        twitter_title,
        html_title,
        activity_name,
        js_name,
        meta_authors,
        primary_publish_meta,
        fallback_publish_meta,
        article_times,
        doc_times,
        jsonld_blocks,
        script_blocks,
    }
}

fn extract_structured_json(
    value: &serde_json::Value,
    depth: usize,
    authors: &mut Vec<String>,
    dates: &mut Vec<String>,
) {
    if depth > 32 {
        return;
    }
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                extract_structured_json(item, depth + 1, authors, dates);
            }
        }
        serde_json::Value::Object(map) => {
            for author_key in ["author", "publishedBylines"] {
                if let Some(author_val) = map.get(author_key) {
                    let entries: Vec<&serde_json::Value> = match author_val {
                        serde_json::Value::Array(arr) => arr.iter().collect(),
                        other => vec![other],
                    };
                    for entry in entries {
                        let name = match entry {
                            serde_json::Value::Object(obj) => {
                                obj.get("name").and_then(|v| v.as_str())
                            }
                            serde_json::Value::String(s) => Some(s.as_str()),
                            _ => None,
                        };
                        if let Some(raw_name) = name {
                            let trimmed = raw_name.trim();
                            if !trimmed.is_empty() && !is_url_like(trimmed) {
                                authors.push(trimmed.to_string());
                            }
                        }
                    }
                }
            }
            for date_key in ["datePublished", "post_date"] {
                if let Some(date_str) = map.get(date_key).and_then(|v| v.as_str()) {
                    let trimmed = date_str.trim();
                    if !trimmed.is_empty() {
                        dates.push(trimmed.to_string());
                    }
                }
            }
            for nested_key in ["@graph", "post", "props", "pageProps"] {
                if let Some(nested) = map.get(nested_key) {
                    extract_structured_json(nested, depth + 1, authors, dates);
                }
            }
        }
        _ => {}
    }
}

fn extract_substack_preloads(
    script: &str,
    authors: &mut Vec<String>,
    dates: &mut Vec<String>,
) {
    static RE_PRELOADS: OnceLock<Regex> = OnceLock::new();
    let re = RE_PRELOADS.get_or_init(|| {
        Regex::new(r#"window\._preloads\s*=\s*JSON\.parse\(\s*("(?:[^"\\]|\\.)*")\s*\)"#).unwrap()
    });
    for cap in re.captures_iter(script) {
        let Some(quoted) = cap.get(1).map(|m| m.as_str()) else {
            continue;
        };
        let Ok(inner_json) = serde_json::from_str::<String>(quoted) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&inner_json) else {
            continue;
        };
        extract_structured_json(&val, 0, authors, dates);
    }
}

fn extract_wechat_script_metadata(
    scripts: &[String],
) -> (Option<String>, Option<String>, Option<String>) {
    static RE_MSG_TITLE_DQ_HTML: OnceLock<Regex> = OnceLock::new();
    static RE_MSG_TITLE_SQ_HTML: OnceLock<Regex> = OnceLock::new();
    static RE_MSG_TITLE_DQ_DECODE: OnceLock<Regex> = OnceLock::new();
    static RE_MSG_TITLE_SQ_DECODE: OnceLock<Regex> = OnceLock::new();
    static RE_MSG_TITLE_DQ: OnceLock<Regex> = OnceLock::new();
    static RE_MSG_TITLE_SQ: OnceLock<Regex> = OnceLock::new();
    static RE_NICK_DQ_DECODE: OnceLock<Regex> = OnceLock::new();
    static RE_NICK_SQ_DECODE: OnceLock<Regex> = OnceLock::new();
    static RE_NICK_DQ: OnceLock<Regex> = OnceLock::new();
    static RE_NICK_SQ: OnceLock<Regex> = OnceLock::new();
    static RE_CT: OnceLock<Regex> = OnceLock::new();
    static RE_CREATE_TIME: OnceLock<Regex> = OnceLock::new();

    let msg_title_res = [
        RE_MSG_TITLE_DQ_HTML.get_or_init(|| {
            Regex::new(r#"(?i)var\s+msg_title\s*=\s*"([^"]+)"\.html\(false\)"#).unwrap()
        }),
        RE_MSG_TITLE_SQ_HTML.get_or_init(|| {
            Regex::new(r"(?i)var\s+msg_title\s*=\s*'([^']+)'\.html\(false\)").unwrap()
        }),
        RE_MSG_TITLE_DQ_DECODE.get_or_init(|| {
            Regex::new(r#"(?i)var\s+msg_title\s*=\s*htmlDecode\(\s*"([^"]+)"\s*\)"#).unwrap()
        }),
        RE_MSG_TITLE_SQ_DECODE.get_or_init(|| {
            Regex::new(r"(?i)var\s+msg_title\s*=\s*htmlDecode\(\s*'([^']+)'\s*\)").unwrap()
        }),
        RE_MSG_TITLE_DQ
            .get_or_init(|| Regex::new(r#"(?i)var\s+msg_title\s*=\s*"([^"]+)""#).unwrap()),
        RE_MSG_TITLE_SQ
            .get_or_init(|| Regex::new(r"(?i)var\s+msg_title\s*=\s*'([^']+)'").unwrap()),
    ];

    let nickname_res = [
        RE_NICK_DQ_DECODE.get_or_init(|| {
            Regex::new(r#"(?i)var\s+nickname\s*=\s*htmlDecode\(\s*"([^"]+)"\s*\)"#).unwrap()
        }),
        RE_NICK_SQ_DECODE.get_or_init(|| {
            Regex::new(r"(?i)var\s+nickname\s*=\s*htmlDecode\(\s*'([^']+)'\s*\)").unwrap()
        }),
        RE_NICK_DQ.get_or_init(|| Regex::new(r#"(?i)var\s+nickname\s*=\s*"([^"]+)""#).unwrap()),
        RE_NICK_SQ.get_or_init(|| Regex::new(r"(?i)var\s+nickname\s*=\s*'([^']+)'").unwrap()),
    ];

    let re_ct = RE_CT.get_or_init(|| Regex::new(r#"(?i)\bvar\s+ct\s*=\s*["']?(\d{10})["']?"#).unwrap());
    let re_create_time = RE_CREATE_TIME.get_or_init(|| {
        Regex::new(r#"(?i)\bcreate_time\s*[:=]\s*(?:JsDecode\(\s*)?["']?(\d{10})["']?"#).unwrap()
    });

    let mut msg_title: Option<String> = None;
    let mut nickname: Option<String> = None;
    let mut wechat_ct: Option<String> = None;

    for script in scripts {
        if msg_title.is_none() {
            for re in &msg_title_res {
                if let Some(m) = re.captures(script).and_then(|c| c.get(1)) {
                    let clean = collapse_ws(&decode_html_entities(m.as_str()));
                    if !clean.is_empty() {
                        msg_title = Some(clean);
                        break;
                    }
                }
            }
        }
        if nickname.is_none() {
            for re in &nickname_res {
                if let Some(m) = re.captures(script).and_then(|c| c.get(1)) {
                    let clean = collapse_ws(&decode_html_entities(m.as_str()));
                    if !clean.is_empty() {
                        nickname = Some(clean);
                        break;
                    }
                }
            }
        }
        if wechat_ct.is_none() {
            for re in [re_ct, re_create_time] {
                if let Some(m) = re.captures(script).and_then(|c| c.get(1)) {
                    if let Ok(secs) = m.as_str().parse::<i64>() {
                        if secs > 0 {
                            if let Some(dt) = DateTime::<Utc>::from_timestamp(secs, 0) {
                                wechat_ct = Some(dt.to_rfc3339());
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    (msg_title, nickname, wechat_ct)
}

fn parse_month_token(token: &str) -> Option<u32> {
    if let Ok(num) = token.parse::<u32>() {
        return (1..=12).contains(&num).then_some(num);
    }
    let prefix: String = token.chars().take(3).collect::<String>().to_ascii_lowercase();
    match prefix.as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn extract_date_from_url(url: &str) -> Option<String> {
    static RE_URL_DATE: OnceLock<Regex> = OnceLock::new();
    let re = RE_URL_DATE.get_or_init(|| {
        Regex::new(
            r"(?i)/((?:19|20)\d{2})/(0?[1-9]|1[0-2]|jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)/(0?[1-9]|[12]\d|3[01])(?:/|$)",
        )
        .unwrap()
    });
    let path = url::Url::parse(url)
        .map(|u| u.path().to_string())
        .unwrap_or_else(|_| url.split(['?', '#']).next().unwrap_or("").to_string());
    let caps = re.captures(&path)?;
    let year: i32 = caps.get(1)?.as_str().parse().ok()?;
    let month: u32 = parse_month_token(caps.get(2)?.as_str())?;
    let day: u32 = caps.get(3)?.as_str().parse().ok()?;
    let date = NaiveDate::from_ymd_opt(year, month, day)?;
    Some(date.format("%Y-%m-%d").to_string())
}

fn first_normalized_timestamp<'a, I>(candidates: I) -> Option<String>
where
    I: IntoIterator<Item = &'a str>,
{
    for raw in candidates {
        if let Some(norm) = crate::types::normalize_partial_timestamp(Some(raw)) {
            return Some(norm);
        }
    }
    None
}

/// Parses an HTML document into structured title, content, author, and published_at.
///
/// Enforces `<article>` / `<main>` / `#js_content` focus extraction, navigational chrome
/// stripping, JSON-LD & Substack `_preloads` & WeChat metadata support, and strict
/// `published_at` precedence (never emitting `og:updated_time` or `article:modified_time`).
pub fn parse_html_document(html: &str, url: &str) -> ExtractedWebDoc {
    let parsed = parse_html_internal(html, url);
    let content = if !parsed.focus_clean.is_empty() {
        parsed.focus_clean
    } else {
        parsed.all_clean
    };

    let mut structured_authors = Vec::new();
    let mut structured_dates = Vec::new();
    for raw_json in &parsed.jsonld_blocks {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_json) {
            extract_structured_json(&val, 0, &mut structured_authors, &mut structured_dates);
        }
    }
    for script in &parsed.script_blocks {
        if script.contains("_preloads") {
            extract_substack_preloads(script, &mut structured_authors, &mut structured_dates);
        }
    }

    let (wechat_msg_title, wechat_nickname, wechat_ct) =
        extract_wechat_script_metadata(&parsed.script_blocks);

    let title = parsed
        .og_title
        .or(parsed.twitter_title)
        .or(wechat_msg_title)
        .or(parsed.activity_name)
        .or(parsed.html_title)
        .unwrap_or_default();

    let author = if let Some(js_name) = parsed.js_name {
        Some(js_name)
    } else if let Some(nick) = wechat_nickname {
        Some(nick)
    } else {
        let mut seen = HashSet::new();
        let mut deduped = Vec::new();
        for cand in parsed
            .meta_authors
            .into_iter()
            .chain(structured_authors.into_iter())
        {
            let clean = collapse_ws(&cand);
            if !clean.is_empty() && !is_url_like(&clean) && seen.insert(clean.clone()) {
                deduped.push(clean);
            }
        }
        if deduped.is_empty() {
            None
        } else {
            Some(deduped.join("; "))
        }
    };

    // Strict published_at precedence:
    // 1. article:published_time / og:article:published_time (+ JSON-LD datePublished / _preloads post_date / WeChat var ct)
    // 2. Regular publish meta (date, pubdate, publish_date, publish-date, datepublished, publishdate, dc.date.issued, dcterms.created, og:published_time)
    // 3. <time datetime> (article focus first, then document)
    // 4. Validated URL path date (/YYYY/(MM|Mon)/DD)
    let tier1 = parsed
        .primary_publish_meta
        .iter()
        .map(String::as_str)
        .chain(structured_dates.iter().map(String::as_str))
        .chain(wechat_ct.as_deref());
    let tier2 = parsed.fallback_publish_meta.iter().map(String::as_str);
    let tier3 = parsed
        .article_times
        .iter()
        .map(String::as_str)
        .chain(parsed.doc_times.iter().map(String::as_str));
    let url_date = extract_date_from_url(url);
    let tier4 = url_date.as_deref().into_iter();

    let published_at = first_normalized_timestamp(tier1.chain(tier2).chain(tier3).chain(tier4));

    ExtractedWebDoc {
        title,
        content,
        author,
        published_at,
        extractor: "html_parser".to_string(),
        model_version: None,
        is_article: None,
        is_article_confidence: None,
        extractor_type: None,
        webxtract_published_at_raw: None,
    }
}

// ---------------------------------------------------------------------------
// Optional vendored webxtract@0.0.7 integration (Node >= 20, zero network)
// ---------------------------------------------------------------------------

pub const MAX_WEBXTRACT_STDIN_BYTES: usize = 10 * 1024 * 1024;
const WEBXTRACT_TIMEOUT: Duration = Duration::from_secs(8);

static WEBXTRACT_CALL_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn webxtract_call_count() -> u64 {
    WEBXTRACT_CALL_COUNT.load(std::sync::atomic::Ordering::SeqCst)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebxtractPayload {
    ok: bool,
    #[serde(default)]
    model_version: Option<String>,
    #[serde(default)]
    is_article: Option<bool>,
    #[serde(default)]
    is_article_confidence: Option<f64>,
    #[serde(default)]
    extractor_type: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    authors: Vec<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    published_at_raw: Option<String>,
    #[serde(default)]
    markdown: String,
    #[serde(default)]
    body_text: String,
}

/// Resolves `tools/webxtract_extract.mjs` (`WRR_WEBXTRACT_DIR` > exe-relative > manifest dir > cwd).
pub fn resolve_webxtract_script() -> Option<std::path::PathBuf> {
    if let Some(dir) = std::env::var_os("WRR_WEBXTRACT_DIR").filter(|v| !v.is_empty()) {
        let base = std::path::PathBuf::from(dir);
        for cand in [
            base.join("webxtract_extract.mjs"),
            base.parent()
                .map(|p| p.join("webxtract_extract.mjs"))
                .unwrap_or_default(),
        ] {
            if cand.is_file() {
                return Some(cand);
            }
        }
        return None;
    }
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("tools").join("webxtract_extract.mjs"));
            candidates.push(dir.join("webxtract_extract.mjs"));
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join("tools").join("webxtract_extract.mjs"));
                candidates.push(
                    parent
                        .join("share")
                        .join("wrr")
                        .join("tools")
                        .join("webxtract_extract.mjs"),
                );
            }
        }
    }
    // Cargo provides this at runtime for development. Never embed a builder's home directory.
    if let Some(root) = std::env::var_os("CARGO_MANIFEST_DIR") {
        candidates.push(Path::new(&root).join("tools").join("webxtract_extract.mjs"));
    }
    candidates.push(std::path::PathBuf::from("tools").join("webxtract_extract.mjs"));
    candidates.into_iter().find(|p| p.is_file())
}

pub fn read_webxtract_manifest_version(script_path: &Path) -> Option<String> {
    let manifest = script_path
        .parent()?
        .join("vendor")
        .join("webxtract")
        .join("UPSTREAM_MANIFEST.json");
    let raw = std::fs::read_to_string(manifest).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    val.get("version").and_then(|v| v.as_str()).map(String::from)
}

fn parse_node_major(version_stdout: &str) -> Option<u32> {
    let trimmed = version_stdout.trim().trim_start_matches('v');
    trimmed.split('.').next()?.parse::<u32>().ok()
}

pub fn check_node_version_ge_20(node_bin: &Path) -> Option<String> {
    static NODE_VERSION_CACHE: OnceLock<
        std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, Option<String>>>,
    > = OnceLock::new();
    let cache = NODE_VERSION_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    if let Ok(g) = cache.lock() {
        if let Some(cached) = g.get(node_bin) {
            return cached.clone();
        }
    }
    let mut cmd = std::process::Command::new(node_bin);
    cmd.arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    crate::secrets::sanitize_std_child_env(&mut cmd);
    let probed = cmd
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
            (parse_node_major(&ver)? >= 20).then_some(ver)
        });
    if let Ok(mut g) = cache.lock() {
        g.insert(node_bin.to_path_buf(), probed.clone());
    }
    probed
}

/// Returns `(ready, version, detail)` for `doctor` and `status` (`open_extractor`).
pub fn webxtract_readiness() -> (bool, Option<String>, String) {
    if std::env::var("WRR_DISABLE_WEBXTRACT")
        .ok()
        .as_deref()
        .map(str::trim)
        == Some("1")
    {
        return (
            false,
            None,
            "disabled via WRR_DISABLE_WEBXTRACT=1 (fallback: defuddle/html_parser)".to_string(),
        );
    }
    let Some(script) = resolve_webxtract_script() else {
        return (
            false,
            None,
            "webxtract_extract.mjs not found (fallback: defuddle/html_parser)".to_string(),
        );
    };
    let pkg_ver = read_webxtract_manifest_version(&script);
    let Some(node_bin) = crate::profile::resolve_binary("node") else {
        return (
            false,
            pkg_ver,
            "node >= 20 missing on PATH (fallback: defuddle/html_parser)".to_string(),
        );
    };
    let Some(node_ver) = check_node_version_ge_20(&node_bin) else {
        return (
            false,
            pkg_ver,
            "node version < 20 or unreadable (fallback: defuddle/html_parser)".to_string(),
        );
    };
    (
        true,
        pkg_ver.clone(),
        format!(
            "$0 vendored offline HTML extractor webxtract@{} ready (node {})",
            pkg_ver.as_deref().unwrap_or("0.0.7"),
            node_ver
        ),
    )
}

/// Detects month-only / partial date text such as `"January 2012"`, `"January, 2012"`, or `"Jan 2012"` so
/// `webxtract`'s synthetic `2012-01-01` completion never pollutes WRR `published_at`.
fn is_month_only_raw_date(raw: &str) -> bool {
    static RE_MONTH_ONLY: OnceLock<Regex> = OnceLock::new();
    let re = RE_MONTH_ONLY.get_or_init(|| {
        Regex::new(
            r"(?i)^(?:(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?,?\s+(?:19|20)\d{2}|(?:19|20)\d{2},?\s+(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?|(?:19|20)\d{2}[-/](?:0?[1-9]|1[0-2])|(?:19|20)\d{2}年(?:0?[1-9]|1[0-2])月?|(?:19|20)\d{2})$",
        )
        .unwrap()
    });
    re.is_match(raw.trim())
}

fn insert_modified_ts(set: &mut HashSet<String>, raw: &str) {
    let v = raw.trim();
    if v.is_empty() {
        return;
    }
    set.insert(v.to_string());
    if let Some(day) = v.get(..10) {
        set.insert(day.to_string());
    }
    if let Some(norm) = crate::types::normalize_partial_timestamp(Some(v)) {
        set.insert(norm);
    }
}

fn html_modified_timestamps(html: &str) -> HashSet<String> {
    static RE_MOD_META_FWD: OnceLock<Regex> = OnceLock::new();
    static RE_MOD_META_REV: OnceLock<Regex> = OnceLock::new();
    static RE_ITEMPROP_FWD: OnceLock<Regex> = OnceLock::new();
    static RE_ITEMPROP_REV: OnceLock<Regex> = OnceLock::new();
    static RE_JSON_MOD: OnceLock<Regex> = OnceLock::new();
    let re_meta_fwd = RE_MOD_META_FWD.get_or_init(|| {
        Regex::new(
            r#"(?is)<meta[^>]+(?:property|name|itemprop)\s*=\s*["'](?:og:updated_time|og:modified_time|article:modified_time|dateModified)["'][^>]+content\s*=\s*["']([^"']+)["']"#,
        )
        .unwrap()
    });
    let re_meta_rev = RE_MOD_META_REV.get_or_init(|| {
        Regex::new(
            r#"(?is)<meta[^>]+content\s*=\s*["']([^"']+)["'][^>]+(?:property|name|itemprop)\s*=\s*["'](?:og:updated_time|og:modified_time|article:modified_time|dateModified)["']"#,
        )
        .unwrap()
    });
    let re_ip_fwd = RE_ITEMPROP_FWD.get_or_init(|| {
        Regex::new(
            r#"(?is)<[a-z0-9]+[^>]+itemprop\s*=\s*["']dateModified["'][^>]+(?:datetime|content)\s*=\s*["']([^"']+)["']"#,
        )
        .unwrap()
    });
    let re_ip_rev = RE_ITEMPROP_REV.get_or_init(|| {
        Regex::new(
            r#"(?is)<[a-z0-9]+[^>]+(?:datetime|content)\s*=\s*["']([^"']+)["'][^>]+itemprop\s*=\s*["']dateModified["']"#,
        )
        .unwrap()
    });
    let re_json = RE_JSON_MOD.get_or_init(|| {
        Regex::new(r#"(?i)"dateModified"\s*:\s*"([^"]+)""#).unwrap()
    });
    let mut set = HashSet::new();
    for re in [re_meta_fwd, re_meta_rev, re_ip_fwd, re_ip_rev, re_json] {
        for cap in re.captures_iter(html) {
            if let Some(m) = cap.get(1) {
                insert_modified_ts(&mut set, m.as_str());
            }
        }
    }
    set
}

fn guarded_webxtract_published_at(
    html: &str,
    existing: &Option<String>,
    wx_published_at: Option<&str>,
    wx_published_at_raw: Option<&str>,
) -> Option<String> {
    if existing.is_some() {
        return existing.clone();
    }
    let raw = wx_published_at_raw.map(str::trim).filter(|s| !s.is_empty())?;
    // Block month-only/year-only strings that webxtract turns into synthetic YYYY-MM-01.
    if is_month_only_raw_date(raw) {
        return None;
    }
    let modified = html_modified_timestamps(html);
    if modified.contains(raw) {
        return None;
    }
    if let Some(day) = raw.get(..10) {
        if modified.contains(day) {
            return None;
        }
    }
    if let Some(p) = wx_published_at.map(str::trim).filter(|s| !s.is_empty()) {
        if modified.contains(p) {
            return None;
        }
        if let Some(day) = p.get(..10) {
            if modified.contains(day) {
                return None;
            }
        }
    }
    crate::types::normalize_partial_timestamp(Some(raw))
}

async fn try_webxtract_with_binary_and_timeout(
    html: &str,
    url: &str,
    node_bin: &Path,
    script_path: &Path,
    timeout: Duration,
) -> Option<WebxtractPayload> {
    let normalized = html.replace("\r\n", "\n");
    if normalized.trim().is_empty() || normalized.len() > MAX_WEBXTRACT_STDIN_BYTES {
        return None;
    }
    WEBXTRACT_CALL_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let mut cmd = Command::new(node_bin);
    cmd.arg(script_path);
    if !url.trim().is_empty() {
        cmd.args(["--url", url.trim()]);
    }
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    crate::secrets::sanitize_child_env(&mut cmd);

    let mut child = cmd.spawn().ok()?;
    let maybe_stdin = child.stdin.take();
    let input_bytes = normalized.into_bytes();

    let run_fut = async move {
        let write_fut = async move {
            if let Some(mut sin) = maybe_stdin {
                let _ = sin.write_all(&input_bytes).await;
                let _ = sin.shutdown().await;
            }
        };
        let wait_fut = child.wait_with_output();
        let ((), output_res) = tokio::join!(write_fut, wait_fut);
        output_res
    };

    let output = tokio::time::timeout(timeout, run_fut).await.ok()?.ok()?;
    if !output.status.success() || output.stdout.len() > MAX_WEBXTRACT_STDIN_BYTES {
        return None;
    }
    let parsed: WebxtractPayload = serde_json::from_slice(&output.stdout).ok()?;
    if !parsed.ok {
        return None;
    }
    let body = if !parsed.markdown.trim().is_empty() {
        &parsed.markdown
    } else {
        &parsed.body_text
    };
    if body.trim().is_empty() {
        return None;
    }
    Some(parsed)
}

async fn try_webxtract_document(html: &str, url: &str) -> Option<WebxtractPayload> {
    if std::env::var("WRR_DISABLE_WEBXTRACT")
        .ok()
        .as_deref()
        .map(str::trim)
        == Some("1")
    {
        return None;
    }
    if html.len() > MAX_WEBXTRACT_STDIN_BYTES {
        return None;
    }
    let script = resolve_webxtract_script()?;
    let node_bin = crate::profile::resolve_binary("node")?;
    check_node_version_ge_20(&node_bin)?;
    try_webxtract_with_binary_and_timeout(html, url, &node_bin, &script, WEBXTRACT_TIMEOUT).await
}

// ---------------------------------------------------------------------------
// Optional defuddle CLI integration
// ---------------------------------------------------------------------------

async fn try_defuddle_with_binary_and_timeout(
    html: &str,
    bin: &Path,
    timeout: Duration,
) -> Option<String> {
    let mut cmd = Command::new(bin);
    cmd.args(["parse", "-", "--md"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    crate::secrets::sanitize_child_env(&mut cmd);

    let mut child = cmd.spawn().ok()?;
    let maybe_stdin = child.stdin.take();
    let input_bytes = html.as_bytes();

    let run_fut = async move {
        let write_fut = async move {
            if let Some(mut sin) = maybe_stdin {
                let _ = sin.write_all(input_bytes).await;
                let _ = sin.shutdown().await;
            }
        };
        let wait_fut = child.wait_with_output();
        let ((), output_res) = tokio::join!(write_fut, wait_fut);
        output_res
    };

    let output = tokio::time::timeout(timeout, run_fut).await.ok()?.ok()?;
    if !output.status.success() {
        return None;
    }
    let md = String::from_utf8_lossy(&output.stdout)
        .replace("\r\n", "\n")
        .trim()
        .to_string();
    if md.is_empty() {
        None
    } else {
        Some(md)
    }
}

/// Optional integration with local `defuddle` CLI (`defuddle parse - --md`).
/// Silently returns `None` when disabled via `WRR_DISABLE_DEFUDDLE=1`, on tiny
/// non-article snippets, when `defuddle` is absent, or on failure/timeout/empty output.
pub async fn try_defuddle_markdown(html: &str) -> Option<String> {
    if std::env::var("WRR_DISABLE_DEFUDDLE")
        .ok()
        .as_deref()
        .map(str::trim)
        == Some("1")
    {
        return None;
    }
    if html.len() < 1024 {
        let low = html.to_ascii_lowercase();
        if !low.contains("<article") && !low.contains("<main") && !low.contains("js_content") {
            return None;
        }
    }
    let bin = crate::profile::resolve_binary("defuddle")?;
    try_defuddle_with_binary_and_timeout(html, &bin, Duration::from_secs(15)).await
}

pub fn is_env_extractor_disabled(engine: &str) -> bool {
    let var = match engine.trim().to_ascii_lowercase().as_str() {
        "webxtract" => "WRR_DISABLE_WEBXTRACT",
        "defuddle" => "WRR_DISABLE_DEFUDDLE",
        "html_parser" => "WRR_DISABLE_HTML_PARSER",
        _ => return false,
    };
    std::env::var(var)
        .ok()
        .as_deref()
        .map(str::trim)
        == Some("1")
}

fn empty_disabled_web_doc() -> ExtractedWebDoc {
    ExtractedWebDoc {
        title: String::new(),
        content: String::new(),
        author: None,
        published_at: None,
        extractor: "none".to_string(),
        model_version: None,
        is_article: None,
        is_article_confidence: None,
        extractor_type: None,
        webxtract_published_at_raw: None,
    }
}

/// Extracts a web document using an ordered Stage 1 extractor chain
/// (default: `webxtract -> defuddle -> html_parser`, driven by live `group/extract` config).
/// Never bypasses `profile.disabled_sources` or `WRR_DISABLE_*`; empty effective order fails closed.
/// Never discards content when `is_article == false`; strictly protects WRR `published_at`.
pub async fn extract_web_document_with_order(
    html: &str,
    url: &str,
    order: &[String],
) -> ExtractedWebDoc {
    let disabled_profile = crate::profile::resolved_disabled_sources();
    let allowed_order: Vec<String> = order
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "webxtract" | "defuddle" | "html_parser"))
        .filter(|s| !crate::profile::is_source_disabled_in(&disabled_profile, s))
        .filter(|s| !is_env_extractor_disabled(s))
        .collect();

    let env_override = std::env::var("WRR_HTML_EXTRACTOR")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "auto");
    let effective_order: Vec<String> = if let Some(ref forced) = env_override {
        if allowed_order.iter().any(|e| e == forced) {
            vec![forced.clone()]
        } else {
            // Never allow WRR_HTML_EXTRACTOR to re-enable a disabled extractor.
            allowed_order
        }
    } else {
        allowed_order
    };

    if effective_order.is_empty() {
        return empty_disabled_web_doc();
    }

    let mut doc = parse_html_document(html, url);
    for engine in &effective_order {
        match engine.as_str() {
            "webxtract" => {
                if let Some(wx) = try_webxtract_document(html, url).await {
                    let chosen = if !wx.markdown.trim().is_empty() {
                        wx.markdown.replace("\r\n", "\n").trim().to_string()
                    } else {
                        wx.body_text.replace("\r\n", "\n").trim().to_string()
                    };
                    // NEVER discard content even when `is_article == false`.
                    if !chosen.is_empty() {
                        if doc.title.trim().is_empty() {
                            if let Some(t) = wx.title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                                doc.title = t.to_string();
                            } else if let Some(h) = extract_markdown_heading_title(&chosen) {
                                doc.title = h;
                            }
                        }
                        if doc.author.is_none() && !wx.authors.is_empty() {
                            doc.author = Some(wx.authors.join("; "));
                        }
                        doc.webxtract_published_at_raw = wx.published_at_raw.clone();
                        doc.published_at = guarded_webxtract_published_at(
                            html,
                            &doc.published_at,
                            wx.published_at.as_deref(),
                            wx.published_at_raw.as_deref(),
                        );
                        doc.content = chosen;
                        doc.extractor = "webxtract".to_string();
                        doc.model_version = wx.model_version;
                        doc.is_article = wx.is_article;
                        doc.is_article_confidence = wx.is_article_confidence;
                        doc.extractor_type = wx.extractor_type;
                        return doc;
                    }
                }
            }
            "defuddle" => {
                if let Some(md) = try_defuddle_markdown(html).await {
                    if doc.title.is_empty() {
                        if let Some(heading) = extract_markdown_heading_title(&md) {
                            doc.title = heading;
                        }
                    }
                    doc.content = md;
                    doc.extractor = "defuddle".to_string();
                    return doc;
                }
            }
            "html_parser" => {
                doc.extractor = "html_parser".to_string();
                return doc;
            }
            _ => {}
        }
    }
    empty_disabled_web_doc()
}

/// Extracts a web document, preferring `webxtract` -> `defuddle` -> `html_parser`
/// and always protecting structured metadata (`title`, `author`, `published_at`).
pub async fn extract_web_document(html: &str, url: &str) -> ExtractedWebDoc {
    let default_order = [
        "webxtract".to_string(),
        "defuddle".to_string(),
        "html_parser".to_string(),
    ];
    extract_web_document_with_order(html, url, &default_order).await
}

// ---------------------------------------------------------------------------
// Comprehensive unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct EnvGuard {
        key: &'static str,
        prev: Option<String>,
    }

    impl EnvGuard {
        fn set(key: &'static str, val: &str) -> Self {
            let prev = std::env::var(key).ok();
            std::env::set_var(key, val);
            Self { key, prev }
        }

        #[cfg(unix)]
        fn remove(key: &'static str) -> Self {
            let prev = std::env::var(key).ok();
            std::env::remove_var(key);
            Self { key, prev }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            if let Some(ref v) = self.prev {
                std::env::set_var(self.key, v);
            } else {
                std::env::remove_var(self.key);
            }
        }
    }

    #[test]
    fn test_captcha_error_display_and_json() {
        let err = CaptchaRequiredError {
            wall_kind: "wechat_captcha".to_string(),
            url: "https://mp.weixin.qq.com/s/blocked".to_string(),
            reason: "WeChat verification wall detected (环境异常)".to_string(),
        };
        let disp = err.to_string();
        assert_eq!(
            disp,
            "captcha_required (wechat_captcha): WeChat verification wall detected (环境异常)"
        );
        let _: &dyn std::error::Error = &err;

        let j = err.to_error_json();
        assert_eq!(j["status"], "error");
        assert_eq!(j["code"], "captcha_required");
        assert_eq!(j["wall_kind"], "wechat_captcha");
        assert_eq!(j["url"], "https://mp.weixin.qq.com/s/blocked");
        assert_eq!(j["message"], disp);
    }

    #[test]
    fn test_wechat_verification_wall_fail_closed_and_non_false_positive() {
        // URL-based WeChat walls
        for wall_url in [
            "https://mp.weixin.qq.com/mp/wappoc_appmsgcaptcha?poc_token=abc",
            "https://mp.weixin.qq.com/mp/verifycode?cert=123",
            "https://mp.weixin.qq.com/secitptpage/verify?foo=1",
        ] {
            let err = detect_verification_wall("<html><body></body></html>", wall_url, 200)
                .expect("expected WeChat URL wall");
            assert_eq!(err.wall_kind, "wechat_captcha");
            assert_eq!(err.url, wall_url);
        }

        // HTML explicit challenge tokens
        for wall_html in [
            "<html><body><script>location.href='/mp/wappoc_appmsgcaptcha?poc_token=abc'</script></body></html>",
            "<html><body><a href='/secitptpage/verify'>verify</a></body></html>",
            r#"<html><body><button id="js_verify">验证</button></body></html>"#,
            "<html><body><button id='js_verify'>验证</button></body></html>",
        ] {
            let err = detect_verification_wall(wall_html, "https://mp.weixin.qq.com/s/test", 200)
                .expect("expected WeChat HTML wall");
            assert_eq!(err.wall_kind, "wechat_captcha");
        }

        // Risk-wall Chinese text without js_content
        for marker in [
            "环境异常",
            "去验证",
            "当前环境异常",
            "完成验证后即可继续访问",
            "访问过于频繁",
        ] {
            let html = format!(
                "<html><body><div class='weui-msg__title'>{}</div></body></html>",
                marker
            );
            let err = detect_verification_wall(&html, "https://mp.weixin.qq.com/s/test", 200)
                .expect("expected WeChat Chinese marker wall");
            assert_eq!(err.wall_kind, "wechat_captcha");
            assert!(err.reason.contains(marker));
        }

        // Normal WeChat article WITH id="js_content" or id='js_content' mentioning captcha text MUST NOT false-positive
        let normal_dq = r#"<html><body><div id="js_content"><p>当爬虫遇到环境异常或访问过于频繁提示时，应停止而不去验证。</p></div></body></html>"#;
        assert!(
            detect_verification_wall(normal_dq, "https://mp.weixin.qq.com/s/normal", 200).is_none()
        );
        let normal_sq = "<html><body><div id='js_content'><p>当前环境异常说明与完成验证后即可继续访问案例分析。</p></div></body></html>";
        assert!(
            detect_verification_wall(normal_sq, "https://mp.weixin.qq.com/s/normal2", 200).is_none()
        );
    }

    #[test]
    fn test_cloudflare_and_interstitial_walls_and_non_false_positives() {
        // Cloudflare "Just a moment..." + challenge tokens
        for token in [
            "_cf_chl_opt",
            "challenge-platform",
            "cf-browser-verification",
            "cf-turnstile",
            "Checking if the site connection is secure",
        ] {
            let html = format!(
                "<!doctype html><html><head><title>Just a moment...</title></head><body><div>{}</div></body></html>",
                token
            );
            let err = detect_verification_wall(&html, "https://example.com/post", 403)
                .expect("expected Cloudflare JS challenge wall");
            assert_eq!(err.wall_kind, "cloudflare_challenge");
        }

        // Page merely titled "Just a moment..." without CF tokens must NOT false-positive
        let innocent_title = "<html><head><title>Just a moment...</title></head><body><article><p>A short essay about patience.</p></article></body></html>";
        assert!(detect_verification_wall(innocent_title, "https://example.com/essay", 200).is_none());

        // Cloudflare Attention Required block
        let cf_block = "<html><head><title>Attention Required! | Cloudflare</title></head><body><div id=\"cf-error-details\"><h1>Sorry, you have been blocked</h1></div></body></html>";
        let err = detect_verification_wall(cf_block, "https://example.com/blocked", 403)
            .expect("expected Cloudflare block wall");
        assert_eq!(err.wall_kind, "cloudflare_block");

        // Generic human-verification interstitials lacking substantive body (< 500 chars)
        for interstitial in [
            "<html><body><h1>Verify you are human</h1><p>Please continue.</p></body></html>",
            "<html><body><p>请完成安全验证后访问</p></body></html>",
            "<html><body><p>触发人机验证，请稍候</p></body></html>",
            r#"<html><body><form><div class="g-recaptcha" data-sitekey="abc"></div></form></body></html>"#,
            r#"<html><body><div class="h-captcha"></div></body></html>"#,
            r#"<html><body><div class="cf-turnstile"></div></body></html>"#,
        ] {
            let err = detect_verification_wall(interstitial, "https://example.com/gate", 200)
                .expect("expected generic interstitial wall");
            assert_eq!(err.wall_kind, "captcha_interstitial");
        }

        // Short <article> (< 500 chars) + huge <aside> (>= 500 chars) STILL triggers because focus body is < 500 chars
        let aside_filler = "Sidebar noise text that is long enough to exceed five hundred characters. ".repeat(10);
        let short_article_interstitial = format!(
            "<html><body><article><p>Verify you are human</p><div class=\"cf-turnstile\"></div></article><aside>{}</aside></body></html>",
            aside_filler
        );
        assert!(detect_verification_wall(
            &short_article_interstitial,
            "https://example.com/gate2",
            200
        )
        .is_some());

        // Normal tech article mentioning Cloudflare / CAPTCHA / Turnstile (> 500 chars inside <article>) MUST NOT false-positive
        let long_prose = "Modern bot defense compares Cloudflare Turnstile (cf-turnstile), Google reCAPTCHA (g-recaptcha), and hCaptcha (h-captcha) challenges. When automated systems encounter verify you are human prompts or 请完成安全验证 / 人机验证 screens, ethical scrapers fail closed rather than bypassing protections. ".repeat(4);
        assert!(long_prose.chars().count() >= 500);
        let tech_article = format!(
            "<html><head><title>Understanding Cloudflare and CAPTCHA Systems</title></head><body><article><h1>Defense</h1><p>{}</p></article></body></html>",
            long_prose
        );
        assert!(detect_verification_wall(&tech_article, "https://example.com/tech", 200).is_none());
    }

    #[test]
    fn test_plain_text_and_markdown_helpers() {
        assert!(looks_like_html_document("  <!DOCTYPE html><html></html>"));
        assert!(looks_like_html_document("\u{feff}<HTML><body>hi</body></html>"));
        assert!(!looks_like_html_document("# Markdown Heading\n\nBody"));

        assert!(has_plain_text_url_extension("https://example.com/Cargo.toml?raw=1#top"));
        assert!(has_plain_text_url_extension("https://example.com/README.MD"));
        assert!(!has_plain_text_url_extension("https://example.com/post.html"));

        assert!(is_plain_text_or_markdown_response(
            "text/markdown; charset=utf-8",
            "https://example.com/doc",
            "https://example.com/doc",
            "# Hello\nworld"
        ));
        assert!(is_plain_text_or_markdown_response(
            "text/x-markdown",
            "https://example.com/doc",
            "https://example.com/doc",
            "plain body"
        ));
        assert!(is_plain_text_or_markdown_response(
            "application/octet-stream",
            "https://example.com/Cargo.toml?raw=1#top",
            "https://example.com/Cargo.toml?raw=1#top",
            "[package]\nname = \"wrr\""
        ));
        assert!(!is_plain_text_or_markdown_response(
            "text/plain",
            "https://example.com/README.md",
            "https://example.com/README.md",
            "  <!DOCTYPE html><html><body>not markdown</body></html>"
        ));

        assert_eq!(
            extract_markdown_heading_title("```sh\n# ignored comment\n```\n# Real Title\nbody"),
            Some("Real Title".to_string())
        );
        assert_eq!(extract_markdown_heading_title("## Subheading\nbody"), None);
        assert_eq!(
            extract_html_title("<html><head><title>  Hello \n World </title></head></html>"),
            Some("Hello World".to_string())
        );
        let cleaned = html_to_clean_text(
            "<html><script>bad()</script><style>x{}</style><p>Alpha &amp; Beta</p><div>Gamma</div></html>",
        );
        assert_eq!(cleaned, "Alpha & Beta\nGamma");
    }

    #[test]
    fn test_article_main_focus_and_chrome_stripping() {
        let html = r#"
        <html>
          <head>
            <title>Fallback Title</title>
            <meta property="og:title" content="Clean OG Title" />
            <style>.hidden { display: none; }</style>
          </head>
          <body>
            <header><nav>Top Nav Menu</nav></header>
            <aside>Related Sidebar Noise</aside>
            <main>
              <svg><title>Icon Title Should Not Override</title></svg>
              <h1>Heading</h1>
              <div data-note=Bob's></div>
              <p>Actual <b>article</b> text &amp; details.<p>Second unclosed paragraph.
              <form><input type="text" value="search"/>Form Button</form>
              <noscript>Enable JS</noscript>
            </main>
            <footer>Copyright Footer Noise</footer>
            <script>var bad = "<article>fake</article>";</script>
          </body>
        </html>
        "#;
        let doc = parse_html_document(html, "https://example.org/post");
        assert_eq!(doc.title, "Clean OG Title");
        assert!(doc.content.contains("Heading"));
        assert!(doc.content.contains("Actual article text & details."));
        assert!(doc.content.contains("Second unclosed paragraph."));
        assert!(!doc.content.contains("Top Nav Menu"));
        assert!(!doc.content.contains("Related Sidebar Noise"));
        assert!(!doc.content.contains("Copyright Footer Noise"));
        assert!(!doc.content.contains("Form Button"));
        assert!(!doc.content.contains("Enable JS"));
        assert!(!doc.content.contains("var bad"));
    }

    #[test]
    fn test_jsonld_and_substack_preloads() {
        let jsonld_html = r#"
        <html>
          <head>
            <title>JSON-LD Post</title>
            <script type="application/ld+json">
              {
                "@context": "https://schema.org",
                "@type": "Article",
                "author": {"@type": "Person", "name": "Public Byline", "url": "https://example.org/about"},
                "datePublished": "2026-11-15T08:30:00Z",
                "dateModified": "2026-12-01T00:00:00Z"
              }
            </script>
          </head>
          <body><article><p>Actual text</p></article></body>
        </html>
        "#;
        let doc = parse_html_document(jsonld_html, "https://example.org/post");
        assert_eq!(doc.author.as_deref(), Some("Public Byline"));
        assert_eq!(doc.published_at.as_deref(), Some("2026-11-15T08:30:00Z"));
        assert_eq!(doc.content, "Actual text");

        let inner_preloads = serde_json::json!({
            "post": {
                "publishedBylines": [{"name": "Substack Writer"}],
                "post_date": "2026-12-01T12:00:00.000Z"
            }
        })
        .to_string();
        let encoded_arg = serde_json::to_string(&inner_preloads).unwrap();
        let substack_html = format!(
            r#"<html><head><meta property="og:title" content="Substack Essay"></head><body><script>window._preloads = JSON.parse({});</script><article><p>Body text</p></article></body></html>"#,
            encoded_arg
        );
        let sub_doc = parse_html_document(&substack_html, "https://pub.substack.com/p/essay");
        assert_eq!(sub_doc.title, "Substack Essay");
        assert_eq!(sub_doc.author.as_deref(), Some("Substack Writer"));
        assert_eq!(
            sub_doc.published_at.as_deref(),
            Some("2026-12-01T12:00:00.000Z")
        );
    }

    #[test]
    fn test_wechat_metadata_and_js_content_focus() {
        let html = r#"
        <!doctype html>
        <html>
          <head>
            <title></title>
            <meta name="author" content="原作者" />
          </head>
          <body>
            <h1 id="activity-name">活动标题备用</h1>
            <a id="js_name" href="javascript:void(0);">
              艾大力咨询
            </a>
            <script>
              var msg_title = "微信真实标题".html(false);
              var nickname = htmlDecode("艾大力咨询");
              var ct = "1784761200";
            </script>
            <div id="js_content"><p>公众号正文第一段。</p><p>第二段。</p></div>
            <div class="bottom">微信扫一扫</div>
          </body>
        </html>
        "#;
        let doc = parse_html_document(html, "https://mp.weixin.qq.com/s/test123");
        assert_eq!(doc.title, "微信真实标题");
        assert_eq!(doc.author.as_deref(), Some("艾大力咨询"));
        let expected_ct = DateTime::<Utc>::from_timestamp(1784761200, 0)
            .unwrap()
            .to_rfc3339();
        assert_eq!(doc.published_at.as_deref(), Some(expected_ct.as_str()));
        assert!(doc.content.contains("公众号正文第一段。"));
        assert!(!doc.content.contains("微信扫一扫"));

        // Fallback to <h1 id="activity-name"> when msg_title/og:title are absent
        let h1_html = r#"<html><body><h1 id="activity-name">公众号 H1 标题</h1><div id="js_content"><p>内容</p></div></body></html>"#;
        let h1_doc = parse_html_document(h1_html, "https://mp.weixin.qq.com/s/h1");
        assert_eq!(h1_doc.title, "公众号 H1 标题");
    }

    #[test]
    fn test_published_at_strict_precedence_and_modified_exclusion() {
        // 1. STRICTLY FORBIDDEN: og:updated_time and article:modified_time must NEVER emit into published_at
        let modified_only_html = r#"
        <html>
          <head>
            <meta property="og:updated_time" content="2026-01-01T00:00:00Z" />
            <meta property="article:modified_time" content="2026-02-02T00:00:00Z" />
          </head>
          <body><article><p>Body text</p></article></body>
        </html>
        "#;
        let no_date_doc = parse_html_document(modified_only_html, "https://example.org/no-date/");
        assert_eq!(no_date_doc.published_at, None);

        // 2. Validated URL path date (/YYYY/(MM|Mon)/DD) beats nothing, rejects invalid calendar dates
        let url_date_doc = parse_html_document(
            modified_only_html,
            "https://simonwillison.net/2025/Mar/11/using-llms-for-code/",
        );
        assert_eq!(url_date_doc.published_at.as_deref(), Some("2025-03-11"));

        let invalid_url_date_doc = parse_html_document(
            modified_only_html,
            "https://example.org/2025/02/30/impossible-date/",
        );
        assert_eq!(invalid_url_date_doc.published_at, None);

        // 3. <time datetime> prefers article focus over doc time, and beats URL date
        let time_html = r#"
        <html>
          <body>
            <time datetime="2024-01-01">Jan 1</time>
            <article><time datetime="2026-10-05">Oct 5</time><p>Hello</p></article>
          </body>
        </html>
        "#;
        let time_doc = parse_html_document(time_html, "https://example.org/2025/05/01/slug/");
        assert_eq!(time_doc.published_at.as_deref(), Some("2026-10-05"));

        // 4. Regular publish meta (Tier 2) beats <time datetime> (Tier 3)
        for (attr, val) in [
            ("name", "date"),
            ("name", "pubdate"),
            ("name", "publish_date"),
            ("name", "publish-date"),
            ("name", "datepublished"),
            ("name", "publishdate"),
            ("name", "DC.date.issued"),
            ("name", "dcterms.created"),
            ("property", "og:published_time"),
        ] {
            let meta_html = format!(
                r#"<html><head><meta {}="{}" content="2025-05-20"></head><body><article><time datetime="2024-01-01">x</time></article></body></html>"#,
                attr, val
            );
            let doc = parse_html_document(&meta_html, "https://example.org/2023/01/01/post/");
            assert_eq!(
                doc.published_at.as_deref(),
                Some("2025-05-20"),
                "failed for {}",
                val
            );
        }

        // 5. Primary publish meta (Tier 1) beats regular publish meta (Tier 2)
        let tier1_html = r#"
        <html>
          <head>
            <meta name="pubdate" content="2025-05-20" />
            <meta property="article:published_time" content="2026-11-15T08:30:00Z" />
          </head>
          <body><article><p>Content</p></article></body>
        </html>
        "#;
        let tier1_doc = parse_html_document(tier1_html, "https://example.org/2024/01/01/post/");
        assert_eq!(
            tier1_doc.published_at.as_deref(),
            Some("2026-11-15T08:30:00Z")
        );

        // 6. Partial timestamp preserved and "unknown" ignored
        let partial_html = r#"
        <html>
          <head>
            <meta property="article:published_time" content="unknown" />
            <meta name="pubdate" content="2025-04" />
          </head>
          <body><article><p>Partial</p></article></body>
        </html>
        "#;
        let partial_doc = parse_html_document(partial_html, "https://example.org/post");
        assert_eq!(partial_doc.published_at.as_deref(), Some("2025-04"));
    }

    #[tokio::test]
    async fn test_defuddle_disable_and_snippet_skip_and_fallback() {
        let _guard = ENV_LOCK.lock().await;

        // Tiny non-article snippet is skipped even without WRR_DISABLE_DEFUDDLE
        assert!(try_defuddle_markdown("<div>tiny snippet</div>").await.is_none());

        // WRR_DISABLE_DEFUDDLE=1 and WRR_DISABLE_WEBXTRACT=1 fall back to html_parser
        let _wx_guard = EnvGuard::set("WRR_DISABLE_WEBXTRACT", "1");
        let _env_guard = EnvGuard::set("WRR_DISABLE_DEFUDDLE", "1");
        let article_html = r#"
        <html>
          <head>
            <title>Fallback Test</title>
            <meta name="author" content="Alice" />
            <meta property="article:published_time" content="2026-06-01" />
          </head>
          <body><article><p>Body paragraph from HTML parser.</p></article></body>
        </html>
        "#;
        assert!(try_defuddle_markdown(article_html).await.is_none());
        let doc = extract_web_document(article_html, "https://example.org/p").await;
        assert_eq!(doc.extractor, "html_parser");
        assert_eq!(doc.title, "Fallback Test");
        assert_eq!(doc.author.as_deref(), Some("Alice"));
        assert_eq!(doc.published_at.as_deref(), Some("2026-06-01"));
        assert_eq!(doc.content, "Body paragraph from HTML parser.");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_try_defuddle_with_mock_binary_success_failure_timeout_and_extract_web_document() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ENV_LOCK.lock().await;
        let _wx_guard = EnvGuard::set("WRR_DISABLE_WEBXTRACT", "1");
        let _disable_guard = EnvGuard::remove("WRR_DISABLE_DEFUDDLE");
        let _secret_guard = EnvGuard::set("OP_SERVICE_ACCOUNT_TOKEN", "should_be_stripped");

        let dir = tempfile::tempdir().unwrap();
        let make_exec = |name: &str, body: &str| {
            let p = dir.path().join(name);
            std::fs::write(&p, body).unwrap();
            let mut perms = std::fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&p, perms).unwrap();
            p
        };

        // 1. Mock `defuddle` on prepended PATH verifying args (`parse - --md`), stdin, and sanitized env
        let ok_script = make_exec(
            "defuddle",
            "#!/bin/sh\nif [ \"$1\" = \"parse\" ] && [ \"$2\" = \"-\" ] && [ \"$3\" = \"--md\" ]; then\n  cat >/dev/null\n  if [ -n \"$OP_SERVICE_ACCOUNT_TOKEN\" ]; then\n    echo \"LEAKED_TOKEN\"\n    exit 1\n  fi\n  printf \"## Mock Heading\\r\\n\\r\\nClean markdown body.\\r\\n\"\nelse\n  exit 2\nfi\n",
        );

        let md = try_defuddle_with_binary_and_timeout(
            "<article><p>Hello</p></article>",
            &ok_script,
            Duration::from_secs(5),
        )
        .await
        .expect("expected mock defuddle markdown");
        assert_eq!(md, "## Mock Heading\n\nClean markdown body.");

        // End-to-end extract_web_document picks up mock `defuddle` from PATH while preserving HTML metadata
        let prev_path = std::env::var("PATH").unwrap_or_default();
        let combined_path = format!("{}:{}", dir.path().display(), prev_path);
        let _path_guard = EnvGuard::set("PATH", &combined_path);
        let html = r#"
        <html>
          <head>
            <meta property="og:title" content="Article Title" />
            <meta name="author" content="Bob" />
            <meta property="article:published_time" content="2026-07-15T10:00:00Z" />
          </head>
          <body><article><p>Fallback body</p></article></body>
        </html>
        "#;
        let doc = extract_web_document(html, "https://example.org/a").await;
        assert_eq!(doc.extractor, "defuddle");
        assert_eq!(doc.title, "Article Title");
        assert_eq!(doc.author.as_deref(), Some("Bob"));
        assert_eq!(doc.published_at.as_deref(), Some("2026-07-15T10:00:00Z"));
        assert_eq!(doc.content, "## Mock Heading\n\nClean markdown body.");

        // 2. Mock failure script -> silently returns None
        let fail_script = make_exec("defuddle_fail", "#!/bin/sh\nexit 1\n");
        assert!(
            try_defuddle_with_binary_and_timeout(
                "<article><p>Hello</p></article>",
                &fail_script,
                Duration::from_secs(5),
            )
            .await
            .is_none()
        );

        // 3. Mock empty stdout script -> silently returns None
        let empty_script = make_exec(
            "defuddle_empty",
            "#!/bin/sh\ncat >/dev/null\nprintf \"   \\n\"\n",
        );
        assert!(
            try_defuddle_with_binary_and_timeout(
                "<article><p>Hello</p></article>",
                &empty_script,
                Duration::from_secs(5),
            )
            .await
            .is_none()
        );

        // 4. Mock hanging script -> silently times out and returns None
        let hang_script = make_exec("defuddle_hang", "#!/bin/sh\nsleep 2\n");
        assert!(
            try_defuddle_with_binary_and_timeout(
                "<article><p>Hello</p></article>",
                &hang_script,
                Duration::from_millis(50),
            )
            .await
            .is_none()
        );
    }

    #[tokio::test]
    async fn test_r2_b8_env_override_cannot_bypass_disabled_and_empty_order_fails_closed() {
        let _guard = ENV_LOCK.lock().await;
        let _forced = EnvGuard::set("WRR_HTML_EXTRACTOR", "webxtract");
        let _dis_wx = EnvGuard::set("WRR_DISABLE_WEBXTRACT", "1");
        let html = format!(
            "<html><head><title>Guard</title></head><body><article><p>{}</p></article></body></html>",
            "Word ".repeat(40)
        );
        let before = webxtract_call_count();
        let doc = extract_web_document_with_order(
            &html,
            "https://example.org/guard",
            &["webxtract".into(), "html_parser".into()],
        )
        .await;
        assert_eq!(webxtract_call_count(), before, "WRR_HTML_EXTRACTOR must not bypass WRR_DISABLE_WEBXTRACT");
        assert_eq!(doc.extractor, "html_parser");

        // All 3 disabled -> fail-closed (`extractor == "none"`, empty content, 0 webxtract calls)
        let _dis_def = EnvGuard::set("WRR_DISABLE_DEFUDDLE", "1");
        let _dis_hp = EnvGuard::set("WRR_DISABLE_HTML_PARSER", "1");
        let before_all = webxtract_call_count();
        let empty_doc = extract_web_document_with_order(
            &html,
            "https://example.org/guard",
            &["webxtract".into(), "defuddle".into(), "html_parser".into()],
        )
        .await;
        assert_eq!(webxtract_call_count(), before_all);
        assert_eq!(empty_doc.extractor, "none");
        assert!(empty_doc.content.is_empty());

        // Passing explicit empty order also fails closed without re-enabling defaults
        let empty_order_doc = extract_web_document_with_order(&html, "https://example.org/guard", &[]).await;
        assert_eq!(empty_order_doc.extractor, "none");
        assert!(empty_order_doc.content.is_empty());
    }

    #[test]
    fn test_r2_concern_html_modified_timestamps_and_comma_month_only() {
        assert!(is_month_only_raw_date("January, 2012"));
        assert!(is_month_only_raw_date("Jan., 2012"));
        assert!(is_month_only_raw_date("2012, January"));
        assert!(!is_month_only_raw_date("January 15, 2012"));

        let html = r#"
            <html><head>
                <meta content="2026-09-01T12:00:00Z" property="og:modified_time" />
                <meta content="2026-09-02" name="article:modified_time" />
                <meta content="2026-09-03T08:00:00Z" itemprop="dateModified" />
            </head><body>
                <time itemprop="dateModified" datetime="2026-09-04T09:00:00Z">Sep 4</time>
                <time datetime="2026-09-05" itemprop="dateModified">Sep 5</time>
            </body></html>
        "#;
        let mods = html_modified_timestamps(html);
        for expected in ["2026-09-01", "2026-09-02", "2026-09-03", "2026-09-04", "2026-09-05"] {
            assert!(mods.contains(expected), "missing modified date {expected} in {mods:?}");
        }
    }
}
