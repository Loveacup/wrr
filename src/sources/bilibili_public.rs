//! Unpaid Bilibili public video detail fallback (`api.bilibili.com`).
//! No credentials, cookies, or login bypass are used or sent.

use super::l0::{validate_public_url, L0Recognition};
use super::slice_lines;
use crate::types::{
    canonicalize_locator, now_rfc3339, EvidenceTier, OpenOptions, OpenResponse, ReadDepth,
};
use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Map, Value};
use url::Url;

pub const DEFAULT_BILIBILI_API_BASE: &str = "https://api.bilibili.com";
const MAX_RESPONSE_BYTES: usize = 5 * 1024 * 1024;
const DEFAULT_LINE_LIMIT: usize = 160;

#[derive(Debug, Clone)]
pub struct BilibiliPublicClient {
    client: reqwest::Client,
    api_base: String,
    strict_public_url: bool,
}

impl Default for BilibiliPublicClient {
    fn default() -> Self {
        Self::new()
    }
}

impl BilibiliPublicClient {
    pub fn new() -> Self {
        Self::with_api_base(DEFAULT_BILIBILI_API_BASE)
    }

    pub fn with_api_base(api_base: impl Into<String>) -> Self {
        let normalized = api_base.into().trim().trim_end_matches('/').to_string();
        let strict_public_url = normalized.eq_ignore_ascii_case(DEFAULT_BILIBILI_API_BASE);
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        Self {
            client,
            api_base: normalized,
            strict_public_url,
        }
    }

    /// Fetches and validates public video metadata from `<api_base>/x/web-interface/view`.
    pub async fn fetch_detail(&self, bvid: &str, page: usize) -> Result<Value> {
        if !is_valid_bvid(bvid) {
            return Err(anyhow!("invalid Bilibili bvid '{}'", bvid));
        }
        if page == 0 {
            return Err(anyhow!("invalid Bilibili page {}: must be >= 1", page));
        }

        let url = format!("{}/x/web-interface/view?bvid={}", self.api_base, bvid);
        if self.strict_public_url {
            validate_public_url(&url, true).await?;
        }

        let mut resp = self
            .client
            .get(&url)
            .header(reqwest::header::USER_AGENT, "Mozilla/5.0")
            .header(reqwest::header::REFERER, "https://www.bilibili.com/")
            .send()
            .await
            .context("Bilibili public API request failed")?;

        if resp.status() != reqwest::StatusCode::OK {
            return Err(anyhow!(
                "Bilibili public API returned HTTP {}",
                resp.status().as_u16()
            ));
        }

        if let Some(len) = resp.content_length() {
            if len > MAX_RESPONSE_BYTES as u64 {
                return Err(anyhow!(
                    "Bilibili public API response exceeded {} bytes",
                    MAX_RESPONSE_BYTES
                ));
            }
        }

        let mut body_bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .context("failed reading Bilibili public API response body")?
        {
            if body_bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(anyhow!(
                    "Bilibili public API response exceeded {} bytes",
                    MAX_RESPONSE_BYTES
                ));
            }
            body_bytes.extend_from_slice(&chunk);
        }

        let payload: Value = serde_json::from_slice(&body_bytes)
            .context("invalid JSON from Bilibili public API")?;
        normalize_bilibili_detail(&payload, bvid, page)
    }

    /// Opens a recognized Bilibili video URL via the public detail API and renders Markdown.
    pub async fn open_bilibili(
        &self,
        rec: &L0Recognition,
        opts: &OpenOptions,
    ) -> Result<OpenResponse> {
        let page = extract_page_param(&rec.fetch_url)?;
        let detail = self.fetch_detail(&rec.canonical_id, page).await?;
        let title = detail
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or(&rec.canonical_id)
            .to_string();
        let published_at = detail
            .get("published_at")
            .and_then(|v| v.as_str())
            .map(String::from);

        let markdown = render_bilibili_markdown(&rec.canonical_id, &rec.canonical_url, &detail);
        let (content, line_range, total_lines, read_depth): (String, (usize, usize), usize, ReadDepth) =
            slice_lines(&markdown, opts.line_range, DEFAULT_LINE_LIMIT);

        Ok(OpenResponse {
            locator: rec.canonical_url.clone(),
            canonical_key: canonicalize_locator(&rec.canonical_url),
            source: "bilibili_public".to_string(),
            title,
            tier: EvidenceTier::Primary,
            read_depth,
            line_range: Some(line_range),
            total_lines,
            content,
            vault_zone: None,
            vault_status: None,
            wikilinks: Vec::new(),
            backlinks: Vec::new(),
            extracted_leads: Vec::new(),
            metadata: json!({
                "provider": "bilibili_public",
                "platform": "bilibili",
                "l0": rec.to_metadata_json(false),
                "layers": {
                    "detail": detail
                }
            }),
            published_at,
            updated_at: None,
            observed_at: now_rfc3339(),
            ..Default::default()

        })
    }
}

/// Validates a Bilibili `bvid` matching `^BV[0-9A-Za-z]{10}$`.
pub fn is_valid_bvid(bvid: &str) -> bool {
    let bytes = bvid.as_bytes();
    bytes.len() == 12
        && bytes[0] == b'B'
        && bytes[1] == b'V'
        && bytes[2..].iter().all(|b| b.is_ascii_alphanumeric())
}

fn parse_positive_page_str(raw: &str) -> Result<usize> {
    let bytes = raw.as_bytes();
    if bytes.is_empty()
        || bytes[0] < b'1'
        || bytes[0] > b'9'
        || !bytes.iter().all(|b| b.is_ascii_digit())
    {
        return Err(anyhow!("invalid Bilibili page parameter '{}'", raw));
    }
    raw.parse::<usize>()
        .map_err(|_| anyhow!("invalid Bilibili page parameter '{}'", raw))
}

/// Extracts and validates the `?p=` query parameter from a Bilibili URL.
/// Defaults to `1` when `?p=` is absent; rejects blank, non-positive, leading-zero,
/// non-numeric, or duplicate `?p=` parameters.
pub fn extract_page_param(url: &str) -> Result<usize> {
    let trimmed = url.trim();
    let parsed = match Url::parse(trimmed) {
        Ok(u) => u,
        Err(e) => {
            if trimmed.starts_with('/') || trimmed.starts_with('?') {
                Url::parse("https://placeholder.invalid")
                    .map_err(|pe| anyhow!("internal base URL error: {}", pe))?
                    .join(trimmed)
                    .map_err(|je| anyhow!("invalid URL '{}': {}", url, je))?
            } else {
                return Err(anyhow!("invalid URL '{}': {}", url, e));
            }
        }
    };

    let mut page_values: Vec<String> = Vec::new();
    for (key, value) in parsed.query_pairs() {
        if key == "p" {
            page_values.push(value.into_owned());
        }
    }

    if page_values.is_empty() {
        return Ok(1);
    }
    if page_values.len() != 1 {
        return Err(anyhow!("ambiguous Bilibili page parameter `p`"));
    }
    parse_positive_page_str(&page_values[0])
}

fn iso_from_pubdate(raw: Option<&Value>) -> Option<String> {
    let ts = raw?.as_i64()?;
    if ts <= 0 {
        return None;
    }
    let secs = if ts > 1_000_000_000_000 {
        ts / 1000
    } else {
        ts
    };
    DateTime::<Utc>::from_timestamp(secs, 0)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true))
}

fn int_stat(stat: &Map<String, Value>, key: &str) -> Value {
    stat.get(key)
        .filter(|v| v.is_i64() || v.is_u64())
        .cloned()
        .unwrap_or(Value::Null)
}

fn normalize_bilibili_detail(payload: &Value, bvid: &str, page: usize) -> Result<Value> {
    let root = payload
        .as_object()
        .ok_or_else(|| anyhow!("Bilibili public API payload is not a JSON object"))?;

    let code = root
        .get("code")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| anyhow!("Bilibili public API did not return integer code"))?;
    if code != 0 {
        return Err(anyhow!("Bilibili public API returned code {}", code));
    }

    let data = root
        .get("data")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow!("Bilibili detail data object missing"))?;

    let resp_bvid = data
        .get("bvid")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("Bilibili detail identity missing"))?;
    if resp_bvid != bvid {
        return Err(anyhow!(
            "Bilibili detail identity mismatch: expected '{}', got '{}'",
            bvid,
            resp_bvid
        ));
    }

    let title = data
        .get("title")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("incomplete Bilibili detail: missing title"))?;

    let aid = data
        .get("aid")
        .and_then(|v| v.as_u64())
        .filter(|&n| n > 0)
        .ok_or_else(|| anyhow!("incomplete Bilibili detail: invalid aid"))?;

    let owner = data
        .get("owner")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow!("incomplete Bilibili detail: missing owner"))?;

    let mid = owner
        .get("mid")
        .and_then(|v| v.as_u64())
        .filter(|&n| n > 0)
        .ok_or_else(|| anyhow!("incomplete Bilibili detail: invalid owner.mid"))?;

    let empty_stat = Map::new();
    let stat = match data.get("stat") {
        None | Some(Value::Null) => &empty_stat,
        Some(Value::Object(map)) => map,
        Some(_) => return Err(anyhow!("incomplete Bilibili detail: invalid stat")),
    };

    let pages = data
        .get("pages")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("incomplete Bilibili detail: missing pages array"))?;

    if page == 0 || page > pages.len() {
        return Err(anyhow!(
            "requested Bilibili page {} missing (parts={})",
            page,
            pages.len()
        ));
    }

    let selected = pages[page - 1]
        .as_object()
        .ok_or_else(|| anyhow!("invalid Bilibili page detail at index {}", page - 1))?;

    let selected_page = selected
        .get("page")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| anyhow!("invalid Bilibili page detail: missing page number"))?;
    if selected_page != page as u64 {
        return Err(anyhow!(
            "invalid Bilibili page detail: expected page {}, got {}",
            page,
            selected_page
        ));
    }

    let cid = selected
        .get("cid")
        .and_then(|v| v.as_u64())
        .filter(|&n| n > 0)
        .ok_or_else(|| anyhow!("invalid Bilibili page detail: invalid cid"))?;

    let duration = selected
        .get("duration")
        .and_then(|v| v.as_u64())
        .filter(|&n| n > 0)
        .ok_or_else(|| anyhow!("invalid Bilibili page detail: invalid duration"))?;

    let description = data.get("desc").and_then(|v| v.as_str());
    let owner_name = owner.get("name").and_then(|v| v.as_str());
    let part_title = selected.get("part").and_then(|v| v.as_str());
    let published_at = iso_from_pubdate(data.get("pubdate"));

    Ok(json!({
        "kind": "video",
        "title": title,
        "description": description,
        "author": {
            "id": mid.to_string(),
            "name": owner_name,
        },
        "published_at": published_at,
        "duration_s": duration,
        "part": {
            "number": page,
            "title": part_title,
            "cid": cid,
        },
        "stats": {
            "views": int_stat(stat, "view"),
            "likes": int_stat(stat, "like"),
            "comments": int_stat(stat, "reply"),
            "favorites": int_stat(stat, "favorite"),
            "shares": int_stat(stat, "share"),
            "danmaku": int_stat(stat, "danmaku"),
            "coins": int_stat(stat, "coin"),
        },
        "parts": pages.len(),
        "ids": {
            "aid": aid,
            "cid": cid,
            "uid": mid,
        },
    }))
}

fn format_duration(seconds: u64) -> String {
    if seconds < 60 {
        format!("{}s", seconds)
    } else if seconds < 3600 {
        format!("{}m {:02}s ({}s)", seconds / 60, seconds % 60, seconds)
    } else {
        format!(
            "{}h {:02}m {:02}s ({}s)",
            seconds / 3600,
            (seconds % 3600) / 60,
            seconds % 60,
            seconds
        )
    }
}

fn format_stat(stats: Option<&Map<String, Value>>, key: &str) -> String {
    stats
        .and_then(|m| m.get(key))
        .and_then(|v| {
            v.as_i64()
                .map(|n| n.to_string())
                .or_else(|| v.as_u64().map(|n| n.to_string()))
        })
        .unwrap_or_else(|| "N/A".to_string())
}

fn render_bilibili_markdown(bvid: &str, canonical_url: &str, detail: &Value) -> String {
    let title = detail
        .get("title")
        .and_then(|v| v.as_str())
        .unwrap_or(bvid);
    let author_id = detail
        .pointer("/author/id")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let author_name = detail
        .pointer("/author/name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let author_display = match author_name {
        Some(name) => format!("{} (UID: {})", name, author_id),
        None => format!("UID: {}", author_id),
    };
    let published_display = detail
        .get("published_at")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let duration_s = detail
        .get("duration_s")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let part_num = detail
        .pointer("/part/number")
        .and_then(|v| v.as_u64())
        .unwrap_or(1);
    let parts = detail
        .get("parts")
        .and_then(|v| v.as_u64())
        .unwrap_or(1);
    let part_cid = detail
        .pointer("/part/cid")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let part_title = detail
        .pointer("/part/title")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let part_display = match part_title {
        Some(pt) => format!("{}/{} — {} (cid: {})", part_num, parts, pt, part_cid),
        None => format!("{}/{} (cid: {})", part_num, parts, part_cid),
    };
    let aid = detail
        .pointer("/ids/aid")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let stats = detail.get("stats").and_then(|v| v.as_object());
    let desc = detail
        .get("description")
        .and_then(|v| v.as_str())
        .map(|s| s.replace("\r\n", "\n"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "(no description)".to_string());

    format!(
        "# {title}\n\n\
         - URL: {canonical_url}\n\
         - Author: {author_display}\n\
         - Published: {published_display}\n\
         - Duration: {duration}\n\
         - Part: {part_display}\n\
         - IDs: bvid={bvid}, aid={aid}, cid={part_cid}, uid={author_id}\n\n\
         ## Stats\n\n\
         - Views: {views} | Likes: {likes} | Coins: {coins} | Favorites: {favorites} | Shares: {shares} | Comments: {comments} | Danmaku: {danmaku}\n\n\
         ## Description\n\n\
         {desc}\n",
        title = title,
        canonical_url = canonical_url,
        author_display = author_display,
        published_display = published_display,
        duration = format_duration(duration_s),
        part_display = part_display,
        bvid = bvid,
        aid = aid,
        part_cid = part_cid,
        author_id = author_id,
        views = format_stat(stats, "views"),
        likes = format_stat(stats, "likes"),
        coins = format_stat(stats, "coins"),
        favorites = format_stat(stats, "favorites"),
        shares = format_stat(stats, "shares"),
        comments = format_stat(stats, "comments"),
        danmaku = format_stat(stats, "danmaku"),
        desc = desc,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const SAMPLE_BVID: &str = "BV1xx411c7mD";

    fn sample_payload() -> Value {
        json!({
            "code": 0,
            "data": {
                "bvid": SAMPLE_BVID,
                "aid": 123,
                "cid": 456,
                "title": "Test Bilibili Video",
                "desc": "Line one description\r\nLine two description",
                "pubdate": 1700000000,
                "duration": 132,
                "owner": {
                    "mid": 789,
                    "name": "Creator"
                },
                "pages": [
                    { "page": 1, "cid": 456, "part": "First Part", "duration": 90 },
                    { "page": 2, "cid": 999, "part": "Second Part", "duration": 42 }
                ],
                "stat": {
                    "view": 100,
                    "like": 20,
                    "reply": 30,
                    "favorite": 40,
                    "share": 50,
                    "danmaku": 60,
                    "coin": 70
                }
            }
        })
    }

    fn make_recognition(canonical_url: &str, fetch_url: &str, canonical_id: &str) -> L0Recognition {
        L0Recognition {
            source_id: "bilibili".to_string(),
            canonical_id: canonical_id.to_string(),
            canonical_url: canonical_url.to_string(),
            fetch_url: fetch_url.to_string(),
            content_kind: "video".to_string(),
            resolved_from: "direct".to_string(),
            has_sensitive_params: false,
        }
    }

    async fn read_http_request(stream: &mut TcpStream) -> String {
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 2048];
        loop {
            match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 16384 {
                        break;
                    }
                }
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn spawn_mock_server<F>(max_conns: usize, handler: F) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>)
    where
        F: Fn(String) -> (&'static str, String) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{}", addr);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_srv = calls.clone();
        let handler = Arc::new(handler);

        let handle = tokio::spawn(async move {
            for _ in 0..max_conns {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                calls_srv.fetch_add(1, Ordering::SeqCst);
                let handler = handler.clone();
                tokio::spawn(async move {
                    let req = read_http_request(&mut stream).await;
                    let (status, body) = handler(req);
                    let resp = format!(
                        "HTTP/1.1 {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        status,
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        (base, calls, handle)
    }

    #[test]
    fn test_extract_page_param_valid_and_invalid() {
        assert_eq!(
            extract_page_param("https://www.bilibili.com/video/BV1xx411c7mD").unwrap(),
            1
        );
        assert_eq!(
            extract_page_param("https://www.bilibili.com/video/BV1xx411c7mD?spm_id_from=333").unwrap(),
            1
        );
        assert_eq!(
            extract_page_param("https://www.bilibili.com/video/BV1xx411c7mD?p=2").unwrap(),
            2
        );
        assert_eq!(
            extract_page_param("https://www.bilibili.com/video/BV1xx411c7mD?foo=bar&p=12#reply")
                .unwrap(),
            12
        );

        for bad in [
            "https://www.bilibili.com/video/BV1xx411c7mD?p=1&p=2",
            "https://www.bilibili.com/video/BV1xx411c7mD?p=1&p=1",
            "https://www.bilibili.com/video/BV1xx411c7mD?p=",
            "https://www.bilibili.com/video/BV1xx411c7mD?p",
            "https://www.bilibili.com/video/BV1xx411c7mD?p=0",
            "https://www.bilibili.com/video/BV1xx411c7mD?p=-1",
            "https://www.bilibili.com/video/BV1xx411c7mD?p=01",
            "https://www.bilibili.com/video/BV1xx411c7mD?p=1.5",
            "https://www.bilibili.com/video/BV1xx411c7mD?p=abc",
            "https://www.bilibili.com/video/BV1xx411c7mD?p=+2",
            "not-a-url",
            "",
        ] {
            assert!(
                extract_page_param(bad).is_err(),
                "expected extract_page_param to reject '{}'",
                bad
            );
        }
    }

    #[test]
    fn test_is_valid_bvid() {
        assert!(is_valid_bvid("BV1xx411c7mD"));
        assert!(is_valid_bvid("BV15CJR6cEyh"));

        for bad in [
            "av170001",
            "AV170001",
            "bv1xx411c7mD",
            "BV1xx411c7mD&other=1",
            "BV1xx411c7mD\n",
            "BV1xx411c7m",
            "BV1xx411c7mDD",
            "https://www.bilibili.com/video/BV1xx411c7mD",
            "",
        ] {
            assert!(!is_valid_bvid(bad), "expected is_valid_bvid to reject '{}'", bad);
        }
    }

    #[tokio::test]
    async fn test_open_bilibili_multipart_p2_and_metadata_schema() {
        let (base, calls, srv) = spawn_mock_server(4, |req| {
            let first_line = req.lines().next().unwrap_or("");
            let target = first_line.split_whitespace().nth(1).unwrap_or("");
            let req_low = req.to_ascii_lowercase();
            assert_eq!(target, "/x/web-interface/view?bvid=BV1xx411c7mD");
            assert!(
                req_low.contains("user-agent: mozilla/5.0\r\n"),
                "missing User-Agent header: {}",
                req
            );
            assert!(
                req_low.contains("referer: https://www.bilibili.com/\r\n"),
                "missing Referer header: {}",
                req
            );
            assert!(!req_low.contains("\r\ncookie:"));
            assert!(!req_low.contains("\r\nauthorization:"));
            ("200 OK", sample_payload().to_string())
        })
        .await;

        let client = BilibiliPublicClient::with_api_base(&base);
        let canonical = format!("https://www.bilibili.com/video/{}?p=2", SAMPLE_BVID);
        let rec = make_recognition(&canonical, &canonical, SAMPLE_BVID);
        let resp = client
            .open_bilibili(&rec, &OpenOptions::default())
            .await
            .unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(resp.source, "bilibili_public");
        assert_eq!(resp.locator, canonical);
        assert_eq!(resp.canonical_key, canonicalize_locator(&canonical));
        assert_eq!(resp.title, "Test Bilibili Video");
        assert_eq!(resp.tier, EvidenceTier::Primary);
        assert_eq!(resp.read_depth, ReadDepth::FullText);
        assert_eq!(resp.published_at.as_deref(), Some("2023-11-14T22:13:20Z"));

        assert!(resp.content.contains("# Test Bilibili Video"));
        assert!(resp.content.contains("Creator (UID: 789)"));
        assert!(resp.content.contains("2023-11-14T22:13:20Z"));
        assert!(resp.content.contains("42s"));
        assert!(resp.content.contains("2/2 — Second Part (cid: 999)"));
        assert!(resp.content.contains("Views: 100 | Likes: 20 | Coins: 70 | Favorites: 40 | Shares: 50 | Comments: 30 | Danmaku: 60"));
        assert!(resp.content.contains("Line one description\nLine two description"));

        assert_eq!(resp.metadata["provider"], json!("bilibili_public"));
        assert_eq!(resp.metadata["platform"], json!("bilibili"));
        assert_eq!(resp.metadata["l0"], rec.to_metadata_json(false));

        let detail = &resp.metadata["layers"]["detail"];
        assert_eq!(
            *detail,
            json!({
                "kind": "video",
                "title": "Test Bilibili Video",
                "description": "Line one description\r\nLine two description",
                "author": {
                    "id": "789",
                    "name": "Creator"
                },
                "published_at": "2023-11-14T22:13:20Z",
                "duration_s": 42,
                "part": {
                    "number": 2,
                    "title": "Second Part",
                    "cid": 999
                },
                "stats": {
                    "views": 100,
                    "likes": 20,
                    "comments": 30,
                    "favorites": 40,
                    "shares": 50,
                    "danmaku": 60,
                    "coins": 70
                },
                "parts": 2,
                "ids": {
                    "aid": 123,
                    "cid": 999,
                    "uid": 789
                }
            })
        );

        srv.abort();
    }

    #[tokio::test]
    async fn test_rejects_bvid_mismatch() {
        let (base, calls, srv) = spawn_mock_server(2, |_| {
            let mut body = sample_payload();
            body["data"]["bvid"] = json!("BV15CJR6cEyh");
            ("200 OK", body.to_string())
        })
        .await;

        let client = BilibiliPublicClient::with_api_base(&base);
        let err = client.fetch_detail(SAMPLE_BVID, 1).await.unwrap_err();
        assert!(err.to_string().contains("mismatch"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        srv.abort();
    }

    #[tokio::test]
    async fn test_rejects_nonzero_and_non_integer_code() {
        let mode = Arc::new(AtomicUsize::new(0));
        let mode_srv = mode.clone();
        let (base, calls, srv) = spawn_mock_server(4, move |_| {
            let m = mode_srv.load(Ordering::SeqCst);
            let mut body = sample_payload();
            if m == 0 {
                body["code"] = json!(-404);
            } else if m == 1 {
                body["code"] = json!(false);
            } else {
                body["code"] = json!(0.0);
            }
            ("200 OK", body.to_string())
        })
        .await;

        let client = BilibiliPublicClient::with_api_base(&base);
        assert!(client.fetch_detail(SAMPLE_BVID, 1).await.is_err());

        mode.store(1, Ordering::SeqCst);
        assert!(client.fetch_detail(SAMPLE_BVID, 1).await.is_err());

        mode.store(2, Ordering::SeqCst);
        assert!(client.fetch_detail(SAMPLE_BVID, 1).await.is_err());

        assert_eq!(calls.load(Ordering::SeqCst), 3);
        srv.abort();
    }

    #[tokio::test]
    async fn test_rejects_out_of_range_and_invalid_page() {
        let mode = Arc::new(AtomicUsize::new(0));
        let mode_srv = mode.clone();
        let (base, calls, srv) = spawn_mock_server(6, move |_| {
            let mut body = sample_payload();
            match mode_srv.load(Ordering::SeqCst) {
                0 => {}
                1 => {
                    body["data"]["pages"][0]["page"] = json!(9);
                }
                2 => {
                    body["data"]["pages"][0]["cid"] = json!(0);
                }
                _ => {
                    body["data"]["pages"][0]["duration"] = json!(0);
                }
            }
            ("200 OK", body.to_string())
        })
        .await;

        let client = BilibiliPublicClient::with_api_base(&base);

        // Pre-network rejections for invalid ?p= or page == 0
        assert!(client.fetch_detail(SAMPLE_BVID, 0).await.is_err());
        let bad_p_rec = make_recognition(
            &format!("https://www.bilibili.com/video/{}", SAMPLE_BVID),
            &format!("https://www.bilibili.com/video/{}?p=1&p=2", SAMPLE_BVID),
            SAMPLE_BVID,
        );
        assert!(client
            .open_bilibili(&bad_p_rec, &OpenOptions::default())
            .await
            .is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Out-of-range page 3 on a 2-part video
        let err = client.fetch_detail(SAMPLE_BVID, 3).await.unwrap_err();
        assert!(err.to_string().contains("page 3 missing"));

        // Mismatched page number, cid == 0, duration == 0
        mode.store(1, Ordering::SeqCst);
        assert!(client.fetch_detail(SAMPLE_BVID, 1).await.is_err());

        mode.store(2, Ordering::SeqCst);
        assert!(client.fetch_detail(SAMPLE_BVID, 1).await.is_err());

        mode.store(3, Ordering::SeqCst);
        assert!(client.fetch_detail(SAMPLE_BVID, 1).await.is_err());

        assert_eq!(calls.load(Ordering::SeqCst), 4);
        srv.abort();
    }

    #[tokio::test]
    async fn test_rejects_invalid_av_and_bad_bvid_before_network() {
        let (base, calls, srv) = spawn_mock_server(2, |_| ("200 OK", sample_payload().to_string())).await;
        let client = BilibiliPublicClient::with_api_base(&base);

        assert!(client.fetch_detail("av170001", 1).await.is_err());
        assert!(client.fetch_detail("bv1xx411c7mD", 1).await.is_err());
        assert!(client.fetch_detail("BV1xx411c7mD\n", 1).await.is_err());

        let av_rec = make_recognition(
            "https://www.bilibili.com/video/av170001",
            "https://www.bilibili.com/video/av170001",
            "av170001",
        );
        assert!(client
            .open_bilibili(&av_rec, &OpenOptions::default())
            .await
            .is_err());

        assert_eq!(calls.load(Ordering::SeqCst), 0);
        srv.abort();
    }

    #[tokio::test]
    async fn test_rejects_non_200_and_incomplete_payloads() {
        let mode = Arc::new(AtomicUsize::new(0));
        let mode_srv = mode.clone();
        let (base, calls, srv) = spawn_mock_server(10, move |_| {
            let mut body = sample_payload();
            match mode_srv.load(Ordering::SeqCst) {
                0 => return ("412 Precondition Failed", "{\"code\":-412}".to_string()),
                1 => return ("302 Found", String::new()),
                2 => return ("200 OK", "{}".to_string()),
                3 => return ("200 OK", "[]".to_string()),
                4 => return ("200 OK", "null".to_string()),
                5 => {
                    body["data"]["title"] = json!("   ");
                }
                6 => {
                    body["data"]["aid"] = json!(0);
                }
                7 => {
                    body["data"]["owner"]["mid"] = json!(0);
                }
                _ => {
                    body["data"]["stat"] = json!([]);
                }
            }
            ("200 OK", body.to_string())
        })
        .await;

        let client = BilibiliPublicClient::with_api_base(&base);
        for m in 0..9 {
            mode.store(m, Ordering::SeqCst);
            assert!(
                client.fetch_detail(SAMPLE_BVID, 1).await.is_err(),
                "expected failure for mode {}",
                m
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 9);
        srv.abort();
    }

    #[tokio::test]
    async fn test_null_stat_and_desc_handled_cleanly() {
        let (base, _calls, srv) = spawn_mock_server(2, |_| {
            let mut body = sample_payload();
            body["data"]["desc"] = Value::Null;
            body["data"]["stat"] = Value::Null;
            body["data"]["owner"]["name"] = Value::Null;
            body["data"]["pages"][0]["part"] = Value::Null;
            ("200 OK", body.to_string())
        })
        .await;

        let client = BilibiliPublicClient::with_api_base(&base);
        let canonical = format!("https://www.bilibili.com/video/{}", SAMPLE_BVID);
        let rec = make_recognition(&canonical, &canonical, SAMPLE_BVID);
        let resp = client
            .open_bilibili(&rec, &OpenOptions::default())
            .await
            .unwrap();

        let detail = &resp.metadata["layers"]["detail"];
        assert_eq!(detail["description"], Value::Null);
        assert_eq!(detail["author"]["name"], Value::Null);
        assert_eq!(detail["part"]["title"], Value::Null);
        assert_eq!(detail["stats"]["views"], Value::Null);
        assert!(resp.content.contains("UID: 789"));
        assert!(resp.content.contains("(no description)"));
        assert!(resp.content.contains("1/2 (cid: 456)"));

        srv.abort();
    }

    #[tokio::test]
    async fn test_line_range_slicing_and_sensitive_l0_redaction() {
        let (base, _calls, srv) = spawn_mock_server(2, |_| {
            let mut body = sample_payload();
            body["data"]["pubdate"] = json!(0);
            ("200 OK", body.to_string())
        })
        .await;

        let client = BilibiliPublicClient::with_api_base(&base);
        let canonical = format!("https://www.bilibili.com/video/{}", SAMPLE_BVID);
        let rec = L0Recognition {
            source_id: "bilibili".to_string(),
            canonical_id: SAMPLE_BVID.to_string(),
            canonical_url: canonical.clone(),
            fetch_url: format!("{}?token=secret_val", canonical),
            content_kind: "video".to_string(),
            resolved_from: "direct".to_string(),
            has_sensitive_params: true,
        };
        let opts = OpenOptions {
            line_range: Some((1, 4)),
            ..OpenOptions::default()
        };
        let resp = client.open_bilibili(&rec, &opts).await.unwrap();
        assert_eq!(resp.read_depth, ReadDepth::PartialWindow);
        assert_eq!(resp.line_range, Some((1, 4)));
        assert_eq!(resp.content.lines().count(), 4);
        assert_eq!(resp.published_at, None);
        assert_eq!(resp.metadata["layers"]["detail"]["published_at"], Value::Null);
        let l0_fetch_url = resp.metadata["l0"]["fetch_url"].as_str().unwrap_or("");
        assert!(!l0_fetch_url.contains("secret_val"));

        srv.abort();
    }
}
