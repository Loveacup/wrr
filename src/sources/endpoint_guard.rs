//! R2 trust boundary: credential-bearing adapters may only talk to their exact official HTTPS
//! origin, or to a loopback test stub (public hooks used by offline tests). Redirects are never
//! followed so auth headers can never be forwarded to a cross-host hop.

use anyhow::{anyhow, Result};
use url::Url;

pub fn is_loopback_url(raw: &str) -> bool {
    let Ok(u) = Url::parse(raw.trim()) else {
        return false;
    };
    if !matches!(u.scheme(), "http" | "https") {
        return false;
    }
    if !u.username().is_empty() || u.password().is_some() {
        return false;
    }
    match u.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(h)) => h.eq_ignore_ascii_case("localhost"),
        _ => false,
    }
}

/// True when `candidate` is exactly the official HTTPS origin (scheme https, exact host,
/// no userinfo/query/fragment, and no unexpected path prefix beyond `/`).
pub fn is_official_origin(provider: &str, candidate: &str) -> bool {
    let Some(official) = super::wave_a_apis::official_endpoint(provider)
        .or_else(|| super::web_apis::official_endpoint(provider))
    else {
        return false;
    };
    let (Ok(u), Ok(o)) = (Url::parse(candidate.trim()), Url::parse(official)) else {
        return false;
    };
    u.scheme() == "https"
        && o.scheme() == "https"
        && u.username().is_empty()
        && u.password().is_none()
        && u.query().is_none()
        && u.fragment().is_none()
        && u.host_str() == o.host_str()
        && u.port_or_known_default() == o.port_or_known_default()
        && matches!(u.path(), "" | "/")
}

/// Resolves a configured base URL to either an allowed loopback test stub or the official
/// origin. Any other host/scheme/userinfo is rejected and clamped back to official.
pub fn resolve_credential_base(provider: &str, candidate: &str, official: &str) -> String {
    let trimmed = candidate.trim().trim_end_matches('/');
    if is_loopback_url(trimmed) || is_official_origin(provider, trimmed) {
        return trimmed.to_string();
    }
    official.trim_end_matches('/').to_string()
}

/// Resolve an OpenAlex-style base which may include no path (the official origin). A loopback
/// stub may include a path prefix (e.g. `http://127.0.0.1:PORT/openalex`).
pub fn resolve_loopback_or_official(provider: &str, candidate: &str, official: &str) -> String {
    let trimmed = candidate.trim().trim_end_matches('/');
    if is_loopback_url(trimmed) || is_official_origin(provider, trimmed) {
        return trimmed.to_string();
    }
    official.trim_end_matches('/').to_string()
}

/// Fail-closed no-redirect HTTP client. Construction errors are retained and every request
/// returns an error; we never fall back to reqwest's default redirect-following client.
#[derive(Clone)]
pub struct NoRedirectClient {
    inner: std::result::Result<reqwest::Client, String>,
}

impl NoRedirectClient {
    fn client(&self) -> Result<&reqwest::Client> {
        self.inner
            .as_ref()
            .map_err(|reason| anyhow!("no_redirect_client_build_failed: {reason}"))
    }

    pub fn get(&self, url: &str) -> Result<reqwest::RequestBuilder> {
        Ok(self.client()?.get(url))
    }

    pub fn post(&self, url: &str) -> Result<reqwest::RequestBuilder> {
        Ok(self.client()?.post(url))
    }
}

pub fn no_redirect_client(timeout_secs: u64) -> NoRedirectClient {
    let inner = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .user_agent(concat!("wrr/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|err| err.to_string());
    NoRedirectClient { inner }
}

/// True when a request URL is allowed to receive provider credentials: exact official origin
/// or loopback stub. Never attaches secrets to arbitrary configured hosts.
pub fn credential_url_allowed(provider: &str, url: &str) -> bool {
    if is_loopback_url(url) {
        return true;
    }
    let Some(official) = super::wave_a_apis::official_endpoint(provider)
        .or_else(|| super::web_apis::official_endpoint(provider))
    else {
        return false;
    };
    let (Ok(u), Ok(o)) = (Url::parse(url), Url::parse(official)) else {
        return false;
    };
    u.scheme() == "https"
        && u.host_str() == o.host_str()
        && u.port_or_known_default() == o.port_or_known_default()
        && u.username().is_empty()
        && u.password().is_none()
}

/// OpenAlex official origin also permits the polite/API-key header to subpaths on its host.
pub fn openalex_credential_url_allowed(url: &str) -> bool {
    if is_loopback_url(url) {
        return true;
    }
    let Ok(u) = Url::parse(url) else {
        return false;
    };
    u.scheme() == "https"
        && u.host_str() == Some("api.openalex.org")
        && u.port_or_known_default() == Some(443)
        && u.username().is_empty()
        && u.password().is_none()
}

#[cfg(test)]
mod tests {
    use super::NoRedirectClient;

    #[test]
    fn no_redirect_client_failure_is_closed_not_default_client() {
        let broken = NoRedirectClient {
            inner: Err("synthetic_builder_failure".into()),
        };
        let get_err = broken.get("https://example.invalid/").expect_err("get must fail closed");
        let post_err = broken.post("https://example.invalid/").expect_err("post must fail closed");
        assert!(get_err.to_string().contains("no_redirect_client_build_failed"));
        assert!(post_err.to_string().contains("no_redirect_client_build_failed"));
    }
}
