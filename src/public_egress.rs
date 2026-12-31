//! Strict public GETs. The legacy L0 classifier also accepts some IPv6
//! transition mechanisms, which are inappropriate for direct connections.
use crate::sources::l0;
use anyhow::{anyhow, ensure, Result};
use reqwest::{dns, Client, Response};
use serde::Deserialize;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::time::timeout;
use url::{Host, Url};

const PRIMARY: &str = "https://1.1.1.1/dns-query";
const SECONDARY: &str = "https://223.5.5.5/resolve";

fn public(ip: IpAddr) -> bool {
    l0::is_public_ip(ip)
        && match ip {
            IpAddr::V4(_) => true,
            IpAddr::V6(v) => {
                let [a, b, ..] = v.segments();
                (a & 0xe000) == 0x2000
                    && !(a == 0x2001 && b < 0x200)
                    && a != 0x2002
                    && (a & 0xfff0) != 0x3ff0
            }
        }
}

// Fail closed even if the HTTP stack normalizes a hostname differently.
struct NoLookup;
impl dns::Resolve for NoLookup {
    fn resolve(&self, _: dns::Name) -> dns::Resolving {
        Box::pin(async { Err(std::io::Error::other("unverified_address").into()) })
    }
}
fn direct() -> reqwest::ClientBuilder {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(NoLookup))
}

fn pinned(url: &Url, addresses: &[SocketAddr]) -> Result<Client> {
    Ok(direct()
        .resolve_to_addrs(
            url.host_str().ok_or_else(|| anyhow!("missing_host"))?,
            addresses,
        )
        .build()?)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Answer {
    status: u32,
    #[serde(default)]
    answer: Vec<Record>,
    #[serde(default, rename = "TC")]
    truncated: bool,
}
#[derive(Deserialize)]
struct Record {
    #[serde(rename = "type")]
    kind: u16,
    data: String,
}

enum Failure {
    Unavailable,
    Invalid,
    Wall,
}
async fn query(
    client: &Client,
    endpoint: &str,
    name: &str,
    kind: &str,
) -> Result<Vec<IpAddr>, Failure> {
    let mut response = client
        .get(endpoint)
        .query(&[("name", name), ("type", kind)])
        .header("Accept", "application/dns-json")
        .send()
        .await
        .map_err(|e| {
            if e.is_connect() {
                Failure::Unavailable
            } else {
                Failure::Invalid
            }
        })?;
    match response.status().as_u16() {
        200 => (),
        403 | 429 => return Err(Failure::Wall),
        502..=504 => return Err(Failure::Unavailable),
        _ => return Err(Failure::Invalid),
    }
    let mut bytes = Vec::new();
    while let Some(part) = response.chunk().await.map_err(|_| Failure::Invalid)? {
        if bytes.len() + part.len() > 65536 {
            return Err(Failure::Invalid);
        }
        bytes.extend_from_slice(&part);
    }
    let result: Answer = serde_json::from_slice(&bytes).map_err(|_| Failure::Invalid)?;
    if result.status != 0 || result.truncated {
        return Err(Failure::Invalid);
    }
    let mut ips = Vec::new();
    for record in result.answer {
        let ip = match record.kind {
            1 => IpAddr::V4(record.data.parse().map_err(|_| Failure::Invalid)?),
            28 => IpAddr::V6(record.data.parse().map_err(|_| Failure::Invalid)?),
            _ => continue,
        };
        if !public(ip) {
            return Err(Failure::Invalid);
        }
        ips.push(ip);
    }
    Ok(ips)
}

struct Resolver {
    #[cfg(test)]
    stub: Option<tests::Stub>,
}
impl Resolver {
    async fn doh(&self, host: &str) -> Result<Vec<IpAddr>> {
        let client = direct().build()?;
        for endpoint in [PRIMARY, SECONDARY] {
            #[cfg(test)]
            let endpoint = self
                .stub
                .as_ref()
                .map_or(endpoint, |s| s.endpoint(endpoint));
            use Failure::*;
            // Only a wall may cancel its sibling. Other failures must wait for
            // both families before deciding whether a fallback is safe.
            let family = async |kind| {
                match query(&client, endpoint, host, kind).await {
                    Err(Wall) => Err(crate::sources::web_extract::CaptchaRequiredError {
                        wall_kind: "verification_wall".into(),
                        url: endpoint.into(),
                        reason: "resolver denied request".into(),
                    }),
                    result => Ok(result),
                }
            };
            match tokio::try_join!(family("A"), family("AAAA"))? {
                (Ok(mut v4), Ok(v6)) => {
                    v4.extend(v6);
                    return Ok(v4);
                }
                (Err(Invalid), _) | (_, Err(Invalid)) => break,
                _ => continue,
            }
        }
        anyhow::bail!("unverified_address")
    }
    async fn system(&self, host: &str) -> Result<Vec<IpAddr>> {
        #[cfg(test)]
        if let Some(stub) = &self.stub {
            return Ok(stub.lookup(host));
        }
        Ok(tokio::net::lookup_host((host, 0))
            .await
            .map_err(|_| anyhow!("unverified_address"))?
            .map(|a| a.ip())
            .collect())
    }
    async fn addresses(&self, url: &Url) -> Result<Vec<SocketAddr>> {
        l0::validate_public_url_sync(url.as_str())?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| anyhow!("missing_port"))?;
        let mut ips = match url.host().ok_or_else(|| anyhow!("missing_host"))? {
            Host::Ipv4(ip) => vec![ip.into()],
            Host::Ipv6(ip) => vec![ip.into()],
            Host::Domain(host) => {
                let name = host.strip_suffix('.').unwrap_or(host);
                ensure!(
                    name.len() <= 253
                        && name.split('.').all(|s| !s.is_empty()
                            && s.len() <= 63
                            && !s.starts_with('-')
                            && !s.ends_with('-')
                            && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')),
                    "invalid_host"
                );
                let system = self.system(host).await?;
                if system.iter().copied().any(l0::is_tun_fake_ip) {
                    ensure!(
                        system
                            .iter()
                            .all(|&ip| public(ip) || l0::is_tun_fake_ip(ip)),
                        "unverified_address"
                    );
                    timeout(Duration::from_millis(1500), self.doh(name))
                        .await
                        .map_err(|_| anyhow!("unverified_address"))??
                } else {
                    system
                }
            }
        };
        ensure!(
            !ips.is_empty() && ips.iter().copied().all(public),
            "unverified_address"
        );
        ips.sort_by_key(IpAddr::is_ipv6);
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }
    async fn connector(
        &self,
        url: Url,
        body: Option<&serde_json::Value>,
        session: Option<&str>,
        check: impl FnOnce() -> Result<()>,
    ) -> Result<Response> {
        let addresses = self.addresses(&url).await?;
        let client = pinned(&url, &addresses)?;
        let mut builder = if let Some(json) = body {
            client
                .post(url)
                .json(json)
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2025-06-18")
        } else {
            client.get(url).header("Accept", "application/json")
        };
        if let Some(s) = session {
            builder = builder.header("Mcp-Session-Id", s);
        }
        let request = builder
            .header("User-Agent", "WRR/0.4 (https://github.com/Loveacup/wrr)")
            .build()?;
        check()?;
        #[cfg(test)]
        if let Some(stub) = &self.stub {
            return stub.send(request, addresses);
        }
        Ok(client.execute(request).await?)
    }
    async fn get(&self, url: Url) -> Result<Response> {
        let addresses = self.addresses(&url).await?;
        let client = pinned(&url, &addresses)?;
        // Callers permitting navigation must invoke get again on the joined URL.
        // Never reuse the preceding request, credentials, cookies or referrer.
        let request = client
            .get(url)
            .header("Accept", "text/markdown, text/html;q=0.9")
            .build()?;
        #[cfg(test)]
        if let Some(stub) = &self.stub {
            return stub.send(request, addresses);
        }
        Ok(client.execute(request).await?)
    }
}

#[cfg(test)]
tokio::task_local! {
    pub(crate) static RESPONSES: std::cell::RefCell<std::collections::VecDeque<reqwest::Response>>;
}

pub(crate) async fn connector(
    url: Url,
    body: Option<&serde_json::Value>,
    session: Option<&str>,
    check: impl FnOnce() -> Result<()>,
) -> Result<Response> {
    #[cfg(test)]
    if let Ok(response) = RESPONSES.try_with(|q| {
        q.borrow_mut()
            .pop_front()
            .expect("unexpected additional dispatch")
    }) {
        check()?;
        return Ok(response);
    }
    #[cfg(test)]
    if let Ok(resolver) = tests::CONNECTOR_RESOLVER.try_with(Arc::clone) {
        return resolver.connector(url, body, session, check).await;
    }
    Resolver {
        #[cfg(test)]
        stub: None,
    }
    .connector(url, body, session, check)
    .await
}

pub(crate) async fn get(url: Url) -> Result<Response> {
    Resolver {
        #[cfg(test)]
        stub: None,
    }
    .get(url)
    .await
}

#[cfg(test)]
pub(crate) use tests::without_dispatch;
#[cfg(test)]
mod tests;
