//! Sends one encrypted message to one browser push service (RFC 8030).
//!
//! The server only ever talks to the browser vendors' push services, over
//! HTTPS on port 443, named by an allow-list. A subscription is something a
//! browser hands us, but the URL inside it is still input: without the list,
//! any signed-in account could make the server POST to a private address.
//!
//! The name check alone trusts the host's resolver. So [`Https`] also
//! resolves the name itself and refuses to connect when any answer is a
//! loopback, private, link-local or other non-public address.
//!
//! [`Https`] reuses the Hyper and OpenSSL client the release downloader
//! already links, with the same public root store. Tests swap in another
//! [`Delivery`] that records requests and plays back answers.
use std::{future::Future, pin::Pin, time::Duration};

/// Host names of the push services browsers use today. Exact names, or a
/// suffix when the vendor shards by subdomain.
const PUSH_HOSTS: &[&str] = &[
    // Chromium-based browsers.
    "fcm.googleapis.com",
    // Firefox.
    "updates.push.services.mozilla.com",
    // Safari on macOS and iOS (Home Screen web apps). Only the Web Push
    // host: other names under push.apple.com (for example the native-app
    // API host) are not Web Push services.
    "web.push.apple.com",
];
/// Suffixes for vendors that shard by subdomain.
const PUSH_HOST_SUFFIXES: &[&str] = &[
    // Edge on Windows.
    ".notify.windows.com",
];
/// Chromium-based browsers also get endpoints on numbered Google shards,
/// `jmt<N>.google.com` (seen 2026-12-05 from Chromium 159: `jmt17`, #770).
/// Only that exact shape is accepted, not every Google name.
fn google_push_shard(host: &str) -> bool {
    host.strip_suffix(".google.com")
        .and_then(|name| name.strip_prefix("jmt"))
        .is_some_and(|number| {
            (1..=4).contains(&number.len()) && number.bytes().all(|byte| byte.is_ascii_digit())
        })
}
/// The longest endpoint we keep; real ones are 150 to 500 bytes.
const MAX_ENDPOINT: usize = 1024;
/// One bound for connect, TLS handshake and the whole exchange.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

/// Return the endpoint as a URL when it is a known push service over HTTPS
/// on the default port, with no user name, password or fragment.
pub(crate) fn allowed_endpoint(endpoint: &str) -> Option<url::Url> {
    if endpoint.len() > MAX_ENDPOINT {
        return None;
    }
    let url = url::Url::parse(endpoint).ok()?;
    let host = match url.host()? {
        url::Host::Domain(host) => host.to_ascii_lowercase(),
        url::Host::Ipv4(_) | url::Host::Ipv6(_) => return None,
    };
    let known = PUSH_HOSTS.contains(&host.as_str())
        || PUSH_HOST_SUFFIXES
            .iter()
            .any(|suffix| host.len() > suffix.len() && host.ends_with(suffix))
        || google_push_shard(&host);
    (known
        && url.scheme() == "https"
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none())
    .then_some(url)
}

/// One ready-to-send push request.
///
/// Builds without an HTTPS client (no `ssh` or `release` feature, for example
/// the macOS host build) never read it: their [`Https`] refuses every send.
#[cfg_attr(not(any(feature = "ssh", feature = "release")), allow(dead_code))]
pub(crate) struct Request {
    /// The subscription's endpoint, already checked by [`allowed_endpoint`].
    pub(crate) url: url::Url,
    /// `Authorization: vapid t=..., k=...`.
    pub(crate) authorization: String,
    /// Seconds the push service may hold the message for an offline device.
    pub(crate) ttl: i64,
    /// `very-low`, `low`, `normal` or `high`.
    pub(crate) urgency: &'static str,
    /// The `aes128gcm` body.
    pub(crate) body: Vec<u8>,
}

/// What the push service said, reduced to what the sender acts on.
#[cfg_attr(not(any(feature = "ssh", feature = "release")), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// 2xx: the push service took the message.
    Accepted,
    /// 404 or 410: the subscription no longer exists.
    Gone,
    /// 429, 5xx, or no answer: try again, after this long if the service said.
    Retry(Option<Duration>),
    /// Anything else (400, 403, 413): trying again will not help.
    Refused,
}

impl Answer {
    /// Map an HTTP status and its `Retry-After` header (seconds form only).
    #[cfg_attr(not(any(feature = "ssh", feature = "release")), allow(dead_code))]
    pub(crate) fn from_status(status: u16, retry_after: Option<&str>) -> Self {
        match status {
            200..=299 => Self::Accepted,
            404 | 410 => Self::Gone,
            429 | 500..=599 => Self::Retry(
                retry_after
                    .and_then(|value| value.trim().parse::<u64>().ok())
                    .map(Duration::from_secs),
            ),
            _ => Self::Refused,
        }
    }
}

/// What finally happened to one notification for one subscription.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Accepted by the push service after this many tries.
    Sent {
        /// Tries used, first one included.
        attempts: u32,
    },
    /// The subscription was gone and its row is deleted.
    Gone,
    /// Refused for good (bad request, bad key, unknown endpoint).
    Refused,
    /// Still failing after the last try.
    GaveUp {
        /// Tries used.
        attempts: u32,
    },
}

/// A boxed future, so [`Delivery`] can be a trait object.
pub(crate) type Posting<'a> = Pin<Box<dyn Future<Output = Answer> + Send + 'a>>;

/// How a request reaches a push service.
pub(crate) trait Delivery: Send + Sync + 'static {
    /// Send one request and report the answer. Never panics; a network
    /// failure is [`Answer::Retry`].
    fn post(&self, request: Request) -> Posting<'_>;
}

/// The production delivery: one HTTPS/1.1 request per message.
pub(crate) struct Https;

impl Delivery for Https {
    fn post(&self, request: Request) -> Posting<'_> {
        Box::pin(async move {
            #[cfg(any(feature = "ssh", feature = "release"))]
            {
                match tokio::time::timeout(EXCHANGE_TIMEOUT, https_post(request)).await {
                    Ok(Ok(answer)) => answer,
                    Ok(Err(())) | Err(_) => Answer::Retry(None),
                }
            }
            #[cfg(not(any(feature = "ssh", feature = "release")))]
            {
                // Builds without an HTTPS client cannot send; say so once per try.
                let _ = (request, EXCHANGE_TIMEOUT);
                tracing::warn!("push: this build has no HTTPS client");
                Answer::Refused
            }
        })
    }
}

/// Whether `ip` is a public unicast address a push service can have.
///
/// IPv4: refused are unspecified, loopback, private (RFC 1918), shared
/// (100.64.0.0/10), link-local, multicast, broadcast, benchmarking,
/// documentation and the other reserved ranges.
///
/// IPv6: only global unicast `2000::/3` (RFC 4291 §2.4) is allowed, so every
/// other block is refused without listing it: `::/8` with its IPv4-compatible
/// and IPv4-translated forms (`::7f00:1` is `::127.0.0.1`), unique local,
/// link-local and site-local, multicast. Inside `2000::/3`, the two
/// documentation blocks (`2001:db8::/32`, `3fff::/20`) and benchmarking
/// (`2001:2::/48`) are refused, and so are Teredo and 6to4 because they can
/// hide an IPv4 address. NAT64 `64:ff9b::/96` lies outside `2000::/3`.
///
/// An IPv4-mapped address (`::ffff:a.b.c.d`) is judged as its IPv4 address
/// first, so a public IPv4 service reached through a mapped answer still
/// works.
#[cfg_attr(not(any(feature = "ssh", feature = "release")), allow(dead_code))]
pub(crate) fn public_address(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_documentation()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (18..20).contains(&b))
                || a >= 240)
        }
        IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            let second = ip.segments()[1];
            (first & 0xe000) == 0x2000
                && !((first == 0x2001 && second == 0x0db8)
                    || (first == 0x3fff && second < 0x1000)
                    || (first == 0x2001 && second == 0x0002 && ip.segments()[2] == 0)
                    || (first == 0x2001 && second == 0)
                    || first == 0x2002)
        }
    }
}

/// Resolve `host` on port 443 and keep the answers only when every one is
/// public; `Ok(None)` when any is not. One private answer refuses the whole
/// name: a name that mixes them is not a push service we trust. A failed
/// lookup is `Err`, which the sender retries.
#[cfg(any(feature = "ssh", feature = "release"))]
async fn public_addresses(host: &str) -> Result<Option<Vec<std::net::SocketAddr>>, ()> {
    let found: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, 443))
        .await
        .map_err(drop)?
        .collect();
    if found.is_empty() {
        return Err(());
    }
    if !found.iter().all(|address| public_address(address.ip())) {
        tracing::warn!("push: the push service name resolved to a non-public address");
        return Ok(None);
    }
    Ok(Some(found))
}

/// Connect, verify the push service's certificate against the public roots,
/// and POST the message.
#[cfg(any(feature = "ssh", feature = "release"))]
async fn https_post(request: Request) -> Result<Answer, ()> {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
    let host = request.url.host_str().ok_or(())?.to_owned();
    // Connect only to the checked addresses, so no second lookup can swap in
    // another answer.
    let Some(addresses) = public_addresses(&host).await? else {
        return Ok(Answer::Refused);
    };
    let socket = tokio::net::TcpStream::connect(addresses.as_slice())
        .await
        .map_err(drop)?;
    socket.set_nodelay(true).map_err(drop)?;
    let mut tls = SslConnector::builder(SslMethod::tls_client()).map_err(drop)?;
    tls.set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(drop)?;
    tls.set_verify(SslVerifyMode::PEER);
    tls.set_cert_store(infraternal_plugin_api::tls_roots::public_root_store().map_err(drop)?);
    let ssl = tls
        .build()
        .configure()
        .and_then(|config| config.into_ssl(&host))
        .map_err(drop)?;
    let mut stream = tokio_openssl::SslStream::new(ssl, socket).map_err(drop)?;
    Pin::new(&mut stream).connect().await.map_err(drop)?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .map_err(drop)?;
    let connection = tokio::spawn(async move {
        let _ = connection.await;
    });
    let path = match request.url.query() {
        Some(query) => format!("{}?{query}", request.url.path()),
        None => request.url.path().to_owned(),
    };
    let http = hyper::Request::post(path)
        .header("host", host.as_str())
        .header("authorization", request.authorization)
        .header("ttl", request.ttl.to_string())
        .header("urgency", request.urgency)
        .header("content-encoding", "aes128gcm")
        .header("content-type", "application/octet-stream")
        .header("content-length", request.body.len().to_string())
        .body(http_body_util::Full::new(bytes::Bytes::from(request.body)))
        .map_err(drop)?;
    let response = sender.send_request(http).await.map_err(drop);
    connection.abort();
    let response = response?;
    let retry_after = response
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok());
    Ok(Answer::from_status(response.status().as_u16(), retry_after))
}
