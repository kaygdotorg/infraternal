//! Streams bounded release downloads through the existing Hyper/OpenSSL engines [224,225].
use http_body_util::BodyExt;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use std::{path::Path, pin::Pin, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

/// Allow 30 seconds without saved body bytes, with separate connection and completion bounds.
/// This downloader also serves release-only builds, where SSH is compiled out.
const DOWNLOAD_IDLE: Duration = Duration::from_secs(30);

pub(crate) enum DownloadError {
    Missing,
    Network,
    Http,
    Size,
    Storage,
}
impl DownloadError {
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::Missing => "this version has no matching release file.",
            Self::Network => "the builds host could not be reached securely.",
            Self::Http => "the builds host refused the download.",
            Self::Size => "the release file exceeds its size limit.",
            Self::Storage => "the release file could not be saved.",
        }
    }
}
/// Download one bounded release object without observing acquisition externally.
pub(crate) async fn download(
    address: &str,
    destination: &Path,
    max: u64,
) -> Result<(), DownloadError> {
    download_progress(address, destination, max, None).await
}

/// Report only bytes saved from nonempty body data; headers and keepalives do not renew acquisition.
pub(crate) async fn download_progress(
    address: &str,
    destination: &Path,
    max: u64,
    progress: Option<&tokio::sync::watch::Sender<u64>>,
) -> Result<(), DownloadError> {
    fetch(address, destination, max, progress).await.map(drop)
}

/// Save a channel pointer and return its one signature header from the same response.
#[cfg(feature = "release")]
pub(crate) async fn download_channel(
    address: &str,
    destination: &Path,
    max: u64,
) -> Result<Option<String>, DownloadError> {
    let headers = fetch(address, destination, max, None).await?;
    let all = headers.get_all("x-infraternal-channel-signature");
    let mut values = all.iter();
    let signature = values.next().and_then(|value| value.to_str().ok());
    Ok(signature
        .filter(|value| (80..=512).contains(&value.len()) && values.next().is_none())
        .map(str::to_owned))
}

/// Give each connection/handshake exchange a short bound, independent of body length.
async fn fetch(
    address: &str,
    destination: &Path,
    max: u64,
    progress: Option<&tokio::sync::watch::Sender<u64>>,
) -> Result<hyper::HeaderMap, DownloadError> {
    let url = url::Url::parse(address).map_err(|_| DownloadError::Network)?;
    let name = url.host_str().ok_or(DownloadError::Network)?;
    let port = url.port_or_known_default().ok_or(DownloadError::Network)?;
    // Plain HTTP only to loopback, and only in tests and `staging-trust` builds (a root
    // staging proof serves its signed releases from a loopback channel). Signatures
    // are checked the same way either way.
    let plaintext_fixture =
        cfg!(any(test, feature = "staging-trust")) && url.scheme() == "http" && name == "127.0.0.1";
    if (!plaintext_fixture && url.scheme() != "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(DownloadError::Network);
    }
    let socket = tokio::time::timeout(DOWNLOAD_IDLE, tokio::net::TcpStream::connect((name, port)))
        .await
        .map_err(|_| DownloadError::Network)?
        .map_err(|_| DownloadError::Network)?;
    if plaintext_fixture {
        return receive(socket, &url, destination, max, progress).await;
    }
    if url.scheme() != "https" || url.username() != "" || url.password().is_some() {
        return Err(DownloadError::Network);
    }
    let mut tls =
        SslConnector::builder(SslMethod::tls_client()).map_err(|_| DownloadError::Network)?;
    tls.set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(|_| DownloadError::Network)?;
    tls.set_verify(SslVerifyMode::PEER);
    // Replace OpenSSL's initial environment-derived store with only the approved bundle.
    tls.set_cert_store(
        infraternal_plugin_api::tls_roots::public_root_store()
            .map_err(|_| DownloadError::Network)?,
    );
    let ssl = tls
        .build()
        .configure()
        .and_then(|config| config.into_ssl(name))
        .map_err(|_| DownloadError::Network)?;
    let mut stream =
        tokio_openssl::SslStream::new(ssl, socket).map_err(|_| DownloadError::Network)?;
    tokio::time::timeout(DOWNLOAD_IDLE, Pin::new(&mut stream).connect())
        .await
        .map_err(|_| DownloadError::Network)?
        .map_err(|_| DownloadError::Network)?;
    receive(stream, &url, destination, max, progress).await
}
/// Bound body inactivity by actual data and give storage completion its own interval.
async fn receive<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    url: &url::Url,
    destination: &Path,
    max: u64,
    progress: Option<&tokio::sync::watch::Sender<u64>>,
) -> Result<hyper::HeaderMap, DownloadError> {
    let (mut sender, connection) = tokio::time::timeout(
        DOWNLOAD_IDLE,
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)),
    )
    .await
    .map_err(|_| DownloadError::Network)?
    .map_err(|_| DownloadError::Network)?;
    let _connection = Connection(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let request = hyper::Request::builder()
        .uri(url.path())
        .header(
            "host",
            &url[url::Position::BeforeHost..url::Position::AfterPort],
        )
        .header("user-agent", infraternal_plugin_api::RELEASE_USER_AGENT)
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .map_err(|_| DownloadError::Http)?;
    let response = tokio::time::timeout(DOWNLOAD_IDLE, sender.send_request(request))
        .await
        .map_err(|_| DownloadError::Network)?
        .map_err(|_| DownloadError::Network)?;
    match response.status() {
        hyper::StatusCode::NOT_FOUND => return Err(DownloadError::Missing),
        hyper::StatusCode::OK => (),
        _ => return Err(DownloadError::Http),
    }
    let (parts, mut body) = response.into_parts();
    let mut file = tokio::time::timeout(
        DOWNLOAD_IDLE,
        tokio::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(destination),
    )
    .await
    .map_err(|_| DownloadError::Storage)?
    .map_err(|_| DownloadError::Storage)?;
    let mut received = 0u64;
    let mut until = tokio::time::Instant::now() + DOWNLOAD_IDLE;
    while let Some(frame) = tokio::time::timeout_at(until, body.frame())
        .await
        .map_err(|_| DownloadError::Network)?
    {
        let frame = frame.map_err(|_| DownloadError::Network)?;
        if let Ok(bytes) = frame.into_data() {
            if bytes.is_empty() {
                continue;
            }
            received = received
                .checked_add(bytes.len().try_into().map_err(|_| DownloadError::Size)?)
                .ok_or(DownloadError::Size)?;
            if received > max {
                return Err(DownloadError::Size);
            }
            tokio::time::timeout(DOWNLOAD_IDLE, file.write_all(&bytes))
                .await
                .map_err(|_| DownloadError::Storage)?
                .map_err(|_| DownloadError::Storage)?;
            until = tokio::time::Instant::now() + DOWNLOAD_IDLE;
            if let Some(progress) = progress {
                progress.send_modify(|count| *count = count.saturating_add(bytes.len() as u64));
            }
        }
    }
    tokio::time::timeout(DOWNLOAD_IDLE, file.sync_all())
        .await
        .map_err(|_| DownloadError::Storage)?
        .map_err(|_| DownloadError::Storage)?;
    Ok(parts.headers)
}
struct Connection(tokio::task::JoinHandle<()>);
impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
#[path = "release_http_tests.rs"]
mod tests;
