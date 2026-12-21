//! The join client: redeem a join invitation for a certificate, without
//! OpenSSL (#580, plan §8 L3).
//!
//! A join turns an approved invitation into this node's leg-B identity. The
//! node sends a PKCS#10 request for its key (built by [`crate::csr`] through
//! its [`IdentitySigner`]) to the server's `POST /remote/join`, and gets back
//! a certificate. Nothing in the reply is trusted until it is checked: the
//! certificate must be a client certificate issued under the CA the
//! invitation pinned, and it must certify this node's own key.
//!
//! How to use it:
//! - [`join`] does everything: check the invitation, POST over HTTPS with the
//!   invitation's pinned root (hyper over `tokio-rustls`, TLS 1.3 only), and
//!   check the reply.
//! - For servers whose invitation says their HTTPS uses ordinary public roots
//!   (`https_system_roots`), this crate has no root store of its own. The
//!   platform makes that request instead (on the iPhone, `URLSession`), with
//!   the two halves here: [`PreparedJoin::new`] checks the invitation and
//!   builds the body, and [`PreparedJoin::finish`] checks the reply.
//!
//! A device that must come back after a restart keeps its enrollment with
//! [`Joined::to_stored`] and rebuilds it with [`Joined::restore`], which holds
//! the record and its key to the same checks as the join reply. The record has
//! no private key and no token.
//!
//! Every refusal is one of a few [`JoinError`] values that carry no server
//! text, certificate bytes or token, so nothing secret reaches a log line.
//! The invitation's token is a one-time capability: the request body that
//! carries it is zeroed when it is dropped.

use crate::{
    enrollment::{
        JOIN_REASON_HEADER, JoinInvitation, JoinRefusalReason, JoinRequest, JoinResponse, Mode,
    },
    identity::{ClientIdentity, IdentitySigner, KeyAlgorithm},
    public_https,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rustls::pki_types::{CertificateDer, UnixTime};
use std::{fmt, io, net::SocketAddr, sync::Arc, time::Duration};
use zeroize::Zeroizing;

/// Largest join reply the client reads, in bytes; a certificate is about 600.
pub const MAX_RESPONSE: usize = 8192;
/// Largest certificate the client accepts from the reply, in DER bytes.
const MAX_CERTIFICATE: usize = 4096;
/// Largest stored enrollment the client reads, in bytes.
pub const MAX_STORED: usize = 16 * 1024;
/// The version of the stored enrollment record this client writes and reads.
const STORED_VERSION: u8 = 1;
/// The whole HTTPS join (connect, handshake, request, reply) must finish in this.
pub const JOIN_DEADLINE: Duration = Duration::from_secs(10);

/// Why a join failed. The values name the step, never the server's words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinError {
    /// The invitation is malformed, names a non-HTTPS or non-origin URL, or
    /// does not fit this key (a P-256 key joins only as a `device`, Ed25519
    /// only as a host).
    Invitation,
    /// The invitation's server uses public HTTPS roots, which this crate does
    /// not carry: the platform must POST ([`PreparedJoin`]).
    SystemRoots,
    /// The server could not be reached, or TLS or HTTP failed, or the
    /// deadline passed. The kind is the underlying I/O kind.
    Network(io::ErrorKind),
    /// The server answered with this non-200 status (403: the invitation was
    /// refused, spent or expired) and no known `infraternal-join-reason` header.
    Status(u16),
    /// A join refusal carrying a stable, content-free reason code from either
    /// `infraternal-join-reason` or local certificate clock checks (#669, J1449 P2-7).
    Refused(JoinRefusalReason),
    /// The reply is malformed, or its certificate does not chain to the
    /// invited CA as a client certificate, or does not certify this key.
    Reply,
    /// The identity key could not build or sign the request.
    Key,
    /// A stored enrollment is malformed, was written for another key, or no
    /// longer passes the checks of a join reply.
    Stored,
    /// A stored enrollment's certificate has reached the end of its validity.
    Expired,
}

impl fmt::Display for JoinError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Invitation => "the join invitation is not valid for this key",
            Self::SystemRoots => "this server's HTTPS needs the platform's public roots",
            Self::Network(_) => "the server could not be reached over HTTPS",
            Self::Status(_) => "the server refused the join",
            Self::Refused(reason) => reason.plain_message(),
            Self::Reply => "the server's join reply could not be verified",
            Self::Key => "the identity key could not sign the join request",
            Self::Stored => "the saved enrollment could not be verified",
            Self::Expired => "the saved enrollment's certificate has expired",
        })
    }
}

impl std::error::Error for JoinError {}

/// The result of a successful join: everything the node needs to dial leg B.
pub struct Joined {
    /// The host or device id the invitation bound.
    pub host_id: uuid::Uuid,
    /// The mode the invitation bound.
    pub mode: Mode,
    /// The new leaf with this node's signer, ready for the QUIC client config.
    pub identity: ClientIdentity,
    /// The CA that issued the leaf, and that the server's leaf chains to: the
    /// only root leg B trusts.
    pub ca: CertificateDer<'static>,
    /// The name the server's leg-B leaf is verified against (D168).
    pub server_name: String,
    /// The server's public HTTPS origin, `https://host[:port]`.
    pub public_origin: String,
    /// The server's direct QUIC listener, when it has one. An unspecified IP
    /// means the public origin's host; [`Joined::quic_address`] resolves it.
    pub endpoint: Option<SocketAddr>,
    /// A classical key exchange was observed during this pinned HTTPS join.
    pub https_notice: Option<&'static str>,
}

impl fmt::Debug for Joined {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Joined")
            .field("host_id", &self.host_id)
            .field("mode", &self.mode)
            .field("server_name", &self.server_name)
            .field("public_origin", &self.public_origin)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl Joined {
    /// The address to dial QUIC at: the invitation's endpoint, with an
    /// unspecified IP replaced by the public origin's host (resolved here).
    /// # Errors
    /// `Unsupported` when the server has no QUIC listener; name resolution
    /// failures.
    pub async fn quic_address(&self) -> io::Result<SocketAddr> {
        let endpoint = self
            .endpoint
            .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
        if !endpoint.ip().is_unspecified() {
            return Ok(endpoint);
        }
        let (host, _) = origin_host_port(&self.public_origin)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        tokio::net::lookup_host((host.as_str(), endpoint.port()))
            .await?
            .next()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }
}

/// How the join's HTTPS server is trusted.
#[derive(Clone)]
pub enum HttpsTrust {
    /// Exactly this certificate as the only root: the invitation's pinned
    /// HTTPS certificate.
    Pinned(CertificateDer<'static>),
    /// Ordinary public roots; the platform makes the request.
    SystemRoots,
}

/// A device enrollment in the form a node keeps between starts.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredEnrolment {
    /// The record's layout, so a later one is never misread.
    version: u8,
    /// The device id the invitation bound.
    host_id: uuid::Uuid,
    /// The issued leaf certificate.
    certificate_der: String,
    /// The CA the invitation pinned.
    ca_der: String,
    /// The name the server's leg-B leaf is verified against.
    server_name: String,
    /// The server's public HTTPS origin.
    public_origin: String,
    /// The server's direct QUIC listener, when it has one.
    endpoint: Option<SocketAddr>,
}

impl Joined {
    /// Serialize a device enrollment for [`Joined::restore`].
    ///
    /// The caller keeps the private key itself: only certificates, ids and the
    /// server's names are written.
    /// # Errors
    /// [`JoinError::Stored`] for a host enrollment or an identity with no leaf.
    pub fn to_stored(&self) -> Result<Vec<u8>, JoinError> {
        if self.mode != Mode::Device {
            return Err(JoinError::Stored);
        }
        let leaf = self.identity.chain.first().ok_or(JoinError::Stored)?;
        serde_json::to_vec(&StoredEnrolment {
            version: STORED_VERSION,
            host_id: self.host_id,
            certificate_der: B64.encode(leaf),
            ca_der: B64.encode(&self.ca),
            server_name: self.server_name.clone(),
            public_origin: self.public_origin.clone(),
            endpoint: self.endpoint,
        })
        .map_err(|_| JoinError::Stored)
    }

    /// Rebuild a device enrollment from [`Joined::to_stored`] with `signer`, the
    /// key its certificate was issued to.
    ///
    /// The certificate must still be valid now, chain to the stored CA as a
    /// client certificate and certify exactly this key, as the join reply had to.
    /// # Errors
    /// [`JoinError::Expired`] once the certificate's validity has ended, so the
    /// caller can say that a new join is due; [`JoinError::Stored`] for every
    /// other failed check.
    pub fn restore(stored: &[u8], signer: Arc<dyn IdentitySigner>) -> Result<Self, JoinError> {
        if stored.len() > MAX_STORED || signer.algorithm() != KeyAlgorithm::EcdsaP256Sha256 {
            return Err(JoinError::Stored);
        }
        let record: StoredEnrolment =
            serde_json::from_slice(stored).map_err(|_| JoinError::Stored)?;
        let decode = |text: &str| {
            B64.decode(text)
                .ok()
                .filter(|der| !der.is_empty() && der.len() <= MAX_CERTIFICATE)
                .map(CertificateDer::from)
                .ok_or(JoinError::Stored)
        };
        let leaf = decode(&record.certificate_der)?;
        let ca = decode(&record.ca_der)?;
        if record.version != STORED_VERSION
            || record.server_name.is_empty()
            || canonical_origin(&record.public_origin).ok().as_ref() != Some(&record.public_origin)
        {
            return Err(JoinError::Stored);
        }
        let (_, not_after) =
            crate::server_leaf_floor::validity_seconds(&leaf).map_err(|_| JoinError::Stored)?;
        let now = i64::try_from(UnixTime::now().as_secs()).map_err(|_| JoinError::Stored)?;
        if now >= not_after {
            return Err(JoinError::Expired);
        }
        let identity = checked_identity(leaf, &ca, signer).map_err(|_| JoinError::Stored)?;
        Ok(Self {
            host_id: record.host_id,
            mode: Mode::Device,
            identity,
            ca,
            server_name: record.server_name,
            public_origin: record.public_origin,
            endpoint: record.endpoint,
            https_notice: None,
        })
    }
}

/// A saved device enrollment's request to have the server retire it (#726): the
/// URL to POST to and the JSON body, signed by the enrollment's own key.
#[derive(Debug)]
pub struct RetirementRequest {
    /// `https://<public origin>/remote/local-retirement`.
    pub url: String,
    /// The [`crate::local_retirement::Request`] as JSON.
    pub body: Vec<u8>,
}

/// Build the signed request that asks the server to retire the device enrollment
/// in `stored` (what [`Joined::to_stored`] wrote), dated `signed_at` (UTC seconds).
///
/// This is how "Forget this device" proves which enrollment it means: only the key
/// the certificate was issued to can sign it, so a fresh join can never retire
/// another device that happens to share its name.
///
/// Unlike [`Joined::restore`], an expired certificate is accepted here. A phone
/// left alone for longer than a certificate lives must still be able to retire
/// itself; the request can only take access away, and the server still checks that
/// the certificate is one it issued to this device for this key. The leaf must
/// still chain to the stored CA (checked at its own start time) and certify the key.
/// # Errors
/// [`JoinError::Stored`] for a malformed record or a certificate that does not
/// belong to `signer`; [`JoinError::Key`] when the key cannot sign.
pub fn retirement_request(
    stored: &[u8],
    signer: Arc<dyn IdentitySigner>,
    signed_at: i64,
) -> Result<RetirementRequest, JoinError> {
    use crate::local_retirement::{PATH, Request, transcript};
    if stored.len() > MAX_STORED || signer.algorithm() != KeyAlgorithm::EcdsaP256Sha256 {
        return Err(JoinError::Stored);
    }
    let record: StoredEnrolment = serde_json::from_slice(stored).map_err(|_| JoinError::Stored)?;
    let decode = |text: &str| {
        B64.decode(text)
            .ok()
            .filter(|der| !der.is_empty() && der.len() <= MAX_CERTIFICATE)
            .map(CertificateDer::from)
            .ok_or(JoinError::Stored)
    };
    let leaf = decode(&record.certificate_der)?;
    let ca = decode(&record.ca_der)?;
    let origin = canonical_origin(&record.public_origin).map_err(|_| JoinError::Stored)?;
    if record.version != STORED_VERSION || origin != record.public_origin {
        return Err(JoinError::Stored);
    }
    // Check the chain at the leaf's own start, so expiry alone does not refuse it.
    let (not_before, _) =
        crate::server_leaf_floor::validity_seconds(&leaf).map_err(|_| JoinError::Stored)?;
    let start = u64::try_from(not_before).map_err(|_| JoinError::Stored)?;
    chains_to_at(
        &leaf,
        &ca,
        UnixTime::since_unix_epoch(Duration::from_secs(start)),
    )
    .map_err(|_| JoinError::Stored)?;
    let fingerprint: [u8; 32] = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &leaf)
        .as_ref()
        .try_into()
        .map_err(|_| JoinError::Stored)?;
    let identity = keyed_identity(leaf, signer).map_err(|_| JoinError::Stored)?;
    let mut request = Request {
        host_id: record.host_id,
        fingerprint,
        signed_at,
        signature: Vec::new(),
        unfinished: false,
    };
    request.signature = identity
        .signer
        .sign(&transcript(&request))
        .map_err(|_| JoinError::Key)?;
    Ok(RetirementRequest {
        url: format!("{origin}{PATH}"),
        body: serde_json::to_vec(&request).map_err(|_| JoinError::Stored)?,
    })
}

/// Accept `leaf` as this node's identity only if it chains to `ca` as a client
/// certificate and certifies `signer`'s key.
fn checked_identity(
    leaf: CertificateDer<'static>,
    ca: &CertificateDer<'static>,
    signer: Arc<dyn IdentitySigner>,
) -> Result<ClientIdentity, JoinError> {
    chains_to(&leaf, ca)?;
    keyed_identity(leaf, signer)
}

/// Pair `leaf` with `signer` only if the certificate certifies exactly that key.
fn keyed_identity(
    leaf: CertificateDer<'static>,
    signer: Arc<dyn IdentitySigner>,
) -> Result<ClientIdentity, JoinError> {
    let identity = ClientIdentity {
        chain: vec![leaf],
        signer,
    };
    // The key check must be definite: an identity whose key rustls cannot
    // compare with the certificate is refused here, unlike a TLS config.
    rustls::sign::CertifiedKey::new(
        identity.chain.clone(),
        Arc::new(crate::identity::signing_key(&identity.signer)),
    )
    .keys_match()
    .map_err(|_| JoinError::Reply)?;
    Ok(identity)
}

/// A checked invitation and the request body for it, waiting for the reply.
pub struct PreparedJoin {
    url: String,
    body: Zeroizing<Vec<u8>>,
    trust: HttpsTrust,
    ca: CertificateDer<'static>,
    host_id: uuid::Uuid,
    mode: Mode,
    server_name: String,
    public_origin: String,
    endpoint: Option<SocketAddr>,
    signer: Arc<dyn IdentitySigner>,
}

impl PreparedJoin {
    /// Check `invitation` for `signer`'s key and build the join request.
    ///
    /// The invitation's origin must be `https://host[:port]` with nothing
    /// else, its D168 server name present, its CA a certificate, and at most
    /// one HTTPS trust source. The mode must fit the key: P-256 only as a
    /// `device`, Ed25519 only as a host (the server enforces the same; the
    /// client refuses first so a mismatched key never spends an invitation).
    /// # Errors
    /// [`JoinError::Invitation`] for any of those; [`JoinError::Key`] when
    /// the request cannot be signed.
    pub fn new(
        invitation: JoinInvitation,
        signer: Arc<dyn IdentitySigner>,
    ) -> Result<Self, JoinError> {
        let device = invitation.mode == Mode::Device;
        if device != (signer.algorithm() == KeyAlgorithm::EcdsaP256Sha256) {
            return Err(JoinError::Invitation);
        }
        let (public_origin, server_name) = invitation_origin(&invitation)?;
        let decode = |value: &str| {
            B64.decode(value)
                .ok()
                .filter(|der| !der.is_empty() && der.len() <= MAX_CERTIFICATE)
                .map(CertificateDer::from)
                .ok_or(JoinError::Invitation)
        };
        let ca = decode(&invitation.ca_der)?;
        let trust = match (&invitation.https_der, invitation.https_system_roots) {
            (Some(pinned), false) => HttpsTrust::Pinned(decode(pinned)?),
            (None, true) => HttpsTrust::SystemRoots,
            // Exactly one HTTPS trust. Both is contradictory; neither
            // predates the rule that every server names its trust, and is
            // refused, never pinned to the CA (#1137).
            (Some(_), true) | (None, false) => return Err(JoinError::Invitation),
        };
        let csr = crate::csr::certification_request(signer.as_ref()).map_err(|_| JoinError::Key)?;
        let request = JoinRequest {
            host_id: invitation.host_id,
            mode: invitation.mode,
            token: invitation.token,
            csr_der: B64.encode(csr),
        };
        let body = Zeroizing::new(serde_json::to_vec(&request).map_err(|_| JoinError::Key)?);
        // The token lives on only in `body`, which is zeroed on drop.
        let mut token = request.token;
        zeroize::Zeroize::zeroize(&mut token);
        Ok(Self {
            url: format!("{public_origin}/remote/join"),
            body,
            trust,
            ca,
            host_id: invitation.host_id,
            mode: invitation.mode,
            server_name,
            public_origin,
            endpoint: invitation.endpoint,
            signer,
        })
    }

    /// The URL to POST to: `<public origin>/remote/join`.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The JSON body to POST (`Content-Type: application/json`). It holds the
    /// invitation's one-time token: never log it.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// How the HTTPS server must be trusted for this request.
    #[must_use]
    pub fn trust(&self) -> &HttpsTrust {
        &self.trust
    }

    /// Check the server's 200 reply `body` and return the new identity.
    ///
    /// The certificate must parse, verify as a TLS client certificate issued
    /// directly by the invited CA (rustls's own client verifier, the one the
    /// server's QUIC listener uses, so what passes here is what the server
    /// will admit) and name this signer's public key.
    /// # Errors
    /// [`JoinError::Reply`] for every failed check.
    pub fn finish(self, body: &[u8]) -> Result<Joined, JoinError> {
        if body.len() > MAX_RESPONSE {
            return Err(JoinError::Reply);
        }
        let response: JoinResponse = serde_json::from_slice(body).map_err(|_| JoinError::Reply)?;
        let leaf = B64
            .decode(&response.certificate_der)
            .ok()
            .filter(|der| !der.is_empty() && der.len() <= MAX_CERTIFICATE)
            .map(CertificateDer::from)
            .ok_or(JoinError::Reply)?;
        let identity = checked_identity(leaf, &self.ca, self.signer)?;
        Ok(Joined {
            host_id: self.host_id,
            mode: self.mode,
            identity,
            ca: self.ca,
            server_name: self.server_name,
            public_origin: self.public_origin,
            endpoint: self.endpoint,
            https_notice: None,
        })
    }
}

/// Redeem `invitation` with `signer`'s key over HTTPS and return the checked
/// identity, all within [`JOIN_DEADLINE`].
/// # Errors
/// [`JoinError::SystemRoots`] when the platform must make the request; the
/// refusals of [`PreparedJoin::new`] and [`PreparedJoin::finish`]; network
/// failures and non-200 statuses.
pub async fn join(
    invitation: JoinInvitation,
    signer: Arc<dyn IdentitySigner>,
) -> Result<Joined, JoinError> {
    let prepared = PreparedJoin::new(invitation, signer)?;
    let HttpsTrust::Pinned(root) = prepared.trust.clone() else {
        return Err(JoinError::SystemRoots);
    };
    let (body, https_notice) = tokio::time::timeout(
        JOIN_DEADLINE,
        post_pinned(&prepared.public_origin, &root, prepared.body()),
    )
    .await
    .map_err(|_| JoinError::Network(io::ErrorKind::TimedOut))??;
    let mut joined = prepared.finish(&body)?;
    joined.https_notice = https_notice;
    Ok(joined)
}

/// Verify `leaf` as a client certificate issued under `ca` alone, at the
/// current time. The server's leg-B listener admits a client with this same
/// verifier, so the check matches what the server will accept.
fn chains_to(leaf: &CertificateDer<'_>, ca: &CertificateDer<'static>) -> Result<(), JoinError> {
    chains_to_at(leaf, ca, UnixTime::now())
}

/// Verify `leaf` as a client certificate issued under `ca` at an explicit Unix
/// timestamp, classifying `NotValidYet` and `Expired` as clock-skew refusals (#669, J1449 P2-7).
fn chains_to_at(
    leaf: &CertificateDer<'_>,
    ca: &CertificateDer<'static>,
    now: UnixTime,
) -> Result<(), JoinError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.clone()).map_err(|_| JoinError::Reply)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|_| JoinError::Reply)?;
    verifier
        .verify_client_cert(leaf, &[], now)
        .map(|_| ())
        .map_err(|error| match error {
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidYet
                | rustls::CertificateError::NotValidYetContext { .. },
            ) => JoinError::Refused(JoinRefusalReason::CertificateNotYetValid),
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired | rustls::CertificateError::ExpiredContext { .. },
            ) => JoinError::Refused(JoinRefusalReason::CertificateExpired),
            _ => JoinError::Reply,
        })
}

/// Verify a DER client certificate against a DER CA at an explicit Unix second
/// using the exact rustls verifier used by the iPhone join client (#669, J1449 P2-6).
///
/// # Errors
/// Returns [`JoinError::Refused`] for `NotValidYet` or `Expired`, and [`JoinError::Reply`]
/// for any other chain failure.
pub fn verify_leaf_at(leaf_der: &[u8], ca_der: &[u8], unix_seconds: u64) -> Result<(), JoinError> {
    let leaf = CertificateDer::from(leaf_der);
    let ca = CertificateDer::from(ca_der.to_vec());
    chains_to_at(
        &leaf,
        &ca,
        UnixTime::since_unix_epoch(Duration::from_secs(unix_seconds)),
    )
}

/// POST `body` to `<origin>/remote/join` over TLS 1.3 trusting only `root`,
/// and return the bounded 200 reply and the negotiated HTTPS notice.
async fn post_pinned(
    origin: &str,
    root: &CertificateDer<'static>,
    body: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, Option<&'static str>), JoinError> {
    use http_body_util::BodyExt;
    let network = |kind: io::ErrorKind| JoinError::Network(kind);
    let (host, port) = origin_host_port(origin)?;
    let connector = public_https::pinned(root.clone(), false).map_err(|_| JoinError::Invitation)?;
    let socket = tokio::net::TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|error| network(error.kind()))?;
    socket
        .set_nodelay(true)
        .map_err(|error| network(error.kind()))?;
    let stream = public_https::connect(&connector, &host, socket)
        .await
        .map_err(|error| network(error.kind()))?;
    let https_notice = public_https::notice(stream.get_ref().1);
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .map_err(|_| network(io::ErrorKind::ConnectionAborted))?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let authority = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let request = hyper::Request::builder()
        .method("POST")
        .uri("/remote/join")
        .header(hyper::header::HOST, authority)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(http_body_util::Full::new(bytes::Bytes::copy_from_slice(
            body,
        )))
        .map_err(|_| JoinError::Invitation)?;
    let result = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| network(io::ErrorKind::ConnectionAborted))?;
        let status = response.status();
        if status != hyper::StatusCode::OK {
            if let Some(reason) = response
                .headers()
                .get(JOIN_REASON_HEADER)
                .and_then(|value| value.to_str().ok())
                .and_then(JoinRefusalReason::parse)
            {
                return Err(JoinError::Refused(reason));
            }
            return Err(JoinError::Status(status.as_u16()));
        }
        let bytes = http_body_util::Limited::new(response.into_body(), MAX_RESPONSE)
            .collect()
            .await
            .map_err(|_| JoinError::Reply)?
            .to_bytes();
        Ok((Zeroizing::new(bytes.to_vec()), https_notice))
    }
    .await;
    driver.abort();
    result
}

/// The invitation's canonical public origin and the name its server leaf is
/// verified against. Both must be present: an invitation without a public
/// origin predates origin enrollment and is refused, never read as
/// `https://<server name>` (#1137).
fn invitation_origin(invitation: &JoinInvitation) -> Result<(String, String), JoinError> {
    if invitation.public_origin.is_empty() || invitation.server_name.is_empty() {
        return Err(JoinError::Invitation);
    }
    Ok((
        canonical_origin(&invitation.public_origin)?,
        invitation.server_name.clone(),
    ))
}

/// Parse `value` as an `https` origin with no credentials, path, query or
/// fragment, and return it in its canonical serialization.
fn canonical_origin(value: &str) -> Result<String, JoinError> {
    let parsed = url::Url::parse(value).map_err(|_| JoinError::Invitation)?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(JoinError::Invitation);
    }
    Ok(parsed.origin().ascii_serialization())
}

/// The host (without IPv6 brackets) and port of a canonical `https` origin.
fn origin_host_port(origin: &str) -> Result<(String, u16), JoinError> {
    let parsed = url::Url::parse(origin).map_err(|_| JoinError::Invitation)?;
    let host = match parsed.host().ok_or(JoinError::Invitation)? {
        url::Host::Ipv6(address) => address.to_string(),
        host => host.to_string(),
    };
    let port = parsed
        .port_or_known_default()
        .ok_or(JoinError::Invitation)?;
    Ok((host, port))
}

/// Tests for the invitation checks, which need no server.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{Ed25519Pkcs8, SoftwareP256};

    /// A device invitation for `origin`, with a placeholder CA that is also its HTTPS pin.
    fn invitation(origin: &str, mode: Mode) -> JoinInvitation {
        serde_json::from_value(serde_json::json!({
            "host_id": uuid::Uuid::nil(),
            "mode": mode.as_str(),
            "execution_uid": 0,
            "public_origin": origin,
            "token": "t",
            "ca_der": B64.encode([0x30, 0x03, 0x02, 0x01, 0x00]),
            "https_der": B64.encode([0x30, 0x03, 0x02, 0x01, 0x00]),
            "server_name": "infraternal.example.test",
        }))
        .unwrap()
    }

    /// A P-256 device signer.
    fn device() -> Arc<dyn IdentitySigner> {
        Arc::new(SoftwareP256::generate().unwrap())
    }

    /// A clean origin is accepted and the URL is built from it.
    #[test]
    fn a_device_invitation_builds_the_join_url() {
        let prepared = PreparedJoin::new(
            invitation("https://Example.test:8443", Mode::Device),
            device(),
        )
        .unwrap();
        assert_eq!(prepared.url(), "https://example.test:8443/remote/join");
        let body: serde_json::Value = serde_json::from_slice(prepared.body()).unwrap();
        assert_eq!(body["mode"], "device");
        assert!(matches!(prepared.trust(), HttpsTrust::Pinned(_)));
    }

    /// An invitation that names neither an HTTPS pin nor system roots is
    /// refused, never pinned to its CA (#1137); with its pin it prepares.
    #[test]
    fn an_invitation_naming_no_https_trust_is_refused() {
        let pinned = invitation("https://example.test", Mode::Device);
        assert!(PreparedJoin::new(pinned.clone(), device()).is_ok());
        let mut neither = pinned;
        neither.https_der = None;
        assert_eq!(
            PreparedJoin::new(neither, device()).err(),
            Some(JoinError::Invitation)
        );
    }

    /// An invitation without a public origin is refused, never read as
    /// `https://<server name>` (#1137); so is one without a server name.
    #[test]
    fn an_invitation_without_a_public_origin_is_refused() {
        let mut none = invitation("https://example.test", Mode::Device);
        none.public_origin = String::new();
        assert_eq!(
            PreparedJoin::new(none, device()).err(),
            Some(JoinError::Invitation)
        );
        let mut nameless = invitation("https://example.test", Mode::Device);
        nameless.server_name = String::new();
        assert_eq!(
            PreparedJoin::new(nameless, device()).err(),
            Some(JoinError::Invitation)
        );
    }

    /// Non-origin URLs, plain HTTP and credentials are refused.
    #[test]
    fn non_origin_urls_are_refused() {
        for origin in [
            "http://example.test",
            "https://example.test/path",
            "https://user@example.test",
            "https://example.test/?q",
            "https://example.test/#f",
            "not a url",
        ] {
            assert_eq!(
                PreparedJoin::new(invitation(origin, Mode::Device), device()).err(),
                Some(JoinError::Invitation),
                "{origin}"
            );
        }
    }

    /// P-256 joins only as a device, Ed25519 only as a host.
    #[test]
    fn the_key_must_fit_the_mode() {
        assert_eq!(
            PreparedJoin::new(invitation("https://example.test", Mode::Rootless), device()).err(),
            Some(JoinError::Invitation)
        );
        let random = aws_lc_rs::rand::SystemRandom::new();
        let document = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&random).unwrap();
        let host: Arc<dyn IdentitySigner> =
            Arc::new(Ed25519Pkcs8::from_pkcs8(document.as_ref()).unwrap());
        assert_eq!(
            PreparedJoin::new(invitation("https://example.test", Mode::Device), host).err(),
            Some(JoinError::Invitation)
        );
    }

    /// Public-roots servers need the platform's request; pinning both a
    /// certificate and public roots is refused.
    #[tokio::test]
    async fn system_roots_are_left_to_the_platform() {
        let mut public = invitation("https://example.test", Mode::Device);
        // The helper pins its CA; a public-roots invitation carries no pin.
        public.https_der = None;
        public.https_system_roots = true;
        assert_eq!(
            join(public.clone(), device()).await.err(),
            Some(JoinError::SystemRoots)
        );
        public.https_der = Some(public.ca_der.clone());
        assert_eq!(
            PreparedJoin::new(public, device()).err(),
            Some(JoinError::Invitation)
        );
    }

    /// A reply that is not a certificate from the invited CA is refused.
    #[test]
    fn unverifiable_replies_are_refused() {
        let prepared =
            PreparedJoin::new(invitation("https://example.test", Mode::Device), device()).unwrap();
        let reply = serde_json::json!({
            "certificate_der": B64.encode([0x30, 0x00]),
            "execution_uid": 0,
        });
        assert_eq!(
            prepared.finish(&serde_json::to_vec(&reply).unwrap()).err(),
            Some(JoinError::Reply)
        );
    }

    /// #669 (J1449 P2-7): `JoinError::Refused` surfaces stable refusal reasons in plain words.
    #[test]
    fn join_error_refused_formats_plain_words() {
        let skew = JoinError::Refused(JoinRefusalReason::CertificateNotYetValid);
        assert!(skew.to_string().contains("certificate_not_yet_valid"));
        assert!(skew.to_string().contains("clock"));
        let locked = JoinError::Refused(JoinRefusalReason::CaLocked);
        assert!(locked.to_string().contains("ca_locked"));
    }
}
