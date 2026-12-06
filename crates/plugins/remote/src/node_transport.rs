//! The TLS connection to a node's service listener, and a client for it [D416], #580.
//!
//! The contract is contracts/node-service.md §3. The node presents its own
//! host certificate; the client checks that it chains to the machine CA and
//! names exactly the node the permission is for, so keystrokes never reach
//! another machine even if the client's mesh route is wrong. The client sends no
//! certificate: it admits itself with a [permission](crate::node_permission)
//! and a signature over this connection's exported keying material.
//!
//! After admission one connection carries one service's frames without the mux
//! envelope ([`Native`]), as a native leg-B stream does. The admission is the
//! same for every service; the request and the reply inside it belong to the
//! service the permission names.

use crate::{
    node_permission,
    remote_tls::{self, Carrier, Identity, ServerConfig, TcpTls},
};
use infraternal_link::transport::Receive;
use infraternal_plugin_api::{channel::Channel, tls_hybrid};
use infraternal_protocol::{Frame, encode_frame_into};
use openssl::{
    pkey::{PKey, Private},
    stack::Stack,
    x509::{
        GeneralNameRef, X509, X509PurposeId, X509StoreContext,
        store::{X509Store, X509StoreBuilder},
        verify::X509VerifyParam,
    },
};
use rustls::{
    CertificateError, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::WebPkiSupportedAlgorithms,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use serde::{Deserialize, Serialize};
use std::{fmt, io, net::SocketAddr, sync::Arc, time::Duration};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

/// The TCP port of a node's service listener, on its mesh addresses.
pub const PORT: u16 = 7445;
/// The one call that admits a connection.
pub const ADMIT_ACTION: &str = "node.admit";
/// The call id of the admit call and its reply.
pub const ADMIT_CALL: u32 = 1;
/// The longest TLS handshake plus first frame.
pub const ADMISSION_TIME: Duration = Duration::from_secs(5);
/// The negotiated protocol name.
const PROTOCOL: &[u8] = b"infraternal/node/1";
/// The TLS exporter label of the client's proof.
const EXPORTER: &[u8] = b"EXPORTER-infraternal-node-v1";

/// What the client sends to be admitted.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admit {
    /// The coordinator's permission, hexadecimal.
    pub permission: String,
    /// The client key's signature over this connection, hexadecimal.
    pub proof: String,
    /// What the permitted service needs to start, such as a new terminal's size.
    #[serde(default)]
    pub request: serde_json::Value,
}

/// A node connection after the handshake, as a native leg-B channel: raw frames
/// for one service, reporting the stream id `writer` (a terminal's shim writer).
pub struct Native {
    /// The TLS channel under the frames.
    tls: TcpTls,
    /// The stream id the channel reports; for a terminal, its shim writer identity.
    writer: u32,
}

impl Native {
    /// Report `writer` as this channel's native stream id.
    pub fn bind(&mut self, writer: u32) {
        self.writer = writer;
    }
}

impl Channel for Native {
    fn native_stream_id(&self) -> Option<u32> {
        Some(self.writer)
    }
    fn frame_timeout(&self) -> Option<Duration> {
        self.tls.frame_timeout()
    }
    fn retire(&self) {
        self.tls.retire();
    }
    async fn read(&self, bytes: &mut [u8]) -> io::Result<usize> {
        self.tls.read(bytes).await
    }
    async fn write(&self, bytes: &[u8]) -> io::Result<()> {
        self.tls.write(bytes).await
    }
}

/// A fixed refusal; handshake details are never part of an error.
fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "node connection refused")
}

/// The node's TLS settings for its current host certificate.
///
/// # Errors
/// Refuses a certificate and key that do not belong together.
pub fn acceptor(identity: &Identity) -> io::Result<ServerConfig> {
    let mut config = rustls::ServerConfig::builder_with_provider(tls_hybrid::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| denied())?
        .with_no_client_auth()
        .with_cert_resolver(remote_tls::certified_identity(identity)?);
    config.alpn_protocols = vec![PROTOCOL.to_vec()];
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// Run the node's side of the handshake on an accepted socket. Returns the
/// channel and the exporter value the client's proof must sign. The caller
/// bounds the time.
/// # Errors
/// Refuses a failed handshake or a peer that did not select the protocol.
pub async fn accept(
    socket: tokio::net::TcpStream,
    config: &ServerConfig,
) -> io::Result<(Native, [u8; 32])> {
    socket.set_nodelay(true)?;
    #[cfg(feature = "agent")]
    remote_tls::bound_silence(&socket);
    let stream = TlsAcceptor::from(Arc::clone(config))
        .accept(Carrier::Tcp(socket))
        .await
        .map_err(remote_tls::handshake_failure)?;
    let (_, connection) = stream.get_ref();
    if connection.alpn_protocol() != Some(PROTOCOL) {
        return Err(denied());
    }
    let material = connection
        .export_keying_material([0; 32], EXPORTER, Some(b""))
        .map_err(|_| denied())?;
    Ok((
        Native {
            tls: remote_tls::channel(stream.into()),
            writer: 0,
        },
        material,
    ))
}

/// The node presents its client-auth certificate. Verify its pinned CA chain
/// for any purpose, then bind it to the exact node URI before any admission.
struct NodeVerifier {
    roots: X509Store,
    uri: String,
    signatures: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for NodeVerifier {
    fn fmt(&self, debug: &mut fmt::Formatter<'_>) -> fmt::Result {
        debug.debug_struct("NodeVerifier").finish_non_exhaustive()
    }
}

impl ServerCertVerifier for NodeVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let refused = |_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding);
        let leaf = X509::from_der(leaf.as_ref()).map_err(refused)?;
        let named = leaf.subject_alt_names().is_some_and(|names| {
            names.len() == 1
                && names.get(0).and_then(GeneralNameRef::uri) == Some(self.uri.as_str())
        });
        if !named || intermediates.len() > 2 {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        let mut chain = Stack::new().map_err(refused)?;
        for certificate in intermediates {
            chain
                .push(X509::from_der(certificate.as_ref()).map_err(refused)?)
                .map_err(refused)?;
        }
        let trusted = X509StoreContext::new()
            .and_then(|mut context| {
                context.init(
                    &self.roots,
                    &leaf,
                    &chain,
                    openssl::x509::X509StoreContextRef::verify_cert,
                )
            })
            .map_err(refused)?;
        if !trusted {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        leaf: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, leaf, signature, &self.signatures)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        leaf: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, leaf, signature, &self.signatures)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signatures.supported_schemes()
    }
}

/// The client's TLS settings: trust only the supplied roots and exact node URI.
fn connector(host: Uuid, roots: &[X509]) -> io::Result<TlsConnector> {
    if roots.is_empty() || roots.len() > 16 {
        return Err(denied());
    }
    let mut trust = X509StoreBuilder::new().map_err(|_| denied())?;
    let mut parameters = X509VerifyParam::new().map_err(|_| denied())?;
    parameters.set_depth(2);
    parameters
        .set_purpose(X509PurposeId::ANY)
        .map_err(|_| denied())?;
    trust.set_param(&parameters).map_err(|_| denied())?;
    for root in roots {
        trust.add_cert(root.clone()).map_err(|_| denied())?;
    }
    let provider = tls_hybrid::provider();
    let verifier = NodeVerifier {
        roots: trust.build(),
        uri: format!("urn:infraternal:host:{host}"),
        signatures: provider.signature_verification_algorithms,
    };
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| denied())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![PROTOCOL.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Connect to the node `host` at `address` and verify it is that node.
///
/// Host certificates are issued for client authentication. The client checks
/// the pinned CA chain and requires the exact node URI from the permission.
/// # Errors
/// Reports connection failures or refuses a failed identity or TLS handshake.
pub async fn connect(
    address: SocketAddr,
    host: Uuid,
    roots: &[X509],
) -> io::Result<(Native, [u8; 32])> {
    let socket = remote_tls::dial_socket(address).await?;
    let connector = connector(host, roots)?;
    let stream = tokio::time::timeout(
        ADMISSION_TIME,
        connector.connect(address.ip().into(), Carrier::Tcp(socket)),
    )
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    .map_err(remote_tls::handshake_failure)?;
    let (_, connection) = stream.get_ref();
    if connection.alpn_protocol() != Some(PROTOCOL) {
        return Err(denied());
    }
    let material = connection
        .export_keying_material([0; 32], EXPORTER, Some(b""))
        .map_err(|_| denied())?;
    Ok((
        Native {
            tls: remote_tls::channel(stream.into()),
            writer: 1,
        },
        material,
    ))
}

/// One admitted node connection, from the client's side.
///
/// Speak the service's frames with [`Client::send`] and [`Client::receive`]. A
/// terminal client sends `AttachTerm`, then the ordinary terminal frames, and
/// gives output credit as on the server path.
pub struct Client {
    /// The node connection.
    channel: Native,
    /// The frame reader's retained buffer.
    reader: Receive,
    /// The reused encode buffer.
    buffer: Vec<u8>,
}

impl Client {
    /// Connect to `host` at `address` and present `permission`, proving
    /// possession of `key` and asking the service for `request`. `early`, when
    /// given, is sent in the same flight as the admission, so attaching to a
    /// known terminal costs no extra round trip. Returns the client and the
    /// service's JSON reply.
    ///
    /// # Errors
    /// Reports connection and TLS failures; a node that refuses closes the
    /// connection, which surfaces as an end of stream.
    pub async fn admit(
        address: SocketAddr,
        host: Uuid,
        roots: &[X509],
        permission: &[u8],
        key: &PKey<Private>,
        request: serde_json::Value,
        early: Option<&Frame<'_>>,
    ) -> io::Result<(Self, serde_json::Value)> {
        let (channel, material) = connect(address, host, roots).await?;
        let proof = node_permission::prove(key, &material, permission).map_err(|_| denied())?;
        let admit = serde_json::to_vec(&Admit {
            permission: format!("{:x}", base16ct::HexDisplay(permission)),
            proof: format!("{:x}", base16ct::HexDisplay(&proof)),
            request,
        })
        .map_err(|_| denied())?;
        let mut client = Self {
            channel,
            reader: Receive::default(),
            buffer: Vec::new(),
        };
        client
            .send(&Frame::Call {
                call_id: ADMIT_CALL,
                action_id: ADMIT_ACTION,
                input_json: &admit,
            })
            .await?;
        if let Some(early) = early {
            client.send(early).await?;
        }
        let reply = match client.receive().await? {
            Frame::Result {
                call_id: ADMIT_CALL,
                ok: true,
                json,
            } => serde_json::from_slice(json).map_err(|_| denied())?,
            _ => return Err(denied()),
        };
        Ok((client, reply))
    }

    /// Send one frame.
    ///
    /// # Errors
    /// Reports an unencodable frame or a closed connection.
    pub async fn send(&mut self, frame: &Frame<'_>) -> io::Result<()> {
        encode_frame_into(frame, &mut self.buffer).map_err(io::Error::other)?;
        self.channel.write(&self.buffer).await
    }

    /// Wait for the node's next frame. Cancelling is safe between frames.
    ///
    /// # Errors
    /// Reports a closed or misbehaving connection.
    pub async fn receive(&mut self) -> io::Result<Frame<'_>> {
        Ok(self.reader.next(&self.channel).await?.frame)
    }
}

/// Tests of the node TLS connection.
#[cfg(test)]
#[path = "node_transport_tests.rs"]
mod tests;
