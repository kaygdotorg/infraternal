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
    remote_tls::{Carrier, Identity, TcpTls},
};
use infraternal_link::transport::Receive;
use infraternal_plugin_api::channel::Channel;
use infraternal_protocol::{Frame, encode_frame_into};
use openssl::{
    pkey::{PKey, Private},
    ssl::{
        AlpnError, SslAcceptor, SslConnector, SslMethod, SslRef, SslVerifyMode, SslVersion,
        select_next_proto,
    },
    x509::{GeneralNameRef, X509, X509PurposeId, X509VerifyResult, store::X509StoreBuilder},
};
use serde::{Deserialize, Serialize};
use std::{io, net::SocketAddr, pin::Pin, time::Duration};
use uuid::Uuid;

/// The TCP port of a node's service listener, on its mesh addresses.
pub const PORT: u16 = 7445;
/// The one call that admits a connection.
pub const ADMIT_ACTION: &str = "node.admit";
/// The call id of the admit call and its reply.
pub const ADMIT_CALL: u32 = 1;
/// The longest TLS handshake plus first frame.
pub const ADMISSION_TIME: Duration = Duration::from_secs(5);
/// The ALPN protocol list: one entry, `infraternal/node/1`.
const ALPN: &[u8] = b"\x12infraternal/node/1";
/// The negotiated protocol name.
const PROTOCOL: &[u8] = b"infraternal/node/1";
/// The TLS exporter label of the client's proof.
const EXPORTER: &str = "EXPORTER-infraternal-node-v1";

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
pub fn acceptor(identity: &Identity) -> io::Result<SslAcceptor> {
    let mut config =
        SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).map_err(|_| denied())?;
    config
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|_| denied())?;
    config
        .set_certificate(&identity.certificate)
        .map_err(|_| denied())?;
    config
        .set_private_key(&identity.key)
        .map_err(|_| denied())?;
    config.check_private_key().map_err(|_| denied())?;
    config.set_verify(SslVerifyMode::NONE);
    config.set_alpn_select_callback(|_, offered| {
        select_next_proto(ALPN, offered).ok_or(AlpnError::ALERT_FATAL)
    });
    Ok(config.build())
}

/// The 32 bytes both ends of this connection derive, which the client signs.
fn exporter(ssl: &SslRef) -> io::Result<[u8; 32]> {
    let mut material = [0; 32];
    ssl.export_keying_material(&mut material, EXPORTER, Some(b""))
        .map_err(|_| denied())?;
    Ok(material)
}

/// Run the node's side of the handshake on an accepted socket. Returns the
/// channel and the exporter value the client's proof must sign. The caller
/// bounds the time.
///
/// # Errors
/// Refuses a failed handshake or a peer that did not select the protocol.
pub async fn accept(
    socket: tokio::net::TcpStream,
    config: &SslAcceptor,
) -> io::Result<(Native, [u8; 32])> {
    socket.set_nodelay(true)?;
    #[cfg(feature = "agent")]
    crate::remote_tls::bound_silence(&socket)?;
    let ssl = openssl::ssl::Ssl::new(config.context()).map_err(|_| denied())?;
    let mut stream =
        tokio_openssl::SslStream::new(ssl, Carrier::Tcp(socket)).map_err(|_| denied())?;
    Pin::new(&mut stream).accept().await.map_err(|_| denied())?;
    if stream.ssl().selected_alpn_protocol() != Some(PROTOCOL) {
        return Err(denied());
    }
    let material = exporter(stream.ssl())?;
    Ok((
        Native {
            tls: crate::remote_tls::channel(stream),
            writer: 0,
        },
        material,
    ))
}

/// The client's TLS settings: only `roots` are trusted.
fn connector(roots: &[X509]) -> io::Result<SslConnector> {
    if roots.is_empty() || roots.len() > 16 {
        return Err(denied());
    }
    let mut config = SslConnector::builder(SslMethod::tls_client()).map_err(|_| denied())?;
    config
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|_| denied())?;
    let mut trust = X509StoreBuilder::new().map_err(|_| denied())?;
    for root in roots {
        trust.add_cert(root.clone()).map_err(|_| denied())?;
    }
    config.set_cert_store(trust.build());
    config.set_verify_depth(2);
    config.set_verify(SslVerifyMode::PEER);
    config.set_alpn_protos(ALPN).map_err(|_| denied())?;
    Ok(config.build())
}

/// Connect to the node `host` at `address` and verify it is that node.
///
/// Host certificates are issued for client authentication (they are the node's
/// leg-B identity), so the chain is verified without a TLS purpose and the
/// node's name, `urn:infraternal:host:<host>`, is required instead.
///
/// # Errors
/// Reports connection failures, and refuses any certificate that does not chain
/// to `roots` and name exactly `host`.
pub async fn connect(
    address: SocketAddr,
    host: Uuid,
    roots: &[X509],
) -> io::Result<(Native, [u8; 32])> {
    let socket = tokio::time::timeout(ADMISSION_TIME, tokio::net::TcpStream::connect(address))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    socket.set_nodelay(true)?;
    #[cfg(feature = "agent")]
    crate::remote_tls::bound_silence(&socket)?;
    let mut ssl = connector(roots)?
        .configure()
        .map_err(|_| denied())?
        .verify_hostname(false)
        .use_server_name_indication(false)
        .into_ssl("")
        .map_err(|_| denied())?;
    ssl.param_mut()
        .set_purpose(X509PurposeId::ANY)
        .map_err(|_| denied())?;
    let mut stream =
        tokio_openssl::SslStream::new(ssl, Carrier::Tcp(socket)).map_err(|_| denied())?;
    tokio::time::timeout(ADMISSION_TIME, Pin::new(&mut stream).connect())
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
        .map_err(|_| denied())?;
    let named = stream
        .ssl()
        .peer_certificate()
        .and_then(|peer| peer.subject_alt_names())
        .is_some_and(|names| {
            names.len() == 1
                && names.get(0).and_then(GeneralNameRef::uri)
                    == Some(format!("urn:infraternal:host:{host}").as_str())
        });
    if stream.ssl().verify_result() != X509VerifyResult::OK
        || stream.ssl().selected_alpn_protocol() != Some(PROTOCOL)
        || !named
    {
        return Err(denied());
    }
    let material = exporter(stream.ssl())?;
    Ok((
        Native {
            tls: crate::remote_tls::channel(stream),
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
