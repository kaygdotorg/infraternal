//! Carries relay control and datagrams over one mutual TLS byte stream [313,402].
//!
//! A three-byte envelope distinguishes datagrams from control frames and bounds the
//! payload before allocation. The bytes inside the envelope match the QUIC protocol.

use crate::{tls, wire};
use bytes::Bytes;
use std::{future::Future, io, pin::Pin, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, watch},
};

/// Maximum framed packet, including the link ID. This covers the loopback shim packet limit
/// and allows a TCP node to receive a maximum-sized packet from a QUIC sender.
pub const DATAGRAM_MAX: usize = 1504;

/// Conservative sending budget when the peer's side may still be on a minimum-MTU QUIC leg.
pub const SEND_DATAGRAM_MAX: usize = 1152;

/// Per-direction packet queue. When full, drop datagrams as on a congested UDP leg.
pub(crate) const DATAGRAM_QUEUE: usize = 64;

/// Per-connection control queue. A connection that stops reading its notices is closed.
pub(crate) const CONTROL_QUEUE: usize = 64;

/// An HTTPS upgrade or any other ordered carrier for inner mutual TLS.
pub trait Carrier: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Carrier for T {}

/// Pending connection to the HTTPS carrier, before its inner relay TLS starts.
type OpenFuture = Pin<Box<dyn Future<Output = io::Result<Box<dyn Carrier>>> + Send>>;

/// Open the public WebSocket for the enrolled server. The returned carrier has no relay data yet.
pub type OpenCarrier = Arc<dyn Fn() -> OpenFuture + Send + Sync>;

/// The stream envelope carrying either control bytes or an unchanged relay datagram.
pub(crate) enum Frame {
    /// A link request or notice.
    Control(Bytes),
    /// A link ID followed by ciphertext.
    Datagram(Bytes),
}

impl Frame {
    /// Write a bounded frame and flush it to the carrier.
    pub(crate) async fn write(self, writer: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        let (kind, bytes) = match self {
            Self::Control(bytes) => (0, bytes),
            Self::Datagram(bytes) => (1, bytes),
        };
        let len = u16::try_from(bytes.len()).map_err(io::Error::other)?;
        let [high, low] = len.to_be_bytes();
        let mut record = [0; DATAGRAM_MAX + 3];
        if bytes.len() > DATAGRAM_MAX {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        record[..3].copy_from_slice(&[kind, high, low]);
        record[3..3 + bytes.len()].copy_from_slice(&bytes);
        writer.write_all(&record[..3 + bytes.len()]).await?;
        writer.flush().await
    }

    /// Read a complete frame, rejecting unknown kinds and lengths before allocating a payload.
    pub(crate) async fn read(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        let mut header = [0; 3];
        reader.read_exact(&mut header).await?;
        let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
        let make = match header[0] {
            0 if (1..=wire::MAX_MESSAGE).contains(&len) => Self::Control,
            1 if (wire::HEADER + 1..=DATAGRAM_MAX).contains(&len) => Self::Datagram,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        let mut payload = vec![0; len];
        reader.read_exact(&mut payload).await?;
        Ok(make(payload.into()))
    }
}

/// One authenticated fallback connection. Its dedicated driver owns both TLS halves.
pub struct Client {
    control: mpsc::Sender<wire::Request>,
    datagrams: mpsc::Sender<Bytes>,
    incoming: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    closed: watch::Sender<bool>,
}

impl Client {
    /// Open the carrier and verify the same relay leaf that the QUIC client requires.
    /// # Errors
    /// Returns the carrier, authentication, framing or deadline error.
    pub async fn connect(
        open: &OpenCarrier,
        credentials: tls::Credentials,
        relay_name: &str,
        deadline: Duration,
    ) -> io::Result<(Self, mpsc::Receiver<wire::Notice>)> {
        Self::connect_with_signer(open, credentials.try_into()?, relay_name, deadline).await
    }

    /// Open the HTTPS relay and authenticate using a host or device signer.
    ///
    /// # Errors
    /// Returns the carrier, authentication, framing or deadline error.
    pub async fn connect_with_signer(
        open: &OpenCarrier,
        credentials: tls::ClientCredentials,
        relay_name: &str,
        deadline: Duration,
    ) -> io::Result<(Self, mpsc::Receiver<wire::Notice>)> {
        let config = tls::stream_client_config(credentials)?;
        let name = rustls::pki_types::ServerName::try_from(relay_name.to_owned())
            .map_err(io::Error::other)?;
        let stream = tokio::time::timeout(deadline, async {
            let carrier = open().await?;
            let mut stream = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(name, carrier)
                .await?;
            if stream.get_ref().1.alpn_protocol() != Some(tls::ALPN) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            stream.write_all(&tls::HELLO).await?;
            stream.flush().await?;
            // Wait for registration, so a refused or saturated relay cannot look like
            // a healthy connection and cause the node to reconnect without backoff.
            let mut hello = [0; 4];
            stream.read_exact(&mut hello).await?;
            if hello != tls::HELLO {
                return Err(io::ErrorKind::InvalidData.into());
            }
            io::Result::Ok(stream)
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
        Ok(Self::start(stream))
    }

    /// Open a carrier into the relay role of this same process (see
    /// `StreamAcceptor::serve_own_node`) and wait for its reply to the HELLO. There is no inner
    /// TLS: the carrier is an in-memory pipe whose far end the relay owns, so nothing on it
    /// can be read or forged from outside the process.
    /// # Errors
    /// Returns the carrier, framing or deadline error.
    pub async fn connect_own_relay(
        open: &OpenCarrier,
        deadline: Duration,
    ) -> io::Result<(Self, mpsc::Receiver<wire::Notice>)> {
        let stream = tokio::time::timeout(deadline, async {
            let mut stream = open().await?;
            stream.write_all(&tls::HELLO).await?;
            stream.flush().await?;
            let mut hello = [0; 4];
            stream.read_exact(&mut hello).await?;
            if hello != tls::HELLO {
                return Err(io::ErrorKind::InvalidData.into());
            }
            io::Result::Ok(stream)
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
        Ok(Self::start(stream))
    }

    /// Start bounded, independent send and receive lanes after the server admits this host.
    fn start(
        stream: impl AsyncRead + AsyncWrite + Send + 'static,
    ) -> (Self, mpsc::Receiver<wire::Notice>) {
        let (control, mut requests) = mpsc::channel::<wire::Request>(CONTROL_QUEUE);
        let (datagrams, mut outgoing) = mpsc::channel(DATAGRAM_QUEUE);
        let (deliver, incoming) = mpsc::channel(DATAGRAM_QUEUE);
        let (notify, notices) = mpsc::channel(CONTROL_QUEUE);
        let (closed, mut closing) = watch::channel(false);
        let (mut reader, mut writer) = tokio::io::split(stream);
        tokio::spawn(async move {
            let read = async {
                while let Ok(frame) = Frame::read(&mut reader).await {
                    match frame {
                        Frame::Control(bytes) => {
                            let Some(notice) = wire::Notice::decode(bytes[0], &bytes[1..]) else {
                                break;
                            };
                            if notify.try_send(notice).is_err() {
                                break;
                            }
                        }
                        Frame::Datagram(bytes) => {
                            let _ = deliver.try_send(bytes);
                        }
                    }
                }
            };
            let write = async {
                loop {
                    let frame = tokio::select! {
                        biased;
                        request = requests.recv() => {
                            let Some(request) = request else { break };
                            Frame::Control(Bytes::copy_from_slice(&request.encode()))
                        }
                        packet = outgoing.recv() => {
                            let Some(packet) = packet else { break };
                            Frame::Datagram(packet)
                        }
                    };
                    if frame.write(&mut writer).await.is_err() {
                        break;
                    }
                }
            };
            tokio::select! {
                () = read => {}
                () = write => {}
                _ = closing.changed() => {}
            }
            drop(reader);
            drop(writer);
            drop(closing);
        });
        (
            Self {
                control,
                datagrams,
                incoming: tokio::sync::Mutex::new(incoming),
                closed,
            },
            notices,
        )
    }

    /// Queue a link request. A full control lane closes the connection so callers can retry.
    /// # Errors
    /// Returns an error if the queue is full or closed.
    pub fn send(&self, request: wire::Request) -> io::Result<()> {
        self.control.try_send(request).map_err(|_| {
            self.close();
            io::ErrorKind::BrokenPipe.into()
        })
    }

    /// Enqueue ciphertext, dropping datagrams when the queue cannot take them.
    ///
    /// A full queue drops the datagram and still returns `Ok`, as a congested UDP leg (and
    /// QUIC's own datagram buffer) would: the caller's `unlinked` counter is for a path that
    /// is gone, not one that is busy (J1399 nit).
    /// # Errors
    /// Reports an oversized datagram or a closed connection.
    pub fn send_datagram(&self, payload: Bytes) -> Result<(), quinn::SendDatagramError> {
        if payload.len() > SEND_DATAGRAM_MAX {
            return Err(quinn::SendDatagramError::TooLarge);
        }
        match self.datagrams.try_send(payload) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(
                quinn::SendDatagramError::ConnectionLost(quinn::ConnectionError::LocallyClosed),
            ),
        }
    }

    /// Read the next datagram, or report EOF after the driver closes.
    /// # Errors
    /// Returns an error after the connection closes.
    pub async fn read_datagram(&self) -> io::Result<Bytes> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or(io::ErrorKind::UnexpectedEof.into())
    }

    /// Stop the driver and release its queues.
    pub fn close(&self) {
        self.closed.send_replace(true);
    }

    /// Wait for the driver to drop both halves of the transport after close.
    pub async fn wait_closed(&self) {
        self.closed.closed().await;
    }
}

/// The private Unix-socket link between the app's HTTPS entrance and the relay role.
///
/// The HTTPS process only sees inner TLS ciphertext, so on its own it cannot tell when a
/// client has proved its host leaf. Until then it must hold that client's per-source and
/// proof capacity, and cap what the client may send. To let it release that capacity as
/// soon as the relay admits the host (not after the whole proof deadline), the role frames
/// its bytes toward the entrance until admission, then sends one marker, then passes
/// bytes through unchanged:
///
/// ```text
/// [BRIDGE_DATA][len: u16 big-endian][len bytes] ...   (handshake flights, before admission)
/// [BRIDGE_ADMITTED]                                    (the relay registered the host)
/// raw bytes                                            (the rest of the connection)
/// ```
///
/// Only the short handshake is framed; the data path after admission is a plain copy.
/// The entrance (`infraternal-server`'s `relay_http`) decodes this. It cannot depend on
/// this crate, so `infraternal_mesh_node::relay_list` repeats the two kind bytes, and a test
/// on the server side checks that both copies agree.
pub mod bridge {
    use std::{
        io,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Context, Poll, ready},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// Kind byte of a framed chunk of handshake bytes.
    pub const BRIDGE_DATA: u8 = 0;
    /// Kind byte of the one-time admission marker; it has no length or payload.
    pub const BRIDGE_ADMITTED: u8 = 1;
    /// Largest framed chunk. A TLS record is at most about 16.6 KiB, and a longer write is
    /// simply split across chunks.
    pub const BRIDGE_CHUNK_MAX: usize = 16 * 1024;

    /// Sets the admission marker of one [`AdmissionFramed`] stream.
    #[derive(Clone)]
    pub struct Admit(Arc<AtomicBool>);

    impl Admit {
        /// Mark the host admitted. The marker goes out before the next byte the role
        /// writes (or on the next flush), so it always precedes the role's HELLO reply.
        pub fn admit(&self) {
            self.0.store(true, Ordering::Release);
        }
    }

    /// Wraps the role's end of the bridge socket and frames writes until admission.
    ///
    /// Reads pass through unchanged. Writes are framed as [`BRIDGE_DATA`] chunks while the
    /// host is unadmitted; after [`Admit::admit`] the next write first emits
    /// [`BRIDGE_ADMITTED`] and every later write is raw. At most one chunk is buffered.
    pub struct AdmissionFramed<S> {
        inner: S,
        admitted: Arc<AtomicBool>,
        /// Whether the marker is still to be sent (writes are framed until then).
        framing: bool,
        /// One encoded chunk or marker not yet fully written.
        pending: Vec<u8>,
        /// How much of `pending` reached `inner`.
        sent: usize,
    }

    impl<S> AdmissionFramed<S> {
        /// Frame `inner` and return the handle that marks the host admitted.
        pub fn new(inner: S) -> (Self, Admit) {
            let admitted = Arc::new(AtomicBool::new(false));
            (
                Self {
                    inner,
                    admitted: admitted.clone(),
                    framing: true,
                    pending: Vec::new(),
                    sent: 0,
                },
                Admit(admitted),
            )
        }
    }

    impl<S: AsyncWrite + Unpin> AdmissionFramed<S> {
        /// Write out the buffered chunk, then queue the marker if admission happened.
        fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            loop {
                while self.sent < self.pending.len() {
                    let wrote = ready!(
                        Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.sent..])
                    )?;
                    if wrote == 0 {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    self.sent += wrote;
                }
                self.pending.clear();
                self.sent = 0;
                if self.framing && self.admitted.load(Ordering::Acquire) {
                    self.framing = false;
                    self.pending.push(BRIDGE_ADMITTED);
                    continue;
                }
                return Poll::Ready(Ok(()));
            }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for AdmissionFramed<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for AdmissionFramed<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            ready!(this.poll_pending(cx))?;
            if !this.framing {
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
            let count = buf.len().min(BRIDGE_CHUNK_MAX);
            if count == 0 {
                return Poll::Ready(Ok(0));
            }
            let len = u16::try_from(count).map_err(io::Error::other)?;
            this.pending.push(BRIDGE_DATA);
            this.pending.extend_from_slice(&len.to_be_bytes());
            this.pending.extend_from_slice(&buf[..count]);
            // The chunk is accepted now; a pending inner write finishes on the next call.
            if let Poll::Ready(Err(error)) = this.poll_pending(cx) {
                return Poll::Ready(Err(error));
            }
            Poll::Ready(Ok(count))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            ready!(this.poll_pending(cx))?;
            Pin::new(&mut this.inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            ready!(this.poll_pending(cx))?;
            Pin::new(&mut this.inner).poll_shutdown(cx)
        }
    }

    #[cfg(test)]
    /// The bridge framing as the HTTPS entrance reads it.
    #[allow(clippy::unwrap_used)]
    mod tests {
        use super::*;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        /// Handshake bytes are framed, the marker follows admission once, then bytes are raw.
        #[tokio::test]
        async fn frames_until_admitted_then_marks_once_and_passes_bytes_through() {
            let (role, mut entrance) = tokio::io::duplex(64 * 1024);
            let (mut framed, admit) = AdmissionFramed::new(role);
            framed.write_all(b"server-flight").await.unwrap();
            framed.flush().await.unwrap();
            admit.admit();
            framed.write_all(b"HELLO").await.unwrap();
            framed.write_all(b"data").await.unwrap();
            framed.flush().await.unwrap();
            drop(framed);
            let mut seen = Vec::new();
            entrance.read_to_end(&mut seen).await.unwrap();
            let mut expected = vec![BRIDGE_DATA, 0, 13];
            expected.extend_from_slice(b"server-flight");
            expected.push(BRIDGE_ADMITTED);
            expected.extend_from_slice(b"HELLOdata");
            assert_eq!(seen, expected);
        }

        /// A flush after admission sends the marker even when the role writes nothing more.
        #[tokio::test]
        async fn a_flush_alone_delivers_the_marker() {
            let (role, mut entrance) = tokio::io::duplex(1024);
            let (mut framed, admit) = AdmissionFramed::new(role);
            admit.admit();
            framed.flush().await.unwrap();
            let mut marker = [0; 1];
            entrance.read_exact(&mut marker).await.unwrap();
            assert_eq!(marker, [BRIDGE_ADMITTED]);
        }

        /// A write longer than one chunk is split, never framed with a wrapped length.
        #[tokio::test]
        async fn long_writes_are_split_into_bounded_chunks() {
            let (role, mut entrance) = tokio::io::duplex(128 * 1024);
            let (mut framed, _admit) = AdmissionFramed::new(role);
            let long = vec![7_u8; BRIDGE_CHUNK_MAX + 10];
            framed.write_all(&long).await.unwrap();
            drop(framed);
            let mut seen = Vec::new();
            entrance.read_to_end(&mut seen).await.unwrap();
            assert_eq!(&seen[..3], &[BRIDGE_DATA, 0x40, 0x00]);
            let second = 3 + BRIDGE_CHUNK_MAX;
            assert_eq!(&seen[second..second + 3], &[BRIDGE_DATA, 0, 10]);
            assert_eq!(seen.len(), 2 * 3 + long.len());
        }
    }
}
