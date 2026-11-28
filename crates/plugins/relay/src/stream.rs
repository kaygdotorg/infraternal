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
    /// # Errors
    /// Reports an oversized datagram, full queue or closed connection.
    pub fn send_datagram(&self, payload: Bytes) -> Result<(), quinn::SendDatagramError> {
        if payload.len() > SEND_DATAGRAM_MAX {
            return Err(quinn::SendDatagramError::TooLarge);
        }
        self.datagrams.try_send(payload).map_err(|_| {
            quinn::SendDatagramError::ConnectionLost(quinn::ConnectionError::LocallyClosed)
        })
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
}
