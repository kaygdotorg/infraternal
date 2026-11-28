//! Authenticate a device over the ordered carrier supplied by the platform.

use crate::{
    device::{DEVICE_CAPS, REPLY_DEADLINE},
    enrollment::Mode,
    join::Joined,
    quic::{ALPN, HANDSHAKE_DEADLINE, client_tls_config},
    server_leaf_floor::ServerLeafFloor,
    transport::{Receive, Transmit},
};
use infraternal_plugin_api::channel::Channel;
use infraternal_protocol::Frame;
use rustls::pki_types::ServerName;
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::Mutex,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

/// One mutable control session over a platform-authenticated, upgraded byte carrier.
pub struct DeviceStream<S> {
    /// Inner TLS confines the enrolled key and device frames to the pinned server.
    control: OrderedControl<TlsStream<S>>,
    /// Bounded frame decoder for the single muxed control stream.
    receive: Receive,
    /// Reusable write buffer for control frames.
    transmit: Transmit,
    /// Liveness probe counter.
    nonce: u64,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> DeviceStream<S> {
    /// Verify inner TLS and the server-leaf floor, then exchange the device Hello.
    ///
    /// The platform must first authenticate the outer HTTPS origin and supply
    /// an ordered, binary WebSocket carrier from its device-only route.
    /// # Errors
    /// Refuses invalid trust, identity, leaf ordering, ALPN or Hello.
    pub async fn connect(
        carrier: S,
        joined: &Joined,
        floor: &ServerLeafFloor,
        client_info: &str,
    ) -> io::Result<Self> {
        if joined.mode != Mode::Device {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let config = client_tls_config(&joined.identity, std::slice::from_ref(&joined.ca))?;
        let name = ServerName::try_from(joined.server_name.clone())
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let stream = tokio::time::timeout(
            HANDSHAKE_DEADLINE,
            TlsConnector::from(Arc::new(config)).connect(name, carrier),
        )
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
        .map_err(|_| io::ErrorKind::PermissionDenied)?;
        let (_, session) = stream.get_ref();
        if session.alpn_protocol() != Some(ALPN) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let leaf = session
            .peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or(io::ErrorKind::PermissionDenied)?;
        floor.admit(leaf.as_ref())?;
        let (reader, writer) = tokio::io::split(stream);
        let mut link = Self {
            control: OrderedControl {
                reader: Mutex::new(reader),
                writer: Mutex::new(writer),
            },
            receive: Receive::default(),
            transmit: Transmit::default(),
            nonce: 0,
        };
        link.transmit
            .send(
                &link.control,
                0,
                &Frame::Hello {
                    version: 1,
                    caps: DEVICE_CAPS,
                    client_info,
                },
            )
            .await?;
        if !matches!(link.reply().await?, Frame::Hello { version: 1, .. }) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(link)
    }

    /// Read a muxed reply from the one allowed control stream.
    async fn reply(&mut self) -> io::Result<Frame<'_>> {
        let reply = tokio::time::timeout(REPLY_DEADLINE, self.receive.next(&self.control))
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
        if reply.stream_id != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(reply.frame)
    }

    /// Round-trip a liveness nonce on the authenticated stream.
    /// # Errors
    /// Reports either direction closing, timeout, or an unexpected reply.
    /// Drop the link on error or if the call is cancelled after it starts.
    pub async fn ping(&mut self) -> io::Result<Duration> {
        self.nonce = self.nonce.wrapping_add(1);
        let nonce = self.nonce;
        let started = tokio::time::Instant::now();
        self.transmit
            .send(&self.control, 0, &Frame::Ping { nonce, sent_us: 0 })
            .await?;
        match self.reply().await? {
            Frame::Pong { nonce: echoed, .. } if echoed == nonce => Ok(started.elapsed()),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    /// Read the terminal notification while the link is idle.
    /// # Errors
    /// Reports EOF or an unsolicited frame the device does not yet support.
    pub async fn wait_for_close(&mut self) -> io::Result<u16> {
        let reply = self.receive.next(&self.control).await?;
        match reply.frame {
            Frame::Close { code, .. } if reply.stream_id == 0 => Ok(code),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

/// Adapts one ordered TLS connection to the shared mux codec.
struct OrderedControl<S> {
    /// Serializes access to the TLS reader.
    reader: Mutex<ReadHalf<S>>,
    /// Serializes access to the TLS writer.
    writer: Mutex<WriteHalf<S>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Channel for OrderedControl<S> {
    /// Limit the time a partial incoming frame may occupy the channel.
    fn frame_timeout(&self) -> Option<Duration> {
        Some(REPLY_DEADLINE)
    }

    /// Read decrypted bytes in order.
    async fn read(&self, bytes: &mut [u8]) -> io::Result<usize> {
        self.reader.lock().await.read(bytes).await
    }

    /// Write and flush one mux frame under its reply deadline.
    async fn write(&self, bytes: &[u8]) -> io::Result<()> {
        tokio::time::timeout(REPLY_DEADLINE, async {
            let mut writer = self.writer.lock().await;
            writer.write_all(bytes).await?;
            writer.flush().await
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }
}
