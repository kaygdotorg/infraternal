//! Let the platform open an HTTPS relay carrier while Rust owns mutual TLS.
//!
//! Every dial gets a number so the diagnostic record can pair what Rust saw (how long
//! the byte stream lived and how many bytes crossed it) with what the platform saw (the
//! HTTP status, the WebSocket close code and reason, or the network error). The relay
//! path drops a failed dial's error, so these two lines are the only account of why a
//! peer stays on "No path" (#726).

use crate::{TunnelError, diagnostic_log::diag, https_carrier::CiphertextPipe};
use infraternal_mesh_node::relay_list::STREAM_PATH;
use infraternal_plugin_relay::stream::{Carrier, OpenCarrier};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Instant,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    sync::watch,
};

/// Open the relay WebSocket with the operating system's HTTPS trust.
#[uniffi::export(with_foreign)]
pub trait DeviceRelayWebSocket: Send + Sync {
    /// Start pumping the carrier through the platform connection and return at once.
    /// # Errors
    /// The platform could not start the connection.
    fn open_relay_socket(&self, carrier: Arc<RelayHttpsCarrier>) -> Result<(), TunnelError>;
}

/// Numbers relay dials for the diagnostic record, starting at 1 in each process.
static DIALS: AtomicU64 = AtomicU64::new(0);

/// The two bounded byte lanes between a platform WebSocket and inner relay TLS.
#[derive(uniffi::Object)]
pub struct RelayHttpsCarrier {
    /// The enrolled HTTPS origin, with the relay route and WebSocket scheme.
    url: String,
    /// This dial's number in the diagnostic record.
    dial: u64,
    /// Data for both halves of the TLS stream.
    pipe: CiphertextPipe,
    /// Release the platform pumps when either half ends.
    closed: watch::Sender<bool>,
}

/// Open a fresh byte stream for every relay dial, on this enrollment's public origin.
/// # Errors
/// The enrollment does not have an HTTPS origin.
pub(crate) fn opener(
    origin: &str,
    platform: Arc<dyn DeviceRelayWebSocket>,
) -> Result<OpenCarrier, TunnelError> {
    let endpoint = origin.strip_prefix("https://").ok_or(TunnelError::Join)?;
    let url = format!("wss://{}{STREAM_PATH}", endpoint.trim_end_matches('/'));
    Ok(Arc::new(move || {
        let (pipe, stream) = CiphertextPipe::pair();
        let closed = watch::channel(false).0;
        let dial = DIALS.fetch_add(1, Ordering::Relaxed) + 1;
        diag!("relay dial {dial} opening {url}");
        let carrier = Arc::new(RelayHttpsCarrier {
            url: url.clone(),
            dial,
            pipe,
            closed: closed.clone(),
        });
        let stream = RelayStream {
            stream,
            closed,
            dial,
            opened: Instant::now(),
            read: 0,
            written: 0,
            heard: false,
        };
        let opened = platform.open_relay_socket(carrier).map_err(|error| {
            diag!("relay dial {dial} could not start a socket: {error:?}");
            io::ErrorKind::NotConnected
        });
        Box::pin(async move {
            opened?;
            Ok(Box::new(stream) as Box<dyn Carrier>)
        })
    }))
}

/// Keep the platform socket tied to the Rust dial, including a canceled TLS handshake.
struct RelayStream {
    /// The Rust half of the ciphertext pipe.
    stream: DuplexStream,
    /// Signal the platform even when it is blocked inside a WebSocket send.
    closed: watch::Sender<bool>,
    /// This dial's number in the diagnostic record.
    dial: u64,
    /// When the dial started, for the lifetime in its closing line.
    opened: Instant,
    /// Bytes the relay sent, as seen by inner TLS. Zero means nothing came back.
    read: u64,
    /// Bytes inner TLS sent towards the relay.
    written: u64,
    /// Whether the first incoming chunk has been recorded.
    heard: bool,
}

/// The first five bytes in hex: a TLS record header (type, version, length), which tells
/// a handshake reply (`16`) from an alert (`15`) and holds no secret.
fn record_header(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(5)
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

impl Drop for RelayStream {
    /// Ends the platform socket and records how far this dial got.
    fn drop(&mut self) {
        self.closed.send_replace(true);
        diag!(
            "relay dial {} ended after {} ms: {} bytes in, {} bytes out",
            self.dial,
            self.opened.elapsed().as_millis(),
            self.read,
            self.written
        );
    }
}

impl AsyncRead for RelayStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let polled = Pin::new(&mut self.stream).poll_read(cx, buffer);
        let arrived = &buffer.filled()[before..];
        if !self.heard && !arrived.is_empty() {
            self.heard = true;
            diag!(
                "relay dial {} first bytes after {} ms: {} bytes, header {}",
                self.dial,
                self.opened.elapsed().as_millis(),
                arrived.len(),
                record_header(arrived)
            );
        }
        self.read += arrived.len() as u64;
        polled
    }
}

impl AsyncWrite for RelayStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.stream).poll_write(cx, bytes);
        if let Poll::Ready(Ok(count)) = polled {
            self.written += count as u64;
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[uniffi::export]
impl RelayHttpsCarrier {
    /// Return the WebSocket address already bound to the enrollment's public origin.
    pub fn websocket_url(&self) -> String {
        self.url.clone()
    }

    /// This dial's number, so the platform's journal line matches the Rust record.
    pub fn dial_number(&self) -> u64 {
        self.dial
    }

    /// Records what the platform saw when this dial ended: the HTTP status, the
    /// WebSocket close code and reason, or the network error. The platform keeps
    /// secrets out of `outcome`; it holds codes and the server's close reason only.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "The platform passes ownership of its string."
    )]
    pub fn note_outcome(&self, outcome: String) {
        diag!("relay dial {} socket: {outcome}", self.dial);
    }

    /// Read the next bounded message. Empty bytes end the platform's send pump.
    /// # Errors
    /// The ciphertext pipe failed before it closed.
    pub async fn take_ciphertext(&self) -> Result<Vec<u8>, TunnelError> {
        tokio::select! {
            biased;
            () = self.wait_for_end() => Ok(Vec::new()),
            result = self.pipe.take() => result,
        }
    }

    /// Deliver one binary WebSocket message, with backpressure when TLS is busy.
    /// # Errors
    /// The message is too large or the pipe has closed.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "The platform passes ownership of its binary message."
    )]
    pub async fn receive_ciphertext(&self, bytes: Vec<u8>) -> Result<(), TunnelError> {
        tokio::select! {
            biased;
            () = self.wait_for_end() => Err(TunnelError::Network),
            result = self.pipe.receive(&bytes) => result,
        }
    }

    /// Deliver end of input once the WebSocket has drained.
    pub async fn end_input(&self) {
        self.pipe.end_input().await;
    }

    /// Let both pumps wind down. The incoming pump delivers EOF to TLS.
    pub fn close(&self) {
        self.closed.send_replace(true);
    }

    /// Hold the platform socket until its send pump closes.
    pub async fn wait_for_end(&self) {
        let _ = self.closed.subscribe().wait_for(|closed| *closed).await;
    }
}

#[cfg(test)]
mod tests {
    //! Reproduce a platform pump that cannot make progress during relay TLS setup.
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::{sync::Mutex, time::Duration};

    /// Retain the platform end while withholding WebSocket reads and writes.
    #[derive(Default)]
    struct Blackhole(Mutex<Option<Arc<RelayHttpsCarrier>>>);

    impl DeviceRelayWebSocket for Blackhole {
        /// Hold this socket open until Rust tells the platform the attempt ended.
        fn open_relay_socket(&self, carrier: Arc<RelayHttpsCarrier>) -> Result<(), TunnelError> {
            *self.0.lock().unwrap() = Some(carrier);
            Ok(())
        }
    }

    /// The first-bytes line shows a TLS record header and nothing past it.
    #[test]
    fn record_header_shows_five_bytes() {
        assert_eq!(record_header(&[0x15, 3, 3, 0, 2, 2, 40]), "15 03 03 00 02");
        assert_eq!(record_header(&[0x16]), "16");
    }

    /// A dial timeout or retirement wakes the platform even while its byte pump is blocked.
    #[tokio::test]
    async fn dropping_a_blackholed_relay_wakes_its_platform_owner() {
        let platform = Arc::new(Blackhole::default());
        let open = opener("https://localhost", platform.clone()).unwrap();
        let stream = open().await.unwrap();
        let carrier = platform.0.lock().unwrap().take().unwrap();
        carrier
            .receive_ciphertext(vec![0; 64 * 1024])
            .await
            .unwrap();
        let blocked = carrier.receive_ciphertext(vec![0]);
        tokio::pin!(blocked);
        assert!(
            tokio::time::timeout(Duration::ZERO, &mut blocked)
                .await
                .is_err()
        );

        drop(stream);

        assert!(
            tokio::time::timeout(Duration::from_millis(100), carrier.wait_for_end())
                .await
                .is_ok(),
            "the platform owner is still waiting after the Rust stream closed",
        );
        assert!(blocked.await.is_err());
    }
}
