//! Pump bounded ciphertext between Rust's device TLS and the system WebSocket.

use crate::TunnelError;
use infraternal_link::{
    device_stream::DeviceStream, join::Joined, server_leaf_floor::ServerLeafFloor,
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf},
    sync::{Mutex, watch},
};

/// Bound each process-local direction of in-flight ciphertext.
const PIPE_BYTES: usize = 64 * 1024;
/// Maximum bytes moved in one Swift read or write.
const CHUNK_BYTES: usize = 32 * 1024;

/// The first authenticated round trip or a terminal worker outcome.
#[derive(Clone, Copy)]
enum Readiness {
    /// The platform is still opening the WebSocket or exchanging TLS.
    Starting,
    /// The first authenticated device Pong carried this latency.
    Ready(u64),
    /// The worker stopped or could not complete authentication.
    Closed,
}

/// Gives Swift the inner TLS byte stream for one authorized device WebSocket.
#[derive(uniffi::Object)]
pub struct DeviceHttpsCarrier {
    /// Public HTTPS origin converted to WebSocket, with the dedicated route.
    url: String,
    /// Reads what inner TLS emitted.
    outgoing: Mutex<ReadHalf<DuplexStream>>,
    /// Writes the exact binary bytes received from the server.
    incoming: Mutex<WriteHalf<DuplexStream>>,
    /// Completion of the first authenticated round trip.
    readiness: watch::Receiver<Readiness>,
    /// Stops inner TLS and releases either blocked byte pump.
    stop: watch::Sender<bool>,
}

impl DeviceHttpsCarrier {
    /// Run inner TLS on one owned Tokio thread, keeping FFI futures runtime-independent.
    pub(crate) fn start(
        joined: Arc<Joined>,
        floor: Arc<ServerLeafFloor>,
    ) -> Result<Arc<Self>, TunnelError> {
        let origin = joined
            .public_origin
            .strip_prefix("https://")
            .ok_or(TunnelError::Join)?;
        let url = format!("wss://{}/remote/device", origin.trim_end_matches('/'));
        let (platform, rust) = tokio::io::duplex(PIPE_BYTES);
        let (outgoing, incoming) = tokio::io::split(platform);
        let (ready, readiness) = watch::channel(Readiness::Starting);
        let (stop, mut stopped) = watch::channel(false);
        std::thread::Builder::new()
            .name("infraternal-device-control".to_owned())
            .spawn(move || {
                if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                {
                    runtime.block_on(async {
                        tokio::select! {
                            biased;
                            _ = stopped.changed() => {}
                            () = drive(rust, &joined, &floor, &ready) => {}
                        }
                    });
                }
                ready.send_replace(Readiness::Closed);
            })
            .map_err(|_| TunnelError::Runtime)?;
        Ok(Arc::new(Self {
            url,
            outgoing: Mutex::new(outgoing),
            incoming: Mutex::new(incoming),
            readiness,
            stop,
        }))
    }
}

/// Complete authenticated startup and hold the bounded control stream while it is alive.
async fn drive(
    carrier: DuplexStream,
    joined: &Joined,
    floor: &ServerLeafFloor,
    ready: &watch::Sender<Readiness>,
) {
    let Ok(mut link) = DeviceStream::connect(carrier, joined, floor, "infraternal-ios/1").await
    else {
        return;
    };
    let Ok(first) = link.ping().await else { return };
    ready.send_replace(Readiness::Ready(
        u64::try_from(first.as_millis()).unwrap_or(u64::MAX),
    ));
    let period = Duration::from_secs(20);
    let mut keepalive = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    loop {
        tokio::select! {
            biased;
            _ = link.wait_for_close() => return,
            _ = keepalive.tick() => {}
        }
        if link.ping().await.is_err() {
            return;
        }
    }
}

#[uniffi::export]
impl DeviceHttpsCarrier {
    /// Return the validated public WebSocket address.
    pub fn websocket_url(&self) -> String {
        self.url.clone()
    }

    /// Read the next bounded binary message; empty bytes mean the worker stopped.
    /// # Errors
    /// Reports a failed carrier read.
    pub async fn take_ciphertext(&self) -> Result<Vec<u8>, TunnelError> {
        let mut outgoing = self.outgoing.lock().await;
        let mut bytes = vec![0; CHUNK_BYTES];
        let count = outgoing
            .read(&mut bytes)
            .await
            .map_err(|_| TunnelError::Network)?;
        bytes.truncate(count);
        Ok(bytes)
    }

    /// Feed binary WebSocket bytes to the inner TLS worker without unbounded buffering.
    /// # Errors
    /// Reports oversized messages or a stopped worker.
    #[allow(clippy::needless_pass_by_value)] // The foreign caller owns this binary message.
    pub async fn receive_ciphertext(&self, bytes: Vec<u8>) -> Result<(), TunnelError> {
        if bytes.len() > PIPE_BYTES {
            return Err(TunnelError::Network);
        }
        self.incoming
            .lock()
            .await
            .write_all(&bytes)
            .await
            .map_err(|_| TunnelError::Network)
    }

    /// Wait for the first authenticated round trip before reporting the device link up.
    /// # Errors
    /// Reports a worker that closed before completing the handshake.
    pub async fn first_ping_millis(&self) -> Result<u64, TunnelError> {
        let mut state = self.readiness.clone();
        loop {
            match *state.borrow_and_update() {
                Readiness::Starting => {}
                Readiness::Ready(rtt) => return Ok(rtt),
                Readiness::Closed => return Err(TunnelError::Network),
            }
            state.changed().await.map_err(|_| TunnelError::Network)?;
        }
    }

    /// Whether the worker has authenticated and is still serving the link.
    pub fn is_ready(&self) -> bool {
        matches!(*self.readiness.borrow(), Readiness::Ready(_))
    }

    /// End the worker and release its byte pumps.
    pub fn close(&self) {
        self.stop.send_replace(true);
    }
}

impl Drop for DeviceHttpsCarrier {
    /// Shut down if the platform no longer owns the carrier.
    fn drop(&mut self) {
        self.close();
    }
}
