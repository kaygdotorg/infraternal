//! Pump bounded ciphertext between Rust's device TLS and the system WebSocket.

#[cfg(target_vendor = "apple")]
use crate::mobile_mesh::DeviceMeshSession;
use crate::{TunnelError, diagnostic_log::diag};
use infraternal_link::{
    device::HTTPS_KEEPALIVE, device_stream::DeviceStream, join::Joined,
    server_leaf_floor::ServerLeafFloor,
};
use std::{
    future::pending,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf},
    sync::{Mutex, watch},
};

/// Bound each process-local direction of in-flight ciphertext.
const PIPE_BYTES: usize = 64 * 1024;
/// Maximum bytes moved in one Swift read or write.
const CHUNK_BYTES: usize = 32 * 1024;
/// Bound initial provider startup even when the enrolled server sends no policy.
const STARTUP_DEADLINE: Duration = Duration::from_secs(30);

/// Bounded bytes exchanged by an ordered platform connection and inner TLS.
pub(crate) struct CiphertextPipe {
    /// Reads what inner TLS emitted.
    outgoing: Mutex<ReadHalf<DuplexStream>>,
    /// Writes the exact binary bytes received from the peer.
    incoming: Mutex<WriteHalf<DuplexStream>>,
}

impl CiphertextPipe {
    /// Return the platform-facing halves and the byte stream owned by Rust TLS.
    pub(crate) fn pair() -> (Self, DuplexStream) {
        let (platform, tls) = tokio::io::duplex(PIPE_BYTES);
        let (outgoing, incoming) = tokio::io::split(platform);
        (
            Self {
                outgoing: Mutex::new(outgoing),
                incoming: Mutex::new(incoming),
            },
            tls,
        )
    }

    /// Read at most one platform message. Empty bytes mean TLS has stopped.
    pub(crate) async fn take(&self) -> Result<Vec<u8>, TunnelError> {
        let mut outgoing = self.outgoing.lock().await;
        let mut bytes = vec![0; CHUNK_BYTES];
        let count = outgoing
            .read(&mut bytes)
            .await
            .map_err(|_| TunnelError::Network)?;
        bytes.truncate(count);
        Ok(bytes)
    }

    /// Backpressure the platform reader while inner TLS has data waiting.
    pub(crate) async fn receive(&self, bytes: &[u8]) -> Result<(), TunnelError> {
        if bytes.len() > PIPE_BYTES {
            return Err(TunnelError::Network);
        }
        self.incoming
            .lock()
            .await
            .write_all(bytes)
            .await
            .map_err(|_| TunnelError::Network)
    }

    /// Deliver end of input after any queued TLS bytes.
    pub(crate) async fn end_input(&self) {
        let _ = self.incoming.lock().await.shutdown().await;
    }
}

/// The first authenticated round trip or a terminal worker outcome.
#[derive(Clone, Copy)]
enum Readiness {
    /// The platform is still opening the WebSocket or exchanging TLS.
    Starting,
    /// The first authenticated device Pong carried this latency.
    Ready(u64),
    /// The live shared node installed an authenticated policy snapshot.
    #[cfg(target_vendor = "apple")]
    MeshActive,
    /// The worker stopped or could not complete authentication.
    Closed,
}

/// Select the authenticated diagnostic link or the provider's active mesh node.
#[cfg_attr(not(target_vendor = "apple"), derive(Clone, Copy))]
enum Mode {
    /// Measure the diagnostic link's first authenticated Pong.
    Ping,
    /// Attach only the provider that asked for this device mesh session.
    #[cfg(target_vendor = "apple")]
    Mesh(Arc<DeviceMeshSession>),
}

/// Gives Swift the inner TLS byte stream for one authorized device WebSocket.
#[derive(uniffi::Object)]
pub struct DeviceHttpsCarrier {
    /// Public HTTPS origin converted to WebSocket, with the dedicated route.
    url: String,
    /// Platform ciphertext is bounded separately in each direction.
    pipe: CiphertextPipe,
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
        Self::open(joined, floor, Mode::Ping)
    }

    /// Open another HTTPS carrier for the same provider-owned node.
    #[cfg(target_vendor = "apple")]
    pub(crate) fn start_mesh(
        joined: Arc<Joined>,
        floor: Arc<ServerLeafFloor>,
        session: Arc<DeviceMeshSession>,
    ) -> Result<Arc<Self>, TunnelError> {
        Self::open(joined, floor, Mode::Mesh(session))
    }

    /// Hold one bounded TLS byte bridge and one cancellable worker for this carrier.
    fn open(
        joined: Arc<Joined>,
        floor: Arc<ServerLeafFloor>,
        mode: Mode,
    ) -> Result<Arc<Self>, TunnelError> {
        let origin = joined
            .public_origin
            .strip_prefix("https://")
            .ok_or(TunnelError::Join)?;
        let url = format!("wss://{}/remote/device", origin.trim_end_matches('/'));
        let (pipe, rust) = CiphertextPipe::pair();
        let (ready, readiness) = watch::channel(Readiness::Starting);
        let boot = readiness.clone();
        let (stop, mut stopped) = watch::channel(false);
        std::thread::Builder::new()
            .name("infraternal-device-control".to_owned())
            .spawn(move || {
                let started = Instant::now();
                diag!("control carrier opening");
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build();
                let mut ended = "runtime unavailable";
                if let Ok(runtime) = &runtime {
                    let work = async {
                        match mode {
                            Mode::Ping => drive(rust, &joined, &floor, &ready).await,
                            #[cfg(target_vendor = "apple")]
                            Mode::Mesh(session) => {
                                let ready = ready.clone();
                                session
                                    .run(rust, move || {
                                        // Only the first policy changes the state; later
                                        // ones are routine and not recorded here.
                                        let first = !matches!(*ready.borrow(), Readiness::MeshActive);
                                        ready.send_replace(Readiness::MeshActive);
                                        if first {
                                            diag!(
                                                "control carrier ready: policy installed after {} ms",
                                                started.elapsed().as_millis()
                                            );
                                        }
                                    })
                                    .await;
                            }
                        }
                    };
                    ended = runtime.block_on(async {
                        tokio::select! {
                            biased;
                            _ = stopped.changed() => "closed by the provider",
                            () = expire_startup(boot) => "no policy within the startup deadline",
                            () = work => "stream ended",
                        }
                    });
                }
                diag!(
                    "control carrier ended after {} ms: {ended}",
                    started.elapsed().as_millis()
                );
                ready.send_replace(Readiness::Closed);
            })
            .map_err(|_| TunnelError::Runtime)?;
        Ok(Arc::new(Self {
            url,
            pipe,
            readiness,
            stop,
        }))
    }
}

/// Cancel an unready carrier once, then disarm the timer for a working connection.
async fn expire_startup(mut state: watch::Receiver<Readiness>) {
    let first = async {
        while matches!(*state.borrow_and_update(), Readiness::Starting) {
            if state.changed().await.is_err() {
                return;
            }
        }
    };
    if tokio::time::timeout(STARTUP_DEADLINE, first).await.is_ok() {
        pending::<()>().await;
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
    let mut keepalive = tokio::time::interval_at(
        tokio::time::Instant::now() + HTTPS_KEEPALIVE,
        HTTPS_KEEPALIVE,
    );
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
        self.pipe.take().await
    }

    /// Feed binary WebSocket bytes to the inner TLS worker without unbounded buffering.
    /// # Errors
    /// Reports oversized messages or a stopped worker.
    #[allow(clippy::needless_pass_by_value)] // The foreign caller owns this binary message.
    pub async fn receive_ciphertext(&self, bytes: Vec<u8>) -> Result<(), TunnelError> {
        self.pipe.receive(&bytes).await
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
                #[cfg(target_vendor = "apple")]
                Readiness::MeshActive => return Err(TunnelError::Runtime),
                Readiness::Closed => return Err(TunnelError::Network),
            }
            state.changed().await.map_err(|_| TunnelError::Network)?;
        }
    }

    /// Whether the worker has authenticated and is still serving the link.
    pub fn is_ready(&self) -> bool {
        match *self.readiness.borrow() {
            Readiness::Ready(_) => true,
            #[cfg(target_vendor = "apple")]
            Readiness::MeshActive => true,
            _ => false,
        }
    }

    /// Finish platform input after queued TLS bytes have been handed to the worker.
    pub async fn end_input(&self) {
        self.pipe.end_input().await;
    }

    /// End the worker and release its byte pumps.
    pub fn close(&self) {
        self.stop.send_replace(true);
    }
}

/// Swift-facing readiness and packet flow calls compiled for Apple binding generation.
#[cfg(target_vendor = "apple")]
#[uniffi::export]
impl DeviceHttpsCarrier {
    /// Wait until the connection ends so the provider can reconnect without a poll timer.
    pub async fn wait_for_end(&self) {
        let mut state = self.readiness.clone();
        while !matches!(*state.borrow_and_update(), Readiness::Closed) {
            if state.changed().await.is_err() {
                break;
            }
        }
    }

    /// Wait for the first accepted and installed peer-policy revision.
    /// # Errors
    /// Reports an unavailable coordinator or a closed device link.
    pub async fn wait_for_mesh(&self) -> Result<(), TunnelError> {
        let mut state = self.readiness.clone();
        loop {
            match *state.borrow_and_update() {
                Readiness::MeshActive => return Ok(()),
                Readiness::Starting => {}
                Readiness::Ready(_) | Readiness::Closed => return Err(TunnelError::Network),
            }
            state.changed().await.map_err(|_| TunnelError::Network)?;
        }
    }
}

impl Drop for DeviceHttpsCarrier {
    /// Shut down if the platform no longer owns the carrier.
    fn drop(&mut self) {
        self.close();
    }
}
