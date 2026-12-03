//! Connect the shared relay paths to the host network and kernel data plane.

/// The portable relay path selection and loopback shims.
pub use infraternal_mesh_node::relay_path::*;

#[cfg(target_os = "linux")]
use crate::dataplane;
#[cfg(target_os = "linux")]
use std::{io, sync::Arc};

#[cfg(target_os = "linux")]
use crate::{
    candidate_walks::active_peer_key,
    seam::{Received, Seam},
    wireguard,
};
#[cfg(target_os = "linux")]
use infraternal_plugin_relay::probe::{self, ProbeKey};
#[cfg(target_os = "linux")]
use std::{
    collections::HashMap,
    net::{SocketAddr, SocketAddrV4},
    sync::Mutex,
    time::Duration,
};
#[cfg(target_os = "linux")]
use tokio::{sync::mpsc, task::JoinHandle};

/// Recover the probe registry lock after a waiter panics.
#[cfg(target_os = "linux")]
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(target_os = "linux")]
impl crate::node::Node {
    /// Whether this node's selected engine may start relayed sessions from both ends of a pair.
    ///
    /// Userspace (`GotaTun`) settles crossing starts without disturbing a live session; the
    /// kernel engine resets the peer to start, so it keeps the lower-key rule.
    #[must_use]
    pub(crate) fn relay_starts_from_both_ends(&self) -> bool {
        matches!(self.engine_kind, crate::node::EngineKind::GotaTun)
    }

    /// Return a relay callback that starts a handshake through this node's selected engine.
    /// # Errors
    /// Reports a stopped or unavailable data plane.
    pub(crate) fn relay_handshake_starter(
        &self,
        peer: &dataplane::Peer,
    ) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
        match self.engine_kind {
            crate::node::EngineKind::Kernel => {
                let peer = peer.clone();
                Ok(Arc::new(move || {
                    let _ = start_kernel_handshake(&peer);
                }))
            }
            crate::node::EngineKind::GotaTun => Ok(self
                .gotatun
                .as_ref()
                .ok_or(io::ErrorKind::NotConnected)?
                .handshake_starter(
                    active_peer_key(peer),
                    peer.endpoint.ok_or(io::ErrorKind::InvalidInput)?,
                )),
        }
    }

    /// Return a callback that preserves a completed session or clears an incomplete relay
    /// handshake.
    /// # Errors
    /// Reports a stopped or unavailable data plane.
    pub(crate) fn relay_handshake_preparer(
        &self,
        peer: &dataplane::Peer,
    ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        match self.engine_kind {
            crate::node::EngineKind::Kernel => {
                let peer = peer.clone();
                Ok(Arc::new(move || prepare_kernel_handshake(&peer)))
            }
            crate::node::EngineKind::GotaTun => Ok(self
                .gotatun
                .as_ref()
                .ok_or(io::ErrorKind::NotConnected)?
                .handshake_preparer(
                    active_peer_key(peer),
                    peer.endpoint.ok_or(io::ErrorKind::InvalidInput)?,
                )),
        }
    }

    /// Return a relay callback that restores this peer from its accepted Mesh configuration.
    /// # Errors
    /// Reports a stopped or unavailable data plane.
    pub(crate) fn relay_endpoint_restorer(
        &self,
        peer: &dataplane::Peer,
    ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        match self.engine_kind {
            crate::node::EngineKind::Kernel => {
                let peer = peer.clone();
                Ok(Arc::new(move || crate::node::restore_kernel_peer(&peer)))
            }
            crate::node::EngineKind::GotaTun => Ok(self
                .gotatun
                .as_ref()
                .ok_or(io::ErrorKind::NotConnected)?
                .endpoint_restorer(active_peer_key(peer))),
        }
    }

    /// Return a relay callback that sends a fresh handshake to `peer` at the expected shim,
    /// even over a live session or an unanswered initiation.
    /// # Errors
    /// Reports a stopped data plane or a missing shim endpoint.
    pub(crate) fn relay_rehandshake(
        &self,
        peer: &dataplane::Peer,
    ) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
        match self.engine_kind {
            crate::node::EngineKind::Kernel => self.relay_handshake_starter(peer),
            crate::node::EngineKind::GotaTun => Ok(self
                .gotatun
                .as_ref()
                .ok_or(io::ErrorKind::NotConnected)?
                .rehandshaker(
                    active_peer_key(peer),
                    peer.endpoint.ok_or(io::ErrorKind::InvalidInput)?,
                )),
        }
    }
}

#[cfg(target_os = "linux")]
impl EndpointUpdater for crate::node::Node {
    fn direct_move(&self, peer: &dataplane::Peer) -> io::Result<Option<DirectMove>> {
        self.relay_direct_move(peer)
    }

    fn starts_from_both_ends(&self) -> bool {
        self.relay_starts_from_both_ends()
    }

    fn handshake_starter(&self, peer: &dataplane::Peer) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
        self.relay_handshake_starter(peer)
    }

    fn rehandshake(&self, peer: &dataplane::Peer) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
        self.relay_rehandshake(peer)
    }

    fn handshake_preparer(
        &self,
        peer: &dataplane::Peer,
    ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        self.relay_handshake_preparer(peer)
    }

    fn route_mtu_updater(&self, peer: &dataplane::Peer) -> RouteMtuUpdater {
        self.relay_route_mtu_updater(peer)
    }

    fn restorer(
        &self,
        peer: &dataplane::Peer,
    ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        self.relay_endpoint_restorer(peer)
    }
}

/// Start a kernel-backed peer's first session through a new link (see `settle`).
/// A peer with an existing handshake is left alone so endpoint changes keep its session.
#[cfg(target_os = "linux")]
pub(crate) fn start_kernel_handshake(peer: &dataplane::Peer) -> io::Result<()> {
    let counters = wireguard::Device::counters()?;
    if counters
        .get(&peer.key)
        .is_some_and(|counters| counters.handshake_secs != 0)
    {
        return Ok(());
    }
    let mut client = wireguard::Client::new()?;
    client.peers(&[], &[peer.key])?;
    client.peers(std::slice::from_ref(peer), &[])
}

/// Prepare a kernel peer for the relay after its link is active.
/// Preserve an established session with an endpoint-only update; reset an incomplete
/// handshake to an endpoint-less responder so only the selected initiator starts a session.
#[cfg(target_os = "linux")]
pub(crate) fn prepare_kernel_handshake(peer: &dataplane::Peer) -> io::Result<()> {
    let counters = wireguard::Device::counters()?;
    if counters
        .get(&peer.key)
        .is_some_and(|counters| counters.handshake_secs != 0)
    {
        return wireguard::Client::new()?
            .endpoint(peer.key, peer.endpoint.ok_or(io::ErrorKind::InvalidInput)?);
    }
    let mut client = wireguard::Client::new()?;
    client.peers(&[], &[peer.key])?;
    let mut responder = peer.clone();
    responder.endpoint = None;
    client.peers(&[responder], &[])
}

/// Probe retransmissions after the first send (#220 design §2: 250/750 ms).
#[cfg(target_os = "linux")]
const PROBE_WAITS: [Duration; 3] = [
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_millis(1_000),
];

/// Dispatches tapped probe replies to the observation waiting for them.
#[cfg(target_os = "linux")]
pub struct Observer {
    seam: Arc<Seam>,
    waiting: Arc<Mutex<HashMap<[u8; 16], mpsc::Sender<Received>>>>,
    reader: JoinHandle<()>,
}

#[cfg(target_os = "linux")]
impl Observer {
    /// Take over `seam`'s receive side.
    #[must_use]
    pub fn new(seam: Seam) -> Self {
        let seam = Arc::new(seam);
        let waiting: Arc<Mutex<HashMap<[u8; 16], mpsc::Sender<Received>>>> = Arc::default();
        let reader = tokio::spawn({
            let seam = seam.clone();
            let waiting = waiting.clone();
            async move {
                while let Ok(received) = seam.recv().await {
                    if !probe::is_probe(&received.payload) {
                        continue;
                    }
                    let mut transaction = [0; 16];
                    transaction.copy_from_slice(&received.payload[16..32]);
                    // The id is not authenticated yet: the waiter checks the tag
                    // and keeps waiting after a forgery.
                    if let Some(waiter) = lock(&waiting).get(&transaction) {
                        let _ = waiter.try_send(received);
                    }
                }
            }
        });
        Self {
            seam,
            waiting,
            reader,
        }
    }

    /// Packets the seam's filter passed to userspace so far.
    #[must_use]
    pub fn delivered(&self) -> u64 {
        self.seam.delivered()
    }
}

#[cfg(target_os = "linux")]
impl RelayObserver for Observer {
    /// Probe `relay` from the `WireGuard` port and return the source it saw.
    /// # Errors
    /// Fails if sending fails or no valid reply arrives after the retries.
    async fn observe(&self, key: &ProbeKey, relay: SocketAddrV4) -> io::Result<SocketAddr> {
        let transaction = probe::transaction()?;
        let (sender, mut replies) = mpsc::channel(4);
        lock(&self.waiting).insert(transaction, sender);
        let request = key.request(transaction);
        let mut result = Err(io::ErrorKind::TimedOut.into());
        'attempts: for wait in PROBE_WAITS {
            if let Err(error) = self.seam.send(relay, &request) {
                result = Err(error);
                break;
            }
            let deadline = tokio::time::Instant::now() + wait;
            while let Ok(Some(reply)) = tokio::time::timeout_at(deadline, replies.recv()).await {
                if reply.source != relay {
                    continue;
                }
                if let Some((echoed, observed)) = key.reply(&reply.payload)
                    && echoed == transaction
                {
                    result = Ok(observed);
                    break 'attempts;
                }
            }
        }
        lock(&self.waiting).remove(&transaction);
        result
    }
}

#[cfg(target_os = "linux")]
impl Drop for Observer {
    fn drop(&mut self) {
        self.reader.abort();
    }
}
