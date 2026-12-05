//! The node's relay manager: the relay role it may serve and the relay paths its pairs use (D402).
//!
//! It is a child of `node_actions` so it can reach the node through the same owner lock,
//! briefly and never across an `.await`. Two independent parts:
//!
//! - **The relay role** ([`RelayManager::set_list`] with a `serve` part, D402 Q3/Q4): a QUIC
//!   relay on the given UDP port with the relay leaf the coordinator handed over. Admission
//!   is "a host leaf from the deployment CA, not revoked"; every new list re-checks live
//!   connections, and each connection also ends when its leaf expires (`relay::Relay`). A
//!   renewed leaf is swapped in for new handshakes without a restart. The key stays in
//!   memory only: the role lives as long as the coordinator keeps sending it.
//! - **The relay paths** (D402 Q2, D285): one [`RelayPaths`] for the listed relays, keyed by
//!   the relays' names and addresses and the host leaf, started only once a pair needs a relay
//!   (see [`begin_paths`]), so a node whose pairs all go direct holds no relay connection.
//!   After a complete configuration,
//!   every peer this node may exchange packets with gets one deadline [`GRACE`] after its
//!   configuration was installed. A pair with no `WireGuard` handshake since then is relayed
//!   ([`relay_path::direct_failed`]) and records why. This is the slice-1 backstop: the
//!   hard-NAT prediction (D402 Q6) and fast failover (Q7) build on it.
//!
//! Idle cost (D81): no timer runs for a pair after its one deadline, and no relay connection
//! exists until a pair is relayed; from then on the relay paths keep one QUIC connection per
//! listed relay with its keep-alive (see `tls::KEEP_ALIVE`).

#[cfg(test)]
use super::Owner;
use super::SharedOwner;
/// Local stream entrance owned by the relay role.
#[path = "relay_stream_bridge.rs"]
mod stream_bridge;
use crate::{
    dataplane::{Config, Peer},
    policy::model::NodeId,
    relay_list::{RelayEntry, RelayList},
    relay_path::{
        self, DirectMove, EndpointUpdater, Event, RelayPaths, RelaySpec, RouteMtuUpdater,
        TcpFallback, resolve_relays as resolve,
    },
};
#[cfg(test)]
use infraternal_mesh_node::relay_peers::Pair;
use infraternal_mesh_node::{
    candidate_walks::active_peer_key as active_key,
    direct_probe::Answer,
    peer_stats::CounterMap,
    relay_peers::{GRACE, Reason, Schedule, label},
};
use infraternal_plugin_api::network_change::NetworkChanges;
use infraternal_plugin_relay::{
    relay::{Admission, Limits, Relay},
    stream::OpenCarrier,
    tls::Credentials,
    wire::HostId,
};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, OnceLock, RwLock},
    time::{Duration, SystemTime},
};

/// The enrolled host leaf a node presents to relays, as DER.
pub struct HostLeaf {
    /// The host leaf certificate.
    pub certificate: Vec<u8>,
    /// Its PKCS#8 private key; wiped when dropped.
    pub key: zeroize::Zeroizing<Vec<u8>>,
    /// The deployment CA certificates relay leaves must chain to.
    pub roots: Vec<Vec<u8>>,
    /// Opens the enrolled public HTTPS origin with its existing trust settings.
    pub websocket: Option<OpenCarrier>,
}

impl HostLeaf {
    /// The relay client's credentials for this leaf.
    fn credentials(self) -> Credentials {
        Credentials::from_der(self.certificate, self.key.to_vec(), self.roots)
    }
}

/// Where the node gets the host leaf it presents to relays: read fresh each time the paths
/// start, so a renewed host leaf is used from the next start on.
pub type CredentialSource = Arc<dyn Fn() -> io::Result<HostLeaf> + Send + Sync>;

/// The host leaf source the enrolled agent set, if any.
static CREDENTIALS: OnceLock<CredentialSource> = OnceLock::new();

/// Give this process's mesh node its host leaf for relay connections (the enrolled
/// infraternal agent does this at start). A node without it serves the relay role at most.
pub fn set_credentials(source: CredentialSource) {
    let _ = CREDENTIALS.set(source);
}

/// Namespace proofs run unenrolled `agent --fd 3` nodes, which have no host leaf. A build
/// with `test-support` (never shipped) reads one from the PEM files the proof names in
/// `INFRATERNAL_TEST_RELAY_HOST_LEAF` (certificate then key) and `INFRATERNAL_TEST_RELAY_CA`.
#[cfg(feature = "test-support")]
#[must_use]
pub fn test_credentials(websocket: Option<OpenCarrier>) -> Option<CredentialSource> {
    let leaf = std::env::var_os("INFRATERNAL_TEST_RELAY_HOST_LEAF")?;
    let ca = std::env::var_os("INFRATERNAL_TEST_RELAY_CA")?;
    Some(Arc::new(move || {
        let leaf = std::fs::read(&leaf)?;
        let ca = std::fs::read(&ca)?;
        let refused = || io::Error::from(io::ErrorKind::InvalidData);
        let certificate = openssl::x509::X509::from_pem(&leaf).map_err(|_| refused())?;
        let key = openssl::pkey::PKey::private_key_from_pem(&leaf).map_err(|_| refused())?;
        let root = openssl::x509::X509::from_pem(&ca).map_err(|_| refused())?;
        Ok(HostLeaf {
            certificate: certificate.to_der().map_err(|_| refused())?,
            key: zeroize::Zeroizing::new(key.private_key_to_pkcs8().map_err(|_| refused())?),
            roots: vec![root.to_der().map_err(|_| refused())?],
            websocket: websocket.clone(),
        })
    }))
}

/// Shipping builds have no test host leaf.
#[cfg(not(feature = "test-support"))]
fn test_credentials(_websocket: Option<OpenCarrier>) -> Option<CredentialSource> {
    None
}

/// The running relay role.
struct Role {
    relay: Relay,
    /// Lifetime of the local WebSocket bridge, when configured by the server.
    bridge: Option<stream_bridge::Listener>,
    revoked: Arc<RwLock<HashSet<HostId>>>,
    name: String,
    port: u16,
    leaf: String,
    roots: Vec<String>,
}

/// The running relay paths and what they were started for.
struct Paths {
    running: Arc<RelayPaths>,
    specs: Vec<RelaySpec>,
}

/// A prepared host DNS refresh. Linux work can block on the host resolver.
pub(super) enum DnsRefresh {
    /// An inactive node or a synchronous result.
    Ready(io::Result<bool>),
    /// Host resolver work that can run without the node owner lock.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    Blocking(Box<dyn FnOnce() -> io::Result<bool> + Send>),
}

impl From<io::Result<bool>> for DnsRefresh {
    /// Use a synchronous outcome when there is no blocking resolver work.
    fn from(result: io::Result<bool>) -> Self {
        Self::Ready(result)
    }
}

/// The newest DNS job still waiting to run.
#[cfg(all(target_os = "linux", feature = "mesh-dns"))]
struct DnsJob {
    /// The relay intent this job may complete.
    generation: u64,
    /// The prepared node DNS snapshot and its refresh operation.
    refresh: Box<dyn FnOnce() -> io::Result<bool> + Send>,
}

/// Whether the accepted relay intent is waiting on host DNS.
#[cfg(all(target_os = "linux", feature = "mesh-dns"))]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum DnsStatus {
    /// The active list owes no host update.
    #[default]
    Clean,
    /// A failed or interrupted refresh can retry on a later event.
    Deferred,
    /// The current intent already has a refresh in progress.
    Refreshing,
}

/// Everything behind the manager's one lock (never held across an `.await`).
#[derive(Default)]
struct State {
    /// The relay transports workers can start with the current host DNS state.
    relays: Vec<RelayEntry>,
    /// The complete list to retry when host DNS was unavailable.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    pending_relays: Option<Vec<RelayEntry>>,
    /// A numeric fallback may still owe the host a refresh to retire older DNS rules.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    dns_status: DnsStatus,
    /// Incremented before admitting new intent or retiring the node.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    dns_generation: u64,
    /// Keep one worker and only the newest job waiting behind it.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    dns_worker: bool,
    /// Replaced by newer intent while the worker handles an older refresh.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    dns_job: Option<DnsJob>,
    role: Option<Role>,
    paths: Option<Paths>,
    /// The relay each relayed pair uses now, by pair label, from the paths' events.
    active: HashMap<HostId, Option<usize>>,
    schedule: Schedule,
    /// A changed list or identity needs to replace running or starting paths.
    starting: bool,
    /// Bumped by every start; a start that finishes after a newer one began closes its own.
    paths_generation: u64,
    /// A first start is running, so pairs failing at the same deadline start it only once.
    paths_starting: Option<u64>,
    /// Shared host network-change bus passed to each started [`RelayPaths`] (#580).
    network_changes: Option<NetworkChanges>,
    /// The current engine gives out its probe receiver once. Reuse it when the relay
    /// list changes without an engine restart.
    direct_answers: Option<Arc<tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Answer>>>>,
}

impl State {
    /// Invalidates a worker that has reserved a start, even before it installs paths.
    fn retire_start(&mut self) -> bool {
        if self.paths_starting.take().is_none() {
            return false;
        }
        self.paths_generation = self.paths_generation.wrapping_add(1);
        true
    }

    /// A list or identity change keeps the demand from any retired start.
    fn request_replacement(&mut self) {
        let was_starting = self.retire_start();
        self.starting |= was_starting || self.paths.is_some();
    }

    /// Whether a worker still has the current list and the right to publish.
    fn matches_start(&self, generation: u64, relays: &[RelayEntry]) -> bool {
        self.paths_generation == generation && self.relays == relays
    }

    /// Reserves paths for a queued replacement or the first pair that needs one.
    fn begin_paths(&mut self, credentials: CredentialSource) -> Option<PathsStart> {
        let wanted = self
            .schedule
            .pairs
            .values()
            .any(|pair| pair.relayed.is_some());
        let replace =
            std::mem::take(&mut self.starting) && (self.paths.is_some() || !self.relays.is_empty());
        let first = self.paths.is_none()
            && self.paths_starting.is_none()
            && wanted
            && !self.relays.is_empty();
        if !replace && !first {
            return None;
        }
        self.paths_generation = self.paths_generation.wrapping_add(1);
        let generation = self.paths_generation;
        self.paths_starting = Some(generation);
        Some(PathsStart {
            relays: self.relays.clone(),
            generation,
            credentials,
        })
    }
}

/// Clears [`State::paths_starting`] when a start ends, whichever way it ends.
struct Starting {
    state: Arc<Mutex<State>>,
    generation: u64,
}

impl Drop for Starting {
    fn drop(&mut self) {
        let mut state = lock(&self.state);
        if state.paths_starting == Some(self.generation) {
            state.paths_starting = None;
        }
    }
}

/// The node's relay role and relay paths.
pub(super) struct RelayManager {
    owner: Arc<SharedOwner>,
    state: Arc<Mutex<State>>,
    /// The relay's own runtime, made on first use: plugin actions run outside any runtime,
    /// and relayed packets should not share the agent's event loop. Its two worker threads
    /// park when nothing is relayed, so an idle node pays no wakeups (D81); a node with no
    /// relays and no role never creates it.
    runtime: OnceLock<tokio::runtime::Runtime>,
    /// Serializes `redirect` updates so rapid snapshots never install an older candidate list
    /// over a newer one (#580, P2-5).
    redirect_lock: Arc<tokio::sync::Mutex<()>>,
}

impl Drop for RelayManager {
    fn drop(&mut self) {
        // Dropping a runtime from inside another one panics; let it wind down on its own.
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// Recover a mutex lock, taking the data of a poisoned one (no invariant spans a panic here).
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The Mac node's way to move a peer to a direct address.
#[cfg(target_os = "macos")]
fn direct_move(node: &crate::node::Node, peer: &Peer) -> io::Result<Option<DirectMove>> {
    node.relay_direct_move(peer).map(Some)
}

/// The Linux node's way to move a peer to a direct address, if its engine has one.
#[cfg(target_os = "linux")]
fn direct_move(node: &crate::node::Node, peer: &Peer) -> io::Result<Option<DirectMove>> {
    node.relay_direct_move(peer)
}

/// Hands the relay paths the node's engine callbacks, taking the owner lock only for the
/// moment each callback is built.
struct OwnerUpdater(Arc<SharedOwner>);

impl OwnerUpdater {
    /// Run `run` on the restored node under the owner lock, briefly.
    fn with_node<T>(&self, run: impl FnOnce(&crate::node::Node) -> io::Result<T>) -> io::Result<T> {
        let mut owner = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let node = owner
            .node()
            .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))?;
        run(node)
    }
}

impl EndpointUpdater for OwnerUpdater {
    fn starts_from_both_ends(&self) -> bool {
        self.with_node(|node| Ok(node.relay_starts_from_both_ends()))
            .unwrap_or(false)
    }

    fn handshake_preparer(
        &self,
        peer: &Peer,
    ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        self.with_node(|node| node.relay_handshake_preparer(peer))
    }

    fn handshake_starter(&self, peer: &Peer) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
        self.with_node(|node| node.relay_handshake_starter(peer))
    }

    fn direct_move(&self, peer: &Peer) -> io::Result<Option<DirectMove>> {
        self.with_node(|node| direct_move(node, peer))
    }

    fn rehandshake(&self, peer: &Peer) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
        self.with_node(|node| node.relay_rehandshake(peer))
    }

    fn route_mtu_updater(&self, peer: &Peer) -> RouteMtuUpdater {
        match self.with_node(|node| Ok(node.relay_route_mtu_updater(peer))) {
            Ok(updater) => updater,
            // A stopped node has no route to update; a later reinstall builds a new one.
            Err(_) => Arc::new(|_| Ok(())),
        }
    }

    fn restorer(&self, peer: &Peer) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        let owner = self.0.clone();
        let key = active_key(peer);
        Ok(Arc::new(move || {
            OwnerUpdater(owner.clone()).with_node(|node| node.restore_relay_endpoint(key))
        }))
    }
}

/// Result of applying a pushed [`RelayList`] to [`RelayManager`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SetListOutcome {
    /// Whether the relay role accepted the update.
    pub accepted: bool,
    /// The UDP port the relay role serves on, when active.
    pub serving: Option<u16>,
    /// Whether the local WebSocket stream entrance is listening.
    pub websocket: bool,
}

impl SetListOutcome {
    /// Default reply when no relay manager is attached to the plugin.
    pub(super) const fn unchanged() -> Self {
        Self {
            accepted: true,
            serving: None,
            websocket: false,
        }
    }
}

impl RelayManager {
    /// A manager for `owner`'s node that starts from the relay list saved last (D285).
    pub(super) fn new(owner: Arc<SharedOwner>, saved: &RelayList) -> Arc<Self> {
        #[cfg(feature = "mesh-dns")]
        crate::dns_integration::set_protected_relay_hosts(
            saved.relays.iter().map(|relay| relay.name.as_str()),
        );
        let state = State {
            #[cfg(not(all(target_os = "linux", feature = "mesh-dns")))]
            relays: saved.relays.clone(),
            #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
            pending_relays: (!saved.relays.is_empty()).then(|| saved.relays.clone()),
            ..State::default()
        };
        Arc::new(Self {
            owner,
            state: Arc::new(Mutex::new(state)),
            runtime: OnceLock::new(),
            redirect_lock: Arc::new(tokio::sync::Mutex::new(())),
        })
    }

    /// The relay runtime's handle, creating the runtime on first use.
    fn handle(&self) -> Option<tokio::runtime::Handle> {
        if let Some(runtime) = self.runtime.get() {
            return Some(runtime.handle().clone());
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("infraternal-relay")
            .enable_all()
            .build()
            .inspect_err(|error| tracing::warn!(%error, "relay: no runtime"))
            .ok()?;
        let handle = runtime.handle().clone();
        if let Err(runtime) = self.runtime.set(runtime) {
            runtime.shutdown_background();
        }
        Some(handle)
    }

    /// Run `future` on the relay runtime.
    fn spawn(&self, future: impl std::future::Future<Output = ()> + Send + 'static) {
        if let Some(handle) = self.handle() {
            handle.spawn(future);
        }
    }

    /// Applies a pushed list. The caller holds `Owner` while preparing any DNS work.
    pub(super) fn set_list<R: Into<DnsRefresh>>(
        self: &Arc<Self>,
        list: &RelayList,
        directory: Option<&std::path::Path>,
        refresh_dns: impl FnOnce() -> R,
    ) -> SetListOutcome {
        let (accepted, serving, websocket) = self.set_role(list, directory);
        let ready = self.install_relays(&list.relays, refresh_dns);
        if let Err(error) = ready {
            tracing::warn!(%error, "relay: host DNS could not be updated");
            return SetListOutcome {
                accepted: false,
                serving,
                websocket,
            };
        }
        SetListOutcome {
            accepted,
            serving,
            websocket,
        }
    }

    /// Retries saved or deferred intent on activation. Returns true when a path can start.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    pub(super) fn activate_pending<R: Into<DnsRefresh>>(
        self: &Arc<Self>,
        refresh_dns: impl FnOnce() -> R,
    ) -> bool {
        let pending = lock(&self.state).pending_relays.clone();
        let Some(pending) = pending else {
            return false;
        };
        match self.install_relays(&pending, refresh_dns) {
            Ok(ready) => ready,
            Err(error) => {
                tracing::warn!(%error, "relay: saved relay names are waiting for host DNS");
                false
            }
        }
    }

    /// Requalify the named paths when a key change restarts the relay workers.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    pub(super) fn recheck_named_paths(self: &Arc<Self>, refresh_dns: impl FnOnce() -> DnsRefresh) {
        {
            let mut state = lock(&self.state);
            if state.pending_relays.is_none() && requires_host_dns(&state.relays) {
                state.pending_relays = Some(state.relays.clone());
            }
        }
        self.activate_pending(refresh_dns);
    }

    /// Publish withdrawals and listed UDP first. Only the current DNS result can
    /// release the rest of the list for new connections.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    fn install_relays<R: Into<DnsRefresh>>(
        self: &Arc<Self>,
        relays: &[RelayEntry],
        refresh_dns: impl FnOnce() -> R,
    ) -> io::Result<bool> {
        let mut state = lock(&self.state);
        if state.pending_relays.as_deref() == Some(relays)
            && state.dns_status == DnsStatus::Refreshing
        {
            // A fresh activation is evidence that the old resolver snapshot may be stale.
            // Advance the epoch so that snapshot cannot finish this intent, then coalesce
            // one replacement job behind the worker. This retry has no timer or idle wake.
            state.dns_generation = state.dns_generation.wrapping_add(1);
            let generation = state.dns_generation;
            drop(state);
            return match refresh_dns().into() {
                DnsRefresh::Ready(result) => self.finish_dns(generation, result),
                DnsRefresh::Blocking(refresh) => {
                    self.queue_dns(DnsJob {
                        generation,
                        refresh,
                    });
                    Ok(true)
                }
            };
        }
        if state.relays == relays && state.pending_relays.is_none() {
            return Ok(true);
        }
        let refresh = relays.is_empty()
            || state.dns_status != DnsStatus::Clean
            || requires_host_dns(relays)
            || requires_host_dns(&state.relays)
            || state
                .pending_relays
                .as_deref()
                .is_some_and(requires_host_dns);
        state.dns_generation = state.dns_generation.wrapping_add(1);
        let generation = state.dns_generation;
        state.dns_job = None;
        state.dns_status = if refresh {
            DnsStatus::Refreshing
        } else {
            DnsStatus::Clean
        };
        state.pending_relays = refresh.then(|| relays.to_vec());
        crate::dns_integration::set_protected_relay_hosts(
            relays.iter().map(|entry| entry.name.as_str()),
        );
        if !refresh {
            self.publish_relays(state, relays);
            return Ok(true);
        }
        // A retry of current named paths only happens after a failure or down.
        // Only the transports that can dial without resolving a name start now.
        self.publish_relays(state, &numeric_udp_relays(relays));
        match refresh_dns().into() {
            DnsRefresh::Ready(result) => self.finish_dns(generation, result),
            DnsRefresh::Blocking(refresh) => {
                self.queue_dns(DnsJob {
                    generation,
                    refresh,
                });
                Ok(true)
            }
        }
    }

    /// Keep synchronous protected name publication on other platforms.
    #[cfg(not(all(target_os = "linux", feature = "mesh-dns")))]
    fn install_relays<R: Into<DnsRefresh>>(
        &self,
        relays: &[RelayEntry],
        refresh_dns: impl FnOnce() -> R,
    ) -> io::Result<bool> {
        let state = lock(&self.state);
        if state.relays == relays {
            return Ok(true);
        }
        drop(state);
        #[cfg(feature = "mesh-dns")]
        crate::dns_integration::set_protected_relay_hosts(
            relays.iter().map(|entry| entry.name.as_str()),
        );
        let DnsRefresh::Ready(result) = refresh_dns().into();
        #[cfg(feature = "mesh-dns")]
        if result.is_err() {
            crate::dns_integration::set_protected_relay_hosts(
                lock(&self.state)
                    .relays
                    .iter()
                    .map(|entry| entry.name.as_str()),
            );
        }
        if !result? && !relays.is_empty() {
            return Ok(false);
        }
        self.publish_relays(lock(&self.state), relays);
        Ok(true)
    }

    /// Queue at most one DNS job behind the current request. A busy resolver
    /// never holds the owner lock or the relay state lock.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    fn queue_dns(self: &Arc<Self>, job: DnsJob) {
        let Some(handle) = self.handle() else {
            let _ = self.finish_dns(
                job.generation,
                Err(io::Error::other("relay DNS runtime unavailable")),
            );
            return;
        };
        let mut state = lock(&self.state);
        if state.dns_generation != job.generation {
            return;
        }
        state.dns_job = Some(job);
        if state.dns_worker {
            return;
        }
        state.dns_worker = true;
        let manager = Arc::downgrade(self);
        handle.spawn_blocking(move || {
            while let Some(current) = manager.upgrade() {
                let job = {
                    let mut state = lock(&current.state);
                    let Some(job) = state.dns_job.take() else {
                        state.dns_worker = false;
                        break;
                    };
                    job
                };
                drop(current);
                let result = (job.refresh)();
                if let Some(current) = manager.upgrade()
                    && let Err(error) = current.finish_dns(job.generation, result)
                {
                    tracing::warn!(%error, "relay: host DNS could not be updated");
                }
            }
        });
    }

    /// Publish the full relay list only after its own refresh passes. A cleanup
    /// error never restores withdrawn paths, and a later event can retry it.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    fn finish_dns(&self, generation: u64, result: io::Result<bool>) -> io::Result<bool> {
        let mut state = lock(&self.state);
        if state.dns_generation != generation {
            return Ok(false);
        }
        if matches!(result, Ok(true)) {
            state.dns_status = DnsStatus::Clean;
            if let Some(relays) = state.pending_relays.take() {
                self.publish_relays(state, &relays);
            }
            return Ok(true);
        }
        state.dns_status = DnsStatus::Deferred;
        if let Err(error) = &result {
            crate::dns_integration::set_protected_relay_hosts(
                state.relays.iter().map(|entry| entry.name.as_str()),
            );
            if !state.relays.is_empty() || state.pending_relays.as_ref().is_some_and(Vec::is_empty)
            {
                tracing::warn!(%error, "relay: DNS refresh deferred; applying listed UDP or withdrawal");
                return Ok(true);
            }
        }
        if state.relays.is_empty() {
            result
        } else {
            Ok(true)
        }
    }

    /// Commit the available relay set and schedule its first work.
    fn publish_relays(&self, mut state: std::sync::MutexGuard<'_, State>, relays: &[RelayEntry]) {
        // Pairs installed while no relay was listed had no deadline; they get one now.
        let first_relays = state.relays.is_empty() && !relays.is_empty();
        if state.relays != relays {
            relays.clone_into(&mut state.relays);
            state.request_replacement();
            if relays.is_empty() {
                for pair in state.schedule.pairs.values_mut() {
                    pair.relayed = None;
                }
                state.active.clear();
            }
        }
        let pending: Vec<(NodeId, u64, Duration)> = if first_relays {
            let now = SystemTime::now();
            state
                .schedule
                .pairs
                .iter()
                .filter(|(_, pair)| pair.relayed.is_none())
                .map(|(node, pair)| {
                    let waited = now.duration_since(pair.installed).unwrap_or_default();
                    (*node, pair.generation, GRACE.saturating_sub(waited))
                })
                .collect()
        } else {
            Vec::new()
        };
        drop(state);
        self.start_paths();
        for (node, generation, wait) in pending {
            self.deadline(node, generation, wait);
        }
    }

    /// Stop pair paths after the node removes its mesh interface and private key.
    pub(super) fn mesh_down(&self) {
        let paths = {
            let mut state = lock(&self.state);
            state.paths_generation = state.paths_generation.wrapping_add(1);
            state.paths_starting = None;
            state.starting = false;
            state.schedule.pairs.clear();
            state.active.clear();
            state.direct_answers = None;
            #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
            {
                state.dns_generation = state.dns_generation.wrapping_add(1);
                if state.dns_status == DnsStatus::Refreshing {
                    state.dns_status = DnsStatus::Deferred;
                }
                state.dns_job = None;
                let relays = std::mem::take(&mut state.relays);
                if state.pending_relays.is_none() && !relays.is_empty() {
                    state.pending_relays = Some(relays);
                }
            }
            state.paths.take().map(|paths| paths.running)
        };
        if let Some(paths) = paths {
            self.spawn(async move { paths.shutdown(false).await });
        }
    }

    /// Rebuild pair tokens from the node's newly committed mesh identity.
    pub(super) fn identity_changed(&self) {
        {
            let mut state = lock(&self.state);
            state.request_replacement();
            if state.paths.is_some() {
                state.active.clear();
            }
        }
        self.start_paths();
    }

    /// Judge `node` once, `wait` from now (D81: one timer per installed peer, never repeated).
    fn deadline(&self, node: NodeId, generation: u64, wait: Duration) {
        let owner = self.owner.clone();
        let state = self.state.clone();
        self.spawn(async move {
            // sleep: this pair's one deadline.
            tokio::time::sleep(wait).await;
            judge(&owner, &state, node, generation, false).await;
        });
    }

    /// Run the relay role `list.serve` asks for, if any, and return its bound port.
    fn set_role(
        &self,
        list: &RelayList,
        directory: Option<&std::path::Path>,
    ) -> (bool, Option<u16>, bool) {
        let Some(serve) = &list.serve else {
            if let Some(role) = lock(&self.state).role.take() {
                self.spawn(role.relay.close());
            }
            return (true, None, false);
        };
        let revoked: HashSet<HostId> = serve
            .revoked
            .iter()
            .filter_map(|host| HostId::parse(host))
            .collect();
        let mut state = lock(&self.state);
        if let Some(role) = state.role.as_mut()
            && role.name == serve.name
            && role.port == serve.port
        {
            let mut accepted = true;
            if role.leaf != serve.leaf || role.roots != serve.roots {
                // A renewed leaf or CA set: new handshakes get it, open connections keep theirs.
                let renewed = Credentials::from_pem(&serve.leaf, &serve.roots)
                    .and_then(|credentials| role.relay.set_credentials(credentials));
                if renewed.is_ok() {
                    role.leaf.clone_from(&serve.leaf);
                    role.roots.clone_from(&serve.roots);
                } else {
                    accepted = false;
                    tracing::warn!("relay: a renewed relay leaf was refused; keeping the old one");
                }
            }
            *role
                .revoked
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = revoked;
            role.relay.recheck();
            if !serve.websocket {
                role.bridge = None;
            } else if role.bridge.is_none() {
                role.bridge = self.open_bridge(&role.relay, directory);
            }
            return (
                accepted,
                role.relay.local_addr().ok().map(|address| address.port()),
                role.bridge.is_some(),
            );
        }
        if let Some(old) = state.role.take() {
            self.spawn(old.relay.close());
        }
        let Ok(credentials) = Credentials::from_pem(&serve.leaf, &serve.roots) else {
            tracing::warn!("relay: the relay leaf was refused; not serving");
            return (false, None, false);
        };
        let revoked = Arc::new(RwLock::new(revoked));
        let admission: Admission = {
            let revoked = revoked.clone();
            Arc::new(move |host| {
                !revoked
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .contains(&host)
            })
        };
        let Some(runtime) = self.handle() else {
            tracing::warn!("relay: no runtime; not serving");
            return (false, None, false);
        };
        let _entered = runtime.enter();
        let listen = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), serve.port);
        match Relay::start(listen, credentials, Limits::default(), admission) {
            Ok(relay) => {
                let port = relay.local_addr().ok().map(|address| address.port());
                tracing::info!(port = ?port, name = %serve.name, "relay: serving");
                let bridge = if serve.websocket {
                    self.open_bridge(&relay, directory)
                } else {
                    None
                };
                let websocket = bridge.is_some();
                state.role = Some(Role {
                    bridge,
                    relay,
                    revoked,
                    name: serve.name.clone(),
                    port: serve.port,
                    leaf: serve.leaf.clone(),
                    roots: serve.roots.clone(),
                });
                (true, port, websocket)
            }
            Err(error) => {
                tracing::warn!(port = serve.port, %error, "relay: could not bind the relay port");
                (true, None, false)
            }
        }
    }

    /// Attach the private stream entrance to this relay's existing forwarding table.
    fn open_bridge(
        &self,
        relay: &Relay,
        directory: Option<&std::path::Path>,
    ) -> Option<stream_bridge::Listener> {
        let runtime = self.handle()?;
        let _entered = runtime.enter();
        stream_bridge::Listener::bind(directory?, relay.stream_acceptor())
            .inspect_err(
                |error| tracing::warn!(kind = ?error.kind(), "relay: HTTPS entrance unavailable"),
            )
            .ok()
    }

    /// Start (or replace) the relay paths in the background, when they are needed: names
    /// resolve and the host leaf is read there, never under the plugin lock.
    fn start_paths(&self) {
        if let Some(start) = begin_paths(&self.state) {
            self.spawn(run_paths(self.owner.clone(), self.state.clone(), start));
        }
    }

    /// Reports relay intent that still waits for host DNS: a named path not yet
    /// admitted, or a refresh that is running or deferred to a later event.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    pub(super) fn dns_pending(&self) -> bool {
        let state = lock(&self.state);
        state.pending_relays.is_some() || state.dns_status != DnsStatus::Clean
    }

    /// Whether any relay is listed, so a configuration needs relay deadlines at all.
    pub(super) fn has_relays(&self) -> bool {
        !lock(&self.state).relays.is_empty()
    }

    /// A complete configuration was accepted: release removed peers and give every new or
    /// changed peer its one relay deadline.
    ///
    /// `started` is when the chunk that completed it began to apply, so a handshake made
    /// while it applied counts as proof of the direct path; `counters` are the engine's
    /// counters read then. What counts as changed: for a relayed pair only its keys (they
    /// name its pair tokens), so the candidates and endpoint the coordinator republishes
    /// whenever it sees a NAT mapping move do not drop a working relay. For any other pair a
    /// change restarts its deadline unless it still has a live session (an idle direct pair
    /// shows no new handshake for up to two minutes, which is no failure). A node with no
    /// relay listed sets no deadline at all.
    pub(super) fn configured(
        &self,
        config: Option<&Config>,
        started: SystemTime,
        counters: Option<&CounterMap>,
    ) {
        let Some(config) = config else {
            return;
        };
        let (relays_listed, changes) = {
            let mut state = lock(&self.state);
            let listed = !state.relays.is_empty();
            let changes = state
                .schedule
                .apply(config, started, SystemTime::now(), counters);
            (listed, changes)
        };
        let paths = lock(&self.state)
            .paths
            .as_ref()
            .map(|paths| paths.running.clone());
        if let Some(paths) = paths {
            for node in changes.released {
                let paths = paths.clone();
                self.spawn(async move { paths.release(label(node)).await });
            }
            for (node, _peer) in changes.redirected {
                let (paths, owner, state, redirect_lock) = (
                    paths.clone(),
                    self.owner.clone(),
                    self.state.clone(),
                    self.redirect_lock.clone(),
                );
                // Run on the relay runtime after configure returns the live node.
                // Serialize and re-read the latest peer from `state.schedule.pairs` so rapid
                // snapshots can never install an older candidate list over a newer one (#580).
                self.spawn(async move {
                    let _serial = redirect_lock.lock().await;
                    let Some(peer) = lock(&state)
                        .schedule
                        .pairs
                        .get(&node)
                        .map(|pair| pair.peer.clone())
                    else {
                        return;
                    };
                    let mut updater = OwnerUpdater(owner);
                    if let Err(error) = paths.redirect(&mut updater, label(node), &peer).await {
                        tracing::warn!(peer = node.0, %error, "relay: could not take new addresses");
                    }
                });
            }
        }
        if !relays_listed {
            return;
        }
        for (node, generation) in changes.due {
            self.deadline(node, generation, GRACE);
        }
    }

    /// Give started relay paths the host bus for both recovery paths. Store the bus
    /// without starting the relay runtime while there are no relays to use (D81, #580).
    pub(super) fn set_network_changes(&self, changes: NetworkChanges) {
        lock(&self.state).network_changes = Some(changes);
    }

    /// The relay and carrier selected for this pair. A connected standby alone does not
    /// establish that the pair uses a relay.
    pub(super) fn active_relay(&self, node: NodeId) -> Option<(String, &'static str)> {
        let state = lock(&self.state);
        let paths = state.paths.as_ref()?;
        let (slot, transport) = paths.running.active_carrier(label(node))?;
        let name = paths
            .specs
            .get(paths.running.relay_index(slot))?
            .name
            .clone();
        Some((name, transport))
    }

    /// The relays this node knows, the role it serves and its relayed pairs, for
    /// `mesh.status` and `relay status`.
    pub(super) fn status(&self) -> serde_json::Value {
        let state = lock(&self.state);
        let names: Vec<&str> = state.paths.as_ref().map_or_default(|paths| {
            paths
                .specs
                .iter()
                .map(|relay| relay.name.as_str())
                .collect()
        });
        let relayed: Vec<serde_json::Value> = state
            .schedule
            .pairs
            .iter()
            .filter_map(|(node, pair)| {
                let reason = pair.relayed?;
                let via = state
                    .active
                    .get(&label(*node))
                    .copied()
                    .flatten()
                    .and_then(|index| {
                        let running = &state.paths.as_ref()?.running;
                        names.get(running.relay_index(index)).copied()
                    });
                Some(serde_json::json!({
                    "node": node.0,
                    "via": via,
                    "warm_standby": state.paths.as_ref().is_some_and(|paths|
                        paths.running.warm_standby(label(*node))),
                    "because": reason.sentence(),
                }))
            })
            .collect();
        serde_json::json!({
            "relays": state.relays.iter().map(|relay| {
                let transport = state.paths.as_ref().and_then(|paths| {
                    let index = paths.specs.iter().position(|spec| spec.name == relay.name)?;
                    paths.running.transport(index)
                });
                serde_json::json!({
                    "name": relay.name,
                    "port": relay.port,
                    "connected": transport.is_some(),
                    "transport": transport,
                })
            }).collect::<Vec<_>>(),
            "serving": state.role.as_ref().map(|role| serde_json::json!({
                "name": role.name,
                "port": role.relay.local_addr().ok().map(|address| address.port()),
                "hosts": role.relay.stats().hosts,
                "links": role.relay.stats().links,
                // Counters only, never per-pair records (D402 Q8).
                "forwarded": role.relay.stats().forwarded,
                "dropped": role.relay.stats().dropped,
            })),
            "relayed": relayed,
            // Data-path counters of the relay paths, while they run: what went through a relay,
            // and what could not (no link yet, or too large for the relay's DATAGRAM size).
            "paths": state.paths.as_ref().map(|paths| {
                let carried = paths.running.stats();
                serde_json::json!({
                    "sent": carried.sent,
                    "received": carried.received,
                    "unlinked": carried.unlinked,
                    "too_large": carried.too_large,
                    "probes_sent": carried.probes_sent,
                })
            }),
        })
    }
}

/// What one start of the relay paths runs with.
struct PathsStart {
    relays: Vec<RelayEntry>,
    generation: u64,
    credentials: CredentialSource,
}

/// Whether the relay paths should start now, and with what.
///
/// They start only once some pair needs a relay (a pair marked relayed), and are replaced
/// when the list changed while they run. A node whose pairs all go direct never connects to
/// a relay, so it pays no keep-alive wakeups (D81); the first relayed pair waits one QUIC
/// handshake more after its 5.5 s deadline. The slow-keep-alive home relay (D402 Q5) replaces
/// this in slice 1b.
fn begin_paths(state: &Arc<Mutex<State>>) -> Option<PathsStart> {
    let credentials = CREDENTIALS
        .get()
        .cloned()
        .or_else(|| test_credentials(None))?;
    lock(state).begin_paths(credentials)
}

/// Start the relay paths now if [`begin_paths`] says so, from inside a relay task. A plain
/// function on purpose: `run_paths` spawns `judge`, and `judge` calling `run_paths` directly
/// would make the two futures contain each other's types.
fn start_paths_now(owner: Arc<SharedOwner>, state: Arc<Mutex<State>>) {
    if let Some(start) = begin_paths(&state) {
        spawn(run_paths(owner, state, start));
    }
}

/// Named UDP paths and HTTPS paths need the host's protected DNS route.
#[cfg(all(target_os = "linux", feature = "mesh-dns"))]
fn requires_host_dns(relays: &[RelayEntry]) -> bool {
    relays
        .iter()
        .any(|relay| relay.websocket || relay.listed_ipv4().is_none())
}

/// Keep only listed UDP paths while DNS is unavailable. The original name stays
/// on each entry for relay certificate and pair-token verification.
#[cfg(all(target_os = "linux", feature = "mesh-dns"))]
fn numeric_udp_relays(relays: &[RelayEntry]) -> Vec<RelayEntry> {
    relays
        .iter()
        .filter(|relay| relay.listed_ipv4().is_some())
        .cloned()
        .map(|mut relay| {
            relay.websocket = false;
            relay
        })
        .collect()
}

/// Start the relay paths for `start.relays`, replacing running ones, then move every pair
/// that wants a relay onto them.
async fn run_paths(owner: Arc<SharedOwner>, state: Arc<Mutex<State>>, start: PathsStart) {
    let PathsStart {
        relays,
        generation,
        credentials,
    } = start;
    let _starting = Starting {
        state: state.clone(),
        generation,
    };
    // Existing numeric paths can carry traffic while newly admitted names resolve.
    let specs = if relays.is_empty() {
        Vec::new()
    } else {
        resolve(&relays).await
    };
    if !relays.is_empty() && specs.is_empty() {
        tracing::warn!("relay: no transport is reachable for the listed relays");
    }
    let old = {
        let mut state = lock(&state);
        if !state.matches_start(generation, &relays) {
            return;
        }
        state.paths.take()
    };
    if let Some(old) = old {
        old.running.shutdown(relays.is_empty()).await;
    }
    if specs.is_empty() || !lock(&state).matches_start(generation, &relays) {
        return;
    }
    let network_changes = lock(&state).network_changes.clone();
    let started = {
        let mut owner = owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !lock(&state).matches_start(generation, &relays) {
            return;
        }
        let Ok(node) = owner.node() else {
            return;
        };
        let (Ok(secret), Some(port)) = (node_pair_secret(node), node.listen_port()) else {
            return;
        };
        let probes = node.direct_probes().and_then(|(probes, answers)| {
            let mut state = lock(&state);
            if let Some(answers) = answers {
                state.direct_answers = Some(Arc::new(tokio::sync::Mutex::new(answers)));
            }
            state
                .direct_answers
                .clone()
                .map(|answers| (probes, answers))
        });
        let (events, queue) = tokio::sync::mpsc::channel(256);
        let fallback = credentials()
            .ok()
            .and_then(|host| host.websocket)
            .map(|open| TcpFallback {
                open,
                credentials: {
                    let credentials = credentials.clone();
                    Arc::new(move || credentials()?.credentials().try_into())
                },
            });
        let source = credentials.clone();
        let client_config = move || {
            source()
                .map(HostLeaf::credentials)
                .and_then(infraternal_plugin_relay::tls::client_config)
        };
        RelayPaths::start_with_fallback(
            secret,
            port,
            specs.clone(),
            client_config,
            fallback,
            events,
        )
        .map(|paths| match probes {
            Some((probes, answers)) => paths.with_retained_direct_probes(probes, answers),
            _ => paths,
        })
        .map(|paths| match network_changes.as_ref() {
            Some(changes) => paths.with_network_changes(changes),
            None => paths,
        })
        .map(|paths| (paths, queue))
    };
    let Ok((paths, mut queue)) = started else {
        tracing::warn!("relay: the relay paths could not start");
        return;
    };
    // A retiring list and the publication compete under the same state lock.
    let publication = {
        let mut locked = lock(&state);
        if locked.matches_start(generation, &relays) {
            locked.paths = Some(Paths {
                running: Arc::new(paths),
                specs,
            });
            // Waiting pairs keep their deadline tasks. Rejudge pairs that already failed.
            Ok(take_rejudges(&mut locked))
        } else {
            Err(paths)
        }
    };
    let rejudge = match publication {
        Ok(rejudge) => rejudge,
        Err(retired) => {
            retired.close().await;
            return;
        }
    };
    for (node, pair_generation) in rejudge {
        let owner = owner.clone();
        let state = state.clone();
        spawn(async move {
            judge(&owner, &state, node, pair_generation, true).await;
        });
    }
    let events_state = state.clone();
    spawn(async move {
        while let Some(event) = queue.recv().await {
            let mut state = lock(&events_state);
            if state.paths_generation != generation {
                break;
            }
            if let Event::Active { peer, relay } = event {
                state.active.insert(peer, relay);
            }
        }
    });
}

/// Read this node's static mesh secret as a relay [`relay_path::PairSecret`] (D402 Q8).
#[cfg(target_os = "linux")]
fn node_pair_secret(node: &crate::node::Node) -> io::Result<relay_path::PairSecret> {
    node.relay_pair_secret()
}

/// Read this Mac node's static mesh secret as a relay [`relay_path::PairSecret`] (D402 Q8).
#[cfg(target_os = "macos")]
fn node_pair_secret(node: &crate::node::Node) -> io::Result<relay_path::PairSecret> {
    let key = node.relay_private_key()?;
    relay_path::PairSecret::from_private(&key)
}

/// The deadline of one installed peer: relay it if it has had no handshake since then, or
/// at once when `relayed` (it was relayed before and its paths were replaced).
async fn judge(
    owner: &Arc<SharedOwner>,
    state: &Arc<Mutex<State>>,
    node: NodeId,
    generation: u64,
    relayed: bool,
) {
    let (pair, paths) = {
        let state = lock(state);
        let Some(pair) = state
            .schedule
            .pairs
            .get(&node)
            .filter(|pair| pair.generation == generation)
        else {
            return;
        };
        if pair.relayed.is_some() {
            return;
        }
        (
            pair.clone(),
            state.paths.as_ref().map(|paths| paths.running.clone()),
        )
    };
    let failed = relayed || {
        let mut owner = owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Ok(node) = owner.node() else {
            return;
        };
        let Ok(counters) = node.counters() else {
            return;
        };
        relay_path::direct_failed(counters.get(&active_key(&pair.peer)), pair.installed)
    };
    if !failed {
        return;
    }
    let Some(paths) = paths else {
        // No relay connection yet: this pair is the first that needs one. Mark it, start the
        // paths, and they relay it as soon as they run (see `run_paths`).
        if let Some(entry) = lock(state)
            .schedule
            .pairs
            .get_mut(&node)
            .filter(|entry| entry.generation == generation)
        {
            entry.relayed = Some(Reason::NoHandshake);
        }
        start_paths_now(owner.clone(), state.clone());
        return;
    };
    let mut updater = OwnerUpdater(owner.clone());
    match paths
        .relay_with_endpoint(&mut updater, label(node), &pair.peer)
        .await
    {
        Ok(endpoint) => {
            if !mark_relayed_if_current(&paths, state, node, generation, endpoint).await {
                return;
            }
            tracing::info!(
                peer = node.0,
                because = Reason::NoHandshake.sentence(),
                "relay: pair relayed"
            );
        }
        Err(error) => tracing::warn!(peer = node.0, %error, "relay: could not relay the pair"),
    }
}

/// Take only already-failed pairs when relay paths are replaced; their original deadline tasks
/// remain the only timers for every pair that has not failed yet.
fn take_rejudges(state: &mut State) -> Vec<(NodeId, u64)> {
    state
        .schedule
        .pairs
        .iter_mut()
        .filter_map(|(node, pair)| pair.relayed.take().map(|_| (*node, pair.generation)))
        .collect()
}

/// Record a completed relay setup, or remove its shim if configuration replaced that pair while
/// the async setup was in flight.
async fn mark_relayed_if_current(
    paths: &RelayPaths,
    state: &Arc<Mutex<State>>,
    node: NodeId,
    generation: u64,
    endpoint: SocketAddr,
) -> bool {
    let current = {
        let mut state = lock(state);
        if let Some(pair) = state
            .schedule
            .pairs
            .get_mut(&node)
            .filter(|pair| pair.generation == generation)
        {
            pair.relayed.get_or_insert(Reason::NoHandshake);
            true
        } else {
            false
        }
    };
    if !current {
        paths.release_if(label(node), endpoint).await;
    }
    current
}

/// Run `future` on the runtime of the task calling it (always the relay runtime here).
fn spawn(future: impl std::future::Future<Output = ()> + Send + 'static) {
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(future);
    }
}

#[cfg(test)]
mod tests {
    //! Labels and reasons; the role and paths run in the namespace proof and relay tests.
    #![allow(clippy::expect_used, clippy::unwrap_used)]
    use super::*;

    /// A pair fixture for manager state transitions that do not need a live data plane.
    pub(super) fn pair(generation: u64, relayed: Option<Reason>) -> Pair {
        Pair {
            peer: Peer {
                key: crate::policy::model::PublicKey([1; 32]),
                previous_key: None,
                previous_active: false,
                addresses: crate::policy::model::Addresses {
                    ipv4: "10.254.0.2".parse().expect("IPv4 fixture"),
                    ipv6: "fd01::2".parse().expect("IPv6 fixture"),
                },
                endpoint: None,
                candidates: Vec::new(),
                ipv4_only: false,
                side_port: false,
            },
            installed: SystemTime::now(),
            relayed,
            generation,
        }
    }

    /// A pair label depends only on the node id, and different nodes get different labels.
    #[test]
    fn labels_are_stable_and_distinct_per_node() {
        assert_eq!(label(NodeId(7)), label(NodeId(7)));
        assert_ne!(label(NodeId(7)), label(NodeId(8)));
        assert_eq!(label(NodeId(1)).0[15], 1);
    }

    /// Replacing paths keeps one deadline task for waiting pairs and rejudges failures only.
    #[test]
    fn replacement_paths_do_not_duplicate_waiting_pair_deadlines() {
        let waiting = NodeId(1);
        let failed = NodeId(2);
        let mut state = State::default();
        state.schedule.pairs.insert(waiting, pair(11, None));
        state
            .schedule
            .pairs
            .insert(failed, pair(12, Some(Reason::NoHandshake)));

        assert_eq!(take_rejudges(&mut state), vec![(failed, 12)]);
        assert_eq!(state.schedule.pairs[&waiting].relayed, None);
        assert_eq!(state.schedule.pairs[&failed].relayed, None);
    }

    /// Replacing the list during the first lookup retires it and preserves its demand.
    #[test]
    fn replacing_the_first_relay_start_queues_the_latest_list() {
        let state = Arc::new(Mutex::new(State::default()));
        let credentials: CredentialSource = Arc::new(|| Err(io::ErrorKind::NotConnected.into()));
        let old = {
            let mut state = lock(&state);
            state.relays.push(RelayEntry {
                name: "old-relay.internal".to_owned(),
                port: 443,
                addresses: Vec::new(),
                websocket: false,
            });
            state
                .schedule
                .pairs
                .insert(NodeId(1), pair(1, Some(Reason::NoHandshake)));
            state.begin_paths(credentials.clone()).expect("first start")
        };
        let retiring = Starting {
            state: state.clone(),
            generation: old.generation,
        };
        let current = {
            let mut state = lock(&state);
            state.relays[0].name = "new-relay.internal".to_owned();
            state.request_replacement();
            state.schedule.pairs.clear();
            assert!(!state.matches_start(old.generation, &old.relays));
            state.begin_paths(credentials).expect("replacement start")
        };
        drop(retiring);
        let state = lock(&state);
        assert_eq!(current.relays[0].name, "new-relay.internal");
        assert_eq!(state.paths_starting, Some(current.generation));
        assert!(state.matches_start(current.generation, &current.relays));
    }

    /// The relay reason reads as the end of "because ...".
    #[test]
    fn the_reason_reads_as_a_sentence() {
        assert_eq!(
            Reason::NoHandshake.sentence(),
            "no direct handshake within 5 seconds"
        );
    }

    /// A DNS refresh failure must still leave the listed UDP address available for dialing.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    #[test]
    fn listed_udp_relay_survives_failed_dns_refresh() {
        let _guard = crate::node_actions::RELAY_DNS_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let owner = Arc::new(SharedOwner::new(Owner {
            node: None,
            path: None,
            restore_failed: false,
            applying: None,
        }));
        let list = RelayList {
            relays: vec![
                RelayEntry {
                    name: "numeric-relay.example.org".to_owned(),
                    port: 443,
                    addresses: vec![Ipv4Addr::LOCALHOST.into()],
                    websocket: true,
                },
                RelayEntry {
                    name: "named-relay.example.org".to_owned(),
                    port: 443,
                    addresses: Vec::new(),
                    websocket: true,
                },
            ],
            serve: None,
        };
        let manager = RelayManager::new(owner.clone(), &list);
        let start = std::time::Instant::now();
        assert!(manager.activate_pending(|| Err(io::ErrorKind::NotConnected.into())));
        eprintln!(
            "saved UDP relay admission with DNS unavailable: {:?}",
            start.elapsed()
        );
        {
            let state = lock(&manager.state);
            assert_eq!(state.relays.len(), 1);
            assert_eq!(state.relays[0].listed_ipv4(), list.relays[0].listed_ipv4());
            assert_eq!(state.relays[0].name, list.relays[0].name);
            assert!(!state.relays[0].websocket);
            assert_eq!(state.pending_relays.as_ref(), Some(&list.relays));
        }
        assert!(manager.activate_pending(|| Ok(true)));
        let state = lock(&manager.state);
        assert_eq!(state.relays, list.relays);
        assert_eq!(state.pending_relays, None);
        drop(state);

        let pushed = RelayManager::new(owner, &RelayList::default());
        assert!(pushed.set_list(&list, None, || Ok(false)).accepted);
        assert!(pushed.has_relays());
        assert!(
            pushed
                .set_list(&RelayList::default(), None, || Ok(true))
                .accepted
        );

        let listed = RelayList {
            relays: numeric_udp_relays(&list.relays),
            serve: None,
        };
        assert!(
            manager
                .set_list(&listed, None, || Err(io::ErrorKind::NotConnected.into()))
                .accepted
        );
        let refreshed = std::cell::Cell::new(false);
        assert!(manager.activate_pending(|| {
            refreshed.set(true);
            Ok(true)
        }));
        assert!(
            refreshed.get(),
            "retiring named paths still needs a refresh"
        );
        assert!(
            pushed
                .set_list(&listed, None, || -> io::Result<bool> {
                    panic!("listed UDP must skip DNS refresh")
                })
                .accepted
        );
    }

    /// DNS cleanup cannot retain a list that the coordinator withdrew.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    #[test]
    fn j1804_withdrawal_precedes_dns_cleanup() {
        let _guard = lock(&crate::node_actions::RELAY_DNS_TEST_LOCK);
        let (manager, list) = dns_review_fixture();
        assert!(manager.set_list(&list, None, || Ok(true)).accepted);
        let _ = manager.set_list(&RelayList::default(), None, || {
            assert!(!manager.has_relays(), "withdrawal must precede DNS cleanup");
            Err(io::ErrorKind::NotConnected.into())
        });
        assert!(!manager.has_relays());
        assert!(manager.activate_pending(|| Ok(true)));
        assert!(
            !manager.has_relays(),
            "DNS retry must not restore the withdrawn list"
        );
    }

    /// Listed UDP is ready even while DNS is still working on the mixed list.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    #[test]
    fn j1804_mixed_list_admits_udp_before_dns_refresh() {
        let _guard = lock(&crate::node_actions::RELAY_DNS_TEST_LOCK);
        let (manager, list) = dns_review_fixture();
        assert!(
            manager
                .set_list(&list, None, || {
                    assert_eq!(
                        lock(&manager.state).relays,
                        numeric_udp_relays(&list.relays)
                    );
                    Ok(true)
                })
                .accepted
        );
        assert_eq!(lock(&manager.state).relays, list.relays);
        let _ = manager.set_list(&RelayList::default(), None, || Ok(true));
    }

    /// A stalled worker cannot delay numeric admission or revive a later withdrawal.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    #[test]
    fn j1804_stalled_dns_uses_only_current_intent() {
        let _guard = lock(&crate::node_actions::RELAY_DNS_TEST_LOCK);
        let (manager, list) = dns_review_fixture();
        let (entered, running) = std::sync::mpsc::channel();
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let (cleaned, done) = std::sync::mpsc::channel();
        {
            let _owner = manager
                .owner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(
                manager
                    .set_list(&list, None, || DnsRefresh::Blocking(Box::new(move || {
                        entered.send(()).expect("signal entered");
                        blocked.recv().expect("release old refresh");
                        Ok(true)
                    })))
                    .accepted
            );
            running
                .recv_timeout(Duration::from_secs(5))
                .expect("resolver worker starts without the owner lock");
            assert_eq!(
                lock(&manager.state).relays,
                numeric_udp_relays(&list.relays)
            );
        }
        assert!(
            manager
                .set_list(&RelayList::default(), None, || DnsRefresh::Blocking(
                    Box::new(move || {
                        cleaned.send(()).expect("signal cleanup");
                        Ok(true)
                    })
                ))
                .accepted
        );
        assert!(!manager.has_relays());
        release.send(()).expect("let old DNS complete");
        done.recv_timeout(Duration::from_secs(5))
            .expect("cleanup runs after the old request");
        assert!(
            !manager.has_relays(),
            "an older DNS result cannot revive a withdrawn path"
        );
    }

    /// A same-list activation during DNS refresh schedules one current-epoch retry.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    #[test]
    fn j1816_same_list_activation_retries_after_blocked_refresh() {
        let _guard = lock(&crate::node_actions::RELAY_DNS_TEST_LOCK);
        let (manager, list) = dns_review_fixture();
        let (first_started, first_running) = std::sync::mpsc::channel();
        let (release_first, first_waiting) = std::sync::mpsc::channel::<()>();
        let (retry_started, retry_running) = std::sync::mpsc::channel();
        let retry_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count_retry = retry_count.clone();

        assert!(
            manager
                .set_list(&list, None, || DnsRefresh::Blocking(Box::new(move || {
                    first_started.send(()).expect("signal first refresh");
                    first_waiting.recv().expect("release first refresh");
                    Ok(false)
                })))
                .accepted
        );
        first_running
            .recv_timeout(Duration::from_secs(5))
            .expect("first DNS refresh starts");

        assert!(manager.activate_pending(|| {
            DnsRefresh::Blocking(Box::new(move || {
                count_retry.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                retry_started.send(()).expect("signal DNS retry");
                Ok(true)
            }))
        }));
        release_first.send(()).expect("finish stale DNS snapshot");

        let retry_result = retry_running.recv_timeout(Duration::from_secs(5));
        assert_eq!(
            retry_count.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "expected 1 retry, got {}",
            retry_count.load(std::sync::atomic::Ordering::SeqCst)
        );
        retry_result.expect("current DNS retry starts after the stale snapshot");
    }

    /// A mixed list with one protected name and one authenticated listed UDP address.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    fn dns_review_fixture() -> (Arc<RelayManager>, RelayList) {
        let owner = Arc::new(SharedOwner::new(Owner {
            node: None,
            path: None,
            restore_failed: false,
            applying: None,
        }));
        let list = RelayList {
            relays: vec![
                RelayEntry {
                    name: "listed.example.org".into(),
                    port: 443,
                    addresses: vec![Ipv4Addr::LOCALHOST.into()],
                    websocket: true,
                },
                RelayEntry {
                    name: "named.example.org".into(),
                    port: 443,
                    addresses: Vec::new(),
                    websocket: false,
                },
            ],
            serve: None,
        };
        (RelayManager::new(owner, &RelayList::default()), list)
    }

    /// A node connects to at most one home relay and three standbys even if more are listed (D402 Q9).
    #[tokio::test]
    async fn resolve_bounds_connected_relays_to_home_plus_three_standbys() {
        let relays: Vec<RelayEntry> = (1_u8..=6)
            .map(|index| RelayEntry {
                name: format!("relay-{index}.example.org"),
                addresses: vec![std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, index))],
                port: 443,
                websocket: false,
            })
            .collect();
        let specs = resolve(&relays).await;
        assert_eq!(specs.len(), relay_path::MAX_CONNECTED_RELAYS);
        assert_eq!(specs[0].name, "relay-1.example.org");
        assert_eq!(specs[3].name, "relay-4.example.org");
    }

    /// Updating only the CA roots changes which host leaves the live relay accepts.
    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn a_relay_role_reloads_changed_ca_roots() {
        use infraternal_plugin_relay::{
            client::Client,
            testing::{Authority, Purpose},
            tls,
            wire::HostId,
        };

        const NAME: &str = "relay.example.org";
        let mut first_ca = Authority::new();
        let (leaf, key) = first_ca.issue_pem(Purpose::Relay(NAME));
        let first_root = first_ca.pem();
        let mut second_ca = Authority::new();
        let second_root = second_ca.pem();
        let owner = Arc::new(SharedOwner::new(Owner {
            node: None,
            path: None,
            restore_failed: false,
            applying: None,
        }));
        let manager = RelayManager::new(owner, &RelayList::default());
        let mut list = RelayList {
            relays: Vec::new(),
            serve: Some(crate::relay_list::ServeRelay {
                websocket: false,
                name: NAME.into(),
                port: 0,
                leaf: format!("{leaf}{key}"),
                roots: vec![first_root.clone()],
                revoked: Vec::new(),
            }),
        };
        manager.set_role(&list, None);
        list.serve.as_mut().unwrap().roots.push(second_root);
        manager.set_role(&list, None);
        let port = lock(&manager.state)
            .role
            .as_ref()
            .expect("the relay role remains running")
            .relay
            .local_addr()
            .unwrap()
            .port();
        // The role binds all IPv4 interfaces; this isolated client dials the same port on loopback.
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));

        let mut host = second_ca.issue(Purpose::Host(HostId([2; 16])));
        host.roots = first_ca.issue(Purpose::Host(HostId([3; 16]))).roots;
        let config = tls::client_config(host).unwrap();
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let (client, _notices) =
            Client::connect(&endpoint, config, address, NAME, Duration::from_secs(5))
                .await
                .expect("the relay accepts a leaf from the newly trusted CA");
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let hosts = lock(&manager.state)
                    .role
                    .as_ref()
                    .expect("the relay role remains running")
                    .relay
                    .stats()
                    .hosts;
                if hosts == 1 {
                    break;
                }
                // sleep: let the relay accept task publish registration without busy-spinning.
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the refreshed host registers with the relay");
        client
            .connection()
            .close(quinn::VarInt::from_u32(0), b"test finished");
    }
}

/// Mesh-down path cleanup is tested without starting a `WireGuard` device or relay socket.
#[cfg(test)]
mod mesh_down_review_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]
    use super::*;

    /// The `mesh.down` action clears relay pairs along with the node's mesh interface.
    #[test]
    fn mesh_down_action_clears_pair_state() {
        use infraternal_plugin_api::AgentPlugin;

        let mut plugin =
            crate::node_actions::MeshNodePlugin::from_node(crate::node::Node::default());
        plugin.relays = Some(RelayManager::new(
            plugin.owner.clone(),
            &RelayList::default(),
        ));
        {
            let manager = plugin.relays.as_ref().expect("relay manager");
            let mut state = lock(&manager.state);
            state.schedule.pairs.insert(
                NodeId(1),
                Pair {
                    peer: Peer {
                        key: crate::policy::model::PublicKey([1; 32]),
                        previous_key: None,
                        previous_active: false,
                        addresses: crate::policy::model::Addresses {
                            ipv4: "10.254.0.2".parse().expect("IPv4 fixture"),
                            ipv6: "fd01::2".parse().expect("IPv6 fixture"),
                        },
                        endpoint: None,
                        candidates: Vec::new(),
                        ipv4_only: false,
                        side_port: false,
                    },
                    installed: SystemTime::now(),
                    relayed: Some(Reason::NoHandshake),
                    generation: 3,
                },
            );
            state.active.insert(label(NodeId(1)), Some(0));
            state.starting = true;
        }

        plugin.call("mesh.down", b"{}").expect("mesh down action");

        let manager = plugin.relays.as_ref().expect("relay manager");
        let state = lock(&manager.state);
        assert!(state.schedule.pairs.is_empty());
        assert!(state.active.is_empty());
        assert!(!state.starting);
    }

    /// Mesh down invalidates a path start that is still using the previous mesh identity.
    #[test]
    fn mesh_down_invalidates_an_inflight_start() {
        let owner = Arc::new(SharedOwner::new(Owner {
            node: None,
            path: None,
            restore_failed: false,
            applying: None,
        }));
        let manager = RelayManager::new(owner, &RelayList::default());
        {
            let mut state = lock(&manager.state);
            state.paths_starting = Some(2);
            state.paths_generation = 2;
            state.starting = true;
        }

        manager.mesh_down();

        let state = lock(&manager.state);
        assert_eq!(state.paths_starting, None);
        assert!(!state.starting);
        assert_eq!(state.paths_generation, 3);
    }

    /// A key commit invalidates startup work that captured the predecessor mesh identity.
    #[test]
    fn identity_change_invalidates_an_inflight_start() {
        let owner = Arc::new(SharedOwner::new(Owner {
            node: None,
            path: None,
            restore_failed: false,
            applying: None,
        }));
        let manager = RelayManager::new(owner, &RelayList::default());
        {
            let mut state = lock(&manager.state);
            state.paths_starting = Some(4);
            state.paths_generation = 4;
        }

        manager.identity_changed();

        let state = lock(&manager.state);
        assert_eq!(state.paths_starting, None);
        assert_eq!(state.paths_generation, 5);
    }
}

/// A removed pair cannot keep the loopback shim after an async relay judgement completes.
#[cfg(all(test, feature = "test-support"))]
mod stale_relay_path_review_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]
    use super::*;
    use crate::{dataplane::Peer, relay_path::PairSecret};
    use infraternal_plugin_relay::testing::{Authority, Purpose};
    use tokio::sync::mpsc;

    /// A data-plane adapter whose callbacks succeed without touching a `WireGuard` device.
    struct TestUpdater;

    impl EndpointUpdater for TestUpdater {
        fn handshake_preparer(
            &self,
            _peer: &Peer,
        ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
            Ok(Arc::new(|| Ok(())))
        }

        fn handshake_starter(&self, _peer: &Peer) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
            Ok(Arc::new(|| {}))
        }

        fn route_mtu_updater(&self, _peer: &Peer) -> RouteMtuUpdater {
            Arc::new(|_| Ok(()))
        }
    }

    /// Make a relayable peer without opening a `WireGuard` device.
    fn test_peer(key: u8) -> Peer {
        Peer {
            key: PairSecret::from_private(&[key; 32]).unwrap().public(),
            previous_key: None,
            previous_active: false,
            addresses: crate::policy::model::Addresses {
                ipv4: "10.254.0.2".parse().unwrap(),
                ipv6: "fd01::2".parse().unwrap(),
            },
            endpoint: None,
            candidates: Vec::new(),
            ipv4_only: false,
            side_port: false,
        }
    }

    /// Start idle relay paths; the empty relay list sends no network traffic.
    fn idle_paths(host: HostId) -> Arc<RelayPaths> {
        let mut authority = Authority::new();
        let credentials = authority.issue(Purpose::Host(host));
        let (events, _receiver) = mpsc::channel(16);
        Arc::new(
            RelayPaths::start(
                PairSecret::from_private(&[1; 32]).unwrap(),
                9,
                Vec::new(),
                credentials,
                events,
            )
            .unwrap(),
        )
    }

    /// A pair removed during its relay await releases its now-stale shim and task.
    #[tokio::test]
    async fn stale_relay_judgement_releases_its_shim() {
        let node = NodeId(5);
        let host = label(node);
        let paths = idle_paths(host);
        let mut updater = TestUpdater;
        let local = paths
            .relay_with_endpoint(&mut updater, host, &test_peer(3))
            .await
            .unwrap();
        let state = Arc::new(Mutex::new(State::default()));

        assert!(!mark_relayed_if_current(&paths, &state, node, 9, local).await);
        assert!(!paths.has_registered_peer_for_test(host));
        paths.shutdown(false).await;
    }

    /// Unresolvable or IPv6-only entries in the first four slots do not starve later IPv4 relays.
    #[tokio::test]
    async fn resolve_skips_unresolvable_entries_before_applying_bound() {
        let entries = vec![
            RelayEntry {
                name: "v6-only-a.invalid".into(),
                addresses: vec!["2001:db8::1".parse().unwrap()],
                port: 3478,
                websocket: false,
            },
            RelayEntry {
                name: "v6-only-b.invalid".into(),
                addresses: vec!["2001:db8::2".parse().unwrap()],
                port: 3478,
                websocket: false,
            },
            RelayEntry {
                name: "relay-1.internal".into(),
                addresses: vec!["198.51.100.1".parse().unwrap()],
                port: 3478,
                websocket: false,
            },
            RelayEntry {
                name: "relay-2.internal".into(),
                addresses: vec!["198.51.100.2".parse().unwrap()],
                port: 3478,
                websocket: false,
            },
            RelayEntry {
                name: "relay-3.internal".into(),
                addresses: vec!["198.51.100.3".parse().unwrap()],
                port: 3478,
                websocket: false,
            },
            RelayEntry {
                name: "relay-4.internal".into(),
                addresses: vec!["198.51.100.4".parse().unwrap()],
                port: 3478,
                websocket: false,
            },
            RelayEntry {
                name: "relay-5.internal".into(),
                addresses: vec!["198.51.100.5".parse().unwrap()],
                port: 3478,
                websocket: false,
            },
        ];
        let resolved = resolve(&entries).await;
        let names: Vec<_> = resolved.iter().map(|spec| spec.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "relay-1.internal",
                "relay-2.internal",
                "relay-3.internal",
                "relay-4.internal",
            ]
        );
    }

    /// Production constructors (`MeshNodePlugin::from_node_at` ->
    /// `run_paths`) subscribe `RelayPaths` to Slice B's `NetworkChanges` bus so `Wake` clears
    /// direct-address back-offs while `Sleep` leaves them alone (#580, P1-1).
    #[cfg(all(target_os = "linux", feature = "test-support"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn production_relay_manager_wires_network_changes_bus() {
        use infraternal_plugin_api::network_change::{NetworkChangeKind, NetworkChanges};
        use infraternal_plugin_relay::{
            relay::{Limits, Relay},
            testing::{Authority, Purpose},
        };
        use std::net::IpAddr;
        use std::os::unix::fs::DirBuilderExt as _;

        let dir = std::env::temp_dir().join(format!(
            "infraternal-p1-1-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let (store, _) = crate::node_state::Store::open(&dir).unwrap();
        let secret = [21_u8; 32];
        store.write_private_key(&secret).unwrap();
        let identity = crate::dataplane::Identity {
            public_key: PairSecret::from_private(&secret).unwrap().public(),
            port: 51821,
            compact_access: false,
            #[cfg(feature = "mesh-dns")]
            dns_names: false,
            key_rotation: false,
            authority_epoch: false,
            rotation_continuity: false,
        };
        let node = crate::node::Node::with_identity_and_store_for_test(identity, store);
        let bus = NetworkChanges::new();
        let plugin = crate::node_actions::MeshNodePlugin::from_node_at(node, &dir, Some(&bus));
        let manager = plugin.relays.as_ref().expect("relay manager");
        assert!(manager.runtime.get().is_none());

        let mut authority = Authority::new();
        let relay = Relay::start(
            "127.0.0.1:0".parse().unwrap(),
            authority.issue(Purpose::Relay("relay.example.org")),
            Limits::default(),
            Arc::new(|_| true),
        )
        .unwrap();
        let relay_port = relay.local_addr().unwrap().port();
        let host_creds = authority.issue(Purpose::Host(HostId([21; 16])));
        let host_cert = host_creds.chain[0].as_ref().to_vec();
        let host_key = host_creds.key.secret_der().to_vec();
        let host_roots: Vec<Vec<u8>> = host_creds
            .roots
            .iter()
            .map(|root| root.as_ref().to_vec())
            .collect();
        let credentials: CredentialSource = Arc::new(move || {
            Ok(HostLeaf {
                certificate: host_cert.clone(),
                key: zeroize::Zeroizing::new(host_key.clone()),
                roots: host_roots.clone(),
                websocket: None,
            })
        });
        let start = PathsStart {
            relays: vec![RelayEntry {
                name: "relay.example.org".into(),
                addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                port: relay_port,
                websocket: false,
            }],
            generation: 1,
            credentials,
        };
        {
            // Seed an approved list for this loopback-only network-change fixture.
            let mut state = lock(&manager.state);
            state.relays.clone_from(&start.relays);
            state.paths_generation = start.generation;
        }
        run_paths(plugin.owner.clone(), manager.state.clone(), start).await;

        let paths = lock(&manager.state)
            .paths
            .as_ref()
            .expect("run_paths installed RelayPaths")
            .running
            .clone();
        let target: SocketAddr = (Ipv4Addr::LOCALHOST, 51820).into();
        let mut peer = test_peer(22);
        peer.endpoint = Some(target);
        let host = label(NodeId(22));
        let mut updater = TestUpdater;
        let _ = paths
            .relay_with_endpoint(&mut updater, host, &peer)
            .await
            .unwrap();
        assert!(paths.fail_direct_proof_for_test(host));
        assert!(paths.is_direct_backed_off_for_test(host, target));

        // Sleep must not clear direct back-off.
        let _ = bus.publish(NetworkChangeKind::Sleep);
        // sleep: give the subscriber task a moment to process the Sleep event.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(paths.is_direct_backed_off_for_test(host, target));

        // Wake clears direct back-off through the production-wired bus.
        let _ = bus.publish(NetworkChangeKind::Wake);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if !paths.is_direct_backed_off_for_test(host, target) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "Wake published on NetworkChanges did not clear direct back-off"
            );
            // sleep: poll until the bus subscriber processes Wake.
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        paths.shutdown(false).await;
        relay.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
