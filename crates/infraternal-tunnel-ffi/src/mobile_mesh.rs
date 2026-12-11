//! Start the shared mobile mesh node from an admitted, scoped control stream.

use crate::{
    TunnelError,
    diagnostic_log::diag,
    https_carrier::DeviceHttpsCarrier,
    mobile_relay::{self, ActiveRelay},
    packet_flow::{DevicePacketFlow, DevicePacketSettingsOwner},
    relay_carrier::{self, DeviceRelayWebSocket},
};
use infraternal_link::{
    device::{REPLY_DEADLINE, close},
    device_stream::{DeviceMeshAction, DeviceStream, RelayWake, admission_close_code},
    join::Joined,
    server_leaf_floor::{ServerLeafFloor, validity_seconds},
};
use infraternal_mesh_node::{
    engine::{
        node::Node,
        packet_flow_host::{PacketFlowHost, ProviderStore},
    },
    enrolment::Enrolment,
    node_actions::{Request, parse_action},
    peer_stats::peer_paths,
    relay_list::RelayList,
    relay_peers::label,
};
use infraternal_plugin_relay::wire::HostId;
use serde_json::json;
use std::{
    io,
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::DuplexStream,
    sync::{broadcast, watch},
    task::spawn_blocking,
};

/// Relay wakes waiting for the control link. A device relays a handful of peers at most at
/// once; beyond that the oldest wakes are dropped.
const RELAY_WAKES: usize = 16;

/// How long a new node waits for a replaced one to release the state directory.
/// That covers one unanswered settings call and the worker's own shutdown.
const LEASE_DEADLINE: Duration = REPLY_DEADLINE.saturating_mul(2);
/// The pause between attempts to take the directory lease.
const LEASE_RETRY: Duration = Duration::from_millis(20);
/// The longest wait before the expiry timer reads the wall clock again. The
/// runtime's timer does not advance while the device sleeps.
const EXPIRY_RECHECK: Duration = Duration::from_secs(30);

/// One tunnel and enrollment, held by the provider across control connections.
#[derive(uniffi::Object)]
pub struct DeviceMeshSession {
    /// The extension's backup-excluded state directory.
    directory: PathBuf,
    /// Network settings operations scoped to this provider.
    settings: Arc<dyn DevicePacketSettingsOwner>,
    /// This provider session can reconnect only as the same enrolled identity.
    joined: Arc<Joined>,
    /// Share the verified server-leaf floor across all carrier attempts.
    floor: Arc<ServerLeafFloor>,
    /// End packet delivery when this device's admission certificate expires.
    expires: SystemTime,
    /// The authenticated generation and retirement. Held only for short reads and
    /// writes, so closing the session never waits for the node or the OS.
    state: Mutex<SessionState>,
    /// The running node, kept across transient control losses. Node creation and
    /// policy changes hold this lock while they wait for the OS. Take it before
    /// `state`, never while holding `state`.
    node: Arc<Mutex<Option<MobileNode>>>,
    /// Signal an applied snapshot, a changed relay list, or a committed mesh key.
    relay_updated: watch::Sender<()>,
    /// The platform marks the relay offline during sleep and when no underlay is usable.
    relay_underlay: watch::Sender<bool>,
    /// The relay worker stays with this node across control connection replacements.
    relay_worker: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// A live view for the peer report. It holds no path-event queue.
    relay_report: Arc<Mutex<Option<ActiveRelay>>>,
    /// Relay wakes from the relay worker, sent on whichever control link is up (#837).
    /// A wake made while no link is up is dropped; the next link asks again.
    relay_wakes: broadcast::Sender<RelayWake>,
    /// Counts control links ready to carry wakes, so the relay worker asks again for pairs
    /// that still wait.
    relay_links: watch::Sender<u64>,
    /// Wake any active control worker after this provider session ends.
    stopped: watch::Sender<bool>,
    /// Becomes true once a retired session's node has stopped and let go of its state.
    torn_down: Arc<watch::Sender<bool>>,
}

/// The authenticated generation and the platform's view of the running node.
#[derive(Default)]
struct SessionState {
    /// Only the most recently authenticated carrier can dispatch coordinator actions.
    generation: u64,
    /// The newest claim handed to a carrier that has authenticated.
    claims: u64,
    /// The same plaintext endpoint is returned across control reconnections.
    flow: Option<Arc<DevicePacketFlow>>,
    /// Once retired, this enrollment cannot publish another worker.
    retired: bool,
}

/// One authenticated carrier's claim to be the session's next generation.
struct Claim {
    /// Later claims are newer carriers.
    number: u64,
    /// Set once the carrier's task is gone.
    lapsed: Arc<AtomicBool>,
}

impl Claim {
    /// Whether this carrier is still there and nothing newer has attached. Read it
    /// under the session's state lock.
    fn holds(&self, state: &SessionState) -> bool {
        !state.retired && !self.lapsed.load(Ordering::Acquire) && self.number > state.generation
    }
}

/// Lapses a claim when its carrier's task ends or is dropped. Attaching runs on
/// a blocking thread that outlives a dropped task, so it must be told.
struct ClaimGuard {
    /// The session whose state lock orders a lapse against an attach.
    session: Arc<DeviceMeshSession>,
    /// Shared with the claim.
    lapsed: Arc<AtomicBool>,
}

impl Drop for ClaimGuard {
    /// Lapse under the state lock, so an attach sees it or has already finished.
    fn drop(&mut self) {
        let _state = self
            .session
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.lapsed.store(true, Ordering::Release);
    }
}

/// Apply only the admitted device's coordinator actions on its private node.
pub(crate) struct MobileNode {
    /// `WireGuard` runtime and durable policy from the shared Apple core.
    pub(crate) node: Node<PacketFlowHost>,
    /// The first offered relay that supports the enrolled WebSocket origin.
    pub(crate) relay: Option<String>,
    /// When the most recently accepted policy started to apply.
    pub(crate) installed: SystemTime,
    /// Same private state directory protected by the node's store lease.
    pub(crate) directory: PathBuf,
}

impl DeviceMeshSession {
    /// Capture one verified enrollment before making any transport attempt.
    pub(crate) fn new(
        directory: PathBuf,
        settings: Arc<dyn DevicePacketSettingsOwner>,
        joined: Arc<Joined>,
        floor: Arc<ServerLeafFloor>,
    ) -> Result<Arc<Self>, TunnelError> {
        let leaf = joined.identity.chain.first().ok_or(TunnelError::Join)?;
        let (_, seconds) = validity_seconds(leaf).map_err(|_| TunnelError::Join)?;
        let seconds = u64::try_from(seconds).map_err(|_| TunnelError::Join)?;
        let expires = UNIX_EPOCH
            .checked_add(Duration::from_secs(seconds))
            .ok_or(TunnelError::Join)?;
        Ok(Arc::new(Self {
            directory,
            settings,
            joined,
            floor,
            expires,
            state: Mutex::default(),
            node: Arc::default(),
            relay_updated: watch::channel(()).0,
            relay_underlay: watch::channel(false).0,
            relay_worker: Mutex::default(),
            relay_report: Arc::default(),
            relay_wakes: broadcast::channel(RELAY_WAKES).0,
            relay_links: watch::channel(0).0,
            stopped: watch::channel(false).0,
            torn_down: Arc::new(watch::channel(false).0),
        }))
    }

    /// Claim the next generation for a carrier that has just authenticated. The
    /// claim lapses when the returned guard is dropped.
    fn claim(self: &Arc<Self>) -> Option<(ClaimGuard, Claim)> {
        let number = {
            let mut state = self.state.lock().ok()?;
            state.claims = state.claims.checked_add(1)?;
            state.claims
        };
        let lapsed = Arc::new(AtomicBool::new(false));
        let guard = ClaimGuard {
            session: Arc::clone(self),
            lapsed: Arc::clone(&lapsed),
        };
        Some((guard, Claim { number, lapsed }))
    }

    /// Install a generation only after its independent TLS and device Hello have
    /// succeeded, and only for a carrier whose claim still holds.
    fn attach(&self, claim: &Claim) -> Result<u64, TunnelError> {
        let mut node = self.node.lock().map_err(|_| TunnelError::Runtime)?;
        self.check_live()?;
        if !claim.holds(&*self.state.lock().map_err(|_| TunnelError::Runtime)?) {
            return Err(TunnelError::Join);
        }
        if node.is_none() {
            let (mesh, flow) = self.start_node()?;
            let mut state = self.state.lock().map_err(|_| TunnelError::Runtime)?;
            if state.retired {
                return Err(TunnelError::Join);
            }
            *node = Some(mesh);
            state.flow = Some(flow);
            self.relay_updated.send_replace(());
        }
        let mut state = self.state.lock().map_err(|_| TunnelError::Runtime)?;
        if !claim.holds(&state) {
            return Err(TunnelError::Join);
        }
        if let Some(mesh) = node.as_mut() {
            mesh.node.discard_pending_snapshot();
        }
        state.generation = claim.number;
        Ok(state.generation)
    }

    /// Refuse a retired or expired enrollment.
    fn check_live(&self) -> Result<(), TunnelError> {
        let state = self.state.lock().map_err(|_| TunnelError::Runtime)?;
        if state.retired || SystemTime::now() >= self.expires {
            return Err(TunnelError::Join);
        }
        Ok(())
    }

    /// Restore the node from its private directory and start its packet worker.
    ///
    /// A session replaced a moment ago may still hold the directory while its
    /// worker clears its settings. The lease is released only after that, so waiting
    /// for it also orders the old settings update before any new one.
    fn start_node(&self) -> Result<(MobileNode, Arc<DevicePacketFlow>), TunnelError> {
        let enrolment = Enrolment::new(
            &self.joined.ca,
            &self.joined.host_id.to_string(),
            &self.joined.identity.signer.public_key_spki(),
        );
        let deadline = Instant::now() + LEASE_DEADLINE;
        loop {
            let (open, ready) =
                DevicePacketFlow::prepare(Arc::clone(&self.settings), self.stopped.subscribe());
            match Node::restore_with_open(&self.directory, Some(&enrolment), || Ok(open)) {
                Ok(node) => {
                    let flow = DevicePacketFlow::from_registered(ready)?;
                    let relay = ProviderStore::load_relays(&self.directory)
                        .ok()
                        .flatten()
                        .and_then(|list| relay_name(&list));
                    let mesh = MobileNode {
                        node,
                        relay,
                        installed: SystemTime::now(),
                        directory: self.directory.clone(),
                    };
                    return Ok((mesh, flow));
                }
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        && Instant::now() < deadline
                        && !*self.stopped.borrow() =>
                {
                    std::thread::sleep(LEASE_RETRY);
                }
                Err(_) => return Err(TunnelError::Runtime),
            }
        }
    }

    /// Limit detached packet delivery by the same certificate validity as a connected device.
    async fn wait_for_expiry(&self) {
        while let Ok(remaining) = self.expires.duration_since(SystemTime::now()) {
            if remaining.is_zero() {
                break;
            }
            tokio::time::sleep(remaining.min(EXPIRY_RECHECK)).await;
        }
        self.retire(None);
    }

    /// End plaintext delivery immediately and release the worker on its own thread.
    /// Returns without waiting for the node or the OS.
    fn retire(&self, generation: Option<u64>) {
        let flow = {
            let Ok(mut state) = self.state.lock() else {
                return;
            };
            if state.retired || generation.is_some_and(|generation| generation != state.generation)
            {
                return;
            }
            state.retired = true;
            self.stopped.send_replace(true);
            state.flow.take()
        };
        if let Some(flow) = flow {
            flow.admit_packets(false);
        }
        let node = Arc::clone(&self.node);
        let torn_down = Arc::clone(&self.torn_down);
        let relay = self
            .relay_worker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        std::thread::spawn(move || {
            if let Some(relay) = relay {
                let _ = relay.join();
            }
            let retired = node.lock().unwrap_or_else(PoisonError::into_inner).take();
            drop(retired);
            torn_down.send_replace(true);
        });
    }

    /// Authenticate this attempt and dispatch only while it owns the current generation.
    pub(crate) async fn run(
        self: Arc<Self>,
        carrier: DuplexStream,
        on_policy: impl Fn() + Send + Sync + 'static,
    ) {
        let mut stopped = self.stopped.subscribe();
        if *stopped.borrow_and_update() {
            return;
        }
        tokio::select! {
            biased;
            _ = stopped.changed() => {}
            () = self.wait_for_expiry() => {}
            () = Arc::clone(&self).serve(carrier, on_policy) => {}
        }
    }

    /// Keep the current worker when an authenticated carrier drops or is replaced.
    async fn serve(
        self: Arc<Self>,
        carrier: DuplexStream,
        on_policy: impl Fn() + Send + Sync + 'static,
    ) {
        let Ok(attempt_generation) = self.state.lock().map(|state| state.generation) else {
            return;
        };
        let mut control = match DeviceStream::connect_mesh(
            carrier,
            &self.joined,
            &self.floor,
            "infraternal-ios/1",
        )
        .await
        {
            Ok(control) => control,
            Err(error) => {
                let code = admission_close_code(&error);
                diag!(
                    "control stream refused before admission: {}, close code {code:?}",
                    error.kind()
                );
                if code.is_some_and(ends_enrollment) {
                    diag!("enrollment ended by the server");
                    self.retire(Some(attempt_generation));
                }
                return;
            }
        };
        diag!("control stream admitted");
        // Held until this task ends: dropping it lapses the claim.
        let Some((_guard, claim)) = self.claim() else {
            return;
        };
        let session = Arc::clone(&self);
        let generation = match spawn_blocking(move || session.attach(&claim)).await {
            Ok(Ok(generation)) => generation,
            Ok(Err(error)) => {
                diag!("node attach failed: {error}");
                return;
            }
            Err(_) => {
                diag!("node attach worker stopped");
                return;
            }
        };
        diag!("node attached as generation {generation}");
        let on_policy = Arc::new(on_policy);
        // Subscribe before announcing the link, so the wakes it triggers find a receiver.
        let wakes = self.relay_wakes.subscribe();
        self.relay_links
            .send_modify(|links| *links = links.wrapping_add(1));
        let outcome = control
            .run_mesh(wakes, |action, input| {
                let session = Arc::clone(&self);
                let on_policy = Arc::clone(&on_policy);
                async move {
                    let (reply, policy_applied) =
                        spawn_blocking(move || session.dispatch(generation, action, &input))
                            .await
                            .ok()
                            .flatten()?;
                    if policy_applied {
                        on_policy();
                    }
                    Some(reply)
                }
            })
            .await;
        match &outcome {
            Ok(code) => diag!("control stream generation {generation} closed with code {code}"),
            Err(error) => diag!(
                "control stream generation {generation} failed: {}",
                error.kind()
            ),
        }
        if let Ok(code) = outcome
            && ends_enrollment(code)
        {
            diag!("enrollment ended by the server, close code {code}");
            self.retire(Some(generation));
        }
    }

    /// Whether `generation` still names the live, unexpired authenticated stream.
    fn is_current(&self, state: &SessionState, generation: u64) -> bool {
        !state.retired && generation == state.generation && SystemTime::now() < self.expires
    }

    /// Apply a call only if it belongs to the current authenticated stream.
    fn dispatch(
        &self,
        generation: u64,
        action: DeviceMeshAction,
        input: &[u8],
    ) -> Option<(Vec<u8>, bool)> {
        let mut node = self.node.lock().ok()?;
        if !self.is_current(&*self.state.lock().ok()?, generation) {
            return None;
        }
        let result = node.as_mut()?.action(action, input)?;
        if result.1 {
            // Retirement may have arrived while the node worked. Admit under the
            // state lock so a retirement can only follow, and stop delivery.
            let state = self.state.lock().ok()?;
            if !self.is_current(&state, generation) {
                return None;
            }
            state.flow.as_ref()?.admit_packets(true);
        }
        if result.1
            || matches!(
                action,
                DeviceMeshAction::Relays
                    | DeviceMeshAction::RotationCommit
                    | DeviceMeshAction::RotationFinish
            )
        {
            self.relay_updated.send_replace(());
        }
        Some(result)
    }
}

/// Use the first listed relay with an HTTPS entrance on the enrolled origin.
fn relay_name(list: &RelayList) -> Option<String> {
    list.relays
        .iter()
        .find(|relay| relay.websocket)
        .map(|relay| relay.name.clone())
}

/// Only a confirmed revocation or expiry ends the provider's enrollment.
fn ends_enrollment(code: u16) -> bool {
    matches!(u32::from(code), close::REVOKED | close::EXPIRED)
}

/// How the peer report names a relay path. The app reads these prefixes back, so they
/// must match `PeerLine` in `ios/Shared/MeshReport.swift`.
const RELAY_PREFIX: &str = "Relay via ";
/// A relayed peer whose other end has not joined the relay pair yet (#837).
const WAITING_PREFIX: &str = "Waiting for relay via ";

/// The relay part of a peer's path: linked, waiting for the other end, or not relayed.
/// A waiting peer must not fall back to its configured address, which would read as a
/// path that works.
fn relay_endpoint(relay: &ActiveRelay, peer: HostId) -> Option<String> {
    if relay.paths.active(peer).is_some() {
        Some(format!("{RELAY_PREFIX}{}", relay.name))
    } else if relay.paths.waiting(peer) {
        Some(format!("{WAITING_PREFIX}{}", relay.name))
    } else {
        None
    }
}

/// One installed peer's path, for the phone's diagnostic list.
#[derive(uniffi::Record)]
pub struct DevicePeerPath {
    /// The peer's mesh node id, which the app matches against the server's presence
    /// list to tell an offline host from one it has no path to (#726).
    pub node: u64,
    /// The peer's mesh IPv4 address.
    pub address: String,
    /// The name the coordinator granted this device in its mesh snapshot.
    pub name: Option<String>,
    /// The direct address, the active relay, or the relay that waits for the other end.
    pub endpoint: Option<String>,
    /// Seconds since the last handshake; absent before the first one.
    pub handshake_age_secs: Option<u64>,
    /// Bytes received from the peer.
    pub received_bytes: u64,
    /// Bytes sent to the peer.
    pub sent_bytes: u64,
}

#[uniffi::export]
impl DeviceMeshSession {
    /// The paths to the node's peers, or nothing while the node is busy applying a
    /// change, is gone, or has no policy yet. It never waits for the node, whose
    /// change may be waiting for the provider that asks.
    pub fn peer_paths(&self) -> Option<Vec<DevicePeerPath>> {
        let node = self.node.try_lock().ok()?;
        let node = &node.as_ref()?.node;
        let config = node.config()?;
        let counters = node.counters().ok()?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        let relays = self.relay_report.lock().ok()?;
        Some(
            peer_paths(config, &counters, now)
                .into_iter()
                .map(|path| DevicePeerPath {
                    node: path.node.0,
                    address: path.address.to_string(),
                    name: config.peer_names.get(&path.node).cloned(),
                    endpoint: relays
                        .as_ref()
                        .and_then(|relay| relay_endpoint(relay, label(path.node)))
                        .or_else(|| {
                            path.endpoint
                                .filter(|endpoint| !endpoint.ip().is_loopback())
                                .map(|endpoint| endpoint.to_string())
                        }),
                    handshake_age_secs: path.handshake_age_secs,
                    received_bytes: path.received_bytes,
                    sent_bytes: path.sent_bytes,
                })
                .collect(),
        )
    }

    /// One line describing this session for shared diagnostics: the control generation,
    /// whether the node runs and which policy it holds, the relay the server offered,
    /// and whether the relay worker and the physical network are up. Like the peer
    /// report it never waits for a busy node; it says "busy" instead.
    pub fn diagnostic_state(&self) -> String {
        let (generation, claims, retired, flow) =
            self.state.lock().map_or((0, 0, true, false), |state| {
                (
                    state.generation,
                    state.claims,
                    state.retired,
                    state.flow.is_some(),
                )
            });
        let node = match self.node.try_lock() {
            Ok(node) => match node.as_ref() {
                Some(mesh) => format!(
                    "running, policy {:?}, offered relay {:?}",
                    mesh.node.config().map(|config| config.version),
                    mesh.relay
                ),
                None => "not started".to_owned(),
            },
            Err(_) => "busy".to_owned(),
        };
        let worker = self
            .relay_worker
            .lock()
            .is_ok_and(|worker| worker.is_some());
        let active = self
            .relay_report
            .lock()
            .ok()
            .and_then(|relay| relay.as_ref().map(|relay| relay.name.clone()));
        format!(
            "generation {generation} of {claims} claims, retired {retired}, packets {flow}, node {node}, \
             relay worker {worker}, underlay up {}, active relay {active:?}",
            *self.relay_underlay.borrow()
        )
    }

    /// Discard stale sockets on an underlay change and freeze dial retries while offline.
    pub fn set_relay_underlay(&self, available: bool) {
        self.relay_underlay.send_replace(available);
    }

    /// Give the admitted provider one platform relay transport.
    /// # Errors
    /// The enrollment has retired or the platform worker could not start.
    pub fn start_relay(&self, platform: Arc<dyn DeviceRelayWebSocket>) -> Result<(), TunnelError> {
        self.check_live()?;
        let mut worker = self.relay_worker.lock().map_err(|_| TunnelError::Runtime)?;
        if *self.stopped.borrow() {
            return Err(TunnelError::Join);
        }
        if worker.is_none() {
            let open = relay_carrier::opener(&self.joined.public_origin, platform)?;
            let relay = mobile_relay::start(
                Arc::downgrade(&self.node),
                Arc::clone(&self.joined),
                open,
                self.relay_updated.subscribe(),
                self.relay_underlay.subscribe(),
                self.stopped.subscribe(),
                Arc::clone(&self.relay_report),
                self.relay_wakes.clone(),
                self.relay_links.subscribe(),
            )
            .map_err(|_| TunnelError::Runtime)?;
            *worker = Some(relay);
        }
        Ok(())
    }

    /// Open a new bounded control carrier for the same provider-owned node.
    /// # Errors
    /// Reports an unavailable worker or a retired enrollment.
    pub fn start_https(self: Arc<Self>) -> Result<Arc<DeviceHttpsCarrier>, TunnelError> {
        if self.is_retired() {
            return Err(TunnelError::Join);
        }
        DeviceHttpsCarrier::start_mesh(Arc::clone(&self.joined), Arc::clone(&self.floor), self)
    }

    /// Return the plaintext endpoint while the provider owns the admitted node.
    /// # Errors
    /// Reports a retired session or a node that has not yet authenticated.
    pub fn packet_flow(&self) -> Result<Arc<DevicePacketFlow>, TunnelError> {
        let state = self.state.lock().map_err(|_| TunnelError::Runtime)?;
        state.flow.as_ref().map(Arc::clone).ok_or(TunnelError::Join)
    }

    /// Report terminal authentication loss and enforce expiry between carriers.
    pub fn is_retired(&self) -> bool {
        if SystemTime::now() >= self.expires {
            self.retire(None);
        }
        *self.stopped.borrow()
    }

    /// End the provider-owned node and reject subsequent control attempts.
    pub fn close(&self) {
        self.retire(None);
    }

    /// Close, then wait until the node has stopped, cleared its settings and
    /// released its state. The provider waits for this before it reports a stop.
    pub async fn shutdown(&self) {
        self.retire(None);
        let mut done = self.torn_down.subscribe();
        let _ = done.wait_for(|done| *done).await;
    }
}

impl Drop for DeviceMeshSession {
    /// Drop the worker once the provider and all control attempts have released it.
    fn drop(&mut self) {
        self.retire(None);
    }
}

impl MobileNode {
    /// Dispatch only the strict shared parser's device-compatible mesh operations.
    fn action(&mut self, action: DeviceMeshAction, input: &[u8]) -> Option<(Vec<u8>, bool)> {
        let (reply, applied) = match parse_action(action.name(), input).ok()? {
            Request::Identity {
                routes: false,
                dns_names,
                compact_access,
                key_rotation,
                authority_epoch,
                rotation_continuity,
                ..
            } => {
                let mut identity = json!({
                    "public_key": self.node.interface_key()?,
                    "port": self.node.listen_port()?,
                    "compact_access": compact_access,
                    "key_rotation": key_rotation,
                    "authority_epoch": authority_epoch,
                    "rotation_continuity": rotation_continuity,
                });
                if dns_names {
                    identity["dns_names"] = true.into();
                }
                (identity, false)
            }
            Request::Configure(chunk) => {
                let started = SystemTime::now();
                let applied = self.node.chunk(*chunk).ok()?;
                if applied {
                    self.installed = started;
                }
                let version = self.node.config().map(|config| config.version);
                if applied {
                    diag!("policy version {version:?} applied");
                }
                (json!({"applied":applied,"version":version}), applied)
            }
            Request::Status => {
                let config = self.node.config();
                let state = if config.is_some() { "On" } else { "Waiting" };
                (
                    json!({"state":state,"peer_count":config.map_or(0, |config| config.peers.len())}),
                    false,
                )
            }
            Request::RotationPrepare(operation) => {
                let public_key = self
                    .node
                    .prepare_rotation(&operation.operation_id, operation.sequence)
                    .ok()?;
                (json!({"public_key":public_key}), false)
            }
            Request::RotationCommit(operation) => {
                let identity = self
                    .node
                    .commit_rotation(&operation.operation_id, operation.sequence)
                    .ok()?;
                (json!({"public_key":identity.public_key}), false)
            }
            Request::RotationFinish(operation) => {
                self.node
                    .finish_rotation(&operation.operation_id, operation.sequence)
                    .ok()?;
                (json!({}), false)
            }
            Request::Relays(relays) => {
                ProviderStore::save_relays(&self.directory, &relays).ok()?;
                self.relay = relay_name(&relays);
                diag!(
                    "relay list: {} offered, {} with an HTTPS entrance, chosen {:?}",
                    relays.relays.len(),
                    relays.relays.iter().filter(|relay| relay.websocket).count(),
                    self.relay
                );
                (json!({"accepted":true}), false)
            }
            _ => return None,
        };
        Some((serde_json::to_vec(&reply).ok()?, applied))
    }
}

/// The Apple host regression uses only loopback and a fixture settings callback.
#[cfg(all(test, target_os = "macos"))]
#[path = "mobile_mesh_tests.rs"]
mod tests;
