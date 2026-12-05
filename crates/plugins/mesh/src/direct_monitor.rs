//! Check the authenticated tunnel when outbound application traffic uses it.
//! D235 allows one outstanding echo for an authorised pair, including port-only peers.
//! The check leaves application grants unchanged.

use super::{Owner, OwnerUpdater, Reason, State, lock, request_relay, retry_on_traffic};
use crate::{
    dataplane::Config,
    direct_activity::{self, Activity},
    direct_monitor_echo as echo,
    policy::model::NodeId,
    seam::DirectSeam,
};
use infraternal_mesh_node::{
    candidate_walks::active_peer_key,
    direct_probe::{PING, PONG, canonical, challenge, frame, parse},
    relay_path::AddressRotation,
    relay_wake::{allowed_peer, pair_selector},
};
use std::{
    collections::BTreeMap,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{task::JoinHandle, time::Instant};

/// Give the engine time to receive data before considering a relay.
const CHECK_TIME: Duration = Duration::from_millis(800);
/// Recent real input can establish a two-way path before its first successful check.
const RECENT_INPUT: Duration = Duration::from_secs(3);
/// A `WireGuard` session can prove a quiet path before its first application echo.
const SESSION_WARM_SECS: u64 = 120;
/// Maximum number of peer checks the monitor keeps in flight.
const OUTSTANDING: usize = 64;
/// Maximum number of challenges the monitor answers per second.
const ANSWERS_PER_SECOND: u8 = 64;

/// A registration the stall check can cut, compared by the relay carrier it rides on.
trait Registration {
    /// Whether both checks watch the same relay registration.
    fn shares(&self, other: &Self) -> bool;
}

impl Registration for AddressRotation {
    fn shares(&self, other: &Self) -> bool {
        self.shares_registration(other)
    }
}

/// Pairs that sent data on a relay whose list names a newer address, and have not yet seen a
/// reply. Each entry is one deadline; nothing is scheduled while the map is empty.
///
/// Invariant: any authenticated inbound data for a pair clears its entry, and clears every
/// other entry on the same registration, because that input proves the registration still
/// delivers. Only a pair that keeps sending with no input at all reaches its deadline.
struct Stalls<R> {
    entries: BTreeMap<NodeId, (Instant, R)>,
}

impl<R: Registration> Stalls<R> {
    /// No pair is waiting.
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Outbound data from `node` starts one check, unless one already runs or the table is
    /// full. `rotation` is read only when a check can start.
    fn sent(&mut self, node: NodeId, now: Instant, rotation: impl FnOnce() -> Option<R>) {
        if self.entries.len() < OUTSTANDING
            && let std::collections::btree_map::Entry::Vacant(entry) = self.entries.entry(node)
            && let Some(rotation) = rotation()
        {
            entry.insert((now + CHECK_TIME, rotation));
        }
    }

    /// Inbound data from `node` proves its registration delivers. `carrying` names that
    /// registration and is read only when other pairs still wait.
    fn received(&mut self, node: NodeId, carrying: impl FnOnce() -> Option<R>) {
        self.entries.remove(&node);
        if !self.entries.is_empty()
            && let Some(carrying) = carrying()
        {
            self.entries
                .retain(|_, (_, waiting)| !waiting.shares(&carrying));
        }
    }

    /// The earliest deadline, if any pair waits.
    fn deadline(&self) -> Option<Instant> {
        self.entries.values().map(|(until, _)| *until).min()
    }

    /// Remove and return every check whose deadline has passed.
    fn expired(&mut self, now: Instant) -> Vec<R> {
        let nodes: Vec<_> = self
            .entries
            .iter()
            .filter_map(|(node, (until, _))| (*until <= now).then_some(*node))
            .collect();
        nodes
            .into_iter()
            .filter_map(|node| self.entries.remove(&node).map(|(_, rotation)| rotation))
            .collect()
    }

    /// Drop every check, for a new configuration.
    fn clear(&mut self) {
        self.entries.clear();
    }
}

/// One filtered kernel subscriber and its sleeping detector for the mesh lifetime.
pub(super) struct Monitor {
    activity: Activity,
    task: JoinHandle<()>,
    refresh_required: Arc<AtomicBool>,
    config_revision: Arc<AtomicU64>,
    config: Config,
    port: u16,
}

impl Monitor {
    /// Subscribe to outbound samples and optionally answer peer latency probes.
    pub(super) fn start(
        handle: &tokio::runtime::Handle,
        owner: Arc<Mutex<Owner>>,
        state: Arc<Mutex<State>>,
        port: u16,
        config: &Config,
    ) -> io::Result<Self> {
        let _runtime = handle.enter();
        let seam = DirectSeam::open(port).ok();
        let echo = echo::Echo::open().ok();
        let mut activity = Activity::open()?;
        activity.replace(config)?;
        let refresh_required = Arc::new(AtomicBool::new(echo.is_none()));
        let config_revision = Arc::new(AtomicU64::new(0));
        let task = handle.spawn(watch(
            owner,
            state,
            seam,
            echo,
            activity.receiver.clone(),
            refresh_required.clone(),
            config_revision.clone(),
        ));
        Ok(Self {
            activity,
            task,
            refresh_required,
            config_revision,
            config: config.clone(),
            port,
        })
    }

    /// Reuse the subscription only while it still reads on the selected port.
    pub(super) fn can_update(&self, port: u16) -> bool {
        self.port == port
            && !self.task.is_finished()
            && !self.refresh_required.load(Ordering::Acquire)
    }

    /// Keep the observer in step with the installed routes.
    pub(super) fn update(&mut self, config: &Config) -> io::Result<()> {
        self.activity.replace(config)?;
        if self.config != *config {
            self.config.clone_from(config);
            self.config_revision.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Scope echo evidence to the installed identity, tunnel address and current underlay endpoint.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Path {
    selector: [u8; 16],
    endpoint: SocketAddr,
    generation: u64,
    address: Ipv4Addr,
}

/// One engine observation at the beginning of a check.
struct Sample {
    path: Path,
    /// Authenticated traffic the engine received when the check began.
    received_bytes: u64,
    /// The engine's authenticated handshake timestamp at the start of the check.
    handshake_secs: u64,
}

impl Sample {
    /// A recent session supplies prior path evidence even when its application was idle.
    fn warm_session(&self, now: SystemTime) -> bool {
        now.duration_since(UNIX_EPOCH).is_ok_and(|now| {
            now.as_secs()
                .checked_sub(self.handshake_secs)
                .is_some_and(|age| age < SESSION_WARM_SECS)
        })
    }
}

/// One outstanding, bounded echo.
struct Pending {
    sample: Sample,
    nonce: u64,
    until: Instant,
}

/// Recent progress and echo capability for a sampled path.
struct Seen {
    path: Path,
    received_bytes: u64,
    proved: bool,
}

/// Wait on traffic, a tunnel echo, or a peer's latency probe. Park the deadline when idle.
async fn watch(
    owner: Arc<Mutex<Owner>>,
    state: Arc<Mutex<State>>,
    mut seam: Option<DirectSeam>,
    mut echo: Option<echo::Echo>,
    activity: Arc<direct_activity::Listener>,
    refresh_required: Arc<AtomicBool>,
    config_revision: Arc<AtomicU64>,
) {
    let mut pending = BTreeMap::<NodeId, Pending>::new();
    let mut rotations = Stalls::<AddressRotation>::new();
    let mut seen = BTreeMap::<NodeId, Seen>::new();
    let mut inbound = BTreeMap::<NodeId, Instant>::new();
    let mut revision = config_revision.load(Ordering::Acquire);
    let mut scratch = [0; 8192];
    let mut answer_window = Instant::now();
    let mut answers = 0;
    let mut sampling = true;
    loop {
        let current = config_revision.load(Ordering::Acquire);
        if revision != current {
            seen.clear();
            inbound.clear();
            pending.clear();
            rotations.clear();
            revision = current;
        }
        let deadline = pending
            .values()
            .map(|entry| entry.until)
            .chain(rotations.deadline())
            .min();
        tokio::select! {
            sample = direct_activity::next(&activity, &mut scratch), if sampling => {
                let samples = match sample {
                    Ok(samples) => samples,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        // Park a broken source until configuration refresh replaces the socket.
                        // A persistent error must not spin or stop the other source.
                        sampling = false;
                        refresh_required.store(true, Ordering::Release);
                        tracing::warn!(kind = ?error.kind(), "relay: direct traffic listener stopped");
                        continue;
                    }
                };
                for sample in samples {
                    let node = match sample {
                        direct_activity::Sample::Sent(node) => node,
                        direct_activity::Sample::Received(node) => {
                            rotations.received(node, || address_rotation(&state, node));
                            confirm_replacement_input(&owner, &state, node);
                            if lock(&state).schedule.pairs.get(&node)
                                .is_some_and(|pair| pair.relayed.is_none()) {
                                inbound.insert(node, Instant::now());
                            }
                            continue;
                        }
                    };
                    rotations.sent(node, Instant::now(), || address_rotation(&state, node));
                    if retry_on_traffic(&owner, &state, node) {
                        continue;
                    }
                    if pending.len() < OUTSTANDING
                        && !pending.contains_key(&node)
                        && let Some(echo) = echo.as_ref()
                        && let Some(sample) = sample_path(&owner, &state, node)
                        && let Some(check) = send_check(echo, &mut seen, node, sample)
                    {
                        pending.insert(node, check);
                    }
                }
            }
            reply = receive_echo(echo.as_ref()), if !pending.is_empty() => {
                match reply {
                    Ok((address, nonce)) => {
                        answer_check(&mut pending, &mut seen, address, nonce,
                            revision, config_revision.load(Ordering::Acquire));
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => {
                        echo = None;
                        pending.clear();
                        refresh_required.store(true, Ordering::Release);
                        tracing::warn!(kind = ?error.kind(), "relay: tunnel echo socket stopped");
                    }
                }
            }
            packet = receive_probe(seam.as_ref()) => {
                let packet = match packet {
                    Ok(packet) => packet,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        seam = None;
                        refresh_required.store(true, Ordering::Release);
                        tracing::warn!(kind = ?error.kind(), "relay: optional latency listener stopped");
                        continue;
                    }
                };
                let now = Instant::now();
                if now.duration_since(answer_window) >= Duration::from_secs(1) {
                    answer_window = now;
                    answers = 0;
                }
                if answers < ANSWERS_PER_SECOND
                    && let (Some(seam), Some((PING, challenge))) =
                        (seam.as_ref(), parse(&packet.payload))
                {
                    answers += 1;
                    respond(&owner, seam, packet.source, challenge);
                }
            }
            () = async {
                if let Some(deadline) = deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                let now = Instant::now();
                for rotation in rotations.expired(now) {
                    if revision == config_revision.load(Ordering::Acquire) {
                        rotation.redial();
                    }
                }
                pending.retain(|node, check| {
                    if check.until > now {
                        return true;
                    }
                    if revision == config_revision.load(Ordering::Acquire)
                        && (seen.get(node).is_some_and(|seen| seen.proved && seen.path == check.sample.path)
                            || inbound.get(node).is_some_and(|at| now.duration_since(*at) <= RECENT_INPUT)
                            || check.sample.warm_session(SystemTime::now()))
                        && no_progress(&owner, &state, *node, &check.sample)
                    {
                        publish(&owner, &state, *node, check.sample.path.generation);
                    }
                    false
                });
            }
        }
    }
}

/// Use the currently published relay path. A new list alone starts no timeout.
fn address_rotation(state: &Mutex<State>, node: NodeId) -> Option<AddressRotation> {
    let state = lock(state);
    state.schedule.pairs.get(&node)?.relayed?;
    state
        .paths
        .as_ref()?
        .running
        .address_rotation(super::label(node))
}

/// A post-policy input event can prove a candidate's private receive-only loopback source.
fn confirm_replacement_input(owner: &Arc<Mutex<Owner>>, state: &Mutex<State>, node: NodeId) {
    let host = super::label(node);
    let paths = lock(state)
        .paths
        .as_ref()
        .map(|paths| paths.running.clone());
    let Some(paths) = paths.filter(|paths| paths.awaits_replacement_input(host)) else {
        return;
    };
    let endpoint = OwnerUpdater::new(owner.clone()).with_node(|owner| {
        let policy = owner
            .config()
            .and_then(|config| config.peers.get(&node))
            .filter(|policy| policy.has_network_access())
            .ok_or(io::ErrorKind::PermissionDenied)?;
        if let Some(engine) = owner.gotatun.as_ref() {
            return Ok(engine.confirmed_endpoint(policy.peer.key));
        }
        Ok(owner
            .counters()?
            .get(&active_peer_key(&policy.peer))
            .and_then(|counter| counter.endpoint))
    });
    if let Ok(Some(endpoint)) = endpoint {
        paths.confirm_replacement_input(host, canonical(endpoint));
    }
}

/// A reply can mark only an outstanding check from the installed snapshot.
fn answer_check(
    pending: &mut BTreeMap<NodeId, Pending>,
    seen: &mut BTreeMap<NodeId, Seen>,
    address: Ipv4Addr,
    nonce: u64,
    issued_revision: u64,
    installed_revision: u64,
) {
    if issued_revision != installed_revision {
        return;
    }
    let now = Instant::now();
    let node = pending.iter().find_map(|(node, check)| {
        (now < check.until && check.nonce == nonce && check.sample.path.address == address)
            .then_some(*node)
    });
    if let Some(node) = node {
        pending.remove(&node);
        if let Some(seen) = seen.get_mut(&node) {
            seen.proved = true;
        }
    }
}

/// A positive echo learns support for this path. Progress suppresses extra echoes.
/// The traffic sampler and one outstanding check per peer bound the send rate.
fn send_check(
    echo: &echo::Echo,
    seen: &mut BTreeMap<NodeId, Seen>,
    node: NodeId,
    sample: Sample,
) -> Option<Pending> {
    let entry = seen.entry(node).or_insert_with(|| Seen {
        path: sample.path,
        received_bytes: sample.received_bytes,
        proved: false,
    });
    if entry.path != sample.path {
        *entry = Seen {
            path: sample.path,
            received_bytes: sample.received_bytes,
            proved: false,
        };
    }
    let progress = entry.received_bytes != sample.received_bytes;
    entry.received_bytes = sample.received_bytes;
    if progress && entry.proved {
        return None;
    }
    let nonce = challenge()?;
    echo.send(sample.path.address, nonce).ok()?;
    Some(Pending {
        sample,
        nonce,
        until: Instant::now() + CHECK_TIME,
    })
}

/// Read tunnel echoes only while there is a matching check in flight.
async fn receive_echo(echo: Option<&echo::Echo>) -> io::Result<(Ipv4Addr, u64)> {
    match echo {
        Some(echo) => echo.receive().await,
        None => std::future::pending().await,
    }
}

/// Park the responder when the host cannot open a packet tap.
async fn receive_probe(seam: Option<&DirectSeam>) -> io::Result<crate::seam::DirectPacket> {
    match seam {
        Some(seam) => seam.recv().await,
        None => std::future::pending().await,
    }
}

/// After the install deadline, check the current endpoint, including endpoints learned by roaming.
fn sample_path(
    owner: &Arc<Mutex<Owner>>,
    state: &Arc<Mutex<State>>,
    node: NodeId,
) -> Option<Sample> {
    let generation = {
        let state = lock(state);
        let pair = state.schedule.pairs.get(&node)?;
        if !pair.install_grace_elapsed
            || pair.relayed.is_some()
            || state.attaching.contains_key(&node)
            || state.relays.is_empty()
        {
            return None;
        }
        pair.generation
    };
    OwnerUpdater::new(owner.clone())
        .with_node(|node_owner| -> io::Result<Option<Sample>> {
            let Some(config) = node_owner.config() else {
                return Ok(None);
            };
            let Some(local_key) = config.local_key else {
                return Ok(None);
            };
            let Some(policy) = config
                .peers
                .get(&node)
                .filter(|policy| policy.has_network_access())
            else {
                return Ok(None);
            };
            let counters = node_owner.counters()?;
            let Some(counter) = counters.get(&active_peer_key(&policy.peer)) else {
                return Ok(None);
            };
            let Some(endpoint) = counter.endpoint.map(canonical) else {
                return Ok(None);
            };
            if endpoint.ip().is_loopback() || counter.handshake_secs == 0 {
                return Ok(None);
            }
            Ok(Some(Sample {
                path: Path {
                    selector: pair_selector(local_key, policy.peer.active_key()),
                    endpoint,
                    generation,
                    address: policy.peer.addresses.ipv4,
                },
                received_bytes: counter.received_bytes,
                handshake_secs: counter.handshake_secs,
            }))
        })
        .ok()?
}

/// Kernel `WireGuard` cannot answer probes itself. `GotaTun`'s existing response path stays
/// the sole responder there. Answer only to an endpoint of an installed, accessible peer.
fn respond(owner: &Arc<Mutex<Owner>>, seam: &DirectSeam, source: SocketAddr, challenge: u64) {
    let permitted = OwnerUpdater::new(owner.clone()).with_node(|node| {
        if node.engine_kind != crate::node::EngineKind::Kernel {
            return Ok(false);
        }
        let Some(config) = node.config() else {
            return Ok(false);
        };
        let counters = node.counters()?;
        Ok(config.peers.values().any(|policy| {
            policy.has_network_access()
                && counters
                    .get(&active_peer_key(&policy.peer))
                    .and_then(|counter| counter.endpoint)
                    .map(canonical)
                    == Some(source)
        }))
    });
    if permitted.unwrap_or(false) {
        let _ = seam.send(source, &frame(PONG, challenge));
    }
}

/// Look for progress at the engine, after host input filtering. The packet tap may
/// answer a peer's latency probe, but cannot establish delivery for this check.
fn no_progress(
    owner: &Arc<Mutex<Owner>>,
    state: &Arc<Mutex<State>>,
    node: NodeId,
    check: &Sample,
) -> bool {
    {
        let state = lock(state);
        if !state
            .schedule
            .pairs
            .get(&node)
            .is_some_and(|pair| pair.generation == check.path.generation && pair.relayed.is_none())
        {
            return false;
        }
    }
    OwnerUpdater::new(owner.clone())
        .with_node(|owner| {
            let Some((current, policy)) = owner
                .config()
                .and_then(|config| allowed_peer(config, check.path.selector))
            else {
                return Ok(false);
            };
            let counters = owner.counters()?;
            let Some(counter) = counters.get(&active_peer_key(&policy.peer)) else {
                return Ok(false);
            };
            Ok(current == node
                && counter.endpoint.map(canonical) == Some(check.path.endpoint)
                && counter.handshake_secs == check.handshake_secs
                && counter.received_bytes == check.received_bytes)
        })
        .unwrap_or(false)
}

/// The local relay request is independent of whether the coordinator can deliver the wake.
fn publish(owner: &Arc<Mutex<Owner>>, state: &Arc<Mutex<State>>, node: NodeId, generation: u64) {
    let owner = owner.clone();
    let state = state.clone();
    tokio::spawn(async move {
        request_relay(
            &owner,
            &state,
            node,
            generation,
            Reason::NoDirectAnswer,
            true,
        )
        .await;
    });
}

#[cfg(test)]
mod tests {
    //! Echo evidence belongs to the snapshot that sent the check.
    use super::*;

    /// Keep the first outbound check useful on a warm session and age that evidence out.
    #[test]
    fn warm_session_ends_at_the_rekey_boundary() {
        let address = Ipv4Addr::LOCALHOST;
        let sample = Sample {
            path: Path {
                selector: [0; 16],
                endpoint: SocketAddr::from((address, 1)),
                generation: 1,
                address,
            },
            received_bytes: 0,
            handshake_secs: 10,
        };
        assert!(sample.warm_session(UNIX_EPOCH + Duration::from_secs(129)));
        assert!(!sample.warm_session(UNIX_EPOCH + Duration::from_secs(130)));
        assert!(!sample.warm_session(UNIX_EPOCH + Duration::from_secs(9)));
    }

    /// A late reply between a config update and its first traffic cannot prove the new path.
    #[test]
    fn echo_from_the_previous_snapshot_cannot_prove_the_current_one() {
        let node = NodeId(1);
        let address = Ipv4Addr::LOCALHOST;
        let path = Path {
            selector: [0; 16],
            endpoint: SocketAddr::from((address, 1)),
            generation: 1,
            address,
        };
        let mut pending = BTreeMap::from([(
            node,
            Pending {
                sample: Sample {
                    path,
                    received_bytes: 0,
                    handshake_secs: 1,
                },
                nonce: 8,
                until: Instant::now() + CHECK_TIME,
            },
        )]);
        let mut seen = BTreeMap::from([(
            node,
            Seen {
                path,
                received_bytes: 0,
                proved: false,
            },
        )]);
        answer_check(&mut pending, &mut seen, address, 8, 1, 2);
        assert!(!seen[&node].proved);
        answer_check(&mut pending, &mut seen, address, 8, 2, 2);
        assert!(seen[&node].proved);
    }

    /// A test registration: checks with the same number ride the same carrier.
    #[derive(Debug, PartialEq, Eq)]
    struct Carrier(u8);

    impl Registration for Carrier {
        fn shares(&self, other: &Self) -> bool {
            self == other
        }
    }

    /// Inbound data clears the stall check of its own pair, so a two-way flow is never cut
    /// (#705 J1825 N6). Without the reset this test sees a redial at the deadline.
    #[test]
    fn inbound_data_clears_its_stall_check() {
        let mut stalls = Stalls::new();
        let start = Instant::now();
        stalls.sent(NodeId(1), start, || Some(Carrier(1)));
        assert_eq!(stalls.deadline(), Some(start + CHECK_TIME));
        stalls.received(NodeId(1), || Some(Carrier(1)));
        assert_eq!(stalls.deadline(), None);
        assert_eq!(stalls.expired(start + CHECK_TIME), Vec::new());
    }

    /// Input from one pair proves the shared registration, so it clears other pairs on that
    /// carrier but not pairs on a different one.
    #[test]
    fn inbound_data_clears_stall_checks_on_the_same_registration() {
        let mut stalls = Stalls::new();
        let start = Instant::now();
        stalls.sent(NodeId(1), start, || Some(Carrier(1)));
        stalls.sent(NodeId(2), start, || Some(Carrier(1)));
        stalls.sent(NodeId(3), start, || Some(Carrier(2)));
        stalls.received(NodeId(4), || Some(Carrier(1)));
        assert_eq!(stalls.expired(start + CHECK_TIME), vec![Carrier(2)]);
    }

    /// Outbound data with no input at all reaches its deadline once; later sends do not move
    /// a running deadline.
    #[test]
    fn one_way_data_reaches_its_deadline_once() {
        let mut stalls = Stalls::new();
        let start = Instant::now();
        stalls.sent(NodeId(1), start, || Some(Carrier(1)));
        stalls.sent(NodeId(1), start + CHECK_TIME / 2, || Some(Carrier(1)));
        assert_eq!(stalls.expired(start + CHECK_TIME / 2), Vec::new());
        assert_eq!(stalls.expired(start + CHECK_TIME), vec![Carrier(1)]);
        assert_eq!(stalls.expired(start + CHECK_TIME * 2), Vec::new());
    }

    /// The deadline wins even when the socket branch sees the echo first.
    #[test]
    fn an_echo_at_its_deadline_does_not_prove_the_path() {
        let node = NodeId(1);
        let address = Ipv4Addr::LOCALHOST;
        let path = Path {
            selector: [0; 16],
            endpoint: SocketAddr::from((address, 1)),
            generation: 1,
            address,
        };
        let mut pending = BTreeMap::from([(
            node,
            Pending {
                sample: Sample {
                    path,
                    received_bytes: 0,
                    handshake_secs: 1,
                },
                nonce: 8,
                until: Instant::now(),
            },
        )]);
        let mut seen = BTreeMap::from([(
            node,
            Seen {
                path,
                received_bytes: 0,
                proved: false,
            },
        )]);
        answer_check(&mut pending, &mut seen, address, 8, 1, 1);
        assert!(!seen[&node].proved);
        assert!(pending.contains_key(&node));
    }
}
