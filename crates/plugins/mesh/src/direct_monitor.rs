//! Check direct receive progress when an outbound packet calls for a reply.

use super::{Owner, OwnerUpdater, Reason, State, lock, request_relay, retry_on_traffic};
use crate::{
    dataplane::Config,
    direct_activity::{self, Activity},
    policy::model::NodeId,
    seam::DirectSeam,
};
use infraternal_mesh_node::{
    candidate_walks::active_peer_key,
    direct_probe::{PING, PONG, canonical, frame, parse},
    relay_wake::{allowed_peer, pair_selector},
};
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{task::JoinHandle, time::Instant};

/// Give the engine time to receive data before considering a relay.
const CHECK_TIME: Duration = Duration::from_millis(800);
/// Maximum number of peer checks the monitor keeps in flight.
const OUTSTANDING: usize = 64;
/// Maximum number of challenges the monitor answers per second.
const ANSWERS_PER_SECOND: u8 = 64;

/// One filtered kernel subscriber and its sleeping detector for the mesh lifetime.
pub(super) struct Monitor {
    activity: Activity,
    task: JoinHandle<()>,
    refresh_required: Arc<AtomicBool>,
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
        let mut activity = Activity::open()?;
        activity.replace(config)?;
        let refresh_required = Arc::new(AtomicBool::new(false));
        let task = handle.spawn(watch(
            owner,
            state,
            seam,
            activity.receiver.clone(),
            refresh_required.clone(),
        ));
        Ok(Self {
            activity,
            task,
            refresh_required,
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
        self.activity.replace(config)
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A check is tied to the installed identity and actual underlay endpoint.
struct Pending {
    selector: [u8; 16],
    endpoint: SocketAddr,
    generation: u64,
    /// Authenticated traffic the engine received when the check began.
    received_bytes: u64,
    until: Instant,
}

/// Wait on outbound activity or a peer's latency probe. Park the deadline when idle.
async fn watch(
    owner: Arc<Mutex<Owner>>,
    state: Arc<Mutex<State>>,
    mut seam: Option<DirectSeam>,
    activity: Arc<direct_activity::Listener>,
    refresh_required: Arc<AtomicBool>,
) {
    let mut pending = BTreeMap::<NodeId, Pending>::new();
    let mut scratch = [0; 8192];
    let mut answer_window = Instant::now();
    let mut answers = 0;
    let mut sampling = true;
    loop {
        let deadline = pending.values().map(|entry| entry.until).min();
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
                for direct_activity::Sample { node, expects_reply } in samples {
                    if retry_on_traffic(&owner, &state, node) {
                        continue;
                    }
                    if expects_reply && pending.len() < OUTSTANDING
                        && !pending.contains_key(&node)
                        && let Some(check) = begin(&owner, &state, node)
                    {
                        pending.insert(node, check);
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
                pending.retain(|node, check| {
                    if check.until > now {
                        return true;
                    }
                    if unanswered(&owner, &state, *node, check) {
                        publish(&owner, &state, *node, check.generation);
                    }
                    false
                });
            }
        }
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
fn begin(owner: &Arc<Mutex<Owner>>, state: &Arc<Mutex<State>>, node: NodeId) -> Option<Pending> {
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
    OwnerUpdater(owner.clone())
        .with_node(|node_owner| -> io::Result<Option<Pending>> {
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
            Ok(Some(Pending {
                selector: pair_selector(local_key, policy.peer.active_key()),
                endpoint,
                generation,
                received_bytes: counter.received_bytes,
                until: Instant::now() + CHECK_TIME,
            }))
        })
        .ok()?
}

/// Kernel `WireGuard` cannot answer probes itself. `GotaTun`'s existing response path stays
/// the sole responder there. Answer only to an endpoint of an installed, accessible peer.
fn respond(owner: &Arc<Mutex<Owner>>, seam: &DirectSeam, source: SocketAddr, challenge: u64) {
    let permitted = OwnerUpdater(owner.clone()).with_node(|node| {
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
fn unanswered(
    owner: &Arc<Mutex<Owner>>,
    state: &Arc<Mutex<State>>,
    node: NodeId,
    check: &Pending,
) -> bool {
    {
        let state = lock(state);
        if !state
            .schedule
            .pairs
            .get(&node)
            .is_some_and(|pair| pair.generation == check.generation && pair.relayed.is_none())
        {
            return false;
        }
    }
    OwnerUpdater(owner.clone())
        .with_node(|owner| {
            let Some((current, policy)) = owner
                .config()
                .and_then(|config| allowed_peer(config, check.selector))
            else {
                return Ok(false);
            };
            let counters = owner.counters()?;
            let Some(counter) = counters.get(&active_peer_key(&policy.peer)) else {
                return Ok(false);
            };
            Ok(current == node
                && counter.endpoint.map(canonical) == Some(check.endpoint)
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
