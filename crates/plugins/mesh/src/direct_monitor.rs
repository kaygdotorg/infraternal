//! Start a short direct probe only when an application has actually sent to a peer.

use super::{Owner, OwnerUpdater, Reason, State, judge, lock, node_pair_secret};
use crate::{
    dataplane::Config,
    direct_activity::{self, Activity},
    policy::model::NodeId,
    seam::{DirectPacket, DirectSeam},
};
use infraternal_mesh_node::{
    candidate_walks::active_peer_key,
    direct_probe::{PING, PONG, canonical, challenge, frame, parse},
    relay_wake::{allowed_peer, pair_selector},
};
use infraternal_protocol::RelayWake;
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{task::JoinHandle, time::Instant};

/// A single check tolerates short jitter and isolated datagram drops. The first
/// unanswered check leaves at least 1.2 seconds of the 2 second budget for relaying.
const CHECK_TIME: Duration = Duration::from_millis(800);
/// Sends of the same challenge, so one lost datagram need not fail the check.
const COPIES: u8 = 3;
/// Maximum number of peer checks the monitor keeps in flight.
const OUTSTANDING: usize = 64;
/// Maximum number of challenges the monitor answers per second.
const ANSWERS_PER_SECOND: u8 = 64;

/// One filtered kernel subscriber and its sleeping detector for the mesh lifetime.
pub(super) struct Monitor {
    activity: Activity,
    task: JoinHandle<()>,
    pub(super) port: u16,
}

impl Monitor {
    /// Set up both sockets before enabling sampling. No timer is armed here.
    pub(super) fn start(
        handle: &tokio::runtime::Handle,
        owner: Arc<Mutex<Owner>>,
        state: Arc<Mutex<State>>,
        port: u16,
        config: &Config,
    ) -> io::Result<Self> {
        let _runtime = handle.enter();
        let seam = DirectSeam::open(port)?;
        let mut activity = Activity::open()?;
        activity.replace(config)?;
        let task = handle.spawn(watch(owner, state, seam, activity.receiver.clone()));
        Ok(Self {
            activity,
            task,
            port,
        })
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
    challenge: u64,
    endpoint: SocketAddr,
    generation: u64,
    until: Instant,
}

/// Wait on traffic or responses. The timeout arm sleeps forever with an empty set.
async fn watch(
    owner: Arc<Mutex<Owner>>,
    state: Arc<Mutex<State>>,
    seam: DirectSeam,
    activity: Arc<direct_activity::Listener>,
) {
    let mut pending = BTreeMap::<NodeId, Pending>::new();
    let mut scratch = [0; 8192];
    let mut answer_window = Instant::now();
    let mut answers = 0;
    loop {
        let deadline = pending.values().map(|entry| entry.until).min();
        tokio::select! {
            sample = direct_activity::next(&activity, &mut scratch) => {
                let Ok(nodes) = sample else { return; };
                for node in nodes {
                    if pending.len() < OUTSTANDING
                        && !pending.contains_key(&node)
                        && let Some(check) = begin(&owner, &state, &seam, node)
                    {
                        pending.insert(node, check);
                    }
                }
            }
            packet = seam.recv() => {
                let Ok(packet) = packet else { return; };
                if accept_answer(&mut pending, &packet) {
                    continue;
                }
                let now = Instant::now();
                if now.duration_since(answer_window) >= Duration::from_secs(1) {
                    answer_window = now;
                    answers = 0;
                }
                if answers < ANSWERS_PER_SECOND
                    && let Some((PING, challenge)) = parse(&packet.payload)
                {
                    answers += 1;
                    respond(&owner, &seam, packet.source, challenge);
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
                    if let Some(wake) = unanswered(&owner, &state, *node, check) {
                        publish(&owner, &state, *node, check.generation, wake);
                    }
                    false
                });
            }
        }
    }
}

/// After the install deadline, check the current endpoint, including endpoints learned by roaming.
fn begin(
    owner: &Arc<Mutex<Owner>>,
    state: &Arc<Mutex<State>>,
    seam: &DirectSeam,
    node: NodeId,
) -> Option<Pending> {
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
    let check = OwnerUpdater(owner.clone())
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
            if !seam.supports(endpoint)
                || endpoint.ip().is_loopback()
                || counter.handshake_secs == 0
            {
                return Ok(None);
            }
            let Some(challenge) = challenge() else {
                return Ok(None);
            };
            Ok(Some(Pending {
                selector: pair_selector(local_key, policy.peer.active_key()),
                challenge,
                endpoint,
                generation,
                until: Instant::now() + CHECK_TIME,
            }))
        })
        .ok()??;
    let wire = frame(PING, check.challenge);
    for _ in 0..COPIES {
        let _ = seam.send(check.endpoint, &wire);
    }
    Some(check)
}

/// Accept only the matching unpredictable challenge from the exact tuple being checked.
fn accept_answer(pending: &mut BTreeMap<NodeId, Pending>, packet: &DirectPacket) -> bool {
    let Some((PONG, challenge)) = parse(&packet.payload) else {
        return false;
    };
    let node = pending.iter().find_map(|(node, check)| {
        (check.challenge == challenge && check.endpoint == packet.source).then_some(*node)
    });
    node.is_some_and(|node| pending.remove(&node).is_some())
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

/// Discard checks for replaced peers or endpoints. Unrelated incoming traffic does not
/// prove this node's outbound direction, so only a paired response clears a check.
fn unanswered(
    owner: &Arc<Mutex<Owner>>,
    state: &Arc<Mutex<State>>,
    node: NodeId,
    check: &Pending,
) -> Option<RelayWake> {
    let relay = {
        let state = lock(state);
        let pair = state.schedule.pairs.get(&node)?;
        if pair.generation != check.generation || pair.relayed.is_some() {
            return None;
        }
        state.relays.first()?.name.clone()
    };
    OwnerUpdater(owner.clone())
        .with_node(|owner| -> io::Result<Option<RelayWake>> {
            let Some((current, policy)) = owner
                .config()
                .and_then(|config| allowed_peer(config, check.selector))
            else {
                return Ok(None);
            };
            let counters = owner.counters()?;
            let Some(counter) = counters.get(&active_peer_key(&policy.peer)) else {
                return Ok(None);
            };
            if current != node || counter.endpoint.map(canonical) != Some(check.endpoint) {
                return Ok(None);
            }
            let secret = node_pair_secret(owner)?;
            Ok(secret
                .token(&policy.peer.active_key(), &relay)
                .map(|session| RelayWake {
                    pair: check.selector,
                    session: session.0,
                }))
        })
        .ok()?
}

/// The local relay request is independent of whether the coordinator can deliver the wake.
fn publish(
    owner: &Arc<Mutex<Owner>>,
    state: &Arc<Mutex<State>>,
    node: NodeId,
    generation: u64,
    wake: RelayWake,
) {
    if let Some(sender) = &lock(state).wake_sender {
        let _ = sender.send(wake);
    }
    let owner = owner.clone();
    let state = state.clone();
    tokio::spawn(async move {
        judge(
            &owner,
            &state,
            node,
            generation,
            Some(Reason::NoDirectAnswer),
        )
        .await;
    });
}
