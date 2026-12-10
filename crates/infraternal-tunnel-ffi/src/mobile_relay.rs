//! Drive the device's one HTTPS relay without tying it to a control connection.

use crate::{diagnostic_log::diag, mobile_mesh::MobileNode};
use infraternal_link::device_stream::RelayWake;
use infraternal_link::join::Joined;
use infraternal_mesh_node::{
    candidate_walks::active_peer_key,
    dataplane::Peer,
    direct_probe::Answer,
    policy::model::{NodeId, PublicKey},
    relay_path::{
        EndpointUpdater, PairSecret, RelayPaths, RouteMtuUpdater, TcpFallback, direct_failed,
    },
    relay_peers::{GRACE, Reason, Schedule, label},
    relay_wake::{WakePacer, pair_selector},
};
use infraternal_plugin_relay::{stream::OpenCarrier, tls::ClientCredentials};
use std::{
    collections::BTreeMap,
    future::pending,
    io,
    sync::{Arc, Mutex, Weak},
    time::SystemTime,
};
use tokio::{
    sync::{broadcast, mpsc, oneshot, watch},
    time::Instant,
};

/// A relay whose path selection can be read in the provider's peer report.
pub(crate) struct ActiveRelay {
    /// Name from the authenticated relay list.
    pub(crate) name: String,
    /// Relay state owned by the relay worker, with a shared view for reporting.
    pub(crate) paths: Arc<RelayPaths>,
}

/// Access the live engine between awaits without keeping the provider alive.
#[derive(Clone)]
struct Engine(Weak<Mutex<Option<MobileNode>>>);

impl Engine {
    /// Run a short engine operation while the active provider owns its node.
    fn with_node<T>(&self, run: impl FnOnce(&MobileNode) -> io::Result<T>) -> io::Result<T> {
        let slot = self.0.upgrade().ok_or(io::ErrorKind::NotConnected)?;
        let node = slot.lock().map_err(|_| io::ErrorKind::NotConnected)?;
        run(node.as_ref().ok_or(io::ErrorKind::NotConnected)?)
    }
}

impl EndpointUpdater for Engine {
    fn handshake_preparer(
        &self,
        peer: &Peer,
    ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        self.with_node(|node| node.node.relay_handshake_preparer(peer))
    }

    fn handshake_starter(&self, peer: &Peer) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
        self.with_node(|node| node.node.relay_handshake_starter(peer))
    }

    fn route_mtu_updater(&self, peer: &Peer) -> RouteMtuUpdater {
        self.with_node(|node| Ok(node.node.relay_route_mtu_updater(peer)))
            .unwrap_or_else(|_| Arc::new(|_| Ok(())))
    }

    fn direct_move(
        &self,
        peer: &Peer,
    ) -> io::Result<Option<infraternal_mesh_node::relay_path::DirectMove>> {
        self.with_node(|node| node.node.relay_direct_move(peer).map(Some))
    }

    fn restorer(&self, peer: &Peer) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        let engine = self.clone();
        let key = active_peer_key(peer);
        Ok(Arc::new(move || {
            engine.with_node(|node| node.node.restore_relay_endpoint(key))
        }))
    }
}

/// The evidence to check after a peer's grace period.
enum DirectCheck {
    /// The handshake counters should advance after the first policy install.
    Installed,
    /// A pair already used relay before the relay list changed.
    RestoreRelay,
    /// A fresh handshake must answer on the direct path after a network move.
    Moved(oneshot::Receiver<bool>),
}

/// Own the peer schedule and the single relay connection for this provider.
struct Driver {
    /// Node callbacks run on the device worker, on a different thread.
    engine: Engine,
    /// The signer and deployment root pinned at enrollment.
    joined: Arc<Joined>,
    /// Changes when the platform replaces its physical path, sleeps, or wakes.
    underlay: watch::Receiver<bool>,
    /// Opens the platform's WebSocket on the same enrollment's public origin.
    open: OpenCarrier,
    /// Wake once when a peer's direct-path grace period ends.
    deadlines: BTreeMap<NodeId, (Instant, u64, DirectCheck)>,
    /// Peer keys and deadlines from the last applied policy.
    schedule: Schedule,
    /// Reset paths when the relay name or this node's mesh key changes.
    desired: Option<(String, PublicKey)>,
    /// Relay paths and their shims, only after a peer actually needs them.
    paths: Option<Arc<RelayPaths>>,
    /// The engine gives out its probe-answer queue once. Keep it across relay replacements.
    direct_answers: Option<Arc<tokio::sync::Mutex<mpsc::Receiver<Answer>>>>,
    /// Current paths available to a diagnostic report without an event backlog.
    report: Arc<Mutex<Option<ActiveRelay>>>,
    /// Asks the other end of each newly relayed pair, through the server, to join the same
    /// relay pair (#837). A relay links a pair only when both ends ask for it, and a host
    /// whose own direct check passed would otherwise never ask.
    wakes: broadcast::Sender<RelayWake>,
    /// Counts control links that came up. Each new link asks again for every pair that
    /// still waits, since a wake sent while no link was up went nowhere.
    links: watch::Receiver<u64>,
    /// The wakes still owed, spaced so the server's per-node rate never drops one.
    pacer: WakePacer,
}

/// Start a current-thread worker with no polling timer. It outlives refreshed control links.
/// # Errors
/// The operating system could not create the worker.
pub(crate) fn start(
    node: Weak<Mutex<Option<MobileNode>>>,
    joined: Arc<Joined>,
    open: OpenCarrier,
    updated: watch::Receiver<()>,
    underlay: watch::Receiver<bool>,
    stopped: watch::Receiver<bool>,
    report: Arc<Mutex<Option<ActiveRelay>>>,
    wakes: broadcast::Sender<RelayWake>,
    links: watch::Receiver<u64>,
) -> io::Result<std::thread::JoinHandle<()>> {
    let driver = Driver {
        engine: Engine(node),
        joined,
        open,
        underlay,
        deadlines: BTreeMap::new(),
        schedule: Schedule::default(),
        desired: None,
        paths: None,
        direct_answers: None,
        report,
        wakes,
        links,
        pacer: WakePacer::default(),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    std::thread::Builder::new()
        .name("infraternal-device-relay".into())
        .spawn(move || runtime.block_on(driver.run(updated, stopped)))
}

impl Driver {
    /// Wait for a policy change, a one-shot peer deadline, or retirement.
    async fn run(mut self, mut updated: watch::Receiver<()>, mut stopped: watch::Receiver<bool>) {
        if !*stopped.borrow_and_update() {
            self.refresh().await;
        }
        while !*stopped.borrow_and_update() {
            let next = if *self.underlay.borrow() {
                self.deadlines.values().map(|(due, _, _)| *due).min()
            } else {
                None
            };
            let owed = self
                .pacer
                .next_due(std::time::Instant::now())
                .map(Instant::from_std);
            tokio::select! {
                biased;
                _ = stopped.changed() => break,
                changed = updated.changed() => {
                    if changed.is_err() { break; }
                    self.refresh().await;
                }
                changed = self.underlay.changed() => {
                    if changed.is_err() { break; }
                    self.recheck_direct();
                }
                changed = self.links.changed() => {
                    if changed.is_err() { break; }
                    self.ask_again();
                }
                () = wake_at(next) => self.judge_due().await,
                () = wake_at(owed) => self.send_owed_wake(),
            }
        }
        self.stop_paths(false).await;
    }

    /// Send a fresh handshake before asking whether the direct path survived a move.
    fn recheck_direct(&mut self) {
        if !*self.underlay.borrow_and_update() || self.desired.is_none() {
            return;
        }
        let due = Instant::now() + GRACE;
        let engine = self.engine.clone();
        let _ = engine.with_node(|engine| {
            for (&node, pair) in &self.schedule.pairs {
                let direct = self
                    .paths
                    .as_ref()
                    .and_then(|paths| paths.direct(label(node)));
                if (pair.relayed.is_none() || direct.is_some_and(|(_, used)| used))
                    && let Ok(answered) = engine.node.recheck_direct(active_peer_key(&pair.peer))
                {
                    self.deadlines
                        .insert(node, (due, pair.generation, DirectCheck::Moved(answered)));
                }
            }
            Ok(())
        });
    }

    /// Reconcile installed peers and preserve working paths across harmless snapshots.
    async fn refresh(&mut self) {
        let engine = self.engine.clone();
        let current = SystemTime::now();
        let Ok((desired, changes)) = engine.with_node(|node| {
            let config = node.node.config().ok_or(io::ErrorKind::NotConnected)?;
            let counters = node.node.counters().ok();
            let desired = node
                .relay
                .as_ref()
                .zip(node.node.interface_key())
                .map(|(name, key)| (name.clone(), key));
            Ok((
                desired,
                self.schedule
                    .apply(config, node.installed, current, counters.as_ref()),
            ))
        }) else {
            return;
        };
        let retargeted = self.desired != desired;
        if retargeted {
            diag!(
                "relay target {:?}",
                desired.as_ref().map(|(name, _)| name.as_str())
            );
            self.stop_paths(true).await;
            self.desired = desired;
            self.deadlines.clear();
        }
        for node in changes.released {
            self.deadlines.remove(&node);
            self.pacer.remove(node);
            if let Some(paths) = &self.paths {
                paths.release(label(node)).await;
            }
        }
        if self.desired.is_none() {
            for pair in self.schedule.pairs.values_mut() {
                pair.relayed = None;
            }
            return;
        }
        let now = Instant::now();
        if retargeted {
            for (&node, pair) in &mut self.schedule.pairs {
                // A previous relay handshake cannot prove that the direct path works.
                let relay_again = pair.relayed.take().is_some();
                let elapsed = current.duration_since(pair.installed).unwrap_or_default();
                let at = if relay_again {
                    now
                } else {
                    now + GRACE.saturating_sub(elapsed)
                };
                let check = if relay_again {
                    DirectCheck::RestoreRelay
                } else {
                    DirectCheck::Installed
                };
                self.deadlines.insert(node, (at, pair.generation, check));
            }
        } else {
            for (node, generation) in changes.due {
                let elapsed = self
                    .schedule
                    .pairs
                    .get(&node)
                    .and_then(|pair| current.duration_since(pair.installed).ok())
                    .unwrap_or_default();
                self.deadlines.insert(
                    node,
                    (
                        now + GRACE.saturating_sub(elapsed),
                        generation,
                        DirectCheck::Installed,
                    ),
                );
            }
        }
    }

    /// Give each still-current peer one direct-path check. Only a failed peer starts a relay.
    async fn judge_due(&mut self) {
        let now = Instant::now();
        let due: Vec<_> = self
            .deadlines
            .iter()
            .filter_map(|(&node, (at, _, _))| (*at <= now).then_some(node))
            .collect();
        for node in due {
            let Some((_, generation, check)) = self.deadlines.remove(&node) else {
                continue;
            };
            let Some(pair) = self
                .schedule
                .pairs
                .get(&node)
                .filter(|pair| pair.generation == generation)
            else {
                continue;
            };
            let peer = pair.peer.clone();
            let why = match &check {
                DirectCheck::Installed => "no handshake since install",
                DirectCheck::RestoreRelay => "was relayed before",
                DirectCheck::Moved(_) => "network moved",
            };
            let failed = match check {
                DirectCheck::RestoreRelay => true,
                DirectCheck::Moved(mut answered) => !matches!(answered.try_recv(), Ok(true)),
                DirectCheck::Installed => self
                    .engine
                    .with_node(|engine| {
                        let counters = engine.node.counters()?;
                        Ok(direct_failed(
                            counters.get(&active_peer_key(&peer)),
                            pair.installed,
                        ))
                    })
                    .unwrap_or(false),
            };
            if !failed {
                diag!("peer {} direct path works ({why})", node.0);
                continue;
            }
            diag!("peer {} has no direct path ({why}); relaying", node.0);
            let Some(paths) = self.paths.clone().or_else(|| self.begin_paths()) else {
                diag!("peer {}: no relay connection could start", node.0);
                continue;
            };
            let relayed = paths
                .relay_with_endpoint(&mut self.engine, label(node), &peer)
                .await;
            match &relayed {
                Ok(endpoint) => diag!("peer {} relayed via {endpoint}", node.0),
                Err(error) => diag!("peer {} relay failed: {}", node.0, error.kind()),
            }
            if relayed.is_ok()
                && let Some(pair) = self.schedule.pairs.get_mut(&node)
            {
                pair.relayed = Some(Reason::NoHandshake);
            }
            if relayed.is_ok() {
                self.pacer.push(node);
            }
        }
    }

    /// Queue a wake again for every relayed pair that still waits for its link: a new
    /// control link is up, and wakes sent before it went nowhere.
    fn ask_again(&mut self) {
        let Some(paths) = &self.paths else {
            return;
        };
        for (&node, pair) in &self.schedule.pairs {
            if pair.relayed.is_some() && paths.waiting(label(node)) {
                self.pacer.push(node);
            }
        }
    }

    /// Send the next owed wake if its pair is still relayed and still waits.
    fn send_owed_wake(&mut self) {
        let Some(node) = self.pacer.pop(std::time::Instant::now()) else {
            return;
        };
        let peer = self
            .schedule
            .pairs
            .get(&node)
            .filter(|pair| pair.relayed.is_some())
            .map(|pair| pair.peer.clone());
        let waiting = self
            .paths
            .as_ref()
            .is_some_and(|paths| paths.waiting(label(node)));
        if let Some(peer) = peer.filter(|_| waiting) {
            self.wake(node, &peer);
        }
    }

    /// Ask the server to wake `peer`'s end of the pair on the current relay. The wake
    /// carries only the pair selector and the pair's session token for this relay, the
    /// same values a host sends. The server checks the selector against its policy to find
    /// the peer (`relay_wake::allowed_peer`); the session token is opaque to the server and
    /// only the peer host checks it, against its own relays, before it asks for the pair.
    fn wake(&self, node: NodeId, peer: &Peer) {
        let Some((name, local)) = self.desired.as_ref() else {
            return;
        };
        let key = active_peer_key(peer);
        let session = self.engine.with_node(|engine| {
            let secret = PairSecret::from_private(&engine.node.relay_private_key()?)?;
            secret
                .token(&key, name)
                .map(|token| token.0)
                .ok_or_else(|| io::ErrorKind::InvalidInput.into())
        });
        let Ok(session) = session else {
            return;
        };
        let wake = RelayWake {
            pair: pair_selector(*local, key),
            session,
        };
        // No control link means no receiver; the next link asks again (`ask_again`).
        let sent = self.wakes.send(wake).is_ok();
        diag!(
            "peer {} asked to join the relay: {}",
            node.0,
            if sent { "sent" } else { "no link" }
        );
    }

    /// Begin one HTTPS connection, using the same signer as the authenticated device link.
    fn begin_paths(&mut self) -> Option<Arc<RelayPaths>> {
        let (name, expected_key) = self.desired.as_ref()?;
        let joined = Arc::clone(&self.joined);
        let carrier = TcpFallback {
            open: Arc::clone(&self.open),
            credentials: Arc::new(move || {
                let identity = joined.identity.certified_key().map_err(io::Error::other)?;
                ClientCredentials::with_signer(identity, vec![joined.ca.clone()])
            }),
        };
        let (secret, port, probes) = self
            .engine
            .with_node(|node| {
                if node.node.interface_key() != Some(*expected_key) {
                    return Err(io::ErrorKind::NotConnected.into());
                }
                let private = node.node.relay_private_key()?;
                let port = node.node.listen_port().ok_or(io::ErrorKind::NotConnected)?;
                Ok((
                    PairSecret::from_private(&private)?,
                    port,
                    node.node.direct_probes(),
                ))
            })
            .ok()?;
        // Reports look at the current paths directly. The events only go to the
        // diagnostic record, drained at once so a sender never waits on it.
        let (events, mut drained) = mpsc::channel(64);
        tokio::spawn(async move {
            while let Some(event) = drained.recv().await {
                diag!("relay {event:?}");
            }
        });
        diag!("relay {name} connection starting");
        let paths = RelayPaths::start_stream(
            secret,
            port,
            name.clone(),
            carrier,
            events,
            self.underlay.clone(),
        );
        let paths = Arc::new(if let Some((probes, answers)) = probes {
            if let Some(answers) = answers {
                self.direct_answers = Some(Arc::new(tokio::sync::Mutex::new(answers)));
            }
            match &self.direct_answers {
                Some(answers) => paths.with_retained_direct_probes(probes, Arc::clone(answers)),
                None => paths,
            }
        } else {
            paths
        });
        if let Ok(mut report) = self.report.lock() {
            *report = Some(ActiveRelay {
                name: name.clone(),
                paths: paths.clone(),
            });
        }
        self.paths = Some(paths.clone());
        Some(paths)
    }

    /// Remove the reported connection and close its sockets and shims.
    async fn stop_paths(&mut self, restore: bool) {
        if let Ok(mut report) = self.report.lock() {
            *report = None;
        }
        if let Some(paths) = self.paths.take() {
            paths.shutdown(restore).await;
        }
    }
}

/// No relayed pairs waiting to start means no grace timer is armed.
async fn wake_at(next: Option<Instant>) {
    if let Some(next) = next {
        tokio::time::sleep_until(next).await;
    } else {
        pending::<()>().await;
    }
}

/// Unit tests for the mobile relay's `EndpointUpdater` implementation.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet_flow::{
        DevicePacketFlow, DevicePacketSettings, DevicePacketSettingsCompletion,
        DevicePacketSettingsOwner,
    };
    use infraternal_mesh_node::{
        engine::node::Node, enrolment::Enrolment, policy::model::Addresses,
    };
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    /// No-op settings callback so `Engine::direct_move` can be tested with a live `MobileNode`.
    struct DummySettings;

    impl DevicePacketSettingsOwner for DummySettings {
        fn install_settings(
            &self,
            _settings: Option<DevicePacketSettings>,
            completion: Arc<DevicePacketSettingsCompletion>,
        ) {
            completion.finish(true);
        }
    }

    /// `Engine` overrides `EndpointUpdater::direct_move` and returns `Ok(Some(_))` when backed
    /// by a live `MobileNode` rather than falling back to `Ok(None)` (#580, J1707 P1, J1716
    /// variant 12).
    #[test]
    fn engine_overrides_direct_move_instead_of_returning_none() -> io::Result<()> {
        let peer = Peer {
            key: PublicKey([7; 32]),
            previous_key: None,
            previous_active: false,
            addresses: Addresses {
                ipv4: Ipv4Addr::new(100, 64, 0, 2),
                ipv6: Ipv6Addr::LOCALHOST,
            },
            endpoint: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51820)),
            candidates: Vec::new(),
            ipv4_only: false,
            side_port: false,
        };
        let disconnected = Engine(Weak::new());
        let Err(error) = disconnected.direct_move(&peer) else {
            panic!("direct_move must go through with_node, not default Ok(None)");
        };
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);

        let dir = std::env::temp_dir().join(format!("mobile-relay-direct-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // The packet tunnel opens mesh state only for a verified enrollment, in a
        // directory only its owner can open (0700).
        std::fs::create_dir_all(&dir)?;
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        let enrolment = Enrolment::new(b"coordinator", "host", b"agent key");
        let (_stop_tx, stop_rx) = watch::channel(false);
        let (open, _ready) = DevicePacketFlow::prepare(Arc::new(DummySettings), stop_rx);
        let node = Node::restore_with_open(&dir, Some(&enrolment), || Ok(open))?;
        let slot = Arc::new(Mutex::new(Some(MobileNode {
            node,
            relay: None,
            installed: SystemTime::now(),
            directory: dir.clone(),
        })));
        let live = Engine(Arc::downgrade(&slot));
        let mover = live.direct_move(&peer)?;
        assert!(
            mover.is_some(),
            "Engine::direct_move must return Ok(Some(_)), not Ok(None)"
        );
        drop(slot);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
