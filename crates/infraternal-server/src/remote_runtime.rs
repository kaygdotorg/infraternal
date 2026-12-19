//! Admits dial-out hosts against the durable certificate ledger and supplies their transport to the existing terminal actor [9][64], #78.

use crate::{
    embedded::EmbeddedAgent, enrollment::EnrollmentStore, remote_guard::AuthorityGuard,
    remote_link::RemoteLink,
};
use infraternal_agent::{
    remote_quic,
    remote_tls::{self, Identity},
};
use openssl::x509::X509;
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc};
use tokio::{
    net::TcpListener,
    sync::{Mutex, mpsc},
    task::JoinSet,
};
use uuid::Uuid;

/// Cleanup-only connections share eight active slots and sixteen waiting host
/// claims. Ordinary traffic uses separate admission; repeated cleanup links from
/// one host cannot occupy another host's slot or FIFO queue position.
static LOGIN_CLEANUPS: std::sync::LazyLock<CleanupSlots> =
    std::sync::LazyLock::new(CleanupSlots::default);

/// Fixed delivery capacity and a bounded set of distinct active or waiting hosts.
struct CleanupSlots {
    slots: tokio::sync::Semaphore,
    hosts: std::sync::Mutex<std::collections::HashSet<Uuid>>,
}
impl Default for CleanupSlots {
    /// Reserve eight concurrent deliveries and at most sixteen queued hosts.
    fn default() -> Self {
        Self {
            slots: tokio::sync::Semaphore::new(8),
            hosts: std::sync::Mutex::default(),
        }
    }
}

/// Own one host's queue position until cancellation or delivery completion.
struct CleanupClaim<'a> {
    hosts: &'a std::sync::Mutex<std::collections::HashSet<Uuid>>,
    host: Uuid,
}
impl Drop for CleanupClaim<'_> {
    /// Cancelled waiting connections must immediately release their host claim.
    fn drop(&mut self) {
        self.hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.host);
    }
}

/// A delivery keeps both its global slot and its unique host claim alive.
struct CleanupPermit<'a> {
    _slot: tokio::sync::SemaphorePermit<'a>,
    _claim: CleanupClaim<'a>,
}
impl CleanupSlots {
    /// Claim one host before joining the semaphore's FIFO queue. Duplicate and
    /// excess hosts return busy before retaining any actor or queue entry.
    async fn acquire(&self, host: Uuid) -> io::Result<CleanupPermit<'_>> {
        let claim = {
            let mut hosts = self.hosts.lock().map_err(|_| io::ErrorKind::Other)?;
            if hosts.len() >= 24 || !hosts.insert(host) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            CleanupClaim {
                hosts: &self.hosts,
                host,
            }
        };
        let slot = self
            .slots
            .acquire()
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(CleanupPermit {
            _slot: slot,
            _claim: claim,
        })
    }
}

/// Deliver one server-retained refusal without publishing a host or normal actor.
/// Busy admission and failed/lost replies leave the durable obligation untouched.
///
/// This is the removal outbox, and the only path that asks a person's host
/// to uninstall itself (#409). In order: the login revocation and its durable
/// receipt (D352); then, if the removal asked for it and the host has not
/// accepted yet, the uninstall request; then one transaction records the
/// host's acceptance and confirms the receipt, which retires the entry. The
/// receipt is in before the uninstall can stop the agent, and a lost answer
/// confirms nothing, so the next reconnect asks again. A refusal confirms
/// nothing either (#715, D134): the entry stays listed as removal pending,
/// recorded as `unreachable`, until the host accepts or a person forgets it.
///
/// Between the receipt and the uninstall request the host is offered its roster, up to and
/// including its own signed removal and nothing after it ([`sync_host_roster`] over `feed`,
/// #801 L1 d, #965, D522). This reconnect is how a host that was offline when it was removed
/// first hears of it, and a host that holds an anchor verifies its removal from its own roster
/// before it uninstalls. The roster comes after the receipt because a host that verifies its
/// removal may start its own uninstall at once, which must not stop it before the receipt is
/// in. The cleanup link's write guard admits `roster.sync` for this (#965). Without a keeper
/// (`None`) nothing is offered.
async fn deliver_login_cleanup(
    authority: AuthorityGuard,
    link: RemoteLink,
    person: Uuid,
    feed: Option<crate::auth::RosterFeed>,
) -> io::Result<()> {
    let _cleanup = tokio::select! {
        biased;
        () = authority.cancelled() => return Ok(()),
        permit = LOGIN_CLEANUPS.acquire(authority.identity.host) => permit?,
    };
    // This transport never enters inventory, plugin routing or the host
    // actor map. The distinct-host lane bounds active and waiting cleanup jobs.
    // A lost acknowledgement leaves the durable outbox for next reconnect.
    let store = authority.store();
    let host = authority.identity.host;
    let uninstall = store
        .pending_uninstall(host)
        .await
        .map_err(io::Error::other)?;
    // D398: a removal asks for no access report; revoking a person while
    // the host stays does.
    let report = !store
        .removal_requested(host)
        .await
        .map_err(io::Error::other)?;
    let (actor, accepts) = EmbeddedAgent::remote(authority.identity.execution_uid);
    let mut inventory = actor.session_inventory();
    accepts
        .try_send(link.authorize(authority.clone()))
        .map_err(|_| io::ErrorKind::WouldBlock)?;
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(300),
        async {
            tokio::select! {
                biased;
                () = authority.cancelled() => None,
                delivered = async {
                    let revoked = crate::remote_guard::durable_cleanup(actor.downgrade(), person, report).await?;
                    if !uninstall {
                        return Some((revoked, None));
                    }
                    if let Some(feed) = &feed {
                        let installation = infraternal_roster::InstallationId(host.into_bytes());
                        let _turn = feed.host_turn(installation).await;
                        let weak = actor.downgrade();
                        // A host far behind that is still taking changes, or only busy, goes on
                        // until it holds its removal; the 300 s bound around the whole cleanup
                        // still holds.
                        let mut call = |input| roster_call(&weak, input);
                        catch_up_host(feed, installation, None, &mut call).await;
                    }
                    match crate::remote_removal::ask_uninstall(&actor, host).await {
                        // Its report of the kernel objects it leaves is kept
                        // with the answer, for the removal result (#235, #409).
                        crate::remote_removal::UninstallReply::Accepted(left) => Some((revoked, Some(("requested", left)))),
                        // The host answered no: the install stays, so the entry
                        // does too. The removal toast already handed over the
                        // manual command, and Forget stays available (D369).
                        crate::remote_removal::UninstallReply::Refused => {
                            if let Err(error) = store.record_uninstall_refused(host, person).await {
                                tracing::warn!(%error, "a refused uninstall could not be recorded");
                            }
                            None
                        }
                        crate::remote_removal::UninstallReply::Lost => None,
                    }
                } => delivered,
                // This private actor owns one transport. After a busy reply,
                // disconnect can precede the next retry; its unavailable census
                // ends that attempt instead of awaiting an impossible replacement.
                _ = inventory.wait_for(|state| matches!(state, crate::embedded::SessionInventoryState::Unavailable)) => None,
            }
        },
    )
    .await;
    if let Ok(Some((revoked, answer))) = result {
        store
            .confirm_removal_cleanup(
                host,
                person,
                answer
                    .as_ref()
                    .map(|(cleanup, left)| (*cleanup, left.as_slice())),
                revoked.report.as_ref(),
            )
            .await
            .map_err(io::Error::other)?;
    }
    Ok(())
}

/// Trusted server transport identity and public issuers, supplied independently of the CA lock.
pub struct RemoteService {
    /// Cold signer and private copy store for the shipping administrator adapter.
    pub ca_administration: Option<crate::ca_administration::CaAdministrationConfig>,
    /// Enrollment signer source and transport coordinates.
    pub enrollment: crate::remote_http::EnrollmentService,
    /// Server-only TLS key and certificate.
    pub identity: Option<Identity>,
    /// Public issuer overlap for mutual TLS.
    pub roots: Vec<X509>,
    /// Clock health shared by expiry status, local diagnostics and renewal recovery.
    pub clock_health: Arc<crate::clock_health::ClockHealth>,
}

/// Coordinate terminal opens and device promotion.
#[cfg(any(feature = "mesh", feature = "ssh", test))]
mod admission;
#[cfg(any(feature = "mesh", test))]
pub(crate) use admission::AdmissionRefused;
#[cfg(feature = "mesh")]
pub(crate) use admission::TerminalOpenGuard;
#[cfg(feature = "ssh")]
pub(crate) use admission::TerminalPromotionGuard;

/// One durable host actor survives transport replacement; every new peer is readmitted.
#[derive(Clone, Default)]
pub(crate) struct RemoteHosts(
    Arc<Mutex<HashMap<Uuid, Host>>>,
    Option<Arc<dyn crate::ca::CaKeySource>>,
    Arc<Mutex<crate::plugins::WeakRuntime>>,
    Arc<std::sync::Mutex<Option<Arc<ListenerFactory>>>>,
    bool,
    pub(crate) crate::remote_inventory::InventoryChanges,
    pub(crate) Arc<std::sync::Mutex<crate::terminal_queries::Registry>>,
    /// Root upgrades' successors waiting for their promotion's driver (D376).
    pub(crate) Arc<crate::remote_successor::Successors>,
    /// The grant key that signs node permissions (D416).
    crate::grant_key::GrantKeys,
    /// The keeper's signed chain, offered to each host as it links and after every commit (U5
    /// S3, #801); `None` without a roster keeper. See [`follow_host_roster`].
    Option<crate::auth::RosterFeed>,
    /// Keep optional fields last so feature selection never shifts the shared indexes.
    #[cfg(any(feature = "mesh", feature = "ssh", test))]
    Arc<std::sync::Mutex<HashMap<Uuid, std::sync::Weak<admission::TerminalAdmission>>>>,
);

/// A [`RemoteHosts`] that does not keep the host registry alive (#1116).
///
/// Every admitted host's node channel may open the server-path listener once the coordinator
/// makes its node the server node (the server computer's own device). The registry holds those
/// channels, so a channel holding a strong [`RemoteHosts`] would keep itself alive in a cycle.
/// This holds the registry weakly, like [`PeerRouting`], and rebuilds the full handle only for
/// the length of one [`RemoteHosts::listen`] call.
#[derive(Clone)]
pub(crate) struct WeakRemoteHosts {
    /// The registry, weakly: the one field that holds node channels.
    registry: std::sync::Weak<Mutex<HashMap<Uuid, Host>>>,
    /// Every other field, with an empty registry in place of the real one.
    rest: RemoteHosts,
}
impl WeakRemoteHosts {
    /// The full handle, while the server still runs; `None` once its registry is gone.
    pub(crate) fn upgrade(&self) -> Option<RemoteHosts> {
        let mut hosts = self.rest.clone();
        hosts.0 = self.registry.upgrade()?;
        Some(hosts)
    }
}

/// The TCP/TLS acceptor every listener of one server uses, replaceable when
/// the server's leaf rotates (#559).
///
/// Each accepted socket takes the acceptor current at its first byte, so a
/// replacement applies to new handshakes only and never touches a connection
/// already established. A read costs one uncontended lock and an `Arc` clone.
pub(crate) struct ServerTls(std::sync::RwLock<remote_tls::ServerConfig>);
impl ServerTls {
    /// Hold `acceptor` as the current configuration.
    pub(crate) fn new(acceptor: remote_tls::ServerConfig) -> Self {
        Self(std::sync::RwLock::new(acceptor))
    }
    /// The configuration for a handshake starting now.
    pub(crate) fn current(&self) -> remote_tls::ServerConfig {
        // A poisoned lock still holds a complete Arc; nothing is half-written.
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    /// Make `acceptor` the configuration for every later handshake.
    fn replace(&self, acceptor: remote_tls::ServerConfig) {
        *self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = acceptor;
    }
}

/// The TCP/TLS acceptor for a handshake starting now and the expired-certificate
/// recovery service the listeners run with it, if any (#1053).
pub(crate) type AcceptorWithRecovery = (
    remote_tls::ServerConfig,
    Option<Arc<crate::remote_recovery::Service>>,
);

/// Identity and admission limits are shared; this factory never retains its host map.
struct ListenerFactory {
    /// The TLS configuration shared with the primary listener. Leased
    /// destinations use the same handshake settings and durable admission
    /// checks, and see a rotated leaf at the same moment (#559).
    tls: Arc<ServerTls>,
    store: EnrollmentStore,
    address: SocketAddr,
    destinations: std::sync::Mutex<HashMap<std::net::IpAddr, usize>>,
    limits: Arc<crate::remote_accept::Limits>,
    /// Recovery uses the same signer, server-clock health and durable enrollment store.
    recovery: Option<Arc<crate::remote_recovery::Service>>,
    /// Leased destinations join the agent address's endpoint (one CID space).
    bindings: Arc<infraternal_plugin_remote::remote_bindings::Bindings>,
}
/// Resolves an admitted tuple only during a call; node channels never own the
/// host registry or listener factory through their routing capability.
pub(crate) struct PeerRouting {
    registry: std::sync::Weak<Mutex<HashMap<Uuid, Host>>>,
    factory: std::sync::Weak<std::sync::Mutex<Option<Arc<ListenerFactory>>>>,
}
impl PeerRouting {
    pub(crate) async fn route_peer(
        &self,
        id: Uuid,
        alternate: SocketAddr,
    ) -> io::Result<Option<infraternal_plugin_remote::remote_bindings::PeerBinding>> {
        let Some(registry) = self.registry.upgrade() else {
            return Ok(None);
        };
        let logical = registry
            .lock()
            .await
            .get(&id)
            .filter(|host| host.authority.permits())
            .and_then(|host| host.peer.map(|peer| (peer, host.caps)));
        let factory = self
            .factory
            .upgrade()
            .and_then(|factory| factory.lock().ok().and_then(|factory| factory.clone()));
        match (logical, factory) {
            (Some((logical, caps)), Some(factory)) => {
                let route = factory.bindings.route_peer(logical, alternate)?;
                route.set_backup(caps & infraternal_plugin_api::channel::REMOTE_PATH_BACKUP != 0);
                Ok(Some(route))
            }
            _ => Ok(None),
        }
    }
}
/// One admitted device's live link state: its address, identity, authority and actor.
struct Host {
    peer: Option<SocketAddr>,
    ip: std::net::IpAddr,
    channel: Option<Arc<dyn infraternal_plugin_api::node_channel::NodeChannel>>,
    uid: u32,
    caps: u64,
    authority: AuthorityGuard,
    actor: EmbeddedAgent,
    accepts: mpsc::Sender<RemoteLink>,
    generation: Uuid,
    changed: tokio::sync::watch::Sender<Uuid>,
    retirement: Retirement,
    /// The QUIC connection of the link admitted last, when that link is QUIC.
    /// A link over TCP that arrives while it still answers is stale (#1086).
    native: Option<quinn::Connection>,
}

/// The registry owns its one event/deadline waiter. Superseding or dropping a
/// host aborts that waiter; neither it nor its weak map reference keeps a host
/// alive after the runtime is dropped.
struct Retirement(tokio::task::JoinHandle<()>);
impl Drop for Retirement {
    fn drop(&mut self) {
        self.0.abort();
    }
}
impl RemoteHosts {
    /// The port the remote listener actually bound, once it runs. Every
    /// infraternal agent reaches the server over the mesh on this port, TCP
    /// (TLS) and UDP (QUIC), at the server's mesh address (`LeasedListener`).
    /// `None` before the listener starts (a fresh server starts it after its
    /// CA is set up).
    #[cfg(feature = "mesh")]
    pub(crate) fn listener_port(&self) -> Option<u16> {
        let factory = self.3.lock().ok()?;
        factory.as_ref().map(|factory| factory.address.port())
    }

    /// Tell host `id`, which just linked over the web port, the port the server's link
    /// listener answers on at the server's mesh address
    /// (`transport.server.link_port {"port": P}`, #1086).
    ///
    /// The host already learns the server's mesh address from its mesh configuration;
    /// with this port it can open a QUIC link over the mesh and move onto it, for App
    /// Windows lanes and the direct path. Without `--remote-listen` the listener's port is
    /// picked at start, so it is told again on every web-port link. Nothing is said before
    /// the listener runs. The call runs on its own task with a bounded wait and holds only
    /// a weak handle, so a host that never answers keeps neither the admission nor its
    /// actor; a refusal changes nothing here.
    #[cfg(feature = "mesh")]
    pub(crate) async fn announce_mesh_port(&self, id: Uuid) {
        let Some(port) = self.listener_port() else {
            return;
        };
        let Some(actor) = self.actor(id).await else {
            return;
        };
        let actor = actor.downgrade();
        tokio::spawn(async move {
            let input = format!(r#"{{"port":{port}}}"#).into_bytes();
            let _ = tokio::time::timeout(
                MESH_PORT_CALL,
                actor.call("transport.server.link_port", input),
            )
            .await;
        });
    }

    /// The TCP/TLS acceptor the listeners use for a handshake starting now.
    /// `/remote/agent` runs its inner leg-B TLS with it, so the HTTPS link
    /// serves exactly the leaf QUIC and TCP/TLS serve, rotation included
    /// (#559). `Ok(None)` before the listeners start; `Err` if the listener
    /// lock was poisoned (#1073).
    pub(crate) fn current_acceptor(&self) -> io::Result<Option<remote_tls::ServerConfig>> {
        let factory = self
            .3
            .lock()
            .map_err(|_| io::Error::other("remote listener lock poisoned"))?;
        Ok(factory.as_ref().map(|factory| factory.tls.current()))
    }

    /// [`Self::current_acceptor`] together with the expired-certificate recovery
    /// service the listeners run, read under one lock, so `/remote/agent` serves
    /// recovery exactly when the TCP/TLS listener does (#1053). `Ok(None)` before
    /// the listeners start; `Err` if the listener lock was poisoned.
    pub(crate) fn current_acceptor_with_recovery(
        &self,
    ) -> io::Result<Option<AcceptorWithRecovery>> {
        let factory = self
            .3
            .lock()
            .map_err(|_| io::Error::other("remote listener lock poisoned"))?;
        Ok(factory
            .as_ref()
            .map(|factory| (factory.tls.current(), factory.recovery.clone())))
    }

    /// Use the same device lease registry for WebSocket and QUIC admission.
    /// `Ok(None)` before the listeners start; `Err` if the listener lock was
    /// poisoned (#1073).
    pub(crate) fn device_links(
        &self,
    ) -> io::Result<Option<Arc<crate::remote_device_link::DeviceLinks>>> {
        let factory = self
            .3
            .lock()
            .map_err(|_| io::Error::other("remote listener lock poisoned"))?;
        Ok(factory
            .as_ref()
            .map(|factory| factory.limits.devices.clone()))
    }

    /// Poison the listener factory lock so upgrade tests can verify that a poisoned lock
    /// returns an internal error instead of "not ready" (#1073).
    #[cfg(test)]
    pub(crate) fn poison_listener_lock_for_test(&self) {
        let lock = self.3.clone();
        let _ = std::thread::spawn(move || {
            let _guard = lock.lock().unwrap();
            panic!("intentional listener lock poison for test");
        })
        .join();
    }

    /// Read the live plugin runtime for scoped device mesh coordination.
    pub(crate) async fn device_mesh_runtime(&self) -> Option<crate::plugins::PluginRuntime> {
        self.2.lock().await.upgrade()
    }

    /// The handle that signs node permissions; empty until a grant key is kept.
    pub(crate) fn grant_keys(&self) -> &crate::grant_key::GrantKeys {
        &self.8
    }
    /// An empty registry whose enrollment signs with `source` (none: no CA yet).
    pub(crate) fn from_source(source: Option<Arc<dyn crate::ca::CaKeySource>>) -> Self {
        Self(
            Arc::default(),
            source,
            Arc::default(),
            Arc::default(),
            false,
            crate::remote_inventory::InventoryChanges::default(),
            Arc::default(),
            Arc::default(),
            crate::grant_key::GrantKeys::default(),
            None,
            #[cfg(any(feature = "mesh", feature = "ssh", test))]
            Arc::default(),
        )
    }
    /// The same registry, offering `feed` to each host as it links (U5 S3, #801).
    #[must_use]
    pub(crate) fn with_roster_feed(mut self, feed: Option<crate::auth::RosterFeed>) -> Self {
        self.9 = feed;
        self
    }
    /// This handle without a strong hold on the host registry, for node channels (#1116).
    pub(crate) fn downgrade(&self) -> WeakRemoteHosts {
        let mut rest = self.clone();
        rest.0 = Arc::default();
        WeakRemoteHosts {
            registry: Arc::downgrade(&self.0),
            rest,
        }
    }
    /// Classify the accepted destination, including a pre-existing wildcard listener.
    pub(crate) fn for_local(&self, local: Option<std::net::IpAddr>) -> Self {
        let mut hosts = self.clone();
        if let Some(local) = local
            && let Ok(factory) = self.3.lock()
            && let Some(factory) = &*factory
            && factory
                .destinations
                .lock()
                .is_ok_and(|destinations| destinations.contains_key(&local.to_canonical()))
        {
            hosts.4 = true;
        }
        hosts
    }
    pub(crate) async fn listen(
        &self,
        address: std::net::IpAddr,
    ) -> io::Result<Option<AdditionalListener>> {
        let factory = self.3.lock().map_err(|_| io::ErrorKind::Other)?.clone();
        let Some(factory) = factory else {
            return Ok(None);
        };
        let mut overlay = self.clone();
        overlay.4 = true;
        // An operator-selected wildcard already covers this destination. Its
        // enrolled listener stays shared; only the destination lease is new.
        let listener = if factory.address.ip().is_unspecified() {
            None
        } else {
            Some(LeasedListener::start(&factory, address, overlay).await?)
        };
        *factory
            .destinations
            .lock()
            .map_err(|_| io::ErrorKind::Other)?
            .entry(address.to_canonical())
            .or_default() += 1;
        Ok(Some(AdditionalListener {
            listener,
            factory,
            address: address.to_canonical(),
        }))
    }
    /// Node channels are stored in this registry; a route handle must be weak
    /// so it cannot retain its own actor registry after server shutdown.
    fn peer_capability(&self) -> PeerRouting {
        PeerRouting {
            registry: Arc::downgrade(&self.0),
            factory: Arc::downgrade(&self.3),
        }
    }
    pub(crate) async fn online(&self, id: Uuid) -> bool {
        self.actor(id).await.is_some_and(|actor| {
            matches!(
                *actor.session_inventory().borrow(),
                crate::embedded::SessionInventoryState::Available(_)
            )
        })
    }
    /// The CA key source the enrollment issuer uses; mesh SSH signs with it too (#221).
    /// Mesh SSH is its only caller, so it has that plugin's gate (no test calls it).
    #[cfg(all(feature = "ssh", feature = "mesh"))]
    pub(crate) fn ca_source(&self) -> Option<Arc<dyn crate::ca::CaKeySource>> {
        self.1.clone()
    }
    /// The live link of host `id`, which a root upgrade binds itself to
    /// (D376, J415 R7): its actor, its uid, the exact certificate it was
    /// admitted with, and its generation (which changes when another link
    /// replaces it). `None` when the host has no live link.
    #[cfg(any(feature = "ssh", test))]
    pub(crate) async fn binding(&self, id: Uuid) -> Option<(EmbeddedAgent, u32, [u8; 32], Uuid)> {
        let hosts = self.0.lock().await;
        let host = hosts.get(&id)?;
        host.authority.permits().then(|| {
            (
                host.actor.clone(),
                host.uid,
                host.authority.predecessor(),
                host.generation,
            )
        })
    }

    /// The current link generation of host `id`, if it has a live link.
    #[cfg(any(feature = "ssh", test))]
    pub(crate) async fn generation(&self, id: Uuid) -> Option<Uuid> {
        let hosts = self.0.lock().await;
        hosts
            .get(&id)
            .filter(|host| host.authority.permits())
            .map(|host| host.generation)
    }

    /// Root upgrades' successors waiting for their driver.
    #[cfg(any(feature = "ssh", test))]
    pub(crate) fn successors(&self) -> &crate::remote_successor::Successors {
        &self.7
    }

    /// Snapshot active, installed host actors. The generation prevents
    /// retaining logs producer configuration across admission replacement.
    #[cfg(feature = "mesh")]
    pub(crate) async fn logs_sources(&self) -> Vec<(Uuid, Uuid, EmbeddedAgent)> {
        self.0
            .lock()
            .await
            .iter()
            .filter(|(_, host)| host.authority.permits() && host.authority.installed())
            .map(|(&id, host)| (id, host.generation, host.actor.clone()))
            .collect()
    }

    /// Every connected host whose authority still permits calls, with its actor: the hosts a
    /// change of the server's address is pushed to (D478).
    pub(crate) async fn connected(&self) -> Vec<(Uuid, EmbeddedAgent)> {
        self.0
            .lock()
            .await
            .iter()
            .filter(|(_, host)| host.authority.permits())
            .map(|(&id, host)| (id, host.actor.clone()))
            .collect()
    }

    pub(crate) async fn actor(&self, id: Uuid) -> Option<EmbeddedAgent> {
        self.0
            .lock()
            .await
            .get(&id)
            .filter(|host| host.authority.permits())
            .map(|host| host.actor.clone())
    }
    #[cfg(feature = "ssh")]
    pub(crate) async fn cancelled(&self, id: Uuid) {
        let Some(mut changed) = self
            .0
            .lock()
            .await
            .get(&id)
            .map(|host| host.changed.subscribe())
        else {
            return;
        };
        loop {
            let Some(authority) = self
                .0
                .lock()
                .await
                .get(&id)
                .map(|host| host.authority.clone())
            else {
                return;
            };
            if !authority.permits() {
                return;
            }
            tokio::select! {
                () = authority.cancelled() => {},
                result = changed.changed() => { if result.is_err() { return; } },
            }
        }
    }
    #[cfg(feature = "ssh")]
    pub(crate) async fn stop_provisioning(&self) -> io::Result<()> {
        let actors = {
            let mut hosts = self.0.lock().await;
            hosts.retain(|_, host| host.authority.installed());
            hosts
                .values()
                .map(|host| host.actor.clone())
                .collect::<Vec<_>>()
        };
        // Installed admission can coexist briefly with an unacknowledged SSH
        // fallback. Retire that fallback without stopping its installed role.
        for actor in actors {
            actor
                .retire_ssh()
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        }
        Ok(())
    }
    #[cfg(feature = "ssh")]
    pub(crate) async fn installed(&self, id: Uuid) -> bool {
        self.0
            .lock()
            .await
            .get(&id)
            .is_some_and(|host| host.authority.permits() && host.authority.installed())
    }
    #[cfg(test)]
    pub(crate) async fn admission_for_test(&self, id: Uuid) -> Option<AuthorityGuard> {
        self.0
            .lock()
            .await
            .get(&id)
            .map(|host| host.authority.clone())
    }
    /// Called after plugin settings are loaded; listeners may already have admitted hosts.
    pub(crate) async fn bind_plugins(
        &self,
        runtime: &crate::plugins::PluginRuntime,
    ) -> io::Result<()> {
        *self.2.lock().await = runtime.downgrade();
        let mut hosts = self.0.lock().await;
        for (id, host) in &mut *hosts {
            self.attach(runtime, *id, host).await?;
        }
        Ok(())
    }
    /// Give the plugins the authenticated host channel, including roster sync for mesh rotation.
    async fn attach(
        &self,
        runtime: &crate::plugins::PluginRuntime,
        id: Uuid,
        host: &mut Host,
    ) -> io::Result<()> {
        let channel: Arc<dyn infraternal_plugin_api::node_channel::NodeChannel> =
            Arc::new(crate::node_bridge::NodeBridge {
                id: id.to_string(),
                ip: host.ip,
                server: false,
                server_paths: host.caps & infraternal_plugin_api::channel::SERVER_PATH_PROPOSALS
                    != 0,
                actor: host.actor.clone(),
                authority: Some(host.authority.clone()),
                // Any admitted host may become the server node: the coordinator decides from the
                // server agent mark, and asks for the listener only then (#1116).
                listeners: Some(self.downgrade()),
                peer_routes: Some(self.peer_capability()),
                #[cfg(all(feature = "mesh", target_os = "linux"))]
                roster_rotation: self
                    .9
                    .clone()
                    .map(|feed| crate::roster_rotation::Channel::new(feed, id)),
            });
        runtime
            .attach_node(channel.clone())
            .await
            .map_err(|_| io::ErrorKind::Other)?;
        host.channel = Some(channel);
        Ok(())
    }
    fn prove_paths(&self, link: &mut RemoteLink) -> io::Result<()> {
        if link.peer_capabilities() & infraternal_plugin_api::channel::REMOTE_PATH_PROOF == 0 {
            return Ok(());
        }
        if let Some(factory) = self.3.lock().map_err(|_| io::ErrorKind::Other)?.clone() {
            link.prove_paths(&factory.bindings)?;
        }
        Ok(())
    }

    /// Ask whether host `id` still holds the QUIC link it was admitted on last,
    /// for a link over TCP that wants to replace it (#1086).
    ///
    /// Refuses with `AlreadyExists` when that QUIC link still answers a liveness
    /// probe: the device holds it, so the TCP link is one it already left.
    /// Otherwise returns the [`quinn::Connection::stable_id`] of the QUIC
    /// connection found gone, or `None` when the host held none. The caller
    /// takes the registry lock only after this probe, and checks under the lock
    /// that the host still holds that same connection (or none).
    async fn quic_left_behind(&self, id: Uuid) -> io::Result<Option<usize>> {
        let native = self
            .0
            .lock()
            .await
            .get(&id)
            .and_then(|host| host.native.clone());
        let Some(connection) = native else {
            return Ok(None);
        };
        if quic_link_answers(&connection).await {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(Some(connection.stable_id()))
    }

    /// Admit a link and update its source only when this transport exposes one.
    /// SSH pipes have no observed socket IP; preserve an existing value or use
    /// the unspecified address until the enrolled network link is admitted.
    /// Cleanup-only admission owns a bounded private actor and never publishes
    /// host availability, plugins, sessions or positive login authority.
    pub(crate) async fn admit_observed(
        &self,
        authority: AuthorityGuard,
        mut link: RemoteLink,
        observed_ip: Option<std::net::IpAddr>,
    ) -> io::Result<()> {
        if let Some(person) = authority.cleanup_person() {
            return deliver_login_cleanup(authority, link, person, self.9.clone()).await;
        }
        // A root upgrade's successor never enters the registry (J415 R2).
        if authority.successor_authority().is_some() {
            return crate::remote_successor::deliver(&self.7, authority, link).await;
        }
        if link.primed() {
            return self.admit_primed(authority, link).await;
        }
        if !authority.permits() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let id = authority.identity.host;
        // A device holds one link at a time, so a QUIC link that still answers
        // means a TCP link arriving now is one the device already left: its
        // Hello was in flight while the device moved onto QUIC. It must not
        // push the QUIC link aside (#1086). The probe takes up to seconds, so
        // it runs outside the registry lock, and its answer is bound to the
        // connection it probed (`left_behind`, checked under the lock below).
        let over_tcp = link.over_tcp();
        let left_behind = if over_tcp {
            self.quic_left_behind(id).await?
        } else {
            None
        };
        #[cfg(test)]
        admission_gap::pass(id, over_tcp).await;
        let uid = authority.identity.execution_uid;
        let native = link.quic_connection();
        let runtime = self.2.lock().await.upgrade();
        let mut hosts = self.0.lock().await;
        // A QUIC link admitted while the probe ran is newer than this TCP
        // link, so the device is on it now: refuse this one too. Only the
        // connection the probe found gone (or no QUIC link at all) may be
        // replaced; another TCP link taking over meanwhile replaces nothing
        // QUIC, so it does not refuse this one.
        if over_tcp
            && hosts
                .get(&id)
                .and_then(|host| host.native.as_ref())
                .is_some_and(|held| Some(held.stable_id()) != left_behind)
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        if !hosts.contains_key(&id) && hosts.len() >= 10_000 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let generation = Uuid::new_v4();
        let peer = link.peer_address();
        let caps = link.peer_capabilities();
        // After a root upgrade's handover the host's uid changed. The old
        // epoch's actor was cut, but its retirement task may not have removed
        // it yet; a live actor of another uid is still refused (R2).
        if hosts
            .get(&id)
            .is_some_and(|host| host.uid != uid && !host.authority.permits())
        {
            let channel = hosts.remove(&id).and_then(|host| host.channel);
            if let Some(channel) = channel
                && let Some(runtime) = &runtime
            {
                runtime.detach_node_if(&channel).await;
            }
        }
        let rootful = authority.identity.mode == crate::enrollment::Mode::Rootful;
        if let Some(host) = hosts.get_mut(&id) {
            if host.uid != uid {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            self.prove_paths(&mut link)?;
            host.accepts
                .try_send(link.authorize(authority.clone()))
                .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
            // Publish only after queue admission. A rejected replacement must
            // not alter a valid actor or cancel its existing retirement waiter.
            host.peer = peer;
            host.generation = generation;
            host.caps = caps;
            host.retirement = self.retirement(
                id,
                generation,
                authority.clone(),
                host.actor.clone(),
                caps & infraternal_plugin_api::channel::LIVE_IDENTITY_ROTATION != 0,
            );
            host.authority = authority;
            // Tunnel source addresses are not underlay discovery. Preserve the
            // existing address, including its canonical IPv4 representation.
            if !self.4
                && let Some(ip) = observed_ip
            {
                host.ip = ip.to_canonical();
            }
            host.native = native;
            host.changed.send_replace(generation);
        } else {
            self.prove_paths(&mut link)?;
            let (actor, accepts) = EmbeddedAgent::remote(uid);
            // This host's `infraternal windows` requests (D493); ends with the actor.
            crate::windows::serve_host(&actor, Some(id));
            accepts
                .try_send(link.authorize(authority.clone()))
                .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
            let retirement = self.retirement(
                id,
                generation,
                authority.clone(),
                actor.clone(),
                caps & infraternal_plugin_api::channel::LIVE_IDENTITY_ROTATION != 0,
            );
            let changed = tokio::sync::watch::channel(generation).0;
            // The roster follower starts with the entry, before anything below can fail or be
            // cancelled: a later link reuses this entry and never starts one. It
            // ends when the entry is dropped.
            if let Some(feed) = &self.9 {
                tokio::spawn(follow_host_roster(
                    actor.downgrade(),
                    feed.clone(),
                    infraternal_roster::InstallationId(id.into_bytes()),
                    changed.subscribe(),
                ));
            }
            hosts.insert(
                id,
                Host {
                    peer,
                    ip: if self.4 {
                        std::net::Ipv4Addr::UNSPECIFIED.into()
                    } else {
                        observed_ip.map_or_else(
                            || std::net::Ipv4Addr::UNSPECIFIED.into(),
                            |ip| ip.to_canonical(),
                        )
                    },
                    channel: None,
                    uid,
                    caps,
                    authority,
                    actor,
                    accepts,
                    generation,
                    changed,
                    retirement,
                    native,
                },
            );
        }
        if let Some(host) = hosts.get(&id) {
            host.authority.bind_login_actor(&host.actor);
            // A promoted host's new root agent retires the rootless install
            // and leaves standby, from the durable outbox (J415 R5).
            if rootful {
                tokio::spawn(crate::remote_successor::retire_predecessor(
                    host.authority.store(),
                    host.actor.clone(),
                    id,
                ));
            }
        }
        if let Some(runtime) = runtime
            && let Some(host) = hosts.get_mut(&id)
        {
            self.attach(&runtime, id, host).await?;
        }
        self.5.publish();
        Ok(())
    }

    /// A primed native link belongs to the existing actor. Its admission waiter
    /// publishes metadata after activation, outside the actor's plugin turn.
    async fn admit_primed(
        &self,
        authority: AuthorityGuard,
        mut link: RemoteLink,
    ) -> io::Result<()> {
        authority.admit_operation().await?;
        let id = authority.identity.host;
        let uid = authority.identity.execution_uid;
        let (actor, expected_generation) = {
            let hosts = self.0.lock().await;
            let host = hosts.get(&id).ok_or(io::ErrorKind::PermissionDenied)?;
            if host.uid != uid || !host.authority.permits() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            (host.actor.clone(), host.generation)
        };
        let peer = link.peer_address();
        let caps = link.peer_capabilities();
        let native = link.quic_connection();
        self.prove_paths(&mut link)?;
        let (activated, activation) = tokio::sync::oneshot::channel();
        link.activation(activated)?;
        actor
            .prime(link.authorize(authority.clone()))
            .await
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        tokio::select! {
            biased;
            () = authority.cancelled() => return Err(io::ErrorKind::PermissionDenied.into()),
            signal = activation => signal.map_err(|_| io::ErrorKind::BrokenPipe)?,
        }
        authority.admit_operation().await?;
        let runtime = self.2.lock().await.upgrade();
        let mut hosts = self.0.lock().await;
        let host = hosts.get_mut(&id).ok_or(io::ErrorKind::PermissionDenied)?;
        if host.uid != uid || host.generation != expected_generation {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let generation = Uuid::new_v4();
        host.peer = peer;
        host.generation = generation;
        host.caps = caps;
        host.retirement = self.retirement(
            id,
            generation,
            authority.clone(),
            actor,
            caps & infraternal_plugin_api::channel::LIVE_IDENTITY_ROTATION != 0,
        );
        // The host follows the promoted certificate and its renewals from here,
        // not the retired connection's expiry.
        host.authority = authority;
        // The promoted link is the one the device holds now, so a late TCP
        // link must find it, not the connection it replaced (#1086).
        host.native = native;
        // A promotion is a new link to the same actor: its roster follower offers the head
        // again, as after any relink.
        host.changed.send_replace(generation);
        self.5.publish();
        // A parked underlay is a path replacement, not a new discovery source.
        // The existing remote registry retains the authoritative observed IP.
        if let Some(runtime) = runtime {
            self.attach(&runtime, id, host).await?;
        }
        Ok(())
    }

    /// Decide what retiring host `id` removes.
    fn retirement(
        &self,
        id: Uuid,
        generation: Uuid,
        authority: AuthorityGuard,
        actor: EmbeddedAgent,
        identity_rotation: bool,
    ) -> Retirement {
        let registry = Arc::downgrade(&self.0);
        let source = self.1.clone();
        let plugins = self.2.clone();
        Retirement(tokio::spawn(async move {
            // Healthy idle has only its certificate expiry deadline, never a
            // heartbeat. Ordinary socket loss keeps the actor for offset resume.
            if let Some(source) = source.filter(|_| authority.installed()) {
                tokio::select! {
                    biased;
                    () = authority.cancelled() => {},
                    () = crate::remote_renewal::run(&authority, &actor, source, identity_rotation) => {},
                }
            } else {
                authority.cancelled().await;
            }
            let Some(registry) = registry.upgrade() else {
                return;
            };
            let mut hosts = registry.lock().await;
            if hosts
                .get(&id)
                .is_some_and(|host| host.generation == generation && !host.authority.permits())
            {
                // Dropping accepts ends the actor and its retained browser
                // routes. No shim or host-local identity/state is removed here.
                let channel = hosts.remove(&id).and_then(|host| host.channel);
                drop(hosts);
                if let Some(channel) = channel
                    && let Some(runtime) = plugins.lock().await.upgrade()
                {
                    runtime.detach_node_if(&channel).await;
                }
            }
        }))
    }
}

#[cfg(test)]
fn now() -> io::Result<i64> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    i64::try_from(seconds).map_err(io::Error::other)
}

// Port zero belongs to separate UDP/TCP allocation pools. Reserve TCP first
// and retry only ephemeral UDP collisions; explicit operator ports never move.
async fn reserve_transports(
    address: SocketAddr,
    config: &quinn::ServerConfig,
    mut on_reserved: impl FnMut(SocketAddr) -> io::Result<()>,
) -> io::Result<(
    quinn::Endpoint,
    TcpListener,
    Arc<infraternal_plugin_remote::remote_bindings::Bindings>,
)> {
    use quinn::Runtime as _;
    let attempts = if address.port() == 0 { 16 } else { 1 };
    for _ in 0..attempts {
        let tcp = TcpListener::bind(address).await?;
        let reserved = tcp.local_addr()?;
        on_reserved(reserved)?;
        match std::net::UdpSocket::bind(reserved) {
            Ok(socket) => {
                let bindings = infraternal_plugin_remote::remote_bindings::Bindings::new(
                    quinn::TokioRuntime.wrap_udp_socket(socket)?,
                );
                let endpoint = quinn::Endpoint::new_with_abstract_socket(
                    quinn::EndpointConfig::default(),
                    Some(config.clone()),
                    bindings.clone(),
                    Arc::new(quinn::TokioRuntime),
                )?;
                return Ok((endpoint, tcp, bindings));
            }
            Err(error) if address.port() == 0 && error.kind() == io::ErrorKind::AddrInUse => {}
            Err(error) => return Err(error),
        }
        // Dropping this candidate releases its TCP reservation before retrying.
    }
    Err(io::ErrorKind::AddrInUse.into())
}

/// Serve the remote listener on the TCP and UDP sockets the service manager
/// passed (D436) instead of binding them. Both were already checked against
/// the configured address, so there is nothing to reserve or retry.
fn adopt_transports(
    inherited: crate::inherited_listeners::InheritedRemote,
    config: &quinn::ServerConfig,
) -> io::Result<(
    quinn::Endpoint,
    TcpListener,
    Arc<infraternal_plugin_remote::remote_bindings::Bindings>,
)> {
    use quinn::Runtime as _;
    // Tokio's `from_std` needs a non-blocking socket; the service manager
    // passes blocking ones.
    inherited.tcp.set_nonblocking(true)?;
    inherited.udp.set_nonblocking(true)?;
    let tcp = TcpListener::from_std(inherited.tcp)?;
    let bindings = infraternal_plugin_remote::remote_bindings::Bindings::new(
        quinn::TokioRuntime.wrap_udp_socket(inherited.udp)?,
    );
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(config.clone()),
        bindings.clone(),
        Arc::new(quinn::TokioRuntime),
    )?;
    Ok((endpoint, tcp, bindings))
}

/// The lowest port a process without root may bind. Ports below it need root
/// (or a capability the hardened server unit does not grant).
const FIRST_UNPRIVILEGED_PORT: u16 = 1024;

/// Check that this process may lease the remote listener's `port` on a mesh
/// address. `root` is whether the process runs as root; it is a parameter so
/// tests can check both cases without being root.
///
/// The service manager binds the primary remote socket for the unprivileged
/// server (D436), so a port below 1024 works there. A lease is a fresh bind
/// of the same port on another address at run time, which only root can do
/// below 1024. Refusing it up front gives a clear reason in the log instead
/// of a bare "permission denied" later. The default port, 7443, is fine.
///
/// # Errors
/// `PermissionDenied` when `root` is false and `port` is below 1024.
fn lease_port_allowed(port: u16, root: bool) -> io::Result<()> {
    if root || port >= FIRST_UNPRIVILEGED_PORT {
        return Ok(());
    }
    tracing::warn!(
        port,
        "cannot listen on a mesh address: the remote listener port is below 1024, which \
         the unprivileged server cannot bind; set --remote-listen to port 1024 or above \
         (the default is 7443)"
    );
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "remote listener port {port} is below {FIRST_UNPRIVILEGED_PORT}; \
             an unprivileged server cannot bind it on a mesh address"
        ),
    ))
}

/// A leased mesh destination: its UDP socket joins the shared endpoint and its
/// TCP fallback listener is its own. Dropping it releases both.
pub(crate) struct LeasedListener {
    _binding: infraternal_plugin_remote::remote_bindings::LeasedBinding,
    tasks: JoinSet<()>,
    #[cfg(test)]
    address: SocketAddr,
}
impl Drop for LeasedListener {
    fn drop(&mut self) {
        self.tasks.abort_all();
    }
}
impl LeasedListener {
    /// Start a leased listener on `address`.
    async fn start(
        factory: &ListenerFactory,
        address: std::net::IpAddr,
        overlay: RemoteHosts,
    ) -> io::Result<Self> {
        use quinn::Runtime as _;
        let address = SocketAddr::new(address, factory.address.port());
        lease_port_allowed(address.port(), nix::unistd::geteuid().is_root())?;
        let tcp = TcpListener::bind(address).await?;
        let socket = quinn::TokioRuntime.wrap_udp_socket(std::net::UdpSocket::bind(address)?)?;
        let binding = factory.bindings.lease(socket)?;
        let mut tasks = JoinSet::new();
        tasks.spawn(crate::remote_accept::tcp(
            tcp,
            factory.tls.clone(),
            overlay,
            factory.store.clone(),
            factory.limits.clone(),
            factory.recovery.clone(),
        ));
        Ok(Self {
            _binding: binding,
            tasks,
            #[cfg(test)]
            address,
        })
    }
}

/// Owns an additional binding or the routing classification of an existing wildcard.
pub(crate) struct AdditionalListener {
    listener: Option<LeasedListener>,
    factory: Arc<ListenerFactory>,
    address: std::net::IpAddr,
}
impl Drop for AdditionalListener {
    fn drop(&mut self) {
        drop(self.listener.take());
        if let Ok(mut destinations) = self.factory.destinations.lock()
            && let Some(count) = destinations.get_mut(&self.address)
        {
            *count -= 1;
            if *count == 0 {
                destinations.remove(&self.address);
            }
        }
    }
}
impl AdditionalListener {
    #[cfg(test)]
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.as_ref().map_or(
            Ok(SocketAddr::new(self.address, self.factory.address.port())),
            |listener| Ok(listener.address),
        )
    }
}

/// Bound both UDP and TCP to the server's chosen dial-out port. Drop aborts listener tasks.
pub(crate) struct RemoteListeners {
    tasks: JoinSet<()>,
    endpoint: quinn::Endpoint,
    bindings: Arc<infraternal_plugin_remote::remote_bindings::Bindings>,
    /// What a leaf rotation replaces: the TCP/TLS acceptor (the QUIC endpoint
    /// takes a new server configuration directly).
    tls: Arc<ServerTls>,
    /// Client-certificate trust both transports keep across a rotation.
    roots: Vec<X509>,
    /// Whether the TCP/TLS acceptor also offers the recovery ALPN.
    recovery: bool,
    #[cfg(test)]
    pub(crate) diagnostic_hosts: RemoteHosts,
    /// The device links these listeners hold (#580), for tests to inspect.
    #[cfg(test)]
    pub(crate) diagnostic_devices: Arc<crate::remote_device_link::DeviceLinks>,
}
impl Drop for RemoteListeners {
    fn drop(&mut self) {
        self.tasks.abort_all();
        self.endpoint.close(0u32.into(), b"");
    }
}
impl RemoteListeners {
    #[cfg(test)]
    pub(crate) fn refuse_quic(&self) {
        self.endpoint.close(0u32.into(), b"");
    }

    /// The address both transports are bound to.
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Run `task` for the listeners' lifetime; dropping the listeners aborts it (the server
    /// node's relay leaf rotation, D402, lives here).
    pub(crate) fn keep_task(
        &mut self,
        task: impl std::future::Future<Output = ()> + Send + 'static,
    ) {
        self.tasks.spawn(task);
    }

    /// Keep the served leaf fresh for the listeners' lifetime (#559): start
    /// the `server_leaf` rotation task, which reissues the leaf while the CA
    /// is unlocked and installs each durable new leaf here. `current` is the
    /// leaf the listeners were started with. Dropping the listeners stops it.
    pub(crate) fn rotate_server_leaf(
        &mut self,
        rotation: crate::server_leaf::Rotation,
        current: X509,
    ) {
        let swap = LeafSwap {
            endpoint: self.endpoint.clone(),
            tls: self.tls.clone(),
            roots: self.roots.clone(),
            recovery: self.recovery,
        };
        self.tasks.spawn(crate::server_leaf::run(
            rotation,
            Some(current),
            move |identity| swap.install(identity),
        ));
    }

    /// Serve `identity` to every new QUIC and TCP/TLS handshake from now on.
    /// # Errors
    /// Refuses an identity either transport cannot be configured with; then
    /// neither transport changes.
    #[cfg(test)]
    pub(crate) fn install_server_leaf(&self, identity: &Identity) -> io::Result<()> {
        LeafSwap {
            endpoint: self.endpoint.clone(),
            tls: self.tls.clone(),
            roots: self.roots.clone(),
            recovery: self.recovery,
        }
        .install(identity)
    }

    /// Start the remote listeners on `address` with this identity and its trust roots.
    ///
    /// Only tests bind their own listeners this way; the server goes through
    /// [`Self::start_adopted`], which also takes socket-activated ones (D436, #892).
    #[cfg(test)]
    pub(crate) async fn start(
        address: SocketAddr,
        identity: &Identity,
        roots: &[X509],
        store: EnrollmentStore,
        hosts: RemoteHosts,
    ) -> io::Result<Self> {
        Self::start_adopted(address, identity, roots, store, hosts, None).await
    }

    /// Start the remote listeners like [`Self::start`], on the service
    /// manager's sockets for `address` when `inherited` holds them (D436),
    /// otherwise on a fresh bind of `address`. First-run bootstrap uses it
    /// to start on the sockets it was handed at startup.
    pub(crate) async fn start_adopted(
        address: SocketAddr,
        identity: &Identity,
        roots: &[X509],
        store: EnrollmentStore,
        hosts: RemoteHosts,
        inherited: Option<crate::inherited_listeners::InheritedRemote>,
    ) -> io::Result<Self> {
        Self::start_configured(address, identity, roots, store, hosts, None, inherited).await
    }

    /// Start normal mTLS admission with the separate expired-certificate recovery ALPN.
    /// The recovery service never receives a host-admitted control channel.
    /// `inherited` holds the service manager's sockets for `address` (D436);
    /// `None` binds `address` instead.
    /// # Errors
    /// Refuses invalid TLS identity, trust or listener configuration.
    pub(crate) async fn start_with_recovery(
        address: SocketAddr,
        identity: &Identity,
        roots: &[X509],
        store: EnrollmentStore,
        hosts: RemoteHosts,
        source: Arc<dyn crate::ca::CaKeySource>,
        clock: Arc<crate::clock_health::ClockHealth>,
        inherited: Option<crate::inherited_listeners::InheritedRemote>,
    ) -> io::Result<Self> {
        let recovery = Arc::new(crate::remote_recovery::Service::new(
            store.clone(),
            source,
            clock,
            Arc::new(crate::remote_recovery::Limiter::default()),
        ));
        Self::start_configured(
            address,
            identity,
            roots,
            store,
            hosts,
            Some(recovery),
            inherited,
        )
        .await
    }

    /// Start the listener with or without the recovery service, on the
    /// service manager's sockets when `inherited` holds them.
    async fn start_configured(
        address: SocketAddr,
        identity: &Identity,
        roots: &[X509],
        store: EnrollmentStore,
        hosts: RemoteHosts,
        recovery: Option<Arc<crate::remote_recovery::Service>>,
        inherited: Option<crate::inherited_listeners::InheritedRemote>,
    ) -> io::Result<Self> {
        let limits = crate::remote_accept::Limits::new();
        let (listener, tls) = Self::start_with_limits(
            address,
            identity,
            roots,
            store.clone(),
            hosts.clone(),
            limits.clone(),
            recovery.clone(),
            inherited,
        )
        .await?;
        let factory = ListenerFactory {
            tls: tls.clone(),
            store,
            address: listener.local_addr()?,
            destinations: std::sync::Mutex::default(),
            limits,
            recovery,
            bindings: listener.bindings.clone(),
        };
        *hosts.3.lock().map_err(|_| io::ErrorKind::Other)? = Some(Arc::new(factory));
        Ok(listener)
    }

    /// Start the listeners with explicit admission limits. `inherited` holds
    /// the service manager's sockets for `address` (D436); `None` binds it.
    async fn start_with_limits(
        address: SocketAddr,
        identity: &Identity,
        roots: &[X509],
        store: EnrollmentStore,
        hosts: RemoteHosts,
        limits: Arc<crate::remote_accept::Limits>,
        recovery: Option<Arc<crate::remote_recovery::Service>>,
        inherited: Option<crate::inherited_listeners::InheritedRemote>,
    ) -> io::Result<(Self, Arc<ServerTls>)> {
        #[cfg(test)]
        let diagnostic_hosts = hosts.clone();
        #[cfg(test)]
        let diagnostic_devices = limits.devices.clone();
        let quic = remote_quic::server_config(identity, roots)?;
        let (endpoint, tcp, bindings) = match inherited {
            Some(inherited) => adopt_transports(inherited, &quic)?,
            None => reserve_transports(address, &quic, |_| Ok(())).await?,
        };
        let tls = Arc::new(ServerTls::new(tcp_acceptor(
            identity,
            roots,
            recovery.is_some(),
        )?));
        let recovering = recovery.is_some();
        let mut tasks = JoinSet::new();
        tasks.spawn(crate::remote_accept::quic(
            endpoint.clone(),
            hosts.clone(),
            store.clone(),
            limits.clone(),
        ));
        tasks.spawn(crate::remote_accept::tcp(
            tcp,
            tls.clone(),
            hosts,
            store,
            limits,
            recovery,
        ));
        Ok((
            Self {
                tasks,
                endpoint,
                bindings,
                tls: tls.clone(),
                roots: roots.to_vec(),
                recovery: recovering,
                #[cfg(test)]
                diagnostic_hosts,
                #[cfg(test)]
                diagnostic_devices,
            },
            tls,
        ))
    }
}

/// The TCP/TLS acceptor for `identity`, with or without the recovery ALPN.
fn tcp_acceptor(
    identity: &Identity,
    roots: &[X509],
    recovery: bool,
) -> io::Result<remote_tls::ServerConfig> {
    if recovery {
        remote_tls::recovery_server_config(identity, roots)
    } else {
        remote_tls::server_config(identity, roots)
    }
}

/// Installs a rotated server leaf into both transports of one listener set.
struct LeafSwap {
    /// The QUIC endpoint, which takes a new server configuration in place.
    endpoint: quinn::Endpoint,
    /// The TCP/TLS acceptor shared by the primary and leased listeners.
    tls: Arc<ServerTls>,
    /// Client-certificate trust, unchanged by a rotation.
    roots: Vec<X509>,
    /// Whether the TCP/TLS acceptor also offers the recovery ALPN.
    recovery: bool,
}
impl LeafSwap {
    /// Build both configurations first, then switch both, so a failure leaves
    /// the previous leaf on both transports. Established connections keep
    /// the leaf they were made with.
    fn install(&self, identity: &Identity) -> io::Result<()> {
        let quic = remote_quic::server_config(identity, &self.roots)?;
        let tcp = tcp_acceptor(identity, &self.roots, self.recovery)?;
        self.endpoint.set_server_config(Some(quic));
        self.tls.replace(tcp);
        Ok(())
    }
}

#[cfg(test)]
#[path = "remote_runtime_tests.rs"]
pub(crate) mod tests;

/// Cleanup admission must isolate a repeated host and queue distinct hosts fairly.
#[cfg(test)]
mod cleanup_admission_tests {
    use super::*;

    /// A stalled host cannot occupy another host's delivery slot.
    #[tokio::test]
    async fn cleanup_delivery_deduplicates_hosts() {
        let lane = CleanupSlots::default();
        let host = Uuid::new_v4();
        let _first = lane.acquire(host).await.unwrap();
        assert!(
            lane.acquire(host).await.is_err(),
            "duplicate host occupied another slot"
        );
    }
}

/// A roster change is larger than a plugin action may be; the sync must still reach the host.
#[cfg(test)]
pub(crate) mod roster_call_tests {
    use super::*;
    use bytes::{Buf as _, BytesMut};
    use infraternal_protocol::{DecodeError, Frame, decode_muxed_frame, encode_muxed_frame_into};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::UnixStream;

    /// A stand-in infraternal agent: answers the hello, then each call with `{}` after
    /// reporting its action and input size.
    pub(crate) async fn agent_peer(
        socket: UnixStream,
        calls: tokio::sync::mpsc::UnboundedSender<(String, usize)>,
    ) {
        agent_peer_with_replies(socket, calls, |_, _| b"{}").await;
    }

    /// Stand in for an embedded host that replies according to its roster state.
    pub(crate) async fn agent_peer_with_replies(
        mut socket: UnixStream,
        calls: tokio::sync::mpsc::UnboundedSender<(String, usize)>,
        mut answer: impl FnMut(&str, &[u8]) -> &'static [u8],
    ) {
        let mut pending = BytesMut::new();
        let mut reply = Vec::new();
        loop {
            let frame = loop {
                match decode_muxed_frame(&pending) {
                    Ok(frame) => break frame,
                    Err(DecodeError::Incomplete) => {
                        if socket.read_buf(&mut pending).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    Err(error) => panic!("invalid fixture frame: {error:?}"),
                }
            };
            let (length, stream_id) = (frame.wire_len, frame.stream_id);
            let response = match frame.frame {
                Frame::Hello { .. } => Some(Frame::Hello {
                    version: 1,
                    caps: 0,
                    client_info: "roster-peer",
                }),
                Frame::Call {
                    call_id,
                    action_id,
                    input_json,
                } => {
                    let json = answer(action_id, input_json);
                    let _ = calls.send((action_id.to_owned(), input_json.len()));
                    Some(Frame::Result {
                        call_id,
                        ok: true,
                        json,
                    })
                }
                _ => None,
            };
            if let Some(response) = response {
                reply.clear();
                encode_muxed_frame_into(stream_id, &response, &mut reply).unwrap();
                socket.write_all(&reply).await.unwrap();
            }
            pending.advance(length);
        }
    }

    /// One change is about 19 KB as base64, above the 8 KiB plugin-action cap; the call
    /// still reaches the host's `roster.sync` and its answer comes back.
    #[tokio::test]
    async fn a_roster_change_over_the_action_cap_reaches_the_host() {
        let (socket, peer) = UnixStream::pair().unwrap();
        let (calls, mut seen) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(agent_peer(peer, calls));
        let actor = crate::embedded::EmbeddedAgent::from_test_socket(socket);
        let input = vec![b' '; 20 * 1024];
        assert!(input.len() > infraternal_plugin_api::MAX_ACTION_BYTES);
        assert_eq!(
            roster_call(&actor.downgrade(), input).await,
            Some(b"{}".to_vec())
        );
        assert_eq!(
            seen.recv().await,
            Some(("roster.sync".to_owned(), 20 * 1024))
        );
        drop(actor);
        task.abort();
        let _ = task.await;
    }
}

/// Distinct hosts receive FIFO admission with a finite waiting population.
#[cfg(test)]
mod cleanup_fairness_tests {
    use super::*;
    use std::{future::Future, task::Poll};

    /// A returning host cannot jump a queued host; excess waiting is refused,
    /// and dropping a queued connection releases its host claim immediately.
    #[tokio::test]
    async fn cleanup_delivery_is_fair_and_bounded() {
        let lane = CleanupSlots::default();
        let mut active = Vec::new();
        for _ in 0..8 {
            active.push(lane.acquire(Uuid::new_v4()).await.unwrap());
        }
        let mut waiting = Vec::new();
        let mut ids = Vec::new();
        for _ in 0..16 {
            let id = Uuid::new_v4();
            let mut request = Box::pin(lane.acquire(id));
            assert!(
                matches!(
                    std::future::poll_fn(|cx| Poll::Ready(request.as_mut().poll(cx))).await,
                    Poll::Pending
                ),
                "a distinct host must queue"
            );
            waiting.push(request);
            ids.push(id);
        }
        assert!(
            lane.acquire(Uuid::new_v4()).await.is_err(),
            "waiting queue grew past sixteen"
        );
        drop(waiting.pop());
        let mut replacement = Box::pin(lane.acquire(*ids.last().unwrap()));
        assert!(
            matches!(
                std::future::poll_fn(|cx| Poll::Ready(replacement.as_mut().poll(cx))).await,
                Poll::Pending
            ),
            "cancelled host claim was retained"
        );
        drop(active.pop());
        assert!(
            matches!(
                std::future::poll_fn(|cx| Poll::Ready(replacement.as_mut().poll(cx))).await,
                Poll::Pending
            ),
            "new host jumped the FIFO queue"
        );
        let admitted = waiting.remove(0).await.unwrap();
        drop(admitted);
        let _next = waiting.remove(0).await.unwrap();
    }
}

/// How long a host has to answer one `roster.sync` call. A host that does not answer in time
/// may still be working on the call, so it is tried again after this long, up to
/// [`ROSTER_BUSY_WAITS`] times without progress; after that (an older build, or a stalled
/// link) it is left alone until the next commit or until it links again.
const ROSTER_SYNC_CALL: std::time::Duration = std::time::Duration::from_secs(10);

/// Most `roster.sync` calls for one link: the keeper's retained history (512 changes) plus
/// one, so a host far behind still catches up and a misbehaving one cannot loop forever.
const ROSTER_SYNC_STEPS: usize = 513;

/// Longest one catch-up may take for one host, all calls together (#801 L1 d).
///
/// [`ROSTER_SYNC_STEPS`] alone bounds the calls, not the time: a host that answers each call
/// just before [`ROSTER_SYNC_CALL`] runs out could hold one catch-up for 513 × 10 s. A host
/// with a full 512 changes to verify needs a few seconds, so a minute leaves room for a slow
/// device and still ends a stalling one. Hosts never wait for each other (each has its own
/// follower), so this bounds only how long a stalling host delays itself.
///
/// A call starts only while a whole [`ROSTER_SYNC_CALL`] still fits before this bound, so the
/// bound never cuts a call the host is still working on.
const ROSTER_CATCH_UP: std::time::Duration = std::time::Duration::from_secs(60);

/// Most waits in a row, with no progress between them, for a host still working on a call the
/// server stopped waiting for, or that refuses a call (#801 L1 d).
///
/// The infraternal agent verifies one roster call at a time and refuses any other call while
/// it works, so a host slower than [`ROSTER_SYNC_CALL`] refuses the next call as busy. The
/// dropped call may be another caller's (a mesh catch-up before a configuration uses the same
/// slot), so this side cannot tell a busy refusal from any other. Each wait is one
/// [`ROSTER_SYNC_CALL`]; three cover a host up to four times slower than the call bound, and
/// the count starts over each time the host moves forward. A host that is still busy after
/// that is left alone until the next commit or link, as a stalled host is. A host that refuses
/// `roster.sync` outright costs three more one-line calls per commit, ten seconds apart.
///
/// Every refusal waits, not only a busy one, because the two cannot be told apart here: the
/// infraternal agent answers a call that finds its roster slot taken and a sync that failed
/// (a change it would not verify, a pin it could not write) with the same empty refusal, and
/// [`roster_call`] sees both as `None`. Waiting only on a busy refusal needs the agent to say
/// which it was, a change to the reply every host sends. The cost of waiting on the rest is
/// the bound above: a sync that fails for good costs three more calls, ten seconds apart,
/// and then waits for the next commit like a stalled host.
const ROSTER_BUSY_WAITS: u32 = 3;

/// Follow one connected host: offer it the keeper's head when it links, after every commit,
/// and after it links again, until the server forgets the host (#801 L1 d).
///
/// A host learns of a change only when the server offers it. Without this, a host joined by
/// link would stay refused by every already linked host's peer gate until that host linked
/// again, because their verified rosters would still predate its `AddMachine`.
///
/// What a host is offered is [`sync_host_roster`]'s rule: a live member the keeper's head, a
/// removed host up to its own removal and never past it, and a host the roster never listed
/// nothing, though the transport may still admit it on a legacy authority.
///
/// Each host has its own follower, so a host that stalls delays only itself: a revocation
/// reaches every other host as soon as it commits. A burst of commits wakes a follower once,
/// and it then offers the newest head. `relinked` is the host's registry entry: it changes
/// when the host links again and closes when the entry is dropped, which ends the follower.
/// The follower holds only a weak handle, so it never keeps the host's actor alive.
///
/// With equal heads one offer is one call carrying 108 bytes, and the host answers at once
/// without a signature check. The host verifies every change from its own anchor, so nothing
/// here is trusted by it; the server can only withhold. One change per call because control
/// JSON is capped at 32 KiB, and the call goes through the weak handle because
/// [`EmbeddedAgent::call`] caps input at the 8 KiB plugin-action bound while one change is
/// about 19 KB as base64.
pub(crate) async fn follow_host_roster(
    actor: crate::embedded::WeakEmbeddedAgent,
    feed: crate::auth::RosterFeed,
    host: infraternal_roster::InstallationId,
    relinked: tokio::sync::watch::Receiver<Uuid>,
) {
    follow_roster(&feed, host, relinked, |input| roster_call(&actor, input)).await;
}

/// The loop behind [`follow_host_roster`], with the host call passed in so tests can stand in
/// for a host. `call` sends one `roster.sync` input and returns the reply, or `None` when the
/// host did not answer.
pub(crate) async fn follow_roster<F, Fut>(
    feed: &crate::auth::RosterFeed,
    host: infraternal_roster::InstallationId,
    mut relinked: tokio::sync::watch::Receiver<Uuid>,
    mut call: F,
) where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Option<Vec<u8>>>,
{
    let mut changes = feed.changes();
    loop {
        // The host's turn is taken for each exchange and released between them, so a mesh
        // catch-up for the same host can run in between. Standing is checked each exchange:
        // the round a removal wakes offers that removal, and every later round offers the same
        // head again, never one past it.
        catch_up_host(feed, host, Some(&relinked), &mut call).await;
        let woke = tokio::select! {
            result = changes.changed() => result.is_ok(),
            result = relinked.changed() => result.is_ok(),
        };
        if !woke {
            return;
        }
    }
}

/// One `roster.sync` call through `actor`, or `None` when the host refused it (busy with an
/// earlier call, or an error) or the link is gone.
///
/// No time bound here: [`sync_roster_position`] bounds each call by [`ROSTER_SYNC_CALL`], and
/// tells a call it stopped waiting for apart from a refusal. A second bound of the same length
/// here would race it and make a slow host look like a refusing one.
pub(crate) async fn roster_call(
    actor: &crate::embedded::WeakEmbeddedAgent,
    input: Vec<u8>,
) -> Option<Vec<u8>> {
    actor.call("roster.sync", input).await.ok()
}

/// Catch `host` up through as many exchanges as it needs, while it keeps moving forward or
/// is only busy (#801 L1 d). [`CatchUp`] decides after each exchange, and each exchange after
/// the first starts from the newest change the host was sent ([`CatchUp::floor`]).
///
/// `entry` is the follower's registry entry for the host ([`follow_roster`]): its turn
/// ([`crate::auth::RosterFeed::host_turn`]) is taken for each exchange and released between
/// them and during a wait, and the catch-up ends as soon as the entry closes (the server
/// forgot the host), even mid-wait. `None` for the cleanup link, which already holds the turn
/// and is bounded by its own deadline.
pub(crate) async fn catch_up_host<F, Fut>(
    feed: &crate::auth::RosterFeed,
    host: infraternal_roster::InstallationId,
    entry: Option<&tokio::sync::watch::Receiver<Uuid>>,
    call: &mut F,
) where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Option<Vec<u8>>>,
{
    let mut catch_up = CatchUp::default();
    loop {
        let exchange = {
            let _turn = match entry {
                Some(_) => Some(feed.host_turn(host).await),
                None => None,
            };
            sync_host_roster(feed, host, catch_up.floor(), &mut *call).await
        };
        let resume = catch_up.next(&exchange);
        if resume == Resume::Done || entry.is_some_and(|entry| entry.has_changed().is_err()) {
            return;
        }
        if let Resume::After(wait) = resume {
            let closed = async {
                match entry {
                    Some(entry) => {
                        let mut entry = entry.clone();
                        while entry.changed().await.is_ok() {}
                    }
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                // sleep: the host is still working on a call the server stopped waiting for
                // and refuses another until it is done (one roster slot); try again after it.
                () = tokio::time::sleep(wait) => {}
                () = closed => return,
            }
        }
    }
}

/// What to do after one exchange with a host ([`CatchUp::next`]).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Resume {
    /// The host is current, stalled, or gave up: wait for the next commit or link.
    Done,
    /// The exchange was cut while the host was still taking changes: go on at once, so a
    /// revocation committed last does not wait for some later commit.
    Now,
    /// The host may still be busy with a call the server stopped waiting for: try again after
    /// this long instead of taking its busy refusal for a stall.
    After(std::time::Duration),
}

/// The state one catch-up keeps across its exchanges with one host (#801 L1 d).
#[derive(Debug, Default)]
pub(crate) struct CatchUp {
    /// The newest `after` whose change the host was sent and answered in any exchange so far
    /// ([`Exchange::sent`]).
    sent: Option<u64>,
    /// The newest `after` the host asked for in any exchange so far ([`Exchange::asked`]).
    asked: Option<u64>,
    /// Waits for a busy host since it last moved forward ([`ROSTER_BUSY_WAITS`]).
    waits: u32,
}

impl CatchUp {
    /// Where the next exchange starts: the host must ask past the newest `after` whose change
    /// it was already sent, or the exchange ends at its first answer.
    ///
    /// Without it each exchange started over, so a host that asked for the same growing prefix
    /// again every minute looked like one still moving, and the chain never ended. With it, a
    /// continuation always needs progress past every earlier exchange, so the chain is at most
    /// one exchange per change up to the offered head.
    ///
    /// The floor counts what the host was sent and answered, not what it asked for: an
    /// exchange the bound cuts right after the host asked for a change, before that change went
    /// out, leaves the host asking for it again, and the continuation must send it. Likewise a
    /// change whose call the host refused (busy) or the server's queue to it turned away. A
    /// floor raised before the answer refused that repeat, and the change (a revocation
    /// committed last) was never delivered.
    pub(crate) fn floor(&self) -> Option<u64> {
        self.sent
    }

    /// Decide what follows `exchange`.
    ///
    /// A call the server stopped waiting for ([`Exchange::cancelled`]) leaves the host working
    /// on it, and the infraternal agent refuses any other call until it is done. So a cancelled
    /// call and any refusal ([`Exchange::refused`]) mean "maybe busy": wait one
    /// [`ROSTER_SYNC_CALL`], never less, and try again. Before, a busy refusal read as a stall
    /// and the host waited for the next commit, which may never come, with a revocation unread.
    ///
    /// A refusal counts even with no dropped call in this catch-up: the call the host is
    /// still working on can be another caller's, such as a mesh catch-up whose own call bound
    /// ran out just before this follower took the host's turn.
    ///
    /// The wait count starts over whenever the host moved forward: it answered a change past
    /// the floor, or asked past every earlier ask. The second covers a slow host whose every
    /// change-carrying call is dropped: it takes each change anyway, and only its next ask
    /// shows it. Both only grow and stay below the offered head, so the count starts over at
    /// most twice per change.
    pub(crate) fn next(&mut self, exchange: &Exchange) -> Resume {
        if exchange.sent > self.sent {
            self.sent = exchange.sent;
            self.waits = 0;
        }
        if exchange.asked > self.asked {
            self.asked = exchange.asked;
            self.waits = 0;
        }
        // Only a cut exchange that delivered a change goes on at once, so continuations at once
        // are at most one per change up to the offered head.
        if exchange.cut_while_moving() {
            return Resume::Now;
        }
        // A cut that delivered nothing (the keeper read ran past the bound, or the host asked
        // for a change and the bound left no room for its call) gets the same bounded wait as a
        // busy host. Going on at once spun forever on a keeper that is always too slow.
        let busy = exchange.cancelled || exchange.refused || exchange.cut;
        if busy && self.waits < ROSTER_BUSY_WAITS {
            self.waits += 1;
            return Resume::After(ROSTER_SYNC_CALL);
        }
        Resume::Done
    }
}

/// Keep the server host's own infraternal agent on the keeper's roster (U5 S3, #801, D436):
/// sync when the server starts, the keeper is installed, the keeper commits a change (#801
/// L1 d), or the embedded infraternal agent is replaced. No timer. Ends with the embedded
/// actor.
///
/// Unlike [`follow_host_roster`], this offers the chain without checking membership: the
/// server's own host is this process's child on an inherited socket, it holds nothing the
/// server does not, and before its genesis admission it is not anchored to any roster yet.
///
/// `host` is the server host's installation, once known: each round then takes its roster
/// turn, so it never collides with the mesh catch-up on the same socket
/// ([`crate::auth::RosterFeed::host_turn`]). Without it there is no mesh channel to collide
/// with.
#[cfg(target_os = "linux")]
pub(crate) fn sync_embedded_roster(
    agent: &EmbeddedAgent,
    feed: crate::auth::RosterFeed,
    host: Option<infraternal_roster::InstallationId>,
) -> impl std::future::Future<Output = ()> + Send + 'static {
    let mut restarts = agent.restarts();
    let mut changes = feed.changes();
    let actor = agent.downgrade();
    async move {
        loop {
            {
                let _turn = match host {
                    Some(host) => Some(feed.host_turn(host).await),
                    None => None,
                };
                sync_embedded_once(&actor, &feed).await;
            }
            let woke = tokio::select! {
                result = restarts.changed() => result,
                result = changes.changed() => result,
            };
            if woke.is_err() {
                return;
            }
        }
    }
}

/// Admit and catch up an unanchored embedded host, or just sync its existing roster. See
/// [`SERVER_HOST_ANCHORS_AT_GENESIS`] for the admit.
#[cfg(target_os = "linux")]
async fn sync_embedded_once(
    actor: &crate::embedded::WeakEmbeddedAgent,
    feed: &crate::auth::RosterFeed,
) {
    let Some(head) = feed.head().await else {
        return;
    };
    let reply = sync_roster_position(feed, head, None, |input| roster_call(actor, input))
        .await
        .reply;
    if reply
        .as_ref()
        .and_then(|reply| reply.get("head"))
        .is_some_and(serde_json::Value::is_null)
        && admit_embedded_genesis(actor, feed).await
    {
        sync_roster_steps(feed, |input| roster_call(actor, input)).await;
    }
}

/// Whether the server host takes its anchor from the setup genesis: yes, since #801 L1 slice d.
///
/// The setup genesis lists only the server's own host, so once anchored its peer gate admits
/// only that host until the roster lists more. That is right now that every other host joins
/// by link (L1 slice a, `pin_link_join`): its approval commits `AddMachine`, and the keeper's
/// commit wakes this host's follower ([`sync_embedded_roster`]), so the new host is admitted
/// within one `roster.sync`. Anchored, the server host also verifies the roles the genesis gives
/// it (Relay, `genesis_inventory.rs`); unanchored, none was in force.
///
/// It was `false` from #994 (r3f) until slice d, while no other host could anchor. Kept as a
/// named switch so the reason stays next to the one place that offers the genesis.
#[cfg(target_os = "linux")]
const SERVER_HOST_ANCHORS_AT_GENESIS: bool = true;

/// Offer only the keeper's signed generation zero over the server's inherited socket, for both
/// callers: the setup finish (`genesis_inventory.rs`) and the follower in this file. `false`
/// when nothing was offered or the host did not accept it.
#[cfg(target_os = "linux")]
pub(crate) async fn admit_embedded_genesis(
    actor: &crate::embedded::WeakEmbeddedAgent,
    feed: &crate::auth::RosterFeed,
) -> bool {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    if !SERVER_HOST_ANCHORS_AT_GENESIS {
        return false;
    }
    let Some((pin, genesis)) = feed.genesis_for_admission().await else {
        return false;
    };
    let head = infraternal_roster::HeadTuple {
        deployment: pin.deployment,
        generation: 0,
        digest: pin.digest,
    };
    let Ok(input) = serde_json::to_vec(&serde_json::json!({
        "head": STANDARD.encode(head.to_bytes()),
        "genesis": STANDARD.encode(genesis),
    })) else {
        return false;
    };
    if input.len() > infraternal_plugin_api::channel::MAX_CONTROL_JSON {
        return false;
    }
    matches!(
        tokio::time::timeout(ROSTER_SYNC_CALL, actor.call("roster.genesis_admit", input)).await,
        Ok(Ok(_))
    )
}

/// Offer `host` the part of the chain it may read, and catch it up to that head (#801 L1 d).
/// `floor` is the newest `after` whose change the host was sent in an earlier exchange of the
/// same catch-up ([`CatchUp::floor`]), or `None` for a first exchange.
///
/// The rule is [`crate::auth::RosterFeed::head_for_host`]: a live member is offered the
/// keeper's head; a removed host the head its own removal produced, so it can verify its
/// signed `RemoveMachine` and uninstall itself (D522, #965), and nothing the keeper committed
/// after; a host the roster never listed nothing, not even the head. Use this for
/// every host the server knows by installation, the cleanup link of a removed host included.
/// Callers hold the host's turn ([`crate::auth::RosterFeed::host_turn`]).
pub(crate) async fn sync_host_roster<F, Fut>(
    feed: &crate::auth::RosterFeed,
    host: infraternal_roster::InstallationId,
    floor: Option<u64>,
    call: F,
) -> Exchange
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Option<Vec<u8>>>,
{
    let Some(head) = feed.head_for_host(host).await else {
        return Exchange::default();
    };
    exchange_from(feed, head, None, floor, call).await
}

/// Offer the keeper's head with no membership check: only for the server's own child on its
/// inherited socket, which needs its genesis before the roster can list it, and for tests.
/// Every other host goes through [`sync_host_roster`]. `call` sends one `roster.sync` input and
/// returns the reply, or `None` when the host did not answer. Returns how many calls were made.
///
/// Compiled where its callers are: the embedded host's sync, which runs on Linux only, and
/// tests (#1166).
#[cfg(any(target_os = "linux", test))]
pub(crate) async fn sync_roster_steps<F, Fut>(feed: &crate::auth::RosterFeed, call: F) -> usize
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Option<Vec<u8>>>,
{
    let Some(head) = feed.head().await else {
        return 0;
    };
    sync_roster_position(feed, head, None, call).await.calls
}

/// What one catch-up exchange with a host came to ([`sync_roster_position`]).
#[derive(Debug, Default)]
pub(crate) struct Exchange {
    /// How many `roster.sync` calls were made. Read by [`sync_roster_steps`] and tests, so it
    /// is compiled where they are (#1166).
    #[cfg(any(target_os = "linux", test))]
    pub(crate) calls: usize,
    /// The host's last reply when it had nothing more to ask for (no `after`). Read by the
    /// embedded host's sync and by rotation, both Linux only, and by tests (#1166).
    #[cfg(any(target_os = "linux", test))]
    pub(crate) reply: Option<serde_json::Value>,
    /// The exchange was cut by [`ROSTER_SYNC_STEPS`] or [`ROSTER_CATCH_UP`] (a host call that
    /// would not fit, or a keeper read that ran past it) before the host had nothing more to
    /// ask for.
    pub(crate) cut: bool,
    /// The floor the exchange started from ([`CatchUp::floor`]), `None` for a first exchange.
    pub(crate) from: Option<u64>,
    /// The newest `after` whose change the host was sent and answered (the floor it started
    /// from, if none was in this exchange). A change fetched for the host's last ask but cut by
    /// a bound before it was sent does not count, nor does one whose call was refused or
    /// dropped: the host may ask for it again.
    pub(crate) sent: Option<u64>,
    /// The newest `after` the host asked for in this exchange, if any: how far it says it has
    /// got. A change whose call was dropped and that the host took anyway shows up here, in
    /// its next ask, and not in [`Self::sent`].
    pub(crate) asked: Option<u64>,
    /// The last call ran past [`ROSTER_SYNC_CALL`] and the server stopped waiting for it. The
    /// host may still be working on it ([`CatchUp::next`]).
    pub(crate) cancelled: bool,
    /// The host refused the last call (busy with an earlier one, or an error), or the link is
    /// gone. Which one is not known here ([`ROSTER_BUSY_WAITS`]).
    pub(crate) refused: bool,
}

impl Exchange {
    /// The exchange was [`Self::cut`] after it delivered at least one change: the host answered
    /// a change past the floor it started from ([`Self::from`]). The follower then runs another
    /// exchange at once instead of waiting for the next commit ([`follow_roster`]). A host that
    /// only asked past the floor has not moved yet: counting that spun forever when every
    /// keeper read was cut.
    ///
    /// Worked out from the fields rather than kept as a fifth flag beside the four that say
    /// how the exchange ended.
    pub(crate) fn cut_while_moving(&self) -> bool {
        self.cut && self.sent > self.from
    }
}

/// Offer one target head and return how the exchange ended. A rotation preflight may
/// request one proposal when the host reaches that same verified head.
///
/// The exchange ends after [`ROSTER_SYNC_STEPS`] calls, after [`ROSTER_CATCH_UP`] in all
/// (every host call and keeper read inside it), at a call that runs past [`ROSTER_SYNC_CALL`]
/// or is refused, or as soon as the host stops moving forward (it asks for a change at or
/// below one it already asked for). A call starts only while a whole [`ROSTER_SYNC_CALL`]
/// still fits in [`ROSTER_CATCH_UP`], so the exchange bound never drops a call the host is
/// still working on: that left the host busy, its next call refused, and the refusal read as a
/// stall. Callers hold the host's turn ([`crate::auth::RosterFeed::host_turn`]).
///
/// Its callers (the embedded host's sync and rotation) run on Linux only, so it is compiled
/// there and for tests (#1166).
#[cfg(any(target_os = "linux", test))]
pub(crate) async fn sync_roster_position<F, Fut>(
    feed: &crate::auth::RosterFeed,
    head: infraternal_roster::HeadTuple,
    rotation: Option<serde_json::Value>,
    call: F,
) -> Exchange
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Option<Vec<u8>>>,
{
    exchange_from(feed, head, rotation, None, call).await
}

/// [`sync_roster_position`] for a later exchange of one catch-up: the host must ask past
/// `floor`, the newest `after` whose change it was sent before ([`CatchUp::floor`]), from its
/// first answer.
async fn exchange_from<F, Fut>(
    feed: &crate::auth::RosterFeed,
    head: infraternal_roster::HeadTuple,
    rotation: Option<serde_json::Value>,
    floor: Option<u64>,
    mut call: F,
) -> Exchange
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Option<Vec<u8>>>,
{
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let target = head.generation;
    let head = STANDARD.encode(head.to_bytes());
    let deadline = tokio::time::Instant::now() + ROSTER_CATCH_UP;
    let mut change: Option<Vec<u8>> = None;
    let mut last_after: Option<u64> = floor;
    // The `after` of the newest change the host answered a call carrying: what a continuation
    // starts from. A change whose call was refused or dropped does not count.
    let mut sent: Option<u64> = floor;
    // The newest `after` the host asked for in this exchange: how far it says it has got.
    let mut asked: Option<u64> = None;
    let mut calls = 0;
    let ended = |calls: usize, cut, sent, asked| {
        // The count is reported only where it is read ([`Exchange::calls`]).
        #[cfg(not(any(target_os = "linux", test)))]
        let _ = calls;
        Exchange {
            #[cfg(any(target_os = "linux", test))]
            calls,
            cut,
            from: floor,
            sent,
            asked,
            ..Exchange::default()
        }
    };
    loop {
        if calls == ROSTER_SYNC_STEPS || tokio::time::Instant::now() + ROSTER_SYNC_CALL > deadline {
            return ended(calls, true, sent, asked);
        }
        let mut input = serde_json::json!({
            "head": head,
            "change": change.as_deref().map(|bytes| STANDARD.encode(bytes)),
        });
        if let Some(rotation) = &rotation {
            input["rotation"] = rotation.clone();
        }
        let Ok(input) = serde_json::to_vec(&input) else {
            break;
        };
        let carries_change = change.is_some();
        calls += 1;
        let reply = match tokio::time::timeout(ROSTER_SYNC_CALL, call(input)).await {
            Ok(Some(reply)) => reply,
            Ok(None) => {
                return Exchange {
                    refused: true,
                    ..ended(calls, false, sent, asked)
                };
            }
            Err(_) => {
                return Exchange {
                    cancelled: true,
                    ..ended(calls, false, sent, asked)
                };
            }
        };
        // Only an answered call delivered its change. A refused one (the host was busy, or the
        // server's queue to it was full) or a dropped one leaves the floor where it was, so the
        // host asking for that same change again is still progress and gets it.
        if carries_change {
            sent = last_after;
        }
        let Ok(reply) = serde_json::from_slice::<serde_json::Value>(&reply) else {
            break;
        };
        let Some(after) = reply.get("after").and_then(serde_json::Value::as_u64) else {
            return Exchange {
                #[cfg(any(target_os = "linux", test))]
                calls,
                #[cfg(any(target_os = "linux", test))]
                reply: Some(reply),
                from: floor,
                sent,
                asked,
                ..Exchange::default()
            };
        };
        asked = asked.max(Some(after));
        // Each change the host takes moves it forward. A host that asks for the same change
        // again (or an older one) refused it or is stalling: stop here, and the next commit
        // offers the head again.
        if last_after.is_some_and(|last| after <= last) {
            break;
        }
        // Never a change past the offered head: that head is all this host may read (a removed
        // host's own removal), whatever generation it claims to be at.
        if after >= target {
            break;
        }
        last_after = Some(after);
        change = match tokio::time::timeout_at(deadline, feed.change_after(after)).await {
            Ok(change) => change,
            Err(_) => return ended(calls, true, sent, asked),
        };
        if change.is_none() {
            break;
        }
    }
    ended(calls, false, sent, asked)
}

/// Tell connected infraternal agents where the server lives after a move starts or ends (D478,
/// #784), and record which ones confirmed it.
///
/// The call is `transport.server.origin {"origin": "<https origin>"}` on the mutually
/// authenticated leg-B control stream, so only the pinned server can make it; the agent saves
/// the origin as its HTTPS fallback address. It needs no Hello feature bit: an agent that
/// predates the call refuses it as an unknown action, and it simply stays "not moved" on the
/// owner's roster.
///
/// One worker does every push, one machine at a time, so two pushes can never overlap or land
/// out of order. A change of the addresses only wakes it (a `watch`, so a burst of changes
/// coalesces into one more round). Before each machine it reads the target again, so it never
/// sends an origin the server has since left, and a confirmation counts only for the move it
/// was sent for. While a move is open it retries every [`MOVE_PUSH_RETRY`], skipping machines
/// that already confirmed; that reaches machines that were offline when the move started.
/// The worker ends when the last `Auth` is dropped.
pub(crate) fn install_move_push(auth: &crate::auth::Auth, hosts: &RemoteHosts) {
    let (wake, woken) = tokio::sync::watch::channel(());
    auth.on_move(Arc::new(move || {
        wake.send_replace(());
    }));
    tokio::spawn(push_moves(auth.move_push(), hosts.clone(), woken));
}

/// How often the push retries machines that have not confirmed while a move is open.
const MOVE_PUSH_RETRY: std::time::Duration = std::time::Duration::from_secs(60);

/// How long a host may take to answer `transport.server.link_port` (#1086). Its web-port
/// link is already up; the wait only bounds the task that tells it.
#[cfg(feature = "mesh")]
const MESH_PORT_CALL: std::time::Duration = std::time::Duration::from_secs(10);

/// The shortest wait for a QUIC link to answer before a TCP link of the same
/// device may replace it (#1086).
const QUIC_ANSWER_FLOOR: std::time::Duration = std::time::Duration::from_secs(1);
/// The longest such wait, for links with a long round trip.
const QUIC_ANSWER_CEILING: std::time::Duration = std::time::Duration::from_secs(3);

/// Whether `connection` still answers: one ack-eliciting probe, a second one
/// halfway, and any newly authenticated frame from the device within the
/// RTT-scaled wait counts. A closed connection never answers.
///
/// The device closes a QUIC link it leaves, and a link it left over a silent
/// path cannot answer, so an answer means the device still holds the link.
/// The close itself is a new frame from the device, so a close never counts
/// as an answer ([`answered_since`]).
async fn quic_link_answers(connection: &quinn::Connection) -> bool {
    if connection.close_reason().is_some() {
        return false;
    }
    let wait = QUIC_ANSWER_FLOOR
        .max(connection.rtt().saturating_mul(2) + std::time::Duration::from_millis(200))
        .min(QUIC_ANSWER_CEILING);
    let mut freshness = remote_quic::PeerFreshness::new(connection);
    let started = tokio::time::Instant::now();
    let mut retried = false;
    remote_quic::probe_liveness(connection);
    let answered = async {
        let mut check = tokio::time::interval(std::time::Duration::from_millis(20));
        check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            if answered_since(&mut freshness, connection) {
                return true;
            }
            if !retried && started.elapsed() >= wait / 2 {
                retried = true;
                remote_quic::probe_liveness(connection);
            }
            check.tick().await;
        }
    };
    tokio::select! {
        biased;
        _ = connection.closed() => false,
        answered = tokio::time::timeout(wait, answered) => answered.unwrap_or(false),
    }
}

/// Whether the device sent `connection` a new authenticated frame since
/// `freshness` last looked, and the connection is still open. A device that
/// leaves its QUIC link sends a close, which is new traffic too, but it is the
/// opposite of an answer (#1086).
fn answered_since(
    freshness: &mut remote_quic::PeerFreshness,
    connection: &quinn::Connection,
) -> bool {
    freshness.observe_change(connection) && connection.close_reason().is_none()
}

/// Test seam (#1086): hold one host's TCP admission in the gap between its
/// QUIC liveness probe and the registry lock, so a test can admit another
/// link there without sleeping.
#[cfg(test)]
pub(crate) mod admission_gap {
    use std::sync::{Mutex, PoisonError};
    use tokio::sync::oneshot;
    use uuid::Uuid;

    /// One armed gap: the host it is for, the signal that an admission
    /// reached it, and the signal that lets that admission go on.
    type Gap = (Uuid, oneshot::Sender<()>, oneshot::Receiver<()>);

    /// The armed gaps. Each one holds a single admission, then is gone.
    static GAPS: Mutex<Vec<Gap>> = Mutex::new(Vec::new());

    /// Hold the next TCP admission of `host` in the gap. The receiver
    /// resolves once that admission waits there; sending on the sender lets
    /// it take the registry lock.
    pub(crate) fn arm(host: Uuid) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (reached, waiting) = oneshot::channel();
        let (resume, resumed) = oneshot::channel();
        GAPS.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((host, reached, resumed));
        (waiting, resume)
    }

    /// Wait in the gap when a test armed it for this TCP admission of `host`;
    /// return at once otherwise.
    pub(super) async fn pass(host: Uuid, over_tcp: bool) {
        if !over_tcp {
            return;
        }
        let armed = {
            let mut gaps = GAPS.lock().unwrap_or_else(PoisonError::into_inner);
            gaps.iter()
                .position(|(armed, ..)| *armed == host)
                .map(|index| gaps.swap_remove(index))
        };
        if let Some((_, reached, resumed)) = armed {
            let _ = reached.send(());
            let _ = resumed.await;
        }
    }
}

/// How long one machine may take to answer `transport.server.origin` before the push moves on.
/// The worker is shared, so one stuck machine must not hold back the others.
const MOVE_PUSH_CALL: std::time::Duration = std::time::Duration::from_secs(10);

/// The push worker behind [`install_move_push`].
async fn push_moves(
    push: crate::auth::server_move::MovePush,
    hosts: RemoteHosts,
    mut woken: tokio::sync::watch::Receiver<()>,
) {
    // A restart in the middle of a move pushes at once; otherwise the first change wakes it.
    let mut due = push
        .target()
        .await
        .is_ok_and(|target| target.open.is_some());
    loop {
        let open = due && push_round(&push, &hosts).await;
        let changed = if open {
            tokio::select! {
                changed = woken.changed() => changed,
                () = tokio::time::sleep(MOVE_PUSH_RETRY) => Ok(()),
            }
        } else {
            woken.changed().await
        };
        if changed.is_err() {
            return;
        }
        due = true;
    }
}

/// Push the current address to every connected machine once. Returns whether a move is still
/// open (or the state could not be read), so the worker knows to retry.
async fn push_round(push: &crate::auth::server_move::MovePush, hosts: &RemoteHosts) -> bool {
    for (id, actor) in hosts.connected().await {
        // Read again before every machine: a move that started or ended during the last call
        // changes both what to send and which move a confirmation counts for.
        let Ok(target) = push.target().await else {
            return true;
        };
        if let Some(open) = &target.open
            && push.is_confirmed(open, id).await.unwrap_or(false)
        {
            continue;
        }
        let Ok(input) = serde_json::to_vec(&serde_json::json!({"origin": &*target.origin})) else {
            return true;
        };
        let answered = tokio::time::timeout(
            MOVE_PUSH_CALL,
            actor.call("transport.server.origin".to_owned(), input),
        )
        .await;
        if matches!(answered, Ok(Ok(_)))
            && let Some(open) = &target.open
            && let Ok(now) = crate::runtime::unix_seconds()
            && let Err(error) = push.confirmed(open, id, now).await
        {
            tracing::warn!(%error, "could not record a machine's new address");
        }
    }
    !matches!(push.target().await, Ok(target) if target.open.is_none())
}
