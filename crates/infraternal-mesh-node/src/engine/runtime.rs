//! Serialize device updates while preserving the order of host effects and rollback.

#[cfg(feature = "relay")]
use super::udp::DirectProbeHandle;
use super::udp::{BoundUdpFactory, bind_udp};
#[cfg(feature = "relay")]
use crate::policy::model::PublicKey;
use crate::recovery;
use crate::{
    dataplane::Config,
    handshake_admission::{ConfirmedEndpointFeed, PeerAdmission},
    packet_filter::PacketFilter,
    peer_stats::CounterMap,
    policy::proxy_ports::MeshProxyIngress,
    underlay_announce::{CoalescedSchedule, confirmed_changed},
};
use gotatun::{
    device::{Device as WireGuardDevice, DeviceBuilder, Peer as WireGuardPeer},
    tun::{IpRecv, IpSend},
    udp::socket::UdpSocket as GotaUdpSocket,
    x25519::{PublicKey as X25519PublicKey, StaticSecret},
};
use ipnetwork::IpNetwork;
#[cfg(feature = "relay")]
use std::net::SocketAddr;
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    io,
    net::IpAddr,
    sync::{Arc, mpsc as sync},
    thread::JoinHandle,
};
use tokio::{
    runtime::Builder as RuntimeBuilder,
    sync::{
        RwLock,
        mpsc::{self, UnboundedReceiver, UnboundedSender},
    },
    time::Instant,
};

/// The userspace `WireGuard` device using the packet pair supplied by its host.
pub type GotaDevice<H> = WireGuardDevice<(
    BoundUdpFactory,
    <H as HostNet>::PacketTx,
    <H as HostNet>::PacketRx,
)>;

/// Collect peer counters and authenticated endpoint observations.
mod peer_stats;
/// Candidate walking and live peer updates.
pub mod walks;

/// Platform effects used while applying and rolling back a node snapshot.
pub trait HostNet: Send + Sync + Sized + 'static {
    /// An opened tunnel before its descriptor has been registered with Tokio.
    type OpenTunnel: Send;
    /// The registered tunnel and any host-specific bookkeeping for it.
    type Tunnel: Clone + Send + Sync + 'static;
    /// Shared status for subnet routes installed by this host.
    type NetworkStatus: Clone + Default + Send + Sync;

    /// Register a tunnel with the worker's current runtime.
    /// # Errors
    /// Reports descriptor registration failures.
    fn register(open: Self::OpenTunnel, filter: Arc<PacketFilter>) -> io::Result<Self::Tunnel>;

    /// Name of the host's registered tunnel.
    fn tunnel_name(utun: &Self::Tunnel) -> &str;

    /// Deliver decrypted IP packets to the operating system.
    type PacketTx: IpSend;

    /// Read outbound IP packets from the operating system.
    type PacketRx: IpRecv;

    /// Hand the device the sender and its single packet reader.
    /// # Errors
    /// Reports an unavailable platform packet adapter.
    fn packet_pair(utun: &Self::Tunnel) -> io::Result<(Self::PacketTx, Self::PacketRx)>;

    /// Clear settings owned by a platform provider before dropping the packet adapters.
    /// Descriptor-owned interfaces release their settings when the descriptor closes.
    fn clear_interface(_utun: &Self::Tunnel) -> impl Future<Output = io::Result<()>> + Send {
        std::future::ready(Ok(()))
    }

    /// Publish the accepted MTU to the packet adapters.
    fn set_packet_mtu(utun: &Self::Tunnel, mtu: u16);

    /// Return the policy filter shared by the packet adapters.
    fn filter(utun: &Self::Tunnel) -> &PacketFilter;

    /// Whether to use connected per-endpoint UDP sockets.
    fn connected_udp() -> bool;

    /// Whether to send supported small datagrams through the second socket.
    fn side_socket() -> bool;

    /// Host routes that this platform installs individually for the snapshot.
    fn route_addresses(config: &Config) -> BTreeSet<IpAddr>;

    /// Source of coalesced notifications that the underlay changed.
    type Underlay: Send;

    /// Start listening when this host needs source-address invalidation.
    fn start_underlay(tunnel_name: Option<&str>) -> Option<Self::Underlay>;

    /// Wait until the platform has a coalesced change to announce.
    fn underlay_due(listener: &mut Self::Underlay) -> impl Future<Output = ()> + Send;

    /// Reconcile observed routes after this worker changed its own routes.
    fn resync_underlay(listener: &mut Self::Underlay);

    /// Whether the worker itself tries every peer again after a wake or an underlay change
    /// ([`crate::recovery`]). A host whose owner already does that leaves this off.
    #[must_use]
    fn recovers_peers() -> bool {
        false
    }

    /// Reconcile routes across a newly accepted snapshot or confirmed endpoints.
    fn reconcile_networks<'a>(
        state: &'a mut RuntimeState<Self>,
        confirmed: Option<&'a [(crate::policy::model::PublicKey, std::net::SocketAddr)]>,
    ) -> impl Future<Output = bool> + Send + 'a;

    /// Remove any installed subnet routes before the tunnel closes.
    fn remove_networks(state: &mut RuntimeState<Self>);

    /// A resolver bound to the local mesh address, if the platform uses one.
    #[cfg(feature = "mesh-dns")]
    type Resolver: Send + Sync;

    /// Host split DNS integration owned by the runtime.
    #[cfg(feature = "mesh-dns")]
    type DnsIntegration: Default + Send + Sync;

    /// Publish DNS records to the current resolver.
    #[cfg(feature = "mesh-dns")]
    fn publish_dns(resolver: &Self::Resolver, records: crate::dns::Records);

    /// Retires any DNS snapshot owned directly by the tunnel before stop.
    #[cfg(feature = "mesh-dns")]
    fn retire_tunnel_dns(_utun: &Self::Tunnel) {}

    /// Release host DNS and the runtime's bound resolver before closing the tunnel.
    /// # Errors
    /// Reports a failed host resolver removal.
    #[cfg(feature = "mesh-dns")]
    fn stop_dns(
        integration: &mut Self::DnsIntegration,
        resolver: &mut Option<Self::Resolver>,
    ) -> io::Result<()>;

    /// Configure the owned tunnel and its optional mesh addresses.
    /// # Errors
    /// Reports a rejected platform networking operation.
    fn configure_interface<'a>(
        utun: &'a Self::Tunnel,
        config: Option<&'a Config>,
        mtu: u16,
    ) -> impl Future<Output = io::Result<()>> + Send + 'a;

    /// Set the MTU after route metrics have been reconciled.
    /// # Errors
    /// Reports a rejected platform networking operation.
    fn set_interface_mtu(utun: &Self::Tunnel, mtu: u16) -> io::Result<()>;

    /// Apply one host route operation on the owned interface.
    /// # Errors
    /// Reports a rejected platform networking operation.
    fn route(interface: &str, address: IpAddr, operation: &str, mtu: Option<u16>)
    -> io::Result<()>;

    /// Delete the specified routes after validating their owning interface.
    /// # Errors
    /// Reports a rejected platform networking operation.
    fn remove_routes(interface: &str, routes: &BTreeSet<IpAddr>) -> io::Result<()>;

    /// Read the effective mesh budget with a fresh, per-snapshot probe cache.
    fn probe_paths(config: Option<&Config>) -> PathBudgets;

    /// Interface MTU clamp `(min, max)` when the platform routes the whole mesh prefix instead
    /// of per-peer host routes (macOS user mode); `None` when per-peer host routes carry their
    /// own MTUs (system mode).
    #[must_use]
    fn user_mode_mtu_bounds() -> Option<(u16, u16)> {
        None
    }

    /// Keep the shared interface at its direct-path MTU while applying a per-peer relay limit.
    #[cfg(feature = "relay")]
    #[must_use]
    fn keep_interface_mtu_on_relay() -> bool {
        false
    }

    /// Sync host-route overrides owned by a platform helper. Local PMTU feedback stays active
    /// even if the helper cannot apply a metric.
    #[cfg(feature = "relay")]
    fn sync_relay_host_routes<'a>(
        _utun: &'a Self::Tunnel,
        _limits: &'a BTreeMap<IpAddr, u16>,
    ) -> impl Future<Output = ()> + Send + 'a {
        std::future::ready(())
    }

    /// Bind a DNS listener for the snapshot's local resolver address.
    #[cfg(feature = "mesh-dns")]
    /// # Errors
    /// Reports a rejected platform networking operation.
    fn bind_dns(config: &Config) -> io::Result<Self::Resolver>;

    /// Publish host split DNS through the tunnel's configured integration.
    #[cfg(feature = "mesh-dns")]
    /// # Errors
    /// Reports a rejected platform networking operation.
    fn configure_dns(
        integration: &mut Self::DnsIntegration,
        utun: &Self::Tunnel,
        records: &crate::dns::Records,
        address: std::net::Ipv6Addr,
    ) -> io::Result<()>;

    /// Clear the previous split DNS integration before restoring a node.
    #[cfg(feature = "mesh-dns")]
    /// # Errors
    /// Reports a rejected platform networking operation.
    fn clear_dns() -> io::Result<()>;
}

/// The identities a peer list installs in `GotaTun`, which are the ones the guard admits.
#[must_use]
pub fn installed_keys(peers: &[WireGuardPeer]) -> BTreeSet<crate::policy::model::PublicKey> {
    peers
        .iter()
        .map(|peer| crate::policy::model::PublicKey(*peer.public_key.as_bytes()))
        .collect()
}

/// The endpoint-derived MTUs for one snapshot: each installed peer host route's budget and
/// the shared interface MTU.
///
/// Reading them costs a `route` and an `ifconfig` process per underlay path (about 6.5 ms
/// each on the Mac VM). The probe therefore runs on the caller's thread before a
/// snapshot is handed to the worker, never on the worker's runtime, which also drives every
/// packet through the utun: probing there stalled traffic for the whole update (#381 J411).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathBudgets {
    /// Route MTU for each installed peer host route.
    pub route_mtus: BTreeMap<IpAddr, u16>,
    /// Shared utun MTU: the largest peer budget, never below IPv6's minimum.
    pub interface_mtu: u16,
}

/// Return retained host routes whose freshly derived MTU differs from the installed metric.
#[must_use]
pub fn route_mtus_to_refresh(
    old_routes: &BTreeSet<IpAddr>,
    new_routes: &BTreeSet<IpAddr>,
    old_mtus: &BTreeMap<IpAddr, u16>,
    new_mtus: &BTreeMap<IpAddr, u16>,
) -> BTreeSet<IpAddr> {
    old_routes
        .intersection(new_routes)
        .copied()
        .filter(|address| old_mtus.get(address).copied() != new_mtus.get(address).copied())
        .collect()
}
/// Refuse endpoints that would be captured by their own tunnel.
/// # Errors
/// Rejects an underlay endpoint routed through this tunnel.
pub fn validate_underlay_routes(config: &Config, routes: &BTreeSet<IpAddr>) -> io::Result<()> {
    if config.peers.values().any(|policy| {
        policy
            .peer
            .endpoint
            .is_some_and(|endpoint| routes.contains(&endpoint.ip()))
    }) {
        Err(io::ErrorKind::InvalidInput.into())
    } else {
        Ok(())
    }
}
/// The configured peers the Mac device installs: those whose grants allow some traffic.
///
/// A peer without network access gets no device entry, so the handshake guard refuses its key
/// and the node keeps no session alive toward it, as on Linux (J781, #483, #515).
pub fn installed_peers(config: &Config) -> impl Iterator<Item = &crate::dataplane::PeerPolicy> {
    config
        .peers
        .values()
        .filter(|policy| policy.has_network_access())
}

/// The other listed addresses of the installed peers, which may probe this node (#580).
fn probe_sources(config: Option<&Config>) -> impl Iterator<Item = std::net::SocketAddr> + '_ {
    config
        .into_iter()
        .flat_map(installed_peers)
        .flat_map(|policy| policy.peer.candidates.iter().copied())
}

/// Convert every installed identity into `GotaTun` peers, keeping both rotation keys installed.
///
/// Only the active overlap key gets routes and an endpoint, so the inactive key can accept an
/// incoming handshake without competing to own the peer's host routes.
/// # Errors
/// Rejects invalid host routes before changing the live device.
pub fn peers_for_config(config: &Config, side_socket: bool) -> io::Result<Vec<WireGuardPeer>> {
    let mut peers = Vec::new();
    for policy in installed_peers(config) {
        peers.extend(peer_for_policy(policy, side_socket)?);
    }
    Ok(peers)
}

/// Convert one configured peer to its `GotaTun` identities, and decide whether small datagrams to
/// it may leave from the device's second socket (#260, J1211).
///
/// That is only for a peer whose own node advertised the side-mark receive rule through the
/// coordinator (`Peer::side_port`), and only while this node's switch is on. Everything else,
/// including every peer of a mesh whose coordinator never heard the capability, gets an explicit
/// `false`, so no mark is ever sent to a peer that did not say it takes them (kernel `WireGuard`
/// and plain `GotaTun` drop marked packets).
/// # Errors
/// Rejects invalid host routes before they reach the userspace device.
pub fn peer_for_policy(
    policy: &crate::dataplane::PeerPolicy,
    side_socket: bool,
) -> io::Result<Vec<WireGuardPeer>> {
    let side_port = side_socket && policy.peer.side_port;
    let mut peers = identities_for_policy(policy)?;
    for peer in &mut peers {
        peer.side_port = Some(side_port);
    }
    Ok(peers)
}

/// Convert one peer to its active key or both journaled overlap keys.
/// # Errors
/// Rejects invalid host routes before they reach `GotaTun`.
fn identities_for_policy(policy: &crate::dataplane::PeerPolicy) -> io::Result<Vec<WireGuardPeer>> {
    let peer = &policy.peer;
    let mut addresses = peer
        .routed_addresses()
        .map(|address| {
            IpNetwork::new(address, if address.is_ipv4() { 32 } else { 128 })
                .map_err(|_| io::ErrorKind::InvalidData.into())
        })
        .collect::<io::Result<Vec<_>>>()?;
    // Networks behind this router peer (D197 M3), as on Linux: the device sends packets for them
    // to the peer and accepts their hosts' replies only from it. The packet filter decides which
    // flows may start; whether the utun routes a network at all is the host's subnet plan's call.
    for network in &policy.networks.through {
        addresses.push(
            IpNetwork::new(network.network.address(), network.network.prefix())
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?,
        );
    }
    let Some(previous) = peer.previous_key.filter(|key| *key != peer.key) else {
        let mut current =
            WireGuardPeer::new(X25519PublicKey::from(peer.key.0)).with_allowed_ips(addresses);
        current.endpoint = peer.endpoint;
        current.keepalive = Some(25);
        return Ok(vec![current]);
    };
    let mut previous_peer = WireGuardPeer::new(X25519PublicKey::from(previous.0)).with_allowed_ips(
        if peer.previous_active {
            addresses.clone()
        } else {
            Vec::new()
        },
    );
    let mut current_peer = WireGuardPeer::new(X25519PublicKey::from(peer.key.0)).with_allowed_ips(
        if peer.previous_active {
            Vec::new()
        } else {
            addresses
        },
    );
    let active = if peer.previous_active {
        &mut previous_peer
    } else {
        &mut current_peer
    };
    active.endpoint = peer.endpoint;
    active.keepalive = Some(25);
    Ok(vec![previous_peer, current_peer])
}

/// Live interface details returned after binding or applying a snapshot.
#[derive(Clone)]
pub struct RuntimeInfo {
    /// Name of the device interface.
    pub interface: String,
    /// Actual UDP listener port.
    pub port: u16,
    /// Current set of installed host routes.
    pub routes: BTreeSet<IpAddr>,
}

/// Commands serialized by the Mac `GotaTun` worker. Each reply lets callers
/// wait for the device update before changing durable identity state. Authority replacements and
/// key changes share the same queue, so their runtime transitions cannot interleave.
pub enum WorkerCommand {
    /// Apply an incremental or full snapshot from the current authority.
    Apply {
        /// Keeps the larger snapshot out of the enum's inline command payload.
        config: Box<Config>,
        /// MTUs probed for `config` before it reached the worker.
        budgets: PathBudgets,
        /// Completion and live interface details.
        reply: sync::SyncSender<io::Result<RuntimeInfo>>,
    },
    /// Replace one complete authority snapshot without rolling back to its predecessor.
    ReplaceAuthority {
        /// Keeps the larger snapshot out of the enum's inline command payload.
        config: Box<Config>,
        /// MTUs probed for `config` before it reached the worker (#381).
        budgets: PathBudgets,
        /// Completion and live interface details.
        reply: sync::SyncSender<io::Result<RuntimeInfo>>,
    },
    /// Replace the live `GotaTun` key on its serialized worker thread.
    SetPrivateKey {
        /// Key selected by the durable rotation journal.
        private_key: StaticSecret,
        /// Whether the device accepted the key.
        reply: sync::SyncSender<io::Result<()>>,
    },
    /// Read live counters from the device.
    Counters(sync::SyncSender<CounterMap>),
    /// Clear any incomplete handshake so the relay initiator starts cleanly, or move a live session.
    #[cfg(feature = "relay")]
    PrepareHandshake {
        /// Peer whose handshake state is prepared for relay takeover.
        key: PublicKey,
        /// Local relay shim address for this peer.
        endpoint: SocketAddr,
        /// Result of preparing the peer on the live device.
        reply: sync::SyncSender<io::Result<()>>,
    },
    /// Point `key` at the relay shim `endpoint` and initiate a handshake immediately.
    #[cfg(feature = "relay")]
    ForceHandshake {
        /// Peer to move onto `endpoint` and initiate toward.
        key: PublicKey,
        /// Local relay shim address for this peer.
        endpoint: SocketAddr,
        /// Result of updating the endpoint and spawning the handshake.
        reply: sync::SyncSender<io::Result<()>>,
    },
    /// Move `key` off any relay onto the direct address `endpoint` and start a handshake
    /// there, even over a live session (#580).
    #[cfg(feature = "relay")]
    MoveDirect {
        /// The peer to move.
        key: PublicKey,
        /// The direct address that answered its probes.
        endpoint: SocketAddr,
        /// Result of the move itself.
        moved: sync::SyncSender<io::Result<()>>,
        /// Whether the new handshake completed within [`crate::pair_path::DIRECT_PROOF_WAIT`].
        answered: tokio::sync::oneshot::Sender<bool>,
    },
    /// Send a fresh handshake over the expected relay, even over a live session.
    #[cfg(feature = "relay")]
    Rehandshake {
        /// Peer to ask.
        key: PublicKey,
        /// The shim this request was built for.
        endpoint: SocketAddr,
    },
    /// Check the current direct endpoints after the physical network changes.
    #[cfg(feature = "relay")]
    RecheckDirect {
        /// The peer to check, using its current endpoint.
        key: PublicKey,
        /// Whether a new authenticated handshake completed in time.
        answered: tokio::sync::oneshot::Sender<bool>,
    },
    /// Report how long the first peer took to answer after the start, a wake and a change.
    RecoveryReport(sync::SyncSender<recovery::Report>),
    /// Report the count of recovery rounds, so the relay paths can start theirs.
    #[cfg(feature = "relay")]
    Recoveries {
        /// A receiver that changes after each round the worker runs.
        reply: sync::SyncSender<tokio::sync::watch::Receiver<recovery::Round>>,
    },
    /// Remove any relay endpoint override and restore `key` from the accepted configuration.
    #[cfg(feature = "relay")]
    RestorePeer {
        /// Peer whose configured direct endpoint should be restored.
        key: PublicKey,
        /// Result of restoring the peer.
        reply: sync::SyncSender<io::Result<()>>,
    },
    /// Apply or clear a relayed peer's derived route MTU override.
    #[cfg(feature = "relay")]
    SetRelayRouteMtu {
        /// Peer whose route or interface MTU budget changed.
        key: PublicKey,
        /// Active relay MTU override, or `None` to restore the direct budget.
        mtu: Option<u16>,
        /// Result of applying the host route/interface MTU update.
        reply: sync::SyncSender<io::Result<()>>,
    },
    /// Re-evaluate host DNS integration against the active snapshot (#580).
    #[cfg(feature = "mesh-dns")]
    RefreshDns(sync::SyncSender<io::Result<()>>),
    /// Request teardown and wait for host cleanup.
    Stop(sync::SyncSender<io::Result<()>>),
    /// Hand a real-Mac test the worker's admission guard, so it can check what the guard
    /// knows and flood it on a simulated clock.
    #[cfg(any(test, feature = "test-support"))]
    Admission(sync::SyncSender<Arc<RwLock<PeerAdmission>>>),
}

/// Handle for the worker thread that owns the live device.
pub struct Worker {
    /// Command queue for the serialized runtime.
    pub commands: UnboundedSender<WorkerCommand>,
    /// Worker thread, joined after shutdown.
    pub join: Option<JoinHandle<()>>,
    /// Probe snapshot MTUs on the caller thread.
    pub probe_paths: fn(Option<&Config>) -> PathBudgets,
    /// Direct-path probes bound to the worker's UDP socket, handed to `RelayPaths`.
    #[cfg(feature = "relay")]
    pub probes: Option<DirectProbeHandle>,
}

/// Worker initialization paused until the node commits its startup state.
pub struct PendingWorker<H: HostNet> {
    host: std::marker::PhantomData<H>,
    commands: UnboundedSender<WorkerCommand>,
    join: Option<JoinHandle<()>>,
    gate: Option<sync::SyncSender<bool>>,
    ready: sync::Receiver<io::Result<()>>,
    info: RuntimeInfo,
    #[cfg(feature = "relay")]
    probes: Option<DirectProbeHandle>,
}

impl<H: HostNet> PendingWorker<H> {
    /// Start the worker behind a gate and return its utun details for approval.
    /// # Errors
    /// Reports utun allocation, worker startup, route setup, or DNS setup failures.
    pub fn begin(
        open: H::OpenTunnel,
        private_key: StaticSecret,
        requested_port: crate::listen_port::Request,
        config: Option<Config>,
        routes: BTreeSet<IpAddr>,
        budgets: PathBudgets,
        network_status: H::NetworkStatus,
    ) -> io::Result<Self> {
        let filter = Arc::new(match config.as_ref() {
            Some(config) => PacketFilter::new(config, MeshProxyIngress::default())?,
            None => PacketFilter::empty(),
        });
        let (info_tx, info_rx) = sync::sync_channel(1);
        let (gate_tx, gate_rx) = sync::sync_channel(1);
        let (ready_tx, ready_rx) = sync::sync_channel(1);
        let (commands, receiver) = mpsc::unbounded_channel();
        let join = std::thread::Builder::new()
            .name("infraternal-mesh-macos".to_owned())
            .spawn(move || {
                let Ok(runtime) = RuntimeBuilder::new_current_thread().enable_all().build() else {
                    let _ = info_tx.send(Err(io::Error::other("Mesh runtime could not start.")));
                    return;
                };
                // The listener's guard gets its own copy; the device takes `private_key` below.
                let guard_key = private_key.clone();
                let initialized = runtime.block_on(async move {
                    let utun = H::register(open, filter)?;
                    let (factory, port) =
                        bind_udp(requested_port, guard_key, H::connected_udp()).await?;
                    let info = RuntimeInfo {
                        interface: H::tunnel_name(&utun).to_owned(),
                        port,
                        routes,
                    };
                    Ok((utun, factory, info))
                });
                let (utun, factory, info) = match initialized {
                    Ok(initialized) => initialized,
                    Err(error) => {
                        let _ = info_tx.send(Err(error));
                        return;
                    }
                };
                let admission = Arc::clone(&factory.admission);
                let udp = factory.send.clone();
                #[cfg(feature = "relay")]
                let probes = factory.probes.clone();
                let PathBudgets {
                    route_mtus: initial_route_mtus,
                    interface_mtu,
                } = budgets;
                #[cfg(feature = "relay")]
                let info_payload = (info.clone(), probes);
                #[cfg(not(feature = "relay"))]
                let info_payload = info.clone();
                if info_tx.send(Ok(info_payload)).is_err() || !gate_rx.recv().unwrap_or(false) {
                    return;
                }
                let device = runtime.block_on(async {
                    let mtu = interface_mtu;
                    H::configure_interface(&utun, config.as_ref(), mtu).await?;
                    H::set_packet_mtu(&utun, mtu);
                    #[cfg(feature = "mesh-dns")]
                    let mut dns_integration = H::DnsIntegration::default();
                    #[cfg(feature = "mesh-dns")]
                    let mut dns_resolver = None;
                    #[cfg(feature = "mesh-dns")]
                    if let Some(config) = config.as_ref() {
                        let records = crate::dns::Records::from_config(config)?;
                        let resolver = H::bind_dns(config)?;
                        if let Err(error) = H::configure_dns(
                            &mut dns_integration,
                            &utun,
                            &records,
                            config.addresses.ipv6,
                        ) {
                            tracing::warn!(
                                "mesh DNS host resolver integration could not be updated: {error}"
                            );
                        }
                        dns_resolver = Some(resolver);
                    }
                    let peers = config
                        .as_ref()
                        .map(|config| peers_for_config(config, H::side_socket()))
                        .transpose()?
                        .unwrap_or_default();
                    // The guard knows the first peers before the device receives anything.
                    let keys = installed_keys(&peers);
                    {
                        let mut admission = admission.write().await;
                        admission.install(keys, &peers);
                        admission.set_probe_sources(probe_sources(config.as_ref()));
                    }
                    let (tx, rx) = H::packet_pair(&utun)?;
                    let device = DeviceBuilder::new()
                        .with_udp(factory)
                        .with_private_key(private_key)
                        .with_listen_port(info.port)
                        .with_side_socket(H::side_socket())
                        .with_ip_pair(tx, rx)
                        .with_peers(peers)
                        .build()
                        .await
                        .map_err(|_| io::Error::other("WireGuard device could not start."))?;
                    let mut installed = BTreeSet::new();
                    for address in &info.routes {
                        let mtu = initial_route_mtus
                            .get(address)
                            .copied()
                            .unwrap_or(crate::mesh_mtu::FALLBACK_MESH_MTU);
                        if let Err(error) = H::route(&info.interface, *address, "add", Some(mtu)) {
                            let _ = H::remove_routes(&info.interface, &installed);
                            device.stop().await;
                            return Err(error);
                        }
                        installed.insert(*address);
                    }
                    #[cfg(feature = "mesh-dns")]
                    {
                        Ok((device, dns_resolver, dns_integration))
                    }
                    #[cfg(not(feature = "mesh-dns"))]
                    {
                        Ok(device)
                    }
                });
                let device = match device {
                    Ok(device) => device,
                    Err(error) => {
                        let _ = runtime.block_on(H::clear_interface(&utun));
                        let _ = ready_tx.send(Err(error));
                        return;
                    }
                };
                #[cfg(feature = "mesh-dns")]
                let (device, dns_resolver, dns_integration) = device;
                if ready_tx.send(Ok(())).is_err() {
                    runtime.block_on(device.stop());
                    let _ = runtime.block_on(H::clear_interface(&utun));
                    return;
                }
                let state = RuntimeState::<H> {
                    udp,
                    utun: Some(utun),
                    device: Some(Arc::new(device)),
                    handshakes: tokio::task::JoinSet::new(),
                    walks: crate::candidate_walks::Walks::default(),
                    #[cfg(feature = "relay")]
                    relayed: BTreeMap::new(),
                    #[cfg(feature = "relay")]
                    left_shims: BTreeMap::new(),
                    #[cfg(feature = "relay")]
                    proofs: BTreeMap::new(),
                    #[cfg(feature = "relay")]
                    relay_mtus: BTreeMap::new(),
                    #[cfg(feature = "relay")]
                    base_budgets: PathBudgets {
                        route_mtus: initial_route_mtus.clone(),
                        interface_mtu,
                    },
                    config,
                    routes: info.routes,
                    route_mtus: initial_route_mtus,
                    networks: BTreeMap::new(),
                    subnet_exceptions: BTreeSet::new(),
                    admitted_networks: BTreeSet::new(),
                    network_status,
                    interface_mtu,
                    port: info.port,
                    admission,
                    confirmed_feed: ConfirmedEndpointFeed::default(),
                    #[cfg(feature = "mesh-dns")]
                    dns_resolver,
                    #[cfg(feature = "mesh-dns")]
                    dns_integration,
                };
                runtime.block_on(run_worker(receiver, state));
            })?;
        #[cfg(feature = "relay")]
        let (info, probes) = match info_rx.recv().map_err(|_| io::ErrorKind::BrokenPipe)? {
            Ok(info) => info,
            Err(error) => {
                let _ = join.join();
                return Err(error);
            }
        };
        #[cfg(feature = "relay")]
        infraternal_plugin_api::startup::mark(infraternal_plugin_api::startup::Step::EngineStarted);
        #[cfg(not(feature = "relay"))]
        let info = match info_rx.recv().map_err(|_| io::ErrorKind::BrokenPipe)? {
            Ok(info) => info,
            Err(error) => {
                let _ = join.join();
                return Err(error);
            }
        };
        Ok(Self {
            host: std::marker::PhantomData,
            commands,
            join: Some(join),
            gate: Some(gate_tx),
            ready: ready_rx,
            info,
            #[cfg(feature = "relay")]
            probes,
        })
    }

    /// Read actual startup details before authorizing the worker.
    #[must_use]
    pub fn info(&self) -> &RuntimeInfo {
        &self.info
    }

    /// Allow the worker to install initial peers and routes.
    /// # Errors
    /// Reports runtime initialization or host configuration failures.
    pub fn commit(mut self) -> io::Result<(Worker, RuntimeInfo)> {
        self.gate
            .take()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .send(true)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        let ready = self.ready.recv().map_err(|_| io::ErrorKind::BrokenPipe)?;
        if let Err(error) = ready {
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
            return Err(error);
        }
        let join = self.join.take().ok_or(io::ErrorKind::BrokenPipe)?;
        Ok((
            Worker {
                commands: self.commands.clone(),
                join: Some(join),
                probe_paths: H::probe_paths,
                #[cfg(feature = "relay")]
                probes: self.probes.take(),
            },
            self.info.clone(),
        ))
    }
}

impl<H: HostNet> Drop for PendingWorker<H> {
    fn drop(&mut self) {
        if let Some(gate) = self.gate.take() {
            let _ = gate.send(false);
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Worker {
    /// Sends a new mesh configuration to the worker and waits for its result.
    ///
    /// Path MTUs are probed here, on the caller's thread, so the packet runtime only installs
    /// the results.
    /// # Errors
    /// Reports an unavailable worker or failure to apply the requested configuration.
    pub fn apply(&self, config: Config) -> io::Result<RuntimeInfo> {
        let budgets = (self.probe_paths)(Some(&config));
        let (reply, result) = sync::sync_channel(1);
        self.commands
            .send(WorkerCommand::Apply {
                config: Box::new(config),
                budgets,
                reply,
            })
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        result.recv().map_err(|_| io::ErrorKind::BrokenPipe)?
    }

    /// Apply a complete authority replacement without retaining the previous authority as rollback.
    /// # Errors
    /// Reports a failed peer or route update; callers stop the worker on failure.
    ///
    /// Path MTUs are probed here, on the caller's thread, as for [`Worker::apply`].
    pub fn replace_authority(&self, config: Config) -> io::Result<RuntimeInfo> {
        let budgets = (self.probe_paths)(Some(&config));
        let (reply, result) = sync::sync_channel(1);
        self.commands
            .send(WorkerCommand::ReplaceAuthority {
                config: Box::new(config),
                budgets,
                reply,
            })
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        result.recv().map_err(|_| io::ErrorKind::BrokenPipe)?
    }

    /// Read the counters from the serialized device worker.
    /// # Errors
    /// Reports a stopped worker.
    pub fn counters(&self) -> io::Result<CounterMap> {
        let (reply, result) = sync::sync_channel(1);
        self.commands
            .send(WorkerCommand::Counters(reply))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        result
            .recv()
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    /// Replace the live `GotaTun` key on its serialized worker thread.
    /// # Errors
    /// Reports a stopped worker or a rejected key update.
    pub fn set_private_key(&self, private_key: StaticSecret) -> io::Result<()> {
        let (reply, result) = sync::sync_channel(1);
        self.commands
            .send(WorkerCommand::SetPrivateKey { private_key, reply })
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        result.recv().map_err(|_| io::ErrorKind::BrokenPipe)?
    }

    /// Re-evaluate host DNS integration against the active snapshot (#580).
    /// # Errors
    /// Reports a stopped worker or a host-resolver update failure.
    #[cfg(feature = "mesh-dns")]
    pub fn refresh_dns(&self) -> io::Result<()> {
        let (reply, result) = sync::sync_channel(1);
        self.commands
            .send(WorkerCommand::RefreshDns(reply))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        result.recv().map_err(|_| io::ErrorKind::BrokenPipe)?
    }

    /// Stop the worker and wait until its device thread has finished teardown.
    /// # Errors
    /// Reports command delivery, route cleanup, or worker-thread failures.
    pub fn stop(&mut self) -> io::Result<()> {
        let (reply, result) = sync::sync_channel(1);
        self.commands
            .send(WorkerCommand::Stop(reply))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        let stopped = result.recv().map_err(|_| io::ErrorKind::BrokenPipe)?;
        if let Some(join) = self.join.take() {
            join.join()
                .map_err(|_| io::Error::other("Mesh worker stopped unexpectedly."))?;
        }
        stopped
    }

    /// Return the direct-path probes bound to this worker's UDP socket and, on the first call,
    /// the receiver of their finished answers.
    #[cfg(feature = "relay")]
    #[must_use]
    pub fn direct_probes(
        &self,
    ) -> Option<(
        crate::direct_probe::DirectProbes,
        Option<mpsc::Receiver<crate::direct_probe::Answer>>,
    )> {
        let (probes, answers) = self.probes.as_ref()?;
        let taken = answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        Some((probes.clone(), taken))
    }

    /// How long the first peer took to answer after the start, a wake and a network change
    /// (#580). Empty on a host that runs no recovery rounds.
    /// # Errors
    /// Reports a stopped worker.
    pub fn recovery_report(&self) -> io::Result<recovery::Report> {
        let (reply, result) = sync::sync_channel(1);
        self.commands
            .send(WorkerCommand::RecoveryReport(reply))
            .map_err(|_| io::ErrorKind::NotConnected)?;
        Ok(result.recv().map_err(|_| io::ErrorKind::NotConnected)?)
    }

    /// Watch the rounds this worker runs after a wake or a network change (#580).
    /// # Errors
    /// Reports a stopped worker.
    #[cfg(feature = "relay")]
    pub fn recoveries(&self) -> io::Result<tokio::sync::watch::Receiver<recovery::Round>> {
        let (reply, result) = sync::sync_channel(1);
        self.commands
            .send(WorkerCommand::Recoveries { reply })
            .map_err(|_| io::ErrorKind::NotConnected)?;
        Ok(result.recv().map_err(|_| io::ErrorKind::NotConnected)?)
    }

    /// Ask the worker to send a fresh handshake to the peer's current direct endpoint.
    /// # Errors
    /// Reports a stopped worker.
    #[cfg(feature = "relay")]
    pub fn recheck_direct(
        &self,
        key: PublicKey,
    ) -> io::Result<tokio::sync::oneshot::Receiver<bool>> {
        let (answered, result) = tokio::sync::oneshot::channel();
        self.commands
            .send(WorkerCommand::RecheckDirect { key, answered })
            .map_err(|_| io::ErrorKind::NotConnected)?;
        Ok(result)
    }

    /// Return a relay callback that points `key` at `endpoint` and initiates a handshake.
    #[cfg(feature = "relay")]
    #[must_use]
    pub fn handshake_starter(
        &self,
        key: PublicKey,
        endpoint: SocketAddr,
    ) -> Arc<dyn Fn() + Send + Sync> {
        let commands = self.commands.clone();
        Arc::new(move || {
            let (reply, result) = sync::sync_channel(1);
            if commands
                .send(WorkerCommand::ForceHandshake {
                    key,
                    endpoint,
                    reply,
                })
                .is_ok()
            {
                let _ = result.recv();
            }
        })
    }

    /// Return a relay callback that moves `key` to the direct address `endpoint`, not
    /// relayed, and starts a handshake there; its proof says whether that completed.
    #[cfg(feature = "relay")]
    #[must_use]
    pub fn direct_move(
        &self,
        key: PublicKey,
        endpoint: SocketAddr,
    ) -> crate::relay_path::DirectMove {
        let commands = self.commands.clone();
        Arc::new(move || {
            let (moved, result) = sync::sync_channel(1);
            let (answered, proof) = tokio::sync::oneshot::channel();
            commands
                .send(WorkerCommand::MoveDirect {
                    key,
                    endpoint,
                    moved,
                    answered,
                })
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            result.recv().map_err(|_| io::ErrorKind::BrokenPipe)??;
            let proof: crate::relay_path::DirectProof = Box::pin(async move { proof.await.ok() });
            Ok(proof)
        })
    }

    /// Return a callback that sends `key` a fresh handshake while it still uses this shim.
    #[cfg(feature = "relay")]
    #[must_use]
    pub fn rehandshaker(
        &self,
        key: PublicKey,
        endpoint: SocketAddr,
    ) -> Arc<dyn Fn() + Send + Sync> {
        let commands = self.commands.clone();
        Arc::new(move || {
            let _ = commands.send(WorkerCommand::Rehandshake { key, endpoint });
        })
    }

    /// Return a relay callback that preserves a live session or clears an incomplete handshake.
    #[cfg(feature = "relay")]
    #[must_use]
    pub fn handshake_preparer(
        &self,
        key: PublicKey,
        endpoint: SocketAddr,
    ) -> Arc<dyn Fn() -> io::Result<()> + Send + Sync> {
        let commands = self.commands.clone();
        Arc::new(move || {
            let (reply, result) = sync::sync_channel(1);
            commands
                .send(WorkerCommand::PrepareHandshake {
                    key,
                    endpoint,
                    reply,
                })
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            result.recv().map_err(|_| io::ErrorKind::BrokenPipe)?
        })
    }

    /// Restore `key`'s configured direct endpoint after its relay shim stops.
    /// # Errors
    /// Reports a stopped worker or a rejected device update.
    #[cfg(feature = "relay")]
    pub fn restore_peer(&self, key: PublicKey) -> io::Result<()> {
        let (reply, result) = sync::sync_channel(1);
        self.commands
            .send(WorkerCommand::RestorePeer { key, reply })
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        result.recv().map_err(|_| io::ErrorKind::BrokenPipe)?
    }

    /// Return a relay callback that restores `key` from the latest accepted configuration.
    #[cfg(feature = "relay")]
    #[must_use]
    pub fn endpoint_restorer(
        &self,
        key: PublicKey,
    ) -> Arc<dyn Fn() -> io::Result<()> + Send + Sync> {
        let commands = self.commands.clone();
        Arc::new(move || {
            let (reply, result) = sync::sync_channel(1);
            commands
                .send(WorkerCommand::RestorePeer { key, reply })
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            result.recv().map_err(|_| io::ErrorKind::BrokenPipe)?
        })
    }

    /// Return a relay callback that keeps `key`'s route or interface MTU on its active path budget.
    #[cfg(feature = "relay")]
    #[must_use]
    pub fn route_mtu_updater(
        &self,
        key: PublicKey,
    ) -> Arc<dyn Fn(Option<u16>) -> io::Result<()> + Send + Sync> {
        let commands = self.commands.clone();
        Arc::new(move |mtu| {
            let (reply, result) = sync::sync_channel(1);
            commands
                .send(WorkerCommand::SetRelayRouteMtu { key, mtu, reply })
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            result.recv().map_err(|_| io::ErrorKind::BrokenPipe)?
        })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// Owns the live utun, peer-route MTUs, accepted snapshot and DNS resolver integration.
/// `route_mtus` mirrors installed metrics so a failed update can restore them.
pub struct RuntimeState<H: HostNet> {
    /// The worker's UDP listener shares connected pools with the device.
    pub udp: GotaUdpSocket,
    /// Registered tunnel kept alive until shutdown is complete.
    pub utun: Option<H::Tunnel>,
    /// Live device, shared with handshake tasks until they stop.
    pub device: Option<Arc<GotaDevice<H>>>,
    /// Tasks sending handshakes without blocking the command loop.
    pub handshakes: tokio::task::JoinSet<()>,
    /// Per-peer candidate walks driven by the worker's event loop.
    pub walks: crate::candidate_walks::Walks,
    /// Relayed peers and their active loopback shim endpoints, preserved across snapshot updates.
    #[cfg(feature = "relay")]
    pub relayed: BTreeMap<PublicKey, SocketAddr>,
    /// The shim each direct peer last left. Its old address can still be where the engine sends,
    /// so [`Self::recheck_direct`] must not take an answer through it for a direct one.
    #[cfg(feature = "relay")]
    pub left_shims: BTreeMap<PublicKey, SocketAddr>,
    /// The running proof of each peer's latest direct move. Ended before any newer endpoint write.
    #[cfg(feature = "relay")]
    pub proofs: BTreeMap<PublicKey, crate::direct_proof::RunningProof>,
    /// Active per-peer relay MTU overrides, layered over `base_budgets`.
    #[cfg(feature = "relay")]
    pub relay_mtus: BTreeMap<PublicKey, u16>,
    /// Direct-path budgets from the most recent snapshot, before relay MTU overrides.
    #[cfg(feature = "relay")]
    pub base_budgets: PathBudgets,
    /// Snapshot successfully applied to the device.
    pub config: Option<Config>,
    /// Host routes installed for the current snapshot.
    pub routes: BTreeSet<IpAddr>,
    /// MTUs associated with the installed host routes.
    pub route_mtus: BTreeMap<IpAddr, u16>,
    /// Subnet routes installed through the tunnel, with their host MTUs.
    pub networks: BTreeMap<crate::policy::networks::Network, Option<u16>>,
    /// Endpoint addresses excluded in the last successful subnet reconciliation.
    pub subnet_exceptions: BTreeSet<IpAddr>,
    /// Previously approved networks that can be split around a roaming endpoint.
    pub admitted_networks: BTreeSet<crate::policy::networks::Network>,
    /// Status of reachable networks shared with the platform-facing node.
    pub network_status: H::NetworkStatus,
    /// Last accepted tunnel MTU, restored without re-probing after failed updates.
    pub interface_mtu: u16,
    /// Bound UDP listener port.
    pub port: u16,
    /// Receive admission state for the installed identities.
    pub admission: Arc<RwLock<PeerAdmission>>,
    /// Coalesced handoff of authenticated endpoints to the admission guard (#483).
    pub confirmed_feed: ConfirmedEndpointFeed,
    #[cfg(feature = "mesh-dns")]
    /// Bound DNS resolver, when present.
    pub dns_resolver: Option<H::Resolver>,
    #[cfg(feature = "mesh-dns")]
    /// Host split DNS configuration owned by this runtime.
    pub dns_integration: H::DnsIntegration,
}

impl<H: HostNet> RuntimeState<H> {
    /// Change the private identity on the active `WireGuard` device without restarting its utun.
    /// # Errors
    /// Reports a stopped device or a rejected key update.
    pub async fn set_private_key(&mut self, private_key: StaticSecret) -> io::Result<()> {
        self.device
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?
            .set_private_key(private_key.clone())
            .await
            .map_err(|_| io::Error::other("WireGuard private key could not be changed."))?;
        // The guard follows only a key the live device accepted.
        self.admission.write().await.set_private_key(private_key);
        Ok(())
    }

    /// Apply one accepted snapshot, its endpoint-derived route MTUs, and its DNS names.
    /// # Errors
    /// Restores the old peer, route and interface MTU state when one update fails.
    pub async fn apply(
        &mut self,
        config: Config,
        budgets: PathBudgets,
        before: &BTreeMap<crate::policy::model::PublicKey, crate::candidate_walks::EngineEndpoint>,
    ) -> io::Result<RuntimeInfo> {
        self.apply_with_rollback(config, budgets, true, before)
            .await
    }

    /// Replace a complete authority snapshot without restoring the previous authority on failure.
    ///
    /// Matching content and installed peer keys keep their established sessions. Fresh MTUs
    /// update only the routes and interface, under this worker's exclusive route ownership.
    /// Changed peer content uses the full transaction. Any failure stops this worker through
    /// the caller's fail-closed authority handling, without restoring the retired authority.
    /// # Errors
    /// Reports an invalid config, failed peer query, or failed route/device update.
    pub async fn replace_authority(
        &mut self,
        config: Config,
        budgets: PathBudgets,
    ) -> io::Result<RuntimeInfo> {
        let policy = PacketFilter::prepare_policy(&config, MeshProxyIngress::default())?;
        if self
            .config
            .as_ref()
            .is_some_and(|old| crate::dataplane::same_runtime_content(old, &config))
        {
            let expected: BTreeSet<_> = peers_for_config(&config, H::side_socket())?
                .into_iter()
                .map(|peer| crate::policy::model::PublicKey(*peer.public_key.as_bytes()))
                .collect();
            let installed: BTreeSet<_> = self.counters().await?.into_keys().collect();
            if installed == expected {
                let interface = self
                    .utun
                    .as_ref()
                    .map(H::tunnel_name)
                    .ok_or(io::ErrorKind::NotConnected)?
                    .to_owned();
                #[cfg(feature = "relay")]
                let base_budgets = budgets.clone();
                #[cfg(feature = "relay")]
                let budgets = self.effective_budgets(&config, &budgets);
                self.refresh_unchanged_mesh_mtus(budgets).await?;
                #[cfg(feature = "relay")]
                {
                    self.base_budgets = base_budgets;
                }
                H::filter(self.utun.as_ref().ok_or(io::ErrorKind::NotConnected)?)
                    .publish_policy(policy);
                self.config = Some(config);
                #[cfg(feature = "relay")]
                self.publish_relay_mtus().await;
                return Ok(RuntimeInfo {
                    interface,
                    port: self.port,
                    routes: self.routes.clone(),
                });
            }
        }
        // Full replacement retires the old engine sessions and their walk positions.
        self.handshakes.abort_all();
        self.walks.clear();
        #[cfg(feature = "relay")]
        {
            self.proofs.clear();
            self.relayed.clear();
            self.left_shims.clear();
            self.relay_mtus.clear();
        }
        let before = BTreeMap::new();
        self.apply_with_rollback(config, budgets, false, &before)
            .await
    }

    /// Refresh MTUs without suspending the device or replacing any established peer.
    ///
    /// The serialized worker's exclusive `&mut self` is the Mac route lock: apply, removal
    /// and stop cannot interleave while it awaits the blocking pool. The packet reactor keeps
    /// running while the host utilities update the interface and routes (D351). Stage the
    /// larger MTU first so every route fits, then publish the final budgets after success.
    /// Probes have already run on the caller's thread, outside the packet runtime.
    /// # Errors
    /// Reports a failed blocking task, interface or route update; the authority caller stops
    /// the worker instead of restoring the retired authority.
    async fn refresh_unchanged_mesh_mtus(&mut self, budgets: PathBudgets) -> io::Result<()> {
        if budgets.route_mtus == self.route_mtus && budgets.interface_mtu == self.interface_mtu {
            return Ok(());
        }
        let utun = self.utun.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        let interface = H::tunnel_name(utun).to_owned();
        let previous_mtu = self.interface_mtu;
        let staging = previous_mtu.max(budgets.interface_mtu);
        let changed = route_mtus_to_refresh(
            &self.routes,
            &self.routes,
            &self.route_mtus,
            &budgets.route_mtus,
        );
        if changed.is_empty() && budgets.interface_mtu == previous_mtu {
            // A prefix-routed platform has no host routes in this list. It can still
            // publish a relay limit to the packet adapters while its helper is down.
            self.route_mtus = budgets.route_mtus;
            return Ok(());
        }
        // The watcher accepts both budgets throughout the host update. Outbound packets are
        // still bounded by the kernel's interface and route MTUs until each utility completes.
        if staging != previous_mtu {
            H::set_packet_mtu(utun, staging);
        }
        let host_utun = utun.clone();
        let budgets = tokio::task::spawn_blocking(move || {
            if staging != previous_mtu {
                H::set_interface_mtu(&host_utun, staging)?;
            }
            for address in changed {
                let mtu = budgets
                    .route_mtus
                    .get(&address)
                    .copied()
                    .unwrap_or(crate::mesh_mtu::FALLBACK_MESH_MTU);
                H::route(&interface, address, "change", Some(mtu))?;
            }
            if budgets.interface_mtu != staging {
                H::set_interface_mtu(&host_utun, budgets.interface_mtu)?;
            }
            Ok::<_, io::Error>(budgets)
        })
        .await
        .map_err(|_| io::Error::other("Mesh MTU update worker could not finish."))??;
        if budgets.interface_mtu != staging {
            H::set_packet_mtu(utun, budgets.interface_mtu);
        }
        self.route_mtus = budgets.route_mtus;
        self.interface_mtu = budgets.interface_mtu;
        Ok(())
    }

    /// Apply a snapshot and its MTUs. With `rollback_on_failure`, a failed step restores the
    /// previous peers, routes and MTUs. Without it (authority replacement), the old authority
    /// is never restored: the caller has already persisted the fenced state and stops the
    /// worker instead.
    /// # Errors
    /// Reports invalid routes or failed device, route or MTU configuration.
    async fn apply_with_rollback(
        &mut self,
        config: Config,
        budgets: PathBudgets,
        rollback_on_failure: bool,
        before: &BTreeMap<crate::policy::model::PublicKey, crate::candidate_walks::EngineEndpoint>,
    ) -> io::Result<RuntimeInfo> {
        let policy = PacketFilter::prepare_policy(&config, MeshProxyIngress::default())?;
        let utun = self.utun.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        let interface = H::tunnel_name(utun).to_owned();
        #[cfg(feature = "mesh-dns")]
        let dns_records = crate::dns::Records::from_config(&config)?;
        let new_routes = H::route_addresses(&config);
        validate_underlay_routes(&config, &new_routes)?;
        let peers = peers_for_config(&config, H::side_socket())?;
        let admitted = installed_keys(&peers);
        let admitted_endpoints: Vec<_> = peers.iter().filter_map(|peer| peer.endpoint).collect();
        let old_config = self.config.clone();
        let old_routes = self.routes.clone();
        let device = self.device.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        #[cfg(feature = "relay")]
        let base_budgets = budgets.clone();
        #[cfg(feature = "relay")]
        let budgets = self.effective_budgets(&config, &budgets);
        let PathBudgets {
            route_mtus: new_route_mtus,
            interface_mtu: new_mtu,
        } = budgets;
        let old_route_mtus = self.route_mtus.clone();
        let old_mtu = self.interface_mtu;
        let staging_mtu = old_mtu.max(new_mtu).max(crate::mesh_mtu::IPV6_MINIMUM_MTU);
        if let Err(error) = H::configure_interface(utun, Some(&config), staging_mtu).await {
            if rollback_on_failure {
                rollback_device::<H>(device, old_config.as_ref(), old_mtu, utun).await;
            }
            return Err(error);
        }
        H::set_packet_mtu(utun, staging_mtu);
        #[cfg(feature = "mesh-dns")]
        let pending_dns_resolver = if self.dns_resolver.is_none() {
            match H::bind_dns(&config) {
                Ok(resolver) => Some(resolver),
                Err(error) => {
                    if rollback_on_failure {
                        rollback_device::<H>(device, old_config.as_ref(), old_mtu, utun).await;
                    }
                    return Err(error);
                }
            }
        } else {
            None
        };
        // Admit newly granted peers before inserting them into `GotaTun` so the device's timer
        // task cannot send an initiation before our own receive guard accepts the peer's
        // simultaneous initiation (#605). Existing peers stay admitted until the apply succeeds.
        let previous_admitted = old_config
            .as_ref()
            .and_then(|old| peers_for_config(old, H::side_socket()).ok())
            .map_or_default(|old_peers| installed_keys(&old_peers));
        let mut pre_admitted = false;
        if !admitted.is_subset(&previous_admitted) {
            let mut admission = self.admission.write().await;
            admission.set_peers(previous_admitted.union(&admitted).copied());
            drop(admission);
            pre_admitted = true;
        }
        // An authority replacement may have reached this path because the installed keys
        // disagreed with the snapshot. Rebuild from the complete list in that case.
        #[cfg(feature = "relay")]
        let relayed_ref = &self.relayed;
        #[cfg(not(feature = "relay"))]
        let relayed_ref = &BTreeMap::new();
        let peers_applied = if rollback_on_failure {
            walks::update_peers::<H>(
                device,
                old_config.as_ref(),
                &config,
                &admitted,
                before,
                relayed_ref,
            )
            .await
        } else {
            replace_peers::<H>(device, peers)
                .await
                .map(|()| BTreeSet::new())
        };
        let overwritten = match peers_applied {
            Ok(overwritten) => overwritten,
            Err(error) => {
                if rollback_on_failure {
                    if pre_admitted {
                        let mut admission = self.admission.write().await;
                        admission.set_peers(previous_admitted);
                    }
                    rollback_device::<H>(device, old_config.as_ref(), old_mtu, utun).await;
                }
                return Err(error);
            }
        };
        let mut added = BTreeSet::new();
        let mut changed = BTreeSet::new();
        let mut removed = BTreeSet::new();
        let routes_applied = (|| {
            for address in new_routes.difference(&old_routes) {
                let mtu = new_route_mtus
                    .get(address)
                    .copied()
                    .unwrap_or(crate::mesh_mtu::FALLBACK_MESH_MTU);
                H::route(&interface, *address, "add", Some(mtu))?;
                added.insert(*address);
            }
            for address in
                route_mtus_to_refresh(&old_routes, &new_routes, &old_route_mtus, &new_route_mtus)
            {
                let mtu = new_route_mtus
                    .get(&address)
                    .copied()
                    .unwrap_or(crate::mesh_mtu::FALLBACK_MESH_MTU);
                H::route(&interface, address, "change", Some(mtu))?;
                changed.insert(address);
            }
            for address in old_routes.difference(&new_routes) {
                H::route(&interface, *address, "delete", None)?;
                removed.insert(*address);
            }
            H::set_interface_mtu(utun, new_mtu)?;
            H::set_packet_mtu(utun, new_mtu);
            Ok(())
        })();
        if let Err(error) = routes_applied {
            let _ = H::remove_routes(&interface, &added);
            if !rollback_on_failure {
                // An authority replacement never restores the retired authority's routes; the
                // caller stops this worker, which tears down the utun and its routes.
                return Err(error);
            }
            for address in &changed {
                let mtu = old_route_mtus
                    .get(address)
                    .copied()
                    .unwrap_or(crate::mesh_mtu::FALLBACK_MESH_MTU);
                let _ = H::route(&interface, *address, "change", Some(mtu));
            }
            for address in &removed {
                let mtu = old_route_mtus
                    .get(address)
                    .copied()
                    .unwrap_or(crate::mesh_mtu::FALLBACK_MESH_MTU);
                let _ = H::route(&interface, *address, "add", Some(mtu));
            }
            if pre_admitted {
                let mut admission = self.admission.write().await;
                admission.set_peers(previous_admitted);
            }
            rollback_device::<H>(device, old_config.as_ref(), old_mtu, utun).await;
            return Err(error);
        }
        self.routes.clone_from(&new_routes);
        self.route_mtus = new_route_mtus;
        self.interface_mtu = new_mtu;
        #[cfg(feature = "relay")]
        {
            self.base_budgets = base_budgets;
            // Drop running direct proofs only after the transaction succeeds, using the same
            // rule as Linux `apply`: retired peers and changed peers whose address was not kept
            // (#580, J1716).
            self.proofs
                .retain(|key, _| admitted.contains(key) && !overwritten.contains(key));
            self.relayed.retain(|key, _| admitted.contains(key));
            self.left_shims.retain(|key, _| admitted.contains(key));
            self.relay_mtus.retain(|key, _| admitted.contains(key));
        }
        #[cfg(not(feature = "relay"))]
        let _ = overwritten;
        #[cfg(feature = "mesh-dns")]
        {
            let resolver = self
                .dns_resolver
                .as_ref()
                .or(pending_dns_resolver.as_ref())
                .ok_or(io::ErrorKind::NotConnected)?;
            if let Err(error) = H::configure_dns(
                &mut self.dns_integration,
                utun,
                &dns_records,
                config.addresses.ipv6,
            ) {
                tracing::warn!("mesh DNS host resolver integration could not be updated: {error}");
            }
            H::publish_dns(resolver, dns_records);
            if self.dns_resolver.is_none() {
                self.dns_resolver = pending_dns_resolver;
            }
        }
        // The receive guard follows only snapshots the live device fully accepted. A failure
        // above has restored (or, for an authority replacement, stopped) the old peers.
        let mut admission = self.admission.write().await;
        admission.set_peers(admitted);
        admission.set_configured_endpoints(admitted_endpoints);
        admission.set_probe_sources(probe_sources(Some(&config)));
        drop(admission);
        H::filter(utun).publish_policy(policy);
        #[cfg(feature = "relay")]
        let readdressed: Vec<_> = walks::readdressed(old_config.as_ref(), &config)
            .into_iter()
            .filter(|key| !self.relayed.contains_key(key))
            .collect();
        #[cfg(not(feature = "relay"))]
        let readdressed = walks::readdressed(old_config.as_ref(), &config);
        self.config = Some(config);
        #[cfg(feature = "relay")]
        self.publish_relay_mtus().await;
        self.rehandshake_all(readdressed);
        Ok(RuntimeInfo {
            interface,
            port: self.port,
            routes: new_routes,
        })
    }

    /// Re-applies host DNS integration for the active configuration snapshot (#580).
    ///
    /// Called when protected relay host names change so newly-conflicting suffixes are removed
    /// and previously-refused suffixes are restored without waiting for a new mesh snapshot.
    #[cfg(feature = "mesh-dns")]
    fn refresh_dns(&mut self) -> io::Result<()> {
        let (Some(config), Some(utun)) = (self.config.as_ref(), self.utun.as_ref()) else {
            return Ok(());
        };
        let records = crate::dns::Records::from_config(config)?;
        H::configure_dns(
            &mut self.dns_integration,
            utun,
            &records,
            config.addresses.ipv6,
        )
    }

    /// Removes managed DNS files, peer routes and the owned device before stopping the utun.
    /// # Errors
    /// Returns a DNS or route cleanup error after the device and utun descriptor have been stopped.
    pub async fn stop(&mut self) -> io::Result<()> {
        #[cfg(feature = "mesh-dns")]
        let dns_result = {
            if let Some(utun) = self.utun.as_ref() {
                H::retire_tunnel_dns(utun);
            }
            H::stop_dns(&mut self.dns_integration, &mut self.dns_resolver)
        };
        #[cfg(not(feature = "mesh-dns"))]
        let dns_result: io::Result<()> = Ok(());
        let route_result = self.utun.as_ref().map_or(Ok(()), |utun| {
            H::remove_routes(H::tunnel_name(utun), &self.routes)
        });
        // Subnet routes go with the utun; root mode removes them first, as it does host routes.
        H::remove_networks(self);
        // Ending every handshake task drops its device handle, so this one is the last.
        self.handshakes.abort_all();
        while self.handshakes.join_next().await.is_some() {}
        self.walks.clear();
        if let Some(device) = self.device.take().and_then(Arc::into_inner) {
            device.stop().await;
        }
        let interface_result = match &self.utun {
            Some(utun) => H::clear_interface(utun).await,
            None => Ok(()),
        };
        self.utun.take();
        // Closing a tunnel can release a route that failed to delete while it
        // was attached. Retry the retained DNS cleanup before the worker exits.
        #[cfg(feature = "mesh-dns")]
        let dns_result =
            dns_result.or_else(|_| H::stop_dns(&mut self.dns_integration, &mut self.dns_resolver));
        self.routes.clear();
        self.route_mtus.clear();
        #[cfg(feature = "relay")]
        {
            self.proofs.clear();
            self.relayed.clear();
            self.left_shims.clear();
            self.relay_mtus.clear();
        }
        self.config = None;
        dns_result.and(route_result).and(interface_result)
    }

    /// Overlay active per-peer relay MTU overrides onto `base` direct-path budgets.
    #[cfg(feature = "relay")]
    fn effective_budgets(&self, config: &Config, base: &PathBudgets) -> PathBudgets {
        if self.relay_mtus.is_empty() {
            return base.clone();
        }
        let (route_mtus, interface_mtu) = crate::mesh_mtu::apply_relay_mtu_overrides(
            config,
            &base.route_mtus,
            &self.relay_mtus,
            H::user_mode_mtu_bounds(),
        );
        PathBudgets {
            route_mtus,
            interface_mtu: if H::keep_interface_mtu_on_relay() {
                base.interface_mtu
            } else {
                interface_mtu
            },
        }
    }

    /// Give host packets the unrounded address-family limit of their current relay leg.
    /// The OS route retains IPv6's 1280-byte floor, which can exceed that leg's real limit.
    #[cfg(feature = "relay")]
    async fn publish_relay_mtus(&mut self) {
        let Some(utun) = self.utun.as_ref() else {
            return;
        };
        let mut limits = BTreeMap::new();
        if let Some(config) = self.config.as_ref() {
            for policy in installed_peers(config) {
                let key = crate::candidate_walks::active_peer_key(&policy.peer);
                if let Some(&mtu) = self.relay_mtus.get(&key) {
                    limits.extend(policy.peer.routed_addresses().map(|address| (address, mtu)));
                }
            }
        }
        H::filter(utun).set_relay_mtus(limits.clone());
        H::sync_relay_host_routes(utun, &limits).await;
    }

    /// Preserve a completed session on `endpoint`, or clear an incomplete direct handshake so
    /// the relay initiator starts a fresh session cleanly.
    /// # Errors
    /// Reports a stopped device, unknown peer, or rejected device update.
    #[cfg(feature = "relay")]
    async fn prepare_handshake(&mut self, key: PublicKey, endpoint: SocketAddr) -> io::Result<()> {
        // This write decides the peer's path now; an earlier proof must not move it again.
        self.proofs.remove(&key);
        let device = self.device.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        let policy = self
            .config
            .as_ref()
            .and_then(|config| {
                installed_peers(config)
                    .find(|policy| crate::candidate_walks::active_peer_key(&policy.peer) == key)
            })
            .cloned()
            .ok_or(io::ErrorKind::NotFound)?;
        let has_session = self
            .counters()
            .await?
            .get(&key)
            .is_some_and(|counters| counters.handshake_secs != 0);
        if has_session {
            self.set_endpoint(key, endpoint, true).await?;
        } else {
            // The endpoint-less responder will learn the main-port-only relay shim.
            let mut peers = peer_for_policy(&policy, false)?;
            if let Some(active) = peers
                .iter_mut()
                .find(|peer| peer.public_key.as_bytes() == &key.0)
            {
                active.endpoint = None;
            }
            let public_key = X25519PublicKey::from(key.0);
            device
                .write(async |device| {
                    device.remove_peer(&public_key).await;
                    device.add_or_update_peers(peers).await;
                })
                .await
                .map_err(|_| io::Error::other("WireGuard relay peer could not be reset."))?;
        }
        self.walks.abandon(key);
        self.relayed.insert(key, endpoint);
        Ok(())
    }

    /// Point `key` at the relay shim `endpoint` and initiate a handshake immediately.
    /// # Errors
    /// Reports a stopped device, unknown peer, or rejected endpoint update.
    #[cfg(feature = "relay")]
    async fn force_handshake(&mut self, key: PublicKey, endpoint: SocketAddr) -> io::Result<()> {
        // This write decides the peer's path now; an earlier proof must not move it again.
        self.proofs.remove(&key);
        self.set_endpoint(key, endpoint, true).await?;
        self.walks.abandon(key);
        self.relayed.insert(key, endpoint);
        self.initiate(key)
    }

    /// Take `key` off any relay and point it at the direct address `endpoint`. The next
    /// configuration puts the peer's configured address back, as for any direct peer.
    /// Returns the relay shim the peer left, for [`Self::prove_direct`].
    /// # Errors
    /// Reports a stopped device, unknown peer, or rejected endpoint update.
    #[cfg(feature = "relay")]
    async fn move_direct(
        &mut self,
        key: PublicKey,
        endpoint: SocketAddr,
    ) -> io::Result<Option<SocketAddr>> {
        // A second move can start before the first proof ends; both left the same shim.
        let relay = self.relayed.get(&key).copied().or_else(|| {
            self.proofs
                .get(&key)
                .and_then(crate::direct_proof::RunningProof::relay)
        });
        self.restore_peer(key).await?;
        self.set_endpoint(key, endpoint, false).await?;
        Ok(relay)
    }

    /// Prove that `key` answers at `endpoint`, where the engine already points it,
    /// without blocking the worker. `relay` is the shim it left. See
    /// [`crate::direct_proof`] for what counts as an answer.
    #[cfg(feature = "relay")]
    async fn prove_direct(
        &mut self,
        key: PublicKey,
        endpoint: SocketAddr,
        relay: Option<SocketAddr>,
        answered: tokio::sync::oneshot::Sender<bool>,
    ) {
        let Some(device) = self.device.as_ref().map(Arc::clone) else {
            return;
        };
        let held = self.admission.read().await.held_replies();
        self.proofs.retain(|_, proof| !proof.ended());
        let proof = crate::direct_proof::start(
            &mut self.handshakes,
            device,
            &held,
            (key, endpoint),
            relay,
            answered,
        );
        self.proofs.insert(key, proof);
    }

    /// Send a handshake initiation to `key`'s current address without blocking the worker loop.
    #[cfg(feature = "relay")]
    fn initiate(&mut self, key: PublicKey) -> io::Result<()> {
        let device = Arc::clone(self.device.as_ref().ok_or(io::ErrorKind::NotConnected)?);
        let key = X25519PublicKey::from(key.0);
        self.handshakes.spawn(async move {
            let _ = tokio::time::timeout(
                crate::candidate_walks::HANDSHAKE_WAIT,
                device.force_handshake(&key),
            )
            .await;
        });
        Ok(())
    }

    /// Prove the current direct endpoint, even when a young session would suppress a
    /// regular handshake. The old session can still carry packets while this runs.
    ///
    /// The answer must come from the endpoint the engine uses now; see [`crate::direct_proof`].
    /// Dropping `answered` without a result means that there is no direct endpoint to prove: the
    /// peer is relayed, has no endpoint, sends to the shim it left, or still has an unproven move.
    /// A newer recheck replaces a running one.
    #[cfg(feature = "relay")]
    async fn recheck_direct(
        &mut self,
        key: PublicKey,
        answered: tokio::sync::oneshot::Sender<bool>,
    ) {
        let Some(device) = &self.device else { return };
        if self.relayed.contains_key(&key)
            || self
                .proofs
                .get(&key)
                .is_some_and(|proof| !proof.ended() && !proof.is_recheck())
        {
            return;
        }
        let public_key = X25519PublicKey::from(key.0);
        let endpoint = device
            .read(async |device| device.peers().await)
            .await
            .into_iter()
            .find(|peer| peer.peer.public_key == public_key)
            .and_then(|peer| peer.peer.endpoint);
        let Some(endpoint) = endpoint else { return };
        let shim = self.left_shims.get(&key).copied();
        if shim.map(crate::direct_probe::canonical)
            == Some(crate::direct_probe::canonical(endpoint))
        {
            return;
        }
        self.prove_direct(key, endpoint, shim, answered).await;
        if let Some(proof) = self.proofs.get_mut(&key) {
            proof.set_recheck();
        }
    }

    /// Remove the relay endpoint override and restore `key` from the accepted configuration.
    /// Never re-inserts a peer that has since lost network access.
    /// # Errors
    /// Reports a stopped device or rejected device update.
    #[cfg(feature = "relay")]
    async fn restore_peer(&mut self, key: PublicKey) -> io::Result<()> {
        // This write decides the peer's path now; an earlier proof must not move it again.
        self.proofs.remove(&key);
        self.walks.abandon(key);
        if let Some(shim) = self.relayed.remove(&key) {
            self.left_shims.insert(key, shim);
        }
        let cleared_mtu = self.relay_mtus.contains_key(&key);
        let peers = self
            .config
            .as_ref()
            .and_then(|config| {
                installed_peers(config).find(|policy| {
                    crate::candidate_walks::active_peer_key(&policy.peer) == key
                        || policy.peer.key == key
                        || policy.peer.previous_key == Some(key)
                })
            })
            .map(|policy| peer_for_policy(policy, H::side_socket()))
            .transpose()?
            .unwrap_or_default();
        if !peers.is_empty() {
            self.device
                .as_ref()
                .ok_or(io::ErrorKind::NotConnected)?
                .write(async |device| device.add_or_update_peers(peers).await)
                .await
                .map_err(|_| io::Error::other("WireGuard relay peer could not be restored."))?;
        }
        if cleared_mtu {
            self.set_relay_route_mtu(key, None).await?;
        }
        Ok(())
    }

    /// Apply or clear a relayed peer's derived route or interface MTU override.
    ///
    /// Rolls back `self.relay_mtus` if applying the host route or interface MTU fails so a
    /// rejected override cannot poison subsequent snapshots.
    /// # Errors
    /// Reports an unknown peer or a failed route or utun MTU update.
    #[cfg(feature = "relay")]
    async fn set_relay_route_mtu(&mut self, key: PublicKey, mtu: Option<u16>) -> io::Result<()> {
        let Some(config) = self.config.as_ref() else {
            return if mtu.is_some() {
                Err(io::ErrorKind::NotFound.into())
            } else {
                self.relay_mtus.remove(&key);
                Ok(())
            };
        };
        let installed = installed_peers(config)
            .any(|policy| crate::candidate_walks::active_peer_key(&policy.peer) == key);
        if mtu.is_some() && !installed {
            return Err(io::ErrorKind::NotFound.into());
        }
        let previous = self.relay_mtus.get(&key).copied();
        match mtu {
            Some(mtu) => {
                self.relay_mtus.insert(key, mtu);
            }
            None => {
                self.relay_mtus.remove(&key);
            }
        }
        let effective = self.effective_budgets(config, &self.base_budgets);
        if let Err(error) = self.refresh_unchanged_mesh_mtus(effective).await {
            match previous {
                Some(mtu) => {
                    self.relay_mtus.insert(key, mtu);
                }
                None => {
                    self.relay_mtus.remove(&key);
                }
            }
            return Err(error);
        }
        self.publish_relay_mtus().await;
        Ok(())
    }
}

/// Count full peer replacements in the real-Mac session-preservation regression.
#[cfg(any(test, feature = "test-support"))]
pub static J472_REBUILDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Replace the complete peer inventory, discarding its previous session state.
async fn replace_peers<H: HostNet>(
    device: &GotaDevice<H>,
    peers: Vec<WireGuardPeer>,
) -> io::Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    J472_REBUILDS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    device.suspend().await;
    let result = async {
        device
            .clear_peers()
            .await
            .map_err(|_| io::Error::other("WireGuard peers could not be replaced."))?;
        if !device
            .add_peers(peers)
            .await
            .map_err(|_| io::Error::other("WireGuard peers could not be replaced."))?
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }
    .await;
    let resumed = device
        .resume()
        .await
        .map_err(|_| io::Error::other("WireGuard device could not resume."));
    result.and(resumed)
}

/// Restore the old peers and their interface MTU after a failed configuration transaction.
///
/// `mtu` is the MTU recorded for `config` when it was applied, so rollback starts no probes
/// on the packet runtime.
async fn rollback_device<H: HostNet>(
    device: &GotaDevice<H>,
    config: Option<&Config>,
    mtu: u16,
    utun: &H::Tunnel,
) {
    if let Some(config) = config {
        let _ = H::configure_interface(utun, Some(config), mtu).await;
        if let Ok(peers) = peers_for_config(config, H::side_socket()) {
            let _ = replace_peers::<H>(device, peers).await;
        }
    } else {
        let _ = H::clear_interface(utun).await;
        let _ = H::set_interface_mtu(utun, mtu);
    }
    H::set_packet_mtu(utun, mtu);
}

/// Run the mesh worker: apply queued commands one at a time, step candidate walks when one is
/// due, and reap finished handshake tasks. It stops cleanly when told to or when its queue
/// closes.
///
/// A walk reads the counters only after the reply to an apply has been sent, so a snapshot's
/// caller never waits on it. Between commands it also hands the device's confirmed endpoints to
/// the admission guard, as the Linux worker does (J736, #483): when the engine reports a change
/// and after a command that changes the peers, at most every 250 ms, and never on a timer, so
/// an idle node costs no wakeup for it (D81, #260 J1253).
///
/// Every walk reads its peers through `installed_peers`, the same filter
/// `peers_for_config` installs with, so a peer without network access is never walked.
///
/// The worker drives the platform's underlay listener for its tunnel. On an underlay change it invalidates cached
/// source addresses, then asks live sessions to announce the new source (D392, #260).
pub async fn run_worker<H: HostNet>(
    mut commands: UnboundedReceiver<WorkerCommand>,
    mut state: RuntimeState<H>,
) {
    let mut announcer = H::start_underlay(state.utun.as_ref().map(H::tunnel_name));
    let mut confirmed_scan = CoalescedSchedule::default();
    confirmed_scan.arm(Instant::now());
    let mut sleep = recovery::SleepWatch::start();
    let mut rounds = recovery::Rounds::new(Instant::now());
    let mut episodes = recovery::Episodes::default();
    let mut memory = recovery::RoundMemory::default();
    if H::recovers_peers() {
        episodes.start(std::time::SystemTime::now(), Instant::now());
    }
    #[cfg(feature = "relay")]
    let (recovered, _) = tokio::sync::watch::channel(recovery::Round::NONE);
    // Opening the underlay listener sends one initial notice; the first real change comes after.
    let mut opened = false;
    // A restored configuration may carry subnet routes and candidates; no session predates it.
    H::reconcile_networks(&mut state, None).await;
    state.refresh_walks(&BTreeMap::new()).await;
    loop {
        let next_walk = state.walks.next_due();
        let confirmed = state
            .device
            .as_ref()
            .map(|device| device.confirmed_endpoint_changes());
        tokio::select! {
            command = commands.recv() => {
                let Some(command) = command else {
                    break;
                };
                // A command that changes the peers or the device changes what the guard
                // should hold, whether or not any endpoint moved.
                if !confirmed_scan.is_armed()
                    && matches!(
                        command,
                        WorkerCommand::Apply { .. }
                            | WorkerCommand::ReplaceAuthority { .. }
                            | WorkerCommand::SetPrivateKey { .. }
                    )
                {
                    confirmed_scan.arm(Instant::now());
                }
                match command {
                    WorkerCommand::Apply {
                        config,
                        budgets,
                        reply,
                    } => {
                        let before = state.engine_addresses(&config).await;
                        let result = state.apply(*config, budgets, &before).await;
                        // Subnet routes follow the snapshot the device accepted (D197 M3), before
                        // the reply, so `mesh routes` right after it is current.
                        if result.is_ok() {
                            H::reconcile_networks(&mut state, None).await;
                        }
                        // The apply writes routes while the listener is outside the select.
                        if let Some(announcer) = announcer.as_mut() {
                            H::resync_underlay(announcer);
                        }
                        let applied = result.is_ok();
                        let _ = reply.send(result);
                        state.after_apply(applied, &before).await;
                    }
                    WorkerCommand::ReplaceAuthority {
                        config,
                        budgets,
                        reply,
                    } => {
                        let result = state.replace_authority(*config, budgets).await;
                        if result.is_ok() {
                            H::reconcile_networks(&mut state, None).await;
                        }
                        if let Some(announcer) = announcer.as_mut() {
                            H::resync_underlay(announcer);
                        }
                        let applied = result.is_ok();
                        let _ = reply.send(result);
                        if applied {
                            state.refresh_walks(&BTreeMap::new()).await;
                        }
                    }
                    WorkerCommand::SetPrivateKey { private_key, reply } => {
                        let result = state.set_private_key(private_key).await;
                        let _ = reply.send(result);
                    }
                    WorkerCommand::Counters(reply) => {
                        let counters = state.counters().await.unwrap_or_default();
                        let _ = reply.send(counters);
                    }
                    #[cfg(feature = "relay")]
                    WorkerCommand::PrepareHandshake {
                        key,
                        endpoint,
                        reply,
                    } => {
                        let result = state.prepare_handshake(key, endpoint).await;
                        let _ = reply.send(result);
                    }
                    #[cfg(feature = "relay")]
                    WorkerCommand::ForceHandshake {
                        key,
                        endpoint,
                        reply,
                    } => {
                        let result = state.force_handshake(key, endpoint).await;
                        let _ = reply.send(result);
                    }
                    #[cfg(feature = "relay")]
                    WorkerCommand::MoveDirect {
                        key,
                        endpoint,
                        moved,
                        answered,
                    } => {
                        let result = match state.move_direct(key, endpoint).await {
                            Ok(relay) => {
                                state.prove_direct(key, endpoint, relay, answered).await;
                                Ok(())
                            }
                            Err(error) => Err(error),
                        };
                        let _ = moved.send(result);
                    }
                    #[cfg(feature = "relay")]
                    WorkerCommand::Rehandshake { key, endpoint } => {
                        // Preparation can leave a fresh peer without an endpoint. Restore
                        // its shim before sending, unless a newer move took the peer off it.
                        if state.relayed.get(&key) == Some(&endpoint)
                            && state.set_endpoint(key, endpoint, true).await.is_ok()
                        {
                            state.rehandshake_all(vec![key]);
                        }
                    }
                    #[cfg(feature = "relay")]
                    WorkerCommand::RecheckDirect { key, answered } => {
                        state.recheck_direct(key, answered).await;
                    }
                    WorkerCommand::RecoveryReport(reply) => {
                        let _ = reply.send(episodes.report());
                    }
                    #[cfg(feature = "relay")]
                    WorkerCommand::Recoveries { reply } => {
                        let _ = reply.send(recovered.subscribe());
                    }
                    #[cfg(feature = "relay")]
                    WorkerCommand::RestorePeer { key, reply } => {
                        let result = state.restore_peer(key).await;
                        let _ = reply.send(result);
                    }
                    #[cfg(feature = "relay")]
                    WorkerCommand::SetRelayRouteMtu { key, mtu, reply } => {
                        let result = state.set_relay_route_mtu(key, mtu).await;
                        let _ = reply.send(result);
                    }
                    #[cfg(feature = "mesh-dns")]
                    WorkerCommand::RefreshDns(reply) => {
                        let result = state.refresh_dns();
                        if let Err(error) = &result {
                            tracing::warn!(
                                "mesh DNS host resolver integration could not be refreshed: {error}"
                            );
                        }
                        let _ = reply.send(result);
                    }
                    WorkerCommand::Stop(reply) => {
                        let result = state.stop().await;
                        let _ = reply.send(result);
                        return;
                    }
                    #[cfg(any(test, feature = "test-support"))]
                    WorkerCommand::Admission(reply) => {
                        let _ = reply.send(Arc::clone(&state.admission));
                    }
                }
            }
            () = confirmed_changed(confirmed), if !confirmed_scan.is_armed() => {
                confirmed_scan.arm(Instant::now());
            }
            () = confirmed_scan.wait() => {
                confirmed_scan.start();
                let endpoints = state.admit_confirmed_endpoints().await;
                memory.heard_from(endpoints.iter().map(|(key, _)| *key));
                if H::reconcile_networks(&mut state, Some(&endpoints)).await
                    && let Some(announcer) = announcer.as_mut()
                {
                    H::resync_underlay(announcer);
                }
                confirmed_scan.finish(Instant::now());
            }
            () = announcement_due::<H>(announcer.as_mut()) => {
                #[cfg(feature = "mesh-dns")]
                crate::upstream_dns::invalidate();
                if let Some(device) = &state.device
                    && let Some(sessions) = announce_underlay_on_route_event(
                        announcer.as_mut(),
                        || state.udp.underlay_changed(),
                        async || device.request_keepalives().await,
                    ).await
                {
                    tracing::debug!(sessions, "underlay changed; live sessions announce our endpoint");
                }
                let woke = sleep.check();
                if H::recovers_peers() && (std::mem::replace(&mut opened, true) || woke.is_some()) {
                    if let Some(slept) = woke {
                        tracing::info!(slept_secs = slept.as_secs(), "mesh: the host woke");
                    }
                    let now = Instant::now();
                    if woke.is_some() {
                        rounds.request(now, true);
                    } else if memory.peek_moved(recovery::default_source()) {
                        rounds.request_new_source(now);
                    } else {
                        rounds.request(now, false);
                    }
                    episodes.changed(woke.is_some(), std::time::SystemTime::now(), now);
                }
            }
            () = episodes.due() => {
                let counters = state.counters().await.unwrap_or_default();
                let handshakes = counters
                    .values()
                    .filter_map(crate::peer_stats::Counters::handshake_at);
                episodes.look(handshakes, Instant::now());
            }
            () = rounds.due() => {
                let mut round = rounds.begin(Instant::now(), std::time::SystemTime::now());
                let asked_count = state
                    .rehandshake_configured(round.number, round.silent_since, &mut memory)
                    .await;
                round.asked = Some(memory.asked());
                infraternal_plugin_api::log_line!(
                    "mesh recovery round={} wakes={} waited_ms={} asked={}",
                    round.number, round.wakes, round.waited_ms, asked_count
                );
                #[cfg(feature = "relay")]
                recovered.send_replace(round);
            }
            () = crate::candidate_walks::walk_due(next_walk), if next_walk.is_some() => {
                state.step_walks().await;
            }
            // Reap finished handshake tasks; their result shows in the peer counters.
            Some(_) = state.handshakes.join_next(), if !state.handshakes.is_empty() => {}
        }
    }
    let _ = state.stop().await;
}

/// Handle a coalesced route event when the connected-send listener is active.
///
/// No listener means the event cannot invalidate cached sources or request keepalives. With a
/// listener, invalidate sources before asking live sessions to announce their new endpoint.
pub async fn announce_underlay_on_route_event<T>(
    announcer: Option<&mut T>,
    invalidate_sources: impl FnOnce(),
    request_keepalives: impl AsyncFnOnce() -> usize,
) -> Option<usize> {
    announcer?;
    Some(announce_underlay(invalidate_sources, request_keepalives).await)
}

/// Wait for the listener's next announcement. With no utun, this branch stays pending.
async fn announcement_due<H: HostNet>(announcer: Option<&mut H::Underlay>) {
    match announcer {
        Some(announcer) => H::underlay_due(announcer).await,
        None => std::future::pending().await,
    }
}

/// Invalidate every cached source before walking the live sessions for keepalives (#260).
/// The walk may find no eligible session, and its keepalive sends can only invalidate the
/// endpoints they use. A busy peer must be able to reconnect on its next data send either way.
pub async fn announce_underlay(
    invalidate_sources: impl FnOnce(),
    request_keepalives: impl AsyncFnOnce() -> usize,
) -> usize {
    invalidate_sources();
    request_keepalives().await
}

/// The worker's recovery round with real handshake packets.
#[cfg(all(test, feature = "relay"))]
mod recovery_worker_tests;

#[cfg(all(test, feature = "relay"))]
mod relay_tests {
    //! Regression tests for portable relay bookkeeping, key-rotation overlap, responder resets,
    //! authority replacement, and relay MTU rollback (#639).
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::engine::utun::{UtunRx, UtunTx};
    use crate::{
        dataplane::{Config, DefaultPolicy, Peer, PeerNetworks, PeerPolicy},
        policy::{
            model::{Addresses, NodeId, PublicKey},
            rules::TrafficPolicy,
        },
    };
    #[cfg(feature = "mesh-dns")]
    use std::net::Ipv6Addr;
    use std::{
        cell::RefCell,
        collections::VecDeque,
        net::Ipv4Addr,
        os::{fd::OwnedFd, unix::net::UnixDatagram},
        sync::atomic::{AtomicBool, Ordering},
    };
    use tokio::{io::unix::AsyncFd, sync::watch};

    /// Controls injected host route failures in `TestHost::route`.
    static FAIL_ROUTE_CHANGE: AtomicBool = AtomicBool::new(false);

    /// Minimal in-process tunnel backed by a non-blocking Unix datagram socket pair.
    #[derive(Clone)]
    pub(super) struct TestTunnel {
        fd: Arc<AsyncFd<OwnedFd>>,
        /// The test's end of the tunnel, used to inject packets.
        peer_fd: Arc<OwnedFd>,
        mtu: Arc<watch::Sender<u16>>,
        filter: Arc<PacketFilter>,
        /// Simulate the unprivileged adapter's root helper being offline.
        helper_offline: Arc<AtomicBool>,
    }

    thread_local! {
        /// Underlay listeners for the next workers started on this thread, oldest first.
        pub(super) static UNDERLAY: RefCell<VecDeque<mpsc::UnboundedReceiver<()>>> =
            const { RefCell::new(VecDeque::new()) };
    }

    /// Mock `HostNet` for testing `RuntimeState` relay bookkeeping without OS utun/route calls.
    pub(super) struct TestHost;

    impl HostNet for TestHost {
        type OpenTunnel = ();
        type Tunnel = TestTunnel;
        type NetworkStatus = ();
        type Underlay = mpsc::UnboundedReceiver<()>;
        #[cfg(feature = "mesh-dns")]
        type Resolver = ();
        #[cfg(feature = "mesh-dns")]
        type DnsIntegration = usize;

        fn register((): Self::OpenTunnel, filter: Arc<PacketFilter>) -> io::Result<Self::Tunnel> {
            let (a, b) = UnixDatagram::pair()?;
            a.set_nonblocking(true)?;
            b.set_nonblocking(true)?;
            #[allow(deprecated)]
            let fd = Arc::new(AsyncFd::new(OwnedFd::from(a))?);
            let (mtu, _) = watch::channel(crate::mesh_mtu::IPV6_MINIMUM_MTU);
            Ok(TestTunnel {
                fd,
                peer_fd: Arc::new(OwnedFd::from(b)),
                mtu: Arc::new(mtu),
                filter,
                helper_offline: Arc::new(AtomicBool::new(false)),
            })
        }

        fn tunnel_name(_utun: &Self::Tunnel) -> &'static str {
            "utun99"
        }

        type PacketTx = UtunTx;
        type PacketRx = UtunRx;

        fn packet_pair(utun: &Self::Tunnel) -> io::Result<(UtunTx, UtunRx)> {
            let tx = UtunTx::new(
                Arc::clone(&utun.fd),
                utun.mtu.subscribe().into(),
                Arc::clone(&utun.filter),
            );
            #[cfg(feature = "mesh-dns")]
            let rx = UtunRx::new(
                Arc::clone(&utun.fd),
                utun.mtu.subscribe().into(),
                Arc::clone(&utun.filter),
                Arc::default(),
            );
            #[cfg(not(feature = "mesh-dns"))]
            let rx = UtunRx::new(
                Arc::clone(&utun.fd),
                utun.mtu.subscribe().into(),
                Arc::clone(&utun.filter),
            );
            Ok((tx, rx))
        }

        fn set_packet_mtu(utun: &Self::Tunnel, mtu: u16) {
            let _ = utun.mtu.send(mtu);
        }

        fn filter(utun: &Self::Tunnel) -> &PacketFilter {
            &utun.filter
        }

        fn connected_udp() -> bool {
            false
        }

        fn side_socket() -> bool {
            true
        }

        fn route_addresses(config: &Config) -> BTreeSet<IpAddr> {
            installed_peers(config)
                .flat_map(|policy| policy.peer.routed_addresses())
                .collect()
        }

        fn start_underlay(_tunnel_name: Option<&str>) -> Option<Self::Underlay> {
            UNDERLAY.with(|queue| queue.borrow_mut().pop_front())
        }

        async fn underlay_due(listener: &mut Self::Underlay) {
            if listener.recv().await.is_none() {
                std::future::pending::<()>().await;
            }
        }

        fn resync_underlay(_listener: &mut Self::Underlay) {}

        fn recovers_peers() -> bool {
            true
        }

        fn reconcile_networks<'a>(
            _state: &'a mut RuntimeState<Self>,
            _confirmed: Option<&'a [(PublicKey, SocketAddr)]>,
        ) -> impl Future<Output = bool> + Send + 'a {
            std::future::ready(false)
        }

        fn remove_networks(_state: &mut RuntimeState<Self>) {}

        #[cfg(feature = "mesh-dns")]
        fn publish_dns(_resolver: &Self::Resolver, _records: crate::dns::Records) {}

        #[cfg(feature = "mesh-dns")]
        fn stop_dns(
            _integration: &mut Self::DnsIntegration,
            _resolver: &mut Option<Self::Resolver>,
        ) -> io::Result<()> {
            Ok(())
        }

        fn configure_interface<'a>(
            _utun: &'a Self::Tunnel,
            _config: Option<&'a Config>,
            _mtu: u16,
        ) -> impl Future<Output = io::Result<()>> + Send + 'a {
            std::future::ready(Ok(()))
        }

        fn set_interface_mtu(utun: &Self::Tunnel, _mtu: u16) -> io::Result<()> {
            if utun.helper_offline.load(Ordering::Relaxed) {
                Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "root helper unavailable",
                ))
            } else {
                Ok(())
            }
        }

        fn route(
            _interface: &str,
            address: IpAddr,
            operation: &str,
            _mtu: Option<u16>,
        ) -> io::Result<()> {
            if operation == "change"
                && address == IpAddr::V4(Ipv4Addr::new(10, 254, 0, 6))
                && FAIL_ROUTE_CHANGE.load(Ordering::SeqCst)
            {
                return Err(io::Error::other("injected route change failure"));
            }
            Ok(())
        }

        fn remove_routes(_interface: &str, _routes: &BTreeSet<IpAddr>) -> io::Result<()> {
            Ok(())
        }

        fn probe_paths(config: Option<&Config>) -> PathBudgets {
            let mut route_mtus = BTreeMap::new();
            if let Some(config) = config {
                for addr in Self::route_addresses(config) {
                    route_mtus.insert(addr, 1408);
                }
            }
            PathBudgets {
                route_mtus,
                interface_mtu: 1408,
            }
        }

        #[cfg(feature = "mesh-dns")]
        fn bind_dns(_config: &Config) -> io::Result<Self::Resolver> {
            Ok(())
        }

        #[cfg(feature = "mesh-dns")]
        fn configure_dns(
            integration: &mut Self::DnsIntegration,
            _utun: &Self::Tunnel,
            _records: &crate::dns::Records,
            _address: Ipv6Addr,
        ) -> io::Result<()> {
            *integration += 1;
            Ok(())
        }

        #[cfg(feature = "mesh-dns")]
        fn clear_dns() -> io::Result<()> {
            Ok(())
        }
    }

    /// Derive a deterministic `WireGuard` public key from `byte`.
    pub(super) fn key(byte: u8) -> PublicKey {
        let secret = StaticSecret::from([byte; 32]);
        PublicKey(*X25519PublicKey::from(&secret).as_bytes())
    }

    /// Build a single-peer mesh snapshot for `RuntimeState` relay tests.
    pub(super) fn test_config(peer: Peer, version: u64, epoch: Option<&str>) -> Config {
        Config {
            version,
            authority_epoch: epoch.map(str::to_owned),
            rotation_operation: None,
            node: NodeId(1),
            server: None,
            local_key: None,
            #[cfg(feature = "mesh-dns")]
            name: None,
            #[cfg(feature = "mesh-dns")]
            dns_suffix: "internal".to_owned(),
            addresses: Addresses {
                ipv4: Ipv4Addr::new(10, 254, 0, 1),
                ipv6: "fd01::1".parse().unwrap(),
            },
            default_policy: DefaultPolicy::Deny,
            exposure: None,
            peers: BTreeMap::from([(
                NodeId(2),
                PeerPolicy {
                    peer,
                    inbound: TrafficPolicy::All,
                    outbound: TrafficPolicy::All,
                    access_ssh: None,
                    networks: PeerNetworks::default(),
                },
            )]),
            #[cfg(feature = "mesh-dns")]
            peer_names: BTreeMap::new(),
        }
    }

    /// Start an in-process `RuntimeState<TestHost>` with `config` installed.
    async fn start_runtime(config: Config) -> RuntimeState<TestHost> {
        start_runtime_as(99, config).await
    }

    /// [`start_runtime`] for the node whose private key is `byte` repeated.
    pub(super) async fn start_runtime_as(byte: u8, config: Config) -> RuntimeState<TestHost> {
        let secret = StaticSecret::from([byte; 32]);
        let filter = Arc::new(PacketFilter::new(&config, MeshProxyIngress::default()).unwrap());
        let utun = TestHost::register((), filter).unwrap();
        let (factory, port) = bind_udp(
            crate::listen_port::Request {
                port: 0,
                allow_fallback: true,
            },
            secret.clone(),
            false,
        )
        .await
        .unwrap();
        let admission = Arc::clone(&factory.admission);
        let udp = factory.send.clone();
        let peers = peers_for_config(&config, TestHost::side_socket()).unwrap();
        let keys = installed_keys(&peers);
        admission.write().await.install(keys, &peers);
        let (tx, rx) = TestHost::packet_pair(&utun).expect("packet pair");
        let device = DeviceBuilder::new()
            .with_udp(factory)
            .with_private_key(secret)
            .with_listen_port(port)
            .with_side_socket(TestHost::side_socket())
            .with_ip_pair(tx, rx)
            .with_peers(peers)
            .build()
            .await
            .unwrap();
        let budgets = TestHost::probe_paths(Some(&config));
        let routes = TestHost::route_addresses(&config);
        RuntimeState {
            udp,
            utun: Some(utun),
            device: Some(Arc::new(device)),
            handshakes: tokio::task::JoinSet::new(),
            walks: crate::candidate_walks::Walks::default(),
            relayed: BTreeMap::new(),
            left_shims: BTreeMap::new(),
            #[cfg(feature = "relay")]
            proofs: BTreeMap::new(),
            relay_mtus: BTreeMap::new(),
            base_budgets: budgets.clone(),
            config: Some(config),
            routes,
            route_mtus: budgets.route_mtus,
            networks: BTreeMap::new(),
            subnet_exceptions: BTreeSet::new(),
            admitted_networks: BTreeSet::new(),
            network_status: (),
            interface_mtu: budgets.interface_mtu,
            port,
            admission,
            confirmed_feed: ConfirmedEndpointFeed::default(),
            #[cfg(feature = "mesh-dns")]
            dns_resolver: Some(()),
            #[cfg(feature = "mesh-dns")]
            dns_integration: 0,
        }
    }

    /// Make a valid IPv4 UDP frame for the fixture utun. The sizes exercise both send lanes.
    fn relay_test_frame(size: u16) -> Vec<u8> {
        let mut frame = vec![0; usize::from(size) + 4];
        frame[..4].copy_from_slice(&2_u32.to_be_bytes());
        let packet = &mut frame[4..];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&size.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 254, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 254, 0, 2]);
        packet[20..22].copy_from_slice(&40_000_u16.to_be_bytes());
        packet[22..24].copy_from_slice(&8_000_u16.to_be_bytes());
        packet[24..26].copy_from_slice(&(size - 20).to_be_bytes());
        frame
    }

    /// The connected relay shim takes only the main port. A small packet after bulk must
    /// reach it immediately, even for a peer that negotiated the side socket on direct paths.
    #[tokio::test]
    async fn relay_shim_receives_each_bulk_and_reply_pair_in_order() {
        use gotatun::{
            noise::{Tunn, TunnResult, index_table::IndexTable, rate_limiter::RateLimiter},
            packet::Packet,
        };
        use std::time::Duration;
        use tokio::net::{UdpSocket, UnixDatagram as AsyncUnixDatagram};

        let peer_key = key(7);
        let peer = Peer {
            key: peer_key,
            previous_key: None,
            previous_active: false,
            addresses: Addresses {
                ipv4: Ipv4Addr::new(10, 254, 0, 2),
                ipv6: "fd01::2".parse().unwrap(),
            },
            endpoint: None,
            candidates: Vec::new(),
            ipv4_only: false,
            side_port: true,
        };
        let mut state = start_runtime(test_config(peer, 1, Some("epoch-1"))).await;
        let shim = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        shim.connect((Ipv4Addr::LOCALHOST, state.port))
            .await
            .unwrap();
        state
            .prepare_handshake(peer_key, shim.local_addr().unwrap())
            .await
            .unwrap();
        let secret = StaticSecret::from([7; 32]);
        let public = X25519PublicKey::from(&secret);
        let mut remote = Tunn::new(
            secret,
            X25519PublicKey::from(&StaticSecret::from([99; 32])),
            None,
            None,
            IndexTable::from_os_rng(),
            Arc::new(RateLimiter::new(&public, 100)),
        );
        let init = remote
            .format_handshake_initiation(false)
            .unwrap()
            .into_bytes();
        shim.send(init.as_ref()).await.unwrap();
        let mut received = [0; 1500];
        let size = tokio::time::timeout(Duration::from_secs(2), shim.recv(&mut received))
            .await
            .expect("the connected shim receives the handshake")
            .unwrap();
        let response = Packet::from_bytes(bytes::BytesMut::from(&received[..size]))
            .try_into_wg()
            .unwrap();
        let TunnResult::WriteToNetwork(finish) = remote.handle_incoming_packet(response) else {
            panic!("the fixture must complete its WireGuard session");
        };
        shim.send(Packet::from(finish).into_bytes().as_ref())
            .await
            .unwrap();

        let tunnel = state.utun.as_ref().unwrap();
        let input =
            AsyncUnixDatagram::from_std(UnixDatagram::from(tunnel.peer_fd.try_clone().unwrap()))
                .unwrap();
        let bulk = relay_test_frame(304);
        let reply = relay_test_frame(80);
        for pair in 0..1_000 {
            input.send(&bulk).await.unwrap();
            let size = tokio::time::timeout(Duration::from_secs(1), shim.recv(&mut received))
                .await
                .expect("the large packet reaches the relay shim")
                .unwrap();
            assert_eq!(size, 336, "pair {pair} arrives with the large packet first");
            let first = u64::from_le_bytes(received[8..16].try_into().unwrap());
            // sleep: Exercise the original one-millisecond gap between the header and body.
            tokio::time::sleep(Duration::from_millis(1)).await;
            input.send(&reply).await.unwrap();
            let size = tokio::time::timeout(Duration::from_secs(1), shim.recv(&mut received))
                .await
                .expect("the small packet reaches the same shim without a retransmit")
                .unwrap();
            assert_eq!(
                size, 112,
                "pair {pair} arrives with the small packet second"
            );
            let second = u64::from_le_bytes(received[8..16].try_into().unwrap());
            assert_eq!(
                second,
                first + 1,
                "the relay receives both counters in order"
            );
        }
        state.restore_peer(peer_key).await.unwrap();
        let restored = state
            .device
            .as_ref()
            .unwrap()
            .read(async |reader| reader.peers().await)
            .await;
        assert_eq!(
            restored[0].peer.side_port,
            Some(true),
            "restoring the direct peer restores its negotiated side socket"
        );
        state.stop().await.unwrap();
    }

    /// A passive direct peer has no endpoint yet, but a fresh snapshot must retain its
    /// negotiated side socket. Only the relay handshake callbacks suppress that setting.
    #[tokio::test]
    async fn passive_direct_peer_keeps_its_negotiated_side_socket() {
        let peer = Peer {
            key: key(8),
            previous_key: None,
            previous_active: false,
            addresses: Addresses {
                ipv4: Ipv4Addr::new(10, 254, 0, 2),
                ipv6: "fd01::2".parse().unwrap(),
            },
            endpoint: None,
            candidates: Vec::new(),
            ipv4_only: false,
            side_port: true,
        };
        let mut state = start_runtime(test_config(peer.clone(), 1, Some("epoch-1"))).await;
        let mut changed = peer;
        changed.ipv4_only = true;
        let next = test_config(changed, 2, Some("epoch-1"));
        let budgets = TestHost::probe_paths(Some(&next));
        let before = state.engine_addresses(&next).await;
        state.apply(next, budgets, &before).await.unwrap();

        assert!(state.relayed.is_empty());
        let peers = state
            .device
            .as_ref()
            .unwrap()
            .read(async |reader| reader.peers().await)
            .await;
        assert_eq!(peers[0].peer.endpoint, None);
        assert_eq!(peers[0].peer.side_port, Some(true));
        state.stop().await.unwrap();
    }

    /// Key overlap (`previous_active == true`) routes relay operations to `active_peer_key`
    /// (`previous_key`), and a failed `set_endpoint` never pollutes `self.relayed`.
    #[tokio::test]
    async fn key_overlap_and_failed_set_endpoint_keep_relayed_clean() {
        let k_old = key(2);
        let k_new = key(3);
        let direct: SocketAddr = "198.51.100.2:51820".parse().unwrap();
        let shim: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let peer = Peer {
            key: k_new,
            previous_key: Some(k_old),
            previous_active: true,
            addresses: Addresses {
                ipv4: Ipv4Addr::new(10, 254, 0, 2),
                ipv6: "fd01::2".parse().unwrap(),
            },
            endpoint: Some(direct),
            candidates: Vec::new(),
            ipv4_only: false,
            side_port: false,
        };
        let mut state = start_runtime(test_config(peer, 1, Some("epoch-1"))).await;

        // Passing the inactive new key fails and must not pollute self.relayed.
        assert!(state.force_handshake(k_new, shim).await.is_err());
        assert!(!state.relayed.contains_key(&k_new));

        // Passing an endpoint inside self.routes fails set_endpoint and must not pollute self.relayed.
        let inside_mesh: SocketAddr = "10.254.0.2:41234".parse().unwrap();
        assert!(state.force_handshake(k_old, inside_mesh).await.is_err());
        assert!(!state.relayed.contains_key(&k_old));

        // Passing the active key succeeds and records only k_old.
        state.force_handshake(k_old, shim).await.unwrap();
        assert_eq!(state.relayed.get(&k_old), Some(&shim));

        // restore_peer clears both self.relayed and self.relay_mtus.
        state.set_relay_route_mtu(k_old, Some(1328)).await.unwrap();
        assert_eq!(state.relay_mtus.get(&k_old), Some(&1328));
        state.restore_peer(k_old).await.unwrap();
        assert!(!state.relayed.contains_key(&k_old));
        assert!(!state.relay_mtus.contains_key(&k_old));

        let _ = state.stop().await;
    }

    /// `replace_authority` clears stale `self.relayed` and `self.relay_mtus`, and a responder
    /// reset to `endpoint = None` by `prepare_handshake` stays `None` across a peer update.
    #[tokio::test]
    async fn replace_authority_clears_relayed_and_responder_reset_survives_apply() {
        let k = key(4);
        let direct: SocketAddr = "198.51.100.4:51820".parse().unwrap();
        let direct2: SocketAddr = "198.51.100.5:51820".parse().unwrap();
        let shim: SocketAddr = "127.0.0.1:41235".parse().unwrap();
        let peer1 = Peer {
            key: k,
            previous_key: None,
            previous_active: false,
            addresses: Addresses {
                ipv4: Ipv4Addr::new(10, 254, 0, 4),
                ipv6: "fd01::4".parse().unwrap(),
            },
            endpoint: Some(direct),
            candidates: Vec::new(),
            ipv4_only: false,
            side_port: false,
        };
        let mut state = start_runtime(test_config(peer1.clone(), 1, Some("epoch-1"))).await;

        // Responder with no session gets endpoint cleared to None by prepare_handshake.
        state.prepare_handshake(k, shim).await.unwrap();
        assert_eq!(state.relayed.get(&k), Some(&shim));

        // A snapshot update before the initiator's handshake must NOT revert endpoint to direct2.
        let mut peer2 = peer1.clone();
        peer2.endpoint = Some(direct2);
        let cfg2 = test_config(peer2, 2, Some("epoch-1"));
        let budgets2 = TestHost::probe_paths(Some(&cfg2));
        let before2 = state.engine_addresses(&cfg2).await;
        state.apply(cfg2, budgets2, &before2).await.unwrap();
        let engine_after = state
            .device
            .as_ref()
            .unwrap()
            .read(async |read| read.peers().await)
            .await;
        let active_ep = engine_after
            .iter()
            .find(|p| p.peer.public_key.as_bytes() == &k.0)
            .and_then(|p| p.peer.endpoint);
        assert_eq!(
            active_ep, None,
            "responder reset by prepare_handshake must stay endpoint-less across configure"
        );

        // Authority replacement clears relayed endpoints and relay MTU overrides.
        state.set_relay_route_mtu(k, Some(1328)).await.unwrap();
        let cfg3 = test_config(peer1, 1, Some("epoch-2"));
        let budgets3 = TestHost::probe_paths(Some(&cfg3));
        state.replace_authority(cfg3, budgets3).await.unwrap();
        assert!(state.relayed.is_empty());
        assert!(state.relay_mtus.is_empty());

        let _ = state.stop().await;
    }

    /// `set_relay_route_mtu` rejects unknown peers and rolls back `self.relay_mtus` when the
    /// host route/MTU update fails.
    #[tokio::test]
    async fn set_relay_route_mtu_rejects_unknown_and_rolls_back_on_failure() {
        let k = key(6);
        let unknown = key(7);
        let peer = Peer {
            key: k,
            previous_key: None,
            previous_active: false,
            addresses: Addresses {
                ipv4: Ipv4Addr::new(10, 254, 0, 6),
                ipv6: "fd01::6".parse().unwrap(),
            },
            endpoint: Some("198.51.100.6:51820".parse().unwrap()),
            candidates: Vec::new(),
            ipv4_only: false,
            side_port: false,
        };
        let mut state = start_runtime(test_config(peer, 1, None)).await;

        assert_eq!(
            state
                .set_relay_route_mtu(unknown, Some(1328))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        assert!(!state.relay_mtus.contains_key(&unknown));

        FAIL_ROUTE_CHANGE.store(true, Ordering::SeqCst);
        let failed = state.set_relay_route_mtu(k, Some(1328)).await;
        FAIL_ROUTE_CHANGE.store(false, Ordering::SeqCst);
        assert!(failed.is_err());
        assert!(
            !state.relay_mtus.contains_key(&k),
            "failed MTU update must roll back self.relay_mtus"
        );

        let _ = state.stop().await;
    }

    /// User mode needs local PMTU feedback even when its route helper cannot be reached.
    #[tokio::test]
    async fn relay_pmtu_works_without_the_macos_route_helper() {
        let peer_key = key(8);
        let peer = Peer {
            key: peer_key,
            previous_key: None,
            previous_active: false,
            addresses: Addresses {
                ipv4: Ipv4Addr::new(10, 254, 0, 8),
                ipv6: "fd01::8".parse().unwrap(),
            },
            endpoint: None,
            candidates: Vec::new(),
            ipv4_only: false,
            side_port: false,
        };
        let mut state = start_runtime(test_config(peer, 1, None)).await;
        // User mode uses a mesh prefix route and the same interface MTU across the switch.
        state.routes.clear();
        state.base_budgets.interface_mtu = 1280;
        state.interface_mtu = 1280;
        state
            .utun
            .as_ref()
            .unwrap()
            .helper_offline
            .store(true, Ordering::Relaxed);
        state
            .set_relay_route_mtu(peer_key, Some(1104))
            .await
            .expect("a route-only change must not need to set the interface MTU");
        let mut outgoing = [0_u8; 1260];
        outgoing[0] = 0x45;
        outgoing[16..20].copy_from_slice(&[10, 254, 0, 8]);
        let filter = TestHost::filter(state.utun.as_ref().unwrap());
        assert_eq!(filter.oversized_relay_packet(&outgoing), Some(1104));
        assert_eq!(state.interface_mtu, 1280);
        let _ = state.stop().await;
    }

    /// Refreshing host DNS re-invokes `H::configure_dns` for the active snapshot so relay list
    /// changes update macOS `/etc/resolver` without waiting for a new mesh config (#580).
    #[cfg(feature = "mesh-dns")]
    #[tokio::test]
    async fn refresh_dns_reapplies_host_dns_for_active_snapshot() {
        let peer_key = [11_u8; 32];
        let peer = Peer {
            key: infraternal_mesh::model::PublicKey(peer_key),
            previous_key: None,
            previous_active: false,
            addresses: Addresses {
                ipv4: Ipv4Addr::new(10, 254, 0, 8),
                ipv6: "fd01::8".parse().unwrap(),
            },
            endpoint: None,
            candidates: Vec::new(),
            ipv4_only: false,
            side_port: false,
        };
        let mut state = start_runtime(test_config(peer, 1, None)).await;
        assert_eq!(state.dns_integration, 0);
        state.refresh_dns().expect("refresh host DNS");
        assert_eq!(state.dns_integration, 1);
        state.config = None;
        state.refresh_dns().expect("no-op without config");
        assert_eq!(state.dns_integration, 1);
        let _ = state.stop().await;
    }

    /// `WorkerCommand::Rehandshake` sends a fresh `WireGuard` handshake initiation to the peer's
    /// relay shim, both after a fresh preparation and over an unanswered initiation.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_rehandshaker_sends_a_fresh_initiation_over_one_in_flight() {
        use std::time::Duration;
        use tokio::net::UdpSocket;

        let peer_key = key(9);
        let shim = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let shim_addr = shim.local_addr().unwrap();
        let peer = Peer {
            key: peer_key,
            previous_key: None,
            previous_active: false,
            addresses: Addresses {
                ipv4: Ipv4Addr::new(10, 254, 0, 9),
                ipv6: "fd01::9".parse().unwrap(),
            },
            endpoint: Some(shim_addr),
            candidates: Vec::new(),
            ipv4_only: false,
            side_port: false,
        };
        let state = start_runtime(test_config(peer, 1, None)).await;
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(run_worker::<TestHost>(rx, state));

        let (reply, result) = sync::sync_channel(1);
        tx.send(WorkerCommand::PrepareHandshake {
            key: peer_key,
            endpoint: shim_addr,
            reply,
        })
        .unwrap();
        result.recv().unwrap().unwrap();
        tx.send(WorkerCommand::Rehandshake {
            key: peer_key,
            endpoint: shim_addr,
        })
        .unwrap();

        let mut buf = [0_u8; 256];
        let first = tokio::time::timeout(Duration::from_secs(2), shim.recv(&mut buf))
            .await
            .expect("first handshake initiation must arrive")
            .unwrap();
        assert_eq!(first, 148, "WireGuard handshake initiation is 148 bytes");
        assert_eq!(buf[0], 1, "type 1 is handshake initiation");

        // While the first initiation is still unanswered (the engine's own retry is >= 5 s),
        // Rehandshake must send a second initiation immediately.
        tx.send(WorkerCommand::Rehandshake {
            key: peer_key,
            endpoint: shim_addr,
        })
        .unwrap();
        let second = tokio::time::timeout(Duration::from_secs(1), shim.recv(&mut buf))
            .await
            .expect("Rehandshake must send a fresh initiation before the 5 s retry timer")
            .unwrap();
        assert_eq!(second, 148, "second initiation must be 148 bytes");
        assert_eq!(buf[0], 1, "type 1 is handshake initiation");

        let (reply, stopped) = sync::sync_channel(1);
        tx.send(WorkerCommand::Stop(reply)).unwrap();
        let _ = stopped.recv();
        let _ = task.await;
    }

    /// Two paths to one peer, and that peer's half of the handshake with the node of
    /// [`start_runtime`].
    struct TwoPaths {
        /// The socket that stands for the relay shim.
        relay: tokio::net::UdpSocket,
        /// The peer's direct socket.
        direct: tokio::net::UdpSocket,
        /// The address of `relay`.
        relay_addr: SocketAddr,
        /// The address of `direct`.
        direct_addr: SocketAddr,
        /// The peer's handshakes.
        tunnel: gotatun::noise::Tunn,
        /// The peer's key.
        key: PublicKey,
        /// The engine under test.
        state: RuntimeState<TestHost>,
    }

    /// Start the engine with one peer that is reached on two loopback sockets.
    async fn two_paths() -> TwoPaths {
        use gotatun::noise::{Tunn, index_table::IndexTable, rate_limiter::RateLimiter};
        use tokio::net::UdpSocket;

        let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let direct = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let direct_addr = direct.local_addr().unwrap();
        // The private key that `start_runtime` gives the node.
        let node_secret = StaticSecret::from([99; 32]);
        let peer_secret = StaticSecret::from([9; 32]);
        let peer_public = X25519PublicKey::from(&peer_secret);
        let peer_key = PublicKey(*peer_public.as_bytes());
        let tunnel = Tunn::new(
            peer_secret,
            X25519PublicKey::from(&node_secret),
            None,
            None,
            IndexTable::from_os_rng(),
            Arc::new(RateLimiter::new(&peer_public, 100)),
        );
        let peer = Peer {
            key: peer_key,
            previous_key: None,
            previous_active: false,
            addresses: Addresses {
                ipv4: Ipv4Addr::new(10, 254, 0, 9),
                ipv6: "fd01::9".parse().unwrap(),
            },
            endpoint: None,
            candidates: Vec::new(),
            ipv4_only: false,
            side_port: false,
        };
        let state = start_runtime(test_config(peer, 1, None)).await;
        TwoPaths {
            relay,
            direct,
            relay_addr,
            direct_addr,
            tunnel,
            key: peer_key,
            state,
        }
    }

    /// Answer the next initiation at `path`; returns the reply and the engine's address.
    async fn answer_initiation(
        path: &tokio::net::UdpSocket,
        peer: &mut gotatun::noise::Tunn,
    ) -> (Vec<u8>, SocketAddr) {
        use gotatun::{
            noise::TunnResult,
            packet::{Packet, WgKind},
        };
        use std::time::Duration;

        let mut buffer = [0_u8; 256];
        let (len, from) = tokio::time::timeout(Duration::from_secs(3), path.recv_from(&mut buffer))
            .await
            .expect("an initiation must arrive")
            .unwrap();
        let packet = Packet::copy_from(&buffer[..len])
            .try_into_wg()
            .expect("WireGuard initiation");
        let TunnResult::WriteToNetwork(WgKind::HandshakeResp(reply)) =
            peer.handle_incoming_packet(packet)
        else {
            panic!("the peer must answer the initiation");
        };
        (reply.into_bytes().to_vec(), from)
    }

    /// The Apple worker proves a direct move on a real engine: the reply to the earlier relay
    /// initiation does not count from either path, and the direct reply does (#580).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_direct_proof_refuses_an_old_relay_reply() {
        use std::time::Duration;

        let TwoPaths {
            relay,
            direct,
            relay_addr,
            direct_addr,
            mut tunnel,
            key: peer_key,
            mut state,
        } = two_paths().await;
        state.force_handshake(peer_key, relay_addr).await.unwrap();
        let (old, engine) = answer_initiation(&relay, &mut tunnel).await;
        let left = state.move_direct(peer_key, direct_addr).await.unwrap();
        assert_eq!(left, Some(relay_addr));
        let (answered, mut proof) = tokio::sync::oneshot::channel();
        state
            .prove_direct(peer_key, direct_addr, left, answered)
            .await;
        let _ = answer_initiation(&direct, &mut tunnel).await;
        let (reply, _) = answer_initiation(&direct, &mut tunnel).await;
        for (path, packet) in [(&relay, &old), (&direct, &old), (&relay, &reply)] {
            path.send_to(packet, engine).await.unwrap();
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(250), &mut proof)
                .await
                .is_err(),
            "an old relay reply must leave the direct proof pending"
        );
        direct.send_to(&reply, engine).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(3), proof)
                .await
                .expect("the direct reply ends the proof")
                .unwrap()
        );
        let _ = state.stop().await;
    }

    /// A recheck of the direct path counts only an answer from the endpoint the engine uses: not
    /// one through the shim the peer left, and not one from another address. A peer whose
    /// endpoint is that shim has no direct path to prove (#580).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_recheck_direct_requires_the_direct_endpoint() {
        use std::time::Duration;

        let mut paths = two_paths().await;
        let elsewhere = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        paths
            .state
            .force_handshake(paths.key, paths.relay_addr)
            .await
            .unwrap();
        let (_, engine) = answer_initiation(&paths.relay, &mut paths.tunnel).await;
        paths
            .state
            .move_direct(paths.key, paths.direct_addr)
            .await
            .unwrap();

        let (answered, first) = tokio::sync::oneshot::channel();
        paths.state.recheck_direct(paths.key, answered).await;
        let _ = answer_initiation(&paths.direct, &mut paths.tunnel).await;
        let _ = answer_initiation(&paths.direct, &mut paths.tunnel).await;
        // A second change replaces the running recheck, whose caller no longer waits.
        let (answered, mut recheck) = tokio::sync::oneshot::channel();
        paths.state.recheck_direct(paths.key, answered).await;
        assert!(first.await.is_err(), "the replaced recheck has no result");
        let _ = answer_initiation(&paths.direct, &mut paths.tunnel).await;
        let (reply, _) = answer_initiation(&paths.direct, &mut paths.tunnel).await;
        // Through the shim: held. From elsewhere: the engine takes it, the recheck does not.
        for path in [&paths.relay, &elsewhere] {
            path.send_to(&reply, engine).await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut recheck)
                    .await
                    .is_err(),
                "an answer that did not come from the direct endpoint proved it"
            );
        }
        // It asks the direct endpoint once more (one initiation per retry), and that answer counts.
        let (reply, _) = answer_initiation(&paths.direct, &mut paths.tunnel).await;
        paths.direct.send_to(&reply, engine).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(3), recheck)
                .await
                .expect("the direct reply ends the recheck")
                .unwrap()
        );

        paths
            .state
            .set_endpoint(paths.key, paths.relay_addr, true)
            .await
            .unwrap();
        // sleep: let the first recheck's task end, so it is not why the second one is refused.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (answered, recheck) = tokio::sync::oneshot::channel();
        paths.state.recheck_direct(paths.key, answered).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(100), recheck)
                .await
                .expect("a relay endpoint is refused at once")
                .is_err()
        );
        let _ = paths.state.stop().await;
    }

    /// Moving a peer with `set_endpoint` aborts an in-flight direct proof so the proof cannot
    /// overwrite the newer endpoint (#580, J1707 P1).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_set_endpoint_aborts_running_direct_proof() {
        use std::time::Duration;

        let mut paths = two_paths().await;
        let newer = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let newer_addr = newer.local_addr().unwrap();

        paths
            .state
            .force_handshake(paths.key, paths.relay_addr)
            .await
            .unwrap();
        let _ = answer_initiation(&paths.relay, &mut paths.tunnel).await;
        let left = paths
            .state
            .move_direct(paths.key, paths.direct_addr)
            .await
            .unwrap();
        let (answered, proof) = tokio::sync::oneshot::channel();
        paths
            .state
            .prove_direct(paths.key, paths.direct_addr, left, answered)
            .await;
        let _ = answer_initiation(&paths.direct, &mut paths.tunnel).await;

        paths
            .state
            .set_endpoint(paths.key, newer_addr, false)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(250), proof)
                .await
                .expect("set_endpoint must abort the running proof at once")
                .is_err(),
            "the aborted proof must not produce a result"
        );
        let endpoint = paths
            .state
            .counters()
            .await
            .unwrap()
            .get(&paths.key)
            .and_then(|c| c.endpoint);
        assert_eq!(endpoint, Some(newer_addr));
        let _ = paths.state.stop().await;
    }

    /// If relayed data moves the engine endpoint back to the relay shim before `prove_direct`
    /// runs, the proof still points at the direct address before sending its waited initiation
    /// instead of stalling for `ATTEMPT` (#580, J1707 P2).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_direct_proof_does_not_stall_when_relayed_data_moves_endpoint_before_prove() {
        use std::time::Duration;

        let mut paths = two_paths().await;
        paths
            .state
            .force_handshake(paths.key, paths.relay_addr)
            .await
            .unwrap();
        let _ = answer_initiation(&paths.relay, &mut paths.tunnel).await;
        let left = paths
            .state
            .move_direct(paths.key, paths.direct_addr)
            .await
            .unwrap();
        // Simulate relayed data moving the peer's endpoint back to the shim before prove starts.
        paths
            .state
            .set_endpoint(paths.key, paths.relay_addr, true)
            .await
            .unwrap();

        let (answered, proof) = tokio::sync::oneshot::channel();
        paths
            .state
            .prove_direct(paths.key, paths.direct_addr, left, answered)
            .await;
        let (reply, engine) = tokio::time::timeout(
            Duration::from_secs(1),
            answer_initiation(&paths.direct, &mut paths.tunnel),
        )
        .await
        .expect("direct proof must re-point at direct and send without a 6 s stall");
        paths.direct.send_to(&reply, engine).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), proof)
                .await
                .expect("direct reply completes the proof")
                .unwrap()
        );
        let _ = paths.state.stop().await;
    }

    /// A `recheck_direct` during an active `MoveDirect` proof is refused and leaves the
    /// in-flight move proof running (#580, J1707 M7).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_recheck_direct_does_not_replace_active_move_proof() {
        use std::time::Duration;

        let mut paths = two_paths().await;
        paths
            .state
            .force_handshake(paths.key, paths.relay_addr)
            .await
            .unwrap();
        let _ = answer_initiation(&paths.relay, &mut paths.tunnel).await;
        let left = paths
            .state
            .move_direct(paths.key, paths.direct_addr)
            .await
            .unwrap();
        let (answered, move_proof) = tokio::sync::oneshot::channel();
        paths
            .state
            .prove_direct(paths.key, paths.direct_addr, left, answered)
            .await;
        let _ = answer_initiation(&paths.direct, &mut paths.tunnel).await;
        let (reply, engine) = answer_initiation(&paths.direct, &mut paths.tunnel).await;

        let (recheck_tx, recheck_rx) = tokio::sync::oneshot::channel();
        paths.state.recheck_direct(paths.key, recheck_tx).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(200), recheck_rx)
                .await
                .expect("recheck during an active move proof is refused at once")
                .is_err()
        );

        paths.direct.send_to(&reply, engine).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), move_proof)
                .await
                .expect("the move proof stayed alive and completed")
                .unwrap()
        );
        let _ = paths.state.stop().await;
    }

    /// Snapshot `apply`, `replace_authority`, and `stop` drop running direct proofs for
    /// affected peers (after the device write in `apply`; #580, J1716 variants 3, 5, 6).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_apply_replace_authority_and_stop_abort_running_direct_proofs() {
        use std::time::Duration;

        let mut paths = two_paths().await;
        let newer = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let newer_addr = newer.local_addr().unwrap();

        // Variant 3: `apply` re-addressing a peer drops its running proof.
        let left = paths
            .state
            .move_direct(paths.key, paths.direct_addr)
            .await
            .unwrap();
        let (answered, proof) = tokio::sync::oneshot::channel();
        paths
            .state
            .prove_direct(paths.key, paths.direct_addr, left, answered)
            .await;
        let _ = answer_initiation(&paths.direct, &mut paths.tunnel).await;
        let mut next = paths.state.config.clone().unwrap();
        next.version = 2;
        next.peers.values_mut().next().unwrap().peer.endpoint = Some(newer_addr);
        let budgets = PathBudgets {
            route_mtus: BTreeMap::new(),
            interface_mtu: 1280,
        };
        paths
            .state
            .apply(next.clone(), budgets.clone(), &BTreeMap::new())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(250), proof)
                .await
                .expect("apply must abort the running proof")
                .is_err()
        );
        assert!(paths.state.proofs.is_empty());

        // Variant 5: `replace_authority` clears running proofs.
        let (answered, proof) = tokio::sync::oneshot::channel();
        paths
            .state
            .prove_direct(paths.key, paths.direct_addr, left, answered)
            .await;
        let mut replaced = next.clone();
        replaced.version = 3;
        replaced.peers.values_mut().next().unwrap().peer.endpoint = Some(paths.direct_addr);
        paths
            .state
            .replace_authority(replaced, budgets)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(250), proof)
                .await
                .expect("replace_authority must abort the running proof")
                .is_err()
        );
        assert!(paths.state.proofs.is_empty());

        // Variant 6: `stop` clears running proofs.
        let (answered, proof) = tokio::sync::oneshot::channel();
        paths
            .state
            .prove_direct(paths.key, paths.direct_addr, left, answered)
            .await;
        let _ = paths.state.stop().await;
        assert!(
            tokio::time::timeout(Duration::from_millis(250), proof)
                .await
                .expect("stop must abort the running proof")
                .is_err()
        );
        assert!(paths.state.proofs.is_empty());
    }
}
