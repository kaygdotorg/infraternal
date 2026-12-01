//! Run the shared `GotaTun` worker behind an iOS provider's packet flow and route settings.

use super::{
    node::NodeHost,
    packet_flow::{FlowRx, FlowTx, PacketFlow},
    runtime::{HostNet, PathBudgets, RuntimeState},
};
use crate::{
    dataplane::Config, enrolment::Enrolment, mesh_mtu::IPV6_MINIMUM_MTU,
    packet_filter::PacketFilter, policy::model::Addresses,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex},
};
use tokio::sync::oneshot;

/// The durable store used by the iOS packet provider's shared node.
pub use super::provider_store::ProviderStore;

/// Settings the provider installs in a single Network Extension update.
pub struct NetworkSettings {
    /// Mesh addresses installed as /32 and /128 interface addresses.
    pub local: Addresses,
    /// Only peer host routes are installed in this stage.
    pub peer_routes: BTreeSet<IpAddr>,
    /// Shared IPv6-compatible packet ceiling while per-path budgets are unavailable.
    pub mtu: u16,
}

/// A settings update in flight on the platform that owns the live provider.
pub type SettingsUpdate<'a> = Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

/// Apply complete settings through the platform and await its completion callback.
pub trait SettingsOwner: Send + Sync + 'static {
    /// Replace the provider's settings, or clear them when the worker stops.
    fn install(&self, settings: Option<NetworkSettings>) -> SettingsUpdate<'_>;
}

/// The provider-owned settings bridge and delivery of the live packet endpoint.
pub struct OpenPacketFlow {
    /// Platform callback bound to this provider instance.
    settings: Arc<dyn SettingsOwner>,
    /// Delivers the packet endpoint once the worker has registered it.
    ready: oneshot::Sender<Arc<PacketFlow>>,
}

impl OpenPacketFlow {
    /// Reserve one endpoint for the provider starting the mesh worker.
    #[must_use]
    pub fn new(settings: Arc<dyn SettingsOwner>) -> (Self, oneshot::Receiver<Arc<PacketFlow>>) {
        let (ready, flow) = oneshot::channel();
        (Self { settings, ready }, flow)
    }
}

/// One registered packet flow and the adapters the worker takes during startup.
#[derive(Clone)]
pub struct PacketTunnel {
    /// The provider that applies and clears this tunnel's network settings.
    settings: Arc<dyn SettingsOwner>,
    /// Keep the MTU publisher alive while Swift owns the platform endpoint.
    flow: Arc<PacketFlow>,
    /// Policy shared by `GotaTun`'s host-facing adapter pair.
    filter: Arc<PacketFilter>,
    /// The worker takes both adapters once. Tunnel clones retain only the shared settings and policy.
    adapters: Arc<Mutex<Option<(FlowTx, FlowRx)>>>,
}

/// Platform operations for an iOS packet tunnel managed by Network Extension.
pub struct PacketFlowHost;

impl NodeHost for PacketFlowHost {
    type Store = ProviderStore;

    /// The private, backup-excluded extension container provides the platform binding.
    fn check_enrolled_machine(root: &Path) -> io::Result<()> {
        ProviderStore::directory(root).map(|_| ())
    }

    /// Require a verified device enrollment before opening any mesh state.
    fn prepare_restore(root: &Path, enrolment: Option<&Enrolment>) -> io::Result<()> {
        if enrolment.is_none() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Self::check_enrolled_machine(root)
    }

    /// Locate the public snapshot in this device enrollment's protected directory.
    fn public_state_path(root: &Path) -> PathBuf {
        ProviderStore::snapshot(root)
    }

    /// This provider only recognizes the logical packet flow name it wrote itself.
    fn valid_interface_name(name: &str) -> bool {
        name == "packetFlow"
    }

    /// The node must start through the supplied opener for the active provider.
    fn open_tunnel() -> io::Result<Self::OpenTunnel> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Keep the assigned port stable unless the platform already has it in use.
    fn listen_port(saved: Option<u16>) -> io::Result<crate::listen_port::Request> {
        crate::listen_port::requested(None, saved)
    }

    /// Subnet routing has no installation state on this exact-host-route adapter.
    fn network_route_state(
        _status: &Self::NetworkStatus,
        _network: crate::policy::networks::Network,
    ) -> serde_json::Value {
        serde_json::Value::Null
    }

    /// No split-DNS responder is installed by this packet adapter.
    fn dns_state() -> serde_json::Value {
        serde_json::Value::Null
    }
}

impl HostNet for PacketFlowHost {
    type OpenTunnel = OpenPacketFlow;
    type Tunnel = PacketTunnel;
    type PacketTx = FlowTx;
    type PacketRx = FlowRx;
    type NetworkStatus = ();
    type Underlay = Infallible;

    /// Construct the bounded packet pair with the shared live policy.
    fn register(open: Self::OpenTunnel, filter: Arc<PacketFilter>) -> io::Result<Self::Tunnel> {
        let (flow, tx, rx) = PacketFlow::pair(IPV6_MINIMUM_MTU, Arc::clone(&filter));
        flow.set_admitting(false);
        let flow = Arc::new(flow);
        open.ready
            .send(Arc::clone(&flow))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(PacketTunnel {
            settings: open.settings,
            flow,
            filter,
            adapters: Arc::new(Mutex::new(Some((tx, rx)))),
        })
    }

    /// Identify this provider's logical interface in the node's shared state.
    fn tunnel_name(_tunnel: &Self::Tunnel) -> &'static str {
        "packetFlow"
    }

    /// Move ownership of the single pair into `GotaTun`.
    fn packet_pair(tunnel: &Self::Tunnel) -> io::Result<(Self::PacketTx, Self::PacketRx)> {
        tunnel
            .adapters
            .lock()
            .map_err(|_| io::ErrorKind::Other)?
            .take()
            .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }

    /// Publish the MTU to both packet adapters after the provider accepts its settings.
    fn set_packet_mtu(tunnel: &Self::Tunnel, mtu: u16) {
        tunnel.flow.set_mtu(mtu);
    }

    /// Keep the device's policy and both boundary checks on the same filter.
    fn filter(tunnel: &Self::Tunnel) -> &PacketFilter {
        &tunnel.filter
    }

    /// Use the unconnected listener with the platform's current route selection.
    fn connected_udp() -> bool {
        false
    }

    /// Use a single UDP socket until the mobile underlay owns endpoint updates.
    fn side_socket() -> bool {
        false
    }

    /// Preserve the provider's IPv6-safe settings when any one peer starts relaying.
    #[cfg(feature = "relay")]
    fn keep_interface_mtu_on_relay() -> bool {
        true
    }

    /// Include only exact mesh addresses; the OS retains the ordinary default route.
    fn route_addresses(config: &Config) -> BTreeSet<IpAddr> {
        config
            .peers
            .values()
            .flat_map(|policy| policy.peer.routed_addresses())
            .collect()
    }

    /// The provider owns mobile network path observation.
    fn start_underlay(_tunnel_name: Option<&str>) -> Option<Self::Underlay> {
        None
    }

    /// There is no host route-socket listener on this provider path.
    fn underlay_due(_listener: &mut Self::Underlay) -> impl Future<Output = ()> + Send {
        std::future::pending()
    }

    /// No route-socket state is maintained by the provider.
    fn resync_underlay(listener: &mut Self::Underlay) {
        match *listener {}
    }

    /// Keep subnet and exit route controls outside this peer-host adapter.
    fn reconcile_networks<'a>(
        _state: &'a mut RuntimeState<Self>,
        _confirmed: Option<&'a [(crate::policy::model::PublicKey, SocketAddr)]>,
    ) -> impl Future<Output = bool> + Send + 'a {
        std::future::ready(false)
    }

    /// There are no subnet route objects to retire in this adapter.
    fn remove_networks(_state: &mut RuntimeState<Self>) {}

    /// Apply the addresses, host routes and MTU through one settings call.
    async fn configure_interface<'a>(
        tunnel: &'a Self::Tunnel,
        config: Option<&'a Config>,
        mtu: u16,
    ) -> io::Result<()> {
        let Some(config) = config else {
            return Ok(());
        };
        tunnel
            .settings
            .install(Some(NetworkSettings {
                local: config.addresses,
                peer_routes: Self::route_addresses(config),
                mtu,
            }))
            .await
    }

    /// Clear the provider's route set on worker shutdown or a failed first snapshot.
    async fn clear_interface(tunnel: &Self::Tunnel) -> io::Result<()> {
        tunnel.settings.install(None).await
    }

    /// A single MTU is applied as part of the full provider settings.
    fn set_interface_mtu(_tunnel: &Self::Tunnel, mtu: u16) -> io::Result<()> {
        if mtu == IPV6_MINIMUM_MTU {
            Ok(())
        } else {
            Err(io::ErrorKind::InvalidInput.into())
        }
    }

    /// The runtime's per-address bookkeeping follows the atomic settings update.
    fn route(
        _interface: &str,
        _address: IpAddr,
        _operation: &str,
        _mtu: Option<u16>,
    ) -> io::Result<()> {
        Ok(())
    }

    /// Route removal is handled by full settings replacement or clearing the provider.
    fn remove_routes(_interface: &str, _routes: &BTreeSet<IpAddr>) -> io::Result<()> {
        Ok(())
    }

    /// Keep a fixed interface MTU until the platform supplies live per-path budgets.
    fn probe_paths(_config: Option<&Config>) -> PathBudgets {
        PathBudgets {
            route_mtus: BTreeMap::new(),
            interface_mtu: IPV6_MINIMUM_MTU,
        }
    }

    /// DNS is owned by the packet provider when the device advertises that capability.
    #[cfg(feature = "mesh-dns")]
    type Resolver = ();
    /// No host resolver files are used on iOS.
    #[cfg(feature = "mesh-dns")]
    type DnsIntegration = ();

    /// The peer-only adapter maintains no separate DNS responder.
    #[cfg(feature = "mesh-dns")]
    fn publish_dns(_resolver: &Self::Resolver, _records: crate::dns::Records) {}

    /// There is no host resolver to stop.
    #[cfg(feature = "mesh-dns")]
    fn stop_dns(
        _integration: &mut Self::DnsIntegration,
        _resolver: &mut Option<Self::Resolver>,
    ) -> io::Result<()> {
        Ok(())
    }

    /// Return the placeholder required by the shared worker in DNS-enabled builds.
    #[cfg(feature = "mesh-dns")]
    fn bind_dns(_config: &Config) -> io::Result<Self::Resolver> {
        Ok(())
    }

    /// Leave provider DNS untouched at this layer.
    #[cfg(feature = "mesh-dns")]
    fn configure_dns(
        _integration: &mut Self::DnsIntegration,
        _tunnel: &Self::Tunnel,
        _records: &crate::dns::Records,
        _address: std::net::Ipv6Addr,
    ) -> io::Result<()> {
        Ok(())
    }

    /// The packet adapter has no resolver files to clear.
    #[cfg(feature = "mesh-dns")]
    fn clear_dns() -> io::Result<()> {
        Ok(())
    }
}
