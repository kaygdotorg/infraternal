//! Declares and dispatches the Mesh node's authenticated actions; all adapters share these instructions [16,198,202].
#[cfg(all(test, target_os = "linux"))]
use crate::dataplane::Chunk;
use crate::{dataplane::Config, node::Node};
/// Shared action descriptors and request types used by the host dispatch.
pub use infraternal_mesh_node::node_actions::{
    ACTIONS, DESCRIPTOR, MAX_ADVERTISED_NETWORKS, Page, Request, RotationOperation, RouteList,
    parse_action, parse_networks,
};
use infraternal_mesh_node::node_actions::{
    CONTROL_ACTIONS, IdentityProbe, peer_page, policy_summary,
};
#[cfg(all(test, target_os = "linux"))]
use infraternal_mesh_node::node_actions::{Cursor, parse};
use infraternal_plugin_api::{ActionDef, AgentPlugin, PluginDescriptor, PluginError};
#[cfg(all(feature = "credential-proxy", target_os = "linux"))]
use infraternal_plugin_secrets::proxy_policy::AssignmentTransfer;
use serde_json::json;
use std::sync::{
    Arc, Condvar, LockResult, Mutex, MutexGuard,
    atomic::{AtomicBool, Ordering},
};
/// The node's relay manager: the relay role and the relay paths (D402).
#[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
#[path = "node_relays.rs"]
mod relays;
/// Registers server host names that host split DNS must never capture (#580).
#[cfg(all(feature = "mesh-dns", any(target_os = "linux", target_os = "macos")))]
pub use crate::dns_integration::set_protected_server_hosts as set_protected_dns_server_hosts;

/// Preloads saved relay host names from `path` into the host split-DNS protection set (#580).
///
/// Call this before `Node::restore` on startup (notably on macOS, where `Node::restore` brings
/// up the tunnel and configures host DNS before `MeshNodePlugin::from_node_at` attaches the
/// relay manager).
#[cfg(all(
    feature = "mesh-dns",
    feature = "relay",
    any(target_os = "linux", target_os = "macos")
))]
pub fn load_protected_dns_relay_hosts(path: &std::path::Path) {
    let saved = crate::relay_list::load(path);
    crate::dns_integration::set_protected_relay_hosts(
        saved.relays.iter().map(|relay| relay.name.as_str()),
    );
}
/// Enrolled-origin carrier used by the relay client's TLS fallback.
#[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
pub use infraternal_plugin_relay::stream::{
    Carrier as RelayCarrier, OpenCarrier as RelayOpenCarrier,
};
#[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
pub use relays::{
    CredentialSource as RelayCredentialSource, HostLeaf as RelayHostLeaf, holds_relay_socket,
    set_credentials as set_relay_credentials, set_relay_socket,
};

/// Read disposable proof credentials, with the proof's public WebSocket opener.
#[cfg(all(
    feature = "test-support",
    feature = "relay",
    any(target_os = "linux", target_os = "macos")
))]
pub use relays::test_credentials as test_relay_credentials;

/// The process retains kernel state across a remote-channel reconnect. A socket loss
/// never drops this owner; only explicit down retires the component [166].
struct Owner {
    node: Option<Node>,
    path: Option<std::path::PathBuf>,
    /// Suppress repeated restore failures until the next successful restore.
    restore_failed: bool,
    /// The validated roster gate to install before any lazy restore (Linux and macOS, #876).
    peer_gate: Option<crate::peer_gate::PeerGate>,
    /// The last applied read view while a configuration owns the live node.
    applying: Option<OwnerView>,
}
impl Owner {
    /// Return the process-owned node, restoring it lazily when this action first needs it.
    fn node(&mut self) -> Result<&mut Node, PluginError> {
        if self.node.is_none() {
            let path = self.path.as_deref().ok_or(PluginError::Rejected)?;
            #[cfg(target_os = "linux")]
            let node = Node::restore_with_peer_gate(path, self.peer_gate.clone());
            // The Mac registry restores eagerly with its enrolment (`from_node`); a Mac reaches
            // this lazy path only through `new`, and still restores through its gate (#876).
            #[cfg(target_os = "macos")]
            let node = match self.peer_gate.clone() {
                Some(gate) => Node::restore_with_peer_gate(path, None, gate),
                None => Node::restore(path, None),
            };
            self.node = Some(startup_result(node, &mut self.restore_failed, "restore")?);
        }
        self.node.as_mut().ok_or(PluginError::Rejected)
    }
}

/// Keeps cheap reads available while one writer owns the live node outside the owner mutex.
struct SharedOwner {
    state: Mutex<Owner>,
    idle: Condvar,
}
impl SharedOwner {
    /// Wraps an owned or lazily restored node.
    fn new(owner: Owner) -> Self {
        Self {
            state: Mutex::new(owner),
            idle: Condvar::new(),
        }
    }

    /// Waits for an in-flight configure before granting access to the live engine.
    fn lock(&self) -> LockResult<MutexGuard<'_, Owner>> {
        let state = self.state.lock()?;
        self.idle
            .wait_while(state, |owner| owner.applying.is_some())
    }

    /// Reads the latest available applied view without waiting for firewall subprocesses.
    fn view(&self, restore: bool) -> Option<OwnerView> {
        let mut state = self.state.lock().ok()?;
        if let Some(view) = state.applying {
            return Some(view);
        }
        if restore {
            state.node().ok().map(|node| OwnerView::capture(node))
        } else {
            Some(state.node.as_ref().map_or_default(OwnerView::capture))
        }
    }

    /// Moves the node out of the mutex while keeping every writer serialized.
    fn configure(
        &self,
        chunk: crate::dataplane::Chunk,
        read_counters: bool,
    ) -> Result<ConfigureResult, PluginError> {
        let mut lease = self.lease()?;
        let node = lease.node.as_mut().ok_or(PluginError::Rejected)?;
        #[cfg(all(feature = "credential-proxy", target_os = "linux"))]
        let old = node
            .config()
            .map(|config| (config.node, config.version, config.local_key));
        #[cfg(all(feature = "mesh-dns", target_os = "linux"))]
        let applied = node.apply_policy_chunk(chunk);
        #[cfg(not(all(feature = "mesh-dns", target_os = "linux")))]
        let applied = node.chunk(chunk);
        #[cfg(not(all(feature = "relay", any(target_os = "linux", target_os = "macos"))))]
        let _ = read_counters;
        let result = ConfigureResult {
            applied,
            #[cfg(all(feature = "credential-proxy", target_os = "linux"))]
            policy_changed: old
                != node
                    .config()
                    .map(|config| (config.node, config.version, config.local_key)),
            config: node.config().cloned(),
            ipv4_only: ipv4_only(node),
            userspace_filter: access_enforcement(node) == "userspace",
            #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
            counters: read_counters.then(|| node.counters().ok()).flatten(),
        };
        Ok(result)
    }
    /// Holds a live node outside the owner mutex while serializing mutations.
    fn lease(&self) -> Result<ConfigureLease<'_>, PluginError> {
        let mut state = self.lock().map_err(|_| PluginError::Rejected)?;
        let view = OwnerView::capture(state.node()?);
        let node = state.node.take().ok_or(PluginError::Rejected)?;
        state.applying = Some(view);
        Ok(ConfigureLease {
            owner: self,
            node: Some(node),
        })
    }

    /// Advances DNS after the packet-policy observer has received the accepted view.
    #[cfg(all(feature = "mesh-dns", target_os = "linux"))]
    fn dns_pending(&self, version: u64) -> (bool, bool) {
        let Ok(mut lease) = self.lease() else {
            return (true, true);
        };
        let Some(node) = lease.node.as_mut() else {
            return (true, true);
        };
        if node.config().is_none_or(|config| config.version != version) {
            return (true, true);
        }
        if let Err(error) = node.poll_dns_handoff(false) {
            tracing::warn!(%error, version, "mesh host DNS remains pending");
        }
        (node.dns_ack_pending(), node.reuse_pending())
    }
}

/// Returns the live node and wakes any waiting writer, including on early exit.
struct ConfigureLease<'a> {
    owner: &'a SharedOwner,
    node: Option<Node>,
}
impl Drop for ConfigureLease<'_> {
    /// Restores the live engine before waking blocked writers.
    fn drop(&mut self) {
        let mut state = self
            .owner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.node = self.node.take();
        state.applying = None;
        self.owner.idle.notify_all();
    }
}

/// Scalar values readers can safely observe from the last applied node state.
#[derive(Clone, Copy, Default)]
struct OwnerView {
    active: bool,
    stopping: bool,
    preferred_server: Option<std::net::IpAddr>,
}
impl OwnerView {
    /// Copies the applied state needed by component status and server-path discovery.
    fn capture(node: &Node) -> Self {
        let active = node.active();
        let preferred_server = (node.enabled() && active)
            .then_some(node.config())
            .flatten()
            .and_then(|config| {
                let server = config.server.filter(|server| *server != config.node)?;
                config
                    .peers
                    .get(&server)
                    .map(|peer| peer.peer.addresses.ipv4.into())
            });
        Self {
            active,
            stopping: node.stopping(),
            preferred_server,
        }
    }
}

/// The configure reply and the committed state to publish to sibling components.
struct ConfigureResult {
    applied: std::io::Result<bool>,
    /// Exact DNS replays must not invalidate the active credential assignment.
    #[cfg(all(feature = "credential-proxy", target_os = "linux"))]
    policy_changed: bool,
    config: Option<Config>,
    ipv4_only: bool,
    userspace_filter: bool,
    #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
    counters: Option<Counters>,
}
/// Report a startup error once per streak, even before a tracing subscriber exists.
fn startup_result<T>(
    result: std::io::Result<T>,
    failed: &mut bool,
    phase: &str,
) -> Result<T, PluginError> {
    match result {
        Ok(value) => {
            *failed = false;
            Ok(value)
        }
        Err(error) => {
            if !*failed {
                infraternal_plugin_api::log_line!(
                    "Mesh node failed phase={phase} kind={:?}; check local mesh permissions and tunnel availability.",
                    error.kind()
                );
            }
            *failed = true;
            Err(node_action_error(&error))
        }
    }
}

/// Turn a configuration result into the action reply, and say on stderr why one was refused.
///
/// The reply carries only a short fixed reason, and an infraternal agent has no tracing
/// subscriber, so without this line the kernel or state error behind a refusal was lost: an
/// IPv6-off host failed to join with nothing logged at all (#578). It is printed once per streak
/// of refusals, because the coordinator can resend the same snapshot. Errors here are kernel
/// error numbers or fixed texts, never key material.
fn configure_result(result: std::io::Result<bool>, failed: &mut bool) -> Result<bool, PluginError> {
    match result {
        Ok(applied) => {
            *failed = false;
            Ok(applied)
        }
        Err(error) => {
            if !*failed {
                infraternal_plugin_api::log_line!(
                    "Mesh configuration was refused: {error} (kind={:?}).",
                    error.kind()
                );
            }
            *failed = true;
            Err(node_action_error(&error))
        }
    }
}

/// Captures one applied view for a configuration transaction.
#[cfg(target_os = "linux")]
struct AppliedReadView {
    /// Status prior to starting the policy change.
    status: serde_json::Value,
    /// Accepted rules used for peers and cursor validation.
    config: Option<Config>,
    /// The peer dump captured before kernel peers can change.
    counters: Result<Counters, PluginError>,
}

/// Shares one immutable read view only for the duration of configure.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct ReadSlot {
    /// The applied view is empty outside a configuration transaction.
    view: Mutex<Option<Arc<AppliedReadView>>>,
    /// Wakes each live dispatcher using this plugin when the view is published.
    ready: Mutex<Vec<std::sync::Weak<dyn Fn() + Send + Sync>>>,
}

/// Removes the view when configure completes or fails.
#[cfg(target_os = "linux")]
struct ApplyReads(Arc<ReadSlot>);

#[cfg(target_os = "linux")]
impl Drop for ApplyReads {
    /// Returns subsequent reads to normal dispatch.
    fn drop(&mut self) {
        if let Ok(mut slot) = self.0.view.lock() {
            *slot = None;
        }
    }
}

/// Stops the roster follower when its mesh plugin leaves the registry.
struct PeerWatch(tokio::task::AbortHandle);

impl Drop for PeerWatch {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The assignment transfer and listener share a lock with signed role withdrawal.
#[cfg(all(feature = "credential-proxy", target_os = "linux"))]
#[derive(Default)]
struct CredentialProxyRole {
    /// The live listener, withdrawn when mesh or role authority ends.
    listener: Option<infraternal_plugin_secrets::proxy_node::NodeProxy>,
    /// One incomplete assignment.
    transfer: AssignmentTransfer,
    /// The current signed-role check, installed by the agent before dispatch.
    allowed: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

#[cfg(all(feature = "credential-proxy", target_os = "linux"))]
impl CredentialProxyRole {
    /// Close the listener and discard any partial assignment.
    fn clear(&mut self) {
        self.listener = None;
        self.transfer = AssignmentTransfer::default();
    }
}

/// The only calls a relay-only component ([`MeshNodePlugin::relay_only`]) answers: the relay list
/// with its serve role (D402 Q4), and the status and peer views, which change nothing.
const RELAY_ONLY_ACTIONS: [&str; 3] = [crate::relay_list::ACTION, "mesh.status", "mesh.peers"];

/// Owns the process's mesh actions and their startup diagnostics.
pub struct MeshNodePlugin {
    owner: Arc<SharedOwner>,
    /// An immutable read view published only during Linux configure.
    #[cfg(target_os = "linux")]
    apply_reads: Arc<ReadSlot>,
    changed: AtomicBool,
    /// Reports activation failures once per streak.
    ensure_failed: bool,
    /// Reports refused configurations once per streak (#578).
    configure_failed: bool,
    server_link: infraternal_plugin_api::server_path::ServerLink,
    configuration_observer: Option<ConfigurationObserver>,
    /// Told each published view after the owner is released; it may call back into
    /// this plugin (see [`MeshNodePlugin::with_configuration_follower`]).
    configuration_follower: Option<ConfigurationObserver>,
    /// Counts ordered publications, so a follower never delivers a view that a
    /// newer publication replaced.
    published: std::sync::atomic::AtomicU64,
    /// Serializes the followers' delivery and the staleness check before it.
    follow_gate: Mutex<()>,
    proxy_containment: Option<ProxyContainmentProbe>,
    /// The relay role and relay paths (D402); enabled on Linux and macOS nodes built with relays.
    #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
    relays: Option<Arc<relays::RelayManager>>,
    /// The proxy role's transfer and live service.
    #[cfg(all(feature = "credential-proxy", target_os = "linux"))]
    credential_proxy: Arc<Mutex<CredentialProxyRole>>,
    /// Shared host network-change bus handed in by the infraternal agent for
    /// relay recovery and macOS power-event publication (J1552 P2-5, #580).
    network_changes: Option<infraternal_plugin_api::network_change::NetworkChanges>,
    // The kernel dump behind the first `mesh.peers` page, reused by the pages that follow it (see `peer_page`).
    dump: Option<(std::time::Instant, Counters)>,
    /// Drops coordinator peers the host's verified roster does not list (U5 S3, #801); see
    /// [`MeshNodePlugin::with_peer_gate`]. `None` accepts the coordinator's peers as before.
    peer_gate: Option<crate::peer_gate::PeerGate>,
    /// Lifetime of the task reconciling installed peers on roster publication.
    peer_watch: Option<PeerWatch>,
    /// The host roster's authorization of local Linux key changes.
    #[cfg(target_os = "linux")]
    rotation_gate: Option<Arc<dyn RotationGate>>,
    /// Set on the server process's embedded infraternal agent only ([`Self::relay_only`]): this
    /// component then hosts the relay role and nothing else. It never makes a mesh key, never
    /// takes a configuration and never brings a link up, in any install scope (#1116).
    relay_only: bool,
}
/// Lets the Linux host bind its durable mesh candidate to a signed roster change.
pub trait RotationGate: Send + Sync {
    /// Check that this operation may prepare or resume the one queued candidate.
    ///
    /// # Errors
    /// An unavailable roster or another operation already owns the queue.
    fn before_prepare(&self, operation: &str, sequence: u64, live: [u8; 32])
    -> std::io::Result<()>;

    /// Record the candidate before returning it to the coordinator.
    ///
    /// # Errors
    /// The candidate conflicts with the existing queue or could not be saved.
    fn prepared(
        &self,
        operation: &str,
        sequence: u64,
        previous: [u8; 32],
        candidate: [u8; 32],
    ) -> std::io::Result<()>;

    /// Allow commit only when the candidate has reached the host's verified roster.
    ///
    /// # Errors
    /// The accepted position or its durable identity is unavailable.
    fn authorize_commit(
        &self,
        operation: &str,
        sequence: u64,
        live: [u8; 32],
        candidate: [u8; 32],
    ) -> std::io::Result<()>;
}
/// Counters from the host engine, indexed by active device key.
use infraternal_mesh_node::peer_stats::CounterMap as Counters;
/// Publishes each accepted mesh configuration and the engine enforcing its access rules.
type ConfigurationObserver = Arc<dyn Fn(Option<Config>, bool) -> std::io::Result<()> + Send + Sync>;
/// How this node contains its proxy processes, as `(kind, detail)` for `mesh.status` [#281, D336].
pub type ProxyContainmentProbe = Arc<dyn Fn() -> (&'static str, String) + Send + Sync>;
/// Synchronous return path used by the proxy controller after Traefik applies a route snapshot.
///
/// The flag says whether Traefik confirmed this state (see [`Node::set_proxy_ingress`]).
/// Linux only: proxy ingress opens ports in the nftables firewall, which Darwin nodes do not have yet.
#[cfg(target_os = "linux")]
pub type ProxyIngressObserver = Arc<
    dyn Fn(infraternal_mesh::proxy_ports::MeshProxyIngress, bool) -> std::io::Result<()>
        + Send
        + Sync,
>;
/// Rejects a cursor from another applied revision before reading the next peer page.
fn validate_peer_cursor(config: Option<&Config>, page: &Page) -> Result<(), PluginError> {
    if page
        .cursor
        .as_ref()
        .is_some_and(|cursor| config.is_none_or(|config| config.version != cursor.version))
    {
        return Err(PluginError::Rejected);
    }
    Ok(())
}
/// How long the following pages of one listing reuse the first page's kernel dump. A listing pages through in
/// milliseconds; anything older is a new listing and reads the kernel again.
const DUMP_REUSE: std::time::Duration = std::time::Duration::from_secs(2);
/// Map D346 nft refusals to their own reason while keeping unrelated local errors generic.
///
/// Every nft failure from the firewall starts with `nft ` (a missing tool, or `nft at <path>`
/// for a found one that failed), so the prefix identifies them wherever nft was found.
fn node_action_error(error: &std::io::Error) -> PluginError {
    let message = error.to_string();
    #[cfg(target_os = "linux")]
    {
        if message.starts_with("nft ") {
            return PluginError::KernelFirewallUnavailable;
        }
    }
    let _ = message;
    PluginError::Rejected
}

/// Keep the D346 path in component-operation failures while using the caller's fallback otherwise.
fn node_action_message(error: &std::io::Error, fallback: &'static str) -> &'static str {
    let error = node_action_error(error);
    if error == PluginError::KernelFirewallUnavailable {
        error.control_error_message()
    } else {
        fallback
    }
}

/// Keep a path-specific plugin refusal when adapting it to the component-operation result.
fn plugin_action_message(error: PluginError, fallback: &'static str) -> &'static str {
    if error == PluginError::KernelFirewallUnavailable {
        error.control_error_message()
    } else {
        fallback
    }
}

/// Who holds the process-wide protected DNS list in tests, and how many guards that holder has.
#[cfg(all(
    test,
    feature = "mesh-dns",
    feature = "relay",
    any(target_os = "linux", target_os = "macos")
))]
struct RelayDnsTestOwner {
    holder: Option<std::thread::ThreadId>,
    depth: usize,
}

/// The holder of the protected-list test guard; see [`RelayDnsTestGuard`].
#[cfg(all(
    test,
    feature = "mesh-dns",
    feature = "relay",
    any(target_os = "linux", target_os = "macos")
))]
static RELAY_DNS_TEST_OWNER: std::sync::Mutex<RelayDnsTestOwner> =
    std::sync::Mutex::new(RelayDnsTestOwner {
        holder: None,
        depth: 0,
    });

/// Wakes waiting tests when the last guard drops; see [`RelayDnsTestGuard`].
#[cfg(all(
    test,
    feature = "mesh-dns",
    feature = "relay",
    any(target_os = "linux", target_os = "macos")
))]
static RELAY_DNS_TEST_FREE: std::sync::Condvar = std::sync::Condvar::new();

/// Keeps one test the only writer of the process-wide protected DNS list (#705).
///
/// Every relay manager rewrites that list when it is built or changes its relays, so a test
/// that builds a manager while another test asserts on the list makes the second one flake.
/// [`RelayManager`](relays::RelayManager) takes this guard in its constructor in tests and
/// keeps it until it drops, so no test can forget the lock. The guard is re-entrant on one
/// thread (a test may hold it and build several managers) and is `Send`, because a manager
/// can drop on a runtime worker. A different thread waits until the last guard is gone.
#[cfg(all(
    test,
    feature = "mesh-dns",
    feature = "relay",
    any(target_os = "linux", target_os = "macos")
))]
pub(super) struct RelayDnsTestGuard(());

/// Take the protected-list test guard, waiting while another thread holds it.
#[cfg(all(
    test,
    feature = "mesh-dns",
    feature = "relay",
    any(target_os = "linux", target_os = "macos")
))]
pub(super) fn relay_dns_test_guard() -> RelayDnsTestGuard {
    let me = std::thread::current().id();
    let mut owner = RELAY_DNS_TEST_OWNER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    while owner.holder.is_some_and(|holder| holder != me) {
        owner = RELAY_DNS_TEST_FREE
            .wait(owner)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    owner.holder = Some(me);
    owner.depth += 1;
    RelayDnsTestGuard(())
}

#[cfg(all(
    test,
    feature = "mesh-dns",
    feature = "relay",
    any(target_os = "linux", target_os = "macos")
))]
impl Drop for RelayDnsTestGuard {
    fn drop(&mut self) {
        let mut owner = RELAY_DNS_TEST_OWNER
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        owner.depth -= 1;
        if owner.depth == 0 {
            owner.holder = None;
            RELAY_DNS_TEST_FREE.notify_all();
        }
    }
}

/// Make the saved list available before the restore schedule starts its path race. Named
/// paths also need host DNS, which runs off the owner lock. The caller then runs
/// `restore_schedule`, so the restored snapshot is applied once and in order.
#[cfg(all(feature = "relay", feature = "mesh-dns", target_os = "linux"))]
fn activate_restored_relays(manager: &Arc<relays::RelayManager>, node: &Node) {
    if node.active() {
        manager.activate_pending(|| relay_dns_refresh(node));
    }
}

/// Capture only the DNS snapshot while the caller holds the mesh owner lock.
#[cfg(all(feature = "relay", feature = "mesh-dns", target_os = "linux"))]
fn relay_dns_refresh(node: &Node) -> relays::DnsRefresh {
    match node.relay_dns_refresh() {
        Ok(Some(refresh)) => relays::DnsRefresh::Blocking(Box::new(refresh)),
        Ok(None) => relays::DnsRefresh::Ready(Ok(false)),
        Err(error) => relays::DnsRefresh::Ready(Err(error)),
    }
}

impl MeshNodePlugin {
    /// Builds the status view shared by direct reads and reads during configuration.
    fn status_value(&self, node: &Node, owner_path: Option<&std::path::Path>) -> serde_json::Value {
        let state = if node.stopping() {
            "Stopping"
        } else if !node.enabled() {
            "Off"
        } else if node.awaiting_server_snapshot() {
            "Waiting"
        } else if node.active() && node.config().is_some() {
            "On"
        } else {
            "Waiting"
        };
        let mut status = json!({
            "state": state,
            "version": node.config().map(|config| config.version),
            "addresses": node.config().map(|config| config.addresses),
            "peer_count": node.config().map_or(0, |config| config.peers.len()),
            "default_policy": node.config().map(|config| config.default_policy),
            "publish_assigned": owner_path
                .is_some_and(crate::node_state::publish_assigned),
            "udp_port": node.listen_port(),
            "dns": node.dns_state(),
            "ipv6": !ipv4_only(node),
            "side_socket": side_port(node),
            "server_link": self.server_link,
            "engine": engine_health(node),
            "enforcement": access_enforcement(node),
            "kernel_guard": kernel_guard_status(node),
        });
        #[cfg(target_os = "linux")]
        if !crate::host_firewall::owns_system_listener_policy() {
            status["host_firewall_skipped"] = json!(true);
        }
        #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
        if let Some(relays) = &self.relays {
            let mut relay = relays.status();
            // Name each relayed peer the way `mesh peers` does.
            for pair in relay["relayed"].as_array_mut().into_iter().flatten() {
                let peer_id = pair["node"].as_u64().map(crate::policy::model::NodeId);
                #[cfg(feature = "mesh-dns")]
                let name = peer_id.and_then(|peer_id| {
                    node.config()
                        .and_then(|config| config.peer_names.get(&peer_id).cloned())
                });
                #[cfg(not(feature = "mesh-dns"))]
                let name: Option<String> = None;
                pair["peer"] = json!(name.unwrap_or_else(|| {
                    peer_id.map_or_else(
                        || "a peer".to_owned(),
                        |peer_id| format!("node {}", peer_id.0),
                    )
                }));
            }
            status["relay"] = relay;
        }
        // How long the first peer took to answer after a start, wake or change (#580).
        #[cfg(target_os = "macos")]
        if let Some(report) = node.recovery_report() {
            status["recovery"] = json!(report);
        }
        // Where this process's start spent its time (#580).
        #[cfg(target_os = "macos")]
        if let Some(report) = infraternal_plugin_api::startup::report() {
            status["startup"] = report;
        }
        // Public identity is useful for continuity checks; private key material never leaves the node.
        if let Some(public_key) = node.interface_key() {
            status["public_key"] = json!(public_key.0);
        }
        if let Some(probe) = &self.proxy_containment {
            let (kind, detail) = probe();
            status["proxy_containment"] = json!({"kind": kind, "detail": detail});
        }
        status
    }

    /// Captures the applied policy before firewall changes so public reads can proceed.
    #[cfg(target_os = "linux")]
    fn configuration_reads(&self) -> Result<ApplyReads, PluginError> {
        let mut owner = self.owner.lock().map_err(|_| PluginError::Rejected)?;
        let path = owner.path.clone();
        let node = owner.node()?;
        let counters = if node.active() {
            read_counters(node)
        } else {
            Ok(Counters::default())
        };
        let view = Arc::new(AppliedReadView {
            status: self.status_value(node, path.as_deref()),
            config: node.config().cloned(),
            counters,
        });
        *self
            .apply_reads
            .view
            .lock()
            .map_err(|_| PluginError::Rejected)? = Some(view);
        if let Ok(mut readers) = self.apply_reads.ready.lock() {
            readers.retain(|reader| {
                if let Some(ready) = reader.upgrade() {
                    ready();
                    true
                } else {
                    false
                }
            });
        }
        Ok(ApplyReads(self.apply_reads.clone()))
    }

    /// Applies the coordinator's chunk and publishes its reply after releasing the live node.
    fn apply_configuration(
        &mut self,
        mut chunk: crate::dataplane::Chunk,
    ) -> Result<Vec<u8>, PluginError> {
        if let Some(gate) = &self.peer_gate {
            let dropped = gate.filter(&mut chunk);
            if dropped > 0 {
                eprintln!(
                    "Infraternal Mesh left out {dropped} peers that the verified host list does not name"
                );
            }
        }
        #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
        let (started, read_counters) = (
            std::time::SystemTime::now(),
            self.relays
                .as_ref()
                .is_some_and(|relays| relays.has_relays()),
        );
        #[cfg(not(all(feature = "relay", any(target_os = "linux", target_os = "macos"))))]
        let read_counters = false;
        #[cfg(target_os = "linux")]
        let _reads = chunk.last.then(|| self.configuration_reads()).transpose()?;
        let result = self.owner.configure(chunk, read_counters)?;
        let applied = configure_result(result.applied, &mut self.configure_failed)?;
        #[cfg(all(feature = "credential-proxy", target_os = "linux"))]
        if applied && result.policy_changed {
            self.credential_proxy
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
        let mut reply =
            json!({"applied":applied,"version":result.config.as_ref().map(|c|c.version)});
        if result.ipv4_only {
            reply["ipv4_only"] = json!(true);
        }
        #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
        if let Some(relays) = &self.relays {
            relays.configured(result.config.as_ref(), started, result.counters.as_ref());
        }
        // Every publication is numbered, so a follower never delivers a view that
        // a newer one replaced; the follower runs here with the live node released.
        let generation = self.publishing();
        if let Some(observer) = &self.configuration_observer {
            observer(result.config.clone(), result.userspace_filter)
                .map_err(|error| node_action_error(&error))?;
        }
        self.follow(generation, result.config, result.userspace_filter)
            .map_err(|error| node_action_error(&error))?;
        #[cfg(all(feature = "mesh-dns", target_os = "linux"))]
        if applied {
            let version = reply["version"].as_u64().ok_or(PluginError::Rejected)?;
            let (pending, reuse) = self.owner.dns_pending(version);
            reply["dns_pending"] = json!(pending);
            reply["reuse_pending"] = json!(reuse);
        }
        // Listed relays and withdrawals do not wait for host DNS (#705): the relay
        // manager admits listed UDP paths now and refreshes host DNS on its own worker.
        // Address reuse still waits for the DNS proof above (#761).
        #[cfg(all(feature = "relay", feature = "mesh-dns", target_os = "linux"))]
        if applied
            && let Some(manager) = &self.relays
            && let Ok(lease) = self.owner.lease()
            && let Some(node) = lease.node.as_ref()
            && node.active()
        {
            manager.activate_pending(|| relay_dns_refresh(node));
        }
        serde_json::to_vec(&reply).map_err(|_| PluginError::Rejected)
    }

    /// Lets a disposable fixture check whether a configuration holds the Mesh owner lock.
    #[cfg(feature = "test-support")]
    pub fn owner_lock_available(&self) -> impl Fn() -> bool + use<> {
        let owner = self.owner.clone();
        move || owner.state.try_lock().is_ok()
    }

    /// Bind one process-owned component to its validated public-state directory.
    #[must_use]
    pub fn new(path: &std::path::Path) -> Self {
        let owner = Arc::new(SharedOwner::new(Owner {
            node: None,
            path: Some(path.to_owned()),
            restore_failed: false,
            peer_gate: None,
            applying: None,
        }));
        Self {
            // The relay paths start from the list saved last, so a restart with the server
            // down still knows its relays (D285, D402 Q2).
            #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
            relays: Some(relays::RelayManager::new(
                owner.clone(),
                &crate::relay_list::load(path),
            )),
            owner,
            #[cfg(target_os = "linux")]
            apply_reads: Arc::default(),
            changed: AtomicBool::new(false),
            ensure_failed: false,
            configure_failed: false,
            server_link: infraternal_plugin_api::server_path::ServerLink::default(),
            configuration_observer: None,
            configuration_follower: None,
            published: std::sync::atomic::AtomicU64::new(0),
            follow_gate: Mutex::new(()),
            proxy_containment: None,
            #[cfg(all(feature = "credential-proxy", target_os = "linux"))]
            credential_proxy: Arc::default(),
            network_changes: None,
            dump: None,
            peer_gate: None,
            peer_watch: None,
            #[cfg(target_os = "linux")]
            rotation_gate: None,
            relay_only: false,
        }
    }

    /// Bind an already restored node so Darwin resumes its utun before dialing the coordinator.
    #[must_use]
    pub fn from_node(node: Node) -> Self {
        Self {
            owner: Arc::new(SharedOwner::new(Owner {
                node: Some(node),
                path: None,
                restore_failed: false,
                peer_gate: None,
                applying: None,
            })),
            #[cfg(target_os = "linux")]
            apply_reads: Arc::default(),
            changed: AtomicBool::new(false),
            ensure_failed: false,
            configure_failed: false,
            server_link: infraternal_plugin_api::server_path::ServerLink::default(),
            configuration_observer: None,
            configuration_follower: None,
            published: std::sync::atomic::AtomicU64::new(0),
            follow_gate: Mutex::new(()),
            proxy_containment: None,
            #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
            relays: None,
            #[cfg(all(feature = "credential-proxy", target_os = "linux"))]
            credential_proxy: Arc::default(),
            network_changes: None,
            dump: None,
            peer_gate: None,
            peer_watch: None,
            #[cfg(target_os = "linux")]
            rotation_gate: None,
            relay_only: false,
        }
    }

    /// Bind an already restored node with its state directory so it persists and loads the
    /// pushed relay list and runs the relay manager across restarts (D285, D402 Q2).
    /// Attach the host bus before scheduling work for the restored peers.
    #[must_use]
    pub fn from_node_at(
        node: Node,
        path: &std::path::Path,
        network_changes: Option<&infraternal_plugin_api::network_change::NetworkChanges>,
    ) -> Self {
        #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
        let saved_relays = crate::relay_list::load(path);
        #[cfg(all(feature = "mesh-dns", feature = "relay", target_os = "macos"))]
        let mut node = node;
        // Tests: the macOS preload below writes the process-wide protected list before the
        // relay manager (which holds the guard) exists, so hold the guard from here. It is
        // re-entrant on this thread, so building the manager does not wait on it (#580, #705).
        #[cfg(all(test, feature = "mesh-dns", feature = "relay", target_os = "macos"))]
        let _protected_list_test_guard = relay_dns_test_guard();
        #[cfg(all(feature = "mesh-dns", feature = "relay", target_os = "macos"))]
        {
            crate::dns_integration::set_protected_relay_hosts(
                saved_relays.relays.iter().map(|relay| relay.name.as_str()),
            );
            if !saved_relays.relays.is_empty() && node.active() {
                node.refresh_dns();
            }
        }
        let owner = Arc::new(SharedOwner::new(Owner {
            node: Some(node),
            path: Some(path.to_owned()),
            restore_failed: false,
            peer_gate: None,
            applying: None,
        }));
        #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
        let relays = {
            let manager = relays::RelayManager::new(owner.clone(), &saved_relays);
            if let Some(changes) = network_changes {
                manager.set_network_changes(changes.clone());
            }
            #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
            if let Ok(owner) = owner.lock()
                && let Some(node) = owner.node.as_ref()
            {
                activate_restored_relays(&manager, node);
            }
            manager.restore_schedule();
            Some(manager)
        };
        Self {
            owner,
            #[cfg(target_os = "linux")]
            apply_reads: Arc::default(),
            changed: AtomicBool::new(false),
            ensure_failed: false,
            configure_failed: false,
            server_link: infraternal_plugin_api::server_path::ServerLink::default(),
            configuration_observer: None,
            configuration_follower: None,
            published: std::sync::atomic::AtomicU64::new(0),
            follow_gate: Mutex::new(()),
            proxy_containment: None,
            #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
            relays,
            #[cfg(all(feature = "credential-proxy", target_os = "linux"))]
            credential_proxy: Arc::default(),
            network_changes: network_changes.cloned(),
            dump: None,
            peer_gate: None,
            peer_watch: None,
            #[cfg(target_os = "linux")]
            rotation_gate: None,
            relay_only: false,
        }
    }

    /// Apply the private coordinator snapshot using only the installed mesh identity.
    #[cfg(all(feature = "credential-proxy", target_os = "linux"))]
    fn assign_credential_proxy(&mut self, input: &[u8]) -> Result<Vec<u8>, PluginError> {
        use infraternal_plugin_api::mesh_view::{MeshPeer, MeshView};
        use infraternal_plugin_secrets::proxy_node::NodeProxy;
        let mut role = self
            .credential_proxy
            .lock()
            .map_err(|_| PluginError::Rejected)?;
        if role.allowed.as_ref().is_some_and(|allowed| !allowed()) {
            role.clear();
            return Err(PluginError::Rejected);
        }
        let chunk = serde_json::from_slice(input).map_err(|_| PluginError::Rejected)?;
        let Some(assignment) = role
            .transfer
            .receive(chunk)
            .map_err(|_| PluginError::Rejected)?
        else {
            return serde_json::to_vec(&json!({"accepted": true, "complete": false}))
                .map_err(|_| PluginError::Rejected);
        };
        let mut owner = self.owner.lock().map_err(|_| PluginError::Rejected)?;
        let path = owner.path.clone().ok_or(PluginError::Rejected)?;
        let node = owner.node()?;
        let mesh = node
            .config()
            .filter(|_| node.active() && node.enabled())
            .map(|config| MeshView {
                node: config.node.0,
                addresses: vec![config.addresses.ipv4.into(), config.addresses.ipv6.into()],
                interface: crate::wireguard::INTERFACE.to_owned(),
                userspace_filter: false,
                peers: config
                    .peers
                    .iter()
                    .map(|(id, peer)| {
                        (
                            id.0,
                            MeshPeer {
                                addresses: vec![
                                    peer.peer.addresses.ipv4.into(),
                                    peer.peer.addresses.ipv6.into(),
                                ],
                                ssh_allowed: false,
                            },
                        )
                    })
                    .collect(),
            });
        // Only local enrolled device keys may verify scopes. The coordinator carries proofs.
        let accepted =
            NodeProxy::apply(&mut role.listener, &path, mesh.as_ref(), assignment, None).is_ok();
        let active = role.listener.as_ref().filter(|_| accepted);
        serde_json::to_vec(&json!({
            "accepted": accepted,
            "complete": true,
            "proxy_identity": active.map(NodeProxy::identity),
            "active_grants": active.map_or_else(Vec::new, NodeProxy::active_grants),
            "rejected_grants": active.map_or_else(Vec::new, NodeProxy::rejected_grants),
        }))
        .map_err(|_| PluginError::Rejected)
    }

    /// Attach the shared host [`infraternal_plugin_api::network_change::NetworkChanges`]
    /// bus to this plugin, its relay manager, and the macOS power-event underlay
    /// so relay recovery, direct recovery and the server link share one event stream (#580).
    #[must_use]
    pub fn with_network_changes(
        mut self,
        changes: &infraternal_plugin_api::network_change::NetworkChanges,
    ) -> Self {
        #[cfg(target_os = "macos")]
        crate::macos_node::underlay::set_network_changes(changes.clone());
        #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
        if let Some(relays) = &self.relays {
            relays.set_network_changes(changes.clone());
        }
        self.network_changes = Some(changes.clone());
        self
    }

    /// Make this the server process's embedded component, which hosts only the relay role (#1116).
    ///
    /// The server computer's mesh node is its own installed infraternal agent (D436, D512, #901),
    /// which the coordinator picks from the server agent mark. A second node on the same computer,
    /// with a second key and link, is never wanted, whether the server runs as root, as a person or
    /// as its own unprivileged account. So this component answers only the relay list and the two
    /// read-only views ([`RELAY_ONLY_ACTIONS`]) and refuses every other call, so it never makes a
    /// key, never takes a configuration and never brings a link up.
    #[must_use]
    pub fn relay_only(mut self) -> Self {
        self.relay_only = true;
        self
    }

    /// Answer one of the relay host's calls ([`RELAY_ONLY_ACTIONS`]) without a mesh node (#1116).
    ///
    /// Nothing here restores a node or reads its saved mesh state. The relay list goes to the
    /// relay manager, which needs the folder only for the relay's private HTTPS entrance (a
    /// socket) and saves no relay list while it serves its own relay; no names are refreshed,
    /// since the relay host has no mesh link to resolve them on. Without a relay manager the list
    /// is not saved either: the coordinator sends the role again after a restart. The status says
    /// the node is off and carries the relay's own status and the link to the server; the peer
    /// list is empty, since the relay host has no peers of its own.
    fn relay_only_call(&self, request: Request) -> Result<Vec<u8>, PluginError> {
        let value = match request {
            Request::Relays(list) => {
                #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
                {
                    let folder = self
                        .owner
                        .lock()
                        .map_err(|_| PluginError::Rejected)?
                        .path
                        .clone();
                    let outcome = self.relays.as_ref().map_or_else(
                        relays::SetListOutcome::unchanged,
                        |relays| {
                            relays.set_list(&list, folder.as_deref(), || std::io::Result::Ok(true))
                        },
                    );
                    json!(crate::relay_list::RelaysReply {
                        accepted: outcome.accepted,
                        dns_pending: false,
                        serving: outcome.serving,
                        websocket: outcome.websocket,
                        bind_refused: outcome.bind_refused,
                    })
                }
                #[cfg(not(all(feature = "relay", any(target_os = "linux", target_os = "macos"))))]
                {
                    let _ = list;
                    json!(crate::relay_list::RelaysReply {
                        accepted: true,
                        dns_pending: false,
                        serving: None,
                        websocket: false,
                        bind_refused: None,
                    })
                }
            }
            Request::Status => {
                #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
                let relay = self.relays.as_deref().map(relays::RelayManager::status);
                #[cfg(not(all(feature = "relay", any(target_os = "linux", target_os = "macos"))))]
                let relay: Option<serde_json::Value> = None;
                json!({
                    "state": "Off",
                    "version": null,
                    "addresses": null,
                    "peer_count": 0,
                    "relay_only": true,
                    "server_link": self.server_link,
                    "relay": relay,
                })
            }
            Request::Peers(page) => {
                validate_peer_cursor(None, &page)?;
                peer_page(
                    None,
                    &Counters::default(),
                    page.cursor.as_ref(),
                    page.presence,
                    |_| None,
                )?
            }
            _ => return Err(PluginError::Rejected),
        };
        serde_json::to_vec(&value).map_err(|_| PluginError::Rejected)
    }

    /// Put Linux direct-path notices on the existing coordinator transport.
    #[cfg(all(feature = "relay", target_os = "linux"))]
    #[must_use]
    pub fn with_relay_wakes(
        self,
        sender: Option<tokio::sync::broadcast::Sender<infraternal_protocol::RelayWake>>,
    ) -> Self {
        if let Some(relays) = &self.relays {
            relays.set_wake_sender(sender);
        }
        self
    }

    /// Return the attached host network-change bus, if one was provided
    /// (J1552 P2-5, #580).
    #[must_use]
    pub fn network_changes(
        &self,
    ) -> Option<&infraternal_plugin_api::network_change::NetworkChanges> {
        self.network_changes.as_ref()
    }

    /// Notify a sibling component only after Mesh has accepted a complete configuration.
    ///
    /// The observer receives the retained configuration, never an incoming partial chunk.
    #[must_use]
    pub fn with_configuration_observer(mut self, observer: ConfigurationObserver) -> Self {
        self.configuration_observer = Some(observer);
        self
    }

    /// Notify a sibling that may call back into Mesh, after the view is published.
    ///
    /// The observer above runs while the owner may be held, so it must only hand the
    /// view to a channel. A follower runs with no Mesh lock held, so it may enter the
    /// proxy, which in turn asks Mesh for its ingress exception. It runs once for each
    /// published view and never with a view a newer publication replaced.
    #[must_use]
    pub fn with_configuration_follower(mut self, follower: ConfigurationObserver) -> Self {
        self.configuration_follower = Some(follower);
        self
    }

    /// Accept only the coordinator peers `gate` admits: the infraternal agent passes a gate
    /// backed by its verified roster, so a server can no longer add a peer, swap a peer's
    /// `WireGuard` key or keep a removed host in this node's mesh (U5 S3, #801, D491). See
    /// [`crate::peer_gate`].
    ///
    /// The gate reaches three places: each chunk before the node sees it, the node itself (a
    /// restore and each complete revision), and, with [`Self::watch_peer_admission`], the
    /// installed peers whenever the roster changes. On macOS a node bound with
    /// [`Self::from_node`] was restored before this call: restore it with
    /// `Node::restore_with_peer_gate` so saved peers are filtered too (#876).
    #[must_use]
    pub fn with_peer_gate(mut self, gate: crate::peer_gate::PeerGate) -> Self {
        {
            let mut owner = self
                .owner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            owner.peer_gate = Some(gate.clone());
            if let Some(node) = owner.node.as_mut() {
                node.set_peer_gate(gate.clone());
            }
        }
        self.peer_gate = Some(gate);
        self
    }

    /// The roster peer gate this node checks peers against, if the host set one (#876). The
    /// infraternal agent's wiring checks read it; the node itself never needs it from outside.
    #[must_use]
    pub const fn peer_gate(&self) -> Option<&crate::peer_gate::PeerGate> {
        self.peer_gate.as_ref()
    }

    /// Whether a roster follower is running for this node (see [`Self::watch_peer_admission`]).
    #[must_use]
    pub const fn follows_peer_admission(&self) -> bool {
        self.peer_watch.is_some()
    }

    /// Reconcile installed peers whenever the host publishes a roster or begins re-join, and
    /// once at start. The watcher does not start an inactive node just to check its roster.
    #[must_use]
    pub fn watch_peer_admission<T: Send + Sync + 'static>(
        mut self,
        mut changes: tokio::sync::watch::Receiver<T>,
    ) -> Self {
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let owner = Arc::downgrade(&self.owner);
            let task = runtime.spawn(async move {
                loop {
                    changes.borrow_and_update();
                    let Some(owner) = owner.upgrade() else { break };
                    let _ = tokio::task::spawn_blocking(move || {
                        let mut state = owner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let Some(node) = state.node.as_mut()
                            && let Err(error) = node.reconcile_roster_peers()
                        {
                            tracing::warn!(%error, "mesh roster peer reconciliation stopped the node");
                        }
                    }).await;
                    if changes.changed().await.is_err() {
                        break;
                    }
                }
            });
            drop(self.peer_watch.replace(PeerWatch(task.abort_handle())));
        }
        self
    }

    /// Require a current signed relay role and return its withdrawal handle.
    #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
    pub fn protect_relay_role(
        &mut self,
        allowed: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> impl Fn(bool) + Send + Sync + use<> {
        let manager = self.relays.as_ref().map(|manager| {
            manager.require_role(allowed);
            Arc::downgrade(manager)
        });
        move |in_force| {
            if !in_force && let Some(manager) = manager.as_ref().and_then(std::sync::Weak::upgrade)
            {
                manager.revoke_role();
            }
        }
    }

    /// Require a current signed proxy role and return its withdrawal handle.
    #[cfg(all(feature = "credential-proxy", target_os = "linux"))]
    pub fn protect_credential_proxy_role(
        &mut self,
        allowed: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> impl Fn(bool) + Send + Sync + use<> {
        self.credential_proxy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allowed = Some(allowed);
        let role = Arc::downgrade(&self.credential_proxy);
        move |in_force| {
            if !in_force && let Some(role) = role.upgrade() {
                role.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear();
            }
        }
    }

    /// Require the roster's approval at the durable Linux key switch.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_rotation_gate(mut self, gate: impl RotationGate + 'static) -> Self {
        self.rotation_gate = Some(Arc::new(gate));
        self
    }

    /// Note that a view was published, under the lock that ordered it; the number
    /// goes to [`Self::follow`].
    fn publishing(&self) -> u64 {
        self.published.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Deliver `config` to the follower, unless a newer view was published since
    /// publication `generation`. Called with no Mesh lock held.
    fn follow(
        &self,
        generation: u64,
        config: Option<Config>,
        userspace_filter: bool,
    ) -> std::io::Result<()> {
        let Some(follower) = &self.configuration_follower else {
            return Ok(());
        };
        let _gate = self
            .follow_gate
            .lock()
            .map_err(|_| std::io::Error::other("Mesh follower unavailable"))?;
        if self.published.load(Ordering::Acquire) != generation {
            return Ok(());
        }
        follower(config, userspace_filter)
    }

    /// Report the proxy's process containment in `mesh.status`, because the proxy's Mesh
    /// listener is part of what this node exposes to its peers.
    #[must_use]
    pub fn with_proxy_containment(mut self, probe: ProxyContainmentProbe) -> Self {
        self.proxy_containment = Some(probe);
        self
    }

    /// Give the proxy controller a way to update this node's firewall after route application.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn proxy_ingress_observer(&self) -> ProxyIngressObserver {
        let owner = Arc::clone(&self.owner);
        Arc::new(move |proxy_ingress, confirmed| {
            let mut owner = owner
                .lock()
                .map_err(|_| std::io::Error::other("Mesh owner is unavailable"))?;
            owner
                .node()
                .map_err(|_| std::io::Error::other("Mesh state is unavailable"))?
                .set_proxy_ingress(proxy_ingress, confirmed)
        })
    }
}
impl Default for MeshNodePlugin {
    fn default() -> Self {
        Self {
            owner: Arc::new(SharedOwner::new(Owner {
                node: Some(Node::default()),
                path: None,
                restore_failed: false,
                peer_gate: None,
                applying: None,
            })),
            #[cfg(target_os = "linux")]
            apply_reads: Arc::default(),
            changed: AtomicBool::new(false),
            ensure_failed: false,
            configure_failed: false,
            server_link: infraternal_plugin_api::server_path::ServerLink::default(),
            configuration_observer: None,
            configuration_follower: None,
            published: std::sync::atomic::AtomicU64::new(0),
            follow_gate: Mutex::new(()),
            proxy_containment: None,
            #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
            relays: None,
            #[cfg(all(feature = "credential-proxy", target_os = "linux"))]
            credential_proxy: Arc::default(),
            network_changes: None,
            dump: None,
            peer_gate: None,
            peer_watch: None,
            #[cfg(target_os = "linux")]
            rotation_gate: None,
            relay_only: false,
        }
    }
}

/// Install the shared [`infraternal_plugin_api::network_change::NetworkChanges`]
/// bus for macOS power-event publication before restoring the Mac mesh node
/// (J1552 P2-5, #580).
#[cfg(target_os = "macos")]
pub fn set_macos_network_changes(changes: infraternal_plugin_api::network_change::NetworkChanges) {
    crate::macos_node::underlay::set_network_changes(changes);
}
/// A refusal reply the local CLI shows as a failed command with `message` (D303 error codes).
fn refusal(code: &str, message: &str) -> serde_json::Value {
    json!({"error": {"code": code}, "message": message})
}
// Advertise extensions only after an explicit probe; ordinary callers receive the legacy shape.
/// One key rotation step on this node's own interface key (#285, D166), and whether the step changed the key this
/// node presents. Prepare changes it only when it settles an ended operation whose candidate the link already
/// holds (J273 P3-3); commit and finish always raise the change notice.
fn rotation_response(
    node: &mut Node,
    request: Request,
    #[cfg(target_os = "linux")] gate: Option<&dyn RotationGate>,
) -> Result<(serde_json::Value, bool), PluginError> {
    let before = node.interface_key();
    #[cfg(target_os = "linux")]
    if gate.is_some()
        && before.is_none()
        && matches!(
            &request,
            Request::RotationPrepare(_) | Request::RotationCommit(_)
        )
    {
        return Err(node_action_error(&std::io::ErrorKind::NotConnected.into()));
    }
    let value = match request {
        Request::RotationPrepare(operation) => {
            #[cfg(target_os = "linux")]
            if let (Some(gate), Some(live)) = (gate, before) {
                gate.before_prepare(&operation.operation_id, operation.sequence, live.0)
                    .map_err(|error| node_action_error(&error))?;
            }
            let candidate = node
                .prepare_rotation(&operation.operation_id, operation.sequence)
                .map_err(|error| node_action_error(&error))?;
            #[cfg(target_os = "linux")]
            if let (Some(gate), Some(previous)) = (gate, before) {
                gate.prepared(
                    &operation.operation_id,
                    operation.sequence,
                    previous.0,
                    candidate.0,
                )
                .map_err(|error| node_action_error(&error))?;
            }
            json!({"public_key": candidate})
        }
        Request::RotationCommit(operation) => {
            #[cfg(target_os = "linux")]
            if let (Some(gate), Some(live)) = (gate, before) {
                let candidate = node
                    .prepared_rotation_key(&operation.operation_id, operation.sequence)
                    .map_err(|error| node_action_error(&error))?;
                gate.authorize_commit(
                    &operation.operation_id,
                    operation.sequence,
                    live.0,
                    candidate.0,
                )
                .map_err(|error| node_action_error(&error))?;
            }
            let identity = node
                .commit_rotation(&operation.operation_id, operation.sequence)
                .map_err(|error| node_action_error(&error))?;
            json!({"public_key": identity.public_key})
        }
        Request::RotationFinish(operation) => {
            node.finish_rotation(&operation.operation_id, operation.sequence)
                .map_err(|error| node_action_error(&error))?;
            json!({})
        }
        _ => return Err(PluginError::Rejected),
    };
    Ok((value, node.interface_key() != before))
}
/// The identity reply, offering each optional capability only when both the node and the requester support it.
///
/// `reported` is this node's LAN, global IPv6 and relay-reflexive candidates
/// ([`crate::candidates::lan_addresses`], [`crate::candidates::global_addresses`], #1085); they are sent only to a
/// coordinator that asked for candidates. `ipv4_only` is whether IPv6 is off on the mesh link (#578); it is
/// reported only to a coordinator that asked, because a strict older one would not know the field.
/// `side_port` is whether this node runs the side-mark receive rule with its second socket on
/// (#260, J1211); it too is reported only to a coordinator that asked.
fn identity_response(
    identity: Option<crate::dataplane::Identity>,
    requested: IdentityProbe,
    reported: crate::candidates::Reported,
    ipv4_only: bool,
    side_port: bool,
) -> Option<IdentityResponse> {
    identity.map(|identity| IdentityResponse {
        public_key: identity.public_key,
        port: identity.port,
        compact_access: identity.compact_access && requested.compact_access,
        key_rotation: identity.key_rotation && requested.key_rotation,
        authority_epoch: identity.authority_epoch && requested.authority_epoch,
        rotation_continuity: identity.rotation_continuity && requested.rotation_continuity,
        #[cfg(feature = "mesh-dns")]
        dns_names: identity.dns_names && requested.dns_names,
        candidates: requested.candidates,
        ipv6_state: requested.ipv6_state,
        ipv4_only: requested.ipv6_state && ipv4_only,
        global: reported.global.filter(|_| requested.candidates),
        relay_reflexive: reported.relay_reflexive.filter(|_| requested.candidates),
        lan: if requested.candidates {
            reported.lan
        } else {
            Vec::new()
        },
        routes: false,
        advertised: Vec::new(),
        side_socket: requested.side_socket,
        side_port: requested.side_socket && side_port,
    })
}
/// What `mesh.identity` and `mesh.up` answer: the node's key and port and the optional features both sides support.
#[derive(serde::Serialize)]
// These flags are independent optional wire fields so older strict decoders keep their current shape.
#[allow(clippy::struct_excessive_bools)]
struct IdentityResponse {
    public_key: crate::policy::model::PublicKey,
    port: u16,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    compact_access: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    key_rotation: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    authority_epoch: bool,
    /// True only when both sides negotiated operation continuity.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    rotation_continuity: bool,
    #[cfg(feature = "mesh-dns")]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    dns_names: bool,
    /// This node accepts `Peer::candidates` and walks them in order (#515).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    candidates: bool,
    /// This node understands subnet routes in its snapshots and reports what it advertises
    /// (D197 M3). Present only when the coordinator asked with `{"routes":true}`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    routes: bool,
    /// The networks this node advertises; present only with `routes`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    advertised: Vec<crate::policy::networks::Network>,
    /// This node's LAN candidates, for peers behind the same public address (#515).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    lan: Vec<std::net::SocketAddr>,
    /// This node's stable global IPv6 address, for peers that have IPv6 too (#1085).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    global: Option<std::net::SocketAddr>,
    /// Where this node's relay saw its mesh packets come from (#1085).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay_reflexive: Option<std::net::SocketAddr>,
    /// This node understands `Peer::ipv4_only` and reports its own IPv6 state (#578, J1142).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    ipv6_state: bool,
    /// IPv6 is off on the mesh link, so the node runs IPv4-only. Present only with `ipv6_state`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    ipv4_only: bool,
    /// This node understands `Peer::side_port` and reports whether it takes marked datagrams
    /// (#260, J1211). Present only when the coordinator asked with `{"side_socket":true}`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    side_socket: bool,
    /// This node runs `GotaTun`'s side-mark receive rule with its second socket on, so a peer may
    /// send it marked datagrams from its own second socket. Present only with `side_socket`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    side_port: bool,
}

/// Extend the private mesh control registry when the proxy role is compiled in.
#[cfg(all(feature = "credential-proxy", target_os = "linux"))]
static CREDENTIAL_PROXY_CONTROL_ACTIONS: std::sync::LazyLock<Vec<ActionDef>> =
    std::sync::LazyLock::new(|| {
        CONTROL_ACTIONS
            .iter()
            .copied()
            .chain([ActionDef {
                id: infraternal_plugin_secrets::proxy_policy::ASSIGNMENT_ACTION,
                summary: "Apply credential proxy role and grants",
                instructions: &["Apply this snapshot from the authenticated coordinator."],
                input: infraternal_plugin_api::SchemaRef("MeshCredentialProxyAssignment"),
                output: infraternal_plugin_api::SchemaRef("MeshAssignmentAccepted"),
                permission: infraternal_plugin_api::Permission::One("mesh.configure"),
                effect: infraternal_plugin_api::Effect::Write,
                target: infraternal_plugin_api::Target::Node,
                dry_run: infraternal_plugin_api::DryRun::Unsupported,
                opens: None,
                api_scope: None,
                fresh_passkey: false,
            }])
            .collect()
    });

impl AgentPlugin for MeshNodePlugin {
    #[cfg(feature = "relay")]
    fn receive_relay_wake(&mut self, wake: infraternal_protocol::RelayWake) {
        if let Some(relays) = &self.relays {
            relays.receive_wake(wake);
        }
    }

    fn preferred_server(&self) -> Option<std::net::IpAddr> {
        let preferred = (|| {
            // The owner's mutex alone, not `SharedOwner::lock`: discovery must not
            // wait for an in-flight configure and its firewall subprocesses.
            let mut owner = self.owner.state.lock().ok()?;
            // A configure holds the live node outside the mutex: answer from its
            // applied view. The node slot is empty then, so it must never be read
            // as "not yet restored".
            if let Some(view) = owner.applying {
                return view.preferred_server;
            }
            // The first call restores the node from its own saved state, with no
            // coordinator involved: observers must learn what it restored, or a node
            // that restarts while the coordinator is away serves nothing that follows
            // the mesh (D416).
            let restoring = owner.node.is_none();
            let node = owner.node().ok()?;
            let view = OwnerView::capture(node);
            let running = node.enabled() && view.active;
            // Saved relay intent starts only after DNS is refreshed for the active node.
            #[cfg(all(feature = "relay", feature = "mesh-dns", target_os = "linux"))]
            if running && let Some(manager) = &self.relays {
                activate_restored_relays(manager, node);
            }
            let restored = (restoring
                && (self.configuration_observer.is_some()
                    || self.configuration_follower.is_some()))
            .then(|| {
                (
                    running.then(|| node.config().cloned()).flatten(),
                    access_enforcement(node) == "userspace",
                )
            });
            // Published while the owner is still held: a concurrent `mesh.configure` or
            // `mesh.down` waits for this, so its newer view is published after the
            // restored one and never overwritten by it. The observer only hands the
            // view to a watch channel and takes no plugin lock. Followers that may
            // enter Mesh again (the proxy) run below, once the owner is released.
            let generation = restored.as_ref().map(|_| self.publishing());
            if let Some((config, userspace_filter)) = &restored
                && let Some(observer) = &self.configuration_observer
                && let Err(error) = observer(config.clone(), *userspace_filter)
            {
                infraternal_plugin_api::log_line!(
                    "Mesh node: the restored configuration could not be published ({error})"
                );
            }
            drop(owner);
            // The followers may enter Mesh again (the proxy asks for its ingress
            // exception), so they run only once the owner is free.
            if let (Some((config, userspace_filter)), Some(generation)) = (restored, generation)
                && let Err(error) = self.follow(generation, config, userspace_filter)
            {
                infraternal_plugin_api::log_line!(
                    "Mesh node: the restored configuration could not be followed ({error})"
                );
            }
            view.preferred_server
        })();
        #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
        if let Some(relays) = &self.relays {
            relays.restore_schedule();
        }
        preferred
    }
    fn set_server_link(&mut self, link: &infraternal_plugin_api::server_path::ServerLink) {
        self.server_link = link.clone();
        #[cfg(all(feature = "credential-proxy", target_os = "linux"))]
        if link.kind == infraternal_plugin_api::server_path::ServerLinkKind::Disconnected {
            self.credential_proxy
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
    }

    fn descriptor(&self) -> &'static PluginDescriptor {
        &DESCRIPTOR
    }
    fn has_cli(&self) -> bool {
        true
    }
    fn human_status_action(&self, action: &str) -> Option<&'static str> {
        matches!(action, "mesh.up" | "mesh.down").then_some("mesh.status")
    }
    fn present(
        &self,
        action: &str,
        output: &[u8],
        width: usize,
    ) -> Result<infraternal_plugin_api::present::Presented, PluginError> {
        crate::node_presentation::present(action, output, width)
    }
    fn control_actions(&self) -> &'static [ActionDef] {
        #[cfg(all(feature = "credential-proxy", target_os = "linux"))]
        {
            &CREDENTIAL_PROXY_CONTROL_ACTIONS
        }
        #[cfg(not(all(feature = "credential-proxy", target_os = "linux")))]
        CONTROL_ACTIONS
    }
    fn take_events(&mut self) -> Vec<(&'static str, Vec<u8>)> {
        // Both marks are taken every time, so a relay observation never waits behind another
        // change; the coordinator then asks for candidates again (#1085).
        #[cfg(all(feature = "relay", target_os = "linux"))]
        let relayed = self
            .relays
            .as_ref()
            .is_some_and(|relays| relays.take_reflexive_change());
        #[cfg(not(all(feature = "relay", target_os = "linux")))]
        let relayed = false;
        if self.changed.swap(false, Ordering::AcqRel) || relayed {
            vec![("mesh.changed", b"{}".to_vec())]
        } else {
            Vec::new()
        }
    }
    /// Serves status and peer pages from the last applied view during configure.
    #[cfg(target_os = "linux")]
    fn concurrent_read(
        &self,
        action: &str,
        ready: infraternal_plugin_api::ReadReady,
    ) -> Option<infraternal_plugin_api::ConcurrentRead> {
        let action = match action {
            "mesh.status" => "mesh.status",
            "mesh.peers" => "mesh.peers",
            _ => return None,
        };
        let slot = self.apply_reads.clone();
        let ready = Arc::downgrade(&ready);
        if let Ok(mut readers) = slot.ready.lock()
            && !readers.iter().any(|reader| reader.ptr_eq(&ready))
        {
            readers.push(ready);
        }
        #[cfg(feature = "relay")]
        let relays = self.relays.as_ref().map(Arc::downgrade);
        Some(Arc::new(move |input| {
            let view = slot.view.lock().ok()?.clone()?;
            Some((|| {
                let value = match parse_action(action, input)? {
                    Request::Status => {
                        return serde_json::to_vec(&view.status).map_err(|_| PluginError::Rejected);
                    }
                    Request::Peers(page) => {
                        validate_peer_cursor(view.config.as_ref(), &page)?;
                        peer_page(
                            view.config.as_ref(),
                            view.counters.as_ref().map_err(|error| *error)?,
                            page.cursor.as_ref(),
                            page.presence,
                            |node| {
                                #[cfg(feature = "relay")]
                                {
                                    relays.as_ref()?.upgrade()?.active_relay(node)
                                }
                                #[cfg(not(feature = "relay"))]
                                {
                                    let _ = node;
                                    None
                                }
                            },
                        )?
                    }
                    _ => return Err(PluginError::UnknownAction),
                };
                serde_json::to_vec(&value).map_err(|_| PluginError::Rejected)
            })())
        }))
    }
    fn call(&mut self, action: &str, input: &[u8]) -> Result<Vec<u8>, PluginError> {
        // The embedded relay host never becomes a mesh node (#1116): refused before any state is
        // read, so not even a restore runs for an action outside its list.
        if self.relay_only && !RELAY_ONLY_ACTIONS.contains(&action) {
            return Err(PluginError::Rejected);
        }
        #[cfg(all(feature = "credential-proxy", target_os = "linux"))]
        if action == infraternal_plugin_secrets::proxy_policy::ASSIGNMENT_ACTION {
            return self.assign_credential_proxy(input);
        }
        let request = match parse_action(action, input)? {
            Request::Configure(chunk) => return self.apply_configuration(*chunk),
            // Outside reachability checks (#705) touch no mesh state and must never wait on this
            // thread: both answer at once, before the owner lock.
            Request::IngressProbe(probe) => {
                return serde_json::to_vec(
                    &infraternal_mesh_node::ingress_probe::probes().answer(probe),
                )
                .map_err(|_| PluginError::Rejected);
            }
            Request::IngressExpect(expect) => {
                return serde_json::to_vec(
                    &infraternal_mesh_node::ingress_probe::expectations().answer(&expect),
                )
                .map_err(|_| PluginError::Rejected);
            }
            request => request,
        };
        // The relay host answers its calls without restoring a node: a restore
        // would read leftover mesh state and could bring a second link up (#1116).
        if self.relay_only {
            return self.relay_only_call(request);
        }
        #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
        let mut relay_identity_changed = false;
        // Proxy callbacks update this node's firewall, so release the Mesh owner lock before
        // notifying the sibling component to preserve one-way lock ordering.
        let (result, observed_config) = {
            let mut owner = self.owner.lock().map_err(|_| PluginError::Rejected)?;
            let owner_path = owner.path.clone();
            let node = owner.node()?;
            let result = match request {
                Request::Identity {
                    compact_access,
                    #[cfg(feature = "mesh-dns")]
                    dns_names,
                    key_rotation,
                    authority_epoch,
                    rotation_continuity,
                    candidates,
                    ipv6_state,
                    routes,
                    side_socket,
                } => {
                    let requested = IdentityProbe {
                        compact_access,
                        #[cfg(feature = "mesh-dns")]
                        dns_names,
                        key_rotation,
                        authority_epoch,
                        rotation_continuity,
                        // Offered only by an engine that walks the list it would receive.
                        candidates: candidates && walks_candidates(node),
                        ipv6_state,
                        // Answered only by an engine that installs the networks it would receive.
                        routes: routes && understands_routes(node),
                        side_socket,
                    };
                    let candidates = requested.candidates;
                    let identity =
                        startup_result(node.ensure(), &mut self.ensure_failed, "activate")?;
                    // The relay observation exists only where the probe can leave from the mesh port.
                    // It is read (and its change mark taken) only for a reply that carries it.
                    #[cfg(all(feature = "relay", target_os = "linux"))]
                    let relay_reflexive = self
                        .relays
                        .as_ref()
                        .filter(|_| candidates && identity.is_some())
                        .and_then(|relays| relays.take_relay_reflexive());
                    #[cfg(not(all(feature = "relay", target_os = "linux")))]
                    let relay_reflexive = None;
                    let reported = match (&identity, candidates) {
                        (Some(identity), true) => {
                            // The node's own mesh addresses are never candidates.
                            let own: Vec<std::net::IpAddr> =
                                node.config().map_or_default(|config| {
                                    vec![config.addresses.ipv4.into(), config.addresses.ipv6.into()]
                                });
                            crate::candidates::Reported {
                                lan: crate::candidates::lan_addresses(identity.port, &own),
                                global: crate::candidates::global_addresses(identity.port, &own)
                                    .first()
                                    .copied(),
                                relay_reflexive,
                            }
                        }
                        _ => crate::candidates::Reported::default(),
                    };
                    let answer_routes = requested.routes;
                    let mut response = identity_response(
                        identity,
                        requested,
                        reported,
                        ipv4_only(node),
                        side_port(node),
                    );
                    if answer_routes && let Some(response) = response.as_mut() {
                        response.routes = true;
                        response.advertised = advertised_routes(node);
                    }
                    json!(response)
                }
                Request::Routes => routes_view(node),
                Request::RoutesAdvertise(texts) => match parse_networks(&texts) {
                    Err(message) => refusal("usage", &message),
                    Ok(networks) => match change_advertised(node, networks, true) {
                        Ok(changed) => {
                            if changed {
                                self.changed.store(true, Ordering::Release);
                            }
                            routes_view(node)
                        }
                        Err(message) => refusal("failed", message),
                    },
                },
                Request::RoutesWithdraw(texts) => match parse_networks(&texts) {
                    Err(message) => refusal("usage", &message),
                    Ok(networks) => match change_advertised(node, networks, false) {
                        Ok(changed) => {
                            if changed {
                                self.changed.store(true, Ordering::Release);
                            }
                            routes_view(node)
                        }
                        Err(message) => refusal("failed", message),
                    },
                },
                Request::Up => {
                    json!(identity_response(
                        Some(node.up().map_err(|error| node_action_error(&error))?),
                        IdentityProbe::default(),
                        crate::candidates::Reported::default(),
                        false,
                        false,
                    ))
                }
                request @ (Request::RotationPrepare(_)
                | Request::RotationCommit(_)
                | Request::RotationFinish(_)) => {
                    let (value, key_changed) = rotation_response(
                        node,
                        request,
                        #[cfg(target_os = "linux")]
                        self.rotation_gate.as_deref(),
                    )?;
                    if key_changed {
                        self.changed.store(true, Ordering::Release);
                        #[cfg(all(
                            feature = "relay",
                            any(target_os = "linux", target_os = "macos")
                        ))]
                        {
                            relay_identity_changed = true;
                        }
                    }
                    value
                }
                Request::Down => {
                    #[cfg(all(feature = "credential-proxy", target_os = "linux"))]
                    {
                        self.credential_proxy
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clear();
                    }
                    node.down().map_err(|error| node_action_error(&error))?;
                    json!({"state":"Off","version":null})
                }
                Request::Status => self.status_value(node, owner_path.as_deref()),
                Request::Configure(_) => return Err(PluginError::Rejected),
                Request::IngressProbe(_) | Request::IngressExpect(_) => {
                    return Err(PluginError::Rejected);
                }
                Request::PublishAssignment(assignment) => {
                    let path = owner_path.as_deref().ok_or(PluginError::Rejected)?;
                    // A storage failure is retryable. A peer that predates this action refuses it.
                    let accepted = crate::node_state::set_publish_assignment(
                        path,
                        assignment.assigned,
                    )
                    .map_err(
                        |error| tracing::warn!(%error, "mesh: could not save Publish assignment"),
                    )
                    .is_ok();
                    json!({"accepted": accepted})
                }
                Request::Relays(list) => {
                    #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
                    let managed = self.relays.is_some();
                    #[cfg(not(all(
                        feature = "relay",
                        any(target_os = "linux", target_os = "macos")
                    )))]
                    let managed = false;
                    if !managed
                        && let Some(path) = owner_path.as_deref()
                        && let Err(error) = crate::relay_list::save(path, &list)
                    {
                        tracing::warn!(%error, "mesh: could not save the relay list");
                    }
                    #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
                    let outcome = self.relays.as_ref().map_or_else(
                        relays::SetListOutcome::unchanged,
                        |relays| {
                            relays.set_list(&list, owner_path.as_deref(), || {
                                #[cfg(all(feature = "mesh-dns", target_os = "linux"))]
                                {
                                    relay_dns_refresh(node)
                                }
                                #[cfg(not(all(feature = "mesh-dns", target_os = "linux")))]
                                {
                                    #[cfg(feature = "mesh-dns")]
                                    node.refresh_dns();
                                    Ok(true)
                                }
                            })
                        },
                    );
                    #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
                    let (accepted, serving, websocket, bind_refused) = (
                        outcome.accepted,
                        outcome.serving,
                        outcome.websocket,
                        outcome.bind_refused,
                    );
                    #[cfg(not(all(
                        feature = "relay",
                        any(target_os = "linux", target_os = "macos")
                    )))]
                    let accepted = true;
                    #[cfg(not(all(
                        feature = "relay",
                        any(target_os = "linux", target_os = "macos")
                    )))]
                    let serving: Option<u16> = None;
                    #[cfg(not(all(
                        feature = "relay",
                        any(target_os = "linux", target_os = "macos")
                    )))]
                    let websocket = false;
                    #[cfg(not(all(
                        feature = "relay",
                        any(target_os = "linux", target_os = "macos")
                    )))]
                    let bind_refused = None;
                    #[cfg(all(feature = "relay", feature = "mesh-dns", target_os = "linux"))]
                    let dns_pending = node.active()
                        && self
                            .relays
                            .as_ref()
                            .is_some_and(|manager| manager.dns_pending());
                    #[cfg(not(all(feature = "relay", feature = "mesh-dns", target_os = "linux")))]
                    let dns_pending = false;
                    json!(crate::relay_list::RelaysReply {
                        accepted,
                        dns_pending,
                        serving,
                        websocket,
                        bind_refused,
                    })
                }
                Request::Peers(page) => {
                    validate_peer_cursor(node.config(), &page)?;
                    // One kernel dump per listing: the first page reads the device, the pages after it reuse that
                    // reading, so a listing of N pages costs one dump, not N.
                    let reuse = page.cursor.is_some()
                        && self
                            .dump
                            .as_ref()
                            .is_some_and(|(at, _)| at.elapsed() < DUMP_REUSE);
                    if !reuse {
                        let counters = if node.active() {
                            read_counters(node)?
                        } else {
                            Counters::default()
                        };
                        self.dump = Some((std::time::Instant::now(), counters));
                    }
                    let (_, counters) = self.dump.as_ref().ok_or(PluginError::Rejected)?;
                    peer_page(
                        node.config(),
                        counters,
                        page.cursor.as_ref(),
                        page.presence,
                        |node| {
                            #[cfg(all(
                                feature = "relay",
                                any(target_os = "linux", target_os = "macos")
                            ))]
                            {
                                self.relays.as_ref()?.active_relay(node)
                            }
                            #[cfg(not(all(
                                feature = "relay",
                                any(target_os = "linux", target_os = "macos")
                            )))]
                            {
                                let _ = node;
                                None
                            }
                        },
                    )?
                }
            };
            #[cfg(all(feature = "relay", feature = "mesh-dns", target_os = "linux"))]
            if let Some(manager) = &self.relays {
                // A new mesh identity can change how named relay paths authenticate,
                // so their host DNS is checked again (#705).
                if relay_identity_changed {
                    manager.recheck_named_paths(|| relay_dns_refresh(node));
                }
                if matches!(action, "mesh.identity" | "mesh.up") {
                    activate_restored_relays(manager, node);
                }
            }
            let observed_config = matches!(
                action,
                "mesh.identity" | "mesh.up" | "mesh.down" | "mesh.status"
            )
            .then(|| {
                (
                    node.config().cloned(),
                    access_enforcement(node) == "userspace",
                )
            });
            (result, observed_config)
        };
        #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
        if action == "mesh.down"
            && let Some(relays) = &self.relays
        {
            relays.mesh_down();
        }
        #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
        if relay_identity_changed && let Some(relays) = &self.relays {
            relays.identity_changed();
        }
        if matches!(
            action,
            "mesh.up" | "mesh.down" | "mesh.rotation.commit" | "mesh.rotation.finish"
        ) {
            self.changed.store(true, Ordering::Release);
        }
        // A configuration gives relays their deadlines in `apply_configuration`.
        #[cfg(all(feature = "relay", any(target_os = "linux", target_os = "macos")))]
        if matches!(action, "mesh.up" | "mesh.status" | "mesh.identity")
            && let Some(relays) = &self.relays
        {
            relays.restore_schedule();
        }
        #[cfg(all(feature = "relay", target_os = "linux"))]
        if action == "mesh.relays"
            && let Some(relays) = &self.relays
        {
            relays.refresh_direct();
        }
        if let Some((config, userspace_filter)) = observed_config {
            let generation = self.publishing();
            if let Some(observer) = &self.configuration_observer {
                observer(config.clone(), userspace_filter)
                    .map_err(|error| node_action_error(&error))?;
            }
            self.follow(generation, config, userspace_filter)
                .map_err(|error| node_action_error(&error))?;
        }
        serde_json::to_vec(&result).map_err(|_| PluginError::Rejected)
    }
}

/// Whether this node installs and enforces the subnet routes it receives (D197 M3), so the coordinator may
/// send them: always. A Linux node's `GotaTun` packet filter polices routed and forwarded flows at the TUN
/// edge (D164, D384). A Mac is a client of subnet routes (#580): its `GotaTun` device routes the networks it
/// may reach into its utun (root mode itself, user mode through the helper), and never serves networks, so
/// its forwarding switch stays off. The probe keeps the question for nodes that cannot answer it.
const fn understands_routes(_node: &Node) -> bool {
    true
}

/// The networks this node advertises, as the coordinator's probe reads them. A node that cannot read its
/// list answers with none rather than an old one: nothing is routed without the node's current word.
#[cfg(target_os = "linux")]
fn advertised_routes(node: &Node) -> Vec<crate::policy::networks::Network> {
    node.advertised_routes()
        .map_or_default(|networks| networks.into_iter().collect())
}

/// A Mac is a client of subnet routes only; it advertises none.
#[cfg(target_os = "macos")]
fn advertised_routes(_node: &Node) -> Vec<crate::policy::networks::Network> {
    Vec::new()
}

/// Add (`add`) or remove networks from the advertised list; removing none removes all. Returns whether the
/// list changed, so the coordinator is told (`mesh.changed`) only when there is news.
#[cfg(target_os = "linux")]
fn change_advertised(
    node: &mut Node,
    networks: Vec<crate::policy::networks::Network>,
    add: bool,
) -> Result<bool, &'static str> {
    let before = node
        .advertised_routes()
        .map_err(|_| "The advertised networks could not be read from this host's mesh state.")?;
    let mut after = before.clone();
    if add {
        after.extend(networks);
    } else if networks.is_empty() {
        after.clear();
    } else {
        for network in &networks {
            after.remove(network);
        }
    }
    if after.len() > MAX_ADVERTISED_NETWORKS {
        return Err("A host advertises at most 64 networks.");
    }
    if add
        && after
            .iter()
            .any(|a| after.iter().any(|b| b != a && b.overlaps(*a)))
    {
        return Err(
            "A new network overlaps one this host already advertises; withdraw the old one first.",
        );
    }
    if after == before {
        return Ok(false);
    }
    node.set_advertised_routes(&after)
        .map_err(|_| "The advertised networks could not be saved; run the command as root.")?;
    Ok(true)
}

/// Subnet routers run on Linux only in this slice (D197 M3).
#[cfg(target_os = "macos")]
fn change_advertised(
    _node: &mut Node,
    _networks: Vec<crate::policy::networks::Network>,
    _add: bool,
) -> Result<bool, &'static str> {
    Err("This Mac can use subnet routes but cannot offer networks to the mesh.")
}

/// Whether the route to a network behind a router peer is installed on this node, and why not.
fn network_route_state(
    node: &Node,
    network: crate::policy::networks::Network,
) -> serde_json::Value {
    node.network_route_state(network)
}

/// Whether this Linux node forwards for the networks it serves.
#[cfg(target_os = "linux")]
fn forwarding_state(node: &Node) -> serde_json::Value {
    node.forwarding_state()
}

/// A Mac never routes for the mesh in this slice.
#[cfg(target_os = "macos")]
fn forwarding_state(_node: &Node) -> serde_json::Value {
    json!({"state": "idle"})
}

/// What `mesh routes` shows: the advertised list, the approved networks this node serves (and to how many
/// peers), and the networks it reaches through other machines, with whether each route is installed.
fn routes_view(node: &Node) -> serde_json::Value {
    use std::collections::BTreeMap;
    let mut serving: BTreeMap<String, (usize, bool)> = BTreeMap::new();
    let mut reachable = Vec::new();
    if let Some(config) = node.config() {
        for (peer_id, policy) in &config.peers {
            for served in &policy.networks.served {
                let entry = serving
                    .entry(served.network.to_string())
                    .or_insert((0, !served.keep_source));
                entry.0 += 1;
            }
            for through in &policy.networks.through {
                #[cfg(feature = "mesh-dns")]
                let name = config.peer_names.get(peer_id).cloned();
                #[cfg(not(feature = "mesh-dns"))]
                let name: Option<String> = None;
                reachable.push(json!({
                    "network": through.network,
                    "via": name,
                    "via_node": peer_id,
                    "access": policy_summary(&through.outbound),
                    "installed": network_route_state(node, through.network),
                }));
            }
        }
    }
    let serving: Vec<_> = serving
        .into_iter()
        .map(|(network, (peers, masquerade))| {
            json!({"network": network, "peers": peers, "masquerade": masquerade})
        })
        .collect();
    json!({
        "advertised": advertised_routes(node),
        "serving": serving,
        "forwarding": forwarding_state(node),
        "reachable": reachable,
    })
}

/// Whether this node runs IPv4-only because IPv6 is off on its mesh link (#578, J1142).
#[cfg(target_os = "linux")]
fn ipv4_only(node: &Node) -> bool {
    node.ipv4_only()
}

/// The Mac node installs the mesh's IPv6 address on its own interface, which has no IPv6-off switch.
#[cfg(target_os = "macos")]
fn ipv4_only(_node: &Node) -> bool {
    false
}

/// Whether this node runs `GotaTun` with the second socket on, so peers may send it marks (#260, J1211).
fn side_port(node: &Node) -> bool {
    node.side_socket()
}

/// The Linux `GotaTun` engine's health for the status; null under kernel `WireGuard`.
#[cfg(target_os = "linux")]
fn engine_health(node: &Node) -> serde_json::Value {
    json!(node.engine_health())
}

/// The Mac node does not report engine health yet.
#[cfg(target_os = "macos")]
fn engine_health(_node: &Node) -> serde_json::Value {
    serde_json::Value::Null
}

/// Whether this node's engine walks an ordered candidate list (#515), and so may tell the
/// coordinator it accepts one: always, because `GotaTun` walks its candidate lists with the same
/// bookkeeping on Linux and the Mac (#515, J704), and reports its LAN addresses.
const fn walks_candidates(_node: &Node) -> bool {
    true
}

/// Name the packet path that actually enforces this node's access rules: the `GotaTun` TUN
/// boundary in userspace (D384).
#[cfg(target_os = "linux")]
fn access_enforcement(_node: &Node) -> &'static str {
    "userspace"
}

/// macOS always enforces access rules at the userspace `GotaTun` TUN boundary.
#[cfg(target_os = "macos")]
fn access_enforcement(_node: &Node) -> &'static str {
    crate::macos_node::ENFORCEMENT
}

/// Serialize the optional Linux-only kernel guard, or report no separate guard on macOS.
#[cfg(target_os = "linux")]
fn kernel_guard_status(node: &Node) -> serde_json::Value {
    json!(node.kernel_guard_status())
}

/// macOS applies the filter in userspace and has no separate kernel guard state.
#[cfg(target_os = "macos")]
fn kernel_guard_status(_node: &Node) -> serde_json::Value {
    serde_json::Value::Null
}

/// Both node types read the counters of the engine they run.
fn read_counters(node: &mut Node) -> Result<Counters, PluginError> {
    node.counters().map_err(|error| node_action_error(&error))
}

impl infraternal_plugin_api::ComponentPlugin for MeshNodePlugin {
    fn descriptor(&self) -> &'static PluginDescriptor {
        &DESCRIPTOR
    }
    fn status(&self) -> infraternal_plugin_api::PluginStatus {
        use infraternal_plugin_api::{PluginState, PluginStatus};
        let view = self.owner.view(false).unwrap_or(OwnerView {
            stopping: true,
            ..OwnerView::default()
        });
        let active = view.active;
        let stopping = view.stopping;
        PluginStatus {
            state: if stopping {
                PluginState::Stopping
            } else if active {
                PluginState::On
            } else {
                PluginState::Off
            },
            active_work: usize::from(active || stopping),
        }
    }
    fn set_enabled(&self, enabled: bool) -> infraternal_plugin_api::PluginOperation<'_, ()> {
        Box::pin(async move {
            // Component adapters invoke this boundary off their dispatch reactor,
            // just as the synchronous action registry does. Down returns only
            // after kernel state and the owned idle socket have retired.
            let (config, userspace_filter) = {
                let mut owner = self.owner.lock().map_err(|_| "Mesh owner unavailable.")?;
                let node = owner
                    .node()
                    .map_err(|error| plugin_action_message(error, "Mesh state unavailable."))?;
                if enabled {
                    node.up()
                        .map_err(|error| node_action_message(&error, "Mesh start failed."))?;
                } else {
                    node.down()
                        .map_err(|error| node_action_message(&error, "Mesh stop failed."))?;
                }
                (
                    node.config().cloned(),
                    access_enforcement(node) == "userspace",
                )
            };
            let generation = self.publishing();
            let refused = |error: std::io::Error| {
                node_action_message(&error, "Mesh publication routes could not be updated.")
            };
            if let Some(observer) = &self.configuration_observer {
                observer(config.clone(), userspace_filter).map_err(refused)?;
            }
            self.follow(generation, config, userspace_filter)
                .map_err(refused)?;
            self.changed.store(true, Ordering::Release);
            Ok(())
        })
    }
}

/// A restored view is published before any later change can be, and only once.
#[cfg(all(test, target_os = "linux"))]
#[path = "node_restore_publication_tests.rs"]
mod restore_publication_tests;

/// Node action checks that need a Linux kernel or network namespace.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    /// The server process's embedded component hosts the relay only (#1116): every call that could
    /// make a key, take a configuration or bring a link up is refused before any state is read,
    /// so its folder stays empty. Without the switch, a root server's child would be a second mesh
    /// node on the server computer, beside its own infraternal agent.
    #[test]
    fn a_relay_only_component_refuses_every_mesh_node_call_and_writes_nothing() {
        let directory = std::env::temp_dir().join(format!(
            "relay-only-mesh-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let mut plugin = MeshNodePlugin::new(&directory).relay_only();
        for action in [
            "mesh.identity",
            "mesh.up",
            "mesh.down",
            "mesh.configure",
            "mesh.candidates",
            "mesh.rotation.prepare",
            "mesh.rotation.commit",
            "mesh.rotation.finish",
        ] {
            assert_eq!(
                plugin.call(action, b"{}"),
                Err(PluginError::Rejected),
                "{action} must be refused on the relay host"
            );
        }
        assert!(
            std::fs::read_dir(&directory).unwrap().next().is_none(),
            "a relay-only component wrote mesh state"
        );
        assert!(!RELAY_ONLY_ACTIONS.contains(&"mesh.identity"));
        assert!(RELAY_ONLY_ACTIONS.contains(&crate::relay_list::ACTION));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// The relay host answers its own three calls (the relay list, status and peers) without a
    /// mesh node (#1116). Neither an empty folder nor one holding leftover mesh state is read or
    /// written, and no node is restored: a restore of leftover state could bring a second link
    /// up on the server computer, and an unsafe leftover would make the relay list fail.
    #[test]
    fn a_relay_only_component_answers_its_calls_without_restoring_a_node() {
        use std::os::unix::fs::symlink;
        let empty = crate::node_state::tests::Directory::new();
        let leftover = crate::node_state::tests::Directory::new();
        let unrelated = leftover.0.join("unrelated");
        std::fs::write(&unrelated, b"keep").unwrap();
        symlink(&unrelated, leftover.0.join("mesh-interface.json")).unwrap();
        std::fs::write(leftover.0.join("mesh-private-key"), b"leftover").unwrap();
        let listing = |directory: &std::path::Path| {
            let mut names = std::fs::read_dir(directory)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>();
            names.sort();
            names
        };
        for directory in [&empty.0, &leftover.0] {
            let before = listing(directory);
            let mut plugin = MeshNodePlugin::new(directory).relay_only();
            let mut answer = |action: &str, input: &[u8]| -> serde_json::Value {
                serde_json::from_slice(&plugin.call(action, input).unwrap()).unwrap()
            };
            // Taken, with no name refresh pending (the reply leaves a false flag out).
            let relays = answer("mesh.relays", br#"{"relays":[],"serve":null}"#);
            assert!(relays["accepted"].is_boolean(), "{relays}");
            assert!(relays.get("dns_pending").is_none(), "{relays}");
            let status = answer("mesh.status", b"{}");
            assert_eq!(status["state"], "Off");
            assert_eq!(status["relay_only"], true);
            let peers = answer("mesh.peers", b"{}");
            assert_eq!(peers["peers"], json!([]));
            assert!(plugin.owner.lock().unwrap().node.is_none());
            assert_eq!(listing(directory), before, "{}", directory.display());
        }
        assert_eq!(std::fs::read(&unrelated).unwrap(), b"keep");
        assert_eq!(
            std::fs::read(leftover.0.join("mesh-private-key")).unwrap(),
            b"leftover"
        );
    }
    /// Embedded infraternal agents have no tracing subscriber; repeated restore failures still reach stderr once.
    #[test]
    #[cfg(target_os = "linux")]
    fn restore_failure_reaches_stderr_without_a_tracing_subscriber() {
        const CHILD: &str = "INFRATERNAL_MESH_RESTORE_DIAGNOSTIC_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let directory =
                std::env::temp_dir().join(format!("missing-mesh-{}", std::process::id()));
            let mut plugin = MeshNodePlugin::new(&directory);
            for _ in 0..3 {
                assert!(plugin.call("mesh.identity", b"{}").is_err());
            }
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "node_actions::tests::restore_failure_reaches_stderr_without_a_tracing_subscriber",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .expect("run diagnostic child");
        assert!(output.status.success());
        let stderr = String::from_utf8(output.stderr).expect("UTF-8 diagnostic");
        assert_eq!(
            stderr
                .matches("Mesh node failed phase=restore kind=NotFound")
                .count(),
            1,
            "{stderr}"
        );
        assert!(
            !stderr.contains("missing-mesh-"),
            "paths do not enter diagnostics"
        );
    }
    use super::*;

    /// A valid coordinator assignment cannot start a proxy without a signed role.
    #[cfg(feature = "credential-proxy")]
    #[test]
    fn a_proxy_assignment_needs_the_signed_host_role() {
        let dir = std::env::temp_dir();
        let mut plugin = MeshNodePlugin::from_node_at(Node::default(), &dir, None);
        let input = br#"{"offset":0,"total":0,"assignment":{"node":1,"generation":1,"assigned":true,"grants":[]}}"#;
        let _withdraw = plugin.protect_credential_proxy_role(Arc::new(|| false));
        assert_eq!(
            plugin.assign_credential_proxy(input),
            Err(PluginError::Rejected)
        );
    }

    /// A refused configuration reaches stderr once per streak, with the error behind it (#578),
    /// and an applied one ends the streak so the next refusal is reported again.
    #[test]
    fn a_refused_configuration_is_reported_once_per_streak() {
        const CHILD: &str = "INFRATERNAL_MESH_CONFIGURE_DIAGNOSTIC_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let mut failed = false;
            let refusal = || Err(std::io::Error::from_raw_os_error(13));
            for _ in 0..3 {
                assert_eq!(
                    configure_result(refusal(), &mut failed),
                    Err(PluginError::Rejected)
                );
            }
            assert_eq!(configure_result(Ok(true), &mut failed), Ok(true));
            assert!(configure_result(refusal(), &mut failed).is_err());
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "node_actions::tests::a_refused_configuration_is_reported_once_per_streak",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .expect("run diagnostic child");
        assert!(output.status.success());
        let stderr = String::from_utf8(output.stderr).expect("UTF-8 diagnostic");
        assert_eq!(
            stderr
                .matches("Mesh configuration was refused: Permission denied (os error 13) (kind=PermissionDenied).")
                .count(),
            2,
            "{stderr}"
        );
    }

    /// `mesh.status` exposes only the live public identity needed to verify persistence.
    #[test]
    fn status_reports_its_public_mesh_key_without_private_material() {
        use crate::{dataplane::Identity, policy::model::PublicKey};

        let mut plugin = MeshNodePlugin::from_node(Node::with_identity_for_action_test(Identity {
            public_key: PublicKey([7; 32]),
            port: 44000,
            compact_access: false,
            #[cfg(feature = "mesh-dns")]
            dns_names: false,
            key_rotation: false,
            authority_epoch: false,
            rotation_continuity: false,
        }));
        let status: serde_json::Value =
            serde_json::from_slice(&plugin.call("mesh.status", b"{}").expect("mesh status"))
                .expect("status JSON");

        assert_eq!(status["public_key"], json!(vec![7; 32]));
        assert!(status.get("private_key").is_none());
    }

    /// Publish assignment uses its own action and survives a fresh node plugin instance.
    #[test]
    fn publish_node_assignment_is_persisted_for_status() {
        let directory = crate::node_state::tests::Directory::new();
        let mut plugin = MeshNodePlugin::new(&directory.0);
        let assignment = "mesh.publish.assignment";
        assert!(
            plugin
                .call(assignment, br#"{"assigned":true,"extra":true}"#)
                .is_err()
        );
        let ack = plugin
            .call(assignment, br#"{"assigned":true}"#)
            .expect("assign Publish");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&ack).unwrap()["accepted"],
            true
        );
        drop(plugin);
        let mut plugin = MeshNodePlugin::new(&directory.0);
        let status = |plugin: &mut MeshNodePlugin| -> serde_json::Value {
            serde_json::from_slice(&plugin.call("mesh.status", b"{}").unwrap()).unwrap()
        };
        assert_eq!(status(&mut plugin)["publish_assigned"], true);
        plugin
            .call(assignment, br#"{"assigned":false}"#)
            .expect("clear Publish");
        assert_eq!(status(&mut plugin)["publish_assigned"], false);
    }

    /// A rejected renewed relay leaf is reported so the coordinator retries it.
    #[cfg(all(
        feature = "test-support",
        feature = "relay",
        any(target_os = "linux", target_os = "macos")
    ))]
    #[test]
    fn a_failed_relay_leaf_update_is_not_acknowledged() {
        use crate::relay_list::{RelayList, ServeRelay};
        use infraternal_plugin_relay::testing::{Authority, Purpose};

        const NAME: &str = "relay.example.org";
        let directory = crate::node_state::tests::Directory::new();
        let mut plugin = MeshNodePlugin::new(&directory.0);
        let mut ca = Authority::new();
        let (leaf, key) = ca.issue_pem(Purpose::Relay(NAME));
        let role = ServeRelay {
            websocket: false,
            name: NAME.into(),
            port: 0,
            leaf: format!("{leaf}{key}"),
            roots: vec![ca.pem()],
            revoked: Vec::new(),
        };
        let mut list = RelayList {
            relays: Vec::new(),
            serve: Some(role.clone()),
        };
        let started: serde_json::Value = serde_json::from_slice(
            &plugin
                .call("mesh.relays", &serde_json::to_vec(&list).unwrap())
                .expect("start relay role"),
        )
        .unwrap();
        assert!(started["accepted"].as_bool().unwrap());
        assert!(started["serving"].as_u64().is_some());

        list.serve.as_mut().unwrap().leaf = "not a relay certificate".into();
        let renewed: serde_json::Value = serde_json::from_slice(
            &plugin
                .call("mesh.relays", &serde_json::to_vec(&list).unwrap())
                .expect("reply to failed renewal"),
        )
        .unwrap();
        assert!(!renewed["accepted"].as_bool().unwrap());
        assert!(renewed["serving"].as_u64().is_some());
    }

    /// Pushing, changing, and clearing a non-empty relay list through `MeshNodePlugin::call`
    /// must never deadlock on `self.owner` and must keep protected relay host names current (#580).
    #[cfg(all(
        feature = "mesh-dns",
        feature = "relay",
        any(target_os = "linux", target_os = "macos")
    ))]
    #[test]
    fn mesh_relays_push_update_and_clear_does_not_deadlock_and_updates_protected_hosts() {
        use crate::relay_list::{RelayEntry, RelayList};

        let _guard = relay_dns_test_guard();
        let directory = crate::node_state::tests::Directory::new();
        let mut plugin = MeshNodePlugin::new(&directory.0);
        let push = |plugin: &mut MeshNodePlugin, names: &[&str]| -> serde_json::Value {
            let list = RelayList {
                relays: names
                    .iter()
                    .map(|name| RelayEntry {
                        name: (*name).to_owned(),
                        port: 4433,
                        addresses: Vec::new(),
                        websocket: false,
                    })
                    .collect(),
                serve: None,
            };
            serde_json::from_slice(
                &plugin
                    .call("mesh.relays", &serde_json::to_vec(&list).unwrap())
                    .expect("mesh.relays call must not deadlock"),
            )
            .unwrap()
        };

        let base_refresh_count = {
            #[cfg(target_os = "linux")]
            {
                crate::dns_integration::linux_dns_refresh_count()
            }
            #[cfg(target_os = "macos")]
            {
                0usize
            }
        };
        let refresh_count = |plugin: &MeshNodePlugin| -> usize {
            #[cfg(target_os = "linux")]
            {
                let _ = plugin;
                crate::dns_integration::linux_dns_refresh_count() - base_refresh_count
            }
            #[cfg(target_os = "macos")]
            {
                let _ = base_refresh_count;
                plugin
                    .owner
                    .lock()
                    .expect("owner lock")
                    .node
                    .as_ref()
                    .expect("node initialized")
                    .dns_refresh_count()
            }
        };
        // A repeated push can retry intent that is still waiting for active Linux DNS.
        #[cfg(target_os = "linux")]
        let refreshes = [1, 2, 3, 4];
        #[cfg(target_os = "macos")]
        let refreshes = [1, 1, 2, 3];

        assert!(
            push(&mut plugin, &["relay-a.vpn.example"])["accepted"]
                .as_bool()
                .unwrap()
        );
        assert!(
            crate::dns_integration::protected_dns_hosts()
                .contains(&"relay-a.vpn.example".to_owned())
        );
        assert_eq!(refresh_count(&plugin), refreshes[0]);

        // An installed list needs no repeat DNS refresh.
        assert!(
            push(&mut plugin, &["relay-a.vpn.example"])["accepted"]
                .as_bool()
                .unwrap()
        );
        assert_eq!(refresh_count(&plugin), refreshes[1]);

        assert!(
            push(&mut plugin, &["relay-b.vpn.example"])["accepted"]
                .as_bool()
                .unwrap()
        );
        let hosts = crate::dns_integration::protected_dns_hosts();
        assert!(hosts.contains(&"relay-b.vpn.example".to_owned()));
        assert!(!hosts.contains(&"relay-a.vpn.example".to_owned()));
        assert_eq!(refresh_count(&plugin), refreshes[2]);

        assert!(push(&mut plugin, &[])["accepted"].as_bool().unwrap());
        let hosts = crate::dns_integration::protected_dns_hosts();
        assert!(!hosts.contains(&"relay-b.vpn.example".to_owned()));
        assert_eq!(refresh_count(&plugin), refreshes[3]);

        // A lookup worker cannot see the new relay list until its DNS refresh succeeds.
        let manager = plugin.relays.as_ref().expect("relay manager");
        let list = RelayList {
            relays: vec![RelayEntry {
                name: "relay-c.vpn.example".to_owned(),
                port: 4433,
                addresses: Vec::new(),
                websocket: false,
            }],
            serve: None,
        };
        let rejected = manager.set_list(&list, Some(&directory.0), || {
            assert!(!manager.has_relays());
            assert!(crate::dns_integration::protected_dns_hosts().contains(&list.relays[0].name));
            Err(std::io::ErrorKind::PermissionDenied.into())
        });
        assert!(!rejected.accepted);
        assert!(!manager.has_relays());
        assert!(!crate::dns_integration::protected_dns_hosts().contains(&list.relays[0].name));

        #[cfg(target_os = "linux")]
        {
            let mut numeric = list.clone();
            numeric.relays[0]
                .addresses
                .push(std::net::Ipv4Addr::LOCALHOST.into());
            // The refused list left protected names behind, so the listed address still
            // owes exactly one refresh that retires them (J1798, J1870 N3). Its dial needs
            // no lookup, so a second refresh would be wasted work.
            let calls = std::cell::Cell::new(0_usize);
            let outcome = manager.set_list(&numeric, Some(&directory.0), || {
                calls.set(calls.get() + 1);
                Ok(true)
            });
            assert!(outcome.accepted);
            assert_eq!(calls.get(), 1);
            assert!(manager.has_relays());
            manager.set_list(&RelayList::default(), Some(&directory.0), || Ok(true));

            crate::relay_list::save(&directory.0, &list).expect("persist the refused relay list");
            let restarted = MeshNodePlugin::new(&directory.0);
            let restored = restarted.relays.as_ref().expect("restored relay manager");
            assert!(!restored.has_relays());
            assert!(
                !restored.activate_pending(|| Err(std::io::ErrorKind::PermissionDenied.into()))
            );
            assert!(!restored.has_relays());
            assert!(restored.activate_pending(|| Ok(true)));
            assert!(restored.has_relays());
            restored.mesh_down();
            assert!(!restored.has_relays());
            assert!(restored.activate_pending(|| Ok(true)));
            restored.set_list(&RelayList::default(), Some(&directory.0), || Ok(true));
        }
    }

    /// Saved relay host names can be preloaded before `Node::restore` configures host DNS (#580).
    #[cfg(all(
        feature = "mesh-dns",
        feature = "relay",
        any(target_os = "linux", target_os = "macos")
    ))]
    #[test]
    fn load_protected_dns_relay_hosts_preloads_saved_relays_before_restore() {
        use crate::relay_list::{RelayEntry, RelayList};

        let _guard = relay_dns_test_guard();
        let directory = crate::node_state::tests::Directory::new();
        let list = RelayList {
            relays: vec![RelayEntry {
                name: "saved-relay.vpn.example".to_owned(),
                port: 4433,
                addresses: Vec::new(),
                websocket: false,
            }],
            serve: None,
        };
        crate::relay_list::save(&directory.0, &list).expect("save relay list");
        crate::dns_integration::set_protected_relay_hosts(std::iter::empty::<&str>());
        load_protected_dns_relay_hosts(&directory.0);
        assert!(
            crate::dns_integration::protected_dns_hosts()
                .contains(&"saved-relay.vpn.example".to_owned())
        );
        crate::dns_integration::set_protected_relay_hosts(std::iter::empty::<&str>());
    }

    /// An inactive rootless mesh can be read without kernel setup or persisted Mesh state.
    ///
    /// Opening the store creates only its private writer lock, which lets cleanup serialize with
    /// migration; no key, public snapshot, or engine record is written.
    #[test]
    fn rootless_owner_can_read_an_inactive_mesh_without_kernel_setup() {
        assert!(
            !nix::unistd::Uid::effective().is_root(),
            "run as an ordinary account"
        );
        let directory = crate::node_state::tests::Directory::new();
        let mut plugin = MeshNodePlugin::new(&directory.0);
        let peers: serde_json::Value =
            serde_json::from_slice(&plugin.call("mesh.peers", b"{}").expect("rootless peers"))
                .expect("peer JSON");
        assert_eq!(peers["peers"], json!([]));
        assert_eq!(peers["version"], serde_json::Value::Null);
        let status: serde_json::Value =
            serde_json::from_slice(&plugin.call("mesh.status", b"{}").expect("rootless status"))
                .expect("status JSON");
        assert_eq!(status["state"], "Off");
        let entries = std::fs::read_dir(&directory.0)
            .expect("state")
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<Vec<_>>>()
            .expect("state entries");
        assert_eq!(
            entries,
            vec![std::ffi::OsString::from(".mesh-store-write.lock")]
        );
    }

    /// Inactive rootless inspection must not conceal an unsafe retained ownership record.
    #[test]
    fn rootless_mesh_reads_refuse_an_unsafe_retained_owner() {
        use std::os::unix::fs::symlink;
        let directory = crate::node_state::tests::Directory::new();
        let unrelated = directory.0.join("unrelated");
        std::fs::write(&unrelated, b"keep").expect("unrelated file");
        symlink(&unrelated, directory.0.join("mesh-interface.json")).expect("unsafe owner");
        let mut plugin = MeshNodePlugin::new(&directory.0);
        assert!(plugin.call("mesh.peers", b"{}").is_err());
        assert_eq!(std::fs::read(&unrelated).expect("preserved file"), b"keep");
    }

    /// Required nft failures keep their own reason through mesh action mapping, whether nft is
    /// missing everywhere or was found (here in the Nix store) and then failed.
    #[test]
    fn required_nft_failure_is_not_reduced_to_generic_rejection() {
        for message in [
            "nft was not found as a root-owned executable in /usr/sbin, /usr/bin",
            "nft at /nix/store/aaaa-nftables-1.1.7/bin/nft could not run: denied",
        ] {
            let error = std::io::Error::new(std::io::ErrorKind::NotFound, message);
            assert_eq!(
                node_action_error(&error),
                PluginError::KernelFirewallUnavailable,
                "{message}"
            );
        }
        let other = std::io::Error::other("iptables-nft at /usr/sbin/iptables-nft could not run");
        assert_eq!(node_action_error(&other), PluginError::Rejected);
    }

    /// #382 P2 (J418): after a server rollback (D295) to a release without authority epochs, a
    /// node that saw an epoch adopts the epoch-less full snapshot instead of waiting forever.
    #[test]
    #[ignore = "Run inside a dedicated kernel namespace with CAP_NET_ADMIN."]
    fn epochless_snapshot_after_an_epoch_is_adopted() {
        use crate::{
            dataplane::{DefaultPolicy, Identity},
            policy::model::{Addresses, NodeId},
        };

        let mut plugin = MeshNodePlugin::default();
        let identity: Identity =
            serde_json::from_slice(&plugin.call("mesh.up", b"{}").expect("mesh up"))
                .expect("public identity");
        let accepted = Chunk {
            access_updates: Vec::new(),
            authority_epoch: Some("00000000-0000-4000-8000-000000000001".to_owned()),
            rotation_operation: None,
            server: Some(NodeId(2)),
            local_key: Some(identity.public_key),
            node: NodeId(1),
            #[cfg(feature = "mesh-dns")]
            name: None,
            #[cfg(feature = "mesh-dns")]
            dns_suffix: crate::dataplane::DEFAULT_DNS_SUFFIX.to_owned(),
            from_version: None,
            version: 1,
            index: 0,
            last: true,
            addresses: Addresses {
                ipv4: "10.254.0.1".parse().expect("IPv4"),
                ipv6: "fd01::1".parse().expect("IPv6"),
            },
            default_policy: DefaultPolicy::Deny,
            exposure: None,
            upserted: std::collections::BTreeMap::new(),
            merged: std::collections::BTreeMap::new(),
            removed: Vec::new(),
            #[cfg(feature = "mesh-dns")]
            peer_names: std::collections::BTreeMap::new(),
            #[cfg(feature = "mesh-dns")]
            removed_peer_names: Vec::new(),
        };
        plugin
            .call(
                "mesh.configure",
                &serde_json::to_vec(&accepted).expect("accepted snapshot"),
            )
            .expect("accept epoch snapshot");
        let mut rolled_back = accepted;
        rolled_back.authority_epoch = None;
        rolled_back.version = 2;
        plugin
            .call(
                "mesh.configure",
                &serde_json::to_vec(&rolled_back).expect("rolled-back snapshot"),
            )
            .expect("a rolled-back server's full snapshot is adopted");

        let status: serde_json::Value =
            serde_json::from_slice(&plugin.call("mesh.status", b"{}").expect("mesh status"))
                .expect("status JSON");
        assert_ne!(
            status["state"], "Waiting",
            "the node is not left waiting: {status}"
        );
        plugin.call("mesh.down", b"{}").expect("mesh down");
    }

    /// Keeps kernel setup, staged intent and explicit cleanup in one namespace owner.
    #[test]
    #[ignore = "Run inside a dedicated kernel namespace with CAP_NET_ADMIN."]
    fn applied_server_route_and_observed_link_survive_only_explicit_component_up() {
        use crate::{
            dataplane::{DefaultPolicy, Peer, PeerPolicy},
            policy::{
                model::{Addresses, NodeId},
                rules::TrafficPolicy,
            },
        };
        assert_eq!(nix::unistd::geteuid().as_raw(), 0, "namespace owner");
        // The privileged runner starts a new PID namespace, where /proc/1 is
        // this sandbox's init process. Compare against its saved outer netns.
        let outer_network_namespace = std::env::var_os("INFRATERNAL_VERIFY_OUTER_NETNS")
            .map_or_else(
                || std::fs::read_link("/proc/1/ns/net").expect("host namespace"),
                std::path::PathBuf::from,
            );
        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").expect("own namespace"),
            outer_network_namespace,
            "kernel fixture requires a private network namespace"
        );
        let mut plugin = MeshNodePlugin::default();
        assert!(plugin.preferred_server().is_none());
        plugin.call("mesh.up", b"{}").expect("up");
        let (_, key) = crate::wireguard::Key::generate().expect("public peer fixture");
        let mut chunk = Chunk {
            access_updates: Vec::new(),
            authority_epoch: None,
            rotation_operation: None,
            server: Some(NodeId(2)),
            local_key: None,
            node: NodeId(1),
            #[cfg(feature = "mesh-dns")]
            name: None,
            #[cfg(feature = "mesh-dns")]
            dns_suffix: crate::dataplane::DEFAULT_DNS_SUFFIX.to_owned(),
            from_version: None,
            version: 1,
            index: 0,
            last: false,
            addresses: Addresses {
                ipv4: "10.254.0.1".parse().expect("IPv4"),
                ipv6: "fd01::1".parse().expect("IPv6"),
            },
            default_policy: DefaultPolicy::Allow,
            exposure: None,
            upserted: std::collections::BTreeMap::from([(
                NodeId(2),
                PeerPolicy {
                    peer: Peer {
                        key,
                        previous_key: None,
                        previous_active: false,
                        addresses: Addresses {
                            ipv4: "10.254.0.2".parse().expect("IPv4"),
                            ipv6: "fd01::2".parse().expect("IPv6"),
                        },
                        endpoint: None,
                        candidates: Vec::new(),
                        ipv4_only: false,
                        side_port: false,
                    },
                    inbound: TrafficPolicy::All,
                    outbound: TrafficPolicy::All,
                    access_ssh: None,
                    networks: crate::dataplane::PeerNetworks::default(),
                },
            )]),
            merged: std::collections::BTreeMap::new(),
            removed: Vec::new(),
            #[cfg(feature = "mesh-dns")]
            peer_names: std::collections::BTreeMap::new(),
            #[cfg(feature = "mesh-dns")]
            removed_peer_names: Vec::new(),
        };
        plugin
            .call(
                "mesh.configure",
                &serde_json::to_vec(&chunk).expect("chunk"),
            )
            .expect("stage");
        assert!(
            plugin.preferred_server().is_none(),
            "staged routes cannot move a live transport"
        );
        chunk.index = 1;
        chunk.last = true;
        chunk.upserted.clear();
        plugin
            .call(
                "mesh.configure",
                &serde_json::to_vec(&chunk).expect("chunk"),
            )
            .expect("apply");
        assert_eq!(
            plugin.preferred_server(),
            Some("10.254.0.2".parse().expect("IPv4"))
        );
        let observed = infraternal_plugin_api::server_path::ServerLink {
            kind: infraternal_plugin_api::server_path::ServerLinkKind::Fallback,
            endpoint: Some("127.0.0.1:7443".parse().expect("endpoint")),
            source_port: None,
            https_notice: None,
            reason: infraternal_plugin_api::server_path::ServerLinkReason::MeshRefused,
        };
        plugin.set_server_link(&observed);
        let status: serde_json::Value =
            serde_json::from_slice(&plugin.call("mesh.status", b"{}").expect("status"))
                .expect("public status");
        assert_eq!(
            status["server_link"],
            serde_json::to_value(&observed).expect("observed link")
        );
        assert_eq!(
            status["udp_port"], 10_254,
            "mesh status reports the actual listener port"
        );
        plugin.call("mesh.down", b"{}").expect("down");
        assert!(plugin.preferred_server().is_none());
        plugin.call("mesh.up", b"{}").expect("up");
        chunk.server = Some(chunk.node);
        chunk.version = 2;
        chunk.index = 0;
        plugin
            .call(
                "mesh.configure",
                &serde_json::to_vec(&chunk).expect("chunk"),
            )
            .expect("local server");
        assert!(
            plugin.preferred_server().is_none(),
            "a local server does not dial itself"
        );
        plugin.call("mesh.down", b"{}").expect("cleanup");
    }

    /// `mesh.peers` reads its counters from the running `GotaTun` engine.
    #[test]
    #[ignore = "Run inside a disposable network namespace with CAP_NET_ADMIN."]
    fn mesh_peers_action_reads_counters_from_the_selected_gotatun_engine() {
        use crate::{
            dataplane::{DefaultPolicy, Peer, PeerPolicy},
            policy::{
                model::{Addresses, NodeId},
                rules::TrafficPolicy,
            },
            wireguard::{Device, Key},
        };
        use std::{collections::BTreeMap, os::unix::fs::PermissionsExt};

        let directory = std::env::temp_dir().join(format!("gotatun-peers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir(&directory).expect("private state directory");
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
            .expect("restrict state directory");
        let mut plugin = MeshNodePlugin::new(&directory);
        plugin.owner.lock().expect("node owner").node =
            Some(Node::restore(&directory).expect("restore with GotaTun"));
        let (_, peer_key) = Key::generate().expect("peer key");
        let chunk = Chunk {
            authority_epoch: None,
            rotation_operation: None,
            local_key: None,
            server: Some(NodeId(1)),
            node: NodeId(2),
            #[cfg(feature = "mesh-dns")]
            name: None,
            #[cfg(feature = "mesh-dns")]
            dns_suffix: crate::dataplane::DEFAULT_DNS_SUFFIX.to_owned(),
            from_version: None,
            version: 1,
            index: 0,
            last: true,
            addresses: Addresses {
                ipv4: "10.254.0.2".parse().expect("local IPv4"),
                ipv6: "fd01::2".parse().expect("local IPv6"),
            },
            default_policy: DefaultPolicy::Deny,
            exposure: None,
            upserted: BTreeMap::from([(
                NodeId(1),
                PeerPolicy {
                    peer: Peer {
                        key: peer_key,
                        previous_key: None,
                        previous_active: false,
                        addresses: Addresses {
                            ipv4: "10.254.0.1".parse().expect("peer IPv4"),
                            ipv6: "fd01::1".parse().expect("peer IPv6"),
                        },
                        endpoint: None,
                        candidates: Vec::new(),
                        ipv4_only: false,
                        side_port: false,
                    },
                    inbound: TrafficPolicy::All,
                    outbound: TrafficPolicy::All,
                    access_ssh: None,
                    networks: crate::dataplane::PeerNetworks::default(),
                },
            )]),
            merged: BTreeMap::new(),
            removed: Vec::new(),
            #[cfg(feature = "mesh-dns")]
            peer_names: BTreeMap::new(),
            #[cfg(feature = "mesh-dns")]
            removed_peer_names: Vec::new(),
            access_updates: Vec::new(),
        };

        let result = (|| {
            plugin.call("mesh.up", b"{}")?;
            assert!(Device::owned_tun().expect("selected GotaTun TUN"));
            plugin.call(
                "mesh.configure",
                &serde_json::to_vec(&chunk).expect("chunk"),
            )?;
            let page = plugin.call("mesh.peers", br#"{"cursor":null,"presence":false}"#)?;
            let page: serde_json::Value = serde_json::from_slice(&page).expect("peer page");
            assert_eq!(page["peers"].as_array().expect("rows").len(), 1);
            assert_eq!(page["peers"][0]["counters"]["sent_bytes"], 0);
            Ok::<_, PluginError>(())
        })();
        let stopped = plugin.call("mesh.down", b"{}");
        let _ = std::fs::remove_dir_all(&directory);
        assert!(
            result.is_ok(),
            "mesh.peers could not read GotaTun counters: {result:?}"
        );
        assert!(stopped.is_ok(), "mesh cleanup failed: {stopped:?}");
    }

    #[test]
    fn node_actions_register_without_kernel_work_and_hide_machine_calls() {
        let mut registry = infraternal_plugin_api::PluginRegistry::default();
        registry
            .register(Box::new(MeshNodePlugin::default()))
            .expect("valid node metadata");
        let metadata = serde_json::to_string(&DESCRIPTOR).expect("public descriptor");
        for action in ACTIONS {
            assert!(metadata.contains(action.id));
        }
        for action in CONTROL_ACTIONS {
            assert!(!metadata.contains(action.id));
        }
    }
    #[test]
    fn node_actions_refuse_alternate_forms_duplicates_and_unbounded_input() {
        for action in ACTIONS.iter().chain(CONTROL_ACTIONS) {
            assert!(parse_action(action.id, b"[]").is_err());
            assert!(parse_action(action.id, b"null").is_err());
            assert!(
                parse_action(
                    action.id,
                    &vec![b' '; infraternal_plugin_api::MAX_ACTION_BYTES + 1]
                )
                .is_err()
            );
        }
        assert!(parse_action("mesh.peers", br#"{"cursor":null,"cursor":null}"#).is_err());
        assert!(parse_action("mesh.peers", br#"{"cursor":{"version":-1,"node":1}}"#).is_err());
        assert!(parse_action("mesh.up", br#"{"enabled":false}"#).is_err());
        assert!(matches!(parse_action("mesh.up", b"{}"), Ok(Request::Up)));
    }

    /// `mesh.status` exposes the protections the optional Linux guard has not installed.
    #[cfg(target_os = "linux")]
    #[test]
    fn mesh_status_reports_optional_kernel_guard_state() {
        let mut plugin = MeshNodePlugin::default();
        let status: serde_json::Value =
            serde_json::from_slice(&plugin.call("mesh.status", b"{}").expect("mesh status"))
                .expect("status JSON");

        assert_eq!(status["enforcement"], "userspace");
        assert_eq!(status["kernel_guard"]["state"], "pending");
        assert_eq!(
            status["kernel_guard"]["missing"],
            serde_json::json!([
                "mesh-address anti-spoofing on non-mesh interfaces",
                "underlay delivery to mesh addresses",
                "forwarding drops",
                "public TCP/80 and TCP/443 gate"
            ])
        );
    }
}

/// The identity reply keeps its legacy shape unless a capability is requested.
#[cfg(all(test, target_os = "linux"))]
mod identity_upgrade_tests {
    #![allow(clippy::expect_used)]
    /// An ordinary identity request gets the reply older coordinators read.
    #[test]
    fn ordinary_identity_reply_retains_the_legacy_shape() {
        let identity = crate::dataplane::Identity {
            public_key: crate::policy::model::PublicKey([1; 32]),
            port: 44000,
            compact_access: true,
            #[cfg(feature = "mesh-dns")]
            dns_names: true,
            key_rotation: true,
            authority_epoch: true,
            rotation_continuity: true,
        };
        let legacy = serde_json::json!(super::identity_response(
            Some(identity.clone()),
            super::IdentityProbe::default(),
            crate::candidates::Reported {
                lan: vec!["10.1.0.2:44000".parse().expect("LAN fixture")],
                global: Some("[2001:db8::4]:44000".parse().expect("global fixture")),
                relay_reflexive: Some("198.51.100.4:44000".parse().expect("relay fixture")),
            },
            false,
            false,
        ));
        assert_eq!(legacy.as_object().map(serde_json::Map::len), Some(2));
        assert_eq!(legacy["port"], 44000);
        assert!(legacy.get("compact_access").is_none());
        let negotiated = serde_json::json!(super::identity_response(
            Some(identity.clone()),
            super::IdentityProbe {
                compact_access: true,
                #[cfg(feature = "mesh-dns")]
                dns_names: true,
                key_rotation: true,
                authority_epoch: true,
                rotation_continuity: true,
                candidates: false,
                ipv6_state: false,
                routes: false,
                side_socket: false,
            },
            crate::candidates::Reported::default(),
            false,
            false,
        ));
        assert_eq!(negotiated["compact_access"], true);
        assert_eq!(negotiated["key_rotation"], true);
        assert_eq!(negotiated["authority_epoch"], true);
        assert_eq!(negotiated["rotation_continuity"], true);
        #[cfg(feature = "mesh-dns")]
        assert_eq!(negotiated["dns_names"], true);
        let compact_only = serde_json::json!(super::identity_response(
            Some(identity),
            super::IdentityProbe {
                compact_access: true,
                ..super::IdentityProbe::default()
            },
            crate::candidates::Reported::default(),
            false,
            false,
        ));
        assert_eq!(compact_only["compact_access"], true);
        assert!(compact_only.get("key_rotation").is_none());
        assert!(compact_only.get("authority_epoch").is_none());
        assert!(compact_only.get("rotation_continuity").is_none());
        #[cfg(feature = "mesh-dns")]
        assert!(compact_only.get("dns_names").is_none());
    }

    /// A coordinator that asks for candidates learns that this node takes them, and its LAN,
    /// global IPv6 and relay-reflexive addresses; nobody else sees any of them (#515, #1085).
    #[test]
    fn candidates_and_lan_addresses_are_sent_only_when_asked() {
        let identity = crate::dataplane::Identity {
            public_key: crate::policy::model::PublicKey([1; 32]),
            port: 10254,
            compact_access: false,
            #[cfg(feature = "mesh-dns")]
            dns_names: false,
            key_rotation: false,
            authority_epoch: false,
            rotation_continuity: false,
        };
        let lan = crate::candidates::Reported {
            lan: vec!["10.9.0.3:10254".parse().expect("LAN fixture")],
            global: Some("[2001:db8::3]:10254".parse().expect("global fixture")),
            relay_reflexive: Some("198.51.100.3:41000".parse().expect("relay fixture")),
        };
        let asked = serde_json::json!(super::identity_response(
            Some(identity.clone()),
            super::IdentityProbe {
                candidates: true,
                ..super::IdentityProbe::default()
            },
            lan.clone(),
            false,
            false,
        ));
        assert_eq!(asked["candidates"], true);
        assert_eq!(asked["lan"], serde_json::json!(["10.9.0.3:10254"]));
        assert_eq!(asked["global"], "[2001:db8::3]:10254");
        assert_eq!(asked["relay_reflexive"], "198.51.100.3:41000");
        assert_eq!(
            crate::node_coordination::parse_candidates(asked.to_string().as_bytes()),
            Some(lan.clone()),
            "the coordinator reads back what the node sent (#1085)"
        );
        let parsed: super::IdentityProbe =
            super::parse(br#"{"candidates":true}"#).expect("candidate probe");
        assert!(parsed.candidates);
        let plain = serde_json::json!(super::identity_response(
            Some(identity),
            super::IdentityProbe::default(),
            lan,
            true,
            false,
        ));
        assert!(plain.get("candidates").is_none());
        assert!(plain.get("lan").is_none());
        assert!(plain.get("global").is_none() && plain.get("relay_reflexive").is_none());
        assert!(
            plain.get("ipv4_only").is_none() && plain.get("ipv6_state").is_none(),
            "a caller that did not ask never sees the IPv6 fields: {plain}"
        );
    }

    /// A coordinator that asks learns that this node understands the side mark and whether it takes
    /// marked datagrams (#260, J1211); nobody else sees either field, and a node that does not run the
    /// side-mark receive rule (kernel engine, switch off) says so.
    #[test]
    fn the_side_socket_capability_is_sent_only_when_asked() {
        let identity = crate::dataplane::Identity {
            public_key: crate::policy::model::PublicKey([1; 32]),
            port: 10254,
            compact_access: false,
            #[cfg(feature = "mesh-dns")]
            dns_names: false,
            key_rotation: false,
            authority_epoch: false,
            rotation_continuity: false,
        };
        let probe: super::IdentityProbe =
            super::parse(br#"{"side_socket":true}"#).expect("side socket probe");
        assert!(probe.side_socket);
        let reply = |asked, takes_marks| {
            serde_json::json!(super::identity_response(
                Some(identity.clone()),
                super::IdentityProbe {
                    side_socket: asked,
                    ..super::IdentityProbe::default()
                },
                crate::candidates::Reported::default(),
                false,
                takes_marks,
            ))
        };
        let capable = reply(true, true);
        assert_eq!(capable["side_socket"], true);
        assert_eq!(capable["side_port"], true);
        assert_eq!(
            crate::node_coordination::parse_side_socket(capable.to_string().as_bytes()),
            Some(true)
        );
        let incapable = reply(true, false);
        assert_eq!(incapable["side_socket"], true);
        assert!(incapable.get("side_port").is_none());
        assert_eq!(
            crate::node_coordination::parse_side_socket(incapable.to_string().as_bytes()),
            Some(false)
        );
        let unasked = reply(false, true);
        assert!(
            unasked.get("side_socket").is_none() && unasked.get("side_port").is_none(),
            "a caller that did not ask never sees the side-socket fields: {unasked}"
        );
        // An older node's reply has neither field: it does not report.
        assert_eq!(
            crate::node_coordination::parse_side_socket(br#"{"public_key":[1],"port":1}"#),
            None
        );
    }

    /// A coordinator that asks learns that this node reports its IPv6 state, and whether IPv6 is off
    /// (#578, J1142); a dual-stack node says only that it reports.
    #[test]
    fn the_ipv6_state_is_sent_only_when_asked() {
        let identity = crate::dataplane::Identity {
            public_key: crate::policy::model::PublicKey([1; 32]),
            port: 10254,
            compact_access: false,
            #[cfg(feature = "mesh-dns")]
            dns_names: false,
            key_rotation: false,
            authority_epoch: false,
            rotation_continuity: false,
        };
        let probe: super::IdentityProbe =
            super::parse(br#"{"ipv6_state":true}"#).expect("IPv6 state probe");
        assert!(probe.ipv6_state);
        let reply = |ipv4_only| {
            serde_json::json!(super::identity_response(
                Some(identity.clone()),
                super::IdentityProbe {
                    ipv6_state: true,
                    ..super::IdentityProbe::default()
                },
                crate::candidates::Reported::default(),
                ipv4_only,
                false,
            ))
        };
        let off = reply(true);
        assert_eq!(off["ipv6_state"], true);
        assert_eq!(off["ipv4_only"], true);
        assert_eq!(
            crate::node_coordination::parse_ipv6_state(off.to_string().as_bytes()),
            Some(true)
        );
        let on = reply(false);
        assert_eq!(on["ipv6_state"], true);
        assert!(on.get("ipv4_only").is_none());
        assert_eq!(
            crate::node_coordination::parse_ipv6_state(on.to_string().as_bytes()),
            Some(false)
        );
        // An older node's reply has neither field: it does not report.
        assert_eq!(
            crate::node_coordination::parse_ipv6_state(br#"{"public_key":[1],"port":1}"#),
            None
        );
    }
}

/// `mesh.peers` paging and its cost (#236).
#[cfg(all(test, target_os = "linux"))]
mod peer_page_tests {
    #![allow(clippy::expect_used)]
    use super::{Counters, Cursor, peer_page};
    use infraternal_mesh_node::peer_stats::Counters as PeerCounters;
    use serde_json::json;
    /// A configuration with `peers` peers, for paging tests.
    fn peer_config(peers: u64) -> crate::dataplane::Config {
        use crate::{
            dataplane::{Config, DefaultPolicy, Peer, PeerPolicy},
            policy::{
                model::{Addresses, NodeId, PublicKey},
                rules::TrafficPolicy,
            },
        };
        let address = |id: u64| {
            let id = u32::try_from(id).expect("fixture id");
            Addresses {
                ipv4: std::net::Ipv4Addr::from(0x0afe_0000 + id),
                ipv6: std::net::Ipv6Addr::from((0xfd01_u128 << 112) + u128::from(id)),
            }
        };
        Config {
            authority_epoch: None,
            rotation_operation: None,
            local_key: None,
            server: Some(NodeId(1)),
            node: NodeId(1),
            #[cfg(feature = "mesh-dns")]
            name: None,
            #[cfg(feature = "mesh-dns")]
            dns_suffix: crate::dataplane::DEFAULT_DNS_SUFFIX.to_owned(),
            version: 4,
            addresses: address(1),
            default_policy: DefaultPolicy::Allow,
            exposure: None,
            peers: (2..=peers + 1)
                .map(|id| {
                    let byte = u8::try_from(id % 251).expect("fixture key");
                    (
                        NodeId(id),
                        PeerPolicy {
                            peer: Peer {
                                key: PublicKey([byte; 32]),
                                previous_key: None,
                                previous_active: false,
                                addresses: address(id),
                                endpoint: Some(std::net::SocketAddr::from((
                                    [203, 0, 113, 7],
                                    40_000,
                                ))),
                                candidates: Vec::new(),
                                ipv4_only: false,
                                side_port: false,
                            },
                            inbound: TrafficPolicy::All,
                            outbound: TrafficPolicy::All,
                            access_ssh: None,
                            networks: crate::dataplane::PeerNetworks::default(),
                        },
                    )
                })
                .collect(),
            #[cfg(feature = "mesh-dns")]
            peer_names: std::collections::BTreeMap::new(),
        }
    }
    /// Read every page and check each encoded reply against the action frame budget.
    fn page_through(
        config: &crate::dataplane::Config,
        counters: &Counters,
        presence: bool,
    ) -> Vec<serde_json::Value> {
        let mut pages = Vec::new();
        let mut cursor: Option<Cursor> = None;
        loop {
            let page = peer_page(Some(config), counters, cursor.as_ref(), presence, |_| None)
                .expect("page");
            assert!(
                serde_json::to_vec(&page).expect("encode").len()
                    <= infraternal_plugin_api::MAX_ACTION_BYTES
            );
            cursor = serde_json::from_value(page["next_cursor"].clone()).expect("cursor");
            pages.push(page);
            if cursor.is_none() {
                return pages;
            }
        }
    }
    /// Every peer is listed once, in order, and every page fits one action frame (#236).
    #[test]
    fn peer_pages_cover_every_peer_once_within_the_frame() {
        let config = peer_config(500);
        let pages = page_through(&config, &Counters::default(), false);
        let listed: Vec<u64> = pages
            .iter()
            .flat_map(|page| page["peers"].as_array().expect("rows").clone())
            .map(|row| row["node"].as_u64().expect("node"))
            .collect();
        assert_eq!(listed, (2..=501).collect::<Vec<_>>());
        // The presence form lists the same peers as counter rows, in a fraction of the pages.
        let compact = page_through(&config, &Counters::default(), true);
        let listed: Vec<u64> = compact
            .iter()
            .flat_map(|page| page["peers"].as_array().expect("rows").clone())
            .map(|row| row[0].as_u64().expect("node"))
            .collect();
        assert_eq!(listed, (2..=501).collect::<Vec<_>>());
        assert!(
            compact.len() * 3 < pages.len(),
            "{} vs {}",
            compact.len(),
            pages.len()
        );
        assert!(pages.len() > 1);
        // A full page stops when the next encoded row would exceed its byte budget.
        let first = serde_json::to_vec(&pages[0]["peers"])
            .expect("encode")
            .len();
        let next = serde_json::to_vec(&pages[1]["peers"][0])
            .expect("encode")
            .len();
        let budget = infraternal_plugin_api::MAX_ACTION_BYTES - 128;
        assert!(
            first <= budget && first + next + 1 > budget,
            "page has {first} bytes and next row has {next} bytes for {budget}-byte budget"
        );
    }

    /// The selected carrier takes precedence over the peer's handshake in a full page.
    #[test]
    fn peer_page_reports_the_selected_relay_and_keeps_presence_compact() {
        let config = peer_config(1);
        let (&id, policy) = config.peers.first_key_value().expect("fixture peer");
        let counters = Counters::from([(
            policy.peer.key,
            PeerCounters {
                handshake_secs: 42,
                ..PeerCounters::default()
            },
        )]);
        let carrier = |node| (node == id).then(|| ("relay.example".to_owned(), "websocket"));
        let full = peer_page(Some(&config), &counters, None, false, carrier).expect("full page");
        assert_eq!(full["peers"][0]["path"], "Relayed");
        assert_eq!(
            full["peers"][0]["relay"],
            json!({
                "name": "relay.example",
                "transport": "websocket",
            })
        );
        let presence = peer_page(Some(&config), &counters, None, true, |_| {
            panic!("presence does not read relay state")
        })
        .expect("presence page");
        assert_eq!(presence["peers"][0], json!([id, 42, 0, 0]));
    }
    /// Poll cost at scale, userspace only: every `mesh.peers` page the server's node builds for one poll, its
    /// encoding and decoding across the action frame, and the server's `presence::read_peers` (#236). The kernel
    /// dump is one per poll and measured separately. Run with
    /// `cargo test -p infraternal-plugin-mesh --features agent --release --lib -- --ignored --nocapture poll_cost`.
    #[cfg(feature = "server")]
    #[test]
    #[ignore = "measurement"]
    fn poll_cost() {
        for peers in [50_u64, 500, 1000] {
            let config = peer_config(peers);
            let counters: Counters = config
                .peers
                .values()
                .map(|peer| {
                    (
                        peer.peer.key,
                        crate::wireguard::Counters {
                            persistent_keepalive_secs: 25,
                            handshake_secs: 1_800_000_000,
                            received_bytes: 925_000,
                            sent_bytes: 925_000,
                            #[cfg(feature = "relay")]
                            handshake_nanos: 0,
                            endpoint: None,
                        },
                    )
                })
                .collect();
            let rounds = 50;
            let started = std::time::Instant::now();
            let mut pages = 0;
            for _ in 0..rounds {
                let mut rows = Vec::new();
                let mut cursor: Option<Cursor> = None;
                pages = 0;
                loop {
                    pages += 1;
                    let page = peer_page(Some(&config), &counters, cursor.as_ref(), true, |_| None)
                        .expect("page");
                    let wire = serde_json::to_vec(&page).expect("encode");
                    match crate::presence::read_peers(&wire, &mut rows).expect("decode") {
                        Some(next) => cursor = Some(serde_json::from_value(next).expect("cursor")),
                        None => break,
                    }
                }
                assert_eq!(rows.len(), config.peers.len());
            }
            let per_poll = started.elapsed() / rounds;
            println!(
                "peers={peers} pages={pages} per_poll={per_poll:?} cpu_share_at_5s={:.3}%",
                per_poll.as_secs_f64() / 5.0 * 100.0
            );
        }
    }
}

/// The Mac node's answer to the coordinator's candidate offer.
#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::{Node, walks_candidates};

    /// J699 P2-3 (#515): the Mac node walks candidate lists like Linux, so it accepts them and
    /// reports its LAN addresses. Before J704 it answered like an older node and got one address.
    #[test]
    fn the_mac_node_offers_candidates() {
        assert!(walks_candidates(&Node::default()));
    }
}
