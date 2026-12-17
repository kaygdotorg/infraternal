//! Builds the static compiled plugin registry shared by embedded and remote infraternal agent runners [D198].

use infraternal_plugin_api::{PluginDescriptor, PluginError, PluginRegistry};

/// Removal of device-approved launchd installations.
#[cfg(all(feature = "remote", feature = "mesh", target_os = "macos"))]
#[path = "macos_uninstall.rs"]
mod macos_uninstall;

/// One node registry survives authenticated transport replacement; owned
/// asynchronous operations never hold this lock while waiting on native I/O.
pub type SharedRegistry = std::sync::Arc<std::sync::Mutex<PluginRegistry>>;

/// Components available to the configured node runtime.
const DESCRIPTORS: &[&PluginDescriptor] = &[
    #[cfg(all(feature = "logs", feature = "remote", target_os = "linux"))]
    &crate::node_logs_source::DESCRIPTOR,
    #[cfg(feature = "plugin-host-facts")]
    &infraternal_plugin_host_facts::DESCRIPTOR,
    #[cfg(feature = "proxy")]
    &infraternal_plugin_proxy::agent::DESCRIPTOR,
    #[cfg(feature = "remote")]
    &infraternal_plugin_remote::DESCRIPTOR,
    #[cfg(all(feature = "mesh", any(target_os = "linux", target_os = "macos")))]
    &infraternal_plugin_mesh::node_actions::DESCRIPTOR,
    // The desktop source is never compiled in here: no server link serves a screen (D422 as
    // amended 2026-12-11, D491, #893). Screen sharing returns only end to end (U9).
    #[cfg(feature = "secrets")]
    &infraternal_plugin_secrets::DESCRIPTOR,
];
#[cfg(all(feature = "remote", target_os = "linux"))]
pub(crate) type Installation = infraternal_plugin_remote::uninstall::Context;
/// The Mac node binds its saved mesh state to this enrolment (#265, #325).
#[cfg(all(feature = "mesh", target_os = "macos"))]
pub(crate) type Installation = infraternal_plugin_mesh::node::Enrolment;
#[cfg(not(any(
    all(feature = "remote", target_os = "linux"),
    all(feature = "mesh", target_os = "macos")
)))]
pub(crate) type Installation = ();

/// Host role bound to one infraternal agent process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionMode {
    /// The server's own host.
    Embedded,
    /// A separately managed host.
    Remote,
}

/// Set once at start when the server says this infraternal agent is its embedded child
/// (`agent --relay-only`, #1116); read when the mesh component is built.
static RELAY_ONLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Make this process the server's embedded child, whose mesh component hosts the relay role
/// only and never runs a mesh node (#1116). Call it before the agent serves.
///
/// The server computer's mesh node is its own installed infraternal agent (D436, D512, #901),
/// which the coordinator picks from the server agent mark, so a second node on the same computer
/// is never wanted. The server asks for this explicitly on every spawn rather than it following
/// from the inherited-channel start-up (`agent --fd`), because that start-up is also how the mesh
/// proofs run the devices they simulate, and those must be full mesh nodes.
pub fn set_relay_only() {
    RELAY_ONLY.store(true, std::sync::atomic::Ordering::Release);
}

/// Descriptors compiled into this infraternal agent binary, for server-side authorization.
#[must_use]
pub const fn descriptors() -> &'static [&'static PluginDescriptor] {
    DESCRIPTORS
}

/// Creates the enabled-by-default registry for an infraternal agent execution context.
/// # Errors
/// Returns an error if the compiled plugin descriptors conflict with the plugin API.
pub fn registry(mode: ExecutionMode) -> Result<PluginRegistry, PluginError> {
    registry_at(mode, None, None)
}

/// Builds the infraternal agent's plugin registry for `mode`, with node state at
/// `state` and the enrolment in `installation` when they exist.
///
/// On macOS a rootless agent leaves the mesh node out (it needs root). No
/// mode registers the desktop source: every registry here serves a server link,
/// and no server link may read a screen (D422 as amended, D491, #893).
/// # Errors
/// Returns an error if a plugin cannot be built or its descriptor conflicts.
// Even an empty build keeps the same fallible factory contract as builds with
// registered plugins; feature selection must not change its caller's API.
#[cfg_attr(
    not(any(
        feature = "plugin-host-facts",
        feature = "proxy",
        feature = "remote",
        all(feature = "mesh", any(target_os = "linux", target_os = "macos"))
    )),
    allow(
        clippy::unnecessary_wraps,
        reason = "Keep the fallible registry API identical when every optional component is compiled out."
    )
)]
/// Build a plugin registry whose state is rooted at `state`.
/// # Errors
/// Returns an error if the selected plugins cannot be registered.
pub(crate) fn registry_at(
    mode: ExecutionMode,
    state: Option<&std::path::Path>,
    installation: Option<&Installation>,
) -> Result<PluginRegistry, PluginError> {
    registry_at_with_mesh_state(
        mode,
        state,
        None,
        installation,
        #[cfg(feature = "remote")]
        None,
        #[cfg(all(feature = "mesh", target_os = "linux"))]
        None,
        relay_only(),
    )
}

/// Whether this process is the server's embedded relay-only child ([`set_relay_only`]). Read
/// once per registry build and handed to [`registry_at_with_mesh_state`], so the parts that
/// depend on it (the mesh component, and whether Secrets is hosted at all) see one answer.
pub(crate) fn relay_only() -> bool {
    RELAY_ONLY.load(std::sync::atomic::Ordering::Acquire)
}

/// The mesh peer gate of an installed host: a `WireGuard` key is accepted only when this host's
/// verified roster lists it for a live host; with no anchor yet, or while the host re-joins a
/// roster, none is (#801 L1). Each check is one map lookup on the view published last (no signature check,
/// no lock held across the node's apply), and roster publications also remove any installed
/// peers that have lost admission. Linux and macOS hosts use this one gate (#876, D531).
#[cfg(all(
    feature = "remote",
    feature = "mesh",
    any(target_os = "linux", target_os = "macos")
))]
fn roster_peer_gate() -> infraternal_plugin_mesh::peer_gate::PeerGate {
    infraternal_plugin_mesh::peer_gate::PeerGate::new(crate::host_roster::admits_peer)
}

/// Gate Mesh serving roles on the same signed status used by the host role control actions.
#[cfg(all(feature = "remote", feature = "mesh", target_os = "linux"))]
fn protect_mesh_roles(
    mut mesh: infraternal_plugin_mesh::node_actions::MeshNodePlugin,
) -> infraternal_plugin_mesh::node_actions::MeshNodePlugin {
    use infraternal_roster::HostRole;
    use std::sync::{Arc, Weak};

    let roles = crate::host_roles::installed();
    let check = |role: HostRole| {
        let active = roles.as_ref().map(Arc::downgrade);
        Arc::new(move || {
            active
                .as_ref()
                .and_then(Weak::upgrade)
                .is_some_and(|roles| roles.in_force(role))
        })
    };
    let relay = mesh.protect_relay_role(check(HostRole::Relay));
    #[cfg(feature = "credential-proxy")]
    let proxy = mesh.protect_credential_proxy_role(check(HostRole::CredentialProxy));
    if let Some(roles) = roles {
        roles.attach(HostRole::Relay, Arc::new(relay));
        #[cfg(feature = "credential-proxy")]
        roles.attach(HostRole::CredentialProxy, Arc::new(proxy));
    }
    mesh
}

/// Whether a mesh node in `mode` checks peers against this host's verified roster. Every host
/// does: other hosts, and the server's own host, which keeps a roster of its own (U5, #801,
/// D436). A Mac is always a remote host, so it always gates (#876).
#[cfg(all(
    feature = "remote",
    feature = "mesh",
    any(target_os = "linux", target_os = "macos")
))]
const fn gates_peers(mode: ExecutionMode) -> bool {
    matches!(mode, ExecutionMode::Remote | ExecutionMode::Embedded)
}

/// Create a registry whose embedded Mesh node may keep state apart from sessions.
///
/// `mesh_state` is an internal server override. Remote hosts continue to use `state` for Mesh,
/// matching their installed `--state` directory. `network_changes`, when present, wires Slice B's
/// host network-change bus into the Mesh node's relay manager and macOS underlay listener (#580).
///
/// `relay_only` is true in the server's embedded child ([`relay_only`]): its mesh component hosts
/// the relay role only, and it hosts no Secrets plugin at all (#1134, D537 Q3).
/// # Errors
/// Returns an error if the compiled plugin descriptors conflict with the plugin API.
#[cfg_attr(
    not(any(
        feature = "plugin-host-facts",
        feature = "proxy",
        feature = "secrets",
        all(feature = "remote", target_os = "linux"),
        all(feature = "mesh", any(target_os = "linux", target_os = "macos"))
    )),
    allow(
        clippy::unnecessary_wraps,
        reason = "Keep the fallible registry API identical when every optional component is compiled out."
    )
)]
pub(crate) fn registry_at_with_mesh_state(
    mode: ExecutionMode,
    state: Option<&std::path::Path>,
    mesh_state: Option<&std::path::Path>,
    installation: Option<&Installation>,
    #[cfg(feature = "remote")] network_changes: Option<
        &infraternal_plugin_api::network_change::NetworkChanges,
    >,
    #[cfg(all(feature = "mesh", target_os = "linux"))] relay_wakes: Option<
        tokio::sync::broadcast::Sender<infraternal_protocol::RelayWake>,
    >,
    relay_only: bool,
) -> Result<PluginRegistry, PluginError> {
    #[cfg(not(any(feature = "secrets", all(feature = "mesh", target_os = "linux"))))]
    let _ = relay_only;
    #[cfg(any(
        feature = "plugin-host-facts",
        feature = "proxy",
        feature = "secrets",
        all(feature = "remote", target_os = "linux"),
        all(feature = "mesh", any(target_os = "linux", target_os = "macos"))
    ))]
    let mut registry = PluginRegistry::default();
    #[cfg(not(any(
        feature = "plugin-host-facts",
        feature = "proxy",
        feature = "secrets",
        all(feature = "remote", target_os = "linux"),
        all(feature = "mesh", any(target_os = "linux", target_os = "macos"))
    )))]
    let registry = PluginRegistry::default();
    #[cfg(all(feature = "logs", feature = "remote", target_os = "linux"))]
    registry.register(Box::new(crate::node_logs_source::Source::new(state)))?;
    #[cfg(feature = "plugin-host-facts")]
    {
        use infraternal_plugin_host_facts::AgentMode;
        let facts_mode = match mode {
            ExecutionMode::Embedded => AgentMode::Embedded,
            ExecutionMode::Remote => AgentMode::Remote,
        };
        registry.register(Box::new(
            infraternal_plugin_host_facts::HostFactsPlugin::new(facts_mode),
        ))?;
    }
    #[cfg(not(feature = "plugin-host-facts"))]
    let _ = mode;
    #[cfg(all(feature = "mesh", target_os = "linux"))]
    let mesh_plugin = {
        let plugin = mesh_state.or(state).map_or_else(
            infraternal_plugin_mesh::node_actions::MeshNodePlugin::default,
            infraternal_plugin_mesh::node_actions::MeshNodePlugin::new,
        );
        let plugin = plugin.with_relay_wakes(relay_wakes);
        // The server process's embedded child hosts the relay role only and never runs a mesh
        // node, whatever account the server runs as: the server computer's mesh node is its own
        // installed infraternal agent (D436, D512, #901, #1116). The server says so on every
        // spawn ([`set_relay_only`]).
        let plugin = if relay_only {
            plugin.relay_only()
        } else {
            plugin
        };
        #[cfg(feature = "remote")]
        let plugin = match network_changes {
            Some(changes) => plugin.with_network_changes(changes),
            None => plugin,
        };
        // A host accepts only the peers its own verified roster lists (U5 S3, #801, D491). That
        // holds for the server's own host too (D436): it keeps a roster like any other host.
        // Before it holds an anchor the gate admits no peer (#801 L1 slice d).
        #[cfg(feature = "remote")]
        let plugin = if gates_peers(mode) {
            protect_mesh_roles(
                plugin
                    .with_peer_gate(roster_peer_gate())
                    .watch_peer_admission(crate::host_roster::watch())
                    .with_rotation_gate(crate::host_rotation::Gate),
            )
        } else {
            plugin
        };
        plugin
    };
    #[cfg(feature = "proxy")]
    let proxy_plugin = proxy_plugin_at(state)?;
    #[cfg(all(feature = "mesh", target_os = "linux"))]
    let mesh_service =
        state.and_then(|state| MESH_SERVICE.get().and_then(|factory| factory(state)));
    #[cfg(all(feature = "mesh", target_os = "linux"))]
    let mesh_observer = mesh_service
        .as_ref()
        .map(|service| service.observer.clone());
    // A remote node's listener follows the same applied mesh view (#580). The
    // server's own host has no direct route in this slice.
    #[cfg(all(feature = "remote", feature = "mesh", target_os = "linux"))]
    let mesh_observer = if mode == ExecutionMode::Remote {
        Some(publish_to_node_service(mesh_observer))
    } else {
        mesh_observer
    };
    #[cfg(all(feature = "proxy", feature = "mesh", target_os = "linux"))]
    let mesh_plugin = connect_proxy_and_mesh(&proxy_plugin, mesh_plugin, mesh_observer)?;
    #[cfg(all(not(feature = "proxy"), feature = "mesh", target_os = "linux"))]
    let mesh_plugin = observe_mesh(mesh_plugin, mesh_observer);
    #[cfg(all(feature = "mesh", target_os = "linux"))]
    if let Some(service) = mesh_service {
        remember_stop_hook(service.stop);
        registry.register(service.plugin)?;
    }
    #[cfg(feature = "proxy")]
    registry.register(Box::new(proxy_plugin))?;
    #[cfg(feature = "secrets")]
    if let Some(plugin) = state.and_then(|state| hosted_secrets_plugin(state, relay_only)) {
        registry.register(Box::new(plugin))?;
    }
    #[cfg(all(feature = "remote", target_os = "linux"))]
    if mode == ExecutionMode::Remote
        && let Some(context) = installation
    {
        let home = std::env::var_os("HOME").map_or_else(|| "/".into(), std::path::PathBuf::from);
        if let Ok(plugin) = infraternal_plugin_remote::uninstall::UninstallPlugin::new(
            context.clone(),
            home,
            nix::unistd::Uid::effective().as_raw(),
            KERNEL,
        ) {
            registry.register(Box::new(plugin))?;
        }
    }
    #[cfg(all(feature = "remote", target_os = "linux"))]
    if mode == ExecutionMode::Remote
        && installation.is_none()
        && let Some(plugin) = INSTALL_REMOVAL.get().and_then(|factory| factory())
    {
        registry.register(plugin)?;
    }
    #[cfg(all(feature = "remote", feature = "mesh", target_os = "macos"))]
    if mode == ExecutionMode::Remote
        && state
            == Some(std::path::Path::new(
                infraternal_plugin_mesh::macos_service::MACHINE_STATE,
            ))
        && let Some(enrolment) = installation
        && let Some(plugin) = macos_uninstall::Uninstall::for_enrolment(enrolment)
    {
        registry.register(Box::new(plugin))?;
    }
    // A user-mode Mac (#146) is removed from the server the same way, by the person's own
    // agent, which checks it runs its install's binary and that the receipt names this host
    // (J1087). Before this the server's uninstall reached no plugin on such a Mac.
    #[cfg(all(feature = "remote", feature = "mesh", target_os = "macos"))]
    if mode == ExecutionMode::Remote
        && !nix::unistd::Uid::effective().is_root()
        && let Some(enrolment) = installation
        && let Some(plugin) = macos_uninstall::Uninstall::for_user_mode(enrolment)
    {
        registry.register(Box::new(plugin))?;
    }
    #[cfg(not(any(
        all(feature = "remote", target_os = "linux"),
        all(feature = "mesh", target_os = "macos")
    )))]
    let _ = installation;
    #[cfg(all(feature = "mesh", target_os = "linux"))]
    registry.register(Box::new(mesh_plugin))?;
    // The Darwin mesh node owns a utun device. Root mode creates it itself. In
    // user mode (#146, D203 C2 as amended 2026-11-20) the agent runs as the
    // logged-in person and the root helper registered for that person's uid
    // creates the utun, routes and resolver entry on request. Any other rootless
    // agent (the one in a login session beside a root-mode daemon, which shows
    // app windows) still links to the server; it just leaves the mesh node out
    // instead of failing to start.
    #[cfg(all(feature = "mesh", target_os = "macos"))]
    if nix::unistd::Uid::effective().is_root() {
        registry.register(Box::new(darwin_mesh_plugin(
            mesh_state.or(state),
            installation,
            #[cfg(feature = "remote")]
            network_changes,
            #[cfg(feature = "remote")]
            darwin_peer_gate(mode),
        )?))?;
    } else {
        match infraternal_plugin_mesh::macos_helper::registration_for_current_user() {
            Ok(true) => {
                infraternal_plugin_mesh::macos_helper::enter_user_mode();
                infraternal_plugin_api::log_line!(
                    "Infraternal Mesh node running in user mode through the mesh helper"
                );
                // A launchd agent needs the person's Local Network permission to reach LAN
                // peers; root mode is exempt (#576). Ask now, while `up` is in front of them.
                if let Some(folder) = mesh_state.or(state) {
                    infraternal_plugin_mesh::macos_local_network::watch(folder);
                }
                registry.register(Box::new(darwin_mesh_plugin(
                    mesh_state.or(state),
                    installation,
                    #[cfg(feature = "remote")]
                    network_changes,
                    #[cfg(feature = "remote")]
                    darwin_peer_gate(mode),
                )?))?;
            }
            // A helper is installed but its registration cannot be checked: say so, instead
            // of the root-mode sentence, so the person knows which repair to run (J1087).
            Err(error) => infraternal_plugin_api::log_line!(
                "Infraternal Mesh node skipped: the mesh helper registration could not be read ({error}). Run sudo {} {} and then infraternal up again.",
                infraternal_plugin_mesh::macos_helper::installed_binary(),
                infraternal_plugin_mesh::macos_helper::REMOVE_ENTRY
            ),
            Ok(false) => infraternal_plugin_api::log_line!(
                "Infraternal Mesh node skipped: this infraternal agent is not running as root, and the mesh node needs the system service"
            ),
        }
    }
    #[cfg(not(all(feature = "mesh", any(target_os = "linux", target_os = "macos"))))]
    let _ = state;
    #[cfg(not(all(feature = "mesh", any(target_os = "linux", target_os = "macos"))))]
    let _ = mesh_state;
    #[cfg(all(
        feature = "remote",
        not(all(feature = "mesh", any(target_os = "linux", target_os = "macos")))
    ))]
    let _ = network_changes;
    #[cfg(all(feature = "remote", target_os = "linux"))]
    crate::host_roles::start_following();
    Ok(registry)
}

/// The roster peer gate a Mac mesh node in `mode` gets: the host roster's, for every mode that
/// gates peers ([`gates_peers`]), so for every Mac (#876, D531).
#[cfg(all(feature = "remote", feature = "mesh", target_os = "macos"))]
fn darwin_peer_gate(mode: ExecutionMode) -> Option<infraternal_plugin_mesh::peer_gate::PeerGate> {
    gates_peers(mode).then(roster_peer_gate)
}

/// The Darwin Mesh node, restored before registration so its utun is back
/// before the coordinator is dialed. The proxy's firewall ingress hook is
/// Linux-only (nftables), so it is not connected here.
///
/// With `peer_gate` (every remote Mac, #876, D531) the node accepts only the peers this host's
/// verified roster lists, exactly as a Linux host does: the saved peers are filtered before the
/// utun comes back, each chunk and complete revision is filtered, and each roster publication
/// removes installed peers that lost admission. A Mac with no anchor admits no peer, like a
/// Linux host (#801 L1 slice d, D532).
#[cfg(all(feature = "mesh", target_os = "macos"))]
fn darwin_mesh_plugin(
    state: Option<&std::path::Path>,
    enrolment: Option<&Installation>,
    #[cfg(feature = "remote")] network_changes: Option<
        &infraternal_plugin_api::network_change::NetworkChanges,
    >,
    #[cfg(feature = "remote")] peer_gate: Option<infraternal_plugin_mesh::peer_gate::PeerGate>,
) -> Result<infraternal_plugin_mesh::node_actions::MeshNodePlugin, PluginError> {
    #[cfg(feature = "remote")]
    if let Some(changes) = network_changes {
        infraternal_plugin_mesh::node_actions::set_macos_network_changes(changes.clone());
    }
    infraternal_plugin_api::log_line!("Infraternal Mesh daemon restoring local node");
    // Load saved relay host names before `Node::restore` configures host split DNS (#580).
    if let Some(state) = state {
        infraternal_plugin_mesh::node_actions::load_protected_dns_relay_hosts(state);
    }
    infraternal_plugin_api::startup::mark(infraternal_plugin_api::startup::Step::MeshRestore);
    // This host's genesis record names the key in this folder (U5); see host_roster.
    #[cfg(feature = "remote")]
    if let Some(state) = state
        && !crate::host_roster::set_mesh_folder(state.to_owned())
    {
        infraternal_plugin_api::log_line!(
            "Infraternal Mesh node state folder differs from the one the host roster names"
        );
    }
    let node = state
        .map_or_else(
            || Ok(infraternal_plugin_mesh::node::Node::default()),
            |state| {
                #[cfg(feature = "remote")]
                if let Some(gate) = &peer_gate {
                    return infraternal_plugin_mesh::node::Node::restore_with_peer_gate(
                        state,
                        enrolment,
                        gate.clone(),
                    );
                }
                infraternal_plugin_mesh::node::Node::restore(state, enrolment)
            },
        )
        .map_err(|error| {
            infraternal_plugin_api::log_line!(
                "Infraternal Mesh daemon restore failed kind={:?}: {error}",
                error.kind()
            );
            PluginError::Rejected
        })?;
    infraternal_plugin_api::startup::mark(infraternal_plugin_api::startup::Step::MeshRestored);
    infraternal_plugin_api::log_line!(
        "Infraternal Mesh daemon restore complete active={}",
        node.active()
    );
    #[cfg(not(feature = "remote"))]
    let network_changes = None;
    let plugin = if let Some(state) = state {
        infraternal_plugin_mesh::node_actions::MeshNodePlugin::from_node_at(
            node,
            state,
            network_changes,
        )
    } else {
        let plugin = infraternal_plugin_mesh::node_actions::MeshNodePlugin::from_node(node);
        match network_changes {
            Some(changes) => plugin.with_network_changes(changes),
            None => plugin,
        }
    };
    // The same gate and roster follower as the Linux node (U5 S3, #801, D491, #876).
    #[cfg(feature = "remote")]
    let plugin = match peer_gate {
        Some(gate) => plugin
            .with_peer_gate(gate)
            .watch_peer_admission(crate::host_roster::watch()),
        None => plugin,
    };
    Ok(plugin)
}

/// The Secrets plugin this registry hosts, for a registry built on node state `state`.
///
/// With host roles installed (#801 U5) the role follows the signed roster, and the plugin
/// keeps its files on persistent storage, in `<data>/secrets` of the identity home
/// ([`crate::host_roles::persistent_secrets`]), never in `state`: the server's embedded agent
/// and an unbootstrapped remote run keep `state` on a runtime folder the OS empties at boot,
/// and the role check probes the data folder. Without host roles the plugin stays on `state`
/// with its role off (its default source never grants it), as node-host core builds it.
///
/// Only a registry with node state gets one, so a stateless registry built for a one-off call
/// never takes over the Secrets role handle from the agent's own.
///
/// The server's embedded relay-only child (`relay_only`) never gets one, on either path: D537
/// Q3 says vaults are never stored on the relay or the server (#1134). This check comes before
/// both paths, so no `secrets` folder is created, no authority key is made and no Secrets role
/// handle is attached; a Secrets tag the child's record may still carry signs `not-built-in`,
/// and a vault create sent to the child is an unknown action.
#[cfg(feature = "secrets")]
fn hosted_secrets_plugin(
    state: &std::path::Path,
    relay_only: bool,
) -> Option<infraternal_plugin_secrets::SecretsAgentPlugin> {
    if relay_only {
        return None;
    }
    #[cfg(all(feature = "remote", target_os = "linux"))]
    if let Some(roles) = crate::host_roles::installed() {
        return crate::host_roles::persistent_secrets(&roles);
    }
    secrets_plugin_at(state)
}

/// The Secrets storage plugin for the agent state folder `state` (#830, D404).
///
/// This is the fallback for a host without installed signed roles: built only
/// where node state exists, with its authority key in `<state>/secrets`, and
/// the role off, because its default role source never grants it (#830,
/// D491). So no vault is ever stored here, even when the state folder is a
/// runtime folder that does not survive a reboot. A host with signed roles uses
/// the persistent `<identity data>/secrets` folder instead
/// (`host_roles::persistent_secrets`, #801 U5). A key file that cannot be read or
/// created leaves Secrets out of this agent instead of stopping it; the log
/// names the error kind, never the path or the key.
#[cfg(feature = "secrets")]
fn secrets_plugin_at(
    state: &std::path::Path,
) -> Option<infraternal_plugin_secrets::SecretsAgentPlugin> {
    match infraternal_plugin_secrets::SecretsAgentPlugin::for_node(state) {
        Ok(plugin) => Some(plugin),
        Err(error) => {
            eprintln!(
                "Infraternal Secrets storage unavailable on this host (kind={:?})",
                error.kind()
            );
            None
        }
    }
}

/// Node-state-backed proxy plugin, or the stateless one used by registry tests.
#[cfg(feature = "proxy")]
fn proxy_plugin_at(
    state: Option<&std::path::Path>,
) -> Result<infraternal_plugin_proxy::agent::ProxyAgentPlugin, PluginError> {
    let Some(state) = state else {
        return Ok(infraternal_plugin_proxy::agent::ProxyAgentPlugin::default());
    };
    let log: std::sync::Arc<infraternal_plugin_proxy::supervisor::ProxyLog> =
        std::sync::Arc::new(|line| tracing::info!(target: "infraternal::proxy", "{line}"));
    infraternal_plugin_proxy::agent::ProxyAgentPlugin::for_agent(state, log)
        .map_err(|_| PluginError::Rejected)
}

/// Receives each accepted mesh configuration, reduced to a [`MeshView`].
#[cfg(all(feature = "mesh", target_os = "linux"))]
pub type MeshObserver =
    std::sync::Arc<dyn Fn(Option<infraternal_plugin_api::mesh_view::MeshView>) + Send + Sync>;

/// A mesh-only service whose crate depends on this one (mesh SSH, #221).
///
/// This crate cannot name such a component without a dependency cycle, so the
/// binary installs a factory once, before any infraternal agent starts, and
/// every registry built afterwards includes the service. Registries built
/// without a state directory (tests, CLI listings) never get one.
#[cfg(all(feature = "mesh", target_os = "linux"))]
pub struct MeshService {
    /// The component, registered in the agent's plugin registry.
    pub plugin: Box<dyn infraternal_plugin_api::AgentPlugin>,
    /// Receives each accepted mesh configuration.
    pub observer: MeshObserver,
    /// Removes the service's host state when the agent ends ([`crate::shutdown`]).
    pub stop: infraternal_plugin_api::stop_hook::StopHook,
}

/// Builds the service for an infraternal agent's state directory.
#[cfg(all(feature = "mesh", target_os = "linux"))]
pub type MeshServiceFactory = fn(&std::path::Path) -> Option<MeshService>;

#[cfg(all(feature = "mesh", target_os = "linux"))]
static MESH_SERVICE: std::sync::OnceLock<MeshServiceFactory> = std::sync::OnceLock::new();

/// Every stop hook handed out in this process. Hooks are weak, so a finished
/// component's entry is dead and is pruned whenever another is added; the
/// list never grows past the components that are still alive.
static STOP_HOOKS: std::sync::Mutex<Vec<infraternal_plugin_api::stop_hook::StopHook>> =
    std::sync::Mutex::new(Vec::new());

/// Keep `hook` for [`stop_components`].
pub fn remember_stop_hook(hook: infraternal_plugin_api::stop_hook::StopHook) {
    if let Ok(mut hooks) = STOP_HOOKS.lock() {
        hooks.retain(|hook| hook.strong_count() > 0);
        hooks.push(hook);
    }
}

/// Run the stop hook of every live component, one after another, for at
/// most `bound` in total; see [`crate::shutdown`]. Each hook runs once:
/// the list is emptied first.
pub async fn stop_components(bound: std::time::Duration) {
    let hooks: Vec<_> = STOP_HOOKS
        .lock()
        .map_or_default(|mut hooks| std::mem::take(&mut *hooks))
        .iter()
        .filter_map(std::sync::Weak::upgrade)
        .collect();
    if hooks.is_empty() {
        return;
    }
    let _ = tokio::time::timeout(bound, async {
        for hook in &hooks {
            hook.stop().await;
        }
    })
    .await;
}

/// Builds the handler that removes this process's own installation, when the binary that
/// made the installation recognises it (#715). SSH installs and Macs register theirs here
/// in the registry itself; an `infraternal up` install is known only to the binary.
#[cfg(all(feature = "remote", target_os = "linux"))]
pub type InstallRemovalFactory = fn() -> Option<Box<dyn infraternal_plugin_api::AgentPlugin>>;

/// The factory the binary installed for this process, if any.
#[cfg(all(feature = "remote", target_os = "linux"))]
static INSTALL_REMOVAL: std::sync::OnceLock<InstallRemovalFactory> = std::sync::OnceLock::new();

/// Install the removal handler factory. Only the first call takes effect.
#[cfg(all(feature = "remote", target_os = "linux"))]
pub fn set_install_removal(factory: InstallRemovalFactory) {
    let _ = INSTALL_REMOVAL.set(factory);
}

/// Install the mesh service factory. Only the first call takes effect.
#[cfg(all(feature = "mesh", target_os = "linux"))]
pub fn set_mesh_service(factory: MeshServiceFactory) {
    let _ = MESH_SERVICE.set(factory);
}

/// Reduce an accepted mesh configuration to what mesh-only services use:
/// this node's addresses and, per peer, whether the Access policy admits
/// TCP/22 ([`Config::admits_ssh`](infraternal_plugin_mesh::dataplane::Config::admits_ssh):
/// the policy itself, not the server node's control-plane exemption).
///
/// On a host with IPv6 off the mesh link has no IPv6 address (#578), so the
/// view lists only the IPv4 one and mesh SSH does not try, and log, a bind that
/// must fail. If the link cannot be read, both addresses stay listed.
#[cfg(all(feature = "mesh", target_os = "linux"))]
fn mesh_view(
    config: &infraternal_plugin_mesh::dataplane::Config,
    userspace_filter: bool,
) -> infraternal_plugin_api::mesh_view::MeshView {
    use infraternal_plugin_api::mesh_view::{MeshPeer, MeshView};
    use std::net::IpAddr;
    let mut addresses = vec![IpAddr::V4(config.addresses.ipv4)];
    if infraternal_plugin_mesh::wireguard::Device::mesh_ipv6_enabled().unwrap_or(true) {
        addresses.push(IpAddr::V6(config.addresses.ipv6));
    }
    MeshView {
        node: config.node.0,
        addresses,
        interface: infraternal_plugin_mesh::wireguard::INTERFACE.to_owned(),
        userspace_filter,
        peers: config
            .peers
            .iter()
            .map(|(node, peer)| {
                (
                    node.0,
                    MeshPeer {
                        addresses: vec![
                            IpAddr::V4(peer.peer.addresses.ipv4),
                            IpAddr::V6(peer.peer.addresses.ipv6),
                        ],
                        ssh_allowed: config.admits_ssh(peer),
                    },
                )
            })
            .collect(),
    }
}

/// Hand each applied mesh view to the node listener, then to `next`.
#[cfg(all(feature = "remote", feature = "mesh", target_os = "linux"))]
fn publish_to_node_service(next: Option<MeshObserver>) -> MeshObserver {
    std::sync::Arc::new(move |view| {
        crate::node_service::publish_mesh_view(view.clone());
        if let Some(next) = &next {
            next(view);
        }
    })
}

/// Without the proxy, the mesh service is the only configuration observer.
#[cfg(all(not(feature = "proxy"), feature = "mesh", target_os = "linux"))]
fn observe_mesh(
    mesh_plugin: infraternal_plugin_mesh::node_actions::MeshNodePlugin,
    service: Option<MeshObserver>,
) -> infraternal_plugin_mesh::node_actions::MeshNodePlugin {
    let Some(service) = service else {
        return mesh_plugin;
    };
    mesh_plugin.with_configuration_observer(std::sync::Arc::new(move |config, userspace_filter| {
        service(
            config
                .as_ref()
                .map(|config| mesh_view(config, userspace_filter)),
        );
        Ok(())
    }))
}

/// Wire both directions between the proxy and Mesh plugins [#281].
///
/// Mesh pushes each accepted configuration to the proxy controller, so a
/// revoked grant removes its routes. The proxy controller pushes each applied
/// route snapshot back to the Mesh firewall, so the ingress exception admits
/// only peers granted a published backend port. Both hooks are plain setters
/// that run only inside later plugin actions, so wiring order is irrelevant.
#[cfg(all(feature = "proxy", feature = "mesh", target_os = "linux"))]
fn connect_proxy_and_mesh(
    proxy_plugin: &infraternal_plugin_proxy::agent::ProxyAgentPlugin,
    mesh_plugin: infraternal_plugin_mesh::node_actions::MeshNodePlugin,
    service: Option<MeshObserver>,
) -> Result<infraternal_plugin_mesh::node_actions::MeshNodePlugin, PluginError> {
    let proxy_controller = proxy_plugin.controller();
    proxy_controller
        .set_mesh_ingress_observer(mesh_plugin.proxy_ingress_observer())
        .map_err(|_| PluginError::Rejected)?;
    // The service view is only handed to a channel, so it is published in order
    // while Mesh holds its owner. The proxy may ask Mesh for its ingress exception
    // while it applies a view, so it follows once Mesh has released the owner.
    Ok(mesh_plugin
        .with_configuration_observer(std::sync::Arc::new(move |config, userspace_filter| {
            if let Some(service) = &service {
                service(
                    config
                        .as_ref()
                        .map(|config| mesh_view(config, userspace_filter)),
                );
            }
            Ok(())
        }))
        .with_configuration_follower(std::sync::Arc::new(move |config, _| {
            let context = config
                .as_ref()
                .and_then(|config| proxy_mesh_context(config).ok());
            proxy_controller.set_mesh_context(context)
        }))
        .with_proxy_containment(std::sync::Arc::new(|| {
            let containment = infraternal_plugin_proxy::cgroup::containment();
            (containment.kind(), containment.describe())
        })))
}

#[cfg(all(test, feature = "proxy"))]
mod proxy_registry_tests {
    //! Keep the publication command connected to the real node-side plugin registry [#281].
    use super::{ExecutionMode, registry_at};
    use infraternal_plugin_api::PluginError;

    #[test]
    fn proxy_publish_is_registered_as_a_node_action() {
        let mut registry =
            registry_at(ExecutionMode::Embedded, None, None).expect("build plugin registry");
        let result = registry.call_public("proxy.publish", br#"{"port":null}"#);
        assert!(
            !matches!(result, Err(PluginError::UnknownAction)),
            "proxy.publish must be present in the compiled node registry"
        );
    }

    #[test]
    fn publishing_without_an_accepted_mesh_context_fails_closed() {
        let mut registry =
            registry_at(ExecutionMode::Embedded, None, None).expect("build plugin registry");
        let reply = registry
            .call_public("proxy.publish", br#"{"port":3000}"#)
            .expect("missing mesh context is a typed action result");
        let reply: serde_json::Value = serde_json::from_slice(&reply).expect("JSON error result");
        assert_eq!(reply["error"]["code"], "unreachable");
    }

    #[test]
    fn proxy_internal_context_update_is_not_a_public_action() {
        let mut registry =
            registry_at(ExecutionMode::Embedded, None, None).expect("build plugin registry");
        assert!(matches!(
            registry.call_public("proxy.mesh-context", b"{}"),
            Err(PluginError::UnknownAction)
        ));
    }
}

/// The facts the publication proxy takes from an accepted mesh configuration: this node's
/// name and address, and which peers it admits over TCP (#266, #281).
#[cfg(all(feature = "proxy", feature = "mesh", target_os = "linux"))]
fn proxy_mesh_context(
    config: &infraternal_plugin_mesh::dataplane::Config,
) -> std::io::Result<infraternal_plugin_proxy::mesh_context::AcceptedMeshContext> {
    use infraternal_plugin_mesh::policy::rules::{Protocol, TrafficPolicy};
    use std::net::IpAddr;

    let exposure = config.exposure.as_ref().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "Mesh DNS identity is unavailable",
        )
    })?;
    let mut all_tcp_sources = std::collections::BTreeSet::new();
    let mut tcp_sources_by_port = Vec::new();
    for peer in config.peers.values() {
        let address = IpAddr::V4(peer.peer.addresses.ipv4);
        match &peer.inbound {
            TrafficPolicy::None => {}
            TrafficPolicy::All => {
                all_tcp_sources.insert(address);
            }
            TrafficPolicy::Ports(ports) => {
                for port in ports.iter().filter(|port| port.protocol == Protocol::Tcp) {
                    tcp_sources_by_port.push((port.number, address));
                }
            }
        }
    }
    infraternal_plugin_proxy::mesh_context::AcceptedMeshContext::new(
        exposure.machine_name.clone(),
        exposure.dns_suffix.clone(),
        IpAddr::V4(config.addresses.ipv4),
        all_tcp_sources,
        tcp_sources_by_port,
    )
}

#[cfg(all(test, feature = "remote", target_os = "linux"))]
mod install_removal_registry_tests {
    //! The handler the binary offers answers the server's uninstall on a remote host (#715).
    use super::{ExecutionMode, registry_at, set_install_removal};
    use infraternal_plugin_api::{AgentPlugin, PluginDescriptor, PluginError};

    thread_local! {
        /// Whether the factory answers on this thread, so other tests see none.
        static OFFERED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Stands in for the binary's removal handler and says that it was reached.
    struct Probe;

    impl AgentPlugin for Probe {
        fn descriptor(&self) -> &'static PluginDescriptor {
            &infraternal_plugin_remote::NODE_DESCRIPTOR
        }

        /// Declared like the real handlers: a control action only.
        fn control_actions(&self) -> &'static [infraternal_plugin_api::ActionDef] {
            infraternal_plugin_remote::NODE_CONTROL_ACTIONS
        }

        fn call(&mut self, _: &str, _: &[u8]) -> Result<Vec<u8>, PluginError> {
            Ok(b"probe".to_vec())
        }
    }

    /// #715: only a remote host's registry takes the handler, and only when one is offered.
    #[test]
    fn a_remote_registry_takes_the_binarys_removal_handler() {
        set_install_removal(|| {
            OFFERED
                .get()
                .then(|| Box::new(Probe) as Box<dyn AgentPlugin>)
        });
        let ask = |mode| {
            registry_at(mode, None, None)
                .expect("build plugin registry")
                .call_with_reply("remote.host.uninstall", b"{}")
                .map(|reply| reply.json)
        };
        assert_eq!(ask(ExecutionMode::Remote), Err(PluginError::UnknownAction));
        OFFERED.set(true);
        assert_eq!(ask(ExecutionMode::Remote), Ok(b"probe".to_vec()));
        // The node inside a server never takes this machine's removal.
        assert_eq!(
            ask(ExecutionMode::Embedded),
            Err(PluginError::UnknownAction)
        );
    }
}

#[cfg(all(test, feature = "remote", feature = "mesh", target_os = "linux"))]
mod peer_gate_mode_tests {
    //! Which hosts check their mesh peers against their roster (U5, #801, D436).
    use super::{ExecutionMode, gates_peers};

    /// The server's own host gates its mesh peers the same as every other host.
    #[test]
    fn the_server_host_gates_its_mesh_peers_like_every_host() {
        assert!(gates_peers(ExecutionMode::Remote));
        assert!(gates_peers(ExecutionMode::Embedded));
    }
}

#[cfg(all(test, feature = "proxy", feature = "mesh", target_os = "linux"))]
mod proxy_mesh_context_tests {
    //! The proxy reads only the applied Mesh direction and TCP grants [#266, #281].
    use super::proxy_mesh_context;
    use infraternal_plugin_mesh::dataplane::{
        Config, DefaultPolicy, ExposureIdentity, Peer, PeerPolicy,
    };
    use infraternal_plugin_mesh::policy::{
        model::{Addresses, NodeId, PublicKey},
        rules::{Port, Protocol, TrafficPolicy},
    };
    use std::{
        collections::{BTreeMap, BTreeSet},
        net::Ipv4Addr,
    };

    /// A test peer `id` at `ipv4` with the given policies.
    fn peer(id: u8, ipv4: Ipv4Addr, inbound: TrafficPolicy, outbound: TrafficPolicy) -> PeerPolicy {
        PeerPolicy {
            peer: Peer {
                key: PublicKey([id; 32]),
                previous_key: None,
                previous_active: false,
                addresses: Addresses {
                    ipv4,
                    ipv6: format!("fd00::{id:x}").parse().expect("IPv6 mesh address"),
                },
                endpoint: None,
                candidates: Vec::new(),
                ipv4_only: false,
                side_port: false,
            },
            inbound,
            outbound,
            access_ssh: None,
            networks: infraternal_plugin_mesh::dataplane::PeerNetworks::default(),
        }
    }

    /// The accepted Mesh exposure policy publishes only inbound-authorized TCP sources.
    #[test]
    fn accepted_config_exports_only_inbound_tcp_sources_for_the_published_port() {
        let tcp_3000 = Port {
            protocol: Protocol::Tcp,
            number: 3000,
        };
        let udp_3000 = Port {
            protocol: Protocol::Udp,
            number: 3000,
        };
        let config = Config {
            local_key: None,
            authority_epoch: None,
            rotation_operation: None,
            server: Some(NodeId(1)),
            node: NodeId(2),
            #[cfg(feature = "mesh")]
            name: None,
            #[cfg(feature = "mesh")]
            dns_suffix: "internal".to_owned(),
            version: 9,
            addresses: Addresses {
                ipv4: "10.254.0.2".parse().expect("local mesh address"),
                ipv6: "fd00::2".parse().expect("local IPv6 mesh address"),
            },
            default_policy: DefaultPolicy::Deny,
            exposure: Some(ExposureIdentity {
                machine_name: "host-2".to_owned(),
                dns_suffix: "internal".to_owned(),
            }),
            peers: BTreeMap::from([
                (
                    NodeId(3),
                    peer(
                        3,
                        "10.254.0.3".parse().expect("granted peer"),
                        TrafficPolicy::Ports(BTreeSet::from([tcp_3000])),
                        TrafficPolicy::None,
                    ),
                ),
                (
                    NodeId(4),
                    peer(
                        4,
                        "10.254.0.4".parse().expect("UDP-only peer"),
                        TrafficPolicy::Ports(BTreeSet::from([udp_3000])),
                        TrafficPolicy::Ports(BTreeSet::from([tcp_3000])),
                    ),
                ),
                (
                    NodeId(5),
                    peer(
                        5,
                        "10.254.0.5".parse().expect("open inbound peer"),
                        TrafficPolicy::All,
                        TrafficPolicy::None,
                    ),
                ),
            ]),
            #[cfg(feature = "mesh")]
            peer_names: BTreeMap::new(),
        };
        let context = proxy_mesh_context(&config).expect("trusted exposure identity");

        assert_eq!(context.machine_name, "host-2");
        assert_eq!(context.dns_suffix, "internal");
        assert_eq!(context.mesh_address.to_string(), "10.254.0.2");
        assert_eq!(
            context.allowed_sources(3000),
            [
                "10.254.0.3"
                    .parse::<std::net::IpAddr>()
                    .expect("source address"),
                "10.254.0.5"
                    .parse::<std::net::IpAddr>()
                    .expect("all inbound source"),
            ]
        );
        assert_eq!(
            context.allowed_sources(8080),
            ["10.254.0.5"
                .parse::<std::net::IpAddr>()
                .expect("all inbound source")]
        );
    }
}

/// Kernel objects an installation leaves outside its files, for host uninstall (D273, #235).
///
/// The mesh interface and its packet filter belong to the kernel, not to the
/// daemon process, so stopping the service keeps them (by design across
/// restarts). Only the root infraternal agent can create them; a rootless
/// installation has none. Ownership is this installation's mesh state record,
/// never the shared name or marker: see `Node::plan_retirement`.
#[cfg(all(feature = "remote", target_os = "linux"))]
pub const KERNEL: infraternal_plugin_remote::uninstall::Kernel =
    infraternal_plugin_remote::uninstall::Kernel {
        inspect: inspect_kernel_state,
        retire: retire_kernel_state,
    };
// The uninstall callback keeps its fallible signature even without kernel roles.
#[cfg(all(feature = "remote", target_os = "linux"))]
#[cfg_attr(not(feature = "mesh"), allow(clippy::unnecessary_wraps))]
fn inspect_kernel_state(state: &std::path::Path) -> std::io::Result<Vec<&'static str>> {
    #[cfg(all(feature = "mesh", target_os = "linux"))]
    if nix::unistd::Uid::effective().is_root() {
        return infraternal_plugin_mesh::node::Node::plan_retirement(state)
            .map(|plan| plan.left().to_vec());
    }
    let _ = state;
    Ok(Vec::new())
}
#[cfg(all(feature = "remote", target_os = "linux"))]
#[cfg_attr(not(feature = "mesh"), allow(clippy::unnecessary_wraps))]
fn retire_kernel_state(state: &std::path::Path) -> std::io::Result<Vec<&'static str>> {
    #[cfg(all(feature = "mesh", target_os = "linux"))]
    if nix::unistd::Uid::effective().is_root() {
        return infraternal_plugin_mesh::node::Node::retire(state);
    }
    let _ = state;
    Ok(Vec::new())
}

/// Exact private handoff decoder shared with parser fuzzing; parsing grants no authority.
#[cfg(all(feature = "remote", target_os = "linux"))]
pub use infraternal_plugin_remote::uninstall::decode_request as decode_uninstall_request;

#[cfg(all(test, feature = "secrets"))]
mod secrets_registry_tests {
    //! The agent hosts the Secrets plugin only with node state, with the role
    //! off: the role comes from the host's role source, the U5 signed role tag
    //! (#830, U5, D491). These tests build the plugin without signed roles, so
    //! it stays off; tests that need the role on give the plugin a source that
    //! grants it.
    use super::{ExecutionMode, registry_at};
    use infraternal_plugin_api::PluginError;

    /// A role source that grants the `secrets` role: the stand-in for a host
    /// whose verified roster record carries `role:secrets` (U5).
    struct Granted;

    impl infraternal_plugin_secrets::role_source::RoleSource for Granted {
        /// Always `true`.
        fn holds_secrets_role(&self) -> bool {
            true
        }
    }

    /// The account whose create key [`test_create_keys`] pins.
    const ACCOUNT: [u8; 16] = [0x5c; 16];

    /// [`ACCOUNT`]'s create key, derived from a fixed account key as an
    /// unlocked device of the account derives it.
    fn create_signer() -> infraternal_plugin_secrets::create_statement::CreateSigningKey {
        infraternal_plugin_secrets::create_statement::CreateSigningKey::derive(
            &infraternal_plugin_secrets::unlock::AccountDek::from_bytes([0x5d; 32]),
            &ACCOUNT,
        )
    }

    /// A create key source that pins [`ACCOUNT`]'s create key: the stand-in
    /// for the roster pin a host reads once slice S5 lands (#830, D434).
    /// Without it every create is refused.
    fn test_create_keys() -> std::sync::Arc<infraternal_plugin_secrets::test_support::TestCreateKeys>
    {
        let keys = std::sync::Arc::new(
            infraternal_plugin_secrets::test_support::TestCreateKeys::default(),
        );
        assert!(keys.pin(ACCOUNT, &create_signer().public()), "pin");
        keys
    }

    /// A registry holding only the hosted Secrets plugin on `state`, its role
    /// granted by [`Granted`] and [`ACCOUNT`]'s create key pinned, built the
    /// way the agent builds it otherwise ([`super::secrets_plugin_at`]).
    fn granted_registry(state: &State) -> infraternal_plugin_api::PluginRegistry {
        let plugin = super::secrets_plugin_at(state.path())
            .expect("hosted Secrets plugin")
            .with_role_source(std::sync::Arc::new(Granted))
            .with_create_keys(test_create_keys());
        let mut registry = infraternal_plugin_api::PluginRegistry::default();
        registry
            .register(Box::new(plugin))
            .expect("register Secrets");
        registry
    }

    /// A private state folder for one test, removed when dropped.
    struct State(std::path::PathBuf);

    impl State {
        /// Creates a fresh, empty, owner-only (0700) state folder under the
        /// system temp folder. Owner-only like a real agent state folder: the
        /// proxy plugin, built into the same registry when its feature is on,
        /// refuses any other.
        fn new() -> Self {
            use std::os::unix::fs::DirBuilderExt as _;
            let path = std::env::temp_dir().join(format!("ifrv-secrets-{}", uuid::Uuid::new_v4()));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("state folder");
            Self(path)
        }

        /// The folder's path.
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for State {
        /// Removes the folder and everything the test wrote into it.
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Reads `role_enabled` from `secrets.role.status`.
    fn role_enabled(registry: &mut infraternal_plugin_api::PluginRegistry) -> bool {
        let reply = registry.call("secrets.role.status", b"{}").expect("status");
        let reply: serde_json::Value = serde_json::from_slice(&reply).expect("JSON status");
        reply["role_enabled"].as_bool().expect("role flag")
    }

    /// Without a state folder there is nowhere for the key, so no Secrets plugin;
    /// the descriptor is still listed for the server's authorisation.
    #[test]
    fn no_state_means_no_secrets_plugin() {
        let mut registry =
            registry_at(ExecutionMode::Remote, None, None).expect("build plugin registry");
        assert_eq!(
            registry.call("secrets.role.status", b"{}"),
            Err(PluginError::UnknownAction)
        );
        assert!(
            super::descriptors()
                .iter()
                .any(|descriptor| descriptor.id == "secrets"),
            "the server authorises Secrets node actions from this list"
        );
    }

    /// A registry on `state` built as the agent builds it, with the server's relay-only flag set
    /// to `relay_only` instead of read from the process. The Secrets step does not read the
    /// mode, so `Remote` keeps the build the same as the other tests here.
    fn registry_with_relay_only(
        state: &State,
        relay_only: bool,
    ) -> infraternal_plugin_api::PluginRegistry {
        super::registry_at_with_mesh_state(
            ExecutionMode::Remote,
            Some(state.path()),
            None,
            None,
            #[cfg(feature = "remote")]
            None,
            #[cfg(all(feature = "mesh", target_os = "linux"))]
            None,
            relay_only,
        )
        .expect("build plugin registry")
    }

    /// The server's relay-only child never gets a Secrets plugin (#1134, D537 Q3): the check
    /// runs before either path builds one, so nothing is returned and no `secrets` folder or
    /// authority key is made. The same state folder without the flag does get one, so the
    /// refusal is the flag's doing, not a folder the plugin cannot use.
    #[test]
    fn hosted_secrets_plugin_refuses_the_relay_only_child() {
        let child = State::new();
        assert!(super::hosted_secrets_plugin(child.path(), true).is_none());
        assert!(
            !child.path().join("secrets").exists(),
            "the relay-only child made a secrets folder"
        );

        let host = State::new();
        assert!(super::hosted_secrets_plugin(host.path(), false).is_some());
        assert!(host.path().join("secrets").join("authority.key").exists());
    }

    /// The relay-only child's registry has no Secrets plugin: the role status and a vault
    /// create are unknown actions, so a create sent straight to the child is refused before any
    /// role or authority check, and no `secrets` folder appears. Built without the flag on
    /// another folder, the same registry hosts Secrets (role off, as without signed roles).
    #[test]
    fn a_relay_only_registry_hosts_no_secrets_and_refuses_a_direct_create() {
        let child = State::new();
        let mut registry = registry_with_relay_only(&child, true);
        assert_eq!(
            registry.call("secrets.role.status", b"{}"),
            Err(PluginError::UnknownAction)
        );
        assert_eq!(
            registry.call(
                infraternal_plugin_secrets::create_admission::VAULT_OWNER_CREATE_ACTION,
                b"{}"
            ),
            Err(PluginError::UnknownAction)
        );
        assert!(
            !child.path().join("secrets").exists(),
            "the relay-only child made a secrets folder"
        );

        let host = State::new();
        let mut registry = registry_with_relay_only(&host, false);
        assert!(!role_enabled(&mut registry));
        assert!(host.path().join("secrets").join("authority.key").exists());
    }

    /// The child as the server starts it, on the fallback path: the relay-only flag is set the
    /// way `agent --relay-only` sets it, no signed roles are installed, and the agent's own
    /// registry build ([`registry_at`], which reads the flag) runs in the embedded mode. It hosts
    /// no Secrets, a status call or a vault create is an unknown action, and the state folder gets
    /// no `secrets` folder, on the first start and again after a restart on the same folder.
    ///
    /// Each start is its own child process ([`crate::own_process`]): the flag is set once per
    /// process and never cleared, so setting it here would change every other test.
    #[test]
    fn the_relay_only_child_hosts_no_secrets_through_the_fallback_path() {
        const TEST: &str = "plugins::secrets_registry_tests::the_relay_only_child_hosts_no_secrets_through_the_fallback_path";
        const STATE_ENV: &str = "INFRATERNAL_TEST_STATE";
        let Some(phase) = crate::own_process::child_phase() else {
            let state = State::new();
            for phase in ["first start", "restart"] {
                crate::own_process::run_alone(TEST, phase, &[(STATE_ENV, state.path())]);
            }
            return;
        };
        let state = std::path::PathBuf::from(std::env::var_os(STATE_ENV).expect("state folder"));
        #[cfg(all(feature = "remote", target_os = "linux"))]
        assert!(
            crate::host_roles::installed().is_none(),
            "the fallback path runs without signed roles"
        );
        super::set_relay_only();
        let mut registry = registry_at(ExecutionMode::Embedded, Some(&state), None)
            .expect("build plugin registry");
        assert_eq!(
            registry.call("secrets.role.status", b"{}"),
            Err(PluginError::UnknownAction),
            "{phase}"
        );
        assert_eq!(
            registry.call(
                infraternal_plugin_secrets::create_admission::VAULT_OWNER_CREATE_ACTION,
                b"{}"
            ),
            Err(PluginError::UnknownAction),
            "{phase}"
        );
        assert!(
            !state.join("secrets").exists(),
            "{phase}: the relay-only child made a secrets folder"
        );
    }

    /// The agent hosts Secrets with the role off, whatever it was before: no
    /// role source grants it until U5, so the owner actions are refused, and
    /// a rebuild of the registry on the same state folder reuses the key file
    /// and keeps the role off.
    #[test]
    fn the_hosted_role_is_off_and_stays_off_across_a_rebuild() {
        let state = State::new();
        let mut registry = registry_at(ExecutionMode::Remote, Some(state.path()), None)
            .expect("build plugin registry");
        assert!(!role_enabled(&mut registry));
        let refused = registry.call("secrets.vault.owner_list", b"{}");
        assert!(
            refused.is_err() && refused != Err(PluginError::UnknownAction),
            "owner list while the role is off: {refused:?}"
        );
        let key = state.path().join("secrets").join("authority.key");
        let first_key = std::fs::read(&key).expect("authority key");
        drop(registry);

        let mut registry = registry_at(ExecutionMode::Remote, Some(state.path()), None)
            .expect("rebuild plugin registry");
        assert!(!role_enabled(&mut registry));
        assert_eq!(std::fs::read(&key).expect("authority key"), first_key);
    }

    /// The five owner actions are host control actions: four mint an `owner`
    /// grant on the host and `owner_create` admits a create signed by the
    /// account. `call_public` (plugins.sock) refuses each one as unknown, and
    /// the admitted node link (`PluginRegistry::call`) still dispatches each
    /// one to the Secrets plugin (#830, Neon re-review P1, D434).
    #[test]
    fn owner_actions_run_only_over_the_admitted_link() {
        const OWNER_ACTIONS: [&str; 5] = [
            "secrets.vault.owner_list",
            "secrets.vault.owner_head",
            "secrets.vault.owner_get_chunk",
            "secrets.vault.owner_put_chunk",
            "secrets.vault.owner_create",
        ];
        let state = State::new();
        let mut registry = granted_registry(&state);
        for action in OWNER_ACTIONS {
            assert_eq!(
                registry.call_public(action, b"{}"),
                Err(PluginError::UnknownAction),
                "plugins.sock reached {action}"
            );
        }
        let listed = registry
            .call("secrets.vault.owner_list", b"{}")
            .expect("owner list over the admitted link");
        let listed: serde_json::Value = serde_json::from_slice(&listed).expect("JSON list");
        assert_eq!(listed["vaults"], serde_json::json!([]));
        for action in OWNER_ACTIONS {
            // `{}` is not a valid request for most of them; the point is that
            // the plugin, not the registry, answers.
            assert_ne!(
                registry.call(action, b"{}"),
                Err(PluginError::UnknownAction),
                "the admitted link lost {action}"
            );
        }
    }

    /// Nothing the agent serves switches the Secrets role: `secrets.role.set`
    /// is gone, so `call_public` (`<state>/plugins.sock`, any local process
    /// of the agent's user, an AI agent in a terminal included) and the
    /// admitted node link (`PluginRegistry::call`, the server's word) both
    /// answer it as unknown, and the role stays off. The role comes only
    /// from the host's role source, the U5 signed role tag (#830, D491).
    #[test]
    fn no_path_switches_the_secrets_role() {
        let state = State::new();
        let mut registry = registry_at(ExecutionMode::Remote, Some(state.path()), None)
            .expect("build plugin registry");
        assert_eq!(
            registry.call_public("secrets.role.set", br#"{"enabled":true}"#),
            Err(PluginError::UnknownAction)
        );
        assert_eq!(
            registry.call("secrets.role.set", br#"{"enabled":true}"#),
            Err(PluginError::UnknownAction)
        );
        assert!(!role_enabled(&mut registry));
    }

    /// The owner renames hosts (2026-12-09). Secrets keys everything on the
    /// agent state folder and the fixed node ID `local`: the plugin is built
    /// from the state path alone and reads no host name or display name, so a
    /// rename has no input here to change. This test pins that: a vault
    /// stored before a "rename" (a rebuild of the registry with the same role
    /// source, which is all a rename can cause) keeps its role, node ID,
    /// envelope, write key and wrap.
    #[test]
    fn a_host_rename_changes_nothing_secrets_keeps() {
        use base64::Engine as _;
        use infraternal_plugin_secrets::{
            VaultId, VaultKey,
            test_support::{seal_vault_envelope, sign_owner_upload},
            write_proof::WriteSigningKey,
        };
        /// Unpadded base64url, the encoding Secrets actions use for chunk data,
        /// keys and wrap fields.
        const B64: base64::engine::GeneralPurpose =
            base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let state = State::new();
        let mut registry = granted_registry(&state);
        let vault_id = VaultId::generate().expect("id");
        let key = VaultKey::generate().expect("key");
        let envelope = seal_vault_envelope(&vault_id, 1, &key, "w1", b"kdbx").expect("seal");
        let signer = WriteSigningKey::derive(&key, &vault_id);
        // A wrap of the shape a device sends; the host checks its shape, never opens it.
        let wrap = serde_json::to_string(&infraternal_plugin_secrets::unlock::VaultKeyWrap {
            version: 1,
            vault_id: vault_id.clone(),
            account_key_binding: envelope.account_key_binding.clone(),
            salt: B64.encode([1u8; 32]),
            nonce: B64.encode([2u8; 12]),
            ciphertext: B64.encode([3u8; 48]),
        })
        .expect("encode wrap");
        let wrap = wrap.as_str();
        let raw = serde_json::to_vec(&envelope).expect("encode");
        assert!(raw.len() <= 4096, "one read chunk");
        // A create as a device sends it: admitted first with a statement signed
        // by the account's create key, then chunked and chained, chunk 0
        // holding the proof and no key.
        let upload = sign_owner_upload(&key, &envelope, 0, Some(wrap)).expect("sign upload");
        let clock = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let admit = infraternal_plugin_secrets::test_support::sign_create_request(
            &create_signer(),
            &infraternal_plugin_secrets::test_support::TestCreateKeys::GENESIS,
            &ACCOUNT,
            &infraternal_plugin_secrets::test_support::TestCreateKeys::HOST,
            &vault_id,
            &upload.public_key,
            clock + 600,
        )
        .expect("sign create");
        registry
            .call(
                "secrets.vault.owner_create",
                &serde_json::to_vec(&admit).expect("encode"),
            )
            .expect("admit");
        for put in upload.requests(0) {
            registry
                .call(
                    "secrets.vault.owner_put_chunk",
                    &serde_json::to_vec(&put).expect("encode"),
                )
                .expect("create");
        }
        let status = |registry: &mut infraternal_plugin_api::PluginRegistry| {
            let reply = registry.call("secrets.role.status", b"{}").expect("status");
            serde_json::from_slice::<serde_json::Value>(&reply).expect("JSON status")
        };
        let list = |registry: &mut infraternal_plugin_api::PluginRegistry| {
            let reply = registry
                .call("secrets.vault.owner_list", b"{}")
                .expect("list");
            serde_json::from_slice::<serde_json::Value>(&reply).expect("JSON list")
        };
        let status_before = status(&mut registry);
        let listed_before = list(&mut registry);
        assert_eq!(status_before["node_id"], "local");
        drop(registry);

        let mut registry = granted_registry(&state);
        assert_eq!(status(&mut registry), status_before);
        let listed = list(&mut registry);
        assert_eq!(listed, listed_before);
        let entry = &listed["vaults"][0];
        assert_eq!(entry["vault_id"], vault_id.as_str());
        assert_eq!(entry["generation"], 1);
        assert_eq!(entry["write_key_sha256"], signer.public().sha256_hex());
        assert_eq!(entry["wrap"], wrap);
        let get = serde_json::json!({ "vault_id": vault_id, "offset": 0, "max_bytes": 4096 });
        let chunk = registry
            .call(
                "secrets.vault.owner_get_chunk",
                &serde_json::to_vec(&get).expect("encode"),
            )
            .expect("read after rebuild");
        let chunk: serde_json::Value = serde_json::from_slice(&chunk).expect("JSON chunk");
        assert_eq!(chunk["data_b64"], B64.encode(&raw));
        assert_eq!(chunk["done"], true);
    }
}

/// The Mac mesh node's roster gate wiring (#876, D531). Mac-only, run on mac01.
#[cfg(all(test, feature = "remote", feature = "mesh", target_os = "macos"))]
#[path = "plugins_macos_tests.rs"]
mod macos_tests;
