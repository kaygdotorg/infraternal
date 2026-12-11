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
    #[cfg(all(feature = "desktop", target_os = "macos"))]
    &infraternal_plugin_desktop::source_manifest::DESCRIPTOR,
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
/// On macOS a rootless agent leaves the mesh node out (it needs root) and
/// still registers the desktop source, which app windows use (#146).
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
    )
}

/// Create a registry whose embedded Mesh node may keep state apart from sessions.
///
/// `mesh_state` is an internal server override. Remote hosts continue to use `state` for Mesh,
/// matching their installed `--state` directory. `network_changes`, when present, wires Slice B's
/// host network-change bus into the Mesh node's relay manager and macOS underlay listener (#580).
/// # Errors
/// Returns an error if the compiled plugin descriptors conflict with the plugin API.
#[cfg_attr(
    not(any(
        feature = "plugin-host-facts",
        feature = "proxy",
        all(feature = "remote", target_os = "linux"),
        all(feature = "mesh", any(target_os = "linux", target_os = "macos")),
        all(feature = "desktop", target_os = "macos")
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
) -> Result<PluginRegistry, PluginError> {
    #[cfg(any(
        feature = "plugin-host-facts",
        feature = "proxy",
        all(feature = "remote", target_os = "linux"),
        all(feature = "mesh", any(target_os = "linux", target_os = "macos")),
        all(feature = "desktop", target_os = "macos")
    ))]
    let mut registry = PluginRegistry::default();
    #[cfg(not(any(
        feature = "plugin-host-facts",
        feature = "proxy",
        all(feature = "remote", target_os = "linux"),
        all(feature = "mesh", any(target_os = "linux", target_os = "macos")),
        all(feature = "desktop", target_os = "macos")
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
        #[cfg(feature = "remote")]
        let plugin = match network_changes {
            Some(changes) => plugin.with_network_changes(changes),
            None => plugin,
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
    #[cfg(all(feature = "desktop", target_os = "macos"))]
    {
        let executable = std::env::current_exe().map_err(|_| PluginError::Rejected)?;
        let folder = executable.parent().ok_or(PluginError::Rejected)?;
        let helper = folder.join("infraternal-desktop-helper");
        let root = nix::unistd::Uid::effective().is_root();
        let runtime = if root {
            std::path::PathBuf::from(infraternal_plugin_desktop::cross_user::BASE)
        } else {
            desktop_source_runtime().map_err(|_| PluginError::Rejected)?
        };
        // Construction retains trusted metadata only; desktop.up is the explicit
        // per-node component switch, and known Attach is the sole capture opener.
        let bridge = if root {
            // No leg exists yet, so any per-leg folder there is a killed
            // daemon's leftover (D203 C2).
            if let Err(error) = infraternal_plugin_desktop::cross_user::sweep_base(
                std::path::Path::new(infraternal_plugin_desktop::cross_user::BASE),
            ) {
                infraternal_plugin_api::log_line!(
                    "Infraternal app windows: stale helper folders were not removed ({:?})",
                    error.kind()
                );
            }
            infraternal_plugin_desktop::source::SourceBridge::new_cross_user(
                runtime,
                helper,
                infraternal_plugin_api::channel::MAX_TERMINAL_STREAMS,
                desktop_console_user(),
            )
        } else {
            // A rootless agent checks its own helper's signature too (#615):
            // the helper is bound to this process, and this process to the
            // signed helper it started.
            infraternal_plugin_desktop::source::SourceBridge::new_verified(
                runtime,
                helper,
                infraternal_plugin_api::channel::MAX_TERMINAL_STREAMS,
                desktop_helper_check(),
            )
        };
        registry.register(Box::new(bridge))?;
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
    Ok(registry)
}

/// The Darwin Mesh node, restored before registration so its utun is back
/// before the coordinator is dialed. The proxy's firewall ingress hook is
/// Linux-only (nftables), so it is not connected here.
#[cfg(all(feature = "mesh", target_os = "macos"))]
fn darwin_mesh_plugin(
    state: Option<&std::path::Path>,
    enrolment: Option<&Installation>,
    #[cfg(feature = "remote")] network_changes: Option<
        &infraternal_plugin_api::network_change::NetworkChanges,
    >,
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
    let node = state
        .map_or_else(
            || Ok(infraternal_plugin_mesh::node::Node::default()),
            |state| infraternal_plugin_mesh::node::Node::restore(state, enrolment),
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
    Ok(if let Some(state) = state {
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
    })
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

/// How the root agent starts and admits the console user's desktop helper
/// (D203 C2, #146): the shim's `__desktop-user` placement entry, and the
/// helper's code-signature check ([`desktop_helper_check`]). The helper
/// resolves its capture app from the installed helper path.
#[cfg(all(feature = "desktop", target_os = "macos"))]
fn desktop_console_user() -> infraternal_plugin_desktop::cross_user::CrossUser {
    infraternal_plugin_desktop::cross_user::CrossUser::new(
        std::sync::Arc::new(infraternal_shim::desktop_user::command),
        desktop_helper_check(),
    )
}

/// The desktop helper's code-signature check, for both a root and a rootless
/// agent (#615): the peer's code, read by audit token, must be signed as
/// `infraternal-desktop-helper` by this agent's own signer. An agent with no
/// signing certificate refuses every helper, so an unsigned build has no app
/// windows rather than trusting any peer.
#[cfg(all(feature = "desktop", target_os = "macos"))]
fn desktop_helper_check() -> infraternal_plugin_desktop::cross_user::VerifyPeer {
    use infraternal_shim::code_identity::PeerRequirement;
    use std::sync::Arc;
    match PeerRequirement::for_identifier("infraternal-desktop-helper") {
        Ok(requirement) => {
            Arc::new(move |socket: std::os::fd::BorrowedFd<'_>| requirement.verify(&socket))
        }
        Err(error) => {
            infraternal_plugin_api::log_line!(
                "Infraternal app windows: this infraternal agent has no signing certificate ({error}); its desktop helpers will be refused"
            );
            Arc::new(|_: std::os::fd::BorrowedFd<'_>| {
                Err(std::io::ErrorKind::PermissionDenied.into())
            })
        }
    }
}

/// Names a private desktop runtime with room for source sockets under Darwin's 104-byte limit.
#[cfg(all(feature = "desktop", target_os = "macos"))]
fn desktop_source_runtime() -> std::io::Result<std::path::PathBuf> {
    let parent = infraternal_shim::session_shell::darwin_user_temp_dir()
        .ok_or(std::io::ErrorKind::NotFound)?;
    infraternal_plugin_desktop::socket::validate_runtime(&parent)?;
    Ok(parent.join("ifd"))
}
