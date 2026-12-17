//! Runs on each managed host and owns its local PTY and engine work [9][13][18].
//!
//! Benchmark probes are deliberately absent from the normal library, including
//! release builds. The release exclusion check compiles a consumer against it.

#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

// `test-only-fd-browser-peers` lets the embedded `--fd` link serve browser mesh peers, which
// D436 keeps off the server's own device. It exists only so debug test builds can drive the
// real binary over the private path (#893). A build without debug assertions is refused here, so no
// release or static image can carry it.
#[cfg(all(feature = "test-only-fd-browser-peers", not(debug_assertions)))]
compile_error!(
    "the test-only-fd-browser-peers feature is for debug test builds only and must never ship"
);
// `test-only-roster-genesis` builds a helper that keeps a test genesis in a stopped host's
// folders (#801 U5). Like the switch above, it exists only for debug test builds.
#[cfg(all(feature = "test-only-roster-genesis", not(debug_assertions)))]
compile_error!(
    "the test-only-roster-genesis feature is for debug test builds only and must never ship"
);
/// Node-side browser mesh tunnel UDP segment framing and `BrowserSessionAuthority` contract (#580).
pub mod browser_session;
pub mod channel;
pub mod cli;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod daemon;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub use control as daemon;
/// Resolve bounded direct scheduler executables and file arguments (D367).
mod access_command;
/// Fingerprints of an account's access files at grant, compared on revoke (D356).
pub mod access_files;
/// Observe future system-account work without stopping it (D367).
mod access_jobs;
/// Conservative inspection of current and legacy polkit policy.
mod access_polkit;
/// Host policy checks for accounts that can exercise root authority.
mod access_privilege;
/// Read typed systemd lifecycle commands without losing argument boundaries.
mod access_units;
/// Kernel permission checks for bounded system-job targets.
mod access_write;
/// Kernel UID observations that verify session shutdown and report leftovers.
mod account_processes;
/// Browser mesh peers that end on this node: post-quantum responder, tunnel and terminal (#580).
#[cfg(all(feature = "remote", target_os = "linux"))]
pub mod browser_peers;
#[path = "daemon_portable.rs"]
pub mod control;
/// Fuzz entry point for local control-socket messages and the Hello OS token (tests and `parser-checks` only).
#[cfg(any(test, feature = "parser-checks"))]
#[doc(hidden)]
pub mod control_checks;
mod daemon_writer;
/// Admit bounded durable work before moving it off the async runtime.
mod durable_io;
/// Hold real saves until unrelated reactor work proves it can still run.
#[cfg(test)]
mod durable_tests;
/// Keep binaries that systemd starts executable under `SELinux` (#401).
pub mod exec_label;
/// The host OS named in the infraternal agent's link Hello, and the server's reader for it.
pub mod host_os;
/// Host roles from the signed roster: checks, signed reports and statuses, the apply loop (#801).
#[cfg(all(feature = "remote", target_os = "linux"))]
pub mod host_roles;
/// This host's own verified roster: anchor, pin store, reconnect sync (U5 S3, #801), on Linux
/// and macOS hosts alike (#876, D531).
#[cfg(all(feature = "remote", any(target_os = "linux", target_os = "macos")))]
pub mod host_roster;
/// Linux mesh and roster identity rotation, queued until the keeper can order it.
#[cfg(all(feature = "mesh", feature = "remote", target_os = "linux"))]
mod host_rotation;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod lifecycle;
mod login_auth;
mod login_binary;
mod login_records;
pub mod logins;
#[cfg(all(feature = "remote", any(test, feature = "native-streams")))]
mod native_dispatch;
/// Host network-change watcher (Linux netlink and macOS routing socket) (#580).
#[cfg(feature = "remote")]
mod network_watch;
/// This host's durable identity home, node identity key and private folders (#801 U5, #876).
#[cfg(all(feature = "remote", any(target_os = "linux", target_os = "macos")))]
pub mod node_identity;
/// Recent logs over the common authenticated node service (D260, D416).
#[cfg(all(feature = "logs", feature = "remote", target_os = "linux"))]
mod node_logs;
/// Source-redacted log capture and direct delivery (D260, D416).
#[cfg(all(feature = "logs", feature = "remote", target_os = "linux"))]
mod node_logs_source;
/// The listener where clients and nodes reach this node's services directly (#580).
#[cfg(all(feature = "remote", target_os = "linux"))]
pub mod node_service;
/// Ended sign-ins and resumable permissions of the node listener (#580, provisional).
#[cfg(all(feature = "remote", target_os = "linux"))]
pub mod node_sign_ins;
/// The terminal service behind the node listener (#580).
#[cfg(all(feature = "remote", target_os = "linux"))]
pub mod node_terminals;
/// Run one unit test again in a child process of its own, for tests of set-once process state.
/// Only the Secrets hosting tests use it so far, so it is built with them.
#[cfg(all(test, feature = "secrets"))]
mod own_process;
pub mod plugin_control;
pub mod plugins;
/// The rootless infraternal agent's control actions for its own root upgrade (D376).
#[cfg(all(feature = "remote", target_os = "linux"))]
pub mod privilege_agent;
/// Becoming root once with the person's password for a root upgrade (D376).
#[cfg(all(feature = "remote", target_os = "linux"))]
pub mod privilege_elevate;
/// The short-lived root relay that runs a root upgrade's install steps (D376).
#[cfg(all(feature = "remote", target_os = "linux"))]
pub mod privilege_relay_host;
/// The root infraternal agent retiring the rootless install it replaced (D376).
#[cfg(all(feature = "remote", target_os = "linux"))]
pub mod privilege_take_over;
/// Marks terminal typing and attaches for the content-free activity flag (#893, D251).
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod terminal_activity;
// Shim census exists only on the local terminal platform; portable control has no PTYs.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod process_exits;
pub mod relay;
#[cfg(feature = "remote")]
pub mod remote_client;
#[cfg(feature = "remote")]
pub mod remote_cursor;
#[cfg(feature = "remote")]
pub mod remote_websocket;
/// One reply per terminal query across the paths that reach this node (#580).
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod reply_arbiter;
mod rootless_sessions;
#[cfg(feature = "remote")]
pub use infraternal_plugin_remote::remote_native;
#[cfg(feature = "remote")]
pub use infraternal_plugin_remote::remote_quic;
#[cfg(feature = "remote")]
pub use infraternal_plugin_remote::remote_renewal;
#[cfg(feature = "remote")]
pub use infraternal_plugin_remote::remote_tls;
#[cfg(feature = "remote")]
pub use infraternal_plugin_remote::server_leaf_floor;
// Session automation authenticates callers by walking /proc ancestry; it has
// no macOS process-tree check yet, so it stays Linux-only (#328).
#[cfg(target_os = "linux")]
pub mod automation;
pub mod sessions;
pub mod shutdown;
pub mod startup_guard;
pub mod transport;
#[cfg(any(test, feature = "native-streams"))]
pub mod wire;

/// Resolve the per-job root used by tests that bind local socket fixtures.
/// The configured root keeps socket names short while `HOME` stays absolute
/// for tests that validate account paths. Standalone runs retain their cache fallback.
#[cfg(test)]
pub(crate) fn test_state_root() -> std::path::PathBuf {
    let root = std::env::var_os("INFRATERNAL_TEST_STATE_ROOT").map_or_else(
        || {
            std::path::PathBuf::from(std::env::var_os("HOME").expect("HOME for test scratch"))
                .join(".cache/codex-scratch/remote-agents")
        },
        std::path::PathBuf::from,
    );
    std::fs::create_dir_all(&root).expect("prepare isolated test state root");
    root
}

/// Own a per-test directory below the per-job root, shortening it when a socket suffix would not fit.
#[cfg(test)]
pub(crate) fn socket_test_dir(
    socket_suffix: impl AsRef<std::path::Path>,
) -> infraternal_test_support::SocketTempDir {
    infraternal_test_support::SocketTempDir::in_root(test_state_root(), socket_suffix)
        .expect("create private socket test directory")
}

/// Run the standalone inherited-fd daemon after synchronous CLI dispatch [9][13].
/// Its shim children exec the synchronous hidden CLI arm before they fork; the
/// host daemon's current-thread reactor never runs inside those shim processes.
/// # Errors
/// Returns reactor initialization or trusted leg-B protocol/IO failures.
pub fn run_embedded(fd: i32, state: Option<std::path::PathBuf>) -> std::io::Result<()> {
    run_embedded_with_mesh_state(fd, state, None)
}

/// Take the relay's UDP socket the server handed this process as `--relay-fd` (D436, #892
/// plan r8) and give it to the mesh node, which runs every relay role on a clone of it.
/// `port` is the relay port the server named beside it (`--relay-port`); the socket must be
/// bound to it on every address, as the server's socket unit binds it (#801 L1 d).
///
/// The inherited number is first made close-on-exec, so no shell or helper this process
/// starts ever holds the relay's port; the node keeps its own close-on-exec duplicate as the
/// master copy. Call it once, before [`run_embedded_with_mesh_state`].
/// # Errors
/// A standard or closed descriptor, or one that is not a UDP socket bound to the relay's
/// port. The caller then runs without it: the relay stays off and says why, the infraternal
/// agent still starts.
#[cfg(all(feature = "mesh", any(target_os = "linux", target_os = "macos")))]
pub fn adopt_relay_socket(fd: i32, port: u16) -> std::io::Result<()> {
    infraternal_shim::protect_inherited_child_descriptor(fd)?;
    let socket = infraternal_shim::readiness::duplicate_inherited(fd)?;
    infraternal_plugin_mesh::node_actions::set_relay_socket(socket, port)
}

/// Run the inherited-fd daemon with an independent mesh state path when the server owns it.
///
/// `state` still controls sessions and the other plugins. `mesh_state` changes only the Mesh
/// node's files, so an embedded server can keep its mesh identity durable without making its
/// live sessions durable.
/// # Errors
/// Returns reactor initialization or trusted leg-B protocol/IO failures.
pub fn run_embedded_with_mesh_state(
    fd: i32,
    state: Option<std::path::PathBuf>,
    mesh_state: Option<std::path::PathBuf>,
) -> std::io::Result<()> {
    // This thread is the agent's whole runtime and relays every terminal byte, so it asks for a
    // fast core. Timer coalescing is fixed by launchd's `ProcessType`, not here (#554).
    let _ = infraternal_shim::qos::set_current_thread(infraternal_shim::qos::Qos::UserInteractive);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    // Components' host state goes when this daemon ends, by return or SIGTERM (#221).
    block_on_io(
        &runtime,
        Box::pin(shutdown::run_then_stop(daemon::run_with_mesh_state(
            fd, state, mesh_state,
        ))),
    )
}

/// Share the reactor poll loop across process entrypoints (D243, #189).
/// Type erasure allocates once per reactor, never per terminal frame; the
/// configured runtime retains its existing scheduling and unwind behavior.
/// # Errors
/// Returns the operation's IO error unchanged.
#[inline(never)]
pub fn block_on_io(
    runtime: &tokio::runtime::Runtime,
    operation: std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + '_>>,
) -> std::io::Result<()> {
    runtime.block_on(operation)
}

#[cfg(all(test, feature = "remote", target_os = "linux"))]
mod transport_diagnostics;

#[cfg(all(test, feature = "remote", target_os = "linux"))]
#[path = "remote_native_tests.rs"]
mod remote_native_tests;

#[cfg(all(test, target_os = "linux"))]
mod process_exits_tests;

/// Test and benchmark measurements with an injected slow file writer (D351).
#[cfg(any(test, feature = "bench-probes"))]
pub mod runtime_probe;
/// Functional coverage for the optional responsiveness helper.
#[cfg(test)]
mod runtime_probe_tests;
