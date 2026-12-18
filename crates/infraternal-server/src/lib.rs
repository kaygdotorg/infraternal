//! Owns trusted identity, roles, audit, state, API, and routing; it relays host work through infraternal agents [8][9][10][19].
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

/// Shared compiled release identity; channel policy remains in the release plugin [225,226].
pub use infraternal_plugin_api::{VERSION, release_version};
/// Each account's live browser sockets, and taking over the longest-hidden one when the account is full (#523).
mod account_sockets;
/// The one authority check for governed actions and their audit entry (D318, D333, #686).
mod action_authority;
pub mod auth;
#[cfg(feature = "remote")]
pub mod ca;
#[cfg(feature = "remote")]
pub mod ca_administration;
#[cfg(feature = "remote")]
pub mod ca_bootstrap;
#[cfg(feature = "remote")]
pub mod ca_copies;
#[cfg(feature = "remote")]
pub mod ca_handoff;
#[cfg(feature = "remote")]
pub mod ca_handoff_binary;
#[cfg(feature = "remote")]
pub mod ca_http;
#[cfg(feature = "remote")]
pub mod ca_membership;
#[cfg(feature = "remote")]
pub mod ca_memory;
/// Public CA lock and root expiry status (D168, #285).
#[cfg(feature = "remote")]
pub mod ca_status;
#[cfg(feature = "canvas")]
pub mod canvas_store;
/// Largest `windows.request` event a host link accepts; its note is at most 280 characters.
pub(crate) const WINDOW_REQUEST_BYTES: usize = 2048;
/// Server command rendering and, when enabled, CLI action definitions.
pub mod cli;
/// Whether the server's clock can be trusted for certificate decisions (#285).
#[cfg(feature = "remote")]
pub mod clock_health;
mod completion;
#[cfg(feature = "remote")]
pub mod csr;
/// The port 443 edge: routes a connection by its plain-text TLS `ClientHello`, never decrypting (#1124, D537).
pub mod edge;
mod embedded;
/// Finds a trusted on-disk image for the embedded process after warm replacement.
#[cfg(all(feature = "release", target_os = "linux"))]
mod embedded_image;
/// Moves embedded server mesh state between durable storage and rollback runtime paths [J501, #489].
pub mod embedded_mesh_state;
mod node_bridge;
/// The bounded run-and-wait queue of one socket's plugin calls (#556).
mod plugin_calls;
/// Web Push notifications for approvals and finished commands (#770).
mod push;
/// The server node's relay role: its relay leaf and the coordinator's serve source (D402).
#[cfg(all(feature = "remote", feature = "mesh"))]
pub mod relay_role;
/// `release.update.*` actions over the private control socket, for `infraternal server update` (#211, D400).
#[cfg(feature = "release")]
pub mod release_control;
#[cfg(any(feature = "ssh", feature = "release"))]
mod release_http;
#[cfg(feature = "release")]
mod release_latest;
/// Binds release storage to the server database during the D379 port.
#[cfg(feature = "release")]
mod release_store;
/// The server's side of root's roll back of the unprivileged system server (D436, #892).
#[cfg(feature = "release")]
pub mod root_rollback;
mod terminal_queries;
/// When someone last typed or attached, for the update quiet window (#211 S4).
mod update_activity;
/// The quiet-window apply, the new release's trial and the D295 undo (#211 S4).
#[cfg(feature = "release")]
pub mod update_apply;
/// Preserves the wire writer-ID clock across D295 database restores (#211).
#[cfg(feature = "release")]
mod update_writer_clock;
/// `infraternal windows`: host requests handed to the person's last-used device (D493).
#[cfg(feature = "remote")]
mod windows;
/// Encrypted account workspace storage on the coordinator.
#[cfg(feature = "secrets")]
mod workspace_store;
#[cfg(feature = "parser-checks")]
#[doc(hidden)]
pub use infraternal_plugin_api::terminal_queries::verify_terminal_query_sample;
#[cfg(feature = "release")]
pub use release_latest::{local_release_latest, release_service};
#[cfg(feature = "parser-checks")]
#[doc(hidden)]
pub use websocket::receive_checks::verify_receive_wire_sample;
/// Fuzz entry point for the machine join and approval parsers (`parser-checks` only).
#[cfg(all(feature = "remote", any(test, feature = "parser-checks")))]
mod remote_join_checks;
#[cfg(all(feature = "remote", feature = "parser-checks"))]
#[doc(hidden)]
pub use remote_join_checks::verify_remote_join_sample;
mod liveness;
pub mod login_access;
#[cfg(all(feature = "ssh", feature = "mesh", feature = "remote"))]
mod mesh_ssh;
pub mod release_verify;
/// Compatibility path for existing Rust adapters; implementation belongs to the plugin.
#[cfg(feature = "mesh")]
pub use infraternal_plugin_mesh::api as mesh_api;
/// D356: the access report a host returns when it revokes a login (#355).
#[cfg(feature = "remote")]
mod access_report;
/// D398: the words of an access report for the owner's Inbox (#355).
#[cfg(any(feature = "remote", test))]
mod access_report_text;
#[cfg(feature = "remote")]
mod api_actions;
/// Browser mesh peer lease issuance, relay admission, and single-terminal bridge (D163, #580).
#[cfg(feature = "mesh")]
// Only remote servers mount the routes. Unit tests also exercise their fail-closed paths.
#[cfg_attr(not(any(feature = "remote", test)), path = "browser_mesh/paths.rs")]
pub mod browser_mesh;
#[cfg(feature = "remote")]
pub mod enrollment;
/// The host activity log and the root upgrade's wait rule (D376, #399).
pub mod host_activity;
/// The server's side of a root upgrade over the rootless infraternal agent (D376, #399).
#[cfg(all(feature = "ssh", feature = "remote"))]
mod host_privilege;
/// The browser's endpoints for a root upgrade (D376, #399).
#[cfg(all(feature = "ssh", feature = "remote"))]
mod host_privilege_http;
/// Drives one root upgrade from begin to handover (D376, #399).
#[cfg(all(feature = "ssh", feature = "remote"))]
mod host_promotion;
/// The terminal's side of a root upgrade: `infraternal agent move-to-system` (#795).
#[cfg(all(feature = "ssh", feature = "remote"))]
mod host_promotion_cli;
#[cfg(feature = "remote")]
/// The identity key algorithms (Ed25519 for hosts, P-256 for devices) and their stored form (#580).
pub mod identity_key;
/// Server-scheduled host identity key rotation (#285).
#[cfg(feature = "remote")]
mod identity_rotation;
/// Listening sockets passed in by the service manager, used before any bind (D436, #892).
mod inherited_listeners;
#[cfg(all(test, feature = "mesh"))]
mod mesh_api_tests;
/// The server's own device for tests: a marked host whose node is the mesh's server node (#1116).
/// Shared with the mesh crate's tests, which name the same two modules for it.
#[cfg(all(test, feature = "mesh"))]
#[path = "../../plugins/mesh/fixtures/server_device.rs"]
mod server_device;
#[cfg(all(test, feature = "mesh"))]
use infraternal_plugin_mesh::{policy as server_device_policy, store as server_device_store};
pub mod plugins;
#[cfg(feature = "ssh")]
pub mod preferred_accounts;
/// WebSocket entrance to the embedded Linux relay role.
#[cfg(all(feature = "remote", feature = "mesh", target_os = "linux"))]
mod relay_http;
/// The production relay entrance as used by the isolated NAT matrix.
#[cfg(all(feature = "mesh-transport-proof", target_os = "linux"))]
pub use relay_http::router as mesh_relay_proof_router;
#[cfg(feature = "remote")]
mod remote_accept;
#[cfg(feature = "remote")]
mod remote_admission;
#[cfg(feature = "remote")]
mod remote_agent_http;
#[cfg(all(test, feature = "mesh-transport-proof"))]
mod remote_autoswitch_probe;
/// The server end of a device's held leg-B link, which serves nothing (#580).
#[cfg(feature = "remote")]
mod remote_device_link;
/// The coordinator's narrowly scoped channel for an admitted device.
#[cfg(feature = "remote")]
mod remote_device_mesh;
#[cfg(feature = "remote")]
pub mod remote_enrollment;
#[cfg(feature = "remote")]
mod remote_guard;
#[cfg(feature = "remote")]
pub mod remote_http;
#[cfg(feature = "remote")]
mod remote_inventory;
/// Describes refused agent links for the log, at a bounded rate (#719).
#[cfg(feature = "remote")]
mod remote_link_refusals;
#[cfg(feature = "remote")]
pub use infraternal_plugin_remote::inventory::decode_list as decode_host_inventory;
/// Today's hosts and roles gathered for the roster genesis offer (#801 U5).
#[cfg(feature = "remote")]
mod genesis_inventory;
/// The grant key that signs node permissions (D416, #580).
#[cfg(feature = "remote")]
mod grant_key;
/// Machine-scoped logs read grants and their action definitions (D260, D410).
#[cfg(all(feature = "remote", feature = "mesh"))]
mod logs_access;
/// Delivery roles for recent log summaries (D260, D416).
#[cfg(all(feature = "remote", feature = "mesh"))]
mod logs_role;
/// Process-bound readiness for the local server relocation transaction.
#[cfg(target_os = "linux")]
pub mod move_health;
/// Telling nodes a person signed out, so they close direct connections (#580, provisional).
#[cfg(feature = "remote")]
mod node_sign_in;
#[cfg(feature = "remote")]
mod remote_link;
#[cfg(all(test, feature = "mesh", feature = "remote"))]
mod remote_mesh_revocation_tests;
/// Recovery of an expired host certificate through its registered key (#285).
#[cfg(feature = "remote")]
mod remote_recovery;
#[cfg(feature = "remote")]
mod remote_renewal;
#[cfg(feature = "remote")]
mod remote_runtime;
#[cfg(feature = "remote")]
mod remote_standby;
#[cfg(feature = "remote")]
pub mod remote_standby_request;
#[cfg(feature = "remote")]
mod remote_startup;
/// A root upgrade's successor lane and its outboxes (D376, #399).
#[cfg(feature = "remote")]
mod remote_successor;
/// `infraternal server roster regenesis`: a deliberate roster re-genesis (#801 U5, R1 (a)).
#[cfg(feature = "remote")]
pub mod roster_regenesis;
/// Authenticated roster sync at Linux mesh rotation boundaries.
#[cfg(all(feature = "mesh", feature = "remote", target_os = "linux"))]
mod roster_rotation;
mod runtime;
/// Bounds the unsent data in each browser socket's kernel buffer (`TCP_NOTSENT_LOWAT`, #146).
mod send_queue;
/// The server's own host as a roster host: its installation ID and identity folder (U5, #801).
mod server_host;
/// The server's short-lived, rotating leg-B TLS leaf (#559).
#[cfg(feature = "remote")]
mod server_leaf;
mod server_tls;
mod stream_close;
/// Whether this server runs as the unprivileged system service (D436, #892).
pub mod system_scope;
/// Closes local terminal rows a fresh shim census no longer lists, on the D379 writer (#562).
mod terminal_census;
/// Records a session its device reported ended and sends "command finished" (#893, #770).
mod terminal_device_end;
mod terminal_exit;
/// Closes a remote host's terminal row once the host reports its shell gone (#588).
/// Its callers are the remote census and the remote session permit; test builds keep
/// it for the expiry tests.
#[cfg(any(feature = "remote", test))]
mod terminal_remote_gone;
/// Periodically prunes closed `terminal_sessions` rows older than 30 days (#571, #579).
mod terminal_session_prune;
/// Persists a newly opened terminal's session row on the D379 writer (#562).
///
/// Only the browser mesh lease (remote + mesh) opens terminals since the server relay was cut
/// (#893), so other builds leave it out.
#[cfg(any(test, all(feature = "remote", feature = "mesh")))]
mod terminal_session_record;
/// Names the certificate, key or CA file that refused TLS startup, and the rule it broke (#595).
mod tls_problem;
mod web_assets;
/// The web-forward bench's two ways of serving the web build (`examples/web_forward_bench.rs`, D436, #892). Not an
/// API: it exists so the bench measures exactly what the server runs.
#[cfg(feature = "web-forward")]
#[doc(hidden)]
pub mod web_bench {
    use std::path::PathBuf;

    /// The service the server uses when it reads the web build in `root` itself.
    pub fn in_process(root: PathBuf) -> axum::Router {
        crate::web_assets::router(root)
    }

    /// The service the server uses when `--web-root` names the app file server's `socket`.
    pub fn forwarded(socket: PathBuf) -> axum::Router {
        crate::web_assets::fallback(socket)
    }
}
/// The app file server, `infraternal __web-files`: serves root's web builds as its own account (D436, #892).
#[cfg(all(feature = "release", target_os = "linux"))]
pub mod web_files;
mod websocket;
mod websocket_transport;

pub use inherited_listeners::InheritedListeners;
#[cfg(feature = "remote")]
pub use remote_runtime::RemoteService;
#[cfg(feature = "remote")]
pub use remote_startup::RemoteStartup;
pub use runtime::{
    ProxyNetwork, ServerConfig, ServerError, TlsFiles, configure_logging, serve,
    serve_with_plugin_descriptors,
};
#[cfg(feature = "remote")]
pub use runtime::{serve_with_enrollment, serve_with_remote};
pub use tls_problem::{PRIVATE_FILE_LIMIT, TlsFault, TlsPart, TlsProblem, check_pem_pair};

#[cfg(feature = "ssh")]
pub mod bootstrap_api;
#[cfg(feature = "ssh")]
pub mod bootstrap_runtime;
#[cfg(feature = "ssh")]
pub mod ssh_key;

/// Inspect every compiled server component without starting it [198].
#[must_use]
pub fn compiled_plugins() -> &'static [&'static infraternal_plugin_api::PluginDescriptor] {
    COMPILED_PLUGINS
}
/// Every server component this build carries, in registration order, as
/// [`compiled_plugins`] reports them.
///
/// The screen-sharing relay's descriptor is absent in every build (#893, D422 as amended), so
/// the server never advertises its leg-B capability and no device opens a screen lane to it.
static COMPILED_PLUGINS: &[&infraternal_plugin_api::PluginDescriptor] = &[
    #[cfg(feature = "ssh")]
    &infraternal_plugin_ssh::manifest::DESCRIPTOR,
    #[cfg(feature = "remote")]
    &infraternal_plugin_remote::DESCRIPTOR,
    #[cfg(feature = "remote")]
    &infraternal_plugin_remote::inventory::DESCRIPTOR,
    #[cfg(feature = "mesh")]
    &infraternal_plugin_mesh::descriptor::DESCRIPTOR,
    #[cfg(feature = "release")]
    &infraternal_plugin_release::descriptor::DESCRIPTOR,
    #[cfg(feature = "canvas")]
    &infraternal_plugin_canvas::socket::DESCRIPTOR,
];

#[cfg(feature = "remote")]
mod remote_removal;
#[cfg(feature = "remote")]
mod remote_removal_http;

#[cfg(test)]
mod release_build_tests;
/// On-disk SQLite setup for tests: fresh files go to WAL without fsync (#963).
#[cfg(test)]
pub(crate) mod test_sqlite;
/// Only reviewed routes accept an upgraded connection (#893, D422 as amended).
#[cfg(test)]
mod websocket_upgrade_census_tests;

#[cfg(feature = "ssh")]
mod release_payload;

#[cfg(all(test, feature = "remote"))]
mod ca_update_audit_tests;
/// Tests of the `device` host mode and the ring-signed P-256 test client (#580).
#[cfg(all(test, feature = "remote"))]
mod remote_device_tests;
