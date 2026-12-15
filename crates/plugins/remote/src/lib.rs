//! Declares remote host capabilities and owns their selected transport primitives [16][198][201][202], #78.
//! No module starts a task or listener merely by being present in a binary.
#![cfg_attr(
    any(test, feature = "test-support"),
    allow(clippy::expect_used, clippy::unwrap_used)
)]

/// The join's wire models; they live in `infraternal-link` (#580).
#[cfg(feature = "transport")]
pub use infraternal_link::enrollment;
#[cfg(feature = "transport")]
use infraternal_plugin_api::channel;
use infraternal_plugin_api::{
    API_VERSION, ActionDef, DefaultValue, Dependency, DryRun, Effect, Permission, PluginDescriptor,
    RoleDef, SchemaRef, SettingDefault, Target,
};
/// Server-challenged host identity-key rotation proof and bounded wire types [285].
#[cfg(feature = "transport")]
pub mod identity_rotation;
/// Host-signed requests to retire the installation during local uninstall. The
/// iPhone signs the same request, so the types live in the link crate (#726).
#[cfg(feature = "transport")]
pub use infraternal_link::local_retirement;
#[cfg(feature = "transport")]
pub mod remote_bindings;
#[cfg(feature = "transport")]
pub mod remote_native;
#[cfg(feature = "transport")]
mod remote_path_copies;
#[cfg(feature = "transport")]
pub mod remote_path_proof;
#[cfg(feature = "transport")]
pub mod remote_path_socket;
#[cfg(feature = "transport")]
mod remote_peer_routes;
#[cfg(feature = "transport")]
pub mod remote_quic;
/// Certificate recovery for an expired host identity, client side (#285).
#[cfg(feature = "transport")]
pub mod remote_recovery;
#[cfg(feature = "transport")]
pub mod remote_renewal;
#[cfg(feature = "transport")]
pub mod remote_tls;
/// Agent-side refusal of server leaves older than the newest one accepted
/// (#559); it lives in `infraternal-link` and reads the leaf's DER (#580).
#[cfg(feature = "transport")]
pub use infraternal_link::server_leaf_floor;
/// Disposable certificates for node service tests (#580).
#[cfg(all(feature = "transport", any(test, feature = "test-support")))]
pub mod node_fixtures;
/// The coordinator's signed permission to use one service on one node, and the
/// grant key that signs it (contracts/node-service.md, #580).
#[cfg(feature = "transport")]
pub mod node_permission;
/// The TLS connection to a node's service listener, and its client (#580).
#[cfg(feature = "transport")]
pub mod node_transport;
/// The floor's tests with real OpenSSL-built certificates.
#[cfg(all(test, feature = "transport"))]
#[path = "server_leaf_floor_tests.rs"]
mod server_leaf_floor_tests;
/// QUIC datagram lanes for plugin media; they live in `infraternal-link` (#580).
#[cfg(feature = "native-streams")]
pub use infraternal_link::wire_datagrams;
/// Real-QUIC tests of the datagram lanes. They stay here because they need
/// this crate's OpenSSL test identities and server configuration.
#[cfg(all(test, feature = "native-streams"))]
#[path = "wire_datagrams_tests.rs"]
mod wire_datagrams_tests;

/// Remove one enrolled host after an exact passkey approval (D427).
/// A scoped key needs a dry run to request that approval.
pub const REMOVE: ActionDef = ActionDef {
    id: "remote.host.remove",
    summary: "Remove a host and uninstall its infraternal agent.",
    instructions: &[
        "Select the host using its ID from the server inventory.",
        "Run it with dry_run first to see what will be removed, then again to remove it.",
        "Approve this exact removal with a passkey after the dry run.",
        "By default the infraternal agent, its service, and its data are removed from the host.",
        "If the host cannot be reached, its server access is still revoked and remaining cleanup is reported.",
    ],
    input: SchemaRef(
        r#"{"type":"object","properties":{"host_id":{"type":"string","format":"uuid"},"dry_run":{"type":"boolean"},"review_token":{"type":"string"}},"required":["host_id","dry_run"],"additionalProperties":false}"#,
    ),
    output: SchemaRef("remote.host.removed"),
    target: Target::Node,
    effect: Effect::Destructive,
    permission: Permission::One("remote.manage"),
    dry_run: DryRun::Required,
    opens: None,
    api_scope: Some("hosts:write"),
    fresh_passkey: true,
};
/// Move a host's infraternal agent from a user service to the system service, keeping the host
/// (D274, D376, #795).
///
/// `infraternal agent move-to-system` asks for it with a scoped `hosts:write` key. Every request
/// needs the owner's exact passkey approval through a link. The approval begins the existing root
/// promotion; the terminal then seals the password to the attempt's one-use key. It is not a
/// generic HTTP action: only the CLI route that hands over the seal key uses it.
pub const PROMOTE: ActionDef = ActionDef {
    id: "remote.host.promote",
    summary: "Move a host's infraternal agent from a user service to the system service.",
    instructions: &[
        "Run infraternal agent move-to-system on the host, as the account whose user service should move.",
        "Approve the exact move with your passkey through the link it shows.",
        "Type the password for sudo, doas or su in the terminal; it is sealed to the host.",
        "The host keeps its identity; the user service is retired once the system service runs.",
    ],
    input: SchemaRef(
        r#"{"type":"object","properties":{"host_id":{"type":"string","format":"uuid"}},"required":["host_id"],"additionalProperties":false}"#,
    ),
    output: SchemaRef("remote.host.promoted"),
    target: Target::Node,
    effect: Effect::Write,
    permission: Permission::One("remote.manage"),
    dry_run: DryRun::Unsupported,
    opens: None,
    api_scope: Some("hosts:write"),
    fresh_passkey: true,
};
/// Forget an owner's revoked host with pending cleanup, keeping its audit record (D369, #591).
/// A scoped `hosts:write` key needs a dry run. Forgetting does not need an exact tap.
pub const FORGET: ActionDef = ActionDef {
    id: "remote.host.forget",
    summary: "Forget a revoked host whose cleanup is still pending.",
    instructions: &[
        "Select an owned host with pending cleanup using its ID from the server inventory.",
        "Run with dry_run first, then confirm with the review token to forget the host.",
        "Forget removes the list entry and pending cleanup, keeps the audit record, and does not touch the host or uninstall infraternal from it.",
    ],
    input: SchemaRef("remote.host.forget"),
    output: SchemaRef("remote.host.forgotten"),
    fresh_passkey: false,
    ..REMOVE
};
/// Internal node handoff; only an authenticated server can request its exact installation.
pub const UNINSTALL: ActionDef = ActionDef {
    id: "remote.host.uninstall",
    summary: "Uninstall the owned infraternal agent",
    instructions: &[
        "Validate this installation's host identity and owned artifacts.",
        "Transmit acceptance before handing cleanup to an independent service.",
    ],
    input: SchemaRef("remote.host.uninstall"),
    output: SchemaRef("remote.host.uninstall.result"),
    target: Target::Node,
    effect: Effect::Destructive,
    permission: Permission::One("remote.manage"),
    dry_run: DryRun::Required,
    opens: None,
    api_scope: None,
    fresh_passkey: false,
};
/// The frames between the server and the root relay of a root upgrade (D376).
/// Plain std, so the SSH plugin's relay adapter uses it without the transport.
pub mod privilege_relay;
/// Sealing (in the terminal) and opening (on the host) the one-use password of a root upgrade
/// (D274, D376).
#[cfg(feature = "agent")]
pub mod privilege_seal;
#[cfg(all(feature = "agent", target_os = "linux"))]
pub mod runtime_lock;
#[cfg(all(feature = "agent", target_os = "linux"))]
pub mod uninstall;
/// Shared wire decoder for the authenticated removal action.
#[cfg(feature = "agent")]
pub mod uninstall_request;

/// Report line for a kernel object uninstall leaves in place (#235).
/// The server's removal reply shares it, so it lives outside the Linux-only
/// uninstall module and builds on every platform.
#[must_use]
pub fn left_line(name: &str) -> String {
    format!("Left {name} because infraternal didn't create it here.")
}

/// Enroll one node; this action cannot create a server.
pub const JOIN: ActionDef = ActionDef {
    id: "remote.host.join",
    summary: "Enroll this host with a server, then stay connected to it.",
    instructions: &[
        "Get an invitation from your server in the app.",
        "Pipe the invitation into standard input; it is never taken from the arguments.",
        "Run infraternal agent join with the server's enrollment address.",
        "To install a service, add --enroll-only, then start the service with infraternal agent run.",
        "Keep the identity this saves; it is how the host reconnects later.",
    ],
    input: SchemaRef("remote.host.join"),
    output: SchemaRef("remote.identity"),
    target: Target::Node,
    effect: Effect::Write,
    permission: Permission::One("remote.host.join"),
    dry_run: DryRun::Unsupported,
    opens: None,
    api_scope: None,
    fresh_passkey: false,
};
/// Reconnect a node with its existing private identity.
pub const RUN: ActionDef = ActionDef {
    id: "remote.host.run",
    summary: "Reconnect this host to its server. This is what its service runs.",
    instructions: &[
        "Run infraternal agent run on a host that is already enrolled.",
        "Leave it running: while it runs the host stays connected, and stopping it disconnects the host.",
    ],
    input: SchemaRef("remote.identity"),
    output: SchemaRef("remote.status"),
    target: Target::Node,
    effect: Effect::Write,
    permission: Permission::One("remote.host.run"),
    dry_run: DryRun::Unsupported,
    opens: None,
    api_scope: None,
    fresh_passkey: false,
};
/// Activate a capability only on an already configured server.
pub const SERVE: ActionDef = ActionDef {
    id: "remote.server.serve",
    summary: "Accept enrolled infraternal agents on a configured server",
    instructions: &[
        "Initialize and confirm the server separately.",
        "Configure private host certificate storage; first setup requires a fresh administrator passkey.",
        "Configure public server trust. Devices connect through the public origin; --remote-listen adds an optional direct listener, and 0.0.0.0:<port> advertises the origin's host with that port.",
        "Start the server; call remote.ca.bootstrap from an administrator session before enrolling a host.",
    ],
    input: SchemaRef("remote.server.serve"),
    output: SchemaRef("remote.status"),
    target: Target::Global,
    effect: Effect::Write,
    permission: Permission::One("server.configure"),
    dry_run: DryRun::Unsupported,
    opens: None,
    api_scope: None,
    fresh_passkey: false,
};
pub mod cli;
#[cfg(feature = "server")]
pub mod inventory;
pub mod server_restart;
pub use server_restart::RESTART;

/// Create machine trust only after a fresh administrator passkey verification.
pub const BOOTSTRAP_CA: ActionDef = ActionDef {
    input: SchemaRef("remote.request"),
    target: Target::Global,
    dry_run: DryRun::Unsupported,
    opens: None,
    api_scope: None,
    fresh_passkey: true,
    output: SchemaRef("remote.response"),
    permission: Permission::One("remote.manage"),
    effect: Effect::Write,
    id: "remote.ca.bootstrap",
    summary: "Set up host certificates",
    instructions: &[
        "Use an administrator session on the existing server.",
        "POST /remote/ca/bootstrap/start with the exact Origin and session cookie.",
        "Verify the returned passkey challenge with user verification required.",
        "Derive the scoped CA key locally with HKDF-SHA256, the returned salt and info infraternal/ca-wrap/v1|member|generation.",
        "POST ceremony, proof and scoped_key to /remote/ca/bootstrap/finish, then create the host invitation.",
        "On a cold start the same bootstrap calls unlock the retained issuer using this administrator's wrapped copy.",
    ],
};
/// Manage current administrator generations without transporting any account key.
pub const CA_ADMINISTRATORS: ActionDef = ActionDef {
    input: SchemaRef("remote.request"),
    target: Target::Global,
    dry_run: DryRun::Unsupported,
    opens: None,
    api_scope: None,
    fresh_passkey: false,
    output: SchemaRef("remote.response"),
    permission: Permission::One("remote.manage"),
    effect: Effect::Write,
    id: "remote.ca.administrators",
    summary: "Manage host certificate administrators",
    instructions: &[
        "Sign in as the server owner.",
        "POST user_id and administrator to /remote/ca/administrators/start.",
        "Verify the exact returned passkey challenge with user verification required.",
        "POST ceremony and proof to /remote/ca/administrators/finish.",
        "An offline recipient has a pending copy grant; their device calls remote.ca.bootstrap with its own scoped key while the CA is unlocked.",
        "Revoking membership removes its previous wrapped copy and advances its generation.",
    ],
};
/// Explicit defaults leave remote runtime work disabled until configured.
pub const DESCRIPTOR: PluginDescriptor = PluginDescriptor {
    id: "remote",
    api: API_VERSION,
    actions: &[
        JOIN,
        RUN,
        SERVE,
        RESTART,
        BOOTSTRAP_CA,
        CA_ADMINISTRATORS,
        REMOVE,
        FORGET,
    ],
    // Settings retain the source declarations; these adapters have no socket dispatcher.
    settings: Some(SchemaRef(
        r#"{"type":"object","properties":{"enabled":{"type":"boolean","description":"Enable remote host transport on this node","default":false},"listen":{"type":["string","null"],"description":"Server transport socket address","default":null},"ca-directory":{"type":["string","null"],"description":"Retained public certificate-authority trust","default":null},"identity-directory":{"type":["string","null"],"description":"Private enrolled node identity","default":null}},"additionalProperties":false}"#,
    )),
    defaults: &[
        SettingDefault {
            id: "enabled",
            value: DefaultValue::Bool(false),
        },
        SettingDefault {
            id: "listen",
            value: DefaultValue::Null,
        },
        SettingDefault {
            id: "ca-directory",
            value: DefaultValue::Null,
        },
        SettingDefault {
            id: "identity-directory",
            value: DefaultValue::Null,
        },
    ],
    dependencies: &[Dependency::ExistingServer],
    can_enable_components: &[],
    roles: &[
        RoleDef {
            id: "remote.host.join",
            requires: &["existing-server"],
            default_enabled: false,
        },
        RoleDef {
            id: "remote.host.run",
            requires: &["enrolled-node"],
            default_enabled: false,
        },
        RoleDef {
            id: "remote.server.serve",
            requires: &["confirmed-server"],
            default_enabled: false,
        },
    ],
    events: &[],
    streams: &[],
    topics: &[],
    max_frame_len: 0,
    unavailable: &[],
    unavailable_event: &[],
};

/// The descriptor of a host's uninstall handler: no public action at all.
///
/// The uninstall handoff is private to the authenticated server, so it is declared only in
/// [`NODE_CONTROL_ACTIONS`]. It is absent from the browser catalogue, and a same-uid process on
/// the host's `plugins.sock` (which reaches only public actions) cannot run it, not even a dry
/// run (#835).
#[cfg(feature = "agent")]
pub const NODE_DESCRIPTOR: PluginDescriptor = PluginDescriptor {
    actions: &[],
    ..DESCRIPTOR
};
/// The link-only control actions every uninstall handler returns from
/// `AgentPlugin::control_actions`: only the admitted server link dispatches them (#835).
#[cfg(feature = "agent")]
pub const NODE_CONTROL_ACTIONS: &[ActionDef] = &[UNINSTALL];
