//! Declares server role commands and their stable CLI contracts.

#[cfg(feature = "cli-plugin")]
use infraternal_plugin_api::{
    ActionContract, ActionDefinition, ActionEffect, ActionTarget, CliDryRun as DryRun, CliHandler,
    JsonSchema, PluginDefinition, SafetyNotes, placeholders,
};

/// Stable plugin owner used to materialize only the requested CLI definitions.
pub const ID: &str = "server";

/// Registered words used by both the private CLI and public setup instructions.
const SETUP_TOKEN_COMMAND: [&str; 2] = ["server", "setup-token"];

/// Build the server's CLI actions, including the read-only Mesh identity check.
#[cfg(feature = "cli-plugin")]
#[must_use]
pub fn plugin() -> PluginDefinition {
    let mut plugin = PluginDefinition::new(
        ID,
        "Run the infraternal server.",
        [
            server_run_action(),
            server_init_action(),
            server_install_compat_action(),
            server_setup_token_action(),
        ],
    );
    #[cfg(feature = "release")]
    {
        plugin
            .actions
            .extend(infraternal_plugin_release::descriptor::server_cli_actions());
        plugin.actions.push(server_uninstall_action());
        plugin = plugin
            .with_group("server release", "Look at the server's releases.")
            .with_group(
                "server update",
                "Update the running server to a signed release, or go back, from the server host.",
            );
    }
    plugin
        .actions
        .extend(placeholders(|| [server_features_action()]));
    #[cfg(feature = "remote")]
    {
        plugin = plugin.with_group("server mesh", "Check the running server's Mesh identity.");
        plugin
            .actions
            .push(infraternal_plugin_remote::cli::restart_action());
        plugin.actions.push(server_mesh_status_action());
        plugin = plugin.with_group(
            "server roster",
            "Start the signed roster over after the only admin lost every passkey.",
        );
        plugin.actions.push(server_roster_regenesis_action());
    }
    #[cfg(all(feature = "release", feature = "mesh"))]
    {
        plugin.actions.extend(server_mesh_routes_actions());
        plugin = plugin.with_group(
            "server mesh routes",
            "Approve and revoke the networks hosts advertise, from the server host.",
        );
    }
    #[cfg(all(feature = "release", feature = "mesh", feature = "proxy"))]
    {
        plugin.actions.extend(publish_node_actions());
        plugin = plugin.with_group("publish node", "Manage publish nodes.");
    }
    plugin
}

/// Declare the assignment and listing commands (#640): the local operator's on the server
/// machine, and with `--server` a signed-in key's (D410). Each carries its registry entry.
#[cfg(all(
    feature = "cli-plugin",
    feature = "release",
    feature = "mesh",
    feature = "proxy"
))]
fn publish_node_actions() -> [ActionDefinition; 3] {
    use infraternal_plugin_mesh::descriptor::{PUBLISH_LIST, PUBLISH_MARK, PUBLISH_UNMARK};
    use infraternal_plugin_mesh::publish_node_api::{LIST, MARK, UNMARK};
    const WHERE: &str = "Run this on the server host as root or as the account that runs the server, or from another host with --server and a signed-in key.";
    let data = || {
        (
            "data".to_owned(),
            JsonSchema::string("Data directory of the running server."),
        )
    };
    let mut list = ActionDefinition::new(
        ["publish", "node", "list"],
        "List the publish nodes.",
        WHERE,
        [
            "The list shows role assignments. Use mesh status on a node to check its local state.",
            "With --server the key needs mesh:read, and the list names only nodes your account covers.",
        ],
        JsonSchema::object([data()], std::iter::empty::<String>()),
        JsonSchema::command_result(),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Read,
            LIST,
            DryRun::Unsupported,
        ),
    )
    .with_cli_handler(CliHandler::PublishNode);
    list.hosted = Some(PUBLISH_LIST);
    let change = |verb, description, id, definition| {
        let mut action = ActionDefinition::new(
            ["publish", "node", verb],
            description,
            WHERE,
            [
                "Give the mesh name or node number.",
                "With --server the key needs mesh:write, and your account must be the owner or an administrator, or hold a Mesh role that covers the node.",
            ],
            JsonSchema::object(
                [
                    (
                        "node".to_owned(),
                        JsonSchema::string("Mesh name or node number."),
                    ),
                    data(),
                ],
                ["node".to_owned()],
            ),
            JsonSchema::command_result(),
            ActionContract::new(
                ActionTarget::Global,
                ActionEffect::Write,
                id,
                DryRun::Unsupported,
            ),
        )
        .with_cli_handler(CliHandler::PublishNode)
        .with_cli_positionals(["node"]);
        action.hosted = Some(definition);
        action
    };
    [
        list,
        change(
            "mark",
            "Make a mesh node a publish node.",
            MARK,
            PUBLISH_MARK,
        ),
        change(
            "unmark",
            "Remove the Publish role from a mesh node.",
            UNMARK,
            PUBLISH_UNMARK,
        ),
    ]
}

/// What every `infraternal server mesh routes` command says about who may run it (D400).
#[cfg(all(feature = "cli-plugin", feature = "release", feature = "mesh"))]
const ROUTES_WHO: &str = "Run it on the server host as root or as the account that runs the server; it needs no passkey there. From any other device, the owner approves with a fresh passkey.";

/// The `infraternal server mesh routes …` commands (D197 M3, #580): list, approve and revoke the
/// networks machines advertise, through the running server's private control socket (D400).
#[cfg(all(feature = "cli-plugin", feature = "release", feature = "mesh"))]
fn server_mesh_routes_actions() -> [ActionDefinition; 3] {
    let contract = |id: &str, effect| {
        ActionContract::new(ActionTarget::Global, effect, id, DryRun::Unsupported)
    };
    [
        ActionDefinition::new(
            ["server", "mesh", "routes"],
            "List the networks hosts advertise and whether each is approved.",
            "Use this command on the server host before approving or revoking a subnet route.",
            [
                ROUTES_WHO,
                "A waiting network shows why its approval would be refused, such as an overlap.",
            ],
            JsonSchema::empty_object(),
            JsonSchema::command_result(),
            contract("mesh.route.list", ActionEffect::Read),
        )
        .with_cli_handler(CliHandler::ServerMeshRoutes)
        .with_example(
            "server mesh routes",
            "List advertised and approved networks.",
        ),
        ActionDefinition::new(
            ["server", "mesh", "routes", "approve"],
            "Approve a network a host advertises, so the mesh routes it.",
            "Use this command after `server mesh routes` shows the network waiting for approval.",
            [
                ROUTES_WHO,
                "Name the host by its mesh name or node number, then the network.",
                "Forwarded traffic is masqueraded unless --keep-source is given.",
                "Who may reach the network follows Access: the mesh default, or arrows to it.",
            ],
            JsonSchema::object(
                [
                    (
                        "node".to_owned(),
                        JsonSchema::string(
                            "The host that advertises the network: its name or node number.",
                        ),
                    ),
                    (
                        "network".to_owned(),
                        JsonSchema::string("The advertised network, such as 192.168.1.0/24."),
                    ),
                    (
                        "keep_source".to_owned(),
                        JsonSchema::boolean(
                            "Keep the peers' mesh addresses instead of masquerading.",
                        ),
                    ),
                ],
                ["node".to_owned(), "network".to_owned()],
            ),
            JsonSchema::command_result(),
            contract("mesh.route.approve", ActionEffect::Write),
        )
        .with_cli_handler(CliHandler::ServerMeshRoutes)
        .with_cli_positionals(["node", "network"])
        .with_example(
            "server mesh routes approve nas 192.168.1.0/24",
            "Route the LAN behind the host named nas.",
        ),
        ActionDefinition::new(
            ["server", "mesh", "routes", "revoke"],
            "Stop routing an approved network.",
            "Use this command to take a network out of the mesh; the arrows to it are removed.",
            [
                ROUTES_WHO,
                "Name the route by the number `server mesh routes` shows.",
            ],
            JsonSchema::object(
                [(
                    "route".to_owned(),
                    JsonSchema::integer("The route number from `server mesh routes`."),
                )],
                ["route".to_owned()],
            ),
            JsonSchema::command_result(),
            contract("mesh.route.revoke", ActionEffect::Write),
        )
        .with_cli_handler(CliHandler::ServerMeshRoutes)
        .with_cli_positionals(["route"])
        .with_example("server mesh routes revoke 3", "Stop routing route 3."),
    ]
}

/// Define the command that says which device is the server's own (#1116).
#[cfg(all(feature = "cli-plugin", feature = "remote"))]
fn server_mesh_status_action() -> ActionDefinition {
    let device = JsonSchema::object(
        [
            (
                "state".to_owned(),
                JsonSchema::string(
                    "added once the server's own device is in the mesh, else waiting.",
                ),
            ),
            (
                "name".to_owned(),
                JsonSchema::string("The server's own device's mesh name, when added."),
            ),
            (
                "public_key_fingerprint".to_owned(),
                JsonSchema::string("SHA-256 fingerprint of that device's public Mesh key."),
            ),
        ],
        ["state".to_owned()],
    );
    let data = JsonSchema::object(
        [
            (
                "running".to_owned(),
                JsonSchema::boolean("The running server answered its private control socket."),
            ),
            ("server_device".to_owned(), device),
        ],
        ["running".to_owned(), "server_device".to_owned()],
    );
    ActionDefinition::new(
        ["server", "mesh", "status"],
        "Show which device is the server's own in the mesh.",
        "Use this command on the server's computer, as root or the account that runs the server, to see whether the mesh has its server device yet.",
        [
            "Pass the server's private data directory with --data.",
            "The mesh runs through the infraternal agent installed on the server's computer, added as a device and approved as the server's own; until then the command says it is waiting.",
        ],
        JsonSchema::empty_object(),
        JsonSchema::command_result_with(data),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Read,
            "server.status",
            DryRun::Unsupported,
        ),
    )
    .with_cli_handler(CliHandler::ServerMeshStatus)
    .with_example(
        "server mesh status --data /var/lib/infraternal --json",
        "Show the server's own device, or that the mesh waits for it.",
    )
}

/// Define the operator's command for a deliberate roster re-genesis (#801 U5, owner R1 (a)).
#[cfg(all(feature = "cli-plugin", feature = "remote"))]
fn server_roster_regenesis_action() -> ActionDefinition {
    let data = JsonSchema::object(
        [(
            "moved_to".to_owned(),
            JsonSchema::string("Where the old keeper folder was moved; empty when there was none."),
        )],
        ["moved_to".to_owned()],
    );
    ActionDefinition::new(
        ["server", "roster", "regenesis"],
        "Start the signed roster over at the next admin sign-in.",
        "Use this only when the server's only admin lost every passkey and recovered the account, so nobody can sign roster changes any more.",
        [
            "Stop the server's service first. The command refuses while the server answers its control socket.",
            "Run it as root on the server host, with --data for the server's data folder.",
            "Run it with --dry-run first: it checks everything and shows where the keeper folder would go, changing nothing.",
            "Then run it with --yes. It moves the roster keeper folder aside with the date in its name, and never deletes it.",
            "Start the server and sign in as an admin: a new roster is made. Then run infraternal up --rejoin on each other host.",
        ],
        // Both flags are read by the command itself (`roster_regenesis_cli`): without either,
        // it changes nothing and asks for the dry run first.
        JsonSchema::object(
            [
                (
                    "dry_run".to_owned(),
                    JsonSchema::boolean("Check everything and show what would move; change nothing."),
                ),
                (
                    "yes".to_owned(),
                    JsonSchema::boolean("Start the roster over, after you reviewed the dry run."),
                ),
            ],
            [],
        ),
        JsonSchema::command_result_with(data),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Destructive,
            "server.roster.regenesis",
            DryRun::Required,
        ),
    )
    .with_cli_handler(CliHandler::ServerRosterRegenesis)
    .with_example(
        "server roster regenesis --data /var/lib/infraternal --dry-run",
        "Check a stopped server and see where its keeper folder would go.",
    )
    .with_example(
        "server roster regenesis --data /var/lib/infraternal --yes",
        "Start the roster over on a stopped server, after the dry run.",
    )
}

/// Register the command that runs the server in the current terminal.
#[cfg(feature = "cli-plugin")]
fn server_run_action() -> ActionDefinition {
    let server_data = JsonSchema::object(
        [
            (
                "listen".to_owned(),
                JsonSchema::string("Server listener address."),
            ),
            (
                "public_origin".to_owned(),
                JsonSchema::string("Public server origin."),
            ),
        ],
        ["listen".to_owned(), "public_origin".to_owned()],
    );
    ActionDefinition::new(
        ["server"],
        "Run the infraternal server in this terminal.",
        "Use this to run the server in the foreground, for a trial or under your own service manager.",
        [
            "Choose where it listens and a private folder for its data.",
            "Give it HTTPS files, or say that a trusted reverse proxy handles HTTPS.",
            "For a system service, the product owns its host input rules and installs a boot-time firewall unit, replacing any hand-installed infraternal-firewall.service. Add trusted admin paths with --host-firewall-allow.",
            "Start it. It runs until you stop it.",
        ],
        JsonSchema::object(server_input_fields(), std::iter::empty()),
        JsonSchema::command_result_with(server_data),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Write,
            "server.run",
            DryRun::Unsupported,
        ),
    )
    .with_cli_handler(CliHandler::ServerRun)
    .with_example("server --listen 127.0.0.1:7443", "Run a local server.")
}

/// Register first-time system and user server installation.
#[cfg(feature = "cli-plugin")]
fn server_init_action() -> ActionDefinition {
    let mut inputs = server_input_fields();
    inputs.extend([
        (
            "system".to_owned(),
            JsonSchema::boolean(
                "Install for the whole host (needs root) instead of your account.",
            ),
        ),
        (
            "user".to_owned(),
            JsonSchema::boolean("Install for your account only."),
        ),
        (
            "yes".to_owned(),
            JsonSchema::boolean("Do not ask for confirmation."),
        ),
        (
            "dry_run".to_owned(),
            JsonSchema::boolean("Show what would be installed and change nothing."),
        ),
        (
            "force".to_owned(),
            JsonSchema::boolean("Replace a different service that has the same name."),
        ),
        (
            "host_firewall_off".to_owned(),
            JsonSchema::boolean(
                "For a system install, clear the server host policy and remove the shared table and loader when no agent policy remains.",
            ),
        ),
        (
            "name".to_owned(),
            JsonSchema::string("Service name, without .service."),
        ),
    ]);
    ActionDefinition::new(
        ["server", "init"],
        "Install the server as a service and start it.",
        "Use this the first time you set up a server on this host.",
        [
            "Choose where it listens, its data folder and its public address.",
            "A system install also takes over infraternal-firewall.service and writes the configured default-drop host policy.",
            "Use --host-firewall-allow and --host-firewall-accept-interface to keep administrator paths, then inspect the complete plan with --dry-run.",
            "On an existing system install, --host-firewall-off clears only the server policy; an agent role keeps the shared table active.",
            "Run with --dry-run to see exactly what would be installed.",
            "Run it again and confirm, or pass --yes when no one is at the terminal.",
        ],
        JsonSchema::object(inputs, std::iter::empty()),
        JsonSchema::command_result_with(server_init_result_schema()),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Write,
            "server.init",
            DryRun::Supported,
        ),
    )
    .with_cli_handler(CliHandler::ServerInit)
    .with_safety(SafetyNotes {
        destructive: false,
        dry_run_first: true,
        notes: vec![
            "Without --dry-run, setup enables and starts the selected service after confirmation."
                .to_owned(),
            "--host-firewall-off removes the server's default-drop table when no agent policy remains, which opens input."
                .to_owned(),
        ],
    })
    .with_example("server init --dry-run", "Preview server setup.")
}

/// Register `server uninstall` (#1064): remove what a system `server init` made, as init's
/// record names it and only while it is still ours. It runs on the server host as root, so it
/// has no hosted action; `crates/infraternal/src/install_uninstall.rs` carries it out.
#[cfg(all(feature = "cli-plugin", feature = "release"))]
fn server_uninstall_action() -> ActionDefinition {
    ActionDefinition::new(
        ["server", "uninstall"],
        "Remove the system server's service, firewall role and command.",
        "Use this as root on the server's device, set up with server init --system, to take the server's service away again.",
        [
            "It removes only what server init recorded in /var/lib/infraternal/server-install.json, and only while it is still init's: unit files with init's marker, the server's host firewall role, the infraternal command's copy in /usr/local/lib/infraternal and the /usr/local/bin/infraternal link to it.",
            "A link someone pointed elsewhere, a file at the link's place and a hand-written unit stay; the result names each one and why.",
            "The server's data, root's releases and the service accounts stay; remove them by hand when you no longer need them.",
            "Run it with --dry-run first to see what would go; that changes nothing.",
            "Confirm at the terminal by typing Remove, or pass --yes in a script.",
        ],
        JsonSchema::object(
            [
                (
                    "dry_run".to_owned(),
                    JsonSchema::boolean("Show what would be removed and change nothing."),
                ),
                (
                    "yes".to_owned(),
                    JsonSchema::boolean("Confirm removal without an interactive prompt."),
                ),
            ],
            std::iter::empty(),
        ),
        JsonSchema::command_result_with(JsonSchema::object(
            [
                (
                    "dry_run".to_owned(),
                    JsonSchema::boolean("Whether nothing was changed."),
                ),
                (
                    "removed".to_owned(),
                    JsonSchema::array(
                        JsonSchema::string("One thing removed, or that would be."),
                        "What server uninstall removed, or would remove.",
                    ),
                ),
                (
                    "kept".to_owned(),
                    JsonSchema::array(
                        JsonSchema::string("One thing that stays, and why."),
                        "What server uninstall found and left in place.",
                    ),
                ),
            ],
            ["dry_run".to_owned(), "removed".to_owned(), "kept".to_owned()],
        )),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Destructive,
            "server.uninstall",
            DryRun::Required,
        ),
    )
    .with_cli_handler(CliHandler::ServerUninstall)
    .with_safety(SafetyNotes {
        destructive: true,
        dry_run_first: true,
        notes: vec![
            "Without --dry-run, it stops and disables the server's units and removes the server's host firewall role, which can open input when no infraternal agent policy remains."
                .to_owned(),
        ],
    })
    .with_example("server uninstall --dry-run", "Show what would be removed.")
}

#[cfg(feature = "cli-plugin")]
fn server_features_action() -> ActionDefinition {
    let feature = JsonSchema::object(
        [
            (
                "name".to_owned(),
                JsonSchema::string("Server feature name."),
            ),
            ("state".to_owned(), JsonSchema::string("Feature state.")),
        ],
        ["name".to_owned(), "state".to_owned()],
    );
    let data = JsonSchema::object(
        [(
            "features".to_owned(),
            JsonSchema::array(feature, "Switchable server features."),
        )],
        ["features".to_owned()],
    );
    ActionDefinition::new(
        ["server", "features"],
        "Show runtime-switchable server features.",
        "Use this command to inspect which server capabilities can be enabled on this node.",
        ["Server feature switching is not available yet."],
        JsonSchema::empty_object(),
        JsonSchema::command_result_with(data),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Read,
            "server.features",
            DryRun::Unsupported,
        ),
    )
    .not_available_yet()
}

#[cfg(feature = "cli-plugin")]
fn server_install_compat_action() -> ActionDefinition {
    let mut inputs = server_input_fields();
    inputs.extend([
        (
            "system".to_owned(),
            JsonSchema::boolean("Install a system service."),
        ),
        (
            "user".to_owned(),
            JsonSchema::boolean("Install a user service."),
        ),
        (
            "dry_run".to_owned(),
            JsonSchema::boolean("Show what would be installed and change nothing."),
        ),
        (
            "force".to_owned(),
            JsonSchema::boolean("Replace a different service that has the same name."),
        ),
        (
            "name".to_owned(),
            JsonSchema::string("Service name, without .service."),
        ),
    ]);
    ActionDefinition::new(
        ["server", "install"],
        "Redirect legacy setup commands to the confirmed server init path.",
        "Use this hidden compatibility command to learn how to update older setup scripts.",
        [
            "Review the server init instructions and configuration options.",
            "Run server init with --dry-run to inspect the service plan.",
            "Confirm service creation with server init --yes.",
        ],
        JsonSchema::object(inputs, std::iter::empty()),
        JsonSchema::command_result_with(server_init_result_schema()),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Read,
            "server.install.compatibility",
            DryRun::Unsupported,
        ),
    )
    .with_cli_handler(CliHandler::ServerInstallCompatibility)
    .hidden()
    .with_safety(SafetyNotes {
        destructive: false,
        dry_run_first: true,
        notes: vec!["This legacy path does not create or change a service.".to_owned()],
    })
}

/// Describe the private command that issues the first owner's setup code.
#[cfg(feature = "cli-plugin")]
fn server_setup_token_action() -> ActionDefinition {
    let token = JsonSchema::object(
        [(
            "token".to_owned(),
            JsonSchema::string("One-time owner setup token."),
        )],
        ["token".to_owned()],
    );
    let mut output = JsonSchema::command_result_with(token);
    // The additive alias preserves the deployed local reader without changing data.token.
    output.properties.insert(
        "token".to_owned(),
        JsonSchema::string("Compatibility alias of the one-time token in data.token."),
    );
    ActionDefinition::new(
        SETUP_TOKEN_COMMAND,
        "Issue a one-time token for creating the first owner.",
        "Use this only while setting up the first owner, before anyone has signed in.",
        [
            "Start the server and open its address in the app.",
            "Run this on the server host to issue a token through its private local socket.",
            "Each run replaces the previous token.",
            "The token lasts 30 minutes. It is used up only when setup finishes; if setup does not finish in time, run this again.",
            "Enter the token only on the setup screen. Treat it as a secret.",
        ],
        JsonSchema::object(
            [(
                "data".to_owned(),
                JsonSchema::string("Folder of the server's data."),
            )],
            std::iter::empty(),
        ),
        output,
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Write,
            "server.setup-token",
            DryRun::Unsupported,
        ),
    )
    .with_cli_handler(CliHandler::ServerSetupToken)
    .with_safety(SafetyNotes {
        destructive: false,
        dry_run_first: false,
        notes: vec!["Treat the returned token as a secret. Running the command again replaces the old token.".to_owned()],
    })
}

/// Format a copyable setup command for the service scope and optional data directory.
#[must_use]
pub fn setup_token_command(system_service: bool, data_dir: Option<&str>) -> String {
    let sudo = if system_service { "sudo " } else { "" };
    let mut command = format!("{sudo}infraternal {}", SETUP_TOKEN_COMMAND.join(" "));
    if let Some(data_dir) = data_dir {
        command.push_str(" --data ");
        command.push_str(&infraternal_plugin_api::present::shell_quote(data_dir));
    }
    command
}

#[cfg(feature = "cli-plugin")]
fn server_init_result_schema() -> JsonSchema {
    JsonSchema::object(
        [
            (
                "service".to_owned(),
                JsonSchema::string("Installed service unit name."),
            ),
            (
                "enabled".to_owned(),
                JsonSchema::boolean("Whether the service is enabled and started."),
            ),
            (
                "dry_run".to_owned(),
                JsonSchema::boolean("Whether the operation only printed a plan."),
            ),
            (
                "plan".to_owned(),
                JsonSchema::string("Preview of the service unit and systemd operations."),
            ),
        ],
        [
            "service".to_owned(),
            "enabled".to_owned(),
            "dry_run".to_owned(),
        ],
    )
}

/// Describe the server and host-firewall settings accepted by run and init.
#[cfg(feature = "cli-plugin")]
fn server_input_fields() -> Vec<(String, JsonSchema)> {
    vec![
        (
            "remote_listen".to_owned(),
            JsonSchema::string(
                "Optional extra address and port where devices connect directly. Without it, devices connect through the public origin. 0.0.0.0:<port> listens on every address and tells devices the public origin's host.",
            ),
        ),
        (
            "remote_ca_dir".to_owned(),
            JsonSchema::string("Folder of trusted certificate authority files for devices."),
        ),
        (
            "relay_port".to_owned(),
            JsonSchema::string("UDP port for the relay on this server's host, instead of 443."),
        ),
        (
            "no_relay".to_owned(),
            JsonSchema::boolean("Turn off the relay that runs on this server's host."),
        ),
        (
            "listen".to_owned(),
            JsonSchema::string("Address and port to listen on, such as 127.0.0.1:7443."),
        ),
        (
            "data".to_owned(),
            JsonSchema::string("Folder for the server's data. Only this account may read it."),
        ),
        (
            "public_origin".to_owned(),
            JsonSchema::string(
                "The server's public HTTPS address, such as https://infra.example.org.",
            ),
        ),
        (
            "passkey_domain".to_owned(),
            JsonSchema::string(
                "Domain the passkeys belong to. Only the address's own host is accepted, such as ssh.example.org for https://ssh.example.org, which is also what the server uses without it.",
            ),
        ),
        (
            "web_root".to_owned(),
            JsonSchema::string("Folder with the built web app."),
        ),
        (
            "tls_cert".to_owned(),
            JsonSchema::string(
                "File with the TLS certificate chain (PEM). Only this account may read it (mode 0600, no symbolic link).",
            ),
        ),
        (
            "tls_key".to_owned(),
            JsonSchema::string(
                "File with the TLS private key (PEM). Only this account may read it (mode 0600, no symbolic link).",
            ),
        ),
        (
            "behind_proxy".to_owned(),
            JsonSchema::boolean("A reverse proxy in front of the server handles HTTPS."),
        ),
        (
            "trusted_proxy".to_owned(),
            JsonSchema::array(
                JsonSchema::string("Proxy peer address or CIDR."),
                "Addresses or networks of the reverse proxies to trust.",
            ),
        ),
        (
            "host_firewall_listen_interface".to_owned(),
            JsonSchema::string("Interface that receives the main server listener."),
        ),
        (
            "host_firewall_remote_interface".to_owned(),
            JsonSchema::string("Interface that receives the remote agent listener."),
        ),
        (
            "host_firewall_remote_source".to_owned(),
            JsonSchema::array(
                JsonSchema::string("Remote listener peer address or CIDR."),
                "Peer addresses or networks allowed to reach the remote listener.",
            ),
        ),
        (
            "host_firewall_accept_interface".to_owned(),
            JsonSchema::array(
                JsonSchema::string("Host interface name."),
                "Interfaces whose existing broad input allowance should be kept.",
            ),
        ),
        (
            "host_firewall_allow".to_owned(),
            JsonSchema::array(
                JsonSchema::string("INTERFACE,SOURCE,tcp|udp,PORT; use * for any."),
                "Additional typed host input rules, including administrator SSH paths.",
            ),
        ),
    ]
}
