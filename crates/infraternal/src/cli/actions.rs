//! Builds the validated action registry from built-in and enabled component plugins.

#[cfg(all(feature = "remote", feature = "plugin-server"))]
use infraternal_plugin_api::ActionPermission;
use infraternal_plugin_api::{
    ActionContract, ActionDefinition, ActionEffect, ActionRegistry, ActionTarget,
    CliDryRun as DryRun, CliHandler, JsonSchema, PluginDefinition, RegistryError,
};

/// Create the action registry for the plugins enabled in this binary.
pub fn registry() -> Result<ActionRegistry, RegistryError> {
    build_registry(None)
}

/// Materialize one plugin for its command; core discovery keeps the full registry.
/// A plugin's own identifier selects its factory, never a handwritten action route.
pub fn registry_for(root: Option<&str>) -> Result<ActionRegistry, RegistryError> {
    if root == Some("__shim") {
        // This synchronous process boundary is entered once for each worker
        // and terminal. Keep the same declared schema/parser, but do not build
        // status, skill or operator metadata that this launch cannot execute.
        return ActionRegistry::new(vec![PluginDefinition::new(
            "cli",
            "Inspect this node and manage its configured components.",
            [session_shim_action()],
        )]);
    }
    if let Some(factory) =
        root.and_then(|root| factories().iter().find(|factory| factory.id == root))
    {
        return ActionRegistry::new(vec![(factory.build)()]);
    }
    if let Some(root) = root {
        let core = cli_plugin();
        if core.actions.iter().any(|action| {
            action
                .command
                .first()
                .is_some_and(|command| command == root)
                && !matches!(action.cli_handler, CliHandler::Status | CliHandler::Skill)
        }) {
            return ActionRegistry::new(vec![core]);
        }
    }
    registry()
}

struct PluginFactory {
    id: &'static str,
    build: fn() -> PluginDefinition,
}

/// Compiled-in plugin factories registered into the static CLI action registry.
fn factories() -> &'static [PluginFactory] {
    static FACTORIES: &[PluginFactory] = &[
        #[cfg(feature = "release")]
        PluginFactory {
            id: infraternal_plugin_release::descriptor::DESCRIPTOR.id,
            build: release_plugin,
        },
        // The server runs only on Linux (D20). The macOS host build still links the server
        // crate, because `desktop` needs its app-window relay, but a Mac must not offer
        // `server`, `server init` (which would write a systemd unit) or a "server" row in
        // `status` (#802).
        #[cfg(all(feature = "plugin-server", not(target_os = "macos")))]
        PluginFactory {
            id: infraternal_server::cli::ID,
            build: infraternal_server::cli::plugin,
        },
        #[cfg(feature = "plugin-agent")]
        PluginFactory {
            id: infraternal_agent::cli::ID,
            build: infraternal_agent::cli::plugin,
        },
        #[cfg(feature = "plugin-mesh")]
        PluginFactory {
            id: infraternal_plugin_mesh::descriptor::DESCRIPTOR.id,
            build: infraternal_plugin_mesh::descriptor::cli_plugin,
        },
        #[cfg(feature = "plugin-proxy")]
        PluginFactory {
            id: infraternal_plugin_proxy::cli::ID,
            build: infraternal_plugin_proxy::cli::plugin,
        },
        #[cfg(feature = "plugin-host-facts")]
        PluginFactory {
            id: infraternal_plugin_host_facts::DESCRIPTOR.id,
            build: host_plugin,
        },
        #[cfg(feature = "plugin-relay")]
        PluginFactory {
            id: infraternal_plugin_relay::cli::ID,
            build: infraternal_plugin_relay::cli::plugin,
        },
        #[cfg(feature = "plugin-backup")]
        PluginFactory {
            id: infraternal_plugin_backup::cli::ID,
            build: infraternal_plugin_backup::cli::plugin,
        },
        #[cfg(feature = "plugin-secrets")]
        PluginFactory {
            id: infraternal_plugin_secrets::ID,
            build: secrets_plugin,
        },
        #[cfg(feature = "plugin-ssh")]
        PluginFactory {
            id: infraternal_plugin_ssh::cli::ID,
            build: infraternal_plugin_ssh::cli::plugin,
        },
    ];
    FACTORIES
}

fn build_registry(root: Option<&str>) -> Result<ActionRegistry, RegistryError> {
    let plugins = std::iter::once(cli_plugin())
        .chain(
            factories()
                .iter()
                .filter(|factory| root.is_none_or(|root| factory.id == root))
                .map(|factory| (factory.build)()),
        )
        .collect();
    ActionRegistry::new(plugins)
}

#[cfg(feature = "plugin-host-facts")]
fn host_plugin() -> PluginDefinition {
    let descriptor = &infraternal_plugin_host_facts::DESCRIPTOR;
    if infraternal_plugin_api::PLACEHOLDERS {
        descriptor.cli_plugin(ActionTarget::Host)
    } else {
        PluginDefinition::new(descriptor.id, "Read facts about a host.", [])
    }
}

#[cfg(feature = "release")]
fn release_plugin() -> PluginDefinition {
    let descriptor = &infraternal_plugin_release::descriptor::DESCRIPTOR;
    if infraternal_plugin_api::PLACEHOLDERS {
        descriptor.cli_plugin(ActionTarget::Global)
    } else {
        PluginDefinition::new(descriptor.id, "Look at the server's releases.", [])
    }
}

/// Register the commands available in the current platform and feature set.
fn cli_plugin() -> PluginDefinition {
    let plugin = PluginDefinition::new(
        "cli",
        "Run and manage infraternal on this host.",
        [
            status_action(),
            skill_action(),
            sign_in_action(),
            session_shim_action(),
        ],
    );
    let mut plugin = plugin;
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    {
        plugin.actions.extend(hosted_server_actions());
        plugin.actions.extend(people_commands());
        plugin.actions.extend(admin_window_commands());
        plugin.actions.extend(key_commands());
        // Without these, each group falls back to this plugin's own description,
        // so four different groups read "Run and manage infraternal on this machine." (#794).
        plugin = plugin
            .with_group(
                "access",
                "Explain and preview who may reach what on your server.",
            )
            .with_group("hosts", "List, add and remove the hosts on your server.")
            .with_group("security", "See and change your server's sign-in security.")
            .with_group("keys", "List and revoke the API keys of your account.");
    }
    #[cfg(all(feature = "remote", feature = "release"))]
    plugin.actions.push(mcp_action());
    #[cfg(machine_up)]
    {
        plugin.actions.push(up_action());
        plugin.actions.push(uninstall_action());
        plugin.actions.push(up_system_action());
    }
    #[cfg(all(machine_up, target_os = "macos"))]
    plugin.actions.push(permissions_action());
    #[cfg(not(machine_up))]
    plugin
        .actions
        .extend(infraternal_plugin_api::placeholders(|| [up_action()]));
    #[cfg(feature = "remote")]
    plugin
        .actions
        .push(infraternal_plugin_remote::cli::remove_action());
    #[cfg(feature = "remote")]
    plugin.actions.push(key_memory_check_action());
    #[cfg(feature = "ssh")]
    plugin.actions.push(ssh_askpass_action());
    #[cfg(all(feature = "ssh", feature = "remote"))]
    plugin.actions.push(ssh_session_action());
    #[cfg(all(feature = "plugin-agent", target_os = "linux"))]
    plugin
        .actions
        .extend(infraternal_agent::automation::actions());
    plugin
}

/// `infraternal sign-in`: approve a key for this device with a passkey.
fn sign_in_action() -> ActionDefinition {
    let data = JsonSchema::object(
        [
            ("server".to_owned(), JsonSchema::string("Server origin.")),
            (
                "device".to_owned(),
                JsonSchema::string("This device's name."),
            ),
            (
                "scopes".to_owned(),
                JsonSchema::array(JsonSchema::string("Granted scope."), "Granted scopes."),
            ),
            (
                "stored".to_owned(),
                JsonSchema::boolean("Credential stored securely."),
            ),
            (
                "user_code".to_owned(),
                JsonSchema::string("Short-lived code for browser approval."),
            ),
            (
                "verification_url".to_owned(),
                JsonSchema::string("HTTPS link to review the device request."),
            ),
            (
                "expires_in_seconds".to_owned(),
                JsonSchema::integer("Time remaining for the approval request."),
            ),
        ],
        [],
    );
    ActionDefinition::new(
        ["sign-in"],
        "Sign this device into a server with a passkey approval.",
        "Use this command to authorize this CLI device for automation on one server.",
        [
            "Start a short-lived device approval on the server.",
            "Open the printed link and confirm this device and its scopes with your passkey.",
            "Wait for approval; the resulting credential is saved in your private config folder.",
        ],
        JsonSchema::object(
            [
                (
                    "server".to_owned(),
                    JsonSchema::string("HTTPS origin of the server."),
                ),
                (
                    "scope".to_owned(),
                    JsonSchema::array(
                        JsonSchema::string("Additional API-key scope."),
                        "Additional access to request; read-only scopes are always included.",
                    ),
                ),
            ],
            ["server".to_owned()],
        ),
        JsonSchema::command_result_with(data),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Write,
            "cli.sign-in",
            DryRun::Unsupported,
        ),
    )
    .with_cli_handler(CliHandler::SignIn)
    .with_cli_positionals(["server"])
    .with_example(
        "sign-in https://infra.example.org",
        "Authorize this CLI device.",
    )
}

/// `infraternal mcp`: the MCP server over the action registry (D318, #686).
#[cfg(all(feature = "remote", feature = "release"))]
fn mcp_action() -> ActionDefinition {
    ActionDefinition::new(
        ["mcp"],
        "Offer infraternal's actions to an AI tool as an MCP server.",
        "Use this as the command an AI tool starts to manage a signed-in server.",
        [
            "Sign in with the scopes your tools need. Server update status needs `settings:read`.",
            "Set the AI tool to start infraternal mcp as its MCP server over standard input and output. Add --server when this host is signed in to more than one.",
            "Each tool is one action: the server's updates and the publish node assignment. The server checks the key and records every call.",
            r#"For a read-only example, send one JSON object per line to `infraternal mcp`. Discover tools with `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`."#,
            r#"Read update status with `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"release_update_status","arguments":{}}}`."#,
            "Inside its approved scopes a key needs no passkey tap; a missing scope is named in the tool's answer.",
        ],
        JsonSchema::empty_object(),
        crate::mcp::output_schema(),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Write,
            "cli.mcp",
            DryRun::Unsupported,
        ),
    )
    .with_cli_handler(CliHandler::Mcp)
    .with_example(
        "mcp --server https://infra.example.org",
        "Serve one signed-in server's actions to an AI tool.",
    )
}

/// Describes the `status` action: what runs on this host.
fn status_action() -> ActionDefinition {
    let component = JsonSchema::object(
        [
            ("name".to_owned(), JsonSchema::string("Component name.")),
            (
                "state".to_owned(),
                JsonSchema::string("Current component state."),
            ),
            (
                "state_detail".to_owned(),
                JsonSchema::string("Extra fact for this component, such as the mesh peer count."),
            ),
        ],
        ["name".to_owned(), "state".to_owned()],
    );
    let status_data = JsonSchema::object(
        [
            ("role".to_owned(), JsonSchema::string("Current node role.")),
            (
                "components".to_owned(),
                JsonSchema::array(component, "Components and their observed states."),
            ),
        ],
        ["role".to_owned(), "components".to_owned()],
    );
    let mut action = ActionDefinition::new(
        ["status"],
        "Show what infraternal runs on this host.",
        "Use this to see which infraternal services run here and whether any is down. It exits 5 when an installed service is not running. Add --server to read a signed-in server's status instead.",
        [
            "Read the service files and data folders on this host.",
            "Read the components table: each line says whether that part is running.",
        ],
        JsonSchema::empty_object(),
        JsonSchema::command_result_with(status_data),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Read,
            "cli.status",
            DryRun::Unsupported,
        ),
    )
    .with_cli_handler(CliHandler::Status)
    .with_example("status", "Show what runs on this host.");
    action.hosted = Some(infraternal_plugin_api::CORE_API_ACTIONS[0]);
    action
}

/// Register hosted command adapters for the browser actions this build can invoke.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
fn hosted_server_actions() -> Vec<ActionDefinition> {
    vec![
        hosted_action(
            infraternal_plugin_mesh::descriptor::RULE_EXPLAIN,
            &["access", "explain"],
            access_request_schema(),
        ).with_cli_positionals(["request"]),
        hosted_action(
            infraternal_plugin_mesh::descriptor::RULE_PREVIEW,
            &["access", "preview"],
            access_request_schema(),
        ).with_cli_positionals(["request"]),
        hosted_action(
            infraternal_plugin_remote::inventory::LIST,
            &["hosts", "list"],
            JsonSchema::object(
                [(
                    "after".to_owned(),
                    JsonSchema::string("Continue after this host ID."),
                )],
                [],
            ),
        ),
        #[cfg(feature = "ssh")]
        hosted_action(
            infraternal_plugin_ssh::manifest::START,
            &["hosts", "add"],
            JsonSchema::object(
                [
                    (
                        "address".to_owned(),
                        JsonSchema::string("SSH address as user@host[:port]."),
                    ),
                    (
                        "root".to_owned(),
                        JsonSchema::boolean(
                            "Install the infraternal agent as root; this is explicit consent.",
                        ),
                    ),
                ],
                ["address".to_owned()],
            ),
        )
        .with_cli_positionals(["address"]),
        hosted_action(
            infraternal_plugin_remote::REMOVE,
            &["hosts", "remove"],
            JsonSchema::object(
                [
                    (
                        "host_id".to_owned(),
                        JsonSchema::string("Name or ID of the host to remove, from `infraternal hosts list`."),
                    ),
                    (
                        "dry_run".to_owned(),
                        JsonSchema::boolean("Show what would be removed and change nothing."),
                    ),
                    (
                        "yes".to_owned(),
                        JsonSchema::boolean(
                            "Skip the terminal confirmation after the dry run. Passkey approval is still required.",
                        ),
                    ),
                ],
                ["host_id".to_owned()],
            ),
        )
        .with_cli_positionals(["host_id"]),
        hosted_action(
            infraternal_plugin_remote::FORGET,
            &["hosts", "forget"],
            JsonSchema::object(
                [
                    (
                        "host_id".to_owned(),
                        JsonSchema::string("Name or ID of the removed host whose cleanup is still pending."),
                    ),
                    (
                        "dry_run".to_owned(),
                        JsonSchema::boolean("Show what would be forgotten and change nothing."),
                    ),
                    (
                        "yes".to_owned(),
                        JsonSchema::boolean(
                            "Forget after showing the dry run, without asking. For scripts that already reviewed it.",
                        ),
                    ),
                ],
                ["host_id".to_owned()],
            ),
        )
        .with_cli_positionals(["host_id"]),
        hosted_action(
            infraternal_plugin_api::CORE_API_ACTIONS[1],
            &["sessions", "list"],
            JsonSchema::empty_object(),
        ),
        hosted_action(
            infraternal_plugin_api::CORE_API_ACTIONS[2],
            &["people"],
            JsonSchema::empty_object(),
        ),
    ]
}

/// Register the Secrets actions available in this binary.
#[cfg(feature = "plugin-secrets")]
fn secrets_plugin() -> PluginDefinition {
    let plugin = infraternal_plugin_secrets::cli_plugin();
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    let plugin = extend_secrets_plugin(plugin, proxy_commands()).with_group(
        "secrets proxy",
        "Assign or remove the credential proxy role.",
    );
    #[cfg(target_os = "linux")]
    let plugin = extend_secrets_plugin(plugin, proxy_local_commands())
        .with_group("secrets key", "Manage keys held by this credential proxy.")
        .with_group(
            "secrets identity",
            "Set up a Unix account to use a credential proxy.",
        );
    plugin
}

/// Extend the existing Secrets command group without changing its storage actions.
#[cfg(all(
    feature = "plugin-secrets",
    any(
        target_os = "linux",
        all(feature = "remote", feature = "plugin-server")
    )
))]
fn extend_secrets_plugin(
    mut plugin: PluginDefinition,
    actions: impl IntoIterator<Item = ActionDefinition>,
) -> PluginDefinition {
    "Manage encrypted vaults and credential proxy access.".clone_into(&mut plugin.description);
    plugin.actions.extend(actions);
    plugin
}

/// CLI actions that use the local root-owned vault and audit log.
#[cfg(all(feature = "plugin-secrets", target_os = "linux"))]
fn proxy_local_commands() -> Vec<ActionDefinition> {
    let mut actions = vec![
        ActionDefinition::new(
            ["secrets", "key", "add"],
            "Add a key to this node's credential proxy vault.",
            "Run as root on an assigned proxy node.",
            ["Pipe the key on standard input. The policy file contains only approved hosts and header settings."],
            JsonSchema::object(
                vec![
                    ("name".to_owned(), JsonSchema::string("A unique local key name.")),
                    ("policy_file".to_owned(), JsonSchema::string("JSON file with the key's approved use policy.")),
                ],
                vec!["name".to_owned(), "policy_file".to_owned()],
            ),
            JsonSchema::command_result(),
            ActionContract::new(ActionTarget::Global, ActionEffect::Write, "secrets.proxy.local", DryRun::Unsupported),
        )
        .with_cli_positionals(["name", "policy_file"])
        .with_cli_handler(CliHandler::CredentialProxyLocal),
        ActionDefinition::new(
            ["secrets", "log"],
            "List recent credential proxy uses on this node.",
            "Run as root on an assigned proxy node.",
            ["Use --json to read the use rows in a script."],
            JsonSchema::empty_object(),
            JsonSchema::command_result(),
            ActionContract::new(ActionTarget::Global, ActionEffect::Read, "secrets.proxy.local", DryRun::Unsupported),
        )
        .with_cli_handler(CliHandler::CredentialProxyLocal),
    ];
    actions.push(
        ActionDefinition::new(
            ["secrets", "identity", "init"],
            "Create a private renewal identity for this Unix account.",
            "Run as the account that will make proxy requests.",
            [
                "Keep the proof file private. Use the public verifier in a grant request.",
                "Any process on this host that can read the proof can use the grant.",
                "The grant does not verify which executable is running.",
            ],
            JsonSchema::object(
                vec![(
                    "proof_file".to_owned(),
                    JsonSchema::string("New owner-only identity file."),
                )],
                vec!["proof_file".to_owned()],
            ),
            JsonSchema::command_result(),
            ActionContract::new(
                ActionTarget::Global,
                ActionEffect::Write,
                "secrets.proxy.use",
                DryRun::Unsupported,
            ),
        )
        .with_cli_positionals(["proof_file"])
        .with_cli_handler(CliHandler::CredentialProxyLocal),
    );
    #[cfg(feature = "remote")]
    actions.push(
        ActionDefinition::new(
            ["secrets", "key", "mode"],
            "Set the audited global host policy for this key.",
            "Run as root on the assigned credential proxy node.",
            ["Use any for public or private origins, listed for approved origins, or deny-all to block this key."],
            JsonSchema::object(
                vec![
                    ("name".to_owned(), JsonSchema::string("Local key name.")),
                    (
                        "mode".to_owned(),
                        JsonSchema::string("Set the key to any, listed, or deny-all."),
                    ),
                ],
                vec!["name".to_owned(), "mode".to_owned()],
            ),
            JsonSchema::command_result(),
            ActionContract::new(
                ActionTarget::Global,
                ActionEffect::Write,
                "secrets.proxy.local",
                DryRun::Unsupported,
            ),
        )
        .with_cli_positionals(["name", "mode"])
        .with_cli_handler(CliHandler::CredentialProxyLocal),
    );
    let use_fields = [
        ("proxy", "Assigned proxy node's mesh address."),
        ("grant", "Approved grant ID."),
        (
            "proxy_identity",
            "Proxy TLS fingerprint from the approved grant receipt.",
        ),
        ("proof_file", "Private Unix account proof file."),
        ("method", "HTTP method for the upstream request."),
        ("url", "The HTTPS URL to call from the proxy."),
    ];
    let use_positionals = use_fields.map(|(name, _)| name);
    actions.push(
        ActionDefinition::new(
            ["secrets", "use"],
            "Make one HTTPS request through the credential proxy.",
            "Run on the enrolled host and Unix account named by a live grant.",
            ["Use the approved receipt’s proxy fingerprint. Pipe a request body on standard input when needed."],
            JsonSchema::object(
                use_fields.map(|(name, description)| (name.to_owned(), JsonSchema::string(description))),
                use_positionals.map(str::to_owned),
            ),
            JsonSchema::command_result(),
            ActionContract::new(ActionTarget::Global, ActionEffect::Write, "secrets.proxy.use", DryRun::Unsupported),
        )
        .with_cli_positionals(use_positionals)
        .with_cli_handler(CliHandler::CredentialProxyLocal),
    );
    actions
}

/// Stage and revoke proxy grants through the existing hosted CLI entry point.
#[cfg(all(
    feature = "plugin-secrets",
    feature = "remote",
    feature = "plugin-server"
))]
fn proxy_commands() -> impl Iterator<Item = ActionDefinition> {
    [
        (
            &["secrets", "grant"][..],
            "secrets.proxy.grant.request",
            "Request a credential proxy grant.",
            "scope_file",
            "JSON file with the scope to show in the app.",
        ),
        (
            &["secrets", "revoke"][..],
            "secrets.proxy.grant.revoke",
            "Revoke a credential proxy grant.",
            "grant",
            "The grant identifier from the app approval.",
        ),
        (
            &["secrets", "proxy", "mark"][..],
            "secrets.proxy.mark",
            "Assign the credential proxy role.",
            "node",
            "Numeric ID of the enrolled mesh node.",
        ),
        (
            &["secrets", "proxy", "unmark"][..],
            "secrets.proxy.unmark",
            "Remove the credential proxy role and revoke its grants.",
            "node",
            "Numeric ID of the enrolled mesh node.",
        ),
    ]
    .into_iter()
    .map(|(command, id, summary, argument, label)| {
        let mut definition = infraternal_plugin_api::CORE_API_ACTIONS[2];
        definition.id = id;
        definition.summary = summary;
        definition.instructions = if id == "secrets.proxy.grant.request" {
            &["Open the approval link and confirm with your passkey."]
        } else {
            &["Use an approved proxy management key."]
        };
        definition.permission = infraternal_plugin_api::Permission::One("secrets.proxy");
        definition.api_scope = Some(infraternal_sign_in::CREDENTIAL_PROXY_SCOPE);
        definition.fresh_passkey = id == "secrets.proxy.grant.request";
        definition.effect = infraternal_plugin_api::Effect::Write;
        definition.input = infraternal_plugin_api::SchemaRef("SecretsProxyCommand");
        definition.output = infraternal_plugin_api::SchemaRef("SecretsProxyReceipt");
        hosted_action(
            definition,
            command,
            JsonSchema::object(
                [(argument.to_owned(), JsonSchema::string(label))],
                [argument.to_owned()],
            ),
        )
        .with_cli_positionals([argument])
    })
}

/// Expose the shared key actions in the signed-in server CLI.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
fn key_commands() -> [ActionDefinition; 2] {
    [
        hosted_action(
            infraternal_plugin_api::KEYS_LIST,
            &["keys", "list"],
            JsonSchema::object(
                [(
                    "after".to_owned(),
                    JsonSchema::integer("Cursor from the previous page."),
                )],
                [],
            ),
        ),
        hosted_action(
            infraternal_plugin_api::KEYS_REVOKE,
            &["keys", "revoke"],
            JsonSchema::object(
                [
                    (
                        "id".to_owned(),
                        JsonSchema::string("ID from infraternal keys list."),
                    ),
                    (
                        "yes".to_owned(),
                        JsonSchema::boolean("Confirm the named revocation for scripts."),
                    ),
                    (
                        "dry_run".to_owned(),
                        JsonSchema::boolean("Review the key name and effect without revoking it."),
                    ),
                ],
                ["id".to_owned()],
            ),
        )
        .with_cli_positionals(["id"]),
    ]
}

/// Accept the action's JSON selector or proposed change verbatim.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
fn access_request_schema() -> JsonSchema {
    JsonSchema::object(
        [(
            "request".to_owned(),
            JsonSchema::string("The access action input as JSON."),
        )],
        ["request".to_owned()],
    )
}

/// Describe commands that ask the browser to approve a People change.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
fn people_commands() -> Vec<ActionDefinition> {
    infraternal_plugin_api::PEOPLE_APPROVAL_ACTIONS
        .into_iter()
        .map(|(command, definition)| {
            let mut fields = vec![(
                "username".to_owned(),
                JsonSchema::string("The person's username."),
            )];
            let mut positionals = vec!["username"];
            if command == "role" {
                fields.push((
                    "role".to_owned(),
                    JsonSchema::string("The new role: admin or member."),
                ));
                positionals.push("role");
            }
            if command == "invite" {
                fields.push((
                    "admin".to_owned(),
                    JsonSchema::boolean("Invite as an Admin."),
                ));
            }
            let required: Vec<_> = positionals.iter().map(|name| (*name).to_owned()).collect();
            hosted_action(
                definition,
                &["people", command],
                JsonSchema::object(fields, required),
            )
            .with_cli_positionals(positionals)
        })
        .collect()
}

/// Read the browser admin window or show the link that approves a change through the owner's signed-in server.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
fn admin_window_commands() -> [ActionDefinition; 2] {
    let scope = Some(infraternal_sign_in::ADMIN_WINDOW_SCOPE);
    let read = infraternal_plugin_api::ADMIN_WINDOW_READ.with_api_access(scope, false);
    let set = infraternal_plugin_api::ADMIN_WINDOW_UPDATE.with_api_access(scope, true);
    [
        hosted_action(
            read,
            &["security", "admin-window"],
            JsonSchema::empty_object(),
        ),
        hosted_action(
            set,
            &["security", "admin-window", "set"],
            JsonSchema::object(
                [(
                    "minutes".to_owned(),
                    JsonSchema::integer("Whole minutes from 5 to 1440."),
                )],
                vec!["minutes".to_owned()],
            ),
        )
        .with_cli_positionals(["minutes"]),
    ]
}

/// Carry the original action metadata into the CLI tree; only syntax and transport are adapted.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
fn hosted_action(
    definition: infraternal_plugin_api::ActionDef,
    command: &[&str],
    inputs: JsonSchema,
) -> ActionDefinition {
    let target = match definition.target {
        infraternal_plugin_api::Target::Global | infraternal_plugin_api::Target::Node => {
            ActionTarget::Global
        }
        infraternal_plugin_api::Target::Host => ActionTarget::Host,
        infraternal_plugin_api::Target::Session => ActionTarget::Session,
    };
    let effect = match definition.effect {
        infraternal_plugin_api::Effect::Read => ActionEffect::Read,
        infraternal_plugin_api::Effect::Write => ActionEffect::Write,
        infraternal_plugin_api::Effect::Destructive => ActionEffect::Destructive,
    };
    let dry_run = match definition.dry_run {
        infraternal_plugin_api::DryRun::Unsupported => DryRun::Unsupported,
        infraternal_plugin_api::DryRun::Supported => DryRun::Supported,
        infraternal_plugin_api::DryRun::Required => DryRun::Required,
    };
    let permission = match definition.permission {
        infraternal_plugin_api::Permission::One(permission) => permission,
        infraternal_plugin_api::Permission::Any(permissions) => {
            permissions.first().copied().unwrap_or("")
        }
    };
    let output = hosted_data_schema(definition.id);
    let guidance = cli_guidance(definition.id);
    let mut action = ActionDefinition::new(
        command.iter().copied(),
        guidance.summary.unwrap_or(definition.summary),
        guidance.when_to_use,
        guidance
            .steps
            .unwrap_or(definition.instructions)
            .iter()
            .copied(),
        inputs,
        JsonSchema::command_result_with(output),
        ActionContract::new(target, effect, permission, dry_run),
    )
    .with_cli_handler(CliHandler::HostedAction);
    if let infraternal_plugin_api::Permission::Any(permissions) = definition.permission {
        action.contract.permission = ActionPermission::Any {
            any: permissions
                .iter()
                .map(|permission| (*permission).to_owned())
                .collect(),
        };
    }
    action.safety.destructive = effect == ActionEffect::Destructive;
    // "Review a dry run first" only helps when this command has --dry-run. People
    // changes are reviewed on the passkey approval page instead, which their steps say.
    action.safety.dry_run_first =
        dry_run == DryRun::Required && action.input_schema.properties.contains_key("dry_run");
    action.hosted = Some(definition);
    action
}

/// The `data` a server action returns, for the skill's "Outputs and JSON shape" (#794).
///
/// Lists describe their fields so an AI tool knows what to read; other actions stay an open
/// object. Nothing is required and unknown fields are allowed: the server may add fields.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
fn hosted_data_schema(id: &str) -> JsonSchema {
    let open = |mut schema: JsonSchema| {
        schema.additional_properties = Some(true);
        schema
    };
    let field = |name: &str, schema: JsonSchema| (name.to_owned(), schema);
    let data = match id {
        "remote.host.list" => JsonSchema::object(
            [
                field(
                    "hosts",
                    JsonSchema::array(
                        open(JsonSchema::object(
                            [
                                field(
                                    "id",
                                    JsonSchema::string(
                                        "The host's ID; `hosts remove` also takes its name.",
                                    ),
                                ),
                                field("name", JsonSchema::string("The host's name.")),
                                field(
                                    "user",
                                    JsonSchema::string(
                                        "The account the infraternal agent runs as.",
                                    ),
                                ),
                                field("os", JsonSchema::string("The host's operating system.")),
                                field(
                                    "online",
                                    JsonSchema::boolean("Its infraternal agent is connected now."),
                                ),
                                field(
                                    "mode",
                                    JsonSchema::string(
                                        "rootless (user install) or rootful (root install).",
                                    ),
                                ),
                                field(
                                    "device",
                                    JsonSchema::boolean(
                                        "A phone or other device without a terminal.",
                                    ),
                                ),
                                field(
                                    "added_at",
                                    JsonSchema::integer("When it joined, in Unix seconds."),
                                ),
                                field(
                                    "last_seen",
                                    JsonSchema::integer(
                                        "When it was last connected, in Unix seconds.",
                                    ),
                                ),
                                field(
                                    "state",
                                    JsonSchema::string("Pending cleanup after removal, if any."),
                                ),
                            ],
                            [],
                        )),
                        "Every host on the server, offline ones included.",
                    ),
                ),
                field(
                    "next",
                    JsonSchema::any("Cursor for the next page, or null when the list is complete."),
                ),
            ],
            [],
        ),
        "people.list" => JsonSchema::object(
            [
                field("caller", JsonSchema::string("Your own account ID.")),
                field(
                    "people",
                    JsonSchema::array(
                        open(JsonSchema::object(
                            [
                                field("id", JsonSchema::string("Account ID.")),
                                field("username", JsonSchema::string("Username.")),
                                field("display_name", JsonSchema::string("Display name.")),
                                field("owner", JsonSchema::boolean("The server's owner.")),
                                field("admin", JsonSchema::boolean("An admin.")),
                                field(
                                    "ca_pending",
                                    JsonSchema::boolean(
                                        "Their copy of the CA key is still pending.",
                                    ),
                                ),
                            ],
                            [],
                        )),
                        "People with an account.",
                    ),
                ),
                field(
                    "invites",
                    JsonSchema::array(
                        open(JsonSchema::object(
                            [
                                field("username", JsonSchema::string("Invited username.")),
                                field("admin", JsonSchema::boolean("Invited as an admin.")),
                                field(
                                    "expires",
                                    JsonSchema::integer("When the invite ends, in Unix seconds."),
                                ),
                            ],
                            [],
                        )),
                        "Invites nobody has accepted yet.",
                    ),
                ),
                field(
                    "max",
                    JsonSchema::integer("How many people the server has room for."),
                ),
            ],
            [],
        ),
        "security.admin-window.read" | "security.admin-window.update" => JsonSchema::object(
            [field(
                "admin_window_minutes",
                JsonSchema::integer(
                    "Minutes a browser keeps admin rights after a passkey sign-in.",
                ),
            )],
            [],
        ),
        "keys.list" => JsonSchema::object(
            [
                field(
                    "keys",
                    JsonSchema::array(
                        open(JsonSchema::object(
                            [
                                field("id", JsonSchema::string("Key ID, for `keys revoke`.")),
                                field(
                                    "device",
                                    JsonSchema::string("The device name the key was approved for."),
                                ),
                                field(
                                    "scopes",
                                    JsonSchema::array(
                                        JsonSchema::string("Scope."),
                                        "What the key may do.",
                                    ),
                                ),
                                field(
                                    "expires_at",
                                    JsonSchema::integer("When the key ends, in Unix seconds."),
                                ),
                            ],
                            [],
                        )),
                        "Your API keys.",
                    ),
                ),
                field(
                    "next_cursor",
                    JsonSchema::any("Cursor for `--after`, when there are more keys."),
                ),
            ],
            [],
        ),
        _ => JsonSchema::empty_object(),
    };
    open(data)
}

/// The terminal wording of one server action: when to use it and its steps.
///
/// The shared action text is written for the API and the app: it names JSON fields such as
/// `dry_run` and `review_token`. The CLI has flags for those and handles the token itself,
/// so a command that needs other words gets them here. The app and the API keep the shared
/// text (the skill's "Server action" section still shows it).
#[cfg(all(feature = "remote", feature = "plugin-server"))]
struct CliGuidance {
    /// A summary for the terminal, when the shared one describes the app.
    summary: Option<&'static str>,
    /// One line on when to reach for the command.
    when_to_use: &'static str,
    /// Steps for the terminal, when the shared ones name API fields.
    steps: Option<&'static [&'static str]>,
}

/// Look up the terminal wording for a server action by its ID.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
fn cli_guidance(id: &str) -> CliGuidance {
    let guidance = |when_to_use| CliGuidance {
        summary: None,
        when_to_use,
        steps: None,
    };
    match id {
        "remote.host.list" => CliGuidance {
            steps: Some(&[
                "Sign in to the server once with `infraternal sign-in`.",
                "Read each host's name, user, system and whether it is online now.",
                "Use a host's name or ID with `infraternal hosts remove` or `infraternal hosts forget`.",
            ]),
            ..guidance("Use this to see every host on your server, offline ones included.")
        },
        "ssh.start" => CliGuidance {
            summary: Some("Install the infraternal agent on a machine over SSH."),
            steps: Some(&[
                "Give the machine's SSH address as user@host[:port]. This machine connects to it with your SSH setup.",
                "The infraternal agent runs as that user. Add --root to install it as root instead.",
                "Follow the progress until the host joins your server.",
            ]),
            ..guidance("Use this to add a machine you can reach over SSH to your server.")
        },
        "remote.host.remove" => CliGuidance {
            steps: Some(&[
                "Name the host by its name or ID from `infraternal hosts list`.",
                "Run with --dry-run first to see what will be removed.",
                "Run it again without --dry-run, confirm, and approve the removal with your passkey. Add --yes in a script to skip the terminal question.",
                "The infraternal agent, its service and its data are removed from the host.",
                "If the host cannot be reached, its access is still revoked and the cleanup left to do is listed.",
            ]),
            ..guidance("Use this when a machine should no longer belong to your server.")
        },
        "remote.host.forget" => CliGuidance {
            steps: Some(&[
                "Name the host by its name or ID from `infraternal hosts list`. Only a removed host whose cleanup is still pending can be forgotten.",
                "Run with --dry-run first, then again without it to forget the host. Add --yes in a script.",
                "Forgetting removes the list entry and the pending cleanup and keeps the audit record. It never touches the machine.",
            ]),
            ..guidance(
                "Use this for a removed host whose cleanup can never finish, such as a machine that no longer exists.",
            )
        },
        "sessions.list" => {
            guidance("Use this to see the terminal sessions you have open on the server.")
        }
        "people.list" => guidance(
            "Use this to see who is on your server, their roles and the open invites. Needs the owner or an admin.",
        ),
        "people.invite.request" => {
            guidance("Use this to invite one person by username. You get a link to send them.")
        }
        "people.role.request" => guidance("Use this to make a person an admin or a member."),
        "people.cancel.request" => {
            guidance("Use this to withdraw an invite nobody has accepted yet.")
        }
        "people.remove.request" => CliGuidance {
            steps: Some(&[
                "Open the approval link. It shows who will be removed; confirm with your passkey.",
                "Nothing changes until you approve.",
            ]),
            ..guidance("Use this to remove a person and their access from your server.")
        },
        // The shared read reuses the People list's steps; give it its own.
        "security.admin-window.read" => CliGuidance {
            steps: Some(&[
                "Read how many minutes a browser keeps admin rights after its last passkey sign-in.",
                "Change it with `infraternal security admin-window set <minutes>`.",
            ]),
            ..guidance(
                "Use this to see how long a browser keeps admin rights after a passkey sign-in.",
            )
        },
        "security.admin-window.update" => guidance(
            "Use this to change how long a browser keeps admin rights after a passkey sign-in.",
        ),
        "keys.list" => guidance(
            "Use this to see which devices hold an API key for your account, what each may do and when it ends.",
        ),
        "keys.revoke" => CliGuidance {
            steps: Some(&[
                "Choose the key's ID from `infraternal keys list`.",
                "Run with --dry-run to see the key's name and what stops working.",
                "Run it again without --dry-run and confirm the name. Add --yes in a script.",
            ]),
            ..guidance("Use this to stop an API key from working, such as a lost laptop's.")
        },
        "mesh.rule.explain" => {
            guidance("Use this to read, in plain words, who an access rule lets reach what.")
        }
        "mesh.rule.preview" => guidance(
            "Use this before you change an access rule, to see which machines would gain or lose access.",
        ),
        "secrets.proxy.grant.request" => guidance(
            "Use this to ask for permission to use a credential proxy key from this account.",
        ),
        "secrets.proxy.grant.revoke" => {
            guidance("Use this to end a credential proxy grant before it expires.")
        }
        "secrets.proxy.mark" => {
            guidance("Use this to make a mesh node the credential proxy that holds your keys.")
        }
        "secrets.proxy.unmark" => {
            guidance("Use this to stop a mesh node being the credential proxy. Its grants end too.")
        }
        _ => guidance("Use this with a server this device has signed in to."),
    }
}

/// Describe the approved host-enrollment action and the result fields it returns.
fn up_action() -> ActionDefinition {
    let data = JsonSchema::object(
        [
            (
                "server".to_owned(),
                JsonSchema::string("The joined server."),
            ),
            (
                "hostname".to_owned(),
                JsonSchema::string("This host's name."),
            ),
            (
                "mode".to_owned(),
                JsonSchema::string("The installed service mode."),
            ),
            (
                "key_fingerprint".to_owned(),
                JsonSchema::string("The approved host key fingerprint."),
            ),
            (
                "machine_key".to_owned(),
                JsonSchema::string("The short form of the approved host key."),
            ),
            (
                "user_code".to_owned(),
                JsonSchema::string("The browser approval code."),
            ),
            (
                "approval_url".to_owned(),
                JsonSchema::string("The browser approval link."),
            ),
            (
                "service".to_owned(),
                JsonSchema::string("The installed service name."),
            ),
            (
                "status".to_owned(),
                JsonSchema::string("The observed service status."),
            ),
            (
                "path".to_owned(),
                JsonSchema::string("The installed command path."),
            ),
        ],
        [],
    );
    // Only builds with the host firewall code add its input below.
    #[cfg_attr(
        not(all(
            target_os = "linux",
            any(feature = "plugin-mesh", feature = "plugin-server")
        )),
        allow(unused_mut)
    )]
    let mut inputs = vec![(
        "server".to_owned(),
        JsonSchema::string("HTTPS origin of the server."),
    )];
    #[cfg(all(target_os = "linux", any(feature = "plugin-mesh", feature = "plugin-server")))]
    inputs.push((
        "host_firewall_allow".to_owned(),
        JsonSchema::array(
            JsonSchema::string("INTERFACE,SOURCE,tcp|udp,PORT; use * for any."),
            "Administrator input rules saved for a host policy that drops by default. A joined host only opens mesh input, so these take effect only if a server policy is added; `up` records the current SSH port automatically.",
        ),
    ));
    // Join links (#801 L1, join-link §7): every join of a Linux device or a Mac in system mode
    // is one (#876); these say how.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    inputs.extend([
        (
            "link".to_owned(),
            JsonSchema::boolean(
                "Join with a link shown on this terminal, approved on your own device. A device with no install always joins this way; on an installed device it joins the roster again, like --rejoin.",
            ),
        ),
        (
            "rejoin".to_owned(),
            JsonSchema::boolean(
                "Join the roster again, for a device that is already in one. Run it over SSH or at the console, never in a terminal the server relays.",
            ),
        ),
        (
            "abort".to_owned(),
            JsonSchema::boolean(
                "With --rejoin: stop re-joining and use the earlier roster again.",
            ),
        ),
        (
            "start-over".to_owned(),
            JsonSchema::boolean(
                "For a device that couldn't finish joining: clear what the earlier try left on this device, then join again as a new device with new keys.",
            ),
        ),
    ]);
    #[cfg(target_os = "macos")]
    inputs.push((
        "system".to_owned(),
        JsonSchema::boolean(
            "Install root mode: a system service that runs before anyone logs in. Without it a Mac joins in user mode, as the person running the command.",
        ),
    ));
    let action = ActionDefinition::new(
        ["up"],
        "Add this host to a server.",
        "Use this command on a Linux host or a Mac that should join an existing server.",
        [
            "Approve this host with a fresh passkey in the browser before the request expires.",
            "This command installs the system service with one sudo prompt.",
            "After approval, it enrolls this host over HTTPS and reports service status.",
            "On Linux, the system service opens mesh input before networking and blocks nothing else.",
        ],
        JsonSchema::object(inputs, ["server".to_owned()]),
        JsonSchema::command_result_with(data),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Write,
            "cli.up",
            DryRun::Unsupported,
        ),
    )
    .with_cli_handler(CliHandler::Up)
    .with_cli_positionals(["server"])
    .with_example(
        "up https://infra.example.org",
        "Add this host to the server.",
    );
    #[cfg(all(
        target_os = "linux",
        any(feature = "plugin-mesh", feature = "plugin-server")
    ))]
    let action = action.with_example(
        "up https://infra.example.org --host-firewall-allow wt0,10.69.69.0/24,tcp,22",
        "Keep another SSH path after the host firewall is installed.",
    );
    #[cfg(target_os = "linux")]
    let action = action.with_example(
        "up https://infra.example.org --rejoin",
        "Join the roster again from a device that is already installed.",
    );
    #[cfg(target_os = "macos")]
    let action = action
        .with_example(
            "up https://infra.example.org --system",
            "Add a Mac that has no logged-in user, as a root system service.",
        )
        .with_example(
            "up https://infra.example.org --system --rejoin",
            "Join the roster again from a Mac that is already installed in system mode.",
        );
    #[cfg(not(machine_up))]
    let action = action.not_available_yet();
    action
}

/// Describe `uninstall` with its scope (#1126, D552): `--agent`, `--server` or `--all`, the
/// removal preview and the explicit opt-in used by scripts. With no scope it lists what is
/// installed and exits non-zero. `server uninstall` is gone (D548).
#[cfg(machine_up)]
fn uninstall_action() -> ActionDefinition {
    let lines = |description| {
        JsonSchema::array(
            JsonSchema::string("A line of uninstall output."),
            description,
        )
    };
    let data = JsonSchema::object(
        [
            (
                "system".to_owned(),
                JsonSchema::boolean("The plan targets the system installation."),
            ),
            (
                "remove".to_owned(),
                lines("Files and resources named in the removal plan."),
            ),
            (
                "notes".to_owned(),
                lines("Other removal details, including any shell setup the installer printed."),
            ),
            (
                "keep_state".to_owned(),
                JsonSchema::boolean("The plan preserves the enrollment."),
            ),
            (
                "administrator_required".to_owned(),
                JsonSchema::boolean("Applying the plan requires administrator privileges."),
            ),
            (
                "host_id".to_owned(),
                JsonSchema::string("Host ID named in the local installation receipt."),
            ),
            (
                "saved_state".to_owned(),
                JsonSchema::string("Path of the saved enrollment directory when requested."),
            ),
            (
                "server_retired".to_owned(),
                JsonSchema::boolean("The server confirmed retirement of the host."),
            ),
            (
                "remaining".to_owned(),
                lines("Resources left in place because they did not belong to this install."),
            ),
            (
                "sign_in_keys".to_owned(),
                JsonSchema::object(
                    [
                        (
                            "path".to_owned(),
                            JsonSchema::string("The file that holds this account's sign-in keys."),
                        ),
                        (
                            "servers".to_owned(),
                            JsonSchema::array(
                                JsonSchema::string("A server origin."),
                                "Servers this account holds a sign-in key for.",
                            ),
                        ),
                        (
                            "removed".to_owned(),
                            JsonSchema::boolean(
                                "The file was deleted. Each server still lists its key until it is revoked there.",
                            ),
                        ),
                    ],
                    [],
                ),
            ),
            (
                "dry_run".to_owned(),
                JsonSchema::boolean("uninstall --server and --all: whether nothing was changed."),
            ),
            (
                "removed".to_owned(),
                lines("uninstall --server: what was removed, or would be."),
            ),
            (
                "kept".to_owned(),
                lines("uninstall --server: what was found and left in place, and why."),
            ),
            (
                "server".to_owned(),
                server_step("uninstall --all: the server step."),
            ),
            (
                "agent".to_owned(),
                JsonSchema::any(
                    "uninstall --all: the infraternal agent step, with the fields of uninstall --agent.",
                ),
            ),
            (
                "installed".to_owned(),
                JsonSchema::object(
                    [
                        (
                            "server".to_owned(),
                            JsonSchema::boolean(
                                "A server set up with server init --system is recorded.",
                            ),
                        ),
                        (
                            "user_server".to_owned(),
                            JsonSchema::boolean(
                                "A per-user server runs for this account; uninstall --server doesn't remove it.",
                            ),
                        ),
                        (
                            "agent_system".to_owned(),
                            JsonSchema::boolean(
                                "The infraternal agent's system service is installed.",
                            ),
                        ),
                        (
                            "agent_user".to_owned(),
                            JsonSchema::boolean(
                                "This account's own infraternal agent service is installed.",
                            ),
                        ),
                    ],
                    [],
                ),
            ),
            (
                "commands".to_owned(),
                lines("uninstall with no scope: the exact command for each choice found here."),
            ),
        ],
        [],
    );
    ActionDefinition::new(
        ["uninstall"],
        "Remove the infraternal agent, the server, or both.",
        "Choose what to remove with --agent, --server or --all; with none, uninstall lists what is installed here and the command for each, changes nothing and exits non-zero.",
        [
            "--agent removes the infraternal agent: its service, files and network resources. Add --system for the system service in a script, and --keep-state to save the enrollment and keep your sign-in keys.",
            "--server, as root, removes only what server init --system recorded in /var/lib/infraternal/server-install.json and is still init's: its unit files, the server's host firewall role, and the infraternal command's copy and link unless an infraternal agent still uses them. The server's data, releases and service accounts stay.",
            "--all, as root, removes the infraternal agent's system service first, while the server can still confirm it, then the server, the command copy included.",
            "Run it with --dry-run first to see what would go; that changes nothing.",
            "Confirm at the terminal by typing Remove, or pass --yes in a script.",
        ],
        JsonSchema::object(
            [
                (
                    "agent".to_owned(),
                    JsonSchema::boolean("Remove the infraternal agent installed on this device."),
                ),
                (
                    "server".to_owned(),
                    JsonSchema::boolean("Remove what server init --system made, as its record names it."),
                ),
                (
                    "all".to_owned(),
                    JsonSchema::boolean("Remove the infraternal agent's system service, then the server."),
                ),
                (
                    "system".to_owned(),
                    JsonSchema::boolean("With --agent: select the system installation."),
                ),
                (
                    "keep_state".to_owned(),
                    JsonSchema::boolean(
                        "Save the private enrollment in a separate directory and keep the sign-in keys.",
                    ),
                ),
                (
                    "dry_run".to_owned(),
                    JsonSchema::boolean("Show the uninstall plan without removing anything."),
                ),
                (
                    "yes".to_owned(),
                    JsonSchema::boolean("Confirm removal without an interactive prompt."),
                ),
            ],
            [],
        ),
        JsonSchema::command_result_with(data),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Destructive,
            "cli.uninstall",
            DryRun::Required,
        ),
    )
    .with_cli_handler(CliHandler::Uninstall)
    .with_safety(infraternal_plugin_api::SafetyNotes {
        destructive: true,
        dry_run_first: true,
        notes: vec![
            "Without --dry-run, --server and --all stop and disable the server's units and remove the server's host firewall role, which can open input when no infraternal agent policy remains."
                .to_owned(),
        ],
    })
    .with_example("uninstall", "List what is installed here, changing nothing.")
    .with_example("uninstall --agent --dry-run", "Show what removing the infraternal agent would remove.")
    .with_example("uninstall --server --dry-run", "Show what removing the server would remove.")
}

/// The JSON one `uninstall --server` step reports inside `uninstall --all`'s result.
#[cfg(machine_up)]
fn server_step(description: &str) -> JsonSchema {
    let lines = |description: &str| {
        JsonSchema::array(
            JsonSchema::string("A line of uninstall output."),
            description,
        )
    };
    JsonSchema::object(
        [
            (
                "dry_run".to_owned(),
                JsonSchema::boolean("Whether nothing was changed."),
            ),
            (
                "removed".to_owned(),
                lines("What was removed, or would be."),
            ),
            (
                "kept".to_owned(),
                lines("What was found and left in place, and why."),
            ),
        ],
        [
            "dry_run".to_owned(),
            "removed".to_owned(),
            "kept".to_owned(),
        ],
    )
    .with_description(description)
}

/// `infraternal permissions`: the macOS permissions this Mac's install uses, and on a terminal a
/// guide through each one that is off (D238, #580). Only a Mac build has it (D299).
#[cfg(any(test, all(machine_up, target_os = "macos")))]
fn permissions_action() -> ActionDefinition {
    let state =
        || JsonSchema::string("allowed, off or unknown, as the process that uses it reports.");
    let data = JsonSchema::object(
        [
            (
                "local_network".to_owned(),
                JsonSchema::string(
                    "allowed, off, no_local_network (this Mac has no local network right now) or unknown, as the infraternal agent reports.",
                ),
            ),
            ("screen_recording".to_owned(), state()),
            ("accessibility".to_owned(), state()),
            (
                "screen_sharing_installed".to_owned(),
                JsonSchema::boolean("This install includes the screen sharing capture app."),
            ),
        ],
        [],
    );
    ActionDefinition::new(
        ["permissions"],
        "Check the macOS permissions infraternal uses.",
        "Use this on a Mac to see whether Local Network, Screen Recording and Accessibility are on. On a terminal it explains each one that is off, opens its System Settings pane and waits for it. It exits 5 while one is off or unconfirmed.",
        [
            "Run it as the person who ran infraternal up.",
            "On a terminal, follow each step; with --json or a pipe it only reports.",
        ],
        JsonSchema::empty_object(),
        JsonSchema::command_result_with(data),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Read,
            "cli.permissions",
            DryRun::Unsupported,
        ),
    )
    .with_cli_handler(CliHandler::Permissions)
    .with_example("permissions", "Check and set up this Mac's permissions.")
}

/// Describes the `up` action for a system install on this host.
#[cfg(machine_up)]
fn up_system_action() -> ActionDefinition {
    ActionDefinition::new(
        ["__up-system"],
        "Run the elevated half of a host join.",
        "Use this internal command only when infraternal starts system enrollment through sudo.",
        ["Keep the server origin public and pass enrollment secrets only through memory or private input."],
        JsonSchema::object(
            [("server".to_owned(), JsonSchema::string("HTTPS origin of the server."))],
            ["server".to_owned()],
        ),
        JsonSchema::command_result(),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Write,
            "cli.up",
            DryRun::Unsupported,
        ),
    )
    .with_cli_handler(CliHandler::UpSystem)
    .with_cli_positionals(["server"])
    .hidden()
}

/// Register skill discovery and the optional command path whose instructions it prints.
fn skill_action() -> ActionDefinition {
    ActionDefinition::new(
        ["skill"],
        "List the commands, or print one as instructions for an AI agent.",
        "Use this to give an AI agent the exact contract of a command: what it does, its options and its JSON output.",
        [
            "Run `infraternal skill` to list the commands you can use.",
            "Add a command, such as `infraternal skill mesh peers`, to print its instructions.",
            "Add --write DIR to save one Markdown file per command.",
        ],
        skill_input_schema(),
        JsonSchema::command_result_with(skill_output_data_schema()),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Read,
            "cli.skill",
            DryRun::Unsupported,
        ),
    )
    .with_cli_handler(CliHandler::Skill)
    .with_cli_positionals(["command"])
    .with_example("skill status", "Print the generated skill for status.")
}

/// D244 diagnostics use the same hidden-action parsing and compile-out path as the shim.
#[cfg(feature = "remote")]
fn key_memory_check_action() -> ActionDefinition {
    ActionDefinition::new(
        ["__key-memory-check"],
        "Check the compiled provider’s key memory without creating or importing keys.",
        "Use this hidden diagnostic to verify the shipping provider’s page protection.",
        [
            "Run under an 8 MiB memlock limit.",
            "Require initialization=1 for locked pages and dump exclusion.",
        ],
        JsonSchema::object([], []),
        JsonSchema::command_result(),
        ActionContract::new(
            ActionTarget::Global,
            ActionEffect::Read,
            "cli.internal.key-memory-check",
            DryRun::Unsupported,
        ),
    )
    .hidden()
    .with_cli_handler(CliHandler::KeyMemoryCheck)
}

/// The hidden `__shim` action: the private invocation a launcher uses to start one session shim.
fn session_shim_action() -> ActionDefinition {
    ActionDefinition::new(
        ["__shim"],
        "Run the internal session shim.",
        "Use this hidden command only when a host process starts a private session shim.",
        [
            "Connect the shim to the requested session identifier and user.",
            "Use the optional terminal dimensions, state directory and replay capacity when supplied.",
        ],
        JsonSchema::object(
            [
                #[cfg(feature = "process-per-user")]
                ("host_sessions".to_owned(), JsonSchema::integer("Research-only count of sessions in one existing person login; 1–1000.")),
                #[cfg(feature = "process-per-user")]
                ("host_accounting".to_owned(), JsonSchema::string("Research-only new private file for numeric session ownership receipts on SIGUSR2; no timer or terminal content.")),
                (
                    "session".to_owned(),
                    JsonSchema::string("Validated session identifier."),
                ),
                (
                    "uid".to_owned(),
                    JsonSchema::integer("Effective user identifier."),
                ),
                (
                    "cols".to_owned(),
                    JsonSchema::integer("PTY column count; defaults to 80."),
                ),
                (
                    "rows".to_owned(),
                    JsonSchema::integer("PTY row count; defaults to 24."),
                ),
                (
                    "state".to_owned(),
                    JsonSchema::string("Private session state directory."),
                ),
                #[cfg(feature = "plugin-agent")]
                ("controller_uid".to_owned(), JsonSchema::integer("Authenticated local login controller uid; defaults to root.")),
                #[cfg(feature = "plugin-agent")]
                ("login_worker_proc".to_owned(), JsonSchema::string("Pinned authenticated login process directory.")),
                #[cfg(feature = "plugin-agent")]
                ("login_worker_pid".to_owned(), JsonSchema::integer("Authenticated host login worker PID.")),
                #[cfg(feature = "plugin-agent")]
                ("login_worker_parent".to_owned(), JsonSchema::integer("Authenticated original host login parent PID.")),
                #[cfg(feature = "plugin-agent")]
                ("login_cgroup".to_owned(), JsonSchema::string("Verified host login cgroup membership file.")),
                #[cfg(feature = "plugin-agent")]
                ("login_ready_fd".to_owned(), JsonSchema::integer("Internal shell-start confirmation descriptor.")),
                #[cfg(feature = "plugin-agent")]
                ("login_listen_fd".to_owned(), JsonSchema::integer("Internal root-created login socket descriptor.")),
                #[cfg(feature = "plugin-agent")]
                ("login_master_fd".to_owned(), JsonSchema::integer("Internal prestarted terminal master descriptor.")),
                #[cfg(feature = "plugin-agent")]
                ("login_lease_fd".to_owned(), JsonSchema::integer("Internal authenticated terminal lease descriptor.")),
                #[cfg(feature = "plugin-agent")]
                ("login_socket".to_owned(), JsonSchema::string("Private host login path socket.")),
                #[cfg(feature = "plugin-agent")]
                ("login_worker".to_owned(), JsonSchema::boolean("Serve an account login session.")),
                #[cfg(feature = "plugin-agent")]
                ("login_proxy".to_owned(), JsonSchema::boolean("Pass one terminal to its login session.")),
                (
                    "detach".to_owned(),
                    JsonSchema::boolean("Detach from the parent process."),
                ),
                ("retain_output".to_owned(), JsonSchema::boolean("Keep automation output until the bounded exit deadline.")),
                ("command_stdin".to_owned(), JsonSchema::boolean("Read literal program arguments from a private pipe.")),
                ("readiness".to_owned(), JsonSchema::boolean("Private fixed-command readiness probe; never reads login startup.")),
                ("lifeline_fd".to_owned(), JsonSchema::integer("Internal launch lifeline descriptor, an inherited pipe held for the shim's whole life.")),
                ("exit_retention_ms".to_owned(), JsonSchema::integer("Exited session retention in milliseconds, clamped to the production ceiling.")),
                (
                    "ring_capacity".to_owned(),
                    JsonSchema::integer("Replay ring capacity; defaults to 8388608 bytes."),
                ),
            ],
            ["session".to_owned(), "uid".to_owned()],
        ),
        JsonSchema::command_result(),
        ActionContract::new(
            ActionTarget::Session,
            ActionEffect::Write,
            "cli.internal.session-shim",
            DryRun::Unsupported,
        ),
    )
    .hidden()
    .with_cli_handler(CliHandler::SessionShim)
}

#[cfg(test)]
mod internal_selection_tests {
    //! Private process launches must not allocate unrelated operator metadata.
    #[test]
    fn hidden_shim_materializes_only_its_declared_action() {
        let registry = super::registry_for(Some("__shim")).expect("shim registry");
        let plugins: Vec<_> = registry.plugins().collect();
        assert_eq!(plugins.len(), 1);
        assert_eq!(plugins[0].actions.len(), 1);
        assert_eq!(plugins[0].actions[0].command, ["__shim"]);
    }
}

fn skill_input_schema() -> JsonSchema {
    JsonSchema::object(
        [
            (
                "command".to_owned(),
                JsonSchema::array(
                    JsonSchema::string("Command path part."),
                    "The command to print, such as `status` or `mesh peers`.",
                ),
            ),
            (
                "write".to_owned(),
                JsonSchema::string("Folder to save one skill file per command in."),
            ),
        ],
        std::iter::empty(),
    )
}

fn skill_output_data_schema() -> JsonSchema {
    let skill_command_row = JsonSchema::object(
        [
            (
                "command".to_owned(),
                JsonSchema::string("Registered command path."),
            ),
            (
                "description".to_owned(),
                JsonSchema::string("Short command description."),
            ),
        ],
        ["command".to_owned(), "description".to_owned()],
    );
    JsonSchema::object(
        [
            (
                "commands".to_owned(),
                JsonSchema::array(skill_command_row, "Visible registered commands."),
            ),
            (
                "skill".to_owned(),
                JsonSchema::string("Generated Markdown skill, empty when not requested."),
            ),
            (
                "files".to_owned(),
                JsonSchema::array(
                    JsonSchema::string("Written skill filename."),
                    "Written skill files.",
                ),
            ),
        ],
        [
            "commands".to_owned(),
            "skill".to_owned(),
            "files".to_owned(),
        ],
    )
}

#[cfg(test)]
mod tests {
    //! Verifies every enabled public action has complete, collision-free metadata.

    use super::registry;
    use infraternal_plugin_api::CliHandler;

    #[test]
    fn every_registered_action_has_description_and_step_by_step_guidance() {
        let registry = registry().expect("built-in plugin metadata is valid");
        let actions = registry.actions().collect::<Vec<_>>();
        assert!(!actions.is_empty());
        for registered in actions {
            assert_ne!(registered.action.description.trim(), "");
            assert_ne!(registered.action.when_to_use.trim(), "");
            assert_ne!(registered.action.instructions, [] as [String; 0]);
            assert!(
                registered
                    .action
                    .instructions
                    .iter()
                    .all(|instruction| !instruction.trim().is_empty())
            );
        }
    }

    #[test]
    fn sign_in_output_schema_covers_pending_and_completed_data() {
        let schema = &super::sign_in_action().output_schema;
        let data = schema
            .properties
            .get("data")
            .expect("command result data schema");

        for field in [
            "server",
            "device",
            "scopes",
            "stored",
            "user_code",
            "verification_url",
            "expires_in_seconds",
        ] {
            assert!(data.properties.contains_key(field), "missing {field}");
            assert!(
                !data.required.iter().any(|required| required == field),
                "{field} is state-dependent and must remain optional"
            );
        }
    }

    #[test]
    fn hidden_session_shim_is_registered_to_its_runtime_handler() {
        let registry = registry().expect("built-in plugin metadata is valid");
        let action = registry
            .find(&["__shim"])
            .expect("internal shim action is registered");
        assert!(!action.action.visible);
        assert_eq!(action.action.cli_handler, CliHandler::SessionShim);
    }

    #[cfg(all(feature = "ssh", feature = "remote"))]
    #[test]
    fn hidden_ssh_session_bridge_is_registered_to_its_runtime_handler() {
        let registry = registry().expect("built-in plugin metadata is valid");
        let action = registry
            .find(&["__ssh-session"])
            .expect("internal SSH session action is registered");
        assert!(!action.action.visible);
        assert_eq!(action.action.cli_handler, CliHandler::SshSession);
        assert_eq!(action.action.input_schema.required, ["state".to_owned()]);
        assert!(
            action
                .action
                .input_schema
                .properties
                .contains_key("session")
        );
    }

    #[cfg(feature = "plugin-mesh")]
    #[test]
    fn registered_actions_include_plugin_permission_contract_fields() {
        let registry = registry().expect("built-in plugin metadata is valid");
        let action = registry
            .find(&["mesh", "up"])
            .expect("mesh action is registered");
        let value = serde_json::to_value(action.action).expect("serialize action definition");

        for field in ["target", "effect", "permission", "dry_run"] {
            assert!(
                value.get(field).is_some(),
                "registered action is missing the `{field}` field required by the plugin contract: {value}"
            );
        }
    }

    #[cfg(not(feature = "plugin-mesh"))]
    #[test]
    fn compiled_out_mesh_has_no_registered_commands() {
        let registry = registry().expect("built-in plugin metadata is valid");
        assert!(registry.find(&["mesh", "up"]).is_none());
    }

    #[cfg(feature = "plugin-mesh")]
    #[test]
    fn enabled_mesh_plugin_registers_its_component_commands() {
        let registry = registry().expect("built-in plugin metadata is valid");
        assert!(registry.find(&["mesh", "up"]).is_some());
    }

    #[cfg(all(
        not(feature = "plugin-agent"),
        not(feature = "plugin-backup"),
        not(feature = "plugin-mesh"),
        not(feature = "plugin-proxy"),
        not(feature = "plugin-relay"),
        not(feature = "plugin-secrets"),
        not(feature = "plugin-server"),
        not(feature = "plugin-ssh")
    ))]
    /// Verifies that building with `--no-default-features` compiles out every optional plugin command.
    #[test]
    fn no_default_plugins_register_no_component_commands() {
        let registry = registry().expect("core CLI metadata is valid");
        for command in [
            ["agent", "up"],
            ["backup", "up"],
            ["secrets", "status"],
            ["mesh", "up"],
            ["relay", "up"],
            ["server", "init"],
            ["ssh", "up"],
        ] {
            assert!(
                registry.find(&command).is_none(),
                "{command:?} is compiled out"
            );
        }
    }

    #[cfg(not(feature = "plugin-server"))]
    #[test]
    fn server_only_dependencies_are_removed_with_server_plugin() {
        let manifest = include_str!("../../Cargo.toml");
        let dependencies = manifest
            .split("[dependencies]")
            .nth(1)
            .expect("normal dependency section")
            .split("[features]")
            .next()
            .expect("feature section boundary");
        let server_feature = manifest
            .lines()
            .find(|line| line.starts_with("plugin-server ="))
            .expect("server feature declaration");

        for dependency in ["sqlx", "tokio"] {
            let declaration = dependencies
                .lines()
                .map(str::trim)
                .find(|line| line.starts_with(&format!("{dependency}.")));
            let Some(declaration) = declaration else {
                continue;
            };
            assert!(
                declaration.contains("optional = true")
                    && server_feature.contains(&format!("dep:{dependency}")),
                "{dependency} remains available without the server plugin: {declaration}"
            );
        }
    }

    #[cfg(feature = "plugin-agent")]
    /// With the infraternal agent compiled in, the shim accepts every host
    /// login flag, including the root-created socket descriptor.
    #[test]
    fn enabled_agent_registers_host_login_shim_flags() {
        let registry = registry().expect("enabled agent metadata");
        let action = registry.find(&["__shim"]).expect("shim metadata");
        for flag in [
            "controller_uid",
            "login_worker_proc",
            "login_worker_pid",
            "login_worker_parent",
            "login_cgroup",
            "login_ready_fd",
            "login_listen_fd",
            "login_master_fd",
            "login_lease_fd",
            "login_socket",
            "login_worker",
            "login_proxy",
        ] {
            assert!(
                action.action.input_schema.properties.contains_key(flag),
                "enabled host login flag missing: {flag}"
            );
        }
    }

    #[cfg(not(feature = "plugin-agent"))]
    /// Without the infraternal agent, none of the host login flags exist.
    #[test]
    fn compiled_out_agent_removes_host_login_shim_flags() {
        let registry = registry().expect("core metadata");
        let action = registry
            .find(&["__shim"])
            .expect("legacy shim remains available");
        for flag in [
            "controller_uid",
            "login_worker_proc",
            "login_worker_pid",
            "login_worker_parent",
            "login_cgroup",
            "login_ready_fd",
            "login_listen_fd",
            "login_master_fd",
            "login_lease_fd",
            "login_socket",
            "login_worker",
            "login_proxy",
        ] {
            assert!(
                !action.action.input_schema.properties.contains_key(flag),
                "compiled-out host login flag remains registered: {flag}"
            );
        }
        assert!(
            action
                .action
                .input_schema
                .properties
                .contains_key("session")
        );
        assert!(action.action.input_schema.properties.contains_key("uid"));
    }

    #[cfg(not(feature = "plugin-agent"))]
    #[test]
    fn agent_session_integration_target_is_gated_by_agent_plugin() {
        let integration_test = include_str!("../../tests/agent_sessions.rs");
        assert!(
            integration_test
                .lines()
                .any(|line| line.trim() == "#![cfg(feature = \"plugin-agent\")]")
        );
    }
}

#[cfg(all(
    test,
    feature = "placeholders",
    feature = "plugin-mesh",
    feature = "plugin-host-facts"
))]
mod hosted_tests {
    //! Ensures every production descriptor is discoverable with its original authority.
    use super::registry;
    use infraternal_plugin_api::{ActionEffect, ActionTarget, CliDryRun as DryRun, Permission};

    /// Every Mesh and host-facts server action is registered once with its own authority, and
    /// its generated skill names the action and the API's input and output schemas (#794).
    #[test]
    fn production_descriptors_share_cli_registry_and_skills() {
        let registry = registry().expect("valid combined registry");
        for descriptor in [
            &infraternal_plugin_mesh::descriptor::DESCRIPTOR,
            &infraternal_plugin_host_facts::DESCRIPTOR,
        ] {
            for source in descriptor.actions {
                let path = source.id.split('.').collect::<Vec<_>>();
                let action = registry
                    .find(&path)
                    .expect("hosted action is registered")
                    .action;
                assert_eq!(action.hosted, Some(*source));
                let contract = serde_json::to_value(&action.contract).expect("authority contract");
                match source.permission {
                    Permission::One(permission) => assert_eq!(contract["permission"], permission),
                    Permission::Any(permissions) => assert_eq!(
                        contract["permission"]["any"],
                        serde_json::to_value(permissions).expect("permission alternatives")
                    ),
                }
                assert_eq!(action.description, source.summary);
                let skill = crate::cli::skills::render_action(action).expect("generated skill");
                assert!(skill.contains(source.id));
                // The plain server action list names the API's input and output schemas (#794).
                assert!(
                    skill.contains(&format!("- Input schema: `{}`", source.input.0)),
                    "{skill}"
                );
                assert!(
                    skill.contains(&format!("- Output schema: `{}`", source.output.0)),
                    "{skill}"
                );
                if action.contract.effect == ActionEffect::Destructive {
                    assert_eq!(action.contract.dry_run, DryRun::Required);
                    assert!(action.safety.destructive);
                }
            }
        }
        assert_eq!(
            registry
                .find(&["host", "facts", "read"])
                .expect("facts")
                .action
                .contract
                .target,
            ActionTarget::Host
        );
    }
    /// Creating or widening access belongs to the signed-in browser [D333, D375 A4] (#733). The
    /// CLI lists the Mesh actions but has no key scope to run these with, and does not offer the
    /// login access actions at all.
    #[test]
    fn cli_cannot_widen_access() {
        let registry = registry().expect("valid combined registry");
        for id in [
            "mesh.grant.create",
            "mesh.grant.rename",
            "mesh.tag.member.add",
        ] {
            let path = id.split('.').collect::<Vec<_>>();
            let hosted = registry
                .find(&path)
                .expect("hosted action is registered")
                .action
                .hosted
                .expect("hosted descriptor");
            assert_eq!(hosted.api_scope, None, "{id}");
            assert!(!hosted.key_callable(), "{id}");
        }
        assert!(
            registry.actions().all(|registered| registered
                .action
                .hosted
                .is_none_or(|hosted| !hosted.id.starts_with("mesh-ssh."))),
            "no command changes login access"
        );
    }
}

#[cfg(all(test, feature = "plugin-agent", feature = "plugin-mesh"))]
mod factory_tests {
    //! Keeps daemon startup bounded without changing discovery or action handlers.
    use super::registry_for;
    use infraternal_plugin_api::CliHandler;

    #[test]
    fn plugin_command_materializes_only_its_owner_and_discovery_remains_complete() {
        let registry = registry_for(Some(infraternal_agent::cli::ID)).expect("agent registry");
        assert_eq!(
            registry
                .find(&["agent"])
                .expect("agent action")
                .action
                .cli_handler,
            CliHandler::EmbeddedAgent
        );
        assert!(registry.find(&["mesh", "list"]).is_none());
        let internal = registry_for(Some("__shim")).expect("internal registry");
        assert!(internal.find(&["__shim"]).is_some());
        assert!(internal.find(&["mesh", "list"]).is_none());
        for root in [None, Some("status"), Some("skill")] {
            let registry = registry_for(root).expect("discovery registry");
            assert_eq!(
                registry.find(&["mesh", "list"]).is_some(),
                cfg!(feature = "placeholders")
            );
        }
    }
}

/// The private prompt responder stays hidden and executes before any credential output is formatted.
#[cfg(feature = "ssh")]
fn ssh_askpass_action() -> ActionDefinition {
    ActionDefinition::new(
        ["__ssh-askpass"],
        "Answer a private SSH prompt.",
        "Used only by the owned OpenSSH bootstrap subprocess.",
        ["Write the requested credential to the inherited private pipe."],
        JsonSchema::empty_object(),
        JsonSchema::command_result(),
        ActionContract::new(
            ActionTarget::Host,
            ActionEffect::Read,
            "ssh.internal.askpass",
            DryRun::Unsupported,
        ),
    )
    .hidden()
    .with_cli_handler(CliHandler::SshAskpass)
}

/// Runs the private session bridge only after the generated CLI validates its state path.
#[cfg(all(feature = "ssh", feature = "remote"))]
fn ssh_session_action() -> ActionDefinition {
    ActionDefinition::new(
        ["__ssh-session"],
        "Bridge an authenticated SSH session.",
        "Used only after SSH authentication to start the shell through its owned session shim.",
        [
            "Provide the private session state directory.",
            "Use only from the authenticated SSH bootstrap process.",
            "Supply the published session identifier only when reconnecting its existing shim.",
        ],
        JsonSchema::object(
            [
                (
                    "session".to_owned(),
                    JsonSchema::string("Existing published session identifier to reconnect."),
                ),
                (
                    "state".to_owned(),
                    JsonSchema::string("Private session state directory."),
                ),
            ],
            ["state".to_owned()],
        ),
        JsonSchema::command_result(),
        ActionContract::new(
            ActionTarget::Session,
            ActionEffect::Write,
            "cli.internal.ssh-session",
            DryRun::Unsupported,
        ),
    )
    .hidden()
    .with_cli_handler(CliHandler::SshSession)
}

#[cfg(all(test, feature = "release"))]
mod release_tests {
    //! Preserves release operator paths and hosted discovery through lazy server metadata.
    #[cfg(feature = "placeholders")]
    use super::registry;
    use super::registry_for;
    use infraternal_plugin_api::CliHandler;

    #[test]
    fn server_commands_bind_release_without_losing_hosted_skills() {
        let server = registry_for(Some("server")).expect("server registry");
        for path in [
            vec!["server", "channel"],
            vec!["server", "release", "latest"],
        ] {
            let action = server.find(&path).expect("release operator command").action;
            assert_eq!(action.cli_handler, CliHandler::ServerPlugin);
            assert!(action.hosted.is_some());
            let skill = crate::cli::skills::render_action(action).expect("operator skill");
            assert!(skill.contains("signature") || skill.contains("unreviewed"));
        }
        #[cfg(feature = "placeholders")]
        let full = registry().expect("full registry");
        #[cfg(feature = "placeholders")]
        for source in infraternal_plugin_release::descriptor::DESCRIPTOR.actions {
            let path = source.id.split('.').collect::<Vec<_>>();
            assert_eq!(
                full.find(&path)
                    .expect("hosted release action")
                    .action
                    .hosted,
                Some(*source)
            );
        }
        let tree = crate::cli::command_tree::build(&server);
        let matches = tree
            .try_get_matches_from([
                "infraternal",
                "server",
                "--data",
                "private-state",
                "channel",
                "edge",
                "--yes",
            ])
            .expect("existing syntax");
        let selected = crate::cli::command_tree::selected(&matches);
        assert_eq!(
            selected
                .matches
                .get_one::<String>("channel")
                .map(String::as_str),
            Some("edge")
        );
        assert_eq!(
            selected
                .matches
                .get_one::<String>("data")
                .map(String::as_str),
            Some("private-state")
        );
        assert!(selected.matches.get_flag("yes"));
    }
}

#[cfg(test)]
mod permissions_action_tests {
    //! The Mac-only `permissions` command (D238, #580): complete metadata, a read-only contract
    //! and a generated skill, checked on every host because only a Mac build registers it.
    use super::*;

    /// The command reads (and guides only on a terminal), has a skill, and exists only on a Mac.
    #[test]
    fn the_permissions_command_is_a_described_read() {
        let action = permissions_action();
        assert_eq!(action.command, ["permissions"]);
        assert_eq!(action.cli_handler, CliHandler::Permissions);
        assert_eq!(action.contract.effect, ActionEffect::Read);
        let skill = crate::cli::skills::render_action(&action).expect("generated skill");
        assert!(skill.contains("System Settings"), "{skill}");
        // An unconfirmed permission exits 5 too (D303), and Local Network has a fourth answer.
        assert!(skill.contains("off or unconfirmed"), "{skill}");
        let output = serde_json::to_string(&action.output_schema).expect("schema as JSON");
        assert!(output.contains("no_local_network"), "{output}");
        #[cfg(not(target_os = "macos"))]
        assert!(
            registry()
                .expect("valid registry")
                .find(&["permissions"])
                .is_none(),
            "only a Mac build has the permissions command (D299)"
        );
    }
}

#[cfg(test)]
mod key_memory_registry_tests {
    //! Keeps the shipping diagnostic hidden and removable with the remote capability.
    use super::*;

    #[test]
    fn key_memory_diagnostic_follows_remote_feature() {
        let registry = registry_for(Some("__key-memory-check")).unwrap();
        let registered = registry.find(&["__key-memory-check"]);
        #[cfg(feature = "remote")]
        {
            let action = registered.unwrap().action;
            assert!(!action.visible);
            assert_eq!(action.cli_handler, CliHandler::KeyMemoryCheck);
        }
        #[cfg(not(feature = "remote"))]
        assert!(registered.is_none());
    }
}

#[cfg(all(test, not(feature = "placeholders")))]
mod default_build_tests {
    //! A default build carries no declaration of a component that is not built yet (D243).
    use super::registry;

    /// Check that the default registry exposes only built commands, including native machine enrollment.
    #[test]
    fn default_build_registers_no_unbuilt_command() {
        let registry = registry().expect("registry");
        assert!(registry.actions().all(|a| a.action.availability
            != infraternal_plugin_api::ActionAvailability::NotAvailableYet),);
        // `secrets status` has no handler yet, so a default build neither lists nor
        // accepts it (#794, D299 C5).
        #[cfg(feature = "plugin-secrets")]
        assert!(
            registry.find(&["secrets", "status"]).is_none(),
            "secrets status is a placeholder"
        );
        #[cfg(machine_up)]
        assert!(registry.find(&["up"]).is_some(), "host enrollment is built");
        #[cfg(not(machine_up))]
        assert!(
            registry.find(&["up"]).is_none(),
            "up is not built on this target"
        );
        let commands: &[&[&str]] = &[
            &["relay", "up"],
            &["mesh", "list"],
            #[cfg(not(feature = "plugin-proxy"))]
            &["publish"],
            &["host", "facts", "read"],
        ];
        #[cfg(feature = "plugin-proxy")]
        {
            assert!(registry.find(&["publish"]).is_some());
            assert!(registry.find(&["unpublish"]).is_some());
        }
        for command in commands {
            assert!(registry.find(command).is_none(), "{command:?}");
        }
    }
}

#[cfg(all(
    test,
    feature = "plugin-server",
    feature = "release",
    feature = "plugin-mesh",
    feature = "plugin-proxy"
))]
mod publish_command_tests {
    //! Keep published services and publish node assignments under the same CLI entry point.
    use super::registry_for;
    use crate::cli::command_tree;
    use infraternal_plugin_api::CliHandler;

    /// The existing service command and the new node commands have distinct handlers and arguments.
    #[test]
    fn publish_nodes_share_the_publish_command() {
        let registry = registry_for(Some("publish")).expect("publish command registry");
        let tree = command_tree::build(&registry);
        let service = tree
            .clone()
            .try_get_matches_from(["infraternal", "publish", "3000"])
            .expect("publish a service");
        let selected = command_tree::selected(&service);
        assert_eq!(selected.path, ["publish"]);
        assert_eq!(selected.matches.get_one::<i64>("port"), Some(&3000));

        for verb in ["list", "mark", "unmark"] {
            let path = ["publish", "node", verb];
            let mut args = vec!["infraternal"];
            args.extend(path);
            if verb != "list" {
                args.push("buildbox");
            }
            args.extend(["--data", "server-state", "--json"]);
            let matches = tree
                .clone()
                .try_get_matches_from(args)
                .expect("publish node command");
            let selected = command_tree::selected(&matches);
            assert_eq!(selected.path, path);
            assert_eq!(
                selected
                    .matches
                    .get_one::<String>("data")
                    .map(String::as_str),
                Some("server-state")
            );
            assert!(matches.get_flag("json"));
            assert_eq!(
                registry.find(&path).unwrap().action.cli_handler,
                CliHandler::PublishNode
            );
        }
    }
}
