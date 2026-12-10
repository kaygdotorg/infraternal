//! Adds deployed operator commands to the shared action registry [16][202][217].

use infraternal_plugin_api::{
    ActionContract, ActionDefinition, ActionEffect, ActionTarget, CliDryRun as DryRun, CliHandler,
    JsonSchema,
};

/// Plain words on when each operator command is the right one.
fn when_to_use(id: &str) -> &'static str {
    match id {
        "remote.host.remove" => "Use this when a host should no longer belong to your server.",
        "remote.host.join" => "Use this on a host that should become part of an existing server.",
        "remote.host.run" => "Use this on an enrolled host to bring its connection back up.",
        _ => "Use this on the host that runs the server, when it should restart.",
    }
}

/// Adapt the existing transport action rather than duplicating its help and skill instructions.
fn action(
    definition: infraternal_plugin_api::ActionDef,
    command: &[&str],
    inputs: JsonSchema,
    handler: CliHandler,
) -> ActionDefinition {
    let mut action = ActionDefinition::new(
        command.iter().copied(),
        definition.summary,
        when_to_use(definition.id),
        definition.instructions.iter().copied(),
        inputs,
        operator_output(definition),
        ActionContract::new(
            match definition.target {
                infraternal_plugin_api::Target::Global | infraternal_plugin_api::Target::Node => {
                    ActionTarget::Global
                }
                infraternal_plugin_api::Target::Host => ActionTarget::Host,
                infraternal_plugin_api::Target::Session => ActionTarget::Session,
            },
            match definition.effect {
                infraternal_plugin_api::Effect::Read => ActionEffect::Read,
                infraternal_plugin_api::Effect::Write => ActionEffect::Write,
                infraternal_plugin_api::Effect::Destructive => ActionEffect::Destructive,
            },
            match definition.permission {
                infraternal_plugin_api::Permission::One(permission) => permission,
                infraternal_plugin_api::Permission::Any(permissions) => {
                    permissions.first().copied().unwrap_or("")
                }
            },
            match definition.dry_run {
                infraternal_plugin_api::DryRun::Unsupported => DryRun::Unsupported,
                infraternal_plugin_api::DryRun::Supported => DryRun::Supported,
                infraternal_plugin_api::DryRun::Required => DryRun::Required,
            },
        ),
    )
    .with_cli_handler(handler);
    if let infraternal_plugin_api::Permission::Any(permissions) = definition.permission {
        action.contract.permission = infraternal_plugin_api::ActionPermission::Any {
            any: permissions
                .iter()
                .map(|permission| (*permission).to_owned())
                .collect(),
        };
    }
    action.hosted = Some(definition);
    action
}

/// Operator records use the shared envelope; `data` carries the hosted response when there is one
/// (for example the passkey challenge of a host removal) and is empty for progress records.
fn operator_output(definition: infraternal_plugin_api::ActionDef) -> JsonSchema {
    let mut data = JsonSchema::empty_object().with_description(format!(
        "Hosted response for {}, shaped by schema {}; empty for progress records.",
        definition.id, definition.output.0
    ));
    data.additional_properties = Some(true);
    JsonSchema::command_result_with(data)
}

/// Enrollment and reconnect remain actions owned by the infraternal agent component.
#[must_use]
pub fn agent_actions() -> Vec<ActionDefinition> {
    vec![
        action(
            super::JOIN,
            &["agent", "join"],
            JsonSchema::object(
                [
                    (
                        "url".to_owned(),
                        JsonSchema::string(
                            "The server's enrollment address, from your invitation.",
                        ),
                    ),
                    (
                        "enroll_only".to_owned(),
                        JsonSchema::boolean("Save the identity and stop; do not connect yet."),
                    ),
                ],
                ["url".to_owned()],
            ),
            CliHandler::RemoteAgent,
        )
        .with_cli_positionals(["url"]),
        action(
            super::RUN,
            &["agent", "run"],
            JsonSchema::empty_object(),
            CliHandler::RemoteAgent,
        ),
        // The command word comes from one constant, so renaming the command is one line (#795).
        ActionDefinition::new(
            [
                "agent",
                infraternal_plugin_api::install_scope::move_to_system_word(),
            ],
            "Move this account's infraternal agent user service to the system service.",
            "Use this when a user service needs what only root can do, such as the mesh.",
            [
                "Run it as the account whose user service should move, on Linux.",
                "Use --dry-run to check the host and see each step.",
                "The host keeps its identity and enrolment; saved sessions stay in the user service's directory.",
            ],
            // `dry_run` is declared so the parser has the `--dry-run` flag the command reads.
            JsonSchema::object(
                [(
                    "dry_run".to_owned(),
                    JsonSchema::boolean("Only check this host and show each step."),
                )],
                [],
            ),
            JsonSchema::command_result(),
            ActionContract::new(
                ActionTarget::Global,
                ActionEffect::Write,
                "agent.move-to-system",
                DryRun::Supported,
            ),
        )
        .with_cli_handler(CliHandler::RemoteAgent),
        // NixOS builds its units from the person's configuration, so there the system service
        // comes from this module, imported once (#795).
        ActionDefinition::new(
            [
                "agent",
                infraternal_plugin_api::install_scope::nixos_module_word(),
            ],
            "Print the NixOS module that runs the infraternal agent as the system service.",
            "Use this on NixOS before you move a user service to the system service.",
            [
                "Save it next to your configuration: infraternal agent nixos-module | sudo tee /etc/nixos/infraternal-agent.nix",
                "Add imports = [ ./infraternal-agent.nix ]; to your configuration and run sudo nixos-rebuild switch.",
                "Then run infraternal agent move-to-system.",
            ],
            JsonSchema::empty_object(),
            JsonSchema::command_result(),
            ActionContract::new(
                ActionTarget::Global,
                ActionEffect::Read,
                "agent.nixos-module",
                DryRun::Unsupported,
            ),
        )
        .with_cli_handler(CliHandler::RemoteAgent),
        ActionDefinition::new(
            ["agent", "prepare-join-key"],
            "Prepare a private host key for authenticated setup.",
            "Internal command used by the server during verified SSH setup.",
            ["Check the HTTPS origin before creating or returning the host key digest."],
            JsonSchema::object(
                [(
                    "origin".to_owned(),
                    JsonSchema::string("Public HTTPS origin."),
                )],
                ["origin".to_owned()],
            ),
            JsonSchema::command_result(),
            ActionContract::new(
                ActionTarget::Global,
                ActionEffect::Write,
                "agent.prepare-join-key",
                DryRun::Unsupported,
            ),
        )
        .with_cli_handler(CliHandler::RemoteAgent)
        .with_cli_positionals(["origin"])
        .hidden(),
    ]
}

/// Replacement uses the running server's private data coordinate inherited by Clap.
#[must_use]
pub fn restart_action() -> ActionDefinition {
    let mut restart = action(
        super::RESTART,
        &["server", "restart"],
        JsonSchema::object(
            [
                (
                    "binary".to_owned(),
                    JsonSchema::string("Program to restart into, instead of the current one."),
                ),
                (
                    "rollback".to_owned(),
                    JsonSchema::boolean(
                        "Hand mesh state back to the selected previous build before it starts.",
                    ),
                ),
            ],
            std::iter::empty(),
        ),
        CliHandler::ServerRestart,
    );
    restart
        .cli_requires
        .insert("rollback".to_owned(), "binary".to_owned());
    restart
}

/// Host removal retains fresh proof and the deployed positional host identifier.
#[must_use]
pub fn remove_action() -> ActionDefinition {
    let mut action = action(
        super::REMOVE,
        &["remove-host"],
        JsonSchema::object(
            [
                (
                    "host".to_owned(),
                    JsonSchema::string("ID of the host to remove."),
                ),
                (
                    "server".to_owned(),
                    JsonSchema::string(
                        "Address of your server, such as https://infra.example.org.",
                    ),
                ),
                (
                    "finish".to_owned(),
                    JsonSchema::boolean(
                        "Finish the removal with your passkey proof, read from standard input.",
                    ),
                ),
            ],
            ["host".to_owned(), "server".to_owned()],
        ),
        CliHandler::RemoveHost,
    )
    .with_cli_positionals(["host"]);
    // This entry point is driven by a signed-in browser session on standard input. The
    // shared steps name API fields (`dry_run`); say what the terminal actually does (#794).
    "Use this from a script that holds a browser sign-in. From a terminal, use `infraternal hosts remove`, which takes a host name."
        .clone_into(&mut action.when_to_use);
    action.instructions = [
        "Pass the host's ID from `infraternal hosts list` and pipe the session JSON on standard input.",
        "The first run is the dry run: it shows what will be removed and returns a review.",
        "Run it again with --finish and the review on standard input, then approve the removal with your passkey.",
        "The infraternal agent, its service and its data are removed from the host. An unreachable host still loses its access.",
    ]
    .map(str::to_owned)
    .to_vec();
    action.contract.effect = ActionEffect::Destructive;
    action.contract.dry_run = DryRun::Required;
    action
}
