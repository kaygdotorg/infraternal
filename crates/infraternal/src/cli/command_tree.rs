//! Derives the public Clap command tree and argument parsers from registered actions.

use std::fmt::Write as _;

use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use infraternal_plugin_api::{
    ActionDefinition, ActionRegistry, JsonSchema, JsonSchemaType, PluginDefinition,
};

/// A leaf command selected from the generated command tree.
pub struct SelectedCommand<'a> {
    /// Command path without the executable name.
    pub path: Vec<String>,
    /// Matches containing the selected action's input values.
    pub matches: &'a ArgMatches,
}

/// Build help and argument parsing from the actions enabled in this binary.
#[must_use]
pub fn build(registry: &ActionRegistry) -> Command {
    let mut root = Command::new("infraternal")
        .version(format!(
            "{} ({})",
            infraternal_plugin_api::VERSION,
            infraternal_plugin_api::release_version::channel(infraternal_plugin_api::VERSION)
                .unwrap_or("unknown")
        ))
        .bin_name("infraternal")
        .about("Run and manage infraternal on this host.")
        .disable_help_subcommand(true)
        .arg(
            Arg::new("json")
                .long("json")
                .help("Print the stable JSON result envelope.")
                .action(ArgAction::SetTrue)
                .global(true),
        )
        .arg(
            Arg::new("server_override")
                .long("server")
                .help("Use the signed-in server for this action.")
                .action(ArgAction::Set)
                .global(true),
        );
    let tree = command_tree(registry);
    for child in &tree.children {
        root = root.subcommand(build_node(child, &[]));
    }
    if let Some(action) = registry
        .plugins()
        .flat_map(|plugin| &plugin.actions)
        .find(|action| action.visible && action.command == ["server", "init"])
    {
        root = root.after_help(format!(
            "Server setup:\n  {}  {}",
            action.command.join(" "),
            action.description,
        ));
    }
    root
}

/// The id `uninstall --server` is parsed under: the shared global `--server <ORIGIN>`'s own id,
/// so the global is never added to `uninstall` beside it (#1126).
pub const UNINSTALL_SERVER_ID: &str = "server_override";

/// Use plain-language common labels while keeping the registered descriptions and options.
pub fn build_for_terminal(registry: &ActionRegistry) -> Command {
    use std::io::{self, IsTerminal as _};

    let color = super::output::RenderOptions::detect(io::stdout().is_terminal()).color
        != infraternal_plugin_api::present::ColorDepth::None;
    let mut command = build(registry)
        .color(if color {
            clap::ColorChoice::Auto
        } else {
            clap::ColorChoice::Never
        })
        .about("Check this host's status, join a server or set up a server.")
        .mut_arg("json", |arg| arg.help("Print JSON for scripts."))
        .mut_arg("server_override", |arg| {
            arg.help("Choose a server you've signed in to.")
        });
    if let Some(up) = registry.find(&["up"]).filter(|entry| entry.action.visible) {
        command = command.mut_subcommand("up", |subcommand| {
            subcommand
                .long_about(up_help(up.action))
                .mut_arg("server", |arg| {
                    arg.help("HTTPS address of the server to join.")
                })
        });
    }
    command
}

/// Describe machine setup in the order it happens on this platform.
fn up_help(action: &ActionDefinition) -> String {
    let instructions = if cfg!(target_os = "macos") {
        [
            "Enter your Mac administrator password to set up mesh access.",
            "Open the link or scan the code, then approve this Mac with your passkey.",
            "The infraternal agent runs while you're signed in. Use --system to run it before sign-in.",
        ]
    } else {
        [
            "Open the link or scan the code, then approve this device with your passkey.",
            "Enter your administrator password to install and start the infraternal agent.",
            "Check the connection with infraternal status.",
        ]
    };
    long_about(action, instructions)
}

/// Find the deepest selected subcommand and return its path and input matches.
#[must_use]
pub fn selected(matches: &ArgMatches) -> SelectedCommand<'_> {
    let mut path = Vec::new();
    let mut selected = matches;
    while let Some((name, submatches)) = selected.subcommand() {
        path.push(name.to_owned());
        selected = submatches;
    }
    SelectedCommand {
        path,
        matches: selected,
    }
}

struct CommandNode<'a> {
    name: String,
    plugin_description: Option<String>,
    group_description: Option<String>,
    action: Option<&'a ActionDefinition>,
    children: Vec<CommandNode<'a>>,
}

impl CommandNode<'_> {
    fn child_mut(&mut self, name: &str) -> &mut Self {
        let index = self
            .children
            .iter()
            .position(|child| child.name == name)
            .unwrap_or_else(|| {
                self.children.push(Self {
                    name: name.to_owned(),
                    plugin_description: None,
                    group_description: None,
                    action: None,
                    children: Vec::new(),
                });
                self.children.len() - 1
            });
        &mut self.children[index]
    }

    fn has_visible_action(&self) -> bool {
        self.action.is_some_and(|action| action.visible)
            || self.children.iter().any(Self::has_visible_action)
    }
}

fn command_tree(registry: &ActionRegistry) -> CommandNode<'_> {
    let mut root = CommandNode {
        name: "infraternal".to_owned(),
        plugin_description: None,
        group_description: None,
        action: None,
        children: Vec::new(),
    };
    for plugin in registry.plugins() {
        for action in &plugin.actions {
            insert_action(&mut root, plugin, action);
        }
        for (path, description) in &plugin.groups {
            let mut node = &mut root;
            for part in path.split(' ') {
                node = node.child_mut(part);
            }
            node.group_description = Some(description.clone());
        }
    }
    root
}

fn insert_action<'a>(
    root: &mut CommandNode<'a>,
    plugin: &'a PluginDefinition,
    action: &'a ActionDefinition,
) {
    // A placeholder for a component that is not built yet is neither shown nor parsed:
    // typing it is an unknown command, like any typo (D299 C5).
    if action.availability == infraternal_plugin_api::ActionAvailability::NotAvailableYet {
        return;
    }
    let Some((first, remainder)) = action.command.split_first() else {
        return;
    };
    let mut node = root.child_mut(first);
    if node.plugin_description.is_none() {
        node.plugin_description = Some(plugin.description.clone());
    }
    for part in remainder {
        node = node.child_mut(part);
    }
    node.action = Some(action);
}

/// `inherited` are the options of the ancestors that every subcommand also accepts, wherever they
/// are typed. A subcommand that does not declare one still accepts it, but hides it from its help:
/// listing options it ignores would invite people to pass them.
fn build_node(node: &CommandNode<'_>, inherited: &[Arg]) -> Command {
    let mut command = Command::new(node.name.clone());
    let mut shared: Vec<Arg> = Vec::new();
    if let Some(action) = node.action {
        if action.visible {
            command = command
                .about(action.description.clone())
                .long_about(long_about(
                    action,
                    action.instructions.iter().map(String::as_str),
                ));
        } else if let Some(description) = &node.plugin_description {
            command = command.about(description.clone());
        }
        for (name, schema) in &action.input_schema.properties {
            if action.command == ["skill"] && name == "command" {
                continue;
            }
            // `remove-host` uses the root server override for the same HTTPS origin. Keeping a
            // second generated `--server` here would collide with the shared global option.
            if action.command == ["remove-host"] && name == "server" {
                continue;
            }
            let mut argument = input_argument(
                name,
                schema,
                action
                    .input_schema
                    .required
                    .iter()
                    .any(|field| field == name),
                action.visible && !action.cli_hidden_inputs.contains(name),
            );
            if action.command == ["remove-host"] && name == "host" {
                argument = argument.requires("server_override");
            }
            // `uninstall --server` is a scope flag (#1126, D552). It takes the shared global's
            // id, so clap doesn't add the global `--server <ORIGIN>` to this subcommand (it
            // skips a global whose id the subcommand already has) and the two `--server`s never
            // meet. A root `--server <ORIGIN>` before `uninstall` still copies its text into
            // this id; `uninstall::scope::choose` reads the flag with `try_get_one` and refuses
            // that.
            if action.command == ["uninstall"] && name == "server" {
                argument = argument.id(UNINSTALL_SERVER_ID);
            }
            if let Some(required) = action.cli_requires.get(name) {
                argument = argument.requires(required.clone());
            }
            if let Some(index) = action
                .cli_positionals
                .iter()
                .position(|field| field == name)
            {
                argument = argument.long(None::<&str>).index(index + 1);
                // A positional list takes every remaining value: `routes advertise A B C`.
                if schema.schema_type == JsonSchemaType::Array {
                    argument = argument.num_args(1..);
                }
            } else if !node.children.is_empty() && !action.input_schema.required.contains(name) {
                // Inherited server/node coordinates work before or after an operator subcommand.
                let mut heading = node.name.clone();
                if let Some(first) = heading.get_mut(..1) {
                    first.make_ascii_uppercase();
                }
                argument = argument
                    .global(true)
                    .help_heading(format!("{heading} options"));
                shared.push(hidden_inherited_arg(&argument));
            }
            if action.command == ["sessions", "new"] && name == "command" {
                argument = argument.num_args(1..).last(true);
            }
            // tmux words keep their own options (`send-keys -t x`), so clap must not read them once
            // a tmux command has started. Before it, a word that starts with a hyphen is one of
            // infraternal's own options, so clap reads it: a mistyped one (`tmux --no-such-option`)
            // gets the usage envelope that names it, like every other command (D303). Only words
            // after the tmux command get the subset's own "not supported" refusal (D314). The
            // placeholder has no space: usage errors name an argument by its first word.
            if action.command == ["tmux"] && name == "args" {
                argument = argument.value_name("TMUX-COMMAND").trailing_var_arg(true);
            }
            // `windows open x --beside` alone means beside the window this runs in (D493).
            if action.command.first().is_some_and(|word| word == "windows")
                && matches!(name.as_str(), "beside" | "below")
            {
                argument = argument
                    .num_args(0..=1)
                    .default_missing_value("")
                    .value_name("WINDOW")
                    .conflicts_with(if name == "beside" { "below" } else { "beside" });
            }
            command = command.arg(argument);
        }
        if action.command == ["skill"] {
            command = command.arg(
                Arg::new("command")
                    .value_name("COMMAND")
                    .help("The command to print, such as `status` or `mesh peers`.")
                    .index(1)
                    .num_args(1..)
                    .action(ArgAction::Append),
            );
        }
    } else if let Some(description) = node
        .group_description
        .as_ref()
        .or(node.plugin_description.as_ref())
    {
        command = command.about(description.clone());
    }
    if !node.has_visible_action() {
        command = command.hide(true);
    }
    for arg in inherited {
        if !command
            .get_arguments()
            .any(|own| own.get_id() == arg.get_id())
        {
            command = command.arg(hidden_inherited_arg(arg));
        }
    }
    let mut passed: Vec<Arg> = inherited
        .iter()
        .filter(|arg| !shared.iter().any(|own| own.get_id() == arg.get_id()))
        .map(hidden_inherited_arg)
        .collect();
    passed.extend(shared);
    for child in &node.children {
        command = command.subcommand(build_node(child, &passed));
    }
    command
}

/// Descendants only need to consume an inherited switch and its value; repeating the full argument
/// metadata at each tree level needlessly retains its clone and validation machinery in the binary.
fn hidden_inherited_arg(argument: &Arg) -> Arg {
    let mut hidden = Arg::new(argument.get_id().clone())
        .action(argument.get_action().clone())
        .hide(true);
    if let Some(long) = argument.get_long() {
        hidden = hidden.long(long.to_owned());
    }
    if let Some(short) = argument.get_short() {
        hidden = hidden.short(short);
    }
    hidden
}

/// Render the registered description, steps, examples and safety notes for help.
fn long_about<'a>(
    action: &ActionDefinition,
    instructions: impl IntoIterator<Item = &'a str>,
) -> String {
    let mut about = format!(
        "{}\n\nWhen to use:\n{}\n\nSteps:",
        action.description, action.when_to_use
    );
    for (index, instruction) in instructions.into_iter().enumerate() {
        let _ = write!(about, "\n{}. {instruction}", index + 1);
    }
    if !action.examples.is_empty() {
        about.push_str("\n\nExamples:");
        for example in &action.examples {
            let _ = write!(about, "\n  {}  {}", example.invocation, example.description);
        }
    }
    if action.safety.destructive || action.safety.dry_run_first || !action.safety.notes.is_empty() {
        about.push_str("\n\nSafety:");
        if action.safety.destructive {
            about.push_str("\n  This command can change or remove existing state.");
        }
        if action.safety.dry_run_first {
            about.push_str("\n  Review a dry run before applying the change.");
        }
        for note in &action.safety.notes {
            let _ = write!(about, "\n  {note}");
        }
    }
    about
}

/// Set the argument parser and help label from the declared input schema.
fn input_argument(name: &str, schema: &JsonSchema, required: bool, visible: bool) -> Arg {
    let long_name = name.replace('_', "-");
    let mut argument = Arg::new(name.to_owned())
        .long(long_name)
        .help(
            schema
                .description
                .clone()
                .unwrap_or_else(|| "Command input.".to_owned()),
        )
        .required(required)
        .hide(!visible);
    argument = match schema.schema_type {
        JsonSchemaType::Boolean => argument.action(ArgAction::SetTrue),
        JsonSchemaType::Integer => argument
            .value_name("INTEGER")
            .value_parser(value_parser!(i64))
            .action(ArgAction::Set),
        JsonSchemaType::Number => argument
            .value_name("NUMBER")
            .value_parser(value_parser!(f64))
            .action(ArgAction::Set),
        JsonSchemaType::Array => argument
            .value_name("VALUE")
            .action(ArgAction::Append)
            .num_args(1),
        JsonSchemaType::Any | JsonSchemaType::String | JsonSchemaType::Object => argument
            .value_name(name.to_ascii_uppercase())
            .action(ArgAction::Set),
    };
    argument
}

#[cfg(test)]
mod tests {
    //! Checks that help and parsing use the enabled registry's descriptions and inputs.

    use super::{build, selected};
    use crate::cli::actions::registry;

    /// `sign-in` takes the server as its first word.
    #[test]
    fn sign_in_accepts_a_server_as_its_positional_argument() {
        let registry = registry().expect("action registry");
        let matches = build(&registry)
            .try_get_matches_from(["infraternal", "sign-in", "https://mesh.example.org"])
            .expect("sign-in server positional");
        let selected = selected(&matches);
        assert_eq!(selected.path, ["sign-in"]);
        assert_eq!(
            selected
                .matches
                .get_one::<String>("server")
                .map(String::as_str),
            Some("https://mesh.example.org")
        );
    }

    /// Every command group has its own description: four groups used to share the CLI
    /// plugin's "Run and manage infraternal on this machine." (#794).
    #[test]
    fn command_groups_have_distinct_descriptions() {
        let registry = registry().expect("action registry");
        let root = build(&registry);
        let mut seen = std::collections::BTreeMap::new();
        for command in root
            .get_subcommands()
            .filter(|command| !command.is_hide_set())
        {
            let about = command
                .get_about()
                .map_or_else(String::new, ToString::to_string);
            assert!(
                !about.is_empty(),
                "{} has no description",
                command.get_name()
            );
            if let Some(other) = seen.insert(about.clone(), command.get_name().to_owned()) {
                panic!("{other} and {} share {about:?}", command.get_name());
            }
        }
    }

    /// Server commands say when to use them, and their help names the CLI's own flags
    /// rather than API fields such as `dry_run` or `review_token` (#794).
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    fn server_command_help_uses_terminal_words() {
        let registry = registry().expect("action registry");
        for registered in registry.actions().filter(|entry| entry.action.is_public()) {
            let action = registered.action;
            if action.cli_handler != infraternal_plugin_api::CliHandler::HostedAction {
                continue;
            }
            let help = super::long_about(action, action.instructions.iter().map(String::as_str));
            let command = action.command.join(" ");
            assert!(
                !help.contains("perform the registered action"),
                "{command}: {help}"
            );
            assert!(!help.contains("review_token"), "{command}: {help}");
            assert!(!help.contains("dry_run"), "{command}: {help}");
        }
        let window = registry
            .find(&["security", "admin-window"])
            .expect("admin window");
        assert!(
            !window
                .action
                .instructions
                .iter()
                .any(|step| step.contains("People")),
            "the admin window read borrowed the People steps"
        );
    }

    #[cfg(all(feature = "remote", target_os = "linux"))]
    #[test]
    /// Keep the enrollment server origin positional in the `up` command.
    fn up_accepts_a_server_as_its_positional_argument() {
        let registry = registry().expect("action registry");
        let matches = build(&registry)
            .try_get_matches_from(["infraternal", "up", "https://mesh.example.org"])
            .expect("up server positional");
        let selected = selected(&matches);
        assert_eq!(selected.path, ["up"]);
        assert_eq!(
            selected
                .matches
                .get_one::<String>("server")
                .map(String::as_str),
            Some("https://mesh.example.org")
        );
    }

    /// Let a system install preserve extra SSH and administration paths from its command line.
    #[cfg(all(feature = "remote", feature = "plugin-mesh", target_os = "linux"))]
    #[test]
    fn up_accepts_repeated_host_firewall_allow_rules() {
        let registry = registry().expect("action registry");
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "up",
                "https://mesh.example.org",
                "--host-firewall-allow",
                "wt0,10.69.69.0/24,tcp,22",
                "--host-firewall-allow",
                "eth0,10.69.0.99,tcp,7011",
            ])
            .expect("typed host firewall rules");
        let selected = selected(&matches);
        assert_eq!(
            selected
                .matches
                .get_many::<String>("host_firewall_allow")
                .expect("repeated host rules")
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["wt0,10.69.69.0/24,tcp,22", "eth0,10.69.0.99,tcp,7011"]
        );
    }

    /// The join link's options parse as flags on Linux `up` (#801 L1).
    #[cfg(all(feature = "remote", target_os = "linux"))]
    #[test]
    fn up_accepts_the_join_link_flags() {
        let registry = registry().expect("action registry");
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "up",
                "https://mesh.example.org",
                "--rejoin",
                "--abort",
            ])
            .expect("join link flags");
        let selected = selected(&matches);
        assert!(selected.matches.get_flag("rejoin"));
        assert!(selected.matches.get_flag("abort"));
        assert!(!selected.matches.get_flag("link"));
        assert!(!selected.matches.get_flag("start-over"));
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "up",
                "https://mesh.example.org",
                "--start-over",
            ])
            .expect("the start-over flag");
        assert!(super::selected(&matches).matches.get_flag("start-over"));
        // D545: no command sets aside an install up didn't make in this release.
        assert!(
            build(&registry)
                .try_get_matches_from([
                    "infraternal",
                    "up",
                    "https://mesh.example.org",
                    "--set-aside-foreign",
                ])
                .is_err()
        );
    }

    /// The step a Mac's start-over refusal prints (`sudo infraternal up <address> --system
    /// --start-over`) parses as written: system mode, which carries out the set aside, with
    /// the flag on (#876, #901).
    #[cfg(target_os = "macos")]
    #[test]
    fn a_macs_printed_start_over_step_parses_as_system_mode() {
        let registry = registry().expect("action registry");
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "up",
                "https://a.example",
                "--system",
                "--start-over",
            ])
            .expect("the printed step");
        let selected = super::selected(&matches);
        assert!(selected.matches.get_flag("system"));
        assert!(selected.matches.get_flag("start-over"));
    }

    #[test]
    fn sign_in_accepts_repeated_additional_scopes() {
        let registry = registry().expect("action registry");
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "sign-in",
                "https://mesh.example.org",
                "--scope",
                "hosts:write",
                "--scope",
                "terminal:connect",
            ])
            .expect("repeated scope options");
        let selected = selected(&matches);
        assert_eq!(
            selected
                .matches
                .get_many::<String>("scope")
                .expect("scope values")
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["hosts:write", "terminal:connect"]
        );
    }

    /// Hosted command syntax preserves the shared action identity and server selection.
    #[test]
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    fn server_action_commands_use_the_shared_action_definitions() {
        let registry = registry().expect("action registry");
        for (path, action_id, example_argument) in [
            (&["hosts", "list"][..], "remote.host.list", None),
            (
                &["hosts", "add"][..],
                "ssh.start",
                Some("operator@host.example"),
            ),
            (
                &["hosts", "remove"][..],
                "remote.host.remove",
                Some("00000000-0000-0000-0000-000000000001"),
            ),
            (
                &["hosts", "forget"][..],
                "remote.host.forget",
                Some("00000000-0000-0000-0000-000000000001"),
            ),
            (&["sessions", "list"][..], "sessions.list", None),
        ] {
            let mut args = vec!["infraternal", "--server", "https://mesh.example.org"];
            args.extend_from_slice(path);
            args.push("--json");
            if let Some(argument) = example_argument {
                args.push(argument);
            }
            let matches = build(&registry)
                .try_get_matches_from(args)
                .unwrap_or_else(|error| panic!("parse {}: {error}", path.join(" ")));
            let selected = selected(&matches);
            assert_eq!(selected.path, path);
            assert_eq!(
                selected
                    .matches
                    .get_one::<String>("server_override")
                    .map(String::as_str),
                Some("https://mesh.example.org")
            );
            let hosted = registry
                .find(path)
                .and_then(|registered| registered.action.hosted.as_ref())
                .unwrap_or_else(|| {
                    panic!("{} must carry its shared hosted definition", path.join(" "))
                });
            assert_eq!(hosted.id, action_id);
            // D427 binds host removal to an exact tap. Ordinary scoped calls keep D333.
            assert_eq!(
                hosted.fresh_passkey,
                action_id == "remote.host.remove",
                "{action_id}"
            );
        }
    }

    /// `status` reads a signed-in server through the shared core action in any build with the
    /// remote runtime, not only one that also builds the server's own commands.
    #[test]
    #[cfg(feature = "remote")]
    fn status_command_uses_the_shared_core_action() {
        let registry = registry().expect("action registry");
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "--server",
                "https://mesh.example.org",
                "status",
                "--json",
            ])
            .expect("server status command");
        let hosted = registry
            .find(&["status"])
            .and_then(|registered| registered.action.hosted.as_ref())
            .expect("status uses the shared core action");
        assert_eq!(selected(&matches).path, ["status"]);
        assert_eq!(hosted.id, "server.status");
        assert!(!hosted.fresh_passkey);
    }

    /// Forget shares the hosted dry-run and explicit-confirmation flags (D369).
    #[test]
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    fn hosts_forget_takes_dry_run_and_yes_flags() {
        let registry = registry().expect("action registry");
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "hosts",
                "forget",
                "00000000-0000-0000-0000-000000000001",
                "--dry-run",
                "--yes",
            ])
            .expect("hosts forget");
        let command = selected(&matches);
        assert_eq!(command.path, ["hosts", "forget"]);
        assert!(command.matches.get_flag("dry_run"));
        assert!(command.matches.get_flag("yes"));
    }

    /// D333 keeps the dry run of a key-driven removal: `--dry-run` reaches the shared input.
    #[test]
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    fn hosts_remove_takes_a_dry_run_flag() {
        let registry = registry().expect("action registry");
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "hosts",
                "remove",
                "00000000-0000-0000-0000-000000000001",
                "--dry-run",
            ])
            .expect("hosts remove --dry-run");
        let command = selected(&matches);
        assert_eq!(command.path, ["hosts", "remove"]);
        assert!(command.matches.get_flag("dry_run"));
    }

    /// D28: removal always shows its dry run first; `--yes` skips only the question, for
    /// scripts that reviewed it already.
    #[test]
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    fn hosts_remove_takes_a_yes_flag() {
        let registry = registry().expect("action registry");
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "hosts",
                "remove",
                "00000000-0000-0000-0000-000000000001",
                "--yes",
            ])
            .expect("hosts remove --yes");
        let command = selected(&matches);
        assert!(command.matches.get_flag("yes"));
        assert!(!command.matches.get_flag("dry_run"));
    }

    /// `agent move-to-system` reads `dry_run` with and without the flag; an undeclared id panics
    /// at run time, which the real-server spec caught (#795).
    #[test]
    #[cfg(feature = "remote")]
    fn move_to_system_declares_its_dry_run_flag() {
        let registry = registry().expect("action registry");
        let word = infraternal_plugin_api::install_scope::move_to_system_word();
        for (args, expected) in [(vec!["--dry-run"], true), (vec![], false)] {
            let matches = build(&registry)
                .try_get_matches_from(["infraternal", "agent", word].into_iter().chain(args))
                .expect("agent move-to-system");
            assert_eq!(selected(&matches).matches.get_flag("dry_run"), expected);
        }
    }

    #[test]
    fn every_command_in_the_tree_takes_json() {
        // D299: no command is exempt, hidden internal ones included.
        fn walk(command: &clap::Command, path: &str, missing: &mut Vec<String>) {
            if !command
                .get_arguments()
                .any(|argument| argument.get_id() == "json")
            {
                missing.push(path.to_owned());
            }
            for child in command.get_subcommands() {
                walk(child, &format!("{path} {}", child.get_name()), missing);
            }
        }
        let registry = registry().expect("action registry");
        let mut root = build(&registry);
        root.build();
        let mut missing = Vec::new();
        walk(&root, "infraternal", &mut missing);
        assert!(missing.is_empty(), "commands without --json: {missing:?}");
    }

    /// Keeps internal implementation terms out of command help and examples.
    #[test]
    fn public_help_is_plain_words() {
        // D299: no "plugin actions", no empty group, no internal vocabulary, one style.
        const INTERNAL: [&str; 8] = [
            "plugin",
            "capability",
            "descriptor",
            "uid",
            "runtime directory",
            "stdin",
            "described by",
            "action json",
        ];
        fn words(text: &str, what: &str, problems: &mut Vec<String>) {
            let lower = text.to_ascii_lowercase();
            for word in INTERNAL {
                if lower.contains(word) {
                    problems.push(format!("{what}: internal word `{word}` in {text:?}"));
                }
            }
            if !text.chars().next().is_some_and(char::is_uppercase) || !text.ends_with('.') {
                problems.push(format!("{what}: not a capitalised sentence: {text:?}"));
            }
        }
        fn walk(command: &clap::Command, path: &str, problems: &mut Vec<String>) {
            if command.is_hide_set() {
                return;
            }
            let about = command.get_about().map_or_default(ToString::to_string);
            if about.is_empty() {
                problems.push(format!("{path}: no description"));
            } else {
                words(&about, path, problems);
            }
            for argument in command.get_arguments() {
                if argument.is_hide_set()
                    || argument.get_id() == "help"
                    || argument.get_id() == "version"
                {
                    continue;
                }
                let help = argument.get_help().map_or_default(ToString::to_string);
                words(&help, &format!("{path} --{}", argument.get_id()), problems);
            }
            for child in command.get_subcommands() {
                walk(child, &format!("{path} {}", child.get_name()), problems);
            }
        }
        let registry = registry().expect("action registry");
        let mut root = build(&registry);
        root.build();
        let mut problems = Vec::new();
        walk(&root, "infraternal", &mut problems);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    /// Checks that root help uses the registered descriptions and the long action guidance.
    #[test]
    fn root_help_uses_registered_descriptions_and_long_action_guidance() {
        let registry = registry().expect("action registry");
        let mut help_command = build(&registry);
        let help = help_command.render_long_help().to_string();
        assert!(help.contains("Show what infraternal runs on this host."));
        assert!(!help.contains("server install"));
        let status_help = build(&registry)
            .try_get_matches_from(["infraternal", "status", "--help"])
            .expect_err("help is an early exit");
        assert!(status_help.to_string().contains("Steps:"));
    }

    #[test]
    fn root_help_lines_fit_80_columns() {
        // The parser does not wrap help in this build, so the descriptions must be short enough.
        let registry = registry().expect("action registry");
        let help = build(&registry).render_help().to_string();
        for line in help.lines() {
            assert!(
                line.chars().count() <= 80,
                "{} columns: {line}",
                line.chars().count()
            );
        }
    }

    #[test]
    fn unbuilt_placeholders_are_neither_shown_nor_parsed() {
        // D299 C5: `up`, `relay`, `mesh list` and friends only say "not available yet".
        let registry = registry().expect("action registry");
        let help = build(&registry).render_long_help().to_string();
        for placeholder in ["relay", "backup", "release", "host "] {
            assert!(
                !help.contains(&format!("\n  {placeholder}")),
                "{placeholder}: {help}"
            );
        }
        for command in [["up"], ["relay"], ["release"]] {
            assert!(
                build(&registry)
                    .try_get_matches_from(std::iter::once("infraternal").chain(command))
                    .is_err(),
                "{command:?}"
            );
        }
        // The builds that keep the declarations (feature `placeholders`) still hide them.
        #[cfg(feature = "placeholders")]
        assert!(
            registry
                .actions()
                .any(|a| !a.action.is_public() && a.action.visible)
        );
    }

    #[cfg(all(feature = "ssh", feature = "remote"))]
    #[test]
    fn hidden_ssh_session_action_parses_existing_session_rendezvous() {
        let registry = registry().expect("action registry");
        let id = "550e8400-e29b-41d4-a716-446655440000";
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "__ssh-session",
                "--state",
                "private-state",
                "--session",
                id,
            ])
            .expect("registered SSH session bridge inputs");
        let selected = selected(&matches);
        assert_eq!(selected.path, ["__ssh-session"]);
        assert_eq!(
            selected
                .matches
                .get_one::<String>("session")
                .map(String::as_str),
            Some(id)
        );
        assert!(
            !build(&registry)
                .render_long_help()
                .to_string()
                .contains("__ssh-session")
        );
    }

    #[test]
    fn hidden_session_shim_parser_uses_the_registered_input_schema() {
        let registry = registry().expect("action registry");
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "__shim",
                "--session",
                "0123456789abcdef0123456789abcdef",
                "--uid",
                "1000",
                "--cols",
                "80",
            ])
            .expect("registered hidden session shim command");
        let command = selected(&matches);
        assert_eq!(command.path, ["__shim"]);
        assert_eq!(command.matches.get_one::<i64>("uid"), Some(&1000));
        assert_eq!(command.matches.get_one::<i64>("cols"), Some(&80));
        assert!(
            !build(&registry)
                .render_long_help()
                .to_string()
                .contains("__shim")
        );
    }

    #[test]
    #[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
    fn parser_uses_plugin_inputs_and_accepts_json_after_a_leaf_command() {
        let registry = registry().expect("action registry");
        let matches = build(&registry)
            .try_get_matches_from(["infraternal", "mesh", "up", "--ssh", "--json"])
            .expect("registered mesh command and options");
        let command = selected(&matches);
        assert_eq!(command.path, ["mesh", "up"]);
        assert!(matches.get_flag("json"));
        assert!(command.matches.get_flag("ssh"));
    }

    #[test]
    #[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
    fn parser_uses_macos_mesh_service_input_and_accepts_json_after_a_leaf_command() {
        let registry = registry().expect("action registry");
        let matches = build(&registry)
            .try_get_matches_from(["infraternal", "mesh", "up", "--system-service", "--json"])
            .expect("registered Mac system service input");
        let command = selected(&matches);
        assert_eq!(command.path, ["mesh", "up"]);
        assert!(matches.get_flag("json"));
        assert!(command.matches.get_flag("system_service"));
    }

    #[test]
    fn skill_parser_accepts_a_multi_part_command_and_write_directory() {
        let registry = registry().expect("action registry");
        let matches = build(&registry)
            .try_get_matches_from(["infraternal", "skill", "server", "init", "--json"])
            .expect("skill command path and global JSON option");
        let command = selected(&matches);
        assert_eq!(command.path, ["skill"]);
        assert_eq!(
            command
                .matches
                .get_many::<String>("command")
                .map(|values| { values.map(String::as_str).collect::<Vec<_>>() }),
            Some(vec!["server", "init"])
        );
        assert!(matches.get_flag("json"));

        let matches = build(&registry)
            .try_get_matches_from(["infraternal", "skill", "--write", "./skills"])
            .expect("skill output directory option");
        assert_eq!(
            selected(&matches)
                .matches
                .get_one::<String>("write")
                .map(String::as_str),
            Some("./skills")
        );
    }

    /// Parse the server init confirmation, host-policy and listener options.
    #[test]
    #[cfg(feature = "plugin-server")]
    fn server_init_parses_confirmation_plan_and_server_configuration() {
        let registry = registry().expect("action registry");
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "server",
                "init",
                "--listen",
                "127.0.0.1:7443",
                "--host-firewall-off",
                "--dry-run",
                "--json",
            ])
            .expect("server init command and options");
        let command = selected(&matches);
        assert_eq!(command.path, ["server", "init"]);
        assert!(command.matches.get_flag("dry_run"));
        assert!(command.matches.get_flag("host_firewall_off"));
        assert_eq!(
            command
                .matches
                .get_one::<String>("listen")
                .map(String::as_str),
            Some("127.0.0.1:7443")
        );
    }

    /// Resolve the terminal-only node feature set independently of the test
    /// binary's features. SQLite belongs to the optional mesh-enabled logs role.
    #[test]
    fn terminal_only_node_dependency_closure_omits_storage_and_release() {
        let output = std::process::Command::new("cargo")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args([
                "tree",
                "--offline",
                "--locked",
                "--color",
                "never",
                "-p",
                "infraternal",
                "--no-default-features",
                "--features",
                "plugin-host-facts,remote,ssh",
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ])
            .output()
            .expect("resolve the packaged node dependency closure without building");
        assert!(
            output.status.success(),
            "node dependency resolution failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let dependencies = String::from_utf8(output.stdout).expect("UTF-8 dependency names");
        for forbidden in [
            "infraternal-server",
            "sqlx",
            "libsqlite3-sys",
            "infraternal-plugin-release",
        ] {
            let prefix = format!("{forbidden} ");
            assert!(
                !dependencies.lines().any(|line| line.starts_with(&prefix)),
                "terminal-only node retains forbidden dependency {forbidden}"
            );
        }
    }

    #[cfg(not(feature = "plugin-server"))]
    #[test]
    fn node_build_omits_and_refuses_server_commands() {
        let registry = registry().expect("node action registry");
        assert!(build(&registry).find_subcommand("server").is_none());
        for command in [&["server"][..], &["server", "init"], &["server", "restart"]] {
            assert!(registry.find(command).is_none());
            let arguments = std::iter::once("infraternal").chain(command.iter().copied());
            let error = build(&registry)
                .try_get_matches_from(arguments)
                .unwrap_err();
            assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
        }
    }

    #[cfg(not(feature = "plugin-mesh"))]
    #[test]
    fn compiled_out_plugin_has_no_help_or_parse_path() {
        let registry = registry().expect("action registry");
        let help = build(&registry).render_long_help().to_string();
        assert!(!help.contains("mesh"));
        assert!(
            build(&registry)
                .try_get_matches_from(["infraternal", "mesh", "up"])
                .is_err()
        );
    }
}

#[cfg(all(test, feature = "remote"))]
mod backmerge_tests {
    //! Keeps deployed transport invocations on the metadata-driven command path.

    use super::{build, selected};
    use crate::cli::actions::registry;
    use infraternal_plugin_api::CliHandler;

    #[cfg(feature = "plugin-server")]
    #[test]
    fn restart_inherits_private_state_before_or_after_the_command() {
        let registry = registry().unwrap();
        for args in [
            vec![
                "infraternal",
                "server",
                "--data",
                "/private/server",
                "restart",
                "--binary",
                "/verified/replacement",
                "--json",
            ],
            vec![
                "infraternal",
                "server",
                "restart",
                "--data",
                "/private/server",
                "--binary",
                "/verified/replacement",
                "--json",
            ],
        ] {
            let matches = build(&registry).try_get_matches_from(args).unwrap();
            let command = selected(&matches);
            assert_eq!(command.path, ["server", "restart"]);
            assert_eq!(
                command.matches.get_one::<String>("data").unwrap(),
                "/private/server"
            );
            assert_eq!(
                registry
                    .find(&["server", "restart"])
                    .unwrap()
                    .action
                    .cli_handler,
                CliHandler::ServerRestart
            );
        }
    }

    /// Parse an explicit previous-build rollback and require its replacement binary.
    #[cfg(feature = "plugin-server")]
    #[test]
    fn restart_accepts_rollback_only_with_previous_binary() {
        let registry = registry().unwrap();
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "server",
                "restart",
                "--binary",
                "/verified/previous",
                "--rollback",
            ])
            .unwrap();
        assert!(selected(&matches).matches.get_flag("rollback"));

        let error = build(&registry)
            .try_get_matches_from(["infraternal", "server", "restart", "--rollback"])
            .unwrap_err();
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
    }

    /// The server says which device is its own in the mesh through an owner-only status command.
    #[cfg(all(feature = "plugin-server", feature = "remote"))]
    #[test]
    fn server_mesh_status_is_a_read_only_local_command() {
        let registry = registry().unwrap();
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "server",
                "mesh",
                "status",
                "--data",
                "/private/server",
                "--json",
            ])
            .unwrap();

        assert_eq!(selected(&matches).path, ["server", "mesh", "status"]);
        assert_eq!(
            registry
                .find(&["server", "mesh", "status"])
                .unwrap()
                .action
                .cli_handler,
            CliHandler::ServerMeshStatus
        );
        assert_eq!(
            selected(&matches)
                .matches
                .get_one::<String>("data")
                .map(String::as_str),
            Some("/private/server")
        );
    }

    /// The deliberate roster re-genesis is a local, destructive server command with the
    /// server's data folder (#801 U5, R1 (a)).
    #[cfg(all(feature = "plugin-server", feature = "remote"))]
    #[test]
    fn server_roster_regenesis_is_a_local_destructive_command() {
        let registry = registry().unwrap();
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "server",
                "roster",
                "regenesis",
                "--data",
                "/private/server",
                "--json",
            ])
            .unwrap();

        assert_eq!(selected(&matches).path, ["server", "roster", "regenesis"]);
        let action = &registry
            .find(&["server", "roster", "regenesis"])
            .unwrap()
            .action;
        assert_eq!(action.cli_handler, CliHandler::ServerRosterRegenesis);
        assert_eq!(
            action.contract.effect,
            infraternal_plugin_api::ActionEffect::Destructive
        );
        assert_eq!(
            action.contract.dry_run,
            infraternal_plugin_api::CliDryRun::Required
        );
        assert!(!selected(&matches).matches.get_flag("dry_run"));
        assert!(!selected(&matches).matches.get_flag("yes"));
        for (flag, name) in [("--dry-run", "dry_run"), ("--yes", "yes")] {
            let flagged = build(&registry)
                .try_get_matches_from(["infraternal", "server", "roster", "regenesis", flag])
                .unwrap();
            assert!(selected(&flagged).matches.get_flag(name), "{flag}");
        }
        assert_eq!(
            selected(&matches)
                .matches
                .get_one::<String>("data")
                .map(String::as_str),
            Some("/private/server")
        );
    }

    /// The removal route keeps its production bindings, and D334 rejects retain on both steps.
    #[test]
    fn removal_and_retention_inputs_keep_the_production_runtime_bindings() {
        let registry = registry().unwrap();
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "remove-host",
                "00000000-0000-0000-0000-000000000001",
                "--server",
                "https://localhost",
                "--finish",
                "--json",
            ])
            .unwrap();
        assert_eq!(selected(&matches).path, ["remove-host"]);
        assert_eq!(
            selected(&matches)
                .matches
                .get_one::<String>("server_override")
                .map(String::as_str),
            Some("https://localhost")
        );
        assert_eq!(
            registry.find(&["remove-host"]).unwrap().action.cli_handler,
            CliHandler::RemoveHost
        );
        let missing_server = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "remove-host",
                "00000000-0000-0000-0000-000000000001",
            ])
            .expect_err("host removal still requires a server address");
        assert_eq!(
            missing_server.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
        for step in [None, Some("--finish")] {
            let args = [
                "infraternal",
                "remove-host",
                "00000000-0000-0000-0000-000000000001",
                "--server",
                "https://localhost",
                "--retain",
            ];
            let retain = build(&registry)
                .try_get_matches_from(args.into_iter().chain(step))
                .expect_err("removal does not offer to retain the installation");
            assert_eq!(retain.kind(), clap::error::ErrorKind::UnknownArgument);
        }
        let matches = build(&registry)
            .try_get_matches_from([
                "infraternal",
                "__shim",
                "--session",
                "00000000000000000000000000000001",
                "--uid",
                "1000",
                "--exit-retention-ms",
                "700",
                "--readiness",
            ])
            .unwrap();
        assert_eq!(
            selected(&matches)
                .matches
                .get_one::<i64>("exit_retention_ms"),
            Some(&700)
        );
        assert!(selected(&matches).matches.get_flag("readiness"));
    }
}
