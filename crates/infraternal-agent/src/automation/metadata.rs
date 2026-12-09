//! Defines session command inputs, help and skills once for the CLI and local handler (D16/D314).
use infraternal_plugin_api::{
    ActionContract, ActionDefinition, ActionEffect, ActionTarget, CliDryRun, CliHandler, JsonSchema,
};

/// One session verb as the CLI shows it: its words, help and the fields it takes.
struct Verb {
    /// Subcommand after `sessions`; empty for the bare list.
    name: &'static str,
    /// One-line help.
    description: &'static str,
    /// Fields given by position, in order.
    positionals: &'static [&'static str],
    /// Fields that must be present.
    required: &'static [&'static str],
    /// Optional `--flag` fields beyond the positionals.
    optional: &'static [&'static str],
    /// Fields the CLI adapter fills in itself and help does not show.
    hidden: &'static [&'static str],
    /// Example invocation without the program name.
    invocation: &'static str,
    /// What the example does.
    example: &'static str,
}

/// Every `infraternal sessions` verb (D314). `read` is D311's `capture`.
const VERBS: &[Verb] = &[
    Verb {
        name: "",
        description: "List saved sessions on this host.",
        positionals: &["host"],
        required: &[],
        optional: &[],
        hidden: &["after"],
        invocation: "sessions local --json",
        example: "List the session names and IDs.",
    },
    Verb {
        name: "new",
        description: "Create a saved session on this host.",
        positionals: &["host", "command"],
        required: &["host", "name"],
        optional: &[],
        hidden: &[],
        invocation: "sessions new local --name scratch --json -- cat",
        example: "Create a named saved session running cat. Put infraternal options before --.",
    },
    Verb {
        name: "send",
        description: "Send text to a saved session.",
        positionals: &["target", "text"],
        required: &["target", "text"],
        optional: &[],
        hidden: &[],
        invocation: r"sessions send local:scratch $'hello\n' --json",
        example: "Send a complete line in Bash or Zsh. Include the newline for Enter.",
    },
    Verb {
        name: "read",
        description: "Read retained output from a saved session.",
        positionals: &["target"],
        required: &["target", "last"],
        optional: &[],
        hidden: &[],
        invocation: "sessions read local:scratch --last 10 --json",
        example: "Read up to ten lines of retained output.",
    },
    Verb {
        name: "wait",
        description: "Wait until a saved session goes quiet or prints matching text.",
        positionals: &["target"],
        required: &["target"],
        optional: &["until_idle", "match", "timeout", "from"],
        hidden: &[],
        invocation: r"sessions wait local:build --match 'done|error' --timeout 10m --json",
        example: "Wait up to ten minutes for a line containing done or error.",
    },
    Verb {
        name: "watch",
        description: "Follow a saved session's output, read-only, until it ends or you press Ctrl-C.",
        positionals: &["target"],
        required: &["target"],
        optional: &[],
        hidden: &["from"],
        invocation: "sessions watch local:build",
        example: "Print new output from the build session as it arrives.",
    },
    Verb {
        name: "rename",
        description: "Give a saved session a new name.",
        positionals: &["target", "name"],
        required: &["target", "name"],
        optional: &[],
        hidden: &[],
        invocation: "sessions rename local:scratch build --json",
        example: "Rename the session scratch to build.",
    },
    Verb {
        name: "close",
        description: "Request a saved session to stop.",
        positionals: &["target"],
        required: &["target"],
        optional: &[],
        hidden: &[],
        invocation: "sessions close local:scratch --json",
        example: "Request closure of the saved session.",
    },
];

/// The input schema for one session field. Every verb shares these meanings.
fn field_schema(field: &str) -> JsonSchema {
    match field {
        "command" => JsonSchema::array(
            JsonSchema::string("Literal program argument."),
            "Program and literal arguments after --.",
        ),
        "last" => JsonSchema::integer("Maximum trailing lines to read, from 1 to 10000."),
        "host" => JsonSchema::string("This host's hostname, or local."),
        "name" => JsonSchema::string(
            "Unique session name, up to 64 letters, digits, dots, dashes or underscores.",
        ),
        "target" => JsonSchema::string("Saved session as <host>:<session>."),
        "until_idle" => JsonSchema::string(
            "Finish once the session has printed nothing for this long, such as 2s or 500ms.",
        ),
        "match" => JsonSchema::string(
            "Finish once the session's visible text matches this regular expression.",
        ),
        "timeout" => JsonSchema::string("Give up after this long, such as 30s or 10m. Default 5m."),
        "after" => JsonSchema::string("Private page cursor for the CLI adapter."),
        "from" => {
            JsonSchema::integer("Output cursor to start from, as returned by send, wait or watch.")
        }
        _ => JsonSchema::string("Exact text to send, with no added Enter."),
    }
}

/// Register the local session verbs and examples for CLI help and generated skills.
pub(super) fn actions() -> Vec<ActionDefinition> {
    VERBS.iter().map(|verb| {
        let mut fields = vec![("state".to_owned(), JsonSchema::string("Private state folder of the local infraternal agent."))];
        for field in verb.positionals.iter().chain(verb.required).chain(verb.optional).chain(verb.hidden) {
            if fields.iter().any(|(name, _)| name == field) { continue; }
            fields.push(((*field).to_owned(), field_schema(field)));
        }
        let path = if verb.name.is_empty() { vec!["sessions"] } else { vec!["sessions", verb.name] };
        ActionDefinition::new(path, verb.description,
            "Automate your own sessions from a saved shell on this host.",
            ["Run from a saved infraternal session on this account.",
             "Use local for this host; cross-host access requires an access rule and approval.",
             "Use --json for the stable result; use the app for interactive terminal access."],
            JsonSchema::object(fields, verb.required.iter().map(|field| (*field).to_owned())),
            JsonSchema::command_result_with(output_schema(verb.name)),
            ActionContract::new(ActionTarget::Session,
                if matches!(verb.name, "" | "read" | "wait" | "watch") { ActionEffect::Read } else { ActionEffect::Write },
                format!("sessions.{}", if verb.name.is_empty() { "list" } else { verb.name }), CliDryRun::Unsupported))
            .with_cli_handler(CliHandler::Sessions)
            .with_cli_positionals(verb.positionals.to_vec())
            .with_cli_hidden_inputs(verb.hidden.to_vec())
            .with_example(verb.invocation, verb.example)
    }).collect()
}

/// Describe the verb's success data and any target suggestion returned on a miss.
fn output_schema(verb: &str) -> JsonSchema {
    let row = || {
        JsonSchema::object(
            [
                ("id".to_owned(), JsonSchema::string("Stable session UUID.")),
                (
                    "name".to_owned(),
                    JsonSchema::string("Saved name, or UUID for unnamed sessions."),
                ),
                ("host".to_owned(), JsonSchema::string("The local host.")),
            ],
            ["id".to_owned(), "name".to_owned(), "host".to_owned()],
        )
    };
    let mut properties = match verb {
        "" => vec![(
            "sessions".to_owned(),
            JsonSchema::array(row(), "Available sessions on this account."),
        )],
        "new" | "rename" => vec![("session".to_owned(), row())],
        "send" => vec![
            (
                "bytes_sent".to_owned(),
                JsonSchema::integer("Bytes acknowledged written to the PTY."),
            ),
            (
                "from".to_owned(),
                JsonSchema::integer(
                    "Output cursor before the text was sent, for wait --from to look only at its output.",
                ),
            ),
        ],
        "read" => vec![
            (
                "text".to_owned(),
                JsonSchema::string("Trailing retained output, with lossy UTF-8 replacement."),
            ),
            (
                "truncated".to_owned(),
                JsonSchema::boolean(
                    "Earlier output was omitted to fit the requested lines or bounded reply.",
                ),
            ),
            (
                "snapshot".to_owned(),
                JsonSchema::boolean("Screen recovery replaced unavailable exact output."),
            ),
        ],
        "wait" => vec![
            (
                "reason".to_owned(),
                JsonSchema::string("Why the wait finished: idle, match or exited."),
            ),
            (
                "matched".to_owned(),
                JsonSchema::string("The visible text that matched, for --match."),
            ),
            (
                "from".to_owned(),
                JsonSchema::integer("Output cursor at the moment the wait finished."),
            ),
        ],
        "watch" => vec![
            (
                "text".to_owned(),
                JsonSchema::string(
                    "New output since the previous chunk, with lossy UTF-8 replacement.",
                ),
            ),
            (
                "from".to_owned(),
                JsonSchema::integer("Output cursor to continue from."),
            ),
            (
                "gap".to_owned(),
                JsonSchema::boolean(
                    "Some output scrolled out of the retained buffer and was skipped.",
                ),
            ),
            (
                "ended".to_owned(),
                JsonSchema::boolean("The session's program has exited."),
            ),
        ],
        _ => vec![
            ("session".to_owned(), row()),
            (
                "close_requested".to_owned(),
                JsonSchema::boolean("Closure was requested; process exit is not implied."),
            ),
        ],
    };
    if matches!(
        verb,
        "read" | "send" | "close" | "wait" | "watch" | "rename"
    ) {
        properties.push((
            "suggested_session".to_owned(),
            JsonSchema::string(
                "Similar session name offered when the requested session is absent.",
            ),
        ));
    }
    JsonSchema::object(properties, std::iter::empty())
}
