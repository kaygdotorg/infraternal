//! Turns a command-line parse failure into the shared result: it names the argument at fault, never its value (#239, D299).
//!
//! Clap's own text is right for people at a terminal. A script or an AI tool that
//! passed `--json` needs the same facts in the envelope: which command, which argument,
//! what to do. Values are never echoed: a mistyped argument can hold a URL, a path or a
//! secret, and the error must be safe to log.

use clap::{
    Command,
    error::{ContextKind, ContextValue, ErrorKind},
};
use serde_json::{Value, json};

use super::output::{CommandResult, CommandState};

/// The deepest command path the typed words reach, e.g. `["server", "restart"]`.
/// Options are skipped. The walk stops at the first word that is not a subcommand: matching
/// later words would name the wrong command, e.g. `server mesh status` on a build without
/// `server` would be reported as `mesh status` (#802).
fn command_path(root: &Command, args: &[String]) -> Vec<String> {
    let mut path = Vec::new();
    let mut current = root;
    for word in args {
        if word.starts_with('-') {
            continue;
        }
        let Some(next) = current.find_subcommand(word) else {
            break;
        };
        path.push(word.clone());
        current = next;
    }
    path
}

/// True when the typed words ask for the `server` command group and this build has none.
///
/// The server runs only on Linux (D20), so macOS builds leave the group out. A person who
/// types `infraternal server init` on a Mac should learn why and what to do instead, not
/// read a generic "unknown command" (#802, D311). Only the literal word `server` is
/// compared; nothing typed is echoed.
fn asks_for_missing_server(root: &Command, args: &[String], kind: ErrorKind) -> bool {
    kind == ErrorKind::InvalidSubcommand
        && root.find_subcommand("server").is_none()
        && args
            .iter()
            .find(|word| !word.starts_with('-'))
            .map(String::as_str)
            == Some("server")
}

/// The refusal for `server …` typed on a Mac, whose builds have no server (see
/// [`asks_for_missing_server`]); `None` for every other parse failure and on Linux.
///
/// The caller exits as not allowed rather than as a usage error: the words are right, this
/// machine is the wrong place for them (D303).
#[must_use]
pub fn server_elsewhere(
    root: &Command,
    args: &[String],
    error: &clap::Error,
) -> Option<CommandResult<Value>> {
    (cfg!(target_os = "macos") && asks_for_missing_server(root, args, error.kind()))
        .then(server_elsewhere_result)
}

/// The refusal sentence and next step behind [`server_elsewhere`].
fn server_elsewhere_result() -> CommandResult<Value> {
    CommandResult::new(
        "server",
        CommandState::Refused,
        "The infraternal server runs only on Linux. This machine can join a server with infraternal up <server>.",
        json!({}),
    )
    .with_next_step("infraternal up <server>")
}

/// An option or placeholder name such as `--server` or `<HOST>`, with any value removed;
/// `None` when the text must not be repeated.
///
/// `typed` says where clap took the text from. For an unknown argument it is what the
/// person typed, which may be a pasted key, a URL with a password or a path: only `-x` (one
/// letter) or `--` followed by a [`plain_word`] is repeated, never a `<…>` (#794). For other
/// errors clap names its own definitions (`--server <SERVER>`, `<HOST>`), which are safe to
/// show, still bounded to short names. A list placeholder from clap keeps its name without
/// the `...` clap adds (`<TMUX-COMMAND>...` → `<TMUX-COMMAND>`, #797); typed text is never
/// trimmed.
fn argument_name(raw: &str, typed: bool) -> Option<String> {
    let first = raw.split_whitespace().next()?;
    let first = first.split('=').next()?;
    let first = if typed {
        first
    } else {
        first.strip_suffix("...").unwrap_or(first)
    };
    let short =
        first.len() == 2 && first.starts_with('-') && first.as_bytes()[1].is_ascii_alphabetic();
    let long = first
        .strip_prefix("--")
        .is_some_and(|name| plain_word(name).is_some());
    let placeholder = !typed
        && first
            .strip_prefix('<')
            .and_then(|rest| rest.strip_suffix('>'))
            .is_some_and(|name| {
                !name.is_empty()
                    && name.len() <= 40
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            });
    (short || long || placeholder).then(|| first.to_owned())
}

/// Longest single word [`plain_word`] repeats back. The longest real command word is
/// about a dozen letters; a pasted token is far longer.
const MAX_ECHOED_WORD: usize = 20;
/// Most words [`command_words`] repeats back; no command path is deeper.
const MAX_ECHOED_WORDS: usize = 3;

/// A typed word that is safe to repeat back: one that looks like a command word, such as
/// `stauts` or `extra`.
///
/// Repeating it tells the person what was not understood. Only lowercase letters and `-`
/// qualify, up to [`MAX_ECHOED_WORD`] bytes: API keys and poll tokens are long base64url
/// strings with capitals, digits or `_`, so a pasted secret is never echoed to the terminal
/// or into `--json`, and neither is a URL, a path or anything with `@`, `:` or `=` (#794).
pub(crate) fn plain_word(raw: &str) -> Option<String> {
    let plain = !raw.is_empty()
        && raw.len() <= MAX_ECHOED_WORD
        && !raw.starts_with('-')
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'-');
    plain.then(|| raw.to_owned())
}

/// The typed command path joined by spaces, when every word is a [`plain_word`] and there
/// are at most [`MAX_ECHOED_WORDS`]; `None` means it must not be repeated.
pub(crate) fn command_words(words: &[&str]) -> Option<String> {
    if words.is_empty() || words.len() > MAX_ECHOED_WORDS {
        return None;
    }
    words
        .iter()
        .map(|word| plain_word(word))
        .collect::<Option<Vec<_>>>()
        .map(|words| words.join(" "))
}

/// Collects the strings clap attached to a parse error under `kind`, whatever shape it used
/// (one string, several, or styled text). Returns an empty list when the error has none.
fn context_strings(error: &clap::Error, kind: ContextKind) -> Vec<String> {
    match error.get(kind) {
        Some(ContextValue::String(value)) => vec![value.clone()],
        Some(ContextValue::Strings(values)) => values.clone(),
        Some(ContextValue::StyledStr(value)) => vec![value.to_string()],
        Some(ContextValue::StyledStrs(values)) => values.iter().map(ToString::to_string).collect(),
        _ => Vec::new(),
    }
}

/// The envelope for `--help` or `--version` under `--json`: the text a person would have read.
///
/// `args` are the typed words without the program name; they pick which command's help this is.
/// The result is `Ready`, with the text under `help` (or `version` for `--version`).
#[must_use]
pub fn help_result(root: &Command, args: &[String], error: &clap::Error) -> CommandResult<Value> {
    let path = command_path(root, args);
    let command = if path.is_empty() {
        "infraternal".to_owned()
    } else {
        path.join(" ")
    };
    let is_version = error.kind() == ErrorKind::DisplayVersion;
    let text = error.to_string();
    CommandResult::new(
        command,
        CommandState::Ready,
        if is_version {
            "The version of this build."
        } else {
            "Help for this command."
        },
        if is_version {
            json!({ "version": text.trim_end() })
        } else {
            json!({ "help": text.trim_end() })
        },
    )
}

/// Whether `word` under `path` is a command this build leaves out only because the host
/// is not Linux.
///
/// The mesh node actions (`peers`, `routes`) are bound on Linux only for now; elsewhere
/// the mesh plugin has just its service actions (status, up, down). Without this, a person
/// who runs `infraternal mesh peers` on a Mac reads that the command does not exist
/// (#833, docs/CLI 18073a877b). `linux` is passed in so tests cover both answers.
fn linux_only_here(path: &[String], word: &str, linux: bool) -> bool {
    !linux && matches!(path, [only] if only == "mesh") && matches!(word, "peers" | "routes")
}

/// Build the envelope for a parse failure of the typed `args` (without the program name).
///
/// The result is `Refused` and carries a plain sentence naming the command and the argument at
/// fault (never the value typed), the argument under the `usage` key, and a next step that
/// points at `<command> --help`.
#[must_use]
pub fn result(root: &Command, args: &[String], error: &clap::Error) -> CommandResult<Value> {
    let path = command_path(root, args);
    let shown = if path.is_empty() {
        "infraternal".to_owned()
    } else {
        format!("infraternal {}", path.join(" "))
    };
    // For an unknown argument, clap's InvalidArg is what was typed; otherwise it is clap's
    // own definition of the argument (see `argument_name`).
    let typed = error.kind() == ErrorKind::UnknownArgument;
    let raw_args = context_strings(error, ContextKind::InvalidArg);
    let names: Vec<String> = raw_args
        .iter()
        .filter_map(|raw| argument_name(raw, typed))
        .collect();
    let argument = names.first().cloned();
    // An unknown option that cannot be named safely (a pasted key after `--`, a URL).
    let unnamed_option =
        typed && argument.is_none() && raw_args.iter().any(|raw| raw.starts_with('-'));
    // The plain word that was not understood, when it is safe to repeat (#794).
    let word = context_strings(error, ContextKind::InvalidSubcommand)
        .into_iter()
        .chain(context_strings(error, ContextKind::InvalidArg))
        .find_map(|raw| plain_word(&raw));
    let suggestion = context_strings(error, ContextKind::SuggestedSubcommand)
        .into_iter()
        .find_map(|raw| plain_word(&raw));
    let message = match error.kind() {
        ErrorKind::UnknownArgument if unnamed_option => format!("{shown} has no such option."),
        ErrorKind::UnknownArgument => match (&argument, &word) {
            (Some(name), _) => format!("{shown} has no option {name}."),
            (None, Some(word)) => format!("{shown} does not take the argument {word}."),
            (None, None) => format!("{shown} was given an argument it does not accept."),
        },
        ErrorKind::InvalidSubcommand => match (&word, &suggestion) {
            (Some(word), _) if linux_only_here(&path, word, cfg!(target_os = "linux")) => {
                format!(
                    "{shown} {word} works on Linux only for now. On this host, use {shown} status, up or down."
                )
            }
            (Some(word), Some(suggestion)) => {
                format!("{shown} has no command {word}. Did you mean {suggestion}?")
            }
            (Some(word), None) => format!("{shown} has no command {word}."),
            (None, _) => format!("{shown} has no command in this position."),
        },
        ErrorKind::MissingRequiredArgument => {
            format!("{shown} needs {}.", names.join(" and "))
        }
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => match &argument {
            Some(name) => format!("The value given for {name} is not valid."),
            None => "A value given on the command line is not valid.".to_owned(),
        },
        ErrorKind::ArgumentConflict => match &argument {
            Some(name) => format!("{name} cannot be combined with the other options given."),
            None => "Some options given cannot be combined.".to_owned(),
        },
        _ => "The command line is not valid.".to_owned(),
    };
    let text = match (error.kind(), &argument) {
        (ErrorKind::UnknownArgument, Some(name)) => format!("Unknown option {name}."),
        (ErrorKind::UnknownArgument, None) if unnamed_option => "Unknown option.".to_owned(),
        (ErrorKind::InvalidValue | ErrorKind::ValueValidation, Some(name)) => {
            format!("{name} needs a different value.")
        }
        (ErrorKind::ArgumentConflict, Some(name)) => {
            format!("{name} conflicts with another option.")
        }
        _ => message.clone(),
    };
    CommandResult::new(
        if path.is_empty() {
            "infraternal".to_owned()
        } else {
            path.join(" ")
        },
        CommandState::Refused,
        message,
        json!({}),
    )
    .with_argument("usage", argument)
    .with_next_step(format!("{shown} --help"))
    .with_text_message(text)
    .with_text_next(vec![format!(
        "See the available options with {shown} --help."
    )])
}

#[cfg(test)]
mod tests {
    //! Usage errors name the argument and never echo a value.

    use clap::{Arg, ArgAction, Command};

    use super::{asks_for_missing_server, linux_only_here, result};

    /// Plain text output for checking what a person would read.
    const PLAIN: super::super::output::RenderOptions = super::super::output::RenderOptions {
        terminal: false,
        color: infraternal_plugin_api::present::ColorDepth::None,
        hyperlinks: false,
        width: 80,
    };

    fn tree() -> Command {
        Command::new("infraternal").subcommand(
            Command::new("remove-host")
                .arg(Arg::new("server").long("server").required(true))
                .arg(Arg::new("host").required(true))
                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue)),
        )
    }

    fn fail(args: &[&str]) -> (Vec<String>, clap::Error) {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        let error = tree()
            .try_get_matches_from(std::iter::once("infraternal".to_owned()).chain(args.clone()))
            .expect_err("invalid arguments");
        (args, error)
    }

    #[test]
    fn an_unknown_option_is_named_without_its_value() {
        let (args, error) = fail(&["remove-host", "--bogus=hunter2", "x", "--server", "y"]);
        let result = result(&tree(), &args, &error);
        let json = serde_json::to_string(&result).expect("serialize");
        assert!(json.contains("\"argument\":\"--bogus\""), "{json}");
        assert!(!json.contains("hunter2"), "{json}");
        assert_eq!(result.command, "remove-host");
        assert!(!result.ok);
    }

    #[test]
    fn missing_arguments_are_listed_by_name() {
        let (args, error) = fail(&["remove-host"]);
        let result = result(&tree(), &args, &error);
        assert!(result.message.contains("--server"), "{}", result.message);
        assert!(result.message.contains("<host>") || result.message.contains("<HOST>"));
    }

    /// A mistyped command is named, with the closest real one (#794).
    #[test]
    fn a_mistyped_plain_word_is_named_with_a_suggestion() {
        let (args, error) = fail(&["remove-hots"]);
        let result = result(&tree(), &args, &error);
        assert_eq!(
            result.message,
            "infraternal has no command remove-hots. Did you mean remove-host?"
        );
    }

    /// An extra plain argument is named instead of "an argument it does not accept" (#794).
    #[test]
    fn an_extra_plain_argument_is_named() {
        let (args, error) = fail(&["remove-host", "x", "extra", "--server", "y"]);
        let result = result(&tree(), &args, &error);
        assert_eq!(
            result.message,
            "infraternal remove-host does not take the argument extra."
        );
    }

    /// Pasted secrets are never repeated: a 43-character base64url token, a mixed-case
    /// secret, or a long path of words is left unnamed (#794).
    #[test]
    fn tokens_and_mixed_case_words_are_never_echoed() {
        let token = "q3Vt7x_9ZkLm2Pn8Rs4Tw6Yb1Cd5Ef0GhJiKlMnOpQr";
        assert_eq!(token.len(), 43);
        for secret in [
            token,
            "Hunter2",
            "hunter2",
            "abc_def",
            "aaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert_eq!(super::plain_word(secret), None, "{secret}");
            let (args, error) = fail(&[secret]);
            let json = serde_json::to_string(&result(&tree(), &args, &error)).expect("serialize");
            assert!(!json.contains(secret), "{json}");
        }
        assert_eq!(
            super::command_words(&["hosts", "list"]).as_deref(),
            Some("hosts list")
        );
        assert_eq!(super::command_words(&["hosts", token]), None);
        assert_eq!(super::command_words(&["a", "b", "c", "d"]), None);
        assert_eq!(super::command_words(&[]), None);
    }

    /// Text that clap reports as an unknown argument is never repeated unless it is a short
    /// option name: not a token after `--`, not a URL with a password, and not a `<…>`
    /// typed as an argument. Checked in the JSON message, the JSON `argument` field and
    /// the text (#794).
    #[test]
    fn unknown_arguments_that_look_like_secrets_are_never_echoed() {
        let token = "q3Vt7x_9ZkLm2Pn8Rs4Tw6Yb1Cd5Ef0GhJiKlMnOpQr";
        let dashed = format!("--{token}");
        let bracketed = format!("<{token}>");
        for (typed, secret) in [
            (vec![dashed.as_str()], token),
            (vec!["--https://user:pw@host/x"], "pw@host"),
            (
                vec!["remove-host", "x", bracketed.as_str(), "--server", "y"],
                token,
            ),
        ] {
            let (args, error) = fail(&typed);
            let result = result(&tree(), &args, &error);
            let json = serde_json::to_string(&result).expect("serialize");
            assert!(!json.contains(secret), "{json}");
            let text = super::super::output::render_pretty(&result, PLAIN).expect("text");
            assert!(!text.contains(secret), "{text}");
            assert!(!result.message.contains(secret), "{}", result.message);
        }
        let (args, error) = fail(&[dashed.as_str()]);
        let result = result(&tree(), &args, &error);
        assert_eq!(result.message, "infraternal has no such option.");
        let text = super::super::output::render_pretty(&result, PLAIN).expect("text");
        assert!(text.starts_with("Unknown option.\n"), "{text}");
        // Real option names are still named.
        let (args, error) = fail(&["remove-host", "--bogus", "x", "--server", "y"]);
        assert_eq!(
            result_message(&args, &error),
            "infraternal remove-host has no option --bogus."
        );
    }

    /// The headline for `args`.
    fn result_message(args: &[String], error: &clap::Error) -> String {
        result(&tree(), args, error).message
    }

    /// A list placeholder loses clap's `...`; a name with a space is not a placeholder at all.
    #[test]
    fn a_missing_list_argument_is_named_without_its_dots() {
        assert_eq!(
            super::argument_name("<TMUX-COMMAND>...", false),
            Some("<TMUX-COMMAND>".to_owned())
        );
        assert_eq!(
            super::argument_name("<HOST>", false),
            Some("<HOST>".to_owned())
        );
        assert_eq!(super::argument_name("TMUX COMMAND", false), None);
    }

    #[test]
    fn a_wrong_command_names_only_a_plain_word() {
        let (args, error) = fail(&["https://user:pw@example.test/x"]);
        let json = serde_json::to_string(&result(&tree(), &args, &error)).expect("serialize");
        assert!(!json.contains("pw@"), "{json}");
    }

    /// The command path ends at the first word that is not a subcommand, so a later word that
    /// happens to be a command name is not blamed for the mistake (#802).
    #[test]
    fn an_unknown_word_stops_the_command_path() {
        // `bogus remove-host` must not be reported as a mistake inside `remove-host`.
        let (args, error) = fail(&["bogus", "remove-host"]);
        let result = result(&tree(), &args, &error);
        assert_eq!(result.command, "infraternal");
    }

    /// `server …` is recognised as asking for the missing server group only when the build has
    /// none and the first plain word is literally `server` (#802).
    #[test]
    fn server_words_are_recognised_only_without_a_server_group() {
        let (args, error) = fail(&["server", "init"]);
        assert!(asks_for_missing_server(&tree(), &args, error.kind()));
        let (args, error) = fail(&["bogus", "server"]);
        assert!(!asks_for_missing_server(&tree(), &args, error.kind()));
        let with_server = tree().subcommand(Command::new("server"));
        assert!(!asks_for_missing_server(
            &with_server,
            &["server".to_owned()],
            error.kind()
        ));
    }

    /// `mesh peers` and `mesh routes` on a host without them say they are Linux-only,
    /// instead of claiming the command does not exist (#833). Other words and Linux
    /// keep the usual answer.
    #[test]
    fn linux_only_mesh_commands_say_so_elsewhere() {
        let mesh = ["mesh".to_owned()];
        assert!(linux_only_here(&mesh, "peers", false));
        assert!(linux_only_here(&mesh, "routes", false));
        assert!(!linux_only_here(&mesh, "peers", true));
        assert!(!linux_only_here(&mesh, "pears", false));
        assert!(!linux_only_here(&["hosts".to_owned()], "peers", false));

        let root = Command::new("infraternal").subcommand(
            Command::new("mesh")
                .subcommand(Command::new("status"))
                .subcommand(Command::new("up"))
                .subcommand(Command::new("down")),
        );
        let args = vec!["mesh".to_owned(), "peers".to_owned()];
        let error = root
            .clone()
            .try_get_matches_from(std::iter::once("infraternal".to_owned()).chain(args.clone()))
            .expect_err("peers is not bound in this tree");
        let message = result(&root, &args, &error).message;
        if cfg!(target_os = "linux") {
            assert_eq!(message, "infraternal mesh has no command peers.");
        } else {
            assert_eq!(
                message,
                "infraternal mesh peers works on Linux only for now. On this host, use infraternal mesh status, up or down."
            );
        }
    }
}
