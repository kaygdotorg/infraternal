//! Presents declared release actions for an existing server, requiring deliberate edge confirmation [16,201,202,226].
use crate::cli::output::{Exit, emit};
use infraternal_plugin_release::{
    descriptor::{CHANNEL_GET, CHANNEL_SET, EDGE_WARNING, LATEST},
    service::local_channel,
};
use infraternal_server::release_control::CallError;
use serde_json::json;
use std::{
    io::{BufRead, IsTerminal, Read, Write},
    process::ExitCode,
};

/// Decides whether the person has confirmed switching to the `edge` channel.
///
/// Only `edge` needs confirmation, so any other channel (or none) returns `false` and
/// asks nothing. For `edge` the unreviewed-builds warning always goes to standard error.
/// `--yes` confirms at once. Without it, both standard input and standard error must be a
/// terminal, the person must type exactly `yes` (at most 128 bytes are read), and anything
/// else, including a script with no terminal, counts as not confirmed.
fn confirmed(channel: Option<&str>, yes: bool) -> bool {
    if channel != Some("edge") {
        return false;
    }
    eprintln!("{EDGE_WARNING}");
    if yes {
        return true;
    }
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return false;
    }
    let style = infraternal_plugin_api::present::OutputStyle::detect(true);
    eprint!(
        "{}",
        infraternal_plugin_api::present::typed_word_question(
            "Follow edge releases? Type yes to confirm:",
            "yes",
            style.unicode,
            style.color,
        )
    );
    if std::io::stderr().flush().is_err() {
        return false;
    }
    let mut answer = String::new();
    std::io::stdin()
        .lock()
        .take(128)
        .read_line(&mut answer)
        .is_ok()
        && answer.trim() == "yes"
}
/// Refuse implicit server creation and use the same channel rules as the socket API.
///
/// `infraternal server update …` commands are handed to [`crate::server_update_cli::run`],
/// which talks to the running server instead of its database, and `server update adopt`
/// to `crate::server_adopt::run`, which moves this machine's server onto the boot pointer.
///
/// Runs `infraternal server release latest`, `infraternal server channel` (read the
/// channel) or `infraternal server channel <stable|edge> [--yes]` (switch it), as selected
/// by `definition`. `matches` carries `--data` (the server's data folder) and, for a switch,
/// the channel and `--yes`.
///
/// While the server runs, it asks the server through its private control socket
/// (`release.channel.*` and `release.latest`, D436, #892): the running server owns its
/// database, and the server checks who may change the channel. On the unprivileged system
/// server only root may.
///
/// When no server answers, it talks to the existing server's database directly and never
/// creates one. Before opening it, it checks that the data folder and `infraternal.sqlite`
/// belong to the current user, are private (no group or other access) and that the file is a
/// regular file with one link; otherwise it refuses. Root never opens another account's
/// stopped database: that would leave root-owned `-wal`/`-shm` files the server cannot open
/// ([`stopped_server_refused`]). Prints the result (JSON when `json_output`) and returns the
/// exit code: success, or a refusal with the exit code and next step chosen by `classify`.
#[allow(clippy::verbose_bit_mask)]
pub(crate) fn run(
    definition: &infraternal_plugin_api::ActionDefinition,
    matches: &clap::ArgMatches,
    json_output: bool,
) -> ExitCode {
    if definition.command == ["server", "update", "adopt"] {
        #[cfg(all(feature = "remote", target_os = "linux"))]
        return crate::server_adopt::run(matches, json_output);
        #[cfg(not(all(feature = "remote", target_os = "linux")))]
        return refusal(
            "server update adopt",
            json_output,
            "This build cannot move a server onto the boot pointer.",
            "Use the Linux server build.",
            Exit::Usage,
        );
    }
    if definition
        .hosted
        .is_some_and(|source| source.id.starts_with("release.update."))
    {
        return crate::server_update_cli::run(definition, matches, json_output);
    }
    let command = definition.command.join(" ");
    let latest = match definition.hosted.map(|source| source.id) {
        Some(id) if id == LATEST.id => true,
        Some(id) if id == CHANNEL_SET.id => false,
        _ => {
            return refusal(
                &command,
                json_output,
                "That is not a release command.",
                "infraternal server release latest",
                Exit::Usage,
            );
        }
    };
    let channel = if latest {
        None
    } else {
        matches.get_one::<String>("channel").map(String::as_str)
    };
    let yes = !latest && matches.get_flag("yes");
    let data = crate::server_data_directory(
        matches.get_one::<String>("data").map(String::as_str),
        infraternal_status::Roots::detect,
    );
    let Ok(runtime) = tokio::runtime::Runtime::new() else {
        return refusal(
            &command,
            json_output,
            "The command could not start its async runtime.",
            "Free some memory or threads on this host, then run it again.",
            Exit::Failed,
        );
    };
    let confirmation = confirmed(channel, yes);
    let (action, input) = match channel {
        _ if latest => (LATEST.id, json!({})),
        Some(channel) => (
            CHANNEL_SET.id,
            json!({"channel": channel, "confirmed": confirmation}),
        ),
        None => (CHANNEL_GET.id, json!({})),
    };
    let result: Result<serde_json::Value, Failure> = crate::block_on(&runtime, async {
        use std::os::unix::fs::MetadataExt;
        match infraternal_server::release_control::call(&data, action, &input).await {
            Ok(value) => return Ok(value),
            Err(CallError::NotRunning) => {}
            Err(error) => return Err(Failure::Socket(error)),
        }
        let owner = std::fs::symlink_metadata(&data)
            .ok()
            .map(|folder| folder.uid());
        if stopped_server_refused(nix::unistd::geteuid().as_raw(), owner) {
            return Err(Failure::StoppedOtherAccount);
        }
        let directory =
            std::fs::symlink_metadata(&data).map_err(|_| "existing server unavailable")?;
        let file = data.join("infraternal.sqlite");
        let metadata =
            std::fs::symlink_metadata(&file).map_err(|_| "existing server unavailable")?;
        if !directory.is_dir()
            || directory.uid() != nix::unistd::geteuid().as_raw()
            || directory.mode() & 0o077 != 0
            || !metadata.is_file()
            || metadata.uid() != nix::unistd::geteuid().as_raw()
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
        {
            return Err("existing server storage is unsafe".into());
        }
        let channel = local_channel(file, channel.map(str::to_owned), confirmation).await?;
        if latest {
            Ok(infraternal_server::local_release_latest(&data, &channel).await?)
        } else {
            Ok(json!({"channel": channel}))
        }
    });
    // On the unprivileged system server root's release record follows the channel too, after
    // the server's database (plan r4 G4, r5 H7), so the release helper takes the new channel.
    // The record gets the channel the server reports under the record's lock, not `channel`:
    // a concurrent run may have switched the server again since (#892 review P3-2).
    #[cfg(target_os = "linux")]
    if result.is_ok()
        && let Some(channel) = channel
        && let Err(reason) =
            follow_root_channel(&data, || crate::block_on(&runtime, server_channel(&data)))
    {
        return refusal(
            &command,
            json_output,
            &format!(
                "The server accepted {channel}, but root's release record could not follow \
                 it: {reason}."
            ),
            "Run the same command again with sudo.",
            Exit::Failed,
        );
    }
    match result {
        Ok(value) => present(value, &command, json_output),
        Err(error) => {
            let (message, next, exit) = classify(error);
            refusal(&command, json_output, &message, next, exit)
        }
    }
}

/// Make root's release record follow the running server's channel after it saved a new one,
/// when root runs this for the unprivileged system server whose data folder is `data` (D436,
/// #892). Anyone else, or any other server, has no root record to change.
///
/// `read_server` asks the server for its channel; it runs only with the record's lock held
/// (see [`crate::release_install::follow_server_channel`] for why).
///
/// # Errors
/// A plain reason from [`crate::release_install::follow_channel`].
#[cfg(target_os = "linux")]
fn follow_root_channel(
    data: &std::path::Path,
    read_server: impl FnOnce() -> Result<String, String>,
) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let unprivileged = std::fs::symlink_metadata(data).is_ok_and(|folder| {
        infraternal_server::system_scope::unprivileged_system(folder.uid(), data)
    });
    if !nix::unistd::geteuid().is_root() || !unprivileged {
        return Ok(());
    }
    crate::release_install::follow_channel(read_server).map(|_| ())
}

/// The release channel the server whose data folder is `data` holds right now, asked over its
/// control socket (`release.channel.get`).
///
/// # Errors
/// A plain reason when the server did not answer with a channel; the caller then writes
/// nothing (fail closed), because the record must never get a channel the server may not hold.
#[cfg(target_os = "linux")]
async fn server_channel(data: &std::path::Path) -> Result<String, String> {
    const UNREAD: &str = "the server's current channel could not be read, so the record was \
                          left as it was";
    let answer = infraternal_server::release_control::call(data, CHANNEL_GET.id, &json!({}))
        .await
        .map_err(|_| UNREAD.to_owned())?;
    answer["channel"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| UNREAD.to_owned())
}

/// Why a release command failed, before [`classify`] puts it into words.
enum Failure {
    /// A fixed sentence from the release service on the stopped-server path.
    Local(&'static str),
    /// The running server's control socket did not give the action's answer.
    Socket(CallError),
    /// Root asked about a stopped server that runs as another account
    /// ([`stopped_server_refused`]).
    StoppedOtherAccount,
}

impl From<&'static str> for Failure {
    /// A local service sentence, so `?` works on the stopped-server path.
    fn from(error: &'static str) -> Self {
        Self::Local(error)
    }
}

/// Whether a client running as `me` must not open a stopped server's database whose data
/// folder `owner` owns (D436, #892, plan r3 F10).
///
/// Root opening another account's SQLite would create root-owned `-wal` and `-shm` files that
/// the server, running as that account, could then not open. Root on a root-owned folder, and
/// every account on its own folder, still opens it as before. A folder whose owner cannot be
/// read is left to the private-storage check that follows.
#[must_use]
fn stopped_server_refused(me: u32, owner: Option<u32>) -> bool {
    me == 0 && owner.is_some_and(|owner| owner != 0)
}

/// Each cause of a failed release command gets its own sentence, next step and exit code
/// (D303). Raw machine text is never shown: only the service's and the server's own fixed
/// sentences, so nothing from the machine leaks into output.
fn classify(error: Failure) -> (String, &'static str, Exit) {
    match error {
        Failure::Local(EDGE_WARNING) => (EDGE_WARNING.to_owned(), EDGE_NEXT, Exit::NotAllowed),
        Failure::Socket(CallError::Refused(reason)) if reason == EDGE_WARNING => {
            (reason, EDGE_NEXT, Exit::NotAllowed)
        }
        Failure::Local("existing server storage is unsafe") => (
            "The server's data directory is not private to this account.".to_owned(),
            "Run this as the account that owns the server's data directory.",
            Exit::NotAllowed,
        ),
        Failure::StoppedOtherAccount => (
            "The server is stopped, and root does not open another account's server database."
                .to_owned(),
            "Start the server, then run this again.",
            Exit::Unreachable,
        ),
        Failure::Socket(CallError::NotAllowed) => (
            "The server refused: not permitted.".to_owned(),
            "Only root or the account the server runs as may ask it. Run it with sudo on the \
             server.",
            Exit::NotAllowed,
        ),
        Failure::Socket(CallError::Refused(reason)) if reason == "not permitted" => (
            "The server refused: only root may change this server's release channel.".to_owned(),
            "Run it with sudo on the server.",
            Exit::NotAllowed,
        ),
        Failure::Socket(CallError::Refused(reason)) => (
            format!("The server refused: {reason}"),
            "Check the server's log, then run this again.",
            Exit::Failed,
        ),
        Failure::Socket(CallError::Closed | CallError::Broken | CallError::Challenge(_)) => (
            "The server's answer could not be read.".to_owned(),
            "Run it again; if it keeps failing, check the server's log.",
            Exit::Failed,
        ),
        Failure::Local(_) | Failure::Socket(CallError::NotRunning) => (
            "No infraternal server was found here: this machine runs none, or its data is in \
             another folder."
                .to_owned(),
            "Run this on the server machine, or pass --data with the server's data folder.",
            Exit::NotFound,
        ),
    }
}

/// The next step after the edge warning stopped a switch.
const EDGE_NEXT: &str =
    "Confirm explicitly on a TTY or pass --yes to acknowledge unreviewed edge builds.";

/// Prints a successful release read and returns success.
///
/// The message is the service's own `message` when it has one, otherwise
/// "Release channel: <channel>" (default `stable`), plus the verified version when known.
/// The whole service answer is kept in the result under `release`.
fn present(value: serde_json::Value, command: &str, json_output: bool) -> ExitCode {
    use crate::cli::output::{CommandResult, CommandState};
    let message = value.get("message").and_then(|v| v.as_str()).map_or_else(
        || {
            let channel = value["channel"].as_str().unwrap_or("stable");
            value.get("version").and_then(|v| v.as_str()).map_or_else(
                || format!("Release channel: {channel}"),
                |version| format!("Release channel: {channel}; verified version: {version}"),
            )
        },
        str::to_owned,
    );
    let next = value
        .get("next")
        .and_then(|v| v.as_str())
        .unwrap_or("Read the selected channel with infraternal server release latest.")
        .to_owned();
    let data =
        serde_json::Value::Object(serde_json::Map::from_iter([("release".to_owned(), value)]));
    let result =
        CommandResult::new(command, CommandState::Ready, message, data).with_next_step(next);
    crate::print_result(&result, json_output, false);
    ExitCode::SUCCESS
}

/// Prints a failed release command with its next step and returns `exit`.
fn refusal(command: &str, json_output: bool, message: &str, next: &str, exit: Exit) -> ExitCode {
    use crate::cli::output::{CommandResult, CommandState};
    let result =
        CommandResult::new(command, CommandState::Failed, message, json!({})).with_next_step(next);
    emit(result, json_output, exit)
}

#[cfg(test)]
mod tests {
    //! The stopped-server rule on its own, with uids as values (D436, #892).
    use super::stopped_server_refused;

    /// Root never opens a stopped server database another account owns; everyone else, and
    /// root on its own folder, keeps the direct path.
    #[test]
    fn channel_stopped_server_root_only_opens_its_own_database() {
        assert!(stopped_server_refused(0, Some(60_600)));
        assert!(!stopped_server_refused(0, Some(0)));
        assert!(!stopped_server_refused(0, None));
        assert!(!stopped_server_refused(1000, Some(1000)));
        assert!(!stopped_server_refused(1000, Some(60_600)));
    }
}
