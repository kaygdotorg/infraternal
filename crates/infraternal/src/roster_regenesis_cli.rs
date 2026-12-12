//! `infraternal server roster regenesis`: the operator's step for a deliberate roster
//! re-genesis (#801 U5, owner R1 (a); runbook docs/operations/roster-regenesis.md).
//!
//! Runs only as root, on the server host, with the server stopped. The work and its rules live
//! in `infraternal_server::roster_regenesis`; this module checks the account, picks the UTC stamp
//! for the moved keeper folder and puts the outcome into words.
//!
//! The command is destructive, so it changes something only with `--yes`. `--dry-run` runs
//! every check and shows where the keeper folder would go; with neither flag it changes nothing
//! and asks for the dry run first. `--dry-run` wins when both are given.

use std::{path::Path, process::ExitCode};

use crate::cli::output::{CommandResult, CommandState, Exit, emit};
use infraternal_server::roster_regenesis::{RegenesisError, Requested, preview, request};

/// The command's name in results.
const COMMAND: &str = "server roster regenesis";

/// What this run of the command may do, from its flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// No flag: change nothing, ask for the dry run.
    Ask,
    /// `--dry-run`: check everything, change nothing.
    Review,
    /// `--yes` (without `--dry-run`): start the roster over.
    Apply,
}

impl Step {
    /// Read the step from the `--dry-run` and `--yes` flags; the dry run wins.
    pub(crate) fn from_flags(dry_run: bool, yes: bool) -> Self {
        match (dry_run, yes) {
            (true, _) => Self::Review,
            (false, true) => Self::Apply,
            (false, false) => Self::Ask,
        }
    }
}

/// Run the command for the server whose data folder is `data`.
pub(crate) fn run(data: &Path, step: Step, json: bool) -> ExitCode {
    if step == Step::Ask {
        return refuse(
            "Nothing changed: starting the roster over needs --yes.",
            "Run it with --dry-run to see what it does, then with --yes.",
            Exit::Usage,
            json,
        );
    }
    if !nix::unistd::geteuid().is_root() {
        return refuse(
            "Only root may start a roster re-genesis.",
            "Run it as root on the server host, for example with sudo.",
            Exit::NotAllowed,
            json,
        );
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let (year, month, day, hour, minute, second) = crate::install_move::utc_parts(now);
    let stamp = format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}");
    let Ok(runtime) = tokio::runtime::Runtime::new() else {
        return refuse(
            "Could not start the async runtime.",
            "Try again.",
            Exit::Failed,
            json,
        );
    };
    if step == Step::Review {
        return match runtime.block_on(preview(data, &stamp)) {
            Ok(Requested { moved_to }) => {
                let moved = moved_to
                    .as_ref()
                    .map_or_else(String::new, |path| path.display().to_string());
                let body = if moved.is_empty() {
                    "There is no keeper folder to move.".to_owned()
                } else {
                    format!("The keeper folder would be kept at {moved}.")
                };
                emit(
                    CommandResult::new(
                        COMMAND,
                        CommandState::Ready,
                        "Dry run: nothing changed. The roster can start over.",
                        serde_json::json!({ "moved_to": moved }),
                    )
                    .with_body(body)
                    .with_next_step("Run it again with --yes to start the roster over."),
                    json,
                    Exit::Ok,
                )
            }
            // In the dry run this only means the database could not be read: nothing moved.
            Err(RegenesisError::Mark(_)) => refuse(
                "Could not read the server database, so nothing changed.",
                "Check the data folder's permissions, then run the dry run again.",
                Exit::Failed,
                json,
            ),
            Err(error) => refused_by(&error, data, json),
        };
    }
    let outcome = runtime.block_on(request(
        data,
        i64::try_from(now).unwrap_or(i64::MAX),
        &stamp,
    ));
    match outcome {
        Ok(Requested { moved_to }) => {
            let moved = moved_to
                .as_ref()
                .map_or_else(String::new, |path| path.display().to_string());
            let body = if moved.is_empty() {
                "There was no keeper folder to move.".to_owned()
            } else {
                format!("The old keeper folder is kept at {moved}.")
            };
            emit(
                CommandResult::new(
                    COMMAND,
                    CommandState::Ready,
                    "The roster starts over at the next admin sign-in.",
                    serde_json::json!({ "moved_to": moved }),
                )
                .with_body(body)
                .with_next_step(
                    "Start the server, sign in as an admin, then run infraternal up --rejoin on each other host.",
                ),
                json,
                Exit::Ok,
            )
        }
        Err(error) => refused_by(&error, data, json),
    }
}

/// Put a refusal from the real run or the dry run into words.
fn refused_by(error: &RegenesisError, data: &Path, json: bool) -> ExitCode {
    match error {
        RegenesisError::Running => refuse(
            "The server is running, so nothing changed.",
            "Stop the server's service, run this again, then start the service.",
            Exit::NotAllowed,
            json,
        ),
        RegenesisError::NoDatabase => refuse(
            &format!("There is no server database in {}.", data.display()),
            "Pass --data with the server's data folder.",
            Exit::NotFound,
            json,
        ),
        RegenesisError::OldDatabase => refuse(
            "The server has not run this version yet, so nothing changed.",
            "Start the server once with this version, stop it, then run this again.",
            Exit::Failed,
            json,
        ),
        RegenesisError::Occupied(path) => refuse(
            &format!("{} already exists, so nothing changed.", path.display()),
            "Wait a second and run this again.",
            Exit::Failed,
            json,
        ),
        RegenesisError::Move(_) => refuse(
            "Could not move the keeper folder aside, so nothing changed.",
            "Check the data folder's permissions and free space, then run this again.",
            Exit::Failed,
            json,
        ),
        RegenesisError::Mark(_) => refuse(
            "The keeper folder may be moved, but the re-genesis could not be recorded.",
            "Run this again; it moves nothing twice.",
            Exit::Partial,
            json,
        ),
    }
}

/// Print a refusal or failure and return its exit code.
fn refuse(message: &str, next: &str, exit: Exit, json: bool) -> ExitCode {
    let state = if matches!(exit, Exit::NotAllowed) {
        CommandState::Refused
    } else {
        CommandState::Failed
    };
    emit(
        CommandResult::new(COMMAND, state, message, serde_json::json!({})).with_next_step(next),
        json,
        exit,
    )
}

/// The flags pick the step; nothing changes without `--yes`.
#[cfg(test)]
mod tests {
    use super::Step;

    /// `--dry-run` wins over `--yes`, and no flag only asks.
    #[test]
    fn the_flags_pick_the_step() {
        assert_eq!(Step::from_flags(false, false), Step::Ask);
        assert_eq!(Step::from_flags(true, false), Step::Review);
        assert_eq!(Step::from_flags(true, true), Step::Review);
        assert_eq!(Step::from_flags(false, true), Step::Apply);
    }
}
