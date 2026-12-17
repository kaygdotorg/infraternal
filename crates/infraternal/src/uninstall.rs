//! `uninstall --agent`: preview and remove the infraternal agent installation on this device
//! using its existing ownership checks. The command itself, with its scopes, is [`scope`].

use crate::cli::output::{CommandResult, CommandState, Exit, Progress, emit, print};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, IsTerminal, Write},
    os::unix::fs::MetadataExt,
    path::PathBuf,
    process::{Command, ExitCode},
};

/// `uninstall --agent`, `--server` and `--all`, and the listing with no scope (#1126). It is
/// the command's entry point; this module is the infraternal agent's removal it calls.
#[path = "uninstall_scope.rs"]
pub(crate) mod scope;

/// Trusted per-platform details found before any removal or elevation.
struct Plan {
    /// System or current account's service.
    system: bool,
    /// Stable host ID where the receipt is readable.
    host: Option<String>,
    /// Native installation root, also used to pin the reviewed install across sudo.
    base: PathBuf,
    /// When removal may outlive the base, bind elevation to its ownership anchor.
    anchor: Option<PathBuf>,
    /// Private host enrollment, read only by the installation owner.
    data: PathBuf,
    /// Files and resources affected by removal.
    targets: Vec<String>,
    /// Shell changes the installer asked the person to make manually.
    notes: Vec<String>,
    /// A macOS rename proves the service, enrollment and shared paths are already settled.
    retired: bool,
    /// The server this installation joined, read from its own enrollment, so the review
    /// names the right one even when user and system installs joined different servers.
    server: Option<String>,
    /// The Linux join journal authorizes different files from SSH bootstrap.
    #[cfg(target_os = "linux")]
    linux_up: bool,
    /// This account's CLI sign-in keys; only a user uninstall looks at them (#802).
    sign_ins: SignIns,
}

/// What a user uninstall does with the CLI sign-in keys in `~/.config/infraternal` (#802).
///
/// Uninstall removes them with everything else, as removal cleans up after itself (D134,
/// D273). Deleting the file does not revoke the keys on their servers, so the review and
/// the result name each server and say where to revoke them. `--keep-state` keeps them,
/// with the path to delete by hand.
enum SignIns {
    /// No key file, or a system uninstall, which leaves a person's keys alone.
    None,
    /// The key file and the servers it holds keys for.
    Stored(crate::sign_in::StoredSignIns),
    /// The key file exists but could not be read safely, so it stays.
    Unreadable(String),
}

impl SignIns {
    /// Look at the current account's key store.
    fn read() -> Self {
        Self::from_store(crate::sign_in::stored_sign_ins())
    }

    /// Classify one read of a key store; tests feed it a scratch store.
    fn from_store(store: std::io::Result<Option<crate::sign_in::StoredSignIns>>) -> Self {
        match store {
            Ok(Some(stored)) => Self::Stored(stored),
            Ok(None) => Self::None,
            Err(error) => Self::Unreadable(error.to_string()),
        }
    }

    /// The review's line for removed keys, or the note for kept or unreadable ones.
    fn review(&self, keep: bool) -> (Option<String>, Option<String>) {
        match self {
            Self::None => (None, None),
            Self::Stored(stored) if keep => (
                None,
                Some(format!(
                    "Keep {} in {}. To remove it, delete that file.",
                    keys_text(&stored.servers),
                    safe_text(&stored.path.to_string_lossy())
                )),
            ),
            Self::Stored(stored) => (
                Some(format!(
                    "Delete {} in {}",
                    keys_text(&stored.servers),
                    safe_text(&stored.path.to_string_lossy())
                )),
                revoke_note(&stored.servers),
            ),
            Self::Unreadable(reason) => (
                None,
                Some(format!(
                    "Keep the sign-in keys in ~/.config/infraternal: they could not be checked ({}).",
                    safe_text(reason)
                )),
            ),
        }
    }
}

/// What a sign-in line deletes or keeps: the keys and the servers they are for, or just the
/// key file when it names no server (an empty store left by an earlier sign-out).
fn keys_text(servers: &[String]) -> String {
    if servers.is_empty() {
        "the sign-in key file".to_owned()
    } else {
        format!(
            "the sign-in keys for {}",
            servers
                .iter()
                .map(|server| safe_text(server))
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

/// Deleting a key file leaves the keys valid on the server until someone revokes them.
/// `None` when the file named no server, so there is nothing to revoke anywhere.
fn revoke_note(servers: &[String]) -> Option<String> {
    match servers {
        [] => None,
        [server] => Some(format!(
            "{} keeps listing this device's sign-in key until you revoke it under Keys, Sign-in keys.",
            safe_text(server)
        )),
        _ => Some(
            "Each server keeps listing this device's sign-in key until you revoke it under Keys, Sign-in keys.".to_owned(),
        ),
    }
}

/// The choices and extra lines one uninstall review shows, gathered so
/// [`Plan::review_body`] takes them as one value.
#[derive(Clone, Copy)]
struct Review<'a> {
    /// Keep the enrollment and keys instead of deleting them.
    keep: bool,
    /// The review runs before an administrator step.
    sudo: bool,
    /// The CLI sign-in key file to delete, worded as an action (#802).
    key_target: Option<&'a str>,
    /// Notes shown under "Also", after the server step.
    notes: &'a [String],
}

impl Plan {
    /// Present a consistent human and JSON review without exposing enrollment material.
    fn preview(&self, keep: bool, sudo: bool) -> CommandResult<Value> {
        let mut targets = self.targets.clone();
        if !self.retired && keep {
            targets.push(format!(
                "Save enrollment from {}",
                safe_text(&self.data.to_string_lossy())
            ));
        } else if !self.retired {
            targets.push(format!(
                "Delete enrollment and keys in {}",
                safe_text(&self.data.to_string_lossy())
            ));
        }
        let (key_target, key_note) = self.sign_ins.review(keep);
        targets.extend(key_target.clone());
        let mut notes = self.notes.clone();
        notes.extend(key_note);
        let body = self.review_body(
            &Review {
                keep,
                sudo,
                key_target: key_target.as_deref(),
                notes: &notes,
            },
            std::env::var_os("HOME")
                .as_deref()
                .map(std::path::Path::new),
        );
        CommandResult::new(
            "uninstall",
            CommandState::Pending,
            if self.system { "Remove the system installation?" } else { "Remove your infraternal installation?" },
            json!({"system": self.system, "remove": targets, "notes": notes, "keep_state": keep, "administrator_required": sudo}),
        ).with_body(body)
    }

    /// The review people read before they agree: what is removed, then what else happens.
    ///
    /// Owner-approved layout (#833, Q5): a "Removes" block and an "Also" block, each item
    /// indented under its heading, paths under the home folder shown with `~`, and the server
    /// step said as what the command does ("Asks the server to …"). The JSON `remove` list
    /// keeps its full paths and wording; only this human text changes.
    fn review_body(&self, review: &Review<'_>, home: Option<&std::path::Path>) -> String {
        let Review {
            keep,
            sudo,
            key_target,
            notes,
        } = *review;
        let shown = |text: &str| home_relative(text, home);
        let mut removes: Vec<String> = self.targets.iter().map(|target| shown(target)).collect();
        let data = shown(&safe_text(&self.data.to_string_lossy()));
        let mut also = Vec::new();
        if !self.retired && keep {
            also.push(format!("Keeps enrollment in {data}"));
        } else if !self.retired {
            removes.push(format!("Enrollment and keys in {data}"));
        }
        // The JSON names the key step as an action ("Delete the sign-in keys … in …"); the
        // Removes block lists things, so it shows the same words as a noun (#802, #833).
        if let Some(target) = key_target {
            let thing = target.strip_prefix("Delete the ").unwrap_or(target);
            let mut chars = thing.chars();
            if let Some(first) = chars.next() {
                removes.push(shown(&format!(
                    "{}{}",
                    first.to_uppercase(),
                    chars.as_str()
                )));
            }
        }
        if !self.retired {
            // Name the server when the enrollment says which one (#794).
            let server = self
                .server
                .as_deref()
                .map_or_else(|| "the server".to_owned(), safe_text);
            also.push(format!(
                "Asks {server} to retire this host and end its remote sessions."
            ));
        }
        also.extend(notes.iter().map(|note| shown(note)));
        if sudo {
            also.push("Administrator access stops the system service and removes its files and network settings.".to_owned());
        }
        let block = |heading: &str, items: &[String]| {
            let mut text = format!("{heading}\n");
            for line in items.iter().flat_map(|item| item.lines()) {
                text.push_str("  ");
                text.push_str(line);
                text.push('\n');
            }
            text
        };
        let mut body = block("Removes", &removes);
        if !also.is_empty() {
            body.push('\n');
            body.push_str(&block("Also", &also));
        }
        body
    }

    /// Identify the reviewed directory so a replacement cannot be selected after sudo.
    fn identity(&self) -> io::Result<String> {
        let metadata = fs::symlink_metadata(self.anchor.as_ref().unwrap_or(&self.base))?;
        if !(metadata.is_dir() || self.anchor.is_some() && metadata.is_file()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(format!("{}:{}", metadata.dev(), metadata.ino()))
    }
}

/// The headline of a review that removed nothing: a review asks no question, so it says
/// that nothing was removed and what uninstalling would remove (#794).
fn review_message(system: bool) -> String {
    let what = if system {
        "the system installation"
    } else {
        "your installation"
    };
    format!("Nothing was removed. Uninstalling would remove {what}:")
}

/// `uninstall --agent`: run a read-only review, or collect consent and remove the reviewed
/// infraternal agent installation. [`scope::run`] calls it.
pub(crate) fn run(matches: &clap::ArgMatches, json: bool) -> ExitCode {
    review_and_remove(matches, json, matches.get_flag("system"))
}

/// [`run`] with the installation chosen by the caller: `system` reviews the system service
/// whatever `--system` says. `uninstall --all` in a build without `server init` uses it, since
/// `--all` always means the system service (#1126).
pub(crate) fn review_and_remove(matches: &clap::ArgMatches, json: bool, system: bool) -> ExitCode {
    let keep = matches.get_flag("keep_state");
    let yes = matches.get_flag("yes");
    let scripted = yes || json || !io::stdin().is_terminal();
    let mut plan = match discover(system, scripted) {
        Ok(plan) => plan,
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && scripted
                && !system
                && !nix::unistd::geteuid().is_root() =>
        {
            return emit(
                CommandResult::new(
                    "uninstall",
                    CommandState::Stopped,
                    "No infraternal installation found for this account.",
                    json!({}),
                )
                .with_next_step(
                    "Use infraternal uninstall --agent --system to review a system installation.",
                ),
                json,
                Exit::Ok,
            );
        }
        Err(error) => return discovery_error(&error, json),
    };
    if !plan.system {
        plan.sign_ins = SignIns::read();
    }
    let sudo = plan.system && !nix::unistd::Uid::effective().is_root();
    let preview = plan.preview(keep, sudo);
    if matches.get_flag("dry_run") || (!yes && (json || !io::stdin().is_terminal())) {
        let system_flag = if plan.system { " --system" } else { "" };
        let keep_flag = if keep { " --keep-state" } else { "" };
        let mut preview = preview;
        preview.message = review_message(plan.system);
        return emit(
            preview
                .with_next_step(format!("Run infraternal uninstall --agent{system_flag}{keep_flag} --yes to remove this installation.")),
            json,
            Exit::Ok,
        );
    }
    let identity = match plan.identity() {
        Ok(identity) => identity,
        Err(error) => return discovery_error(&error, json),
    };
    if !json {
        print(&preview, false, true);
    }
    let style = infraternal_plugin_api::present::OutputStyle::detect(io::stderr().is_terminal());
    if !yes && !confirm(&mut io::stdin().lock(), &mut io::stderr().lock(), style) {
        return emit(
            CommandResult::new(
                "uninstall",
                CommandState::Stopped,
                "Kept infraternal on this host.",
                json!({}),
            ),
            json,
            Exit::Ok,
        );
    }
    if sudo {
        return elevate(&plan, &identity, keep, json);
    }
    if plan.identity().as_deref().ok() != Some(&identity) {
        return discovery_error(&io::ErrorKind::PermissionDenied.into(), json);
    }
    execute(&plan, keep, json)
}

/// Enter keeps the install. This is the only destructive confirmation; the word to type is
/// shown in the failure color on a color terminal. `uninstall --server` and `uninstall --all`
/// ask with it too (#1064, #1126).
pub(crate) fn confirm(
    input: &mut impl io::BufRead,
    output: &mut impl Write,
    style: infraternal_plugin_api::present::OutputStyle,
) -> bool {
    let mut answer = String::new();
    let prompt = infraternal_plugin_api::present::typed_word_question(
        "Type Remove to uninstall, or press Enter to keep it.",
        "Remove",
        style.unicode,
        style.color,
    );
    output.write_all(prompt.as_bytes()).is_ok()
        && output.flush().is_ok()
        && input.read_line(&mut answer).is_ok()
        && answer.trim().eq_ignore_ascii_case("remove")
}

/// Use the current command if it is trusted, otherwise the installed system image.
fn elevate(plan: &Plan, identity: &str, keep: bool, json: bool) -> ExitCode {
    use crate::trusted_program::trusted_program;
    let sudo = trusted_program(&["/usr/bin/sudo", "/bin/sudo", "/run/wrappers/bin/sudo"], 0);
    let executable = std::env::current_exe()
        .ok()
        .and_then(|path| trusted_program(&[path], 0).ok())
        .or_else(|| trusted_program(&[system_binary(plan)], 0).ok());
    let (Ok(sudo), Some(executable)) = (sudo, executable) else {
        return emit(CommandResult::new("uninstall", CommandState::Refused,
            "Couldn't start the system uninstall.", json!({}))
            .with_next_step("Run an up-to-date, administrator-owned infraternal binary with uninstall --agent --system."), json, Exit::NotAllowed);
    };
    let mut command = Command::new(sudo);
    command.env_clear();
    if json || !io::stdin().is_terminal() {
        command.arg("-n");
    } else {
        command.args(["-p", "Password: "]);
    }
    command.arg("--").arg(executable).args([
        "__uninstall-reviewed",
        identity,
        if keep { "keep" } else { "remove" },
        if json { "json" } else { "text" },
    ]);
    run_elevation(&mut command, json)
}

/// Forward the privileged command's output and exit code, including its own refusal.
fn run_elevation(command: &mut Command, json: bool) -> ExitCode {
    if json {
        if let Ok(output) = command.output()
            && serde_json::from_slice::<Value>(&output.stdout).is_ok()
            && io::stdout().write_all(&output.stdout).is_ok()
            && let Some(code) = exit_status(output.status)
        {
            return code;
        }
    } else {
        if io::stderr().is_terminal() {
            eprintln!(
                "Administrator access stops the system service and removes its files and mesh settings.\nGrant access to finish the uninstall. If you decline, the system installation stays in place."
            );
        }
        // The privileged child and sudo each explain their own failures.
        if let Ok(status) = command.status()
            && let Some(code) = exit_status(status)
        {
            return code;
        }
    }
    emit(
        CommandResult::new(
            "uninstall",
            CommandState::Failed,
            "Couldn't complete the system uninstall.",
            json!({}),
        )
        .with_next_step(
            "Check your administrator access and run an up-to-date infraternal uninstall --agent --system.",
        ),
        json,
        Exit::Failed,
    )
}

/// Forward an elevated child status through the public CLI.
fn exit_status(status: std::process::ExitStatus) -> Option<ExitCode> {
    status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .map(ExitCode::from)
}

/// Accept only the fixed system operation and the fingerprint of the previewed directory.
pub(crate) fn elevated_if_requested() -> Option<ExitCode> {
    let mut args = std::env::args_os().skip(1);
    if args.next()? != "__uninstall-reviewed" {
        return None;
    }
    let [Some(identity), Some(keep), Some(format), None] = std::array::from_fn(|_| args.next())
    else {
        return Some(ExitCode::FAILURE);
    };
    let json = format == "json";
    if !nix::unistd::Uid::effective().is_root()
        || (keep != "keep" && keep != "remove")
        || (!json && format != "text")
    {
        return Some(discovery_error(
            &io::ErrorKind::PermissionDenied.into(),
            json,
        ));
    }
    Some(match discover(true, true) {
        Ok(plan)
            if plan
                .identity()
                .is_ok_and(|actual| identity == actual.as_str()) =>
        {
            execute(&plan, keep == "keep", json)
        }
        Ok(_) => discovery_error(&io::ErrorKind::PermissionDenied.into(), json),
        Err(error) => discovery_error(&error, json),
    })
}

/// Keep a discovery failure distinct from a failure after cleanup has started.
fn discovery_error(error: &io::Error, json: bool) -> ExitCode {
    let (result, exit) = discovery_result(error);
    emit(result, json, exit)
}

/// The result and exit status [`discovery_error`] prints; `uninstall --all` folds it into its
/// own result (#1126).
fn discovery_result(error: &io::Error) -> (CommandResult<Value>, Exit) {
    if error.kind() == io::ErrorKind::NotFound {
        return (
            CommandResult::new(
                "uninstall",
                CommandState::Stopped,
                "No infraternal installation found for this account or system.",
                json!({}),
            ),
            Exit::Ok,
        );
    }
    (CommandResult::new("uninstall", CommandState::Refused, "Couldn't verify the infraternal installation.", json!({}))
        .with_details(error.to_string())
        .with_next_step("Check the service with infraternal status, then run uninstall --agent from the account that installed it."), Exit::NotAllowed)
}

/// Ask the server before stopping its local link, then carry out owned cleanup.
fn execute(plan: &Plan, keep: bool, json_output: bool) -> ExitCode {
    let (result, exit) = execute_result(plan, keep, json_output);
    emit(result, json_output, exit)
}

/// [`execute`] without printing its result: the result and exit status, so `uninstall --all`
/// can report the infraternal agent's removal inside its own result (#1126). `json_output`
/// only decides whether the progress line and the note before it are shown.
fn execute_result(plan: &Plan, keep: bool, json_output: bool) -> (CommandResult<Value>, Exit) {
    let Some(host) = plan.host.as_deref() else {
        return discovery_result(&io::ErrorKind::PermissionDenied.into());
    };
    let backup = (keep && !plan.retired)
        .then(|| infraternal_plugin_api::uninstall_state::destination(&plan.base, host));
    if let Some(path) = &backup
        && let Err(error) = infraternal_plugin_api::uninstall_state::check_destination(
            &plan.data,
            path,
            nix::unistd::Uid::effective().as_raw(),
        )
    {
        return discovery_result(&error);
    }
    // Printed before the progress line starts, which redraws its own line.
    if !plan.retired && !json_output {
        eprintln!("Asking the server to remove this host. This can take up to 30 seconds.");
    }
    let progress = Progress::start(
        "Removing infraternal",
        infraternal_plugin_api::present::OutputStyle::for_progress(
            io::stdout().is_terminal(),
            io::stderr().is_terminal(),
            json_output,
        ),
        infraternal_plugin_api::present::Tone::Attention,
    );
    let retirement = if plan.retired {
        crate::remote::LocalRetirement::Unconfirmed
    } else {
        crate::remote::retire_for_local_uninstall(&plan.data, host)
    };
    let server = retirement == crate::remote::LocalRetirement::Complete;
    let removed = remove(plan, host, keep);
    drop(progress);
    let left = match removed {
        Ok(left) => left,
        Err(error) => {
            return (
                CommandResult::new(
                    "uninstall",
                    CommandState::Failed,
                    "Couldn't finish removing infraternal.",
                    json!({"host_id": host, "server_retired": server}),
                )
                .with_details(error.to_string())
                .with_next_step(
                    "Check the reported resource and run infraternal uninstall --agent again.",
                ),
                Exit::Failed,
            );
        }
    };
    let sign_in_keys =
        finish_sign_ins(&plan.sign_ins, keep, crate::sign_in::remove_stored_sign_ins);
    // On a Mac the result repeats what macOS keeps after the files are gone (#615).
    let mut lines = left.clone();
    if let Some((_, text)) = &sign_in_keys {
        lines.extend(text.iter().cloned());
    }
    if cfg!(target_os = "macos") {
        lines.push(retained_approvals());
    }
    let body = lines.join("\n");
    let mut data = removal_data(host, server, &left, &plan.notes);
    if let Some(backup) = backup {
        data["saved_state"] = json!(backup);
    }
    if let Some((facts, _)) = sign_in_keys {
        data["sign_in_keys"] = facts;
    }
    let mut result = CommandResult::new(
        "uninstall",
        CommandState::Ready,
        "Removed infraternal from this host.",
        data,
    );
    if !body.is_empty() {
        result = result.with_body(body);
    }
    if let Some(step) = server_next_step(retirement) {
        result = result.with_next_step(step);
    }
    (result, Exit::Ok)
}

/// Apply the plan's sign-in key choice after the install is gone: the JSON facts and the
/// result's lines, or `None` when there were no keys to report. `remove` deletes the key
/// file; uninstall passes the account's store, tests a scratch one.
fn finish_sign_ins(
    sign_ins: &SignIns,
    keep: bool,
    remove: impl FnOnce() -> std::io::Result<()>,
) -> Option<(Value, Vec<String>)> {
    let SignIns::Stored(stored) = sign_ins else {
        return match sign_ins {
            SignIns::Unreadable(_) => Some((
                json!({"removed": false}),
                sign_ins.review(keep).1.into_iter().collect(),
            )),
            _ => None,
        };
    };
    let path = safe_text(&stored.path.to_string_lossy());
    let facts =
        |removed: bool| json!({"path": path, "servers": stored.servers, "removed": removed});
    if keep {
        return Some((facts(false), sign_ins.review(true).1.into_iter().collect()));
    }
    Some(match remove() {
        Ok(()) => (
            facts(true),
            std::iter::once(format!("Deleted {}.", keys_text(&stored.servers)))
                .chain(revoke_note(&stored.servers))
                .collect(),
        ),
        Err(error) => (
            facts(false),
            vec![format!(
                "Couldn't delete {path} ({}). Delete it yourself to remove the sign-in keys.",
                safe_text(&error.to_string())
            )],
        ),
    })
}

/// What the person still has to do on the server, naming only actions the web app offers
/// (#717): a pending record offers Forget, a listed machine offers Remove host first.
fn server_next_step(retirement: crate::remote::LocalRetirement) -> Option<&'static str> {
    use crate::remote::LocalRetirement;
    match retirement {
        LocalRetirement::Complete => None,
        LocalRetirement::Pending => Some(
            "The server still lists this host as removal pending. In the web app, open the command palette and choose Forget for it.",
        ),
        LocalRetirement::Unconfirmed => Some(
            "The server may still list this host. In the web app, open the command palette and choose Remove host for it, then Forget.",
        ),
    }
}

/// The machine-readable facts of a finished removal. `notes` are the review's own
/// sentences about what stays for the person to act on: kept macOS permissions with
/// where to turn them off, a shell PATH line, files left in place.
fn removal_data(host: &str, server: bool, left: &[String], notes: &[String]) -> Value {
    let mut data =
        json!({"host_id": host, "server_retired": server, "remaining": left, "notes": notes});
    if cfg!(target_os = "macos") {
        data["retained_approvals"] = json!({
            "app": CAPTURE_APP_ID,
            "permissions": ["screen_recording", "accessibility"],
        });
    }
    data
}

/// The capture app's bundle identifier, as macOS records its privacy approvals.
const CAPTURE_APP_ID: &str = "com.infraternal.desktop.helper";

/// What uninstall leaves in macOS's own privacy records (#615): deleting the capture app does not
/// remove the Screen Recording and Accessibility permissions given to it, so a later install of
/// the same signed app has them again without a new prompt. Owner decision (2026-11-29, #615):
/// uninstall tells the person which permissions stay and how to remove them, and never removes
/// them itself. The way to remove them is the System Settings path only: `tccutil reset <service>
/// <bundle id>` resolves the bundle id through the installed app, so once uninstall has deleted it
/// the command fails with "No such bundle identifier" (JSCREEN-E2E, #580), and `tccutil reset
/// <service>` without an id would clear every app's permission. The text is in
/// Simplified Technical English: short sentences, one instruction each, active voice. Plain text,
/// the same in the review and in the result.
fn retained_approvals() -> String {
    let version = fs::read_to_string(MACOS_VERSION_FILE).ok();
    retained_approvals_for(version.as_deref().and_then(product_major))
}

/// [`retained_approvals`] for one major version of macOS.
fn retained_approvals_for(major: Option<u32>) -> String {
    // The pane is named as this Mac shows it; macOS 27 renamed it (J1412, #580). The
    // permission itself stays Accessibility.
    let pane = if major.is_some_and(|major| major >= 27) {
        "Device Control and Data Access"
    } else {
        "Accessibility"
    };
    format!(
        "macOS keeps the Screen Recording and Accessibility permissions for InfraternalCaptureHelper.\n\
         To remove them, open System Settings > Privacy & Security.\n\
         In Screen & System Audio Recording, turn off InfraternalCaptureHelper.\n\
         In {pane}, turn off InfraternalCaptureHelper."
    )
}

/// Where macOS states its own version.
const MACOS_VERSION_FILE: &str = "/System/Library/CoreServices/SystemVersion.plist";

/// The major number of the `ProductVersion` string in macOS's version file; `None`
/// when the file has another shape.
fn product_major(plist: &str) -> Option<u32> {
    let after = plist.split_once("<key>ProductVersion</key>")?.1;
    let value = after.split_once("<string>")?.1.split_once("</string>")?.0;
    value.split('.').next()?.trim().parse().ok()
}

/// Show native paths without interpolating raw terminal control characters.
fn paths(targets: impl IntoIterator<Item = PathBuf>) -> Vec<String> {
    targets
        .into_iter()
        .map(|file| safe_text(&file.to_string_lossy()))
        .collect()
}

/// Show a path under the home folder as `~/…` for people; anything else is unchanged.
fn home_relative(text: &str, home: Option<&std::path::Path>) -> String {
    let Some(home) = home
        .and_then(|home| home.to_str())
        .filter(|home| home.len() > 1)
    else {
        return text.to_owned();
    };
    match text.strip_prefix(home.trim_end_matches('/')) {
        Some(rest) if rest.starts_with('/') => format!("~{rest}"),
        _ => text.to_owned(),
    }
}

/// Preserve printable path characters while escaping terminal control characters.
fn safe_text(text: &str) -> String {
    let mut escaped = String::new();
    for character in text.chars() {
        if character.is_control() {
            escaped.extend(character.escape_default());
        } else {
            escaped.push(character);
        }
    }
    escaped
}

/// Discover the caller's native service first, or the system service when selected or alone.
fn discover(system: bool, scripted: bool) -> io::Result<Plan> {
    let uid = nix::unistd::Uid::effective().as_raw();
    let mut plan = choose_plan(uid, system, scripted, user_plan, system_plan)?;
    // Read the server from this plan's own enrollment and scope, not from whichever
    // install status finds first: on a machine with both, `--system` must name the
    // system install's server (#794).
    let scope = if plan.system {
        infraternal_status::Scope::System
    } else {
        infraternal_status::Scope::User
    };
    plan.server = infraternal_status::enrolled_server(&plan.data, scope);
    Ok(plan)
}

/// Keep a scripted retry on the same scope even when the user's install is gone.
fn choose_plan<T>(
    uid: u32,
    system: bool,
    scripted: bool,
    user: impl FnOnce(u32) -> io::Result<T>,
    machine: impl FnOnce(u32) -> io::Result<T>,
) -> io::Result<T> {
    if !system && uid != 0 {
        match user(uid) {
            Err(error) if error.kind() == io::ErrorKind::NotFound && !scripted => {}
            result => return result,
        }
    }
    machine(uid)
}

#[cfg(target_os = "linux")]
/// Read the password database so a shell's HOME cannot select another install.
fn home(uid: u32) -> io::Result<PathBuf> {
    nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))?
        .map(|user| user.dir)
        .ok_or_else(|| io::ErrorKind::NotFound.into())
}

#[cfg(target_os = "linux")]
/// Review this account's systemd installation.
fn user_plan(uid: u32) -> io::Result<Plan> {
    linux_plan(uid, uid)
}

#[cfg(target_os = "linux")]
/// Review the installed systemd system service and associated mesh resources.
fn system_plan(caller: u32) -> io::Result<Plan> {
    let review = match crate::up::linux_uninstall::review(caller) {
        Ok(review) => review,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return linux_plan(0, caller),
        Err(error) => return Err(error),
    };
    let mut targets = paths(review.paths);
    targets.push("Owned infraternal0 mesh interface, routes and firewall rules, if present".into());
    targets.extend(paths(
        infraternal_plugin_api::mesh_ssh_files::review_client_config(std::path::Path::new("/"))?,
    ));
    let mut notes =
        vec!["Systemd keeps service logs in the shared journal until they expire.".into()];
    notes.extend(paths(review.conditional).into_iter().map(|path| {
        format!(
            "Remove {path} if the administrator check verifies that this installation created it."
        )
    }));
    Ok(Plan {
        sign_ins: SignIns::None,
        system: true,
        host: review.host.map(|host| host.simple().to_string()),
        base: "/var/lib/infraternal".into(),
        anchor: Some(review.anchor),
        data: "/var/lib/infraternal/agent".into(),
        targets,
        notes,
        retired: false,
        server: None,
        linux_up: true,
    })
}

#[cfg(target_os = "linux")]
/// Adapt the bootstrap ownership check to the public preview.
fn linux_plan(uid: u32, caller: u32) -> io::Result<Plan> {
    let review = infraternal_plugin_remote::uninstall::review(&home(uid)?, uid, caller)?;
    let mut targets = paths(review.paths);
    if uid == 0 {
        targets.push(
            "Owned infraternal0 mesh interface, routes and firewall rules, if present".into(),
        );
    }
    let mut notes =
        vec!["Systemd keeps service logs in the shared journal until they expire.".into()];
    notes.extend(paths(review.conditional).into_iter().map(|path| {
        format!(
            "Remove {path} if the administrator check verifies that this installation created it."
        )
    }));
    Ok(Plan {
        sign_ins: SignIns::None,
        system: uid == 0,
        host: Some(review.context.host),
        base: review.base,
        anchor: None,
        data: review.context.data,
        targets,
        notes,
        retired: false,
        server: None,
        linux_up: false,
    })
}

#[cfg(target_os = "linux")]
/// The root-owned image under the bootstrap install's binary directory.
fn system_binary(plan: &Plan) -> PathBuf {
    plan.base.join(if plan.linux_up {
        "bin/infraternal"
    } else {
        "bin/live"
    })
}

#[cfg(target_os = "linux")]
/// Share the legacy removal path's service, shim and kernel cleanup.
fn remove(plan: &Plan, host: &str, keep: bool) -> io::Result<Vec<String>> {
    use infraternal_plugin_remote::uninstall::{cleanup_with_state, installation};
    if plan.linux_up {
        return crate::up::linux_uninstall::remove(
            host.parse().map_err(io::Error::other)?,
            keep,
            &plan.identity()?,
        );
    }
    let uid = nix::unistd::Uid::effective().as_raw();
    let home = home(uid)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(Box::pin(cleanup_with_state(
            &installation(host, &home, uid),
            &home,
            uid,
            infraternal_agent::plugins::KERNEL,
            keep,
        )))
}

#[cfg(target_os = "macos")]
/// Review the GUI user's `LaunchAgent` and the helper provisioned for that uid.
fn user_plan(uid: u32) -> io::Result<Plan> {
    use infraternal_plugin_mesh::macos_user_mode as names;
    let review = crate::up::macos_user::review_uninstall(uid)?;
    let mut targets = paths(review.paths);
    if review.retired.is_none() {
        targets.push("Mesh tunnel and its routes, if active".into());
    }
    if review.helper {
        let old_helper = infraternal_plugin_mesh::macos_helper::installed_binary()
            == names::legacy::HELPER_BINARY;
        let helper_paths = if old_helper {
            [
                names::legacy::HELPER_PLIST,
                names::legacy::HELPER_BINARY,
                names::legacy::HELPER_SOCKET,
            ]
        } else {
            [
                names::HELPER_PLIST,
                names::HELPER_BINARY,
                names::HELPER_SOCKET,
            ]
        };
        targets.extend(helper_paths.map(str::to_owned));
        targets.extend(paths(names::managed_resolvers()?));
    }
    let mut notes = Vec::new();
    if let Some(line) = review.path_line {
        notes.push(format!(
            "If your shell configuration includes this PATH line, remove it.\n  {}",
            safe_text(&line)
        ));
    }
    if let Some(logs) = review.foreign_logs {
        notes.push(format!(
            "Keep {} because its ownership could not be verified.",
            safe_text(&logs.to_string_lossy())
        ));
    }
    notes.push(retained_approvals());
    let retired = review.retired.is_some();
    Ok(Plan {
        sign_ins: SignIns::None,
        system: false,
        host: Some(review.host),
        base: review.base,
        anchor: review.retired,
        data: review.data,
        targets,
        notes,
        retired,
        server: None,
    })
}

#[cfg(target_os = "macos")]
/// Review the root-mode `LaunchDaemon` and its fixed machine paths.
fn system_plan(_caller: u32) -> io::Result<Plan> {
    use infraternal_plugin_mesh::macos_service as service;
    let review = service::review_removal()?;
    let mut targets = paths(review.paths);
    // The pending join `up` left beside the install goes with it (#876, #801 L1, D545).
    let join = PathBuf::from(crate::up_link_helper::JOIN_DATA);
    if fs::symlink_metadata(&join).is_ok() {
        targets.extend(paths([join]));
    }
    if !review.retired {
        targets.push("Mesh tunnel and its routes, if active".into());
        targets.extend(paths(
            infraternal_plugin_mesh::macos_user_mode::managed_resolvers()?,
        ));
    }
    Ok(Plan {
        sign_ins: SignIns::None,
        system: true,
        host: review.host,
        base: service::MACHINE_BASE.into(),
        anchor: Some(review.anchor),
        data: service::MACHINE_DATA.into(),
        targets,
        notes: review
            .conditional_alias
            .into_iter()
            .map(|path| {
                format!(
                    "Remove {} if this installation created it.",
                    safe_text(&path.to_string_lossy()),
                )
            })
            .chain(std::iter::once(retained_approvals()))
            .collect(),
        retired: review.retired,
        server: None,
    })
}

#[cfg(target_os = "macos")]
/// The trusted system image used by the root `LaunchDaemon`.
fn system_binary(_plan: &Plan) -> PathBuf {
    infraternal_plugin_mesh::macos_service::MACHINE_BINARY.into()
}

#[cfg(target_os = "macos")]
/// Share the existing launchd, helper and file cleanup paths.
fn remove(plan: &Plan, host: &str, keep: bool) -> io::Result<Vec<String>> {
    if plan.system {
        let join = std::path::Path::new(crate::up_link_helper::JOIN_DATA);
        remove_with_pending_join(
            join,
            &crate::up_link_helper::mac_join_lock_root(),
            || {
                crate::up_link_helper::proven_mac_settle_marker(
                    join,
                    std::path::Path::new(infraternal_plugin_mesh::macos_service::MACHINE_DATA),
                    std::path::Path::new(infraternal_plugin_mesh::macos_service::MACHINE_STATE),
                )
            },
            || infraternal_plugin_mesh::macos_service::remove_installation(host, keep),
        )
    } else {
        crate::up::macos_user::remove_user_install(
            nix::unistd::Uid::effective().as_raw(),
            host,
            keep,
        )
    }
}

/// A Mac's system uninstall: what in the pending join `join` is proven to be this install's
/// goes, then `remove` takes the install away (#876, as `uninstall --system` does on Linux,
/// #801 L1). No install journal records the pending join, so without this a settle marker
/// left there (an install that committed while its finish didn't run) would send the next `up`
/// into recovery's start-over, which is the detour "uninstall, then up" exists to avoid. The
/// folder is `up`'s own, so D545 allows it.
///
/// `prove` reads, before anything changes, whether the marker is this install's
/// ([`proven_mac_settle_marker`](crate::up_link_helper::proven_mac_settle_marker)). A marker
/// never stops the uninstall: one it can't prove stays and is named. What is proven is
/// cleared ([`clear_mac_pending_join`](crate::up_link_helper::clear_mac_pending_join)) before
/// `remove` runs, while the agent's folder the proof reads is still there, so a retry after a
/// failed `remove` has nothing to prove again. Folders an earlier `up` set aside and anything
/// this install can't be shown to have made stay, and the uninstall says so.
///
/// The pending join's lock (under `lock_root`) is taken before `remove` takes the install's,
/// in the order `up` takes them (#901). With no pending join nothing is locked or proven, so
/// no lock file is made. It returns the lines the uninstall prints about what it left.
///
/// # Errors
/// What `remove` returns; `prove` unable to tell whether there is a marker; another `up`
/// holding the pending join; a pending join that is not a private folder of this account's;
/// or a filesystem error.
#[cfg(target_os = "macos")]
fn remove_with_pending_join(
    join: &std::path::Path,
    lock_root: &std::path::Path,
    prove: impl FnOnce() -> io::Result<crate::up_link_helper::MarkerProof>,
    remove: impl FnOnce() -> io::Result<()>,
) -> io::Result<Vec<String>> {
    use crate::up_link_helper::{Cleared, MarkerProof, clear_mac_pending_join, lock_join};
    let join_lock = match fs::symlink_metadata(join) {
        Ok(_) => Some(lock_join(lock_root)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    // What is at the marker's name after the clear, not what the proof said: a marker
    // replaced since the proof stays and is named (#801 L1).
    let (marker, cleared) = match join_lock {
        Some(_) => clear_mac_pending_join(join, prove()?)?,
        None => (MarkerProof::Absent, Cleared::Nothing),
    };
    remove()?;
    // The same words `up` and a Linux uninstall use for what a clear left (#801 L1).
    let left = crate::up_link_helper::left_lines(join, marker, cleared);
    drop(join_lock);
    Ok(left)
}

#[cfg(test)]
mod tests {
    //! Consent and preview behave consistently in interactive and scripted use.

    use super::*;

    /// A private scratch folder for one Mac test, made under `INFRATERNAL_TEST_STATE_ROOT`
    /// (or the temporary folder), with a pending join folder in it the way `up` makes one
    /// (mode 0700). It returns the scratch folder and the pending join.
    #[cfg(target_os = "macos")]
    fn scratch_join() -> (PathBuf, PathBuf) {
        use std::os::unix::fs::DirBuilderExt as _;
        let root = std::env::var_os("INFRATERNAL_TEST_STATE_ROOT")
            .map_or_else(std::env::temp_dir, PathBuf::from);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .unwrap();
        let scratch = nix::unistd::mkdtemp(&root.join("unj-XXXXXX")).unwrap();
        let join = scratch.join("infraternal-join");
        fs::DirBuilder::new().mode(0o700).create(&join).unwrap();
        (scratch, join)
    }

    // The proofs a Mac's uninstall tests hand in.
    #[cfg(target_os = "macos")]
    use crate::up_link_helper::MarkerProof::{Absent, Unproven};

    /// The proof of the settle marker now in the pending join `join`: the file at its name.
    #[cfg(target_os = "macos")]
    fn proven(join: &std::path::Path) -> crate::up_link_helper::MarkerProof {
        let marker = fs::symlink_metadata(join.join(crate::up_link_helper::SETTLING)).unwrap();
        crate::up_link_helper::MarkerProof::Proven(crate::up_link_helper::FileId::of(&marker))
    }

    /// A Mac's `uninstall --system` clears the proven settle marker a committed install left
    /// in the pending join before the install itself goes, and keeps the folders an earlier
    /// `up` set aside, saying so (#876, as on Linux, #801 L1). Without one, the whole pending
    /// join goes and nothing is said. The next `up` then finds no settle to recover.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_macs_system_uninstall_clears_the_proven_marker_before_the_install_goes() {
        let (scratch, join) = scratch_join();
        crate::up_link_helper::write_marker(&join, b"left by a finish that didn't run");
        let retired = join.join("retired-1");
        fs::create_dir(&retired).unwrap();
        fs::write(retired.join("agent-data"), b"kept").unwrap();
        let removed = std::cell::Cell::new(false);
        let left = remove_with_pending_join(
            &join,
            &scratch,
            || Ok(proven(&join)),
            || {
                // The proven marker is gone before the install goes; a retry has nothing to
                // prove again.
                assert!(!join.join(crate::up_link_helper::SETTLING).exists());
                assert!(retired.is_dir());
                removed.set(true);
                Ok(())
            },
        )
        .unwrap();
        assert!(removed.get());
        let names: Vec<_> = fs::read_dir(&join)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["retired-1"]);
        assert_eq!(fs::read(retired.join("agent-data")).unwrap(), b"kept");
        assert_eq!(
            left,
            [format!(
                "Left {} because it keeps folders an earlier up set aside.",
                join.display()
            )]
        );
        fs::remove_dir_all(&retired).unwrap();
        crate::up_link_helper::write_marker(&join, b"again");
        let left =
            remove_with_pending_join(&join, &scratch, || Ok(proven(&join)), || Ok(())).unwrap();
        assert_eq!(left, Vec::<String>::new());
        assert!(!join.exists());
        fs::remove_dir_all(&scratch).unwrap();
    }

    /// A marker never stops a Mac's uninstall (#876, as on Linux, #801 L1): one it can't
    /// prove is this install's stays in place, the install still goes, and the uninstall names
    /// the marker and the folder that keeps it. A folder of someone else's stays and is named
    /// too.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_macs_system_uninstall_goes_on_past_a_marker_it_cannot_prove() {
        let (scratch, join) = scratch_join();
        let marker = join.join(crate::up_link_helper::SETTLING);
        crate::up_link_helper::write_marker(&join, b"another install's");
        let removed = std::cell::Cell::new(false);
        let left = remove_with_pending_join(
            &join,
            &scratch,
            || Ok(Unproven),
            || {
                removed.set(true);
                Ok(())
            },
        )
        .unwrap();
        assert!(removed.get());
        assert!(marker.exists());
        assert_eq!(
            left,
            [
                format!(
                    "Left {} because up can't tell it is this install's join marker.",
                    marker.display()
                ),
                format!(
                    "Left {} because it holds files this install didn't make.",
                    join.display()
                ),
            ]
        );
        fs::remove_file(&marker).unwrap();

        let elses = join.join("someone-elses");
        fs::create_dir(&elses).unwrap();
        let left = remove_with_pending_join(&join, &scratch, || Ok(Absent), || Ok(())).unwrap();
        assert_eq!(
            left,
            [format!(
                "Left {} because it holds files this install didn't make.",
                join.display()
            )]
        );
        assert!(elses.is_dir());
        fs::remove_dir_all(&scratch).unwrap();
    }

    /// A Mac's install journal in the pending join (#876): a committed one records the
    /// finished install the uninstall removes, so it goes, whoever's identity its offer names
    /// (the next `up` would remove it too); an unfinished one is the only record of what a
    /// crashed install left, so it stays, named with its folder.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_macs_system_uninstall_removes_only_a_committed_install_journal() {
        use crate::up_link_helper::mac_install;
        let (scratch, join) = scratch_join();
        let journal = mac_install::Writer::begin(&join, [7; 32], &[]).unwrap();
        let left = remove_with_pending_join(&join, &scratch, || Ok(Absent), || Ok(())).unwrap();
        assert_eq!(
            left,
            [format!(
                "Left {} because it holds files this install didn't make.",
                join.display()
            )]
        );
        assert!(join.join(mac_install::JOURNAL).exists());
        drop(journal);
        mac_install::remove(&join).unwrap();

        let mut journal = mac_install::Writer::begin(&join, [8; 32], &[]).unwrap();
        journal.committed().unwrap();
        let left = remove_with_pending_join(&join, &scratch, || Ok(Absent), || Ok(())).unwrap();
        assert_eq!(left, Vec::<String>::new());
        assert!(!join.exists());
        fs::remove_dir_all(&scratch).unwrap();
    }

    /// When the Mac's uninstall can't tell whether there is a marker, it stops before anything
    /// changes (#876, as on Linux, #801 L1). A failed removal after the proven clear returns its
    /// error, and the lock is free for a retry. With no pending join nothing is proven or
    /// locked, so no lock file is made.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_macs_system_uninstall_stops_when_it_cannot_look_and_retries_after_a_failed_removal() {
        let (scratch, join) = scratch_join();
        crate::up_link_helper::write_marker(&join, b"marker");
        let stopped = remove_with_pending_join(
            &join,
            &scratch,
            || Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            || panic!("the install must stay when the pending join can't be looked at"),
        );
        assert_eq!(stopped.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(join.join(crate::up_link_helper::SETTLING).exists());

        let failed = remove_with_pending_join(
            &join,
            &scratch,
            || Ok(proven(&join)),
            || Err(io::Error::other("the system service did not stop")),
        );
        assert!(failed.is_err());
        assert!(!join.join(crate::up_link_helper::SETTLING).exists());
        // The lock was let go: the retry runs.
        assert_eq!(
            remove_with_pending_join(&join, &scratch, || Ok(Absent), || Ok(())).unwrap(),
            Vec::<String>::new()
        );
        assert!(!join.exists());

        fs::remove_file(scratch.join(crate::up_link_helper::JOIN_LOCK)).unwrap();
        assert_eq!(
            remove_with_pending_join(
                &join,
                &scratch,
                || panic!("nothing to prove without a pending join"),
                || Ok(())
            )
            .unwrap(),
            Vec::<String>::new()
        );
        assert!(!scratch.join(crate::up_link_helper::JOIN_LOCK).exists());
        fs::remove_dir_all(&scratch).unwrap();
    }

    /// A repeated scripted user removal cannot escalate to a remaining system service.
    #[test]
    fn scoped_script_never_falls_through_to_a_system_install() {
        let missing = |_| Err(io::ErrorKind::NotFound.into());
        let system_install = |_| Ok("system");
        assert_eq!(
            choose_plan(501, false, true, missing, system_install)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            choose_plan(501, true, true, missing, system_install).unwrap(),
            "system"
        );
        assert_eq!(
            choose_plan(501, false, false, missing, system_install).unwrap(),
            "system"
        );
        assert_eq!(
            choose_plan(501, false, true, |_| Ok("user"), system_install).unwrap(),
            "user"
        );
    }

    /// A refusal from the elevated child retains its original process exit class.
    #[test]
    fn elevated_text_refusal_keeps_the_child_exit_status() {
        let mut child = Command::new("/bin/sh");
        child.args(["-c", "exit 3"]);
        assert_eq!(run_elevation(&mut child, false), ExitCode::from(3));
    }

    /// Closing stdin, Enter, or a mistyped answer leaves the installation in place.
    #[test]
    fn confirmation_requires_the_remove_verb() {
        use infraternal_plugin_api::present::{ColorDepth, OutputStyle, ProgressMode};
        let plain = OutputStyle {
            unicode: false,
            color: ColorDepth::None,
            hyperlinks: false,
            progress: ProgressMode::Off,
        };
        for answer in ["", "\n", "yes\n", "remove system\n"] {
            assert!(!confirm(&mut answer.as_bytes(), &mut Vec::new(), plain));
        }
        let mut prompt = Vec::new();
        assert!(confirm(&mut "Remove\n".as_bytes(), &mut prompt, plain));
        assert_eq!(
            String::from_utf8_lossy(&prompt),
            "Type Remove to uninstall, or press Enter to keep it. "
        );
        // A color terminal shows the word to type in the failure color (#833).
        let mut prompt = Vec::new();
        let colored = OutputStyle {
            unicode: true,
            color: ColorDepth::Ansi16,
            ..plain
        };
        assert!(!confirm(&mut "\n".as_bytes(), &mut prompt, colored));
        assert!(String::from_utf8_lossy(&prompt).contains("\u{1b}[91mRemove\u{1b}[0m"));
    }

    /// The review groups what is removed and what else happens, with home paths as `~`
    /// (#833, Q5); JSON keeps the full paths.
    #[test]
    fn review_groups_removals_and_shortens_home_paths() {
        let mut plan = Plan {
            system: false,
            host: None,
            base: "/Users/a/Library/Application Support/infraternal".into(),
            anchor: None,
            data: "/Users/a/Library/Application Support/infraternal/agent".into(),
            targets: vec![
                "/Users/a/Library/LaunchAgents/agent.plist".into(),
                "Mesh tunnel and its routes, if active".into(),
                "/Users/ab/elsewhere".into(),
            ],
            notes: vec![
                "If your shell configuration includes this PATH line, remove it.\n  export PATH=x"
                    .into(),
            ],
            retired: false,
            server: None,
            sign_ins: SignIns::None,
            #[cfg(target_os = "linux")]
            linux_up: false,
        };
        let home = Some(std::path::Path::new("/Users/a"));
        let review = |keep: bool| Review {
            keep,
            sudo: false,
            key_target: None,
            notes: &[],
        };
        assert_eq!(
            plan.review_body(
                &Review {
                    notes: &plan.notes,
                    ..review(false)
                },
                home
            ),
            concat!(
                "Removes\n",
                "  ~/Library/LaunchAgents/agent.plist\n",
                "  Mesh tunnel and its routes, if active\n",
                "  /Users/ab/elsewhere\n",
                "  Enrollment and keys in ~/Library/Application Support/infraternal/agent\n",
                "\n",
                "Also\n",
                "  Asks the server to retire this host and end its remote sessions.\n",
                "  If your shell configuration includes this PATH line, remove it.\n",
                "    export PATH=x\n",
            )
        );
        assert!(plan.review_body(&review(true), None).contains(
            "Also\n  Keeps enrollment in /Users/a/Library/Application Support/infraternal/agent\n"
        ));
        let preview = plan.preview(false, false);
        assert_eq!(
            preview.data["remove"][0],
            "/Users/a/Library/LaunchAgents/agent.plist"
        );

        // The CLI sign-in key file (#802) is listed as a thing under Removes, with `~`; the
        // JSON keeps the action wording. A known server is named in the server step (#794).
        plan.server = Some("https://infra.example".into());
        plan.sign_ins = SignIns::Stored(crate::sign_in::StoredSignIns {
            path: "/Users/a/.config/infraternal/credentials.json".into(),
            servers: vec!["https://infra.example".to_owned()],
        });
        let preview = plan.preview(false, false);
        let body = preview.body.unwrap_or_default();
        assert!(
            body.contains("  Sign-in keys for https://infra.example in ~/.config/infraternal/credentials.json\n")
                || body.contains("  Sign-in keys for https://infra.example in /Users/a/.config/infraternal/credentials.json\n"),
            "{body}"
        );
        assert!(
            body.contains("  Asks https://infra.example to retire this host"),
            "{body}"
        );
        assert!(
            body.contains("  https://infra.example keeps listing this device's sign-in key"),
            "{body}"
        );
        assert!(preview.data["remove"]
            .as_array()
            .is_some_and(|remove| remove.iter().any(|item| item
                == "Delete the sign-in keys for https://infra.example in /Users/a/.config/infraternal/credentials.json")));
    }

    /// Stored sign-in keys are listed for removal with where to revoke them, or kept by
    /// --keep-state with the path to delete by hand (#802).
    #[test]
    fn sign_in_keys_are_named_in_the_review() {
        let stored = SignIns::Stored(crate::sign_in::StoredSignIns {
            path: "/home/a/.config/infraternal/credentials.json".into(),
            servers: vec!["https://infra.example".to_owned()],
        });
        let (target, note) = stored.review(false);
        assert_eq!(
            target.as_deref(),
            Some(
                "Delete the sign-in keys for https://infra.example in /home/a/.config/infraternal/credentials.json"
            )
        );
        assert!(note.as_deref().is_some_and(|note| {
            note.starts_with("https://infra.example keeps listing this device's sign-in key")
        }));
        let (target, note) = stored.review(true);
        assert_eq!(target, None);
        assert!(note.as_deref().is_some_and(|note| note.starts_with(
            "Keep the sign-in keys for https://infra.example in /home/a/.config/infraternal/credentials.json."
        )));
        assert_eq!(SignIns::None.review(false), (None, None));
    }

    /// A key file that names no server is deleted or kept as a file, with no "for no server"
    /// wording and no revoke note, since no server holds a key to revoke (#802).
    #[test]
    fn empty_sign_in_store_has_no_revoke_note() {
        let empty = SignIns::Stored(crate::sign_in::StoredSignIns {
            path: "/home/a/.config/infraternal/credentials.json".into(),
            servers: Vec::new(),
        });
        assert_eq!(
            empty.review(false),
            (
                Some(
                    "Delete the sign-in key file in /home/a/.config/infraternal/credentials.json"
                        .to_owned()
                ),
                None
            )
        );
        let (_, lines) = finish_sign_ins(&empty, false, || Ok(())).unwrap();
        assert_eq!(lines, ["Deleted the sign-in key file."]);
    }

    /// A private scratch key store; removed again when the test ends, pass or fail.
    struct Store(std::path::PathBuf);

    impl Store {
        /// Create an empty private (0700) store folder under the temp dir.
        fn new() -> Self {
            use std::os::unix::fs::DirBuilderExt;
            let directory = std::env::temp_dir().join(format!(
                "uninstall-sign-ins-{}",
                uuid::Uuid::new_v4().simple()
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .unwrap();
            Self(directory)
        }

        /// The key file inside the store.
        fn file(&self) -> std::path::PathBuf {
            self.0.join("credentials.json")
        }

        /// Read the store with the real reader, as uninstall does.
        fn read(&self) -> SignIns {
            SignIns::from_store(crate::sign_in::stored_sign_ins_in(&self.0))
        }
    }

    impl Drop for Store {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Uninstall deletes a readable key file, names its server and where to revoke the key,
    /// and leaves the folder's other files (#802).
    #[test]
    fn finish_sign_ins_removes_the_key_file() {
        let store = Store::new();
        std::fs::write(
            store.file(),
            r#"{"version":1,"credentials":[{"server":"https://infra.example","device":"t","scopes":["status:read"],"api_key":"not-a-real-key"}]}"#,
        )
        .unwrap();
        std::fs::write(store.0.join("pins"), b"kept").unwrap();
        let sign_ins = store.read();
        assert!(
            matches!(&sign_ins, SignIns::Stored(stored) if stored.servers == ["https://infra.example"])
        );
        let (facts, lines) = finish_sign_ins(&sign_ins, false, || {
            crate::sign_in::remove_stored_sign_ins_in(&store.0)
        })
        .unwrap();
        assert_eq!(facts["removed"], true);
        assert_eq!(facts["servers"], json!(["https://infra.example"]));
        assert_eq!(
            lines[0],
            "Deleted the sign-in keys for https://infra.example."
        );
        assert!(lines[1].starts_with("https://infra.example keeps listing"));
        assert!(!store.file().exists());
        assert!(store.0.join("pins").exists());
    }

    /// `--keep-state` keeps the key file and never calls the remover (#802).
    #[test]
    fn finish_sign_ins_keeps_the_key_file() {
        let store = Store::new();
        std::fs::write(
            store.file(),
            r#"{"version":1,"credentials":[{"server":"https://infra.example","device":"t","scopes":["status:read"],"api_key":"not-a-real-key"}]}"#,
        )
        .unwrap();
        let sign_ins = store.read();
        let (facts, lines) = finish_sign_ins(&sign_ins, true, || {
            panic!("--keep-state must not remove keys")
        })
        .unwrap();
        assert_eq!(facts["removed"], false);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("Keep the sign-in keys for https://infra.example in "));
        assert!(store.file().exists());
    }

    /// A key file that is not valid JSON is reported as unreadable and left alone (#802).
    #[test]
    fn finish_sign_ins_leaves_an_unreadable_key_file() {
        let store = Store::new();
        std::fs::write(store.file(), b"{not json").unwrap();
        let sign_ins = store.read();
        assert!(matches!(sign_ins, SignIns::Unreadable(_)));
        let (facts, lines) =
            finish_sign_ins(&sign_ins, false, || panic!("an unreadable store stays")).unwrap();
        assert_eq!(facts, json!({"removed": false}));
        assert!(lines[0].starts_with(
            "Keep the sign-in keys in ~/.config/infraternal: they could not be checked"
        ));
        assert!(store.file().exists());
    }

    /// Keeping enrollment changes the preview and leaves the service and network targets visible.
    #[test]
    fn preview_describes_the_scope_and_saved_state() {
        let plan = Plan {
            sign_ins: SignIns::None,
            system: true,
            host: None,
            base: "/install".into(),
            anchor: None,
            data: "/install/enroll\u{1b}ment".into(),
            targets: vec!["Service".into(), "Mesh interface".into()],
            notes: Vec::new(),
            retired: false,
            server: None,
            #[cfg(target_os = "linux")]
            linux_up: false,
        };
        let preview = plan.preview(true, true);
        assert_eq!(preview.data["system"], true);
        assert_eq!(preview.data["administrator_required"], true);
        assert_eq!(
            preview.data["remove"][2],
            "Save enrollment from /install/enroll\\u{1b}ment"
        );
        assert_eq!(
            plan.preview(false, false).data["remove"][2],
            "Delete enrollment and keys in /install/enroll\\u{1b}ment"
        );
    }

    /// A review says nothing was removed and names the server this plan's own enrollment
    /// joined; without one it says "the server" (#794).
    #[test]
    fn a_review_says_nothing_was_removed_and_names_its_server() {
        assert_eq!(
            review_message(false),
            "Nothing was removed. Uninstalling would remove your installation:"
        );
        assert_eq!(
            review_message(true),
            "Nothing was removed. Uninstalling would remove the system installation:"
        );
        let mut plan = Plan {
            sign_ins: SignIns::None,
            system: false,
            host: None,
            base: "/install".into(),
            anchor: None,
            data: "/install/state".into(),
            targets: vec!["Service".into()],
            notes: Vec::new(),
            retired: false,
            server: Some("https://infra.example.org".into()),
            #[cfg(target_os = "linux")]
            linux_up: false,
        };
        let body = plan.preview(false, false).body.unwrap_or_default();
        assert!(
            body.contains("Asks https://infra.example.org to retire this host"),
            "{body}"
        );
        plan.server = None;
        let body = plan.preview(false, false).body.unwrap_or_default();
        assert!(
            body.contains("Asks the server to retire this host"),
            "{body}"
        );
    }

    /// The note names the pane as the person's macOS shows it (J1412, #580). The permission
    /// itself keeps the name Accessibility.
    #[test]
    fn retained_approvals_name_the_pane_this_macos_shows() {
        for (major, pane) in [
            (Some(27), "Device Control and Data Access"),
            (Some(28), "Device Control and Data Access"),
            (Some(26), "Accessibility"),
            (Some(14), "Accessibility"),
            (None, "Accessibility"),
        ] {
            let note = retained_approvals_for(major);
            let line = format!("In {pane}, turn off InfraternalCaptureHelper.");
            assert!(note.lines().any(|found| found == line), "{major:?}: {note}");
            assert!(
                note.starts_with("macOS keeps the Screen Recording and Accessibility permissions")
            );
        }
    }

    /// The version comes from the system's own version file.
    #[test]
    fn the_macos_major_version_is_read_from_the_version_file() {
        let file = "<dict>\n\t<key>ProductName</key>\n\t<string>macOS</string>\n\t\
                    <key>ProductVersion</key>\n\t<string>27.2.1</string>\n</dict>\n";
        assert_eq!(product_major(file), Some(27));
        assert_eq!(product_major(&file.replace("27.2.1", "26")), Some(26));
        for broken in [
            "",
            "<key>ProductVersion</key>",
            &file.replace("27.2.1", "next"),
        ] {
            assert_eq!(product_major(broken), None, "{broken}");
        }
    }

    /// A caller that shows its own words, such as the Mac app, gets every note the person
    /// must act on after removal, exactly as written (#580).
    #[test]
    fn a_finished_removal_reports_what_the_person_still_has_to_do() {
        let notes = [
            "If your shell configuration includes this PATH line, remove it.".to_owned(),
            retained_approvals(),
        ];
        let data = removal_data("host", true, &[], &notes);
        assert_eq!(data["notes"], json!(notes));
        assert_eq!(data["server_retired"], true);
    }

    /// #717: the next step names an action the web app offers for that record, and a
    /// completed removal asks for nothing.
    #[test]
    fn the_next_step_names_an_action_the_record_offers() {
        use crate::remote::LocalRetirement;
        assert_eq!(server_next_step(LocalRetirement::Complete), None);
        let pending = server_next_step(LocalRetirement::Pending).unwrap();
        assert!(pending.contains("command palette") && pending.contains("Forget"));
        assert!(!pending.contains("Remove"), "{pending}");
        let unknown = server_next_step(LocalRetirement::Unconfirmed).unwrap();
        assert!(unknown.contains("Remove host") && unknown.contains("Forget"));
    }

    /// Uninstall tells which macOS permissions stay and how to remove them (#615, owner decision
    /// 2026-11-29): the System Settings path, in Simplified Technical English (one instruction
    /// per line, no sentence over 20 words). It offers no `tccutil` command: with the app gone,
    /// `tccutil reset <service> <bundle id>` fails with "No such bundle identifier" (#580).
    #[test]
    fn retained_approvals_name_the_app_and_how_to_remove_them() {
        let note = retained_approvals_for(Some(26));
        assert!(note.starts_with(
            "macOS keeps the Screen Recording and Accessibility permissions for InfraternalCaptureHelper."
        ));
        assert!(note.contains("open System Settings > Privacy & Security."));
        assert!(
            note.contains("In Screen & System Audio Recording, turn off InfraternalCaptureHelper.")
        );
        assert!(note.contains("In Accessibility, turn off InfraternalCaptureHelper."));
        assert!(note.ends_with("In Accessibility, turn off InfraternalCaptureHelper."));
        assert!(!note.contains("tccutil"), "{note}");
        assert!(!note.chars().any(|c| c.is_control() && c != '\n'));
        for line in note.lines() {
            assert!(
                line.split_whitespace().count() <= 20,
                "too long for STE: {line}"
            );
        }
    }
}
