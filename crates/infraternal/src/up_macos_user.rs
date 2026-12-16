//! Installs and removes macOS user mode, the default way a Mac joins (#146, D203 C2 as
//! amended 2026-11-20, D395).
//!
//! In user mode the infraternal agent runs as the person at the Mac, from a `LaunchAgent` in
//! their login session, with every file under their `~/Library` (D395):
//!
//! - `~/Library/Application Support/infraternal/agent`: the enrollment (0700);
//! - `~/Library/Application Support/infraternal/state`: mesh state and key (0700);
//! - `~/Library/Application Support/infraternal/bin/infraternal`: the binary;
//! - `infraternal-desktop-helper` and `InfraternalCaptureHelper.app` beside the binary
//!   when the signed release includes app windows;
//! - `~/Library/Logs/infraternal/agent.log`: the agent's output;
//! - `~/Library/LaunchAgents/kayg.infraternal.agent.plist`: the `LaunchAgent`.
//!
//! The mesh needs root for three things only, so `up` installs the on-demand mesh helper
//! ([`infraternal_plugin_mesh::macos_helper`]) with **one** `sudo` prompt, before the approval
//! code is shown, so a refused password never wastes the owner's passkey approval. Then it
//! enrolls as the person (a rootless invitation bound to their uid), publishes the binary and
//! the `LaunchAgent`, and waits until launchd runs it. Any failure before that rolls back this
//! run's own paths and asks the helper to remove itself (no second prompt).
//!
//! Removal (`infraternal --bootstrap-uninstall <host>`, run as the same person) stops the
//! `LaunchAgent`, which closes the utun and with it the mesh routes, asks the helper to remove
//! its resolver files and its own registration, and deletes the files above. It refuses
//! unless the install's receipt names `<host>`.
//!
//! Builds before the move to `kayg.infraternal` (#580) installed under `org.infraternal.*`
//! names. `up` on such a Mac moves it over ([`migrate_agent`]) and removal takes both sets;
//! the install folders, the enrollment and the mesh key keep their paths, so the node keeps its
//! identity.

/// The macOS app's join, status, repair and cleanup entries (D238, #580).
#[path = "up_macos_app.rs"]
pub(crate) mod app;

/// The permission guide on this Mac and `infraternal permissions` (D238, #580).
#[path = "up_macos_permissions.rs"]
pub(crate) mod permissions;

use super::link_flow::{self, Link};
use super::{
    Cancellation, Failure, JoinMode, LinkFlags, MACOS_USER_REFRESH_MESSAGE, SUDO_CANDIDATES,
    approval_display_is_terminal, check_server, join_approval_link, joined_message, local_hostname,
    machine_key_short, machine_start_body, map_remote_failure, needs_terminal, print_approval,
    server_url, start_approval, trusted_tool, wait_for_approval,
};
use crate::cli::output::{CommandResult, CommandState, Exit, Progress, emit};
use crate::install_check;
use crate::shell_path::{self, LoginShell};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use infraternal_plugin_api::elevation_prompt::ElevationPrompt;
use infraternal_plugin_mesh::{
    macos_helper,
    macos_local_network::{self, LocalNetwork},
    macos_service::MACHINE_BASE,
    macos_user_mode::{self, AGENT_LABEL, Request, legacy},
};
use serde_json::json;
use std::{
    env,
    ffi::OsString,
    fs,
    io::{self, ErrorKind, IsTerminal, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// The root-mode `LaunchDaemon`, under its current and its pre-#580 name; user mode refuses to
/// install beside either.
const ROOT_MODE_PLISTS: [&str; 2] = [macos_user_mode::DAEMON_PLIST, legacy::DAEMON_PLIST];
/// How long `up` waits for launchd to report the agent running.
const START_WAIT: Duration = Duration::from_secs(15);
/// The fixed launchctl, never found through `PATH`.
const LAUNCHCTL: &str = "/bin/launchctl";

/// Where one person's user-mode install lives (D395).
pub(super) struct Paths {
    /// The account home, locked for the duration of an install or removal.
    home: PathBuf,
    /// `~/Library/Application Support/infraternal`.
    base: PathBuf,
    /// The enrollment directory.
    data: PathBuf,
    /// The mesh state directory.
    state: PathBuf,
    /// The installed binary.
    binary: PathBuf,
    /// The signed one-shot desktop helper beside the user-mode binary.
    #[cfg(feature = "desktop")]
    desktop_helper: PathBuf,
    /// The signed native capture app bundle beside the user-mode binary.
    #[cfg(feature = "desktop")]
    capture_app: PathBuf,
    /// `~/Library/Logs/infraternal`.
    logs: PathBuf,
    /// The `LaunchAgent` property list.
    launch_agent: PathBuf,
    /// The `LaunchAgent` property list of a build before #580, which `up` removes.
    legacy_launch_agent: PathBuf,
}

impl Paths {
    /// The paths for the account `uid`, from its password-database home, never `$HOME`
    /// alone, so a changed environment cannot point the install elsewhere.
    fn for_uid(uid: u32) -> io::Result<Self> {
        let home = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))?
            .ok_or(ErrorKind::NotFound)?
            .dir;
        Ok(Self::from_home(home))
    }

    /// Lay out the user install inside the resolved account home.
    fn from_home(home: PathBuf) -> Self {
        let library = home.join("Library");
        let base = macos_user_mode::user_install_base(&home);
        let binary = macos_user_mode::user_install_binary(&home);
        #[cfg(feature = "desktop")]
        let desktop_helper = binary.with_file_name(super::macos::DESKTOP_HELPER);
        #[cfg(feature = "desktop")]
        let capture_app = binary.with_file_name(super::macos::CAPTURE_APP);
        Self {
            data: base.join("agent"),
            state: base.join("state"),
            binary,
            #[cfg(feature = "desktop")]
            desktop_helper,
            #[cfg(feature = "desktop")]
            capture_app,
            logs: library.join("Logs/infraternal"),
            launch_agent: library.join(format!("LaunchAgents/{AGENT_LABEL}.plist")),
            legacy_launch_agent: library
                .join(format!("LaunchAgents/{}.plist", legacy::AGENT_LABEL)),
            base,
            home,
        }
    }

    /// Serialize this account's install and removal without creating a lock path.
    fn lock(&self) -> io::Result<fs::File> {
        let home = fs::File::open(&self.home)?;
        home.try_lock().map_err(io::Error::from)?;
        Ok(home)
    }

    /// The receipt naming this install's host.
    fn receipt(&self) -> PathBuf {
        self.base.join(macos_user_mode::USER_RECEIPT)
    }
    /// The private staging namespace for a stopped user installation.
    fn removal_directory(&self) -> PathBuf {
        self.base.with_file_name(".infraternal-user-removal")
    }
}

/// Put the installed command on PATH for future terminals, asking before any change.
///
/// Standard locations come first (see [`crate::shell_path`]): when a user command directory
/// such as `~/.local/bin` is already on PATH, the question offers a link there and no startup
/// file changes. Otherwise it offers to edit the shell's startup file, but only after checking
/// the file can be written; when it can't, the file, the reason and the exact line are printed
/// instead of a question that would fail.
async fn offer_path(paths: &Paths, cancelled: &Cancellation) {
    if cancelled.check().is_err() {
        return;
    }
    let Some(directory) = paths.binary.parent() else {
        return;
    };
    let search_path = env::var_os("PATH");
    if search_path
        .as_ref()
        .is_some_and(|path| env::split_paths(path).any(|entry| entry == directory))
    {
        return;
    }
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return;
    }
    let uid = nix::unistd::Uid::current().as_raw();
    let candidates =
        shell_path::user_bin_directories(&paths.home, env::var_os("XDG_BIN_HOME").as_deref());
    match shell_path::link_directory(&candidates, search_path.as_deref(), uid, &paths.binary) {
        Some(shell_path::CommandLink::Present(_)) => return,
        Some(shell_path::CommandLink::Missing(link)) => {
            let folder = link.parent().unwrap_or(&link);
            let question = format!(
                "Link infraternal into {}, which is already on your PATH?",
                shell_path::display_path(folder)
            );
            if !ask(&question, cancelled).await {
                return;
            }
            let mut stderr = io::stderr().lock();
            let _ = match shell_path::link_command(&link, &paths.binary) {
                Ok(()) => writeln!(
                    stderr,
                    "{}",
                    done("infraternal is ready in every terminal.")
                ),
                Err(error) => writeln!(
                    stderr,
                    "{}",
                    failed(&format!(
                        "Could not create {}: {error}. Run infraternal with the full path shown above.",
                        shell_path::display_path(&link)
                    ))
                ),
            };
            return;
        }
        None => {}
    }
    let shell = login_shell(uid);
    let Ok(line) = shell.path_line(directory) else {
        return;
    };
    let zdotdir = env::var_os("ZDOTDIR");
    let xdg_config_home = env::var_os("XDG_CONFIG_HOME");
    let (Some(config), Some(shell_name)) = (
        shell.startup_file(&paths.home, zdotdir.as_deref(), xdg_config_home.as_deref()),
        shell.prompt_name(),
    ) else {
        let _ = writeln!(
            io::stderr().lock(),
            "\nTo run infraternal by name, add this line to your shell configuration:\n  {line}"
        );
        return;
    };
    let shown = shell_path::display_path(&config);
    let startup = match shell_path::inspect_startup_file(&config, uid) {
        Ok(startup) => startup,
        Err(reason) => {
            let _ = writeln!(
                io::stderr().lock(),
                "\n{shown} {reason}, so infraternal leaves it alone.\nTo run infraternal by name, add this line where that file is managed:\n  {line}"
            );
            return;
        }
    };
    let question = if startup.target == config {
        format!("Add infraternal to PATH in {shown} for new {shell_name} sessions?")
    } else {
        format!(
            "Add infraternal to PATH in {} (linked from {shown}) for new {shell_name} sessions?",
            shell_path::display_path(&startup.target)
        )
    };
    if !ask(&question, cancelled).await {
        return;
    }
    let mut stderr = io::stderr().lock();
    let _ = match shell_path::append_path_line(&startup, &line, uid) {
        Ok(()) => writeln!(
            stderr,
            "{}",
            done("Open a new terminal to run infraternal.")
        ),
        Err(error) => writeln!(
            stderr,
            "{}\n  {line}",
            failed(&format!(
                "Could not update {}: {error}. Add this line to it yourself:",
                shell_path::display_path(&startup.target)
            ))
        ),
    };
}

/// A finished step on terminal stderr: `✓ text` with the mark in the good color.
fn done(text: &str) -> String {
    outcome(infraternal_plugin_api::present::Glyph::Done, text)
}

/// A step that did not work on terminal stderr: `✗ text` with the mark in the failure color.
fn failed(text: &str) -> String {
    outcome(infraternal_plugin_api::present::Glyph::Failed, text)
}

/// Style one outcome line for stderr with the shared marks (#833).
fn outcome(mark: infraternal_plugin_api::present::Glyph, text: &str) -> String {
    crate::cli::output::stderr_status(mark, text)
}

/// Print a yes/no question on the terminal and wait for the answer, which defaults to no.
async fn ask(question: &str, cancelled: &Cancellation) -> bool {
    let style = infraternal_plugin_api::present::OutputStyle::detect(true);
    let question =
        infraternal_plugin_api::present::question(question, "y/N", style.unicode, style.color);
    let mut stderr = io::stderr().lock();
    if write!(stderr, "\n{question}")
        .and_then(|()| stderr.flush())
        .is_err()
    {
        return false;
    }
    drop(stderr);
    cancelled.confirm_on_terminal().await
}

/// Find the login shell from the environment, then the account record.
fn login_shell(uid: u32) -> LoginShell {
    let account_shell = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
        .ok()
        .flatten()
        .map(|account| account.shell.into_os_string());
    LoginShell::detect(env::var_os("SHELL").as_deref(), account_shell.as_deref())
}

/// The `infraternal` links this install placed in standard user command directories.
fn command_links(paths: &Paths) -> Vec<PathBuf> {
    let candidates =
        shell_path::user_bin_directories(&paths.home, env::var_os("XDG_BIN_HOME").as_deref());
    shell_path::command_links(&candidates, &paths.binary)
}

/// Whether a path exists, without following a final link.
fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Refuse an incompatible install and record whether this account already has a helper.
fn preflight(paths: &Paths, uid: u32) -> io::Result<bool> {
    for path in [MACHINE_BASE, ROOT_MODE_PLISTS[0], ROOT_MODE_PLISTS[1]] {
        if exists(Path::new(path))? {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "{path} exists: this Mac runs infraternal in root mode. Remove that installation first, or run infraternal up --system."
                ),
            ));
        }
    }
    for path in [&paths.base, &paths.launch_agent, &paths.legacy_launch_agent] {
        if exists(path)? {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "{} already exists. Remove the existing installation before running infraternal up again.",
                    path.display()
                ),
            ));
        }
    }
    match review_retired_user(paths, uid) {
        Ok(_) => {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                "An earlier uninstall is unfinished. Run infraternal uninstall --agent before running infraternal up again.",
            ));
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let registered = macos_helper::registered_uid()?;
    if registered.is_some_and(|registered| registered != uid) {
        return Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "The mesh helper on this Mac belongs to another account. Only one account per Mac can run user mode.",
        ));
    }
    if let Ok(data) = crate::remote::default_data()
        && exists(&data.join("identity.json"))?
    {
        return Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "An infraternal agent identity already exists for this user. Manage that installation instead of running infraternal up.",
        ));
    }
    Ok(registered == Some(uid))
}

/// Install or refresh the mesh helper for `uid` with the one `sudo` prompt of user mode.
async fn install_helper(
    sudo: &Path,
    executable: &Path,
    uid: u32,
    prompt: ElevationPrompt,
    json_output: bool,
    cancelled: &Cancellation,
) -> Result<(), Failure> {
    let mut command = Command::new(sudo);
    command
        .arg("--")
        .arg(executable)
        .arg(macos_helper::INSTALL_ENTRY)
        .arg(uid.to_string());
    let status = cancelled
        .sudo_status(command, prompt, json_output)
        .await
        .map_err(|_| Failure::SudoUnavailable)?;
    if status.success() {
        Ok(())
    } else {
        Err(Failure::SudoDenied)
    }
}

/// Join this Mac in user mode by link, enroll as this person, and start the `LaunchAgent`.
///
/// Every user-mode join is a join link, as on Linux and in system mode (#876, D532): `up`
/// holds the identity key itself (the agent runs as the person) in a pending join beside the
/// user install, and the accepted roster is pinned right before the agent first starts. An
/// installed Mac with `--link` or `--rejoin` joins the roster again instead of refreshing.
pub(crate) async fn run(
    server_input: &str,
    flags: LinkFlags,
    json_output: bool,
    cancelled: &Cancellation,
) -> Result<ExitCode, Failure> {
    let server = server_url(server_input)?;
    // The join link's canonical form, as on Linux (#901).
    let origin = super::server_origin(&server)?;
    if !approval_display_is_terminal(json_output) {
        return Ok(needs_terminal(&origin, json_output));
    }
    let uid = nix::unistd::Uid::current().as_raw();
    if uid == 0 || nix::unistd::Uid::effective().is_root() {
        eprintln!(
            "{}",
            failed(
                "Run infraternal up as the person who uses this Mac, without sudo. For a Mac without a logged-in user, use infraternal up --system."
            )
        );
        return Err(Failure::InstallConflict);
    }
    let executable = env::current_exe().map_err(|_| Failure::Permission)?;
    #[cfg(feature = "desktop")]
    if let Err(error) = super::macos::validate_desktop_source(&executable) {
        eprintln!("{error}");
        return Err(Failure::Permission);
    }
    let sudo = trusted_tool(&SUDO_CANDIDATES, Failure::SudoUnavailable)?;
    let paths = Paths::for_uid(uid).map_err(|_| Failure::LocalState)?;
    let _lock = paths.lock().map_err(|error| {
        eprintln!(
            "{}",
            failed(&format!(
                "Could not lock this account for installation: {error}"
            ))
        );
        Failure::InstallConflict
    })?;
    if let Some(refusal) = joined_elsewhere(&paths, &origin) {
        return Ok(emit(refusal, json_output, Exit::NotAllowed));
    }
    // Contact the server before the administrator prompt, the helper install or a refresh,
    // so a wrong or unreachable address fails here with nothing installed (#802).
    check_server(&server).await?;
    // An installed Mac joins the roster again by link, with no new install (join-link §7
    // "Re-joining", §9); `--abort` leaves that state. It comes before the refresh below,
    // which an installed Mac otherwise takes.
    let installed = exists(&paths.data.join("identity.json")).map_err(|_| Failure::LocalState)?;
    if installed && (flags.link || flags.rejoin) {
        let install = link_flow::UserInstall {
            data: &paths.data,
            state: &paths.state,
            uid,
        };
        return link_flow::rejoin_in_process(
            &server,
            &origin,
            install,
            flags,
            json_output,
            cancelled,
        )
        .await;
    }
    if !installed && flags.abort {
        return Ok(link_flow::nothing_to_abort(json_output));
    }
    if env::var_os("INFRATERNAL_INSTALLER_JOIN").as_deref() == Some(std::ffi::OsStr::new("1")) {
        if installer_already_joined(&paths, uid, &origin, &executable)? {
            let style =
                infraternal_plugin_api::present::OutputStyle::detect(io::stdout().is_terminal());
            println!(
                "{}",
                infraternal_plugin_api::present::status_line(
                    infraternal_plugin_api::present::Glyph::Done,
                    infraternal_plugin_api::present::Tone::Good,
                    &format!("This Mac already uses this release with {origin}."),
                    style.unicode,
                    style.color,
                )
            );
            return Ok(ExitCode::SUCCESS);
        }
    } else if let Some(outcome) = refresh_existing(
        &paths,
        uid,
        HelperStep::Sudo(&sudo),
        &executable,
        json_output,
        cancelled,
    )
    .await
    {
        return outcome.map(|refreshed| emit(refreshed.result(&paths), json_output, Exit::Ok));
    }
    let helper_existed = preflight(&paths, uid).map_err(|error| {
        eprintln!("{error}");
        Failure::InstallConflict
    })?;
    let hostname = local_hostname();
    // The terminal is checked and the key made before the administrator prompt, so a refusal
    // asks for nothing. The pending join keeps the key and its installation ID for a retry.
    let link = link_flow::user_link(&link_flow::user_join_folder(&paths.base), &hostname, flags)?;
    let mut install = Install::new(paths, uid, helper_existed);
    install_helper(
        &sudo,
        &executable,
        uid,
        ElevationPrompt::MacosUserHelperInstall,
        json_output,
        cancelled,
    )
    .await?;
    cancelled.check().map_err(|_| Failure::Failed)?;
    let progress_style = infraternal_plugin_api::present::OutputStyle::for_progress(
        io::stdout().is_terminal(),
        io::stderr().is_terminal(),
        json_output,
    );
    // Keep the enrollment's TLS state out of the CLI command's own future.
    let enrollment = enroll_and_start(
        &mut install,
        &server,
        &origin,
        &hostname,
        &executable,
        Some(link),
        Some(progress_style),
        |approval| {
            print_approval(
                json_output,
                approval.machine_key,
                approval.user_code,
                approval.link,
            )
        },
        || {},
        cancelled,
    );
    let (fingerprint, short_key) = Box::pin(enrollment).await?;
    // The live receipt now owns the managed cache and same-account helper.
    // Until commit, rollback only owns the resources created by this attempt.
    install.committed = true;
    let paths = &install.paths;
    let local_network = local_network_outcome(&paths.state, json_output, cancelled).await?;
    let result = emit(
        CommandResult::new(
            "up",
            CommandState::Ready,
            "This Mac joined the server in user mode and its infraternal agent is running.",
            json!({
                "server": origin,
                "hostname": hostname,
                "mode": "user",
                "key_fingerprint": fingerprint,
                "machine_key": short_key,
                "service": AGENT_LABEL,
                "status": "active",
                "path": paths.binary.display().to_string(),
                "local_network": local_network.map(LocalNetwork::word),
            }),
        )
        .with_text_message(joined_message(&hostname))
        .with_body(format!(
            "Server   {origin}\nMode     Runs while you're logged in\nCommand  {}",
            paths.binary.display()
        )),
        json_output,
        Exit::Ok,
    );
    if !json_output {
        offer_path(paths, cancelled).await;
    }
    permissions::offer_capture(paths, json_output, cancelled).await;
    Ok(result)
}

/// The refusal for `up <server>` on a Mac already enrolled to a different server, or `None`.
///
/// Without it, a second `up` refreshed the installed build, reported success and kept the
/// old enrollment, so the server that was typed was silently ignored (#802, D311). One
/// account holds one enrollment, so joining another server means removing this one first.
/// An unreadable identity is left to the refresh path, which reports its own error.
fn joined_elsewhere(paths: &Paths, origin: &str) -> Option<CommandResult<serde_json::Value>> {
    let joined = crate::remote::local_enrollment_origin(&paths.data).ok()??;
    (!super::same_server(&joined, origin)).then(|| joined_elsewhere_result(&joined, origin))
}

/// The words of [`joined_elsewhere`]: both servers named, and the two commands that switch.
fn joined_elsewhere_result(joined: &str, origin: &str) -> CommandResult<serde_json::Value> {
    CommandResult::new(
        "up",
        CommandState::Refused,
        format!("This Mac is already joined to {joined}, not {origin}."),
        json!({ "server": origin, "joined": joined }),
    )
    .with_details(format!(
        "To join {origin} instead, remove this installation first; that also retires this Mac on {joined}."
    ))
    .with_next_step("infraternal uninstall --agent")
    .with_next_step(format!("infraternal up {origin}"))
}

/// A repeated installer command requires the same release, enrollment and a running agent.
fn installer_already_joined(
    paths: &Paths,
    uid: u32,
    origin: &str,
    executable: &Path,
) -> Result<bool, Failure> {
    if !exists(&paths.receipt()).map_err(|_| Failure::LocalState)? {
        return Ok(false);
    }
    let matches = || -> io::Result<bool> {
        let host = read_uninstall_receipt(paths, uid)?;
        let host = uuid::Uuid::parse_str(&host).map_err(io::Error::other)?;
        if !checked_uninstall_paths(paths, uid)?.contains(&paths.launch_agent)
            || macos_helper::registered_uid()? != Some(uid)
            || !install_check::installed_executable(&paths.binary, uid)
            || !install_check::installed_executable(Path::new(macos_user_mode::HELPER_BINARY), 0)
            || !crate::remote::local_enrollment_matches(&paths.data, uid, host, origin)?
            || !install_check::same_bytes(&paths.binary, executable)
            || !install_check::same_bytes(Path::new(macos_user_mode::HELPER_BINARY), executable)
        {
            return Ok(false);
        }
        #[cfg(feature = "desktop")]
        if let Some(artifacts) = super::macos::desktop_artifacts(executable)? {
            return Ok(
                install_check::installed_executable(&paths.desktop_helper, uid)
                    && install_check::same_bytes(&paths.desktop_helper, &artifacts.helper)
                    && install_check::same_tree(&paths.capture_app, &artifacts.app, uid),
            );
        }
        Ok(false)
    };

    if matches().unwrap_or(false) {
        match agent_running(uid) {
            Ok(true) => return Ok(true),
            Ok(false) => {
                eprintln!(
                    "{}",
                    failed(
                        "This Mac has this release, but its infraternal agent is not running. Log in again to start it."
                    )
                );
            }
            Err(_) => {
                eprintln!(
                    "{}",
                    failed(
                        "This Mac has this release, but launchd could not report its agent state."
                    )
                );
            }
        }
        return Err(Failure::InstallConflict);
    }
    eprintln!(
        "{}",
        failed("This Mac already has an installation. Manage it before joining again.")
    );
    Err(Failure::InstallConflict)
}

/// The optional Local Network prompt follows commit, so cancellation keeps the install.
///
/// With a person at a terminal (and no `--json`), a Local Network answer that is not "allowed"
/// after the first few seconds goes through the permission guide (D238): the reason, the pane,
/// one progress line, and a confirmation from the agent's own state. Otherwise `up` keeps its
/// plain wait ([`wait_for_local_network`]), which opens nothing.
async fn local_network_outcome(
    state: &Path,
    json_output: bool,
    cancelled: &Cancellation,
) -> Result<Option<LocalNetwork>, Failure> {
    let kept = || {
        eprintln!(
            "The infraternal agent and mesh helper remain installed. Use Remove host on the server to uninstall this Mac."
        );
        Failure::Failed
    };
    if permissions::guided(json_output) {
        let file = state.join(macos_local_network::STATE_FILE);
        let first = cancelled
            .during(poll_local_network(&file, Duration::from_secs(5), |_| true))
            .await
            .map_err(|_| kept())?;
        if matches!(
            first,
            Some(LocalNetwork::Allowed | LocalNetwork::NoLocalNetwork)
        ) {
            return Ok(first);
        }
        return permissions::guide_local_network(state, cancelled)
            .await
            .map_err(|_| kept());
    }
    cancelled
        .during(wait_for_local_network(state, json_output))
        .await
        .map_err(|_| kept())
}

/// How long `up` waits for the person to answer the Local Network alert.
const LOCAL_NETWORK_WAIT: Duration = Duration::from_secs(90);

/// Tell the person about the Local Network alert and wait for their answer (#576).
///
/// The user-mode agent is a launchd agent, so macOS asks the person before it may reach hosts
/// on this Mac's own networks; the agent raises that alert as soon as it starts and writes what
/// it learns to its state folder ([`macos_local_network::STATE_FILE`]). `up` waits briefly for
/// the first answer, and when access is not allowed yet, says what to click and waits up to
/// [`LOCAL_NETWORK_WAIT`] for it. It never fails the join: peers across the internet work
/// either way, and the agent keeps checking, so a later Allow works without a restart. Returns
/// the last state seen, if any.
async fn wait_for_local_network(state: &Path, json_output: bool) -> Option<LocalNetwork> {
    let file = state.join(macos_local_network::STATE_FILE);
    let first = poll_local_network(&file, Duration::from_secs(5), |_| true).await;
    if matches!(
        first,
        Some(LocalNetwork::Allowed | LocalNetwork::NoLocalNetwork)
    ) {
        return first;
    }
    let style = infraternal_plugin_api::present::OutputStyle::for_progress(
        io::stdout().is_terminal(),
        io::stderr().is_terminal(),
        json_output,
    );
    let steps = vec![
        "Click Allow in the macOS Local Network prompt to connect directly to nearby mesh hosts."
            .to_owned(),
    ];
    eprint!(
        "\n{}",
        infraternal_plugin_api::present::styled_next_steps(
            &steps,
            0,
            80,
            style.unicode,
            style.color
        )
    );
    let progress = Progress::start(
        format!("Waiting up to {} seconds", LOCAL_NETWORK_WAIT.as_secs()),
        style,
        infraternal_plugin_api::present::Tone::Attention,
    );
    let last = poll_local_network(&file, LOCAL_NETWORK_WAIT, |state| {
        state == LocalNetwork::Allowed
    })
    .await;
    drop(progress);
    if last == Some(LocalNetwork::Allowed) {
        eprintln!("\n{}\n", done("Local Network access allowed."));
    } else {
        let message = "Local Network access is off. To connect directly to nearby mesh hosts, turn on infraternal in System Settings > Privacy & Security > Local Network.";
        eprintln!(
            "\n{}\n",
            infraternal_plugin_api::present::wrap(message, 80).join("\n")
        );
    }
    last
}

/// Wait for the permission state file to report a matching answer or reach the deadline.
async fn poll_local_network(
    file: &Path,
    timeout: Duration,
    done: impl Fn(LocalNetwork) -> bool,
) -> Option<LocalNetwork> {
    let until = Instant::now() + timeout;
    loop {
        let last = fs::read_to_string(file)
            .ok()
            .and_then(|text| LocalNetwork::from_word(&text));
        if last.is_some_and(&done) || Instant::now() >= until {
            return last;
        }
        // sleep: the agent publishes its answer only through this file.
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Bring an existing user-mode install up to this build without changing its enrollment.
///
/// The helper is a root-owned copy of the binary from install time, and it refuses an agent
/// that speaks another protocol version. Without this, an agent update that changed the
/// protocol broke the mesh and `up` refused to repair it ("already exists"), leaving only
/// uninstall and re-join. So when this account already has a user-mode install (its receipt
/// and a helper registered for its uid) and the helper or the installed agent binary differs
/// from the running binary, `up` refreshes the mesh helper with one `sudo` prompt and replaces
/// the CLI, `infraternal-desktop-helper`, and `InfraternalCaptureHelper.app` as one staged set.
/// It then restarts the infraternal agent while keeping the enrollment, state directory, session
/// socket cache, and login reservations. Comparing bytes instead of version numbers also repairs
/// a helper when the protocol did not change. When all files already match, `None` lets
/// [`preflight`] report the existing install.
async fn refresh_existing(
    paths: &Paths,
    uid: u32,
    helper: HelperStep<'_>,
    executable: &Path,
    json_output: bool,
    cancelled: &Cancellation,
) -> Option<Result<Refreshed, Failure>> {
    if !exists(&paths.receipt()).ok()? || macos_helper::registered_uid().ok()? != Some(uid) {
        return None;
    }
    #[cfg(feature = "desktop")]
    let desktop_artifacts = match super::macos::desktop_artifacts(executable) {
        Ok(artifacts) => artifacts,
        Err(error) => {
            eprintln!("{error}");
            return Some(Err(Failure::Permission));
        }
    };
    let old_names = legacy::Found {
        agent_plist: exists(&paths.legacy_launch_agent).unwrap_or(true),
        ..macos_helper::legacy_helper_found()
    };
    let old_helper = old_names.helper.plist || old_names.helper.binary || old_names.helper.socket;
    // A `LaunchAgent` the new names lack is unfinished work too (an earlier move that stopped
    // halfway), so a second `up` finishes it.
    let agent_listed = exists(&paths.launch_agent).unwrap_or(false);
    // "Current" means what `up` would install now: the same bytes, and the type, owner and
    // modes it gives them (#615). A file that lost its execute bit, gained shared write access,
    // or became a symlink is repaired through staging even when its bytes match.
    let mesh_helper_current = !old_helper && helper_matches(executable);
    let agent_listed_current = !old_names.agent_plist && agent_listed;
    let agent_current = agent_listed_current && agent_matches(paths, uid, executable);
    #[cfg(feature = "desktop")]
    let desktop_current = desktop_matches(
        paths,
        uid,
        desktop_artifacts
            .as_ref()
            .map(|artifacts| (artifacts.helper.as_path(), artifacts.app.as_path())),
    );
    #[cfg(not(feature = "desktop"))]
    let desktop_current = true;
    #[cfg(feature = "desktop")]
    if desktop_artifacts.is_none()
        && (exists(&paths.desktop_helper).unwrap_or(false)
            || exists(&paths.capture_app).unwrap_or(false))
    {
        eprintln!(
            "This Mac has signed app-window components. Refresh it with the matching signed Mac release."
        );
        return Some(Err(Failure::InstallConflict));
    }
    if mesh_helper_current && agent_current && desktop_current {
        return None;
    }
    // An older build never replaces a newer one: going back is an uninstall and a join.
    if app::pending_for(paths, uid, executable) == "newer_installed" {
        eprintln!(
            "infraternal: this Mac already runs a newer infraternal build, which was kept. To go back to an older build, run infraternal uninstall --agent, then infraternal up."
        );
        return Some(Err(Failure::InstallConflict));
    }
    let moving = old_helper || old_names.agent_plist || !agent_listed;
    if moving {
        eprintln!(
            "infraternal: this Mac runs infraternal under its old names; moving it to kayg.infraternal. Its enrollment and mesh key are kept."
        );
    } else {
        eprintln!("infraternal: {MACOS_USER_REFRESH_MESSAGE}");
    }
    // The signed bundle is staged as one release set before the helper is touched. This
    // changes only binaries and the Local Network answer when migrating names; the session
    // socket cache and login reservations stay.
    let changed = staged_change(
        || {
            cancelled.check()?;
            #[cfg(feature = "desktop")]
            let staged = stage_user_bundle(paths, executable, desktop_artifacts.as_ref());
            #[cfg(not(feature = "desktop"))]
            let staged = stage_user_bundle(paths, executable);
            staged
        },
        async || {
            if mesh_helper_current {
                return Ok(());
            }
            match helper {
                HelperStep::Sudo(sudo) => {
                    install_helper(
                        sudo,
                        executable,
                        uid,
                        ElevationPrompt::MacosUserHelperRefresh,
                        json_output,
                        cancelled,
                    )
                    .await
                }
                HelperStep::App(input) => {
                    app::helper_from_app(input, executable, uid, cancelled).await
                }
            }
        },
        |updates| {
            if let Err(error) = cancelled.check() {
                cleanup_staged(&updates);
                return Err(error);
            }
            replace_user_paths(paths, uid, updates, moving)
        },
        |updates| cleanup_staged(&updates),
    )
    .await;
    let refreshed = match changed {
        Ok(()) => Ok(()),
        Err(ChangeStop::Elevate(failure)) => {
            eprintln!("{}", interrupted_refresh_message(false));
            return Some(Err(failure));
        }
        Err(ChangeStop::Stage(error) | ChangeStop::Publish(error)) => Err(error),
    };
    if cancelled.received().is_some() {
        eprintln!("{}", interrupted_refresh_message(refreshed.is_ok()));
        return Some(Err(Failure::Failed));
    }
    let local_network = if moving && refreshed.is_ok() {
        match local_network_outcome(&paths.state, json_output, cancelled).await {
            Ok(state) => state,
            Err(failure) => {
                if cancelled.received().is_some() {
                    eprintln!("{}", interrupted_refresh_message(true));
                }
                return Some(Err(failure));
            }
        }
    } else {
        None
    };
    Some(match refreshed {
        Ok(()) => Ok(Refreshed {
            helper: !mesh_helper_current,
            agent: !agent_current,
            desktop: !desktop_current,
            migrated_names: moving,
            local_network,
        }),
        Err(error) => {
            eprintln!("{error}");
            eprintln!(
                "The existing user-mode installation was kept. Run infraternal up again to finish the update."
            );
            Err(Failure::Partial)
        }
    })
}

/// What a refresh of an existing user-mode install replaced.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one field of the `up` result"
)]
struct Refreshed {
    /// The root mesh helper was replaced.
    helper: bool,
    /// The infraternal agent's binary was replaced.
    agent: bool,
    /// The app-window helper or capture app was replaced.
    desktop: bool,
    /// The install moved from the pre-#580 names.
    migrated_names: bool,
    /// The Local Network answer read after a move of names.
    local_network: Option<LocalNetwork>,
}

impl Refreshed {
    /// The `up` command's result for a refresh that finished.
    fn result(&self, paths: &Paths) -> CommandResult<serde_json::Value> {
        CommandResult::new(
            "up",
            CommandState::Ready,
            "This Mac's user-mode install now runs this build; its enrollment is unchanged.",
            json!({
                "mode": "user",
                "refreshed": true,
                "helper_refreshed": self.helper,
                "agent_refreshed": self.agent,
                "desktop_refreshed": self.desktop,
                "service": AGENT_LABEL,
                "status": "active",
                "path": paths.binary.display().to_string(),
                "migrated_names": self.migrated_names,
                "local_network": self.local_network.map(LocalNetwork::word),
            }),
        )
        // Aligned pairs like the join result; the headline already says it was updated.
        .with_body(format!(
            "Mode     Runs while you're logged in\nService  active ({AGENT_LABEL})\nCommand  {}",
            paths.binary.display()
        ))
    }
}

/// Whether the installed root helper is the one `executable` would install.
fn helper_matches(executable: &Path) -> bool {
    let binary = Path::new(macos_user_mode::HELPER_BINARY);
    install_check::installed_executable(binary, 0) && install_check::same_bytes(binary, executable)
}

/// Whether the installed infraternal agent binary is `executable`, as `up` installs it.
fn agent_matches(paths: &Paths, uid: u32, executable: &Path) -> bool {
    install_check::installed_executable(&paths.binary, uid)
        && install_check::same_bytes(&paths.binary, executable)
}

/// Whether the installed app-window pieces are `source` (the helper and the capture
/// app), or are absent when the build carries none.
#[cfg(feature = "desktop")]
fn desktop_matches(paths: &Paths, uid: u32, source: Option<(&Path, &Path)>) -> bool {
    match source {
        Some((helper, app)) => {
            install_check::installed_executable(&paths.desktop_helper, uid)
                && install_check::same_bytes(&paths.desktop_helper, helper)
                && install_check::same_tree(&paths.capture_app, app, uid)
        }
        None => {
            !exists(&paths.desktop_helper).unwrap_or(true)
                && !exists(&paths.capture_app).unwrap_or(true)
        }
    }
}

/// One staged replacement in the signed user-mode release set.
struct UpdatePath {
    /// Installed file or bundle path.
    destination: PathBuf,
    /// Verified replacement staged beside `destination`.
    staging: PathBuf,
    /// Previous path, retained until the new agent is running.
    backup: PathBuf,
    /// Whether this update moved an existing destination aside.
    had_destination: bool,
    /// Whether the staged path reached its final name.
    installed: bool,
}

impl UpdatePath {
    /// Reserve a unique backup name on the same volume as the installed path.
    fn new(destination: PathBuf, staging: PathBuf) -> Self {
        let backup = destination.with_file_name(format!(
            ".infraternal-update-{}.previous",
            uuid::Uuid::new_v4().simple()
        ));
        Self {
            destination,
            staging,
            backup,
            had_destination: false,
            installed: false,
        }
    }
}

/// Stage the CLI and all signed desktop pieces beside the live paths, replacing none.
#[cfg(feature = "desktop")]
fn stage_user_bundle(
    paths: &Paths,
    executable: &Path,
    artifacts: Option<&super::macos::DesktopArtifacts>,
) -> io::Result<Vec<UpdatePath>> {
    use infraternal_shim::code_identity;

    let mut updates = Vec::new();
    let staged = (|| {
        let binary_requirement =
            artifacts.map(|artifacts| code_identity::signed_by(&artifacts.signer));
        updates.push(stage_update_path(
            executable,
            &paths.binary,
            binary_requirement.as_deref(),
        )?);
        if let Some(artifacts) = artifacts {
            let helper_requirement =
                code_identity::requirement(super::macos::DESKTOP_HELPER, &artifacts.signer)?;
            updates.push(stage_update_path(
                &artifacts.helper,
                &paths.desktop_helper,
                Some(&helper_requirement),
            )?);
            let app_requirement =
                code_identity::requirement("com.infraternal.desktop.helper", &artifacts.signer)?;
            let staging = paths.capture_app.with_file_name(format!(
                ".capture-update-{}.app",
                uuid::Uuid::new_v4().simple()
            ));
            super::macos::copy_capture_app(&artifacts.app, &staging, &app_requirement, false)?;
            updates.push(UpdatePath::new(paths.capture_app.clone(), staging));
        }
        Ok(())
    })();
    if let Err(error) = staged {
        cleanup_staged(&updates);
        return Err(error);
    }
    Ok(updates)
}

/// Stage the CLI when this build was compiled without macOS desktop support.
#[cfg(not(feature = "desktop"))]
fn stage_user_bundle(paths: &Paths, executable: &Path) -> io::Result<Vec<UpdatePath>> {
    Ok(vec![stage_update_path(executable, &paths.binary, None)?])
}

/// Stage a checked executable and, for signed releases, recheck its requirement.
#[cfg(feature = "desktop")]
fn stage_update_path(
    source: &Path,
    destination: &Path,
    requirement: Option<&str>,
) -> io::Result<UpdatePath> {
    let staging = destination.with_file_name(format!(
        ".infraternal-up-{}.pending",
        uuid::Uuid::new_v4().simple()
    ));
    let staged = (|| {
        let mut input = fs::File::open(source)?;
        if !input.metadata()?.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "The running image is not a regular file. Run infraternal up from the downloaded binary.",
            ));
        }
        let output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&staging)?;
        super::macos::stage_binary(&mut input, output, &staging)?;
        if let Some(requirement) = requirement {
            super::macos::verify_signature(&staging, requirement)?;
        }
        Ok(())
    })();
    if let Err(error) = staged {
        let _ = fs::remove_file(&staging);
        return Err(error);
    }
    Ok(UpdatePath::new(destination.to_owned(), staging))
}

/// Stage a checked executable in builds that do not include signed desktop assets.
#[cfg(not(feature = "desktop"))]
fn stage_update_path(
    source: &Path,
    destination: &Path,
    _requirement: Option<&str>,
) -> io::Result<UpdatePath> {
    let staging = destination.with_file_name(format!(
        ".infraternal-up-{}.pending",
        uuid::Uuid::new_v4().simple()
    ));
    let staged = (|| {
        let mut input = fs::File::open(source)?;
        if !input.metadata()?.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "The running image is not a regular file. Run infraternal up from the downloaded binary.",
            ));
        }
        let output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&staging)?;
        super::macos::stage_binary(&mut input, output, &staging)
    })();
    if let Err(error) = staged {
        let _ = fs::remove_file(&staging);
        return Err(error);
    }
    Ok(UpdatePath::new(destination.to_owned(), staging))
}

/// Retire only staged paths that have not been published.
fn cleanup_staged(updates: &[UpdatePath]) {
    for update in updates {
        let _ = remove_path(&update.staging);
    }
}

/// Replace the staged paths together and restore the previous set if launchd cannot restart.
fn replace_user_paths(
    paths: &Paths,
    uid: u32,
    mut updates: Vec<UpdatePath>,
    moving: bool,
) -> io::Result<()> {
    let network_state = paths.state.join(macos_local_network::STATE_FILE);
    let network_backup = network_state.with_file_name(format!(
        ".local-network-update-{}.previous",
        uuid::Uuid::new_v4().simple()
    ));
    let mut network_state_moved = false;
    let result = (|| {
        // Stop both known launchd labels before any path becomes a mixed release.
        stop_agent(uid)?;
        if moving {
            stop_agent_label(uid, legacy::AGENT_LABEL)?;
            if exists(&network_state)? {
                fs::rename(&network_state, &network_backup)?;
                network_state_moved = true;
            }
        }
        for update in &mut updates {
            if exists(&update.destination)? {
                fs::rename(&update.destination, &update.backup)?;
                update.had_destination = true;
            }
        }
        for update in &mut updates {
            fs::rename(&update.staging, &update.destination)?;
            update.installed = true;
        }
        if moving {
            migrate_agent(paths, uid)
        } else {
            bootstrap_agent(uid, &paths.launch_agent, AGENT_LABEL)
        }
    })();
    if let Err(error) = result {
        // A failed activation keeps the prior binaries and app bundle together.
        let mut rollback_errors = Vec::new();
        if let Err(stop_error) = stop_agent(uid) {
            rollback_errors.push(format!(
                "could not stop the current user service ({:?})",
                stop_error.kind()
            ));
        }
        if let Err(stop_error) = stop_agent_label(uid, legacy::AGENT_LABEL) {
            rollback_errors.push(format!(
                "could not stop the previous user service ({:?})",
                stop_error.kind()
            ));
        }
        if rollback_errors.is_empty()
            && let Err(restore_error) = restore_update_paths(&mut updates)
        {
            rollback_errors.push(format!(
                "could not restore every previous release file ({:?})",
                restore_error.kind()
            ));
        }
        if rollback_errors.is_empty() && network_state_moved {
            if let Err(network_error) = remove_path(&network_state) {
                rollback_errors.push(format!(
                    "could not clear the new Local Network state ({:?})",
                    network_error.kind()
                ));
            } else if let Err(network_error) = fs::rename(&network_backup, &network_state) {
                rollback_errors.push(format!(
                    "could not restore the previous Local Network state ({:?})",
                    network_error.kind()
                ));
            }
        }
        if rollback_errors.is_empty() {
            let previous = if moving && exists(&paths.legacy_launch_agent).unwrap_or(false) {
                Some((&paths.legacy_launch_agent, legacy::AGENT_LABEL))
            } else if exists(&paths.launch_agent).unwrap_or(false) {
                Some((&paths.launch_agent, AGENT_LABEL))
            } else {
                None
            };
            if let Some((plist, label)) = previous
                && let Err(restart_error) = bootstrap_agent(uid, plist, label)
            {
                rollback_errors.push(format!(
                    "could not restart the previous user service ({:?})",
                    restart_error.kind()
                ));
            }
        }
        cleanup_staged(&updates);
        if rollback_errors.is_empty() {
            return Err(error);
        }
        let note = rollback_errors.join("; ");
        eprintln!("infraternal: update rollback needs attention: {note}.");
        return Err(io::Error::new(
            error.kind(),
            format!("{error}; update rollback needs attention: {note}"),
        ));
    }
    for update in &updates {
        if update.had_destination
            && let Err(error) = remove_path(&update.backup)
        {
            eprintln!(
                "infraternal: old update copy {} remains after a successful restart ({:?}).",
                update.backup.display(),
                error.kind()
            );
        }
    }
    if network_state_moved {
        let _ = remove_path(&network_backup);
    }
    Ok(())
}

/// Restore the old path set after a failed user-mode activation.
fn restore_update_paths(updates: &mut [UpdatePath]) -> io::Result<()> {
    let mut first_error = None;
    for update in updates.iter_mut().rev() {
        if update.installed {
            match remove_path(&update.destination) {
                Ok(()) => update.installed = false,
                Err(error) => {
                    first_error.get_or_insert(error);
                    continue;
                }
            }
        }
        if update.had_destination {
            match fs::rename(&update.backup, &update.destination) {
                Ok(()) => update.had_destination = false,
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        if let Err(error) = remove_path(&update.staging) {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// Remove one path without following its final component.
fn remove_path(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Load one launchd property list and wait for the named agent to be running.
fn bootstrap_agent(uid: u32, plist: &Path, label: &str) -> io::Result<()> {
    launchctl_checked(&[
        "bootstrap".into(),
        format!("gui/{uid}").into(),
        plist.to_owned().into(),
    ])?;
    let deadline = Instant::now() + START_WAIT;
    while !agent_running_label(uid, label)? {
        if Instant::now() >= deadline {
            return Err(io::Error::other(
                "launchd did not report the infraternal agent as running",
            ));
        }
        // launchd exposes job readiness through polling.
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

/// Move the user-mode `LaunchAgent` from the old names to the new ones (#580).
///
/// The old agent is unloaded first, because two agents on one enrollment would fight over the
/// utun and the mesh ports. Then the new property list is written (it names the same binary,
/// enrollment and state, so the node keeps its identity and mesh key), the Local Network
/// answer from the old identity is forgotten so `up` reads the new one, and the new agent is
/// loaded and waited for. The old property list is deleted only once the new agent runs; if it
/// does not, the old agent is loaded again, so a failed move leaves a working Mac. Safe to
/// run again after an interruption, and when only some of the steps are needed.
fn migrate_agent(paths: &Paths, uid: u32) -> io::Result<()> {
    let steps = old_agent_steps(paths)?;
    let old_agent = !steps.is_empty();
    // Unload first; the property list is deleted only once the new agent runs.
    for step in steps
        .iter()
        .filter(|step| **step == legacy::Step::UnloadAgent)
    {
        apply_old_agent_step(paths, uid, *step)?;
    }
    let result = (|| {
        if !exists(&paths.launch_agent)? {
            let log = paths.logs.join("agent.log");
            let plist = macos_user_mode::agent_plist(
                &paths.binary.to_string_lossy(),
                &paths.data.to_string_lossy(),
                &paths.state.to_string_lossy(),
                &log.to_string_lossy(),
            );
            write_new(&paths.launch_agent, plist.as_bytes(), 0o644)?;
        }
        // A new identity gets its own Local Network question; the old answer is not it.
        let _ = fs::remove_file(paths.state.join(macos_local_network::STATE_FILE));
        stop_agent(uid)?;
        launchctl_checked(&[
            "bootstrap".into(),
            format!("gui/{uid}").into(),
            paths.launch_agent.clone().into(),
        ])?;
        let deadline = Instant::now() + START_WAIT;
        while !agent_running(uid)? {
            if Instant::now() >= deadline {
                return Err(io::Error::other(
                    "launchd did not report the infraternal agent as running after the move",
                ));
            }
            // sleep: launchd exposes job state only through polling.
            std::thread::sleep(Duration::from_millis(200));
        }
        Ok(())
    })();
    match result {
        Ok(()) => steps
            .iter()
            .filter(|step| **step == legacy::Step::RemoveAgentPlist)
            .try_for_each(|step| apply_old_agent_step(paths, uid, *step)),
        Err(error) => {
            // Put the old agent back so the Mac keeps its mesh; the new plist stays, and a
            // second `up` finishes the move.
            let _ = stop_agent(uid);
            if old_agent {
                let _ = launchctl_checked(&[
                    "bootstrap".into(),
                    format!("gui/{uid}").into(),
                    paths.legacy_launch_agent.clone().into(),
                ]);
            }
            Err(error)
        }
    }
}

/// What a person needs in order to approve this Mac: the server's page and the two
/// values to compare there. The link is a live approval capability, so whoever
/// presents it must show it only to the person at this Mac (#263).
struct ApprovalView<'a> {
    /// The first sixteen characters of the machine key, grouped as the page shows them.
    machine_key: &'a str,
    /// The code in the approval link.
    user_code: &'a str,
    /// The server page that approves this Mac after a passkey.
    link: &'a str,
    /// How long the server keeps this approval.
    lifetime: Duration,
}

/// The approval, enrollment and activation, all under the install's rollback.
///
/// With a join `link` (`up` at a terminal, #876) the link is shown on the controlling
/// terminal, the answer and the keeper's commit are awaited before the approval, and the
/// accepted roster is pinned right before the agent first starts. Without one (the app),
/// `present` shows the approval to the person (an event for the app); a refusal there stops
/// the join before anything is written. `approved` runs once the server accepted the
/// person's passkey, before enrollment.
async fn enroll_and_start(
    install: &mut Install,
    server: &url::Url,
    origin: &str,
    hostname: &str,
    executable: &Path,
    link: Option<Link>,
    progress_style: Option<infraternal_plugin_api::present::OutputStyle>,
    present: impl FnOnce(&ApprovalView<'_>) -> Result<(), Failure>,
    approved: impl FnOnce(),
    cancelled: &Cancellation,
) -> Result<(String, String), Failure> {
    let mut link = link;
    // A join link names the installation ID its key belongs to; the server records that one.
    let host_id = link.as_ref().map_or_else(uuid::Uuid::new_v4, Link::host_id);
    let join = JoinMode::User(install.uid);
    let approval = async {
        let (key_pkcs8, key_digest) = crate::remote::prepare_machine_join_key(origin)
            .await
            .map_err(|error| map_remote_failure(&error))?;
        let fingerprint = format!("SHA256:{}", STANDARD_NO_PAD.encode(key_digest));
        let short_key = machine_key_short(&fingerprint).ok_or(Failure::Failed)?;
        let body = match link.as_mut() {
            Some(link) => link.start_body(server, hostname, &fingerprint, join)?,
            None => machine_start_body(host_id, hostname, &fingerprint, join)?,
        };
        let approval = start_approval(server, &body).await?;
        // The link carries the join secret: only the controlling terminal sees it (§4).
        if let Some(link) = link.as_mut() {
            link.show(server, &approval.user_code)?;
        } else {
            let link = join_approval_link(server, &approval.user_code);
            present(&ApprovalView {
                machine_key: &short_key,
                user_code: &approval.user_code,
                link: &link,
                lifetime: approval.lifetime,
            })?;
        }
        let progress = progress_style.map(|style| {
            Progress::start(
                "Waiting for approval",
                style,
                infraternal_plugin_api::present::Tone::Attention,
            )
        });
        // The approver's answer, this Mac's possession proof and the keeper's commit come
        // first; the server approves the request only once the roster took this Mac.
        if let Some(link) = link.as_mut() {
            link.wait(server, &approval.poll_token, approval.lifetime)
                .await?;
        }
        let invitation = wait_for_approval(server, &approval, host_id, origin, join, None).await?;
        drop(progress);
        Ok::<_, Failure>((invitation, key_pkcs8, fingerprint, short_key))
    };
    let (mut invitation, key_pkcs8, fingerprint, short_key) = cancelled
        .during(approval)
        .await
        .map_err(|_| Failure::Failed)??;
    approved();
    let invitation_bytes =
        Zeroizing::new(serde_json::to_vec(&invitation.0).map_err(|_| Failure::Failed)?);
    invitation.wipe();
    install.directories().map_err(|error| {
        eprintln!("{error}");
        Failure::LocalState
    })?;
    let join_url = format!("{origin}/remote/join");
    cancelled
        .during(crate::remote::join_with_key(
            &join_url,
            &install.paths.data,
            &invitation_bytes,
            &key_pkcs8,
        ))
        .await
        .map_err(|_| Failure::Failed)?
        .map_err(|error| map_remote_failure(&error))?;
    // The key holder hands back the accepted roster to pin right before the agent first
    // starts, and takes it back if that start fails, before this install's rollback.
    let settle = match link {
        Some(link) => match link.served(crate::up_link_helper::INSTALL).await? {
            // The node's key goes to the user install's state folder (`Settle::with_mesh_state`).
            crate::up_link_helper::Served::Install(_, settle) => {
                Some(settle.with_mesh_state(&install.paths.state))
            }
            _ => return Err(Failure::Failed),
        },
        None => None,
    };
    let data = install.paths.data.clone();
    crate::up_link_helper::activate_settled(
        settle.as_ref(),
        &data,
        install,
        |install| install.activate(executable, host_id, cancelled),
        Install::quiesce,
        Install::hold,
    )
    .map_err(|error| {
        // `activate_settled` has already said why the agent and the keys stay.
        if !super::macos::service_still_running(&error)
            && !crate::up_link_helper::kept_for_next_up(&error)
        {
            eprintln!("{error}");
        }
        Failure::Partial
    })?;
    Ok((fingerprint, short_key))
}

/// Which step of a refresh stopped it.
#[derive(Debug)]
enum ChangeStop<E> {
    /// Staging the user files failed.
    Stage(io::Error),
    /// The administrator step did not happen.
    Elevate(E),
    /// Publishing the staged files failed; the previous ones were restored.
    Publish(io::Error),
}

/// Run a refresh in the one order that keeps the install whole: stage every user file,
/// then run the administrator step that replaces the root helper, then publish. A failure
/// before publishing leaves helper and agent on the same build; `discard` removes what was
/// staged when the administrator step does not happen.
async fn staged_change<S, E>(
    stage: impl FnOnce() -> io::Result<S>,
    elevate: impl AsyncFnOnce() -> Result<(), E>,
    publish: impl FnOnce(S) -> io::Result<()>,
    discard: impl FnOnce(S),
) -> Result<(), ChangeStop<E>> {
    let staged = stage().map_err(ChangeStop::Stage)?;
    if let Err(error) = elevate().await {
        discard(staged);
        return Err(ChangeStop::Elevate(error));
    }
    publish(staged).map_err(ChangeStop::Publish)
}

/// How a refresh gets the root mesh helper replaced.
enum HelperStep<'a> {
    /// The terminal's one `sudo` prompt.
    Sudo(&'a Path),
    /// The Mac app asks macOS for administrator approval and answers over our input.
    App(&'a mut app::Input),
}

/// Describe which user-mode installation remains when refresh is interrupted.
fn interrupted_refresh_message(finished: bool) -> &'static str {
    if finished {
        "The update finished and the user-mode installation remains installed."
    } else {
        "The existing user-mode installation was kept. Run infraternal up again to finish the update."
    }
}

/// A path this install published, identified without following a replacement symlink.
struct Created {
    /// The published name.
    path: PathBuf,
    /// The original device and inode.
    identity: (u64, u64),
}

/// One user-mode install in progress; dropped before commit, it undoes this run.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent lifecycle facts of one install, each read on its own by rollback"
)]
struct Install {
    /// Where the install goes.
    paths: Paths,
    /// The person's uid.
    uid: u32,
    /// Paths this run created, oldest first, removed newest first on rollback.
    created: Vec<Created>,
    /// A helper registered before sudo must remain available after a retry is cancelled.
    helper_existed: bool,
    /// Set once launchd was asked to load the `LaunchAgent`.
    agent_loaded: bool,
    /// Set once launchd reports the agent running; rollback is then skipped.
    committed: bool,
    /// Set when [`Install::quiesce`] could not show the agent stopped: rollback then changes
    /// nothing, so the agent's files and this device's keys stay for the next `up`.
    held: bool,
    /// Lines naming paths rollback deliberately left behind (for example a non-empty folder).
    left: Vec<String>,
}

impl Install {
    /// Start tracking before sudo can register the helper.
    fn new(paths: Paths, uid: u32, helper_existed: bool) -> Self {
        Self {
            paths,
            uid,
            created: Vec::new(),
            helper_existed,
            agent_loaded: false,
            committed: false,
            held: false,
            left: Vec::new(),
        }
    }

    /// After a failed activation, before a join's undo moves its key and identity back out of
    /// the folders the agent reads: stop the `LaunchAgent` this run loaded and prove launchd
    /// no longer has it (#901, user mode). A failure after the bootstrap can
    /// leave it running, and the undo must not move the identity or the key under it.
    /// Nothing to do when the agent was never loaded or the install committed.
    ///
    /// # Errors
    /// The system install's `ServiceStillRunning` when the stop failed or launchd still has
    /// the agent. The install is then held: its rollback changes nothing.
    fn quiesce(&mut self) -> io::Result<()> {
        if self.committed || !self.agent_loaded {
            return Ok(());
        }
        let uid = self.uid;
        super::macos::stop_job(|| stop_agent(uid), || agent_status(uid)).map_err(|error| {
            self.held = true;
            super::macos::still_running(error)
        })
    }

    /// Keep everything this install wrote for the next `up`: its rollback then changes
    /// nothing. `up_link_helper::activate_settled` calls this when the join's undo after a
    /// failed start refused to change anything (#801 L1, #876): the identity is still in the
    /// install's data folder and the key in its state folder, both of which the rollback
    /// would remove whole, following a mount inside them. The next `up` recovers the join
    /// first, and its own checks refuse the same folders until they are put right.
    fn hold(&mut self) {
        self.held = true;
    }

    /// Track the inode published by this run so rollback preserves a replacement.
    fn record(&mut self, path: PathBuf, metadata: &fs::Metadata) {
        self.created.push(Created {
            path,
            identity: (metadata.dev(), metadata.ino()),
        });
    }

    /// A same-account helper may be reused, but only this run's helper can be removed.
    fn rollback_helper(&self, remove: impl FnOnce(u32) -> io::Result<bool>) -> io::Result<bool> {
        if self.helper_existed {
            Ok(false)
        } else {
            remove(self.uid)
        }
    }

    /// Create one private directory, recording it if this run made it.
    fn directory(&mut self, path: &Path, mode: u32) -> io::Result<()> {
        match fs::DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => {
                self.record(path.to_owned(), &fs::symlink_metadata(path)?);
                fs::set_permissions(path, fs::Permissions::from_mode(mode))
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                let metadata = fs::symlink_metadata(path)?;
                if metadata.is_dir() && metadata.uid() == self.uid && metadata.mode() & 0o022 == 0 {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!("{} is not a private folder of this account", path.display()),
                    ))
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Create the install's folders. The base, enrollment and state are private (0700).
    fn directories(&mut self) -> io::Result<()> {
        let library = self
            .paths
            .logs
            .parent()
            .and_then(Path::parent)
            .ok_or(ErrorKind::InvalidInput)?
            .to_owned();
        let launch_agents = self
            .paths
            .launch_agent
            .parent()
            .ok_or(ErrorKind::InvalidInput)?
            .to_owned();
        let support = self
            .paths
            .base
            .parent()
            .ok_or(ErrorKind::InvalidInput)?
            .to_owned();
        let logs_parent = self
            .paths
            .logs
            .parent()
            .ok_or(ErrorKind::InvalidInput)?
            .to_owned();
        let bin = self
            .paths
            .binary
            .parent()
            .ok_or(ErrorKind::InvalidInput)?
            .to_owned();
        for (path, mode) in [
            (library, 0o700),
            (support, 0o700),
            (logs_parent, 0o700),
            (launch_agents, 0o755),
        ] {
            self.directory(&path, mode)?;
        }
        let base = self.paths.base.clone();
        let data = self.paths.data.clone();
        let state = self.paths.state.clone();
        let logs = self.paths.logs.clone();
        for (path, mode) in [
            (base, 0o700),
            (data, 0o700),
            (state, 0o700),
            (bin, 0o700),
            (logs, 0o700),
        ] {
            self.directory(&path, mode)?;
        }
        // Rollback owns a newly created socket directory. Its shared cache
        // parents can also serve a manually started infraternal agent.
        if infraternal_shim::runtime_dir::managed_macos_session_dir(&self.paths.state).is_some() {
            let (dir, created) =
                infraternal_shim::runtime_dir::create_session_dir(&self.paths.state)?;
            if created {
                let metadata = fs::symlink_metadata(&dir)?;
                self.record(dir, &metadata);
            }
        }
        Ok(())
    }

    /// Publish the binary, receipt and `LaunchAgent`, start it, and wait until launchd runs it.
    fn activate(
        &mut self,
        source: &Path,
        host: uuid::Uuid,
        cancelled: &Cancellation,
    ) -> io::Result<()> {
        cancelled.check()?;
        #[cfg(feature = "desktop")]
        let artifacts = super::macos::desktop_artifacts(source)?;
        let binary = self.paths.binary.clone();
        let mut input = fs::File::open(source)?;
        if !input.metadata()?.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "The running image is not a regular file. Run infraternal up from the downloaded binary.",
            ));
        }
        let staging =
            binary.with_file_name(format!(".infraternal-up-{}.pending", uuid::Uuid::new_v4()));
        let output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&staging)?;
        let staged = output.metadata()?;
        let published = super::macos::publish_binary(&mut input, output, &staging, &binary);
        let _ = fs::remove_file(&staging);
        published?;
        self.record(binary.clone(), &staged);
        #[cfg(feature = "desktop")]
        if let Some(artifacts) = &artifacts {
            super::macos::verify_signature(
                &binary,
                &infraternal_shim::code_identity::signed_by(&artifacts.signer),
            )?;
            self.desktop(artifacts)?;
        } else {
            eprintln!(
                "infraternal: app windows skipped; this infraternal build is not signed with a certificate."
            );
        }
        let receipt = self.paths.receipt();
        let saved = write_new(&receipt, format!("{}\n", host.simple()).as_bytes(), 0o600)?;
        self.record(receipt, &saved);
        let log = self.paths.logs.join("agent.log");
        let plist = macos_user_mode::agent_plist(
            &binary.to_string_lossy(),
            &self.paths.data.to_string_lossy(),
            &self.paths.state.to_string_lossy(),
            &log.to_string_lossy(),
        );
        let launch_agent = self.paths.launch_agent.clone();
        let saved = write_new(&launch_agent, plist.as_bytes(), 0o644)?;
        self.record(launch_agent.clone(), &saved);
        cancelled.check()?;
        self.agent_loaded = true;
        launchctl_checked(&[
            "bootstrap".into(),
            format!("gui/{}", self.uid).into(),
            launch_agent.into(),
        ])?;
        let deadline = Instant::now() + START_WAIT;
        loop {
            cancelled.check()?;
            if agent_running(self.uid)? {
                return cancelled.check();
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other(
                    "launchd did not report the infraternal agent as running",
                ));
            }
            // sleep: launchd exposes job state only through polling.
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    /// Whether the `LaunchAgent` plist at `self.paths.launch_agent` still matches `expected`
    /// `(dev, ino)` and holds the exact bytes, owner, mode and link count this run wrote (#1075).
    /// Linux systemd units use the shared ownership proof in `up_install.rs` and
    /// `up_set_aside.rs` (Linux-only); this `LaunchAgent` plist enforces the same bytes, owner,
    /// mode, link-count and identity rule here.
    fn own_launch_agent_plist(&self, expected: (u64, u64)) -> bool {
        use std::io::Read as _;
        let Ok(file) = fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
            .open(&self.paths.launch_agent)
        else {
            return false;
        };
        let Ok(opened) = file.metadata() else {
            return false;
        };
        if !opened.is_file()
            || (opened.dev(), opened.ino()) != expected
            || opened.uid() != self.uid
            || opened.mode() & 0o022 != 0
            || opened.nlink() != 1
            || opened.len() > 64 * 1024
        {
            return false;
        }
        let log = self.paths.logs.join("agent.log");
        let expected_plist = macos_user_mode::agent_plist(
            &self.paths.binary.to_string_lossy(),
            &self.paths.data.to_string_lossy(),
            &self.paths.state.to_string_lossy(),
            &log.to_string_lossy(),
        );
        let mut bytes = Vec::new();
        if file.take(64 * 1024 + 1).read_to_end(&mut bytes).is_err() {
            return false;
        }
        bytes == expected_plist.as_bytes()
    }

    /// Remove this run's paths newest first, leaving replacements in place.
    fn rollback_paths(&mut self) -> bool {
        let entries = std::mem::take(&mut self.created);
        let mut kept = Vec::new();
        let all_removed = entries.into_iter().rev().fold(true, |removed, created| {
            let path = created.path;
            let result = match fs::symlink_metadata(&path) {
                Ok(metadata) if (metadata.dev(), metadata.ino()) != created.identity => {
                    return false;
                }
                Ok(_)
                    if path == self.paths.launch_agent
                        && !self.own_launch_agent_plist(created.identity) =>
                {
                    return false;
                }
                Ok(metadata) if metadata.is_dir() => {
                    // The newly created agent directories own dynamically written state.
                    // Remove their parent only when empty so a replacement child survives.
                    #[cfg(feature = "desktop")]
                    let capture_app = path == self.paths.capture_app;
                    #[cfg(not(feature = "desktop"))]
                    let capture_app = false;
                    if [&self.paths.data, &self.paths.state, &self.paths.logs].contains(&&path)
                        || capture_app
                    {
                        fs::remove_dir_all(&path)
                    } else {
                        // A created folder may hold a foreign file rollback left in place; keep
                        // the non-empty folder rather than deleting the foreign file.
                        match fs::remove_dir(&path) {
                            Err(error) if error.kind() == ErrorKind::DirectoryNotEmpty => {
                                kept.push(format!(
                                    "Left {} because it contains other files.",
                                    path.display()
                                ));
                                Ok(())
                            }
                            result => result,
                        }
                    }
                }
                Ok(_) => fs::remove_file(&path),
                Err(error) if error.kind() == ErrorKind::NotFound => return removed,
                Err(error) => Err(error),
            };
            removed & result.is_ok()
        });
        self.left = kept;
        all_removed
    }

    /// Publish the helper and capture app beside the CLI as one signed release set.
    #[cfg(feature = "desktop")]
    fn desktop(&mut self, artifacts: &super::macos::DesktopArtifacts) -> io::Result<()> {
        use infraternal_shim::code_identity;

        let destination = self.paths.desktop_helper.clone();
        let staging =
            destination.with_file_name(format!(".infraternal-up-{}.pending", uuid::Uuid::new_v4()));
        let mut input = fs::File::open(&artifacts.helper)?;
        if !input.metadata()?.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "The desktop helper is not a regular file.",
            ));
        }
        let output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&staging)?;
        let published = super::macos::publish_binary(&mut input, output, &staging, &destination);
        let _ = fs::remove_file(&staging);
        published?;
        let metadata = fs::symlink_metadata(&destination)?;
        self.record(destination.clone(), &metadata);
        super::macos::verify_signature(
            &destination,
            &code_identity::requirement(super::macos::DESKTOP_HELPER, &artifacts.signer)?,
        )?;

        let app = self.paths.capture_app.clone();
        super::macos::copy_capture_app(
            &artifacts.app,
            &app,
            &code_identity::requirement("com.infraternal.desktop.helper", &artifacts.signer)?,
            false,
        )?;
        let metadata = fs::symlink_metadata(&app)?;
        self.record(app, &metadata);
        Ok(())
    }
}

impl Drop for Install {
    /// An install dropped before commit (error, panic) stops the agent, removes this run's
    /// paths newest first, and asks a newly installed helper to remove itself.
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if self.held {
            eprintln!(
                "The infraternal agent could not be shown stopped, so its installation and this device's keys were kept. Run infraternal up again; it checks them first."
            );
            return;
        }
        if self.agent_loaded && stop_agent(self.uid).is_err() {
            eprintln!(
                "Could not stop the infraternal agent. Its installation was kept so it can be removed from the server."
            );
            return;
        }
        let local_removed = self.rollback_paths();
        let helper_removed = self.rollback_helper(|uid| {
            if macos_helper::registered_uid()? != Some(uid) {
                return Ok(false);
            }
            remove_registered_helper()?;
            Ok::<_, io::Error>(true)
        });
        if helper_removed.is_ok() {
            for line in &self.left {
                eprintln!("{line}");
            }
        }
        match drop_summary(
            local_removed,
            helper_removed.as_ref().ok().copied(),
            self.helper_existed,
            !self.left.is_empty(),
        ) {
            Some(result) => eprintln!("{result}"),
            None if helper_removed.is_err() => {
                eprintln!(
                    "Cleanup could not be confirmed. Run infraternal up again to reuse the helper, or run sudo {} {} to remove it.",
                    macos_helper::installed_binary(),
                    macos_helper::REMOVE_ENTRY,
                );
            }
            None => {}
        }
    }
}

/// Summary line printed by [`Install`]'s `Drop` after any `Left <path>` lines (#1075).
///
/// Returns `None` when `helper_removed` is `Err` (the caller prints the helper cleanup
/// command) or when local paths were left behind and no helper was removed or kept.
fn drop_summary(
    local_removed: bool,
    helper_removed: Option<bool>,
    helper_existed: bool,
    has_left: bool,
) -> Option<&'static str> {
    match (local_removed, helper_removed) {
        (true, Some(true)) if has_left => Some("Removed the mesh helper this attempt installed."),
        (true, Some(true)) => {
            Some("Removed the unfinished user-mode installation and its mesh helper.")
        }
        (true, Some(false)) if helper_existed => {
            Some("Kept the existing mesh helper. Run infraternal up again to reuse it.")
        }
        (true, Some(false)) if has_left => None,
        (true, Some(false)) => Some("No user-mode installation was left by this attempt."),
        (false, Some(_)) => {
            Some("Some user-mode files remain. Remove the unfinished installation before retrying.")
        }
        (_, None) => None,
    }
}

/// Ask the verified helper to remove itself and wait for its deferred bootout.
fn remove_registered_helper() -> io::Result<()> {
    let label = if macos_helper::installed_binary() == legacy::HELPER_BINARY {
        legacy::HELPER_LABEL
    } else {
        macos_user_mode::HELPER_LABEL
    };
    macos_helper::request(&Request::Remove, None)?;
    let deadline = Instant::now() + START_WAIT;
    let label = format!("system/{label}");
    loop {
        let output = launchctl(&["print".into(), label.clone().into()])?;
        if !output.status.success() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other("launchd did not unload the mesh helper"));
        }
        // sleep: the helper replies before unloading its own job.
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Create a file without replacing an existing path and return its published inode.
fn write_new(path: &Path, contents: &[u8], mode: u32) -> io::Result<fs::Metadata> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = file.metadata()?;
    let result = file.write_all(contents).and_then(|()| file.sync_all());
    if result.is_err()
        && fs::symlink_metadata(path)
            .is_ok_and(|named| (named.dev(), named.ino()) == (metadata.dev(), metadata.ino()))
    {
        let _ = fs::remove_file(path);
    }
    result.map(|()| metadata)
}

/// Local rollback tests use disposable account homes and never write to launchd.
#[cfg(test)]
mod rollback_tests {
    /// Run the three steps with recording closures; `fail` names the step that fails.
    fn changes(fail: &str) -> (Vec<&'static str>, bool) {
        let log = std::cell::RefCell::new(Vec::new());
        let step = |name: &'static str| {
            log.borrow_mut().push(name);
            if name == fail {
                Err(io::Error::other(name))
            } else {
                Ok(())
            }
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let done = runtime.block_on(super::staged_change(
            || step("stage"),
            async || step("helper"),
            |()| step("publish"),
            |()| log.borrow_mut().push("discard"),
        ));
        (log.into_inner(), done.is_ok())
    }

    /// The root helper is replaced only after every user file is staged, so a staging
    /// failure leaves helper and agent on the same build (J1447 P1-1).
    #[test]
    fn a_refresh_stages_everything_before_it_touches_the_helper() {
        assert_eq!(changes(""), (vec!["stage", "helper", "publish"], true));
        assert_eq!(changes("stage"), (vec!["stage"], false));
        assert_eq!(
            changes("helper"),
            (vec!["stage", "helper", "discard"], false)
        );
    }

    use super::*;

    /// A private test home that is removed even if a rollback assertion fails.
    struct Home(PathBuf);

    impl Home {
        /// Allocate a disposable home without changing the running account's home.
        fn new() -> Self {
            let home = Self(
                nix::unistd::mkdtemp(env::temp_dir().join("infraternal-up-XXXXXX").as_path())
                    .unwrap(),
            );
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(home.0.join("Library/Caches"))
                .unwrap();
            home
        }
    }

    impl Drop for Home {
        /// Remove only this test's fixture.
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Cancellation can withdraw a newly registered helper but must keep a reused one.
    #[test]
    fn cancelled_install_preserves_a_helper_registered_before_sudo() {
        let fixture = Home::new();
        let uid = nix::unistd::geteuid().as_raw();
        let mut install = Install::new(Paths::from_home(fixture.0.clone()), uid, true);
        // The fixtures call the rollback decision directly and never register a real helper.
        install.committed = true;
        assert!(
            !install
                .rollback_helper(|_| panic!("helper was already installed"))
                .unwrap()
        );

        let mut fresh = Install::new(Paths::from_home(fixture.0.clone()), uid, false);
        fresh.committed = true;
        assert!(
            fresh
                .rollback_helper(|owner| {
                    assert_eq!(owner, uid);
                    Ok(true)
                })
                .unwrap()
        );
    }

    /// A foreign inode in the created base survives rollback, including an inode under it.
    #[test]
    fn rollback_preserves_replacement_paths_and_removes_its_own_state() {
        let fixture = Home::new();
        let uid = nix::unistd::geteuid().as_raw();
        let paths = Paths::from_home(fixture.0.clone());
        let state = paths.state.clone();
        let data = paths.data.clone();
        let receipt = paths.receipt();
        let mut install = Install::new(paths, uid, true);
        install.committed = true;
        install.directories().unwrap();
        fs::write(state.join("ours"), b"state from this install").unwrap();
        let saved = write_new(&receipt, b"provisional receipt", 0o600).unwrap();
        install.record(receipt.clone(), &saved);

        fs::rename(&data, fixture.0.join("old-agent")).unwrap();
        fs::create_dir(&data).unwrap();
        fs::write(data.join("keep"), b"replacement directory").unwrap();
        fs::rename(&receipt, fixture.0.join("old-receipt")).unwrap();
        std::os::unix::fs::symlink(data.join("keep"), &receipt).unwrap();
        assert!(!install.rollback_paths(), "replacement paths remain");

        assert!(!state.exists());
        assert_eq!(
            fs::read(data.join("keep")).unwrap(),
            b"replacement directory"
        );
        assert_eq!(fs::read_link(receipt).unwrap(), data.join("keep"));
    }

    /// A failed first start whose join undo refuses (#801 L1, #876), all the way through this
    /// install's drop: the identity the settle moved into the install's data folder holds a
    /// folder that reads as on another device (the join's test seam) when the start fails.
    /// The undo refuses, `activate_settled` holds the install ([`Install::hold`]), and its drop
    /// changes nothing: what the "mounted" folder holds, the identity, the mesh key in the
    /// state folder and the settle marker all stay for the next `up`. Without the hold, the
    /// rollback would remove the data and state folders whole.
    #[cfg(feature = "plugin-mesh")]
    #[test]
    fn a_refused_join_undo_holds_the_user_rollback_and_keeps_the_keys() {
        use crate::up_link_helper::tests as link;
        let home = Home::new();
        let uid = nix::unistd::geteuid().as_raw();
        let paths = Paths::from_home(home.0.clone());
        let (data, state) = (paths.data.clone(), paths.state.clone());
        let join = home.0.join("join");
        // The settle moves the key into this install's state folder, as `run_install` asks.
        let settle = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(link::settle_for_install(&join))
            .with_mesh_state(&state);
        // The helper was there before this run, so the drop never asks to remove one.
        let mut install = Install::new(paths, uid, true);
        install.directories().unwrap();
        let identity = data.join("node-identity");
        let mounted = identity.join("roster").join("mounted");
        let result = crate::up_link_helper::activate_settled(
            Some(&settle),
            &data,
            &mut install,
            |_| {
                fs::create_dir(&mounted).unwrap();
                fs::write(mounted.join("notes"), b"theirs").unwrap();
                link::mark_mounted(&mounted);
                Err(io::Error::other("the agent did not start"))
            },
            Install::quiesce,
            Install::hold,
        );
        let error = result.unwrap_err();
        assert!(crate::up_link_helper::kept_for_next_up(&error), "{error}");
        drop(install);
        link::clear_mounted();
        assert_eq!(fs::read(mounted.join("notes")).unwrap(), b"theirs");
        assert!(
            state
                .join(infraternal_plugin_mesh::macos_key::KEY_FILE)
                .is_file(),
            "the rollback took the key"
        );
        assert_eq!(
            infraternal_agent::node_identity::stored_installation(&data).unwrap(),
            Some(settle.installation())
        );
        assert!(link::still_marked(&join));
    }

    /// A failed first start that left a key-shaped entry in the identity's mesh folder, a link
    /// or a plain file, all the way through this install's drop (#876). The undo's checks
    /// refuse the link before anything moves. The plain file passes them (it is what the real
    /// key looks like): the undo moves the identity back, but the key cannot follow
    /// (`macos_key::return_join_key` replaces nothing), so it is still in the state folder.
    /// Either way `activate_settled` holds the install
    /// (`Settle::may_leave_keys_for_rollback`), and its drop keeps the state folder with the key, the entry as it was and the settle
    /// marker for the next `up`. Without the hold, the rollback would remove the state folder
    /// whole, and the key the roster names with it.
    #[cfg(feature = "plugin-mesh")]
    #[test]
    fn a_failed_join_undo_after_the_key_moved_holds_the_user_rollback() {
        use crate::up_link_helper::tests as link;
        use infraternal_plugin_mesh::macos_key::KEY_FILE;
        for linked in [true, false] {
            let home = Home::new();
            let uid = nix::unistd::geteuid().as_raw();
            let paths = Paths::from_home(home.0.clone());
            let (data, state) = (paths.data.clone(), paths.state.clone());
            let join = home.0.join("join");
            let settle = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(link::settle_for_install(&join))
                .with_mesh_state(&state);
            // The helper was there before this run, so the drop never asks to remove one.
            let mut install = Install::new(paths, uid, true);
            install.directories().unwrap();
            let elsewhere = home.0.join("elsewhere");
            fs::write(&elsewhere, b"not a key").unwrap();
            let result = crate::up_link_helper::activate_settled(
                Some(&settle),
                &data,
                &mut install,
                |_installer| {
                    let mesh = data.join("node-identity").join("mesh");
                    fs::DirBuilder::new().mode(0o700).create(&mesh).unwrap();
                    if linked {
                        std::os::unix::fs::symlink(&elsewhere, mesh.join(KEY_FILE)).unwrap();
                    } else {
                        write_new(&mesh.join(KEY_FILE), b"left by the start", 0o600).unwrap();
                    }
                    Err(io::Error::other("the agent did not start"))
                },
                Install::quiesce,
                Install::hold,
            );
            let error = result.unwrap_err();
            assert!(
                crate::up_link_helper::kept_for_next_up(&error),
                "linked {linked}: {error}"
            );
            drop(install);
            assert!(
                state.join(KEY_FILE).is_file(),
                "linked {linked}: the rollback took the key"
            );
            assert_eq!(
                fs::read(&elsewhere).unwrap(),
                b"not a key",
                "linked {linked}"
            );
            assert!(
                link::still_marked(&join),
                "linked {linked}: the marker went"
            );
        }
    }

    /// Remove an empty cache this run created and keep an earlier cache and durable reservations.
    #[test]
    fn rollback_keeps_existing_session_cache_and_reservations() {
        if nix::unistd::geteuid().is_root() {
            return;
        }
        for existing in [false, true] {
            let home = Home::new();
            let paths = Paths::from_home(home.0.clone());
            let cache = infraternal_shim::runtime_dir::managed_macos_session_dir(&paths.state)
                .expect("the fixture's long managed state uses the socket cache");
            let reservations = paths.state.join("infraternal-login-locks");
            let record =
                reservations.join(format!("{}-{}.terminal", "1".repeat(32), "2".repeat(32)));
            let earlier_socket = cache.join("earlier.sock");
            if existing {
                infraternal_shim::runtime_dir::create_session_dir(&paths.state).unwrap();
                fs::write(&earlier_socket, b"earlier socket state").unwrap();
                fs::create_dir_all(reservations).unwrap();
                fs::write(&record, b"earlier reservation").unwrap();
            }
            let mut install = Install::new(paths, nix::unistd::geteuid().as_raw(), true);
            install.committed = true;
            install.directories().unwrap();
            assert!(cache.is_dir());
            assert!(install.rollback_paths());
            if existing {
                assert_eq!(fs::read(earlier_socket).unwrap(), b"earlier socket state");
                assert_eq!(fs::read(record).unwrap(), b"earlier reservation");
            } else {
                assert!(!cache.exists());
            }
            assert!(cache.parent().unwrap().is_dir());
        }
    }

    /// Resuming a retired uninstall can clean old reservations but cannot claim a new cache.
    #[test]
    fn resumed_uninstall_keeps_replacement_session_cache() {
        let uid = nix::unistd::geteuid();
        if uid.is_root() {
            return;
        }
        let home = Home::new();
        let paths = Paths::from_home(home.0.clone());
        let (cache, _) = infraternal_shim::runtime_dir::create_session_dir(&paths.state).unwrap();
        let sentinel = cache.join("other.sock");
        fs::write(&sentinel, b"replacement socket state").unwrap();
        let host = uuid::Uuid::new_v4().simple().to_string();
        let retired = paths.removal_directory().join(&host);
        let locks = retired.join("state/infraternal-login-locks");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&locks)
            .unwrap();
        fs::write(
            locks.join(format!("{}-{}.terminal", "1".repeat(32), "2".repeat(32))),
            b"retired reservation",
        )
        .unwrap();

        uninstall(&paths, uid.as_raw(), &host, false).unwrap();

        assert!(!retired.exists());
        assert_eq!(fs::read(sentinel).unwrap(), b"replacement socket state");
    }

    /// A second `up` to another server names both servers and the two commands that switch.
    #[test]
    fn joining_another_server_names_both_and_how_to_switch() {
        let result = super::joined_elsewhere_result("https://a.example", "https://b.example");
        assert_eq!(result.state, super::CommandState::Refused);
        assert!(
            result.message.contains("https://a.example"),
            "{}",
            result.message
        );
        assert!(
            result.message.contains("https://b.example"),
            "{}",
            result.message
        );
        assert_eq!(
            result.next,
            vec![
                "infraternal uninstall --agent".to_owned(),
                "infraternal up https://b.example".to_owned()
            ]
        );
    }

    /// `up` refuses a different server than the installed enrollment's, and lets the same
    /// server, a fresh home and an unreadable identity through to the refresh path (#802).
    #[test]
    fn joined_elsewhere_compares_the_installed_enrollment() {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let fixture = Home::new();
        let paths = Paths::from_home(fixture.0.clone());
        assert!(super::joined_elsewhere(&paths, "https://b.example").is_none());
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&paths.data)
            .unwrap();
        let identity = json!({
            "host_id": uuid::Uuid::nil(),
            "execution_uid": nix::unistd::geteuid().as_raw(),
            "server_name": "a.example",
            "public_origin": "https://a.example",
            "ca_der": "",
            "certificate_der": "",
            "key_der": "not-a-real-key",
        });
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(paths.data.join("identity.json"))
            .unwrap()
            .write_all(identity.to_string().as_bytes())
            .unwrap();
        let refusal = super::joined_elsewhere(&paths, "https://b.example").expect("refused");
        assert_eq!(refusal.state, super::CommandState::Refused);
        assert_eq!(
            refusal.data,
            json!({"server": "https://b.example", "joined": "https://a.example"})
        );
        assert!(super::joined_elsewhere(&paths, "https://a.example").is_none());
        // Dotted against undotted, both ways: the typed server and the stored enrollment are
        // each read in the canonical form, so neither is taken for another server (#901).
        let dotted =
            crate::up::server_origin(&super::server_url("https://a.example.").unwrap()).unwrap();
        assert_eq!(dotted, "https://a.example");
        assert!(super::joined_elsewhere(&paths, &dotted).is_none());
        let stored = identity_with_origin(&identity, "https://a.example.");
        fs::write(paths.data.join("identity.json"), stored.to_string()).unwrap();
        assert!(super::joined_elsewhere(&paths, "https://a.example").is_none());
        assert!(super::joined_elsewhere(&paths, &dotted).is_none());
        fs::write(paths.data.join("identity.json"), b"{not json").unwrap();
        assert!(super::joined_elsewhere(&paths, "https://b.example").is_none());
    }

    /// `identity` with its public origin replaced by `origin`.
    fn identity_with_origin(identity: &serde_json::Value, origin: &str) -> serde_json::Value {
        let mut identity = identity.clone();
        identity["public_origin"] = json!(origin);
        identity
    }

    /// A refresh that finished before Ctrl-C must not ask the user to rerun it.
    #[test]
    fn interrupted_refresh_reports_whether_the_update_finished() {
        assert_eq!(
            interrupted_refresh_message(true),
            "The update finished and the user-mode installation remains installed."
        );
        assert!(interrupted_refresh_message(false).contains("Run infraternal up again"));
    }
}

/// Run `/bin/launchctl` with a clean environment.
fn launchctl(arguments: &[OsString]) -> io::Result<std::process::Output> {
    Command::new(LAUNCHCTL)
        .args(arguments)
        .process_group(0)
        .env_clear()
        .stdin(Stdio::null())
        .output()
}

/// Run `/bin/launchctl` and require success.
fn launchctl_checked(arguments: &[OsString]) -> io::Result<()> {
    let output = launchctl(arguments)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "launchctl {} failed: {}",
            arguments
                .first()
                .map_or_default(|argument| argument.to_string_lossy()),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

/// Whether launchd reports the user-mode agent running in `uid`'s session.
fn agent_running(uid: u32) -> io::Result<bool> {
    agent_running_label(uid, AGENT_LABEL)
}

/// Whether launchd reports `label` running in `uid`'s graphical session.
fn agent_running_label(uid: u32, label: &str) -> io::Result<bool> {
    let output = launchctl(&["print".into(), format!("gui/{uid}/{label}").into()])?;
    Ok(output.status.success()
        && String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line.trim() == "state = running"))
}

/// launchd's answer for the user-mode agent in `uid`'s graphical session
/// ([`agent_status_from`]).
///
/// # Errors
/// launchctl can't be run, or [`agent_status_from`]'s.
fn agent_status(uid: u32) -> io::Result<infraternal_plugin_mesh::macos_service::Status> {
    let output = launchctl(&["print".into(), format!("gui/{uid}/{AGENT_LABEL}").into()])?;
    agent_status_from(output.status.success(), &output.stdout, &output.stderr)
}

/// Read `launchctl print`'s answer for the agent: loaded when launchd printed it (`printed`),
/// running when it says so, with its process when it names one. Only launchd's "could not
/// find" reads as not loaded; any other failure is an error, never a stopped agent.
///
/// # Errors
/// launchctl failed for another reason.
fn agent_status_from(
    printed: bool,
    stdout: &[u8],
    stderr: &[u8],
) -> io::Result<infraternal_plugin_mesh::macos_service::Status> {
    if !printed {
        let absent = [stderr, stdout].into_iter().any(|text| {
            String::from_utf8_lossy(text)
                .to_ascii_lowercase()
                .contains("could not find")
        });
        if absent {
            return Ok(infraternal_plugin_mesh::macos_service::Status::default());
        }
        return Err(io::Error::other(
            "launchctl could not tell whether the infraternal agent is loaded",
        ));
    }
    let text = String::from_utf8_lossy(stdout);
    let field = |name: &str| {
        text.lines()
            .filter_map(|line| line.trim().strip_prefix(name))
            .find_map(|rest| rest.trim_start().strip_prefix('='))
            .map(str::trim)
    };
    Ok(infraternal_plugin_mesh::macos_service::Status {
        loaded: true,
        running: field("state") == Some("running"),
        pid: field("pid").and_then(|pid| pid.parse().ok()),
    })
}

/// Unload the user-mode agent; a job that is not loaded is already stopped.
fn stop_agent(uid: u32) -> io::Result<()> {
    stop_agent_label(uid, AGENT_LABEL)
}

/// Unload the agent job named `label` (the current or the pre-#580 one) from `uid`'s session.
fn stop_agent_label(uid: u32, label: &str) -> io::Result<()> {
    let output = launchctl(&["bootout".into(), format!("gui/{uid}/{label}").into()])?;
    let reason = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
    if output.status.success()
        || reason.contains("no such process")
        || reason.contains("could not find")
    {
        Ok(())
    } else {
        Err(io::Error::other(
            "launchctl could not stop the infraternal agent",
        ))
    }
}

/// The person's own old-name steps of [`legacy::plan`] for this account: what exists now.
fn old_agent_steps(paths: &Paths) -> io::Result<Vec<legacy::Step>> {
    Ok(legacy::plan(legacy::Found {
        agent_plist: exists(&paths.legacy_launch_agent)?,
        ..legacy::Found::default()
    }))
}

/// Carry out one person-level step of [`legacy::plan`]: unload the old `LaunchAgent`, or delete
/// its property list. Root steps belong to the helper's install and are skipped here.
fn apply_old_agent_step(paths: &Paths, uid: u32, step: legacy::Step) -> io::Result<()> {
    match step {
        legacy::Step::UnloadAgent => stop_agent_label(uid, legacy::AGENT_LABEL),
        legacy::Step::RemoveAgentPlist => match fs::remove_file(&paths.legacy_launch_agent) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        },
        _ => Ok(()),
    }
}

/// Remove this person's user-mode install when run as `--bootstrap-uninstall <host>`, or as
/// the server-requested [`macos_user_mode::USER_REMOVE_HANDOFF`] child.
///
/// The handoff child is what the agent starts, in its own process group, when the server asks
/// it to uninstall (J1087): it first waits for the one armed byte the agent writes after its
/// reply went out, so a dropped reply removes nothing, then removes the install exactly like
/// the person's own command (which also stops the agent that started it).
///
/// Returns `None` for any other command, for root (root mode has its own removal), and when
/// this account has no user-mode receipt, so the existing removal paths keep their meaning.
#[must_use]
pub(crate) fn uninstall_if_requested() -> Option<ExitCode> {
    let arguments: Vec<OsString> = env::args_os().skip(1).collect();
    let handoff = arguments
        .first()
        .is_some_and(|first| first == macos_user_mode::USER_REMOVE_HANDOFF);
    if arguments.len() != 2 || !(handoff || arguments[0] == "--bootstrap-uninstall") {
        return None;
    }
    let uid = nix::unistd::Uid::current().as_raw();
    if uid == 0 || nix::unistd::Uid::effective().is_root() {
        return None;
    }
    let paths = Paths::for_uid(uid).ok()?;
    if !exists(&paths.receipt()).unwrap_or(false) {
        return None;
    }
    let host = arguments[1].to_str()?;
    if handoff {
        let mut armed = [0_u8];
        if io::stdin().read_exact(&mut armed).is_err() || armed != [1] {
            return Some(ExitCode::FAILURE);
        }
    }
    Some(match uninstall(&paths, uid, host, false) {
        Ok(left) => {
            for line in left {
                eprintln!("{line}");
            }
            println!(
                "infraternal: user mode removed; the mesh route, DNS entry and helper are gone."
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("infraternal: user mode could not be removed completely: {error}");
            ExitCode::FAILURE
        }
    })
}

/// The user install's validated host, files and optional mesh helper.
pub(crate) struct UninstallReview {
    /// Host ID from the private receipt.
    pub host: String,
    /// Install root containing the binary, enrollment and runtime state.
    pub base: PathBuf,
    /// Directory with the saved enrollment.
    pub data: PathBuf,
    /// Existing files and directories removed by the user-mode cleanup.
    pub paths: Vec<PathBuf>,
    /// Whether the helper serves this account.
    pub helper: bool,
    /// Existing logs that could not safely be attributed to this account.
    pub foreign_logs: Option<PathBuf>,
    /// A renamed installation has already stopped and released its shared paths.
    pub retired: Option<PathBuf>,
    /// Unmarked shell configuration line that may still point at this install.
    pub path_line: Option<String>,
}

/// Discover the user job from the same `LaunchAgent` paths as status.
pub(crate) fn review_uninstall(uid: u32) -> io::Result<UninstallReview> {
    let paths = Paths::for_uid(uid)?;
    let path_line = paths
        .binary
        .parent()
        .and_then(|directory| login_shell(uid).path_line(directory).ok());
    let host = match read_uninstall_receipt(&paths, uid) {
        Ok(host) => host,
        Err(error) if error.kind() == ErrorKind::NotFound && !exists(&paths.base)? => {
            let (host, retired) = review_retired_user(&paths, uid)?;
            return Ok(UninstallReview {
                host,
                base: paths.base.clone(),
                data: paths.data.clone(),
                paths: vec![retired.clone()],
                helper: false,
                foreign_logs: None,
                retired: Some(retired),
                path_line,
            });
        }
        Err(error) => return Err(error),
    };
    let mut targets = checked_uninstall_paths(&paths, uid)?;
    let helper = macos_helper::registration_for_current_user()?;
    targets.extend(command_links(&paths));
    targets.push(paths.base.clone());
    targets.extend(infraternal_shim::runtime_dir::review_managed_macos_session_dir(&paths.state)?);
    let foreign_logs = match checked_logs(&paths.logs, uid) {
        Ok(true) => {
            targets.push(paths.logs.clone());
            None
        }
        Ok(false) => None,
        Err(error) if error.kind() == ErrorKind::PermissionDenied => Some(paths.logs.clone()),
        Err(error) => return Err(error),
    };
    Ok(UninstallReview {
        host,
        base: paths.base.clone(),
        data: paths.data.clone(),
        paths: targets,
        helper,
        foreign_logs,
        retired: None,
        path_line,
    })
}

/// Find the one protected host directory published by the final atomic rename.
fn review_retired_user(paths: &Paths, uid: u32) -> io::Result<(String, PathBuf)> {
    let directory = paths.removal_directory();
    if !checked_logs(&directory, uid)? {
        return Err(ErrorKind::NotFound.into());
    }
    let mut found = None;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(name) = name
            .to_str()
            .filter(|name| macos_user_mode::receipt_names_host(&format!("{name}\n"), name))
        {
            let metadata = fs::symlink_metadata(entry.path())?;
            if found.is_some()
                || !metadata.is_dir()
                || metadata.uid() != uid
                || metadata.mode() & 0o077 != 0
            {
                return Err(ErrorKind::PermissionDenied.into());
            }
            found = Some((name.to_owned(), entry.path()));
        }
    }
    found.ok_or_else(|| ErrorKind::NotFound.into())
}

/// The private log directory and its ancestors from the password-database home
/// must all be real directories under the same account.
fn checked_logs(logs: &Path, uid: u32) -> io::Result<bool> {
    let mut chain = logs.ancestors().take(4).collect::<Vec<_>>();
    if chain.len() != 4 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    while let Some(path) = chain.pop() {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        if !metadata.is_dir()
            || metadata.uid() != uid
            || metadata.mode() & if path == logs { 0o077 } else { 0o022 } != 0
        {
            return Err(ErrorKind::PermissionDenied.into());
        }
    }
    Ok(true)
}

/// Read the receipt only from a private, real directory owned by the caller.
fn read_uninstall_receipt(paths: &Paths, uid: u32) -> io::Result<String> {
    let base = fs::symlink_metadata(&paths.base)?;
    if !base.is_dir() || base.uid() != uid || base.mode() & 0o077 != 0 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let receipt = paths.receipt();
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(receipt)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let mut text = String::new();
    file.take(64).read_to_string(&mut text)?;
    let host = text.trim_end();
    if !macos_user_mode::receipt_names_host(&text, host) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    Ok(host.to_owned())
}

/// Accept only installer launch arguments for this account's base and binary.
fn checked_uninstall_paths(paths: &Paths, uid: u32) -> io::Result<Vec<PathBuf>> {
    let mut plists = Vec::new();
    for path in [&paths.launch_agent, &paths.legacy_launch_agent] {
        if !exists(path)? {
            continue;
        }
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o022 != 0 {
            return Err(ErrorKind::PermissionDenied.into());
        }
        let output = Command::new("/usr/bin/plutil")
            .args(["-extract", "ProgramArguments", "json", "-o", "-", "--"])
            .arg(path)
            .env_clear()
            .output()?;
        let expected = [
            paths.binary.as_os_str(),
            "agent".as_ref(),
            "run".as_ref(),
            "--data".as_ref(),
            paths.data.as_os_str(),
            "--state".as_ref(),
            paths.state.as_os_str(),
        ];
        let words =
            serde_json::from_slice::<Vec<String>>(&output.stdout).map_err(io::Error::other)?;
        if !output.status.success() || !words.iter().map(std::ffi::OsStr::new).eq(expected) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        plists.push(path.clone());
    }
    Ok(plists)
}

/// Remove the reviewed user install as its owner, with an optional enrollment backup.
pub(crate) fn remove_user_install(
    uid: u32,
    host: &str,
    keep_state: bool,
) -> io::Result<Vec<String>> {
    uninstall(&Paths::for_uid(uid)?, uid, host, keep_state)
}

/// Stop the agent, remove the helper's resolver files and registration, then this person's files.
fn uninstall(paths: &Paths, uid: u32, host: &str, keep_state: bool) -> io::Result<Vec<String>> {
    let _lock = paths.lock()?;
    if !exists(&paths.base)? {
        let (recorded, retired) = review_retired_user(paths, uid)?;
        if recorded != host {
            return Err(ErrorKind::PermissionDenied.into());
        }
        // Publishing the retired directory follows durable cache cleanup and
        // helper removal. A retry owns only that directory and its reservations.
        return delete_retired_user(&retired, &paths.removal_directory());
    }
    if read_uninstall_receipt(paths, uid)? != host {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "this install belongs to another host",
        ));
    }
    checked_uninstall_paths(paths, uid)?;
    let backup =
        keep_state.then(|| infraternal_plugin_api::uninstall_state::destination(&paths.base, host));
    if let Some(path) = &backup {
        infraternal_plugin_api::uninstall_state::check_destination(&paths.data, path, uid)?;
    }
    stop_agent(uid)?;
    // The old-name agent, if this Mac still has it: unload only; its file goes below.
    let old_steps = old_agent_steps(paths)?;
    for step in old_steps
        .iter()
        .filter(|step| **step == legacy::Step::UnloadAgent)
    {
        apply_old_agent_step(paths, uid, *step)?;
    }
    // Keep the removal receipt if the helper remains, so a second run can finish cleanup.
    // An unreadable registration is never read as "no helper" (J1087).
    let helper = match macos_helper::registration_for_current_user() {
        Ok(true) => remove_registered_helper(),
        Ok(false) => Ok(()),
        Err(error) => Err(io::Error::new(
            error.kind(),
            format!(
                "the mesh helper registration could not be read ({error}); run sudo {} {} to remove the helper",
                macos_helper::installed_binary(),
                macos_helper::REMOVE_ENTRY
            ),
        )),
    };
    helper?;
    if let Some(path) = &backup {
        infraternal_plugin_api::uninstall_state::preserve(&paths.data, path, uid)?;
    }
    for plist in [&paths.launch_agent, &paths.legacy_launch_agent] {
        match fs::remove_file(plist) {
            Ok(()) => fs::File::open(plist.parent().ok_or(ErrorKind::InvalidInput)?)?.sync_all()?,
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    infraternal_shim::runtime_dir::remove_managed_macos_session_dir(&paths.state)?;
    // The PATH link `up` may have placed in `~/.local/bin` or a sibling; only a link that
    // still points at this install's binary is removed.
    for link in command_links(paths) {
        shell_path::remove_command_link(&link, &paths.binary)?;
    }
    let mut left = Vec::new();
    match checked_logs(&paths.logs, uid) {
        Ok(true) => {
            fs::remove_dir_all(&paths.logs)?;
            fs::File::open(paths.logs.parent().ok_or(ErrorKind::InvalidInput)?)?.sync_all()?;
        }
        Ok(false) => {}
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            left.push(format!(
                "Left {} because infraternal could not verify its ownership.",
                paths.logs.display()
            ));
        }
        Err(error) => return Err(error),
    }
    // Move the full install (including state/infraternal-login-locks and its terminal
    // reservations) after releasing the socket cache. A retry can find the renamed
    // directory by host even if the receipt has already been removed.
    let directory = paths.removal_directory();
    match fs::DirBuilder::new().mode(0o700).create(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let retired = directory.join(host);
    if !checked_logs(&directory, uid)? || exists(&retired)? {
        return Err(ErrorKind::PermissionDenied.into());
    }
    fs::rename(&paths.base, &retired)?;
    fs::File::open(&directory)?.sync_all()?;
    fs::File::open(paths.base.parent().ok_or(ErrorKind::InvalidInput)?)?.sync_all()?;
    left.extend(delete_retired_user(&retired, &directory)?);
    Ok(left)
}

/// After unlinking shared paths, all remaining deletions stay inside the renamed directory.
fn delete_retired_user(retired: &Path, directory: &Path) -> io::Result<Vec<String>> {
    fs::remove_dir_all(retired)?;
    match fs::remove_dir(directory) {
        Ok(()) => Ok(Vec::new()),
        Err(error) if error.kind() == ErrorKind::DirectoryNotEmpty => Ok(vec![
            "Left other files in the user removal directory.".into(),
        ]),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod uninstall_tests {
    //! Validate the same private receipt and `LaunchAgent` arguments used for removal.
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// An owned log directory below a replaced parent never grants removal authority.
    #[test]
    fn uninstall_logs_refuse_a_symlinked_ancestor() {
        let root = env::temp_dir().join(format!("iu-{}", uuid::Uuid::new_v4().simple()));
        let home = root.join("home");
        let directory = root.join("foreign/infraternal");
        fs::create_dir_all(&directory).unwrap();
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(home.join("Library"))
            .unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = fs::metadata(&home).unwrap().uid();
        std::os::unix::fs::symlink(root.join("foreign"), home.join("Library/Logs")).unwrap();
        assert_eq!(
            checked_logs(&home.join("Library/Logs/infraternal"), uid)
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert!(directory.is_dir());
        fs::remove_dir_all(root).unwrap();
    }

    /// A user install is selected by its receipt and exact service paths. A foreign plist is refused.
    #[test]
    fn review_only_accepts_this_accounts_launch_agent() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let root = env::temp_dir().join(format!("infraternal-uninstall-{}", uuid::Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let paths = Paths {
            home: root.clone(),
            base: root.clone(),
            binary: root.join("bin/infraternal"),
            #[cfg(feature = "desktop")]
            desktop_helper: root.join("bin/infraternal-desktop-helper"),
            #[cfg(feature = "desktop")]
            capture_app: root.join("bin/InfraternalCaptureHelper.app"),
            data: root.join("agent"),
            state: root.join("state"),
            logs: root.join("logs"),
            launch_agent: root.join("current.plist"),
            legacy_launch_agent: root.join("legacy.plist"),
        };
        let host = uuid::Uuid::new_v4().simple().to_string();
        write_new(&paths.receipt(), format!("{host}\n").as_bytes(), 0o600).unwrap();
        assert_eq!(read_uninstall_receipt(&paths, uid).unwrap(), host);
        let plist = macos_user_mode::agent_plist(
            &paths.binary.to_string_lossy(),
            &paths.data.to_string_lossy(),
            &paths.state.to_string_lossy(),
            &paths.logs.join("agent.log").to_string_lossy(),
        );
        write_new(&paths.launch_agent, plist.as_bytes(), 0o644).unwrap();
        assert_eq!(
            checked_uninstall_paths(&paths, uid).unwrap().as_slice(),
            std::slice::from_ref(&paths.launch_agent)
        );
        fs::remove_file(&paths.launch_agent).unwrap();
        assert_eq!(
            checked_uninstall_paths(&paths, uid).unwrap(),
            Vec::<PathBuf>::new()
        );
        assert_eq!(read_uninstall_receipt(&paths, uid).unwrap(), host);
        write_new(&paths.launch_agent, plist.as_bytes(), 0o644).unwrap();
        let foreign = plist.replace("<string>agent</string>", "<string>server</string>");
        write_new(&paths.legacy_launch_agent, foreign.as_bytes(), 0o644).unwrap();
        assert!(checked_uninstall_paths(&paths, uid).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}

/// `launchctl print`'s answer as the failed start's stop check reads it (#876, #901):
/// only a printed job or launchd's own "could not find" is an answer.
#[cfg(test)]
mod agent_status_tests {
    use super::agent_status_from;

    /// A printed agent is loaded whatever its state; its state and process are read.
    #[test]
    fn a_printed_agent_is_loaded() {
        let status = agent_status_from(
            true,
            b"gui/501/org.example = {\n\tstate = running\n\tpid = 4242\n}\n",
            b"",
        )
        .unwrap();
        assert!(status.loaded && status.running);
        assert_eq!(status.pid, Some(4242));
        let status = agent_status_from(
            true,
            b"gui/501/org.example = {\n\tstate = waiting\n}\n",
            b"",
        )
        .unwrap();
        assert!(status.loaded && !status.running);
        assert_eq!(status.pid, None);
    }

    /// launchd's "could not find" is the only failure that reads as no agent; any other is
    /// an error, never a stopped agent.
    #[test]
    fn only_could_not_find_reads_as_not_loaded() {
        let status = agent_status_from(
            false,
            b"",
            b"Could not find service \"org.example\" in domain for user gui: 501\n",
        )
        .unwrap();
        assert!(!status.loaded && !status.running && status.pid.is_none());
        assert!(agent_status_from(false, b"", b"Operation not permitted\n").is_err());
        assert!(agent_status_from(false, b"", b"").is_err());
    }

    /// Keeping a non-empty created folder records the `Left <path>` line so `Drop` does not
    /// print a contradictory removal summary (#1075).
    #[test]
    fn rollback_paths_records_non_empty_folder_in_left() {
        let dir = std::env::temp_dir().join(format!("mu-left-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let folder = dir.join("extra");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("keep.txt"), b"foreign").unwrap();
        let meta = std::fs::symlink_metadata(&folder).unwrap();
        let mut install = super::Install::new(super::Paths::from_home(dir.clone()), 501, false);
        install.record(folder.clone(), &meta);

        assert!(install.rollback_paths());
        assert!(folder.is_dir());
        assert_eq!(
            install.left,
            vec![format!(
                "Left {} because it contains other files.",
                folder.display()
            )]
        );
        install.committed = true;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// When a folder was kept and this attempt's helper was removed, `Drop` says only that
    /// the mesh helper was removed rather than claiming the whole install was removed (#1075).
    #[test]
    fn drop_summary_reports_only_helper_removal_when_a_folder_was_kept() {
        assert_eq!(
            super::drop_summary(true, Some(true), false, true),
            Some("Removed the mesh helper this attempt installed.")
        );
        assert_eq!(
            super::drop_summary(true, Some(true), false, false),
            Some("Removed the unfinished user-mode installation and its mesh helper.")
        );
        assert_eq!(super::drop_summary(true, Some(false), false, true), None);
        assert_eq!(
            super::drop_summary(true, Some(false), true, true),
            Some("Kept the existing mesh helper. Run infraternal up again to reuse it.")
        );
    }
}
