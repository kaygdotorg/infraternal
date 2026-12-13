//! The macOS app's side of the user-mode install (D238, #580).
//!
//! The app ships this binary inside its bundle and drives it with
//! `infraternal __app <verb>`. A run prints JSON lines on standard output, one event
//! per line, so the app needs no terminal. Every verb uses the same user-mode paths,
//! receipt, lock and rollback as `infraternal up`, so the app and the command line
//! share one host record and one enrollment.
//!
//! | Verb | What it does |
//! |---|---|
//! | `status` | reads the install, the agent and the mesh |
//! | `build` | says which build this command is, so two builds can be ordered |
//! | `check <server>` | validates an address and reads the server's health |
//! | `join <server> <name>` | asks for approval, enrolls and starts this Mac |
//! | `repair` | brings the install to this build and restarts the agent |
//! | `cleanup` | removes a helper left behind by an abandoned setup |
//! | `permissions` | asks the installed capture app which desktop grants it has |
//! | `request <name>` | shows macOS's prompt for one of those grants |
//!
//! These verbs never call `sudo`. When the mesh helper is missing or old, `join` and
//! `repair` first pass every other check, then print `helper_needed`; the app asks macOS
//! for administrator approval, runs the helper's install entry and writes `ready`.
//!
//! Removal is the ordinary `infraternal uninstall --yes --json`.
//!
//! A join or repair stops, and rolls back, when its standard input closes, so quitting
//! or crashing the app cancels it. The approval link is a live capability for ten minutes: it goes only to
//! the app over this pipe, never into arguments, a file or a log (#263).

use super::super::{Cancellation, Failure, check_server, server_url, termination};
#[cfg(feature = "desktop")]
use super::desktop_matches;
use super::{
    HelperStep, Install, Paths, ROOT_MODE_PLISTS, agent_matches, agent_running, bootstrap_agent,
    checked_uninstall_paths, enroll_and_start, exists, helper_matches, launchctl,
    launchctl_checked, preflight, read_uninstall_receipt, refresh_existing,
    remove_registered_helper, review_retired_user,
};
use crate::app_report::{self, Build};
use infraternal_plugin_mesh::{
    macos_helper,
    macos_local_network::{self, LocalNetwork},
    macos_service::MACHINE_BASE,
    macos_user_mode::{self, AGENT_LABEL},
};
use nix::sys::signal::{Signal, kill};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    env,
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::{Command, ExitCode, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

/// The hidden first argument that selects the app's entries.
const ENTRY: &str = "__app";
/// How long one local question to the running agent may take.
const AGENT_WAIT: Duration = Duration::from_secs(5);
/// How long an installed command may take to say which build it is.
const BUILD_WAIT: Duration = Duration::from_secs(5);
/// The longest build answer read.
const BUILD_BYTES: u64 = 1024;
/// How long `repair` waits for launchd to report the restarted agent running.
const RESTART_WAIT: Duration = Duration::from_secs(15);
/// The most `mesh.peers` pages one status reads; each page holds many peers.
const PEER_PAGES: usize = 64;
/// The largest saved enrollment file `status` reads.
const ENROLMENT_BYTES: u64 = 64 * 1024;

/// Why a verb stopped: a stable code the app turns into words, and, for a local
/// conflict, the sentence that names what is in the way. Neither carries a secret.
struct Stop {
    /// The stable code in the `failed` event.
    code: &'static str,
    /// A local fact worth showing, such as a path in the way.
    detail: Option<String>,
}

impl Stop {
    /// A stop that the code alone explains.
    const fn new(code: &'static str) -> Self {
        Self { code, detail: None }
    }

    /// A stop with the local fact that caused it.
    fn because(code: &'static str, detail: impl std::fmt::Display) -> Self {
        Self {
            code,
            detail: Some(detail.to_string()),
        }
    }
}

impl From<Failure> for Stop {
    /// Keep the join's own failure kinds, as stable words.
    fn from(failure: Failure) -> Self {
        Self::new(match failure {
            Failure::InvalidServer => "invalid_server",
            Failure::Permission => "refused",
            Failure::Expired => "expired",
            // The app has always shown an untrusted certificate as "unreachable".
            Failure::Unreachable | Failure::Certificate => "unreachable",
            Failure::NotInfraternal => "not_infraternal",
            Failure::Partial => "partial",
            Failure::Unsupported => "unsupported",
            Failure::Throttled => "throttled",
            Failure::LocalState => "local_state",
            Failure::InstallConflict => "conflict",
            Failure::SudoUnavailable | Failure::SudoDenied => "helper_required",
            _ => "failed",
        })
    }
}

/// Whether the app may join this Mac itself. It may not yet: every join is a join link, the
/// link may be shown only on a controlling terminal (join-link §4), and how the app shows one
/// waits on the owner (#876 Q3). While this is `false`, `join` answers `terminal_join` and
/// the app tells the person to run `infraternal up` in Terminal. The rest of the app's join is
/// kept, unchanged, for the answer.
const APP_SHOWS_JOIN_LINKS: bool = false;

/// Run an app verb when the binary was started with [`ENTRY`]; `None` means a
/// normal command. The exit status is zero unless the last event is `failed`.
#[must_use]
pub(crate) fn run_if_requested() -> Option<ExitCode> {
    let mut arguments = env::args_os().skip(1);
    if arguments.next()? != ENTRY {
        return None;
    }
    let arguments: Vec<OsString> = arguments.collect();
    let outcome = termination::scope(|cancelled| async move {
        let outcome = dispatch(&arguments, &cancelled).await;
        match outcome {
            Err(_) if cancelled.received().is_some() => Err(Stop::new("cancelled")),
            outcome => outcome,
        }
    })
    .unwrap_or_else(|error| Err(Stop::because("failed", error)));
    let (line, code) = match outcome {
        Ok(line) => (line, ExitCode::SUCCESS),
        Err(stop) => (
            json!({"event": "failed", "code": stop.code, "detail": stop.detail}),
            ExitCode::FAILURE,
        ),
    };
    Some(if emit_event(&line).is_ok() {
        code
    } else {
        ExitCode::FAILURE
    })
}

/// Write one event line and flush it, so the app sees it at once.
fn emit_event(event: &Value) -> io::Result<()> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, event)?;
    output.write_all(b"\n")?;
    output.flush()
}

/// Check the account, then run the verb the arguments name.
async fn dispatch(arguments: &[OsString], cancelled: &Cancellation) -> Result<Value, Stop> {
    let uid = nix::unistd::Uid::current().as_raw();
    if uid == 0 || nix::unistd::Uid::effective().is_root() {
        return Err(Stop::new("root"));
    }
    let words = arguments
        .iter()
        .map(|argument| argument.to_str())
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| Stop::new("usage"))?;
    let mut input = words
        .first()
        .is_some_and(|verb| stops_with_input(verb))
        .then(watch_input);
    match (&words[..], input.as_mut()) {
        (["status"], _) => status(uid).await,
        (["build"], _) => {
            let build = own_build();
            Ok(json!({"event": "build", "version": build.version, "built": build.built}))
        }
        (["check", server], _) => check(server).await,
        (["join", server, name], Some(input)) => join(server, name, uid, input, cancelled).await,
        (["repair"], Some(input)) => repair(uid, input, cancelled).await,
        (["cleanup"], _) => cleanup(uid),
        (["permissions"], _) => permissions(uid, None),
        (["request", permission], _) => permissions(uid, Some(permission)),
        _ => Err(Stop::new("usage")),
    }
}

/// Whether a verb stops, and rolls back, when the app closes its input.
fn stops_with_input(verb: &str) -> bool {
    matches!(verb, "join" | "repair")
}

/// The lines the app writes while a join or repair runs.
pub(super) struct Input(tokio::sync::mpsc::Receiver<String>);

/// The longest line the app writes; its answers are single words.
const LINE_BYTES: usize = 32;

/// Read the app's lines, and stop this process through the ordinary termination path once
/// the app closes our input. The app holds the pipe open for as long as it wants the work.
fn watch_input() -> Input {
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    std::thread::spawn(move || {
        let mut input = io::stdin().lock();
        let mut line = Vec::with_capacity(LINE_BYTES);
        let mut bytes = [0_u8; 64];
        loop {
            let read = match input.read(&mut bytes) {
                Ok(0) => break,
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            for &byte in &bytes[..read] {
                if byte != b'\n' {
                    // An overlong line stays overlong, so it matches no answer.
                    if line.len() < LINE_BYTES {
                        line.push(byte);
                    }
                    continue;
                }
                // A receiver that is gone belongs to a verb that already finished.
                let _ = sender.try_send(String::from_utf8_lossy(&line).into_owned());
                line.clear();
            }
        }
        // Delivering to ourselves cannot fail in a way we could act on.
        let _ = kill(nix::unistd::Pid::this(), Signal::SIGTERM);
    });
    Input(receiver)
}

/// Ask the app to run the administrator step, unless the helper is already this build.
///
/// Callers have passed every check and hold the account's install lock, so nothing is
/// changed as root for a run that could not go on.
pub(super) async fn helper_from_app(
    input: &mut Input,
    executable: &Path,
    uid: u32,
    cancelled: &Cancellation,
) -> Result<(), Failure> {
    let state = || helper_state(executable, uid).map_err(|_| Failure::LocalState);
    match state()? {
        "current" => return Ok(()),
        "other_account" | "newer" => return Err(Failure::InstallConflict),
        _ => {}
    }
    emit_event(&json!({"event": "helper_needed"})).map_err(|_| Failure::Runtime)?;
    let answer = cancelled
        .during(input.0.recv())
        .await
        .map_err(|_| Failure::Failed)?;
    if answer.as_deref() != Some("ready") || state()? != "current" {
        return Err(Failure::SudoDenied);
    }
    Ok(())
}

/// This binary, the one the app bundles.
fn own_executable() -> Result<std::path::PathBuf, Stop> {
    env::current_exe().map_err(|error| Stop::because("local_state", error))
}

/// What kind of installation this account or Mac has:
///
/// - `system`: the machine-wide root service, which the app does not manage;
/// - `user`: a complete user-mode install with its receipt;
/// - `removing`: an uninstall that stopped part way, which `uninstall` finishes;
/// - `unfinished`: user-mode files without a receipt;
/// - `none`.
fn install_state(paths: &Paths, uid: u32) -> io::Result<&'static str> {
    for path in [MACHINE_BASE, ROOT_MODE_PLISTS[0], ROOT_MODE_PLISTS[1]] {
        if exists(Path::new(path))? {
            return Ok("system");
        }
    }
    if exists(&paths.receipt())? {
        return Ok("user");
    }
    match review_retired_user(paths, uid) {
        Ok(_) => return Ok("removing"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    for path in [&paths.base, &paths.launch_agent, &paths.legacy_launch_agent] {
        if exists(path)? {
            return Ok("unfinished");
        }
    }
    Ok("none")
}

/// Whether the root mesh helper serves this account and is this build:
/// `none`, `current`, `stale` (run the helper install again), `newer` (a newer build,
/// never replaced) or `other_account`.
fn helper_state(executable: &Path, uid: u32) -> io::Result<&'static str> {
    Ok(match macos_helper::registered_uid()? {
        None => "none",
        Some(registered) if registered != uid => "other_account",
        Some(_) => {
            let old = macos_helper::legacy_helper_found().helper;
            if !(old.plist || old.binary || old.socket) && helper_matches(executable) {
                "current"
            } else {
                let installed = installed_build(Path::new(macos_user_mode::HELPER_BINARY));
                if app_report::pending(&[installed], &own_build()) == "newer_installed" {
                    "newer"
                } else {
                    "stale"
                }
            }
        }
    })
}

/// This build, as the app compares it with installed files. The Mac release records the
/// source's commit time; an ordinary build has none.
fn own_build() -> Build {
    Build {
        version: infraternal_plugin_api::VERSION.to_owned(),
        built: option_env!("INFRATERNAL_MACOS_BUILD").and_then(|value| value.parse().ok()),
    }
}

/// Ask an installed infraternal command which build it is. A command that predates the
/// question, or does not answer in time, can't say.
fn installed_build(command: &Path) -> Option<Build> {
    let mut child = Command::new(command)
        .args([ENTRY, "build"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + BUILD_WAIT;
    while child.try_wait().ok()?.is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        // sleep: a short child process has no other bounded wait here.
        std::thread::sleep(Duration::from_millis(10));
    }
    // The answer is one short line, which the pipe holds after the child left.
    let mut answer = Vec::new();
    child
        .stdout
        .take()?
        .take(BUILD_BYTES)
        .read_to_end(&mut answer)
        .ok()?;
    serde_json::from_slice(&answer).ok()
}

/// How the installed files stand against this build: `none`, `update` or
/// `newer_installed`.
pub(super) fn pending_for(paths: &Paths, uid: u32, executable: &Path) -> &'static str {
    let mut differing = Vec::new();
    if !agent_matches(paths, uid, executable) {
        differing.push(installed_build(&paths.binary));
    }
    if !helper_matches(executable) {
        differing.push(installed_build(Path::new(macos_user_mode::HELPER_BINARY)));
    }
    #[cfg(feature = "desktop")]
    {
        // The app-window pieces carry no build of their own; they follow the command's.
        let helper = executable.with_file_name(super::super::macos::DESKTOP_HELPER);
        let app = executable.with_file_name(super::super::macos::CAPTURE_APP);
        let source = (helper.exists() && app.exists()).then_some((helper.as_path(), app.as_path()));
        if differing.is_empty() && !desktop_matches(paths, uid, source) {
            differing.push(None);
        }
    }
    app_report::pending(&differing, &own_build())
}

/// The one public fact `status` needs from the saved enrollment. Every other field,
/// the private key included, is skipped without being copied out of the read buffer,
/// which is wiped when dropped.
#[derive(Deserialize)]
struct Enrolled {
    /// The server's public HTTPS origin.
    public_origin: Option<String>,
}

/// The server this Mac enrolled with, read only from this account's private file.
fn saved_server(data: &Path, uid: u32) -> Option<String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(data.join("identity.json"))
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.mode() & 0o077 != 0
        || metadata.len() > ENROLMENT_BYTES
    {
        return None;
    }
    // Sized up front, so reading never leaves an unwiped smaller copy behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        usize::try_from(ENROLMENT_BYTES).ok()? + 1,
    ));
    file.take(ENROLMENT_BYTES).read_to_end(&mut bytes).ok()?;
    // In the canonical form `up` compares in, so an enrollment stored with a trailing dot is
    // still this server (Astra #901 r14 P2-5); a value that does not parse is kept as it is
    // and never matches a canonical one.
    serde_json::from_slice::<Enrolled>(&bytes)
        .ok()?
        .public_origin
        .map(|stored| infraternal_roster::join_link::canonical_origin(&stored).unwrap_or(stored))
}

/// Ask the running agent one read-only question over its private local socket.
async fn ask_agent(state: &Path, action: &str, input: &Value) -> Option<Value> {
    let input = serde_json::to_vec(input).ok()?;
    let reply = tokio::time::timeout(
        AGENT_WAIT,
        infraternal_agent::plugin_control::call(state, action, &input),
    )
    .await
    .ok()?
    .ok()?;
    serde_json::from_slice(&reply).ok()
}

/// The running agent's mesh facts, or `None` when it cannot be asked.
async fn mesh(state: &Path) -> Option<app_report::Mesh> {
    let status = ask_agent(state, "mesh.status", &json!({})).await?;
    let mut pages = Vec::new();
    let mut cursor = Value::Null;
    while pages.len() < PEER_PAGES {
        let page = ask_agent(
            state,
            "mesh.peers",
            &json!({"cursor": cursor, "presence": false}),
        )
        .await?;
        cursor = page["next_cursor"].clone();
        pages.push(page);
        if cursor.is_null() {
            break;
        }
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(app_report::summarize(&status, &pages, now))
}

/// Report everything the app's status screen shows, without changing anything.
async fn status(uid: u32) -> Result<Value, Stop> {
    let executable = own_executable()?;
    let paths = Paths::for_uid(uid).map_err(|error| Stop::because("local_state", error))?;
    let mut detail = None;
    let install = install_state(&paths, uid).unwrap_or_else(|error| {
        detail = Some(error.to_string());
        "unreadable"
    });
    let helper = helper_state(&executable, uid).unwrap_or("unreadable");
    let user = install == "user";
    let service = if user {
        infraternal_status::macos_user_service(&infraternal_status::Roots::detect()).unwrap_or_else(
            |reason| {
                detail = Some(reason.to_owned());
                None
            },
        )
    } else {
        None
    };
    let mesh = if service.is_some_and(|service| service.running) {
        mesh(&paths.state).await
    } else {
        None
    };
    let pending = if user {
        pending_for(&paths, uid, &executable)
    } else {
        "none"
    };
    let local_network = user
        .then(|| fs::read_to_string(paths.state.join(macos_local_network::STATE_FILE)).ok())
        .flatten()
        .and_then(|text| LocalNetwork::from_word(&text))
        .map(LocalNetwork::word);
    Ok(json!({
        "event": "status",
        "version": infraternal_plugin_api::VERSION,
        "install": install,
        "helper": helper,
        "server": user.then(|| saved_server(&paths.data, uid)).flatten(),
        "host": user.then(|| read_uninstall_receipt(&paths, uid).ok()).flatten(),
        "agent": service.map(|service| json!({"loaded": service.loaded, "running": service.running})),
        "current": user.then_some(pending == "none"),
        "pending": pending,
        "app_windows": user && capture_executable(&paths).is_some(),
        "command": user.then(|| paths.binary.display().to_string()),
        "mesh": mesh,
        "local_network": local_network,
        "detail": detail,
    }))
}

/// Validate an address and make sure an infraternal server answers there, before the
/// app asks for anything.
///
/// It is the same check `infraternal up` makes before its administrator prompt.
async fn check(server_input: &str) -> Result<Value, Stop> {
    let server = server_url(server_input)?;
    check_server(&server).await?;
    Ok(json!({
        "event": "done",
        "result": "reachable",
        "server": super::super::server_origin(&server)?,
    }))
}

/// Whether `name` is one the server accepts for a host.
fn acceptable_name(name: &str) -> bool {
    (1..=infraternal_sign_in::MAX_HOSTNAME_LENGTH).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Approve, enroll and start this Mac, reusing an enrollment it already has with the
/// same server. A second enrollment is never made: a Mac joined to another server is
/// refused until it is uninstalled.
async fn join(
    server_input: &str,
    name: &str,
    uid: u32,
    input: &mut Input,
    cancelled: &Cancellation,
) -> Result<Value, Stop> {
    let server = server_url(server_input)?;
    // The join link's canonical form, as on Linux (#901).
    let origin = super::super::server_origin(&server)?;
    if !acceptable_name(name) {
        return Err(Stop::new("invalid_name"));
    }
    let executable = own_executable()?;
    super::super::macos::validate_desktop_source(&executable)
        .map_err(|error| Stop::because("bundle", error))?;
    let paths = Paths::for_uid(uid).map_err(|error| Stop::because("local_state", error))?;
    let _lock = paths.lock().map_err(|_| Stop::new("busy"))?;
    if install_state(&paths, uid).map_err(|error| Stop::because("local_state", error))? == "user" {
        return match saved_server(&paths.data, uid) {
            Some(joined) if super::super::same_server(&joined, &origin) => Ok(json!({
                "event": "done", "result": "already_joined", "server": origin,
            })),
            joined => Err(Stop::because(
                "joined_elsewhere",
                joined.unwrap_or_default(),
            )),
        };
    }
    // Every join is a join link (D532), and the link may be shown only on a
    // controlling terminal (§4). How the app shows one is the owner's decision (#876 Q3), so
    // until then the app refuses before it asks for anything and names `up` in Terminal.
    if !APP_SHOWS_JOIN_LINKS {
        return Err(Stop::new("terminal_join"));
    }
    preflight(&paths, uid).map_err(|error| Stop::because("conflict", error))?;
    if helper_state(&executable, uid).map_err(|error| Stop::because("local_state", error))?
        == "newer"
    {
        return Err(Stop::new("newer_installed"));
    }
    helper_from_app(input, &executable, uid, cancelled).await?;
    // A failed join keeps the helper for a retry without a second administrator prompt;
    // `cleanup` removes it if the setup is abandoned.
    let mut install = Install::new(paths, uid, true);
    emit_event(&json!({"event": "step", "step": "requesting"}))
        .map_err(|error| Stop::because("failed", error))?;
    // Keep the enrollment's TLS state out of the app command's own future.
    // Reached only once the app shows join links (`APP_SHOWS_JOIN_LINKS`); it then passes
    // its link here instead of `None`.
    let enrollment = enroll_and_start(
        &mut install,
        &server,
        &origin,
        name,
        &executable,
        None,
        None,
        |approval| {
            emit_event(&json!({
                "event": "approval",
                "link": approval.link,
                "code": approval.user_code,
                "machine_key": approval.machine_key,
                "expires_in": approval.lifetime.as_secs(),
            }))
            .map_err(|_| Failure::Runtime)
        },
        || {
            // A lost progress line must not fail an approved join.
            let _ = emit_event(&json!({"event": "step", "step": "joining"}));
        },
        cancelled,
    );
    Box::pin(enrollment).await?;
    install.committed = true;
    Ok(json!({"event": "done", "result": "joined", "server": origin, "name": name}))
}

/// Bring a user-mode install to this build, then make sure its agent runs; when
/// nothing needs replacing, restart the agent so it reconnects from a clean start.
/// The enrollment, mesh key and open terminal sessions are kept. The bundle, the lock
/// and the install are checked first, and the new files are staged, before the app is
/// asked to replace the root helper.
async fn repair(uid: u32, input: &mut Input, cancelled: &Cancellation) -> Result<Value, Stop> {
    let executable = own_executable()?;
    super::super::macos::validate_desktop_source(&executable)
        .map_err(|error| Stop::because("bundle", error))?;
    let paths = Paths::for_uid(uid).map_err(|error| Stop::because("local_state", error))?;
    let _lock = paths.lock().map_err(|_| Stop::new("busy"))?;
    if install_state(&paths, uid).map_err(|error| Stop::because("local_state", error))? != "user" {
        return Err(Stop::new("not_installed"));
    }
    // A newer install is kept: repair only restarts its agent.
    if pending_for(&paths, uid, &executable) == "newer_installed" {
        restart_agent(&paths, uid).map_err(|error| Stop::because("agent", error))?;
        return Ok(json!({"event": "done", "result": "kept_newer"}));
    }
    // Without any registered helper there is no install to refresh around it yet.
    if macos_helper::registered_uid()
        .map_err(|error| Stop::because("local_state", error))?
        .is_none()
    {
        helper_from_app(input, &executable, uid, cancelled).await?;
    }
    if let Some(outcome) = refresh_existing(
        &paths,
        uid,
        HelperStep::App(input),
        &executable,
        true,
        cancelled,
    )
    .await
    {
        outcome?;
        return Ok(json!({"event": "done", "result": "updated"}));
    }
    restart_agent(&paths, uid).map_err(|error| Stop::because("agent", error))?;
    Ok(json!({"event": "done", "result": "restarted"}))
}

/// Restart the loaded `LaunchAgent`, or load it again, and wait until it runs. Only a
/// property list this installer wrote for this account is ever loaded.
fn restart_agent(paths: &Paths, uid: u32) -> io::Result<()> {
    if !checked_uninstall_paths(paths, uid)?.contains(&paths.launch_agent) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the infraternal LaunchAgent is missing",
        ));
    }
    let target = format!("gui/{uid}/{AGENT_LABEL}");
    let loaded = launchctl(&["print".into(), target.clone().into()])?
        .status
        .success();
    if !loaded {
        return bootstrap_agent(uid, &paths.launch_agent, AGENT_LABEL);
    }
    launchctl_checked(&["kickstart".into(), "-k".into(), target.into()])?;
    let deadline = Instant::now() + RESTART_WAIT;
    while !agent_running(uid)? {
        if Instant::now() >= deadline {
            return Err(io::Error::other(
                "launchd did not report the infraternal agent as running",
            ));
        }
        // sleep: launchd exposes job state only through polling.
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

/// The installed capture app's program, if this install has app windows.
#[cfg(feature = "desktop")]
pub(super) fn capture_executable(paths: &Paths) -> Option<std::path::PathBuf> {
    Some(
        paths
            .capture_app
            .join("Contents/MacOS/InfraternalCaptureHelper"),
    )
    .filter(|executable| executable.is_file())
}

/// A build without app windows installs no capture app.
#[cfg(not(feature = "desktop"))]
pub(super) fn capture_executable(_paths: &Paths) -> Option<std::path::PathBuf> {
    None
}

/// What the installed capture app may do, after asking macOS for `request` if given.
/// The capture app answers for itself, so the grant checked is the one capture uses.
#[cfg(feature = "desktop")]
fn permissions(uid: u32, request: Option<&str>) -> Result<Value, Stop> {
    let paths = Paths::for_uid(uid).map_err(|error| Stop::because("local_state", error))?;
    let executable = capture_executable(&paths).ok_or_else(|| Stop::new("no_app_windows"))?;
    let answer = match request {
        Some(permission) => {
            infraternal_plugin_desktop::native::request_permission(&executable, permission)
        }
        None => infraternal_plugin_desktop::native::check_permissions(&executable),
    }
    .map_err(|error| Stop::because("permissions", error))?;
    app_report::permissions_event(&answer).ok_or_else(|| Stop::new("permissions"))
}

/// A build without app windows has no capture app to ask.
#[cfg(not(feature = "desktop"))]
fn permissions(_uid: u32, _request: Option<&str>) -> Result<Value, Stop> {
    Err(Stop::new("no_app_windows"))
}

/// Remove the mesh helper this account installed when no installation uses it, as when
/// a person gives up on setup. The helper removes itself, so there is no prompt.
fn cleanup(uid: u32) -> Result<Value, Stop> {
    let paths = Paths::for_uid(uid).map_err(|error| Stop::because("local_state", error))?;
    let _lock = paths.lock().map_err(|_| Stop::new("busy"))?;
    let unused =
        install_state(&paths, uid).map_err(|error| Stop::because("local_state", error))? == "none";
    let ours = macos_helper::registered_uid()
        .map_err(|error| Stop::because("local_state", error))?
        == Some(uid);
    if !(unused && ours) {
        return Ok(json!({"event": "done", "result": "nothing"}));
    }
    remove_registered_helper().map_err(|error| Stop::because("local_state", error))?;
    Ok(json!({"event": "done", "result": "removed"}))
}

/// The pure rules; the install paths are exercised end to end on a test Mac.
#[cfg(test)]
mod tests {
    use super::{Failure, Stop, acceptable_name, saved_server, server_url, stops_with_input};
    use std::{fs, os::unix::fs::PermissionsExt};

    /// Closing the input cancels setup and repair, which can roll back; a read goes on.
    #[test]
    fn a_closed_input_stops_every_verb_that_changes_the_install_step_by_step() {
        assert!(stops_with_input("join"));
        assert!(stops_with_input("repair"));
        assert!(!stops_with_input("status"));
    }

    /// A name the server would refuse is refused before the join starts.
    #[test]
    fn host_names_follow_the_servers_character_set() {
        for name in ["mbp", "Work-MacBook.local", "a_1", &"a".repeat(128)] {
            assert!(acceptable_name(name), "{name}");
        }
        for name in ["", "two words", "naïve", "a/b", &"a".repeat(129)] {
            assert!(!acceptable_name(name), "{name}");
        }
    }

    /// The app matches on these codes, so they must not drift.
    #[test]
    fn join_failures_keep_stable_codes() {
        assert_eq!(Stop::from(Failure::Expired).code, "expired");
        assert_eq!(Stop::from(Failure::SudoDenied).code, "helper_required");
        assert_eq!(Stop::from(Failure::Runtime).code, "failed");
    }

    /// An identity file others can read, or another account owns, is not trusted.
    #[test]
    fn the_saved_server_is_read_only_from_a_private_file() {
        let directory =
            std::env::temp_dir().join(format!("infraternal-app-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir(&directory).unwrap();
        let identity = directory.join("identity.json");
        fs::write(
            &identity,
            br#"{"public_origin":"https://example.test","key_der":"secret"}"#,
        )
        .unwrap();
        let uid = nix::unistd::Uid::effective().as_raw();
        fs::set_permissions(&identity, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(saved_server(&directory, uid), None);
        fs::set_permissions(&identity, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            saved_server(&directory, uid).as_deref(),
            Some("https://example.test")
        );
        assert_eq!(saved_server(&directory, uid + 1), None);
        // Dotted against undotted: the stored origin and the typed server are both canonical
        // (Astra #901 r14 P2-5).
        fs::write(
            &identity,
            br#"{"public_origin":"https://example.test.","key_der":"secret"}"#,
        )
        .unwrap();
        let typed =
            super::super::super::server_origin(&server_url("https://example.test.").unwrap())
                .unwrap();
        assert_eq!(
            saved_server(&directory, uid).as_deref(),
            Some(typed.as_str())
        );
        assert_eq!(typed, "https://example.test");
        fs::remove_dir_all(&directory).unwrap();
    }
}
