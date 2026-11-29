//! Per-user desktop helper entrypoint; no daemon or server is created [D203,D201].
//!
//! Usage: `infraternal-desktop-helper <private-runtime-directory> [--json]
//! [--once] [--companion-runtime <dir>] (--launcher-peer | --daemon-peer)`,
//! or `--check-permissions` to test the macOS privacy permissions.
//!
//! Every run names who may use it, and both forms read a 32-byte one-time
//! token from standard input (a pipe only the starting process wrote):
//!
//! - `--launcher-peer`: a rootless infraternal agent started this helper in
//!   the person's login (#615). The helper admits only a client whose code,
//!   read by the kernel's audit token for the connection, is the infraternal
//!   agent (`kayg.infraternal`) signed by this helper's own signer, and sends
//!   it the token before anything else. Another program of the same login is
//!   refused, also when it started the helper itself (J1413). An unsigned or
//!   ad hoc helper has no signer to compare with and does not start.
//! - `--daemon-peer`: a root infraternal agent started this helper as the
//!   console user (D203 C2, #146). The helper admits only root as its client
//!   and sends it the token first. It refuses to run as root itself: capture
//!   always runs as the person at the screen.
//!
//! With neither, the helper does not start: the same uid alone names no
//! particular program, so it is not a client identity.
//!
//! The helper binds a Unix socket in the runtime directory and serves one client
//! at a time with `infraternal_plugin_desktop::helper::session`, using the
//! signed native companion app installed beside its own executable. This keeps
//! TCC permission attached to the installed release set. With `--once` it exits
//! after the first client.
//! On other platforms it only prints that desktop capture is unavailable and
//! exits with status 2.
#[cfg(target_os = "macos")]
use std::io::Write as _;

/// Handles `--help` and `--check-permissions`, makes sure the process runs with a
/// 3-second `ScreenCaptureKit` callback timeout, then calls `run`.
///
/// The timeout is an environment variable that must be set before threads
/// exist. If it is missing, the helper re-executes itself with it set (same pid,
/// no extra process) instead of changing the environment in place.
#[cfg(target_os = "macos")]
fn main() -> std::io::Result<()> {
    use std::os::unix::process::CommandExt;
    const TIMEOUT: &str = "SCREENCAPTUREKIT_COMPLETION_TIMEOUT_SECS";
    if std::env::args_os().any(|arg| arg == "--help" || arg == "-h") {
        println!(
            "Usage: infraternal-desktop-helper <private-runtime-directory> [--json]\n\n{}",
            infraternal_plugin_desktop::manifest::UP.help()
        );
        return Ok(());
    }
    // Bound the pinned wrapper's callback waits before starting Tokio or AppKit.
    // Re-exec preserves the helper PID and avoids mutating a multithreaded process environment.
    if std::env::var(TIMEOUT).as_deref() != Ok("3") {
        let error = std::process::Command::new(std::env::current_exe()?)
            .args(std::env::args_os().skip(1))
            .env(TIMEOUT, "3")
            .exec();
        return Err(error);
    }
    if std::env::args_os().any(|arg| arg == "--check-permissions") {
        let path = installed_companion()?;
        let output = infraternal_plugin_desktop::native::check_permissions(&path)?;
        std::io::stdout().write_all(&output)?;
        return Ok(());
    }
    run()
}
/// Parses arguments, binds the socket, starts the native companion and serves
/// clients until a termination signal (or, with `--once`, the first client
/// ends).
///
/// Each client session runs on a blocking thread and borrows the companion,
/// which is handed back afterwards; if the companion stopped or the session
/// task failed, a fresh one is started for the next client. On a signal, the
/// active client socket is shut down and the session is awaited, so native
/// state is restored before returning. Rejects duplicate or unexpected
/// arguments.
#[cfg(target_os = "macos")]
#[tokio::main]
async fn run() -> std::io::Result<()> {
    use infraternal_plugin_desktop::{helper, native::Native, socket::Endpoint};
    use std::{
        io,
        path::PathBuf,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
    };
    let json = std::env::args_os().any(|arg| arg == "--json");
    let once = std::env::args_os().any(|arg| arg == "--once");
    let launcher = std::env::args_os().any(|arg| arg == "--launcher-peer");
    let peer = match (
        std::env::args_os().any(|arg| arg == "--daemon-peer"),
        launcher,
    ) {
        (true, false) => daemon_peer()?,
        (false, true) => launcher_peer()?,
        _ => {
            return Err(io::Error::other(
                "Start the desktop helper with exactly one of --launcher-peer or --daemon-peer.",
            ));
        }
    };
    let mut args = std::env::args_os().skip(1);
    let mut runtime = None;
    let mut companion_runtime = None;
    while let Some(argument) = args.next() {
        if argument == "--json"
            || argument == "--once"
            || argument == "--daemon-peer"
            || argument == "--launcher-peer"
        {
            continue;
        }
        if argument == "--companion-runtime" {
            if companion_runtime.is_some() {
                return Err(io::Error::other("Duplicate desktop companion directory."));
            }
            companion_runtime = Some(PathBuf::from(args.next().ok_or_else(|| {
                io::Error::other("A private desktop companion directory is required.")
            })?));
        } else if runtime.replace(PathBuf::from(argument)).is_some() {
            return Err(io::Error::other("Unexpected desktop helper argument."));
        }
    }
    let runtime = runtime.ok_or_else(|| {
        io::Error::other("Usage: infraternal-desktop-helper <private-runtime-directory>")
    })?;
    let endpoint = Endpoint::bind(&runtime)?;
    let companion_runtime = companion_runtime.as_deref().unwrap_or(&runtime);
    infraternal_plugin_desktop::socket::validate_runtime(companion_runtime)?;
    let native_path = installed_companion()?;
    endpoint.listener.set_nonblocking(true)?;
    let listener = tokio::net::UnixListener::from_std(endpoint.listener.try_clone()?)?;
    let stopping = Arc::new(AtomicBool::new(false));
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut native = Some(Native::spawn(&native_path)?);
    if json {
        println!(
            "{}",
            serde_json::json!({"state":"on","socket":endpoint.path()})
        );
    } else {
        println!(
            "Desktop helper\n  State   Ready\n  Socket  {}",
            endpoint.path().display()
        );
    }
    let result: io::Result<()> = async {
        loop {
            let accepted = tokio::select! {
                accepted = listener.accept() => Some(accepted?),
                _ = terminate.recv() => None,
                _ = interrupt.recv() => None,
            };
            let Some((socket,_)) = accepted else { break };
            let socket = socket.into_std()?;
            socket.set_nonblocking(false)?;
            let shutdown = socket.try_clone()?;
            let encoder_path = native_path.clone();
            let mut companion = native.take().ok_or_else(|| io::Error::other("Desktop companion unavailable."))?; let stop = Arc::clone(&stopping);
            let peer = peer.clone();
            let mut task = tokio::task::spawn_blocking(move || { let result = helper::session(socket,&mut companion,&encoder_path,&stop,&peer); (companion,result) });
            tokio::select! {
                result = &mut task => {
                    if let Ok((companion, session_result)) = result {
                        if let Err(error) = session_result && error.kind() != io::ErrorKind::UnexpectedEof {
                            eprintln!("Desktop stream stopped: {error}");
                        }
                        if companion.is_stopped() {
                            drop(companion);
                            native = Some(restart_companion(native_path.clone()).await?);
                        } else {
                            native = Some(companion);
                        }
                    } else {
                        native = Some(restart_companion(native_path.clone()).await?);
                    }
                },
                _ = terminate.recv() => { stopping.store(true,Ordering::Release); let _ = shutdown.shutdown(std::net::Shutdown::Both); let _ = task.await; break },
                _ = interrupt.recv() => { stopping.store(true,Ordering::Release); let _ = shutdown.shutdown(std::net::Shutdown::Both); let _ = task.await; break },
            }
            if once { break; }
        }
        Ok(())
    }.await;
    // Capture instances are retired after each stream; LaunchServices keeps
    // their TCC identity attached to the installed bundle across later starts.
    result
}

/// The client policy for a helper the root agent started as the console user:
/// reads the 32-byte token from standard input (a pipe only the agent wrote),
/// and refuses to run as root, so capture never runs with root's rights.
#[cfg(target_os = "macos")]
fn daemon_peer() -> std::io::Result<infraternal_plugin_desktop::socket::Peer> {
    refuse_root()?;
    Ok(infraternal_plugin_desktop::socket::Peer::Daemon(
        read_token()?,
    ))
}

/// The client policy for a helper a rootless infraternal agent started in the
/// person's login (#615, J1413): reads the token from standard input and admits
/// only the signed infraternal agent, by code signature on the connection's
/// audit token. Being this helper's parent proves nothing, since any program
/// can start it. Fails closed when this helper has no signing certificate.
#[cfg(target_os = "macos")]
fn launcher_peer() -> std::io::Result<infraternal_plugin_desktop::socket::Peer> {
    refuse_root()?;
    let token = read_token()?;
    let agent = infraternal_code_identity::PeerRequirement::for_identifier("kayg.infraternal")
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "This desktop helper is not signed, so it cannot check its client.",
            )
        })?;
    Ok(infraternal_plugin_desktop::socket::Peer::Launcher {
        caller: std::sync::Arc::new(move |socket| agent.verify(&socket)),
        token,
    })
}

/// Capture always runs as the person at the screen, never as root.
#[cfg(target_os = "macos")]
fn refuse_root() -> std::io::Result<()> {
    if nix::unistd::geteuid().is_root() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "The desktop helper does not capture as root.",
        ));
    }
    Ok(())
}

/// Reads the agent's 32-byte one-time token from standard input: exactly 32
/// bytes, then end of input (a longer stream is not the agent's).
#[cfg(target_os = "macos")]
fn read_token() -> std::io::Result<[u8; 32]> {
    use std::io::Read as _;
    let mut token = [0_u8; 32];
    let mut input = std::io::stdin().lock();
    input.read_exact(&mut token)?;
    if input.read(&mut [0_u8; 1])? != 0 {
        return Err(std::io::Error::other(
            "The desktop helper token is malformed.",
        ));
    }
    Ok(token)
}

/// Starts a new native companion on a blocking thread, replacing one that
/// stopped or whose session task failed.
#[cfg(target_os = "macos")]
async fn restart_companion(
    path: std::path::PathBuf,
) -> std::io::Result<infraternal_plugin_desktop::native::Native> {
    tokio::task::spawn_blocking(move || infraternal_plugin_desktop::native::Native::spawn(&path))
        .await
        .map_err(|_| std::io::Error::other("Desktop companion restart failed."))?
}
/// Resolves the installed capture app from this helper's own executable path.
///
/// The companion is part of the same installed release set as this helper.
/// Taking its path from the helper itself prevents a caller or stale
/// environment variable from directing TCC prompts to a temporary copy.
///
/// # Errors
/// Returns an error when the helper is not installed beside a valid capture app.
#[cfg(target_os = "macos")]
fn installed_companion() -> std::io::Result<std::path::PathBuf> {
    // Follow a launch symlink so the app path belongs to the installed bundle
    // directory that contains the helper's real executable.
    let helper = std::env::current_exe()?.canonicalize()?;
    let companion = infraternal_plugin_desktop::native::installed_companion_executable(&helper)?;
    validate_companion(&companion)?;
    Ok(companion)
}

/// Checks that `path` is the executable inside a companion app bundle and is
/// safe to run: absolute, a regular file (not a symlink), owned by the current
/// user or by root, executable by its owner, and not writable by group or
/// others. Root ownership is what `infraternal up` installs next to the root
/// agent (D203 C2); the person cannot change such a file.
#[cfg(target_os = "macos")]
fn validate_companion(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    infraternal_plugin_desktop::native::companion_app_bundle(path)?;
    let metadata = std::fs::symlink_metadata(path)?;
    if !path.is_absolute()
        || !metadata.is_file()
        || (metadata.uid() != nix::unistd::geteuid().as_raw() && metadata.uid() != 0)
        || metadata.mode() & 0o022 != 0
        || metadata.mode() & 0o100 == 0
    {
        return Err(std::io::Error::other(
            "Desktop companion must be an absolute, owned executable without shared write access.",
        ));
    }
    Ok(())
}
/// Stand-in entry point where desktop capture cannot work: prints that it is
/// unavailable (JSON with `--json`) and exits with status 2.
#[cfg(not(target_os = "macos"))]
fn main() {
    if std::env::args_os().any(|arg| arg == "--help" || arg == "-h") {
        println!(
            "Usage: infraternal-desktop-helper <private-runtime-directory> [--json]\n\n{}",
            infraternal_plugin_desktop::manifest::UP.help()
        );
        return;
    }
    if std::env::args_os().any(|arg| arg == "--json") {
        println!(
            "{}",
            serde_json::json!({"state":"unavailable","error":"Desktop capture requires a logged-in macOS session."})
        );
    } else {
        eprintln!(
            "Desktop capture\n  State   Unavailable\n  Next    Run the desktop helper in a logged-in macOS session."
        );
    }
    std::process::exit(2);
}

/// Exercises the local executable boundary without invoking platform privacy APIs.
#[cfg(all(test, target_os = "macos"))]
#[allow(clippy::unwrap_used)]
mod companion_tests {
    use super::validate_companion;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        path::PathBuf,
    };

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn signed_companion_path_requires_owned_executable_and_refuses_links_and_shared_writes() {
        let base =
            PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").unwrap_or_else(|| "target".into()));
        fs::create_dir_all(&base).unwrap();
        let root = fs::canonicalize(base)
            .unwrap()
            .join(format!("companion-path-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let _cleanup = Cleanup(root.clone());
        let contents = root.join("InfraternalCaptureHelper.app").join("Contents");
        let executable = contents.join("MacOS/InfraternalCaptureHelper");
        fs::create_dir_all(executable.parent().unwrap()).unwrap();
        fs::write(contents.join("Info.plist"), "bundle fixture").unwrap();
        fs::write(&executable, b"fixture executable").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(validate_companion(&executable).is_ok());
        let loose = root.join("companion");
        fs::write(&loose, b"loose executable").unwrap();
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(validate_companion(&loose).is_err());
        let link = root.join("link");
        symlink(&executable, &link).unwrap();
        assert!(validate_companion(&link).is_err());
        assert!(validate_companion(&root).is_err());
        assert!(validate_companion(std::path::Path::new("relative-companion")).is_err());
        for mode in [0o600, 0o720, 0o702] {
            fs::set_permissions(&executable, fs::Permissions::from_mode(mode)).unwrap();
            assert!(validate_companion(&executable).is_err(), "mode {mode:o}");
        }
        assert!(validate_companion(&root.join("missing")).is_err());
    }
}
