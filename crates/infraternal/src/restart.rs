//! Implements local-owner restart requests and same-PID exec without transporting the CA over a named socket [168][217], #154.

use crate::cli::output::Exit;
use std::{
    ffi::CString,
    io::{self, Read, Write},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    signal::unix::{SignalKind, signal},
};

/// Select the replacement image.
#[derive(Debug, clap::Args)]
pub(crate) struct Options {
    /// Replacement executable (root-owned handoff-capable builds can retain CA unlock).
    #[arg(long)]
    pub binary: Option<PathBuf>,
}

const MAX_PATH: usize = 4096;

/// The private control endpoint: its socket, server data root, and reload signal.
pub(crate) struct Control {
    socket: crate::server_control::Socket,
    /// The server's trusted data root: it names the image a reload starts.
    data: PathBuf,
    reload: tokio::signal::unix::Signal,
    clock_health: std::sync::Arc<infraternal_server::clock_health::ClockHealth>,
}
impl Control {
    /// Start the control endpoint with a fresh clock-health signal, for tests.
    #[cfg(test)]
    pub(crate) fn start(data: &Path) -> io::Result<Self> {
        Self::start_with_clock(
            data,
            std::sync::Arc::new(infraternal_server::clock_health::ClockHealth::default()),
        )
    }

    /// Start the control endpoint with a shared clock-health signal, so status can report CA expiry.
    pub(crate) fn start_with_clock(
        data: &Path,
        clock_health: std::sync::Arc<infraternal_server::clock_health::ClockHealth>,
    ) -> io::Result<Self> {
        let reload = signal(SignalKind::hangup())?;
        let mut mask = nix::sys::signal::SigSet::empty();
        mask.add(nix::sys::signal::Signal::SIGHUP);
        // Register first, then drain pending signals. Even a later endpoint
        // failure leaves a handler, rather than the terminating default.
        nix::sys::signal::sigprocmask(
            nix::sys::signal::SigmaskHow::SIG_UNBLOCK,
            Some(&mask),
            None,
        )?;
        Ok(Self {
            socket: crate::server_control::Socket::bind(data)?,
            data: data.to_owned(),
            reload,
            clock_health,
        })
    }
    /// Wait for the next control request and answer it: status, or a restart into a verified replacement.
    pub(crate) async fn requested(
        &mut self,
        source: Option<&std::sync::Arc<dyn infraternal_server::ca::CaKeySource>>,
    ) -> io::Result<Replacement> {
        loop {
            let mut socket = tokio::select! {
                _ = self.reload.recv() => {
                    let target = match current_binary(&self.data) {
                        Ok(target) => target,
                        Err(error) => {
                            record_request("SIGHUP", None, None, "refused");
                            tracing::warn!(error_kind = ?error.kind(), "server reload target unavailable");
                            continue;
                        }
                    };
                    match crate::restart_binary::Opened::open_reload(target.clone()) {
                        Ok(binary) => {
                            let Ok(replacement) = Replacement::new(binary, source.cloned()) else {
                                record_request("SIGHUP", None, Some(&target), "refused"); continue;
                            };
                            record_request("SIGHUP", None, Some(&replacement.binary.path), replacement.outcome());
                            return Ok(replacement);
                        }
                        Err(error) => {
                            record_request("SIGHUP", None, Some(&target), "refused");
                            tracing::warn!(error_kind = ?error.kind(), "server reload request refused");
                            continue;
                        }
                    }
                },
                accepted = self.socket.listener.accept() => accepted?.0,
            };
            let peer = socket.peer_cred().ok();
            // The server's own account and root, for every request (D400 for update actions;
            // D436 for the rest, so `sudo infraternal server …` reaches the unprivileged system
            // server). Every other account is refused before anything is read.
            if !peer.as_ref().is_some_and(crate::server_control::admitted) {
                record_request("socket", peer.as_ref(), None, "refused");
                continue;
            }
            let reading = read_request(&mut socket, &self.data);
            let request = tokio::time::timeout(Duration::from_secs(2), reading).await;
            let Ok(Ok(request)) = request else {
                record_request("socket", peer.as_ref(), None, "refused");
                continue;
            };
            // Local operator actions (D400) share a frame. Run the action in its own
            // task so this loop stays free to perform an update's warm restart.
            #[cfg(feature = "release")]
            if matches!(request, ControlRequest::Release) {
                record_request("operator action", peer.as_ref(), None, "accepted");
                let service = infraternal_server::release_control::registered(&self.data);
                let data = self.data.clone();
                tokio::spawn(async move {
                    let _ =
                        infraternal_server::release_control::answer(&mut socket, service, &data)
                            .await;
                });
                continue;
            }
            // Root's roll back of the unprivileged system server (D436, #892) is root's
            // alone: the server's own account must not move itself to an older release.
            // It runs in its own task because it waits on root's CLI, and ends by asking
            // this loop for the warm exec.
            #[cfg(feature = "release")]
            if matches!(request, ControlRequest::RootRollback) {
                if peer.as_ref().map(tokio::net::unix::UCred::uid) != Some(0) {
                    record_request("root roll back", peer.as_ref(), None, "refused");
                    continue;
                }
                record_request("root roll back", peer.as_ref(), None, "accepted");
                let data = self.data.clone();
                tokio::spawn(async move {
                    infraternal_server::root_rollback::answer(&mut socket, &data).await;
                });
                continue;
            }
            #[cfg(target_os = "linux")]
            if matches!(request, ControlRequest::Database) {
                let _ = crate::server_control::send_database(&mut socket, &self.data).await;
                continue;
            }
            let ControlRequest::Restart { binary, reload } = request else {
                let sent = send_status(
                    &mut socket,
                    source.map(|source| &**source),
                    &self.clock_health,
                )
                .await;
                if sent.is_ok() {
                    record_request("status", peer.as_ref(), None, "replied");
                } else {
                    record_request("status", peer.as_ref(), None, "reply_failed");
                }
                continue;
            };
            let opened = if reload {
                crate::restart_binary::Opened::open_reload(binary.clone())
            } else {
                crate::restart_binary::Opened::open(binary.clone())
            };
            let Ok(opened) = opened else {
                record_request("socket", peer.as_ref(), Some(&binary), "refused");
                let _ = socket.write_all(b"REFUSED\n").await;
                continue;
            };
            let Ok(replacement) = Replacement::new(opened, source.cloned()) else {
                record_request("socket", peer.as_ref(), Some(&binary), "refused");
                let _ = socket.write_all(b"REFUSED\n").await;
                continue;
            };
            let reply = if replacement.warm_at_request {
                b"RESTARTING\n".as_slice()
            } else {
                b"RESTARTING COLD (CA locked)\n".as_slice()
            };
            if let Err(error) = socket.write_all(reply).await {
                record_request(
                    "socket",
                    peer.as_ref(),
                    Some(&replacement.binary.path),
                    "reply_failed",
                );
                tracing::warn!(error_kind = ?error.kind(), "server restart requester disconnected");
                continue;
            }
            record_request(
                "socket",
                peer.as_ref(),
                Some(&replacement.binary.path),
                replacement.outcome(),
            );
            return Ok(replacement);
        }
    }
}
/// Send the clock-aware trust snapshot through the private owner socket.
async fn send_status(
    socket: &mut UnixStream,
    source: Option<&dyn infraternal_server::ca::CaKeySource>,
    clock_health: &infraternal_server::clock_health::ClockHealth,
) -> io::Result<()> {
    let status = infraternal_server::ca_status::from_source(source, Some(clock_health))
        .unwrap_or_else(|_| infraternal_server::ca_status::CaStatus::unavailable());
    let payload = serde_json::to_vec(&status).map_err(io::Error::other)?;
    if payload.len() > 16 * 1024 {
        return Err(io::Error::other("status response too large"));
    }
    let length =
        u16::try_from(payload.len()).map_err(|_| io::Error::other("status response too large"))?;
    socket.write_u16(length).await?;
    socket.write_all(&payload).await
}

/// Read-only queries and restart requests for the private endpoint.
enum ControlRequest {
    /// Public CA status.
    Status,
    /// The live SQLite handle used during install relocation.
    #[cfg(target_os = "linux")]
    Database,
    /// Run one `release.update.*` action for `infraternal server update` (D400).
    #[cfg(feature = "release")]
    Release,
    /// Root's roll back of the unprivileged system server ([`infraternal_server::root_rollback`]).
    #[cfg(feature = "release")]
    RootRollback,
    /// Replace this process with a verified binary.
    Restart {
        /// The image to start.
        binary: PathBuf,
        /// Whether this is the server's own image again (a reload), not a named one.
        reload: bool,
    },
}

/// Read one length-prefixed control request from `socket`. `data` is the server's data
/// folder, which decides what the "this server's own image" request (`.`) names.
///
/// A length above [`MAX_PATH`] is refused, which includes any frame with the high bit set (it
/// used to ask for a Mesh state rollback, removed with the legacy runtime copy, #1137).
async fn read_request(socket: &mut UnixStream, data: &Path) -> io::Result<ControlRequest> {
    let length = usize::from(socket.read_u16().await?);
    if length == 0 {
        return match socket.read_u8().await? {
            1 => Ok(ControlRequest::Status),
            #[cfg(target_os = "linux")]
            2 => Ok(ControlRequest::Database),
            #[cfg(feature = "release")]
            infraternal_server::release_control::RELEASE_OPCODE => Ok(ControlRequest::Release),
            #[cfg(feature = "release")]
            infraternal_server::root_rollback::OPCODE => Ok(ControlRequest::RootRollback),
            _ => Err(io::ErrorKind::InvalidInput.into()),
        };
    }
    if length > MAX_PATH {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut bytes = vec![0; length];
    socket.read_exact(&mut bytes).await?;
    let path = PathBuf::from(String::from_utf8(bytes).map_err(|_| io::ErrorKind::InvalidInput)?);
    if path == Path::new(".") {
        return current_binary(data).map(|binary| ControlRequest::Restart {
            binary,
            reload: true,
        });
    }
    if !path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(ControlRequest::Restart {
        binary: path,
        reload: false,
    })
}

/// Ask the running server for public-only CA status over its control socket. The process
/// behind it must run as this account, or, for root, as the data folder's owner (D436).
///
/// # Errors
/// Returns unavailable socket, peer-UID, framing, timeout or decode failures to the caller.
pub(crate) fn query_ca_status(data: &Path) -> io::Result<infraternal_server::ca_status::CaStatus> {
    let mut socket = std::os::unix::net::UnixStream::connect(data.join("restart/control.sock"))?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    // Authenticate the connected peer before sending a request. Both queries read
    // kernel credentials; SO_PEERCRED is Linux-only (#379), getpeereid is macOS's equivalent.
    #[cfg(target_os = "linux")]
    let peer_uid =
        nix::sys::socket::getsockopt(&socket, nix::sys::socket::sockopt::PeerCredentials)?.uid();
    #[cfg(target_os = "macos")]
    let peer_uid = nix::unistd::getpeereid(&socket)?.0.as_raw();
    let me = nix::unistd::Uid::effective().as_raw();
    if !crate::server_control::peer_uid_is_server(
        me,
        peer_uid,
        crate::server_control::data_owner(data),
    ) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    socket.write_all(&0_u16.to_be_bytes())?;
    socket.write_all(&[1])?;
    let mut length = [0; 2];
    socket.read_exact(&mut length)?;
    let length = usize::from(u16::from_be_bytes(length));
    if length == 0 || length > 16 * 1024 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut payload = vec![0; length];
    socket.read_exact(&mut payload)?;
    serde_json::from_slice(&payload).map_err(io::Error::other)
}

/// The image a reload (SIGHUP, or a restart request without a binary) starts: this server's
/// own install path, read again so a newly installed image there is picked up.
///
/// The unprivileged system-scope server (D436, #892) never installs its own image: root
/// installs releases and moves `releases/current`. Its reload target is therefore the release
/// that link names now ([`crate::restart_binary::current_release`]), never the path it was
/// started from, which still names the old release after `current` moved.
fn current_binary(data: &Path) -> io::Result<PathBuf> {
    use crate::restart_binary::{current_release, system_releases, unprivileged_system_scope};
    if unprivileged_system_scope(nix::unistd::Uid::effective().as_raw(), data) {
        return current_release(&system_releases(), 0);
    }
    let running = std::env::current_exe()?;
    if running.as_os_str().as_bytes().ends_with(b" (deleted)")
        || running.as_os_str().as_bytes().starts_with(b"/memfd:")
    {
        // ExecStart/our pinned exec argv[0] retains the configured install path.
        // Reopen its newly installed inode rather than the vanished old image.
        let configured = std::env::args_os()
            .next()
            .map(PathBuf::from)
            .ok_or(io::ErrorKind::NotFound)?;
        let configured = if configured.is_absolute() {
            configured
        } else {
            std::env::current_dir()?.join(configured)
        };
        return Ok(configured);
    }
    Ok(running)
}

#[cfg(test)]
fn executable(binary: &Path) -> io::Result<()> {
    crate::restart_binary::Opened::open(binary.to_owned()).map(|_| ())
}

/// Ask the running server to restart into an optional binary over its private control socket.
///
/// The receiver validates and opens the image; this request only sends its path.
/// # Errors
/// Reports an unsafe path, a missing socket, or a failed frame write.
pub(crate) async fn request(data: &Path, binary: Option<&Path>) -> io::Result<bool> {
    // An omitted path means the server's own executable, not the CLI's binary.
    // The single-byte sentinel is expanded by the receiver before validation.
    let path = binary
        .map(|path| {
            let original = if path.is_absolute() {
                path.to_owned()
            } else {
                std::env::current_dir()?.join(path)
            };
            // The receiver owns signature admission and the image probe. Sending
            // the original path preserves symlink refusal and avoids doing the expensive work twice.
            Ok::<_, io::Error>(original)
        })
        .transpose()?;
    let mut socket = UnixStream::connect(data.join("restart/control.sock")).await?;
    if !crate::server_control::peer_uid_is_server(
        nix::unistd::Uid::effective().as_raw(),
        socket.peer_cred()?.uid(),
        crate::server_control::data_owner(data),
    ) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let bytes = path
        .as_ref()
        .map_or(b".".as_slice(), |path| path.as_os_str().as_encoded_bytes());
    let length = u16::try_from(bytes.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    if bytes.len() > MAX_PATH {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    socket.write_u16(length).await?;
    socket.write_all(bytes).await?;
    let mut response = Vec::new();
    socket.take(64).read_to_end(&mut response).await?;
    match response.as_slice() {
        b"RESTARTING\n" => Ok(true),
        b"RESTARTING COLD (CA locked)\n" => Ok(false),
        _ => Err(io::ErrorKind::PermissionDenied.into()),
    }
}

/// A checked successor image, ready for the same-PID exec, plus the way back.
///
/// `binary` is the sealed image to exec and `input` the CA frame it receives on stdin
/// (only when both sides are handoff-capable and the CA is unlocked). `recovery` is the
/// running image, pinned before anything is exported, so a failed exec can exec it again
/// with its own separate frame. Every build reads its Mesh state from `<data>/mesh`, so
/// nothing is copied for the successor (#1137).
pub(crate) struct Replacement {
    binary: crate::restart_binary::Opened,
    /// The live key source, kept so the CA is exported only right before exec (#559, J1099).
    ///
    /// Exporting when the request arrives would freeze the lock state for the whole shutdown
    /// window (up to 4 s of runtime shutdown). An administrator's unlock that
    /// finished inside that window answered "unlocked", yet the successor started cold.
    source: Option<std::sync::Arc<dyn infraternal_server::ca::CaKeySource>>,
    /// Whether the selected image would start warm if exec happened now; this only shapes the
    /// requester's reply and the request log. The actual frame is built later by `export_ca`.
    warm_at_request: bool,
    /// The successor's frame, filled by `export_ca` just before the selected image executes.
    input: Option<std::os::unix::net::UnixStream>,
    recovery: crate::restart_binary::Opened,
    /// The recovery image's own frame, filled just before recovery executes. A failed exec must
    /// never reuse or partially consume the successor's frame, so each image gets its own.
    recovery_input: Option<std::os::unix::net::UnixStream>,
    /// Held until the exec: the auto-update's folder lock and verified file (#211 S4).
    /// Both are close-on-exec, so the exec itself releases them.
    hold: Option<Box<dyn Send>>,
    /// The staging proof's `exec` fault: the exec of the new image is refused as if the
    /// kernel had refused it, so the late-exec recovery runs (#211 S4).
    #[cfg(feature = "staging-trust")]
    refuse_exec: bool,
    /// The listening sockets of a socket-activated server, by name (D436, #892). Both the
    /// successor and the recovery image receive them on descriptors 3 and up, so a warm
    /// restart keeps every socket open. Set by [`replace`]; empty when the server bound its
    /// own sockets.
    listeners: Vec<(infraternal_shim::listen_fds::Name, std::os::fd::OwnedFd)>,
}
impl Replacement {
    /// Describe whether the selected image can receive a warm CA handoff.
    fn outcome(&self) -> &'static str {
        if self.warm_at_request { "warm" } else { "cold" }
    }
    /// Pin the requested executable and the current image for recovery, keeping the key source.
    ///
    /// No CA material leaves the source here: both frames are built by `export_ca` right before
    /// their exec, so an unlock that lands while the runtime shuts down still reaches the
    /// successor. Both images stay open until the selected image is executed.
    /// # Errors
    /// Returns an error if the current image cannot be opened for recovery.
    pub(crate) fn new(
        binary: crate::restart_binary::Opened,
        source: Option<std::sync::Arc<dyn infraternal_server::ca::CaKeySource>>,
    ) -> io::Result<Self> {
        // Pin recovery before dropping the serving future.
        let recovery = crate::restart_binary::Opened::running()?;
        Ok(Self::with_recovery(binary, recovery, source))
    }

    /// Assemble a replacement from the selected image and an already pinned recovery image.
    ///
    /// Split from [`Replacement::new`] so tests can pass signed fixture images: a debug test
    /// executable is larger than the running-image bound `Opened::running` enforces.
    fn with_recovery(
        binary: crate::restart_binary::Opened,
        recovery: crate::restart_binary::Opened,
        source: Option<std::sync::Arc<dyn infraternal_server::ca::CaKeySource>>,
    ) -> Self {
        // A cheap probe for the reply only; the material it clones is dropped at once.
        let warm_at_request =
            binary.warm && source.as_ref().is_some_and(|source| source.load().is_ok());
        Self {
            binary,
            source,
            warm_at_request,
            input: None,
            recovery,
            recovery_input: None,
            hold: None,
            #[cfg(feature = "staging-trust")]
            refuse_exec: false,
            listeners: Vec::new(),
        }
    }

    /// Build one image's CA frame from the source's current state, or `None` to start cold.
    ///
    /// Called once per image, immediately before that image executes. A locked source, a cold-only
    /// image or a failed export all mean a cold start (D217: a failed handoff stays locked).
    fn export_ca(
        source: Option<&std::sync::Arc<dyn infraternal_server::ca::CaKeySource>>,
        image: &crate::restart_binary::Opened,
    ) -> Option<std::os::unix::net::UnixStream> {
        if !image.warm {
            return None;
        }
        source.and_then(|source| infraternal_server::ca_handoff::prepare(source.as_ref()).ok())
    }

    /// Exec the successor with a CA frame exported now; if that is refused, exec the pinned
    /// running image instead, with its own frame. Returns only when both execs failed.
    /// Anything in `hold` (an update's folder lock and verified file) lives until then and is
    /// closed by the exec. Both images get the same listening sockets; when both execs
    /// failed, the sockets go back to `main` for the in-process restart.
    pub(crate) fn exec(mut self) -> io::Error {
        let _hold = self.hold.take();
        // Built here, after shutdown, so a late unlock still counts (#559).
        self.input = Self::export_ca(self.source.as_ref(), &self.binary);
        #[cfg(feature = "staging-trust")]
        let error = if self.refuse_exec {
            io::ErrorKind::PermissionDenied.into()
        } else {
            execute_image(&self.binary, self.input.as_ref(), &self.listeners)
        };
        #[cfg(not(feature = "staging-trust"))]
        let error = execute_image(&self.binary, self.input.as_ref(), &self.listeners);
        drop(self.input.take());
        tracing::warn!(error_kind = ?error.kind(), outcome = "recovering", "invalid image refused; recovering current image");
        // The first receiver may have been mapped to stdin. A separate frame is
        // essential: failed exec must never reuse or partially consume that frame.
        self.recovery_input = Self::export_ca(self.source.as_ref(), &self.recovery);
        let error = execute_image(
            &self.recovery,
            self.recovery_input.as_ref(),
            &self.listeners,
        );
        crate::readopt_listeners(std::mem::take(&mut self.listeners));
        error
    }
}

/// Replace this process with exactly the checked inode of `binary`, passing the
/// same arguments and environment and `input` (or `/dev/null`) as stdin. Only
/// returns when the kernel refused the exec, with the reason, so the caller can
/// recover.
///
/// `listeners` are a socket-activated server's listening sockets; the new image
/// receives them on descriptors 3 and up with `LISTEN_*` set (D436, #892). They
/// stay open here whatever happens, so a recovery exec can pass them again.
fn execute_image(
    binary: &crate::restart_binary::Opened,
    input: Option<&std::os::unix::net::UnixStream>,
    listeners: &[(infraternal_shim::listen_fds::Name, std::os::fd::OwnedFd)],
) -> io::Error {
    use std::os::fd::AsFd as _;
    let listeners = listeners
        .iter()
        .map(|(name, fd)| (*name, fd.as_fd()))
        .collect::<Vec<_>>();
    let execute = || -> io::Result<()> {
        let argv = std::iter::once(binary.path.as_os_str().to_owned())
            .chain(std::env::args_os().skip(1))
            .map(|argument| {
                CString::new(argument.as_bytes()).map_err(|_| io::ErrorKind::InvalidInput.into())
            })
            .collect::<io::Result<Vec<_>>>()?;
        let environment = std::env::vars_os()
            .map(|(key, value)| {
                let mut entry = key.as_bytes().to_vec();
                entry.push(b'=');
                entry.extend_from_slice(value.as_bytes());
                CString::new(entry).map_err(|_| io::ErrorKind::InvalidInput.into())
            })
            .collect::<io::Result<Vec<_>>>()?;
        // Retain ownership through exec: open may itself return fd0 when
        // cleanup previously closed stdin. Dropping that File would close it.
        let null = if input.is_none() {
            Some(std::fs::File::open("/dev/null")?)
        } else {
            None
        };
        if let Some(input) = input {
            nix::unistd::dup2_stdin(input)?;
        } else {
            nix::unistd::dup2_stdin(null.as_ref().ok_or(io::ErrorKind::Other)?)?;
        }
        // dup2(oldfd, oldfd) preserves CLOEXEC. Stdin must survive even when
        // the newly opened null input was already descriptor zero.
        nix::fcntl::fcntl(
            std::io::stdin(),
            nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::empty()),
        )?;

        // Execute exactly the checked inode; no pathname lookup occurs after
        // exporting the CA. O_CLOEXEC closes this fd in the successor.
        queue_reload()?;
        // The new image records its launcher's transparent-huge-page policy
        // at startup and gives it to the shells it starts. Hand it the policy
        // this server was started with, not the opt-out the mesh engine took
        // for this process; a refused exec gets the opt-out back (#522).
        #[cfg(target_os = "linux")]
        infraternal_shim::with_launcher_thp(|| {
            binary
                .image
                .execute_with_listeners(&argv, &environment, &listeners)
        })?;
        #[cfg(not(target_os = "linux"))]
        binary
            .image
            .execute_with_listeners(&argv, &environment, &listeners)?;
        Ok(())
    };
    execute()
        .err()
        .unwrap_or_else(|| io::ErrorKind::Other.into())
}

/// Turn the auto-updater's switch request into a warm replacement (#211 S4; D217, D295).
///
/// **Forward:** the installed release is admitted from the updater's verified open
/// file (never reopened by path), with its signature checked again on the sealed copy.
/// **Undo:** the kept previous image is admitted only if its SHA-256 is the one the
/// previous release recorded for itself, and it gets its own argv\[0\] back.
///
/// Either way, if this process holds the unlocked CA, the replacement must receive it
/// (an update never locks the CA, D217). Otherwise the request is refused and the
/// server keeps serving. Returns the replacement to exec, or `None` after a refusal
/// (which has already been answered).
#[cfg(feature = "release")]
pub(crate) fn switch(
    request: infraternal_server::update_apply::SwitchRequest,
    source: Option<&std::sync::Arc<dyn infraternal_server::ca::CaKeySource>>,
) -> Option<Replacement> {
    use infraternal_server::update_apply::{SwitchRequest, ca_warm, image_digest};
    // The frame itself is built at exec (#559); admission checks that the image is warm-capable
    // and the source unlocked now.
    let keeps_ca = |replacement: &Replacement| !ca_warm() || replacement.warm_at_request;
    match request {
        SwitchRequest::Apply { switch, reply } => {
            let admitted = crate::restart_binary::Opened::from_verified(
                switch.file(),
                switch.path().to_owned(),
            )
            .and_then(|binary| Replacement::new(binary, source.cloned()))
            .ok()
            .filter(keeps_ca);
            let Some(mut replacement) = admitted else {
                record_request("update", None, Some(switch.path()), "refused");
                let _ = reply.send(Err(switch));
                return None;
            };
            record_request("update", None, Some(switch.path()), replacement.outcome());
            #[cfg(feature = "staging-trust")]
            {
                use infraternal_server::update_apply::{StagingFault, staging_fault};
                replacement.refuse_exec =
                    staging_fault(switch.version()) == Some(StagingFault::Exec);
            }
            let _ = reply.send(Ok(()));
            replacement.hold = Some(Box::new(switch));
            Some(replacement)
        }
        SwitchRequest::Undo { undo, reply } => {
            let admitted =
                crate::restart_binary::Opened::open_with(undo.image.clone(), |file, _| {
                    (image_digest(file).map_err(|_| io::ErrorKind::InvalidData)? == undo.sha256)
                        .then_some(())
                        .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
                })
                .map(|mut binary| {
                    binary.path.clone_from(&undo.path);
                    binary
                })
                .and_then(|binary| Replacement::new(binary, source.cloned()))
                .ok()
                .filter(keeps_ca);
            let Some(replacement) = admitted else {
                record_request("update-undo", None, Some(&undo.image), "refused");
                let _ = reply.send(Err(()));
                return None;
            };
            record_request("update-undo", None, Some(&undo.path), replacement.outcome());
            let _ = reply.send(Ok(()));
            Some(replacement)
        }
    }
}

/// The warm undo for a new release on trial whose serving failed at startup (#211 S4).
///
/// Builds the same undo request a failed health check sends and admits it with
/// [`switch`], so the previous release comes back in this process with the CA (D217)
/// and restores its database copy (D295). Returns `None` when this process is not on
/// trial or the undo was refused; the caller then returns the serving error as before.
#[cfg(feature = "release")]
pub(crate) fn failed_start(
    source: Option<&std::sync::Arc<dyn infraternal_server::ca::CaKeySource>>,
    data: &Path,
) -> Option<Replacement> {
    let undo = infraternal_server::update_apply::failed_start_undo(data)?;
    let (reply, _answer) = tokio::sync::oneshot::channel();
    switch(
        infraternal_server::update_apply::SwitchRequest::Undo { undo, reply },
        source,
    )
}

/// Report one local restart request using the shared action definition.
pub(crate) fn run(
    runtime: &tokio::runtime::Runtime,
    data: &Path,
    options: &Options,
    json: bool,
) -> std::process::ExitCode {
    match crate::block_on(runtime, async {
        tokio::time::timeout(
            Duration::from_secs(5),
            request(data, options.binary.as_deref()),
        )
        .await
    }) {
        Ok(Ok(warm)) => super::output::done(
            json,
            infraternal_plugin_remote::RESTART.id,
            "requested",
            if warm {
                "Server replacement requested with CA handoff"
            } else {
                "Server replacement requested cold (CA locked)"
            },
            "infraternal status",
        ),
        _ => super::output::refuse(
            json,
            infraternal_plugin_remote::RESTART.id,
            "Server replacement refused",
            "Run this as the account that runs the server, with its --data directory and an executable --binary.",
            Exit::NotAllowed,
        ),
    }
}

/// Cancel old runtime tasks/listeners before exec; independent PTY shims survive.
///
/// `listeners` are the socket-activated server's own copies of its listening sockets
/// (`InheritedListeners::for_restart`), empty when it bound its own. The runtime's
/// descriptors close with the runtime; these copies keep every socket open through the exec
/// and reach the new image (D436, #892). If no image can be executed they go back to `main`,
/// so the in-process restart serves the same sockets.
pub(crate) fn replace(
    runtime: tokio::runtime::Runtime,
    mut replacement: Replacement,
    listeners: Vec<(infraternal_shim::listen_fds::Name, std::os::fd::OwnedFd)>,
    json: bool,
) -> std::process::ExitCode {
    replacement.listeners = listeners;
    shutdown_runtime(runtime);
    let target = replacement.binary.path.clone();
    let error = replacement.exec();
    tracing::error!(target = ?target, error_kind = ?error.kind(), outcome = "recovering_in_process", json, "replacement and recovery exec refused; resuming current code");
    // If even the pinned old image cannot exec (for example kernel resource
    // pressure), retain its prepared stdin and dispatch the same invocation in
    // the already-loaded code. Normal recovery never returns from fexecve.
    super::run_invocation()
}

#[cfg(test)]
#[path = "restart_tests.rs"]
mod tests;

/// Blocking cleanup has its own SIGKILL/reap deadline; exec cannot wait forever.
fn shutdown_runtime(runtime: tokio::runtime::Runtime) {
    runtime.shutdown_timeout(Duration::from_secs(4));
}

/// Block before spawning threads or exec; pending reloads cannot hit a default
/// disposition in the successor's loader/startup window.
pub(crate) fn queue_reload() -> io::Result<()> {
    let mut mask = nix::sys::signal::SigSet::empty();
    mask.add(nix::sys::signal::Signal::SIGHUP);
    nix::sys::signal::sigprocmask(nix::sys::signal::SigmaskHow::SIG_BLOCK, Some(&mask), None)?;
    Ok(())
}

/// Peer identity comes only from `SO_PEERCRED`; SIGHUP has no such credentials.
/// Debug path formatting escapes newline/control characters in human logs.
fn record_request(
    origin: &str,
    peer: Option<&tokio::net::unix::UCred>,
    target: Option<&Path>,
    outcome: &str,
) {
    let pid = peer.and_then(tokio::net::unix::UCred::pid);
    let uid = peer.map(tokio::net::unix::UCred::uid);
    tracing::info!(service_pid = std::process::id(), request_pid = ?pid, request_uid = ?uid, target = ?target,
        outcome, origin, "server_restart_request");
}

/// Same-PID restart recovery tests; every one needs Linux (sealed exec, `/proc`).
#[cfg(all(test, target_os = "linux"))]
#[path = "restart_recovery_tests.rs"]
mod recovery_tests;
