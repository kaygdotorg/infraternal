//! Durable person-to-terminal ownership for inherited rootless host logins [D18,D240,D247].
//!
//! Records precede spawn under the person lock. Cleanup authenticates each shim
//! and waits for shell-reaping proof; a missing socket alone never proves exit.
#![forbid(unsafe_code)]

use crate::sessions::{self, Manager, Reader, Session};
use infraternal_shim::frame::{Frame, SHELL_CLEANUP};
use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};
use std::{
    fs::{self, File},
    io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

/// An unsuccessful spawn removes its reservation; after spawn the record must
/// survive cancellation, so a later revocation can find the detached shim.
pub(crate) struct Reservation {
    /// A failed or cancelled launch removes its unconsumed reservation first.
    path: Option<PathBuf>,
    /// The pre-PTY marker held until its descriptor has reached the launcher.
    #[cfg(target_os = "macos")]
    proof: Option<(PathBuf, File)>,
    /// Release the person fence only after the record cleanup above.
    _person: crate::logins::PersonGuard,
}
impl Reservation {
    /// The shim has started: the record must now survive this reservation. Returns its path so a
    /// launch that later fails can retire it once the terminal is proven stopped.
    pub(crate) fn spawned(&mut self) -> Option<PathBuf> {
        #[cfg(target_os = "macos")]
        drop(self.proof.take());
        self.path.take()
    }

    /// Transfer the lock to the launcher before it can detach.
    #[cfg(target_os = "macos")]
    pub(crate) fn inherit_proof(&self, command: &mut std::process::Command) -> io::Result<()> {
        let (_, file) = self.proof.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
        let descriptor = infraternal_shim::inherit_child_descriptor(command, file)?;
        command.arg("--lifeline-fd").arg(descriptor.to_string());
        Ok(())
    }
}
impl Drop for Reservation {
    /// Remove an unconsumed record before the owned person fence is released.
    fn drop(&mut self) {
        if let Some(path) = &self.path {
            let _ = fs::remove_file(path);
        }
        #[cfg(target_os = "macos")]
        if let Some((path, _file)) = self.proof.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Reserve ownership durably before spawn, without occupying the host reactor.
/// The returned reservation owns the launch fence. Cancellation releases an
/// unstarted job's fence; an executing write retains it through record cleanup.
pub(crate) async fn reserve(
    state: &Path,
    person: uuid::Uuid,
    id: uuid::Uuid,
    person_guard: crate::logins::PersonGuard,
) -> io::Result<Reservation> {
    let admission = crate::durable_io::admit()?;
    let state = state.to_owned();
    admission
        .run(move || {
            let directory = state.join("infraternal-login-locks");
            let path = directory.join(format!("{}-{}.terminal", person.simple(), id.simple()));
            let mut reservation = Reservation {
                path: None,
                #[cfg(target_os = "macos")]
                proof: {
                    let marker = infraternal_shim::launch_proof::path(&state, id.into_bytes());
                    let lock = infraternal_shim::launch_proof::create(&marker)?;
                    Some((marker, lock))
                },
                _person: person_guard,
            };
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(nix::libc::O_NOFOLLOW)
                .open(&path)?;
            reservation.path = Some(path);
            #[cfg(test)]
            crate::durable_tests::hold(&state);
            file.sync_all()?;
            File::open(directory)?.sync_all()?;
            Ok(reservation)
        })
        .await?
        .0
}

/// Reserve ownership under the person fence before launching an inherited shell.
/// On macOS the shim starts inside the existing GUI login (D335).
///
/// `id` names the session when the caller was given one: a browser mesh open, whose id the
/// coordinator chose (#893). The launch refuses an id whose socket already exists, and the
/// durable reservation refuses a second launch of the same id, so a named id never reaches
/// a shell twice. `None` makes a fresh id.
#[cold]
pub(crate) async fn launch(
    exe: &Path,
    state: &Path,
    manager: Manager,
    person: uuid::Uuid,
    uid: u32,
    cols: u16,
    rows: u16,
    id: Option<uuid::Uuid>,
) -> io::Result<Session> {
    let person_guard = crate::logins::rootless_launch_guard(state, person).await?;
    sessions::launch_rootless_person(
        exe,
        state,
        manager,
        uid,
        cols,
        rows,
        person,
        person_guard,
        id,
    )
    .await
}

/// Clean up the person's shells (each stop step hang-bounded), then await
/// directory durability.
/// A supplied person fence stays owned until the blocking sync finishes, including
/// when the caller is cancelled; a busy disk delays only this operation's reply.
/// Admission is retained from marker publication so cleanup never needs another
/// queue slot. Once cleanup starts, its bounded task finishes the directory sync.
#[cold]
pub(crate) async fn revoke(
    state: &Path,
    person: uuid::Uuid,
    person_guard: Option<crate::logins::PersonGuard>,
    admission: crate::durable_io::Admission,
) -> io::Result<()> {
    let state = state.to_owned();
    tokio::spawn(async move {
        // No clock covers the whole cleanup: each shell stop bounds its own
        // progress steps (`stop`, `STOP_STEP_HANG`). A whole-cleanup deadline
        // failed revocations on a slow host while the shim was still working
        // (#355). The shim runs as the infraternal agent's own account (D18),
        // so its silence is a hang, not a hostile peer.
        let failure = cleanup(&state, person).await?;
        admission
            .run(move || {
                let _person = person_guard;
                #[cfg(test)]
                crate::durable_tests::hold(&state);
                File::open(state.join("infraternal-login-locks"))?.sync_all()?;
                failure.map_or(Ok(()), Err)
            })
            .await?
            .0
    })
    .await
    .map_err(io::Error::other)?
}

/// Authenticate and reap attributable shells, retaining cleanup failures.
#[cold]
async fn cleanup(state: &Path, person: uuid::Uuid) -> io::Result<Option<io::Error>> {
    let directory = state.join("infraternal-login-locks");
    let prefix = format!("{}-", person.simple());
    // Older inherited-account shims have no person record. Never acknowledge
    // cleanup while an unattributable terminal could belong to this person;
    // account-wide termination would also stop unrelated people.
    let owned = fs::read_dir(&directory)?
        .map(|entry| {
            let name = entry?.file_name();
            Ok(name
                .to_str()
                .and_then(|name| name.strip_suffix(".terminal"))
                .and_then(|name| name.rsplit_once('-'))
                .and_then(|(_, id)| uuid::Uuid::parse_str(id).ok()))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let mut failure = None;
    for entry in fs::read_dir(infraternal_shim::runtime_dir::session_dir(state))? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "sock") {
            let id = path
                .file_stem()
                .and_then(|name| name.to_str())
                .and_then(|name| uuid::Uuid::parse_str(name).ok());
            // A retiring shim releases attribution after sealing descendant
            // cleanup, before its socket guard unlinks the rendezvous.
            if id.is_none()
                || (!owned.contains(&id)
                    && infraternal_shim::ended::read(&path)?.is_none()
                    && !sessions::private_readiness(&path)?)
            {
                failure = Some(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "existing host login path has no person ownership record",
                ));
            }
        }
    }
    for entry in fs::read_dir(&directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(id) = name
            .strip_prefix(&prefix)
            .and_then(|value| value.strip_suffix(".terminal"))
        else {
            continue;
        };
        let id = uuid::Uuid::parse_str(id).map_err(io::Error::other)?;
        let metadata = match fs::symlink_metadata(entry.path()) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if !metadata.is_file()
            || metadata.uid() != nix::unistd::Uid::effective().as_raw()
            || metadata.mode() & 0o7777 != 0o600
            || metadata.len() != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe person terminal record",
            ));
        }
        let path = sessions::rendezvous(state, id.into_bytes());
        // An unavailable marker cannot prove exit. The authenticated stop
        // path can still complete cleanup from the shim or its sealed record.
        #[cfg(target_os = "macos")]
        if matches!(retire_unstarted(state, id, &entry.path()), Ok(true)) {
            continue;
        }
        match stop(path.clone(), id.into_bytes()).await {
            // Keep ownership while a viewer retains the ended shim: retrying
            // revocation must not mistake that same socket for an old terminal.
            Ok(()) if !path.exists() => match fs::remove_file(entry.path()) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            },
            Ok(()) => {}
            Err(error) => failure = Some(error),
        }
    }
    Ok(failure)
}

/// Retire an attributed launch only with a locked marker proving it never reached the PTY boundary.
///
/// Remove endpoints before attribution. The marker stays available until the reservation is gone,
/// including if the infraternal agent stops partway through the cleanup.
#[cfg(target_os = "macos")]
pub(crate) fn retire_unstarted(state: &Path, id: uuid::Uuid, record: &Path) -> io::Result<bool> {
    let marker = infraternal_shim::launch_proof::path(state, id.into_bytes());
    let Some(_proof) = infraternal_shim::launch_proof::completed(&marker)? else {
        return Ok(false);
    };
    let socket = sessions::rendezvous(state, id.into_bytes());
    let stop = socket.with_extension("stop");
    for path in [&socket, &stop, record, &marker] {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

/// Hang guard for each step of stopping one person's shell (D352 principle,
/// #355). It only detects a stuck shim, or a shell that cannot die (for
/// example one in uninterruptible sleep), and then this revocation attempt
/// fails. The person stays denied and the revocation owner retries
/// (`logins::revocations`), but the shell keeps running until an attempt
/// succeeds, so a slow but progressing host must not fail one.
const STOP_STEP_HANG: Duration = Duration::from_secs(60);

/// Runs one step of a shell stop under [`STOP_STEP_HANG`]; `what` names the
/// step in the timeout error.
async fn step<T>(
    what: &'static str,
    work: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::time::timeout(STOP_STEP_HANG, work)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, what))?
}

/// Stops the shell of the session whose rendezvous socket is `path`, and
/// returns only after the shim has proved the shell is gone.
///
/// The shim does the work: on the stop request it kills the shell, waits for
/// its exit, reaps it and retires adopted descendants, and only then writes
/// its proof (its Hello followed by `ShellStopped`). This side bounds each step
/// it can observe separately: connecting, delivering the request, and each
/// part of the proof. No clock covers the whole stop. A sealed exit record is
/// already proof, including when a shim publishes it as the exchange closes.
/// A closed endpoint without proof, a refusal or a hung step still fails.
async fn stop(path: PathBuf, id: [u8; 16]) -> io::Result<()> {
    // A stopped shell is not a finished command (#893, #770).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    crate::lifecycle::closing(id);
    if infraternal_shim::ended::read(&path)?.is_some() {
        return Ok(());
    }
    let result = stop_live(&path, id).await;
    // A shim can seal retirement after the first check and close before it
    // accepts this request or sends proof. A closed socket alone proves nothing.
    if result.as_ref().is_err_and(|error| {
        sessions::gone(error)
            || matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::UnexpectedEof
            )
    }) && infraternal_shim::ended::read(&path)?.is_some()
    {
        return Ok(());
    }
    result
}

/// Ask a running shim for proof over its dedicated endpoint or the older control link.
async fn stop_live(path: &Path, id: [u8; 16]) -> io::Result<()> {
    match step(
        "connect to the shell stop endpoint",
        tokio::net::UnixStream::connect(path.with_extension("stop")),
    )
    .await
    {
        Ok(mut peer) => {
            // This private endpoint has no ordinary link, decoder quota or
            // owner limit. Authenticate before requesting retirement.
            let credentials = peer.peer_cred()?;
            if credentials.uid() != 0 && credentials.uid() != nix::unistd::Uid::effective().as_raw()
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            step(
                "deliver the shell stop request",
                tokio::io::AsyncWriteExt::write_all(&mut peer, b"!"),
            )
            .await?;
            let mut reader = Reader::default();
            let hello = step("receive the shell stop proof", reader.read(&mut peer)).await?;
            if !matches!(hello, Frame::Hello {
                version: 1, caps: SHELL_CLEANUP, session, pid, ..
            } if session == id && i32::try_from(pid).ok() == credentials.pid())
            {
                return Err(io::Error::other("host login cleanup identity differs"));
            }
            if step("receive shell stop confirmation", reader.read(&mut peer)).await?
                != Frame::ShellStopped
            {
                return Err(io::Error::other(
                    "host login path did not confirm shell cleanup",
                ));
            }
            return Ok(());
        }
        Err(error) if sessions::gone(&error) => {}
        Err(error) => return Err(error),
    }
    // Older surviving shims retain the negotiated cleanup capability path. Failure at
    // their ordinary capacity remains an honest refusal, never exit proof.
    let mut session = step(
        "connect to the older shim",
        sessions::connect_with(path.to_owned(), id, SHELL_CLEANUP),
    )
    .await?;
    if session.caps != SHELL_CLEANUP {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "host login path cannot confirm shell cleanup",
        ));
    }
    step(
        "deliver the shell stop request",
        sessions::send(&mut session.peer, &Frame::StopShell),
    )
    .await?;
    if step(
        "receive shell stop confirmation",
        Reader::default().read(&mut session.peer),
    )
    .await?
        != Frame::ShellStopped
    {
        return Err(io::Error::other(
            "host login path did not confirm shell cleanup",
        ));
    }
    Ok(())
}

/// Rootless Mac launch proofs use a private state directory and never change the host login.
#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A stand-in launcher publishes its session and the PID of its test-owned process.
    /// The post-PTY form consumes launch proof and gives the child no launch descriptor.
    const PROOF_FIXTURE: &[u8] = br#"#!/bin/sh
while [ "$#" -gt 1 ]; do
    case "$1" in
        --session) session=$2; shift ;;
        --state) state=$2; shift ;;
        --lifeline-fd) proof=$2; shift ;;
    esac
    shift
done
if [ -f "$state/start-pty" ]; then
    marker="$state/infraternal-login-locks/$session.launch"
    if [ -e "$marker" ]; then /bin/unlink "$marker" || exit 24; fi
    (
        if [ -n "$proof" ]; then eval "exec $proof>&-"; fi
        : > "$state/pty-ready"
        exec /bin/sleep 20
    ) &
    child=$!
    attempts=0
    while [ ! -f "$state/pty-ready" ]; do
        [ "$attempts" -lt 200 ] || exit 25
        attempts=$((attempts + 1))
        /bin/sleep 0.01
    done
else
    /bin/sleep 20 &
    child=$!
fi
printf '%s %s\n' "$child" "$session" > "$state/holder.new"
/bin/mv "$state/holder.new" "$state/holder"
if [ -f "$state/start-pty" ]; then exit 23; fi
"#;

    /// Prepare a private login state with a launcher and the current server's grant.
    fn fixture(
        script: &[u8],
    ) -> (
        infraternal_test_support::SocketTempDir,
        PathBuf,
        PathBuf,
        uuid::Uuid,
    ) {
        assert!(!nix::unistd::Uid::effective().is_root());
        let directory = infraternal_test_support::SocketTempDir::new(
            "state/sessions/00000000000000000000000000000000.stop",
        )
        .unwrap();
        let root = sessions::state(Some(directory.path().join("state"))).unwrap();
        let launcher = root.join("fixture-launcher");
        fs::write(&launcher, script).unwrap();
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
        let person = uuid::Uuid::new_v4();
        crate::logins::synchronize(&root, person).unwrap();
        (directory, root, launcher, person)
    }

    /// Read the fixture's atomically published process identity after it has spawned.
    async fn fixture_holder(state: &Path) -> (nix::unistd::Pid, uuid::Uuid) {
        let path = state.join("holder");
        let marker = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match fs::read_to_string(&path) {
                    Ok(marker) => break marker,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => panic!("{error}"),
                }
                // sleep: the fixture creates its marker after starting the owned process.
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the launcher starts its fixture process");
        let (pid, id) = marker.trim().split_once(' ').unwrap();
        (
            nix::unistd::Pid::from_raw(pid.parse().unwrap()),
            uuid::Uuid::parse_str(id).unwrap(),
        )
    }

    /// Stop and observe exit of the process started by this fixture, by its published PID.
    async fn stop_fixture_holder(pid: nix::unistd::Pid, id: uuid::Uuid) {
        let mut exits = crate::process_exits::ProcessExits::default();
        assert!(
            exits
                .watch(id.into_bytes(), u32::try_from(pid.as_raw()).unwrap())
                .unwrap()
        );
        nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), exits.changed())
                .await
                .unwrap()
                .unwrap(),
            [id.into_bytes()],
        );
    }

    /// The launcher's exit cannot complete revocation once a terminal child may exist.
    #[tokio::test]
    async fn mac_launch_exit_cannot_retire_a_live_terminal_child() {
        let (_directory, root, launcher, person) = fixture(PROOF_FIXTURE);
        fs::write(root.join("start-pty"), []).unwrap();
        let uid = nix::unistd::Uid::effective().as_raw();
        let error = launch(
            &launcher,
            &root,
            Manager::Detached,
            person,
            uid,
            80,
            24,
            None,
        )
        .await
        .err()
        .expect("the fixture launcher exits after starting its child");
        assert!(error.to_string().contains("exit status: 23"), "{error}");
        let (pid, id) = fixture_holder(&root).await;
        let admission = crate::durable_io::admit().unwrap();
        let before_exit = revoke(&root, person, None, admission).await;
        stop_fixture_holder(pid, id).await;
        assert!(
            before_exit.is_err(),
            "revocation must wait for proof of terminal exit"
        );
        infraternal_shim::ended::record(&sessions::rendezvous(&root, id.into_bytes()), 0, 0)
            .unwrap();
        let admission = crate::durable_io::admit().unwrap();
        revoke(&root, person, None, admission).await.unwrap();
    }

    /// An abandoned pre-PTY launch can be retired after the launching runtime disappears.
    #[test]
    fn pre_pty_mac_launch_can_be_retired_after_agent_restart() {
        let (_directory, root, launcher, person) = fixture(PROOF_FIXTURE);
        let uid = nix::unistd::Uid::effective().as_raw();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (pid, id) = runtime.block_on(async {
            tokio::select! {
                result = launch(&launcher, &root, Manager::Detached, person, uid, 80, 24, None) => {
                    panic!("launch finished before cancellation: {:?}", result.err())
                }
                holder = fixture_holder(&root) => holder,
            }
        });
        drop(runtime);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let admission = crate::durable_io::admit().unwrap();
                assert!(revoke(&root, person, None, admission).await.is_err());
                stop_fixture_holder(pid, id).await;
                crate::logins::revoke(&root, Manager::Detached, person)
                    .await
                    .unwrap();
            });
    }

    /// A spawned launcher that exits before creating a shim must leave revocation possible.
    #[tokio::test]
    async fn failed_mac_shim_launch_leaves_login_revocable() {
        let (_directory, root, launcher, person) = fixture(b"#!/bin/sh\nexit 23\n");
        let uid = nix::unistd::Uid::effective().as_raw();
        let error = launch(
            &launcher,
            &root,
            Manager::Detached,
            person,
            uid,
            80,
            24,
            None,
        )
        .await
        .err()
        .expect("fixture exited after spawn");
        assert!(error.to_string().contains("exit status: 23"), "{error}");

        let records = root.join("infraternal-login-locks");
        tokio::time::timeout(Duration::from_secs(2), async {
            while fs::read_dir(&records).unwrap().any(|entry| {
                entry
                    .unwrap()
                    .path()
                    .extension()
                    .is_some_and(|ext| ext == "terminal")
            }) {
                // sleep: wait for the runtime to deliver the fixture launcher's pipe EOF.
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("failed launch record is retired");
        crate::logins::revoke(&root, Manager::Detached, person)
            .await
            .expect("revocation acknowledges the retired terminal");
    }

    /// Cancellation leaves a live shim attributable, so revocation can stop just that shim.
    #[tokio::test]
    async fn cancelled_mac_launch_keeps_its_live_shim_revocable() {
        let (_directory, root, launcher, person) = fixture(
            br#"#!/bin/sh
while [ "$#" -gt 1 ]; do
    case "$1" in
        --session) session=$2; shift ;;
        --state) state=$2; shift ;;
    esac
    shift
done
# The detached stand-in retains the launcher's writer until the stop request.
/bin/sleep 20 &
printf '%s %s\n' "$!" "$session" > "$state/holder.new"
/bin/mv "$state/holder.new" "$state/holder"
"#,
        );
        let uid = nix::unistd::Uid::effective().as_raw();
        let marker = root.join("holder");
        let mut launching = Box::pin(launch(
            &launcher,
            &root,
            Manager::Detached,
            person,
            uid,
            80,
            24,
            None,
        ));
        let marker = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                result = &mut launching => panic!("shim returned before cancellation: {:?}", result.err()),
                marker = async {
                    loop {
                        match fs::read_to_string(&marker) {
                            Ok(marker) => break marker,
                            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                            Err(error) => panic!("{error}"),
                        }
                        // sleep: wait until the private fixture's holder starts.
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                } => marker,
            }
        })
        .await
        .expect("the launcher starts the holder");
        drop(launching);
        let (pid, id) = marker.trim().split_once(' ').unwrap();
        let pid = nix::unistd::Pid::from_raw(pid.parse().unwrap());
        let id = uuid::Uuid::parse_str(id).unwrap();
        let mut exits = crate::process_exits::ProcessExits::default();
        assert!(
            exits
                .watch(id.into_bytes(), u32::try_from(pid.as_raw()).unwrap())
                .unwrap()
        );
        let owned = root.join("infraternal-login-locks").join(format!(
            "{}-{}.terminal",
            person.simple(),
            id.simple()
        ));
        assert!(owned.exists());
        let endpoint = sessions::rendezvous(&root, id.into_bytes()).with_extension("stop");
        let listener = tokio::net::UnixListener::bind(endpoint).unwrap();

        let unrelated = uuid::Uuid::new_v4();
        let other_id = uuid::Uuid::new_v4();
        crate::logins::synchronize(&root, unrelated).unwrap();
        let guard = crate::logins::rootless_launch_guard(&root, unrelated)
            .await
            .unwrap();
        let other_record = reserve(&root, unrelated, other_id, guard)
            .await
            .unwrap()
            .spawned()
            .unwrap();
        let other_socket = sessions::rendezvous(&root, other_id.into_bytes());
        let _unrelated = tokio::net::UnixListener::bind(&other_socket).unwrap();

        let proof = async {
            use tokio::io::AsyncReadExt;
            let (mut peer, _) = listener.accept().await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), b'!');
            nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
            assert_eq!(exits.changed().await.unwrap(), [id.into_bytes()]);
            sessions::send(
                &mut peer,
                &Frame::Hello {
                    version: 1,
                    caps: SHELL_CLEANUP,
                    session: id.into_bytes(),
                    pid: std::process::id(),
                    cols: 80,
                    rows: 24,
                    created: 0,
                    head: 0,
                    start: 0,
                },
            )
            .await
            .unwrap();
            sessions::send(&mut peer, &Frame::ShellStopped)
                .await
                .unwrap();
        };
        let ((), revoked) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                proof,
                crate::logins::revoke(&root, Manager::Detached, person)
            )
        })
        .await
        .expect("revocation reaches the surviving fixture shim");
        revoked.unwrap();
        assert!(!owned.exists());
        assert!(other_record.exists());
        assert!(other_socket.exists());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    //! Linux-only cleanup coverage refuses unsupported peers without inventing exit proof.
    use super::*;
    use infraternal_test_support::SocketTempDir;

    /// Gives one rootless-session fixture a private root that fits its socket suffix.
    fn socket_fixture_root(suffix: impl AsRef<Path>) -> SocketTempDir {
        let requested = PathBuf::from(std::env::var_os("HOME").unwrap())
            .join(".cache/codex-scratch/real-logins");
        SocketTempDir::in_root(requested, suffix).unwrap()
    }

    /// A private state root with one recorded terminal of `person` and a fake
    /// shim stop endpoint for it. Returns the root, the endpoint listener and
    /// the terminal id.
    fn revocation_fixture(
        person: uuid::Uuid,
    ) -> (SocketTempDir, PathBuf, tokio::net::UnixListener, [u8; 16]) {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let directory = socket_fixture_root("sessions/00000000000000000000000000000000.stop");
        let root = directory.path().to_path_buf();
        for directory in ["sessions", "infraternal-login-locks"] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(root.join(directory))
                .unwrap();
        }
        let id = uuid::Uuid::new_v4();
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("infraternal-login-locks").join(format!(
                "{}-{}.terminal",
                person.simple(),
                id.simple()
            )))
            .unwrap();
        let endpoint = sessions::rendezvous(&root, id.into_bytes()).with_extension("stop");
        let listener = tokio::net::UnixListener::bind(endpoint).unwrap();
        (directory, root, listener, id.into_bytes())
    }

    /// A slow but progressing shell stop still revokes access. The fake shim
    /// sends its stop proof 8 s after the request, as a loaded host can: past
    /// the former 3 s stop deadline and the former 5 s whole-revoke deadline,
    /// both of which refused the revocation and left access in place (#355).
    /// Paused tokio time makes the schedule exact and the test instant.
    #[tokio::test(start_paused = true)]
    async fn slow_but_progressing_shell_stop_still_revokes() {
        if nix::unistd::Uid::effective().is_root() {
            return; // Root uses the login-unit path, not rootless records.
        }
        let person = uuid::Uuid::new_v4();
        let (_directory, root, listener, id) = revocation_fixture(person);
        let shim = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut request = [0];
            tokio::io::AsyncReadExt::read_exact(&mut peer, &mut request)
                .await
                .unwrap();
            assert_eq!(&request, b"!");
            // sleep: simulates a slow shim (virtual under paused tokio time).
            tokio::time::sleep(Duration::from_secs(8)).await;
            let hello = Frame::Hello {
                version: 1,
                caps: SHELL_CLEANUP,
                session: id,
                pid: std::process::id(),
                cols: 80,
                rows: 24,
                created: 0,
                head: 0,
                start: 0,
            };
            sessions::send(&mut peer, &hello).await.unwrap();
            sessions::send(&mut peer, &Frame::ShellStopped)
                .await
                .unwrap();
        });
        let revoked = crate::logins::revoke(&root, Manager::Detached, person).await;
        shim.await.unwrap();
        fs::remove_dir_all(&root).unwrap();
        revoked.unwrap();
    }

    /// A shell that never dies still ends in the refusal path: the fake shim
    /// takes the stop request and never proves the shell gone, so revocation
    /// fails at the step's hang bound instead of acknowledging cleanup.
    #[tokio::test(start_paused = true)]
    async fn shell_that_never_stops_still_refuses_revocation() {
        if nix::unistd::Uid::effective().is_root() {
            return;
        }
        let person = uuid::Uuid::new_v4();
        let (_directory, root, listener, _) = revocation_fixture(person);
        let shim = tokio::spawn(async move {
            let (peer, _) = listener.accept().await.unwrap();
            let _held = peer;
            std::future::pending::<()>().await;
        });
        let revoked = crate::logins::revoke(&root, Manager::Detached, person).await;
        shim.abort();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(revoked.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    /// A shim can publish its exit proof and close while a stop request is in flight.
    #[tokio::test]
    async fn a_stop_exchange_closed_by_retirement_requires_a_sealed_record() {
        use tokio::io::AsyncReadExt;

        for sealed in [false, true] {
            let directory = socket_fixture_root("shim.stop");
            let path = directory.path().join("shim.sock");
            let listener = tokio::net::UnixListener::bind(path.with_extension("stop")).unwrap();
            let socket = path.clone();
            let shim = tokio::spawn(async move {
                let (mut peer, _) = listener.accept().await.unwrap();
                let mut request = [0];
                peer.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, b"!");
                if sealed {
                    infraternal_shim::ended::record(&socket, -9, 0).unwrap();
                }
                // Dropping the peer simulates retirement before any reply.
            });
            let result = stop(path, uuid::Uuid::new_v4().into_bytes()).await;
            shim.await.unwrap();
            if sealed {
                result.unwrap();
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
            }
        }
    }

    /// Dedicated cleanup counts as confirmed only with the bound identity and proof that the shim
    /// was reaped.
    #[tokio::test]
    async fn dedicated_cleanup_requires_bound_identity_and_reaping_proof() {
        for case in 0..5 {
            let directory = socket_fixture_root("shim.stop");
            let root = directory.path().to_path_buf();
            fs::create_dir_all(&root).unwrap();
            let path = root.join("shim.sock");
            let id = uuid::Uuid::new_v4().into_bytes();
            let listener = tokio::net::UnixListener::bind(path.with_extension("stop")).unwrap();
            let server = tokio::spawn(async move {
                let (mut peer, _) = listener.accept().await.unwrap();
                let mut request = [0];
                tokio::io::AsyncReadExt::read_exact(&mut peer, &mut request)
                    .await
                    .unwrap();
                assert_eq!(&request, b"!");
                sessions::send(
                    &mut peer,
                    &Frame::Hello {
                        version: 1,
                        caps: if case == 0 { 0 } else { SHELL_CLEANUP },
                        session: if case == 1 { [0; 16] } else { id },
                        pid: std::process::id() + u32::from(case == 2),
                        cols: 80,
                        rows: 24,
                        created: 0,
                        head: 0,
                        start: 0,
                    },
                )
                .await
                .unwrap();
                // Invalid identity can close before the second send. A valid
                // greeting alone must still never stand in for reaping proof.
                let _ = sessions::send(
                    &mut peer,
                    &if case == 3 {
                        Frame::Exited(0, 0)
                    } else {
                        Frame::ShellStopped
                    },
                )
                .await;
            });
            assert_eq!(stop(path, id).await.is_ok(), case == 4);
            server.await.unwrap();
            fs::remove_dir_all(root).unwrap();
        }
    }

    /// A shim that does not support cleanup, or a reply that does not match, never confirms it.
    #[tokio::test]
    async fn unsupported_or_wrong_reply_never_confirms_cleanup() {
        for caps in [0, SHELL_CLEANUP] {
            let directory = socket_fixture_root("shim.sock");
            let root = directory.path().to_path_buf();
            fs::create_dir_all(&root).unwrap();
            let path = root.join("shim.sock");
            let id = uuid::Uuid::new_v4().into_bytes();
            let listener = tokio::net::UnixListener::bind(&path).unwrap();
            let server = tokio::spawn(async move {
                let (mut peer, _) = listener.accept().await.unwrap();
                sessions::send(
                    &mut peer,
                    &Frame::Hello {
                        version: 1,
                        caps,
                        session: id,
                        pid: std::process::id(),
                        cols: 80,
                        rows: 24,
                        created: 0,
                        head: 0,
                        start: 0,
                    },
                )
                .await
                .unwrap();
                let mut reader = Reader::default();
                assert_eq!(reader.read(&mut peer).await.unwrap(), Frame::Attach(caps));
                if caps != 0 {
                    assert_eq!(reader.read(&mut peer).await.unwrap(), Frame::StopShell);
                    sessions::send(&mut peer, &Frame::Exited(0, 0))
                        .await
                        .unwrap();
                }
            });
            assert!(stop(path, id).await.is_err());
            server.await.unwrap();
            fs::remove_dir_all(root).unwrap();
        }
    }

    /// An unattributed terminal must prevent a successful person cleanup reply.
    #[tokio::test]
    async fn unattributed_older_terminal_never_confirms_person_cleanup() {
        let directory = socket_fixture_root("sessions/00000000000000000000000000000000.sock");
        let root = directory.path().to_path_buf();
        fs::create_dir_all(root.join("sessions")).unwrap();
        fs::create_dir(root.join("infraternal-login-locks")).unwrap();
        let path = sessions::rendezvous(&root, uuid::Uuid::new_v4().into_bytes());
        let _listener = tokio::net::UnixListener::bind(path).unwrap();
        assert_eq!(
            revoke(
                &root,
                uuid::Uuid::new_v4(),
                None,
                crate::durable_io::admit().unwrap()
            )
            .await
            .unwrap_err()
            .kind(),
            io::ErrorKind::Unsupported
        );
        fs::remove_dir_all(root).unwrap();
    }

    /// Only a trusted, private readiness record exempts an otherwise unattributed terminal.
    #[tokio::test]
    async fn only_private_empty_readiness_markers_exempt_unattributed_sockets() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let directory = socket_fixture_root("sessions/00000000000000000000000000000000.sock");
        let root = directory.path().to_path_buf();
        fs::create_dir_all(root.join("sessions")).unwrap();
        fs::create_dir(root.join("infraternal-login-locks")).unwrap();
        let path = sessions::rendezvous(&root, uuid::Uuid::new_v4().into_bytes());
        let _listener = tokio::net::UnixListener::bind(&path).unwrap();
        let marker = path.with_extension("readiness");
        let person = uuid::Uuid::new_v4();
        assert!(
            revoke(&root, person, None, crate::durable_io::admit().unwrap())
                .await
                .is_err()
        );
        fs::write(&marker, []).unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            revoke(&root, person, None, crate::durable_io::admit().unwrap())
                .await
                .is_ok()
        );
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            revoke(&root, person, None, crate::durable_io::admit().unwrap())
                .await
                .is_err()
        );
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&marker, b"invalid").unwrap();
        assert!(
            revoke(&root, person, None, crate::durable_io::admit().unwrap())
                .await
                .is_err()
        );
        fs::remove_file(&marker).unwrap();
        fs::create_dir(&marker).unwrap();
        assert!(
            revoke(&root, person, None, crate::durable_io::admit().unwrap())
                .await
                .is_err()
        );
        fs::remove_dir(&marker).unwrap();
        symlink("/dev/null", &marker).unwrap();
        assert!(
            revoke(&root, person, None, crate::durable_io::admit().unwrap())
                .await
                .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    /// A stale fixed probe loses both its socket and its private marker.
    #[tokio::test]
    async fn stale_probe_discovery_removes_its_readiness_marker() {
        let directory = socket_fixture_root("sessions/00000000000000000000000000000000.sock");
        let root = directory.path().to_path_buf();
        fs::create_dir_all(root.join("sessions")).unwrap();
        let path = sessions::rendezvous(&root, uuid::Uuid::new_v4().into_bytes());
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let marker = path.with_extension("readiness");
        fs::write(&marker, []).unwrap();
        fs::set_permissions(&marker, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        drop(listener);
        assert!(sessions::discover(&root).await.unwrap().is_empty());
        assert!(!path.exists());
        assert!(!marker.exists());
        // An abrupt stop between the two unlinks can leave only the marker.
        fs::write(&marker, []).unwrap();
        assert!(sessions::discover(&root).await.unwrap().is_empty());
        assert!(!marker.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn missing_rendezvous_without_exit_proof_is_not_success() {
        let path = PathBuf::from(std::env::var_os("HOME").unwrap())
            .join(".cache/codex-scratch/real-logins")
            .join(format!("{}.sock", uuid::Uuid::new_v4().simple()));
        assert!(stop(path, [0; 16]).await.is_err());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod durable_tests {
    //! Reservations and cleanup remain durable without occupying the reactor.
    use super::*;

    /// A reserved terminal is not reported until the held write has completed.
    #[tokio::test]
    async fn reservation_durable_write_leaves_the_reactor_responsive() {
        let root = crate::durable_tests::directory();
        fs::create_dir(root.join("infraternal-login-locks")).unwrap();
        let person = uuid::Uuid::new_v4();
        let reservation = crate::durable_tests::responsive(root.clone(), {
            let root = root.clone();
            async move {
                fs::set_permissions(
                    root.join("infraternal-login-locks"),
                    std::os::unix::fs::PermissionsExt::from_mode(0o700),
                )?;
                crate::logins::synchronize_at(&root, person)?;
                let guard = crate::logins::rootless_launch_guard(&root, person).await?;
                reserve(&root, person, uuid::Uuid::new_v4(), guard).await
            }
        })
        .await
        .unwrap();
        assert!(reservation.path.as_ref().unwrap().exists());
        drop(reservation);
        fs::remove_dir_all(root).unwrap();
    }

    /// Cleanup cannot report success before its directory write is durable.
    #[tokio::test]
    async fn cleanup_durable_write_leaves_the_reactor_responsive() {
        let root = crate::durable_tests::directory();
        fs::create_dir(root.join("infraternal-login-locks")).unwrap();
        fs::create_dir(root.join("sessions")).unwrap();
        crate::durable_tests::responsive(root.clone(), {
            let root = root.clone();
            async move {
                revoke(
                    &root,
                    uuid::Uuid::new_v4(),
                    None,
                    crate::durable_io::admit().unwrap(),
                )
                .await
            }
        })
        .await
        .unwrap();
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod named_id_tests {
    //! A rootless device opens a browser mesh shell under the id the coordinator chose (#893):
    //! that id is reserved once and never launched over a shell that already has it.
    use super::*;
    use infraternal_test_support::SocketTempDir;
    use std::os::unix::fs::DirBuilderExt as _;

    /// A private state root with the session and lock folders a rootless launch uses.
    fn state_root() -> (SocketTempDir, PathBuf) {
        let requested = PathBuf::from(std::env::var_os("HOME").unwrap())
            .join(".cache/codex-scratch/real-logins");
        let directory =
            SocketTempDir::in_root(requested, "sessions/00000000000000000000000000000000.sock")
                .unwrap();
        let root = directory.path().to_path_buf();
        for folder in ["sessions", "infraternal-login-locks"] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(root.join(folder))
                .unwrap();
        }
        (directory, root)
    }

    /// The record a reservation of `id` for `person` writes.
    fn record(root: &Path, person: uuid::Uuid, id: uuid::Uuid) -> PathBuf {
        root.join("infraternal-login-locks").join(format!(
            "{}-{}.terminal",
            person.simple(),
            id.simple()
        ))
    }

    /// A named id is reserved under exactly that id, and only once: after the first launch has
    /// taken its record, a second reservation of the same id is refused.
    #[tokio::test]
    async fn a_named_id_is_reserved_once() {
        let (_directory, root) = state_root();
        let person = uuid::Uuid::new_v4();
        let id = uuid::Uuid::new_v4();
        // A launch needs the server's grant for this person, as the daemon's sync gives one.
        crate::logins::synchronize_at(&root, person).unwrap();
        let guard = crate::logins::rootless_launch_guard(&root, person)
            .await
            .unwrap();
        let mut first = reserve(&root, person, id, guard).await.unwrap();
        // The shim started: the record now outlives the reservation, as a real launch's does.
        assert_eq!(first.spawned(), Some(record(&root, person, id)));
        drop(first);
        assert!(record(&root, person, id).exists());
        let guard = crate::logins::rootless_launch_guard(&root, person)
            .await
            .unwrap();
        let Err(error) = reserve(&root, person, id, guard).await else {
            panic!("a second reservation of one named id must be refused");
        };
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    }

    /// A launch whose named session already has a socket is refused before anything is
    /// reserved or spawned. Before #893 a rootless device refused every named id instead.
    #[tokio::test]
    async fn a_named_id_with_a_live_socket_is_refused_before_spawning() {
        let (_directory, root) = state_root();
        let person = uuid::Uuid::new_v4();
        let id = uuid::Uuid::new_v4();
        // Granted, so the only reason left to refuse is the live socket.
        crate::logins::synchronize_at(&root, person).unwrap();
        let _shim =
            std::os::unix::net::UnixListener::bind(sessions::rendezvous(&root, id.into_bytes()))
                .unwrap();
        let Err(error) = launch(
            Path::new("/nonexistent"),
            &root,
            Manager::Detached,
            person,
            nix::unistd::Uid::effective().as_raw(),
            80,
            24,
            Some(id),
        )
        .await
        else {
            panic!("a named id that already has a socket must be refused");
        };
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(!record(&root, person, id).exists());
    }
}
