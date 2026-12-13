//! The app file server, `infraternal __web-files` (D436, #892).
//!
//! The server runs as the unprivileged `infraternal-server` account. The web build it hands to browsers belongs to
//! root: each verified release is unpacked by the root release helper into `/var/lib/infraternal/releases/<v>/web`
//! (0755 folders, 0644 files). This small program reads those files as its own account, `infraternal-web`, and the
//! server forwards web requests to it (`web_assets::Forward`), so the server needs no access to release folders and
//! this program never sees a cookie or the database.
//!
//! **Sockets.** It is `Type=notify` and socket-activated. It binds nothing itself and expects exactly two listening
//! Unix sockets, picked by the names the socket units give them (`FileDescriptorName=`, read from `LISTEN_FDNAMES`):
//! - `http` ([`HTTP_SOCKET`]): HTTP/1.1 from the server (`SocketGroup=infraternal-server`, mode 0660);
//! - `reload` ([`RELOAD_SOCKET`]): root only (mode 0600). A connection from uid 0 that sends `RELOAD\n` makes this
//!   program read `installed.json` again; it answers `OK\n` once the new slots serve, or `ERR <reason>\n`.
//!
//! Each socket is checked before use: a listening `SOCK_STREAM` Unix socket bound to exactly its expected path.
//!
//! **Slots.** At most two web builds are loaded at once: the `current` release's and, during an update, the `trial`
//! release's, as root's `installed.json` names them. The server picks one per request with the slot header (see
//! `web_assets::Slot`); it never names a path. Every folder on the way (`releases`, `<v>`, `<v>/web`) must be a real
//! folder owned by root that no group or other can write. A folder's router, and with it the fingerprint of its
//! bundle (`web_assets::router`), is reused across reloads while the version stays in a slot, so a reload hashes
//! only a release that was not loaded before. A reload that fails keeps the slots that were serving.
//!
//! Dev and unsigned `--system` builds have no `installed.json`; for them `--web-root <folder>` serves one fixed,
//! root-owned web build as the `current` slot (plan r4 G7).
//!
//! **Taking the sockets without `unsafe`.** The workspace forbids `unsafe`, and turning an inherited descriptor
//! number into an owned handle normally needs it. This program instead asks the kernel for a fresh duplicate with
//! `pidfd_getfd` on its own process (Linux 5.6 and later), which returns an owned, close-on-exec descriptor. The
//! inherited numbers stay open and unused for the life of the process; that is harmless because it never starts
//! another program. For the same reason the `LISTEN_*` variables are left in the environment (removing them is
//! `unsafe` in this edition, and nothing here could inherit them).
//!
//! **Order with the release helper (plan r5 H2, r6 I3).** The helper writes `installed.json`, then calls
//! [`reload_if_running`], then answers the server. So by the time the server switches to the trial slot, this program
//! already serves it.

use crate::web_assets::{self, SLOT_HEADER, Slot};
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::StatusCode,
    response::Response,
};
use infraternal_plugin_release::{
    installed,
    retention::{DirCheck, ROOT_RELEASE_OWNER, verify_root_release_dir},
};
use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read as _, Write as _},
    os::{
        fd::{OwnedFd, RawFd},
        unix::{
            ffi::OsStrExt as _,
            net::{UnixDatagram, UnixListener as StdUnixListener, UnixStream as StdUnixStream},
        },
    },
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{UnixListener, UnixStream},
};
use tower::ServiceExt as _;

/// The hidden subcommand the `infraternal-web.service` unit runs.
pub const COMMAND: &str = "__web-files";
/// The account the file server runs as. It owns nothing it serves.
pub const ACCOUNT: &str = "infraternal-web";
/// The service unit; the release helper asks systemd for its state before a reload.
pub const SERVICE: &str = "infraternal-web.service";
/// Where `infraternal-web.socket` listens for the server's HTTP requests.
pub const HTTP_SOCKET: &str = "/run/infraternal-web/http.sock";
/// Where `infraternal-web-reload.socket` listens for root's reload requests.
pub const RELOAD_SOCKET: &str = "/run/infraternal-web/reload.sock";
/// The `FileDescriptorName=` of the HTTP socket unit.
pub const HTTP_NAME: &str = "http";
/// The `FileDescriptorName=` of the reload socket unit.
pub const RELOAD_NAME: &str = "reload";
/// How long [`request_reload`] waits for the answer. A reload hashes at most one new web build of a few hundred
/// kilobytes, so this is generous; a file server that takes longer is stuck, and the caller only warns.
pub const RELOAD_WAIT: Duration = Duration::from_secs(30);

/// The only request the reload socket understands.
const RELOAD_REQUEST: &[u8] = b"RELOAD\n";
/// The most bytes read from a reload request, enough for [`RELOAD_REQUEST`] and a little more to tell it apart.
const REQUEST_LIMIT: usize = 16;
/// The most bytes read from a reload answer.
const ANSWER_LIMIT: u64 = 1024;
/// How long a reload connection may take to send its request or take its answer before it is dropped. Root's
/// helper sends at once; this only stops a stuck client from holding the one-at-a-time reload loop.
const RELOAD_IO_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the reload loop pauses after `accept` itself fails. Such failures are resource limits (out of
/// descriptors or memory); pausing lets them clear instead of spinning a core.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);
/// The first descriptor the service manager passes sockets on.
const FIRST_FD: RawFd = 3;
/// The folder inside a release that holds its web build.
const WEB_DIR: &str = "web";
/// The version label of a fixed `--web-root` build, which has no release name.
const FIXED_VERSION: &str = "fixed";
/// The most threads reading files at once. File reads run on blocking threads; a handful keeps the process small
/// (its memory is part of what D436 costs) while a page load's few dozen files still overlap.
const BLOCKING_THREADS: usize = 4;

/// Where the web builds come from.
#[derive(Clone, Debug)]
pub(crate) enum Source {
    /// Root's release folder: the slots are the `current` and `trial` releases its `installed.json` names.
    Releases {
        /// The release folder, `/var/lib/infraternal/releases` outside tests.
        dir: PathBuf,
        /// The uid that must own every folder and the record: root outside tests.
        owner: u32,
    },
    /// One fixed web build, served as the `current` slot (dev and unsigned builds).
    Fixed {
        /// The web build folder.
        root: PathBuf,
        /// The uid that must own it: root outside tests.
        owner: u32,
    },
}

/// One loaded web build.
#[derive(Clone)]
struct Served {
    /// The release it belongs to, or [`FIXED_VERSION`].
    version: String,
    /// The file service for its folder, with the bundle's fingerprint already taken.
    router: Router,
}

/// The web builds being served.
#[derive(Clone)]
pub(crate) struct Slots {
    /// The committed release's build.
    current: Served,
    /// The build of the release under trial, if there is one.
    trial: Option<Served>,
}

impl Slots {
    /// The router for `slot`, if that slot holds a build.
    fn router(&self, slot: Slot) -> Option<Router> {
        match slot {
            Slot::Current => Some(self.current.router.clone()),
            Slot::Trial => self.trial.as_ref().map(|served| served.router.clone()),
        }
    }

    /// The loaded build of `version`, if either slot holds it.
    fn find(&self, version: &str) -> Option<&Served> {
        std::iter::once(&self.current)
            .chain(self.trial.as_ref())
            .find(|served| served.version == version)
    }

    /// The versions in the `current` and `trial` slots, for tests and logs.
    pub(crate) fn versions(&self) -> (&str, Option<&str>) {
        (
            self.current.version.as_str(),
            self.trial.as_ref().map(|served| served.version.as_str()),
        )
    }
}

/// The file server's state: where builds come from, and the slots serving now.
pub(crate) struct Files {
    /// Where builds come from.
    source: Source,
    /// The slots serving now. A reload builds new slots off to the side and swaps them in.
    slots: RwLock<Arc<Slots>>,
}

impl Files {
    /// Loads the builds `source` names for the first time.
    /// # Errors
    /// As [`load`].
    pub(crate) fn new(source: Source) -> io::Result<Self> {
        let slots = load(&source, None)?;
        Ok(Self {
            source,
            slots: RwLock::new(Arc::new(slots)),
        })
    }

    /// The slots serving now.
    pub(crate) fn slots(&self) -> Arc<Slots> {
        Arc::clone(&*self.slots.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Reads the source again and swaps in the new slots. Blocking: it reads and hashes files.
    /// # Errors
    /// As [`load`]; the slots serving before stay in place.
    pub(crate) fn reload(&self) -> io::Result<()> {
        let previous = self.slots();
        let next = load(&self.source, Some(&previous))?;
        *self.slots.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(next);
        Ok(())
    }

    /// The HTTP app: each request is answered from the slot its [`SLOT_HEADER`] names (`current` without one).
    pub(crate) fn app(files: Arc<Self>) -> Router {
        Router::new().fallback(serve_slot).with_state(files)
    }
}

/// Answers one HTTP request from its slot's router. An unknown slot name is a `400`; a slot that holds no build (no
/// release is under trial) is a `503`, so the server learns the two disagree instead of getting another release's
/// files.
async fn serve_slot(State(files): State<Arc<Files>>, request: Request) -> Response {
    let slot = match request.headers().get(SLOT_HEADER) {
        None => Slot::Current,
        Some(value) => match Slot::parse(value.as_bytes()) {
            Some(slot) => slot,
            None => return status(StatusCode::BAD_REQUEST),
        },
    };
    let Some(router) = files.slots().router(slot) else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    match router.oneshot(request).await {
        Ok(response) => response,
        Err(never) => match never {},
    }
}

/// An empty answer with `code`.
fn status(code: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = code;
    response
}

/// Loads the slots `source` names, reusing the routers in `previous` for versions it already holds.
/// # Errors
/// A folder on the way is missing, is a link, belongs to someone else or can be written by group or other;
/// `installed.json` is missing or refused (see `installed::read_installed`).
pub(crate) fn load(source: &Source, previous: Option<&Slots>) -> io::Result<Slots> {
    match source {
        Source::Fixed { root, owner } => {
            root_folder(root, *owner)?;
            Ok(Slots {
                current: Served {
                    version: FIXED_VERSION.to_owned(),
                    router: web_assets::router(root.clone()),
                },
                trial: None,
            })
        }
        Source::Releases { dir, owner } => {
            root_folder(dir, *owner)?;
            let folder = open_folder(dir)?;
            let record = installed::read_installed(&folder, *owner)?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "installed.json is missing; `server init --system` seeds it",
                )
            })?;
            let current = served(dir, *owner, &record.current, previous)?;
            let trial = record
                .trial
                .as_deref()
                .map(|version| served(dir, *owner, version, previous))
                .transpose()?;
            Ok(Slots { current, trial })
        }
    }
}

/// The build of release `version` under `dir`, checked, with its router reused from `previous` when it is there.
///
/// The folders are checked again even for a reused router: an aborted trial's folder may have been removed and
/// staged again. The version is a validated release name (`Installed::validate`), so it is one plain path component.
fn served(dir: &Path, owner: u32, version: &str, previous: Option<&Slots>) -> io::Result<Served> {
    let release = dir.join(version);
    root_folder(&release, owner)?;
    let web = release.join(WEB_DIR);
    root_folder(&web, owner)?;
    if let Some(loaded) = previous.and_then(|slots| slots.find(version)) {
        return Ok(loaded.clone());
    }
    Ok(Served {
        version: version.to_owned(),
        router: web_assets::router(web),
    })
}

/// Checks that `path` is a real folder owned by `owner` that no group or other can write.
fn root_folder(path: &Path, owner: u32) -> io::Result<()> {
    match verify_root_release_dir(path, owner) {
        DirCheck::Ok => Ok(()),
        DirCheck::Missing => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{} does not exist", path.display()),
        )),
        DirCheck::Unsafe(reason) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: {reason}", path.display()),
        )),
    }
}

/// Opens a folder without following a link, for reading records inside it.
fn open_folder(path: &Path) -> io::Result<File> {
    use nix::{fcntl::OFlag, sys::stat::Mode};
    let fd = nix::fcntl::open(
        path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;
    Ok(File::from(fd))
}

/// The two sockets the service manager passed, checked.
pub(crate) struct Passed {
    /// The HTTP socket ([`HTTP_NAME`]).
    pub(crate) http: StdUnixListener,
    /// The reload socket ([`RELOAD_NAME`]).
    pub(crate) reload: StdUnixListener,
}

/// The descriptor numbers the service manager passed to process `own_pid`, from `LISTEN_PID` and `LISTEN_FDS`.
/// # Errors
/// Either variable is missing or not a number, the sockets are meant for another process, or the count is not two.
pub(crate) fn passed_numbers(
    pid: Option<&str>,
    count: Option<&str>,
    own_pid: u32,
) -> Result<Vec<RawFd>, String> {
    let (Some(pid), Some(count)) = (pid, count) else {
        return Err(format!(
            "no sockets were passed; {SERVICE} must be started through its two socket units"
        ));
    };
    let pid: u32 = pid
        .parse()
        .map_err(|_| "LISTEN_PID is not a number".to_owned())?;
    if pid != own_pid {
        return Err("the passed sockets are meant for another process".to_owned());
    }
    let count: RawFd = count
        .parse()
        .map_err(|_| "LISTEN_FDS is not a number".to_owned())?;
    if count != 2 {
        return Err(format!(
            "{count} sockets were passed; the file server takes exactly \"{HTTP_NAME}\" and \
             \"{RELOAD_NAME}\""
        ));
    }
    Ok((FIRST_FD..FIRST_FD + count).collect())
}

/// Takes the sockets on descriptors `numbers`, named in order by `names` (`LISTEN_FDNAMES`), and checks each.
///
/// Each name must be [`HTTP_NAME`] or [`RELOAD_NAME`], once. Each descriptor must be a listening `SOCK_STREAM` Unix
/// socket bound to `http_path` or `reload_path` respectively.
/// # Errors
/// A missing, unknown or repeated name, a count that does not match, or a socket that fails a check. The text names
/// the socket and the rule.
pub(crate) fn claim(
    names: Option<&str>,
    numbers: &[RawFd],
    http_path: &Path,
    reload_path: &Path,
) -> Result<Passed, String> {
    let names: Vec<&str> = names
        .ok_or_else(|| "LISTEN_FDNAMES is missing; name each socket unit's descriptor".to_owned())?
        .split(':')
        .collect();
    if names.len() != numbers.len() {
        return Err(format!(
            "{} sockets were passed with {} names",
            numbers.len(),
            names.len()
        ));
    }
    let own = rustix::process::pidfd_open(
        rustix::process::getpid(),
        rustix::process::PidfdFlags::empty(),
    )
    .map_err(|error| format!("the passed sockets could not be taken: {error}"))?;
    let mut http = None;
    let mut reload = None;
    for (name, number) in names.into_iter().zip(numbers) {
        let (held, expected) = match name {
            HTTP_NAME => (&mut http, http_path),
            RELOAD_NAME => (&mut reload, reload_path),
            other => return Err(format!("a passed socket has the unknown name \"{other}\"")),
        };
        if held.is_some() {
            return Err(format!("two passed sockets are named \"{name}\""));
        }
        let listener = take(&own, *number, expected)
            .map_err(|error| format!("the passed \"{name}\" socket was refused: {error}"))?;
        *held = Some(listener);
    }
    match (http, reload) {
        (Some(http), Some(reload)) => Ok(Passed { http, reload }),
        _ => Err(format!(
            "the file server needs both a \"{HTTP_NAME}\" and a \"{RELOAD_NAME}\" socket"
        )),
    }
}

/// Duplicates descriptor `number` of this process (through its pidfd `own`) and checks the copy is a listening
/// `SOCK_STREAM` Unix socket bound to `expected`.
fn take(own: &OwnedFd, number: RawFd, expected: &Path) -> io::Result<StdUnixListener> {
    use nix::sys::socket::{SockType, getsockopt, sockopt};
    let fd = rustix::process::pidfd_getfd(own, number, rustix::process::PidfdGetfdFlags::empty())?;
    if getsockopt(&fd, sockopt::SockType)? != SockType::Stream {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "it is not a stream socket",
        ));
    }
    if !getsockopt(&fd, sockopt::AcceptConn)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "it is not listening",
        ));
    }
    let listener = StdUnixListener::from(fd);
    // Fails for any family but Unix, which is the family check.
    let bound = listener.local_addr()?;
    if bound.as_pathname() != Some(expected) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("it is not bound to {}", expected.display()),
        ));
    }
    Ok(listener)
}

/// Runs the reload loop: one connection at a time, so reloads never overlap and each answer means its own reload
/// is done. Only `admin` (uid 0 outside tests) may reload.
pub(crate) async fn reload_loop(listener: UnixListener, files: Arc<Files>, admin: u32) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => answer_reload(stream, &files, admin).await,
            Err(error) => {
                tracing::warn!(%error, "the reload socket could not take a connection");
                tokio::time::sleep(ACCEPT_PAUSE).await;
            }
        }
    }
}

/// Handles one reload connection and writes its one-line answer.
async fn answer_reload(mut stream: UnixStream, files: &Arc<Files>, admin: u32) {
    let answer = reload_answer(&mut stream, files, admin).await;
    let _ = tokio::time::timeout(RELOAD_IO_TIMEOUT, stream.write_all(answer.as_bytes())).await;
}

/// Checks the caller and the request, reloads, and returns the answer line.
///
/// The request is read before the caller is checked, so a refusal of a well-formed request
/// (one line, at most [`REQUEST_LIMIT`] bytes) also goes out with nothing left unread. Closing
/// a Unix socket with unread data resets the peer, and the caller's read would then fail with
/// "connection reset" instead of returning the refusal. A longer request can still be reset,
/// which only happens on a path that is refused anyway. Reading first costs nothing: the
/// socket admits root only (mode 0600), and the read is bounded in size and time.
async fn reload_answer(stream: &mut UnixStream, files: &Arc<Files>, admin: u32) -> String {
    let request = tokio::time::timeout(RELOAD_IO_TIMEOUT, read_request(stream)).await;
    match stream.peer_cred() {
        Ok(caller) if caller.uid() == admin => {}
        Ok(_) => return "ERR only root may reload the file server\n".to_owned(),
        Err(_) => return "ERR the caller could not be identified\n".to_owned(),
    }
    match request {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => return "ERR unknown request\n".to_owned(),
        Ok(Err(_)) | Err(_) => return "ERR the request could not be read\n".to_owned(),
    }
    let worker = Arc::clone(files);
    match tokio::task::spawn_blocking(move || worker.reload()).await {
        Ok(Ok(())) => {
            let slots = files.slots();
            let (current, trial) = slots.versions();
            tracing::info!(current, trial, "the file server reloaded");
            "OK\n".to_owned()
        }
        Ok(Err(error)) => {
            tracing::warn!(%error, "the file server could not reload; the old slots keep serving");
            format!("ERR {}\n", one_line(&error.to_string()))
        }
        Err(_) => "ERR the reload stopped unexpectedly\n".to_owned(),
    }
}

/// Reads one request and says whether it is exactly [`RELOAD_REQUEST`].
async fn read_request(stream: &mut UnixStream) -> io::Result<bool> {
    let mut buffer = [0_u8; REQUEST_LIMIT];
    let mut filled = 0;
    while filled < buffer.len() {
        let read = stream.read(&mut buffer[filled..]).await?;
        if read == 0 {
            break;
        }
        filled += read;
        if buffer[..filled].contains(&b'\n') {
            break;
        }
    }
    Ok(&buffer[..filled] == RELOAD_REQUEST)
}

/// `text` with line breaks replaced, so an answer stays one line.
fn one_line(text: &str) -> String {
    text.replace(['\n', '\r'], " ")
}

/// Asks the file server listening on `socket` to reload, and waits up to `wait` for it to finish.
///
/// Root's release helper and CLI call this after they change `installed.json`.
/// # Errors
/// The socket cannot be reached, the answer does not come in time, or the file server answers `ERR` (its reason is
/// the error text).
pub fn request_reload(socket: &Path, wait: Duration) -> io::Result<()> {
    let mut stream = StdUnixStream::connect(socket)?;
    stream.set_read_timeout(Some(wait))?;
    stream.set_write_timeout(Some(wait))?;
    stream.write_all(RELOAD_REQUEST)?;
    let mut answer = Vec::new();
    stream.take(ANSWER_LIMIT).read_to_end(&mut answer)?;
    if answer == b"OK\n" {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&answer);
    let reason = text
        .strip_prefix("ERR ")
        .unwrap_or("an answer it did not understand");
    Err(io::Error::other(format!(
        "the app file server did not reload: {}",
        reason.trim_end()
    )))
}

/// Whether the file server must be told about a changed `installed.json`, from its unit's `ActiveState` (plan r6 I3).
///
/// Only a unit that is `inactive`, `failed` or `deactivating` is skipped: its next start reads the record fresh. Any
/// other state, and a state that could not be read, gets a reload, so a doubt never leaves an old slot serving.
#[must_use]
pub fn should_reload(active_state: Option<&str>) -> bool {
    !matches!(active_state, Some("inactive" | "failed" | "deactivating"))
}

/// Reloads the running file server, if it is running: reads [`SERVICE`]'s `ActiveState` with `systemctl` (the fixed
/// path the caller found, never `PATH`), then calls [`request_reload`] on [`RELOAD_SOCKET`] unless
/// [`should_reload`] says no.
/// # Errors
/// As [`request_reload`].
pub fn reload_if_running(systemctl: &Path) -> io::Result<()> {
    let mut command = Command::new(systemctl);
    infraternal_shim::prepare_child(&mut command);
    let state = command
        .args(["show", "-p", "ActiveState", "--value", SERVICE])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned());
    if !should_reload(state.as_deref()) {
        return Ok(());
    }
    request_reload(Path::new(RELOAD_SOCKET), RELOAD_WAIT)
}

/// Tells systemd the file server is ready (`READY=1` on `NOTIFY_SOCKET`). Without the variable, nothing is sent.
fn notify_ready() -> io::Result<()> {
    let Some(target) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let socket = UnixDatagram::unbound()?;
    if let Some(name) = target.as_bytes().strip_prefix(b"@") {
        use std::os::linux::net::SocketAddrExt as _;
        let address = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
        socket.send_to_addr(b"READY=1", &address)?;
    } else {
        socket.send_to(b"READY=1", Path::new(&target))?;
    }
    Ok(())
}

/// Runs the file server when the process was started as `infraternal __web-files`; `None` for any other command.
#[must_use]
pub fn run_if_requested() -> Option<ExitCode> {
    let mut arguments = std::env::args_os().skip(1);
    if arguments.next()? != COMMAND {
        return None;
    }
    let rest: Vec<OsString> = arguments.collect();
    Some(match run(&rest) {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("infraternal {COMMAND}: {reason}");
            ExitCode::FAILURE
        }
    })
}

/// Reads the source from the arguments: none for root's release folder, or `--web-root <folder>`.
fn source(arguments: &[OsString]) -> Result<Source, String> {
    match arguments {
        [] => Ok(Source::Releases {
            dir: PathBuf::from(web_assets::ROOT_RELEASES),
            owner: ROOT_RELEASE_OWNER,
        }),
        [flag, root] if flag == "--web-root" && Path::new(root).is_absolute() => {
            Ok(Source::Fixed {
                root: PathBuf::from(root),
                owner: ROOT_RELEASE_OWNER,
            })
        }
        _ => Err(format!(
            "usage: infraternal {COMMAND} [--web-root <absolute folder>]"
        )),
    }
}

/// Takes the sockets, loads the builds, and serves until `SIGTERM`.
fn run(arguments: &[OsString]) -> Result<(), String> {
    let source = source(arguments)?;
    if nix::unistd::geteuid().is_root() {
        return Err(format!(
            "refusing to run as root; the unit runs this as the {ACCOUNT} account"
        ));
    }
    let pid = std::env::var("LISTEN_PID").ok();
    let count = std::env::var("LISTEN_FDS").ok();
    let names = std::env::var("LISTEN_FDNAMES").ok();
    let numbers = passed_numbers(pid.as_deref(), count.as_deref(), std::process::id())?;
    let passed = claim(
        names.as_deref(),
        &numbers,
        Path::new(HTTP_SOCKET),
        Path::new(RELOAD_SOCKET),
    )?;
    let files =
        Files::new(source).map_err(|error| format!("the web build was refused: {error}"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(BLOCKING_THREADS)
        .build()
        .map_err(|error| format!("the runtime could not start: {error}"))?;
    runtime.block_on(serve(passed, Arc::new(files), ROOT_RELEASE_OWNER))
}

/// Serves HTTP on the passed socket and reloads on the reload socket, after telling systemd it is ready. Returns
/// when `SIGTERM` or `SIGINT` arrives and open requests have finished.
pub(crate) async fn serve(passed: Passed, files: Arc<Files>, admin: u32) -> Result<(), String> {
    let listeners = (|| {
        passed.http.set_nonblocking(true)?;
        passed.reload.set_nonblocking(true)?;
        Ok::<_, io::Error>((
            UnixListener::from_std(passed.http)?,
            UnixListener::from_std(passed.reload)?,
        ))
    })();
    let (http, reload) =
        listeners.map_err(|error| format!("the passed sockets could not be used: {error}"))?;
    tokio::spawn(reload_loop(reload, Arc::clone(&files), admin));
    notify_ready()
        .map_err(|error| format!("systemd could not be told the server is ready: {error}"))?;
    axum::serve(http, Files::app(files))
        .with_graceful_shutdown(stopped())
        .await
        .map_err(|error| format!("serving stopped: {error}"))
}

/// Resolves when the service manager asks the file server to stop.
async fn stopped() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut terminate), Ok(mut interrupt)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        // Without signal handlers the process still stops on SIGTERM, by the default action.
        return std::future::pending().await;
    };
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
}

/// Unit and socket checks for the file server, run as a normal user.
#[cfg(test)]
#[path = "web_files_tests.rs"]
mod tests;
