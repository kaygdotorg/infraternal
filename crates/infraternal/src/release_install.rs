//! The root release helper, `infraternal __release-install` (D436, #892).
//!
//! The server runs as the unprivileged `infraternal-server` account and must never
//! write a binary it runs. When it wants to install, commit or drop a release it writes
//! one request file, `/var/lib/infraternal/server/updates/request`; a root oneshot unit
//! (slice K) runs this command, which handles **at most one request** and exits. Only
//! this program writes the root release folder:
//!
//! ```text
//! /var/lib/infraternal/                  root 0711, the base every walk starts from
//!   releases/                            root 0755
//!     .lock                              root 0600, flock held for the whole run
//!     installed.json, result.json        root 0644 (see `installed`)
//!     current -> <v>                     root symlink, flipped with symlink + rename
//!     <v>/                               0755 folders, 0644 files, the binary 0755
//!     .tmp-*                             abandoned work, swept under the lock
//!   server/updates/                      infraternal-server 0700
//!     request                            the server's request
//!     staged/                            the release the server downloaded and checked
//! ```
//!
//! **Operations.**
//! - `stage`: copy a fixed allowlist out of `staged/` into a fresh root `.tmp-*`
//!   folder, verify the signature on the root copy (the server's own check counts for
//!   nothing here), check the version against `installed.json`, unpack the web build as
//!   root, then rename the folder to `releases/<v>` and record `trial = <v>`.
//! - `commit`: only for the recorded trial. Flip `current` first, then write
//!   `installed.json` (that order is what [`reconcile_half_flip`] relies on), publish the
//!   CLI on `PATH`, and prune releases other than `current` and `previous`. Idempotent
//!   once committed.
//! - `abort`: clear the trial and remove its uncommitted folder. Idempotent.
//!
//! **Seeding.** Before any request can work, `installed.json` and a first release must exist.
//! [`seed`] makes them from a release folder only root can change: the folder of the binary
//! `server init --system` runs (plan r3 F3, F8). A dev or unsigned build cannot be seeded; it then
//! gets no helper and its updates stay off.
//!
//! Rollback to `previous` and channel changes are root CLI commands, not requests: a
//! compromised server must not be able to downgrade itself (plan r3 F5, r4 G4). The
//! root roll back of a running server is [`rollback_running`]: a short exchange with the
//! server over its control socket (`infraternal_server::root_rollback`), with the flip
//! made here under the same lock and in the same order as `commit`.
//!
//! **Reading what the server wrote (P8).** Every path inside the server's folder is
//! opened from a descriptor with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
//! RESOLVE_NO_XDEV)`. Each folder on the way must belong to the server account and be
//! closed to writes by others; each file is opened `O_NOFOLLOW | O_NONBLOCK` and must be
//! a regular file with one link, owned by the server, under its size cap. The server can
//! still change a file after it is copied, which is why verification runs on the root
//! copy only.
//!
//! **The request's life (plan r4 G1, r5 H5).** The request is pinned by its
//! `(device, inode)` with an `O_PATH` handle that stays open, so that inode cannot be
//! reused while the helper runs. After the operation the helper removes the request only
//! if the name still points at that inode (a newer request is left for the next run),
//! and only then writes `result.json`, so a server that sees the result never races a
//! leftover request. Refusals and errors also sleep [`COOLDOWN`] before exiting, so a
//! server that keeps sending bad requests cannot spin root; valid work never sleeps.
//!
//! **Crashes (P7).** Every change is a rename of a finished folder or file, made under
//! `releases/.lock`. A kill leaves at most a `.tmp-*` entry, which the next run sweeps
//! before it does anything else, or a `releases/<v>` that no record names, which the
//! next `stage` of `<v>` replaces and `abort` removes.
//!
//! **Lock order (plan r7 J2).** The server's `updates/.lock` first, then
//! `releases/.lock`. This program only takes the second; the server cannot take it.
use infraternal_plugin_api::release_version;
use infraternal_plugin_release::{
    SIGNATURE_BYTES, SIGNATURE_FILE,
    cli_link::{self, CliPaths},
    cli_swap::Steps,
    installed::{
        Answer, CURRENT_LINK, INSTALLED_FILE, Installed, LOCK_FILE, MAX_RECORD, Op, REQUEST_FILE,
        RESULT_FILE, Request, TEMP_PREFIX, Verdict,
    },
    retention::{
        DirCheck, compare_versions, root_release_directory_owned_by, verify_root_release_dir,
    },
    web::{self, Modes},
};
use infraternal_server::release_verify::ReleaseError;
use rustix::{
    fs::{AtFlags, FlockOperation, Mode, OFlags, RenameFlags, ResolveFlags},
    io::Errno,
};
use std::{
    cmp::Ordering,
    ffi::{OsStr, OsString},
    fs::{File, Metadata, Permissions},
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, Instant},
};

/// The hidden subcommand the root oneshot unit runs.
pub(crate) const COMMAND: &str = "__release-install";
/// The fixed base folder every walk starts from. Root owns it and nobody else can write it.
const BASE: &str = "/var/lib/infraternal";
/// The unprivileged account the server runs as; it owns `server/` and everything in it.
const SERVER_ACCOUNT: &str = "infraternal-server";
/// The root release folder, inside the base.
const RELEASES_DIR: &str = "releases";
/// The path from the base to the server's update folder.
const UPDATES_PATH: [&str; 2] = ["server", "updates"];
/// The folder inside `updates/` that holds the release the server downloaded.
const STAGED_DIR: &str = "staged";
/// The server image inside a release; the only executable the helper installs.
const IMAGE: &str = "infraternal";
/// The signed checksum list.
const SUMS: &str = "SHA256SUMS";
/// The signed version file.
const VERSION: &str = "VERSION";
/// The largest server image the verifier hashes, in bytes.
const MAX_IMAGE: u64 = 128 * 1024 * 1024;
/// Every file `stage` copies, with its size cap. Anything else in `staged/` is refused
/// (plan r3 F2). The web build is copied only when present and is then required to be
/// in the signed list.
const ALLOWLIST: [(&str, u64); 5] = [
    (SUMS, 65_536),
    (SIGNATURE_FILE, SIGNATURE_BYTES),
    (VERSION, 128),
    (IMAGE, MAX_IMAGE),
    (web::ARCHIVE, web::MAX_ARCHIVE),
];
/// The most entries the helper reads from any one folder (P1): a real release folder
/// holds a handful, the root release folder a few releases.
const MAX_ENTRIES: usize = 4096;
/// How long a refused or failed request holds the helper before it exits (plan r5 H5).
/// The `.path` unit restarts it at once while a request exists, so this paces a server
/// that keeps writing bad requests to one try every few seconds.
pub(crate) const COOLDOWN: Duration = Duration::from_secs(6);
/// How every path inside the base is resolved: never through a link, never out of the
/// starting folder, never onto another mount.
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV)
    .union(ResolveFlags::NO_MAGICLINKS);

/// Where the helper works and whose files it trusts.
///
/// Production uses [`Layout::system`]. Tests point `base` at a scratch folder and pass
/// their own uid for both accounts, so every ownership rule runs without root.
pub(crate) struct Layout {
    /// The base folder (`/var/lib/infraternal`): owned by `root_uid`, not writable by others.
    pub(crate) base: PathBuf,
    /// The uid that must run the helper and own the base and the release folder (0).
    pub(crate) root_uid: u32,
    /// The server account's uid: it must own every folder and file read from `server/`.
    pub(crate) server_uid: u32,
    /// Where the CLI on `PATH` is published after a commit, or `None` to skip it.
    pub(crate) cli: Option<CliPaths>,
}

impl Layout {
    /// The production layout: the fixed base, root, the `infraternal-server` account
    /// resolved by name, and the system CLI paths.
    /// # Errors
    /// The account does not exist, cannot be read, or is root.
    pub(crate) fn system() -> Result<Self, String> {
        let user = nix::unistd::User::from_name(SERVER_ACCOUNT)
            .map_err(|error| format!("could not look up the {SERVER_ACCOUNT} account: {error}"))?
            .ok_or_else(|| format!("the {SERVER_ACCOUNT} account does not exist"))?;
        if user.uid.is_root() {
            return Err(format!("the {SERVER_ACCOUNT} account must not be root"));
        }
        Ok(Self {
            base: PathBuf::from(BASE),
            root_uid: 0,
            server_uid: user.uid.as_raw(),
            cli: Some(CliPaths::system()),
        })
    }
}

/// Checks a signed release: `(VERSION, image, artifact name, SHA256SUMS, signature)`
/// to the signed version, like
/// [`infraternal_server::release_verify::verify_release_identity`].
pub(crate) type Verify = dyn Fn(&File, &File, &str, &[u8], &[u8]) -> Result<String, ReleaseError>;

/// Labels a freshly installed release folder for `SELinux` ([`Hooks::relabel`]).
pub(crate) type Relabel = dyn Fn(&Path) -> io::Result<()>;

/// Labels the published CLI image ([`Hooks::label_cli`]).
pub(crate) type LabelCli = dyn Fn(&File) -> io::Result<()>;

/// Checks whether the published CLI image already carries the executable label
/// ([`Hooks::cli_labelled`]).
pub(crate) type HasCliLabel = dyn Fn(&File) -> io::Result<bool>;

/// The points a test can stop the helper at, as if the process were killed there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// `stage` copied the allowlist into its `.tmp-*` folder.
    Copied,
    /// `stage` verified and unpacked the release, before the rename to `<v>`.
    Unpacked,
    /// `stage` renamed `.tmp-*` to `<v>`, before `installed.json` names the trial.
    Renamed,
    /// `commit` flipped `current`, before `installed.json` says so.
    Flipped,
    /// `abort` cleared the trial in `installed.json`, before removing its folder.
    Cleared,
    /// A root roll back flipped `current`, before `installed.json` says so.
    RolledBack,
}

/// Everything the helper does that later slices or tests replace.
///
/// [`Hooks::production`] gives the real verifier, a real sleep, the app file server's
/// reload, the real CLI executable labeller and label check (`exec_label`), and a no-op
/// hook for release-folder `relabel` (`restorecon`).
pub(crate) struct Hooks {
    /// The signature and digest check for one artifact of a release.
    pub(crate) verify: Box<Verify>,
    /// Tell the app file server that `installed.json` changed, and wait until it has
    /// reloaded ([`reload_running_web_server`] in production). A failure only warns (plan
    /// r7 J1), but `commit` then skips pruning so the old release the file server may
    /// still serve stays on disk.
    pub(crate) reload_web: Box<dyn Fn() -> io::Result<()>>,
    /// Label a freshly installed release folder for `SELinux` (`restorecon`, plan r2 N8).
    /// A later slice wires it; until then a no-op. A failure undoes the install.
    pub(crate) relabel: Box<Relabel>,
    /// Label the published CLI image, passed to [`cli_link::publish`].
    pub(crate) label_cli: Box<LabelCli>,
    /// Check whether the published CLI image already carries the executable label, passed to
    /// [`cli_link::publish`].
    pub(crate) cli_labelled: Box<HasCliLabel>,
    /// Wait out [`COOLDOWN`] after a refusal or an error. Tests record instead of sleeping.
    pub(crate) cooldown: Box<dyn Fn(Duration)>,
    /// Called at each [`Step`]; an error stops the helper there with no cleanup, the way
    /// a kill would. Production always continues.
    pub(crate) step: Box<dyn Fn(Step) -> io::Result<()>>,
}

impl Hooks {
    /// The real verifier with the compiled-in release keys, a real sleep, the app file
    /// server's reload, the real CLI executable labeller and label check, and a no-op hook
    /// for release-folder `relabel`.
    pub(crate) fn production() -> Self {
        Self {
            verify: Box::new(infraternal_server::release_verify::verify_release_identity),
            reload_web: Box::new(reload_running_web_server),
            relabel: Box::new(|_| Ok(())),
            label_cli: Box::new(infraternal_agent::exec_label::executable_label),
            cli_labelled: Box::new(infraternal_agent::exec_label::has_executable_label),
            cooldown: Box::new(std::thread::sleep),
            step: Box::new(|_| Ok(())),
        }
    }
}

/// How one run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ran {
    /// There was no request (the unit started for nothing).
    Idle,
    /// A request was handled and answered in `result.json`.
    Answered(Verdict),
    /// The helper could not run safely at all (not root, unsafe base or release
    /// folder, unsafe server folder). The text says why; the process exits non-zero so
    /// the unit's start limit catches a loop.
    Fatal(String),
    /// A test stopped the run at a [`Step`].
    Interrupted,
}

/// Why an operation did not complete.
#[derive(Debug)]
enum Failure {
    /// Untrusted input failed a check; nothing was changed.
    Refused(String),
    /// A step failed part way; partial work is removed now or by the next sweep.
    Failed(String),
    /// A test stopped the run at a [`Step`]; nothing is cleaned up.
    Interrupted,
}

impl From<io::Error> for Failure {
    /// Any unexpected I/O error is a failure, not a refusal.
    fn from(error: io::Error) -> Self {
        Self::Failed(error.to_string())
    }
}

impl From<Errno> for Failure {
    /// As for [`io::Error`].
    fn from(error: Errno) -> Self {
        Self::Failed(io::Error::from(error).to_string())
    }
}

/// A refusal with a plain reason.
fn refuse(reason: impl Into<String>) -> Failure {
    Failure::Refused(reason.into())
}

/// Run the helper when the process was started as `infraternal __release-install`.
///
/// Returns `None` for any other command line. Refusals exit 0 (the request is gone and
/// the answer is written); only a run that could not proceed safely exits non-zero.
pub(crate) fn run_if_requested() -> Option<ExitCode> {
    let mut arguments = std::env::args_os().skip(1);
    if arguments.next()? != COMMAND {
        return None;
    }
    let hooks = Hooks::production();
    if arguments.next().is_some() {
        say(format_args!("unexpected argument"));
        return Some(ExitCode::FAILURE);
    }
    let ran = match Layout::system() {
        Ok(layout) => run_once(&layout, &hooks),
        Err(reason) => {
            (hooks.cooldown)(COOLDOWN);
            Ran::Fatal(reason)
        }
    };
    Some(match ran {
        Ran::Idle | Ran::Answered(_) => ExitCode::SUCCESS,
        Ran::Fatal(reason) => {
            say(format_args!("{reason}"));
            ExitCode::FAILURE
        }
        Ran::Interrupted => ExitCode::FAILURE,
    })
}

/// Handle at most one request: check the caller and the folders, take the lock, sweep
/// abandoned work, run the request, remove it, answer it.
pub(crate) fn run_once(layout: &Layout, hooks: &Hooks) -> Ran {
    let fatal = |reason: String| {
        (hooks.cooldown)(COOLDOWN);
        Ran::Fatal(reason)
    };
    if nix::unistd::geteuid().as_raw() != layout.root_uid {
        return fatal("the release helper must run as root".to_owned());
    }
    let releases = match Releases::open_locked(layout) {
        Ok(releases) => releases,
        Err(reason) => return fatal(reason),
    };
    releases.sweep();
    let updates = match releases.open_updates() {
        Ok(updates) => updates,
        Err(failure) => {
            let reason = match failure {
                Failure::Refused(reason) | Failure::Failed(reason) => reason,
                Failure::Interrupted => return Ran::Interrupted,
            };
            // The request cannot be reached safely, so it cannot be removed either. Say
            // why in the answer, then exit non-zero so the unit's start limit ends a loop.
            let _ = releases.answer(String::new(), Verdict::Refused, Some(reason.clone()));
            return fatal(reason);
        }
    };
    let pinned = match Pinned::at(&updates, REQUEST_FILE) {
        Ok(Some(pinned)) => pinned,
        Ok(None) => return Ran::Idle,
        Err(error) => return fatal(format!("could not open the request: {error}")),
    };
    let mut id = String::new();
    let result = (|| -> Result<String, Failure> {
        let bytes = read_request(&updates, &pinned, layout)?;
        let request = Request::parse(&bytes).map_err(|reason| {
            id = Request::salvage_id(&bytes).unwrap_or_default();
            refuse(reason)
        })?;
        id.clone_from(&request.id);
        match request.op {
            Op::Stage => stage(&releases, &updates, hooks, &request.version),
            Op::Commit => commit(&releases, hooks, &request.version),
            Op::Abort => abort(&releases, hooks, &request.version),
        }
    })();
    let (verdict, error) = match result {
        Ok(done) => {
            say(format_args!("{done}"));
            (Verdict::Done, None)
        }
        Err(Failure::Refused(reason)) => (Verdict::Refused, Some(reason)),
        Err(Failure::Failed(reason)) => (Verdict::Failed, Some(reason)),
        Err(Failure::Interrupted) => return Ran::Interrupted,
    };
    // Remove the request before answering (plan r5 H5), and only the one this run read.
    match pinned.still_at(&updates, REQUEST_FILE) {
        Ok(true) => {
            if let Err(error) = rustix::fs::unlinkat(&updates, REQUEST_FILE, AtFlags::empty()) {
                say(format_args!("could not remove the request: {error}"));
            }
        }
        Ok(false) => say(format_args!(
            "the request was replaced; left for the next run"
        )),
        Err(error) => say(format_args!("could not recheck the request: {error}")),
    }
    if let Some(reason) = &error {
        say(format_args!("{reason}"));
    }
    if let Err(write) = releases.answer(id, verdict, error) {
        say(format_args!("could not write the result: {write}"));
    }
    if verdict != Verdict::Done {
        (hooks.cooldown)(COOLDOWN);
    }
    Ran::Answered(verdict)
}

/// The locked root release folder, and the layout it belongs to.
///
/// Holding a value means `releases/.lock` is held exclusively; it is released when the
/// value drops. The root CLI (slice H) opens one before a rollback or a channel change,
/// and calls [`reconcile_half_flip`] with it.
pub(crate) struct Releases<'a> {
    /// The base folder, opened and checked.
    base: File,
    /// The release folder, opened and checked.
    dir: File,
    /// The release folder's path, for the few callees that take paths. Every ancestor
    /// was checked to be root-owned and closed to writes by others.
    path: PathBuf,
    /// The held lock file.
    _lock: File,
    /// Who must own what.
    layout: &'a Layout,
}

impl<'a> Releases<'a> {
    /// Open the base and `releases/`, check that root owns both and nobody else can
    /// write them, and take an exclusive `flock` on `releases/.lock` (created root 0600).
    /// # Errors
    /// A plain reason; the caller must not touch anything.
    pub(crate) fn open_locked(layout: &'a Layout) -> Result<Self, String> {
        let base = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
            .open(&layout.base)
            .map_err(|error| format!("could not open {}: {error}", layout.base.display()))?;
        let metadata = base.metadata().map_err(|error| error.to_string())?;
        if !root_release_directory_owned_by(&metadata, layout.root_uid) {
            return Err(format!(
                "{} is not a root-owned folder closed to writes by others",
                layout.base.display()
            ));
        }
        let dir = open_at(&base, RELEASES_DIR, OFlags::RDONLY | OFlags::DIRECTORY, 0)
            .map_err(|error| format!("could not open the release folder: {error}"))?;
        let metadata = dir.metadata().map_err(|error| error.to_string())?;
        if !root_release_directory_owned_by(&metadata, layout.root_uid) {
            return Err("the release folder is not root-owned or is writable by others".to_owned());
        }
        let lock = open_at(
            &dir,
            LOCK_FILE,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW,
            0o600,
        )
        .map_err(|error| format!("could not open the release lock: {error}"))?;
        let metadata = lock.metadata().map_err(|error| error.to_string())?;
        if !metadata.is_file()
            || metadata.uid() != layout.root_uid
            || metadata.nlink() != 1
            || metadata.mode() & 0o077 != 0
        {
            return Err("the release lock is not a private root file".to_owned());
        }
        rustix::fs::flock(&lock, FlockOperation::LockExclusive)
            .map_err(|error| format!("could not lock the release folder: {error}"))?;
        Ok(Self {
            base,
            dir,
            path: layout.base.join(RELEASES_DIR),
            _lock: lock,
            layout,
        })
    }

    /// Remove every `.tmp-*` entry: an unfinished stage, record or link from a run that
    /// was killed. Errors are logged; the next run tries again.
    fn sweep(&self) {
        let names = match names(&self.dir) {
            Ok(names) => names,
            Err(error) => {
                say(format_args!("could not list releases: {error}"));
                return;
            }
        };
        for name in names {
            if name.as_bytes().starts_with(TEMP_PREFIX.as_bytes())
                && let Err(error) = remove_tree(&self.dir, &name)
            {
                say(format_args!("could not sweep an old temp entry: {error}"));
            }
        }
    }

    /// Walk from the base to `server/updates/`, checking each folder.
    fn open_updates(&self) -> Result<File, Failure> {
        let mut dir = server_dir(&self.base, UPDATES_PATH[0], self.layout)?;
        for name in &UPDATES_PATH[1..] {
            dir = server_dir(&dir, name, self.layout)?;
        }
        Ok(dir)
    }

    /// Root's record; a missing one means the helper was never seeded.
    fn installed(&self) -> Result<Installed, Failure> {
        infraternal_plugin_release::installed::read_installed(&self.dir, self.layout.root_uid)?
            .ok_or_else(|| refuse("the release folder has no installed.json; it was never seeded"))
    }

    /// Replace root's record.
    fn write_installed(&self, installed: &Installed) -> io::Result<()> {
        installed
            .validate()
            .map_err(|reason| io::Error::new(io::ErrorKind::InvalidData, reason))?;
        infraternal_plugin_release::installed::write_json(&self.dir, INSTALLED_FILE, installed)
    }

    /// Write `result.json` for the request `id`.
    fn answer(&self, id: String, outcome: Verdict, error: Option<String>) -> io::Result<()> {
        let answer = Answer { id, outcome, error };
        infraternal_plugin_release::installed::write_json(&self.dir, RESULT_FILE, &answer)
    }

    /// The release the `current` link names, or `None` when there is no link. The link
    /// is `<v>` or `<releases path>/<v>`; anything else is an error.
    fn linked(&self) -> io::Result<Option<String>> {
        let target = match rustix::fs::readlinkat(&self.dir, CURRENT_LINK, Vec::new()) {
            Ok(target) => target,
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let target = PathBuf::from(OsStr::from_bytes(target.as_bytes()));
        let parent = target
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty());
        match target.file_name().and_then(OsStr::to_str) {
            Some(name)
                if parent.is_none_or(|parent| parent == self.path.as_path())
                    && release_version::channel(name).is_some() =>
            {
                Ok(Some(name.to_owned()))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the current link does not name a release",
            )),
        }
    }

    /// Point `current` at `<version>`: a new relative link, renamed over the old one,
    /// then the folder flushed. Readers see the old target or the new one.
    fn flip_current(&self, version: &str) -> io::Result<()> {
        let temp = format!("{TEMP_PREFIX}current-{}", uuid::Uuid::new_v4().simple());
        rustix::fs::symlinkat(version, &self.dir, temp.as_str())?;
        if let Err(error) = rustix::fs::renameat(&self.dir, temp.as_str(), &self.dir, CURRENT_LINK)
        {
            let _ = rustix::fs::unlinkat(&self.dir, temp.as_str(), AtFlags::empty());
            return Err(error.into());
        }
        self.dir.sync_all()
    }

    /// Check that `releases/<version>` is a root release folder holding a regular image.
    fn check_release(&self, version: &str) -> Result<(), Failure> {
        let folder = open_at(&self.dir, version, OFlags::RDONLY | OFlags::DIRECTORY, 0)
            .map_err(|error| refuse(format!("releases/{version} cannot be opened: {error}")))?;
        if !root_release_directory_owned_by(&folder.metadata()?, self.layout.root_uid) {
            return Err(refuse(format!(
                "releases/{version} is not a root release folder"
            )));
        }
        let image = open_at(&folder, IMAGE, OFlags::RDONLY | OFlags::NOFOLLOW, 0)
            .map_err(|error| refuse(format!("releases/{version} has no image: {error}")))?;
        let metadata = image.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != self.layout.root_uid
            || metadata.mode() & 0o022 != 0
        {
            return Err(refuse(format!("releases/{version} holds an unsafe image")));
        }
        Ok(())
    }

    /// Whether anything named `name` exists in the release folder (never followed).
    fn exists(&self, name: &str) -> io::Result<bool> {
        match open_at(&self.dir, name, OFlags::PATH | OFlags::NOFOLLOW, 0) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Remove `releases/<name>` safely: rename it to a `.tmp-*` name, flush the folder,
    /// then delete the renamed tree. A kill part way leaves only a `.tmp-*` entry that
    /// the next sweep finishes, never a half-deleted `<v>`.
    fn remove(&self, name: &str) -> io::Result<()> {
        let temp = format!("{TEMP_PREFIX}gone-{}", uuid::Uuid::new_v4().simple());
        match rustix::fs::renameat(&self.dir, name, &self.dir, temp.as_str()) {
            Ok(()) => {}
            Err(Errno::NOENT) => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        self.dir.sync_all()?;
        remove_tree(&self.dir, OsStr::new(&temp))
    }

    /// Delete every release folder other than the ones `installed` keeps and the one
    /// `current` names (plan r3 F12). The folder itself must pass the root-aware check
    /// from retention, and so must each release removed; anything else is left alone
    /// and logged.
    fn prune(&self, installed: &Installed) {
        if verify_root_release_dir(&self.path, self.layout.root_uid) != DirCheck::Ok {
            say(format_args!(
                "the release folder failed its check; not pruning"
            ));
            return;
        }
        let linked = self.linked().ok().flatten();
        let Ok(names) = names(&self.dir) else {
            say(format_args!("could not list releases to prune"));
            return;
        };
        for name in names {
            let Some(name) = name.to_str() else { continue };
            if release_version::channel(name).is_none()
                || installed.keeps(name)
                || linked.as_deref() == Some(name)
            {
                continue;
            }
            let safe = open_at(&self.dir, name, OFlags::RDONLY | OFlags::DIRECTORY, 0)
                .and_then(|folder| folder.metadata())
                .is_ok_and(|metadata| {
                    root_release_directory_owned_by(&metadata, self.layout.root_uid)
                });
            if !safe {
                say(format_args!(
                    "releases/{name} is not a root release folder; kept"
                ));
                continue;
            }
            if let Err(error) = self.remove(name) {
                say(format_args!("could not prune releases/{name}: {error}"));
            }
        }
    }
}

/// Bring `installed.json` in line with a rollback that was killed between its two
/// renames (plan r7 J4).
///
/// The flip order is always the `current` link first, then `installed.json`. So when
/// the process running is `running`, the link names `running`, and the record still
/// says some other `current`, the link is the truth: the record is rewritten to
/// `current = running` with no `previous` and no trial, which is what the rollback
/// would have written. Returns whether it changed anything. The root CLI's rollback and
/// `server update adopt` (slice H) call this with the lock held.
///
/// When it changes the record it also republishes the CLI copy from `running`, the release
/// the link already starts ([`publish_cli_link`], `hooks`): the units run `current`, and the
/// command on `PATH` must hold the same bytes (#1065). The rollback that stopped half way may
/// have died before its own publish. A failed publish only warns, as after a commit.
/// # Errors
/// The record or the link cannot be read, or the new record cannot be written.
pub(crate) fn reconcile_half_flip(
    releases: &Releases<'_>,
    hooks: &Hooks,
    running: &str,
) -> io::Result<bool> {
    let installed = match releases.installed() {
        Ok(installed) => installed,
        Err(Failure::Refused(reason) | Failure::Failed(reason)) => {
            return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
        }
        Err(Failure::Interrupted) => return Ok(false),
    };
    if releases.linked()?.as_deref() != Some(running) || installed.current == running {
        return Ok(false);
    }
    releases.write_installed(&Installed {
        current: running.to_owned(),
        previous: None,
        trial: None,
        channel: installed.channel,
    })?;
    publish_cli_or_warn(releases, hooks, running);
    Ok(true)
}

/// Root's half of `sudo infraternal server channel <stable|edge>` for the unprivileged system
/// server (plan r4 G4, r5 H7): with `releases`'s lock held, make `installed.json` follow the
/// `channel` the running server has just saved, so the helper's `stage` accepts releases from
/// it ([`admit_version`] compares against this record).
///
/// The CLI asks the server first (its database, over the control socket) and calls this
/// second, through [`follow_server_channel`], with the channel the server reports under the
/// lock. A kill in between leaves root's record on the old channel, which only means the
/// helper keeps refusing the new channel's releases; running the command again finishes it.
/// Returns whether the record changed. An unseeded release folder has no record and nothing
/// to follow (updates are off there), so it changes nothing.
///
/// # Errors
/// A plain reason: the record could not be read, is invalid, or could not be written. The
/// record on disk is then unchanged.
pub(crate) fn set_channel(releases: &Releases<'_>, channel: &str) -> Result<bool, String> {
    let Some(mut installed) = infraternal_plugin_release::installed::read_installed(
        &releases.dir,
        releases.layout.root_uid,
    )
    .map_err(|error| format!("could not read installed.json: {error}"))?
    else {
        return Ok(false);
    };
    if installed.channel == channel {
        return Ok(false);
    }
    channel.clone_into(&mut installed.channel);
    releases
        .write_installed(&installed)
        .map_err(|error| format!("could not write installed.json: {error}"))?;
    Ok(true)
}

/// [`set_channel`] with the channel the server holds *now*, read by `read_server` while
/// `releases`'s lock is held (#892 review P3-2).
///
/// The record must end on the server's channel, not on the one this command asked for. Two
/// runs (say edge and stable) can reach the server in the order A, B and take the lock in
/// the order B, A; writing each run's own argument would leave the server on stable and the
/// record on edge, and the helper would then refuse every stable release. Reading the server
/// under the lock makes the last writer of the record write the server's last channel.
///
/// # Errors
/// The reason from `read_server` when the server's channel could not be read: nothing is
/// written then, because a guess could be the stale channel. Otherwise as [`set_channel`].
pub(crate) fn follow_server_channel(
    releases: &Releases<'_>,
    read_server: impl FnOnce() -> Result<String, String>,
) -> Result<bool, String> {
    let channel = read_server()?;
    set_channel(releases, &channel)
}

/// [`follow_server_channel`] on this device's system layout, for the root CLI. A base with no
/// `installed.json` (a dev or unsigned install, never seeded) has nothing to follow and is left
/// alone without taking the lock or asking the server.
///
/// # Errors
/// A plain reason from [`Layout::system`], [`Releases::open_locked`] or
/// [`follow_server_channel`].
pub(crate) fn follow_channel(
    read_server: impl FnOnce() -> Result<String, String>,
) -> Result<bool, String> {
    let layout = Layout::system()?;
    let record = layout.base.join(RELEASES_DIR).join(INSTALLED_FILE);
    if std::fs::symlink_metadata(&record).is_err() {
        return Ok(false);
    }
    let releases = Releases::open_locked(&layout)?;
    follow_server_channel(&releases, read_server)
}

/// Where [`seed`] takes the first release from (plan r3 F3, r3 F8).
///
/// `folder` holds one signed release the way root already keeps it: `VERSION`, `SHA256SUMS`,
/// `SHA256SUMS.csig`, the image `infraternal`, and maybe `infraternal-web.tar`. A fresh
/// `server init --system` names the folder of the binary it runs. `web` is an unpacked web
/// build beside it, used only when the folder has no web archive.
pub(crate) struct SeedSource {
    /// The release folder. Every folder on its path and every entry in it must be one only
    /// root can change.
    pub(crate) folder: PathBuf,
    /// The unpacked web build to copy when `folder` has no web archive.
    pub(crate) web: Option<PathBuf>,
}

/// What [`seed`] found or did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Seeded {
    /// `installed.json` already existed; nothing was changed. Holds its `current`.
    Already(String),
    /// The release was copied, verified and recorded as `current`. Holds its version.
    Installed(String),
}

/// What a system `server init` will do with root's release folder, decided by [`check_seed`]
/// before init changes anything (#1066).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SeedPlan {
    /// `installed.json` is already there: [`seed`] only reads it.
    Already,
    /// The folder is a signed release that passed every check: [`seed`] installs it.
    Seed {
        /// Whether the release carries a web build (its archive, or the unpacked copy its
        /// signed list names), so `current/web` will exist once it is seeded. `server init`
        /// plans the app file server's units from this before seeding (#1079).
        web: bool,
    },
    /// The folder has no `SHA256SUMS`: a dev or unsigned build. Nothing is seeded or trusted
    /// from it, and updates stay off.
    Unsigned,
}

/// Decide, changing nothing, whether [`seed`] can set up root's release folder from `source`
/// (#1066): the checks [`seed`] makes, run on the files where they are.
///
/// `installed.json` already there skips every check ([`SeedPlan::Already`]). A folder without
/// `SHA256SUMS` is a dev or unsigned build ([`SeedPlan::Unsigned`]): nothing in it is read or
/// trusted. Any folder with `SHA256SUMS` must be a release folder only root can change, hold
/// every signed file as a regular file only root can change, verify with `hooks.verify`
/// (the image, and the web archive when there is one, against the same version), and have
/// the web build the signed list names. Each failure is an error: the caller stops before its
/// first change. [`seed`] repeats every check on its own copy, so a change after this check
/// fails there.
///
/// # Errors
/// A plain sentence naming what failed.
pub(crate) fn check_seed(
    base: &Path,
    root_uid: u32,
    source: &SeedSource,
    hooks: &Hooks,
) -> Result<SeedPlan, String> {
    let record = base.join(RELEASES_DIR).join(INSTALLED_FILE);
    if std::fs::symlink_metadata(&record).is_ok() {
        return Ok(SeedPlan::Already);
    }
    match std::fs::symlink_metadata(source.folder.join(SUMS)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(SeedPlan::Unsigned),
        Err(error) => {
            return Err(format!(
                "could not look for {SUMS} in {}: {error}",
                source.folder.display()
            ));
        }
        Ok(_) => {}
    }
    let folder =
        crate::trusted_program::trusted_folder(&source.folder, root_uid).map_err(|_| {
            format!(
                "{} is not a release folder only root can change",
                source.folder.display()
            )
        })?;
    let from = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
        .open(&folder)
        .map_err(|error| format!("could not open {}: {error}", folder.display()))?;
    // The same files and size caps [`seed`] copies.
    let open = |name: &str| -> Result<Option<File>, String> {
        let cap = ALLOWLIST
            .iter()
            .find(|(listed, _)| *listed == name)
            .map_or(0, |(_, cap)| *cap);
        open_root_file(&from, name, cap, root_uid)
    };
    let required = |name: &str| -> Result<File, String> {
        open(name)?.ok_or_else(|| format!("the signed release has {SUMS} but no {name}"))
    };
    let read = |name: &str| -> Result<Vec<u8>, String> {
        let mut bytes = Vec::new();
        required(name)?
            .read_to_end(&mut bytes)
            .map_err(|error| format!("could not read {name}: {error}"))?;
        Ok(bytes)
    };
    let sums = read(SUMS)?;
    let signature = read(SIGNATURE_FILE)?;
    let version_file = required(VERSION)?;
    let version = (hooks.verify)(&version_file, &required(IMAGE)?, IMAGE, &sums, &signature)
        .map_err(|error| format!("the release failed verification: {error}"))?;
    if let Some(archive) = open(web::ARCHIVE)? {
        let signed = (hooks.verify)(&version_file, &archive, web::ARCHIVE, &sums, &signature)
            .map_err(|error| format!("the web build failed verification: {error}"))?;
        if signed != version {
            return Err("the web build was checked against a different version".to_owned());
        }
        return Ok(SeedPlan::Seed { web: true });
    }
    if web::listed(&sums) {
        let Some(web) = &source.web else {
            return Err(
                "the signed list names a web build, but neither its archive nor an unpacked \
                 copy was found"
                    .to_owned(),
            );
        };
        crate::trusted_program::trusted_folder(web, root_uid).map_err(|_| {
            format!(
                "the web folder {} is not one only root can change",
                web.display()
            )
        })?;
        return Ok(SeedPlan::Seed { web: true });
    }
    Ok(SeedPlan::Seed { web: false })
}

/// The most bytes [`seed`] copies out of an unpacked web build. A real build is a few MB.
const MAX_WEB_COPY: u64 = 256 * 1024 * 1024;

/// The deepest folder nesting [`seed`] copies out of an unpacked web build.
const MAX_WEB_DEPTH: usize = 32;

/// Seed root's release folder with its first release (plan r3 F3, F8; R8-3).
///
/// Run once by `server init --system`, before the units are written, so
/// that every unit runs `releases/current/infraternal` and the release helper
/// is installed. It works like `stage` followed by `commit`, but from a folder only root can
/// change rather than from the server's `staged/`:
/// 1. Create `releases/` (root 0755) if needed, lock it, sweep old `.tmp-*` work.
/// 2. If `installed.json` exists, stop: the folder was seeded already ([`Seeded::Already`]).
/// 3. Copy the allowlist into a private `.tmp-*` folder and verify the copy with
///    `hooks.verify`, exactly as `stage` does; the version comes from the signed `VERSION`.
/// 4. Unpack the web archive, or copy the unpacked web build (`source.web`) when the signed
///    list names a web build but the folder has no archive. Such a copy is trusted the way root
///    serves it today, by its owner and modes, because the signature covers only the archive.
/// 5. Rename the folder to `releases/<v>`, label it, point `current` at it, then write
///    `installed.json` with `current = <v>`, no `previous`, no trial, and `<v>`'s channel.
///
/// A kill at any step leaves either a `.tmp-*` folder the next run sweeps, or a `<v>` with no
/// record, which the next run replaces (P7). The CLI on `PATH` is not published here: `server
/// init` links it as before, and the helper republishes it from `releases/<v>` on every commit.
///
/// # Errors
/// A plain sentence: not root, an unsafe folder, a missing or unsigned file (a dev or unsigned
/// build, which then gets no helper), or an I/O error.
pub(crate) fn seed(layout: &Layout, source: &SeedSource, hooks: &Hooks) -> Result<Seeded, String> {
    if nix::unistd::geteuid().as_raw() != layout.root_uid {
        return Err("seeding the release folder needs root".to_owned());
    }
    make_release_dir(layout)?;
    let releases = Releases::open_locked(layout)?;
    releases.sweep();
    let found =
        infraternal_plugin_release::installed::read_installed(&releases.dir, layout.root_uid)
            .map_err(|error| format!("could not read installed.json: {error}"))?;
    if let Some(installed) = found {
        return Ok(Seeded::Already(installed.current));
    }
    let folder =
        crate::trusted_program::trusted_folder(&source.folder, layout.root_uid).map_err(|_| {
            format!(
                "{} is not a release folder only root can change; no release was seeded",
                source.folder.display()
            )
        })?;
    let from = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
        .open(&folder)
        .map_err(|error| format!("could not open {}: {error}", folder.display()))?;
    let temp = format!("{TEMP_PREFIX}{}", uuid::Uuid::new_v4().simple());
    rustix::fs::mkdirat(&releases.dir, temp.as_str(), Mode::from_raw_mode(0o700))
        .map_err(|error| format!("could not make a work folder: {error}"))?;
    let result = seed_into(&releases, &from, source, &temp, hooks);
    if result.is_err()
        && let Err(error) = remove_tree(&releases.dir, OsStr::new(&temp))
    {
        say(format_args!("could not remove {temp}: {error}"));
    }
    result.map(Seeded::Installed)
}

/// Create `releases/` inside the base, root 0755, when it is missing. The base must be a
/// root folder nobody else can write; the folder's mode is set on its descriptor, so the
/// process umask never narrows it.
fn make_release_dir(layout: &Layout) -> Result<(), String> {
    let base = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
        .open(&layout.base)
        .map_err(|error| format!("could not open {}: {error}", layout.base.display()))?;
    let metadata = base.metadata().map_err(|error| error.to_string())?;
    if !root_release_directory_owned_by(&metadata, layout.root_uid) {
        return Err(format!(
            "{} is not a root-owned folder closed to writes by others",
            layout.base.display()
        ));
    }
    match rustix::fs::mkdirat(&base, RELEASES_DIR, Mode::from_raw_mode(0o755)) {
        Ok(()) => {
            let dir = open_at(&base, RELEASES_DIR, OFlags::RDONLY | OFlags::DIRECTORY, 0)
                .map_err(|error| format!("could not open the release folder: {error}"))?;
            dir.set_permissions(Permissions::from_mode(0o755))
                .and_then(|()| base.sync_all())
                .map_err(|error| format!("could not set up the release folder: {error}"))
        }
        Err(Errno::EXIST) => Ok(()),
        Err(error) => Err(format!("could not make the release folder: {error}")),
    }
}

/// The body of [`seed`] once the private `.tmp-*` folder `temp` exists. Returns the version.
fn seed_into(
    releases: &Releases<'_>,
    from: &File,
    source: &SeedSource,
    temp: &str,
    hooks: &Hooks,
) -> Result<String, String> {
    let fail = |what: &str, error: &dyn std::fmt::Display| format!("{what}: {error}");
    let folder = open_at(&releases.dir, temp, OFlags::RDONLY | OFlags::DIRECTORY, 0)
        .map_err(|error| fail("could not open the work folder", &error))?;
    let mut present = Vec::new();
    for (name, cap) in ALLOWLIST {
        if copy_root_file(from, &folder, name, cap, releases.layout.root_uid)? {
            present.push(name);
        } else if name != web::ARCHIVE {
            return Err(format!(
                "the release folder has no {name}, so it is not a signed release (a dev or \
                 unsigned build); no release was seeded"
            ));
        }
    }
    let open = |name: &str| {
        open_at(&folder, name, OFlags::RDONLY | OFlags::NOFOLLOW, 0)
            .map_err(|error| fail(&format!("could not reopen {name}"), &error))
    };
    let read = |name: &str| -> Result<Vec<u8>, String> {
        let mut bytes = Vec::new();
        open(name)?
            .take(MAX_IMAGE)
            .read_to_end(&mut bytes)
            .map_err(|error| fail(&format!("could not read {name}"), &error))?;
        Ok(bytes)
    };
    let sums = read(SUMS)?;
    let signature = read(SIGNATURE_FILE)?;
    let version_file = open(VERSION)?;
    let version = (hooks.verify)(&version_file, &open(IMAGE)?, IMAGE, &sums, &signature)
        .map_err(|error| format!("the release failed verification: {error}"))?;
    let web_folder = releases.path.join(temp).join(web::FOLDER);
    if present.contains(&web::ARCHIVE) {
        let archive = open(web::ARCHIVE)?;
        let signed = (hooks.verify)(&version_file, &archive, web::ARCHIVE, &sums, &signature)
            .map_err(|error| format!("the web build failed verification: {error}"))?;
        if signed != version {
            return Err("the web build was checked against a different version".to_owned());
        }
        web::extract_with_modes(&archive, &web_folder, Modes::ROOT_RELEASE)
            .map_err(str::to_owned)?;
    } else if web::listed(&sums) {
        let Some(web) = &source.web else {
            return Err(
                "the signed list names a web build, but neither its archive nor an unpacked \
                 copy was found; no release was seeded"
                    .to_owned(),
            );
        };
        let web = crate::trusted_program::trusted_folder(web, releases.layout.root_uid).map_err(
            |_| {
                format!(
                    "the web folder {} is not one only root can change; no release was seeded",
                    web.display()
                )
            },
        )?;
        let web = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
            .open(&web)
            .map_err(|error| fail("could not open the web folder", &error))?;
        let mut budget = MAX_WEB_COPY;
        copy_web(&web, &folder, OsStr::new(web::FOLDER), &mut budget, 0)
            .map_err(|error| fail("could not copy the web build", &error))?;
    }
    let finish = |error: io::Error| fail("could not finish the release folder", &error);
    for name in &present {
        let mode = if *name == IMAGE { 0o755 } else { 0o644 };
        open(name)?
            .set_permissions(Permissions::from_mode(mode))
            .map_err(finish)?;
    }
    folder
        .set_permissions(Permissions::from_mode(0o755))
        .and_then(|()| folder.sync_all())
        .map_err(finish)?;
    // No record exists yet, so a `<v>` here is left over from a seed that was killed.
    if releases.exists(&version).map_err(finish)? {
        releases.remove(&version).map_err(finish)?;
    }
    rustix::fs::renameat_with(
        &releases.dir,
        temp,
        &releases.dir,
        version.as_str(),
        RenameFlags::NOREPLACE,
    )
    .map_err(|error| fail("could not install the release", &error))?;
    releases.dir.sync_all().map_err(finish)?;
    if let Err(error) = (hooks.relabel)(&releases.path.join(&version)) {
        let _ = releases.remove(&version);
        return Err(format!("could not label releases/{version}: {error}"));
    }
    releases.flip_current(&version).map_err(finish)?;
    let channel = release_version::channel(&version)
        .ok_or_else(|| format!("{version} is not a release name"))?;
    releases
        .write_installed(&Installed {
            current: version.clone(),
            previous: None,
            trial: None,
            channel: channel.to_owned(),
        })
        .map_err(finish)?;
    Ok(version)
}

/// Open `name` in root's release folder `from` without following a link, when it is there: a
/// regular file owned by `root_uid` that nobody else can write, at most `cap` bytes. A second
/// link is fine, because root's own updater keeps a hard link of the previous image.
fn open_root_file(
    from: &File,
    name: &str,
    cap: u64,
    root_uid: u32,
) -> Result<Option<File>, String> {
    let source = match open_at(
        from,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        0,
    ) {
        Ok(source) => source,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("could not open {name} safely: {error}")),
    };
    let metadata = source
        .metadata()
        .map_err(|error| format!("could not inspect {name}: {error}"))?;
    if !metadata.is_file() || metadata.uid() != root_uid || metadata.mode() & 0o022 != 0 {
        return Err(format!(
            "{name} is not a regular file only root can change; no release was seeded"
        ));
    }
    if metadata.len() > cap {
        return Err(format!("{name} is too large"));
    }
    Ok(Some(source))
}

/// Copy `name` (at most `cap` bytes) from root's release folder `from` into the work folder
/// `into` as a new private file. The source must be a regular file owned by `root_uid` that
/// nobody else can write; unlike the server's `staged/`, a second link is fine, because root's
/// own updater keeps a hard link of the previous image. Returns `false` when `name` is absent.
fn copy_root_file(
    from: &File,
    into: &File,
    name: &str,
    cap: u64,
    root_uid: u32,
) -> Result<bool, String> {
    let Some(source) = open_root_file(from, name, cap, root_uid)? else {
        return Ok(false);
    };
    let copy = (|| -> io::Result<u64> {
        let mut target = open_at(
            into,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
            0o600,
        )?;
        let copied = io::copy(&mut (&source).take(cap + 1), &mut target)?;
        target.sync_all()?;
        Ok(copied)
    })()
    .map_err(|error| format!("could not copy {name}: {error}"))?;
    if copy > cap {
        return Err(format!("{name} grew past its size cap"));
    }
    Ok(true)
}

/// Copy the unpacked web build folder `from` to `name` inside `into`: folders 0755 and files
/// 0644, owned by whoever runs this (root). Only folders and regular files are copied; a link
/// or any other file type is refused, as `trusted_folder` already did. `budget` is the bytes
/// still allowed ([`MAX_WEB_COPY`]); entries per folder are capped by [`names`].
fn copy_web(
    from: &File,
    into: &File,
    name: &OsStr,
    budget: &mut u64,
    depth: usize,
) -> io::Result<()> {
    if depth >= MAX_WEB_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the web build is nested too deeply",
        ));
    }
    rustix::fs::mkdirat(into, name, Mode::from_raw_mode(0o700))?;
    let target = rustix::fs::openat2(
        into,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE,
    )
    .map(File::from)?;
    for entry in names(from)? {
        let entry_name = entry.to_str().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "a web file name is not UTF-8")
        })?;
        let metadata = rustix::fs::statat(from, entry_name, AtFlags::SYMLINK_NOFOLLOW)?;
        let kind = rustix::fs::FileType::from_raw_mode(metadata.st_mode);
        if kind == rustix::fs::FileType::Directory {
            let child = open_at(from, entry_name, OFlags::RDONLY | OFlags::DIRECTORY, 0)?;
            copy_web(&child, &target, &entry, budget, depth + 1)?;
        } else if kind == rustix::fs::FileType::RegularFile {
            let source = open_at(
                from,
                entry_name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                0,
            )?;
            let mut file = open_at(
                &target,
                entry_name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
                0o600,
            )?;
            let copied = io::copy(&mut (&source).take(*budget + 1), &mut file)?;
            if copied > *budget {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the web build is too large",
                ));
            }
            *budget -= copied;
            file.set_permissions(Permissions::from_mode(0o644))?;
            file.sync_all()?;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the web build holds something other than folders and files",
            ));
        }
    }
    target.set_permissions(Permissions::from_mode(0o755))?;
    target.sync_all()
}

/// Stage the release in `server/updates/staged/` as the trial `wanted`.
fn stage(
    releases: &Releases<'_>,
    updates: &File,
    hooks: &Hooks,
    wanted: &str,
) -> Result<String, Failure> {
    let installed = releases.installed()?;
    if let Some(trial) = &installed.trial {
        return Err(refuse(format!(
            "the trial {trial} is still open; commit or abort it first"
        )));
    }
    let staged = server_dir(updates, STAGED_DIR, releases.layout)?;
    let present = staged_names(&staged)?;
    let temp = format!("{TEMP_PREFIX}{}", uuid::Uuid::new_v4().simple());
    rustix::fs::mkdirat(&releases.dir, temp.as_str(), Mode::from_raw_mode(0o700))?;
    let result = (|| -> Result<String, Failure> {
        let folder = open_at(&releases.dir, &temp, OFlags::RDONLY | OFlags::DIRECTORY, 0)?;
        folder.set_permissions(Permissions::from_mode(0o700))?;
        stage_into(
            releases, &installed, &staged, &folder, &temp, &present, hooks, wanted,
        )
    })();
    match result {
        Err(Failure::Interrupted) => Err(Failure::Interrupted),
        Err(failure) => {
            if let Err(error) = remove_tree(&releases.dir, OsStr::new(&temp)) {
                say(format_args!("could not remove {temp}: {error}"));
            }
            Err(failure)
        }
        Ok(version) => Ok(format!("staged {version} as the trial")),
    }
}

/// The body of [`stage`] once the private `.tmp-*` folder `folder` (named `temp`)
/// exists. Returns the staged version.
fn stage_into(
    releases: &Releases<'_>,
    installed: &Installed,
    staged: &File,
    folder: &File,
    temp: &str,
    present: &[&'static str],
    hooks: &Hooks,
    wanted: &str,
) -> Result<String, Failure> {
    for (name, cap) in ALLOWLIST {
        if present.contains(&name) {
            copy_in(staged, folder, name, cap, releases.layout)?;
        }
    }
    step(hooks, Step::Copied)?;
    let open = |name: &str| open_at(folder, name, OFlags::RDONLY | OFlags::NOFOLLOW, 0);
    let sums = read_all(&open(SUMS)?)?;
    let signature = read_all(&open(SIGNATURE_FILE)?)?;
    let version_file = open(VERSION)?;
    let image = open(IMAGE)?;
    let listed = web::listed(&sums);
    let staged_web = present.contains(&web::ARCHIVE);
    if listed != staged_web {
        return Err(refuse(if listed {
            "the signed list names a web build that is not staged"
        } else {
            "a web build is staged that the signed list does not name"
        }));
    }
    let version = (hooks.verify)(&version_file, &image, IMAGE, &sums, &signature)
        .map_err(|error| refuse(format!("the staged release failed verification: {error}")))?;
    let archive = if listed {
        let archive = open(web::ARCHIVE)?;
        let signed = (hooks.verify)(&version_file, &archive, web::ARCHIVE, &sums, &signature)
            .map_err(|error| {
                refuse(format!("the staged web build failed verification: {error}"))
            })?;
        if signed != version {
            return Err(refuse(
                "the web build was checked against a different version",
            ));
        }
        Some(archive)
    } else {
        None
    };
    if version != wanted {
        return Err(refuse(format!(
            "the staged release is {version}, not the requested {wanted}"
        )));
    }
    admit_version(installed, &version)?;
    if installed.keeps(&version) || releases.linked()?.as_deref() == Some(version.as_str()) {
        return Err(refuse(format!("{version} is already installed")));
    }
    if let Some(archive) = &archive {
        web::extract_with_modes(
            archive,
            &releases.path.join(temp).join(web::FOLDER),
            Modes::ROOT_RELEASE,
        )
        .map_err(refuse)?;
    }
    for (name, _) in ALLOWLIST {
        if present.contains(&name) {
            let mode = if name == IMAGE { 0o755 } else { 0o644 };
            open(name)?.set_permissions(Permissions::from_mode(mode))?;
        }
    }
    folder.set_permissions(Permissions::from_mode(0o755))?;
    folder.sync_all()?;
    step(hooks, Step::Unpacked)?;
    // A `<v>` no record keeps is left over from an aborted or killed stage (plan r3
    // F4(b), r6 I5): replace it. `current`, `previous` and the trial were refused above.
    if releases.exists(&version)? {
        releases.remove(&version)?;
    }
    rustix::fs::renameat_with(
        &releases.dir,
        temp,
        &releases.dir,
        version.as_str(),
        RenameFlags::NOREPLACE,
    )?;
    releases.dir.sync_all()?;
    step(hooks, Step::Renamed)?;
    if let Err(error) = (hooks.relabel)(&releases.path.join(&version)) {
        let _ = releases.remove(&version);
        return Err(Failure::Failed(format!(
            "could not label releases/{version}: {error}"
        )));
    }
    releases.write_installed(&Installed {
        trial: Some(version.clone()),
        ..installed.clone()
    })?;
    reload_web(hooks);
    Ok(version)
}

/// Commit the trial `version`: flip `current`, then record it.
fn commit(releases: &Releases<'_>, hooks: &Hooks, version: &str) -> Result<String, Failure> {
    let installed = releases.installed()?;
    if installed.trial.as_deref() == Some(version) {
        releases.check_release(version)?;
        releases.flip_current(version)?;
        step(hooks, Step::Flipped)?;
        let next = Installed {
            current: version.to_owned(),
            previous: Some(installed.current.clone()),
            trial: None,
            channel: installed.channel.clone(),
        };
        releases.write_installed(&next)?;
        after_commit(releases, hooks, &next);
        return Ok(format!("committed {version}"));
    }
    if installed.current == version && installed.trial.is_none() {
        // Already committed (plan r4 G6): make sure the link agrees, republish the CLI.
        if releases.linked()?.as_deref() != Some(version) {
            releases.check_release(version)?;
            releases.flip_current(version)?;
        }
        after_commit(releases, hooks, &installed);
        return Ok(format!("{version} was already committed"));
    }
    Err(refuse(format!(
        "there is no open trial of {version} to commit"
    )))
}

/// The steps after a commit or a root roll back that never undo it: reload the app
/// file server, publish the CLI, prune. A failure only warns. When the reload failed,
/// the file server may still serve the old release, so nothing is pruned this time
/// (plan r7 J1).
fn after_commit(releases: &Releases<'_>, hooks: &Hooks, installed: &Installed) {
    let reloaded = reload_web(hooks);
    publish_cli_or_warn(releases, hooks, &installed.current);
    if reloaded {
        releases.prune(installed);
    } else {
        say(format_args!(
            "the app file server did not reload; not pruning"
        ));
    }
}

/// [`publish_cli_link`] for `version`, the release `current` now names, after a switch that
/// can't be undone: a failure only warns, and the next commit, roll back or reconcile publishes
/// again.
///
/// Every switch of `current` calls this (commit, an already-committed retry, a root roll back
/// whether or not its record followed, and [`reconcile_half_flip`]), so the command on `PATH`
/// holds the bytes the units start (#1065). Staging and aborting a trial never move `current`.
fn publish_cli_or_warn(releases: &Releases<'_>, hooks: &Hooks, version: &str) {
    if let Err(error) = publish_cli_link(releases, hooks, version) {
        say(format_args!("warning: could not publish the CLI: {error}"));
    }
}

/// Publish `releases/<version>/infraternal` as the CLI on `PATH`
/// (`/usr/local/lib/infraternal/infraternal`, linked from `/usr/local/bin/infraternal`),
/// with the same checks the root server's commit uses ([`cli_link::publish`]). Skipped
/// when the layout names no CLI paths.
fn publish_cli_link(
    releases: &Releases<'_>,
    hooks: &Hooks,
    version: &str,
) -> Result<(), cli_link::CliLinkError> {
    let Some(paths) = &releases.layout.cli else {
        return Ok(());
    };
    let image = releases.path.join(version).join(IMAGE);
    cli_link::publish(
        &image,
        paths,
        &Steps::new(&*hooks.label_cli, &*hooks.cli_labelled),
    )
    .map(|_| ())
}

/// Drop the trial `version`: clear it in the record, then remove its folder.
fn abort(releases: &Releases<'_>, hooks: &Hooks, version: &str) -> Result<String, Failure> {
    let installed = releases.installed()?;
    let linked = releases.linked()?;
    if linked.as_deref() == Some(version) && installed.current != version {
        // A commit was killed after its flip: `current` already starts this release.
        // Removing it would leave nothing to boot; only `commit` may finish it.
        return Err(refuse(format!(
            "the current link already names {version}; it can only be committed"
        )));
    }
    match installed.trial.as_deref() {
        Some(trial) if trial != version => {
            Err(refuse(format!("the open trial is {trial}, not {version}")))
        }
        Some(_) => {
            let next = Installed {
                trial: None,
                ..installed.clone()
            };
            releases.write_installed(&next)?;
            step(hooks, Step::Cleared)?;
            reload_web(hooks);
            // `validate` keeps the trial apart from `current`; never remove `previous`.
            if !next.keeps(version) {
                releases.remove(version)?;
            }
            Ok(format!("aborted the trial {version}"))
        }
        None => {
            // Idempotent: a repeat, or a run killed after clearing the record.
            if !installed.keeps(version) && releases.exists(version)? {
                releases.remove(version)?;
            }
            Ok(format!("no trial of {version} is open"))
        }
    }
}

/// How long root's CLI may take from connecting to the running server to flipping
/// root's record (plan r7 J1). The server freezes input from `READY` on and never times
/// out itself, so this bounds the freeze too.
pub(crate) const ROLLBACK_LIMIT: Duration = Duration::from_secs(10);

/// How long root's CLI waits, after `GO`, for the server to say it is restarting.
const RESTART_WORD_LIMIT: Duration = Duration::from_secs(30);

/// How root's roll back of a running server ended, once root's record names A.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RolledBack {
    /// The server took the exec into A.
    Restarting {
        /// The release the server ran.
        from: String,
        /// The release root now starts.
        to: String,
    },
    /// The server closed the connection without a word after `GO`: it most likely
    /// restarted; its update status tells.
    Closed {
        /// The release the server ran.
        from: String,
        /// The release root now starts.
        to: String,
    },
    /// The server could not exec A. It stays frozen with its marker, so the next start
    /// (root's `current` names A) restores the copy; the server must be restarted.
    ExecRefused {
        /// The release the server ran.
        from: String,
        /// The release root now starts.
        to: String,
    },
}

/// The words of a helper failure, for a person.
fn failure_text(failure: Failure) -> String {
    match failure {
        Failure::Refused(reason) | Failure::Failed(reason) => reason,
        Failure::Interrupted => "stopped by a test".to_owned(),
    }
}

/// What a root roll back of the server running `running` goes back to: the `previous`
/// root's record names, when the record runs `running` alone and A's folder is a sound
/// root release. A plain reason otherwise.
/// # Errors
/// The record runs another release, a trial is open, there is no previous release, or
/// its folder is unsound.
pub(crate) fn rollback_target(releases: &Releases<'_>, running: &str) -> Result<String, String> {
    let installed = releases.installed().map_err(failure_text)?;
    if installed.current != running {
        return Err(format!(
            "root's record starts {}, but the server runs {running}",
            installed.current
        ));
    }
    if let Some(trial) = installed.trial {
        return Err(format!(
            "an update to {trial} is still on trial; let it finish first"
        ));
    }
    let previous = installed
        .previous
        .ok_or_else(|| "there is no earlier release to go back to".to_owned())?;
    releases.check_release(&previous).map_err(failure_text)?;
    Ok(previous)
}

/// The outcome of [`rollback_flip`].
#[derive(Debug)]
pub(crate) enum Flip {
    /// The link and then the record name A.
    Done(Installed),
    /// The link names A, the record could not follow. [`reconcile_half_flip`] finishes it
    /// on the next roll back; the server goes on to A, which root now starts.
    LinkOnly(String),
    /// Nothing changed.
    NotFlipped(String),
}

/// Point root's record back at `to`: the `current` link first, then `installed.json`
/// with `to` current and no previous or trial, the order [`reconcile_half_flip`] relies
/// on (plan r7 J4).
pub(crate) fn rollback_flip(releases: &Releases<'_>, hooks: &Hooks, to: &str) -> Flip {
    let installed = match releases.installed() {
        Ok(installed) => installed,
        Err(failure) => return Flip::NotFlipped(failure_text(failure)),
    };
    if let Err(error) = releases.flip_current(to) {
        return Flip::NotFlipped(format!("could not move the current link: {error}"));
    }
    if step(hooks, Step::RolledBack).is_err() {
        return Flip::LinkOnly("stopped by a test".to_owned());
    }
    let next = Installed {
        current: to.to_owned(),
        previous: None,
        trial: None,
        channel: installed.channel,
    };
    match releases.write_installed(&next) {
        Ok(()) => Flip::Done(next),
        Err(error) => Flip::LinkOnly(format!("could not rewrite installed.json: {error}")),
    }
}

/// Read one line from the server, at most [`infraternal_server::root_rollback::MAX_LINE`]
/// bytes, waiting no later than `deadline`. `None` on EOF, a timeout or anything not a
/// line of text.
fn read_server_line(stream: &mut UnixStream, deadline: Instant) -> Option<String> {
    let mut line = Vec::new();
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            return None;
        }
        let mut byte = [0_u8; 1];
        match stream.read(&mut byte) {
            Ok(1) if byte[0] == b'\n' => return String::from_utf8(line).ok(),
            Ok(1) if line.len() + 1 < infraternal_server::root_rollback::MAX_LINE => {
                line.push(byte[0]);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            _ => return None,
        }
    }
}

/// Send one line to the server. Errors are left to the next read, which sees EOF.
fn send_server_line(stream: &mut UnixStream, word: &str, value: Option<&str>) -> bool {
    let line = value.map_or_else(|| format!("{word}\n"), |value| format!("{word} {value}\n"));
    stream.write_all(line.as_bytes()).is_ok()
}

/// Whether the server is still there and silent: its end is open and it sent nothing
/// out of turn. Checked right before the flip (plan r6 I2).
fn server_waiting(stream: &mut UnixStream) -> bool {
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let mut byte = [0_u8; 1];
    let waiting = matches!(
        stream.read(&mut byte),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock
    );
    stream.set_nonblocking(false).is_ok() && waiting
}

/// Root's roll back of the running unprivileged server over its control socket `stream`
/// (the header already sent), holding `releases`'s lock. See
/// `infraternal_server::root_rollback` for the exchange.
///
/// It reconciles a half-flipped earlier roll back with the server's real version, names
/// A, and once the server is `READY` checks `deadline` and that the server still waits,
/// then flips root's record and sends `GO`; any failure before the flip sends `ABORT`
/// and changes nothing. After `GO` it reloads the app file server, publishes A as the
/// CLI and prunes B unless the reload failed.
/// # Errors
/// A plain reason; root's record was not flipped.
pub(crate) fn rollback_running(
    releases: &Releases<'_>,
    hooks: &Hooks,
    stream: &mut UnixStream,
    deadline: Instant,
) -> Result<RolledBack, String> {
    use infraternal_server::root_rollback::{
        ABORT, FAILED, GO, PREPARE, READY, REFUSED, RESTARTING, RUNNING,
    };
    let lost = || "the server stopped answering".to_owned();
    let line = read_server_line(stream, deadline).ok_or_else(lost)?;
    let running = line
        .strip_prefix(RUNNING)
        .and_then(|rest| rest.strip_prefix(' '))
        .filter(|version| release_version::channel(version).is_some())
        .ok_or_else(|| "the server did not say which release it runs".to_owned())?
        .to_owned();
    match reconcile_half_flip(releases, hooks, &running) {
        Ok(true) => say(format_args!(
            "finished an earlier roll back to {running} that had stopped half way"
        )),
        Ok(false) => {}
        Err(error) => return Err(format!("root's record could not be read: {error}")),
    }
    let target = rollback_target(releases, &running)?;
    if !send_server_line(stream, PREPARE, Some(&target)) {
        return Err(lost());
    }
    let answer = read_server_line(stream, deadline).ok_or_else(lost)?;
    if let Some(reason) = answer
        .strip_prefix(REFUSED)
        .map(|rest| rest.trim_start().to_owned())
    {
        return Err(format!("the server refused: {reason}"));
    }
    if answer != READY {
        return Err("the server answered out of turn".to_owned());
    }
    if Instant::now() >= deadline || !server_waiting(stream) {
        send_server_line(stream, ABORT, None);
        return Err("the server did not stay ready long enough to switch".to_owned());
    }
    let installed = match rollback_flip(releases, hooks, &target) {
        Flip::Done(installed) => Some(installed),
        Flip::LinkOnly(reason) => {
            say(format_args!(
                "warning: {reason}; the next roll back finishes root's record"
            ));
            None
        }
        Flip::NotFlipped(reason) => {
            send_server_line(stream, ABORT, None);
            return Err(reason);
        }
    };
    // The server froze its input at READY and waits for GO, so nothing slow runs before it:
    // the command's publish (a lock that another publisher may hold, a hash, a copy and two
    // syncs) comes after, on both paths.
    send_server_line(stream, GO, None);
    if let Some(installed) = &installed {
        after_commit(releases, hooks, installed);
    } else {
        // The link already starts the target, so the command follows it now (#1065).
        publish_cli_or_warn(releases, hooks, &target);
    }
    let from = running;
    let to = target;
    let word = read_server_line(stream, Instant::now() + RESTART_WORD_LIMIT);
    Ok(match word.as_deref() {
        Some(RESTARTING) => RolledBack::Restarting { from, to },
        Some(FAILED) => RolledBack::ExecRefused { from, to },
        _ => RolledBack::Closed { from, to },
    })
}

/// Whether `version` may be staged on top of `installed` (plan r2 slice 4, r4 G4).
///
/// It must be on `installed.channel`. While `current` is on that channel it must also be
/// strictly newer than `current`. Right after a channel change (`current` on another
/// channel) any verified release on the new channel is accepted, which is how a device
/// moves from edge to stable.
fn admit_version(installed: &Installed, version: &str) -> Result<(), Failure> {
    let channel = release_version::channel(version)
        .ok_or_else(|| refuse(format!("{version} is not a release name")))?;
    if channel != installed.channel {
        return Err(refuse(format!(
            "{version} is on the {channel} channel; this device takes {}",
            installed.channel
        )));
    }
    if release_version::channel(&installed.current) == Some(channel)
        && compare_versions(version, &installed.current) != Ordering::Greater
    {
        return Err(refuse(format!(
            "{version} is not newer than the current {}",
            installed.current
        )));
    }
    Ok(())
}

/// Write one line to the journal, prefixed with the helper's name.
fn say(text: impl std::fmt::Display) {
    eprintln!("infraternal release install: {text}");
}

/// Run the test hook for `at`; an error is a simulated kill.
fn step(hooks: &Hooks, at: Step) -> Result<(), Failure> {
    (hooks.step)(at).map_err(|_| Failure::Interrupted)
}

/// Tell the running app file server to read `installed.json` again, and wait for it
/// (plan r5 H2, r6 I3).
///
/// `systemctl` is found at a fixed path, never through `PATH`, and the reload is skipped
/// only when it says the file server is stopped. If no `systemctl` is found the state is
/// unknown, so the reload is sent anyway; a missing reload socket then means the file
/// server is not installed (dev and unsigned builds, or before the units exist), which
/// leaves nothing to reload.
fn reload_running_web_server() -> io::Result<()> {
    use infraternal_server::web_files;
    match infraternal_plugin_mesh::host_firewall::discover_systemctl(None) {
        Ok(systemctl) => web_files::reload_if_running(&systemctl),
        Err(_) => match web_files::request_reload(
            Path::new(web_files::RELOAD_SOCKET),
            web_files::RELOAD_WAIT,
        ) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        },
    }
}

/// Run the reload hook, warning on failure. Returns whether it succeeded.
fn reload_web(hooks: &Hooks) -> bool {
    match (hooks.reload_web)() {
        Ok(()) => true,
        Err(error) => {
            say(format_args!(
                "warning: the app file server did not reload: {error}"
            ));
            false
        }
    }
}

/// A request file pinned by an `O_PATH` handle, so its inode stays allocated (and its
/// `(device, inode)` stays unique) for the whole run.
struct Pinned {
    /// Keeps the inode alive; never read through.
    _handle: File,
    /// The device the request lives on.
    dev: u64,
    /// Its inode number.
    ino: u64,
}

impl Pinned {
    /// Pin whatever `name` is in `dir` (a file, a link, a FIFO), or `None` if absent.
    fn at(dir: &File, name: &str) -> io::Result<Option<Self>> {
        let handle = match open_at(dir, name, OFlags::PATH | OFlags::NOFOLLOW, 0) {
            Ok(handle) => handle,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let metadata = handle.metadata()?;
        Ok(Some(Self {
            _handle: handle,
            dev: metadata.dev(),
            ino: metadata.ino(),
        }))
    }

    /// Whether `metadata` describes the pinned inode.
    fn is(&self, metadata: &Metadata) -> bool {
        metadata.dev() == self.dev && metadata.ino() == self.ino
    }

    /// Whether `name` in `dir` still is the pinned inode.
    fn still_at(&self, dir: &File, name: &str) -> io::Result<bool> {
        Ok(Self::at(dir, name)?.is_some_and(|now| now.dev == self.dev && now.ino == self.ino))
    }
}

/// Read the pinned request: a regular file with one link, owned by the server, at most
/// [`MAX_RECORD`] bytes, and still the inode that was pinned.
fn read_request(updates: &File, pinned: &Pinned, layout: &Layout) -> Result<Vec<u8>, Failure> {
    let file = open_at(
        updates,
        REQUEST_FILE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        0,
    )
    .map_err(|error| refuse(format!("the request cannot be opened safely: {error}")))?;
    let metadata = file.metadata()?;
    if !pinned.is(&metadata) {
        return Err(refuse("the request changed while it was being opened"));
    }
    check_server_file(&metadata, MAX_RECORD, layout)
        .map_err(|reason| refuse(format!("the request {reason}")))?;
    read_all(&file)
}

/// Open the folder `name` inside `parent`, a folder of the server's, and check that it
/// belongs to the server account and nobody else can write it.
fn server_dir(parent: &File, name: &str, layout: &Layout) -> Result<File, Failure> {
    let dir = open_at(parent, name, OFlags::RDONLY | OFlags::DIRECTORY, 0).map_err(|error| {
        refuse(match error.raw_os_error() {
            Some(nix::libc::ENOENT) => format!("{name} is missing"),
            Some(nix::libc::ELOOP | nix::libc::EXDEV) => {
                format!("{name} is reached through a link or another mount")
            }
            _ => format!("{name} cannot be opened: {error}"),
        })
    })?;
    let metadata = dir.metadata()?;
    if metadata.uid() != layout.server_uid || metadata.mode() & 0o022 != 0 {
        return Err(refuse(format!(
            "{name} is not the server's own folder closed to writes by others"
        )));
    }
    Ok(dir)
}

/// Check one file read from the server's folder: regular, one link, the server's,
/// at most `cap` bytes. Returns what failed.
fn check_server_file(metadata: &Metadata, cap: u64, layout: &Layout) -> Result<(), &'static str> {
    if !metadata.is_file() {
        return Err("is not a regular file");
    }
    if metadata.nlink() != 1 {
        return Err("has more than one link");
    }
    if metadata.uid() != layout.server_uid {
        return Err("does not belong to the server account");
    }
    if metadata.len() > cap {
        return Err("is too large");
    }
    Ok(())
}

/// The allowlisted names in `staged/`. Refuses any other entry and a missing required
/// one; the web build is the only optional file.
fn staged_names(staged: &File) -> Result<Vec<&'static str>, Failure> {
    let mut present = Vec::new();
    for name in names(staged)? {
        let Some((allowed, _)) = ALLOWLIST
            .iter()
            .find(|(allowed, _)| OsStr::new(allowed) == name.as_os_str())
        else {
            return Err(refuse(format!(
                "staged holds an unexpected entry {}",
                name.to_string_lossy()
            )));
        };
        present.push(*allowed);
    }
    for (name, _) in ALLOWLIST {
        if name != web::ARCHIVE && !present.contains(&name) {
            return Err(refuse(format!("staged has no {name}")));
        }
    }
    Ok(present)
}

/// Copy `name` (at most `cap` bytes) from the server's `staged` folder into the root
/// folder `into`, as a new private file, flushed.
fn copy_in(
    staged: &File,
    into: &File,
    name: &str,
    cap: u64,
    layout: &Layout,
) -> Result<(), Failure> {
    let source = open_at(
        staged,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        0,
    )
    .map_err(|error| refuse(format!("staged {name} cannot be opened safely: {error}")))?;
    check_server_file(&source.metadata()?, cap, layout)
        .map_err(|reason| refuse(format!("staged {name} {reason}")))?;
    let mut target = open_at(
        into,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
        0o600,
    )?;
    let copied = io::copy(&mut (&source).take(cap + 1), &mut target)?;
    if copied > cap {
        return Err(refuse(format!("staged {name} grew past its size cap")));
    }
    target.sync_all()?;
    Ok(())
}

/// Read a root copy that was already size-checked when it was copied.
fn read_all(file: &File) -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    file.take(MAX_IMAGE).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Open `name` inside `dir` with [`RESOLVE`], close-on-exec, creating with `mode` when
/// `flags` ask for it.
fn open_at(dir: &File, name: &str, flags: OFlags, mode: u32) -> io::Result<File> {
    rustix::fs::openat2(
        dir,
        name,
        flags | OFlags::CLOEXEC,
        Mode::from_raw_mode(mode),
        RESOLVE,
    )
    .map(File::from)
    .map_err(io::Error::from)
}

/// The names in the folder `dir`, without `.` and `..`, at most [`MAX_ENTRIES`].
fn names(dir: &File) -> io::Result<Vec<OsString>> {
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(dir)? {
        let entry = entry?;
        let name = OsStr::from_bytes(entry.file_name().to_bytes());
        if name == "." || name == ".." {
            continue;
        }
        if names.len() == MAX_ENTRIES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the folder holds too many entries",
            ));
        }
        names.push(name.to_owned());
    }
    Ok(names)
}

/// Remove `name` inside `dir` and everything under it, never following a link: a link
/// or a file is unlinked, a folder is emptied through its own handle and then removed.
fn remove_tree(dir: &File, name: &OsStr) -> io::Result<()> {
    match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => return Ok(()),
        // Linux says EISDIR for a folder; POSIX allows EPERM.
        Err(Errno::ISDIR | Errno::PERM) => {}
        Err(error) => return Err(error.into()),
    }
    let child = rustix::fs::openat2(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE,
    )
    .map(File::from)?;
    for entry in names(&child)? {
        remove_tree(&child, &entry)?;
    }
    rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR)?;
    Ok(())
}

/// Unit tests: refusals, the happy paths, idempotency and kill-between-steps runs.
#[cfg(test)]
#[path = "release_install_tests.rs"]
mod tests;
