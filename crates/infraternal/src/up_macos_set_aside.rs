//! Setting aside a Mac's system install that no install journal records (#876; Astra #901
//! r12 P2-5, r13, r14 and r15 on the Mac). This is the Mac's side of `up --system
//! --start-over` and `up --system --set-aside-foreign`. It runs only inside the root helper
//! that `up` started with its one sudo, after the helper checked it is the program `up` was
//! started from. The folder work is the same as on Linux and uses the shared pinned-folder
//! code (`up::pinned`). Only the launchd steps and the proof that a file is `up`'s own are the
//! Mac's.
//!
//! What goes aside is the whole install folder, `/Library/Application Support/infraternal`,
//! together with its launchd property list and the command link. It is not just the agent
//! folder inside it. A fresh Mac install first proves that the folder, the property list and
//! the command link are all absent, so moving anything less would leave a device that can
//! never install again. Nothing is ever deleted. Everything goes, whole, into a new root-only
//! `retired-<n>` folder in the pending join, `/Library/Application Support/infraternal-join`,
//! and every later removal of the pending join keeps it.
//!
//! Before the first move, a set aside proves these, in this order:
//!
//! 1. **The folders are trusted.** Each of these is opened without following a link, owned
//!    by root and not writable by group or others, and held open: `/`, `/Library`,
//!    `/Library/Application Support`, the install folder, the pending join,
//!    `/Library/LaunchDaemons` and `/usr/local/bin`. Every later step names entries relative
//!    to those handles, so no folder can be swapped for a link in between. A `/usr/local/bin`
//!    that others may change is only looked into, never moved from: with no `infraternal`
//!    entry in it the set aside goes on, otherwise it names the entry to remove.
//! 2. **The files are ours.**
//!    - The install folder is a real folder of root's that no one else may change, on the
//!      pending join's volume, and it is the folder that was inspected (same device and inode).
//!    - The property list is a regular file of root's with one link, and its bytes are
//!      exactly the ones some build of `up` wrote (`macos_service::is_written_machine_plist`,
//!      which lists every one with its commit). Any other property list is never moved.
//!    - No other launchd property list for infraternal is in `/Library/LaunchDaemons`, except
//!      the ones `up` leaves alone (the user-mode helper's). A property list of the old
//!      `org.infraternal` labels stays where it is and is named: moving those over is #580's.
//!    - The command link moves only while it points at the install's program.
//!
//!    Anything else is refused and named ([`Refused::UnknownJob`]), and the person keeps it.
//! 3. **Nothing runs, and nothing can start.** launchd's disabled labels are read first. A
//!    disabled infraternal label is accepted only when it is this job's and this set aside's
//!    own marker in the pending join ([`DISABLED_MARK`]) says `up` disabled it. Any other is
//!    refused and named, with `launchctl enable` as the way on. Unless the job's label is
//!    already disabled, the marker is written and synced, and only then is launchd told to
//!    disable the label, so it will neither load nor start the job. Then launchd must show the
//!    job not loaded, not running and with no process. A job that loaded or started before
//!    the block is caught by that check. After the block, a job that is not loaded cannot be
//!    started: kickstart needs a loaded job, and launchd refuses to load a disabled one. A
//!    refusal here, before anything moved, enables the label again and removes the marker,
//!    but only when this run disabled it.
//! 4. **Nothing started while the property list moved.** The property list moves first, and
//!    launchd must show the job stopped once more. If it does not, nothing else moves and the
//!    set aside ends with [`Refused::Started`]: the property list stays set aside, so the job
//!    won't load at boot, but it keeps running until it is stopped.
//!
//! Only then do the command link and, last, the install folder move. The install folder holds
//! the agent's keys, any Secrets and the node's mesh key. Each move checks before and after
//! that the entry is still the one checked in step 2 (device and inode). A file on another
//! volume than the pending join is copied in, the copy and its folder are synced, the original
//! is checked again, and only then is its name removed. A folder never crosses volumes.
//!
//! A set aside only goes forward, never back (Astra #901 r15 P1-2). Each step is one move into
//! a fresh `retired-<n>` and a sync. A run that stops part way, by a refusal or a crash, leaves
//! what moved in its `retired-<n>`, and the next run goes on from what is left on disk: the
//! label it disabled is still disabled and still marked, so it is accepted. A finished set
//! aside names every `retired-<n>` that holds anything.
//!
//! After a set aside the label stays disabled, and no property list is left to load. The next
//! install enables the label before it loads its own job.
//!
//! The running program may be inside the install folder, for example when `up` was started
//! from the installed command. Because the install folder only ever moves by rename, the
//! program keeps its file. The root helper installs that very file from its new place
//! ([`held_path`]).

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, fcntl, openat};
use nix::libc;
use nix::sys::stat::{FileStat, Mode, fchmod, fstat};
use nix::unistd::{UnlinkatFlags, fchown, fsync, unlinkat};

use crate::up::pinned::{
    self, Folder, Kind, identity, is, link_points_at, make_retired, move_entry, open_folder,
    open_join, open_root, stat_at, walk,
};
use infraternal_plugin_mesh::macos_service;

/// The folder the install folder and the pending join sit in, under the root.
const APP_SUPPORT: &str = "Library/Application Support";
/// The install folder's name in [`APP_SUPPORT`] (`macos_service::MACHINE_BASE`).
const BASE: &str = "infraternal";
/// The pending join's name in [`APP_SUPPORT`] (`up_link_helper::JOIN_DATA` on a Mac).
const JOIN: &str = "infraternal-join";
/// The folder of system launchd property lists, under the root.
const DAEMONS: &str = "Library/LaunchDaemons";
/// The folder of the `infraternal` command link, under the root.
const LOCAL_BIN: &str = "usr/local/bin";
/// The command link's name in [`LOCAL_BIN`].
const COMMAND: &str = "infraternal";
/// The largest property list read for the ownership proof; `up`'s own are under 2 KiB.
const PLIST_LIMIT: i64 = 64 * 1024;
/// The marker in the pending join that says a set aside disabled the job's label (step 3 of
/// the module docs). It is written and synced before launchd is told to disable the label, so
/// a label disabled without it was disabled by someone else, and a rerun after a crash knows
/// the disabled label is its own. The pending join's removal takes it with it.
pub(in crate::up) const DISABLED_MARK: &str = "launchd-disabled";
/// The beginnings of every launchd label any build of infraternal used: today's, and the old
/// one (#580).
const LABEL_ROOTS: [&str; 2] = ["kayg.infraternal.", "org.infraternal."];

/// What a set aside moved, for `up` to say where it went.
#[derive(Debug)]
pub(in crate::up) struct SetAside {
    /// The new `retired-<n>` folder in the pending join.
    pub(in crate::up) retired: PathBuf,
    /// Every `retired-<n>` in the pending join that holds anything, `retired` among them, in
    /// order: an earlier run that stopped part way left the others.
    pub(in crate::up) kept: Vec<PathBuf>,
    /// Whether any install file went too: the program folder or ownership receipt inside the
    /// install folder, the property list, or the command link.
    pub(in crate::up) files: bool,
}

/// Something launchd would act on for infraternal that `up` didn't write, so a set aside never
/// moves or changes it.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::up) enum Foreign {
    /// A property list in `/Library/LaunchDaemons`: this job's with other bytes than `up`
    /// writes, or another infraternal label's.
    File(PathBuf),
    /// A label launchd has disabled that no set aside marked as its own.
    Disabled(String),
}

/// Why a set aside did not finish. A set aside only goes forward: what moved before the
/// refusal stays in its `retired-<n>`, and the next run goes on from there.
#[derive(Debug)]
pub(in crate::up) enum Refused {
    /// launchd shows the job loaded or running before anything moved
    /// (`LinkRefusal::AgentRunning`).
    Running,
    /// launchd showed the job loaded or running again after its property list moved into this
    /// `retired-<n>` (`LinkRefusal::AgentStarted`). Nothing else moved.
    Started(PathBuf),
    /// Install files are there and only the agent's data may move (`--start-over`;
    /// `LinkRefusal::AgentInstalled`).
    Installed,
    /// launchd has something for infraternal that `up` didn't write
    /// (`LinkRefusal::UnknownAgentUnit`). Nothing moved.
    UnknownJob(Foreign),
    /// Anything else, with what went wrong. What moved before it stays in `retired-<n>`.
    Failed(io::Error),
}

impl From<io::Error> for Refused {
    fn from(error: io::Error) -> Self {
        Self::Failed(error)
    }
}

impl From<Errno> for Refused {
    fn from(errno: Errno) -> Self {
        Self::Failed(errno.into())
    }
}

/// The launchd side of a set aside. It is passed in so tests can run [`set_aside`] without
/// root or launchd. In production these are the recovery hold's lifecycle lock
/// (`RecoveryHold`) and `macos::agent_job_stopped`.
pub(in crate::up) struct Job<'a> {
    /// The job's label (`macos_service::LABEL`); its property list is `<label>.plist`.
    pub(in crate::up) label: &'a str,
    /// Other infraternal labels `up` writes and a set aside leaves alone: the user-mode
    /// helper's (`macos_user_mode::HELPER_LABEL`).
    pub(in crate::up) leave: &'a [&'a str],
    /// Every label launchd has disabled now (`MachineLock::disabled_labels`).
    pub(in crate::up) disabled: &'a mut dyn FnMut() -> io::Result<Vec<String>>,
    /// Keep launchd from loading or starting the job (`MachineLock::disable_service`).
    pub(in crate::up) block: &'a mut dyn FnMut() -> io::Result<()>,
    /// Whether launchd shows the job not loaded, not running and with no process.
    pub(in crate::up) stopped: &'a mut dyn FnMut() -> io::Result<bool>,
    /// Undo `block` when the set aside is refused before anything moved
    /// (`MachineLock::enable_service`).
    pub(in crate::up) allow: &'a mut dyn FnMut() -> io::Result<()>,
}

/// One file a set aside moves besides the install folder: the folder it is in, its name
/// there, its name in `retired-<n>`, what it is, and its identity when checked.
struct Entry<'a> {
    /// The folder it is in.
    folder: &'a Folder,
    /// Its name there.
    name: &'a str,
    /// Its name in `retired-<n>`.
    kept_as: &'static str,
    /// What it is.
    kind: Kind,
    /// Its device and inode when checked.
    identity: (u64, u64),
}

#[cfg(test)]
thread_local! {
    /// Tests on this thread stop a set aside right after its property list moved and launchd
    /// showed the job stopped, as a crash there would, to check that the next run finishes.
    pub(in crate::up) static TEST_STOP_AFTER_PLIST: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// What `up` prints about `foreign` before its refusal: the exact file or label, and the one
/// step that lets a set aside go on while the person keeps what is theirs (Astra #901 r15
/// P2-6). For a disabled label that step is `launchctl enable`, which a test runs as printed.
pub(in crate::up) fn foreign_text(foreign: &Foreign) -> String {
    match foreign {
        Foreign::File(path) => {
            let label = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or_default();
            format!(
                "infraternal up: {} wasn't written by infraternal up, so up won't move it. Keep it. If its job is no longer needed, run sudo launchctl bootout system/{label} and move the file to a folder you keep, then run this again.",
                path.display()
            )
        }
        Foreign::Disabled(label) => format!(
            "infraternal up: launchd has {label} disabled, and infraternal up didn't disable it, so up won't change it. If it should load again, run sudo launchctl enable system/{label}, then run this again."
        ),
    }
}

/// Whether `label` is one any build of infraternal used ([`LABEL_ROOTS`]).
fn infraternal_label(label: &str) -> bool {
    LABEL_ROOTS.iter().any(|root| label.starts_with(root))
}

/// Whether the property list `stat`, named `name` in `daemons`, is `up`'s own: a regular
/// file of root's that only root may change, with one name. It is read through a handle with
/// the same identity, and `ours` must accept its bytes.
fn plist_is_ours(
    daemons: &Folder,
    name: &str,
    stat: &FileStat,
    owner: u32,
    ours: fn(&[u8]) -> bool,
) -> io::Result<bool> {
    use std::io::Read as _;
    if !is(stat, libc::S_IFREG)
        || stat.st_uid != owner
        || stat.st_mode & 0o022 != 0
        || stat.st_nlink != 1
        || stat.st_size > PLIST_LIMIT
    {
        return Ok(false);
    }
    let fd = openat(
        &daemons.fd,
        name,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;
    if identity(&fstat(&fd)?) != identity(stat) {
        return Ok(false);
    }
    let mut contents = Vec::new();
    File::from(fd)
        .take(PLIST_LIMIT.unsigned_abs())
        .read_to_end(&mut contents)?;
    Ok(ours(&contents))
}

/// The first property list in `daemons` for an infraternal label other than `plist` and the
/// ones named in `leave`, as its path: one `up` didn't write, or one of the old labels
/// (#580). A set aside never moves those, so it refuses while one is there.
fn other_plist(daemons: &Folder, plist: &str, leave: &[&str]) -> io::Result<Option<PathBuf>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(&daemons.path)? {
        let name = entry?.file_name();
        let Some(name) = name.to_str() else { continue };
        let label = name.strip_suffix(".plist").unwrap_or(name);
        if name != plist && infraternal_label(label) && !leave.contains(&label) {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names.first().map(|name| daemons.path.join(name)))
}

/// The command link's folder, `/usr/local/bin`, as a trusted [`Folder`], or `None` when it is
/// missing.
///
/// On some Macs a package manager has made that folder the person's own. A set aside never
/// moves anything out of a folder others may change. But it need not refuse the whole set
/// aside for that folder either: with no `infraternal` entry in it, there is nothing of the
/// install there, and the set aside goes on without it. With an entry, it refuses and names
/// the entry, so the person removes it and runs the same step again.
///
/// # Errors
/// A folder on the way is a link or can't be opened, or the untrusted folder holds an
/// `infraternal` entry.
fn command_folder(root: &Folder, owner: u32) -> io::Result<Option<Folder>> {
    match walk(root, LOCAL_BIN, owner) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {}
        other => return other,
    }
    // Only looked into, never moved from: `usr/local` must still be trusted, and `bin` is
    // opened without following a link.
    let Some((parent, name)) = LOCAL_BIN.rsplit_once('/') else {
        return Err(pinned::untrusted(&root.path.join(LOCAL_BIN)));
    };
    let parent =
        walk(root, parent, owner)?.ok_or_else(|| pinned::untrusted(&root.path.join(LOCAL_BIN)))?;
    let folder = openat(&parent.fd, name, pinned::folder_flags(), Mode::empty())
        .map_err(|_| pinned::untrusted(&root.path.join(LOCAL_BIN)))?;
    match nix::sys::stat::fstatat(&folder, COMMAND, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW) {
        Err(Errno::ENOENT) => Ok(None),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is in a folder others can change, so up won't move it. Remove it, then run the same command again.",
                root.path.join(LOCAL_BIN).join(COMMAND).display()
            ),
        )),
        Err(errno) => Err(errno.into()),
    }
}

/// Write [`DISABLED_MARK`] into `join` and sync it, before the label is disabled.
fn mark_disabled(join: &Folder) -> io::Result<()> {
    let mark = openat(
        &join.fd,
        DISABLED_MARK,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )?;
    fsync(&mark)?;
    fsync(&join.fd)?;
    Ok(())
}

/// Every `retired-<n>` folder in `join` that holds anything, in order of `n`; one a run made
/// but put nothing in keeps nothing, so it isn't named.
fn kept(join: &Folder) -> io::Result<Vec<PathBuf>> {
    let mut kept = Vec::new();
    for entry in std::fs::read_dir(&join.path)? {
        let name = entry?.file_name();
        let number = name
            .to_str()
            .and_then(|name| name.strip_prefix(pinned::RETIRED_PREFIX))
            .and_then(|number| number.parse::<u32>().ok());
        let path = join.path.join(name);
        if let Some(number) = number
            && std::fs::read_dir(&path)?.next().is_some()
        {
            kept.push((number, path));
        }
    }
    kept.sort();
    Ok(kept.into_iter().map(|(_, path)| path).collect())
}

/// Set aside the install that no install journal records under `root` (see the module docs).
/// `program` is the install's program (the command link's only accepted target), and `ours`
/// the proof that a property list's bytes are ones `up` wrote.
///
/// With `with_files` (`--set-aside-foreign`), the install files go with the agent's data.
/// Without it (`--start-over`), any of them refuses ([`Refused::Installed`]). Returns `None`
/// when there is no install folder. The caller holds the pending join's lock and the
/// lifecycle lock, and has found no journal, or one that records nothing of this install.
///
/// # Errors
/// A [`Refused`] says why. See the module docs for when each one comes.
pub(in crate::up) fn set_aside(
    root: &Path,
    owner: u32,
    program: &str,
    ours: fn(&[u8]) -> bool,
    with_files: bool,
    job: &mut Job<'_>,
) -> Result<Option<SetAside>, Refused> {
    let plist = format!("{}.plist", job.label);
    let plist = plist.as_str();
    // Step 1: every folder is checked and held.
    let root_folder = open_root(root, owner)?;
    let Some(app_support) = walk(&root_folder, APP_SUPPORT, owner)? else {
        return Ok(None);
    };
    let Some(base) = open_folder(&app_support, BASE, owner)? else {
        return Ok(None);
    };
    let join = open_join(&app_support, JOIN, owner, true)?
        .ok_or_else(|| pinned::untrusted(&app_support.path.join(JOIN)))?;
    let daemons = walk(&root_folder, DAEMONS, owner)?;
    let local_bin = command_folder(&root_folder, owner)?;

    // Step 2: what moves is ours. The install folder is the one held above, on the pending
    // join's volume, because a folder only ever moves by rename.
    let base_stat = stat_at(&app_support, BASE)?.ok_or_else(|| pinned::changed(&base.path))?;
    let base_identity = identity(&base_stat);
    if base_identity != identity(&fstat(&base.fd)?) {
        return Err(pinned::changed(&base.path).into());
    }
    if base_identity.0 != join.device {
        return Err(io::Error::other(format!(
            "{} is on another volume than {}, so up won't set it aside",
            base.path.display(),
            join.path.display()
        ))
        .into());
    }
    let mut files = false;
    for name in ["bin", macos_service::MACHINE_OWNER] {
        files |= stat_at(&base, name)?.is_some();
    }
    let mut entries = Vec::new();
    if let Some(daemons) = &daemons {
        if let Some(other) = other_plist(daemons, plist, job.leave)? {
            return Err(Refused::UnknownJob(Foreign::File(other)));
        }
        if let Some(stat) = stat_at(daemons, plist)? {
            if !plist_is_ours(daemons, plist, &stat, owner, ours)? {
                return Err(Refused::UnknownJob(Foreign::File(daemons.path.join(plist))));
            }
            entries.push(Entry {
                folder: daemons,
                name: plist,
                kept_as: "plist",
                kind: Kind::File,
                identity: identity(&stat),
            });
        }
    }
    if let Some(local_bin) = &local_bin
        && let Some(stat) = stat_at(local_bin, COMMAND)?
        && is(&stat, libc::S_IFLNK)
        && link_points_at(local_bin, COMMAND, &[program])?
    {
        entries.push(Entry {
            folder: local_bin,
            name: COMMAND,
            kept_as: "command",
            kind: Kind::Link,
            identity: identity(&stat),
        });
    }
    files |= !entries.is_empty();
    if files && !with_files {
        return Err(Refused::Installed);
    }

    // Step 3: only disabled labels this set aside marked, then restarts blocked, then the job
    // must show stopped.
    let disabled = (job.disabled)()?;
    if let Some(other) = disabled.iter().find(|label| {
        *label != job.label && infraternal_label(label) && !job.leave.contains(&label.as_str())
    }) {
        return Err(Refused::UnknownJob(Foreign::Disabled(other.clone())));
    }
    let marked = stat_at(&join, DISABLED_MARK)?.is_some();
    let was_disabled = disabled.iter().any(|label| label == job.label);
    if was_disabled && !marked {
        return Err(Refused::UnknownJob(Foreign::Disabled(job.label.to_owned())));
    }
    if !was_disabled {
        if !marked {
            mark_disabled(&join)?;
        }
        (job.block)()?;
    }
    // Before anything moved, a refusal leaves launchd as it found it: the label is enabled
    // again, and its marker removed, only when this run disabled it.
    let refuse = |job: &mut Job<'_>, refused: Refused| -> Refused {
        if was_disabled {
            return refused;
        }
        let undone = (job.allow)().and_then(|()| {
            unlinkat(&join.fd, DISABLED_MARK, UnlinkatFlags::NoRemoveDir)?;
            fsync(&join.fd)?;
            Ok(())
        });
        match undone {
            Ok(()) => refused,
            Err(error) => Refused::Failed(error),
        }
    };
    match (job.stopped)() {
        Ok(true) => {}
        Ok(false) => return Err(refuse(job, Refused::Running)),
        Err(error) => return Err(refuse(job, Refused::Failed(error))),
    }

    // Step 4: the property list first, then launchd must still show the job stopped. From
    // here on nothing goes back.
    let retired = match make_retired(&join, owner) {
        Ok(retired) => retired,
        Err(error) => return Err(refuse(job, error.into())),
    };
    let (first, rest): (Vec<&Entry>, Vec<&Entry>) =
        entries.iter().partition(|entry| entry.kept_as == "plist");
    for entry in &first {
        move_entry(
            entry.folder,
            entry.name,
            &retired,
            entry.kept_as,
            entry.kind,
            entry.identity,
        )?;
    }
    if !(job.stopped)()? {
        return Err(Refused::Started(retired.path));
    }
    #[cfg(test)]
    if TEST_STOP_AFTER_PLIST.get() {
        return Err(io::Error::other("stopped after the property list, for a test").into());
    }

    // The command link, then the install folder with the keys, last.
    for entry in rest {
        move_entry(
            entry.folder,
            entry.name,
            &retired,
            entry.kept_as,
            entry.kind,
            entry.identity,
        )?;
    }
    move_entry(
        &app_support,
        BASE,
        &retired,
        "agent",
        Kind::Folder,
        base_identity,
    )?;
    // Whatever modes it had, the kept folder is root's alone (Astra #901 r13 P1). That is also
    // why only root can reach the program in it, which the root helper may still install from
    // (`held_path`): `retired-<n>` is root's and 0700.
    let agent = openat(&retired.fd, "agent", pinned::folder_flags(), Mode::empty())?;
    fchown(
        &agent,
        Some(nix::unistd::Uid::from_raw(owner)),
        Some(nix::unistd::getegid()),
    )?;
    fchmod(&agent, Mode::from_bits_truncate(0o700))?;
    fsync(&agent)?;
    fsync(&retired.fd)?;
    fsync(&join.fd)?;
    fsync(&app_support.fd)?;
    Ok(Some(SetAside {
        kept: kept(&join)?,
        retired: retired.path,
        files,
    }))
}

/// Where the file open as `file` is now: the root helper's install source on a Mac (#876;
/// Astra #901 r14 P2-3, r15 P1-3).
///
/// The root helper holds its own program open from its first check (`up::own_image`). When
/// `up` was started from the installed program, a set aside has since moved that file into a
/// `retired-<n>`, and this names its new place, so the helper installs this very build. It
/// only copies from there, never runs it. Only root can reach that place: `retired-<n>` and
/// the folder in it are root's and 0700. The kernel answers from the open file (`F_GETPATH`). The answer counts only while that
/// path holds the same file (device and inode): a path that now names another file, or none,
/// is an error, never a guess.
///
/// # Errors
/// The kernel has no path for the file, or the path no longer holds it.
pub(in crate::up) fn held_path(file: &File) -> io::Result<PathBuf> {
    use std::os::unix::fs::MetadataExt as _;
    let mut path = PathBuf::new();
    fcntl(file, FcntlArg::F_GETPATH(&mut path))?;
    let opened = file.metadata()?;
    let there = std::fs::symlink_metadata(&path)?;
    if !there.is_file() || (there.dev(), there.ino()) != (opened.dev(), opened.ino()) {
        return Err(io::Error::other(format!(
            "{} no longer holds this program, so up won't start it",
            path.display()
        )));
    }
    Ok(path)
}

/// The set aside on a scratch root, with launchd as a log of steps.
#[cfg(test)]
#[path = "up_macos_set_aside_tests.rs"]
mod tests;
