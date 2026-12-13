//! Setting aside a Mac's system install that no install journal records (#876; Astra #901
//! r12 P2-5, r13 and r14 on the Mac). This is the Mac's side of `up --start-over` and
//! `up --system --set-aside-foreign`. The folder work is the same as on Linux and uses the
//! shared pinned-folder code (`up::pinned`). Only the launchd steps and the proof that a
//! file is `up`'s own are the Mac's.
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
//!      exactly the ones some build of `up` wrote (`macos_service::is_written_machine_plist`).
//!      Any other property list is never moved ([`Refused::UnknownJob`]).
//!    - The command link moves only while it points at the install's program.
//! 3. **Nothing runs, and nothing can start.** The label's override is read first. Unless it
//!    is already disabled, launchd is told to disable it, so it will neither load nor start
//!    the job. Only then must launchd show the job not loaded, not running and with no
//!    process. A job that loaded or started before the block is caught by that check. After
//!    the block, a job that is not loaded cannot be started: kickstart needs a loaded job,
//!    and launchd refuses to load a disabled one.
//! 4. **Nothing started while the property list moved.** The property list moves first, and
//!    launchd must show the job stopped once more. If it does not, the property list goes
//!    back where it was, the label is enabled again (only if this set aside disabled it) and
//!    nothing else moves.
//!
//! Only then do the command link and, last, the install folder move. The install folder holds
//! the agent's keys, any Secrets and the node's mesh key. Each move checks before and after
//! that the entry is still the one checked in step 2 (device and inode). A file on another
//! volume than the pending join is copied in, the copy and its folder are synced, the original
//! is checked again, and only then is its name removed. A folder never crosses volumes.
//!
//! After a set aside the label stays disabled, and no property list is left to load. The next
//! install enables the label before it loads its own job.
//!
//! The running program may be inside the install folder, for example when `up` was started
//! from the installed command. Because the install folder only ever moves by rename, the
//! program keeps its file. `up` reads its new place from a handle it opened at start
//! ([`held_path`]) and starts the root helper from there.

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

/// What a set aside moved, for `up` to say where it went.
#[derive(Debug)]
pub(in crate::up) struct SetAside {
    /// The new `retired-<n>` folder in the pending join.
    pub(in crate::up) retired: PathBuf,
    /// Whether any install file went too: the program folder or ownership receipt inside the
    /// install folder, the property list, or the command link.
    pub(in crate::up) files: bool,
}

/// Why a set aside did not happen. Except for [`Refused::Failed`], nothing moved, or what
/// moved was put back.
#[derive(Debug)]
pub(in crate::up) enum Refused {
    /// launchd shows the job loaded or running, before the move or after the property list
    /// moved (`LinkRefusal::AgentRunning`).
    Running,
    /// Install files are there and only the agent's data may move (`--start-over`;
    /// `LinkRefusal::AgentInstalled`).
    Installed,
    /// The property list is not one `up` wrote, so it is never moved
    /// (`LinkRefusal::UnknownAgentUnit`).
    UnknownJob,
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

/// The launchd steps of a set aside. They are passed in so tests can run [`set_aside`]
/// without root or launchd. In production they are the recovery hold's lifecycle lock
/// (`RecoveryHold`) and `macos::agent_job_stopped`.
pub(in crate::up) struct Job<'a> {
    /// Whether the label is disabled now (`MachineLock::service_disabled`).
    pub(in crate::up) disabled: &'a mut dyn FnMut() -> io::Result<bool>,
    /// Keep launchd from loading or starting the job (`MachineLock::disable_service`).
    pub(in crate::up) block: &'a mut dyn FnMut() -> io::Result<()>,
    /// Whether launchd shows the job not loaded, not running and with no process.
    pub(in crate::up) stopped: &'a mut dyn FnMut() -> io::Result<bool>,
    /// Undo `block` when the set aside is refused (`MachineLock::enable_service`).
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

/// Set aside the install that no install journal records under `root` (see the module docs).
/// `plist` is the property list's name in `/Library/LaunchDaemons`, `program` the install's
/// program (the command link's only accepted target), and `ours` the proof that a property
/// list's bytes are ones `up` wrote.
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
    plist: &str,
    program: &str,
    ours: fn(&[u8]) -> bool,
    with_files: bool,
    job: &mut Job<'_>,
) -> Result<Option<SetAside>, Refused> {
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
    if let Some(daemons) = &daemons
        && let Some(stat) = stat_at(daemons, plist)?
    {
        if !plist_is_ours(daemons, plist, &stat, owner, ours)? {
            return Err(Refused::UnknownJob);
        }
        entries.push(Entry {
            folder: daemons,
            name: plist,
            kept_as: "plist",
            kind: Kind::File,
            identity: identity(&stat),
        });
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

    // Step 3: restarts are blocked, then the job must show stopped.
    let was_disabled = (job.disabled)()?;
    if !was_disabled {
        (job.block)()?;
    }
    let refuse = |job: &mut Job<'_>, refused: Refused| -> Refused {
        if was_disabled {
            return refused;
        }
        match (job.allow)() {
            Ok(()) => refused,
            Err(error) => Refused::Failed(error),
        }
    };
    match (job.stopped)() {
        Ok(true) => {}
        Ok(false) => return Err(refuse(job, Refused::Running)),
        Err(error) => return Err(refuse(job, Refused::Failed(error))),
    }

    // Step 4: the property list first, then launchd must still show the job stopped.
    let retired = match make_retired(&join, owner) {
        Ok(retired) => retired,
        Err(error) => return Err(refuse(job, error.into())),
    };
    let (first, rest): (Vec<&Entry>, Vec<&Entry>) =
        entries.iter().partition(|entry| entry.kept_as == "plist");
    let mut moved = Vec::new();
    let held = take_plist(&first, &retired, &mut moved, job);
    if let Err(refused) = held {
        put_back(&moved, &retired, &join)?;
        return Err(refuse(job, refused));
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
    // Whatever modes it had, the kept folder is root's alone (Astra #901 r13 P1).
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
        retired: retired.path,
        files,
    }))
}

/// Step 4 of the module docs: move the property list (`first`) into `retired`, recording it in
/// `moved`, and show the job stopped again. A refusal leaves in `moved` what the caller must
/// put back.
fn take_plist<'a, 'b>(
    first: &[&'b Entry<'a>],
    retired: &Folder,
    moved: &mut Vec<(&'b Entry<'a>, (u64, u64))>,
    job: &mut Job<'_>,
) -> Result<(), Refused> {
    for entry in first {
        let identity = move_entry(
            entry.folder,
            entry.name,
            retired,
            entry.kept_as,
            entry.kind,
            entry.identity,
        )?;
        moved.push((*entry, identity));
    }
    if (job.stopped)()? {
        Ok(())
    } else {
        Err(Refused::Running)
    }
}

/// Put what [`take_plist`] moved back where it was, then remove the empty `retired` folder
/// from `join`. Removing it only ever removes an empty folder.
fn put_back(moved: &[(&Entry, (u64, u64))], retired: &Folder, join: &Folder) -> io::Result<()> {
    for (entry, identity) in moved.iter().rev() {
        move_entry(
            retired,
            entry.kept_as,
            entry.folder,
            entry.name,
            entry.kind,
            *identity,
        )?;
    }
    if let Some(name) = retired.path.file_name() {
        unlinkat(&join.fd, name, UnlinkatFlags::RemoveDir)?;
        fsync(&join.fd)?;
    }
    Ok(())
}

/// Where the file open as `file` is now (Astra #901 r14 P2-3 on the Mac).
///
/// `up` opens its own program when it starts. After a set aside has moved the install folder,
/// this names the program's new place, so the root helper `up` starts is still this build.
/// The kernel answers from the open file (`F_GETPATH`). The answer counts only while that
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
