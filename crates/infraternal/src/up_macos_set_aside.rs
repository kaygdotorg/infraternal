//! Setting aside this join's own agent data on a Mac, when no install journal records it
//! (#876; Astra #901 r12 P2-5, r13, r14 and r15 on the Mac). This is the Mac's side of
//! `up --system --start-over`. It runs only inside the root helper that `up` started with its
//! one sudo, after the helper checked it is the program `up` was started from. The folder work
//! is the same as on Linux and uses the shared pinned-folder code (`up::pinned`).
//!
//! A start-over sets aside only what holds this join's own keys: the install folder,
//! `/Library/Application Support/infraternal`, when nothing else of an install is there. That
//! is its program folder or ownership receipt, the launchd property list, or the command link.
//! A fresh Mac install first proves the folder, the property list and the command link are all
//! absent, so moving less than the whole folder would leave a device that can never install
//! again. With any install file there, `up` moves nothing (D545): it prints the commands that
//! move the install aside (`macos::manual`), and the person runs them.
//!
//! Before the move, a set aside proves these, in this order:
//!
//! 1. **The folders are trusted.** Each of these is opened without following a link, owned
//!    by root and not writable by group or others, and held open: `/`, `/Library`,
//!    `/Library/Application Support`, the install folder, the pending join and
//!    `/Library/LaunchDaemons`. Every later step names entries relative to those handles, so
//!    no folder can be swapped for a link in between.
//! 2. **No other launchd job is ours to doubt.** No property list for an infraternal label is
//!    in `/Library/LaunchDaemons`, except the ones `up` leaves alone (the user-mode helper's):
//!    one of this job's that some build of `up` wrote (`macos_service::is_written_machine_plist`)
//!    is an install file, and any other is named and refused ([`Refused::UnknownJob`]). A
//!    property list of the old `org.infraternal` labels is one of those: moving those over is
//!    #580's.
//! 3. **Nothing else of an install is there** ([`Refused::Installed`]).
//! 4. **Nothing runs.** launchd must show the job not loaded, not running and with no process
//!    ([`Refused::Running`]). With no property list, nothing can load it again.
//!
//! Only then does the install folder move, whole, by rename into a new root-only
//! `retired-<n>` in the pending join, `/Library/Application Support/infraternal-join`, and
//! every later removal of the pending join keeps it. The move checks before and after that
//! the folder is still the one checked (device and inode). Nothing is ever deleted.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, fcntl, openat};
use nix::libc;
use nix::sys::stat::{FileStat, Mode, fchmod, fstat};
use nix::unistd::{fchown, fsync};

use crate::up::pinned::{
    self, Folder, Kind, identity, is, make_retired, move_entry, open_folder, open_join, open_root,
    stat_at, walk,
};
use infraternal_plugin_mesh::macos_service;

/// The folder the install folder and the pending join sit in, under the root.
pub(in crate::up) const APP_SUPPORT: &str = "Library/Application Support";
/// The install folder's name in [`APP_SUPPORT`] (`macos_service::MACHINE_BASE`).
pub(in crate::up) const BASE: &str = "infraternal";
/// The pending join's name in [`APP_SUPPORT`] (`up_link_helper::JOIN_DATA` on a Mac).
const JOIN: &str = "infraternal-join";
/// The folder of system launchd property lists, under the root.
pub(in crate::up) const DAEMONS: &str = "Library/LaunchDaemons";
/// The `infraternal` command on the PATH, under the root (`macos_service`'s command link).
pub(in crate::up) const COMMAND: &str = "usr/local/bin/infraternal";
/// The largest property list read for the ownership proof; `up`'s own are under 2 KiB.
const PLIST_LIMIT: i64 = 64 * 1024;
/// The beginnings of every launchd label any build of infraternal used: today's, and the old
/// one (#580).
pub(in crate::up) const LABEL_ROOTS: [&str; 2] = ["kayg.infraternal.", "org.infraternal."];

/// Where a set aside put the install folder, for `up` to say so.
#[derive(Debug)]
pub(in crate::up) struct SetAside {
    /// The new `retired-<n>` folder in the pending join.
    pub(in crate::up) retired: PathBuf,
    /// Every `retired-<n>` in the pending join that holds anything, `retired` among them, in
    /// order: earlier start-overs left the others.
    pub(in crate::up) kept: Vec<PathBuf>,
}

/// Why a set aside did not happen. Nothing moved in any of them.
#[derive(Debug)]
pub(in crate::up) enum Refused {
    /// launchd shows the job loaded or running (`LinkRefusal::AgentRunning`).
    Running,
    /// Install files are there besides the agent's data (`LinkRefusal::AgentInstalled`).
    Installed,
    /// A launchd property list for infraternal that `up` didn't write, named by its path
    /// (`LinkRefusal::UnknownAgentUnit`). `up` prints the name from its own scan of the
    /// folders (`up::macos::manual`), so only the tests read the path here, to prove the
    /// refusal named the right file.
    UnknownJob(
        #[cfg_attr(
            not(test),
            expect(dead_code, reason = "up names the job from its manual-steps scan")
        )]
        PathBuf,
    ),
    /// Anything else, with what went wrong.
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
/// root or launchd.
pub(in crate::up) struct Job<'a> {
    /// The job's label (`macos_service::LABEL`); its property list is `<label>.plist`.
    pub(in crate::up) label: &'a str,
    /// Other infraternal labels `up` writes and leaves alone: the user-mode helper's
    /// (`macos_user_mode::HELPER_LABEL`).
    pub(in crate::up) leave: &'a [&'a str],
    /// Whether launchd shows the job not loaded, not running and with no process
    /// (`macos::agent_job_stopped`).
    pub(in crate::up) stopped: &'a mut dyn FnMut() -> io::Result<bool>,
}

/// Whether `label` is one any build of infraternal used ([`LABEL_ROOTS`]).
pub(in crate::up) fn infraternal_label(label: &str) -> bool {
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

/// The infraternal labels' property list names in the folder `daemons`, other than the ones
/// named in `leave`, sorted.
///
/// # Errors
/// The folder can't be listed.
pub(in crate::up) fn infraternal_plists(daemons: &Path, leave: &[&str]) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(daemons)? {
        let name = entry?.file_name();
        let Some(name) = name.to_str() else { continue };
        let label = name.strip_suffix(".plist").unwrap_or(name);
        if infraternal_label(label) && !leave.contains(&label) {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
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

/// Set aside the install folder under `root` that no install journal records and that holds
/// nothing but agent data (see the module docs). `ours` is the proof that a property list's
/// bytes are ones `up` wrote. Returns `None` when there is no install folder. The caller holds
/// the pending join's lock and the lifecycle lock, and has found no journal, or one that
/// records nothing of this install.
///
/// # Errors
/// A [`Refused`] says why. Nothing moved.
pub(in crate::up) fn set_aside(
    root: &Path,
    owner: u32,
    ours: fn(&[u8]) -> bool,
    job: &mut Job<'_>,
) -> Result<Option<SetAside>, Refused> {
    let plist = format!("{}.plist", job.label);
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

    // The install folder is the one held above, on the pending join's volume, because a
    // folder only ever moves by rename.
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

    // Steps 2 and 3: no property list `up` didn't write, and no install file.
    let mut files = false;
    if let Some(daemons) = &daemons {
        for name in infraternal_plists(&daemons.path, job.leave)? {
            let ours = name == plist
                && stat_at(daemons, &name)?
                    .map(|stat| plist_is_ours(daemons, &name, &stat, owner, ours))
                    .transpose()?
                    .unwrap_or(false);
            if !ours {
                return Err(Refused::UnknownJob(daemons.path.join(name)));
            }
            files = true;
        }
    }
    for name in ["bin", macos_service::MACHINE_OWNER] {
        files |= stat_at(&base, name)?.is_some();
    }
    // Any entry in the command's place: a fresh install needs it gone too.
    files |= std::fs::symlink_metadata(root.join(COMMAND)).is_ok();
    if files {
        return Err(Refused::Installed);
    }

    // Step 4: launchd shows the job stopped.
    if !(job.stopped)()? {
        return Err(Refused::Running);
    }

    let retired = make_retired(&join, owner)?;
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
        kept: kept(&join)?,
        retired: retired.path,
    }))
}

/// Where the file open as `file` is now: the root helper's install source on a Mac (#876;
/// Astra #901 r14 P2-3, r15 P1-3).
///
/// The root helper holds its own program open from its first check (`up::own_image`) and
/// installs that very file, wherever it is by then: the kernel answers from the open file
/// (`F_GETPATH`), so a rename after the check can't make the helper copy another build. It
/// only copies from there, never runs it. The answer counts only while that path holds the
/// same file (device and inode): a path that now names another file, or none, is an error,
/// never a guess.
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

/// The set aside on a scratch root, with launchd's answers given.
#[cfg(test)]
#[path = "up_macos_set_aside_tests.rs"]
mod tests;
