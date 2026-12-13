//! Setting aside an infraternal agent install that no install journal records (#801 L1; Astra
//! #901 r12 P2-5, r13, r14). `up --start-over` does this for this join's own orphaned agent
//! folder; `up --set-aside-foreign` does it for whatever another install left: the agent
//! folder and the install files `up` writes. Nothing is ever deleted: everything goes, whole,
//! into a new root-only `retired-<n>` folder inside the pending join, which every later
//! removal of the pending join keeps.
//!
//! A set aside must never move a live install or something that only looks like ours, so it
//! proves, in this order, before the first move:
//!
//! 1. **The folders are trusted.** Every folder from the root down to `/var/lib/infraternal`,
//!    the pending join, `/etc/systemd/system` and its `multi-user.target.wants`, and
//!    `/usr/local/bin` is opened without following links, owned by root and not writable by
//!    group or others, and is held open: every later step names entries relative to these
//!    handles, so no folder can be swapped for a link in between.
//! 2. **The files are ours.** The agent and program folders are real folders owned by root
//!    that no one else may change, on the pending join's filesystem. The unit holds the exact
//!    `ExecStart=` line `up` writes; the enablement link points at that unit. A unit or link
//!    that doesn't is never moved ([`Refused::UnknownUnit`]). The command link moves only
//!    while it points at the agent's program.
//! 3. **Nothing runs.** The process and service conflict checks the preflight runs (any
//!    infraternal agent process, any unit that uses the install's paths) run first, with the
//!    files to be moved counted as ours; then the service manager must show the agent service
//!    inactive or failed with no main process.
//! 4. **Nothing starts again.** The unit and its enablement link move first and the service
//!    manager reloads, so it no longer knows a unit to start. Then the service is shown
//!    stopped again and the process check runs again; if anything started in between, both
//!    files go back where they were and nothing else moves.
//!
//! Only then do the program folder, the agent's firewall policy, the command link and,
//! last, the agent folder move. Each move checks that the entry is still the one checked in
//! step 2 (device and inode), before and after. A file on another filesystem than the pending
//! join (`/etc` or `/usr` apart from `/var`) is copied in (a link as a link), the copy and its
//! folder are synced, the original is checked again, and only then is its name removed.
//!
//! A runtime mask (`systemctl mask --runtime`) was rejected as the block on restarts: it is a
//! link in `/run/systemd/system`, which a unit in `/etc/systemd/system` takes precedence over,
//! so it would not hold for exactly the unit being moved.

use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, openat, readlinkat, renameat};
use nix::libc;
use nix::sys::stat::{FileStat, Mode, fchmod, fstat, fstatat, mkdirat};
use nix::unistd::{UnlinkatFlags, fchown, fsync, symlinkat, unlinkat};

use super::{SERVICE_BINARY, SERVICE_NAME};

/// The install's shared data folder, under the root.
const BASE: &str = "var/lib/infraternal";
/// The pending join's folder name in [`BASE`].
const JOIN: &str = "join";
/// The folder of system units, under the root.
const UNITS: &str = "etc/systemd/system";
/// The enablement folder in [`UNITS`] that `up` links the agent's unit into.
const WANTS: &str = "multi-user.target.wants";
/// The folder of the `infraternal` command link, under the root.
const LOCAL_BIN: &str = "usr/local/bin";
/// The most retired folders one pending join keeps before a set aside is refused; each one
/// is a whole earlier install, so reaching it means something keeps going wrong.
const MAX_RETIRED: u32 = 64;
/// The largest unit file read for the ownership proof; `up`'s own is under 1 KiB.
const UNIT_LIMIT: i64 = 64 * 1024;

/// What a set aside moved, for `up` to say where it went.
#[derive(Debug)]
pub(in crate::up) struct SetAside {
    /// The new `retired-<n>` folder in the pending join.
    pub(in crate::up) retired: PathBuf,
    /// Whether the agent folder moved (it holds the keys and any Secrets).
    pub(in crate::up) folder: bool,
    /// Whether any install file moved (the unit, its link, the program, the command link).
    pub(in crate::up) files: bool,
}

/// Why a set aside did not happen. Except for [`Refused::Failed`], nothing moved, or what
/// moved was put back.
#[derive(Debug)]
pub(in crate::up) enum Refused {
    /// The agent service, or another infraternal agent process, is running, or started while
    /// the unit was being moved (`LinkRefusal::AgentRunning`).
    Running,
    /// Install files are there and only the agent folder may move (`--start-over`;
    /// `LinkRefusal::AgentInstalled`).
    Installed,
    /// The agent unit or its enablement link is not one `up` writes, so it is never moved
    /// (`LinkRefusal::UnknownAgentUnit`).
    UnknownUnit,
    /// Anything else, with what went wrong; what moved before it stays in `retired-<n>`.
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

/// A folder held open by a handle, checked once: a real folder (never a link), owned by the
/// install's owner (root), not writable by group or others. Every later step names entries
/// relative to the handle.
struct Folder {
    /// The open folder.
    fd: OwnedFd,
    /// Its path, only for messages.
    path: PathBuf,
    /// Its filesystem, to tell a rename from a copy.
    device: u64,
}

/// The error for a folder or entry that is not what a set aside may trust.
fn untrusted(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} isn't a folder or file owned by root that only root can change, so up won't set anything aside. Nothing was changed.",
            path.display()
        ),
    )
}

/// The flags every folder is opened with: read only, a folder, never through a link.
fn folder_flags() -> OFlag {
    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC
}

/// Whether `stat` is of the kind `kind` (`libc::S_IFDIR` and so on).
fn is(stat: &FileStat, kind: libc::mode_t) -> bool {
    stat.st_mode & libc::S_IFMT == kind
}

/// Check the open folder `fd` at `path` (see [`Folder`]).
fn checked(fd: OwnedFd, path: PathBuf, owner: u32) -> io::Result<Folder> {
    let stat = fstat(&fd)?;
    if !is(&stat, libc::S_IFDIR) || stat.st_uid != owner || stat.st_mode & 0o022 != 0 {
        return Err(untrusted(&path));
    }
    Ok(Folder {
        fd,
        path,
        device: stat.st_dev,
    })
}

/// Open the root folder `root` (`/` in production) as a trusted [`Folder`].
fn open_root(root: &Path, owner: u32) -> io::Result<Folder> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(root)?;
    checked(OwnedFd::from(file), root.to_owned(), owner)
}

/// Open the folder `name` in `parent` as a trusted [`Folder`], or `None` when there is none.
fn open_folder(parent: &Folder, name: &str, owner: u32) -> io::Result<Option<Folder>> {
    match openat(&parent.fd, name, folder_flags(), Mode::empty()) {
        Ok(fd) => checked(fd, parent.path.join(name), owner).map(Some),
        Err(Errno::ENOENT) => Ok(None),
        Err(Errno::ELOOP | Errno::ENOTDIR) => Err(untrusted(&parent.path.join(name))),
        Err(errno) => Err(errno.into()),
    }
}

/// Walk `relative` from `from`, one trusted folder at a time; `None` when one is missing.
fn walk(from: &Folder, relative: &str, owner: u32) -> io::Result<Option<Folder>> {
    let mut names = relative.split('/');
    let Some(first) = names.next() else {
        return Ok(None);
    };
    let Some(mut folder) = open_folder(from, first, owner)? else {
        return Ok(None);
    };
    for name in names {
        match open_folder(&folder, name, owner)? {
            Some(next) => folder = next,
            None => return Ok(None),
        }
    }
    Ok(Some(folder))
}

/// The pending join folder in `base`, made 0700 when missing, and checked to be private.
fn open_join(base: &Folder, owner: u32, create: bool) -> io::Result<Option<Folder>> {
    if create {
        match mkdirat(&base.fd, JOIN, Mode::from_bits_truncate(0o700)) {
            Ok(()) => fsync(&base.fd)?,
            Err(Errno::EEXIST) => {}
            Err(errno) => return Err(errno.into()),
        }
    }
    let Some(join) = open_folder(base, JOIN, owner)? else {
        return Ok(None);
    };
    if fstat(&join.fd)?.st_mode & 0o077 != 0 {
        return Err(untrusted(&join.path));
    }
    Ok(Some(join))
}

/// Check the folders a recovery or a set aside works in before it reads anything there (Astra
/// #901 r14 P1-2): every folder from `root` down to the install's data folder, and the
/// pending join when there is one (see the module docs). Nothing missing is an error; a link,
/// another owner, or a folder others may write to is.
///
/// # Errors
/// A folder is not trusted, or cannot be opened.
pub(in crate::up) fn trusted_folders(root: &Path, owner: u32) -> io::Result<()> {
    let root = open_root(root, owner)?;
    if let Some(base) = walk(&root, BASE, owner)? {
        open_join(&base, owner, false)?;
    }
    Ok(())
}

/// Where an install file is, as a set aside found it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// In the install's data folder.
    Base,
    /// In the folder of system units.
    Units,
    /// In the agent unit's enablement folder.
    Wants,
    /// In the command link's folder.
    LocalBin,
}

/// What an install file is, which decides how it may move.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A folder: renamed only, on the same filesystem.
    Folder,
    /// A regular file: renamed, or copied with its bytes.
    File,
    /// A link: renamed, or made again with the same target.
    Link,
}

/// One install file a set aside moves: where it is, its name there, its name in the retired
/// folder, what it is, and its identity (device, inode) when it was checked.
struct Entry {
    /// The folder it is in.
    place: Place,
    /// Its name there.
    name: &'static str,
    /// Its name in `retired-<n>`.
    kept_as: &'static str,
    /// What it is.
    kind: Kind,
    /// Its device and inode when checked.
    identity: (u64, u64),
}

/// The folders a set aside works in, all held open (see the module docs).
struct Folders {
    /// The install's data folder.
    base: Folder,
    /// The pending join.
    join: Folder,
    /// The folder of system units, when there is one.
    units: Option<Folder>,
    /// The agent unit's enablement folder, when there is one.
    wants: Option<Folder>,
    /// The command link's folder, when there is one.
    local_bin: Option<Folder>,
}

impl Folders {
    /// The folder for `place`; a place with no folder has no entries, so this is never asked.
    fn at(&self, place: Place) -> io::Result<&Folder> {
        match place {
            Place::Base => Some(&self.base),
            Place::Units => self.units.as_ref(),
            Place::Wants => self.wants.as_ref(),
            Place::LocalBin => self.local_bin.as_ref(),
        }
        .ok_or_else(|| io::Error::other("an install folder went missing"))
    }
}

/// The entry `name` in `folder`, not following a link, or `None` when there is none.
fn stat_at(folder: &Folder, name: &str) -> io::Result<Option<FileStat>> {
    match fstatat(&folder.fd, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(Errno::ENOENT) => Ok(None),
        Err(errno) => Err(errno.into()),
    }
}

/// The `ExecStart=` line `up` writes into the agent's unit, the proof a unit is `up`'s own.
fn own_exec_start() -> String {
    format!(
        "ExecStart={SERVICE_BINARY} agent run --data {}",
        super::super::SERVICE_DATA
    )
}

/// Whether the agent unit `stat` in `units` is one `up` wrote: a regular file of root's that
/// only root may change, with one name, read through a handle with the same identity, holding
/// [`own_exec_start`] as a whole line.
fn unit_is_ours(units: &Folder, stat: &FileStat, owner: u32) -> io::Result<bool> {
    use std::io::Read as _;
    if !is(stat, libc::S_IFREG)
        || stat.st_uid != owner
        || stat.st_mode & 0o022 != 0
        || stat.st_nlink != 1
        || stat.st_size > UNIT_LIMIT
    {
        return Ok(false);
    }
    let fd = openat(
        &units.fd,
        SERVICE_NAME,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;
    let opened = fstat(&fd)?;
    if (opened.st_dev, opened.st_ino) != (stat.st_dev, stat.st_ino) {
        return Ok(false);
    }
    let mut text = String::new();
    if std::fs::File::from(fd)
        .take(64 * 1024)
        .read_to_string(&mut text)
        .is_err()
    {
        return Ok(false);
    }
    let expected = own_exec_start();
    Ok(text.lines().any(|line| line == expected))
}

/// Whether the link `name` in `folder` points at one of `targets`.
fn link_points_at(folder: &Folder, name: &str, targets: &[&str]) -> io::Result<bool> {
    let target = readlinkat(&folder.fd, name)?;
    Ok(targets
        .iter()
        .any(|expected| target.as_os_str() == std::ffi::OsStr::new(expected)))
}

/// Whether the device's agent unit, if any, is one `up` wrote (`None` when there is none), for
/// `server init` to tell an install `--set-aside-foreign` clears from a unit it never moves.
///
/// # Errors
/// A folder on the way is not trusted, or the unit cannot be read.
pub(in crate::up) fn agent_unit_is_ours(root: &Path, owner: u32) -> io::Result<Option<bool>> {
    let root = open_root(root, owner)?;
    let Some(units) = walk(&root, UNITS, owner)? else {
        return Ok(None);
    };
    match stat_at(&units, SERVICE_NAME)? {
        Some(stat) => unit_is_ours(&units, &stat, owner).map(Some),
        None => Ok(None),
    }
}

/// Find and check every install file a set aside would move (step 2 of the module docs).
fn inventory(folders: &Folders, owner: u32) -> Result<Vec<Entry>, Refused> {
    let mut entries = Vec::new();
    let join_device = folders.join.device;
    for (name, kind) in [
        ("bin", Kind::Folder),
        ("host-firewall-agent.json", Kind::File),
        ("agent", Kind::Folder),
    ] {
        let Some(stat) = stat_at(&folders.base, name)? else {
            continue;
        };
        let trusted = match kind {
            Kind::Folder => {
                is(&stat, libc::S_IFDIR) && stat.st_mode & 0o022 == 0 && stat.st_dev == join_device
            }
            Kind::File => is(&stat, libc::S_IFREG) && stat.st_nlink == 1,
            Kind::Link => false,
        };
        if !trusted || stat.st_uid != owner {
            return Err(untrusted(&folders.base.path.join(name)).into());
        }
        entries.push(Entry {
            place: Place::Base,
            name,
            kept_as: name,
            kind,
            identity: (stat.st_dev, stat.st_ino),
        });
    }
    if let Some(units) = &folders.units
        && let Some(stat) = stat_at(units, SERVICE_NAME)?
    {
        if !unit_is_ours(units, &stat, owner)? {
            return Err(Refused::UnknownUnit);
        }
        entries.push(Entry {
            place: Place::Units,
            name: SERVICE_NAME,
            kept_as: "unit",
            kind: Kind::File,
            identity: (stat.st_dev, stat.st_ino),
        });
    }
    if let Some(wants) = &folders.wants
        && let Some(stat) = stat_at(wants, SERVICE_NAME)?
    {
        if !is(&stat, libc::S_IFLNK)
            || !link_points_at(
                wants,
                SERVICE_NAME,
                &[
                    "/etc/systemd/system/infraternal-agent.service",
                    "../infraternal-agent.service",
                ],
            )?
        {
            return Err(Refused::UnknownUnit);
        }
        entries.push(Entry {
            place: Place::Wants,
            name: SERVICE_NAME,
            kept_as: "wants",
            kind: Kind::Link,
            identity: (stat.st_dev, stat.st_ino),
        });
    }
    if let Some(local_bin) = &folders.local_bin
        && let Some(stat) = stat_at(local_bin, "infraternal")?
        && is(&stat, libc::S_IFLNK)
        && link_points_at(local_bin, "infraternal", &[SERVICE_BINARY])?
    {
        entries.push(Entry {
            place: Place::LocalBin,
            name: "infraternal",
            kept_as: "command",
            kind: Kind::Link,
            identity: (stat.st_dev, stat.st_ino),
        });
    }
    Ok(entries)
}

/// The full path of `entry`, for the conflict checks and messages.
fn path_of(folders: &Folders, entry: &Entry) -> io::Result<PathBuf> {
    Ok(folders.at(entry.place)?.path.join(entry.name))
}

/// The preflight's conflict checks, before anything moves (step 3): on a real root, no
/// infraternal agent process may run; and no unit but the ones in `entries` may use the
/// install's paths. The entries count as this run's own, so their unit is not a conflict.
fn no_conflicts(
    root: &Path,
    owner: u32,
    systemctl: &Path,
    folders: &Folders,
    entries: &[Entry],
) -> Result<(), Refused> {
    let mut owned = super::journal::Snapshot::default();
    for entry in entries {
        owned.created.push(super::Created {
            path: path_of(folders, entry)?,
            identity: entry.identity,
            enrollment: false,
        });
    }
    if root == Path::new("/") && nix::unistd::geteuid().is_root() {
        super::inspect::running_install(&owned).map_err(|error| {
            eprintln!("infraternal up: {error}");
            Refused::Running
        })?;
    }
    super::inspect::installed_services(root, owner, systemctl, &owned)?;
    Ok(())
}

/// Whether the service is shown stopped and, on a real root, no agent process runs.
fn quiet(
    root: &Path,
    owner: u32,
    systemctl: &Path,
    folders: &Folders,
    entries: &[Entry],
) -> io::Result<bool> {
    if !super::service_stopped(systemctl)? {
        return Ok(false);
    }
    match no_conflicts(root, owner, systemctl, folders, entries) {
        Ok(()) => Ok(true),
        Err(Refused::Running) => Ok(false),
        Err(Refused::Failed(error)) => Err(error),
        Err(Refused::Installed | Refused::UnknownUnit) => Ok(false),
    }
}

/// Make the next free `retired-<n>` in the pending join, 0700 and this owner's.
fn make_retired(join: &Folder, owner: u32) -> io::Result<Folder> {
    for number in 1..=MAX_RETIRED {
        let name = format!("{}{number}", crate::up_link_helper::RETIRED_PREFIX);
        match mkdirat(&join.fd, name.as_str(), Mode::from_bits_truncate(0o700)) {
            Ok(()) => {
                let fd = openat(&join.fd, name.as_str(), folder_flags(), Mode::empty())?;
                fchown(
                    &fd,
                    Some(nix::unistd::Uid::from_raw(owner)),
                    Some(nix::unistd::getegid()),
                )?;
                fchmod(&fd, Mode::from_bits_truncate(0o700))?;
                fsync(&fd)?;
                fsync(&join.fd)?;
                return checked(fd, join.path.join(name), owner);
            }
            Err(Errno::EEXIST) => {}
            Err(errno) => return Err(errno.into()),
        }
    }
    Err(io::Error::other(format!(
        "{} already holds {MAX_RETIRED} retired installs; report this before you run infraternal up again",
        join.path.display()
    )))
}

/// The error for an entry that changed after it was checked.
fn changed(path: &Path) -> io::Error {
    io::Error::other(format!(
        "{} changed while up was setting it aside, so up stopped. Run the same command again.",
        path.display()
    ))
}

/// Move `name` in `from`, a `kind` with identity `identity`, to `to_name` in `to`; returns the
/// identity it has there. The entry must still be the one checked, before and after a rename;
/// across filesystems a link is made again and a file copied (0600, synced), the destination
/// folder synced, the source checked once more, and only then removed (Astra #901 r14 P2-4).
fn move_entry(
    from: &Folder,
    name: &str,
    to: &Folder,
    to_name: &str,
    kind: Kind,
    identity: (u64, u64),
) -> io::Result<(u64, u64)> {
    let path = from.path.join(name);
    let still = |folder: &Folder, name: &str, expected: (u64, u64)| -> io::Result<()> {
        match stat_at(folder, name)? {
            Some(stat) if (stat.st_dev, stat.st_ino) == expected => Ok(()),
            _ => Err(changed(&path)),
        }
    };
    still(from, name, identity)?;
    match renameat(&from.fd, name, &to.fd, to_name) {
        Ok(()) => {
            fsync(&to.fd)?;
            fsync(&from.fd)?;
            still(to, to_name, identity)?;
            return Ok(identity);
        }
        Err(Errno::EXDEV) => {}
        Err(errno) => return Err(errno.into()),
    }
    match kind {
        Kind::Link => {
            let target = readlinkat(&from.fd, name)?;
            symlinkat(target.as_os_str(), &to.fd, to_name)?;
        }
        Kind::File => {
            let source = openat(
                &from.fd,
                name,
                OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
                Mode::empty(),
            )?;
            let opened = fstat(&source)?;
            if (opened.st_dev, opened.st_ino) != identity || !is(&opened, libc::S_IFREG) {
                return Err(changed(&path));
            }
            let copy = openat(
                &to.fd,
                to_name,
                OFlag::O_WRONLY
                    | OFlag::O_CREAT
                    | OFlag::O_EXCL
                    | OFlag::O_NOFOLLOW
                    | OFlag::O_CLOEXEC,
                Mode::from_bits_truncate(0o600),
            )?;
            let mut copy = std::fs::File::from(copy);
            io::copy(&mut std::fs::File::from(source), &mut copy)?;
            copy.sync_all()?;
        }
        Kind::Folder => {
            return Err(io::Error::other(format!(
                "{} is on another filesystem than the pending join, so up won't set it aside",
                path.display()
            )));
        }
    }
    fsync(&to.fd)?;
    still(from, name, identity)?;
    unlinkat(&from.fd, name, UnlinkatFlags::NoRemoveDir)?;
    fsync(&from.fd)?;
    let moved = stat_at(to, to_name)?.ok_or_else(|| changed(&path))?;
    Ok((moved.st_dev, moved.st_ino))
}

/// Step 4 of the module docs: move the agent's unit and its enablement link (`first`) into
/// `retired`, recording each in `moved`, reload the service manager, and show everything
/// quiet again. Any refusal leaves in `moved` what the caller must put back.
fn take_units<'a>(
    root: &Path,
    owner: u32,
    systemctl: &Path,
    folders: &Folders,
    entries: &[Entry],
    first: &[&'a Entry],
    retired: &Folder,
    moved: &mut Vec<(&'a Entry, (u64, u64))>,
) -> Result<(), Refused> {
    for entry in first {
        let identity = move_entry(
            folders.at(entry.place)?,
            entry.name,
            retired,
            entry.kept_as,
            entry.kind,
            entry.identity,
        )?;
        moved.push((*entry, identity));
    }
    if !moved.is_empty() {
        super::run_systemctl(systemctl, &["daemon-reload"], None)?;
    }
    if quiet(root, owner, systemctl, folders, entries)? {
        Ok(())
    } else {
        Err(Refused::Running)
    }
}

/// Set aside what no install journal records under `root` (see the module docs), with the
/// service manager `systemctl`. With `with_files` (`--set-aside-foreign`) the install files
/// move with the agent folder; without it (`--start-over`) any of them refuses
/// ([`Refused::Installed`]). `None` when there is nothing to set aside. The caller holds the
/// pending join's lock and the install journal's, and has found the journal empty.
///
/// # Errors
/// A [`Refused`] says why; see the module docs for when each one comes.
pub(in crate::up) fn set_aside(
    root: &Path,
    owner: u32,
    systemctl: &Path,
    with_files: bool,
) -> Result<Option<SetAside>, Refused> {
    let root_folder = open_root(root, owner)?;
    let Some(base) = walk(&root_folder, BASE, owner)? else {
        return Ok(None);
    };
    let units = walk(&root_folder, UNITS, owner)?;
    let wants = match &units {
        Some(units) => open_folder(units, WANTS, owner)?,
        None => None,
    };
    let local_bin = walk(&root_folder, LOCAL_BIN, owner)?;
    let join = open_join(&base, owner, true)?.ok_or_else(|| untrusted(&base.path.join(JOIN)))?;
    let folders = Folders {
        base,
        join,
        units,
        wants,
        local_bin,
    };
    let entries = inventory(&folders, owner)?;
    if entries.is_empty() {
        return Ok(None);
    }
    if !with_files && entries.iter().any(|entry| entry.kept_as != "agent") {
        return Err(Refused::Installed);
    }
    no_conflicts(root, owner, systemctl, &folders, &entries)?;
    if !super::service_stopped(systemctl)? {
        return Err(Refused::Running);
    }
    let retired = make_retired(&folders.join, owner)?;
    // Step 4: the unit and its link first, so the service manager has nothing left to start.
    let (first, mut rest): (Vec<&Entry>, Vec<&Entry>) = entries
        .iter()
        .partition(|entry| matches!(entry.place, Place::Units | Place::Wants));
    let mut moved = Vec::new();
    let held = take_units(
        root, owner, systemctl, &folders, &entries, &first, &retired, &mut moved,
    );
    if let Err(refused) = held {
        // Something started in between, or a step failed: the unit and its link go back
        // where they were, and nothing else moves.
        for (entry, identity) in moved.iter().rev() {
            move_entry(
                &retired,
                entry.kept_as,
                folders.at(entry.place)?,
                entry.name,
                entry.kind,
                *identity,
            )?;
        }
        if !moved.is_empty() {
            super::run_systemctl(systemctl, &["daemon-reload"], None)?;
        }
        // The retired folder is empty again; removing it only ever removes an empty folder.
        if let Some(name) = retired.path.file_name() {
            unlinkat(&folders.join.fd, name, UnlinkatFlags::RemoveDir)?;
            fsync(&folders.join.fd)?;
        }
        return Err(refused);
    }
    // The agent folder, with the keys and any Secrets, goes last.
    rest.sort_by_key(|entry| entry.kept_as == "agent");
    for entry in &rest {
        let at = folders.at(entry.place)?;
        move_entry(
            at,
            entry.name,
            &retired,
            entry.kept_as,
            entry.kind,
            entry.identity,
        )?;
    }
    let folder = entries.iter().any(|entry| entry.kept_as == "agent");
    if folder {
        // Whatever modes it had, the kept folder is root's alone (Astra #901 r13 P1).
        let agent = openat(&retired.fd, "agent", folder_flags(), Mode::empty())?;
        fchown(
            &agent,
            Some(nix::unistd::Uid::from_raw(owner)),
            Some(nix::unistd::getegid()),
        )?;
        fchmod(&agent, Mode::from_bits_truncate(0o700))?;
        fsync(&agent)?;
    }
    fsync(&retired.fd)?;
    fsync(&folders.join.fd)?;
    fsync(&folders.base.fd)?;
    Ok(Some(SetAside {
        retired: retired.path,
        folder,
        files: entries.iter().any(|entry| entry.kept_as != "agent"),
    }))
}
