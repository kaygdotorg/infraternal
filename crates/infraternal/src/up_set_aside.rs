//! Setting aside this join's own agent folder when no install journal records it (#801 L1; #901).
//! `up --start-over` does this for the agent folder an
//! earlier try of this join left (its identity is this join's own). Nothing is ever deleted:
//! the folder goes, whole, into a new root-only `retired-<n>` folder inside the pending join,
//! which every later removal of the pending join keeps.
//!
//! An install `up` didn't make (its unit, a drop-in for it, its link, its program folder,
//! its firewall policy, or an agent folder with someone else's identity) is never moved by
//! `up` in this release: it refuses and prints the exact commands that move it aside
//! (`install::manual`, D545). This module only tells such files apart ([`agent_unit_proof`],
//! [`Refused::Installed`], [`Refused::UnknownUnit`]).
//!
//! A set aside must never move a live install, so it proves, in this order, before the move:
//!
//! 1. **The folders are trusted.** Every folder from the root down to `/var/lib/infraternal`,
//!    the pending join, `/etc/systemd/system` and its `multi-user.target.wants`, and
//!    `/usr/local/bin` is opened without following links, owned by root and not writable by
//!    group or others, and is held open: every later step names entries relative to these
//!    handles, so no folder can be swapped for a link in between.
//! 2. **Only the agent folder is there.** It is a real folder owned by root that no one else
//!    may change, on the pending join's filesystem. Any install file beside it refuses: a
//!    unit, drop-in or link `up` didn't write by its path ([`Refused::UnknownUnit`]; a unit is
//!    `up`'s only when its bytes are exactly one of [`KNOWN_UNITS`], no drop-in folder for it
//!    exists, and on a real root the service manager would run exactly it), anything else as
//!    [`Refused::Installed`]. When only configuration shared with other services makes the
//!    difference, that is said instead ([`Refused::Conflict`]).
//! 3. **Nothing runs.** The service manager must show the agent service inactive or failed
//!    with no main process ([`Refused::Running`] otherwise, and only then). Then the process
//!    and service conflict checks the preflight runs (any infraternal agent process, the
//!    mesh interface, any unit that uses the install's paths) run; what they find, or can't
//!    read, is a [`Refused::Conflict`] with its own text (#901). An unfinished
//!    install's own exemptions are never borrowed (#901).
//!
//! Then the agent folder moves. The move never replaces an entry (no-replace rename) and
//! checks that the folder is still the one checked in step 2 (device and inode), before and
//! after. A set aside only goes forward (#901): what moved stays in its
//! `retired-<n>`, and `up` names every `retired-<n>` in the pending join
//! ([`SetAside::kept`]), so nothing set aside earlier is lost from view.

use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{OFlag, openat};
use nix::libc;
use nix::sys::stat::{FileStat, Mode, fchmod, fstat};
use nix::unistd::{fchown, fsync};

use super::{HOST_FIREWALL_SERVICE, SERVICE_BINARY, SERVICE_NAME};
use crate::up::pinned::{
    Folder, Kind, folder_flags, identity, is, link_points_at, make_retired, move_entry,
    open_folder, open_join, open_root, stat_at, untrusted, walk,
};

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
/// The largest unit file read for the ownership proof; `up`'s own is under 1 KiB.
const UNIT_LIMIT: i64 = 64 * 1024;
/// The folders a drop-in for the agent's unit may sit in, under the root: the unit search
/// path and the service manager's own control and transient folders.
pub(in crate::up) const DROP_IN_FOLDERS: [&str; 7] = [
    "etc/systemd/system.control",
    "run/systemd/system.control",
    "run/systemd/transient",
    "etc/systemd/system",
    "run/systemd/system",
    "usr/lib/systemd/system",
    "lib/systemd/system",
];
/// The drop-in folder names that apply to the agent's unit: its own, and the one for every
/// unit whose name starts `infraternal-`. The service manager's folder for all services
/// (`service.d`) applies to every service alike, so it makes no unit someone else's.
pub(in crate::up) const DROP_INS: [&str; 2] =
    ["infraternal-agent.service.d", "infraternal-.service.d"];

/// Every agent unit `up` has ever written, each with the commit that first wrote that text
/// (`git log -S 'agent run --data' -- crates/infraternal/src/up.rs`). The paths in them are
/// `SERVICE_BINARY` and `SERVICE_DATA`, which have never changed, so each is one exact text
/// and nothing varies by install. A unit is `up`'s own only when its bytes are one of these.
/// A test keeps `up`'s current unit in this list: a new unit text is added here, never
/// replaced.
const KNOWN_UNITS: [(&str, &str); 3] = [
    (
        "844ff8ed79",
        "[Unit]\nDescription=Infraternal machine service\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=/var/lib/infraternal/bin/infraternal agent run --data /var/lib/infraternal/agent\nRestart=on-failure\nRestartSec=2\nKillMode=process\n\n[Install]\nWantedBy=multi-user.target\n",
    ),
    (
        "f69c81325f",
        "[Unit]\nDescription=Infraternal machine service\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStartPre=-+/bin/sh -c \"[ ! -e /sys/fs/selinux/enforce ] || chcon -t bin_t /var/lib/infraternal/bin/infraternal\"\nExecStart=/var/lib/infraternal/bin/infraternal agent run --data /var/lib/infraternal/agent\nRestart=on-failure\nRestartSec=2\nKillMode=process\n\n[Install]\nWantedBy=multi-user.target\n",
    ),
    (
        "ac30feb5d5",
        "[Unit]\nDescription=Infraternal host service\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStartPre=-+/bin/sh -c \"[ ! -e /sys/fs/selinux/enforce ] || chcon -t bin_t /var/lib/infraternal/bin/infraternal\"\nExecStart=/var/lib/infraternal/bin/infraternal agent run --data /var/lib/infraternal/agent\nRestart=on-failure\nRestartSec=2\nKillMode=process\n\n[Install]\nWantedBy=multi-user.target\n",
    ),
];

/// Every host firewall unit text `up` has written (#1075): the current marked unit, and
/// the unmarked unit text from commit `8206f4864f`, which is still up's own text even
/// though the same series replaced it with the marked unit.
const KNOWN_FIREWALL_UNITS: [(&str, &str); 2] = [
    (
        "current",
        "# Managed by infraternal: host-firewall/v1\n[Unit]\nDescription=infraternal host input firewall\nDefaultDependencies=no\nAfter=local-fs.target\nBefore=network-pre.target\nWants=network-pre.target\n\n[Service]\nType=oneshot\nExecStart=/var/lib/infraternal/bin/infraternal __host-firewall-apply\nRemainAfterExit=yes\n\n[Install]\nWantedBy=network-pre.target\n",
    ),
    (
        "8206f4864f",
        "[Unit]\nDescription=infraternal host input firewall\nDefaultDependencies=no\nAfter=local-fs.target\nBefore=network-pre.target\nWants=network-pre.target\n\n[Service]\nType=oneshot\nExecStart=/var/lib/infraternal/bin/infraternal __host-firewall-apply\nRemainAfterExit=yes\n\n[Install]\nWantedBy=network-pre.target\n",
    ),
];

/// The current firewall unit text for test fixtures when firewall features are off.
#[cfg(test)]
pub(super) fn current_firewall_unit() -> &'static str {
    KNOWN_FIREWALL_UNITS[0].1
}

/// Which `up`-written unit file [`owns_unit`] and [`safe_to_delete`] check (#1075).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ManagedUnit {
    /// `etc/systemd/system/infraternal-agent.service`.
    Agent,
    /// `etc/systemd/system/infraternal-firewall.service`.
    Firewall,
}

impl ManagedUnit {
    /// Known texts `up` has written for this unit.
    const fn known(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Agent => &KNOWN_UNITS,
            Self::Firewall => &KNOWN_FIREWALL_UNITS,
        }
    }

    /// Path of this unit under `root`.
    pub(super) fn path(self, root: &Path) -> PathBuf {
        match self {
            Self::Agent => root.join(UNITS).join(SERVICE_NAME),
            Self::Firewall => root.join(UNITS).join(HOST_FIREWALL_SERVICE),
        }
    }
}

/// Verified descriptor stat and matched known text from [`read_verified_unit`].
struct VerifiedUnit {
    /// `fstat` of the opened unit descriptor.
    stat: FileStat,
    /// Matching text from [`KNOWN_UNITS`] or [`KNOWN_FIREWALL_UNITS`].
    text: &'static str,
}

/// Read an already-opened unit file after checking on the opened descriptor that it is a
/// regular file owned by `owner`, not group- or world-writable, size within [`UNIT_LIMIT`],
/// and bytes equal to one of `known`. Does not check `(dev, ino)` or `st_nlink`.
fn read_verified_unit(
    fd: OwnedFd,
    owner: u32,
    known: &[(&str, &'static str)],
) -> io::Result<Option<VerifiedUnit>> {
    use std::io::Read as _;
    let stat = fstat(&fd)?;
    if !is(&stat, libc::S_IFREG)
        || stat.st_uid != owner
        || stat.st_mode & 0o022 != 0
        || stat.st_size > UNIT_LIMIT
    {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(64 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    let Some(text) = known
        .iter()
        .find_map(|(_, text)| (bytes == text.as_bytes()).then_some(*text))
    else {
        return Ok(None);
    };
    Ok(Some(VerifiedUnit { stat, text }))
}

/// Open `path` without following links or blocking, and verify it with [`read_verified_unit`].
fn open_verified_unit(path: &Path, owner: u32, unit: ManagedUnit) -> Option<VerifiedUnit> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    read_verified_unit(file.into(), owner, unit.known())
        .ok()
        .flatten()
}

/// Whether `path` holds a unit `up` wrote: regular file owned by `owner`, not group- or
/// world-writable, and bytes equal to a known `up` unit text. Does not check `(dev, ino)`
/// or `st_nlink` (#1075).
pub(super) fn owns_unit(path: &Path, owner: u32, unit: ManagedUnit) -> bool {
    open_verified_unit(path, owner, unit).is_some()
}

/// Whether `path` has a second hard link that is a recorded `.infraternal-up-*.pending`
/// staging name in the same folder with the same `(dev, ino)` (`publish` crash window, #1075).
fn staging_alias_in_same_folder(path: &Path, id: (u64, u64), created: &[super::Created]) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let Some(parent) = path.parent() else {
        return false;
    };
    created.iter().any(|entry| {
        entry.path != path
            && entry.identity == id
            && entry.path.parent() == Some(parent)
            && entry
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with(".infraternal-up-") && name.ends_with(".pending")
                })
            && std::fs::symlink_metadata(&entry.path)
                .is_ok_and(|meta| (meta.dev(), meta.ino()) == id)
    })
}

/// Whether `path` is safe for rollback or uninstall to delete: [`owns_unit`] holds on the
/// opened descriptor, its `fstat` `(dev, ino)` matches a `created` record for `path`, and
/// either `st_nlink == 1` or `st_nlink == 2` with the other link being our recorded staging
/// name in the same folder (#1075).
///
/// The nlink-2 staging alias must sit in the unit's own folder: on a real host
/// `/etc/systemd/system` exists before `up` runs, so `publish`'s staging file is made in that
/// same folder by `temporary`; only a scratch root where `up` created the folder itself would
/// stage in an ancestor, and this check stays stricter than matching any recorded staging name.
///
/// The proof and the caller's removal are both by path: swapping the file between them needs
/// write access to the unit's folder, the same privilege as the delete itself.
pub(super) fn safe_to_delete(
    path: &Path,
    created: &[super::Created],
    owner: u32,
    unit: ManagedUnit,
) -> bool {
    let Some(verified) = open_verified_unit(path, owner, unit) else {
        return false;
    };
    let id = identity(&verified.stat);
    if !created
        .iter()
        .any(|entry| entry.path == path && entry.identity == id)
    {
        return false;
    }
    if verified.stat.st_nlink == 1 {
        return true;
    }
    if verified.stat.st_nlink == 2 {
        return staging_alias_in_same_folder(path, id, created);
    }
    false
}

/// What a set aside moved, for `up` to say where it went.
#[derive(Debug)]
pub(in crate::up) struct SetAside {
    /// The new `retired-<n>` folder in the pending join.
    pub(in crate::up) retired: PathBuf,
    /// Every `retired-<n>` folder in the pending join, this one too, in order: an earlier
    /// run stopped part way may have kept some files in another one.
    pub(in crate::up) kept: Vec<PathBuf>,
}

/// Why a set aside did not happen. Except for [`Refused::Failed`], nothing moved; with it,
/// what moved stays in its `retired-<n>` (never put back).
#[derive(Debug)]
pub(in crate::up) enum Refused {
    /// The service manager shows the agent service running (`LinkRefusal::AgentRunning`).
    /// Nothing moved. Only that: stopping the service is the step this refusal prints, so
    /// any other cause gets its own variant (#901).
    Running,
    /// Install files are there and only the agent folder may move (`--start-over`;
    /// `LinkRefusal::AgentInstalled`).
    Installed,
    /// The agent unit, a drop-in for it, or its enablement link is not one `up` writes, so it
    /// is never moved (`LinkRefusal::UnknownAgentUnit`); the path is the one to name.
    UnknownUnit(PathBuf),
    /// Something on the device keeps a set aside from going on, as a fresh install would be
    /// refused for it, and the error says what and the step to take: another infraternal
    /// process found by inspection, the mesh interface, a service using the install's paths,
    /// or configuration shared with other services that changes what the agent service would
    /// run ([`UnitProof::Shared`]). `up` prints it and refuses as an install conflict.
    Conflict(io::Error),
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

/// Check the folders a recovery or a set aside works in before it reads anything there (#901):
/// every folder from `root` down to the install's data folder, and the
/// pending join when there is one (see the module docs). Nothing missing is an error; a link,
/// another owner, or a folder others may write to is.
///
/// # Errors
/// A folder is not trusted, or cannot be opened.
pub(in crate::up) fn trusted_folders(root: &Path, owner: u32) -> io::Result<()> {
    let root = open_root(root, owner)?;
    if let Some(base) = walk(&root, BASE, owner)? {
        open_join(&base, JOIN, owner, false)?;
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

/// The first drop-in folder under `root` that applies to the agent's unit, if any.
///
/// # Errors
/// A folder on the way can't be read.
pub(in crate::up) fn drop_in(root: &Path) -> io::Result<Option<PathBuf>> {
    for folder in DROP_IN_FOLDERS {
        for name in DROP_INS {
            let path = root.join(folder).join(name);
            match std::fs::symlink_metadata(&path) {
                Ok(_) => return Ok(Some(path)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(None)
}

/// Whether the agent unit `stat` in `units` (under `root`) is one `up` wrote
/// ([`UnitProof::Ours`]): a regular file of root's that only root may change, with one
/// name, read through a handle with the same identity, whose bytes are exactly one of
/// [`KNOWN_UNITS`]; no drop-in folder applies to it; and on a real root what the service
/// manager would run is exactly that unit (`effective_unit::verify`). Otherwise
/// [`UnitProof::NotOurs`] with the path to name, or [`UnitProof::Shared`] when only
/// configuration shared with other services makes the difference. Never
/// [`UnitProof::Missing`].
fn unit_proof(
    root: &Path,
    units: &Folder,
    stat: &FileStat,
    owner: u32,
    systemctl: &Path,
) -> io::Result<UnitProof> {
    let published = units.path.join(SERVICE_NAME);
    if !is(stat, libc::S_IFREG)
        || stat.st_uid != owner
        || stat.st_mode & 0o022 != 0
        || stat.st_nlink != 1
        || stat.st_size > UNIT_LIMIT
    {
        return Ok(UnitProof::NotOurs(published));
    }
    let fd = openat(
        &units.fd,
        SERVICE_NAME,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;
    let Some(verified) = read_verified_unit(fd, owner, &KNOWN_UNITS)? else {
        return Ok(UnitProof::NotOurs(published));
    };
    if identity(&verified.stat) != identity(stat) || verified.stat.st_nlink != 1 {
        return Ok(UnitProof::NotOurs(published));
    }
    let known = verified.text;
    if let Some(path) = drop_in(root)? {
        return Ok(UnitProof::NotOurs(path));
    }
    if root == Path::new("/") {
        // What the manager would run must be exactly that unit (#901).
        let busctl = super::effective_unit::busctl_beside(systemctl)?;
        let unit = super::effective_unit::Unit::Agent {
            with_pre: known.contains("ExecStartPre="),
        };
        if let Err(disagreement) = super::effective_unit::verify(&busctl, unit) {
            // The unit is up's own; what differs comes from files that apply to other services
            // too, or from an answer that can't be read. Neither is fixed by moving the unit,
            // so it gets its own text (#901).
            return Ok(UnitProof::Shared(disagreement.text(unit)));
        }
    }
    Ok(UnitProof::Ours)
}

/// What the device's agent unit in /etc is, for `server init` and the preflight to tell a
/// unit `up` wrote from one it didn't.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::up) enum UnitProof {
    /// There is no agent unit in /etc.
    Missing,
    /// It is one `up` wrote, and on a real root the service manager would run exactly it.
    Ours,
    /// It is not; the path is the one to name (the unit, or a drop-in for it).
    NotOurs(PathBuf),
    /// It is one `up` wrote, but the service manager would run something else because of
    /// configuration shared with other services, or its answer can't be read. The text says
    /// which, names the shared files and says they affect every service, and never advises
    /// removing them.
    Shared(String),
}

/// The proof for the device's agent unit in /etc under `root` ([`unit_proof`]'s, with the
/// service manager `systemctl`).
///
/// # Errors
/// A folder on the way is not trusted, or the unit cannot be read.
pub(in crate::up) fn agent_unit_proof(
    root: &Path,
    owner: u32,
    systemctl: &Path,
) -> io::Result<UnitProof> {
    let root_folder = open_root(root, owner)?;
    let Some(units) = walk(&root_folder, UNITS, owner)? else {
        return Ok(UnitProof::Missing);
    };
    let Some(stat) = stat_at(&units, SERVICE_NAME)? else {
        return Ok(UnitProof::Missing);
    };
    unit_proof(root, &units, &stat, owner, systemctl)
}

/// Find and check every install file a set aside would move (step 2 of the module docs).
fn inventory(
    root: &Path,
    folders: &Folders,
    owner: u32,
    systemctl: &Path,
) -> Result<Vec<Entry>, Refused> {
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
                is(&stat, libc::S_IFDIR)
                    && stat.st_mode & 0o022 == 0
                    && identity(&stat).0 == join_device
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
            identity: identity(&stat),
        });
    }
    entries.extend(outside_entries(
        root,
        folders.units.as_ref(),
        folders.wants.as_ref(),
        folders.local_bin.as_ref(),
        owner,
        systemctl,
    )?);
    Ok(entries)
}

/// The install files outside the data folder (the unit, its enablement link and the command
/// link), each checked as [`inventory`] says.
fn outside_entries(
    root: &Path,
    units: Option<&Folder>,
    wants: Option<&Folder>,
    local_bin: Option<&Folder>,
    owner: u32,
    systemctl: &Path,
) -> Result<Vec<Entry>, Refused> {
    let mut entries = Vec::new();
    if let Some(units) = units
        && let Some(stat) = stat_at(units, SERVICE_NAME)?
    {
        match unit_proof(root, units, &stat, owner, systemctl)? {
            UnitProof::Ours => {}
            UnitProof::NotOurs(path) => return Err(Refused::UnknownUnit(path)),
            UnitProof::Shared(text) => return Err(Refused::Conflict(io::Error::other(text))),
            UnitProof::Missing => return Err(io::Error::other("the agent unit vanished").into()),
        }
        entries.push(Entry {
            place: Place::Units,
            name: SERVICE_NAME,
            kept_as: "unit",
            kind: Kind::File,
            identity: identity(&stat),
        });
    }
    if let Some(wants) = wants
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
            return Err(Refused::UnknownUnit(wants.path.join(SERVICE_NAME)));
        }
        entries.push(Entry {
            place: Place::Wants,
            name: SERVICE_NAME,
            kept_as: "wants",
            kind: Kind::Link,
            identity: identity(&stat),
        });
    }
    if let Some(local_bin) = local_bin
        && let Some(stat) = stat_at(local_bin, "infraternal")?
        && is(&stat, libc::S_IFLNK)
        && link_points_at(local_bin, "infraternal", &[SERVICE_BINARY])?
    {
        entries.push(Entry {
            place: Place::LocalBin,
            name: "infraternal",
            kept_as: "command",
            kind: Kind::Link,
            identity: identity(&stat),
        });
    }
    Ok(entries)
}

/// The full path of `entry`, for the conflict checks and messages.
fn path_of(folders: &Folders, entry: &Entry) -> io::Result<PathBuf> {
    Ok(folders.at(entry.place)?.path.join(entry.name))
}

/// The preflight's conflict checks, before anything moves (step 3): on a real root, no
/// infraternal agent process may run, and the existing-interface check runs as for a fresh
/// install; and no unit may use the install's paths but the proven unit file in `entries`,
/// the only exemption (#901). Whatever they find, or fail to read, is a
/// [`Refused::Conflict`] with its own text, never [`Refused::Running`]: that one's step (stop
/// the service) would not help, and `up` would ask for it again (#901).
fn no_conflicts(
    root: &Path,
    owner: u32,
    systemctl: &Path,
    folders: &Folders,
    entries: &[Entry],
) -> Result<(), Refused> {
    let none = super::journal::Snapshot::default();
    if root == Path::new("/") && nix::unistd::geteuid().is_root() {
        super::inspect::running_install(&none).map_err(Refused::Conflict)?;
    }
    let mut retiring = Vec::new();
    for entry in entries.iter().filter(|entry| entry.place == Place::Units) {
        retiring.push(path_of(folders, entry)?);
    }
    super::inspect::installed_services_except(root, owner, systemctl, &none, &retiring)
        .map_err(Refused::Conflict)?;
    Ok(())
}

/// Every `retired-<n>` folder in the pending join that holds anything, in order of `n` (one a
/// failed run made but put nothing in keeps nothing, so it isn't named).
fn kept(join: &Folder) -> io::Result<Vec<PathBuf>> {
    let mut kept = Vec::new();
    for entry in std::fs::read_dir(&join.path)? {
        let name = entry?.file_name();
        let number = name
            .to_str()
            .and_then(|name| name.strip_prefix(crate::up::pinned::RETIRED_PREFIX))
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

/// Set aside this join's own agent folder, which no install journal records, under `root`
/// (see the module docs), with the service manager `systemctl`. Any install file beside it
/// refuses ([`Refused::Installed`], or [`Refused::UnknownUnit`] for a unit `up` didn't
/// write): those are never moved by `up` in this release, whose person moves them with the
/// printed commands (D545). `None` when there is nothing to set aside. The caller holds the
/// pending join's lock and the install journal's, and has found the journal empty.
///
/// # Errors
/// A [`Refused`] says why; see the module docs for when each one comes.
pub(in crate::up) fn set_aside(
    root: &Path,
    owner: u32,
    systemctl: &Path,
) -> Result<Option<SetAside>, Refused> {
    let root_folder = open_root(root, owner)?;
    let units = walk(&root_folder, UNITS, owner)?;
    let wants = match &units {
        Some(units) => open_folder(units, WANTS, owner)?,
        None => None,
    };
    let local_bin = walk(&root_folder, LOCAL_BIN, owner)?;
    let Some(base) = walk(&root_folder, BASE, owner)? else {
        // No data folder, so no agent folder: install files alone are someone else's.
        let outside = outside_entries(
            root,
            units.as_ref(),
            wants.as_ref(),
            local_bin.as_ref(),
            owner,
            systemctl,
        )?;
        return if outside.is_empty() {
            Ok(None)
        } else {
            Err(Refused::Installed)
        };
    };
    let join =
        open_join(&base, JOIN, owner, true)?.ok_or_else(|| untrusted(&base.path.join(JOIN)))?;
    let folders = Folders {
        base,
        join,
        units,
        wants,
        local_bin,
    };
    let entries = inventory(root, &folders, owner, systemctl)?;
    if entries.is_empty() {
        return Ok(None);
    }
    if entries.iter().any(|entry| entry.kept_as != "agent") {
        return Err(Refused::Installed);
    }
    // A running service first, so it is refused as running (with "stop it" as the step)
    // and not as the agent process or mesh interface it owns.
    if !super::service_stopped(systemctl)? {
        return Err(Refused::Running);
    }
    no_conflicts(root, owner, systemctl, &folders, &entries)?;
    let retired = make_retired(&folders.join, owner)?;
    for entry in &entries {
        move_entry(
            folders.at(entry.place)?,
            entry.name,
            &retired,
            entry.kept_as,
            entry.kind,
            entry.identity,
        )?;
    }
    // Whatever modes it had, the kept folder is root's alone (#901).
    let agent = openat(&retired.fd, "agent", folder_flags(), Mode::empty())?;
    fchown(
        &agent,
        Some(nix::unistd::Uid::from_raw(owner)),
        Some(nix::unistd::getegid()),
    )?;
    fchmod(&agent, Mode::from_bits_truncate(0o700))?;
    fsync(&agent)?;
    fsync(&retired.fd)?;
    fsync(&folders.join.fd)?;
    fsync(&folders.base.fd)?;
    Ok(Some(SetAside {
        kept: kept(&folders.join)?,
        retired: retired.path,
    }))
}

/// Keeps [`KNOWN_UNITS`] in step with the unit `up` writes now.
#[cfg(test)]
mod tests {
    /// `up`'s current unit is one of the known units, so its own install can be set aside.
    #[test]
    fn the_current_unit_is_known() {
        let current = super::super::systemd_unit();
        assert!(
            super::KNOWN_UNITS
                .iter()
                .any(|(_, known)| *known == current)
        );
    }

    /// `up`'s current host firewall unit is in [`KNOWN_FIREWALL_UNITS`].
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    #[test]
    fn the_current_firewall_unit_is_known() {
        let current = super::super::host_firewall_systemd_unit();
        assert!(
            super::KNOWN_FIREWALL_UNITS
                .iter()
                .any(|(_, known)| *known == current)
        );
    }

    /// [`owns_unit`] checks owner, mode and bytes (no dev/ino or nlink); [`safe_to_delete`]
    /// also requires the opened descriptor's `(dev, ino)` to match `created` and `nlink == 1`
    /// unless the other link is a recorded staging name in the same folder (#1075).
    #[test]
    fn recorded_unit_is_ours_checks_inode_owner_mode_and_bytes() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("ruo-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join(super::SERVICE_NAME);
        std::fs::write(&path, super::super::systemd_unit()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let meta = std::fs::symlink_metadata(&path).unwrap();
        let expected = (meta.dev(), meta.ino());
        let owner = nix::unistd::geteuid().as_raw();
        let created = [super::super::Created {
            path: path.clone(),
            identity: expected,
            enrollment: false,
        }];
        let wrong_inode = [super::super::Created {
            path: path.clone(),
            identity: (expected.0, expected.1.wrapping_add(1)),
            enrollment: false,
        }];

        assert!(super::owns_unit(&path, owner, super::ManagedUnit::Agent));
        assert!(super::safe_to_delete(
            &path,
            &created,
            owner,
            super::ManagedUnit::Agent
        ));
        assert!(!super::safe_to_delete(
            &path,
            &wrong_inode,
            owner,
            super::ManagedUnit::Agent
        ));
        assert!(!super::owns_unit(
            &path,
            owner.wrapping_add(1),
            super::ManagedUnit::Agent
        ));

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(!super::owns_unit(&path, owner, super::ManagedUnit::Agent));
        assert!(!super::safe_to_delete(
            &path,
            &created,
            owner,
            super::ManagedUnit::Agent
        ));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let alias = dir.join("alias.service");
        std::fs::hard_link(&path, &alias).unwrap();
        assert!(super::owns_unit(&path, owner, super::ManagedUnit::Agent));
        assert!(!super::safe_to_delete(
            &path,
            &created,
            owner,
            super::ManagedUnit::Agent
        ));
        std::fs::remove_file(&alias).unwrap();

        std::fs::write(&path, b"[Service]\n").unwrap();
        let after = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!((after.dev(), after.ino()), expected);
        assert!(!super::owns_unit(&path, owner, super::ManagedUnit::Agent));
        assert!(!super::safe_to_delete(
            &path,
            &created,
            owner,
            super::ManagedUnit::Agent
        ));

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
