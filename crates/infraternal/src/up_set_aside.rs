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
//!    that no one else may change, on the pending join's filesystem. The unit's bytes are
//!    exactly one of the units `up` has ever written ([`KNOWN_UNITS`]), no drop-in folder
//!    for it exists, and on a real root what the service manager would run is exactly that
//!    unit (`effective_unit::verify`: every command, user, environment and mount setting);
//!    the enablement link points at that unit. A unit, drop-in or link
//!    that isn't is never moved ([`Refused::UnknownUnit`] names its path). When only
//!    configuration shared with other services makes the difference, that is said instead
//!    ([`Refused::Conflict`]): it is not up's to move, and moving the unit wouldn't help.
//!    The command link moves only while it points at the agent's program.
//! 3. **Nothing runs.** The service manager must show the agent service inactive or failed
//!    with no main process ([`Refused::Running`] otherwise, and only then). Then the process
//!    and service conflict checks the preflight runs (any infraternal agent process, the
//!    mesh interface, any unit that uses the install's paths) run; what they find, or can't
//!    read, is a [`Refused::Conflict`] with its own text (Astra #901 r16 P2-6). Only the
//!    proven unit file is not counted as a conflict; nothing else is exempt, and an
//!    unfinished install's own exemptions are never borrowed (Astra #901 r15 P2-7).
//! 4. **Nothing starts again.** The unit and its enablement link move first and the service
//!    manager reloads, so it no longer knows a unit to start. Then the service is shown
//!    stopped again and the conflict checks run again. If the service started in between,
//!    the set aside stops there ([`Refused::Started`]): the unit stays set aside, so the
//!    service won't start at boot, and the person stops what runs and runs `up` again, which
//!    sets the rest aside into a new `retired-<n>`. A conflict found then is refused as
//!    itself, and the unit stays set aside the same way.
//!
//! Only then do the program folder, the agent's firewall policy, the command link and,
//! last, the agent folder move. When only the files outside the data folder are left (no
//! `/var/lib/infraternal`), they are checked first and the data folder is then made, 0711 as
//! an install makes it, through the held `/var/lib` handle, to hold the pending join they go
//! into (Astra #901 r15 P2-4).
//!
//! A set aside only goes forward (Astra #901 r15 P1-2). Putting moved files back after a
//! failure was rejected: the way back can fail too, and a half-restored install is worse
//! than a half-retired one. What moved stays in its `retired-<n>`, nothing is deleted, and a
//! rerun moves what is left into the next one. When it finishes, `up` names every
//! `retired-<n>` in the pending join ([`SetAside::kept`]), so split parts are never lost. Each move checks that the entry is still the one checked in
//! step 2 (device and inode), before and after. A file on another filesystem than the pending
//! join (`/etc` or `/usr` apart from `/var`) is copied in (a link as a link), the copy and its
//! folder are synced, the original is checked again, and only then is its name removed.
//!
//! A runtime mask (`systemctl mask --runtime`) was rejected as the block on restarts: it is a
//! link in `/run/systemd/system`, which a unit in `/etc/systemd/system` takes precedence over,
//! so it would not hold for exactly the unit being moved.

use std::io;
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{OFlag, openat};
use nix::libc;
use nix::sys::stat::{FileStat, Mode, fchmod, fstat, mkdirat};
use nix::unistd::{fchown, fsync};

use super::{SERVICE_BINARY, SERVICE_NAME};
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
const DROP_IN_FOLDERS: [&str; 7] = [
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
const DROP_INS: [&str; 2] = ["infraternal-agent.service.d", "infraternal-.service.d"];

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

/// What a set aside moved, for `up` to say where it went.
#[derive(Debug)]
pub(in crate::up) struct SetAside {
    /// The new `retired-<n>` folder in the pending join.
    pub(in crate::up) retired: PathBuf,
    /// Every `retired-<n>` folder in the pending join, this one too, in order: an earlier
    /// run stopped part way may have kept some files in another one.
    pub(in crate::up) kept: Vec<PathBuf>,
    /// Whether the agent folder moved (it holds the keys and any Secrets).
    pub(in crate::up) folder: bool,
    /// Whether any install file moved (the unit, its link, the program, the command link).
    pub(in crate::up) files: bool,
}

/// Why a set aside did not happen. Except for [`Refused::Started`] and [`Refused::Failed`],
/// nothing moved; with those, what moved stays in its `retired-<n>` (never put back).
#[derive(Debug)]
pub(in crate::up) enum Refused {
    /// The service manager shows the agent service running (`LinkRefusal::AgentRunning`).
    /// Nothing moved. Only that: stopping the service is the step this refusal prints, so
    /// any other cause gets its own variant (Astra #901 r16 P2-6).
    Running,
    /// Something started after the unit and its enablement link moved into the `retired-<n>`
    /// named here (`LinkRefusal::AgentStarted`). They stay there; nothing else moved.
    Started(PathBuf),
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

/// The install's data folder ([`BASE`]), made 0711 (the mode an install gives it) in the
/// held `/var/lib` handle, then opened and checked like any other.
fn make_base(root: &Folder, owner: u32) -> io::Result<Folder> {
    let (parent, name) = BASE
        .rsplit_once('/')
        .ok_or_else(|| io::Error::other("the data folder has no parent"))?;
    let parent = walk(root, parent, owner)?.ok_or_else(|| untrusted(&root.path.join(parent)))?;
    match mkdirat(&parent.fd, name, Mode::from_bits_truncate(0o700)) {
        Ok(()) | Err(Errno::EEXIST) => {}
        Err(errno) => return Err(errno.into()),
    }
    let base =
        open_folder(&parent, name, owner)?.ok_or_else(|| untrusted(&parent.path.join(name)))?;
    fchmod(&base.fd, Mode::from_bits_truncate(0o711))?;
    fsync(&base.fd)?;
    fsync(&parent.fd)?;
    Ok(base)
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
    use std::io::Read as _;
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
    if identity(&fstat(&fd)?) != identity(stat) {
        return Ok(UnitProof::NotOurs(published));
    }
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(64 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    let Some((_, known)) = KNOWN_UNITS
        .iter()
        .find(|(_, known)| bytes == known.as_bytes())
    else {
        return Ok(UnitProof::NotOurs(published));
    };
    if let Some(path) = drop_in(root)? {
        return Ok(UnitProof::NotOurs(path));
    }
    if root == Path::new("/") {
        // What the manager would run must be exactly that unit (Astra #901 r16 P1-3, P2-5).
        let busctl = super::effective_unit::busctl_beside(systemctl)?;
        let with_pre = known.contains("ExecStartPre=");
        if let Err(disagreement) = super::effective_unit::verify(systemctl, &busctl, with_pre) {
            // The unit is up's own; what differs comes from files that apply to other services
            // too, or from an answer that can't be read. Neither is fixed by moving the unit,
            // so it gets its own text (Astra #901 r16 P2-6).
            return Ok(UnitProof::Shared(disagreement.text()));
        }
    }
    Ok(UnitProof::Ours)
}

/// What the device's agent unit in /etc is, for `server init` and the preflight to tell an
/// install `--set-aside-foreign` clears from a unit it never moves.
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
/// the only exemption (Astra #901 r15 P2-7). Whatever they find, or fail to read, is a
/// [`Refused::Conflict`] with its own text, never [`Refused::Running`]: that one's step (stop
/// the service) would not help, and `up` would ask for it again (Astra #901 r16 P2-6).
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

/// Whether the service is still shown stopped, after the unit moved. Any other conflict
/// the checks find then is refused as itself by [`no_conflicts`], not as a start.
fn quiet(
    root: &Path,
    owner: u32,
    systemctl: &Path,
    folders: &Folders,
    entries: &[Entry],
) -> Result<bool, Refused> {
    if !super::service_stopped(systemctl)? {
        return Ok(false);
    }
    no_conflicts(root, owner, systemctl, folders, entries)?;
    Ok(true)
}

#[cfg(test)]
thread_local! {
    /// Set by a test to stop a set aside right after the unit and its link moved, as a run
    /// that was killed there would.
    pub(in crate::up) static TEST_STOP_AFTER_UNITS: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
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
    let units = walk(&root_folder, UNITS, owner)?;
    let wants = match &units {
        Some(units) => open_folder(units, WANTS, owner)?,
        None => None,
    };
    let local_bin = walk(&root_folder, LOCAL_BIN, owner)?;
    let base = if let Some(base) = walk(&root_folder, BASE, owner)? {
        base
    } else {
        // Only install files outside the data folder are left (Astra #901 r15 P2-4). They
        // are checked first; then the data folder is made, as an install makes it, to
        // hold the pending join they are set aside into.
        let outside = outside_entries(
            root,
            units.as_ref(),
            wants.as_ref(),
            local_bin.as_ref(),
            owner,
            systemctl,
        )?;
        if outside.is_empty() {
            return Ok(None);
        }
        if !with_files {
            return Err(Refused::Installed);
        }
        make_base(&root_folder, owner)?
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
    if !with_files && entries.iter().any(|entry| entry.kept_as != "agent") {
        return Err(Refused::Installed);
    }
    // A running service first, so it is refused as running (with "stop it" as the step)
    // and not as the agent process or mesh interface it owns.
    if !super::service_stopped(systemctl)? {
        return Err(Refused::Running);
    }
    no_conflicts(root, owner, systemctl, &folders, &entries)?;
    let retired = make_retired(&folders.join, owner)?;
    // Step 4: the unit and its link first, so the service manager has nothing left to start.
    let (first, mut rest): (Vec<&Entry>, Vec<&Entry>) = entries
        .iter()
        .partition(|entry| matches!(entry.place, Place::Units | Place::Wants));
    for entry in &first {
        move_entry(
            folders.at(entry.place)?,
            entry.name,
            &retired,
            entry.kept_as,
            entry.kind,
            entry.identity,
        )?;
    }
    if !first.is_empty() {
        fsync(&retired.fd)?;
        super::run_systemctl(systemctl, &["daemon-reload"], None)?;
    }
    #[cfg(test)]
    if TEST_STOP_AFTER_UNITS.get() {
        return Err(io::Error::other("stopped after the unit moved").into());
    }
    if !quiet(root, owner, systemctl, &folders, &entries)? {
        // Only forward (see the module docs): the unit stays set aside, so the service won't
        // start at boot; the rerun after it is stopped sets the rest aside.
        return Err(Refused::Started(retired.path));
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
        kept: kept(&folders.join)?,
        retired: retired.path,
        folder,
        files: entries.iter().any(|entry| entry.kept_as != "agent"),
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
}
