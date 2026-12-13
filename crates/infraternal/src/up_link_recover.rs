//! What the next `up` does with a join settle that a crash or a failed undo left behind
//! (#801 L1, Astra #901 r7 F1 and F2; the boundary agreed with JU5 on #801).
//!
//! [`Settle::apply`](super::Settle::apply) writes the [`SETTLING`] marker into the pending
//! join folder before it pins, and only a committed install ([`Settle::finish`](super::Settle::finish))
//! or a complete undo removes it. So a marker on disk means a settle stopped part-way: power
//! was lost between the move into the agent's folder and the installer's commit, or the undo
//! after a failed first start could not finish. The root helper calls [`recover`] before it
//! decides anything else (an installed device's re-join, a fresh join, `--start-over`), so a
//! half-finished install is never taken for a joined device, and fresh keys are never made
//! while the approved record may be live.
//!
//! The marker holds the digest of the offer the approver accepted. Recovery takes back an
//! identity only when its offer still has that digest: the same installation ID, identity key
//! and `WireGuard` key. What it finds, and what it does:
//!
//! - **The install committed.** The crash came after the commit: the device is installed. The
//!   pending folder (only the marker) goes.
//! - **The install is unfinished** (records, no commit). The settle is undone the way
//!   [`Settle::undo`](super::Settle::undo) does it, without the accepted roster in memory:
//!   reset the mesh folder where the identity is, move the identity back into the pending
//!   join, take back the pin, remove the marker. The installer's own rollback then removes the
//!   half install, and the next approval is anchor-only with the same keys.
//! - **No unfinished install, the identity in the pending join.** An undo moved it back and
//!   stopped before the end: take back the pin (again, harmlessly), remove the marker.
//! - **The identity is in neither place, or it does not match the marker.** The approved keys
//!   are gone: the device starts over, after its record is removed in Devices. The marker
//!   stays until `--start-over` removes the pending join.
//! - **The identity is in an agent folder no unfinished install records** (Astra #901 r12
//!   P2-5). When it is this settle's own identity (it matches the marker), nothing ever ran
//!   there: [`Recovered::Orphaned`], and `--start-over` sets the whole agent folder aside into
//!   the pending join, never deleting it ([`retire_agent_folder`]). When it does not match,
//!   the folder is someone else's and may hold Secrets: [`ForeignAgentFolder`], and only
//!   `--set-aside-foreign` sets it aside the same way. Either set aside first needs the
//!   service shown stopped and the folder's owner, mode and type checked (r13).
//! - **An identity in both places.** Nothing can tell which is the device's: `up` stops and
//!   names both folders, and changes nothing.
//!
//! The tests are with the helper's (`up_link_helper_tests.rs`), whose fixtures make real
//! settles.

use std::io;
use std::path::{Path, PathBuf};

use infraternal_agent::browser_peers::IdentityHome;
use infraternal_agent::host_roster;

use super::{IDENTITY_FOLDER, SETTLING, open_join_folder, remove_join_folder, unmark};

/// The state of the install a marker's settle belonged to, read from the installer's journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InstallState {
    /// No install records: nothing was installed, or an earlier rollback finished.
    Absent,
    /// Records without a commit: an install that stopped before its commit.
    Unfinished,
    /// A committed install.
    Committed,
}

/// What [`recover`] left, for the helper's next decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Recovered {
    /// No marker: nothing to recover.
    Nothing,
    /// The marker's install had committed; the device is installed.
    Installed,
    /// The settle was taken back: the pending join holds the approved identity, unpinned.
    Fresh,
    /// The approved keys cannot be kept or found: the device starts over.
    StartOver,
    /// This settle's own identity is in an agent folder that no unfinished install records
    /// (its journal is gone): the device starts over, and `--start-over` first retires that
    /// folder ([`retire_agent_folder`]) so the install can begin again.
    Orphaned,
}

/// The error [`recover`] gives for an agent folder that holds an identity this settle did not
/// make, with no install records (Astra #901 r12 P2-5): someone else's folder, which may hold
/// Secrets. Nothing is moved, and the marker stays.
#[derive(Debug)]
pub(crate) struct ForeignAgentFolder;

impl std::fmt::Display for ForeignAgentFolder {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the agent folder holds keys this join did not make")
    }
}

impl std::error::Error for ForeignAgentFolder {}

/// Whether `error` is [`recover`]'s [`ForeignAgentFolder`].
pub(crate) fn foreign_agent_folder(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.downcast_ref::<ForeignAgentFolder>().is_some())
}

/// Reconcile a settle left in the pending join `join` with the agent's folder `agent`, for an
/// install in `install`; see the module docs.
///
/// # Errors
/// An identity in both folders (the error names them), a pending folder that breaks a rule,
/// or a filesystem error. The marker then stays for the next run.
pub(crate) fn recover(join: &Path, agent: &Path, install: InstallState) -> io::Result<Recovered> {
    recover_with(
        join,
        agent,
        install,
        #[cfg(feature = "plugin-mesh")]
        crate::remote::local_mesh_enrolment,
    )
}

/// [`recover`] reading the install's mesh enrolment through `enrolment` (tests pass their
/// own).
pub(super) fn recover_with(
    join: &Path,
    agent: &Path,
    install: InstallState,
    #[cfg(feature = "plugin-mesh")] enrolment: super::EnrolmentSource,
) -> io::Result<Recovered> {
    let marker = join.join(SETTLING);
    match std::fs::symlink_metadata(&marker) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Recovered::Nothing),
        Err(error) => return Err(error),
    }
    open_join_folder(join)?;
    if install == InstallState::Committed {
        remove_join_folder(join)?;
        return Ok(Recovered::Installed);
    }
    let recorded = read_marker(&marker)?;
    let in_agent = present(&agent.join(IDENTITY_FOLDER))?;
    let in_join = present(&join.join(IDENTITY_FOLDER))?;
    if in_agent && !in_join && install != InstallState::Unfinished {
        // No install of ours records this agent folder: only this settle's own identity
        // makes it ours to retire.
        return match recorded {
            Some(settled) if identity_digest(agent)? == Some(settled) => Ok(Recovered::Orphaned),
            _ => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                ForeignAgentFolder,
            )),
        };
    }
    let Some(settled) = recorded else {
        return Ok(Recovered::StartOver);
    };
    match (in_agent, in_join) {
        (true, true) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "this device's identity is in both {} and {}, so up can't tell which one joined. Nothing was changed; report this before you run infraternal up again",
                agent.display(),
                join.display()
            ),
        )),
        (true, false) if install == InstallState::Unfinished => take_back(
            agent,
            join,
            settled,
            #[cfg(feature = "plugin-mesh")]
            Some((agent, enrolment)),
        ),
        // The identity went with a finished rollback: the approved keys are gone.
        (_, false) => Ok(Recovered::StartOver),
        (false, true) => take_back(
            join,
            join,
            settled,
            #[cfg(feature = "plugin-mesh")]
            (install == InstallState::Unfinished).then_some((agent, enrolment)),
        ),
    }
}

/// The offer digest a marker holds, or `None` when its contents are not one digest.
///
/// Only a marker [`Settle::mark`](super::Settle::mark) could have written is read (Astra #901
/// r12 P2-4): a regular file of this user's, mode 0600, with one link, opened without
/// following a link and without blocking, so a FIFO or device at its name is refused at once
/// instead of hanging recovery. Contents that are not 32 bytes are a bad digest (`None`, the
/// join starts over); a marker that breaks a rule or cannot be read is an error, which keeps
/// the marker and changes nothing. The two are never confused.
///
/// # Errors
/// The marker is not such a file, or a filesystem error.
fn read_marker(marker: &Path) -> io::Result<Option<[u8; 32]>> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(marker)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is not the file infraternal up writes. Nothing was changed; report this before you run infraternal up again",
                marker.display()
            ),
        ));
    }
    let mut bytes = Vec::new();
    file.take(33).read_to_end(&mut bytes)?;
    Ok(bytes.try_into().ok())
}

/// Whether `path` exists, not following a final link.
fn present(path: &Path) -> io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// The installation ID and offer of the identity in `data`, rebuilt as a settle saw it (under
/// the fixed settle name), or `None` when `data` holds no identity an offer can be made from.
///
/// # Errors
/// The installation's key file breaks a rule, or a filesystem error.
fn settled_offer(
    data: &Path,
) -> io::Result<Option<(uuid::Uuid, infraternal_roster::join_link::HostOffer)>> {
    let Some(installation) = infraternal_agent::browser_peers::stored_installation(data)? else {
        return Ok(None);
    };
    let home = IdentityHome {
        data: data.to_owned(),
        installation,
    };
    // The offer's name is in no file here: the marker's digest is taken without it.
    Ok(host_roster::own_offer(&home, super::SETTLE_NAME.to_owned())
        .ok()
        .map(|offer| (installation, offer)))
}

/// The settle digest of the identity in `data` ([`settled_offer`]), if it has one.
///
/// # Errors
/// As [`settled_offer`].
fn identity_digest(data: &Path) -> io::Result<Option<[u8; 32]>> {
    Ok(settled_offer(data)?.map(|(_, offer)| super::settle_digest(&offer)))
}

/// The most retired agent folders one pending join keeps before a retire is refused; each
/// one is a whole failed join, so reaching it means something keeps failing.
const MAX_RETIRED: u32 = 64;

/// Set aside an agent folder no install journal records into the pending join `join`, as
/// `retired-<n>` (the lowest free `n` from 1): `up --start-over` on this join's own
/// [`Recovered::Orphaned`] folder, and `up --set-aside-foreign` on a [`ForeignAgentFolder`]
/// (Astra #901 r12 P2-5, r13). Nothing is deleted: every later removal of the pending join
/// keeps `retired-*` folders. Returns the retired folder, for `up` to name.
///
/// The caller has shown the agent service stopped and holds the pending join's lock and the
/// install journal's. Here, before anything moves:
///
/// - `agent` must be a real folder (never a link), owned by this user (root), that no one
///   else may write to, and on the same filesystem as `join`; anything else is refused.
/// - `retired-<n>` is made 0700 for this user, so nothing moved into it is reachable by anyone
///   else, whatever its own modes.
///
/// Then each of `files` (the install files no journal records,
/// `up::install::unrecorded_files`) is moved into `retired-<n>` under its given name, and
/// the agent folder last, as `retired-<n>/agent`, owned by this user and 0700. The files go
/// first, so a crash in between leaves the folder in place for the next run to set aside
/// again, never install files with no folder. A file on another filesystem than `join` is
/// copied in (a link as a link, a file with its bytes) before its name is removed; anything
/// else there is refused. Every folder touched is synced.
///
/// With no agent folder, only `files` move (they must not be empty then).
///
/// # Errors
/// The pending join or the agent folder breaks a rule, every `retired-<n>` is taken, or a
/// filesystem error. What moved before the error stays in `retired-<n>`.
pub(crate) fn retire_agent_folder(
    join: &Path,
    agent: &Path,
    files: &[(PathBuf, &'static str)],
) -> io::Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
    open_join_folder(join)?;
    let me = nix::unistd::geteuid().as_raw();
    let source = match std::fs::symlink_metadata(agent) {
        Ok(source) => Some(source),
        // Only service files are left (`up --set-aside-foreign` with no marker).
        Err(error) if error.kind() == io::ErrorKind::NotFound && !files.is_empty() => None,
        Err(error) => return Err(error),
    };
    let join_device = std::fs::symlink_metadata(join)?.dev();
    if let Some(source) = &source
        && (!source.file_type().is_dir()
            || source.uid() != me
            || source.mode() & 0o022 != 0
            || source.dev() != join_device)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is not a folder owned by root that only root can change, so up won't set it aside",
                agent.display()
            ),
        ));
    }
    let mut retired = None;
    for number in 1..=MAX_RETIRED {
        let candidate = join.join(format!("{}{number}", super::RETIRED_PREFIX));
        match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => {
                retired = Some(candidate);
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    let retired = retired.ok_or_else(|| {
        io::Error::other(format!(
            "{} already holds {MAX_RETIRED} retired agent folders; report this before you run infraternal up again",
            join.display()
        ))
    })?;
    private_folder(&retired)?;
    sync(join)?;
    for (path, name) in files {
        move_aside(path, &retired.join(name), join_device)?;
    }
    if source.is_some() {
        let moved = retired.join("agent");
        std::fs::rename(agent, &moved)?;
        private_folder(&moved)?;
    }
    sync(&retired)?;
    if let Some(parent) = agent.parent() {
        sync(parent)?;
    }
    Ok(retired)
}

/// Make the folder at `path` this user's and 0700 through a no-follow handle, so the name
/// cannot be swapped for a link in between.
fn private_folder(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let folder = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    nix::unistd::fchown(
        &folder,
        Some(nix::unistd::geteuid()),
        Some(nix::unistd::getegid()),
    )?;
    nix::sys::stat::fchmod(&folder, nix::sys::stat::Mode::from_bits_truncate(0o700))?;
    folder.sync_all()
}

/// Sync the folder at `path`, so a rename into or out of it is on disk.
fn sync(path: &Path) -> io::Result<()> {
    std::fs::File::open(path)?.sync_all()
}

/// Move the install file at `from` to `to` inside a retired folder, never deleting what it
/// holds: one `rename(2)` on the same filesystem; across filesystems (`/etc` or `/usr` apart
/// from `/var`) a link is made again with the same target, or a file's bytes are copied and
/// synced, and only then is `from` removed. A folder on another filesystem is refused.
fn move_aside(from: &Path, to: &Path, device: u64) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let metadata = std::fs::symlink_metadata(from)?;
    if metadata.dev() == device {
        std::fs::rename(from, to)?;
    } else if metadata.file_type().is_symlink() {
        std::os::unix::fs::symlink(std::fs::read_link(from)?, to)?;
        std::fs::remove_file(from)?;
    } else if metadata.file_type().is_file() {
        let mut source = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(from)?;
        let mut copy = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(to)?;
        io::copy(&mut source, &mut copy)?;
        copy.sync_all()?;
        std::fs::remove_file(from)?;
    } else {
        return Err(io::Error::other(format!(
            "{} is on another filesystem and isn't a file, so up won't set it aside",
            from.display()
        )));
    }
    if let Some(parent) = from.parent() {
        sync(parent)?;
    }
    Ok(())
}

/// Take back the settle whose identity lies in `data`'s identity folder, into the pending
/// join `join`. With `reset` (an unfinished install: its agent folder and the enrolment
/// reader), the mesh folder is reset to its key first, as the undo does; without it the undo
/// already did that, and the mesh folder must be ready for the next offer as it is.
fn take_back(
    data: &Path,
    join: &Path,
    settled: [u8; 32],
    #[cfg(feature = "plugin-mesh")] reset: Option<(&Path, super::EnrolmentSource)>,
) -> io::Result<Recovered> {
    let Some((installation, offer)) = settled_offer(data)? else {
        return Ok(Recovered::StartOver);
    };
    if super::settle_digest(&offer) != settled {
        return Ok(Recovered::StartOver);
    }
    #[cfg(feature = "plugin-mesh")]
    let outcome = mesh_back(data, offer.wireguard_key, reset)?;
    #[cfg(not(feature = "plugin-mesh"))]
    let outcome = Recovered::Fresh;
    if data != join {
        std::fs::rename(data.join(IDENTITY_FOLDER), join.join(IDENTITY_FOLDER))?;
        std::fs::File::open(join)?.sync_all()?;
    }
    host_roster::unpin_link_join(&IdentityHome {
        data: join.to_owned(),
        installation,
    })?;
    unmark(join)?;
    Ok(outcome)
}

/// The mesh half of [`take_back`], in `data`'s identity folder before any move: with `reset`,
/// `Node::reset_to_fresh_key` against the install's enrolment and the key the matched offer
/// names; without it, `Node::check_join_folder`. A link the failed start made means
/// [`Recovered::StartOver`], and the identity still moves back, as in the undo.
#[cfg(feature = "plugin-mesh")]
fn mesh_back(
    data: &Path,
    named: Option<[u8; 32]>,
    reset: Option<(&Path, super::EnrolmentSource)>,
) -> io::Result<Recovered> {
    use infraternal_plugin_mesh::node::{Node, needs_start_over};

    let mesh = data.join(IDENTITY_FOLDER).join(super::MESH_FOLDER);
    if !present(&mesh)? {
        return Ok(Recovered::Fresh);
    }
    let done = match (reset, named) {
        (Some((agent, enrolment)), Some(named)) => {
            Node::reset_to_fresh_key(&mesh, &enrolment(agent)?, named)
        }
        (Some(_), None) => Node::unbind_fresh_key(&mesh),
        (None, _) => Node::check_join_folder(&mesh),
    };
    match done {
        Ok(()) => Ok(Recovered::Fresh),
        Err(error) if needs_start_over(&error) => Ok(Recovered::StartOver),
        Err(error) => Err(error),
    }
}
