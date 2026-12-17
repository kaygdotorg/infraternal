//! What the next `up` does with a join settle that a crash or a failed undo left behind
//! (#801 L1, #901; the boundary agreed with JU5 on #801).
//!
//! [`Settle::apply`](super::Settle::apply) writes the [`SETTLING`] marker into the pending
//! join folder before it pins, and only a committed install ([`Settle::finish`](super::Settle::finish))
//! or a complete undo removes it. So a marker on disk means a settle stopped part-way: power
//! was lost between the move into the agent's folder and the installer's commit, or the undo
//! after a failed first start could not finish. The root helper calls `recover` (`recover_mac` on a Mac) before it
//! decides anything else (an installed device's re-join, a fresh join, `--start-over`), so a
//! half-finished install is never taken for a joined device, and fresh keys are never made
//! while the approved record may be live.
//!
//! The marker holds the digest of the offer the approver accepted. Recovery takes back an
//! identity only when its offer still has that digest: the same installation ID, identity key
//! and `WireGuard` key. What it finds, and what it does:
//!
//! - **The install committed.** The crash came after the commit: the device is installed. The
//!   marker goes once it is shown to be this install's ([`proven_settle_marker`]), and only
//!   while it is still the file that was proven, then the pending folder when nothing else
//!   is in it. Anything else there stays and is named, as
//!   `uninstall --agent --system` does (`clear_pending_join`).
//! - **The install is unfinished** (records, no commit). The settle is undone the way
//!   [`Settle::undo`](super::Settle::undo) does it, without the accepted roster in memory:
//!   reset the mesh folder where the identity is, move the identity back into the pending
//!   join, take back the pin, remove the marker. The installer's own rollback then removes the
//!   half install, and the next approval is anchor-only with the same keys.
//! - **No unfinished install, the identity in the pending join.** An undo moved it back and
//!   stopped before the end: take back the pin (again, harmlessly), remove the marker.
//! - **The identity is in neither place, or it does not match the marker.** The approved keys
//!   are gone: the device starts over as a new device, with a new ID and keys. The marker
//!   stays until `--start-over` removes the pending join.
//! - **The identity is in an agent folder no unfinished install records** (#901).
//! When it is this settle's own identity (it matches the marker), nothing ever ran
//!   there: [`Recovered::Orphaned`], and `--start-over` sets the whole agent folder aside into
//!   the pending join, never deleting it (`up::install::set_aside`). When it does not match,
//!   the folder is someone else's and may hold Secrets: [`ForeignAgentFolder`]. `up` never
//!   moves it, and prints the exact commands that do (D545). The set aside first needs the
//!   service shown stopped and the folder's owner, mode and type checked (r13).
//! - **An identity in both places.** Nothing can tell which is the device's: `up` stops and
//!   names both folders, and changes nothing.
//!
//! On a Mac (`recover_mac`, #876) the same cases hold, with two differences. The node keeps
//! its key in its state folder, not beside the identity, so the key goes back first: the
//! offer's digest can only be checked with it. And the installer's rollback lives in memory,
//! so an unfinished install's leftovers are removed here, from the install journal
//! (`up_link_helper::mac_install`), after everything else is back and before the marker goes.
//!
//! The tests are with the helper's (`up_link_helper_tests.rs`), whose fixtures make real
//! settles.

use std::io;
use std::path::Path;

use infraternal_agent::host_roster;
use infraternal_agent::node_identity::IdentityHome;

use super::{IDENTITY_FOLDER, SETTLING, left_lines, open_join_folder, unmark};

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

/// What `recover` or `recover_mac` left, for the helper's next decision.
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
    /// folder (`up::install::set_aside`) so the install can begin again.
    Orphaned,
}

/// The error `recover` gives for an agent folder that holds an identity this settle did not
/// make, with no install records (#901): someone else's folder, which may hold
/// Secrets. Nothing is moved, and the marker stays.
#[derive(Debug)]
pub(crate) struct ForeignAgentFolder;

impl std::fmt::Display for ForeignAgentFolder {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the agent folder holds keys this join did not make")
    }
}

impl std::error::Error for ForeignAgentFolder {}

/// Whether `error` is `recover`'s [`ForeignAgentFolder`].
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
/// an agent folder in the identity on another device (checked before anything changes), or a
/// filesystem error. The marker then stays for the next run.
#[cfg(target_os = "linux")]
pub(crate) fn recover(join: &Path, agent: &Path, install: InstallState) -> io::Result<Recovered> {
    recover_with(
        join,
        agent,
        install,
        #[cfg(feature = "plugin-mesh")]
        crate::remote::local_mesh_enrolment,
    )
}

/// `recover` reading the install's mesh enrolment through `enrolment` (tests pass their
/// own).
#[cfg(target_os = "linux")]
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
        // The marker goes only once it is shown to be this install's; anything else in the
        // pending join stays and is named, as `uninstall --agent --system` does (#801 L1).
        let (marker, cleared) =
            super::clear_pending_join(join, proven_settle_marker(join, agent)?)?;
        for line in left_lines(join, marker, cleared) {
            eprintln!("infraternal up: {line}");
        }
        return Ok(Recovered::Installed);
    }
    let recorded = read_marker(&marker)?;
    let in_agent = present(&agent.join(IDENTITY_FOLDER))?;
    let in_join = present(&join.join(IDENTITY_FOLDER))?;
    // Every agent folder a take back can reset or remove is checked where it is now, before
    // anything changes: one mounted from another device stops recovery with the marker, the
    // keys and the pin as they were (#801 L1).
    if in_agent {
        super::join_dir::check_identity_at(agent)?;
    }
    if in_join {
        super::join_dir::check_identity_at(join)?;
    }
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
        (true, true) => Err(in_both(agent, join)),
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

/// What `uninstall --agent --system` found of a [`SETTLING`] marker in the pending join
/// (`proven_settle_marker`, on a Mac `proven_mac_settle_marker`), and what a clear of the
/// pending join left at the marker's name ([`clear_pending_join`](super::clear_pending_join)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MarkerProof {
    /// No marker.
    Absent,
    /// A marker this install's settle wrote, the file the proof read: uninstall removes it
    /// while it is still that file.
    Proven(super::FileId),
    /// A marker up can't show is this install's: uninstall leaves it and names it.
    Unproven,
}

/// For `uninstall --agent --system` of a committed install (#801 L1): whether the pending join
/// `join` holds a [`SETTLING`] marker this install's settle wrote. It is proven when its
/// installation ID is the one of the identity in the agent's folder `agent` (key rotation
/// changes the keys, never that ID; `host_rotation` binds its journal to the same ID), or,
/// for a marker an older build wrote with the digest alone, when its digest is that
/// identity's settle digest.
///
/// A marker never stops the uninstall: one that is there but can't be proven (another
/// identity's, contents that are neither form, no identity in `agent`, a file the marker rules
/// refuse, one that can't be read) is [`MarkerProof::Unproven`], left in place and named.
///
/// The caller holds the pending join's lock, and asks before anything is removed: the agent's
/// folder, which the proof reads, may be moved or removed later in the same uninstall.
///
/// # Errors
/// Never for the marker itself; only when it can't be told whether there is one.
#[cfg(target_os = "linux")]
pub(crate) fn proven_settle_marker(join: &Path, agent: &Path) -> io::Result<MarkerProof> {
    settle_marker_proof(join, agent, || identity_digest(agent))
}

/// [`proven_settle_marker`] on a Mac (#876): the same proof, by the installation ID in the
/// agent's folder `agent`, or for an older marker by the settle digest, with the `WireGuard`
/// key read from the node's state folder `state` where the settle moved it
/// ([`mac_identity_digest`]).
///
/// # Errors
/// Never for the marker itself; only when it can't be told whether there is one.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
pub(crate) fn proven_mac_settle_marker(
    join: &Path,
    agent: &Path,
    state: &Path,
) -> io::Result<MarkerProof> {
    settle_marker_proof(join, agent, || mac_identity_digest(agent, state))
}

/// The proof both platforms share: the marker in `join` is this install's when its
/// installation ID is the one stored in the agent's folder `agent`, or, for a digest-only
/// marker, when its digest is `identity_digest`'s. Anything that fails on the way makes it
/// [`MarkerProof::Unproven`], never an error.
#[cfg(any(target_os = "linux", all(feature = "plugin-mesh", target_os = "macos")))]
fn settle_marker_proof(
    join: &Path,
    agent: &Path,
    identity_digest: impl FnOnce() -> io::Result<Option<[u8; 32]>>,
) -> io::Result<MarkerProof> {
    let marker = join.join(SETTLING);
    match std::fs::symlink_metadata(&marker) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(MarkerProof::Absent),
        Err(error) => return Err(error),
    }
    let proven = || -> io::Result<Option<super::FileId>> {
        let (contents, id) = marker_file(&marker)?;
        let proven = if let Some(installation) = marker_installation(&contents) {
            infraternal_agent::node_identity::stored_installation(agent)? == Some(installation)
        } else {
            let recorded = marker_digest(&contents);
            recorded.is_some() && recorded == identity_digest()?
        };
        Ok(proven.then_some(id))
    };
    Ok(match proven() {
        Ok(Some(id)) => MarkerProof::Proven(id),
        Ok(None) | Err(_) => MarkerProof::Unproven,
    })
}

/// The refusal for an identity in both the agent's folder and the pending join.
fn in_both(agent: &Path, join: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "this device's identity is in both {} and {}, so up can't tell which one joined. Nothing was changed; report this before you run infraternal up again",
            agent.display(),
            join.display()
        ),
    )
}

/// Check a Mac's identity folders before its recovery changes anything (#876, #801 L1). The
/// identity can be in the agent's folder `agent` or in the pending join `join`. Every agent
/// folder in it (mesh, the roster store and its sets, every folder inside them) must be on
/// the same device as the folder that holds the identity, and none may be a link
/// (`join_dir::check_identity_at`, which `recover` calls on Linux).
///
/// It runs first, before the key goes back, the identity moves, the pin is taken back, the
/// unfinished install's leftovers are removed or a marker or journal goes. A folder mounted
/// from elsewhere then stops recovery with everything as it was. A folder with no identity
/// in it is not looked into.
///
/// # Errors
/// A folder in an identity on another device, a link where a folder was, or a filesystem
/// error.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
pub(crate) fn check_mac_identities(join: &Path, agent: &Path) -> io::Result<()> {
    for data in [agent, join] {
        if present(&data.join(IDENTITY_FOLDER))? {
            super::join_dir::check_identity_at(data)?;
        }
    }
    Ok(())
}

/// `recover` on a Mac (#876): the settle in the pending join `join`, the agent's folder
/// `agent`, the node's state folder `state` (where a settle moved the join's key), the install
/// in `install` as its journal says, that journal's offer digest `journal_offer`, and
/// `remove_half_install`, which removes the unfinished install's leftovers and its journal.
///
/// The order, agreed with the orchestrator and JL1-UP on #876 and #801: the offer is read
/// first, naming the key where the settle put it (the node's state folder), so a failed read
/// moves nothing; then the key goes back beside the identity, wherever that is, so the offer's
/// digest is checked with the key it names and a start-over finds the state folder free;
/// then the identity goes back and the pin is taken back; only
/// then, for an unfinished install, are its leftovers removed; the marker goes last. A step
/// that fails stops there and keeps the marker, and a rerun picks up where it stopped.
///
/// Beside a committed install the marker goes only once [`proven_mac_settle_marker`] shows it
/// is this install's, as `recover` does on Linux; anything else in the pending join stays
/// and is named ([`left_lines`]).
///
/// An identity in an agent folder that no unfinished install records is judged before
/// anything moves (#901), with the key read where it is
/// ([`mac_identity_digest`]): this settle's own is [`Recovered::Orphaned`], anything else is
/// [`ForeignAgentFolder`], and the key stays where it was in both cases.
///
/// Before any of this, [`check_mac_identities`] checks the identity's agent folders where
/// they are, so a folder mounted from another device changes nothing.
///
/// # Errors
/// An agent folder in an identity on another device, an identity in both folders, a foreign
/// agent folder, a marker `up` did not write, a journal
/// of another join, a key that can't go back, a leftover that fails its checks, or a
/// filesystem error. The marker then stays.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
pub(crate) fn recover_mac(
    join: &Path,
    agent: &Path,
    state: &Path,
    install: InstallState,
    journal_offer: Option<[u8; 32]>,
    remove_half_install: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<Recovered> {
    let marker = join.join(SETTLING);
    if !present(&marker)? {
        return Ok(Recovered::Nothing);
    }
    open_join_folder(join)?;
    check_mac_identities(join, agent)?;
    if install == InstallState::Committed {
        // As on Linux (#801 L1): the marker goes only once it is shown to be this install's,
        // a committed journal goes with it, and anything else in the pending join stays and
        // is named, as a Mac's `uninstall --agent --system` does.
        let proof = proven_mac_settle_marker(join, agent, state)?;
        let (left, cleared) = super::clear_mac_pending_join(join, proof)?;
        for line in left_lines(join, left, cleared) {
            eprintln!("infraternal up: {line}");
        }
        return Ok(Recovered::Installed);
    }
    let digest = read_marker(&marker)?;
    if install == InstallState::Unfinished
        && let Some(settled) = digest
        && journal_offer != Some(settled)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "the install journal in {} belongs to another join, so up changed nothing. This device can't finish joining until it's looked at",
                join.display()
            ),
        ));
    }
    let in_agent = present(&agent.join(IDENTITY_FOLDER))?;
    let in_join = present(&join.join(IDENTITY_FOLDER))?;
    if in_agent && !in_join && install != InstallState::Unfinished {
        return match digest {
            Some(settled) if mac_identity_digest(agent, state)? == Some(settled) => {
                Ok(Recovered::Orphaned)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                ForeignAgentFolder,
            )),
        };
    }
    let Some(settled) = digest else {
        return Ok(Recovered::StartOver);
    };
    let data = match (in_agent, in_join) {
        (true, true) => return Err(in_both(agent, join)),
        (true, false) => agent,
        (false, true) => join,
        (false, false) => return Ok(Recovered::StartOver),
    };
    // The offer is read before anything moves: a failed read asks for another run, so it must
    // leave the key where it was (#801 L1). The offer names the key; while a settle has it
    // in the node's state folder, it is taken from there, as [`mac_identity_digest`] does.
    let state_key = infraternal_plugin_mesh::macos_key::public_key(state)?;
    let read = settled_offer(data)?;
    // Then the key goes back beside the identity, on every way on from here: a fresh install,
    // the start-over one too, refuses a state folder that still holds a key.
    // It must arrive as the key the state folder held, which this call moves.
    if let Some(key) = &state_key {
        infraternal_plugin_mesh::macos_key::return_join_key(
            state,
            &data.join(IDENTITY_FOLDER).join(super::MESH_FOLDER),
            key.0,
        )?;
    }
    let Some((installation, mut offer)) = read else {
        return Ok(Recovered::StartOver);
    };
    if offer.wireguard_key.is_none() {
        offer.wireguard_key = state_key.map(|key| key.0);
    }
    if super::settle_digest(&offer) != settled {
        return Ok(Recovered::StartOver);
    }
    if data != join {
        std::fs::rename(data.join(IDENTITY_FOLDER), join.join(IDENTITY_FOLDER))?;
        std::fs::File::open(join)?.sync_all()?;
    }
    host_roster::unpin_link_join(&IdentityHome {
        data: join.to_owned(),
        installation,
    })?;
    if install == InstallState::Unfinished {
        remove_half_install()?;
    }
    unmark(join)?;
    Ok(Recovered::Fresh)
}

/// The settle digest of the identity in the agent's folder `agent` on a Mac, with the
/// `WireGuard` key taken from the node's state folder `state` when it is not beside the
/// identity (a settle moved it there), so this settle's own identity is recognized without
/// moving anything. `None` when `agent` holds no identity an offer can be made from.
///
/// # Errors
/// As [`settled_offer`], or the state folder's key can't be read.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
fn mac_identity_digest(agent: &Path, state: &Path) -> io::Result<Option<[u8; 32]>> {
    let Some((_, mut offer)) = settled_offer(agent)? else {
        return Ok(None);
    };
    if offer.wireguard_key.is_none() {
        offer.wireguard_key =
            infraternal_plugin_mesh::macos_key::public_key(state)?.map(|key| key.0);
    }
    Ok(Some(super::settle_digest(&offer)))
}

/// The offer digest a marker holds, or `None` when its contents are not one digest.
///
/// Only a marker [`Settle::mark`](super::Settle::mark) could have written is read (#901):
/// a regular file of this user's, mode 0600, with one link, opened without
/// following a link and without blocking, so a FIFO or device at its name is refused at once
/// instead of hanging recovery. Contents that are neither the digest alone (32 bytes, an older
/// build's) nor the digest and the installation ID (48 bytes, [`SETTLING`]) are a bad digest
/// (`None`, the join starts over); a marker that breaks a rule or cannot be read is an error, which keeps
/// the marker and changes nothing. The two are never confused.
///
/// # Errors
/// The marker is not such a file, or a filesystem error.
fn read_marker(marker: &Path) -> io::Result<Option<[u8; 32]>> {
    Ok(marker_digest(&marker_contents(marker)?))
}

/// The bytes of the marker at `marker`, read under [`read_marker`]'s rules: at most 49, one
/// more than the longest marker ([`MARKER_BYTES`]), so contents too long show as such without
/// reading them all.
///
/// # Errors
/// The marker is not such a file, or a filesystem error.
fn marker_contents(marker: &Path) -> io::Result<Vec<u8>> {
    marker_file(marker).map(|(contents, _)| contents)
}

/// [`marker_contents`], and which file they were read from, so a removal after a proof
/// removes that file and no other ([`clear_pending_join`]). The read goes by `marker`'s path;
/// a path that led elsewhere would only make the proof about another file, whose [`FileId`]
/// the removal through the held join folder then doesn't find, so it keeps the marker.
///
/// [`FileId`]: super::FileId
/// [`clear_pending_join`]: super::clear_pending_join
///
/// # Errors
/// The marker is not such a file, or a filesystem error.
pub(super) fn marker_file(marker: &Path) -> io::Result<(Vec<u8>, super::FileId)> {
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
    file.take(49).read_to_end(&mut bytes)?;
    Ok((bytes, super::FileId::of(&metadata)))
}

/// The length of a marker this build writes: the settle digest, then the installation ID.
const MARKER_BYTES: usize = 32 + 16;

/// The settle digest in marker `contents`: its first 32 bytes when the contents are either
/// form (the digest alone, or the digest and the installation ID), else `None`.
fn marker_digest(contents: &[u8]) -> Option<[u8; 32]> {
    match contents.len() {
        32 | MARKER_BYTES => contents[..32].try_into().ok(),
        _ => None,
    }
}

/// The installation ID in marker `contents`, when they are this build's form.
#[cfg(any(target_os = "linux", all(feature = "plugin-mesh", target_os = "macos")))]
fn marker_installation(contents: &[u8]) -> Option<uuid::Uuid> {
    if contents.len() == MARKER_BYTES {
        uuid::Uuid::from_slice(&contents[32..]).ok()
    } else {
        None
    }
}

/// Whether something is at `path`, looked at without following a final link: `false` only
/// when nothing is there (#801 L1). Recovery, the undo and the start-over read every other
/// failure to look as an error, never as nothing being there: a transient error must not
/// send a step down the path for a missing identity, mesh folder or marker.
///
/// # Errors
/// The look failed for any reason other than nothing being there.
pub(super) fn present(path: &Path) -> io::Result<bool> {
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
/// The installation's key file could not be read or breaks a rule, or the offer could not be
/// read for any reason but the identity being unusable ([`no_usable_offer`]): each with the
/// fixed text of [`unreadable_identity`], which names the error's kind and says to run up
/// again.
fn settled_offer(
    data: &Path,
) -> io::Result<Option<(uuid::Uuid, infraternal_roster::join_link::HostOffer)>> {
    // The installation's key is read first, and a failure there is no different from one
    // building the offer: the same fixed text, never the system's (#801 L1). No key at all
    // stays "no identity here".
    let Some(installation) = infraternal_agent::node_identity::stored_installation(data)
        .map_err(|error| unreadable_identity(&error))?
    else {
        return Ok(None);
    };
    let home = IdentityHome {
        data: data.to_owned(),
        installation,
    };
    // The offer's name is in no file here: the marker's digest is taken without it.
    #[cfg(test)]
    let offer = if OFFER_READ_FAILS.with(std::cell::Cell::get) {
        Err(io::Error::other("the test stopped the read here"))
    } else {
        host_roster::own_offer(&home, super::SETTLE_NAME.to_owned())
    };
    #[cfg(not(test))]
    let offer = host_roster::own_offer(&home, super::SETTLE_NAME.to_owned());
    // Only an identity no offer can be made from means "no offer" ([`no_usable_offer`]);
    // recovery then says to start over, or that the folder is not this join's. Any other
    // failure to read it, a transient one among them, is an error that says to run up again
    // and never asks to start over (#801 L1): a start-over would retire an approved identity.
    match offer {
        Ok(offer) => Ok(Some((installation, offer))),
        Err(error) if no_usable_offer(&error) => Ok(None),
        Err(error) => Err(unreadable_identity(&error)),
    }
}

/// The error recovery stops with when it could not read the identity it would take back
/// ([`settled_offer`]): it says to run up again and keeps `error`'s kind (#801 L1). The text
/// names only the kind: what a parser or the system said about the files stays out of it.
/// Reading may already have tidied the mesh folder (the store sweeps its own leftover
/// temporary files), so the text promises nothing about the files.
fn unreadable_identity(error: &io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!(
            "up could not read this device's identity to recover its join ({}); run infraternal up again, and report this if it happens again",
            error.kind()
        ),
    )
}

/// Whether `error`, from building the offer of an identity, says no offer can be made from
/// that identity at all (#801 L1). Only refusals that carry their own type count, never an
/// error kind alone: the mesh key file breaks a key rule or is not 32 bytes
/// (`infraternal_plugin_mesh::node_state::KeyFileRefused`), or the offer breaks a record rule
/// ([`infraternal_roster::join_link::OfferError`]). Everything else is a failure to read that
/// a later run may not see, even with the same kind: an `EACCES` from the system opening a
/// valid key, or a machine ID that could not be read for the mesh enrolment (both
/// `PermissionDenied`).
pub(super) fn no_usable_offer(error: &io::Error) -> bool {
    let Some(inner) = error.get_ref() else {
        return false;
    };
    #[cfg(feature = "plugin-mesh")]
    if inner.is::<infraternal_plugin_mesh::node_state::KeyFileRefused>() {
        return true;
    }
    inner.is::<infraternal_roster::join_link::OfferError>()
}

#[cfg(test)]
thread_local! {
    /// Whether [`settled_offer`] fails its read in this test thread, as a transient I/O error
    /// would ([`fail_offer_reads`]).
    static OFFER_READ_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Make [`settled_offer`] fail its read in this test thread (`true`), or read again
/// (`false`). Only the mesh build's tests use it.
#[cfg(all(test, feature = "plugin-mesh"))]
pub(super) fn fail_offer_reads(fail: bool) {
    OFFER_READ_FAILS.with(|fails| fails.set(fail));
}

/// The settle digest of the identity in `data` ([`settled_offer`]), if it has one.
///
/// # Errors
/// As [`settled_offer`].
#[cfg(target_os = "linux")]
fn identity_digest(data: &Path) -> io::Result<Option<[u8; 32]>> {
    Ok(settled_offer(data)?.map(|(_, offer)| super::settle_digest(&offer)))
}

/// Take back the settle whose identity lies in `data`'s identity folder, into the pending
/// join `join`. With `reset` (an unfinished install: its agent folder and the enrolment
/// reader), the mesh folder is reset to its key first, as the undo does; without it the undo
/// already did that, and the mesh folder must be ready for the next offer as it is.
#[cfg(target_os = "linux")]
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
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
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
