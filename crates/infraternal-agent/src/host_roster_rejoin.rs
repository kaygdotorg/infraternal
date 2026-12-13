//! `up --rejoin` on the host's side: the durable re-joining state and the atomic swap to a new
//! roster set (#801 L1, D498, `contracts/join-link.md` §7 "Re-joining").
//!
//! A host that holds an anchor joins again only through `up --rejoin`, run by a person at a
//! terminal the server does not relay. While it re-joins:
//!
//! - `<data>/node-identity/roster-rejoining` exists (0600). It is written and synced before
//!   the running infraternal agent is told, and an agent that starts later reads it, so the
//!   state survives a restart;
//! - the agent holds no pin and publishes no verified roster; the old files stay on disk;
//! - the peer gate admits **no** peer ([`super::admits_peer`]);
//! - `roster.genesis_proof` and `roster.genesis_reset` are refused.
//!
//! On success the new anchor and pin store are written into a fresh folder
//! `<data>/node-identity/roster-sets/<id>/`, and the pointer `roster-current` (a symlink whose
//! target is that bare `<id>`) is switched to it with one `rename(2)`. Only then are the old
//! anchor, store and genesis lock removed and the re-joining state left. A crash at any point
//! leaves the old set or the new set in force, never a mix, with the re-joining state still
//! set. [`abort_in`] leaves the state and returns to whatever set is in force.
//!
//! A host with no pointer keeps the first layout: `roster-anchor` and `roster/` directly in
//! `node-identity/`. [`super::paths`] resolves either.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};

use infraternal_browser_peer::roster::Anchor;
use infraternal_roster::{HostPin, HostPinError, PinnedView};

use super::{
    ANCHOR_FILE, GENESIS_DEPLOYMENT_FILE, Held, Published, STORE_DIRECTORY, is_rejoining,
    publication, refused, write_anchor,
};
use crate::browser_peers::{IDENTITY_DIRECTORY, IdentityHome, private_directory};

/// File inside [`IDENTITY_DIRECTORY`] whose presence means "re-joining".
pub(super) const REJOINING_FILE: &str = "roster-rejoining";
/// Folder inside [`IDENTITY_DIRECTORY`] holding one folder per roster set.
pub(super) const SETS_DIRECTORY: &str = "roster-sets";
/// Symlink inside [`IDENTITY_DIRECTORY`] naming the set in force.
pub(super) const CURRENT_LINK: &str = "roster-current";

/// Where [`finish_in`] stops, for the crash-point tests: each stage is a point a crash could
/// interrupt, and the test checks what a restart finds there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    /// The new set's folder, store and anchor are written; the pointer is unchanged.
    NewSetWritten,
    /// The pointer names the new set; the old files are still there.
    PointerSwitched,
    /// The old anchor, store and genesis lock are gone; the state is still re-joining.
    OldSetRemoved,
    /// Everything: the state is left and the new pin is held.
    Done,
}

/// Whether `home` is in the re-joining state on disk.
///
/// # Errors
/// The identity folder cannot be read.
pub(super) fn on_disk(home: &IdentityHome) -> io::Result<bool> {
    let state = home.data.join(IDENTITY_DIRECTORY).join(REJOINING_FILE);
    match std::fs::symlink_metadata(state) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Enter the re-joining state: write it to disk first (synced), then drop the in-memory pin
/// and publish "no verified roster". Entering twice is the same as once.
///
/// # Errors
/// The state could not be written; nothing in memory changed then.
pub(super) fn enter_in(held: &Held, home: &IdentityHome) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let identity = home.data.join(IDENTITY_DIRECTORY);
    private_directory(&identity)?;
    let mut held_pin = held.pin.lock().unwrap_or_else(PoisonError::into_inner);
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(identity.join(REJOINING_FILE))
    {
        Ok(file) => file.sync_all()?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    sync_folder(&identity)?;
    *held_pin = None;
    held.view.send_replace(Published::Rejoining);
    Ok(())
}

/// Finish a re-join: `admit` builds the new pin in the store folder it is given (from the
/// checkpoint the person's device vouched for); its anchor is `anchor`. See the module docs for
/// the order. `stop` ends early at a [`Stage`] as a crash would (tests only pass anything but
/// [`Stage::Done`]).
///
/// # Errors
/// Not re-joining, a refused roster, or a filesystem error; the old set stays in force then.
pub(super) fn finish_in(
    held: &Held,
    home: &IdentityHome,
    anchor: &Anchor,
    admit: impl FnOnce(PathBuf) -> Result<HostPin, HostPinError>,
    stop: Stage,
) -> io::Result<Option<Arc<PinnedView>>> {
    let identity = home.data.join(IDENTITY_DIRECTORY);
    let mut held_pin = held.pin.lock().unwrap_or_else(PoisonError::into_inner);
    if !is_rejoining(held) || !on_disk(home)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "this host is not re-joining a roster",
        ));
    }
    // 1. The new set, beside the old one; nothing points to it yet.
    let sets = identity.join(SETS_DIRECTORY);
    private_directory(&sets)?;
    let name = set_name();
    let set = sets.join(&name);
    private_directory(&set)?;
    let pin = match admit(set.join(STORE_DIRECTORY)) {
        Ok(pin) => pin,
        Err(error) => {
            let _ = std::fs::remove_dir_all(&set);
            return Err(refused(error));
        }
    };
    write_anchor(&set.join(ANCHOR_FILE), anchor)?;
    sync_folder(&set)?;
    sync_folder(&sets)?;
    if stop == Stage::NewSetWritten {
        return Ok(None);
    }
    // 2. One rename switches the pointer: the old set or the new one, never a mix.
    let previous = current_set(&identity)?;
    let temporary = identity.join(format!("{CURRENT_LINK}.{}.new", std::process::id()));
    let _ = std::fs::remove_file(&temporary);
    std::os::unix::fs::symlink(&name, &temporary)?;
    std::fs::rename(&temporary, identity.join(CURRENT_LINK))?;
    sync_folder(&identity)?;
    if stop == Stage::PointerSwitched {
        return Ok(None);
    }
    // 3. Only now the old set and the genesis lock go.
    let gone = |result: io::Result<()>| match result {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    };
    if let Some(previous) = previous {
        gone(std::fs::remove_dir_all(previous))?;
    } else {
        gone(std::fs::remove_file(identity.join(ANCHOR_FILE)))?;
        gone(std::fs::remove_dir_all(identity.join(STORE_DIRECTORY)))?;
    }
    gone(std::fs::remove_file(identity.join(GENESIS_DEPLOYMENT_FILE)))?;
    remove_other_sets(&sets, Some(std::ffi::OsStr::new(&name)))?;
    sync_folder(&identity)?;
    if stop == Stage::OldSetRemoved {
        return Ok(None);
    }
    // 4. Leave the state, then hold and publish the new pin.
    std::fs::remove_file(identity.join(REJOINING_FILE))?;
    sync_folder(&identity)?;
    let view = pin.view();
    *held_pin = Some(pin);
    held.view
        .send_replace(Published::Verified(Arc::clone(&view)));
    Ok(Some(view))
}

/// Leave the re-joining state without a new roster (`up --rejoin --abort`): reload the set in
/// force from disk, or no roster for a host that had none. The genesis lock is untouched.
///
/// # Errors
/// The state could not be removed, or the set in force is refused.
pub(super) fn abort_in(held: &Held, home: &IdentityHome) -> io::Result<Option<Arc<PinnedView>>> {
    let identity = home.data.join(IDENTITY_DIRECTORY);
    let mut held_pin = held.pin.lock().unwrap_or_else(PoisonError::into_inner);
    // A set an interrupted re-join wrote but never switched to is dropped.
    let keep = current_set(&identity)?.and_then(|set| set.file_name().map(ToOwned::to_owned));
    remove_other_sets(&identity.join(SETS_DIRECTORY), keep.as_deref())?;
    let pin = super::load(home)?;
    match std::fs::remove_file(identity.join(REJOINING_FILE)) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    sync_folder(&identity)?;
    let published = publication(pin.as_ref());
    let view = published.verified().cloned();
    *held_pin = pin;
    held.view.send_replace(published);
    Ok(view)
}

/// The set folder the pointer names, or `None` without a pointer (the first layout).
///
/// # Errors
/// A pointer that is not a symlink to one bare set name.
pub(super) fn current_set(identity: &Path) -> io::Result<Option<PathBuf>> {
    let link = identity.join(CURRENT_LINK);
    match std::fs::symlink_metadata(&link) {
        Ok(metadata) if metadata.file_type().is_symlink() => {}
        Ok(_) => return Err(bad_pointer()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }
    let target = std::fs::read_link(&link)?;
    let name = target.to_str().ok_or_else(bad_pointer)?;
    if !is_set_name(name) {
        return Err(bad_pointer());
    }
    Ok(Some(identity.join(SETS_DIRECTORY).join(name)))
}

/// The refusal for a pointer that is not ours.
fn bad_pointer() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "the roster pointer is malformed",
    )
}

/// A fresh set name: a random (v4) UUID as 32 lower-case hex digits.
fn set_name() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Whether `name` is a set name [`set_name`] makes: exactly 32 lower-case hex digits.
fn is_set_name(name: &str) -> bool {
    name.len() == 32
        && name
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Remove every set in `sets` except the one named `keep`, if any.
fn remove_other_sets(sets: &Path, keep: Option<&std::ffi::OsStr>) -> io::Result<()> {
    let entries = match std::fs::read_dir(sets) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = entry?;
        if Some(entry.file_name().as_os_str()) != keep {
            std::fs::remove_dir_all(entry.path())?;
        }
    }
    sync_folder(sets)
}

/// Make a folder's entries durable.
pub(super) fn sync_folder(folder: &Path) -> io::Result<()> {
    std::fs::File::open(folder)?.sync_all()
}
