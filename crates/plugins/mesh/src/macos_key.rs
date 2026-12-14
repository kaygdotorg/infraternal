//! Owns the Mac node's `WireGuard` private key as a root-only file (#265).
//!
//! The key lives in `mesh-wireguard.key` (32 raw bytes, mode `0600`, owned by
//! root) inside the root-only `0700` state directory, next to
//! `mesh-public.json`. The trust boundary is the file system: only root can
//! search the directory, so no other local account can open the file, whatever
//! code it runs. The agent's mTLS identity, `identity.json`, which is the
//! stronger credential, already uses the same boundary.
//!
//! Slice-1 builds kept the key in the System keychain. That store was given up
//! because a keychain item's ACL trusts a code identity, not a uid: any local
//! user could run the world-executable daemon binary with an injected library
//! and read the item (J135's review, #265). A slice-1 key is therefore treated
//! as compromised and is never reused: on the first start without a key file,
//! the old keychain item is deleted unread, a fresh key is generated into the
//! file, and the rotation log asks for re-registration with the coordinator.
//!
//! Neither the CLI nor a UI process reads the private key: callers must be root,
//! and the key never reaches JSON state, argv or logs.
//!
//! A join link (#801 L1, D532) needs the key before the device is enrolled: the roster record
//! the device offers names it, and peers admit the device by it. So `up` makes the key with
//! [`ensure_join_key`] in the pending join's own folder, through the same writer a first start
//! uses, and the install moves it into the state directory with [`adopt_join_key`] before the
//! infraternal agent first starts. A Mac's first start keeps a key file it finds when no
//! public state was saved (the engine's `reconcile` rotates only state bound to another
//! enrolment), so unlike Linux no enrolment binding is written: the guarantees live in
//! [`adopt_join_key`]'s refusals instead. It moves only the key the accepted roster record
//! names, only from a folder that holds nothing but that key and its rotation files, and
//! only into a state directory that has never held a key or public state, which it binds to
//! this Mac first (`macos_machine`), as a first start would.

use crate::policy::model::PublicKey;
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use gotatun::x25519::{PublicKey as X25519PublicKey, StaticSecret};
use nix::unistd::Uid;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

/// File name of the private key inside the node's state directory.
pub const KEY_FILE: &str = "mesh-wireguard.key";
pub(crate) const ROTATION_LOG: &str = "mesh-key-rotation.log";
/// Present while the slice-1 keychain item may still exist; every start retries until it is gone.
const LEGACY_PENDING: &str = "mesh-legacy-keychain.pending";
const KEY_LENGTH: usize = 32;

/// Why a key that the coordinator knew had to be replaced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RotationReason {
    /// A slice-1 keychain key existed; it was exposed to local users and is retired.
    LegacyKeyRetired,
    /// The slice-1 keychain could not be checked, so a slice-1 key may exist;
    /// the node starts with a new key and retries the deletion on later starts.
    LegacyKeyUnconfirmed,
    /// The node was enrolled again (`agent join`, or state bound to another
    /// enrolment), so the key the previous coordinator knew is dropped.
    EnrolmentChanged,
}

impl RotationReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::LegacyKeyRetired => "legacy_keychain_key_retired",
            Self::LegacyKeyUnconfirmed => "legacy_keychain_unconfirmed",
            Self::EnrolmentChanged => "enrolment_changed",
        }
    }
}

/// What retiring the slice-1 keychain item found. Its key is never read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Legacy {
    /// The keychain answered and holds no item: a node that never ran a slice-1 build.
    Absent,
    /// An item existed and was deleted; the node needs a new key.
    Retired,
    /// The keychain could not be opened or the item could not be deleted, so
    /// an exposed slice-1 key may still be there (J162 F5). Never reported as
    /// `Absent`: the node rotates as if an item existed, and later starts retry.
    Pending,
}

/// Load the node's key from `state`, creating it on the first start.
///
/// A user-mode agent (#146) keeps the key the same way in its own `0700` state
/// directory, owned by the person it runs as. That is the same boundary as its
/// `identity.json`. No slice-1 keychain item can exist for a user-mode node, so
/// the keychain is not consulted.
///
/// # Errors
/// Refuses non-root callers outside user mode, an exposed state directory or key
/// file, a key of the wrong length, and failed durable writes.
pub fn load_or_create(state: &Path) -> io::Result<(StaticSecret, PublicKey)> {
    if !Uid::effective().is_root() && crate::macos_helper::user_mode() {
        return load_or_create_with(state, || Legacy::Absent);
    }
    if !Uid::effective().is_root() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Mesh key access requires the system service.",
        ));
    }
    load_or_create_with(state, legacy::retire)
}

/// The node's `WireGuard` public key from the key file in `state`, or `None` before the node
/// first made one. Read-only: it never creates a key, retires the slice-1 item or writes a log.
///
/// The host roster names this key in this Mac's own genesis record (#876, D531, U5). The
/// private bytes are read only long enough to derive the public key and are wiped after.
///
/// # Errors
/// Refuses an exposed state directory or key file and a key of the wrong length, as
/// [`load_or_create`] does.
pub fn public_key(state: &Path) -> io::Result<Option<PublicKey>> {
    if !state.try_exists()? {
        return Ok(None);
    }
    check_directory(state)?;
    Ok(read_key(&state.join(KEY_FILE))?.map(|bytes| identity(&bytes).1))
}

/// Delete the key so the next start generates a new one, and log why.
///
/// The rotation log gets a line only when a key existed: removing nothing
/// replaces nothing the coordinator knew.
///
/// # Errors
/// Refuses an exposed state directory and reports a failed removal or log write.
pub fn retire_key(state: &Path, reason: RotationReason) -> io::Result<()> {
    check_directory(state)?;
    match fs::remove_file(state.join(KEY_FILE)) {
        Ok(()) => {
            File::open(state)?.sync_all()?;
            record_rotation(&state.join(ROTATION_LOG), reason)?;
            tracing::warn!(
                reason = reason.as_str(),
                "Removed the Mesh WireGuard key; the next start registers a new one"
            );
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Make (or find) the key of a pending join in `folder`, a private `0700` folder of the caller,
/// and return its public half for the device's roster offer (see the module docs).
///
/// The same writer as a first start: as root it is [`load_or_create`], so a slice-1 keychain
/// item is retired now rather than at the first start; for a user install (`up` runs as the
/// person) no slice-1 item can exist, as in user mode. A re-run finds the key an earlier run
/// made, so the offer names the same key.
///
/// # Errors
/// As [`load_or_create`]: an exposed folder or key file, a key of the wrong length, or a
/// failed durable write.
pub fn ensure_join_key(folder: &Path) -> io::Result<PublicKey> {
    let (_, public) = if Uid::effective().is_root() {
        load_or_create(folder)?
    } else {
        load_or_create_with(folder, || Legacy::Absent)?
    };
    Ok(public)
}

/// The files a pending join's key folder may hold: the key, and the rotation log and retry
/// marker [`load_or_create`] may write beside it. The marker moves with the key, so the first
/// start still retries a slice-1 retirement that failed during the join.
const JOIN_FILES: [&str; 3] = [KEY_FILE, LEGACY_PENDING, ROTATION_LOG];

/// Move a pending join's key from `join` into the state directory `state`, where the Mac node
/// reads it, before the infraternal agent first starts (#801 L1; see the module docs).
///
/// Refuses, and repairs nothing, unless:
/// - `join` is a real folder of the caller with mode `0700` that holds the key and at most
///   the rotation log and retry marker, each a regular `0600` file of the caller with one link;
/// - the key's public half is `expected`, the key the accepted roster record names;
/// - `state` (made `0700` when missing) is the caller's private folder and holds no key and
///   no public state, so a key is never put beside state another enrolment left;
/// - this Mac has its machine ID, and `state` holds no other Mac's record: the folder is bound
///   to this Mac (`macos_machine::bind`) before the key goes in, as a first start would bind
///   it, since that start refuses a key in a folder with no record as copied state (#221).
///
/// Each file is linked into `state` without replacing anything and then unlinked from
/// `join`, the key last, so a crash leaves the key in one of the two folders. `join` is
/// removed once empty. A refusal of the join folder or its key leaves both folders unchanged.
///
/// `moved` is set just before the key is linked into `state`, and never cleared here: from
/// then on the key may be out of `join` whatever this returns, since the syncs and the removal
/// of `join` that follow can still fail (#876). A caller that sees it set must give the key
/// back with [`return_join_key`] before anything removes `state`.
///
/// # Errors
/// One of the refusals above (`PermissionDenied`, `AlreadyExists` or `NotFound`), or a
/// filesystem error.
pub fn adopt_join_key(
    join: &Path,
    state: &Path,
    expected: [u8; 32],
    moved: &AtomicBool,
) -> io::Result<()> {
    adopt_join_key_on(
        join,
        state,
        expected,
        crate::macos_machine::fingerprint(),
        moved,
    )
}

/// [`adopt_join_key`] with this Mac's machine ID given; tests pass their own.
pub(crate) fn adopt_join_key_on(
    join: &Path,
    state: &Path,
    expected: [u8; 32],
    machine: Option<[u8; 32]>,
    moved: &AtomicBool,
) -> io::Result<()> {
    let refused = |what: &'static str| io::Error::new(io::ErrorKind::PermissionDenied, what);
    check_directory(join).map_err(|_| refused("the join key folder is not private"))?;
    let mut present = Vec::new();
    for entry in fs::read_dir(join)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = JOIN_FILES
            .iter()
            .find(|known| name.to_str() == Some(**known))
        else {
            return Err(refused("the join key folder holds more than its key"));
        };
        let metadata = fs::symlink_metadata(entry.path())?;
        if !owned_private_file(&metadata) || metadata.nlink() != 1 {
            return Err(refused("a join key file is not as the key writer left it"));
        }
        present.push(*name);
    }
    let key = read_key(&join.join(KEY_FILE))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the join holds no key"))?;
    if identity(&key).1.0 != expected {
        return Err(refused("the join key is not the key the roster names"));
    }
    match fs::DirBuilder::new().mode(0o700).create(state) {
        Ok(()) => {
            if let Some(parent) = state.parent() {
                File::open(parent)?.sync_all()?;
            }
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    check_directory(state).map_err(|_| refused("the mesh state folder is not private"))?;
    for used in [KEY_FILE, crate::macos_node::PUBLIC_STATE] {
        if fs::symlink_metadata(state.join(used)).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "the mesh state folder already holds a key or state",
            ));
        }
    }
    crate::macos_machine::bind(state, machine)?;
    // The key last: until it moves, the join still holds a complete key.
    present.sort_by_key(|name| *name == KEY_FILE);
    // The key counts as moved from its link into the state folder on: from then a failure
    // (even the unlink of its join name) leaves a key the caller must give back.
    for name in present {
        if name == KEY_FILE {
            moved.store(true, Ordering::SeqCst);
        }
        let (from, to) = (join.join(name), state.join(name));
        link_file(&from, &to)?;
        #[cfg(test)]
        if name == KEY_FILE {
            seams::adopt_fails_at(seams::AdoptStep::KeyUnlink)?;
        }
        fs::remove_file(&from)?;
    }
    #[cfg(test)]
    seams::adopt_fails_at(seams::AdoptStep::StateSync)?;
    File::open(state)?.sync_all()?;
    #[cfg(test)]
    seams::adopt_fails_at(seams::AdoptStep::JoinSync)?;
    File::open(join)?.sync_all()?;
    #[cfg(test)]
    seams::adopt_fails_at(seams::AdoptStep::RemoveJoin)?;
    fs::remove_dir(join)?;
    #[cfg(test)]
    seams::adopt_fails_at(seams::AdoptStep::ParentSync)?;
    if let Some(parent) = join.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Take back [`adopt_join_key`] after the first start failed, before the installer's rollback
/// removes `state`: the key (and its rotation files) go back into `join`, made `0700` when
/// missing, so the next `up` offers the same key. Only the files [`adopt_join_key`] moves are
/// moved; anything the failed start wrote stays for the rollback. A state folder left with
/// nothing but this Mac's machine record is removed, since [`adopt_join_key`] may have made it
/// and a system install's rollback removes only an empty base folder. Nothing is replaced: a `join` that already holds a key
/// is refused, unless its file is the very file `state` names (an adoption stopped between the
/// link and the unlink): that key is back already, and only its state name is removed.
///
/// `Ok` means the key in `join` is the key whose public half is `expected` (the one the
/// accepted roster record names, which [`adopt_join_key`] moved), and `join` is synced; the
/// caller may then let the rollback remove `state`. A key it cannot give back is an error,
/// never `Ok`: a failed look into `state` is that error, never read as "nothing there", and a
/// file at the key's place in `join` that is not that key is refused (#876).
///
/// # Errors
/// A folder is not private, a file in `state` could not be looked at, `join` already holds a
/// key, the key is in neither folder (`NotFound`), the key in `join` is not `expected`
/// (`InvalidData`), or a filesystem error. An error leaves `state` in place, but not as it
/// was: files moved before the error (a key that turned out not to be `expected` among them)
/// stay in `join`.
pub fn return_join_key(state: &Path, join: &Path, expected: [u8; 32]) -> io::Result<()> {
    check_directory(state)?;
    match fs::DirBuilder::new().mode(0o700).create(join) {
        Ok(()) => {
            if let Some(parent) = join.parent() {
                File::open(parent)?.sync_all()?;
            }
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    check_directory(join)?;
    // Only "nothing there" leaves a file out: any other failure to look stops the give-back,
    // since the key could be the file that was not seen.
    let mut present = Vec::new();
    for name in JOIN_FILES {
        #[cfg(test)]
        let looked =
            seams::state_look_fails().and_then(|()| fs::symlink_metadata(state.join(name)));
        #[cfg(not(test))]
        let looked = fs::symlink_metadata(state.join(name));
        match looked {
            Ok(here) => present.push((name, here)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    // The key first: a crash then leaves it in the join, where the next run looks.
    present.sort_by_key(|(name, _)| *name != KEY_FILE);
    // An adoption that failed between a file's link into `state` and the unlink of its join
    // name leaves both folders naming that one file: it is back already, and only its state
    // name goes, once the key is proven below. A different file in the way is still refused.
    let mut doubled = Vec::new();
    for (name, here) in present {
        let (from, to) = (state.join(name), join.join(name));
        let there = match fs::symlink_metadata(&to) {
            Ok(there) => Some(there),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        if there.is_some_and(|there| same_file(&here, &there) && owned_private_file(&there)) {
            doubled.push(from);
        } else {
            move_file(&from, &to)?;
        }
    }
    File::open(join)?.sync_all()?;
    // Ok promises the key is back: a state folder that held none (the failed start removed
    // it) has nothing to give back, and a key file in the join that is not the one the roster
    // names was never this join's. Either is an error. What moved above stays moved (a wrong
    // key from `state` is then in the join); the state folder, with what did not move and any
    // name of a file the join also names, is not removed.
    let Some(back) = read_key(&join.join(KEY_FILE))? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the mesh state folder held no key to give back",
        ));
    };
    if identity(&back).1.0 != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the key in the join is not the key the roster names",
        ));
    }
    if !doubled.is_empty() {
        for name in &doubled {
            fs::remove_file(name)?;
        }
        File::open(state)?.sync_all()?;
    }
    // The machine record alone is what `adopt_join_key` wrote; it goes with the folder.
    let mut left = fs::read_dir(state)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    left.retain(|name| name.to_str() != Some(crate::macos_machine::MACHINE_FILE));
    if left.is_empty() {
        match fs::remove_file(state.join(crate::macos_machine::MACHINE_FILE)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    match fs::remove_dir(state) {
        Ok(()) => match state.parent() {
            Some(parent) => File::open(parent)?.sync_all(),
            None => Ok(()),
        },
        Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => {
            File::open(state)?.sync_all()
        }
        Err(error) => Err(error),
    }
}

/// Test seams for the steps no real folder fails on demand (#876): a step of
/// [`adopt_join_key_on`] after the key moved, and the look into the state folder that
/// [`return_join_key`] makes. Each fails as a filesystem error would.
#[cfg(test)]
pub(crate) mod seams {
    use std::{cell::Cell, io};

    /// A step of [`super::adopt_join_key_on`] after the key moved into the state folder.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum AdoptStep {
        /// Between the key's link into the state folder and the unlink of its join name:
        /// both folders then name the same file.
        KeyUnlink,
        /// The sync of the state folder.
        StateSync,
        /// The sync of the emptied join folder.
        JoinSync,
        /// The removal of the emptied join folder.
        RemoveJoin,
        /// The sync of the join folder's parent.
        ParentSync,
    }

    thread_local! {
        /// The step at which this thread's next adoptions fail, if any.
        static ADOPT_FAILS_AT: Cell<Option<AdoptStep>> = const { Cell::new(None) };
        /// Whether this thread's looks into the state folder fail.
        static STATE_LOOK_FAILS: Cell<bool> = const { Cell::new(false) };
    }

    /// Make this thread's adoptions fail at `step` (or at no step, with `None`).
    pub(crate) fn fail_adopt_at(step: Option<AdoptStep>) {
        ADOPT_FAILS_AT.with(|cell| cell.set(step));
    }

    /// Make this thread's looks into the state folder fail, or work again.
    pub(crate) fn fail_state_looks(fail: bool) {
        STATE_LOOK_FAILS.with(|cell| cell.set(fail));
    }

    /// An error when this thread's adoptions fail at `step`.
    pub(super) fn adopt_fails_at(step: AdoptStep) -> io::Result<()> {
        if ADOPT_FAILS_AT.with(Cell::get) == Some(step) {
            return Err(io::Error::other("the test stopped the adoption here"));
        }
        Ok(())
    }

    /// An error when this thread's looks into the state folder fail.
    pub(super) fn state_look_fails() -> io::Result<()> {
        if STATE_LOOK_FAILS.with(Cell::get) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the test stopped the look here",
            ));
        }
        Ok(())
    }
}

/// Move one private file between two folders on the same volume without replacing anything:
/// link it at `to` (which fails when `to` exists), then unlink `from`.
fn move_file(from: &Path, to: &Path) -> io::Result<()> {
    link_file(from, to)?;
    fs::remove_file(from)
}

/// The first half of [`move_file`]: link the private file `from` at `to` too, which fails
/// when `to` exists. Until `from` is unlinked, both names are the same file.
fn link_file(from: &Path, to: &Path) -> io::Result<()> {
    if !owned_private_file(&fs::symlink_metadata(from)?) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    fs::hard_link(from, to)
}

/// Whether two looked-at names are one file: the same inode on the same volume.
fn same_file(one: &fs::Metadata, other: &fs::Metadata) -> bool {
    one.dev() == other.dev() && one.ino() == other.ino()
}

/// The testable body of [`load_or_create`]; `retire_legacy` deletes the slice-1 item.
///
/// The keychain is consulted when no key file exists (a first start, or after
/// a rotation) and on every start while an earlier deletion is pending.
fn load_or_create_with(
    state: &Path,
    retire_legacy: impl FnOnce() -> Legacy,
) -> io::Result<(StaticSecret, PublicKey)> {
    check_directory(state)?;
    let path = state.join(KEY_FILE);
    let pending = state.join(LEGACY_PENDING);
    if let Some(bytes) = read_key(&path)? {
        if marker_present(&pending)? {
            // The key on disk was generated fresh when the deletion first failed,
            // so a retry only removes the old item; nothing rotates again.
            match retire_legacy() {
                Legacy::Pending => tracing::warn!(
                    "The slice-1 Mesh keychain item still could not be checked or deleted; retrying on the next start"
                ),
                outcome => {
                    clear_marker(state, &pending)?;
                    tracing::warn!(
                        deleted = outcome == Legacy::Retired,
                        "Finished retiring the slice-1 Mesh keychain item"
                    );
                }
            }
        }
        return Ok(identity(&bytes));
    }
    match retire_legacy() {
        Legacy::Absent => clear_marker(state, &pending)?,
        Legacy::Retired => {
            clear_marker(state, &pending)?;
            record_rotation(&state.join(ROTATION_LOG), RotationReason::LegacyKeyRetired)?;
            tracing::warn!(
                "Retired the slice-1 keychain WireGuard key; starting with a new key for coordinator registration"
            );
        }
        Legacy::Pending => {
            // The marker is written before the new key, so a crash in between still retries.
            set_marker(state, &pending)?;
            record_rotation(
                &state.join(ROTATION_LOG),
                RotationReason::LegacyKeyUnconfirmed,
            )?;
            tracing::warn!(
                "The slice-1 Mesh keychain item could not be checked or deleted; starting with a new key and retrying on the next start"
            );
        }
    }
    let fresh = generate()?;
    publish(state, &fresh)?;
    // Another start may have published first; the file on disk is authoritative.
    let bytes = read_key(&path)?.ok_or(io::ErrorKind::NotFound)?;
    Ok(identity(&bytes))
}

/// Whether the pending-retirement marker exists; a marker that is not ours is refused.
fn marker_present(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if owned_private_file(&metadata) => Ok(true),
        Ok(_) => Err(io::ErrorKind::PermissionDenied.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Durably record that the slice-1 item must be retried.
fn set_marker(state: &Path, path: &Path) -> io::Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)?;
    if !owned_private_file(&file.metadata()?) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    file.sync_all()?;
    File::open(state)?.sync_all()
}

fn clear_marker(state: &Path, path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => File::open(state)?.sync_all(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn owned_private_file(metadata: &fs::Metadata) -> bool {
    metadata.is_file()
        && metadata.uid() == Uid::effective().as_raw()
        && metadata.mode() & 0o777 == 0o600
}

/// The state directory must be a real directory owned by us and closed to everyone else.
fn check_directory(state: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(state)?;
    if !metadata.is_dir()
        || metadata.uid() != Uid::effective().as_raw()
        || metadata.mode() & 0o777 != 0o700
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

/// Read the key without following links; refuse a file anyone else could have touched.
fn read_key(path: &Path) -> io::Result<Option<Zeroizing<[u8; KEY_LENGTH]>>> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != Uid::effective().as_raw()
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if metadata.len() != KEY_LENGTH as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Stored Mesh key is invalid.",
        ));
    }
    let mut bytes = Zeroizing::new([0_u8; KEY_LENGTH]);
    file.read_exact(&mut *bytes)?;
    Ok(Some(bytes))
}

/// Publish a new key with no-replace semantics so concurrent starts agree on one key.
fn publish(state: &Path, bytes: &[u8; KEY_LENGTH]) -> io::Result<()> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let pending = state.join(format!(".{KEY_FILE}.{}.{nonce}.new", std::process::id()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&pending)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        match fs::hard_link(&pending, state.join(KEY_FILE)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        File::open(state)?.sync_all()
    })();
    let _ = fs::remove_file(&pending);
    result
}

/// Generate a private `WireGuard` key with the system random source.
fn generate() -> io::Result<Zeroizing<[u8; KEY_LENGTH]>> {
    let mut bytes = Zeroizing::new([0_u8; KEY_LENGTH]);
    SystemRandom::new()
        .fill(&mut *bytes)
        .map_err(|_| io::Error::other("System random generator unavailable."))?;
    Ok(bytes)
}

fn identity(bytes: &[u8; KEY_LENGTH]) -> (StaticSecret, PublicKey) {
    // `StaticSecret::from` takes the array by value, so one temporary copy is
    // unavoidable with this API; the secret itself zeroizes on drop.
    let secret = StaticSecret::from(*bytes);
    let public = X25519PublicKey::from(&secret);
    (secret, PublicKey(*public.as_bytes()))
}

/// Append one root-only line saying the coordinator must learn a new key; never key material.
fn record_rotation(path: &Path, reason: RotationReason) -> io::Result<()> {
    let uid = Uid::effective().as_raw();
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.is_file() && metadata.uid() == uid && metadata.mode() & 0o777 == 0o600 => {}
        Ok(_) => return Err(io::ErrorKind::PermissionDenied.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != uid || metadata.mode() & 0o777 != 0o600 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let unix_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    writeln!(
        file,
        "unix_time={unix_time} event=mesh_key_rotation reason={} action=register_with_coordinator",
        reason.as_str()
    )?;
    file.sync_data()
}

/// One-time retirement of the slice-1 keychain item; its key is never read.
mod legacy {
    use super::Legacy;
    use security_framework::{
        item::{ItemClass, ItemSearchOptions},
        os::macos::keychain::SecKeychain,
    };

    const SYSTEM_KEYCHAIN: &str = "/Library/Keychains/System.keychain";
    /// The service name slice-1 builds gave the item. It is deliberately NOT moved to the
    /// `kayg.infraternal` names (#580): the item is only ever deleted, and the name to delete is
    /// the one that was written. The mesh key itself is a file in the state directory and never
    /// depended on any identifier, so renaming launchd labels keeps it.
    pub(super) const SERVICE: &str = "org.infraternal.mesh";
    pub(super) const ACCOUNT: &str = "wireguard-private-key";
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

    /// Delete the slice-1 item from the System keychain.
    pub(super) fn retire() -> Legacy {
        retire_from(std::path::Path::new(SYSTEM_KEYCHAIN))
    }

    /// Delete the slice-1 item from the keychain file at `path`.
    ///
    /// `Absent` needs proof: either no keychain file exists, or a file that is
    /// really a keychain answers "no such item". Security also answers "no
    /// such item" for a damaged file, so the file's signature is checked
    /// first. Every failure (an unreadable or unrecognised file, no
    /// user-interaction guard, the keychain will not open, the deletion is
    /// refused) is `Pending` and logged, so the caller retries.
    pub(super) fn retire_from(path: &std::path::Path) -> Legacy {
        match keychain_signature(path) {
            Ok(None) => return Legacy::Absent,
            Ok(Some(signature)) if signature == *b"kych" => {}
            Ok(Some(_)) => {
                tracing::warn!(
                    "The System keychain is not readable as a keychain; the slice-1 Mesh item was not checked"
                );
                return Legacy::Pending;
            }
            Err(error) => {
                tracing::warn!(%error, "The System keychain could not be read; the slice-1 Mesh item was not checked");
                return Legacy::Pending;
            }
        }
        let _no_interaction = match SecKeychain::disable_user_interaction() {
            Ok(guard) => guard,
            Err(error) => {
                tracing::warn!(
                    code = error.code(),
                    "Keychain user interaction could not be disabled; the slice-1 Mesh item was not checked"
                );
                return Legacy::Pending;
            }
        };
        let mut keychain = match SecKeychain::open(path) {
            Ok(keychain) => keychain,
            Err(error) => {
                tracing::warn!(
                    code = error.code(),
                    "The System keychain could not be opened; the slice-1 Mesh item was not checked"
                );
                return Legacy::Pending;
            }
        };
        // The System keychain may be locked on this host (lock-on-sleep); a
        // null-password unlock uses the system key.
        let _ = keychain.unlock(None);
        match delete_item(&keychain) {
            Ok(true) => Legacy::Retired,
            Ok(false) => Legacy::Absent,
            Err(code) => {
                tracing::warn!(code, "The slice-1 Mesh keychain item could not be deleted");
                Legacy::Pending
            }
        }
    }

    /// The first four bytes of the keychain file, or `None` when there is no file.
    fn keychain_signature(path: &std::path::Path) -> std::io::Result<Option<[u8; 4]>> {
        use std::io::Read as _;
        let mut file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut signature = [0_u8; 4];
        file.read_exact(&mut signature)?;
        Ok(Some(signature))
    }

    /// Delete exactly the Mesh item from `keychain`; `true` when one existed.
    pub(super) fn delete_item(keychain: &SecKeychain) -> Result<bool, i32> {
        let mut options = ItemSearchOptions::new();
        options
            .keychains(std::slice::from_ref(keychain))
            .class(ItemClass::generic_password())
            .service(SERVICE)
            .account(ACCOUNT);
        match options.delete() {
            Ok(()) => Ok(true),
            Err(error) if error.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(false),
            Err(error) => Err(error.code()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]
    use super::{
        KEY_FILE, LEGACY_PENDING, Legacy, ROTATION_LOG, RotationReason, legacy,
        load_or_create_with, retire_key,
    };
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        path::PathBuf,
    };
    struct TestDirectory(PathBuf);
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn state() -> TestDirectory {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "infraternal-mesh-key-{}-{nonce}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create state directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("restrict state");
        TestDirectory(path)
    }

    fn never() -> Legacy {
        panic!("the keychain must not be consulted once a key file exists")
    }

    #[test]
    fn first_start_creates_a_root_only_key_file_and_later_starts_reuse_it() {
        let state = state();
        let (_, first) = load_or_create_with(&state.0, || Legacy::Absent).expect("create key");
        let path = state.0.join(KEY_FILE);
        let metadata = fs::metadata(&path).expect("key file");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(metadata.len(), 32);
        let (_, second) = load_or_create_with(&state.0, never).expect("reuse key");
        assert_eq!(first, second);
        assert!(
            fs::read_dir(&state.0)
                .expect("list state")
                .all(|entry| !entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".new")),
            "no temporary key file is left behind"
        );
    }

    /// The orchestrator's decision on #265: a slice-1 key is compromised and is never reused.
    #[test]
    fn a_slice_one_keychain_key_is_retired_and_a_fresh_key_is_generated() {
        let state = state();
        let mut retired = 0;
        let (_, public) = load_or_create_with(&state.0, || {
            retired += 1;
            Legacy::Retired
        })
        .expect("new key");
        assert_eq!(retired, 1, "the slice-1 item is retired once");
        let log = fs::read_to_string(state.0.join(ROTATION_LOG)).expect("rotation log");
        assert_eq!(log.lines().count(), 1);
        assert!(log.contains("event=mesh_key_rotation"));
        assert!(log.contains("reason=legacy_keychain_key_retired"));
        assert!(log.contains("action=register_with_coordinator"));
        let hex = public.0.iter().fold(String::new(), |mut hex, byte| {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
            hex
        });
        assert!(!log.contains(&hex), "the log carries no key material");
        assert_eq!(
            fs::metadata(state.0.join(ROTATION_LOG))
                .expect("log metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // The fresh key is the one kept; later starts neither retire nor rotate again.
        let (_, again) = load_or_create_with(&state.0, never).expect("reuse fresh key");
        assert_eq!(public, again);
        assert_eq!(
            fs::read_to_string(state.0.join(ROTATION_LOG))
                .expect("rotation log")
                .lines()
                .count(),
            1
        );
    }

    #[test]
    fn a_node_without_a_slice_one_item_records_no_rotation() {
        let state = state();
        load_or_create_with(&state.0, || Legacy::Absent).expect("create key");
        assert!(!state.0.join(ROTATION_LOG).exists());
    }

    #[test]
    fn retiring_deletes_exactly_the_mesh_item_without_reading_it() {
        use security_framework::os::macos::keychain::CreateOptions;
        const PASSWORD: &str = "j80d-test-only-keychain-password";
        let state = state();
        let mut keychain = CreateOptions::new()
            .password(PASSWORD)
            .create(state.0.join("retire-test.keychain"))
            .expect("create temporary file keychain");
        keychain
            .unlock(Some(PASSWORD))
            .expect("unlock temporary keychain");
        keychain
            .add_generic_password(legacy::SERVICE, legacy::ACCOUNT, &[7_u8; 32])
            .expect("add slice-1 item");
        keychain
            .add_generic_password("org.infraternal.mesh.unrelated-test", "keep-me", b"keep")
            .expect("add unrelated item");

        assert_eq!(legacy::delete_item(&keychain), Ok(true));
        assert_eq!(
            keychain
                .find_generic_password(legacy::SERVICE, legacy::ACCOUNT)
                .map(|_| ())
                .expect_err("the slice-1 item is gone")
                .code(),
            -25300
        );
        let (kept, _) = keychain
            .find_generic_password("org.infraternal.mesh.unrelated-test", "keep-me")
            .expect("the unrelated item stays");
        assert_eq!(kept.as_ref(), b"keep");
        assert_eq!(
            legacy::delete_item(&keychain),
            Ok(false),
            "a second retire finds nothing"
        );

        // The whole path a start takes, against a real keychain file.
        keychain
            .add_generic_password(legacy::SERVICE, legacy::ACCOUNT, &[7_u8; 32])
            .expect("add slice-1 item again");
        let file = fs::read_dir(&state.0)
            .expect("list state")
            .map(|entry| entry.expect("entry").path())
            .find(|path| path.to_string_lossy().contains("retire-test.keychain"))
            .expect("keychain file");
        assert_eq!(legacy::retire_from(&file), Legacy::Retired);
        assert_eq!(legacy::retire_from(&file), Legacy::Absent);
    }

    #[test]
    fn an_exposed_state_directory_or_key_file_is_refused() {
        let state = state();
        fs::set_permissions(&state.0, fs::Permissions::from_mode(0o755)).expect("open state");
        assert!(load_or_create_with(&state.0, || Legacy::Absent).is_err());
        fs::set_permissions(&state.0, fs::Permissions::from_mode(0o700)).expect("close state");

        load_or_create_with(&state.0, || Legacy::Absent).expect("create key");
        let path = state.0.join(KEY_FILE);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("expose key");
        assert_eq!(
            load_or_create_with(&state.0, never)
                .map(|_| ())
                .expect_err("a readable key file is refused")
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn a_linked_or_truncated_key_file_is_refused() {
        let state = state();
        let elsewhere = state.0.join("elsewhere");
        fs::write(&elsewhere, [1_u8; 32]).expect("write target");
        fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o600)).expect("mode");
        symlink(&elsewhere, state.0.join(KEY_FILE)).expect("link key");
        assert!(load_or_create_with(&state.0, never).is_err());

        fs::remove_file(state.0.join(KEY_FILE)).expect("remove link");
        fs::write(state.0.join(KEY_FILE), [1_u8; 31]).expect("short key");
        fs::set_permissions(state.0.join(KEY_FILE), fs::Permissions::from_mode(0o600))
            .expect("mode");
        assert_eq!(
            load_or_create_with(&state.0, never)
                .map(|_| ())
                .expect_err("a short key is refused")
                .kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn removing_the_key_makes_the_next_start_generate_a_new_one() {
        let state = state();
        let (_, first) = load_or_create_with(&state.0, || Legacy::Absent).expect("create key");
        retire_key(&state.0, RotationReason::EnrolmentChanged).expect("remove key");
        retire_key(&state.0, RotationReason::EnrolmentChanged)
            .expect("removing an absent key succeeds");
        assert_eq!(
            reasons(&state),
            ["enrolment_changed"],
            "only a real removal is logged"
        );
        let (_, second) = load_or_create_with(&state.0, || Legacy::Absent).expect("new key");
        assert_ne!(first, second);
    }

    fn reasons(state: &TestDirectory) -> Vec<String> {
        fs::read_to_string(state.0.join(ROTATION_LOG))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| {
                line.split(' ')
                    .find_map(|field| field.strip_prefix("reason="))
            })
            .map(str::to_owned)
            .collect()
    }

    /// J162 F5: a keychain that cannot be checked is never taken as "no item".
    #[test]
    fn an_unchecked_keychain_rotates_and_is_retried_until_it_answers() {
        let state = state();
        let (_, public) = load_or_create_with(&state.0, || Legacy::Pending).expect("new key");
        assert_eq!(reasons(&state), ["legacy_keychain_unconfirmed"]);
        let marker = state.0.join(LEGACY_PENDING);
        assert_eq!(
            fs::metadata(&marker).expect("marker").permissions().mode() & 0o777,
            0o600
        );

        // Still unreachable: retried, the key is kept and nothing rotates again.
        let mut calls = 0;
        let (_, again) = load_or_create_with(&state.0, || {
            calls += 1;
            Legacy::Pending
        })
        .expect("reuse key");
        assert_eq!((calls, again), (1, public));
        assert!(marker.exists());

        // The keychain answers: the item is deleted, the marker goes, the key stays.
        let (_, after) = load_or_create_with(&state.0, || Legacy::Retired).expect("retry");
        assert_eq!(after, public);
        assert!(!marker.exists());
        assert_eq!(reasons(&state), ["legacy_keychain_unconfirmed"]);
        // Done: later starts do not consult the keychain.
        load_or_create_with(&state.0, never).expect("no more retries");
    }

    #[test]
    fn a_pending_retirement_ends_when_the_keychain_reports_no_item() {
        let state = state();
        load_or_create_with(&state.0, || Legacy::Pending).expect("new key");
        load_or_create_with(&state.0, || Legacy::Absent).expect("retry");
        assert!(!state.0.join(LEGACY_PENDING).exists());
        load_or_create_with(&state.0, never).expect("no more retries");
    }

    /// Security answers "no such item" for a damaged file; that must not read as `Absent`.
    #[test]
    fn a_keychain_that_cannot_be_read_is_pending_not_absent() {
        let state = state();
        let path = state.0.join("damaged.keychain");
        fs::write(&path, b"not a keychain").expect("write damaged keychain");
        assert_eq!(legacy::retire_from(&path), Legacy::Pending);
        fs::write(&path, b"").expect("truncate keychain");
        assert_eq!(legacy::retire_from(&path), Legacy::Pending);
        assert_eq!(
            legacy::retire_from(&state.0.join("no-such.keychain")),
            Legacy::Absent,
            "without a keychain file no slice-1 item can exist"
        );
    }
}

/// The join key's moves between a pending join and the node's state folder.
#[cfg(test)]
#[path = "macos_key_join_tests.rs"]
mod join_tests;
