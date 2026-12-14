//! The pending join folder held open while `up` clears it (#801 L1).
//!
//! Every clear of the pending join removes only what it proved is its own. So the folder is
//! opened once, without following a link, inside the folder it is in, itself opened without
//! following a link and checked to be root's (or, in tests, the running account's) with no
//! write bit for group or others. Every look and every removal after that goes through that
//! open folder (`openat`, `fstatat`, `unlinkat`), never through its path again, and each
//! removal first checks that the entry at the name is still the file the proof was about
//! (its device and inode, [`FileId`]).
//!
//! That check and the removal after it are two calls, not one: nothing here is an atomic
//! "remove if still this file". What makes the gap safe is who can write in between:
//! - the pending join is root's with no group or other bits ([`JoinDir::open`] refuses any
//!   other), and the folders above it are root's and not writable by others (the install
//!   makes `/var/lib/infraternal` so; the parent is checked here), so no other account can
//!   rename, replace or add anything on the way;
//! - every clear runs under the join lock (`lock_join`), so no other `up` changes it at the
//!   same time.
//!
//! A few reads still go by path, under the same lock and ancestry: the settle marker's proof
//! (`proven_settle_marker`), whose result is bound to the [`FileId`] it read, so a removal
//! never takes another file than the one proven; the key file the agent reads
//! (`stored_installation`); and the mesh crate's retirement (`Node::start_over`), which takes
//! the mesh folder's path.
//!
//! Three rules hold for everything here:
//! - a marker is removed only as a file, with `unlinkat` without `AT_REMOVEDIR`, which can
//!   never remove a folder;
//! - a link is never followed: a link at a name is unlinked itself, and a folder is emptied
//!   through its own open handle, so nothing outside the pending join is reached;
//! - only names `up` and the infraternal agent write are removed, and only when what is there
//!   is the kind of entry the agent writes there ([`IDENTITY_ENTRIES`]): a file at a file's
//!   name, a link at the roster pointer's, a folder at a folder's, and a half-written copy
//!   only under the exact name the agent gives it. Anything else stays where it is, a folder
//!   at a file's name with everything in it, and the caller names it ([`super::left_lines`]).
//!
//! The agent's own folders (mesh, the roster store and its sets) go whole, as the agent
//! clears them itself; `up` lists nothing inside them. That holds only under these
//! invariants ([`remove_tree`]):
//! - the folder is recognized by its exact name and by its kind, a folder as `fstatat`
//!   without following a link sees it: a link at that name is never a folder here;
//! - inside it, nothing is followed: every entry is looked at without following a link, a
//!   link is unlinked itself (never its target), and a folder is opened with `O_NOFOLLOW`
//!   and emptied through its own handle;
//! - the removal stays on the device it started on: a folder on another device (something
//!   mounted inside) stops the clear with an error. A start-over checks every one of these
//!   folders, all the way down, before it removes anything at all
//!   ([`JoinDir::check_agent_folders`], before the mesh crate's retirement too), and
//!   [`remove_tree`] checks again as it goes. A link at the identity's name, anywhere inside
//!   these folders, or at a name the agent keeps a file or a folder under in the identity
//!   refuses that check too, and so does one of those files on another device (a file
//!   mounted over it), a key or the anchor that is not a plain file, and anything directly
//!   in the mesh folder that is not a plain file, as the mesh crate, the roster store and the
//!   agent open, write and remove them by path ([`check_entry`]).
//!   [`remove_tree`] still never follows a link, for one made after the check. Recovery, the
//!   offer, the settle and its undo check the same
//!   where the identity is at that moment ([`check_identity_at`]) before they reset the mesh
//!   folder or take back the pin, and the agent's own undo of the pin refuses a mounted
//!   folder too (`host_roster::unpin_link_join`).
//!
//! A hard link to a file elsewhere loses only this name; the file itself stays.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use rustix::fs::{AtFlags, FileType, Mode, OFlags};

use infraternal_agent::browser_peers::{EntryKind, IDENTITY_ENTRIES};

use super::{Cleared, IDENTITY_FOLDER, MarkerProof, RETIRED_PREFIX, SETTLING};

/// Which file a check was about: its device and inode numbers. A removal compares the entry
/// at the name with the one it was given, and refuses another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileId {
    /// The device the file is on.
    dev: u64,
    /// The file's inode number on that device.
    ino: u64,
}

impl FileId {
    /// The file `metadata` describes, read through an open handle.
    pub(crate) fn of(metadata: &std::fs::Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    }

    /// The file `stat` describes.
    #[allow(
        clippy::unnecessary_cast,
        clippy::cast_sign_loss,
        reason = "the stat field widths differ between the supported targets: macOS dev_t is i32, and std's MetadataExt::dev widens it the same way"
    )]
    fn of_stat(stat: &rustix::fs::Stat) -> Self {
        Self {
            dev: stat.st_dev as u64,
            ino: stat.st_ino as u64,
        }
    }
}

/// The pending join folder, open (see the module docs), with the folder it is in, so the
/// folder itself can be removed through that one too.
pub(super) struct JoinDir {
    /// The folder the pending join is in (`/var/lib/infraternal`).
    parent: File,
    /// The pending join's name in `parent`.
    name: OsString,
    /// The pending join folder.
    dir: File,
    /// Which folder `dir` is.
    id: FileId,
}

/// What [`JoinDir::unlink_file`] did with a name.
///
/// [`JoinDir::open_file`], [`JoinDir::unlink_file`] and this are built on macOS, where the
/// install journal and the settle marker leave the pending join through them, and in tests;
/// a Linux build has no caller, so they are not in it.
#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Unlinked {
    /// The file that was checked was there and is gone.
    Removed,
    /// Nothing was at the name.
    Absent,
    /// Something else is at the name (another file, a folder); it stays.
    Kept,
}

/// An identity folder in the pending join, as [`JoinDir::identity`] found it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Identity {
    /// Which folder it is.
    id: FileId,
    /// Whether it is shown to be an identity infraternal made: it holds a key file the agent
    /// can read, or a mesh folder.
    pub(super) proven: bool,
}

impl JoinDir {
    /// Open the pending join folder `join`, or `None` when there is none. The folder must be
    /// a folder (never a link) of this account's with no group or other permission bits, as
    /// `open_join_folder` makes it, in a folder (never a link either) of root's or this
    /// account's that neither group nor others can write; one that breaks a rule is
    /// refused, never fixed.
    ///
    /// # Errors
    /// Either folder breaks a rule, or a filesystem error.
    pub(super) fn open(join: &Path) -> io::Result<Option<Self>> {
        let (Some(parent_path), Some(name)) = (join.parent(), join.file_name()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the pending join folder has no name",
            ));
        };
        let parent = open_dir(rustix::fs::CWD, parent_path.as_os_str(), true)?;
        let held = parent.metadata()?;
        let owner = held.uid();
        if (owner != 0 && owner != nix::unistd::geteuid().as_raw()) || held.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "another account can change {}, the folder the pending join is in. Nothing was removed; report this before you run infraternal up again",
                    parent_path.display()
                ),
            ));
        }
        let dir = match open_dir(&parent, name, true) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let metadata = dir.metadata()?;
        if metadata.uid() != nix::unistd::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the pending join folder is not a private folder",
            ));
        }
        Ok(Some(Self {
            parent,
            name: name.to_owned(),
            id: FileId::of(&metadata),
            dir,
        }))
    }

    /// What is at `name` in the pending join now, not following a link, or `None`.
    ///
    /// # Errors
    /// A filesystem error.
    fn at(&self, name: &str) -> io::Result<Option<(FileId, FileType)>> {
        entry_at(&self.dir, OsStr::new(name))
    }

    /// The settle marker as a start-over finds it: [`MarkerProof::Proven`] with the file
    /// when something that isn't a folder is there (a start-over removes it whoever wrote
    /// it: the locked recovery already said this join starts over),
    /// [`MarkerProof::Unproven`] for a folder, which is never removed, and
    /// [`MarkerProof::Absent`] when there is none.
    ///
    /// # Errors
    /// A filesystem error.
    pub(super) fn marker_as_found(&self) -> io::Result<MarkerProof> {
        Ok(match self.at(SETTLING)? {
            None => MarkerProof::Absent,
            Some((_, FileType::Directory)) => MarkerProof::Unproven,
            Some((id, _)) => MarkerProof::Proven(id),
        })
    }

    /// Remove the settle marker when `marker` proved it and it is still that file, and
    /// say what is there afterwards: [`MarkerProof::Proven`] when it went,
    /// [`MarkerProof::Unproven`] when something stays at its name (a marker that wasn't
    /// proven, or one replaced since the proof), [`MarkerProof::Absent`] when nothing is there.
    /// The removal is `unlinkat` without `AT_REMOVEDIR`, so a folder is never removed.
    ///
    /// # Errors
    /// A filesystem error.
    pub(super) fn remove_marker(&self, marker: MarkerProof) -> io::Result<MarkerProof> {
        let found = self.at(SETTLING)?;
        Ok(match (marker, found) {
            (_, None) => MarkerProof::Absent,
            (MarkerProof::Proven(proven), Some((id, kind)))
                if id == proven && kind != FileType::Directory =>
            {
                rustix::fs::unlinkat(&self.dir, SETTLING, AtFlags::empty())?;
                MarkerProof::Proven(proven)
            }
            (_, Some(_)) => MarkerProof::Unproven,
        })
    }

    /// Open the regular file `name` in the pending join to read, through the held folder,
    /// without following a link and without blocking (so a FIFO at the name can't hang the
    /// clear), with which file it is: the read a removal by [`Self::unlink_file`] is then
    /// bound to. `None` when nothing is at the name. The caller checks the contents and the
    /// owner as its file's rules say. Shared by every pending-join file `up` removes after
    /// reading it (the Mac install journal among them).
    ///
    /// # Errors
    /// Something other than a regular file is at the name, or a filesystem error.
    #[cfg(any(target_os = "macos", test))]
    pub(super) fn open_file(&self, name: &str) -> io::Result<Option<(File, FileId)>> {
        let file = match rustix::fs::openat(
            &self.dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(file) => File::from(file),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{name} in the pending join folder is not a file"),
            ));
        }
        Ok(Some((file, FileId::of(&metadata))))
    }

    /// Remove the file `name` from the pending join when it is still the file `id` (read by
    /// [`Self::open_file`]), with `unlinkat` without `AT_REMOVEDIR` through the held folder,
    /// so a folder is never removed; anything else at the name stays.
    ///
    /// # Errors
    /// A filesystem error.
    #[cfg(any(target_os = "macos", test))]
    pub(super) fn unlink_file(&self, name: &str, id: FileId) -> io::Result<Unlinked> {
        Ok(match self.at(name)? {
            None => Unlinked::Absent,
            Some((found, kind)) if found == id && kind != FileType::Directory => {
                rustix::fs::unlinkat(&self.dir, name, AtFlags::empty())?;
                Unlinked::Removed
            }
            Some(_) => Unlinked::Kept,
        })
    }

    /// The identity folder in the pending join, or `None` when there is none; a file or
    /// anything else that is not a folder or a link at its name is never proven. A link there
    /// is refused (#801 L1), as recovery, the settle and its undo refuse it
    /// ([`check_identity_at`]): the key read that proves an identity goes by path, so through
    /// a link it would prove a folder outside the pending join, and a start-over must not go
    /// on to remove the settle marker beside it. `stored` says
    /// whether it holds a key file the infraternal agent can read: the caller asks
    /// `stored_installation`, which reads it by its path. The folder is looked up before and
    /// after, and must be the same folder both times.
    ///
    /// # Errors
    /// A link at the identity's name, the folder changed while it was checked, or a
    /// filesystem error.
    pub(super) fn identity(&self, stored: impl FnOnce() -> bool) -> io::Result<Option<Identity>> {
        let Some((id, kind)) = self.at(IDENTITY_FOLDER)? else {
            return Ok(None);
        };
        match kind {
            FileType::Directory => {}
            FileType::Symlink => return Err(linked(OsStr::new(IDENTITY_FOLDER))),
            // Not a folder, so no identity: it stays, and the clear names it.
            _ => return Ok(Some(Identity { id, proven: false })),
        }
        let identity = open_dir(&self.dir, OsStr::new(IDENTITY_FOLDER), true)?;
        let mesh = entry_at(&identity, OsStr::new("mesh"))?
            .is_some_and(|(_, kind)| kind == FileType::Directory);
        let proven = mesh || stored();
        same(&identity, id)?;
        if self.at(IDENTITY_FOLDER)?.map(|(now, _)| now) != Some(id) {
            return Err(changed());
        }
        Ok(Some(Identity { id, proven }))
    }

    /// Check, before anything is removed, the agent's folders a retirement of `identity`
    /// would remove whole (mesh, the roster store and its sets, every folder inside them):
    /// the identity folder and each of them must be on the pending join's device, and each
    /// must open without following a link. `up --start-over` calls this before the mesh
    /// crate's retirement, so a folder mounted from elsewhere stops the clear while the mesh
    /// key, the settle marker and everything else are still as they were, never halfway
    /// through. [`remove_tree`] checks the device again as it removes. An unproven identity
    /// is never removed, so there is nothing to check.
    ///
    /// # Errors
    /// A folder on another device, a link where a folder was, the identity folder is not the
    /// one that was checked, or a filesystem error.
    pub(super) fn check_agent_folders(&self, identity: Identity) -> io::Result<()> {
        if !identity.proven {
            return Ok(());
        }
        let folder = open_dir(&self.dir, OsStr::new(IDENTITY_FOLDER), true)?;
        same(&folder, identity.id)?;
        check_identity_folder(&self.dir, &folder)
    }

    /// Retire `identity` from the pending join: when it is proven ([`Self::identity`]),
    /// remove each entry the agent writes there ([`agent_entry`]), then the folder when
    /// nothing else is in it. Anything else stays inside it: other names, an entry of
    /// another kind than the agent writes at its name, and a name that only looks like a
    /// half-written copy. The agent's own folders (mesh, the roster store and its sets) go
    /// whole, as the agent and the mesh crate remove them. An unproven identity is left whole.
    ///
    /// # Errors
    /// The folder is not the one that was checked, or a filesystem error.
    pub(super) fn retire_identity(&self, identity: Identity) -> io::Result<()> {
        if !identity.proven {
            return Ok(());
        }
        let folder = open_dir(&self.dir, OsStr::new(IDENTITY_FOLDER), true)?;
        same(&folder, identity.id)?;
        for name in names(&folder)? {
            match entry_at(&folder, &name)? {
                Some((_, kind)) if agent_entry(&name, kind) => {
                    if kind == FileType::Directory {
                        remove_tree(&folder, &name)?;
                    } else {
                        rustix::fs::unlinkat(&folder, name.as_os_str(), AtFlags::empty())?;
                    }
                }
                _ => {}
            }
        }
        folder.sync_all()?;
        if names(&folder)?.is_empty() {
            rustix::fs::unlinkat(&self.dir, IDENTITY_FOLDER, AtFlags::REMOVEDIR)?;
        }
        Ok(())
    }

    /// Finish a clear: make it durable, then say what the pending join still holds, and
    /// remove the folder itself when that is nothing. Retired agent folders
    /// ([`RETIRED_PREFIX`]) are never deleted; anything else stays as it is.
    ///
    /// # Errors
    /// A filesystem error.
    pub(super) fn close(self) -> io::Result<Cleared> {
        self.dir.sync_all()?;
        let mut left = Cleared::Removed;
        for name in names(&self.dir)? {
            let retired = name.as_bytes().starts_with(RETIRED_PREFIX.as_bytes())
                && entry_at(&self.dir, &name)?.is_some_and(|(_, kind)| kind == FileType::Directory);
            if !retired {
                left = Cleared::KeptUnknown;
            } else if left == Cleared::Removed {
                left = Cleared::KeptRetired;
            }
        }
        if left == Cleared::Removed {
            if entry_at(&self.parent, &self.name)?.map(|(id, _)| id) != Some(self.id) {
                return Err(changed());
            }
            rustix::fs::unlinkat(&self.parent, self.name.as_os_str(), AtFlags::REMOVEDIR)?;
            self.parent.sync_all()?;
        }
        Ok(left)
    }
}

/// Whether the entry `name` of kind `kind` in an identity folder is the agent's: one of
/// [`IDENTITY_ENTRIES`], or a copy of one the agent was still writing when it stopped under
/// the exact name the agent gives that copy, and in both cases the kind of entry the agent
/// writes there ([`infraternal_agent::browser_peers::IdentityEntry::kind_of`]). A folder
/// where the agent writes a file, a file where it keeps a folder, and a name that only looks
/// like a copy (`key.personal.new`) are someone else's.
fn agent_entry(name: &OsStr, kind: FileType) -> bool {
    let found = match kind {
        FileType::RegularFile => EntryKind::File,
        FileType::Symlink => EntryKind::Link,
        FileType::Directory => EntryKind::Folder,
        _ => return false,
    };
    IDENTITY_ENTRIES
        .iter()
        .any(|entry| entry.kind_of(name.as_bytes()) == Some(found))
}

/// Open the folder `name` in `dir`, close-on-exec; with `no_link`, refuse a link at `name`.
///
/// # Errors
/// `name` is not a folder, is a link when `no_link`, or a filesystem error.
fn open_dir(dir: impl std::os::fd::AsFd, name: &OsStr, no_link: bool) -> io::Result<File> {
    let mut flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    if no_link {
        flags |= OFlags::NOFOLLOW;
    }
    Ok(File::from(rustix::fs::openat(
        dir,
        name,
        flags,
        Mode::empty(),
    )?))
}

/// What is at `name` in `dir`, not following a link, or `None`.
///
/// # Errors
/// A filesystem error.
fn entry_at(dir: &File, name: &OsStr) -> io::Result<Option<(FileId, FileType)>> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some((
            FileId::of_stat(&stat),
            FileType::from_raw_mode(stat.st_mode),
        ))),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Refuse `folder` unless it is the folder `id`.
///
/// # Errors
/// Another folder.
fn same(folder: &File, id: FileId) -> io::Result<()> {
    if FileId::of(&folder.metadata()?) == id {
        Ok(())
    } else {
        Err(changed())
    }
}

/// The error for an entry that was replaced after it was checked.
fn changed() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "the pending join folder changed while up was checking it. Nothing more was removed; report this before you run infraternal up again",
    )
}

/// The names in the folder `dir`, without `.` and `..`. Each call reads the folder from its
/// start, through its own open of it (`.`), so no read position is shared between calls.
///
/// # Errors
/// A filesystem error.
fn names(dir: &File) -> io::Result<Vec<OsString>> {
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::new(open_dir(dir, OsStr::new("."), true)?)? {
        let entry = entry?;
        let name = OsStr::from_bytes(entry.file_name().to_bytes());
        if name != "." && name != ".." {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

/// Remove the folder `name` in `dir` and everything in it, never following a link and never
/// leaving `dir`'s device (the module docs): it is opened without following one, refused when
/// it is on another device than `dir`, emptied through its own handle (a link or a file in it
/// is unlinked, a folder emptied the same way), then removed. [`JoinDir::check_agent_folders`]
/// checks the same before a start-over removes anything; this check stays for what changed
/// since.
///
/// # Errors
/// A folder on another device, or a filesystem error.
fn remove_tree(dir: &File, name: &OsStr) -> io::Result<()> {
    let folder = open_dir(dir, name, true)?;
    if device(&folder)? != device(dir)? {
        return Err(mounted(name));
    }
    for entry in names(&folder)? {
        match entry_at(&folder, &entry)? {
            None => {}
            Some((_, FileType::Directory)) => remove_tree(&folder, &entry)?,
            Some(_) => rustix::fs::unlinkat(&folder, entry.as_os_str(), AtFlags::empty())?,
        }
    }
    rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR)?;
    Ok(())
}

/// Check the identity folder in `data` where it is now, before recovery or an undo changes
/// anything (#801 L1): `data` is the pending join or the agent's folder an install moved the
/// identity into. The same rules as [`JoinDir::check_agent_folders`] hold: the identity folder
/// and every agent folder in it that can go whole (mesh, the roster store and its sets, every
/// folder inside them) must be on `data`'s device, and each opens without following a link;
/// no link is inside them, their files are on that device too, and the keys and the anchor
/// must be plain files ([`check_entry`]). A link at the identity's
/// name is refused: recovery and the undo reset the mesh folder and move the key by path,
/// and through a link they would reach a key outside the identity. A file there is not looked
/// into: whatever comes next refuses it on its own. `data` itself may be reached through a
/// link: the rule is about what is inside the folder reached.
///
/// # Errors
/// A folder or a file on another device, a link at the identity's name or inside the agent's
/// folders, a key or the anchor that is not a plain file, or a filesystem error.
pub(super) fn check_identity_at(data: &Path) -> io::Result<()> {
    let data = open_dir(rustix::fs::CWD, data.as_os_str(), false)?;
    match entry_at(&data, OsStr::new(IDENTITY_FOLDER))? {
        Some((_, FileType::Directory)) => {}
        Some((_, FileType::Symlink)) => return Err(linked(OsStr::new(IDENTITY_FOLDER))),
        _ => return Ok(()),
    }
    let folder = open_dir(&data, OsStr::new(IDENTITY_FOLDER), true)?;
    check_identity_folder(&data, &folder)
}

/// The walk [`JoinDir::check_agent_folders`] and [`check_identity_at`] share: `folder` is the
/// identity folder opened in `data`, and it must be on `data`'s device. Every entry in it is
/// checked ([`check_entry`]), and each of the agent's own folders is walked all the way down
/// ([`check_tree`]); a folder under any other name is not one of them and stays out of the
/// walk.
///
/// # Errors
/// A folder on another device, a link or another kind of entry where [`check_entry`] refuses
/// one, or a filesystem error.
fn check_identity_folder(data: &File, folder: &File) -> io::Result<()> {
    let device_here = device(data)?;
    if device(folder)? != device_here {
        return Err(mounted(OsStr::new(IDENTITY_FOLDER)));
    }
    check_entries(folder, device_here, Level::Identity)
}

/// The folder holding the roster sets in the identity folder, one set folder per name; the
/// set in force holds its anchor and its stored roster.
const SETS_FOLDER: &str = "roster-sets";

/// The mesh folder in the identity folder.
const MESH_FOLDER: &str = "mesh";

/// The identity key's file in the identity folder: the agent's own name for it
/// (`browser_peers`), one of [`IDENTITY_ENTRIES`].
const KEY_FILE: &str = "key";

/// The anchor's file, in the identity folder and in each roster set: the agent's own name
/// for it (`host_roster`), one of [`IDENTITY_ENTRIES`].
const ANCHOR_FILE: &str = "roster-anchor";

/// Where the walk is in the identity, for what [`check_entry`] refuses there: the key files
/// themselves, and which links and entries are the agent's.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    /// The identity folder: its key, its anchor and the agent's folders and files.
    Identity,
    /// The sets folder: every entry is a set, which the roster pointer's path goes through.
    Sets,
    /// One set: its anchor and its stored roster folder are on the roster's path.
    Set,
    /// The mesh folder: plain files only, the mesh key among them (by its Linux name or
    /// its Mac name), never a link or a folder.
    Mesh,
    /// Anywhere else inside the agent's folders: the roster store and what is below a set.
    /// The store's writer opens its files by path, so nothing here is a link either.
    Other,
}

impl Level {
    /// The level of the folder `name` found at this level.
    fn inner(self, name: &OsStr) -> Self {
        match self {
            Self::Identity if name == SETS_FOLDER => Self::Sets,
            Self::Identity if name == MESH_FOLDER => Self::Mesh,
            Self::Sets => Self::Set,
            _ => Self::Other,
        }
    }

    /// Whether the walk goes into the folder `name` found at this level: in the identity
    /// folder only the agent's own folders; below them every folder.
    fn walks_into(self, name: &OsStr) -> bool {
        self != Self::Identity || agent_entry(name, FileType::Directory)
    }

    /// Whether `name` at this level must be a plain file when it is there: the identity key
    /// and the anchor, a set's anchor, and every entry directly in the mesh folder. The undo
    /// and recovery read, move and hard-link the keys and the anchor by path, and the agent
    /// reads them by path, so a link would reach a key outside the identity. The mesh crate
    /// keeps only plain files in its folder, and its reset refuses anything else there as a
    /// plain failure (`join_mesh_shape`); so the walk refuses it first, before anything
    /// changes, and the undo's refusal holds the installer (#801 L1).
    fn plain_file_only(self, name: &OsStr) -> bool {
        match self {
            Self::Identity => name == KEY_FILE || name == ANCHOR_FILE,
            Self::Set => name == ANCHOR_FILE,
            Self::Mesh => true,
            Self::Sets | Self::Other => false,
        }
    }
}

/// Check the entry `name` found at `level` (#801 L1), which is the file `id` of kind `kind`,
/// before anything is changed:
/// - a key, the anchor or an entry in the mesh folder that is not a plain file is refused
///   ([`Level::plain_file_only`]);
/// - in the identity folder, a name the agent keeps no file or folder under is not the
///   agent's, and nothing reaches it: it is left alone, the roster pointer (a link by design)
///   among them;
/// - every other entry is one the agent, the mesh crate or the roster store opens, writes or
///   removes by path, so a link there is refused (a path through it would reach a key or a
///   roster outside the identity), and so is a file or anything else that is not a folder on
///   another device than `device_here` (a file mounted over one of them). A folder's device
///   is checked when it is walked ([`check_tree`]).
///
/// # Errors
/// The entry is refused.
fn check_entry(
    level: Level,
    name: &OsStr,
    id: FileId,
    kind: FileType,
    device_here: u64,
) -> io::Result<()> {
    if level.plain_file_only(name) && kind != FileType::RegularFile {
        return Err(not_a_file(name));
    }
    let folder = agent_entry(name, FileType::Directory);
    if level == Level::Identity && !folder && !agent_entry(name, FileType::RegularFile) {
        return Ok(());
    }
    if kind == FileType::Directory {
        return Ok(());
    }
    if kind == FileType::Symlink {
        return Err(if folder || level == Level::Sets {
            linked(name)
        } else {
            not_a_file(name)
        });
    }
    if entry_device(id) == device_here {
        Ok(())
    } else {
        Err(mounted(name))
    }
}

/// Check every entry in the open folder `folder` found at `level` ([`check_entry`]), and walk
/// each folder in it the walk goes into ([`Level::walks_into`], [`check_tree`]).
///
/// # Errors
/// A refused entry, a folder on another device, or a filesystem error.
fn check_entries(folder: &File, device_here: u64, level: Level) -> io::Result<()> {
    for name in names(folder)? {
        let Some((id, kind)) = entry_at(folder, &name)? else {
            continue;
        };
        check_entry(level, &name, id, kind, device_here)?;
        if kind == FileType::Directory && level.walks_into(&name) {
            check_tree(folder, &name, device_here, level.inner(&name))?;
        }
    }
    Ok(())
}

/// Walk the folder `name` in `dir`, found at `level`, and every folder in it, opening each
/// without following a link and refusing one that is not on the device `device_here`, and
/// checking every entry on the way ([`check_entry`]): reached through a refused link, a
/// roster, its anchor or a key would be somewhere else. Nothing is changed
/// ([`JoinDir::check_agent_folders`]).
///
/// # Errors
/// A folder on another device, a refused entry, or a filesystem error.
fn check_tree(dir: &File, name: &OsStr, device_here: u64, level: Level) -> io::Result<()> {
    let folder = open_dir(dir, name, true)?;
    if device(&folder)? != device_here {
        return Err(mounted(name));
    }
    check_entries(&folder, device_here, level)
}

/// The error for the agent folder or file `name` on another device than the folder it is in
/// (the pending join, or the agent's folder recovery and the undo check).
fn mounted(name: &OsStr) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} is on another device (something is mounted there), so up removed nothing in it; report this before you run infraternal up again",
            Path::new(name).display()
        ),
    )
}

/// The error for a link at `name` where the identity, one of the agent's folders or a roster
/// set's path belongs: a path through it would reach a key or a roster outside the identity,
/// so nothing goes on.
fn linked(name: &OsStr) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} is a link where up expects this device's own folders, so up changed nothing in it; report this before you run infraternal up again",
            Path::new(name).display()
        ),
    )
}

/// The error for a key, the anchor or another file of the identity at `name` that is a link
/// or not a plain file (#801 L1): read, moved or hard-linked by path, it would reach a key
/// outside the identity, so nothing goes on.
fn not_a_file(name: &OsStr) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} is a link or not a plain file where up expects one of this device's own files, so up changed nothing in it; report this before you run infraternal up again",
            Path::new(name).display()
        ),
    )
}

/// The device the open folder `folder` is on, for the same-device rule (the module docs).
/// In tests a folder named by [`seem_mounted`] reads as on another device, so a test can
/// show a refusal without mounting anything (which needs root).
///
/// # Errors
/// A filesystem error.
fn device(folder: &File) -> io::Result<u64> {
    let metadata = folder.metadata()?;
    #[cfg(test)]
    if SEEM_MOUNTED.with(|mounted| mounted.borrow().contains(&FileId::of(&metadata))) {
        return Ok(!metadata.dev());
    }
    Ok(metadata.dev())
}

/// The device the entry `id` is on ([`entry_at`]), for the same-device rule on files
/// ([`check_entry`]). In tests a file named by [`seem_mounted`] reads as on another device,
/// as for [`device`].
fn entry_device(id: FileId) -> u64 {
    #[cfg(test)]
    if SEEM_MOUNTED.with(|mounted| mounted.borrow().contains(&id)) {
        return !id.dev;
    }
    id.dev
}

#[cfg(test)]
thread_local! {
    /// The folders and files [`device`] and [`entry_device`] report on another device in this
    /// test thread.
    static SEEM_MOUNTED: std::cell::RefCell<Vec<FileId>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Make the folder at `path` read as on another device in this test thread, as if something
/// were mounted there, until [`seem_unmounted`]. The folder (or file) is named by its device
/// and inode, so it holds for it under any name.
///
/// # Panics
/// Nothing is at `path`.
#[cfg(test)]
pub(super) fn seem_mounted(path: &Path) {
    let id = FileId::of(&std::fs::symlink_metadata(path).expect("a folder to mark"));
    SEEM_MOUNTED.with(|mounted| mounted.borrow_mut().push(id));
}

/// Undo every [`seem_mounted`] in this test thread.
#[cfg(test)]
pub(super) fn seem_unmounted() {
    SEEM_MOUNTED.with(|mounted| mounted.borrow_mut().clear());
}
