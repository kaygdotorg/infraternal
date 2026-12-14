//! The journal a Mac's link-mode install keeps in the pending join folder, so that the next
//! `up` can tell what an install stopped part-way by a crash or a power loss left behind, and
//! remove exactly that (#876, #801 L1, #901; the design agreed with JL1-UP and the
//! orchestrator on #876 and #801).
//!
//! The Mac installer's rollback (`up_macos::Install`) lives in memory: it undoes an install
//! that fails, but a crash takes it along. A link join settles its identity into the agent's
//! folder before the first start, so a crash there must not leave a half install that the next
//! run takes for a joined device, nor remove anything that was not this install's own. This
//! journal is the durable half: every line is appended and synced before the step it records.
//!
//! # Format
//!
//! Text lines, each ending in a newline:
//!
//! - `infraternal-mac-install 1`, then `offer <hex>`: the header, with the digest of the join
//!   offer the settle marker holds. Recovery uses the journal only when the two match.
//! - `claim <path>`: a path the preflight proved absent under the lifecycle lock, before the
//!   first create. The header and the claims appear at once (written aside, then renamed).
//! - `intent <kind> <proof> <path>`: written after proving `path` absent and before creating
//!   it. `proof` is `-` or hex: a link's literal target, a receipt's SHA-256.
//! - `created <kind> <dev> <ino> <path>`: the object's own identity. A staged file or bundle
//!   records it before it is published under `path`, so no crash can publish an object the
//!   journal does not know; a folder or link records it right after the create, behind its
//!   intent.
//! - `committed`: launchd showed the job running. This, not the ownership receipt, is the
//!   commit point (the receipt is written before the first start on purpose; see
//!   `up_macos::Install::activate`).
//!
//! A last line without its newline is an append a crash cut off and is ignored. Any other line
//! that does not parse makes the journal unreadable, and an unreadable journal removes nothing.
//!
//! # Removal
//!
//! [`remove_half_install`] goes through the recorded paths newest first, in two passes. The
//! first checks every path that is still there and removes nothing if one fails: it is never
//! followed through a link (`lstat`), its folders on the way are real folders, its owner is the
//! installer's, its `(dev, ino)` is the recorded one when there is one, and an intent-only path
//! must prove its content (a folder empty, a link's target, a receipt's hash, the plist this
//! build writes). The second removes them, checking each identity again. A path that fails is
//! kept and named, calmly: the device can't finish joining until someone looks at it. A folder
//! still holding the identity, or a state folder still holding a mesh key, is never removed
//! unless the device is starting over: recovery moves those back to the pending join first.
//!
//! The format and the checks are plain POSIX, so they build and are tested on Linux too.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

/// The journal's file name in the pending join folder. `Settle::finish` removes it, as the
/// file it read, once the install committed.
pub(crate) const JOURNAL: &str = "mac-install";
/// Where [`Writer::begin`] writes the header before renaming it to [`JOURNAL`].
const STAGED: &str = ".mac-install.new";
/// The first line: the format and its version.
const HEADER: &str = "infraternal-mac-install 1";
/// The most a journal may hold; an install writes well under 4 KiB.
const MAX_BYTES: u64 = 64 * 1024;
/// The identity folder inside an agent folder: a tree that holds one is not removed.
const IDENTITY_FOLDER: &str = "node-identity";

/// What a recorded path is, which decides how it is proved and removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A folder that holds only recorded paths; removed once empty.
    Dir,
    /// A folder whose contents the install does not record one by one (the agent's folder,
    /// the capture app); removed whole when its identity is the recorded one.
    Tree,
    /// A published file, recorded by its staged inode before publication.
    File,
    /// A symbolic link; the proof is its literal target.
    Link,
    /// The ownership receipt; the proof is the SHA-256 of what it holds.
    Receipt,
    /// The launchd property list; proved by being the one this build writes.
    Plist,
    /// The node's state folder; never removed while it holds a mesh key.
    State,
    /// A private staging file or bundle under a fresh random name.
    Staging,
}

impl Kind {
    /// Every kind, for parsing.
    const ALL: [Self; 8] = [
        Self::Dir,
        Self::Tree,
        Self::File,
        Self::Link,
        Self::Receipt,
        Self::Plist,
        Self::State,
        Self::Staging,
    ];

    /// The kind's word in the journal.
    const fn name(self) -> &'static str {
        match self {
            Self::Dir => "dir",
            Self::Tree => "tree",
            Self::File => "file",
            Self::Link => "link",
            Self::Receipt => "receipt",
            Self::Plist => "plist",
            Self::State => "state",
            Self::Staging => "staging",
        }
    }

    /// The kind a journal word names.
    fn parse(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == word)
    }
}

/// One recorded path: its intent and, once known, its identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    /// What the path is.
    kind: Kind,
    /// The path as published.
    path: PathBuf,
    /// The intent's proof, if it has one.
    proof: Option<Vec<u8>>,
    /// `(dev, ino)` from the `created` line, if the journal got that far.
    identity: Option<(u64, u64)>,
}

/// A journal as read back by the next `up`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Journal {
    /// The offer digest of the settle this install belonged to.
    offer: [u8; 32],
    /// The paths the preflight proved absent.
    claims: Vec<PathBuf>,
    /// The recorded paths, oldest first.
    entries: Vec<Entry>,
    /// Whether launchd showed the job running before the journal ended.
    committed: bool,
}

impl Journal {
    /// The offer digest of the settle this install belonged to.
    pub(crate) const fn offer(&self) -> [u8; 32] {
        self.offer
    }

    /// Whether the install reached its commit point.
    pub(crate) const fn committed(&self) -> bool {
        self.committed
    }

    /// Whether the install recorded an intent for `path` (or created it).
    pub(crate) fn records(&self, path: &Path) -> bool {
        self.entries.iter().any(|entry| entry.path == path)
    }

    /// The paths the preflight proved absent before the first create.
    #[cfg(test)]
    pub(crate) fn claims(&self) -> &[PathBuf] {
        &self.claims
    }
}

/// The error for a journal that is there but cannot be used; it names the file.
fn unreadable(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "the install journal {} can't be read, so up removes nothing it lists",
            path.display()
        ),
    )
}

/// Read the journal in the pending join `join`, kept by the account `owner` (root in
/// production). `Ok(None)`: there is none.
///
/// The open never follows a link and never waits: a FIFO or a device put in the journal's
/// place is opened without blocking and then refused by its type, so it can't hang the next
/// `up` (#901).
///
/// # Errors
/// The journal is a link, is not a private regular file of `owner` with one link, is too
/// large, or does not parse ([`io::ErrorKind::InvalidData`]). Any other filesystem error is
/// returned as it is, never taken for a damaged journal.
pub(crate) fn read(join: &Path, owner: u32) -> io::Result<Option<Journal>> {
    let path = join.join(JOURNAL);
    let file = match open_nonblocking(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.raw_os_error() == Some(nix::libc::ELOOP) => {
            return Err(unreadable(&path));
        }
        Err(error) => return Err(error),
    };
    read_open(&path, file, owner).map(Some)
}

/// [`read`] of a journal already opened without following a link and without blocking
/// (`file`, found at `path`, which only names it in errors): the same checks on the open
/// file, then its contents. A caller that removes the journal after reading it opens it
/// through the held pending join folder and removes the file it read (`Settle::finish`,
/// `clear_mac_pending_join`).
///
/// # Errors
/// As [`read`], for a journal that is there.
pub(crate) fn read_open(path: &Path, file: File, owner: u32) -> io::Result<Journal> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(unreadable(path));
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if !u64::try_from(bytes.len()).is_ok_and(|length| length <= MAX_BYTES) {
        return Err(unreadable(path));
    }
    parse(&bytes).ok_or_else(|| unreadable(path))
}

/// Parse a journal's bytes; `None` when any complete line is malformed.
fn parse(bytes: &[u8]) -> Option<Journal> {
    let text = std::str::from_utf8(bytes).ok()?;
    // Only complete lines count: a crash can cut off the last append.
    let complete = &text[..text.rfind('\n')?];
    let mut lines = complete.split('\n');
    if lines.next()? != HEADER {
        return None;
    }
    let offer = from_hex(lines.next()?.strip_prefix("offer ")?)?
        .try_into()
        .ok()?;
    let mut journal = Journal {
        offer,
        claims: Vec::new(),
        entries: Vec::new(),
        committed: false,
    };
    for line in lines {
        // Nothing follows the commit.
        if journal.committed {
            return None;
        }
        if line == "committed" {
            journal.committed = true;
            continue;
        }
        let (tag, rest) = line.split_once(' ')?;
        match tag {
            "claim" if journal.entries.is_empty() => journal.claims.push(journal_path(rest)?),
            "intent" => {
                let mut fields = rest.splitn(3, ' ');
                let kind = Kind::parse(fields.next()?)?;
                let proof = match fields.next()? {
                    "-" => None,
                    hex => Some(from_hex(hex)?),
                };
                let path = journal_path(fields.next()?)?;
                if journal.records(&path) {
                    return None;
                }
                journal.entries.push(Entry {
                    kind,
                    path,
                    proof,
                    identity: None,
                });
            }
            "created" => {
                let mut fields = rest.splitn(4, ' ');
                let kind = Kind::parse(fields.next()?)?;
                let identity = (fields.next()?.parse().ok()?, fields.next()?.parse().ok()?);
                let path = journal_path(fields.next()?)?;
                match journal.entries.iter_mut().find(|entry| entry.path == path) {
                    Some(entry) if entry.kind == kind && entry.identity.is_none() => {
                        entry.identity = Some(identity);
                    }
                    Some(_) => return None,
                    None => journal.entries.push(Entry {
                        kind,
                        path,
                        proof: None,
                        identity: Some(identity),
                    }),
                }
            }
            _ => return None,
        }
    }
    Some(journal)
}

/// A recorded path: absolute, as written.
fn journal_path(text: &str) -> Option<PathBuf> {
    let path = PathBuf::from(text);
    path.is_absolute().then_some(path)
}

/// `path` as one journal field: absolute UTF-8 with no newline.
fn line_path(path: &Path) -> io::Result<&str> {
    path.to_str()
        .filter(|text| path.is_absolute() && !text.contains('\n'))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "an install path the journal can't record",
            )
        })
}

/// Lowercase hex of `bytes`.
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The bytes of lowercase hex `text`, or `None`.
fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

/// Succeed only when nothing is at `path`, not following a final link.
///
/// # Errors
/// [`io::ErrorKind::AlreadyExists`] naming the path, or a filesystem error.
fn absent(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "{} already exists. Manage the existing installation before running infraternal up again.",
                path.display()
            ),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Appends to the journal of the install in progress.
#[derive(Debug)]
pub(crate) struct Writer {
    /// The journal, open for appending.
    file: File,
    /// The pending join folder that holds it.
    join: PathBuf,
}

impl Writer {
    /// Start the journal in the pending join `join` for the settle of the offer with digest
    /// `offer`, after proving every path of `claims` absent. Call it under the lifecycle lock,
    /// after the preflight and before the first create. The header and the claims appear at
    /// once: they are written aside, synced, and renamed into place.
    ///
    /// # Errors
    /// A claimed path exists, a journal is already there (the recovery handles that one
    /// first), or a filesystem error.
    pub(crate) fn begin(join: &Path, offer: [u8; 32], claims: &[&Path]) -> io::Result<Self> {
        for claim in claims {
            absent(claim)?;
        }
        let path = join.join(JOURNAL);
        absent(&path)?;
        let staged = join.join(STAGED);
        match fs::remove_file(&staged) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut text = format!("{HEADER}\noffer {}\n", to_hex(&offer));
        for claim in claims {
            text.push_str("claim ");
            text.push_str(line_path(claim)?);
            text.push('\n');
        }
        let mut file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&staged)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&staged, &path)?;
        File::open(join)?.sync_all()?;
        Ok(Self {
            file,
            join: join.to_owned(),
        })
    }

    /// Record that the install is about to create `path` as `kind`, after proving it absent.
    ///
    /// # Errors
    /// Something is at `path`, or the append failed.
    pub(crate) fn intent(
        &mut self,
        kind: Kind,
        proof: Option<&[u8]>,
        path: &Path,
    ) -> io::Result<()> {
        absent(path)?;
        let proof = proof.map_or_else(|| "-".to_owned(), to_hex);
        self.append(&format!(
            "intent {} {proof} {}",
            kind.name(),
            line_path(path)?
        ))
    }

    /// Record `path`'s identity as `kind`: `object` is its own metadata, or, for a staged
    /// object, the staging file's or bundle's taken before it is published under `path`.
    ///
    /// # Errors
    /// The append failed.
    pub(crate) fn created(
        &mut self,
        kind: Kind,
        object: &fs::Metadata,
        path: &Path,
    ) -> io::Result<()> {
        self.append(&format!(
            "created {} {} {} {}",
            kind.name(),
            object.dev(),
            object.ino(),
            line_path(path)?
        ))
    }

    /// Record the commit point: launchd showed the job running.
    ///
    /// # Errors
    /// The append failed; the install then is not committed.
    pub(crate) fn committed(&mut self) -> io::Result<()> {
        self.append("committed")
    }

    /// Remove the journal once the install it records is gone.
    ///
    /// # Errors
    /// A filesystem error.
    pub(crate) fn remove(self) -> io::Result<()> {
        remove(&self.join)
    }

    /// Append one line and sync it before the step it records.
    fn append(&mut self, line: &str) -> io::Result<()> {
        self.file.write_all(format!("{line}\n").as_bytes())?;
        self.file.sync_data()
    }
}

/// Remove the journal from the pending join `join`, durably; already gone counts as done.
///
/// # Errors
/// A filesystem error.
pub(crate) fn remove(join: &Path) -> io::Result<()> {
    match fs::remove_file(join.join(JOURNAL)) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    File::open(join)?.sync_all()
}

/// What [`remove_half_install`] checks beyond the journal.
pub(crate) struct Checks<'a> {
    /// The account every recorded path must belong to: root in production.
    pub(crate) owner: u32,
    /// Whether these bytes are the property list this build writes
    /// (`macos_service::is_machine_plist` in production).
    pub(crate) plist: &'a dyn Fn(&[u8]) -> bool,
    /// Whether this state folder holds a mesh key (`macos_key::public_key` in production).
    pub(crate) holds_key: &'a dyn Fn(&Path) -> io::Result<bool>,
    /// The device is starting over: an identity or a key left in the half install goes with it.
    pub(crate) keys_may_go: bool,
}

/// Remove what the unfinished install the journal records left behind; see the module docs.
/// It does not remove the journal: the caller does that once this succeeded.
///
/// # Errors
/// The journal reached its commit, or a recorded path fails its checks (the error names every
/// such path and nothing is removed), or one could not be removed (the error names it; what
/// was removed stays removed, and a rerun goes on from there).
pub(crate) fn remove_half_install(journal: &Journal, checks: &Checks<'_>) -> io::Result<()> {
    if journal.committed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a committed install is the device's own",
        ));
    }
    let mut kept = Vec::new();
    let mut present = Vec::new();
    for entry in journal.entries.iter().rev() {
        match inspect(entry, checks) {
            Ok(Some(found)) => present.push((entry, found)),
            Ok(None) => {}
            Err(()) => kept.push(entry.path.as_path()),
        }
    }
    if kept.is_empty() {
        for (entry, found) in present {
            if take_away(entry, &found).is_err() {
                kept.push(entry.path.as_path());
            }
        }
    }
    if kept.is_empty() {
        return Ok(());
    }
    let named = kept
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "this device can't finish joining until {named} is looked at: it isn't what the unfinished install left there, so up kept it"
        ),
    ))
}

/// Check one recorded path for the first pass: `Ok(None)` when it is gone, `Ok(Some(_))` with
/// its metadata when it may go, `Err(())` when it must be kept.
fn inspect(entry: &Entry, checks: &Checks<'_>) -> Result<Option<fs::Metadata>, ()> {
    let path = &entry.path;
    real_folders_above(path)?;
    let found = match fs::symlink_metadata(path) {
        Ok(found) => found,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    if found.uid() != checks.owner {
        return Err(());
    }
    if let Some(identity) = entry.identity
        && (found.dev(), found.ino()) != identity
    {
        return Err(());
    }
    let kind = found.file_type();
    let recorded = entry.identity.is_some();
    let proved = match entry.kind {
        // A folder recorded by inode may still hold recorded paths; the second pass removes
        // those first, and a folder with anything else in it fails there.
        Kind::Dir => kind.is_dir() && (recorded || empty(path)?),
        Kind::Tree => {
            kind.is_dir()
                && (recorded || empty(path)?)
                && (checks.keys_may_go || !exists(&path.join(IDENTITY_FOLDER))?)
        }
        Kind::State => {
            kind.is_dir()
                && (recorded || empty(path)?)
                && (checks.keys_may_go || !(checks.holds_key)(path).map_err(|_| ())?)
        }
        Kind::File => kind.is_file() && recorded,
        Kind::Link => {
            kind.is_symlink()
                && fs::read_link(path)
                    .ok()
                    .map(|target| target.into_os_string().into_encoded_bytes())
                    == entry.proof
        }
        Kind::Receipt => {
            kind.is_file()
                && found.nlink() == 1
                && entry.proof.as_deref()
                    == Some(openssl::sha::sha256(&read_small(path)?).as_slice())
        }
        Kind::Plist => kind.is_file() && found.nlink() == 1 && (checks.plist)(&read_small(path)?),
        Kind::Staging => kind.is_file() || kind.is_dir(),
    };
    if proved { Ok(Some(found)) } else { Err(()) }
}

/// Every folder above `path` is a real folder, never a link, so `path` is where it was
/// recorded.
fn real_folders_above(path: &Path) -> Result<(), ()> {
    for folder in path.ancestors().skip(1) {
        if folder.as_os_str().is_empty() {
            continue;
        }
        match fs::symlink_metadata(folder) {
            Ok(found) if found.file_type().is_dir() => {}
            _ => return Err(()),
        }
    }
    Ok(())
}

/// Whether the folder `path` holds nothing.
fn empty(path: &Path) -> Result<bool, ()> {
    Ok(fs::read_dir(path).map_err(|_| ())?.next().is_none())
}

/// Whether anything is at `path`, not following a final link.
fn exists(path: &Path) -> Result<bool, ()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(()),
    }
}

/// Open `path` to read, never through a link and never waiting on a FIFO or a device; the
/// caller checks the type of what it opened.
///
/// # Errors
/// The open failed (`ELOOP` for a link).
pub(crate) fn open_nonblocking(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
}

/// A small regular file's bytes, never through a link and never from a FIFO or a device.
fn read_small(path: &Path) -> Result<Vec<u8>, ()> {
    let file = open_nonblocking(path).map_err(|_| ())?;
    if !file.metadata().map_err(|_| ())?.is_file() {
        return Err(());
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    Ok(bytes)
}

/// The second pass for one path: check its identity again, remove it, sync its folder.
fn take_away(entry: &Entry, found: &fs::Metadata) -> io::Result<()> {
    let now = fs::symlink_metadata(&entry.path)?;
    if (now.dev(), now.ino()) != (found.dev(), found.ino()) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let whole = match entry.kind {
        Kind::Tree | Kind::State => entry.identity.is_some(),
        Kind::Staging => now.file_type().is_dir(),
        _ => false,
    };
    if whole {
        fs::remove_dir_all(&entry.path)?;
    } else if now.file_type().is_dir() {
        fs::remove_dir(&entry.path)?;
    } else {
        fs::remove_file(&entry.path)?;
    }
    if let Some(folder) = entry.path.parent() {
        File::open(folder)?.sync_all()?;
    }
    Ok(())
}

/// The journal's format, its damage rules and the checked removal, on scratch folders.
#[cfg(test)]
#[path = "up_macos_journal_tests.rs"]
mod tests;
