//! `infraternal __server-tls-sync`: copies the operator's HTTPS certificate and
//! key to where an unprivileged server can read them (D436, #892).
//!
//! The server runs as its own account (`infraternal-server`), so it cannot
//! read a certificate and key that root keeps for it, such as an ACME
//! client's `live/` links. A root oneshot runs this command whenever those
//! files change. It copies both into a root-owned folder (by default
//! `/var/lib/infraternal/tls`, `root:<server group>` 0750), as files the server
//! account owns with mode 0400, and then asks a running server to reload, so
//! a renewal never needs a cold start (which would lock the CA).
//!
//! The rules, in the order they are applied:
//! - Only root may run it ([`Trust::owner`]).
//! - Each source path is walked one entry at a time from `/` by descriptor.
//!   Symbolic links are followed, but only through folders that root owns and
//!   that no group or other account can write, so nobody else can point the
//!   copy at a file of their choosing. The walk ends at a regular file that no
//!   group or other account can write, of at most [`PRIVATE_FILE_LIMIT`]
//!   bytes, the same limit the server reads with.
//! - The bytes are copied as they are: a full chain stays a full chain.
//! - The leaf certificate must belong to the key ([`check_pem_pair`], the
//!   server's own check). While a renewal has replaced only one of the two,
//!   nothing changes and the command succeeds; the change of the second file
//!   runs it again.
//! - A source inside the destination folder is refused: the copy would feed
//!   on itself.
//! - The destination folder is walked by descriptor and never through a
//!   symbolic link (P8). The files are written as new scratch files, synced,
//!   and renamed into place, the certificate first and then the key (see
//!   [`publish`] for why that order is safe).
//! - A reload is requested only when the server unit is active; a stopped
//!   server reads the new files when it starts.

use infraternal_server::{PRIVATE_FILE_LIMIT, TlsFault, TlsProblem, check_pem_pair};
use nix::{
    dir::Dir,
    errno::Errno,
    fcntl::{AtFlags, OFlag, open, openat, readlinkat, renameat},
    sys::stat::{FileStat, Mode, SFlag, fchmod, fstatat, mkdirat},
    unistd::{Gid, Uid, UnlinkatFlags, fchown, unlinkat},
};
use std::{
    collections::VecDeque,
    ffi::{OsStr, OsString},
    fmt,
    fs::{File, Metadata},
    io::{self, Read, Write},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path, PathBuf},
    process::ExitCode,
};
use zeroize::Zeroizing;

/// The hidden command name a root oneshot runs; it is never shown in help.
pub(crate) const COMMAND: &str = "__server-tls-sync";

/// Where the copies go unless `--dest` says otherwise.
pub(crate) const DEFAULT_DESTINATION: &str = "/var/lib/infraternal/tls";

/// The copied certificate chain's file name inside the destination folder;
/// the server's `--tls-cert` points at it.
pub(crate) const CERTIFICATE_NAME: &str = "cert.pem";

/// The copied private key's file name inside the destination folder; the
/// server's `--tls-key` points at it.
pub(crate) const KEY_NAME: &str = "key.pem";

/// The unit asked to reload after a copy, when it is running.
const SERVER_UNIT: &str = "infraternal-server.service";

/// The destination folder's mode: root writes, the server's group reads.
const FOLDER_MODE: u32 = 0o750;

/// The copied files' mode: the server account reads, nobody writes.
const FILE_MODE: u32 = 0o400;

/// The most symbolic links one source path may pass, as the kernel allows.
const MAX_LINKS: usize = 40;

/// The name prefix of scratch files in the destination folder. A copy that
/// was killed half-way leaves one behind; the next run removes it.
const SCRATCH_PREFIX: &str = ".tls-sync-";

/// One copy request: the operator's two files, where they go, and who reads them.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Request {
    /// The certificate chain the operator configured, usually an ACME
    /// client's `live/<name>/fullchain.pem` link.
    pub(crate) certificate: PathBuf,
    /// The private key the operator configured.
    pub(crate) key: PathBuf,
    /// The root-owned folder the copies go into.
    pub(crate) destination: PathBuf,
    /// The server account, which owns the copied files.
    pub(crate) server_uid: u32,
    /// The server's group, which may list the destination folder.
    pub(crate) server_gid: u32,
}

/// Whom the walk trusts, and from where. Production uses [`Trust::system`];
/// tests stand in for root with their own account and a private folder.
#[derive(Debug)]
pub(crate) struct Trust {
    /// The folder every path must start in, itself checked but taken as the
    /// top: `/` in production. An absolute link target must stay inside it.
    pub(crate) anchor: PathBuf,
    /// The account that must run the command and own every folder on the
    /// way: root (0) in production.
    pub(crate) owner: u32,
}

impl Trust {
    /// The production rule: run as root, and trust only root's folders from `/`.
    pub(crate) fn system() -> Self {
        Self {
            anchor: PathBuf::from("/"),
            owner: 0,
        }
    }
}

/// What a run did with the destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Outcome {
    /// New files were published; the server should reload.
    Copied,
    /// The destination already holds these exact bytes with the right owner
    /// and mode, so nothing was written and no reload is needed.
    Unchanged,
    /// The certificate and key do not belong together yet, most likely
    /// because a renewal has replaced only one of them; nothing changed.
    WaitingForPair,
}

/// Why a run refused or failed. Messages carry paths, never file contents.
#[derive(Debug)]
pub(crate) enum SyncError {
    /// The command was not run by root (or the test's stand-in owner).
    NotRoot,
    /// The command line is wrong; says how.
    Usage(&'static str),
    /// A path breaks the walk's trust rule; says which rule.
    Untrusted {
        /// The path as given.
        path: PathBuf,
        /// The rule it broke, in words.
        reason: &'static str,
    },
    /// A source file is larger than [`PRIVATE_FILE_LIMIT`].
    TooLarge {
        /// The path as given.
        path: PathBuf,
    },
    /// A source lies in the destination folder (or is one of the copies).
    SameAsDestination {
        /// The path as given.
        path: PathBuf,
    },
    /// The certificate or key cannot be used, for a reason other than a
    /// mismatched pair.
    Pem(TlsProblem),
    /// A file system call failed.
    Io {
        /// What was being done, in words.
        action: &'static str,
        /// The path it was done to.
        path: PathBuf,
        /// The error the system returned.
        error: io::Error,
    },
    /// The server is running but did not take the reload; says why.
    Reload(String),
}

impl fmt::Display for SyncError {
    /// One line for the journal: the path (when there is one) and the rule or failure.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRoot => formatter.write_str("must be run as root"),
            Self::Usage(problem) => write!(
                formatter,
                "{problem}; usage: {COMMAND} --cert <file> --key <file> \
                 --user <name|uid> --group <name|gid> [--dest <folder>]"
            ),
            Self::Untrusted { path, reason } => write!(formatter, "{}: {reason}", path.display()),
            Self::TooLarge { path } => write!(
                formatter,
                "{}: is larger than {PRIVATE_FILE_LIMIT} bytes",
                path.display()
            ),
            Self::SameAsDestination { path } => write!(
                formatter,
                "{}: is inside the destination folder; point --cert and --key at the \
                 operator's own files",
                path.display()
            ),
            Self::Pem(problem) => write!(formatter, "{problem}"),
            Self::Io {
                action,
                path,
                error,
            } => write!(formatter, "{action} {}: {error}", path.display()),
            Self::Reload(problem) => formatter.write_str(problem),
        }
    }
}

/// A file system failure while doing `action` to `path`, for `map_err`.
fn io_error<E: Into<io::Error>>(action: &'static str, path: &Path) -> impl Fn(E) -> SyncError {
    let path = path.to_owned();
    move |error| SyncError::Io {
        action,
        path: path.clone(),
        error: error.into(),
    }
}

/// Run the command when the process was started as `infraternal __server-tls-sync …`.
///
/// Returns `None` for every other command line, so `main` goes on to the
/// normal dispatch. It runs before any runtime or thread exists.
pub(crate) fn run_if_requested() -> Option<ExitCode> {
    let mut arguments = std::env::args_os().skip(1);
    if arguments.next().as_deref() != Some(OsStr::new(COMMAND)) {
        return None;
    }
    let result = parse(arguments, &SystemAccounts).and_then(|request| {
        let outcome = sync(&request, &Trust::system())?;
        report(outcome)
    });
    Some(match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("infraternal server TLS copy: {error}");
            ExitCode::FAILURE
        }
    })
}

/// Log what a run did and, after a copy, reload a running server.
fn report(outcome: Outcome) -> Result<(), SyncError> {
    match outcome {
        Outcome::Unchanged => {
            eprintln!("infraternal server TLS copy: the copies are current; nothing to do");
        }
        Outcome::WaitingForPair => eprintln!(
            "infraternal server TLS copy: the certificate and key do not match yet; \
             waiting for the other file of the pair, nothing changed"
        ),
        Outcome::Copied => {
            if reload_if_active()? {
                eprintln!("infraternal server TLS copy: copied; asked the server to reload");
            } else {
                eprintln!(
                    "infraternal server TLS copy: copied; the server is not running and \
                     reads them when it starts"
                );
            }
        }
    }
    Ok(())
}

/// Looks up account and group names. Tests give fixed answers.
pub(crate) trait Accounts {
    /// The numeric ID of the account called `name`, if it exists.
    fn uid(&self, name: &str) -> Option<u32>;
    /// The numeric ID of the group called `name`, if it exists.
    fn gid(&self, name: &str) -> Option<u32>;
}

/// The system's account database.
struct SystemAccounts;

impl Accounts for SystemAccounts {
    /// Look the account up in the system's user database.
    fn uid(&self, name: &str) -> Option<u32> {
        nix::unistd::User::from_name(name)
            .ok()
            .flatten()
            .map(|user| user.uid.as_raw())
    }

    /// Look the group up in the system's group database.
    fn gid(&self, name: &str) -> Option<u32> {
        nix::unistd::Group::from_name(name)
            .ok()
            .flatten()
            .map(|group| group.gid.as_raw())
    }
}

/// Read the command's options (everything after the command name).
///
/// `--cert`, `--key`, `--user` and `--group` are required, `--dest` defaults
/// to [`DEFAULT_DESTINATION`]. `--user` and `--group` take a name or a numeric
/// ID; a unit can name the account, and a test can give its own IDs.
pub(crate) fn parse(
    mut arguments: impl Iterator<Item = OsString>,
    accounts: &dyn Accounts,
) -> Result<Request, SyncError> {
    let mut certificate = None;
    let mut key = None;
    let mut destination = None;
    let mut user = None;
    let mut group = None;
    while let Some(option) = arguments.next() {
        let slot = match option.to_str() {
            Some("--cert") => &mut certificate,
            Some("--key") => &mut key,
            Some("--dest") => &mut destination,
            Some("--user") => &mut user,
            Some("--group") => &mut group,
            _ => return Err(SyncError::Usage("unknown option")),
        };
        let value = arguments
            .next()
            .ok_or(SyncError::Usage("an option has no value"))?;
        if slot.replace(value).is_some() {
            return Err(SyncError::Usage("an option was given twice"));
        }
    }
    let required =
        |value: Option<OsString>| value.ok_or(SyncError::Usage("a required option is missing"));
    Ok(Request {
        certificate: PathBuf::from(required(certificate)?),
        key: PathBuf::from(required(key)?),
        destination: destination.map_or_else(|| PathBuf::from(DEFAULT_DESTINATION), PathBuf::from),
        server_uid: account_id(&required(user)?, |name| accounts.uid(name))?,
        server_gid: account_id(&required(group)?, |name| accounts.gid(name))?,
    })
}

/// A numeric ID as given, or the ID `lookup` finds for a name.
fn account_id(value: &OsStr, lookup: impl Fn(&str) -> Option<u32>) -> Result<u32, SyncError> {
    let text = value
        .to_str()
        .ok_or(SyncError::Usage("an account name is not text"))?;
    match text.parse::<u32>() {
        Ok(number) => Ok(number),
        Err(_) => lookup(text).ok_or(SyncError::Usage("no such account or group")),
    }
}

/// Copy the certificate and key into the destination, if they belong together.
///
/// It does every file step of the command; the reload is the caller's. See
/// the module comment for the rules. A refusal leaves the destination as it
/// was, apart from removing scratch files an earlier killed run left.
pub(crate) fn sync(request: &Request, trust: &Trust) -> Result<Outcome, SyncError> {
    if nix::unistd::geteuid().as_raw() != trust.owner {
        return Err(SyncError::NotRoot);
    }
    let destination = locate_destination(trust, &request.destination)?;
    let certificate = read_source(trust, &request.certificate, destination.existing.as_ref())?;
    let key = read_source(trust, &request.key, destination.existing.as_ref())?;
    match check_pem_pair(&certificate, &key) {
        Ok(()) => {}
        Err(problem) if problem.fault == TlsFault::KeyMismatch => {
            return Ok(Outcome::WaitingForPair);
        }
        Err(problem) => return Err(SyncError::Pem(problem)),
    }
    let folder = prepare_destination(destination, trust, request)?;
    remove_scratch(&folder);
    if in_place(&folder, CERTIFICATE_NAME, &certificate, request)
        && in_place(&folder, KEY_NAME, &key, request)
    {
        return Ok(Outcome::Unchanged);
    }
    publish(&folder, &certificate, &key, request)?;
    Ok(Outcome::Copied)
}

/// One step of a path walk: into a named entry, or up to the folder above.
enum Step {
    /// `..`: back to the folder above (never above the anchor).
    Up,
    /// A named entry in the current folder.
    Name(OsString),
}

/// Put the steps of `relative` in front of the walk's remaining steps.
fn push_front(pending: &mut VecDeque<Step>, relative: &Path) {
    let mut steps = Vec::new();
    for component in relative.components() {
        match component {
            Component::ParentDir => steps.push(Step::Up),
            Component::Normal(name) => steps.push(Step::Name(name.to_owned())),
            // `relative` has no root or prefix left; `.` changes nothing.
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }
    for step in steps.into_iter().rev() {
        pending.push_front(step);
    }
}

/// The part of the absolute `path` below the trust anchor, or `None` when
/// the path is relative or lies outside the anchor.
fn below_anchor<'path>(trust: &Trust, path: &'path Path) -> Option<&'path Path> {
    if !path.is_absolute() {
        return None;
    }
    path.strip_prefix(&trust.anchor).ok()
}

/// Descriptor flags for opening a folder without following a link in its last step.
fn folder_flags() -> OFlag {
    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC
}

/// Whether only `owner` can change this folder: owned by it, and no group
/// or other write bit. A sticky bit is no excuse here: the walk follows
/// links, and in a shared folder another account could plant one.
fn trusted_folder(metadata: &Metadata, owner: u32) -> bool {
    metadata.is_dir() && metadata.uid() == owner && metadata.mode() & 0o022 == 0
}

/// The file type bits of a `stat` result.
fn kind(stat: &FileStat) -> SFlag {
    SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits())
}

/// Walk `path` from the anchor one entry at a time and return the trusted
/// folder that holds its last entry, with that entry's name.
///
/// Every folder on the way, the anchor included, must pass
/// [`trusted_folder`]. With `follow_links`, a symbolic link is read and its
/// target walked in its place (an absolute target from the anchor again), up
/// to [`MAX_LINKS`] links; without it, any link is refused. The last entry
/// itself is not opened or judged, and may be missing; the caller opens,
/// creates or refuses it through the returned folder.
fn walk(trust: &Trust, path: &Path, follow_links: bool) -> Result<(File, OsString), SyncError> {
    let refuse = |reason| SyncError::Untrusted {
        path: path.to_owned(),
        reason,
    };
    let relative = below_anchor(trust, path)
        .ok_or_else(|| refuse("must be an absolute path inside the trusted root"))?;
    let mut pending = VecDeque::new();
    push_front(&mut pending, relative);
    let anchor = File::from(
        open(trust.anchor.as_path(), folder_flags(), Mode::empty())
            .map_err(io_error("opening the trusted root for", path))?,
    );
    let checked = anchor
        .metadata()
        .map_err(io_error("inspecting the trusted root for", path))?;
    if !trusted_folder(&checked, trust.owner) {
        return Err(refuse("starts in a folder that is not root's alone"));
    }
    let mut folders = vec![anchor];
    let mut links = 0_usize;
    while let Some(step) = pending.pop_front() {
        let name = match step {
            Step::Up => {
                if folders.len() > 1 {
                    folders.pop();
                }
                continue;
            }
            Step::Name(name) => name,
        };
        let Some(folder) = folders.last() else {
            return Err(refuse("left the trusted root"));
        };
        let found = match fstatat(folder, name.as_os_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            // A missing last entry is the caller's to create or to report.
            Err(Errno::ENOENT) if pending.is_empty() => None,
            result => Some(kind(&result.map_err(io_error("inspecting", path))?)),
        };
        if found == Some(SFlag::S_IFLNK) {
            if !follow_links {
                return Err(refuse("passes through a symbolic link"));
            }
            links += 1;
            if links > MAX_LINKS {
                return Err(refuse("passes through too many symbolic links"));
            }
            let target = PathBuf::from(
                readlinkat(folder, name.as_os_str())
                    .map_err(io_error("reading a link in", path))?,
            );
            if target.is_absolute() {
                let relative = below_anchor(trust, &target)
                    .ok_or_else(|| refuse("has a link that leaves the trusted root"))?;
                folders.truncate(1);
                push_front(&mut pending, relative);
            } else {
                push_front(&mut pending, &target);
            }
        } else if pending.is_empty() {
            let Some(folder) = folders.pop() else {
                return Err(refuse("left the trusted root"));
            };
            return Ok((folder, name));
        } else if found == Some(SFlag::S_IFDIR) {
            let child = File::from(
                openat(folder, name.as_os_str(), folder_flags(), Mode::empty())
                    .map_err(io_error("opening a folder in", path))?,
            );
            let checked = child
                .metadata()
                .map_err(io_error("inspecting a folder in", path))?;
            if !trusted_folder(&checked, trust.owner) {
                return Err(refuse(
                    "passes through a folder that root does not own or that others can write",
                ));
            }
            folders.push(child);
        } else {
            return Err(refuse("passes through something that is not a folder"));
        }
    }
    Err(refuse("names a folder, not a file"))
}

/// The device and inode of an opened file or folder.
fn identity(metadata: &Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

/// The destination folder as found before anything is written.
struct Destination {
    /// The trusted folder that holds (or will hold) the destination.
    parent: File,
    /// The destination's name in `parent`.
    name: OsString,
    /// The destination folder, when it already exists.
    existing: Option<File>,
    /// The path as given, for messages.
    path: PathBuf,
}

/// Find the destination folder without creating it. No link is followed on
/// the way or at the end; an entry there that is not a folder is refused.
fn locate_destination(trust: &Trust, path: &Path) -> Result<Destination, SyncError> {
    let (parent, name) = walk(trust, path, false)?;
    let existing = match fstatat(&parent, name.as_os_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
        Err(Errno::ENOENT) => None,
        Err(error) => return Err(io_error("inspecting", path)(error)),
        Ok(entry) if kind(&entry) == SFlag::S_IFDIR => Some(File::from(
            openat(&parent, name.as_os_str(), folder_flags(), Mode::empty())
                .map_err(io_error("opening", path))?,
        )),
        Ok(_) => {
            return Err(SyncError::Untrusted {
                path: path.to_owned(),
                reason: "is not a folder",
            });
        }
    };
    Ok(Destination {
        parent,
        name,
        existing,
        path: path.to_owned(),
    })
}

/// Read one source file through a trusted walk, refusing a file in (or of)
/// the destination folder, one others can write, or one over the size limit.
fn read_source(
    trust: &Trust,
    path: &Path,
    destination: Option<&File>,
) -> Result<Zeroizing<Vec<u8>>, SyncError> {
    let (folder, name) = walk(trust, path, true)?;
    if let Some(destination) = destination {
        let destination = destination
            .metadata()
            .map_err(io_error("inspecting the destination for", path))?;
        let folder = folder
            .metadata()
            .map_err(io_error("inspecting the folder of", path))?;
        if identity(&destination) == identity(&folder) {
            return Err(SyncError::SameAsDestination {
                path: path.to_owned(),
            });
        }
    }
    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
    let file = File::from(
        openat(&folder, name.as_os_str(), flags, Mode::empty())
            .map_err(io_error("opening", path))?,
    );
    let metadata = file.metadata().map_err(io_error("inspecting", path))?;
    if !metadata.is_file() {
        return Err(SyncError::Untrusted {
            path: path.to_owned(),
            reason: "is not a regular file",
        });
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(SyncError::Untrusted {
            path: path.to_owned(),
            reason: "can be written by group or other accounts",
        });
    }
    // A hard link of a copy, kept elsewhere, is still the copy.
    if let Some(destination) = destination {
        for copy in [CERTIFICATE_NAME, KEY_NAME] {
            if fstatat(destination, copy, AtFlags::AT_SYMLINK_NOFOLLOW)
                .is_ok_and(|entry| (entry.st_dev, entry.st_ino) == identity(&metadata))
            {
                return Err(SyncError::SameAsDestination {
                    path: path.to_owned(),
                });
            }
        }
    }
    read_bounded(file, &metadata, path)
}

/// Read a whole regular file of at most [`PRIVATE_FILE_LIMIT`] bytes.
///
/// The buffer is sized up front so it never moves, and it is wiped when
/// dropped: one of these files is a private key.
fn read_bounded(
    file: File,
    metadata: &Metadata,
    path: &Path,
) -> Result<Zeroizing<Vec<u8>>, SyncError> {
    let too_large = || SyncError::TooLarge {
        path: path.to_owned(),
    };
    if metadata.len() > PRIVATE_FILE_LIMIT as u64 {
        return Err(too_large());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(PRIVATE_FILE_LIMIT + 1));
    file.take(PRIVATE_FILE_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error("reading", path))?;
    if bytes.len() > PRIVATE_FILE_LIMIT {
        return Err(too_large());
    }
    Ok(bytes)
}

/// Create the destination folder if it is missing, and make sure it is
/// `owner:<server group>` 0750 before anything is written into it.
///
/// It is created with mode 0750 in the `mkdirat` call itself, so it is never
/// wider than that, even for a moment. An existing folder must already
/// belong to root; its group is corrected and its mode set to exactly 0750.
fn prepare_destination(
    destination: Destination,
    trust: &Trust,
    request: &Request,
) -> Result<File, SyncError> {
    let Destination {
        parent,
        name,
        existing,
        path,
    } = destination;
    let folder = if let Some(folder) = existing {
        folder
    } else {
        mkdirat(
            &parent,
            name.as_os_str(),
            Mode::from_bits_truncate(FOLDER_MODE),
        )
        .map_err(io_error("creating", &path))?;
        parent
            .sync_all()
            .map_err(io_error("syncing the folder above", &path))?;
        File::from(
            openat(&parent, name.as_os_str(), folder_flags(), Mode::empty())
                .map_err(io_error("opening", &path))?,
        )
    };
    let metadata = folder.metadata().map_err(io_error("inspecting", &path))?;
    if metadata.uid() != trust.owner {
        return Err(SyncError::Untrusted {
            path,
            reason: "belongs to an account other than root",
        });
    }
    if metadata.gid() != request.server_gid {
        fchown(&folder, None, Some(Gid::from_raw(request.server_gid)))
            .map_err(io_error("setting the group of", &path))?;
    }
    // Always, and after the group change: a group change can clear mode
    // bits, and the mode read above is from before it.
    fchmod(&folder, Mode::from_bits_truncate(FOLDER_MODE))
        .map_err(io_error("setting the mode of", &path))?;
    let metadata = folder.metadata().map_err(io_error("inspecting", &path))?;
    if (metadata.uid(), metadata.gid(), metadata.mode() & 0o7777)
        != (trust.owner, request.server_gid, FOLDER_MODE)
    {
        return Err(SyncError::Untrusted {
            path,
            reason: "could not be given its owner, group and mode",
        });
    }
    Ok(folder)
}

/// The names in a folder, without `.` and `..`.
fn names(folder: &File) -> io::Result<Vec<OsString>> {
    let mut entries = Dir::openat(folder, ".", folder_flags(), Mode::empty())?;
    let mut names = Vec::new();
    for entry in entries.iter() {
        let name = entry?.file_name().to_bytes().to_owned();
        if !matches!(name.as_slice(), b"." | b"..") {
            names.push(OsStr::from_bytes(&name).to_owned());
        }
    }
    Ok(names)
}

/// Remove scratch files a killed earlier run left behind. Best effort: a
/// leftover costs a few bytes, and the copy goes on either way.
fn remove_scratch(folder: &File) {
    let Ok(found) = names(folder) else {
        return;
    };
    for name in found {
        if name.as_bytes().starts_with(SCRATCH_PREFIX.as_bytes()) {
            let _ = unlinkat(folder, name.as_os_str(), UnlinkatFlags::NoRemoveDir);
        }
    }
}

/// Whether `name` in the destination already holds exactly `data`, owned by
/// the server account and group with mode 0400.
fn in_place(folder: &File, name: &str, data: &[u8], request: &Request) -> bool {
    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
    let Ok(file) = openat(folder, name, flags, Mode::empty()).map(File::from) else {
        return false;
    };
    let Ok(metadata) = file.metadata() else {
        return false;
    };
    let owned = metadata.is_file()
        && (metadata.uid(), metadata.gid()) == (request.server_uid, request.server_gid)
        && metadata.mode() & 0o7777 == FILE_MODE
        && metadata.len() == data.len() as u64;
    owned && read_bounded(file, &metadata, Path::new(name)).is_ok_and(|bytes| *bytes == data)
}

/// Write `data` to a new scratch file in `folder`, owned by the server
/// account with mode 0400, and sync it. Returns the scratch name.
///
/// The file is created with `O_EXCL` and mode 0400, so it is never readable
/// by anyone but its owner, and root's folder lets nobody else in.
fn stage(folder: &File, data: &[u8], request: &Request) -> Result<OsString, SyncError> {
    let name = OsString::from(format!("{SCRATCH_PREFIX}{}", uuid::Uuid::new_v4()));
    let path = Path::new(&name);
    let flags =
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mut file = File::from(
        openat(
            folder,
            name.as_os_str(),
            flags,
            Mode::from_bits_truncate(FILE_MODE),
        )
        .map_err(io_error("creating", path))?,
    );
    let written = (|| -> io::Result<()> {
        fchown(
            &file,
            Some(Uid::from_raw(request.server_uid)),
            Some(Gid::from_raw(request.server_gid)),
        )?;
        // The umask may have narrowed the create mode; this sets it exactly.
        fchmod(&file, Mode::from_bits_truncate(FILE_MODE))?;
        file.write_all(data)?;
        file.sync_all()?;
        let metadata = file.metadata()?;
        if (metadata.uid(), metadata.gid(), metadata.mode() & 0o7777)
            != (request.server_uid, request.server_gid, FILE_MODE)
        {
            return Err(io::Error::other("the copy did not take its owner and mode"));
        }
        Ok(())
    })();
    match written {
        Ok(()) => Ok(name),
        Err(error) => {
            let _ = unlinkat(folder, name.as_os_str(), UnlinkatFlags::NoRemoveDir);
            Err(io_error("writing", path)(error))
        }
    }
}

/// Publish both copies: stage both, rename the certificate into place, then
/// the key, then sync the folder.
///
/// Two renames cannot be one atomic step, so for the time between them a
/// reader sees the new certificate with the old key. Both files are fully
/// written and synced before the first rename, so that window is one rename
/// call long, and the reload is requested only after both. The order does not
/// widen it: either order leaves one rename in which the pair is mixed.
/// Certificate first matches the order the server reads them. A crash between
/// the renames leaves a mixed pair on disk; the next run finds the key not
/// [`in_place`] and publishes both again, and a server that starts in between
/// refuses the mixed pair rather than serving it.
///
/// Rejected: one folder swapped in by a single rename (truly atomic), because
/// the server is configured with fixed file paths in the unit, and pointing
/// them through a link would undo the server's own no-link rule for these
/// files.
fn publish(
    folder: &File,
    certificate: &[u8],
    key: &[u8],
    request: &Request,
) -> Result<(), SyncError> {
    let staged_certificate = stage(folder, certificate, request)?;
    let staged_key = match stage(folder, key, request) {
        Ok(name) => name,
        Err(error) => {
            let _ = unlinkat(
                folder,
                staged_certificate.as_os_str(),
                UnlinkatFlags::NoRemoveDir,
            );
            return Err(error);
        }
    };
    let renamed = renameat(
        folder,
        staged_certificate.as_os_str(),
        folder,
        CERTIFICATE_NAME,
    )
    .map_err(io_error("publishing", Path::new(CERTIFICATE_NAME)))
    .and_then(|()| {
        renameat(folder, staged_key.as_os_str(), folder, KEY_NAME)
            .map_err(io_error("publishing", Path::new(KEY_NAME)))
    });
    if let Err(error) = renamed {
        for scratch in [&staged_certificate, &staged_key] {
            let _ = unlinkat(folder, scratch.as_os_str(), UnlinkatFlags::NoRemoveDir);
        }
        return Err(error);
    }
    folder
        .sync_all()
        .map_err(io_error("syncing", &request.destination))
}

/// Ask a running server to reload its TLS files. Returns whether it was
/// running. `systemctl` comes from its fixed root-owned path, never `PATH`.
///
/// A server that stops between the check and the reload makes the reload
/// fail; that is not an error, because it reads the new files when it starts.
fn reload_if_active() -> Result<bool, SyncError> {
    let program = crate::install::systemctl_program()
        .map_err(|error| SyncError::Reload(error.to_string()))?;
    let active = || {
        crate::install::systemctl_command(&program)
            .args(["is-active", "--quiet", SERVER_UNIT])
            .status()
            .is_ok_and(|status| status.success())
    };
    if !active() {
        return Ok(false);
    }
    let reloaded = crate::install::systemctl_command(&program)
        .args(["reload", SERVER_UNIT])
        .status()
        .map_err(|error| SyncError::Reload(format!("could not run systemctl: {error}")))?;
    if reloaded.success() {
        Ok(true)
    } else if active() {
        Err(SyncError::Reload(format!(
            "systemctl reload {SERVER_UNIT} failed ({reloaded}); the copies are in place"
        )))
    } else {
        Ok(false)
    }
}

/// Walk, pair, size, link and option tests, run as a normal account standing in for root.
#[cfg(test)]
#[path = "tls_sync_tests.rs"]
mod tests;
