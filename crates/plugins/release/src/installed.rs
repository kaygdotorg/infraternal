//! Root's record of which releases are installed, and the request and result files the
//! unprivileged server and the root release helper trade (D436, #892).
//!
//! The server runs as its own unprivileged account and must never write a binary it
//! runs. Releases are installed by a small root program, `infraternal __release-install`,
//! into the root-owned folder `/var/lib/infraternal/releases` (0755). This module holds
//! the three small JSON files that folder and the server's folder share, so the root
//! helper, the server and the app file server read the same schema:
//!
//! ```text
//! /var/lib/infraternal/releases/
//!   installed.json   [`Installed`], root 0644: current, previous, trial and channel
//!   result.json      [`Answer`], root 0644: the answer to the last request
//!   .lock            root 0600; only root takes it (lock order: updates/.lock first)
//!   current -> <v>   root symlink to the committed release
//!   <v>/             one verified release, 0755 folders and 0644 files (binary 0755)
//! /var/lib/infraternal/server/updates/
//!   request          [`Request`], written by the server (`request.tmp`, then renamed)
//! ```
//!
//! **Why here.** The schema lives in the release plugin because every reader already
//! depends on it: the `infraternal` binary (the helper and the root CLI), the server's
//! update code and the app file server. A copy per reader would drift.
//!
//! **Writing.** Only root writes `installed.json` and `result.json`, always through
//! [`write_record`]: a fresh temporary file, an explicit `fchmod` to 0644 (so the umask
//! never decides who can read it), `fsync`, `renameat` over the old name, then an
//! `fsync` of the folder. A reader therefore sees the old record or the new one, never
//! a torn one. Temporary names start with [`TEMP_PREFIX`], which the helper sweeps under
//! its lock.
//!
//! **Reading.** [`read_record`] opens without following a link and accepts only a
//! regular file with one link, owned by the expected account, that no group or other
//! can write, of at most [`MAX_RECORD`] bytes. Parsing refuses unknown fields and any
//! version that is not exactly one stable or edge release name.
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsStr,
    fs::{File, Permissions},
    io::{self, Read, Write},
    os::{
        fd::AsFd,
        unix::fs::{MetadataExt, PermissionsExt},
    },
};

/// The name of root's installed-release record inside the root release folder.
pub const INSTALLED_FILE: &str = "installed.json";
/// The name of the helper's answer inside the root release folder.
pub const RESULT_FILE: &str = "result.json";
/// The name of the server's request inside `server/updates/`.
pub const REQUEST_FILE: &str = "request";
/// The lock file inside the root release folder. Root only (0600); the order is always
/// the server's `updates/.lock` first, then this one (plan r7 J2).
pub const LOCK_FILE: &str = ".lock";
/// The name of the `current` symlink inside the root release folder.
pub const CURRENT_LINK: &str = "current";
/// The prefix of every temporary entry root makes inside the release folder: a release
/// being staged (`.tmp-<uuid>/`) or a record being written. Anything with this prefix
/// is abandoned work once the lock is held, and the helper removes it.
pub const TEMP_PREFIX: &str = ".tmp-";
/// The largest record, request or result accepted, in bytes. Real ones are under 300.
pub const MAX_RECORD: u64 = 4096;
/// The longest request id, in bytes.
pub const MAX_ID: usize = 64;
/// The mode of every record root writes: readable by the server and the app file server.
pub const RECORD_MODE: u32 = 0o644;

/// Root's record of the installed releases (`installed.json`).
///
/// `current` is what the `current` link names and what starts at boot. `previous` is
/// the release that ran before the last commit, kept on disk for a root rollback.
/// `trial` is a staged release the server is trying and has not committed. `channel`
/// is the channel root accepts new releases from; the root CLI changes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Installed {
    /// The committed release, for example `edge-20261201T000000Z`.
    pub current: String,
    /// The release committed before `current`, if it is still kept.
    pub previous: Option<String>,
    /// The staged release under trial, if any.
    pub trial: Option<String>,
    /// The channel new releases must come from: `stable` or `edge`.
    pub channel: String,
}

impl Installed {
    /// Check that every version is a valid release name, the channel is known, and the
    /// three versions do not overlap in a way the helper never writes.
    /// # Errors
    /// A fixed reason naming the rule that failed.
    pub fn validate(&self) -> Result<(), &'static str> {
        let valid =
            |version: &str| infraternal_plugin_api::release_version::channel(version).is_some();
        if !valid(&self.current) {
            return Err("installed.json names an invalid current release");
        }
        if self.previous.as_deref().is_some_and(|v| !valid(v)) {
            return Err("installed.json names an invalid previous release");
        }
        if self.trial.as_deref().is_some_and(|v| !valid(v)) {
            return Err("installed.json names an invalid trial release");
        }
        if !matches!(self.channel.as_str(), "stable" | "edge") {
            return Err("installed.json names an unknown channel");
        }
        if self.trial.as_deref() == Some(self.current.as_str())
            || self.previous.as_deref() == Some(self.current.as_str())
        {
            return Err("installed.json repeats the current release");
        }
        Ok(())
    }

    /// Whether `version` is one root must keep on disk: `current`, `previous` or `trial`.
    #[must_use]
    pub fn keeps(&self, version: &str) -> bool {
        self.current == version
            || self.previous.as_deref() == Some(version)
            || self.trial.as_deref() == Some(version)
    }

    /// Parse and validate `installed.json` bytes.
    /// # Errors
    /// The bytes are not one well-formed record, or [`Self::validate`] refuses it.
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let record: Self =
            serde_json::from_slice(bytes).map_err(|_| "installed.json is malformed")?;
        record.validate()?;
        Ok(record)
    }
}

/// What the server asks the root helper to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    /// Copy, verify and unpack `server/updates/staged/` into `releases/<v>` as the trial.
    Stage,
    /// Make the trial `<v>` the current release.
    Commit,
    /// Drop the trial `<v>` and remove its uncommitted folder.
    Abort,
}

/// One request from the server (`server/updates/request`).
///
/// The server writes it as `request.tmp` and renames it, so the helper never sees half
/// a request. `id` is a fresh value the server picks; it waits for an [`Answer`] with
/// the same `id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The server's id for this request: 1 to [`MAX_ID`] of `[A-Za-z0-9-]`.
    pub id: String,
    /// What to do.
    pub op: Op,
    /// The release the operation is about. For `stage` it must equal the signed
    /// `VERSION` of the staged release.
    pub version: String,
}

impl Request {
    /// Parse and validate a request.
    /// # Errors
    /// Not one well-formed request, a bad id, or a version that is not a release name.
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let request: Self =
            serde_json::from_slice(bytes).map_err(|_| "the request is malformed")?;
        if !valid_id(&request.id) {
            return Err("the request id is malformed");
        }
        if infraternal_plugin_api::release_version::channel(&request.version).is_none() {
            return Err("the request names an invalid release");
        }
        Ok(request)
    }

    /// The id of a request that failed [`Self::parse`], when one can still be read, so
    /// the waiting server gets its refusal instead of a timeout.
    #[must_use]
    pub fn salvage_id(bytes: &[u8]) -> Option<String> {
        let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        let id = value.get("id")?.as_str()?;
        valid_id(id).then(|| id.to_owned())
    }
}

/// Whether `id` is 1 to [`MAX_ID`] bytes of `[A-Za-z0-9-]`.
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// How the helper finished a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// The operation ran, or had already run (commit and abort are idempotent).
    Done,
    /// The request was refused before anything changed: a bad signature, an older
    /// version, an open trial, an unsafe file and so on.
    Refused,
    /// The operation failed part way, for example out of disk space. Partial work is
    /// removed, now or under the next request's lock.
    Failed,
}

/// The helper's answer (`releases/result.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    /// The request's id, or empty when the request was too broken to carry one.
    pub id: String,
    /// How it finished.
    pub outcome: Verdict,
    /// A plain-language reason when the outcome is not [`Verdict::Done`].
    pub error: Option<String>,
}

impl Answer {
    /// Parse a result, as the server reads it.
    /// # Errors
    /// Not one well-formed result.
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        serde_json::from_slice(bytes).map_err(|_| "result.json is malformed")
    }
}

/// Read the record `name` inside the open folder `dir`, without following a link.
///
/// Returns `None` when it does not exist. Accepts only a regular file with one link,
/// owned by `owner`, that no group or other can write, of at most [`MAX_RECORD`] bytes.
/// Pass root's uid (0) for `installed.json` and `result.json`; tests pass their own.
/// # Errors
/// The entry is something else (a link, a folder, a FIFO, a hard link), owned by
/// someone else, too large, or unreadable.
pub fn read_record(dir: &File, name: &str, owner: u32) -> io::Result<Option<Vec<u8>>> {
    Ok(read_record_identified(dir, name, owner)?.map(|record| record.bytes))
}

/// A record [`read_record_identified`] read, with the identity of the file it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The device the file lives on.
    pub dev: u64,
    /// Its inode number. Root replaces a record by renaming a new file over it, so a new
    /// answer always arrives as a new inode.
    pub ino: u64,
    /// The file's bytes, at most [`MAX_RECORD`].
    pub bytes: Vec<u8>,
}

/// [`read_record`], also returning the `(device, inode)` of the file read.
///
/// The server uses the identity to tell a fresh `result.json` from the one that was there
/// before it sent its request (see `helper`), which matters for an answer the helper could
/// not tie to a request id.
/// # Errors
/// As [`read_record`].
pub fn read_record_identified(dir: &File, name: &str, owner: u32) -> io::Result<Option<Record>> {
    use nix::{fcntl::OFlag, sys::stat::Mode};
    let fd = match nix::fcntl::openat(
        dir.as_fd(),
        name,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(nix::errno::Errno::ENOENT) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let file = File::from(fd);
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != owner
        || metadata.mode() & 0o022 != 0
        || metadata.len() > MAX_RECORD
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the record is not a single private file of the expected owner and size",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD + 1).read_to_end(&mut bytes)?;
    if !u64::try_from(bytes.len()).is_ok_and(|length| length <= MAX_RECORD) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the record is too large",
        ));
    }
    Ok(Some(Record {
        dev: metadata.dev(),
        ino: metadata.ino(),
        bytes,
    }))
}

/// Read and parse `installed.json` from the open root release folder `releases`.
///
/// Returns `None` before the helper has been seeded (`server init --system` writes the
/// first record).
/// # Errors
/// As [`read_record`], or a record [`Installed::parse`] refuses.
pub fn read_installed(releases: &File, owner: u32) -> io::Result<Option<Installed>> {
    read_record(releases, INSTALLED_FILE, owner)?
        .map(|bytes| {
            Installed::parse(&bytes)
                .map_err(|reason| io::Error::new(io::ErrorKind::InvalidData, reason))
        })
        .transpose()
}

/// Replace the record `name` inside the open folder `dir` with `bytes`, atomically and
/// durably, as a 0644 file.
///
/// The steps are: create `.tmp-<name>-<uuid>` (exclusive, never following a link),
/// write, `fchmod` 0644, `fsync`, `renameat` over `name`, `fsync` the folder. A crash
/// leaves either the old record or the new one, plus at most one temporary file that
/// the next locked run sweeps. The caller holds the folder's lock.
/// # Errors
/// Any step failed; the temporary file is removed before returning.
pub fn write_record(dir: &File, name: &str, bytes: &[u8]) -> io::Result<()> {
    use nix::{fcntl::OFlag, sys::stat::Mode};
    let temp = format!("{TEMP_PREFIX}{name}-{}", uuid::Uuid::new_v4().simple());
    let fd = nix::fcntl::openat(
        dir.as_fd(),
        OsStr::new(&temp),
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::S_IRUSR | Mode::S_IWUSR,
    )?;
    let mut file = File::from(fd);
    let written = (|| {
        file.write_all(bytes)?;
        file.set_permissions(Permissions::from_mode(RECORD_MODE))?;
        file.sync_all()?;
        nix::fcntl::renameat(
            dir.as_fd(),
            OsStr::new(&temp),
            dir.as_fd(),
            OsStr::new(name),
        )?;
        Ok::<(), io::Error>(())
    })();
    if let Err(error) = written {
        let _ = nix::unistd::unlinkat(
            dir.as_fd(),
            OsStr::new(&temp),
            nix::unistd::UnlinkatFlags::NoRemoveDir,
        );
        return Err(error);
    }
    dir.sync_all()
}

/// Serialise `value` as one line of JSON and write it with [`write_record`].
/// # Errors
/// As [`write_record`].
pub fn write_json<T: Serialize>(dir: &File, name: &str, value: &T) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "the record could not be encoded",
        )
    })?;
    bytes.push(b'\n');
    write_record(dir, name, &bytes)
}

/// Unit checks for parsing and the atomic record writer.
#[cfg(test)]
#[path = "installed_tests.rs"]
mod tests;
