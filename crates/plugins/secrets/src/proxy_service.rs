//! Runs one request after checking the account grant and the key's host policy (D415).
//!
//! The audit worker syncs complete rows in groups. A request waits for durable
//! admission before key use and for a durable final row before reply delivery.
//! The worker starts as soon as there is work. Appends during a sync share the next one.
//! Shutdown attempts to flush pending writes before the worker exits.
//!
//! # Audit file layout and power-loss argument
//!
//! The audit file is a run of complete rows, each ending in a newline, followed by
//! zero padding. A row is JSON text, so it holds no zero byte. The end of data is the
//! first zero byte. Rows are written by offset over the padding, never appended.
//!
//! Why a sync is cheap. The padding is real written zeros, not a hole, and the file
//! grows by one `AUDIT_CHUNK_LEN` at a time. Between growths a row only overwrites blocks
//! that already exist, so `fdatasync` has no file size or block map to commit and
//! ext4 skips the journal commit. A growth is written without a sync of its own. The
//! next sync after it flushes the zeros, the new size and the row together, so no
//! append waits while the zeros are forced to disk.
//!
//! Why an acknowledged row survives a power loss. A request continues only after the
//! worker's `fdatasync` returned for a ticket taken after the row was written. That
//! call flushes every dirty page of the file, so it covers this row, every earlier
//! row and the zeros around them. The argument assumes the disk writes one sector
//! atomically, as an append-only log does when it rewrites the last partial block.
//!
//! What a power loss can leave behind. Rows that were written but not yet
//! acknowledged may reach the disk in any subset of sectors, so the file can hold a
//! row cut short, a hole of zeros, and complete or partial rows after the hole.
//!
//! How the writer recovers when it opens the file. It reads the zero padding from the
//! end of the file backwards and then at most one `AUDIT_CHUNK_LEN` of data before it
//! (an unsynced group cannot leave more: that holds only while the connection limit
//! times two rows times `MAX_AUDIT_ROW_BYTES` fits in one chunk, which `proxy_node`
//! asserts at compile time). The committed rows end at the last newline
//! before the first zero byte in that window. Every byte after it is leftover and is
//! zeroed, so a new row never joins it. Zeroing is always safe when the leftover holds
//! no whole row that parses, because only unacknowledged rows are cut or scattered:
//! a row is acknowledged only after its sync, and a sync covers all earlier bytes.
//!
//! When the leftover does hold a whole row that parses, the file is not a plain crash
//! leftover but possibly damage by the disk or file system that moved an acknowledged
//! row. The writer then never erases it. It renames the file to
//! `<name>.damaged-<UTC time>`, starts a new file, and writes a first row with result
//! `log_set_aside` whose key name is the kept file. The listing therefore shows that
//! an earlier log was set aside. A write after open that meets such a file fails with
//! an error until the next open.
//!
//! How readers behave. A reader takes the window of the last 256 KiB of data and cuts
//! it at the first zero byte inside that window. It does not look beyond the window
//! for an earlier zero, so behind a hole it can show unacknowledged rows that the next
//! open will clear. A damaged complete line before the zero makes the listing fail
//! with an error. It is never shown as a row, and a prefix with no newline is dropped.

use crate::{
    proxy_http::{Client, HttpsEndpoint, Outcome, PreparedConnection},
    proxy_policy::{
        Authority, Credential, Destination, Grant, HostChoice, MeshPeer, PrivateOrigin, Refusal,
        RenewalKey,
    },
    proxy_reply::Reply,
    proxy_vault::{HostMode, ProxyVault, VaultFailure},
};
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Response, StatusCode};
use nix::fcntl::{Flock, FlockArg};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read as _, Seek as _, SeekFrom, Write as _},
    path::PathBuf,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Limit the size of one body accepted by this HTTP slice.
const MAX_BODY: usize = 1024 * 1024;
/// Limit a recent page's disk read, including a possible incomplete first row.
const MAX_RECENT_AUDIT_BYTES: u64 = 256 * 1024;
/// Default list size for the local audit command.
const RECENT_USES: usize = 100;

/// Input from the authenticated mesh HTTP listener.
pub struct Use<'a> {
    /// Peer and current role from trusted transport metadata.
    pub caller: MeshPeer,
    /// Short account credential presented over the authenticated channel.
    pub credential: &'a Credential,
    /// The requested method and HTTPS URL, checked against the local key policy.
    pub destination: &'a Destination<'a>,
    /// Only the body crosses to the approved HTTPS service.
    pub body: Bytes,
}

/// Fixed outcomes stored in the local audit log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UseResult {
    /// The request was refused before outreach.
    Refused,
    /// Admission was written before key use. With no result, the outcome is unknown.
    Started,
    /// Acknowledged by the upstream service.
    Acknowledged,
    /// The local vault or the upstream failed, or the grant was cancelled.
    Failed,
    /// An unknown host needs a decision in the app.
    HostReviewRequired,
    /// A previous use has already asked for the same key and host decision.
    HostReviewPending,
    /// The approved decision made this a stored host.
    HostAllowedAlways,
    /// One approval was spent without storing the host.
    HostAllowedOnce,
    /// The host or global key policy refused this use.
    HostDenied,
    /// Recovery found a damaged log, kept it under another name and started this one.
    /// The row's key name is the kept file's name.
    LogSetAside,
    /// Durable intent before changing the key's global mode.
    KeyModeChangeStarted(HostMode),
    /// The local operator changed the key's global host mode.
    KeyModeChanged(HostMode),
}

impl From<Outcome> for UseResult {
    /// Keep the upstream's fixed result category, leaving all HTTP data at the sender.
    fn from(outcome: Outcome) -> Self {
        match outcome {
            Outcome::Acknowledged => Self::Acknowledged,
            Outcome::UpstreamFailure => Self::Failed,
        }
    }
}

/// A local diagnostic record with no credential, request bytes or reply data.
#[derive(Clone, Serialize, Deserialize)]
pub struct AuditRow {
    /// Joins the admission and result rows of one use.
    pub request: [u8; 16],
    /// The account named by the selected grant.
    #[serde(default)]
    pub uid: u32,
    /// Human name chosen at the grant request.
    #[serde(default)]
    pub account_name: String,
    /// Mesh inventory name captured when the grant was requested.
    #[serde(default)]
    pub node_name: String,
    /// Authenticated requesting mesh node.
    pub node: u64,
    /// The key name approved in the app.
    pub key_name: String,
    /// Approved HTTPS origin, with its effective port and no path or request data.
    pub host: Option<PrivateOrigin>,
    /// Recording time in UTC seconds.
    pub time: i64,
    /// Local result, independent of upstream status text and data.
    pub result: UseResult,
}

/// Private append-only audit log held on the proxy node.
struct Audit {
    /// Reopened read-only to list rows without moving the writer.
    path: PathBuf,
    /// Serializes writes and hides an uncommitted tail from readers.
    file: Mutex<AuditFile>,
    /// The disk barrier runs independently of kernel writes and request cancellation.
    sync: AuditSync,
}

/// Bytes added to the audit file whenever its zero padding runs out.
///
/// Rows are written over zeroed, already allocated blocks. A sync of such a
/// block needs no file-size or block-map change, so ext4 skips the journal commit.
const AUDIT_CHUNK_LEN: usize = 1024 * 1024;

/// Rows one admitted use can leave unsynced: its admission row and its final row.
///
/// Only the Linux proxy node checks this bound (the proxy node runs on Linux only), so
/// other targets leave it out rather than carry an unused constant.
#[cfg(target_os = "linux")]
pub(crate) const AUDIT_ROWS_PER_USE: usize = 2;

/// Largest row `append` accepts. Real rows are far smaller. The limit makes the bound on
/// unsynced bytes true by construction, so `find_tail` may read one `AUDIT_CHUNK_LEN`.
pub(crate) const MAX_AUDIT_ROW_BYTES: usize = 8 * 1024;

/// The most unsynced bytes the writer's recovery has to look back over.
///
/// A power loss can leave only rows that were written but not yet synced. Every open
/// connection holds at most `AUDIT_ROWS_PER_USE` of them, so the bound is the connection
/// limit times rows times row size. `proxy_node` asserts, at compile time, that it fits
/// in `AUDIT_CHUNK_LEN`, so raising the connection limit cannot silently break recovery.
///
/// Only the Linux proxy node checks this bound (the proxy node runs on Linux only), so
/// other targets leave it out rather than carry an unused constant.
#[cfg(target_os = "linux")]
pub(crate) const AUDIT_UNSYNCED_LIMIT: usize = AUDIT_CHUNK_LEN;

/// Where recovery found the end of the committed rows.
enum Tail {
    /// New rows go at this offset. Anything after it has been cleared.
    At(u64),
    /// Bytes after a hole hold a whole row. Keep the file as it is.
    Damaged,
}

/// The open audit file and the offset of its first unused byte.
///
/// The file is a run of complete newline-ended rows followed by zero padding.
/// JSON text never holds a zero byte, so the first zero byte is the end of data.
struct AuditFile {
    /// The shared descriptor. It is not opened for append: rows go to `tail` by offset.
    file: File,
    /// Cached end of data. Verified against the file before each append.
    tail: u64,
}

/// The group barrier tracks the highest appended and durable rows.
#[derive(Default)]
struct SyncState {
    /// Highest ticket assigned after a complete append.
    written: u64,
    /// Highest ticket covered by a successful disk barrier.
    durable: u64,
    /// Stop accepting requests after a disk error. Reopening checks the file again.
    failed: bool,
    /// Ask the detached worker to flush pending writes and stop on close.
    closed: bool,
}

/// A dedicated disk sync worker. It never takes the request path's file lock.
struct AuditSync {
    /// Bounded state shared with the append path.
    state: Arc<(Mutex<SyncState>, Condvar)>,
}

impl AuditSync {
    /// Start a worker whose sync callback runs without blocking other appends.
    fn start(mut sync: impl FnMut() -> io::Result<()> + Send + 'static) -> io::Result<Self> {
        let state = Arc::new((Mutex::new(SyncState::default()), Condvar::new()));
        let worker = Arc::clone(&state);
        std::thread::Builder::new()
            .name("proxy-audit-sync".to_owned())
            .spawn(move || {
                let (lock, wake) = &*worker;
                let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
                loop {
                    if state.written == state.durable {
                        if state.closed {
                            return;
                        }
                        state = wake.wait(state).unwrap_or_else(PoisonError::into_inner);
                        continue;
                    }
                    // Only acknowledge tickets assigned before this barrier began.
                    // Later writes schedule their own group even if this sync covers them.
                    let group = state.written;
                    drop(state);
                    let synced = sync();
                    state = lock.lock().unwrap_or_else(PoisonError::into_inner);
                    if synced.is_err() {
                        state.failed = true;
                        wake.notify_all();
                        drop(state);
                        let _ = writeln!(
                            io::stderr().lock(),
                            "<3>infraternal credential proxy stopped accepting requests after an audit disk sync failed"
                        );
                        return;
                    }
                    state.durable = group;
                    wake.notify_all();
                }
            })?;
        Ok(Self { state })
    }

    /// Return the worker state for checking admission or scheduling a sync.
    fn state(&self) -> MutexGuard<'_, SyncState> {
        self.state.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Refuse new work after the sync worker reports a disk error.
    fn check_admission(&self) -> io::Result<()> {
        if self.state().failed {
            return Err(io::Error::other("proxy audit disk sync failed"));
        }
        Ok(())
    }

    /// Schedule an appended row, notify its waiter, and wait for the shared disk barrier.
    fn wait_for_written(&self, scheduled: impl FnOnce()) -> io::Result<()> {
        let mut state = self.state();
        if state.failed {
            return Err(io::Error::other("proxy audit disk sync failed"));
        }
        let ticket = state
            .written
            .checked_add(1)
            .ok_or_else(|| io::Error::other("proxy audit tickets exhausted"))?;
        let was_idle = state.written == state.durable;
        state.written = ticket;
        if was_idle {
            self.state.1.notify_all();
        }
        scheduled();
        let state = self
            .state
            .1
            .wait_while(state, |state| state.durable < ticket && !state.failed)
            .unwrap_or_else(PoisonError::into_inner);
        if state.durable < ticket {
            return Err(io::Error::other("proxy audit disk sync failed"));
        }
        Ok(())
    }
}

impl Drop for AuditSync {
    /// Request a best-effort flush. The worker is detached and process exit can cut it short.
    fn drop(&mut self) {
        self.state
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed = true;
        self.state.1.notify_one();
    }
}

impl Audit {
    /// Open a new or previous log in the operator's private state directory.
    fn open(path: PathBuf) -> io::Result<Self> {
        let mut file = Self::open_file(&path, true)?;
        let directory = path
            .parent()
            .ok_or_else(|| io::Error::other("missing audit directory"))?;
        File::open(directory)?.sync_all()?;
        let mut set_aside = None;
        let tail = {
            let _guard = Self::lock_disk(&file, FlockArg::LockExclusive)?;
            // A process may have died before it could finish its last row.
            // Keep the complete prefix. Recovery never retries an upstream action.
            match Self::find_tail(&file)? {
                Tail::At(tail) => tail,
                Tail::Damaged => {
                    // Never erase what may be an acknowledged row: keep the file and start a new one.
                    set_aside = Some(Self::set_aside(&path)?);
                    file = Self::open_file(&path, true)?;
                    0
                }
            }
        };
        File::open(directory)?.sync_all()?;
        file.sync_data()?;
        let disk = file.try_clone()?;
        let audit = Self {
            path,
            file: Mutex::new(AuditFile { file, tail }),
            sync: AuditSync::start(move || disk.sync_data())?,
        };
        if let Some(name) = set_aside {
            // The first row of the new file names the old one, so the listing shows it.
            audit.record_set_aside(name)?;
        }
        audit.report_unnamed_kept_logs()?;
        Ok(audit)
    }

    /// Keep a damaged log as `<name>.damaged-<UTC time>` and return the new file name.
    fn set_aside(path: &std::path::Path) -> io::Result<String> {
        let stamp = utc_stamp(now().map_err(|_| io::Error::other("clock unavailable"))?);
        Self::set_aside_at(path, &stamp)
    }

    /// Give the damaged log a name that is not taken yet.
    ///
    /// The name is claimed first by creating an empty file there with `create_new`, which
    /// fails if anything exists. Then the damaged log is renamed over that empty file.
    /// The rename can therefore only ever replace the placeholder this call just made,
    /// never a log kept earlier, whatever the clock says and however many set-asides share
    /// a second. (`renameat2` with `RENAME_NOREPLACE` would do it in one call, but `nix`
    /// offers it only for glibc, the node also builds static for musl, and this crate
    /// forbids `unsafe` for a raw system call. A hard link would leave the file with two
    /// names after a crash, which `open_file` refuses.) A crash between the two steps
    /// leaves an empty placeholder, which the report of unnamed kept logs skips.
    fn set_aside_at(path: &std::path::Path, stamp: &str) -> io::Result<String> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| io::Error::other("audit file name is not text"))?;
        for attempt in 0..1000 {
            let target = if attempt == 0 {
                format!("{name}.damaged-{stamp}")
            } else {
                format!("{name}.damaged-{stamp}-{attempt}")
            };
            let claimed = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path.with_file_name(&target));
            match claimed {
                Ok(_placeholder) => {
                    std::fs::rename(path, path.with_file_name(&target))?;
                    return Ok(target);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::other("too many kept audit logs with one name"))
    }

    /// Write a `log_set_aside` row that names a kept log.
    fn record_set_aside(&self, name: String) -> io::Result<()> {
        self.record_admitted(&AuditRow {
            request: crate::os_random::array()
                .map_err(|_| io::Error::other("random source unavailable"))?,
            uid: 0,
            account_name: String::new(),
            node_name: String::new(),
            node: 0,
            key_name: name,
            host: None,
            time: now().map_err(|_| io::Error::other("clock unavailable"))?,
            result: UseResult::LogSetAside,
        })
    }

    /// Name every kept log that no row of this log names.
    ///
    /// A power loss after a set-aside but before its first row was durable leaves a kept
    /// file the listing never mentions. The names are normally in the first rows, so the
    /// first 64 KiB is read first and the whole file only when a name is still missing.
    fn report_unnamed_kept_logs(&self) -> io::Result<()> {
        use std::os::unix::fs::FileExt as _;
        let Some(directory) = self.path.parent() else {
            return Ok(());
        };
        let Some(name) = self.path.file_name().and_then(|name| name.to_str()) else {
            return Ok(());
        };
        let prefix = format!("{name}.damaged-");
        let mut kept: Vec<String> = std::fs::read_dir(directory)?
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|file| file.starts_with(&prefix))
            // An empty file is a claimed name whose rename never happened.
            .filter(|file| std::fs::metadata(directory.join(file)).is_ok_and(|meta| meta.len() > 0))
            .collect();
        if kept.is_empty() {
            return Ok(());
        }
        let writer = self
            .file
            .lock()
            .map_err(|_| io::Error::other("proxy audit unavailable"))?;
        let length = Self::data_end(&writer.file)?;
        for limit in [64 * 1024, u64::MAX] {
            let mut block = vec![0_u8; usize::try_from(length.min(limit)).unwrap_or(usize::MAX)];
            writer.file.read_exact_at(&mut block, 0)?;
            for line in block.split(|byte| *byte == b'\n') {
                if let Ok(row) = serde_json::from_slice::<AuditRow>(line)
                    && row.result == UseResult::LogSetAside
                {
                    kept.retain(|file| *file != row.key_name);
                }
            }
            if kept.is_empty() || length <= limit {
                break;
            }
        }
        drop(writer);
        for file in kept {
            self.record_set_aside(file)?;
        }
        Ok(())
    }

    /// Check the opened file before using it. A read never creates or repairs the log.
    fn open_file(path: &std::path::Path, writer: bool) -> io::Result<File> {
        #[cfg(unix)]
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
        let mut options = OpenOptions::new();
        options.read(true).write(writer).create(writer);
        #[cfg(unix)]
        options
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK);
        let file = options.open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::other("proxy audit path is not a file"));
        }
        #[cfg(unix)]
        if metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
            || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        {
            return Err(io::Error::other("proxy audit file is not private"));
        }
        Ok(file)
    }

    /// Check sync health for new requests and wait for the row to become durable.
    fn record(&self, row: &AuditRow) -> io::Result<()> {
        self.append(row, true)?;
        self.sync.wait_for_written(|| ())
    }

    /// Try the final append even after an earlier sync error. Require durability for delivery.
    fn record_admitted(&self, row: &AuditRow) -> io::Result<()> {
        self.append(row, false)?;
        self.sync.wait_for_written(|| ())
    }

    /// Keep the stronger disk barrier for an operator's local vault policy change.
    #[cfg(target_os = "linux")]
    fn record_durable(&self, row: &AuditRow) -> io::Result<()> {
        self.append(row, false)?;
        self.file
            .lock()
            .map_err(|_| io::Error::other("proxy audit unavailable"))?
            .file
            .sync_data()
    }

    /// Append one row. Roll back a partial write before a later row can follow it.
    fn append(&self, row: &AuditRow, check_admission: bool) -> io::Result<()> {
        use std::os::unix::fs::FileExt as _;
        let text_len = row.account_name.len()
            + row.node_name.len()
            + row.key_name.len()
            + row.host.as_deref().map_or(0, str::len);
        // Cover JSON escaping without growing the allocation after it holds an origin.
        let mut data = zeroize::Zeroizing::new(Vec::with_capacity(512 + 6 * text_len));
        serde_json::to_writer(&mut *data, row)?;
        data.push(b'\n');
        if data.len() > MAX_AUDIT_ROW_BYTES {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut guard = self
            .file
            .lock()
            .map_err(|_| io::Error::other("proxy audit unavailable"))?;
        let writer = &mut *guard;
        let _disk_guard = Self::lock_disk(&writer.file, FlockArg::LockExclusive)?;
        if check_admission {
            self.sync.check_admission()?;
        }
        // Another process may have set this log aside. Rows written to the kept file would
        // never be listed, so stop until the next open. Checked on every append: an
        // intact kept file passes the tail check below, so the slow path alone never sees it.
        if !Self::is_path_file(&writer.file, &self.path)? {
            return Err(io::Error::other("proxy audit log was replaced"));
        }
        // Another process may have appended, or a torn row may sit at the end.
        if !Self::tail_is_current(&writer.file, writer.tail)? {
            writer.tail = match Self::find_tail(&writer.file)? {
                Tail::At(tail) => tail,
                // Only the next open sets the file aside. Until then, refuse to write.
                Tail::Damaged => return Err(io::Error::other("proxy audit log is damaged")),
            };
        }
        let end = writer.tail + data.len() as u64;
        if end > writer.file.metadata()?.len() {
            Self::grow(&writer.file)?;
        }
        if let Err(error) = writer.file.write_all_at(&data, writer.tail) {
            // Best effort: zero what may have landed so the tail stays at a row boundary.
            let _ = writer
                .file
                .write_all_at(&vec![0_u8; data.len()], writer.tail);
            return Err(error);
        }
        writer.tail = end;
        Ok(())
    }

    /// Length of the byte range `start..end` as a buffer size.
    fn span(start: u64, end: u64) -> io::Result<usize> {
        usize::try_from(end - start).map_err(|_| io::Error::other("proxy audit range too large"))
    }

    /// Add zero padding at the end of the file. It does not sync.
    ///
    /// This is the only append-path step that changes file metadata, and it runs once
    /// per `AUDIT_CHUNK_LEN` bytes of rows. Writing the zeros only fills the page cache
    /// (about a tenth of a millisecond), so the writer lock is held briefly. The next
    /// sync of a row flushes the zeros and the new size with it, so no request pays a
    /// separate disk wait inside the lock.
    fn grow(file: &File) -> io::Result<()> {
        use std::os::unix::fs::FileExt as _;
        let length = file.metadata()?.len();
        file.write_all_at(&vec![0_u8; AUDIT_CHUNK_LEN], length)
    }

    /// Say whether the open file is still the file at `path` (same device and inode).
    fn is_path_file(file: &File, path: &std::path::Path) -> io::Result<bool> {
        use std::os::unix::fs::MetadataExt as _;
        let open = file.metadata()?;
        match std::fs::metadata(path) {
            Ok(named) => Ok(named.dev() == open.dev() && named.ino() == open.ino()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Check that the cached tail still sits right after a committed row.
    fn tail_is_current(file: &File, tail: u64) -> io::Result<bool> {
        use std::os::unix::fs::FileExt as _;
        let mut byte = [0];
        if tail > 0 && (file.read_exact_at(&mut byte, tail - 1).is_err() || byte[0] != b'\n') {
            return Ok(false);
        }
        match file.read_exact_at(&mut byte, tail) {
            Ok(()) => Ok(byte[0] == 0),
            // The file ends exactly at the tail: no padding is left.
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(true),
            Err(error) => Err(error),
        }
    }

    /// Hold an advisory lock for complete appends and a consistent view of the tail.
    fn lock_disk(file: &File, mode: FlockArg) -> io::Result<Flock<File>> {
        Flock::lock(file.try_clone()?, mode).map_err(|(_, error)| io::Error::from(error))
    }

    /// Find the end of committed rows and clear any interrupted write after it.
    ///
    /// Call it while holding the cross-process writer lock. It reads the zero padding
    /// backwards from the end of the file, then the last `AUDIT_CHUNK_LEN` bytes of
    /// data before it. That is the most an unsynced group of rows can leave behind, so
    /// the cost does not grow with the age of the log.
    ///
    /// The committed rows end at the last newline before the first zero byte. Every
    /// byte after that, up to the last data byte, is leftover and is zeroed so a later
    /// row cannot join it. If the leftover holds a whole row that parses, it may be an
    /// acknowledged row that a damaged disk or file system moved: it is not zeroed and
    /// the caller sets the file aside.
    fn find_tail(file: &File) -> io::Result<Tail> {
        use std::os::unix::fs::FileExt as _;
        let end = Self::data_end(file)?;
        if end == 0 {
            return Ok(Tail::At(0));
        }
        let start = end.saturating_sub(AUDIT_CHUNK_LEN as u64);
        let mut window = zeroize::Zeroizing::new(vec![0_u8; Self::span(start, end)?]);
        file.read_exact_at(&mut window, start)?;
        let before_zero = window
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(window.len());
        let complete = match window[..before_zero]
            .iter()
            .rposition(|byte| *byte == b'\n')
        {
            Some(index) => start + index as u64 + 1,
            None if start == 0 => 0,
            // A row longer than the window cannot be told apart from damage.
            None => return Err(io::ErrorKind::InvalidData.into()),
        };
        if complete == end {
            return Ok(Tail::At(end));
        }
        let leftover = &window[Self::span(start, complete)?..];
        if Self::holds_whole_row(leftover) {
            return Ok(Tail::Damaged);
        }
        file.write_all_at(&vec![0_u8; leftover.len()], complete)?;
        Ok(Tail::At(complete))
    }

    /// Say whether bytes after a hole contain a newline-ended row that parses as one.
    ///
    /// A row has no zero byte, so a line is cut at its last zero: what follows is the
    /// only part that could be a whole row.
    fn holds_whole_row(leftover: &[u8]) -> bool {
        let Some(last_newline) = leftover.iter().rposition(|byte| *byte == b'\n') else {
            return false;
        };
        leftover[..last_newline]
            .split(|byte| *byte == b'\n')
            .any(|line| {
                let row = line.rsplit(|byte| *byte == 0).next().unwrap_or_default();
                serde_json::from_slice::<AuditRow>(row).is_ok()
            })
    }

    /// Return the end of committed data by skipping the zero padding from the file end.
    fn data_end(file: &File) -> io::Result<u64> {
        use std::os::unix::fs::FileExt as _;
        let length = file.metadata()?.len();
        let mut block = zeroize::Zeroizing::new(vec![0_u8; 64 * 1024]);
        let mut end = length;
        while end > 0 {
            let start = end.saturating_sub(block.len() as u64);
            let count = Self::span(start, end)?;
            file.read_exact_at(&mut block[..count], start)?;
            if let Some(index) = block[..count].iter().rposition(|byte| *byte != 0) {
                return Ok(start + index as u64 + 1);
            }
            end = start;
        }
        Ok(0)
    }

    /// Read a bounded page of recent audit records.
    fn recent(&self) -> io::Result<Vec<AuditRow>> {
        Self::read_recent(&self.path)
    }

    /// Take a shared lock only while reading complete records from the tail.
    fn read_recent(path: &std::path::Path) -> io::Result<Vec<AuditRow>> {
        let mut tail = zeroize::Zeroizing::new(Vec::with_capacity(256 * 1024 + 1));
        let start = {
            let mut file = Self::open_file(path, false)?;
            let _disk_guard = Self::lock_disk(&file, FlockArg::LockShared)?;
            let length = Self::data_end(&file)?;
            let start = length.saturating_sub(MAX_RECENT_AUDIT_BYTES);
            file.seek(SeekFrom::Start(start))?;
            file.take(length - start).read_to_end(&mut tail)?;
            start
        };
        // The first zero byte ends the committed rows, also inside this window.
        if let Some(zero) = tail.iter().position(|byte| *byte == 0) {
            tail.truncate(zero);
        }
        let Some(last) = tail.iter().rposition(|byte| *byte == b'\n') else {
            return Ok(Vec::new());
        };
        let first = if start == 0 {
            0
        } else {
            tail.iter().position(|byte| *byte == b'\n').unwrap_or(last) + 1
        };
        if first >= last {
            return Ok(Vec::new());
        }
        let mut rows = tail[first..last]
            .rsplit(|byte| *byte == b'\n')
            .take(RECENT_USES)
            .map(serde_json::from_slice)
            .collect::<Result<Vec<_>, _>>()?;
        rows.reverse();
        Ok(rows)
    }
}

/// Result of overlapping transport setup with the admission barrier.
enum EarlyConnection {
    /// The cached host policy could not authorize early setup. Use the admitted path.
    Skipped,
    /// A setup attempt completed. Do not dial twice if it failed.
    Attempted(Option<Box<PreparedConnection>>),
}

/// Schedule one terminal audit row even if the connection drops during an admitted use.
struct PendingUse {
    /// Shared writer, retained through the final row and its sync.
    audit: Arc<Audit>,
    /// Admission facts copied before any external work.
    row: Option<AuditRow>,
}

impl PendingUse {
    /// Announce the scheduled row, then wait for durability before taking responsibility for the result.
    async fn begin(
        audit: Arc<Audit>,
        row: AuditRow,
        scheduled: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> io::Result<Self> {
        tokio::task::spawn_blocking(move || {
            audit.append(&row, true)?;
            audit.sync.wait_for_written(|| {
                if let Some(scheduled) = scheduled {
                    let _ = scheduled.send(());
                }
            })?;
            Ok(Self {
                audit,
                row: Some(row),
            })
        })
        .await
        .map_err(io::Error::other)?
    }

    /// Record a host decision for this admitted use before contacting the origin.
    async fn record(&self, row: &AuditRow) -> io::Result<()> {
        let audit = Arc::clone(&self.audit);
        let row = row.clone();
        tokio::task::spawn_blocking(move || audit.record_admitted(&row))
            .await
            .map_err(io::Error::other)?
    }

    /// Wait for a durable final row in a task that survives cancellation of the waiter.
    async fn finish(mut self, result: UseResult) -> io::Result<()> {
        let mut row = self
            .row
            .take()
            .ok_or_else(|| io::Error::other("missing proxy admission"))?;
        row.result = result;
        row.time = now().unwrap_or(row.time);
        let audit = Arc::clone(&self.audit);
        tokio::task::spawn_blocking(move || audit.record_admitted(&row))
            .await
            .map_err(io::Error::other)?
    }

    /// Return a fixed local status after recording a completed attempt.
    async fn refuse(self, result: UseResult, status: StatusCode) -> Response<Full<Bytes>> {
        if self.finish(result).await.is_err() {
            return fixed_reply(StatusCode::SERVICE_UNAVAILABLE);
        }
        fixed_reply(status)
    }
}

impl Drop for PendingUse {
    /// A disconnect, timeout or revoked grant can drop the whole HTTP future.
    fn drop(&mut self) {
        if let Some(mut row) = self.row.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let audit = Arc::clone(&self.audit);
            row.result = UseResult::Failed;
            row.time = now().unwrap_or(row.time);
            runtime.spawn_blocking(move || {
                let _ = audit.record_admitted(&row);
            });
        }
    }
}

/// HTTP credential proxy running on the assigned node.
pub struct CredentialProxy {
    /// The current mesh node, supplied by the trusted local runtime.
    node: u64,
    /// Signs short account credentials for this process.
    authority: Authority,
    /// Private key store and key-specific destination policies.
    vault: Arc<ProxyVault>,
    /// HTTP transport with public certificate verification.
    client: Client,
    /// Local use records with background disk sync.
    audit: Arc<Audit>,
    /// Allow a process-kill test to pause at the exact request boundary.
    #[cfg(all(test, target_os = "linux"))]
    audit_checkpoint: Option<Box<dyn Fn(tests::CrashPhase) + Send + Sync>>,
}

impl CredentialProxy {
    /// Open a proxy using the node's private vault and audit log.
    ///
    /// # Errors
    /// Returns an I/O error if public TLS or the private audit log cannot open.
    pub fn new(node: u64, vault: ProxyVault, audit_path: PathBuf) -> io::Result<Self> {
        Ok(Self {
            node,
            authority: Authority::new()?,
            vault: Arc::new(vault),
            client: Client::new().map_err(|_| io::Error::other("proxy TLS unavailable"))?,
            audit: Arc::new(Audit::open(audit_path)?),
            #[cfg(all(test, target_os = "linux"))]
            audit_checkpoint: None,
        })
    }

    /// Pause the crash fixture at a request boundary if one is installed.
    #[cfg(all(test, target_os = "linux"))]
    fn checkpoint(&self, phase: tests::CrashPhase) {
        if let Some(checkpoint) = &self.audit_checkpoint {
            checkpoint(phase);
        }
    }

    /// Apply a lasting host decision from a newly effective app grant.
    #[cfg(target_os = "linux")]
    pub(crate) fn apply_host_policy(&self, grant: &Grant) -> Result<(), VaultFailure> {
        if let Some((approval, version)) = grant.persistent_host_approval() {
            let time = now().map_err(|_| VaultFailure::Unavailable)?;
            self.vault
                .apply_host_approval(grant.key_name(), approval, version, time)?;
        }
        Ok(())
    }

    /// Retain sealed cache entries only for the newly effective grants.
    #[cfg(target_os = "linux")]
    pub(crate) fn set_active_keys<'a>(
        &self,
        grants: impl Iterator<Item = &'a Grant>,
    ) -> Result<(), VaultFailure> {
        self.vault
            .set_active_keys(grants.map(|grant| grant.key_name().to_owned()).collect())
    }

    /// Renew a short account credential without prompting for a second passkey.
    ///
    /// # Errors
    /// Refuses a wrong peer or account proof, closed grant, or unusable local clock.
    pub fn renew(
        &self,
        grant: &Grant,
        peer: MeshPeer,
        proof: &RenewalKey,
    ) -> Result<Credential, Refusal> {
        self.check_grant(grant)?;
        let credential = self.authority.renew(grant, peer, proof, now()?)?;
        if *grant.revocations().borrow() {
            return Err(Refusal::Revoked);
        }
        Ok(credential)
    }

    /// Deliver one authorized request and filter the upstream reply.
    pub async fn execute(&self, grant: &Grant, request: Use<'_>) -> Response<Full<Bytes>> {
        self.execute_with_delivery(grant, request, |_| ()).await
    }

    /// Pass the authenticated deadline to the actual HTTP transport upon admission.
    pub(crate) async fn execute_with_delivery(
        &self,
        grant: &Grant,
        request: Use<'_>,
        admitted: impl FnOnce(i64),
    ) -> Response<Full<Bytes>> {
        let Ok(time) = now() else {
            return fixed_reply(StatusCode::SERVICE_UNAVAILABLE);
        };
        let Ok(request_id) = crate::os_random::array() else {
            return fixed_reply(StatusCode::SERVICE_UNAVAILABLE);
        };
        let endpoint = HttpsEndpoint::new(request.destination);
        let origin = endpoint.as_ref().map(HttpsEndpoint::origin);
        let mut audit = AuditRow {
            request: request_id,
            uid: grant.account().uid,
            account_name: grant.account().name.clone(),
            node_name: grant.account().node_name.clone(),
            node: request.caller.node,
            key_name: grant.key_name().to_owned(),
            host: origin.clone(),
            time,
            result: UseResult::Refused,
        };
        let mut revoked = grant.revocations();
        let key_name = self.check_grant(grant).and_then(|()| {
            self.authority
                .authorize(grant, request.caller, request.credential, time)
        });
        let (Some(endpoint), Some(origin)) = (endpoint, origin) else {
            return self.record(&audit, StatusCode::FORBIDDEN).await;
        };
        let key_name = match key_name {
            Ok(key_name) => key_name,
            // This reply is local and precedes outreach. A client may renew and retry it.
            Err(Refusal::Credential | Refusal::Expired) => {
                return self.record(&audit, StatusCode::UNAUTHORIZED).await;
            }
            Err(_) => return self.record(&audit, StatusCode::FORBIDDEN).await,
        };
        if request.body.len() > MAX_BODY {
            return self.record(&audit, StatusCode::PAYLOAD_TOO_LARGE).await;
        }
        let expiry = request.credential.expires_at();
        admitted(expiry);
        let remaining = expiry.saturating_sub(time).unsigned_abs();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(remaining);
        audit.result = UseResult::Started;
        #[cfg(all(test, target_os = "linux"))]
        self.checkpoint(tests::CrashPhase::BeforeStarted);
        let (scheduled, appended) = tokio::sync::oneshot::channel();
        let admission = PendingUse::begin(Arc::clone(&self.audit), audit.clone(), Some(scheduled));
        let setup = async {
            if appended.await.is_err() {
                return Ok(EarlyConnection::Skipped);
            }
            Ok(self
                .prepare_during_admission(
                    &endpoint,
                    key_name,
                    &origin,
                    time,
                    deadline,
                    revoked.clone(),
                )
                .await)
        };
        let Ok((pending, connection)) = tokio::try_join!(admission, setup) else {
            return fixed_reply(StatusCode::SERVICE_UNAVAILABLE);
        };
        #[cfg(all(test, target_os = "linux"))]
        self.checkpoint(tests::CrashPhase::Started);
        let vault = Arc::clone(&self.vault);
        let key_name = key_name.to_owned();
        // The bearer bounds this request. The immutable approval bounds the
        // spent record, including requests made with a later bearer.
        let approval = grant.once_approval(&origin);
        let key = tokio::task::spawn_blocking(move || {
            let current = now().map_err(|_| VaultFailure::Unavailable)?;
            if current >= expiry {
                return Err(VaultFailure::Unavailable);
            }
            vault.for_origin_until(&key_name, &origin, approval, current, expiry)
        })
        .await;
        let key = match key {
            Ok(Ok(key)) => key,
            Ok(Err(VaultFailure::HostApprovalRequired)) => {
                return pending
                    .refuse(
                        UseResult::HostReviewRequired,
                        StatusCode::PRECONDITION_REQUIRED,
                    )
                    .await;
            }
            Ok(Err(VaultFailure::HostApprovalPending)) => {
                return pending
                    .refuse(
                        UseResult::HostReviewPending,
                        StatusCode::PRECONDITION_REQUIRED,
                    )
                    .await;
            }
            Ok(Err(VaultFailure::HostDenied)) => {
                return pending
                    .refuse(UseResult::HostDenied, StatusCode::FORBIDDEN)
                    .await;
            }
            _ => {
                return pending
                    .refuse(UseResult::Failed, StatusCode::BAD_GATEWAY)
                    .await;
            }
        };
        if let Some(choice) = key.applied {
            audit.result = match choice {
                HostChoice::Always => UseResult::HostAllowedAlways,
                HostChoice::Once => UseResult::HostAllowedOnce,
                HostChoice::Deny => UseResult::HostDenied,
            };
            if pending.record(&audit).await.is_err() {
                return fixed_reply(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        let upstream_revocation = revoked.clone();
        let reply = tokio::select! {
            biased;
            _ = revoked.wait_for(|closed| *closed) => Reply::fixed(Outcome::UpstreamFailure),
            () = tokio::time::sleep_until(deadline) => Reply::fixed(Outcome::UpstreamFailure),
            outcome = async {
                match connection {
                    EarlyConnection::Skipped => self.client.send(&endpoint, key, request.body, upstream_revocation).await,
                    EarlyConnection::Attempted(Some(connection)) => connection.send(&endpoint, key, request.body).await,
                    EarlyConnection::Attempted(None) => Reply::fixed(Outcome::UpstreamFailure),
                }
            } => outcome,
        };
        #[cfg(all(test, target_os = "linux"))]
        self.checkpoint(tests::CrashPhase::UpstreamReply);
        let written = pending.finish(reply.outcome.into()).await;
        #[cfg(all(test, target_os = "linux"))]
        if written.is_ok() {
            self.checkpoint(tests::CrashPhase::FinalRow);
        }
        // The socket also checks revocation at every write. A direct caller
        // must recheck here after the final disk barrier.
        if *revoked.borrow() || tokio::time::Instant::now() >= deadline {
            return fixed_reply(StatusCode::FORBIDDEN);
        }
        if written.is_err() {
            return fixed_reply(StatusCode::SERVICE_UNAVAILABLE);
        }
        reply.into_response()
    }

    /// Start DNS, TCP and TLS early only for a current, already approved host (D450).
    async fn prepare_during_admission(
        &self,
        endpoint: &HttpsEndpoint,
        key_name: &str,
        origin: &PrivateOrigin,
        time: i64,
        deadline: tokio::time::Instant,
        mut revoked: tokio::sync::watch::Receiver<bool>,
    ) -> EarlyConnection {
        let vault = Arc::clone(&self.vault);
        let key_name = key_name.to_owned();
        let origin = origin.clone();
        let setup_revocation = revoked.clone();
        let prepare = async {
            let allowed = tokio::task::spawn_blocking(move || {
                vault.confirms_cached_origin(&key_name, &origin, time)
            });
            if !matches!(allowed.await, Ok(true)) {
                return EarlyConnection::Skipped;
            }
            EarlyConnection::Attempted(
                self.client
                    .prepare(endpoint, setup_revocation)
                    .await
                    .map(Box::new),
            )
        };
        tokio::select! {
            biased;
            _ = revoked.wait_for(|closed| *closed) => EarlyConnection::Attempted(None),
            () = tokio::time::sleep_until(deadline) => EarlyConnection::Attempted(None),
            result = prepare => result,
        }
    }

    /// Read the latest use rows for the local operator.
    ///
    /// # Errors
    /// Returns an I/O error if the private audit log could not be read.
    pub fn recent_uses(&self) -> io::Result<Vec<AuditRow>> {
        self.audit.recent()
    }

    /// Refuse grants intended for a different proxy even if they are otherwise valid.
    fn check_grant(&self, grant: &Grant) -> Result<(), Refusal> {
        if grant.proxy_node() != self.node {
            return Err(Refusal::Identity);
        }
        Ok(())
    }

    /// Keep local writes off the daemon's async reactor.
    async fn append(&self, row: &AuditRow) -> io::Result<()> {
        let audit = Arc::clone(&self.audit);
        let row = row.clone();
        tokio::task::spawn_blocking(move || audit.record(&row))
            .await
            .map_err(io::Error::other)?
    }

    /// Refusals use a fixed status and record only the audit metadata.
    async fn record(&self, row: &AuditRow, status: StatusCode) -> Response<Full<Bytes>> {
        if self.append(row).await.is_err() {
            return fixed_reply(StatusCode::SERVICE_UNAVAILABLE);
        }
        fixed_reply(status)
    }
}

/// Send a proxy-generated status with an empty body and no upstream headers.
fn fixed_reply(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
}

/// Record an operator policy change before and after its durable vault write.
#[cfg(target_os = "linux")]
pub(crate) fn audit_mode_change(
    path: PathBuf,
    node: u64,
    name: &str,
    mode: HostMode,
    change: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let log = Audit::open(path)?;
    let mut row = AuditRow {
        request: crate::os_random::array().map_err(|_| io::ErrorKind::Other)?,
        uid: 0,
        account_name: "operator".to_owned(),
        node_name: String::new(),
        node,
        key_name: name.to_owned(),
        host: None,
        time: now().map_err(|_| io::ErrorKind::Other)?,
        result: UseResult::KeyModeChangeStarted(mode),
    };
    log.record_durable(&row)?;
    change()?;
    row.result = UseResult::KeyModeChanged(mode);
    row.time = now().unwrap_or(row.time);
    log.record_durable(&row)
}

/// List the private audit log for the local proxy operator.
#[cfg(target_os = "linux")]
pub(crate) fn read_audit(path: &std::path::Path) -> io::Result<Vec<AuditRow>> {
    match Audit::read_recent(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        result => result,
    }
}

/// Format Unix seconds as `YYYYMMDDTHHMMSSZ` (UTC) for a file name.
fn utc_stamp(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    // Days since 1970-01-01 to a calendar date, by the standard civil-date method.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// Convert the local clock to Unix seconds for credential expiry and audit records.
pub(crate) fn now() -> Result<i64, Refusal> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Refusal::Expired)?
        .as_secs();
    i64::try_from(seconds).map_err(|_| Refusal::Expired)
}

/// Exercises admitted requests, audit records, and refusal paths.
#[cfg(test)]
#[path = "proxy_service_tests.rs"]
mod tests;
