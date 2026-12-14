//! Snapshot-isolated 64 KiB binary stream transfers for Secrets vaults (#609).
//!
//! Control actions (`secrets.vault.open_read_stream` and `secrets.vault.open_write_stream`)
//! stay strictly within `MAX_ACTION_BYTES` (8 KiB). Once opened, bulk envelope
//! bytes flow over the declared `PluginDescriptor.streams` lane in 64 KiB raw
//! binary frames without base64 expansion or per-chunk round-trip stalls:
//!
//! - [`VaultReadStream`] pins one open file descriptor to the committed
//!   generation, so a concurrent write (`rename`) never tears or aborts an
//!   in-flight download.
//! - [`VaultWriteStream`] stages directly to a private `O_EXCL` (`0600`) temp
//!   file under per-actor (2 streams, 22 MiB) and global (16 streams, 32 MiB)
//!   caps, removing the temp file and releasing its reservation on drop, expiry
//!   or role disable. The byte caps are shared with `put_chunk` uploads.

use crate::{
    auth::{TransferAuthError, TransferGrant},
    envelope::{MAX_VAULT_CIPHERTEXT_BYTES, VaultEnvelope, VaultId, validate_envelope_structure},
    plugin::{MAX_STAGED_BYTES_PER_ACTOR, MAX_TOTAL_STAGED_BYTES, StagedTable},
    store::{SecretsNodeStore, StorageError, WriteReceipt, create_private_file},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, Read as _, Write as _},
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
};

/// Maximum raw payload bytes carried in a single binary stream frame (64 KiB).
pub const STREAM_FRAME_BYTES: usize = 64 * 1024;

/// Maximum serialized [`VaultEnvelope`] size accepted over a vault write stream (~21.34 MiB).
pub const MAX_STREAM_ENVELOPE_BYTES: usize = (MAX_VAULT_CIPHERTEXT_BYTES * 4) / 3 + 4096;

/// Maximum concurrent active write streams across all callers on one Secrets node.
pub const MAX_ACTIVE_WRITE_STREAMS: usize = 16;

/// Maximum concurrent active write streams allowed per caller (`actor_id`).
pub const MAX_ACTIVE_WRITE_STREAMS_PER_ACTOR: usize = 2;

/// Ceiling on staged bytes on one node, shared by write streams and `put_chunk` (32 MiB).
pub const MAX_TOTAL_STREAM_STAGED_BYTES: usize = MAX_TOTAL_STAGED_BYTES;

/// Ceiling on staged bytes per caller (`actor_id`), shared by write streams and `put_chunk` (22 MiB).
pub const MAX_STREAM_STAGED_BYTES_PER_ACTOR: usize = MAX_STAGED_BYTES_PER_ACTOR;

/// Inactivity expiry in seconds for an idle write stream (also bounded by `grant.expires_at`).
pub const STREAM_WRITE_IDLE_SECS: i64 = 30;

/// Maximum total wall-clock lifetime in seconds for an active write stream.
pub const MAX_STREAM_WRITE_LIFETIME_SECS: i64 = 120;

/// Maximum concurrent active read streams across all callers on one Secrets node.
pub const MAX_ACTIVE_READ_STREAMS: usize = 32;

/// Maximum concurrent active read streams allowed per caller (`actor_id`).
pub const MAX_ACTIVE_READ_STREAMS_PER_ACTOR: usize = 4;

/// Inactivity expiry in seconds for a stalled read stream (also bounded by `grant.expires_at`).
pub const STREAM_READ_IDLE_SECS: i64 = 30;

/// Maximum total wall-clock lifetime in seconds for an active read stream.
pub const MAX_STREAM_READ_LIFETIME_SECS: i64 = 120;

/// The open file of one active stream, shared with the registry that bounds it.
///
/// The registry empties it when the slot expires or the role is disabled, so a
/// stalled caller keeps no descriptor (and no unlinked disk blocks) afterwards.
type StreamFile = Arc<Mutex<Option<File>>>;

/// Closes a stream's file, whether or not the stream object is still alive.
fn close_stream_file(file: &StreamFile) {
    drop(file.lock().unwrap_or_else(PoisonError::into_inner).take());
}

/// Active read-stream slot tracked inside [`ReadStreamRegistry`].
struct ActiveReadSlot {
    actor_id: String,
    expires_at: i64,
    deadline_at: i64,
    file: StreamFile,
}

/// Bounded registry of active read-stream slots on a [`SecretsNodeStore`].
#[derive(Default)]
pub(crate) struct ReadStreamRegistry {
    next_id: u64,
    entries: HashMap<u64, ActiveReadSlot>,
}

impl ReadStreamRegistry {
    /// Evicts expired read-stream slots and closes their files.
    pub(crate) fn sweep_expired(&mut self, now: i64) {
        self.entries.retain(|_, slot| {
            let keep = now <= slot.expires_at && now <= slot.deadline_at;
            if !keep {
                close_stream_file(&slot.file);
            }
            keep
        });
    }

    /// Closes every read stream's file and frees all slots (role disable).
    pub(crate) fn close_all(&mut self) {
        for (_, slot) in self.entries.drain() {
            close_stream_file(&slot.file);
        }
    }

    /// Reserves a read-stream slot for `actor_id` under global and per-actor concurrency caps.
    fn try_open_slot(
        &mut self,
        actor_id: &str,
        expires_at: i64,
        deadline_at: i64,
        file: StreamFile,
        now: i64,
    ) -> Result<u64, StorageError> {
        self.sweep_expired(now);
        if self.entries.len() >= MAX_ACTIVE_READ_STREAMS {
            return Err(StorageError::ConditionalMismatch);
        }
        let actor_count = self
            .entries
            .values()
            .filter(|slot| slot.actor_id == actor_id)
            .count();
        if actor_count >= MAX_ACTIVE_READ_STREAMS_PER_ACTOR {
            return Err(StorageError::ConditionalMismatch);
        }
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        self.entries.insert(
            id,
            ActiveReadSlot {
                actor_id: actor_id.to_owned(),
                expires_at,
                deadline_at,
                file,
            },
        );
        Ok(id)
    }

    /// Refreshes an active read-stream slot's idle expiry timestamp.
    fn touch(&mut self, id: u64, new_expires_at: i64, now: i64) -> Result<(), StorageError> {
        self.sweep_expired(now);
        let Some(slot) = self.entries.get_mut(&id) else {
            return Err(StorageError::Unauthorized(TransferAuthError::Expired));
        };
        slot.expires_at = new_expires_at;
        Ok(())
    }

    /// Releases a read-stream slot on completion or drop.
    fn release(&mut self, id: u64) {
        self.entries.remove(&id);
    }

    /// Returns the number of active read streams currently tracked.
    pub(crate) fn count(&self) -> usize {
        self.entries.len()
    }
}

/// Returns the count of active read streams currently held on `store`.
#[must_use]
pub fn active_read_stream_count(store: &SecretsNodeStore) -> usize {
    store.read_streams().lock().map_or(0, |reg| reg.count())
}

/// Metadata header emitted when opening a [`VaultReadStream`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultReadStreamHeader {
    /// Opaque vault identifier.
    pub vault_id: VaultId,
    /// Committed generation pinned by this read stream's open file descriptor.
    pub generation: u64,
    /// Exact serialized envelope length in bytes for this pinned snapshot.
    pub total_bytes: usize,
}

/// Snapshot-isolated reader streaming a committed encrypted vault in 64 KiB binary frames.
///
/// Holds the open file descriptor captured at open time so concurrent conditional
/// writes (`rename`) never tear or abort an in-flight download, while still
/// enforcing mid-stream role status, grant expiry, idle stall timeout, and hard
/// wall-clock lifetime on every [`Self::next_frame`] call.
pub struct VaultReadStream {
    store: SecretsNodeStore,
    stream_id: u64,
    grant_expires_at: i64,
    expires_at: i64,
    deadline_at: i64,
    header: VaultReadStreamHeader,
    file: StreamFile,
    bytes_read: usize,
}

impl std::fmt::Debug for VaultReadStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultReadStream")
            .field("stream_id", &self.stream_id)
            .field("header", &self.header)
            .field("bytes_read", &self.bytes_read)
            .finish_non_exhaustive()
    }
}

impl Drop for VaultReadStream {
    fn drop(&mut self) {
        close_stream_file(&self.file);
        if let Ok(mut reg) = self.store.read_streams().lock() {
            reg.release(self.stream_id);
        }
    }
}

impl VaultReadStream {
    /// Opens a snapshot-isolated read stream for `vault_id` after verifying role, `grant`, and read concurrency caps.
    ///
    /// # Errors
    /// Returns [`StorageError`] if the role is disabled, `grant` is invalid/expired,
    /// concurrency caps are exceeded, or the vault does not exist.
    pub fn open(
        store: &SecretsNodeStore,
        grant: &TransferGrant,
        vault_id: &VaultId,
        now_unix_secs: i64,
    ) -> Result<Self, StorageError> {
        let (file, generation, total_bytes) =
            store.open_verified_snapshot(grant, vault_id, now_unix_secs)?;
        let deadline_at = grant
            .expires_at
            .min(now_unix_secs.saturating_add(MAX_STREAM_READ_LIFETIME_SECS));
        let expires_at = deadline_at.min(now_unix_secs.saturating_add(STREAM_READ_IDLE_SECS));
        let file = Arc::new(Mutex::new(Some(file)));
        let stream_id = {
            let mut reg = store
                .read_streams()
                .lock()
                .map_err(|_| StorageError::LockPoisoned)?;
            // Checked under the registry lock: a disable that ran after the grant
            // check has already closed every registered file.
            if !store.is_role_enabled() {
                return Err(StorageError::RoleDisabled);
            }
            reg.try_open_slot(
                &grant.actor_id,
                expires_at,
                deadline_at,
                Arc::clone(&file),
                now_unix_secs,
            )?
        };
        Ok(Self {
            store: store.clone(),
            stream_id,
            grant_expires_at: grant.expires_at,
            expires_at,
            deadline_at,
            header: VaultReadStreamHeader {
                vault_id: vault_id.clone(),
                generation,
                total_bytes,
            },
            file,
            bytes_read: 0,
        })
    }

    /// Returns the pinned snapshot metadata header (`vault_id`, `generation`, `total_bytes`).
    #[must_use]
    pub const fn header(&self) -> &VaultReadStreamHeader {
        &self.header
    }

    /// Reads the next raw binary frame (up to [`STREAM_FRAME_BYTES`] = 64 KiB) from the pinned file.
    ///
    /// Enforces mid-stream role status, grant expiry, idle stall timeout, and hard
    /// lifetime on every call, closing the file descriptor immediately on refusal or EOF.
    /// Returns `Ok(None)` cleanly once all `header.total_bytes` have been streamed.
    ///
    /// # Errors
    /// Returns [`StorageError::RoleDisabled`], [`StorageError::Unauthorized`],
    /// or [`StorageError::Io`] on refusal or I/O failure.
    pub fn next_frame(&mut self, now_unix_secs: i64) -> Result<Option<Vec<u8>>, StorageError> {
        if !self.store.is_role_enabled() {
            close_stream_file(&self.file);
            return Err(StorageError::RoleDisabled);
        }
        if now_unix_secs > self.grant_expires_at
            || now_unix_secs > self.expires_at
            || now_unix_secs > self.deadline_at
        {
            close_stream_file(&self.file);
            return Err(StorageError::Unauthorized(TransferAuthError::Expired));
        }
        if self.bytes_read >= self.header.total_bytes {
            close_stream_file(&self.file);
            return Ok(None);
        }
        let next_expiry = self
            .deadline_at
            .min(now_unix_secs.saturating_add(STREAM_READ_IDLE_SECS));
        {
            let mut reg = self
                .store
                .read_streams()
                .lock()
                .map_err(|_| StorageError::LockPoisoned)?;
            reg.touch(self.stream_id, next_expiry, now_unix_secs)?;
        }
        // Locked only after the registry is released: a sweep takes the locks in
        // the order registry, then file.
        let mut guard = self.file.lock().map_err(|_| StorageError::LockPoisoned)?;
        let Some(file) = guard.as_mut() else {
            return Err(StorageError::Unauthorized(TransferAuthError::Expired));
        };
        let remaining = self.header.total_bytes - self.bytes_read;
        let to_read = remaining.min(STREAM_FRAME_BYTES);
        let mut buf = vec![0u8; to_read];
        file.read_exact(&mut buf)?;
        self.bytes_read = self.bytes_read.saturating_add(to_read);
        self.expires_at = next_expiry;
        if self.bytes_read >= self.header.total_bytes {
            drop(guard.take());
        }
        Ok(Some(buf))
    }
}

/// Active write-stream slot tracked inside [`StagingRegistry`].
struct ActiveWriteReservation {
    actor_id: String,
    staged_bytes: usize,
    expires_at: i64,
    deadline_at: i64,
    tmp_path: PathBuf,
    file: StreamFile,
}

impl ActiveWriteReservation {
    /// Closes the staging file and deletes it, so its disk space is free again.
    fn discard(&self) {
        close_stream_file(&self.file);
        let _ = fs::remove_file(&self.tmp_path);
    }
}

/// Everything one node is staging: chunked uploads and write streams.
///
/// Both kinds sit behind one lock and count against the same 22 MiB per-caller
/// and 32 MiB per-node budget.
#[derive(Default)]
pub(crate) struct StagingRegistry {
    next_id: u64,
    entries: HashMap<u64, ActiveWriteReservation>,
    total_staged: usize,
    /// In-memory `put_chunk` uploads.
    pub(crate) chunks: StagedTable,
    /// Create admissions and the spent set (#830, D434): admissions hold owner upload slots, so
    /// they sit behind the same lock as the uploads they turn into.
    pub(crate) creates: crate::create_admission::CreateTable,
}

impl StagingRegistry {
    /// Evicts expired uploads, streams and admissions, closing and deleting staging files, and
    /// drops spent statements whose `not_after` passed.
    pub(crate) fn sweep_expired(&mut self, now: i64) {
        self.entries.retain(|_, res| {
            let keep = now <= res.expires_at && now <= res.deadline_at;
            if !keep {
                res.discard();
            }
            keep
        });
        self.total_staged = self.entries.values().map(|r| r.staged_bytes).sum();
        self.chunks.sweep_expired(now);
        self.creates.sweep(now);
    }

    /// Discards every chunked upload, staging file and admission and frees all slots (role
    /// disable). The spent set stays, so a statement still admits only once.
    pub(crate) fn close_all(&mut self) {
        for (_, res) in self.entries.drain() {
            res.discard();
        }
        self.total_staged = 0;
        self.chunks.clear();
        self.creates.clear_admissions();
    }

    /// Returns whether `actor_id` may stage `delta_bytes` more under both shared caps.
    pub(crate) fn fits(&self, actor_id: &str, delta_bytes: usize) -> bool {
        let stream_bytes: usize = self
            .entries
            .values()
            .filter(|res| res.actor_id == actor_id)
            .map(|res| res.staged_bytes)
            .sum();
        let actor_bytes = stream_bytes.saturating_add(self.chunks.actor_usage(actor_id).1);
        let total_bytes = self.total_staged.saturating_add(self.chunks.total_bytes());
        actor_bytes.saturating_add(delta_bytes) <= MAX_STAGED_BYTES_PER_ACTOR
            && total_bytes.saturating_add(delta_bytes) <= MAX_TOTAL_STAGED_BYTES
    }

    /// Returns the set of staging temp paths currently owned by active write streams.
    pub(crate) fn active_tmp_paths(&self) -> std::collections::HashSet<PathBuf> {
        self.entries.values().map(|r| r.tmp_path.clone()).collect()
    }

    /// Reserves a write stream slot for `actor_id` (bytes are charged as frames actually arrive).
    fn try_open_slot(
        &mut self,
        actor_id: &str,
        expires_at: i64,
        deadline_at: i64,
        tmp_path: PathBuf,
        file: StreamFile,
        now: i64,
    ) -> Result<u64, StorageError> {
        self.sweep_expired(now);
        if self.entries.len() >= MAX_ACTIVE_WRITE_STREAMS {
            return Err(StorageError::ConditionalMismatch);
        }
        let actor_count = self
            .entries
            .values()
            .filter(|res| res.actor_id == actor_id)
            .count();
        if actor_count >= MAX_ACTIVE_WRITE_STREAMS_PER_ACTOR {
            return Err(StorageError::ConditionalMismatch);
        }
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        self.entries.insert(
            id,
            ActiveWriteReservation {
                actor_id: actor_id.to_owned(),
                staged_bytes: 0,
                expires_at,
                deadline_at,
                tmp_path,
                file,
            },
        );
        Ok(id)
    }

    /// Charges `delta_bytes` actually written for `id`, enforcing shared per-actor (22 MiB) and global (32 MiB) caps.
    fn try_charge_bytes(
        &mut self,
        id: u64,
        delta_bytes: usize,
        new_expires_at: Option<i64>,
        now: i64,
    ) -> Result<(), StorageError> {
        self.sweep_expired(now);
        let Some(entry) = self.entries.get(&id) else {
            return Err(StorageError::Unauthorized(TransferAuthError::Expired));
        };
        if !self.fits(&entry.actor_id, delta_bytes) {
            return Err(StorageError::ConditionalMismatch);
        }
        if let Some(entry) = self.entries.get_mut(&id) {
            entry.staged_bytes = entry.staged_bytes.saturating_add(delta_bytes);
            if let Some(exp) = new_expires_at {
                entry.expires_at = exp;
            }
            self.total_staged = self.total_staged.saturating_add(delta_bytes);
        }
        Ok(())
    }

    /// Releases a reservation on commit or drop.
    fn release(&mut self, id: u64) {
        if let Some(removed) = self.entries.remove(&id) {
            self.total_staged = self.total_staged.saturating_sub(removed.staged_bytes);
        }
    }

    /// Returns `(active_count, total_staged_bytes)`.
    pub(crate) fn stats(&self) -> (usize, usize) {
        (self.entries.len(), self.total_staged)
    }
}

/// Staged-file writer accepting 64 KiB binary frames and committing atomically on [`Self::finish`].
///
/// Writes directly to an `O_EXCL` (`0600`) temp file so slow network transfers
/// never pin 21 MiB buffers in heap memory; [`Self::finish`] then briefly reads
/// and parses the envelope in RAM to validate its structure and generation before
/// atomic commit. Dropping without calling [`Self::finish`] automatically deletes
/// the temp file and releases the slot.
pub struct VaultWriteStream {
    store: SecretsNodeStore,
    stream_id: u64,
    grant: TransferGrant,
    vault_id: VaultId,
    expected_generation: u64,
    request_id: String,
    total_bytes: usize,
    bytes_written: usize,
    last_progress_bytes: usize,
    expires_at: i64,
    deadline_at: i64,
    tmp_path: PathBuf,
    file: StreamFile,
    committed: bool,
}

impl std::fmt::Debug for VaultWriteStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultWriteStream")
            .field("stream_id", &self.stream_id)
            .field("vault_id", &self.vault_id)
            .field("expected_generation", &self.expected_generation)
            .field("total_bytes", &self.total_bytes)
            .field("bytes_written", &self.bytes_written)
            .finish_non_exhaustive()
    }
}

impl Drop for VaultWriteStream {
    fn drop(&mut self) {
        close_stream_file(&self.file);
        if !self.committed {
            let _ = fs::remove_file(&self.tmp_path);
        }
        if let Ok(mut reg) = self.store.staging().lock() {
            reg.release(self.stream_id);
        }
    }
}

impl VaultWriteStream {
    /// Opens a bounded staged-file write stream after verifying role, `grant`, and staging limits.
    ///
    /// # Errors
    /// Returns [`StorageError`] if the role is disabled, `grant` fails verification,
    /// `total_bytes` is out of bounds, per-actor/global staging limits are exceeded,
    /// or creating the private staging file fails.
    pub fn open(
        store: &SecretsNodeStore,
        grant: &TransferGrant,
        vault_id: &VaultId,
        expected_generation: u64,
        request_id: &str,
        total_bytes: usize,
        now_unix_secs: i64,
    ) -> Result<Self, StorageError> {
        store.verify_write_grant(
            grant,
            vault_id,
            expected_generation,
            request_id,
            now_unix_secs,
        )?;
        if total_bytes == 0 || total_bytes > MAX_STREAM_ENVELOPE_BYTES {
            return Err(StorageError::ConditionalMismatch);
        }
        let deadline_at = grant
            .expires_at
            .min(now_unix_secs.saturating_add(MAX_STREAM_WRITE_LIFETIME_SECS));
        let expires_at = deadline_at.min(now_unix_secs.saturating_add(STREAM_WRITE_IDLE_SECS));

        let root_dir = store.root_dir();
        store.ensure_vault_dir()?;

        let suffix = crate::os_random::hex::<8>().map_err(|_| {
            StorageError::Io(std::io::Error::other(
                "no random bytes for a temporary name",
            ))
        })?;
        let tmp_path = root_dir.join(format!(".stream.{}.{suffix}.tmp", vault_id.as_str()));

        let file = StreamFile::default();
        let stream_id = {
            let mut reg = store
                .staging()
                .lock()
                .map_err(|_| StorageError::LockPoisoned)?;
            // Role check, slot and file creation share one lock, so a role
            // disable always sees (and deletes) every staging file.
            if !store.is_role_enabled() {
                return Err(StorageError::RoleDisabled);
            }
            let stream_id = reg.try_open_slot(
                &grant.actor_id,
                expires_at,
                deadline_at,
                tmp_path.clone(),
                Arc::clone(&file),
                now_unix_secs,
            )?;
            match create_private_file(&tmp_path) {
                Ok(created) => {
                    *file.lock().map_err(|_| StorageError::LockPoisoned)? = Some(created);
                }
                Err(err) => {
                    reg.release(stream_id);
                    return Err(StorageError::Io(err));
                }
            }
            stream_id
        };

        Ok(Self {
            store: store.clone(),
            stream_id,
            grant: grant.clone(),
            vault_id: vault_id.clone(),
            expected_generation,
            request_id: request_id.to_owned(),
            total_bytes,
            bytes_written: 0,
            last_progress_bytes: 0,
            expires_at,
            deadline_at,
            tmp_path,
            file,
            committed: false,
        })
    }

    /// Returns the filesystem path of the active `0600` staging temp file (for tests).
    #[must_use]
    pub fn staging_path(&self) -> &std::path::Path {
        &self.tmp_path
    }

    /// Appends one raw binary frame (`1..=STREAM_FRAME_BYTES`) to the staging temp file.
    ///
    /// # Errors
    /// Returns [`StorageError`] if the role was disabled, the stream expired,
    /// `frame` is empty or exceeds [`STREAM_FRAME_BYTES`], or writing would exceed `total_bytes`.
    pub fn write_frame(&mut self, frame: &[u8], now_unix_secs: i64) -> Result<usize, StorageError> {
        if self.committed {
            return Err(StorageError::ConditionalMismatch);
        }
        if !self.store.is_role_enabled() {
            return Err(StorageError::RoleDisabled);
        }
        if now_unix_secs > self.expires_at || now_unix_secs > self.deadline_at {
            return Err(StorageError::Unauthorized(TransferAuthError::Expired));
        }
        if frame.is_empty()
            || frame.len() > STREAM_FRAME_BYTES
            || self.bytes_written.saturating_add(frame.len()) > self.total_bytes
        {
            return Err(StorageError::ConditionalMismatch);
        }
        let next_written = self.bytes_written.saturating_add(frame.len());
        let made_progress = next_written == self.total_bytes
            || next_written.saturating_sub(self.last_progress_bytes) >= STREAM_FRAME_BYTES;
        let refreshed_expiry = if made_progress {
            Some(
                self.deadline_at
                    .min(now_unix_secs.saturating_add(STREAM_WRITE_IDLE_SECS)),
            )
        } else {
            None
        };
        {
            let mut reg = self
                .store
                .staging()
                .lock()
                .map_err(|_| StorageError::LockPoisoned)?;
            reg.try_charge_bytes(self.stream_id, frame.len(), refreshed_expiry, now_unix_secs)?;
        }
        {
            let mut guard = self.file.lock().map_err(|_| StorageError::LockPoisoned)?;
            let Some(file) = guard.as_mut() else {
                return Err(StorageError::Unauthorized(TransferAuthError::Expired));
            };
            file.write_all(frame)?;
        }
        self.bytes_written = next_written;
        if let Some(exp) = refreshed_expiry {
            self.last_progress_bytes = next_written;
            self.expires_at = exp;
        }
        Ok(self.bytes_written)
    }

    /// Syncs, validates, and atomically commits the staged envelope file as `expected_generation + 1`.
    ///
    /// # Errors
    /// Returns [`StorageError`] if the stream is incomplete, expired, invalid,
    /// or conflicts with a newer committed generation.
    pub fn finish(mut self, now_unix_secs: i64) -> Result<WriteReceipt, StorageError> {
        if !self.store.is_role_enabled() {
            return Err(StorageError::RoleDisabled);
        }
        if now_unix_secs > self.expires_at || now_unix_secs > self.grant.expires_at {
            return Err(StorageError::Unauthorized(TransferAuthError::Expired));
        }
        if self.bytes_written != self.total_bytes {
            return Err(StorageError::ConditionalMismatch);
        }
        let file = self
            .file
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .take();
        let Some(file) = file else {
            return Err(StorageError::Unauthorized(TransferAuthError::Expired));
        };
        file.sync_all()?;
        drop(file);

        let staged_bytes = fs::read(&self.tmp_path)?;
        let envelope: VaultEnvelope = serde_json::from_slice(&staged_bytes)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        validate_envelope_structure(&envelope)?;

        let Some(next_generation) = self.expected_generation.checked_add(1) else {
            return Err(StorageError::ConditionalMismatch);
        };
        if envelope.vault_id != self.vault_id
            || envelope.request_id != self.request_id
            || envelope.generation != next_generation
        {
            return Err(StorageError::ConditionalMismatch);
        }

        let receipt =
            self.store
                .commit_staged_file(&self.tmp_path, self.expected_generation, &envelope)?;
        self.committed = true;
        Ok(receipt)
    }
}

/// Returns `(active_write_streams, total_reserved_bytes)` currently held on `store`.
#[must_use]
pub fn active_write_stream_stats(store: &SecretsNodeStore) -> (usize, usize) {
    store.staging().lock().map_or((0, 0), |reg| reg.stats())
}

/// Writes one length-prefixed binary stream frame (`u32` big-endian length + payload) to `writer`.
///
/// A length of `0` signals clean end-of-stream.
///
/// # Errors
/// Returns [`io::Error`] if `payload.len() > STREAM_FRAME_BYTES` or writing fails.
pub fn write_stream_frame(writer: &mut impl io::Write, payload: &[u8]) -> io::Result<()> {
    if payload.len() > STREAM_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "stream frame exceeds 64 KiB limit",
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame length overflow"))?;
    writer.write_all(&len.to_be_bytes())?;
    if !payload.is_empty() {
        writer.write_all(payload)?;
    }
    Ok(())
}

/// Reads one length-prefixed binary stream frame from `reader`, returning `Ok(None)` on end-of-stream (`0`).
///
/// # Errors
/// Returns [`io::Error`] if the frame length exceeds [`STREAM_FRAME_BYTES`] or reading fails.
pub fn read_stream_frame(reader: &mut impl io::Read) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
    if len == 0 {
        return Ok(None);
    }
    if len > STREAM_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "stream frame exceeds 64 KiB limit",
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}
