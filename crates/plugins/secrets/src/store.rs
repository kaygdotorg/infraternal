//! Ciphertext-only persistent storage for explicit Secrets nodes.
//!
//! [`SecretsNodeStore`] stores one validated [`VaultEnvelope`] file per opaque
//! [`VaultId`] inside a private directory (`0700` on Unix) only when the node's
//! `secrets` role is explicitly enabled. Every write is authorised by a
//! [`TransferGrant`], serialized under a storage lock, and committed via
//! `0600` temp-file staging, `sync_all`, and atomic `rename` so a dropped write
//! or process exit never corrupts the previous committed generation.
//!
//! A deleted vault leaves a tombstone (`<vault_id>.deleted`) in place of its
//! file. Every write, stream commit and restore refuses a tombstoned id, so a
//! relay that kept an old first file (and its proof) cannot bring a deleted
//! vault back under the same id ([`SecretsNodeStore::tombstone_vault`]).

use crate::{
    auth::{TransferAction, TransferAuthError, TransferAuthority, TransferGrant},
    envelope::{EnvelopeError, VaultEnvelope, VaultId, validate_envelope_structure},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Seek as _, SeekFrom, Write as _},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::UNIX_EPOCH,
};
use thiserror::Error;

/// Metadata summary returned by a `head` query on a Secrets node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHead {
    /// Opaque vault identifier.
    pub vault_id: VaultId,
    /// Current committed generation (`0` if the vault does not exist yet).
    pub generation: u64,
    /// Lowercase hex SHA-256 of the stored ciphertext, if present.
    pub ciphertext_sha256: Option<String>,
}

/// Receipt returned after a conditional write succeeds on a Secrets node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteReceipt {
    /// Opaque vault identifier that was written.
    pub vault_id: VaultId,
    /// Newly committed (or already committed on idempotent retry) generation.
    pub generation: u64,
    /// Lowercase hex SHA-256 of the committed ciphertext.
    pub ciphertext_sha256: String,
    /// `true` when this call matched an already-committed retry of the same request.
    pub idempotent_retry: bool,
    /// `false` when the new file is in place but flushing its directory failed:
    /// readers get this generation, yet a power loss could bring back the one
    /// before. Send the same envelope again to flush it and confirm.
    pub durable: bool,
}

/// Ciphertext-only backup bundle exported from a Secrets node.
///
/// Contains only validated [`VaultEnvelope`] records (never plaintext or keys).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupBundle {
    /// Backup format version (must be `1`).
    pub version: u8,
    /// Encrypted vault envelopes captured from the source Secrets node.
    pub envelopes: Vec<VaultEnvelope>,
}

/// Summary returned after restoring a [`BackupBundle`] onto a Secrets node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    /// Number of encrypted vaults written to the target node.
    pub restored_vaults: usize,
    /// Number of vaults skipped because the target already held the same generation and digest.
    pub unchanged_vaults: usize,
    /// Number of those vaults that are in place but not confirmed durable (see
    /// [`WriteReceipt::durable`]). Restore the same bundle again to confirm them.
    pub unconfirmed_vaults: usize,
}

/// Errors returned by [`SecretsNodeStore`] operations.
#[derive(Debug, Error)]
pub enum StorageError {
    /// This node does not have the `secrets` role enabled and refuses vault storage.
    #[error("secrets node role is not enabled on this host")]
    RoleDisabled,
    /// The caller's [`TransferGrant`] failed verification.
    #[error(transparent)]
    Unauthorized(#[from] TransferAuthError),
    /// The supplied [`VaultEnvelope`] failed structural, size, or digest validation.
    #[error(transparent)]
    InvalidEnvelope(#[from] EnvelopeError),
    /// The envelope's `vault_id` or `generation` did not match the conditional write parameters.
    #[error("conditional write envelope mismatch")]
    ConditionalMismatch,
    /// Another write already advanced the vault beyond `expected_generation`.
    #[error("stale generation: current committed generation is {current}")]
    StaleGeneration {
        /// The generation currently committed on disk.
        current: u64,
    },
    /// The requested vault does not exist on this Secrets node.
    #[error("vault not found on this secrets node")]
    NotFound,
    /// The backup bundle format version is unsupported or inconsistent.
    #[error("invalid encrypted backup bundle")]
    InvalidBackup,
    /// An underlying filesystem or serialization error occurred.
    #[error("secrets storage I/O error: {0}")]
    Io(#[from] io::Error),
    /// Internal storage lock was poisoned.
    #[error("secrets storage lock poisoned")]
    LockPoisoned,
    /// The vault was deleted on this node. Its id stays used, so it can never be created again.
    #[error("vault was deleted on this secrets node")]
    Deleted,
}

/// Explicit ciphertext-only vault store for a single infraternal node.
///
/// Defaults to `role_enabled = false`. Calling any storage method while the
/// role is disabled fails with [`StorageError::RoleDisabled`] without touching
/// the filesystem.
#[derive(Clone)]
pub struct SecretsNodeStore {
    inner: Arc<StoreInner>,
}

/// One bounded raw byte slice read directly by offset from a stored encrypted envelope file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeChunkSlice {
    /// Opaque vault identifier.
    pub vault_id: VaultId,
    /// Committed generation of the stored envelope.
    pub generation: u64,
    /// Total serialized envelope file length in bytes.
    pub total_bytes: usize,
    /// Starting byte offset of `bytes`.
    pub offset: usize,
    /// Raw UTF-8 JSON bytes at `[offset..offset + bytes.len()]`.
    pub bytes: Vec<u8>,
    /// `true` when `offset + bytes.len() == total_bytes`.
    pub done: bool,
}

/// Open-file identity key used to ensure the generation cache never labels new file bytes with an old generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    pub(crate) len: u64,
    mtime_nanos: u128,
}

impl FileIdentity {
    /// Captures the exact identity of an already-open file handle's metadata.
    pub(crate) fn from_metadata(meta: &fs::Metadata) -> Self {
        let mtime_nanos = meta
            .modified()
            .ok()
            .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |dur| dur.as_nanos());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
                len: meta.len(),
                mtime_nanos,
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                len: meta.len(),
                mtime_nanos,
            }
        }
    }
}

/// Shared state behind a cloneable [`SecretsNodeStore`] handle.
struct StoreInner {
    node_id: String,
    root_dir: PathBuf,
    authority: TransferAuthority,
    role_enabled: AtomicBool,
    write_lock: Mutex<()>,
    /// Small `(generation, FileIdentity)` cache keyed by `vault_id` so `get_chunk_slice` is O(1) I/O per chunk.
    meta_cache: Mutex<HashMap<String, (u64, FileIdentity)>>,
    /// Count of metadata cache misses (for verifying linear chunked read behaviour in tests).
    meta_cache_misses: AtomicU64,
    /// Chunked uploads and write streams, bounded by count, per-actor share, and total bytes.
    staging: Mutex<crate::stream::StagingRegistry>,
    /// Directories above `root_dir` whose entries still need one flush, so the
    /// vault directory itself survives a power loss. `None` until the first write.
    unflushed_parents: Mutex<Option<Vec<PathBuf>>>,
    /// Records directory flushes and fails chosen ones in tests.
    #[cfg(test)]
    flush_probe: Mutex<tests::FlushProbe>,
    /// Active snapshot-isolated read-stream slots bounded by count, per-actor share, and stall timeout.
    read_streams: Mutex<crate::stream::ReadStreamRegistry>,
}

impl SecretsNodeStore {
    /// Creates a new store bound to `node_id` and `root_dir` with the `secrets` role **disabled** by default.
    ///
    /// Does not create `root_dir` on disk until the role is explicitly enabled
    /// and a write or restore occurs.
    #[must_use]
    pub fn new(
        node_id: impl Into<String>,
        root_dir: PathBuf,
        authority: TransferAuthority,
    ) -> Self {
        Self {
            inner: Arc::new(StoreInner {
                node_id: node_id.into(),
                root_dir,
                authority,
                role_enabled: AtomicBool::new(false),
                write_lock: Mutex::new(()),
                meta_cache: Mutex::new(HashMap::new()),
                meta_cache_misses: AtomicU64::new(0),
                staging: Mutex::new(crate::stream::StagingRegistry::default()),
                unflushed_parents: Mutex::new(None),
                #[cfg(test)]
                flush_probe: Mutex::default(),
                read_streams: Mutex::new(crate::stream::ReadStreamRegistry::default()),
            }),
        }
    }

    /// Returns this node's identifier.
    #[must_use]
    pub fn node_id(&self) -> &str {
        &self.inner.node_id
    }

    /// Returns whether the explicit `secrets` storage role is enabled on this node.
    #[must_use]
    pub fn is_role_enabled(&self) -> bool {
        self.inner.role_enabled.load(Ordering::Acquire)
    }

    /// Enables or disables the explicit `secrets` storage role on this node.
    ///
    /// Acquires `write_lock` so disabling the role cannot race with an in-flight
    /// write or backup restore creating storage files.
    pub fn set_role_enabled(&self, enabled: bool) {
        let _guard = self.inner.write_lock.lock();
        self.inner.role_enabled.store(enabled, Ordering::Release);
        if enabled {
            self.sweep_orphaned_temps();
        } else {
            if let Ok(mut reads) = self.inner.read_streams.lock() {
                reads.close_all();
            }
            if let Ok(mut staging) = self.inner.staging.lock() {
                staging.close_all();
            }
        }
    }

    /// Releases every transfer whose timer or deadline passed before `now_unix_secs`,
    /// closing its files. Safe to call at any time.
    pub fn sweep_expired_transfers(&self, now_unix_secs: i64) {
        if let Ok(mut reads) = self.inner.read_streams.lock() {
            reads.sweep_expired(now_unix_secs);
        }
        if let Ok(mut staging) = self.inner.staging.lock() {
            staging.sweep_expired(now_unix_secs);
        }
    }

    /// Removes the temp files a crash left behind: stream staging files
    /// (`.stream.*.tmp`) no active stream owns, and conditional-write files
    /// (`.vault_*.tmp`).
    ///
    /// Runs when the `secrets` role is enabled. The caller holds `write_lock`, so
    /// no conditional write is in flight.
    fn sweep_orphaned_temps(&self) {
        // Held for the whole scan: a stream registers and creates its file under
        // this lock. Without it we cannot tell a live file from an orphan.
        let Ok(staging) = self.inner.staging.lock() else {
            return;
        };
        let active_paths = staging.active_tmp_paths();
        let Ok(entries) = fs::read_dir(&self.inner.root_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if (name.starts_with(".stream.") || name.starts_with(".vault_"))
                && path.extension().is_some_and(|ext| ext == "tmp")
                && !active_paths.contains(&path)
            {
                // A file that cannot be removed now is retried at the next enable.
                let _ = fs::remove_file(&path);
            }
        }
    }

    /// Counts the number of committed encrypted vault files currently stored on this node.
    ///
    /// Returns `0` when the storage directory does not exist yet. A file whose vault has a tombstone is not counted:
    /// it is what a crash in the middle of [`Self::tombstone_vault`] left behind.
    ///
    /// # Errors
    /// Returns [`StorageError::Io`] if reading an existing storage directory fails.
    pub fn vault_count(&self) -> Result<usize, StorageError> {
        if !self.inner.root_dir.exists() {
            return Ok(0);
        }
        let mut count = 0usize;
        for entry in fs::read_dir(&self.inner.root_dir)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| self.live_envelope_name(name))
            {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Returns metadata (`generation` and `ciphertext_sha256`) for `vault_id` after verifying `grant`.
    ///
    /// # Errors
    /// Returns [`StorageError::RoleDisabled`], [`StorageError::Unauthorized`],
    /// [`StorageError::Deleted`], or [`StorageError::Io`].
    pub fn head(
        &self,
        grant: &TransferGrant,
        vault_id: &VaultId,
        now_unix_secs: i64,
    ) -> Result<VaultHead, StorageError> {
        self.require_role()?;
        self.inner.authority.verify(
            grant,
            &self.inner.node_id,
            vault_id,
            TransferAction::Read,
            None,
            now_unix_secs,
        )?;
        // First, so a file a crash left beside its tombstone is never reported, and generation 0 never invites a
        // create that can never succeed.
        self.refuse_deleted(vault_id)?;
        let Some(env) = self.read_stored_envelope(vault_id)? else {
            return Ok(VaultHead {
                vault_id: vault_id.clone(),
                generation: 0,
                ciphertext_sha256: None,
            });
        };
        Ok(VaultHead {
            vault_id: env.vault_id,
            generation: env.generation,
            ciphertext_sha256: Some(env.ciphertext_sha256),
        })
    }

    /// Downloads the stored encrypted [`VaultEnvelope`] for `vault_id` after verifying `grant`.
    ///
    /// # Errors
    /// Returns [`StorageError::RoleDisabled`], [`StorageError::Unauthorized`],
    /// [`StorageError::Deleted`], [`StorageError::NotFound`], or [`StorageError::Io`].
    pub fn get(
        &self,
        grant: &TransferGrant,
        vault_id: &VaultId,
        now_unix_secs: i64,
    ) -> Result<VaultEnvelope, StorageError> {
        self.require_role()?;
        self.inner.authority.verify(
            grant,
            &self.inner.node_id,
            vault_id,
            TransferAction::Read,
            None,
            now_unix_secs,
        )?;
        // First, so a file a crash left beside its tombstone is never handed out.
        self.refuse_deleted(vault_id)?;
        self.read_stored_envelope(vault_id)?
            .ok_or(StorageError::NotFound)
    }

    /// Returns the number of chunk-read metadata cache misses observed by this store handle.
    #[must_use]
    pub fn chunk_meta_cache_misses(&self) -> u64 {
        self.inner.meta_cache_misses.load(Ordering::Acquire)
    }

    /// Reads one bounded raw byte slice at `offset` directly from the stored envelope file in O(1) I/O.
    ///
    /// Verifies role enablement and `TransferAction::Read` grant, validates the
    /// stored envelope against the open file's `(dev, ino, len, mtime)` identity
    /// (parsing from the same open file handle on cache miss so concurrent renames
    /// never mismatch generation and bytes), and seeks directly to `offset`.
    ///
    /// # Errors
    /// Returns [`StorageError::RoleDisabled`], [`StorageError::Unauthorized`],
    /// [`StorageError::Deleted`], [`StorageError::NotFound`], [`StorageError::ConditionalMismatch`], or
    /// [`StorageError::Io`].
    pub fn get_chunk_slice(
        &self,
        grant: &TransferGrant,
        vault_id: &VaultId,
        offset: usize,
        max_bytes: usize,
        now_unix_secs: i64,
    ) -> Result<EnvelopeChunkSlice, StorageError> {
        self.require_role()?;
        self.inner.authority.verify(
            grant,
            &self.inner.node_id,
            vault_id,
            TransferAction::Read,
            None,
            now_unix_secs,
        )?;
        self.refuse_deleted(vault_id)?;
        let path = self.envelope_path(vault_id);
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(StorageError::NotFound);
            }
            Err(err) => return Err(StorageError::Io(err)),
        };
        let meta = file.metadata()?;
        let file_id = FileIdentity::from_metadata(&meta);
        let total_bytes = usize::try_from(file_id.len).map_err(|_| {
            StorageError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "stored envelope exceeds addressable size",
            ))
        })?;
        if total_bytes > crate::plugin::MAX_SERIALIZED_ENVELOPE_BYTES {
            return Err(StorageError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "stored envelope exceeds maximum serialized size",
            )));
        }
        if offset > total_bytes {
            return Err(StorageError::ConditionalMismatch);
        }

        let cached_gen = self.inner.meta_cache.lock().ok().and_then(|cache| {
            cache
                .get(vault_id.as_str())
                .copied()
                .filter(|&(_, cached_id)| cached_id == file_id)
                .map(|(generation, _)| generation)
        });
        let generation = if let Some(gen_num) = cached_gen {
            gen_num
        } else {
            self.inner.meta_cache_misses.fetch_add(1, Ordering::AcqRel);
            let mut full_bytes = Vec::with_capacity(total_bytes);
            file.read_to_end(&mut full_bytes)?;
            let env: VaultEnvelope = serde_json::from_slice(&full_bytes)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            if &env.vault_id != vault_id {
                return Err(StorageError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stored envelope vault_id mismatch",
                )));
            }
            if let Ok(mut cache) = self.inner.meta_cache.lock() {
                cache.insert(vault_id.as_str().to_owned(), (env.generation, file_id));
            }
            env.generation
        };

        let end = offset.saturating_add(max_bytes).min(total_bytes);
        let to_read = end - offset;
        let offset_u64 = u64::try_from(offset).map_err(|_| StorageError::ConditionalMismatch)?;
        file.seek(SeekFrom::Start(offset_u64))?;
        let mut bytes = vec![0u8; to_read];
        file.read_exact(&mut bytes)?;

        Ok(EnvelopeChunkSlice {
            vault_id: vault_id.clone(),
            generation,
            total_bytes,
            offset,
            bytes,
            done: end == total_bytes,
        })
    }

    /// Verifies that a write [`TransferGrant`] is valid for this node, vault, expected generation,
    /// and request ID before staging chunked upload bytes.
    ///
    /// # Errors
    /// Returns [`StorageError::RoleDisabled`], [`StorageError::Unauthorized`], or
    /// [`StorageError::ConditionalMismatch`].
    pub fn verify_write_grant(
        &self,
        grant: &TransferGrant,
        vault_id: &VaultId,
        expected_generation: u64,
        request_id: &str,
        now: i64,
    ) -> Result<(), StorageError> {
        self.require_role()?;
        self.inner.authority.verify(
            grant,
            &self.inner.node_id,
            vault_id,
            TransferAction::Write,
            Some(expected_generation),
            now,
        )?;
        if grant.request_id != request_id {
            return Err(StorageError::ConditionalMismatch);
        }
        Ok(())
    }

    /// Performs an authorised, atomic conditional write of `envelope` on this Secrets node.
    ///
    /// # Errors
    /// Returns [`StorageError::RoleDisabled`], [`StorageError::Unauthorized`],
    /// [`StorageError::InvalidEnvelope`], [`StorageError::ConditionalMismatch`],
    /// [`StorageError::StaleGeneration`], or [`StorageError::Io`].
    pub fn put_conditional(
        &self,
        grant: &TransferGrant,
        expected_generation: u64,
        envelope: &VaultEnvelope,
        now_unix_secs: i64,
    ) -> Result<WriteReceipt, StorageError> {
        self.require_role()?;
        self.inner.authority.verify(
            grant,
            &self.inner.node_id,
            &envelope.vault_id,
            TransferAction::Write,
            Some(expected_generation),
            now_unix_secs,
        )?;
        validate_envelope_structure(envelope)?;

        let Some(next_generation) = expected_generation.checked_add(1) else {
            return Err(StorageError::ConditionalMismatch);
        };
        if envelope.generation != next_generation || envelope.request_id != grant.request_id {
            return Err(StorageError::ConditionalMismatch);
        }

        let _guard = self
            .inner
            .write_lock
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?;
        self.require_role()?;
        self.refuse_deleted(&envelope.vault_id)?;

        let current = self.read_stored_envelope(&envelope.vault_id)?;
        let current_generation = current.as_ref().map_or(0, |env| env.generation);

        if let Some(existing) = &current
            && existing == envelope
        {
            self.ensure_vault_dir()?;
            return Ok(WriteReceipt {
                vault_id: existing.vault_id.clone(),
                generation: existing.generation,
                ciphertext_sha256: existing.ciphertext_sha256.clone(),
                idempotent_retry: true,
                durable: self.flush_vault_dirs(),
            });
        }

        if current_generation != expected_generation {
            return Err(StorageError::StaleGeneration {
                current: current_generation,
            });
        }

        let durable = self.write_envelope_atomic(envelope)?;
        Ok(WriteReceipt {
            vault_id: envelope.vault_id.clone(),
            generation: envelope.generation,
            ciphertext_sha256: envelope.ciphertext_sha256.clone(),
            idempotent_retry: false,
            durable,
        })
    }

    /// Exports all committed encrypted vault envelopes from this Secrets node as a ciphertext-only backup.
    ///
    /// # Errors
    /// Returns [`StorageError::RoleDisabled`], [`StorageError::InvalidEnvelope`],
    /// or [`StorageError::Io`].
    pub fn export_encrypted_backup(&self) -> Result<BackupBundle, StorageError> {
        self.require_role()?;
        let _guard = self
            .inner
            .write_lock
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?;
        self.require_role()?;

        let mut envelopes = Vec::new();
        if self.inner.root_dir.exists() {
            for entry in fs::read_dir(&self.inner.root_dir)? {
                let entry = entry?;
                let path = entry.path();
                if path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| self.live_envelope_name(name))
                {
                    let bytes = fs::read(&path)?;
                    let env: VaultEnvelope = serde_json::from_slice(&bytes)
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                    validate_envelope_structure(&env)?;
                    envelopes.push(env);
                }
            }
        }
        envelopes.sort_by(|left, right| left.vault_id.cmp(&right.vault_id));
        Ok(BackupBundle {
            version: 1,
            envelopes,
        })
    }

    /// Restores an encrypted [`BackupBundle`] onto this Secrets node without ever seeing plaintext.
    ///
    /// Validates every envelope before committing any file and refuses to
    /// downgrade any vault whose local generation is strictly higher than the
    /// backup's generation.
    ///
    /// # Errors
    /// Returns [`StorageError::RoleDisabled`], [`StorageError::InvalidBackup`],
    /// [`StorageError::InvalidEnvelope`], [`StorageError::StaleGeneration`], or
    /// [`StorageError::Io`].
    pub fn restore_encrypted_backup(
        &self,
        bundle: &BackupBundle,
    ) -> Result<RestoreReport, StorageError> {
        self.require_role()?;
        if bundle.version != 1 {
            return Err(StorageError::InvalidBackup);
        }
        // Validate every envelope structure and reject duplicate vault IDs before locking.
        let mut seen = std::collections::HashSet::with_capacity(bundle.envelopes.len());
        for env in &bundle.envelopes {
            if !seen.insert(env.vault_id.as_str()) {
                return Err(StorageError::InvalidBackup);
            }
            validate_envelope_structure(env)?;
        }

        let _guard = self
            .inner
            .write_lock
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?;
        self.require_role()?;

        // Phase 1: check every envelope against local disk state before writing anything.
        let mut to_write = Vec::new();
        let mut unchanged_vaults = 0usize;

        for env in &bundle.envelopes {
            // A backup taken before a delete must not bring the vault back.
            self.refuse_deleted(&env.vault_id)?;
            if let Some(existing) = self.read_stored_envelope(&env.vault_id)? {
                if existing.generation > env.generation {
                    return Err(StorageError::StaleGeneration {
                        current: existing.generation,
                    });
                }
                if existing.generation == env.generation {
                    if existing == *env {
                        unchanged_vaults += 1;
                        continue;
                    }
                    return Err(StorageError::StaleGeneration {
                        current: existing.generation,
                    });
                }
            }
            to_write.push(env);
        }

        // Phase 2: commit only after all bundle entries passed validation.
        let mut unconfirmed_vaults = 0usize;
        for env in &to_write {
            if !self.write_envelope_atomic(env)? {
                unconfirmed_vaults += 1;
            }
        }
        // Vaults already in place may be the ones an earlier restore could not confirm.
        if unchanged_vaults > 0 {
            self.ensure_vault_dir()?;
            if !self.flush_vault_dirs() {
                unconfirmed_vaults += unchanged_vaults;
            }
        }

        Ok(RestoreReport {
            restored_vaults: to_write.len(),
            unchanged_vaults,
            unconfirmed_vaults,
        })
    }

    /// Deletes `vault_id` from this node for good: a tombstone is written and flushed first, then the vault's file is
    /// removed. From then on every write, stream commit and restore of this id fails with [`StorageError::Deleted`],
    /// and reads say so too. Deleting a deleted (or never stored) id again is fine and only makes sure of the tombstone.
    ///
    /// This is the storage half of a delete. It does not authorise anything: the delete action that calls it must first
    /// check the owner's delete proof (`write_proof::delete_proof_message`), as writes check theirs. No such
    /// action exists yet (#830); this is the hook it calls.
    ///
    /// Why a tombstone: without it, a relay that kept the vault's first file and its create proof could replay them
    /// after the delete, and the node, seeing no vault, would create it again with the old key and contents.
    ///
    /// # Errors
    /// [`StorageError::RoleDisabled`], [`StorageError::LockPoisoned`], or [`StorageError::Io`] when the tombstone or the
    /// removal could not be made durable. A tombstone that was written stays, so a failed delete can only be retried,
    /// never undone by a crash.
    pub fn tombstone_vault(&self, vault_id: &VaultId) -> Result<(), StorageError> {
        self.require_role()?;
        let _guard = self
            .inner
            .write_lock
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?;
        self.require_role()?;
        self.ensure_vault_dir()?;
        let tombstone = self.tombstone_path(vault_id);
        match create_private_file(&tombstone) {
            Ok(file) => file.sync_all()?,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
        // The tombstone must be on disk before the file goes, or a crash could leave neither.
        self.flush_dir(&self.inner.root_dir)?;
        match fs::remove_file(self.envelope_path(vault_id)) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        if let Ok(mut cache) = self.inner.meta_cache.lock() {
            cache.remove(vault_id.as_str());
        }
        self.flush_dir(&self.inner.root_dir)?;
        Ok(())
    }

    /// Returns the filesystem path of `vault_id`'s tombstone (see [`Self::tombstone_vault`]).
    fn tombstone_path(&self, vault_id: &VaultId) -> PathBuf {
        self.inner
            .root_dir
            .join(format!("{}.deleted", vault_id.as_str()))
    }

    /// True when `name` is a vault file (`<id>.env.json`) whose vault has no tombstone. A file beside a tombstone is the
    /// leftover of a crash inside [`Self::tombstone_vault`]; it is a deleted vault and must not be counted or exported.
    /// One `stat` per vault file; a tombstone that cannot be checked counts as present, so unsure never exports.
    fn live_envelope_name(&self, name: &str) -> bool {
        let Some(id) = name.strip_suffix(".env.json") else {
            return false;
        };
        matches!(
            fs::symlink_metadata(self.inner.root_dir.join(format!("{id}.deleted"))),
            Err(err) if err.kind() == io::ErrorKind::NotFound
        )
    }

    /// Fails with [`StorageError::Deleted`] when `vault_id` has a tombstone. One `stat` per read, write or restore; it
    /// runs before the vault's file is read, so a file a crash left beside the tombstone is never served.
    fn refuse_deleted(&self, vault_id: &VaultId) -> Result<(), StorageError> {
        match fs::symlink_metadata(self.tombstone_path(vault_id)) {
            Ok(_) => Err(StorageError::Deleted),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            // Unsure means refuse: a store that cannot tell must not create.
            Err(err) => Err(err.into()),
        }
    }

    /// Returns the filesystem path where `vault_id`'s committed envelope is stored.
    #[must_use]
    pub fn envelope_path(&self, vault_id: &VaultId) -> PathBuf {
        self.inner
            .root_dir
            .join(format!("{}.env.json", vault_id.as_str()))
    }

    /// Returns this node's storage root directory for crate-internal stream staging.
    pub(crate) fn root_dir(&self) -> &Path {
        &self.inner.root_dir
    }

    /// Borrows the node's staging registry (chunked uploads and write streams).
    pub(crate) fn staging(&self) -> &Mutex<crate::stream::StagingRegistry> {
        &self.inner.staging
    }

    /// Borrows the read-stream concurrency registry for crate-internal stream lifecycle management.
    pub(crate) fn read_streams(&self) -> &Mutex<crate::stream::ReadStreamRegistry> {
        &self.inner.read_streams
    }

    /// Opens a snapshot-isolated file handle for `vault_id` and returns `(file, generation, total_bytes)`.
    pub(crate) fn open_verified_snapshot(
        &self,
        grant: &TransferGrant,
        vault_id: &VaultId,
        now_unix_secs: i64,
    ) -> Result<(File, u64, usize), StorageError> {
        self.require_role()?;
        self.inner.authority.verify(
            grant,
            &self.inner.node_id,
            vault_id,
            TransferAction::Read,
            None,
            now_unix_secs,
        )?;
        let path = self.envelope_path(vault_id);
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(StorageError::NotFound);
            }
            Err(err) => return Err(StorageError::Io(err)),
        };
        let meta = file.metadata()?;
        let file_id = FileIdentity::from_metadata(&meta);
        let total_bytes = usize::try_from(file_id.len).map_err(|_| {
            StorageError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "stored envelope exceeds addressable size",
            ))
        })?;
        if total_bytes > crate::plugin::MAX_SERIALIZED_ENVELOPE_BYTES {
            return Err(StorageError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "stored envelope exceeds maximum serialized size",
            )));
        }
        let cached_gen = self.inner.meta_cache.lock().ok().and_then(|cache| {
            cache
                .get(vault_id.as_str())
                .copied()
                .filter(|&(_, cached_id)| cached_id == file_id)
                .map(|(generation, _)| generation)
        });
        let generation = if let Some(gen_num) = cached_gen {
            gen_num
        } else {
            self.inner.meta_cache_misses.fetch_add(1, Ordering::AcqRel);
            let mut full_bytes = Vec::with_capacity(total_bytes);
            file.read_to_end(&mut full_bytes)?;
            let env: VaultEnvelope = serde_json::from_slice(&full_bytes)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            if &env.vault_id != vault_id {
                return Err(StorageError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stored envelope vault_id mismatch",
                )));
            }
            if let Ok(mut cache) = self.inner.meta_cache.lock() {
                cache.insert(vault_id.as_str().to_owned(), (env.generation, file_id));
            }
            file.seek(SeekFrom::Start(0))?;
            env.generation
        };
        Ok((file, generation, total_bytes))
    }

    /// Commits a pre-staged `0600` temp file containing a validated [`VaultEnvelope`] atomically under `write_lock`.
    pub(crate) fn commit_staged_file(
        &self,
        tmp_path: &Path,
        expected_generation: u64,
        envelope: &VaultEnvelope,
    ) -> Result<WriteReceipt, StorageError> {
        let _guard = self
            .inner
            .write_lock
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?;
        self.require_role()?;
        if let Err(deleted) = self.refuse_deleted(&envelope.vault_id) {
            let _ = fs::remove_file(tmp_path);
            return Err(deleted);
        }

        let current = self.read_stored_envelope(&envelope.vault_id)?;
        let current_generation = current.as_ref().map_or(0, |env| env.generation);

        if let Some(existing) = &current
            && existing == envelope
        {
            let _ = fs::remove_file(tmp_path);
            self.ensure_vault_dir()?;
            return Ok(WriteReceipt {
                vault_id: existing.vault_id.clone(),
                generation: existing.generation,
                ciphertext_sha256: existing.ciphertext_sha256.clone(),
                idempotent_retry: true,
                durable: self.flush_vault_dirs(),
            });
        }

        if current_generation != expected_generation {
            let _ = fs::remove_file(tmp_path);
            return Err(StorageError::StaleGeneration {
                current: current_generation,
            });
        }

        let committed_id = fs::metadata(tmp_path)
            .ok()
            .map(|meta| FileIdentity::from_metadata(&meta));
        let durable = self.publish(tmp_path, envelope, committed_id)?;
        Ok(WriteReceipt {
            vault_id: envelope.vault_id.clone(),
            generation: envelope.generation,
            ciphertext_sha256: envelope.ciphertext_sha256.clone(),
            idempotent_retry: false,
            durable,
        })
    }

    /// Renames the flushed temp file over `envelope`'s vault file, then flushes the
    /// directory.
    ///
    /// An error means the stored file is unchanged and the temp file is gone. `Ok`
    /// means the new file is in place; `false` means the flush failed, so it is not
    /// yet confirmed to survive a power loss.
    fn publish(
        &self,
        tmp_path: &Path,
        envelope: &VaultEnvelope,
        committed_id: Option<FileIdentity>,
    ) -> Result<bool, StorageError> {
        if let Err(err) = fs::rename(tmp_path, self.envelope_path(&envelope.vault_id)) {
            let _ = fs::remove_file(tmp_path);
            return Err(StorageError::Io(err));
        }
        // The file is replaced from here on, whatever the flush says.
        if let Ok(mut cache) = self.inner.meta_cache.lock() {
            cache.remove(envelope.vault_id.as_str());
            if let Some(file_id) = committed_id {
                cache.insert(
                    envelope.vault_id.as_str().to_owned(),
                    (envelope.generation, file_id),
                );
            }
        }
        Ok(self.flush_vault_dirs())
    }

    /// Creates the private vault directory if needed, remembering which parent
    /// directories still need a flush on the first write.
    pub(crate) fn ensure_vault_dir(&self) -> io::Result<()> {
        let root = &self.inner.root_dir;
        if let Ok(mut pending) = self.inner.unflushed_parents.lock()
            && pending.is_none()
        {
            // Each parent up to the first one that already existed holds a new entry.
            let mut parents = Vec::new();
            for parent in root.ancestors().skip(1) {
                if parent.as_os_str().is_empty() {
                    break;
                }
                parents.push(parent.to_path_buf());
                if parent.exists() {
                    break;
                }
            }
            *pending = Some(parents);
        }
        ensure_private_dir(root)
    }

    /// Flushes the vault directory and any parent still waiting for its first
    /// flush. Returns whether everything is confirmed on disk.
    fn flush_vault_dirs(&self) -> bool {
        let own = self.flush_dir(&self.inner.root_dir).is_ok();
        let parents = self
            .inner
            .unflushed_parents
            .lock()
            .is_ok_and(|mut pending| {
                pending.as_mut().is_some_and(|parents| {
                    parents.retain(|parent| self.flush_dir(parent).is_err());
                    parents.is_empty()
                })
            });
        own && parents
    }

    /// Flushes one directory's metadata to disk.
    #[cfg_attr(
        not(test),
        allow(clippy::unused_self, reason = "tests inject failures through `self`")
    )]
    fn flush_dir(&self, path: &Path) -> io::Result<()> {
        #[cfg(test)]
        if let Ok(mut probe) = self.inner.flush_probe.lock() {
            probe.observe(path)?;
        }
        sync_dir(path)
    }

    /// Fails with [`StorageError::RoleDisabled`] unless this node has the `secrets` role enabled.
    fn require_role(&self) -> Result<(), StorageError> {
        if !self.is_role_enabled() {
            return Err(StorageError::RoleDisabled);
        }
        Ok(())
    }

    /// Loads the stored envelope JSON for `vault_id`, returning `Ok(None)` if not yet written.
    fn read_stored_envelope(
        &self,
        vault_id: &VaultId,
    ) -> Result<Option<VaultEnvelope>, StorageError> {
        let path = self.envelope_path(vault_id);
        match fs::read(&path) {
            Ok(bytes) => {
                let env: VaultEnvelope = serde_json::from_slice(&bytes)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                if &env.vault_id != vault_id {
                    return Err(StorageError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "stored envelope vault_id mismatch",
                    )));
                }
                Ok(Some(env))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(StorageError::Io(err)),
        }
    }

    /// Writes `envelope` to a `0600` temp file (`O_EXCL`), flushes it and publishes
    /// it. The result is that of [`Self::publish`].
    fn write_envelope_atomic(&self, envelope: &VaultEnvelope) -> Result<bool, StorageError> {
        self.ensure_vault_dir()?;
        let suffix = crate::os_random::hex::<8>().map_err(|_| {
            StorageError::Io(io::Error::other("no random bytes for a temporary name"))
        })?;
        let tmp_path = self.inner.root_dir.join(format!(
            ".{}.gen{}.{suffix}.tmp",
            envelope.vault_id.as_str(),
            envelope.generation,
        ));

        let serialized = serde_json::to_vec(envelope)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

        let mut file = create_private_file(&tmp_path)?;
        if let Err(err) = file.write_all(&serialized).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(StorageError::Io(err));
        }
        // Capture FileIdentity from the open temp file before drop and rename so
        // no concurrent external writer can race between rename and metadata().
        let committed_id = file
            .metadata()
            .ok()
            .map(|meta| FileIdentity::from_metadata(&meta));
        drop(file);

        self.publish(&tmp_path, envelope, committed_id)
    }
}

/// Creates the vault storage directory if missing with mode `0700` on Unix.
fn ensure_private_dir(path: &Path) -> io::Result<()> {
    if !path.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder.create(path)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Opens a brand-new staging file with `O_EXCL` (`create_new`) and mode `0600` on Unix.
pub(crate) fn create_private_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Flushes directory metadata after an atomic rename so the new generation survives power loss.
fn sync_dir(path: &Path) -> io::Result<()> {
    let dir = File::open(path)?;
    dir.sync_all()
}

/// Crash-handling tests that inject directory flush failures.
#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
