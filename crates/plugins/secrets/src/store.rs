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
//!
//! A vault created with a write key ([`SecretsNodeStore::put_proven`], #830)
//! keeps that composite ML-DSA-65 + Ed25519 public key beside its envelope
//! (`<vault_id>.wkey`, the 1,984 raw key bytes, `0600`; D434). From then on
//! only a write whose chained proof verified against that key changes the
//! vault ([`ProvenWrite`]): the grant-only paths (`put_conditional`, write
//! streams, backup restore) refuse such a vault. The key file is published
//! before the first envelope; the envelope's rename is what makes the vault
//! exist, so a crash between the two leaves an unused key that the next create
//! replaces.
//!
//! A proven create must come from an admission (#830, D434,
//! `contracts/secrets-create.md`): the account's create key signed for this
//! vault and key, and the write names that admission ([`CreateOrigin`]). Under
//! the write lock the commit asks again whether the account still pins the
//! same create key and the genesis is unchanged, so a key replaced since the
//! admit voids the create. A create sent again after a lost reply is the one
//! write that carries a wrap to an existing vault: it commits nothing and gets
//! a receipt only when its envelope and wrap equal the stored ones. Write
//! streams never create a vault.
//!
//! A proven create also stores the vault's key wrap (`<vault_id>.wrap`,
//! `0600`): the vault key sealed under the account key, ciphertext the node
//! cannot open. Only a well-formed `VaultKeyWrap` of this vault and key is
//! stored ([`valid_wrap`]). It is written with the write key,
//! before the envelope, and lets a device list its vaults from the node alone.

use crate::{
    auth::{TransferAction, TransferAuthError, TransferAuthority, TransferGrant},
    create_keys::CreateOrigin,
    envelope::{EnvelopeError, VaultEnvelope, VaultId, validate_envelope_structure},
    write_proof::{ChainCheck, WritePublicKey, digest_to_hex},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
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

/// Largest vault key wrap a create may store, in bytes, counted as the wrap
/// JSON-encoded as one string, the way a vault listing carries it (#830). A
/// real `VaultKeyWrap` is about 300; [`valid_wrap`] checks the shape too.
pub const MAX_WRAP_BYTES: usize = 2048;

/// Most vaults one host stores (#830, review P2-1). A create is checked only
/// against the key its own chunk 0 brings, so without this bound anyone who can
/// reach the owner calls could fill the host with vaults.
///
/// A fail-closed default pending kayg's call on the real number (and on an
/// account signature for creates, which is the owner's question, not built).
pub const MAX_VAULTS_PER_HOST: usize = 1024;

/// Most bytes one host stores across its live vaults' files: each envelope,
/// `.wkey` and `.wrap` (#830, review P2-1). A fail-closed default pending
/// kayg's call, like [`MAX_VAULTS_PER_HOST`].
pub const MAX_STORED_BYTES_PER_HOST: u64 = 512 * 1024 * 1024;

/// The storage limits one store enforces. Hosts use [`StorageLimits::default`],
/// which is [`MAX_VAULTS_PER_HOST`] and [`MAX_STORED_BYTES_PER_HOST`]; tests
/// build stores with small limits so they can reach them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StorageLimits {
    /// Most live vaults.
    pub(crate) vaults: usize,
    /// Most bytes across the live vaults' files.
    pub(crate) bytes: u64,
}

impl Default for StorageLimits {
    /// The per-host defaults.
    fn default() -> Self {
        Self {
            vaults: MAX_VAULTS_PER_HOST,
            bytes: MAX_STORED_BYTES_PER_HOST,
        }
    }
}

/// One stored vault as [`SecretsNodeStore::stored_vault`] reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredVault {
    /// Opaque vault identifier.
    pub vault_id: VaultId,
    /// Committed generation.
    pub generation: u64,
    /// Lowercase hex SHA-256 of the stored ciphertext.
    pub ciphertext_sha256: String,
    /// Stored envelope size in bytes.
    pub size_bytes: u64,
    /// The vault's write key, when it was created with one.
    pub write_public_key: Option<WritePublicKey>,
    /// The vault's key wrap (UTF-8 JSON, ciphertext), when its create stored one.
    pub wrap: Option<String>,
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
    /// A write proof is missing, does not verify, or tries to replace a vault's
    /// write key; or a grant-only write reached a vault that has a write key.
    #[error("vault write proof refused")]
    ProofRefused,
}

/// A vault write whose proof held and whose every chunk followed it (#830, D434): what
/// [`SecretsNodeStore::put_proven`] commits.
///
/// The proof is one composite ML-DSA-65 + Ed25519 signature, checked on chunk 0 before anything
/// was staged ([`ChainCheck::start`]); every later chunk was checked against the link the chunk
/// before it carried. This value exists only for a chain that also finished: every byte arrived
/// and the last link was the terminator for this file and `wrap` ([`Self::from_chain`]). So the
/// store does not verify the signature again; it re-checks under its write lock that the key the
/// proof verified against is still the vault's key, and that the envelope carries the digest the
/// proof signed.
#[derive(Debug)]
pub struct ProvenWrite {
    /// The key the proof verified against: the admitted one for a create, else the stored one.
    key: WritePublicKey,
    /// The admission a create came from; `None` for every write to an existing vault, including a
    /// create sent again after a lost reply. Only a write with an origin can make a vault.
    create: Option<CreateOrigin>,
    /// The vault key wrap the final chunk carried (UTF-8 JSON, at most [`MAX_WRAP_BYTES`]): a
    /// create's, or the stored one again on a create sent again.
    wrap: Option<String>,
    /// The ciphertext digest the proof signed.
    ciphertext_sha256: [u8; 32],
    /// SHA-256 of the exact bytes the proof signed, which names this write in a save receipt.
    write_digest: [u8; 32],
}

impl ProvenWrite {
    /// The proven write of a chain the caller checked chunk by chunk from a proof made with `key`.
    /// `create` is the admission a create came from (its `key` is the admitted one), `None` for a
    /// write to an existing vault (its `key` is the stored one), and `wrap` is what the final
    /// chunk carried.
    ///
    /// The caller must have started `chain` with this same `key`: the pair is what the proof
    /// verified, and this type only carries it to the commit.
    ///
    /// # Errors
    /// [`StorageError::ProofRefused`] when the chain is not finished: bytes are missing, or the
    /// last link is not the terminator for this file length, chunk count and `wrap`.
    pub fn from_chain(
        chain: &ChainCheck,
        key: WritePublicKey,
        create: Option<CreateOrigin>,
        wrap: Option<String>,
    ) -> Result<Self, StorageError> {
        chain
            .finish(wrap.as_deref().map(str::as_bytes))
            .map_err(|_| StorageError::ProofRefused)?;
        Ok(Self {
            key,
            create,
            wrap,
            ciphertext_sha256: *chain.ciphertext_sha256(),
            write_digest: *chain.write_digest(),
        })
    }

    /// The key the proof verified against.
    #[must_use]
    pub const fn key(&self) -> &WritePublicKey {
        &self.key
    }

    /// SHA-256 of the exact bytes the proof signed (`write_digest`, U5 contract §5).
    #[must_use]
    pub const fn write_digest(&self) -> &[u8; 32] {
        &self.write_digest
    }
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

/// The device log line for a backup restore refused because a vault it would
/// create has an interrupted proven create's `.wkey` or `.wrap` beside it
/// (#830). The caller only sees the generic [`StorageError::ProofRefused`],
/// which every proof refusal shares, so without this line the owner could not
/// tell why the restore failed. It is fixed text on purpose: no vault ID, key,
/// path or other detail of the bundle reaches the log.
const RESTORE_REFUSED_BESIDE_ORPHAN_KEY: &str = "Infraternal Secrets refused a backup restore: \
    a vault in it has key files from an unfinished create on this device. Nothing was restored. \
    Finish that create, or switch the Secrets role off and on to clear them, then restore again.";

/// Shared state behind a cloneable [`SecretsNodeStore`] handle.
struct StoreInner {
    node_id: String,
    root_dir: PathBuf,
    authority: TransferAuthority,
    role_enabled: AtomicBool,
    write_lock: Mutex<()>,
    /// How many vaults and bytes this host stores at most ([`SecretsNodeStore::admit`]).
    limits: StorageLimits,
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
        Self::with_limits(node_id, root_dir, authority, StorageLimits::default())
    }

    /// Like [`Self::new`], with storage limits other than the per-host
    /// defaults. Tests use it to reach the limits with a few small vaults.
    pub(crate) fn with_limits(
        node_id: impl Into<String>,
        root_dir: PathBuf,
        authority: TransferAuthority,
        limits: StorageLimits,
    ) -> Self {
        Self {
            inner: Arc::new(StoreInner {
                node_id: node_id.into(),
                root_dir,
                authority,
                role_enabled: AtomicBool::new(false),
                write_lock: Mutex::new(()),
                limits,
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
    /// (`.vault_*.tmp`). Also removes a vault's `.wkey` and `.wrap` when no
    /// envelope sits beside them: what a create leaves when its envelope write
    /// or folder flush fails. Holding `write_lock` is what makes that safe, as
    /// a create writes its side files and its envelope under that lock.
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
            } else if let Some(id) = name
                .strip_suffix(".wkey")
                .or_else(|| name.strip_suffix(".wrap"))
                && VaultId::parse(id).is_ok()
                && matches!(
                    fs::symlink_metadata(self.inner.root_dir.join(format!("{id}.env.json"))),
                    Err(err) if err.kind() == io::ErrorKind::NotFound
                )
            {
                // A side file with no envelope: a failed create's leftover.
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

    /// Lists the IDs of stored vaults after `after`, in vault ID order.
    ///
    /// Only file names that are canonical vault IDs count, and a vault with a
    /// tombstone never does (the file beside it is what a crash inside
    /// [`Self::tombstone_vault`] left). The caller checks the role and its own
    /// authority first, and pages through the result.
    ///
    /// # Errors
    /// Returns [`StorageError::RoleDisabled`] or [`StorageError::Io`].
    pub fn list_vault_ids(&self, after: Option<&VaultId>) -> Result<Vec<VaultId>, StorageError> {
        self.require_role()?;
        let mut ids = Vec::new();
        match fs::read_dir(&self.inner.root_dir) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry?;
                    if let Some(id) = entry
                        .file_name()
                        .to_str()
                        .filter(|name| self.live_envelope_name(name))
                        .and_then(|name| name.strip_suffix(".env.json"))
                        .and_then(|id| VaultId::parse(id).ok())
                    {
                        ids.push(id);
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(StorageError::Io(err)),
        }
        ids.retain(|id| after.is_none_or(|after| id > after));
        ids.sort();
        Ok(ids)
    }

    /// What the node keeps for `vault_id`: generation, digest, size, write key
    /// and wrap, all from one committed state (see [`Self::snapshot`]).
    /// `None` when the vault does not exist. Nothing inside the ciphertext is
    /// read.
    ///
    /// # Errors
    /// Returns [`StorageError::RoleDisabled`], [`StorageError::Deleted`] (so a
    /// deleted vault's key and wrap are never served, even when a crash left
    /// them on disk), [`StorageError::LockPoisoned`] or [`StorageError::Io`].
    pub fn stored_vault(&self, vault_id: &VaultId) -> Result<Option<StoredVault>, StorageError> {
        self.require_role()?;
        self.snapshot(vault_id)
    }

    /// Like [`Self::stored_vault`], after verifying a read `grant`: what an
    /// owner's head of one vault answers. One snapshot, so a reply can never
    /// pair "no vault yet" with the key and wrap of a create that landed
    /// between two reads, nor one generation with another's size.
    ///
    /// # Errors
    /// As [`Self::head`], plus [`StorageError::LockPoisoned`].
    pub fn head_stored(
        &self,
        grant: &TransferGrant,
        vault_id: &VaultId,
        now_unix_secs: i64,
    ) -> Result<Option<StoredVault>, StorageError> {
        self.require_role()?;
        self.inner.authority.verify(
            grant,
            &self.inner.node_id,
            vault_id,
            TransferAction::Read,
            None,
            now_unix_secs,
        )?;
        self.snapshot(vault_id)
    }

    /// Reads a vault's envelope, write key and wrap as one committed state.
    ///
    /// Holds `write_lock`, which every commit holds from its first side file
    /// to its envelope rename, so no write lands between the three reads. The
    /// envelope file is read once: its size is the length of those bytes, not
    /// a second `stat` that could see the next generation's file.
    fn snapshot(&self, vault_id: &VaultId) -> Result<Option<StoredVault>, StorageError> {
        let _guard = self
            .inner
            .write_lock
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?;
        self.require_role()?;
        self.refuse_deleted(vault_id)?;
        let bytes = match read_envelope_file(&self.envelope_path(vault_id)) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(StorageError::Io(err)),
        };
        let envelope = parse_stored_envelope(vault_id, &bytes)?;
        Ok(Some(StoredVault {
            vault_id: vault_id.clone(),
            generation: envelope.generation,
            ciphertext_sha256: envelope.ciphertext_sha256,
            size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            write_public_key: self.read_write_key(vault_id)?,
            wrap: self.read_wrap(vault_id)?,
        }))
    }

    /// What chunk 0 of an owner upload needs to know about `vault_id` before it
    /// stages anything: `None` when the vault does not exist, else its committed
    /// generation and its stored write key (`None` for a vault without one).
    ///
    /// The generation comes from the same `(generation, FileIdentity)` cache the
    /// chunked reads use, so a start on a vault whose file has not changed costs
    /// an open and an `fstat`; a cache miss reads the file once (bounded) and
    /// fills the cache. It takes no lock: the commit checks the generation and
    /// the key again under `write_lock`, so a race here can only refuse early,
    /// never let a write through.
    ///
    /// # Errors
    /// [`StorageError::RoleDisabled`], [`StorageError::Deleted`] for a
    /// tombstoned vault, or [`StorageError::Io`].
    pub(crate) fn upload_start_head(
        &self,
        vault_id: &VaultId,
    ) -> Result<Option<(u64, Option<WritePublicKey>)>, StorageError> {
        self.require_role()?;
        self.refuse_deleted(vault_id)?;
        let mut file = match open_vault_file(&self.envelope_path(vault_id)) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(StorageError::Io(err)),
        };
        let file_id = FileIdentity::from_metadata(&file.metadata()?);
        let cached = self.inner.meta_cache.lock().ok().and_then(|cache| {
            cache
                .get(vault_id.as_str())
                .copied()
                .filter(|&(_, cached_id)| cached_id == file_id)
                .map(|(generation, _)| generation)
        });
        let generation = if let Some(generation) = cached {
            generation
        } else {
            // A miss reads the whole envelope, like the chunk-read path, so it counts the same way.
            self.inner.meta_cache_misses.fetch_add(1, Ordering::AcqRel);
            let limit = crate::plugin::MAX_SERIALIZED_ENVELOPE_BYTES;
            let mut bytes = Vec::new();
            (&mut file)
                .take(len_u64(limit).saturating_add(1))
                .read_to_end(&mut bytes)?;
            if bytes.len() > limit {
                return Err(StorageError::Io(damaged_vault_file()));
            }
            let generation = parse_stored_envelope(vault_id, &bytes)?.generation;
            if let Ok(mut cache) = self.inner.meta_cache.lock() {
                cache.insert(vault_id.as_str().to_owned(), (generation, file_id));
            }
            generation
        };
        Ok(Some((generation, self.read_write_key(vault_id)?)))
    }

    /// Whether `vault_id` exists on this host, for an admit of its create (#830): `true` when its
    /// envelope file is there. Write-key and wrap files a crashed create left without an envelope
    /// do not make it exist; the commit replaces them. One `lstat` and no lock: the commit checks
    /// again under `write_lock` that the vault is still absent.
    ///
    /// # Errors
    /// [`StorageError::RoleDisabled`], [`StorageError::Deleted`] for a tombstoned vault, or
    /// [`StorageError::Io`].
    pub(crate) fn vault_exists(&self, vault_id: &VaultId) -> Result<bool, StorageError> {
        self.require_role()?;
        self.refuse_deleted(vault_id)?;
        match fs::symlink_metadata(self.envelope_path(vault_id)) {
            Ok(_) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(StorageError::Io(err)),
        }
    }

    /// The most vaults this host stores ([`StorageLimits::vaults`]); an admit counts live
    /// admissions and create uploads against it too.
    pub(crate) fn vault_limit(&self) -> usize {
        self.inner.limits.vaults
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
        // As every envelope read: no link followed, no FIFO blocks (P2-a).
        let mut file = match open_vault_file(&path) {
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
        self.commit_envelope(grant, expected_generation, envelope, None, now_unix_secs)
    }

    /// Like [`Self::put_conditional`], for a write whose chained proof held ([`ProvenWrite`], #830).
    ///
    /// Checks, in order and all before anything is written: the grant; the
    /// envelope's structure, which includes that `ciphertext_sha256` is the
    /// SHA-256 of the decoded ciphertext ([`validate_envelope_structure`]);
    /// `generation == expected_generation + 1`, the vault ID and the request
    /// ID; then, under the write lock, that the envelope's digest is the one
    /// the proof signed and the key rules. A create (no vault yet) stores the
    /// key it sent and its wrap. Any later write must not have sent a key (a
    /// key is never replaced), and the key its proof verified against must
    /// still be the stored one. Only then is the generation compared, so a
    /// stale write with a good proof is still refused.
    ///
    /// # Errors
    /// As [`Self::put_conditional`], plus [`StorageError::ProofRefused`].
    pub fn put_proven(
        &self,
        grant: &TransferGrant,
        expected_generation: u64,
        envelope: &VaultEnvelope,
        proof: &ProvenWrite,
        now_unix_secs: i64,
    ) -> Result<WriteReceipt, StorageError> {
        self.commit_envelope(
            grant,
            expected_generation,
            envelope,
            Some(proof),
            now_unix_secs,
        )
    }

    /// The write key stored with `vault_id`, if the vault exists and has one.
    ///
    /// # Errors
    /// Returns [`StorageError::RoleDisabled`], [`StorageError::Deleted`] or
    /// [`StorageError::Io`].
    pub fn write_key(&self, vault_id: &VaultId) -> Result<Option<WritePublicKey>, StorageError> {
        self.require_role()?;
        self.refuse_deleted(vault_id)?;
        if !self.envelope_path(vault_id).exists() {
            return Ok(None);
        }
        self.read_write_key(vault_id)
    }

    /// Shared body of [`Self::put_conditional`] (`proof` is `None`) and
    /// [`Self::put_proven`].
    fn commit_envelope(
        &self,
        grant: &TransferGrant,
        expected_generation: u64,
        envelope: &VaultEnvelope,
        proof: Option<&ProvenWrite>,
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
        let stored_key = match &current {
            Some(_) => self.read_write_key(&envelope.vault_id)?,
            None => None,
        };
        // A grant-only create next to an interrupted proven create's key files
        // would publish a vault those files then vouch for. Refused before the
        // limits are checked, so nothing is written (#830).
        if proof.is_none() && current.is_none() && self.has_side_files(&envelope.vault_id)? {
            return Err(StorageError::ProofRefused);
        }
        // Only a create sent again after a lost reply compares wraps: a write to an existing
        // vault, from no admission, that still carries the wrap its chain ends on.
        let resent_create =
            proof.is_some_and(|proof| proof.create.is_none() && proof.wrap.is_some());
        let stored_wrap = match (&current, resent_create) {
            (Some(_), true) => self.read_wrap(&envelope.vault_id)?,
            _ => None,
        };
        let new_vault = check_write_key(
            envelope,
            proof,
            current.as_ref(),
            (stored_key, stored_wrap.as_deref()),
        )?;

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

        let serialized = serialize_envelope(envelope)?;
        let side_bytes = match &new_vault {
            Some(NewVaultKey { key, wrap }) => len_u64(wrap.len())
                .checked_add(len_u64(key.as_bytes().len()))
                .ok_or_else(storage_full)?,
            None => self.side_file_bytes(&envelope.vault_id)?,
        };
        let planned_bytes = len_u64(serialized.len())
            .checked_add(side_bytes)
            .ok_or_else(storage_full)?;
        // Before any file of this write exists, so a refusal leaves nothing behind.
        self.admit(&[(&envelope.vault_id, planned_bytes)])?;

        if let Some(NewVaultKey { key, wrap }) = new_vault {
            // A create: the key and its checked wrap come as one value.
            self.write_side_file_atomic(&envelope.vault_id, "wrap", wrap.as_bytes())?;
            self.write_side_file_atomic(&envelope.vault_id, "wkey", key.as_bytes())?;
            // Both renames must be on disk before the envelope's rename can be: a power
            // loss must never leave a vault that exists without its write key, which
            // the grant-only paths would then treat as a vault anyone with a grant may
            // change. A failed flush fails the create before the vault exists.
            self.flush_dir(&self.inner.root_dir)?;
        }
        let durable = self.write_serialized_atomic(envelope, &serialized)?;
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
                    let bytes = read_envelope_file(&path)?;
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
    /// [`StorageError::InvalidEnvelope`], [`StorageError::StaleGeneration`],
    /// [`StorageError::Deleted`], [`StorageError::ProofRefused`] (a proven
    /// vault would change, or a vault would be created beside an interrupted
    /// create's key files, which is also logged without detail), or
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
                // A bundle carries no write proofs, so it never changes a proven vault.
                if self.read_write_key(&env.vault_id)?.is_some() && existing != *env {
                    return Err(StorageError::ProofRefused);
                }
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
            } else if self.has_side_files(&env.vault_id)? {
                // A bundle never creates a vault beside an interrupted proven
                // create's key files; refused here, so no vault of it is written.
                // The caller gets the generic refusal; the log tells the owner why.
                eprintln!("{RESTORE_REFUSED_BESIDE_ORPHAN_KEY}");
                return Err(StorageError::ProofRefused);
            }
            to_write.push(env);
        }

        // The bundle's vaults as they will be, against the limits, before any is written.
        let mut planned = Vec::with_capacity(to_write.len());
        for env in &to_write {
            let bytes = serialized_len(env)?
                .checked_add(self.side_file_bytes(&env.vault_id)?)
                .ok_or_else(storage_full)?;
            planned.push((&env.vault_id, bytes));
        }
        self.admit(&planned)?;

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

    /// Deletes `vault_id` from this node for good: a tombstone is written and flushed first, then the vault's file, its
    /// write key (`.wkey`) and its key wrap (`.wrap`) are removed. From then on every write, stream commit and restore of this id fails with [`StorageError::Deleted`],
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
        // The vault's file, then its write key and key wrap: with the tombstone on disk none of them is served any more
        // (`refuse_deleted`), so the order among them does not matter, and a crash in between only leaves files a
        // retried delete removes.
        for path in [
            self.envelope_path(vault_id),
            self.write_key_path(vault_id),
            self.wrap_path(vault_id),
        ] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        if let Ok(mut cache) = self.inner.meta_cache.lock() {
            cache.remove(vault_id.as_str());
        }
        self.flush_dir(&self.inner.root_dir)?;
        Ok(())
    }

    /// Refuses a write that would leave this host over its [`StorageLimits`].
    ///
    /// `planned` names every vault the write leaves in place, with the bytes
    /// its files (envelope, `.wkey`, `.wrap`) will hold afterwards. Every other
    /// live vault is counted from disk as it is now, so a write to an existing
    /// vault is measured by its new size, not added on top of its old one, and
    /// a deleted vault's envelope (tombstone beside it) counts for nothing.
    /// Every `.wkey` and `.wrap` not named in `planned` counts toward the byte
    /// limit, even one with no envelope beside it (fail closed); the sweep at
    /// role enable removes those ([`Self::sweep_orphaned_temps`]).
    ///
    /// The caller holds `write_lock` and calls this before it writes any file,
    /// so a refusal changes nothing on disk. Cost: one directory listing plus
    /// up to three `stat` calls per live vault; no vault file is opened.
    ///
    /// # Errors
    /// The generic [`storage_full`] refusal when either limit would be passed
    /// (or a byte count does not fit in a `u64`), or the I/O error of the scan.
    fn admit(&self, planned: &[(&VaultId, u64)]) -> Result<(), StorageError> {
        let skip: HashSet<&str> = planned.iter().map(|(id, _)| id.as_str()).collect();
        let mut vaults = planned.len();
        let mut bytes = planned
            .iter()
            .try_fold(0u64, |sum, (_, len)| sum.checked_add(*len))
            .ok_or_else(storage_full)?;
        let names: HashSet<String> = match fs::read_dir(&self.inner.root_dir) {
            Ok(entries) => {
                let mut names = HashSet::new();
                for entry in entries {
                    if let Ok(name) = entry?.file_name().into_string() {
                        names.insert(name);
                    }
                }
                names
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => HashSet::new(),
            Err(err) => return Err(err.into()),
        };
        for name in &names {
            let (id, envelope) = if let Some(id) = name.strip_suffix(".env.json") {
                (id, true)
            } else if let Some(id) = name
                .strip_suffix(".wkey")
                .or_else(|| name.strip_suffix(".wrap"))
            {
                (id, false)
            } else {
                continue;
            };
            if skip.contains(id) {
                continue;
            }
            if envelope {
                if names.contains(&format!("{id}.deleted")) {
                    continue;
                }
                vaults += 1;
            }
            // Every `.wkey` and `.wrap` counts, with or without an envelope beside
            // it: a create whose envelope write failed leaves its side files, and
            // not counting them would let failed creates fill the disk.
            bytes = bytes
                .checked_add(file_len(&self.inner.root_dir.join(name))?)
                .ok_or_else(storage_full)?;
        }
        if vaults > self.inner.limits.vaults {
            return Err(storage_full());
        }
        if bytes > self.inner.limits.bytes {
            return Err(storage_full());
        }
        Ok(())
    }

    /// Bytes in `vault_id`'s `.wkey` and `.wrap` as they are on disk now
    /// (`0` for a file that does not exist): what a write that keeps them
    /// counts toward [`StorageLimits::bytes`].
    fn side_file_bytes(&self, vault_id: &VaultId) -> Result<u64, StorageError> {
        file_len(&self.write_key_path(vault_id))?
            .checked_add(file_len(&self.wrap_path(vault_id))?)
            .ok_or_else(storage_full)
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
    ///
    /// Refuses a tombstoned vault (`Deleted`) after the grant check, as every
    /// other read does.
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
        // A tombstoned vault is never served, even if a crash left its file
        // beside the tombstone (D495; Neon re-review P2-b).
        self.refuse_deleted(vault_id)?;
        let path = self.envelope_path(vault_id);
        // As every envelope read: no link followed, no FIFO blocks (P2-a).
        let mut file = match open_vault_file(&path) {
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
        // Streams never create a vault (`create_by_stream`, contracts/secrets-create.md §7): a
        // create needs an admission signed by the account, which a stream does not carry. That
        // also keeps them from creating one beside an interrupted proven create's key files.
        // And they carry no write proof, so they never change a proven vault.
        if current.is_none() || self.read_write_key(&envelope.vault_id)?.is_some() {
            let _ = fs::remove_file(tmp_path);
            return Err(StorageError::ProofRefused);
        }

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

        let committed_meta = fs::metadata(tmp_path).ok();
        let admitted = committed_meta
            .as_ref()
            .ok_or_else(storage_full)
            .and_then(|meta| {
                meta.len()
                    .checked_add(self.side_file_bytes(&envelope.vault_id)?)
                    .ok_or_else(storage_full)
            })
            .and_then(|bytes| self.admit(&[(&envelope.vault_id, bytes)]));
        if let Err(refused) = admitted {
            let _ = fs::remove_file(tmp_path);
            return Err(refused);
        }
        let committed_id = committed_meta.map(|meta| FileIdentity::from_metadata(&meta));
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

    /// Path of the write key file kept beside `vault_id`'s envelope.
    fn write_key_path(&self, vault_id: &VaultId) -> PathBuf {
        self.inner
            .root_dir
            .join(format!("{}.wkey", vault_id.as_str()))
    }

    /// Reads `vault_id`'s write key file; `None` when there is none.
    fn read_write_key(&self, vault_id: &VaultId) -> Result<Option<WritePublicKey>, StorageError> {
        let damaged = || io::Error::new(io::ErrorKind::InvalidData, "damaged vault write key");
        match read_side_file(
            &self.write_key_path(vault_id),
            infraternal_sig::PUBLIC_KEY_BYTES,
        ) {
            Ok(bytes) => {
                // Exactly one composite key (D434); a key of any other length, or one whose
                // Ed25519 half is weak, is damage, never a key to check proofs with.
                let bytes: Box<[u8; infraternal_sig::PUBLIC_KEY_BYTES]> =
                    bytes.into_boxed_slice().try_into().map_err(|_| damaged())?;
                let key = WritePublicKey::from_bytes(bytes).map_err(|_| damaged())?;
                Ok(Some(key))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(StorageError::Io(err)),
        }
    }

    /// Whether `vault_id` has a `.wkey` or a `.wrap` on disk, of any kind (a
    /// link or a damaged file counts too; nothing is opened or followed).
    ///
    /// Called with `write_lock` held and no envelope stored: such files are
    /// what a proven create left when its envelope never landed (it writes the
    /// wrap, then the key, then the envelope). A write without a proof must not
    /// create the vault beside them, or the vault would count as proven under
    /// that create's key. Only that create sent again, or the sweep at the
    /// next role enable, clears them (#830, D491).
    ///
    /// # Errors
    /// [`StorageError::Io`] when a name cannot be checked; unsure refuses.
    fn has_side_files(&self, vault_id: &VaultId) -> Result<bool, StorageError> {
        for path in [self.write_key_path(vault_id), self.wrap_path(vault_id)] {
            match fs::symlink_metadata(path) {
                Ok(_) => return Ok(true),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(StorageError::Io(err)),
            }
        }
        Ok(false)
    }

    /// Path of the key wrap file kept beside `vault_id`'s envelope.
    fn wrap_path(&self, vault_id: &VaultId) -> PathBuf {
        self.inner
            .root_dir
            .join(format!("{}.wrap", vault_id.as_str()))
    }

    /// Reads `vault_id`'s key wrap; `None` when there is none.
    fn read_wrap(&self, vault_id: &VaultId) -> Result<Option<String>, StorageError> {
        match read_side_file(&self.wrap_path(vault_id), MAX_WRAP_BYTES) {
            Ok(bytes) => String::from_utf8(bytes).map(Some).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "damaged vault wrap").into()
            }),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(StorageError::Io(err)),
        }
    }

    /// Publishes `bytes` as `<vault_id>.<suffix>` beside the envelope: `0600`
    /// temp file, flush, rename.
    ///
    /// Replaces only a file left by a create that never committed its
    /// envelope; the caller holds `write_lock` and has seen no envelope.
    fn write_side_file_atomic(
        &self,
        vault_id: &VaultId,
        suffix_name: &str,
        bytes: &[u8],
    ) -> Result<(), StorageError> {
        self.ensure_vault_dir()?;
        let suffix = crate::os_random::hex::<8>().map_err(|_| {
            StorageError::Io(io::Error::other("no random bytes for a temporary name"))
        })?;
        let tmp_path = self
            .inner
            .root_dir
            .join(format!(".{}.{suffix_name}.{suffix}.tmp", vault_id.as_str()));
        let target = self
            .inner
            .root_dir
            .join(format!("{}.{suffix_name}", vault_id.as_str()));
        let mut file = create_private_file(&tmp_path)?;
        let written = file
            .write_all(bytes)
            .and_then(|()| file.sync_all())
            .and_then(|()| fs::rename(&tmp_path, target));
        if let Err(err) = written {
            let _ = fs::remove_file(&tmp_path);
            return Err(StorageError::Io(err));
        }
        Ok(())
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
        match read_envelope_file(&path) {
            Ok(bytes) => parse_stored_envelope(vault_id, &bytes).map(Some),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(StorageError::Io(err)),
        }
    }

    /// Writes `envelope` to a `0600` temp file (`O_EXCL`), flushes it and publishes
    /// it. The result is that of [`Self::publish`].
    fn write_envelope_atomic(&self, envelope: &VaultEnvelope) -> Result<bool, StorageError> {
        self.write_serialized_atomic(envelope, &serialize_envelope(envelope)?)
    }

    /// [`Self::write_envelope_atomic`] for an envelope the caller has already
    /// serialized (`serialized` is exactly `serde_json::to_vec(envelope)`), so a
    /// write that measured its size first does not serialize twice.
    fn write_serialized_atomic(
        &self,
        envelope: &VaultEnvelope,
        serialized: &[u8],
    ) -> Result<bool, StorageError> {
        self.ensure_vault_dir()?;
        let suffix = crate::os_random::hex::<8>().map_err(|_| {
            StorageError::Io(io::Error::other("no random bytes for a temporary name"))
        })?;
        let tmp_path = self.inner.root_dir.join(format!(
            ".{}.gen{}.{suffix}.tmp",
            envelope.vault_id.as_str(),
            envelope.generation,
        ));

        let mut file = create_private_file(&tmp_path)?;
        if let Err(err) = file.write_all(serialized).and_then(|()| file.sync_all()) {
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

/// The refusal for a write past the host's storage limits ([`StorageLimits`]).
/// One generic message that names no limit or count: the caller learns only
/// that this host will not store more.
fn storage_full() -> StorageError {
    StorageError::Io(io::Error::other("secrets storage limit reached"))
}

/// The length of the file at `path` without following a link, or `0` when
/// there is none.
fn file_len(path: &Path) -> io::Result<u64> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.len()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(err) => Err(err),
    }
}

/// A byte length as a `u64`. `usize` is at most 64 bits on every target this
/// crate builds for, so this never falls back; if it did, the length would
/// count as `u64::MAX`, which every storage limit refuses (fail closed).
fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// `envelope` serialized exactly as it is stored.
fn serialize_envelope(envelope: &VaultEnvelope) -> Result<Vec<u8>, StorageError> {
    serde_json::to_vec(envelope)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err).into())
}

/// The stored size of `envelope` in bytes, counted without keeping a copy:
/// a restore measures every vault of a bundle before it writes any.
fn serialized_len(envelope: &VaultEnvelope) -> Result<u64, StorageError> {
    /// Counts what is written and drops it.
    struct Counter(u64);
    impl io::Write for Counter {
        /// Adds the buffer's length to the count.
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 = self.0.checked_add(len_u64(buf.len())).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "envelope size overflow")
            })?;
            Ok(buf.len())
        }
        /// Nothing is buffered.
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, envelope)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    Ok(counter.0)
}

/// Reads one of a vault's files (`.env.json`, `.wkey`, `.wrap`) without ever
/// reading more than `limit + 1` bytes: one byte past the limit is enough to
/// know the file is too long, so a damaged or planted multi-gigabyte file
/// costs nothing.
///
/// Opened with `O_NOFOLLOW | O_NONBLOCK` and required to be a regular file on
/// the descriptor, so a link is not followed and a FIFO cannot block a read,
/// as for the host's key (`node_state`).
///
/// # Errors
/// `NotFound` when there is no such file (callers treat it as "none"),
/// `InvalidData` for anything but a regular file of at most `limit` bytes, or
/// the read error.
fn read_side_file(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let file = open_vault_file(path)?;
    let mut bytes = Vec::with_capacity(limit.min(4096) + 1);
    file.take(u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(damaged_vault_file());
    }
    Ok(bytes)
}

/// Opens one of a vault's files for reading with `O_NOFOLLOW | O_NONBLOCK`
/// and requires a regular file on the descriptor, so a link is not followed
/// and a FIFO can block neither the open nor a read.
///
/// # Errors
/// `NotFound` when there is no such file, `InvalidData` for a link or
/// anything but a regular file, or the open error.
fn open_vault_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|err| {
            if err.raw_os_error() == Some(nix::libc::ELOOP) {
                damaged_vault_file()
            } else {
                err
            }
        })?;
    if !file.metadata()?.is_file() {
        return Err(damaged_vault_file());
    }
    Ok(file)
}

/// The error for a vault file that is not what the store wrote.
fn damaged_vault_file() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "damaged vault file")
}

/// Reads a stored `<id>.env.json` through [`read_side_file`], bounded by the
/// largest serialized envelope a write may store. Every envelope read goes
/// through here: they run under `write_lock`, so a FIFO that blocked one, or
/// a planted huge file read in full, would wedge or exhaust the whole store
/// (Neon re-review of jsec-node-host, P2-a).
///
/// # Errors
/// As [`read_side_file`].
fn read_envelope_file(path: &Path) -> io::Result<Vec<u8>> {
    read_side_file(path, crate::plugin::MAX_SERIALIZED_ENVELOPE_BYTES)
}

/// Parses a stored envelope file's bytes and checks they belong to `vault_id`.
fn parse_stored_envelope(vault_id: &VaultId, bytes: &[u8]) -> Result<VaultEnvelope, StorageError> {
    let env: VaultEnvelope = serde_json::from_slice(bytes)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if &env.vault_id != vault_id {
        return Err(StorageError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "stored envelope vault_id mismatch",
        )));
    }
    Ok(env)
}

/// The write key and wrap a proven create stores beside its first envelope.
///
/// The two travel together so a key can never be written without its wrap: a
/// vault stored with a key and no wrap could never be opened by its owner's
/// other devices (contracts/secrets.md §4a).
struct NewVaultKey<'p> {
    /// The public write key chunk 0 sent.
    key: WritePublicKey,
    /// The wrap the final chunk carried, already checked by [`valid_wrap`].
    wrap: &'p str,
}

/// Applies the write key rules to one write; returns the key and wrap to
/// store when this write creates a proven vault.
///
/// `current` is the committed envelope, if any, and `stored` its key and,
/// for a create sent again, its stored wrap. The caller holds `write_lock`
/// and has already checked the envelope's structure (so its digest is the
/// SHA-256 of its ciphertext), generation, vault ID and request ID. The
/// proof's signature was verified on chunk 0 against `proof.key`; here the
/// store makes sure that key is still the right one for this vault, and that
/// the file carries the digest the proof signed.
///
/// Wrap rules (§4a): a create carries a valid wrap and stores it; a later
/// write carries none and never replaces the stored one; a create sent again
/// carries the same wrap that is stored. The chain's terminator bound the
/// exact wrap bytes ([`ProvenWrite::from_chain`]).
///
/// Create rules (contracts/secrets-create.md §6): only a write from an
/// admission ([`CreateOrigin`]) makes a vault, and only while the account
/// still pins the admitted create key and the genesis is unchanged
/// (`pin_changed`). A write from an admission to a vault that exists by now is
/// refused. A create sent again after a lost reply reaches here from no
/// admission, with the stored key and the wrap again: it is accepted only when
/// envelope and wrap are byte-equal to the stored ones, and then writes
/// nothing.
fn check_write_key<'p>(
    envelope: &VaultEnvelope,
    proof: Option<&'p ProvenWrite>,
    current: Option<&VaultEnvelope>,
    stored: (Option<WritePublicKey>, Option<&str>),
) -> Result<Option<NewVaultKey<'p>>, StorageError> {
    let (stored_key, stored_wrap) = stored;
    let Some(proof) = proof else {
        // A grant alone never changes a vault that has a write key.
        return if stored_key.is_some() {
            Err(StorageError::ProofRefused)
        } else {
            Ok(None)
        };
    };
    // The proof signed one ciphertext digest; the file must carry exactly that one.
    if envelope.ciphertext_sha256 != digest_to_hex(&proof.ciphertext_sha256) {
        return Err(StorageError::ProofRefused);
    }
    match (current, proof.create.as_ref(), stored_key) {
        // An admitted create stores the admitted key and the wrap its final
        // chunk carried, if the account still pins the key it was admitted
        // under. No wrap, or a wrap of the wrong shape, means nothing may be
        // stored.
        (None, Some(origin), _) => match proof.wrap.as_deref() {
            Some(wrap) if origin.still_pinned() && valid_wrap(wrap, envelope) => {
                Ok(Some(NewVaultKey {
                    key: proof.key.clone(),
                    wrap,
                }))
            }
            _ => Err(StorageError::ProofRefused),
        },
        // A later write: its proof verified against the stored key, which is
        // still the vault's, and it brings no wrap.
        (Some(_), None, Some(key)) if key == proof.key && proof.wrap.is_none() => Ok(None),
        // The same create sent again after a lost reply: keyless, so proven
        // with the stored key, and carrying the same envelope and the wrap
        // already stored. It changes nothing. A "retry" with another wrap is
        // not the same create, and is refused.
        (Some(existing), None, Some(key))
            if key == proof.key
                && existing == envelope
                && proof.wrap.as_deref().is_some_and(|wrap| {
                    stored_wrap == Some(wrap) && valid_wrap(wrap, envelope)
                }) =>
        {
            Ok(None)
        }
        // A new vault from no admission, an admitted create whose vault
        // exists by now, a key that changed since chunk 0, an existing vault
        // that never had one, or a later write that carries another wrap.
        _ => Err(StorageError::ProofRefused),
    }
}

/// Whether `wrap` may be stored with `envelope`'s vault: a `VaultKeyWrap`
/// (contracts/secrets.md §4a) for this vault and key binding, with no ASCII
/// control character anywhere in its text, and at most [`MAX_WRAP_BYTES`]
/// once JSON-encoded as a string.
///
/// Why both bounds: a listing carries the wrap as a JSON string, where each
/// control character becomes a six-byte escape. A raw-length cap alone let a
/// 2 KiB wrap grow past a list page, and the page then came back empty
/// (Neon review of jsec-node-host, P1-2). The node checks the shape it can
/// see; the account key that opens the wrap never reaches it.
fn valid_wrap(wrap: &str, envelope: &VaultEnvelope) -> bool {
    if wrap.is_empty() || wrap.bytes().any(|byte| byte.is_ascii_control()) {
        return false;
    }
    match serde_json::to_string(wrap) {
        Ok(encoded) if encoded.len() <= MAX_WRAP_BYTES => {}
        _ => return false,
    }
    serde_json::from_str::<crate::unlock::VaultKeyWrap>(wrap).is_ok_and(|parsed| {
        crate::unlock::validate_vault_key_wrap(
            &parsed,
            &envelope.vault_id,
            &envelope.account_key_binding,
        )
        .is_ok()
    })
}

/// The effective user ID every Secrets file and folder must belong to.
pub(crate) fn effective_uid() -> u32 {
    nix::unistd::Uid::effective().as_raw()
}

/// Makes sure `path` is a private folder of this user: creates it (and any
/// missing parent) `0700` from the start when absent, then opens it with
/// `O_DIRECTORY | O_NOFOLLOW` and checks, on that descriptor, that it is owned
/// by the effective user with no group or other bits.
///
/// Used for the host's `secrets/` folder ([`crate::node_state`]) and for the
/// vault store root, so neither is ever entered through a link or kept wider
/// than `0700`. An existing folder with a wider mode or another owner is
/// refused, not repaired: a chmod by name after a check is a race (another
/// process could swap the folder for a link in between, and the chmod would
/// follow it), and quietly narrowing a widened folder hides that something
/// widened it.
///
/// # Errors
/// The creation or open error, or `PermissionDenied` for a folder that is not
/// private to this user (a link, a file, another owner, a wider mode).
pub(crate) fn ensure_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    let folder = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| match error.raw_os_error() {
            // A link (ELOOP) or a non-folder (ENOTDIR) in place of the folder.
            Some(nix::libc::ELOOP | nix::libc::ENOTDIR) => not_private_folder(),
            _ => error,
        })?;
    let meta = folder.metadata()?;
    if !meta.is_dir() || meta.uid() != effective_uid() || meta.mode() & 0o077 != 0 {
        return Err(not_private_folder());
    }
    Ok(())
}

/// The error for a Secrets folder that is not a private folder of this user.
fn not_private_folder() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "the Secrets folder is not a private folder",
    )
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
