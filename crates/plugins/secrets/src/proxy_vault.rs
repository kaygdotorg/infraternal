//! Keeps the credential proxy's keys and destination limits in a local KDBX vault (D415).
//!
//! The host runtime supplies a private vault key. The proxy has its own store
//! directory, so neither the server nor a Secrets storage peer can read this vault.

use crate::{
    SecretsNodeStore, StorageError, TransferAction, TransferAuthority, VaultId, VaultKey,
    kdbx::{self, EditableField},
    proxy_policy::{HostChoice, PrivateOrigin},
    verify_and_open_vault_envelope,
};
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use keepass::{
    Database,
    db::{Value, fields},
};
use nix::fcntl::{Flock, FlockArg};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::PathBuf,
    sync::Mutex,
};
use zeroize::Zeroizing;

/// Keep this role's vault small, with bounded metadata and credential values.
const MAX_KEYS: usize = 128;
/// Long bearer credentials still fit within one request header.
const MAX_KEY_BYTES: usize = 4096;
/// Bound the initial host policy for one small key entry.
const MAX_HOSTS: usize = 128;
/// Pending reviews expire like coordinator drafts and share one bounded budget per key.
const PENDING_SECS: i64 = 600;
/// Reserve space for decisions even if callers ask for many new origins.
const MAX_PENDING_ORIGINS: usize = 16;
/// Retain completed Once decisions across a restart. A full key refuses a new Once decision.
const MAX_SPENT_APPROVALS: usize = 128;

/// How a vault key is added to the approved request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum Injection {
    /// Put the value in a reviewed application header.
    Header {
        /// Header name from the proxy operator, never from the requesting program.
        name: String,
    },
    /// Use the value as the bearer token.
    Bearer,
    /// Use the value as the password in HTTP Basic.
    Basic {
        /// The account name in the Basic credential.
        username: String,
    },
}

/// Global switch applied after the program grant is verified.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostMode {
    /// Unknown hosts ask for an app approval.
    Listed,
    /// Community default. A valid grant can reach any HTTPS origin unless explicitly denied.
    #[default]
    Any,
    /// Refuse every use of this key.
    DenyAll,
}

/// Host decisions and spent once choices stored inside the encrypted key entry.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPolicy {
    /// Optional global policy for this key.
    #[serde(default)]
    pub mode: HostMode,
    /// True allows and trusts normal replies. False retains a denial.
    #[serde(default)]
    pub hosts: BTreeMap<String, HostDecision>,
    /// Existing review requests, one per key and host while a decision is pending.
    #[serde(default, deserialize_with = "pending_reviews")]
    pending: BTreeMap<PrivateOrigin, i64>,
    /// A once approval is bound to its immutable grant ID.
    #[serde(default, with = "spent_choices")]
    spent: BTreeMap<[u8; 16], i64>,
}

/// One entry in a key's only origin list, including the most recent app decision.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HostDecision {
    /// Operator-configured or legacy decision without an app generation.
    Initial(bool),
    /// Latest app decision and its coordinator order.
    Approved {
        /// Permit this exact HTTPS origin.
        allowed: bool,
        /// Monotonic configuration generation of the choice.
        generation: i64,
    },
}

/// Encode spent approvals as bounded rows rather than non-string JSON map keys.
mod spent_choices {
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;
    /// Store the ID and original deadline together.
    pub(super) fn serialize<S: serde::Serializer>(
        choices: &BTreeMap<[u8; 16], i64>,
        out: S,
    ) -> Result<S::Ok, S::Error> {
        choices.iter().collect::<Vec<_>>().serialize(out)
    }

    /// Legacy spent rows never authorize use under new stamped grants.
    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        input: D,
    ) -> Result<BTreeMap<[u8; 16], i64>, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Rows {
            Stamped(Vec<([u8; 16], i64)>),
            Legacy(Vec<[u8; 16]>),
        }
        Ok(match Rows::deserialize(input)? {
            Rows::Stamped(rows) => rows.into_iter().collect(),
            Rows::Legacy(ids) => {
                drop(ids);
                BTreeMap::new()
            }
        })
    }
}

/// Legacy reviews had no deadline. Let their callers ask again.
fn pending_reviews<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<BTreeMap<PrivateOrigin, i64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum ReviewTimes {
        Deadlines(BTreeMap<PrivateOrigin, i64>),
        Legacy(Vec<serde::de::IgnoredAny>),
    }
    match ReviewTimes::deserialize(input)? {
        ReviewTimes::Deadlines(times) => Ok(times),
        ReviewTimes::Legacy(old) => {
            drop(old);
            Ok(BTreeMap::new())
        }
    }
}

/// Policy stored next to the credential inside the encrypted file.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPolicy {
    /// The approved authentication header.
    pub injection: Injection,
    /// The key’s approved hosts, denied hosts and global switch.
    #[serde(default)]
    pub host_policy: HostPolicy,
}

/// Fixed failures that disclose neither vault contents nor upstream data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultFailure {
    /// The input is outside the proxy vault's limits.
    Invalid,
    /// The name is already bound to an entry.
    Duplicate,
    /// The entry is absent, is unapproved for this destination, or could not be read.
    Unavailable,
    /// No stored decision or active app approval authorizes the host.
    HostApprovalRequired,
    /// A decision for this key and host is already pending.
    HostApprovalPending,
    /// The per-key host or global switch denies the request.
    HostDenied,
    /// The edit could not be confirmed on durable storage.
    Write,
}

/// Credential material visible only to the proxy sender.
pub(crate) struct StoredKey {
    /// Approved injection mode.
    pub(crate) injection: Injection,
    /// Zeroized when the request sender releases it.
    pub(crate) value: Zeroizing<String>,
    /// Whether current host policy lets this origin supply an ordinary checked reply.
    pub(crate) pass_response: bool,
    /// Choice applied by this request, for audit.
    pub(crate) applied: Option<HostChoice>,
}

/// One private KDBX vault, owned by the assigned proxy process.
pub struct ProxyVault {
    /// Reuse Secrets storage's checked and conditional encrypted file writes.
    store: SecretsNodeStore,
    /// Separate process-local transfer authority with no network interface.
    authority: TransferAuthority,
    /// Stable vault identifier from the proxy's local state.
    id: VaultId,
    /// Vault key and separate wrapping key in one private locked page on Linux.
    keys: ProxyKeys,
    /// Shared path for the advisory lock on writes by the daemon or the CLI.
    directory: PathBuf,
    /// Only live grant keys can be held as sealed entries.
    cache: Mutex<KeyCache>,
}

/// Keep the long-lived keys off the allocator heap on the Linux proxy node.
struct ProxyKeys {
    /// Exclusive mapping, needed once per vault instance, so per-request reads do not call mlock.
    #[cfg(target_os = "linux")]
    bytes: Mutex<infraternal_shim::locked_bytes::LockedBytes>,
    /// Test and unsupported runtime platforms retain a wiping vault key.
    #[cfg(not(target_os = "linux"))]
    vault: VaultKey,
    /// Separate wrapping key for the process-local cache.
    #[cfg(not(target_os = "linux"))]
    cache: VaultKey,
}

impl ProxyKeys {
    /// Allocate both stable keys together. Linux refuses an unlocked allocation.
    fn new(key: &VaultKey) -> Result<Self, VaultFailure> {
        let cache = VaultKey::generate().map_err(|_| VaultFailure::Unavailable)?;
        #[cfg(target_os = "linux")]
        {
            let mut bytes = infraternal_shim::locked_bytes::LockedBytes::new(64)
                .map_err(|_| VaultFailure::Unavailable)?;
            bytes[..32].copy_from_slice(key.as_bytes());
            bytes[32..].copy_from_slice(cache.as_bytes());
            Ok(Self {
                bytes: Mutex::new(bytes),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(Self {
                vault: key.clone(),
                cache,
            })
        }
    }

    /// Borrow the wrapping key only long enough to build the call's wiping key schedule.
    fn cipher(&self) -> Result<Aes256Gcm, VaultFailure> {
        #[cfg(target_os = "linux")]
        let bytes = self.bytes.lock().map_err(|_| VaultFailure::Unavailable)?;
        #[cfg(target_os = "linux")]
        let key = &bytes[32..];
        #[cfg(not(target_os = "linux"))]
        let key = self.cache.as_bytes();
        Aes256Gcm::new_from_slice(key).map_err(|_| VaultFailure::Unavailable)
    }

    /// Create a short-lived wiping copy for the existing KDBX open and commit APIs.
    ///
    /// Only the Linux build can fail here (its key sits behind a lock); elsewhere the key is
    /// held directly, so the `Result` is always `Ok` there but keeps one signature for callers.
    #[cfg_attr(not(target_os = "linux"), allow(clippy::unnecessary_wraps))]
    fn vault(&self) -> Result<VaultKey, VaultFailure> {
        #[cfg(target_os = "linux")]
        {
            let bytes = self.bytes.lock().map_err(|_| VaultFailure::Unavailable)?;
            let mut key = Zeroizing::new([0; 32]);
            key.copy_from_slice(&bytes[..32]);
            Ok(VaultKey::from_bytes(*key))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(self.vault.clone())
        }
    }
}

/// Metadata and encrypted key material for the last authenticated vault generation.
#[derive(Default)]
struct KeyCache {
    /// Names currently required by active grants.
    active: BTreeSet<String>,
    /// Compare the entire envelope before using any saved entry.
    envelope: Option<crate::VaultEnvelope>,
    /// Recent active keys, held as ciphertext even between concurrent uses.
    keys: BTreeMap<String, CachedKey>,
}

/// Store the per-key policy next to its independently sealed credential.
struct CachedKey {
    /// Public authorization policy for this exact key.
    policy: KeyPolicy,
    /// Unique AEAD nonce under the per-process key.
    nonce: [u8; 12],
    /// Ciphertext followed by the AEAD tag.
    sealed: Vec<u8>,
}

impl CachedKey {
    /// Seal the already validated ASCII credential without keeping a plaintext cache.
    fn seal(cipher: &Aes256Gcm, policy: KeyPolicy, value: &str) -> Result<Self, VaultFailure> {
        let nonce = crate::os_random::array().map_err(|_| VaultFailure::Unavailable)?;
        let sealed = cipher
            .encrypt(&Nonce::from(nonce), value.as_bytes())
            .map_err(|_| VaultFailure::Unavailable)?;
        Ok(Self {
            policy,
            nonce,
            sealed,
        })
    }

    /// Decode the credential only for its authorized HTTP request.
    fn open(&self, cipher: &Aes256Gcm) -> Result<Zeroizing<String>, VaultFailure> {
        let value = cipher
            .decrypt(&Nonce::from(self.nonce), self.sealed.as_slice())
            .map_err(|_| VaultFailure::Unavailable)?;
        String::from_utf8(value)
            .map(Zeroizing::new)
            .map_err(|error| {
                drop(Zeroizing::new(error.into_bytes()));
                VaultFailure::Unavailable
            })
    }
}

impl ProxyVault {
    /// Open the store from an assigned proxy's private directory and local key.
    ///
    /// The runtime checks role and filesystem ownership before calling this.
    /// The same lock protects both startup cleanup and writes from other processes.
    ///
    /// # Errors
    /// Refuses an unsafe or unwritable private directory.
    pub fn new(directory: PathBuf, id: VaultId, key: VaultKey) -> Result<Self, VaultFailure> {
        let authority_key = VaultKey::generate().map_err(|_| VaultFailure::Unavailable)?;
        let authority = TransferAuthority::from_bytes(*authority_key.as_bytes());
        let keys = ProxyKeys::new(&key)?;
        drop(key);
        let store = SecretsNodeStore::new("credential-proxy", directory.clone(), authority.clone());
        let vault = Self {
            store,
            authority,
            id,
            keys,
            directory,
            cache: Mutex::new(KeyCache::default()),
        };
        let guard = vault.edit_guard()?;
        vault.store.set_role_enabled(true);
        drop(guard);
        Ok(vault)
    }

    /// Drop material as soon as no active grant names its key.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn set_active_keys(&self, active: BTreeSet<String>) -> Result<(), VaultFailure> {
        let mut cache = self.cache.lock().map_err(|_| VaultFailure::Unavailable)?;
        cache.keys.retain(|name, _| active.contains(name));
        cache.active = active;
        Ok(())
    }

    /// Add a named key and its policy through the local node management path.
    ///
    /// # Errors
    /// Refuses invalid input, an existing name, or an unconfirmed durable write.
    pub fn add(
        &self,
        name: &str,
        policy: &KeyPolicy,
        value: &str,
        now: i64,
    ) -> Result<(), VaultFailure> {
        if !crate::auth::is_safe_identifier(name)
            || value.is_empty()
            || value.len() > MAX_KEY_BYTES
            || !value.bytes().all(|byte| byte.is_ascii_graphic())
            || policy.host_policy.hosts.len() > MAX_HOSTS
            || !policy.injection.valid()
        {
            return Err(VaultFailure::Invalid);
        }
        let mut policy = policy.clone();
        policy.normalize_origins()?;
        let _guard = self.edit_guard()?;
        let (mut db, generation) = self.load(now)?;
        if db
            .iter_all_entries()
            .any(|entry| entry.get(fields::TITLE) == Some(name))
        {
            return Err(VaultFailure::Duplicate);
        }
        if db.iter_all_entries().take(MAX_KEYS).count() == MAX_KEYS {
            return Err(VaultFailure::Invalid);
        }
        let entry = kdbx::add_login_entry(&mut db, name, "", "", value)
            .map_err(|_| VaultFailure::Invalid)?;
        let metadata = protected_policy(&policy).map_err(|_| VaultFailure::Invalid)?;
        db.entry_mut(entry)
            .ok_or(VaultFailure::Write)?
            .set(fields::NOTES, metadata);
        self.save(&mut db, generation, now)
    }

    /// Change the per-key global mode through the node's operator path.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn set_mode(
        &self,
        name: &str,
        mode: HostMode,
        now: i64,
    ) -> Result<(), VaultFailure> {
        let _guard = self.edit_guard()?;
        let (mut db, generation) = self.load(now)?;
        let (entry, mut policy) = Self::entry_policy(&db, name)?;
        if policy.host_policy.mode == mode {
            return Ok(());
        }
        policy.host_policy.mode = mode;
        self.save_policy(&mut db, generation, entry, &policy, now)
    }

    /// Apply a lasting app decision even if the program never retries the request.
    #[cfg(target_os = "linux")]
    pub(crate) fn apply_host_approval(
        &self,
        name: &str,
        approval: &crate::proxy_policy::HostApproval,
        version: i64,
        now: i64,
    ) -> Result<(), VaultFailure> {
        if approval.choice == HostChoice::Once {
            return Ok(());
        }
        let _guard = self.edit_guard()?;
        let (mut db, generation) = self.load(now)?;
        let (entry, mut policy) = match Self::entry_policy(&db, name) {
            Ok(entry) => entry,
            Err(VaultFailure::Unavailable) => return Ok(()),
            Err(error) => return Err(error),
        };
        if policy.decision_is_current(&approval.origin, version) {
            return Ok(());
        }
        if !policy.host_policy.hosts.contains_key(&approval.origin)
            && policy.host_policy.hosts.len() >= MAX_HOSTS
        {
            return Err(VaultFailure::Write);
        }
        policy.host_policy.hosts.insert(
            approval.origin.clone(),
            HostDecision::Approved {
                allowed: approval.choice == HostChoice::Always,
                generation: version,
            },
        );
        policy.host_policy.pending.remove(approval.origin.as_str());
        self.save_policy(&mut db, generation, entry, &policy, now)
    }

    /// Read the key only after destination check and any app-approved host change.
    #[cfg(test)]
    pub(crate) fn for_destination(
        &self,
        name: &str,
        destination: &crate::proxy_policy::Destination<'_>,
        approval: Option<([u8; 16], i64)>,
        now: i64,
    ) -> Result<StoredKey, VaultFailure> {
        let endpoint =
            crate::proxy_http::HttpsEndpoint::new(destination).ok_or(VaultFailure::Invalid)?;
        self.for_origin_until(name, &endpoint.origin(), approval, now, i64::MAX)
    }

    /// Authorize the origin already checked at the HTTP boundary.
    /// Check the request deadline again under the lock. Keep the spent record
    /// through the independent approval deadline.
    pub(crate) fn for_origin_until(
        &self,
        name: &str,
        origin: &str,
        approval: Option<([u8; 16], i64)>,
        now: i64,
        request_deadline: i64,
    ) -> Result<StoredKey, VaultFailure> {
        let began = std::time::Instant::now();
        // Stored hosts need only a read. Unknown hosts and app choices retry
        // under the file lock before they change persistent key policy.
        if let Some(key) = self.read_key(name, origin, approval.is_some(), now) {
            return key;
        }
        let _guard = self.edit_guard()?;
        let (mut db, generation) = self.load(now)?;
        let (entry, mut policy) = Self::entry_policy(&db, name)?;
        let elapsed = i64::try_from(began.elapsed().as_secs()).unwrap_or(i64::MAX);
        let now = now.saturating_add(elapsed);
        if now >= request_deadline {
            return Err(VaultFailure::Unavailable);
        }
        let decision = policy.use_host(origin, approval, now);
        if matches!(decision, Err(VaultFailure::HostApprovalRequired)) {
            policy
                .host_policy
                .pending
                .retain(|_, deadline| *deadline > now);
            if policy.host_policy.pending.len() >= MAX_PENDING_ORIGINS {
                return Err(VaultFailure::HostApprovalPending);
            }
            policy.host_policy.pending.insert(
                PrivateOrigin::from(origin),
                now.saturating_add(PENDING_SECS),
            );
            self.save_policy(&mut db, generation, entry, &policy, now)?;
            return Err(VaultFailure::HostApprovalRequired);
        }
        let (pass_response, applied) = decision?;
        if applied.is_some() {
            policy.host_policy.pending.remove(origin);
            self.save_policy(&mut db, generation, entry, &policy, now)?;
        }
        Self::stored(&db, entry, policy, pass_response, applied)
    }

    /// Return the value only after resolving the key's host decision.
    fn stored(
        db: &Database,
        entry: keepass::db::EntryId,
        policy: KeyPolicy,
        pass_response: bool,
        applied: Option<HostChoice>,
    ) -> Result<StoredKey, VaultFailure> {
        if !policy.injection.valid() {
            return Err(VaultFailure::Unavailable);
        }
        let value = db
            .entry(entry)
            .and_then(|entry| kdbx::read_entry_field(&entry, EditableField::Password))
            .ok_or(VaultFailure::Unavailable)?;
        Ok(StoredKey {
            injection: policy.injection,
            value,
            pass_response,
            applied,
        })
    }

    /// Persist the key's host policy in the same encrypted entry as its value.
    fn save_policy(
        &self,
        db: &mut Database,
        generation: u64,
        entry: keepass::db::EntryId,
        policy: &KeyPolicy,
        now: i64,
    ) -> Result<(), VaultFailure> {
        let metadata = protected_policy(policy).map_err(|_| VaultFailure::Write)?;
        db.entry_mut(entry)
            .ok_or(VaultFailure::Write)?
            .set(fields::NOTES, metadata);
        self.save(db, generation, now)
    }

    /// Read one named entry and its policy. An ambiguous alias fails closed.
    fn entry_policy(
        db: &Database,
        name: &str,
    ) -> Result<(keepass::db::EntryId, KeyPolicy), VaultFailure> {
        let mut entries = db
            .iter_all_entries()
            .filter(|entry| entry.get(fields::TITLE) == Some(name));
        let entry = entries.next().ok_or(VaultFailure::Unavailable)?;
        if entries.next().is_some() {
            return Err(VaultFailure::Unavailable);
        }
        let metadata = entry.get(fields::NOTES).ok_or(VaultFailure::Unavailable)?;
        let mut policy: KeyPolicy =
            serde_json::from_str(metadata).map_err(|_| VaultFailure::Unavailable)?;
        policy.normalize_origins()?;
        Ok((entry.id(), policy))
    }

    /// Hold one cross-process lock for conditional changes to this vault.
    fn edit_guard(&self) -> Result<Flock<File>, VaultFailure> {
        self.store
            .ensure_vault_dir()
            .map_err(|_| VaultFailure::Write)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(self.directory.join(".proxy-edit.lock"))
            .map_err(|_| VaultFailure::Write)?;
        let metadata = file.metadata().map_err(|_| VaultFailure::Write)?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.mode() & 0o077 != 0
            || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        {
            return Err(VaultFailure::Write);
        }
        Flock::lock(file, FlockArg::LockExclusive).map_err(|_| VaultFailure::Write)
    }

    /// Commit the changed encrypted entry before allowing any new use of its key.
    fn save(&self, db: &mut Database, generation: u64, now: i64) -> Result<(), VaultFailure> {
        let request_id = VaultId::generate().map_err(|_| VaultFailure::Write)?;
        let grant = self
            .authority
            .issue(
                self.store.node_id(),
                &self.id,
                TransferAction::Write,
                Some(generation),
                "proxy-operator",
                request_id.as_str(),
                now,
            )
            .map_err(|_| VaultFailure::Write)?;
        let saved = kdbx::commit_kdbx_update(
            &self.store,
            &grant,
            &self.id,
            generation,
            &self.keys.vault()?,
            db,
            request_id.as_str(),
            now,
        )
        .map_err(|_| VaultFailure::Write)?;
        if !saved.durable {
            return Err(VaultFailure::Write);
        }
        Ok(())
    }

    /// Load the last committed generation. A missing file is an empty new vault.
    fn load(&self, now: i64) -> Result<(Database, u64), VaultFailure> {
        let Some(envelope) = self.read_envelope(now)? else {
            return Ok((kdbx::new_kdbx_database(), 0));
        };
        Ok((self.open_envelope(&envelope)?, envelope.generation))
    }

    /// Confirm a cached host policy against the current encrypted vault.
    ///
    /// This reads no credential and spends no approval. A cold key or a new
    /// vault generation leaves connection setup to the normal admitted path.
    pub(crate) fn confirms_cached_origin(&self, name: &str, origin: &str, now: i64) -> bool {
        let Ok(cache) = self.cache.lock() else {
            return false;
        };
        let Some(key) = cache.keys.get(name) else {
            return false;
        };
        matches!(key.policy.read_host(origin, false, now), Some(Ok(())))
            && self
                .read_envelope(now)
                .is_ok_and(|envelope| envelope == cache.envelope)
    }

    /// Read a checked key or return `None` when host policy needs a durable update.
    fn read_key(
        &self,
        name: &str,
        origin: &str,
        once: bool,
        now: i64,
    ) -> Option<Result<StoredKey, VaultFailure>> {
        let read = || -> Result<Option<StoredKey>, VaultFailure> {
            let mut cache = self.cache.lock().map_err(|_| VaultFailure::Unavailable)?;
            let envelope = self.read_envelope(now)?;
            if cache.envelope != envelope {
                cache.keys.clear();
                cache.envelope = envelope;
            }
            let cipher = self.keys.cipher()?;
            if let Some(cached) = cache.keys.get(name) {
                let Some(decision) = cached.policy.read_host(origin, once, now) else {
                    return Ok(None);
                };
                decision?;
                return Ok(Some(StoredKey {
                    injection: cached.policy.injection.clone(),
                    value: cached.open(&cipher)?,
                    pass_response: true,
                    applied: None,
                }));
            }
            let envelope = cache.envelope.as_ref().ok_or(VaultFailure::Unavailable)?;
            let db = self.open_envelope(envelope)?;
            let (entry, policy) = Self::entry_policy(&db, name)?;
            let Some(decision) = policy.read_host(origin, once, now) else {
                return Ok(None);
            };
            decision?;
            let key = Self::stored(&db, entry, policy.clone(), true, None)?;
            if cache.active.contains(name) {
                cache.keys.insert(
                    name.to_owned(),
                    CachedKey::seal(&cipher, policy, &key.value)?,
                );
            }
            Ok(Some(key))
        };
        read().transpose()
    }

    /// Read the current encrypted envelope through the Secrets store.
    fn read_envelope(&self, now: i64) -> Result<Option<crate::VaultEnvelope>, VaultFailure> {
        let grant = self
            .authority
            .issue(
                self.store.node_id(),
                &self.id,
                TransferAction::Read,
                None,
                "proxy",
                "proxy-local-read",
                now,
            )
            .map_err(|_| VaultFailure::Unavailable)?;
        match self.store.get(&grant, &self.id, now) {
            Ok(encrypted) => Ok(Some(encrypted)),
            Err(StorageError::NotFound) => Ok(None),
            Err(_) => Err(VaultFailure::Unavailable),
        }
    }

    /// Keep the decrypted KDBX reader bytes in the envelope's wiping allocation.
    fn open_envelope(&self, encrypted: &crate::VaultEnvelope) -> Result<Database, VaultFailure> {
        let key = self.keys.vault()?;
        let contents = verify_and_open_vault_envelope(encrypted, &self.id, 1, &key)
            .map_err(|_| VaultFailure::Unavailable)?;
        kdbx::open_kdbx_bytes(&contents, &key).map_err(|_| VaultFailure::Unavailable)
    }
}

/// Serialize origins into one wiping allocation, then move it into a protected field.
fn protected_policy(policy: &KeyPolicy) -> Result<Value<String>, VaultFailure> {
    let injection_len = match &policy.injection {
        Injection::Header { name } => name.len(),
        Injection::Bearer => 0,
        Injection::Basic { username } => username.len(),
    };
    let host_policy = &policy.host_policy;
    let origins = host_policy
        .hosts
        .keys()
        .map(String::as_str)
        .chain(host_policy.pending.keys().map(|origin| &**origin));
    // Bound JSON escaping and leave room for each decision or deadline.
    let capacity = 512
        + 6 * injection_len
        + 128 * host_policy.spent.len()
        + origins.map(|origin| 96 + 6 * origin.len()).sum::<usize>();
    let mut json = Zeroizing::new(Vec::with_capacity(capacity));
    serde_json::to_writer(&mut *json, policy).map_err(|_| VaultFailure::Write)?;
    let text = String::from_utf8(std::mem::take(&mut *json)).map_err(|invalid| {
        drop(Zeroizing::new(invalid.into_bytes()));
        VaultFailure::Write
    })?;
    Ok(Value::protected(text))
}

impl KeyPolicy {
    /// Store one explicit origin list. Old bare DNS names mean the default HTTPS port.
    fn normalize_origins(&mut self) -> Result<(), VaultFailure> {
        let mut origins = BTreeMap::new();
        for (origin, allowed) in std::mem::take(&mut self.host_policy.hosts) {
            let origin = if origin
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            {
                format!("https://{origin}:443")
            } else {
                origin
            };
            if !crate::proxy_policy::explicit_https_origin(&origin)
                || origins.insert(origin, allowed).is_some()
            {
                return Err(VaultFailure::Invalid);
            }
        }
        self.host_policy.hosts = origins;
        Ok(())
    }

    /// Ignore old snapshots when a more recent app choice has already been committed.
    #[cfg(target_os = "linux")]
    fn decision_is_current(&self, origin: &str, version: i64) -> bool {
        version <= 0
            || matches!(self.host_policy.hosts.get(origin),
            Some(HostDecision::Approved { generation, .. }) if *generation >= version)
    }

    /// Read the key's sole persistent list of allowed and denied origins.
    fn stored_host(&self, origin: &str) -> Option<bool> {
        self.host_policy
            .hosts
            .get(origin)
            .map(|decision| match *decision {
                HostDecision::Initial(allowed) | HostDecision::Approved { allowed, .. } => allowed,
            })
    }

    /// Resolve read-only policy. A missing decision needs the vault write path.
    fn read_host(&self, origin: &str, once: bool, now: i64) -> Option<Result<(), VaultFailure>> {
        if self.host_policy.mode == HostMode::DenyAll {
            return Some(Err(VaultFailure::HostDenied));
        }
        if let Some(allowed) = self.stored_host(origin) {
            return Some(allowed.then_some(()).ok_or(VaultFailure::HostDenied));
        }
        if self.host_policy.mode == HostMode::Any {
            return Some(Ok(()));
        }
        if !once
            && self
                .host_policy
                .pending
                .get(origin)
                .is_some_and(|until| *until > now)
        {
            return Some(Err(VaultFailure::HostApprovalPending));
        }
        None
    }

    /// Resolve the same key host for all grants while keeping once choices independent.
    fn use_host(
        &mut self,
        host: &str,
        approval: Option<([u8; 16], i64)>,
        now: i64,
    ) -> Result<(bool, Option<HostChoice>), VaultFailure> {
        if let Some(decision) = self.read_host(host, approval.is_some(), now) {
            return decision.map(|()| (true, None));
        }
        self.host_policy.spent.retain(|_, expires| *expires > now);
        match approval {
            Some((id, expires))
                if expires > now
                    && self.host_policy.spent.len() < MAX_SPENT_APPROVALS
                    && !self.host_policy.spent.contains_key(&id) =>
            {
                self.host_policy.spent.insert(id, expires);
                Ok((false, Some(HostChoice::Once)))
            }
            _ if self
                .host_policy
                .pending
                .get(host)
                .is_some_and(|deadline| *deadline > now) =>
            {
                Err(VaultFailure::HostApprovalPending)
            }
            _ => Err(VaultFailure::HostApprovalRequired),
        }
    }
}

impl Injection {
    /// Application headers cannot control request framing or choose a different upstream.
    pub(crate) fn valid(&self) -> bool {
        match self {
            Self::Header { name } => {
                let Ok(name) = hyper::header::HeaderName::from_bytes(name.as_bytes()) else {
                    return false;
                };
                !matches!(
                    name.as_str(),
                    "accept-encoding"
                        | "authorization"
                        | "connection"
                        | "content-encoding"
                        | "content-length"
                        | "expect"
                        | "forwarded"
                        | "host"
                        | "keep-alive"
                        | "proxy-authorization"
                        | "proxy-connection"
                        | "te"
                        | "trailer"
                        | "transfer-encoding"
                        | "upgrade"
                )
            }
            Self::Bearer => true,
            Self::Basic { username } => {
                !username.is_empty()
                    && username.len() <= 256
                    && username
                        .bytes()
                        .all(|byte| byte.is_ascii_graphic() && byte != b':')
            }
        }
    }
}

/// Checks key storage and durable host decisions.
#[cfg(test)]
#[path = "proxy_vault_tests.rs"]
mod tests;
