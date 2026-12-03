//! Keeps the credential proxy's keys and destination limits in a local KDBX vault (D415).
//!
//! The host runtime supplies a private vault key. The proxy has its own store
//! directory, so neither the server nor a Secrets storage peer can read this vault.

use crate::{
    SecretsNodeStore, StorageError, TransferAction, TransferAuthority, VaultId, VaultKey,
    kdbx::{self, EditableField},
    proxy_policy::{Destination, HostChoice},
    verify_and_open_vault_envelope,
};
use keepass::{Database, db::fields};
use nix::fcntl::{Flock, FlockArg};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::PathBuf,
    sync::{Arc, Mutex},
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
    pending: BTreeMap<String, i64>,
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
) -> Result<BTreeMap<String, i64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum ReviewTimes {
        Deadlines(BTreeMap<String, i64>),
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
    /// Whether this exact host is stored for the key and may supply reply data.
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
    /// Decryption key loaded from the proxy's private state.
    key: VaultKey,
    /// Shared path for the advisory lock on writes by the daemon or the CLI.
    directory: PathBuf,
    /// Keeps one opened generation for read-only requests; edits re-check the store.
    opened: Mutex<Option<OpenedVault>>,
}

/// The last authenticated envelope and its parsed bounded database.
struct OpenedVault {
    /// Matches the complete disk envelope, including its authenticated metadata.
    envelope: crate::VaultEnvelope,
    /// Keep protected fields in the KDBX database's own storage.
    db: Arc<Database>,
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
        let authority = TransferAuthority::from_bytes(*VaultKey::generate().as_bytes());
        let store = SecretsNodeStore::new("credential-proxy", directory.clone(), authority.clone());
        let vault = Self {
            store,
            authority,
            id,
            key,
            directory,
            opened: Mutex::new(None),
        };
        let guard = vault.edit_guard()?;
        vault.store.set_role_enabled(true);
        drop(guard);
        Ok(vault)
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
        let metadata = serde_json::to_string(&policy).map_err(|_| VaultFailure::Invalid)?;
        db.entry_mut(entry)
            .ok_or(VaultFailure::Write)?
            .set_unprotected(fields::NOTES, &metadata);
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
        let (db, _) = self.open_for_read(now)?;
        let (_, policy) = match Self::entry_policy(&db, name) {
            Ok(entry) => entry,
            Err(VaultFailure::Unavailable) => return Ok(()),
            Err(error) => return Err(error),
        };
        if policy.decision_is_current(&approval.origin, version) {
            return Ok(());
        }
        drop(db);
        let _guard = self.edit_guard()?;
        let (mut db, generation) = self.load(now)?;
        let (entry, mut policy) = Self::entry_policy(&db, name)?;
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
        policy.host_policy.pending.remove(&approval.origin);
        self.save_policy(&mut db, generation, entry, &policy, now)
    }

    /// Read the key only after destination check and any app-approved host change.
    pub(crate) fn for_destination(
        &self,
        name: &str,
        destination: &Destination,
        approval: Option<([u8; 16], i64)>,
        now: i64,
    ) -> Result<StoredKey, VaultFailure> {
        let began = std::time::Instant::now();
        let origin = destination
            .https_url()
            .and_then(|url| crate::proxy_policy::https_origin(&url))
            .ok_or(VaultFailure::Invalid)?;
        // Stored hosts need only a read. Unknown hosts and app choices retry
        // under the file lock before they change persistent key policy.
        let (db, _) = self.open_for_read(now)?;
        let (entry, mut policy) = Self::entry_policy(&db, name)?;
        let current = policy.use_host(&origin, None, now);
        let needs_update = matches!(current, Err(VaultFailure::HostApprovalRequired))
            || approval.is_some()
                && matches!(
                    current,
                    Ok((false, None)) | Err(VaultFailure::HostApprovalPending)
                );
        if !needs_update {
            let (pass_response, applied) = current?;
            return Self::stored(&db, entry, policy, pass_response, applied);
        }
        drop(db);
        let _guard = self.edit_guard()?;
        let (mut db, generation) = self.load(now)?;
        let (entry, mut policy) = Self::entry_policy(&db, name)?;
        let elapsed = i64::try_from(began.elapsed().as_secs()).unwrap_or(i64::MAX);
        let now = now.saturating_add(elapsed);
        let decision = policy.use_host(&origin, approval, now);
        if matches!(decision, Err(VaultFailure::HostApprovalRequired)) {
            policy
                .host_policy
                .pending
                .retain(|_, deadline| *deadline > now);
            if policy.host_policy.pending.len() >= MAX_PENDING_ORIGINS {
                return Err(VaultFailure::HostApprovalPending);
            }
            policy
                .host_policy
                .pending
                .insert(origin, now.saturating_add(PENDING_SECS));
            self.save_policy(&mut db, generation, entry, &policy, now)?;
            return Err(VaultFailure::HostApprovalRequired);
        }
        let (pass_response, applied) = decision?;
        if applied.is_some() {
            policy.host_policy.pending.remove(&origin);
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
        let metadata = serde_json::to_string(policy).map_err(|_| VaultFailure::Write)?;
        db.entry_mut(entry)
            .ok_or(VaultFailure::Write)?
            .set_unprotected(fields::NOTES, metadata);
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
        let request_id = VaultId::generate();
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
            &self.key,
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

    /// Reuse the parsed vault only if the authenticated committed envelope is unchanged.
    fn open_for_read(&self, now: i64) -> Result<(Arc<Database>, u64), VaultFailure> {
        let mut cached = self.opened.lock().map_err(|_| VaultFailure::Unavailable)?;
        let Some(envelope) = self.read_envelope(now)? else {
            *cached = None;
            return Ok((Arc::new(kdbx::new_kdbx_database()), 0));
        };
        if let Some(opened) = cached.as_ref().filter(|opened| opened.envelope == envelope) {
            return Ok((Arc::clone(&opened.db), envelope.generation));
        }
        *cached = None;
        let db = Arc::new(self.open_envelope(&envelope)?);
        let generation = envelope.generation;
        *cached = Some(OpenedVault {
            envelope,
            db: Arc::clone(&db),
        });
        Ok((db, generation))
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
        let contents = verify_and_open_vault_envelope(encrypted, &self.id, 1, &self.key)
            .map_err(|_| VaultFailure::Unavailable)?;
        kdbx::open_kdbx_bytes(&contents, &self.key).map_err(|_| VaultFailure::Unavailable)
    }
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

    /// Resolve the same key host for all grants while keeping once choices independent.
    fn use_host(
        &mut self,
        host: &str,
        approval: Option<([u8; 16], i64)>,
        now: i64,
    ) -> Result<(bool, Option<HostChoice>), VaultFailure> {
        if self.host_policy.mode == HostMode::DenyAll {
            return Err(VaultFailure::HostDenied);
        }
        if let Some(allowed) = self.stored_host(host) {
            return if allowed {
                Ok((true, None))
            } else {
                Err(VaultFailure::HostDenied)
            };
        }
        if self.host_policy.mode == HostMode::Any {
            return Ok((true, None));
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
