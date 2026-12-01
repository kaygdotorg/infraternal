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
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::PathBuf,
};
use zeroize::Zeroizing;

/// Keep this role's vault small, with bounded metadata and credential values.
const MAX_KEYS: usize = 128;
/// Long bearer credentials still fit within one request header.
const MAX_KEY_BYTES: usize = 4096;
/// A single key can cover a short list of reviewed service endpoints.
const MAX_DESTINATIONS: usize = 32;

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

/// Per-key exception applied only after the program grant and reviewed endpoint checks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostMode {
    /// Unknown hosts ask for an app approval.
    #[default]
    Listed,
    /// Permit any otherwise reviewed and granted host.
    Any,
    /// Refuse every use of this key.
    DenyAll,
}

/// Host decisions and spent once choices stored inside the encrypted key entry.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPolicy {
    /// Optional global policy for this key.
    #[serde(default)]
    pub mode: HostMode,
    /// True allows and trusts normal replies. False retains a denial.
    #[serde(default)]
    hosts: BTreeMap<String, bool>,
    /// Existing review requests, one per key and host while a decision is pending.
    #[serde(default)]
    pending: BTreeSet<String>,
    /// A once approval is bound to its immutable grant ID.
    #[serde(default)]
    spent: BTreeSet<[u8; 16]>,
}

/// Policy stored next to the credential inside the encrypted file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPolicy {
    /// Exact method and URL pairs on which this value may be used.
    pub destinations: Vec<Destination>,
    /// The approved authentication header.
    pub injection: Injection,
    /// Stored per-key host decisions and the global exception.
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
            || policy.destinations.len() > MAX_DESTINATIONS
            || policy
                .destinations
                .iter()
                .any(|destination| destination.reviewed_url().is_none())
            || !policy.injection.valid()
        {
            return Err(VaultFailure::Invalid);
        }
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
        let metadata = serde_json::to_string(policy).map_err(|_| VaultFailure::Invalid)?;
        db.entry_mut(entry)
            .ok_or(VaultFailure::Write)?
            .set_unprotected(fields::NOTES, &metadata);
        self.save(&mut db, generation, now)
    }

    /// Change the per-key global mode through the node's operator path.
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
        now: i64,
    ) -> Result<(), VaultFailure> {
        if approval.choice == HostChoice::Once {
            return Ok(());
        }
        let (db, _) = self.load(now)?;
        let (_, policy) = match Self::entry_policy(&db, name) {
            Ok(entry) => entry,
            Err(VaultFailure::Unavailable) => return Ok(()),
            Err(error) => return Err(error),
        };
        if policy.has_host_decision(&approval.host, approval.choice) {
            return Ok(());
        }
        drop(db);
        let _guard = self.edit_guard()?;
        let (mut db, generation) = self.load(now)?;
        let (entry, mut policy) = Self::entry_policy(&db, name)?;
        if policy.has_host_decision(&approval.host, approval.choice) {
            return Ok(());
        }
        policy
            .host_policy
            .hosts
            .insert(approval.host.clone(), approval.choice == HostChoice::Always);
        policy.host_policy.pending.remove(&approval.host);
        self.save_policy(&mut db, generation, entry, &policy, now)
    }

    /// Read the key only after destination check and any app-approved host change.
    pub(crate) fn for_destination(
        &self,
        name: &str,
        destination: &Destination,
        approval: Option<([u8; 16], HostChoice)>,
        now: i64,
    ) -> Result<StoredKey, VaultFailure> {
        let host = destination
            .reviewed_url()
            .and_then(|url| url.domain().map(str::to_owned))
            .ok_or(VaultFailure::Invalid)?;
        // Stored hosts need only a read. Unknown hosts and app choices retry
        // under the file lock before they change persistent key policy.
        let (db, _) = self.load(now)?;
        let (entry, mut policy) = Self::entry_policy(&db, name)?;
        let current = policy.use_host(&host, None);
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
        let decision = policy.use_host(&host, approval);
        if matches!(decision, Err(VaultFailure::HostApprovalRequired)) {
            policy.host_policy.pending.insert(host);
            self.save_policy(&mut db, generation, entry, &policy, now)?;
            return Err(VaultFailure::HostApprovalRequired);
        }
        let (pass_response, applied) = decision?;
        if applied.is_some() {
            policy.host_policy.pending.remove(&host);
            self.save_policy(&mut db, generation, entry, &policy, now)?;
        }
        if applied == Some(HostChoice::Deny) {
            return Err(VaultFailure::HostDenied);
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
        Ok((
            entry.id(),
            serde_json::from_str(metadata).map_err(|_| VaultFailure::Unavailable)?,
        ))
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
        let encrypted = match self.store.get(&grant, &self.id, now) {
            Ok(encrypted) => encrypted,
            Err(StorageError::NotFound) => return Ok((kdbx::new_kdbx_database(), 0)),
            Err(_) => return Err(VaultFailure::Unavailable),
        };
        let contents = verify_and_open_vault_envelope(&encrypted, &self.id, 1, &self.key)
            .map_err(|_| VaultFailure::Unavailable)?;
        let db =
            kdbx::open_kdbx_bytes(&contents, &self.key).map_err(|_| VaultFailure::Unavailable)?;
        Ok((db, encrypted.generation))
    }
}

impl KeyPolicy {
    /// Denials remain in force if an older Always approval is delivered again.
    #[cfg(target_os = "linux")]
    fn has_host_decision(&self, host: &str, choice: HostChoice) -> bool {
        match self.stored_host(host) {
            Some(false) => true,
            Some(true) => choice == HostChoice::Always,
            None => false,
        }
    }

    /// Resolve prior app decisions and the immutable initial operator host list.
    fn stored_host(&self, host: &str) -> Option<bool> {
        self.host_policy.hosts.get(host).copied().or_else(|| {
            self.destinations
                .iter()
                .any(|destination| {
                    destination
                        .reviewed_url()
                        .is_some_and(|url| url.domain() == Some(host))
                })
                .then_some(true)
        })
    }

    /// Resolve the same key host for all grants while keeping once choices independent.
    fn use_host(
        &mut self,
        host: &str,
        approval: Option<([u8; 16], HostChoice)>,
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
        match approval {
            Some((_, HostChoice::Always)) => {
                self.host_policy.hosts.insert(host.to_owned(), true);
                Ok((true, Some(HostChoice::Always)))
            }
            Some((_, HostChoice::Deny)) => {
                self.host_policy.hosts.insert(host.to_owned(), false);
                Ok((false, Some(HostChoice::Deny)))
            }
            Some((id, HostChoice::Once)) if self.host_policy.spent.insert(id) => {
                Ok((false, Some(HostChoice::Once)))
            }
            _ if self.host_policy.mode == HostMode::Any => Ok((false, None)),
            _ if self.host_policy.pending.contains(host) => Err(VaultFailure::HostApprovalPending),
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

#[cfg(test)]
#[path = "proxy_vault_tests.rs"]
mod tests;
