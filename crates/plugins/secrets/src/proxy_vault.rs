//! Keeps the credential proxy's keys and destination limits in a local KDBX vault (D415).
//!
//! The host runtime supplies a private vault key. The proxy has its own store
//! directory, so neither the server nor a Secrets storage peer can read this vault.

use crate::{
    SecretsNodeStore, StorageError, TransferAction, TransferAuthority, VaultId, VaultKey,
    kdbx::{self, EditableField},
    proxy_policy::Destination,
    verify_and_open_vault_envelope,
};
use keepass::{Database, db::fields};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Mutex};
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

/// Policy stored next to the credential inside the encrypted file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPolicy {
    /// Exact method and URL pairs on which this value may be used.
    pub destinations: Vec<Destination>,
    /// The approved authentication header.
    pub injection: Injection,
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
    /// The edit could not be confirmed on durable storage.
    Write,
}

/// Credential material visible only to the proxy sender.
pub(crate) struct StoredKey {
    /// Approved injection mode.
    pub(crate) injection: Injection,
    /// Zeroized when the request sender releases it.
    pub(crate) value: Zeroizing<String>,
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
    /// Serialize local read-modify-write edits. The existing store also checks generations.
    edits: Mutex<()>,
}

impl ProxyVault {
    /// Open the store from an assigned proxy's private directory and local key.
    ///
    /// The runtime must check role and filesystem ownership before calling
    /// this, and must keep the directory separate from the Secrets role.
    #[must_use]
    pub fn new(directory: PathBuf, id: VaultId, key: VaultKey) -> Self {
        let authority = TransferAuthority::from_bytes(*VaultKey::generate().as_bytes());
        let store = SecretsNodeStore::new("credential-proxy", directory, authority.clone());
        store.set_role_enabled(true);
        Self {
            store,
            authority,
            id,
            key,
            edits: Mutex::new(()),
        }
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
            || policy.destinations.is_empty()
            || policy.destinations.len() > MAX_DESTINATIONS
            || policy
                .destinations
                .iter()
                .any(|destination| destination.reviewed_url().is_none())
            || !policy.injection.valid()
        {
            return Err(VaultFailure::Invalid);
        }
        let _guard = self.edits.lock().map_err(|_| VaultFailure::Write)?;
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
            &mut db,
            request_id.as_str(),
            now,
        )
        .map_err(|_| VaultFailure::Write)?;
        if !saved.durable {
            return Err(VaultFailure::Write);
        }
        Ok(())
    }

    /// Read the value only after the caller has passed the live grant and local review checks.
    pub(crate) fn for_destination(
        &self,
        name: &str,
        destination: &Destination,
        now: i64,
    ) -> Result<StoredKey, VaultFailure> {
        let (db, _) = self.load(now)?;
        let mut entries = db
            .iter_all_entries()
            .filter(|entry| entry.get(fields::TITLE) == Some(name));
        let entry = entries.next().ok_or(VaultFailure::Unavailable)?;
        if entries.next().is_some() {
            return Err(VaultFailure::Unavailable);
        }
        let metadata = entry.get(fields::NOTES).ok_or(VaultFailure::Unavailable)?;
        let policy: KeyPolicy =
            serde_json::from_str(metadata).map_err(|_| VaultFailure::Unavailable)?;
        if !policy.destinations.contains(destination) || !policy.injection.valid() {
            return Err(VaultFailure::Unavailable);
        }
        let value = kdbx::read_entry_field(&entry, EditableField::Password)
            .ok_or(VaultFailure::Unavailable)?;
        Ok(StoredKey {
            injection: policy.injection,
            value,
        })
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
                    "authorization"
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
