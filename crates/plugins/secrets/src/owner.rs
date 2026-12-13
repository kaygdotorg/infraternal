//! Owner calls to a Secrets host: vault ciphertext reads and writes that carry no grant (#830, D404, D491).
//!
//! # Who is trusted, in this slice
//!
//! A host with the `secrets` role serves its owner's vault ciphertext. Owner
//! calls reach it the way desktop and terminal actions do: through the
//! infraternal agent's authenticated link, after the server has checked the
//! caller's permission. The host trusts that link for these calls, as it does
//! for every other node action.
//!
//! The grant-checked store paths stay the only way to touch vault files. An
//! owner call does not bypass them: the host mints a short-lived
//! [`TransferGrant`] for actor [`OWNER_ACTOR_ID`] with an [`OwnerAuthority`],
//! then runs the same `head`, `get_chunk` and `put_chunk` code that verifies
//! grants. The role check, the node, vault and action binding, the expected
//! generation of a write and the request ID binding are therefore checked in
//! one place, whichever way a call arrives.
//!
//! The authority that mints them is the host's own [`TransferAuthority`]
//! (`<state>/secrets/authority.key`, see [`crate::node_state`]). The server
//! never holds it (D491).
//!
//! # Reads trust the link; writes need a vault write proof
//!
//! The owner answered Q6 on #830 (2026-12-09, "both awesome proposals"):
//!
//! - **Reads** are routed owner calls, as above. A server that calls them
//!   itself gets ciphertext it cannot open. `owner_head` also returns the
//!   vault's stored write key, and `owner_list` its short form, so a device
//!   can tell a vault it did not create.
//! - **Writes** carry a per-vault proof ([`crate::write_proof`]): one
//!   composite ML-DSA-65 + Ed25519 signature (D434) by a key only the vault
//!   key can derive, sent on chunk 0, with every chunk chained to it by a
//!   hash link. A create is admitted first by `secrets.vault.owner_create`,
//!   signed by the account's create key ([`crate::create_admission`]); its
//!   chunk 0 carries no key and is proven with the key the admission named,
//!   which the store keeps with the vault and never replaces. Every later
//!   write must verify against it.
//!   The host checks the proof before it stages chunk 0 and each later chunk
//!   against the chain, and commits through
//!   [`crate::store::SecretsNodeStore::put_proven`], so a relay can neither
//!   overwrite, replay, splice nor re-key a vault.
//!
//! [`OwnerAuthority`] still decides whether an owner call gets a grant at all.
//! [`NodeKeyOwner`] always signs one with the host key; the write proof is
//! checked after it, in the store.

use crate::{
    auth::{TransferAction, TransferAuthError, TransferAuthority, TransferGrant},
    create_admission::VAULT_OWNER_CREATE_ACTION,
    envelope::VaultId,
    plugin::{ChunkProof, FirstChunkProof, GetChunkRequest, PutChunkRequest, SecretsAgentPlugin},
    store::StorageError,
    write_proof::{digest_from_hex, link_from_b64},
};
use infraternal_plugin_api::{
    ActionDef, DryRun, Effect, MAX_ACTION_BYTES, Permission, PluginError, SchemaRef, Target,
};
use serde::{Deserialize, Serialize};

/// Actor ID written into every grant minted for an owner call.
pub const OWNER_ACTOR_ID: &str = "owner";

/// Node ID a host's own store and its owner grants use.
///
/// Grants signed with the host key never leave the host, so the ID only has to
/// agree between minting and checking.
pub const LOCAL_NODE_ID: &str = "local";

/// Lifetime in seconds of one minted owner grant.
///
/// Each call mints its own grant and uses it at once. A chunked upload's
/// staging deadline is bounded by the grant of its first chunk, so this
/// matches the longest a staged upload may live anyway.
pub const OWNER_GRANT_SECS: i64 = crate::plugin::MAX_STAGED_UPLOAD_LIFETIME_SECS;

/// Bytes one `secrets.vault.owner_list` page may fill with entries, leaving
/// room for the reply's own framing below [`MAX_ACTION_BYTES`]. An entry with
/// the largest wrap the store accepts is about 2.2 KiB, so a page holds at
/// least three.
pub const OWNER_LIST_PAGE_BYTES: usize = MAX_ACTION_BYTES - 256;

/// Most file bytes chunk 0 of a create carries (contracts/secrets-create.md
/// §6): it no longer carries the 2,646-character key, so it holds as much as
/// chunk 0 of a later write beside its 4,498-character proof. The host refuses
/// more, and refuses a create whose chunk 0 is its last chunk (the last one
/// carries the wrap).
pub const CREATE_FIRST_CHUNK_BYTES: usize = 2048;
/// Most file bytes any later chunk of a create carries: the final one also
/// holds the wrap.
pub const CREATE_CHUNK_BYTES: usize = 2048;
/// Most file bytes chunk 0 of a later write carries, beside its proof.
pub const WRITE_FIRST_CHUNK_BYTES: usize = 2048;

/// Action ID listing the host's vaults, a page at a time (#830).
pub const VAULT_OWNER_LIST_ACTION: &str = "secrets.vault.owner_list";
/// Action ID reading one vault's generation and digest for the owner.
pub const VAULT_OWNER_HEAD_ACTION: &str = "secrets.vault.owner_head";
/// Action ID downloading one bounded chunk of a vault envelope for the owner.
pub const VAULT_OWNER_GET_CHUNK_ACTION: &str = "secrets.vault.owner_get_chunk";
/// Action ID uploading one bounded chunk of a conditional vault write for the owner.
pub const VAULT_OWNER_PUT_CHUNK_ACTION: &str = "secrets.vault.owner_put_chunk";

/// Host control action entry for [`VAULT_OWNER_LIST_ACTION`] (see `plugin::CONTROL_ACTIONS`).
pub(crate) const OWNER_LIST: ActionDef = ActionDef {
    id: VAULT_OWNER_LIST_ACTION,
    summary: "List the encrypted vaults stored on this host",
    instructions: &[
        "List each vault's ID, generation, size, write key and key wrap; nothing inside a vault is read.",
        "Pass the reply's next as after to read the following page.",
    ],
    input: SchemaRef("SecretsOwnerListRequest"),
    output: SchemaRef("SecretsOwnerVaultList"),
    permission: Permission::One("secrets.read"),
    effect: Effect::Read,
    target: Target::Node,
    dry_run: DryRun::Unsupported,
    opens: None,
    api_scope: Some("secrets:read"),
    fresh_passkey: false,
};

/// Host control action entry for [`VAULT_OWNER_HEAD_ACTION`] (see `plugin::CONTROL_ACTIONS`).
pub(crate) const OWNER_HEAD: ActionDef = ActionDef {
    id: VAULT_OWNER_HEAD_ACTION,
    summary: "Read an encrypted vault's generation for its owner",
    instructions: &[
        "Fetch the vault's generation, ciphertext digest, public write key and key wrap.",
    ],
    input: SchemaRef("SecretsOwnerVaultRequest"),
    output: SchemaRef("SecretsOwnerVaultHead"),
    permission: Permission::One("secrets.read"),
    effect: Effect::Read,
    target: Target::Node,
    dry_run: DryRun::Unsupported,
    opens: None,
    api_scope: Some("secrets:read"),
    fresh_passkey: false,
};

/// Host control action entry for [`VAULT_OWNER_GET_CHUNK_ACTION`] (see `plugin::CONTROL_ACTIONS`).
pub(crate) const OWNER_GET_CHUNK: ActionDef = ActionDef {
    id: VAULT_OWNER_GET_CHUNK_ACTION,
    summary: "Download one chunk of an encrypted vault for its owner",
    instructions: &["Download a chunk of at most 4 KiB of the encrypted vault envelope."],
    input: SchemaRef("SecretsOwnerGetChunkRequest"),
    output: SchemaRef("SecretsVaultGetChunkResponse"),
    permission: Permission::One("secrets.read"),
    effect: Effect::Read,
    target: Target::Node,
    dry_run: DryRun::Unsupported,
    opens: None,
    api_scope: Some("secrets:read"),
    fresh_passkey: false,
};

/// Host control action entry for [`VAULT_OWNER_PUT_CHUNK_ACTION`] (see `plugin::CONTROL_ACTIONS`).
pub(crate) const OWNER_PUT_CHUNK: ActionDef = ActionDef {
    id: VAULT_OWNER_PUT_CHUNK_ACTION,
    summary: "Upload one chunk of a conditional encrypted vault write for its owner",
    instructions: &[
        "Sign the write once with the vault's write key and send the proof on chunk 0; a new vault is admitted first with secrets.vault.owner_create, and no chunk carries a write key.",
        "Send the chunks in order, each with the link of the chunk after it; the last one commits the write if the chain holds and the vault is still at the expected generation.",
    ],
    input: SchemaRef("SecretsOwnerPutChunkRequest"),
    output: SchemaRef("SecretsVaultPutChunkResponse"),
    permission: Permission::One("secrets.write"),
    effect: Effect::Write,
    target: Target::Node,
    dry_run: DryRun::Unsupported,
    opens: None,
    api_scope: Some("secrets:write"),
    fresh_passkey: false,
};

/// Decides whether an owner call gets a grant, and signs it.
///
/// See the module documentation: this is the seam where a per-vault proof
/// can replace link trust (Q6 on #830).
pub trait OwnerAuthority: Send + Sync {
    /// Mints a grant for actor [`OWNER_ACTOR_ID`] on `node_id`, for one
    /// `action` on `vault_id`, valid from `now` for [`OWNER_GRANT_SECS`].
    ///
    /// # Errors
    /// Returns a [`TransferAuthError`] when a field is malformed or the
    /// authority refuses the call.
    fn grant_for(
        &self,
        node_id: &str,
        vault_id: &VaultId,
        action: TransferAction,
        expected_generation: Option<u64>,
        request_id: &str,
        now: i64,
    ) -> Result<TransferGrant, TransferAuthError>;
}

/// Option (a) of Q6: trusts the authenticated agent link and signs every
/// owner call with the host's own key.
pub struct NodeKeyOwner {
    authority: TransferAuthority,
}

impl NodeKeyOwner {
    /// Wraps the host's own authority key (the same one its store verifies with).
    #[must_use]
    pub const fn new(authority: TransferAuthority) -> Self {
        Self { authority }
    }
}

impl OwnerAuthority for NodeKeyOwner {
    /// Signs the grant with the host key. It refuses a well-formed call only
    /// when the grant's expiry, `now + OWNER_GRANT_SECS`, does not fit in an
    /// `i64`: clamping it to `i64::MAX` would sign a grant that never expires.
    fn grant_for(
        &self,
        node_id: &str,
        vault_id: &VaultId,
        action: TransferAction,
        expected_generation: Option<u64>,
        request_id: &str,
        now: i64,
    ) -> Result<TransferGrant, TransferAuthError> {
        // Fail closed: a clock that far ahead cannot be given a bounded grant.
        let expires_at = now
            .checked_add(OWNER_GRANT_SECS)
            .ok_or(TransferAuthError::Expired)?;
        self.authority.issue(
            node_id,
            vault_id,
            action,
            expected_generation,
            OWNER_ACTOR_ID,
            request_id,
            expires_at,
        )
    }
}

/// Input of `secrets.vault.owner_head`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerVaultRequest {
    /// Opaque vault ID.
    pub vault_id: VaultId,
}

/// Input of `secrets.vault.owner_get_chunk`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerGetChunkRequest {
    /// Opaque vault ID to read.
    pub vault_id: VaultId,
    /// Byte offset into the stored envelope JSON.
    pub offset: usize,
    /// Most raw bytes wanted (`1..=MAX_VAULT_CHUNK_BYTES`).
    pub max_bytes: usize,
}

/// Input of `secrets.vault.owner_put_chunk`: a `put_chunk` request without its grant.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerPutChunkRequest {
    /// Opaque vault ID being written.
    pub vault_id: VaultId,
    /// Generation the writer last saw (`0` for a new vault).
    pub expected_generation: u64,
    /// Request ID of the envelope being written.
    pub request_id: String,
    /// Exact total serialized envelope length in bytes.
    pub total_bytes: usize,
    /// Offset of this chunk; chunks arrive in order from `0`.
    pub offset: usize,
    /// Canonical unpadded base64url of the raw chunk bytes.
    pub data_b64: String,
    /// The link of the chunk after this one, or the chain's terminator on the
    /// last chunk (unpadded base64url of 32 bytes, [`crate::write_proof::WriteChain`]).
    pub next_link: String,
    /// Chunk 0 only: the composite write proof (unpadded base64url of 3,373
    /// bytes) over [`crate::write_proof::write_proof_message`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_proof: Option<String>,
    /// Chunk 0 only: the ciphertext digest the proof signs (64 lowercase hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext_sha256: Option<String>,
    /// Never accepted: a request that carries a write key is refused
    /// (`not_admitted`, contracts/secrets-create.md §6). A create takes the
    /// key its admission named, every other write the stored one. The field
    /// stays only so such a request is refused by name, not as unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_public_key: Option<String>,
    /// The vault key wrap (`VaultKeyWrap` JSON, at most
    /// [`crate::store::MAX_WRAP_BYTES`]); required on the final chunk of a
    /// create, refused on any other chunk and on any later write. The chain's
    /// terminator binds these exact bytes, so a relay cannot swap them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap: Option<String>,
}

/// Input of `secrets.vault.owner_list`.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerListRequest {
    /// List vaults after this ID: the previous page's `next`. `None` for the first page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<VaultId>,
}

/// Reply of `secrets.vault.owner_head`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerVaultHead {
    /// Opaque vault ID.
    pub vault_id: VaultId,
    /// Committed generation (`0` when the vault does not exist).
    pub generation: u64,
    /// Lowercase hex SHA-256 of the stored ciphertext, when the vault exists.
    pub ciphertext_sha256: Option<String>,
    /// The vault's public write key (unpadded base64url), when it has one.
    pub write_public_key: Option<String>,
    /// The vault's key wrap (JSON text, ciphertext), when its create stored one.
    pub wrap: Option<String>,
}

/// One vault named by `secrets.vault.owner_list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerVaultEntry {
    /// Opaque vault ID.
    pub vault_id: VaultId,
    /// Committed generation.
    pub generation: u64,
    /// Stored envelope size in bytes.
    pub size: u64,
    /// The vault's write key in its short form (U5 contract §6: lowercase hex
    /// SHA-256 of the raw key), when it has one. A full key would leave room
    /// for only two vaults per page; a device derives the key and compares.
    pub write_key_sha256: Option<String>,
    /// The vault's key wrap (JSON text, ciphertext), when its create stored one.
    pub wrap: Option<String>,
}

/// Reply of `secrets.vault.owner_list`: one page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerVaultList {
    /// Vaults in vault ID order, as many as fit [`OWNER_LIST_PAGE_BYTES`].
    pub vaults: Vec<OwnerVaultEntry>,
    /// Pass as `after` to read the next page; `None` on the last page.
    pub next: Option<VaultId>,
}

impl SecretsAgentPlugin {
    /// Mints a grant for one owner call, refusing when the role is off or the
    /// plugin has no [`OwnerAuthority`].
    ///
    /// # Errors
    /// Returns [`PluginError::Rejected`] for every refusal, without detail.
    pub fn owner_grant(
        &self,
        vault_id: &VaultId,
        action: TransferAction,
        expected_generation: Option<u64>,
        request_id: &str,
        now: i64,
    ) -> Result<TransferGrant, PluginError> {
        let owner = self.owner_authority().ok_or(PluginError::Rejected)?;
        if !self.store().is_role_enabled() {
            return Err(PluginError::Rejected);
        }
        owner
            .grant_for(
                self.store().node_id(),
                vault_id,
                action,
                expected_generation,
                request_id,
                now,
            )
            .map_err(|_| PluginError::Rejected)
    }

    /// Runs one owner action; `None` when `action_id` is not an owner action.
    ///
    /// The caller has already refused inputs over [`MAX_ACTION_BYTES`].
    pub(crate) fn owner_call(
        &mut self,
        action_id: &str,
        input: &[u8],
        now: i64,
    ) -> Option<Result<Vec<u8>, PluginError>> {
        let result = match action_id {
            VAULT_OWNER_LIST_ACTION => self.owner_list(input),
            VAULT_OWNER_HEAD_ACTION => self.owner_head(input, now),
            VAULT_OWNER_GET_CHUNK_ACTION => self.owner_get_chunk(input, now),
            VAULT_OWNER_PUT_CHUNK_ACTION => self.owner_put_chunk(input, now),
            VAULT_OWNER_CREATE_ACTION => self.owner_create(input, now),
            _ => return None,
        };
        Some(result)
    }

    /// Lists one page of vaults (ID, generation, size, write key, wrap) after
    /// the request's cursor, behind the same role and owner checks. A page
    /// ends before the entry that would take it past [`OWNER_LIST_PAGE_BYTES`].
    ///
    /// A page is never empty while vaults remain: an entry too large for a page
    /// of its own fails the call with [`PluginError::MessageTooLarge`] rather
    /// than ending the listing early. Stores check each wrap's size and shape,
    /// so only a damaged file can cause that.
    fn owner_list(&self, input: &[u8]) -> Result<Vec<u8>, PluginError> {
        if self.owner_authority().is_none() || !self.store().is_role_enabled() {
            return Err(PluginError::Rejected);
        }
        let req: OwnerListRequest = if input.is_empty() {
            OwnerListRequest::default()
        } else {
            serde_json::from_slice(input).map_err(|_| PluginError::Rejected)?
        };
        let ids = self
            .store()
            .list_vault_ids(req.after.as_ref())
            .map_err(|_| PluginError::Rejected)?;
        let mut vaults: Vec<OwnerVaultEntry> = Vec::new();
        let mut used = 0usize;
        let mut next = None;
        for id in ids {
            // A vault removed or deleted since the listing is skipped.
            let vault = match self.store().stored_vault(&id) {
                Ok(Some(vault)) => vault,
                Ok(None) | Err(StorageError::Deleted) => continue,
                Err(_) => return Err(PluginError::Rejected),
            };
            let entry = OwnerVaultEntry {
                vault_id: vault.vault_id,
                generation: vault.generation,
                size: vault.size_bytes,
                write_key_sha256: vault.write_public_key.map(|key| key.sha256_hex()),
                wrap: vault.wrap,
            };
            let cost = serde_json::to_vec(&entry)
                .map_err(|_| PluginError::Rejected)?
                .len()
                + 1;
            if used + cost > OWNER_LIST_PAGE_BYTES {
                // The cursor is the last ID sent; the following page starts after it.
                let Some(last) = vaults.last() else {
                    // Not even one entry fits: an empty page with no cursor would read as "no
                    // more vaults" and hide this vault and every one after it. Fail instead.
                    return Err(PluginError::MessageTooLarge);
                };
                next = Some(last.vault_id.clone());
                break;
            }
            used += cost;
            vaults.push(entry);
        }
        bounded_json(&OwnerVaultList { vaults, next })
    }

    /// Mints a read grant and answers from one grant-checked snapshot of the
    /// vault ([`crate::store::SecretsNodeStore::head_stored`]): generation,
    /// digest, write key and wrap always describe the same committed state.
    fn owner_head(&self, input: &[u8], now: i64) -> Result<Vec<u8>, PluginError> {
        let req: OwnerVaultRequest =
            serde_json::from_slice(input).map_err(|_| PluginError::Rejected)?;
        let grant = self.owner_read_grant(&req.vault_id, now)?;
        let stored = self
            .store()
            .head_stored(&grant, &req.vault_id, now)
            .map_err(|_| PluginError::Rejected)?;
        let head = stored.map_or_else(
            || OwnerVaultHead {
                vault_id: req.vault_id.clone(),
                generation: 0,
                ciphertext_sha256: None,
                write_public_key: None,
                wrap: None,
            },
            |vault| OwnerVaultHead {
                vault_id: vault.vault_id,
                generation: vault.generation,
                ciphertext_sha256: Some(vault.ciphertext_sha256),
                write_public_key: vault.write_public_key.map(|key| key.to_b64()),
                wrap: vault.wrap,
            },
        );
        bounded_json(&head)
    }

    /// Mints a read grant and answers through the grant-checked `get_chunk`.
    fn owner_get_chunk(&self, input: &[u8], now: i64) -> Result<Vec<u8>, PluginError> {
        let req: OwnerGetChunkRequest =
            serde_json::from_slice(input).map_err(|_| PluginError::Rejected)?;
        let grant = self.owner_read_grant(&req.vault_id, now)?;
        self.get_chunk(
            &GetChunkRequest {
                grant,
                vault_id: req.vault_id,
                offset: req.offset,
                max_bytes: req.max_bytes,
            },
            now,
        )
    }

    /// Mints a write grant bound to this chunk's generation and request ID and
    /// answers through the grant-checked `put_chunk`, which verifies the proof
    /// on chunk 0 and the chain on every chunk after it.
    ///
    /// Chunk 0 must carry the proof and the digest it signs, and no other
    /// chunk may. No chunk may carry a write key (`not_admitted`): a create's
    /// key comes from its admission, checked with the vault's state in
    /// `put_chunk`.
    fn owner_put_chunk(&mut self, input: &[u8], now: i64) -> Result<Vec<u8>, PluginError> {
        let req: OwnerPutChunkRequest =
            serde_json::from_slice(input).map_err(|_| PluginError::Rejected)?;
        if req.write_public_key.is_some() {
            return Err(PluginError::Rejected);
        }
        let next_link = link_from_b64(&req.next_link).map_err(|_| PluginError::Rejected)?;
        let first = match (req.write_proof, req.ciphertext_sha256) {
            (Some(proof_b64), Some(digest)) => Some(FirstChunkProof {
                proof_b64,
                ciphertext_sha256: digest_from_hex(&digest).map_err(|_| PluginError::Rejected)?,
            }),
            (None, None) => None,
            // Half of chunk 0's fields.
            _ => return Err(PluginError::Rejected),
        };
        let proof = ChunkProof {
            next_link,
            first,
            wrap: req.wrap,
        };
        let grant = self.owner_grant(
            &req.vault_id,
            TransferAction::Write,
            Some(req.expected_generation),
            &req.request_id,
            now,
        )?;
        self.put_chunk(
            PutChunkRequest {
                grant,
                vault_id: req.vault_id,
                expected_generation: req.expected_generation,
                request_id: req.request_id,
                total_bytes: req.total_bytes,
                offset: req.offset,
                data_b64: req.data_b64,
            },
            Some(proof),
            now,
        )
    }

    /// Mints a read grant under a fresh random request ID.
    fn owner_read_grant(&self, vault_id: &VaultId, now: i64) -> Result<TransferGrant, PluginError> {
        let request_id = crate::os_random::hex::<16>().map_err(|_| PluginError::Rejected)?;
        self.owner_grant(vault_id, TransferAction::Read, None, &request_id, now)
    }
}

/// Serializes a reply and refuses one over [`MAX_ACTION_BYTES`].
fn bounded_json<T: Serialize>(value: &T) -> Result<Vec<u8>, PluginError> {
    let encoded = serde_json::to_vec(value).map_err(|_| PluginError::Rejected)?;
    if encoded.len() > MAX_ACTION_BYTES {
        return Err(PluginError::MessageTooLarge);
    }
    Ok(encoded)
}

/// Owner calls, the host key file and the persisted role (#830).
#[cfg(test)]
#[path = "owner_tests.rs"]
mod tests;
