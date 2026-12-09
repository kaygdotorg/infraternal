//! Static Secrets plugin descriptor, node-role agent implementation, and CLI action metadata (#609).
//!
//! Declares the `secrets` node role with `default_enabled: false` so no node
//! stores vaults unless an operator explicitly enables the role. Control
//! actions (`secrets.vault.open_read_stream`, `secrets.vault.open_write_stream`)
//! and fallback 4 KiB chunk actions (`secrets.vault.get_chunk`,
//! `secrets.vault.put_chunk`) stay strictly below
//! `infraternal_plugin_api::MAX_ACTION_BYTES` (8 KiB) without raising any global
//! registry limit; bulk envelope bytes flow over 64 KiB binary streams declared
//! in [`PluginDescriptor::streams`].

use crate::{
    auth::TransferGrant,
    envelope::{MAX_VAULT_CIPHERTEXT_BYTES, VaultEnvelope, VaultId},
    store::{SecretsNodeStore, StorageError, WriteReceipt},
    stream::{VaultReadStream, VaultWriteStream},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use infraternal_plugin_api::{
    API_VERSION, ActionContract, ActionDef, ActionDefinition, ActionEffect, ActionTarget,
    AgentPlugin, CliDryRun, ComponentPlugin, DefaultValue, Dependency, DryRun, Effect, JsonSchema,
    MAX_ACTION_BYTES, Permission, PluginDefinition, PluginDescriptor, PluginError, PluginOperation,
    PluginState, PluginStatus, RoleDef, SchemaRef, SettingDefault, StreamDef, Target,
    present::{Presented, Tone},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    time::{SystemTime, UNIX_EPOCH},
};

/// Compiled plugin identifier (`secrets`) shared across registry, node role, and CLI actions.
pub const ID: &str = "secrets";

/// Maximum raw envelope JSON bytes carried in a single chunked action message (4 KiB).
///
/// Base64url-encoded 4,096 bytes (5,462 bytes) plus grant and framing JSON stays
/// around ~6.2 KiB, safely below [`MAX_ACTION_BYTES`] (8,192 bytes).
pub const MAX_VAULT_CHUNK_BYTES: usize = 4096;

/// Maximum serialized [`VaultEnvelope`] JSON size accepted across chunked uploads.
///
/// Accounts for base64url expansion (`ceil(16 MiB * 4 / 3)`) plus metadata overhead.
pub const MAX_SERIALIZED_ENVELOPE_BYTES: usize = (MAX_VAULT_CIPHERTEXT_BYTES * 4) / 3 + 4096;

/// Maximum number of concurrent in-flight chunked uploads held in memory per plugin instance.
pub const MAX_STAGED_UPLOADS: usize = 16;

/// Maximum number of concurrent in-flight chunked uploads allowed per caller (`actor_id`).
pub const MAX_STAGED_UPLOADS_PER_ACTOR: usize = 2;

/// Inactivity expiry in seconds for an abandoned chunked upload (also bounded by `grant.expires_at`).
pub const STAGED_UPLOAD_IDLE_SECS: i64 = 30;

/// Maximum total wall-clock lifetime seconds for a staged chunked upload even when active.
///
/// Prevents a slow-drip caller from holding a slot indefinitely until `grant.expires_at`.
pub const MAX_STAGED_UPLOAD_LIFETIME_SECS: i64 = 120;

/// Hard ceiling on total staged upload bytes reserved across all active uploads (32 MiB).
pub const MAX_TOTAL_STAGED_BYTES: usize = 32 * 1024 * 1024;

/// Hard ceiling on total staged upload bytes reserved by any single caller (`actor_id`, 22 MiB).
///
/// Fits one full 16 MiB vault (~21.34 MiB serialized JSON) while preventing one actor
/// from pinning the entire 32 MiB global staging budget.
pub const MAX_STAGED_BYTES_PER_ACTOR: usize = 22 * 1024 * 1024;

/// Action ID for querying whether the Secrets storage role is enabled on a node.
pub const ROLE_STATUS_ACTION: &str = "secrets.role.status";
/// Action ID for reading non-secret vault envelope metadata (`generation` and digest).
pub const VAULT_HEAD_ACTION: &str = "secrets.vault.head";
/// Action ID for downloading one bounded chunk of a stored encrypted vault envelope (fallback).
pub const VAULT_GET_CHUNK_ACTION: &str = "secrets.vault.get_chunk";
/// Action ID for uploading one bounded chunk of a conditional encrypted vault envelope write (fallback).
pub const VAULT_PUT_CHUNK_ACTION: &str = "secrets.vault.put_chunk";
/// Action ID for opening a snapshot-isolated 64 KiB binary read stream (`<= 8 KiB` control action).
pub const VAULT_OPEN_READ_STREAM_ACTION: &str = "secrets.vault.open_read_stream";
/// Action ID for opening a staged-file 64 KiB binary write stream (`<= 8 KiB` control action).
pub const VAULT_OPEN_WRITE_STREAM_ACTION: &str = "secrets.vault.open_write_stream";
/// Stream ID declared in [`DESCRIPTOR`] for snapshot-isolated encrypted vault reads.
pub const VAULT_READ_STREAM_ID: &str = "secrets.vault.read_stream";
/// Stream ID declared in [`DESCRIPTOR`] for staged-file encrypted vault writes.
pub const VAULT_WRITE_STREAM_ID: &str = "secrets.vault.write_stream";

/// Static action table exposed by the Secrets plugin descriptor.
const ACTIONS: &[ActionDef] = &[
    ActionDef {
        id: ROLE_STATUS_ACTION,
        summary: "Read Secrets node storage role status",
        instructions: &["Check whether the Secrets storage role is enabled on this node."],
        input: SchemaRef("Empty"),
        output: SchemaRef("SecretsRoleStatus"),
        permission: Permission::One("secrets.read"),
        effect: Effect::Read,
        target: Target::Node,
        dry_run: DryRun::Unsupported,
        opens: None,
        api_scope: Some("secrets:read"),
        fresh_passkey: false,
    },
    ActionDef {
        id: VAULT_HEAD_ACTION,
        summary: "Read encrypted vault generation metadata",
        instructions: &["Fetch opaque vault generation and ciphertext digest with a read grant."],
        input: SchemaRef("SecretsVaultReadRequest"),
        output: SchemaRef("SecretsVaultHead"),
        permission: Permission::One("secrets.read"),
        effect: Effect::Read,
        target: Target::Node,
        dry_run: DryRun::Unsupported,
        opens: None,
        api_scope: Some("secrets:read"),
        fresh_passkey: false,
    },
    ActionDef {
        id: VAULT_GET_CHUNK_ACTION,
        summary: "Download one bounded chunk of an encrypted vault envelope",
        instructions: &[
            "Download a <=4 KiB chunk of the encrypted vault envelope with a read grant.",
        ],
        input: SchemaRef("SecretsVaultGetChunkRequest"),
        output: SchemaRef("SecretsVaultGetChunkResponse"),
        permission: Permission::One("secrets.read"),
        effect: Effect::Read,
        target: Target::Node,
        dry_run: DryRun::Unsupported,
        opens: None,
        api_scope: Some("secrets:read"),
        fresh_passkey: false,
    },
    ActionDef {
        id: VAULT_PUT_CHUNK_ACTION,
        summary: "Upload one bounded chunk of a conditional encrypted vault write",
        instructions: &[
            "Stage <=4 KiB chunks and atomically commit the envelope on the final chunk.",
        ],
        input: SchemaRef("SecretsVaultPutChunkRequest"),
        output: SchemaRef("SecretsVaultPutChunkResponse"),
        permission: Permission::One("secrets.write"),
        effect: Effect::Write,
        target: Target::Node,
        dry_run: DryRun::Unsupported,
        opens: None,
        api_scope: Some("secrets:write"),
        fresh_passkey: false,
    },
    ActionDef {
        id: VAULT_OPEN_READ_STREAM_ACTION,
        summary: "Open a snapshot-isolated 64 KiB binary read stream for a vault",
        instructions: &[
            "Authorize a read grant and stream the committed encrypted envelope in 64 KiB frames.",
        ],
        input: SchemaRef("SecretsVaultReadRequest"),
        output: SchemaRef("SecretsVaultReadStreamHeader"),
        permission: Permission::One("secrets.read"),
        effect: Effect::Read,
        target: Target::Node,
        dry_run: DryRun::Unsupported,
        opens: Some(VAULT_READ_STREAM_ID),
        api_scope: Some("secrets:read"),
        fresh_passkey: false,
    },
    ActionDef {
        id: VAULT_OPEN_WRITE_STREAM_ACTION,
        summary: "Open a staged-file 64 KiB binary write stream for a conditional vault write",
        instructions: &[
            "Authorize a write grant and stream up to 64 KiB frames into a private staging file.",
        ],
        input: SchemaRef("SecretsVaultOpenWriteStreamRequest"),
        output: SchemaRef("SecretsVaultOpenWriteStreamResponse"),
        permission: Permission::One("secrets.write"),
        effect: Effect::Write,
        target: Target::Node,
        dry_run: DryRun::Unsupported,
        opens: Some(VAULT_WRITE_STREAM_ID),
        api_scope: Some("secrets:write"),
        fresh_passkey: false,
    },
];

/// Plugin streams declared for bulk 64 KiB binary encrypted vault transfers.
///
/// Uses [`StreamDef::json`] to declare the control/header schemas independently
/// of the `native-streams` feature gate; bulk frame payloads use 4-byte
/// length-prefixed raw binary framing (`stream::write_stream_frame` /
/// `read_stream_frame`) and will bind a `WireStreamDef` binary lane when wired
/// to the node transport.
const STREAMS: &[StreamDef] = &[
    StreamDef::json(
        VAULT_READ_STREAM_ID,
        SchemaRef("SecretsVaultReadStreamFrame"),
        false,
    ),
    StreamDef::json(
        VAULT_WRITE_STREAM_ID,
        SchemaRef("SecretsVaultWriteStreamFrame"),
        false,
    ),
];

/// Explicit Secrets node role: off by default everywhere (`default_enabled: false`).
const ROLES: &[RoleDef] = &[RoleDef {
    id: ID,
    requires: &[],
    default_enabled: false,
}];

/// Static plugin descriptor compiled into the plugin registry.
pub const DESCRIPTOR: PluginDescriptor = PluginDescriptor {
    id: ID,
    api: API_VERSION,
    actions: ACTIONS,
    topics: &[],
    settings: Some(SchemaRef(
        r#"{"type":"object","properties":{"enabled":{"type":"boolean","default":false}},"additionalProperties":false}"#,
    )),
    events: &[],
    streams: STREAMS,
    defaults: &[SettingDefault {
        id: "enabled",
        value: DefaultValue::Bool(false),
    }],
    dependencies: &[Dependency::ExistingServer],
    can_enable_components: &[],
    roles: ROLES,
    max_frame_len: MAX_ACTION_BYTES,
    unavailable: br#"{"error":"Secrets storage role is not enabled on this node."}"#,
    unavailable_event:
        br#"{"type":"error","error":"Secrets storage role is not enabled on this node."}"#,
};

/// Builds the CLI plugin definition for `infraternal secrets ...` commands.
#[must_use]
pub fn cli_plugin() -> PluginDefinition {
    PluginDefinition::new(
        ID,
        "Manage explicit Secrets node storage and encrypted vaults.",
        // No CLI handler reads the storage role yet. Listing it made `secrets status` answer
        // "has no handler in this build" (#794). Like any placeholder (D299 C5), it is only
        // compiled in with the `placeholders` feature, so default builds neither list nor
        // accept it until it works.
        infraternal_plugin_api::placeholders(|| {
            [ActionDefinition::new(
                ["secrets", "status"],
                "Show Secrets storage role status on this node.",
                "Reports whether this node has the explicit Secrets storage role enabled.",
                ["Run on a node to inspect whether Secrets storage is enabled."],
                JsonSchema::empty_object(),
                JsonSchema::command_result(),
                ActionContract::new(
                    ActionTarget::Global,
                    ActionEffect::Read,
                    "secrets.read",
                    CliDryRun::Unsupported,
                ),
            )
            .not_available_yet()]
        }),
    )
}

/// Deserialised input for `secrets.vault.head`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadRequest {
    grant: TransferGrant,
    vault_id: VaultId,
}

/// Request payload for `secrets.vault.get_chunk`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetChunkRequest {
    /// Short-lived read transfer grant.
    pub grant: TransferGrant,
    /// Opaque vault ID to read.
    pub vault_id: VaultId,
    /// Byte offset into the serialized [`VaultEnvelope`] JSON.
    pub offset: usize,
    /// Maximum raw bytes requested (must be `1..=MAX_VAULT_CHUNK_BYTES`).
    pub max_bytes: usize,
}

/// Response payload for `secrets.vault.get_chunk`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetChunkResponse {
    /// Opaque vault ID.
    pub vault_id: VaultId,
    /// Committed generation of the envelope being read.
    pub generation: u64,
    /// Total serialized envelope length in bytes.
    pub total_bytes: usize,
    /// Starting byte offset of `data_b64`.
    pub offset: usize,
    /// Canonical unpadded base64url encoding of the raw chunk bytes.
    pub data_b64: String,
    /// `true` when `offset + chunk.len() == total_bytes`.
    pub done: bool,
}

/// Request payload for `secrets.vault.put_chunk`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutChunkRequest {
    /// Short-lived conditional write transfer grant.
    pub grant: TransferGrant,
    /// Opaque vault ID being written.
    pub vault_id: VaultId,
    /// Expected current generation on the node (`0` for initial creation).
    pub expected_generation: u64,
    /// Request ID matching the grant and inner envelope.
    pub request_id: String,
    /// Exact total serialized envelope length in bytes.
    pub total_bytes: usize,
    /// Starting byte offset of this chunk (must arrive sequentially starting at `0`).
    pub offset: usize,
    /// Canonical unpadded base64url encoding of the raw chunk bytes.
    pub data_b64: String,
}

/// Response payload for `secrets.vault.put_chunk`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutChunkResponse {
    /// Opaque vault ID.
    pub vault_id: VaultId,
    /// Cumulative bytes staged so far for `(vault_id, request_id)`.
    pub received_bytes: usize,
    /// `true` once the final chunk passed validation and committed atomically.
    pub committed: bool,
    /// Present when `committed` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<WriteReceipt>,
}

/// Request payload for `secrets.vault.open_read_stream` (strictly `<= MAX_ACTION_BYTES`).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenReadStreamRequest {
    /// Short-lived read transfer grant.
    pub grant: TransferGrant,
    /// Opaque vault ID to stream.
    pub vault_id: VaultId,
}

/// Request payload for `secrets.vault.open_write_stream` (strictly `<= MAX_ACTION_BYTES`).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenWriteStreamRequest {
    /// Short-lived conditional write transfer grant.
    pub grant: TransferGrant,
    /// Opaque vault ID to write.
    pub vault_id: VaultId,
    /// Expected current generation on the node (`0` for initial creation).
    pub expected_generation: u64,
    /// Request ID matching the grant and inner envelope.
    pub request_id: String,
    /// Exact total serialized envelope length in bytes to be streamed.
    pub total_bytes: usize,
}

/// Control reply for `secrets.vault.open_write_stream`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenWriteStreamResponse {
    /// Opaque vault ID.
    pub vault_id: VaultId,
    /// Declared total bytes accepted for streaming.
    pub total_bytes: usize,
    /// Maximum raw payload bytes per binary stream frame (64 KiB).
    pub max_frame_bytes: usize,
}

/// Non-secret status payload returned by `secrets.role.status`.
#[derive(Serialize)]
struct RoleStatusOutput {
    node_id: String,
    role_enabled: bool,
    vault_count: usize,
}

/// In-memory buffer for one sequential chunked envelope upload.
pub(crate) struct StagedUpload {
    actor_id: String,
    expected_generation: u64,
    total_bytes: usize,
    expires_at: i64,
    deadline_at: i64,
    last_progress_bytes: usize,
    bytes: Vec<u8>,
}

/// Bounded, expiring table of in-flight chunked uploads keyed by `(actor_id, vault_id, request_id)`.
///
/// One table exists per node, inside its [`StagingRegistry`].
#[derive(Default)]
pub(crate) struct StagedTable {
    entries: HashMap<(String, String, String), StagedUpload>,
    total_bytes: usize,
}

impl StagedTable {
    /// Evicts any staged upload whose inactivity timer or hard deadline has passed.
    pub(crate) fn sweep_expired(&mut self, now: i64) {
        self.entries
            .retain(|_, entry| now <= entry.expires_at && now <= entry.deadline_at);
        self.total_bytes = self.entries.values().map(|e| e.bytes.len()).sum();
    }

    /// Removes one staged upload and updates `total_bytes`.
    fn remove(&mut self, key: &(String, String, String)) -> Option<StagedUpload> {
        let removed = self.entries.remove(key)?;
        self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len());
        Some(removed)
    }

    /// Drops all staged uploads and resets buffered byte count to zero.
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }

    /// Returns the bytes buffered across all uploads.
    pub(crate) const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Returns `(upload_count, buffered_bytes)` currently held by `actor_id`.
    pub(crate) fn actor_usage(&self, actor_id: &str) -> (usize, usize) {
        self.entries
            .values()
            .filter(|entry| entry.actor_id == actor_id)
            .fold((0usize, 0usize), |(cnt, bytes), entry| {
                (cnt + 1, bytes.saturating_add(entry.bytes.len()))
            })
    }
}

/// Agent-side Secrets plugin wrapping a [`SecretsNodeStore`] with bounded chunked transfer.
///
/// Staged bytes live in the store, so every handle on one node shares them.
#[derive(Clone)]
pub struct SecretsAgentPlugin {
    store: SecretsNodeStore,
}

impl SecretsAgentPlugin {
    /// Creates an agent plugin backed by `store`.
    #[must_use]
    pub const fn new(store: SecretsNodeStore) -> Self {
        Self { store }
    }

    /// Borrows the underlying ciphertext-only [`SecretsNodeStore`].
    #[must_use]
    pub const fn store(&self) -> &SecretsNodeStore {
        &self.store
    }

    /// Evicts expired staged uploads and stalled streams at `now` (Unix seconds).
    pub fn sweep_staged(&self, now: i64) {
        self.store.sweep_expired_transfers(now);
    }

    /// Returns the total bytes currently buffered across all in-flight chunked uploads.
    #[must_use]
    pub fn staged_bytes(&self) -> usize {
        self.store
            .staging()
            .lock()
            .map_or(0, |staging| staging.chunks.total_bytes())
    }

    /// Sweeps expired entries at `now` and returns the remaining buffered staged bytes.
    #[must_use]
    pub fn staged_bytes_at(&self, now: i64) -> usize {
        self.sweep_staged(now);
        self.staged_bytes()
    }

    /// Returns the total buffered bytes accounted against the global cap across in-flight uploads.
    ///
    /// Quota is charged as data actually arrives so a 1-byte chunk with a large
    /// declared `total_bytes` cannot block other actors from uploading.
    #[must_use]
    pub fn staged_reserved_bytes(&self) -> usize {
        self.staged_bytes()
    }

    /// Returns the count of in-flight chunked uploads currently staged.
    #[must_use]
    pub fn staged_count(&self) -> usize {
        self.store
            .staging()
            .lock()
            .map_or(0, |staging| staging.chunks.entries.len())
    }

    /// Opens a snapshot-isolated [`VaultReadStream`] from a control action input (`<= MAX_ACTION_BYTES`).
    ///
    /// # Errors
    /// Returns [`PluginError`] if the input exceeds [`MAX_ACTION_BYTES`], the role
    /// is disabled, or grant/storage verification fails.
    pub fn open_read_stream(
        &self,
        input: &[u8],
        now: i64,
    ) -> Result<(VaultReadStream, Vec<u8>), PluginError> {
        if input.len() > MAX_ACTION_BYTES {
            return Err(PluginError::MessageTooLarge);
        }
        if !self.store.is_role_enabled() {
            return Err(PluginError::Rejected);
        }
        let req: OpenReadStreamRequest =
            serde_json::from_slice(input).map_err(|_| PluginError::Rejected)?;
        let stream = VaultReadStream::open(&self.store, &req.grant, &req.vault_id, now)
            .map_err(map_storage_error)?;
        let header_json = serde_json::to_vec(stream.header()).map_err(|_| PluginError::Rejected)?;
        if header_json.len() > MAX_ACTION_BYTES {
            return Err(PluginError::MessageTooLarge);
        }
        Ok((stream, header_json))
    }

    /// Opens a staged-file [`VaultWriteStream`] from a control action input (`<= MAX_ACTION_BYTES`).
    ///
    /// # Errors
    /// Returns [`PluginError`] if the input exceeds [`MAX_ACTION_BYTES`], the role
    /// is disabled, or grant/staging-limit verification fails.
    pub fn open_write_stream(
        &self,
        input: &[u8],
        now: i64,
    ) -> Result<(VaultWriteStream, Vec<u8>), PluginError> {
        if input.len() > MAX_ACTION_BYTES {
            return Err(PluginError::MessageTooLarge);
        }
        if !self.store.is_role_enabled() {
            return Err(PluginError::Rejected);
        }
        let req: OpenWriteStreamRequest =
            serde_json::from_slice(input).map_err(|_| PluginError::Rejected)?;
        let stream = VaultWriteStream::open(
            &self.store,
            &req.grant,
            &req.vault_id,
            req.expected_generation,
            &req.request_id,
            req.total_bytes,
            now,
        )
        .map_err(map_storage_error)?;
        let resp = OpenWriteStreamResponse {
            vault_id: req.vault_id,
            total_bytes: req.total_bytes,
            max_frame_bytes: crate::stream::STREAM_FRAME_BYTES,
        };
        let resp_json = serde_json::to_vec(&resp).map_err(|_| PluginError::Rejected)?;
        if resp_json.len() > MAX_ACTION_BYTES {
            return Err(PluginError::MessageTooLarge);
        }
        Ok((stream, resp_json))
    }

    /// Invokes one plugin action using an explicit Unix timestamp `now` (for deterministic tests).
    ///
    /// # Errors
    /// Returns [`PluginError`] if the action is unknown, oversized, or rejected.
    pub fn call_at(
        &mut self,
        action_id: &str,
        input: &[u8],
        now: i64,
    ) -> Result<Vec<u8>, PluginError> {
        if input.len() > MAX_ACTION_BYTES {
            return Err(PluginError::MessageTooLarge);
        }
        match action_id {
            ROLE_STATUS_ACTION => {
                self.sweep_staged(now);
                let count = self
                    .store
                    .vault_count()
                    .map_err(|_| PluginError::Rejected)?;
                serde_json::to_vec(&RoleStatusOutput {
                    node_id: self.store.node_id().to_owned(),
                    role_enabled: self.store.is_role_enabled(),
                    vault_count: count,
                })
                .map_err(|_| PluginError::Rejected)
            }
            VAULT_HEAD_ACTION => {
                if !self.store.is_role_enabled() {
                    return Err(PluginError::Rejected);
                }
                let req: ReadRequest =
                    serde_json::from_slice(input).map_err(|_| PluginError::Rejected)?;
                let head = self
                    .store
                    .head(&req.grant, &req.vault_id, now)
                    .map_err(map_storage_error)?;
                serde_json::to_vec(&head).map_err(|_| PluginError::Rejected)
            }
            VAULT_GET_CHUNK_ACTION => {
                if !self.store.is_role_enabled() {
                    return Err(PluginError::Rejected);
                }
                self.handle_get_chunk(input, now)
            }
            VAULT_PUT_CHUNK_ACTION => {
                if !self.store.is_role_enabled() {
                    return Err(PluginError::Rejected);
                }
                self.handle_put_chunk(input, now)
            }
            VAULT_OPEN_READ_STREAM_ACTION => {
                let (_stream, header_json) = self.open_read_stream(input, now)?;
                Ok(header_json)
            }
            VAULT_OPEN_WRITE_STREAM_ACTION => {
                let (_stream, resp_json) = self.open_write_stream(input, now)?;
                Ok(resp_json)
            }
            _ => Err(PluginError::UnknownAction),
        }
    }

    /// Handles one `secrets.vault.get_chunk` action in O(1) I/O strictly within [`MAX_ACTION_BYTES`].
    fn handle_get_chunk(&self, input: &[u8], now: i64) -> Result<Vec<u8>, PluginError> {
        let req: GetChunkRequest =
            serde_json::from_slice(input).map_err(|_| PluginError::Rejected)?;
        if req.max_bytes == 0 || req.max_bytes > MAX_VAULT_CHUNK_BYTES {
            return Err(PluginError::Rejected);
        }
        let slice = self
            .store
            .get_chunk_slice(&req.grant, &req.vault_id, req.offset, req.max_bytes, now)
            .map_err(map_storage_error)?;
        let resp = GetChunkResponse {
            vault_id: slice.vault_id,
            generation: slice.generation,
            total_bytes: slice.total_bytes,
            offset: slice.offset,
            data_b64: B64.encode(&slice.bytes),
            done: slice.done,
        };
        let encoded = serde_json::to_vec(&resp).map_err(|_| PluginError::Rejected)?;
        if encoded.len() > MAX_ACTION_BYTES {
            return Err(PluginError::MessageTooLarge);
        }
        Ok(encoded)
    }

    /// Handles one `secrets.vault.put_chunk` action strictly within [`MAX_ACTION_BYTES`].
    fn handle_put_chunk(&mut self, input: &[u8], now: i64) -> Result<Vec<u8>, PluginError> {
        let req: PutChunkRequest =
            serde_json::from_slice(input).map_err(|_| PluginError::Rejected)?;
        if req.total_bytes == 0 || req.total_bytes > MAX_SERIALIZED_ENVELOPE_BYTES {
            return Err(PluginError::Rejected);
        }
        let chunk = B64
            .decode(&req.data_b64)
            .map_err(|_| PluginError::Rejected)?;
        if chunk.is_empty()
            || chunk.len() > MAX_VAULT_CHUNK_BYTES
            || B64.encode(&chunk) != req.data_b64
        {
            return Err(PluginError::Rejected);
        }
        if req.offset.saturating_add(chunk.len()) > req.total_bytes {
            return Err(PluginError::Rejected);
        }

        // Verify role and grant before buffering any chunk bytes.
        if !self.store.is_role_enabled() {
            return Err(PluginError::Rejected);
        }
        self.store
            .verify_write_grant(
                &req.grant,
                &req.vault_id,
                req.expected_generation,
                &req.request_id,
                now,
            )
            .map_err(map_storage_error)?;

        let key = (
            req.grant.actor_id.clone(),
            req.vault_id.as_str().to_owned(),
            req.request_id.clone(),
        );
        let initial_deadline = req
            .grant
            .expires_at
            .min(now.saturating_add(MAX_STAGED_UPLOAD_LIFETIME_SECS));
        let initial_expiry = initial_deadline.min(now.saturating_add(STAGED_UPLOAD_IDLE_SECS));

        let (received_bytes, finished_bytes) = {
            // One lock covers the budget check and the append, shared with write streams.
            let mut staging = self
                .store
                .staging()
                .lock()
                .map_err(|_| PluginError::Rejected)?;
            if !self.store.is_role_enabled() {
                return Err(PluginError::Rejected);
            }
            staging.sweep_expired(now);

            if req.offset == 0 {
                let _ = staging.chunks.remove(&key);
                let (actor_uploads, _) = staging.chunks.actor_usage(&req.grant.actor_id);
                if staging.chunks.entries.len() >= MAX_STAGED_UPLOADS
                    || actor_uploads >= MAX_STAGED_UPLOADS_PER_ACTOR
                    || !staging.fits(&req.grant.actor_id, chunk.len())
                {
                    return Err(PluginError::Rejected);
                }
                staging.chunks.entries.insert(
                    key.clone(),
                    StagedUpload {
                        actor_id: req.grant.actor_id.clone(),
                        expected_generation: req.expected_generation,
                        total_bytes: req.total_bytes,
                        expires_at: initial_expiry,
                        deadline_at: initial_deadline,
                        last_progress_bytes: 0,
                        bytes: Vec::with_capacity(req.total_bytes.min(MAX_VAULT_CHUNK_BYTES * 4)),
                    },
                );
            }

            if !staging.fits(&req.grant.actor_id, chunk.len()) {
                let _ = staging.chunks.remove(&key);
                return Err(PluginError::Rejected);
            }

            let table = &mut staging.chunks;
            let Some(entry) = table.entries.get_mut(&key) else {
                return Err(PluginError::Rejected);
            };
            if entry.actor_id != req.grant.actor_id
                || entry.expected_generation != req.expected_generation
                || entry.total_bytes != req.total_bytes
                || entry.bytes.len() != req.offset
            {
                let _ = table.remove(&key);
                return Err(PluginError::Rejected);
            }
            entry.bytes.extend_from_slice(&chunk);
            let received = entry.bytes.len();
            let complete = received == entry.total_bytes;
            // Only refresh the idle timer after real progress (>= 1 full 4 KiB chunk) or completion,
            // and never past the hard upload deadline.
            if complete
                || received.saturating_sub(entry.last_progress_bytes) >= MAX_VAULT_CHUNK_BYTES
            {
                entry.last_progress_bytes = received;
                entry.expires_at = entry
                    .deadline_at
                    .min(now.saturating_add(STAGED_UPLOAD_IDLE_SECS));
            }
            table.total_bytes = table.total_bytes.saturating_add(chunk.len());

            let finished = if complete {
                table.remove(&key).map(|upload| upload.bytes)
            } else {
                None
            };
            (received, finished)
        };

        let resp = if let Some(finished) = finished_bytes {
            let envelope: VaultEnvelope =
                serde_json::from_slice(&finished).map_err(|_| PluginError::Rejected)?;
            if envelope.vault_id != req.vault_id || envelope.request_id != req.request_id {
                return Err(PluginError::Rejected);
            }
            let receipt = self
                .store
                .put_conditional(&req.grant, req.expected_generation, &envelope, now)
                .map_err(map_storage_error)?;
            PutChunkResponse {
                vault_id: req.vault_id,
                received_bytes,
                committed: true,
                receipt: Some(receipt),
            }
        } else {
            PutChunkResponse {
                vault_id: req.vault_id,
                received_bytes,
                committed: false,
                receipt: None,
            }
        };

        let encoded = serde_json::to_vec(&resp).map_err(|_| PluginError::Rejected)?;
        if encoded.len() > MAX_ACTION_BYTES {
            return Err(PluginError::MessageTooLarge);
        }
        Ok(encoded)
    }
}

/// Uploads a full [`VaultEnvelope`] through `plugin` using `secrets.vault.put_chunk`,
/// verifying every request and reply stays within [`MAX_ACTION_BYTES`].
///
/// Returns `(receipt, chunks_sent, max_request_bytes, max_response_bytes)`.
///
/// # Errors
/// Returns [`PluginError`] if serialization, chunk framing, or commit fails.
pub fn chunked_put_via_plugin(
    plugin: &mut SecretsAgentPlugin,
    grant: &TransferGrant,
    expected_generation: u64,
    envelope: &VaultEnvelope,
) -> Result<(WriteReceipt, usize, usize, usize), PluginError> {
    let raw = serde_json::to_vec(envelope).map_err(|_| PluginError::Rejected)?;
    let mut offset = 0usize;
    let mut chunks = 0usize;
    let mut max_req = 0usize;
    let mut max_resp = 0usize;

    while offset < raw.len() {
        let end = offset.saturating_add(MAX_VAULT_CHUNK_BYTES).min(raw.len());
        let req = PutChunkRequest {
            grant: grant.clone(),
            vault_id: envelope.vault_id.clone(),
            expected_generation,
            request_id: envelope.request_id.clone(),
            total_bytes: raw.len(),
            offset,
            data_b64: B64.encode(&raw[offset..end]),
        };
        let req_bytes = serde_json::to_vec(&req).map_err(|_| PluginError::Rejected)?;
        if req_bytes.len() > MAX_ACTION_BYTES {
            return Err(PluginError::MessageTooLarge);
        }
        max_req = max_req.max(req_bytes.len());
        let resp_bytes = plugin.call(VAULT_PUT_CHUNK_ACTION, &req_bytes)?;
        if resp_bytes.len() > MAX_ACTION_BYTES {
            return Err(PluginError::MessageTooLarge);
        }
        max_resp = max_resp.max(resp_bytes.len());
        let resp: PutChunkResponse =
            serde_json::from_slice(&resp_bytes).map_err(|_| PluginError::Rejected)?;
        chunks += 1;
        offset = end;
        if resp.committed {
            let receipt = resp.receipt.ok_or(PluginError::Rejected)?;
            return Ok((receipt, chunks, max_req, max_resp));
        }
    }
    Err(PluginError::Rejected)
}

/// Validates one [`GetChunkResponse`] frame against expected client download state.
///
/// Prevents infinite loops on empty non-final chunks, unbounded memory growth on
/// oversized `total_bytes`, and cross-vault or cross-offset frame substitution.
///
/// # Errors
/// Returns [`PluginError::Rejected`] if any invariant fails.
pub fn validate_get_chunk_response(
    vault_id: &VaultId,
    expected_offset: usize,
    expected_generation: Option<u64>,
    expected_total_bytes: Option<usize>,
    resp: &GetChunkResponse,
) -> Result<Vec<u8>, PluginError> {
    if resp.vault_id != *vault_id
        || resp.offset != expected_offset
        || resp.total_bytes == 0
        || resp.total_bytes > MAX_SERIALIZED_ENVELOPE_BYTES
    {
        return Err(PluginError::Rejected);
    }
    if expected_generation.is_some_and(|g| g != resp.generation)
        || expected_total_bytes.is_some_and(|t| t != resp.total_bytes)
    {
        return Err(PluginError::Rejected);
    }
    let chunk = B64
        .decode(&resp.data_b64)
        .map_err(|_| PluginError::Rejected)?;
    if chunk.len() > MAX_VAULT_CHUNK_BYTES || B64.encode(&chunk) != resp.data_b64 {
        return Err(PluginError::Rejected);
    }
    if !resp.done && chunk.is_empty() {
        return Err(PluginError::Rejected);
    }
    let next_len = expected_offset.saturating_add(chunk.len());
    if next_len > resp.total_bytes || (resp.done && next_len != resp.total_bytes) {
        return Err(PluginError::Rejected);
    }
    Ok(chunk)
}

/// Downloads a full [`VaultEnvelope`] through `plugin` using `secrets.vault.get_chunk`,
/// verifying every request and reply stays within [`MAX_ACTION_BYTES`].
///
/// Returns `(envelope, chunks_read, max_request_bytes, max_response_bytes)`.
///
/// # Errors
/// Returns [`PluginError`] if any chunk request fails or the reassembled JSON is invalid.
pub fn chunked_get_via_plugin(
    plugin: &mut SecretsAgentPlugin,
    grant: &TransferGrant,
    vault_id: &VaultId,
) -> Result<(VaultEnvelope, usize, usize, usize), PluginError> {
    let mut raw = Vec::new();
    let mut offset = 0usize;
    let mut chunks = 0usize;
    let mut max_req = 0usize;
    let mut max_resp = 0usize;
    let mut expected_generation: Option<u64> = None;
    let mut expected_total_bytes: Option<usize> = None;

    loop {
        let req = GetChunkRequest {
            grant: grant.clone(),
            vault_id: vault_id.clone(),
            offset,
            max_bytes: MAX_VAULT_CHUNK_BYTES,
        };
        let req_bytes = serde_json::to_vec(&req).map_err(|_| PluginError::Rejected)?;
        if req_bytes.len() > MAX_ACTION_BYTES {
            return Err(PluginError::MessageTooLarge);
        }
        max_req = max_req.max(req_bytes.len());
        let resp_bytes = plugin.call(VAULT_GET_CHUNK_ACTION, &req_bytes)?;
        if resp_bytes.len() > MAX_ACTION_BYTES {
            return Err(PluginError::MessageTooLarge);
        }
        max_resp = max_resp.max(resp_bytes.len());
        let resp: GetChunkResponse =
            serde_json::from_slice(&resp_bytes).map_err(|_| PluginError::Rejected)?;
        let chunk = validate_get_chunk_response(
            vault_id,
            offset,
            expected_generation,
            expected_total_bytes,
            &resp,
        )?;
        expected_generation = Some(resp.generation);
        expected_total_bytes = Some(resp.total_bytes);
        raw.extend_from_slice(&chunk);
        offset = raw.len();
        chunks += 1;
        if resp.done {
            break;
        }
    }
    let envelope = decode_verified_chunked_envelope(&raw, expected_generation)?;
    Ok((envelope, chunks, max_req, max_resp))
}

/// Decodes reassembled chunk bytes into a [`VaultEnvelope`] and verifies its JSON
/// `generation` matches the generation advertised in the chunk response headers.
///
/// # Errors
/// Returns [`PluginError::Rejected`] if `raw` is not valid envelope JSON or its
/// `generation` does not match `expected_generation`.
pub fn decode_verified_chunked_envelope(
    raw: &[u8],
    expected_generation: Option<u64>,
) -> Result<VaultEnvelope, PluginError> {
    let envelope: VaultEnvelope = serde_json::from_slice(raw).map_err(|_| PluginError::Rejected)?;
    if expected_generation != Some(envelope.generation) {
        return Err(PluginError::Rejected);
    }
    Ok(envelope)
}

impl AgentPlugin for SecretsAgentPlugin {
    fn descriptor(&self) -> &'static PluginDescriptor {
        &DESCRIPTOR
    }

    fn has_cli(&self) -> bool {
        true
    }

    fn present(
        &self,
        action_id: &str,
        output: &[u8],
        _width: usize,
    ) -> Result<Presented, PluginError> {
        let value: Value = serde_json::from_slice(output).map_err(|_| PluginError::Rejected)?;
        match action_id {
            ROLE_STATUS_ACTION => {
                let enabled = value
                    .get("role_enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let count = value
                    .get("vault_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let label = if enabled {
                    format!("Secrets storage: on ({count} encrypted vaults)")
                } else {
                    "Secrets storage: off".to_owned()
                };
                Ok(Presented {
                    tone: if enabled { Tone::Good } else { Tone::Idle },
                    message: label,
                    body: String::new(),
                    next: Vec::new(),
                    data: value,
                })
            }
            VAULT_HEAD_ACTION
            | VAULT_GET_CHUNK_ACTION
            | VAULT_PUT_CHUNK_ACTION
            | VAULT_OPEN_READ_STREAM_ACTION
            | VAULT_OPEN_WRITE_STREAM_ACTION => Ok(Presented {
                tone: Tone::Good,
                message: "Secrets transfer completed.".to_owned(),
                body: String::new(),
                next: Vec::new(),
                data: value,
            }),
            _ => Err(PluginError::UnknownAction),
        }
    }

    fn call(&mut self, action_id: &str, input: &[u8]) -> Result<Vec<u8>, PluginError> {
        let now = unix_now_secs()?;
        self.call_at(action_id, input, now)
    }
}

impl ComponentPlugin for SecretsAgentPlugin {
    fn descriptor(&self) -> &'static PluginDescriptor {
        &DESCRIPTOR
    }

    fn status(&self) -> PluginStatus {
        if let Ok(now) = unix_now_secs() {
            self.sweep_staged(now);
        }
        let active_work = self.staged_count();
        PluginStatus {
            state: if self.store.is_role_enabled() {
                PluginState::On
            } else {
                PluginState::Off
            },
            active_work,
        }
    }

    fn set_enabled(&self, enabled: bool) -> PluginOperation<'_, ()> {
        Box::pin(async move {
            self.store.set_role_enabled(enabled);
            Ok(())
        })
    }
}

/// Translates a [`StorageError`] into a public [`PluginError`] without leaking internal details.
fn map_storage_error(err: StorageError) -> PluginError {
    drop(err);
    PluginError::Rejected
}

/// Returns the current wall-clock Unix timestamp in seconds, failing closed on pre-1970 clocks.
fn unix_now_secs() -> Result<i64, PluginError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| PluginError::Rejected)?
        .as_secs();
    i64::try_from(secs).map_err(|_| PluginError::Rejected)
}

/// Serialises a minimal non-secret status object for diagnostics.
#[must_use]
pub fn status_json(store: &SecretsNodeStore) -> Value {
    json!({
        "node_id": store.node_id(),
        "role_enabled": store.is_role_enabled(),
    })
}
