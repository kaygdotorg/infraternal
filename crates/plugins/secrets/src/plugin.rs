//! Static Secrets plugin descriptor, node-role agent implementation, and CLI action metadata (#609).
//!
//! Declares the `secrets` node role with `default_enabled: false` so no node
//! stores vaults unless its role source grants the role: the U5 signed role
//! tag, never the server (D491, [`crate::role_source`]). Control
//! actions (`secrets.vault.open_read_stream`, `secrets.vault.open_write_stream`)
//! and fallback 4 KiB chunk actions (`secrets.vault.get_chunk`,
//! `secrets.vault.put_chunk`) stay strictly below
//! `infraternal_plugin_api::MAX_ACTION_BYTES` (8 KiB) without raising any global
//! registry limit; bulk envelope bytes flow over 64 KiB binary streams declared
//! in [`PluginDescriptor::streams`].

use crate::{
    auth::TransferGrant,
    envelope::{MAX_VAULT_CIPHERTEXT_BYTES, VaultEnvelope, VaultId},
    node_state::NodeFiles,
    owner::{
        NodeKeyOwner, OWNER_ACTOR_ID, OWNER_GET_CHUNK, OWNER_HEAD, OWNER_LIST, OWNER_PUT_CHUNK,
        OwnerAuthority, VAULT_OWNER_GET_CHUNK_ACTION, VAULT_OWNER_HEAD_ACTION,
        VAULT_OWNER_LIST_ACTION, VAULT_OWNER_PUT_CHUNK_ACTION,
    },
    role_source::{NoSignedRoles, RoleSource},
    store::{ProvenWrite, SecretsNodeStore, StorageError, WriteReceipt},
    stream::{VaultReadStream, VaultWriteStream},
    write_proof::{ChainCheck, WritePublicKey},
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
    path::Path,
    sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError},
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
///
/// Owner uploads do not use this: every owner call carries the one actor
/// [`OWNER_ACTOR_ID`], so a shared pair of slots would let any caller on the
/// link hold both and stall every device of the account (#830, review P3-3).
/// They get one slot per vault, bounded by [`MAX_STAGED_OWNER_UPLOADS`].
pub const MAX_STAGED_UPLOADS_PER_ACTOR: usize = 2;

/// Most owner uploads staged at once, each for a different vault (#830,
/// review P3-3). Half of [`MAX_STAGED_UPLOADS`], so callers with their own
/// grants always keep the other half. A placeholder pending kayg's call, like
/// the per-host vault and byte caps in `store.rs`.
pub const MAX_STAGED_OWNER_UPLOADS: usize = MAX_STAGED_UPLOADS / 2;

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

/// Host control actions: reached only by the server over the infraternal
/// agent's admitted node link, never through `plugins.sock`
/// (`PluginRegistry::call_public` serves public actions only), the generated
/// CLI or API discovery (#830).
///
/// The four owner actions mint a grant for actor `owner` on the host
/// (section 4a of contracts/secrets.md). Reached locally they would let any
/// process of the agent's user (an AI agent in a terminal included) list and
/// read vaults, create vaults, and fill the owner's staging slots, with no
/// server check or audit.
///
/// No action switches the `secrets` role: a host takes it from its role
/// source ([`crate::role_source`]), the U5 signed role tag, never from the
/// server (D491).
///
/// The server's browser relay (not built yet) must authorise a host-routed
/// Secrets owner call from this list, not from [`DESCRIPTOR`]: the browser
/// names the host and the server forwards the call over its admitted link.
pub const CONTROL_ACTIONS: &[ActionDef] =
    &[OWNER_LIST, OWNER_HEAD, OWNER_GET_CHUNK, OWNER_PUT_CHUNK];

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
    /// The chain of a proven upload (an owner write), `None` for a grant-only one. Once an upload
    /// starts one way it continues that way: a chunk of the other kind drops it.
    proven: Option<ProvenUpload>,
}

/// The state of a proven upload between its chunks (#830, D434): the chain check that chunk 0's
/// proof started, and the key that proof verified against.
struct ProvenUpload {
    /// Checks each later chunk against the link the chunk before it carried.
    chain: ChainCheck,
    /// The key the proof verified against: sent on chunk 0 of a create, else the stored one.
    key: WritePublicKey,
    /// Whether chunk 0 sent the key (a create).
    create: bool,
}

/// What one chunk of a proven write carries beside its bytes (contracts/secrets.md §4a).
pub(crate) struct ChunkProof {
    /// The link of the chunk after this one, or the chain's terminator on the last chunk.
    pub(crate) next_link: [u8; 32],
    /// Chunk 0's proof, digest and (on a create) key; `None` on every later chunk.
    pub(crate) first: Option<FirstChunkProof>,
    /// The vault key wrap; on the final chunk of a create only.
    pub(crate) wrap: Option<String>,
}

/// What only chunk 0 of a proven write carries.
pub(crate) struct FirstChunkProof {
    /// The composite write proof, unpadded base64url.
    pub(crate) proof_b64: String,
    /// The ciphertext digest the proof signs.
    pub(crate) ciphertext_sha256: [u8; 32],
    /// The public write key, on a create only; a later write uses the stored key.
    pub(crate) public_key: Option<WritePublicKey>,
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

    /// Removes every upload `actor_id` has staged for `vault_id`, whatever its
    /// request ID, and updates `total_bytes`.
    fn remove_vault_uploads(&mut self, actor_id: &str, vault_id: &str) {
        let keys: Vec<_> = self
            .entries
            .keys()
            .filter(|(actor, vault, _)| actor == actor_id && vault == vault_id)
            .cloned()
            .collect();
        for key in &keys {
            let _ = self.remove(key);
        }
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
/// A plugin built with [`Self::for_node`] also answers owner calls
/// ([`crate::owner`]). Whether it serves vaults at all comes from its role
/// source ([`Self::with_role_source`]).
#[derive(Clone)]
pub struct SecretsAgentPlugin {
    store: SecretsNodeStore,
    owner: Option<Arc<dyn OwnerAuthority>>,
    role_lock: RoleLock,
    /// Where the role comes from ([`crate::role_source`]); [`NoSignedRoles`]
    /// (off) until U5's signed role tags land.
    role_source: Arc<dyn RoleSource>,
}

impl SecretsAgentPlugin {
    /// Creates an agent plugin backed by `store`, with no owner calls and an
    /// in-memory role (tests and fixtures that sign their own grants).
    #[must_use]
    pub fn new(store: SecretsNodeStore) -> Self {
        Self {
            store,
            owner: None,
            role_lock: RoleLock::default(),
            role_source: Arc::new(NoSignedRoles),
        }
    }

    /// Builds the plugin an infraternal agent hosts, with its files under the
    /// agent state folder `state` (see [`crate::node_state`]).
    ///
    /// Reads or creates the host's authority key, stores vaults under
    /// `<state>/secrets/vaults` and signs owner calls with the host key. The
    /// role starts off whatever is on disk: it comes only from the role
    /// source ([`Self::with_role_source`]), which is [`NoSignedRoles`] until
    /// U5's signed role tags land (D491).
    ///
    /// # Errors
    /// Fails when the key cannot be read or created; the error names no path.
    pub fn for_node(state: &Path) -> std::io::Result<Self> {
        let files = NodeFiles::under(state);
        let authority = files.load_or_create_authority()?;
        let store = SecretsNodeStore::new(
            crate::owner::LOCAL_NODE_ID,
            files.vaults(),
            authority.clone(),
        );
        Ok(Self {
            store,
            owner: Some(Arc::new(NodeKeyOwner::new(authority))),
            role_lock: RoleLock::default(),
            role_source: Arc::new(NoSignedRoles),
        })
    }

    /// Replaces the authority that mints owner grants (the Q6 seam on #830).
    #[must_use]
    pub fn with_owner_authority(mut self, owner: Arc<dyn OwnerAuthority>) -> Self {
        self.owner = Some(owner);
        self
    }

    /// Sets where this host learns whether it holds the `secrets` role, and
    /// applies its answer at once ([`Self::sync_role`]).
    ///
    /// The U5 verifier passes its view of the signed roster here; tests pass
    /// a source they can switch. Without a call the source is
    /// [`NoSignedRoles`] and the role stays off.
    #[must_use]
    pub fn with_role_source(mut self, source: Arc<dyn RoleSource>) -> Self {
        self.role_source = source;
        self.sync_role();
        self
    }

    /// Reads the role source and makes the store's gate match it: on starts
    /// serving vaults, off stops at once (streams close, staged uploads are
    /// dropped, see [`SecretsNodeStore::set_role_enabled`]).
    ///
    /// U5's verifier calls this after it verifies each roster generation.
    /// Reading and applying run under the role lock, so a sync that read an
    /// older answer can never apply it after a newer one ([`RoleLock`]).
    /// Blocks on another sync and, when the role turns on, on the store's
    /// sweep of leftover temp files (one folder read): async callers run it
    /// on the blocking pool.
    pub fn sync_role(&self) {
        let _syncing = self.role_lock.hold();
        let holds = self.role_source.holds_secrets_role();
        self.role_lock.step(RoleStep::SourceRead);
        self.store.set_role_enabled(holds);
    }

    /// The authority that mints owner grants, when owner calls are served.
    pub(crate) fn owner_authority(&self) -> Option<&dyn OwnerAuthority> {
        self.owner.as_deref()
    }

    /// Calls `probe` at each [`RoleStep`] of every role sync on this plugin
    /// and its clones, so a test can hold one sync between its steps and
    /// watch what another does meanwhile.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_role_probe(mut self, probe: Arc<dyn Fn(RoleStep) + Send + Sync>) -> Self {
        self.role_lock.probe = Some(probe);
        self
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
        if let Some(result) = self.owner_call(action_id, input, now) {
            return result;
        }
        match action_id {
            ROLE_STATUS_ACTION => self.role_status(now),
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
                let req = serde_json::from_slice(input).map_err(|_| PluginError::Rejected)?;
                self.get_chunk(&req, now)
            }
            VAULT_PUT_CHUNK_ACTION => {
                if !self.store.is_role_enabled() {
                    return Err(PluginError::Rejected);
                }
                let req = serde_json::from_slice(input).map_err(|_| PluginError::Rejected)?;
                self.put_chunk(req, None, now)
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

    /// Answers `secrets.role.status`: node ID, role state and vault count.
    fn role_status(&self, now: i64) -> Result<Vec<u8>, PluginError> {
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

    /// Serves one parsed `get_chunk` request in O(1) I/O strictly within
    /// [`MAX_ACTION_BYTES`]; shared by the granted and the owner action.
    pub(crate) fn get_chunk(
        &self,
        req: &GetChunkRequest,
        now: i64,
    ) -> Result<Vec<u8>, PluginError> {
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

    /// Checks chunk 0 of a proven write and starts its chain (#830, D434).
    ///
    /// The key is the one a create sends (only at expected generation 0) or,
    /// for any later write, the one stored with the vault; a later write that
    /// finds no stored key is refused. A write to an existing vault must start
    /// from its current generation or be the retry of its latest write
    /// ([`starts_from`]). The proof must hold over the signed
    /// message whose chain head this chunk and its link give. The caller has
    /// verified the grant; whether the key is still the vault's is checked
    /// again under the store's write lock at commit.
    fn start_chain(
        &self,
        req: &PutChunkRequest,
        chunk: &[u8],
        next_link: &[u8; 32],
        first: &FirstChunkProof,
    ) -> Result<ProvenUpload, PluginError> {
        // contracts/secrets.md §4a step 1, before anything is staged or replaced:
        // a new vault sends its key; an existing vault sends none and is checked
        // against its stored key, except the same create sent again after a lost
        // reply, which sends the stored key itself. For an existing vault the
        // write must also start from its current generation, or be the lost-reply
        // retry of the latest write, so a chunk 0 kept from an older write cannot
        // be replayed to evict an upload in progress. A tombstoned vault is
        // refused (`Deleted`).
        let head = self
            .store
            .upload_start_head(&req.vault_id)
            .map_err(map_storage_error)?;
        let (key, create) = match (&first.public_key, head) {
            (Some(sent), None) if req.expected_generation == 0 => (sent.clone(), true),
            (Some(sent), Some((current, stored)))
                if req.expected_generation == 0
                    && stored.as_ref() == Some(sent)
                    && starts_from(0, current) =>
            {
                (sent.clone(), true)
            }
            (None, Some((current, Some(stored))))
                if starts_from(req.expected_generation, current) =>
            {
                (stored, false)
            }
            _ => return Err(PluginError::Rejected),
        };
        let chain = ChainCheck::start(
            &key,
            &req.vault_id,
            req.expected_generation,
            &req.request_id,
            req.total_bytes as u64,
            &first.ciphertext_sha256,
            chunk,
            next_link,
            &first.proof_b64,
        )
        .map_err(|_| PluginError::Rejected)?;
        Ok(ProvenUpload { chain, key, create })
    }

    /// Serves one parsed `put_chunk` request strictly within
    /// [`MAX_ACTION_BYTES`]; shared by the granted and the owner action.
    ///
    /// `proof`, when present, makes this a proven write (#830, D434): chunk 0's
    /// composite proof is verified before anything is staged
    /// ([`ChainCheck::start`], against the key a create sends or the stored
    /// one), every later chunk must follow the chain, and the final chunk
    /// commits through [`SecretsNodeStore::put_proven`] only when the chain
    /// ends with the right terminator. Without one the write commits only to a
    /// vault that has no write key.
    pub(crate) fn put_chunk(
        &mut self,
        req: PutChunkRequest,
        proof: Option<ChunkProof>,
        now: i64,
    ) -> Result<Vec<u8>, PluginError> {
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
        let last_chunk = is_last_chunk(req.offset, chunk.len(), req.total_bytes)?;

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

        // Chunk 0 of a proven write: its proof is verified before any byte is staged, so a
        // forged write costs the host one signature check and no memory.
        let mut started = match &proof {
            Some(ChunkProof {
                next_link,
                first: Some(first),
                ..
            }) if req.offset == 0 => Some(self.start_chain(&req, &chunk, next_link, first)?),
            // Chunk 0 without its proof, or a later chunk that carries one.
            Some(ChunkProof { first, .. }) if (req.offset == 0) != first.is_some() => {
                return Err(PluginError::Rejected);
            }
            _ => None,
        };
        // The wrap rides on the final chunk of a create, never on any other chunk.
        if proof
            .as_ref()
            .is_some_and(|proof| proof.wrap.is_some() && !last_chunk)
        {
            return Err(PluginError::Rejected);
        }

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
                // Owner uploads hold one slot per vault: a new start replaces the
                // earlier upload of the same vault. Replacing, not refusing, so a
                // stalled or abandoned upload never locks its vault until it times
                // out; a device whose upload was replaced finds its next chunk
                // refused and starts again. A replacement never changes what is
                // stored (commits stay conditional and proven). Who can evict:
                // only a chunk 0 whose proof verified, and for an existing vault
                // `start_chain` takes only the vault's stored key and only a write
                // from its current generation or the retry of its latest one. What
                // remains is a replay of the latest write's own chunk 0 by someone
                // who kept it (a relay sees every chunk), and a relay can drop
                // that traffic anyway. For a vault that does not exist yet, any
                // caller on the link can still evict a create in progress with a
                // self-keyed create of its own.
                let owner = req.grant.actor_id == OWNER_ACTOR_ID;
                if owner {
                    staging
                        .chunks
                        .remove_vault_uploads(OWNER_ACTOR_ID, req.vault_id.as_str());
                }
                let actor_limit = if owner {
                    MAX_STAGED_OWNER_UPLOADS
                } else {
                    MAX_STAGED_UPLOADS_PER_ACTOR
                };
                let (actor_uploads, _) = staging.chunks.actor_usage(&req.grant.actor_id);
                if staging.chunks.entries.len() >= MAX_STAGED_UPLOADS
                    || actor_uploads >= actor_limit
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
                        proven: started.take(),
                    },
                );
            }

            if !staging.fits(&req.grant.actor_id, chunk.len()) {
                let _ = staging.chunks.remove(&key);
                return Err(PluginError::Rejected);
            }

            let table = &mut staging.chunks;
            // The staged-byte counter refuses rather than saturates, so it always equals the
            // bytes buffered here; the staging budget checks read it. `fits` bounds it far
            // below `usize::MAX`, so this refusal is a guard, not a path a client can reach.
            let Some(staged_total) = table.total_bytes.checked_add(chunk.len()) else {
                let _ = table.remove(&key);
                return Err(PluginError::Rejected);
            };
            let Some(entry) = table.entries.get_mut(&key) else {
                return Err(PluginError::Rejected);
            };
            if entry.actor_id != req.grant.actor_id
                || entry.expected_generation != req.expected_generation
                || entry.total_bytes != req.total_bytes
                || entry.bytes.len() != req.offset
                || entry.proven.is_some() != proof.is_some()
            {
                let _ = table.remove(&key);
                return Err(PluginError::Rejected);
            }
            // A later chunk of a proven write must hash to the link the chunk before it carried.
            if req.offset > 0
                && let (Some(upload), Some(proof)) = (entry.proven.as_mut(), proof.as_ref())
                && upload
                    .chain
                    .next(req.offset as u64, &chunk, &proof.next_link)
                    .is_err()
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
            table.total_bytes = staged_total;

            let finished = if complete {
                table
                    .remove(&key)
                    .map(|upload| (upload.bytes, upload.proven))
            } else {
                None
            };
            (received, finished)
        };

        let resp = if let Some((finished, proven)) = finished_bytes {
            // A proven upload is whole only when its last link is the terminator for this file
            // and the wrap the final chunk carried; checked before the bytes are even parsed.
            let proven = match (proven, proof) {
                (Some(upload), Some(proof)) => Some(
                    ProvenWrite::from_chain(&upload.chain, upload.key, upload.create, proof.wrap)
                        .map_err(map_storage_error)?,
                ),
                (None, None) => None,
                _ => return Err(PluginError::Rejected),
            };
            let envelope: VaultEnvelope =
                serde_json::from_slice(&finished).map_err(|_| PluginError::Rejected)?;
            if envelope.vault_id != req.vault_id || envelope.request_id != req.request_id {
                return Err(PluginError::Rejected);
            }
            let receipt = match &proven {
                Some(proven) => self.store.put_proven(
                    &req.grant,
                    req.expected_generation,
                    &envelope,
                    proven,
                    now,
                ),
                None => {
                    self.store
                        .put_conditional(&req.grant, req.expected_generation, &envelope, now)
                }
            }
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
    let last_chunk = is_last_chunk(expected_offset, chunk.len(), resp.total_bytes)?;
    if resp.done && !last_chunk {
        return Err(PluginError::Rejected);
    }
    Ok(chunk)
}

/// Whether an upload over `expected` may start on a vault now at `current`:
/// the next write (`expected == current`) or the lost-reply retry of the
/// latest one (`expected + 1 == current`). Anything older is a replay.
fn starts_from(expected: u64, current: u64) -> bool {
    expected == current || expected.checked_add(1) == Some(current)
}

/// Whether a chunk of `len` bytes that starts at `offset` is the last chunk
/// of a file of `total` bytes, refusing a chunk that does not fit in it.
///
/// Every chunk offset check, on uploads and on download replies, goes through
/// here, so the bound check and the last-chunk test always read one end value.
/// An end that does not fit in `usize`, or that lies past `total`, is refused
/// rather than saturated: a saturated end equals `usize::MAX`, which passes a
/// bound check against a `total` at that limit and then counts as the last
/// chunk. Callers cap `total` today, but this check does not lean on the cap.
///
/// # Errors
/// [`PluginError::Rejected`] when `offset + len` overflows or exceeds `total`.
pub(crate) fn is_last_chunk(offset: usize, len: usize, total: usize) -> Result<bool, PluginError> {
    match offset.checked_add(len) {
        Some(end) if end <= total => Ok(end == total),
        _ => Err(PluginError::Rejected),
    }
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

    /// The owner actions ([`CONTROL_ACTIONS`]):
    /// admitted node link only.
    fn control_actions(&self) -> &'static [ActionDef] {
        CONTROL_ACTIONS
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
            | VAULT_OPEN_WRITE_STREAM_ACTION
            | VAULT_OWNER_HEAD_ACTION
            | VAULT_OWNER_GET_CHUNK_ACTION
            | VAULT_OWNER_PUT_CHUNK_ACTION => Ok(Presented {
                tone: Tone::Good,
                message: "Secrets transfer completed.".to_owned(),
                body: String::new(),
                next: Vec::new(),
                data: value,
            }),
            VAULT_OWNER_LIST_ACTION => {
                let count = value
                    .get("vaults")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                Ok(Presented {
                    tone: Tone::Good,
                    message: format!("{count} encrypted vaults on this host"),
                    body: String::new(),
                    next: Vec::new(),
                    data: value,
                })
            }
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

    /// Refuses: the component switch is the server's word, and a host takes
    /// its `secrets` role only from its role source ([`crate::role_source`],
    /// the U5 signed role tag; D491). Answers at once, touches nothing.
    fn set_enabled(&self, _enabled: bool) -> PluginOperation<'_, ()> {
        Box::pin(std::future::ready(Err(
            "Secrets storage follows this host's signed role, not this switch.",
        )))
    }
}

/// A point inside a role sync, reported to a test probe
/// ([`SecretsAgentPlugin::with_role_probe`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RoleStep {
    /// The sync found another sync holding the role lock and is about to
    /// wait for it.
    Waiting,
    /// A role sync holds the lock and has read its source, but has not
    /// applied the answer to the store yet.
    SourceRead,
}

/// Serialises role syncs ([`SecretsAgentPlugin::sync_role`]) on one plugin
/// and all its clones.
///
/// A sync reads the role source and then applies the answer to the store.
/// Two syncs that interleave could apply an older answer after a newer one:
/// one reads "on", the source turns "off", the other reads and applies
/// "off", then the first applies "on", and the host serves vaults its source
/// no longer grants (Neon re-review of jsec-node-host, P3-a, first found in
/// the server-driven switch this replaced). Holding this lock across both
/// steps rules that out. It guards no data, only the order, so a poisoned
/// lock (a sync that panicked) is still taken: the next sync reads and
/// applies the whole answer again.
#[derive(Clone, Default)]
struct RoleLock {
    lock: Arc<Mutex<()>>,
    /// Test probe called at each [`RoleStep`]; always `None` outside tests.
    probe: Option<Arc<dyn Fn(RoleStep) + Send + Sync>>,
}

impl RoleLock {
    /// Takes the lock, waiting for a sync that holds it.
    fn hold(&self) -> MutexGuard<'_, ()> {
        match self.lock.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                self.step(RoleStep::Waiting);
                self.lock.lock().unwrap_or_else(PoisonError::into_inner)
            }
        }
    }

    /// Reports `step` to the test probe, if one is set.
    fn step(&self, step: RoleStep) {
        if let Some(probe) = &self.probe {
            probe(step);
        }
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

/// Unit tests of the chunk offset arithmetic ([`is_last_chunk`]).
#[cfg(test)]
#[path = "plugin_tests.rs"]
mod tests;
