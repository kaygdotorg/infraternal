//! Owner calls on a hosted Secrets plugin, its key file, its saved role and
//! vault write proofs (#830).
//!
//! Every test builds the plugin the way an infraternal agent does
//! ([`SecretsAgentPlugin::for_node`]) on a fresh temporary state folder, with
//! a test create key source that pins one account's create key, so creates
//! are admitted as a device admits them (#830, contracts/secrets-create.md).

use super::*;
use crate::{
    create_admission::{OwnerCreateRequest, OwnerCreateResponse, VAULT_OWNER_CREATE_ACTION},
    create_statement::CreateSigningKey,
    envelope::{VaultEnvelope, VaultKey, seal_vault_envelope},
    node_state::{AUTHORITY_FILE, NodeFiles, SECRETS_DIR},
    plugin::{
        GetChunkResponse, MAX_VAULT_CHUNK_BYTES, PutChunkResponse, VAULT_HEAD_ACTION,
        decode_verified_chunked_envelope, validate_get_chunk_response,
    },
    store::VaultHead,
    test_support::{
        OwnerUpload, TestCreateKeys, sign_create_request, sign_owner_upload, sign_owner_upload_cut,
    },
    unlock::AccountDek,
    write_proof::WriteSigningKey,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use std::path::Path;

/// Fixed current time in Unix seconds.
const NOW: i64 = 1_800_000_000;
/// Recognisable plaintext sealed into test vaults, searched for on disk.
const MARKER: &[u8] = b"owner-plaintext-marker-7f3a";

/// The account whose create key the test source pins.
const ACCOUNT: [u8; 16] = [0x5a; 16];

/// Chunk 0 file bytes of an upload a test adds a write key to: small enough
/// that the 2,646-character key and the proof still fit the action limit, so
/// the host refuses the request for the key and not for its size.
const KEYED_FIRST_CHUNK_BYTES: usize = 256;

/// The create key of [`ACCOUNT`], derived from a fixed account key as every
/// unlocked device of the account derives it.
fn create_signer() -> CreateSigningKey {
    CreateSigningKey::derive(&AccountDek::from_bytes([0x5b; 32]), &ACCOUNT)
}

/// A create key source that pins [`create_signer`]'s key for [`ACCOUNT`].
fn test_create_keys() -> std::sync::Arc<TestCreateKeys> {
    let keys = std::sync::Arc::new(TestCreateKeys::default());
    assert!(keys.pin(ACCOUNT, &create_signer().public()), "pin");
    keys
}

/// Builds the hosted plugin on `state`, with [`test_create_keys`].
fn hosted(state: &Path) -> SecretsAgentPlugin {
    SecretsAgentPlugin::for_node(state)
        .expect("hosted plugin")
        .with_create_keys(test_create_keys())
}

/// A `not_after` no earlier admit in this test process used: ten minutes
/// ahead, plus a counter, so each admit signs a statement of its own (a
/// statement admits once).
fn fresh_not_after() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let step = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 1000;
    u64::try_from(NOW).expect("clock") + 600 + step
}

/// The `secrets.vault.owner_create` request a device sends before `upload`,
/// signed by [`ACCOUNT`]'s create key for the test source's genesis and host.
fn create_request(upload: &OwnerUpload, not_after: u64) -> OwnerCreateRequest {
    sign_create_request(
        &create_signer(),
        &TestCreateKeys::GENESIS,
        &ACCOUNT,
        &TestCreateKeys::HOST,
        &upload.vault_id,
        &upload.public_key,
        not_after,
    )
    .expect("sign create")
}

/// Admits the create `upload` belongs to, as a device does before chunk 0.
fn admit(
    plugin: &mut SecretsAgentPlugin,
    upload: &OwnerUpload,
) -> Result<OwnerCreateResponse, PluginError> {
    let input = serde_json::to_vec(&create_request(upload, fresh_not_after())).expect("encode");
    assert!(input.len() <= MAX_ACTION_BYTES);
    let reply = plugin.call_at(VAULT_OWNER_CREATE_ACTION, &input, NOW)?;
    Ok(serde_json::from_slice(&reply).expect("admission"))
}

/// Grants the role through a role source, as a host whose signed role tag
/// says `role:secrets` (U5).
fn enable(plugin: &mut SecretsAgentPlugin) {
    *plugin = plugin.clone().with_role_source(SwitchedRoles::granted());
}

/// Seals a vault of about 12 KiB (several chunks) at `generation`.
fn sealed(vault_id: &VaultId, key: &VaultKey, generation: u64, request_id: &str) -> VaultEnvelope {
    let mut payload = MARKER.repeat(400);
    payload.extend_from_slice(request_id.as_bytes());
    seal_vault_envelope(vault_id, generation, key, request_id, &payload).expect("seal")
}

/// Uploads `envelope` as a device holding `vault_key` does: one composite proof
/// on chunk 0, every chunk chained, the public key and [`test_wrap`] on a create.
fn owner_put(
    plugin: &mut SecretsAgentPlugin,
    expected_generation: u64,
    envelope: &VaultEnvelope,
    vault_key: &VaultKey,
) -> Result<PutChunkResponse, PluginError> {
    let wrap = (expected_generation == 0).then(|| test_wrap(envelope));
    send(
        plugin,
        expected_generation,
        &upload(vault_key, envelope, expected_generation, wrap.as_deref()),
    )
}

/// Signs the upload of `envelope` with `vault_key`'s write key as the write
/// over `signed_expected`; a create passes its wrap.
fn upload(
    vault_key: &VaultKey,
    envelope: &VaultEnvelope,
    signed_expected: u64,
    wrap: Option<&str>,
) -> OwnerUpload {
    sign_owner_upload(vault_key, envelope, signed_expected, wrap).expect("sign upload")
}

/// Signs `envelope` as the write over generation 1 but cut with a small chunk
/// 0, so that chunk 0 has room for a key the honest write never sends.
fn create_cut(vault_key: &VaultKey, envelope: &VaultEnvelope) -> OwnerUpload {
    sign_owner_upload_cut(
        vault_key,
        envelope,
        1,
        None,
        KEYED_FIRST_CHUNK_BYTES,
        CREATE_CHUNK_BYTES,
    )
    .expect("sign upload")
}

/// A stand-in key wrap for `envelope`'s vault: a `VaultKeyWrap` of the shape
/// a client sends, for this vault and key binding, with fixed bytes where the
/// salt, nonce and ciphertext go (the host cannot open it either way).
fn test_wrap(envelope: &VaultEnvelope) -> String {
    serde_json::to_string(&crate::unlock::VaultKeyWrap {
        version: 1,
        vault_id: envelope.vault_id.clone(),
        account_key_binding: envelope.account_key_binding.clone(),
        salt: B64.encode([1u8; 32]),
        nonce: B64.encode([2u8; 12]),
        ciphertext: B64.encode([3u8; 48]),
    })
    .expect("encode wrap")
}

/// [`test_wrap`] followed by spaces (valid JSON whitespace), so that the wrap
/// JSON-encoded as one string is exactly `encoded_len` bytes.
fn padded_wrap(envelope: &VaultEnvelope, encoded_len: usize) -> String {
    let wrap = test_wrap(envelope);
    let encoded = serde_json::to_string(&wrap).expect("encode").len();
    format!("{wrap}{}", " ".repeat(encoded_len - encoded))
}

/// Sends `upload` through `secrets.vault.owner_put_chunk`, chunk by chunk, as
/// the write over `expected_generation`. A create (generation 0) is admitted
/// first, as a device does; a test that sends a create without an admission,
/// or the keyless retry of a create, calls [`send_requests`] instead.
fn send(
    plugin: &mut SecretsAgentPlugin,
    expected_generation: u64,
    upload: &OwnerUpload,
) -> Result<PutChunkResponse, PluginError> {
    if expected_generation == 0 {
        admit(plugin, upload)?;
    }
    send_requests(plugin, upload.requests(expected_generation))
}

/// Sends exactly these requests in order; returns the reply that committed,
/// or the last one. Every request and reply stays within the action limit.
fn send_requests(
    plugin: &mut SecretsAgentPlugin,
    requests: Vec<OwnerPutChunkRequest>,
) -> Result<PutChunkResponse, PluginError> {
    let count = requests.len();
    for (index, request) in requests.into_iter().enumerate() {
        let input = serde_json::to_vec(&request).expect("encode");
        assert!(
            input.len() <= MAX_ACTION_BYTES,
            "request {index}: {} bytes",
            input.len()
        );
        let reply = plugin.call_at(VAULT_OWNER_PUT_CHUNK_ACTION, &input, NOW)?;
        assert!(reply.len() <= MAX_ACTION_BYTES);
        let reply: PutChunkResponse = serde_json::from_slice(&reply).expect("reply");
        if reply.committed || index + 1 == count {
            return Ok(reply);
        }
    }
    Err(PluginError::Rejected)
}

/// Downloads a vault through `secrets.vault.owner_get_chunk`, chunk by chunk.
fn owner_get(
    plugin: &mut SecretsAgentPlugin,
    vault_id: &VaultId,
) -> Result<VaultEnvelope, PluginError> {
    let mut raw = Vec::new();
    let (mut generation, mut total) = (None, None);
    loop {
        let input = serde_json::to_vec(&OwnerGetChunkRequest {
            vault_id: vault_id.clone(),
            offset: raw.len(),
            max_bytes: MAX_VAULT_CHUNK_BYTES,
        })
        .expect("encode");
        let reply = plugin.call_at(VAULT_OWNER_GET_CHUNK_ACTION, &input, NOW)?;
        assert!(reply.len() <= MAX_ACTION_BYTES);
        let reply: GetChunkResponse = serde_json::from_slice(&reply).expect("reply");
        let chunk = validate_get_chunk_response(vault_id, raw.len(), generation, total, &reply)?;
        generation = Some(reply.generation);
        total = Some(reply.total_bytes);
        raw.extend_from_slice(&chunk);
        if reply.done {
            return decode_verified_chunked_envelope(&raw, generation);
        }
    }
}

/// Every file below `dir`, recursively.
fn files_below(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files_below(&path));
        } else {
            found.push(path);
        }
    }
    found
}

/// With the role off, no owner grant is minted and no vault folder appears.
#[test]
fn owner_grant_is_refused_while_the_role_is_off() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    let vault_id = VaultId::generate().expect("id");
    assert_eq!(
        plugin.owner_grant(&vault_id, TransferAction::Read, None, "r1", NOW),
        Err(PluginError::Rejected)
    );
    let key = VaultKey::generate().expect("key");
    assert_eq!(
        owner_put(&mut plugin, 0, &sealed(&vault_id, &key, 1, "w1"), &key).err(),
        Some(PluginError::Rejected)
    );
    let head = serde_json::to_vec(&OwnerVaultRequest {
        vault_id: vault_id.clone(),
    })
    .expect("encode");
    assert_eq!(
        plugin.call_at(VAULT_OWNER_HEAD_ACTION, &head, NOW),
        Err(PluginError::Rejected)
    );
    assert_eq!(
        plugin.call_at(VAULT_OWNER_LIST_ACTION, b"{}", NOW),
        Err(PluginError::Rejected)
    );
    assert!(!NodeFiles::under(state.path()).vaults().exists());
}

/// An owner grant whose expiry would pass `i64::MAX` is refused, and the last
/// expiry that fits is still granted. The old code saturated
/// `now + OWNER_GRANT_SECS` to `i64::MAX` and signed that, which is a grant
/// that never expires.
#[test]
fn an_owner_grant_whose_expiry_overflows_is_refused() {
    let owner = NodeKeyOwner::new(TransferAuthority::from_bytes([7; 32]));
    let vault_id = VaultId::generate().expect("id");
    let grant_at = |now| owner.grant_for("node", &vault_id, TransferAction::Read, None, "r1", now);

    assert_eq!(
        grant_at(i64::MAX - OWNER_GRANT_SECS + 1).err(),
        Some(TransferAuthError::Expired)
    );
    assert_eq!(grant_at(i64::MAX).err(), Some(TransferAuthError::Expired));
    let last = grant_at(i64::MAX - OWNER_GRANT_SECS).expect("the last expiry that fits");
    assert_eq!(last.expires_at, i64::MAX);
}

// The slot test below shows more than the old shared pair of owner slots.
const _: () = assert!(crate::plugin::MAX_STAGED_OWNER_UPLOADS >= 3);

/// Admits a create of a fresh vault and sends only its chunk 0, so its upload
/// stays staged; returns that reply.
fn stage_a_create(plugin: &mut SecretsAgentPlugin) -> Result<PutChunkResponse, PluginError> {
    let vault_id = VaultId::generate().expect("id");
    let key = VaultKey::generate().expect("key");
    let envelope = sealed(&vault_id, &key, 1, "w1");
    let create = upload(&key, &envelope, 0, Some(&test_wrap(&envelope)));
    admit(plugin, &create)?;
    send_requests(plugin, create.requests(0).into_iter().take(1).collect())
}

/// Owner uploads of different vaults each hold their own slot, up to
/// [`crate::plugin::MAX_STAGED_OWNER_UPLOADS`] at once (at least three), and
/// one more past that total is refused (#830, review P3-3). Before, every
/// owner call shared actor `owner`'s two slots, so a third device's upload,
/// or any third caller on the link, was refused.
#[test]
fn owner_uploads_of_different_vaults_stage_at_once_up_to_the_total() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    enable(&mut plugin);
    for slot in 0..crate::plugin::MAX_STAGED_OWNER_UPLOADS {
        let reply =
            stage_a_create(&mut plugin).unwrap_or_else(|err| panic!("slot {slot}: {err:?}"));
        assert!(!reply.committed, "slot {slot} committed from chunk 0");
    }
    assert_eq!(
        stage_a_create(&mut plugin).err(),
        Some(PluginError::Rejected),
        "an upload past the owner total was staged"
    );
}

/// A second owner upload of the same vault replaces the first rather than
/// taking another slot: the first upload's next chunk is refused and the
/// second one commits. Replacing (not refusing) means an abandoned upload
/// never locks its vault until it times out.
#[test]
fn a_second_owner_upload_of_the_same_vault_replaces_the_first() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    enable(&mut plugin);
    let vault_id = VaultId::generate().expect("id");
    let key = VaultKey::generate().expect("key");
    let first = sealed(&vault_id, &key, 1, "w1");
    let second = sealed(&vault_id, &key, 1, "w2");
    let first_upload = upload(&key, &first, 0, Some(&test_wrap(&first)));
    admit(&mut plugin, &first_upload).expect("admit");
    let mut first_requests = first_upload.requests(0).into_iter();
    let mut second_requests = upload(&key, &second, 0, Some(&test_wrap(&second)))
        .requests(0)
        .into_iter();

    let start = first_requests.next().into_iter().collect();
    send_requests(&mut plugin, start).expect("first upload starts");
    let restart = second_requests.next().into_iter().collect();
    send_requests(&mut plugin, restart).expect("second upload starts");

    let next_of_first = first_requests.next().into_iter().collect();
    assert_eq!(
        send_requests(&mut plugin, next_of_first).err(),
        Some(PluginError::Rejected),
        "the replaced upload went on"
    );
    let reply = send_requests(&mut plugin, second_requests.collect()).expect("second commits");
    assert!(reply.committed);
    assert_eq!(owner_get(&mut plugin, &vault_id).expect("read"), second);
}

/// A create chunk 0 for a vault that already exists, proven under another
/// key, is refused at chunk 0, before it can stage anything, so it cannot
/// evict the real upload of that vault, which then commits (#830, review
/// P3-1). No chunk 0 carries a key any more, so the host checks it against
/// the stored key. Before, a self-keyed chunk 0 verified under its own key,
/// replaced the real upload, and the real upload's next chunk was refused.
#[test]
fn a_self_keyed_create_of_an_existing_vault_cannot_evict_its_upload() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    enable(&mut plugin);
    let vault_id = VaultId::generate().expect("id");
    let key = VaultKey::generate().expect("key");
    owner_put(&mut plugin, 0, &sealed(&vault_id, &key, 1, "w1"), &key).expect("create");

    let update = sealed(&vault_id, &key, 2, "w2");
    let mut real = upload(&key, &update, 1, None).requests(1).into_iter();
    let start = real.next().into_iter().collect();
    send_requests(&mut plugin, start).expect("real upload starts");

    let foreign_key = VaultKey::generate().expect("foreign key");
    let forged = sealed(&vault_id, &foreign_key, 1, "evil");
    let forged_start = upload(&foreign_key, &forged, 0, Some(&test_wrap(&forged)))
        .requests(0)
        .into_iter()
        .take(1)
        .collect();
    assert_eq!(
        send_requests(&mut plugin, forged_start).err(),
        Some(PluginError::Rejected),
        "a self-keyed create of an existing vault was staged"
    );

    let reply = send_requests(&mut plugin, real.collect()).expect("real upload commits");
    assert!(reply.committed);
    assert_eq!(owner_get(&mut plugin, &vault_id).expect("read"), update);
}

/// A chunk 0 kept from an older write of a vault cannot be replayed to evict
/// the upload in progress: the vault is at generation 3, the replayed chunk 0
/// writes over generation 1, so it is refused before staging and the real
/// upload over generation 3 commits (#830). Before, the old chunk 0 still
/// verified under the stored key, replaced the real upload, and the real
/// upload's next chunk was refused.
#[test]
fn a_replayed_chunk_zero_of_an_older_write_cannot_evict_an_upload() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    enable(&mut plugin);
    let vault_id = VaultId::generate().expect("id");
    let key = VaultKey::generate().expect("key");
    owner_put(&mut plugin, 0, &sealed(&vault_id, &key, 1, "w1"), &key).expect("create");
    let second = upload(&key, &sealed(&vault_id, &key, 2, "w2"), 1, None);
    let kept_chunk_zero: Vec<_> = second.requests(1).into_iter().take(1).collect();
    send(&mut plugin, 1, &second).expect("write 2");
    owner_put(&mut plugin, 2, &sealed(&vault_id, &key, 3, "w3"), &key).expect("write 3");

    let update = sealed(&vault_id, &key, 4, "w4");
    let mut real = upload(&key, &update, 3, None).requests(3).into_iter();
    let start = real.next().into_iter().collect();
    send_requests(&mut plugin, start).expect("real upload starts");

    assert_eq!(
        send_requests(&mut plugin, kept_chunk_zero).err(),
        Some(PluginError::Rejected),
        "an old chunk 0 was staged again"
    );
    let reply = send_requests(&mut plugin, real.collect()).expect("real upload commits");
    assert!(reply.committed);
    assert_eq!(owner_get(&mut plugin, &vault_id).expect("read"), update);
}

/// A plugin built without an owner authority refuses every owner action.
#[test]
fn a_plugin_without_an_owner_authority_refuses_owner_calls() {
    let state = tempfile::tempdir().expect("state");
    let store = crate::store::SecretsNodeStore::new(
        "node",
        state.path().join("vaults"),
        TransferAuthority::from_bytes([7; 32]),
    );
    store.set_role_enabled(true);
    let mut plugin = SecretsAgentPlugin::new(store);
    let vault_id = VaultId::generate().expect("id");
    let key = VaultKey::generate().expect("key");
    assert_eq!(
        owner_put(&mut plugin, 0, &sealed(&vault_id, &key, 1, "w1"), &key).err(),
        Some(PluginError::Rejected)
    );
    assert_eq!(
        plugin.call_at(VAULT_OWNER_LIST_ACTION, b"{}", NOW),
        Err(PluginError::Rejected)
    );
}

/// An owner write followed by an owner read returns the same envelope, and
/// head and list report the new generation.
#[test]
fn owner_put_then_get_round_trips() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    enable(&mut plugin);
    let vault_id = VaultId::generate().expect("id");
    let key = VaultKey::generate().expect("key");

    let first = sealed(&vault_id, &key, 1, "w1");
    let receipt = owner_put(&mut plugin, 0, &first, &key).expect("create");
    assert!(receipt.committed);
    assert_eq!(owner_get(&mut plugin, &vault_id).expect("read"), first);

    let second = sealed(&vault_id, &key, 2, "w2");
    owner_put(&mut plugin, 1, &second, &key).expect("update");
    assert_eq!(owner_get(&mut plugin, &vault_id).expect("read"), second);

    let head_input = serde_json::to_vec(&OwnerVaultRequest {
        vault_id: vault_id.clone(),
    })
    .expect("encode");
    let head: OwnerVaultHead = serde_json::from_slice(
        &plugin
            .call_at(VAULT_OWNER_HEAD_ACTION, &head_input, NOW)
            .expect("head"),
    )
    .expect("head reply");
    assert_eq!(head.generation, 2);
    assert_eq!(
        head.ciphertext_sha256,
        Some(second.ciphertext_sha256.clone())
    );
    assert_eq!(
        head.write_public_key,
        Some(WriteSigningKey::derive(&key, &vault_id).public().to_b64())
    );

    let list: OwnerVaultList = serde_json::from_slice(
        &plugin
            .call_at(VAULT_OWNER_LIST_ACTION, b"{}", NOW)
            .expect("list"),
    )
    .expect("list reply");
    assert_eq!(list.next, None);
    assert_eq!(list.vaults.len(), 1);
    assert_eq!(list.vaults[0].vault_id, vault_id);
    assert_eq!(list.vaults[0].generation, 2);
    assert_eq!(list.vaults[0].wrap, Some(test_wrap(&second)));
    assert_eq!(
        list.vaults[0].write_key_sha256,
        Some(
            WriteSigningKey::derive(&key, &vault_id)
                .public()
                .sha256_hex()
        )
    );
    assert_eq!(head.wrap, Some(test_wrap(&second)));
    assert_eq!(
        list.vaults[0].size,
        u64::try_from(serde_json::to_vec(&second).expect("encode").len()).expect("size")
    );
}

/// A write that names an older generation is refused and changes nothing.
#[test]
fn a_stale_expected_generation_is_refused() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    enable(&mut plugin);
    let vault_id = VaultId::generate().expect("id");
    let key = VaultKey::generate().expect("key");
    let first = sealed(&vault_id, &key, 1, "w1");
    owner_put(&mut plugin, 0, &first, &key).expect("create");
    owner_put(&mut plugin, 1, &sealed(&vault_id, &key, 2, "w2"), &key).expect("update");

    // A second writer that still believes generation 1 is current.
    let outdated = sealed(&vault_id, &key, 2, "w3");
    assert_eq!(
        owner_put(&mut plugin, 1, &outdated, &key).err(),
        Some(PluginError::Rejected)
    );
    // A blind create over an existing vault.
    assert_eq!(
        owner_put(&mut plugin, 0, &sealed(&vault_id, &key, 1, "w4"), &key).err(),
        Some(PluginError::Rejected)
    );
    assert_eq!(
        owner_get(&mut plugin, &vault_id).expect("read").request_id,
        "w2"
    );
}

/// Inputs over the action limit are refused before they are parsed, and an
/// over-sized chunk inside a small input is refused too.
#[test]
fn oversize_input_is_refused() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    enable(&mut plugin);
    let big = vec![b' '; MAX_ACTION_BYTES + 1];
    for action in [
        VAULT_OWNER_HEAD_ACTION,
        VAULT_OWNER_GET_CHUNK_ACTION,
        VAULT_OWNER_PUT_CHUNK_ACTION,
        VAULT_OWNER_LIST_ACTION,
        VAULT_OWNER_CREATE_ACTION,
    ] {
        assert_eq!(
            plugin.call_at(action, &big, NOW),
            Err(PluginError::MessageTooLarge)
        );
    }
    let vault_id = VaultId::generate().expect("id");
    let chunk = OwnerPutChunkRequest {
        vault_id: vault_id.clone(),
        expected_generation: 0,
        request_id: "w1".to_owned(),
        total_bytes: MAX_VAULT_CHUNK_BYTES + 1,
        offset: 0,
        data_b64: B64.encode(vec![b'x'; MAX_VAULT_CHUNK_BYTES + 1]),
        next_link: crate::write_proof::link_to_b64(&[0u8; 32]),
        write_proof: None,
        ciphertext_sha256: None,
        write_public_key: None,
        wrap: None,
    };
    let input = serde_json::to_vec(&chunk).expect("encode");
    assert!(input.len() <= MAX_ACTION_BYTES);
    assert_eq!(
        plugin.call_at(VAULT_OWNER_PUT_CHUNK_ACTION, &input, NOW),
        Err(PluginError::Rejected)
    );
    let read = serde_json::to_vec(&OwnerGetChunkRequest {
        vault_id,
        offset: 0,
        max_bytes: MAX_VAULT_CHUNK_BYTES + 1,
    })
    .expect("encode");
    assert_eq!(
        plugin.call_at(VAULT_OWNER_GET_CHUNK_ACTION, &read, NOW),
        Err(PluginError::Rejected)
    );
}

/// The key file is private, and a rebuilt plugin on the same state reads the
/// same key: a grant one mints verifies on the other.
#[test]
fn the_authority_key_is_private_and_survives_a_restart() {
    use std::os::unix::fs::PermissionsExt as _;
    let state = tempfile::tempdir().expect("state");
    let first = hosted(state.path()).with_role_source(SwitchedRoles::granted());
    let base = state.path().join(SECRETS_DIR);
    let key_path = base.join(AUTHORITY_FILE);
    let key_meta = std::fs::metadata(&key_path).expect("key file");
    assert_eq!(key_meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(key_meta.len(), 32);
    assert_eq!(
        std::fs::metadata(&base)
            .expect("folder")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let bytes = std::fs::read(&key_path).expect("key");

    let vault_id = VaultId::generate().expect("id");
    let grant = first
        .owner_grant(&vault_id, TransferAction::Read, None, "r1", NOW)
        .expect("grant");
    drop(first);

    let mut second = hosted(state.path()).with_role_source(SwitchedRoles::granted());
    assert_eq!(std::fs::read(&key_path).expect("key"), bytes);
    let input = serde_json::json!({ "grant": grant, "vault_id": vault_id });
    let head: VaultHead = serde_json::from_slice(
        &second
            .call_at(
                VAULT_HEAD_ACTION,
                &serde_json::to_vec(&input).expect("encode"),
                NOW,
            )
            .expect("grant from the first build verifies"),
    )
    .expect("head");
    assert_eq!(head.generation, 0);

    // Another host's key does not verify here.
    let other = tempfile::tempdir().expect("other state");
    let stranger = hosted(other.path()).with_role_source(SwitchedRoles::granted());
    let foreign = stranger
        .owner_grant(&vault_id, TransferAction::Read, None, "r2", NOW)
        .expect("grant");
    let input = serde_json::json!({ "grant": foreign, "vault_id": vault_id });
    assert_eq!(
        second.call_at(
            VAULT_HEAD_ACTION,
            &serde_json::to_vec(&input).expect("encode"),
            NOW
        ),
        Err(PluginError::Rejected)
    );
}

/// A widened or damaged key file is refused, not replaced.
#[test]
fn a_damaged_or_readable_key_file_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let state = tempfile::tempdir().expect("state");
    drop(hosted(state.path()));
    let key_path = state.path().join(SECRETS_DIR).join(AUTHORITY_FILE);
    let bytes = std::fs::read(&key_path).expect("key");

    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    assert!(SecretsAgentPlugin::for_node(state.path()).is_err());

    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    std::fs::write(&key_path, &bytes[..31]).expect("truncate");
    assert!(SecretsAgentPlugin::for_node(state.path()).is_err());
    assert_eq!(std::fs::read(&key_path).expect("key").len(), 31);
}

/// After writes, no file under the Secrets folder holds the vault plaintext:
/// only the key and ciphertext envelopes are there.
#[test]
fn nothing_on_disk_is_plaintext() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    enable(&mut plugin);
    let key = VaultKey::generate().expect("key");
    for index in 0..3 {
        let vault_id = VaultId::generate().expect("id");
        owner_put(
            &mut plugin,
            0,
            &sealed(&vault_id, &key, 1, &format!("w{index}")),
            &key,
        )
        .expect("create");
    }
    let files = files_below(&state.path().join(SECRETS_DIR));
    assert_eq!(
        files.len(),
        10,
        "authority, three envelopes and their write keys and wraps: {files:?}"
    );
    for path in files {
        let bytes = std::fs::read(&path).expect("read");
        assert!(
            !bytes.windows(MARKER.len()).any(|window| window == MARKER),
            "plaintext found in a stored file"
        );
    }
}

/// One enabled hosted plugin with a created vault, for the proof tests.
struct Proven {
    /// Keeps the state folder alive.
    _state: tempfile::TempDir,
    /// The hosted plugin.
    plugin: SecretsAgentPlugin,
    /// The created vault.
    vault_id: VaultId,
    /// Its vault key.
    key: VaultKey,
    /// The envelope at generation 1.
    first: VaultEnvelope,
}

/// Creates a vault at generation 1 with a correct proof.
fn proven() -> Proven {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    enable(&mut plugin);
    let vault_id = VaultId::generate().expect("id");
    let key = VaultKey::generate().expect("key");
    let first = sealed(&vault_id, &key, 1, "w1");
    owner_put(&mut plugin, 0, &first, &key).expect("create");
    Proven {
        _state: state,
        plugin,
        vault_id,
        key,
        first,
    }
}

/// A good proof is accepted; a proof by another key, over another file,
/// another expected generation or another request ID is refused, as are a
/// missing or malformed proof and a chunk 0 without its digest, and the vault
/// keeps generation 1.
#[test]
fn a_write_needs_a_proof_for_exactly_this_write() {
    let mut fx = proven();
    let next = sealed(&fx.vault_id, &fx.key, 2, "w2");
    let good = upload(&fx.key, &next, 1, None);

    let by_wrong_key = upload(&VaultKey::generate().expect("key"), &next, 1, None);
    let mut tampered = next.clone();
    tampered.nonce = sealed(&fx.vault_id, &fx.key, 2, "w2").nonce;
    // A proof and chain over another file, sent with this file's bytes.
    let mut over_other_file = upload(&fx.key, &tampered, 1, None);
    over_other_file.raw.clone_from(&good.raw);
    let other_generation = upload(&fx.key, &next, 0, None);
    let mut renamed = next.clone();
    renamed.request_id = "w9".to_owned();
    // Signed for request w9, sent as w2 with w2's bytes and links.
    let mut other_request = upload(&fx.key, &renamed, 1, None);
    other_request.request_id = "w2".to_owned();
    other_request.raw.clone_from(&good.raw);
    other_request.chain.clone_from(&good.chain);
    let mut no_proof = upload(&fx.key, &next, 1, None);
    no_proof.proof = String::new();
    let mut short_proof = upload(&fx.key, &next, 1, None);
    short_proof.proof = "AAAA".to_owned();
    for bad in [
        &by_wrong_key,
        &over_other_file,
        &other_generation,
        &other_request,
        &no_proof,
        &short_proof,
    ] {
        assert_eq!(
            send(&mut fx.plugin, 1, bad).err(),
            Some(PluginError::Rejected)
        );
    }
    // Chunk 0 without its digest, and a later chunk that carries the proof again.
    let mut requests = good.requests(1);
    requests[0].ciphertext_sha256 = None;
    assert_eq!(
        send_requests(&mut fx.plugin, requests).err(),
        Some(PluginError::Rejected)
    );
    // Cut with 2 KiB later chunks, so that chunk 1 still fits the action limit
    // with the proof added and the host refuses it for the proof, not its size.
    let small = sign_owner_upload_cut(
        &fx.key,
        &next,
        1,
        None,
        WRITE_FIRST_CHUNK_BYTES,
        CREATE_CHUNK_BYTES,
    )
    .expect("sign upload");
    let mut requests = small.requests(1);
    let (proof, digest) = (
        requests[0].write_proof.clone(),
        requests[0].ciphertext_sha256.clone(),
    );
    requests[1].write_proof = proof;
    requests[1].ciphertext_sha256 = digest;
    assert_eq!(
        send_requests(&mut fx.plugin, requests).err(),
        Some(PluginError::Rejected)
    );
    assert_eq!(
        owner_get(&mut fx.plugin, &fx.vault_id).expect("read"),
        fx.first
    );

    // The 2 KiB cut itself commits, so chunk 1 above was refused for the
    // proof it carried, not for its layout.
    assert!(
        send(&mut fx.plugin, 1, &small)
            .expect("good proof")
            .committed
    );
    assert_eq!(owner_get(&mut fx.plugin, &fx.vault_id).expect("read"), next);
}

/// A changed byte is refused two ways: under the signed chain (the link no
/// longer matches), and in a file honestly chained but whose ciphertext no
/// longer has the digest the proof signs (the host checks the digest against
/// the ciphertext it stores).
#[test]
fn a_tampered_ciphertext_is_refused() {
    let mut fx = proven();
    let next = sealed(&fx.vault_id, &fx.key, 2, "w2");
    let mut tampered = next.clone();
    let mut bytes = B64.decode(&tampered.ciphertext).expect("ciphertext");
    bytes[0] ^= 1;
    tampered.ciphertext = B64.encode(&bytes);
    let tampered_raw = serde_json::to_vec(&tampered).expect("encode");

    let mut under_chain = upload(&fx.key, &next, 1, None);
    under_chain.raw = tampered_raw;
    assert_eq!(
        send(&mut fx.plugin, 1, &under_chain).err(),
        Some(PluginError::Rejected)
    );
    // Signed and chained over the tampered file, which still names the old digest.
    let honest_chain = upload(&fx.key, &tampered, 1, None);
    assert_eq!(
        send(&mut fx.plugin, 1, &honest_chain).err(),
        Some(PluginError::Rejected)
    );
    assert_eq!(
        owner_get(&mut fx.plugin, &fx.vault_id).expect("read"),
        fx.first
    );
}

/// A chunk moved, dropped or spliced from another write of the same vault is
/// refused at that chunk, and nothing is stored.
#[test]
fn chunks_are_chained_to_the_proof() {
    let mut fx = proven();
    let next = sealed(&fx.vault_id, &fx.key, 2, "w2");
    let good = upload(&fx.key, &next, 1, None);
    assert!(good.chain.chunks.len() >= 3, "the test needs three chunks");

    let mut swapped = good.requests(1);
    swapped.swap(1, 2);
    let mut dropped = good.requests(1);
    dropped.remove(1);
    let other = upload(&fx.key, &sealed(&fx.vault_id, &fx.key, 2, "w2"), 1, None);
    let mut spliced = good.requests(1);
    spliced[1] = other.requests(1).swap_remove(1);
    for requests in [swapped, dropped, spliced] {
        assert_eq!(
            send_requests(&mut fx.plugin, requests).err(),
            Some(PluginError::Rejected)
        );
    }
    assert_eq!(
        owner_get(&mut fx.plugin, &fx.vault_id).expect("read"),
        fx.first
    );
}

/// A proof captured from one write does not carry a different envelope at a
/// later generation, and resending the same write is a harmless retry.
#[test]
fn a_replayed_proof_is_refused_at_a_new_generation() {
    let mut fx = proven();
    let second = sealed(&fx.vault_id, &fx.key, 2, "w2");
    let sent = upload(&fx.key, &second, 1, None);
    send(&mut fx.plugin, 1, &sent).expect("update");

    // The same write again is an idempotent retry.
    let again = send(&mut fx.plugin, 1, &sent).expect("retry");
    assert!(again.receipt.expect("receipt").idempotent_retry);

    // The captured proof over generation 1 -> 2 cannot move the vault 2 -> 3.
    let third = sealed(&fx.vault_id, &fx.key, 3, "w2");
    let mut replayed = upload(&fx.key, &third, 2, None);
    replayed.proof.clone_from(&sent.proof);
    assert_eq!(
        send(&mut fx.plugin, 2, &replayed).err(),
        Some(PluginError::Rejected)
    );
    // Nor can the whole captured write be sent as the next one.
    assert_eq!(
        send(&mut fx.plugin, 2, &sent).err(),
        Some(PluginError::Rejected)
    );
    assert_eq!(
        owner_get(&mut fx.plugin, &fx.vault_id).expect("read"),
        second
    );
}

/// A second create of the same vault, with any key, and a later write that
/// tries to send a new key are both refused.
#[test]
fn a_vault_is_created_once_and_its_key_is_never_replaced() {
    let mut fx = proven();
    let other_key = VaultKey::generate().expect("key");
    // Create again with another key.
    assert_eq!(
        owner_put(
            &mut fx.plugin,
            0,
            &sealed(&fx.vault_id, &other_key, 1, "w5"),
            &other_key
        )
        .err(),
        Some(PluginError::Rejected)
    );
    // Create again with the same key but a new envelope.
    assert_eq!(
        owner_put(
            &mut fx.plugin,
            0,
            &sealed(&fx.vault_id, &fx.key, 1, "w6"),
            &fx.key
        )
        .err(),
        Some(PluginError::Rejected)
    );
    // A later write that brings a new key, signed by that new key. It is cut
    // like a create, so that chunk 0 fits the action limit with the key added
    // and the host refuses it for the key, not its size.
    let next = sealed(&fx.vault_id, &other_key, 2, "w7");
    let mut thief = create_cut(&other_key, &next);
    thief.write_public_key = Some(
        WriteSigningKey::derive(&other_key, &fx.vault_id)
            .public()
            .to_b64(),
    );
    // Refused at chunk 0, before it is staged or can evict another upload;
    // the store's key check would only catch it at the last chunk.
    assert_eq!(
        send_requests(
            &mut fx.plugin,
            thief.requests(1).into_iter().take(1).collect()
        )
        .err(),
        Some(PluginError::Rejected)
    );
    assert_eq!(
        send(&mut fx.plugin, 1, &thief).err(),
        Some(PluginError::Rejected)
    );
    // Even the right proof is refused when it also sends a key.
    let next = sealed(&fx.vault_id, &fx.key, 2, "w8");
    let mut right = create_cut(&fx.key, &next);
    right.write_public_key = Some(
        WriteSigningKey::derive(&fx.key, &fx.vault_id)
            .public()
            .to_b64(),
    );
    assert_eq!(
        send_requests(
            &mut fx.plugin,
            right.requests(1).into_iter().take(1).collect()
        )
        .err(),
        Some(PluginError::Rejected)
    );
    assert_eq!(
        send(&mut fx.plugin, 1, &right).err(),
        Some(PluginError::Rejected)
    );
    assert_eq!(
        owner_get(&mut fx.plugin, &fx.vault_id).expect("read"),
        fx.first
    );
    // The same cut without the key commits, so the key was what was refused,
    // not the layout.
    right.write_public_key = None;
    assert!(
        send(&mut fx.plugin, 1, &right)
            .expect("create-cut write")
            .committed
    );
    // A create of a new vault that was never admitted is refused too.
    let fresh = VaultId::generate().expect("id");
    let env = sealed(&fresh, &fx.key, 1, "w1");
    assert_eq!(
        send_requests(
            &mut fx.plugin,
            upload(&fx.key, &env, 0, Some(&test_wrap(&env))).requests(0)
        )
        .err(),
        Some(PluginError::Rejected)
    );
}

/// The granted paths carry no proof, so they cannot change a proven vault.
#[test]
fn a_grant_alone_cannot_change_a_proven_vault() {
    let mut fx = proven();
    let next = sealed(&fx.vault_id, &fx.key, 2, "w2");
    let grant = fx
        .plugin
        .owner_grant(&fx.vault_id, TransferAction::Write, Some(1), "w2", NOW)
        .expect("grant");
    assert!(matches!(
        fx.plugin.store().put_conditional(&grant, 1, &next, NOW),
        Err(crate::store::StorageError::ProofRefused)
    ));
    assert_eq!(
        owner_get(&mut fx.plugin, &fx.vault_id).expect("read"),
        fx.first
    );
}

/// `owner_head` reports no key for a vault that does not exist.
#[test]
fn head_of_a_missing_vault_has_no_key() {
    let mut fx = proven();
    let input = serde_json::to_vec(&OwnerVaultRequest {
        vault_id: VaultId::generate().expect("id"),
    })
    .expect("encode");
    let head: OwnerVaultHead = serde_json::from_slice(
        &fx.plugin
            .call_at(VAULT_OWNER_HEAD_ACTION, &input, NOW)
            .expect("head"),
    )
    .expect("reply");
    assert_eq!(head.generation, 0);
    assert_eq!(head.write_public_key, None);
}

/// A create must carry a wrap of at most 2 KiB, and its chain must end on
/// those exact bytes; a later write must not carry one; nothing is stored
/// when a create is refused.
#[test]
fn a_create_needs_a_bounded_wrap_its_proof_covers() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    enable(&mut plugin);
    let key = VaultKey::generate().expect("key");
    let vault_id = VaultId::generate().expect("id");
    let first = sealed(&vault_id, &key, 1, "w1");
    let wrap = test_wrap(&first);
    let bound = upload(&key, &first, 0, Some(&wrap));

    // No wrap.
    let mut no_wrap = upload(&key, &first, 0, Some(&wrap));
    no_wrap.wrap = None;
    assert_eq!(
        send(&mut plugin, 0, &no_wrap).err(),
        Some(PluginError::Rejected)
    );
    // Another wrap than the one the chain ends on (a relay swapping it).
    let mut swapped = upload(&key, &first, 0, Some(&wrap));
    swapped.wrap = Some(test_wrap(&sealed(
        &VaultId::generate().expect("id"),
        &key,
        1,
        "w1",
    )));
    assert_eq!(
        send(&mut plugin, 0, &swapped).err(),
        Some(PluginError::Rejected)
    );
    // The wrap on a chunk that is not the last one.
    admit(&mut plugin, &bound).expect("admit");
    let mut early = bound.requests(0);
    early[1].wrap = Some(wrap.clone());
    assert_eq!(
        send_requests(&mut plugin, early).err(),
        Some(PluginError::Rejected)
    );
    // One byte over the limit, even with a chain over it.
    let oversize = padded_wrap(&first, crate::store::MAX_WRAP_BYTES + 1);
    assert_eq!(
        send(&mut plugin, 0, &upload(&key, &first, 0, Some(&oversize))).err(),
        Some(PluginError::Rejected)
    );
    let head_input = serde_json::to_vec(&OwnerVaultRequest {
        vault_id: vault_id.clone(),
    })
    .expect("encode");
    let head = |plugin: &mut SecretsAgentPlugin| -> OwnerVaultHead {
        serde_json::from_slice(
            &plugin
                .call_at(VAULT_OWNER_HEAD_ACTION, &head_input, NOW)
                .expect("head"),
        )
        .expect("reply")
    };
    let missing = head(&mut plugin);
    assert_eq!((missing.generation, missing.wrap), (0, None));

    // The largest wrap allowed fits, and every request stays within 8 KiB.
    let largest = padded_wrap(&first, crate::store::MAX_WRAP_BYTES);
    send(&mut plugin, 0, &upload(&key, &first, 0, Some(&largest))).expect("create");

    // A later write that tries to replace the wrap.
    let next = sealed(&vault_id, &key, 2, "w2");
    let mut rewrap = upload(&key, &next, 1, None);
    rewrap.wrap = Some("{}".to_owned());
    assert_eq!(
        send(&mut plugin, 1, &rewrap).err(),
        Some(PluginError::Rejected)
    );
    send(&mut plugin, 1, &upload(&key, &next, 1, None)).expect("update");
    let stored = head(&mut plugin);
    assert_eq!((stored.generation, stored.wrap), (2, Some(largest)));
}

/// The list pages by cursor: every vault appears exactly once, each page fits
/// the action limit, and the last page has no cursor.
#[test]
fn the_vault_list_pages_by_cursor() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    enable(&mut plugin);
    let key = VaultKey::generate().expect("key");
    let mut created = Vec::new();
    let mut wraps = std::collections::HashMap::new();
    for index in 0..7 {
        let vault_id = VaultId::generate().expect("id");
        let env = sealed(&vault_id, &key, 1, &format!("w{index}"));
        let largest = padded_wrap(&env, crate::store::MAX_WRAP_BYTES);
        wraps.insert(vault_id.clone(), largest.clone());
        send(&mut plugin, 0, &upload(&key, &env, 0, Some(&largest))).expect("create");
        created.push(vault_id);
    }
    created.sort();

    let mut seen = Vec::new();
    let mut pages = 0;
    let mut after = None;
    loop {
        let input = serde_json::to_vec(&OwnerListRequest { after }).expect("encode");
        let reply = plugin
            .call_at(VAULT_OWNER_LIST_ACTION, &input, NOW)
            .expect("list");
        assert!(reply.len() <= MAX_ACTION_BYTES);
        let page: OwnerVaultList = serde_json::from_slice(&reply).expect("page");
        assert_ne!(page.vaults.len(), 0, "every page carries a vault");
        for entry in &page.vaults {
            assert_eq!(entry.wrap.as_ref(), wraps.get(&entry.vault_id));
            assert_eq!(entry.write_key_sha256.as_ref().map(String::len), Some(64));
        }
        seen.extend(page.vaults.into_iter().map(|entry| entry.vault_id));
        pages += 1;
        match page.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    assert!(pages > 1, "seven 2 KiB wraps cannot fit one page");
    assert_eq!(seen, created);
}

/// A deleted vault's write key, wrap and metadata are never served and it never
/// appears in `owner_list`: after a clean delete the `.wkey` and `.wrap` files
/// are gone, and when a crash left the files beside the tombstone they are still
/// refused (Neon review of jsec-node-host on jsec-vault-codec-fix).
#[test]
fn a_deleted_vault_key_wrap_and_metadata_are_never_served() {
    let list = |plugin: &mut SecretsAgentPlugin| -> Vec<VaultId> {
        let reply = plugin
            .call_at(VAULT_OWNER_LIST_ACTION, b"", NOW)
            .expect("list");
        let page: OwnerVaultList = serde_json::from_slice(&reply).expect("page");
        page.vaults
            .into_iter()
            .map(|entry| entry.vault_id)
            .collect()
    };
    let head_of = |plugin: &mut SecretsAgentPlugin, vault_id: &VaultId| {
        let input = serde_json::to_vec(&OwnerVaultRequest {
            vault_id: vault_id.clone(),
        })
        .expect("encode");
        plugin.call_at(VAULT_OWNER_HEAD_ACTION, &input, NOW)
    };

    // A clean delete removes the side files too.
    let mut fx = proven();
    let root = fx.plugin.store().root_dir().to_path_buf();
    let wkey = root.join(format!("{}.wkey", fx.vault_id.as_str()));
    let wrap = root.join(format!("{}.wrap", fx.vault_id.as_str()));
    assert!(wkey.exists() && wrap.exists());
    assert_eq!(list(&mut fx.plugin), vec![fx.vault_id.clone()]);
    fx.plugin
        .store()
        .tombstone_vault(&fx.vault_id)
        .expect("delete");
    assert!(!wkey.exists(), "the write key outlived the delete");
    assert!(!wrap.exists(), "the key wrap outlived the delete");
    assert_eq!(list(&mut fx.plugin), Vec::<VaultId>::new());
    assert_eq!(
        head_of(&mut fx.plugin, &fx.vault_id).err(),
        Some(PluginError::Rejected)
    );
    assert!(matches!(
        fx.plugin.store().stored_vault(&fx.vault_id),
        Err(crate::store::StorageError::Deleted)
    ));
    assert!(matches!(
        fx.plugin.store().write_key(&fx.vault_id),
        Err(crate::store::StorageError::Deleted)
    ));

    // A crash after the tombstone left every file in place: still never served.
    let mut fx = proven();
    let root = fx.plugin.store().root_dir().to_path_buf();
    std::fs::write(root.join(format!("{}.deleted", fx.vault_id.as_str())), b"").expect("mark");
    assert!(fx.plugin.store().envelope_path(&fx.vault_id).exists());
    assert!(
        list(&mut fx.plugin).is_empty(),
        "a deleted vault was listed"
    );
    assert_eq!(
        fx.plugin.store().list_vault_ids(None).expect("ids").len(),
        0
    );
    assert_eq!(
        head_of(&mut fx.plugin, &fx.vault_id).err(),
        Some(PluginError::Rejected)
    );
    assert!(matches!(
        fx.plugin.store().stored_vault(&fx.vault_id),
        Err(crate::store::StorageError::Deleted)
    ));
    assert!(matches!(
        fx.plugin.store().write_key(&fx.vault_id),
        Err(crate::store::StorageError::Deleted)
    ));
    assert_eq!(
        owner_get(&mut fx.plugin, &fx.vault_id).err(),
        Some(PluginError::Rejected)
    ); // The read stream checks the tombstone too, not only the grant
    // (Neon re-review P2-b): its file is still on disk here.
    let grant = fx
        .plugin
        .owner_grant(&fx.vault_id, TransferAction::Read, None, "stream", NOW)
        .expect("read grant");
    assert!(matches!(
        crate::stream::VaultReadStream::open(fx.plugin.store(), &grant, &fx.vault_id, NOW),
        Err(crate::store::StorageError::Deleted)
    ));
}

/// A create's wrap must be a `VaultKeyWrap` of this vault and key: empty text,
/// text that is not JSON, JSON of another shape, a wrap of another key binding,
/// and control characters (each one grows to a six-byte escape in a listing)
/// are refused, even with a proof over them (Neon review of jsec-node-host,
/// P1-2).
#[test]
fn a_create_wrap_must_be_a_vault_key_wrap_of_this_vault() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    enable(&mut plugin);
    let key = VaultKey::generate().expect("key");
    let vault_id = VaultId::generate().expect("id");
    let first = sealed(&vault_id, &key, 1, "w1");
    let good = test_wrap(&first);
    let mut other_key: crate::unlock::VaultKeyWrap = serde_json::from_str(&good).expect("wrap");
    other_key.account_key_binding = "0".repeat(64);
    let other_key = serde_json::to_string(&other_key).expect("encode");
    let short_salt = good.replace(&B64.encode([1u8; 32]), &B64.encode([1u8; 31]));
    let controls = "\u{1}".repeat(400);
    let newlines = good.replace(',', ",\n");
    for wrap in [
        "",
        "not json",
        "{}",
        "[]",
        controls.as_str(),
        newlines.as_str(),
        other_key.as_str(),
        short_salt.as_str(),
    ] {
        assert_eq!(
            send(&mut plugin, 0, &upload(&key, &first, 0, Some(wrap))).err(),
            Some(PluginError::Rejected),
            "wrap {wrap:?} was stored"
        );
    }
    assert!(
        plugin
            .store()
            .stored_vault(&vault_id)
            .expect("read")
            .is_none()
    );
    send(&mut plugin, 0, &upload(&key, &first, 0, Some(&good))).expect("create");
}

/// When a stored entry is too large for a list page of its own (only a damaged
/// file can be, now that creates check the wrap), `owner_list` fails instead of
/// answering an empty last page that hides that vault and every one after it.
#[test]
fn owner_list_fails_closed_when_an_entry_cannot_fit_a_page() {
    let mut fx = proven();
    let wrap_path = fx
        .plugin
        .store()
        .root_dir()
        .join(format!("{}.wrap", fx.vault_id.as_str()));
    // 2 KiB of control characters: within the raw read bound, about 12 KiB once escaped.
    std::fs::write(&wrap_path, [1u8; crate::store::MAX_WRAP_BYTES]).expect("damage wrap");
    assert_eq!(
        fx.plugin.call_at(VAULT_OWNER_LIST_ACTION, b"{}", NOW).err(),
        Some(PluginError::MessageTooLarge)
    );
}

/// A FIFO in place of the key file is refused at once: the name is checked
/// before any open, and the open never blocks (Neon review of jsec-node-host,
/// P2-2). Before, the plain open waited for a writer forever and the agent
/// never finished starting.
#[test]
fn a_fifo_key_file_is_refused_without_blocking() {
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    let state = tempfile::tempdir().expect("state");
    let base = state.path().join(SECRETS_DIR);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&base)
        .expect("folder");
    let fifo = base.join(AUTHORITY_FILE);
    nix::unistd::mkfifo(
        &fifo,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .expect("fifo");
    let (done, finished) = std::sync::mpsc::channel();
    let at = state.path().to_path_buf();
    std::thread::spawn(move || {
        let result = NodeFiles::under(&at).load_or_create_authority().map(|_| ());
        let _ = done.send(result.map_err(|error| error.kind()));
    });
    // A generous deadlock guard, not a speed claim: a blocked open never answers.
    let Ok(result) = finished.recv_timeout(std::time::Duration::from_secs(30)) else {
        // Release the blocked reader so the test process can end.
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(&fifo);
        panic!("opening the key file blocked on a FIFO");
    };
    assert!(result.is_err(), "a FIFO was taken as the key");
}

/// A Secrets folder that group or others may enter, or a link in its place,
/// is refused and left as it is, never chmod-ed into shape (P2-2).
#[test]
fn a_wide_or_linked_secrets_folder_is_refused_not_repaired() {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let state = tempfile::tempdir().expect("state");
    let base = state.path().join(SECRETS_DIR);
    std::fs::DirBuilder::new()
        .mode(0o755)
        .create(&base)
        .expect("folder");
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    assert!(SecretsAgentPlugin::for_node(state.path()).is_err());
    let mode = std::fs::metadata(&base)
        .expect("folder")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o755, "the folder was repaired");
    assert!(!base.join(AUTHORITY_FILE).exists(), "a key was written");

    let linked = tempfile::tempdir().expect("state");
    let elsewhere = tempfile::tempdir().expect("elsewhere");
    std::os::unix::fs::symlink(elsewhere.path(), linked.path().join(SECRETS_DIR)).expect("link");
    assert!(SecretsAgentPlugin::for_node(linked.path()).is_err());
    assert!(
        !elsewhere.path().join(AUTHORITY_FILE).exists(),
        "a key went through the link"
    );
}

/// A key file or folder that belongs to another user is refused (P2-2). Root
/// only: handing a file to another user needs it. Run in the root gate with
/// `--ignored`.
#[test]
#[ignore = "requires root: hands the Secrets files to another user"]
fn a_key_file_or_folder_of_another_user_is_refused() {
    assert!(nix::unistd::Uid::effective().is_root(), "run as root");
    let nobody = Some(nix::unistd::Uid::from_raw(65534));
    let state = tempfile::tempdir().expect("state");
    drop(hosted(state.path()));
    let base = state.path().join(SECRETS_DIR);
    let key = base.join(AUTHORITY_FILE);
    nix::unistd::chown(&key, nobody, None).expect("chown key");
    assert!(SecretsAgentPlugin::for_node(state.path()).is_err());
    nix::unistd::chown(&key, Some(nix::unistd::Uid::effective()), None).expect("chown back");
    assert!(SecretsAgentPlugin::for_node(state.path()).is_ok());
    nix::unistd::chown(&base, nobody, None).expect("chown folder");
    assert!(SecretsAgentPlugin::for_node(state.path()).is_err());
}

/// One proven write a writer thread commits through the store: its grant,
/// envelope and proven chain, made ahead on the test thread.
struct PlannedWrite {
    grant: crate::auth::TransferGrant,
    expected: u64,
    envelope: VaultEnvelope,
    proof: crate::store::ProvenWrite,
}

/// Plans the proven write of `envelope` over `expected`, as a device would
/// sign it and the host would check its chain (a create comes from an
/// admission by [`ACCOUNT`] and carries [`test_wrap`]).
fn plan_write(
    plugin: &SecretsAgentPlugin,
    key: &VaultKey,
    expected: u64,
    envelope: VaultEnvelope,
) -> PlannedWrite {
    let wrap = (expected == 0).then(|| test_wrap(&envelope));
    let signed = upload(key, &envelope, expected, wrap.as_deref());
    let proof = if expected == 0 {
        let origin = crate::create_keys::CreateOrigin::for_tests(
            ACCOUNT,
            create_signer().public().sha256(),
            TestCreateKeys::GENESIS,
            test_create_keys(),
        );
        signed.proven_create(key, origin)
    } else {
        signed.proven(key, expected)
    }
    .expect("proven");
    let grant = plugin
        .owner_grant(
            &envelope.vault_id,
            TransferAction::Write,
            Some(expected),
            &envelope.request_id,
            NOW,
        )
        .expect("grant");
    PlannedWrite {
        grant,
        expected,
        envelope,
        proof,
    }
}

/// `owner_head` answers from one snapshot: while creates land, a reply that
/// says "no vault yet" never carries a write key or wrap, and a reply for the
/// vault always does. Before, the head and the key/wrap were two reads, and a
/// create landing between them gave generation 0 with the new key (Neon
/// review of jsec-node-host, P2-3). A stress test: each create is one chance
/// to land between the reads, and there are many.
#[test]
fn owner_head_never_mixes_a_missing_vault_with_its_key() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    enable(&mut plugin);
    let key = VaultKey::generate().expect("key");
    let planned: Vec<PlannedWrite> = (0..150)
        .map(|index| {
            let vault_id = VaultId::generate().expect("id");
            let env =
                seal_vault_envelope(&vault_id, 1, &key, &format!("c{index}"), b"x").expect("seal");
            plan_write(&plugin, &key, 0, env)
        })
        .collect();
    let ids: Vec<VaultId> = planned
        .iter()
        .map(|write| write.envelope.vault_id.clone())
        .collect();
    let store = plugin.store().clone();
    let (ready, go) = std::sync::mpsc::channel::<()>();
    let writer = std::thread::spawn(move || {
        for write in planned {
            go.recv().expect("reader ready");
            store
                .put_proven(
                    &write.grant,
                    write.expected,
                    &write.envelope,
                    &write.proof,
                    NOW,
                )
                .expect("create");
        }
    });
    for vault_id in &ids {
        ready.send(()).expect("writer alive");
        let input = serde_json::to_vec(&OwnerVaultRequest {
            vault_id: vault_id.clone(),
        })
        .expect("encode");
        loop {
            let head: OwnerVaultHead = serde_json::from_slice(
                &plugin
                    .call_at(VAULT_OWNER_HEAD_ACTION, &input, NOW)
                    .expect("head"),
            )
            .expect("reply");
            if head.generation == 0 {
                assert_eq!(
                    (head.write_public_key, head.wrap, head.ciphertext_sha256),
                    (None, None, None),
                    "a missing vault came with a key or wrap"
                );
            } else {
                assert!(head.write_public_key.is_some() && head.wrap.is_some());
                break;
            }
        }
    }
    writer.join().expect("writer");
}

/// A vault's listed size is the size of the generation listed with it, while
/// writes of other sizes land. Before, the size was a `stat` and the
/// generation a second read, so one could come from the next file (P2-3). A
/// stress test, like the one above.
#[test]
fn a_listed_size_belongs_to_its_generation() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    enable(&mut plugin);
    let key = VaultKey::generate().expect("key");
    let vault_id = VaultId::generate().expect("id");
    let last = 300u64;
    let mut sizes = std::collections::HashMap::new();
    let planned: Vec<PlannedWrite> = (1..=last)
        .map(|generation| {
            // Every other generation is about 1 KiB longer, so a mixed reply shows.
            let payload = vec![b'p'; if generation % 2 == 0 { 1200 } else { 10 }];
            let env = seal_vault_envelope(
                &vault_id,
                generation,
                &key,
                &format!("g{generation}"),
                &payload,
            )
            .expect("seal");
            sizes.insert(
                generation,
                u64::try_from(serde_json::to_vec(&env).expect("encode").len()).expect("size"),
            );
            plan_write(&plugin, &key, generation - 1, env)
        })
        .collect();
    let mut planned = planned.into_iter();
    let first = planned.next().expect("create");
    let store = plugin.store().clone();
    store
        .put_proven(&first.grant, 0, &first.envelope, &first.proof, NOW)
        .expect("create");
    let writer = std::thread::spawn(move || {
        for write in planned {
            store
                .put_proven(
                    &write.grant,
                    write.expected,
                    &write.envelope,
                    &write.proof,
                    NOW,
                )
                .expect("write");
        }
    });
    loop {
        let vault = plugin
            .store()
            .stored_vault(&vault_id)
            .expect("read")
            .expect("vault");
        assert_eq!(
            Some(&vault.size_bytes),
            sizes.get(&vault.generation),
            "generation {} listed with another file's size",
            vault.generation
        );
        if vault.generation == last {
            break;
        }
    }
    writer.join().expect("writer");
}

/// The component switch is the server's word, so it never sets the role
/// (D491, U5): switching on is refused and leaves the role off, switching off
/// is refused and leaves a granted role on. Only the role source decides.
#[test]
fn the_component_switch_never_sets_the_role() {
    use infraternal_plugin_api::ComponentPlugin as _;
    let state = tempfile::tempdir().expect("state");
    let off = hosted(state.path());
    let on = hosted(state.path()).with_role_source(SwitchedRoles::granted());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        assert!(
            off.set_enabled(true).await.is_err(),
            "the switch turned the role on"
        );
        assert!(
            on.set_enabled(false).await.is_err(),
            "the switch turned the role off"
        );
    });
    assert!(!off.store().is_role_enabled());
    assert!(on.store().is_role_enabled());
}

/// A role source a test can switch: the stand-in for U5's signed role tag
/// (see [`crate::role_source`]).
#[derive(Default)]
struct SwitchedRoles(std::sync::atomic::AtomicBool);

impl SwitchedRoles {
    /// A source that grants the role from the start.
    fn granted() -> std::sync::Arc<Self> {
        let roles = std::sync::Arc::new(Self::default());
        roles.set(true);
        roles
    }

    /// Grants (`true`) or withdraws (`false`) the role from now on.
    fn set(&self, holds: bool) {
        self.0.store(holds, std::sync::atomic::Ordering::Release);
    }
}

impl crate::role_source::RoleSource for SwitchedRoles {
    /// The last value [`SwitchedRoles::set`] stored.
    fn holds_secrets_role(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// Lists the host's vaults through the owner action.
fn owner_list(plugin: &mut SecretsAgentPlugin) -> Result<Vec<u8>, PluginError> {
    plugin.call_at(VAULT_OWNER_LIST_ACTION, b"{}", NOW)
}

/// The role is off on a host until its role source grants it. The default
/// source ([`NoSignedRoles`](crate::role_source::NoSignedRoles), until U5's
/// signed role tags land) never does, so a sync leaves it off and the owner
/// actions are refused (#830, U5, D491).
#[test]
fn the_role_is_off_until_its_source_grants_it() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    plugin.sync_role();
    assert!(
        !plugin.store().is_role_enabled(),
        "the default source granted the role"
    );
    assert_eq!(owner_list(&mut plugin), Err(PluginError::Rejected));

    let mut plugin = hosted(state.path())
        .with_role_source(std::sync::Arc::new(crate::role_source::NoSignedRoles));
    assert!(
        !plugin.store().is_role_enabled(),
        "no signed roles granted the role"
    );
    assert_eq!(owner_list(&mut plugin), Err(PluginError::Rejected));
}

/// A source that grants the role makes the owner actions work: a vault is
/// created, read back and listed (#830, U5).
#[test]
fn a_source_that_grants_the_role_serves_owner_actions() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path()).with_role_source(SwitchedRoles::granted());
    assert!(plugin.store().is_role_enabled());
    let vault_id = VaultId::generate().expect("id");
    let key = VaultKey::generate().expect("key");
    let envelope = sealed(&vault_id, &key, 1, "w1");
    owner_put(&mut plugin, 0, &envelope, &key).expect("create");
    assert_eq!(owner_get(&mut plugin, &vault_id).expect("read"), envelope);
    let listed: serde_json::Value =
        serde_json::from_slice(&owner_list(&mut plugin).expect("list")).expect("JSON list");
    assert_eq!(listed["vaults"][0]["vault_id"], vault_id.as_str());
}

/// Once the source withdraws the role, the next sync stops the host serving:
/// every owner action is refused, and a vault it stored stays on disk (U5 §6:
/// a host stops accepting writes the moment it verifies a generation that
/// removes its tag).
#[test]
fn owner_actions_are_refused_once_the_source_withdraws_the_role() {
    let state = tempfile::tempdir().expect("state");
    let roles = SwitchedRoles::granted();
    let mut plugin = hosted(state.path()).with_role_source(roles.clone());
    let vault_id = VaultId::generate().expect("id");
    let key = VaultKey::generate().expect("key");
    let envelope = sealed(&vault_id, &key, 1, "w1");
    owner_put(&mut plugin, 0, &envelope, &key).expect("create");

    roles.set(false);
    plugin.sync_role();
    assert!(
        !plugin.store().is_role_enabled(),
        "the withdrawn role still serves"
    );
    assert_eq!(owner_list(&mut plugin), Err(PluginError::Rejected));
    assert!(owner_get(&mut plugin, &vault_id).is_err(), "read while off");
    let next = sealed(&vault_id, &key, 2, "w2");
    assert!(
        owner_put(&mut plugin, 1, &next, &key).is_err(),
        "wrote while off"
    );
    assert!(plugin.store().envelope_path(&vault_id).exists());
}

/// Two role syncs never interleave: while one sync holds an answer it read
/// but has not applied, a second sync waits for it instead of running, so
/// an older answer is never applied after a newer one and the store ends up
/// matching the source (Neon re-review of jsec-node-host, P3-a, carried over
/// from the removed server-driven switch to the role source).
///
/// Deterministic, with no timed waits: the probe holds the first sync after
/// it read "on" until the second sync (run after the source changed to
/// "off") reports either that it is waiting for the lock or that it already
/// finished.
#[test]
fn role_syncs_never_apply_a_stale_answer() {
    use crate::plugin::RoleStep;
    use std::sync::{Arc, Mutex, atomic::AtomicUsize, mpsc};
    let state = tempfile::tempdir().expect("state");
    let roles = SwitchedRoles::granted();
    let (paused_tx, paused_rx) = mpsc::channel::<()>();
    let (seen_tx, seen_rx) = mpsc::channel::<&'static str>();
    let paused_tx = Mutex::new(paused_tx);
    let seen_rx = Mutex::new(seen_rx);
    let first_seen = Arc::new(Mutex::new(None));
    let waiting_tx = Mutex::new(seen_tx.clone());
    let first = Arc::clone(&first_seen);
    let reads = AtomicUsize::new(0);
    // Only the first sync under test pauses; `armed` is set once the plugin
    // is built, so building it (which syncs too) runs straight through.
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let armed_in_probe = Arc::clone(&armed);
    let probe = move |step: RoleStep| match step {
        RoleStep::SourceRead
            if armed_in_probe.load(std::sync::atomic::Ordering::Acquire)
                && reads.fetch_add(1, std::sync::atomic::Ordering::AcqRel) == 0 =>
        {
            paused_tx
                .lock()
                .expect("paused")
                .send(())
                .expect("send paused");
            let seen = seen_rx
                .lock()
                .expect("seen")
                .recv()
                .expect("the second sync vanished");
            *first.lock().expect("first") = Some(seen);
        }
        RoleStep::Waiting => {
            waiting_tx
                .lock()
                .expect("waiting")
                .send("waiting")
                .expect("send waiting");
        }
        RoleStep::SourceRead => {}
    };
    let plugin = hosted(state.path())
        .with_role_probe(Arc::new(probe))
        .with_role_source(roles.clone());
    armed.store(true, std::sync::atomic::Ordering::Release);
    std::thread::scope(|scope| {
        let first_sync = plugin.clone();
        let reading_on = scope.spawn(move || first_sync.sync_role());
        paused_rx.recv().expect("the first sync never paused");
        roles.set(false);
        let second_sync = plugin.clone();
        let reading_off = scope.spawn(move || {
            second_sync.sync_role();
            let _ = seen_tx.send("finished");
        });
        reading_on.join().expect("first sync");
        reading_off.join().expect("second sync");
    });
    assert_eq!(
        *first_seen.lock().expect("first"),
        Some("waiting"),
        "the second sync ran while the first held an unapplied answer"
    );
    assert!(
        !plugin.store().is_role_enabled(),
        "an older answer was applied after a newer one"
    );
}

/// Staging files a crash left beside the key (`.authority.*.tmp`) are
/// removed when the plugin is built; other files stay (Neon review of
/// jsec-node-host, P3-3).
#[test]
fn stale_key_staging_files_are_swept_at_start() {
    let state = tempfile::tempdir().expect("state");
    drop(hosted(state.path()));
    let base = state.path().join(SECRETS_DIR);
    let leftover = base.join(".authority.0123456789abcdef.tmp");
    std::fs::write(&leftover, b"left by a crash").expect("stale file");
    let kept = base.join("notes.tmp");
    std::fs::write(&kept, b"").expect("other file");
    drop(hosted(state.path()));
    assert!(
        !leftover.exists(),
        "{} survived the start",
        leftover.display()
    );
    assert!(kept.exists(), "a file that is not ours was removed");
    assert!(base.join(AUTHORITY_FILE).exists());
}

/// No file on disk turns the role on: a `role-enabled` marker an earlier
/// build of this branch wrote (before the role came from the U5 signed role
/// tag) is ignored when the plugin is built, so the role stays off and the
/// owner actions are refused (#830, D491).
#[test]
fn a_role_file_on_disk_never_turns_the_role_on() {
    let state = tempfile::tempdir().expect("state");
    drop(hosted(state.path()));
    std::fs::write(state.path().join(SECRETS_DIR).join("role-enabled"), b"").expect("old marker");
    let mut plugin = hosted(state.path());
    assert!(
        !plugin.store().is_role_enabled(),
        "a file on disk turned the role on"
    );
    assert_eq!(owner_list(&mut plugin), Err(PluginError::Rejected));
}

/// A create sent again is an idempotent retry only with the wrap that was
/// stored; the same envelope and key with another wrap, even with a valid
/// proof over it, is refused and the stored wrap stays (P3-3).
#[test]
fn a_create_retry_with_another_wrap_is_refused() {
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    enable(&mut plugin);
    let key = VaultKey::generate().expect("key");
    let vault_id = VaultId::generate().expect("id");
    let first = sealed(&vault_id, &key, 1, "w1");
    let stored = test_wrap(&first);
    send(&mut plugin, 0, &upload(&key, &first, 0, Some(&stored))).expect("create");
    // The same create again after a lost reply, keyless and not admitted
    // again, is fine.
    let retry = send_requests(
        &mut plugin,
        upload(&key, &first, 0, Some(&stored)).requests(0),
    )
    .expect("retry");
    assert!(retry.committed);

    let mut other: crate::unlock::VaultKeyWrap = serde_json::from_str(&stored).expect("wrap");
    other.salt = B64.encode([9u8; 32]);
    let other = serde_json::to_string(&other).expect("encode");
    assert_eq!(
        send_requests(
            &mut plugin,
            upload(&key, &first, 0, Some(&other)).requests(0)
        )
        .err(),
        Some(PluginError::Rejected)
    );
    let kept = plugin
        .store()
        .stored_vault(&vault_id)
        .expect("read")
        .expect("vault");
    assert_eq!(kept.wrap, Some(stored));
}

/// No action switches the `secrets` role (D491, U5): the action that did,
/// `secrets.role.set`, is neither public nor a control action, and a call to
/// it is an unknown action that leaves the role off. The control actions
/// are exactly the five owner actions.
#[test]
fn no_action_switches_the_role() {
    use crate::owner::{
        VAULT_OWNER_GET_CHUNK_ACTION, VAULT_OWNER_HEAD_ACTION, VAULT_OWNER_LIST_ACTION,
        VAULT_OWNER_PUT_CHUNK_ACTION,
    };
    use infraternal_plugin_api::AgentPlugin as _;
    const REMOVED: &str = "secrets.role.set";
    let state = tempfile::tempdir().expect("state");
    let mut plugin = hosted(state.path());
    assert!(
        !plugin
            .descriptor()
            .actions
            .iter()
            .any(|action| action.id == REMOVED)
    );
    let controls: Vec<_> = plugin
        .control_actions()
        .iter()
        .map(|action| action.id)
        .collect();
    assert_eq!(
        controls,
        [
            VAULT_OWNER_LIST_ACTION,
            VAULT_OWNER_HEAD_ACTION,
            VAULT_OWNER_GET_CHUNK_ACTION,
            VAULT_OWNER_PUT_CHUNK_ACTION,
            VAULT_OWNER_CREATE_ACTION,
        ]
    );
    assert_eq!(
        plugin.call_at(REMOVED, br#"{"enabled":true}"#, NOW),
        Err(PluginError::UnknownAction)
    );
    assert!(!plugin.store().is_role_enabled());
}

/// Bytes this process has read through `read` calls so far (`rchar` in
/// `/proc/self/io`).
#[cfg(target_os = "linux")]
fn bytes_read_so_far() -> u64 {
    let io = std::fs::read_to_string("/proc/self/io").expect("proc io");
    io.lines()
        .find_map(|line| line.strip_prefix("rchar: "))
        .and_then(|value| value.trim().parse().ok())
        .expect("rchar")
}

/// A vault's side files are read with a bound: a damaged 64 MiB `.wrap` or
/// `.wkey` is refused after reading a few KiB, not loaded whole first (Neon
/// review of jsec-node-host, P3-2). Measured with the kernel's count of bytes
/// read, with a wide margin for other tests reading at the same time.
#[cfg(target_os = "linux")]
#[test]
fn damaged_side_files_are_refused_after_a_bounded_read() {
    const HUGE: u64 = 64 << 20;
    for suffix in ["wrap", "wkey"] {
        let fx = proven();
        let path = fx
            .plugin
            .store()
            .root_dir()
            .join(format!("{}.{suffix}", fx.vault_id.as_str()));
        // Sparse: no disk is used, but a plain read returns every byte.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("side file")
            .set_len(HUGE)
            .expect("grow");
        let before = bytes_read_so_far();
        assert!(fx.plugin.store().stored_vault(&fx.vault_id).is_err());
        let read = bytes_read_so_far() - before;
        assert!(
            read < HUGE / 4,
            "{suffix}: read {read} bytes of a {HUGE}-byte side file"
        );
    }
}

/// A FIFO in place of a side file is refused without blocking (P3-2).
#[test]
fn a_fifo_side_file_is_refused_without_blocking() {
    use std::os::unix::fs::OpenOptionsExt as _;
    let fx = proven();
    let path = fx
        .plugin
        .store()
        .root_dir()
        .join(format!("{}.wkey", fx.vault_id.as_str()));
    std::fs::remove_file(&path).expect("remove key");
    nix::unistd::mkfifo(
        &path,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .expect("fifo");
    let (done, finished) = std::sync::mpsc::channel();
    let store = fx.plugin.store().clone();
    let vault_id = fx.vault_id.clone();
    std::thread::spawn(move || {
        let _ = done.send(store.stored_vault(&vault_id).is_err());
    });
    // A generous deadlock guard, not a speed claim.
    let Ok(refused) = finished.recv_timeout(std::time::Duration::from_secs(30)) else {
        // Release the blocked reader so the test process can end.
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(&path);
        panic!("reading a side file blocked on a FIFO");
    };
    assert!(refused, "a FIFO was read as a write key");
}

/// The owner actions mint an `owner` grant, so they are host control actions: the public descriptor (plugins.sock, the generated
/// CLI and API discovery) lists none of them, and `control_actions` lists all
/// five (#830, Neon re-review P1).
#[test]
fn owner_actions_are_host_control_actions() {
    use crate::owner::{
        VAULT_OWNER_GET_CHUNK_ACTION, VAULT_OWNER_HEAD_ACTION, VAULT_OWNER_LIST_ACTION,
        VAULT_OWNER_PUT_CHUNK_ACTION,
    };
    use infraternal_plugin_api::AgentPlugin as _;
    let state = tempfile::tempdir().expect("state");
    let plugin = hosted(state.path());
    for id in [
        VAULT_OWNER_LIST_ACTION,
        VAULT_OWNER_HEAD_ACTION,
        VAULT_OWNER_GET_CHUNK_ACTION,
        VAULT_OWNER_PUT_CHUNK_ACTION,
        VAULT_OWNER_CREATE_ACTION,
    ] {
        assert!(
            !plugin
                .descriptor()
                .actions
                .iter()
                .any(|action| action.id == id),
            "{id} is listed as a public action"
        );
        assert!(
            plugin
                .control_actions()
                .iter()
                .any(|action| action.id == id),
            "{id} is missing from the control actions"
        );
    }
}
