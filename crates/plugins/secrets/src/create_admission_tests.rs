//! Admitted creates on a hosted Secrets plugin (#830, D434, contracts/secrets-create.md).
//!
//! Each test builds the plugin an infraternal agent hosts, on a fresh temporary state folder,
//! with the role granted and a test create key source that pins [`ACCOUNT`]'s create key. The
//! tests call [`SecretsAgentPlugin::admit_create`] where they assert which refusal of section 9
//! fired, and the action itself where they assert what reaches the wire (always the generic
//! `Rejected`). Chunks travel through `secrets.vault.owner_put_chunk`, as a device sends them.

use super::*;
use crate::{
    create_statement::{CreatePublicKey, CreateSigningKey},
    envelope::{VaultEnvelope, VaultKey, seal_vault_envelope},
    owner::{LOCAL_NODE_ID, NodeKeyOwner, OwnerPutChunkRequest, VAULT_OWNER_PUT_CHUNK_ACTION},
    plugin::PutChunkResponse,
    role_source::RoleSource,
    store::{SecretsNodeStore, StorageLimits},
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
/// [`NOW`] as the unsigned clock a statement's `not_after` is compared with.
const NOW_U: u64 = 1_800_000_000;
/// The account whose create key the test source pins.
const ACCOUNT: [u8; 16] = [0x5a; 16];
/// A second account, pinned only where a test says so.
const OTHER_ACCOUNT: [u8; 16] = [0x6a; 16];

/// A role source that always grants the role (the stand-in for U5's signed role tag).
struct Granted;

impl RoleSource for Granted {
    /// Always `true`.
    fn holds_secrets_role(&self) -> bool {
        true
    }
}

/// The create key of `account`, derived from a fixed account key per account.
fn signer_for(account: &[u8; 16]) -> CreateSigningKey {
    CreateSigningKey::derive(&AccountDek::from_bytes([account[0]; 32]), account)
}

/// [`ACCOUNT`]'s create key.
fn signer() -> CreateSigningKey {
    signer_for(&ACCOUNT)
}

/// A hosted plugin and the create key source it reads.
struct Host {
    /// Holds the state folder for the test's lifetime.
    state: tempfile::TempDir,
    /// The plugin, built as an infraternal agent builds it.
    plugin: SecretsAgentPlugin,
    /// The source, so a test can change pins or the genesis.
    keys: Arc<TestCreateKeys>,
}

/// A source that pins [`ACCOUNT`]'s create key.
fn pinned_keys() -> Arc<TestCreateKeys> {
    let keys = Arc::new(TestCreateKeys::default());
    assert!(keys.pin(ACCOUNT, &signer().public()), "pin");
    keys
}

/// The hosted plugin on `state`, role granted, reading `keys`.
fn hosted_on(state: &Path, keys: &Arc<TestCreateKeys>) -> SecretsAgentPlugin {
    SecretsAgentPlugin::for_node(state)
        .expect("hosted plugin")
        .with_role_source(Arc::new(Granted))
        .with_create_keys(Arc::clone(keys) as Arc<dyn CreateKeySource>)
}

/// A fresh host with [`pinned_keys`].
fn host() -> Host {
    let state = tempfile::tempdir().expect("state");
    let keys = pinned_keys();
    let plugin = hosted_on(state.path(), &keys);
    Host {
        state,
        plugin,
        keys,
    }
}

/// A fresh host whose store keeps at most `vaults` vaults.
fn host_with_vault_cap(vaults: usize) -> Host {
    let state = tempfile::tempdir().expect("state");
    let authority = crate::TransferAuthority::from_bytes([0x44u8; 32]);
    let store = SecretsNodeStore::with_limits(
        LOCAL_NODE_ID,
        state.path().join("vaults"),
        authority.clone(),
        StorageLimits {
            vaults,
            ..StorageLimits::default()
        },
    );
    let keys = pinned_keys();
    let plugin = SecretsAgentPlugin::new(store)
        .with_owner_authority(Arc::new(NodeKeyOwner::new(authority)))
        .with_role_source(Arc::new(Granted))
        .with_create_keys(Arc::clone(&keys) as Arc<dyn CreateKeySource>);
    Host {
        state,
        plugin,
        keys,
    }
}

/// A new vault a device is about to create: its key, first envelope and signed upload.
struct NewVault {
    /// The vault's key.
    key: VaultKey,
    /// Its generation 1 envelope.
    envelope: VaultEnvelope,
    /// The create upload, cut as a device cuts it, with [`wrap_for`] on its last chunk.
    upload: OwnerUpload,
}

/// Seals a vault of about 12 KiB (several chunks).
fn sealed(vault_id: &VaultId, key: &VaultKey, request_id: &str) -> VaultEnvelope {
    let payload = b"create-admission-plaintext".repeat(450);
    seal_vault_envelope(vault_id, 1, key, request_id, &payload).expect("seal")
}

/// A stand-in key wrap for `envelope`'s vault, of the shape a client sends.
fn wrap_for(envelope: &VaultEnvelope, salt: u8) -> String {
    serde_json::to_string(&crate::unlock::VaultKeyWrap {
        version: 1,
        vault_id: envelope.vault_id.clone(),
        account_key_binding: envelope.account_key_binding.clone(),
        salt: B64.encode([salt; 32]),
        nonce: B64.encode([2u8; 12]),
        ciphertext: B64.encode([3u8; 48]),
    })
    .expect("encode wrap")
}

/// A fresh vault ID and key, sealed and signed as a create.
fn new_vault() -> NewVault {
    let vault_id = VaultId::generate().expect("id");
    let key = VaultKey::generate().expect("key");
    let envelope = sealed(&vault_id, &key, "c1");
    let upload =
        sign_owner_upload(&key, &envelope, 0, Some(&wrap_for(&envelope, 1))).expect("sign");
    NewVault {
        key,
        envelope,
        upload,
    }
}

/// The create request for `vault`, signed by [`ACCOUNT`] for the source's genesis and host.
fn request(vault: &NewVault, not_after: u64) -> OwnerCreateRequest {
    sign_create_request(
        &signer(),
        &TestCreateKeys::GENESIS,
        &ACCOUNT,
        &TestCreateKeys::HOST,
        &vault.upload.vault_id,
        &vault.upload.public_key,
        not_after,
    )
    .expect("sign create")
}

/// Runs the admit checks on `request` at `now`.
fn admit_at(
    plugin: &SecretsAgentPlugin,
    request: &OwnerCreateRequest,
    now: i64,
) -> Result<OwnerCreateResponse, CreateRefusal> {
    plugin.admit_create(&serde_json::to_vec(request).expect("encode"), now)
}

/// Runs the admit checks on `request` at [`NOW`].
fn admit(
    plugin: &SecretsAgentPlugin,
    request: &OwnerCreateRequest,
) -> Result<OwnerCreateResponse, CreateRefusal> {
    admit_at(plugin, request, NOW)
}

/// Chunk 0 of `vault`, cut small and carrying its write key: the request a host must refuse
/// by the no-key rule (`not_admitted`, contracts/secrets-create.md section 6). The cut is small
/// so the keyed request stays inside [`infraternal_plugin_api::MAX_ACTION_BYTES`]; a full
/// 2,048-byte chunk 0 plus its proof and key is over 8 KiB and is refused by size before that
/// rule runs, which would leave the rule untested.
fn keyed_chunk_zero(vault: &NewVault) -> Vec<OwnerPutChunkRequest> {
    let upload = sign_owner_upload_cut(
        &vault.key,
        &vault.envelope,
        0,
        Some(&wrap_for(&vault.envelope, 1)),
        64,
        crate::plugin::MAX_VAULT_CHUNK_BYTES,
    )
    .expect("sign");
    assert_eq!(upload.public_key, vault.upload.public_key, "same write key");
    let mut keyed = upload.requests(0);
    keyed.truncate(1);
    keyed[0].write_public_key = Some(upload.public_key.clone());
    let size = serde_json::to_vec(&keyed[0]).expect("encode").len();
    assert!(
        size <= infraternal_plugin_api::MAX_ACTION_BYTES,
        "the keyed chunk 0 is {size} bytes and would be refused by size"
    );
    keyed
}

/// Sends these chunk requests in order at `now`; the reply that committed, or the last one.
fn send_at(
    plugin: &mut SecretsAgentPlugin,
    requests: Vec<OwnerPutChunkRequest>,
    now: i64,
) -> Result<PutChunkResponse, PluginError> {
    let mut last = None;
    for request in requests {
        let input = serde_json::to_vec(&request).expect("encode");
        let reply = plugin.call_at(VAULT_OWNER_PUT_CHUNK_ACTION, &input, now)?;
        let reply: PutChunkResponse = serde_json::from_slice(&reply).expect("reply");
        if reply.committed {
            return Ok(reply);
        }
        last = Some(reply);
    }
    Ok(last.expect("at least one chunk"))
}

/// Sends every chunk of `upload` as a create at [`NOW`].
fn send(
    plugin: &mut SecretsAgentPlugin,
    upload: &OwnerUpload,
) -> Result<PutChunkResponse, PluginError> {
    send_at(plugin, upload.requests(0), NOW)
}

/// Sends only chunk 0 of `upload` as a create at [`NOW`].
fn send_first(
    plugin: &mut SecretsAgentPlugin,
    upload: &OwnerUpload,
) -> Result<PutChunkResponse, PluginError> {
    send_at(
        plugin,
        upload.requests(0).into_iter().take(1).collect(),
        NOW,
    )
}

/// Whether `vault` is stored on `plugin`'s host.
fn stored(plugin: &SecretsAgentPlugin, vault: &NewVault) -> bool {
    plugin
        .store()
        .vault_exists(&vault.upload.vault_id)
        .expect("exists")
}

/// The number of live admissions and of held spent entries.
fn counts(plugin: &SecretsAgentPlugin) -> (usize, usize) {
    let staging = plugin.store().staging().lock().expect("staging");
    (
        staging.creates.admission_count(),
        staging.creates.spent_len(),
    )
}

/// The admitted path: the admission lives `min(not_after, now + 120)`, chunk 0 consumes it, the
/// create commits, and its spent entry is dropped; the same statement then finds the vault
/// (`exists`).
#[test]
fn an_admitted_create_commits_and_drops_its_spent_entry() {
    let mut host = host();
    let vault = new_vault();
    let create = request(&vault, NOW_U + 600);
    let admitted = admit(&host.plugin, &create).expect("admit");
    assert_eq!(admitted.vault_id, vault.upload.vault_id);
    assert_eq!(admitted.expires_at, NOW_U + 120);
    assert_eq!(counts(&host.plugin), (1, 1));
    send_first(&mut host.plugin, &vault.upload).expect("chunk 0");
    assert_eq!(
        counts(&host.plugin),
        (0, 1),
        "chunk 0 consumes the admission"
    );
    let reply = send(&mut host.plugin, &vault.upload).expect("create");
    assert!(reply.committed);
    assert!(stored(&host.plugin, &vault));
    assert_eq!(
        counts(&host.plugin),
        (0, 0),
        "the commit drops the spent entry"
    );
    assert_eq!(admit(&host.plugin, &create), Err(CreateRefusal::Exists));
}

/// An admission lapses at `not_after` when that comes before `now + 120`.
#[test]
fn an_admission_lapses_at_not_after_when_sooner() {
    let host = host();
    let vault = new_vault();
    let admitted = admit(&host.plugin, &request(&vault, NOW_U + 30)).expect("admit");
    assert_eq!(admitted.expires_at, NOW_U + 30);
}

/// With the role off, or on a plugin that serves no owner calls, every admit is `role_off`.
#[test]
fn an_admit_without_the_role_is_role_off() {
    let host = host();
    let vault = new_vault();
    let create = request(&vault, NOW_U + 600);
    host.plugin.store().set_role_enabled(false);
    assert_eq!(admit(&host.plugin, &create), Err(CreateRefusal::RoleOff));

    let store = SecretsNodeStore::new(
        LOCAL_NODE_ID,
        host.state.path().join("other"),
        crate::TransferAuthority::from_bytes([0x45u8; 32]),
    );
    store.set_role_enabled(true);
    let no_owner = SecretsAgentPlugin::new(store).with_create_keys(pinned_keys());
    assert_eq!(admit(&no_owner, &create), Err(CreateRefusal::RoleOff));
}

/// The JSON of `request` with `edit` applied to it as a JSON object.
fn edited(
    request: &OwnerCreateRequest,
    edit: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
) -> Vec<u8> {
    let mut value = serde_json::to_value(request).expect("value");
    edit(value.as_object_mut().expect("object"));
    serde_json::to_vec(&value).expect("encode")
}

/// Every field rule of section 5 check 2 refuses as `malformed`: an unknown or missing field,
/// a non-canonical account, `not_after` past 2^53 - 1, a key that is a half alone or truncated
/// or has a weak Ed25519 half, and a signature that is a half alone, truncated or padded.
#[test]
fn every_field_rule_refuses_as_malformed() {
    let host = host();
    let vault = new_vault();
    let create = request(&vault, NOW_U + 600);
    let key = B64.decode(&create.write_public_key).expect("key");
    let signature = B64.decode(&create.create_signature).expect("signature");
    let ed25519_at = key.len() - 32;
    let mut weak = key.clone();
    weak[ed25519_at..].fill(0);
    weak[ed25519_at] = 1;
    let text = |name: &'static str, value: String| {
        move |object: &mut serde_json::Map<String, serde_json::Value>| {
            object.insert(name.to_owned(), serde_json::Value::String(value));
        }
    };
    let account = account_to_text(&ACCOUNT);
    let cases: Vec<Vec<u8>> = vec![
        edited(&create, |object| {
            object.insert("extra".to_owned(), serde_json::Value::Bool(true));
        }),
        edited(&create, |object| {
            object.remove("not_after");
        }),
        edited(&create, text("account", account.to_uppercase())),
        edited(&create, text("account", format!("{{{account}}}"))),
        edited(&create, text("account", account.replace('-', ""))),
        edited(&create, text("account", account[..35].to_owned())),
        edited(&create, |object| {
            object.insert("not_after".to_owned(), serde_json::json!(MAX_NOT_AFTER + 1));
        }),
        edited(
            &create,
            text("write_public_key", B64.encode(&key[..ed25519_at])),
        ),
        edited(
            &create,
            text("write_public_key", B64.encode(&key[ed25519_at..])),
        ),
        edited(
            &create,
            text("write_public_key", B64.encode(&key[..key.len() - 1])),
        ),
        edited(&create, text("write_public_key", B64.encode(&weak))),
        edited(
            &create,
            text("create_signature", B64.encode(&signature[..64])),
        ),
        edited(
            &create,
            text("create_signature", B64.encode(&signature[64..])),
        ),
        edited(
            &create,
            text(
                "create_signature",
                B64.encode(&signature[..signature.len() - 1]),
            ),
        ),
        edited(
            &create,
            text("create_signature", format!("{}=", create.create_signature)),
        ),
        b"not json".to_vec(),
    ];
    for (index, input) in cases.iter().enumerate() {
        assert_eq!(
            host.plugin.admit_create(input, NOW),
            Err(CreateRefusal::Malformed),
            "case {index}"
        );
    }
    // The unedited request admits, so each case failed for its edit.
    assert!(admit(&host.plugin, &create).is_ok());
}

/// The time window on the host's clock: `now == not_after` and `not_after == now + 3600`
/// admit; a second past `not_after` is `expired`, a second further than an hour is
/// `not_after_too_far`, and a clock before 1970 is `expired`.
#[test]
fn the_time_window_has_exact_edges() {
    let host = host();
    let at_edge = request(&new_vault(), NOW_U);
    assert!(admit(&host.plugin, &at_edge).is_ok());
    let past = request(&new_vault(), NOW_U - 1);
    assert_eq!(admit(&host.plugin, &past), Err(CreateRefusal::Expired));
    let far_edge = request(&new_vault(), NOW_U + 3600);
    assert!(admit(&host.plugin, &far_edge).is_ok());
    let too_far = request(&new_vault(), NOW_U + 3601);
    assert_eq!(
        admit(&host.plugin, &too_far),
        Err(CreateRefusal::NotAfterTooFar)
    );
    let any = request(&new_vault(), NOW_U + 600);
    assert_eq!(
        admit_at(&host.plugin, &any, -1),
        Err(CreateRefusal::Expired)
    );
}

/// With no create key for the account, no genesis, or the default source, every admit is
/// `no_create_key` (fail closed, section 8).
#[test]
fn an_admit_without_a_pin_or_genesis_is_no_create_key() {
    let state = tempfile::tempdir().expect("state");
    let default = SecretsAgentPlugin::for_node(state.path())
        .expect("plugin")
        .with_role_source(Arc::new(Granted));
    let vault = new_vault();
    let create = request(&vault, NOW_U + 600);
    assert_eq!(admit(&default, &create), Err(CreateRefusal::NoCreateKey));

    let host = host();
    let unpinned = sign_create_request(
        &signer_for(&OTHER_ACCOUNT),
        &TestCreateKeys::GENESIS,
        &OTHER_ACCOUNT,
        &TestCreateKeys::HOST,
        &vault.upload.vault_id,
        &vault.upload.public_key,
        NOW_U + 600,
    )
    .expect("sign");
    assert_eq!(
        admit(&host.plugin, &unpinned),
        Err(CreateRefusal::NoCreateKey)
    );
    host.keys.set_genesis(None);
    assert_eq!(
        admit(&host.plugin, &create),
        Err(CreateRefusal::NoCreateKey)
    );
    host.keys.set_genesis(Some(TestCreateKeys::GENESIS));
    assert!(admit(&host.plugin, &create).is_ok());
}

/// A signature over any statement but the one the host builds is `bad_signature`: another
/// genesis, host, account, vault, write key or `not_after`, another account's key, and the
/// pinned key's signature under the write context instead of the create context.
#[test]
fn a_signature_over_another_statement_is_bad_signature() {
    let host = host();
    let vault = new_vault();
    let other = new_vault();
    let sign = |genesis: &[u8; 64],
                account: &[u8; 16],
                host_id: &[u8; 16],
                target: &NewVault,
                not_after| {
        sign_create_request(
            &signer(),
            genesis,
            account,
            host_id,
            &target.upload.vault_id,
            &target.upload.public_key,
            not_after,
        )
        .expect("sign")
        .create_signature
    };
    let good = request(&vault, NOW_U + 600);
    let with = |signature: String| OwnerCreateRequest {
        create_signature: signature,
        ..good.clone()
    };
    let cases = [
        with(sign(
            &[0x49; 64],
            &ACCOUNT,
            &TestCreateKeys::HOST,
            &vault,
            NOW_U + 600,
        )),
        with(sign(
            &TestCreateKeys::GENESIS,
            &ACCOUNT,
            &[0x49; 16],
            &vault,
            NOW_U + 600,
        )),
        with(sign(
            &TestCreateKeys::GENESIS,
            &OTHER_ACCOUNT,
            &TestCreateKeys::HOST,
            &vault,
            NOW_U + 600,
        )),
        with(sign(
            &TestCreateKeys::GENESIS,
            &ACCOUNT,
            &TestCreateKeys::HOST,
            &vault,
            NOW_U + 601,
        )),
        OwnerCreateRequest {
            vault_id: other.upload.vault_id.clone(),
            ..good.clone()
        },
        OwnerCreateRequest {
            write_public_key: other.upload.public_key.clone(),
            ..good.clone()
        },
        with(
            sign_create_request(
                &signer_for(&OTHER_ACCOUNT),
                &TestCreateKeys::GENESIS,
                &ACCOUNT,
                &TestCreateKeys::HOST,
                &vault.upload.vault_id,
                &vault.upload.public_key,
                NOW_U + 600,
            )
            .expect("sign")
            .create_signature,
        ),
    ];
    for (index, case) in cases.iter().enumerate() {
        assert_eq!(
            admit(&host.plugin, case),
            Err(CreateRefusal::BadSignature),
            "case {index}"
        );
    }
    assert_eq!(
        counts(&host.plugin),
        (0, 0),
        "a refused admit records nothing"
    );
    assert!(admit(&host.plugin, &good).is_ok());
}

/// The create context separates create signatures from write proofs: with a vault's write key
/// pinned as the account's create key, that key's write-context signature over the statement
/// is `bad_signature`.
#[test]
fn a_write_context_signature_is_bad_signature() {
    let host = host();
    let vault = new_vault();
    let writer = WriteSigningKey::derive(&vault.key, &vault.upload.vault_id);
    let as_create =
        CreatePublicKey::from_bytes(Box::new(*writer.public().as_bytes())).expect("same key shape");
    assert!(host.keys.pin(ACCOUNT, &as_create), "pin");
    let good = request(&vault, NOW_U + 600);
    let statement = crate::create_statement::create_statement_message(
        &TestCreateKeys::GENESIS,
        &ACCOUNT,
        &TestCreateKeys::HOST,
        &vault.upload.vault_id,
        &writer.public(),
        NOW_U + 600,
    );
    let forged = OwnerCreateRequest {
        create_signature: writer.prove_write(&statement).expect("prove"),
        ..good
    };
    assert_eq!(
        admit(&host.plugin, &forged),
        Err(CreateRefusal::BadSignature)
    );
}

/// A tombstoned vault ID is `deleted` and a stored one `exists`.
#[test]
fn a_deleted_or_existing_vault_is_refused() {
    let mut host = host();
    let vault = new_vault();
    admit(&host.plugin, &request(&vault, NOW_U + 600)).expect("admit");
    send(&mut host.plugin, &vault.upload).expect("create");
    assert_eq!(
        admit(&host.plugin, &request(&vault, NOW_U + 601)),
        Err(CreateRefusal::Exists)
    );
    host.plugin
        .store()
        .tombstone_vault(&vault.upload.vault_id)
        .expect("delete");
    assert_eq!(
        admit(&host.plugin, &request(&vault, NOW_U + 602)),
        Err(CreateRefusal::Deleted)
    );
}

/// A replay with the same account and key, of the same statement or a new one, is answered
/// with the original `expires_at` and records nothing, both while the admission is live and
/// once chunk 0 turned it into a create upload.
#[test]
fn a_replay_returns_the_original_admission_and_takes_nothing() {
    let mut host = host();
    let vault = new_vault();
    let create = request(&vault, NOW_U + 600);
    let first = admit(&host.plugin, &create).expect("admit");
    let again = admit_at(&host.plugin, &create, NOW + 10).expect("replay");
    assert_eq!(again, first);
    let fresh = admit_at(&host.plugin, &request(&vault, NOW_U + 700), NOW + 20).expect("replay");
    assert_eq!(fresh, first);
    assert_eq!(counts(&host.plugin), (1, 1));
    send_first(&mut host.plugin, &vault.upload).expect("chunk 0");
    let in_flight = admit_at(&host.plugin, &create, NOW + 30).expect("replay");
    assert_eq!(in_flight, first);
    assert_eq!(counts(&host.plugin), (0, 1));
}

/// Another key or another account for a vault with a live admission or create upload is
/// `admission_conflict`.
#[test]
fn another_key_or_account_is_an_admission_conflict() {
    let mut host = host();
    assert!(
        host.keys
            .pin(OTHER_ACCOUNT, &signer_for(&OTHER_ACCOUNT).public()),
        "pin"
    );
    let vault = new_vault();
    admit(&host.plugin, &request(&vault, NOW_U + 600)).expect("admit");
    let other_key = new_vault();
    let same_id_other_key = sign_create_request(
        &signer(),
        &TestCreateKeys::GENESIS,
        &ACCOUNT,
        &TestCreateKeys::HOST,
        &vault.upload.vault_id,
        &other_key.upload.public_key,
        NOW_U + 600,
    )
    .expect("sign");
    let other_account = sign_create_request(
        &signer_for(&OTHER_ACCOUNT),
        &TestCreateKeys::GENESIS,
        &OTHER_ACCOUNT,
        &TestCreateKeys::HOST,
        &vault.upload.vault_id,
        &vault.upload.public_key,
        NOW_U + 600,
    )
    .expect("sign");
    for case in [&same_id_other_key, &other_account] {
        assert_eq!(
            admit(&host.plugin, case),
            Err(CreateRefusal::AdmissionConflict)
        );
    }
    send_first(&mut host.plugin, &vault.upload).expect("chunk 0");
    for case in [&same_id_other_key, &other_account] {
        assert_eq!(
            admit(&host.plugin, case),
            Err(CreateRefusal::AdmissionConflict)
        );
    }
}

/// A statement admits once: after its admission lapses, or the role turned off and on, it is
/// `statement_spent`; once its `not_after` passes it is `expired`.
#[test]
fn a_statement_admits_once() {
    let host = host();
    let vault = new_vault();
    let create = request(&vault, NOW_U + 600);
    admit(&host.plugin, &create).expect("admit");
    assert_eq!(
        admit_at(&host.plugin, &create, NOW + 121),
        Err(CreateRefusal::StatementSpent)
    );
    let other = new_vault();
    let second = request(&other, NOW_U + 600);
    admit(&host.plugin, &second).expect("admit");
    host.plugin.store().set_role_enabled(false);
    host.plugin.store().set_role_enabled(true);
    assert_eq!(
        counts(&host.plugin),
        (0, 2),
        "role off drops admissions, not the spent set"
    );
    assert_eq!(
        admit(&host.plugin, &second),
        Err(CreateRefusal::StatementSpent)
    );
    assert_eq!(
        admit_at(&host.plugin, &second, NOW + 601),
        Err(CreateRefusal::Expired)
    );
    // The same vault under a new statement admits again.
    assert!(admit(&host.plugin, &request(&other, NOW_U + 650)).is_ok());
}

/// A statement whose create upload was dropped (here by a chunk that breaks the chain) is
/// `statement_spent`: the upload took over the admission, and nothing for the statement is
/// live any more.
#[test]
fn a_statement_whose_upload_was_dropped_is_spent() {
    let mut host = host();
    let vault = new_vault();
    let create = request(&vault, NOW_U + 600);
    admit(&host.plugin, &create).expect("admit");
    let mut requests = vault.upload.requests(0);
    requests.truncate(2);
    requests[1].data_b64 = B64.encode(vec![
        b'z';
        B64.decode(&requests[1].data_b64).expect("chunk").len()
    ]);
    assert_eq!(
        send_at(&mut host.plugin, requests, NOW).err(),
        Some(PluginError::Rejected)
    );
    assert_eq!(counts(&host.plugin), (0, 1));
    assert_eq!(
        admit(&host.plugin, &create),
        Err(CreateRefusal::StatementSpent)
    );
}

/// The sweep drops a spent entry once the clock passes its `not_after`, and not before: at
/// `not_after` itself the entry is still held. The admit refuses such a statement as `expired`
/// first, so only the set's size shows the sweep (the set stays bounded by time, not only by
/// its cap).
#[test]
fn the_sweep_drops_spent_entries_after_not_after() {
    let host = host();
    admit(&host.plugin, &request(&new_vault(), NOW_U + 30)).expect("admit");
    assert_eq!(counts(&host.plugin), (1, 1));
    let sweep = |now: i64| {
        let mut staging = host.plugin.store().staging().lock().expect("staging");
        staging.sweep_expired(now);
        staging.creates.spent_len()
    };
    assert_eq!(sweep(NOW + 30), 1, "held at not_after");
    assert_eq!(sweep(NOW + 31), 0, "dropped a second after not_after");
}

/// Chunk 0 of a create finds its admission up to its `expires_at` inclusive: at `NOW + 120`
/// it is accepted and stages, a second later it is `not_admitted` (the admission lapsed).
#[test]
fn chunk_zero_is_admitted_up_to_expires_at() {
    for (at, admitted) in [(NOW + 120, true), (NOW + 121, false)] {
        let mut host = host();
        let vault = new_vault();
        let reply = admit(&host.plugin, &request(&vault, NOW_U + 600)).expect("admit");
        assert_eq!(reply.expires_at, NOW_U + 120);
        let first = vault.upload.requests(0).into_iter().take(1).collect();
        let sent = send_at(&mut host.plugin, first, at).map(|reply| reply.committed);
        let expected = if admitted {
            Ok(false)
        } else {
            Err(PluginError::Rejected)
        };
        assert_eq!(sent, expected, "chunk 0 at {at}");
    }
}

/// The vault limit counts stored vaults and admissions: with room for one vault, a second
/// admission is `full`, and so is one after the first create committed.
#[test]
fn the_vault_limit_counts_admissions() {
    let mut host = host_with_vault_cap(1);
    let first = new_vault();
    admit(&host.plugin, &request(&first, NOW_U + 600)).expect("admit");
    let second = new_vault();
    assert_eq!(
        admit(&host.plugin, &request(&second, NOW_U + 600)),
        Err(CreateRefusal::Full)
    );
    send_first(&mut host.plugin, &first.upload).expect("chunk 0");
    assert_eq!(
        admit(&host.plugin, &request(&second, NOW_U + 601)),
        Err(CreateRefusal::Full),
        "a create upload in flight counts too"
    );
    send(&mut host.plugin, &first.upload).expect("create");
    assert_eq!(
        admit(&host.plugin, &request(&second, NOW_U + 602)),
        Err(CreateRefusal::Full)
    );
}

/// Admissions hold owner upload slots: the ninth is `full`, and an admission lets no other
/// owner upload past the limit.
#[test]
fn admissions_hold_owner_upload_slots() {
    let host = host();
    for _ in 0..MAX_STAGED_OWNER_UPLOADS {
        admit(&host.plugin, &request(&new_vault(), NOW_U + 600)).expect("admit");
    }
    assert_eq!(
        admit(&host.plugin, &request(&new_vault(), NOW_U + 600)),
        Err(CreateRefusal::Full)
    );
    assert_eq!(counts(&host.plugin).0, MAX_STAGED_OWNER_UPLOADS);
}

/// The spent set is capped: at [`MAX_SPENT_STATEMENTS`] entries every new admit is `full`.
#[test]
fn the_spent_set_is_capped() {
    let host = host();
    {
        let mut staging = host.plugin.store().staging().lock().expect("staging");
        for index in 0..MAX_SPENT_STATEMENTS {
            let mut digest = [0u8; 32];
            digest[..8].copy_from_slice(&u64::try_from(index).expect("index").to_be_bytes());
            staging.creates.mark_spent(digest, NOW_U + 600);
        }
    }
    assert_eq!(
        admit(&host.plugin, &request(&new_vault(), NOW_U + 600)),
        Err(CreateRefusal::Full)
    );
    assert_eq!(
        counts(&host.plugin),
        (0, MAX_SPENT_STATEMENTS),
        "a refused admit records nothing"
    );
}

/// Chunk 0 of a new vault needs a live admission (`not_admitted`), never carries a key (even
/// with one), holds at most 2,048 bytes and is never the last chunk; a refused chunk 0 leaves
/// the admission in place.
#[test]
fn chunk_zero_of_a_create_is_bounded_and_admitted() {
    let mut host = host();
    let vault = new_vault();
    assert_eq!(
        send_first(&mut host.plugin, &vault.upload).err(),
        Some(PluginError::Rejected)
    );
    admit(&host.plugin, &request(&vault, NOW_U + 600)).expect("admit");

    assert_eq!(
        send_at(&mut host.plugin, keyed_chunk_zero(&vault), NOW).err(),
        Some(PluginError::Rejected)
    );

    let wrap = wrap_for(&vault.envelope, 1);
    let big = sign_owner_upload_cut(&vault.key, &vault.envelope, 0, Some(&wrap), 2049, 4096)
        .expect("sign");
    assert_eq!(
        send_first(&mut host.plugin, &big).err(),
        Some(PluginError::Rejected)
    );
    assert_eq!(
        counts(&host.plugin).0,
        1,
        "a refused chunk 0 keeps the admission"
    );

    let edge = sign_owner_upload_cut(&vault.key, &vault.envelope, 0, Some(&wrap), 2048, 4096)
        .expect("sign");
    assert!(send(&mut host.plugin, &edge).expect("create").committed);
}

/// A create whose whole file fits chunk 0 is refused: the wrap rides on a later chunk.
#[test]
fn a_create_in_one_chunk_is_refused() {
    let mut host = host();
    let vault_id = VaultId::generate().expect("id");
    let key = VaultKey::generate().expect("key");
    let envelope = seal_vault_envelope(&vault_id, 1, &key, "c1", b"x").expect("seal");
    let len = serde_json::to_vec(&envelope).expect("encode").len();
    assert!(len <= 2048, "the small envelope is {len} bytes");
    let wrap = wrap_for(&envelope, 1);
    let whole = sign_owner_upload_cut(&key, &envelope, 0, Some(&wrap), len, 4096).expect("sign");
    let create = sign_create_request(
        &signer(),
        &TestCreateKeys::GENESIS,
        &ACCOUNT,
        &TestCreateKeys::HOST,
        &vault_id,
        &whole.public_key,
        NOW_U + 600,
    )
    .expect("sign");
    admit(&host.plugin, &create).expect("admit");
    assert_eq!(
        send(&mut host.plugin, &whole).err(),
        Some(PluginError::Rejected)
    );
    assert!(!host.plugin.store().vault_exists(&vault_id).expect("exists"));
}

/// The commit asks the source again: a pin removed or replaced, or a genesis changed, between
/// the admit and the last chunk refuses the create and writes nothing (`pin_changed`).
#[test]
fn a_pin_or_genesis_change_refuses_the_commit() {
    let changes: [fn(&TestCreateKeys); 3] = [
        |keys| keys.unpin(&ACCOUNT),
        |keys| {
            assert!(
                keys.pin(ACCOUNT, &signer_for(&OTHER_ACCOUNT).public()),
                "pin"
            );
        },
        |keys| keys.set_genesis(Some([0x49; 64])),
    ];
    for (index, change) in changes.iter().enumerate() {
        let mut host = host();
        let vault = new_vault();
        admit(&host.plugin, &request(&vault, NOW_U + 600)).expect("admit");
        let mut requests = vault.upload.requests(0);
        let last = requests.pop().expect("last chunk");
        send_at(&mut host.plugin, requests, NOW).expect("chunks");
        change(&host.keys);
        assert_eq!(
            send_at(&mut host.plugin, vec![last], NOW).err(),
            Some(PluginError::Rejected),
            "change {index}"
        );
        assert!(!stored(&host.plugin, &vault), "change {index}");
    }
}

/// A lost-reply retry is a keyless chunk 0 to the stored vault, not admitted again: with the
/// same envelope and wrap it is an idempotent retry; with another wrap it is refused and the
/// stored wrap stays.
#[test]
fn a_create_retry_needs_the_same_envelope_and_wrap() {
    let mut host = host();
    let vault = new_vault();
    admit(&host.plugin, &request(&vault, NOW_U + 600)).expect("admit");
    send(&mut host.plugin, &vault.upload).expect("create");
    // A keyed chunk 0 for the existing vault is refused (`not_admitted`).
    assert_eq!(
        send_at(&mut host.plugin, keyed_chunk_zero(&vault), NOW).err(),
        Some(PluginError::Rejected)
    );
    let retry = send(&mut host.plugin, &vault.upload).expect("retry");
    assert!(retry.receipt.expect("receipt").idempotent_retry);
    let other_wrap = wrap_for(&vault.envelope, 9);
    let other = sign_owner_upload(&vault.key, &vault.envelope, 0, Some(&other_wrap)).expect("sign");
    assert_eq!(
        send(&mut host.plugin, &other).err(),
        Some(PluginError::Rejected)
    );
    let input = serde_json::to_vec(&crate::owner::OwnerVaultRequest {
        vault_id: vault.upload.vault_id.clone(),
    })
    .expect("encode");
    let head: crate::owner::OwnerVaultHead = serde_json::from_slice(
        &host
            .plugin
            .call_at(crate::owner::VAULT_OWNER_HEAD_ACTION, &input, NOW)
            .expect("head"),
    )
    .expect("head reply");
    assert_eq!(head.wrap, Some(wrap_for(&vault.envelope, 1)));
}

/// A chunk 0 sent again for a create in flight restarts the upload but keeps its first deadline
/// (contract sections 5 and 13), so a replayed chunk 0 never extends how long the slot is held.
/// Chunk 0 goes at `NOW` and again at `NOW + 25`; the later chunks (4 KiB each, so each one
/// renews the 30 s idle timer) keep the upload alive until `NOW + 95`. The last chunk then
/// commits at `NOW + 119` and is refused at `NOW + 121`: the first deadline, `NOW + 120`, held.
#[test]
fn a_restarted_chunk_zero_keeps_the_first_deadline() {
    for (late, commits) in [(119, true), (121, false)] {
        let mut host = host();
        let vault_id = VaultId::generate().expect("id");
        let key = VaultKey::generate().expect("key");
        let payload = b"create-admission-deadline".repeat(1200);
        let envelope = seal_vault_envelope(&vault_id, 1, &key, "c1", &payload).expect("seal");
        let wrap = wrap_for(&envelope, 1);
        let upload = sign_owner_upload_cut(
            &key,
            &envelope,
            0,
            Some(&wrap),
            2048,
            crate::plugin::MAX_VAULT_CHUNK_BYTES,
        )
        .expect("sign");
        let create = sign_create_request(
            &signer(),
            &TestCreateKeys::GENESIS,
            &ACCOUNT,
            &TestCreateKeys::HOST,
            &vault_id,
            &upload.public_key,
            NOW_U + 600,
        )
        .expect("sign create");
        admit(&host.plugin, &create).expect("admit");
        let mut requests = upload.requests(0);
        let last = requests.pop().expect("last chunk");
        let middle = requests.split_off(1);
        assert!(
            middle.len() >= 3,
            "the test needs at least three middle chunks"
        );
        send_at(&mut host.plugin, requests, NOW).expect("chunk 0");
        // A fresh copy of the same chunk 0, since requests are not Clone.
        let chunk_zero_again = upload.requests(0).swap_remove(0);
        send_at(&mut host.plugin, vec![chunk_zero_again], NOW + 25).expect("chunk 0 again");
        // The middle chunks end at NOW + 95, no more than 25 s apart, the first by NOW + 55.
        let gaps = i64::try_from(middle.len() - 1).expect("count");
        let step = (70 / gaps).min(25);
        for (index, chunk) in middle.into_iter().enumerate() {
            let back = gaps - i64::try_from(index).expect("index");
            send_at(&mut host.plugin, vec![chunk], NOW + 95 - step * back).expect("middle chunk");
        }
        let reply = send_at(&mut host.plugin, vec![last], NOW + late).map(|reply| reply.committed);
        let expected = if commits {
            Ok(true)
        } else {
            Err(PluginError::Rejected)
        };
        assert_eq!(reply, expected, "last chunk sent at NOW + {late}");
        assert_eq!(
            host.plugin.store().vault_exists(&vault_id).expect("exists"),
            commits,
            "NOW + {late}"
        );
    }
}

/// A restart drops admissions, uploads and the spent set: chunk 0 of a create admitted before
/// it is `not_admitted`, and the same statement admits once more (the bound is per restart).
#[test]
fn a_restart_drops_admissions_and_spent_statements() {
    let mut host = host();
    let vault = new_vault();
    let create = request(&vault, NOW_U + 600);
    admit(&host.plugin, &create).expect("admit");
    send_first(&mut host.plugin, &vault.upload).expect("chunk 0");
    let mut restarted = hosted_on(host.state.path(), &host.keys);
    assert_eq!(counts(&restarted), (0, 0));
    assert_eq!(
        restarted
            .store()
            .staging()
            .lock()
            .expect("staging")
            .chunks
            .create_uploads(),
        0
    );
    assert_eq!(
        send_first(&mut restarted, &vault.upload).err(),
        Some(PluginError::Rejected)
    );
    assert!(admit(&restarted, &create).is_ok());
}

/// Every refusal reaches the wire as the same `Rejected`, never a reason.
#[test]
fn every_refusal_is_rejected_on_the_wire() {
    let mut host = host();
    let vault = new_vault();
    let good = request(&vault, NOW_U + 600);
    let bad_signature = OwnerCreateRequest {
        not_after: NOW_U + 601,
        ..good.clone()
    };
    let inputs = [
        b"{}".to_vec(),
        serde_json::to_vec(&request(&vault, NOW_U - 1)).expect("encode"),
        serde_json::to_vec(&bad_signature).expect("encode"),
    ];
    for input in &inputs {
        assert_eq!(
            host.plugin.call_at(VAULT_OWNER_CREATE_ACTION, input, NOW),
            Err(PluginError::Rejected)
        );
    }
    let reply = host
        .plugin
        .call_at(
            VAULT_OWNER_CREATE_ACTION,
            &serde_json::to_vec(&good).expect("encode"),
            NOW,
        )
        .expect("admit");
    let reply: OwnerCreateResponse = serde_json::from_slice(&reply).expect("reply");
    assert_eq!(reply.expires_at, NOW_U + 120);
    host.plugin.store().set_role_enabled(false);
    assert_eq!(
        host.plugin.call_at(
            VAULT_OWNER_CREATE_ACTION,
            &serde_json::to_vec(&good).expect("encode"),
            NOW
        ),
        Err(PluginError::Rejected)
    );
}

/// The largest request fits the transport's 8 KiB bound through the real registry framing:
/// one with the longest `not_after` (2^53 - 1) is refused as `Rejected`, not as too large, and
/// a request on the real clock admits through the same path.
#[test]
fn the_largest_request_fits_the_transport() {
    let host = host();
    let mut registry = infraternal_plugin_api::PluginRegistry::default();
    registry
        .register(Box::new(host.plugin.clone()))
        .expect("register");
    let vault = new_vault();
    let largest = serde_json::to_vec(&request(&vault, MAX_NOT_AFTER)).expect("encode");
    assert!(
        largest.len() <= MAX_ACTION_BYTES,
        "the largest create request is {} bytes",
        largest.len()
    );
    assert_eq!(
        registry.call(VAULT_OWNER_CREATE_ACTION, &largest),
        Err(PluginError::Rejected)
    );
    let clock = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let live = serde_json::to_vec(&request(&vault, clock + 600)).expect("encode");
    let reply = registry
        .call(VAULT_OWNER_CREATE_ACTION, &live)
        .expect("admit");
    let reply: OwnerCreateResponse = serde_json::from_slice(&reply).expect("reply");
    assert_eq!(reply.vault_id, vault.upload.vault_id);
}
