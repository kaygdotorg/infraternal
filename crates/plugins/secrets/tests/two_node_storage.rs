//! Two-node fixture gate for explicit Secrets storage (#609, Task 2).
//!
//! Exercises:
//! 1. Node without the `secrets` role refuses all storage operations and writes nothing to disk.
//! 2. Secrets node accepts only authorised transfers bound to node, vault, action, generation, and expiry.
//! 3. Concurrent conditional writes reject stale generations without data loss.
//! 4. Dropped writes leave the previous committed generation intact; retries and idempotent retries succeed.
//! 5. Client download verification rejects tampered ciphertext, digest mismatch, rollback, wrong vault, and wrong key binding.
//! 6. Encrypted backup export/restore transfers only ciphertext and blocks downgrade.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use infraternal_plugin_api::{AgentPlugin as _, ComponentPlugin as _, PluginError, PluginState};
use infraternal_plugin_secrets::test_support::seal_vault_envelope;
use infraternal_plugin_secrets::{
    DESCRIPTOR, EnvelopeError, SecretsAgentPlugin, SecretsNodeStore, StorageError, TransferAction,
    TransferAuthError, TransferAuthority, VaultId, VaultKey, verify_and_open_vault_envelope,
};
use std::{fs, sync::Arc, thread};
use tempfile::TempDir;

/// Fixed current timestamp used across deterministic grant expiry tests.
const NOW: i64 = 1_795_900_000;
/// Standard five-minute grant expiry used by fixture transfers.
const EXPIRES: i64 = NOW + 300;

/// Returns a deterministic HMAC transfer authority shared by the fixture nodes.
fn test_authority() -> TransferAuthority {
    TransferAuthority::from_bytes([0x5a; 32])
}

/// Proves a node without the `secrets` role refuses all operations and creates no directories or files.
#[test]
fn non_secrets_node_refuses_storage_and_creates_nothing() {
    let tmp = TempDir::new().unwrap();
    let node_a_dir = tmp.path().join("node-a-no-role");
    let auth = test_authority();
    let node_a = SecretsNodeStore::new("node-a", node_a_dir.clone(), auth.clone());
    assert!(!node_a.is_role_enabled());

    let vault_id = VaultId::generate().expect("os random");
    let vault_key = VaultKey::generate().expect("os random");
    let env = seal_vault_envelope(&vault_id, 1, &vault_key, "req-1", b"kdbx-v1-bytes").unwrap();
    let write_grant = auth
        .issue(
            "node-a",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "acct-owner",
            "req-1",
            EXPIRES,
        )
        .unwrap();
    let read_grant = auth
        .issue(
            "node-a",
            &vault_id,
            TransferAction::Read,
            None,
            "acct-owner",
            "req-2",
            EXPIRES,
        )
        .unwrap();

    assert!(matches!(
        node_a.put_conditional(&write_grant, 0, &env, NOW),
        Err(StorageError::RoleDisabled)
    ));
    assert!(matches!(
        node_a.get(&read_grant, &vault_id, NOW),
        Err(StorageError::RoleDisabled)
    ));
    assert!(matches!(
        node_a.head(&read_grant, &vault_id, NOW),
        Err(StorageError::RoleDisabled)
    ));
    assert!(
        !node_a_dir.exists(),
        "disabled node must not create storage dir"
    );
}

/// Proves a Secrets node accepts only valid grants matching node, vault, action, and expiry.
#[test]
fn secrets_node_accepts_only_authorised_transfers() {
    let tmp = TempDir::new().unwrap();
    let auth = test_authority();
    let wrong_auth = TransferAuthority::from_bytes([0x99; 32]);

    let node_b_dir = tmp.path().join("node-b");
    let node_b = SecretsNodeStore::new("node-b", node_b_dir.clone(), auth.clone());
    node_b.set_role_enabled(true);

    let vault_id = VaultId::generate().expect("os random");
    let other_vault_id = VaultId::generate().expect("os random");
    let vault_key = VaultKey::generate().expect("os random");
    let env = seal_vault_envelope(&vault_id, 1, &vault_key, "req-init", b"secret-kdbx-v1").unwrap();

    // Wrong signing authority
    let bad_sig = wrong_auth
        .issue(
            "node-b",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "acct-1",
            "req-init",
            EXPIRES,
        )
        .unwrap();
    assert!(matches!(
        node_b.put_conditional(&bad_sig, 0, &env, NOW),
        Err(StorageError::Unauthorized(
            TransferAuthError::InvalidSignature
        ))
    ));

    // Grant bound to node-a cannot write to node-b
    let wrong_node = auth
        .issue(
            "node-a",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "acct-1",
            "req-init",
            EXPIRES,
        )
        .unwrap();
    assert!(matches!(
        node_b.put_conditional(&wrong_node, 0, &env, NOW),
        Err(StorageError::Unauthorized(TransferAuthError::NodeMismatch))
    ));

    // Grant bound to another vault cannot write this vault
    let wrong_vault = auth
        .issue(
            "node-b",
            &other_vault_id,
            TransferAction::Write,
            Some(0),
            "acct-1",
            "req-init",
            EXPIRES,
        )
        .unwrap();
    assert!(matches!(
        node_b.put_conditional(&wrong_vault, 0, &env, NOW),
        Err(StorageError::Unauthorized(TransferAuthError::VaultMismatch))
    ));

    // Read grant cannot write
    let read_grant = auth
        .issue(
            "node-b",
            &vault_id,
            TransferAction::Read,
            None,
            "acct-1",
            "req-init",
            EXPIRES,
        )
        .unwrap();
    assert!(matches!(
        node_b.put_conditional(&read_grant, 0, &env, NOW),
        Err(StorageError::Unauthorized(
            TransferAuthError::ActionMismatch
        ))
    ));

    // Expired grant is refused
    let expired = auth
        .issue(
            "node-b",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "acct-1",
            "req-init",
            NOW - 1,
        )
        .unwrap();
    assert!(matches!(
        node_b.put_conditional(&expired, 0, &env, NOW),
        Err(StorageError::Unauthorized(TransferAuthError::Expired))
    ));

    // Valid grant succeeds and stores only ciphertext on disk
    let valid_write = auth
        .issue(
            "node-b",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "acct-1",
            "req-init",
            EXPIRES,
        )
        .unwrap();
    let receipt = node_b.put_conditional(&valid_write, 0, &env, NOW).unwrap();
    assert_eq!(receipt.generation, 1);
    assert!(!receipt.idempotent_retry);

    let on_disk = fs::read(node_b.envelope_path(&vault_id)).unwrap();
    assert!(
        !on_disk
            .windows(b"secret-kdbx-v1".len())
            .any(|w| w == b"secret-kdbx-v1"),
        "plaintext must never appear on storage node disk"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let dir_mode = fs::metadata(&node_b_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(node_b.envelope_path(&vault_id))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "vault storage dir must be mode 0700");
        assert_eq!(file_mode, 0o600, "vault envelope file must be mode 0600");
    }
}

/// Proves concurrent writers racing on the same expected generation allow one winner and reject the stale writer.
#[test]
fn concurrent_writes_reject_stale_generation() {
    let tmp = TempDir::new().unwrap();
    let auth = test_authority();
    let node_b = Arc::new(SecretsNodeStore::new(
        "node-b",
        tmp.path().join("node-b"),
        auth.clone(),
    ));
    node_b.set_role_enabled(true);

    let vault_id = VaultId::generate().expect("os random");
    let vault_key = VaultKey::generate().expect("os random");

    // Commit generation 1
    let env1 = seal_vault_envelope(&vault_id, 1, &vault_key, "req-gen1", b"gen1-data").unwrap();
    let g1 = auth
        .issue(
            "node-b",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "acct-1",
            "req-gen1",
            EXPIRES,
        )
        .unwrap();
    node_b.put_conditional(&g1, 0, &env1, NOW).unwrap();

    // Race 8 concurrent writers all expecting generation 1 -> 2
    let outcomes: Vec<Result<u64, u64>> = thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|idx| {
                let store = Arc::clone(&node_b);
                let auth = auth.clone();
                let vault_id = vault_id.clone();
                let vault_key = vault_key.clone();
                scope.spawn(move || {
                    let req_id = format!("race-{idx}");
                    let payload = format!("writer-{idx}-payload");
                    let env =
                        seal_vault_envelope(&vault_id, 2, &vault_key, &req_id, payload.as_bytes())
                            .unwrap();
                    let grant = auth
                        .issue(
                            "node-b",
                            &vault_id,
                            TransferAction::Write,
                            Some(1),
                            "acct-1",
                            &req_id,
                            EXPIRES,
                        )
                        .unwrap();
                    match store.put_conditional(&grant, 1, &env, NOW) {
                        Ok(receipt) => Ok(receipt.generation),
                        Err(StorageError::StaleGeneration { current }) => Err(current),
                        Err(other) => panic!("unexpected error in race: {other}"),
                    }
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let wins = outcomes.iter().filter(|o| matches!(o, Ok(2))).count();
    let stale = outcomes.iter().filter(|o| matches!(o, Err(2))).count();
    assert_eq!(wins, 1, "exactly one concurrent writer must win");
    assert_eq!(
        stale, 7,
        "all other concurrent writers must get StaleGeneration(2)"
    );
}

/// Proves idempotent retry after a dropped response and fail-closed client detection of tamper, rollback, or key swap.
#[test]
fn dropped_write_retry_and_client_tamper_or_rollback_detection() {
    let tmp = TempDir::new().unwrap();
    let auth = test_authority();
    let node_b = SecretsNodeStore::new("node-b", tmp.path().join("node-b"), auth.clone());
    node_b.set_role_enabled(true);

    let vault_id = VaultId::generate().expect("os random");
    let vault_key = VaultKey::generate().expect("os random");
    let other_key = VaultKey::generate().expect("os random");

    // Commit generation 1
    let env1 = seal_vault_envelope(&vault_id, 1, &vault_key, "req-1", b"vault-gen-1").unwrap();
    let g1 = auth
        .issue(
            "node-b",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "acct-1",
            "req-1",
            EXPIRES,
        )
        .unwrap();
    node_b.put_conditional(&g1, 0, &env1, NOW).unwrap();

    // Simulate a dropped write leaving an incomplete temp file next to the committed envelope
    let orphan_tmp = tmp
        .path()
        .join("node-b")
        .join(format!(".{}.gen2.req-dropped.tmp", vault_id.as_str()));
    fs::write(&orphan_tmp, b"{\"partial\":true").unwrap();

    // Committed generation 1 is completely intact
    let read_grant = auth
        .issue(
            "node-b",
            &vault_id,
            TransferAction::Read,
            None,
            "acct-1",
            "req-read",
            EXPIRES,
        )
        .unwrap();
    let dl1 = node_b.get(&read_grant, &vault_id, NOW).unwrap();
    let pt1 = verify_and_open_vault_envelope(&dl1, &vault_id, 1, &vault_key).unwrap();
    assert_eq!(pt1.as_slice(), b"vault-gen-1");

    // Client retries generation 2 cleanly
    let env2 = seal_vault_envelope(&vault_id, 2, &vault_key, "req-2", b"vault-gen-2").unwrap();
    let g2 = auth
        .issue(
            "node-b",
            &vault_id,
            TransferAction::Write,
            Some(1),
            "acct-1",
            "req-2",
            EXPIRES,
        )
        .unwrap();
    let r2 = node_b.put_conditional(&g2, 1, &env2, NOW).unwrap();
    assert_eq!(r2.generation, 2);
    assert!(!r2.idempotent_retry);

    // Idempotent retry of the exact same request after a dropped response succeeds without bumping generation
    let r2_retry = node_b.put_conditional(&g2, 1, &env2, NOW).unwrap();
    assert_eq!(r2_retry.generation, 2);
    assert!(r2_retry.idempotent_retry);

    // Client verification rejects an older / replayed response (generation 1 when client already saw 2)
    assert!(matches!(
        verify_and_open_vault_envelope(&dl1, &vault_id, 2, &vault_key),
        Err(EnvelopeError::RollbackDetected {
            actual: 1,
            minimum: 2
        })
    ));

    // Client verification rejects tampered ciphertext
    let mut tampered = node_b.get(&read_grant, &vault_id, NOW).unwrap();
    let last_char = if tampered.ciphertext.ends_with('A') {
        'B'
    } else {
        'A'
    };
    tampered.ciphertext.pop();
    tampered.ciphertext.push(last_char);
    assert!(matches!(
        verify_and_open_vault_envelope(&tampered, &vault_id, 2, &vault_key),
        Err(EnvelopeError::DigestMismatch | EnvelopeError::InvalidEncoding(_))
    ));

    // Client verification rejects wrong account key binding
    let valid_dl2 = node_b.get(&read_grant, &vault_id, NOW).unwrap();
    assert!(matches!(
        verify_and_open_vault_envelope(&valid_dl2, &vault_id, 2, &other_key),
        Err(EnvelopeError::KeyBindingMismatch)
    ));

    // Client verification rejects swapped vault ID
    let wrong_vid = VaultId::generate().expect("os random");
    assert!(matches!(
        verify_and_open_vault_envelope(&valid_dl2, &wrong_vid, 2, &vault_key),
        Err(EnvelopeError::VaultIdMismatch)
    ));
}

/// Proves encrypted backup export/restore preserves ciphertext across nodes and refuses generation downgrade.
#[test]
fn node_restore_from_encrypted_backup_preserves_ciphertext_and_blocks_downgrade() {
    let tmp = TempDir::new().unwrap();
    let auth = test_authority();

    let node_a_disabled = SecretsNodeStore::new("node-a", tmp.path().join("node-a"), auth.clone());
    let node_b_source = SecretsNodeStore::new("node-b", tmp.path().join("node-b"), auth.clone());
    let node_c_target = SecretsNodeStore::new("node-c", tmp.path().join("node-c"), auth.clone());
    node_b_source.set_role_enabled(true);
    node_c_target.set_role_enabled(true);

    let vault_id = VaultId::generate().expect("os random");
    let vault_key = VaultKey::generate().expect("os random");
    let secret_payload = b"top-secret-kdbx-4.1-payload-gen-1";

    let env1 = seal_vault_envelope(&vault_id, 1, &vault_key, "req-b1", secret_payload).unwrap();
    let g1 = auth
        .issue(
            "node-b",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "acct-1",
            "req-b1",
            EXPIRES,
        )
        .unwrap();
    node_b_source.put_conditional(&g1, 0, &env1, NOW).unwrap();

    // Export ciphertext-only backup from node B
    let backup = node_b_source.export_encrypted_backup().unwrap();
    assert_eq!(backup.envelopes.len(), 1);
    let backup_json = serde_json::to_vec(&backup).unwrap();
    assert!(
        !backup_json
            .windows(secret_payload.len())
            .any(|w| w == secret_payload),
        "encrypted backup must not contain plaintext"
    );

    // Non-Secrets node A refuses restore
    assert!(matches!(
        node_a_disabled.restore_encrypted_backup(&backup),
        Err(StorageError::RoleDisabled)
    ));

    // Fresh Secrets node C restores cleanly
    let report = node_c_target.restore_encrypted_backup(&backup).unwrap();
    assert_eq!(report.restored_vaults, 1);
    assert_eq!(report.unchanged_vaults, 0);

    // Client downloads from restored node C and decrypts cleanly
    let read_c = auth
        .issue(
            "node-c",
            &vault_id,
            TransferAction::Read,
            None,
            "acct-1",
            "req-read-c",
            EXPIRES,
        )
        .unwrap();
    let dl_c = node_c_target.get(&read_c, &vault_id, NOW).unwrap();
    let opened = verify_and_open_vault_envelope(&dl_c, &vault_id, 1, &vault_key).unwrap();
    assert_eq!(opened.as_slice(), secret_payload);

    // Advance node C to generation 2, then verify restoring older gen-1 backup is refused
    let env2 = seal_vault_envelope(&vault_id, 2, &vault_key, "req-c2", b"newer-gen-2").unwrap();
    let g2 = auth
        .issue(
            "node-c",
            &vault_id,
            TransferAction::Write,
            Some(1),
            "acct-1",
            "req-c2",
            EXPIRES,
        )
        .unwrap();
    node_c_target.put_conditional(&g2, 1, &env2, NOW).unwrap();

    assert!(matches!(
        node_c_target.restore_encrypted_backup(&backup),
        Err(StorageError::StaleGeneration { current: 2 })
    ));
}

/// Proves `restore_encrypted_backup` refuses same-generation ciphertext overwrite, duplicate vault IDs, and partial restores (J1444 P1-3).
#[test]
fn restore_refuses_same_generation_conflict_duplicates_and_partial_commits() {
    let tmp = TempDir::new().unwrap();
    let auth = test_authority();
    let node = SecretsNodeStore::new("node-restore", tmp.path().join("restore"), auth.clone());
    node.set_role_enabled(true);

    let vault_a = VaultId::generate().expect("os random");
    let vault_b = VaultId::generate().expect("os random");
    let key_a = VaultKey::generate().expect("os random");
    let key_b = VaultKey::generate().expect("os random");

    // Commit vault_a at generation 1.
    let env_a_g1 = seal_vault_envelope(&vault_a, 1, &key_a, "req-a-1", b"original-a-gen1").unwrap();
    let write_a = auth
        .issue(
            "node-restore",
            &vault_a,
            TransferAction::Write,
            Some(0),
            "owner",
            "req-a-1",
            EXPIRES,
        )
        .unwrap();
    node.put_conditional(&write_a, 0, &env_a_g1, NOW).unwrap();

    // Conflicting envelope for vault_a at the SAME generation 1 with different ciphertext is refused.
    let conflict_a_g1 =
        seal_vault_envelope(&vault_a, 1, &key_a, "req-a-conflict", b"forged-a-gen1").unwrap();
    let second_vault_g1 =
        seal_vault_envelope(&vault_b, 1, &key_b, "req-b-1", b"fresh-b-gen1").unwrap();

    // Put valid vault_b FIRST and conflicting vault_a SECOND: must reject AND leave vault_b uncommitted (no partial restore).
    let mixed_bundle = infraternal_plugin_secrets::BackupBundle {
        version: 1,
        envelopes: vec![second_vault_g1.clone(), conflict_a_g1],
    };
    assert!(matches!(
        node.restore_encrypted_backup(&mixed_bundle),
        Err(StorageError::StaleGeneration { current: 1 })
    ));
    assert!(
        !node.envelope_path(&vault_b).exists(),
        "failed restore must not partially commit earlier bundle entries"
    );

    // Duplicate vault_id in a bundle is rejected without writing anything.
    let dup_bundle = infraternal_plugin_secrets::BackupBundle {
        version: 1,
        envelopes: vec![second_vault_g1.clone(), second_vault_g1],
    };
    assert!(matches!(
        node.restore_encrypted_backup(&dup_bundle),
        Err(StorageError::InvalidBackup)
    ));
    assert!(!node.envelope_path(&vault_b).exists());
}

/// Proves AAD tampering, invalid `VaultId` values, ciphertext bounds, grant/envelope mismatches,
/// Write-grant-on-Read, and disabled-role backup export all fail closed (J1444 P2-9).
#[test]
fn core_envelope_id_bounds_and_grant_invariants_fail_closed() {
    let vault_id = VaultId::generate().expect("os random");
    let vault_key = VaultKey::generate().expect("os random");

    // 1. VaultId::parse rejects path traversal, slashes, uppercase hex, and wrong length.
    for bad in [
        "../vault_0123456789abcdef0123456789abcdef",
        "vault_0123456789abcdef/0123456789abcde",
        "vault_0123456789ABCDEF0123456789abcdef",
        "vault_0123456789abcdef",
        "notvault_0123456789abcdef0123456789abcdef",
    ] {
        assert!(
            matches!(VaultId::parse(bad), Err(EnvelopeError::InvalidVaultId)),
            "expected InvalidVaultId for {bad:?}"
        );
    }

    // 2. MAX_VAULT_CIPHERTEXT_BYTES bound rejects oversized payloads.
    let oversized = vec![0u8; infraternal_plugin_secrets::MAX_VAULT_CIPHERTEXT_BYTES];
    assert!(matches!(
        seal_vault_envelope(&vault_id, 1, &vault_key, "req-big", &oversized),
        Err(EnvelopeError::CiphertextSizeOutOfBounds(_))
    ));

    // 3. AAD tamper: valid ciphertext + valid ciphertext_sha256, but modified generation or nonce.
    let valid = seal_vault_envelope(&vault_id, 1, &vault_key, "req-aad", b"aad-protected").unwrap();
    let mut bumped_gen = valid.clone();
    bumped_gen.generation = 2;
    assert!(matches!(
        verify_and_open_vault_envelope(&bumped_gen, &vault_id, 1, &vault_key),
        Err(EnvelopeError::AuthenticationFailed)
    ));
    let mut swapped_nonce = valid.clone();
    let other = seal_vault_envelope(&vault_id, 1, &vault_key, "req-aad2", b"other").unwrap();
    swapped_nonce.nonce = other.nonce;
    assert!(matches!(
        verify_and_open_vault_envelope(&swapped_nonce, &vault_id, 1, &vault_key),
        Err(EnvelopeError::AuthenticationFailed)
    ));

    // 4. Write grant rejected on get/head; request_id and expected_generation mismatch rejected;
    //    disabled-role export_encrypted_backup rejected.
    let tmp = TempDir::new().unwrap();
    let auth = test_authority();
    let store = SecretsNodeStore::new("node-inv", tmp.path().join("inv"), auth.clone());
    assert!(matches!(
        store.export_encrypted_backup(),
        Err(StorageError::RoleDisabled)
    ));
    store.set_role_enabled(true);

    let write_grant = auth
        .issue(
            "node-inv",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "owner",
            "req-aad",
            EXPIRES,
        )
        .unwrap();
    assert!(matches!(
        store.head(&write_grant, &vault_id, NOW),
        Err(StorageError::Unauthorized(
            TransferAuthError::ActionMismatch
        ))
    ));
    assert!(matches!(
        store.get(&write_grant, &vault_id, NOW),
        Err(StorageError::Unauthorized(
            TransferAuthError::ActionMismatch
        ))
    ));

    // request_id mismatch between grant and envelope is rejected.
    let mismatched_req_env =
        seal_vault_envelope(&vault_id, 1, &vault_key, "req-different", b"x").unwrap();
    assert!(matches!(
        store.put_conditional(&write_grant, 0, &mismatched_req_env, NOW),
        Err(StorageError::ConditionalMismatch)
    ));

    // expected_generation mismatch between grant (0) and put_conditional call (1) is rejected.
    assert!(matches!(
        store.put_conditional(&write_grant, 1, &valid, NOW),
        Err(StorageError::Unauthorized(
            TransferAuthError::ExpectedGenerationMismatch
        ))
    ));
}

/// Proves the plugin descriptor defaults `secrets` role to disabled and the agent plugin enforces it.
#[test]
fn plugin_descriptor_and_agent_component_enforce_explicit_role() {
    let tmp = TempDir::new().unwrap();
    let auth = test_authority();
    let store = SecretsNodeStore::new("node-p", tmp.path().join("node-p"), auth.clone());
    let mut plugin = SecretsAgentPlugin::new(store);

    assert_eq!(DESCRIPTOR.id, "secrets");
    assert_eq!(DESCRIPTOR.roles.len(), 1);
    assert_eq!(DESCRIPTOR.roles[0].id, "secrets");
    assert!(!DESCRIPTOR.roles[0].default_enabled);
    assert_eq!(plugin.status().state, PluginState::Off);

    // Status action reports role_enabled = false
    let status_out = plugin.call("secrets.role.status", b"{}").unwrap();
    let status_val: serde_json::Value = serde_json::from_slice(&status_out).unwrap();
    assert_eq!(status_val["role_enabled"], false);

    // Put chunk action is refused with Rejected while role is off
    let vault_id = VaultId::generate().expect("os random");
    let vault_key = VaultKey::generate().expect("os random");
    let grant = auth
        .issue(
            "node-p",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "acct-1",
            "req-p1",
            EXPIRES,
        )
        .unwrap();
    let put_input = serde_json::to_vec(&infraternal_plugin_secrets::plugin::PutChunkRequest {
        grant,
        vault_id: vault_id.clone(),
        expected_generation: 0,
        request_id: "req-p1".to_owned(),
        total_bytes: 16,
        offset: 0,
        data_b64: "AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
    })
    .unwrap();
    assert!(matches!(
        plugin.call("secrets.vault.put_chunk", &put_input),
        Err(PluginError::Rejected)
    ));

    // Enable the role and prove a 64 KiB vault (8x MAX_ACTION_BYTES) transfers cleanly
    // in bounded chunks where every request and reply is <= 8 KiB (J1444 P1-4).
    plugin.store().set_role_enabled(true);
    let large_payload = vec![0x5cu8; 64 * 1024];
    let large_env =
        seal_vault_envelope(&vault_id, 1, &vault_key, "req-p64k", &large_payload).unwrap();
    let live_now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let live_write = auth
        .issue(
            "node-p",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "acct-1",
            "req-p64k",
            live_now + 300,
        )
        .unwrap();
    let live_read = auth
        .issue(
            "node-p",
            &vault_id,
            TransferAction::Read,
            None,
            "acct-1",
            "req-p64k-read",
            live_now + 300,
        )
        .unwrap();

    let t0 = std::time::Instant::now();
    let (receipt, put_chunks, max_put_req, max_put_resp) =
        infraternal_plugin_secrets::plugin::chunked_put_via_plugin(
            &mut plugin,
            &live_write,
            0,
            &large_env,
        )
        .unwrap();
    let (fetched_env, get_chunks, max_get_req, max_get_resp) =
        infraternal_plugin_secrets::plugin::chunked_get_via_plugin(
            &mut plugin,
            &live_read,
            &vault_id,
        )
        .unwrap();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(receipt.generation, 1);
    assert!(put_chunks > 16);
    assert!(get_chunks > 16);
    assert!(max_put_req <= infraternal_plugin_api::MAX_ACTION_BYTES);
    assert!(max_put_resp <= infraternal_plugin_api::MAX_ACTION_BYTES);
    assert!(max_get_req <= infraternal_plugin_api::MAX_ACTION_BYTES);
    assert!(max_get_resp <= infraternal_plugin_api::MAX_ACTION_BYTES);
    let reopened = verify_and_open_vault_envelope(&fetched_env, &vault_id, 1, &vault_key).unwrap();
    assert_eq!(reopened.as_slice(), large_payload.as_slice());
    eprintln!(
        "CHUNK_TRANSFER_BENCH payload_bytes={} put_chunks={} max_put_req={} max_put_resp={} get_chunks={} max_get_req={} max_get_resp={} elapsed_ms={elapsed_ms:.2}",
        large_payload.len(),
        put_chunks,
        max_put_req,
        max_put_resp,
        get_chunks,
        max_get_req,
        max_get_resp
    );
}

/// Proves abandoned staged `put_chunk` uploads expire and evict, enforces per-actor and total-byte caps,
/// and handles interleaved uploads on the same vault cleanly (J1454 P1-4).
#[test]
fn staged_uploads_expire_enforce_per_actor_and_total_byte_caps_and_handle_interleaved_writes() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use infraternal_plugin_secrets::plugin::{
        MAX_STAGED_UPLOADS, MAX_STAGED_UPLOADS_PER_ACTOR, MAX_TOTAL_STAGED_BYTES,
        MAX_VAULT_CHUNK_BYTES, PutChunkRequest, STAGED_UPLOAD_IDLE_SECS, VAULT_PUT_CHUNK_ACTION,
    };

    let tmp = TempDir::new().unwrap();
    let auth = test_authority();
    let store = SecretsNodeStore::new("node-stage", tmp.path().join("stage"), auth.clone());
    store.set_role_enabled(true);
    let mut plugin = SecretsAgentPlugin::new(store);

    let vault_id = VaultId::generate().expect("os random");
    let vault_key = VaultKey::generate().expect("os random");
    let env_big = seal_vault_envelope(&vault_id, 1, &vault_key, "req-a0", &[0x5au8; 8192]).unwrap();
    let raw_big = serde_json::to_vec(&env_big).unwrap();
    let first_chunk = B64.encode(&raw_big[..MAX_VAULT_CHUNK_BYTES]);

    // 1. Per-actor cap: actor-0 can stage MAX_STAGED_UPLOADS_PER_ACTOR (2) uploads, 3rd is rejected.
    for idx in 0..MAX_STAGED_UPLOADS_PER_ACTOR {
        let req_id = format!("req-actor0-{idx}");
        let grant = auth
            .issue(
                "node-stage",
                &vault_id,
                TransferAction::Write,
                Some(0),
                "actor-0",
                &req_id,
                NOW + 300,
            )
            .unwrap();
        let req = serde_json::to_vec(&PutChunkRequest {
            grant,
            vault_id: vault_id.clone(),
            expected_generation: 0,
            request_id: req_id,
            total_bytes: raw_big.len(),
            offset: 0,
            data_b64: first_chunk.clone(),
        })
        .unwrap();
        plugin.call_at(VAULT_PUT_CHUNK_ACTION, &req, NOW).unwrap();
    }
    let third_grant = auth
        .issue(
            "node-stage",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "actor-0",
            "req-actor0-third",
            NOW + 300,
        )
        .unwrap();
    let third_req = serde_json::to_vec(&PutChunkRequest {
        grant: third_grant,
        vault_id: vault_id.clone(),
        expected_generation: 0,
        request_id: "req-actor0-third".to_owned(),
        total_bytes: raw_big.len(),
        offset: 0,
        data_b64: first_chunk.clone(),
    })
    .unwrap();
    assert!(matches!(
        plugin.call_at(VAULT_PUT_CHUNK_ACTION, &third_req, NOW),
        Err(PluginError::Rejected)
    ));

    // 2. Fill all MAX_STAGED_UPLOADS (16) across 8 actors, then abandon them.
    for actor_idx in 1..(MAX_STAGED_UPLOADS / MAX_STAGED_UPLOADS_PER_ACTOR) {
        let actor_id = format!("actor-{actor_idx}");
        for slot in 0..MAX_STAGED_UPLOADS_PER_ACTOR {
            let req_id = format!("req-a{actor_idx}-s{slot}");
            let grant = auth
                .issue(
                    "node-stage",
                    &vault_id,
                    TransferAction::Write,
                    Some(0),
                    &actor_id,
                    &req_id,
                    NOW + 300,
                )
                .unwrap();
            let req = serde_json::to_vec(&PutChunkRequest {
                grant,
                vault_id: vault_id.clone(),
                expected_generation: 0,
                request_id: req_id,
                total_bytes: raw_big.len(),
                offset: 0,
                data_b64: first_chunk.clone(),
            })
            .unwrap();
            plugin.call_at(VAULT_PUT_CHUNK_ACTION, &req, NOW).unwrap();
        }
    }
    assert_eq!(plugin.staged_count(), MAX_STAGED_UPLOADS);

    // 17th upload from a fresh actor is rejected while the 16 are active.
    let overflow_grant = auth
        .issue(
            "node-stage",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "actor-fresh",
            "req-overflow",
            NOW + 300,
        )
        .unwrap();
    let overflow_req = serde_json::to_vec(&PutChunkRequest {
        grant: overflow_grant.clone(),
        vault_id: vault_id.clone(),
        expected_generation: 0,
        request_id: "req-overflow".to_owned(),
        total_bytes: raw_big.len(),
        offset: 0,
        data_b64: first_chunk.clone(),
    })
    .unwrap();
    assert!(matches!(
        plugin.call_at(VAULT_PUT_CHUNK_ACTION, &overflow_req, NOW + 1),
        Err(PluginError::Rejected)
    ));

    // After STAGED_UPLOAD_IDLE_SECS + 1, all 16 abandoned uploads evict and new writes succeed.
    let after_idle = NOW + STAGED_UPLOAD_IDLE_SECS + 1;
    plugin
        .call_at(VAULT_PUT_CHUNK_ACTION, &overflow_req, after_idle)
        .unwrap();
    assert_eq!(plugin.staged_count(), 1);
    assert_eq!(plugin.staged_bytes(), MAX_VAULT_CHUNK_BYTES);

    // 3. Interleaved uploads on the same vault: writer A commits gen 1, writer B fails with Rejected.
    let env_win =
        seal_vault_envelope(&vault_id, 1, &vault_key, "req-inter-win", &[0x11u8; 5000]).unwrap();
    let env_lose =
        seal_vault_envelope(&vault_id, 1, &vault_key, "req-inter-lose", &[0x22u8; 5000]).unwrap();
    let raw_win = serde_json::to_vec(&env_win).unwrap();
    let raw_lose = serde_json::to_vec(&env_lose).unwrap();
    let grant_win = auth
        .issue(
            "node-stage",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "writer-a",
            "req-inter-win",
            after_idle + 300,
        )
        .unwrap();
    let grant_lose = auth
        .issue(
            "node-stage",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "writer-b",
            "req-inter-lose",
            after_idle + 300,
        )
        .unwrap();

    // Both send chunk 0 interleaved.
    let win_c0 = serde_json::to_vec(&PutChunkRequest {
        grant: grant_win.clone(),
        vault_id: vault_id.clone(),
        expected_generation: 0,
        request_id: "req-inter-win".to_owned(),
        total_bytes: raw_win.len(),
        offset: 0,
        data_b64: B64.encode(&raw_win[..MAX_VAULT_CHUNK_BYTES]),
    })
    .unwrap();
    let lose_c0 = serde_json::to_vec(&PutChunkRequest {
        grant: grant_lose.clone(),
        vault_id: vault_id.clone(),
        expected_generation: 0,
        request_id: "req-inter-lose".to_owned(),
        total_bytes: raw_lose.len(),
        offset: 0,
        data_b64: B64.encode(&raw_lose[..MAX_VAULT_CHUNK_BYTES]),
    })
    .unwrap();
    plugin
        .call_at(VAULT_PUT_CHUNK_ACTION, &win_c0, after_idle + 1)
        .unwrap();
    plugin
        .call_at(VAULT_PUT_CHUNK_ACTION, &lose_c0, after_idle + 1)
        .unwrap();

    // Writer A sends remaining chunks and commits gen 1.
    let mut off = MAX_VAULT_CHUNK_BYTES;
    while off < raw_win.len() {
        let end = (off + MAX_VAULT_CHUNK_BYTES).min(raw_win.len());
        let chunk_req = serde_json::to_vec(&PutChunkRequest {
            grant: grant_win.clone(),
            vault_id: vault_id.clone(),
            expected_generation: 0,
            request_id: "req-inter-win".to_owned(),
            total_bytes: raw_win.len(),
            offset: off,
            data_b64: B64.encode(&raw_win[off..end]),
        })
        .unwrap();
        plugin
            .call_at(VAULT_PUT_CHUNK_ACTION, &chunk_req, after_idle + 2)
            .unwrap();
        off = end;
    }

    // Writer B sends its remaining chunks; final commit fails with stale generation.
    let mut off_b = MAX_VAULT_CHUNK_BYTES;
    let mut lose_err = None;
    while off_b < raw_lose.len() {
        let end = (off_b + MAX_VAULT_CHUNK_BYTES).min(raw_lose.len());
        let chunk_req = serde_json::to_vec(&PutChunkRequest {
            grant: grant_lose.clone(),
            vault_id: vault_id.clone(),
            expected_generation: 0,
            request_id: "req-inter-lose".to_owned(),
            total_bytes: raw_lose.len(),
            offset: off_b,
            data_b64: B64.encode(&raw_lose[off_b..end]),
        })
        .unwrap();
        if let Err(err) = plugin.call_at(VAULT_PUT_CHUNK_ACTION, &chunk_req, after_idle + 2) {
            lose_err = Some(err);
            break;
        }
        off_b = end;
    }
    assert!(matches!(lose_err, Some(PluginError::Rejected)));

    // 4. P2-1: reservation-as-data-arrives + anti-drip + role.status sweep + actor-key isolation (Nit 3).
    let t_cap = after_idle + STAGED_UPLOAD_IDLE_SECS + 5;
    let full_chunk = B64.encode([0x77u8; MAX_VAULT_CHUNK_BYTES]);
    let one_byte_chunk = B64.encode([0x11u8]);
    let make_chunk0 = |actor: &str, req_id: &str, total_bytes: usize, exp: i64| {
        let grant = auth
            .issue(
                "node-stage",
                &vault_id,
                TransferAction::Write,
                Some(1),
                actor,
                req_id,
                exp,
            )
            .unwrap();
        serde_json::to_vec(&PutChunkRequest {
            grant,
            vault_id: vault_id.clone(),
            expected_generation: 1,
            request_id: req_id.to_owned(),
            total_bytes,
            offset: 0,
            data_b64: full_chunk.clone(),
        })
        .unwrap()
    };
    let make_custom_chunk = |actor: &str,
                             req_id: &str,
                             total_bytes: usize,
                             offset: usize,
                             data_b64: String,
                             exp: i64| {
        let grant = auth
            .issue(
                "node-stage",
                &vault_id,
                TransferAction::Write,
                Some(1),
                actor,
                req_id,
                exp,
            )
            .unwrap();
        serde_json::to_vec(&PutChunkRequest {
            grant,
            vault_id: vault_id.clone(),
            expected_generation: 1,
            request_id: req_id.to_owned(),
            total_bytes,
            offset,
            data_b64,
        })
        .unwrap()
    };

    // Two actors each sending 1 byte with huge declared total_bytes (16 MiB each = 32 MiB)
    // only charge 2 actual bytes against the 32 MiB budget and must NOT block a third actor.
    let sixteen_mib = 16 * 1024 * 1024;
    plugin
        .call_at(
            VAULT_PUT_CHUNK_ACTION,
            &make_custom_chunk(
                "drip-a0",
                "req-drip-0",
                sixteen_mib,
                0,
                one_byte_chunk.clone(),
                t_cap + 600,
            ),
            t_cap,
        )
        .unwrap();
    plugin
        .call_at(
            VAULT_PUT_CHUNK_ACTION,
            &make_custom_chunk(
                "drip-a1",
                "req-drip-1",
                sixteen_mib,
                0,
                one_byte_chunk.clone(),
                t_cap + 600,
            ),
            t_cap,
        )
        .unwrap();
    assert_eq!(plugin.staged_bytes(), 2);
    // Third actor can still start an upload immediately.
    plugin
        .call_at(
            VAULT_PUT_CHUNK_ACTION,
            &make_chunk0("honest-a2", "req-honest-2", 20 * 1024 * 1024, t_cap + 600),
            t_cap,
        )
        .unwrap();
    assert_eq!(plugin.staged_bytes(), 2 + MAX_VAULT_CHUNK_BYTES);

    // 1-byte drip at t+29 must NOT refresh the 30 s idle timer; at t+31 the upload is evicted.
    plugin
        .call_at(
            VAULT_PUT_CHUNK_ACTION,
            &make_custom_chunk(
                "drip-a0",
                "req-drip-0",
                sixteen_mib,
                1,
                one_byte_chunk.clone(),
                t_cap + 600,
            ),
            t_cap + STAGED_UPLOAD_IDLE_SECS - 1,
        )
        .unwrap();
    assert!(matches!(
        plugin.call_at(
            VAULT_PUT_CHUNK_ACTION,
            &make_custom_chunk(
                "drip-a0",
                "req-drip-0",
                sixteen_mib,
                2,
                one_byte_chunk,
                t_cap + 600,
            ),
            t_cap + STAGED_UPLOAD_IDLE_SECS + 1,
        ),
        Err(PluginError::Rejected)
    ));

    // role.status sweeps expired staged uploads at `now`.
    let t_sweep = t_cap + STAGED_UPLOAD_IDLE_SECS + 5;
    plugin
        .call_at(
            infraternal_plugin_secrets::plugin::ROLE_STATUS_ACTION,
            b"{}",
            t_sweep,
        )
        .unwrap();
    assert_eq!(plugin.staged_count(), 0);
    assert_eq!(plugin.staged_bytes(), 0);

    // Nit 3: two actors using the exact same (vault_id, request_id) do not overwrite/evict each other.
    plugin
        .call_at(
            VAULT_PUT_CHUNK_ACTION,
            &make_chunk0("iso-actor-1", "shared-req-id", 16384, t_sweep + 300),
            t_sweep,
        )
        .unwrap();
    plugin
        .call_at(
            VAULT_PUT_CHUNK_ACTION,
            &make_chunk0("iso-actor-2", "shared-req-id", 16384, t_sweep + 300),
            t_sweep,
        )
        .unwrap();
    assert_eq!(plugin.staged_count(), 2);
    // Continuing actor 1 at offset=4096 still succeeds because actor 2 did not clobber it.
    plugin
        .call_at(
            VAULT_PUT_CHUNK_ACTION,
            &make_custom_chunk(
                "iso-actor-1",
                "shared-req-id",
                16384,
                MAX_VAULT_CHUNK_BYTES,
                full_chunk.clone(),
                t_sweep + 300,
            ),
            t_sweep + 1,
        )
        .unwrap();
    assert_eq!(plugin.staged_count(), 2);
    assert!(plugin.staged_reserved_bytes() <= MAX_TOTAL_STAGED_BYTES);

    // 5. Grant-expiry bound (< STAGED_UPLOAD_IDLE_SECS): upload with grant expiring at t+5 evicts at t+6.
    let t_grant = t_sweep + STAGED_UPLOAD_IDLE_SECS + 5;
    plugin
        .call_at(
            VAULT_PUT_CHUNK_ACTION,
            &make_chunk0("short-grant", "req-short-1", 16384, t_grant + 5),
            t_grant,
        )
        .unwrap();
    assert_eq!(plugin.staged_count(), 1);
    // At t_grant + 6 (< STAGED_UPLOAD_IDLE_SECS = 30), the short-grant upload must already be evicted.
    plugin
        .call_at(
            VAULT_PUT_CHUNK_ACTION,
            &make_chunk0("short-grant-2", "req-short-2", 16384, t_grant + 300),
            t_grant + 6,
        )
        .unwrap();
    assert_eq!(plugin.staged_count(), 1);

    // 6. Disabling the secrets role via ComponentPlugin::set_enabled(false) immediately clears staged uploads.
    let mut fut = plugin.set_enabled(false);
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    assert!(matches!(
        fut.as_mut().poll(&mut cx),
        std::task::Poll::Ready(Ok(()))
    ));
    assert_eq!(plugin.staged_count(), 0);
    assert_eq!(plugin.staged_bytes(), 0);
    assert_eq!(plugin.staged_reserved_bytes(), 0);

    eprintln!(
        "STAGED_MEMORY_CAP per_actor_cap_bytes={} total_cap_bytes={MAX_TOTAL_STAGED_BYTES}",
        infraternal_plugin_secrets::plugin::MAX_STAGED_BYTES_PER_ACTOR
    );
}

/// Proves 15+ MiB `get_chunk` download runs in O(N) time and `validate_get_chunk_response`
/// rejects empty non-final chunks, oversized `total_bytes`, and mismatched IDs/offsets (J1454 P2-5, P2-6).
#[test]
fn get_chunk_16mib_vault_is_linear_and_client_loop_rejects_malformed_replies() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use infraternal_plugin_secrets::plugin::{
        GetChunkResponse, MAX_SERIALIZED_ENVELOPE_BYTES, chunked_get_via_plugin,
        decode_verified_chunked_envelope, validate_get_chunk_response,
    };

    // P2-6: malformed chunk replies fail closed without looping or unbounded allocation.
    let vault_id = VaultId::generate().expect("os random");
    let other_vault = VaultId::generate().expect("os random");
    let empty_not_done = GetChunkResponse {
        vault_id: vault_id.clone(),
        generation: 1,
        total_bytes: 100,
        offset: 0,
        data_b64: String::new(),
        done: false,
    };
    assert!(matches!(
        validate_get_chunk_response(&vault_id, 0, None, None, &empty_not_done),
        Err(PluginError::Rejected)
    ));

    let oversized = GetChunkResponse {
        vault_id: vault_id.clone(),
        generation: 1,
        total_bytes: MAX_SERIALIZED_ENVELOPE_BYTES + 1,
        offset: 0,
        data_b64: B64.encode(b"abcd"),
        done: false,
    };
    assert!(matches!(
        validate_get_chunk_response(&vault_id, 0, None, None, &oversized),
        Err(PluginError::Rejected)
    ));

    let wrong_vault = GetChunkResponse {
        vault_id: other_vault,
        generation: 1,
        total_bytes: 4,
        offset: 0,
        data_b64: B64.encode(b"abcd"),
        done: true,
    };
    assert!(matches!(
        validate_get_chunk_response(&vault_id, 0, None, None, &wrong_vault),
        Err(PluginError::Rejected)
    ));

    // Wrong offset where offset + chunk.len() <= total_bytes (tests offset check directly, not length rule).
    let wrong_offset = GetChunkResponse {
        vault_id: vault_id.clone(),
        generation: 1,
        total_bytes: 100,
        offset: 0,
        data_b64: B64.encode(b"abcd"),
        done: false,
    };
    assert!(matches!(
        validate_get_chunk_response(&vault_id, 4, Some(1), Some(100), &wrong_offset),
        Err(PluginError::Rejected)
    ));

    // Generation change mid-download is rejected.
    let gen_changed = GetChunkResponse {
        vault_id: vault_id.clone(),
        generation: 2,
        total_bytes: 100,
        offset: 4,
        data_b64: B64.encode(b"efgh"),
        done: false,
    };
    assert!(matches!(
        validate_get_chunk_response(&vault_id, 4, Some(1), Some(100), &gen_changed),
        Err(PluginError::Rejected)
    ));

    // J1464 P2-5: chunk headers advertising generation 1 while assembled JSON has generation 2 must fail.
    let gen2_env = seal_vault_envelope(
        &vault_id,
        2,
        &VaultKey::from_bytes([0x55u8; 32]),
        "req-gen-mismatch",
        b"payload",
    )
    .unwrap();
    let gen2_json = serde_json::to_vec(&gen2_env).unwrap();
    assert!(matches!(
        decode_verified_chunked_envelope(&gen2_json, Some(1)),
        Err(PluginError::Rejected)
    ));
    assert_eq!(
        decode_verified_chunked_envelope(&gen2_json, Some(2))
            .unwrap()
            .generation,
        2
    );

    // Cache invalidation on same-length replacement by another store handle (J1458 P2-5).
    let cache_dir = TempDir::new().unwrap();
    let auth_c = test_authority();
    let store_reader = SecretsNodeStore::new("node-c", cache_dir.path().join("c"), auth_c.clone());
    let store_writer = SecretsNodeStore::new("node-c", cache_dir.path().join("c"), auth_c.clone());
    store_reader.set_role_enabled(true);
    store_writer.set_role_enabled(true);
    let cache_vid = VaultId::generate().expect("os random");
    let cache_key = VaultKey::generate().expect("os random");
    let env_g1 =
        seal_vault_envelope(&cache_vid, 1, &cache_key, "req-g1", b"same-len-payload").unwrap();
    let env_g2 =
        seal_vault_envelope(&cache_vid, 2, &cache_key, "req-g2", b"same-len-payload").unwrap();
    assert_eq!(
        serde_json::to_vec(&env_g1).unwrap().len(),
        serde_json::to_vec(&env_g2).unwrap().len(),
        "test requires exact same serialized length for gen 1 and gen 2"
    );
    let wg1 = auth_c
        .issue(
            "node-c",
            &cache_vid,
            TransferAction::Write,
            Some(0),
            "a",
            "req-g1",
            EXPIRES,
        )
        .unwrap();
    let wg2 = auth_c
        .issue(
            "node-c",
            &cache_vid,
            TransferAction::Write,
            Some(1),
            "a",
            "req-g2",
            EXPIRES,
        )
        .unwrap();
    let rg = auth_c
        .issue(
            "node-c",
            &cache_vid,
            TransferAction::Read,
            None,
            "a",
            "req-r",
            EXPIRES,
        )
        .unwrap();
    store_writer.put_conditional(&wg1, 0, &env_g1, NOW).unwrap();
    let s1 = store_reader
        .get_chunk_slice(&rg, &cache_vid, 0, 64, NOW)
        .unwrap();
    assert_eq!(s1.generation, 1);
    // Replace via second store handle with same-length gen 2 -> reader must report gen 2, never stale gen 1.
    store_writer.put_conditional(&wg2, 1, &env_g2, NOW).unwrap();
    let s2 = store_reader
        .get_chunk_slice(&rg, &cache_vid, 0, 64, NOW)
        .unwrap();
    assert_eq!(s2.generation, 2);

    // P2-5: 15 MiB vault (~20 MiB JSON, >5,000 chunks) downloads in linear O(N) time.
    let tmp = TempDir::new().unwrap();
    let auth = test_authority();
    let store = SecretsNodeStore::new("node-16m", tmp.path().join("node-16m"), auth.clone());
    store.set_role_enabled(true);

    let vault_key = VaultKey::generate().expect("os random");
    let payload_len = 15 * 1024 * 1024;
    let payload = vec![0x3cu8; payload_len];
    let env = seal_vault_envelope(&vault_id, 1, &vault_key, "req-16m", &payload).unwrap();
    let live_now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let write_grant = auth
        .issue(
            "node-16m",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "bench-actor",
            "req-16m",
            live_now + 300,
        )
        .unwrap();
    store
        .put_conditional(&write_grant, 0, &env, live_now)
        .unwrap();

    let read_grant = auth
        .issue(
            "node-16m",
            &vault_id,
            TransferAction::Read,
            None,
            "bench-actor",
            "req-16m-read",
            live_now + 300,
        )
        .unwrap();
    let mut plugin = SecretsAgentPlugin::new(store);
    let t0 = std::time::Instant::now();
    let (fetched, chunks, max_req, max_resp) =
        chunked_get_via_plugin(&mut plugin, &read_grant, &vault_id).unwrap();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(fetched.generation, 1);
    assert_eq!(fetched.ciphertext_sha256, env.ciphertext_sha256);
    assert!(chunks > 5000);
    assert!(max_req <= infraternal_plugin_api::MAX_ACTION_BYTES);
    assert!(max_resp <= infraternal_plugin_api::MAX_ACTION_BYTES);
    assert_eq!(
        plugin.store().chunk_meta_cache_misses(),
        0,
        "write_envelope_atomic populated the Open-File identity cache; 5,121 chunk reads must have 0 full-file re-reads"
    );
    eprintln!(
        "GET_CHUNK_16MIB_BENCH payload_bytes={payload_len} chunks={chunks} max_req={max_req} max_resp={max_resp} elapsed_ms={elapsed_ms:.2}"
    );

    // Measure 50 ms RTT link comparison: sequential 4 KiB action chunks vs 64 KiB binary plugin stream.
    let rtt_ms = 50.0_f64;
    let seq_total_ms = elapsed_ms + f64::from(u32::try_from(chunks).unwrap_or(u32::MAX)) * rtt_ms;

    let stream_path = plugin.store().envelope_path(&vault_id);
    let t_stream = std::time::Instant::now();
    let mut f = fs::File::open(&stream_path).unwrap();
    let mut buf = vec![0u8; 64 * 1024];
    let mut stream_frames = 0usize;
    let mut stream_bytes = 0usize;
    loop {
        use std::io::Read as _;
        let n = f.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        stream_frames += 1;
        stream_bytes += n;
    }
    let stream_local_ms = t_stream.elapsed().as_secs_f64() * 1000.0;
    // 1 RTT open + 1 RTT close + local stream read (pipelined over QUIC/WS ordered stream).
    let stream_total_50ms_rtt_ms = stream_local_ms + 2.0 * rtt_ms;
    assert_eq!(stream_bytes, serde_json::to_vec(&env).unwrap().len());
    eprintln!(
        "STREAM_50MS_BENCH payload_bytes={payload_len} seq_chunks={chunks} seq_local_ms={elapsed_ms:.2} seq_50ms_rtt_ms={seq_total_ms:.2} stream_frames_64k={stream_frames} stream_bytes={stream_bytes} stream_local_ms={stream_local_ms:.2} stream_50ms_rtt_ms={stream_total_50ms_rtt_ms:.2}"
    );
}
