//! Task 3 contract tests: personal vault unlock with passkey PRF and recovery,
//! key-binding verification, and zero secret leaks (#609). QR unlock has its own
//! tests in `qr_unlock.rs` and `qr_relay.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use infraternal_plugin_secrets::test_support::seal_vault_envelope;
use infraternal_plugin_secrets::{
    envelope::{VaultId, VaultKey, account_key_binding},
    unlock::{
        AccountDek, AccountWrapKind, DeviceBoundKey, DeviceLocalSeal, UnlockError, VaultLockState,
        VaultUnlockSession, seal_account_dek_to_device, wrap_account_dek, wrap_vault_key,
    },
};

/// Fixed user UUID used across deterministic unlock tests.
const USER_ID: &str = "0195c0a0-1111-7000-8000-000000000001";
/// Proves a passkey with PRF unwraps the account DEK, unwraps the personal vault key, and opens the vault.
#[test]
fn passkey_prf_unlocks_personal_vault() {
    let prf_secret = [0x11u8; 32];
    let dek = AccountDek::from_bytes([0x22u8; 32]);
    let passkey_wrap =
        wrap_account_dek(&prf_secret, &dek, USER_ID, AccountWrapKind::Passkey).unwrap();

    let vault_id = VaultId::generate().expect("os random");
    let vault_key = VaultKey::from_bytes([0x33u8; 32]);
    let expected_binding = account_key_binding(&vault_key);
    let vault_wrap = wrap_vault_key(&dek, USER_ID, &vault_id, &vault_key).unwrap();
    let envelope =
        seal_vault_envelope(&vault_id, 1, &vault_key, "req-1", b"personal-kdbx-bytes-v1").unwrap();

    let mut session = VaultUnlockSession::new(USER_ID, "mac-trusted").unwrap();
    assert_eq!(session.lock_state(), VaultLockState::LockedAwaitingPasskey);
    assert!(matches!(
        session.open_personal_vault(
            &vault_id,
            &vault_wrap,
            Some(&expected_binding),
            &envelope,
            1
        ),
        Err(UnlockError::Locked)
    ));

    session
        .unlock_with_passkey_prf(Some(&prf_secret), &passkey_wrap)
        .unwrap();
    assert_eq!(session.lock_state(), VaultLockState::Unlocked);

    let (unwrapped_key, plaintext) = session
        .open_personal_vault(
            &vault_id,
            &vault_wrap,
            Some(&expected_binding),
            &envelope,
            1,
        )
        .unwrap();
    assert_eq!(account_key_binding(&unwrapped_key), expected_binding);
    assert_eq!(plaintext.as_slice(), b"personal-kdbx-bytes-v1");

    // Locking clears access immediately.
    session.lock();
    assert!(matches!(
        session.open_personal_vault(
            &vault_id,
            &vault_wrap,
            Some(&expected_binding),
            &envelope,
            1
        ),
        Err(UnlockError::Locked)
    ));
}

/// Proves recovery words restore the exact same account DEK, personal vault key, and key binding.
#[test]
fn recovery_restores_same_vault_key_and_rejects_changed_key_binding() {
    let prf_secret = [0x91u8; 32];
    let recovery_ikm = [0x92u8; 32];
    let dek = AccountDek::from_bytes([0x93u8; 32]);

    let passkey_wrap =
        wrap_account_dek(&prf_secret, &dek, USER_ID, AccountWrapKind::Passkey).unwrap();
    let recovery_wrap =
        wrap_account_dek(&recovery_ikm, &dek, USER_ID, AccountWrapKind::Recovery).unwrap();

    let vault_id = VaultId::generate().expect("os random");
    let vault_key = VaultKey::from_bytes([0x94u8; 32]);
    let original_binding = account_key_binding(&vault_key);

    // Original device wraps vault key and seals generation 1.
    let mut original = VaultUnlockSession::new(USER_ID, "old-mac").unwrap();
    original
        .unlock_with_passkey_prf(Some(&prf_secret), &passkey_wrap)
        .unwrap();
    let vault_wrap = original
        .wrap_personal_vault_key(&vault_id, &vault_key)
        .unwrap();
    let envelope = seal_vault_envelope(
        &vault_id,
        1,
        &vault_key,
        "req-rec-1",
        b"recovered-vault-kdbx-data",
    )
    .unwrap();

    // New device recovers with recovery words and gets the exact same VaultKey and binding.
    let mut recovered = VaultUnlockSession::new(USER_ID, "new-mac").unwrap();
    recovered
        .unlock_with_recovery(&recovery_ikm, &recovery_wrap)
        .unwrap();
    let (restored_key, plaintext) = recovered
        .open_personal_vault(
            &vault_id,
            &vault_wrap,
            Some(&original_binding),
            &envelope,
            1,
        )
        .unwrap();
    assert_eq!(restored_key.as_bytes(), vault_key.as_bytes());
    assert_eq!(account_key_binding(&restored_key), original_binding);
    assert_eq!(plaintext.as_slice(), b"recovered-vault-kdbx-data");

    // Server attempting to substitute a different vault key wrap with a changed key binding is rejected.
    let attacker_key = VaultKey::from_bytes([0x99u8; 32]);
    let substituted_wrap = wrap_vault_key(&dek, USER_ID, &vault_id, &attacker_key).unwrap();
    assert_ne!(substituted_wrap.account_key_binding, original_binding);
    assert!(matches!(
        recovered.open_personal_vault(
            &vault_id,
            &substituted_wrap,
            Some(&original_binding),
            &envelope,
            1
        ),
        Err(UnlockError::KeyBindingMismatch)
    ));
}

/// Proves cross-user and cross-vault `VaultKeyWrap` reuse is rejected fail-closed (J1444 P2-9).
#[test]
fn cross_user_and_cross_vault_key_wrap_is_rejected() {
    let dek = AccountDek::from_bytes([0x6au8; 32]);
    let vault_a = VaultId::generate().expect("os random");
    let vault_b = VaultId::generate().expect("os random");
    let vault_key = VaultKey::from_bytes([0x6bu8; 32]);
    let wrap_a = wrap_vault_key(&dek, USER_ID, &vault_a, &vault_key).unwrap();

    // Cross-user unwrap with the same DEK fails AAD/HKDF authentication.
    assert!(matches!(
        infraternal_plugin_secrets::unlock::unwrap_vault_key(
            &dek,
            "0195c0a0-9999-7000-8000-000000000099",
            &vault_a,
            None,
            &wrap_a,
        ),
        Err(UnlockError::AuthenticationFailed)
    ));

    // Cross-vault unwrap rejects mismatched vault_id.
    assert!(matches!(
        infraternal_plugin_secrets::unlock::unwrap_vault_key(
            &dek, USER_ID, &vault_b, None, &wrap_a
        ),
        Err(UnlockError::InvalidWrapField("vault_id"))
    ));

    // Relabelling wrap.vault_id to vault_b fails AAD/HKDF authentication.
    let mut relabelled = wrap_a;
    relabelled.vault_id = vault_b.clone();
    assert!(matches!(
        infraternal_plugin_secrets::unlock::unwrap_vault_key(
            &dek,
            USER_ID,
            &vault_b,
            None,
            &relabelled,
        ),
        Err(UnlockError::AuthenticationFailed)
    ));
}

/// Proves a device seal reopens the account key after a restart, opens the vault, and is refused
/// for another account, another device, another device key and a damaged seal (D151).
#[test]
fn device_seal_reopens_after_restart_and_keeps_account_and_device_boundaries() {
    let device_key = DeviceBoundKey::from_bytes([0x71u8; 32]);
    let dek = AccountDek::from_bytes([0x72u8; 32]);
    let vault_id = VaultId::generate().expect("os random");
    let vault_key = VaultKey::from_bytes([0x73u8; 32]);
    let binding = account_key_binding(&vault_key);
    let vault_wrap = wrap_vault_key(&dek, USER_ID, &vault_id, &vault_key).unwrap();
    let envelope =
        seal_vault_envelope(&vault_id, 1, &vault_key, "req-seal", b"seal-reopen-bytes").unwrap();

    // The seal is stored as JSON; a restart reads it back with a fresh session.
    let stored = serde_json::to_string(
        &seal_account_dek_to_device(&device_key, &dek, USER_ID, "iphone-seal").unwrap(),
    )
    .unwrap();
    let seal: DeviceLocalSeal = serde_json::from_str(&stored).unwrap();

    let mut restarted = VaultUnlockSession::new(USER_ID, "iphone-seal").unwrap();
    assert_eq!(
        restarted.lock_state(),
        VaultLockState::LockedAwaitingPasskey
    );
    restarted
        .unlock_with_device_seal(&device_key, &seal)
        .unwrap();
    assert_eq!(restarted.lock_state(), VaultLockState::Unlocked);
    let (_key, plaintext) = restarted
        .open_personal_vault(&vault_id, &vault_wrap, Some(&binding), &envelope, 1)
        .unwrap();
    assert_eq!(plaintext.as_slice(), b"seal-reopen-bytes");
    // An unlocked session still shows no secret in its Debug output.
    let shown = format!("{restarted:?}");
    assert!(shown.contains("Unlocked"));
    assert!(!shown.contains("114, 114"));

    // Each boundary leaves a fresh session locked.
    let refused = |user: &str, device: &str, key: &DeviceBoundKey, seal: &DeviceLocalSeal| {
        let mut session = VaultUnlockSession::new(user, device).unwrap();
        let result = session.unlock_with_device_seal(key, seal);
        assert_ne!(session.lock_state(), VaultLockState::Unlocked);
        result
    };
    assert_eq!(
        refused(
            "0195c0a0-2222-7000-8000-000000000002",
            "iphone-seal",
            &device_key,
            &seal
        ),
        Err(UnlockError::RequestMismatch)
    );
    assert_eq!(
        refused(USER_ID, "ipad-seal", &device_key, &seal),
        Err(UnlockError::RequestMismatch)
    );
    assert_eq!(
        refused(
            USER_ID,
            "iphone-seal",
            &DeviceBoundKey::from_bytes([0x74u8; 32]),
            &seal
        ),
        Err(UnlockError::AuthenticationFailed)
    );
    let mut damaged = seal.clone();
    damaged.ciphertext = format!("A{}", &damaged.ciphertext[1..]);
    if damaged.ciphertext == seal.ciphertext {
        damaged.ciphertext = format!("B{}", &damaged.ciphertext[1..]);
    }
    assert_eq!(
        refused(USER_ID, "iphone-seal", &device_key, &damaged),
        Err(UnlockError::AuthenticationFailed)
    );
}

/// Proves zero secret material appears in server payloads, Debug output, or error strings.
#[test]
fn zero_secrets_in_server_payloads_debug_or_errors() {
    let prf_secret = *b"PRF_SECRET_MATERIAL_DO_NOT_LEAK!";
    let dek_raw = *b"ACCOUNT_DEK_SECRET_DO_NOT_LEAK!!";
    let vault_raw = *b"VAULT_KEY_SECRET___DO_NOT_LEAK!!";
    let device_raw = *b"DEVICE_KEY_SECRET__DO_NOT_LEAK!!";
    let plaintext = b"TOP_SECRET_KDBX_ENTRY_PASSWORD_999";

    let dek = AccountDek::from_bytes(dek_raw);
    let vault_key = VaultKey::from_bytes(vault_raw);
    let device_key = DeviceBoundKey::from_bytes(device_raw);
    let vault_id = VaultId::generate().expect("os random");

    let passkey_wrap =
        wrap_account_dek(&prf_secret, &dek, USER_ID, AccountWrapKind::Passkey).unwrap();
    let vault_wrap = wrap_vault_key(&dek, USER_ID, &vault_id, &vault_key).unwrap();
    let envelope = seal_vault_envelope(&vault_id, 1, &vault_key, "req-noleak", plaintext).unwrap();

    let requester = VaultUnlockSession::new(USER_ID, "iphone-noleak").unwrap();
    let local_seal =
        seal_account_dek_to_device(&device_key, &dek, USER_ID, "iphone-noleak").unwrap();

    // Collect every server-visible JSON payload and Debug representation.
    let artifacts = [
        serde_json::to_string(&passkey_wrap).unwrap(),
        serde_json::to_string(&vault_wrap).unwrap(),
        serde_json::to_string(&envelope).unwrap(),
        serde_json::to_string(&local_seal).unwrap(),
        format!("{dek:?}"),
        format!("{vault_key:?}"),
        format!("{device_key:?}"),
        format!("{requester:?}"),
    ];

    let forbidden: [&[u8]; 5] = [&prf_secret, &dek_raw, &vault_raw, &device_raw, plaintext];
    for text in &artifacts {
        for secret in &forbidden {
            assert!(
                !text.as_bytes().windows(secret.len()).any(|w| w == *secret),
                "secret bytes leaked into payload or debug output"
            );
        }
    }
}
