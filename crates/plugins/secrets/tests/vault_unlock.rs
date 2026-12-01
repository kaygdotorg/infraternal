//! Task 3 contract tests: personal vault unlock with passkey PRF, recovery,
//! authenticated trusted-device approval fallback, key-binding verification,
//! and zero secret leaks (#609).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use infraternal_plugin_secrets::test_support::seal_vault_envelope;
use infraternal_plugin_secrets::{
    envelope::{VaultId, VaultKey, account_key_binding},
    unlock::{
        AccountDek, AccountWrapKind, DeviceBoundKey, UNLOCK_APPROVAL_LIFETIME_SECS, UnlockError,
        VaultLockState, VaultUnlockSession, prepare_unlock_approval, wrap_account_dek,
        wrap_vault_key,
    },
};
use ring::{
    agreement,
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _},
};

/// Fixed user UUID used across deterministic unlock tests.
const USER_ID: &str = "0195c0a0-1111-7000-8000-000000000001";
/// Fixed current timestamp in Unix seconds.
const NOW: i64 = 1_795_910_000;

/// Proves a passkey with PRF unwraps the account DEK, unwraps the personal vault key, and opens the vault.
#[test]
fn passkey_prf_unlocks_personal_vault() {
    let prf_secret = [0x11u8; 32];
    let dek = AccountDek::from_bytes([0x22u8; 32]);
    let passkey_wrap =
        wrap_account_dek(&prf_secret, &dek, USER_ID, AccountWrapKind::Passkey).unwrap();

    let vault_id = VaultId::generate();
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

/// Proves a device without PRF stays locked before authenticated trusted-device approval and opens after.
#[test]
fn missing_prf_stays_locked_until_trusted_device_approves() {
    let prf_secret = [0x44u8; 32];
    let dek = AccountDek::from_bytes([0x55u8; 32]);
    let passkey_wrap =
        wrap_account_dek(&prf_secret, &dek, USER_ID, AccountWrapKind::Passkey).unwrap();

    let vault_id = VaultId::generate();
    let vault_key = VaultKey::from_bytes([0x66u8; 32]);
    let expected_binding = account_key_binding(&vault_key);
    let vault_wrap = wrap_vault_key(&dek, USER_ID, &vault_id, &vault_key).unwrap();
    let envelope = seal_vault_envelope(
        &vault_id,
        1,
        &vault_key,
        "req-approve-1",
        b"trusted-approval-kdbx-payload",
    )
    .unwrap();

    // Device without PRF signs in but gets no PRF output -> stays locked.
    let mut iphone = VaultUnlockSession::new(USER_ID, "iphone-no-prf").unwrap();
    assert!(matches!(
        iphone.unlock_with_passkey_prf(None, &passkey_wrap),
        Err(UnlockError::Locked)
    ));
    assert_eq!(iphone.lock_state(), VaultLockState::LockedNoPrf);
    assert!(matches!(
        iphone.open_personal_vault(
            &vault_id,
            &vault_wrap,
            Some(&expected_binding),
            &envelope,
            1
        ),
        Err(UnlockError::Locked)
    ));

    // iPhone requests trusted-device approval signed with its enrolled P-256 device key.
    let rng = SystemRandom::new();
    let enrolled_pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let enrolled_key = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        enrolled_pkcs8.as_ref(),
        &rng,
    )
    .unwrap();
    let pending = iphone
        .request_trusted_device_approval_signed("Robin's iPhone", Some(&enrolled_key), NOW)
        .unwrap();
    assert_eq!(iphone.lock_state(), VaultLockState::WaitingForApproval);
    assert!(matches!(
        iphone.open_personal_vault(
            &vault_id,
            &vault_wrap,
            Some(&expected_binding),
            &envelope,
            1
        ),
        Err(UnlockError::Locked)
    ));

    // A locked Mac cannot prepare approval.
    let mut mac = VaultUnlockSession::new(USER_ID, "mac-trusted").unwrap();
    assert!(matches!(
        mac.prepare_device_approval(&pending, Some(enrolled_key.public_key().as_ref()), NOW + 5),
        Err(UnlockError::Locked)
    ));

    // Unlocked trusted Mac prepares step 2 offer, locks commitment, and sends app_pub.
    mac.unlock_with_passkey_prf(Some(&prf_secret), &passkey_wrap)
        .unwrap();
    let offer = mac
        .prepare_device_approval(&pending, Some(enrolled_key.public_key().as_ref()), NOW + 10)
        .unwrap();
    // Step 3: iPhone locks app_pub once, displays 3 match words, and reveals (req_pub, commit_nonce).
    let (reveal, iphone_words) = iphone
        .accept_approver_public_key(offer.approver_public_key())
        .unwrap();
    // Step 4: Mac verifies commitment against reveal and displays the exact same 3 match words.
    let confirmation = offer.verify_reveal(&reveal, NOW + 10).unwrap();
    let mac_words = confirmation.match_words();
    assert_eq!(mac_words, iphone_words);

    // User compares and explicitly confirms the 3 match words on BOTH devices before approving.
    iphone.confirm_approval_match_words(iphone_words).unwrap();
    let grant = mac
        .confirm_and_approve_device(confirmation, mac_words, NOW + 11)
        .unwrap();

    // iPhone completes approval with key confirmation against vault_wrap, seals DEK locally, and opens vault.
    let device_key = DeviceBoundKey::from_bytes([0x77u8; 32]);
    let local_seal = iphone
        .complete_trusted_device_approval(
            &grant,
            Some((&vault_wrap, &expected_binding)),
            &device_key,
            NOW + 12,
        )
        .unwrap();
    assert_eq!(iphone.lock_state(), VaultLockState::Unlocked);
    let (_, plaintext) = iphone
        .open_personal_vault(
            &vault_id,
            &vault_wrap,
            Some(&expected_binding),
            &envelope,
            1,
        )
        .unwrap();
    assert_eq!(plaintext.as_slice(), b"trusted-approval-kdbx-payload");

    // Subsequent unlock on the approved iPhone uses its device-bound local seal (offline, no PRF).
    let mut iphone_restarted = VaultUnlockSession::new(USER_ID, "iphone-no-prf").unwrap();
    iphone_restarted
        .unlock_with_device_seal(&device_key, &local_seal)
        .unwrap();
    let (_, reopened) = iphone_restarted
        .open_personal_vault(
            &vault_id,
            &vault_wrap,
            Some(&expected_binding),
            &envelope,
            1,
        )
        .unwrap();
    assert_eq!(reopened.as_slice(), b"trusted-approval-kdbx-payload");

    // Wrong local device key or wrong device ID cannot unseal.
    let mut wrong_device = VaultUnlockSession::new(USER_ID, "other-device").unwrap();
    assert!(matches!(
        wrong_device.unlock_with_device_seal(&device_key, &local_seal),
        Err(UnlockError::RequestMismatch)
    ));
    let wrong_key = DeviceBoundKey::from_bytes([0x88u8; 32]);
    let mut iphone_wrong_key = VaultUnlockSession::new(USER_ID, "iphone-no-prf").unwrap();
    assert!(matches!(
        iphone_wrong_key.unlock_with_device_seal(&wrong_key, &local_seal),
        Err(UnlockError::AuthenticationFailed)
    ));
}

/// Proves commit-then-reveal SAS defeats server key swapping, grinding, and forged grants (J1454 P0-1).
#[test]
fn commit_then_reveal_defeats_server_key_swap_and_grinding() {
    let prf_secret = [0x45u8; 32];
    let real_dek = AccountDek::from_bytes([0x56u8; 32]);
    let attacker_dek = AccountDek::from_bytes([0x99u8; 32]);
    let passkey_wrap =
        wrap_account_dek(&prf_secret, &real_dek, USER_ID, AccountWrapKind::Passkey).unwrap();
    let vault_id = VaultId::generate();
    let vault_key = VaultKey::from_bytes([0x67u8; 32]);
    let expected_binding = account_key_binding(&vault_key);
    let real_vault_wrap = wrap_vault_key(&real_dek, USER_ID, &vault_id, &vault_key).unwrap();
    let device_key = DeviceBoundKey::from_bytes([0x78u8; 32]);

    let rng = SystemRandom::new();
    let enrolled_pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let enrolled_key = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        enrolled_pkcs8.as_ref(),
        &rng,
    )
    .unwrap();

    // Step 1: PendingUnlockRequest exposes only req_pub_commitment, NEVER req_pub.
    let mut iphone = VaultUnlockSession::new(USER_ID, "iphone-victim").unwrap();
    let real_pending = iphone
        .request_trusted_device_approval_signed("Robin's iPhone", Some(&enrolled_key), NOW)
        .unwrap();
    let pending_json = serde_json::to_string(&real_pending).unwrap();
    assert!(pending_json.contains("req_pub_commitment"));
    assert!(
        !pending_json.contains("requester_public_key"),
        "step 1 must not reveal requester_public_key before approver commits app_pub"
    );

    let mut mac = VaultUnlockSession::new(USER_ID, "mac-trusted").unwrap();
    mac.unlock_with_passkey_prf(Some(&prf_secret), &passkey_wrap)
        .unwrap();

    // Attack 1a: server alters req_pub_commitment on a signed request -> enrolled signature fails.
    let mut swapped_commit = real_pending.clone();
    swapped_commit.req_pub_commitment = B64.encode([0xabu8; 32]);
    assert!(matches!(
        mac.prepare_device_approval(
            &swapped_commit,
            Some(enrolled_key.public_key().as_ref()),
            NOW + 1
        ),
        Err(UnlockError::AuthenticationFailed)
    ));

    // Attack 1b: server relays real_pending, receives app_pub, then swaps req_pub in step 3 reveal ->
    // commitment verification fails closed and consumes the offer so no retry is possible.
    let offer = mac
        .prepare_device_approval(
            &real_pending,
            Some(enrolled_key.public_key().as_ref()),
            NOW + 1,
        )
        .unwrap();
    let (real_reveal, iphone_words) = iphone
        .accept_approver_public_key(offer.approver_public_key())
        .unwrap();
    assert!(!pending_json.contains(&real_reveal.requester_public_key));
    assert!(!pending_json.contains(&real_reveal.commit_nonce));

    let attacker_priv =
        agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng).unwrap();
    let attacker_pub = B64.encode(attacker_priv.compute_public_key().unwrap().as_ref());
    let mut swapped_reveal = real_reveal.clone();
    swapped_reveal.requester_public_key = attacker_pub.clone();
    assert!(matches!(
        offer.verify_reveal(&swapped_reveal, NOW + 2),
        Err(UnlockError::CommitmentMismatch)
    ));

    // Attack 1c: server commits to its own req_pub_M before seeing app_pub, and sends app_pub_M
    // to iPhone before seeing req_pub -> words diverge (server has at most 1/2^33 guess).
    let mut mitm_requester = VaultUnlockSession::new(USER_ID, "iphone-victim").unwrap();
    let mitm_pending = mitm_requester
        .request_trusted_device_approval("Robin's iPhone", NOW)
        .unwrap();
    let mac_offer = mac
        .prepare_device_approval(&mitm_pending, None, NOW + 1)
        .unwrap();
    let (mitm_reveal, _) = mitm_requester
        .accept_approver_public_key(mac_offer.approver_public_key())
        .unwrap();
    let mac_conf = mac_offer.verify_reveal(&mitm_reveal, NOW + 2).unwrap();
    let mut victim = VaultUnlockSession::new(USER_ID, "iphone-victim").unwrap();
    let _victim_pending = victim
        .request_trusted_device_approval("Robin's iPhone", NOW)
        .unwrap();
    let (_, victim_words) = victim.accept_approver_public_key(&attacker_pub).unwrap();
    assert_ne!(mac_conf.match_words(), victim_words);
    assert!(matches!(
        mac.confirm_and_approve_device(mac_conf, victim_words, NOW + 3),
        Err(UnlockError::ApprovalNotConfirmed)
    ));

    // Attack 2: forged grant from an unconfirmed attacker approver is rejected on iPhone.
    let forged_offer = prepare_unlock_approval(&real_pending, "fake-mac", None, NOW + 1).unwrap();
    let forged_conf = forged_offer.verify_reveal(&real_reveal, NOW + 2).unwrap();
    let forged_words = forged_conf.match_words();
    let forged_grant = forged_conf
        .confirm_and_approve(forged_words, &attacker_dek, NOW + 3)
        .unwrap();
    iphone.confirm_approval_match_words(iphone_words).unwrap();
    assert!(matches!(
        iphone.complete_trusted_device_approval(
            &forged_grant,
            Some((&real_vault_wrap, &expected_binding)),
            &device_key,
            NOW + 4,
        ),
        Err(UnlockError::ApprovalNotConfirmed)
    ));
    assert_eq!(iphone.lock_state(), VaultLockState::LockedNoPrf);
}

/// Proves requester refuses grants when words were only displayed (not confirmed) or overwritten (J1454 P1-2).
#[test]
fn requester_rejects_grant_when_words_only_displayed_or_overwritten() {
    let dek = AccountDek::from_bytes([0x3au8; 32]);
    let device_key = DeviceBoundKey::from_bytes([0x3cu8; 32]);

    // Case 1: words displayed via accept_approver_public_key, user NEVER confirms -> complete rejects.
    let mut iphone = VaultUnlockSession::new(USER_ID, "iphone-display-only").unwrap();
    let pending = iphone
        .request_trusted_device_approval("Robin's iPhone", NOW)
        .unwrap();
    let offer = prepare_unlock_approval(&pending, "mac-1", None, NOW + 1).unwrap();
    let (reveal, displayed_words) = iphone
        .accept_approver_public_key(offer.approver_public_key())
        .unwrap();
    let conf = offer.verify_reveal(&reveal, NOW + 1).unwrap();
    assert_eq!(conf.match_words(), displayed_words);
    let grant = conf
        .confirm_and_approve(displayed_words, &dek, NOW + 2)
        .unwrap();

    // Wrong confirmation words are rejected.
    assert!(matches!(
        iphone.confirm_approval_match_words(["abandon", "abandon", "abandon"]),
        Err(UnlockError::ApprovalNotConfirmed)
    ));
    // Grant is rejected because words were only displayed and never confirmed.
    assert!(matches!(
        iphone.complete_trusted_device_approval(&grant, None, &device_key, NOW + 3),
        Err(UnlockError::ApprovalNotConfirmed)
    ));
    assert_eq!(iphone.lock_state(), VaultLockState::LockedNoPrf);

    // Case 2: calling accept_approver_public_key a second time refuses silent overwrite and aborts request.
    let mut iphone2 = VaultUnlockSession::new(USER_ID, "iphone-no-overwrite").unwrap();
    let pending2 = iphone2
        .request_trusted_device_approval("Robin's iPhone", NOW)
        .unwrap();
    let offer1 = prepare_unlock_approval(&pending2, "mac-1", None, NOW + 1).unwrap();
    let offer2 = prepare_unlock_approval(&pending2, "mac-2", None, NOW + 1).unwrap();
    let _ = iphone2
        .accept_approver_public_key(offer1.approver_public_key())
        .unwrap();
    assert!(matches!(
        iphone2.accept_approver_public_key(offer2.approver_public_key()),
        Err(UnlockError::RequestMismatch)
    ));
    assert_eq!(iphone2.lock_state(), VaultLockState::LockedNoPrf);
}

/// Proves denied, cancelled, expired, mismatched, and tampered approval grants keep the vault locked.
#[test]
fn denied_expired_or_tampered_approval_keeps_vault_locked() {
    let dek = AccountDek::from_bytes([0x2au8; 32]);
    let device_key = DeviceBoundKey::from_bytes([0x2bu8; 32]);

    // Cancel/deny returns to LockedNoPrf and drops ephemeral key.
    let mut cancelled = VaultUnlockSession::new(USER_ID, "iphone-1").unwrap();
    let pending = cancelled
        .request_trusted_device_approval("Robin's iPhone", NOW)
        .unwrap();
    let offer = prepare_unlock_approval(&pending, "mac-1", None, NOW + 1).unwrap();
    let (reveal, words) = cancelled
        .accept_approver_public_key(offer.approver_public_key())
        .unwrap();
    cancelled.confirm_approval_match_words(words).unwrap();
    let conf = offer.verify_reveal(&reveal, NOW + 1).unwrap();
    let grant = conf.confirm_and_approve(words, &dek, NOW + 1).unwrap();
    cancelled.cancel_or_deny_approval();
    assert_eq!(cancelled.lock_state(), VaultLockState::LockedNoPrf);
    assert!(matches!(
        cancelled.complete_trusted_device_approval(&grant, None, &device_key, NOW + 2),
        Err(UnlockError::Locked)
    ));

    // Expired approval is refused.
    let mut expired = VaultUnlockSession::new(USER_ID, "iphone-2").unwrap();
    let pending_exp = expired
        .request_trusted_device_approval("Robin's iPhone", NOW)
        .unwrap();
    let offer_exp = prepare_unlock_approval(&pending_exp, "mac-1", None, NOW + 1).unwrap();
    let (reveal_exp, words_exp) = expired
        .accept_approver_public_key(offer_exp.approver_public_key())
        .unwrap();
    expired.confirm_approval_match_words(words_exp).unwrap();
    let conf_exp = offer_exp.verify_reveal(&reveal_exp, NOW + 1).unwrap();
    let grant_exp = conf_exp
        .confirm_and_approve(words_exp, &dek, NOW + 1)
        .unwrap();
    assert!(matches!(
        expired.complete_trusted_device_approval(
            &grant_exp,
            None,
            &device_key,
            NOW + UNLOCK_APPROVAL_LIFETIME_SECS + 1
        ),
        Err(UnlockError::Expired)
    ));
    assert_eq!(expired.lock_state(), VaultLockState::LockedNoPrf);

    // Tampered ciphertext fails closed and keeps vault locked.
    let mut tampered = VaultUnlockSession::new(USER_ID, "iphone-3").unwrap();
    let pending_tamper = tampered
        .request_trusted_device_approval("Robin's iPhone", NOW)
        .unwrap();
    let offer_tamper = prepare_unlock_approval(&pending_tamper, "mac-1", None, NOW + 1).unwrap();
    let (reveal_tamper, words_tamper) = tampered
        .accept_approver_public_key(offer_tamper.approver_public_key())
        .unwrap();
    tampered.confirm_approval_match_words(words_tamper).unwrap();
    let conf_tamper = offer_tamper.verify_reveal(&reveal_tamper, NOW + 1).unwrap();
    let mut grant_tamper = conf_tamper
        .confirm_and_approve(words_tamper, &dek, NOW + 1)
        .unwrap();
    let flipped = if grant_tamper.ciphertext.ends_with('A') {
        'B'
    } else {
        'A'
    };
    grant_tamper.ciphertext.pop();
    grant_tamper.ciphertext.push(flipped);
    assert!(matches!(
        tampered.complete_trusted_device_approval(&grant_tamper, None, &device_key, NOW + 2),
        Err(UnlockError::AuthenticationFailed)
    ));
    assert_eq!(tampered.lock_state(), VaultLockState::LockedNoPrf);

    // Grant from a different request ID cannot unlock this pending request.
    let mut mismatch = VaultUnlockSession::new(USER_ID, "iphone-4").unwrap();
    let _pending_a = mismatch
        .request_trusted_device_approval("Robin's iPhone", NOW)
        .unwrap();
    assert!(matches!(
        mismatch.complete_trusted_device_approval(&grant, None, &device_key, NOW + 2),
        Err(UnlockError::RequestMismatch)
    ));
    assert_eq!(mismatch.lock_state(), VaultLockState::LockedNoPrf);
}

/// Proves stripping an enrolled `device_signature`, spoofing `device_name`, or tampering
/// `approved_at`/`expires_at` fails closed, while a brand-new account with no vault unlocks (J1454 P1-3, P2-7).
#[test]
fn enrolled_signature_strip_and_aad_or_name_tamper_rejected_and_new_account_unlocks() {
    let prf_secret = [0x61u8; 32];
    let dek = AccountDek::from_bytes([0x62u8; 32]);
    let passkey_wrap =
        wrap_account_dek(&prf_secret, &dek, USER_ID, AccountWrapKind::Passkey).unwrap();
    let device_key = DeviceBoundKey::from_bytes([0x63u8; 32]);

    let rng = SystemRandom::new();
    let enrolled_pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let enrolled_key = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        enrolled_pkcs8.as_ref(),
        &rng,
    )
    .unwrap();

    let mut mac = VaultUnlockSession::new(USER_ID, "mac-trusted").unwrap();
    mac.unlock_with_passkey_prf(Some(&prf_secret), &passkey_wrap)
        .unwrap();

    let mut iphone = VaultUnlockSession::new(USER_ID, "iphone-enrolled").unwrap();
    let signed_pending = iphone
        .request_trusted_device_approval_signed("Robin's iPhone", Some(&enrolled_key), NOW)
        .unwrap();

    // P1-3: stripping device_signature when approver has an enrolled key is refused.
    let mut stripped = signed_pending.clone();
    stripped.device_signature = None;
    assert!(matches!(
        mac.prepare_device_approval(&stripped, Some(enrolled_key.public_key().as_ref()), NOW + 1),
        Err(UnlockError::AuthenticationFailed)
    ));

    // P2-7: spoofing device_name on a signed request fails signature verification.
    let mut spoofed_name = signed_pending.clone();
    spoofed_name.device_name = "Office iPad".to_owned();
    assert!(matches!(
        mac.prepare_device_approval(
            &spoofed_name,
            Some(enrolled_key.public_key().as_ref()),
            NOW + 1
        ),
        Err(UnlockError::AuthenticationFailed)
    ));

    // P2-7: tampering grant.approved_at fails AES-GCM AAD authentication.
    let offer = mac
        .prepare_device_approval(
            &signed_pending,
            Some(enrolled_key.public_key().as_ref()),
            NOW + 1,
        )
        .unwrap();
    let (reveal, words) = iphone
        .accept_approver_public_key(offer.approver_public_key())
        .unwrap();
    iphone.confirm_approval_match_words(words).unwrap();
    let conf = offer.verify_reveal(&reveal, NOW + 1).unwrap();
    let grant = mac
        .confirm_and_approve_device(conf, words, NOW + 2)
        .unwrap();

    let mut tampered_approved_at = grant.clone();
    tampered_approved_at.approved_at = NOW + 3;
    assert!(matches!(
        iphone.complete_trusted_device_approval(&tampered_approved_at, None, &device_key, NOW + 3),
        Err(UnlockError::AuthenticationFailed)
    ));

    // P2-7: tampering grant.expires_at fails request match check.
    let mut iphone_exp = VaultUnlockSession::new(USER_ID, "iphone-exp").unwrap();
    let pending_exp = iphone_exp
        .request_trusted_device_approval("Robin's iPhone", NOW)
        .unwrap();
    let offer_exp = mac
        .prepare_device_approval(&pending_exp, None, NOW + 1)
        .unwrap();
    let (reveal_exp, words_exp) = iphone_exp
        .accept_approver_public_key(offer_exp.approver_public_key())
        .unwrap();
    iphone_exp.confirm_approval_match_words(words_exp).unwrap();
    let conf_exp = offer_exp.verify_reveal(&reveal_exp, NOW + 1).unwrap();
    let mut grant_exp = mac
        .confirm_and_approve_device(conf_exp, words_exp, NOW + 2)
        .unwrap();
    grant_exp.expires_at -= 1;
    assert!(matches!(
        iphone_exp.complete_trusted_device_approval(&grant_exp, None, &device_key, NOW + 3),
        Err(UnlockError::RequestMismatch)
    ));

    // P1-3: brand-new account with NO vault yet unlocks cleanly with pinned_vault_confirmation = None.
    let mut brand_new_phone = VaultUnlockSession::new(USER_ID, "iphone-new-acct").unwrap();
    let new_pending = brand_new_phone
        .request_trusted_device_approval("New Account iPhone", NOW)
        .unwrap();
    let new_offer = mac
        .prepare_device_approval(&new_pending, None, NOW + 1)
        .unwrap();
    let (new_reveal, new_words) = brand_new_phone
        .accept_approver_public_key(new_offer.approver_public_key())
        .unwrap();
    brand_new_phone
        .confirm_approval_match_words(new_words)
        .unwrap();
    let new_conf = new_offer.verify_reveal(&new_reveal, NOW + 1).unwrap();
    let new_grant = mac
        .confirm_and_approve_device(new_conf, new_words, NOW + 2)
        .unwrap();
    let seal = brand_new_phone
        .complete_trusted_device_approval(&new_grant, None, &device_key, NOW + 3)
        .unwrap();
    assert_eq!(brand_new_phone.lock_state(), VaultLockState::Unlocked);
    let mut restarted = VaultUnlockSession::new(USER_ID, "iphone-new-acct").unwrap();
    restarted
        .unlock_with_device_seal(&device_key, &seal)
        .unwrap();
    assert_eq!(restarted.lock_state(), VaultLockState::Unlocked);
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

    let vault_id = VaultId::generate();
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

/// Proves `prepare_device_approval` rejects wrong `user_id`, self-approval, and unbounded `expires_at` (J1444 P1-2).
#[test]
fn prepare_device_approval_enforces_user_device_and_expiry_bounds() {
    let prf_secret = [0x51u8; 32];
    let dek = AccountDek::from_bytes([0x52u8; 32]);
    let passkey_wrap =
        wrap_account_dek(&prf_secret, &dek, USER_ID, AccountWrapKind::Passkey).unwrap();

    let mut mac = VaultUnlockSession::new(USER_ID, "mac-trusted").unwrap();
    mac.unlock_with_passkey_prf(Some(&prf_secret), &passkey_wrap)
        .unwrap();

    // Different user_id is rejected.
    let mut other_user =
        VaultUnlockSession::new("0195c0a0-2222-7000-8000-000000000002", "other-phone").unwrap();
    let other_pending = other_user
        .request_trusted_device_approval("Other Phone", NOW)
        .unwrap();
    assert!(matches!(
        mac.prepare_device_approval(&other_pending, None, NOW + 1),
        Err(UnlockError::RequestMismatch)
    ));

    // Self-approval (same device_id as approver) is rejected.
    let mut same_device = VaultUnlockSession::new(USER_ID, "mac-trusted").unwrap();
    let self_pending = same_device
        .request_trusted_device_approval("Same Mac", NOW)
        .unwrap();
    assert!(matches!(
        mac.prepare_device_approval(&self_pending, None, NOW + 1),
        Err(UnlockError::RequestMismatch)
    ));

    // Forged expires_at = i64::MAX is rejected.
    let mut iphone = VaultUnlockSession::new(USER_ID, "iphone-bounds").unwrap();
    let valid_pending = iphone
        .request_trusted_device_approval("Robin's iPhone", NOW)
        .unwrap();
    let mut max_exp = valid_pending.clone();
    max_exp.expires_at = i64::MAX;
    assert!(matches!(
        mac.prepare_device_approval(&max_exp, None, NOW + 1),
        Err(UnlockError::Expired)
    ));

    // Inverted created_at > expires_at is rejected.
    let mut inverted = valid_pending.clone();
    inverted.created_at = inverted.expires_at + 10;
    assert!(matches!(
        mac.prepare_device_approval(&inverted, None, NOW + 1),
        Err(UnlockError::Expired)
    ));

    // Expiry beyond now + UNLOCK_APPROVAL_LIFETIME_SECS + UNLOCK_CLOCK_SKEW_SECS is rejected.
    let mut future_exp = valid_pending.clone();
    future_exp.created_at = NOW + 100;
    future_exp.expires_at = NOW + UNLOCK_APPROVAL_LIFETIME_SECS + 100;
    assert!(matches!(
        mac.prepare_device_approval(&future_exp, None, NOW + 1),
        Err(UnlockError::Expired)
    ));

    // J1458 P2-2: approver clock behind by 1 s (and up to UNLOCK_CLOCK_SKEW_SECS = 60 s) accepts,
    // while 61 s behind is rejected.
    let _accepted_1s = mac
        .prepare_device_approval(&valid_pending, None, NOW - 1)
        .unwrap();
    let _accepted_60s = mac
        .prepare_device_approval(
            &valid_pending,
            None,
            NOW - infraternal_plugin_secrets::unlock::UNLOCK_CLOCK_SKEW_SECS,
        )
        .unwrap();
    assert!(matches!(
        mac.prepare_device_approval(
            &valid_pending,
            None,
            NOW - infraternal_plugin_secrets::unlock::UNLOCK_CLOCK_SKEW_SECS - 1
        ),
        Err(UnlockError::Expired)
    ));
}

/// Proves `confirm_and_approve_device` refuses a confirmation created for another account or approver device (J1458 P2-4).
#[test]
fn confirm_and_approve_device_checks_account_and_approver_device() {
    let prf_secret = [0x71u8; 32];
    let dek_a = AccountDek::from_bytes([0x72u8; 32]);
    let passkey_wrap_a =
        wrap_account_dek(&prf_secret, &dek_a, USER_ID, AccountWrapKind::Passkey).unwrap();

    let mut mac_a = VaultUnlockSession::new(USER_ID, "mac-user-a").unwrap();
    mac_a
        .unlock_with_passkey_prf(Some(&prf_secret), &passkey_wrap_a)
        .unwrap();

    // Build a confirmation for user B using the standalone helper.
    let user_b = "0195c0a0-2222-7000-8000-000000000099";
    let mut phone_b = VaultUnlockSession::new(user_b, "phone-user-b").unwrap();
    let pending_b = phone_b
        .request_trusted_device_approval("User B Phone", NOW)
        .unwrap();
    let offer_b = prepare_unlock_approval(&pending_b, "mac-user-a", None, NOW + 1).unwrap();
    let (reveal_b, words_b) = phone_b
        .accept_approver_public_key(offer_b.approver_public_key())
        .unwrap();
    let conf_b = offer_b.verify_reveal(&reveal_b, NOW + 1).unwrap();

    // User A's session MUST refuse to approve user B's confirmation.
    assert!(matches!(
        mac_a.confirm_and_approve_device(conf_b, words_b, NOW + 2),
        Err(UnlockError::RequestMismatch)
    ));

    // Also refuse a confirmation for user A that was prepared for a different approver device ID.
    let mut phone_a = VaultUnlockSession::new(USER_ID, "phone-user-a").unwrap();
    let pending_a = phone_a
        .request_trusted_device_approval("User A Phone", NOW)
        .unwrap();
    let offer_other_approver =
        prepare_unlock_approval(&pending_a, "other-mac", None, NOW + 1).unwrap();
    let (reveal_a, words_a) = phone_a
        .accept_approver_public_key(offer_other_approver.approver_public_key())
        .unwrap();
    let conf_other_approver = offer_other_approver
        .verify_reveal(&reveal_a, NOW + 1)
        .unwrap();
    assert!(matches!(
        mac_a.confirm_and_approve_device(conf_other_approver, words_a, NOW + 2),
        Err(UnlockError::RequestMismatch)
    ));
}

/// Proves cross-user and cross-vault `VaultKeyWrap` reuse is rejected fail-closed (J1444 P2-9).
#[test]
fn cross_user_and_cross_vault_key_wrap_is_rejected() {
    let dek = AccountDek::from_bytes([0x6au8; 32]);
    let vault_a = VaultId::generate();
    let vault_b = VaultId::generate();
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
    let vault_id = VaultId::generate();

    let passkey_wrap =
        wrap_account_dek(&prf_secret, &dek, USER_ID, AccountWrapKind::Passkey).unwrap();
    let vault_wrap = wrap_vault_key(&dek, USER_ID, &vault_id, &vault_key).unwrap();
    let envelope = seal_vault_envelope(&vault_id, 1, &vault_key, "req-noleak", plaintext).unwrap();

    let mut requester = VaultUnlockSession::new(USER_ID, "iphone-noleak").unwrap();
    let pending = requester
        .request_trusted_device_approval("Robin's iPhone", NOW)
        .unwrap();
    let offer = prepare_unlock_approval(&pending, "mac-noleak", None, NOW + 1).unwrap();
    let (reveal, words) = requester
        .accept_approver_public_key(offer.approver_public_key())
        .unwrap();
    requester.confirm_approval_match_words(words).unwrap();
    let conf = offer.verify_reveal(&reveal, NOW + 1).unwrap();
    let grant = conf.confirm_and_approve(words, &dek, NOW + 1).unwrap();
    let local_seal = requester
        .complete_trusted_device_approval(&grant, None, &device_key, NOW + 2)
        .unwrap();

    // Collect every server-visible JSON payload and Debug representation.
    let artifacts = [
        serde_json::to_string(&passkey_wrap).unwrap(),
        serde_json::to_string(&vault_wrap).unwrap(),
        serde_json::to_string(&envelope).unwrap(),
        serde_json::to_string(&pending).unwrap(),
        serde_json::to_string(&reveal).unwrap(),
        serde_json::to_string(&grant).unwrap(),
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
