//! Opens the account key with the 32-byte recovery key, against a vector made
//! outside the Rust core (#609).
//!
//! `contracts/vectors/secrets/recovery-wrap-v1.json` is written by
//! `generate-recovery-wrap.mjs` with Node's own crypto. The core must open it
//! as `contracts/keywrap.md` says, and must refuse a wrap of another kind, of
//! another account, a damaged one and a key of the wrong size. The recovery key
//! is taken as 32 bytes, as today; turning the words into those bytes is not
//! done here. D25's wait belongs to account recovery, not to this unwrap.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use infraternal_plugin_secrets::unlock::{
    AccountDek, AccountKeyWrap, AccountWrapKind, UnlockError, VaultLockState, VaultUnlockSession,
    unwrap_account_dek, wrap_account_dek,
};
use serde_json::Value;

/// The vector file.
fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../contracts/vectors/secrets/recovery-wrap-v1.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// A 32-byte value written as lowercase hex in the vector.
fn key(v: &Value, field: &str) -> [u8; 32] {
    base16ct::lower::decode_vec(v[field].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

/// The wrap stored under `kind` in the vector.
fn wrap(v: &Value, kind: &str) -> AccountKeyWrap {
    serde_json::from_value(v[kind]["wrap"].clone()).unwrap()
}

/// The recovery wrap opens with the recovery key and gives the account key of the vector.
#[test]
fn recovery_wrap_opens_to_the_vector_account_key() {
    let v = vector();
    let user = v["user_id"].as_str().unwrap();
    let dek = unwrap_account_dek(
        &key(&v, "recovery_key_hex"),
        &wrap(&v, "recovery"),
        user,
        AccountWrapKind::Recovery,
    )
    .unwrap();
    assert_eq!(dek.as_bytes(), &key(&v, "account_key_hex"));
}

/// A session unlocks with the recovery key the same way, and stays locked on a wrong one.
#[test]
fn session_unlocks_with_the_recovery_key_only() {
    let v = vector();
    let user = v["user_id"].as_str().unwrap();
    let mut session = VaultUnlockSession::new(user, "laptop").unwrap();
    assert_eq!(
        session.unlock_with_recovery(&[0x67; 32], &wrap(&v, "recovery")),
        Err(UnlockError::AuthenticationFailed)
    );
    assert_ne!(session.lock_state(), VaultLockState::Unlocked);
    session
        .unlock_with_recovery(&key(&v, "recovery_key_hex"), &wrap(&v, "recovery"))
        .unwrap();
    assert_eq!(session.lock_state(), VaultLockState::Unlocked);
}

/// Each damaged or mismatched wrap is refused, and none of them opens.
#[test]
fn damaged_and_mismatched_wraps_are_refused() {
    let v = vector();
    let user = v["user_id"].as_str().unwrap();
    let recovery_key = key(&v, "recovery_key_hex");
    let open = |wrap: &AccountKeyWrap, user: &str, kind| {
        unwrap_account_dek(&recovery_key, wrap, user, kind)
    };
    // The passkey-kind wrap made from the same key, salt and nonce is not a recovery wrap.
    assert!(open(&wrap(&v, "passkey"), user, AccountWrapKind::Recovery).is_err());
    // The recovery wrap is not a passkey wrap either.
    assert!(open(&wrap(&v, "recovery"), user, AccountWrapKind::Passkey).is_err());
    // Another account's identifier changes the wrapping key.
    assert!(
        open(
            &wrap(&v, "recovery"),
            "0195c0a0-2222-7000-8000-000000000002",
            AccountWrapKind::Recovery
        )
        .is_err()
    );
    // A changed ciphertext, nonce or salt fails the tag.
    let good = wrap(&v, "recovery");
    for (field, tamper) in [("ciphertext", 0usize), ("nonce", 0), ("salt", 0)] {
        let mut bad = good.clone();
        let target = match field {
            "ciphertext" => &mut bad.ciphertext,
            "nonce" => &mut bad.nonce,
            _ => &mut bad.salt,
        };
        let mut chars: Vec<char> = target.chars().collect();
        chars[tamper] = if chars[tamper] == 'A' { 'B' } else { 'A' };
        *target = chars.into_iter().collect();
        assert!(
            open(&bad, user, AccountWrapKind::Recovery).is_err(),
            "a changed {field} was accepted"
        );
    }
}

/// A fresh wrap under the recovery key opens again, and two wraps never share a salt or nonce.
#[test]
fn new_recovery_wraps_open_and_differ() {
    let v = vector();
    let user = v["user_id"].as_str().unwrap();
    let recovery_key = key(&v, "recovery_key_hex");
    let dek = AccountDek::from_bytes([0x31; 32]);
    let a = wrap_account_dek(&recovery_key, &dek, user, AccountWrapKind::Recovery).unwrap();
    let b = wrap_account_dek(&recovery_key, &dek, user, AccountWrapKind::Recovery).unwrap();
    assert_ne!(a.salt, b.salt);
    assert_ne!(a.nonce, b.nonce);
    for w in [a, b] {
        let opened =
            unwrap_account_dek(&recovery_key, &w, user, AccountWrapKind::Recovery).unwrap();
        assert_eq!(opened.as_bytes(), dek.as_bytes());
    }
}
