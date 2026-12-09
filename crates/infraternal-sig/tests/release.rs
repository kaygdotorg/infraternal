//! Release manifests accept only full composite signatures from a listed key (#823, D434).
//!
//! The keys here are throwaway seeds made in the test; no real release key is ever used.
#![allow(clippy::expect_used)]

use infraternal_sig::release::{
    RELEASE_MANIFEST_CONTEXT, ReleaseSignatureError, sign_manifest, trust_line, trusted_keys,
    verify_manifest,
};
use infraternal_sig::{SECRET_KEY_BYTES, SIGNATURE_BYTES, SecretKey};
use zeroize::Zeroizing;

/// A manifest in the shape the release signer hashes.
const MANIFEST: &[u8] =
    b"0000000000000000000000000000000000000000000000000000000000000000  VERSION\n";

/// A key from two fixed component seeds: ML-DSA from `ml_dsa`, Ed25519 from `ed25519`.
fn key(ml_dsa: u8, ed25519: u8) -> SecretKey {
    let mut seeds = Zeroizing::new([0; SECRET_KEY_BYTES]);
    seeds[..32].fill(ml_dsa);
    seeds[32..].fill(ed25519);
    SecretKey::from_seed_bytes(seeds)
}

/// A trust list with a comment, the signing key and the spare, as the repository writes it.
fn trust(keys: &[&SecretKey]) -> String {
    let mut text = String::from("# release keys\n\n");
    for (index, key) in keys.iter().enumerate() {
        text.push_str(&trust_line(key.public_key(), &format!("test-key-{index}")));
        text.push('\n');
    }
    text
}

/// Both listed keys, the signing key and the spare (D224), produce accepted signatures.
#[test]
fn accepts_a_composite_signature_from_the_signing_key_or_the_spare() {
    let signing = key(1, 2);
    let spare = key(3, 4);
    let trust = trust(&[&signing, &spare]);
    for signer in [&signing, &spare] {
        let signature = sign_manifest(signer, MANIFEST).expect("sign");
        assert_eq!(
            verify_manifest(&trust, MANIFEST, signature.as_bytes()),
            Ok(())
        );
    }
}

/// The Ed25519 half verifies under the trusted key, but the ML-DSA half was made by another key.
#[test]
fn rejects_a_signature_whose_only_valid_half_is_ed25519() {
    let trusted = key(1, 2);
    let classical_only = key(9, 2);
    let signature = sign_manifest(&classical_only, MANIFEST).expect("sign");
    assert_eq!(
        verify_manifest(&trust(&[&trusted]), MANIFEST, signature.as_bytes()),
        Err(ReleaseSignatureError::Invalid)
    );
}

/// The ML-DSA half verifies under the trusted key, but the Ed25519 half was made by another key.
#[test]
fn rejects_a_signature_whose_only_valid_half_is_ml_dsa() {
    let trusted = key(1, 2);
    let post_quantum_only = key(1, 9);
    let signature = sign_manifest(&post_quantum_only, MANIFEST).expect("sign");
    assert_eq!(
        verify_manifest(&trust(&[&trusted]), MANIFEST, signature.as_bytes()),
        Err(ReleaseSignatureError::Invalid)
    );
}

/// The old release format (an OpenSSH Ed25519 signature) is not a composite signature at all.
#[test]
fn rejects_an_ed25519_only_openssh_signature() {
    let trusted = key(1, 2);
    let armor = b"-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQ==\n-----END SSH SIGNATURE-----\n";
    assert_eq!(
        verify_manifest(&trust(&[&trusted]), MANIFEST, armor),
        Err(ReleaseSignatureError::Malformed)
    );
}

/// Wrong lengths, changed bytes in either half and signatures for another context are refused.
#[test]
fn rejects_wrong_lengths_changed_bytes_and_other_contexts() {
    let signing = key(1, 2);
    let trust = trust(&[&signing]);
    let signature = sign_manifest(&signing, MANIFEST).expect("sign");
    let bytes = signature.as_bytes();
    assert_eq!(
        verify_manifest(&trust, MANIFEST, &bytes[..SIGNATURE_BYTES - 1]),
        Err(ReleaseSignatureError::Malformed)
    );
    let mut longer = bytes.to_vec();
    longer.push(0);
    assert_eq!(
        verify_manifest(&trust, MANIFEST, &longer),
        Err(ReleaseSignatureError::Malformed)
    );
    assert_eq!(
        verify_manifest(&trust, b"another manifest\n", bytes),
        Err(ReleaseSignatureError::Invalid)
    );
    for position in [0, 3308, 3309, SIGNATURE_BYTES - 1] {
        let mut changed = *bytes;
        changed[position] ^= 1;
        assert_eq!(
            verify_manifest(&trust, MANIFEST, &changed),
            Err(ReleaseSignatureError::Invalid),
            "byte {position}"
        );
    }
    let elsewhere = signing
        .sign("infraternal.browser-extension.v2", MANIFEST)
        .expect("sign");
    assert_ne!(RELEASE_MANIFEST_CONTEXT, "infraternal.browser-extension.v2");
    assert_eq!(
        verify_manifest(&trust, MANIFEST, elsewhere.as_bytes()),
        Err(ReleaseSignatureError::Invalid)
    );
}

/// An unlisted key is invalid, and an empty or malformed trust list refuses everything.
#[test]
fn an_untrusted_key_or_an_unusable_list_fails_closed() {
    let signing = key(1, 2);
    let stranger = key(5, 6);
    let signature = sign_manifest(&signing, MANIFEST).expect("sign");
    assert_eq!(
        verify_manifest(&trust(&[&stranger]), MANIFEST, signature.as_bytes()),
        Err(ReleaseSignatureError::Invalid)
    );
    assert_eq!(
        verify_manifest("# no keys yet\n", MANIFEST, signature.as_bytes()),
        Err(ReleaseSignatureError::Trust)
    );
    let good = trust(&[&signing]);
    let line = good.lines().last().expect("line");
    let fields: Vec<_> = line.split_whitespace().collect();
    for broken in [
        format!("{good}garbage\n"),
        format!("{good}{} ssh-ed25519 {} spare\n", fields[0], fields[2]),
        format!("{good}someone@else {} {} spare\n", fields[1], fields[2]),
        format!("{good}{} {} {}A spare\n", fields[0], fields[1], fields[2]),
        format!("{good}{} {} {}\n", fields[0], fields[1], fields[2]),
        format!("{good}{line} extra\n"),
    ] {
        assert_eq!(
            verify_manifest(&broken, MANIFEST, signature.as_bytes()),
            Err(ReleaseSignatureError::Trust),
            "{broken}"
        );
    }
    assert_eq!(trusted_keys(&good).map(|keys| keys.len()), Ok(1));
}
