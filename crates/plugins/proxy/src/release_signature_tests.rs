//! Exercises component trust against composite signatures and hostile metadata [#281, #823].

use super::{CompositeReleaseVerifier, verify_signature};
use crate::manifest::ComponentManifestVerifier;
use infraternal_sig::release::testing::Throwaway;
use sha2::{Digest, Sha256};

/// A signed checksum list and the trust line of its throwaway key.
fn fixture() -> (Vec<u8>, Vec<u8>, String) {
    let sums = format!(
        "{:x}  fixture.json\n",
        base16ct::HexDisplay(&Sha256::digest(b"signed component manifest"))
    )
    .into_bytes();
    let signer = Throwaway::new();
    let signature = signer.sign(&sums);
    (sums, signature, signer.trust)
}

/// Component lists verify only with an unchanged list, a full signature and a listed key (#823).
#[test]
fn release_signature_accepts_only_signed_bytes_from_the_trusted_identity() {
    let (sums, signature, trust) = fixture();
    verify_signature(&sums, &signature, &trust).expect("valid release signature");
    for (case, result) in [
        (
            "changed",
            verify_signature(b"changed checksums", &signature, &trust),
        ),
        ("untrusted", verify_signature(&sums, &signature, "")),
        (
            "stranger",
            verify_signature(&sums, &signature, &Throwaway::new().trust),
        ),
        (
            "truncated",
            verify_signature(&sums, &signature[1..], &trust),
        ),
        ("empty list", verify_signature(b"", &signature, &trust)),
    ] {
        assert_eq!(
            result.expect_err(case).kind(),
            std::io::ErrorKind::PermissionDenied,
            "{case}"
        );
    }
}

/// The component verifier trusts exactly the release list compiled into every binary, and
/// nothing a component bundle could bring along (#823).
#[test]
fn verifier_is_bound_to_the_compiled_release_authorities() {
    let production = include_str!("../../../../release/composite_signers");
    assert_eq!(super::TRUST, production);
    let (sums, signature, _) = fixture();
    // A throwaway key is not in the compiled list, so the shipped verifier refuses it.
    assert!(CompositeReleaseVerifier.verify(&sums, &signature).is_err());
}
