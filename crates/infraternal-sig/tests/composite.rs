//! Check the composite format against published vectors and reject invalid proofs.

use infraternal_sig::{Error, PUBLIC_KEY_BYTES, PublicKey, SECRET_KEY_BYTES, SIGNATURE_BYTES};
use infraternal_sig::{SecretKey, Signature};
use zeroize::Zeroizing;

/// Message from RFC 10073, Appendix C.
const MESSAGE: &[u8] = b"The quick brown fox jumps over the lazy dog.";
/// Non-empty application context from the same appendix.
const CONTEXT: &str = "The lethargic, colorless dog sat beneath the energetic, stationary fox.";
/// Fixed context used in the independent product round trip.
const TEST_CONTEXT: &str = "infraternal/signature-test/v1";

/// Import the RFC private key and verify the independently generated signature.
#[test]
fn lamps_known_answer() -> Result<(), Error> {
    let seed = include_bytes!("vectors/lamps-seed.bin");
    let encoded_key = include_bytes!("vectors/lamps-key.bin");
    let known_signature = Signature::from_bytes(*include_bytes!("vectors/lamps-sig.bin"));
    let key = SecretKey::from_seed_bytes(Zeroizing::new(*seed));
    let public = PublicKey::from_bytes(encoded_key)?;

    assert_eq!(key.seed_bytes(), seed);
    assert_eq!(&key.public_key().to_bytes(), encoded_key);
    public.verify(CONTEXT, MESSAGE, &known_signature)?;

    let signed = key.sign(CONTEXT, MESSAGE)?;
    // Ed25519 is deterministic even though the ML-DSA half uses fresh randomness.
    assert_eq!(
        signed.as_bytes()[3309..],
        known_signature.as_bytes()[3309..]
    );
    public.verify(CONTEXT, MESSAGE, &signed)
}

/// Check ML-DSA seed expansion against a FIPS 204 vector from libcrux's ACVP suite.
#[test]
fn libcrux_keygen_known_answer() {
    let mut seeds = Zeroizing::new([0; SECRET_KEY_BYTES]);
    seeds[..32].copy_from_slice(include_bytes!("vectors/acvp-seed.bin"));
    let key = SecretKey::from_seed_bytes(seeds);
    assert_eq!(
        &key.public_key().to_bytes()[..1952],
        include_bytes!("vectors/acvp-key.bin")
    );
}

/// Require the same expected application context and message on both ends.
#[test]
fn application_context_and_message_are_bound() -> Result<(), Error> {
    let key = SecretKey::generate()?;
    let public = key.public_key();
    let signature = key.sign(TEST_CONTEXT, MESSAGE)?;
    public.verify(TEST_CONTEXT, MESSAGE, &signature)?;
    assert_eq!(
        public.verify("infraternal/other-use/v1", MESSAGE, &signature),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        public.verify(TEST_CONTEXT, b"another message", &signature),
        Err(Error::InvalidSignature)
    );
    Ok(())
}

/// Use the context length in bytes and reject an empty or oversized UTF-8 context.
#[test]
fn context_limits() -> Result<(), Error> {
    let key = SecretKey::generate()?;
    let longest = format!("{}a", "é".repeat(127));
    let signature = key.sign(&longest, MESSAGE)?;
    key.public_key().verify(&longest, MESSAGE, &signature)?;
    for context in ["", &"é".repeat(128)] {
        assert!(matches!(
            key.sign(context, MESSAGE),
            Err(Error::InvalidContext)
        ));
        assert_eq!(
            key.public_key().verify(context, MESSAGE, &signature),
            Err(Error::InvalidContext)
        );
    }
    Ok(())
}

/// Reject a signature when either component alone has changed.
#[test]
fn each_component_is_required() -> Result<(), Error> {
    let key = SecretKey::generate()?;
    let signature = key.sign(TEST_CONTEXT, MESSAGE)?;
    for offset in [0, 3309] {
        let mut altered = *signature.as_bytes();
        altered[offset] ^= 1;
        assert_eq!(
            key.public_key()
                .verify(TEST_CONTEXT, MESSAGE, &Signature::from_bytes(altered)),
            Err(Error::InvalidSignature)
        );
    }
    Ok(())
}

/// Reject an Ed25519 low-order public key at import.
#[test]
fn reject_weak_public_key() {
    assert!(matches!(
        PublicKey::from_bytes(&[0; PUBLIC_KEY_BYTES]),
        Err(Error::InvalidPublicKey)
    ));
}

/// Reject an unreduced Ed25519 y-coordinate even when its point has high order.
#[test]
fn reject_noncanonical_public_key() -> Result<(), Error> {
    let mut bytes = *include_bytes!("vectors/lamps-key.bin");
    let offset = PUBLIC_KEY_BYTES - 32;
    bytes[offset..].fill(0);
    bytes[offset] = 3;
    assert_eq!(PublicKey::from_bytes(&bytes)?.to_bytes(), bytes);

    // Add p = 2^255 - 19 to y=3 without changing the x sign bit.
    bytes[offset..].fill(0xff);
    bytes[offset] = 0xf0;
    bytes[PUBLIC_KEY_BYTES - 1] = 0x7f;
    assert!(matches!(
        PublicKey::from_bytes(&bytes),
        Err(Error::InvalidPublicKey)
    ));
    Ok(())
}

/// Keep the persisted and wire formats the same size as RFC 10073, Appendix A.
#[test]
fn wire_sizes() {
    assert_eq!(SECRET_KEY_BYTES, 64);
    assert_eq!(PUBLIC_KEY_BYTES, 1984);
    assert_eq!(SIGNATURE_BYTES, 3373);
}
