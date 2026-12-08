//! Shared ML-DSA-65 + Ed25519 signing for the product.
//!
//! Implements `id-MLDSA65-Ed25519-SHA512` from RFC 10073, the published
//! draft-ietf-lamps-pq-composite-sigs-19. The byte APIs use the raw composite
//! values of §4. Each use must define a stable, distinct, non-empty context.
//! Use a fixed context at the verifier and keep these keys exclusive to this
//! composite algorithm, as required by §9.3.
//!
//! [`release`] fixes the release manifest format on top of this (#823).

/// The release manifest format on the composite signer: trust lists, signing and checks (#823).
pub mod release;

use ed25519_dalek::{
    Signature as EdSignature, VerifyingKey,
    hazmat::{ExpandedSecretKey, raw_sign},
};
use libcrux_ml_dsa::ml_dsa_65::{
    self, MLDSA65Signature, MLDSA65SigningKey, MLDSA65VerificationKey,
};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Encoded ML-DSA public key length.
const VERIFICATION_KEY_SIZE: usize = MLDSA65VerificationKey::len();
/// Expanded ML-DSA signing key length.
const SIGNING_KEY_SIZE: usize = MLDSA65SigningKey::len();
/// Encoded ML-DSA signature length.
const SIGNATURE_SIZE: usize = MLDSA65Signature::len();

/// Raw public key length in bytes.
pub const PUBLIC_KEY_BYTES: usize = VERIFICATION_KEY_SIZE + ed25519_dalek::PUBLIC_KEY_LENGTH;
/// Raw private key length in bytes, including the two seeds.
pub const SECRET_KEY_BYTES: usize = 32 + ed25519_dalek::SECRET_KEY_LENGTH;
/// Raw signature length in bytes.
pub const SIGNATURE_BYTES: usize = SIGNATURE_SIZE + ed25519_dalek::SIGNATURE_LENGTH;

/// Domain for proofs made by a browser extension installation.
pub const BROWSER_EXTENSION_CONTEXT: &str = "infraternal.browser-extension.v2";

/// The fixed composite prefix from RFC 10073 §2.2.
const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// The algorithm label shared by the composite message and ML-DSA context.
const LABEL: &[u8; 30] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Space for the prefix, label, length, longest context and SHA-512 digest.
const REPRESENTATIVE_BYTES: usize = PREFIX.len() + LABEL.len() + 1 + 255 + 64;

/// A failure to generate a key, sign, import a public key or verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Use a context of 1 to 255 UTF-8 bytes.
    #[error("signature context must contain 1 to 255 bytes")]
    InvalidContext,
    /// The OS failed to provide cryptographic randomness.
    #[error("could not obtain signature randomness")]
    Randomness,
    /// A component rejected signing.
    #[error("could not sign message")]
    Signing,
    /// The public key contains an invalid or weak Ed25519 key.
    #[error("invalid composite public key")]
    InvalidPublicKey,
    /// At least one component failed verification.
    #[error("invalid composite signature")]
    InvalidSignature,
}

/// Composite public key ready for repeated verification.
pub struct PublicKey {
    /// The ML-DSA component occupies the first 1,952 bytes of the wire key.
    ml_dsa: MLDSA65VerificationKey,
    /// The parsed Ed25519 component occupies the last 32 bytes of the wire key.
    ed25519: VerifyingKey,
}

impl PublicKey {
    /// Import a raw public key. Authenticate the full key before trusting its signatures.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPublicKey`] if the Ed25519 component is noncanonical,
    /// invalid or weak.
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_BYTES]) -> Result<Self, Error> {
        let ml_dsa = bytes.first_chunk().ok_or(Error::InvalidPublicKey)?;
        let ed25519 = bytes.last_chunk().ok_or(Error::InvalidPublicKey)?;
        let key = VerifyingKey::from_bytes(ed25519).map_err(|_| Error::InvalidPublicKey)?;
        // The decoder accepts ZIP-215 encodings. Re-encode the point to enforce RFC 8032 §5.1.3.
        if key.is_weak() || &key.to_edwards().compress().to_bytes() != ed25519 {
            return Err(Error::InvalidPublicKey);
        }
        Ok(Self {
            ml_dsa: MLDSA65VerificationKey::new(*ml_dsa),
            ed25519: key,
        })
    }

    /// Encode this key as ML-DSA-65 public key bytes followed by the Ed25519 public key.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_BYTES] {
        let mut bytes = [0; PUBLIC_KEY_BYTES];
        let (ml_dsa, ed25519) = bytes.split_at_mut(VERIFICATION_KEY_SIZE);
        ml_dsa.copy_from_slice(self.ml_dsa.as_ref());
        ed25519.copy_from_slice(self.ed25519.as_bytes());
        bytes
    }

    /// Verify both signature components against the expected application context and message.
    ///
    /// Each product verifier must supply the fixed context for its use case.
    /// Keep that context outside peer-controlled input.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidContext`] for an empty or oversized context and
    /// [`Error::InvalidSignature`] for a bad signature.
    pub fn verify(
        &self,
        context: &str,
        message: &[u8],
        signature: &Signature,
    ) -> Result<(), Error> {
        let mut buffer = [0; REPRESENTATIVE_BYTES];
        let representative = message_representative(context, message, &mut buffer)?;
        let ml_dsa = signature.0.first_chunk().ok_or(Error::InvalidSignature)?;
        let ed25519 = signature.0.last_chunk().ok_or(Error::InvalidSignature)?;
        self.ed25519
            .verify_strict(representative, &EdSignature::from_bytes(ed25519))
            .map_err(|_| Error::InvalidSignature)?;
        ml_dsa_65::verify(
            &self.ml_dsa,
            representative,
            LABEL,
            &MLDSA65Signature::new(*ml_dsa),
        )
        .map_err(|_| Error::InvalidSignature)
    }
}

/// Composite signing key. Its seeds and cached signing keys are wiped on drop.
pub struct SecretKey {
    /// The standardized private key encoding, kept for protected storage.
    seeds: Zeroizing<[u8; SECRET_KEY_BYTES]>,
    /// Expand once so signing can reuse the ML-DSA key.
    ml_dsa: Zeroizing<[u8; SIGNING_KEY_SIZE]>,
    /// The expanded Ed25519 signing key, wiped on drop.
    ed25519: ExpandedSecretKey,
    /// The public half derived from the same seeds.
    public: PublicKey,
}

/// Marks the signing key as wiped by its secret fields' drop implementations.
impl ZeroizeOnDrop for SecretKey {}

impl SecretKey {
    /// Generate two independent component seeds with the OS random source.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Randomness`] if the OS random source fails.
    pub fn generate() -> Result<Self, Error> {
        let mut seeds = Zeroizing::new([0; SECRET_KEY_BYTES]);
        getrandom::fill(&mut *seeds).map_err(|_| Error::Randomness)?;
        Ok(Self::from_seed_bytes(seeds))
    }

    /// Restore a composite key from the two seeds generated for it.
    #[must_use]
    pub fn from_seed_bytes(seeds: Zeroizing<[u8; SECRET_KEY_BYTES]>) -> Self {
        let (components, _) = seeds.as_chunks::<32>();
        let mut ml_dsa = Zeroizing::new([0; SIGNING_KEY_SIZE]);
        let mut ml_dsa_public = MLDSA65VerificationKey::zero();
        ml_dsa_65::portable::generate_key_pair_mut(
            components[0],
            &mut ml_dsa,
            ml_dsa_public.as_ref_mut(),
        );
        // Expand once so the SHA-512 digest can be wiped as soon as it has been used.
        let mut ed25519_digest = Sha512::digest(components[1].as_slice());
        let ed25519 = ExpandedSecretKey::from_bytes(ed25519_digest.as_ref());
        ed25519_digest.as_mut_slice().zeroize();
        let public = PublicKey {
            ml_dsa: ml_dsa_public,
            ed25519: VerifyingKey::from(&ed25519),
        };
        Self {
            seeds,
            ml_dsa,
            ed25519,
            public,
        }
    }

    /// Borrow the raw ML-DSA and Ed25519 seeds for protected key storage.
    #[must_use]
    pub fn seed_bytes(&self) -> &[u8; SECRET_KEY_BYTES] {
        &self.seeds
    }

    /// Borrow the public key paired with this signing key.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Sign the message with both algorithms, binding it to a fixed application context.
    ///
    /// Supply the fixed context bound by the product verifier for this use case.
    /// Keep that context outside peer-controlled input.
    ///
    /// # Errors
    ///
    /// Returns an error if context validation, randomness or signing fails.
    pub fn sign(&self, context: &str, message: &[u8]) -> Result<Signature, Error> {
        let mut buffer = [0; REPRESENTATIVE_BYTES];
        let representative = message_representative(context, message, &mut buffer)?;
        let mut bytes = [0; SIGNATURE_BYTES];
        let (ml_dsa, ed25519) = bytes.split_first_chunk_mut().ok_or(Error::Signing)?;
        {
            // Wipe our randomness as soon as ML-DSA returns. Its internal copies
            // and working buffers have their own lifetime inside the dependency.
            let mut randomness = Zeroizing::new([0; 32]);
            getrandom::fill(&mut *randomness).map_err(|_| Error::Randomness)?;
            ml_dsa_65::portable::sign_mut(&self.ml_dsa, representative, LABEL, *randomness, ml_dsa)
                .map_err(|_| Error::Signing)?;
        }
        // The verifying key is derived from this expanded key and kept in the same
        // object. The signing API cannot be given a different verifying key.
        let signature = raw_sign::<Sha512>(&self.ed25519, representative, &self.public.ed25519);
        ed25519.copy_from_slice(&signature.to_bytes());
        Ok(Signature(bytes))
    }
}

/// A fixed-width signature containing ML-DSA-65 followed by Ed25519.
pub struct Signature([u8; SIGNATURE_BYTES]);

impl Signature {
    /// Wrap the raw signature bytes for verification.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SIGNATURE_BYTES]) -> Self {
        Self(bytes)
    }

    /// Borrow the encoded signature bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SIGNATURE_BYTES] {
        &self.0
    }
}

/// Form the RFC 10073 message representative in bounded stack storage.
fn message_representative<'a>(
    context: &str,
    message: &[u8],
    buffer: &'a mut [u8; REPRESENTATIVE_BYTES],
) -> Result<&'a [u8], Error> {
    let length = u8::try_from(context.len()).map_err(|_| Error::InvalidContext)?;
    if length == 0 {
        return Err(Error::InvalidContext);
    }
    let mut offset = 0;
    for part in [PREFIX.as_slice(), LABEL, &[length], context.as_bytes()] {
        buffer[offset..offset + part.len()].copy_from_slice(part);
        offset += part.len();
    }
    let digest = Sha512::digest(message);
    buffer[offset..offset + digest.len()].copy_from_slice(&digest);
    Ok(&buffer[..offset + digest.len()])
}
