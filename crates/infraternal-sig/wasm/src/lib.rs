//! Fixed-purpose adapters to the shared composite signer: the browser extension's profile
//! key and, with the `release` feature, the release-signer Worker's manifest key (#823).
#![cfg(target_arch = "wasm32")]

use infraternal_sig::{BROWSER_EXTENSION_CONTEXT, SECRET_KEY_BYTES, SecretKey};
use js_sys::Uint8Array;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

/// Generate a key and copy its seeds into the caller's buffer for immediate sealing.
///
/// # Errors
///
/// Returns an error if the buffer has the wrong size or key generation fails.
#[wasm_bindgen]
pub fn generate_profile_key(seeds: &Uint8Array) -> Result<Vec<u8>, JsError> {
    if seeds.length() as usize != SECRET_KEY_BYTES {
        return Err(JsError::new("Wrong browser profile seed size"));
    }
    let key = SecretKey::generate().map_err(|error| JsError::new(&error.to_string()))?;
    seeds.copy_from(key.seed_bytes());
    Ok(key.public_key().to_bytes().to_vec())
}

/// Return the domain to use when building the enrollment transcript in JavaScript.
#[wasm_bindgen]
#[must_use]
pub fn profile_context() -> String {
    BROWSER_EXTENSION_CONTEXT.to_owned()
}

/// Return the protected seed encoding length so JavaScript can allocate its buffer.
#[wasm_bindgen]
#[must_use]
pub fn profile_seed_bytes() -> usize {
    SECRET_KEY_BYTES
}

/// Sign with both algorithms and wipe the Rust copy of the seed when the key drops.
///
/// # Errors
///
/// Returns an error if the seed has the wrong size or the shared signer fails.
#[wasm_bindgen]
pub fn sign_profile(seeds: &Uint8Array, message: &[u8]) -> Result<Vec<u8>, JsError> {
    if seeds.length() as usize != SECRET_KEY_BYTES {
        return Err(JsError::new("Wrong browser profile seed size"));
    }
    let mut seed = Zeroizing::new([0; SECRET_KEY_BYTES]);
    seeds.copy_to(&mut *seed);
    let key = SecretKey::from_seed_bytes(seed);
    let signature = key
        .sign(BROWSER_EXTENSION_CONTEXT, message)
        .map_err(|error| JsError::new(&error.to_string()))?;
    Ok(signature.as_bytes().to_vec())
}

/// Measure the shared verifier in browsers without including it in extension packages.
#[cfg(feature = "bench")]
#[wasm_bindgen]
#[must_use]
pub fn verify_profile(public: &[u8], message: &[u8], proof: &[u8]) -> bool {
    use infraternal_sig::{PublicKey, Signature};
    let (Ok(public), Ok(proof)) = (public.try_into(), proof.try_into()) else {
        return false;
    };
    PublicKey::from_bytes(public)
        .and_then(|key| {
            key.verify(
                BROWSER_EXTENSION_CONTEXT,
                message,
                &Signature::from_bytes(proof),
            )
        })
        .is_ok()
}

/// The composite public key of a release signing key given as its 64 seed bytes.
///
/// The release-signer Worker compares this with its configured public key before it signs,
/// so a mismatched pair never publishes a signature nobody can verify.
///
/// # Errors
///
/// Returns an error if the seed has the wrong size.
#[cfg(feature = "release")]
#[wasm_bindgen]
pub fn release_public_key(seeds: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(release_key(seeds)?.public_key().to_bytes().to_vec())
}

/// Sign a release `SHA256SUMS` with the release manifest context; returns the raw
/// `SHA256SUMS.csig` bytes.
///
/// # Errors
///
/// Returns an error if the seed has the wrong size or the shared signer fails.
#[cfg(feature = "release")]
#[wasm_bindgen]
pub fn sign_release(seeds: &[u8], manifest: &[u8]) -> Result<Vec<u8>, JsError> {
    let signature = infraternal_sig::release::sign_manifest(&release_key(seeds)?, manifest)
        .map_err(|error| JsError::new(&error.to_string()))?;
    Ok(signature.as_bytes().to_vec())
}

/// Rebuild a release key from its seeds; the Rust copy is wiped when the key drops.
#[cfg(feature = "release")]
fn release_key(seeds: &[u8]) -> Result<SecretKey, JsError> {
    let seeds: [u8; SECRET_KEY_BYTES] = seeds
        .try_into()
        .map_err(|_| JsError::new("Wrong release key seed size"))?;
    Ok(SecretKey::from_seed_bytes(Zeroizing::new(seeds)))
}
