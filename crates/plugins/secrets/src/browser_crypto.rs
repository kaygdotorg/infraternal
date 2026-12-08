//! The browser's crypto backend for the Secrets core (#755, D434).
//!
//! Native builds of this crate use AWS-LC. AWS-LC does not build for the
//! browser target (`wasm32-unknown-unknown`), so the browser build uses the
//! pure-Rust RustCrypto implementations here instead: HMAC-SHA256 from `hmac`
//! and P-256 key agreement from `p256`. AES-256-GCM and HKDF already come from
//! RustCrypto on every target, and random bytes come from
//! [`crate::os_random`] (Web Crypto in the browser).
//!
//! The two backends must give the same bytes, because a browser and a native
//! node read each other's grants and QR unlock messages. The module is also
//! compiled into native test builds, where its tests run the standard vectors
//! (RFC 4231, NIST CAVS) and compare every operation with AWS-LC on random
//! inputs. `crates/plugins/secrets/wasm/tests/exchange.mjs` checks the built
//! browser module against Node's own crypto as well.
//!
//! Inputs are held to what the previous browser backend accepted: a peer key
//! must be a 65-byte uncompressed point on the curve, never a compressed one.

use crate::os_random;
use hmac::{Hmac, KeyInit as _, Mac as _};
use p256::elliptic_curve::sec1::ToSec1Point as _;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Length of an HMAC-SHA256 tag in bytes.
pub(crate) const HMAC_SHA256_BYTES: usize = 32;

/// Length of an uncompressed SEC 1 P-256 point: the `0x04` tag, then x and y.
pub(crate) const P256_POINT_BYTES: usize = 65;

/// Length of a P-256 scalar and of the shared secret (the x coordinate).
const P256_SCALAR_BYTES: usize = 32;

/// How many fresh scalars [`P256Key::generate`] draws before it gives up.
///
/// A uniform 32-byte draw is out of range (zero or at least the group order)
/// with a chance of about 2^-32, so eight failures in a row mean the random
/// source is broken, not unlucky.
const P256_DRAWS: usize = 8;

/// Compile-time guard: the keyed HMAC-SHA256 state is wiped when it is dropped.
///
/// `Hmac<Sha256>` holds two keyed digest cores (inner and outer pad) and has
/// no wipe of its own. It relies on the cores' `Drop`, and `sha2` only wipes
/// those when its own `zeroize` feature is on. Turning on `hmac/zeroize` does
/// not turn that on. Without the feature, the workspace still builds, but the
/// transfer key's HMAC state stays in WebAssembly memory after use. This item
/// stops the build instead, in the browser build and in native test builds
/// (#755).
const _: () = {
    fn wipes_on_drop<T: hmac::digest::zeroize::ZeroizeOnDrop>() {}
    #[allow(dead_code)]
    fn hmac_state_wipes_on_drop() {
        wipes_on_drop::<Sha256>();
        wipes_on_drop::<<Sha256 as hmac::EagerHash>::Core>();
    }
};

/// HMAC-SHA256 key setup failed. HMAC accepts keys of any length, so this
/// only reports a broken library, never bad input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HmacError;

/// Returns the HMAC-SHA256 tag of `message` under `key`.
pub(crate) fn hmac_sha256(
    key: &[u8],
    message: &[u8],
) -> Result<[u8; HMAC_SHA256_BYTES], HmacError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| HmacError)?;
    mac.update(message);
    let mut tag = [0u8; HMAC_SHA256_BYTES];
    tag.copy_from_slice(&mac.finalize().into_bytes());
    Ok(tag)
}

/// Checks `tag` against the HMAC-SHA256 of `message` under `key`.
///
/// The comparison takes the same time wherever the first differing byte is,
/// so a caller learns nothing about the right tag from how long it waits.
/// A tag of the wrong length is refused.
pub(crate) fn hmac_sha256_verify(key: &[u8], message: &[u8], tag: &[u8]) -> bool {
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) else {
        return false;
    };
    mac.update(message);
    mac.verify_slice(tag).is_ok()
}

/// A one-time P-256 private key for the QR unlock exchange (D152, D153).
///
/// It is used for exactly one agreement: [`P256Key::agree`] consumes it. The
/// scalar is wiped when the key is dropped (the inner `SecretKey` zeroes
/// itself on drop).
pub(crate) struct P256Key(p256::SecretKey);

impl P256Key {
    /// Draws a fresh private key from [`crate::os_random`].
    ///
    /// A draw outside `1..n` is refused by the import, so it retries with new
    /// bytes, wiping each draw when it is done. Returns `None` when the random
    /// source fails or keeps giving out-of-range values.
    pub(crate) fn generate() -> Option<Self> {
        for _ in 0..P256_DRAWS {
            let mut scalar = Zeroizing::new([0u8; P256_SCALAR_BYTES]);
            os_random::fill(scalar.as_mut()).ok()?;
            if let Some(key) = Self::from_scalar(&scalar) {
                return Some(key);
            }
        }
        None
    }

    /// Imports a big-endian scalar. Returns `None` for zero or a value at or
    /// above the group order.
    pub(crate) fn from_scalar(scalar: &[u8; P256_SCALAR_BYTES]) -> Option<Self> {
        p256::SecretKey::from_slice(scalar).ok().map(Self)
    }

    /// The public point, uncompressed (`0x04 || x || y`), as it goes on the wire.
    pub(crate) fn public_key(&self) -> [u8; P256_POINT_BYTES] {
        let point = self.0.public_key().to_sec1_point(false);
        let mut bytes = [0u8; P256_POINT_BYTES];
        bytes.copy_from_slice(point.as_bytes());
        bytes
    }

    /// Agrees a shared secret with `peer` and consumes this key.
    ///
    /// The result is the x coordinate of the shared point, 32 bytes, as plain
    /// ECDH defines it; the caller derives its keys from it and the copy is
    /// wiped when dropped. Returns `None` unless `peer` is a 65-byte
    /// uncompressed point on the curve (the identity has no such encoding).
    pub(crate) fn agree(self, peer: &[u8]) -> Option<Zeroizing<[u8; P256_SCALAR_BYTES]>> {
        if peer.len() != P256_POINT_BYTES || peer.first() != Some(&0x04) {
            return None;
        }
        let peer = p256::PublicKey::from_sec1_bytes(peer).ok()?;
        let shared = self.0.diffie_hellman(&peer);
        let mut secret = Zeroizing::new([0u8; P256_SCALAR_BYTES]);
        secret.copy_from_slice(shared.raw_secret_bytes());
        Some(secret)
    }
}

#[cfg(test)]
/// Standard vectors, and agreement with the native AWS-LC backend byte for byte.
mod tests {
    use super::*;
    use aws_lc_rs::{agreement, hmac as native_hmac};

    /// Decodes a hex string from a test vector.
    fn hex(text: &str) -> Vec<u8> {
        assert!(text.len().is_multiple_of(2), "hex vector has an odd length");
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex vector"))
            .collect()
    }

    /// RFC 4231 test cases 1, 2 and 6 (a short key, a short text key, a key
    /// longer than the block) give the published tags.
    #[test]
    fn hmac_matches_rfc_4231() {
        let cases: [(Vec<u8>, &[u8], &str); 3] = [
            (
                vec![0x0b; 20],
                b"Hi There",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                b"Jefe".to_vec(),
                b"what do ya want for nothing?",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                vec![0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            ),
        ];
        for (key, message, tag) in cases {
            let tag = hex(tag);
            assert_eq!(hmac_sha256(&key, message).unwrap().as_slice(), tag);
            assert!(hmac_sha256_verify(&key, message, &tag));
        }
    }

    /// A flipped bit, a short tag and a long tag are all refused.
    #[test]
    fn hmac_verify_refuses_wrong_tags() {
        let tag = hmac_sha256(b"key", b"message").unwrap();
        let mut flipped = tag;
        flipped[31] ^= 1;
        assert!(!hmac_sha256_verify(b"key", b"message", &flipped));
        assert!(!hmac_sha256_verify(b"key", b"message", &tag[..31]));
        let mut long = tag.to_vec();
        long.push(0);
        assert!(!hmac_sha256_verify(b"key", b"message", &long));
    }

    /// For random keys and messages of many lengths, the tag equals AWS-LC's
    /// and each backend accepts the other's tag.
    #[test]
    fn hmac_agrees_with_aws_lc() {
        for len in [0usize, 1, 31, 32, 63, 64, 65, 200] {
            let key = os_random_vec(len);
            let message = os_random_vec(len * 3 + 1);
            let ours = hmac_sha256(&key, &message).unwrap();
            let native_key = native_hmac::Key::new(native_hmac::HMAC_SHA256, &key);
            let theirs = native_hmac::sign(&native_key, &message);
            assert_eq!(ours.as_slice(), theirs.as_ref());
            assert!(hmac_sha256_verify(&key, &message, theirs.as_ref()));
            assert!(native_hmac::verify(&native_key, &message, &ours).is_ok());
        }
    }

    /// NIST CAVS ECC CDH primitive test, P-256 count 0: the scalar gives the
    /// published public point, and the agreement gives the published secret.
    #[test]
    fn p256_matches_nist_cavs() {
        let scalar: [u8; 32] =
            hex("7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534")
                .try_into()
                .unwrap();
        let peer = [
            vec![0x04],
            hex("700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287"),
            hex("db71e509e3fd9b060ddb20ba5c51dcc5948d46fbf640dfe0441782cab85fa4ac"),
        ]
        .concat();
        let public = [
            vec![0x04],
            hex("ead218590119e8876b29146ff89ca61770c4edbbf97d38ce385ed281d8a6b230"),
            hex("28af61281fd35e2fa7002523acc85a429cb06ee6648325389f59edfce1405141"),
        ]
        .concat();
        let key = P256Key::from_scalar(&scalar).unwrap();
        assert_eq!(key.public_key().as_slice(), public);
        let shared = key.agree(&peer).unwrap();
        assert_eq!(
            shared.as_slice(),
            hex("46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b")
        );
    }

    /// For random keys, the public point equals AWS-LC's for the same scalar,
    /// and both sides of a mixed exchange reach the same secret.
    #[test]
    fn p256_agrees_with_aws_lc() {
        for _ in 0..32 {
            let ours = P256Key::generate().unwrap();
            let native = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
            let native_public = native.compute_public_key().unwrap();

            let mut scalar = [0u8; 32];
            scalar.copy_from_slice(&ours.0.to_bytes());
            let same =
                agreement::PrivateKey::from_private_key(&agreement::ECDH_P256, &scalar).unwrap();
            assert_eq!(
                ours.public_key().as_slice(),
                same.compute_public_key().unwrap().as_ref()
            );

            let our_public = ours.public_key();
            let ours_secret = ours.agree(native_public.as_ref()).unwrap();
            let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, our_public);
            let native_secret =
                agreement::agree(&native, peer, (), |secret| Ok(secret.to_vec())).unwrap();
            assert_eq!(ours_secret.as_slice(), native_secret);
        }
    }

    /// Zero, the group order and all-ones are refused as scalars.
    #[test]
    fn p256_refuses_out_of_range_scalars() {
        let order: [u8; 32] =
            hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
                .try_into()
                .unwrap();
        assert!(P256Key::from_scalar(&[0u8; 32]).is_none());
        assert!(P256Key::from_scalar(&order).is_none());
        assert!(P256Key::from_scalar(&[0xff; 32]).is_none());
    }

    /// A compressed point, a point off the curve, a truncated point and an
    /// empty key are refused, as the previous browser backend refused them.
    #[test]
    fn p256_refuses_bad_peer_keys() {
        let peer = P256Key::generate().unwrap().public_key();
        let mut compressed = vec![0x02 | (peer[64] & 1)];
        compressed.extend_from_slice(&peer[1..33]);
        let mut off_curve = peer;
        off_curve[64] ^= 1;
        for bad in [&compressed[..], &off_curve[..], &peer[..64], &[][..]] {
            assert!(P256Key::generate().unwrap().agree(bad).is_none());
        }
        assert!(P256Key::generate().unwrap().agree(&peer).is_some());
    }

    /// `len` fresh random bytes for a test input.
    fn os_random_vec(len: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; len];
        os_random::fill(&mut bytes).unwrap();
        bytes
    }
}
