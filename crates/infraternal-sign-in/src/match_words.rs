//! Three words that tie an approval page to the device a person is holding [#580].
//!
//! A device that asks to join shows these words, and so does the server's
//! approval page. Neither side sends them to the other: each derives them from
//! two facts of the one request, the code the server chose for it and the
//! digest of the device's new key. A person who sees the same words on both
//! screens is approving the device in front of them and not somebody else's
//! request, whether the page was opened from a link or from the list of waiting
//! devices.
//!
//! The words are not a secret and approve nothing. The passkey does that.
//!
//! Why nobody can prepare a request that shows another request's words: the
//! words depend on the code, which the server picks at random only after it has
//! received the key, and the server caps how many requests may wait at once.
//! Three words of 2,048 give about one chance in 8.6 thousand million per
//! request.

use base64::{
    Engine,
    engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
};
use sha2::{Digest, Sha256};

use crate::CheckFailure;

/// How many words one request shows.
pub const MATCH_WORD_COUNT: usize = 3;
/// Keeps this digest apart from every other use of the same two facts.
const DOMAIN: &[u8] = b"infraternal/device-approval/match-words/v1\0";
/// Bits that choose one word from a list of 2,048.
const WORD_BITS: u32 = 11;

/// The words of one request, from the digests the server keeps.
///
/// `code_digest` is the SHA-256 of the user code as text, and `key_digest` is
/// the digest that the key fingerprint names.
#[must_use]
pub fn match_words(
    code_digest: &[u8; 32],
    key_digest: &[u8; 32],
) -> [&'static str; MATCH_WORD_COUNT] {
    let digest = Sha256::new()
        .chain_update(DOMAIN)
        .chain_update(code_digest)
        .chain_update(key_digest)
        .finalize();
    let mut head = [0_u8; 8];
    for (target, byte) in head.iter_mut().zip(digest.iter()) {
        *target = *byte;
    }
    let bits = u64::from_be_bytes(head);
    let list = bip39::Language::English.word_list();
    let mut shift = u64::BITS;
    std::array::from_fn(|_| {
        shift -= WORD_BITS;
        // Eleven bits always name one of the list's 2,048 words.
        let index = usize::try_from((bits >> shift) & 0x7ff).unwrap_or_default();
        list.get(index).copied().unwrap_or_default()
    })
}

/// The words of one request, from what the asking device holds: the user code
/// the server answered with and the fingerprint of its own key.
///
/// # Errors
///
/// [`CheckFailure::InvalidMachine`] when the fingerprint is not `SHA256:` and
/// the canonical unpadded base64 of 32 bytes.
pub fn device_match_words(
    user_code: &str,
    key_fingerprint: &str,
) -> Result<[&'static str; MATCH_WORD_COUNT], CheckFailure> {
    let key_digest: [u8; 32] = key_fingerprint
        .strip_prefix("SHA256:")
        .and_then(|encoded| STANDARD_NO_PAD.decode(encoded).ok())
        .and_then(|digest| digest.try_into().ok())
        .ok_or(CheckFailure::InvalidMachine)?;
    Ok(match_words(
        &Sha256::digest(user_code.as_bytes()).into(),
        &key_digest,
    ))
}

/// The words of one request for a server that keeps only the code's digest,
/// written in unpadded base64url.
///
/// # Errors
///
/// [`CheckFailure::InvalidMachine`] when the stored digest is not 32 bytes.
pub fn stored_match_words(
    stored_code_digest: &str,
    key_digest: &[u8; 32],
) -> Result<[&'static str; MATCH_WORD_COUNT], CheckFailure> {
    let code_digest: [u8; 32] = URL_SAFE_NO_PAD
        .decode(stored_code_digest)
        .ok()
        .and_then(|digest| digest.try_into().ok())
        .ok_or(CheckFailure::InvalidMachine)?;
    Ok(match_words(&code_digest, key_digest))
}

/// The derivation against values computed outside this crate.
#[cfg(test)]
mod tests {
    use super::*;

    /// The fingerprint of a key digest made of 32 bytes of value 5.
    const FINGERPRINT: &str = "SHA256:BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU";

    /// Both sides must show these exact words: a separate script computed them
    /// from the written rule, so a change of the rule or the list fails here.
    #[test]
    fn the_words_follow_the_written_rule() {
        assert_eq!(
            device_match_words("AAAAAAAAAAAAAAAA", FINGERPRINT).ok(),
            Some(["order", "twenty", "member"])
        );
        assert_eq!(
            device_match_words("AbCdEfGhIjKlMnOp", FINGERPRINT).ok(),
            Some(["unit", "shock", "unhappy"])
        );
    }

    /// The server's stored form of the code gives the device's words.
    #[test]
    fn the_stored_digest_gives_the_same_words() {
        let stored = URL_SAFE_NO_PAD.encode(Sha256::digest(b"AbCdEfGhIjKlMnOp"));
        assert_eq!(
            stored_match_words(&stored, &[5; 32]).ok(),
            device_match_words("AbCdEfGhIjKlMnOp", FINGERPRINT).ok()
        );
    }

    /// Another key under the same code shows other words, and a damaged
    /// fingerprint or digest shows none.
    #[test]
    fn another_key_shows_other_words_and_bad_input_shows_none() {
        let code = Sha256::digest(b"AbCdEfGhIjKlMnOp").into();
        assert_ne!(match_words(&code, &[5; 32]), match_words(&code, &[6; 32]));
        assert!(device_match_words("AbCdEfGhIjKlMnOp", "SHA256:short").is_err());
        assert!(device_match_words("AbCdEfGhIjKlMnOp", "MD5:00").is_err());
        assert!(stored_match_words("short", &[5; 32]).is_err());
    }
}
