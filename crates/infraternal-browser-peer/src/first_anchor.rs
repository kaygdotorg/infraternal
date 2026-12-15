//! The first roster anchor, as the tab and the extension use it (contract
//! `contracts/first-anchor.md`, #897 FA2, D491).
//!
//! The bytes and every check live in `infraternal_roster::anchor_record`. This
//! module only adapts them to what JavaScript holds: byte arrays and strings.
//!
//! - **The tab** draws its one-time secret `s`, formats the link (natively
//!   with [`anchor_link`]; in the WASM only the origin and code checks are
//!   exported and the page writes the text), and checks the approver's relayed 272-byte answer with
//!   [`check_anchor_answer`] before it reads the record. It then verifies the
//!   roster and applies the head rule with `RosterPin::head_at`.
//! - **The extension** opens the sealed pairing payload with the
//!   browser's own HKDF and AES-GCM, and this module runs every check
//!   around it: [`pair_aad`] (check 1; the WASM exports only its ID
//!   check, and the page writes the bytes), [`check_sealed_length`] (check 2)
//!   before any crypto, then [`check_pair_plaintext`] (checks 4 to 7)
//!   against its pending nonce, the served passkey manifest digest and its
//!   stored passkey floor. The software cipher stays out of the WASM the tab
//!   also loads: it was most of FA2's size. [`open_pair_payload`] (feature
//!   `pair-seal`, off by default) does the whole open in Rust.
//!
//! # Errors to JavaScript
//!
//! A refusal is the contract's reason name exactly (`"tag_mismatch"`,
//! `"seal_open"`, ...), so the page can branch on it. An input this side got
//! wrong, not the sender (a secret or key of the wrong length, a
//! non-canonical own origin), is `"input: <what>"`.

use infraternal_roster::anchor_record::{self, AnchorRecord, Refusal};
use infraternal_roster::join_link::{self, JoinSecret};
use zeroize::Zeroizing;

/// Why a call failed: the sender's bytes were refused, or this side passed
/// something malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AnchorError {
    /// A contract refusal; its [`Refusal::reason`] is the JavaScript error.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// This side's own input is malformed; the text is `input: <what>`.
    /// The prefix is part of the literal, so turning the error into the
    /// JavaScript text formats nothing (#897, D511 size caps).
    #[error("{0}")]
    Input(&'static str),
}

impl AnchorError {
    /// The text JavaScript receives: the reason name, or `input: <what>`.
    #[must_use]
    pub const fn to_js_text(self) -> &'static str {
        match self {
            Self::Refused(refusal) => refusal.reason(),
            Self::Input(text) => text,
        }
    }
}

/// The tab's own secret as a wiped-on-drop value. The page zeroes its copy.
/// A secret that is all zero is a wiped copy, never a drawn one, and is
/// refused like a short one (#801 L1 b).
fn own_secret(bytes: &[u8]) -> Result<JoinSecret, AnchorError> {
    JoinSecret::from_bytes(bytes).map_err(|error| {
        AnchorError::Input(if error == join_link::TagError::Wiped {
            "input: secret is all zero"
        } else {
            "input: secret is not 32 bytes"
        })
    })
}

/// The link for the tab to show (§3): `origin` is the tab's own
/// `location.origin`, `code` the anchor request's code, `secret` the 32-byte
/// `s` it drew. The text is wiped on drop; the copy handed to JavaScript is
/// the page's to clear.
///
/// # Errors
///
/// [`AnchorError::Input`] for a secret that is not 32 bytes, or `link_shape`
/// for an origin that is not canonical or a code that is not 16 base64url
/// characters.
pub fn anchor_link(
    origin: &str,
    code: &str,
    secret_bytes: &[u8],
) -> Result<Zeroizing<String>, AnchorError> {
    Ok(anchor_record::format_link(
        origin,
        code,
        &own_secret(secret_bytes)?,
    )?)
}

/// The tab's check of the relayed answer (§4): `answer` is exactly what the
/// server relayed, the record then the tag. The tag is checked against the
/// tab's own `s` and origin before the record is parsed.
///
/// # Errors
///
/// `tag_length`, `tag_mismatch`, or the record's §2 reason; or
/// [`AnchorError::Input`] for a bad secret or an origin that is not the
/// canonical form `location.origin` gives.
pub fn check_anchor_answer(
    secret_bytes: &[u8],
    origin: &str,
    answer: &[u8],
) -> Result<AnchorRecord, AnchorError> {
    let (secret, digest) = answer_inputs(secret_bytes, origin)?;
    Ok(anchor_record::check_answer_bytes(&secret, &digest, answer)?)
}

/// [`check_anchor_answer`]'s checks, in its order and with its errors,
/// without building the record: what the WASM export runs, since the page
/// reads the fields from its own checked copy (#897, D511 size caps).
///
/// # Errors
///
/// As [`check_anchor_answer`].
pub fn verify_anchor_answer(
    secret_bytes: &[u8],
    origin: &str,
    answer: &[u8],
) -> Result<(), AnchorError> {
    let (secret, digest) = answer_inputs(secret_bytes, origin)?;
    Ok(anchor_record::verify_answer_bytes(
        &secret, &digest, answer,
    )?)
}

/// This side's inputs to the answer check: the origin must be canonical
/// (checked first), then the secret 32 bytes. Gives the secret and the
/// origin digest.
fn answer_inputs(secret_bytes: &[u8], origin: &str) -> Result<(JoinSecret, [u8; 32]), AnchorError> {
    if !join_link::is_canonical_origin(origin) {
        return Err(AnchorError::Input("input: origin is not canonical"));
    }
    Ok((own_secret(secret_bytes)?, join_link::origin_digest(origin)))
}

/// What the extension stores from a verified payload, and whether the
/// received passkey floor replaces its stored one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedPayload {
    /// The verified payload.
    pub payload: anchor_record::PairPayload,
    /// True when the received passkey floor is the one to store (§8).
    pub take_passkey_floor: bool,
}

/// The extension's live state for §6 checks 5 to 7, as fixed-size values.
struct Expected {
    /// Its pending nonce for this request.
    nonce: [u8; anchor_record::PAIR_NONCE_BYTES],
    /// SHA-256 of the served passkey manifest.
    passkey_digest: [u8; anchor_record::PASSKEY_DIGEST_BYTES],
    /// Its stored passkey floor, if any.
    stored_floor: Option<anchor_record::PasskeyFloor>,
}

impl Expected {
    /// Take the page's byte arrays, refusing a wrong length as this side's
    /// own input error.
    fn from_js(
        nonce: &[u8],
        passkey_digest: &[u8],
        stored_floor: Option<(u64, &[u8])>,
    ) -> Result<Self, AnchorError> {
        let digest_of =
            |bytes: &[u8]| -> Result<[u8; anchor_record::PASSKEY_DIGEST_BYTES], AnchorError> {
                bytes
                    .try_into()
                    .map_err(|_| AnchorError::Input("input: passkey digest is not 32 bytes"))
            };
        Ok(Self {
            nonce: nonce
                .try_into()
                .map_err(|_| AnchorError::Input("input: nonce is not 32 bytes"))?,
            passkey_digest: digest_of(passkey_digest)?,
            stored_floor: match stored_floor {
                Some((generation, digest)) => Some(anchor_record::PasskeyFloor {
                    generation,
                    digest: digest_of(digest)?,
                }),
                None => None,
            },
        })
    }

    /// The codec's view of the same state.
    fn as_expect(&self) -> anchor_record::PairExpect<'_> {
        anchor_record::PairExpect {
            nonce: &self.nonce,
            passkey_digest: &self.passkey_digest,
            stored_floor: self.stored_floor,
        }
    }
}

/// §6 check 1 for the extension: the seal's AAD (also its HKDF info) for
/// `user_id` and `request_id`, which it passes to the platform's HKDF and
/// AES-GCM.
///
/// # Errors
///
/// `aad_id` when either ID breaks the identifier rule.
pub fn pair_aad(user_id: &str, request_id: &str) -> Result<Vec<u8>, AnchorError> {
    Ok(anchor_record::pair_aad(user_id, request_id)?)
}

/// §6 check 2 for the extension, before any crypto: `sealed` has a possible
/// sealed length.
///
/// It takes the bytes, not a number, so the check runs on the very buffer
/// the extension then decrypts, and a JavaScript number cannot wrap or
/// truncate on the way in (wasm-bindgen converts a `usize` argument
/// modulo 2^32). The WASM export reads the same length off the caller's
/// `Uint8Array` without copying it.
///
/// # Errors
///
/// `sealed_length` outside 378 to 47,482 bytes.
pub fn check_sealed_length(sealed: &[u8]) -> Result<(), AnchorError> {
    Ok(anchor_record::check_sealed_length(sealed.len())?)
}

/// §6 checks 4 to 7 on the plaintext the extension's own AES-GCM opened:
/// §5, its pending `nonce`, the served manifest's `passkey_digest`, and the
/// merge with `stored_floor` as `(generation, digest)`.
///
/// The extension's sequence is [`pair_aad`], [`check_sealed_length`], the
/// platform's HKDF-SHA256 (salt = the first 32 bytes, info = the AAD) and
/// AES-256-GCM (nonce = the next 12, AAD = the AAD), any failure reported as
/// `seal_open`, and then this. The tab and the extension load one WASM
/// file, so the cipher stays out of it.
///
/// # Errors
///
/// The first failing check's reason, or [`AnchorError::Input`] when the
/// nonce or a digest has the wrong length.
pub fn check_pair_plaintext(
    plaintext: &[u8],
    nonce: &[u8],
    passkey_digest: &[u8],
    stored_floor: Option<(u64, &[u8])>,
) -> Result<OpenedPayload, AnchorError> {
    let expected = Expected::from_js(nonce, passkey_digest, stored_floor)?;
    let (payload, merge) = anchor_record::check_pair_plaintext(plaintext, &expected.as_expect())?;
    Ok(OpenedPayload {
        payload,
        take_passkey_floor: merge == anchor_record::FloorMerge::TakeReceived,
    })
}

/// [`check_pair_plaintext`]'s checks, in its order and with its errors,
/// returning only whether the received passkey floor replaces the stored
/// one: what the WASM export runs, since the page reads the fields from
/// the plaintext it holds. Nothing is decoded or reserved (#897, D511
/// size caps).
///
/// # Errors
///
/// As [`check_pair_plaintext`].
pub fn check_pair_floor(
    plaintext: &[u8],
    nonce: &[u8],
    passkey_digest: &[u8],
    stored_floor: Option<(u64, &[u8])>,
) -> Result<bool, AnchorError> {
    let expected = Expected::from_js(nonce, passkey_digest, stored_floor)?;
    let merge = anchor_record::check_pair_plaintext_merge(plaintext, &expected.as_expect())?;
    Ok(merge == anchor_record::FloorMerge::TakeReceived)
}

/// The whole §6 open in Rust, with the software AES-256-GCM (feature
/// `pair-seal`, off in the shipped WASM). For native callers and for the
/// size comparison; the extension uses [`check_pair_plaintext`].
///
/// # Errors
///
/// The first failing check's reason; or [`AnchorError::Input`] when the
/// account key, nonce or a digest has the wrong length.
#[cfg(feature = "pair-seal")]
pub fn open_pair_payload(
    account_dek: &[u8],
    user_id: &str,
    request_id: &str,
    sealed: &[u8],
    nonce: &[u8],
    passkey_digest: &[u8],
    stored_floor: Option<(u64, &[u8])>,
) -> Result<OpenedPayload, AnchorError> {
    let dek: Zeroizing<[u8; anchor_record::ACCOUNT_DEK_BYTES]> = Zeroizing::new(
        account_dek
            .try_into()
            .map_err(|_| AnchorError::Input("input: account key is not 32 bytes"))?,
    );
    let expected = Expected::from_js(nonce, passkey_digest, stored_floor)?;
    let (payload, merge) =
        anchor_record::open_pair_payload(&dek, user_id, request_id, sealed, &expected.as_expect())?;
    Ok(OpenedPayload {
        payload,
        take_passkey_floor: merge == anchor_record::FloorMerge::TakeReceived,
    })
}

/// WebAssembly bindings for the tab and the extension. Errors are the text
/// [`AnchorError::to_js_text`] gives.
#[cfg(target_arch = "wasm32")]
pub mod wasm {
    use wasm_bindgen::prelude::*;

    /// Turn an [`super::AnchorError`] into the JavaScript error string.
    fn to_js(error: super::AnchorError) -> JsValue {
        JsValue::from_str(error.to_js_text())
    }

    /// §3's checks on the link's origin and code; see
    /// [`infraternal_roster::anchor_record::check_link_parts`]. The page
    /// writes the link text itself (`formatFirstAnchorLink` in
    /// `packages/browser-peer/src/first-anchor.ts`): formatting it here put
    /// the base64 engine and the string building in the WASM, about 5 KB
    /// (#897, D511 size caps). The secret never enters the WASM for this.
    ///
    /// # Errors
    /// `link_shape`.
    #[wasm_bindgen(js_name = checkFirstAnchorLinkParts)]
    pub fn check_first_anchor_link_parts(origin: &str, code: &str) -> Result<(), JsValue> {
        infraternal_roster::anchor_record::check_link_parts(origin, code)
            .map_err(|refusal| JsValue::from_str(refusal.reason()))
    }

    /// Check the relayed answer; see [`super::verify_anchor_answer`].
    ///
    /// It returns nothing on success: the record is the answer's first 240
    /// bytes, which the page already holds, and it reads the fields from its
    /// own checked copy (`verifyFirstAnchorAnswer` and `readAnchorRecord`
    /// in `packages/browser-peer/src/first-anchor.ts`). A class with one
    /// getter per field cost a wasm-bindgen shim and a drop path each, about
    /// 2 KB of the WASM (#897, D511 size caps).
    ///
    /// # Errors
    /// The contract reason, or `input: ...`.
    #[wasm_bindgen(js_name = checkFirstAnchorAnswer)]
    pub fn check_first_anchor_answer(
        secret: &[u8],
        origin: &str,
        answer: &[u8],
    ) -> Result<(), JsValue> {
        super::verify_anchor_answer(secret, origin, answer).map_err(to_js)
    }

    /// The stored floor as the page passes it: both parts or neither.
    fn stored(
        generation: Option<u64>,
        digest: Option<&[u8]>,
    ) -> Result<Option<(u64, &[u8])>, JsValue> {
        match (generation, digest) {
            (Some(generation), Some(digest)) => Ok(Some((generation, digest))),
            (None, None) => Ok(None),
            _ => Err(to_js(super::AnchorError::Input(
                "input: stored floor needs both generation and digest",
            ))),
        }
    }

    /// §6 check 1: both IDs follow the identifier rule; see
    /// [`infraternal_roster::anchor_record::check_aad_ids`]. The page then
    /// writes the AAD bytes itself (`pairAad` in
    /// `packages/browser-peer/src/pair-open.ts`): building and returning
    /// them here cost a `Vec` and its hand-off shim (#897, D511 size caps).
    ///
    /// # Errors
    /// `aad_id`.
    #[wasm_bindgen(js_name = checkPairIds)]
    pub fn check_pair_ids(user_id: &str, request_id: &str) -> Result<(), JsValue> {
        infraternal_roster::anchor_record::check_aad_ids(user_id, request_id)
            .map_err(|refusal| JsValue::from_str(refusal.reason()))
    }

    #[wasm_bindgen]
    extern "C" {
        /// The sealed bytes as JavaScript holds them. Only their length
        /// is read; nothing is copied into WASM memory.
        #[wasm_bindgen(typescript_type = "Uint8Array")]
        pub type SealedBytes;

        /// The buffer's `byteLength`.
        #[wasm_bindgen(method, getter, js_name = byteLength)]
        fn byte_length(this: &SealedBytes) -> u32;
    }

    /// Check the sealed bytes' length before any crypto; see
    /// [`super::check_sealed_length`].
    ///
    /// It reads the length off the caller's own `Uint8Array` instead of
    /// taking `&[u8]`: wasm-bindgen copies a byte argument into WASM memory,
    /// so an oversize blob would be copied, and the heap grown for good,
    /// before it was refused. §6 check 2 runs before any buffer is reserved.
    /// The one wrap left, from `u32`, needs a buffer over 4 GiB.
    ///
    /// # Errors
    /// `sealed_length`.
    #[wasm_bindgen(js_name = checkSealedLength)]
    pub fn check_sealed_length(sealed: &SealedBytes) -> Result<(), JsValue> {
        let len = usize::try_from(sealed.byte_length()).unwrap_or(usize::MAX);
        infraternal_roster::anchor_record::check_sealed_length(len)
            .map_err(|refusal| JsValue::from_str(refusal.reason()))
    }

    /// Check the plaintext the page's AES-GCM opened; see
    /// [`super::check_pair_floor`]. `stored_generation` and
    /// `stored_digest` come together or not at all.
    ///
    /// It returns only whether the received passkey floor replaces the
    /// stored one. The page reads the fields from the plaintext it just had
    /// accepted (`readPairPayload` in `packages/browser-peer/src/pair-open.ts`,
    /// called by `openPairSeal` in the same turn). A class with one getter per
    /// field cost a wasm-bindgen shim and a drop path each, about 2 KB of the
    /// WASM (#897, D511 size caps).
    ///
    /// # Errors
    /// The contract reason, or `input: ...`.
    #[wasm_bindgen(js_name = checkPairPlaintext)]
    #[allow(clippy::needless_pass_by_value)] // wasm-bindgen hands optional bytes over owned
    pub fn check_pair_plaintext(
        plaintext: &[u8],
        nonce: &[u8],
        passkey_digest: &[u8],
        stored_generation: Option<u64>,
        stored_digest: Option<Vec<u8>>,
    ) -> Result<bool, JsValue> {
        let stored = stored(stored_generation, stored_digest.as_deref())?;
        super::check_pair_floor(plaintext, nonce, passkey_digest, stored).map_err(to_js)
    }

    /// Open a sealed pairing payload in Rust (feature `pair-seal`, off in
    /// the shipped WASM); see [`super::open_pair_payload`]. It returns one
    /// byte, 1 when the received passkey floor replaces the stored one, then
    /// the checked IXP1 bytes, for `readPairPayload`.
    ///
    /// # Errors
    /// The contract reason, or `input: ...`.
    #[cfg(feature = "pair-seal")]
    #[wasm_bindgen(js_name = openPairPayload)]
    #[allow(clippy::needless_pass_by_value)] // wasm-bindgen hands optional bytes over owned
    pub fn open_pair_payload(
        account_dek: &[u8],
        user_id: &str,
        request_id: &str,
        sealed: &[u8],
        nonce: &[u8],
        passkey_digest: &[u8],
        stored_generation: Option<u64>,
        stored_digest: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, JsValue> {
        let stored = stored(stored_generation, stored_digest.as_deref())?;
        super::open_pair_payload(
            account_dek,
            user_id,
            request_id,
            sealed,
            nonce,
            passkey_digest,
            stored,
        )
        .map(|opened| {
            let mut out = vec![u8::from(opened.take_passkey_floor)];
            out.extend_from_slice(&opened.payload.to_bytes());
            out
        })
        .map_err(to_js)
    }
}

/// The adapters against the contract vectors, with the browser's view of
/// the inputs (bytes and strings).
#[cfg(test)]
mod tests;
