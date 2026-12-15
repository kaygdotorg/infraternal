//! The first roster anchor for browsers and the extension (contract
//! `contracts/first-anchor.md`, #897, D491).
//!
//! A browser that opens a terminal must know which roster to trust, and the
//! server must not be the one to tell it (D491). This module holds the bytes
//! that carry that trust, and nothing else: no I/O, no clock, no storage.
//!
//! - [`AnchorRecord`] (IAR1, §2): an approver's verified roster pin plus the
//!   genesis digest it verified, 240 bytes, public.
//! - The link (§3): [`format_link`] and [`parse_link`] for
//!   `<origin>/#anchor=<code>&k=<b64u(s)>`.
//! - [`tag_browser`] (§4): the approver's HMAC under the tab's one-time
//!   secret `s`, which the tab checks with [`check_answer`] before it reads
//!   the record.
//! - [`PairPayload`] (IXP1, §5): what an approver seals for the extension:
//!   its nonce, the passkey floor, the anchor record and the approver's
//!   per-vault floors.
//! - [`seal_pair_payload`] and [`open_pair_payload`] (§6): a fresh
//!   HKDF-SHA256 key per seal over `AccountDek`, with the AAD as the HKDF
//!   info, then AES-256-GCM. The same construction `wrap_vault_key` uses, so
//!   this crate adds no crypto library of its own.
//! - [`merge_passkey_floor`] (§8): the passkey floor rule.
//!
//! # Refusals
//!
//! Every parser reads front to back, applies the contract's checks in the
//! contract's order, and stops at the first failure with that check's
//! [`Refusal`]. [`Refusal::reason`] is the contract's name for it; tests and
//! the WebAssembly export compare that name, never the message.
//!
//! # Example: the extension opens a payload
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use infraternal_roster::anchor_record::{self, FloorMerge, PairExpect};
//! # let (dek, sealed, nonce, digest): ([u8; 32], Vec<u8>, [u8; 32], [u8; 32]) = unimplemented!();
//! let expect = PairExpect { nonce: &nonce, passkey_digest: &digest, stored_floor: None };
//! let (payload, merge) =
//!     anchor_record::open_pair_payload(&dek, "user_1", "pair-1", &sealed, &expect)?;
//! // Commit payload.vault_floors(), the anchor and (if merge says so) the
//! // passkey floor in one transaction before any vault envelope is read.
//! # let _ = (payload, merge == FloorMerge::TakeReceived);
//! # Ok(()) }
//! ```

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::gossip::HeadTuple;
use crate::ids::{DeploymentId, Digest};
use crate::join_link::{self, JoinSecret, TAG_BYTES, TagError};
use crate::object::{FORMAT_MARKER, Pin};

/// The labels this contract hashes under (§10). Each is followed by one 0x00
/// byte wherever it is used, so neither is a prefix of another label's
/// message. Both are registered in `every_label_is_unique`.
pub mod labels {
    /// `tag_browser`'s HMAC label.
    pub const BROWSER: &str = "infraternal/first-anchor/browser/v1";
    /// The pairing payload's purpose: the start of the AEAD AAD, which is
    /// also the HKDF info.
    pub const PAIR_FLOOR: &str = "extension-pair-floor/v1";
}

/// The four bytes that start an anchor record ("IAR1").
pub const ANCHOR_MARKER: [u8; 4] = *b"IAR1";
/// Size of an anchor record: marker, pin and genesis digest (§2).
pub const ANCHOR_RECORD_BYTES: usize = 4 + Pin::BYTES + 64;
/// Size of an approver's answer to a link: the record, then `tag_browser`.
pub const ANSWER_BYTES: usize = ANCHOR_RECORD_BYTES + TAG_BYTES;
/// The four bytes that start a pairing payload ("IXP1").
pub const PAYLOAD_MARKER: [u8; 4] = *b"IXP1";
/// Size of the extension's pairing nonce.
pub const PAIR_NONCE_BYTES: usize = 32;
/// Size of the passkey floor's digest: SHA-256 of the served manifest.
pub const PASSKEY_DIGEST_BYTES: usize = 32;
/// Size of a `vault_id`: `vault_` and 32 lowercase hex digits.
pub const VAULT_ID_BYTES: usize = 38;
/// Size of one vault floor entry: `vault_id`, then `min_generation`.
pub const VAULT_FLOOR_BYTES: usize = VAULT_ID_BYTES + 8;
/// The most vault floors one payload may carry.
pub const MAX_VAULT_FLOORS: usize = 1024;
/// Size of the payload before its vault entries, including the count.
pub const PAYLOAD_FIXED_BYTES: usize =
    4 + PAIR_NONCE_BYTES + 8 + PASSKEY_DIGEST_BYTES + ANCHOR_RECORD_BYTES + 2;
/// Size of the largest payload, at [`MAX_VAULT_FLOORS`].
pub const MAX_PAYLOAD_BYTES: usize = PAYLOAD_FIXED_BYTES + VAULT_FLOOR_BYTES * MAX_VAULT_FLOORS;
/// Size of the per-seal HKDF salt.
pub const SEAL_SALT_BYTES: usize = 32;
/// Size of the AES-256-GCM nonce.
pub const SEAL_NONCE_BYTES: usize = 12;
/// Size of the AES-256-GCM tag.
pub const SEAL_TAG_BYTES: usize = 16;
/// The shortest sealed payload: one with no vault floors.
pub const MIN_SEALED_BYTES: usize =
    SEAL_SALT_BYTES + SEAL_NONCE_BYTES + PAYLOAD_FIXED_BYTES + SEAL_TAG_BYTES;
/// The longest sealed payload: one with [`MAX_VAULT_FLOORS`] floors.
pub const MAX_SEALED_BYTES: usize =
    SEAL_SALT_BYTES + SEAL_NONCE_BYTES + MAX_PAYLOAD_BYTES + SEAL_TAG_BYTES;
/// The longest `user_id` or `request_id` in the AAD.
pub const MAX_AAD_ID_BYTES: usize = 128;
/// Size of `AccountDek`, the seal's input key.
pub const ACCOUNT_DEK_BYTES: usize = 32;

// The contract states these sizes; a change to any constant above that moves
// them is a contract change, so the build stops here.
const _: () = {
    assert!(ANCHOR_RECORD_BYTES == 240);
    assert!(ANSWER_BYTES == 272);
    assert!(PAYLOAD_FIXED_BYTES == 318);
    assert!(MAX_PAYLOAD_BYTES == 47_422);
    assert!(MIN_SEALED_BYTES == 378);
    assert!(MAX_SEALED_BYTES == 47_482);
    // The count field is a u16, so the cap must fit in it.
    assert!(MAX_VAULT_FLOORS < 1 << 16);
};

/// Why a record, link, tag, payload or seal was refused (§9). Each variant
/// is one row of the contract's reason table; [`Refusal::reason`] gives its
/// name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The anchor record is not exactly 240 bytes.
    #[error("anchor record is not 240 bytes")]
    AnchorLength,
    /// The anchor record does not start with `IAR1`.
    #[error("not an anchor record")]
    AnchorMagic,
    /// The record's pin is not an `IFR2` pin.
    #[error("anchor pin is not in the current roster format")]
    PinMarker,
    /// The record's pin carries a state digest; anchor pins never do.
    #[error("anchor pin carries a state digest")]
    StateDigestNonzero,
    /// The link is not exactly `<origin>/#anchor=<code>&k=<b64u(s)>`.
    #[error("anchor link refused")]
    LinkShape,
    /// The tag is not 32 bytes.
    #[error("anchor tag is not 32 bytes")]
    TagLength,
    /// The tag does not match the record, the secret or the origin.
    #[error("anchor tag does not match")]
    TagMismatch,
    /// The payload does not start with `IXP1`.
    #[error("not a pairing payload")]
    PayloadMagic,
    /// The payload's fixed part or one of its entries is cut short.
    #[error("pairing payload is cut short")]
    Truncated,
    /// The passkey floor's generation is 0.
    #[error("passkey floor generation is 0")]
    PasskeyGenerationZero,
    /// The payload lists more than 1024 vaults.
    #[error("too many vault floors")]
    VaultCount,
    /// A `vault_id` is not `vault_` and 32 lowercase hex digits.
    #[error("vault ID refused")]
    VaultId,
    /// A `vault_id` repeats the one before it.
    #[error("vault ID repeated")]
    VaultRepeat,
    /// A `vault_id` sorts before the one before it.
    #[error("vault IDs out of order")]
    VaultOrder,
    /// A vault floor is 0.
    #[error("vault floor is 0")]
    MinGenerationZero,
    /// Bytes follow the last vault entry.
    #[error("bytes after the pairing payload")]
    Trailing,
    /// `user_id` or `request_id` breaks the identifier rule.
    #[error("pairing ID refused")]
    AadId,
    /// The sealed bytes are shorter or longer than any valid payload.
    #[error("sealed payload has an impossible length")]
    SealedLength,
    /// AES-256-GCM did not open the payload. Says nothing of which input was
    /// wrong.
    #[error("sealed payload does not open")]
    SealOpen,
    /// The payload's nonce is not this extension's pending nonce.
    #[error("pairing nonce does not match")]
    NonceMismatch,
    /// The passkey digest is not the served manifest's.
    #[error("passkey digest does not match the served manifest")]
    PasskeyDigestMismatch,
    /// The stored passkey floor has the same generation and another digest.
    #[error("passkey floor conflicts with the stored one")]
    PasskeyFloorConflict,
}

impl Refusal {
    /// The contract's name for this refusal (§9), for example
    /// `"state_digest_nonzero"`. Tests and the WebAssembly export compare
    /// this, never the message.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::AnchorLength => "anchor_length",
            Self::AnchorMagic => "anchor_magic",
            Self::PinMarker => "pin_marker",
            Self::StateDigestNonzero => "state_digest_nonzero",
            Self::LinkShape => "link_shape",
            Self::TagLength => "tag_length",
            Self::TagMismatch => "tag_mismatch",
            Self::PayloadMagic => "payload_magic",
            Self::Truncated => "truncated",
            Self::PasskeyGenerationZero => "passkey_generation_zero",
            Self::VaultCount => "vault_count",
            Self::VaultId => "vault_id",
            Self::VaultRepeat => "vault_repeat",
            Self::VaultOrder => "vault_order",
            Self::MinGenerationZero => "min_generation_zero",
            Self::Trailing => "trailing",
            Self::AadId => "aad_id",
            Self::SealedLength => "sealed_length",
            Self::SealOpen => "seal_open",
            Self::NonceMismatch => "nonce_mismatch",
            Self::PasskeyDigestMismatch => "passkey_digest_mismatch",
            Self::PasskeyFloorConflict => "passkey_floor_conflict",
        }
    }
}

/// Why sealing failed. Only the IDs can be wrong; the rest is the platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// `user_id` or `request_id` breaks the identifier rule (`aad_id`).
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// The operating system's random source failed, so there is no fresh
    /// salt or nonce. Never seal without them.
    #[error("random source failed")]
    Random,
    /// The cipher refused to seal. AES-256-GCM only refuses inputs far
    /// larger than any payload, so this means a broken build.
    #[error("sealing failed")]
    Cipher,
}

/// A front-to-back reader over borrowed bytes that never panics: each take
/// returns `None` when too few bytes remain, and the caller names the
/// refusal.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    /// Take the next `N` bytes, or `None` when fewer remain.
    fn take<const N: usize>(&mut self) -> Option<&'a [u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(head)
    }

    /// Take the next big-endian `u64`.
    fn u64(&mut self) -> Option<u64> {
        self.take::<8>().map(|b| u64::from_be_bytes(*b))
    }

    /// Bytes not yet read.
    fn remaining(&self) -> usize {
        self.0.len()
    }
}

// ---------------------------------------------------------------------------
// §2 The anchor record.

/// An approver's verified roster pin and the genesis digest it verified
/// (IAR1, §2). Public: it holds no secret, only what must be authentic.
///
/// The pin's `state_digest` is always zero. Head pins carry none, and the
/// tab and extension verify from genesis, so a non-zero value would be 64
/// free bytes nobody checks. [`AnchorRecord::new`] refuses one, and
/// [`AnchorRecord::from_head`] builds the pin from a head tuple so the
/// sender never copies a checkpoint pin by mistake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorRecord {
    /// The sender's head pin, `state_digest` zero.
    pin: Pin,
    /// The genesis digest the sender verified.
    genesis_digest: Digest,
}

impl AnchorRecord {
    /// A record from a pin and the genesis digest the sender verified.
    ///
    /// # Errors
    ///
    /// [`Refusal::StateDigestNonzero`] when the pin carries a state digest:
    /// a checkpoint pin, such as the head pin a pin store writes right after
    /// `initialize` or `compact`. Use [`AnchorRecord::from_head`] instead.
    pub fn new(pin: Pin, genesis_digest: Digest) -> Result<Self, Refusal> {
        if pin.state_digest != Digest::ZERO {
            return Err(Refusal::StateDigestNonzero);
        }
        Ok(Self {
            pin,
            genesis_digest,
        })
    }

    /// The record for a verified head (`Verifier::head`) and the genesis
    /// digest it was verified from. This is the one way an approver should
    /// build its record.
    #[must_use]
    pub fn from_head(head: &HeadTuple, genesis_digest: Digest) -> Self {
        Self {
            pin: Pin {
                deployment: head.deployment,
                generation: head.generation,
                head: head.digest,
                state_digest: Digest::ZERO,
            },
            genesis_digest,
        }
    }

    /// The sender's head pin. Its `state_digest` is always zero.
    #[must_use]
    pub fn pin(&self) -> &Pin {
        &self.pin
    }

    /// The genesis digest the sender verified.
    #[must_use]
    pub fn genesis_digest(&self) -> &Digest {
        &self.genesis_digest
    }

    /// Encode as `IAR1 ‖ pin ‖ genesis_digest`, 240 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; ANCHOR_RECORD_BYTES] {
        let mut out = [0; ANCHOR_RECORD_BYTES];
        let pin = self.pin.to_bytes();
        out[..4].copy_from_slice(&ANCHOR_MARKER);
        out[4..4 + Pin::BYTES].copy_from_slice(&pin);
        out[4 + Pin::BYTES..].copy_from_slice(&self.genesis_digest.0);
        out
    }

    /// Parse a record with §2's checks in order: length, magic, pin marker,
    /// zero state digest.
    ///
    /// # Errors
    ///
    /// [`Refusal::AnchorLength`], [`Refusal::AnchorMagic`],
    /// [`Refusal::PinMarker`] or [`Refusal::StateDigestNonzero`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Refusal> {
        let fixed: &[u8; ANCHOR_RECORD_BYTES] =
            bytes.try_into().map_err(|_| Refusal::AnchorLength)?;
        Self::from_fixed(fixed)
    }

    /// §2 checks 2 to 4 on bytes whose length is already right (inside IXP1,
    /// where the length is fixed by the layout).
    fn from_fixed(bytes: &[u8; ANCHOR_RECORD_BYTES]) -> Result<Self, Refusal> {
        // Every take below fits in 240 bytes, so `None` cannot happen; it
        // maps to the length refusal all the same rather than a panic.
        let mut c = Cursor(bytes);
        let short = Refusal::AnchorLength;
        if *c.take::<4>().ok_or(short)? != ANCHOR_MARKER {
            return Err(Refusal::AnchorMagic);
        }
        if *c.take::<4>().ok_or(short)? != FORMAT_MARKER {
            return Err(Refusal::PinMarker);
        }
        let deployment = DeploymentId(*c.take::<32>().ok_or(short)?);
        let generation = c.u64().ok_or(short)?;
        let head = Digest(*c.take::<64>().ok_or(short)?);
        let state_digest = Digest(*c.take::<64>().ok_or(short)?);
        if state_digest != Digest::ZERO {
            return Err(Refusal::StateDigestNonzero);
        }
        let genesis_digest = Digest(*c.take::<64>().ok_or(short)?);
        Ok(Self {
            pin: Pin {
                deployment,
                generation,
                head,
                state_digest,
            },
            genesis_digest,
        })
    }
}

/// Where the pin's state digest starts in a record: after `IAR1`, `IFR2`,
/// the 32-byte deployment, the `u64` generation and the 64-byte head.
const STATE_DIGEST_AT: usize = 4 + 4 + 32 + 8 + 64;

/// §2 checks 2 to 4 on bytes whose length is already right, in
/// [`AnchorRecord::from_fixed`]'s order and with its refusals, but decoding
/// nothing. The WASM checks run this: the page reads the fields from its own
/// checked copy, so building an [`AnchorRecord`] there only cost size
/// (#897, D511 size caps). The test
/// `check_only_paths_agree_with_the_decoding_paths` pins the two together.
fn check_fixed(bytes: &[u8; ANCHOR_RECORD_BYTES]) -> Result<(), Refusal> {
    if bytes[..4] != ANCHOR_MARKER {
        return Err(Refusal::AnchorMagic);
    }
    if bytes[4..8] != FORMAT_MARKER {
        return Err(Refusal::PinMarker);
    }
    if bytes[STATE_DIGEST_AT..STATE_DIGEST_AT + 64]
        .iter()
        .any(|&b| b != 0)
    {
        return Err(Refusal::StateDigestNonzero);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// §3 The link.

/// The text between the origin and the code.
const LINK_PREFIX: &str = "/#anchor=";

/// A link an approver accepted: the anchor request's code and the secret.
#[derive(Debug)]
pub struct AnchorLink {
    /// The 16-character base64url code from the anchor request's start reply.
    pub code: String,
    /// The tab's one-time secret `s`, wiped on drop. The join link's secret
    /// type: §3 applies the join link's secret rules unchanged.
    pub secret: JoinSecret,
}

/// §3's checks on the link's two variable parts, the ones [`format_link`]
/// makes before it writes anything: `origin` is canonical by shape
/// ([`join_link::is_canonical_origin`]) and `code` is 16 base64url
/// characters. The browser-peer WASM exports only this; the page writes the
/// text itself, which keeps the base64 engine out of the WASM (#897, D511).
///
/// # Errors
///
/// [`Refusal::LinkShape`] when either part is wrong.
pub fn check_link_parts(origin: &str, code: &str) -> Result<(), Refusal> {
    if join_link::is_canonical_origin(origin) && join_link::is_user_code(code) {
        Ok(())
    } else {
        Err(Refusal::LinkShape)
    }
}

/// Format the link (§3) for the tab: `origin` is the tab's own
/// `location.origin`, `code` the start reply's code. The text is wiped on
/// drop.
///
/// It checks the origin by shape alone ([`join_link::is_canonical_origin`]),
/// so the browser build carries no URL or IDNA tables.
///
/// # Errors
///
/// [`Refusal::LinkShape`] when the origin is not canonical or the code is not
/// 16 base64url characters.
pub fn format_link(
    origin: &str,
    code: &str,
    secret: &JoinSecret,
) -> Result<Zeroizing<String>, Refusal> {
    use base64::Engine as _;
    check_link_parts(origin, code)?;
    let mut link = Zeroizing::new(String::with_capacity(
        origin.len() + LINK_PREFIX.len() + code.len() + 3 + join_link::SECRET_TEXT_BYTES,
    ));
    link.push_str(origin);
    link.push_str(LINK_PREFIX);
    link.push_str(code);
    link.push_str("&k=");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode_string(&secret.expose()[..], &mut link);
    Ok(link)
}

/// Parse a link of exactly the §3 shape from one of `origins`, the servers
/// this approver has configured (canonical, compared byte for byte).
///
/// # Errors
///
/// [`Refusal::LinkShape`] for any other text: another origin or scheme, a
/// path or query, a `#join=` link, another order or case, an extra
/// parameter, percent-encoding, whitespace, a code that is not 16 base64url
/// characters, or a key that is not the canonical 43-character text of 32
/// bytes.
pub fn parse_link(link: &str, origins: &[&str]) -> Result<AnchorLink, Refusal> {
    // The origin is matched together with the prefix, so an origin that is a
    // text prefix of another never hides the one the link is really from.
    let rest = origins
        .iter()
        .find_map(|origin| link.strip_prefix(origin)?.strip_prefix(LINK_PREFIX))
        .ok_or(Refusal::LinkShape)?;
    let (code, rest) = rest
        .split_at_checked(join_link::USER_CODE_BYTES)
        .ok_or(Refusal::LinkShape)?;
    if !join_link::is_user_code(code) {
        return Err(Refusal::LinkShape);
    }
    let key = rest.strip_prefix("&k=").ok_or(Refusal::LinkShape)?;
    let secret = join_link::decode_secret_text(key).map_err(|_| Refusal::LinkShape)?;
    Ok(AnchorLink {
        code: code.to_owned(),
        secret,
    })
}

// ---------------------------------------------------------------------------
// §4 tag_browser.

/// `tag_browser` (§4): HMAC under `s` over the label, the raw anchor record
/// bytes and the origin digest ([`join_link::origin_digest`]).
///
/// `anchor_record` is the bytes as sent or received, not re-encoded, so the
/// tab can check the tag before it parses anything.
#[must_use]
pub fn tag_browser(
    secret: &JoinSecret,
    anchor_record: &[u8],
    origin_digest: &[u8; 32],
) -> [u8; TAG_BYTES] {
    join_link::hmac(secret, labels::BROWSER, &[anchor_record, origin_digest])
}

/// The approver's answer to a link: `anchor_record ‖ tag_browser`, 272
/// bytes, which the server relays unchanged.
#[must_use]
pub fn answer(
    secret: &JoinSecret,
    record: &AnchorRecord,
    origin_digest: &[u8; 32],
) -> [u8; ANSWER_BYTES] {
    let bytes = record.to_bytes();
    let mut out = [0; ANSWER_BYTES];
    out[..ANCHOR_RECORD_BYTES].copy_from_slice(&bytes);
    out[ANCHOR_RECORD_BYTES..].copy_from_slice(&tag_browser(secret, &bytes, origin_digest));
    out
}

/// The tab's check of an answer (§4), in order: the tag's length, the tag
/// against the received record bytes with the tab's own `s` and origin (in
/// constant time), then the record's §2 checks. A forged record is never
/// parsed.
///
/// # Errors
///
/// [`Refusal::TagLength`], [`Refusal::TagMismatch`], or the record's §2
/// refusal.
pub fn check_answer(
    secret: &JoinSecret,
    origin_digest: &[u8; 32],
    anchor_record: &[u8],
    tag: &[u8],
) -> Result<AnchorRecord, Refusal> {
    AnchorRecord::from_fixed(check_tag(secret, origin_digest, anchor_record, tag)?)
}

/// §4's tag checks (length, then the tag in constant time), then §2 check 1
/// (the record's length): the record bytes, ready for checks 2 to 4.
fn check_tag<'a>(
    secret: &JoinSecret,
    origin_digest: &[u8; 32],
    anchor_record: &'a [u8],
    tag: &[u8],
) -> Result<&'a [u8; ANCHOR_RECORD_BYTES], Refusal> {
    join_link::check(&tag_browser(secret, anchor_record, origin_digest), tag).map_err(
        |e| match e {
            TagError::WrongLength => Refusal::TagLength,
            // `check` compares tags and never reports a wiped secret (only
            // `JoinSecret::from_bytes` does); were it to, refusing as a
            // mismatch fails closed.
            TagError::Mismatch | TagError::Wiped => Refusal::TagMismatch,
        },
    )?;
    anchor_record.try_into().map_err(|_| Refusal::AnchorLength)
}

/// [`check_answer`] on the relayed answer as one buffer: the first 240 bytes
/// are the record and the rest the tag. A buffer of any length other than
/// 272 fails on the tag's length first, as §4 orders it.
///
/// # Errors
///
/// As [`check_answer`].
pub fn check_answer_bytes(
    secret: &JoinSecret,
    origin_digest: &[u8; 32],
    answer: &[u8],
) -> Result<AnchorRecord, Refusal> {
    let (record, tag) = split_answer(answer);
    check_answer(secret, origin_digest, record, tag)
}

/// [`check_answer_bytes`]'s checks, in its order and with its refusals,
/// without building the record. For the browser-peer WASM, where the page
/// reads the fields from its own checked copy (#897, D511 size caps).
///
/// # Errors
///
/// As [`check_answer`].
pub fn verify_answer_bytes(
    secret: &JoinSecret,
    origin_digest: &[u8; 32],
    answer: &[u8],
) -> Result<(), Refusal> {
    let (record, tag) = split_answer(answer);
    check_fixed(check_tag(secret, origin_digest, record, tag)?)
}

/// The relayed answer as record and tag: the first 240 bytes and the rest.
/// A shorter buffer is all record and no tag, so §4 refuses it on the tag's
/// length first.
fn split_answer(answer: &[u8]) -> (&[u8], &[u8]) {
    answer
        .split_at_checked(ANCHOR_RECORD_BYTES)
        .unwrap_or((answer, &[][..]))
}

// ---------------------------------------------------------------------------
// §5 The pairing payload.

/// The approver's passkey floor: the generation of the passkey manifest it
/// trusts and the SHA-256 of that manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasskeyFloor {
    /// Manifest generation; at least 1 in any payload.
    pub generation: u64,
    /// SHA-256 of the served manifest bytes.
    pub digest: [u8; PASSKEY_DIGEST_BYTES],
}

/// One vault's version floor: the vault and the lowest envelope generation
/// the extension may accept for it.
///
/// Ordering is bytewise on `vault_id` first, the order a payload lists them
/// in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VaultFloor {
    /// `vault_` and 32 lowercase hex digits, ASCII.
    vault_id: [u8; VAULT_ID_BYTES],
    /// At least 1.
    min_generation: u64,
}

/// True for `vault_` and 32 of `0-9a-f`: the `VaultId` rule on bytes. A
/// byte that is not ASCII fails here.
fn is_vault_id(id: &[u8; VAULT_ID_BYTES]) -> bool {
    id.starts_with(b"vault_")
        && id[6..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

impl VaultFloor {
    /// A floor for `vault_id` at `min_generation`.
    ///
    /// # Errors
    ///
    /// [`Refusal::VaultId`] for an ID that is not `vault_` and 32 lowercase
    /// hex digits, or [`Refusal::MinGenerationZero`] for a floor of 0.
    pub fn new(vault_id: &str, min_generation: u64) -> Result<Self, Refusal> {
        let id: [u8; VAULT_ID_BYTES] = vault_id
            .as_bytes()
            .try_into()
            .map_err(|_| Refusal::VaultId)?;
        if !is_vault_id(&id) {
            return Err(Refusal::VaultId);
        }
        if min_generation == 0 {
            return Err(Refusal::MinGenerationZero);
        }
        Ok(Self {
            vault_id: id,
            min_generation,
        })
    }

    /// The vault's ID.
    #[must_use]
    pub fn vault_id(&self) -> &str {
        // Construction admits only ASCII, so this never falls back.
        std::str::from_utf8(&self.vault_id).unwrap_or_default()
    }

    /// The lowest generation the extension may accept for this vault.
    #[must_use]
    pub fn min_generation(&self) -> u64 {
        self.min_generation
    }
}

/// What an approver seals for the extension (IXP1, §5).
///
/// Every value of this type passed §5: the passkey floor is at least 1, the
/// record passed §2, and the vault floors are at most 1024, strictly
/// ascending, each at least 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairPayload {
    /// The extension's pairing nonce, echoed back.
    nonce: [u8; PAIR_NONCE_BYTES],
    /// The approver's passkey floor.
    passkey: PasskeyFloor,
    /// The approver's roster anchor.
    anchor: AnchorRecord,
    /// The approver's per-vault floors, strictly ascending by ID.
    vault_floors: Vec<VaultFloor>,
}

impl PairPayload {
    /// A payload from its parts, checked as §5 checks the bytes.
    ///
    /// # Errors
    ///
    /// [`Refusal::PasskeyGenerationZero`], [`Refusal::VaultCount`],
    /// [`Refusal::VaultRepeat`] or [`Refusal::VaultOrder`].
    pub fn new(
        nonce: [u8; PAIR_NONCE_BYTES],
        passkey: PasskeyFloor,
        anchor: AnchorRecord,
        vault_floors: Vec<VaultFloor>,
    ) -> Result<Self, Refusal> {
        if passkey.generation == 0 {
            return Err(Refusal::PasskeyGenerationZero);
        }
        if vault_floors.len() > MAX_VAULT_FLOORS {
            return Err(Refusal::VaultCount);
        }
        for pair in vault_floors.windows(2) {
            if let [before, after] = pair {
                check_order(&before.vault_id, &after.vault_id)?;
            }
        }
        Ok(Self {
            nonce,
            passkey,
            anchor,
            vault_floors,
        })
    }

    /// The extension's pairing nonce.
    #[must_use]
    pub fn nonce(&self) -> &[u8; PAIR_NONCE_BYTES] {
        &self.nonce
    }

    /// The approver's passkey floor.
    #[must_use]
    pub fn passkey(&self) -> &PasskeyFloor {
        &self.passkey
    }

    /// The approver's roster anchor.
    #[must_use]
    pub fn anchor(&self) -> &AnchorRecord {
        &self.anchor
    }

    /// The approver's vault floors, strictly ascending by ID.
    #[must_use]
    pub fn vault_floors(&self) -> &[VaultFloor] {
        &self.vault_floors
    }

    /// Encode as IXP1: `318 + 46 n` bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(PAYLOAD_FIXED_BYTES + VAULT_FLOOR_BYTES * self.vault_floors.len());
        out.extend_from_slice(&PAYLOAD_MARKER);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.passkey.generation.to_be_bytes());
        out.extend_from_slice(&self.passkey.digest);
        out.extend_from_slice(&self.anchor.to_bytes());
        // `new` and `from_bytes` hold the count at 1024 or less.
        let count = u16::try_from(self.vault_floors.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&count.to_be_bytes());
        for floor in &self.vault_floors {
            out.extend_from_slice(&floor.vault_id);
            out.extend_from_slice(&floor.min_generation.to_be_bytes());
        }
        out
    }

    /// Parse IXP1 with §5's eleven checks in order. The vault count is
    /// checked before any entry is read, nothing is reserved until every
    /// check passed, and nothing is applied in part: any refusal refuses the
    /// whole payload.
    ///
    /// # Errors
    ///
    /// The first failing check's [`Refusal`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Refusal> {
        Self::from_checked(&check_ixp1(bytes)?)
    }

    /// The payload from bytes that passed [`check_ixp1`]. The record and
    /// every entry already passed, so the refusals below cannot happen;
    /// they keep the decode free of panics.
    fn from_checked(checked: &CheckedIxp1<'_>) -> Result<Self, Refusal> {
        let anchor = AnchorRecord::from_fixed(checked.record)?;
        let vault_floors = checked
            .entries
            .as_chunks::<VAULT_FLOOR_BYTES>()
            .0
            .iter()
            .map(|entry| {
                let (id, min) = entry
                    .split_first_chunk::<VAULT_ID_BYTES>()
                    .ok_or(Refusal::Truncated)?;
                let min: &[u8; 8] = min.try_into().map_err(|_| Refusal::Truncated)?;
                Ok(VaultFloor {
                    vault_id: *id,
                    min_generation: u64::from_be_bytes(*min),
                })
            })
            .collect::<Result<Vec<_>, Refusal>>()?;
        Ok(Self {
            nonce: *checked.nonce,
            passkey: checked.passkey,
            anchor,
            vault_floors,
        })
    }
}

/// IXP1 bytes that passed all eleven §5 checks, borrowed: the fixed fields
/// and the vault entries, nothing copied or reserved.
struct CheckedIxp1<'a> {
    /// The echoed pairing nonce.
    nonce: &'a [u8; PAIR_NONCE_BYTES],
    /// The approver's passkey floor, generation at least 1.
    passkey: PasskeyFloor,
    /// The anchor record; it passed §2.
    record: &'a [u8; ANCHOR_RECORD_BYTES],
    /// `count` 46-byte entries, each valid and strictly after the one
    /// before.
    entries: &'a [u8],
}

/// §5's eleven checks on IXP1, in order, with nothing reserved. The
/// browser-peer WASM stops here (plus §6 checks 5 to 7): the page reads the
/// fields from the plaintext it holds, so building a [`PairPayload`] with
/// its vector there only cost size (#897, D511 size caps).
/// [`PairPayload::from_bytes`] is this, then the decode.
fn check_ixp1(bytes: &[u8]) -> Result<CheckedIxp1<'_>, Refusal> {
    // 1. Magic.
    match bytes.first_chunk::<4>() {
        Some(magic) if *magic == PAYLOAD_MARKER => {}
        _ => return Err(Refusal::PayloadMagic),
    }
    // 2. The fixed part.
    if bytes.len() < PAYLOAD_FIXED_BYTES {
        return Err(Refusal::Truncated);
    }
    let mut c = Cursor(bytes.get(4..).ok_or(Refusal::Truncated)?);
    let nonce = c.take::<PAIR_NONCE_BYTES>().ok_or(Refusal::Truncated)?;
    let generation = c.u64().ok_or(Refusal::Truncated)?;
    let digest = *c.take::<PASSKEY_DIGEST_BYTES>().ok_or(Refusal::Truncated)?;
    let record = c.take::<ANCHOR_RECORD_BYTES>().ok_or(Refusal::Truncated)?;
    let count = c.take::<2>().ok_or(Refusal::Truncated)?;
    // 3. Passkey floor.
    if generation == 0 {
        return Err(Refusal::PasskeyGenerationZero);
    }
    // 4. The inner record, §2 checks 2 to 4.
    check_fixed(record)?;
    // 5. The count, before any entry is read.
    let count = usize::from(u16::from_be_bytes(*count));
    if count > MAX_VAULT_FLOORS {
        return Err(Refusal::VaultCount);
    }
    let entries = c.0;
    let mut before: Option<&[u8; VAULT_ID_BYTES]> = None;
    for _ in 0..count {
        // 6. A whole entry remains.
        let entry = c.take::<VAULT_FLOOR_BYTES>().ok_or(Refusal::Truncated)?;
        let (id, min) = entry
            .split_first_chunk::<VAULT_ID_BYTES>()
            .ok_or(Refusal::Truncated)?;
        let min: &[u8; 8] = min.try_into().map_err(|_| Refusal::Truncated)?;
        // 7. A valid ID.
        if !is_vault_id(id) {
            return Err(Refusal::VaultId);
        }
        // 8 and 9. After the previous ID.
        if let Some(before) = before {
            check_order(before, id)?;
        }
        // 10. A floor of at least 1.
        if u64::from_be_bytes(*min) == 0 {
            return Err(Refusal::MinGenerationZero);
        }
        before = Some(id);
    }
    // 11. Nothing after the last entry.
    if c.remaining() != 0 {
        return Err(Refusal::Trailing);
    }
    Ok(CheckedIxp1 {
        nonce,
        passkey: PasskeyFloor { generation, digest },
        record,
        // The loop took exactly `count` entries and nothing remains.
        entries: entries
            .get(..count * VAULT_FLOOR_BYTES)
            .ok_or(Refusal::Truncated)?,
    })
}

/// §5 checks 8 and 9: `after` neither repeats nor sorts before `before`.
fn check_order(before: &[u8; VAULT_ID_BYTES], after: &[u8; VAULT_ID_BYTES]) -> Result<(), Refusal> {
    match before.cmp(after) {
        std::cmp::Ordering::Less => Ok(()),
        std::cmp::Ordering::Equal => Err(Refusal::VaultRepeat),
        std::cmp::Ordering::Greater => Err(Refusal::VaultOrder),
    }
}

// ---------------------------------------------------------------------------
// §6 The sealed form.

/// True for 1 to 128 bytes of `A-Z a-z 0-9 _ . -`, the identifier rule the
/// Secrets wraps enforce.
fn is_aad_id(id: &str) -> bool {
    (1..=MAX_AAD_ID_BYTES).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// §6 check 1 alone: both IDs follow the identifier rule (1 to 128 bytes
/// of `A-Z a-z 0-9 _ . -`). [`pair_aad`] runs this first. The browser-peer
/// WASM exports only this check, and the page writes the AAD bytes itself
/// (#897, D511 size caps).
///
/// # Errors
///
/// [`Refusal::AadId`] when either ID breaks the rule.
pub fn check_aad_ids(user_id: &str, request_id: &str) -> Result<(), Refusal> {
    if is_aad_id(user_id) && is_aad_id(request_id) {
        Ok(())
    } else {
        Err(Refusal::AadId)
    }
}

/// The seal's AAD, which is also its HKDF info (§6):
/// `"extension-pair-floor/v1" ‖ 0x00 ‖ len ‖ user_id ‖ len ‖ request_id`.
///
/// # Errors
///
/// [`Refusal::AadId`] when either ID breaks the identifier rule.
pub fn pair_aad(user_id: &str, request_id: &str) -> Result<Vec<u8>, Refusal> {
    check_aad_ids(user_id, request_id)?;
    let mut aad =
        Vec::with_capacity(labels::PAIR_FLOOR.len() + 3 + user_id.len() + request_id.len());
    aad.extend_from_slice(labels::PAIR_FLOOR.as_bytes());
    aad.push(0);
    for id in [user_id, request_id] {
        // `is_aad_id` held each to 128 bytes.
        aad.push(u8::try_from(id.len()).map_err(|_| Refusal::AadId)?);
        aad.extend_from_slice(id.as_bytes());
    }
    Ok(aad)
}

/// The AES-256-GCM cipher under the per-seal key: HKDF-SHA256(salt,
/// ikm = `AccountDek`, info = `aad`), 32 bytes. This is `wrap_vault_key`'s
/// construction (a fresh salt per wrap) with this contract's AAD as the info.
/// The derived key is wiped as soon as the cipher holds it.
///
/// `None` only if HKDF or the cipher refused a 32-byte key, which they never
/// do; the callers still fail closed on it.
fn seal_cipher(
    account_dek: &[u8; ACCOUNT_DEK_BYTES],
    salt: &[u8; SEAL_SALT_BYTES],
    aad: &[u8],
) -> Option<Aes256Gcm> {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(salt.as_slice()), account_dek.as_slice())
        .expand(aad, &mut key[..])
        .ok()?;
    Aes256Gcm::new_from_slice(&key[..]).ok()
}

/// Seal `payload` for the extension's pairing request `request_id` of
/// account `user_id`, with a fresh salt and nonce from the operating system.
///
/// # Errors
///
/// [`SealError::Refused`] with [`Refusal::AadId`] for a bad ID,
/// [`SealError::Random`] when the random source fails.
pub fn seal_pair_payload(
    account_dek: &[u8; ACCOUNT_DEK_BYTES],
    user_id: &str,
    request_id: &str,
    payload: &PairPayload,
) -> Result<Vec<u8>, SealError> {
    let mut salt = [0; SEAL_SALT_BYTES];
    let mut nonce = [0; SEAL_NONCE_BYTES];
    getrandom::fill(&mut salt).map_err(|_| SealError::Random)?;
    getrandom::fill(&mut nonce).map_err(|_| SealError::Random)?;
    seal_with(account_dek, user_id, request_id, payload, &salt, &nonce)
}

/// Seal with a given salt and nonce. Only [`seal_pair_payload`] and the
/// vector tests call this: a reused salt and nonce would repeat the key
/// stream.
pub(crate) fn seal_with(
    account_dek: &[u8; ACCOUNT_DEK_BYTES],
    user_id: &str,
    request_id: &str,
    payload: &PairPayload,
    salt: &[u8; SEAL_SALT_BYTES],
    nonce: &[u8; SEAL_NONCE_BYTES],
) -> Result<Vec<u8>, SealError> {
    let aad = pair_aad(user_id, request_id)?;
    let plaintext = Zeroizing::new(payload.to_bytes());
    let body = seal_cipher(account_dek, salt, &aad)
        .ok_or(SealError::Cipher)?
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| SealError::Cipher)?;
    let mut sealed = Vec::with_capacity(SEAL_SALT_BYTES + SEAL_NONCE_BYTES + body.len());
    sealed.extend_from_slice(salt);
    sealed.extend_from_slice(nonce);
    sealed.extend_from_slice(&body);
    Ok(sealed)
}

/// What the extension holds when a sealed payload arrives (§6 checks 5 to
/// 7): its own pending nonce for this request, the served manifest's
/// digest, and its stored passkey floor, if any.
#[derive(Debug, Clone, Copy)]
pub struct PairExpect<'a> {
    /// The nonce the extension drew for this pairing request.
    pub nonce: &'a [u8; PAIR_NONCE_BYTES],
    /// SHA-256 of the passkey manifest the server serves now.
    pub passkey_digest: &'a [u8; PASSKEY_DIGEST_BYTES],
    /// The passkey floor already stored, or `None` on a first pairing.
    pub stored_floor: Option<PasskeyFloor>,
}

/// Open a sealed payload with §6's seven checks in order: the IDs before any
/// crypto, the length before any buffer or AES-GCM work, the seal, §5, then
/// the nonce, the manifest digest and the passkey floor merge.
///
/// On success the caller commits the payload's floors, its anchor and the
/// merged passkey floor in one transaction, before any vault envelope is
/// read (§5 binding rules). On any refusal nothing applies.
///
/// # Errors
///
/// The first failing check's [`Refusal`]. [`Refusal::SealOpen`] never says
/// which input was wrong.
pub fn open_pair_payload(
    account_dek: &[u8; ACCOUNT_DEK_BYTES],
    user_id: &str,
    request_id: &str,
    sealed: &[u8],
    expect: &PairExpect<'_>,
) -> Result<(PairPayload, FloorMerge), Refusal> {
    // 1. IDs.
    let aad = pair_aad(user_id, request_id)?;
    // 2. Length.
    check_sealed_length(sealed.len())?;
    // 3. The seal. The length check above leaves at least 378 bytes.
    let mut c = Cursor(sealed);
    let salt = c.take::<SEAL_SALT_BYTES>().ok_or(Refusal::SealedLength)?;
    let nonce = c.take::<SEAL_NONCE_BYTES>().ok_or(Refusal::SealedLength)?;
    let plaintext = Zeroizing::new(
        seal_cipher(account_dek, salt, &aad)
            .ok_or(Refusal::SealOpen)?
            .decrypt(
                &Nonce::from(*nonce),
                Payload {
                    msg: c.0,
                    aad: &aad,
                },
            )
            .map_err(|_| Refusal::SealOpen)?,
    );
    // 4 to 7.
    check_pair_plaintext(&plaintext, expect)
}

/// §6 check 2 alone: `len` is a possible sealed length, 378 to 47,482
/// bytes. A caller that opens the seal itself (the extension, with the
/// platform's AES-GCM) runs this and [`pair_aad`] before any crypto.
///
/// # Errors
///
/// [`Refusal::SealedLength`] outside the bounds.
pub fn check_sealed_length(len: usize) -> Result<(), Refusal> {
    if (MIN_SEALED_BYTES..=MAX_SEALED_BYTES).contains(&len) {
        Ok(())
    } else {
        Err(Refusal::SealedLength)
    }
}

/// §6 checks 4 to 7 on the plaintext of a seal that already opened: §5,
/// then the extension's own nonce, the served manifest digest and the
/// passkey floor merge. [`open_pair_payload`] ends with this. A caller
/// that opens with the platform's AES-GCM runs [`pair_aad`] and
/// [`check_sealed_length`] first, opens, maps any failure to
/// [`Refusal::SealOpen`], and then runs this. The order and reasons are
/// still this module's.
///
/// # Errors
///
/// The first failing check's [`Refusal`].
pub fn check_pair_plaintext(
    plaintext: &[u8],
    expect: &PairExpect<'_>,
) -> Result<(PairPayload, FloorMerge), Refusal> {
    let (checked, merge) = check_plaintext_fields(plaintext, expect)?;
    Ok((PairPayload::from_checked(&checked)?, merge))
}

/// [`check_pair_plaintext`]'s checks, in its order and with its refusals,
/// returning only the floor merge. For the browser-peer WASM, where the
/// page reads the fields from the plaintext it holds (#897, D511 size caps).
///
/// # Errors
///
/// The first failing check's [`Refusal`].
pub fn check_pair_plaintext_merge(
    plaintext: &[u8],
    expect: &PairExpect<'_>,
) -> Result<FloorMerge, Refusal> {
    check_plaintext_fields(plaintext, expect).map(|(_, merge)| merge)
}

/// §6 checks 4 to 7 on borrowed bytes: §5 with nothing reserved, then the
/// extension's own nonce, the served manifest digest and the floor merge.
fn check_plaintext_fields<'a>(
    plaintext: &'a [u8],
    expect: &PairExpect<'_>,
) -> Result<(CheckedIxp1<'a>, FloorMerge), Refusal> {
    // 4. §5.
    let checked = check_ixp1(plaintext)?;
    // 5. The extension's own nonce.
    if !bool::from(checked.nonce[..].ct_eq(&expect.nonce[..])) {
        return Err(Refusal::NonceMismatch);
    }
    // 6. The served manifest.
    if checked.passkey.digest != *expect.passkey_digest {
        return Err(Refusal::PasskeyDigestMismatch);
    }
    // 7. The stored passkey floor.
    let merge = merge_passkey_floor(expect.stored_floor, checked.passkey)?;
    Ok((checked, merge))
}

// ---------------------------------------------------------------------------
// §8 The passkey floor merge.

/// Which passkey floor the extension keeps after a payload (§8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloorMerge {
    /// Store the received floor: there was none, or it is higher.
    TakeReceived,
    /// Keep the stored floor: the received one is lower, or the same.
    KeepStored,
}

/// Merge a received passkey floor into the stored one (§8). A floor never
/// goes down.
///
/// # Errors
///
/// [`Refusal::PasskeyFloorConflict`] for the same generation with another
/// digest. The stored floor stays and the whole payload is refused: two
/// writers sealed one generation with different lists, and which is stale or
/// forged cannot be told (§11 default).
pub fn merge_passkey_floor(
    stored: Option<PasskeyFloor>,
    received: PasskeyFloor,
) -> Result<FloorMerge, Refusal> {
    let Some(stored) = stored else {
        return Ok(FloorMerge::TakeReceived);
    };
    match received.generation.cmp(&stored.generation) {
        std::cmp::Ordering::Greater => Ok(FloorMerge::TakeReceived),
        std::cmp::Ordering::Less => Ok(FloorMerge::KeepStored),
        std::cmp::Ordering::Equal if received.digest == stored.digest => Ok(FloorMerge::KeepStored),
        std::cmp::Ordering::Equal => Err(Refusal::PasskeyFloorConflict),
    }
}

/// The first-anchor codec against the contract vectors, byte for byte, and
/// a seeded round-trip property.
#[cfg(test)]
mod tests;
