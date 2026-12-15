//! The join link: how a host joins a roster with nothing for a person to
//! compare (contract `contracts/join-link.md`, D498, #801).
//!
//! A host that runs `up` draws a one-time 256-bit secret `s` and shows a
//! link that carries it in the URL fragment:
//!
//! ```text
//! <origin>/#join=<user_code>&k=<b64u(s)>
//! ```
//!
//! The approving device reads `s` from the link. The server, which carries
//! everything else, never sees it. Each side then proves itself with an
//! HMAC keyed by `s`:
//!
//! - [`tag_machine`]: the host vouches for its offer (§6);
//! - [`tag_approver`]: the approver vouches for its pin, genesis digest,
//!   origin and the exact proposal it signed;
//! - [`tag_anchor`]: the approver vouches for its pin alone, when the host's
//!   record is already live ("anchor only").
//!
//! This module is the one implementation every side uses: the host CLI, the
//! server, the browser approver (through `infraternal-browser-peer`) and the
//! native approvers. It holds no I/O and no clock.
//!
//! # Pieces
//!
//! - [`JoinSecret`]: `s`, wiped on drop, never printed.
//! - [`canonical_origin`], [`origin_digest`], [`format_link`],
//!   [`parse_link`]: the link (§3).
//! - [`HostOffer`]: the offer's encoding and its strict parser (§5).
//!   [`HostOffer::open`] runs the approver's checks in the contract's order.
//! - [`which_operation`]: what the approver may sign for an offer (§7).
//! - [`Proposal`], [`check_proposal`], [`propose_join`],
//!   [`propose_join_as_person`]: the proposal wire form (§7).
//!
//! # Example: the approver
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use infraternal_roster::join_link::{self, JoinOperation};
//! # let (link, origin, offer_bytes, key_bytes, tag, state): (&str, &str, Vec<u8>, Vec<u8>, Vec<u8>, infraternal_roster::RosterState) = unimplemented!();
//! let parsed = join_link::parse_link(link, &[origin])?;
//! let offer = join_link::HostOffer::open(&parsed.secret, &offer_bytes, &key_bytes, &tag)?;
//! match join_link::which_operation(&state, &offer) {
//!     JoinOperation::Add => { /* build AddMachine from offer.record(..) */ }
//!     JoinOperation::Replace => { /* build ReplaceMachineKey from offer.replacement() */ }
//!     JoinOperation::AnchorOnly => { /* send tag_anchor only */ }
//!     JoinOperation::Refuse(why) => { /* show why, no Approve control */ let _ = why; }
//! }
//! # Ok(()) }
//! ```

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::admin::AdminSigner;
use crate::codec::{Reader, Writer};
use crate::error::{DecodeError, RosterError};
use crate::ids::{AccountId, Digest, InstallationId, TagId};
use crate::object::{
    Approver, Delta, Header, MachineKeyReplacement, ObjectType, Operation, Pin, RawSignature,
};
use crate::person::PersonSigner;
use crate::record::{COMPOSITE_KEY_BYTES, CompositeKey, InstallMode, MachineKind, MachineRecord};
use crate::state::RosterState;

/// The labels this contract hashes under (§6, §11). Each is followed by one
/// 0x00 byte when it is used, so no label is a prefix of another.
pub mod labels {
    /// The host's tag over its offer.
    pub const MACHINE: &str = "infraternal/join-link/machine/v1";
    /// The approver's tag over its pin, genesis digest, proposal and origin.
    pub const APPROVER: &str = "infraternal/join-link/approver/v1";
    /// The approver's anchor-only tag (no proposal).
    pub const ANCHOR: &str = "infraternal/join-link/anchor/v1";
    /// The origin digest, shared with setup keys (`ifk_` v1).
    pub const ORIGIN: &str = "infraternal/setup-key/origin/v1";
}

/// Size of the secret `s` in bytes.
pub const SECRET_BYTES: usize = 32;
/// Size of every tag in bytes. A tag of any other length is refused.
pub const TAG_BYTES: usize = 32;
/// The four-byte marker that starts a version 1 host offer.
pub const OFFER_MARKER: [u8; 4] = *b"IJO1";
/// The longest host name an offer may carry, in bytes.
pub const MAX_NAME_BYTES: usize = 128;
/// Length of the server's user code in the link. It equals the sign-in
/// crate's `USER_CODE_LENGTH`; that crate's tests check the two agree.
pub const USER_CODE_BYTES: usize = 16;
/// Length of `b64u(s)` in the link: 32 bytes as unpadded base64url.
pub const SECRET_TEXT_BYTES: usize = 43;
/// The longest valid offer: marker, installation ID, key hash, a present
/// `WireGuard` key, kind, mode, a present uid and the longest name.
pub const MAX_OFFER_BYTES: usize = 4 + 16 + 32 + 33 + 1 + 1 + 5 + 1 + MAX_NAME_BYTES;

/// The one-time join secret `s` (§2).
///
/// It lives only in memory and is wiped when dropped. It has no `Debug`
/// output beyond its type name, and no way to turn it back into text except
/// [`format_link`], whose result is wiped too.
pub struct JoinSecret(Zeroizing<[u8; SECRET_BYTES]>);

impl JoinSecret {
    /// Draw a fresh secret from the operating system's random source. Call
    /// this once per start request; a retried `up` draws a new one.
    ///
    /// # Errors
    ///
    /// Fails only when the OS random source fails.
    pub fn random() -> Result<Self, getrandom::Error> {
        let mut bytes = Zeroizing::new([0; SECRET_BYTES]);
        getrandom::fill(&mut bytes[..])?;
        Ok(Self(bytes))
    }

    /// Take a secret from exactly 32 bytes, for example the ones the web
    /// page parsed out of the link. The caller wipes its own copy.
    ///
    /// All-zero bytes are refused. A real secret is drawn by [`Self::random`]
    /// and is never all zero (2⁻²⁵⁶). All zeros is exactly what a page holds
    /// after it wiped its copy, and it is known to everyone, so a hostile
    /// server could compute every tag under it. Refusing it keeps a wiped
    /// secret from ever being used as a real one.
    ///
    /// # Errors
    ///
    /// [`TagError::WrongLength`] when `bytes` is not 32 bytes long, and
    /// [`TagError::Wiped`] when all 32 are zero.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TagError> {
        let mut out = Zeroizing::new([0; SECRET_BYTES]);
        if bytes.len() != SECRET_BYTES {
            return Err(TagError::WrongLength);
        }
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(TagError::Wiped);
        }
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// The raw secret, for the HMAC key. Never log or store it.
    #[must_use]
    pub fn expose(&self) -> &[u8; SECRET_BYTES] {
        &self.0
    }
}

/// Opaque in debug output, so a stray `{:?}` never prints the secret.
impl std::fmt::Debug for JoinSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JoinSecret(..)")
    }
}

/// Why a tag did not check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TagError {
    /// The tag (or the secret) is not exactly 32 bytes long.
    #[error("join tag is not 32 bytes")]
    WrongLength,
    /// The tag does not match. Its inputs differ from what this side holds,
    /// or the server swapped something.
    #[error("join tag does not match")]
    Mismatch,
    /// The secret is all zero: a wiped copy, never a drawn secret.
    #[error("join secret is wiped")]
    Wiped,
}

/// Why an offer was refused (§5). The approver shows no Approve control for
/// any of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OfferError {
    /// `tag_machine` did not check over the raw offer bytes.
    #[error(transparent)]
    Tag(#[from] TagError),
    /// The offer bytes break a field rule; the text names the rule.
    #[error("join offer refused: {0}")]
    Invalid(&'static str),
    /// The offer bytes end early or continue after the name.
    #[error("join offer refused: {0}")]
    Decode(#[from] DecodeError),
    /// The full identity key is not 1,984 bytes, its SHA-256 differs from
    /// the offer's, or it does not parse as a composite key.
    #[error("join offer identity key refused: {0}")]
    IdentityKey(&'static str),
}

/// Why a link or origin was refused (§3). The page says the link is
/// incomplete and shows no Approve control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    /// The origin is not an `https` origin with a host and nothing else.
    #[error("not a server origin: {0}")]
    Origin(&'static str),
    /// The link does not have the exact shape of §3.
    #[error("join link refused: {0}")]
    Shape(&'static str),
}

/// HMAC-SHA-256 under `s` over `label ‖ 0x00 ‖ parts`. The first-anchor
/// `tag_browser` ([`crate::anchor_record`]) uses it too, under its own label.
pub(crate) fn hmac(secret: &JoinSecret, label: &str, parts: &[&[u8]]) -> [u8; TAG_BYTES] {
    // HMAC takes keys of any length; a 32-byte key never fails.
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.expose()) else {
        unreachable!("HMAC accepts a 32-byte key")
    };
    mac.update(label.as_bytes());
    mac.update(&[0]);
    for part in parts {
        mac.update(part);
    }
    let mut tag = [0; TAG_BYTES];
    tag.copy_from_slice(&mac.finalize().into_bytes());
    tag
}

/// Compare a received tag with the expected one in constant time. A tag of
/// any length other than 32 bytes is refused before the comparison.
pub(crate) fn check(expected: &[u8; TAG_BYTES], received: &[u8]) -> Result<(), TagError> {
    if received.len() != TAG_BYTES {
        return Err(TagError::WrongLength);
    }
    if bool::from(expected.ct_eq(received)) {
        Ok(())
    } else {
        Err(TagError::Mismatch)
    }
}

/// `SHA-256(offer)`: the offer digest every tag covers. The offer is hashed
/// whole, as raw bytes, before anything parses it.
#[must_use]
pub fn offer_digest(offer: &[u8]) -> [u8; 32] {
    Sha256::digest(offer).into()
}

/// `tag_machine` (§6): the host's tag over its offer digest.
#[must_use]
pub fn tag_machine(secret: &JoinSecret, offer_digest: &[u8; 32]) -> [u8; TAG_BYTES] {
    hmac(secret, labels::MACHINE, &[offer_digest])
}

/// Check a received `tag_machine` in constant time.
///
/// # Errors
///
/// [`TagError::WrongLength`] or [`TagError::Mismatch`].
pub fn check_tag_machine(
    secret: &JoinSecret,
    offer_digest: &[u8; 32],
    tag: &[u8],
) -> Result<(), TagError> {
    check(&tag_machine(secret, offer_digest), tag)
}

/// `tag_approver` (§6): the approver's tag over the offer digest, its pin
/// (whose head is the proposal's parent), the genesis digest it verified,
/// the proposal's generation ID and the origin digest.
#[must_use]
pub fn tag_approver(
    secret: &JoinSecret,
    offer_digest: &[u8; 32],
    pin: &Pin,
    genesis: &Digest,
    proposal_id: &Digest,
    origin_digest: &[u8; 32],
) -> [u8; TAG_BYTES] {
    hmac(
        secret,
        labels::APPROVER,
        &[
            offer_digest,
            &pin.to_bytes(),
            &genesis.0,
            &proposal_id.0,
            origin_digest,
        ],
    )
}

/// Check a received `tag_approver` in constant time. The host recomputes
/// `proposal_id` from the proposal bytes ([`Proposal::id`]); it never takes
/// it from the server.
///
/// # Errors
///
/// [`TagError::WrongLength`] or [`TagError::Mismatch`].
pub fn check_tag_approver(
    secret: &JoinSecret,
    offer_digest: &[u8; 32],
    pin: &Pin,
    genesis: &Digest,
    proposal_id: &Digest,
    origin_digest: &[u8; 32],
    tag: &[u8],
) -> Result<(), TagError> {
    check(
        &tag_approver(
            secret,
            offer_digest,
            pin,
            genesis,
            proposal_id,
            origin_digest,
        ),
        tag,
    )
}

/// `tag_anchor` (§6): the approver's anchor-only tag over the offer digest,
/// its current pin, the genesis digest it verified and the origin digest.
#[must_use]
pub fn tag_anchor(
    secret: &JoinSecret,
    offer_digest: &[u8; 32],
    pin: &Pin,
    genesis: &Digest,
    origin_digest: &[u8; 32],
) -> [u8; TAG_BYTES] {
    hmac(
        secret,
        labels::ANCHOR,
        &[offer_digest, &pin.to_bytes(), &genesis.0, origin_digest],
    )
}

/// Check a received `tag_anchor` in constant time.
///
/// # Errors
///
/// [`TagError::WrongLength`] or [`TagError::Mismatch`].
pub fn check_tag_anchor(
    secret: &JoinSecret,
    offer_digest: &[u8; 32],
    pin: &Pin,
    genesis: &Digest,
    origin_digest: &[u8; 32],
    tag: &[u8],
) -> Result<(), TagError> {
    check(
        &tag_anchor(secret, offer_digest, pin, genesis, origin_digest),
        tag,
    )
}

/// `origin_digest` (§6): SHA-256 over the origin label and the canonical
/// origin. Setup keys (`ifk_` v1) and the join link share this one copy.
///
/// Pass a canonical origin ([`canonical_origin`]); the digest covers the
/// exact bytes, so `https://a.example:443` and `https://a.example` differ.
#[must_use]
pub fn origin_digest(origin: &str) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(labels::ORIGIN.as_bytes());
    digest.update([0]);
    digest.update(origin.as_bytes());
    digest.finalize().into()
}

/// The canonical form of a server origin (§3): `https` in lower case, the
/// host in lower case as an IDNA A-label with no trailing dot, the port
/// left out when it is 443, and no trailing slash.
///
/// The host passes its configured server origin through this before it
/// formats a link or computes [`origin_digest`].
///
/// # Errors
///
/// [`LinkError::Origin`] for anything but a bare `https` origin: another
/// scheme, user info, a path, a query, a fragment, or no host.
pub fn canonical_origin(input: &str) -> Result<String, LinkError> {
    let url = url::Url::parse(input).map_err(|_| LinkError::Origin("does not parse"))?;
    if url.scheme() != "https" {
        return Err(LinkError::Origin("scheme is not https"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(LinkError::Origin("carries user info"));
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(LinkError::Origin("carries a path, query or fragment"));
    }
    let host = match url.host() {
        Some(url::Host::Domain(domain)) => {
            let domain = domain.strip_suffix('.').unwrap_or(domain);
            if domain.is_empty() || domain.ends_with('.') {
                return Err(LinkError::Origin("empty host"));
            }
            domain.to_owned()
        }
        Some(url::Host::Ipv4(address)) => address.to_string(),
        Some(url::Host::Ipv6(address)) => format!("[{address}]"),
        None => return Err(LinkError::Origin("no host")),
    };
    // The url crate already drops the default port 443.
    Ok(match url.port() {
        Some(port) => format!("https://{host}:{port}"),
        None => format!("https://{host}"),
    })
}

/// True when `origin` is already in the canonical form [`canonical_origin`] gives, judged by its
/// shape alone: `https://`, a lower-case ASCII host of letters, digits, `-` and `.` (an IDNA
/// A-label, no trailing or doubled dot) or a bracketed IPv6 literal, and an optional port that
/// is not 443, with no path. An IPv6 literal is not checked for its shortest form.
///
/// The web approver uses this on its own `location.origin`, which the browser has already
/// canonicalised. It needs no URL or IDNA tables, which keeps them out of the browser build.
/// The host still uses [`canonical_origin`].
#[must_use]
pub fn is_canonical_origin(origin: &str) -> bool {
    // Byte-level ASCII checks only, no `str` pattern search or integer
    // parsing: in the browser-peer WASM those pull in core's substring
    // searcher and `u16::from_str` for one origin check (#897, D511).
    let Some(rest) = origin.as_bytes().strip_prefix(b"https://") else {
        return false;
    };
    let (host, port) = match rest.iter().rposition(|&b| b == b':') {
        Some(at) if rest.last() != Some(&b']') => (&rest[..at], Some(&rest[at + 1..])),
        _ => (rest, None),
    };
    let host_ok = match host {
        [b'[', inner @ .., b']'] => {
            !inner.is_empty()
                && inner.iter().all(|&b| {
                    b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b':' || b == b'.'
                })
        }
        _ => {
            !host.is_empty()
                && host.first() != Some(&b'.')
                && host.last() != Some(&b'.')
                && !host.windows(2).any(|pair| pair == b"..")
                && host.iter().all(|&b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'
                })
        }
    };
    let port_ok = port.is_none_or(is_port_text);
    host_ok && port_ok
}

/// A port as the canonical origin writes it: 1 to 5 ASCII digits with no
/// leading zero, at most 65535, and not 443 (the default the canonical form
/// drops). Five digits without a leading zero is at least 10000, so the sum
/// below never overflows a `u32`.
fn is_port_text(port: &[u8]) -> bool {
    if port.is_empty()
        || port.len() > 5
        || port.first() == Some(&b'0')
        || !port.iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let value = port
        .iter()
        .fold(0_u32, |value, &digit| value * 10 + u32::from(digit - b'0'));
    u16::try_from(value).is_ok() && value != 443
}

/// A link the approver accepted: the server's user code and the secret.
#[derive(Debug)]
pub struct ParsedLink {
    /// The 16-character base64url user code, as the server issued it.
    pub user_code: String,
    /// The join secret.
    pub secret: JoinSecret,
}

/// Format the join link (§3) for `origin` (already canonical), the start
/// reply's user code and the secret. The returned text is wiped on drop.
///
/// # Errors
///
/// [`LinkError::Shape`] when the user code is not 16 base64url characters,
/// or [`LinkError::Origin`] when `origin` is not canonical.
pub fn format_link(
    origin: &str,
    user_code: &str,
    secret: &JoinSecret,
) -> Result<Zeroizing<String>, LinkError> {
    if canonical_origin(origin)? != origin {
        return Err(LinkError::Origin("not in canonical form"));
    }
    if !is_user_code(user_code) {
        return Err(LinkError::Shape("user code"));
    }
    let mut link = Zeroizing::new(String::with_capacity(
        origin.len() + 10 + USER_CODE_BYTES + SECRET_TEXT_BYTES,
    ));
    link.push_str(origin);
    link.push_str("/#join=");
    link.push_str(user_code);
    link.push_str("&k=");
    URL_SAFE_NO_PAD.encode_string(&secret.expose()[..], &mut link);
    Ok(link)
}

/// Parse a join link of exactly the shape of §3, from one of the origins
/// this approver accepts: its own origin (web), or its configured servers
/// (native). `origins` must be canonical; they are compared byte for byte.
///
/// # Errors
///
/// [`LinkError::Shape`] for any other link: another origin or scheme, a
/// path or query, a fragment with other parts, another order or case,
/// percent-encoding, whitespace, a user code that is not 16 base64url
/// characters, or a key that is not the canonical 43-character encoding of
/// 32 bytes.
pub fn parse_link(link: &str, origins: &[&str]) -> Result<ParsedLink, LinkError> {
    // The origin is matched together with "/#join=", so an origin that is a
    // text prefix of another (`https://a.example` before
    // `https://a.example:8443` or `https://a.example.org`) never hides the
    // one the link is really from.
    let rest = origins
        .iter()
        .find_map(|origin| link.strip_prefix(origin)?.strip_prefix("/#join="))
        .ok_or_else(|| {
            if origins.iter().any(|origin| {
                link.strip_prefix(origin)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            }) {
                LinkError::Shape("path or fragment")
            } else {
                LinkError::Shape("not from this server")
            }
        })?;
    let (user_code, rest) = rest
        .split_at_checked(USER_CODE_BYTES)
        .ok_or(LinkError::Shape("user code"))?;
    if !is_user_code(user_code) {
        return Err(LinkError::Shape("user code"));
    }
    let key = rest
        .strip_prefix("&k=")
        .ok_or(LinkError::Shape("fragment"))?;
    let secret = decode_secret_text(key).map_err(LinkError::Shape)?;
    Ok(ParsedLink {
        user_code: user_code.to_owned(),
        secret,
    })
}

/// Decode the link's `b64u(s)`: exactly 43 unpadded base64url characters
/// that decode to 32 bytes. The first-anchor link shares this rule.
///
/// The decoder refuses non-alphabet bytes and non-zero spare bits, so only
/// the one canonical text of each secret passes. A secret that is all zero
/// is a wiped copy, never a drawn one, and is refused too. The error names
/// the rule that failed, for [`LinkError::Shape`].
pub(crate) fn decode_secret_text(key: &str) -> Result<JoinSecret, &'static str> {
    if key.len() != SECRET_TEXT_BYTES {
        return Err("key length");
    }
    let mut bytes = Zeroizing::new([0; SECRET_BYTES + 3]);
    let len = URL_SAFE_NO_PAD
        .decode_slice(key, &mut bytes[..])
        .map_err(|_| "key encoding")?;
    if len != SECRET_BYTES {
        return Err("key length");
    }
    JoinSecret::from_bytes(&bytes[..SECRET_BYTES]).map_err(|error| {
        if error == TagError::Wiped {
            "key is all zero"
        } else {
            "key length"
        }
    })
}

/// True for exactly 16 base64url characters. The first-anchor link's code
/// has the same rule.
pub(crate) fn is_user_code(code: &str) -> bool {
    code.len() == USER_CODE_BYTES
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// True for 1 to 128 bytes of `A–Z`, `a–z`, `0–9`, `.`, `_` and `-` (§5),
/// the server's host name rule.
fn is_host_name(name: &[u8]) -> bool {
    (1..=MAX_NAME_BYTES).contains(&name.len())
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A host's join offer (§5): what the host itself knows about its record,
/// plus the name shown on the approval screen.
///
/// The host builds one with [`HostOffer::new`] and sends
/// [`HostOffer::to_bytes`]; the approver opens the raw bytes it gets back
/// from the server with [`HostOffer::open`]. Two records agree "on every
/// offer field" exactly when [`HostOffer::matches_record`] is true.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostOffer {
    /// The host's durable installation ID.
    pub installation_id: InstallationId,
    /// The full composite identity key. The offer bytes carry only its
    /// SHA-256; the key itself travels beside them.
    pub identity_key: CompositeKey,
    /// The host's `WireGuard` key, when it is in the mesh. Never all zeros.
    pub wireguard_key: Option<[u8; 32]>,
    /// System or user install.
    pub mode: InstallMode,
    /// The uid of a user install (never 0); absent for a system install.
    pub execution_uid: Option<u32>,
    /// The host's name for the approval screen. Not an offer field: it is
    /// in no roster record.
    pub name: String,
}

impl HostOffer {
    /// Build a host's offer and check every field rule, so a host never
    /// sends an offer an approver would refuse.
    ///
    /// # Errors
    ///
    /// [`OfferError::Invalid`] for a field rule of §5.
    pub fn new(
        installation_id: InstallationId,
        identity_key: CompositeKey,
        wireguard_key: Option<[u8; 32]>,
        mode: InstallMode,
        execution_uid: Option<u32>,
        name: String,
    ) -> Result<Self, OfferError> {
        let offer = Self {
            installation_id,
            identity_key,
            wireguard_key,
            mode,
            execution_uid,
            name,
        };
        offer.check_fields()?;
        Ok(offer)
    }

    /// The field rules of §5 that the byte layout alone does not enforce.
    fn check_fields(&self) -> Result<(), OfferError> {
        if self.wireguard_key == Some([0; 32]) {
            return Err(OfferError::Invalid("all-zero WireGuard key"));
        }
        match (self.mode, self.execution_uid) {
            (InstallMode::System, None) | (InstallMode::User, Some(1..)) => {}
            (InstallMode::System, Some(_)) => {
                return Err(OfferError::Invalid("a system install carries no uid"));
            }
            (InstallMode::User, _) => {
                return Err(OfferError::Invalid(
                    "a user install carries a uid other than 0",
                ));
            }
        }
        if !is_host_name(self.name.as_bytes()) {
            return Err(OfferError::Invalid("host name"));
        }
        Ok(())
    }

    /// The exact offer bytes the host sends (§5).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(MAX_OFFER_BYTES);
        w.raw(&OFFER_MARKER);
        w.raw(&self.installation_id.0);
        w.raw(&self.identity_key.sha256());
        w.option(self.wireguard_key.as_ref(), |w, k| w.raw(k));
        w.u8(MachineKind::Host as u8);
        w.u8(self.mode as u8);
        w.option(self.execution_uid.as_ref(), |w, uid| w.u32(*uid));
        // check_fields keeps the name at 1..=128 bytes.
        w.u8(u8::try_from(self.name.len()).unwrap_or(u8::MAX));
        w.raw(self.name.as_bytes());
        w.into_bytes()
    }

    /// `SHA-256` of [`HostOffer::to_bytes`].
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        offer_digest(&self.to_bytes())
    }

    /// The approver's checks on what the server returned, in the order of
    /// §7 step 2: hash the raw offer, check `tag_machine`, parse the offer
    /// strictly (§5), check the full identity key against the offer's hash,
    /// and only then parse that key.
    ///
    /// Until this returns `Ok`, the page shows nothing from the offer.
    ///
    /// # Errors
    ///
    /// [`OfferError::Tag`] when `tag_machine` fails, and the other
    /// [`OfferError`] cases for an offer that breaks §5.
    pub fn open(
        secret: &JoinSecret,
        offer: &[u8],
        identity_key: &[u8],
        tag: &[u8],
    ) -> Result<Self, OfferError> {
        if offer.len() > MAX_OFFER_BYTES {
            return Err(OfferError::Invalid("offer too long"));
        }
        check_tag_machine(secret, &offer_digest(offer), tag)?;
        let (fields, key_hash) = Self::parse(offer)?;
        if identity_key.len() != COMPOSITE_KEY_BYTES {
            return Err(OfferError::IdentityKey("not 1,984 bytes"));
        }
        let mut key = Box::new([0; COMPOSITE_KEY_BYTES]);
        key.copy_from_slice(identity_key);
        let key = CompositeKey(key);
        if !bool::from(key.sha256().ct_eq(&key_hash)) {
            return Err(OfferError::IdentityKey("hash differs from the offer"));
        }
        key.parse()
            .map_err(|_| OfferError::IdentityKey("not a composite key"))?;
        Ok(Self {
            identity_key: key,
            ..fields
        })
    }

    /// Parse raw offer bytes strictly, front to back (§5), without the tag
    /// or the full key. Returns the fields (with a placeholder all-zero
    /// identity key) and the identity key's SHA-256 from the offer.
    ///
    /// Exposed for the server, which may parse a copy for its own pages.
    /// An approver uses [`HostOffer::open`] instead.
    ///
    /// # Errors
    ///
    /// [`OfferError::Invalid`] or [`OfferError::Decode`].
    pub fn parse(offer: &[u8]) -> Result<(Self, [u8; 32]), OfferError> {
        if offer.len() > MAX_OFFER_BYTES {
            return Err(OfferError::Invalid("offer too long"));
        }
        let mut r = Reader::new(offer);
        if r.array::<4>()? != OFFER_MARKER {
            return Err(OfferError::Invalid("marker"));
        }
        let installation_id = InstallationId(r.array()?);
        let key_hash = r.array::<32>()?;
        let wireguard_key = r.option(Reader::array::<32>)?;
        if r.u8()? != MachineKind::Host as u8 {
            return Err(OfferError::Invalid("kind is not host"));
        }
        let mode = match r.u8()? {
            1 => InstallMode::System,
            2 => InstallMode::User,
            _ => return Err(OfferError::Invalid("install mode")),
        };
        let execution_uid = r.option(Reader::u32)?;
        let name_len = usize::from(r.u8()?);
        let name = r.take(name_len)?;
        r.finish()?;
        if !is_host_name(name) {
            return Err(OfferError::Invalid("host name"));
        }
        let fields = Self {
            installation_id,
            identity_key: CompositeKey(Box::new([0; COMPOSITE_KEY_BYTES])),
            wireguard_key,
            mode,
            execution_uid,
            // is_host_name allows only ASCII.
            name: String::from_utf8_lossy(name).into_owned(),
        };
        fields.check_fields()?;
        Ok((fields, key_hash))
    }

    /// True when `record` equals this offer on every offer field (§5):
    /// installation ID, identity key, `WireGuard` key, kind, mode and uid.
    #[must_use]
    pub fn matches_record(&self, record: &MachineRecord) -> bool {
        record.installation_id == self.installation_id
            && record.identity_key == self.identity_key
            && record.wireguard_key == self.wireguard_key
            && record.kind == MachineKind::Host
            && record.mode == self.mode
            && record.execution_uid == self.execution_uid
    }

    /// True when `state` holds a live record equal to this offer on every
    /// offer field. The host checks this after it admits an anchor-only
    /// checkpoint, and after each committed change it accepts (§7 step 6).
    #[must_use]
    pub fn is_live_in(&self, state: &RosterState) -> bool {
        state
            .machine(&self.installation_id)
            .is_some_and(|record| self.matches_record(record))
    }

    /// The record an `AddMachine` admits: the offer fields exactly, plus the
    /// owner, mesh addresses and tags the approver chooses.
    #[must_use]
    pub fn record(
        &self,
        owner: AccountId,
        mesh_v4: Option<[u8; 4]>,
        mesh_v6: Option<[u8; 16]>,
        tags: Vec<TagId>,
    ) -> MachineRecord {
        MachineRecord {
            installation_id: self.installation_id,
            owner,
            identity_key: self.identity_key.clone(),
            wireguard_key: self.wireguard_key,
            kind: MachineKind::Host,
            mode: self.mode,
            execution_uid: self.execution_uid,
            mesh_v4,
            mesh_v6,
            tags,
        }
    }

    /// The `ReplaceMachineKey` payload for this offer: its installation ID,
    /// identity key and `WireGuard` key.
    #[must_use]
    pub fn replacement(&self) -> MachineKeyReplacement {
        MachineKeyReplacement {
            installation_id: self.installation_id,
            identity_key: self.identity_key.clone(),
            wireguard_key: self.wireguard_key,
        }
    }
}

/// What an approver may do with a verified offer (§7 "Which operation").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinOperation {
    /// Sign `AddMachine` with [`HostOffer::record`].
    Add,
    /// Sign `ReplaceMachineKey` with [`HostOffer::replacement`]. The screen
    /// says "<host> gets new keys and keeps its roles".
    Replace,
    /// The live record already equals the offer: send the pin and
    /// `tag_anchor` only, no change.
    AnchorOnly,
    /// Show no Approve control, and say why.
    Refuse(JoinRefusal),
}

/// Why an approver shows no Approve control for a verified offer (§7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinRefusal {
    /// The installation ID is retired: "This host was removed. Set it up
    /// again with a new installation".
    Retired,
    /// A new installation ID whose identity or `WireGuard` key is already
    /// live or retired: "This host's keys are already in use. Set it up
    /// again with new keys".
    KeysInUse,
    /// A live record that fits neither anchor-only nor a key replacement:
    /// "Remove <host>, then set it up again".
    RemoveFirst,
    /// The roster holds `limits::MAX_MACHINES` live hosts: "Your roster
    /// can't take more hosts. Remove one, then try again."
    HostLimit,
    /// Live, retired and replaced host keys reach
    /// `limits::MAX_RETIRED_MACHINES`, so no host can be added or get new
    /// keys: "This roster has replaced too many host keys. Start a fresh
    /// roster to add more."
    KeyHistoryFull,
}

/// Choose the operation for `offer` from the approver's own verified roster
/// (§7 "Which operation"). Pure: it reads `state` and nothing else.
///
/// The freshness rules are exactly those of the roster's own checks
/// (`check_new_machine` and `check_key_replacement`), so an operation this
/// returns passes [`check_proposal`] on the same state, owner and approver
/// scope aside.
#[must_use]
pub fn which_operation(state: &RosterState, offer: &HostOffer) -> JoinOperation {
    let id = &offer.installation_id;
    if state.is_retired(id) {
        return JoinOperation::Refuse(JoinRefusal::Retired);
    }
    let Some(live) = state.machine(id) else {
        let record = offer.record(AccountId([0; 16]), None, None, Vec::new());
        return match crate::apply::check_new_machine(state, &record) {
            Ok(()) => JoinOperation::Add,
            Err(RosterError::OverLimit(_)) => JoinOperation::Refuse(limit_refusal(state)),
            Err(_) => JoinOperation::Refuse(JoinRefusal::KeysInUse),
        };
    };
    if offer.matches_record(live) {
        return JoinOperation::AnchorOnly;
    }
    if live.kind != MachineKind::Host
        || live.mode != offer.mode
        || live.execution_uid != offer.execution_uid
    {
        return JoinOperation::Refuse(JoinRefusal::RemoveFirst);
    }
    match crate::apply::check_key_replacement(
        state,
        id,
        &offer.identity_key,
        offer.wireguard_key.as_ref(),
    ) {
        Ok(()) => JoinOperation::Replace,
        Err(RosterError::OverLimit(_)) => JoinOperation::Refuse(limit_refusal(state)),
        Err(_) => JoinOperation::Refuse(JoinRefusal::RemoveFirst),
    }
}

/// Which limit refused an add or a key replacement. The live host limit is
/// checked first, as in `check_new_machine`; a key replacement adds no live
/// host, so it can only meet the key history limit.
fn limit_refusal(state: &RosterState) -> JoinRefusal {
    if state.machine_count() >= crate::limits::MAX_MACHINES {
        JoinRefusal::HostLimit
    } else {
        JoinRefusal::KeyHistoryFull
    }
}

/// A join-link proposal (§7 "Proposal wire form"): the canonical change
/// encoding of an approver-signed `AddMachine` or `ReplaceMachineKey`, with
/// no possession proof and no keeper signature yet.
///
/// A proposal is never a change. [`Delta::from_bytes`] refuses its bytes
/// (the possession proof is missing), and the verifier takes only changes.
/// The server turns it into a change with [`Proposal::attach_possession`]
/// once the host has signed, and the keeper and every peer then check the
/// whole change as usual.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal(Delta);

impl Proposal {
    /// Parse proposal bytes: the canonical change encoding with both the
    /// possession-proof and the keeper-signature presence bytes 0, an
    /// approver and its signature present, and an `AddMachine` or
    /// `ReplaceMachineKey` operation.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] for non-canonical bytes, another operation, a
    /// possession proof or keeper signature that is present, or a missing
    /// approver.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let delta = Delta::decode_fields(bytes)?;
        Self::from_delta(delta)
    }

    /// Check the proposal-only shape of a decoded change.
    fn from_delta(delta: Delta) -> Result<Self, DecodeError> {
        if !matches!(
            delta.op,
            Operation::AddMachine(_) | Operation::ReplaceMachineKey(_)
        ) {
            return Err(DecodeError::InvalidValue("join proposal operation"));
        }
        if delta.subject_sig.is_some() {
            return Err(DecodeError::InvalidValue("join proposal possession proof"));
        }
        if delta.keeper_sig.is_some() {
            return Err(DecodeError::InvalidValue("join proposal keeper signature"));
        }
        if delta.approver.is_none() || delta.approver_sig.is_none() {
            return Err(DecodeError::InvalidValue("join proposal approver"));
        }
        Ok(Self(delta))
    }

    /// The canonical proposal bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes()
    }

    /// The proposal's generation ID (`Delta::digest`), the `proposal_id` in
    /// `tag_approver`. The host computes it here from the bytes it got and
    /// never takes it from the server.
    #[must_use]
    pub fn id(&self) -> Digest {
        self.0.digest()
    }

    /// The proposed change, read only.
    #[must_use]
    pub fn delta(&self) -> &Delta {
        &self.0
    }

    /// The operation: `AddMachine` or `ReplaceMachineKey`.
    #[must_use]
    pub fn operation(&self) -> &Operation {
        &self.0.op
    }

    /// Add the host's possession proof and return the change the keeper
    /// orders. Nothing is checked here: the keeper and every peer check the
    /// whole change, the proof included.
    #[must_use]
    pub fn attach_possession(self, subject_sig: RawSignature) -> Delta {
        let mut delta = self.0;
        delta.subject_sig = Some(subject_sig);
        delta
    }
}

/// Check a proposal against `state` (§7 step 4.3): every rule of a change
/// except the possession proof and the keeper countersignature. That is the
/// parent and generation, the current keeper, the approver's key, scope and
/// signature, and the operation's rules.
///
/// # Errors
///
/// The first rule that refuses the proposal.
pub fn check_proposal(state: &RosterState, proposal: &Proposal) -> Result<(), RosterError> {
    crate::apply::check_proposal_rules(state, &proposal.0, &proposal.id())
}

/// The host's checks on a proposal after `tag_approver` passed and the
/// checkpoint at the tag's pin was admitted (§7 steps 4.3 and 4.4):
/// [`check_proposal`], then the operation must carry exactly this host's
/// offer.
///
/// - `AddMachine`: the record equals the offer on every offer field.
/// - `ReplaceMachineKey`: the installation ID, identity key and
///   `WireGuard` key equal the offer, and the live record at the pin has the
///   offer's kind, mode and uid.
///
/// Only after this passes does the host sign its possession proof.
///
/// # Errors
///
/// The rule from [`check_proposal`], or [`RosterError::Refused`] when the
/// operation is not this host's offer.
pub fn check_proposal_for_offer(
    state: &RosterState,
    proposal: &Proposal,
    offer: &HostOffer,
) -> Result<(), RosterError> {
    check_proposal(state, proposal)?;
    let ours = match proposal.operation() {
        Operation::AddMachine(record) => offer.matches_record(record),
        Operation::ReplaceMachineKey(replacement) => {
            *replacement == offer.replacement()
                && state.machine(&offer.installation_id).is_some_and(|live| {
                    live.kind == MachineKind::Host
                        && live.mode == offer.mode
                        && live.execution_uid == offer.execution_uid
                })
        }
        _ => false,
    };
    if ours {
        Ok(())
    } else {
        Err(RosterError::Refused(
            "proposal does not carry this host's offer",
        ))
    }
}

/// Why the host refused an approver's answer (§7 steps 4.1 and "A record only a person can
/// recover from" 4).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AnswerError {
    /// The proposal bytes are not a join proposal.
    #[error("join answer proposal refused: {0}")]
    Proposal(#[from] DecodeError),
    /// The tag does not check for this kind of answer: an anchor tag that came with proposal
    /// bytes, an approver tag that came without them, or any tag the server changed.
    #[error(transparent)]
    Tag(#[from] TagError),
}

/// The host's first check on an approver's answer, before it fetches any checkpoint.
///
/// - With proposal bytes, only `tag_approver` is accepted, over the proposal ID the host
///   recomputes from those bytes. Returns the parsed proposal.
/// - Without them, only `tag_anchor` is accepted. Returns `None`.
///
/// So a `tag_anchor` that arrives with proposal bytes is refused, and so is a `tag_approver`
/// that arrives without them: the labels differ, so neither tag checks as the other.
///
/// # Errors
///
/// [`AnswerError::Proposal`] for bytes that are not a join proposal, [`AnswerError::Tag`]
/// when the tag does not check.
pub fn check_answer(
    secret: &JoinSecret,
    offer_digest: &[u8; 32],
    pin: &Pin,
    genesis: &Digest,
    origin_digest: &[u8; 32],
    proposal: Option<&[u8]>,
    tag: &[u8],
) -> Result<Option<Proposal>, AnswerError> {
    let Some(bytes) = proposal else {
        check_tag_anchor(secret, offer_digest, pin, genesis, origin_digest, tag)?;
        return Ok(None);
    };
    let proposal = Proposal::from_bytes(bytes)?;
    check_tag_approver(
        secret,
        offer_digest,
        pin,
        genesis,
        &proposal.id(),
        origin_digest,
        tag,
    )?;
    Ok(Some(proposal))
}

/// Build and sign a join-link proposal as an admin, on the approver's own
/// verified head (§7 step 3). Every proposal rule is checked before the
/// admin is asked to sign, and the signature is checked after.
///
/// # Errors
///
/// [`RosterError::Refused`] for an operation other than `AddMachine` or
/// `ReplaceMachineKey`, the rule that refuses it, or a signing error.
pub fn propose_join(
    state: &RosterState,
    op: Operation,
    admin: &dyn AdminSigner,
) -> Result<Proposal, RosterError> {
    signed_join_proposal(
        state,
        op,
        Approver::Admin(admin.admin_id()),
        |context, digest| admin.sign(context, digest),
    )
}

/// Build and sign a join-link proposal with a person's own roster key, for
/// a host their account owns (R1-N (b)). Same checks as [`propose_join`],
/// plus the person scope rules (no tags, no mesh addresses).
///
/// # Errors
///
/// As [`propose_join`], or the person scope rule that refuses it.
pub fn propose_join_as_person(
    state: &RosterState,
    op: Operation,
    person: &dyn PersonSigner,
) -> Result<Proposal, RosterError> {
    signed_join_proposal(
        state,
        op,
        Approver::Person(person.account_id()),
        |context, digest| person.sign(context, digest),
    )
}

/// Build the proposal for `approver` on `state`'s head, check it, sign its
/// generation ID with `sign`, and check the signature.
fn signed_join_proposal(
    state: &RosterState,
    op: Operation,
    approver: Approver,
    sign: impl FnOnce(&str, &[u8]) -> Result<RawSignature, crate::admin::SignError>,
) -> Result<Proposal, RosterError> {
    if !matches!(
        op,
        Operation::AddMachine(_) | Operation::ReplaceMachineKey(_)
    ) {
        return Err(RosterError::Refused(
            "a join proposal adds a host or replaces its keys, nothing else",
        ));
    }
    let mut delta = Delta {
        header: Header {
            deployment: state.deployment(),
            generation: state.generation().saturating_add(1),
            parent: state.head(),
            object_type: ObjectType::Delta,
        },
        op,
        approver: Some(approver),
        keeper_id: state.keeper().delegation_id,
        subject_sig: None,
        approver_sig: None,
        keeper_sig: None,
    };
    crate::apply::check_proposal_unsigned(state, &delta)?;
    let digest = delta.digest();
    delta.approver_sig = Some(
        sign(approver.context(), &digest.0)
            .map_err(|_| RosterError::Signature("approver could not sign"))?,
    );
    crate::apply::check_proposal_rules(state, &delta, &digest)?;
    Proposal::from_delta(delta).map_err(RosterError::Decode)
}

/// The join-link core against the contract vectors, byte for byte.
#[cfg(test)]
mod tests;
