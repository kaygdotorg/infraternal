//! The browser relay's wire framing for the side that opens a link, with no I/O (#580, U8-1).
//!
//! A client that reaches a device through the server's browser relay
//! (`/v1/mesh/browser-relay`) speaks this framing on one WebSocket. The tab does it in
//! `packages/browser-peer/src/index.ts`; the native apps use this module through client-ffi, so
//! the framing lives in Rust next to the tunnel it carries. Swift and JavaScript move bytes only.
//!
//! ## Wire layout
//!
//! 1. Admission. The client sends one message,
//!    `[HANDSHAKE_LEASE][u16 BE lease_len][signed lease][32-byte connection secret]`; the relay
//!    answers one byte, [`HANDSHAKE_ADMITTED`]. Any other first byte is a refusal.
//! 2. Frames. After admission both directions carry `[kind][u16 BE len][body]` frames:
//!    - kind `0x00`, control, body 1 to [`MAX_CONTROL_BYTES`] bytes: the client's `Link` request
//!      (`[0x01][16-byte pair token]`), the relay's `Linked` notice
//!      (`[0x81][pair token][u32 BE link id]`) and `Unlinked` notice (`[0x82][pair token]`);
//!    - kind `0x01`, datagram, body 5 to [`MAX_DATAGRAM_BYTES`] bytes:
//!      `[u32 BE link id][one post-quantum fragment or WireGuard datagram]`.
//!
//! The relay's own codec is `crates/plugins/relay/src/{browser_lease,stream,wire}.rs`. Both sides
//! test against `contracts/vectors/browser-relay/framing-v1.json`, and so does the tab's parser.
//!
//! ## Failing closed
//!
//! [`RelayReader`] checks each frame's kind and length from its 3-byte header before it waits for
//! the body, so it never buffers more than one frame. The first malformed or unexpected byte
//! ends the reader: every later call fails too, and the caller closes the socket.

use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

/// Admission tag of the client's first message: lease and connection secret.
pub const HANDSHAKE_LEASE: u8 = 0x02;

/// The relay's one-byte answer when it admitted the connection.
pub const HANDSHAKE_ADMITTED: u8 = 0x03;

/// Frame kind of a control message (`Link`, `Linked`, `Unlinked`).
pub const FRAME_CONTROL: u8 = 0x00;

/// Frame kind of a datagram on a link.
pub const FRAME_DATAGRAM: u8 = 0x01;

/// Control kind of the client's request to link a pair token.
pub const CONTROL_LINK: u8 = 0x01;

/// Control kind of the relay's notice that the pair is linked, with its link id.
pub const CONTROL_LINKED: u8 = 0x81;

/// Control kind of the relay's notice that the pair's link ended.
pub const CONTROL_UNLINKED: u8 = 0x82;

/// Largest control body (a `Linked` notice: kind, pair token, link id).
pub const MAX_CONTROL_BYTES: usize = 1 + 16 + 4;

/// Largest datagram body: the 4-byte link id and a 1,500-byte packet.
pub const MAX_DATAGRAM_BYTES: usize = 1_504;

/// Bytes of the frame header: kind and `u16 BE` length.
const FRAME_HEADER: usize = 3;

/// Bytes of the link id in front of every datagram.
const LINK_ID_BYTES: usize = 4;

/// Length of the one-time connection secret the client reveals at admission.
pub const CONNECTION_SECRET_BYTES: usize = 32;

/// Domain label hashed in front of the connection secret for the lease's proof commitment.
pub const PROOF_DOMAIN: &[u8] = b"infraternal.browser.relay.proof.v2";

/// Largest signed lease the relay accepts, the same sum as the relay's `MAX_SIGNED_LEASE_BYTES`
/// (`crates/plugins/relay/src/browser_lease.rs`): headers, the longest audience (255 bytes), the
/// fixed fields (176 bytes) and the composite signature. The shared vectors pin the total.
pub const MAX_SIGNED_LEASE_BYTES: usize =
    2 + 1 + 16 + 2 + 255 + 176 + infraternal_sig::SIGNATURE_BYTES;

/// Why the relay framing refused input. Every refusal ends the connection.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum RelayError {
    /// The relay's first byte was not [`HANDSHAKE_ADMITTED`].
    #[error("relay refused admission")]
    AdmissionRefused,
    /// A frame had an unknown kind or a length out of bounds.
    #[error("malformed relay frame")]
    MalformedFrame,
    /// A control frame that a client never receives, or a malformed notice.
    #[error("unexpected relay control frame")]
    UnexpectedControl,
    /// A link id of zero, which the relay never assigns.
    #[error("relay link id is zero")]
    ZeroLinkId,
    /// An outbound lease or datagram does not fit its frame.
    #[error("relay message too large")]
    TooLarge,
    /// The platform has no random source for the connection secret.
    #[error("no random source for the relay connection secret")]
    RandomUnavailable,
    /// The reader already refused earlier input.
    #[error("relay reader already failed")]
    Failed,
}

/// The one-time secret a lease commits to and the client reveals to the relay at admission.
///
/// The lease request carries only [`ConnectionSecret::commitment`]; the secret itself goes into
/// [`admission_message`] once and is wiped on drop.
pub struct ConnectionSecret(Zeroizing<[u8; CONNECTION_SECRET_BYTES]>);

impl ConnectionSecret {
    /// Draw a fresh secret from the platform's random source.
    ///
    /// # Errors
    /// Returns [`RelayError::RandomUnavailable`] if the platform has no random source.
    pub fn generate() -> Result<Self, RelayError> {
        let mut secret = Zeroizing::new([0_u8; CONNECTION_SECRET_BYTES]);
        getrandom::fill(secret.as_mut_slice()).map_err(|_| RelayError::RandomUnavailable)?;
        Ok(Self(secret))
    }

    /// Wrap known bytes, for test vectors.
    #[must_use]
    pub fn from_bytes(bytes: [u8; CONNECTION_SECRET_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The lease's proof commitment, `SHA-256(PROOF_DOMAIN || secret)`, which the lease request
    /// sends instead of the secret. The relay computes the same value
    /// (`proof_commitment` in `crates/plugins/relay/src/browser_lease.rs`).
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(PROOF_DOMAIN);
        hash.update(self.0.as_slice());
        hash.finalize().into()
    }
}

/// Encode the admission message for `signed_lease`, consuming the connection secret.
///
/// The result holds the secret, so it is wiped on drop: send it, then drop it.
///
/// # Errors
/// Returns [`RelayError::TooLarge`] if the lease is empty or longer than
/// [`MAX_SIGNED_LEASE_BYTES`], which the relay would refuse.
pub fn admission_message(
    signed_lease: &[u8],
    secret: ConnectionSecret,
) -> Result<Zeroizing<Vec<u8>>, RelayError> {
    if signed_lease.is_empty() || signed_lease.len() > MAX_SIGNED_LEASE_BYTES {
        return Err(RelayError::TooLarge);
    }
    let len = u16::try_from(signed_lease.len()).map_err(|_| RelayError::TooLarge)?;
    let mut out = Zeroizing::new(Vec::with_capacity(
        FRAME_HEADER + signed_lease.len() + CONNECTION_SECRET_BYTES,
    ));
    out.push(HANDSHAKE_LEASE);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(signed_lease);
    // Taking the secret apart moves it into this call, so it is wiped when the call returns and
    // the caller holds no copy to reuse.
    let ConnectionSecret(secret) = secret;
    out.extend_from_slice(secret.as_slice());
    Ok(out)
}

/// Encode the client's `Link` request for `pair_token` as a control frame.
#[must_use]
pub fn link_request(pair_token: &[u8; 16]) -> [u8; 20] {
    let mut out = [0_u8; 20];
    out[0] = FRAME_CONTROL;
    out[1..3].copy_from_slice(&17_u16.to_be_bytes());
    out[3] = CONTROL_LINK;
    out[4..].copy_from_slice(pair_token);
    out
}

/// Encode one post-quantum fragment or `WireGuard` datagram for link `link_id` as a datagram
/// frame.
///
/// # Errors
/// Returns [`RelayError::ZeroLinkId`] for link id zero and [`RelayError::TooLarge`] for an empty
/// payload or one that does not fit [`MAX_DATAGRAM_BYTES`].
pub fn datagram_frame(link_id: u32, payload: &[u8]) -> Result<Vec<u8>, RelayError> {
    if link_id == 0 {
        return Err(RelayError::ZeroLinkId);
    }
    let body_len = LINK_ID_BYTES + payload.len();
    if payload.is_empty() || body_len > MAX_DATAGRAM_BYTES {
        return Err(RelayError::TooLarge);
    }
    let len = u16::try_from(body_len).map_err(|_| RelayError::TooLarge)?;
    let mut out = Vec::with_capacity(FRAME_HEADER + body_len);
    out.push(FRAME_DATAGRAM);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&link_id.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// One thing the relay told the client, decoded by [`RelayReader::push`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayEvent {
    /// The relay admitted the connection; the client may now send its `Link` request.
    Admitted,
    /// The pair `token` is linked; datagrams carry `link_id` (never zero).
    Linked {
        /// The pair token the client asked for.
        token: [u8; 16],
        /// The relay-assigned link id.
        link_id: u32,
    },
    /// The pair `token`'s link ended.
    Unlinked {
        /// The pair token whose link ended.
        token: [u8; 16],
    },
    /// One datagram on link `link_id` (never zero): a post-quantum fragment or `WireGuard` bytes.
    Datagram {
        /// The link the datagram arrived on.
        link_id: u32,
        /// The fragment or `WireGuard` datagram.
        payload: Vec<u8>,
    },
}

/// Decodes the relay's byte stream into [`RelayEvent`]s, holding at most one partial frame.
///
/// Feed every received WebSocket message to [`RelayReader::push`] in order. The reader
/// expects the admission byte first and frames after it. It does not check that a `Linked`
/// token or a datagram's link id is the one the caller asked for; the caller compares.
pub struct RelayReader {
    /// Bytes of a frame that has not fully arrived yet.
    partial: Vec<u8>,
    /// Where the stream stands.
    state: ReaderState,
}

/// Where one [`RelayReader`] stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReaderState {
    /// Waiting for the relay's admission byte.
    Admission,
    /// Admitted; reading frames.
    Frames,
    /// Refused input earlier; every call fails.
    Failed,
}

impl Default for RelayReader {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayReader {
    /// A reader waiting for the relay's admission byte.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            partial: Vec::new(),
            state: ReaderState::Admission,
        }
    }

    /// Decode `bytes` and return every complete event, in order. Bytes of an unfinished frame
    /// are kept for the next call.
    ///
    /// # Errors
    /// Returns the first [`RelayError`] the bytes cause; the reader is then failed for good and
    /// every later call returns [`RelayError::Failed`].
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<RelayEvent>, RelayError> {
        let result = self.decode(bytes);
        if result.is_err() {
            self.state = ReaderState::Failed;
            self.partial = Vec::new();
        }
        result
    }

    /// The body of [`RelayReader::push`]; any error it returns fails the reader.
    fn decode(&mut self, mut bytes: &[u8]) -> Result<Vec<RelayEvent>, RelayError> {
        let mut events = Vec::new();
        if self.state == ReaderState::Failed {
            return Err(RelayError::Failed);
        }
        if self.state == ReaderState::Admission {
            let Some((&first, rest)) = bytes.split_first() else {
                return Ok(events);
            };
            if first != HANDSHAKE_ADMITTED {
                return Err(RelayError::AdmissionRefused);
            }
            self.state = ReaderState::Frames;
            events.push(RelayEvent::Admitted);
            bytes = rest;
        }
        while !bytes.is_empty() {
            // Fill the header first, then the body it bounds, so `partial` never holds more than
            // one frame.
            let want = if self.partial.len() < FRAME_HEADER {
                FRAME_HEADER
            } else {
                FRAME_HEADER + body_len(&self.partial)?
            };
            let take = (want - self.partial.len()).min(bytes.len());
            self.partial.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.partial.len() == FRAME_HEADER {
                body_len(&self.partial)?;
            }
            if self.partial.len() > FRAME_HEADER
                && self.partial.len() == FRAME_HEADER + body_len(&self.partial)?
            {
                let frame = core::mem::take(&mut self.partial);
                events.push(decode_frame(frame[0], &frame[FRAME_HEADER..])?);
            }
        }
        Ok(events)
    }
}

/// Check a complete 3-byte frame header and return its body length.
fn body_len(header: &[u8]) -> Result<usize, RelayError> {
    let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
    let bounds = match header[0] {
        FRAME_CONTROL => 1..=MAX_CONTROL_BYTES,
        FRAME_DATAGRAM => LINK_ID_BYTES + 1..=MAX_DATAGRAM_BYTES,
        _ => return Err(RelayError::MalformedFrame),
    };
    if bounds.contains(&len) {
        Ok(len)
    } else {
        Err(RelayError::MalformedFrame)
    }
}

/// Decode one complete frame body of `kind`, already bounded by [`body_len`].
fn decode_frame(kind: u8, body: &[u8]) -> Result<RelayEvent, RelayError> {
    if kind == FRAME_DATAGRAM {
        let (id, payload) = body
            .split_first_chunk::<LINK_ID_BYTES>()
            .ok_or(RelayError::MalformedFrame)?;
        let link_id = u32::from_be_bytes(*id);
        if link_id == 0 {
            return Err(RelayError::ZeroLinkId);
        }
        return Ok(RelayEvent::Datagram {
            link_id,
            payload: payload.to_vec(),
        });
    }
    let (&control, rest) = body.split_first().ok_or(RelayError::MalformedFrame)?;
    match (control, rest.len()) {
        (CONTROL_LINKED, 20) => {
            let (token, id) = rest
                .split_first_chunk::<16>()
                .ok_or(RelayError::UnexpectedControl)?;
            let id: [u8; 4] = id.try_into().map_err(|_| RelayError::UnexpectedControl)?;
            let link_id = u32::from_be_bytes(id);
            if link_id == 0 {
                return Err(RelayError::ZeroLinkId);
            }
            Ok(RelayEvent::Linked {
                token: *token,
                link_id,
            })
        }
        (CONTROL_UNLINKED, 16) => Ok(RelayEvent::Unlinked {
            token: rest.try_into().map_err(|_| RelayError::UnexpectedControl)?,
        }),
        _ => Err(RelayError::UnexpectedControl),
    }
}

/// Tests against the shared framing vectors and the refusals.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::Value;

    /// The shared vectors (contracts/vectors/browser-relay/framing-v1.json).
    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../../contracts/vectors/browser-relay/framing-v1.json"
        ))
        .unwrap()
    }

    /// Decode a hex string from the vectors.
    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    /// Read the named vector field as bytes.
    fn field(doc: &Value, name: &str) -> Vec<u8> {
        hex(doc[name].as_str().unwrap())
    }

    /// The encoders produce the vectors' bytes, and the limits match the relay's.
    #[test]
    fn encoders_match_the_shared_vectors() {
        let doc = vectors();
        let token: [u8; 16] = field(&doc, "pair_token_hex").try_into().unwrap();
        let secret: [u8; 32] = field(&doc, "connection_secret_hex").try_into().unwrap();
        let lease = field(&doc, "signed_lease_hex");
        let admission = admission_message(&lease, ConnectionSecret::from_bytes(secret)).unwrap();
        assert_eq!(*admission, field(&doc, "admission_hex"));
        assert_eq!(
            ConnectionSecret::from_bytes(secret).commitment().to_vec(),
            field(&doc, "commitment_hex")
        );
        assert_eq!(
            link_request(&token).to_vec(),
            field(&doc, "link_request_hex")
        );
        let link_id = u32::try_from(doc["link_id"].as_u64().unwrap()).unwrap();
        assert_eq!(
            datagram_frame(link_id, &field(&doc, "datagram_payload_hex")).unwrap(),
            field(&doc, "datagram_frame_hex")
        );
        assert_eq!(
            doc["max_signed_lease_bytes"].as_u64(),
            u64::try_from(MAX_SIGNED_LEASE_BYTES).ok()
        );
        assert_eq!(
            doc["max_datagram_bytes"].as_u64(),
            u64::try_from(MAX_DATAGRAM_BYTES).ok()
        );
        assert_eq!(
            doc["max_control_bytes"].as_u64(),
            u64::try_from(MAX_CONTROL_BYTES).ok()
        );
    }

    /// The relay's stream decodes to the expected events whole and split at every byte.
    #[test]
    fn reader_decodes_the_relay_stream_in_any_split() {
        let doc = vectors();
        let stream = field(&doc, "relay_stream_hex");
        let token: [u8; 16] = field(&doc, "pair_token_hex").try_into().unwrap();
        let link_id = u32::try_from(doc["link_id"].as_u64().unwrap()).unwrap();
        let expected = vec![
            RelayEvent::Admitted,
            RelayEvent::Linked { token, link_id },
            RelayEvent::Datagram {
                link_id,
                payload: field(&doc, "datagram_payload_hex"),
            },
            RelayEvent::Unlinked { token },
        ];
        assert_eq!(RelayReader::new().push(&stream).unwrap(), expected);
        for split in 0..=stream.len() {
            let mut reader = RelayReader::new();
            let mut events = reader.push(&stream[..split]).unwrap();
            events.extend(reader.push(&stream[split..]).unwrap());
            assert_eq!(events, expected, "split at {split}");
        }
        let mut reader = RelayReader::new();
        let events: Vec<RelayEvent> = stream
            .iter()
            .flat_map(|byte| reader.push(core::slice::from_ref(byte)).unwrap())
            .collect();
        assert_eq!(events, expected);
    }

    /// Every refusal in the vectors fails with its error, and the reader stays failed.
    #[test]
    fn reader_refuses_the_vectors_refusals_and_stays_failed() {
        let doc = vectors();
        for case in doc["refusals"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let expected = match case["rust_error"].as_str().unwrap() {
                "AdmissionRefused" => RelayError::AdmissionRefused,
                "MalformedFrame" => RelayError::MalformedFrame,
                "UnexpectedControl" => RelayError::UnexpectedControl,
                "ZeroLinkId" => RelayError::ZeroLinkId,
                other => panic!("unknown error {other} in {name}"),
            };
            let mut reader = RelayReader::new();
            assert_eq!(
                reader.push(&hex(case["stream_hex"].as_str().unwrap())),
                Err(expected),
                "{name}"
            );
            assert_eq!(reader.push(&[]), Err(RelayError::Failed), "{name}");
            assert_eq!(
                reader.push(&link_request(&[0; 16])),
                Err(RelayError::Failed),
                "{name}"
            );
        }
    }

    /// The encoders refuse what the relay would refuse.
    #[test]
    fn encoders_refuse_out_of_bounds_input() {
        let secret = || ConnectionSecret::from_bytes([1; 32]);
        assert_eq!(
            admission_message(&[], secret()).err(),
            Some(RelayError::TooLarge)
        );
        assert_eq!(
            admission_message(&vec![0; MAX_SIGNED_LEASE_BYTES + 1], secret()).err(),
            Some(RelayError::TooLarge)
        );
        assert!(admission_message(&vec![0; MAX_SIGNED_LEASE_BYTES], secret()).is_ok());
        assert_eq!(datagram_frame(0, &[1]), Err(RelayError::ZeroLinkId));
        assert_eq!(datagram_frame(7, &[]), Err(RelayError::TooLarge));
        assert_eq!(
            datagram_frame(7, &[0; MAX_DATAGRAM_BYTES - LINK_ID_BYTES + 1]),
            Err(RelayError::TooLarge)
        );
        assert_eq!(
            datagram_frame(7, &[0; MAX_DATAGRAM_BYTES - LINK_ID_BYTES])
                .unwrap()
                .len(),
            FRAME_HEADER + MAX_DATAGRAM_BYTES
        );
        // Two secrets from the platform source differ.
        assert_ne!(
            ConnectionSecret::generate().unwrap().commitment(),
            ConnectionSecret::generate().unwrap().commitment()
        );
    }
}
