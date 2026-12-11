//! Short-lived, post-quantum signed relay admission leases for browser mesh peers (D163, D434, #580).
//!
//! Native hosts authenticate to the relay with mutual TLS. Browsers cannot present our client
//! credentials on a WebSocket, so the coordinator issues a short-lived signed
//! [`BrowserLeasePayload`] bound to the browser's `WireGuard` public key and to a one-time
//! connection secret that only the browser holds.
//!
//! ## Post-quantum by construction (D434)
//!
//! - The coordinator signs every lease with the shared composite ML-DSA-65 + Ed25519 scheme
//!   (`infraternal-sig`, RFC 10073). Both halves must verify.
//! - The browser proves it is the party the lease was issued to with a hash commitment instead of
//!   a signature: the lease carries `SHA-256(PROOF_DOMAIN || secret)` and the browser reveals the
//!   32-byte `secret` on the relay connection. A hash preimage stays hard for a quantum attacker,
//!   so this step needs no signature at all, and the browser needs no post-quantum signer (whose
//!   provider is still an open owner question, J1843).
//!
//! The reveal is safe because the secret travels only inside the relay's TLS connection, is
//! random per lease, and the relay consumes the lease on first use: a captured secret cannot be
//! replayed. The old design (a fresh relay challenge signed by a browser Ed25519 key) was
//! classical-only and cost one extra round trip before admission.
//!
//! ## Admission
//!
//! The browser opens the relay carrier and sends `[HANDSHAKE_LEASE][u16 BE lease_len][lease]
//! [32-byte secret]`. The relay checks, in order:
//! 1. The composite lease signature against the coordinator's lease-signing public key.
//! 2. The deployment ID, relay audience, clock skew, and short TTL.
//! 3. That the revealed secret matches the lease's `proof_commitment`.
//! 4. That `lease_id` has never been used before (bounded replay table, fail-closed when full).
//!
//! It then answers [`HANDSHAKE_ADMITTED`].

use crate::wire::HostId;
use infraternal_sig::{PUBLIC_KEY_BYTES, PublicKey, SIGNATURE_BYTES, SecretKey, Signature};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fmt,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

/// Wire version of the canonical browser relay lease payload.
///
/// Version 2 replaced the Ed25519 browser key with a proof commitment and the Ed25519 lease
/// signature with the composite one (D434). There is no version 1 reader: every node updates
/// together (owner, 2026-12-02).
pub const LEASE_VERSION: u8 = 2;

/// Composite signature context for coordinator lease signatures. Never reuse it elsewhere.
pub const LEASE_SIGNATURE_CONTEXT: &str = "infraternal browser relay lease v2";

/// Domain separation prefix hashed with the browser's connection secret into the lease.
pub const PROOF_DOMAIN: &[u8] = b"infraternal.browser.relay.proof.v2";

/// Length in bytes of the browser's one-time connection secret.
pub const PROOF_SECRET_BYTES: usize = 32;

/// Maximum relay audience length in bytes.
pub const MAX_AUDIENCE_LEN: usize = 255;

/// Maximum allowed lease lifetime in seconds (5 minutes).
pub const MAX_LEASE_TTL_SECS: i64 = 300;

/// Maximum tolerated forward clock skew on `issued_at` in seconds.
pub const MAX_CLOCK_SKEW_SECS: i64 = 60;

/// Fixed payload bytes after the audience: account, session, target, pair token, peer, `WireGuard`
/// key, proof commitment, lease ID, and the two timestamps.
const FIXED_AFTER_AUDIENCE: usize = 16 + 16 + 16 + 16 + 16 + 32 + 32 + 16 + 8 + 8;

/// Maximum wire size of a signed lease: length prefix, the largest payload, and the composite
/// signature (3,373 bytes, so a lease is about 3.6 KiB).
pub const MAX_SIGNED_LEASE_BYTES: usize =
    2 + 1 + 16 + 2 + MAX_AUDIENCE_LEN + FIXED_AFTER_AUDIENCE + SIGNATURE_BYTES;

/// Maximum active `lease_id` entries retained in the replay table.
const MAX_REPLAY_ENTRIES: usize = 16_384;

/// Handshake message tag: browser to relay, carrying `[u16 BE lease_len][lease][32-byte secret]`.
pub const HANDSHAKE_LEASE: u8 = 0x02;

/// Handshake message tag: relay to browser, signalling admission into the relay registry.
pub const HANDSHAKE_ADMITTED: u8 = 0x03;

/// Why a browser relay lease or its connection proof was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseError {
    /// Wire encoding was truncated, trailing, or had an unsupported version.
    Malformed,
    /// The coordinator's composite signature over the lease was missing or invalid.
    InvalidSignature,
    /// The lease belongs to a different deployment or relay audience.
    ScopeMismatch,
    /// The lease is expired, issued too far in the future, or has an invalid lifetime.
    Expired,
    /// The revealed connection secret does not match the lease's proof commitment.
    InvalidConnectionProof,
    /// This `lease_id` was already consumed by an earlier connection.
    Replayed,
    /// The replay cache is at capacity; fail closed rather than evicting live entries.
    ReplayCacheFull,
}

impl fmt::Display for LeaseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => formatter.write_str("malformed browser relay lease"),
            Self::InvalidSignature => formatter.write_str("invalid lease signature"),
            Self::ScopeMismatch => formatter.write_str("lease scope mismatch"),
            Self::Expired => formatter.write_str("lease expired"),
            Self::InvalidConnectionProof => formatter.write_str("invalid connection proof"),
            Self::Replayed => formatter.write_str("lease already used"),
            Self::ReplayCacheFull => formatter.write_str("replay cache full"),
        }
    }
}

impl std::error::Error for LeaseError {}

/// Compute the lease's proof commitment for a browser connection secret.
///
/// The browser computes the same value with Web Crypto (`SHA-256(PROOF_DOMAIN || secret)`) and
/// sends only the commitment when it asks for a lease.
#[must_use]
pub fn proof_commitment(secret: &[u8; PROOF_SECRET_BYTES]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(PROOF_DOMAIN);
    hash.update(secret);
    hash.finalize().into()
}

/// Claims carried inside a signed browser relay admission lease.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserLeasePayload {
    /// Deployment identifier binding the lease to one server installation.
    pub deployment_id: [u8; 16],
    /// Relay audience name this lease authorizes connecting to.
    pub relay_audience: String,
    /// Authenticated account identifier this browser session belongs to.
    pub account_id: [u8; 16],
    /// Signed sign-in session identifier binding the lease to one live browser session.
    pub session_id: [u8; 16],
    /// Authorized target node identifier the browser may connect to.
    pub target_host_id: HostId,
    /// Single authorized opaque relay pair token this lease may link.
    pub pair_token: [u8; 16],
    /// Unique relay peer identifier allocated for this browser session.
    pub peer_id: HostId,
    /// Browser's 32-byte `WireGuard` X25519 public key.
    pub wg_public_key: [u8; 32],
    /// `SHA-256(PROOF_DOMAIN || secret)` for the browser's one-time connection secret.
    pub proof_commitment: [u8; 32],
    /// Unique 16-byte lease identifier enforced single-use by the relay.
    pub lease_id: [u8; 16],
    /// Unix timestamp in seconds when the coordinator issued the lease.
    pub issued_at: i64,
    /// Unix timestamp in seconds when the lease stops being valid for admission.
    pub expires_at: i64,
}

impl BrowserLeasePayload {
    /// Encode this payload into its canonical binary representation.
    ///
    /// # Errors
    /// Returns [`LeaseError::Malformed`] if `relay_audience` exceeds [`MAX_AUDIENCE_LEN`].
    pub fn encode(&self) -> Result<Vec<u8>, LeaseError> {
        let audience = self.relay_audience.as_bytes();
        if audience.is_empty() || audience.len() > MAX_AUDIENCE_LEN {
            return Err(LeaseError::Malformed);
        }
        let audience_len = u16::try_from(audience.len()).map_err(|_| LeaseError::Malformed)?;
        let mut out = Vec::with_capacity(1 + 16 + 2 + audience.len() + FIXED_AFTER_AUDIENCE);
        out.push(LEASE_VERSION);
        out.extend_from_slice(&self.deployment_id);
        out.extend_from_slice(&audience_len.to_be_bytes());
        out.extend_from_slice(audience);
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.session_id);
        out.extend_from_slice(&self.target_host_id.0);
        out.extend_from_slice(&self.pair_token);
        out.extend_from_slice(&self.peer_id.0);
        out.extend_from_slice(&self.wg_public_key);
        out.extend_from_slice(&self.proof_commitment);
        out.extend_from_slice(&self.lease_id);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        Ok(out)
    }

    /// Decode a canonical binary payload, rejecting truncated or trailing bytes.
    ///
    /// # Errors
    /// Returns [`LeaseError::Malformed`] on any length, version, or UTF-8 violation.
    pub fn decode(bytes: &[u8]) -> Result<Self, LeaseError> {
        if bytes.len() < 19 || bytes[0] != LEASE_VERSION {
            return Err(LeaseError::Malformed);
        }
        let mut deployment_id = [0_u8; 16];
        deployment_id.copy_from_slice(&bytes[1..17]);
        let audience_len = usize::from(u16::from_be_bytes([bytes[17], bytes[18]]));
        if audience_len == 0 || audience_len > MAX_AUDIENCE_LEN {
            return Err(LeaseError::Malformed);
        }
        let expected_len = 19 + audience_len + FIXED_AFTER_AUDIENCE;
        if bytes.len() != expected_len {
            return Err(LeaseError::Malformed);
        }
        let audience_end = 19 + audience_len;
        let relay_audience = std::str::from_utf8(&bytes[19..audience_end])
            .map_err(|_| LeaseError::Malformed)?
            .to_owned();
        let tail = &bytes[audience_end..];
        let mut account_id = [0_u8; 16];
        account_id.copy_from_slice(&tail[0..16]);
        let mut session_id = [0_u8; 16];
        session_id.copy_from_slice(&tail[16..32]);
        let mut target_host_id = [0_u8; 16];
        target_host_id.copy_from_slice(&tail[32..48]);
        let mut pair_token = [0_u8; 16];
        pair_token.copy_from_slice(&tail[48..64]);
        let mut peer_id = [0_u8; 16];
        peer_id.copy_from_slice(&tail[64..80]);
        let mut wg_public_key = [0_u8; 32];
        wg_public_key.copy_from_slice(&tail[80..112]);
        let mut proof_commitment = [0_u8; 32];
        proof_commitment.copy_from_slice(&tail[112..144]);
        let mut lease_id = [0_u8; 16];
        lease_id.copy_from_slice(&tail[144..160]);
        let issued_at = i64::from_be_bytes(
            tail[160..168]
                .try_into()
                .map_err(|_| LeaseError::Malformed)?,
        );
        let expires_at = i64::from_be_bytes(
            tail[168..176]
                .try_into()
                .map_err(|_| LeaseError::Malformed)?,
        );
        Ok(Self {
            deployment_id,
            relay_audience,
            account_id,
            session_id,
            target_host_id: HostId(target_host_id),
            pair_token,
            peer_id: HostId(peer_id),
            wg_public_key,
            proof_commitment,
            lease_id,
            issued_at,
            expires_at,
        })
    }
}

/// Composite ML-DSA-65 + Ed25519 issuer held by the coordinator to sign short-lived browser
/// relay leases (D434).
///
/// The key is generated in memory at server start and never stored: a restart simply invalidates
/// outstanding leases, which live for at most [`MAX_LEASE_TTL_SECS`].
pub struct BrowserLeaseIssuer {
    /// The composite signing key; wiped on drop by `infraternal-sig`.
    key: SecretKey,
    /// Deployment identifier stamped into every lease.
    deployment_id: [u8; 16],
    /// Relay audience stamped into every lease.
    relay_audience: String,
}

impl BrowserLeaseIssuer {
    /// Generate a fresh composite lease-signing key for a deployment and relay audience.
    ///
    /// # Errors
    /// Returns an I/O error if the OS random source fails.
    pub fn generate(deployment_id: [u8; 16], relay_audience: String) -> std::io::Result<Self> {
        let key = SecretKey::generate()
            .map_err(|_| std::io::Error::other("failed to generate browser lease signing key"))?;
        Ok(Self {
            key,
            deployment_id,
            relay_audience,
        })
    }

    /// Return the raw composite public key the relay uses to verify issued leases.
    #[must_use]
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.key.public_key().to_bytes()
    }

    /// Return the deployment identifier stamped into every lease.
    #[must_use]
    pub const fn deployment_id(&self) -> [u8; 16] {
        self.deployment_id
    }

    /// Return the relay audience name stamped into every lease.
    #[must_use]
    pub fn relay_audience(&self) -> &str {
        &self.relay_audience
    }

    /// Construct a matching [`BrowserLeaseVerifier`] for a relay serving this deployment.
    ///
    /// # Panics
    /// Never in practice: the public key comes from a valid signing key, so it always parses.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn verifier(&self) -> BrowserLeaseVerifier {
        BrowserLeaseVerifier::new(
            &self.public_key(),
            self.deployment_id,
            self.relay_audience.clone(),
        )
        .expect("a freshly generated composite public key always parses")
    }

    /// Sign a fresh browser relay lease with a random `lease_id` and `ttl_secs` lifetime, bound to
    /// one authenticated `account_id`, one authorized `target_host_id`, one `pair_token`, and the
    /// browser's `proof_commitment`.
    ///
    /// Returns both the decoded [`BrowserLeasePayload`] and its wire-encoded signed bytes
    /// (`[u16 BE payload_len][payload][composite signature]`).
    ///
    /// # Errors
    /// Returns [`LeaseError::Malformed`] if `ttl_secs` is outside `1..=MAX_LEASE_TTL_SECS`, the
    /// payload cannot be encoded, or signing fails.
    pub fn issue(
        &self,
        account_id: [u8; 16],
        session_id: [u8; 16],
        target_host_id: HostId,
        pair_token: [u8; 16],
        peer_id: HostId,
        wg_public_key: [u8; 32],
        proof_commitment: [u8; 32],
        ttl_secs: i64,
    ) -> Result<(BrowserLeasePayload, Vec<u8>), LeaseError> {
        if !(1..=MAX_LEASE_TTL_SECS).contains(&ttl_secs) {
            return Err(LeaseError::Malformed);
        }
        let mut lease_id = [0_u8; 16];
        getrandom::fill(&mut lease_id).map_err(|_| LeaseError::Malformed)?;
        let now = unix_now_secs();
        let payload = BrowserLeasePayload {
            deployment_id: self.deployment_id,
            relay_audience: self.relay_audience.clone(),
            account_id,
            session_id,
            target_host_id,
            pair_token,
            peer_id,
            wg_public_key,
            proof_commitment,
            lease_id,
            issued_at: now,
            expires_at: now.saturating_add(ttl_secs),
        };
        let signed = self.sign_payload(&payload)?;
        Ok((payload, signed))
    }

    /// Sign an explicit [`BrowserLeasePayload`] into wire-encoded signed lease bytes.
    ///
    /// # Errors
    /// Returns [`LeaseError::Malformed`] if the payload fails encoding or signing fails.
    pub fn sign_payload(&self, payload: &BrowserLeasePayload) -> Result<Vec<u8>, LeaseError> {
        let encoded = payload.encode()?;
        let signature = self
            .key
            .sign(LEASE_SIGNATURE_CONTEXT, &encoded)
            .map_err(|_| LeaseError::Malformed)?;
        let payload_len = u16::try_from(encoded.len()).map_err(|_| LeaseError::Malformed)?;
        let mut wire = Vec::with_capacity(2 + encoded.len() + SIGNATURE_BYTES);
        wire.extend_from_slice(&payload_len.to_be_bytes());
        wire.extend_from_slice(&encoded);
        wire.extend_from_slice(signature.as_bytes());
        Ok(wire)
    }
}

/// Replay table protected by a monotonic prune floor so wall-clock jumps cannot evict live leases.
struct ReplayTable {
    entries: HashMap<[u8; 16], i64>,
    prune_floor: i64,
}

/// Relay-side verifier enforcing signature, scope, expiry, connection proof, and single-use replay.
pub struct BrowserLeaseVerifier {
    /// The coordinator's parsed composite lease-signing key.
    issuer_public_key: PublicKey,
    /// The only deployment this relay admits.
    deployment_id: [u8; 16],
    /// The only audience this relay admits.
    relay_audience: String,
    /// Consumed lease identifiers until their expiry.
    replay: Mutex<ReplayTable>,
}

impl BrowserLeaseVerifier {
    /// Create a verifier for leases signed by `issuer_public_key` for one deployment and audience.
    ///
    /// # Errors
    /// Returns [`LeaseError::InvalidSignature`] if the composite public key does not parse.
    pub fn new(
        issuer_public_key: &[u8; PUBLIC_KEY_BYTES],
        deployment_id: [u8; 16],
        relay_audience: String,
    ) -> Result<Self, LeaseError> {
        let issuer_public_key =
            PublicKey::from_bytes(issuer_public_key).map_err(|_| LeaseError::InvalidSignature)?;
        Ok(Self {
            issuer_public_key,
            deployment_id,
            relay_audience,
            replay: Mutex::new(ReplayTable {
                entries: HashMap::new(),
                prune_floor: 0,
            }),
        })
    }

    /// Verify a wire-encoded signed lease and the browser's revealed connection secret now.
    ///
    /// # Errors
    /// Returns a [`LeaseError`] describing why admission was refused.
    pub fn verify(
        &self,
        signed_lease: &[u8],
        secret: &[u8; PROOF_SECRET_BYTES],
    ) -> Result<BrowserLeasePayload, LeaseError> {
        self.verify_at(signed_lease, secret, unix_now_secs())
    }

    /// Verify a wire-encoded signed lease and connection secret at an explicit Unix timestamp.
    ///
    /// # Errors
    /// Returns a [`LeaseError`] if signature, scope, lifetime, connection proof, or replay fails.
    pub fn verify_at(
        &self,
        signed_lease: &[u8],
        secret: &[u8; PROOF_SECRET_BYTES],
        now_secs: i64,
    ) -> Result<BrowserLeasePayload, LeaseError> {
        if signed_lease.len() < 2 + SIGNATURE_BYTES || signed_lease.len() > MAX_SIGNED_LEASE_BYTES {
            return Err(LeaseError::Malformed);
        }
        let payload_len = usize::from(u16::from_be_bytes([signed_lease[0], signed_lease[1]]));
        if 2 + payload_len + SIGNATURE_BYTES != signed_lease.len() {
            return Err(LeaseError::Malformed);
        }
        let payload_bytes = &signed_lease[2..2 + payload_len];
        let signature: [u8; SIGNATURE_BYTES] = signed_lease[2 + payload_len..]
            .try_into()
            .map_err(|_| LeaseError::Malformed)?;

        // 1. Verify the coordinator's composite signature before trusting any claim.
        self.issuer_public_key
            .verify(
                LEASE_SIGNATURE_CONTEXT,
                payload_bytes,
                &Signature::from_bytes(signature),
            )
            .map_err(|_| LeaseError::InvalidSignature)?;

        // 2. Decode and check scope and lifetime.
        let payload = BrowserLeasePayload::decode(payload_bytes)?;
        if payload.deployment_id != self.deployment_id
            || payload.relay_audience != self.relay_audience
        {
            return Err(LeaseError::ScopeMismatch);
        }
        let ttl = payload.expires_at.saturating_sub(payload.issued_at);
        if payload.expires_at <= now_secs
            || payload.issued_at > now_secs.saturating_add(MAX_CLOCK_SKEW_SECS)
            || ttl <= 0
            || ttl > MAX_LEASE_TTL_SECS
        {
            return Err(LeaseError::Expired);
        }

        // 3. The revealed secret must hash to the signed commitment. Comparing two digests leaks
        //    nothing useful through timing: learning a prefix of SHA-256 of one's own guess does
        //    not help find a preimage of a different digest.
        if proof_commitment(secret) != payload.proof_commitment {
            return Err(LeaseError::InvalidConnectionProof);
        }

        // 4. Enforce single-use `lease_id` in the bounded replay table with a monotonic prune floor.
        let mut table = self
            .replay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let effective_now = now_secs.max(table.prune_floor);
        table.prune_floor = effective_now;
        table.entries.retain(|_, expiry| *expiry > effective_now);
        if table.entries.contains_key(&payload.lease_id) {
            return Err(LeaseError::Replayed);
        }
        if table.entries.len() >= MAX_REPLAY_ENTRIES {
            return Err(LeaseError::ReplayCacheFull);
        }
        table.entries.insert(payload.lease_id, payload.expires_at);
        drop(table);

        Ok(payload)
    }
}

/// Generate a fresh random connection secret, as a browser does with Web Crypto.
///
/// Native callers (tests and future native relay clients) use this; the browser draws its secret
/// with `crypto.getRandomValues`.
///
/// # Errors
/// Returns an I/O error if the OS random source fails.
pub fn random_connection_secret() -> std::io::Result<[u8; PROOF_SECRET_BYTES]> {
    let mut out = [0_u8; PROOF_SECRET_BYTES];
    getrandom::fill(&mut out)
        .map_err(|_| std::io::Error::other("failed to draw a connection secret"))?;
    Ok(out)
}

/// Current wall-clock time in Unix seconds.
fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

/// Unit tests for composite browser relay lease issuance, verification, and replay refusal.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Issue a 60-second lease for fixed IDs bound to `secret`'s commitment.
    fn issue_for(
        issuer: &BrowserLeaseIssuer,
        secret: &[u8; PROOF_SECRET_BYTES],
    ) -> (BrowserLeasePayload, Vec<u8>) {
        issuer
            .issue(
                [0xaa; 16],
                [0xab; 16],
                HostId([0xbb; 16]),
                [0xcc; 16],
                HostId([1; 16]),
                [2; 32],
                proof_commitment(secret),
                60,
            )
            .unwrap()
    }

    /// Check the relay's side of the browser framing against the vectors the browser peer core
    /// and the tab also test (contracts/vectors/browser-relay/framing-v1.json, #899 U8-1): the
    /// admission layout and lease bound, the `Link` request and the notices this relay encodes,
    /// and the stream frame bounds.
    #[test]
    fn browser_framing_matches_the_shared_vectors() {
        use crate::{
            stream::DATAGRAM_MAX,
            wire::{self, LinkId, Notice, Request, Token},
        };
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../contracts/vectors/browser-relay/framing-v1.json"
        ))
        .unwrap();
        let hex = |key: &str| -> Vec<u8> {
            let text = doc[key].as_str().unwrap();
            (0..text.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
                .collect()
        };
        let frame = |kind: u8, body: &[u8]| -> Vec<u8> {
            let mut out = vec![kind];
            out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
            out.extend_from_slice(body);
            out
        };
        let token = Token(hex("pair_token_hex").try_into().unwrap());
        let id = LinkId(u32::try_from(doc["link_id"].as_u64().unwrap()).unwrap());

        // Admission: [HANDSHAKE_LEASE][u16 BE len][lease][secret], answered by HANDSHAKE_ADMITTED.
        let (lease, secret) = (hex("signed_lease_hex"), hex("connection_secret_hex"));
        let mut admission = vec![HANDSHAKE_LEASE];
        admission.extend_from_slice(&u16::try_from(lease.len()).unwrap().to_be_bytes());
        admission.extend_from_slice(&lease);
        admission.extend_from_slice(&secret);
        assert_eq!(admission, hex("admission_hex"));
        assert_eq!(
            proof_commitment(&secret.try_into().unwrap()).to_vec(),
            hex("commitment_hex")
        );
        assert_eq!(
            doc["max_signed_lease_bytes"].as_u64(),
            u64::try_from(MAX_SIGNED_LEASE_BYTES).ok()
        );

        // Control frames carry the same bytes as the QUIC control stream.
        assert_eq!(
            frame(0, &Request::Link(token).encode()),
            hex("link_request_hex")
        );
        let (linked, len) = Notice::Linked { token, id }.encode();
        assert_eq!(frame(0, &linked[..len]), hex("linked_frame_hex"));
        let (unlinked, len) = Notice::Unlinked { token }.encode();
        assert_eq!(frame(0, &unlinked[..len]), hex("unlinked_frame_hex"));
        assert_eq!(
            doc["max_control_bytes"].as_u64(),
            u64::try_from(wire::MAX_MESSAGE).ok()
        );

        // Datagram frames: [u32 BE link id][payload], split by the relay's own parser.
        let datagram = hex("datagram_frame_hex");
        let (got_id, payload) = wire::split(&datagram[3..]).unwrap();
        assert_eq!(got_id, id);
        assert_eq!(payload, hex("datagram_payload_hex"));
        assert_eq!(
            doc["max_datagram_bytes"].as_u64(),
            u64::try_from(DATAGRAM_MAX).ok()
        );
        assert_eq!(
            hex("relay_stream_hex"),
            [
                [HANDSHAKE_ADMITTED].as_slice(),
                hex("linked_frame_hex").as_slice(),
                datagram.as_slice(),
                hex("unlinked_frame_hex").as_slice(),
            ]
            .concat()
        );
    }

    /// Check `proof_commitment` against the fixed vectors the browser also tests
    /// (contracts/vectors/browser-relay/proof-commitment-v2.json), so the relay and the browser
    /// cannot drift apart on the domain or the hash input order.
    #[test]
    fn proof_commitment_matches_the_shared_vectors() {
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../contracts/vectors/browser-relay/proof-commitment-v2.json"
        ))
        .unwrap();
        assert_eq!(doc["domain"].as_str().unwrap().as_bytes(), PROOF_DOMAIN);
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 3, "the file holds at least three vectors");
        for vector in vectors {
            let decode = |key: &str| -> [u8; 32] {
                let text = vector[key].as_str().unwrap();
                let mut out = [0_u8; 32];
                assert_eq!(text.len(), 64, "{key} is 32 bytes of hex");
                for (i, byte) in out.iter_mut().enumerate() {
                    *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
                }
                out
            };
            assert_eq!(
                proof_commitment(&decode("secret_hex")),
                decode("commitment_hex"),
                "{}",
                vector["name"]
            );
        }
    }

    /// Verify a valid signed lease admits once and refuses replay of the same lease and secret.
    #[test]
    fn valid_lease_admits_once_and_refuses_replay() {
        let issuer = BrowserLeaseIssuer::generate([7; 16], "relay.test".to_owned()).unwrap();
        let verifier = issuer.verifier();
        let secret = random_connection_secret().unwrap();
        let (payload, lease_wire) = issue_for(&issuer, &secret);
        assert!(lease_wire.len() <= MAX_SIGNED_LEASE_BYTES);

        let admitted = verifier.verify(&lease_wire, &secret).unwrap();
        assert_eq!(admitted, payload);
        assert_eq!(
            verifier.verify(&lease_wire, &secret),
            Err(LeaseError::Replayed)
        );
    }

    /// Verify unsigned, tampered, wrong-issuer, half-signed, expired, wrong-secret and
    /// wrong-audience leases are refused.
    #[test]
    fn unsigned_tampered_expired_and_wrong_secret_leases_are_refused() {
        let issuer = BrowserLeaseIssuer::generate([9; 16], "relay.test".to_owned()).unwrap();
        let verifier = issuer.verifier();
        let secret = random_connection_secret().unwrap();
        let (payload, mut lease_wire) = issue_for(&issuer, &secret);
        let sig_start = lease_wire.len() - SIGNATURE_BYTES;

        // A zeroed signature is refused.
        let mut unsigned = lease_wire.clone();
        unsigned[sig_start..].fill(0);
        assert_eq!(
            verifier.verify(&unsigned, &secret),
            Err(LeaseError::InvalidSignature)
        );

        // Only the Ed25519 half (the last 64 bytes) intact is refused: both halves must verify.
        let mut ed_only = lease_wire.clone();
        ed_only[sig_start..sig_start + 16].fill(0);
        assert_eq!(
            verifier.verify(&ed_only, &secret),
            Err(LeaseError::InvalidSignature)
        );

        // Only the ML-DSA half intact is refused.
        let mut ml_only = lease_wire.clone();
        let last = ml_only.len() - 1;
        ml_only[last] ^= 0x01;
        assert_eq!(
            verifier.verify(&ml_only, &secret),
            Err(LeaseError::InvalidSignature)
        );

        // A lease signed by another coordinator is refused.
        let other_issuer = BrowserLeaseIssuer::generate([9; 16], "relay.test".to_owned()).unwrap();
        let (_, foreign) = issue_for(&other_issuer, &secret);
        assert_eq!(
            verifier.verify(&foreign, &secret),
            Err(LeaseError::InvalidSignature)
        );

        // A tampered payload byte is refused.
        lease_wire[4] ^= 0xff;
        assert_eq!(
            verifier.verify(&lease_wire, &secret),
            Err(LeaseError::InvalidSignature)
        );
        lease_wire[4] ^= 0xff;

        // A wrong connection secret is refused and does not consume the lease.
        let mut wrong = secret;
        wrong[0] ^= 0x01;
        assert_eq!(
            verifier.verify(&lease_wire, &wrong),
            Err(LeaseError::InvalidConnectionProof)
        );

        // An expired lease is refused.
        assert_eq!(
            verifier.verify_at(&lease_wire, &secret, payload.expires_at + 1),
            Err(LeaseError::Expired)
        );

        // A wrong audience is refused.
        let other_verifier =
            BrowserLeaseVerifier::new(&issuer.public_key(), [9; 16], "other.test".to_owned())
                .unwrap();
        assert_eq!(
            other_verifier.verify(&lease_wire, &secret),
            Err(LeaseError::ScopeMismatch)
        );

        // The genuine pair still admits after all the refusals above.
        assert_eq!(verifier.verify(&lease_wire, &secret).unwrap(), payload);
    }
}
