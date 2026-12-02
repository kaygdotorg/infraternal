//! Short-lived Ed25519-signed relay admission leases for browser mesh peers (D163, #580).
//!
//! Native hosts authenticate to the relay with a deployment-CA mutual TLS leaf. Browsers cannot
//! present custom deployment-CA client certificates on WebSockets, so the coordinator issues a
//! short-lived signed [`BrowserLeasePayload`] bound to the browser's `WireGuard` public key and an
//! ephemeral Ed25519 challenge-signing key.
//!
//! On connect, the relay sends a fresh 32-byte random challenge. The browser replies with the
//! signed lease and an Ed25519 signature over [`CHALLENGE_DOMAIN`] concatenated with the challenge
//! and the lease's unique `lease_id`. The relay checks:
//! 1. The lease signature against the coordinator's Ed25519 lease-signing public key.
//! 2. The deployment ID, relay audience, clock skew, and short TTL.
//! 3. The browser's challenge signature against `sign_public_key`.
//! 4. That `lease_id` has never been used before (bounded replay table, fail-closed when full).

use crate::wire::HostId;
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey},
};
use std::{
    collections::HashMap,
    fmt,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

/// Wire version of the canonical browser relay lease payload.
pub const LEASE_VERSION: u8 = 1;

/// Domain separation prefix signed by the coordinator's Ed25519 lease-signing key.
pub const LEASE_PURPOSE: &[u8] = b"infraternal.browser.relay.lease.v1";

/// Domain separation prefix signed by the browser's Ed25519 connection key on each connect.
pub const CHALLENGE_DOMAIN: &[u8] = b"infraternal.browser.relay.challenge.v1";

/// Maximum relay audience length in bytes.
pub const MAX_AUDIENCE_LEN: usize = 255;

/// Maximum allowed lease lifetime in seconds (5 minutes).
pub const MAX_LEASE_TTL_SECS: i64 = 300;

/// Maximum tolerated forward clock skew on `issued_at` in seconds.
pub const MAX_CLOCK_SKEW_SECS: i64 = 60;

/// Maximum wire size of a serialized signed lease (2-byte length + payload + 64-byte signature).
pub const MAX_SIGNED_LEASE_BYTES: usize = 512;

/// Maximum active `lease_id` entries retained in the replay table.
const MAX_REPLAY_ENTRIES: usize = 16_384;

/// Handshake message tag: relay to browser, carrying 32-byte random challenge.
pub const HANDSHAKE_CHALLENGE: u8 = 0x01;

/// Handshake message tag: browser to relay, carrying `[u16 BE lease_len][lease][64B sig]`.
pub const HANDSHAKE_RESPONSE: u8 = 0x02;

/// Handshake message tag: relay to browser, signalling admission into the relay registry.
pub const HANDSHAKE_ADMITTED: u8 = 0x03;

/// Why a browser relay lease or challenge proof was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseError {
    /// Wire encoding was truncated, trailing, or had an unsupported version.
    Malformed,
    /// The coordinator's Ed25519 signature over the lease was missing or invalid.
    InvalidSignature,
    /// The lease belongs to a different deployment or relay audience.
    ScopeMismatch,
    /// The lease is expired, issued too far in the future, or has an invalid lifetime.
    Expired,
    /// The browser's Ed25519 signature over the connection challenge did not match the lease.
    InvalidChallengeProof,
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
            Self::InvalidChallengeProof => formatter.write_str("invalid challenge proof"),
            Self::Replayed => formatter.write_str("lease already used"),
            Self::ReplayCacheFull => formatter.write_str("replay cache full"),
        }
    }
}

impl std::error::Error for LeaseError {}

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
    /// Browser's 32-byte Ed25519 public key used to sign the connection challenge.
    pub sign_public_key: [u8; 32],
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
        let mut out = Vec::with_capacity(
            1 + 16 + 2 + audience.len() + 16 + 16 + 16 + 16 + 16 + 32 + 32 + 16 + 16,
        );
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
        out.extend_from_slice(&self.sign_public_key);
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
        let fixed_after_audience = 16 + 16 + 16 + 16 + 16 + 32 + 32 + 16 + 8 + 8;
        let expected_len = 19 + audience_len + fixed_after_audience;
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
        let mut sign_public_key = [0_u8; 32];
        sign_public_key.copy_from_slice(&tail[112..144]);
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
            sign_public_key,
            lease_id,
            issued_at,
            expires_at,
        })
    }
}

/// Ed25519 issuer held by the coordinator to sign short-lived browser relay leases.
pub struct BrowserLeaseIssuer {
    key_pair: Ed25519KeyPair,
    public_key: [u8; 32],
    deployment_id: [u8; 16],
    relay_audience: String,
    rng: SystemRandom,
}

impl BrowserLeaseIssuer {
    /// Generate a fresh Ed25519 lease-signing key pair for a deployment and relay audience.
    ///
    /// # Errors
    /// Returns an I/O error if the OS random source or key generation fails.
    pub fn generate(deployment_id: [u8; 16], relay_audience: String) -> std::io::Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| std::io::Error::other("failed to generate browser lease signing key"))?;
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| std::io::Error::other("failed to load browser lease signing key"))?;
        let public_key: [u8; 32] = key_pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| std::io::Error::other("unexpected Ed25519 public key length"))?;
        Ok(Self {
            key_pair,
            public_key,
            deployment_id,
            relay_audience,
            rng,
        })
    }

    /// Return the 32-byte Ed25519 public key used by the relay to verify issued leases.
    #[must_use]
    pub const fn public_key(&self) -> [u8; 32] {
        self.public_key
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
    #[must_use]
    pub fn verifier(&self) -> BrowserLeaseVerifier {
        BrowserLeaseVerifier::new(
            self.public_key,
            self.deployment_id,
            self.relay_audience.clone(),
        )
    }

    /// Sign a fresh browser relay lease with a random `lease_id` and `ttl_secs` lifetime, bound to
    /// one authenticated `account_id`, one authorized `target_host_id`, and one `pair_token`.
    ///
    /// Returns both the decoded [`BrowserLeasePayload`] and its wire-encoded signed bytes
    /// (`[u16 BE payload_len][payload][64B signature]`).
    ///
    /// # Errors
    /// Returns [`LeaseError::Malformed`] if `ttl_secs` is outside `1..=MAX_LEASE_TTL_SECS` or
    /// the payload cannot be encoded.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &self,
        account_id: [u8; 16],
        session_id: [u8; 16],
        target_host_id: HostId,
        pair_token: [u8; 16],
        peer_id: HostId,
        wg_public_key: [u8; 32],
        sign_public_key: [u8; 32],
        ttl_secs: i64,
    ) -> Result<(BrowserLeasePayload, Vec<u8>), LeaseError> {
        if !(1..=MAX_LEASE_TTL_SECS).contains(&ttl_secs) {
            return Err(LeaseError::Malformed);
        }
        let mut lease_id = [0_u8; 16];
        self.rng
            .fill(&mut lease_id)
            .map_err(|_| LeaseError::Malformed)?;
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
            sign_public_key,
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
    /// Returns [`LeaseError::Malformed`] if the payload fails encoding.
    pub fn sign_payload(&self, payload: &BrowserLeasePayload) -> Result<Vec<u8>, LeaseError> {
        let encoded = payload.encode()?;
        let mut message = Vec::with_capacity(LEASE_PURPOSE.len() + encoded.len());
        message.extend_from_slice(LEASE_PURPOSE);
        message.extend_from_slice(&encoded);
        let signature = self.key_pair.sign(&message);
        let payload_len = u16::try_from(encoded.len()).map_err(|_| LeaseError::Malformed)?;
        let mut wire = Vec::with_capacity(2 + encoded.len() + 64);
        wire.extend_from_slice(&payload_len.to_be_bytes());
        wire.extend_from_slice(&encoded);
        wire.extend_from_slice(signature.as_ref());
        Ok(wire)
    }
}

/// Replay table protected by a monotonic prune floor so wall-clock jumps cannot evict live leases.
struct ReplayTable {
    entries: HashMap<[u8; 16], i64>,
    prune_floor: i64,
}

/// Relay-side verifier enforcing signature, scope, expiry, challenge proof, and single-use replay.
pub struct BrowserLeaseVerifier {
    issuer_public_key: [u8; 32],
    deployment_id: [u8; 16],
    relay_audience: String,
    replay: Mutex<ReplayTable>,
}

impl BrowserLeaseVerifier {
    /// Create a verifier for leases signed by `issuer_public_key` for one deployment and audience.
    #[must_use]
    pub fn new(
        issuer_public_key: [u8; 32],
        deployment_id: [u8; 16],
        relay_audience: String,
    ) -> Self {
        Self {
            issuer_public_key,
            deployment_id,
            relay_audience,
            replay: Mutex::new(ReplayTable {
                entries: HashMap::new(),
                prune_floor: 0,
            }),
        }
    }

    /// Verify a wire-encoded signed lease and the browser's challenge signature at the current time.
    ///
    /// # Errors
    /// Returns a [`LeaseError`] describing why admission was refused.
    pub fn verify(
        &self,
        signed_lease: &[u8],
        challenge: &[u8; 32],
        challenge_signature: &[u8; 64],
    ) -> Result<BrowserLeasePayload, LeaseError> {
        self.verify_at(
            signed_lease,
            challenge,
            challenge_signature,
            unix_now_secs(),
        )
    }

    /// Verify a wire-encoded signed lease and challenge signature at an explicit Unix timestamp.
    ///
    /// # Errors
    /// Returns a [`LeaseError`] if signature, scope, lifetime, challenge proof, or replay fails.
    pub fn verify_at(
        &self,
        signed_lease: &[u8],
        challenge: &[u8; 32],
        challenge_signature: &[u8; 64],
        now_secs: i64,
    ) -> Result<BrowserLeasePayload, LeaseError> {
        if signed_lease.len() < 2 + 64 || signed_lease.len() > MAX_SIGNED_LEASE_BYTES {
            return Err(LeaseError::Malformed);
        }
        let payload_len = usize::from(u16::from_be_bytes([signed_lease[0], signed_lease[1]]));
        if 2 + payload_len + 64 != signed_lease.len() {
            return Err(LeaseError::Malformed);
        }
        let payload_bytes = &signed_lease[2..2 + payload_len];
        let sig_bytes = &signed_lease[2 + payload_len..];

        // 1. Verify coordinator signature before trusting any claim in the payload.
        let mut signed_msg = Vec::with_capacity(LEASE_PURPOSE.len() + payload_bytes.len());
        signed_msg.extend_from_slice(LEASE_PURPOSE);
        signed_msg.extend_from_slice(payload_bytes);
        UnparsedPublicKey::new(&ED25519, &self.issuer_public_key)
            .verify(&signed_msg, sig_bytes)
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

        // 3. Verify browser possession of `sign_public_key` on the fresh connection challenge.
        let challenge_msg = challenge_signing_input(challenge, &payload.lease_id);
        UnparsedPublicKey::new(&ED25519, &payload.sign_public_key)
            .verify(&challenge_msg, challenge_signature)
            .map_err(|_| LeaseError::InvalidChallengeProof)?;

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

/// Build the exact bytes the browser signs with its Ed25519 connection key to answer a challenge.
#[must_use]
pub fn challenge_signing_input(challenge: &[u8; 32], lease_id: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CHALLENGE_DOMAIN.len() + 32 + 16);
    out.extend_from_slice(CHALLENGE_DOMAIN);
    out.extend_from_slice(challenge);
    out.extend_from_slice(lease_id);
    out
}

/// Generate a fresh 32-byte random challenge for a browser relay connection.
///
/// # Errors
/// Returns an I/O error if the OS random source fails.
pub fn random_challenge() -> std::io::Result<[u8; 32]> {
    let mut out = [0_u8; 32];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| std::io::Error::other("failed to draw relay challenge bytes"))?;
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

/// Unit tests for Ed25519 browser relay lease issuance, verification, and replay refusal.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Generate an ephemeral browser Ed25519 signing key pair and its 32-byte public key.
    fn browser_signer() -> (Ed25519KeyPair, [u8; 32]) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_key: [u8; 32] = pair.public_key().as_ref().try_into().unwrap();
        (pair, pub_key)
    }

    /// Sign a relay challenge bound to `lease_id` using `pair`.
    fn sign_challenge(
        pair: &Ed25519KeyPair,
        challenge: &[u8; 32],
        lease_id: &[u8; 16],
    ) -> [u8; 64] {
        let msg = challenge_signing_input(challenge, lease_id);
        pair.sign(&msg).as_ref().try_into().unwrap()
    }

    /// Verify a valid signed lease admits once and refuses replay with a fresh challenge.
    #[test]
    fn valid_lease_admits_once_and_refuses_replay() {
        let issuer = BrowserLeaseIssuer::generate([7; 16], "relay.test".to_owned()).unwrap();
        let verifier = issuer.verifier();
        let (signer, sign_pub) = browser_signer();
        let (payload, lease_wire) = issuer
            .issue(
                [0xaa; 16],
                [0xab; 16],
                HostId([0xbb; 16]),
                [0xcc; 16],
                HostId([1; 16]),
                [2; 32],
                sign_pub,
                60,
            )
            .unwrap();

        let c1 = random_challenge().unwrap();
        let s1 = sign_challenge(&signer, &c1, &payload.lease_id);
        let admitted = verifier.verify(&lease_wire, &c1, &s1).unwrap();
        assert_eq!(admitted, payload);

        // Replaying the exact same lease with a new challenge is refused.
        let c2 = random_challenge().unwrap();
        let s2 = sign_challenge(&signer, &c2, &payload.lease_id);
        assert_eq!(
            verifier.verify(&lease_wire, &c2, &s2),
            Err(LeaseError::Replayed)
        );
    }

    /// Verify unsigned, tampered, expired, and wrong-signer leases are refused.
    #[test]
    fn unsigned_tampered_expired_and_wrong_challenge_leases_are_refused() {
        let issuer = BrowserLeaseIssuer::generate([9; 16], "relay.test".to_owned()).unwrap();
        let verifier = issuer.verifier();
        let (signer, sign_pub) = browser_signer();
        let (other_signer, _) = browser_signer();
        let (payload, mut lease_wire) = issuer
            .issue(
                [0xaa; 16],
                [0xab; 16],
                HostId([0xbb; 16]),
                [0xcc; 16],
                HostId([3; 16]),
                [4; 32],
                sign_pub,
                60,
            )
            .unwrap();
        let challenge = random_challenge().unwrap();
        let sig = sign_challenge(&signer, &challenge, &payload.lease_id);

        // Unsigned / zeroed signature is refused.
        let mut unsigned = lease_wire.clone();
        let sig_start = unsigned.len() - 64;
        unsigned[sig_start..].fill(0);
        assert_eq!(
            verifier.verify(&unsigned, &challenge, &sig),
            Err(LeaseError::InvalidSignature)
        );

        // Tampered payload byte is refused.
        lease_wire[4] ^= 0xff;
        assert_eq!(
            verifier.verify(&lease_wire, &challenge, &sig),
            Err(LeaseError::InvalidSignature)
        );
        lease_wire[4] ^= 0xff;

        // Wrong challenge signer is refused.
        let wrong_sig = sign_challenge(&other_signer, &challenge, &payload.lease_id);
        assert_eq!(
            verifier.verify(&lease_wire, &challenge, &wrong_sig),
            Err(LeaseError::InvalidChallengeProof)
        );

        // Expired lease is refused.
        assert_eq!(
            verifier.verify_at(&lease_wire, &challenge, &sig, payload.expires_at + 1),
            Err(LeaseError::Expired)
        );

        // Wrong audience is refused.
        let other_verifier =
            BrowserLeaseVerifier::new(issuer.public_key(), [9; 16], "other.test".to_owned());
        assert_eq!(
            other_verifier.verify(&lease_wire, &challenge, &sig),
            Err(LeaseError::ScopeMismatch)
        );
    }
}
