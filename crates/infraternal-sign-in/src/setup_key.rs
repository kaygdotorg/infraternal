//! Wire form of an API key that carries the machine-join permission (D370, D449).

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Product key prefix for secret scanners and input validation.
const PREFIX: &str = "ifk_";
/// The version byte makes the credential's fixed-width fields unambiguous.
const VERSION: u8 = 1;
/// Byte lengths of all fields including the typo checksum.
const BYTES: usize = 1 + 16 + 32 + 32 + 64 + 32 + 4;
/// Base64url text omits padding.
const ENCODED_BYTES: usize = (BYTES * 8).div_ceil(6);

/// The installer submits a machine proof over this exact record to the keeper.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    /// An exact retry reuses this identifier.
    pub request_id: Uuid,
    /// Canonical `MachineRecord` bytes, encoded as unpadded base64url.
    pub record: String,
    /// Composite proof over the deployment, policy ID, request ID and record.
    pub proof: String,
    /// An inventory label shown with this machine after a committed admission.
    pub hostname: String,
}

/// The ordered change. The native installer verifies its ancestry from the pinned roster.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimReceipt {
    /// Committed generation, for syncing to the full roster.
    pub generation: u64,
    /// The exact keeper-countersigned roster delta, as unpadded base64url.
    pub change: String,
}

/// The verifier's starting point, supplied through the same private channel as the key.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct EnrollmentPin {
    /// The roster deployment identifier.
    pub deployment: [u8; 32],
    /// The exact trusted genesis digest.
    pub genesis: [u8; 64],
    /// Digest of the HTTPS origin that may receive the bearer.
    pub origin: [u8; 32],
}

impl EnrollmentPin {
    /// Make a pin from the trusted device's roster and canonical HTTPS origin.
    #[must_use]
    pub fn new(deployment: [u8; 32], genesis: [u8; 64], origin: &str) -> Self {
        Self {
            deployment,
            genesis,
            origin: origin_digest(origin),
        }
    }

    /// Check the origin before giving its server a bearer.
    #[must_use]
    pub fn matches_origin(&self, origin: &str) -> bool {
        self.origin == origin_digest(origin)
    }
}

/// One join-scoped API key. This type has no diagnostic representation.
pub struct SetupKey {
    /// Identifier of the committed setup policy.
    pub policy_id: Uuid,
    /// The trusted starting point for verifying the response.
    pub pin: EnrollmentPin,
    /// Only this value opens the commitment inside the keeper.
    secret: Zeroizing<[u8; 32]>,
}

impl SetupKey {
    /// Assemble the key on the administrator's trusted device. Keep its encoded form private.
    #[must_use]
    pub fn new(policy_id: Uuid, pin: EnrollmentPin, secret: Zeroizing<[u8; 32]>) -> Self {
        Self {
            policy_id,
            pin,
            secret,
        }
    }

    /// Encode the one credential accepted by the API and the unattended installer.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new([0; BYTES]);
        bytes[0] = VERSION;
        bytes[1..17].copy_from_slice(self.policy_id.as_bytes());
        bytes[17..49].copy_from_slice(&self.pin.deployment);
        bytes[49..81].copy_from_slice(&self.pin.origin);
        bytes[81..145].copy_from_slice(&self.pin.genesis);
        bytes[145..177].copy_from_slice(&*self.secret);
        let checksum = Sha256::digest(&bytes[..177]);
        bytes[177..].copy_from_slice(&checksum[..4]);
        let mut result = Zeroizing::new(String::with_capacity(PREFIX.len() + ENCODED_BYTES));
        result.push_str(PREFIX);
        URL_SAFE_NO_PAD.encode_string(bytes.as_slice(), &mut result);
        result
    }

    /// Check the fixed shape and checksum before hashing, database lookup or network I/O.
    /// The checksum catches mistakes. Only the keeper's signed commitment authenticates the key.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let encoded = value.strip_prefix(PREFIX)?;
        if encoded.len() != ENCODED_BYTES {
            return None;
        }
        let mut bytes = Zeroizing::new([0; BYTES + 2]);
        if URL_SAFE_NO_PAD.decode_slice(encoded, &mut *bytes).ok()? != BYTES
            || bytes[0] != VERSION
            || Sha256::digest(&bytes[..177])[..4] != bytes[177..BYTES]
        {
            return None;
        }
        Some(Self::new(
            Uuid::from_bytes(bytes[1..17].try_into().ok()?),
            EnrollmentPin {
                deployment: bytes[17..49].try_into().ok()?,
                origin: bytes[49..81].try_into().ok()?,
                genesis: bytes[81..145].try_into().ok()?,
            },
            Zeroizing::new(bytes[145..177].try_into().ok()?),
        ))
    }

    /// Move ownership of the secret to the keeper's secret type without logging it.
    #[must_use]
    pub fn into_secret(self) -> Zeroizing<[u8; 32]> {
        self.secret
    }
}

/// Tie the capability to the exact canonical origin, including any non-default port.
///
/// One copy for setup keys and the join link (contract `join-link.md` §6, #801): it lives in
/// the roster crate, which the browser approver also links, and is re-exported here.
pub use infraternal_roster::join_link::origin_digest;

/// Builders and installers share the exact encoding and reject typographical errors.
#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "the canonical key fixture must round trip"
)]
mod tests {
    use super::*;

    /// One key recovers the same policy, pin and secret, with no key text in error details.
    #[test]
    fn round_trip_and_checksum() {
        let origin = "https://test.example:8443";
        let policy = Uuid::from_u128(9);
        let pin = EnrollmentPin::new([1; 32], [2; 64], origin);
        let key = SetupKey::new(policy, pin, Zeroizing::new([3; 32]));
        let encoded = key.encode();
        let decoded = SetupKey::parse(&encoded).unwrap();
        assert_eq!(decoded.policy_id, policy);
        assert!(decoded.pin == pin);
        assert!(decoded.pin.matches_origin(origin));
        assert!(!decoded.pin.matches_origin("https://test.example"));
        let secret_matches = *decoded.into_secret() == [3; 32];
        assert!(secret_matches, "the fixture secret changed");
        let mut corrupt = encoded.as_bytes().to_vec();
        corrupt[10] = if corrupt[10] == b'A' { b'B' } else { b'A' };
        assert!(SetupKey::parse(std::str::from_utf8(&corrupt).unwrap()).is_none());
        assert!(SetupKey::parse(&encoded[..encoded.len() - 1]).is_none());
    }

    /// Setup keys and join links share one origin digest and one user code length (contract
    /// join-link §3 and §6): the join-link vector's origin digest checks here too.
    #[test]
    fn origin_digest_and_user_code_match_the_join_link() {
        let digest = origin_digest("https://mesh.example.org:8443");
        let hex = digest.iter().fold(String::new(), |mut out, b| {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
            out
        });
        assert_eq!(
            hex,
            "25fa808cead619bfdbba323a467b305a0537e3c49b1a168eb19712cba4e52811"
        );
        assert_eq!(
            crate::USER_CODE_LENGTH,
            infraternal_roster::join_link::USER_CODE_BYTES
        );
    }
}
