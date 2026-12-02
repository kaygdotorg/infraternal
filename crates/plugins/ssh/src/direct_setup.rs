//! Carries only public enrollment coordinates between a CLI installer and its server.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// CLI setup uses a bearer-only socket that never accepts SSH credentials.
pub const PATH: &str = "/v1/bootstrap/direct/ws";

/// The attempt identity and exact signed release selected by the server.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseReference {
    /// Server-assigned host identity, also used by the target's install journal.
    pub host_id: Uuid,
    /// Signed-in person who owns this setup attempt.
    pub person_id: String,
    /// Exact version, resolved on the target against pinned release keys.
    pub version: String,
}

/// Public data needed to bind one invitation to a key generated on the target.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetupTarget {
    /// Human-entered destination for the joined machine's record.
    pub address: String,
    /// Explicit request to install as root.
    pub root: bool,
    /// Bounded public probe record, parsed again before issuing the invitation.
    pub check: String,
}

/// SHA-256 of the public key prepared after the target verifies the release.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JoinRequest {
    /// Digest bound to this socket's pending host identity.
    pub key_digest: [u8; 32],
}

/// Maximum cumulative public bytes the target can save while staging a release.
pub const MAX_STAGING_BYTES: u64 = 134_217_728 + 65_536 + 1024 + 128;

/// Advances the coordinator's staging deadline after the target reports saved bytes.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StagingProgress {
    /// Cumulative validated download bytes from the current target transaction.
    pub saved_bytes: u64,
}

/// Query a prior attempt without reissuing an invitation or obtaining credentials.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeRequest {
    /// Exact coordinator-assigned identity saved before any target write.
    pub host_id: Uuid,
    /// Original person from the coordinator's release reference.
    pub person_id: String,
    /// Match the same SSH address recorded for this attempt.
    pub address: String,
}

/// The coordinator's durable decision for an exact setup.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Completion {
    /// The target may remove its rollback journal.
    Complete,
    /// Keep the target journal while the server still owns provisional authority.
    Pending,
    /// The matching join was retired.
    Retired,
    /// The original person never registered an invitation for this host ID.
    Unregistered,
    /// The request does not match the signed-in person or recorded coordinates.
    Unmatched,
}

/// Validate the public-only join request schema.
#[cfg(test)]
mod tests {
    use super::*;

    /// Even a valid join record cannot carry one-use SSH credentials.
    #[test]
    fn the_join_record_rejects_ssh_credentials() {
        let record = SetupTarget {
            address: "operator@host".to_owned(),
            root: false,
            check: String::new(),
        };
        let mut encoded = serde_json::to_value(record).unwrap();
        assert!(serde_json::from_value::<SetupTarget>(encoded.clone()).is_ok());
        encoded["auth_once"] = serde_json::json!({"password":"fixture"});
        assert!(serde_json::from_value::<SetupTarget>(encoded).is_err());
    }
}
