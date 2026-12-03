//! Device approval bytes checked by the credential proxy before activating a grant.

use crate::proxy_policy::{Account, GrantScope, HostApproval, HostDecisionStamp};
use serde::{Deserialize, Serialize};

/// Domain for device-approved credential proxy scopes.
pub const CONTEXT: &str = "infraternal/credential-proxy/device-approval/v1";

/// Public approval proof forwarded from the approving device.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceApproval {
    /// Identifier the proxy resolves against its trusted device keys.
    pub device: String,
    /// Encoded composite signature. The verifier checks the exact algorithm and length.
    pub signature: String,
}

impl DeviceApproval {
    /// Bound the proof before it crosses storage and mesh message boundaries.
    #[must_use]
    pub fn is_bounded(&self) -> bool {
        self.device.len() <= 64
            && crate::auth::is_safe_identifier(&self.device)
            && !self.signature.is_empty()
            && self.signature.len() <= 4608
            && self
                .signature
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    }
}

/// Resolves a locally trusted device and verifies both parts of its signature.
///
/// The device key comes from trusted enrollment at the proxy. The forwarded
/// approval carries only a device ID and signature.
pub trait DeviceVerifier: Send + Sync {
    /// Check the signature over exactly these canonical approval bytes.
    fn verify(&self, context: &str, approved: &[u8], proof: &DeviceApproval) -> bool;
}

/// Fixed JSON field names and order for version one of the signing payload.
#[derive(Serialize)]
struct SignedScope<'a> {
    /// Exact grant ID.
    id: [u8; 16],
    /// Mesh node that can serve the grant.
    proxy_node: u64,
    /// The approved proxy TLS identity.
    proxy_identity: &'a Option<String>,
    /// Caller machine and Unix user.
    account: &'a Account,
    /// Key released to the proxy sender.
    key_name: &'a str,
    /// Exclusive expiry, if one was set.
    expires_at: Option<i64>,
    /// Public verifier for the private renewal proof.
    renewal_verifier: [u8; 32],
    /// Any origin decision selected by the device.
    host_approval: &'a Option<HostApproval>,
    /// Order and exclusive deadline displayed to and approved by the device.
    host_decision: Option<HostDecisionStamp>,
}

/// Encode the exact policy the device approves, including the host decision stamp.
///
/// # Errors
/// Returns a serialization error if the scope cannot be encoded.
pub fn approval_bytes(scope: &GrantScope) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&SignedScope {
        id: scope.id,
        proxy_node: scope.proxy_node,
        proxy_identity: &scope.proxy_identity,
        account: &scope.account,
        key_name: &scope.key_name,
        expires_at: scope.expires_at,
        renewal_verifier: scope.renewal_verifier,
        host_approval: &scope.host_approval,
        host_decision: scope.host_decision,
    })
}
