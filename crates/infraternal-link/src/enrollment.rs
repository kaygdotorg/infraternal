//! Shares unchanged enrollment wire models between server and node builds; no storage or signing is pulled into nodes [133][198], #190.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A host's immutable execution mode, bound into its invitation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Runs as the enrolled non-root user.
    Rootless,
    /// Runs as uid zero after explicit owner consent.
    Rootful,
    /// A phone or tablet that joins the mesh (#580). It has no uid and is never
    /// a place to run terminals or logins: the infraternal agent never runs on
    /// it, so nothing in the server may open a shell on it. Its identity key is
    /// P-256, held in the device's secure hardware.
    Device,
}

impl Mode {
    /// Canonical stored and serialized execution mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rootless => "rootless",
            Self::Rootful => "rootful",
            Self::Device => "device",
        }
    }
}

/// Public transport coordinates are selected by the server, never by a joining host.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinInvitation {
    /// Bound host authority.
    pub host_id: Uuid,
    /// Immutable privilege mode.
    pub mode: Mode,
    /// Bound execution uid from the trusted bootstrap probe. A `device` has no
    /// uid; it carries 0 here, and nothing reads it for that mode.
    pub execution_uid: u32,
    /// Public HTTPS origin used by both enrollment and the agent's WebSocket link.
    #[serde(default)]
    pub public_origin: String,
    /// One-time capability: pass privately through stdin, never print or log it.
    pub token: String,
    /// Base64url DER public CA pin for authenticated enrollment and leg B.
    pub ca_der: String,
    /// Optional independently pinned enrollment HTTPS certificate; legacy uses `ca_der`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https_der: Option<String>,
    /// Reverse-proxy HTTPS uses ordinary verified system roots instead of the internal CA.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub https_system_roots: bool,
    /// The server's direct QUIC listener, tried first after the join; the
    /// public HTTPS origin stays the fallback, so the port is never required
    /// (D196, D291). App-window lanes exist only on QUIC (#146). An unspecified
    /// IP (a listener bound to all addresses) means "the public origin's host".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<std::net::SocketAddr>,
    /// D168 identity authority name retained when the transport moves to a public HTTPS origin.
    #[serde(default)]
    pub server_name: String,
}

/// Canonical bounded enrollment body; adapter never forwards requested identity extensions.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinRequest {
    /// Host bound by the invitation.
    pub host_id: Uuid,
    /// Mode bound by the invitation.
    pub mode: Mode,
    /// Canonical 256-bit capability, not a URL parameter.
    pub token: String,
    /// Canonical base64url PKCS10 DER, at most 4096 decoded bytes.
    pub csr_der: String,
}

/// Committed public identity; the private host key never leaves its process.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinResponse {
    /// Base64url DER seven-day client certificate.
    pub certificate_der: String,
    /// Host's trusted enrolled uid. A `device` has none and answers 0, which
    /// clients ignore for that mode.
    pub execution_uid: u32,
}

/// Response header carrying a stable, content-free [`JoinRefusalReason`] code on join refusals (#669).
///
/// Carries only fixed `snake_case` codes from [`JoinRefusalReason`], never tokens, keys, hostnames,
/// or raw errors. Clients ignore unknown values so arbitrary text never reaches a terminal.
pub const JOIN_REASON_HEADER: &str = "infraternal-join-reason";

/// Stable, content-free reason codes for machine join refusals (#669).
///
/// Server-side codes are logged at `warn` level with the failing check and returned in
/// [`JOIN_REASON_HEADER`]. Client-side codes distinguish local validation, handoff, and
/// certificate-verification failures from server refusals so an operator knows where to act.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinRefusalReason {
    /// The invitation token is invalid, expired, consumed, or does not match the host or mode.
    InvitationInvalid,
    /// The `csr_der` field was not canonical unpadded base64url within the size bound.
    InvalidCsrEncoding,
    /// The CSR DER could not be parsed or did not match the invitation's key algorithm.
    InvalidCsr,
    /// The CSR's public key could not be extracted in the expected algorithm.
    InvalidPublicKey,
    /// The CSR's public key digest did not match the invitation's bound key digest.
    KeyMismatch,
    /// The server's certificate authority is cold-locked or unavailable to sign.
    CaLocked,
    /// The server's certificate authority refused to sign the host certificate.
    SigningFailed,
    /// The atomic database redemption of the invitation or successor token failed.
    RedeemFailed,
    /// The certificate committed, but immediate post-commit admission refused it.
    PostCommitAdmission,
    /// The server's per-source or global join admission limit was reached.
    RateLimited,
    /// The join request exceeded the server or client request timeout.
    RequestTimeout,
    /// The approved join mode and execution uid did not match.
    InvalidModeUid,
    /// The approved machine key fingerprint could not be decoded.
    InvalidKeyDigest,
    /// The approval poll token could not derive a valid receipt token.
    InvalidReceiptToken,
    /// The approving session expired or the requested host ID conflicted with an existing host.
    HostConflictOrSessionExpired,
    /// The server refused to persist the approved join receipt.
    ReceiptDenied,
    /// The server's SQLite database was temporarily unavailable.
    StorageUnavailable,
    /// The server's CA public issuer or HTTPS certificate metadata was unavailable.
    IssuerUnavailable,
    /// Remote enrollment routes are mounted in unavailable mode before trust is configured.
    RemoteUnavailable,
    /// The server's system clock could not be read.
    ServerClockError,
    /// Client check: the newly issued certificate's `notBefore` is in the future (local clock behind).
    CertificateNotYetValid,
    /// Client check: the newly issued certificate's `notAfter` is in the past (local clock ahead).
    CertificateExpired,
    /// Client check: the certificate did not verify against the invited CA.
    CertificateChainInvalid,
    /// Client check: the certificate did not certify this machine's private key.
    CertificateKeyMismatch,
    /// Client check: the server returned a different execution uid than requested.
    UidMismatch,
    /// Client check: the approval reply did not match the requested host, mode, uid, or origin.
    InvitationMismatch,
    /// Client check: the privileged install helper could not decode the handoff from `up`.
    HandoffInvalid,
    /// Client check: the privileged install helper was not running as root.
    HelperNotRoot,
    /// Client check: the HTTPS exchange to `/remote/join` failed before a status was read.
    HttpExchangeFailed,
    /// Client check: the server's 200 OK join reply could not be decoded as JSON.
    InvalidServerReply,
    /// Client check: an existing local identity file did not match the new join invitation.
    ExistingIdentityMismatch,
    /// Client check: the local `infraternal` executable path could not be resolved or verified.
    LocalExecutable,
}

impl JoinRefusalReason {
    /// Stable `snake_case` wire and log identifier for this refusal reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvitationInvalid => "invitation_invalid",
            Self::InvalidCsrEncoding => "invalid_csr_encoding",
            Self::InvalidCsr => "invalid_csr",
            Self::InvalidPublicKey => "invalid_public_key",
            Self::KeyMismatch => "key_mismatch",
            Self::CaLocked => "ca_locked",
            Self::SigningFailed => "signing_failed",
            Self::RedeemFailed => "redeem_failed",
            Self::PostCommitAdmission => "post_commit_admission",
            Self::RateLimited => "rate_limited",
            Self::RequestTimeout => "request_timeout",
            Self::InvalidModeUid => "invalid_mode_uid",
            Self::InvalidKeyDigest => "invalid_key_digest",
            Self::InvalidReceiptToken => "invalid_receipt_token",
            Self::HostConflictOrSessionExpired => "host_conflict_or_session_expired",
            Self::ReceiptDenied => "receipt_denied",
            Self::StorageUnavailable => "storage_unavailable",
            Self::IssuerUnavailable => "issuer_unavailable",
            Self::RemoteUnavailable => "remote_unavailable",
            Self::ServerClockError => "server_clock_error",
            Self::CertificateNotYetValid => "certificate_not_yet_valid",
            Self::CertificateExpired => "certificate_expired",
            Self::CertificateChainInvalid => "certificate_chain_invalid",
            Self::CertificateKeyMismatch => "certificate_key_mismatch",
            Self::UidMismatch => "uid_mismatch",
            Self::InvitationMismatch => "invitation_mismatch",
            Self::HandoffInvalid => "handoff_invalid",
            Self::HelperNotRoot => "helper_not_root",
            Self::HttpExchangeFailed => "http_exchange_failed",
            Self::InvalidServerReply => "invalid_server_reply",
            Self::ExistingIdentityMismatch => "existing_identity_mismatch",
            Self::LocalExecutable => "local_executable",
        }
    }

    /// Parse a wire header or helper marker value into a known reason code.
    /// Returns `None` for any unknown string so untrusted text is never echoed.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "invitation_invalid" => Some(Self::InvitationInvalid),
            "invalid_csr_encoding" => Some(Self::InvalidCsrEncoding),
            "invalid_csr" => Some(Self::InvalidCsr),
            "invalid_public_key" => Some(Self::InvalidPublicKey),
            "key_mismatch" => Some(Self::KeyMismatch),
            "ca_locked" => Some(Self::CaLocked),
            "signing_failed" => Some(Self::SigningFailed),
            "redeem_failed" => Some(Self::RedeemFailed),
            "post_commit_admission" => Some(Self::PostCommitAdmission),
            "rate_limited" => Some(Self::RateLimited),
            "request_timeout" => Some(Self::RequestTimeout),
            "invalid_mode_uid" => Some(Self::InvalidModeUid),
            "invalid_key_digest" => Some(Self::InvalidKeyDigest),
            "invalid_receipt_token" => Some(Self::InvalidReceiptToken),
            "host_conflict_or_session_expired" => Some(Self::HostConflictOrSessionExpired),
            "receipt_denied" => Some(Self::ReceiptDenied),
            "storage_unavailable" => Some(Self::StorageUnavailable),
            "issuer_unavailable" => Some(Self::IssuerUnavailable),
            "remote_unavailable" => Some(Self::RemoteUnavailable),
            "server_clock_error" => Some(Self::ServerClockError),
            "certificate_not_yet_valid" => Some(Self::CertificateNotYetValid),
            "certificate_expired" => Some(Self::CertificateExpired),
            "certificate_chain_invalid" => Some(Self::CertificateChainInvalid),
            "certificate_key_mismatch" => Some(Self::CertificateKeyMismatch),
            "uid_mismatch" => Some(Self::UidMismatch),
            "invitation_mismatch" => Some(Self::InvitationMismatch),
            "handoff_invalid" => Some(Self::HandoffInvalid),
            "helper_not_root" => Some(Self::HelperNotRoot),
            "http_exchange_failed" => Some(Self::HttpExchangeFailed),
            "invalid_server_reply" => Some(Self::InvalidServerReply),
            "existing_identity_mismatch" => Some(Self::ExistingIdentityMismatch),
            "local_executable" => Some(Self::LocalExecutable),
            _ => None,
        }
    }

    /// Plain-language explanation of the refusal, suitable for CLI output.
    #[must_use]
    pub const fn plain_message(self) -> &'static str {
        match self {
            Self::InvitationInvalid => {
                "The server refused this machine join: the invitation is invalid, expired, or already used (invitation_invalid)."
            }
            Self::InvalidCsrEncoding => {
                "The server refused this machine join: the certificate request encoding was invalid (invalid_csr_encoding)."
            }
            Self::InvalidCsr => {
                "The server refused this machine join: the certificate request was invalid (invalid_csr)."
            }
            Self::InvalidPublicKey => {
                "The server refused this machine join: the machine public key was invalid (invalid_public_key)."
            }
            Self::KeyMismatch => {
                "The server refused this machine join: the machine key did not match the approved invitation (key_mismatch)."
            }
            Self::CaLocked => {
                "The server refused this machine join: the server's certificate authority is locked (ca_locked)."
            }
            Self::SigningFailed => {
                "The server refused this machine join: the server could not sign the machine certificate (signing_failed)."
            }
            Self::RedeemFailed => {
                "The server refused this machine join: the server could not record the machine certificate (redeem_failed)."
            }
            Self::PostCommitAdmission => {
                "The server refused this machine join: the issued certificate was not admitted (post_commit_admission)."
            }
            Self::RateLimited => {
                "The server refused this machine join: too many join requests at once (rate_limited)."
            }
            Self::RequestTimeout => {
                "The machine join timed out while contacting the server (request_timeout)."
            }
            Self::InvalidModeUid => {
                "The server refused this machine join: the approved join mode or user ID was invalid (invalid_mode_uid)."
            }
            Self::InvalidKeyDigest => {
                "The server refused this machine join: the approved key fingerprint was invalid (invalid_key_digest)."
            }
            Self::InvalidReceiptToken => {
                "The server refused this machine join: the approval token was invalid (invalid_receipt_token)."
            }
            Self::HostConflictOrSessionExpired => {
                "The server refused this machine join: the approving session expired or the machine ID is already in use (host_conflict_or_session_expired)."
            }
            Self::ReceiptDenied => {
                "The server refused this machine join: the approval receipt could not be issued (receipt_denied)."
            }
            Self::StorageUnavailable => {
                "The server could not complete this machine join: server storage was unavailable (storage_unavailable)."
            }
            Self::IssuerUnavailable => {
                "The server could not complete this machine join: certificate authority metadata was unavailable (issuer_unavailable)."
            }
            Self::RemoteUnavailable => {
                "The server could not complete this machine join: remote enrollment is not configured (remote_unavailable)."
            }
            Self::ServerClockError => {
                "The server could not complete this machine join: the server clock is invalid (server_clock_error)."
            }
            Self::CertificateNotYetValid => {
                "This machine rejected the new certificate because its clock is behind the server's clock (certificate_not_yet_valid)."
            }
            Self::CertificateExpired => {
                "This machine rejected the new certificate because its clock is ahead of the server's clock or the certificate expired (certificate_expired)."
            }
            Self::CertificateChainInvalid => {
                "This machine rejected the new certificate because it did not verify against the server's CA (certificate_chain_invalid)."
            }
            Self::CertificateKeyMismatch => {
                "This machine rejected the new certificate because it did not match this machine's key (certificate_key_mismatch)."
            }
            Self::UidMismatch => {
                "This machine rejected the join reply because the execution user ID did not match (uid_mismatch)."
            }
            Self::InvitationMismatch => {
                "This machine rejected the server's approval reply because it did not match the join request (invitation_mismatch)."
            }
            Self::HandoffInvalid => {
                "The privileged install helper rejected the local handoff from infraternal up (handoff_invalid)."
            }
            Self::HelperNotRoot => {
                "The privileged install helper did not run as root (helper_not_root)."
            }
            Self::HttpExchangeFailed => {
                "The HTTPS join request to the server did not finish (http_exchange_failed)."
            }
            Self::InvalidServerReply => {
                "This machine could not read the server's join reply (invalid_server_reply)."
            }
            Self::ExistingIdentityMismatch => {
                "The local infraternal identity file did not match the join invitation (existing_identity_mismatch)."
            }
            Self::LocalExecutable => {
                "Could not locate or verify the local infraternal executable (local_executable)."
            }
        }
    }

    /// Plain-language recovery step matching this refusal reason.
    #[must_use]
    pub const fn recovery_hint(self) -> &'static str {
        match self {
            Self::CertificateNotYetValid | Self::CertificateExpired => {
                "Sync this machine's clock (for example with NTP), then run infraternal up again."
            }
            Self::CaLocked => {
                "Ask a server administrator to unlock the certificate authority, then run infraternal up again."
            }
            Self::RateLimited | Self::RequestTimeout | Self::StorageUnavailable => {
                "Wait a moment, then run infraternal up again."
            }
            Self::InvitationInvalid | Self::HostConflictOrSessionExpired | Self::ReceiptDenied => {
                "Run infraternal up again and approve the new code from an active owner session."
            }
            Self::HandoffInvalid | Self::HelperNotRoot | Self::LocalExecutable => {
                "Run infraternal up again from a normal terminal with sudo access."
            }
            _ => "Check the server logs for remote_join_refused, then run infraternal up again.",
        }
    }
}
