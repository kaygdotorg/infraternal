//! Credential proxy grant and program credential checks (D415).
//!
//! The app's approval service supplies live grant records. The request
//! transport supplies the authenticated mesh node. Neither identity nor the
//! proxy's local destination review can be taken from HTTP request headers.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::Rng as _;
use ring::hmac;
use tokio::sync::watch;
use zeroize::Zeroizing;

/// A program credential is valid for at most five minutes.
pub const CREDENTIAL_TTL_SECS: i64 = 300;

/// Private mesh control action that applies a coordinator's proxy snapshot.
pub const ASSIGNMENT_ACTION: &str = "mesh.credential_proxy.assign";

/// Role and complete current grants delivered by the authenticated coordinator.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    /// Mesh identity selected by the coordinator for this proxy.
    pub node: u64,
    /// Monotonic coordinator version of this role and its grants.
    pub generation: i64,
    /// The role assignment, independent of active grant count.
    pub assigned: bool,
    /// Approved and currently unrevoked scopes for this node only.
    pub grants: Vec<GrantScope>,
}

/// One process-local signal for committed coordinator mutations.
static CHANGES: std::sync::LazyLock<watch::Sender<()>> =
    std::sync::LazyLock::new(|| watch::channel(()).0);

/// Wake installed mesh workers after a durable grant or role change.
pub fn coordinator_changed() {
    CHANGES.send_replace(());
}

/// Watch the coordinator's durable grant and role change notifications.
#[must_use]
pub fn coordinator_updates() -> watch::Receiver<()> {
    CHANGES.subscribe()
}

/// Most recent acknowledged role version for each proxy in this process.
static ACKS: std::sync::LazyLock<watch::Sender<std::collections::BTreeMap<u64, i64>>> =
    std::sync::LazyLock::new(|| watch::channel(std::collections::BTreeMap::new()).0);

/// Record a positive acknowledgment from a node's authenticated control channel.
pub fn applied(node: u64, generation: i64) {
    if generation > 0 {
        ACKS.send_modify(|acks| {
            acks.insert(node, generation);
        });
    }
}

/// Wait a short time for a durable revocation to reach the proxy listener.
pub async fn await_applied(node: u64, generation: i64) -> bool {
    let mut acks = ACKS.subscribe();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        acks.wait_for(|acks| {
            acks.get(&node)
                .is_some_and(|version| *version >= generation)
        }),
    )
    .await
    .is_ok_and(|result| result.is_ok())
}

/// One program registered on a mesh node.
#[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct Program {
    /// Authenticated mesh node.
    pub node: u64,
    /// Program identifier within the node.
    pub uid: [u8; 16],
}

/// Source and role supplied by the authenticated mesh transport and control plane.
///
/// Do not deserialize this type from a program request. Source and current
/// role come from outside the program's control.
#[derive(Clone, Copy)]
pub struct MeshPeer {
    /// Authenticated mesh node identifier.
    pub node: u64,
    /// Whether this node currently holds the credential proxy role.
    pub credential_proxy: bool,
}

/// Long-lived enrollment proof held by the program on its own node.
///
/// The passkey approval covers its verifier. This value can renew a short
/// credential on that node while the grant is live. It cannot make an HTTP
/// request by itself and is distinct from the upstream vault key.
pub struct RenewalKey(Zeroizing<[u8; 32]>);

impl RenewalKey {
    /// Generate a fresh program enrollment proof.
    #[must_use]
    pub fn generate() -> Self {
        let mut proof = Zeroizing::new([0; 32]);
        rand::rng().fill_bytes(proof.as_mut());
        Self(proof)
    }

    /// Take the program's proof from private storage or an authenticated request.
    #[must_use]
    pub fn from_bytes(proof: [u8; 32]) -> Self {
        Self(Zeroizing::new(proof))
    }

    /// Borrow the private proof for owner-only files and the authenticated renewal lane.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The verifier is safe to store with an app-approved grant.
    #[must_use]
    pub fn verifier(&self) -> [u8; 32] {
        let tag = hmac::sign(&self.hmac_key(), RENEWAL_DOMAIN);
        let mut verifier = [0; 32];
        verifier.copy_from_slice(tag.as_ref());
        verifier
    }

    /// Check the proof against the verifier approved for this program.
    fn matches(&self, verifier: &[u8; 32]) -> bool {
        hmac::verify(&self.hmac_key(), RENEWAL_DOMAIN, verifier).is_ok()
    }

    /// Prepare the HMAC key for enrollment proof checking.
    fn hmac_key(&self) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, self.0.as_ref())
    }
}

/// The renewal verifier cannot be reused as a MAC for a different product purpose.
const RENEWAL_DOMAIN: &[u8] = b"infraternal/credential-proxy/renewal-verifier/v1";

/// One exact allowed method and HTTPS URL.
#[derive(Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    /// Case-sensitive HTTP method.
    pub method: String,
    /// Full HTTPS URL from local endpoint review.
    pub url: String,
}

impl Destination {
    /// Check an exact reviewed HTTPS target and refuse tunnel and header-echo methods.
    pub(crate) fn reviewed_url(&self) -> Option<url::Url> {
        if self.url.len() > 2048 {
            return None;
        }
        let url = url::Url::parse(&self.url).ok()?;
        (url.scheme() == "https"
            && url.as_str() == self.url
            && url.domain().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && matches!(
                self.method.as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
            ))
        .then_some(url)
    }
}

/// Host decision displayed in the app and bound to its passkey tap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostChoice {
    /// Save the host on the key and allow its normal replies.
    Always,
    /// Allow one request without making the host a persistent reply source.
    Once,
    /// Record a lasting refusal for this host.
    Deny,
}

impl HostChoice {
    /// Stable text for the passkey purpose and audit outcomes.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::Once => "once",
            Self::Deny => "deny",
        }
    }
}

/// Per-key host approval chosen by the person in the app.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostApproval {
    /// Canonical host name from the scope the app is showing.
    pub host: String,
    /// What this decision allows the proxy to apply to the key.
    pub choice: HostChoice,
}

impl HostApproval {
    /// Refuse ambiguous domains before using the host in an approval digest.
    #[must_use]
    pub fn valid(&self) -> bool {
        self.host.len() <= 253
            && matches!(url::Host::parse(&self.host), Ok(url::Host::Domain(host)) if host == self.host)
            && self
                .host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
    }

    /// The choice may affect only a host already present in the immutable grant.
    #[must_use]
    pub fn covers(&self, destinations: &[Destination]) -> bool {
        self.valid()
            && destinations.iter().any(|destination| {
                destination
                    .reviewed_url()
                    .and_then(|url| url.domain().map(str::to_owned))
                    .as_deref()
                    == Some(self.host.as_str())
            })
    }
}

/// Immutable request fields covered by the app approval.
#[derive(PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct GrantScope {
    /// Unique grant ID assigned by the approval store.
    #[serde(default)]
    pub id: [u8; 16],
    /// Node hosting this proxy.
    pub proxy_node: u64,
    /// Program that can renew and use this grant.
    pub program: Program,
    /// Vault entry named by the approver.
    pub key_name: String,
    /// Methods and exact HTTPS endpoints named by the approver.
    pub destinations: Vec<Destination>,
    /// Exclusive deadline in UTC seconds, or no deadline for a standing grant.
    pub expires_at: Option<i64>,
    /// Public verifier for the program's private renewal proof.
    pub renewal_verifier: [u8; 32],
    /// One key-host decision made by the app, independent of the program's draft.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_approval: Option<HostApproval>,
}

/// Immutable scope and current revocation state of an app-approved grant.
pub struct Grant {
    /// Only the verified app approval path can supply this scope.
    scope: GrantScope,
    /// Revoked grants refuse both access and renewal.
    revoked: watch::Sender<bool>,
}

impl Grant {
    /// Materialize a grant after the app approval has been verified and persisted.
    ///
    /// # Errors
    /// Refuses malformed scopes, unreviewable HTTPS destinations and local programs.
    pub fn from_approval(scope: GrantScope) -> Result<Self, Refusal> {
        if scope.program.node == scope.proxy_node {
            return Err(Refusal::Identity);
        }
        if !crate::auth::is_safe_identifier(&scope.key_name)
            || scope.destinations.is_empty()
            || scope.destinations.len() > 32
            || scope
                .host_approval
                .as_ref()
                .is_some_and(|approval| !approval.covers(&scope.destinations))
            || scope
                .destinations
                .iter()
                .any(|destination| destination.reviewed_url().is_none())
        {
            return Err(Refusal::Destination);
        }
        let (revoked, _) = watch::channel(false);
        Ok(Self { scope, revoked })
    }

    /// A repeated coordinator snapshot must keep the grant's entire scope fixed.
    #[cfg(target_os = "linux")]
    pub(crate) fn same_scope(&self, other: &Self) -> bool {
        self.scope == other.scope
    }

    /// Return the app choice if it covers this exact host.
    pub(crate) fn host_approval(&self, host: &str) -> Option<([u8; 16], HostChoice)> {
        let approved = self.scope.host_approval.as_ref()?;
        (approved.host == host).then_some((self.scope.id, approved.choice))
    }

    /// A lasting app decision is applied when the listener installs its grant.
    #[cfg(target_os = "linux")]
    pub(crate) fn persistent_host_approval(&self) -> Option<&HostApproval> {
        self.scope
            .host_approval
            .as_ref()
            .filter(|approval| approval.choice != HostChoice::Once)
    }

    /// The assigned node that may use this scope with its own vault.
    pub(crate) fn proxy_node(&self) -> u64 {
        self.scope.proxy_node
    }

    /// The program named in the grant, for the trusted audit writer.
    pub(crate) fn program(&self) -> Program {
        self.scope.program
    }

    /// The local vault name that the app approved.
    pub(crate) fn key_name(&self) -> &str {
        &self.scope.key_name
    }

    /// Revoke this grant for all future renewals and uses.
    ///
    /// The caller must persist this change before reporting it to the operator.
    pub fn revoke(&self) {
        self.revoked.send_replace(true);
    }

    /// Watch for revocation so a request can close its outbound connection.
    pub(crate) fn revocations(&self) -> watch::Receiver<bool> {
        self.revoked.subscribe()
    }

    /// Check source identity and current node separation before considering program proof.
    fn check_peer(&self, caller: MeshPeer) -> Result<(), Refusal> {
        if caller.node != self.scope.program.node
            || caller.node == self.scope.proxy_node
            || caller.credential_proxy
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }

    /// Check the latest grant on each use, even when a short credential still verifies.
    fn check_active(&self, now: i64) -> Result<(), Refusal> {
        if *self.revoked.borrow() {
            return Err(Refusal::Revoked);
        }
        if now < 0
            || self
                .scope
                .expires_at
                .is_some_and(|deadline| now >= deadline)
        {
            return Err(Refusal::Expired);
        }
        Ok(())
    }

    /// Authenticate the grant, node, program and deadline under a dedicated domain.
    fn claims(&self, expires_at: i64) -> Vec<u8> {
        let mut claims = b"infraternal/credential-proxy/program-credential/v1".to_vec();
        claims.extend_from_slice(&self.scope.id);
        claims.extend_from_slice(&self.scope.proxy_node.to_be_bytes());
        claims.extend_from_slice(&self.scope.program.node.to_be_bytes());
        claims.extend_from_slice(&self.scope.program.uid);
        claims.extend_from_slice(&expires_at.to_be_bytes());
        claims
    }
}

/// Refusal reason for internal audit records.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The node or program did not match the grant.
    Identity,
    /// Required destination or method approval was absent.
    Destination,
    /// The credential or grant deadline has passed.
    Expired,
    /// The grant has been revoked.
    Revoked,
    /// The credential was not issued under this grant.
    Credential,
}

/// Opaque program credential for one grant on one authenticated mesh node.
///
/// The deadline is public. The MAC is a bearer value. Avoid generic debug
/// output or serialization and send the bytes only over the protected channel.
pub struct Credential {
    /// Exclusive UTC expiry in seconds.
    expires_at: i64,
    /// Authenticated bearer part of the credential.
    tag: Zeroizing<[u8; 32]>,
}

impl Credential {
    /// Encode this bearer only for the protected mesh request or reply body.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<String> {
        let mut wire = Zeroizing::new([0; 40]);
        wire[..8].copy_from_slice(&self.expires_at.to_be_bytes());
        wire[8..].copy_from_slice(self.tag.as_ref());
        Zeroizing::new(URL_SAFE_NO_PAD.encode(wire.as_ref()))
    }

    /// Parse the bounded wire representation without trusting or displaying it.
    ///
    /// # Errors
    /// Refuses malformed encodings and unsupported lengths.
    pub fn decode(encoded: &str) -> Result<Self, Refusal> {
        if encoded.len() != 54 {
            return Err(Refusal::Credential);
        }
        // A base64 decoder may ask for space for the final incomplete quartet.
        let mut wire = Zeroizing::new([0; 42]);
        if URL_SAFE_NO_PAD
            .decode_slice(encoded, wire.as_mut())
            .map_err(|_| Refusal::Credential)?
            != 40
        {
            return Err(Refusal::Credential);
        }
        let mut expiry = [0; 8];
        expiry.copy_from_slice(&wire[..8]);
        let mut tag = Zeroizing::new([0; 32]);
        tag.copy_from_slice(&wire[8..40]);
        Ok(Self {
            expires_at: i64::from_be_bytes(expiry),
            tag,
        })
    }

    /// The exclusive deadline for both admitting and completing an outbound request.
    pub(crate) fn expires_at(&self) -> i64 {
        self.expires_at
    }
}

/// Issues and checks node-bound credentials against live grants.
pub struct Authority {
    /// A random key for the current authority process. Reconnecting programs renew after a restart.
    key: Zeroizing<[u8; 32]>,
}

impl Default for Authority {
    /// Start an authority with a fresh process key.
    fn default() -> Self {
        Self::new()
    }
}

impl Authority {
    /// Start an authority for the current proxy process.
    #[must_use]
    pub fn new() -> Self {
        let mut key = Zeroizing::new([0; 32]);
        rand::rng().fill_bytes(key.as_mut());
        Self { key }
    }

    /// Issue a short credential following an authenticated program renewal.
    ///
    /// # Errors
    /// Refuses a different program or node, as well as an expired or revoked grant.
    pub fn renew(
        &self,
        grant: &Grant,
        caller: MeshPeer,
        proof: &RenewalKey,
        now: i64,
    ) -> Result<Credential, Refusal> {
        grant.check_peer(caller)?;
        if !proof.matches(&grant.scope.renewal_verifier) {
            return Err(Refusal::Identity);
        }
        grant.check_active(now)?;
        let short_deadline = now
            .checked_add(CREDENTIAL_TTL_SECS)
            .ok_or(Refusal::Expired)?;
        let expires_at = grant
            .scope
            .expires_at
            .map_or(short_deadline, |end| end.min(short_deadline));
        let claims = grant.claims(expires_at);
        let signed = hmac::sign(&self.hmac_key(), &claims);
        let mut tag = Zeroizing::new([0; 32]);
        tag.copy_from_slice(signed.as_ref());
        Ok(Credential { expires_at, tag })
    }

    /// Check access under both the live grant and the proxy's reviewed destination list.
    ///
    /// # Errors
    /// Refuses a wrong node or credential, inactive grant or credential, or unapproved destination.
    pub fn authorize<'a>(
        &self,
        grant: &'a Grant,
        caller: MeshPeer,
        credential: &Credential,
        reviewed: &[Destination],
        destination: &Destination,
        now: i64,
    ) -> Result<&'a str, Refusal> {
        grant.check_peer(caller)?;
        hmac::verify(
            &self.hmac_key(),
            &grant.claims(credential.expires_at),
            credential.tag.as_ref(),
        )
        .map_err(|_| Refusal::Credential)?;
        grant.check_active(now)?;
        if now >= credential.expires_at {
            return Err(Refusal::Expired);
        }
        if !reviewed.contains(destination) || !grant.scope.destinations.contains(destination) {
            return Err(Refusal::Destination);
        }
        Ok(&grant.scope.key_name)
    }

    /// Use the existing HMAC implementation for the process signing key.
    fn hmac_key(&self) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, self.key.as_ref())
    }
}

#[cfg(test)]
#[path = "proxy_policy_tests.rs"]
mod tests;
