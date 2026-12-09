//! Credential proxy grant and account credential checks (D415).
//!
//! The app's approval service supplies live grant records. The request
//! transport supplies the authenticated mesh node. The local key's vault
//! entry owns the one host policy.

use aws_lc_rs::hmac;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::Method;
use std::{borrow::Cow, io};
use tokio::sync::watch;
use zeroize::{Zeroize, Zeroizing};

/// A account credential is valid for at most five minutes.
pub const CREDENTIAL_TTL_SECS: i64 = 300;

/// Private mesh control action that applies a coordinator's proxy snapshot.
pub const ASSIGNMENT_ACTION: &str = "mesh.credential_proxy.assign";
/// Bound one complete grant set without shortening the device proof.
pub const MAX_PROXY_GRANTS: usize = 64;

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

/// One bounded part of a snapshot sent on the authenticated control channel.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentChunk {
    /// The index of the first grant in this part.
    pub offset: usize,
    /// Number of grants in the complete snapshot.
    pub total: usize,
    /// Same role and revision on every part, with at most one scope per part.
    pub assignment: Assignment,
}

/// At most one incomplete transfer per coordinator connection.
#[derive(Default)]
pub struct AssignmentTransfer {
    /// Count and snapshot being assembled. Nothing here authorizes a request.
    pending: Option<(usize, Assignment)>,
}

impl AssignmentTransfer {
    /// A new first part replaces an interrupted transfer. Only a complete set
    /// can be applied and acknowledged.
    ///
    /// # Errors
    /// Rejects out-of-order, inconsistent or oversized snapshots.
    pub fn receive(&mut self, chunk: AssignmentChunk) -> Result<Option<Assignment>, Refusal> {
        let AssignmentChunk {
            offset,
            total,
            assignment,
        } = chunk;
        let previous = self.pending.take();
        if total > MAX_PROXY_GRANTS
            || assignment.grants.len() != usize::from(total != 0)
            || !assignment.assigned && total != 0
            || total != 0 && offset >= total
        {
            return Err(Refusal::Approval);
        }
        let complete = if offset == 0 {
            assignment
        } else {
            let (expected, mut pending) = previous.ok_or(Refusal::Approval)?;
            if expected != total
                || pending.grants.len() != offset
                || pending.node != assignment.node
                || pending.generation != assignment.generation
                || pending.assigned != assignment.assigned
            {
                return Err(Refusal::Approval);
            }
            pending.grants.extend(assignment.grants);
            pending
        };
        if complete.grants.len() == total {
            Ok(Some(complete))
        } else {
            self.pending = Some((total, complete));
            Ok(None)
        }
    }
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

/// Most recent acknowledged role version and the grant IDs actually activated.
struct Acknowledgment {
    /// Remote worker that owns the authenticated channel for this receipt.
    worker: u64,
    /// Role generation accepted by the authenticated node.
    generation: i64,
    /// IDs verified and ready at that node.
    grants: Vec<uuid::Uuid>,
    /// IDs the proxy checked and refused during activation.
    rejected: Vec<uuid::Uuid>,
}

/// Latest acknowledgment per node on this coordinator process.
static ACKS: std::sync::LazyLock<watch::Sender<std::collections::BTreeMap<u64, Acknowledgment>>> =
    std::sync::LazyLock::new(|| watch::channel(std::collections::BTreeMap::new()).0);

/// Receipts belong to a live remote worker. Cancelling its future drops this owner.
pub struct ProxyReceipts {
    /// Monotonic worker identity used to fence replacement and cleanup.
    worker: u64,
    /// The one node whose receipts this worker can retire.
    node: Option<u64>,
}

impl Default for ProxyReceipts {
    /// Create an empty owner for one remote coordination worker.
    fn default() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static LAST_WORKER: AtomicU64 = AtomicU64::new(0);
        Self {
            worker: LAST_WORKER.fetch_add(1, Ordering::Relaxed),
            node: None,
        }
    }
}

impl ProxyReceipts {
    /// Publish only receipts this worker received over its authenticated control channel.
    pub fn applied(
        &mut self,
        node: u64,
        generation: i64,
        grants: Vec<uuid::Uuid>,
        rejected: Vec<uuid::Uuid>,
    ) {
        self.retain_node((generation > 0).then_some(node));
        if generation <= 0 {
            return;
        }
        self.node = Some(node);
        ACKS.send_if_modified(|acks| {
            if acks.get(&node).is_some_and(|ack| {
                ack.worker > self.worker
                    || (ack.worker == self.worker && ack.generation > generation)
            }) {
                return false;
            }
            acks.insert(
                node,
                Acknowledgment {
                    worker: self.worker,
                    generation,
                    grants,
                    rejected,
                },
            );
            true
        });
    }

    /// Discard receipts when the worker loses or changes its authenticated binding.
    pub fn retain_node(&mut self, binding: Option<u64>) {
        let Some(node) = self.node.filter(|node| Some(*node) != binding) else {
            return;
        };
        self.node = None;
        ACKS.send_if_modified(|acks| {
            if acks.get(&node).is_some_and(|ack| ack.worker == self.worker) {
                acks.remove(&node);
                true
            } else {
                false
            }
        });
    }
}

impl Drop for ProxyReceipts {
    /// Remove the receipt before a cancelled worker can leave stale readiness.
    fn drop(&mut self) {
        self.retain_node(None);
    }
}

/// State reported by the proxy for an approved grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantActivation {
    /// The listener has yet to report a check for this grant.
    Pending,
    /// The listener verified and activated the grant.
    Active,
    /// The listener checked the grant and refused it.
    Rejected,
}

/// Read the latest authenticated listener receipt for this grant.
#[must_use]
pub fn grant_activation(node: u64, grant: uuid::Uuid) -> GrantActivation {
    ACKS.borrow()
        .get(&node)
        .map_or(GrantActivation::Pending, |ack| {
            if ack.rejected.contains(&grant) {
                GrantActivation::Rejected
            } else if ack.grants.contains(&grant) {
                GrantActivation::Active
            } else {
                GrantActivation::Pending
            }
        })
}

/// Wait a short time for a durable revocation to reach the proxy listener.
pub async fn await_applied(node: u64, generation: i64) -> bool {
    let mut acks = ACKS.subscribe();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        acks.wait_for(|acks| {
            acks.get(&node)
                .is_some_and(|ack| ack.generation >= generation)
        }),
    )
    .await
    .is_ok_and(|result| result.is_ok())
}

/// One account registered on a mesh node.
#[derive(Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct Account {
    /// Authenticated mesh node.
    pub node: u64,
    /// Effective Unix user ID within the enrolled node.
    pub uid: u32,
    /// Unix account label for display. The grant is bound to the numeric ID.
    #[serde(default)]
    pub name: String,
    /// Display name copied from coordinator inventory, never used as identity.
    #[serde(default)]
    pub node_name: String,
}

/// Source and role supplied by the authenticated mesh transport and control plane.
///
/// The mesh transport supplies the source identity. The coordinator checks
/// role separation when it builds the proxy's live grant set.
#[derive(Clone, Copy)]
pub struct MeshPeer {
    /// Authenticated mesh node identifier.
    pub node: u64,
    /// Whether this node currently holds the credential proxy role.
    pub credential_proxy: bool,
}

/// Long-lived enrollment proof held by the account on its own node.
///
/// The passkey approval covers its verifier. This value can renew a short
/// credential on that node while the grant is live. It cannot make an HTTP
/// request by itself and is distinct from the upstream vault key.
pub struct RenewalKey([u8; 32]);

impl Drop for RenewalKey {
    /// Erase the proof before releasing its storage.
    fn drop(&mut self) {
        self.0.zeroize();
        #[cfg(test)]
        RENEWAL_ERASED.with(|probe| {
            if probe.get().is_some() {
                probe.set(Some(self.0.iter().all(|&byte| byte == 0)));
            }
        });
    }
}

#[cfg(test)]
thread_local! {
    /// Observe proof bytes after erasure while the owner is still live.
    static RENEWAL_ERASED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

impl RenewalKey {
    /// Generate a fresh account enrollment proof.
    ///
    /// # Errors
    /// Returns an error if the operating system cannot supply random bytes.
    pub fn generate() -> io::Result<Self> {
        let mut proof = Self([0; 32]);
        crate::os_random::fill(&mut proof.0).map_err(|_| io::ErrorKind::Other)?;
        Ok(proof)
    }

    /// Take the account's proof from private storage or an authenticated request.
    #[must_use]
    pub fn from_bytes(proof: &[u8; 32]) -> Self {
        let mut key = Self([0; 32]);
        key.0.copy_from_slice(proof);
        key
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

    /// Check the proof against the verifier approved for this account.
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

/// Accept only known methods, so wire extension tokens stay in wiping receive storage.
pub(crate) const REQUEST_METHODS: &[Method] = &[
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PUT,
    Method::PATCH,
    Method::DELETE,
    Method::OPTIONS,
];

/// A canonical origin held for vault decisions and private audit records.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, serde::Deserialize, serde::Serialize)]
#[serde(transparent)]
pub struct PrivateOrigin(String);

impl PrivateOrigin {
    /// Format directly into an allocation sized for the hostname and any port.
    pub(crate) fn https(host: &str, port: u16) -> Self {
        let mut origin = Self(String::with_capacity(host.len() + 14));
        origin.0.push_str("https://");
        origin.0.push_str(host);
        origin.0.push(':');
        origin.0.push_str(&port.to_string());
        origin
    }
}

impl From<&str> for PrivateOrigin {
    /// Copy directly from a borrowed host into its wiping owner.
    fn from(origin: &str) -> Self {
        Self(origin.to_owned())
    }
}

impl std::ops::Deref for PrivateOrigin {
    type Target = str;

    /// Borrow text for host decisions, TLS, or authorized output.
    fn deref(&self) -> &str {
        &self.0
    }
}

impl std::borrow::Borrow<str> for PrivateOrigin {
    /// Look up a stored origin by its borrowed value.
    fn borrow(&self) -> &str {
        self
    }
}

impl Drop for PrivateOrigin {
    /// Clear origin text before releasing any copy.
    fn drop(&mut self) {
        self.0.as_mut_str().zeroize();
        #[cfg(test)]
        ORIGIN_ERASED.with(|probe| {
            if probe.get().is_some() {
                probe.set(Some(self.0.bytes().all(|byte| byte == 0)));
            }
        });
    }
}

#[cfg(test)]
thread_local! {
    /// Observe a released origin before its allocation is destroyed.
    pub(crate) static ORIGIN_ERASED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// One requested method and canonical HTTPS URL.
#[derive(Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Destination<'a> {
    /// Case-sensitive HTTP method.
    pub method: Cow<'a, str>,
    /// Borrow the received header until the target is checked in wiping storage.
    pub url: Cow<'a, str>,
}

/// Represent an HTTPS origin with its effective port, including the default.
pub(crate) fn https_origin(url: &url::Url) -> Option<String> {
    let host = url.host_str()?;
    let port = url.port_or_known_default()?;
    (url.scheme() == "https" && port != 0 && host.len() <= 253)
        .then(|| format!("https://{host}:{port}"))
}

/// Validate that the approval displays a canonical origin, without a path or credentials.
pub(crate) fn explicit_https_origin(origin: &str) -> bool {
    origin.len() <= 267
        && url::Url::parse(origin)
            .ok()
            .and_then(|url| https_origin(&url))
            .is_some_and(|canonical| canonical == origin)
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
    /// Canonical HTTPS origin with an explicit effective port.
    pub origin: String,
    /// What this decision allows the proxy to apply to the key.
    pub choice: HostChoice,
}

impl HostApproval {
    /// Refuse ambiguous origins before using one in an approval digest.
    #[must_use]
    pub fn valid(&self) -> bool {
        explicit_https_origin(&self.origin)
    }
}

/// Order and deadline reserved before a device signs a host decision.
#[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostDecisionStamp {
    /// Proxy configuration generation that ordered this choice.
    pub generation: i64,
    /// Exclusive deadline for spending an Allow Once choice.
    pub once_until: i64,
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
    /// Account that can renew and use this grant.
    pub account: Account,
    /// Vault entry named by the approver.
    pub key_name: String,
    /// Exclusive deadline in UTC seconds, or no deadline for a standing grant.
    pub expires_at: Option<i64>,
    /// Public verifier for the account's private renewal proof.
    pub renewal_verifier: [u8; 32],
    /// One key-host decision made by the app, independent of the account's draft.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_approval: Option<HostApproval>,
    /// Coordinator metadata for replay ordering, never supplied by the requesting CLI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_decision: Option<HostDecisionStamp>,
    /// Public TLS key fingerprint of the proxy named in this approved scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_identity: Option<String>,
    /// Signature sent by the approving app device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_approval: Option<crate::proxy_approval::DeviceApproval>,
}

/// Immutable scope and current revocation state of an app-approved grant.
pub struct Grant {
    /// Production activation checks the app signature before admitting this scope.
    scope: GrantScope,
    /// Revoked grants refuse both access and renewal.
    revoked: watch::Sender<bool>,
}

impl Grant {
    /// Materialize a grant after the app approval has been verified and persisted.
    ///
    /// # Errors
    /// Refuses malformed scopes and programs on the proxy node.
    pub fn from_approval(scope: GrantScope) -> Result<Self, Refusal> {
        if scope.account.node == scope.proxy_node {
            return Err(Refusal::Identity);
        }
        if !crate::auth::is_safe_identifier(&scope.key_name)
            || scope.account.name.len() > 64
            || !scope.account.name.is_empty()
                && !crate::auth::is_safe_identifier(&scope.account.name)
            || scope
                .host_approval
                .as_ref()
                .is_some_and(|approval| !approval.valid())
        {
            return Err(Refusal::Destination);
        }
        let (revoked, _) = watch::channel(false);
        Ok(Self { scope, revoked })
    }

    /// Activate a grant only after checking its proof from a trusted device.
    ///
    /// # Errors
    /// Refuses an unknown device, missing proof or changes to the approved scope.
    pub fn from_device_approval(
        scope: GrantScope,
        verifier: &dyn crate::proxy_approval::DeviceVerifier,
    ) -> Result<Self, Refusal> {
        use crate::proxy_approval::{CONTEXT, approval_bytes};
        match (&scope.host_approval, scope.host_decision) {
            (None, None) => {}
            (Some(_), Some(stamp))
                if stamp.generation > 0
                    && stamp.once_until > 0
                    && scope.expires_at.is_none_or(|end| stamp.once_until <= end) => {}
            _ => return Err(Refusal::Approval),
        }
        let proof = scope
            .device_approval
            .as_ref()
            .filter(|proof| proof.is_bounded())
            .ok_or(Refusal::Approval)?;
        let bytes = approval_bytes(&scope).map_err(|_| Refusal::Approval)?;
        if !verifier.verify(CONTEXT, &bytes, proof) {
            return Err(Refusal::Approval);
        }
        Self::from_approval(scope)
    }

    /// Compare this grant's approved identity to the listener that will serve it.
    #[cfg(target_os = "linux")]
    pub(crate) fn pins_listener(&self, pin: &str) -> bool {
        self.scope.proxy_identity.as_deref() == Some(pin)
    }

    /// A repeated coordinator snapshot must keep the grant's entire scope fixed.
    #[cfg(target_os = "linux")]
    pub(crate) fn same_scope(&self, other: &Self) -> bool {
        self.scope == other.scope
    }

    /// Return an Allow Once choice for this exact origin and its original deadline.
    pub(crate) fn once_approval(&self, origin: &str) -> Option<([u8; 16], i64)> {
        let approved = self.scope.host_approval.as_ref()?;
        let stamped = self.scope.host_decision?;
        (approved.origin == origin && approved.choice == HostChoice::Once)
            .then_some((self.scope.id, stamped.once_until))
    }

    /// A lasting app decision is applied in its original coordinator order.
    #[cfg(target_os = "linux")]
    pub(crate) fn persistent_host_approval(&self) -> Option<(&HostApproval, i64)> {
        let approval = self.scope.host_approval.as_ref()?;
        let stamped = self.scope.host_decision?;
        (approval.choice != HostChoice::Once).then_some((approval, stamped.generation))
    }

    /// The assigned node that may use this scope with its own vault.
    pub(crate) fn proxy_node(&self) -> u64 {
        self.scope.proxy_node
    }

    /// The account named in the grant, for the trusted audit writer.
    pub(crate) fn account(&self) -> &Account {
        &self.scope.account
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

    /// Hold revocation until a nonblocking socket write has finished its poll.
    #[cfg(target_os = "linux")]
    pub(crate) fn while_open<T>(&self, now: i64, poll_write: impl FnOnce() -> T) -> Option<T> {
        let closed = self.revoked.borrow();
        if *closed || self.scope.expires_at.is_some_and(|end| now >= end) {
            return None;
        }
        Some(poll_write())
    }

    /// Check source identity and current node separation before considering account proof.
    fn check_peer(&self, caller: MeshPeer) -> Result<(), Refusal> {
        if caller.node != self.scope.account.node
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

    /// Authenticate the grant, node, account and deadline under a dedicated domain.
    fn claims(&self, expires_at: i64) -> Vec<u8> {
        let mut claims = b"infraternal/credential-proxy/account-credential/v1".to_vec();
        claims.extend_from_slice(&self.scope.id);
        claims.extend_from_slice(&self.scope.proxy_node.to_be_bytes());
        claims.extend_from_slice(&self.scope.account.node.to_be_bytes());
        claims.extend_from_slice(&self.scope.account.uid.to_be_bytes());
        claims.extend_from_slice(&expires_at.to_be_bytes());
        claims.extend_from_slice(self.scope.key_name.as_bytes());
        claims
    }
}

/// Refusal reason for internal audit records.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The grant lacks an approval verified by a trusted device.
    Approval,
    /// The node or account did not match the grant.
    Identity,
    /// A grant contains malformed key or host approval metadata.
    Destination,
    /// The credential or grant deadline has passed.
    Expired,
    /// The grant has been revoked.
    Revoked,
    /// The credential was not issued under this grant.
    Credential,
}

/// Opaque account credential for one grant on one authenticated mesh node.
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
    #[must_use]
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }
}

/// Issues and checks node-bound credentials against live grants.
pub struct Authority {
    /// A random key for the current authority process. Reconnecting programs renew after a restart.
    key: Zeroizing<[u8; 32]>,
}

impl Authority {
    /// Start an authority for the current proxy process.
    ///
    /// # Errors
    /// Returns an error if the operating system cannot supply the process key.
    pub fn new() -> io::Result<Self> {
        let mut key = Zeroizing::new([0; 32]);
        crate::os_random::fill(key.as_mut()).map_err(|_| io::ErrorKind::Other)?;
        Ok(Self { key })
    }

    /// Issue a short credential following an authenticated account renewal.
    ///
    /// # Errors
    /// Refuses a different account or node, as well as an expired or revoked grant.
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

    /// Authenticate the account and resolve its key under the current grant.
    ///
    /// # Errors
    /// Refuses a wrong node or credential, or a grant that has expired or been revoked.
    pub fn authorize<'a>(
        &self,
        grant: &'a Grant,
        caller: MeshPeer,
        credential: &Credential,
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
        Ok(&grant.scope.key_name)
    }

    /// Use the existing HMAC implementation for the process signing key.
    fn hmac_key(&self) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, self.key.as_ref())
    }
}

/// Checks identity binding and the grant lifecycle.
#[cfg(test)]
#[path = "proxy_policy_tests.rs"]
mod tests;
