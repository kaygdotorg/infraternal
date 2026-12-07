//! The node permission: a coordinator's signed statement that one subject (a
//! person, or another node) may use one service on one node [D416, D235], #580.
//!
//! The contract is contracts/node-service.md. This module is its one
//! definition, used by the coordinator (which signs), the node (which checks)
//! and the client (which proves it holds the permitted key). Terminals are the
//! first service; another service adds a [`Grant`] variant and the node handler
//! that serves it, never a second permission format or signing key.
//!
//! Security invariants (strict review):
//! - A node accepts a signature only from a certificate that chains to its
//!   pinned CA, is valid now and names itself [`GRANT_KEY_URI`] and nothing
//!   else. The CA never puts that name on a host, server or relay certificate,
//!   so no other key it certified can sign a permission.
//! - The signature is checked before the payload is parsed, and the payload
//!   refuses unknown fields.
//! - A permission names one node, one grant and one client key. A copy of it is
//!   useless without that key's private half, and a recorded proof is useless on
//!   another TLS connection.
//! - A node that does not know a grant kind refuses the permission.
//! - Expiry limits admission only (D416): this module never ends a connection.

use infraternal_plugin_api::login_access::LoginGrant;
use openssl::{
    pkey::{Id, PKey, Private},
    sha::Sha256,
    sign::{Signer, Verifier},
    stack::Stack,
    x509::{
        GeneralNameRef, X509, X509StoreContext, store::X509StoreBuilder, verify::X509VerifyParam,
    },
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The one name a grant key certificate carries (a URI subject alternative name).
pub const GRANT_KEY_URI: &str = "urn:infraternal:grant-key";
/// The grant key certificate's only extended key usage: document signing
/// (RFC 9336), so no TLS verifier ever accepts it.
pub const GRANT_KEY_USAGE_OID: &str = "1.3.6.1.5.5.7.3.36";
/// The longest time between a permission's issue and its expiry, in seconds.
pub const MAX_LIFETIME: u64 = 900;
/// The longest an admitted connection may run on one permission, in seconds
/// (D427, D432): seven days from the moment the node admits it, or from a
/// signed renewal.
pub const MAX_STREAM: u64 = 7 * 24 * 60 * 60;
/// How far the node's clock may differ from the coordinator's, in seconds.
pub const CLOCK_SKEW: u64 = 60;
/// The payload version this build signs and accepts.
const VERSION: u8 = 1;
/// The largest grant key certificate, DER bytes.
const MAX_CERTIFICATE: usize = 2048;
/// The largest payload, bytes. A real one is a few hundred bytes plus the
/// account names of a login grant; 4 KiB leaves room for several dozen names
/// and keeps the whole encoded permission at [`MAX_PERMISSION`], which its hex
/// form in the first frame must fit in the node's unauthenticated byte bound.
pub const MAX_PAYLOAD: usize = 4096;
/// The largest encoded permission, bytes.
pub const MAX_PERMISSION: usize = 2 + MAX_CERTIFICATE + SIGNATURE + MAX_PAYLOAD;
/// An Ed25519 signature.
const SIGNATURE: usize = 64;
/// Domain separation for the grant key's signature.
const PERMISSION_DOMAIN: &[u8] = b"infraternal.node-permission.v1\0";
/// Domain separation for the grant key's signature on a renewal. A renewal is the
/// same statement as a permission, but its signature never verifies as one and a
/// permission's never verifies as a renewal, so neither can be replayed as the other.
const RENEWAL_DOMAIN: &[u8] = b"infraternal.node-renewal.v1\0";
/// Domain separation for the client's proof of possession.
const PROOF_DOMAIN: &[u8] = b"infraternal.node-proof.v1\0";

/// Who the permission was issued to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Subject {
    /// A signed-in person.
    Person(Uuid),
    /// Another node, for node-to-node services such as log delivery.
    Node(Uuid),
}

/// How much the client may do with what the grant names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Receive: a terminal's output, stored records, file contents.
    Read,
    /// Change: type into a terminal, deliver records, write files.
    Write,
}

/// What the permission admits: one service and its target. The node hands an
/// admitted connection to the handler that serves this kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Grant {
    /// A new shell with exactly this session id, and later attachments to it.
    TerminalOpen {
        /// The id the coordinator chose and recorded.
        session: Uuid,
        /// The account to open; `None` is the infraternal agent's own account,
        /// as on the server path.
        account: Option<String>,
        /// The person's login access on the node; the node refuses an account
        /// it does not allow (D235 Q14).
        login: LoginGrant,
    },
    /// An existing terminal session the coordinator checked the person owns.
    TerminalAttach {
        /// The session to join.
        session: Uuid,
    },
    /// Replace the recent summary of the authenticated Node subject (D260).
    LogsDeliver {
        /// The current assignment of the collecting node.
        assignment: Uuid,
        /// The enrolled source's Mesh identity, independent of address reuse.
        peer: u64,
    },
    /// Reserved for direct reads, which the current node service refuses.
    LogsRead {
        /// Machine whose summary may be searched.
        machine: Uuid,
    },
}

impl Grant {
    /// Return the named shell only for terminal grants. Logs have their own lifetime.
    #[must_use]
    pub const fn terminal_session(&self) -> Option<Uuid> {
        match self {
            Self::TerminalOpen { session, .. } | Self::TerminalAttach { session } => Some(*session),
            Self::LogsDeliver { .. } | Self::LogsRead { .. } => None,
        }
    }
}

/// The signed statement: who, which node, what, with which key, and until when.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permission {
    /// The payload version, 1.
    pub v: u8,
    /// Unique to this permission; names it in logs.
    pub id: Uuid,
    /// Who it was issued to.
    pub subject: Subject,
    /// The one node that may accept it.
    pub host: Uuid,
    /// The service and target it admits.
    pub grant: Grant,
    /// What the client may do; never empty. Each service says what it needs.
    pub scopes: Vec<Scope>,
    /// The client's Ed25519 public key, 64 lowercase hexadecimal characters.
    #[serde(with = "hex_key")]
    pub client_key: [u8; 32],
    /// Unix seconds when the coordinator signed it.
    pub issued_at: u64,
    /// Unix seconds after which a node admits nothing with it.
    pub expires_at: u64,
    /// The sign-in the permission was issued under, named without the token:
    /// when the coordinator says that sign-in ended, a node closes every
    /// connection admitted under it and refuses new ones. Provisional (J1527).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<Uuid>,
    /// The ordered authorization generation of this terminal under that sign-in:
    /// a number the coordinator raises with every permission it records for the
    /// terminal. A cut says "through generation N": it closes and refuses every
    /// generation at most N and leaves higher ones alone, so a restored rule can
    /// issue N+1 under the same sign-in while a delayed cut for N cannot reach it.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub generation: u64,
    /// Unix seconds after which a connection admitted on this permission is
    /// closed by the node itself, whatever the coordinator says or does not (the
    /// pass of D432). Signed and mandatory: a permission without it is not a
    /// permission, and one above `issued_at + MAX_STREAM` or below `expires_at`
    /// is refused. The coordinator sets it to the least of seven days from issue,
    /// the end of the sign-in (`sessions.expires` when it signed) and the end of
    /// the grant key certificate. A signed renewal may move it later for an open
    /// connection while the coordinator is reachable, and never past seven days
    /// from that renewal.
    pub stream_until: u64,
}

/// Whether `value` is zero (the absent generation of a permission without one).
#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if hands over a reference
const fn is_zero(value: &u64) -> bool {
    *value == 0
}

impl Permission {
    /// Make a version 1 permission with a fresh id.
    #[must_use]
    pub fn new(
        subject: Subject,
        host: Uuid,
        grant: Grant,
        scopes: Vec<Scope>,
        client_key: [u8; 32],
        issued_at: u64,
        expires_at: u64,
    ) -> Self {
        Self {
            v: VERSION,
            id: Uuid::new_v4(),
            subject,
            host,
            grant,
            scopes,
            client_key,
            issued_at,
            expires_at,
            sign_in: None,
            generation: 0,
            stream_until: issued_at.saturating_add(MAX_STREAM),
        }
    }

    /// The same permission, with the connections it admits ending at `until`.
    #[must_use]
    pub const fn with_stream_until(mut self, until: u64) -> Self {
        self.stream_until = until;
        self
    }

    /// The same permission, issued under the sign-in `sign_in`.
    #[must_use]
    pub fn under_sign_in(mut self, sign_in: Uuid) -> Self {
        self.sign_in = Some(sign_in);
        self
    }

    /// The same permission, at authorization generation `generation`.
    #[must_use]
    pub const fn at_generation(mut self, generation: u64) -> Self {
        self.generation = generation;
        self
    }

    /// Whether the permission includes `scope`.
    #[must_use]
    pub fn allows(&self, scope: Scope) -> bool {
        self.scopes.contains(&scope)
    }
}

/// Why a node refused a permission. The client is never told which: the node
/// closes the connection, and only its own log names the reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The bytes are not a permission.
    Malformed,
    /// The signing certificate is not a current grant key of this CA.
    GrantKey,
    /// The signature does not match.
    Signature,
    /// The permission is for another node.
    Node,
    /// Not yet valid, expired, or longer lived than the contract allows.
    Time,
    /// The permission has no scope.
    Scope,
    /// The client does not hold the permitted key.
    Proof,
}

impl Refused {
    /// A fixed text for the node's log; it carries nothing the client sent.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Malformed => "malformed permission",
            Self::GrantKey => "signer is not a current grant key",
            Self::Signature => "bad signature",
            Self::Node => "permission for another node",
            Self::Time => "permission outside its time",
            Self::Scope => "permission without a scope",
            Self::Proof => "client key not proven",
        }
    }
}

/// Sign `permission` with the grant key whose certificate is `certificate`.
///
/// # Errors
/// Refuses a payload or certificate over its bound, a key that cannot sign, or
/// a serialization failure.
pub fn sign(
    permission: &Permission,
    certificate: &X509,
    key: &PKey<Private>,
) -> Result<Vec<u8>, Refused> {
    sign_in_domain(PERMISSION_DOMAIN, permission, certificate, key)
}

/// Sign a renewal: the statement that the person named in `permission` still holds
/// access to the terminal and generation it names, so the node may move the end of
/// its open connections to `permission.stream_until`. It carries the same fields as a
/// permission (sign-in, person, node, terminal, account, generation, deadline) and
/// is signed in its own domain.
///
/// # Errors
/// As [`sign`].
pub fn sign_renewal(
    permission: &Permission,
    certificate: &X509,
    key: &PKey<Private>,
) -> Result<Vec<u8>, Refused> {
    sign_in_domain(RENEWAL_DOMAIN, permission, certificate, key)
}

/// Sign `permission` under `domain`.
fn sign_in_domain(
    domain: &[u8],
    permission: &Permission,
    certificate: &X509,
    key: &PKey<Private>,
) -> Result<Vec<u8>, Refused> {
    let payload = serde_json::to_vec(permission).map_err(|_| Refused::Malformed)?;
    let certificate = certificate.to_der().map_err(|_| Refused::GrantKey)?;
    if payload.len() > MAX_PAYLOAD || certificate.len() > MAX_CERTIFICATE {
        return Err(Refused::Malformed);
    }
    let signature = Signer::new_without_digest(key)
        .and_then(|mut signer| signer.sign_oneshot_to_vec(&signed_message(domain, &payload)))
        .map_err(|_| Refused::Signature)?;
    if signature.len() != SIGNATURE {
        return Err(Refused::Signature);
    }
    let length = u16::try_from(certificate.len()).map_err(|_| Refused::Malformed)?;
    let mut bytes = length.to_le_bytes().to_vec();
    bytes.extend_from_slice(&certificate);
    bytes.extend_from_slice(&signature);
    bytes.extend_from_slice(&payload);
    Ok(bytes)
}

/// The bytes the grant key signs for `payload`.
fn signed_message(domain: &[u8], payload: &[u8]) -> Vec<u8> {
    [domain, payload].concat()
}

/// Check a permission as the node `host` does at Unix second `now`, against its
/// pinned CA certificates `roots`: signer, signature, version, node, times and
/// scopes, in that order. The client's proof is checked separately
/// ([`verify_proof`]).
///
/// # Errors
/// The first check that fails.
pub fn verify(bytes: &[u8], roots: &[X509], host: Uuid, now: u64) -> Result<Permission, Refused> {
    check(PERMISSION_DOMAIN, bytes, roots, host, Some(now))
}

/// Check a renewal as the node `host` does at Unix second `now`: the same checks as
/// [`verify`], against the renewal signature domain.
///
/// # Errors
/// The first check that fails.
pub fn verify_renewal(
    bytes: &[u8],
    roots: &[X509],
    host: Uuid,
    now: u64,
) -> Result<Permission, Refused> {
    check(RENEWAL_DOMAIN, bytes, roots, host, Some(now))
}

/// Check a permission as it was on the second it was issued: the signer, the
/// signature, the version, the node and the shape, but not whether it has
/// expired since. A node uses it only to let a client resume a connection that
/// the node itself admitted under the same permission (provisional, J1527); it
/// admits nothing new.
///
/// # Errors
/// The first check that fails.
pub fn verify_at_issue(bytes: &[u8], roots: &[X509], host: Uuid) -> Result<Permission, Refused> {
    check(PERMISSION_DOMAIN, bytes, roots, host, None)
}

/// The checks of [`verify`], at `now`, or at the permission's own issue second
/// when `now` is `None`.
fn check(
    domain: &[u8],
    bytes: &[u8],
    roots: &[X509],
    host: Uuid,
    now: Option<u64>,
) -> Result<Permission, Refused> {
    if bytes.len() > MAX_PERMISSION {
        return Err(Refused::Malformed);
    }
    let (length, rest) = bytes.split_first_chunk::<2>().ok_or(Refused::Malformed)?;
    let length = usize::from(u16::from_le_bytes(*length));
    if length == 0 || length > MAX_CERTIFICATE || rest.len() < length + SIGNATURE {
        return Err(Refused::Malformed);
    }
    let (certificate, rest) = rest.split_at(length);
    let (signature, payload) = rest.split_at(SIGNATURE);
    if payload.len() > MAX_PAYLOAD {
        return Err(Refused::Malformed);
    }
    let certificate = X509::from_der(certificate).map_err(|_| Refused::Malformed)?;
    // At issue, the second to trust the signer at is the one the (still
    // unverified) payload names; the signature check below binds it.
    let at = match now {
        Some(now) => now,
        None => {
            serde_json::from_slice::<Permission>(payload)
                .map_err(|_| Refused::Malformed)?
                .issued_at
        }
    };
    verify_grant_key(&certificate, roots, at)?;
    let key = certificate.public_key().map_err(|_| Refused::GrantKey)?;
    let signed = Verifier::new_without_digest(&key)
        .and_then(|mut verifier| {
            verifier.verify_oneshot(signature, &signed_message(domain, payload))
        })
        .map_err(|_| Refused::Signature)?;
    if !signed {
        return Err(Refused::Signature);
    }
    let permission: Permission = serde_json::from_slice(payload).map_err(|_| Refused::Malformed)?;
    if permission.v != VERSION {
        return Err(Refused::Malformed);
    }
    if permission.host != host {
        return Err(Refused::Node);
    }
    let lifetime = permission.expires_at.checked_sub(permission.issued_at);
    if lifetime.is_none_or(|lifetime| lifetime == 0 || lifetime > MAX_LIFETIME) {
        return Err(Refused::Time);
    }
    // The stream bound is signed, mandatory and bounded: no value above seven
    // days from issue, none that ends before the permission itself does.
    if permission.stream_until < permission.expires_at
        || permission.stream_until > permission.issued_at.saturating_add(MAX_STREAM)
    {
        return Err(Refused::Time);
    }
    if let Some(now) = now
        && (permission.issued_at > now.saturating_add(CLOCK_SKEW)
            || permission.expires_at.saturating_add(CLOCK_SKEW) <= now)
    {
        return Err(Refused::Time);
    }
    if permission.scopes.is_empty() {
        return Err(Refused::Scope);
    }
    Ok(permission)
}

/// The end (`notAfter`, Unix seconds) of the grant key certificate inside
/// `bytes`: the same certificate the verification just chained to the CA, so the
/// bound a node derives from it is the one the signature was checked against.
///
/// # Errors
/// [`Refused::Malformed`] when `bytes` hold no certificate.
pub fn grant_key_end(bytes: &[u8]) -> Result<u64, Refused> {
    let (length, rest) = bytes.split_first_chunk::<2>().ok_or(Refused::Malformed)?;
    let length = usize::from(u16::from_le_bytes(*length));
    let der = rest.get(..length).ok_or(Refused::Malformed)?;
    let certificate = X509::from_der(der).map_err(|_| Refused::Malformed)?;
    let epoch = openssl::asn1::Asn1Time::from_unix(0).map_err(|_| Refused::Malformed)?;
    let diff = epoch
        .diff(certificate.not_after())
        .map_err(|_| Refused::Malformed)?;
    let seconds = i64::from(diff.days) * 86_400 + i64::from(diff.secs);
    u64::try_from(seconds).map_err(|_| Refused::Malformed)
}

/// Whether `certificate` is a grant key of one of `roots`, valid at `now`:
/// an Ed25519 leaf that is not a CA, whose only extended key usage is
/// [`GRANT_KEY_USAGE_OID`], with exactly one subject alternative name,
/// [`GRANT_KEY_URI`].
///
/// The usage is checked on the certificate's own bytes, because the TLS library
/// shows only the usages it knows by name and would pass a certificate that
/// carries document signing next to a TLS usage. This is also the issuer's check
/// on what it just signed, so a regression cannot pass both ends.
///
/// # Errors
/// [`Refused::GrantKey`] for anything else, including every other certificate
/// the same CA signs.
pub fn verify_grant_key(certificate: &X509, roots: &[X509], now: u64) -> Result<(), Refused> {
    let refused = |_| Refused::GrantKey;
    if !has_grant_key_constraints(&certificate.to_der().map_err(refused)?) {
        return Err(Refused::GrantKey);
    }
    let names = certificate.subject_alt_names().ok_or(Refused::GrantKey)?;
    if names.len() != 1 || names.get(0).and_then(GeneralNameRef::uri) != Some(GRANT_KEY_URI) {
        return Err(Refused::GrantKey);
    }
    if certificate.public_key().map_err(refused)?.id() != Id::ED25519 || roots.is_empty() {
        return Err(Refused::GrantKey);
    }
    let mut trust = X509StoreBuilder::new().map_err(refused)?;
    for root in roots {
        trust.add_cert(root.clone()).map_err(refused)?;
    }
    let mut parameters = X509VerifyParam::new().map_err(refused)?;
    parameters.set_time(i64::try_from(now).map_err(|_| Refused::GrantKey)?);
    trust.set_param(&parameters).map_err(refused)?;
    let chain = Stack::new().map_err(refused)?;
    let valid = X509StoreContext::new()
        .map_err(refused)?
        .init(&trust.build(), certificate, &chain, |context| {
            context.verify_cert()
        })
        .map_err(refused)?;
    if valid {
        Ok(())
    } else {
        Err(Refused::GrantKey)
    }
}

/// `basicConstraints` (2.5.29.19) as DER object identifier content.
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
/// `extKeyUsage` (2.5.29.37) as DER object identifier content.
const OID_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
/// `keyUsage` (2.5.29.15) as DER object identifier content.
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
/// A `keyUsage` value that sets only `digitalSignature`: a bit string of one
/// byte with seven unused bits.
const ONLY_DIGITAL_SIGNATURE: &[u8] = &[0x03, 0x02, 0x07, 0x80];
/// A `basicConstraints` value that says "not a CA": an empty sequence, because
/// `cA` defaults to false and DER leaves a default out.
const NOT_A_CA: &[u8] = &[0x30, 0x00];
/// An `extKeyUsage` value that lists only [`GRANT_KEY_USAGE_OID`]
/// (1.3.6.1.5.5.7.3.36): a sequence of one eight-byte object identifier.
const ONLY_DOCUMENT_SIGNING: &[u8] = &[
    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x24,
];

/// Split one DER element off the front of `bytes`: its tag, its content and
/// what follows. `None` for anything but a well-formed definite length.
fn der_element(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (digits, rest) = rest.split_at(count);
        let length = digits
            .iter()
            .fold(0_usize, |sum, digit| (sum << 8) | usize::from(*digit));
        (length, rest)
    };
    (rest.len() >= length).then(|| (tag, &rest[..length], &rest[length..]))
}

/// The value of the one extension of `der` (a certificate) whose identifier is
/// `oid`: `None` when it is missing, repeated or the certificate is malformed.
fn extension_value<'a>(der: &'a [u8], oid: &[u8]) -> Option<&'a [u8]> {
    extension(der, oid).map(|(_, value)| value)
}

/// Like [`extension_value`], with whether the extension is marked critical.
fn extension<'a>(der: &'a [u8], oid: &[u8]) -> Option<(bool, &'a [u8])> {
    let (_, certificate, _) = der_element(der)?;
    let (_, mut fields, _) = der_element(certificate)?;
    // The extensions are the `[3]` element of the signed part.
    let extensions = loop {
        let (tag, content, rest) = der_element(fields)?;
        if tag == 0xa3 {
            break content;
        }
        fields = rest;
    };
    let (_, mut list, _) = der_element(extensions)?;
    let mut found = None;
    while !list.is_empty() {
        let (_, extension, rest) = der_element(list)?;
        list = rest;
        let (tag, name, rest) = der_element(extension)?;
        if tag != 0x06 || name != oid {
            continue;
        }
        // An optional `critical` flag sits between the name and the value.
        let (tag, content, rest) = der_element(rest)?;
        let (critical, tag, content) = if tag == 0x01 {
            let (tag, value, _) = der_element(rest)?;
            (content == [0xff], tag, value)
        } else {
            (false, tag, content)
        };
        if tag != 0x04 || found.replace((critical, content)).is_some() {
            return None;
        }
    }
    found
}

/// Whether the certificate in `der` says it is not a CA, may only sign
/// documents, and has a critical `keyUsage` of `digitalSignature` alone, as
/// every grant key does (contracts/node-service.md §1).
fn has_grant_key_constraints(der: &[u8]) -> bool {
    extension_value(der, OID_BASIC_CONSTRAINTS) == Some(NOT_A_CA)
        && extension(der, OID_KEY_USAGE) == Some((true, ONLY_DIGITAL_SIGNATURE))
        && extension_value(der, OID_EXTENDED_KEY_USAGE) == Some(ONLY_DOCUMENT_SIGNING)
}

/// The bytes a client signs to show it holds the permitted key, bound to one
/// TLS connection by its exported keying material and to one permission.
fn proof_message(exporter: &[u8; 32], permission: &[u8]) -> Vec<u8> {
    let mut digest = Sha256::new();
    digest.update(permission);
    [PROOF_DOMAIN, exporter, &digest.finish()].concat()
}

/// Make the client's proof for `permission` on the connection that exported
/// `exporter`.
///
/// # Errors
/// [`Refused::Proof`] if the key cannot sign.
pub fn prove(
    key: &PKey<Private>,
    exporter: &[u8; 32],
    permission: &[u8],
) -> Result<Vec<u8>, Refused> {
    Signer::new_without_digest(key)
        .and_then(|mut signer| signer.sign_oneshot_to_vec(&proof_message(exporter, permission)))
        .map_err(|_| Refused::Proof)
}

/// Check the client's proof against the permitted `client_key`.
///
/// # Errors
/// [`Refused::Proof`] unless the signature matches this connection, this
/// permission and this key.
pub fn verify_proof(
    client_key: &[u8; 32],
    exporter: &[u8; 32],
    permission: &[u8],
    proof: &[u8],
) -> Result<(), Refused> {
    let refused = |_| Refused::Proof;
    let key = PKey::public_key_from_raw_bytes(client_key, Id::ED25519).map_err(refused)?;
    let valid = Verifier::new_without_digest(&key)
        .and_then(|mut verifier| {
            verifier.verify_oneshot(proof, &proof_message(exporter, permission))
        })
        .map_err(refused)?;
    if valid { Ok(()) } else { Err(Refused::Proof) }
}

/// The permitted client key travels as hexadecimal text.
mod hex_key {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    /// Write the key as 64 lowercase hexadecimal characters.
    pub fn serialize<S: Serializer>(key: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{:x}", base16ct::HexDisplay(key)))
    }

    /// Read exactly 32 bytes of hexadecimal text.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(deserializer)?;
        let mut key = [0; 32];
        match base16ct::mixed::decode(text.as_bytes(), &mut key) {
            Ok(decoded) if decoded.len() == 32 => Ok(key),
            _ => Err(D::Error::custom(
                "client key must be 32 bytes in hexadecimal",
            )),
        }
    }
}

/// Tests of the permission and its node-side checks.
#[cfg(test)]
#[path = "node_permission_tests.rs"]
mod tests;
