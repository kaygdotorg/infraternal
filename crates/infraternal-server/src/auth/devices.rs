//! Single-use device approval and exact-scope API key authorization [27,28].
//!
//! Starting an approval is public, so the rows it creates are bounded (#263):
//! expired rows are deleted on every start, the server holds at most
//! [`MAX_PENDING_APPROVALS`] unexpired approvals, and each source network
//! holds at most its [`SOURCE_CAPS`] share. The caps nest (an IPv6 /64, /56
//! and /48; an IPv4 address and /24), so one ordinary allocation cannot fill
//! the server cap and refuse every other `up` (#263, J134 P2-2). The
//! per-source counts live in memory only, so client addresses are never
//! written to the database. A restart forgets them; the server cap still
//! holds because it counts database rows.
use super::{
    Auth, B64, Engine, Error, Result, Row, Value,
    device_approval::{ApprovalTarget, Approved, can_approve_devices, join_mode, record_approval},
    hash, json,
    keys::archive_terminal_keys,
    random, require_live_session_tx,
};
use base64::engine::general_purpose::STANDARD_NO_PAD as FingerprintB64;
/// The join link's sizes and start fields (D498).
use infraternal_sign_in::join_link as link;
use serde::{Deserialize, Serialize};
#[cfg(feature = "remote")]
use sha2::{Digest, Sha256};
use std::{collections::HashMap, net::IpAddr};
use uuid::Uuid;

/// A key's lifetime when the request names none (D333: "short by default, for example 24
/// hours"), and the shortest lifetime a request may ask for.
pub(crate) const DEFAULT_KEY_LIFETIME_SECONDS: i64 = 86_400;
const MIN_KEY_LIFETIME_SECONDS: i64 = 3_600;

/// Most unexpired approvals (sign-in and machine join) the server holds at once.
pub(crate) const MAX_PENDING_APPROVALS: i64 = 1024;
/// Most unexpired approvals each enclosing source network may hold, as
/// (prefix length, cap). A person retrying a sign-in or `up` a few times stays
/// well under the innermost cap. A site's /56 or a tunnel broker's /48 holds
/// at most 32, so filling the server cap needs 32 distinct /48s or /24s.
/// Rejected: evicting the oldest uninspected approval at the server cap. A
/// fast flood would then displace a real code in the seconds before its owner
/// opens it, while caps never remove an approval they admitted.
const SOURCE_CAPS: Caps = Caps {
    v6: [(64, 5), (56, 16), (48, 32)],
    v4: [(32, 5), (24, 32)],
};

/// Nested per-network caps for each address family; see [`SOURCE_CAPS`].
struct Caps {
    v6: [(u8, usize); 3],
    v4: [(u8, usize); 2],
}

/// One enclosing network of a caller: its masked address and prefix length.
type Network = (IpAddr, u8);

impl Caps {
    /// Every network enclosing `source` that has a cap, with that cap.
    /// IPv4-mapped IPv6 addresses count as their IPv4 address.
    fn networks(&self, source: IpAddr) -> impl Iterator<Item = (Network, usize)> + '_ {
        let source = crate::runtime::device_source(source);
        let (v6, v4) = match source {
            IpAddr::V6(address) => (Some(u128::from(address)), None),
            IpAddr::V4(address) => (None, Some(u32::from(address))),
        };
        let v6 = v6.into_iter().flat_map(|bits| {
            self.v6.iter().map(move |&(prefix, cap)| {
                let mask = u128::MAX << (128 - u32::from(prefix));
                ((IpAddr::V6((bits & mask).into()), prefix), cap)
            })
        });
        let v4 = v4.into_iter().flat_map(|bits| {
            self.v4.iter().map(move |&(prefix, cap)| {
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
                ((IpAddr::V4((bits & mask).into()), prefix), cap)
            })
        });
        v6.chain(v4)
    }
}

/// Join keys can serve fleets. They use the approval networks with four times
/// each allowance, on their own clock and bucket map.
#[cfg(feature = "remote")]
pub(super) fn join_key_source_caps(source: IpAddr) -> impl Iterator<Item = (Network, u8)> {
    SOURCE_CAPS
        .networks(source)
        .map(|(network, cap)| (network, u8::try_from(cap * 4).unwrap_or(u8::MAX)))
}
/// Approval and receipt lifetime in seconds (D311).
pub(super) const APPROVAL_LIFETIME: i64 = 600;
/// How often one machine join may be opened for review.
pub(super) const JOIN_INSPECTIONS: i64 = 5;

/// Expiry times of the approvals started inside each capped source network;
/// a network's entry vanishes with its last unexpired approval. Each expiry
/// was admitted under the server cap and is recorded once per enclosing
/// network (at most three), and a row leaves the table before expiry only when
/// an owner approves and redeems its sign-in, so the map tracks the cap.
#[derive(Default)]
pub(super) struct PendingSources(HashMap<Network, Vec<i64>>);

/// Most approval ceremonies waiting for a passkey at once (each lives
/// for one ceremony lifetime). Each person holds at most
/// [`super::webauthn::PER_PERSON_CEREMONIES`] of them.
const MAX_APPROVAL_CEREMONIES: usize = 1024;

/// Approval passkey ceremonies, keyed by ceremony ID. Each is bound to
/// the session that started it and the code it approves.
#[derive(Default)]
pub(super) struct ApprovalCeremonies(pub(super) HashMap<String, ApprovalCeremony>, u64);

/// One passkey ceremony that may approve exactly one request for one session.
pub(super) struct ApprovalCeremony {
    /// `sign_in` or `join_machine`, read when the ceremony started.
    kind: String,
    session_hash: String,
    pub(super) user_id: String,
    code_hash: String,
    /// How the approver reached the request, for the audit record.
    via: &'static str,
    expires: i64,
    /// Start order: expiry has one-second resolution, so this decides which
    /// of a person's ceremonies is oldest.
    order: u64,
}

/// Public, bounded machine facts shown before a fresh passkey approves enrollment [#263].
///
/// `mode` is `system` (the infraternal agent runs as root, `execution_uid` 0),
/// `user` (a non-zero `execution_uid`) or `device` (no `execution_uid`; the key
/// is P-256; an iPhone, #580). `key_fingerprint` is
/// `SHA256:` and the unpadded base64 of the key digest in the key's own
/// algorithm ([`crate::identity_key::IdentityKey::digest`]).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JoinMachineRequest {
    pub(crate) host_id: Uuid,
    pub(crate) hostname: String,
    pub(crate) mode: String,
    /// Present for `system` and `user`, absent for `device`. Host requests
    /// serialise exactly as before, so stored approvals keep their bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) execution_uid: Option<u32>,
    pub(crate) key_fingerprint: String,
}

/// A passkey-approved machine request retained only until its ten-minute receipt expires.
#[cfg(feature = "remote")]
pub(crate) struct ApprovedMachineJoin {
    pub(crate) user_id: String,
    pub(crate) session_hash: String,
    pub(crate) issued_at: i64,
    pub(crate) expires_at: i64,
    pub(crate) request: JoinMachineRequest,
}

/// Whether the server's certificate authority can sign a machine certificate
/// right now. A machine join is useless while it cannot: the machine would be
/// refused when it collects its certificate, long after the approver left
/// (#799). The HTTP layer reads it from the CA source's lock state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JoinSigning {
    /// Unlocked, or a source that never locks.
    Available,
    /// Host connections are locked; an administrator must unlock them first.
    Locked,
}

/// What an approver's tap carries besides its passkey proof (#901): whether the server can
/// sign a host's join right now, and whether the owner asked to record the host as the
/// infraternal agent on this server. Bundled so the finish call stays short.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ApproveTap {
    /// Whether the certificate authority can sign the joining host's certificate now.
    pub(crate) signing: JoinSigning,
    /// Whether the owner asked to mark the committed host as the infraternal agent on this
    /// server. Refused for anyone but the owner and for anything but a host join.
    pub(crate) own_device: bool,
}

impl ApproveTap {
    /// A plain tap on a server whose certificate authority can sign, asking for no mark.
    #[cfg(test)]
    pub(crate) const PLAIN: Self = Self {
        signing: JoinSigning::Available,
        own_device: false,
    };
}

/// One approval about to be granted: who, which row, and on what proof.
struct ApprovalGrant<'a> {
    /// The approving person.
    user: &'a str,
    /// The key of the request's row.
    code_hash: &'a str,
    /// The kind read when the ceremony started.
    kind: &'a str,
    /// The passkey that signed the ceremony; absent only in tests.
    credential: Option<&'a str>,
    /// How the approver reached the request.
    via: &'static str,
}

/// Inputs to store a pending approval after the service has validated it.
struct ApprovalDraft<'a> {
    token: &'a str,
    code: &'a str,
    kind: &'a str,
    scopes: &'a str,
    device: &'a str,
    request: Option<&'a str>,
    /// Whether starting this request adds a waiting Inbox item.
    waiting_device: bool,
    /// A host's join-link fields, stored unchanged for the approver (D498).
    link: Option<&'a LinkFields>,
    /// The key lifetime the approval page shows and the redeemed key keeps (D333).
    lifetime: i64,
    now: i64,
}

impl JoinMachineRequest {
    /// The algorithm the approved key must use: P-256 for a `device`, Ed25519
    /// for every host (owner question Q4 on #580: only devices hold P-256 keys).
    /// The invitation records it, and the join refuses a CSR of the other one.
    #[cfg(feature = "remote")]
    pub(crate) fn key_algorithm(&self) -> crate::identity_key::KeyAlgorithm {
        if self.mode == "device" {
            crate::identity_key::KeyAlgorithm::P256
        } else {
            crate::identity_key::KeyAlgorithm::Ed25519
        }
    }

    /// The 32-byte key digest named by `key_fingerprint`, refusing any other spelling.
    pub(crate) fn key_digest(&self) -> Result<[u8; 32]> {
        let encoded = self
            .key_fingerprint
            .strip_prefix("SHA256:")
            .ok_or(Error::Invalid)?;
        let decoded = FingerprintB64.decode(encoded).map_err(|_| Error::Invalid)?;
        if decoded.len() != 32 || FingerprintB64.encode(&decoded) != encoded {
            return Err(Error::Invalid);
        }
        decoded.try_into().map_err(|_| Error::Invalid)
    }

    /// The host name is the one fact the owner reads before approving, so it
    /// is exactly the ASCII set `infraternal up` sends: no bidi, zero-width or
    /// look-alike character can make it read as another machine (#263, J134 P3-3).
    /// Returns the key digest once the name, the mode and its uid agree.
    fn validate(&self) -> Result<[u8; 32]> {
        if self.hostname.is_empty()
            || self.hostname.len() > 128
            || !self
                .hostname
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            || !match (self.mode.as_str(), self.execution_uid) {
                ("system", Some(uid)) => uid == 0,
                ("user", Some(uid)) => uid != 0,
                ("device", None) => true,
                _ => false,
            }
        {
            return Err(Error::Invalid);
        }
        self.key_digest()
    }

    fn fingerprint(&self) -> Result<String> {
        self.key_digest()?;
        Ok(self.key_fingerprint.clone())
    }

    /// Derive one stable, short-lived invitation capability from its exact approval.
    #[cfg(feature = "remote")]
    pub(crate) fn receipt_token(&self, poll_token: &str) -> Result<String> {
        let poll_bytes = B64.decode(poll_token).map_err(|_| Error::Denied)?;
        if poll_bytes.len() != 32 || B64.encode(&poll_bytes) != poll_token {
            return Err(Error::Denied);
        }
        let key_digest = self.key_digest()?;
        let mut digest = Sha256::new();
        // A host's receipt keeps its v1 bytes, so an approval in flight across an
        // update still derives the same invitation. A device has no uid and
        // gets its own domain, so no host receipt input can equal a device one.
        digest.update(match self.execution_uid {
            Some(_) => b"infraternal/device-join-receipt/v1\0".as_slice(),
            None => b"infraternal/device-join-receipt/v1-device\0".as_slice(),
        });
        digest.update(poll_bytes);
        digest.update(self.host_id.as_bytes());
        digest.update(self.mode.as_bytes());
        if let Some(uid) = self.execution_uid {
            digest.update(uid.to_be_bytes());
        }
        digest.update(key_digest);
        Ok(B64.encode(digest.finalize()))
    }
}

/// Whether the inspection spent one attempt and exhausted the budget.
pub(super) struct Inspection {
    /// Whether a waiting request spent an inspection.
    pub(super) spent: bool,
    /// Whether this spend makes the request disappear from the waiting list.
    last: bool,
}

/// Count one look at a waiting join request. `false` means none is left to spend,
/// or the request no longer waits: the write checks that itself, as the approval
/// does, instead of trusting an earlier read.
///
/// # Errors
/// A database failure.
pub(super) async fn spend_inspection(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    code_hash: &str,
    now: i64,
) -> Result<Inspection> {
    let attempts: Option<i64> = sqlx::query_scalar(
        "UPDATE approvals SET inspect_attempts=inspect_attempts+1 \
         WHERE code_hash=? AND expires>? AND kind='join_machine' AND user_id IS NULL \
         AND inspect_attempts<? RETURNING inspect_attempts",
    )
    .bind(code_hash)
    .bind(now)
    .bind(JOIN_INSPECTIONS)
    .fetch_optional(&mut **transaction)
    .await?;
    Ok(Inspection {
        spent: attempts.is_some(),
        last: attempts == Some(JOIN_INSPECTIONS),
    })
}

/// Fuzz hook: a machine-join approval request either fails validation or
/// carries exactly the facts the approval page may show, and its receipt is
/// a pure function of the request and a canonical 32-byte poll token.
///
/// The first input byte is the length of the poll token that follows; the
/// rest is the request JSON.
#[cfg(all(feature = "remote", any(test, feature = "parser-checks")))]
pub(crate) fn check_join_machine_sample(data: &[u8]) {
    let [token_len, rest @ ..] = data else {
        return;
    };
    let (token, json) = rest.split_at(usize::from(*token_len).min(rest.len()));
    let token = String::from_utf8_lossy(token);
    let Ok(request) = serde_json::from_slice::<JoinMachineRequest>(json) else {
        return;
    };
    let Ok(digest) = request.validate() else {
        return;
    };
    assert!((1..=128).contains(&request.hostname.len()));
    assert!(request.hostname.bytes().all(|byte| byte.is_ascii_graphic()));
    match request.mode.as_str() {
        "system" => assert_eq!(request.execution_uid, Some(0)),
        "user" => assert!(request.execution_uid.is_some_and(|uid| uid != 0)),
        "device" => assert!(request.execution_uid.is_none()),
        other => panic!("an unknown mode {other:?} was accepted"),
    }
    assert_eq!(
        request.key_fingerprint,
        format!("SHA256:{}", FingerprintB64.encode(digest))
    );
    assert_eq!(
        request.fingerprint().ok().as_ref(),
        Some(&request.key_fingerprint)
    );
    match (request.receipt_token(&token), request.receipt_token(&token)) {
        (Ok(first), Ok(second)) => {
            assert_eq!(first, second);
            assert_eq!(B64.decode(&first).map(|bytes| bytes.len()).ok(), Some(32));
            assert_eq!(
                B64.decode(token.as_ref()).map(|bytes| bytes.len()).ok(),
                Some(32)
            );
        }
        (Err(_), Err(_)) => {}
        _ => panic!("the receipt token is not a pure function of its input"),
    }
}

/// A host request's join-link fields, decoded from the start request and size-checked. The
/// bytes are kept exactly as the host sent them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkFields {
    /// The exact offer bytes (§5).
    pub(crate) offer: Vec<u8>,
    /// The raw composite identity key.
    pub(crate) identity_key: Vec<u8>,
    /// `tag_machine`.
    pub(crate) tag_machine: Vec<u8>,
}

impl LinkFields {
    /// Decode the start fields: canonical unpadded base64url of the contract's sizes. Nothing
    /// else is checked here; `join_link::offer_matches` compares the offer with the machine facts.
    ///
    /// # Errors
    /// [`Error::Invalid`] for any other encoding or size.
    pub(crate) fn decode(start: &link::LinkStart) -> Result<Self> {
        Ok(Self {
            offer: decode_sized(&start.offer, link::MIN_OFFER_BYTES, link::MAX_OFFER_BYTES)?,
            identity_key: decode_sized(
                &start.identity_key,
                link::IDENTITY_KEY_BYTES,
                link::IDENTITY_KEY_BYTES,
            )?,
            tag_machine: decode_sized(&start.tag_machine, link::TAG_BYTES, link::TAG_BYTES)?,
        })
    }

    /// The three fields as the approver receives them, unchanged.
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "offer": B64.encode(&self.offer),
            "identity_key": B64.encode(&self.identity_key),
            "tag_machine": B64.encode(&self.tag_machine),
        })
    }
}

/// Decode canonical unpadded base64url of `min..=max` bytes.
pub(super) fn decode_sized(text: &str, min: usize, max: usize) -> Result<Vec<u8>> {
    // Four characters carry three bytes; refuse long text before decoding it.
    if text.len() > max.div_ceil(3) * 4 {
        return Err(Error::Invalid);
    }
    let bytes = B64.decode(text).map_err(|_| Error::Invalid)?;
    if !(min..=max).contains(&bytes.len()) || B64.encode(&bytes) != text {
        return Err(Error::Invalid);
    }
    Ok(bytes)
}

/// Whether a stored request is a host's join (`system` or `user`), which only a join link may
/// approve (D498 §7). A phone's join (`device`) and a sign-in are not.
fn is_host_join(kind: &str, request_json: Option<&str>) -> bool {
    kind == "join_machine"
        && matches!(
            super::device_approval::join_mode(request_json).as_deref(),
            Some("system" | "user")
        )
}

/// Whether a requester-chosen device label is safe to show on the approval page.
///
/// The label is the name the owner reads before tapping, and later the name of the
/// key in the key list. It is 1–128 bytes of printable ASCII (space to `~`), the
/// set the CLI already sends. Control, bidi, zero-width and other non-ASCII
/// characters are refused so a label cannot render as a different device or hide
/// part of itself (#559 F3, the same rule as the join host name, J134 P3-3).
fn readable_label(device: &str) -> bool {
    !device.is_empty()
        && device.len() <= 128
        && device.bytes().all(|byte| matches!(byte, b' '..=b'~'))
}

#[allow(clippy::missing_errors_doc)]
impl Auth {
    /// Start device-code approval with the default key lifetime. `source` is the caller's
    /// trusted address; it is accounted by network.
    pub async fn device_start(
        &self,
        device: &str,
        scopes: Vec<String>,
        source: IpAddr,
        now: i64,
    ) -> Result<Value> {
        self.device_start_for(device, scopes, None, source, now)
            .await
    }

    /// Start device-code approval. Only the high-entropy polling token can redeem approval.
    /// `source` is the caller's trusted address; it is accounted by network.
    ///
    /// D333: the passkey tap that approves the key also approves its lifetime. The request
    /// carries it (default 24 h, at least 1 h, at most the owner's key-lifetime policy), the
    /// approval page shows it next to the exact scopes, and the redeemed key ends at that
    /// time however often it is renewed.
    pub async fn device_start_for(
        &self,
        device: &str,
        scopes: Vec<String>,
        lifetime: Option<i64>,
        source: IpAddr,
        now: i64,
    ) -> Result<Value> {
        let lifetime = lifetime.unwrap_or(DEFAULT_KEY_LIFETIME_SECONDS);
        let policy: i64 = sqlx::query_scalar(
            "SELECT api_key_lifetime_days*86400 FROM server_settings WHERE id=1",
        )
        .fetch_one(&self.pool)
        .await?;
        if !(MIN_KEY_LIFETIME_SECONDS..=policy.max(MIN_KEY_LIFETIME_SECONDS)).contains(&lifetime) {
            return Err(Error::Invalid);
        }
        if !readable_label(device)
            || scopes.is_empty()
            || scopes.len() > 32
            // The one list the clients request from, so the two sides cannot drift.
            || scopes.iter().any(|s| {
                !infraternal_sign_in::SCOPES.contains(&s.as_str())
                    && !infraternal_sign_in::ADDITIONAL_SCOPES.contains(&s.as_str())
            })
        {
            return Err(Error::Invalid);
        }
        let token = random();
        let code = B64.encode(rand::random::<[u8; 12]>());
        let scopes = serde_json::to_string(&scopes)?;
        self.insert_approval(
            ApprovalDraft {
                token: &token,
                code: &code,
                kind: "sign_in",
                scopes: &scopes,
                device,
                request: None,
                waiting_device: false,
                link: None,
                lifetime,
                now,
            },
            source,
        )
        .await
    }

    /// Start a D311-style fresh-passkey approval that requests one machine identity [#263].
    ///
    /// A host sends its join-link fields with it (D498 §7 step 1.3). They are stored unchanged
    /// for the approver and must name the same host as `request`; a phone sends none. A host
    /// request without them is still stored, but no one can approve it: the approval page asks
    /// the person to scan the code on the host's screen instead.
    pub(crate) async fn device_join_start(
        &self,
        device: &str,
        request: JoinMachineRequest,
        link: Option<&infraternal_sign_in::join_link::LinkStart>,
        source: IpAddr,
        now: i64,
    ) -> Result<Value> {
        if !readable_label(device) || now < 0 {
            return Err(Error::Invalid);
        }
        request.validate()?;
        let link = match link {
            Some(_) if request.mode == "device" => return Err(Error::Invalid),
            Some(start) => {
                let fields = LinkFields::decode(start)?;
                // Without the keeper (`remote`) no host can be approved by link at all.
                #[cfg(feature = "remote")]
                let matches = super::join_link::offer_matches(&fields, &request);
                #[cfg(not(feature = "remote"))]
                let matches = false;
                if !matches {
                    return Err(Error::Invalid);
                }
                Some(fields)
            }
            None => None,
        };
        let token = random();
        let code = B64.encode(rand::random::<[u8; 12]>());
        let waiting_device = request.mode == "device";
        let request = serde_json::to_string(&request)?;
        self.insert_approval(
            ApprovalDraft {
                token: &token,
                code: &code,
                kind: "join_machine",
                scopes: "[]",
                device,
                request: Some(&request),
                waiting_device,
                link: link.as_ref(),
                // A machine join issues no API key; the column keeps its default.
                lifetime: DEFAULT_KEY_LIFETIME_SECONDS,
                now,
            },
            source,
        )
        .await
    }

    /// Store one approval within the pending caps (module docs), deleting expired rows first.
    async fn insert_approval(&self, approval: ApprovalDraft<'_>, source: IpAddr) -> Result<Value> {
        let now = approval.now;
        let expires = now + APPROVAL_LIFETIME;
        // Held across the transaction: concurrent starts cannot both take the last slot.
        let mut sources = self.device_sources.lock().await;
        sources.0.retain(|_, expiries| {
            expiries.retain(|&expiry| expiry > now);
            !expiries.is_empty()
        });
        if SOURCE_CAPS
            .networks(source)
            .any(|(network, cap)| sources.0.get(&network).map_or(0, Vec::len) >= cap)
        {
            return Err(Error::Throttled);
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM approvals WHERE expires<=?")
            .bind(now)
            .execute(&mut *tx)
            .await?;
        let pending: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM approvals")
            .fetch_one(&mut *tx)
            .await?;
        if pending >= MAX_PENDING_APPROVALS {
            tx.commit().await?;
            return Err(Error::Throttled);
        }
        sqlx::query(
            "INSERT INTO approvals(token_hash,code_hash,scopes,device,expires,kind,request_json,lifetime,\
             link_offer,link_identity_key,link_tag) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(hash(approval.token))
        .bind(hash(approval.code))
        .bind(approval.scopes)
        .bind(approval.device)
        .bind(expires)
        .bind(approval.kind)
        .bind(approval.request)
        .bind(approval.lifetime)
        .bind(approval.link.map(|link| link.offer.as_slice()))
        .bind(approval.link.map(|link| link.identity_key.as_slice()))
        .bind(approval.link.map(|link| link.tag_machine.as_slice()))
        .execute(&mut *tx)
        .await?;
        let device_waiting = approval.waiting_device;
        // Phones waiting now, this one included, read in the same
        // transaction: the push sender sends no second join alert while an
        // earlier phone still waits (#770 P1-1).
        let waiting: i64 = if device_waiting {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM approvals \
                 WHERE kind='join_machine' AND user_id IS NULL AND expires>? \
                 AND json_extract(request_json,'$.mode')='device'",
            )
            .bind(now)
            .fetch_one(&mut *tx)
            .await?
        } else {
            0
        };
        self.commit_device_inbox(tx, device_waiting, None).await?;
        if device_waiting {
            // The owner and administrators hear about a waiting phone (#770).
            self.push.device_waiting(waiting, expires, now);
        }
        for (network, _) in SOURCE_CAPS.networks(source) {
            sources.0.entry(network).or_default().push(expires);
        }
        // The same type the clients parse, so the two sides cannot drift.
        Ok(serde_json::to_value(
            infraternal_sign_in::DeviceStartResponse {
                poll_token: zeroize::Zeroizing::new(approval.token.to_owned()),
                user_code: approval.code.to_owned(),
                // Clients reject any other lifetime; the golden reply test keeps this equal to `APPROVAL_LIFETIME`.
                expires_in: infraternal_sign_in::APPROVAL_LIFETIME_SECONDS,
            },
        )?)
    }

    /// Test shorthand for [`Self::device_approve_start_with`] on a server
    /// whose certificate authority can sign.
    #[cfg(test)]
    pub(crate) async fn device_approve_start<'a>(
        &self,
        session_token: &str,
        target: impl Into<ApprovalTarget<'a>>,
        now: i64,
    ) -> Result<Value> {
        self.device_approve_start_with(session_token, target, JoinSigning::Available, now)
            .await
    }

    /// Start the passkey ceremony that approves exactly one pending request
    /// (a CLI sign-in, or an inspected machine join), for this session. A
    /// recent login is never enough. D311 ("approval always needs the
    /// passkey") and D333 (approving a key *is* its tap) want a tap for
    /// *this* approval, so a script in the page cannot approve other pending
    /// requests after any login (#263, J134 P3-2, J145 P3-3). Only a person
    /// [`can_approve_devices`] admits may approve a machine join.
    ///
    /// `signing` says whether the certificate authority can sign right now
    /// ([`JoinSigning`]). A machine join approved while
    /// host connections are locked would only be refused later, on the machine,
    /// so the approver is told here instead, before any passkey tap, and the
    /// link stays usable once someone unlocks (#799). A sign-in needs no
    /// signature and is never refused for this.
    pub(crate) async fn device_approve_start_with<'a>(
        &self,
        session_token: &str,
        target: impl Into<ApprovalTarget<'a>>,
        signing: JoinSigning,
        now: i64,
    ) -> Result<Value> {
        let target = target.into();
        let session = self.session(session_token, now).await?;
        let row = sqlx::query(
            "SELECT kind,request_json,link_offer IS NOT NULL AS tagged FROM approvals \
             WHERE code_hash=? AND expires>? AND user_id IS NULL \
             AND (kind='sign_in' OR (kind='join_machine' AND inspect_attempts>0))",
        )
        .bind(target.code_hash())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(Error::Denied)?;
        let kind: String = row.get("kind");
        let request_json: Option<String> = row.get("request_json");
        if !target.admits(&kind, request_json.as_deref())
            || (kind == "join_machine"
                && !can_approve_devices(
                    &self.pool,
                    &session.user_id,
                    join_mode(request_json.as_deref()).as_deref(),
                )
                .await?)
        {
            return Err(Error::Denied);
        }
        // Only someone who may approve this join learns why it cannot be approved yet.
        // A host is approved only through its join link (D498 §7 "Downgrade is closed").
        if is_host_join(&kind, request_json.as_deref()) && !row.get::<bool, _>("tagged") {
            return Err(Error::LinkRequired);
        }
        if kind == "join_machine" && signing == JoinSigning::Locked {
            return Err(Error::JoinCaLocked);
        }
        self.start_bound_approval(
            session_token,
            &session.user_id,
            kind,
            target.code_hash(),
            target.via(),
            now,
        )
        .await
    }

    /// Create a one-use ceremony for the specific host promotion attempt shown to the owner.
    #[cfg(all(feature = "ssh", feature = "remote"))]
    pub(crate) async fn start_promotion_approval(
        &self,
        token: &str,
        attempt: Uuid,
        now: i64,
    ) -> Result<Value> {
        let session = self.session(token, now).await?;
        if !session.owner {
            return Err(Error::Denied);
        }
        self.start_bound_approval(
            token,
            &session.user_id,
            "privilege.promote".to_owned(),
            attempt.to_string(),
            "link",
            now,
        )
        .await
    }

    /// Consume only the shared ceremony made for this attempt and session.
    #[cfg(all(feature = "ssh", feature = "remote"))]
    pub(crate) async fn verify_promotion_approval(
        &self,
        token: &str,
        attempt: Uuid,
        ceremony: &str,
        proof: Value,
        now: i64,
    ) -> Result<super::PromotionApproval> {
        let (_, verified) = self
            .finish_bound_approval(
                token,
                &attempt.to_string(),
                Some("privilege.promote"),
                ceremony,
                proof,
                now,
            )
            .await?;
        Ok(super::PromotionApproval {
            attempt,
            passkey: verified,
        })
    }

    /// Start the shared passkey ceremony after the caller has checked who may
    /// approve this request. The binding names immutable facts, not a parameter
    /// the approving browser can replace.
    pub(super) async fn start_bound_approval(
        &self,
        session_token: &str,
        person: &str,
        kind: String,
        binding: String,
        via: &'static str,
        now: i64,
    ) -> Result<Value> {
        let mut ceremonies = self.approval_ceremonies.lock().await;
        ceremonies.0.retain(|_, ceremony| ceremony.expires > now);
        // One person holds at most a few; their own oldest makes room, and
        // its passkey ceremony goes with it (#263, J161 P3-2).
        let mut mine: Vec<_> = ceremonies
            .0
            .iter()
            .filter(|(_, ceremony)| ceremony.user_id == person)
            .map(|(id, ceremony)| (ceremony.order, id.clone()))
            .collect();
        if mine.len() >= super::webauthn::PER_PERSON_CEREMONIES {
            mine.sort_unstable();
            let excess = mine.len() + 1 - super::webauthn::PER_PERSON_CEREMONIES;
            let mut pending = self.pending.lock().await;
            for (_, id) in &mine[..excess] {
                ceremonies.0.remove(id);
                pending.logins.remove(id);
            }
        }
        if ceremonies.0.len() >= MAX_APPROVAL_CEREMONIES {
            return Err(Error::Throttled);
        }
        let start = self.login_start(person, now).await?;
        let id = start["ceremony"].as_str().ok_or(Error::Denied)?.to_owned();
        ceremonies.1 += 1;
        let order = ceremonies.1;
        ceremonies.0.insert(
            id,
            ApprovalCeremony {
                kind,
                session_hash: hash(session_token),
                user_id: person.to_owned(),
                code_hash: binding,
                via,
                expires: now + super::CEREMONY,
                order,
            },
        );
        Ok(start)
    }

    /// Test shorthand for [`Self::device_approve_finish_with`] on a server
    /// whose certificate authority can sign.
    #[cfg(test)]
    pub(crate) async fn device_approve_finish<'a>(
        &self,
        session_token: &str,
        target: impl Into<ApprovalTarget<'a>>,
        ceremony: &str,
        proof: Value,
        now: i64,
    ) -> Result<()> {
        self.device_approve_finish_with(
            session_token,
            target,
            ceremony,
            proof,
            ApproveTap::PLAIN,
            now,
        )
        .await
    }

    /// Approve the request this ceremony was started for, with the passkey
    /// proof of that same ceremony. The ceremony is single use. A machine join
    /// is refused while the certificate authority is locked, for a lock that
    /// came between the start and the tap (#799). The ceremony is spent either way; the approval is
    /// not, so the same link can be approved again after an unlock. When the tap's `own_device`
    /// is set on a host join, only the server owner may approve it and the committed host
    /// becomes the infraternal agent on this server (#901).
    pub(crate) async fn device_approve_finish_with<'a>(
        &self,
        session_token: &str,
        target: impl Into<ApprovalTarget<'a>>,
        ceremony: &str,
        proof: Value,
        tap: ApproveTap,
        now: i64,
    ) -> Result<()> {
        let ApproveTap {
            signing,
            own_device,
        } = tap;
        let target = target.into();
        let (entry, verified) = self
            .finish_bound_approval(
                session_token,
                &target.code_hash(),
                None,
                ceremony,
                proof,
                now,
            )
            .await?;
        if entry.kind == "join_machine" && signing == JoinSigning::Locked {
            return Err(Error::JoinCaLocked);
        }
        // A host's tap binds the person to its join link; the request is approved only when
        // the roster admits the host (D498 §7, `join_link`). A phone keeps its words (§10).
        if entry.kind == "join_machine" {
            let request_json: Option<String> =
                sqlx::query_scalar("SELECT request_json FROM approvals WHERE code_hash=?")
                    .bind(&entry.code_hash)
                    .fetch_optional(&self.pool)
                    .await?
                    .flatten();
            if is_host_join(&entry.kind, request_json.as_deref()) {
                #[cfg(feature = "remote")]
                return self
                    .link_bind(
                        session_token,
                        &entry.user_id,
                        &entry.code_hash,
                        super::join_link::LinkTap {
                            credential: verified.credential(),
                            via: entry.via,
                            own_device,
                        },
                        now,
                    )
                    .await;
                #[cfg(not(feature = "remote"))]
                return Err(Error::LinkRequired);
            }
        }
        if own_device {
            return Err(Error::Invalid);
        }
        self.approve_code(
            session_token,
            ApprovalGrant {
                user: &entry.user_id,
                code_hash: &entry.code_hash,
                kind: &entry.kind,
                credential: Some(verified.credential()),
                via: entry.via,
            },
            now,
        )
        .await
    }

    /// Verify and consume one request-bound ceremony. A device redemption
    /// supplies no action kind and cannot claim an action approval ceremony.
    pub(super) async fn finish_bound_approval(
        &self,
        session_token: &str,
        binding: &str,
        action_kind: Option<&str>,
        ceremony: &str,
        proof: Value,
        now: i64,
    ) -> Result<(ApprovalCeremony, super::VerifiedPasskey)> {
        let entry = {
            let mut ceremonies = self.approval_ceremonies.lock().await;
            let bound = ceremonies.0.get(ceremony).ok_or(Error::Denied)?;
            // Another session or another request cannot spend this ceremony,
            // and a mismatch leaves it for the page that started it.
            let kind_matches = action_kind.map_or_else(
                || matches!(bound.kind.as_str(), "sign_in" | "join_machine"),
                |action| bound.kind == action,
            );
            if bound.session_hash != hash(session_token)
                || bound.code_hash != binding
                || !kind_matches
            {
                return Err(Error::Denied);
            }
            ceremonies.0.remove(ceremony).ok_or(Error::Denied)?
        };
        if entry.expires <= now {
            return Err(Error::Denied);
        }
        let verified = self.verify_passkey(ceremony, proof, now).await?;
        if verified.user() != entry.user_id {
            return Err(Error::Denied);
        }
        Ok((entry, verified))
    }

    /// Approve with no passkey, for tests of what happens after approval
    /// (redemption, key lifetimes). The ceremony itself has its own tests.
    #[cfg(test)]
    pub(crate) async fn approve_without_passkey_for_tests(
        &self,
        session_token: &str,
        code: &str,
        now: i64,
    ) -> Result<()> {
        let session = self.session(session_token, now).await?;
        let kind: String = sqlx::query_scalar("SELECT kind FROM approvals WHERE code_hash=?")
            .bind(hash(code))
            .fetch_optional(&self.pool)
            .await?
            .ok_or(Error::Denied)?;
        self.approve_code(
            session_token,
            ApprovalGrant {
                user: &session.user_id,
                code_hash: &hash(code),
                kind: &kind,
                credential: None,
                via: "link",
            },
            now,
        )
        .await
    }

    /// Bind one pending approval of `kind` to this live session's person, in
    /// one writer transaction. For a join, `credential` is the passkey that
    /// just signed the bound ceremony; it must still be registered.
    async fn approve_code(
        &self,
        session_token: &str,
        grant: ApprovalGrant<'_>,
        now: i64,
    ) -> Result<()> {
        let ApprovalGrant {
            user,
            code_hash,
            kind,
            credential,
            via,
        } = grant;
        let mut tx = self.pool.begin().await?;
        // A same-value write takes the database writer lock before the checks below.
        sqlx::query("UPDATE users SET recovery_hash=recovery_hash WHERE id=?")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        // The tap is the ceremony `device_approve_finish` just verified, bound to this
        // session and this code (D333, D336). A tap's age on the session is not a second
        // authority here; the session must only still be live.
        require_live_session_tx(&mut tx, &hash(session_token), user, now).await?;
        if let Some(credential) = credential
            && !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM passkeys WHERE id=? AND user_id=?)",
            )
            .bind(credential)
            .bind(user)
            .fetch_one(&mut *tx)
            .await?
        {
            return Err(Error::Denied);
        }
        let mode: Option<String> = sqlx::query_scalar(
            "SELECT json_extract(request_json,'$.mode') FROM approvals WHERE code_hash=? AND expires>? AND user_id IS NULL \
             AND kind=? AND (kind='sign_in' OR inspect_attempts>0)",
        )
        .bind(code_hash)
        .bind(now)
        .bind(kind)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::Denied)?;
        if kind == "join_machine" && !can_approve_devices(&mut *tx, user, mode.as_deref()).await? {
            return Err(Error::Denied);
        }
        // The legacy passkey approval of a host is gone (D498 §7): a host is approved by its
        // committed join link. Only the test helper, which passes no passkey, still approves a
        // host here, standing in for that commit in tests of what follows approval.
        if kind == "join_machine"
            && matches!(mode.as_deref(), Some("system" | "user"))
            && credential.is_some()
        {
            return Err(Error::LinkRequired);
        }
        // `user_id IS NULL` makes a link single use: a second approval finds no row.
        let row = sqlx::query(
            "UPDATE approvals SET user_id=?,approved_session_hash=? \
             WHERE code_hash=? AND expires>? AND user_id IS NULL \
             RETURNING token_hash,device,scopes,lifetime,request_json",
        )
        .bind(user)
        .bind(hash(session_token))
        .bind(code_hash)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::Denied)?;
        let poll_hash: String = row.get("token_hash");
        record_approval(
            &mut tx,
            Approved {
                user,
                kind,
                device: row.get("device"),
                scopes: row.get("scopes"),
                lifetime: row.get("lifetime"),
                request_json: row.get::<Option<&str>, _>("request_json"),
                passkey: credential,
                via,
            },
            now,
        )
        .await?;
        self.commit_device_inbox(
            tx,
            mode.as_deref() == Some("device"),
            (kind == "join_machine").then_some(poll_hash),
        )
        .await?;
        Ok(())
    }

    /// Inspect requested device and scopes before approval (a code alone never grants access).
    ///
    /// A machine join opens only while it waits, and only for a person who may
    /// approve it: an approved link shows nothing more, and each look spends one
    /// of [`JOIN_INSPECTIONS`]. A phone's or tablet's answer also carries the
    /// account it would join, and no words to compare (Q-U5DEV (b)); a
    /// machine's answer is what `infraternal up` can be compared with, and is
    /// unchanged.
    pub(crate) async fn device_inspect<'a>(
        &self,
        token: &str,
        target: impl Into<ApprovalTarget<'a>>,
        now: i64,
    ) -> Result<Value> {
        let target = target.into();
        let session = self.session(token, now).await?;
        let code_hash = target.code_hash();
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT device,scopes,kind,request_json,lifetime,link_offer,link_identity_key,link_tag \
             FROM approvals WHERE code_hash=? AND expires>? \
             AND (kind='sign_in' OR (kind='join_machine' AND user_id IS NULL \
             AND inspect_attempts<?))",
        )
        .bind(&code_hash)
        .bind(now)
        .bind(JOIN_INSPECTIONS)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::Denied)?;
        let kind: String = row.get("kind");
        let request_json: Option<String> = row.get("request_json");
        if !target.admits(&kind, request_json.as_deref())
            || (kind == "join_machine"
                && !can_approve_devices(
                    &mut *tx,
                    &session.user_id,
                    join_mode(request_json.as_deref()).as_deref(),
                )
                .await?)
        {
            return Err(Error::Denied);
        }
        let mut waiting_changed = false;
        if kind == "join_machine" {
            let inspection = spend_inspection(&mut tx, &code_hash, now).await?;
            if !inspection.spent {
                return Err(Error::Denied);
            }
            waiting_changed =
                inspection.last && join_mode(request_json.as_deref()).as_deref() == Some("device");
        }
        let value = match kind.as_str() {
            // The approval page shows the exact lifetime next to the scopes (D333).
            "sign_in" => json!({
                "device": row.get::<String, _>("device"),
                "scopes": serde_json::from_str::<Value>(row.get("scopes"))?,
                "lifetime_seconds": row.get::<i64, _>("lifetime"),
            }),
            "join_machine" => {
                let request: JoinMachineRequest =
                    serde_json::from_str(request_json.as_deref().ok_or(Error::Invalid)?)?;
                let mut review = json!({
                    "kind": "join_machine",
                    "hostname": request.hostname,
                    "mode": request.mode,
                    "key_fingerprint": request.fingerprint()?,
                    "owner": session.owner,
                });
                // A host's join link goes to the approver unchanged; the page shows nothing
                // from it until `tag_machine` checks (D498 §7 step 2.3). `null` means the host
                // sent none, and the page asks the person to scan the code on its screen.
                if request.mode != "device" {
                    let link = match (
                        row.get::<Option<Vec<u8>>, _>("link_offer"),
                        row.get::<Option<Vec<u8>>, _>("link_identity_key"),
                        row.get::<Option<Vec<u8>>, _>("link_tag"),
                    ) {
                        (Some(offer), Some(identity_key), Some(tag_machine)) => LinkFields {
                            offer,
                            identity_key,
                            tag_machine,
                        }
                        .to_json(),
                        _ => Value::Null,
                    };
                    review["link"] = link;
                }
                // A device brings nothing to check who it is: no words, no link (Q-U5DEV (b),
                // contracts/join-link.md §10). The approver sees its name and the account it
                // joins, and approves only a device they are setting up.
                if request.mode == "device" {
                    let account: String = sqlx::query_scalar(
                        "SELECT COALESCE(NULLIF(display_name,''),username) FROM users WHERE id=?",
                    )
                    .bind(&session.user_id)
                    .fetch_one(&mut *tx)
                    .await?;
                    review["account"] = json!(account);
                }
                review
            }
            _ => return Err(Error::Invalid),
        };
        self.commit_device_inbox(tx, waiting_changed, None).await?;
        Ok(value)
    }

    /// Redeem approval once. The API key is returned only here and stored as a hash.
    pub async fn device_redeem(&self, token: &str, now: i64) -> Result<String> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query("DELETE FROM approvals WHERE token_hash=? AND expires>? AND user_id IS NOT NULL AND kind='sign_in' RETURNING user_id,device,scopes,lifetime")
            .bind(hash(token)).bind(now).fetch_optional(&mut *tx).await?.ok_or(Error::Denied)?;
        let now = api_key_time(&mut tx, now, &self.key_clock_floor).await?;
        let hard_expires_at = now.saturating_add(row.get::<i64, _>("lifetime"));
        let key = random();
        sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES (?,?,?,?,?,MIN(?,?+(SELECT api_key_lifetime_days*86400 FROM server_settings WHERE id=1)),?)")
            .bind(hash(&key))
            .bind(row.get::<String, _>("user_id"))
            .bind(row.get::<String, _>("device"))
            .bind(row.get::<String, _>("scopes"))
            .bind(now)
            .bind(hard_expires_at)
            .bind(now)
            .bind(hard_expires_at)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(key)
    }

    /// Whether a polling token names an approved machine request rather than sign-in.
    #[cfg(any(test, feature = "remote"))]
    pub(crate) async fn device_join_approved(&self, token: &str, now: i64) -> Result<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM approvals WHERE token_hash=? AND expires>? \
             AND kind='join_machine' AND user_id IS NOT NULL)",
        )
        .bind(hash(token))
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Wait at most one poll period for a known pending machine approval.
    /// The event is a hint. The caller rereads current durable authority even on timeout.
    #[cfg(feature = "remote")]
    pub(crate) async fn wait_for_device_join(
        &self,
        token: &str,
        now: i64,
        wait: std::time::Duration,
    ) -> Result<()> {
        let deadline = tokio::time::Instant::now() + wait;
        let Ok(_permit) = self.join_approval_waiters.try_acquire() else {
            return Ok(());
        };
        let poll_hash = hash(token);
        let mut changes = self.join_approval_changes.subscribe(&poll_hash);
        let pending: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM approvals WHERE token_hash=? AND expires>? \
             AND kind='join_machine' AND user_id IS NULL)",
        )
        .bind(poll_hash)
        .bind(now)
        .fetch_one(&self.pool)
        .await?;
        if pending {
            let _ = tokio::time::timeout_at(deadline, changes.changed()).await;
        }
        Ok(())
    }

    /// Read a still-live owner approval without consuming its exact-key recovery receipt.
    #[cfg(feature = "remote")]
    pub(crate) async fn approved_device_join(
        &self,
        token: &str,
        now: i64,
    ) -> Result<ApprovedMachineJoin> {
        let row = sqlx::query(
            "SELECT user_id,approved_session_hash,request_json,expires FROM approvals \
             WHERE token_hash=? AND expires>? AND kind='join_machine' AND user_id IS NOT NULL",
        )
        .bind(hash(token))
        .bind(now)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(Error::Denied)?;
        let request_json: Option<String> = row.get("request_json");
        let request: JoinMachineRequest =
            serde_json::from_str(request_json.as_deref().ok_or(Error::Invalid)?)?;
        request.validate()?;
        let expires_at = row.get::<i64, _>("expires");
        let issued_at = expires_at.checked_sub(600).ok_or(Error::Invalid)?;
        Ok(ApprovedMachineJoin {
            user_id: row.get("user_id"),
            session_hash: row
                .get::<Option<String>, _>("approved_session_hash")
                .ok_or(Error::Denied)?,
            issued_at,
            expires_at,
            request,
        })
    }

    /// Validate a CLI/MCP key for one explicit scope; no browser session or fresh-tap privilege.
    pub async fn api_authorize(&self, token: &str, scope: &str) -> Result<String> {
        let token_hash = hash(token);
        self.api_authorize_key_hash(&token_hash, scope).await
    }

    /// Validate a previously hashed key for one action without recovering its bearer value.
    /// Sliding expiry, policy clamping and ended-key archival still go through the J90 transaction.
    pub(crate) async fn api_authorize_key_hash(
        &self,
        token_hash: &str,
        scope: &str,
    ) -> Result<String> {
        let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool).await?;
        let user = self
            .api_authorize_key_hash_tx(&mut tx, token_hash, scope, None)
            .await?;
        // Expiry tombstones and the persisted clock commit on a denied call too.
        tx.commit().await?;
        user.ok_or(Error::Denied)
    }

    /// Return nonsecret owner and device context for one authenticated action.
    #[cfg(feature = "remote")]
    pub(crate) async fn api_authorize_context(
        &self,
        token_hash: &str,
        scope: &str,
    ) -> Result<(String, String)> {
        // Keep API adapters on the J90 authorizer so sliding expiry,
        // policy clamping and revocation stay one implementation.
        let user = self.api_authorize_key_hash(token_hash, scope).await?;
        let device: Option<String> = sqlx::query_scalar(
            "SELECT device FROM api_keys WHERE token_hash=? AND user_id=? AND dead=0",
        )
        .bind(token_hash)
        .bind(&user)
        .fetch_optional(&self.pool)
        .await?;
        Ok((user, device.ok_or(Error::Denied)?))
    }

    /// Recheck a key by its one-way id inside an existing writer transaction.
    /// The caller commits even when this returns `None`, preserving end metadata and the key clock.
    pub(crate) async fn api_authorize_key_hash_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        token_hash: &str,
        scope: &str,
        wall_time: Option<i64>,
    ) -> Result<Option<String>> {
        // Serialize expiry, policy clamping, renewal and revocation. An ended key
        // cannot return to the verifier table after the owner changes policy.
        let row = sqlx::query(concat!(
            "SELECT k.user_id,k.scopes,k.renewed_at,k.expires_at,k.hard_expires_at,k.dead,
                 k.inactivity_seconds,s.api_key_lifetime_days,",
            super::keys::effective_deadline!(),
            " AS deadline, EXISTS(SELECT 1 FROM api_join_policies p WHERE p.key_id=k.token_hash) AS join_key
                 FROM api_keys k CROSS JOIN server_settings s WHERE s.id=1
                 AND k.token_hash=? AND EXISTS(SELECT 1 FROM users WHERE id=k.user_id AND removed_at IS NULL)",
        ))
        .bind(token_hash)
        .fetch_optional(&mut **tx)
        .await?;
        // Sample only after the caller acquired the writer and the key was read.
        let wall_time = match wall_time {
            Some(time) => time,
            None => super::http::current_time(self)?,
        };
        let now = api_key_time(tx, wall_time, &self.key_clock_floor).await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let renewed_at: i64 = row.get("renewed_at");
        let stored_expiry: i64 = row.get("expires_at");
        let inactivity: Option<i64> = row.get("inactivity_seconds");
        let lifetime =
            inactivity.unwrap_or_else(|| row.get::<i64, _>("api_key_lifetime_days") * 86400);
        // The approved lifetime (D333) is an absolute end; renewal slides only up to it.
        let hard_end: Option<i64> = row.get("hard_expires_at");
        let deadline: i64 = row.get("deadline");
        let join_key: bool = row.get("join_key");
        if row.get::<bool, _>("dead") || deadline <= now {
            // A lagging join projection cannot permanently close a signed policy: a join
            // key keeps its row, and every other key loses its verifier in this transaction.
            if !join_key {
                let user_id: String = row.get("user_id");
                archive_terminal_keys(
                    tx,
                    &user_id,
                    now,
                    self.trusted_key_retention_time(wall_time),
                )
                .await?;
            }
            return Ok(None);
        }
        let scopes: Vec<String> = serde_json::from_str(row.get("scopes"))?;
        let allowed = scopes.iter().any(|s| s == scope);
        if join_key {
            // The keeper is the only writer of join-key renewals through its claim journal.
            return Ok(allowed.then(|| row.get("user_id")));
        }
        // Keep legacy device renewals batched. An explicit inactivity window may be short
        // enough that batching would end a key in active use.
        let renewal_interval = if inactivity.is_some() { 1 } else { 3600 };
        if allowed && lifetime > 0 && now.saturating_sub(renewed_at) >= renewal_interval {
            sqlx::query(
                "UPDATE api_keys SET renewed_at=?,expires_at=? WHERE token_hash=? AND dead=0",
            )
            .bind(now)
            .bind(
                now.saturating_add(lifetime)
                    .min(hard_end.unwrap_or(i64::MAX)),
            )
            .bind(token_hash)
            .execute(&mut **tx)
            .await?;
        } else if deadline < stored_expiry {
            // A shorter policy is permanent for this key until a valid renewal.
            sqlx::query("UPDATE api_keys SET expires_at=? WHERE token_hash=? AND dead=0")
                .bind(deadline)
                .bind(token_hash)
                .execute(&mut **tx)
                .await?;
        }
        Ok(allowed.then(|| row.get("user_id")))
    }
}

/// The writer transaction serializes the persisted high-water mark with expiry.
/// Only a new maximum writes; rollback and restart cannot make expiry time regress.
pub(super) async fn api_key_time(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    wall: i64,
    floor: &std::sync::atomic::AtomicI64,
) -> Result<i64> {
    // Include reads that raised the in-memory floor since the last write: this write persists it.
    let wall = wall.max(floor.load(std::sync::atomic::Ordering::Relaxed));
    let recorded: i64 =
        sqlx::query_scalar("SELECT api_key_time_high_water FROM server_settings WHERE id=1")
            .fetch_one(&mut **tx)
            .await?;
    if wall > recorded {
        sqlx::query("UPDATE server_settings SET api_key_time_high_water=? WHERE id=1")
            .bind(wall)
            .execute(&mut **tx)
            .await?;
    }
    Ok(wall.max(recorded))
}

/// Tests for the `device` machine-join mode (#580) and for host requests keeping their bytes.
#[cfg(all(test, feature = "remote"))]
#[allow(clippy::unwrap_used)]
mod device_mode_tests {
    use super::{FingerprintB64, JoinMachineRequest};
    use crate::identity_key::KeyAlgorithm;
    use base64::Engine;

    /// A machine-join request for `mode` and `uid` with a fixed host and key digest.
    fn request(mode: &str, execution_uid: Option<u32>) -> JoinMachineRequest {
        JoinMachineRequest {
            host_id: uuid::Uuid::from_u128(7),
            hostname: "phone".into(),
            mode: mode.into(),
            execution_uid,
            key_fingerprint: format!("SHA256:{}", FingerprintB64.encode([5_u8; 32])),
        }
    }

    /// `device` is accepted only with no uid; every other pairing of mode and
    /// uid is refused like an unknown mode.
    #[test]
    fn device_mode_needs_no_uid() {
        assert!(request("device", None).validate().is_ok());
        for (mode, uid) in [
            ("device", Some(0)),
            ("device", Some(501)),
            ("system", None),
            ("user", None),
            ("system", Some(1000)),
            ("user", Some(0)),
            ("phone", None),
            ("Device", None),
            ("", None),
        ] {
            assert!(request(mode, uid).validate().is_err(), "{mode} {uid:?}");
        }
        assert!(request("system", Some(0)).validate().is_ok());
        assert!(request("user", Some(1000)).validate().is_ok());
    }

    /// Only a device's key is P-256 (owner question Q4 on #580).
    #[test]
    fn only_a_device_key_is_p256() {
        assert_eq!(request("device", None).key_algorithm(), KeyAlgorithm::P256);
        assert_eq!(
            request("system", Some(0)).key_algorithm(),
            KeyAlgorithm::Ed25519
        );
        assert_eq!(
            request("user", Some(1000)).key_algorithm(),
            KeyAlgorithm::Ed25519
        );
    }

    /// A host request serialises exactly as before #580 (the uid is a plain
    /// number), so stored approvals and their receipts keep their bytes, and a
    /// device request carries no uid at all.
    #[test]
    fn host_requests_keep_their_bytes_and_receipts() {
        let host = request("user", Some(1000));
        let encoded = serde_json::to_value(&host).unwrap();
        assert_eq!(encoded["execution_uid"], 1000);
        let device = serde_json::to_value(request("device", None)).unwrap();
        assert!(device.get("execution_uid").is_none());
        let poll = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9_u8; 32]);
        // The v1 receipt input, spelled out: any change here breaks in-flight approvals.
        let mut expected = sha2::Sha256::default();
        sha2::Digest::update(&mut expected, b"infraternal/device-join-receipt/v1\0");
        sha2::Digest::update(&mut expected, [9_u8; 32]);
        sha2::Digest::update(&mut expected, uuid::Uuid::from_u128(7).as_bytes());
        sha2::Digest::update(&mut expected, b"user");
        sha2::Digest::update(&mut expected, 1000_u32.to_be_bytes());
        sha2::Digest::update(&mut expected, [5_u8; 32]);
        let expected = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(sha2::Digest::finalize(expected));
        assert_eq!(host.receipt_token(&poll).unwrap(), expected);
        assert_ne!(
            request("device", None).receipt_token(&poll).unwrap(),
            host.receipt_token(&poll).unwrap()
        );
    }
}
