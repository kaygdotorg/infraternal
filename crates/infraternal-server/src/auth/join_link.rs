//! The server's part of the join link: it stores, relays and orders, and vouches for nothing
//! (contracts/join-link.md §5 and §7, D491, D498, #801).
//!
//! A host that joins by link sends its offer, its raw identity key and `tag_machine` with its
//! start request. The approver (the infraternal app, the CLI or the browser extension on one of
//! the person's devices; never a web page, web never, kayg 2026-12-11 18:20) checks those
//! against the secret in the link, which the server never sees, and answers with a signed
//! proposal (or, for a host whose record is already live, an anchor). The host checks that answer, signs its possession proof and sends it back.
//! The server's jobs here are small and none of them is trusted:
//!
//! 1. **Store** the three start fields unchanged ([`LinkFields`]) and hand them back unchanged
//!    in the approver's inspection. It parses its own copy only to refuse a request whose offer
//!    disagrees with the machine facts it keeps for its own pages ([`offer_matches`]).
//! 2. **Relay** the approver's answer to the waiting host ([`Auth::link_propose`],
//!    [`Auth::link_wait`]) and serve the checkpoint at the answer's pin
//!    ([`Auth::link_checkpoint`]).
//! 3. **Order**: attach the host's `subject_sig` to the proposal and hand the change to the
//!    keeper ([`Auth::link_subject`]). The keeper orders it only on the proposal's parent.
//!    When the head has moved the proposal is stale: the approver verifies the newer head itself
//!    and signs again, at most [`MAX_RESIGNS`] times per request.
//! 4. **Approve** the request row once the keeper committed the change (or the approver sent an
//!    anchor), so the host's existing redeem collects its certificate. A passkey tap alone no
//!    longer approves a host: the legacy path is closed for hosts (§7 "Downgrade is closed").
//!
//! Relay state lives in memory only ([`LinkRelays`]): one entry per request a person has tapped
//! to approve, at most [`MAX_LINK_RELAYS`] of them and at most [`MAX_RELAYS_PER_APPROVER`] for
//! one person. An entry lives as long as its request, plus [`COMMITTED_GRACE`] once a change
//! committed. When the host redeems, the entry keeps only its outcome, until the approver reads
//! it or the grace ends, whichever comes first, and gives up its place to any new tap. An
//! answer's bytes are let go once the request is decided. A restart forgets it all; the
//! approver then sees the request as not yet approved and the person taps again. Nothing
//! here adds lasting state: the start fields go with the approval row (at most 10 minutes), and
//! the cached checkpoints are a handful of entries keyed by pin ([`CHECKPOINT_CACHE`]).
//!
//! The module exists only in the `remote` build, the one with a roster keeper. Without it no
//! host can join at all, so a host's start with a link is refused and its tap is too.

use std::{collections::HashMap, sync::Arc};

use infraternal_roster::{
    CompositeKey, InstallMode, Pin,
    codec::Reader,
    join_link::{HostOffer, Proposal},
    object::{Header, ObjectType, RawSignature},
    record::{COMPOSITE_KEY_BYTES, SIGNATURE_BYTES},
};
use infraternal_sign_in::join_link::{
    GENESIS_DIGEST_BYTES, LinkSubjectReply, LinkWait, MAX_RESIGNS, PIN_BYTES, TAG_BYTES,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row as _;

use super::{
    Auth, B64, Engine as _, Error, Result,
    device_approval::{Approved, can_approve_devices, record_approval},
    devices::{JoinMachineRequest, LinkFields, decode_sized},
    hash,
    join_keys::{LinkOrder, PinCheck},
};

/// Most checkpoints kept for hosts to fetch, keyed by pin. Joins at one time share the head, so
/// a few entries serve them all; an older pin falls out and its proposal goes stale.
pub(super) const CHECKPOINT_CACHE: usize = 4;

/// How long a committed relay stays readable after the commit, so a host whose change commits
/// right at the deadline still collects it (§7 step 6.2 keeps the host listening for 10 minutes
/// after its last signature). Only a commit sets it, and only once: a stale or refused
/// signature leaves the relay to end with its request.
const COMMITTED_GRACE: i64 = 600;

/// Most relays held at once. Each is a person's passkey tap on a live request and holds at
/// most one answer or one committed change (each up to 64 KiB), so the cap bounds the relay's
/// memory at a few MiB. A real server has a handful at a time; a tap past the cap is refused
/// as too many requests until one ends.
const MAX_LINK_RELAYS: usize = 64;

/// Most relays one person holds at once, so one account tapping Approve on many requests (and
/// never answering) cannot fill [`MAX_LINK_RELAYS`] and lock everyone else out for the
/// requests' 10 minutes. Eight lets a person set up several devices together; a redeemed relay
/// does not count against it, since it gives up its place to a new tap.
const MAX_RELAYS_PER_APPROVER: usize = 8;

/// Whether `fields`' offer parses (§5) and names the same host as the machine facts the
/// server keeps: installation ID equal to the host ID, the same name, and the same mode and
/// uid. A system install's legacy uid 0 is never mapped into the offer, whose uid is absent
/// (§5). This only keeps the server's own pages honest about an honest host; the approver
/// checks the offer itself and never relies on this.
pub(super) fn offer_matches(fields: &LinkFields, request: &JoinMachineRequest) -> bool {
    let Ok((offer, _)) = HostOffer::parse(&fields.offer) else {
        return false;
    };
    let mode = match (offer.mode, offer.execution_uid) {
        (InstallMode::System, None) => ("system", Some(0)),
        (InstallMode::User, Some(uid)) => ("user", Some(uid)),
        _ => return false,
    };
    offer.installation_id.0 == *request.host_id.as_bytes()
        && offer.name == request.hostname
        && (request.mode.as_str(), request.execution_uid) == mode
}

/// The host's offer as the server stored it, with its full identity key put back, for the
/// anchor-only check (§7, recovery step 2). `None` when the stored key is not the one the
/// offer's hash names: no approver can open such an offer (§7 step 2.3), so it is never
/// approved.
fn stored_offer(offer: &[u8], identity_key: &[u8]) -> Option<HostOffer> {
    let (mut fields, key_hash) = HostOffer::parse(offer).ok()?;
    let key = CompositeKey(Box::new(
        <[u8; COMPOSITE_KEY_BYTES]>::try_from(identity_key).ok()?,
    ));
    if key.sha256() != key_hash {
        return None;
    }
    fields.identity_key = key;
    Some(fields)
}

/// The approver's answer for one request.
#[derive(Clone)]
enum Answer {
    /// A signed proposal for the host to check and sign (§7 step 3.4).
    Proposal {
        proposal: Vec<u8>,
        tag_approver: Vec<u8>,
        pin: Vec<u8>,
        genesis_digest: Vec<u8>,
    },
    /// The anchor alone, for a host whose record is already live (§7, recovery step 2).
    Anchor {
        tag_anchor: Vec<u8>,
        pin: Vec<u8>,
        genesis_digest: Vec<u8>,
    },
}

impl Answer {
    /// The pin this answer names; the host fetches the checkpoint at it.
    fn pin(&self) -> &[u8] {
        match self {
            Self::Proposal { pin, .. } | Self::Anchor { pin, .. } => pin,
        }
    }
}

/// Where one request's relay is.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Stage {
    /// The person tapped; the approver has not sent an answer yet.
    Approved,
    /// A proposal waits for the host's possession proof.
    WaitingHost,
    /// The roster moved before the keeper could order the proposal. The approver verifies the new
    /// head and signs again.
    Stale,
    /// The keeper committed the change; the host collects it.
    Committed(Vec<u8>),
    /// The approver sent an anchor; nothing is ordered.
    Anchored,
    /// The host redeemed its certificate after the stage named here (`"committed"` or
    /// `"anchored"`). Only the outcome is kept, for the approver's next status read; the
    /// change itself is let go.
    Redeemed(&'static str),
    /// The request ended without a change. The code is what the approver shows.
    Ended(&'static str),
}

impl Stage {
    /// The word the approver reads.
    fn word(&self) -> &'static str {
        match *self {
            Self::Approved => "approved",
            Self::WaitingHost => "waiting_host",
            Self::Stale => "stale",
            Self::Committed(_) => "committed",
            Self::Anchored => "anchored",
            Self::Redeemed(word) => word,
            Self::Ended(_) => "ended",
        }
    }
}

/// One request's relay: who approved it, the answer the host should see, and where it stands.
pub(super) struct Relay {
    /// The approving person, bound by their passkey tap.
    approver: String,
    /// The session that tapped. Only it may send answers.
    session_hash: String,
    /// The passkey that tapped, for the audit record.
    credential: String,
    /// How the approver reached the request, for the audit record.
    via: &'static str,
    /// The request's poll-token hash: the host's wake key.
    poll_hash: String,
    /// The host's offer with its full identity key, as the server stored them. An anchor-only
    /// answer is checked against it at the keeper's head (§7, recovery step 2).
    offer: Arc<HostOffer>,
    /// When the relay may be dropped.
    expires: i64,
    /// Answers sent so far: the first plus each re-sign.
    sent: u8,
    /// The newest answer and its number; numbers start at 1.
    answer: Option<(u32, Answer)>,
    stage: Stage,
}

/// Every live relay, keyed by the request's code hash.
#[derive(Default)]
pub(super) struct LinkRelays(HashMap<String, Relay>);

impl LinkRelays {
    /// Drop relays whose request is over.
    fn prune(&mut self, now: i64) {
        self.0.retain(|_, relay| relay.expires > now);
    }

    /// Hold `relay` for the request `code_hash`, unless its approver already holds
    /// [`MAX_RELAYS_PER_APPROVER`] relays or the table holds [`MAX_LINK_RELAYS`]
    /// ([`Error::Throttled`] either way). Redeemed relays only wait for their approver's read,
    /// so they are dropped first to make room and never refuse a tap. The caller prunes first,
    /// so only live relays count.
    fn admit(&mut self, code_hash: &str, relay: Relay) -> Result<()> {
        let unredeemed = |held: &Relay| !matches!(held.stage, Stage::Redeemed(_));
        let mine = self
            .0
            .values()
            .filter(|held| unredeemed(held) && held.approver == relay.approver)
            .count();
        if mine >= MAX_RELAYS_PER_APPROVER {
            return Err(Error::Throttled);
        }
        if self.0.len() >= MAX_LINK_RELAYS {
            self.0.retain(|_, held| unredeemed(held));
        }
        if self.0.len() >= MAX_LINK_RELAYS {
            return Err(Error::Throttled);
        }
        self.0.insert(code_hash.to_owned(), relay);
        Ok(())
    }

    /// Mark the relay of the request whose poll token hashes to `poll_hash` redeemed: the host
    /// has its certificate, so nothing is left to relay. The relay is not dropped at once: the
    /// approver's status read may still be on its way (its long poll was woken by the commit,
    /// and a host on a fast network redeems within milliseconds), and it must read the
    /// outcome, not a refusal. So the relay keeps the outcome alone, and goes at the
    /// approver's next read ([`Self::read_status`]), at its expiry (at most
    /// [`COMMITTED_GRACE`] from now), or when a new tap needs its place ([`Self::admit`]). A
    /// relay redeemed before any outcome (the request was approved some other way) has nothing
    /// to tell and is dropped.
    fn redeem(&mut self, poll_hash: &str, now: i64) {
        self.0.retain(|_, relay| {
            if relay.poll_hash != poll_hash {
                return true;
            }
            let word = match relay.stage {
                Stage::Committed(_) => "committed",
                Stage::Anchored => "anchored",
                Stage::Redeemed(word) => word,
                _ => return false,
            };
            relay.stage = Stage::Redeemed(word);
            relay.answer = None;
            relay.expires = relay.expires.min(now + COMMITTED_GRACE);
            true
        });
    }

    /// The approver's status of the relay `code_hash`, for the person `user` in the session
    /// hashing to `session_hash` ([`Error::Denied`] for anyone else or for no relay). A
    /// redeemed relay has told its outcome once read, so it is dropped here.
    fn read_status(&mut self, code_hash: &str, user: &str, session_hash: &str) -> Result<Value> {
        let relay = self.0.get(code_hash).ok_or(Error::Denied)?;
        if relay.approver != user || relay.session_hash != session_hash {
            return Err(Error::Denied);
        }
        let value = status(relay);
        if matches!(relay.stage, Stage::Redeemed(_)) {
            self.0.remove(code_hash);
        }
        Ok(value)
    }
}

/// The approver's answer, as it sends it (§7 step 3.4, recovery step 2).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LinkPropose {
    /// The user code from the link.
    pub(super) code: String,
    /// The proposal bytes; absent for an anchor.
    #[serde(default)]
    pub(super) proposal: Option<String>,
    /// `tag_approver`, with a proposal.
    #[serde(default)]
    pub(super) tag_approver: Option<String>,
    /// `tag_anchor`, without a proposal.
    #[serde(default)]
    pub(super) tag_anchor: Option<String>,
    /// The approver's verified pin.
    pub(super) pin: String,
    /// The genesis digest the approver verified.
    pub(super) genesis_digest: String,
}

/// The wake key of the approver for one request.
fn approver_key(code_hash: &str) -> String {
    format!("join-link:{code_hash}")
}

/// `now` moved on by the whole seconds spent since `since`. A read after a long poll (up to
/// 10 seconds) must see the request as it is then: one that expired during the wait is over,
/// not live for one more poll.
fn after_wait(now: i64, since: std::time::Instant) -> i64 {
    now.saturating_add(i64::try_from(since.elapsed().as_secs()).unwrap_or(i64::MAX))
}

/// Whether the person `user`, in the session hashing to `session_hash`, may send an answer
/// into `relay` now: only the session that tapped ([`Error::Denied`] for anyone else), and only
/// while no answer is out or the last one went stale ([`Error::Invalid`] otherwise).
fn may_answer(relay: &Relay, user: &str, session_hash: &str) -> Result<()> {
    if relay.approver != user || relay.session_hash != session_hash {
        return Err(Error::Denied);
    }
    if !matches!(relay.stage, Stage::Approved | Stage::Stale) {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// The status the approver reads.
fn status(relay: &Relay) -> Value {
    let mut value = json!({
        "state": relay.stage.word(),
        "resigns_left": (1 + MAX_RESIGNS).saturating_sub(relay.sent).min(MAX_RESIGNS),
    });
    if let Stage::Ended(reason) = relay.stage {
        value["reason"] = json!(reason);
    }
    value
}

#[allow(clippy::missing_errors_doc)]
impl Auth {
    /// Bind a tapped person to a host join request instead of approving it (§7 "Downgrade is
    /// closed"). The passkey ceremony was verified for this session and this request; the
    /// person may now send answers for it. Refuses a request without join-link fields.
    pub(super) async fn link_bind(
        &self,
        session_token: &str,
        user: &str,
        code_hash: &str,
        credential: &str,
        via: &'static str,
        now: i64,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        super::require_live_session_tx(&mut tx, &hash(session_token), user, now).await?;
        let row = sqlx::query(
            "SELECT token_hash,request_json,expires,link_offer,link_identity_key FROM approvals \
             WHERE code_hash=? AND expires>? AND user_id IS NULL AND kind='join_machine' \
             AND inspect_attempts>0",
        )
        .bind(code_hash)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::Denied)?;
        // The tap already reads the row; the offer is kept with the relay, so checking an
        // anchor later needs no second read.
        let offer = match (
            row.get::<Option<Vec<u8>>, _>("link_offer"),
            row.get::<Option<Vec<u8>>, _>("link_identity_key"),
        ) {
            (Some(offer), Some(identity_key)) => {
                Arc::new(stored_offer(&offer, &identity_key).ok_or(Error::Invalid)?)
            }
            _ => return Err(Error::LinkRequired),
        };
        let mode = super::device_approval::join_mode(row.get::<Option<&str>, _>("request_json"));
        if !can_approve_devices(&mut *tx, user, mode.as_deref()).await?
            || !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM passkeys WHERE id=? AND user_id=?)",
            )
            .bind(credential)
            .bind(user)
            .fetch_one(&mut *tx)
            .await?
        {
            return Err(Error::Denied);
        }
        tx.commit().await?;
        let mut relays = self.link_relays.lock().await;
        relays.prune(now);
        // Another person cannot take over a request someone is already approving. The same
        // person tapping again from another session (the first one closed before it answered)
        // moves the relay to that session while no answer is out yet, so the new one can
        // answer; once an answer is out, only the session that sent it follows it.
        if let Some(relay) = relays.0.get_mut(code_hash) {
            let session_hash = hash(session_token);
            return if relay.approver != user {
                Err(Error::Denied)
            } else if relay.stage == Stage::Approved {
                relay.session_hash = session_hash;
                credential.clone_into(&mut relay.credential);
                relay.via = via;
                Ok(())
            } else if relay.session_hash == session_hash {
                Ok(())
            } else {
                Err(Error::Denied)
            };
        }
        relays.admit(
            code_hash,
            Relay {
                approver: user.to_owned(),
                session_hash: hash(session_token),
                credential: credential.to_owned(),
                via,
                poll_hash: row.get("token_hash"),
                offer,
                expires: row.get("expires"),
                sent: 0,
                answer: None,
                stage: Stage::Approved,
            },
        )
    }

    /// Mark the relay of the join request whose poll token is `token` redeemed, once its host
    /// redeemed its certificate: the request is over, so its answer or change need not stay in
    /// memory for the rest of the grace. Only the outcome stays, for the approver's next status
    /// read ([`LinkRelays::redeem`]).
    pub(crate) async fn link_forget(&self, token: &str, now: i64) {
        self.link_relays.lock().await.redeem(&hash(token), now);
    }

    /// Whether the request `code_hash` is still pending: live and not yet approved. A relay can
    /// outlive its request row (the row is pruned or removed while the relay waits), and no
    /// answer is relayed for a request the host could no longer redeem.
    async fn link_request_pending(&self, code_hash: &str, now: i64) -> Result<bool> {
        Ok(sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM approvals WHERE code_hash=? AND expires>? \
             AND user_id IS NULL AND kind='join_machine')",
        )
        .bind(code_hash)
        .bind(now)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Take the approver's proposal or anchor and pass it to the waiting host (§7 step 3.4).
    ///
    /// The server checks only what it needs to relay safely: the sizes, that a proposal
    /// carries `tag_approver` and an anchor `tag_anchor` (never both), that the proposal's
    /// header builds on the pin, and that the pin is the keeper's head now. A pin that is not
    /// the head makes the answer stale at once, and counts towards the re-sign limit. The host
    /// checks every tag and signature itself.
    ///
    /// An anchor alone is approved here with no change ordered, so the server also checks the
    /// claim it stands for: a live record equal to the host's offer on every offer field at
    /// that head (§7, recovery step 2). Without one the answer is refused as invalid.
    pub(super) async fn link_propose(
        &self,
        session_token: &str,
        request: LinkPropose,
        now: i64,
    ) -> Result<Value> {
        let session = self.session(session_token, now).await?;
        let code_hash = hash(&request.code);
        let session_hash = hash(session_token);
        let answer = decode_answer(&request)?;
        let pin = Pin::from_bytes(answer.pin()).map_err(|_| Error::Invalid)?;
        if let Answer::Proposal { proposal, .. } = &answer {
            let mut reader = Reader::new(proposal);
            let header = Header::read(&mut reader).map_err(|_| Error::Invalid)?;
            if header.object_type != ObjectType::Delta
                || header.deployment != pin.deployment
                || header.parent != pin.head
                || Some(header.generation) != pin.generation.checked_add(1)
            {
                return Err(Error::Invalid);
            }
        }
        let keeper = self.join_keeper.as_ref().ok_or(Error::RemoteUnavailable)?;
        // Who may answer, and when, is settled before any keeper work: a caller who did not
        // tap, or an answer for a request already decided, costs one map lookup, never the
        // keeper's lock or a checkpoint encoding. An anchor alone is checked against the
        // host's stored offer at the head, so its offer is taken here too.
        let anchored = {
            let mut relays = self.link_relays.lock().await;
            relays.prune(now);
            let relay = relays.0.get(&code_hash).ok_or(Error::Denied)?;
            may_answer(relay, &session.user_id, &session_hash)?;
            matches!(answer, Answer::Anchor { .. }).then(|| Arc::clone(&relay.offer))
        };
        if !self.link_request_pending(&code_hash, now).await? {
            return Err(Error::Denied);
        }
        // Cache the checkpoint now, while the pin is the head, so the host can fetch it even
        // if the head moves before it asks.
        let check = keeper.checkpoint_at(&pin, anchored).await?;
        let mut relays = self.link_relays.lock().await;
        relays.prune(now);
        let relay = relays.0.get_mut(&code_hash).ok_or(Error::Denied)?;
        // Checked again: another answer may have moved the relay on while the keeper worked.
        may_answer(relay, &session.user_id, &session_hash)?;
        // An anchor for a host with no live record equal to its offer is no answer at all:
        // nothing is relayed, approved or counted (§7, recovery step 2).
        if check == PinCheck::NotLive {
            return Err(Error::Invalid);
        }
        relay.sent += 1;
        if check == PinCheck::Moved {
            relay.stage = if relay.sent > MAX_RESIGNS {
                relay.answer = None;
                Stage::Ended("roster_kept_changing")
            } else {
                Stage::Stale
            };
            let value = status(relay);
            self.join_approval_changes
                .publish(&approver_key(&code_hash), None);
            return Ok(value);
        }
        let seq = relay.answer.as_ref().map_or(1, |(seq, _)| seq + 1);
        let anchored = matches!(answer, Answer::Anchor { .. });
        relay.answer = Some((seq, answer));
        relay.stage = if anchored {
            Stage::Anchored
        } else {
            Stage::WaitingHost
        };
        let value = status(relay);
        let poll_hash = relay.poll_hash.clone();
        let grant = anchored.then(|| LinkGrant::of(relay));
        drop(relays);
        if let Some(grant) = grant {
            // Anchor only: the host's record is already live, so nothing is ordered. The
            // request is approved now so the host can collect its certificate; the host still
            // pins only after it checked `tag_anchor` and found its own record live (§7).
            if let Err(error) = self.link_approve(&code_hash, &grant, now).await {
                // The request went away meanwhile: the host must not see an anchor it can
                // never redeem.
                if let Some(relay) = self.link_relays.lock().await.0.get_mut(&code_hash) {
                    relay.answer = None;
                    relay.stage = Stage::Ended("expired");
                }
                self.join_approval_changes.publish(&poll_hash, None);
                self.join_approval_changes
                    .publish(&approver_key(&code_hash), None);
                return Err(error);
            }
        }
        self.join_approval_changes.publish(&poll_hash, None);
        self.join_approval_changes
            .publish(&approver_key(&code_hash), None);
        Ok(value)
    }

    /// Where the approver's request stands. With `wait`, answers when it changes or after at
    /// most that long. Only the person who tapped, in the same session, may read it.
    pub(super) async fn link_status(
        &self,
        session_token: &str,
        code: &str,
        now: i64,
        wait: Option<std::time::Duration>,
    ) -> Result<Value> {
        let session = self.session(session_token, now).await?;
        let code_hash = hash(code);
        let session_hash = hash(session_token);
        let mut changes = self
            .join_approval_changes
            .subscribe(&approver_key(&code_hash));
        let first = self
            .link_status_read(&code_hash, &session.user_id, &session_hash, now)
            .await?;
        let Some(wait) = wait else {
            return Ok(first);
        };
        if matches!(
            first["state"].as_str(),
            Some("committed" | "anchored" | "ended" | "stale")
        ) {
            return Ok(first);
        }
        let Ok(_permit) = self.join_approval_waiters.try_acquire() else {
            return Ok(first);
        };
        let since = std::time::Instant::now();
        let _ = tokio::time::timeout(wait, changes.changed()).await;
        self.link_status_read(
            &code_hash,
            &session.user_id,
            &session_hash,
            after_wait(now, since),
        )
        .await
    }

    /// One read of the approver's status, for the person and session that tapped.
    async fn link_status_read(
        &self,
        code_hash: &str,
        user: &str,
        session_hash: &str,
        now: i64,
    ) -> Result<Value> {
        let mut relays = self.link_relays.lock().await;
        relays.prune(now);
        relays.read_status(code_hash, user, session_hash)
    }

    /// The host's wait for the approver's answer, and after it signed, for the committed
    /// change (§7 steps 4 and 6). `after` is the newest answer number the host has; with
    /// `wait`, a host with nothing new waits at most that long.
    pub(crate) async fn link_wait(
        &self,
        token: &str,
        after: u32,
        now: i64,
        wait: Option<std::time::Duration>,
    ) -> Result<LinkWait> {
        let poll_hash = hash(token);
        let mut changes = self.join_approval_changes.subscribe(&poll_hash);
        let first = self.link_wait_read(&poll_hash, after, now).await?;
        let Some(wait) = wait else {
            return Ok(first);
        };
        if first != LinkWait::Pending {
            return Ok(first);
        }
        let Ok(_permit) = self.join_approval_waiters.try_acquire() else {
            return Ok(first);
        };
        let since = std::time::Instant::now();
        let _ = tokio::time::timeout(wait, changes.changed()).await;
        self.link_wait_read(&poll_hash, after, after_wait(now, since))
            .await
    }

    /// One read of what a waiting host should see now.
    async fn link_wait_read(&self, poll_hash: &str, after: u32, now: i64) -> Result<LinkWait> {
        let code_hash = self.link_request(poll_hash, now).await?;
        let mut relays = self.link_relays.lock().await;
        relays.prune(now);
        // No relay yet: nobody has tapped Approve.
        let Some(relay) = relays.0.get(&code_hash) else {
            return Ok(LinkWait::Pending);
        };
        Ok(match (&relay.stage, &relay.answer) {
            (Stage::Committed(change), _) => LinkWait::Committed {
                change: B64.encode(change),
            },
            // A host that redeemed has its certificate; nothing is left for it here.
            (Stage::Ended(_) | Stage::Redeemed(_), _) => LinkWait::Ended,
            (_, Some((seq, answer))) if *seq > after => match answer {
                Answer::Proposal {
                    proposal,
                    tag_approver,
                    pin,
                    genesis_digest,
                } => LinkWait::Proposal {
                    seq: *seq,
                    proposal: B64.encode(proposal),
                    tag_approver: B64.encode(tag_approver),
                    pin: B64.encode(pin),
                    genesis_digest: B64.encode(genesis_digest),
                },
                Answer::Anchor {
                    tag_anchor,
                    pin,
                    genesis_digest,
                } => LinkWait::Anchor {
                    seq: *seq,
                    tag_anchor: B64.encode(tag_anchor),
                    pin: B64.encode(pin),
                    genesis_digest: B64.encode(genesis_digest),
                },
            },
            _ => LinkWait::Pending,
        })
    }

    /// The code hash of the join-link request this poll token belongs to. A request that is
    /// pending, or approved and still live, answers; an untagged or unknown one is refused.
    /// An expired request whose committed relay is still in its grace answers too: its code
    /// hash comes from the relay.
    async fn link_request(&self, poll_hash: &str, now: i64) -> Result<String> {
        let code_hash: Option<String> = sqlx::query_scalar(
            "SELECT code_hash FROM approvals WHERE token_hash=? AND expires>? \
             AND kind='join_machine' AND link_offer IS NOT NULL",
        )
        .bind(poll_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        if let Some(code_hash) = code_hash {
            return Ok(code_hash);
        }
        let relays = self.link_relays.lock().await;
        relays
            .0
            .iter()
            .find(|(_, relay)| relay.poll_hash == poll_hash && relay.expires > now)
            .map(|(code_hash, _)| code_hash.clone())
            .ok_or(Error::Denied)
    }

    /// The checkpoint at the pin of the host's current answer (§7 step 4.2). Only that pin is
    /// served, so a poll token cannot make the server encode arbitrary states.
    ///
    /// The server keeps the checkpoints of the last [`CHECKPOINT_CACHE`] heads it gave answers
    /// on. When the one asked for is gone, the roster has moved past it several times, so the
    /// answer could never be ordered: the answer goes stale (or the request ends, past the
    /// re-sign limit, or for an anchor, which can't be sent again once approved) and the host
    /// gets [`Error::LinkStale`], which tells it to keep waiting rather than stop.
    pub(crate) async fn link_checkpoint(
        &self,
        token: &str,
        pin: &str,
        now: i64,
    ) -> Result<Vec<u8>> {
        let pin_bytes = decode_sized(pin, PIN_BYTES, PIN_BYTES)?;
        let code_hash = self.link_request(&hash(token), now).await?;
        let is_current = |relay: &Relay| {
            relay
                .answer
                .as_ref()
                .is_some_and(|(_, answer)| answer.pin() == pin_bytes)
        };
        {
            let relays = self.link_relays.lock().await;
            let relay = relays.0.get(&code_hash).ok_or(Error::Denied)?;
            if !is_current(relay) {
                return Err(Error::Denied);
            }
        }
        let pin = Pin::from_bytes(&pin_bytes).map_err(|_| Error::Invalid)?;
        let keeper = self.join_keeper.as_ref().ok_or(Error::RemoteUnavailable)?;
        if let Some(bytes) = keeper.cached_checkpoint(&pin) {
            return Ok(bytes.as_ref().clone());
        }
        let mut relays = self.link_relays.lock().await;
        let relay = relays.0.get_mut(&code_hash).ok_or(Error::Denied)?;
        // Only the answer that is still current goes stale; one replaced meanwhile is left as
        // it is, and the host reads the newer one from `link-wait`.
        if is_current(relay) {
            match relay.stage {
                Stage::WaitingHost if relay.sent <= MAX_RESIGNS => relay.stage = Stage::Stale,
                Stage::WaitingHost | Stage::Anchored => {
                    relay.answer = None;
                    relay.stage = Stage::Ended("roster_kept_changing");
                }
                _ => {}
            }
        }
        let poll_hash = relay.poll_hash.clone();
        drop(relays);
        self.join_approval_changes.publish(&poll_hash, None);
        self.join_approval_changes
            .publish(&approver_key(&code_hash), None);
        Err(Error::LinkStale)
    }

    /// Attach the host's possession proof to the proposal it answers and hand the change to
    /// the keeper (§7 step 5). The keeper orders it only on the proposal's parent; a moved
    /// head makes it stale, and the approver may sign again until the limit.
    pub(crate) async fn link_subject(
        &self,
        token: &str,
        seq: u32,
        subject_sig: &str,
        now: i64,
    ) -> Result<LinkSubjectReply> {
        let signature = decode_sized(subject_sig, SIGNATURE_BYTES, SIGNATURE_BYTES)?;
        let mut boxed = Box::new([0; SIGNATURE_BYTES]);
        boxed.copy_from_slice(&signature);
        let signature = RawSignature(boxed);
        let code_hash = self.link_request(&hash(token), now).await?;
        let keeper = self.join_keeper.as_ref().ok_or(Error::RemoteUnavailable)?;
        // Take the proposal out under the lock, order it without holding the lock, and record
        // the outcome only if the relay still holds that same answer.
        let proposal = {
            let relays = self.link_relays.lock().await;
            let relay = relays.0.get(&code_hash).ok_or(Error::Denied)?;
            match (&relay.stage, &relay.answer) {
                (Stage::WaitingHost, Some((current, Answer::Proposal { proposal, .. })))
                    if *current == seq =>
                {
                    proposal.clone()
                }
                (Stage::Committed(_) | Stage::Redeemed("committed"), _) => {
                    return Ok(LinkSubjectReply::Committed);
                }
                (Stage::Stale, _) => return Ok(LinkSubjectReply::Stale),
                _ => return Ok(LinkSubjectReply::Refused),
            }
        };
        let change = Proposal::from_bytes(&proposal)
            .map_err(|_| Error::Invalid)?
            .attach_possession(signature);
        let outcome = keeper.order_link_change(change).await;
        let mut relays = self.link_relays.lock().await;
        let relay = relays.0.get_mut(&code_hash).ok_or(Error::Denied)?;
        if relay.stage != Stage::WaitingHost
            || relay.answer.as_ref().map(|(current, _)| *current) != Some(seq)
        {
            return Ok(match relay.stage {
                Stage::Committed(_) | Stage::Redeemed("committed") => LinkSubjectReply::Committed,
                Stage::Stale => LinkSubjectReply::Stale,
                _ => LinkSubjectReply::Refused,
            });
        }
        let reply = match outcome {
            LinkOrder::Committed(change) => {
                relay.stage = Stage::Committed(change);
                // The host listens for the commit for 10 minutes after it signed, even past the
                // request's lifetime (§7 step 6.2), so a committed relay answers that long from
                // now. Set once: the relay is committed only once.
                relay.expires = now + COMMITTED_GRACE;
                LinkSubjectReply::Committed
            }
            LinkOrder::Stale if relay.sent <= MAX_RESIGNS => {
                relay.stage = Stage::Stale;
                LinkSubjectReply::Stale
            }
            LinkOrder::Stale => {
                relay.stage = Stage::Ended("roster_kept_changing");
                LinkSubjectReply::Refused
            }
            LinkOrder::Refused => {
                relay.stage = Stage::Ended("refused");
                LinkSubjectReply::Refused
            }
        };
        // A decided request's answer is never read again, so its bytes go now; the committed
        // change, when there is one, is all the host still needs. A stale proposal stays until
        // the approver's re-sign replaces it.
        if reply != LinkSubjectReply::Stale {
            relay.answer = None;
        }
        let poll_hash = relay.poll_hash.clone();
        let grant = (reply == LinkSubjectReply::Committed).then(|| LinkGrant::of(relay));
        drop(relays);
        // The roster took the change whatever happens to the request row, so both sides are
        // woken before an approval that failed is reported.
        let approved = match grant {
            Some(grant) => self.link_approve(&code_hash, &grant, now).await,
            None => Ok(()),
        };
        self.join_approval_changes.publish(&poll_hash, None);
        self.join_approval_changes
            .publish(&approver_key(&code_hash), None);
        approved.map(|()| reply)
    }

    /// Approve the request row for the person who tapped, with the audit record, once the
    /// roster admitted the host (or the approver sent an anchor). The host's existing redeem
    /// then collects its certificate. The roster is the authority here, not the tap: the row is
    /// approved even if it expired a moment ago, so a change that committed at the deadline
    /// is not lost (the redeem still needs a live row).
    ///
    /// A row that is gone (pruned, removed with its person, or already approved) is an error,
    /// [`Error::Denied`]: the host can never redeem it, and the caller must not report success.
    async fn link_approve(&self, code_hash: &str, grant: &LinkGrant, now: i64) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let Some(row) = sqlx::query(
            "UPDATE approvals SET user_id=?,approved_session_hash=? \
             WHERE code_hash=? AND user_id IS NULL AND kind='join_machine' \
             RETURNING token_hash,device,scopes,lifetime,request_json",
        )
        .bind(&grant.approver)
        .bind(&grant.session_hash)
        .bind(code_hash)
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Err(Error::Denied);
        };
        record_approval(
            &mut tx,
            Approved {
                user: &grant.approver,
                kind: "join_machine",
                device: row.get("device"),
                scopes: row.get("scopes"),
                lifetime: row.get("lifetime"),
                request_json: row.get::<Option<&str>, _>("request_json"),
                passkey: Some(&grant.credential),
                via: grant.via,
            },
            now,
        )
        .await?;
        self.commit_device_inbox(tx, false, Some(row.get("token_hash")))
            .await
    }
}

/// What [`Auth::link_approve`] needs from a relay, copied out so the relay lock is not held
/// across the database write.
struct LinkGrant {
    approver: String,
    session_hash: String,
    credential: String,
    via: &'static str,
}

impl LinkGrant {
    /// Copy the approval facts out of `relay`.
    fn of(relay: &Relay) -> Self {
        Self {
            approver: relay.approver.clone(),
            session_hash: relay.session_hash.clone(),
            credential: relay.credential.clone(),
            via: relay.via,
        }
    }
}

/// Decode the approver's answer: a proposal with `tag_approver`, or `tag_anchor` alone, each
/// with a pin and a genesis digest of the contract's sizes. Any other mix is refused (§7,
/// recovery step 4).
fn decode_answer(request: &LinkPropose) -> Result<Answer> {
    let pin = decode_sized(&request.pin, PIN_BYTES, PIN_BYTES)?;
    let genesis_digest = decode_sized(
        &request.genesis_digest,
        GENESIS_DIGEST_BYTES,
        GENESIS_DIGEST_BYTES,
    )?;
    match (
        &request.proposal,
        &request.tag_approver,
        &request.tag_anchor,
    ) {
        (Some(proposal), Some(tag), None) => Ok(Answer::Proposal {
            proposal: decode_sized(proposal, 1, infraternal_roster::limits::MAX_DELTA_BYTES)?,
            tag_approver: decode_sized(tag, TAG_BYTES, TAG_BYTES)?,
            pin,
            genesis_digest,
        }),
        (None, None, Some(tag)) => Ok(Answer::Anchor {
            tag_anchor: decode_sized(tag, TAG_BYTES, TAG_BYTES)?,
            pin,
            genesis_digest,
        }),
        _ => Err(Error::Invalid),
    }
}

/// The relay table's own rules: its caps and what a redeemed request keeps.
#[cfg(test)]
#[path = "join_link_relay_tests.rs"]
mod relay_tests;
