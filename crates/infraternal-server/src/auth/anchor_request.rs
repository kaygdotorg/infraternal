//! The first-anchor relay: the server's part of setting up a browser's roster anchor
//! (`docs/design/first-anchor-fa3-fa5.md` FA3, `contracts/first-anchor.md`, #897).
//!
//! A tab with no roster anchor yet asks for a short code (`anchor-start`) and shows a link that
//! holds the code and a one-time secret `s`. An anchored approver, which is the command line now
//! and the apps later, answers with its public `anchor_record` and `tag_browser`, an HMAC under
//! `s` (`anchor-answer`). The tab long-polls for that answer (`anchor-wait`) and checks the tag
//! itself. The server passes two fixed-width fields from one side to the other. It never sees
//! `s` and signs nothing.
//!
//! **Who may call.**
//! - The tab starts and waits with its session cookie, on the primary origin. A wait must come
//!   from the same session that started.
//! - An approver answers with a bearer API key that holds
//!   [`infraternal_sign_in::DEVICE_APPROVE_SCOPE`]. A cookie never answers (D501): the HTTP
//!   adapter refuses any answer that carries one.
//! - All three must be the same person. On an honest server, nobody else's answer reaches the
//!   tab. A hostile server could only withhold or delay an answer, because the tab checks the tag.
//!
//! **What an answer must be.** Every byte of the record is pinned, so no field can carry `s`:
//! - the magics are `IAR1` and `IFR2`, and `state_digest` is 64 zero bytes
//!   ([`AnchorRefusal::RecordShape`]);
//! - the deployment and genesis digest are this keeper's, the generation is at or below its
//!   head, and the head equals the head the keeper had at that generation
//!   ([`AnchorRefusal::RecordForeign`]).
//!
//! An approver some generations behind is still accepted. The tab keeps any higher floor it
//! already has (first-anchor §3). The tag is the one opaque field: 32 bytes, held in memory,
//! handed to the tab once and never logged.
//!
//! **State.** Requests live in memory only, in a [`RelayTable`] on [`Auth`]. Nothing reaches the
//! database or the logs: not the code, the record, the tag, the person or the address. A restart
//! forgets every request, and the tab says "Start again". An answer is read once: the read
//! removes the request and wipes the stored tag. A request whose starting session has ended
//! (sign-out, removal, recovery) is dropped the next time an answer names it, or when its person
//! starts a request while at the cap.
//!
//! **Reuse.** [`RelayTable`] knows nothing about anchors. It holds open requests keyed by code
//! hash, each tied to one person and one session with a single answer and a single wait. The
//! device routes planned beside these ones (`docs/design/u5-devices.md` D9a) can keep their own
//! table of another answer type.

use super::{Auth, B64, Engine as _, Error, Result, hash, http::current_time};
use crate::runtime::{SourceBucket, admit_temporal_request};
use infraternal_roster::{Digest, Pin};
use infraternal_sign_in::{
    DEVICE_APPROVE_SCOPE,
    anchor_request::{
        ANCHOR_RECORD_BYTES, AnchorAnswerRequest, AnchorRefusal, AnchorStartResponse, AnchorWait,
        LIFETIME_SECONDS, TAG_BYTES, code_has_shape,
    },
};
use sha2::{Digest as _, Sha256};
use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tokio::sync::watch;
use zeroize::Zeroizing;

/// The relay's tests: every refusal, the caps and budgets, the wait, and nothing kept or logged.
#[cfg(test)]
#[path = "anchor_request_tests.rs"]
mod tests;

/// Open requests one person may hold at once, across their sessions (plan §Limits).
pub(super) const MAX_PER_PERSON: usize = 3;
/// Open requests the whole server holds at once. Each costs under 512 bytes.
pub(super) const MAX_REQUESTS: usize = 256;
/// Starts one person may make each minute.
pub(super) const STARTS_PER_MINUTE: u8 = 10;
/// Answers one person's approvers may send each minute, wrong codes included.
pub(super) const ANSWERS_PER_MINUTE: u8 = 10;
/// The longest a wait holds before it answers `pending` (`Prefer: wait=10`).
pub(super) const WAIT: Duration =
    Duration::from_secs(infraternal_sign_in::anchor_request::WAIT_SECONDS);
/// A request's life in seconds, as the clock counts it.
const LIFETIME: i64 = LIFETIME_SECONDS.cast_signed();

/// The first four bytes of an `anchor_record` (contract §2).
const ANCHOR_MAGIC: [u8; 4] = *b"IAR1";

// The record is the magic, a pin and a genesis digest: the sign-in crate's fixed width.
const _: () = assert!(ANCHOR_MAGIC.len() + Pin::BYTES + 64 == ANCHOR_RECORD_BYTES);

/// The key of an open request: SHA-256 of its code. The code itself is never kept.
type CodeHash = [u8; 32];

/// Hash a request code into its table key.
fn code_hash(code: &str) -> CodeHash {
    Sha256::digest(code.as_bytes()).into()
}

/// One approver's answer, kept until the tab reads it.
///
/// The record is public, and so is the tag: an HMAC output only the tab can check. The stored
/// copy of the tag is still wiped when the answer is dropped. Other short-lived copies (the
/// request body, its decoded fields, the wait reply) are not.
pub(super) struct Answer {
    /// The approver's `anchor_record`.
    record: [u8; ANCHOR_RECORD_BYTES],
    /// `tag_browser`, the HMAC the tab checks under `s`.
    tag: Zeroizing<[u8; TAG_BYTES]>,
}

impl Answer {
    /// The wait reply that hands this answer to the tab.
    fn to_wait(&self) -> AnchorWait {
        AnchorWait::Answered {
            anchor_record: B64.encode(self.record),
            tag: B64.encode(*self.tag),
        }
    }
}

/// One open request: who started it, until when, and its answer once one came.
struct Entry<A> {
    /// The person who started it. Every call on it must be theirs.
    user_id: String,
    /// The hash of the starting session's cookie (the `sessions.token_hash`). Only that session
    /// may wait.
    session_hash: String,
    /// When the request ends, in Unix seconds. It is open while `now < expires`.
    expires: i64,
    /// The answer, once an approver sent one. A request is answered once.
    answer: Option<A>,
    /// Whether a wait holds the request now. Only one wait at a time.
    waiting: bool,
    /// Marked when the answer arrives. Dropping the entry also wakes the waiter, so a request
    /// that is replaced or removed ends its wait at once.
    wake: watch::Sender<()>,
}

/// The open requests of one relay, with the per-person start and answer budgets.
///
/// Every operation is short and never awaits, so a plain mutex guards it. A [`WaitClaim`] then
/// frees its request in `Drop`, even when the waiting browser goes away mid-wait.
pub(super) struct RelayTable<A> {
    /// The table state.
    inner: Mutex<Table<A>>,
}

/// What [`RelayTable`] guards.
struct Table<A> {
    /// Open requests by code hash.
    entries: HashMap<CodeHash, Entry<A>>,
    /// Starts per person, per minute.
    starts: HashMap<String, SourceBucket>,
    /// Answers per person, per minute.
    answers: HashMap<String, SourceBucket>,
}

impl<A> Default for RelayTable<A> {
    fn default() -> Self {
        Self {
            inner: Mutex::new(Table {
                entries: HashMap::new(),
                starts: HashMap::new(),
                answers: HashMap::new(),
            }),
        }
    }
}

/// The relay's view of the gone cases: unknown, expired, someone else's or another session's
/// requests all answer the same, so a caller learns nothing about codes it does not hold.
///
/// A function, not a `const`: [`Error`] wraps types such as `sqlx::Error`, and a `const` of a
/// type that may hold interior mutability is a lint error (and a fresh copy at every use).
fn gone() -> Error {
    Error::Anchor(AnchorRefusal::RequestGone)
}

/// A record that breaks its fixed layout. Every such case gets the same answer.
fn shape() -> Error {
    Error::Anchor(AnchorRefusal::RecordShape)
}

impl<A> Table<A> {
    /// Forget every request that has ended by `now`. This drops its answer and wakes its waiter.
    fn prune(&mut self, now: i64) {
        self.entries.retain(|_, entry| entry.expires > now);
    }

    /// The open request `code` of `user`, or [`gone`].
    fn of_person(&mut self, code: &CodeHash, user: &str) -> Result<&mut Entry<A>> {
        self.entries
            .get_mut(code)
            .filter(|entry| entry.user_id == user)
            .ok_or_else(gone)
    }

    /// The open request `code` started by `session_hash` of `user`, or [`gone`].
    fn of_session(
        &mut self,
        code: &CodeHash,
        user: &str,
        session_hash: &str,
    ) -> Result<&mut Entry<A>> {
        let entry = self.of_person(code, user)?;
        if entry.session_hash != session_hash {
            return Err(gone());
        }
        Ok(entry)
    }
}

impl<A> RelayTable<A> {
    /// The table, also after a panic elsewhere: every change leaves it consistent.
    fn lock(&self) -> MutexGuard<'_, Table<A>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Charge one start to `user`'s budget and return the sessions of `user`'s requests from
    /// other sessions when those alone fill [`MAX_PER_PERSON`], so the caller can check which
    /// of them have ended. Nothing is dropped here: the request this session already has is
    /// replaced only by [`Self::open`], once the new one is sure to fit, so a refused start
    /// leaves it in place.
    fn begin_start(&self, user: &str, session_hash: &str, now: i64) -> Result<Vec<String>> {
        let mut table = self.lock();
        table.prune(now);
        admit_temporal_request(&mut table.starts, user.to_owned(), now, STARTS_PER_MINUTE)
            .map_err(|_| Error::Throttled)?;
        let others: Vec<String> = table
            .entries
            .values()
            .filter(|entry| entry.user_id == user && entry.session_hash != session_hash)
            .map(|entry| entry.session_hash.clone())
            .collect();
        if others.len() < MAX_PER_PERSON {
            return Ok(Vec::new());
        }
        Ok(others)
    }

    /// Open a request under `code` for `user` and `session_hash`. It replaces the request this
    /// session already has, and `user`'s requests whose sessions are in `ended` are dropped.
    ///
    /// The caps are checked first, counting only the requests that would stay. A refusal
    /// changes nothing, so the session keeps its older request.
    fn open(
        &self,
        code: &str,
        user: &str,
        session_hash: &str,
        ended: &[String],
        now: i64,
    ) -> Result<()> {
        let mut table = self.lock();
        table.prune(now);
        let stays = |entry: &Entry<A>| {
            entry.session_hash != session_hash
                && !(entry.user_id == user && ended.contains(&entry.session_hash))
        };
        let key = code_hash(code);
        let staying = table.entries.values().filter(|entry| stays(entry)).count();
        let staying_of_user = table
            .entries
            .values()
            .filter(|entry| entry.user_id == user && stays(entry))
            .count();
        if staying_of_user >= MAX_PER_PERSON
            || staying >= MAX_REQUESTS
            // 96 random bits never repeat in practice; refusing keeps an open request intact.
            || table.entries.contains_key(&key)
        {
            return Err(Error::Anchor(AnchorRefusal::TooMany));
        }
        table.entries.retain(|_, entry| stays(entry));
        table.entries.insert(
            key,
            Entry {
                user_id: user.to_owned(),
                session_hash: session_hash.to_owned(),
                expires: now.saturating_add(LIFETIME),
                answer: None,
                waiting: false,
                wake: watch::channel(()).0,
            },
        );
        Ok(())
    }

    /// Charge one answer to `user`'s budget, then return the starting session of `user`'s open,
    /// unanswered request `code`.
    fn begin_answer(&self, code: &CodeHash, user: &str, now: i64) -> Result<String> {
        let mut table = self.lock();
        table.prune(now);
        admit_temporal_request(&mut table.answers, user.to_owned(), now, ANSWERS_PER_MINUTE)
            .map_err(|_| Error::Throttled)?;
        let entry = table.of_person(code, user)?;
        if entry.answer.is_some() {
            return Err(Error::Anchor(AnchorRefusal::Answered));
        }
        Ok(entry.session_hash.clone())
    }

    /// Store `answer` on `user`'s open, unanswered request `code` and wake its waiter.
    fn answer(&self, code: &CodeHash, user: &str, answer: A, now: i64) -> Result<()> {
        let mut table = self.lock();
        table.prune(now);
        let entry = table.of_person(code, user)?;
        if entry.answer.is_some() {
            return Err(Error::Anchor(AnchorRefusal::Answered));
        }
        entry.answer = Some(answer);
        entry.wake.send_replace(());
        Ok(())
    }

    /// Drop `user`'s request `code`, if it is still open.
    fn remove(&self, code: &CodeHash, user: &str) {
        let mut table = self.lock();
        if table
            .entries
            .get(code)
            .is_some_and(|entry| entry.user_id == user)
        {
            table.entries.remove(code);
        }
    }

    /// Take the answer of the session's request, which removes the request. When there is no
    /// answer yet and `claim` is true, claim the request's one wait and return its waker.
    fn take_or_claim(
        &self,
        code: CodeHash,
        user: &str,
        session_hash: &str,
        claim: bool,
        now: i64,
    ) -> Result<Look<'_, A>> {
        let mut table = self.lock();
        table.prune(now);
        let entry = table.of_session(&code, user, session_hash)?;
        if entry.answer.is_some() {
            let answer = table.entries.remove(&code).and_then(|entry| entry.answer);
            return Ok(answer.map_or(Look::Pending, Look::Answered));
        }
        if !claim {
            return Ok(Look::Pending);
        }
        if entry.waiting {
            return Err(Error::Anchor(AnchorRefusal::Waiting));
        }
        entry.waiting = true;
        let woken = entry.wake.subscribe();
        let ends = entry.expires;
        Ok(Look::Claimed(WaitClaim { relay: self, code }, woken, ends))
    }

    /// How many requests are open, for tests.
    #[cfg(test)]
    fn open_requests(&self) -> usize {
        self.lock().entries.len()
    }

    /// How many requests have a wait holding them, for tests.
    #[cfg(test)]
    fn held_waits(&self) -> usize {
        self.lock()
            .entries
            .values()
            .filter(|entry| entry.waiting)
            .count()
    }
}

/// What one look at a request found.
enum Look<'a, A> {
    /// The answer. The request is gone now.
    Answered(A),
    /// No answer yet.
    Pending,
    /// No answer yet, and this caller now holds the request's one wait until the request ends,
    /// in Unix seconds.
    Claimed(WaitClaim<'a, A>, watch::Receiver<()>, i64),
}

/// Holds a request's one wait. Dropping it, also when the browser goes away, frees the
/// request for another wait.
struct WaitClaim<'a, A> {
    /// The table that holds the request.
    relay: &'a RelayTable<A>,
    /// The request.
    code: CodeHash,
}

impl<A> Drop for WaitClaim<'_, A> {
    fn drop(&mut self) {
        if let Some(entry) = self.relay.lock().entries.get_mut(&self.code) {
            entry.waiting = false;
        }
    }
}

/// The first-anchor relay's table on [`Auth`].
pub(super) type AnchorRelays = RelayTable<Answer>;

/// An `anchor_record` that passed the fixed layout rules: its pin and genesis digest.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct CheckedRecord {
    /// The approver's roster pin. Its `state_digest` is zero.
    pin: Pin,
    /// The genesis digest the approver verified.
    genesis_digest: Digest,
}

/// Apply contract §2 checks 2 to 4 to a record of the fixed width (check 1): the `IAR1` magic,
/// the `IFR2` pin marker and the zero `state_digest`. Any failure is
/// [`AnchorRefusal::RecordShape`], which a client shows as "that record is malformed".
///
/// These are the same checks the first-anchor codec (FA2) makes. It is not on this branch's
/// base yet, so the relay makes them itself, through the roster's own pin decoder.
pub(super) fn check_record_shape(record: &[u8; ANCHOR_RECORD_BYTES]) -> Result<CheckedRecord> {
    let (magic, rest) = record.split_at(ANCHOR_MAGIC.len());
    if magic != ANCHOR_MAGIC {
        return Err(shape());
    }
    let (pin, genesis) = rest.split_at(Pin::BYTES);
    // The decoder refuses any marker but the roster's own `IFR2`.
    let pin = Pin::from_bytes(pin).map_err(|_| shape())?;
    if pin.state_digest != Digest([0; 64]) {
        return Err(shape());
    }
    let genesis_digest = Digest(genesis.try_into().map_err(|_| shape())?);
    Ok(CheckedRecord {
        pin,
        genesis_digest,
    })
}

impl Auth {
    /// The roster keeper the record check reads. Without one, which means a build without host
    /// connections or a deployment with no genesis yet, the relay is unavailable.
    fn anchor_keeper(&self) -> Result<&super::join_keys::JoinKeys> {
        self.join_keeper
            .get()
            .ok_or(Error::Anchor(AnchorRefusal::Unavailable))
    }

    /// Start a request for the signed-in tab, replacing the one this session already has.
    ///
    /// # Errors
    ///
    /// `Denied` without a live session; [`AnchorRefusal::Unavailable`] without a keeper;
    /// `Throttled` past [`STARTS_PER_MINUTE`]; [`AnchorRefusal::TooMany`] at either cap.
    pub(super) async fn anchor_start(&self, token: &str, now: i64) -> Result<AnchorStartResponse> {
        let session = self.session(token, now).await?;
        self.anchor_keeper()?;
        let session_hash = hash(token);
        let crowded = self
            .anchor_relays
            .begin_start(&session.user_id, &session_hash, now)?;
        // At the cap, requests of sessions that have since ended give back their places.
        let mut ended = Vec::new();
        for other in crowded {
            if !self
                .anchor_session_live(&other, &session.user_id, now)
                .await?
            {
                ended.push(other);
            }
        }
        // 96 bits from the process's cryptographic generator, seeded by the OS, as every other
        // capability here. The join link's user-code shape, so its link checker applies.
        let code = B64.encode(rand::random::<[u8; 12]>());
        self.anchor_relays
            .open(&code, &session.user_id, &session_hash, &ended, now)?;
        Ok(AnchorStartResponse {
            code,
            expires_in: LIFETIME_SECONDS,
        })
    }

    /// Take an approver's answer for the request `request.code` and wake the tab waiting on it.
    ///
    /// `bearer` is the approver's API key. The HTTP adapter already refused a call with a
    /// cookie, so a browser session never reaches here.
    ///
    /// # Errors
    ///
    /// `Invalid` for a field of the wrong width or encoding; `Denied` for an unknown, revoked or
    /// expired key; [`AnchorRefusal::Scope`] for a live key without the scope; `Throttled` past
    /// [`ANSWERS_PER_MINUTE`]; [`AnchorRefusal::Unavailable`] without a keeper;
    /// [`AnchorRefusal::RecordShape`] and [`AnchorRefusal::RecordForeign`] from the record
    /// check; [`AnchorRefusal::RequestGone`] and [`AnchorRefusal::Answered`] from the table.
    pub(super) async fn anchor_answer(
        &self,
        bearer: &str,
        request: &AnchorAnswerRequest,
    ) -> Result<()> {
        let decoded = request.decode().ok_or(Error::Invalid)?;
        let user = self.anchor_approver(bearer).await?;
        let keeper = self.anchor_keeper()?;
        let code = code_hash(&decoded.code);
        let now = current_time(self)?;
        // Charged before the lookup, so wrong codes spend the budget too.
        let session_hash = self.anchor_relays.begin_answer(&code, &user, now)?;
        let record = check_record_shape(&decoded.anchor_record)?;
        // The tab that started must still be signed in. A sign-out, removal or recovery drops
        // its request here.
        if !self.anchor_session_live(&session_hash, &user, now).await? {
            self.anchor_relays.remove(&code, &user);
            return Err(gone());
        }
        let heads = keeper.anchor_heads(record.pin.generation).await?;
        if heads.deployment != record.pin.deployment
            || heads.genesis_digest != record.genesis_digest
            || heads.head_at != Some(record.pin.head)
        {
            return Err(Error::Anchor(AnchorRefusal::RecordForeign));
        }
        // The keeper read can cross the request's end, so the time is read again.
        let answer = Answer {
            record: decoded.anchor_record,
            tag: Zeroizing::new(decoded.tag),
        };
        self.anchor_relays
            .answer(&code, &user, answer, current_time(self)?)
    }

    /// Hold the tab's wait until its request has an answer, `hold` passes, or the request ends,
    /// and hand the answer over once. Without `hold`, look once and reply at once.
    ///
    /// # Errors
    ///
    /// `Denied` without a live session, also when the session ends during the wait;
    /// `Invalid` for a code of the wrong shape; [`AnchorRefusal::Unavailable`] without a keeper;
    /// [`AnchorRefusal::RequestGone`] for a request that is not this session's or has ended;
    /// [`AnchorRefusal::Waiting`] while another wait holds it.
    pub(super) async fn anchor_wait(
        &self,
        token: &str,
        code: &str,
        hold: Option<Duration>,
    ) -> Result<AnchorWait> {
        let now = current_time(self)?;
        let session = self.session(token, now).await?;
        self.anchor_keeper()?;
        if !code_has_shape(code) {
            return Err(Error::Invalid);
        }
        let key = code_hash(code);
        let session_hash = hash(token);
        let relays = &self.anchor_relays;
        let look = relays.take_or_claim(key, &session.user_id, &session_hash, hold.is_some(), now);
        let (claim, mut woken, ends) = match look? {
            Look::Answered(answer) => return Ok(answer.to_wait()),
            Look::Pending => return Ok(AnchorWait::Pending {}),
            Look::Claimed(claim, woken, ends) => (claim, woken, ends),
        };
        // Up to the hold, and never past the request's end. Waking at the end is how an
        // unanswered request runs out; the look below then finds it gone.
        let left = u64::try_from(ends.saturating_sub(now)).unwrap_or(0);
        let limit = hold.unwrap_or(WAIT).min(Duration::from_secs(left));
        let _ = tokio::time::timeout(limit, woken.changed()).await;
        // Freed before the next look, which takes the same lock.
        drop(claim);
        let now = current_time(self)?;
        // The sign-in may have ended while the call was held.
        self.session(token, now).await?;
        match relays.take_or_claim(key, &session.user_id, &session_hash, false, now)? {
            Look::Answered(answer) => Ok(answer.to_wait()),
            Look::Pending | Look::Claimed(..) => Ok(AnchorWait::Pending {}),
        }
    }

    /// The person whose live key `bearer` is, if the key holds [`DEVICE_APPROVE_SCOPE`].
    ///
    /// A live key without the scope is told so ([`AnchorRefusal::Scope`], 403), so the command
    /// line can ask its person to sign in again. Any other key is `Denied`.
    async fn anchor_approver(&self, bearer: &str) -> Result<String> {
        let key = hash(bearer);
        match self
            .api_authorize_key_hash(&key, DEVICE_APPROVE_SCOPE)
            .await
        {
            Err(Error::Denied) => {}
            other => return other,
        }
        if self.anchor_key_live(&key).await? {
            return Err(Error::Anchor(AnchorRefusal::Scope));
        }
        Err(Error::Denied)
    }

    /// Whether the key with hash `key` is live now: not revoked, not past its deadline, and its
    /// person not removed. The authorizer just above has already ended an expired key, so this
    /// read only separates "live but without the scope" from every other refusal.
    async fn anchor_key_live(&self, key: &str) -> Result<bool> {
        let now = current_time(self)?;
        Ok(sqlx::query_scalar(concat!(
            "SELECT EXISTS(SELECT 1 FROM api_keys k CROSS JOIN server_settings s WHERE s.id=1
                 AND k.token_hash=? AND k.dead=0 AND ",
            super::keys::effective_deadline!(),
            " > ? AND EXISTS(SELECT 1 FROM users WHERE id=k.user_id AND removed_at IS NULL))",
        ))
        .bind(key)
        .bind(now)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Whether the session whose cookie hashes to `session_hash` is still `user`'s live sign-in.
    async fn anchor_session_live(&self, session_hash: &str, user: &str, now: i64) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let live = super::require_live_session_tx(&mut tx, session_hash, user, now).await;
        // A read only: nothing to commit.
        drop(tx);
        match live {
            Ok(()) => Ok(true),
            Err(Error::Denied) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// How many first-anchor requests are open, for tests.
    #[cfg(test)]
    pub(super) fn anchor_requests_open(&self) -> usize {
        self.anchor_relays.open_requests()
    }

    /// How many first-anchor requests a wait holds, for tests.
    #[cfg(test)]
    pub(super) fn anchor_waits_held(&self) -> usize {
        self.anchor_relays.held_waits()
    }
}
