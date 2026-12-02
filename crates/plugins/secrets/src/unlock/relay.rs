//! The server's side of QR unlock: the open requests, kept in memory only
//! (#609, D152, D418).
//!
//! The server owns one [`UnlockRelay`] and calls it with the account and session
//! it authenticated, never with values from a message body. The relay checks the
//! form of each message and who may do what; it cannot read a sealed account
//! key. A restart forgets everything, and the devices start again.
//!
//! Life of a request: [`UnlockRelay::start`] by the new device; a phone of the
//! same account calls [`UnlockRelay::read`], then [`UnlockRelay::approve`] after
//! the caller spent a passkey tap bound to the request, or
//! [`UnlockRelay::refuse`]; the new device collects the outcome once with
//! [`UnlockRelay::take`].

use super::{
    UnlockError,
    qr::{
        QR_CLOCK_SKEW_SECS, QR_LIFETIME_SECS, QR_USED_RETENTION_SECS, QrAnswer, QrApproval,
        QrRequest, QrStart,
    },
};
use std::{collections::HashMap, net::IpAddr};

/// Requests one account can have open at once.
pub const RELAY_OPEN_PER_ACCOUNT: usize = 3;
/// Requests open at once on one server.
pub const RELAY_OPEN_TOTAL: usize = 256;
/// Requests one account can start while the IDs of earlier ones are remembered.
pub const RELAY_STARTS_PER_ACCOUNT: usize = 30;

/// A signed-in session as the server authenticated it.
#[derive(Clone, Copy, Debug)]
pub struct RelayCaller<'a> {
    /// The account.
    pub account_id: &'a str,
    /// The session: what messages call the device.
    pub session_id: &'a str,
}

/// How a request ended, as its device learns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayOutcome {
    /// A phone approved: the answer to open.
    Approved(QrAnswer),
    /// A phone refused.
    Refused,
}

/// Why the relay refused a call.
#[derive(Debug, PartialEq, Eq)]
pub enum RelayError {
    /// A message field is malformed.
    Invalid(UnlockError),
    /// A limit on open or started requests is reached.
    TooMany,
    /// No such request for this caller: unknown, ended, or another account's.
    Unavailable,
    /// The new device tried to read or approve its own request.
    OwnRequest,
    /// Another answer came first.
    AlreadyAnswered,
    /// The request ID was used before.
    Reused,
    /// The asking device is already waiting for this request.
    AlreadyWaiting,
}

/// Where one request stands.
#[derive(Debug)]
enum State {
    /// No answer yet.
    Waiting,
    /// Answered, until the asking device collects it.
    Answered(RelayOutcome),
    /// Collected, cancelled or ended. Only its ID is still remembered.
    Gone,
}

/// One request and where it stands.
#[derive(Debug)]
struct Entry {
    /// What the server recorded.
    record: QrRequest,
    /// Where it stands.
    state: State,
}

/// The open requests of one server, and the IDs of recent ones.
#[derive(Debug, Default)]
pub struct UnlockRelay {
    /// By request ID.
    entries: HashMap<String, Entry>,
}

impl UnlockRelay {
    /// Records a new request of `caller`, adding its account, session, address and
    /// the server's times.
    ///
    /// # Errors
    /// Returns [`RelayError::Invalid`], [`RelayError::Reused`] or
    /// [`RelayError::TooMany`].
    pub fn start(
        &mut self,
        caller: RelayCaller<'_>,
        start: &QrStart,
        source: IpAddr,
        now: i64,
    ) -> Result<QrRequest, RelayError> {
        self.prune(now);
        start.validate().map_err(RelayError::Invalid)?;
        if self.entries.contains_key(&start.request_id) {
            return Err(RelayError::Reused);
        }
        let (mut open, mut own_open, mut own_started) = (0, 0, 0);
        for entry in self.entries.values() {
            let own = entry.record.account_id == caller.account_id;
            let held = !matches!(entry.state, State::Gone);
            open += usize::from(held);
            own_open += usize::from(own && held);
            own_started += usize::from(own);
        }
        if open >= RELAY_OPEN_TOTAL
            || own_open >= RELAY_OPEN_PER_ACCOUNT
            || own_started >= RELAY_STARTS_PER_ACCOUNT
        {
            return Err(RelayError::TooMany);
        }
        let record = QrRequest {
            purpose: start.purpose,
            request_id: start.request_id.clone(),
            account_id: caller.account_id.to_owned(),
            device_id: caller.session_id.to_owned(),
            device_name: start.device_name.clone(),
            public_key: start.public_key.clone(),
            source_address: source.to_string(),
            created_at: now,
            expires_at: now.saturating_add(QR_LIFETIME_SECS),
        };
        record.validate().map_err(RelayError::Invalid)?;
        self.entries.insert(
            record.request_id.clone(),
            Entry {
                record: record.clone(),
                state: State::Waiting,
            },
        );
        Ok(record)
    }

    /// The record of an unanswered request, for the phone that scanned it.
    ///
    /// # Errors
    /// Returns [`RelayError::Unavailable`], [`RelayError::OwnRequest`] or
    /// [`RelayError::AlreadyAnswered`].
    pub fn read(
        &mut self,
        caller: RelayCaller<'_>,
        request_id: &str,
        now: i64,
    ) -> Result<&QrRequest, RelayError> {
        let entry = self.held(caller, request_id, now)?;
        entry.answerable_by(caller)?;
        Ok(&entry.record)
    }

    /// Checks that [`Self::approve`] would take `approval` now, without taking it,
    /// and returns the request. The server calls it before it spends the passkey
    /// tap, and holds the relay until it has approved.
    ///
    /// # Errors
    /// The errors of [`Self::approve`].
    pub fn check_approval(
        &mut self,
        caller: RelayCaller<'_>,
        approval: &QrApproval,
        now: i64,
    ) -> Result<&QrRequest, RelayError> {
        self.approvable(caller, approval, now)
            .map(|entry| &entry.record)
    }

    /// Records the phone's approval.
    ///
    /// # Errors
    /// Returns [`RelayError::Invalid`], [`RelayError::Unavailable`],
    /// [`RelayError::OwnRequest`] or [`RelayError::AlreadyAnswered`].
    pub fn approve(
        &mut self,
        caller: RelayCaller<'_>,
        approval: &QrApproval,
        now: i64,
    ) -> Result<(), RelayError> {
        let entry = self.approvable(caller, approval, now)?;
        entry.state = State::Answered(RelayOutcome::Approved(QrAnswer {
            request_id: approval.request_id.clone(),
            approver_device_id: caller.session_id.to_owned(),
            public_key: approval.public_key.clone(),
            nonce: approval.nonce.clone(),
            ciphertext: approval.ciphertext.clone(),
            expires_at: entry.record.expires_at,
        }));
        Ok(())
    }

    /// What [`Self::refuse`] would do, changing nothing: the request another
    /// device would refuse, which the server audits first, and `None` for a cancel
    /// by the device that asked.
    ///
    /// # Errors
    /// Returns the errors of [`Self::refuse`].
    pub fn check_refusal(
        &mut self,
        caller: RelayCaller<'_>,
        request_id: &str,
        now: i64,
    ) -> Result<Option<&QrRequest>, RelayError> {
        let entry = self.held(caller, request_id, now)?;
        if entry.asked_by(caller) {
            return Ok(None);
        }
        entry.answerable_by(caller)?;
        Ok(Some(&entry.record))
    }

    /// Refuses a request, or cancels it when the caller is the device that asked.
    /// Returns the request another device refused, and `None` for a cancel.
    ///
    /// # Errors
    /// Returns [`RelayError::Unavailable`] or [`RelayError::AlreadyAnswered`].
    pub fn refuse(
        &mut self,
        caller: RelayCaller<'_>,
        request_id: &str,
        now: i64,
    ) -> Result<Option<QrRequest>, RelayError> {
        let entry = self.held(caller, request_id, now)?;
        if entry.asked_by(caller) {
            entry.state = State::Gone;
            return Ok(None);
        }
        entry.answerable_by(caller)?;
        entry.state = State::Answered(RelayOutcome::Refused);
        Ok(Some(entry.record.clone()))
    }

    /// The outcome for the device that asked: `None` while there is none, and
    /// once, after which the request is gone.
    ///
    /// # Errors
    /// Returns [`RelayError::Unavailable`].
    pub fn take(
        &mut self,
        caller: RelayCaller<'_>,
        request_id: &str,
        now: i64,
    ) -> Result<Option<RelayOutcome>, RelayError> {
        let entry = self.own(caller, request_id, now)?;
        match std::mem::replace(&mut entry.state, State::Gone) {
            State::Answered(outcome) => Ok(Some(outcome)),
            unanswered => {
                entry.state = unanswered;
                Ok(None)
            }
        }
    }

    /// When the asking device's request ends, to bound how long it waits.
    ///
    /// # Errors
    /// Returns [`RelayError::Unavailable`].
    pub fn ends_at(
        &mut self,
        caller: RelayCaller<'_>,
        request_id: &str,
        now: i64,
    ) -> Result<i64, RelayError> {
        Ok(self.own(caller, request_id, now)?.record.expires_at)
    }

    /// How many requests are held, as of the last call that passed a time.
    #[must_use]
    pub fn open_requests(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| !matches!(entry.state, State::Gone))
            .count()
    }

    /// Ends what is over: unanswered requests at their expiry, answers a clock
    /// allowance later, and IDs once no request could still be taken for them.
    fn prune(&mut self, now: i64) {
        self.entries.retain(|_, entry| {
            now.saturating_sub(entry.record.created_at) <= QR_USED_RETENTION_SECS
        });
        for entry in self.entries.values_mut() {
            let ends = match entry.state {
                State::Waiting => entry.record.expires_at,
                State::Answered(_) => entry.record.expires_at.saturating_add(QR_CLOCK_SKEW_SECS),
                State::Gone => continue,
            };
            if now > ends {
                entry.state = State::Gone;
            }
        }
    }

    /// A held request of the caller's account.
    fn held(
        &mut self,
        caller: RelayCaller<'_>,
        request_id: &str,
        now: i64,
    ) -> Result<&mut Entry, RelayError> {
        self.prune(now);
        self.entries
            .get_mut(request_id)
            .filter(|entry| {
                entry.record.account_id == caller.account_id && !matches!(entry.state, State::Gone)
            })
            .ok_or(RelayError::Unavailable)
    }

    /// A held request that the caller's own session started.
    fn own(
        &mut self,
        caller: RelayCaller<'_>,
        request_id: &str,
        now: i64,
    ) -> Result<&mut Entry, RelayError> {
        let entry = self.held(caller, request_id, now)?;
        if !entry.asked_by(caller) {
            return Err(RelayError::Unavailable);
        }
        Ok(entry)
    }

    /// The request `approval` answers, if the caller may answer it now.
    fn approvable(
        &mut self,
        caller: RelayCaller<'_>,
        approval: &QrApproval,
        now: i64,
    ) -> Result<&mut Entry, RelayError> {
        approval.validate().map_err(RelayError::Invalid)?;
        let entry = self.held(caller, &approval.request_id, now)?;
        entry.answerable_by(caller)?;
        Ok(entry)
    }
}

impl Entry {
    /// Whether the caller's session is the one that asked.
    fn asked_by(&self, caller: RelayCaller<'_>) -> bool {
        self.record.device_id == caller.session_id
    }

    /// Refuses the asking session, and a request that already has an answer.
    fn answerable_by(&self, caller: RelayCaller<'_>) -> Result<(), RelayError> {
        if self.asked_by(caller) {
            return Err(RelayError::OwnRequest);
        }
        if !matches!(self.state, State::Waiting) {
            return Err(RelayError::AlreadyAnswered);
        }
        Ok(())
    }
}
