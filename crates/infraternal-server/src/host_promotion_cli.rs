//! The terminal's side of a root promotion: `infraternal agent move-to-system` (#795, D274, D376).
//!
//! The browser drives a promotion with its own session and an in-page passkey ceremony
//! (`crate::host_privilege_http`). The terminal has neither, so its run is split at the
//! approval:
//!
//! 1. The CLI asks with a scoped `hosts:write` key. The shared approval service files an exact
//!    request and returns its link (`crate::auth`, D427).
//! 2. The owner opens the link and approves it with a passkey. That approval begins the same
//!    promotion with the approver's session. [`CliPromotions::hold`] keeps the attempt, the
//!    verified passkey and that session, keyed by the request and the requesting key.
//! 3. The CLI reads the attempt's one-use seal key from the request's receipt, seals the
//!    password in the terminal, and calls [`CliPromotions::finish`]. The held approval is spent
//!    exactly once, by the same promotion writer the browser uses.
//! 4. The CLI follows [`CliPromotions::status`] until the handover or the rollback.
//!
//! Nothing here grants authority of its own: the promotion's writes recheck the session, the
//! owner and the bound link, and the approval stays bound to its attempt. The requesting key
//! must still be live and belong to the same person on every call. A hand-off is forgotten
//! when its promotion ends or its time runs out; the password is never held here.

use crate::{
    auth::PromotionApproval,
    host_promotion::{Promotions, Refused},
};
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use uuid::Uuid;

/// How long after the attempt's own expiry the CLI may still read the outcome.
const STATUS_GRACE_SECONDS: i64 = 900;
/// At most this many hand-offs wait at once; each is one owner-approved request.
const MAX_HANDOFFS: usize = 16;

/// One approved promotion waiting for, or following, the terminal's sealed password.
/// Deliberately without Debug: it holds a verified passkey.
struct Handoff {
    /// The one-way hash of the key that asked; only that key continues.
    key_hash: String,
    /// The account that asked and approved.
    person: String,
    /// The one-way hash of the approving browser session the promotion is bound to.
    session_hash: String,
    /// The promotion attempt the approval begun.
    attempt: Uuid,
    /// The approval, until `finish` spends it.
    approval: Option<PromotionApproval>,
    /// After this the hand-off is dropped, finished or not.
    expires: i64,
}

/// The promotions the terminal started, by the one-way hash of their approval request.
#[derive(Clone)]
pub(crate) struct CliPromotions {
    promotions: Promotions,
    handoffs: Arc<Mutex<HashMap<String, Handoff>>>,
}

impl CliPromotions {
    /// Wrap the server's promotion driver for terminal requests.
    pub(crate) fn new(promotions: Promotions) -> Self {
        Self {
            promotions,
            handoffs: Arc::default(),
        }
    }

    /// The driver, for the approval step that begins the promotion.
    pub(crate) const fn promotions(&self) -> &Promotions {
        &self.promotions
    }

    /// Keep an approved attempt for the requesting key. Only the auth approval step calls
    /// this, with the approval it just built for `attempt`.
    ///
    /// # Errors
    /// [`Refused::Busy`] when too many hand-offs are already waiting.
    pub(crate) fn hold(
        &self,
        request_hash: String,
        key_hash: String,
        person: String,
        session_hash: String,
        approval: PromotionApproval,
        expires: i64,
        now: i64,
    ) -> Result<(), Refused> {
        let mut handoffs = self.lock();
        handoffs.retain(|_, handoff| handoff.expires > now);
        if handoffs.len() >= MAX_HANDOFFS {
            return Err(Refused::Busy);
        }
        handoffs.insert(
            request_hash,
            Handoff {
                key_hash,
                person,
                session_hash,
                attempt: approval.attempt(),
                approval: Some(approval),
                expires: expires.saturating_add(STATUS_GRACE_SECONDS),
            },
        );
        Ok(())
    }

    /// Spend the held approval with the terminal's sealed password (none for passwordless
    /// sudo) and run the promotion's `finish`. Unless the promotion started, the hand-off is
    /// dropped with its answer: nothing follows it, and a retry needs a new approval.
    ///
    /// # Errors
    /// [`Refused::Forbidden`] for an unknown, expired or already spent request, or another key
    /// or person; otherwise whatever the promotion's own `finish` refuses.
    pub(crate) async fn finish(
        &self,
        request_hash: &str,
        key_hash: &str,
        person: &str,
        sealed: Option<String>,
        now: i64,
    ) -> Result<Value, Refused> {
        let (session_hash, attempt, approval) = {
            let mut handoffs = self.lock();
            let handoff = handoffs
                .get_mut(request_hash)
                .filter(|handoff| handoff.matches(key_hash, person, now))
                .ok_or(Refused::Forbidden)?;
            let approval = handoff.approval.take().ok_or(Refused::Forbidden)?;
            (handoff.session_hash.clone(), handoff.attempt, approval)
        };
        let answer = self
            .promotions
            .finish(&session_hash, attempt, sealed, now, &approval)
            .await;
        // Only a started promotion has anything left to follow. Any other answer (a wrong
        // password, a lock, a refusal, an offline host) ends it, and its approval is spent, so
        // the hand-off goes now instead of holding one of the bounded slots until it expires.
        if !matches!(&answer, Ok(value) if value["outcome"] == "started") {
            self.lock().remove(request_hash);
        }
        answer
    }

    /// Where the promotion is, for the same key and person. A finished or rolled back
    /// promotion's hand-off is dropped after this read.
    ///
    /// # Errors
    /// [`Refused::Forbidden`] for an unknown or expired request, or another key or person.
    pub(crate) async fn status(
        &self,
        request_hash: &str,
        key_hash: &str,
        person: &str,
        now: i64,
    ) -> Result<Value, Refused> {
        let (session_hash, attempt) = {
            let handoffs = self.lock();
            let handoff = handoffs
                .get(request_hash)
                .filter(|handoff| handoff.matches(key_hash, person, now))
                .ok_or(Refused::Forbidden)?;
            (handoff.session_hash.clone(), handoff.attempt)
        };
        let status = self.promotions.status(&session_hash, attempt, now).await?;
        if matches!(
            status["state"].as_str(),
            Some("handed_over" | "rolled_back" | "abandoned")
        ) {
            self.lock().remove(request_hash);
        }
        Ok(status)
    }

    /// The hand-off map; a poisoned lock still holds consistent entries.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Handoff>> {
        self.handoffs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Handoff {
    /// Only the requesting key of the same person, before the hand-off expires.
    fn matches(&self, key_hash: &str, person: &str, now: i64) -> bool {
        self.key_hash == key_hash && self.person == person && self.expires > now
    }
}

/// Hand-off binding, single use, expiry and the bound on waiting hand-offs.
#[cfg(test)]
#[path = "host_promotion_cli_tests.rs"]
mod tests;
