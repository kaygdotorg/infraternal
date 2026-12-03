//! Short-lived one-use confirmations bound to the requesting capability and exact action.

use std::collections::HashMap;

/// How long a dry run's review token lets the real call follow it.
pub(crate) const REVIEW_TOKEN_SECONDS: i64 = 120;
/// Backstop for open reviews. Each key makes at most 30 calls a minute, so one key holds
/// at most 60; a full table refuses new dry runs instead of evicting open reviews.
const MAX_OPEN_REVIEWS: usize = 4096;
/// Open reviews one actor may hold. A browser session makes dry runs freely, so one session
/// cannot fill the table and refuse every other actor's dry run for the receipt lifetime.
const MAX_OPEN_REVIEWS_PER_ACTOR: usize = 16;

/// D28, J154 P2-2: a destructive key action (`DryRun::Required`) runs only after its own dry
/// run. The dry run returns a random review token. The real call presents it, and it is
/// spent on that first presentation whatever the outcome.
///
/// Invariant: a token authorizes one real call by the same capability, for the same action, with
/// exactly the same input apart from `dry_run` and `review_token`, within
/// `REVIEW_TOKEN_SECONDS`. Only the token's hash is held, in memory: a restart drops every
/// open review, which only means running the dry run again.
struct Review {
    actor_id: String,
    action_id: &'static str,
    binding: String,
    expires: i64,
}

/// Bounded outstanding reviews. Only the digests of receipts are retained.
#[derive(Default)]
pub(crate) struct Reviews {
    open: HashMap<String, Review>,
    /// Latest time seen by `issue` or `spend`: a clock set back cannot reopen a receipt.
    floor: i64,
}

/// Why a real call was refused; the code is the audit result and the JSON `error`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReviewRefusal {
    /// No token: the caller skipped the dry run.
    #[cfg(feature = "remote")]
    Required,
    /// Unknown, already spent, expired, or bound to another key, action or input.
    Invalid,
}

impl Reviews {
    /// Take the later of `now` and every time seen before.
    fn advance(&mut self, now: i64) -> i64 {
        self.floor = self.floor.max(now);
        self.floor
    }

    /// Check that a spent receipt leaves no pending state.
    #[cfg(all(test, feature = "remote"))]
    pub(crate) fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    /// Issue a short-lived receipt for this actor, action and target.
    pub(crate) fn issue(
        &mut self,
        actor_id: &str,
        action_id: &'static str,
        binding: String,
        now: i64,
    ) -> Option<String> {
        let now = self.advance(now);
        self.open.retain(|_, review| review.expires > now);
        if self.open.len() >= MAX_OPEN_REVIEWS
            || self
                .open
                .values()
                .filter(|review| review.actor_id == actor_id)
                .count()
                >= MAX_OPEN_REVIEWS_PER_ACTOR
        {
            return None;
        }
        let token = super::random();
        self.open.insert(
            super::hash(&token),
            Review {
                actor_id: actor_id.to_owned(),
                action_id,
                binding,
                expires: now.saturating_add(REVIEW_TOKEN_SECONDS),
            },
        );
        Some(token)
    }

    /// Spend a token. It is removed on any presentation, so a wrong guess about what it was
    /// bound to cannot be retried with the same token.
    pub(crate) fn spend(
        &mut self,
        token: &str,
        actor_id: &str,
        action_id: &str,
        binding: &str,
        now: i64,
    ) -> Result<(), ReviewRefusal> {
        let now = self.advance(now);
        let review = self
            .open
            .remove(&super::hash(token))
            .ok_or(ReviewRefusal::Invalid)?;
        if review.expires > now
            && review.actor_id == actor_id
            && review.action_id == action_id
            && review.binding == binding
        {
            Ok(())
        } else {
            Err(ReviewRefusal::Invalid)
        }
    }
}
