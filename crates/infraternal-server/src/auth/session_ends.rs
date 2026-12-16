//! Commit a transaction that ended sessions, then tell the live sockets of those sessions (#1042).
//!
//! A live socket keeps its sign-in's authority between store reads. It hears that a session
//! ended through the revocation channel (`Auth::revocation_events`), which needs no store read,
//! so it still arrives while the store is busy. That only works if **every** change that ends a
//! session or takes it out of authority publishes on that channel after its commit.
//!
//! How to use it: a statement that deletes sessions, or rewrites them so they no longer
//! authenticate (an address stamp, for example), records the accounts it touched in a
//! [`SessionEnds`]. The transaction is then committed only through [`Auth::commit_session_ends`],
//! which publishes after the commit. `SessionEnds` is `#[must_use]`, and the guard test
//! `session_query_guard_tests::every_session_end_is_listed_with_its_publisher` makes each such
//! statement in the workspace name the code that publishes for it, so a new delete path cannot skip the publish.
//!
//! Ordering, and why: the commit comes first and the publish second, both inside one
//! [`super::committed::run`] task.
//! - Publishing before the commit would be wrong: a woken socket re-reads, still finds the row,
//!   keeps its authority, and no second wake-up ever comes.
//! - Publishing after a commit that failed would be harmless (a re-read finds the row), but it
//!   is not done: a failed commit returns its error and publishes nothing.
//! - Between the commit and the publish the requesting future may be dropped. `committed::run`
//!   finishes the task anyway, so a committed end is always published.
//!
//! A socket that subscribes after the publish reads the store after the commit, so it sees the
//! end directly (`AccountEvents` subscribers register before their first read).
use super::{Auth, Result};

/// The accounts whose sessions one transaction ended, waiting for that transaction's commit.
///
/// Build it next to the statements that end sessions, then hand it with the transaction to
/// [`Auth::commit_session_ends`]. Dropping it unused means the change would commit without
/// waking anyone, which is the bug this type exists to prevent, hence `must_use`.
#[must_use = "commit through Auth::commit_session_ends, or live sockets keep a revoked session"]
#[derive(Default)]
pub(super) struct SessionEnds {
    /// Accounts with an ended session, each with the session hash when exactly one is known.
    /// The hash is only a hint: every wake-up re-reads authority for the whole account.
    accounts: Vec<(String, Option<String>)>,
    /// Set when the change touched sessions of every account (a server move).
    everyone: bool,
}

impl SessionEnds {
    /// No session ended yet.
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Record that the sessions of `account` ended, all of them or an unknown set.
    pub(super) fn account(&mut self, account: impl Into<String>) {
        self.push(account.into(), None);
    }

    /// Record that the session `session_hash` of `account` ended.
    pub(super) fn session(&mut self, account: impl Into<String>, session_hash: String) {
        self.push(account.into(), Some(session_hash));
    }

    /// Record that sessions of every account ended or left authority, as a server move does to
    /// every session of the address it gives up. Every subscribed account is woken.
    pub(super) fn everyone(&mut self) {
        self.everyone = true;
    }

    /// Whether nothing was recorded, so the commit has nobody to tell.
    pub(super) fn is_empty(&self) -> bool {
        !self.everyone && self.accounts.is_empty()
    }

    /// Keep one entry per account. A second session of the same account drops the hint: the
    /// hint names one session, and either may be the socket's.
    fn push(&mut self, account: String, session_hash: Option<String>) {
        if let Some((_, hint)) = self.accounts.iter_mut().find(|(seen, _)| *seen == account) {
            *hint = None;
        } else {
            self.accounts.push((account, session_hash));
        }
    }
}

impl Auth {
    /// Commit `tx`, then publish every session end it recorded and tell the sign-out observer.
    ///
    /// This is the only way a transaction that ends sessions may commit. See the module doc for
    /// the ordering: commit, then publish, in one task that runs to the end even if the caller
    /// stops waiting. A failed commit publishes nothing and returns its error.
    pub(super) async fn commit_session_ends(
        &self,
        tx: sqlx::Transaction<'static, sqlx::Sqlite>,
        ends: SessionEnds,
    ) -> Result<()> {
        let revocations = self.revocations.clone();
        let sign_out_observer = self.sign_out_observer.clone();
        super::committed::run(Box::pin(async move {
            tx.commit().await?;
            if ends.is_empty() {
                return Ok(());
            }
            if ends.everyone {
                revocations.publish_all();
            } else {
                for (account, session_hash) in ends.accounts {
                    revocations.publish(&account, session_hash);
                }
            }
            if let Some(observer) = sign_out_observer.get() {
                observer();
            }
            Ok(())
        }))
        .await
    }
}
