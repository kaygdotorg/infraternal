//! Short-lived receipts for access changes reviewed by a live browser session.
//! A receipt only grants confirmation of the exact reviewed inputs. The
//! normal role and passkey checks remain in each writer.

use crate::{
    api::{MeshApiError, MeshCursor},
    dataplane::DefaultPolicy,
    policy::{
        model::NodeId,
        rules::{Endpoint, TrafficPolicy},
    },
};
use sqlx::{Sqlite, Transaction};
use std::{
    collections::VecDeque,
    sync::{LazyLock, Mutex},
};
use uuid::Uuid;

/// Receipt lifetime, checked with the database clock after obtaining the writer.
const REVIEW_SECONDS: i64 = 300;
/// Bound retained receipts even when someone keeps requesting previews.
const MAX_REVIEWS: usize = 256;

/// The revision and rule identity shared by a removal receipt and its continuation.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct NetworkBinding {
    /// Stable ID of the saved rule.
    pub(crate) id: u64,
    /// Canonical rule name at review time.
    pub(crate) name: String,
    /// Published inventory revision. The digest also detects direct repairs.
    pub(crate) revision: i64,
    /// Independent server listener policy sampled during review.
    pub(crate) control: TrafficPolicy,
}

/// Complete reach digest and a bounded list of prominent visible pairs.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct NetworkImpact {
    /// Digest of all class membership and effective reach.
    pub(crate) digest: [u8; 32],
    /// Bounded visible examples in priority order.
    pub(crate) first: Vec<(NodeId, Endpoint)>,
}

/// The bound inputs of each supported confirmation.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Subject {
    /// A reviewed network removal and its optional detail pages.
    Network(NetworkBinding, NetworkImpact),
    /// Removing this login selector under the current login snapshot.
    Login {
        /// Stable login selector ID.
        id: i64,
        /// Digest of the ordered login and machine inputs.
        stamp: u64,
    },
    /// Replacing the singleton starter rule.
    Starter {
        /// Requested open or closed state.
        next: DefaultPolicy,
        /// Mesh inventory revision.
        revision: u64,
        /// Published control-plane traffic at review time.
        control: TrafficPolicy,
    },
}

/// A completed preview, scoped to the exact authenticated session.
struct Receipt {
    /// Opaque ID sent with the preview response.
    id: Uuid,
    /// Authenticated session's stored hash.
    session: String,
    /// Person signed in on that session.
    actor: String,
    /// Snapshot and proposed change.
    subject: Subject,
    /// A continuation opens precisely the emitted next page. None confirms the change.
    cursor: Option<MeshCursor>,
    /// Next optional network page. Updating it keeps this receipt's lifetime and queue slot.
    network_next: Option<MeshCursor>,
    /// Most recently served cursor, so a lost response can be read again.
    network_previous: Option<MeshCursor>,
    /// Database-clock expiry in seconds.
    expires_at: i64,
}

/// Issued receipts live only in this process. Restarting clears every receipt.
static REVIEWS: LazyLock<Mutex<VecDeque<Receipt>>> = LazyLock::new(Mutex::default);

/// The current time if this same browser session remains unlocked and live on the primary
/// address. A session of an old address (D478) confirms nothing.
pub(crate) async fn live_session(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
    session: &str,
) -> Result<Option<i64>, MeshApiError> {
    sqlx::query_scalar(concat!(
        "SELECT unixepoch() FROM sessions s JOIN users u ON u.id=s.user_id
         WHERE s.token_hash=? AND ",
        infraternal_plugin_api::primary_address!("s"),
        " AND s.user_id=? AND s.unlocked=1 AND s.expires>unixepoch()
           AND u.removed_at IS NULL"
    ))
    .bind(session)
    .bind(actor)
    .fetch_optional(&mut **tx)
    .await
    .map_err(crate::diagnostics::storage_sql_error)
}

/// Add a receipt to a completed response. Bearer-key reads can see the review
/// but cannot obtain a browser confirmation receipt.
async fn issue(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
    session: Option<&str>,
    subject: Subject,
    cursor: Option<MeshCursor>,
    network_next: Option<MeshCursor>,
) -> Result<Option<String>, MeshApiError> {
    let Some(session) = session else {
        return Ok(None);
    };
    let Some(now) = live_session(tx, actor, session).await? else {
        return Ok(None);
    };
    let id = Uuid::new_v4();
    let mut receipts = REVIEWS.lock().map_err(|_| MeshApiError::Storage)?;
    receipts.retain(|receipt| receipt.expires_at > now);
    if receipts.len() == MAX_REVIEWS {
        receipts.pop_front();
    }
    receipts.push_back(Receipt {
        id,
        session: session.to_owned(),
        actor: actor.to_owned(),
        subject,
        cursor,
        network_next,
        network_previous: None,
        expires_at: now.saturating_add(REVIEW_SECONDS),
    });
    Ok(Some(id.to_string()))
}

/// Read an opaque receipt only in its original live browser session.
async fn lookup(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
    session: &str,
    token: Option<&str>,
    cursor: Option<MeshCursor>,
) -> Result<Subject, MeshApiError> {
    let token = token
        .and_then(|token| Uuid::parse_str(token).ok())
        .ok_or(MeshApiError::Conflict)?;
    let now = live_session(tx, actor, session)
        .await?
        .ok_or(MeshApiError::Denied)?;
    REVIEWS
        .lock()
        .map_err(|_| MeshApiError::Storage)?
        .iter()
        .find(|receipt| {
            receipt.id == token
                && receipt.expires_at > now
                && receipt.session == session
                && receipt.actor == actor
                && if cursor.is_some() && matches!(receipt.subject, Subject::Network(..)) {
                    receipt.network_next == cursor || receipt.network_previous == cursor
                } else {
                    receipt.cursor == cursor
                }
        })
        .map(|receipt| receipt.subject.clone())
        .ok_or(MeshApiError::Conflict)
}

/// Compare the exact saved subject and page with the caller's current snapshot.
async fn verify_at(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
    session: &str,
    token: Option<&str>,
    subject: &Subject,
    cursor: Option<MeshCursor>,
) -> Result<(), MeshApiError> {
    if lookup(tx, actor, session, token, cursor).await? == *subject {
        Ok(())
    } else {
        Err(MeshApiError::Conflict)
    }
}

/// Reuse the first scan for optional pages and require the same binding on commit.
pub(crate) async fn network_impact(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
    session: &str,
    token: Option<&str>,
    binding: &NetworkBinding,
    cursor: Option<MeshCursor>,
) -> Result<NetworkImpact, MeshApiError> {
    match lookup(tx, actor, session, token, cursor).await? {
        Subject::Network(saved, impact) if saved == *binding => Ok(impact),
        _ => Err(MeshApiError::Conflict),
    }
}

/// Give a network review one token and one deadline. Optional pages update
/// only the cursor, so they cannot evict or extend the confirmation.
pub(crate) async fn attach_network_review(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
    session: Option<&str>,
    binding: NetworkBinding,
    impact: NetworkImpact,
    page: Option<MeshCursor>,
    token: Option<&str>,
    reply: &mut serde_json::Value,
) -> Result<(), MeshApiError> {
    let Some(session) = session else {
        return Ok(());
    };
    let subject = Subject::Network(binding, impact);
    let next: Option<MeshCursor> =
        serde_json::from_value(reply["next_cursor"].clone()).map_err(|_| MeshApiError::Storage)?;
    if page.is_none() {
        if let Some(token) = issue(tx, actor, Some(session), subject, None, next).await? {
            reply["review"] = serde_json::Value::String(token.clone());
            if next.is_some() {
                reply["continuation"] = serde_json::Value::String(token);
            }
        }
        return Ok(());
    }
    let id = token
        .and_then(|token| Uuid::parse_str(token).ok())
        .ok_or(MeshApiError::Conflict)?;
    let now = live_session(tx, actor, session)
        .await?
        .ok_or(MeshApiError::Denied)?;
    let mut receipts = REVIEWS.lock().map_err(|_| MeshApiError::Storage)?;
    let review = receipts
        .iter_mut()
        .find(|review| {
            review.id == id
                && review.actor == actor
                && review.session == session
                && review.expires_at > now
                && review.subject == subject
                && (review.network_next == page || review.network_previous == page)
        })
        .ok_or(MeshApiError::Conflict)?;
    if review.network_next == page {
        review.network_previous = page;
        review.network_next = next;
    } else if review.network_next != next {
        return Err(MeshApiError::Conflict);
    }
    if next.is_some() {
        reply["continuation"] = serde_json::Value::String(id.to_string());
    }
    Ok(())
}

/// Verify the receipt for final confirmation, where no continuation is allowed.
pub(crate) async fn verify(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
    session: &str,
    token: Option<&str>,
    subject: &Subject,
) -> Result<(), MeshApiError> {
    verify_at(tx, actor, session, token, subject, None).await
}

/// Chain browser pages to their exact previous response. A forged cursor or
/// missing page proof cannot mint confirmation. Keys may read any page.
pub(crate) async fn attach_page_receipt(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
    session: Option<&str>,
    subject: Subject,
    page: Option<MeshCursor>,
    continuation: Option<&str>,
    reply: &mut serde_json::Value,
) -> Result<(), MeshApiError> {
    let Some(session) = session else {
        return Ok(());
    };
    if live_session(tx, actor, session).await?.is_none() {
        return Ok(());
    }
    if page.is_some() {
        verify_at(tx, actor, session, continuation, &subject, page).await?;
    }
    let next = if reply["next_cursor"].is_null() {
        None
    } else {
        Some(
            serde_json::from_value(reply["next_cursor"].clone())
                .map_err(|_| MeshApiError::Storage)?,
        )
    };
    if let Some(token) = issue(tx, actor, Some(session), subject, next, None).await? {
        let key = if next.is_some() {
            "continuation"
        } else {
            "review"
        };
        reply[key] = serde_json::Value::String(token);
    }
    Ok(())
}

#[cfg(test)]
mod network_tests {
    //! Receipt lifetime spans pagination and both phases of a delete.
    #![allow(clippy::unwrap_used)]

    use super::*;
    use serde_json::json;

    /// A session stamped with an old address by a server move (D478, #784) confirms no
    /// review, even while it is otherwise unlocked and unexpired; the same row on the primary
    /// address does.
    #[tokio::test]
    async fn an_old_address_session_is_not_live() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::raw_sql(
            "CREATE TABLE users(id TEXT,removed_at INTEGER);
             CREATE TABLE sessions(token_hash TEXT,user_id TEXT,unlocked INTEGER,expires INTEGER,address TEXT);
             INSERT INTO users VALUES('owner',NULL);
             INSERT INTO sessions VALUES('current-fixture','owner',1,unixepoch()+1000,NULL),
                                        ('moved-fixture','owner',1,unixepoch()+1000,'https://old.example');",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut tx = pool.begin().await.unwrap();
        assert!(
            live_session(&mut tx, "owner", "current-fixture")
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            live_session(&mut tx, "owner", "moved-fixture")
                .await
                .unwrap(),
            None
        );
    }

    /// Reusing one receipt preserves its confirmation, but expiry blocks a prepared write.
    #[tokio::test]
    async fn network_paging_preserves_confirmation_and_commit_rechecks_expiry() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::raw_sql(
            "CREATE TABLE users(id TEXT,removed_at INTEGER);
             CREATE TABLE sessions(token_hash TEXT,user_id TEXT,unlocked INTEGER,expires INTEGER,address TEXT);
             INSERT INTO users VALUES('owner',NULL);
             INSERT INTO sessions VALUES('pager-fixture','owner',1,unixepoch()+1000,NULL);",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut tx = pool.begin().await.unwrap();
        let binding = NetworkBinding {
            id: 7,
            name: "paging".into(),
            revision: 5,
            control: TrafficPolicy::None,
        };
        let impact = NetworkImpact {
            digest: [9; 32],
            first: Vec::new(),
        };
        let mut first = json!({"next_cursor":{"revision":5,"offset":1}});
        attach_network_review(
            &mut tx,
            "owner",
            Some("pager-fixture"),
            binding.clone(),
            impact.clone(),
            None,
            None,
            &mut first,
        )
        .await
        .unwrap();
        let token = first["review"].as_str().unwrap();
        assert_eq!(first["continuation"], token);
        for offset in 1..=300 {
            let mut next = json!({"next_cursor":{"revision":5,"offset":offset+1}});
            let page = Some(MeshCursor {
                revision: 5,
                offset,
            });
            assert_eq!(
                network_impact(
                    &mut tx,
                    "owner",
                    "pager-fixture",
                    Some(token),
                    &binding,
                    page
                )
                .await
                .unwrap()
                .digest,
                impact.digest,
            );
            attach_network_review(
                &mut tx,
                "owner",
                Some("pager-fixture"),
                binding.clone(),
                impact.clone(),
                page,
                Some(token),
                &mut next,
            )
            .await
            .unwrap();
            assert_eq!(next["continuation"], token);
        }
        let prepared = network_impact(
            &mut tx,
            "owner",
            "pager-fixture",
            Some(token),
            &binding,
            None,
        )
        .await
        .unwrap();
        let id = Uuid::parse_str(token).unwrap();
        REVIEWS
            .lock()
            .unwrap()
            .iter_mut()
            .find(|entry| entry.id == id)
            .unwrap()
            .expires_at = 0;
        assert_eq!(
            verify(
                &mut tx,
                "owner",
                "pager-fixture",
                Some(token),
                &Subject::Network(binding, prepared)
            )
            .await,
            Err(MeshApiError::Conflict)
        );
    }
}
