//! D370 join activity shown to the owner. The keeper remains the only count used for authority.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use sqlx::{Sqlite, Transaction};
use uuid::Uuid;

/// Keep only these coarse network facts, for the same period as the connection log.
const RETENTION_SECONDS: i64 = 30 * 86_400;
/// Successful admissions update one item per key in each ten-minute interval.
const BATCH_SECONDS: i64 = 10 * 60;
/// One inbox request returns at most this many items.
const INBOX_ITEMS: i64 = 32;
/// Owner-only Inbox list. This key is separate from account IDs and other lists.
const JOIN_KEY_INBOX_EVENTS: &str = "join-key-inbox";

impl super::Auth {
    /// Subscribe before the initial read so a concurrent commit can wake the Owner's socket.
    pub(crate) fn join_key_inbox_events(&self) -> super::AccountSubscription {
        self.inbox_changes.subscribe(JOIN_KEY_INBOX_EVENTS)
    }

    /// Publish a wake only after an Inbox row changes and its transaction commits.
    pub(super) async fn commit_join_key_inbox(
        &self,
        tx: Transaction<'static, Sqlite>,
        changed: bool,
    ) -> super::Result<()> {
        if changed {
            self.inbox_changes
                .commit(tx, JOIN_KEY_INBOX_EVENTS, None)
                .await
        } else {
            Ok(tx.commit().await?)
        }
    }
}

/// One batch the signed-in owner asks to acknowledge.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Dismiss {
    /// Public API key ID.
    pub(super) key_id: String,
    /// Batch start, as returned by the Inbox read.
    pub(super) batch: i64,
}

/// One removal notification the owner asks to acknowledge.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DismissRemoval {
    /// Generation of the signed removal.
    pub(super) generation: i64,
}

/// The details an owner can see for one signed offline removal.
#[derive(Serialize, sqlx::FromRow)]
pub(super) struct RemovalInboxItem {
    /// Generation of the signed removal.
    generation: i64,
    /// Installation ID as lowercase hexadecimal.
    host_id: String,
    /// Setup policy ID as lowercase hexadecimal.
    policy_id: String,
    /// The name recorded at admission, when available.
    hostname: Option<String>,
    /// Unix second when the keeper observed the machine offline.
    offline_since: i64,
    /// Unix second when the keeper removed the machine.
    removed_at: i64,
}

/// Facts copied from a committed keeper receipt plus the trusted request's source.
pub(super) struct JoinActivity<'a> {
    /// Public digest of the API key, never its bearer.
    pub(super) key_id: &'a str,
    /// Stable keeper request ID, the same on each exact retry.
    pub(super) request: Uuid,
    /// Time recorded by the keeper in the committed receipt.
    pub(super) accepted_at: i64,
    /// Source resolved by the server's trusted proxy rules.
    pub(super) source: IpAddr,
}

/// A network's share of one Inbox item's admissions.
#[derive(Serialize, sqlx::FromRow)]
pub(super) struct JoinNetwork {
    /// Canonical IPv4 /24 or IPv6 /48, with no full client address.
    network: String,
    /// True for the first interval in which this key used this network within retention.
    new_network: bool,
    /// Number of admissions from this network in the interval.
    joins: i64,
}

/// One unread batch of joins made with a key.
#[derive(Serialize, sqlx::FromRow)]
pub(super) struct JoinInboxItem {
    /// Public API key ID.
    key_id: String,
    /// The name approved when the key was created.
    name: String,
    /// Unix start second of this item's ten-minute interval.
    batch: i64,
    /// Successful joins in this batch, including each installation once.
    joins: i64,
    /// Coarse network facts for the joins in this batch.
    #[sqlx(skip)]
    networks: Vec<JoinNetwork>,
    /// Recently seen networks this key had used before the reported interval.
    #[sqlx(skip)]
    usual_networks: Vec<String>,
}

/// Format only the approved enclosing network, also canonicalizing IPv4-mapped IPv6.
fn network_label(source: IpAddr) -> String {
    let network = crate::runtime::browser_network(source);
    let length = if network.is_ipv4() { 24 } else { 48 };
    format!("{network}/{length}")
}

/// Record committed activity once. The caller publishes the Inbox change after commit.
pub(super) async fn record(
    tx: &mut Transaction<'_, Sqlite>,
    activity: &JoinActivity<'_>,
    now: i64,
) -> Result<bool, sqlx::Error> {
    let cutoff = now.saturating_sub(RETENTION_SECONDS);
    if activity.accepted_at <= cutoff {
        return Ok(false);
    }
    let inserted = sqlx::query(
        "INSERT INTO api_join_receipts(key_id,request_id,accepted_at) VALUES(?,?,?)
         ON CONFLICT(key_id,request_id) DO NOTHING",
    )
    .bind(activity.key_id)
    .bind(activity.request.as_bytes().as_slice())
    .bind(activity.accepted_at)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if inserted == 0 {
        return Ok(false);
    }
    let network = network_label(activity.source);
    let seen: Option<i64> =
        sqlx::query_scalar("SELECT last_seen FROM api_join_networks WHERE key_id=? AND network=?")
            .bind(activity.key_id)
            .bind(&network)
            .fetch_optional(&mut **tx)
            .await?;
    let new_network = seen.is_none_or(|last_seen| last_seen <= cutoff);
    sqlx::query(
        "INSERT INTO api_join_networks(key_id,network,first_seen,last_seen) VALUES(?,?,?,?)
         ON CONFLICT(key_id,network) DO UPDATE SET
             first_seen=CASE WHEN last_seen<=? THEN excluded.first_seen ELSE MIN(first_seen,excluded.first_seen) END,
             last_seen=MAX(last_seen,excluded.last_seen)",
    )
    .bind(activity.key_id)
    .bind(&network)
    .bind(activity.accepted_at)
    .bind(activity.accepted_at)
    .bind(cutoff)
    .execute(&mut **tx)
    .await?;

    let batch = activity.accepted_at.div_euclid(BATCH_SECONDS) * BATCH_SECONDS;
    sqlx::query(
        "INSERT INTO api_join_inbox(key_id,batch,joins) VALUES(?,?,1)
         ON CONFLICT(key_id,batch) DO UPDATE SET joins=joins+1",
    )
    .bind(activity.key_id)
    .bind(batch)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO api_join_inbox_networks(key_id,batch,network,new_network,joins) VALUES(?,?,?,?,1)
         ON CONFLICT(key_id,batch,network) DO UPDATE SET joins=joins+1,
           new_network=MAX(new_network,excluded.new_network)",
    )
    .bind(activity.key_id)
    .bind(batch)
    .bind(network)
    .bind(new_network)
    .execute(&mut **tx)
    .await?;
    prune(tx, cutoff).await?;
    Ok(true)
}

/// Prune through the retention indexes in bounded batches while there is join activity.
async fn prune(tx: &mut Transaction<'_, Sqlite>, cutoff: i64) -> Result<(), sqlx::Error> {
    for statement in [
        "DELETE FROM api_join_receipts WHERE (key_id,request_id) IN
            (SELECT key_id,request_id FROM api_join_receipts WHERE accepted_at<=? ORDER BY accepted_at LIMIT 128)",
        "DELETE FROM api_join_networks WHERE (key_id,network) IN
            (SELECT key_id,network FROM api_join_networks WHERE last_seen<=? ORDER BY last_seen LIMIT 128)",
        "DELETE FROM api_join_inbox WHERE (key_id,batch) IN
            (SELECT key_id,batch FROM api_join_inbox WHERE batch<? ORDER BY batch LIMIT 128)",
    ] {
        sqlx::query(statement).bind(cutoff).execute(&mut **tx).await?;
    }
    Ok(())
}

/// Fetch bounded unread items for the owner from one SQLite snapshot.
pub(super) async fn unread(
    tx: &mut Transaction<'_, Sqlite>,
    owner: &str,
    now: i64,
) -> Result<Vec<JoinInboxItem>, sqlx::Error> {
    let mut items: Vec<JoinInboxItem> = sqlx::query_as(
        "SELECT b.key_id,k.device AS name,b.batch,b.joins FROM api_join_inbox b
         JOIN api_keys k ON k.token_hash=b.key_id AND k.user_id=?
         WHERE b.seen_at IS NULL AND b.batch>=? ORDER BY b.batch DESC,b.key_id LIMIT ?",
    )
    .bind(owner)
    .bind(now.saturating_sub(RETENTION_SECONDS))
    .bind(INBOX_ITEMS)
    .fetch_all(&mut **tx)
    .await?;
    for item in &mut items {
        item.networks = sqlx::query_as(
            "SELECT network,new_network,joins FROM api_join_inbox_networks
             WHERE key_id=? AND batch=? ORDER BY new_network DESC,joins DESC,network LIMIT 100",
        )
        .bind(&item.key_id)
        .bind(item.batch)
        .fetch_all(&mut **tx)
        .await?;
        if item.networks.iter().any(|network| network.new_network) {
            item.usual_networks = sqlx::query_scalar(
                "SELECT network FROM api_join_networks WHERE key_id=? AND last_seen>?
                     AND first_seen<? ORDER BY last_seen DESC,network LIMIT 8",
            )
            .bind(&item.key_id)
            .bind(now.saturating_sub(RETENTION_SECONDS))
            .bind(item.batch)
            .fetch_all(&mut **tx)
            .await?;
        }
    }
    Ok(items)
}

/// Dismiss one batch belonging to the owner. Repeated dismissal changes nothing.
pub(super) async fn dismiss(
    tx: &mut Transaction<'_, Sqlite>,
    owner: &str,
    key_id: &str,
    batch: i64,
    now: i64,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE api_join_inbox SET seen_at=? WHERE key_id=? AND batch=? AND seen_at IS NULL
           AND EXISTS(SELECT 1 FROM api_keys WHERE token_hash=api_join_inbox.key_id AND user_id=?)",
    )
    .bind(now)
    .bind(key_id)
    .bind(batch)
    .bind(owner)
    .execute(&mut **tx)
    .await?
    .rows_affected()
        != 0)
}

/// Read unread removal notifications. The log remains available after dismissal.
pub(super) async fn unread_removals(
    tx: &mut Transaction<'_, Sqlite>,
    owner: &str,
) -> Result<Vec<RemovalInboxItem>, sqlx::Error> {
    sqlx::query_as(
        "SELECT generation,lower(hex(host_id)) AS host_id,lower(hex(policy_id)) AS policy_id,
                hostname,offline_since,removed_at
         FROM api_join_removals
         WHERE owner_id=? AND seen_at IS NULL
         ORDER BY generation DESC LIMIT ?",
    )
    .bind(owner)
    .bind(INBOX_ITEMS)
    .fetch_all(&mut **tx)
    .await
}

/// Acknowledge one removal without clearing its audit entry.
pub(super) async fn dismiss_removal(
    tx: &mut Transaction<'_, Sqlite>,
    owner: &str,
    generation: i64,
    now: i64,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE api_join_removals SET seen_at=? WHERE generation=? AND owner_id=? AND seen_at IS NULL",
    )
    .bind(now)
    .bind(generation)
    .bind(owner)
    .execute(&mut **tx)
    .await?
    .rows_affected() != 0)
}

/// Exercise real migrations and the display projection with committed receipt facts.
#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "fixture storage operations must succeed"
)]
mod tests {
    use super::*;
    use crate::auth::{Auth, hash};
    use sqlx::sqlite::SqlitePoolOptions;

    /// A retry from a different source cannot increase the total or add a new network.
    #[tokio::test]
    async fn receipts_batch_once_and_highlight_a_new_network() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let auth = Auth::new(pool, "auth.example.test", "https://auth.example.test")
            .await
            .unwrap();
        let owner = "fixture-owner";
        sqlx::query(
            "INSERT INTO users(id,name,owner,recovery_hash,username,display_name)
                VALUES (?,'owner',1,'unused','owner','Owner')",
        )
        .bind(owner)
        .execute(&auth.pool)
        .await
        .unwrap();
        let key = hash("join-key-fixture");
        sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes) VALUES (?,?,?,?)")
            .bind(&key)
            .bind(owner)
            .bind("builders")
            .bind("[\"hosts:join\"]")
            .execute(&auth.pool)
            .await
            .unwrap();
        let mut tx = auth.pool.begin().await.unwrap();
        let now = 1_800_000_000;
        let mut activity = JoinActivity {
            key_id: &key,
            request: Uuid::from_u128(1),
            accepted_at: now,
            source: "192.0.2.10".parse().unwrap(),
        };
        assert!(record(&mut tx, &activity, now).await.unwrap());
        activity.source = "::ffff:192.0.2.20".parse().unwrap();
        activity.request = Uuid::from_u128(2);
        assert!(record(&mut tx, &activity, now).await.unwrap());
        activity.source = "203.0.113.1".parse().unwrap();
        assert!(!record(&mut tx, &activity, now).await.unwrap());
        activity.request = Uuid::from_u128(3);
        activity.accepted_at = now + BATCH_SECONDS;
        assert!(
            record(&mut tx, &activity, activity.accepted_at)
                .await
                .unwrap()
        );

        let items = unread(&mut tx, owner, activity.accepted_at).await.unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].joins, 1);
        assert_eq!(items[0].networks[0].network, "203.0.113.0/24");
        assert!(items[0].networks[0].new_network);
        assert_eq!(items[0].usual_networks, ["192.0.2.0/24"]);
        assert_eq!(items[1].joins, 2);
        assert_eq!(items[1].networks.len(), 1);
        assert_eq!(items[1].networks[0].joins, 2);
        assert!(
            unread(&mut tx, "foreign-account", now)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            !dismiss(&mut tx, "foreign-account", &key, now, now)
                .await
                .unwrap()
        );
        assert!(dismiss(&mut tx, owner, &key, now, now).await.unwrap());
        assert!(!dismiss(&mut tx, owner, &key, now, now).await.unwrap());
    }
}
