//! "<host> joined": the Inbox note every admin gets when a host enters the signed roster
//! (#801 U5; the join phishing mitigation of the link-secret join, applied to genesis too).
//!
//! One place for every way a host joins: genesis writes its hosts here now; the link-secret join
//! and setup-key admissions write here later. Each admin reads and dismisses the notes for
//! themselves. The rows carry only the installation ID, the roster generation, how it joined and
//! when; the host name is read through `remote_hosts` when shown, never copied. Notes older than
//! [`RETENTION_SECONDS`] are dropped. Only the server side is built; the Inbox entry needs its
//! D452 mockup first.

use serde::{Deserialize, Serialize};
use sqlx::{Sqlite, Transaction};

/// Notes are kept this long, like the join activity in the Inbox.
const RETENTION_SECONDS: i64 = 30 * 86_400;

/// At most this many notes per read.
const MAX_ITEMS: i64 = 64;

/// How a host joined the roster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JoinSource {
    /// Carried over at the roster genesis.
    Genesis,
    /// Admitted by a person with the link-secret join (later).
    #[allow(dead_code)]
    Link,
    /// Admitted by a setup key (later).
    #[allow(dead_code)]
    SetupKey,
}

impl JoinSource {
    /// The stored code.
    fn code(self) -> i64 {
        match self {
            Self::Genesis => 1,
            Self::Link => 2,
            Self::SetupKey => 3,
        }
    }
}

/// One unread note.
#[derive(Debug, Serialize, sqlx::FromRow)]
pub(crate) struct JoinedItem {
    /// Installation ID as lowercase hexadecimal.
    pub host_id: String,
    /// The roster generation that admitted it.
    pub generation: i64,
    /// `genesis`, `link` or `setup-key`.
    pub source: String,
    /// The host's name, when the server knows one.
    pub hostname: Option<String>,
    /// Unix second of the admission.
    pub joined_at: i64,
}

/// The `roster-joined-dismiss` request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DismissJoined {
    /// Installation ID as lowercase hexadecimal.
    pub host_id: String,
    /// Its generation.
    pub generation: i64,
}

/// Record hosts that joined at `generation`, in the caller's transaction. Genesis first clears
/// every earlier note: they name another roster.
///
/// # Errors
/// A storage error.
pub(crate) async fn record(
    tx: &mut Transaction<'_, Sqlite>,
    hosts: &[[u8; 16]],
    generation: u64,
    source: JoinSource,
    now: i64,
) -> Result<(), sqlx::Error> {
    if source == JoinSource::Genesis {
        sqlx::query("DELETE FROM roster_joined")
            .execute(&mut **tx)
            .await?;
    }
    let generation = i64::try_from(generation).unwrap_or(i64::MAX);
    for host in hosts {
        sqlx::query(
            "INSERT INTO roster_joined(installation_id,generation,source,joined_at) VALUES(?,?,?,?)
             ON CONFLICT(installation_id,generation) DO NOTHING",
        )
        .bind(host.as_slice())
        .bind(generation)
        .bind(source.code())
        .bind(now)
        .execute(&mut **tx)
        .await?;
    }
    sqlx::query("DELETE FROM roster_joined WHERE joined_at<?")
        .bind(now.saturating_sub(RETENTION_SECONDS))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// The notes `admin` has not dismissed, newest first.
///
/// # Errors
/// A storage error.
pub(crate) async fn unread(
    tx: &mut Transaction<'_, Sqlite>,
    admin: &str,
    now: i64,
) -> Result<Vec<JoinedItem>, sqlx::Error> {
    sqlx::query_as(
        "SELECT lower(hex(j.installation_id)) AS host_id, j.generation,
                CASE j.source WHEN 1 THEN 'genesis' WHEN 2 THEN 'link' ELSE 'setup-key' END AS source,
                h.hostname, j.joined_at
           FROM roster_joined j
           LEFT JOIN remote_hosts h ON h.id=j.installation_id
          WHERE j.joined_at>=?
            AND NOT EXISTS(SELECT 1 FROM roster_joined_seen s WHERE s.user_id=?
                           AND s.installation_id=j.installation_id AND s.generation=j.generation)
          ORDER BY j.joined_at DESC, j.installation_id LIMIT ?",
    )
    .bind(now.saturating_sub(RETENTION_SECONDS))
    .bind(admin)
    .bind(MAX_ITEMS)
    .fetch_all(&mut **tx)
    .await
}

/// Dismiss one note for `admin`. Returns whether anything changed.
///
/// # Errors
/// A storage error; an ID that is not 32 hex digits changes nothing.
pub(crate) async fn dismiss(
    tx: &mut Transaction<'_, Sqlite>,
    admin: &str,
    target: &DismissJoined,
    now: i64,
) -> Result<bool, sqlx::Error> {
    let Some(host) = hex16(&target.host_id) else {
        return Ok(false);
    };
    Ok(sqlx::query(
        "INSERT INTO roster_joined_seen(user_id,installation_id,generation,seen_at)
         SELECT ?,installation_id,generation,? FROM roster_joined
          WHERE installation_id=? AND generation=?
         ON CONFLICT(user_id,installation_id,generation) DO NOTHING",
    )
    .bind(admin)
    .bind(now)
    .bind(host.as_slice())
    .bind(target.generation)
    .execute(&mut **tx)
    .await?
    .rows_affected()
        != 0)
}

/// 16 bytes from 32 lowercase hex digits.
fn hex16(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0; 16];
    for (at, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[at * 2..at * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Notes are per admin, cleared by genesis, and named through the host table.
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::auth::Auth;
    use sqlx::sqlite::SqlitePoolOptions;

    /// Each admin dismisses for themselves; a second genesis replaces older notes; a bad ID
    /// changes nothing.
    #[tokio::test]
    async fn each_admin_reads_and_dismisses_their_own_notes() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let auth = Auth::new(pool, "auth.example.test", "https://auth.example.test")
            .await
            .unwrap();
        for user in ["one", "two"] {
            sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES (?,?,0,'unused',?,?)")
                .bind(user).bind(user).bind(user).bind(user).execute(&auth.pool).await.unwrap();
        }
        let now = 1_800_000_000;
        let mut tx = auth.pool.begin().await.unwrap();
        record(&mut tx, &[[1; 16], [2; 16]], 0, JoinSource::Genesis, now)
            .await
            .unwrap();
        let mine = unread(&mut tx, "one", now).await.unwrap();
        assert_eq!(mine.len(), 2);
        assert_eq!(mine[0].source, "genesis");
        assert_eq!(mine[0].hostname, None);
        let target = DismissJoined {
            host_id: format!("{:032x}", u128::from_be_bytes([1; 16])),
            generation: 0,
        };
        assert!(dismiss(&mut tx, "one", &target, now).await.unwrap());
        assert!(!dismiss(&mut tx, "one", &target, now).await.unwrap());
        assert_eq!(unread(&mut tx, "one", now).await.unwrap().len(), 1);
        assert_eq!(unread(&mut tx, "two", now).await.unwrap().len(), 2);
        let bad = DismissJoined {
            host_id: "XY".into(),
            generation: 0,
        };
        assert!(!dismiss(&mut tx, "two", &bad, now).await.unwrap());

        record(&mut tx, &[[3; 16]], 0, JoinSource::Genesis, now + 1)
            .await
            .unwrap();
        let after = unread(&mut tx, "one", now + 1).await.unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(
            after[0].host_id,
            format!("{:032x}", u128::from_be_bytes([3; 16]))
        );
        assert!(
            unread(&mut tx, "one", now + 1 + RETENTION_SECONDS + 1)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
