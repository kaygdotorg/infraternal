//! Host ownership shared by socket and bearer actions.

use super::WebSocketState;

/// Succeed when `user` owns `host`, a live host that can run the infraternal agent.
/// A `device` (#580) is never a place for terminals, so it answers like a host that does not exist.
///
/// Run this before telling a person anything about a host the browser named: a host ID from the
/// browser is untrusted, and a non-owner must learn nothing about it, not even that it exists.
///
/// D421: the person who added a machine no longer decides who may use it. The access-rules slice
/// replaces this check; do not add other checks on `remote_hosts.owner_id`.
pub(super) async fn owns_remote_host(
    state: &WebSocketState,
    user: &str,
    host: uuid::Uuid,
) -> Result<(), ()> {
    if remote_host_owned(&state.pool, user, host)
        .await
        .map_err(|_| ())?
    {
        Ok(())
    } else {
        Err(())
    }
}

/// Apply the same own-machine check to actions without a browser socket.
#[cfg(feature = "mesh")]
pub(crate) async fn remote_host_belongs_to<'e>(
    db: impl sqlx::SqliteExecutor<'e>,
    user: &str,
    host: uuid::Uuid,
) -> Result<bool, sqlx::Error> {
    remote_host_owned(db, user, host).await
}

/// Whether `user`, not removed, owns `host`, a live host in a mode that runs the infraternal
/// agent. The server keeps nothing about a device's logins to report with it (#1118).
async fn remote_host_owned<'e>(
    db: impl sqlx::SqliteExecutor<'e>,
    user: &str,
    host: uuid::Uuid,
) -> Result<bool, sqlx::Error> {
    let owned: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM remote_hosts AS h JOIN users AS u ON h.owner_id=u.id
         WHERE h.id=? AND h.owner_id=? AND h.revoked_at IS NULL AND u.removed_at IS NULL
           AND h.mode IN ('rootless','rootful')",
    )
    .bind(host.as_bytes().as_slice())
    .bind(user)
    .fetch_optional(db)
    .await?;
    Ok(owned.is_some())
}
