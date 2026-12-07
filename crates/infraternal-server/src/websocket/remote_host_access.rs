//! Host ownership and pending login restoration shared by socket and bearer actions.

use super::WebSocketState;

/// Read the owner's pending login restore for a live host that can run the infraternal agent.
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
) -> Result<bool, ()> {
    remote_host_restore_pending(&state.pool, user, host)
        .await
        .map_err(|_| ())?
        .ok_or(())
}

/// Apply the same own-machine check to actions without a browser socket.
#[cfg(feature = "mesh")]
pub(crate) async fn remote_host_belongs_to<'e>(
    db: impl sqlx::SqliteExecutor<'e>,
    user: &str,
    host: uuid::Uuid,
) -> Result<bool, sqlx::Error> {
    Ok(remote_host_restore_pending(db, user, host).await?.is_some())
}

/// Find an owned machine and report whether its login authority still needs repair.
async fn remote_host_restore_pending<'e>(
    db: impl sqlx::SqliteExecutor<'e>,
    user: &str,
    host: uuid::Uuid,
) -> Result<Option<bool>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT h.login_restore_pending FROM remote_hosts AS h JOIN users AS u ON h.owner_id=u.id
         WHERE h.id=? AND h.owner_id=? AND h.revoked_at IS NULL AND u.removed_at IS NULL
           AND h.mode IN ('rootless','rootful')",
    )
    .bind(host.as_bytes().as_slice())
    .bind(user)
    .fetch_optional(db)
    .await
}
