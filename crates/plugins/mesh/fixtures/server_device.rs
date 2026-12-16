//! The server computer's own device, for tests: an ordinary attached host that the server agent
//! mark names, which makes its node the mesh's server node (#901, #1116).
//!
//! Test-only, included by `#[path]` into the unit tests and the `mesh` integration tests, which
//! each name the store and policy modules `server_device_store` and `server_device_policy` for it.
//! In production the mesh crate never writes the mark: only the owner's passkey approval of their
//! own device does, in the same transaction as the approval (`join_link.rs`, #1106). Tests use this fixture instead of the fake
//! `server` channel they used before, so they read the same mark the coordinator reads.

use super::{
    server_device_policy::model::{NodeId, PublicKey},
    server_device_store::Store,
};

/// The fixed host id of the server's own device in tests, as its node channel names it.
pub(crate) const SERVER_DEVICE: &str = "5e7e0000-0000-4000-8000-000000000001";

/// Add `host` (a hyphenated host id) as an admitted host of the owner, with the owner's user row
/// if the test has none yet, and record it as the infraternal agent on the server's computer: the
/// server agent mark. Calling it again for another host moves the mark there.
///
/// # Errors
/// The database's refusal of a row, or `RowNotFound` when the server settings row is missing.
/// Tests unwrap it: a fixture failure ends the test.
pub(crate) async fn mark_device(pool: &sqlx::SqlitePool, host: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT OR IGNORE INTO users(id,name,owner,recovery_hash,username,display_name) \
         SELECT 'owner','owner',1,'fixture','owner','Owner' \
         WHERE NOT EXISTS(SELECT 1 FROM users WHERE owner=1)",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT OR IGNORE INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) \
         SELECT unhex(?,'-'),id,'rootful',0,1 FROM users WHERE owner=1 LIMIT 1",
    )
    .bind(host)
    .execute(pool)
    .await?;
    let marked =
        sqlx::query("UPDATE server_settings SET server_agent_host_id=unhex(?,'-') WHERE id=1")
            .bind(host)
            .execute(pool)
            .await?;
    if marked.rows_affected() == 1 {
        Ok(())
    } else {
        Err(sqlx::Error::RowNotFound)
    }
}

/// Mark [`SERVER_DEVICE`] as the server's own device and attach it with `key`, `endpoint` and the
/// hostname it reports (`reported`), as its node worker would. Its node is then the server node.
///
/// # Errors
/// The store's attach refusal, unchanged, or a fixture message when the mark cannot be written.
pub(crate) async fn attach(
    store: &Store,
    key: PublicKey,
    endpoint: Option<std::net::SocketAddr>,
    reported: Option<&str>,
) -> Result<(NodeId, bool), &'static str> {
    mark_device(store.fixture_pool(), SERVER_DEVICE)
        .await
        .map_err(|_| "The server device fixture could not mark the device.")?;
    store
        .attach_named(SERVER_DEVICE, key, endpoint, false, reported)
        .await
}
