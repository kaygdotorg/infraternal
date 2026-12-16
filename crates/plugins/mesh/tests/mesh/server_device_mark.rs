//! The mesh's server node is the server computer's own device, by the server agent mark (#901,
//! #1116), on the real schema.
//!
//! Every condition of `marked_server_device_sql!` has its own proof here: the mark itself, an
//! unrevoked host, no pending removal and a host mode (a phone row never qualifies). Revoking a
//! host or recording its removal also deletes its mesh node (migration triggers), so those two
//! proofs read the conditions where no node row can hide them: `Store::is_server_device` and the
//! `server mesh status` reply both read the host rows directly.
#![cfg(feature = "server")]
#![allow(clippy::unwrap_used, clippy::expect_used)]
use crate::server_device::{SERVER_DEVICE, mark_device};
use infraternal_plugin_mesh::{
    api::MeshService,
    policy::model::{NodeId, PublicKey},
    store::Store,
};
use sqlx::{SqlitePool, sqlite::SqlitePoolOptions};

/// A second device of the owner, where the mark can move.
const OTHER: &str = "00000000-0000-4000-8000-0000000000b2";

/// A fresh database on the real migrations, with the owner's user row.
async fn pool() -> SqlitePool {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::migrate!("../../infraternal-server/migrations")
        .run(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES('owner','owner',1,'fixture','owner','Owner')").execute(&pool).await.unwrap();
    pool
}

/// Add `host` as one of the owner's rootful hosts, without the mark.
async fn add_host(pool: &SqlitePool, host: &str) {
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(unhex(?,'-'),'owner','rootful',0,1)")
        .bind(host)
        .execute(pool)
        .await
        .unwrap();
}

/// Attach `host` as its node worker would, with a key derived from `seed`.
async fn attach(store: &Store, host: &str, seed: u8) -> NodeId {
    store
        .attach_named(host, PublicKey([seed; 32]), None, false, None)
        .await
        .unwrap()
        .0
}

/// The server node named in `node`'s configuration, or `None` while the mesh cannot load.
async fn server_seen_by(store: &Store, node: NodeId) -> Option<NodeId> {
    store
        .config(node)
        .await
        .ok()
        .and_then(|config| config.server)
}

/// The state `server mesh status` reports: `"added"` or `"waiting"`.
async fn status(service: &MeshService) -> String {
    service.server_device_status().await.unwrap()["state"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// #1116 bug shape: an attached device without the mark is no server node, so the mesh waits and
/// no device gets a configuration. Once the mark names it, its node is the server node and every
/// configuration says so. Before #1116 only an embedded `server` row could be the server node, so
/// the marked device never was and the mesh never loaded.
#[tokio::test]
async fn the_marked_device_becomes_the_server_node_and_without_it_the_mesh_waits() {
    let pool = pool().await;
    add_host(&pool, SERVER_DEVICE).await;
    let service = MeshService::new(pool.clone());
    let store = service.dataplane();
    let node = attach(&store, SERVER_DEVICE, 1).await;
    assert!(store.config(node).await.is_err(), "no server node yet");
    assert!(store.server_device().waiting());
    assert_eq!(store.server_node().await, None);
    assert_eq!(status(&service).await, "waiting");

    mark_device(&pool, SERVER_DEVICE).await.unwrap();
    assert_eq!(server_seen_by(&store, node).await, Some(node));
    assert!(!store.server_device().waiting());
    assert_eq!(store.server_node().await, Some(node));
    assert!(store.is_server_device(SERVER_DEVICE).await);
    assert_eq!(status(&service).await, "added");
}

/// The mark moves to a newly added device of the owner (#1106 writes it on that device's
/// approval). When that device attaches, the coordinator re-seats the server node instead of
/// refusing a changed server identity, and the old device stays an ordinary node.
#[tokio::test]
async fn the_server_node_follows_the_mark_to_a_newly_added_device() {
    let pool = pool().await;
    let store = Store::new(pool.clone());
    mark_device(&pool, SERVER_DEVICE).await.unwrap();
    let old = attach(&store, SERVER_DEVICE, 1).await;
    assert_eq!(server_seen_by(&store, old).await, Some(old));

    mark_device(&pool, OTHER).await.unwrap();
    let new = attach(&store, OTHER, 2).await;
    assert_eq!(server_seen_by(&store, new).await, Some(new));
    assert_eq!(server_seen_by(&store, old).await, Some(new));
    assert!(!store.is_server_device(SERVER_DEVICE).await);
    assert!(store.is_server_device(OTHER).await);
}

/// A revoked host is never the server's own device, even while the mark still names it.
///
/// Revoking a host records its removal unconfirmed, which on its own keeps the host out. Once the
/// host's cleanup receipt confirms that removal, only the revocation does, so the test confirms
/// it, as the receipt would, before it checks.
#[tokio::test]
async fn a_revoked_marked_host_is_not_the_servers_own_device() {
    let pool = pool().await;
    let service = MeshService::new(pool.clone());
    let store = service.dataplane();
    mark_device(&pool, SERVER_DEVICE).await.unwrap();
    let node = attach(&store, SERVER_DEVICE, 1).await;
    assert_eq!(server_seen_by(&store, node).await, Some(node));
    sqlx::query("UPDATE remote_hosts SET revoked_at=2 WHERE id=unhex(?,'-')")
        .bind(SERVER_DEVICE)
        .execute(&pool)
        .await
        .unwrap();
    let confirmed =
        sqlx::query("UPDATE remote_login_cleanup SET confirmed=1 WHERE host_id=unhex(?,'-')")
            .bind(SERVER_DEVICE)
            .execute(&pool)
            .await
            .unwrap();
    assert_eq!(
        confirmed.rows_affected(),
        1,
        "revoking a host records its removal"
    );
    assert!(!store.is_server_device(SERVER_DEVICE).await);
    assert_eq!(store.server_node().await, None);
    assert_eq!(status(&service).await, "waiting");
}

/// A host whose removal is recorded but not yet confirmed is never the server's own device.
#[tokio::test]
async fn a_marked_host_pending_removal_is_not_the_servers_own_device() {
    let pool = pool().await;
    let service = MeshService::new(pool.clone());
    let store = service.dataplane();
    mark_device(&pool, SERVER_DEVICE).await.unwrap();
    let node = attach(&store, SERVER_DEVICE, 1).await;
    assert_eq!(server_seen_by(&store, node).await, Some(node));
    sqlx::query("INSERT INTO remote_login_cleanup(host_id,person_id) VALUES(unhex(?,'-'),'owner')")
        .bind(SERVER_DEVICE)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!store.is_server_device(SERVER_DEVICE).await);
    assert_eq!(store.server_node().await, None);
    assert_eq!(status(&service).await, "waiting");
}

/// A phone or tablet row (`mode='device'`) is never the server's own device, even if the mark
/// named it: the mark names the server's infraternal agent, which runs only as a host. The
/// mark write refuses such a row too (#1106); this is the readers' own check.
#[tokio::test]
async fn a_marked_phone_row_is_not_the_servers_own_device() {
    let pool = pool().await;
    let service = MeshService::new(pool.clone());
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at,device_approved) VALUES(unhex(?,'-'),'owner','device',NULL,1,1)")
        .bind(OTHER)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE server_settings SET server_agent_host_id=unhex(?,'-') WHERE id=1")
        .bind(OTHER)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!service.dataplane().is_server_device(OTHER).await);
    assert_eq!(status(&service).await, "waiting");
}
