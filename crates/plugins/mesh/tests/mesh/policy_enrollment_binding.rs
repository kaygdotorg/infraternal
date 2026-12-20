//! Explicit authenticated-host enrollment and removal fences use the production schema [164,166,235], #173.
#![cfg(feature = "server")]
#![allow(clippy::unwrap_used)]

use infraternal_plugin_mesh::{
    api::{MeshApiError, MeshService},
    policy::model::PublicKey,
    store::Store,
};
use serde_json::{Value, json};
use sqlx::{SqlitePool, sqlite::SqlitePoolOptions};

const HOST: &str = "00000000-0000-4000-8000-000000000001";

/// A migrated database with the owner and one host, and a Mesh service over it.
async fn fixture() -> (SqlitePool, MeshService) {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::migrate!("../../infraternal-server/migrations")
        .run(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO users(id,owner,recovery_hash,username,display_name) VALUES('owner',1,'fixture','owner','Owner'),('viewer',0,'fixture','viewer','Viewer')").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'owner','rootful',0,1)").bind(uuid::Uuid::parse_str(HOST).unwrap().as_bytes().as_slice()).execute(&pool).await.unwrap();
    let service = MeshService::new(pool.clone());
    (pool, service)
}
async fn enroll(
    service: &MeshService,
    actor: &str,
    host: &str,
    key: u8,
) -> Result<Value, MeshApiError> {
    service
        .execute(
            actor,
            "mesh.node.enroll",
            &serde_json::to_vec(
                &json!({"name":format!("bound-host-{key}"),"public_key":PublicKey([key;32]),"host_id":host}),
            )
            .unwrap(),
            1_800_000_000,
        )
        .await
}

/// An explicit host binding keeps the node's identity, and only an authorized enrollment clears
/// a recorded removal.
#[tokio::test]
async fn explicit_binding_preserves_identity_and_clears_removal_only_on_enrollment() {
    let (pool, service) = fixture().await;
    let store = Store::new(pool.clone());
    crate::server_device::attach(&store, PublicKey([1; 32]), None, None)
        .await
        .unwrap();
    sqlx::query("INSERT INTO mesh_dataplane_removed(host) VALUES(?)")
        .bind(HOST)
        .execute(&pool)
        .await
        .unwrap();
    let node = enroll(&service, "owner", HOST, 2).await.unwrap()["node_id"]
        .as_u64()
        .unwrap();
    let bound: String = sqlx::query_scalar("SELECT dataplane_host FROM mesh_nodes WHERE id=?")
        .bind(i64::try_from(node).unwrap())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(bound, HOST);
    let tombstones: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mesh_dataplane_removed")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(tombstones, 0);
    let (attached, _) = store
        .attach(HOST, PublicKey([3; 32]), None, false)
        .await
        .unwrap();
    assert_eq!(attached.0, node);
    assert_eq!(
        enroll(&service, "owner", HOST, 4).await.unwrap_err(),
        MeshApiError::Conflict
    );
}

#[tokio::test]
async fn host_binding_requires_global_authority_and_existing_unrevoked_host() {
    let (pool, service) = fixture().await;
    assert_eq!(
        enroll(&service, "viewer", HOST, 2).await.unwrap_err(),
        MeshApiError::Denied
    );
    assert_eq!(
        enroll(&service, "owner", "00000000-0000-4000-8000-000000000002", 2)
            .await
            .unwrap_err(),
        MeshApiError::NotFound
    );
    sqlx::query("UPDATE remote_hosts SET revoked_at=2")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        enroll(&service, "owner", HOST, 2).await.unwrap_err(),
        MeshApiError::NotFound
    );
    let nodes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mesh_nodes")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(nodes, 0);
}

#[tokio::test]
async fn noncanonical_host_binding_is_refused() {
    let (_, service) = fixture().await;
    for host in ["server", "host", "00000000000040008000000000000001"] {
        assert_eq!(
            enroll(&service, "owner", host, 2).await.unwrap_err(),
            MeshApiError::InvalidInput
        );
    }
}

/// A refused enrolment keeps the host's removal record and the revision.
#[tokio::test]
async fn refused_enrollment_preserves_removal_and_revision() {
    let (pool, service) = fixture().await;
    sqlx::query("INSERT INTO mesh_dataplane_removed(host) VALUES(?)")
        .bind(HOST)
        .execute(&pool)
        .await
        .unwrap();
    // A row no host owns, left by an earlier release, holds the name the next enrolment wants.
    sqlx::query("INSERT INTO mesh_nodes(id,name,public_key) VALUES(7,'bound-host-2',?)")
        .bind([9_u8; 32].as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM mesh_state")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        enroll(&service, "owner", HOST, 2).await.unwrap_err(),
        MeshApiError::Conflict
    );
    let after: i64 = sqlx::query_scalar("SELECT revision FROM mesh_state")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(after, revision);
    let removed: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mesh_dataplane_removed WHERE host=?)")
            .bind(HOST)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(removed);
    let bindings: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM mesh_nodes WHERE dataplane_host IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(bindings, 0);
}

/// Enrolment without a host, or with a null host, is invalid input and writes nothing (#722).
#[tokio::test]
async fn a_key_without_a_host_is_refused() {
    let (pool, service) = fixture().await;
    for input in [
        json!({"name":"loose-key","public_key":PublicKey([9;32])}),
        json!({"name":"loose-key","public_key":PublicKey([9;32]),"host_id":null}),
    ] {
        assert_eq!(
            service
                .execute(
                    "owner",
                    "mesh.node.enroll",
                    &serde_json::to_vec(&input).unwrap(),
                    1_800_000_000,
                )
                .await
                .unwrap_err(),
            MeshApiError::InvalidInput
        );
    }
    let nodes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mesh_nodes")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(nodes, 0);
}

/// A row without a host, saved by an earlier release, is listed but never reaches a peer list,
/// even where the mesh allows everything by default.
#[tokio::test]
async fn a_row_without_a_host_never_becomes_a_peer() {
    let (pool, service) = fixture().await;
    let store = Store::new(pool.clone());
    let (server, _) = crate::server_device::attach(&store, PublicKey([1; 32]), None, None)
        .await
        .unwrap();
    let (machine, _) = store
        .attach(HOST, PublicKey([2; 32]), None, false)
        .await
        .unwrap();
    sqlx::query("INSERT INTO mesh_nodes(id,name,public_key) VALUES(40,'loose-key',?)")
        .bind([9_u8; 32].as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE mesh_dataplane SET default_policy='allow'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE mesh_state SET revision=revision+1")
        .execute(&pool)
        .await
        .unwrap();
    service.invalidate_dataplane().await;
    for member in [server, machine] {
        let config = service.dataplane().config(member).await.unwrap();
        assert!(
            config
                .peers
                .values()
                .all(|peer| peer.peer.key != PublicKey([9; 32])),
            "a key with no host reached node {}",
            member.0
        );
        assert_eq!(config.peers.len(), 1, "node {}", member.0);
    }
    let listed: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mesh_nodes WHERE id=40")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(listed, 1);
}
