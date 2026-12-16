//! Exercise owner authorization, preview revision and fresh-passkey checks on the production SQLite schema [28,216].
#![cfg(feature = "server")]
#![allow(clippy::unwrap_used)]
use infraternal_plugin_mesh::dataplane::DefaultPolicy;
use infraternal_plugin_mesh::{
    api::{MeshApiError, MeshService},
    policy::{model::PublicKey, rules::TrafficPolicy},
};
use serde_json::json;
/// Replacing the starter needs a current preview and a live administrator proof.
#[tokio::test]
async fn default_switch_requires_owner_freshness_and_the_preview_revision() {
    let (pool, service, store, now) = fixture().await;
    let read = |v| serde_json::to_vec(&v).unwrap();
    let initial = DefaultPolicy::Allow;
    let desired = DefaultPolicy::Deny;
    assert_eq!(
        service
            .execute("member", "mesh.default.get", b"{}", now)
            .await,
        Err(MeshApiError::Denied)
    );
    let preview = service
        .execute(
            "owner",
            "mesh.default.preview",
            &read(json!({"default_policy":desired})),
            now,
        )
        .await
        .unwrap();
    // Node-to-server initiation remains implicit; server-to-node initiation follows Access.
    add_owned_machine(&pool, 3).await;
    store
        .attach(
            "03030303030303030303030303030303",
            PublicKey([3; 32]),
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        service
            .execute(
                "owner",
                "mesh.default.set",
                &read(json!({"default_policy":desired,"expected_revision":preview["revision"]})),
                now
            )
            .await,
        Err(MeshApiError::Conflict)
    );
    let reviewed = service.with_review_session("fixture-authority".into());
    let preview = reviewed
        .execute(
            "owner",
            "mesh.default.preview",
            &read(json!({"default_policy":desired})),
            now,
        )
        .await
        .unwrap();
    assert_eq!(preview["total_pairs"], 6);
    let input = read(
        json!({"default_policy":desired,"expected_revision":preview["revision"],"review":preview["review"]}),
    );
    let window = infraternal_plugin_api::AdminWindow::default();
    let fresh = reviewed.with_fresh_authority("fixture-authority".into(), window.clone());
    assert_eq!(
        fresh
            .execute("owner", "mesh.default.set", &input, now)
            .await,
        Err(MeshApiError::FreshRequired)
    );
    assert_eq!(
        service
            .execute("owner", "mesh.default.get", b"{}", now)
            .await
            .unwrap()["default_policy"],
        json!(initial)
    );
    sqlx::query("UPDATE sessions SET fresh=?")
        .bind(now - 600)
        .execute(&pool)
        .await
        .unwrap();
    // The scoped service reads the live window when it spends the preview.
    window.publish_minutes(5);
    assert_eq!(
        fresh
            .execute("owner", "mesh.default.set", &input, now)
            .await,
        Err(MeshApiError::FreshRequired)
    );
    window.publish_minutes(20);
    // A fresh tap plus a valid revision cannot substitute for reviewing the
    // specific replacement the writer submits.
    let unreviewed =
        read(json!({"default_policy":initial,"expected_revision":preview["revision"]}));
    assert_eq!(
        fresh
            .execute("owner", "mesh.default.set", &unreviewed, now)
            .await,
        Err(MeshApiError::Conflict),
    );
    let mut updates = service.subscribe();
    let applied = fresh
        .execute("owner", "mesh.default.set", &input, now)
        .await
        .unwrap();
    assert_applied(
        &pool,
        &service,
        &fresh,
        &mut updates,
        &applied,
        desired,
        &input,
        now,
    )
    .await;

    // A later allocation from a new service handle must keep the stored choice.
    let reopened = MeshService::new(pool);
    reopened
        .dataplane()
        .attach("later", PublicKey([4; 32]), None, false)
        .await
        .unwrap();
    assert_eq!(
        reopened
            .execute("owner", "mesh.default.get", b"{}", now)
            .await
            .unwrap()["default_policy"],
        json!(desired)
    );
}

/// An owner's starter is independent of matching explicit rules and of other people.
#[tokio::test]
async fn own_machines_starter_is_the_same_in_config_and_preview() {
    let (pool, service, store, now) = fixture().await;
    let mine: i64 = sqlx::query_scalar("SELECT id FROM mesh_nodes WHERE dataplane_host LIKE '02%'")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'member','rootful',0,0)")
        .bind(vec![4u8;16]).execute(&pool).await.unwrap();
    let (other, _) = store
        .attach(
            "04040404040404040404040404040404",
            PublicKey([4; 32]),
            None,
            false,
        )
        .await
        .unwrap();
    let server: i64 = sqlx::query_scalar("SELECT id FROM mesh_nodes WHERE dataplane_host=?")
        .bind(crate::server_device::SERVER_DEVICE)
        .fetch_one(&pool)
        .await
        .unwrap();
    let server = infraternal_plugin_mesh::policy::model::NodeId(u64::try_from(server).unwrap());
    let mine = infraternal_plugin_mesh::policy::model::NodeId(u64::try_from(mine).unwrap());
    let config = store.config(server).await.unwrap();
    assert_eq!(config.peers[&mine].outbound, TrafficPolicy::All);
    assert_eq!(config.peers[&other].outbound, TrafficPolicy::None);

    let preview = service
        .execute(
            "owner",
            "mesh.default.preview",
            br#"{"default_policy":"Deny"}"#,
            now,
        )
        .await
        .unwrap();
    assert_eq!(preview["scope"], "own_machines");
    let rows = preview["pairs"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|row| row["from"] != other.0 && row["to"]["id"] != other.0)
    );
}

/// The rotation read shows the 7-day default interval and every mesh node.
#[tokio::test]
async fn rotation_read_exposes_the_seven_day_interval_and_each_mesh_node() {
    let (_pool, service, _store, now) = fixture().await;
    let status = service
        .execute("owner", "mesh.rotation.get", b"{}", now)
        .await
        .unwrap();

    assert_eq!(status["rotation_period_secs"], 7 * 24 * 60 * 60);
    assert_eq!(status["hosts"].as_array().unwrap().len(), 2);
    assert!(status["hosts"].as_array().unwrap().iter().all(|host| {
        let last = host["last_rotation"]
            .as_str()
            .and_then(|value| value.parse::<i64>().ok());
        let next = host["next_rotation"]
            .as_str()
            .and_then(|value| value.parse::<i64>().ok());
        last.zip(next)
            .is_some_and(|(last, next)| next - last == 7 * 24 * 60 * 60)
    }));
}

/// Changing the rotation interval needs the owner and a fresh passkey confirmation.
#[tokio::test]
async fn rotation_interval_change_requires_a_fresh_owner_confirmation() {
    let (pool, service, _store, now) = fixture().await;
    let fresh = service.with_fresh_authority(
        "fixture-authority".into(),
        infraternal_plugin_api::AdminWindow::default(),
    );
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM mesh_state WHERE singleton=1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let input = serde_json::to_vec(&json!({
        "rotation_period_secs": 14 * 24 * 60 * 60,
        "expected_revision": revision
    }))
    .unwrap();

    assert_eq!(
        fresh
            .execute("owner", "mesh.rotation.interval.set", &input, now)
            .await,
        Err(MeshApiError::FreshRequired)
    );
    assert_eq!(
        service
            .execute("member", "mesh.rotation.interval.set", &input, now)
            .await,
        Err(MeshApiError::Denied)
    );
    sqlx::query("UPDATE sessions SET fresh=?")
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();

    let applied = fresh
        .execute("owner", "mesh.rotation.interval.set", &input, now)
        .await
        .unwrap();
    assert_eq!(applied["rotation_period_secs"], 14 * 24 * 60 * 60);
    assert_eq!(applied["revision"], revision + 1);
    assert_eq!(
        fresh
            .execute("owner", "mesh.rotation.interval.set", &input, now)
            .await,
        Err(MeshApiError::Conflict)
    );
    let status = service
        .execute("owner", "mesh.rotation.get", b"{}", now)
        .await
        .unwrap();
    assert_eq!(status["rotation_period_secs"], 14 * 24 * 60 * 60);
    assert_eq!(status["revision"], revision + 1);
    let audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mesh_audit WHERE action='mesh.rotation.interval.set'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit, 1);
}

/// Open the production schema with an own-machines starter and an owner whose admin window has closed.
async fn fixture() -> (
    sqlx::SqlitePool,
    MeshService,
    infraternal_plugin_mesh::store::Store,
    i64,
) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::migrate!("../../infraternal-server/migrations")
        .run(&pool)
        .await
        .unwrap();
    for (id, owner) in [("owner", 1), ("member", 0)] {
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES(?,?,?,'fixture',?,?)").bind(id).bind(id).bind(owner).bind(id).bind(id).execute(&pool).await.unwrap();
    }
    let now = 1_800_000_000_i64;
    sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES('fixture-authority','owner','fixture',?,?,1)").bind(now+1000).bind(now-3601).execute(&pool).await.unwrap();
    let service = MeshService::new(pool.clone());
    let store = service.dataplane();
    crate::server_device::attach(&store, PublicKey([1; 32]), None, None)
        .await
        .unwrap();
    add_owned_machine(&pool, 2).await;
    store
        .attach(
            "02020202020202020202020202020202",
            PublicKey([2; 32]),
            None,
            false,
        )
        .await
        .unwrap();
    (pool, service, store, now)
}

/// The starter uses enrolled ownership, not display names.
async fn add_owned_machine(pool: &sqlx::SqlitePool, id: u8) {
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'owner','rootful',0,0)")
        .bind(vec![id;16]).execute(pool).await.unwrap();
}

// Check the committed policy, notification, audit and replay fence together.
async fn assert_applied(
    pool: &sqlx::SqlitePool,
    service: &MeshService,
    fresh: &MeshService,
    updates: &mut tokio::sync::broadcast::Receiver<infraternal_plugin_mesh::api::MeshChange>,
    applied: &serde_json::Value,
    desired: DefaultPolicy,
    input: &[u8],
    now: i64,
) {
    assert_eq!(applied["default_policy"], json!(desired));
    assert_eq!(
        updates.try_recv().unwrap().revision,
        applied["revision"].as_i64().unwrap()
    );
    assert_eq!(
        service
            .execute("owner", "mesh.default.get", b"{}", now)
            .await
            .unwrap()["default_policy"],
        json!(desired)
    );
    assert_eq!(
        fresh.execute("owner", "mesh.default.set", input, now).await,
        Err(MeshApiError::Conflict)
    );
    let audit: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mesh_audit WHERE action='mesh.default.set'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(audit, 1);
}
