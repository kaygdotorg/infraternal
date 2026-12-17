//! A large tag-rule review discloses the pair total while serving bounded pages.
#![cfg(feature = "server")]
#![allow(clippy::unwrap_used)]

use infraternal_plugin_mesh::{api::MeshService, policy::model::NodeId};
use serde_json::json;
use std::time::Instant;

/// Use synthetic identities and closed starter access, with node 1 the server's own device. No
/// fixture starts nodes.
async fn fixture(builders: usize, caches: usize) -> sqlx::SqlitePool {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::migrate!("../../infraternal-server/migrations")
        .run(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(
        "INSERT INTO users(id,owner,recovery_hash,username) VALUES('owner',1,'fixture','owner');
         INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked)
             VALUES('fixture','owner','test',unixepoch()+1000,unixepoch(),1);
         UPDATE mesh_dataplane SET default_policy='deny';
         INSERT INTO mesh_tags(name,created_at) VALUES('builders',0),('caches',0);",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<?)
         INSERT INTO mesh_nodes(id,name,public_key,dataplane_host)
         SELECT i,printf('host-%02d',i),CAST(printf('%032d',i) AS BLOB),
             CASE WHEN i=1 THEN ? ELSE printf('fixture-%02d',i) END FROM n",
    )
    .bind(i64::try_from(1 + builders + caches).unwrap())
    .bind(crate::server_device::SERVER_DEVICE)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO mesh_tag_members(tag_name,node_id)
        SELECT CASE WHEN id<=? THEN 'builders' ELSE 'caches' END,id FROM mesh_nodes WHERE id>1",
    )
    .bind(i64::try_from(1 + builders).unwrap())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        r#"INSERT INTO mesh_grants(name,from_kind,from_value,to_kind,to_value,both_ways,ports_json)
        VALUES('build-cache','tag','builders','tag','caches',0,'"All"')"#,
    )
    .execute(&pool)
    .await
    .unwrap();
    // Node 1 is the server's own device: the host the server agent mark names (#1116). Without
    // it the mesh waits and a removal preview is dormant, with no pairs.
    crate::server_device::mark_device(&pool, crate::server_device::SERVER_DEVICE)
        .await
        .unwrap();
    pool
}

/// The first page can confirm all 1,000 pairs without reading the other pages.
#[tokio::test]
async fn one_thousand_pairs_are_counted_before_reviewing_the_first_page() {
    let pool = fixture(40, 25).await;
    let service = MeshService::new(pool.clone()).with_review_session("fixture".into());
    let input = br#"{"change":{"operation":"remove","name":"build-cache"}}"#;
    let cold = Instant::now();
    let page = service
        .execute("owner", "mesh.rule.preview", input, 0)
        .await
        .unwrap();
    let cold = cold.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(page["total_pairs"], 1000);
    assert_eq!(page["pairs"].as_array().unwrap().len(), 8);
    assert!(page["continuation"].is_string());
    assert!(page["review"].is_string());
    service.dataplane().config(NodeId(1)).await.unwrap();
    let mut elapsed = Vec::new();
    for _ in 0..30 {
        let start = Instant::now();
        let page = service
            .execute("owner", "mesh.rule.preview", input, 0)
            .await
            .unwrap();
        elapsed.push(start.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(page["total_pairs"], 1000);
    }
    elapsed.sort_by(f64::total_cmp);
    println!(
        "1,000-pair Rust first page: cold={cold:.3} ms, warm p50={:.3} ms, p95={:.3} ms, max={:.3} ms (30 calls)",
        elapsed[15], elapsed[28], elapsed[29]
    );
    // The first config persists the mesh settings and advances the mesh revision.
    let page = service
        .execute("owner", "mesh.rule.preview", input, 0)
        .await
        .unwrap();
    let next = json!({"change":{"operation":"remove","name":"build-cache"},
        "cursor":page["next_cursor"], "continuation":page["continuation"]});
    let reply = service
        .execute(
            "owner",
            "mesh.rule.preview",
            &serde_json::to_vec(&next).unwrap(),
            0,
        )
        .await
        .unwrap();
    assert_eq!(reply["total_pairs"], 1000);
    assert_eq!(reply["pairs"].as_array().unwrap().len(), 32);
    assert!(reply["review"].is_null());
    // The first response may be lost after the server has advanced the cursor.
    assert_eq!(
        service
            .execute(
                "owner",
                "mesh.rule.preview",
                &serde_json::to_vec(&next).unwrap(),
                0
            )
            .await
            .unwrap(),
        reply
    );
    // A write outside Mesh's revision helpers must still invalidate the receipt.
    sqlx::query(
        "INSERT INTO mesh_grants(name,from_kind,from_value,to_kind,to_value,both_ways,ports_json)
        VALUES('other','node','41','tag','caches',0,'\"All\"')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let deletion = json!({"name":"build-cache","review":page["review"]});
    let input = serde_json::to_vec(&deletion).unwrap();
    assert_eq!(
        service
            .execute("owner", "mesh.grant.delete", &input, 0)
            .await,
        Err(infraternal_plugin_mesh::api::MeshApiError::Conflict)
    );
    sqlx::raw_sql(r#"UPDATE mesh_dataplane SET default_policy='deny';
        UPDATE mesh_grants SET ports_json='{"Ports":[{"protocol":"Tcp","number":443}]}' WHERE name='build-cache';
        UPDATE mesh_grants SET from_value='2',ports_json='{"Ports":[{"protocol":"Tcp","number":443}]}' WHERE name='other';
        "#)
        .execute(&pool)
        .await
        .unwrap();
    let fresh = service
        .execute(
            "owner",
            "mesh.rule.preview",
            br#"{"change":{"operation":"remove","name":"build-cache"}}"#,
            0,
        )
        .await
        .unwrap();
    assert_eq!(
        fresh["pairs"][0]["from"]["id"], "3",
        "skip unchanged leading pairs"
    );
    assert_eq!(fresh["pairs"][0]["after"], "None");
    let input =
        serde_json::to_vec(&json!({"name":"build-cache","review":fresh["review"]})).unwrap();
    service
        .execute("owner", "mesh.grant.delete", &input, 0)
        .await
        .unwrap();
}

/// Sample Linux high-water RSS to include all allocations made during preview.
fn rss_peak_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("VmHWM:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|value| value.parse().ok())
        })
        .unwrap_or_default()
}

/// The whole 500×500 rule fits one effective direction class.
#[tokio::test]
async fn five_hundred_by_five_hundred_review_has_bounded_first_page_and_writer() {
    let pool = fixture(500, 500).await;
    let service = MeshService::new(pool).with_review_session("fixture".into());
    let input = br#"{"change":{"operation":"remove","name":"build-cache"}}"#;
    let base_rss = rss_peak_kib();
    let start = Instant::now();
    let review = service
        .execute("owner", "mesh.rule.preview", input, 0)
        .await
        .unwrap();
    let preview_ms = start.elapsed().as_secs_f64() * 1000.0;
    let after_preview = rss_peak_kib();
    assert_eq!(review["total_pairs"], 1000);
    assert_eq!(review["more_pairs"], true);
    assert_eq!(review["pairs"].as_array().unwrap().len(), 8);
    let input =
        serde_json::to_vec(&json!({"name":"build-cache","review":review["review"]})).unwrap();
    let start = Instant::now();
    service
        .execute("owner", "mesh.grant.delete", &input, 0)
        .await
        .unwrap();
    let delete_ms = start.elapsed().as_secs_f64() * 1000.0;
    println!(
        "500x500: first_page_ms={preview_ms:.3} delete_ms={delete_ms:.3} rss_before_kib={base_rss} rss_after_page_kib={after_preview} rss_after_delete_kib={}",
        rss_peak_kib()
    );
}

/// A large unrelated catalog can never stop a one-pair removal.
#[tokio::test]
async fn unrelated_catalog_never_caps_a_removal() {
    let pool = fixture(2, 2).await;
    sqlx::raw_sql(
        r#"UPDATE mesh_grants SET from_kind='node',from_value='2',to_kind='node',to_value='4';
           WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<8200)
           INSERT INTO mesh_grants(name,from_kind,from_value,to_kind,to_value,both_ways,ports_json)
           SELECT printf('unrelated-%05d',i),'node','3','node','5',0,'"All"' FROM n;"#,
    )
    .execute(&pool)
    .await
    .unwrap();
    let service = MeshService::new(pool).with_review_session("fixture".into());
    let review = service
        .execute(
            "owner",
            "mesh.rule.preview",
            br#"{"change":{"operation":"remove","name":"build-cache"}}"#,
            0,
        )
        .await
        .unwrap();
    assert_eq!(review["total_pairs"], 1);
    let input =
        serde_json::to_vec(&json!({"name":"build-cache","review":review["review"]})).unwrap();
    service
        .execute("owner", "mesh.grant.delete", &input, 0)
        .await
        .unwrap();
}

/// Creating a broad rule explains how its review will be displayed.
#[tokio::test]
async fn creating_a_large_rule_explains_the_display_limit() {
    let pool = fixture(40, 26).await;
    sqlx::query("DELETE FROM mesh_grants")
        .execute(&pool)
        .await
        .unwrap();
    let service = MeshService::new(pool).with_review_session("fixture".into());
    let reply = service.execute("owner","mesh.grant.create",
        br#"{"name":"broad","from":{"Tag":"builders"},"to":{"Tag":"caches"},"both_ways":false}"#,0)
        .await.unwrap();
    assert!(
        reply["review_summary"]
            .as_str()
            .unwrap()
            .contains("more than 1,000")
    );
    let change = json!({"operation":"remove","name":"broad"});
    let mut page = service
        .execute(
            "owner",
            "mesh.rule.preview",
            &serde_json::to_vec(&json!({"change": change})).unwrap(),
            0,
        )
        .await
        .unwrap();
    assert_eq!(page["more_pairs"], true);
    let mut displayed = page["pairs"].as_array().unwrap().len();
    while !page["next_cursor"].is_null() {
        let next = json!({"change": change, "cursor": page["next_cursor"],
                          "continuation": page["continuation"]});
        page = service
            .execute(
                "owner",
                "mesh.rule.preview",
                &serde_json::to_vec(&next).unwrap(),
                0,
            )
            .await
            .unwrap();
        displayed += page["pairs"].as_array().unwrap().len();
        assert!(displayed <= 1_000);
    }
}
