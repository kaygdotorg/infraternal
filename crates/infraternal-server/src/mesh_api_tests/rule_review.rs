//! D424 actions exercise the real database, rule scopes and checker snapshot.
use super::*;

/// Mark a fixture host as the server's own device (the server agent mark, #901) and register its
/// node as the mesh's server node without starting a tunnel (#1116).
async fn bind_server(fixture: &Fixture) {
    let host = mark_server_device(fixture).await;
    sqlx::query(
        "INSERT INTO mesh_nodes(id,name,public_key,dataplane_host) VALUES(4096,'server',?,?)",
    )
    .bind(vec![255u8; 32])
    .bind(host)
    .execute(&fixture.pool)
    .await
    .unwrap();
}

/// Add the owner's fixture host for key byte 255 and give it the server agent mark; returns its id.
async fn mark_server_device(fixture: &Fixture) -> String {
    let host = host_for(&fixture.pool, 255).await;
    sqlx::query("UPDATE server_settings SET server_agent_host_id=? WHERE id=1")
        .bind(Uuid::parse_str(&host).unwrap().as_bytes().as_slice())
        .execute(&fixture.pool)
        .await
        .unwrap();
    host
}

/// #1116: a login rule for "the server" reaches only the server's own terminal, before and after a
/// device carries the server agent mark; the preview names that device, or says the server is
/// waiting for its own device.
#[tokio::test]
async fn rule_review_login_rule_for_the_server_names_but_never_reaches_the_servers_device() {
    let fixture = Fixture::new().await;
    let service = &fixture.service;
    let other = host_for(&fixture.pool, 7).await;
    let change = json!({"change":{"operation":"login_add","rule":{
        "subject":MEMBER,"account_kind":"named","account":"deploy","host":"server"}}});
    let hosts = |impact: &serde_json::Value| -> Vec<String> {
        impact["pairs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|pair| pair["host"]["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let waiting = call(service, OWNER, "mesh.rule.preview", change.clone(), NOW)
        .await
        .unwrap();
    assert_eq!(hosts(&waiting), ["server"]);
    assert_eq!(waiting["server_device"]["state"], "waiting");
    assert_eq!(
        waiting["server_device"]["message"],
        "Waiting for the server's own device."
    );
    let own = mark_server_device(&fixture).await;
    let added = call(service, OWNER, "mesh.rule.preview", change, NOW)
        .await
        .unwrap();
    assert_eq!(hosts(&added), ["server"]);
    assert!(!hosts(&added).contains(&other));
    assert_eq!(added["server_device"], json!({"state":"added","id":own}));
    for pair in added["pairs"].as_array().unwrap() {
        assert_eq!(pair["before"]["accounts"], json!([]), "{pair}");
        assert_eq!(pair["after"]["accounts"], json!(["deploy"]), "{pair}");
    }
    fixture.cleanup().await;
}

/// Examples 27, 30, 31 and 33 under D425. Adding an explicit port rule
/// preserves the open starter. Replacing the starter reveals the port limit.
#[tokio::test]
async fn rule_review_network_default_overlap_rename_and_idle_database() {
    let fixture = Fixture::new().await;
    bind_server(&fixture).await;
    let service = &fixture.service;
    let from = enroll(service, &fixture.pool, "runner", 7).await;
    let to = enroll(service, &fixture.pool, "cache", 8).await;
    sqlx::query(
        "UPDATE mesh_dataplane SET default_policy='allow',allocation_json=NULL WHERE singleton=1",
    )
    .execute(&fixture.pool)
    .await
    .unwrap();
    let web = json!({"Ports":[{"protocol":"Tcp","number":443}]});
    let rule = json!({"name":"ci-cache","from":{"Node":from},"to":{"Node":to},"both_ways":false,"ports":web});
    let review = call(
        service,
        OWNER,
        "mesh.rule.preview",
        json!({"change":{"operation":"add","rule":rule}}),
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(review["pairs"][0]["before"], "All");
    assert_eq!(review["pairs"][0]["after"], "All");
    let starter = call(
        service,
        OWNER,
        "mesh.rule.explain",
        json!({"kind":"starter"}),
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(starter["rule"]["open"], true);
    assert_eq!(review["pairs"][0]["source_online"], false);
    assert_eq!(review["live_connections"], "unavailable");
    let unchanged: bool =
        sqlx::query_scalar("SELECT allocation_json IS NULL FROM mesh_dataplane WHERE singleton=1")
            .fetch_one(&fixture.pool)
            .await
            .unwrap();
    assert!(unchanged);
    call(service, OWNER, "mesh.grant.create", rule.clone(), NOW)
        .await
        .unwrap();
    let preview = call(
        service,
        OWNER,
        "mesh.rule.preview",
        json!({"change":{"operation":"replace_starter","default_policy":"Deny"}}),
        NOW,
    )
    .await
    .unwrap();
    let narrowed = preview["pairs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["from"] == from && row["to"]["id"] == to)
        .unwrap();
    assert_eq!(narrowed["before"], "All");
    assert_eq!(narrowed["after"], web);
    call(
        service,
        OWNER,
        "mesh.default.set",
        json!({
            "default_policy":"Deny","expected_revision":preview["revision"]
        }),
        NOW,
    )
    .await
    .unwrap();
    let mut duplicate = rule;
    duplicate["name"] = json!("alternate");
    let review = call(
        service,
        OWNER,
        "mesh.rule.preview",
        json!({"change":{"operation":"add","rule":duplicate}}),
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(review["pairs"][0]["before"], review["pairs"][0]["after"]);
    assert_eq!(review["pairs"][0]["other_rules"], json!(["ci-cache"]));
    assert_eq!(
        review["existing_rule"],
        json!({"kind":"network","name":"ci-cache"})
    );
    assert_eq!(
        call(service, OWNER, "mesh.grant.create", duplicate.clone(), NOW).await,
        Err(MeshApiError::Conflict)
    );
    duplicate["ports"] =
        json!({"Ports":[{"protocol":"Tcp","number":443},{"protocol":"Udp","number":443}]});
    call(service, OWNER, "mesh.grant.create", duplicate, NOW)
        .await
        .unwrap();
    let remove = json!({"change":{"operation":"remove","name":"ci-cache"}});
    let review = call(service, OWNER, "mesh.rule.preview", remove.clone(), NOW)
        .await
        .unwrap();
    assert_eq!(review["pairs"][0]["before"], review["pairs"][0]["after"]);
    call(
        service,
        OWNER,
        "mesh.grant.delete",
        json!({"name":"alternate"}),
        NOW,
    )
    .await
    .unwrap();
    let review = call(service, OWNER, "mesh.rule.preview", remove, NOW)
        .await
        .unwrap();
    assert_eq!(review["pairs"][0]["after"], "None");
    call(
        service,
        OWNER,
        "mesh.node.rename",
        json!({"node_id":to,"name":"cache-east"}),
        NOW,
    )
    .await
    .unwrap();
    let saved = call(
        service,
        OWNER,
        "mesh.rule.explain",
        json!({"kind":"network","name":"ci-cache"}),
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(
        saved["points"][0]["text"],
        "runner can reach cache-east on TCP 443."
    );
    assert_eq!(saved["points"][0]["entities"][1]["id"], to.to_string());
    fixture.cleanup().await;
}

/// A scoped manager sees a fixed pair through its tag, but cannot see the
/// wider tag that contributes another covering rule. That rule has no name
/// or count in the result (example 32).
#[tokio::test]
async fn rule_review_filters_hidden_cover_and_denies_hidden_note_edits() {
    let fixture = Fixture::new().await;
    bind_server(&fixture).await;
    let service = &fixture.service;
    let from = enroll(service, &fixture.pool, "runner", 7).await;
    let to = enroll(service, &fixture.pool, "cache", 8).await;
    for tag in ["team", "hidden"] {
        call(service, OWNER, "mesh.tag.create", json!({"name":tag}), NOW)
            .await
            .unwrap();
    }
    for node in [from, to] {
        call(
            service,
            OWNER,
            "mesh.tag.member.add",
            json!({"tag":"team","node_id":node}),
            NOW,
        )
        .await
        .unwrap();
    }
    call(
        service,
        OWNER,
        "mesh.tag.member.add",
        json!({"tag":"hidden","node_id":from}),
        NOW,
    )
    .await
    .unwrap();
    call(
        service,
        OWNER,
        "mesh.role.define",
        json!({"name":"team-rule","actions":["mesh.manage_grants"],"scopes":["team"]}),
        NOW,
    )
    .await
    .unwrap();
    call(
        service,
        OWNER,
        "mesh.role.assign",
        json!({"role":"team-rule","user_id":MEMBER}),
        NOW,
    )
    .await
    .unwrap();
    call(service, OWNER, "mesh.grant.create", json!({"name":"hidden-cover","from":{"Tag":"hidden"},"to":{"Tag":"team"},"both_ways":false}), NOW).await.unwrap();
    let selector = json!({"kind":"network","name":"hidden-cover"});
    assert_eq!(
        call(service, MEMBER, "mesh.rule.explain", selector.clone(), NOW).await,
        Err(MeshApiError::NotFound)
    );
    assert_eq!(
        call(
            service,
            MEMBER,
            "mesh.rule.note.edit",
            json!({"rule":selector,"markdown":"attempt","expected_version":0,"edit_stamp":0}),
            NOW
        )
        .await,
        Err(MeshApiError::NotFound)
    );
    let review = call(service, MEMBER, "mesh.rule.preview", json!({"change":{"operation":"add","rule":{"name":"team-draft","from":{"Tag":"team"},"to":{"Tag":"team"},"both_ways":false}}}), NOW).await.unwrap();
    let from_id = from.to_string();
    let covered = review["pairs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|pair| pair["from"]["id"].as_str() == Some(from_id.as_str()))
        .unwrap();
    assert_eq!(covered["hidden_rule_details"], true);
    assert_eq!(covered["other_rules"], json!([]));
    assert!(!review.to_string().contains("hidden-cover"));
    fixture.cleanup().await;
}

/// D427 compares the saved selectors, exact port set and direction. A
/// reversed two-way arrow is identical. A reversed one-way rule adds reach.
#[tokio::test]
async fn rule_review_exact_duplicate_checks_direction_before_committing() {
    let fixture = Fixture::new().await;
    bind_server(&fixture).await;
    let service = &fixture.service;
    let first = enroll(service, &fixture.pool, "first", 7).await;
    let second = enroll(service, &fixture.pool, "second", 8).await;
    let first_rule =
        json!({"name":"two-way","from":{"Node":first},"to":{"Node":second},"both_ways":true});
    call(service, OWNER, "mesh.grant.create", first_rule, NOW)
        .await
        .unwrap();
    let reversed =
        json!({"name":"reversed","from":{"Node":second},"to":{"Node":first},"both_ways":true});
    assert_eq!(
        call(service, OWNER, "mesh.grant.create", reversed, NOW).await,
        Err(MeshApiError::Conflict)
    );
    let one_way =
        json!({"name":"one-way","from":{"Node":first},"to":{"Node":second},"both_ways":false});
    let reverse_one_way = json!({"name":"reverse-one-way","from":{"Node":second},"to":{"Node":first},"both_ways":false});
    call(service, OWNER, "mesh.grant.create", one_way, NOW)
        .await
        .unwrap();
    call(service, OWNER, "mesh.grant.create", reverse_one_way, NOW)
        .await
        .unwrap();
    fixture.cleanup().await;
}

/// An editor sees the last version, author and time. Stale drafts, large
/// notes and unauthorized login reads fail with no write.
#[tokio::test]
async fn rule_review_login_note_persists_and_rejects_stale_draft() {
    let fixture = Fixture::new().await;
    let service = &fixture.service;
    let id: i64 = sqlx::query_scalar("INSERT INTO login_rules(subject,account_kind,account,created_at) VALUES (?,'named','deploy',0) RETURNING id")
        .bind(MEMBER).fetch_one(&fixture.pool).await.unwrap();
    let rule = json!({"kind":"login","id":id});
    assert_eq!(
        call(service, MEMBER, "mesh.rule.explain", rule.clone(), NOW).await,
        Err(MeshApiError::Denied)
    );
    let details = call(service, OWNER, "mesh.rule.explain", rule.clone(), NOW)
        .await
        .unwrap();
    let stamp = details["edit_stamp"].clone();
    let request =
        json!({"rule":rule,"markdown":"Ship **today**.","expected_version":0,"edit_stamp":stamp});
    let saved = call(service, OWNER, "mesh.rule.note.edit", request.clone(), NOW)
        .await
        .unwrap();
    assert_eq!(saved["note"]["author_id"], OWNER);
    assert_eq!(saved["note"]["edited_at"], NOW);
    assert_eq!(
        call(
            service,
            OWNER,
            "mesh.rule.note.edit",
            request.clone(),
            NOW + 1
        )
        .await,
        Err(MeshApiError::Conflict)
    );
    let details = call(service, OWNER, "mesh.rule.explain", rule.clone(), NOW)
        .await
        .unwrap();
    assert_eq!(details["note"]["markdown"], "Ship **today**.");
    let mut long = request;
    long["markdown"] = json!("é".repeat(2049));
    assert_eq!(
        call(service, OWNER, "mesh.rule.note.edit", long, NOW).await,
        Err(MeshApiError::InvalidInput)
    );
    let audit: String =
        sqlx::query_scalar("SELECT detail_json FROM mesh_audit WHERE action='mesh.rule.note.edit'")
            .fetch_one(&fixture.pool)
            .await
            .unwrap();
    assert!(!audit.contains("Ship"));
    let impact = call(
        service,
        OWNER,
        "mesh.rule.preview",
        json!({"change":{"operation":"login_remove","id":id}}),
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(impact["pairs"][0]["before"]["accounts"], json!(["deploy"]));
    assert_eq!(impact["pairs"][0]["after"]["accounts"], json!([]));
    sqlx::query("DELETE FROM login_rules WHERE id=?")
        .bind(id)
        .execute(&fixture.pool)
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM access_rule_notes")
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
    fixture.cleanup().await;
}

/// Community does not accept custom-role explanation, preview or note inputs.
#[tokio::test]
async fn rule_review_rejects_custom_role_paths() {
    let fixture = Fixture::new().await;
    for (action, input) in [
        (
            "mesh.rule.explain",
            json!({"kind":"role","user_id":MEMBER,"role":"machine-admin"}),
        ),
        (
            "mesh.rule.preview",
            json!({"change":{"operation":"role_assign","assignment":{"user_id":MEMBER,"role":"machine-admin"}}}),
        ),
        (
            "mesh.rule.note.edit",
            json!({"rule":{"kind":"role","user_id":MEMBER,"role":"machine-admin"},"markdown":"fixture","expected_version":0,"edit_stamp":0}),
        ),
    ] {
        assert_eq!(
            call(&fixture.service, OWNER, action, input, NOW).await,
            Err(MeshApiError::InvalidInput)
        );
    }
    fixture.cleanup().await;
}

/// Measure database-backed read and bounded review cost against 10,000 stored
/// arrows and 1,000 machines. The proposal matches 999 directed pairs.
#[tokio::test]
#[ignore = "explicit 10k-rule by 1k-machine benchmark"]
async fn rule_review_scale() {
    let fixture = Fixture::new().await;
    // Node 1 is the server's own device, the host the server agent mark names (#1116).
    let server = mark_server_device(&fixture).await;
    let mut tx = fixture.pool.begin().await.unwrap();
    sqlx::query("INSERT INTO mesh_tags(name,created_at) VALUES('workers',0)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<1000)
        INSERT INTO mesh_nodes(id,name,public_key,dataplane_host)
        SELECT i,printf('worker-%04d',i),CAST(printf('%032d',i) AS BLOB),CASE WHEN i=1 THEN ? ELSE printf('fixture-%04d',i) END FROM n")
        .bind(&server)
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO mesh_tag_members(tag_name,node_id) SELECT 'workers',id FROM mesh_nodes WHERE id>1")
        .execute(&mut *tx).await.unwrap();
    sqlx::query("WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<9999)
        INSERT INTO mesh_grants(name,from_kind,from_value,to_kind,to_value,both_ways,ports_json)
        SELECT printf('rule-%05d',i),'node',CAST(i%999+2 AS TEXT),'node',CAST((i+37)%999+2 AS TEXT),0,'\"All\"' FROM n")
        .execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let proposal = json!({"change":{"operation":"add","rule":{"name":"workers-web","from":{"Tag":"workers"},"to":{"Node":1},"both_ways":false,"ports":{"Ports":[{"protocol":"Tcp","number":443}]}}}});
    // Measure a cold call first. The normal node configuration call then
    // publishes the shared evaluator used in a running mesh.
    let start = Instant::now();
    call(
        &fixture.service,
        OWNER,
        "mesh.rule.preview",
        proposal.clone(),
        NOW,
    )
    .await
    .unwrap();
    let cold_ms = start.elapsed().as_secs_f64() * 1000.0;
    fixture
        .service
        .dataplane()
        .config(infraternal_mesh::model::NodeId(1))
        .await
        .unwrap();
    let mut details = Vec::new();
    let mut preview = Vec::new();
    for _ in 0..30 {
        let start = Instant::now();
        let result = call(
            &fixture.service,
            OWNER,
            "mesh.rule.explain",
            json!({"kind":"network","name":"rule-09999"}),
            NOW,
        )
        .await
        .unwrap();
        let points = result["points"].as_array().unwrap();
        assert_ne!(points.as_slice(), &[] as &[Value]);
        details.push(start.elapsed().as_secs_f64() * 1000.0);
        let start = Instant::now();
        let result = call(
            &fixture.service,
            OWNER,
            "mesh.rule.preview",
            proposal.clone(),
            NOW,
        )
        .await
        .unwrap();
        assert_eq!(result["pairs"].as_array().unwrap().len(), 32);
        assert!(result.get("next_cursor").is_some());
        preview.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    details.sort_by(f64::total_cmp);
    preview.sort_by(f64::total_cmp);
    println!(
        "10k rules 1k machines, cold 32-pair preview={cold_ms:.3} ms. 30 warm samples, details p50={:.3} ms max={:.3} ms; 32-pair preview p50={:.3} ms max={:.3} ms",
        details[15], details[29], preview[15], preview[29]
    );
    fixture.cleanup().await;
}

/// Add a live browser session using the same stored authority as the socket.
async fn session(fixture: &Fixture, user: &str, hash: &str) {
    sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES(?,?,'fixture',unixepoch()+1000,unixepoch(),1)")
        .bind(hash).bind(user).execute(&fixture.pool).await.unwrap();
}

/// No receipt can be substituted for a dropped reply or reused across
/// browser sessions. Changes to another rule invalidate the old impact.
#[tokio::test]
async fn rule_review_removal_binds_reply_session_and_current_policy() {
    let fixture = Fixture::new().await;
    bind_server(&fixture).await;
    session(&fixture, OWNER, "session-one").await;
    session(&fixture, OWNER, "session-two").await;
    let service = &fixture.service;
    let first = enroll(service, &fixture.pool, "first", 7).await;
    let second = enroll(service, &fixture.pool, "second", 8).await;
    call(
        service,
        OWNER,
        "mesh.grant.create",
        json!({"name":"remove","from":{"Node":first},"to":{"Node":second},"both_ways":false}),
        NOW,
    )
    .await
    .unwrap();
    let a = service.with_review_session("session-one".into());
    let b = service.with_review_session("session-two".into());
    let input = json!({"change":{"operation":"remove","name":"remove"}});
    let reply = call(&a, OWNER, "mesh.rule.preview", input.clone(), NOW)
        .await
        .unwrap();
    assert!(reply["review"].is_string());
    assert_eq!(
        call(
            &a,
            OWNER,
            "mesh.grant.delete",
            json!({"name":"remove"}),
            NOW
        )
        .await,
        Err(MeshApiError::Conflict)
    );
    let confirm = json!({"name":"remove","review":reply["review"]});
    assert_eq!(
        call(&b, OWNER, "mesh.grant.delete", confirm.clone(), NOW).await,
        Err(MeshApiError::Conflict)
    );
    call(
        service,
        OWNER,
        "mesh.grant.create",
        json!({"name":"cover","from":{"Node":first},"to":{"Node":second},"both_ways":true}),
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(
        call(&a, OWNER, "mesh.grant.delete", confirm, NOW).await,
        Err(MeshApiError::Conflict)
    );
    let refresh = call(&a, OWNER, "mesh.rule.preview", input, NOW)
        .await
        .unwrap();
    call(
        &a,
        OWNER,
        "mesh.grant.delete",
        json!({"name":"remove","review":refresh["review"]}),
        NOW,
    )
    .await
    .unwrap();
    fixture.cleanup().await;
}

/// A dormant arrow has an empty impact, which still needs a reviewed deletion.
#[tokio::test]
async fn rule_review_dormant_network_rule_can_be_deleted_with_receipt() {
    let fixture = Fixture::new().await;
    bind_server(&fixture).await;
    session(&fixture, OWNER, "session-dormant").await;
    let service = fixture
        .service
        .with_review_session("session-dormant".into());
    let from = enroll(&service, &fixture.pool, "first", 7).await;
    let to = enroll(&service, &fixture.pool, "second", 8).await;
    call(
        &service,
        OWNER,
        "mesh.grant.create",
        json!({"name":"dormant","from":{"Node":from},"to":{"Node":to},"both_ways":false}),
        NOW,
    )
    .await
    .unwrap();
    sqlx::query("DELETE FROM mesh_nodes WHERE id=?")
        .bind(i64::try_from(to).unwrap())
        .execute(&fixture.pool)
        .await
        .unwrap();
    let reply = call(
        &service,
        OWNER,
        "mesh.rule.preview",
        json!({"change":{"operation":"remove","name":"dormant"}}),
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(reply["pairs"], json!([]));
    assert!(reply["review"].is_string());
    call(
        &service,
        OWNER,
        "mesh.grant.delete",
        json!({"name":"dormant","review":reply["review"]}),
        NOW,
    )
    .await
    .unwrap();
    fixture.cleanup().await;
}

/// A login-rule editor can save a note. Sign-out while the write waits
/// withdraws its authority before SQLite can commit.
#[tokio::test]
async fn rule_review_admin_note_requires_the_live_session_inside_the_writer() {
    let fixture = Fixture::new().await;
    sqlx::query("UPDATE users SET admin=1 WHERE id=?")
        .bind(MEMBER)
        .execute(&fixture.pool)
        .await
        .unwrap();
    session(&fixture, MEMBER, "login-editor").await;
    let service = fixture.service.with_review_session("login-editor".into());
    let id: i64 = sqlx::query_scalar("SELECT id FROM login_rules ORDER BY id LIMIT 1")
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
    let rule = json!({"kind":"login","id":id});
    let detail = call(&service, MEMBER, "mesh.rule.explain", rule.clone(), NOW)
        .await
        .unwrap();
    let input = json!({"rule":rule,"markdown":"Operations note","edit_stamp":detail["edit_stamp"],"expected_version":0});
    let mut revoke = infraternal_plugin_api::storage::begin_immediate(&fixture.pool)
        .await
        .unwrap();
    let work = {
        let service = service.clone();
        let input = input.clone();
        tokio::spawn(async move { call(&service, MEMBER, "mesh.rule.note.edit", input, NOW).await })
    };
    sqlx::query("DELETE FROM sessions WHERE token_hash='login-editor'")
        .execute(&mut *revoke)
        .await
        .unwrap();
    revoke.commit().await.unwrap();
    assert_eq!(work.await.unwrap(), Err(MeshApiError::Denied));
    session(&fixture, MEMBER, "login-editor").await;
    let result = call(&service, MEMBER, "mesh.rule.note.edit", input, NOW)
        .await
        .unwrap();
    assert_eq!(result["note"]["author_id"], MEMBER);
    fixture.cleanup().await;
}

/// Several valid rules create a port union larger than an ordinary JSON row.
/// The compressed preview exposes every port that the installed policy retains.
#[tokio::test]
async fn rule_review_large_port_union_is_exact_and_bounded() {
    use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
    let fixture = Fixture::new().await;
    bind_server(&fixture).await;
    let service = &fixture.service;
    let first = enroll(service, &fixture.pool, "first", 7).await;
    let second = enroll(service, &fixture.pool, "second", 8).await;
    sqlx::query("UPDATE mesh_dataplane SET default_policy='allow'")
        .execute(&fixture.pool)
        .await
        .unwrap();
    for (i, range) in [1..1001, 1001..2001, 2001..2501].into_iter().enumerate() {
        let ports: Vec<_> = range
            .map(|number| json!({"protocol":"Tcp","number":number*20}))
            .collect();
        let input = json!({"name":format!("ports-{i}"),"from":{"Node":first},"to":{"Node":second},"both_ways":false,"ports":{"Ports":ports}});
        call(service, OWNER, "mesh.grant.create", input, NOW)
            .await
            .unwrap();
    }
    let page = call(
        service,
        OWNER,
        "mesh.rule.preview",
        json!({"change":{"operation":"replace_starter","default_policy":"Deny"}}),
        NOW,
    )
    .await
    .unwrap();
    assert!(page.to_string().len() < 64 * 1024);
    let row = page["pairs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["from"] == first && row["to"]["id"] == second)
        .unwrap();
    let bitmap = &row["after"]["PortBits"];
    assert_eq!(bitmap["count"], 2500);
    let tcp = STANDARD_NO_PAD
        .decode(bitmap["tcp"].as_str().unwrap())
        .unwrap();
    call(
        service,
        OWNER,
        "mesh.default.set",
        json!({"default_policy":"Deny","expected_revision":page["revision"]}),
        NOW,
    )
    .await
    .unwrap();
    let cfg = service
        .dataplane()
        .config(infraternal_mesh::model::NodeId(second))
        .await
        .unwrap();
    let inbound = &cfg.peers[&infraternal_mesh::model::NodeId(first)].inbound;
    for number in 1..=u16::MAX {
        let i = usize::from(number);
        let reviewed = tcp
            .get(i / 8)
            .is_some_and(|byte| (byte >> (i % 8)) & 1 == 1);
        let live = inbound.allows(infraternal_mesh::rules::Port {
            protocol: infraternal_mesh::rules::Protocol::Tcp,
            number,
        });
        assert_eq!(reviewed, live);
    }
    fixture.cleanup().await;
}
