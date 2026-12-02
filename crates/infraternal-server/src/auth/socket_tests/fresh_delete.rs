//! A Mesh member requires its own passkey tap, even inside the admin window (D427).
use super::*;

/// The browser socket cannot delete a member until its exact passkey proof arrives.
#[cfg(feature = "remote")]
#[tokio::test]
async fn review_mesh_delete_requires_fresh_passkey_tap() {
    mesh_delete_with_plugin_change(&[]).await;
}

#[cfg(feature = "remote")]
#[tokio::test]
async fn a_pending_mesh_delete_is_refused_after_disable() {
    mesh_delete_with_plugin_change(&[false]).await;
}

#[cfg(feature = "remote")]
#[tokio::test]
async fn a_pending_mesh_delete_is_refused_after_disable_and_enable() {
    mesh_delete_with_plugin_change(&[false, true]).await;
}

/// The same approved operation must fail when the issuing Mesh generation ends.
#[cfg(feature = "remote")]
async fn mesh_delete_with_plugin_change(changes: &[bool]) {
    let _guard = SERIAL.lock().await;
    let (mut f, address, server) = socket_fixture().await;
    sqlx::query("UPDATE sessions SET fresh=0")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO mesh_nodes(id,name,public_key) VALUES (1,'protected-host',?)")
        .bind([1_u8; 32].as_slice())
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    assert!(f.auth.fresh_session(&f.session, now).await.is_err());
    let cookie = format!("__Host-infraternal={}", f.session);
    let (mut socket, _) = connect_async(test_ws_request(address, &cookie))
        .await
        .unwrap();
    assert_server_hello(&mut socket).await;
    client_ws_send(
        &mut socket,
        0,
        &Frame::Hello {
            version: 1,
            caps: 0,
            client_info: "review-mesh",
        },
    )
    .await;
    read_welcome(&mut socket).await;
    client_ws_send(
        &mut socket,
        0,
        &Frame::Call {
            call_id: 81,
            action_id: "mesh.node.delete",
            input_json: br#"{"node_id":1}"#,
        },
    )
    .await;
    let wire = read_client_frame(&mut socket).await;
    let Frame::Result {
        call_id: 81,
        ok,
        json,
    } = decode_muxed_frame(&wire).unwrap().frame
    else {
        panic!("missing delete result")
    };
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM mesh_nodes")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    let asked: Value = serde_json::from_slice(json).unwrap();
    assert!(!ok);
    assert_eq!(asked["code"], "approval_needed");
    assert_eq!(asked["challenge"]["purpose"], "approve_action");
    let request = str_field(&asked, "request_id");
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM mesh_state")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    let audits: i64 = sqlx::query_scalar("SELECT count(*) FROM mesh_audit")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!((revision, audits), (0, 1));
    for (action, input) in [
        ("mesh.tag.delete", json!({"name":"prod"})),
        ("mesh.tag.member.remove", json!({"tag":"prod","node_id":1})),
        (
            "mesh.grant.move",
            json!({"name":"web","side":"to","endpoint":{"Node":1}}),
        ),
        ("mesh.grant.delete", json!({"name":"web"})),
        (
            "mesh.role.define",
            json!({"name":"editor","actions":["mesh.manage_nodes"]}),
        ),
        (
            "mesh.role.assign",
            json!({"user_id":"member","role":"editor"}),
        ),
    ] {
        let input = serde_json::to_vec(&input).unwrap();
        client_ws_send(
            &mut socket,
            0,
            &Frame::Call {
                call_id: 82,
                action_id: action,
                input_json: &input,
            },
        )
        .await;
        let wire = read_client_frame(&mut socket).await;
        let Frame::Result {
            ok: false, json, ..
        } = decode_muxed_frame(&wire).unwrap().frame
        else {
            panic!("fresh confirmation must be required")
        };
        assert_eq!(json, br#"{"error":"confirm with your passkey again"}"#);
    }
    // A new admin-window timestamp still cannot delete the member.
    sqlx::query("UPDATE sessions SET fresh=unixepoch()")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    client_ws_send(
        &mut socket,
        0,
        &Frame::Call {
            call_id: 83,
            action_id: "mesh.node.delete",
            input_json: br#"{"node_id":1}"#,
        },
    )
    .await;
    let wire = read_client_frame(&mut socket).await;
    let Frame::Result {
        call_id: 83,
        ok: false,
        json,
    } = decode_muxed_frame(&wire).unwrap().frame
    else {
        panic!("expected the exact-action challenge");
    };
    let fresh: Value = serde_json::from_slice(json).unwrap();
    assert_eq!(fresh["code"], "approval_needed");
    let start = f
        .auth
        .action_approvals
        .approval_start(&f.auth, &f.session, request, now)
        .await
        .unwrap();
    let proof = f.software.login(&start, ORIGIN, true);
    let people = crate::auth::people_removal::PeopleRemoval::new(
        crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
        EmbeddedAgent::unavailable(),
        crate::remote_runtime::RemoteHosts::default(),
    );
    for enabled in changes {
        let input = serde_json::to_vec(&json!({"plugin": "mesh", "enabled": enabled})).unwrap();
        client_ws_send(
            &mut socket,
            0,
            &Frame::Call {
                call_id: 85,
                action_id: "plugins.set_enabled",
                input_json: &input,
            },
        )
        .await;
        let response = read_client_frame(&mut socket).await;
        assert!(matches!(
            decode_muxed_frame(&response).unwrap().frame,
            Frame::Result {
                call_id: 85,
                ok: true,
                ..
            }
        ));
    }
    let finished = f
        .auth
        .action_approvals
        .approval_finish(
            &f.auth,
            &people,
            None,
            &f.session,
            request,
            str_field(&start, "ceremony"),
            proof,
            now,
        )
        .await;
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM mesh_nodes")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    if changes.is_empty() {
        assert!(finished.is_ok());
        assert_eq!(after, 0);
    } else {
        assert_eq!(
            after, 1,
            "a request from the retired Mesh generation deleted the member"
        );
        assert!(finished.is_err());
    }
    client_ws_send(
        &mut socket,
        0,
        &Frame::Ping {
            nonce: 84,
            sent_us: 0,
        },
    )
    .await;
    let wire = read_client_frame(&mut socket).await;
    assert!(matches!(
        decode_muxed_frame(&wire).unwrap().frame,
        Frame::Pong { nonce: 84, .. }
    ));
    server.abort();
    assert!(
        !ok && remaining == 1,
        "D28 requires fresh passkey authority before deleting an enrolled host"
    );
}
