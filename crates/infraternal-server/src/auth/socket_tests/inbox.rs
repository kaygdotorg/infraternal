//! The existing browser control stream sends Inbox changes and a resync fence on every connection.

use super::*;

/// A committed device join wakes an admitted owner. A fresh subscription reads a list changed while offline.
#[tokio::test(start_paused = true)]
async fn waiting_device_changes_and_reconnect_use_the_control_stream() {
    let _guard = SERIAL.lock().await;
    let _clock = FrozenSocketTime::new().await;
    let (f, address, server) = socket_fixture().await;
    let now = crate::websocket::now_seconds().unwrap();
    let cookie = format!("__Host-infraternal={}", f.session);
    let subscribe = Frame::Subscribe {
        sub_id: 71,
        filter_json: br#"{"topic":"auth.device-waiting"}"#,
    };
    let hello = Frame::Hello {
        version: 1,
        caps: 0,
        client_info: "inbox-test",
    };
    for name in ["first-phone", "second-phone"] {
        if name == "second-phone" {
            // This change happens after the only listener went away.
            start_waiting_phone(&f, name, now).await;
        }
        let (mut socket, _) = connect_async(test_ws_request(address, &cookie))
            .await
            .unwrap();
        assert_server_hello(&mut socket).await;
        client_ws_send(&mut socket, 0, &hello).await;
        read_welcome(&mut socket).await;
        client_ws_send(&mut socket, 0, &subscribe).await;
        assert_change_hint(&read_client_frame(&mut socket).await);
        if name == "first-phone" {
            start_waiting_phone(&f, name, now).await;
            assert_change_hint(&read_client_frame(&mut socket).await);
        }
        let waiting = f.auth.device_waiting(&f.session, now).await.unwrap();
        assert!(
            waiting["devices"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["name"] == name)
        );
        socket.close(None).await.unwrap();
    }
    server.abort();
}

/// One signed-in socket acquires, loses and rechecks its approval authority.
#[tokio::test]
async fn a_waiting_device_watch_follows_the_signed_in_accounts_role() {
    let _guard = SERIAL.lock().await;
    let (f, address, server) =
        socket_fixture_from_fixture(fixture().await, Some(Duration::from_secs(5))).await;
    let now = crate::websocket::now_seconds().unwrap();
    let member = Uuid::new_v4().to_string();
    let token = random();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES (?,'member',0,'unused','member','Member')")
        .bind(&member).execute(&f.auth.pool).await.unwrap();
    let mut tx = f.auth.pool.begin().await.unwrap();
    insert_session(&mut tx, &token, &member, "member", now, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let (mut socket, _) = connect_async(test_ws_request(
        address,
        &format!("__Host-infraternal={token}"),
    ))
    .await
    .unwrap();
    assert_server_hello(&mut socket).await;
    client_ws_send(
        &mut socket,
        0,
        &Frame::Hello {
            version: 1,
            caps: 0,
            client_info: "inbox-role-test",
        },
    )
    .await;
    read_welcome(&mut socket).await;
    let subscribe = Frame::Subscribe {
        sub_id: 71,
        filter_json: br#"{"topic":"auth.device-waiting"}"#,
    };
    client_ws_send(&mut socket, 0, &subscribe).await;
    // Fence subscription handling before the change. Accept the old server's silence here
    // so the regression fails at the missing promotion wake.
    let ping = Frame::Ping {
        nonce: 71,
        sent_us: 0,
    };
    client_ws_send(&mut socket, 0, &ping).await;
    let wire = read_client_frame(&mut socket).await;
    let wire = if matches!(
        decode_muxed_frame(&wire).unwrap().frame,
        Frame::Event { .. }
    ) {
        assert_change_hint(&wire);
        read_client_frame(&mut socket).await
    } else {
        wire
    };
    assert!(matches!(
        decode_muxed_frame(&wire).unwrap().frame,
        Frame::Pong { nonce: 71, .. }
    ));
    assert!(matches!(
        f.auth.device_waiting(&token, now).await,
        Err(Error::Denied)
    ));

    start_waiting_phone(&f, "waiting-before-promotion", now).await;
    for (label, role) in [
        ("admin", crate::auth::people::Role::Admin),
        ("member", crate::auth::people::Role::Member),
    ] {
        bind_tap(
            &f.auth,
            &f.session,
            json!({"kind":"people.role","id":member,"role":label}),
            now,
        )
        .await;
        f.auth
            .set_person_role(&f.session, member.clone(), role, now)
            .await
            .unwrap();
        let wire = tokio::time::timeout(Duration::from_secs(5), read_client_frame(&mut socket))
            .await
            .expect("a committed role change must wake this account");
        assert_change_hint(&wire);
        if matches!(role, crate::auth::people::Role::Admin) {
            assert_eq!(
                f.auth.device_waiting(&token, now).await.unwrap()["devices"][0]["name"],
                "waiting-before-promotion"
            );
            start_waiting_phone(&f, "waiting-after-promotion", now).await;
            assert_change_hint(&read_client_frame(&mut socket).await);
        } else {
            assert!(matches!(
                f.auth.device_waiting(&token, now).await,
                Err(Error::Denied)
            ));
        }
    }
    start_waiting_phone(&f, "waiting-after-demotion", now).await;
    client_ws_send(&mut socket, 0, &ping).await;
    let wire = read_client_frame(&mut socket).await;
    assert!(matches!(
        decode_muxed_frame(&wire).unwrap().frame,
        Frame::Pong { nonce: 71, .. }
    ));
    client_ws_send(&mut socket, 0, &subscribe).await;
    assert_change_hint(&read_client_frame(&mut socket).await);
    server.abort();
}

/// Start one authentic phone request without completing its passkey approval.
async fn start_waiting_phone(f: &Fixture, name: &str, now: i64) {
    f.auth
        .device_join_start(
            name,
            crate::auth::devices::JoinMachineRequest {
                host_id: Uuid::new_v4(),
                hostname: name.into(),
                mode: "device".into(),
                execution_uid: None,
                key_fingerprint: format!(
                    "SHA256:{}",
                    FINGERPRINT_B64.encode(rand::random::<[u8; 32]>())
                ),
            },
            TEST_SOURCE,
            now,
        )
        .await
        .unwrap();
}

/// A browser receives the hint and subscription id, with no item details.
fn assert_change_hint(wire: &[u8]) {
    let decoded = decode_muxed_frame(wire).unwrap();
    assert_eq!(decoded.stream_id, 0);
    assert!(matches!(
        decoded.frame,
        Frame::Event {
            sub_id: 71,
            event_json: b"{}",
        }
    ));
}
