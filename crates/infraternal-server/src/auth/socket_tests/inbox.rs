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
            event_json: br#"{"type":"inbox.changed"}"#,
        }
    ));
}
