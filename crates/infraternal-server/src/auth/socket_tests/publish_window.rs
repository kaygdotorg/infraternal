//! D432 requires a live browser admin window before a published service can be removed.

use super::*;

#[tokio::test]
async fn published_service_removal_checks_the_window_before_forwarding() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    sqlx::query("UPDATE sessions SET fresh=0 WHERE user_id=?")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let (socket, mut peer) = UnixStream::pair().unwrap();
    let state = crate::websocket::WebSocketState::new(
        f.auth.clone(),
        f.auth.pool.clone(),
        EmbeddedAgent::from_test_socket(socket),
    )
    .await
    .unwrap()
    .with_plugin_descriptors(infraternal_agent::plugins::descriptors());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, crate::websocket::router(state))
            .await
            .unwrap();
    });
    let mut receive = BytesMut::new();
    let hello = read_leg_b_frame(&mut peer, &mut receive).await.unwrap();
    assert!(matches!(
        decode_muxed_frame(&hello).unwrap().frame,
        Frame::Hello { .. }
    ));
    let hello = Frame::Hello {
        version: 1,
        caps: 0,
        client_info: "publish-window-fixture",
    };
    leg_b_send(&mut peer, 0, &hello).await;
    let cookie = format!("__Host-infraternal={}", f.session);
    let (mut browser, _) = connect_async(test_ws_request(address, &cookie))
        .await
        .unwrap();
    assert_server_hello(&mut browser).await;
    client_ws_send(&mut browser, 0, &hello).await;
    read_welcome(&mut browser).await;
    let unpublish = |call_id| Frame::Call {
        call_id,
        action_id: "proxy.unpublish",
        input_json: br#"{"target":"3000"}"#,
    };

    client_ws_send(&mut browser, 0, &unpublish(1)).await;
    let stale_reply = tokio::select! {
        wire = read_leg_b_frame(&mut peer, &mut receive) => {
            assert!(matches!(decode_muxed_frame(&wire.unwrap()).unwrap().frame, Frame::Call { action_id: "proxy.unpublish", .. }));
            server.abort();
            panic!("the stale session reached the publication writer");
        }
        wire = read_client_frame(&mut browser) => wire,
        () = tokio::time::sleep(Duration::from_secs(5)) => panic!("no reply to the stale call"),
    };
    let Frame::Result {
        call_id: 1,
        ok: false,
        json,
    } = decode_muxed_frame(&stale_reply).unwrap().frame
    else {
        panic!("expected a refused call");
    };
    let reply: serde_json::Value = serde_json::from_slice(json).unwrap();
    assert_eq!(reply["type"], "challenge");
    assert_eq!(reply["action_id"], "proxy.unpublish");
    assert_eq!(reply["code"], "proof_required");

    sqlx::query("UPDATE sessions SET fresh=unixepoch() WHERE user_id=?")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    client_ws_send(&mut browser, 0, &unpublish(2)).await;
    let forwarded = tokio::time::timeout(
        Duration::from_secs(5),
        read_leg_b_frame(&mut peer, &mut receive),
    )
    .await
    .unwrap()
    .unwrap();
    server.abort();
    assert!(matches!(
        decode_muxed_frame(&forwarded).unwrap().frame,
        Frame::Call {
            action_id: "proxy.unpublish",
            ..
        }
    ));
}
