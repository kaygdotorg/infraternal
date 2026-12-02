//! D432 requires a live browser admin window before a published service can be removed.

use super::*;

/// Answer setup traffic and return only a call to the publication writer.
async fn publication_call(peer: &mut UnixStream, receive: &mut BytesMut) -> Bytes {
    loop {
        let wire = read_leg_b_frame(peer, receive).await.unwrap();
        match decode_muxed_frame(&wire).unwrap().frame {
            Frame::Call {
                action_id: "proxy.unpublish",
                ..
            } => return wire,
            Frame::Call {
                call_id,
                action_id: "terminal.login.prepare",
                ..
            } => {
                leg_b_send(
                    peer,
                    0,
                    &Frame::Result {
                        call_id,
                        ok: false,
                        json: b"{}",
                    },
                )
                .await;
            }
            Frame::Ping { nonce, sent_us } => {
                leg_b_send(peer, 0, &Frame::Pong { nonce, sent_us }).await;
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn published_service_removal_checks_the_window_before_forwarding() {
    exercise_publication_removal(false).await;
}

/// A publication removal queued at the embedded actor must be refused if the window closes before dispatch.
#[tokio::test]
async fn publication_queued_at_the_node_cannot_outlive_the_window() {
    exercise_publication_removal(true).await;
}

/// Exercise both the browser and the embedded node dispatch queues.
async fn exercise_publication_removal(expire_in_node_queue: bool) {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    sqlx::query("UPDATE sessions SET fresh=0 WHERE user_id=?")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let (socket, mut peer) = UnixStream::pair().unwrap();
    let agent = EmbeddedAgent::from_test_socket(socket);
    let state =
        crate::websocket::WebSocketState::new(f.auth.clone(), f.auth.pool.clone(), agent.clone())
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
    let unpublish = |call_id, input_json| Frame::Call {
        call_id,
        action_id: "proxy.unpublish",
        input_json,
    };

    client_ws_send(&mut browser, 0, &unpublish(1, br#"{"target":"3000"}"#)).await;
    let stale_reply = tokio::select! {
        _ = publication_call(&mut peer, &mut receive) => {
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
    let renewed_input: &[u8] = br#"{"target":"3001"}"#;
    if expire_in_node_queue {
        let resume = agent.pause_test_dispatch().await;
        client_ws_send(&mut browser, 0, &unpublish(2, renewed_input)).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while !agent.has_queued_test_command() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        sqlx::query("UPDATE sessions SET fresh=0 WHERE user_id=?")
            .bind(&f.user)
            .execute(&f.auth.pool)
            .await
            .unwrap();
        resume.send(()).unwrap();
        let reply = tokio::select! {
            _ = publication_call(&mut peer, &mut receive) => {
                server.abort();
                panic!("expired after browser admission but dispatched to the publication writer");
            }
            wire = read_client_frame(&mut browser) => wire,
            // sleep: bound test wait for the refused node dispatch reply
            () = tokio::time::sleep(Duration::from_secs(5)) => panic!("no reply from node dispatch"),
        };
        let Frame::Result {
            call_id: 2,
            ok: false,
            json,
        } = decode_muxed_frame(&reply).unwrap().frame
        else {
            panic!("expected node dispatch to refuse");
        };
        let body: serde_json::Value = serde_json::from_slice(json).unwrap();
        assert_eq!(body["code"], "proof_required");
        let pending_rows: Vec<(Option<String>, String, String)> = sqlx::query_as(
            "SELECT target_id,state,result FROM action_audit WHERE action_id='proxy.unpublish' AND minute IS NULL",
        )
        .fetch_all(&f.auth.pool)
        .await
        .unwrap();
        let refusal_rows: Vec<(Option<String>, String, String)> = sqlx::query_as(
            "SELECT target_id,state,result FROM action_audit WHERE action_id='proxy.unpublish' AND minute IS NOT NULL ORDER BY target_id",
        )
        .fetch_all(&f.auth.pool)
        .await
        .unwrap();
        server.abort();
        assert_eq!(pending_rows, Vec::new());
        assert_eq!(
            refusal_rows,
            [
                (
                    Some("3000".to_owned()),
                    "denied".to_owned(),
                    "proof_required".to_owned()
                ),
                (
                    Some("3001".to_owned()),
                    "denied".to_owned(),
                    "proof_required".to_owned()
                ),
            ]
        );
        return;
    }
    client_ws_send(&mut browser, 0, &unpublish(2, renewed_input)).await;
    let forwarded = tokio::time::timeout(
        Duration::from_secs(5),
        publication_call(&mut peer, &mut receive),
    )
    .await
    .unwrap();
    let Frame::Call {
        call_id,
        action_id: "proxy.unpublish",
        input_json,
    } = decode_muxed_frame(&forwarded).unwrap().frame
    else {
        panic!("expected the renewed publication call");
    };
    assert_eq!(input_json, renewed_input);
    leg_b_send(
        &mut peer,
        0,
        &Frame::Result {
            call_id,
            ok: true,
            json: br#"{"data":{"port":3001,"hostname":"service.example.test","public":false}}"#,
        },
    )
    .await;
    let reply = read_client_frame(&mut browser).await;
    assert!(matches!(
        decode_muxed_frame(&reply).unwrap().frame,
        Frame::Result {
            call_id: 2,
            ok: true,
            ..
        }
    ));
    let rows: Vec<(Option<String>, String)> = sqlx::query_as(
        "SELECT target_id,state FROM action_audit WHERE action_id='proxy.unpublish' AND minute IS NULL",
    )
    .fetch_all(&f.auth.pool)
    .await
    .unwrap();
    server.abort();
    assert_eq!(
        rows,
        [(
            Some("service.example.test".to_owned()),
            "complete".to_owned()
        )]
    );
}
