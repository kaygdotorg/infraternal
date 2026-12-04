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

/// Published service removal checks the admin window before forwarding and records the resolved target.
#[tokio::test]
async fn published_service_removal_checks_the_window_before_forwarding() {
    exercise_publication_removal(QueueCase::Normal).await;
}

/// A publication removal queued at the embedded actor must be refused if the window closes before dispatch.
#[tokio::test]
async fn publication_queued_at_the_node_cannot_outlive_the_window() {
    exercise_publication_removal(QueueCase::ExpireInQueue).await;
}

/// Shortening the window after admission stops an already queued publication removal.
#[tokio::test]
async fn publication_queued_at_the_node_rechecks_the_current_window() {
    exercise_publication_removal(QueueCase::ShortenInQueue).await;
}

/// Revocation landing between caller admission and actor dispatch must stop the node write.
#[tokio::test]
async fn publication_revocation_between_check_and_write_stops_dispatch() {
    use infraternal_plugin_api::authority::{ActionError, Refusal, Surface};
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    sqlx::query("UPDATE sessions SET fresh=unixepoch() WHERE user_id=?")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let (socket, mut peer) = UnixStream::pair().unwrap();
    let agent = EmbeddedAgent::from_test_socket(socket);
    let mut receive = BytesMut::new();
    let hello = read_leg_b_frame(&mut peer, &mut receive).await.unwrap();
    assert!(matches!(
        decode_muxed_frame(&hello).unwrap().frame,
        Frame::Hello { .. }
    ));
    leg_b_send(
        &mut peer,
        0,
        &Frame::Hello {
            version: 1,
            caps: 0,
            client_info: "publish-revoke-fixture",
        },
    )
    .await;
    let action = *infraternal_agent::plugins::descriptors()
        .iter()
        .flat_map(|plugin| plugin.actions)
        .find(|action| action.id == "proxy.unpublish")
        .expect("proxy.unpublish descriptor");
    let gate = crate::action_authority::Gate {
        pool: f.auth.pool.clone(),
        admin_window: f.auth.admin_window.clone(),
        surface: Surface::Web,
        caller: crate::action_authority::Caller::Session {
            person: f.user.clone(),
            token_hash: crate::auth::hash(&f.session),
        },
        refusal: std::sync::Arc::default(),
    };
    let resume = agent.pause_test_dispatch().await;
    let call = tokio::spawn({
        let auth = f.auth.clone();
        let user = f.user.clone();
        let agent = agent.clone();
        async move {
            crate::websocket::call_embedded_node(
                &auth,
                &user,
                gate,
                &agent,
                action,
                br#"{"target":"3001"}"#.to_vec(),
            )
            .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while !agent.has_queued_test_command() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    // Revoke the session after durable admission and before the actor writes the frame.
    f.auth.logout(&f.session).await.unwrap();
    resume.send(()).unwrap();
    let outcome = tokio::select! {
        _ = publication_call(&mut peer, &mut receive) => {
            panic!("revoked after admission but dispatched to the publication writer");
        }
        result = call => result.unwrap(),
        // sleep: bound test wait for the refused node dispatch reply
        () = tokio::time::sleep(Duration::from_secs(5)) => panic!("no reply from node dispatch"),
    };
    assert!(matches!(
        outcome,
        Err(crate::websocket::BrowserCallError::Governed(
            "proxy.unpublish",
            ActionError::Refused(Refusal::NotPermitted)
        ))
    ));
    let pending_rows: Vec<(Option<String>, String, String)> = sqlx::query_as(
        "SELECT target_id,state,result FROM action_audit WHERE action_id='proxy.unpublish' AND minute IS NULL",
    )
    .fetch_all(&f.auth.pool)
    .await
    .unwrap();
    let refusal_rows: Vec<(Option<String>, String, String)> = sqlx::query_as(
        "SELECT target_id,state,result FROM action_audit WHERE action_id='proxy.unpublish' AND minute IS NOT NULL",
    )
    .fetch_all(&f.auth.pool)
    .await
    .unwrap();
    assert_eq!(pending_rows, Vec::new());
    assert_eq!(
        refusal_rows,
        [(
            Some("3001".to_owned()),
            "denied".to_owned(),
            "not_permitted".to_owned()
        )]
    );
}

/// A browser leaving while its Publish removal is queued must skip the node write and settle the audit.
#[tokio::test]
async fn publication_browser_disconnect_before_dispatch_skips_node_and_settles_audit() {
    exercise_publication_removal(QueueCase::DisconnectInQueue).await;
}

/// Holding SQLite's writer during a Publish removal must not stall terminal traffic on the same host.
#[tokio::test]
async fn publication_writer_contention_does_not_stall_terminal_echo() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    sqlx::query("UPDATE sessions SET fresh=unixepoch() WHERE user_id=?")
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
        client_info: "publish-contention-fixture",
    };
    leg_b_send(&mut peer, 0, &hello).await;
    let cookie = format!("__Host-infraternal={}", f.session);
    let (mut browser, _) = connect_async(test_ws_request(address, &cookie))
        .await
        .unwrap();
    assert_server_hello(&mut browser).await;
    client_ws_send(&mut browser, 0, &hello).await;
    read_welcome(&mut browser).await;

    // Hold SQLite's sole writer while a Publish removal is submitted from the browser.
    let writer = f.auth.pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    client_ws_send(
        &mut browser,
        0,
        &Frame::Call {
            call_id: 1,
            action_id: "proxy.unpublish",
            input_json: br#"{"target":"3001"}"#,
        },
    )
    .await;
    // Ordinary host traffic on the same EmbeddedAgent must still complete while SQLite is held.
    let echo = tokio::spawn({
        let agent = agent.clone();
        async move { agent.call("terminal.echo".to_owned(), b"{}".to_vec()).await }
    });
    let echo_frame = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let wire = read_leg_b_frame(&mut peer, &mut receive).await.unwrap();
            match decode_muxed_frame(&wire).unwrap().frame {
                Frame::Call {
                    call_id,
                    action_id: "terminal.echo",
                    ..
                } => return call_id,
                Frame::Call {
                    call_id,
                    action_id: "terminal.login.prepare",
                    ..
                } => {
                    leg_b_send(
                        &mut peer,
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
                    leg_b_send(&mut peer, 0, &Frame::Pong { nonce, sent_us }).await;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("terminal echo must not stall behind SQLite writer contention");
    leg_b_send(
        &mut peer,
        0,
        &Frame::Result {
            call_id: echo_frame,
            ok: true,
            json: br#"{"ok":true}"#,
        },
    )
    .await;
    let echo_reply = tokio::time::timeout(Duration::from_secs(5), echo)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(echo_reply, br#"{"ok":true}"#);
    drop(writer);
    server.abort();
}

/// Which boundary condition to exercise in the embedded actor queue.
#[derive(Clone, Copy, PartialEq, Eq)]
enum QueueCase {
    Normal,
    ExpireInQueue,
    ShortenInQueue,
    DisconnectInQueue,
}

/// Exercise both the browser and the embedded node dispatch queues.
async fn exercise_publication_removal(case: QueueCase) {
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

    let renewed_fresh_offset = match case {
        // Leave 2 seconds on the admin window so waiting in-queue expires it without tripping WebSocket liveness.
        QueueCase::ExpireInQueue => f.auth.admin_window.seconds() - 2,
        QueueCase::ShortenInQueue => 600,
        _ => 0,
    };
    sqlx::query("UPDATE sessions SET fresh=unixepoch()-? WHERE user_id=?")
        .bind(renewed_fresh_offset)
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let renewed_input: &[u8] = br#"{"target":"3001"}"#;
    if case != QueueCase::Normal {
        let resume = agent.pause_test_dispatch().await;
        client_ws_send(&mut browser, 0, &unpublish(2, renewed_input)).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while !agent.has_queued_test_command() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        match case {
            QueueCase::ExpireInQueue => {
                // sleep: let the 2-second remaining admin window expire while queued in the actor
                tokio::time::sleep(Duration::from_millis(2200)).await;
            }
            QueueCase::ShortenInQueue => f.auth.admin_window.publish_minutes(5),
            QueueCase::DisconnectInQueue => {
                use futures_util::StreamExt as _;
                let _ = browser.close(None).await;
                while browser.next().await.is_some() {}
            }
            QueueCase::Normal => unreachable!(),
        }
        resume.send(()).unwrap();
        if case == QueueCase::DisconnectInQueue {
            let sent = tokio::select! {
                _ = publication_call(&mut peer, &mut receive) => true,
                // sleep: allow the actor to process the queued call and confirm no frame is sent
                () = tokio::time::sleep(Duration::from_millis(150)) => false,
            };
            assert!(
                !sent,
                "a disconnected browser call must not reach the publication writer"
            );
            let rows: Vec<(Option<String>, String, String)> = tokio::time::timeout(
                Duration::from_secs(5),
                async {
                    loop {
                        let rows: Vec<(Option<String>, String, String)> = sqlx::query_as(
                            "SELECT target_id,state,result FROM action_audit WHERE action_id='proxy.unpublish' AND minute IS NULL",
                        )
                        .fetch_all(&f.auth.pool)
                        .await
                        .unwrap();
                        if rows.iter().all(|(_, state, _)| state != "pending") && !rows.is_empty() {
                            return rows;
                        }
                        tokio::task::yield_now().await;
                    }
                },
            )
            .await
            .unwrap();
            server.abort();
            assert_eq!(
                rows,
                [(
                    Some("3001".to_owned()),
                    "failed".to_owned(),
                    "publish removal failed".to_owned()
                )]
            );
            return;
        }
        let reply = tokio::select! {
            _ = publication_call(&mut peer, &mut receive) => {
                server.abort();
                panic!("expired or revoked after browser admission but dispatched to the publication writer");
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

/// Refuse native Console Publish removal with web app guidance and one audit outcome.
#[tokio::test]
async fn native_console_publish_removal_refuses_without_renew_challenge() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    sqlx::query("UPDATE sessions SET fresh=0, native_console=1 WHERE user_id=?")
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
        client_info: "native-console-publish-fixture",
    };
    leg_b_send(&mut peer, 0, &hello).await;
    let cookie = format!("__Host-infraternal={}", f.session);
    let (mut browser, _) = connect_async(test_ws_request(address, &cookie))
        .await
        .unwrap();
    assert_server_hello(&mut browser).await;
    client_ws_send(&mut browser, 0, &hello).await;
    read_welcome(&mut browser).await;
    client_ws_send(
        &mut browser,
        0,
        &Frame::Call {
            call_id: 1,
            action_id: "proxy.unpublish",
            input_json: br#"{"target":"3001"}"#,
        },
    )
    .await;
    let reply = tokio::select! {
        _ = publication_call(&mut peer, &mut receive) => {
            server.abort();
            panic!("native Console session reached the publication writer");
        }
        wire = read_client_frame(&mut browser) => wire,
        // sleep: bound test wait for native Console refusal reply
        () = tokio::time::sleep(Duration::from_secs(5)) => panic!("no reply to native Console call"),
    };
    let Frame::Result {
        call_id: 1,
        ok: false,
        json,
    } = decode_muxed_frame(&reply).unwrap().frame
    else {
        panic!("expected native Console publish removal to be refused");
    };
    let body: serde_json::Value = serde_json::from_slice(json).unwrap();
    assert_ne!(body["type"], "challenge");
    assert_ne!(body["code"], "proof_required");
    assert_eq!(body["error"], "Remove published services from the web app.");
    server.abort();
    let rows: Vec<(String, Option<String>, String, String, i64)> = sqlx::query_as(
        "SELECT person_id,target_id,state,result,calls FROM action_audit WHERE action_id='proxy.unpublish'",
    )
    .fetch_all(&f.auth.pool)
    .await
    .unwrap();
    assert_eq!(
        rows,
        [(
            f.user,
            Some("3001".to_owned()),
            "denied".to_owned(),
            "not_permitted".to_owned(),
            1,
        )]
    );
}
