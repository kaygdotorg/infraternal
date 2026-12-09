//! #835, D333, D425: the browser socket's generic plugin call never forwards a `fresh_passkey`
//! action to the infraternal agent, even for the owner inside an open admin window.

use super::*;

/// A node action on D333's tap-each-time list, next to the ordinary host-facts read.
const FRESH_ACTIONS: &[infraternal_plugin_api::ActionDef] = &[
    HOST_FACTS_ACTIONS[0],
    infraternal_plugin_api::ActionDef {
        id: "host.wipe",
        summary: "Wipe this host",
        effect: infraternal_plugin_api::Effect::Write,
        permission: infraternal_plugin_api::Permission::One("host.wipe"),
        fresh_passkey: true,
        ..HOST_FACTS_ACTIONS[0]
    },
];
/// The host-facts fixture descriptor with the fresh action added.
const FRESH_DESCRIPTOR: infraternal_plugin_api::PluginDescriptor =
    infraternal_plugin_api::PluginDescriptor {
        actions: FRESH_ACTIONS,
        ..HOST_FACTS_DESCRIPTOR
    };
/// The catalogue the socket under test resolves browser calls against.
const FRESH_DESCRIPTORS: &[&infraternal_plugin_api::PluginDescriptor] = &[&FRESH_DESCRIPTOR];

/// Answer leg-B setup traffic and return the id of the first plugin call that reaches the agent.
async fn forwarded_call(peer: &mut UnixStream, receive: &mut BytesMut) -> (u32, String) {
    loop {
        let wire = read_leg_b_frame(peer, receive).await.unwrap();
        match decode_muxed_frame(&wire).unwrap().frame {
            Frame::Call {
                call_id,
                action_id: "terminal.login.prepare",
                ..
            } => {
                let refused = Frame::Result {
                    call_id,
                    ok: false,
                    json: b"{}",
                };
                leg_b_send(peer, 0, &refused).await;
            }
            Frame::Call {
                call_id, action_id, ..
            } => return (call_id, action_id.to_owned()),
            Frame::Ping { nonce, sent_us } => {
                leg_b_send(peer, 0, &Frame::Pong { nonce, sent_us }).await;
            }
            _ => {}
        }
    }
}

/// The owner, with a fresh admin window, asks for a fresh action: the browser is refused and the
/// agent never sees the call. An ordinary read on the same socket is still forwarded and answered.
#[tokio::test]
async fn the_generic_browser_call_never_forwards_a_fresh_action() {
    let f = fixture().await;
    // The admin window is open: only a per-action tap could authorize `host.wipe`.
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
            .with_plugin_descriptors(FRESH_DESCRIPTORS);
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
        client_info: "fresh-plugin-call",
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
            action_id: "host.wipe",
            input_json: b"{}",
        },
    )
    .await;
    let refused = tokio::select! {
        (_, action) = forwarded_call(&mut peer, &mut receive) => {
            server.abort();
            panic!("the browser socket forwarded {action} to the agent without a tap");
        }
        wire = read_client_frame(&mut browser) => wire,
        // sleep: a generous deadlock guard, not a speed claim; the refusal is immediate.
        () = tokio::time::sleep(Duration::from_secs(5)) => panic!("no reply to the fresh call"),
    };
    let Frame::Result {
        call_id: 1,
        ok: false,
        json: fresh_reply,
    } = decode_muxed_frame(&refused).unwrap().frame
    else {
        panic!("expected the fresh call to be refused");
    };
    let fresh_reply = fresh_reply.to_vec();

    // The refusal must not reveal that the fresh action exists: it reads exactly like the
    // answer to an id no plugin declares (#835 review).
    client_ws_send(
        &mut browser,
        0,
        &Frame::Call {
            call_id: 3,
            action_id: "host.no_such_action",
            input_json: b"{}",
        },
    )
    .await;
    // timeout: a generous deadlock guard, not a speed claim; the refusal is immediate.
    let unknown = tokio::time::timeout(Duration::from_secs(5), read_client_frame(&mut browser))
        .await
        .expect("no reply to the unknown call");
    let Frame::Result {
        call_id: 3,
        ok: false,
        json: unknown_reply,
    } = decode_muxed_frame(&unknown).unwrap().frame
    else {
        panic!("expected the unknown call to be refused");
    };
    assert_eq!(
        fresh_reply, unknown_reply,
        "a fresh action's refusal tells it apart from an unknown id"
    );

    // Calls reach leg B in order, so the first call it now sees proves `host.wipe` never did.
    client_ws_send(
        &mut browser,
        0,
        &Frame::Call {
            call_id: 2,
            action_id: "host.facts.read",
            input_json: b"{}",
        },
    )
    .await;
    let (agent_call, action) = tokio::time::timeout(
        Duration::from_secs(5),
        forwarded_call(&mut peer, &mut receive),
    )
    .await
    .expect("the ordinary read reaches the agent");
    assert_eq!(action, "host.facts.read");
    leg_b_send(
        &mut peer,
        0,
        &Frame::Result {
            call_id: agent_call,
            ok: true,
            json: br#"{"ok":true}"#,
        },
    )
    .await;
    let answered = read_client_frame(&mut browser).await;
    let Frame::Result {
        call_id: 2,
        ok: true,
        json,
    } = decode_muxed_frame(&answered).unwrap().frame
    else {
        panic!("expected the ordinary read to be answered");
    };
    assert_eq!(json, br#"{"ok":true}"#);
    server.abort();
}
