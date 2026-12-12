//! `/v1/ws` opens, starts and relays no terminal or screen (D422 as amended on 2026-12-11,
//! D491, #893). Each such request is refused at entry: before a session row is written and
//! before the infraternal agent is asked anything. The socket itself stays up for actions
//! and events.
use super::*;

/// A `/v1/ws` server whose embedded infraternal agent is a live fake leg B, so a test can
/// see every frame the server sends to the agent. Returns the fixture, the server's
/// address, the agent end of leg B with its receive buffer, and the server task.
async fn server_with_agent() -> (
    Fixture,
    SocketAddr,
    UnixStream,
    BytesMut,
    tokio::task::JoinHandle<()>,
) {
    let f = fixture().await;
    let (socket, mut agent) = UnixStream::pair().unwrap();
    let state = crate::websocket::WebSocketState::new(
        f.auth.clone(),
        f.auth.pool.clone(),
        EmbeddedAgent::from_test_socket(socket),
    )
    .await
    .unwrap();
    let app = crate::websocket::router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let mut receive = BytesMut::new();
    read_leg_b_frame(&mut agent, &mut receive).await.unwrap();
    leg_b_send(
        &mut agent,
        0,
        &Frame::Hello {
            version: 1,
            caps: 0,
            client_info: "no-private-path",
        },
    )
    .await;
    (f, address, agent, receive, server)
}

/// Read browser frames until the `Result` for `call_id`, and return its `ok` flag and JSON.
/// Fails after 5 s, so a refusal that never comes fails the test instead of hanging it.
async fn result_for<S>(browser: &mut S, call_id: u32) -> (bool, Value)
where
    S: Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    let answer = async {
        loop {
            let wire = read_client_frame(browser).await;
            if let Frame::Result {
                call_id: answered,
                ok,
                json,
            } = decode_muxed_frame(&wire).unwrap().frame
                && answered == call_id
            {
                return (ok, serde_json::from_slice(json).unwrap());
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), answer)
        .await
        .unwrap_or_else(|_| panic!("no answer to call {call_id} within 5 s"))
}

/// Fail unless, for 300 ms, the server sends the infraternal agent only link upkeep: an
/// allow-list, so a new kind of request fails here instead of slipping through. Upkeep is
/// heartbeats and at most one `terminal.login.prepare` for `person`, the socket's own
/// account, which every authenticated socket sends once. That grant reads no terminal and
/// starts no shell; it is what lets the private path start one under that account. Any
/// other call, and any terminal, input, screen or browser-peer frame, fails the test.
async fn assert_no_agent_call(agent: &mut UnixStream, receive: &mut BytesMut, person: &str) {
    let mut prepares = 0;
    while let Ok(Some(wire)) =
        tokio::time::timeout(Duration::from_millis(300), read_leg_b_frame(agent, receive)).await
    {
        let decoded = decode_muxed_frame(&wire).unwrap();
        let upkeep = match &decoded.frame {
            Frame::Ping { .. } | Frame::Pong { .. } | Frame::Hello { .. } => true,
            Frame::Call {
                action_id: "terminal.login.prepare",
                input_json,
                ..
            } => {
                prepares += 1;
                let input: Value = serde_json::from_slice(input_json).unwrap();
                prepares == 1 && input["person"] == person
            }
            _ => false,
        };
        assert!(
            upkeep,
            "the server sent the infraternal agent {:?}",
            decoded.frame
        );
    }
}

/// The number of terminal session rows of every account.
async fn session_rows(pool: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM terminal_sessions")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// `terminal.open`, `ssh.session.open` and `terminal.startup` answer `no_private_path`,
/// write no session row and send the infraternal agent nothing.
#[tokio::test]
async fn terminal_opens_and_startup_are_refused_before_any_row_or_agent_call() {
    let (f, address, mut agent, mut receive, server) = server_with_agent().await;
    let cookie = format!("__Host-infraternal={}", f.session);
    let (mut browser, _) = connect_async(test_ws_request(address, &cookie))
        .await
        .unwrap();
    assert_server_hello(&mut browser).await;
    client_ws_send(
        &mut browser,
        0,
        &Frame::Hello {
            version: 1,
            caps: 0,
            client_info: "no-private-path",
        },
    )
    .await;
    read_welcome(&mut browser).await;
    let calls: [(u32, &str, &[u8]); 3] = [
        (
            1,
            "terminal.open",
            br#"{"cols":80,"rows":24,"px_w":0,"px_h":0}"#,
        ),
        (2, "ssh.session.open", b"{}"),
        (3, "terminal.startup", br#"{"op":"get"}"#),
    ];
    for (call_id, action_id, input_json) in calls {
        client_ws_send(
            &mut browser,
            0,
            &Frame::Call {
                call_id,
                action_id,
                input_json,
            },
        )
        .await;
        let (ok, body) = result_for(&mut browser, call_id).await;
        assert!(!ok, "{action_id} must be refused");
        assert_eq!(body["reason"], "no_private_path", "{action_id}");
    }
    assert_eq!(session_rows(&f.auth.pool).await, 0);
    assert_no_agent_call(&mut agent, &mut receive, &f.user).await;
    server.abort();
}

/// An attach, input on a stream nobody attached, and a screen-sharing opening each end
/// their own stream with Close 4409 "no private path". The socket stays up: frames the
/// browser pipelined behind a refused attach are absorbed, and a later call is answered.
#[tokio::test]
async fn attach_input_and_screen_openings_end_their_stream_with_4409() {
    let (f, address, mut agent, mut receive, server) = server_with_agent().await;
    let cookie = format!("__Host-infraternal={}", f.session);
    let (mut browser, _) = connect_async(test_ws_request(address, &cookie))
        .await
        .unwrap();
    assert_server_hello(&mut browser).await;
    client_ws_send(
        &mut browser,
        0,
        &Frame::Hello {
            version: 1,
            caps: 0,
            client_info: "no-private-path",
        },
    )
    .await;
    read_welcome(&mut browser).await;
    let session = [7_u8; 16];
    let openings = [
        (
            1_u32,
            Frame::AttachTerm {
                session_id: &session,
                last_out_seq: 0,
                last_in_seq: 0,
            },
        ),
        (
            3,
            Frame::Input {
                in_seq: 0,
                bytes: b"ls\r",
            },
        ),
        (
            5,
            Frame::Desktop(infraternal_protocol::desktop::Message::Attach {
                session_id: &session,
                delivery: infraternal_protocol::desktop::Delivery::Reliable,
            }),
        ),
    ];
    for (stream_id, opening) in &openings {
        client_ws_send(&mut browser, *stream_id, opening).await;
        let wire = read_client_frame(&mut browser).await;
        let decoded = decode_muxed_frame(&wire).unwrap();
        assert_eq!(decoded.stream_id, *stream_id);
        assert_eq!(
            decoded.frame,
            Frame::Close {
                code: infraternal_protocol::CLOSE_NO_PRIVATE_PATH,
                reason: infraternal_protocol::NO_PRIVATE_PATH_REASON,
            }
        );
    }
    // What a browser sends right behind its attach is absorbed, not a protocol error.
    client_ws_send(&mut browser, 1, &Frame::Credit { bytes: 65_536 }).await;
    client_ws_send(
        &mut browser,
        0,
        &Frame::Call {
            call_id: 9,
            action_id: "terminal.open",
            input_json: br#"{"cols":80,"rows":24,"px_w":0,"px_h":0}"#,
        },
    )
    .await;
    let (ok, body) = result_for(&mut browser, 9).await;
    assert!(!ok);
    assert_eq!(body["reason"], "no_private_path");
    assert_eq!(session_rows(&f.auth.pool).await, 0);
    assert_no_agent_call(&mut agent, &mut receive, &f.user).await;
    server.abort();
}

/// `desktop.windows`, `desktop.icon` and `desktop.session.start` are unknown on `/v1/ws`
/// and in every catalogue HTTP `/v1/actions` resolves through (`api_actions::shared_action`:
/// the core and key actions, the server plugins, and the infraternal agent's descriptors).
/// This holds in every feature set; run with `--features desktop` it proves the screen
/// relay is no longer registered.
#[tokio::test]
async fn screen_sharing_actions_are_unknown_on_both_surfaces() {
    const SCREEN_ACTIONS: [&str; 3] = ["desktop.windows", "desktop.icon", "desktop.session.start"];
    let (f, address, server) = socket_fixture().await;
    let cookie = format!("__Host-infraternal={}", f.session);
    let (mut browser, _) = connect_async(test_ws_request(address, &cookie))
        .await
        .unwrap();
    assert_server_hello(&mut browser).await;
    client_ws_send(
        &mut browser,
        0,
        &Frame::Hello {
            version: 1,
            caps: 0,
            client_info: "no-private-path",
        },
    )
    .await;
    read_welcome(&mut browser).await;
    for (call_id, action_id) in (1_u32..).zip(SCREEN_ACTIONS) {
        client_ws_send(
            &mut browser,
            0,
            &Frame::Call {
                call_id,
                action_id,
                input_json: b"{}",
            },
        )
        .await;
        let (ok, body) = result_for(&mut browser, call_id).await;
        assert!(!ok, "{action_id} must be unknown");
        assert_eq!(body["error"], "action unavailable", "{action_id}");
    }
    server.abort();
    let other = fixture().await;
    let plugins = crate::plugins::compiled(&other.auth.pool).await.unwrap();
    for action_id in SCREEN_ACTIONS {
        assert!(plugins.action(action_id).is_none(), "{action_id}");
        let declared = infraternal_plugin_api::CORE_API_ACTIONS
            .iter()
            .chain(infraternal_plugin_api::KEY_ACTIONS)
            .chain(
                infraternal_agent::plugins::descriptors()
                    .iter()
                    .flat_map(|descriptor| descriptor.actions),
            )
            .chain(
                crate::compiled_plugins()
                    .iter()
                    .flat_map(|descriptor| descriptor.actions),
            )
            .any(|action| action.id == action_id);
        assert!(!declared, "{action_id}");
    }
}
