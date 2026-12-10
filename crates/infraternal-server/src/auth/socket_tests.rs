//! Real WebSocket regressions for upgrade reservation, revoked idle sockets and clean Close.
use super::*;
/// Inbox changes on the existing browser control stream.
#[path = "socket_tests/inbox.rs"]
mod inbox;

/// A full host counts only the terminals of sockets that still answer (#562).
#[path = "socket_tests/host_full.rs"]
mod host_full;
#[path = "socket_tests/startup_guard.rs"]
mod startup_guard;
/// A full account's new page takes over its own longest-hidden tab (#523).
#[path = "socket_tests/takeover.rs"]
mod takeover;

/// Minimal descriptor catalog for the real socket tests of generic host-facts authorization.
const HOST_FACTS_ACTIONS: &[infraternal_plugin_api::ActionDef] = &[
    infraternal_plugin_api::ActionDef {
        target: infraternal_plugin_api::Target::Global,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "host.facts.read",
        summary: "Read host facts",
        input: infraternal_plugin_api::SchemaRef("{}"),
        output: infraternal_plugin_api::SchemaRef("{}"),
        instructions: &["Read or configure this host through its authenticated infraternal agent."],
        effect: infraternal_plugin_api::Effect::Read,
        permission: infraternal_plugin_api::Permission::One("host.facts.read"),
    },
    infraternal_plugin_api::ActionDef {
        target: infraternal_plugin_api::Target::Global,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "host.facts.configure",
        summary: "Configure host facts",
        input: infraternal_plugin_api::SchemaRef("{}"),
        output: infraternal_plugin_api::SchemaRef("{}"),
        instructions: &["Read or configure this host through its authenticated infraternal agent."],
        effect: infraternal_plugin_api::Effect::Write,
        permission: infraternal_plugin_api::Permission::One("host.facts.configure"),
    },
];
const HOST_FACTS_DESCRIPTOR: infraternal_plugin_api::PluginDescriptor =
    infraternal_plugin_api::PluginDescriptor {
        defaults: &[],
        dependencies: &[],
        can_enable_components: &[],
        events: &[],
        streams: &[],
        id: "host",
        api: infraternal_plugin_api::API_VERSION,
        actions: HOST_FACTS_ACTIONS,
        settings: Some(infraternal_plugin_api::SchemaRef("{}")),
        topics: &[],
        roles: &[infraternal_plugin_api::RoleDef {
            id: "node",
            requires: &[],
            default_enabled: true,
        }],
        max_frame_len: infraternal_plugin_api::MAX_ACTION_BYTES,
        unavailable: br#"{"error":"action unavailable"}"#,
        unavailable_event: br#"{"type":"error","error":"action unavailable"}"#,
    };
pub(super) const HOST_FACTS_DESCRIPTORS: &[&infraternal_plugin_api::PluginDescriptor] =
    &[&HOST_FACTS_DESCRIPTOR];

async fn socket_fixture() -> (Fixture, SocketAddr, tokio::task::JoinHandle<()>) {
    socket_fixture_from_fixture(fixture().await, None).await
}

/// Inventory tests isolate paging from loaded-host authority deadlines; ordinary
/// socket regressions retain the production timeout, including refusal on stalls.
async fn socket_fixture_from_fixture(
    f: Fixture,
    timeout: Option<Duration>,
) -> (Fixture, SocketAddr, tokio::task::JoinHandle<()>) {
    socket_fixture_with_tcp(f, timeout, false).await
}

/// Select production `TCP_NODELAY` for measurements that also need a Nagle baseline.
async fn socket_fixture_with_tcp(
    f: Fixture,
    timeout: Option<Duration>,
    nodelay: bool,
) -> (Fixture, SocketAddr, tokio::task::JoinHandle<()>) {
    use axum::serve::ListenerExt as _;
    let (socket, _peer) = UnixStream::pair().unwrap();
    let state = crate::websocket::WebSocketState::new(
        f.auth.clone(),
        f.auth.pool.clone(),
        EmbeddedAgent::from_test_socket(socket),
    )
    .await
    .unwrap()
    .with_plugin_descriptors(HOST_FACTS_DESCRIPTORS);
    let state = match timeout {
        Some(timeout) => state.with_authority_read_timeout(timeout),
        None => state,
    };
    let app = crate::websocket::router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(
            listener.tap_io(move |stream| stream.set_nodelay(nodelay).unwrap()),
            app,
        )
        .await
        .unwrap();
    });
    (f, address, server)
}

/// Revoked idle socket loses all authority.
#[tokio::test(start_paused = true)]
async fn revoked_idle_socket_loses_all_authority() {
    let _clock = FrozenSocketTime::new().await;
    let (f, address, server) = socket_fixture().await;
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
            client_info: "revocation",
        },
    )
    .await;
    read_welcome(&mut socket).await;
    f.auth.logout(&f.session).await.unwrap();
    let next = tokio::time::timeout(Duration::from_millis(1500), socket.next()).await;
    assert!(
        next.is_ok(),
        "revoked idle socket remained open past revocation deadline"
    );
    if let Some(Ok(Message::Binary(bytes))) = next.unwrap() {
        assert!(
            !matches!(
                decode_muxed_frame(&bytes).unwrap().frame,
                Frame::Pong { .. }
            ),
            "revoked socket retained terminal/control authority"
        );
    }
    server.abort();
}

/// Local-network overhead with the real router, real SQLite authority and 16 simultaneous sockets.
#[tokio::test]
#[ignore = "release-only measurement without concurrent compilation"]
async fn socket_authority_latency_at_user_capacity() {
    let _guard = SERIAL.lock_for_measurement().await;
    let (f, address, server) = socket_fixture().await;
    let cookie = format!("__Host-infraternal={}", f.session);
    let mut sockets = Vec::new();
    for _ in 0..16 {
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
                client_info: "capacity-bench",
            },
        )
        .await;
        read_welcome(&mut socket).await;
        sockets.push(socket);
    }
    let mut samples = Vec::new();
    let load = std::fs::read_to_string("/proc/loadavg").unwrap();
    for nonce in 0..200 {
        let durations = futures_util::future::join_all(sockets.iter_mut().map(async |socket| {
            let start = Instant::now();
            client_ws_send(socket, 0, &Frame::Ping { nonce, sent_us: 0 }).await;
            let wire = read_client_frame(socket).await;
            assert!(matches!(decode_muxed_frame(&wire).unwrap().frame, Frame::Pong { nonce: got, .. } if got == nonce));
            start.elapsed()
        })).await;
        samples.extend(durations);
    }
    let (p50, p99) = latency_us(&mut samples);
    println!(
        "socket authority: sockets=16 simultaneous_per_round=16 rounds=200 n={} p50={p50}us p99={p99}us arch={} load={}",
        samples.len(),
        std::env::consts::ARCH,
        load.trim()
    );
    assert!(
        p99 < 5000,
        "authority/control overhead exceeds local 5ms budget"
    );
    server.abort();
}

/// Sockets that never send Hello still count against the account's limit, so a 17th is refused with the limit reason.
#[tokio::test(start_paused = true)]
async fn half_open_sockets_obey_user_limit() {
    let _clock = FrozenSocketTime::new().await;
    let (f, address, server) = socket_fixture().await;
    let cookie = format!("__Host-infraternal={}", f.session);
    let mut sockets = Vec::new();
    for _ in 0..16 {
        let (mut socket, _) = connect_async(test_ws_request(address, &cookie))
            .await
            .unwrap();
        assert_server_hello(&mut socket).await;
        sockets.push(socket);
    }
    assert_refused_over_limit(address, &cookie).await;
    server.abort();
}

/// The 17th socket of an account is upgraded only to be closed at once with the limit's own reason (#523): a
/// bare 503 reached the page as a failed socket it could not explain, so it sat blank.
async fn assert_refused_over_limit(address: std::net::SocketAddr, cookie: &str) {
    let (mut seventeenth, _) = connect_async(test_ws_request(address, cookie))
        .await
        .expect("the limit refusal is a close frame, not an HTTP error");
    let mut wire_close = false;
    let closed = loop {
        match seventeenth.next().await {
            Some(Ok(Message::Close(frame))) => break frame,
            Some(Ok(Message::Binary(bytes))) => {
                // The protocol's own Close frame, which a browser can read even when it loses the WebSocket reason.
                if let Frame::Close { code, reason } = decode_muxed_frame(&bytes).unwrap().frame {
                    assert_eq!(
                        (code, reason),
                        (1008, "this account has too many open connections")
                    );
                    wire_close = true;
                }
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            other => panic!("17th socket was not closed with the limit reason: {other:?}"),
        }
    };
    assert!(
        wire_close,
        "the limit refusal sends the protocol Close frame first"
    );
    let frame = closed.expect("the limit refusal names its reason");
    assert_eq!(u16::from(frame.code), 1008);
    assert_eq!(
        frame.reason.as_str(),
        "this account has too many open connections"
    );
}

/// A handshake that never finishes keeps its slot only until the handshake deadline; until then a new socket is
/// refused with the limit reason.
#[tokio::test(start_paused = true)]
async fn expired_handshake_releases_user_permits() {
    let _clock = FrozenSocketTime::new().await;
    let (f, address, server) = socket_fixture().await;
    let cookie = format!("__Host-infraternal={}", f.session);
    let mut held = Vec::new();
    for _ in 0..16 {
        let (mut socket, _) = connect_async(test_ws_request(address, &cookie))
            .await
            .unwrap();
        assert_server_hello(&mut socket).await;
        // Hello precedes the next live-authority read. A transport Pong proves
        // that read settled and the client-Hello wait is armed before advancing
        // time; otherwise the oracle can cancel SQL and free a permit early.
        let ping = Bytes::from_static(b"half-open-handshake-fence");
        socket.send(Message::Ping(ping.clone())).await.unwrap();
        assert!(matches!(socket.next().await, Some(Ok(Message::Pong(bytes))) if bytes == ping));
        held.push(socket);
    }
    // Admission remains full one millisecond before the production deadline.
    tokio::time::advance(Duration::from_millis(4999)).await;
    assert_refused_over_limit(address, &cookie).await;
    tokio::time::advance(Duration::from_millis(1)).await;
    for socket in &mut held {
        assert_socket_closed(socket).await;
    }
    let schema_live: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='sessions')",
    )
    .fetch_one(&f.auth.pool)
    .await
    .unwrap();
    assert!(
        schema_live,
        "cancelled acquire dropped the fixture's sole in-memory database connection"
    );
    let reopened = connect_async(test_ws_request(address, &cookie)).await;
    let status = match &reopened {
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => response.status().as_u16(),
        _ => 0,
    };
    assert!(
        reopened.is_ok(),
        "expired Hello retained per-user capacity; upgrade HTTP status={status}"
    );
    server.abort();
}

/// Fragmented wire frame has a completion deadline.
#[tokio::test(start_paused = true)]
async fn fragmented_wire_frame_has_a_completion_deadline() {
    let _clock = FrozenSocketTime::new().await;
    let (f, address, server) = socket_fixture().await;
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
            client_info: "partial-frame",
        },
    )
    .await;
    read_welcome(&mut socket).await;
    socket
        .send(Message::Binary(Bytes::from_static(&[0x80])))
        .await
        .unwrap();
    // RFC Ping is handled after the partial mux byte, proving its deadline is armed.
    let ping = Bytes::from_static(b"partial-frame-fence");
    socket.send(Message::Ping(ping.clone())).await.unwrap();
    assert!(matches!(socket.next().await, Some(Ok(Message::Pong(bytes))) if bytes == ping));
    let start = tokio::time::Instant::now();
    tokio::time::advance(Duration::from_millis(4999)).await;
    let before_deadline = Bytes::from_static(b"before-partial-deadline");
    socket
        .send(Message::Ping(before_deadline.clone()))
        .await
        .unwrap();
    loop {
        match socket.next().await {
            Some(Ok(Message::Pong(bytes))) if bytes == before_deadline => break,
            Some(Ok(Message::Pong(_))) => {} // Drain the earlier transport Pong.
            _ => panic!("partial frame expired before its configured deadline"),
        }
    }
    tokio::time::advance(Duration::from_millis(1)).await;
    // A protocol completion error sends a control Close before the RFC Close.
    // Revocation probes still reject all authority-bearing binary frames.
    let wire = read_client_frame(&mut socket).await;
    assert!(matches!(
        decode_muxed_frame(&wire).unwrap().frame,
        Frame::Close { .. }
    ));
    assert_socket_closed(&mut socket).await;
    println!(
        "partial frame removed after {}ms (configured 5000ms)",
        start.elapsed().as_millis()
    );
    server.abort();
}

/// Clean control close is not an internal error.
#[tokio::test(start_paused = true)]
async fn clean_control_close_is_not_an_internal_error() {
    let _clock = FrozenSocketTime::new().await;
    let (f, address, server) = socket_fixture().await;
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
            client_info: "close",
        },
    )
    .await;
    read_welcome(&mut socket).await;
    client_ws_send(
        &mut socket,
        0,
        &Frame::Close {
            code: 1000,
            reason: "done",
        },
    )
    .await;
    if let Some(Ok(Message::Binary(bytes))) = socket.next().await {
        assert!(
            !matches!(
                decode_muxed_frame(&bytes).unwrap().frame,
                Frame::Close { code: 1011, .. }
            ),
            "clean Close became an internal error"
        );
    }
    server.abort();
}

/// Authenticated idle socket survives the former read timeout.
#[tokio::test(start_paused = true)]
async fn authenticated_idle_socket_survives_the_former_read_timeout() {
    let _clock = FrozenSocketTime::new().await;
    let (f, address, server) = socket_fixture().await;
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
            client_info: "idle-lifetime",
        },
    )
    .await;
    read_welcome(&mut socket).await;
    tokio::time::advance(Duration::from_secs(31)).await;
    client_ws_send(
        &mut socket,
        0,
        &Frame::Ping {
            nonce: 34,
            sent_us: 0,
        },
    )
    .await;
    let wire = tokio::time::timeout(Duration::from_secs(2), read_client_frame(&mut socket))
        .await
        .unwrap();
    assert!(
        matches!(
            decode_muxed_frame(&wire).unwrap().frame,
            Frame::Pong { nonce: 34, .. }
        ),
        "healthy authenticated idle socket closed after 30 seconds"
    );
    server.abort();
}

/// Incomplete RFC message still loses authority on revocation.
#[tokio::test(start_paused = true)]
async fn incomplete_rfc_message_still_loses_authority_on_revocation() {
    use tokio_tungstenite::tungstenite::protocol::frame::{
        Frame as WebSocketFrame,
        coding::{Data, OpCode},
    };
    let _clock = FrozenSocketTime::new().await;
    let (f, address, server) = socket_fixture().await;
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
            client_info: "partial-rfc-revocation",
        },
    )
    .await;
    read_welcome(&mut socket).await;
    // A nonfinal RFC binary fragment stays hidden inside Axum's message stream.
    socket
        .send(Message::Frame(WebSocketFrame::message(
            Bytes::from_static(&[0x80]),
            OpCode::Data(Data::Binary),
            false,
        )))
        .await
        .unwrap();
    f.auth.logout(&f.session).await.unwrap();
    let next = tokio::time::timeout(Duration::from_millis(1500), socket.next()).await;
    assert!(
        next.is_ok(),
        "incomplete RFC message masked committed revocation"
    );
    assert!(
        !matches!(next.unwrap(), Some(Ok(Message::Binary(_)))),
        "revoked fragmented socket received authority-bearing output"
    );
    server.abort();
}

/// Recovery subscription updates every signed in socket.
#[tokio::test(start_paused = true)]
async fn recovery_subscription_updates_every_signed_in_socket() {
    let _clock = FrozenSocketTime::new().await;
    let (f, address, server) = socket_fixture().await;
    let now = crate::websocket::now_seconds().unwrap();
    let other_user = uuid::Uuid::new_v4().to_string();
    let other_session = random();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES (?,'other',0,'unused','other','Other')")
        .bind(&other_user).execute(&f.auth.pool).await.unwrap();
    let mut tx = f.auth.pool.begin().await.unwrap();
    insert_session(&mut tx, &other_session, &other_user, "other", now, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut devices = Vec::new();
    // Exercise the full 16-device account cap plus an independently signed-in account.
    for index in 0..17 {
        let session = if index == 16 {
            &other_session
        } else {
            &f.session
        };
        let cookie = format!("__Host-infraternal={session}");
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
                client_info: "recovery-notice",
            },
        )
        .await;
        read_welcome(&mut socket).await;
        client_ws_send(
            &mut socket,
            0,
            &Frame::Subscribe {
                sub_id: 45,
                filter_json: br#"{"topic":"auth.recovery"}"#,
            },
        )
        .await;
        let bytes = read_client_frame(&mut socket).await;
        let decoded = decode_muxed_frame(&bytes).unwrap();
        let Frame::Event {
            sub_id: 45,
            event_json,
        } = decoded.frame
        else {
            panic!("missing recovery snapshot")
        };
        assert!(serde_json::from_slice::<Value>(event_json).unwrap()["pending"].is_null());
        devices.push(socket);
    }
    let mut other = devices.pop().unwrap();
    let (_, ready) = f
        .auth
        .recovery_resume(&f.user, f.words.clone(), now)
        .await
        .unwrap();
    assert!(ready >= now + DAY);
    for socket in &mut devices {
        let bytes = read_client_frame(socket).await;
        let Frame::Event {
            sub_id: 45,
            event_json,
        } = decode_muxed_frame(&bytes).unwrap().frame
        else {
            panic!("missing start event")
        };
        assert_eq!(
            serde_json::from_slice::<Value>(event_json).unwrap()["pending"]["ready_at"],
            ready
        );
    }
    assert_other_recovery_unchanged(&mut other).await;
    f.auth.recovery_cancel(&f.session, now).await.unwrap();
    for socket in &mut devices {
        let bytes = read_client_frame(socket).await;
        let Frame::Event {
            sub_id: 45,
            event_json,
        } = decode_muxed_frame(&bytes).unwrap().frame
        else {
            panic!("missing cancel event")
        };
        assert!(serde_json::from_slice::<Value>(event_json).unwrap()["pending"].is_null());
    }
    assert_other_recovery_unchanged(&mut other).await;
    println!(
        "Recovery events: 16/16 signed-in devices received start and cancel; other account received 0 events."
    );
    server.abort();
}

/// One socket subscribes to the Mesh, enrols a host's key and receives the scoped change.
#[cfg(feature = "mesh")]
/// A browser socket enrols a host, makes a tag and adds the host to it, and the watch on the Mesh
/// sees each change. The tag member add runs inside a real admin window (#733).
#[tokio::test(start_paused = true)]
async fn mesh_calls_and_subscriptions_deliver_scoped_live_inventory() {
    // Inventory ordering does not test a deadline. Hold runtime time across
    // real I/O; dedicated expiry cases advance it and verify refusal (#118, #173).
    let clock = FrozenSocketTime::new().await;
    let (f, address, server) = socket_fixture().await;
    // Adding a tag member widens access, so it needs a tap inside the admin window (#733).
    // The fixture's tap time is a fixed future instant, which no window accepts.
    sqlx::query("UPDATE sessions SET fresh=unixepoch()")
        .execute(&f.auth.pool)
        .await
        .unwrap();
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
            client_info: "mesh-api",
        },
    )
    .await;
    read_welcome(&mut socket).await;
    client_ws_send(
        &mut socket,
        0,
        &Frame::Subscribe {
            sub_id: 72,
            filter_json: br#"{"topic":"mesh"}"#,
        },
    )
    .await;
    let snapshot = read_client_frame(&mut socket).await;
    let Frame::Event {
        sub_id: 72,
        event_json,
    } = decode_muxed_frame(&snapshot).unwrap().frame
    else {
        panic!("missing initial Mesh snapshot")
    };
    let snapshot: Value = serde_json::from_slice(event_json).unwrap();
    assert_eq!(snapshot["type"], "snapshot");
    assert_eq!(snapshot["snapshot"]["revision"], 0);
    assert_eq!(snapshot["snapshot"]["nodes"], json!([]));

    // An enrolled key names the live host it belongs to (#722).
    let host = uuid::Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0001);
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) SELECT ?,id,'rootful',0,1 FROM users WHERE owner=1 LIMIT 1")
        .bind(host.as_bytes().as_slice())
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let node_input = serde_json::to_vec(&json!({
        "name":"db-1",
        "public_key":vec![1_u8; 32],
        "host_id":host.to_string(),
    }))
    .unwrap();
    client_ws_send(
        &mut socket,
        0,
        &Frame::Call {
            call_id: 1,
            action_id: "mesh.node.enroll",
            input_json: &node_input,
        },
    )
    .await;
    let result = read_client_frame(&mut socket).await;
    let Frame::Result {
        call_id: 1,
        ok: true,
        json: result_json,
    } = decode_muxed_frame(&result).unwrap().frame
    else {
        panic!("mesh.node.enroll did not return a successful Result")
    };
    let result: Value = serde_json::from_slice(result_json).unwrap();
    let node_id = result["node_id"].as_u64().unwrap();
    assert_eq!(result["revision"], 1);
    let change = read_client_frame(&mut socket).await;
    let Frame::Event {
        sub_id: 72,
        event_json,
    } = decode_muxed_frame(&change).unwrap().frame
    else {
        panic!("mesh.node.enroll did not notify its subscriber")
    };
    let change: Value = serde_json::from_slice(event_json).unwrap();
    assert_eq!(change, json!({"type":"changed","revision":1}));

    let tag_input = serde_json::to_vec(&json!({"name":"ops"})).unwrap();
    client_ws_send(
        &mut socket,
        0,
        &Frame::Call {
            call_id: 2,
            action_id: "mesh.tag.create",
            input_json: &tag_input,
        },
    )
    .await;
    let result = read_client_frame(&mut socket).await;
    let Frame::Result {
        call_id: 2,
        ok: true,
        json: result_json,
    } = decode_muxed_frame(&result).unwrap().frame
    else {
        panic!("mesh.tag.create did not return a successful Result")
    };
    let result: Value = serde_json::from_slice(result_json).unwrap();
    assert_eq!(result["revision"], 2);
    let change = read_client_frame(&mut socket).await;
    let Frame::Event {
        sub_id: 72,
        event_json,
    } = decode_muxed_frame(&change).unwrap().frame
    else {
        panic!("mesh.tag.create did not notify its subscriber")
    };
    assert_eq!(
        serde_json::from_slice::<Value>(event_json).unwrap(),
        json!({"type":"changed","revision":2})
    );

    let member_input = serde_json::to_vec(&json!({"tag":"ops","node_id":node_id})).unwrap();
    client_ws_send(
        &mut socket,
        0,
        &Frame::Call {
            call_id: 3,
            action_id: "mesh.tag.member.add",
            input_json: &member_input,
        },
    )
    .await;
    let result = read_client_frame(&mut socket).await;
    assert!(matches!(
        decode_muxed_frame(&result).unwrap().frame,
        Frame::Result {
            call_id: 3,
            ok: true,
            ..
        }
    ));
    let change = read_client_frame(&mut socket).await;
    let Frame::Event {
        sub_id: 72,
        event_json,
    } = decode_muxed_frame(&change).unwrap().frame
    else {
        panic!("membership edit did not notify its subscriber")
    };
    assert_eq!(
        serde_json::from_slice::<Value>(event_json).unwrap(),
        json!({"type":"changed","revision":3})
    );

    let list_input = b"{}";
    client_ws_send(
        &mut socket,
        0,
        &Frame::Call {
            call_id: 4,
            action_id: "mesh.list",
            input_json: list_input,
        },
    )
    .await;
    let list = read_client_frame(&mut socket).await;
    let Frame::Result {
        call_id: 4,
        ok: true,
        json: list_json,
    } = decode_muxed_frame(&list).unwrap().frame
    else {
        panic!("mesh.list did not return a successful Result")
    };
    let list: Value = serde_json::from_slice(list_json).unwrap();
    clock.progress();
    assert_eq!(list["nodes"][0]["node"]["id"], node_id);
    assert_eq!(list["tags"][0]["members"][0], node_id);
    server.abort();
}

#[cfg(feature = "mesh")]
#[path = "socket_tests/fresh_delete.rs"]
mod fresh_delete;

/// Creating or widening access needs the browser's admin window [D333, D375 A4] (#733).
#[cfg(feature = "mesh")]
#[path = "socket_tests/access_window.rs"]
mod access_window;

#[cfg(feature = "mesh")]
#[path = "socket_tests/scale.rs"]
mod scale;

#[cfg(feature = "mesh")]
#[path = "socket_tests/review_control.rs"]
mod review_control;

#[cfg(feature = "mesh")]
#[path = "socket_tests/mesh_latency.rs"]
mod mesh_latency;
/// A fresh subscription and Pong fence expose both leaked state and queued extra events.
async fn assert_other_recovery_unchanged<S>(socket: &mut S)
where
    S: Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    client_ws_send(
        socket,
        0,
        &Frame::Subscribe {
            sub_id: 45,
            filter_json: br#"{"topic":"auth.recovery"}"#,
        },
    )
    .await;
    let wire = read_client_frame(socket).await;
    let Frame::Event {
        sub_id: 45,
        event_json,
    } = decode_muxed_frame(&wire).unwrap().frame
    else {
        panic!("missing other-account recovery snapshot");
    };
    assert!(serde_json::from_slice::<Value>(event_json).unwrap()["pending"].is_null());
    client_ws_send(
        socket,
        0,
        &Frame::Ping {
            nonce: 118,
            sent_us: 0,
        },
    )
    .await;
    let wire = read_client_frame(socket).await;
    assert!(matches!(
        decode_muxed_frame(&wire).unwrap().frame,
        Frame::Pong { nonce: 118, .. }
    ));
}

/// D29 and plugin.md section 4 require permission checks before host-wide writes reach leg B.
#[tokio::test(start_paused = true)]
async fn non_owner_without_host_configure_permission_is_refused_before_leg_b() {
    let _clock = FrozenSocketTime::new().await;
    let f = fixture().await;
    // Keep the real unlocked session but remove owner authority. No role grant exists.
    sqlx::query("UPDATE users SET owner=0 WHERE id=?")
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
    .with_plugin_descriptors(HOST_FACTS_DESCRIPTORS);
    let app = crate::websocket::router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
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
            client_info: "permission-fixture",
        },
    )
    .await;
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
            client_info: "permission-fixture",
        },
    )
    .await;
    read_welcome(&mut browser).await;
    client_ws_send(
        &mut browser,
        0,
        &Frame::Call {
            call_id: 144,
            action_id: "host.facts.configure",
            input_json: br#"{"enabled":false}"#,
        },
    )
    .await;
    let forwarded = tokio::select! {
        wire = read_leg_b_frame(&mut peer, &mut receive) => {
            let wire = wire.unwrap();
            matches!(decode_muxed_frame(&wire).unwrap().frame, Frame::Call { action_id: "host.facts.configure", .. })
        }
        wire = read_client_frame(&mut browser) => {
            assert!(matches!(decode_muxed_frame(&wire).unwrap().frame, Frame::Result { call_id: 144, ok: false, .. }));
            false
        }
        () = tokio::time::sleep(Duration::from_secs(5)) => panic!("configure was not refused"),
    };
    server.abort();
    assert!(
        !forwarded,
        "host-wide configuration reached leg B without owner authority or a permission grant"
    );
}
/// #835: the generic browser plugin call refuses `fresh_passkey` actions before the agent.
#[path = "socket_tests/fresh_plugin_call.rs"]
mod fresh_plugin_call;
/// D432 governed Publish removal window and dispatch tests.
#[cfg(feature = "proxy")]
#[path = "socket_tests/publish_window.rs"]
mod publish_window;

#[cfg(feature = "mesh")]
#[path = "socket_tests/review_subscription_refusal.rs"]
mod review_subscription_refusal;

#[cfg(feature = "mesh")]
#[path = "socket_tests/review_fresh_wait.rs"]
mod review_fresh_wait;

#[cfg(feature = "mesh")]
#[path = "socket_tests/review_liveness.rs"]
mod review_liveness;

#[cfg(feature = "mesh")]
#[path = "socket_tests/plugin_lifecycle.rs"]
mod plugin_lifecycle;
#[cfg(not(feature = "mesh"))]
#[path = "socket_tests/plugin_no_features.rs"]
mod plugin_no_features;

#[cfg(feature = "mesh")]
#[path = "socket_tests/claude_review_visible_liveness.rs"]
mod claude_review_visible_liveness;

#[path = "socket_tests/terminal_exit.rs"]
mod terminal_exit;

#[path = "socket_tests/session_gone.rs"]
mod session_gone;

#[path = "socket_tests/authority_stall_soak.rs"]
mod authority_stall_soak;
#[cfg(feature = "desktop")]
#[path = "socket_tests/native_plugin.rs"]
mod native_plugin;

/// Unanswered login preparation keeps control socket responsive.
#[cfg(feature = "ssh")]
#[tokio::test]
async fn unanswered_login_preparation_keeps_control_socket_responsive() {
    let f = fixture().await;
    let (local, mut peer) = UnixStream::pair().unwrap();
    let (observed, preparation) = tokio::sync::oneshot::channel();
    let stub = tokio::spawn(async move {
        let mut receive = BytesMut::new();
        read_leg_b_frame(&mut peer, &mut receive).await.unwrap();
        leg_b_send(
            &mut peer,
            0,
            &Frame::Hello {
                version: 1,
                caps: 0,
                client_info: "login-stall-fixture",
            },
        )
        .await;
        let wire = read_leg_b_frame(&mut peer, &mut receive).await.unwrap();
        assert!(matches!(
            decode_muxed_frame(&wire).unwrap().frame,
            Frame::Call {
                action_id: "terminal.login.prepare",
                ..
            }
        ));
        observed.send(()).unwrap();
        // Keep the transport alive without answering this preparation call.
        let _ = read_leg_b_frame(&mut peer, &mut receive).await;
    });
    let state = crate::websocket::WebSocketState::new(
        f.auth.clone(),
        f.auth.pool.clone(),
        EmbeddedAgent::from_test_socket(local),
    )
    .await
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, crate::websocket::router(state))
            .await
            .unwrap();
    });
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
            client_info: "login-preparation",
        },
    )
    .await;
    read_welcome(&mut socket).await;
    tokio::time::timeout(Duration::from_secs(2), preparation)
        .await
        .unwrap()
        .unwrap();
    client_ws_send(
        &mut socket,
        0,
        &Frame::Ping {
            nonce: 172,
            sent_us: 0,
        },
    )
    .await;
    let response =
        tokio::time::timeout(Duration::from_secs(1), read_client_frame(&mut socket)).await;
    server.abort();
    stub.abort();
    let wire = response.expect("stalled login preparation blocked socket control");
    assert!(matches!(
        decode_muxed_frame(&wire).unwrap().frame,
        Frame::Pong { nonce: 172, .. }
    ));
}
#[path = "socket_tests/restart_open_liveness_review.rs"]
mod restart_open_liveness_review;
#[path = "socket_tests/review_authority_retry.rs"]
mod review_authority_retry;
#[path = "socket_tests/review_input_credit.rs"]
mod review_input_credit;
#[path = "socket_tests/transient_authority_stall.rs"]
mod transient_authority_stall;

#[cfg(feature = "remote")]
#[path = "socket_tests/close_logging.rs"]
mod close_logging;

#[cfg(feature = "remote")]
#[path = "socket_tests/review_close_log.rs"]
mod review_close_log;

#[path = "socket_tests/review_mobile_visibility.rs"]
mod review_mobile_visibility;

/// A stale Resume is welcomed fresh on the same socket, and an attach sent behind it reaches the fresh writer (#569).
#[path = "socket_tests/stale_resume.rs"]
mod stale_resume;

#[cfg(all(feature = "canvas", feature = "mesh"))]
#[path = "socket_tests/canvas.rs"]
mod canvas;

/// Encrypted workspace saves and restores over the real control link.
#[cfg(all(feature = "mesh", feature = "secrets"))]
#[path = "socket_tests/workspace.rs"]
mod workspace;

#[path = "socket_tests/review_authority_cap.rs"]
mod review_authority_cap;

#[cfg(feature = "remote")]
#[path = "socket_tests/review_busy_wake.rs"]
mod review_busy_wake;

#[path = "socket_tests/per_account_revocation.rs"]
mod per_account_revocation;

#[path = "socket_tests/review_account_scope.rs"]
mod review_account_scope;

/// Recovery completion notice precedes signed out socket.
#[tokio::test(start_paused = true)]
async fn recovery_completion_notice_precedes_signed_out_socket() {
    let _clock = FrozenSocketTime::new().await;
    for subscribed in [false, true] {
        let (f, address, server) = socket_fixture().await;
        let now = crate::websocket::now_seconds().unwrap();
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
                client_info: "recovery-completion",
            },
        )
        .await;
        read_welcome(&mut socket).await;
        if subscribed {
            client_ws_send(
                &mut socket,
                0,
                &Frame::Subscribe {
                    sub_id: 45,
                    filter_json: br#"{"topic":"auth.recovery"}"#,
                },
            )
            .await;
            read_client_frame(&mut socket).await;
        }
        let (token, now) = f
            .auth
            .recovery_start_with_session(&f.user, f.words.clone(), Some(&f.session), now)
            .await
            .unwrap();
        if subscribed {
            read_client_frame(&mut socket).await;
        }
        let start = f.auth.legacy_ready(&token, now).await.unwrap();
        finish_replacement(&f, &start, &Software::new(), now).await;
        let close = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match socket.next().await {
                    Some(Ok(Message::Close(frame))) => break frame,
                    Some(Ok(Message::Ping(data))) => {
                        socket.send(Message::Pong(data)).await.unwrap();
                    }
                    Some(Ok(_)) => {}
                    other => panic!("socket ended before completion notice: {other:?}"),
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(
            close.as_ref().map(|frame| frame.reason.as_ref()),
            Some("recovery completed")
        );
        assert!(f.auth.session(&f.session, now).await.is_err());
        server.abort();
    }
}

/// The Inbox watch precedes its first read and delivers device changes only to
/// authorized subscribers. A new connection gets a fresh read even
/// if nothing changed while it was disconnected.
#[tokio::test(start_paused = true)]
async fn inbox_waiting_devices_refresh_only_approvers_and_resync_on_reconnect() {
    let _clock = FrozenSocketTime::new().await;
    let (f, address, server) = socket_fixture().await;
    let now = crate::websocket::now_seconds().unwrap();
    let member = Uuid::new_v4().to_string();
    let member_session = random();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES (?,'member',0,'unused','member','Member')")
        .bind(&member).execute(&f.auth.pool).await.unwrap();
    let mut tx = f.auth.pool.begin().await.unwrap();
    insert_session(&mut tx, &member_session, &member, "member", now, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let subscribe = |token: String| async move {
        let cookie = format!("__Host-infraternal={token}");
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
                client_info: "inbox-test",
            },
        )
        .await;
        read_welcome(&mut socket).await;
        client_ws_send(
            &mut socket,
            0,
            &Frame::Subscribe {
                sub_id: 73,
                filter_json: br#"{"topic":"auth.device-waiting"}"#,
            },
        )
        .await;
        socket
    };
    let assert_refresh = |wire: Bytes| {
        assert!(matches!(
            decode_muxed_frame(&wire).unwrap().frame,
            Frame::Event {
                sub_id: 73,
                event_json: b"{}"
            }
        ));
    };
    let mut owner = subscribe(f.session.clone()).await;
    let mut other = subscribe(member_session).await;
    assert_refresh(read_client_frame(&mut owner).await);
    assert_refresh(read_client_frame(&mut other).await);
    for approve in [true, false] {
        let start = f
            .auth
            .device_join_start(
                "iphone",
                super::super::devices::JoinMachineRequest {
                    host_id: Uuid::new_v4(),
                    hostname: "iphone".into(),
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
        assert_refresh(read_client_frame(&mut owner).await);
        let list = f.auth.device_waiting(&f.session, now).await.unwrap();
        assert_eq!(list["devices"].as_array().unwrap().len(), 1);
        let code = str_field(&start, "user_code");
        if approve {
            f.auth.device_inspect(&f.session, code, now).await.unwrap();
            f.auth
                .approve_without_passkey_for_tests(&f.session, code, now)
                .await
                .unwrap();
        } else {
            for _ in 0..super::super::devices::JOIN_INSPECTIONS {
                f.auth.device_inspect(&f.session, code, now).await.unwrap();
            }
        }
        assert_refresh(read_client_frame(&mut owner).await);
        assert_eq!(
            f.auth.device_waiting(&f.session, now).await.unwrap()["devices"],
            json!([])
        );
    }
    client_ws_send(
        &mut other,
        0,
        &Frame::Ping {
            nonce: 73,
            sent_us: 0,
        },
    )
    .await;
    let wire = read_client_frame(&mut other).await;
    assert!(matches!(
        decode_muxed_frame(&wire).unwrap().frame,
        Frame::Pong { nonce: 73, .. }
    ));
    drop(owner);
    let mut reconnect = subscribe(f.session.clone()).await;
    assert_refresh(read_client_frame(&mut reconnect).await);
    server.abort();
}
