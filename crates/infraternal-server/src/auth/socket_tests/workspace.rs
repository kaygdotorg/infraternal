//! Real authenticated WebSocket coverage for encrypted workspace save and restore.

// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use infraternal_plugin_secrets::{
    unlock::AccountDek,
    workspace::{
        MAX_WORKSPACE_BYTES, SAVE_ACTION, SaveRequest, SaveResult, StateEvent, WorkspaceKey,
    },
};
use std::time::Instant;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

/// Socket used by the normal browser-style authenticated control protocol.
type WorkspaceSocket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

/// Use real registration and file-backed SQLite so the normal runtime wires the plugin.
async fn workspace_fixture() -> (Fixture, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("workspace-socket-{}.db", Uuid::new_v4()));
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true)
                .foreign_keys(true)
                .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
                .busy_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap();
    let (auth, token) = empty_with_pool(pool).await;
    (fixture_with_bootstrap(auth, token).await, path)
}

/// Complete the normal control-link admission with the registered login.
async fn connect(address: SocketAddr, session: &str) -> (WorkspaceSocket, String) {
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
            caps: infraternal_protocol::LAYOUT_SESSION_INCARNATION_CAPABILITY,
            client_info: "workspace-test",
        },
    )
    .await;
    let wire = read_client_frame(&mut socket).await;
    let Frame::Welcome {
        session_incarnation: Some(incarnation),
        ..
    } = decode_muxed_frame(&wire).unwrap().frame
    else {
        panic!("workspace client needs the Welcome incarnation");
    };
    (socket, incarnation.to_owned())
}

/// Subscribe on the normal control link and receive the latest head.
async fn subscribe(socket: &mut WorkspaceSocket, sub_id: u32) -> (StateEvent, usize) {
    client_ws_send(
        socket,
        0,
        &Frame::Subscribe {
            sub_id,
            filter_json: br#"{"topic":"workspace.state"}"#,
        },
    )
    .await;
    read_workspace(socket, sub_id).await
}

/// Decode an account-scoped event and measure the control bytes actually read.
async fn read_workspace(socket: &mut WorkspaceSocket, id: u32) -> (StateEvent, usize) {
    let wire = read_client_frame(socket).await;
    let Frame::Event { sub_id, event_json } = decode_muxed_frame(&wire).unwrap().frame else {
        panic!("expected workspace event");
    };
    assert_eq!(id, sub_id);
    (serde_json::from_slice(event_json).unwrap(), wire.len())
}

/// Run the fixture through a real link and report p99 for save and restore.
#[tokio::test]
async fn workspace_real_socket_save_restore_and_push() {
    let _serial = SERIAL.lock().await;
    for nodelay in [false, true] {
        measure_socket(nodelay).await;
    }
}

/// Report the same fixture with Nagle enabled and with production `TCP_NODELAY`.
async fn measure_socket(nodelay: bool) {
    let (f, path) = workspace_fixture().await;
    let (f, address, server) =
        socket_fixture_with_tcp(f, Some(Duration::from_secs(10)), nodelay).await;
    let (_probe, mut commits) = crate::workspace_store::commit_probe::start(&f.user);
    let (mut writer, incarnation) = connect(address, &f.session).await;
    let (mut viewer, _) = connect(address, &f.session).await;
    client_ws_send(
        &mut viewer,
        0,
        &Frame::Subscribe {
            sub_id: 9,
            filter_json: br#"{"topic":"workspace.\u0073tate"}"#,
        },
    )
    .await;
    assert!(read_workspace(&mut viewer, 9).await.0.envelope.is_none());
    let dek = AccountDek::from_bytes(f.dek);
    let key = WorkspaceKey::new(&f.user, &dek).unwrap();
    let mut head = None;
    let mut stages: [Vec<u128>; 6] = std::array::from_fn(|_| Vec::new());
    let mut restore_us = Vec::new();
    let mut bytes = (0, 0);
    let document = vec![42; 4096];
    let invalid = SaveRequest {
        session_incarnation: "another-session".into(),
        envelope: key.seal(None, &document).unwrap(),
    };
    assert!(
        !plugin_lifecycle::exchange(
            &mut writer,
            0,
            SAVE_ACTION,
            &serde_json::to_vec(&invalid).unwrap()
        )
        .await
        .0
    );

    for id in 1..=128 {
        let start = Instant::now();
        let envelope = key.seal(head, &document).unwrap();
        let sealed = Instant::now();
        let checkpoint = envelope.checkpoint().unwrap();
        let input = serde_json::to_vec(&SaveRequest {
            session_incarnation: incarnation.clone(),
            envelope,
        })
        .unwrap();
        let sent = Instant::now();
        let ((ok, reply, ack), (event, size, pushed)) = tokio::join!(
            async {
                let (ok, reply) =
                    plugin_lifecycle::exchange(&mut writer, id, SAVE_ACTION, &input).await;
                (ok, reply, Instant::now())
            },
            async {
                let (event, size) = read_workspace(&mut viewer, 9).await;
                (event, size, Instant::now())
            },
        );
        commits.changed().await.unwrap();
        let committed = commits.borrow_and_update().unwrap();
        assert!(ok);
        assert_eq!(
            serde_json::from_value::<SaveResult>(reply).unwrap(),
            SaveResult::Saved { checkpoint }
        );
        let (received, opened) = key.open(&event.envelope.unwrap()).unwrap();
        assert_eq!(received, checkpoint);
        assert_eq!(*opened, document);
        for (samples, duration) in stages.iter_mut().zip([
            sealed - start,
            sent - sealed,
            committed - sent,
            ack - committed,
            pushed - committed,
            start.elapsed(),
        ]) {
            samples.push(duration.as_micros());
        }

        let start = Instant::now();
        // A replacement subscription uses the same initial restore path as a new device.
        let (event, _) = subscribe(&mut viewer, 9).await;
        assert_eq!(key.open(&event.envelope.unwrap()).unwrap().0, checkpoint);
        restore_us.push(start.elapsed().as_micros());
        bytes = (input.len(), size);
        head = Some(checkpoint);
    }
    let maximum = vec![7; MAX_WORKSPACE_BYTES];
    let envelope = key.seal(head, &maximum).unwrap();
    let largest_input = serde_json::to_vec(&SaveRequest {
        session_incarnation: incarnation,
        envelope,
    })
    .unwrap();
    assert!(
        plugin_lifecycle::exchange(&mut writer, 129, SAVE_ACTION, &largest_input)
            .await
            .0
    );
    let (event, largest_push) = read_workspace(&mut viewer, 9).await;
    assert_eq!(*key.open(&event.envelope.unwrap()).unwrap().1, maximum);

    let (mut restored, _) = connect(address, &f.session).await;
    assert_eq!(
        key.open(&subscribe(&mut restored, 9).await.0.envelope.unwrap())
            .unwrap()
            .0
            .revision,
        129
    );
    // A signed-in idle subscriber receives no workspace frames as time advances.
    // sleep: observe a one-second idle window on the real socket.
    let idle = tokio::time::timeout(Duration::from_secs(1), restored.next()).await;
    assert!(idle.is_err());
    restore_us.sort_unstable();
    let p99 = (restore_us.len() * 99).div_ceil(100) - 1;
    let [seal_us, json_us, commit_us, reply_us, push_us, total_us] = stages.map(|mut samples| {
        samples.sort_unstable();
        samples[p99]
    });
    eprintln!(
        "WORKSPACE_SOCKET nodelay={nodelay} samples={} document_bytes={} seal_p99_us={seal_us} json_p99_us={json_us} request_to_commit_p99_us={commit_us} commit_to_reply_p99_us={reply_us} commit_to_push_p99_us={push_us} save_and_push_p99_us={total_us} restore_p99_us={} save_json_bytes={} push_wire_bytes={} max_save_json_bytes={} max_push_wire_bytes={} idle_frames_1s=0",
        restore_us.len(),
        document.len(),
        restore_us[p99],
        bytes.0,
        bytes.1,
        largest_input.len(),
        largest_push
    );

    f.auth.logout(&f.session).await.unwrap();
    tokio::time::timeout(Duration::from_secs(15), assert_socket_closed(&mut restored))
        .await
        .unwrap();
    drop((writer, viewer, restored));
    server.abort();
    let _ = server.await;
    f.auth.close_database().await;
    f.auth.pool.close().await;
    std::fs::remove_file(path).unwrap();
}
