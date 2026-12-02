//! Real authenticated WebSocket coverage for encrypted workspace save and restore.

use super::*;
use infraternal_plugin_secrets::{
    unlock::AccountDek,
    workspace::{SAVE_ACTION, SaveRequest, SaveResult, StateEvent, WorkspaceKey},
};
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
async fn connect(address: SocketAddr, session: &str) -> WorkspaceSocket {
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
            client_info: "workspace-test",
        },
    )
    .await;
    read_welcome(&mut socket).await;
    socket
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
    let (f, path) = workspace_fixture().await;
    let (f, address, server) = socket_fixture_from_fixture(f, Some(Duration::from_secs(10))).await;
    let mut writer = connect(address, &f.session).await;
    let mut viewer = connect(address, &f.session).await;
    assert!(subscribe(&mut viewer, 9).await.0.envelope.is_none());
    let dek = AccountDek::from_bytes(f.dek);
    let key = WorkspaceKey::new(&f.user, &dek).unwrap();
    let mut head = None;
    let mut save_us = Vec::new();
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
    let incarnation = crate::auth::session_incarnation(&f.session);

    for id in 1..=128 {
        let start = std::time::Instant::now();
        let envelope = key.seal(head, &document).unwrap();
        let checkpoint = envelope.checkpoint().unwrap();
        let input = serde_json::to_vec(&SaveRequest {
            session_incarnation: incarnation.clone(),
            envelope,
        })
        .unwrap();
        let (ok, reply) = plugin_lifecycle::exchange(&mut writer, id, SAVE_ACTION, &input).await;
        assert!(ok);
        assert_eq!(
            serde_json::from_value::<SaveResult>(reply).unwrap(),
            SaveResult::Saved { checkpoint }
        );
        let (event, size) = read_workspace(&mut viewer, 9).await;
        let (received, opened) = key.open(&event.envelope.unwrap()).unwrap();
        assert_eq!(received, checkpoint);
        assert_eq!(*opened, document);
        save_us.push(start.elapsed().as_micros());

        let start = std::time::Instant::now();
        // A replacement subscription uses the same initial restore path as a new device.
        let (event, _) = subscribe(&mut viewer, 9).await;
        assert_eq!(key.open(&event.envelope.unwrap()).unwrap().0, checkpoint);
        restore_us.push(start.elapsed().as_micros());
        bytes = (input.len(), size);
        head = Some(checkpoint);
    }
    let mut restored = connect(address, &f.session).await;
    assert_eq!(
        key.open(&subscribe(&mut restored, 9).await.0.envelope.unwrap())
            .unwrap()
            .0
            .revision,
        128
    );
    // A signed-in idle subscriber receives no workspace frames as time advances.
    // sleep: observe a one-second idle window on the real socket.
    let idle = tokio::time::timeout(Duration::from_secs(1), restored.next()).await;
    assert!(idle.is_err());
    save_us.sort_unstable();
    restore_us.sort_unstable();
    let p99 = (save_us.len() * 99).div_ceil(100) - 1;
    eprintln!(
        "WORKSPACE_SOCKET samples={} document_bytes={} save_and_push_p99_us={} restore_p99_us={} save_json_bytes={} push_wire_bytes={} idle_frames_1s=0",
        save_us.len(),
        document.len(),
        save_us[p99],
        restore_us[p99],
        bytes.0,
        bytes.1
    );

    drop((writer, viewer, restored));
    server.abort();
    let _ = server.await;
    f.auth.close_database().await;
    f.auth.pool.close().await;
    std::fs::remove_file(path).unwrap();
}
