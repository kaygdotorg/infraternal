//! Real authenticated WebSocket coverage for encrypted workspace save and restore.

// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use infraternal_plugin_secrets::{
    unlock::AccountDek,
    workspace::{
        MAX_WORKSPACE_BYTES, SAVE_ACTION, SaveRequest, SaveResult, StateEvent, WorkspaceKey,
        sync::{JournalStamp, JournalStorage, Sync},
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

/// Expiry removes both workspace save authority and the live subscription.
#[tokio::test]
async fn workspace_socket_expiry_refuses_save_and_closes_subscription() {
    let _serial = SERIAL.lock().await;
    let (f, path) = workspace_fixture().await;
    let (f, address, server) = socket_fixture_with_tcp(f, None, true).await;
    let (mut socket, incarnation) = connect(address, &f.session).await;
    let dek = AccountDek::from_bytes(f.dek);
    let key = WorkspaceKey::new(&f.user, &dek).unwrap();
    let first = key.seal(None, b"before expiry").unwrap();
    let checkpoint = first.checkpoint().unwrap();
    let input = serde_json::to_vec(&SaveRequest {
        session_incarnation: incarnation.clone(),
        envelope: first,
    })
    .unwrap();
    assert!(
        plugin_lifecycle::exchange(&mut socket, 1, SAVE_ACTION, &input)
            .await
            .0
    );
    let (event, _) = subscribe(&mut socket, 9).await;
    assert_eq!(event.envelope.unwrap().checkpoint().unwrap(), checkpoint);

    sqlx::query("UPDATE sessions SET expires=1 WHERE user_id=?")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let input = serde_json::to_vec(&SaveRequest {
        session_incarnation: incarnation,
        envelope: key.seal(Some(checkpoint), b"after expiry").unwrap(),
    })
    .unwrap();
    client_ws_send(
        &mut socket,
        0,
        &Frame::Call {
            call_id: 2,
            action_id: SAVE_ACTION,
            input_json: &input,
        },
    )
    .await;
    tokio::time::timeout(
        Duration::from_secs(5),
        review_mobile_visibility::closes_without_application_data(&mut socket),
    )
    .await
    .expect("expired workspace socket stayed open");
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM workspace_heads WHERE user_id=?")
        .bind(&f.user)
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(revision, 1, "expired workspace socket changed the head");

    drop(socket);
    server.abort();
    let _ = server.await;
    f.auth.close_database().await;
    f.auth.pool.close().await;
    std::fs::remove_file(path).unwrap();
}

/// Time durable acknowledgment and viewer delivery with interleaved storage orders.
#[tokio::test]
async fn workspace_full_save_includes_local_durability() {
    let _serial = SERIAL.lock().await;
    measure_full_save().await;
}

/// Filesystem-backed timing stand-in for a protected slot, in an isolated directory.
struct DiskJournal(std::path::PathBuf);

impl DiskJournal {
    /// Write and sync one file, then sync its directory entry.
    fn write(&self, name: &str, value: &[u8]) -> std::io::Result<()> {
        use std::io::Write as _;
        let mut file = std::fs::File::create(self.0.join(name))?;
        file.write_all(value)?;
        file.sync_all()?;
        std::fs::File::open(&self.0)?.sync_all()
    }

    /// Rename within the fixture and durably commit the new directory entry.
    fn replace(&self, from: &str, to: &str) -> std::io::Result<()> {
        std::fs::rename(self.0.join(from), self.0.join(to))?;
        std::fs::File::open(&self.0)?.sync_all()
    }
}

impl JournalStorage for DiskJournal {
    type Error = std::io::Error;

    fn stage(&mut self, sealed: &str) -> std::io::Result<()> {
        self.write("staged", sealed.as_bytes())
    }

    fn pin(&mut self, stamp: JournalStamp) -> std::io::Result<()> {
        let bytes = serde_json::to_vec(&stamp)?;
        self.write("pin.tmp", &bytes)?;
        self.replace("pin.tmp", "pin")
    }

    fn promote(&mut self) -> std::io::Result<()> {
        self.replace("staged", "journal")
    }
}

/// Use a real workspace client and socket, with actual file and directory syncs.
async fn measure_full_save() {
    const SAMPLES: usize = 128;

    let (f, path) = workspace_fixture().await;
    let (f, address, server) =
        socket_fixture_with_tcp(f, Some(Duration::from_secs(10)), true).await;
    let (mut socket, incarnation) = connect(address, &f.session).await;
    let (mut viewer, _) = connect(address, &f.session).await;
    subscribe(&mut viewer, 9).await;
    let fixture = infraternal_test_support::SocketTempDir::new("workspace.sock").unwrap();
    let mut sync = Sync::new().unwrap();
    let dek = AccountDek::from_bytes(f.dek);
    let key = WorkspaceKey::new(&f.user, &dek).unwrap();
    let apply = |layout: &mut String, edit: &String| {
        layout.clone_from(edit);
        Ok(())
    };
    let mut orders: [[Vec<u128>; 7]; 2] =
        std::array::from_fn(|_| std::array::from_fn(|_| Vec::with_capacity(SAMPLES)));
    for sample in 0..2 * SAMPLES {
        // Reverse the order every pair to balance the position within each pair.
        let pin_before_promote = sample % 4 == 1 || sample % 4 == 2;
        let id = u32::try_from(sample + 1).unwrap();
        let start = Instant::now();
        sync.queue("x".repeat(4096)).unwrap();
        let envelope = sync.prepare(&key, apply).unwrap().unwrap();
        let journal = sync.journal(&key).unwrap();
        let sealed = Instant::now();
        let checkpoint = envelope.checkpoint().unwrap();
        let mut disk = DiskJournal(fixture.to_path_buf());
        let (durability, pin, ack, ready) = tokio::task::spawn_blocking(move || {
            let start = Instant::now();
            let mut measured = TimedJournal {
                disk: &mut disk,
                pin: None,
            };
            if pin_before_promote {
                journal.commit(&mut measured).unwrap();
            } else {
                measured.stage(&journal.sealed).unwrap();
                measured.promote().unwrap();
                measured.pin(journal.stamp).unwrap();
            }
            let ready = Instant::now();
            let (pin, ack) = measured.pin.unwrap();
            (ready - start, pin, ack, ready)
        })
        .await
        .unwrap();
        let input = serde_json::to_vec(&SaveRequest {
            session_incarnation: incarnation.clone(),
            envelope,
        })
        .unwrap();
        let sent = Instant::now();
        let ((ok, reply), (event, _)) = tokio::join!(
            plugin_lifecycle::exchange(&mut socket, id, SAVE_ACTION, &input),
            read_workspace(&mut viewer, 9),
        );
        assert!(ok);
        assert_eq!(
            serde_json::from_value::<SaveResult>(reply).unwrap(),
            SaveResult::Saved { checkpoint }
        );
        if sample == 0 {
            // This fixture creates the account and holds its locally sealed root.
            sync.accept_initial_from::<String>(&key, event.envelope, checkpoint)
                .unwrap();
        } else {
            sync.accept::<String>(&key, event.envelope).unwrap();
        }
        assert_eq!(sync.checkpoint(), Some(checkpoint));
        // The task completes promotion before the next iteration can stage.
        for (samples, duration) in orders[usize::from(pin_before_promote)].iter_mut().zip([
            sealed - start,
            durability,
            pin,
            ack - start,
            ready - ack,
            sent.elapsed(),
            start.elapsed(),
        ]) {
            samples.push(duration.as_micros());
        }
    }
    for (order, stages) in orders.into_iter().enumerate() {
        let [seal, durability, pin, ack, reuse, network, total] = stages.map(|mut samples| {
            assert_eq!(samples.len(), SAMPLES);
            samples.sort_unstable();
            samples[(SAMPLES * 99).div_ceil(100) - 1]
        });
        let pin_before_promote = order == 1;
        eprintln!(
            "WORKSPACE_FULL_SAVE samples={SAMPLES} layout_bytes=4096 pin_before_promote={pin_before_promote} prepare_and_seal_p99_us={seal} durability_p99_us={durability} pin_p99_us={pin} durable_ack_p99_us={ack} ack_to_slot_ready_p99_us={reuse} socket_and_accept_p99_us={network} total_p99_us={total}"
        );
    }
    drop((socket, viewer));
    server.abort();
    let _ = server.await;
    f.auth.close_database().await;
    f.auth.pool.close().await;
    std::fs::remove_file(path).unwrap();
}

/// Measure the protected-slot write separately within the durability stage.
struct TimedJournal<'a> {
    /// Real filesystem fixture.
    disk: &'a mut DiskJournal,
    /// Duration of the stamp write and the instant at which it is durable.
    pin: Option<(Duration, Instant)>,
}

impl JournalStorage for TimedJournal<'_> {
    type Error = std::io::Error;

    fn stage(&mut self, sealed: &str) -> std::io::Result<()> {
        self.disk.stage(sealed)
    }

    fn pin(&mut self, stamp: JournalStamp) -> std::io::Result<()> {
        let start = Instant::now();
        self.disk.pin(stamp)?;
        let ack = Instant::now();
        self.pin = Some((ack - start, ack));
        Ok(())
    }

    fn promote(&mut self) -> std::io::Result<()> {
        self.disk.promote()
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
