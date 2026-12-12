//! Tests browser control and content-free proof authority while input or SQL is blocked [128,215,265], #199.
use super::*;

/// Withhold durable input Ack after forwarding, without blocking transport reads.
async fn input_backend(mut peer: UnixStream, observed: tokio::sync::mpsc::Sender<Observed>) {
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
            client_info: "input-credit-fixture",
        },
    )
    .await;
    while let Some(wire) = read_leg_b_frame(&mut peer, &mut receive).await {
        let decoded = decode_muxed_frame(&wire).unwrap();
        match decoded.frame {
            // Withhold only durable input acknowledgment. Transport liveness
            // remains responsive while that input window is intentionally full.
            Frame::Ping { nonce, sent_us } => {
                leg_b_send(
                    &mut peer,
                    decoded.stream_id,
                    &Frame::Pong { nonce, sent_us },
                )
                .await;
            }
            Frame::AttachTerm { .. } => {
                leg_b_send(
                    &mut peer,
                    decoded.stream_id,
                    &Frame::Ack { in_seq_acked: 0 },
                )
                .await;
            }
            Frame::Input { in_seq, bytes } => {
                observed
                    .send(Observed::Input(in_seq, bytes.len()))
                    .await
                    .unwrap();
            }
            Frame::Credit { bytes: 17 } => {
                observed.send(Observed::Credit).await.unwrap();
                leg_b_send(
                    &mut peer,
                    decoded.stream_id,
                    &Frame::Ack {
                        in_seq_acked: infraternal_protocol::MAX_FRAME_LEN as u64,
                    },
                )
                .await;
            }
            Frame::Resize { cols: 91, .. } => {
                observed.send(Observed::Resize).await.unwrap();
            }
            _ => {}
        }
    }
}

/// What the fake backend saw arrive from the attachment, in order.
#[derive(Debug, PartialEq, Eq)]
enum Observed {
    /// An input with its sequence and length.
    Input(u64, usize),
    /// An output credit grant.
    Credit,
    /// A resize.
    Resize,
}

/// Exercise bounded/cancellable storage against the real Unix actor at its durable-Ack limit.
async fn saturated_handle() -> (
    crate::embedded::AttachmentHandle,
    tokio::sync::mpsc::Receiver<Observed>,
    tokio::sync::mpsc::Receiver<crate::embedded::TerminalOutput>,
    tokio::task::JoinHandle<()>,
) {
    let (socket, peer) = UnixStream::pair().unwrap();
    let agent = EmbeddedAgent::from_test_socket(socket);
    let (observed, mut inputs) = tokio::sync::mpsc::channel(4);
    let backend = tokio::spawn(input_backend(peer, observed));
    let attachment = agent.attach([71; 16], 0, 0, 2).await.unwrap();
    let (handle, output) = attachment.split();
    let half = infraternal_protocol::MAX_FRAME_LEN / 2;
    let bytes = vec![b'x'; half];
    for sequence in [0, half as u64] {
        handle
            .send_frame(input_wire(sequence, &bytes))
            .await
            .unwrap();
        assert_eq!(
            inputs.recv().await.unwrap(),
            Observed::Input(sequence, half)
        );
    }
    (handle, inputs, output, backend)
}

/// Encode actual leg-A wire storage, so the byte bound includes framing overhead.
fn input_wire(sequence: u64, bytes: &[u8]) -> bytes::Bytes {
    let mut wire = Vec::new();
    encode_muxed_frame_into(
        1,
        &Frame::Input {
            in_seq: sequence,
            bytes,
        },
        &mut wire,
    )
    .unwrap();
    wire.into()
}

#[tokio::test]
async fn pending_browser_input_counts_against_slots_and_cancels_on_drop() {
    let (handle, mut inputs, _output, backend) = saturated_handle().await;
    let (output, _events) = tokio::sync::mpsc::channel(4);
    let queue = crate::websocket_input::InputQueue::new(handle.clone(), 1, output);
    let sequence = infraternal_protocol::MAX_FRAME_LEN as u64;
    for offset in 0..8 {
        queue.enqueue(input_wire(sequence + offset, b"z")).unwrap();
    }
    tokio::task::yield_now().await;
    assert!(queue.enqueue(input_wire(sequence + 8, b"z")).is_err());
    drop(queue);
    // Abort is observed before releasing credit: pending and buffered writes
    // must never outlive their browser attachment.
    tokio::task::yield_now().await;
    let mut credit = Vec::new();
    encode_muxed_frame_into(1, &Frame::Credit { bytes: 17 }, &mut credit).unwrap();
    handle.send_frame(credit.into()).await.unwrap();
    assert_eq!(inputs.recv().await.unwrap(), Observed::Credit);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), inputs.recv())
            .await
            .is_err()
    );
    backend.abort();
}

/// Pending browser input is bounded by wire bytes: two half-frame inputs fill the queue and the
/// next is refused rather than buffered.
#[tokio::test]
async fn pending_browser_input_has_a_wire_byte_bound() {
    let (handle, _inputs, _output, backend) = saturated_handle().await;
    let (output, _events) = tokio::sync::mpsc::channel(4);
    let queue = crate::websocket_input::InputQueue::new(handle, 1, output);
    let half = infraternal_protocol::MAX_FRAME_LEN / 2;
    let bytes = vec![b'x'; half];
    let sequence = infraternal_protocol::MAX_FRAME_LEN as u64;
    queue.enqueue(input_wire(sequence, &bytes)).unwrap();
    queue
        .enqueue(input_wire(sequence + half as u64, &bytes))
        .unwrap();
    tokio::task::yield_now().await;
    assert!(
        queue
            .enqueue(input_wire(sequence + 2 * half as u64, &bytes))
            .is_err()
    );
    drop(queue);
    backend.abort();
}

/// A cached content-free proof must neither renew idle authority nor poll a busy database.
#[tokio::test]
async fn idle_server_probes_do_not_renew_session_authority() {
    let f = fixture().await;
    let (socket, _peer) = UnixStream::pair().unwrap();
    let state = crate::websocket::WebSocketState::new(
        f.auth.clone(),
        f.auth.pool.clone(),
        EmbeddedAgent::from_test_socket(socket),
    )
    .await
    .unwrap()
    .with_authority_read_timeout(Duration::from_millis(50));
    let expiry = crate::websocket::now_seconds().unwrap() + 600;
    sqlx::query("UPDATE sessions SET expires=? WHERE token_hash=?")
        .bind(expiry)
        .bind(hash(&f.session))
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let mut authority = crate::websocket::probe_authority::Lease::new(&state, &f.user, &f.session)
        .await
        .unwrap();
    let after: i64 = sqlx::query_scalar("SELECT expires FROM sessions WHERE token_hash=?")
        .bind(hash(&f.session))
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(
        after, expiry,
        "idle server proofs renewed session authority"
    );
    let held = f.auth.pool.acquire().await.unwrap();
    for _ in 0..128 {
        assert!(
            authority
                .run(&state, &f.user, &f.session, async { Ok::<(), ()>(()) })
                .await
                .is_ok(),
            "content-free proofs polled SQLite"
        );
    }
    drop(held);
}

/// A committed logout cancels an already waiting proof before its write can resume.
#[tokio::test]
async fn idle_probe_authority_cancels_waiting_write_on_committed_revocation() {
    let f = fixture().await;
    let (socket, _peer) = UnixStream::pair().unwrap();
    let state = std::sync::Arc::new(
        crate::websocket::WebSocketState::new(
            f.auth.clone(),
            f.auth.pool.clone(),
            EmbeddedAgent::from_test_socket(socket),
        )
        .await
        .unwrap()
        .with_authority_read_timeout(Duration::from_secs(2)),
    );
    let mut authority = crate::websocket::probe_authority::Lease::new(&state, &f.user, &f.session)
        .await
        .unwrap();
    let entered = std::sync::Arc::new(tokio::sync::Notify::new());
    let release = std::sync::Arc::new(tokio::sync::Notify::new());
    let wrote = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker = {
        let state = state.clone();
        let entered = entered.clone();
        let release = release.clone();
        let wrote = wrote.clone();
        let user = f.user.clone();
        let token = f.session.clone();
        tokio::spawn(async move {
            authority
                .run(&state, &user, &token, async {
                    entered.notify_one();
                    release.notified().await;
                    wrote.store(true, std::sync::atomic::Ordering::Relaxed);
                    Ok(())
                })
                .await
        })
    };
    entered.notified().await;
    f.auth.logout(&f.session).await.unwrap();
    release.notify_one();
    assert!(
        tokio::time::timeout(Duration::from_secs(3), worker)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert!(!wrote.load(std::sync::atomic::Ordering::Relaxed));
}

/// A cached deadline must reread authorized renewal before it closes an active socket.
#[tokio::test(start_paused = true)]
async fn idle_probe_authority_refreshes_expiry_after_authorized_activity() {
    use futures_util::FutureExt;
    let _clock = FrozenSocketTime::new().await;
    let f = fixture().await;
    let (socket, _peer) = UnixStream::pair().unwrap();
    let state = crate::websocket::WebSocketState::new(
        f.auth.clone(),
        f.auth.pool.clone(),
        EmbeddedAgent::from_test_socket(socket),
    )
    .await
    .unwrap()
    .with_authority_read_timeout(Duration::from_secs(2));
    let now = crate::websocket::now_seconds().unwrap();
    sqlx::query("UPDATE sessions SET expires=? WHERE token_hash=?")
        .bind(now + 5)
        .bind(hash(&f.session))
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let mut authority = crate::websocket::probe_authority::Lease::new(&state, &f.user, &f.session)
        .await
        .unwrap();
    f.auth.renewal(&f.session, &f.user, ()).await;
    let renewed: i64 = sqlx::query_scalar("SELECT expires FROM sessions WHERE token_hash=?")
        .bind(hash(&f.session))
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert!(renewed > now + 5);
    tokio::time::advance(Duration::from_secs(6)).await;
    authority
        .run(&state, &f.user, &f.session, async { Ok::<(), ()>(()) })
        .await
        .unwrap();
    let held = f.auth.pool.acquire().await.unwrap();
    assert!(
        authority
            .run(&state, &f.user, &f.session, async { Ok::<(), ()>(()) })
            .now_or_never()
            .unwrap()
            .is_ok(),
        "renewed expiry was not cached"
    );
    drop(held);
}

/// Incoming content-free proofs keep the real socket responsive without renewing or polling SQL.
#[tokio::test]
async fn idle_browser_probes_do_not_renew_or_poll_session_authority() {
    let (f, address, server) =
        socket_fixture_from_fixture(fixture().await, Some(Duration::from_secs(5))).await;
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
            client_info: "idle-proof-fixture",
        },
    )
    .await;
    read_welcome(&mut socket).await;
    let expiry = crate::websocket::now_seconds().unwrap() + 600;
    sqlx::query("UPDATE sessions SET expires=? WHERE token_hash=?")
        .bind(expiry)
        .bind(hash(&f.session))
        .execute(&f.auth.pool)
        .await
        .unwrap();
    client_ws_send(
        &mut socket,
        0,
        &Frame::Ping {
            nonce: 200,
            sent_us: 200,
        },
    )
    .await;
    let wire = read_client_frame(&mut socket).await;
    assert!(matches!(
        decode_muxed_frame(&wire).unwrap().frame,
        Frame::Pong {
            nonce: 200,
            sent_us: 200
        }
    ));
    let after: i64 = sqlx::query_scalar("SELECT expires FROM sessions WHERE token_hash=?")
        .bind(hash(&f.session))
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(
        after, expiry,
        "idle browser proofs renewed session authority"
    );
    // With no attachments there are no server-generated probes. Every response
    // below therefore exercises the incoming browser proof path specifically.
    let held = f.auth.pool.acquire().await.unwrap();
    for nonce in 201..209 {
        client_ws_send(
            &mut socket,
            0,
            &Frame::Ping {
                nonce,
                sent_us: nonce,
            },
        )
        .await;
        let wire = read_client_frame(&mut socket).await;
        assert!(matches!(decode_muxed_frame(&wire).unwrap().frame,
            Frame::Pong { nonce: got, sent_us } if got == nonce && sent_us == nonce));
    }
    drop(held);
    server.abort();
}
