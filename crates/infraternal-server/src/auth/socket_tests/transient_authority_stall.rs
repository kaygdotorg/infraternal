//! A slow authority read is not a refusal (#146). One SQLite read that misses its
//! deadline holds the socket's work and is retried within a bounded wait; frames
//! queued meanwhile are answered in order. A stall past that wait still closes.
use super::*;

/// The fixture pool has one SQLite connection: holding it stalls every authority
/// read for exactly as long as the test chooses, without revoking the login.
async fn welcomed_with_short_reads(
    label: &str,
) -> (
    Fixture,
    tokio::task::JoinHandle<()>,
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
) {
    let (f, address, server) =
        socket_fixture_from_fixture(fixture().await, Some(Duration::from_millis(25))).await;
    let cookie = format!("__Host-infraternal-session-0-1={}", f.session);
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
            client_info: label,
        },
    )
    .await;
    read_welcome(&mut socket).await;
    (f, server, socket)
}

/// Transport pings are answered without SQL (D265); an action call is application
/// work: its refusal is still sent only after an authority read.
fn call(call_id: u32) -> Frame<'static> {
    Frame::Call {
        call_id,
        action_id: "test.not.an.action",
        input_json: b"{}",
    }
}

async fn next_reply(
    socket: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> Option<u64> {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), socket.next()).await {
            Ok(Some(Ok(Message::Binary(bytes)))) => {
                if let Frame::Result { call_id, .. } = decode_muxed_frame(&bytes).unwrap().frame {
                    return Some(u64::from(call_id));
                }
            }
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {}
            _ => return None,
        }
    }
}

/// Authority read stall shorter than the wait keeps the socket and its order.
#[tokio::test]
async fn authority_read_stall_shorter_than_the_wait_keeps_the_socket_and_its_order() {
    let (f, server, mut socket) = welcomed_with_short_reads("transient stall").await;
    let held = f.auth.pool.acquire().await.unwrap();
    for call_id in 1..=3_u32 {
        client_ws_send(&mut socket, 0, &call(call_id)).await;
    }
    // Several 25 ms read deadlines pass while the store is busy.
    tokio::time::sleep(Duration::from_millis(150)).await;
    drop(held);
    for call_id in 1..=3_u32 {
        assert_eq!(
            next_reply(&mut socket).await,
            Some(u64::from(call_id)),
            "a slow authority read closed the socket or reordered its frames"
        );
    }
    server.abort();
}

/// Authority read stall beyond the wait still fails closed.
#[tokio::test]
async fn authority_read_stall_beyond_the_wait_still_fails_closed() {
    let (f, server, mut socket) = welcomed_with_short_reads("lasting stall").await;
    let _held = f.auth.pool.acquire().await.unwrap();
    client_ws_send(&mut socket, 0, &call(9)).await;
    assert_eq!(
        next_reply(&mut socket).await,
        None,
        "work ran without a completed authority read"
    );
    server.abort();
}

/// Wait for the server to end the socket and return how long it took. Control
/// frames sent on the way out are drained.
async fn closed_after(
    socket: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> Duration {
    let started = tokio::time::Instant::now();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), socket.next()).await {
            Ok(Some(Ok(Message::Close(_)) | Err(_)) | None) => return started.elapsed(),
            Ok(Some(Ok(_))) => {}
            Err(elapsed) => panic!("the socket did not end within 5 s: {elapsed}"),
        }
    }
}

/// A socket ending on a protocol error asks once whether its browser may still
/// hear why. With a busy store that one attempt misses its deadline and the
/// socket ends at once: teardown never takes the one-second authority wait
/// while it holds the transport (#240, review P2).
#[tokio::test]
async fn teardown_with_a_busy_store_does_not_wait_for_authority() {
    let (f, server, mut socket) = welcomed_with_short_reads("teardown busy").await;
    let held = f.auth.pool.acquire().await.unwrap();
    socket
        .send(Message::Binary(vec![0xff; 16].into()))
        .await
        .unwrap();
    let took = closed_after(&mut socket).await;
    drop(held);
    server.abort();
    assert!(
        took < Duration::from_millis(500),
        "teardown held the socket {took:?} waiting on a busy store"
    );
}

/// Ending a socket is not activity: teardown reads authority without renewing
/// the session, even when the session is due for its renewal (#240, review P2).
#[tokio::test]
async fn teardown_does_not_renew_the_session() {
    let (f, server, mut socket) = welcomed_with_short_reads("teardown renew").await;
    let due = crate::websocket::now_seconds().unwrap() + 600;
    sqlx::query("UPDATE sessions SET expires=? WHERE user_id=?")
        .bind(due)
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    socket
        .send(Message::Binary(vec![0xff; 16].into()))
        .await
        .unwrap();
    closed_after(&mut socket).await;
    // A renewal would run in the background: give it time to land.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let expires: i64 = sqlx::query_scalar("SELECT expires FROM sessions WHERE user_id=?")
        .bind(&f.user)
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    server.abort();
    assert_eq!(expires, due, "teardown renewed the session");
}
