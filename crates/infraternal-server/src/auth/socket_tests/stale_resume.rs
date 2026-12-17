//! A resume whose window ran out is welcomed fresh on the same socket (#569, D265).
//!
//! Coming back after more than the resume window used to cost a Close 1008, a backoff and a second handshake before
//! the page could attach again. The server now answers a stale Resume with a fresh Welcome on the socket it arrived
//! on: a new connection id and token, never the old connection's writers. These tests drive the real socket handler.
//! An ended cookie session is not stale and still closes without a Welcome; `review3_tests` covers that path.
use super::*;
use infraternal_protocol::{Frame, decode_muxed_frame, encode_muxed_frame_into};
use std::time::Duration;

/// Opens a socket, sends Hello with the resume capability and the given Resume in one message, as the browser does.
async fn resume_on_new_socket(
    address: SocketAddr,
    cookie: &str,
    connection_id: &[u8; 16],
    resume_token: &[u8; 32],
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let (mut socket, _) = connect_async(test_ws_request(address, cookie))
        .await
        .unwrap();
    assert_server_hello(&mut socket).await;
    let mut wire = Vec::new();
    encode_muxed_frame_into(
        0,
        &Frame::Hello {
            version: 1,
            caps: 1,
            client_info: "stale-resume",
        },
        &mut wire,
    )
    .unwrap();
    let mut resume = Vec::new();
    encode_muxed_frame_into(
        0,
        &Frame::Resume {
            connection_id,
            resume_token,
        },
        &mut resume,
    )
    .unwrap();
    wire.extend_from_slice(&resume);
    socket.send(Message::Binary(wire.into())).await.unwrap();
    socket
}

/// Waits until the server has marked a dropped connection resumable (inactive, with an expiry).
async fn wait_inactive(pool: &sqlx::SqlitePool, connection_id: &[u8; 16]) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let active: Option<i64> = sqlx::query_scalar(
                "SELECT active FROM websocket_connections WHERE connection_id=?",
            )
            .bind(connection_id.as_slice())
            .fetch_optional(pool)
            .await
            .unwrap();
            if active == Some(0) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

/// The right token after the window: one socket, one fresh Welcome with a new id; the old connection is never revived.
#[tokio::test]
async fn expired_resume_is_welcomed_fresh_on_the_same_socket() {
    let (f, address, server) = socket_fixture().await;
    let cookie = format!("__Host-infraternal-session-0-1={}", f.session);
    let (mut first, _) = connect_async(test_ws_request(address, &cookie))
        .await
        .unwrap();
    assert_server_hello(&mut first).await;
    client_ws_send(
        &mut first,
        0,
        &Frame::Hello {
            version: 1,
            caps: 0,
            client_info: "stale-resume-first",
        },
    )
    .await;
    let (old_id, old_token) = read_welcome(&mut first).await;
    first.close(None).await.unwrap();
    wait_inactive(&f.auth.pool, &old_id).await;
    // The window ran out: the stored expiry is in the past.
    sqlx::query("UPDATE websocket_connections SET expires_at=1 WHERE connection_id=?")
        .bind(old_id.as_slice())
        .execute(&f.auth.pool)
        .await
        .unwrap();

    let mut socket = resume_on_new_socket(address, &cookie, &old_id, &old_token).await;
    let (fresh_id, fresh_token) = read_welcome(&mut socket).await;
    assert_ne!(
        fresh_id, old_id,
        "a stale resume must never continue the old connection"
    );
    assert_ne!(fresh_token, old_token);
    // A fresh connection first deletes retired rows whose window ran out, so the old row is gone; it is never revived.
    let old_active: Option<i64> =
        sqlx::query_scalar("SELECT active FROM websocket_connections WHERE connection_id=?")
            .bind(old_id.as_slice())
            .fetch_optional(&f.auth.pool)
            .await
            .unwrap();
    assert_ne!(old_active, Some(1), "the expired connection stays retired");
    let fresh_active: i64 =
        sqlx::query_scalar("SELECT active FROM websocket_connections WHERE connection_id=?")
            .bind(fresh_id.as_slice())
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert_eq!(fresh_active, 1);

    // The fresh connection is a normal one: a ping on the control stream is answered on the same socket.
    client_ws_send(
        &mut socket,
        0,
        &Frame::Ping {
            nonce: 9,
            sent_us: 0,
        },
    )
    .await;
    loop {
        let wire = read_client_frame(&mut socket).await;
        if matches!(
            decode_muxed_frame(&wire).unwrap().frame,
            Frame::Pong { nonce: 9, .. }
        ) {
            break;
        }
    }
    server.abort();
}
