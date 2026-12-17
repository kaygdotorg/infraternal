//! Break-it delta review of the server-wide authority cap (#240, round 2).
//! `read_expiry` documents that each attempt holds one of `AUTHORITY_READS`
//! places, "so however many sockets retry at once they hold at most that many
//! connections". The place is a semaphore permit inside the attempt future.
//! When an attempt misses its deadline the future is dropped and the permit
//! returns at once, but a statement already running keeps its pooled
//! connection until SQLite returns (the pool pings a dropped connection before
//! reuse, and that ping queues behind the running statement). So the cap
//! bounds attempts waiting for a connection, not connections in use.
use super::*;
use sqlx::Connection;
use sqlx::sqlite::{SqliteConnection, SqliteJournalMode};

/// Hang guard only. These tests never assert speed: on a loaded host every
/// step may take seconds, so each wait is for an event, and this bound exists
/// only to turn an event that never happens into a failure that names it.
const HANG_GUARD: Duration = Duration::from_secs(180);

/// A browser socket in these tests.
type ClientSocket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// How one storm socket ended, or `TimedOut` if it never did within the hang
/// guard. Only the first three are terminal, fail-closed outcomes.
#[derive(Debug)]
enum SocketOutcome {
    ExplicitClose,
    EndOfStream,
    ReadError,
    UnexpectedMessage,
    TimedOut,
}

/// The next binary frame that is not a liveness ping, or `None` once the
/// server ends the socket (close, reset or end of stream). Pings are answered
/// so liveness can never be why a socket ends.
async fn next_binary(socket: &mut ClientSocket) -> Option<Bytes> {
    loop {
        match socket.next().await? {
            Ok(Message::Binary(bytes)) => match decode_muxed_frame(&bytes) {
                Ok(decoded) => {
                    if let Frame::Ping { nonce, sent_us } = decoded.frame {
                        let mut encoded = Vec::with_capacity(32);
                        encode_muxed_frame_into(
                            decoded.stream_id,
                            &Frame::Pong { nonce, sent_us },
                            &mut encoded,
                        )
                        .expect("encode pong");
                        socket
                            .send(Message::Binary(Bytes::from(encoded)))
                            .await
                            .ok()?;
                    } else {
                        return Some(bytes);
                    }
                }
                Err(_) => return Some(bytes),
            },
            Ok(Message::Ping(bytes)) => socket.send(Message::Pong(bytes)).await.ok()?,
            Ok(Message::Pong(_) | Message::Frame(_)) => {}
            Ok(Message::Text(_)) => panic!("server sent a text websocket message"),
            Ok(Message::Close(_)) | Err(_) => return None,
        }
    }
}

/// Runs the server Hello, client Hello and Welcome exchange on a fresh socket.
/// Returns false when the server refused or ended the socket before welcoming it.
async fn welcomed(socket: &mut ClientSocket, client_info: &str) -> bool {
    let Some(hello) = next_binary(socket).await else {
        return false;
    };
    let decoded = decode_muxed_frame(&hello).expect("server Hello frame");
    assert_eq!(decoded.stream_id, 0);
    assert!(matches!(decoded.frame, Frame::Hello { version: 1, .. }));
    let mut encoded = Vec::with_capacity(128);
    encode_muxed_frame_into(
        0,
        &Frame::Hello {
            version: 1,
            caps: 0,
            client_info,
        },
        &mut encoded,
    )
    .expect("encode client Hello");
    if socket
        .send(Message::Binary(Bytes::from(encoded)))
        .await
        .is_err()
    {
        return false;
    }
    let Some(welcome) = next_binary(socket).await else {
        return false;
    };
    let decoded = decode_muxed_frame(&welcome).expect("Welcome frame");
    assert_eq!(decoded.stream_id, 0);
    match decoded.frame {
        Frame::Welcome { .. } => true,
        // The server's refusal of this handshake. Under load it is the same
        // generic refusal a revoked session gets, so it cannot be told apart
        // here; a session that is really refused is refused on every attempt
        // and fails at the hang guard.
        Frame::Close { .. } => false,
        other => panic!("server answered Hello with {other:?} instead of Welcome"),
    }
}

/// Opens a socket the server has welcomed.
///
/// Setup is not what these tests check. The handshake's authority read uses
/// production's 25 ms attempt and 1 s wait, and a loaded host can miss both;
/// the server then rightly refuses that socket, with a Close frame or a reset.
/// A browser reconnects, and so does this helper, until a socket is welcomed.
/// A server that never welcomes anyone still fails, at the hang guard, with a
/// message saying so.
async fn admitted_socket(address: SocketAddr, cookie: &str, client_info: &str) -> ClientSocket {
    tokio::time::timeout(HANG_GUARD, async {
        loop {
            let (mut socket, _) = connect_async(test_ws_request(address, cookie))
                .await
                .expect("open websocket");
            if welcomed(&mut socket, client_info).await {
                return socket;
            }
        }
    })
    .await
    .expect("the server welcomed no socket within the hang guard")
}

fn call(call_id: u32) -> Frame<'static> {
    Frame::Call {
        call_id,
        action_id: "test.not.an.action",
        input_json: b"{}",
    }
}

/// A store where the SELECT itself waits: here a rollback-journal file whose
/// lock another connection holds. In production (WAL) the same happens when a
/// read is slow in SQLite rather than in the pool queue (slow I/O). One
/// socket alone retrying its read must stay within the four places the
/// rest of the server was promised it can never lose.
#[tokio::test]
async fn retries_whose_select_waits_stay_within_the_authority_cap() {
    let dir = std::env::temp_dir().join(format!(
        "infraternal-review240-r2-{}",
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let options = SqliteConnectOptions::new()
        .filename(dir.join("infraternal.sqlite"))
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Delete)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .min_connections(8)
        .idle_timeout(None)
        .max_lifetime(None)
        .connect_with(options.clone())
        .await
        .unwrap();
    let (auth, token) = empty_with_pool(pool).await;
    let f = fixture_with_bootstrap(auth, token).await;
    let (f, address, server) =
        socket_fixture_from_fixture(f, Some(Duration::from_millis(25))).await;
    let cookie = format!("__Host-infraternal-session-0-1={}", f.session);
    let mut socket = admitted_socket(address, &cookie, "select stall").await;
    // Wait until the pool has settled at eight idle connections; a connection
    // still opening would otherwise count as held by the retries below.
    tokio::time::timeout(HANG_GUARD, async {
        while f.auth.pool.size() != 8 || f.auth.pool.num_idle() != 8 {
            // sleep: the pool publishes no event when a connection turns idle; poll for it.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the pool never settled at eight idle connections");
    let mut locker = SqliteConnection::connect_with(&options).await.unwrap();
    sqlx::query("BEGIN EXCLUSIVE")
        .execute(&mut locker)
        .await
        .unwrap();
    client_ws_send(&mut socket, 0, &call(1)).await;
    // About eight attempts start in the first 600 ms (5 ms doubling pauses
    // plus the 25 ms attempt deadline); each SELECT waits on the busy timeout.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let (size, idle) = (f.auth.pool.size(), f.auth.pool.num_idle());
    sqlx::query("ROLLBACK").execute(&mut locker).await.unwrap();
    server.abort();
    let busy = size as usize - idle;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        busy <= 4,
        "one socket's abandoned authority reads hold {busy} of {size} pool connections; \
         the cap promises at most 4"
    );
}

/// Count terminal socket outcomes when the shared store cannot serve any
/// access check. Use the per-person ceiling of sixteen sockets. Transport
/// pings remain serviced so liveness cannot explain termination. The server's
/// best-effort Close write is bounded; if that deadline expires, a TCP reset
/// is still a terminal fail-closed outcome.
#[tokio::test]
async fn every_socket_in_a_full_place_storm_fails_closed_without_a_reply() {
    let (f, address, server) =
        socket_fixture_from_fixture(fixture().await, Some(Duration::from_millis(25))).await;
    // Admit the sixteen sockets one at a time. The storm under test is the
    // calls below, made while every place is stalled, not the handshakes.
    let cookie = format!("__Host-infraternal-session-0-1={}", f.session);
    let mut browsers = Vec::with_capacity(16);
    for _ in 0..16 {
        browsers.push(admitted_socket(address, &cookie, "access check storm").await);
    }
    let held = f.auth.pool.acquire().await.unwrap();
    let outcomes = futures_util::future::join_all(browsers.into_iter().enumerate().map(
        |(index, mut socket)| async move {
            client_ws_send(&mut socket, 0, &call(1)).await;
            // Waits for the socket to end; the bound is a hang guard only.
            let outcome = tokio::time::timeout(HANG_GUARD, async {
                loop {
                    match socket.next().await {
                        Some(Ok(Message::Close(_))) => break SocketOutcome::ExplicitClose,
                        Some(Ok(Message::Ping(bytes))) => {
                            socket.send(Message::Pong(bytes)).await.unwrap();
                        }
                        Some(Ok(Message::Pong(_))) => {}
                        Some(Ok(Message::Binary(bytes))) => {
                            let decoded = decode_muxed_frame(&bytes).unwrap();
                            match decoded.frame {
                                Frame::Ping { nonce, sent_us } => {
                                    client_ws_send(
                                        &mut socket,
                                        decoded.stream_id,
                                        &Frame::Pong { nonce, sent_us },
                                    )
                                    .await;
                                }
                                Frame::Result { .. } => panic!(
                                    "an access-checked action replied while every place was stalled"
                                ),
                                _ => {}
                            }
                        }
                        Some(Err(_)) => break SocketOutcome::ReadError,
                        None => break SocketOutcome::EndOfStream,
                        Some(Ok(_)) => break SocketOutcome::UnexpectedMessage,
                    }
                }
            })
            .await
            .unwrap_or(SocketOutcome::TimedOut);
            (index, outcome)
        },
    ))
    .await;
    // Release only after all socket outcomes have been observed. Detached
    // access checks must not keep the transport open until pool acquisition.
    drop(held);
    server.abort();
    let terminal_count = outcomes
        .iter()
        .filter(|(_, outcome)| {
            matches!(
                outcome,
                SocketOutcome::ExplicitClose
                    | SocketOutcome::EndOfStream
                    | SocketOutcome::ReadError
            )
        })
        .count();
    assert_eq!(terminal_count, 16, "socket terminal outcomes: {outcomes:?}");
}
