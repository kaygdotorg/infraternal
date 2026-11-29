//! The HTTPS entrance to the embedded relay role [313,391,402].
//!
//! The HTTP process handles the upgrade and copies only encrypted inner TLS bytes to the
//! role's private Unix socket. The role owns authentication, revocations and pair state.

use crate::{
    remote_admission::SourceSlots,
    remote_agent_http::{
        PROOF_READ_BUDGET, ProofBudget, client_address, upgrade_response, websocket_accept,
    },
};
use axum::{
    Router,
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use infraternal_agent::remote_websocket::{WebSocketCarrier, carrier_config};
use infraternal_plugin_mesh::relay_list::{
    STREAM_BRIDGE_ADMITTED, STREAM_BRIDGE_CHUNK_MAX, STREAM_BRIDGE_DATA,
};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UnixStream,
    sync::Semaphore,
};
use tokio_tungstenite::{WebSocketStream, tungstenite::protocol::Role};

/// Longest time an upgraded client may hold proof capacity before the relay admits it.
const PROOF_TIME: Duration = Duration::from_secs(5);

/// A bounded carrier entrance for the server's own relay.
struct Entrance {
    socket: PathBuf,
    sources: SourceSlots,
    proofs: Arc<Semaphore>,
    connections: Arc<Semaphore>,
}

/// Put the relay WebSocket on the same HTTPS origin as the other server routes.
pub fn router(socket: PathBuf) -> Router {
    Router::new()
        .route(
            infraternal_plugin_mesh::relay_list::STREAM_PATH,
            get(upgrade),
        )
        .with_state(Arc::new(Entrance {
            socket,
            sources: SourceSlots::new(8),
            proofs: Arc::new(Semaphore::new(256)),
            connections: Arc::new(Semaphore::new(4096 + 256)),
        }))
}

/// Upgrade only when admission capacity and the local relay are available.
async fn upgrade(State(entrance): State<Arc<Entrance>>, mut request: Request) -> Response {
    let Some(accept) = websocket_accept(request.headers()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(on_upgrade) = request
        .extensions_mut()
        .remove::<hyper::upgrade::OnUpgrade>()
    else {
        return StatusCode::UPGRADE_REQUIRED.into_response();
    };
    let address = crate::runtime::device_source(client_address(&request));
    let Some(source) = entrance.sources.reserve(address) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let Ok(proof) = entrance.proofs.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let Ok(connection) = entrance.connections.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let Ok(Ok(local)) = tokio::time::timeout(PROOF_TIME, async {
        let mut local = UnixStream::connect(&entrance.socket).await?;
        let address = match address {
            std::net::IpAddr::V4(address) => address.to_ipv6_mapped(),
            std::net::IpAddr::V6(address) => address,
        };
        local.write_all(&address.octets()).await?;
        std::io::Result::Ok(local)
    })
    .await
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    tokio::spawn(async move {
        let _connection = connection;
        let Ok(Ok(upgraded)) = tokio::time::timeout(PROOF_TIME, on_upgrade).await else {
            return;
        };
        // Count every raw byte (WebSocket pings and other control frames included) until
        // the relay admits the host, as `/remote/agent` does (J1399 P1-1).
        let (budgeted, lift) =
            ProofBudget::new(hyper_util::rt::TokioIo::new(upgraded), PROOF_READ_BUDGET);
        let socket =
            WebSocketStream::from_raw_socket(budgeted, Role::Server, Some(entrance_config())).await;
        let carrier = WebSocketCarrier::without_keepalive(socket);
        let (mut http_read, mut http_write) = tokio::io::split(carrier);
        let (mut relay_read, mut relay_write) = local.into_split();
        let mut proof = Some((source, proof));
        // The first EOF ends both directions, including when the role rejects
        // a peer that keeps its public WebSocket open.
        let inbound = tokio::io::copy(&mut http_read, &mut relay_write);
        let outbound = async {
            // Unadmitted clients get only the framed handshake, and only until PROOF_TIME.
            let admitted = tokio::time::timeout(
                PROOF_TIME,
                copy_until_admitted(&mut relay_read, &mut http_write),
            )
            .await;
            if !matches!(admitted, Ok(Ok(true))) {
                return;
            }
            // Admitted: free this client's source and proof slots at once, not after the
            // whole proof deadline, and lift the unauthenticated read cap.
            lift.lift();
            drop(proof.take());
            let _ = tokio::io::copy(&mut relay_read, &mut http_write).await;
        };
        tokio::select! {
            _ = inbound => {}
            () = outbound => {}
        }
    });
    upgrade_response(accept)
}

/// The entrance's WebSocket limits. Nodes send messages up to `CARRIER_MESSAGE_MAX`
/// (coalesced relay frames), and one inner TLS record can exceed 16 KiB, so the carrier's own
/// message and frame limits apply (J1399 P2-1). Reads stay small and writes unbuffered.
fn entrance_config() -> tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
    carrier_config()
        .read_buffer_size(8 * 1024)
        .write_buffer_size(0)
        .max_write_buffer_size(32 * 1024)
}

/// Forward the relay role's framed handshake bytes to the client until its admission marker
/// (see `infraternal_plugin_relay::stream::bridge`). Returns `true` once the host is admitted;
/// `false` when the role closed first, which is how it refuses a client.
///
/// # Errors
/// Returns `InvalidData` for an unknown kind or an oversized chunk, and any read or write
/// error of either side.
async fn copy_until_admitted(
    role: &mut (impl AsyncRead + Unpin),
    client: &mut (impl AsyncWrite + Unpin),
) -> std::io::Result<bool> {
    let mut chunk = vec![0; STREAM_BRIDGE_CHUNK_MAX];
    loop {
        let mut kind = [0; 1];
        match role.read_exact(&mut kind).await {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(error) => return Err(error),
        }
        match kind[0] {
            STREAM_BRIDGE_ADMITTED => {
                client.flush().await?;
                return Ok(true);
            }
            STREAM_BRIDGE_DATA => {
                let mut len = [0; 2];
                role.read_exact(&mut len).await?;
                let len = usize::from(u16::from_be_bytes(len));
                if len == 0 || len > STREAM_BRIDGE_CHUNK_MAX {
                    return Err(std::io::ErrorKind::InvalidData.into());
                }
                role.read_exact(&mut chunk[..len]).await?;
                client.write_all(&chunk[..len]).await?;
                client.flush().await?;
            }
            _ => return Err(std::io::ErrorKind::InvalidData.into()),
        }
    }
}

#[cfg(test)]
/// The entrance's proof budget, early permit release, limits and bridge framing (J1399).
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use infraternal_agent::remote_websocket::CARRIER_MESSAGE_MAX;
    use infraternal_plugin_relay::{
        relay::{Limits, Relay},
        stream::{Carrier, Client, OpenCarrier, bridge},
        testing::{Authority, Purpose},
        wire::HostId,
    };
    use std::net::SocketAddr;
    use tokio_tungstenite::tungstenite::Message;

    /// The relay leaf's name, as nodes dial it.
    const NAME: &str = "relay.mesh.test";

    /// A private directory removed when the test ends.
    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A relay role behind the production bridge framing, and this router in front of it.
    struct Entrance {
        address: SocketAddr,
        relay: Relay,
        ca: Authority,
        tasks: Vec<tokio::task::JoinHandle<()>>,
        _scratch: Scratch,
    }

    impl Entrance {
        /// Start a relay role with an allow-all admission, a bridge socket that serves it
        /// with the production framing, and this router on a loopback port.
        async fn start() -> Self {
            let directory = std::env::temp_dir().join(format!("rh-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&directory).unwrap();
            let socket = directory.join("r.sock");
            let unix = tokio::net::UnixListener::bind(&socket).unwrap();
            let mut ca = Authority::new();
            let relay = Relay::start(
                "127.0.0.1:0".parse().unwrap(),
                ca.issue(Purpose::Relay(NAME)),
                Limits::default(),
                Arc::new(|_| true),
            )
            .unwrap();
            let acceptor = relay.stream_acceptor();
            let bridge = tokio::spawn(async move {
                while let Ok((mut stream, _)) = unix.accept().await {
                    let mut source = [0; 16];
                    if stream.read_exact(&mut source).await.is_ok() {
                        let acceptor = acceptor.clone();
                        tokio::spawn(async move {
                            acceptor
                                .serve_bridged(stream, std::net::Ipv6Addr::from(source).into())
                                .await;
                        });
                    }
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let app = router(socket);
            let http = tokio::spawn(async move {
                let _ = axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await;
            });
            Self {
                address,
                relay,
                ca,
                tasks: vec![bridge, http],
                _scratch: Scratch(directory),
            }
        }

        /// The entrance's WebSocket URL.
        fn url(&self) -> String {
            format!(
                "ws://{}{}",
                self.address,
                infraternal_plugin_mesh::relay_list::STREAM_PATH
            )
        }

        /// Stop the router and bridge tasks, then close the relay.
        async fn stop(self) {
            for task in self.tasks {
                task.abort();
            }
            self.relay.close().await;
        }
    }

    /// Before admission every raw byte counts, so a ping flood ends the socket (P1-1a).
    ///
    /// 256 pings of 125 bytes are about 33 KiB of frames, twice the 16 KiB budget. The
    /// reviewer's reproducer saw all 256 answered on 42e033909.
    #[tokio::test]
    async fn an_unadmitted_ping_flood_ends_at_the_proof_budget() {
        let entrance = Entrance::start().await;
        let tcp = tokio::net::TcpStream::connect(entrance.address)
            .await
            .unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(entrance.url(), tcp)
            .await
            .unwrap();
        let payload = bytes::Bytes::from_static(&[0x42; 125]);
        let mut pongs = 0;
        for _ in 0..256 {
            if ws.send(Message::Ping(payload.clone())).await.is_err() {
                break;
            }
            match tokio::time::timeout(Duration::from_secs(2), ws.next()).await {
                Ok(Some(Ok(Message::Pong(_)))) => pongs += 1,
                _ => break,
            }
        }
        assert!(
            pongs < 256,
            "every ping was answered: the budget did not apply"
        );
        assert!(
            pongs * 131 <= PROOF_READ_BUDGET,
            "answered {pongs} pings, past the budget"
        );
        entrance.stop().await;
    }

    /// An admitted host frees its per-source slot at once, so more than eight hosts behind
    /// one address can connect together (P1-1b). On 42e033909 the ninth got 429.
    #[tokio::test]
    async fn admitted_hosts_release_their_source_slot_at_once() {
        let mut entrance = Entrance::start().await;
        let address = entrance.address;
        let url = entrance.url();
        let mut clients = Vec::new();
        for index in 1_u8..=12 {
            let url = url.clone();
            let open: OpenCarrier = Arc::new(move || {
                let url = url.clone();
                Box::pin(async move {
                    let tcp = tokio::net::TcpStream::connect(address).await?;
                    let (ws, _) = tokio_tungstenite::client_async_with_config(
                        url,
                        tcp,
                        Some(carrier_config()),
                    )
                    .await
                    .map_err(std::io::Error::other)?;
                    Ok(Box::new(WebSocketCarrier::new(ws)) as Box<dyn Carrier>)
                })
            });
            let (client, _notices) = Client::connect(
                &open,
                entrance.ca.issue(Purpose::Host(HostId([index; 16]))),
                NAME,
                Duration::from_secs(5),
            )
            .await
            .unwrap_or_else(|error| panic!("host {index} was refused: {error}"));
            clients.push(client);
        }
        assert_eq!(entrance.relay.stats().hosts, 12);
        for client in clients {
            client.close();
        }
        entrance.stop().await;
    }

    /// The entrance accepts the node's largest WebSocket message (P2-1).
    #[test]
    fn entrance_limits_fit_the_largest_carrier_message() {
        let config = entrance_config();
        assert!(config.max_message_size.unwrap_or(usize::MAX) >= CARRIER_MESSAGE_MAX);
        assert!(config.max_frame_size.unwrap_or(usize::MAX) >= CARRIER_MESSAGE_MAX);
    }

    /// The decoder here and the role's encoder use the same wire bytes.
    #[test]
    fn bridge_framing_constants_match_the_relay_role() {
        assert_eq!(STREAM_BRIDGE_DATA, bridge::BRIDGE_DATA);
        assert_eq!(STREAM_BRIDGE_ADMITTED, bridge::BRIDGE_ADMITTED);
        assert_eq!(STREAM_BRIDGE_CHUNK_MAX, bridge::BRIDGE_CHUNK_MAX);
    }

    /// Framed chunks pass through, the marker stops the decoder, and junk is refused.
    #[tokio::test]
    async fn the_decoder_forwards_chunks_until_the_marker_and_refuses_junk() {
        let mut role: &[u8] = &[0, 0, 3, b'a', b'b', b'c', 1, b'r', b'a', b'w'];
        let mut client = Vec::new();
        assert!(copy_until_admitted(&mut role, &mut client).await.unwrap());
        assert_eq!(client, b"abc");
        assert_eq!(role, b"raw");
        let mut closed: &[u8] = &[0, 0, 1, b'x'];
        assert!(
            !copy_until_admitted(&mut closed, &mut Vec::new())
                .await
                .unwrap()
        );
        for junk in [&[9_u8][..], &[0, 0, 0], &[0, 0x40, 0x01]] {
            let mut junk = junk;
            assert!(
                copy_until_admitted(&mut junk, &mut Vec::new())
                    .await
                    .is_err()
            );
        }
    }
}
