//! The HTTPS entrance to the embedded relay role [313,391,402].
//!
//! The HTTP process handles the upgrade and copies only encrypted inner TLS bytes to the
//! role's private Unix socket. The role owns authentication, revocations and pair state.

use crate::{
    remote_admission::SourceSlots,
    remote_agent_http::{client_address, upgrade_response, websocket_accept},
};
use axum::{
    Router,
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use infraternal_agent::remote_websocket::{WebSocketCarrier, carrier_config};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, net::UnixStream, sync::Semaphore};
use tokio_tungstenite::{WebSocketStream, tungstenite::protocol::Role};

/// Time the bridge holds proof capacity for an upgraded client to authenticate.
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
        let config = carrier_config()
            .read_buffer_size(8 * 1024)
            .write_buffer_size(0)
            .max_write_buffer_size(32 * 1024)
            .max_message_size(Some(16 * 1024))
            .max_frame_size(Some(16 * 1024));
        let socket = WebSocketStream::from_raw_socket(
            hyper_util::rt::TokioIo::new(upgraded),
            Role::Server,
            Some(config),
        )
        .await;
        let carrier = WebSocketCarrier::without_keepalive(socket);
        let (mut http_read, mut http_write) = tokio::io::split(carrier);
        let (mut relay_read, mut relay_write) = local.into_split();
        // The first EOF ends both directions, including when the role rejects
        // a peer that keeps its public WebSocket open.
        let traffic = async {
            tokio::select! {
                _ = tokio::io::copy(&mut http_read, &mut relay_write) => {}
                _ = tokio::io::copy(&mut relay_read, &mut http_write) => {}
            }
        };
        tokio::pin!(traffic);
        // The relay stops unauthenticated connections at its own deadline. Proof
        // capacity is independent of the total number of accepted relay streams.
        if tokio::time::timeout(PROOF_TIME, &mut traffic)
            .await
            .is_err()
        {
            drop((source, proof));
            traffic.await;
        }
    });
    upgrade_response(accept)
}
