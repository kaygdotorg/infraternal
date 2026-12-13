//! The server's `--listen` socket and its plain-HTTP serve loop (D436, #892).
//!
//! [`https_listener`] takes the socket the service manager passed when there is one and binds
//! only otherwise; [`serve_plain`] serves behind a proxy with each client's own address. They
//! live apart from `runtime.rs` to keep that file within the repository's per-file size
//! limit; `serve_inner` calls them as before.

use super::{ServerError, bind_listener_with_retry};
use axum::{Router, serve::ListenerExt};
use std::net::SocketAddr;
use tokio::net::TcpListener;

/// The `--listen` socket: the `https` socket the service manager passed
/// (D436) when there is one, otherwise a fresh bind of `address`.
///
/// A passed socket was bound before the server started, with `FreeBind=yes`
/// when its address is explicit, so it needs no wait for the address to
/// appear. A refused or (while socket-activated) missing socket is an error,
/// never a fallback bind.
pub(super) async fn https_listener(
    inherited: &crate::InheritedListeners,
    address: SocketAddr,
) -> Result<std::net::TcpListener, ServerError> {
    if let Some(listener) = inherited
        .https(address)
        .map_err(ServerError::SocketActivation)?
    {
        tracing::info!(listen = %address, "using the listener passed by the service manager");
        return Ok(listener);
    }
    bind_listener_with_retry(address, std::net::TcpListener::bind)
        .await
        .map_err(ServerError::Listener)
}

/// Serve `app` over plain HTTP on `listener`, the mode behind a proxy.
/// Handlers see each connection's peer address through `ConnectInfo`.
/// `before_serving` runs once the listener is ready and before the first
/// accept; the server starts its payload warm-up there.
pub(super) async fn serve_plain(
    listener: std::net::TcpListener,
    app: Router,
    before_serving: impl FnOnce(),
) -> std::io::Result<()> {
    listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(listener)?.tap_io(|socket| {
        // Match the TLS acceptor: Ack and PTY Output are separate small
        // writes. Nagle otherwise couples echo to a delayed TCP Ack,
        // adding tens of milliseconds on the proxy leg [5][41].
        if socket.set_nodelay(true).is_err() {
            tracing::warn!("could not set TCP_NODELAY on accepted server socket");
        }
        // Keep video and floods out of the kernel's send buffer (#146).
        crate::send_queue::bound_unsent_queue(socket);
    });
    before_serving();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
}

#[cfg(test)]
mod tests {
    //! Checks that a passed listener is served as it is and that a wrong or missing one fails
    //! closed (D436).

    use std::net::SocketAddr;

    /// Wrap one passed `https` socket the way `main` wraps the adopted set.
    fn passed_https(listener: std::net::TcpListener, activated: bool) -> crate::InheritedListeners {
        use infraternal_shim::listen_fds::{ListenFds, Name};
        let set = ListenFds::from_fds(
            [(Name::Https, std::os::fd::OwnedFd::from(listener))],
            activated,
        )
        .expect("one https socket");
        crate::InheritedListeners::new(set)
    }

    /// A listener passed by the service manager (D436) is served as it is,
    /// without a second bind, and handlers still see the real client address
    /// through `ConnectInfo`. It can be claimed once: a second claim while
    /// socket-activated fails closed instead of binding.
    #[tokio::test]
    async fn inherited_listener_keeps_source_addr() {
        use axum::{Router, extract::ConnectInfo, routing::get};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let passed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the passed socket");
        let address = passed.local_addr().expect("passed address");
        let inherited = passed_https(passed, true);
        let listener = super::https_listener(&inherited, address)
            .await
            .expect("the passed listener");
        assert_eq!(listener.local_addr().expect("served address"), address);
        assert!(matches!(
            super::https_listener(&inherited, address).await,
            Err(crate::runtime::ServerError::SocketActivation(_))
        ));

        let app = Router::new().route(
            "/peer",
            get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.to_string() }),
        );
        let server = tokio::spawn(super::serve_plain(listener, app, || {}));
        let mut client = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect to the passed listener");
        let client_address = client.local_addr().expect("client address");
        client
            .write_all(b"GET /peer HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("send the request");
        let mut response = String::new();
        client
            .read_to_string(&mut response)
            .await
            .expect("read the response");
        server.abort();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(
            response.ends_with(&client_address.to_string()),
            "{response}"
        );
    }

    /// A passed socket bound to another address than `--listen` is refused,
    /// and nothing is bound in its place; with no passed socket and no
    /// activation flag the server binds as before.
    #[tokio::test]
    async fn inherited_listener_mismatch_refused_and_absent_binds() {
        let passed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the passed socket");
        let other = std::net::TcpListener::bind("127.0.0.1:0").expect("bind another socket");
        let configured = other.local_addr().expect("configured address");
        let inherited = passed_https(passed, false);
        assert!(matches!(
            super::https_listener(&inherited, configured).await,
            Err(crate::runtime::ServerError::SocketActivation(_))
        ));

        let fallback = super::https_listener(
            &crate::InheritedListeners::default(),
            SocketAddr::from(([127, 0, 0, 1], 0)),
        )
        .await
        .expect("bind as before");
        assert!(fallback.local_addr().expect("bound address").port() != 0);
    }
}
