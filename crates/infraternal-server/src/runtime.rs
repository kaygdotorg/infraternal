//! Starts the trusted HTTP control plane with private SQLite storage, pinned passkey origin, and optional TLS [8][19][24][26].

use crate::auth::{self, Auth};
use crate::{
    embedded::EmbeddedAgent,
    websocket::{self, WebSocketState},
};
use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    http::{Request, StatusCode, header},
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Response},
    routing::get,
};
use infraternal_plugin_api::PluginDescriptor;
use serde_json::json;
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    sync::{Mutex, Semaphore},
};
use tracing_subscriber::EnvFilter;

#[cfg(feature = "remote")]
use crate::{
    remote_http::EnrollmentService,
    remote_runtime::{RemoteListeners, RemoteService},
};
#[cfg(not(feature = "remote"))]
type EnrollmentService = ();
#[cfg(not(feature = "remote"))]
type RemoteService = ();
#[cfg(not(feature = "remote"))]
type RemoteListeners = ();
#[cfg(feature = "ssh")]
type BootstrapFactory = crate::bootstrap_runtime::BootstrapFactory;
#[cfg(not(feature = "ssh"))]
type BootstrapFactory = ();
#[cfg(feature = "ssh")]
type PayloadWarmup = infraternal_plugin_ssh::bootstrap::Bootstrap;
#[cfg(not(feature = "ssh"))]
type PayloadWarmup = ();
#[cfg(feature = "ssh")]
type KeyInitialization = crate::bootstrap_runtime::KeyInitialization;
#[cfg(not(feature = "ssh"))]
type KeyInitialization = ();

/// How the embedded infraternal agent starts in each install scope (D436, #892).
#[cfg(any(target_os = "linux", test))]
mod embedded_start;
/// The client address a trusted reverse proxy reports in `X-Forwarded-For` (#1129).
mod forwarded;
/// The `--listen` socket and the plain-HTTP serve loop (D436, #892).
mod listen;
#[cfg(test)]
use embedded_start::EmbeddedStartup;
#[cfg(any(target_os = "linux", test))]
use embedded_start::{create_private_mesh_folder, embedded_startup};
#[cfg(target_os = "linux")]
use embedded_start::{migrate_legacy_mesh_state, relay_child_socket};
use listen::{https_listener, serve_plain};

/// A CIDR network whose peers are permitted to supply `X-Forwarded-For` [keywrap.md].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyNetwork {
    address: IpAddr,
    prefix: u8,
}

impl ProxyNetwork {
    /// Return whether an address falls within this configured proxy network.
    #[must_use]
    pub fn contains(&self, candidate: IpAddr) -> bool {
        match (self.address, candidate) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                u32::from(network) & mask == u32::from(candidate) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                u128::from(network) & mask == u128::from(candidate) & mask
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for ProxyNetwork {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let max_prefix = if self.address.is_ipv4() { 32 } else { 128 };
        if self.prefix == max_prefix {
            write!(formatter, "{}", self.address)
        } else {
            write!(formatter, "{}/{}", self.address, self.prefix)
        }
    }
}

impl FromStr for ProxyNetwork {
    type Err = ProxyNetworkError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => (
                address.parse::<IpAddr>().map_err(|_| ProxyNetworkError)?,
                Some(prefix.parse::<u8>().map_err(|_| ProxyNetworkError)?),
            ),
            None => (
                value.parse::<IpAddr>().map_err(|_| ProxyNetworkError)?,
                None,
            ),
        };
        let max_prefix = if address.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max_prefix);
        if prefix > max_prefix {
            return Err(ProxyNetworkError);
        }
        Ok(Self { address, prefix })
    }
}

/// Parse failure for a proxy network, without retaining untrusted input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyNetworkError;

impl std::fmt::Display for ProxyNetworkError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("proxy network must be an IP address or CIDR")
    }
}

impl std::error::Error for ProxyNetworkError {}

/// Certificate and private key files for a standalone HTTPS listener.
#[derive(Clone, Debug)]
pub struct TlsFiles {
    /// PEM certificate chain.
    pub certificate: PathBuf,
    /// PEM private key.
    pub private_key: PathBuf,
}

/// Inputs for the server process. The public origin is always explicit to `WebAuthn`.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Address on which the HTTP service accepts connections.
    pub listen: SocketAddr,
    /// Private directory containing the SQLite database.
    pub data_dir: PathBuf,
    /// Public HTTPS origin used for `WebAuthn` and CSRF checks.
    pub public_origin: String,
    /// The owner's `--passkey-domain`. Only the origin's own host is accepted, which is also
    /// what `None` uses: passkeys always belong to the server's own address (D416 UI1, kayg
    /// 2026-12-10, see `auth::passkey_domain`).
    pub passkey_domain: Option<String>,
    /// Optional web build: a folder this process serves, or, with the `web-forward` feature, the Unix socket of the
    /// app file server it forwards web requests to (D436, #892; see `web_assets::fallback`).
    pub web_root: Option<PathBuf>,
    /// Optional standalone TLS files. Without them, `behind_proxy` must be enabled.
    pub tls: Option<TlsFiles>,
    /// Trust forwarding metadata only from configured proxy peers.
    pub behind_proxy: bool,
    /// Explicit peer networks allowed to provide forwarded client addresses.
    pub trusted_proxies: Vec<ProxyNetwork>,
    /// Listening sockets the service manager already bound for this server
    /// (socket activation, D436). The default holds none, and each listener
    /// then binds its configured address itself, as in development and tests.
    pub inherited: crate::InheritedListeners,
}

/// Startup errors intentionally avoid printing filesystem paths, keys, or request data.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    /// The command-line options cannot provide a safe serving configuration.
    #[error("invalid server configuration")]
    InvalidConfiguration,
    /// The server could not prepare private storage.
    #[error("server storage initialization failed")]
    Storage(#[source] sqlx::Error),
    /// The server database schema could not be migrated.
    #[error("server database migration failed")]
    Migration(#[source] sqlx::migrate::MigrateError),
    /// Passkey/authentication initialization failed.
    #[error("auth initialization failed")]
    Auth(#[source] auth::Error),
    /// The passkey domain cannot be used; the refusal says what to change.
    #[error("{0}")]
    PasskeyDomain(auth::PasskeyDomainRefusal),
    /// A certificate, private key or CA file could not be used; the payload names it and the rule it broke.
    #[error("TLS configuration failed: {0}")]
    TlsConfiguration(crate::TlsProblem),
    /// The Web Push key file or its directory cannot be used (#770). The text
    /// names the path, the problem and the chmod or chown that fixes it, never
    /// key bytes; an admin needs the path to act, as with TLS files.
    #[error("push key file problem: {0}")]
    PushKey(String),
    /// The configured web root is missing, or is neither a folder nor (with `web-forward`) a socket.
    #[error("web root is unavailable")]
    WebRoot,
    /// The listener could not bind or serve.
    #[error("server listener failed")]
    Listener(#[source] std::io::Error),
    /// A listening socket from the service manager was missing or does not
    /// match the configuration (D436). The text names the socket and what to
    /// check; nothing is bound in its place.
    #[error("socket activation failed: {0}")]
    SocketActivation(infraternal_shim::listen_fds::Error),
    /// The private first-run setup-token control socket could not be created.
    #[error("setup-token control socket failed")]
    SetupTokenSocket(#[source] std::io::Error),
    /// Root startup requires the private-key heap to be locked and dump-excluded.
    #[cfg(feature = "remote")]
    #[error(
        "OpenSSL secure heap could not be locked and excluded from dumps; check the server memlock limit"
    )]
    PrivateKeyMemory,
    /// System time predates the Unix epoch or does not fit the auth API.
    #[error("system clock is invalid")]
    Clock,
    /// This is a new release whose update trial could not be recorded, so it must not
    /// serve; the previous release starts instead (#211 S4).
    #[error("the update trial could not be recorded")]
    UpdateTrial,
}

/// The maximum time server startup waits for a configured listen address to appear.
const LISTENER_BIND_RETRY_WINDOW: Duration = Duration::from_secs(30);

/// The delay between attempts to bind an address that is not assigned yet.
const LISTENER_BIND_RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// Bind a TCP listener, retrying only while the requested local address is absent.
///
/// `network-online.target` can precede a mesh or secondary address becoming
/// local. Other bind errors still fail immediately; retries stop after 30
/// seconds and each retry is logged so systemd's restart policy remains visible.
async fn bind_listener_with_retry(
    address: SocketAddr,
    mut bind: impl FnMut(SocketAddr) -> std::io::Result<std::net::TcpListener>,
) -> std::io::Result<std::net::TcpListener> {
    let deadline = tokio::time::Instant::now() + LISTENER_BIND_RETRY_WINDOW;
    let mut retries = 0_u32;
    loop {
        match bind(address) {
            Ok(listener) => return Ok(listener),
            Err(error) if error.kind() == std::io::ErrorKind::AddrNotAvailable => {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(error);
                }
                retries += 1;
                tracing::warn!(
                    listen = %address,
                    retry = retries,
                    retry_window_seconds = LISTENER_BIND_RETRY_WINDOW.as_secs(),
                    "server listen address is not assigned yet; retrying bind"
                );
                tokio::time::sleep(
                    LISTENER_BIND_RETRY_INTERVAL.min(deadline.saturating_duration_since(now)),
                )
                .await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Initialize SQLite, mount auth and health routes, and serve HTTP or HTTPS until shutdown.
///
/// # Errors
///
/// Returns a sanitized startup, storage, migration, TLS, or listener error.
pub async fn serve(config: ServerConfig) -> Result<(), ServerError> {
    serve_inner(config, None, None, None, None, None).await
}

/// Start with the caller's compiled infraternal agent action catalog, preserving the production adapter.
/// # Errors
/// Returns sanitized configuration, storage, authentication, TLS and listener failures.
pub async fn serve_with_plugin_descriptors(
    config: ServerConfig,
    catalog: &'static [&'static PluginDescriptor],
) -> Result<(), ServerError> {
    serve_inner(config, None, None, None, None, Some(catalog)).await
}

/// Mount host enrollment using the trusted runtime's D168 signing source.
/// # Errors
/// Returns sanitized startup, storage, migration, TLS or listener failures.
#[cfg(feature = "remote")]
pub async fn serve_with_enrollment(
    config: ServerConfig,
    enrollment: Option<EnrollmentService>,
) -> Result<(), ServerError> {
    serve_inner(config, enrollment, None, None, None, None).await
}

/// Serve enrollment, host transports and browser routing using trusted D168 sources.
/// # Errors
/// Returns sanitized configuration, storage, TLS or listener failures.
#[cfg(feature = "remote")]
pub async fn serve_with_remote(
    config: ServerConfig,
    remote: crate::remote_runtime::RemoteService,
) -> Result<(), ServerError> {
    serve_inner(
        config,
        Some(remote.enrollment.clone()),
        Some(remote),
        None,
        None,
        None,
    )
    .await
}

/// Preserve one startup path for independent remote and SSH components.
#[cfg(feature = "ssh")]
pub(crate) async fn serve_with_bootstrap(
    config: ServerConfig,
    factory: Option<BootstrapFactory>,
) -> Result<(), ServerError> {
    serve_with_key_setup(config, factory, None).await
}

#[cfg(feature = "ssh")]
pub(crate) async fn serve_with_key_setup(
    config: ServerConfig,
    factory: Option<BootstrapFactory>,
    key_setup: Option<KeyInitialization>,
) -> Result<(), ServerError> {
    serve_inner(config, None, None, factory, key_setup, None).await
}

/// The server's whole life: open the database and auth, build the router,
/// serve until a shutdown signal or a listener error, then flush the recovery
/// clock and close the D379 pool. `serve` and the remote-enabled entry points
/// call it with the services their build has.
async fn serve_inner(
    config: ServerConfig,
    enrollment: Option<EnrollmentService>,
    remote: Option<RemoteService>,
    factory: Option<BootstrapFactory>,
    key_setup: Option<KeyInitialization>,
    catalog: Option<&'static [&'static PluginDescriptor]>,
) -> Result<(), ServerError> {
    configure_logging(false);
    #[cfg(feature = "remote")]
    crate::ca_memory::initialize_private_key_memory_for(&config.data_dir)?;
    let (app, _listeners, warmup, auth) = build_router_core(
        config.clone(),
        None,
        enrollment,
        remote,
        factory,
        key_setup,
        catalog,
    )
    .await?;
    let setup_socket = start_setup_token_socket(&config.data_dir, &auth).await?;
    tracing::info!(
        listen = %config.listen,
        public_origin = %config.public_origin,
        behind_proxy = config.behind_proxy,
        "infraternal server started"
    );

    // Flush measured recovery progress on either normal shutdown signal or a
    // listener exit. Never infer elapsed credit from wall time or downtime.
    let server = async {
        if let Some(tls) = config.tls {
            let tls_config =
                crate::server_tls::config_from_files(&tls.certificate, &tls.private_key).map_err(
                    |_| {
                        ServerError::TlsConfiguration(crate::tls_problem::explain_load(
                            &tls.certificate,
                            &tls.private_key,
                        ))
                    },
                )?;
            let listener = https_listener(&config.inherited, config.listen).await?;
            listener
                .set_nonblocking(true)
                .map_err(ServerError::Listener)?;
            warm_payloads(warmup);
            axum_server::from_tcp(listener)
                .map_err(ServerError::Listener)?
                .acceptor(crate::server_tls::acceptor(tls_config))
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .map_err(ServerError::Listener)
        } else {
            let listener = https_listener(&config.inherited, config.listen).await?;
            serve_plain(listener, app, || warm_payloads(warmup))
                .await
                .map_err(ServerError::Listener)
        }
    };
    let result = tokio::select! {
        result = server => result,
        signal = shutdown_signal() => signal.map_err(ServerError::Listener),
    };
    if let Some(listener) = setup_socket {
        listener.abort();
        let _ = listener.await;
        remove_setup_token_socket_or_warn(&config.data_dir, "server stop");
    }
    auth.checkpoint_recovery_clock()
        .await
        .map_err(ServerError::Auth)?;
    // Last: close every connection to the database file (see `close_storage`).
    // The listener has stopped, but `select!` only dropped the serve future:
    // connection tasks it spawned may still be running. A request still in
    // flight then gets the pool's `Closed` (a 503, or a socket renewal that
    // silently doesn't happen), which is harmless at exit.
    close_storage(&auth).await;
    result
}

/// Close both pools on the server's database file at a normal stop, so a
/// stopped data folder holds only `infraternal.sqlite`.
///
/// The D379 pool goes first: it finishes its queued session writes and folds
/// the WAL into the main file (#473). The sqlx pool goes second and is awaited.
/// SQLite removes `-wal` and `-shm` only when the last connection to the file
/// closes. Before this step existed, the sqlx connections closed only when
/// their handles dropped, which raced process exit. A "normal" stop then
/// sometimes left both sidecars behind, and a D395 move recorded them as
/// original server entries that vanished when anything later opened and
/// closed the original database (#516). `Pool::close` waits for checked-out
/// connections, which only requests that are still finishing hold.
async fn close_storage(auth: &Auth) {
    auth.close_database().await;
    auth.pool().close().await;
}

// Both service-manager termination and interactive shutdown flush before exit.
async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

// Binding the public listener precedes optional codec work. Tests composing a
// router alone deliberately do not launch background payload preparation.
fn warm_payloads(warmup: Option<PayloadWarmup>) {
    #[cfg(feature = "ssh")]
    if let Some(bootstrap) = warmup {
        bootstrap.warm_payloads();
    }
    #[cfg(not(feature = "ssh"))]
    let _ = warmup;
}

/// Build an injected test server and request a setup token for its enrollment fixture.
#[cfg(test)]
pub(crate) async fn router_with_agent(
    config: ServerConfig,
    agent: EmbeddedAgent,
) -> Result<(Router, String), ServerError> {
    let (router, auth) = build_router(config, Some(agent)).await?;
    let token = auth
        .issue_setup_token(unix_seconds()?)
        .await
        .map_err(ServerError::Auth)?;
    Ok((router, token.to_string()))
}

/// Build an injected test server with the same boot state as the live server.
#[cfg(test)]
async fn build_router(
    config: ServerConfig,
    supplied_agent: Option<EmbeddedAgent>,
) -> Result<(Router, Auth), ServerError> {
    let (app, _, _, auth) =
        build_router_core(config, supplied_agent, None, None, None, None, None).await?;
    Ok((app, auth))
}

/// Assemble configured CA authority before any listener starts; unsafe copy
/// storage refuses startup, while an absent configuration grants no authority.
/// `adopted` holds the remote listener's sockets from the service manager
/// (D436) when the listener waits for first-run bootstrap; the bootstrap
/// starts it on them.
#[cfg(feature = "remote")]
fn ca_router(
    remote: Option<&RemoteService>,
    auth: &Auth,
    pool: &SqlitePool,
    hosts: crate::remote_runtime::RemoteHosts,
    store: crate::enrollment::EnrollmentStore,
    adopted: Option<crate::inherited_listeners::InheritedRemote>,
) -> Result<Router, ServerError> {
    if let Some(service) = remote {
        service.clock_health.start_monitor();
    }
    let Some(service) = remote else {
        return Ok(Router::new());
    };
    let Some(configuration) = service.ca_administration.as_ref() else {
        return Ok(Router::new());
    };
    let clock_health = service.clock_health.clone();
    configuration
        .with_runtime(auth.clone(), pool.clone(), hosts, store, adopted)
        .map(|authority| crate::ca_http::router(auth.clone(), authority, clock_health))
        .map_err(crate::TlsPart::CaAdministration.failed())
}

/// Build the optional plugin adapter and retain listener ownership for the serving lifetime.
#[cfg(feature = "remote")]
async fn remote_router(
    auth: Auth,
    pool: SqlitePool,
    mut enrollment: Option<EnrollmentService>,
    remote: Option<RemoteService>,
    trust: std::path::PathBuf,
    inherited: &crate::InheritedListeners,
    #[cfg(all(feature = "mesh", target_os = "linux"))] relay_socket: Option<std::path::PathBuf>,
) -> Result<
    (
        Router,
        Router,
        crate::remote_runtime::RemoteHosts,
        Option<RemoteListeners>,
        Option<crate::remote_http::InvitationIssuer>,
        crate::enrollment::EnrollmentStore,
        crate::remote_removal::Removal,
    ),
    ServerError,
> {
    let hosts = crate::remote_runtime::RemoteHosts::from_source(
        enrollment.as_ref().map(|service| service.source.clone()),
    )
    .with_roster_feed(auth.roster_feed());
    let mut enrollment_store = crate::enrollment::EnrollmentStore::new(pool.clone());
    enrollment_store.2 = hosts.5.clone();
    enrollment_store.set_auth(auth.clone());
    crate::remote_runtime::install_move_push(&auth, &hosts);
    // No provisioning batch survives a process restart. Consume its durable
    // retirement intent before any listener can admit the abandoned identity.
    enrollment_store
        .retire_unfinished_bootstraps()
        .await
        .map_err(ServerError::Storage)?;
    // No promotion driver survives a restart either: abandon every live
    // promotion, which bars its handover; the host's relay has rolled back
    // by itself, and a joined successor uninstalls itself (D376, R4, R5).
    enrollment_store
        .sweep_promotions(
            unix_seconds().map_err(|_| ServerError::InvalidConfiguration)?,
            true,
        )
        .await
        .map_err(|_| ServerError::InvalidConfiguration)?;
    // The service manager's `remote-tcp` and `remote-udp` sockets (D436),
    // checked against the configured address; `None` binds it. They are
    // claimed here, before either kind of start, so a missing or wrong socket
    // stops the server now even when the listener has to wait for first-run
    // bootstrap. That listener (no identity yet) gets them through the CA
    // authority; the normal listener below takes them otherwise. A server
    // without `--remote-listen` has no such sockets: its listener binds
    // loopback only (`INTERNAL_LISTENER`, Q15, #1053).
    let mut adopted = match remote
        .as_ref()
        .and_then(|remote| remote.enrollment.endpoint.endpoint)
    {
        Some(listen) => inherited
            .remote(listen)
            .map_err(ServerError::SocketActivation)?,
        None => None,
    };
    let bootstrap_sockets = if remote
        .as_ref()
        .is_some_and(|remote| remote.identity.is_none())
    {
        adopted.take()
    } else {
        None
    };
    let ca_api = ca_router(
        remote.as_ref(),
        &auth,
        &pool,
        hosts.clone(),
        enrollment_store.clone(),
        bootstrap_sockets,
    )?;
    let listeners = if let Some(remote) = remote.filter(|remote| remote.identity.is_some()) {
        let source = remote.enrollment.source.clone();
        let clock_health = remote.clock_health.clone();
        // Servers set up through bootstrap keep their leaf in the CA's
        // `active` directory and rotate it while unlocked (#559).
        let rotation = remote
            .ca_administration
            .as_ref()
            .and_then(|administration| {
                administration
                    .server_leaf()
                    .map(|(directory, name)| crate::server_leaf::Rotation {
                        source: administration.memory_source(),
                        directory,
                        name,
                        kind: crate::server_leaf::Kind::LegB,
                    })
            });
        let identity = remote
            .identity
            .ok_or_else(|| crate::TlsPart::HostCertificate.error(crate::TlsFault::NotConfigured))?;
        // Without `--remote-listen` the listener still runs, on loopback: the web port's
        // `/remote/agent` link runs its inner device TLS with this listener's acceptor, and
        // the leaf rotation and the host's relay live with it (Q15, #1053).
        let mut listeners = crate::remote_runtime::RemoteListeners::start_with_recovery(
            crate::remote_startup::listener_address(remote.enrollment.endpoint.endpoint),
            &identity,
            &remote.roots,
            enrollment_store.clone(),
            hosts.clone(),
            source,
            clock_health,
            adopted.take(),
        )
        .await
        .map_err(ServerError::Listener)?;
        if let Some(rotation) = rotation {
            if let Some(task) = hosts
                .grant_keys()
                .rotation_task(rotation.clone(), remote.roots.clone())
            {
                listeners.keep_task(task);
            }
            listeners.rotate_server_leaf(rotation, identity.certificate);
        }
        // The server's node serves the relay role when asked to (D402 Q4); the task lives
        // with the listeners.
        #[cfg(all(feature = "mesh", target_os = "linux"))]
        let websocket = relay_socket.is_some();
        #[cfg(all(feature = "mesh", not(target_os = "linux")))]
        let websocket = false;
        #[cfg(feature = "mesh")]
        if let Some(administration) = remote.ca_administration.as_ref()
            && let Some(task) = crate::relay_role::start(administration, &remote.roots, websocket)
        {
            listeners.keep_task(task);
        }
        Some(listeners)
    } else {
        None
    };
    // Invitations name what `advertised_endpoint` gives for the bound address (Q15, Q16).
    if let (Some(service), Some(listeners)) = (&mut enrollment, &listeners) {
        service.endpoint.endpoint = crate::remote_startup::advertised_endpoint(
            service.endpoint.endpoint,
            listeners.local_addr().map_err(ServerError::Listener)?,
        );
    }
    let issuer = enrollment.clone().map(|service| {
        crate::remote_http::InvitationIssuer::new(
            auth.clone(),
            pool.clone(),
            enrollment_store.clone(),
            service,
        )
    });
    let remote_api = enrollment.map(|service| {
        crate::remote_http::router_with_store(
            auth.clone(),
            pool.clone(),
            enrollment_store.clone(),
            service.source,
            service.endpoint,
        )
        .merge(crate::remote_agent_http::router(
            hosts.clone(),
            enrollment_store.clone(),
        ))
    });
    #[cfg(all(feature = "mesh", target_os = "linux"))]
    let remote_api = match relay_socket {
        Some(socket) if listeners.is_some() => {
            remote_api.map(|api| api.merge(crate::relay_http::router(socket)))
        }
        _ => remote_api,
    };
    let removal = crate::remote_removal::Removal::new(
        auth.clone(),
        pool.clone(),
        enrollment_store.clone(),
        hosts.clone(),
        trust,
    );
    Ok((
        ca_api,
        remote_api
            .unwrap_or_else(crate::remote_http::unavailable_router)
            .merge(crate::remote_removal_http::router(auth, removal.clone())),
        hosts,
        listeners,
        issuer,
        enrollment_store,
        removal,
    ))
}

/// Build an injected test server with custom key custody and no issued setup token.
#[cfg(all(test, feature = "ssh"))]
async fn build_router_with_key_setup(
    config: ServerConfig,
    supplied_agent: Option<EmbeddedAgent>,
    factory: Option<BootstrapFactory>,
    key_setup: Option<KeyInitialization>,
) -> Result<(Router, Auth), ServerError> {
    let (app, _, _, auth) =
        build_router_core(config, supplied_agent, None, None, factory, key_setup, None).await?;
    Ok((app, auth))
}

/// Keep startup ordering visible: persisted switches load before node workers
/// attach, and admitted transports exist before their dependent server features.
async fn build_router_core(
    config: ServerConfig,
    supplied_agent: Option<EmbeddedAgent>,
    enrollment: Option<EnrollmentService>,
    remote: Option<RemoteService>,
    factory: Option<BootstrapFactory>,
    key_setup: Option<KeyInitialization>,
    catalog: Option<&'static [&'static PluginDescriptor]>,
) -> Result<(Router, Option<RemoteListeners>, Option<PayloadWarmup>, Auth), ServerError> {
    #[cfg(not(feature = "remote"))]
    let _ = (enrollment, remote);
    #[cfg(not(feature = "ssh"))]
    let _ = (factory, key_setup);
    validate_config(&config)?;
    if config
        .web_root
        .as_ref()
        .is_some_and(|root| !crate::web_assets::usable(root))
    {
        return Err(ServerError::WebRoot);
    }

    let pool = open_database(&config.data_dir).await?;
    // The staging proof's broken-migration release fails here, as a real failed
    // migration would, so its warm undo is proven on a real server (#211 S4).
    #[cfg(all(feature = "release", feature = "staging-trust"))]
    if crate::update_apply::staging_migration_fails() {
        return Err(ServerError::Migration(
            sqlx::migrate::MigrateError::VersionMissing(0),
        ));
    }
    let origin =
        url::Url::parse(&config.public_origin).map_err(|_| ServerError::InvalidConfiguration)?;
    // The host names this server to its own infraternal agent (mesh). Passkeys may belong to a
    // domain above it, which `Auth::for_server` settles and pins (D416 UI1).
    let host = origin.host_str().ok_or(ServerError::InvalidConfiguration)?;
    let system_service =
        std::env::var_os("INFRATERNAL_SERVER_SERVICE_SCOPE").is_some_and(|scope| scope == "system");
    // A relative socket path still binds at the configured location. Use its
    // absolute directory in the command so the caller can run it from anywhere.
    let setup_data_dir =
        std::path::absolute(&config.data_dir).map_err(|_| ServerError::InvalidConfiguration)?;
    let auth = Auth::for_server(
        pool.clone(),
        &config.public_origin,
        config.passkey_domain.as_deref(),
    )
    .await
    .map_err(|error| match error {
        auth::Error::PasskeyDomain(refusal) => ServerError::PasskeyDomain(refusal),
        error => ServerError::Auth(error),
    })?
    .with_setup_location(system_service, setup_data_dir.to_str());
    // The service's last resort when a move's new address is broken and nobody can reach it to
    // move back with a tap (D478): set this for one start, and the open move is cancelled.
    if std::env::var_os("INFRATERNAL_SERVER_MOVE_BACK").is_some_and(|value| value == "1") {
        let now = unix_seconds()?;
        if auth
            .cancel_open_move_at_start(now)
            .await
            .map_err(ServerError::Auth)?
        {
            tracing::warn!("the open move to a new address was cancelled at startup");
        }
    }
    // Mesh names (the default DNS suffix and the server's own protected name) stay on the
    // server's first address for ever, so a move does not rename machines (D478).
    let home_origin = crate::auth::server_move::home_origin(&pool, &config.public_origin)
        .await
        .map_err(ServerError::Auth)?;
    let home_host = url::Url::parse(&home_origin)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| host.to_owned());
    #[cfg(feature = "remote")]
    let auth = auth
        .with_join_keeper(config.data_dir.join("roster-keeper"))
        .await;
    // The VAPID key lives in a 0600 file beside the database, never in it (#770).
    auth.push
        .use_key_file(&config.data_dir)
        .map_err(ServerError::PushKey)?;
    #[cfg(not(feature = "remote"))]
    let ca_api = Router::new();
    let now = unix_seconds()?;
    websocket::recover_connections(&pool, now)
        .await
        .map_err(ServerError::Storage)?;
    auth.reset_setup_on_start()
        .await
        .map_err(ServerError::Auth)?;

    // An injected actor's caller owns node-worker startup. Production starts
    // the process and binds admitted node workers after persisted switches load.
    let owns_node_workers = supplied_agent.is_none();
    // Periodic batched pruning of closed terminal_sessions rows older than 30 days (#571, #579).
    if owns_node_workers {
        drop(crate::terminal_session_prune::start(
            auth.clone(),
            pool.clone(),
        ));
    }
    #[cfg(feature = "remote")]
    let observed_server_ip = remote
        .as_ref()
        .and_then(|remote| remote.enrollment.endpoint.endpoint)
        .map_or(std::net::Ipv4Addr::UNSPECIFIED.into(), |addr| addr.ip());
    #[cfg(not(feature = "remote"))]
    let observed_server_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
    #[cfg(all(feature = "remote", feature = "mesh", target_os = "linux"))]
    let relay_socket = (supplied_agent.is_none() && crate::relay_role::enabled()).then(|| {
        config
            .data_dir
            .join("mesh")
            .join(infraternal_plugin_mesh::relay_list::STREAM_SOCKET)
    });
    #[cfg(all(feature = "mesh", feature = "remote", target_os = "linux"))]
    let mut server_roster_id = None;
    let agent = if let Some(agent) = supplied_agent {
        agent
    } else {
        #[cfg(all(target_os = "linux", feature = "release"))]
        let executable = {
            let data = config.data_dir.clone();
            tokio::task::spawn_blocking(move || crate::embedded_image::executable(&data))
                .await
                .map_err(|_| ServerError::InvalidConfiguration)?
        };
        #[cfg(all(target_os = "linux", not(feature = "release")))]
        let executable = std::path::PathBuf::from("/proc/self/exe");
        #[cfg(not(target_os = "linux"))]
        let executable = std::env::current_exe().map_err(|_| ServerError::InvalidConfiguration)?;
        // The production updater also uses the embedded executable for its
        // login-image trial. It starts nothing outside root release builds.
        #[cfg(feature = "release")]
        drop(crate::release_latest::start_updates(
            pool.clone(),
            auth.database(),
            &config.data_dir,
            config.listen,
            executable.clone(),
        ));
        #[cfg(target_os = "linux")]
        {
            let mesh_state = config.data_dir.join("mesh");
            let startup = embedded_startup(
                nix::unistd::geteuid().as_raw(),
                &config.data_dir,
                Path::new(crate::system_scope::SYSTEM_SERVER_DATA),
            );
            if startup.legacy_mesh_migration {
                migrate_legacy_mesh_state(&pool, mesh_state.clone()).await?;
            }
            if startup.private_mesh_folder {
                create_private_mesh_folder(&mesh_state)?;
            }
            // The server's host is a roster host like any other (U5, #801, D436, K1): a durable
            // installation ID and identity folder in the server's data, handed to the child.
            let data = config.data_dir.clone();
            let identity = tokio::task::spawn_blocking(move || crate::server_host::open(&data))
                .await
                .map_err(|_| ServerError::InvalidConfiguration)?
                .map_err(|error| {
                    tracing::error!(
                        error_kind = ?error.kind(),
                        "the server host's identity folder could not be opened"
                    );
                    ServerError::InvalidConfiguration
                })?;
            #[cfg(all(feature = "mesh", feature = "remote"))]
            {
                server_roster_id = Some(identity.installation);
            }
            let relay = relay_child_socket(&config.inherited)?;
            let grants = crate::embedded::ChildGrants {
                relay_port: relay.as_ref().map(|(_, port)| *port),
                relay_socket: relay.map(|(socket, _)| Arc::new(socket)),
                refuse_own_account: startup.refuse_own_account,
            };
            EmbeddedAgent::spawn_for_server(
                executable,
                Some(mesh_state),
                Some(identity),
                startup.sessions,
                home_host.clone(),
                grants,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            EmbeddedAgent::spawn_for_server(
                executable,
                None,
                None,
                None,
                home_host.clone(),
                crate::embedded::ChildGrants::default(),
            )
        }
    };
    #[cfg(feature = "remote")]
    let (ca_api, remote_api, hosts, listeners, issuer, enrollment_store, removal) = remote_router(
        auth.clone(),
        pool.clone(),
        enrollment,
        remote,
        config.data_dir.join("ssh-trust"),
        &config.inherited,
        #[cfg(all(feature = "mesh", target_os = "linux"))]
        relay_socket,
    )
    .await?;
    // The genesis ceremony asks the server host's own infraternal agent, and no remote host,
    // for its record when the owner's setup (or a deliberate re-genesis) starts one (#801 U5,
    // join link §9 (b)).
    #[cfg(feature = "remote")]
    crate::genesis_inventory::HostInventory {
        server_host: agent.clone(),
        // The embedded agent runs the relay only on Linux (`relay_role::enabled`).
        #[cfg(all(feature = "mesh", target_os = "linux"))]
        relay: crate::relay_role::enabled(),
        #[cfg(not(all(feature = "mesh", target_os = "linux")))]
        relay: false,
    }
    .install(&auth);
    // The server host's own infraternal agent verifies the roster like any linked host (U5 S3,
    // #801, D436): now, after genesis installs the keeper, and after an agent restart.
    #[cfg(all(feature = "remote", target_os = "linux"))]
    if let Some(feed) = auth.roster_feed() {
        // The server host's installation, when its identity folder was opened here: its
        // follower then shares the host's roster turn with the mesh catch-up.
        #[cfg(feature = "mesh")]
        let host = server_roster_id.map(|id| infraternal_roster::InstallationId(id.into_bytes()));
        #[cfg(not(feature = "mesh"))]
        let host = None;
        tokio::spawn(crate::remote_runtime::sync_embedded_roster(
            &agent, feed, host,
        ));
    }
    #[cfg(feature = "remote")]
    let auth_api_issuer = issuer.clone();
    // A root upgrade's endpoints (D376, #399) share the issuer, the host
    // registry and the promotion ledger.
    // The terminal's `move-to-system` drives the same promotions through the auth routes (#795).
    #[cfg(all(feature = "ssh", feature = "remote"))]
    let promotions = match issuer.clone() {
        Some(issuer) => Some(
            crate::host_promotion::Promotions::new(
                enrollment_store.clone(),
                pool.clone(),
                hosts.clone(),
                issuer,
                crate::bootstrap_runtime::promotion_payload(&config.data_dir)?,
                "/proc/self/exe".into(),
                config.data_dir.join("privilege"),
            )
            .map_err(|_| ServerError::InvalidConfiguration)?,
        ),
        None => None,
    };
    #[cfg(all(feature = "ssh", feature = "remote"))]
    let privilege_api = promotions
        .clone()
        .map(|promotions| crate::host_privilege_http::router(auth.clone(), promotions));
    #[cfg(all(feature = "ssh", feature = "remote"))]
    let integration = issuer.map(|issuer| (issuer, hosts.clone()));
    #[cfg(all(feature = "ssh", not(feature = "remote")))]
    let integration = None;
    #[cfg(all(feature = "remote", not(feature = "ssh")))]
    let _ = issuer;
    // Compose SSH only after the shared CA ledger and admitted transport exist.
    #[cfg(feature = "ssh")]
    let (bootstrap, ssh_key) = crate::bootstrap_runtime::initialize(
        &config.data_dir,
        &auth,
        &pool,
        factory,
        key_setup,
        integration,
    )
    .await?;
    let local_node = agent.clone();
    #[cfg(feature = "remote")]
    let ws_state = WebSocketState::new_with_hosts_and_public_origin(
        auth.clone(),
        pool.clone(),
        agent,
        hosts.clone(),
        &home_origin,
    )
    .await;
    #[cfg(not(feature = "remote"))]
    let ws_state =
        WebSocketState::new_with_public_origin(auth.clone(), pool.clone(), agent, &home_origin)
            .await;
    let ws_state = ws_state
        .map_err(|_| ServerError::InvalidConfiguration)?
        .with_plugin_descriptors(catalog.unwrap_or_else(infraternal_agent::plugins::descriptors));
    #[cfg(feature = "remote")]
    let ws_state = ws_state.with_remote_hosts(hosts.clone());
    #[cfg(all(feature = "remote", feature = "mesh"))]
    let ws_state = {
        let role = if owns_node_workers {
            crate::logs_role::Role::start(
                &config.data_dir,
                pool.clone(),
                hosts.clone(),
                local_node.clone(),
            )
            .await
            .map_or_else(
                |_| {
                    tracing::warn!("recent log summary role could not start");
                    None
                },
                Some,
            )
        } else {
            None
        };
        ws_state.with_logs_role(role)
    };
    #[cfg(feature = "remote")]
    enrollment_store.bind_plugins(&ws_state.plugins);
    // A moved server agent mark changes the mesh's server node: plugins reread their authority
    // at once, so the old server node gives up the role (#1116). The hook is synchronous, so it
    // only starts the reread.
    #[cfg(feature = "remote")]
    {
        let plugins = ws_state.plugins.downgrade();
        auth.on_server_agent_mark(std::sync::Arc::new(move || {
            if let Some(plugins) = plugins.upgrade() {
                tokio::spawn(async move { plugins.authority_changed().await });
            }
        }));
    }
    #[cfg(feature = "remote")]
    let action_guard = crate::api_actions::ActionGuard::new(auth.clone(), pool.clone());
    #[cfg(feature = "remote")]
    // An API-key client that still calls an address the server moved from learns the new one,
    // signed with its own key (D478, #784).
    let action_api = crate::api_actions::router(
        pool.clone(),
        removal.clone(),
        ws_state.clone(),
        action_guard.clone(),
    )
    .layer(axum::middleware::from_fn_with_state(
        auth.clone(),
        crate::auth::server_move::moved_to_header,
    ));
    #[cfg(feature = "ssh")]
    bootstrap.session_notifications(ws_state.session_notifications());
    #[cfg(not(feature = "remote"))]
    let listeners = None;
    if owns_node_workers {
        ws_state
            .plugins
            .attach_node(std::sync::Arc::new(crate::node_bridge::NodeBridge {
                id: "server".to_owned(),
                ip: observed_server_ip,
                server: true,
                server_paths: true,
                actor: local_node.clone(),
                #[cfg(feature = "remote")]
                authority: None,
                #[cfg(feature = "remote")]
                // The relay host is never a mesh node, so it never opens the server-path
                // listener; the server computer's own device does (#1116).
                listeners: None,
                #[cfg(feature = "remote")]
                peer_routes: None,
                #[cfg(all(feature = "mesh", feature = "remote", target_os = "linux"))]
                roster_rotation: auth
                    .roster_feed()
                    .zip(server_roster_id)
                    .map(|(feed, id)| crate::roster_rotation::Channel::new(feed, id)),
            }))
            .await
            .map_err(|_| ServerError::InvalidConfiguration)?;
        #[cfg(feature = "remote")]
        hosts
            .bind_plugins(&ws_state.plugins)
            .await
            .map_err(ServerError::Listener)?;
    }
    #[cfg(feature = "remote")]
    let auth_api = auth::runtime_router(
        auth.clone(),
        auth_api_issuer,
        enrollment_store.clone(),
        local_node,
        hosts.clone(),
        Some(removal.clone()),
        #[cfg(all(feature = "ssh", feature = "remote"))]
        promotions.map(crate::host_promotion_cli::CliPromotions::new),
    );
    #[cfg(not(feature = "remote"))]
    let auth_api = auth::router(auth.clone());
    // Browser mesh routes (#580 U6/N1): leases for enrolled hosts other than the server's own,
    // checked like a terminal open and carried to the node over its leg B.
    #[cfg(all(feature = "remote", feature = "mesh"))]
    let browser_mesh = crate::browser_mesh::BrowserMeshState::new(auth.clone(), None)
        .map(|state| {
            crate::browser_mesh::router_with_state(Arc::new(state.with_terminals(ws_state.clone())))
        })
        .map_err(|_| ServerError::InvalidConfiguration)?;
    let app = Router::new()
        .route("/healthz", get(health))
        .with_state(pool)
        .merge(auth_api)
        .merge(websocket::router(ws_state))
        .merge(ca_api);
    #[cfg(all(feature = "remote", feature = "mesh"))]
    let app = app.merge(browser_mesh);
    #[cfg(feature = "remote")]
    let app = app.merge(remote_api).merge(action_api);
    #[cfg(all(feature = "ssh", feature = "remote"))]
    let app = match privilege_api {
        Some(privilege_api) => app.merge(privilege_api),
        None => app,
    };
    #[cfg(feature = "ssh")]
    let warmup = Some(bootstrap.clone());
    #[cfg(not(feature = "ssh"))]
    let warmup = None;
    #[cfg(all(feature = "ssh", feature = "remote"))]
    let app = app.merge(crate::bootstrap_api::router_with_ssh_key_and_action_guard(
        auth.clone(),
        bootstrap,
        ssh_key,
        action_guard,
    ));
    #[cfg(all(feature = "ssh", not(feature = "remote")))]
    let app = app.merge(crate::bootstrap_api::router_with_ssh_key(
        &auth, bootstrap, ssh_key,
    ));
    let app = app.layer(from_fn_with_state(auth.clone(), auth::refresh_api_cookie));
    let app = if let Some(web_root) = config.web_root {
        app.fallback_service(crate::web_assets::fallback(web_root))
    } else {
        app
    };
    let admission = SourceAdmission::new(auth.clone(), config.behind_proxy, config.trusted_proxies);
    Ok((
        app.layer(from_fn_with_state(admission, source_admission)),
        listeners,
        warmup,
        auth,
    ))
}

/// The unprivileged start-up rules of the embedded infraternal agent (D436, #892).
#[cfg(test)]
#[path = "runtime_unpriv_tests.rs"]
mod unpriv_startup_tests;

/// Listen for private setup requests only until the first owner commits enrollment.
async fn start_setup_token_socket(
    data_dir: &Path,
    auth: &Auth,
) -> Result<Option<tokio::task::JoinHandle<()>>, ServerError> {
    if !auth.setup_required().await.map_err(ServerError::Auth)? {
        remove_setup_token_socket_or_warn(data_dir, "owner already exists at startup");
        return Ok(None);
    }
    unlink_setup_token_socket(data_dir).map_err(ServerError::SetupTokenSocket)?;
    let path = data_dir.join("setup-token.sock");
    let listener = UnixListener::bind(&path).map_err(ServerError::SetupTokenSocket)?;
    if let Err(error) = set_private_file(&path) {
        remove_setup_token_socket_or_warn(data_dir, "socket permission setup");
        return Err(ServerError::SetupTokenSocket(error));
    }
    let clients = Arc::new(Semaphore::new(4));
    let uid = nix::unistd::Uid::effective().as_raw();
    let data_dir = data_dir.to_owned();
    let mut setup_consumed = auth.subscribe_setup_consumed();
    let auth = auth.clone();
    Ok(Some(tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = setup_consumed.changed() => {
                    remove_setup_token_socket_or_warn(&data_dir, "owner enrollment");
                    return;
                }
                accepted = listener.accept() => {
                    let Ok((socket, _)) = accepted else {
                        return;
                    };
                    if !socket.peer_cred().is_ok_and(|peer| peer.uid() == uid || peer.uid() == 0) {
                        continue;
                    }
                    let Ok(permit) = clients.clone().try_acquire_owned() else {
                        continue;
                    };
                    let auth = auth.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        reply_with_setup_token(socket, &auth).await;
                    });
                }
            }
        }
    })))
}

/// Mint only after the local client asks, and keep plaintext only for this reply.
async fn reply_with_setup_token(mut socket: tokio::net::UnixStream, auth: &Auth) {
    let mut request = [0; 4];
    let valid = tokio::time::timeout(Duration::from_secs(2), socket.read_exact(&mut request))
        .await
        .is_ok_and(|result| result.is_ok())
        && request == *b"GET\n";
    if !valid {
        return;
    }
    let Ok(now) = unix_seconds() else {
        return;
    };
    let Ok(token) = auth.issue_setup_token(now).await else {
        return;
    };
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        socket.write_all(token.as_bytes()).await?;
        socket.write_all(b"\n").await
    })
    .await;
}

/// Unlink only the fixed setup-token socket name when lstat identifies a socket.
fn unlink_setup_token_socket(data_dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::FileTypeExt;

    let path = data_dir.join("setup-token.sock");
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_socket() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "setup-token path is not a socket",
        ));
    }
    // remove_file unlinks the pathname and never follows a replacement symlink.
    std::fs::remove_file(path)
}

/// Report cleanup failures without exposing filesystem errors or setup credentials.
fn remove_setup_token_socket_or_warn(data_dir: &Path, operation: &'static str) {
    if unlink_setup_token_socket(data_dir).is_err() {
        tracing::warn!(
            operation = operation,
            "could not safely remove setup-token socket"
        );
    }
}

/// Maximum WAL high-water allocation retained by a `SQLx` writer after reuse.
/// This is not a live-WAL cap: a pinned snapshot may temporarily exceed it.
const SQLX_WAL_RETAINED_BYTES: u64 = 8 * 1024 * 1024;

/// Open (creating it if needed) the server's SQLite database in `data_dir`,
/// with the sqlx pool the server has always used.
///
/// The database file's path is made absolute here, once, at start (J696 P3,
/// #473): `server --data ./x` and the CLI's `./data` default arrive relative,
/// and `Auth::new` refuses a relative database path rather than silently
/// keeping the session statements off the D379 pool. Only the database path
/// is resolved: the setup-token socket keeps the folder as given, because a
/// Unix socket path is capped at 108 bytes and a relative one is shorter.
/// `std::path::absolute` doesn't touch the disk or follow symlinks.
async fn open_database(data_dir: &std::path::Path) -> Result<SqlitePool, ServerError> {
    create_data_directory(data_dir).map_err(|_| ServerError::InvalidConfiguration)?;
    let database = std::path::absolute(data_dir.join("infraternal.sqlite"))
        .map_err(|_| ServerError::InvalidConfiguration)?;
    protect_database(&database).map_err(|_| ServerError::InvalidConfiguration)?;
    // Tests only: switch a fresh file to WAL without fsync, outside the acquire bound (#963).
    #[cfg(test)]
    crate::test_sqlite::fresh_wal_without_sync(&database)
        .await
        .map_err(ServerError::Storage)?;
    let options = SqliteConnectOptions::new()
        .filename(database)
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        // Bound retained high-water allocation on every SQLx writer, including lazy replacements.
        // Active readers can still pin a larger live WAL; reuse shrinks it after they release.
        .pragma("journal_size_limit", SQLX_WAL_RETAINED_BYTES.to_string())
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        // SQLite's acquire-time ping only queues a worker acknowledgement. An
        // idle connection was already checked on release, and its actual query
        // remains authoritative. Avoid the extra cancellable worker roundtrip:
        // a deadline during that ping discards a healthy idle connection.
        .test_before_acquire(false)
        // Local SQLite has no remote connection lifetime. Keep the bounded
        // eight-connection pool until shutdown instead of waking a reaper
        // every 600s while idle; request failures still surface normally [41].
        .idle_timeout(None)
        .max_lifetime(None)
        .connect_with(options)
        .await
        .map_err(ServerError::Storage)?;
    tracing::info!(
        sqlx_wal_retained_bytes = SQLX_WAL_RETAINED_BYTES,
        "SQLx WAL retention limit configured; pinned readers may exceed it until reuse"
    );
    Ok(pool)
}

/// Checks the start-up options before anything is opened: the compiled plugins, the proxy and TLS settings, the
/// public origin's shape, and that a configured web root is a folder or (with `web-forward`) the app file server's
/// socket.
pub(crate) fn validate_config(config: &ServerConfig) -> Result<(), ServerError> {
    if crate::compiled_plugins()
        .iter()
        .any(|descriptor| descriptor.validate().is_err())
    {
        return Err(ServerError::InvalidConfiguration);
    }
    if config.behind_proxy == config.trusted_proxies.is_empty() {
        return Err(ServerError::InvalidConfiguration);
    }
    if config.tls.is_none() && !config.behind_proxy {
        return Err(ServerError::InvalidConfiguration);
    }
    let origin =
        url::Url::parse(&config.public_origin).map_err(|_| ServerError::InvalidConfiguration)?;
    if origin.scheme() != "https"
        || origin.path() != "/"
        || origin.query().is_some()
        || origin.fragment().is_some()
        || origin.host_str().is_none()
    {
        return Err(ServerError::InvalidConfiguration);
    }
    if let Some(web_root) = &config.web_root
        && !crate::web_assets::usable(web_root)
    {
        return Err(ServerError::WebRoot);
    }
    Ok(())
}

pub(crate) fn unix_seconds() -> Result<i64, ServerError> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ServerError::Clock)?
            .as_secs(),
    )
    .map_err(|_| ServerError::Clock)
}

/// Select human diagnostics by default or JSON lines for machine callers.
/// Repeated initialization leaves the process-wide subscriber selected by its caller.
pub fn configure_logging(json: bool) {
    use std::io::IsTerminal;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let formatter = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter);
    if json {
        let _ = formatter.json().with_ansi(false).try_init();
    } else {
        let color = logging_color(
            std::io::stderr().is_terminal(),
            std::env::var_os("NO_COLOR"),
        );
        let _ = formatter.with_ansi(color).try_init();
    }
}

/// Only a non-empty `NO_COLOR` value disables ANSI in terminal logs.
fn logging_color(terminal: bool, no_color: Option<std::ffi::OsString>) -> bool {
    terminal && no_color.is_none_or(|value| value.is_empty())
}

/// Report SQLite readiness and answer a relocation challenge when present.
async fn health(
    State(pool): State<SqlitePool>,
    #[cfg(target_os = "linux")] request: Request<axum::body::Body>,
) -> Response {
    if server_healthy(&pool).await {
        let response = Json(json!({"status":"ok"})).into_response();
        #[cfg(target_os = "linux")]
        if let Some(proof) = request
            .headers()
            .get(crate::move_health::HEADER)
            .and_then(|value| value.to_str().ok())
            .and_then(crate::move_health::proof)
            .and_then(|proof| axum::http::HeaderValue::from_str(&proof).ok())
        {
            let mut response = response;
            response
                .headers_mut()
                .insert(crate::move_health::HEADER, proof);
            return response;
        }
        response
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status":"unavailable"})),
        )
            .into_response()
    }
}

/// Shared health predicate for `/healthz` and the signed API `server.status` action.
pub(crate) async fn server_healthy(pool: &SqlitePool) -> bool {
    sqlx::query("SELECT 1").execute(pool).await.is_ok()
}

/// Canonical client address from the listener and explicitly trusted proxy policy.
/// Plugins may bound work by it; untrusted forwarding headers never set this value.
#[derive(Clone, Copy)]
pub(crate) struct ClientAddress(pub(crate) IpAddr);

/// Auth admission separates verified sessions from public traffic and trusts only configured proxies.
#[derive(Clone)]
struct SourceAdmission {
    auth: Auth,
    behind_proxy: bool,
    trusted_proxies: Vec<ProxyNetwork>,
    buckets: Arc<Mutex<HashMap<(IpAddr, AuthSourceLane), SourceBucket>>>,
    sessions: Arc<Mutex<HashMap<(String, BrowserSessionLane), SourceBucket>>>,
    session_reads: Arc<SessionReadLimiter>,
}

/// Keep extension traffic separate from login and device ceremonies at the same address.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum AuthSourceLane {
    Browser,
    Device,
    /// A joining host's join-link calls (`link-wait`, `link-checkpoint`, `link-subject`).
    JoinLink,
    ExtensionBrowser,
    ExtensionRedeem,
    /// An approver's first-anchor answer (`anchor-answer`, #897 FA3). It carries a bearer key
    /// and never a cookie, and its budget is its own, so neither browsers nor device codes at
    /// the same address can spend it.
    Anchor,
}

/// The first-anchor answer budget per source and minute (#897 FA3, plan §Limits). One person
/// approving a browser sends one answer; 30 leaves room for a household behind one address and
/// for retries, and the relay adds its own 10 answers a minute per person.
const ANCHOR_ANSWER_PER_MINUTE: u8 = 30;

/// The join-link budget per source and minute (D498, #801). One join polls `link-wait` about
/// six times a minute (each holds up to 10 seconds), and each answer adds a checkpoint fetch, a
/// signature and the wait that returns it; with the first answer and 3 re-signs that is about
/// 18 calls in the busiest minute. 30 leaves room for a second host joining behind the same
/// address. The host's start and redeem stay on the device budget.
const JOIN_LINK_PER_MINUTE: u8 = 30;

/// Total concurrent indexed session-admission reads across all callers.
const GLOBAL_SESSION_READS: usize = 128;

/// Maximum concurrent session-admission reads from one canonical source
/// (IPv4 `/32` or IPv6 `/64`), so one unauthenticated caller cannot exhaust
/// the shared read pool (#630).
const PER_SOURCE_SESSION_READS: usize = 8;

/// Maximum concurrent session-admission reads from one enclosing network
/// (IPv4 `/24` or IPv6 `/48`), so rotating addresses inside one allocation
/// cannot exhaust the shared read pool (#630).
const PER_NETWORK_SESSION_READS: usize = 16;

/// Active in-flight session-admission reads per source and enclosing network.
///
/// Every entry is removed when its count reaches zero, so neither map can
/// hold more than [`GLOBAL_SESSION_READS`] keys at once.
#[derive(Default)]
struct SessionReadCounts {
    sources: HashMap<IpAddr, usize>,
    networks: HashMap<IpAddr, usize>,
}

/// Bounds concurrent session-admission database reads globally, per source,
/// and per enclosing network so fake-cookie contention from one source or
/// network cannot starve signed-in browsers elsewhere (#630).
struct SessionReadLimiter {
    global: Arc<Semaphore>,
    counts: std::sync::Mutex<SessionReadCounts>,
}

/// RAII guard for one in-flight session-admission database read.
///
/// Dropping this guard decrements the per-source and per-network counts first
/// and then releases the global semaphore permit.
struct SessionReadPermit {
    limiter: Arc<SessionReadLimiter>,
    source_key: IpAddr,
    network_key: IpAddr,
    _global: tokio::sync::OwnedSemaphorePermit,
}

impl SessionReadLimiter {
    /// Create a fresh session-read limiter with [`GLOBAL_SESSION_READS`] permits.
    fn new() -> Arc<Self> {
        Arc::new(Self {
            global: Arc::new(Semaphore::new(GLOBAL_SESSION_READS)),
            counts: std::sync::Mutex::default(),
        })
    }

    /// Acquire one session-read permit for `source` without waiting.
    ///
    /// Returns `None` if `source`, its enclosing network, or the global pool
    /// is already at its concurrency cap.
    fn try_acquire(self: &Arc<Self>, source: IpAddr) -> Option<SessionReadPermit> {
        let source_key = device_source(source);
        let network_key = browser_network(source);
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let source_active = counts.sources.get(&source_key).copied().unwrap_or(0);
        let network_active = counts.networks.get(&network_key).copied().unwrap_or(0);
        if source_active >= PER_SOURCE_SESSION_READS || network_active >= PER_NETWORK_SESSION_READS
        {
            return None;
        }
        let global = self.global.clone().try_acquire_owned().ok()?;
        *counts.sources.entry(source_key).or_default() += 1;
        *counts.networks.entry(network_key).or_default() += 1;
        Some(SessionReadPermit {
            limiter: Arc::clone(self),
            source_key,
            network_key,
            _global: global,
        })
    }

    /// Return the number of tracked active source and network keys (tests only).
    #[cfg(test)]
    fn active_counts(&self) -> (usize, usize) {
        let counts = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (counts.sources.len(), counts.networks.len())
    }
}

impl Drop for SessionReadPermit {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        decrement_active(&mut counts.sources, self.source_key);
        decrement_active(&mut counts.networks, self.network_key);
    }
}

/// Decrement an in-flight read counter and remove the entry once it reaches zero.
fn decrement_active(map: &mut HashMap<IpAddr, usize>, key: IpAddr) {
    if let Some(count) = map.get_mut(&key) {
        if *count <= 1 {
            map.remove(&key);
        } else {
            *count -= 1;
        }
    }
}

/// Machine and device approvals have their own capacity, independent of layout traffic.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum BrowserSessionLane {
    /// Layout startup and other signed-in browser requests.
    Browser,
    /// Read or approve a pending device request.
    Approval,
    /// Browser extension profile actions under a verified web session.
    ExtensionProfile,
}

impl SourceAdmission {
    /// A runtime and its router clones share all admission budgets.
    fn new(auth: Auth, behind_proxy: bool, trusted_proxies: Vec<ProxyNetwork>) -> Self {
        Self {
            auth,
            behind_proxy,
            trusted_proxies,
            buckets: Arc::default(),
            sessions: Arc::default(),
            session_reads: SessionReadLimiter::new(),
        }
    }
}

pub(crate) struct SourceBucket {
    window: i64,
    requests: u8,
}

/// The stable reason code [`source_admission`] answers when an `/auth/` path carries a
/// percent-escape (#932). Clients can match it; the message beside it may change.
const AUTH_PATH_ENCODED: &str = "auth_path_encoded";

/// Whether `path` is an `/auth/` path written with any percent-escape.
///
/// `path` is the request target's path alone (`Uri::path`), so a `%` in the query string
/// never counts. Our clients always send these paths as plain kebab-case names, so an
/// escape here can only be an attempt to spell an exact path another way (#932).
fn encoded_auth_path(path: &str) -> bool {
    path.starts_with("/auth/") && path.contains('%')
}

/// Resolve the trusted source and charge auth requests before their bodies are read.
///
/// # Exact-path limits match raw bytes
///
/// Several `/auth/` routes get stricter limits from their exact path: the device and
/// join-link source lanes, the machine-join source charge, and the signed-in approval lanes
/// in [`browser_admission_token`]. These comparisons read the raw path, byte for byte. The
/// generic `/auth/{action}` route decodes percent-escapes afterwards, so `/auth/machine%2Djoin`
/// would miss every exact match here and still reach the `machine-join` action on the looser
/// browser lane. So any escape in an `/auth/` path is refused first, before the source, lane
/// or budget is read: no encoded spelling can reach a looser lane (#932, #897).
async fn source_admission(
    State(policy): State<SourceAdmission>,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let path = request.uri().path();
    if encoded_auth_path(path) {
        // The same 400 and message the auth router gives an unknown action, plus a stable code.
        // The auth router's own no-store layer never sees this answer, so it carries it here.
        return (
            StatusCode::BAD_REQUEST,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({"error":"invalid request","code":AUTH_PATH_ENCODED})),
        )
            .into_response();
    }
    let profile = auth::extension_profile_route(path);
    let auth_route = path.starts_with("/auth/") && path != "/auth/logout";
    let device_route = matches!(path, "/auth/device-start" | "/auth/device-redeem");
    // A joining host's join-link calls carry its poll token like a redeem, but a join makes
    // many more of them, so they have their own budget (D498).
    let join_link_route = matches!(
        path,
        "/auth/link-wait" | "/auth/link-checkpoint" | "/auth/link-subject"
    );
    // An approver's bearer-only answer to a browser's first-anchor request (#897 FA3).
    let anchor_route = path == "/auth/anchor-answer";
    let Some(peer) = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|address| address.0.ip())
    else {
        if auth_route || profile.is_some() {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "request address unavailable",
            )
                .into_response();
        }
        return next.run(request).await;
    };
    let source = if policy.behind_proxy
        && policy
            .trusted_proxies
            .iter()
            .any(|network| network.contains(peer))
    {
        // The proxy's own entry is the last one; see `forwarded` (#1129).
        match forwarded::client_address(request.headers(), &policy.trusted_proxies) {
            Ok(Some(address)) => address,
            Ok(None) => peer,
            Err(forwarded::InvalidForwarded) => {
                return (StatusCode::BAD_REQUEST, "invalid forwarded address").into_response();
            }
        }
    } else {
        peer
    };
    request.extensions_mut().insert(ClientAddress(source));
    // Resolve trusted client metadata once for every plugin, before auth's own
    // request-rate policy. Plugin-specific admission remains in its router.
    if !auth_route && profile.is_none() {
        return next.run(request).await;
    }
    let source_lane = match profile {
        Some(auth::ExtensionProfileRoute::Browser) => AuthSourceLane::ExtensionBrowser,
        Some(auth::ExtensionProfileRoute::Redeem) => AuthSourceLane::ExtensionRedeem,
        None if device_route => AuthSourceLane::Device,
        None if join_link_route => AuthSourceLane::JoinLink,
        None if anchor_route => AuthSourceLane::Anchor,
        None => AuthSourceLane::Browser,
    };
    if matches!(
        source_lane,
        AuthSourceLane::ExtensionRedeem | AuthSourceLane::Anchor
    ) {
        // These routes stay cookie-free even through the API cookie refresh layer. A browser
        // session never answers a first-anchor request (D501): only the bearer is left.
        request.headers_mut().remove(header::COOKIE);
    }
    let Ok(now) = admission_time(&policy.auth) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    #[cfg(feature = "remote")]
    if request.uri().path() == "/auth/machine-join" {
        return match policy.auth.admit_join_source(source, now).await {
            Ok(()) => next.run(request).await,
            Err(refusal) => refusal.into_response(),
        };
    }
    let mut unverified_profile = false;
    if let Some((token, lane)) = browser_admission_token(&policy.auth, &request) {
        // Cookie syntax grants no capacity. Bound concurrent indexed reads
        // per source, per enclosing network, and globally so unauthenticated
        // fake-cookie floods cannot starve signed-in browsers (#630).
        let Some(permit) = policy.session_reads.try_acquire(source) else {
            return (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "1")]).into_response();
        };
        match policy.auth.admission_session(token, now, permit).await {
            Ok(Some(session)) => {
                if let Err(response) = admit_temporal_request(
                    &mut *policy.sessions.lock().await,
                    (session, lane),
                    now,
                    match lane {
                        BrowserSessionLane::Browser => BROWSER_SESSION_PER_MINUTE,
                        BrowserSessionLane::Approval => BROWSER_APPROVAL_PER_MINUTE,
                        BrowserSessionLane::ExtensionProfile => EXTENSION_PROFILE_PER_MINUTE,
                    },
                ) {
                    return response.into_response();
                }
                request
                    .extensions_mut()
                    .insert(auth::AdmittedBrowserSession);
                return next.run(request).await;
            }
            Ok(None) => unverified_profile = lane == BrowserSessionLane::ExtensionProfile,
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }
    // An IPv6 caller rotating hosts inside one /64 shares one public budget.
    // Device-code and extension proof requests each have their own capability and budget.
    let mut buckets = policy.buckets.lock().await;
    if let Err(response) = admit_temporal_request(
        &mut buckets,
        (device_source(source), source_lane),
        now,
        match source_lane {
            AuthSourceLane::Device | AuthSourceLane::ExtensionRedeem => 10,
            AuthSourceLane::JoinLink => JOIN_LINK_PER_MINUTE,
            AuthSourceLane::Anchor => ANCHOR_ANSWER_PER_MINUTE,
            AuthSourceLane::Browser | AuthSourceLane::ExtensionBrowser => 30,
        },
    ) {
        return response.into_response();
    }
    drop(buckets);
    // An unverified profile cookie has spent its source budget. Avoid a
    // second lookup outside the indexed session-admission permit.
    if unverified_profile {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(request).await
}

/// Return the current Unix timestamp for auth admission.
///
/// Production builds always read the system clock. Tests that opt into
/// [`Auth::set_test_http_time`] share that deterministic clock between
/// runtime admission and the auth HTTP adapter so fixtures cannot drift
/// against wall-clock time (#632).
fn admission_time(auth: &Auth) -> Result<i64, ServerError> {
    #[cfg(test)]
    if let Some(now) = auth.test_http_time() {
        return Ok(now);
    }
    #[cfg(not(test))]
    let _ = auth;
    unix_seconds()
}

/// Two startup reads per reload, plus headroom for foreground checks and several open tabs.
const BROWSER_SESSION_PER_MINUTE: u8 = 240;

/// Capacity for twenty complete inspect/start/finish sequences per browser session.
const BROWSER_APPROVAL_PER_MINUTE: u8 = 60;

/// Give profile controls headroom without consuming device approval capacity.
const EXTENSION_PROFILE_PER_MINUTE: u8 = 60;

/// Select the cookie only for same-origin browser requests whose capacity belongs to
/// a signed-in session. Public setup, login, recovery and device-code ceremonies
/// keep their source limit, even if a caller happens to carry a valid cookie.
fn browser_admission_token<'a>(
    auth: &Auth,
    request: &'a Request<axum::body::Body>,
) -> Option<(&'a str, BrowserSessionLane)> {
    if request.method() != axum::http::Method::POST
        || request
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            != Some(&*auth.origin())
    {
        return None;
    }
    let lane = match request.uri().path() {
        "/auth/action-approval-result" if !request.headers().contains_key(header::AUTHORIZATION) => {
            BrowserSessionLane::Approval
        }
        "/auth/device-inspect"
        | "/auth/device-approve-start"
        | "/auth/device-approve-finish"
        | "/auth/link-propose"
        | "/auth/link-status"
        | "/auth/action-approval-review"
        | "/auth/action-approve-start"
        | "/auth/action-approve-finish"
        | "/auth/action-approval-refuse"
        | "/auth/people-command-review"
        | "/auth/people-command-approve"
        | "/auth/secrets-unlock-approve-start"
        | "/auth/secrets-unlock-approve-finish" => BrowserSessionLane::Approval,
        "/auth/status"
        | "/auth/session"
        | "/auth/account-summary"
        | "/auth/add-start"
        | "/auth/wraps"
        | "/auth/recovery-rotate"
        | "/auth/recovery-cancel"
        | "/auth/secrets-unlock-start"
        | "/auth/secrets-unlock-read"
        | "/auth/secrets-unlock-refuse"
        | "/auth/secrets-unlock-wait"
        // A tab's first-anchor start and its long-poll (#897 FA3); the answer is bearer-only.
        | "/auth/anchor-start"
        | "/auth/anchor-wait"
        | "/auth/security-settings"
        | "/auth/security-settings-update"
        | "/auth/api-list"
        | "/auth/api-revoke"
        | "/auth/api-join-review"
        | "/auth/api-join-create"
        | "/auth/api-join-revoke"
        | "/auth/api-join-inbox"
        | "/auth/api-join-dismiss"
        | "/auth/api-join-removal-dismiss"
        // The owner's "Move to a new address" page (D478): signed-in reads it polls and its two taps. On the shared
        // network budget, a household behind one address could refuse the owner's own move.
        | "/auth/move-status"
        | "/auth/move-check"
        | "/auth/move-start"
        | "/auth/move-roster"
        | "/auth/move-end"
        // The signed-in page polls this while it is visible (#580).
        | "/auth/device-waiting" => BrowserSessionLane::Browser,
        path if auth::extension_profile_route(path) == Some(auth::ExtensionProfileRoute::Browser) => {
            BrowserSessionLane::ExtensionProfile
        }
        _ => return None,
    };
    auth::cookies::session(request.headers()).map(|cookie| (cookie.token, lane))
}

/// Mount production source admission around the auth router for in-process HTTP tests.
#[cfg(test)]
pub(crate) fn test_auth_admission_router(auth: Auth) -> Router {
    let admission = SourceAdmission::new(auth.clone(), false, Vec::new());
    auth::router(auth.clone())
        .layer(from_fn_with_state(auth, auth::refresh_api_cookie))
        .layer(from_fn_with_state(admission, source_admission))
}

/// The network an auth caller is accounted to: the IPv4 address,
/// or the /64 of an IPv6 address (one interface allocation; hosts inside it
/// rotate freely). IPv4-mapped IPv6 addresses count as their IPv4 address.
pub(crate) fn device_source(source: IpAddr) -> IpAddr {
    match source {
        IpAddr::V4(_) => source,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
            || IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
            IpAddr::V4,
        ),
    }
}

/// The network a certificate-free recovery peer is accounted to: the IPv4
/// address (an office behind one NAT address is one source, and a /24 would
/// lump neighbours together), or the IPv6 /48. Any VPS gets a /64 or more, so
/// keying on the /64 would let one cheap allocation take every recovery slot
/// or a fresh recovery budget per /64 (#1053). The web port's recovery slots
/// and the recovery source budget on both listeners use it. Only remote code
/// does, so it exists only with the `remote` feature.
#[cfg(feature = "remote")]
pub(crate) fn recovery_network(source: IpAddr) -> IpAddr {
    match device_source(source) {
        v4 @ IpAddr::V4(_) => v4,
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !((1_u128 << 80) - 1)).into()),
    }
}

/// The enclosing network anonymous browser callers share a budget in: the
/// IPv4 /24, or the IPv6 /48 (a site or tunnel-broker allocation). One such
/// network can spend only its own budget, never everyone's (#263, J145 P2-1).
pub(crate) fn browser_network(source: IpAddr) -> IpAddr {
    match device_source(source) {
        IpAddr::V4(v4) => IpAddr::V4((u32::from(v4) & 0xffff_ff00).into()),
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !((1_u128 << 80) - 1)).into()),
    }
}

/// A spent window shares ordinary auth's exact HTTP response without
/// allocating a boxed response for each refused request. A full map never
/// refuses: it evicts (see [`admit_temporal_request`]).
pub(crate) enum TemporalRefusal {
    Budget,
}
impl IntoResponse for TemporalRefusal {
    fn into_response(self) -> Response {
        match self {
            Self::Budget => (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, "60")],
                "too many requests",
            )
                .into_response(),
        }
    }
}

/// Most principals one fixed-window budget map holds.
const TEMPORAL_PRINCIPALS: usize = 4096;

/// Shared fixed-window auth budget. Expired entries are reclaimed without an
/// idle worker. When the map is full, the principal with the oldest window is
/// evicted, so a flood of new principals can never refuse a different caller
/// (#263, J134 P2-1). Eviction only hands the evicted principal a fresh
/// window early, so a flood buys at most one extra window per 4096 principals
/// it brings. Keys must be server-attributed (trusted source network or live
/// authenticated user ID).
pub(crate) fn admit_temporal_request<K: Eq + std::hash::Hash + Clone>(
    buckets: &mut HashMap<K, SourceBucket>,
    principal: K,
    now: i64,
    limit: u8,
) -> Result<(), TemporalRefusal> {
    buckets.retain(|_, bucket| now.saturating_sub(bucket.window) < 60);
    if !buckets.contains_key(&principal) && buckets.len() >= TEMPORAL_PRINCIPALS {
        // The same O(n) pass as the retain above, only on a full map.
        if let Some(oldest) = buckets
            .iter()
            .min_by_key(|(_, bucket)| bucket.window)
            .map(|(key, _)| key.clone())
        {
            buckets.remove(&oldest);
        }
    }
    let bucket = buckets.entry(principal).or_insert(SourceBucket {
        window: now,
        requests: 0,
    });
    if bucket.requests >= limit {
        return Err(TemporalRefusal::Budget);
    }
    bucket.requests += 1;
    Ok(())
}

/// Create private server folders while preserving traversal on an existing base.
#[cfg(unix)]
fn create_data_directory(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.mode() & 0o022 != 0
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "server data directory must be owned by the server and must not allow other users to write it",
        ));
    }
    Ok(())
}

/// Create the server's data folder on platforms without Unix file modes.
#[cfg(not(unix))]
fn create_data_directory(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)
}

/// Set the database to 0600 before SQLite can derive WAL and SHM modes from it.
#[cfg(unix)]
fn protect_database(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.nlink() != 1
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "database must be a regular file owned by the server",
        ));
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
}

/// SQLite manages data file permissions on platforms without Unix file modes.
#[cfg(not(unix))]
fn protect_database(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_private_file(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_private_file(_path: &std::path::Path) -> std::io::Result<()> {
    Ok(())
}

/// Governed actions through the whole server: one authority check and one audit entry (#686).
#[cfg(all(
    test,
    feature = "remote",
    feature = "release",
    feature = "mesh",
    feature = "ssh"
))]
#[path = "governed_actions_tests.rs"]
mod governed_actions_tests;

/// D379 slice 1: the rusqlite runner must accept what this module's sqlx path built.
#[cfg(test)]
#[path = "runtime_rusqlite_compat_tests.rs"]
mod rusqlite_compat_tests;

/// #932: percent-encoded `/auth/` paths stop at source admission on the production router.
#[cfg(test)]
#[path = "runtime_auth_path_tests.rs"]
mod auth_path_tests;

#[cfg(test)]
mod tests {
    //! Verifies startup storage, setup-token socket lifecycle, and proxy validation with local fixtures.

    use super::{
        LISTENER_BIND_RETRY_WINDOW, ProxyNetwork, ServerConfig, TlsFiles, bind_listener_with_retry,
        logging_color, router_with_agent, start_setup_token_socket, validate_config,
    };
    use crate::embedded::EmbeddedAgent;
    use axum::{body::Body, http::Request};
    use infraternal_test_support::SocketTempDir;
    use std::{
        ffi::OsString,
        net::SocketAddr,
        path::{Path, PathBuf},
        str::FromStr,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };
    use tower::ServiceExt;

    /// A private socket fixture directory for one server test, removed when the value drops.
    fn temp_dir() -> SocketTempDir {
        SocketTempDir::new("setup-token.sock").expect("create private server test directory")
    }

    /// Build a local server configuration that uses `data_dir` for test state.
    fn config(data_dir: PathBuf) -> ServerConfig {
        ServerConfig {
            listen: SocketAddr::from(([127, 0, 0, 1], 47361)),
            data_dir,
            public_origin: "https://localhost:47361".to_owned(),
            passkey_domain: None,
            web_root: None,
            tls: Some(TlsFiles {
                certificate: PathBuf::from("unused.crt"),
                private_key: PathBuf::from("unused.key"),
            }),
            behind_proxy: false,
            trusted_proxies: Vec::new(),
            inherited: crate::InheritedListeners::default(),
        }
    }

    /// Startup retries an absent local address and returns the listener after it becomes bindable.
    #[tokio::test]
    async fn listener_bind_retries_address_not_available() {
        let address = SocketAddr::from(([127, 0, 0, 1], 0));
        let attempts = Arc::new(AtomicUsize::new(0));
        let bind_attempts = Arc::clone(&attempts);
        let listener = bind_listener_with_retry(address, move |address| {
            if bind_attempts.fetch_add(1, Ordering::Relaxed) == 0 {
                Err(std::io::Error::from(std::io::ErrorKind::AddrNotAvailable))
            } else {
                std::net::TcpListener::bind(address)
            }
        })
        .await
        .expect("second bind succeeds");

        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        assert_eq!(
            listener.local_addr().expect("bound listener").ip(),
            address.ip()
        );
    }

    /// An assigned address takes the first bind path without entering the retry timer.
    #[tokio::test]
    async fn listener_bind_is_immediate_when_address_is_available() {
        const SAMPLES: usize = 200;
        let address = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut helper_nanos = 0_u128;
        let mut direct_nanos = 0_u128;

        for _ in 0..SAMPLES {
            let started = Instant::now();
            drop(
                bind_listener_with_retry(address, std::net::TcpListener::bind)
                    .await
                    .expect("assigned address binds immediately"),
            );
            helper_nanos += started.elapsed().as_nanos();

            let started = Instant::now();
            drop(std::net::TcpListener::bind(address).expect("direct bind succeeds"));
            direct_nanos += started.elapsed().as_nanos();
        }

        println!(
            "METRIC listener_bind_helper_ns_per={} direct_bind_ns_per={} samples={SAMPLES}",
            helper_nanos / SAMPLES as u128,
            direct_nanos / SAMPLES as u128,
        );
    }

    /// Bind errors other than an absent address return after one attempt.
    #[tokio::test]
    async fn listener_bind_does_not_retry_other_errors() {
        for kind in [
            std::io::ErrorKind::AddrInUse,
            std::io::ErrorKind::PermissionDenied,
        ] {
            let attempts = Arc::new(AtomicUsize::new(0));
            let bind_attempts = Arc::clone(&attempts);
            let error =
                bind_listener_with_retry(SocketAddr::from(([127, 0, 0, 1], 0)), move |_| {
                    bind_attempts.fetch_add(1, Ordering::Relaxed);
                    Err(std::io::Error::from(kind))
                })
                .await
                .expect_err("non-retryable bind error is returned");

            assert_eq!(error.kind(), kind);
            assert_eq!(attempts.load(Ordering::Relaxed), 1);
        }
    }

    /// A missing address cannot extend startup beyond the configured retry window.
    #[tokio::test(start_paused = true)]
    async fn listener_bind_stops_at_the_retry_deadline() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let bind_attempts = Arc::clone(&attempts);
        let started = tokio::time::Instant::now();
        let error = bind_listener_with_retry(SocketAddr::from(([198, 18, 0, 1], 0)), move |_| {
            bind_attempts.fetch_add(1, Ordering::Relaxed);
            Err(std::io::Error::from(std::io::ErrorKind::AddrNotAvailable))
        })
        .await
        .expect_err("missing address reaches its deadline");

        assert_eq!(error.kind(), std::io::ErrorKind::AddrNotAvailable);
        assert_eq!(
            tokio::time::Instant::now() - started,
            LISTENER_BIND_RETRY_WINDOW
        );
        let attempt_count =
            u64::try_from(attempts.load(Ordering::Relaxed)).expect("retry count fits in u64");
        assert_eq!(attempt_count, LISTENER_BIND_RETRY_WINDOW.as_secs() + 1);
    }

    /// The serve loop's shutdown select can cancel a bind retry while it is sleeping.
    #[tokio::test]
    async fn listener_bind_retry_exits_promptly_when_shutdown_is_selected() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let bind_attempts = Arc::clone(&attempts);
        let (shutdown, shutdown_signal) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            tokio::select! {
                _ = shutdown_signal => false,
                _ = bind_listener_with_retry(
                    SocketAddr::from(([198, 18, 0, 1], 0)),
                    move |_| {
                        bind_attempts.fetch_add(1, Ordering::Relaxed);
                        Err(std::io::Error::from(std::io::ErrorKind::AddrNotAvailable))
                    },
                ) => true,
            }
        });

        while attempts.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
        shutdown.send(()).expect("signal shutdown");
        let completed = tokio::time::timeout(Duration::from_millis(100), task)
            .await
            .expect("shutdown should cancel the retry sleep promptly")
            .expect("retry task joins");

        assert!(!completed, "the bind completed instead of being cancelled");
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
    }

    /// The real kernel reports `AddrNotAvailable` until this namespace receives its listen address.
    #[tokio::test]
    #[ignore = "Run in a disposable user/network namespace"]
    async fn listener_bind_retries_until_address_is_assigned_in_network_namespace() {
        const CHILD: &str = "INFRATERNA_LISTENER_NETNS_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let executable = std::env::current_exe().expect("test executable");
            let output = std::process::Command::new("unshare")
                .args(["--user", "--map-root-user", "--net", "--fork", "--kill-child"])
                .arg(executable)
                .args([
                    "--exact",
                    "runtime::tests::listener_bind_retries_until_address_is_assigned_in_network_namespace",
                    "--ignored",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .expect("start isolated test process");
            assert!(
                output.status.success(),
                "unshare child failed: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let loopback = std::process::Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .expect("start loopback");
        assert!(loopback.success(), "could not start loopback");

        let address = SocketAddr::from(([198, 18, 0, 1], 0));
        let attempts = Arc::new(AtomicUsize::new(0));
        let bind_attempts = Arc::clone(&attempts);
        let listener = tokio::spawn(async move {
            bind_listener_with_retry(address, move |address| {
                bind_attempts.fetch_add(1, Ordering::Relaxed);
                std::net::TcpListener::bind(address)
            })
            .await
        });

        tokio::time::timeout(Duration::from_secs(5), async {
            while attempts.load(Ordering::Relaxed) < 4 {
                // sleep: wait about three seconds and confirm four real EADDRNOTAVAIL attempts.
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("listener should retry before address assignment");

        let assigned = std::process::Command::new("ip")
            .args(["address", "add", "198.18.0.1/32", "dev", "lo"])
            .output()
            .expect("assign test address");
        assert!(
            assigned.status.success(),
            "could not assign address: {}",
            String::from_utf8_lossy(&assigned.stderr)
        );

        let listener = listener
            .await
            .expect("listener task")
            .expect("bind succeeds after address assignment");
        assert!(attempts.load(Ordering::Relaxed) >= 3);
        assert_eq!(
            listener.local_addr().expect("bound listener").ip(),
            address.ip()
        );
    }

    /// The real kernel keeps reporting `AddrNotAvailable` when an address stays absent.
    #[tokio::test]
    #[ignore = "Run in a disposable user/network namespace"]
    async fn listener_bind_times_out_if_address_stays_absent_in_network_namespace() {
        const CHILD: &str = "INFRATERNA_LISTENER_TIMEOUT_NETNS_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let executable = std::env::current_exe().expect("test executable");
            let output = std::process::Command::new("unshare")
                .args(["--user", "--map-root-user", "--net", "--fork", "--kill-child"])
                .arg(executable)
                .args([
                    "--exact",
                    "runtime::tests::listener_bind_times_out_if_address_stays_absent_in_network_namespace",
                    "--ignored",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .expect("start isolated test process");
            assert!(
                output.status.success(),
                "unshare child failed: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let loopback = std::process::Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .expect("start loopback");
        assert!(loopback.success(), "could not start loopback");

        let started = Instant::now();
        let error = bind_listener_with_retry(
            SocketAddr::from(([198, 18, 0, 2], 0)),
            std::net::TcpListener::bind,
        )
        .await
        .expect_err("an absent address must not bind");
        let elapsed = started.elapsed();

        assert_eq!(error.kind(), std::io::ErrorKind::AddrNotAvailable);
        assert!(elapsed >= LISTENER_BIND_RETRY_WINDOW);
        assert!(elapsed <= LISTENER_BIND_RETRY_WINDOW + Duration::from_secs(1));
        println!(
            "METRIC missing_address_retry_window_ms={} error={error}",
            elapsed.as_millis()
        );
    }

    /// The production sqlx pool hands out an idle connection without first
    /// pinging its worker: a child process freezes the worker, and checking
    /// out the idle connection must still succeed at once, while a real query
    /// on it is refused by the frozen worker.
    #[tokio::test]
    async fn idle_sqlite_checkout_does_not_wait_for_a_worker_health_probe() {
        const CHILD: &str = "INFRATERNAL_SQLITE_CHECKOUT_CHILD";
        if let Some(directory) = std::env::var_os(CHILD) {
            let source = super::open_database(std::path::Path::new(&directory))
                .await
                .expect("production pool");
            let connect = source.connect_options();
            let options = source
                .options()
                .clone()
                .max_connections(1)
                .min_connections(1)
                .after_connect(|connection, _| {
                    Box::pin(async move {
                        // Freeze the worker before its new connection enters the
                        // idle queue. This deliberate lock leak is confined to a
                        // child process, whose exit releases every fixture resource.
                        std::mem::forget(connection.lock_handle().await?);
                        Ok(())
                    })
                });
            source.close().await;
            let pool = options.connect_lazy_with((*connect).clone());
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while pool.num_idle() != 1 {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("fixture worker entered the idle queue");
            let mut connection =
                tokio::time::timeout(std::time::Duration::from_millis(100), pool.acquire())
                    .await
                    .expect("idle checkout must not wait for a redundant worker ping")
                    .expect("idle connection");
            // Avoiding the probe never converts an unavailable database into
            // authority. The real query still waits for the worker and times out.
            assert!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(100),
                    sqlx::query_scalar::<_, i64>("SELECT 1").fetch_one(&mut *connection),
                )
                .await
                .is_err()
            );
            println!("PASS idle checkout completed; blocked real query refused");
            std::process::exit(0);
        }
        let directory = temp_dir();
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "runtime::tests::idle_sqlite_checkout_does_not_wait_for_a_worker_health_probe",
                "--nocapture",
            ])
            .env(CHILD, &directory)
            .output()
            .expect("isolated worker fixture");
        if directory.exists() {
            std::fs::remove_dir_all(directory).expect("remove child fixture");
        }
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout)
                    .contains("PASS idle checkout completed; blocked real query refused"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// A pinned reader may grow the WAL, but a later reuse must release its retained high-water size.
    /// Hold every pool connection to verify the pragma also covers lazily opened writers.
    #[tokio::test]
    async fn sqlx_wal_shrinks_after_a_pinned_burst() {
        let data_dir = temp_dir();
        let pool = super::open_database(&data_dir).await.unwrap();
        // Keep the session pool open but idle: SQLx commits cannot rely on its checkpoint hook.
        let sessions = infraternal_db::Database::open(
            data_dir.join("infraternal.sqlite"),
            infraternal_db::Options {
                readers: 2,
                create_if_missing: false,
                ..infraternal_db::Options::default()
            },
        )
        .await
        .unwrap();
        let mut connections = Vec::new();
        for _ in 0..8 {
            connections.push(pool.acquire().await.unwrap());
        }
        let mut limits = {
            let mut limits = Vec::new();
            for connection in &mut connections {
                limits.push(
                    sqlx::query_scalar::<_, i64>("PRAGMA journal_size_limit")
                        .fetch_one(&mut **connection)
                        .await
                        .unwrap(),
                );
            }
            limits
        };
        let mut writer = connections.pop().unwrap();
        let mut reader = connections.pop().unwrap();
        sqlx::query("CREATE TABLE burst(v BLOB)")
            .execute(&mut *writer)
            .await
            .unwrap();
        sqlx::query("BEGIN").execute(&mut *reader).await.unwrap();
        let _: i64 = sqlx::query_scalar("SELECT count(*) FROM burst")
            .fetch_one(&mut *reader)
            .await
            .unwrap();
        for _ in 0..20 {
            sqlx::query("INSERT INTO burst VALUES(zeroblob(1048576))")
                .execute(&mut *writer)
                .await
                .unwrap();
        }
        let wal = data_dir.join("infraternal.sqlite-wal");
        let burst = std::fs::metadata(&wal).unwrap().len();
        let pinned: (i64, i64, i64) = sqlx::query_as("PRAGMA wal_checkpoint(PASSIVE)")
            .fetch_one(&mut *writer)
            .await
            .unwrap();
        sqlx::query("ROLLBACK").execute(&mut *reader).await.unwrap();
        // A normal passive checkpoint and subsequent write reuse the WAL without a forced TRUNCATE.
        let released: (i64, i64, i64) = sqlx::query_as("PRAGMA wal_checkpoint(PASSIVE)")
            .fetch_one(&mut *writer)
            .await
            .unwrap();
        sqlx::query("INSERT INTO burst VALUES(zeroblob(8))")
            .execute(&mut *writer)
            .await
            .unwrap();
        let retained = std::fs::metadata(&wal).unwrap().len();
        // Every other connection remains checked out, so acquisition must open a replacement.
        writer.close().await.unwrap();
        let mut replacement = pool.acquire().await.unwrap();
        limits.push(
            sqlx::query_scalar::<_, i64>("PRAGMA journal_size_limit")
                .fetch_one(&mut *replacement)
                .await
                .unwrap(),
        );
        println!(
            "SQLX_WAL burst_bytes={burst} retained_bytes={retained} connection_limits={limits:?} pinned_checkpoint={pinned:?} released_checkpoint={released:?}"
        );
        drop(connections);
        drop(reader);
        drop(replacement);
        pool.close().await;
        sessions.close().await;
        std::fs::remove_dir_all(data_dir).unwrap();
        assert!(burst > 8 * 1024 * 1024);
        assert!(
            retained <= 8 * 1024 * 1024,
            "WAL retained {retained} bytes after reuse"
        );
        assert!(limits.iter().all(|limit| *limit == 8 * 1024 * 1024));
    }

    /// #516 (D395): a normal stop leaves only `infraternal.sqlite` in the data
    /// folder. The sqlx pool stays open here through a held clone, as the
    /// server's routes hold it, and has written through the WAL. Closing only
    /// the D379 pool left `-wal` and `-shm` behind, and a move journal then
    /// recorded two entries that later vanished.
    #[tokio::test]
    async fn a_normal_stop_leaves_no_sqlite_sidecars() {
        let data_dir = temp_dir();
        let pool = super::open_database(&data_dir)
            .await
            .expect("open private server database");
        let auth = crate::auth::Auth::new(pool.clone(), "localhost", "https://localhost:443")
            .await
            .expect("initialize auth against the server database");
        sqlx::query("CREATE TABLE j1119_stop(v TEXT)")
            .execute(&pool)
            .await
            .expect("write through the sqlx pool");
        auth.shutdown_recovery_clock()
            .await
            .expect("stop the recovery checkpoint writer");
        super::close_storage(&auth).await;
        let left: Vec<String> = std::fs::read_dir(&data_dir)
            .expect("list the stopped data folder")
            .map(|entry| {
                entry
                    .expect("data folder entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.starts_with("infraternal.sqlite"))
            .collect();
        drop((auth, pool));
        std::fs::remove_dir_all(&data_dir).expect("remove temporary server database");
        assert_eq!(
            left,
            ["infraternal.sqlite"],
            "a stopped server left SQLite sidecars"
        );
    }

    /// J696 P3 (#473): with `server --data ./x` (and the `./data` default)
    /// the database file is opened by its absolute path, resolved once at
    /// start, so `Auth::new` accepts it and the session statements run on the
    /// D379 pool instead of silently staying on sqlx.
    #[tokio::test]
    async fn a_relative_data_dir_opens_the_database_by_its_absolute_path() {
        let data_dir = PathBuf::from("target").join(format!("relative-{}", uuid::Uuid::new_v4()));
        let pool = super::open_database(&data_dir)
            .await
            .expect("open the database in a relative folder");
        let file = pool.connect_options().get_filename().to_owned();
        let auth = crate::auth::Auth::new(pool.clone(), "localhost", "https://localhost:443")
            .await
            .expect("auth accepts the resolved database");
        let on_pool = auth.sessions_on_pool();
        auth.shutdown_recovery_clock()
            .await
            .expect("stop the recovery checkpoint writer");
        auth.close_database().await;
        drop(auth);
        pool.close().await;
        std::fs::remove_dir_all(&data_dir).expect("remove the relative data folder");
        assert_eq!(
            file,
            std::env::current_dir()
                .expect("working directory")
                .join(&data_dir)
                .join("infraternal.sqlite")
        );
        assert!(on_pool, "the session statements must run on the pool");
    }

    #[tokio::test]
    /// Initialize empty auth storage with a loopback HTTPS passkey origin.
    async fn loopback_https_port_initializes_auth_with_the_server_database() {
        let data_dir = temp_dir();
        let pool = super::open_database(&data_dir)
            .await
            .expect("open private server database");
        let auth = crate::auth::Auth::new(pool.clone(), "localhost", "https://localhost:443")
            .await
            .expect("initialize auth against the server database");
        assert!(auth.setup_required().await.expect("read bootstrap state"));
        auth.shutdown_recovery_clock()
            .await
            .expect("stop the recovery checkpoint writer");
        drop(auth);
        pool.close().await;
        std::fs::remove_dir_all(data_dir).expect("remove temporary server database");
    }

    #[test]
    fn proxy_networks_match_only_their_address_family_and_prefix() {
        let ipv4 = ProxyNetwork::from_str("10.69.69.9/24").expect("valid IPv4 network");
        assert!(ipv4.contains("10.69.69.125".parse().expect("valid IP")));
        assert!(!ipv4.contains("10.69.70.125".parse().expect("valid IP")));
        assert!(!ipv4.contains("::1".parse().expect("valid IP")));

        let ipv6 = ProxyNetwork::from_str("2001:db8::/32").expect("valid IPv6 network");
        assert!(ipv6.contains("2001:db8:1::1".parse().expect("valid IP")));
        assert!(ProxyNetwork::from_str("10.0.0.1/33").is_err());
    }

    #[test]
    fn empty_no_color_does_not_disable_terminal_logs() {
        assert!(logging_color(true, None));
        assert!(logging_color(true, Some(OsString::new())));
        assert!(!logging_color(true, Some(OsString::from("1"))));
        assert!(!logging_color(false, None));
    }

    /// The ordinary runtime, rather than a standalone plugin router, must expose admission.
    #[cfg(feature = "ssh")]
    #[tokio::test]
    async fn production_router_exposes_bootstrap_owner_admission() {
        use tokio_tungstenite::{connect_async, tungstenite::client::IntoClientRequest};
        let data_dir =
            PathBuf::from("target").join(format!("bootstrap-route-{}", uuid::Uuid::new_v4()));
        let (socket, _peer) = tokio::net::UnixStream::pair().expect("fixture socket");
        let (app, _) = router_with_agent(
            config(data_dir.clone()),
            EmbeddedAgent::from_test_socket(socket),
        )
        .await
        .expect("ordinary runtime router");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("fixture listener");
        let address = listener.local_addr().expect("fixture address");
        let serving = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("fixture serving");
        });
        let mut request = format!("ws://{address}/v1/bootstrap/ws")
            .into_client_request()
            .expect("WebSocket handshake");
        request.headers_mut().insert(
            axum::http::header::ORIGIN,
            "https://localhost:47361".parse().expect("fixture Origin"),
        );
        let result = connect_async(request).await;
        serving.abort();
        let _ = serving.await;
        std::fs::remove_dir_all(data_dir).expect("remove fixture storage");
        let Err(tokio_tungstenite::tungstenite::Error::Http(response)) = result else {
            panic!("unauthenticated bootstrap must be refused");
        };
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn router_migrates_private_storage_and_serves_health() {
        let data_dir = temp_dir();
        let (agent_socket, _agent_peer) = tokio::net::UnixStream::pair().expect("socketpair");
        let (app, _) = router_with_agent(
            config(data_dir.clone()),
            EmbeddedAgent::from_test_socket(agent_socket),
        )
        .await
        .expect("server router startup");
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .expect("health request"),
            )
            .await
            .expect("health response");
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert!(data_dir.join("infraternal.sqlite").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&data_dir)
                .expect("data directory metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
            let mode = std::fs::metadata(data_dir.join("infraternal.sqlite"))
                .expect("database metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        std::fs::remove_dir_all(data_dir).expect("remove temporary data directory");
    }

    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn production_router_mounts_the_bearer_action_endpoint() {
        let data_dir = temp_dir();
        let (agent_socket, _agent_peer) = tokio::net::UnixStream::pair().expect("socketpair");
        let (app, _) = router_with_agent(
            config(data_dir.clone()),
            EmbeddedAgent::from_test_socket(agent_socket),
        )
        .await
        .expect("server router startup");
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/actions/remote.host.list")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .expect("action request"),
            )
            .await
            .expect("action response");
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
        std::fs::remove_dir_all(data_dir).expect("remove temporary data directory");
    }

    /// J137 P3-1: a well-formed bearer that is not a key learns nothing about the catalogue.
    /// Unknown, non-key-callable and key-callable ids all get the same 403; only a caller
    /// whose key authenticates can tell an unknown action (404) from an out-of-scope one.
    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn an_unknown_bearer_cannot_probe_action_ids() {
        let data_dir = temp_dir();
        let (agent_socket, _agent_peer) = tokio::net::UnixStream::pair().expect("socketpair");
        let (app, _) = router_with_agent(
            config(data_dir.clone()),
            EmbeddedAgent::from_test_socket(agent_socket),
        )
        .await
        .expect("server router startup");
        let pool = super::open_database(&data_dir)
            .await
            .expect("reopen real SQLite");
        let token = "fixture-probe-read-key-never-print";
        let now = super::unix_seconds().expect("current time");
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash) VALUES('owner','owner',1,'x')")
            .execute(&pool)
            .await
            .expect("owner");
        sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES(?,'owner','fixture-cli','[\"status:read\"]',?,?,0)")
            .bind(crate::auth::hash(token))
            .bind(now)
            .bind(now + 3600)
            .execute(&pool)
            .await
            .expect("key");
        let status = |bearer: &'static str, action: &'static str| {
            let app = app.clone();
            async move {
                app.oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/v1/actions/{action}"))
                        .header("content-type", "application/json")
                        .header("authorization", format!("Bearer {bearer}"))
                        .body(Body::from("{}"))
                        .expect("action request"),
                )
                .await
                .expect("action response")
                .status()
            }
        };
        for action in ["no.such.action", "server.status", "remote.ca.bootstrap"] {
            assert_eq!(
                status("not-a-key", action).await,
                axum::http::StatusCode::FORBIDDEN,
                "{action}"
            );
        }
        assert_eq!(
            status(token, "no.such.action").await,
            axum::http::StatusCode::NOT_FOUND
        );
        assert_eq!(
            status(token, "server.status").await,
            axum::http::StatusCode::OK
        );
        pool.close().await;
        std::fs::remove_dir_all(data_dir).expect("remove temporary data directory");
    }

    /// Creating or widening access happens only in the signed-in browser [D333, D375 A4] (#733).
    /// A key holding every scope a person can approve is refused over the real route, which is also
    /// the only way the CLI reaches an action, and nothing is written.
    #[cfg(all(feature = "remote", feature = "ssh", feature = "mesh"))]
    #[tokio::test]
    async fn an_api_key_with_every_scope_cannot_widen_access() {
        let data_dir = temp_dir();
        let (agent_socket, _agent_peer) = tokio::net::UnixStream::pair().expect("socketpair");
        let (app, _) = router_with_agent(
            config(data_dir.clone()),
            EmbeddedAgent::from_test_socket(agent_socket),
        )
        .await
        .expect("server router startup");
        let pool = super::open_database(&data_dir)
            .await
            .expect("reopen real SQLite");
        let token = "fixture-all-scope-key-never-print";
        let now = super::unix_seconds().expect("current time");
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash) VALUES('owner','owner',1,'x')")
            .execute(&pool)
            .await
            .expect("owner");
        sqlx::query(r#"INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES(?,'owner','fixture-cli','["hosts:read","hosts:write","sessions:read","status:read","terminal:connect","actions:dry-run","people:read","people:write"]',?,?,0)"#)
            .bind(crate::auth::hash(token))
            .bind(now)
            .bind(now + 3600)
            .execute(&pool)
            .await
            .expect("key");
        // Every row that decides access, and every audit row these actions would write. A new
        // database already holds the starter login rule, so the count is compared, not zero.
        let stored = || {
            sqlx::query_scalar::<_, i64>(
                "SELECT (SELECT count(*) FROM mesh_grants)+(SELECT count(*) FROM mesh_tag_members)\
                 +(SELECT count(*) FROM login_rules)+(SELECT count(*) FROM login_names_match)\
                 +(SELECT count(*) FROM mesh_ssh_hosts)\
                 +(SELECT count(*) FROM mesh_audit WHERE action GLOB 'mesh.grant.*' OR action GLOB 'mesh.tag.*' OR action GLOB 'mesh-ssh.*')",
            )
            .fetch_one(&pool)
        };
        let before = stored().await.expect("access tables");
        for (action, body) in [
            (
                "mesh.grant.create",
                serde_json::json!({"name":"all","from":{"Node":1},"to":{"Node":2},"both_ways":true}),
            ),
            (
                "mesh.grant.rename",
                serde_json::json!({"name":"web","new_name":"wider"}),
            ),
            (
                "mesh.tag.member.add",
                serde_json::json!({"tag":"prod","node_id":1}),
            ),
            (
                "mesh-ssh.login-rule-add",
                serde_json::json!({"subject":null,"account_kind":"named","account":"root","host":null}),
            ),
            (
                "mesh-ssh.names-match",
                serde_json::json!({"host":"server","enabled":true}),
            ),
            (
                "mesh-ssh.set",
                serde_json::json!({"host":"server","enabled":true}),
            ),
        ] {
            let (status, _) = post_key_action(&app, token, action, body).await;
            assert_eq!(status, axum::http::StatusCode::NOT_FOUND, "{action}");
        }
        assert_eq!(stored().await.expect("access tables"), before);
        pool.close().await;
        std::fs::remove_dir_all(data_dir).expect("remove temporary data directory");
    }

    /// POST one key action through the real router and return its status and JSON body.
    #[cfg(feature = "remote")]
    async fn post_key_action(
        app: &axum::Router,
        token: &str,
        action: &str,
        body: serde_json::Value,
    ) -> (axum::http::StatusCode, serde_json::Value) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/actions/{action}"))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(body.to_string()))
                    .expect("action request"),
            )
            .await
            .expect("action response");
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("action body");
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    /// A CLI that still calls the address the server moved from gets its answer and the moved
    /// notice, signed with its own key, over the real key route (D478, #784): through `Host`
    /// on HTTP/1.1 and through the URI authority on HTTP/2. The new address gets no notice,
    /// and a bearer that is not a key is refused.
    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn a_cli_on_the_old_address_learns_the_move_over_the_key_route() {
        const NEW: &str = "https://new.example.test";
        let data_dir = temp_dir();
        let (agent_socket, _agent_peer) = tokio::net::UnixStream::pair().expect("socketpair");
        let (app, auth) = super::build_router(
            config(data_dir.clone()),
            Some(EmbeddedAgent::from_test_socket(agent_socket)),
        )
        .await
        .expect("server router startup");
        let pool = super::open_database(&data_dir)
            .await
            .expect("reopen real SQLite");
        let token = "fixture-move-confirm-key-never-print";
        let now = super::unix_seconds().expect("current time");
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash) VALUES('owner','owner',1,'x')")
            .execute(&pool)
            .await
            .expect("owner");
        sqlx::query(r#"INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES(?,'owner','fixture-cli','["status:read"]',?,?,0)"#)
            .bind(crate::auth::hash(token))
            .bind(now)
            .bind(now + 3600)
            .execute(&pool)
            .await
            .expect("key");
        auth.set_addresses(
            crate::auth::addresses::Addresses::moving("https://localhost:47361", "localhost", NEW)
                .expect("move addresses"),
        );
        let confirm = |uri: &'static str, host: Option<&'static str>, key: &'static str| {
            let app = app.clone();
            async move {
                let mut request = Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("authorization", format!("Bearer {key}"));
                if let Some(host) = host {
                    request = request.header("host", host);
                }
                let response = app
                    .oneshot(request.body(Body::empty()).expect("confirm request"))
                    .await
                    .expect("confirm response");
                let status = response.status();
                let notice = response
                    .headers()
                    .get(crate::auth::server_move::MOVED_TO_HEADER)
                    .map(|value| value.to_str().expect("ascii notice").to_owned());
                let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                    .await
                    .expect("confirm body");
                (
                    status,
                    notice,
                    serde_json::from_slice::<serde_json::Value>(&body)
                        .unwrap_or(serde_json::Value::Null),
                )
            }
        };
        let expected = format!(
            "{NEW}; mac={}",
            crate::auth::server_move::cli_statement(token, "https://localhost:47361", NEW)
                .expect("statement")
        );
        // HTTP/1.1 through the old name.
        let (status, notice, body) =
            confirm("/v1/move/confirm", Some("localhost:47361"), token).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(body["origin"], NEW);
        assert_eq!(notice.as_deref(), Some(expected.as_str()));
        // HTTP/2 through the old name: no `Host`, only the authority.
        let (status, notice, _) =
            confirm("https://localhost:47361/v1/move/confirm", None, token).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(notice.as_deref(), Some(expected.as_str()));
        // The new name: the same answer, no notice.
        let (status, notice, body) =
            confirm("/v1/move/confirm", Some("new.example.test"), token).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(body["origin"], NEW);
        assert_eq!(notice, None);
        // Not a key: refused.
        let (status, _, _) = confirm(
            "/v1/move/confirm",
            Some("localhost:47361"),
            "fixture-not-a-key",
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
        pool.close().await;
        std::fs::remove_dir_all(data_dir).expect("remove temporary data directory");
    }

    /// A key scope is not a machine grant. A failing logs read does not take
    /// the rest of the server's API down. A key withdrawn mid-read stays ended
    /// (#580), so the role checks run with a freshly issued key.
    #[cfg(all(feature = "remote", feature = "mesh"))]
    #[tokio::test]
    async fn logs_ownership_fences_reads_and_role_failure_leaves_server_ready() {
        use axum::http::StatusCode;
        let data = temp_dir();
        let (socket, _peer) = tokio::net::UnixStream::pair().unwrap();
        let (app, _) = router_with_agent(
            config(data.clone()),
            EmbeddedAgent::from_test_socket(socket),
        )
        .await
        .unwrap();
        let pool = super::open_database(&data).await.unwrap();
        let person = uuid::Uuid::new_v4();
        let key = "fixture-logs-reader";
        let now = super::unix_seconds().unwrap();
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash) VALUES(?,'owner',1,'x')")
            .bind(person.to_string())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead)
             VALUES(?,?,'fixture','[\"logs:read\",\"status:read\"]',?,?,0)",
        )
        .bind(crate::auth::hash(key))
        .bind(person.to_string())
        .bind(now)
        .bind(now + 3600)
        .execute(&pool)
        .await
        .unwrap();

        let search = serde_json::json!({ "host_id": uuid::Uuid::nil(), "query": "failed" });
        assert_eq!(
            post_key_action(&app, key, "logs.summary.search", search.clone())
                .await
                .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        // The audit write runs after the first ownership checks. Withdraw the
        // bearer at exactly that boundary, including when storage is unavailable.
        sqlx::query(
            "CREATE TRIGGER withdraw_logs_key BEFORE INSERT ON api_read_audit
             WHEN NEW.action_id='logs.summary.search'
             BEGIN UPDATE api_keys SET dead=1 WHERE token_hash=NEW.key_id; END",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            post_key_action(&app, key, "logs.summary.search", search.clone())
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        sqlx::query("DROP TRIGGER withdraw_logs_key")
            .execute(&pool)
            .await
            .unwrap();
        // The refusal ended the withdrawn key for good: its verifier row moved
        // to the metadata-only history (#580), so no later write can revive it.
        let withdrawn_verifiers: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM api_keys WHERE token_hash=?")
                .bind(crate::auth::hash(key))
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(withdrawn_verifiers, 0);
        // The role half of the test needs a live bearer, so issue a fresh one
        // with the same scopes instead of reviving the ended key.
        let key = "fixture-logs-reader-after-withdrawal";
        sqlx::query(
            "INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead)
             VALUES(?,?,'fixture','[\"logs:read\",\"status:read\"]',?,?,0)",
        )
        .bind(crate::auth::hash(key))
        .bind(person.to_string())
        .bind(now)
        .bind(now + 3600)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE users SET owner=0 WHERE id=?")
            .bind(person.to_string())
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            post_key_action(&app, key, "logs.summary.search", search)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post_key_action(&app, key, "server.status", serde_json::json!({}))
                .await
                .0,
            StatusCode::OK
        );
        pool.close().await;
        drop(app);
        std::fs::remove_dir_all(data).unwrap();
    }

    /// A successful read must withhold its groups when audit withdraws the machine.
    #[cfg(all(feature = "remote", feature = "mesh"))]
    #[tokio::test]
    async fn machine_withdrawn_during_successful_logs_audit_withholds_groups() {
        use axum::http::StatusCode;
        let data = temp_dir();
        let pool = super::open_database(&data).await.unwrap();
        let auth = crate::auth::Auth::new(
            pool.clone(),
            "auth.example.test",
            "https://auth.example.test",
        )
        .await
        .unwrap();
        let key = "fixture-successful-logs-reader";
        let host = removal_fixture(&pool, &[key]).await;
        sqlx::query(r#"UPDATE api_keys SET scopes='["logs:read"]'"#)
            .execute(&pool)
            .await
            .unwrap();
        let now = super::unix_seconds().unwrap();
        let path = data.join("logs-summary.sqlite");
        let store = infraternal_plugin_logs::Store::open(&path).await.unwrap();
        let group = infraternal_plugin_logs::Group {
            event: infraternal_plugin_logs::Event::ServiceFailed,
            repeat: 7,
        };
        store.replace(host, now, vec![group]).await.unwrap();
        drop(store);

        let (socket, _peer) = tokio::net::UnixStream::pair().unwrap();
        let state = crate::websocket::WebSocketState::new(
            auth.clone(),
            pool.clone(),
            EmbeddedAgent::from_test_socket(socket),
        )
        .await
        .unwrap()
        .with_logs_role(Some(crate::logs_role::Role::local_fixture(path)));
        let removal = crate::remote_removal::Removal::new(
            auth.clone(),
            pool.clone(),
            crate::enrollment::EnrollmentStore::new(pool.clone()),
            crate::remote_runtime::RemoteHosts::default(),
            data.join("trust"),
        );
        let app = crate::api_actions::router(
            pool.clone(),
            removal,
            state,
            crate::api_actions::ActionGuard::new(auth, pool.clone()),
        );
        let too_many_words = serde_json::json!({
            "host_id": host,
            "query": "one.two.three.four.five.six.seven.eight.nine.ten.eleven.twelve.thirteen.fourteen.fifteen.sixteen.seventeen",
        });
        let (status, error) =
            post_key_action(&app, key, "logs.summary.search", too_many_words).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            error["error"]
                .as_str()
                .is_some_and(|message| message.contains("16 words"))
        );

        let search = serde_json::json!({ "host_id": host, "query": "failed" });
        assert_eq!(
            post_key_action(&app, key, "logs.summary.search", search.clone()).await,
            (StatusCode::OK, serde_json::json!({ "groups": [group] })),
        );
        sqlx::query(
            "CREATE TRIGGER withdraw_logs_machine BEFORE INSERT ON api_read_audit
             WHEN NEW.action_id='logs.summary.search' AND NEW.failed=0
             BEGIN UPDATE remote_hosts SET revoked_at=1 WHERE owner_id=NEW.person_id; END",
        )
        .execute(&pool)
        .await
        .unwrap();
        let (status, reply) = post_key_action(&app, key, "logs.summary.search", search).await;
        assert!(
            !host_is_live(&pool, host).await,
            "audit did not see a successful read"
        );
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(reply.get("groups").is_none());
        drop(app);
        pool.close().await;
        std::fs::remove_dir_all(data).unwrap();
    }

    /// An owner, `hosts:write` keys with the given names and one live host, in the real database.
    #[cfg(feature = "remote")]
    async fn removal_fixture(pool: &sqlx::SqlitePool, tokens: &[&str]) -> uuid::Uuid {
        let now = super::unix_seconds().expect("current time");
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash) VALUES('owner','owner',1,'x')")
            .execute(pool)
            .await
            .expect("owner");
        for token in tokens {
            sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES(?,'owner','fixture-cli','[\"hosts:write\"]',?,?,0)")
                .bind(crate::auth::hash(token))
                .bind(now)
                .bind(now + 3600)
                .execute(pool)
                .await
                .expect("key");
        }
        let host = uuid::Uuid::new_v4();
        sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'owner','rootful',0,1)")
            .bind(host.as_bytes().as_slice())
            .execute(pool)
            .await
            .expect("host");
        host
    }

    #[cfg(feature = "remote")]
    async fn host_is_live(pool: &sqlx::SqlitePool, host: uuid::Uuid) -> bool {
        sqlx::query_scalar("SELECT revoked_at IS NULL FROM remote_hosts WHERE id=?")
            .bind(host.as_bytes().as_slice())
            .fetch_one(pool)
            .await
            .expect("host row")
    }

    /// Forget requires hosts:write and a reviewed dry run; its audit commits with the tombstone.
    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn forget_pending_host_api_enforces_scope_review_and_audit() {
        let data_dir = temp_dir();
        let (agent_socket, _agent_peer) = tokio::net::UnixStream::pair().expect("socketpair");
        let (app, _) = router_with_agent(
            config(data_dir.clone()),
            EmbeddedAgent::from_test_socket(agent_socket),
        )
        .await
        .expect("server router startup");
        let pool = super::open_database(&data_dir).await.expect("real SQLite");
        let token = "fixture-forget-key-never-print";
        let read_token = "fixture-forget-read-key-never-print";
        let host = removal_fixture(&pool, &[token, read_token]).await;
        let now = super::unix_seconds().expect("time");
        sqlx::query("UPDATE api_keys SET scopes='[\"hosts:read\"]' WHERE token_hash=?")
            .bind(crate::auth::hash(read_token))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO remote_certificates(fingerprint,host_id,issuer_fingerprint,public_key,not_before,not_after,execution_uid) VALUES(zeroblob(32),?1,zeroblob(32),zeroblob(32),?2,?3,(SELECT execution_uid FROM remote_hosts WHERE id=?1))")
            .bind(host.as_bytes().as_slice()).bind(now - 604_800 + 3600).bind(now + 3600).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO remote_login_cleanup(host_id,person_id) VALUES(?,'owner')")
            .bind(host.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO remote_host_removals(host_id,owner_id,requested_at,uninstall,host_cleanup) VALUES(?,'owner',1,1,'pending')")
            .bind(host.as_bytes().as_slice()).execute(&pool).await.unwrap();
        let action = "remote.host.forget";
        let (status, _) = post_key_action(
            &app,
            read_token,
            action,
            serde_json::json!({"host_id":host,"dry_run":true}),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
        let (status, _) = post_key_action(
            &app,
            token,
            action,
            serde_json::json!({"host_id":host,"dry_run":false}),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        assert!(host_is_live(&pool, host).await);
        let (status, review) = post_key_action(
            &app,
            token,
            action,
            serde_json::json!({"host_id":host,"dry_run":true}),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(host_is_live(&pool, host).await);
        // A reviewed target can finish cleanup before commit, making it ineligible.
        sqlx::query("UPDATE remote_login_cleanup SET confirmed=1 WHERE host_id=?")
            .bind(host.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
        let (status, _) = post_key_action(&app, token, action, serde_json::json!({"host_id":host,"dry_run":false,"review_token":review["review_token"]})).await;
        assert_eq!(status, axum::http::StatusCode::CONFLICT);
        assert!(host_is_live(&pool, host).await);
        let forgotten: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mesh_audit WHERE action='remote.host.forget' AND resource=?",
        )
        .bind(host.to_string())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            forgotten, 0,
            "a state conflict must not record a successful Forget"
        );
        sqlx::query("UPDATE remote_login_cleanup SET confirmed=0 WHERE host_id=?")
            .bind(host.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
        let (status, review) = post_key_action(
            &app,
            token,
            action,
            serde_json::json!({"host_id":host,"dry_run":true}),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let effect = review["effect"].as_str().expect("manual cleanup guidance");
        for item in ["service unit", "agent files", "identity key"] {
            assert!(effect.contains(item), "dry run must name {item}");
        }
        let input = serde_json::json!({"host_id":host,"dry_run":false,"review_token":review["review_token"]});
        let (status, result) = post_key_action(&app, token, action, input.clone()).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(result["state"], "forgotten");
        assert!(!host_is_live(&pool, host).await);
        let audit: (String, Option<String>) = sqlx::query_as("SELECT state,result FROM api_action_audit WHERE action_id='remote.host.forget' AND key_id=? ORDER BY id DESC LIMIT 1")
            .bind(crate::auth::hash(token)).fetch_one(&pool).await.unwrap();
        assert_eq!(audit, ("complete".into(), Some("forgotten".into())));
        let (status, _) = post_key_action(&app, token, action, input).await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        pool.close().await;
        std::fs::remove_dir_all(data_dir).expect("remove temporary data directory");
    }

    /// J154 P2-2 / D28: "a destructive MCP action needs a dry run first". A key cannot remove
    /// a host in one call: `dry_run: false` without the dry run's review token is refused.
    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn a_removal_without_a_review_token_is_refused_and_the_host_stays() {
        let data_dir = temp_dir();
        let (agent_socket, _agent_peer) = tokio::net::UnixStream::pair().expect("socketpair");
        let (app, _) = router_with_agent(
            config(data_dir.clone()),
            EmbeddedAgent::from_test_socket(agent_socket),
        )
        .await
        .expect("server router startup");
        let pool = super::open_database(&data_dir)
            .await
            .expect("reopen real SQLite");
        let token = "fixture-one-call-removal-key-never-print";
        let host = removal_fixture(&pool, &[token]).await;
        let (status, _) = post_key_action(
            &app,
            token,
            "remote.host.remove",
            serde_json::json!({"host_id": host, "dry_run": false}),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        assert!(host_is_live(&pool, host).await, "the host stays");
        pool.close().await;
        std::fs::remove_dir_all(data_dir).expect("remove temporary data directory");
    }

    /// Found on the test server (#303, J94e): the dry run of a host the owner does not have
    /// answered 403, which the CLI reads as a dead key ("Signed out"). The key is fine; the
    /// host is missing, so the answer is 404.
    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn a_dry_run_of_an_unknown_host_is_not_found_not_a_dead_key() {
        let data_dir = temp_dir();
        let (agent_socket, _agent_peer) = tokio::net::UnixStream::pair().expect("socketpair");
        let (app, _) = router_with_agent(
            config(data_dir.clone()),
            EmbeddedAgent::from_test_socket(agent_socket),
        )
        .await
        .expect("server router startup");
        let pool = super::open_database(&data_dir)
            .await
            .expect("reopen real SQLite");
        let token = "fixture-unknown-host-key-never-print";
        removal_fixture(&pool, &[token]).await;
        let (status, _) = post_key_action(
            &app,
            token,
            "remote.host.remove",
            serde_json::json!({"host_id": uuid::Uuid::new_v4(), "dry_run": true}),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        pool.close().await;
        std::fs::remove_dir_all(data_dir).expect("remove temporary data directory");
    }

    /// D28 through the real router: the dry run's token removes the host once. Another key,
    /// another host, a replay and a token on a dry run are refused, and refusals are audited.
    #[cfg(feature = "remote")]
    #[tokio::test]
    // One real-router sequence through the review, approval request and audit.
    async fn a_removal_needs_its_own_dry_run_token_once() {
        use axum::http::StatusCode;
        use serde_json::json;
        let data_dir = temp_dir();
        let (agent_socket, _agent_peer) = tokio::net::UnixStream::pair().expect("socketpair");
        let (app, _) = router_with_agent(
            config(data_dir.clone()),
            EmbeddedAgent::from_test_socket(agent_socket),
        )
        .await
        .expect("server router startup");
        let pool = super::open_database(&data_dir)
            .await
            .expect("reopen real SQLite");
        let token = "fixture-reviewed-removal-key-never-print";
        let other = "fixture-other-removal-key-never-print";
        let host = removal_fixture(&pool, &[token, other]).await;
        let remove = "remote.host.remove";
        let dry_run = |bearer| {
            post_key_action(
                &app,
                bearer,
                remove,
                json!({"host_id": host, "dry_run": true}),
            )
        };

        let (status, review) = dry_run(token).await;
        assert_eq!(status, StatusCode::OK, "{review}");
        assert_eq!(review["dry_run"], true);
        assert_eq!(review["review_expires_in"], 120);
        let review_token = review["review_token"]
            .as_str()
            .expect("review token")
            .to_owned();
        assert!(host_is_live(&pool, host).await, "a dry run changes nothing");

        let (status, refusal) = post_key_action(
            &app,
            other,
            remove,
            json!({"host_id": host, "dry_run": false, "review_token": review_token}),
        )
        .await;
        assert_eq!(
            (status, refusal["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("review_invalid"))
        );
        assert!(
            host_is_live(&pool, host).await,
            "another key's call spent the token, nothing else"
        );

        let (_, review) = dry_run(token).await;
        let review_token = review["review_token"].as_str().unwrap().to_owned();
        let (status, refusal) = post_key_action(
            &app,
            token,
            remove,
            json!({"host_id": uuid::Uuid::new_v4(), "dry_run": false, "review_token": review_token}),
        )
        .await;
        assert_eq!(
            (status, refusal["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("review_invalid"))
        );

        let (status, _) = post_key_action(
            &app,
            token,
            remove,
            json!({"host_id": host, "dry_run": true, "review_token": "x"}),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "a dry run carries no token"
        );

        let (_, review) = dry_run(token).await;
        let review_token = review["review_token"].as_str().unwrap().to_owned();
        let real = json!({"host_id": host, "dry_run": false, "review_token": review_token});
        let (status, challenge) = post_key_action(&app, token, remove, real.clone()).await;
        assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{challenge}");
        assert_eq!(challenge["code"], "approval_needed");
        assert!(host_is_live(&pool, host).await);
        let (status, refusal) = post_key_action(&app, token, remove, real).await;
        assert_eq!(
            (status, refusal["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("review_invalid")),
            "a replay"
        );

        let audit: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT state,result FROM api_action_audit WHERE action_id='remote.host.remove' AND key_id=? ORDER BY id",
        )
        .bind(crate::auth::hash(token))
        .fetch_all(&pool)
        .await
        .expect("audit");
        let audit: Vec<(&str, Option<&str>)> = audit
            .iter()
            .map(|(s, r)| (s.as_str(), r.as_deref()))
            .collect();
        assert_eq!(
            audit,
            [
                ("complete", Some("dry_run")),
                ("complete", Some("dry_run")),
                ("denied", Some("review_invalid")),
                ("failed", None),
                ("complete", Some("dry_run")),
                ("pending", None),
                ("denied", Some("review_invalid")),
            ]
        );
        pool.close().await;
        std::fs::remove_dir_all(data_dir).expect("remove temporary data directory");
    }

    /// J154 P2-1: reads by key are one summary row per key, action and minute, never one audit
    /// row per call.
    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn key_reads_are_counted_per_minute_not_written_per_call() {
        let data_dir = temp_dir();
        let (agent_socket, _agent_peer) = tokio::net::UnixStream::pair().expect("socketpair");
        let (app, _) = router_with_agent(
            config(data_dir.clone()),
            EmbeddedAgent::from_test_socket(agent_socket),
        )
        .await
        .expect("server router startup");
        let pool = super::open_database(&data_dir)
            .await
            .expect("reopen real SQLite");
        let token = "fixture-read-count-key-never-print";
        let now = super::unix_seconds().expect("current time");
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash) VALUES('owner','owner',1,'x')")
            .execute(&pool)
            .await
            .expect("owner");
        sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES(?,'owner','fixture-cli','[\"status:read\"]',?,?,0)")
            .bind(crate::auth::hash(token))
            .bind(now)
            .bind(now + 3600)
            .execute(&pool)
            .await
            .expect("key");
        for _ in 0..5 {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/actions/server.status")
                        .header("content-type", "application/json")
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::from("{}"))
                        .expect("action request"),
                )
                .await
                .expect("action response");
            assert_eq!(response.status(), axum::http::StatusCode::OK);
        }
        let per_call: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM api_action_audit")
            .fetch_one(&pool)
            .await
            .expect("audit rows");
        assert_eq!(per_call, 0, "reads write no per-call row");
        let (rows, calls, failed): (i64, i64, i64) = sqlx::query_as(
            "SELECT COUNT(*),SUM(calls),SUM(failed) FROM api_read_audit WHERE key_id=? AND action_id='server.status'",
        )
        .bind(crate::auth::hash(token))
        .fetch_one(&pool)
        .await
        .expect("read summary");
        // Five calls can straddle one minute boundary.
        assert!(matches!(rows, 1 | 2), "{rows}");
        assert_eq!((calls, failed), (5, 0));
        pool.close().await;
        std::fs::remove_dir_all(data_dir).expect("remove temporary data directory");
    }

    /// Host inventory is a server-side socket plugin, not an infraternal agent descriptor; the
    /// bearer route must find it in the same runtime the browser socket dispatches to.
    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn live_read_key_reaches_the_server_plugin_host_inventory() {
        let data_dir = temp_dir();
        let (agent_socket, _agent_peer) = tokio::net::UnixStream::pair().expect("socketpair");
        let (app, _) = router_with_agent(
            config(data_dir.clone()),
            EmbeddedAgent::from_test_socket(agent_socket),
        )
        .await
        .expect("server router startup");
        let pool = super::open_database(&data_dir)
            .await
            .expect("reopen real SQLite");
        let token = "fixture-inventory-key-never-print";
        let now = super::unix_seconds().expect("current time");
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash) VALUES('owner','owner',1,'x')")
            .execute(&pool)
            .await
            .expect("owner");
        sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES(?,'owner','fixture-cli','[\"hosts:read\"]',?,?,0)")
            .bind(crate::auth::hash(token))
            .bind(now)
            .bind(now + 3600)
            .execute(&pool)
            .await
            .expect("key");
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/actions/remote.host.list")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from("{}"))
                    .expect("action request"),
            )
            .await
            .expect("action response");
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("inventory body");
        let inventory: serde_json::Value = serde_json::from_slice(&body).expect("inventory json");
        assert!(inventory["hosts"].is_array(), "{inventory}");
        pool.close().await;
        std::fs::remove_dir_all(data_dir).expect("remove temporary data directory");
    }

    /// Open one private control connection and read only its single response.
    #[cfg(unix)]
    async fn setup_socket_request(path: &Path, request: &[u8]) -> String {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::UnixStream,
        };

        let mut socket = UnixStream::connect(path)
            .await
            .expect("connect to setup socket");
        socket.write_all(request).await.expect("send setup request");
        let mut response = String::new();
        socket
            .read_to_string(&mut response)
            .await
            .expect("read setup response");
        response
    }

    /// Boot and restart with no token, then claim the owner using only a fresh local request.
    #[cfg(unix)]
    #[tokio::test]
    async fn restart_requires_a_new_setup_request_and_completes_owner_enrollment() {
        use tokio::net::UnixStream;

        let directory = temp_dir();
        let data_dir = directory.to_path_buf();
        let mut configuration = config(data_dir.clone());
        configuration.public_origin = "https://auth.example.test".to_owned();
        let (socket, _peer) = UnixStream::pair().expect("initial infraternal agent socketpair");
        let (app, auth) = super::build_router(
            configuration.clone(),
            Some(EmbeddedAgent::from_test_socket(socket)),
        )
        .await
        .expect("initial startup");
        let path = data_dir.join("setup-token.sock");
        let listener = start_setup_token_socket(&data_dir, &auth)
            .await
            .expect("initial private control socket")
            .expect("owner is absent");
        assert_eq!(setup_row_count(&data_dir).await, 0);
        let old = setup_socket_request(&path, b"GET\n").await;
        assert_eq!(old.len(), 44);
        assert_eq!(setup_row_count(&data_dir).await, 1);
        listener.abort();
        assert!(listener.await.unwrap_err().is_cancelled());
        auth.shutdown_recovery_clock()
            .await
            .expect("stop initial recovery clock");
        drop((app, auth));

        // A crashed process leaves this pathname behind.
        assert!(path.exists());
        let (socket, _peer) = UnixStream::pair().expect("restart infraternal agent socketpair");
        let (app, auth) =
            super::build_router(configuration, Some(EmbeddedAgent::from_test_socket(socket)))
                .await
                .expect("restart against existing database");
        let listener = start_setup_token_socket(&data_dir, &auth)
            .await
            .expect("replace stale private socket")
            .expect("owner is still absent");
        assert_eq!(setup_row_count(&data_dir).await, 0);
        let now = super::unix_seconds().expect("current time");
        assert!(auth.setup_check(old.trim(), now).await.is_err());

        let token = setup_socket_request(&path, b"GET\n").await;
        assert_eq!(token.len(), 44);
        assert!(old != token, "restart must require a fresh capability");
        crate::auth::tests::register_over_http(&app, token.trim()).await;
        tokio::time::timeout(std::time::Duration::from_secs(5), listener)
            .await
            .expect("owner enrollment stops the setup listener")
            .expect("setup listener exited");
        assert!(
            !path.exists(),
            "owner enrollment removes the control socket"
        );
        assert_eq!(setup_row_count(&data_dir).await, 0);
        assert!(!auth.setup_required().await.expect("read owner state"));
        assert!(auth.setup_check(token.trim(), now).await.is_err());
        auth.shutdown_recovery_clock()
            .await
            .expect("stop restarted recovery clock");
        drop((app, auth));
        drop(directory);
    }

    /// Inspect the persisted row count without ever reading capability material.
    #[cfg(unix)]
    async fn setup_row_count(data_dir: &Path) -> i64 {
        let pool = super::open_database(data_dir)
            .await
            .expect("inspect setup state");
        let count = sqlx::query_scalar("SELECT COUNT(*) FROM setup")
            .fetch_one(&pool)
            .await
            .expect("setup row count");
        pool.close().await;
        count
    }

    /// A boot with an owner removes a stale socket without starting a listener.
    #[cfg(unix)]
    #[tokio::test]
    async fn startup_with_owner_unlinks_stale_setup_token_socket() {
        use std::os::unix::net::UnixListener as StdUnixListener;

        let data_dir = temp_dir();
        let pool = super::open_database(&data_dir)
            .await
            .expect("open owner fixture database");
        let auth = crate::auth::Auth::new(
            pool.clone(),
            "auth.example.test",
            "https://auth.example.test",
        )
        .await
        .expect("initialize auth and migrate owner fixture");
        sqlx::query(
            "INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('test-owner','owner',1,'fixture-hash','owner','owner')",
        )
        .execute(&pool)
        .await
        .expect("persist existing owner fixture");

        let path = data_dir.join("setup-token.sock");
        drop(StdUnixListener::bind(&path).expect("create crash-left socket fixture"));
        assert!(
            start_setup_token_socket(&data_dir, &auth)
                .await
                .expect("check owner")
                .is_none()
        );
        assert!(!path.exists());
        auth.shutdown_recovery_clock()
            .await
            .expect("stop recovery clock");
        pool.close().await;
    }

    #[cfg(unix)]
    #[test]
    fn setup_socket_cleanup_preserves_symlinks_and_regular_files() {
        use std::os::unix::fs::symlink;

        let data_dir =
            PathBuf::from("target").join(format!("setup-socket-safe-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&data_dir).expect("create socket cleanup fixture");
        let path = data_dir.join("setup-token.sock");
        let target = data_dir.join("target-file");
        std::fs::write(&target, "untouched").expect("create symlink target");
        symlink(&target, &path).expect("create socket-path symlink");

        assert!(super::unlink_setup_token_socket(&data_dir).is_err());
        assert!(
            std::fs::symlink_metadata(&path)
                .expect("symlink metadata")
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_to_string(&target).expect("symlink target"),
            "untouched"
        );

        std::fs::remove_file(&path).expect("remove test symlink");
        std::fs::write(&path, "preserved").expect("create regular-file fixture");
        assert!(super::unlink_setup_token_socket(&data_dir).is_err());
        assert_eq!(
            std::fs::read_to_string(&path).expect("regular socket-path file"),
            "preserved"
        );

        std::fs::remove_dir_all(data_dir).expect("remove socket cleanup fixture");
    }

    /// Invalid socket requests leave the database empty. Each valid request replaces its token.
    #[cfg(unix)]
    #[tokio::test]
    async fn setup_token_socket_is_private_and_requires_explicit_request() {
        use std::os::unix::fs::PermissionsExt;

        let data_dir = temp_dir();
        let pool = super::open_database(&data_dir)
            .await
            .expect("open private database");
        let auth = crate::auth::Auth::new(
            pool.clone(),
            "auth.example.test",
            "https://auth.example.test",
        )
        .await
        .expect("open auth");
        let path = data_dir.join("setup-token.sock");
        let listener = start_setup_token_socket(&data_dir, &auth)
            .await
            .expect("start token control socket")
            .expect("owner is absent");
        let mode = std::fs::metadata(&path)
            .expect("control socket metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(setup_socket_request(&path, b"NOPE").await.len(), 0);
        assert_eq!(setup_row_count(&data_dir).await, 0);

        let old = setup_socket_request(&path, b"GET\n").await;
        let new = setup_socket_request(&path, b"GET\n").await;
        let now = super::unix_seconds().expect("current time");
        assert_eq!(old.len(), 44);
        assert_eq!(new.len(), 44);
        assert!(auth.setup_check(old.trim(), now).await.is_err());
        assert!(auth.setup_check(new.trim(), now).await.is_ok());
        assert_eq!(setup_row_count(&data_dir).await, 1);
        listener.abort();
        assert!(listener.await.unwrap_err().is_cancelled());
        auth.shutdown_recovery_clock()
            .await
            .expect("stop recovery clock");
        pool.close().await;
    }

    /// Proxy mode refuses to start until an explicit allowlist of peers is configured.
    #[tokio::test]
    async fn proxy_mode_requires_an_explicit_peer_allowlist() {
        let directory = temp_dir();
        let mut config = config(directory.path().to_path_buf());
        config.tls = None;
        config.behind_proxy = true;
        assert!(validate_config(&config).is_err());
    }
}

#[cfg(test)]
mod reviewer_admission {
    //! Independent production middleware checks for recovery source policy.
    use super::*;
    use tower::ServiceExt;
    async fn request(app: &Router, action: &str, forwarded: &str) -> StatusCode {
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/auth/{action}"))
                    .header("x-forwarded-for", forwarded)
                    .extension(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 5000))))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }
    /// Verify all recovery routes share the source budget and ignore untrusted forwarding.
    #[tokio::test]
    async fn reviewer_recovery_source_limit_covers_all_routes_without_forwarding_bypass() {
        let policy = SourceAdmission::new(
            super::device_code_admission_tests::auth().await,
            false,
            Vec::new(),
        );
        let app = Router::new()
            .route(
                "/auth/{action}",
                axum::routing::post(|| async { StatusCode::NO_CONTENT }),
            )
            .layer(from_fn_with_state(policy, source_admission));
        for _ in 0..30 {
            assert_eq!(
                request(&app, "recovery-resume", "198.51.100.1").await,
                StatusCode::NO_CONTENT
            );
        }
        for action in [
            "recovery-start",
            "recovery-resume",
            "recovery-rotate",
            "recovery-ready",
            "recovery-cancel",
        ] {
            assert_eq!(
                request(&app, action, "198.51.100.2").await,
                StatusCode::TOO_MANY_REQUESTS
            );
        }
        for _ in 0..10 {
            assert_eq!(
                request(&app, "device-redeem", "198.51.100.2").await,
                StatusCode::NO_CONTENT
            );
        }
        assert_eq!(
            request(&app, "device-start", "198.51.100.3").await,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            request(&app, "logout", "198.51.100.3").await,
            StatusCode::NO_CONTENT
        );
        println!(
            "REVIEW production source admission: 30 browser / 10 device, five recovery actions covered, untrusted XFF cannot reset budget, logout exempt"
        );
    }
}

#[cfg(test)]
mod device_code_admission_tests {
    //! Public device-code requests: one caller must not refuse another (#263, J122 P2).
    use super::*;
    use axum::body::Body;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    async fn post(app: &Router, action: &str, source: &str, body: &Value) -> (StatusCode, Value) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/auth/{action}"))
                    .header("content-type", "application/json")
                    .header("x-forwarded-for", source)
                    .extension(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 5000))))
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = http_body_util::BodyExt::collect(response.into_body())
            .await
            .unwrap()
            .to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Create an isolated auth store for the production admission middleware.
    pub(super) async fn auth() -> Auth {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        Auth::new(pool, "auth.example.test", "https://auth.example.test")
            .await
            .unwrap()
    }

    /// Mount the same auth router and trusted-proxy admission the runtime uses.
    fn app_with_auth(auth: Auth) -> Router {
        let admission =
            SourceAdmission::new(auth.clone(), true, vec!["192.0.2.0/24".parse().unwrap()]);
        auth::router(auth).layer(from_fn_with_state(admission, source_admission))
    }

    /// A fresh runtime for independent source-limit tests.
    async fn app() -> Router {
        app_with_auth(auth().await)
    }

    fn join_start() -> Value {
        json!({
            "kind": "join_machine",
            "device": "workstation",
            "request": {
                "host_id": "00000000-0000-0000-0000-000000000001",
                "hostname": "workstation",
                "mode": "system",
                "execution_uid": 0,
                "key_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            }
        })
    }

    /// Device-token guesses from other sources never use up a new source's own budget.
    #[tokio::test]
    async fn device_floods_from_other_sources_leave_a_new_source_its_whole_budget() {
        let app = app().await;
        // Six sources spend their full per-source device budget on guessed tokens.
        for source in 1..=6 {
            for _ in 0..10 {
                let (status, _) = post(
                    &app,
                    "device-redeem",
                    &format!("198.51.100.{source}"),
                    &json!({"token": "A".repeat(43)}),
                )
                .await;
                assert_eq!(status, StatusCode::UNAUTHORIZED);
            }
        }
        // A seventh caller still starts and polls both sign-in and machine join.
        let fresh = "203.0.113.7";
        let (status, started) = post(&app, "device-start", fresh, &join_start()).await;
        assert_eq!(status, StatusCode::OK, "host join start was refused");
        let poll = json!({"token": started["poll_token"]});
        assert_eq!(
            post(&app, "device-redeem", fresh, &poll).await.0,
            StatusCode::UNAUTHORIZED,
            "a pending host join poll must not be throttled by other sources"
        );
        let sign_in = json!({"device": "laptop", "scopes": ["hosts:read"]});
        let (status, started) = post(&app, "device-start", fresh, &sign_in).await;
        assert_eq!(status, StatusCode::OK, "sign-in start was refused");
        assert_eq!(
            post(
                &app,
                "device-redeem",
                fresh,
                &json!({"token": started["poll_token"]})
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn one_ipv6_network_shares_one_device_budget() {
        let app = app().await;
        let guess = json!({"token": "A".repeat(43)});
        for host in 1..=10 {
            let (status, _) = post(
                &app,
                "device-redeem",
                &format!("2001:db8:1:2::{host}"),
                &guess,
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        // Rotating the interface identifier inside the same /64 does not buy more requests.
        assert_eq!(
            post(&app, "device-redeem", "2001:db8:1:2::ffff", &guess)
                .await
                .0,
            StatusCode::TOO_MANY_REQUESTS
        );
        // A different /64 keeps its own budget.
        assert_eq!(
            post(&app, "device-redeem", "2001:db8:1:3::1", &guess)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }

    /// Fresh IPv4 and IPv6 callers can still start an `up` after a flood.
    async fn assert_fresh_sources_start(app: &Router, flood: &str) {
        for fresh in ["203.0.113.9", "2001:db8:ffff::9"] {
            let (status, _) = post(app, "device-start", fresh, &join_start()).await;
            assert_eq!(
                status,
                StatusCode::OK,
                "{flood}: fresh {fresh} device-start"
            );
        }
    }

    #[tokio::test]
    async fn one_ipv6_network_rotating_browser_calls_cannot_refuse_other_callers() {
        // J134 P2-1: 4096 login-starts, one per address inside one /64.
        let app = app().await;
        let mut admitted = 0;
        for host in 0..4096_u32 {
            let source = format!("2001:db8:1:2::{:x}:{:x}", host >> 16, host & 0xffff);
            if post(&app, "login-start", &source, &json!({})).await.0
                != StatusCode::TOO_MANY_REQUESTS
            {
                admitted += 1;
            }
        }
        // The whole /64 shares one 30/minute browser budget.
        assert_eq!(admitted, 30);
        assert_fresh_sources_start(&app, "one /64").await;
    }

    /// A browser call from `source` with the app's own Origin.
    async fn browser(app: &Router, action: &str, source: &str) -> StatusCode {
        browser_with_cookie(app, action, source, None)
            .await
            .status()
    }

    /// Send a browser auth POST from the given source, optionally with its selected session cookie.
    async fn browser_with_cookie(
        app: &Router,
        action: &str,
        source: &str,
        token: Option<&str>,
    ) -> Response {
        let request = Request::builder()
            .method("POST")
            .uri(format!("/auth/{action}"))
            .header("content-type", "application/json")
            .header("origin", "https://auth.example.test")
            .header("x-forwarded-for", source)
            .extension(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 5000))));
        let request = match token {
            Some(token) => request.header(header::COOKIE, format!("__Host-infraternal={token}")),
            None => request,
        };
        app.clone()
            .oneshot(request.body(Body::from("{}")).unwrap())
            .await
            .unwrap()
    }

    /// Reproduce both startup POSTs and an extra foreground check for each reload.
    #[tokio::test]
    async fn signed_in_reload_traffic_uses_a_separate_budget_per_session() {
        let auth = auth().await;
        let now = unix_seconds().unwrap();
        let first = "A".repeat(43);
        let second = "B".repeat(43);
        let pending = "C".repeat(43);
        let expired = "D".repeat(43);
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('owner','owner',1,'unused','owner','Owner')")
            .execute(auth.pool())
            .await
            .unwrap();
        for (token, unlocked, expires) in [
            (&first, true, now + 30 * 86_400),
            (&second, true, now + 30 * 86_400),
            (&pending, false, now + 300),
            (&expired, true, now - 1),
        ] {
            sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?,'owner','test',?,?,?)")
                .bind(auth::hash(token))
                .bind(expires)
                .bind(now)
                .bind(unlocked)
                .execute(auth.pool())
                .await
                .unwrap();
        }
        let app = app_with_auth(auth.clone());
        let source = "203.0.113.7";
        for _ in 0..30 {
            assert_eq!(
                browser(&app, "session", source).await,
                StatusCode::UNAUTHORIZED
            );
        }
        for token in [&pending, &expired, &"E".repeat(43)] {
            let response = browser_with_cookie(&app, "status", source, Some(token)).await;
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        }
        for _ in 0..20 {
            for action in ["status", "session", "session"] {
                let response = browser_with_cookie(&app, action, source, Some(&first)).await;
                assert_eq!(response.status(), StatusCode::OK, "{action}");
            }
        }
        for _ in 60..BROWSER_SESSION_PER_MINUTE {
            let response = browser_with_cookie(&app, "status", source, Some(&first)).await;
            assert_eq!(response.status(), StatusCode::OK);
        }
        let limited = browser_with_cookie(&app, "session", "203.0.113.8", Some(&first)).await;
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limited.headers()[header::RETRY_AFTER], "60");
        let independent = browser_with_cookie(&app, "session", source, Some(&second)).await;
        assert_eq!(independent.status(), StatusCode::OK);
        // Revoking a live session immediately returns it to the spent public source bucket (J1353 Nit-1).
        auth.logout(&second).await.unwrap();
        let revoked = browser_with_cookie(&app, "status", source, Some(&second)).await;
        assert_eq!(revoked.status(), StatusCode::TOO_MANY_REQUESTS);
        println!(
            "20 reload pairs + 20 foreground checks returned 200; session charged 240, refused the next request across an address change, left a second session at the original address admitted, and fell back to 429 once revoked"
        );
    }

    /// Validation contention from other sources cannot starve signed-in browsers,
    /// global read capacity stays bounded, and valid sessions sharing one address
    /// keep independent budgets (#630).
    #[tokio::test]
    async fn session_read_contention_preserves_signed_in_progress_and_shared_address_budgets() {
        let auth = auth().await;
        let now = 1_800_000_000_i64;
        auth.set_test_http_time(now);
        let first = "A".repeat(43);
        let second = "B".repeat(43);
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('owner','owner',1,'unused','owner','Owner')")
            .execute(auth.pool())
            .await
            .unwrap();
        for token in [&first, &second] {
            sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?,'owner','test',?,?,1)")
                .bind(auth::hash(token))
                .bind(now + 30 * 86_400)
                .bind(now)
                .execute(auth.pool())
                .await
                .unwrap();
        }
        let admission =
            SourceAdmission::new(auth.clone(), true, vec!["192.0.2.0/24".parse().unwrap()]);
        let app = auth::router(auth).layer(from_fn_with_state(admission.clone(), source_admission));

        // One unauthenticated source fills its per-source concurrency cap.
        let mut held = Vec::new();
        let attacker_a: IpAddr = "198.51.100.10".parse().unwrap();
        for _ in 0..PER_SOURCE_SESSION_READS {
            held.push(
                admission
                    .session_reads
                    .try_acquire(attacker_a)
                    .expect("per-source slot must be available"),
            );
        }
        let capped_source =
            browser_with_cookie(&app, "status", "198.51.100.10", Some(&"F".repeat(43))).await;
        assert_eq!(capped_source.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(capped_source.headers()[header::RETRY_AFTER], "1");

        // A second address in the same /24 fills the enclosing-network cap.
        let attacker_b: IpAddr = "198.51.100.11".parse().unwrap();
        for _ in PER_SOURCE_SESSION_READS..PER_NETWORK_SESSION_READS {
            held.push(
                admission
                    .session_reads
                    .try_acquire(attacker_b)
                    .expect("per-network slot must be available"),
            );
        }
        let capped_network =
            browser_with_cookie(&app, "status", "198.51.100.12", Some(&"F".repeat(43))).await;
        assert_eq!(capped_network.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(capped_network.headers()[header::RETRY_AFTER], "1");

        // An IPv6 /48 rotating /64s is bounded the same way.
        for subnet in 0..2_u16 {
            let addr: IpAddr = format!("2001:db8:9:{subnet:x}::1").parse().unwrap();
            for _ in 0..PER_SOURCE_SESSION_READS {
                held.push(
                    admission
                        .session_reads
                        .try_acquire(addr)
                        .expect("ipv6 per-network slot must be available"),
                );
            }
        }
        let capped_v6 =
            browser_with_cookie(&app, "status", "2001:db8:9:ff::1", Some(&"F".repeat(43))).await;
        assert_eq!(capped_v6.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(capped_v6.headers()[header::RETRY_AFTER], "1");

        // Signed-in sessions from another address still make progress while those
        // reads are held in flight, and two sessions sharing that address keep
        // independent budgets even after its public budget is exhausted.
        let shared = "203.0.113.20";
        for _ in 0..30 {
            assert_eq!(browser(&app, "status", shared).await, StatusCode::OK);
        }
        assert_eq!(
            browser(&app, "status", shared).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        for _ in 0..BROWSER_SESSION_PER_MINUTE {
            assert_eq!(
                browser_with_cookie(&app, "status", shared, Some(&first))
                    .await
                    .status(),
                StatusCode::OK
            );
        }
        assert_eq!(
            browser_with_cookie(&app, "status", shared, Some(&first))
                .await
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            browser_with_cookie(&app, "status", shared, Some(&second))
                .await
                .status(),
            StatusCode::OK
        );

        // Global validation capacity remains bounded across distinct networks.
        let mut net_index = 10_u32;
        while held.len() < GLOBAL_SESSION_READS {
            let addr: IpAddr = format!("2001:db8:{net_index:x}:1::1").parse().unwrap();
            if let Some(permit) = admission.session_reads.try_acquire(addr) {
                held.push(permit);
            } else {
                net_index += 1;
            }
        }
        let global_full = browser_with_cookie(&app, "status", "203.0.113.99", Some(&second)).await;
        assert_eq!(global_full.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(global_full.headers()[header::RETRY_AFTER], "1");

        // Releasing all in-flight permits clears every tracked map entry and restores progress.
        drop(held);
        assert_eq!(admission.session_reads.active_counts(), (0, 0));
        assert_eq!(
            browser_with_cookie(&app, "status", shared, Some(&second))
                .await
                .status(),
            StatusCode::OK
        );
    }

    /// Public setup, sign-in, unlock, recovery, and device-code actions stay on
    /// their tight per-source 30/min or 10/min budgets even when carrying a live
    /// unlocked browser session cookie (#631).
    #[tokio::test]
    async fn public_auth_actions_keep_tight_source_budgets_with_unlocked_session() {
        const PUBLIC_CASES: [(&str, usize); 13] = [
            ("setup-check", 30),
            ("setup-start", 30),
            ("registration-finish", 30),
            ("login-start", 30),
            ("login-finish", 30),
            ("unlock-session", 30),
            ("unlock-finish", 30),
            ("recovery-start", 30),
            ("recovery-resume", 30),
            ("recovery-status", 30),
            ("recovery-ready", 30),
            ("device-start", 10),
            ("device-redeem", 10),
        ];

        let auth = auth().await;
        let now = 1_800_000_000_i64;
        auth.set_test_http_time(now);
        let session = "S".repeat(43);
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('owner','owner',1,'unused','owner','Owner')")
            .execute(auth.pool())
            .await
            .unwrap();
        sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?,'owner','test',?,?,1)")
            .bind(auth::hash(&session))
            .bind(now + 30 * 86_400)
            .bind(now)
            .execute(auth.pool())
            .await
            .unwrap();
        let app = app_with_auth(auth);

        for (index, &(action, limit)) in PUBLIC_CASES.iter().enumerate() {
            // Give each table row its own IPv6 /48 so neither runtime buckets
            // nor inner enclosing-network caps interfere across rows.
            let source = format!("2001:db8:{:x}:1::1", 0x100 + index);
            for attempt in 0..limit {
                let response = browser_with_cookie(&app, action, &source, Some(&session)).await;
                assert_ne!(
                    response.status(),
                    StatusCode::TOO_MANY_REQUESTS,
                    "{action}: request {attempt} of {limit} must be admitted"
                );
            }
            let refused = browser_with_cookie(&app, action, &source, Some(&session)).await;
            assert_eq!(
                refused.status(),
                StatusCode::TOO_MANY_REQUESTS,
                "{action}: request past {limit}/min must be throttled even with an unlocked session"
            );
            assert_eq!(refused.headers()[header::RETRY_AFTER], "60");
            // Prove the cookie is still live and unlocked on an allow-listed session route.
            assert_eq!(
                browser_with_cookie(&app, "status", &source, Some(&session))
                    .await
                    .status(),
                StatusCode::OK,
                "{action}: allow-listed session route must remain admitted"
            );
        }

        // Spending the public 30/min bucket anonymously immediately throttles all 30/min
        // public routes even when the caller presents the live unlocked session cookie.
        let spent_public = "203.0.113.41";
        for _ in 0..30 {
            assert_eq!(browser(&app, "status", spent_public).await, StatusCode::OK);
        }
        for &(action, limit) in &PUBLIC_CASES {
            if limit == 30 {
                let refused = browser_with_cookie(&app, action, spent_public, Some(&session)).await;
                assert_eq!(
                    refused.status(),
                    StatusCode::TOO_MANY_REQUESTS,
                    "{action}: spent public source bucket must throttle unlocked session"
                );
            }
        }
        // Spending the 10/min device-code bucket anonymously throttles both device actions
        // even with the live unlocked session cookie.
        let spent_device = "203.0.113.42";
        for _ in 0..10 {
            assert_ne!(
                browser(&app, "device-redeem", spent_device).await,
                StatusCode::TOO_MANY_REQUESTS
            );
        }
        for action in ["device-start", "device-redeem"] {
            let refused = browser_with_cookie(&app, action, spent_device, Some(&session)).await;
            assert_eq!(
                refused.status(),
                StatusCode::TOO_MANY_REQUESTS,
                "{action}: spent device source bucket must throttle unlocked session"
            );
        }
    }

    /// A joining host's join-link calls have their own budget: spending the device budget
    /// (start and redeem) leaves them all, and spending theirs leaves the device budget alone.
    #[tokio::test]
    async fn join_link_calls_have_their_own_source_budget() {
        let app = app().await;
        let source = "203.0.113.43";
        for _ in 0..10 {
            assert_ne!(
                browser(&app, "device-redeem", source).await,
                StatusCode::TOO_MANY_REQUESTS
            );
        }
        assert_eq!(
            browser(&app, "device-redeem", source).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        for (attempt, action) in ["link-wait", "link-checkpoint", "link-subject"]
            .into_iter()
            .cycle()
            .take(usize::from(JOIN_LINK_PER_MINUTE))
            .enumerate()
        {
            assert_ne!(
                browser(&app, action, source).await,
                StatusCode::TOO_MANY_REQUESTS,
                "{action}: join-link request {attempt} must be admitted"
            );
        }
        assert_eq!(
            browser(&app, "link-wait", source).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        let other = "203.0.113.44";
        for _ in 0..JOIN_LINK_PER_MINUTE {
            browser(&app, "link-wait", other).await;
        }
        assert_ne!(
            browser(&app, "device-start", other).await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    /// The first-anchor answer admission tests (#897 FA3), kept in their own file.
    mod anchor_admission;

    /// Missing or fabricated cookies share the original 30-request source budget.
    #[tokio::test]
    async fn public_reload_traffic_still_shares_the_tight_source_budget() {
        let app = app().await;
        let source = "203.0.113.7";
        for attempt in 0..30 {
            let fake = format!("{attempt:043}");
            let token = (attempt % 2 == 0).then_some(fake.as_str());
            let response = browser_with_cookie(&app, "status", source, token).await;
            assert_eq!(response.status(), StatusCode::OK);
        }
        let refused = browser_with_cookie(&app, "status", source, Some(&"9".repeat(43))).await;
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(refused.headers()[header::RETRY_AFTER], "60");
        println!(
            "30 public requests admitted, including rotating fake cookies; request 31 returned 429 with Retry-After 60"
        );
    }

    /// Runtime admission shares [`Auth::set_test_http_time`] so session expiry and
    /// rate-limit windows do not drift against the system clock (#632).
    #[tokio::test]
    async fn runtime_admission_follows_shared_test_clock_regardless_of_wall_time() {
        let auth = auth().await;
        // Year 2001 timestamp: long expired relative to wall-clock time.
        let past_now = 1_000_000_000_i64;
        let expiry = past_now + 30 * 86_400;
        let token = "T".repeat(43);
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('owner','owner',1,'unused','owner','Owner')")
            .execute(auth.pool())
            .await
            .unwrap();
        sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?,'owner','test',?,?,1)")
            .bind(auth::hash(&token))
            .bind(expiry)
            .bind(past_now)
            .execute(auth.pool())
            .await
            .unwrap();
        auth.set_test_http_time(past_now);
        let app = app_with_auth(auth.clone());
        let source = "203.0.113.17";
        for _ in 0..30 {
            assert_eq!(browser(&app, "status", source).await, StatusCode::OK);
        }
        assert_eq!(
            browser(&app, "status", source).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        // Under the shared test clock the past-dated session is still live and enters its own lane.
        assert_eq!(
            browser_with_cookie(&app, "status", source, Some(&token))
                .await
                .status(),
            StatusCode::OK
        );
        // Once the test clock reaches expiry, admission treats the session as expired and falls back to the spent source bucket.
        auth.set_test_http_time(expiry);
        for _ in 0..30 {
            assert_eq!(browser(&app, "status", source).await, StatusCode::OK);
        }
        assert_eq!(
            browser_with_cookie(&app, "status", source, Some(&token))
                .await
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn four_networks_cannot_lock_everyone_out_of_sign_in() {
        // J145 P2-1: four networks at 30/minute each used to spend the one
        // server-wide 120/minute browser budget, and then nobody without a
        // live session could start a passkey sign-in.
        for (label, flood, inside) in [
            (
                "ipv4",
                [
                    "198.51.100.1",
                    "198.51.101.1",
                    "198.51.102.1",
                    "198.51.103.1",
                ],
                None,
            ),
            (
                "ipv6-one-/56",
                [
                    "2001:db8:5:100::1",
                    "2001:db8:5:101::1",
                    "2001:db8:5:102::1",
                    "2001:db8:5:103::1",
                ],
                Some("2001:db8:5:200::1"),
            ),
        ] {
            let app = app().await;
            assert_eq!(
                browser(&app, "login-start", "203.0.113.50").await,
                StatusCode::OK
            );
            let mut admitted = 0;
            for source in flood {
                for _ in 0..40 {
                    if browser(&app, "login-start", source).await == StatusCode::OK {
                        admitted += 1;
                    }
                }
            }
            assert!(
                admitted >= 32,
                "{label}: the flood itself was admitted {admitted}"
            );
            for fresh in ["203.0.113.9", "2001:db8:ffff::9"] {
                assert_eq!(
                    browser(&app, "login-start", fresh).await,
                    StatusCode::OK,
                    "{label}: fresh {fresh} login-start"
                );
            }
            // A new /64 inside the flooded /48 shares that /48's spent budget.
            if let Some(inside) = inside {
                assert_eq!(
                    browser(&app, "login-start", inside).await,
                    StatusCode::TOO_MANY_REQUESTS,
                    "{label}: {inside} is inside the flooded /48"
                );
            }
        }
    }

    #[tokio::test]
    async fn one_network_holds_at_most_its_share_of_anonymous_ceremonies() {
        // Without a server-wide budget, the pending anonymous ceremonies are
        // bounded per enclosing network instead.
        let app = app().await;
        let mut admitted = 0;
        for subnet in 0..8 {
            for _ in 0..30 {
                let source = format!("2001:db8:6:{subnet:x}00::1");
                if browser(&app, "login-start", &source).await == StatusCode::OK {
                    admitted += 1;
                }
            }
        }
        assert_eq!(
            admitted, 32,
            "one /48 holds 32 pending anonymous ceremonies"
        );
        assert_eq!(
            browser(&app, "login-start", "2001:db8:7::1").await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn a_full_admission_map_evicts_instead_of_refusing_new_callers() {
        // 4096 distinct /64s fill the shared map; a newcomer still gets in.
        let app = app().await;
        for network in 0..4096_u32 {
            let source = format!("2001:db8:{:x}:{:x}::1", network >> 8, network & 0xff);
            assert_ne!(
                post(
                    &app,
                    "device-redeem",
                    &source,
                    &json!({"token": "A".repeat(43)})
                )
                .await
                .0,
                StatusCode::TOO_MANY_REQUESTS,
                "{source}"
            );
        }
        assert_fresh_sources_start(&app, "4096 networks").await;
    }
}

/// Remote serving through the real runtime, and the production assembly the remote tests share.
#[cfg(all(test, feature = "remote"))]
#[path = "remote_demo_tests.rs"]
pub(crate) mod remote_demo_tests;

#[cfg(all(test, feature = "ssh"))]
#[path = "key_runtime_tests.rs"]
mod key_runtime_tests;
/// Exercises the reused bounded auth window independently of HTTP clock timing.
#[cfg(test)]
mod temporal_admission_tests {
    use super::*;

    #[test]
    fn windows_principals_and_capacity_remain_bounded() {
        let mut buckets = HashMap::new();
        for _ in 0..30 {
            assert!(admit_temporal_request(&mut buckets, 1, 1, 30).is_ok());
        }
        for now in [0, 1, 60] {
            let response = admit_temporal_request(&mut buckets, 1, now, 30)
                .unwrap_err()
                .into_response();
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(response.headers()[header::RETRY_AFTER], "60");
        }
        assert!(admit_temporal_request(&mut buckets, 2, 1, 30).is_ok());
        assert!(admit_temporal_request(&mut buckets, 1, 61, 30).is_ok());
        assert_eq!(buckets.len(), 1);
        buckets.clear();
        // Principal 0 holds the oldest window; 1..4096 open later in the same minute.
        assert!(admit_temporal_request(&mut buckets, 0, 1, 30).is_ok());
        for principal in 1..4096 {
            assert!(admit_temporal_request(&mut buckets, principal, 2, 30).is_ok());
        }
        // A full map admits a new principal by evicting the oldest window,
        // never by refusing the newcomer (#263, J134 P2-1).
        assert!(admit_temporal_request(&mut buckets, 4096, 2, 30).is_ok());
        assert_eq!(buckets.len(), 4096);
        assert!(!buckets.contains_key(&0));
        assert!(buckets.contains_key(&4096));
        assert!(admit_temporal_request(&mut buckets, 4096, 62, 30).is_ok());
        assert_eq!(buckets.len(), 1);
    }

    #[test]
    #[ignore = "isolated debug admission diagnostic at 4096 principals; run without own build overlap"]
    fn ca_budget_cost_at_capacity() {
        let mut buckets = HashMap::new();
        for principal in 0..4096 {
            assert!(
                admit_temporal_request(&mut buckets, format!("principal-{principal:04}"), 1, 30)
                    .is_ok()
            );
        }
        let mut samples = Vec::with_capacity(1000);
        for principal in 0..1000 {
            let key = format!("principal-{principal:04}");
            let start = std::time::Instant::now();
            assert!(admit_temporal_request(&mut buckets, key, 1, 30).is_ok());
            samples.push(start.elapsed().as_nanos());
        }
        samples.sort_unstable();
        println!(
            "METRIC ca_budget_principals={} requests={} wall_p50_ns={} wall_p99_ns={} max_starts_per_minute={} cores={} load={}",
            buckets.len(),
            samples.len(),
            samples[500],
            samples[990],
            4096 * 30,
            std::thread::available_parallelism().unwrap(),
            std::fs::read_to_string("/proc/loadavg").unwrap().trim()
        );
    }
}

/// How long a test waits to open a SQLite pool on disk before calling it stuck.
///
/// A hang guard, not a speed check. Opening a pool creates the database and switches it to WAL,
/// which waits on fsync. On a CI host busy linking release builds, that wait passed 30 s and 60 s
/// and failed two tests with `PoolTimedOut` (#798). Only a disk that is really stuck runs out
/// this bound. Product pools keep their own acquire timeouts.
#[cfg(all(test, feature = "remote", feature = "ssh"))]
pub(crate) const TEST_POOL_OPEN_HANG: Duration = Duration::from_secs(300);

/// Share the live runtime pool with verification so connection replacement keeps authority.
#[cfg(all(test, feature = "remote", feature = "ssh"))]
pub(crate) async fn test_open_database(
    data_dir: &std::path::Path,
) -> Result<SqlitePool, ServerError> {
    // This test-only copy preserves production pool setup while allowing shared-disk startup slack.
    create_data_directory(data_dir).map_err(|_| ServerError::InvalidConfiguration)?;
    let database = data_dir.join("infraternal.sqlite");
    protect_database(&database).map_err(|_| ServerError::InvalidConfiguration)?;
    let options = SqliteConnectOptions::new()
        .filename(database)
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        // Bound retained high-water allocation on every SQLx writer, including lazy replacements.
        // Active readers can still pin a larger live WAL; reuse shrinks it after they release.
        .pragma("journal_size_limit", SQLX_WAL_RETAINED_BYTES.to_string())
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .acquire_timeout(TEST_POOL_OPEN_HANG)
        .idle_timeout(None)
        .max_lifetime(None)
        .connect_with(options)
        .await
        .map_err(ServerError::Storage)?;
    Ok(pool)
}
