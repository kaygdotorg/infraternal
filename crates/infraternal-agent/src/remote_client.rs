//! Supervises a locally enrolled dial-out identity over QUIC first and verified TCP fallback, preserving rootless shims through connection loss [64][133], #78.

use crate::{
    channel::Channel,
    daemon,
    remote_native::NativeChannel,
    remote_quic,
    remote_tls::{self, Identity},
    transport::Receive,
};
use infraternal_protocol::encode_frame_into;
use openssl::x509::X509;
use std::{future::Future, io, net::SocketAddr, path::PathBuf, pin::Pin, time::Duration};
use tokio::sync::Mutex;

/// Local enrolled host credentials; no private material leaves the host.
pub struct RemoteIdentity {
    /// Enrolled host identifier bound to the D168 leaf and app-level proof.
    pub host_id: uuid::Uuid,
    /// Locally generated host key and committed client certificate.
    pub identity: Identity,
    /// Pinned public issuers, including overlap generations.
    pub roots: Vec<X509>,
    /// Legacy direct transport address, absent for HTTPS WebSocket identities.
    pub endpoint: Option<SocketAddr>,
    /// Server SAN, verified on both transports.
    pub server_name: String,
    /// Public HTTPS origin used for enrollment and the resilient app-listener link.
    pub public_origin: Option<String>,
    /// Optional pinned HTTPS issuer/leaf used when the server does not use system roots.
    pub https_root: Option<X509>,
    /// Verify the HTTPS listener using ordinary operating-system roots.
    pub https_system_roots: bool,
    /// Bound uid, checked against the running rootless infraternal agent.
    pub execution_uid: u32,
    /// Newest server leaf this enrollment has accepted. Every direct dial
    /// (QUIC, TCP/TLS, mesh and recovery) refuses an older one (#559).
    pub server_leaf: std::sync::Arc<crate::server_leaf_floor::ServerLeafFloor>,
}

/// Pass `result` through unchanged; when `INFRATERNAL_REMOTE_LINK_TRACE` is set and it is an
/// error, first log which dial `phase` failed and the error kind (never the message, which can
/// name hosts or paths).
fn trace_attempt<T>(phase: &'static str, result: io::Result<T>) -> io::Result<T> {
    if std::env::var_os("INFRATERNAL_REMOTE_LINK_TRACE").is_some()
        && let Err(error) = &result
    {
        infraternal_plugin_api::log_line!(
            "remote agent attempt phase={phase} kind={:?}",
            error.kind()
        );
    }
    result
}

/// Run until cancelled. Fallback retries sleep; proven alternative paths own a freshness guard.
/// # Errors
/// Refuses local uid mismatch or invalid credentials before contacting the server.
pub async fn run(identity: &RemoteIdentity, state: Option<PathBuf>) -> io::Result<()> {
    Box::pin(run_inner(
        identity,
        state,
        None,
        None,
        #[cfg(any(test, feature = "native-streams"))]
        None,
        #[cfg(any(test, feature = "native-streams"))]
        None,
    ))
    .await
}

/// Keep atomic publication and reconnect identity in sync throughout live renewal.
/// # Errors
/// Refuses unsafe local identity, expired credentials or failed transport configuration.
pub async fn run_with_publisher(
    identity: &RemoteIdentity,
    state: Option<PathBuf>,
    publisher: std::sync::Arc<dyn crate::remote_renewal::CertificatePublisher>,
) -> io::Result<()> {
    run_with_installation(identity, state, publisher, None).await
}

/// Bind node uninstall to checked local managed-service coordinates.
/// # Errors
/// Refuses the same identity and transport configuration failures.
pub async fn run_with_installation(
    identity: &RemoteIdentity,
    state: Option<PathBuf>,
    publisher: std::sync::Arc<dyn crate::remote_renewal::CertificatePublisher>,
    installation: Option<&crate::plugins::Installation>,
) -> io::Result<()> {
    run_with_publishers(identity, state, publisher, None, installation).await
}

/// Run with durable support for overlapping Ed25519 identity-key rotation.
/// # Errors
/// Refuses unsafe local identity, invalid rotation state or failed transport configuration.
pub async fn run_with_identity_rotation(
    identity: &RemoteIdentity,
    state: Option<PathBuf>,
    publisher: std::sync::Arc<dyn crate::remote_renewal::CertificatePublisher>,
    rotation: std::sync::Arc<dyn infraternal_plugin_remote::identity_rotation::RotationPublisher>,
    installation: Option<&crate::plugins::Installation>,
) -> io::Result<()> {
    run_with_publishers(identity, state, publisher, Some(rotation), installation).await
}

/// The boxed client future. Boxing keeps the large connection state off the caller's stack.
type ClientFuture<'a> = Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

/// Keep public callers' stack futures small; this owns the long-lived reconnect state machine.
fn run_with_publishers<'a>(
    identity: &'a RemoteIdentity,
    state: Option<PathBuf>,
    publisher: std::sync::Arc<dyn crate::remote_renewal::CertificatePublisher>,
    rotation: Option<
        std::sync::Arc<dyn infraternal_plugin_remote::identity_rotation::RotationPublisher>,
    >,
    installation: Option<&'a crate::plugins::Installation>,
) -> ClientFuture<'a> {
    Box::pin(async move {
        let mut renewal = crate::remote_renewal::RenewalIdentity::new(
            &identity.identity,
            &identity.roots,
            publisher,
        )
        .with_server_leaf(identity.server_leaf.clone());
        if let Some(rotation) = rotation {
            renewal.enable_identity_rotation(rotation)?;
        }
        Box::pin(run_inner(
            identity,
            state,
            Some(&renewal),
            installation,
            #[cfg(any(test, feature = "native-streams"))]
            None,
            #[cfg(any(test, feature = "native-streams"))]
            None,
        ))
        .await
    })
}

/// Run with trusted compiled node providers, retaining prepared identities across reconnect.
/// # Errors
/// Refuses enrolled UID mismatch and invalid registry or transport configuration.
#[cfg(any(test, feature = "native-streams"))]
pub async fn run_with_registry(
    identity: &RemoteIdentity,
    state: Option<PathBuf>,
    registry: crate::plugins::SharedRegistry,
) -> io::Result<()> {
    Box::pin(run_inner(
        identity,
        state,
        None,
        None,
        Some(crate::plugin_control::Registry::from_shared(registry)),
        None,
    ))
    .await
}

/// Observe discarded connection failures using fixed stage names and error kinds
/// only. The observer receives no transport payload or credential material and
/// must return promptly; retries and transport selection remain unchanged.
/// # Errors
/// Refuses the same identity, registry and transport configuration as `run_with_registry`.
#[cfg(any(test, feature = "native-streams"))]
pub async fn run_with_registry_observed(
    identity: &RemoteIdentity,
    state: Option<PathBuf>,
    registry: crate::plugins::SharedRegistry,
    observer: impl Fn(&'static str, io::ErrorKind) + Send + Sync,
) -> io::Result<()> {
    Box::pin(run_inner(
        identity,
        state,
        None,
        None,
        Some(crate::plugin_control::Registry::from_shared(registry)),
        Some(&observer),
    ))
    .await
}

#[cfg(any(test, feature = "native-streams"))]
type FailureObserver<'a> = dyn Fn(&'static str, io::ErrorKind) + Send + Sync + 'a;

// Inspection stays inside rare failure branches. Ordinary supervisors do not
// allocate a callback, format errors, or invoke diagnostics on control traffic.
#[cfg(any(test, feature = "native-streams"))]
fn observe_failure(observer: Option<&FailureObserver<'_>>, stage: &'static str, error: &io::Error) {
    if let Some(observer) = observer {
        observer(stage, error.kind());
    }
}

/// Derive the Linux Mesh binding from the local certificate and pinned coordinator.
#[cfg(all(feature = "mesh", target_os = "linux"))]
fn mesh_enrolment_for(
    identity: &RemoteIdentity,
) -> io::Result<infraternal_plugin_mesh::node::Enrolment> {
    let coordinator = identity.roots.first().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "enrolled identity has no coordinator CA",
        )
    })?;
    let coordinator = coordinator.to_der().map_err(io::Error::other)?;
    let key = identity
        .identity
        .key
        .public_key_to_der()
        .map_err(io::Error::other)?;
    Ok(infraternal_plugin_mesh::node::Enrolment::new(
        &coordinator,
        &identity.host_id.simple().to_string(),
        &key,
    ))
}

/// Reuse the service across reconnects, carrying the enrollment and shared
/// network-change bus into Mesh startup.
async fn ensure_service(
    service: &Mutex<Option<crate::plugin_control::Service>>,
    state: &std::path::Path,
    installation: Option<&crate::plugins::Installation>,
    network_changes: infraternal_plugin_api::network_change::NetworkChanges,
    #[cfg(target_os = "linux")] lifetime: &Mutex<Option<std::sync::Arc<std::fs::File>>>,
    #[cfg(all(feature = "mesh", target_os = "linux"))] identity: &RemoteIdentity,
    #[cfg(any(test, feature = "native-streams"))] supplied: Option<crate::plugin_control::Registry>,
) -> io::Result<crate::plugin_control::Registry> {
    let mut local = service.lock().await;
    if local.as_ref().is_some_and(|local| local.registry.ended()) {
        local.take();
    }
    if local.is_none() {
        #[cfg(any(test, feature = "native-streams"))]
        let supplied_service = match supplied {
            Some(registry) => {
                Some(crate::plugin_control::Service::with_registry(state, registry).await?)
            }
            None => None,
        };
        #[cfg(not(any(test, feature = "native-streams")))]
        let supplied_service = None;
        *local = Some(if let Some(service) = supplied_service {
            service
        } else {
            #[cfg(target_os = "linux")]
            let service = trace_attempt(
                "plugin-service-start",
                crate::plugin_control::Service::start_retained(
                    state,
                    #[cfg(feature = "mesh")]
                    crate::node_identity::mesh_home(state)?,
                    installation,
                    &mut *lifetime.lock().await,
                    #[cfg(all(feature = "mesh", target_os = "linux"))]
                    mesh_enrolment_for(identity)?,
                    network_changes,
                )
                .await,
            )?;
            #[cfg(not(target_os = "linux"))]
            let service = trace_attempt(
                "plugin-service-start",
                crate::plugin_control::Service::start_with_network_changes(
                    state,
                    crate::plugins::ExecutionMode::Remote,
                    installation,
                    network_changes,
                )
                .await,
            )?;
            service
        });
    }
    local
        .as_ref()
        .map(|local| local.registry.clone())
        .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))
}

/// Start the node's direct listener once, and again only if the component
/// registry it admits terminals through was replaced. Direct sessions need the
/// mesh, which needs root.
#[cfg(target_os = "linux")]
async fn start_node_service(
    direct: &Mutex<Option<crate::node_service::Running>>,
    identity: &RemoteIdentity,
    renewal: Option<&crate::remote_renewal::RenewalIdentity>,
    state: &std::path::Path,
    plugins: &crate::plugin_control::Registry,
) {
    if !nix::unistd::Uid::effective().is_root() {
        return;
    }
    let mut direct = direct.lock().await;
    if direct
        .as_ref()
        .is_some_and(|running| !running.plugins.ended())
    {
        return;
    }
    let Ok(executable) = std::env::current_exe() else {
        infraternal_plugin_api::log_line!(
            "Direct connections are unavailable: this program's path cannot be read"
        );
        return;
    };
    // The leaf renews while the process runs, so each connection reads it.
    let current: Box<dyn Fn() -> io::Result<crate::remote_tls::Identity> + Send + Sync> =
        if let Some(renewal) = renewal.cloned() {
            Box::new(move || renewal.current())
        } else {
            let fixed = crate::remote_tls::Identity {
                certificate: identity.identity.certificate.clone(),
                key: identity.identity.key.clone(),
            };
            Box::new(move || {
                Ok(crate::remote_tls::Identity {
                    certificate: fixed.certificate.clone(),
                    key: fixed.key.clone(),
                })
            })
        };
    *direct = Some(crate::node_service::start(
        crate::node_service::Node {
            host: identity.host_id,
            roots: identity.roots.clone(),
            identity: current,
            state: state.to_owned(),
        },
        executable,
        plugins.clone(),
    ));
}

/// Run the remote client: check or recover the certificate, then serve the server path until it ends.
async fn run_inner(
    identity: &RemoteIdentity,
    state: Option<PathBuf>,
    renewal: Option<&crate::remote_renewal::RenewalIdentity>,
    installation: Option<&crate::plugins::Installation>,
    #[cfg(any(test, feature = "native-streams"))] supplied: Option<crate::plugin_control::Registry>,
    #[cfg(any(test, feature = "native-streams"))] observer: Option<&FailureObserver<'_>>,
) -> io::Result<()> {
    if identity.execution_uid != nix::unistd::Uid::effective().as_raw() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(all(feature = "mesh", any(target_os = "linux", target_os = "macos")))]
    if let Ok(path) = crate::sessions::state_path(state.clone()) {
        // Check the machine binding before transport, including recovery, so the link
        // supervisor cannot turn a persistent configuration error into reconnects. The mesh
        // files live in the data folder on Linux hosts (#801 U5 S3, `mesh_home`).
        #[cfg(target_os = "linux")]
        let path = crate::node_identity::mesh_home(&path)?;
        tokio::task::spawn_blocking(move || {
            infraternal_plugin_mesh::node::Node::check_enrolled_machine(&path)
        })
        .await
        .map_err(io::Error::other)??;
    }
    // A link cancellation cannot cancel synchronous plugin/kernel work. Keep
    // its sole owner and local listener across watchdog resets; only a closed
    // receiver proves the worker has ended and can safely be replaced.
    let service = Mutex::new(None::<crate::plugin_control::Service>);
    // Keep lifetime ownership even when a failed worker is being replaced or
    // credentials temporarily prevent another connection attempt.
    #[cfg(target_os = "linux")]
    let lifetime = Mutex::new(None::<std::sync::Arc<std::fs::File>>);
    let startup_notes =
        supervisor::LinkNotes::with_summary("Infraternal agent local runtime", "startup failures");
    // The direct listener belongs to this process, not to a server link: it
    // starts before the first dial and keeps serving while the server is away
    // (D416). It ends with this function.
    #[cfg(target_os = "linux")]
    let direct = Mutex::new(None::<crate::node_service::Running>);
    // Watch host address, route and link changes in this network namespace so
    // stale server links drop immediately instead of waiting for transport timers (#580).
    let network_changes = infraternal_plugin_api::network_change::NetworkChanges::new();
    let _network_watcher = crate::network_watch::start(network_changes.clone());
    // The retry loop owns large QUIC/TLS state; keep that frame off the caller's stack.
    Box::pin(supervisor::run(|connected| {
        let service = &service;
        let startup_notes = &startup_notes;
        let network_changes = network_changes.clone();
        #[cfg(target_os = "linux")]
        let lifetime = &lifetime;
        #[cfg(target_os = "linux")]
        let direct = &direct;
        let state = state.clone();
        #[cfg(any(test, feature = "native-streams"))]
        let supplied = supplied.clone();
        async move {
            let report_startup = |error: &io::Error| {
                if let Some(line) = startup_notes.note(tokio::time::Instant::now(), || {
                    let managed = cfg!(target_os = "linux") && installation.is_some();
                    startup_advice(error.kind(), managed).to_owned()
                }) {
                    infraternal_plugin_api::log_line!("{line}");
                }
            };
            // Host time is only a hint: try recovery early when it calls a leaf
            // expired, but still let ordinary mTLS and the server's clock decide.
            // Without a direct endpoint the web-port link loop runs this same
            // check before each dial, so it is not run twice in a row (#1053).
            if let Some(renewal) = renewal {
                let current = trace_attempt("renewal-current", renewal.current())?;
                if identity.endpoint.is_some()
                    && let Err(error) = trace_attempt(
                        "certificate-valid",
                        crate::remote_renewal::require_current(&current),
                    )
                {
                    if error.kind() != io::ErrorKind::PermissionDenied {
                        return Err(error);
                    }
                    // A denial may mean the server clock still considers this
                    // leaf current, so a refused recovery never blocks mTLS.
                    if let Err(error) = recover_certificate(identity, renewal).await
                        && is_retired(&error)
                    {
                        return Err(error);
                    }
                }
            } else {
                trace_attempt(
                    "certificate-valid",
                    crate::remote_renewal::require_current(&identity.identity),
                )?;
            }
            #[cfg(target_os = "linux")]
            let state = trace_attempt("state-path", crate::sessions::state_path(state.clone()))
                .inspect_err(report_startup)?;
            // macOS shims rendezvous under the same private runtime (#328);
            // create and check it before the plugin service starts.
            #[cfg(not(target_os = "linux"))]
            let state = trace_attempt("state-path", crate::sessions::state(state))
                .inspect_err(report_startup)?;
            let plugins = ensure_service(
                service,
                &state,
                installation,
                network_changes.clone(),
                #[cfg(target_os = "linux")]
                lifetime,
                #[cfg(all(feature = "mesh", target_os = "linux"))]
                identity,
                #[cfg(any(test, feature = "native-streams"))]
                supplied,
            )
            .await
            .inspect_err(report_startup)?;
            #[cfg(target_os = "linux")]
            start_node_service(direct, identity, renewal, &state, &plugins).await;
            #[cfg(any(test, feature = "native-streams"))]
            let _availability = Availability(plugins.clone());
            #[cfg(any(test, feature = "native-streams"))]
            if let Some(observer) = observer {
                return trace_attempt(
                    "server-path",
                    Box::pin(server_path::run_observed(
                        identity,
                        state,
                        renewal,
                        plugins,
                        connected,
                        network_changes,
                        Some(observer),
                    ))
                    .await,
                );
            }
            let result = trace_attempt(
                "server-path",
                Box::pin(server_path::run(
                    identity,
                    state,
                    renewal,
                    plugins,
                    connected,
                    network_changes,
                ))
                .await,
            );
            // A host clock behind server time can misclassify an expired leaf as
            // current. Try recovery only after an authentication failure; network
            // failures keep the existing retry path and do not trigger signer work.
            if result
                .as_ref()
                .is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
                && let Some(renewal) = renewal
                && let Err(error) = recover_certificate(identity, renewal).await
                && is_retired(&error)
            {
                return Err(error);
            }
            result
        }
    }))
    .await
}

/// Explain local startup failures without printing filesystem paths or adapter errors.
fn startup_advice(kind: io::ErrorKind, managed: bool) -> &'static str {
    match (kind, managed) {
        (io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied, true) => {
            "The infraternal agent could not verify its managed installation. Check that setup completed and start the installed service again."
        }
        (io::ErrorKind::AddrInUse | io::ErrorKind::WouldBlock, _) => {
            "Another infraternal agent may be using this runtime directory. Check for a running service before starting another."
        }
        _ => {
            "The infraternal agent could not start its local runtime. Check the account's runtime directory, or pass --state with an absolute, private runtime path under trusted directories."
        }
    }
}

/// Distinguish local install, lifetime lock, and runtime path failures in public advice.
#[cfg(test)]
#[test]
fn startup_advice_explains_the_local_recovery() {
    assert!(startup_advice(io::ErrorKind::PermissionDenied, true).contains("installed service"));
    assert!(startup_advice(io::ErrorKind::WouldBlock, false).contains("running service"));
    assert!(startup_advice(io::ErrorKind::NotFound, false).contains("--state"));
}

/// Keep the race in its own future. Its losing socket is dropped when this
/// returns, rather than retained throughout the winning control dispatch.
async fn dial_preferred(
    endpoint: &quinn::Endpoint,
    identity: &RemoteIdentity,
    tls: &remote_tls::ClientConfig,
) -> io::Result<Connected> {
    let address = identity
        .endpoint
        .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
    let quic = quic_connect(endpoint, identity);
    let fallback = async {
        // Start QUIC first, then race TCP after a short grace period. A
        // silent UDP path cannot add its full handshake timeout to TCP.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let connection = remote_tls::dial(address, &identity.server_name, tls).await?;
        // Dropping a refused connection closes it before any frame is sent.
        // The floor reads the leaf's DER (#580); a leaf that cannot be
        // encoded is refused like a missing one.
        let leaf = connection
            .peer_leaf
            .as_ref()
            .and_then(|leaf| leaf.to_der().ok())
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        identity.server_leaf.admit(&leaf)?;
        Ok(connection)
    };
    tokio::pin!(quic, fallback);
    tokio::select! {
        biased;
        result = &mut quic => match result {
            Ok(connection) => Ok(Connected::Quic(connection)),
            Err(quic_error) => fallback
                .await
                .map(Connected::Tcp)
                .map_err(|fallback_error| prefer_auth_error(quic_error, fallback_error)),
        },
        result = &mut fallback => match result {
            Ok(connection) => Ok(Connected::Tcp(connection)),
            Err(fallback_error) => quic
                .await
                .map(Connected::Quic)
                .map_err(|quic_error| prefer_auth_error(fallback_error, quic_error)),
        },
    }
}

/// Of two dial errors, report the server's refusal of this identity if either was one, so recovery can start.
fn prefer_auth_error(first: io::Error, second: io::Error) -> io::Error {
    if first.kind() == io::ErrorKind::PermissionDenied {
        first
    } else {
        second
    }
}

// Dropping the losing handshake releases its transport before dispatch begins.
enum Connected {
    Quic(quinn::Connection),
    Tcp(remote_tls::Connection),
}

// One concrete remote control adapter shares daemon and relay dispatch. TCP
// stays raw; QUIC retains its negotiated greeting and already-buffered decoder.
enum ControlChannel<'a> {
    Quic(&'a PrefixedControl),
    Tcp(&'a crate::remote_tls::TcpTls),
}
impl Channel for ControlChannel<'_> {
    fn native_stream_id(&self) -> Option<u32> {
        match self {
            Self::Quic(channel) => channel.native_stream_id(),
            Self::Tcp(channel) => channel.native_stream_id(),
        }
    }
    fn frame_timeout(&self) -> Option<Duration> {
        match self {
            Self::Quic(channel) => channel.frame_timeout(),
            Self::Tcp(channel) => channel.frame_timeout(),
        }
    }
    fn retire(&self) {
        match self {
            Self::Quic(channel) => channel.retire(),
            Self::Tcp(channel) => channel.retire(),
        }
    }
    async fn read(&self, target: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Quic(channel) => channel.read(target).await,
            Self::Tcp(channel) => channel.read(target).await,
        }
    }
    async fn write(&self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Quic(channel) => channel.write(bytes).await,
            Self::Tcp(channel) => channel.write(bytes).await,
        }
    }
}

// Replay the negotiated Hello into common dispatch while retaining the same
// decoder: its first read may also contain the following control frame.
struct PrefixedControl {
    channel: NativeChannel,
    prefix: Mutex<Vec<u8>>,
    sent_greeting: Mutex<Option<Vec<u8>>>,
    receive: Mutex<Receive>,
}
impl Channel for PrefixedControl {
    fn native_stream_id(&self) -> Option<u32> {
        self.channel.native_stream_id()
    }
    fn frame_timeout(&self) -> Option<Duration> {
        self.channel.frame_timeout()
    }
    fn retire(&self) {
        self.channel.retire();
    }
    async fn read(&self, target: &mut [u8]) -> io::Result<usize> {
        let mut prefix = self.prefix.lock().await;
        if prefix.is_empty() {
            let mut receive = self.receive.lock().await;
            let frame = receive.next(&self.channel).await?;
            encode_frame_into(&frame.frame, &mut prefix).map_err(io::Error::other)?;
        }
        let count = target.len().min(prefix.len());
        target[..count].copy_from_slice(&prefix[..count]);
        prefix.drain(..count);
        Ok(count)
    }

    async fn write(&self, bytes: &[u8]) -> io::Result<()> {
        if let Some(greeting) = self.sent_greeting.lock().await.take() {
            if greeting != bytes {
                return Err(io::ErrorKind::InvalidData.into());
            }
            return Ok(());
        }
        self.channel.write(bytes).await
    }
}

/// Dial the server over QUIC with this host's identity, and refuse a server
/// leaf older than the newest one this enrollment has accepted (#559) before
/// any stream is opened. The dial itself is `infraternal-link`'s, shared
/// with the iPhone's link, so both refuse the same things the same way.
async fn quic_connect(
    endpoint: &quinn::Endpoint,
    identity: &RemoteIdentity,
) -> io::Result<quinn::Connection> {
    let address = identity
        .endpoint
        .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
    infraternal_link::quic::connect(
        endpoint,
        address,
        &identity.server_name,
        &identity.server_leaf,
    )
    .await
}

/// The Hello this agent sends, offering renewal and identity rotation when available.
///
/// `browser_peers` says whether the channel loop that follows will serve browser links (it
/// has an identity home, #801 U5). The loop's own Hello must equal this one byte for byte, so
/// without a home the bit is cleared here too.
fn client_greeting(
    renewal: bool,
    identity_rotation: bool,
    browser_peers: bool,
) -> infraternal_protocol::Frame<'static> {
    let caps = daemon::hello_capabilities(true, renewal, identity_rotation);
    infraternal_protocol::Frame::Hello {
        version: 1,
        caps: if browser_peers {
            caps
        } else {
            caps & !crate::daemon_writer::BROWSER_PEER
        },
        client_info: crate::host_os::client_info(),
    }
}

/// Whether the channel loop on `state` will claim browser peers; only Linux builds have them.
#[cfg(target_os = "linux")]
fn claims_browser_peers(state: &std::path::Path) -> bool {
    crate::browser_peers::claims_browser_peers(state)
}

/// Builds without browser mesh peers never claim them.
#[cfg(not(target_os = "linux"))]
const fn claims_browser_peers(_: &std::path::Path) -> bool {
    false
}

/// A proved native stream retains the decoder that consumed its nonce reply.
struct ProvedControl {
    control: NativeChannel,
    receive: Receive,
}

/// Serve a server-path session over an established QUIC connection.
async fn quic_session_on(
    connection: quinn::Connection,
    identity: &RemoteIdentity,
    state: PathBuf,
    renewal: Option<&crate::remote_renewal::RenewalIdentity>,
    plugins: crate::plugin_control::Registry,
    proof: Option<ProvedControl>,
    publish: impl FnOnce(u64),
) -> io::Result<()> {
    #[cfg(any(test, feature = "native-streams"))]
    let providers = native_routes(&plugins).await?;
    let result = async {
        let ProvedControl {
            control,
            receive: mut rx,
        } = if let Some(proof) = proof {
            proof
        } else {
            let (send, receive) = connection.open_bi().await.map_err(io::Error::other)?;
            ProvedControl {
                control: NativeChannel::control(send, receive)?,
                receive: Receive::default(),
            }
        };
        // Opening a QUIC stream emits no packet until there is data. Send the
        // greeting once, then let common dispatch consume the server's greeting.
        let mut tx = crate::transport::Transmit::default();
        let mut greeting = client_greeting(
            renewal.is_some(),
            renewal.is_some_and(crate::remote_renewal::RenewalIdentity::supports_identity_rotation),
            claims_browser_peers(&state),
        );
        #[cfg(not(any(test, feature = "native-streams")))]
        let native_caps = 0;
        #[cfg(any(test, feature = "native-streams"))]
        let native_caps = providers.capabilities();
        if let infraternal_protocol::Frame::Hello { caps, .. } = &mut greeting {
            *caps |= native_caps;
        }
        tx.send(&control, 0, &greeting).await?;
        let mut sent_greeting = Vec::new();
        encode_frame_into(&greeting, &mut sent_greeting).map_err(io::Error::other)?;
        let hello = tokio::time::timeout(Duration::from_secs(5), rx.next(&control))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        supervisor::check_retirement(hello.stream_id, &hello.frame)?;
        let mut prefix = Vec::new();
        encode_frame_into(&hello.frame, &mut prefix).map_err(io::Error::other)?;
        let hello = infraternal_protocol::decode_frame(&prefix).map_err(io::Error::other)?;
        let binding = remote_quic::negotiate_binding(&connection, &hello.frame)?;
        let infraternal_protocol::Frame::Hello { caps, .. } = hello.frame else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        publish(caps);
        let control = PrefixedControl {
            channel: control,
            prefix: Mutex::new(prefix),
            sent_greeting: Mutex::new(Some(sent_greeting)),
            receive: Mutex::new(rx),
        };
        let control = ControlChannel::Quic(&control);
        let dispatch = daemon::run_authenticated_with_plugins(
            &control,
            state.clone(),
            identity.execution_uid,
            renewal,
            plugins,
        );
        let native = primed_native::serve(
            &binding,
            state,
            caps & infraternal_plugin_api::channel::REMOTE_PRIMED_WRITERS != 0,
            #[cfg(any(test, feature = "native-streams"))]
            providers.clone(),
            #[cfg(any(test, feature = "native-streams"))]
            caps,
            #[cfg(any(test, feature = "native-streams"))]
            infraternal_plugin_remote::wire_datagrams::NativeDatagrams::new(connection.clone()),
        );
        tokio::select! {
            result = dispatch => result,
            result = native => result,
            _ = connection.closed() => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
    .await;
    connection.close(0u32.into(), b"");
    result
}

#[cfg(test)]
#[path = "remote_client_tests.rs"]
mod tests;

/// One dial attempt's QUIC runtime; it lives in `infraternal-link` (#580, L1).
use infraternal_link::dial_runtime;

#[path = "remote_server_path.rs"]
mod server_path;

/// The reconnect loop and its offline watchdog; they live in `infraternal-link` (#580, L1).
use infraternal_link::supervisor;

/// Recognize the authenticated final outcome so the CLI can stop the service.
pub use infraternal_link::supervisor::is_retired;

/// Recover an expired leaf by every route the enrollment knows (D237 Q17e): the
/// server's direct listener first when the device has one, then the web port's
/// `/remote/agent` route, which every device with a public origin has (#1053).
///
/// A retirement answer ends the attempt at once; any other failure on the
/// direct route moves on to the web port. The server runs the same recovery
/// service, proof and limits on both routes.
/// # Errors
/// Returns the retirement, the web route's failure, or the direct route's
/// failure when the enrollment has no public origin (`NotConnected` when it
/// has neither route).
pub async fn recover_certificate(
    identity: &RemoteIdentity,
    renewal: &crate::remote_renewal::RenewalIdentity,
) -> io::Result<()> {
    recover_tracked(identity, renewal)
        .await
        .map_err(|failure| failure.error)
}

/// A failed [`recover_certificate`], and whether it got as far as the web
/// port's recovery handshake.
pub(crate) struct RecoveryFailure {
    /// What [`recover_certificate`] returns.
    pub(crate) error: io::Error,
    /// True once the web port's `/remote/agent` WebSocket opened, so the error
    /// came from the recovery exchange inside it (the server's denial, or the
    /// inner handshake). False when the outer HTTPS dial, its certificate
    /// check or the upgrade failed first: then a `PermissionDenied` is the
    /// public HTTPS certificate (a captive portal, say), not the server's
    /// answer. A direct-route failure is never counted as reached.
    pub(crate) reached: bool,
}

/// [`recover_certificate`], also saying how far a failure got, for the
/// web-port link loop's refused-leaf recovery (#1053).
pub(crate) async fn recover_tracked(
    identity: &RemoteIdentity,
    renewal: &crate::remote_renewal::RenewalIdentity,
) -> Result<(), RecoveryFailure> {
    let unreached = |error| RecoveryFailure {
        error,
        reached: false,
    };
    let mut failure = io::Error::from(io::ErrorKind::NotConnected);
    if let Some(endpoint) = identity.endpoint {
        match renewal.recover(endpoint, &identity.server_name).await {
            Ok(()) => return Ok(()),
            Err(error) if is_retired(&error) => return Err(unreached(error)),
            Err(error) => failure = error,
        }
    }
    let Some(origin) = identity.public_origin.as_deref() else {
        return Err(unreached(failure));
    };
    let carrier = crate::remote_websocket::recovery_carrier(
        origin,
        identity.https_root.as_ref(),
        identity.https_system_roots,
    )
    .await
    .map_err(unreached)?;
    renewal
        .recover(
            infraternal_plugin_remote::remote_recovery::RecoveryRoute::Over(carrier),
            &identity.server_name,
        )
        .await
        .map_err(|error| RecoveryFailure {
            error,
            reached: true,
        })
}

/// The supervisor's regressions that need the real enrolled infraternal agent
/// (its plugin host and state store), so they stay in this crate.
#[cfg(test)]
#[path = "remote_supervisor_review_tests.rs"]
mod supervisor_review_tests;

#[path = "remote_primed_native.rs"]
mod primed_native;

#[cfg(any(test, feature = "native-streams"))]
async fn native_routes(
    registry: &crate::plugin_control::Registry,
) -> io::Result<std::sync::Arc<crate::native_dispatch::Routes>> {
    let entries = registry
        .wire_providers()
        .await
        .map_err(|_| io::Error::other("Native providers are invalid."))?;
    Ok(std::sync::Arc::new(crate::native_dispatch::Routes::new(
        entries,
    )?))
}

#[cfg(any(test, feature = "native-streams"))]
struct Availability(crate::plugin_control::Registry);
#[cfg(any(test, feature = "native-streams"))]
impl Drop for Availability {
    fn drop(&mut self) {
        self.0.capabilities(0);
    }
}
