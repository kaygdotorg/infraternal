//! Moves a device that links over the web port onto the mesh, and back (#1086).
//!
//! A device whose enrollment names no direct server endpoint links over the
//! public web port (`wss://<origin>/remote/agent`). That link is a `WebSocket`:
//! it carries terminals and plugin calls, but no QUIC, so no native lanes (App
//! Windows, screen sharing) and no direct path. The server also answers device
//! links on its own mesh address, at its link listener's port. The device's mesh
//! configuration proposes that address, and the server announces the port on the
//! web-port link (`transport.server.link_port`). Together they are the
//! [`Registry::server_destination`].
//!
//! While the web port carries the link, a QUIC dial to that destination runs
//! beside it, with the same identity, roots, server name and server-leaf floor
//! as every other link. A dial that answers is proven on its control stream
//! first; then the web-port link is dropped, which closes the `WebSocket`, and
//! the session starts on QUIC. The server admits a link after its Hello, so it
//! sees the QUIC link after the `WebSocket` closed (break before make, like the
//! direct takeover beside the web port). Terminals reattach from their durable
//! offsets.
//!
//! The mesh link is watched like any link on the mesh: the adaptive QUIC
//! health guard, one ping on a host network change, and the destination
//! itself. Whatever ends it, the web port takes over again at once, and the
//! mesh is dialled again after [`MeshRetry`]'s wait, which doubles while the
//! mesh keeps failing, so a bad path is never dialled in a loop.
//!
//! The mesh dial never holds the web port back: with no destination, or while
//! the mesh waits, the web port starts at once. It also runs while the web port
//! itself is down, so a device whose web port is unreachable still links over
//! the mesh.
use super::{
    Connected, LinkNotes, MESH_PROBE_INTERVAL, MESH_PROBE_MARGIN, PROBE_TIMEOUT, RemoteIdentity,
    Steered, https_race::HEAD_START, is_retired,
};
use crate::{plugin_control::Registry, remote_renewal::RenewalIdentity};
use infraternal_plugin_api::{
    network_change::NetworkChanges,
    server_path::{ServerLink, ServerLinkKind, ServerLinkReason},
};
use infraternal_plugin_remote::remote_path_socket::PathSocket;
use std::{io, net::SocketAddr, path::Path, time::Duration};
use tokio::{sync::watch, time::Instant};

/// The first wait before the mesh is dialled again after a failed dial or a
/// short-lived mesh link.
const RETRY_FIRST: Duration = Duration::from_secs(1);
/// The wait doubles up to this, the ceiling of the direct dial beside the web port.
const RETRY_MAX: Duration = Duration::from_secs(300);
/// A mesh link that lasted this long was healthy: the next wait starts again at
/// [`RETRY_FIRST`].
const SETTLED: Duration = Duration::from_secs(60);

/// When the mesh may be dialled next, so a path that keeps failing is not
/// dialled, or moved onto and off, in a loop.
///
/// A failed dial waits the current step and doubles it, up to [`RETRY_MAX`]. A
/// mesh link that ends does the same, after starting the steps over when it
/// lasted [`SETTLED`]. A destination other than the last one dialled may be
/// dialled at once; the step stays.
#[derive(Debug)]
pub(super) struct MeshRetry {
    /// The next wait.
    step: Duration,
    /// No dial starts before this.
    not_before: Instant,
    /// The destination dialled last.
    last: Option<SocketAddr>,
}

impl MeshRetry {
    /// Ready to dial at once, with the first wait set for a failure.
    pub(super) fn new() -> Self {
        Self {
            step: RETRY_FIRST,
            not_before: Instant::now(),
            last: None,
        }
    }

    /// Whether a dial may start now.
    pub(super) fn due(&self) -> bool {
        Instant::now() >= self.not_before
    }

    /// Remember that `destination` is being dialled.
    pub(super) fn dialing(&mut self, destination: SocketAddr) {
        self.last = Some(destination);
    }

    /// A dial failed: wait the current step, then double it.
    pub(super) fn failed(&mut self) {
        self.not_before = Instant::now() + self.step;
        self.step = (self.step * 2).min(RETRY_MAX);
    }

    /// A mesh link ended after `lasted`. A settled link starts the steps over;
    /// either way the next dial waits a step.
    pub(super) fn ended(&mut self, lasted: Duration) {
        if lasted >= SETTLED {
            self.step = RETRY_FIRST;
        }
        self.failed();
    }

    /// The destination is now `target`: one other than the last dialled may be
    /// dialled at once. A withdrawn one, or the same one again, keeps the wait.
    pub(super) fn retarget(&mut self, target: Option<SocketAddr>) {
        if target.is_some() && target != self.last {
            self.not_before = Instant::now();
        }
    }
}

/// Keeps a device without a direct endpoint linked: over the web port, and over
/// the mesh whenever the mesh answers (#1086, D196, D291).
///
/// # Errors
/// Returns the server's retirement answer, or a local failure (unusable
/// credentials) that the outer supervisor must handle.
pub(super) async fn run(
    identity: &RemoteIdentity,
    state: &Path,
    renewal: Option<&RenewalIdentity>,
    registry: &Registry,
    connected: &watch::Sender<bool>,
    network_changes: &NetworkChanges,
) -> io::Result<()> {
    // A mesh address kept from before this start is published before anything
    // dials. A plugin worker that cannot start leaves the web port, which needs
    // none, working.
    let _ = registry.initialize_paths().await;
    let mut targets = registry.server_destination();
    let mut net_rx = network_changes.subscribe();
    let mut retry = MeshRetry::new();
    let notes = LinkNotes::new();
    loop {
        let mut link = {
            let dial_failed = tokio::sync::Notify::new();
            let head_start = web_head_start(*targets.borrow(), &retry);
            let web = Box::pin(async {
                web_start(head_start, &dial_failed).await;
                super::run_https(
                    identity,
                    state,
                    renewal,
                    registry,
                    connected,
                    network_changes,
                )
                .await
            });
            let mesh = Box::pin(dial(
                identity,
                renewal,
                &mut targets,
                &mut retry,
                &dial_failed,
                &notes,
            ));
            let dialed = tokio::select! {
                // The web-port loop ends only with retirement or unusable credentials.
                result = web => return result,
                dialed = mesh => dialed,
            };
            dialed?
        };
        // Network notices from the web-port phase belong to that link.
        super::drain_network_changes(&mut net_rx);
        report_mesh(registry, &link);
        connected.send_replace(true);
        let started = Instant::now();
        let (steered, reason) = {
            let proof = link.proof.take();
            let mut active = Box::pin(super::session(
                &link,
                identity,
                state.to_path_buf(),
                renewal,
                registry.clone(),
                proof,
            ));
            tokio::select! {
                biased;
                ended = follow(&link, &mut targets, active.as_mut()) => ended,
                () = super::watch_link_after_changes(&link, &mut net_rx) => {
                    (Steered::NetworkChanged, ServerLinkReason::MeshInterrupted)
                }
            }
        };
        connected.send_replace(false);
        super::report(registry, None, reason);
        // What the QUIC link offered (native lanes) says nothing about the web port.
        registry.capabilities(0);
        drop(link);
        let lasted = started.elapsed();
        if let Steered::Retired(error) = steered {
            return Err(error);
        }
        if let Some(line) = notes.note(Instant::now(), || {
            format!(
                "Infraternal agent server link left the mesh (path reason {reason:?}, lasted {} ms); back on the web port",
                lasted.as_millis()
            )
        }) {
            infraternal_plugin_api::log_line!("{line}");
        }
        retry.ended(lasted);
        retry.retarget(*targets.borrow());
    }
}

/// How long the web port waits for the mesh before it starts: the direct
/// dial's head start when `destination` can be dialled now, otherwise nothing,
/// so the mesh never holds the web port back while it waits or is absent.
pub(super) fn web_head_start(destination: Option<SocketAddr>, retry: &MeshRetry) -> Duration {
    if destination.is_some() && retry.due() {
        HEAD_START
    } else {
        Duration::ZERO
    }
}

/// Wait out the web port's `head_start`, or less: a mesh dial that already
/// failed (`dial_failed`) has nothing left to wait for.
pub(super) async fn web_start(head_start: Duration, dial_failed: &tokio::sync::Notify) {
    tokio::select! {
        () = tokio::time::sleep(head_start) => {}
        () = dial_failed.notified() => {}
    }
}

/// Wait for a mesh destination and dial it until one dial is proven, keeping
/// `retry`'s waits. A changed destination cancels a dial in progress and is
/// dialled at once if it is a new one. Each failed dial wakes `failed`, so the
/// web port does not wait out the head start for a dial that already failed.
///
/// # Errors
/// Returns the server's retirement answer.
async fn dial(
    identity: &RemoteIdentity,
    renewal: Option<&RenewalIdentity>,
    targets: &mut watch::Receiver<Option<SocketAddr>>,
    retry: &mut MeshRetry,
    failed: &tokio::sync::Notify,
    notes: &LinkNotes,
) -> io::Result<super::Link> {
    loop {
        let proposed = *targets.borrow_and_update();
        let Some(destination) = proposed.filter(|_| retry.due()) else {
            tokio::select! {
                () = tokio::time::sleep_until(retry.not_before), if proposed.is_some() => {}
                changed = targets.changed() => {
                    changed.map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
                    retry.retarget(*targets.borrow());
                }
            }
            continue;
        };
        retry.dialing(destination);
        let dialed = tokio::select! {
            dialed = connect(identity, renewal, destination) => dialed,
            changed = targets.changed() => {
                changed.map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
                retry.retarget(*targets.borrow());
                continue;
            }
        };
        match dialed {
            Ok(link) => return Ok(link),
            Err(error) if is_retired(&error) => return Err(error),
            Err(error) => {
                if let Some(line) = notes.note(Instant::now(), || {
                    format!(
                        "Infraternal agent mesh link to the server refused or unreachable (error {:?}); staying on the web port, retrying with bounded backoff",
                        error.kind()
                    )
                }) {
                    infraternal_plugin_api::log_line!("{line}");
                }
                retry.failed();
                failed.notify_one();
            }
        }
    }
}

/// Dial the server's link listener at `destination` over the mesh with this
/// device's current credentials, and prove the link on its control stream
/// before any Hello could replace the web-port link.
///
/// The socket's logical address is the destination itself: one physical path,
/// never moved in place, so it needs no path proof and sends no backup copies.
///
/// # Errors
/// Returns unusable credentials, a refused or unanswered handshake, a server
/// leaf older than the floor, or an unproven control stream.
async fn connect(
    identity: &RemoteIdentity,
    renewal: Option<&RenewalIdentity>,
    destination: SocketAddr,
) -> io::Result<super::Link> {
    let refreshed = super::current_credentials(identity, renewal)?;
    let credentials = refreshed.as_ref().unwrap_or(&identity.identity);
    let driver = super::DialRuntime::new();
    let path = PathSocket::from_udp(
        std::net::UdpSocket::bind(if destination.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        })?,
        destination,
        driver.runtime().as_ref(),
    )?;
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        path.clone(),
        driver.runtime(),
    )?;
    endpoint.set_default_client_config(crate::remote_quic::client_config(
        credentials,
        &identity.roots,
    )?);
    let connection = infraternal_link::quic::connect(
        &endpoint,
        destination,
        &identity.server_name,
        &identity.server_leaf,
    )
    .await?;
    let prover = connection.clone();
    // From here the link owns the connection: a failed proof drops and closes it.
    let mut link = super::Link {
        connected: Connected::Quic(connection),
        endpoint: Some(endpoint),
        driver: Some(driver),
        path: Some(path),
        address: destination,
        proof: None,
        standby: watch::channel(None).0,
    };
    let proof = tokio::time::timeout(PROBE_TIMEOUT, async {
        let (send, receive) = prover.open_bi().await.map_err(io::Error::other)?;
        let control = crate::remote_native::NativeChannel::control(send, receive)?;
        let mut receive = crate::transport::Receive::default();
        super::prove_channel(&control, &mut receive).await?;
        Ok::<_, io::Error>(super::super::ProvedControl { control, receive })
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    link.proof = Some(proof);
    Ok(link)
}

/// Run a mesh link's session until it ends, its path stops answering, or the
/// destination it reaches is withdrawn or changes. Returns how it ended and
/// the reason to report.
async fn follow(
    link: &super::Link,
    targets: &mut watch::Receiver<Option<SocketAddr>>,
    mut active: std::pin::Pin<&mut impl std::future::Future<Output = io::Result<()>>>,
) -> (Steered, ServerLinkReason) {
    let (Connected::Quic(connection), Some(path)) = (&link.connected, link.path.as_ref()) else {
        return (Steered::Ended, ServerLinkReason::MeshInterrupted);
    };
    // One guard for the whole link, so a repeated notice of the same address
    // does not restart its silence clock. It returns only when the path stopped
    // answering or the connection closed.
    let mut silent = std::pin::pin!(crate::remote_quic::path_interrupted(
        connection,
        path,
        MESH_PROBE_INTERVAL,
        MESH_PROBE_MARGIN,
    ));
    loop {
        tokio::select! {
            result = &mut active => {
                return (Steered::ended(result), ServerLinkReason::MeshInterrupted);
            }
            changed = targets.changed() => {
                let proposed = *targets.borrow_and_update();
                if changed.is_err() || proposed != Some(link.address) {
                    let reason = if proposed.is_none() {
                        ServerLinkReason::MeshDisabled
                    } else {
                        ServerLinkReason::MeshInterrupted
                    };
                    return (Steered::Ended, reason);
                }
            }
            _ = &mut silent => return (Steered::Ended, ServerLinkReason::MeshInterrupted),
        }
    }
}

/// Report the mesh link: the server's mesh address it reaches.
///
/// No source port is reported: the server routes a source port as a second
/// address of an enrolled QUIC link, and this link has one address only.
fn report_mesh(registry: &Registry, link: &super::Link) {
    registry.set_server_link(ServerLink {
        kind: ServerLinkKind::Mesh,
        endpoint: Some(link.address),
        source_port: None,
        https_notice: None,
        reason: ServerLinkReason::MeshProven,
    });
}
