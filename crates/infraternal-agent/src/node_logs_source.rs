//! Collects one bounded journal snapshot per interval and sends it to the assigned logs node.

use crate::node_logs::{DELIVER_ACTION, Logs};
use infraternal_plugin_api::{
    API_VERSION, ActionDef, ActionReply, AgentPlugin, DryRun, Effect, Permission, PluginDescriptor,
    PluginError, SchemaRef, Target,
};
use infraternal_plugin_logs::{Snapshot, capture};
use infraternal_plugin_remote::node_transport::Client;
use infraternal_protocol::Frame;
use openssl::{
    pkey::{PKey, Private},
    x509::X509,
};
use serde::Deserialize;
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::watch;
use uuid::Uuid;

/// Private actions addressed to the infraternal agent over its authenticated control link.
const ACTIONS: &[ActionDef] = &[
    action("logs.source.key", Effect::Read),
    action("logs.source.configure", Effect::Write),
    action("logs.source.snapshot", Effect::Read),
];

/// A source exposes control actions only. Local and public callers have no action to invoke.
pub(crate) const DESCRIPTOR: PluginDescriptor = PluginDescriptor {
    id: "logs",
    api: API_VERSION,
    actions: &[],
    topics: &[],
    settings: None,
    events: &[],
    streams: &[],
    defaults: &[],
    dependencies: &[],
    can_enable_components: &[],
    roles: &[],
    max_frame_len: infraternal_plugin_api::MAX_ACTION_BYTES,
    unavailable: b"{\"error\":\"logs source unavailable\"}",
    unavailable_event: b"{}",
};

/// Declare a private source operation to the existing control dispatcher.
const fn action(id: &'static str, effect: Effect) -> ActionDef {
    ActionDef {
        id,
        summary: "Manage the source-redacted log summary",
        instructions: &["Use the authenticated host control link."],
        input: SchemaRef("LogsSourceInput"),
        output: SchemaRef("LogsSourceOutput"),
        permission: Permission::One("server.configure"),
        effect,
        target: Target::Global,
        dry_run: DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
    }
}

/// The source exports nothing while the coordinator leaves it disabled.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Route {
    /// No capture or network work.
    Disabled,
    /// A selected collector has no route. Retain any fresh pending update.
    Waiting,
    /// Clear a former collector while leaving an active producer route alone.
    ReleaseCollector,
    /// The server's machine holds the logs role. Its trusted control link reads the cache.
    Embedded,
    /// This source is also the selected logs node. Use its writer locally.
    Own {
        /// This node's enrolled machine ID.
        machine: Uuid,
        /// The signed permits must name this collector assignment.
        assignment: Uuid,
    },
    /// Send directly with one permission for this source and this logs node.
    Direct {
        /// The enrolled logs node's identity, verified against the TLS certificate.
        host: Uuid,
        /// The selected node's mesh address and shared node service port.
        address: SocketAddr,
        /// Public deployment CA certificates as hex DER.
        roots: Vec<String>,
        /// Signed permission as hex bytes, bound to this source's key.
        permission: String,
    },
}

/// One capture worker is tied to the remote infraternal agent's plugin registry.
#[derive(Default)]
pub(crate) struct Source {
    /// Generated locally on the first authorized request. Only the public half is returned.
    key: Option<PKey<Private>>,
    /// One bounded snapshot, retained when the logs node cannot be reached.
    latest: Arc<Mutex<Option<Vec<u8>>>>,
    /// Shared with incoming delivery when this node has the role.
    local: Option<Arc<Logs>>,
    /// Owned route feed. Closing it wakes and ends the worker.
    route: Option<watch::Sender<Route>>,
}

impl Source {
    /// Bind local storage to the same validated state as the node listener.
    pub(crate) fn new(state: Option<&std::path::Path>) -> Self {
        Self {
            local: state.map(|path| Logs::shared(path.join("logs-summary.sqlite"))),
            ..Self::default()
        }
    }

    /// Get or create the process's signing key for this producer.
    fn key(&mut self) -> Result<PKey<Private>, PluginError> {
        if let Some(key) = &self.key {
            return Ok(key.clone());
        }
        let key = PKey::generate_ed25519().map_err(|_| PluginError::Rejected)?;
        self.key = Some(key.clone());
        Ok(key)
    }

    /// Release a route change when the control reply has been sent.
    fn configure(&mut self, input: &[u8]) -> Result<ActionReply, PluginError> {
        let route = serde_json::from_slice(input).map_err(|_| PluginError::Rejected)?;
        let collector = self.local.clone();
        if matches!(route, Route::ReleaseCollector) {
            if let Some(collector) = collector {
                collector.set_collector(None);
            }
            return Ok(ActionReply {
                json: b"{}".to_vec(),
                after_write: None,
            });
        }
        let (sender, worker) =
            if let Some(sender) = self.route.as_ref().filter(|sender| !sender.is_closed()) {
                (sender.clone(), None)
            } else {
                let (sender, receiver) = watch::channel(Route::Disabled);
                self.route = Some(sender.clone());
                (
                    sender,
                    Some((
                        receiver,
                        Arc::clone(&self.latest),
                        self.key()?,
                        self.local.clone(),
                    )),
                )
            };
        // A successful reply publishes the assignment to the coordinator.
        // Install the generation first so it can safely sign producer permits.
        if let Some(collector) = collector {
            collector.set_collector(match route {
                Route::Own { assignment, .. } => Some(assignment),
                _ => None,
            });
        }
        Ok(ActionReply {
            json: b"{}".to_vec(),
            after_write: Some(Box::new(move || {
                if let Some((receiver, latest, key, local)) = worker {
                    tokio::spawn(run(receiver, latest, key, local));
                }
                sender.send_replace(route);
            })),
        })
    }
}

impl AgentPlugin for Source {
    /// The shared registry exposes no public operations for this component.
    fn descriptor(&self) -> &'static PluginDescriptor {
        &DESCRIPTOR
    }

    /// Only the enrolled controller may select storage or read a fallback summary.
    fn control_actions(&self) -> &'static [ActionDef] {
        ACTIONS
    }

    /// Return the public client key or read the latest fallback snapshot.
    fn call(&mut self, id: &str, input: &[u8]) -> Result<Vec<u8>, PluginError> {
        if input != b"{}" {
            return Err(PluginError::Rejected);
        }
        match id {
            "logs.source.key" => {
                let public = self
                    .key()?
                    .raw_public_key()
                    .map_err(|_| PluginError::Rejected)?;
                serde_json::to_vec(&format!("{:x}", base16ct::HexDisplay(&public)))
                    .map_err(|_| PluginError::Rejected)
            }
            "logs.source.snapshot"
                if self
                    .route
                    .as_ref()
                    .is_some_and(|route| matches!(*route.borrow(), Route::Embedded)) =>
            {
                self.latest
                    .lock()
                    .map_err(|_| PluginError::Rejected)?
                    .clone()
                    .ok_or(PluginError::Rejected)
            }
            _ => Err(PluginError::Rejected),
        }
    }

    /// Defer producer startup until the acknowledged configuration is on the wire.
    fn call_with_reply(&mut self, id: &str, input: &[u8]) -> Result<ActionReply, PluginError> {
        if id == "logs.source.configure" {
            return self.configure(input);
        }
        self.call(id, input).map(|json| ActionReply {
            json,
            after_write: None,
        })
    }
}

/// Keep one fresh, unacknowledged snapshot. D81: the five-minute scan
/// preserves coverage in the fifteen-minute window. Retry only while work
/// is pending, with backoff so an unavailable collector does not cause a loop.
async fn run(
    mut routes: watch::Receiver<Route>,
    latest: Arc<Mutex<Option<Vec<u8>>>>,
    key: PKey<Private>,
    local: Option<Arc<Logs>>,
) {
    let mut client = None;
    let mut active = None;
    let mut pending: Option<Snapshot> = None;
    let mut gap = false;
    let mut backoff = Duration::from_secs(5);
    let mut next = tokio::time::Instant::now();
    let mut last_capture = next;
    loop {
        let route = routes.borrow_and_update().clone();
        let target = match &route {
            Route::Direct { host, address, .. } => Some((*host, *address)),
            _ => None,
        };
        if target != active {
            client = None;
            active = target;
            next = tokio::time::Instant::now();
        }
        if matches!(route, Route::Disabled | Route::Waiting) {
            client = None;
            if matches!(route, Route::Disabled) {
                pending = None;
                if let Ok(mut saved) = latest.lock() {
                    *saved = None;
                }
            }
            if routes.changed().await.is_err() {
                break;
            }
            next = tokio::time::Instant::now();
            continue;
        }
        tokio::select! {
            change = routes.changed() => {
                if change.is_err() { break; }
                if pending.is_some() { next = tokio::time::Instant::now(); }
            }
            () = tokio::time::sleep_until(next) => {
                let Ok(current) = crate::node_logs::now() else {
                    next = tokio::time::Instant::now() + backoff;
                    continue;
                };
                if pending.as_ref().is_some_and(|snapshot| !snapshot.is_current(current, 0)) {
                    pending = None;
                    if !gap {
                        infraternal_plugin_api::log_line!("Recent log coverage has a gap after the collector was unavailable.");
                        gap = true;
                    }
                }
                if pending.is_none() {
                    last_capture = tokio::time::Instant::now();
                    if let Ok(groups) = capture::journal().await {
                        pending = Some(Snapshot { captured: current, groups });
                    }
                }
                if let Some(snapshot) = &pending {
                    let send = send_pending(&route, &key, &mut client, local.as_ref(), &latest, snapshot);
                    if !matches!(tokio::time::timeout(Duration::from_secs(12), send).await, Ok(Ok(()))) {
                        client = None;
                        next = tokio::time::Instant::now() + backoff;
                        backoff = (2 * backoff).min(Duration::from_secs(45));
                        continue;
                    }
                    pending = None;
                    gap = false;
                }
                backoff = Duration::from_secs(5);
                // A late acknowledgement must not postpone the next capture.
                next = last_capture + Duration::from_secs(300);
            }
        }
    }
}

/// Record a local snapshot or wait for the assigned collector's acknowledgement.
async fn send_pending(
    route: &Route,
    key: &PKey<Private>,
    client: &mut Option<Client>,
    local: Option<&Arc<Logs>>,
    latest: &Mutex<Option<Vec<u8>>>,
    snapshot: &Snapshot,
) -> io::Result<()> {
    match route {
        Route::Own {
            machine,
            assignment,
        } => {
            let local = local.ok_or(io::ErrorKind::NotConnected)?;
            let collector = Arc::clone(local);
            let assignment = *assignment;
            let store = local.store().await?;
            store
                .replace_recent_if(
                    *machine,
                    snapshot.clone(),
                    crate::node_logs::now()?,
                    move || collector.holds_assignment(assignment),
                )
                .await
                .map_err(io::Error::other)
        }
        Route::Embedded => {
            *latest.lock().map_err(|_| io::ErrorKind::Other)? = Some(serde_json::to_vec(snapshot)?);
            Ok(())
        }
        Route::Direct { .. } => deliver(route, key, client, &serde_json::to_vec(snapshot)?).await,
        Route::Disabled | Route::Waiting | Route::ReleaseCollector => {
            Err(io::ErrorKind::NotConnected.into())
        }
    }
}

/// Admit with the shared TLS service only when there is no live connection.
async fn deliver(
    route: &Route,
    key: &PKey<Private>,
    client: &mut Option<Client>,
    encoded: &[u8],
) -> io::Result<()> {
    let Route::Direct {
        host,
        address,
        roots,
        permission,
    } = route
    else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    if client.is_none() {
        let certificates = roots
            .iter()
            .map(|root| X509::from_der(&decode(root)?).map_err(io::Error::other))
            .collect::<io::Result<Vec<_>>>()?;
        let (opened, _) = Client::admit(
            *address,
            *host,
            &certificates,
            &decode(permission)?,
            key,
            serde_json::json!({}),
            None,
        )
        .await?;
        *client = Some(opened);
    }
    let live = client.as_mut().ok_or(io::ErrorKind::NotConnected)?;
    live.send(&Frame::Call {
        call_id: 2,
        action_id: DELIVER_ACTION,
        input_json: encoded,
    })
    .await?;
    match live.receive().await? {
        Frame::Result {
            call_id: 2,
            ok: true,
            ..
        } => Ok(()),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// The enclosing control message already bounds the size before this decode.
fn decode(hex: &str) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; hex.len() / 2];
    base16ct::mixed::decode(hex.as_bytes(), &mut bytes).map_err(io::Error::other)?;
    Ok(bytes)
}

/// Withdrawing an old collector leaves a working source route in place.
#[test]
fn releasing_a_logs_collector_keeps_its_producer_route() {
    let dir = crate::socket_test_dir("logs-summary.sqlite");
    let mut source = Source::new(Some(dir.path()));
    let collector = source.local.as_ref().unwrap().clone();
    let assignment = Uuid::new_v4();
    collector.set_collector(Some(assignment));
    let (route, applied) = watch::channel(Route::Embedded);
    source.route = Some(route);

    source.configure(br#""release_collector""#).unwrap();

    assert!(!collector.holds_assignment(assignment));
    assert!(matches!(*applied.borrow(), Route::Embedded));
}
