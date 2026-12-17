//! Runs bounded node plugin work off terminal dispatch and exposes it to same-uid local CLI callers [9,16,198,202].
use infraternal_plugin_api::{MAX_ACTION_BYTES, PluginError, PluginRegistry};
use infraternal_protocol::{DecodeError, Frame, decode_muxed_frame, encode_muxed_frame_into};
use std::{
    io,
    path::{Path, PathBuf},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::mpsc,
    task::JoinHandle,
};
/// Opt-in readers registered for public read actions at worker startup.
type ConcurrentReads =
    std::collections::BTreeMap<&'static str, infraternal_plugin_api::ConcurrentRead>;

/// One dedicated sleeping worker owns synchronous plugin calls; terminal dispatch never enters kernel work.
#[derive(Clone)]
pub(crate) struct Registry {
    // Dynamic fixture identity is explicit, never inferred from worker failure.
    #[cfg(test)]
    empty: bool,
    #[cfg(feature = "remote")]
    lifetime: Option<std::sync::Arc<std::fs::File>>,
    sender: mpsc::Sender<Job>,
    /// Readers that can use an applied snapshot while the worker is busy.
    readers: std::sync::Arc<std::sync::OnceLock<ConcurrentReads>>,
    /// Wakes readers that entered the queue just before a snapshot became available.
    read_ready: tokio::sync::watch::Sender<()>,
    #[cfg(any(test, feature = "native-streams"))]
    capabilities: std::sync::Arc<std::sync::atomic::AtomicU64>,
    #[cfg(any(test, feature = "native-streams"))]
    wire_caps: std::sync::Arc<std::sync::atomic::AtomicU64>,
    #[cfg(any(test, feature = "native-streams"))]
    shared: std::sync::Arc<std::sync::OnceLock<crate::plugins::SharedRegistry>>,
    events: tokio::sync::broadcast::Sender<Vec<u8>>,
    /// `infraternal windows` requests waiting for the server's answer (D493).
    #[cfg(target_os = "linux")]
    windows: std::sync::Arc<crate::automation::windows::Relay>,
    #[cfg(feature = "mesh")]
    relay_wakes: tokio::sync::broadcast::Sender<infraternal_protocol::RelayWake>,
    pending: std::sync::Arc<std::sync::Mutex<Option<PendingWorker>>>,
    paths: tokio::sync::watch::Sender<Option<std::net::IpAddr>>,
    /// Where a device that links over the web port can reach the server over the mesh (#1086).
    #[cfg(feature = "remote")]
    destination: ServerDestination,
    link: std::sync::Arc<std::sync::Mutex<infraternal_plugin_api::server_path::ServerLink>>,
}

/// Where a device that links over the web port can dial the server over the mesh (#1086).
///
/// It has two parts from two sources: the server's mesh address, which the mesh proposes
/// once its configuration is applied, and the port the server's link listener answers on
/// there, which the server announces on its control stream (`transport.server.link_port`).
/// The watch holds `Some(address:port)` only while both are known.
///
/// Both parts are updated and the watch recomputed under one lock, so the last writer
/// always publishes the combined current value, whichever part arrived first. Nothing here
/// is persisted: a restarted infraternal agent waits for the next announcement, and a
/// server restart, which picks a new port, announces it on the next link.
#[cfg(feature = "remote")]
#[derive(Clone)]
pub(crate) struct ServerDestination(std::sync::Arc<DestinationParts>);

/// The two known parts of a [`ServerDestination`] and the watch that publishes them.
#[cfg(feature = "remote")]
struct DestinationParts {
    /// The server's mesh address and its announced link port, each once known.
    known: std::sync::Mutex<(Option<std::net::IpAddr>, Option<u16>)>,
    /// The combined destination, published only when it changes.
    watch: tokio::sync::watch::Sender<Option<std::net::SocketAddr>>,
}

#[cfg(feature = "remote")]
impl ServerDestination {
    /// A destination with neither part known yet.
    fn new() -> Self {
        Self(std::sync::Arc::new(DestinationParts {
            known: std::sync::Mutex::new((None, None)),
            watch: tokio::sync::watch::channel(None).0,
        }))
    }

    /// Record the server's mesh address the mesh proposes now (`None` once withdrawn).
    fn propose(&self, address: Option<std::net::IpAddr>) {
        self.update(|known| known.0 = address);
    }

    /// Record the port the server announced for its link listener on its mesh address.
    fn announce(&self, port: u16) {
        self.update(|known| known.1 = Some(port));
    }

    /// Change one part and publish the combined destination if it changed.
    fn update(&self, change: impl FnOnce(&mut (Option<std::net::IpAddr>, Option<u16>))) {
        // A poisoned lock still holds both complete parts; nothing is half-written.
        let mut known = self
            .0
            .known
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        change(&mut known);
        let combined = match *known {
            (Some(address), Some(port)) => Some(std::net::SocketAddr::new(address, port)),
            _ => None,
        };
        self.0.watch.send_if_modified(|current| {
            if *current == combined {
                return false;
            }
            *current = combined;
            true
        });
    }
}

/// The body of `transport.server.link_port`: the server's link listener port on its mesh address.
#[cfg(feature = "remote")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkPort {
    /// The UDP (QUIC) and TCP port; 0 is refused.
    port: u16,
}
#[cfg(any(test, feature = "native-streams"))]
type Factory = Box<dyn FnOnce() -> Result<crate::plugins::SharedRegistry, PluginError> + Send>;
#[cfg(not(any(test, feature = "native-streams")))]
type Factory = Box<dyn FnOnce() -> Result<PluginRegistry, PluginError> + Send>;
#[cfg(test)]
tokio::task_local! {
    /// Scope fault injection to one reconnect task; unrelated tests use real plugins.
    pub(crate) static TEST_FACTORY: std::sync::Arc<dyn Fn() -> Result<PluginRegistry, PluginError> + Send + Sync>;
}
struct PendingWorker {
    factory: Factory,
    incoming: mpsc::Receiver<Job>,
}
#[cfg(any(test, feature = "native-streams"))]
type PreparedReply = infraternal_plugin_api::Operation<
    'static,
    Result<infraternal_plugin_api::ActionReply, PluginError>,
>;
#[cfg(not(any(test, feature = "native-streams")))]
type PreparedReply = infraternal_plugin_api::ActionReply;
/// Work sent to the thread that owns the node plugin registry.
enum Job {
    #[cfg(feature = "mesh")]
    RelayWake(infraternal_protocol::RelayWake),
    #[cfg(any(test, feature = "native-streams"))]
    Capabilities,
    #[cfg(all(feature = "remote", any(test, feature = "native-streams")))]
    Providers {
        result: tokio::sync::oneshot::Sender<
            Result<Vec<infraternal_plugin_api::streams::WireProviderEntry>, PluginError>,
        >,
    },
    Call {
        public: bool,
        action: String,
        input: Vec<u8>,
        context: Option<infraternal_plugin_api::admission::NodeContext>,
        result: tokio::sync::oneshot::Sender<Result<PreparedReply, PluginError>>,
    },
    #[cfg(any(test, target_os = "linux", target_os = "macos"))]
    Admit {
        action: String,
        context: infraternal_plugin_api::admission::NodeContext,
        result: tokio::sync::oneshot::Sender<
            Result<(), infraternal_plugin_api::admission::OpenRefusal>,
        >,
    },
    #[cfg(any(test, feature = "remote"))]
    Paths {
        result: tokio::sync::oneshot::Sender<()>,
    },
}
/// Publish intent before releasing a caller; contradictory proposals erase stale paths.
/// The same proposal is the address part of the web-port device's mesh destination (#1086).
fn publish_paths(
    registry: &PluginRegistry,
    paths: &tokio::sync::watch::Sender<Option<std::net::IpAddr>>,
    #[cfg(feature = "remote")] destination: &ServerDestination,
) {
    let preferred = registry.preferred_server().unwrap_or_default();
    paths.send_if_modified(|current| {
        if *current == preferred {
            return false;
        }
        *current = preferred;
        true
    });
    #[cfg(feature = "remote")]
    destination.propose(preferred);
}

// Only the opted-in native build transfers an owned future out of registry admission.
// Terminal builds preserve the synchronous reply and deferred-after-write contract.
fn prepare_call(
    registry: &mut PluginRegistry,
    public: bool,
    action: &str,
    input: &[u8],
) -> Result<PreparedReply, PluginError> {
    #[cfg(any(test, feature = "native-streams"))]
    let response = if public {
        registry.call_public(action, input).map(|json| {
            let reply = infraternal_plugin_api::ActionReply {
                json,
                after_write: None,
            };
            Box::pin(async move { Ok(reply) })
                as infraternal_plugin_api::Operation<
                    'static,
                    Result<infraternal_plugin_api::ActionReply, PluginError>,
                >
        })
    } else {
        registry.begin_call(action, input)
    };
    #[cfg(not(any(test, feature = "native-streams")))]
    let response = if public {
        registry
            .call_public(action, input)
            .map(|json| infraternal_plugin_api::ActionReply {
                json,
                after_write: None,
            })
    } else {
        registry.call_with_reply(action, input)
    };
    response
}

impl Registry {
    #[cfg(not(any(test, feature = "native-streams")))]
    #[allow(clippy::unused_self)]
    pub(crate) fn capabilities(&self, _: u64) {}
    #[cfg(any(test, feature = "native-streams"))]
    pub(crate) fn capabilities(&self, caps: u64) {
        self.capabilities
            .store(caps, std::sync::atomic::Ordering::Release);
        // Withdrawal cannot wait on an in-flight kernel transaction. If that
        // owner holds the map, its bounded queue applies the latest atomic value.
        if let Some(shared) = self.shared.get() {
            if let Ok(mut registry) = shared.try_lock() {
                registry.transport_capabilities(caps);
            } else {
                let _ = self.sender.try_send(Job::Capabilities);
            }
        }
    }
    #[cfg(all(feature = "remote", any(test, feature = "native-streams")))]
    pub(crate) async fn wire_providers(
        &self,
    ) -> Result<Vec<infraternal_plugin_api::streams::WireProviderEntry>, PluginError> {
        self.start()?;
        let (result, receive) = tokio::sync::oneshot::channel();
        self.sender
            .try_send(Job::Providers { result })
            .map_err(|_| PluginError::Rejected)?;
        let entries = receive.await.map_err(|_| PluginError::Rejected)??;
        self.wire_caps.store(
            entries
                .iter()
                .fold(0, |caps, entry| caps | entry.definition.capability),
            std::sync::atomic::Ordering::Release,
        );
        Ok(entries)
    }
    #[cfg(not(any(test, feature = "native-streams")))]
    #[allow(clippy::unused_self)] // This build has no provider projection to inspect.
    pub(crate) fn wire_capabilities(&self, _: &impl crate::channel::Channel) -> u64 {
        0
    }
    #[cfg(any(test, feature = "native-streams"))]
    pub(crate) fn wire_capabilities(&self, channel: &impl crate::channel::Channel) -> u64 {
        // Provider discovery is process-owned; availability belongs to this
        // connection. A TCP replacement cannot inherit native QUIC admission.
        if channel.native_stream_id().is_some() {
            self.wire_caps.load(std::sync::atomic::Ordering::Acquire)
        } else {
            0
        }
    }
    #[cfg(test)]
    pub(crate) fn new(registry: PluginRegistry) -> Self {
        Self::from_factory(Some(Box::new(move || Ok(registry))))
    }
    /// Exercise startup failure through the real lazy worker/channel lifecycle.
    #[cfg(all(test, feature = "remote"))]
    pub(crate) fn unavailable() -> Self {
        Self::from_factory(Some(Box::new(|| Err(PluginError::Rejected))))
    }
    /// Build the compiled plugin registry for one runtime mode and its state paths.
    fn for_mode(
        state: PathBuf,
        mode: crate::plugins::ExecutionMode,
        installation: Option<crate::plugins::Installation>,
        mesh_state: Option<PathBuf>,
        #[cfg(feature = "remote")] network_changes: Option<
            infraternal_plugin_api::network_change::NetworkChanges,
        >,
    ) -> Self {
        #[cfg(test)]
        if let Ok(factory) = TEST_FACTORY.try_with(std::sync::Arc::clone) {
            return Self::from_factory(Some(Box::new(move || factory())));
        }
        // The compiled catalog is constant. An absent provider needs no erased
        // factory or retained state; dynamic test fixtures still supply a factory.
        #[cfg(feature = "mesh")]
        let (relay_wakes, _) = tokio::sync::broadcast::channel(8);
        #[cfg(all(feature = "mesh", target_os = "linux"))]
        let wake_sender = relay_wakes.clone();
        let registry = Self::from_factory(if crate::plugins::descriptors().is_empty() {
            None
        } else {
            Some(Box::new(move || {
                crate::plugins::registry_at_with_mesh_state(
                    mode,
                    Some(&state),
                    mesh_state.as_deref(),
                    installation.as_ref(),
                    #[cfg(feature = "remote")]
                    network_changes.as_ref(),
                    #[cfg(all(feature = "mesh", target_os = "linux"))]
                    Some(wake_sender),
                    crate::plugins::relay_only(),
                )
            }))
        });
        #[cfg(feature = "mesh")]
        let registry = Self {
            relay_wakes,
            ..registry
        };
        if matches!(mode, crate::plugins::ExecutionMode::Embedded) {
            registry.set_server_link(infraternal_plugin_api::server_path::ServerLink {
                kind: infraternal_plugin_api::server_path::ServerLinkKind::Local,
                endpoint: None,
                source_port: None,
                https_notice: None,
                reason: infraternal_plugin_api::server_path::ServerLinkReason::Local,
            });
        }
        registry
    }
    fn from_factory(
        factory: Option<Box<dyn FnOnce() -> Result<PluginRegistry, PluginError> + Send>>,
    ) -> Self {
        #[cfg(any(test, feature = "native-streams"))]
        let factory: Option<Factory> = factory.map(|factory| {
            Box::new(move || {
                factory().map(|registry| std::sync::Arc::new(std::sync::Mutex::new(registry)))
            }) as Factory
        });
        // Terminal builds keep sole ownership in the sleeping worker. A shared
        // mutable registry is needed only for native provider injection.
        Self::from_shared_factory(factory)
    }
    #[cfg(all(feature = "remote", any(test, feature = "native-streams")))]
    pub(crate) fn from_shared(registry: crate::plugins::SharedRegistry) -> Self {
        #[cfg(any(test, feature = "native-streams"))]
        let shared = registry.clone();
        let instance = Self::from_shared_factory(Some(Box::new(move || Ok(registry))));
        #[cfg(any(test, feature = "native-streams"))]
        let _ = instance.shared.set(shared);
        instance
    }
    /// Create the control channels and save the optional factory for lazy startup.
    fn from_shared_factory(factory: Option<Factory>) -> Self {
        #[cfg(test)]
        let empty = factory.is_none();
        let (sender, incoming) = mpsc::channel::<Job>(8);
        let (events, _) = tokio::sync::broadcast::channel(8);
        Self {
            #[cfg(test)]
            empty,
            #[cfg(feature = "remote")]
            lifetime: None,
            sender,
            readers: std::sync::Arc::default(),
            read_ready: tokio::sync::watch::channel(()).0,
            #[cfg(any(test, feature = "native-streams"))]
            capabilities: std::sync::Arc::default(),
            #[cfg(any(test, feature = "native-streams"))]
            wire_caps: std::sync::Arc::default(),
            #[cfg(any(test, feature = "native-streams"))]
            shared: std::sync::Arc::default(),
            events,
            #[cfg(target_os = "linux")]
            windows: std::sync::Arc::default(),
            #[cfg(feature = "mesh")]
            relay_wakes: tokio::sync::broadcast::channel(8).0,
            paths: tokio::sync::watch::channel(None).0,
            #[cfg(feature = "remote")]
            destination: ServerDestination::new(),
            link: std::sync::Arc::default(),
            pending: std::sync::Arc::new(std::sync::Mutex::new(
                factory.map(|factory| PendingWorker { factory, incoming }),
            )),
        }
    }
    // Production identity is the compiled catalog constant. Test registries
    // may contain dynamic providers even when that catalog is empty.
    #[cfg_attr(not(test), allow(clippy::unused_self))]
    const fn is_empty(&self) -> bool {
        #[cfg(test)]
        {
            self.empty
        }
        #[cfg(not(test))]
        {
            crate::plugins::descriptors().is_empty()
        }
    }
    /// Receiver closure fences replacement: no old callback can still execute.
    #[cfg(feature = "remote")]
    pub(crate) fn ended(&self) -> bool {
        self.sender.is_closed()
    }
    /// Start the worker once if the registry has any plugins to run.
    fn start(&self) -> Result<(), PluginError> {
        if self.is_empty() {
            return Ok(());
        }
        // An inactive control surface needs no thread or its resident startup
        // code. Serialize the first call so concurrent local/server callers
        // share exactly one sleeping worker for the process lifetime.
        let mut pending = self.pending.lock().map_err(|_| PluginError::Rejected)?;
        if let Some(PendingWorker {
            factory,
            mut incoming,
        }) = pending.take()
        {
            let notifications = self.events.clone();
            let readers = self.readers.clone();
            let read_ready = self.read_ready.clone();
            let publish_read: infraternal_plugin_api::ReadReady =
                std::sync::Arc::new(move || read_ready.send_modify(|()| {}));
            let paths = self.paths.clone();
            #[cfg(feature = "remote")]
            let destination = self.destination.clone();
            let link = self.link.clone();
            #[cfg(any(test, feature = "native-streams"))]
            let capabilities = self.capabilities.clone();
            #[cfg(any(test, feature = "native-streams"))]
            let shared = self.shared.clone();
            #[cfg(feature = "remote")]
            let lifetime = self.lifetime.clone();
            let runtime = tokio::runtime::Handle::try_current().ok();
            std::thread::Builder::new()
                .name("node-plugins".into())
                .spawn(move || {
                    #[cfg(feature = "remote")]
                    let _lifetime = lifetime;
                    // The registry attaches passive watchers during construction. Let
                    // them find the agent runtime without keeping the whole worker in it.
                    let owner = {
                        let _runtime = runtime.as_ref().map(tokio::runtime::Handle::enter);
                        factory()
                    };
                    let Ok(owner) = owner else {
                        return;
                    };
                    // Drop the registry before the captured receiver. Never
                    // close it early: ended() uses that as its replacement fence.
                    #[cfg(any(test, feature = "native-streams"))]
                    let _ = shared.set(owner.clone());
                    #[cfg(not(any(test, feature = "native-streams")))]
                    let mut registry = owner;
                    while let Some(job) = incoming.blocking_recv() {
                        #[cfg(any(test, feature = "native-streams"))]
                        let Ok(mut registry) = owner.lock() else {
                            return;
                        };
                        let readers =
                            readers.get_or_init(|| registry.concurrent_reads(&publish_read));
                        if let Ok(link) = link.lock() {
                            registry.set_server_link(&link);
                        }
                        #[cfg(any(test, feature = "native-streams"))]
                        registry.transport_capabilities(
                            capabilities.load(std::sync::atomic::Ordering::Acquire),
                        );
                        match job {
                            #[cfg(feature = "mesh")]
                            Job::RelayWake(wake) => registry.receive_relay_wake(wake),
                            #[cfg(any(test, feature = "native-streams"))]
                            Job::Capabilities => {}
                            #[cfg(all(feature = "remote", any(test, feature = "native-streams")))]
                            Job::Providers { result } => {
                                let _ = result.send(registry.wire_providers());
                            }
                            #[cfg(any(test, feature = "remote"))]
                            Job::Paths { result } => {
                                publish_paths(
                                    &registry,
                                    &paths,
                                    #[cfg(feature = "remote")]
                                    &destination,
                                );
                                let _ = result.send(());
                            }
                            #[cfg(any(test, target_os = "linux", target_os = "macos"))]
                            Job::Admit {
                                action,
                                context,
                                result,
                            } => {
                                let _ = result.send(registry.admit(&action, context));
                            }
                            Job::Call {
                                public,
                                action,
                                input,
                                context,
                                result,
                            } => {
                                if result.is_closed() && readers.contains_key(action.as_str()) {
                                    // The concurrent read already returned through its own view.
                                    continue;
                                }
                                if let Some(context) = context {
                                    registry.update_context(context);
                                }
                                let response = prepare_call(&mut registry, public, &action, &input);
                                if response.is_ok()
                                    && let Ok(events) = registry.events()
                                {
                                    for event in events {
                                        let _ = notifications.send(event);
                                    }
                                }
                                publish_paths(
                                    &registry,
                                    &paths,
                                    #[cfg(feature = "remote")]
                                    &destination,
                                );
                                let _ = result.send(response);
                            }
                        }
                    }
                })
                .map_err(|_| PluginError::Rejected)?;
        }
        Ok(())
    }
    /// Asks the plugins whether a terminal open may go ahead (`action` names it, `context` is the host's load).
    ///
    /// The plugin worker answers one job at a time from a queue of eight. A
    /// burst of opens waits its turn for room there, up to `ADMIT_WAIT`, rather
    /// than being refused (#562). Every refusal this returns says why on stderr.
    #[cfg(any(test, target_os = "linux", target_os = "macos"))]
    pub(crate) async fn admit(
        &self,
        action: &str,
        context: infraternal_plugin_api::admission::NodeContext,
    ) -> Result<(), infraternal_plugin_api::admission::OpenRefusal> {
        use infraternal_plugin_api::admission::OpenRefusal;
        if self.is_empty() {
            // Equivalent to admission through an empty PluginRegistry.
            return Ok(());
        }
        self.start().map_err(|error| {
            infraternal_plugin_api::log_line!("terminal open refused as resource_unavailable: plugin worker did not start ({error:?})");
            OpenRefusal::ResourceUnavailable
        })?;
        let (result, receive) = tokio::sync::oneshot::channel();
        let job = Job::Admit {
            action: action.to_owned(),
            context,
            result,
        };
        // The worker answers one job at a time, so a burst of opens (a browser
        // restoring many tabs) finds the bounded queue full. Wait for room, in
        // arrival order, instead of refusing a healthy host (#562). A waiting
        // open holds only its suspended task, which the server's own call cap
        // bounds; a worker that stays wedged ends the wait after `ADMIT_WAIT`.
        match tokio::time::timeout(ADMIT_WAIT, self.sender.send(job)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                infraternal_plugin_api::log_line!(
                    "terminal open refused as resource_unavailable: plugin worker has stopped"
                );
                return Err(OpenRefusal::ResourceUnavailable);
            }
            Err(_) => {
                infraternal_plugin_api::log_line!(
                    "terminal open refused as resource_unavailable: plugin worker queue stayed full for {}s",
                    ADMIT_WAIT.as_secs()
                );
                return Err(OpenRefusal::ResourceUnavailable);
            }
        }
        receive.await.map_err(|_| {
            infraternal_plugin_api::log_line!(
                "terminal open refused as resource_unavailable: plugin worker dropped the admission"
            );
            OpenRefusal::ResourceUnavailable
        })?
    }

    /// The capabilities the server link offers now, for tests.
    #[cfg(all(test, feature = "remote"))]
    pub(crate) fn offered_capabilities(&self) -> u64 {
        self.capabilities.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Resolve retained component intent before dialing, without inventing a plugin action.
    #[cfg(any(test, feature = "remote"))]
    pub(crate) async fn initialize_paths(&self) -> Result<(), PluginError> {
        if self.is_empty() {
            return Ok(());
        }
        self.start()?;
        let (result, receive) = tokio::sync::oneshot::channel();
        self.sender
            .try_send(Job::Paths { result })
            .map_err(|_| PluginError::Rejected)?;
        receive.await.map_err(|_| PluginError::Rejected)?;
        Ok(())
    }
    /// Transport updates neither start the lazy worker nor enter kernel code.
    pub(crate) fn set_server_link(&self, value: infraternal_plugin_api::server_path::ServerLink) {
        if let Ok(mut link) = self.link.lock() {
            *link = value;
        }
    }
    /// The server's mesh address the mesh proposes now, if any: what the
    /// supervisor of an enrollment with a direct endpoint moves onto.
    #[cfg(any(test, feature = "remote"))]
    pub(crate) fn server_paths(&self) -> tokio::sync::watch::Receiver<Option<std::net::IpAddr>> {
        self.paths.subscribe()
    }
    /// Where this device can dial the server over the mesh: `Some(mesh address:port)` once
    /// the mesh proposes the address and the server has announced the port (#1086).
    #[cfg(feature = "remote")]
    pub(crate) fn server_destination(
        &self,
    ) -> tokio::sync::watch::Receiver<Option<std::net::SocketAddr>> {
        self.destination.0.watch.subscribe()
    }
    /// Keep the port the server announced for its link listener on its mesh address
    /// (`transport.server.link_port {"port": P}`, #1086). Returns whether `input` was a valid
    /// announcement: at most `MAX_CONTROL_JSON` bytes, exactly one field, and a port that
    /// is not 0. The caller has already checked that the server's control stream sent it.
    #[cfg(feature = "remote")]
    pub(crate) fn announce_link_port(&self, input: &[u8]) -> bool {
        if input.len() > infraternal_plugin_api::channel::MAX_CONTROL_JSON {
            return false;
        }
        match serde_json::from_slice::<LinkPort>(input) {
            Ok(LinkPort { port }) if port != 0 => {
                self.destination.announce(port);
                true
            }
            _ => false,
        }
    }
    /// Subscribe to public plugin events sent over the host control link.
    #[cfg(any(test, target_os = "linux", target_os = "macos"))]
    pub(crate) fn subscribe(&self) -> tokio::sync::broadcast::Receiver<Vec<u8>> {
        self.events.subscribe()
    }

    /// Take the `infraternal windows` request queue for this server link (D493).
    #[cfg(target_os = "linux")]
    pub(crate) fn window_requests(&self) -> Option<crate::automation::windows::Link> {
        self.windows.link()
    }

    /// Hand the server's `windows.reply` to the `infraternal windows` request it answers.
    /// Returns false when nothing waits for it.
    #[cfg(target_os = "linux")]
    pub(crate) fn answer_window_request(&self, json: &[u8]) -> bool {
        self.windows.answer(json)
    }

    /// Use a separate lane so private mesh payloads never appear in public plugin events.
    #[cfg(feature = "mesh")]
    pub(crate) fn relay_wakes(
        &self,
    ) -> tokio::sync::broadcast::Receiver<infraternal_protocol::RelayWake> {
        self.relay_wakes.subscribe()
    }

    /// Queue a coordinator wake without waiting on the plugin worker or sending a reply.
    #[cfg(feature = "mesh")]
    pub(crate) fn offer_relay_wake(&self, wake: infraternal_protocol::RelayWake) {
        let _ = self.sender.try_send(Job::RelayWake(wake));
    }
    #[cfg(test)]
    pub(crate) async fn call(
        &self,
        action: String,
        input: Vec<u8>,
    ) -> Result<Vec<u8>, PluginError> {
        let reply = self.execute(false, action, input, None).await?;
        if reply.after_write.is_some() {
            return Err(PluginError::Rejected);
        }
        Ok(reply.json)
    }
    async fn call_public(&self, action: String, input: Vec<u8>) -> Result<Vec<u8>, PluginError> {
        Ok(self.execute(true, action, input, None).await?.json)
    }
    /// Dispatches a bounded request, using an applied read view when one is available.
    async fn execute(
        &self,
        public: bool,
        action: String,
        input: Vec<u8>,
        context: Option<infraternal_plugin_api::admission::NodeContext>,
    ) -> Result<infraternal_plugin_api::ActionReply, PluginError> {
        if input.len() > MAX_ACTION_BYTES || action.len() > 128 {
            return Err(PluginError::MessageTooLarge);
        }
        if self.is_empty() {
            return Err(PluginError::UnknownAction);
        }
        self.start()?;
        let may_read_concurrently = self
            .readers
            .get()
            .is_none_or(|readers| readers.contains_key(action.as_str()));
        // Subscribe before looking up the snapshot. A read arriving just before
        // the next apply publishes its view can leave the queue when it wakes.
        let concurrent = if may_read_concurrently {
            let ready = self.read_ready.subscribe();
            if let Some(reply) = self.concurrent_reply(&action, &input) {
                return reply;
            }
            Some((ready, action.clone(), input.clone()))
        } else {
            None
        };
        let (result, mut receive) = tokio::sync::oneshot::channel();
        self.sender
            .try_send(Job::Call {
                public,
                context,
                action,
                input,
                result,
            })
            .map_err(|_| PluginError::Rejected)?;
        let reply = if let Some((mut ready, action, input)) = concurrent {
            loop {
                tokio::select! {
                    biased;
                    result = &mut receive => break result.map_err(|_| PluginError::Rejected)?,
                    Ok(()) = ready.changed() => {
                        if let Some(reply) = self.concurrent_reply(&action, &input) {
                            return reply;
                        }
                    }
                }
            }
        } else {
            receive.await.map_err(|_| PluginError::Rejected)?
        };
        #[cfg(any(test, feature = "native-streams"))]
        {
            reply?.await
        }
        #[cfg(not(any(test, feature = "native-streams")))]
        {
            reply
        }
    }

    /// Validates the bounds of a reply produced by an opt-in public read.
    fn concurrent_reply(
        &self,
        action: &str,
        input: &[u8],
    ) -> Option<Result<infraternal_plugin_api::ActionReply, PluginError>> {
        let read = self.readers.get()?.get(action)?;
        Some(read(input)?.and_then(|json| {
            if json.len() > MAX_ACTION_BYTES {
                return Err(PluginError::MessageTooLarge);
            }
            Ok(infraternal_plugin_api::ActionReply {
                json,
                after_write: None,
            })
        }))
    }
}
/// A process-owned control surface survives remote channel replacement and outages.
pub(crate) struct Service {
    pub registry: Registry,
    _local: Local,
}
impl Service {
    /// Start a process-owned plugin service at the given runtime state path.
    /// # Errors
    /// Returns an error if the state directory or its local control socket cannot be opened.
    pub(crate) async fn start(
        state: &Path,
        mode: crate::plugins::ExecutionMode,
        installation: Option<&crate::plugins::Installation>,
    ) -> io::Result<Self> {
        Self::start_inner(
            state,
            mode,
            installation,
            None,
            #[cfg(all(feature = "remote", target_os = "linux"))]
            None,
            #[cfg(all(feature = "remote", feature = "mesh", target_os = "linux"))]
            None,
            #[cfg(feature = "remote")]
            None,
            #[cfg(any(test, feature = "native-streams"))]
            None,
        )
        .await
    }
    /// Start a remote plugin service with the shared host network-change bus
    /// so plugins (Mesh / Slice R / macOS wake helper) share one event stream
    /// (J1552 P2-5, #580).
    /// # Errors
    /// Returns an error if the state directory or its local control socket cannot be opened.
    #[cfg(all(feature = "remote", not(target_os = "linux")))]
    pub(crate) async fn start_with_network_changes(
        state: &Path,
        mode: crate::plugins::ExecutionMode,
        installation: Option<&crate::plugins::Installation>,
        network_changes: infraternal_plugin_api::network_change::NetworkChanges,
    ) -> io::Result<Self> {
        Self::start_inner(
            state,
            mode,
            installation,
            None,
            Some(network_changes),
            #[cfg(any(test, feature = "native-streams"))]
            None,
        )
        .await
    }
    /// Starts an embedded service with a Mesh state directory apart from session state.
    /// # Errors
    /// Returns an error if the service state or its local control socket is unavailable.
    pub(crate) async fn start_with_mesh_state(state: &Path, mesh_state: &Path) -> io::Result<Self> {
        Self::start_inner(
            state,
            crate::plugins::ExecutionMode::Embedded,
            None,
            Some(mesh_state.to_owned()),
            #[cfg(all(feature = "remote", target_os = "linux"))]
            None,
            #[cfg(all(feature = "remote", feature = "mesh", target_os = "linux"))]
            None,
            #[cfg(feature = "remote")]
            None,
            #[cfg(any(test, feature = "native-streams"))]
            None,
        )
        .await
    }
    /// Start a remote plugin service while retaining its validated runtime lifetime lock.
    ///
    /// `mesh_state` is the folder of the mesh node's files, from
    /// [`crate::node_identity::mesh_home`]: the durable data folder on an installed host, so its
    /// `WireGuard` key survives a reboot (#801 U5 S3).
    /// # Errors
    /// Returns an error if the state lock, plugin service, or control socket cannot start.
    #[cfg(all(feature = "remote", target_os = "linux"))]
    pub(crate) async fn start_retained(
        state: &Path,
        #[cfg(feature = "mesh")] mesh_state: PathBuf,
        installation: Option<&crate::plugins::Installation>,
        lifetime: &mut Option<std::sync::Arc<std::fs::File>>,
        #[cfg(feature = "mesh")] enrolment: infraternal_plugin_mesh::node::Enrolment,
        network_changes: infraternal_plugin_api::network_change::NetworkChanges,
    ) -> io::Result<Self> {
        let service = Self::start_inner(
            state,
            crate::plugins::ExecutionMode::Remote,
            installation,
            #[cfg(feature = "mesh")]
            Some(mesh_state),
            #[cfg(not(feature = "mesh"))]
            None,
            lifetime.clone(),
            #[cfg(feature = "mesh")]
            Some(enrolment),
            Some(network_changes),
            #[cfg(any(test, feature = "native-streams"))]
            None,
        )
        .await?;
        lifetime.clone_from(&service.registry.lifetime);
        Ok(service)
    }

    /// Starts the plugin service for `state` in `mode`, shared by embedded and
    /// remote dispatch. In remote mode on Linux it first holds the runtime
    /// lifetime lock: it validates a `lifetime` lock the caller already has, or
    /// acquires one on a blocking thread, so the caller's event loop keeps
    /// running while acquisition waits (#355). `installation`, when present,
    /// binds acquisition to its host; `mesh_state` changes only the Mesh node's
    /// files; `enrolment` reconciles remote Mesh files under the lifetime lock;
    /// `supplied` replaces the registry in tests.
    fn start_inner<'a>(
        state: &'a Path,
        mode: crate::plugins::ExecutionMode,
        installation: Option<&'a crate::plugins::Installation>,
        mesh_state: Option<PathBuf>,
        #[cfg(all(feature = "remote", target_os = "linux"))] lifetime: Option<
            std::sync::Arc<std::fs::File>,
        >,
        #[cfg(all(feature = "remote", feature = "mesh", target_os = "linux"))] enrolment: Option<
            infraternal_plugin_mesh::node::Enrolment,
        >,
        #[cfg(feature = "remote")] network_changes: Option<
            infraternal_plugin_api::network_change::NetworkChanges,
        >,
        #[cfg(any(test, feature = "native-streams"))] supplied: Option<Registry>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<Self>> + Send + 'a>> {
        // Startup has one temporary allocation rather than repeating its state
        // machine in embedded and remote dispatch. It is released after startup [243].
        Box::pin(async move {
            #[cfg(all(feature = "remote", target_os = "linux"))]
            let lifetime = if matches!(mode, crate::plugins::ExecutionMode::Remote) {
                let guard = if let Some(guard) = lifetime {
                    infraternal_plugin_remote::runtime_lock::validate(&guard, state)?;
                    guard
                } else {
                    // Acquisition does blocking filesystem work and may wait
                    // on the kernel's socket dump (hang-only bound). The remote
                    // daemon runs a current-thread runtime, so it must not wait
                    // on the event loop (#355, J260). If startup is cancelled
                    // meanwhile, the blocking task still finishes and its lock
                    // file is dropped with the unclaimed result: never leaked.
                    let owned_state = state.to_owned();
                    let host = installation.map(|context| context.host.clone());
                    std::sync::Arc::new(
                        tokio::task::spawn_blocking(move || match host {
                            Some(host) => infraternal_plugin_remote::runtime_lock::acquire_owned(
                                &owned_state,
                                &host,
                            ),
                            None => infraternal_plugin_remote::runtime_lock::acquire(&owned_state),
                        })
                        .await
                        .map_err(io::Error::other)??,
                    )
                };
                crate::sessions::state(Some(state.to_owned()))?;
                #[cfg(feature = "mesh")]
                if let Some(enrolment) = enrolment {
                    // The enrolment binds the folder the mesh node really uses.
                    let path = mesh_state.clone().unwrap_or_else(|| state.to_owned());
                    let mesh_guard = guard.clone();
                    tokio::task::spawn_blocking(move || {
                        let _guard = mesh_guard;
                        infraternal_plugin_mesh::node::Node::prepare_enrolled_restore(
                            &path, enrolment,
                        )
                        .inspect_err(|error| {
                            infraternal_plugin_api::log_line!(
                                "Infraternal Mesh restore refused: {error}"
                            );
                        })
                    })
                    .await
                    .map_err(io::Error::other)??;
                }
                Some(guard)
            } else {
                None
            };
            #[cfg(all(feature = "remote", target_os = "macos"))]
            if matches!(mode, crate::plugins::ExecutionMode::Remote) {
                // launchd is the sole supported daemon owner on macOS and serializes starts.
                crate::sessions::state(Some(state.to_owned()))?;
            }
            // Compiled metadata is validated by registry tests; construct its
            // process-owned instances only when a caller needs an action.
            #[cfg(any(
                all(feature = "remote", target_os = "linux"),
                all(feature = "mesh", target_os = "macos")
            ))]
            let installation = installation.cloned();
            #[cfg(not(any(
                all(feature = "remote", target_os = "linux"),
                all(feature = "mesh", target_os = "macos")
            )))]
            let installation = installation.copied();
            #[cfg(any(test, feature = "native-streams"))]
            let registry = supplied.unwrap_or_else(|| {
                Registry::for_mode(
                    state.to_owned(),
                    mode,
                    installation,
                    mesh_state,
                    #[cfg(feature = "remote")]
                    network_changes,
                )
            });
            #[cfg(not(any(test, feature = "native-streams")))]
            let registry = Registry::for_mode(
                state.to_owned(),
                mode,
                installation,
                mesh_state,
                #[cfg(feature = "remote")]
                network_changes,
            );
            // Listener tasks and synchronous workers retain the same ownership even
            // when cancellation has been requested but their work has not stopped.
            #[cfg(all(feature = "remote", target_os = "linux"))]
            let registry = Registry {
                lifetime,
                ..registry
            };
            #[cfg(feature = "remote")]
            if matches!(mode, crate::plugins::ExecutionMode::Remote) {
                // Restore the node's saved Mesh view (and on macOS its local utun
                // and root-only identity) as the service starts, so startup stays
                // independent of the coordinator and of which server link is used:
                // an HTTPS-only start never reaches the dial that otherwise asks, and
                // the direct listener would stay closed after a restart (D416).
                registry
                    .initialize_paths()
                    .await
                    .map_err(|_| io::Error::other("local Mesh registry initialization failed"))?;
            }
            let local = Local::bind(state, registry.clone()).await?;
            Ok(Self {
                registry,
                _local: local,
            })
        })
    }
    /// Start a remote service using a registry supplied by a test or native stream.
    /// # Errors
    /// Returns an error if the service state or its control socket cannot be opened.
    // Its callers are the remote client (remote builds, under test or native streams) and a
    // remote-only test, so a build without remote has none.
    #[cfg(any(all(test, feature = "remote"), feature = "native-streams"))]
    pub(crate) async fn with_registry(state: &Path, registry: Registry) -> io::Result<Self> {
        Self::start_inner(
            state,
            crate::plugins::ExecutionMode::Remote,
            None,
            None,
            #[cfg(all(feature = "remote", target_os = "linux"))]
            None,
            #[cfg(all(feature = "remote", feature = "mesh", target_os = "linux"))]
            None,
            #[cfg(feature = "remote")]
            None,
            Some(registry),
        )
        .await
    }
}

/// The dispatcher queues a byte-bound action, never waits for kernel work or the CLI.
#[cfg(any(test, not(feature = "native-streams")))]
pub(crate) struct Request {
    pub call_id: u32,
    pub action: String,
    pub input: Vec<u8>,
    pub context: infraternal_plugin_api::admission::NodeContext,
}
/// Aborting the owner stops accepting work; an already-entered bounded kernel transaction may finish.
#[cfg(any(test, not(feature = "native-streams")))]
pub(crate) struct Worker {
    pub sender: mpsc::Sender<Request>,
    task: JoinHandle<()>,
}
#[cfg(any(test, not(feature = "native-streams")))]
impl Worker {
    pub(crate) fn start(
        registry: Registry,
        replies: mpsc::Sender<(
            u32,
            Result<infraternal_plugin_api::ActionReply, PluginError>,
        )>,
    ) -> Self {
        // Each queue entry is at most MAX_ACTION_BYTES; eight entries cost at most 64 KiB.
        let (sender, mut incoming) = mpsc::channel::<Request>(8);
        let task = tokio::spawn(async move {
            while let Some(request) = incoming.recv().await {
                let result = registry
                    .execute(false, request.action, request.input, Some(request.context))
                    .await;
                if replies.send((request.call_id, result)).await.is_err() {
                    break;
                }
            }
        });
        Self { sender, task }
    }
}
#[cfg(any(test, not(feature = "native-streams")))]
impl Drop for Worker {
    fn drop(&mut self) {
        self.task.abort();
    }
}
/// A server link's hold on the `infraternal windows` request queue (D493).
#[cfg(target_os = "linux")]
pub(crate) type WindowLink = crate::automation::windows::Link;
/// Window requests exist only where session automation does (Linux, #328).
#[cfg(not(target_os = "linux"))]
pub(crate) struct WindowLink;

/// One window request ready to go up the server link.
#[cfg(target_os = "linux")]
pub(crate) type WindowUp = crate::automation::windows::Up;
/// Window requests exist only where session automation does (Linux, #328).
#[cfg(not(target_os = "linux"))]
pub(crate) type WindowUp = std::convert::Infallible;

/// Take the window request queue for a new server link, when this host has one.
#[cfg(target_os = "linux")]
pub(crate) fn window_link(registry: Option<&Registry>) -> Option<WindowLink> {
    registry.and_then(Registry::window_requests)
}
/// Window requests exist only where session automation does (Linux, #328).
#[cfg(not(target_os = "linux"))]
pub(crate) fn window_link(_: Option<&Registry>) -> Option<WindowLink> {
    None
}

/// The next window request to send up; never resolves without a queue.
pub(crate) async fn next_window_request(link: &mut Option<WindowLink>) -> Option<WindowUp> {
    #[cfg(target_os = "linux")]
    if let Some(link) = link.as_mut() {
        return link.next().await;
    }
    let _ = link;
    std::future::pending().await
}

/// One listener belongs to this daemon connection, never to an individual feature.
pub(crate) struct Local {
    task: JoinHandle<()>,
    path: PathBuf,
    identity: (u64, u64),
}
impl Local {
    /// Binds the same-account control socket and starts accepting requests; long requests (waits,
    /// watches, windows) run on their own task, at most `LASTING` at once.
    pub(crate) async fn bind(path: &Path, registry: Registry) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let uid = nix::unistd::Uid::effective().as_raw();
        let path = path.join("plugins.sock");
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_socket() || meta.uid() != uid {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            match UnixStream::connect(&path).await {
                Ok(_) => return Err(io::ErrorKind::AddrInUse.into()),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) => {}
                Err(error) => return Err(error),
            }
            std::fs::remove_file(&path)?;
        }
        let listener = UnixListener::bind(&path)?;
        let identity = {
            let meta = std::fs::symlink_metadata(&path)?;
            (meta.dev(), meta.ino())
        };
        let state = path.parent().ok_or(io::ErrorKind::InvalidInput)?.to_owned();
        let task = tokio::spawn(async move {
            // Waits and watches can last minutes; they run beside the loop,
            // at most `LASTING` at once, so they never hold up other requests. Only the Linux
            // loop runs them beside itself, so only Linux holds the semaphore.
            #[cfg(target_os = "linux")]
            let lasting = std::sync::Arc::new(tokio::sync::Semaphore::new(LASTING));
            // Sequential connections bound resources and preserve operator action order.
            while let Ok((mut socket, _)) = listener.accept().await {
                if socket.peer_cred().is_ok_and(|peer| peer.uid() == uid) {
                    // Request framing and reply writes have deadlines in serve.
                    // An accepted transaction owns its completion: kernel RCU
                    // cleanup at scale may outlive a transport framing deadline.
                    #[cfg(target_os = "linux")]
                    if let Ok(Some(request)) = serve(&mut socket, &registry, &state).await {
                        if let Ok(permit) = std::sync::Arc::clone(&lasting).try_acquire_owned() {
                            let state = state.clone();
                            let registry = registry.clone();
                            tokio::spawn(async move {
                                let _ = request.run(socket, &state, &registry).await;
                                drop(permit);
                            });
                        } else {
                            let busy = crate::automation::Reply::busy();
                            let _ = write_reply(&mut socket, request.call_id, &busy).await;
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = serve(&mut socket, &registry, &state).await;
                }
            }
        });
        Ok(Self {
            task,
            path,
            identity,
        })
    }
}
impl Drop for Local {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        self.task.abort();
        // The pathname may have been replaced while this listener was alive.
        // Retire only its own filesystem inode, never an unrelated replacement.
        if std::fs::symlink_metadata(&self.path).is_ok_and(|meta| {
            meta.file_type().is_socket() && (meta.dev(), meta.ino()) == self.identity
        }) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
// Reuse the frozen mux/action codec rather than introducing a local framing
// parser. Action payload + bounded id + two wire prefixes fit this resource bound.
/// Most bytes one local request may take: the largest action payload plus
/// its bounded action id and the mux and frame prefixes.
pub(crate) const LOCAL_WIRE_BYTES: usize = MAX_ACTION_BYTES + 256;
/// Reads exactly one stream-0 mux frame from a local caller, refusing
/// trailing bytes, other streams and anything past [`LOCAL_WIRE_BYTES`].
///
/// Generic over the reader so the control-socket fuzz hook can feed it
/// input-chosen read sizes; production passes the accepted `UnixStream`.
pub(crate) async fn read_one<R: tokio::io::AsyncRead + Unpin>(
    socket: &mut R,
) -> io::Result<Vec<u8>> {
    let mut wire = Vec::new();
    let mut buffer = [0; 1024];
    loop {
        match decode_muxed_frame(&wire) {
            Ok(decoded) if decoded.stream_id == 0 && decoded.wire_len == wire.len() => {
                return Ok(wire);
            }
            Err(DecodeError::Incomplete) => {}
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
        let read = socket.read(&mut buffer).await?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if wire.len() + read > LOCAL_WIRE_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        wire.extend_from_slice(&buffer[..read]);
    }
}
/// Most session waits, watches and window requests one infraternal agent runs
/// at once. Each holds one socket and at most one session link, so this bounds
/// their memory; a caller past it is told to finish one first.
#[cfg(target_os = "linux")]
const LASTING: usize = 32;

/// A local request that may take minutes (`sessions wait`, `sessions watch`) or
/// waits on the server (`windows …`), taken off the sequential accept loop and
/// run on its own task. `verb` is the session verb, or the whole `windows.*` id.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct Lasting {
    call_id: u32,
    verb: String,
    input: Vec<u8>,
    uid: u32,
    pid: u32,
}

#[cfg(target_os = "linux")]
impl Lasting {
    /// Run the request to its end and write its replies on `socket`.
    async fn run(
        self,
        mut socket: UnixStream,
        state: &Path,
        registry: &Registry,
    ) -> io::Result<()> {
        if let Some(verb) = self.verb.strip_prefix("windows.") {
            let reply = crate::automation::windows::execute(
                state,
                self.uid,
                self.pid,
                verb,
                &self.input,
                &registry.windows,
            )
            .await;
            return write_reply(&mut socket, self.call_id, &reply).await;
        }
        if self.verb != "watch" {
            let reply =
                crate::automation::execute(state, self.uid, self.pid, &self.verb, &self.input)
                    .await;
            return write_reply(&mut socket, self.call_id, &reply).await;
        }
        let (chunks, mut replies) = tokio::sync::mpsc::channel(4);
        let watching = crate::automation::watch(state, self.uid, self.pid, &self.input, chunks);
        tokio::pin!(watching);
        let mut done = false;
        let mut probe = [0_u8; 1];
        loop {
            tokio::select! {
                () = &mut watching, if !done => done = true,
                reply = replies.recv() => {
                    let Some(reply) = reply else { return Ok(()) };
                    write_reply(&mut socket, self.call_id, &reply).await?;
                }
                // The CLI sends nothing more; a read here means it went away.
                _ = socket.read(&mut probe) => return Ok(()),
            }
        }
    }
}

/// Write one bounded `Result` frame carrying a session reply.
#[cfg(target_os = "linux")]
async fn write_reply(
    socket: &mut UnixStream,
    call_id: u32,
    reply: &crate::automation::Reply,
) -> io::Result<()> {
    let reply = serde_json::to_vec(reply)?;
    let mut wire = Vec::new();
    encode_muxed_frame_into(
        0,
        &Frame::Result {
            call_id,
            ok: true,
            json: &reply,
        },
        &mut wire,
    )
    .map_err(|_| io::ErrorKind::InvalidData)?;
    tokio::time::timeout(std::time::Duration::from_secs(5), socket.write_all(&wire))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
}

/// Serve one local request. A request that may take minutes is handed back as
/// [`Lasting`] for the caller to run beside the accept loop.
#[cfg(target_os = "linux")]
async fn serve(
    socket: &mut UnixStream,
    registry: &Registry,
    state: &Path,
) -> io::Result<Option<Lasting>> {
    serve_inner(socket, registry, state).await
}

/// Serve one local request; other platforms have no long-running requests.
#[cfg(not(target_os = "linux"))]
async fn serve(socket: &mut UnixStream, registry: &Registry, state: &Path) -> io::Result<()> {
    serve_inner(socket, registry, state).await.map(|_| ())
}

/// Reads one framed request and answers it, or hands back a long request for its own task.
async fn serve_inner(
    socket: &mut UnixStream,
    registry: &Registry,
    state: &Path,
) -> io::Result<Option<Lasting>> {
    // A wholly idle listener has no timer. Once accepted, bound a stalled local request.
    let wire = tokio::time::timeout(std::time::Duration::from_secs(5), read_one(socket))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    let decoded = decode_muxed_frame(&wire).map_err(|_| io::ErrorKind::InvalidData)?;
    let Frame::Call {
        call_id,
        action_id,
        input_json,
    } = decoded.frame
    else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    if action_id.is_empty() || action_id.len() > 128 || input_json.len() > MAX_ACTION_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // A window request waits for the server and the person's device.
    #[cfg(target_os = "linux")]
    if action_id.starts_with("windows.") {
        let peer = socket.peer_cred()?;
        let pid = peer
            .pid()
            .and_then(|pid| u32::try_from(pid).ok())
            .ok_or(io::ErrorKind::PermissionDenied)?;
        return Ok(Some(Lasting {
            call_id,
            verb: action_id.to_owned(),
            input: input_json.to_vec(),
            uid: peer.uid(),
            pid,
        }));
    }
    #[cfg(target_os = "linux")]
    if let Some(verb) = action_id.strip_prefix("sessions.") {
        let peer = socket.peer_cred()?;
        let pid = peer
            .pid()
            .and_then(|pid| u32::try_from(pid).ok())
            .ok_or(io::ErrorKind::PermissionDenied)?;
        if matches!(verb, "wait" | "watch") {
            return Ok(Some(Lasting {
                call_id,
                verb: verb.to_owned(),
                input: input_json.to_vec(),
                uid: peer.uid(),
                pid,
            }));
        }
        let reply = crate::automation::execute(state, peer.uid(), pid, verb, input_json).await;
        return write_reply(socket, call_id, &reply).await.map(|()| None);
    }
    // `up --rejoin` on this host tells the agent it entered or left the re-joining state
    // (#801 L1), on Linux and on a Mac in system mode (#876). Only this socket, which admits
    // callers of the agent's own user, reaches it.
    #[cfg(all(feature = "remote", any(target_os = "linux", target_os = "macos")))]
    if let Some(step) = action_id.strip_prefix("roster.rejoin.") {
        let (ok, reply) = match crate::host_roster::local_rejoin(step, input_json) {
            Ok(reply) => (true, reply),
            Err(_) => (false, b"{\"error\":\"Re-join step refused.\"}".to_vec()),
        };
        let mut reply_wire = Vec::new();
        encode_muxed_frame_into(
            0,
            &Frame::Result {
                call_id,
                ok,
                json: &reply,
            },
            &mut reply_wire,
        )
        .map_err(|_| io::ErrorKind::InvalidData)?;
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            socket.write_all(&reply_wire),
        )
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
        return Ok(None);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = state;
    let (ok, reply) = match registry
        .call_public(action_id.to_owned(), input_json.to_vec())
        .await
    {
        Ok(reply) => (true, reply),
        Err(_) => (false, b"{\"error\":\"Plugin action refused.\"}".to_vec()),
    };
    let mut reply_wire = Vec::new();
    encode_muxed_frame_into(
        0,
        &Frame::Result {
            call_id,
            ok,
            json: &reply,
        },
        &mut reply_wire,
    )
    .map_err(|_| io::ErrorKind::InvalidData)?;
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        socket.write_all(&reply_wire),
    )
    .await
    .map_err(|_| io::ErrorKind::TimedOut)??;
    Ok(None)
}

/// Call the running infraternal agent's local public control surface.
/// # Errors
/// Refuses invalid/private-directory ownership, a different peer uid, oversized
/// framing, unavailable daemon or a rejected plugin action. No credentials are read.
pub async fn call(state: &Path, action: &str, input: &[u8]) -> io::Result<Vec<u8>> {
    let mut socket = send_request(state, action, input).await?;
    // Waiting for an accepted transaction is event-driven and owns no timer.
    // Once a reply begins, retain the whole-frame deadline against partial input.
    socket.readable().await?;
    let reply = tokio::time::timeout(std::time::Duration::from_secs(5), read_one(&mut socket))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    result_json(&reply)
}

/// Call a local action that answers with a series of replies (`sessions watch`),
/// handing each reply's JSON to `each` until it returns false or the infraternal
/// agent ends the series by closing the socket. Waits between replies have no
/// clock: a quiet session sends nothing for as long as it is quiet.
/// # Errors
/// The same refusals as [`call`], and malformed or oversized replies.
pub async fn stream(
    state: &Path,
    action: &str,
    input: &[u8],
    mut each: impl FnMut(Vec<u8>) -> bool,
) -> io::Result<()> {
    let mut socket = send_request(state, action, input).await?;
    let mut wire = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        loop {
            match decode_muxed_frame(&wire) {
                Ok(decoded) if decoded.stream_id == 0 => {
                    let length = decoded.wire_len;
                    let json = result_json(&wire[..length])?;
                    wire.drain(..length);
                    if !each(json) {
                        return Ok(());
                    }
                }
                Err(DecodeError::Incomplete) => break,
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
        let read = socket.read(&mut buffer).await?;
        if read == 0 {
            return if wire.is_empty() {
                Ok(())
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        if wire.len() + read > LOCAL_WIRE_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        wire.extend_from_slice(&buffer[..read]);
    }
}

/// The JSON of one successful `Result` frame for call 1, or the refusal it carries.
fn result_json(reply: &[u8]) -> io::Result<Vec<u8>> {
    let decoded = decode_muxed_frame(reply).map_err(|_| io::ErrorKind::InvalidData)?;
    match decoded.frame {
        Frame::Result {
            call_id: 1,
            ok: true,
            json,
        } if json.len() <= MAX_ACTION_BYTES => Ok(json.to_vec()),
        Frame::Result {
            call_id: 1,
            ok: false,
            ..
        } => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            ActionRefused,
        )),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// Connect to this account's infraternal agent and send one request frame.
async fn send_request(state: &Path, action: &str, input: &[u8]) -> io::Result<UnixStream> {
    use std::os::unix::fs::MetadataExt;
    if action.is_empty() || action.len() > 128 || input.len() > MAX_ACTION_BYTES {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let uid = nix::unistd::Uid::effective().as_raw();
    let meta = std::fs::symlink_metadata(state)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut socket = UnixStream::connect(state.join("plugins.sock")).await?;
        if socket.peer_cred()?.uid() != uid {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut wire = Vec::new();
        encode_muxed_frame_into(
            0,
            &Frame::Call {
                call_id: 1,
                action_id: action,
                input_json: input,
            },
            &mut wire,
        )
        .map_err(|_| io::ErrorKind::InvalidData)?;
        socket.write_all(&wire).await?;
        Ok::<_, io::Error>(socket)
    })
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
}

/// Tags the error [`call`] and [`stream`] return when the infraternal agent answered but a
/// component refused the action (#795).
///
/// The kind stays `PermissionDenied`, so callers that only look at the kind behave as before.
/// A caller that downcasts can tell "the agent refused this action" apart from "this account
/// may not use this agent", which share that kind and used to be reported the same way.
#[derive(Debug)]
pub struct ActionRefused;

impl std::fmt::Display for ActionRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the infraternal agent refused the action")
    }
}

impl std::error::Error for ActionRefused {}

const MAX_PENDING: usize = 32;
/// How long a terminal open waits for room in the plugin worker's queue before it is refused (#562).
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
const ADMIT_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
#[cfg(any(test, feature = "native-streams"))]
pub(crate) struct Control {
    registry: Registry,
    jobs: tokio::task::JoinSet<(
        u32,
        Result<infraternal_plugin_api::ActionReply, PluginError>,
    )>,
}
#[cfg(any(test, feature = "native-streams"))]
impl Control {
    pub(crate) fn new(registry: Registry) -> Self {
        Self {
            registry,
            jobs: tokio::task::JoinSet::new(),
        }
    }
    #[cfg(not(any(test, feature = "native-streams")))]
    #[allow(clippy::unused_self)]
    pub(crate) fn capabilities(&self, _: u64) {}
    #[cfg(any(test, feature = "native-streams"))]
    pub(crate) fn capabilities(&self, caps: u64) {
        self.registry.capabilities(caps);
    }
    pub(crate) fn pending(&self) -> bool {
        !self.jobs.is_empty()
    }
    pub(crate) fn start(
        &mut self,
        id: u32,
        action: &str,
        input: &[u8],
        context: infraternal_plugin_api::admission::NodeContext,
    ) -> Result<Option<infraternal_plugin_api::ActionReply>, PluginError> {
        // Validate borrowed framing before copying into the bounded task queue.
        if action.len() > 128 || input.len() > MAX_ACTION_BYTES {
            return Err(PluginError::MessageTooLarge);
        }
        if self.jobs.len() >= MAX_PENDING {
            return Err(PluginError::Rejected);
        }
        let registry = self.registry.clone();
        let action = action.to_owned();
        let input = input.to_owned();
        // Kernel work stays with the process worker; owned native I/O runs off dispatch.
        self.jobs.spawn(async move {
            (
                id,
                registry.execute(false, action, input, Some(context)).await,
            )
        });
        Ok(None)
    }
    pub(crate) async fn completed(
        &mut self,
    ) -> io::Result<(
        u32,
        Result<infraternal_plugin_api::ActionReply, PluginError>,
    )> {
        self.jobs
            .join_next()
            .await
            .ok_or_else(|| io::Error::other("Plugin control work is unavailable."))?
            .map_err(io::Error::other)
    }
}

#[cfg(not(any(test, feature = "native-streams")))]
pub(crate) type Control = TerminalControl;

/// Terminal-only dispatch retains the original bounded sleeping worker and reply channel.
#[cfg(any(test, not(feature = "native-streams")))]
pub(crate) struct TerminalControl {
    worker: Worker,
    replies: mpsc::Receiver<(
        u32,
        Result<infraternal_plugin_api::ActionReply, PluginError>,
    )>,
    pending: usize,
}
#[cfg(any(test, not(feature = "native-streams")))]
impl TerminalControl {
    pub(crate) fn new(registry: Registry) -> Self {
        let (send, replies) = mpsc::channel(8);
        Self {
            worker: Worker::start(registry, send),
            replies,
            pending: 0,
        }
    }
    // No native provider exists in this build, so capability changes carry no work.
    #[allow(clippy::unused_self)]
    pub(crate) fn capabilities(&self, _: u64) {}
    pub(crate) fn pending(&self) -> bool {
        self.pending != 0
    }
    pub(crate) fn start(
        &mut self,
        call_id: u32,
        action: &str,
        input: &[u8],
        context: infraternal_plugin_api::admission::NodeContext,
    ) -> Result<Option<infraternal_plugin_api::ActionReply>, PluginError> {
        if action.len() > 128 || input.len() > MAX_ACTION_BYTES {
            return Err(PluginError::MessageTooLarge);
        }
        if self.pending >= MAX_PENDING {
            return Err(PluginError::Rejected);
        }
        self.worker
            .sender
            .try_send(Request {
                call_id,
                action: action.to_owned(),
                input: input.to_owned(),
                context,
            })
            .map_err(|_| PluginError::Rejected)?;
        self.pending += 1;
        Ok(None)
    }
    pub(crate) async fn completed(
        &mut self,
    ) -> io::Result<(
        u32,
        Result<infraternal_plugin_api::ActionReply, PluginError>,
    )> {
        let reply = self
            .replies
            .recv()
            .await
            .ok_or_else(|| io::Error::other("Plugin control work is unavailable."))?;
        self.pending -= 1;
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    //! Exercises worker isolation, public call bounds and reply-owned effects.
    use super::*;

    /// Runtime-lock acquisition, including its blocking kernel socket dump,
    /// runs off the event loop: while one acquisition is held, a
    /// current-thread runtime (as the remote daemon uses) keeps running other
    /// tasks (#355, J260). Acquiring on the loop itself would block the only
    /// thread for the whole hold, and no tick could happen while it is held.
    #[cfg(all(feature = "remote", target_os = "linux"))]
    #[test]
    fn held_runtime_lock_acquisition_leaves_the_event_loop_responsive() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let fixture = crate::socket_test_dir("state/plugins.sock");
        let state = fixture.path().join("state");
        let (release, held) = std::sync::mpsc::channel();
        let active = Arc::new(AtomicBool::new(false));
        *infraternal_plugin_remote::runtime_lock::ACQUIRE_HOLD
            .lock()
            .unwrap() = Some(infraternal_plugin_remote::runtime_lock::AcquireHold {
            state: state.clone(),
            release: held,
            active: active.clone(),
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ticks_while_held = runtime.block_on(async {
            let starting = tokio::spawn({
                let state = state.clone();
                async move {
                    // Startup fails later on this bare state; only the wait matters.
                    let _ = Service::start_inner(
                        &state,
                        crate::plugins::ExecutionMode::Remote,
                        None,
                        None,
                        None,
                        #[cfg(feature = "mesh")]
                        None,
                        None,
                        None,
                    )
                    .await;
                }
            });
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            while !active.load(Ordering::SeqCst) {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the held acquisition never ran while this loop could observe it"
                );
                tokio::task::yield_now().await;
            }
            let mut ticks = 0;
            while ticks < 5 && active.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
                ticks += 1;
            }
            release.send(()).unwrap();
            starting.await.unwrap();
            ticks
        });
        assert_eq!(
            ticks_while_held, 5,
            "the event loop stalled during acquisition"
        );
    }
    use infraternal_plugin_api::{ActionDef, AgentPlugin, Effect, PluginDescriptor, SchemaRef};
    const READ: &[ActionDef] = &[ActionDef {
        id: "fixture.read",
        summary: "Read fixture state",
        input: SchemaRef("Empty"),
        output: SchemaRef("Empty"),
        effect: Effect::Read,
        instructions: &["Read fixture state."],
        permission: infraternal_plugin_api::Permission::One("fixture.read"),
        target: infraternal_plugin_api::Target::Node,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
    }];
    const CONTROL: &[ActionDef] = &[ActionDef {
        id: "fixture.control",
        ..READ[0]
    }];
    const DESCRIPTOR: PluginDescriptor = PluginDescriptor {
        id: "fixture",
        api: infraternal_plugin_api::API_VERSION,
        actions: READ,
        topics: &[],
        settings: None,
        events: &[],
        streams: &[],
        defaults: &[],
        dependencies: &[],
        can_enable_components: &[],
        roles: &[],
        max_frame_len: MAX_ACTION_BYTES,
        unavailable: b"{}",
        unavailable_event: b"{}",
    };
    #[tokio::test]
    async fn control_rejects_oversized_calls_before_starting_jobs() {
        let (registry, _, _) = registry();
        let mut control = Control::new(registry);
        let context = infraternal_plugin_api::admission::NodeContext::default();
        for (action, input) in [
            ("x".repeat(129), b"{}".to_vec()),
            ("fixture.read".to_owned(), vec![b' '; MAX_ACTION_BYTES + 1]),
        ] {
            assert!(matches!(
                control.start(1, &action, &input, context),
                Err(PluginError::MessageTooLarge)
            ));
            assert!(
                !control.pending(),
                "invalid framing must not retain task-owned input"
            );
        }
    }
    #[tokio::test]
    async fn terminal_control_bounds_work_and_drains_fifo_without_native_tasks() {
        let (registry, started, release) = registry();
        let mut control = TerminalControl::new(registry);
        control.capabilities(0);
        let context = infraternal_plugin_api::admission::NodeContext::default();
        assert!(
            control
                .start(1, "fixture.control", br#"{"hold":true}"#, context)
                .unwrap()
                .is_none()
        );
        tokio::time::timeout(std::time::Duration::from_secs(3), started.notified())
            .await
            .unwrap();
        for id in 2..=9 {
            assert!(
                control
                    .start(id, "fixture.control", b"{}", context)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(matches!(
            control.start(10, "fixture.control", b"{}", context),
            Err(PluginError::Rejected)
        ));
        assert!(matches!(
            control.start(11, &"x".repeat(129), b"{}", context),
            Err(PluginError::MessageTooLarge)
        ));
        release.send(()).unwrap();
        for id in 1..=9 {
            assert!(control.pending());
            let (received, reply) =
                tokio::time::timeout(std::time::Duration::from_secs(3), control.completed())
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(received, id);
            assert!(reply.is_ok());
        }
        assert!(!control.pending());
    }
    struct Echo {
        started: std::sync::Arc<tokio::sync::Notify>,
        release: std::sync::mpsc::Receiver<()>,
    }
    impl AgentPlugin for Echo {
        fn descriptor(&self) -> &'static PluginDescriptor {
            &DESCRIPTOR
        }
        fn control_actions(&self) -> &'static [ActionDef] {
            CONTROL
        }
        fn call(&mut self, _: &str, input: &[u8]) -> Result<Vec<u8>, PluginError> {
            if input == b"{\"hold\":true}" {
                self.started.notify_one();
                self.release
                    .recv_timeout(std::time::Duration::from_secs(30))
                    .map_err(|_| PluginError::Rejected)?;
            }
            Ok(input.to_vec())
        }
    }
    fn registry() -> (
        Registry,
        std::sync::Arc<tokio::sync::Notify>,
        std::sync::mpsc::Sender<()>,
    ) {
        let started = std::sync::Arc::new(tokio::sync::Notify::new());
        let (release, receive) = std::sync::mpsc::channel();
        let mut registry = PluginRegistry::default();
        registry
            .register(Box::new(Echo {
                started: started.clone(),
                release: receive,
            }))
            .unwrap();
        (Registry::new(registry), started, release)
    }
    /// Runs the serial worker against a fixture that can answer one public read concurrently.
    #[tokio::test]
    async fn applied_read_bypasses_a_held_plugin_job() {
        /// Describes the public read and a separate configure-style blocking call.
        struct AppliedReader {
            /// Holds the writer on the actual registry worker.
            echo: Echo,
            /// Publishes a fixture view at the same point for both callers.
            snapshot: std::sync::Arc<std::sync::atomic::AtomicBool>,
            /// Lets the fixture wake callers that already entered the queue.
            publish: std::sync::Arc<std::sync::OnceLock<infraternal_plugin_api::ReadReady>>,
        }

        impl AgentPlugin for AppliedReader {
            fn descriptor(&self) -> &'static PluginDescriptor {
                &DESCRIPTOR
            }

            fn control_actions(&self) -> &'static [ActionDef] {
                CONTROL
            }

            fn call(&mut self, action: &str, input: &[u8]) -> Result<Vec<u8>, PluginError> {
                self.echo.call(action, input)
            }

            fn concurrent_read(
                &self,
                action: &str,
                ready: infraternal_plugin_api::ReadReady,
            ) -> Option<infraternal_plugin_api::ConcurrentRead> {
                if action != "fixture.read" {
                    return None;
                }
                let _ = self.publish.set(ready);
                let snapshot = self.snapshot.clone();
                Some(std::sync::Arc::new(move |_: &[u8]| {
                    snapshot
                        .load(std::sync::atomic::Ordering::Acquire)
                        .then(|| Ok(br#"{"version":1}"#.to_vec()))
                }))
            }
        }

        let started = std::sync::Arc::new(tokio::sync::Notify::new());
        let (release, receive) = std::sync::mpsc::channel();
        let snapshot = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let publish = std::sync::Arc::new(std::sync::OnceLock::new());
        let mut plugins = PluginRegistry::default();
        plugins
            .register(Box::new(AppliedReader {
                echo: Echo {
                    started: started.clone(),
                    release: receive,
                },
                snapshot: snapshot.clone(),
                publish: publish.clone(),
            }))
            .unwrap();
        let registry = Registry::new(plugins);
        let apply = tokio::spawn({
            let registry = registry.clone();
            async move {
                registry
                    .call("fixture.control".into(), br#"{"hold":true}"#.to_vec())
                    .await
            }
        });
        started.notified().await;
        let queued_capacity = registry.sender.capacity() - 2;
        let reads = tokio::spawn({
            let registry = registry.clone();
            async move {
                tokio::join!(
                    registry.call_public("fixture.read".into(), b"{}".to_vec()),
                    registry.call("fixture.read".into(), b"{}".to_vec()),
                )
            }
        });
        let deadline = std::time::Duration::from_millis(500);
        tokio::time::timeout(deadline, async {
            while registry.sender.capacity() != queued_capacity {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!reads.is_finished());
        let requested = std::time::Instant::now();
        snapshot.store(true, std::sync::atomic::Ordering::Release);
        publish.get().unwrap()();
        let (public, control) = tokio::time::timeout(deadline, reads)
            .await
            .unwrap()
            .unwrap();
        eprintln!(
            "overlapping serial worker read pair_us={}",
            requested.elapsed().as_micros()
        );
        assert_eq!(public.unwrap(), br#"{"version":1}"#);
        assert_eq!(control.unwrap(), br#"{"version":1}"#);
        assert!(!apply.is_finished());
        release.send(()).unwrap();
        apply.await.unwrap().unwrap();
    }

    struct Deferred {
        completed: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        context: infraternal_plugin_api::admission::NodeContext,
    }
    impl AgentPlugin for Deferred {
        fn descriptor(&self) -> &'static PluginDescriptor {
            &DESCRIPTOR
        }
        fn call(&mut self, _: &str, _: &[u8]) -> Result<Vec<u8>, PluginError> {
            Err(PluginError::Rejected)
        }
        fn update_context(&mut self, context: infraternal_plugin_api::admission::NodeContext) {
            self.context = context;
        }
        fn call_with_reply(
            &mut self,
            _: &str,
            _: &[u8],
        ) -> Result<infraternal_plugin_api::ActionReply, PluginError> {
            let completed = self.completed.clone();
            Ok(infraternal_plugin_api::ActionReply {
                json: format!("{{\"sessions\":{}}}", self.context.session_count).into_bytes(),
                after_write: Some(Box::new(move || {
                    completed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                })),
            })
        }
    }
    #[tokio::test]
    async fn worker_preserves_trusted_context_and_writer_owned_effect() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let completed = Arc::new(AtomicUsize::new(0));
        let mut plugins = PluginRegistry::default();
        plugins
            .register(Box::new(Deferred {
                completed: completed.clone(),
                context: infraternal_plugin_api::admission::NodeContext::default(),
            }))
            .unwrap();
        let registry = Registry::new(plugins);
        let (replies, mut receive) = mpsc::channel(1);
        let worker = Worker::start(registry, replies);
        for attempt in 0..2 {
            worker
                .sender
                .send(Request {
                    call_id: attempt,
                    action: "fixture.read".into(),
                    input: b"{}".to_vec(),
                    context: infraternal_plugin_api::admission::NodeContext {
                        session_count: 200,
                        background_session_count: 199,
                    },
                })
                .await
                .unwrap();
            let (_, result) = receive.recv().await.unwrap();
            let mut reply = result.unwrap();
            assert_eq!(reply.json, b"{\"sessions\":200}");
            assert_eq!(completed.load(Ordering::SeqCst), 0);
            if attempt == 1 {
                reply.after_write.take().unwrap()();
            }
            // Dropping the first unwritten response cancels its effect.
        }
        assert_eq!(completed.load(Ordering::SeqCst), 1);
    }
    struct Admission(bool);
    impl AgentPlugin for Admission {
        fn descriptor(&self) -> &'static PluginDescriptor {
            &DESCRIPTOR
        }
        fn call(&mut self, _: &str, _: &[u8]) -> Result<Vec<u8>, PluginError> {
            self.0 = true;
            Ok(b"{}".to_vec())
        }
        fn admit(
            &self,
            _: &str,
            context: infraternal_plugin_api::admission::NodeContext,
        ) -> Result<(), infraternal_plugin_api::admission::OpenRefusal> {
            if self.0 {
                Err(
                    infraternal_plugin_api::admission::OpenRefusal::HostMemoryLow {
                        available_mib: 0,
                        session_count: context.session_count,
                    },
                )
            } else {
                Ok(())
            }
        }
    }
    #[tokio::test]
    async fn admission_observes_the_same_plugin_settings_as_actions() {
        use infraternal_plugin_api::admission::{NodeContext, OpenRefusal};
        let mut plugins = PluginRegistry::default();
        plugins.register(Box::new(Admission(false))).unwrap();
        let registry = Registry::new(plugins);
        let context = NodeContext {
            session_count: 200,
            background_session_count: 199,
        };
        assert_eq!(registry.admit("terminal.open", context).await, Ok(()));
        registry
            .call_public("fixture.read".into(), b"{}".to_vec())
            .await
            .unwrap();
        assert_eq!(
            registry.admit("terminal.open", context).await,
            Err(OpenRefusal::HostMemoryLow {
                available_mib: 0,
                session_count: 200
            })
        );
    }

    /// A burst of terminal opens wider than the worker's eight-job queue is
    /// admitted in turn, never refused as `resource_unavailable` (#562).
    #[tokio::test]
    async fn a_burst_of_admissions_waits_for_the_worker_instead_of_failing() {
        use infraternal_plugin_api::admission::NodeContext;
        let mut plugins = PluginRegistry::default();
        plugins.register(Box::new(Admission(false))).unwrap();
        let registry = std::sync::Arc::new(Registry::new(plugins));
        let burst: Vec<_> = (0..64)
            .map(|_| {
                let registry = registry.clone();
                tokio::spawn(async move {
                    registry
                        .admit("terminal.open", NodeContext::default())
                        .await
                })
            })
            .collect();
        for admission in burst {
            assert_eq!(admission.await.unwrap(), Ok(()));
        }
    }

    struct ProposedPath {
        destination: Option<std::net::IpAddr>,
        link: infraternal_plugin_api::server_path::ServerLink,
    }
    impl AgentPlugin for ProposedPath {
        fn descriptor(&self) -> &'static PluginDescriptor {
            &DESCRIPTOR
        }
        fn preferred_server(&self) -> Option<std::net::IpAddr> {
            self.destination
        }
        fn set_server_link(&mut self, link: &infraternal_plugin_api::server_path::ServerLink) {
            self.link = link.clone();
        }
        fn call(&mut self, _: &str, input: &[u8]) -> Result<Vec<u8>, PluginError> {
            if input == b"null" {
                self.destination = None;
            }
            serde_json::to_vec(&self.link).map_err(|_| PluginError::Rejected)
        }
    }
    /// Counts how often the registry asks its plugin for the path it prefers.
    #[cfg(all(feature = "remote", target_os = "linux"))]
    struct CountsAsks(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    #[cfg(all(feature = "remote", target_os = "linux"))]
    impl AgentPlugin for CountsAsks {
        fn descriptor(&self) -> &'static PluginDescriptor {
            &DESCRIPTOR
        }
        fn preferred_server(&self) -> Option<std::net::IpAddr> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // What a restored node does as it comes up: hand its applied view to
            // the listener's channel.
            crate::node_service::publish_mesh_view(Some(
                infraternal_plugin_api::mesh_view::MeshView {
                    node: 1,
                    addresses: vec!["10.254.0.2".parse().unwrap()],
                    interface: "mesh0".into(),
                    userspace_filter: false,
                    peers: std::collections::BTreeMap::new(),
                },
            ));
            None
        }
        fn call(&mut self, _: &str, _: &[u8]) -> Result<Vec<u8>, PluginError> {
            Err(PluginError::Rejected)
        }
    }
    /// A restart restores the node's retained view as the service starts, with no
    /// coordinator and no plugin action: the listener is told what the node
    /// restored before anything dials (D416, J1680).
    #[cfg(all(feature = "remote", target_os = "linux"))]
    #[tokio::test]
    async fn the_service_restores_the_retained_view_when_it_starts_without_any_action() {
        let asks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut plugins = PluginRegistry::default();
        plugins
            .register(Box::new(CountsAsks(asks.clone())))
            .unwrap();
        let directory = std::env::temp_dir().join(format!("j1527-restore-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::set_permissions(
            &directory,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let service = Service::with_registry(&directory, Registry::new(plugins))
            .await
            .unwrap();
        assert_eq!(asks.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            crate::node_service::mesh_views().borrow().is_some(),
            "the listener's view is published before any dial or action"
        );
        crate::node_service::publish_mesh_view(None);
        drop(service);
        let _ = std::fs::remove_dir_all(&directory);
    }
    /// Apply retained path intent and report the observed transport without starting extra work.
    #[tokio::test]
    async fn retained_path_and_observed_transport_cross_the_lazy_worker() {
        use infraternal_plugin_api::server_path::{ServerLink, ServerLinkKind, ServerLinkReason};
        let mut plugins = PluginRegistry::default();
        plugins
            .register(Box::new(ProposedPath {
                destination: Some("10.254.0.1".parse().unwrap()),
                link: ServerLink::default(),
            }))
            .unwrap();
        let registry = Registry::new(plugins);
        let mut paths = registry.server_paths();
        let observed = ServerLink {
            kind: ServerLinkKind::Fallback,
            endpoint: Some("127.0.0.1:7443".parse().unwrap()),
            source_port: None,
            https_notice: None,
            reason: ServerLinkReason::MeshRefused,
        };
        registry.set_server_link(observed.clone());
        assert!(
            registry.pending.lock().unwrap().is_some(),
            "transport observation cannot start kernel work"
        );
        registry.initialize_paths().await.unwrap();
        assert_eq!(
            *paths.borrow_and_update(),
            Some("10.254.0.1".parse().unwrap())
        );
        let output = registry
            .call("fixture.read".into(), b"{}".to_vec())
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<ServerLink>(&output).unwrap(),
            observed
        );
        assert!(
            !paths.has_changed().unwrap(),
            "an unchanged path cannot cause a replacement loop"
        );
        registry
            .call("fixture.read".into(), b"null".to_vec())
            .await
            .unwrap();
        paths.changed().await.unwrap();
        assert!(paths.borrow_and_update().is_none());
    }
    /// A web-port device's mesh destination is the proposed mesh address at the announced
    /// link port, published only while both are known, in either order (#1086).
    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn the_mesh_destination_needs_both_the_proposed_address_and_the_announced_port() {
        use infraternal_plugin_api::server_path::ServerLink;
        let mut plugins = PluginRegistry::default();
        plugins
            .register(Box::new(ProposedPath {
                destination: Some("10.254.0.1".parse().unwrap()),
                link: ServerLink::default(),
            }))
            .unwrap();
        let registry = Registry::new(plugins);
        let mut destination = registry.destination.0.watch.subscribe();
        assert!(registry.announce_link_port(br#"{"port":41641}"#));
        assert!(
            destination.borrow_and_update().is_none(),
            "a port alone is no destination"
        );
        registry.initialize_paths().await.unwrap();
        assert_eq!(
            *destination.borrow_and_update(),
            Some("10.254.0.1:41641".parse().unwrap())
        );
        assert!(registry.announce_link_port(br#"{"port":41642}"#));
        assert_eq!(
            *destination.borrow_and_update(),
            Some("10.254.0.1:41642".parse().unwrap()),
            "a new announcement replaces the port"
        );
        registry
            .call("fixture.read".into(), b"null".to_vec())
            .await
            .unwrap();
        assert!(
            destination.borrow_and_update().is_none(),
            "a withdrawn mesh address withdraws the destination"
        );

        // The other order's first half: a proposed address before any announcement is no
        // destination either, never the address at port 0.
        let mut plugins = PluginRegistry::default();
        plugins
            .register(Box::new(ProposedPath {
                destination: Some("10.254.0.1".parse().unwrap()),
                link: ServerLink::default(),
            }))
            .unwrap();
        let unannounced = Registry::new(plugins);
        let mut destination = unannounced.destination.0.watch.subscribe();
        unannounced.initialize_paths().await.unwrap();
        assert_eq!(
            *destination.borrow_and_update(),
            None,
            "an address alone is no destination"
        );
    }
    /// Only a well-formed announcement of a real port is kept (#1086).
    #[cfg(feature = "remote")]
    #[test]
    fn a_malformed_link_port_announcement_is_refused() {
        let registry = Registry::new(PluginRegistry::default());
        let refused: [&[u8]; 5] = [
            br#"{"port":0}"#,
            br#"{"port":65536}"#,
            br#"{"port":41641,"address":"10.0.0.1"}"#,
            br"{}",
            b"not json",
        ];
        for input in refused {
            assert!(!registry.announce_link_port(input));
        }
        let oversized = format!(
            r#"{{"port":41641{}}}"#,
            " ".repeat(infraternal_plugin_api::channel::MAX_CONTROL_JSON)
        );
        assert!(!registry.announce_link_port(oversized.as_bytes()));
        assert_eq!(registry.destination.0.known.lock().unwrap().1, None);
        assert!(registry.announce_link_port(br#"{"port":41641}"#));
        assert_eq!(registry.destination.0.known.lock().unwrap().1, Some(41641));
    }
    /// Compile-out builds admit terminals without creating a worker for an empty catalog.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn empty_catalog_preserves_control_contract_without_an_os_worker() {
        // This case belongs to the no-default-features build; populated catalogs
        // retain the generic policy worker and its independent fixture coverage.
        if !crate::plugins::descriptors().is_empty() {
            return;
        }
        let worker_threads = || {
            std::fs::read_dir("/proc/self/task")
                .unwrap()
                .filter_map(|entry| {
                    let entry = entry.unwrap();
                    match std::fs::read_to_string(entry.path().join("comm")) {
                        Ok(name) if name.trim() == "node-plugins" => Some(entry.file_name()),
                        Ok(_) => None,
                        // A previously dropped fixture worker may finish while
                        // enumerating. Its disappearance cannot create a new id.
                        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                        Err(error) => panic!("could not observe plugin worker ownership: {error}"),
                    }
                })
                .collect::<std::collections::BTreeSet<_>>()
        };
        let before = worker_threads();
        let registry = Registry::for_mode(
            PathBuf::from("unused-empty-catalog-state"),
            crate::plugins::ExecutionMode::Remote,
            None,
            None,
            #[cfg(feature = "remote")]
            None,
        );
        let mut events = registry.subscribe();
        assert_eq!(
            registry
                .admit(
                    "terminal.open",
                    infraternal_plugin_api::admission::NodeContext::default(),
                )
                .await,
            Ok(())
        );
        for public in [false, true] {
            assert!(matches!(
                registry
                    .execute(public, "unknown.read".into(), b"{}".to_vec(), None)
                    .await,
                Err(PluginError::UnknownAction)
            ));
        }
        assert!(matches!(
            registry
                .execute(
                    false,
                    "unknown.read".into(),
                    vec![0; MAX_ACTION_BYTES + 1],
                    None
                )
                .await,
            Err(PluginError::MessageTooLarge)
        ));
        assert!(matches!(
            registry
                .execute(false, "x".repeat(129), b"{}".to_vec(), None)
                .await,
            Err(PluginError::MessageTooLarge)
        ));
        registry.initialize_paths().await.unwrap();
        assert!(registry.server_paths().borrow().is_none());
        assert!(
            matches!(
                events.try_recv(),
                Err(tokio::sync::broadcast::error::TryRecvError::Empty)
            ),
            "an empty catalog retains an open, silent event channel"
        );
        let after = worker_threads();
        assert!(
            after.is_subset(&before),
            "an empty catalog started a node-plugins OS worker: {:?}",
            after.difference(&before).collect::<Vec<_>>()
        );
    }

    /// Verifies that macOS remote service startup builds its mesh plugin
    /// registry eagerly before returning to the caller.
    #[cfg(all(feature = "remote", feature = "mesh", target_os = "macos"))]
    #[tokio::test]
    async fn macos_remote_service_constructs_mesh_registry_before_returning() {
        let directory = crate::socket_test_dir("plugins.sock");
        let constructed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = std::sync::Arc::clone(&constructed);
        let factory: std::sync::Arc<dyn Fn() -> Result<PluginRegistry, PluginError> + Send + Sync> =
            std::sync::Arc::new(move || {
                observed.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(PluginRegistry::default())
            });

        TEST_FACTORY
            .scope(factory, async {
                let service = Service::start(
                    directory.path(),
                    crate::plugins::ExecutionMode::Remote,
                    None,
                )
                .await
                .expect("start the macOS remote service");
                assert!(
                    constructed.load(std::sync::atomic::Ordering::SeqCst),
                    "the mesh registry must restore the local node before remote dialing"
                );
                drop(service);
            })
            .await;
    }
    #[cfg(all(feature = "remote", feature = "mesh", target_os = "macos"))]
    #[test]
    fn macos_remote_registry_contains_the_mesh_node_descriptor() {
        assert!(
            crate::plugins::descriptors()
                .iter()
                .any(|descriptor| descriptor.id == "mesh")
        );
    }
    /// Verifies that retaining a runtime registry keeps its lifetime ownership
    /// alive even after the plugin control listener task is aborted.
    #[cfg(all(feature = "remote", target_os = "linux"))]
    #[tokio::test]
    #[allow(
        clippy::used_underscore_binding,
        reason = "Await the endpoint owner's actual cancellation in this lifecycle test."
    )]
    async fn retained_runtime_registry_keeps_lifetime_ownership_after_listener_abort() {
        let directory = crate::socket_test_dir("plugins.sock");
        let service = Service::start(
            directory.path(),
            crate::plugins::ExecutionMode::Remote,
            None,
        )
        .await
        .unwrap();
        let retained = service.registry.clone();
        let stopped = service._local.task.abort_handle();
        let probe =
            std::fs::File::open(directory.join(infraternal_plugin_remote::runtime_lock::LOCK))
                .unwrap();
        drop(service);
        tokio::task::yield_now().await;
        assert!(
            probe.try_lock().is_err(),
            "retained runtime work lost its lifetime lock"
        );
        drop(retained);
        // Listener completion alone does not observe the lock's release. Keep
        // the existing bound around the externally visible cleanup condition.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !stopped.is_finished() || probe.try_lock().is_err() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        // Listener cancellation joins only its async owner. The synchronous
        // worker also retains ownership until its receiver and registry retire.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while probe.try_lock().is_err() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    #[tokio::test]
    async fn synchronous_plugin_work_does_not_park_the_current_thread_reactor() {
        let (registry, started, release) = registry();
        let call = tokio::spawn(async move {
            registry
                .call("fixture.read".into(), b"{\"hold\":true}".to_vec())
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), started.notified())
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        release.send(()).unwrap();
        assert!(call.await.unwrap().is_ok());
    }
    /// Verifies that an already-accepted public plugin transaction completes
    /// even when its execution outlives the initial framing deadline.
    #[tokio::test]
    async fn accepted_public_transaction_outlives_the_framing_deadline() {
        let directory = crate::socket_test_dir("plugins.sock");
        let (registry, started, release) = registry();
        let _local = Local::bind(directory.path(), registry).await.unwrap();
        let path = directory.path().to_owned();
        let pending =
            tokio::spawn(async move { call(&path, "fixture.read", b"{\"hold\":true}").await });
        tokio::time::timeout(std::time::Duration::from_secs(5), started.notified())
            .await
            .unwrap();
        // A valid accepted operation may wait for kernel cleanup. Its framing
        // deadline cannot turn successful completion into an apparent refusal.
        tokio::time::sleep(std::time::Duration::from_secs(11)).await;
        let remained_pending = !pending.is_finished();
        release.send(()).unwrap();
        let result = pending.await.unwrap();
        assert!(
            remained_pending,
            "accepted transaction timed out before completion"
        );
        assert_eq!(result.unwrap(), b"{\"hold\":true}");
    }
    /// Verifies that local public actions refuse control-plane calls and
    /// refuse replacing an already-bound active plugin socket.
    #[tokio::test]
    async fn local_public_actions_refuse_controls_and_active_socket_replacement() {
        let directory = crate::socket_test_dir("plugins.sock");
        let (registry, _, _) = registry();
        let local = Local::bind(directory.path(), registry.clone())
            .await
            .unwrap();
        assert!(Local::bind(directory.path(), registry).await.is_err());
        assert_eq!(
            call(directory.path(), "fixture.read", b"{}").await.unwrap(),
            b"{}"
        );
        assert_eq!(
            call(directory.path(), "fixture.control", b"{}")
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            call(
                directory.path(),
                "fixture.read",
                &vec![b' '; MAX_ACTION_BYTES + 1]
            )
            .await
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
        drop(local);
        assert!(!directory.join("plugins.sock").exists());
    }
    /// #835, D333: a same-uid process on `plugins.sock` cannot run a `fresh_passkey` action, and
    /// neither can the admitted server link, because neither carries a tap proof. The handler is
    /// never entered on either path.
    #[tokio::test]
    async fn fresh_actions_never_run_over_plugins_sock_or_the_server_link() {
        /// Two public actions on D333's tap-each-time list: a write, and a read whose plugin
        /// offers a concurrent reader, which must not become a way around the tap.
        const FRESH: &[ActionDef] = &[
            ActionDef {
                id: "fixture.wipe",
                effect: Effect::Write,
                fresh_passkey: true,
                ..READ[0]
            },
            ActionDef {
                id: "fixture.peek",
                fresh_passkey: true,
                ..READ[0]
            },
        ];
        /// The same plugin id as [`DESCRIPTOR`], declaring only the fresh action.
        const FRESH_DESCRIPTOR: PluginDescriptor = PluginDescriptor {
            actions: FRESH,
            ..DESCRIPTOR
        };
        /// Counts every handler entry.
        struct Counting(std::sync::Arc<std::sync::atomic::AtomicUsize>);
        impl AgentPlugin for Counting {
            fn descriptor(&self) -> &'static PluginDescriptor {
                &FRESH_DESCRIPTOR
            }
            fn call(&mut self, _: &str, input: &[u8]) -> Result<Vec<u8>, PluginError> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(input.to_vec())
            }
            fn concurrent_read(
                &self,
                _: &str,
                _: infraternal_plugin_api::ReadReady,
            ) -> Option<infraternal_plugin_api::ConcurrentRead> {
                let calls = self.0.clone();
                Some(std::sync::Arc::new(move |input: &[u8]| {
                    calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Some(Ok(input.to_vec()))
                }))
            }
        }
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut plugins = PluginRegistry::default();
        plugins.register(Box::new(Counting(calls.clone()))).unwrap();
        let registry = Registry::new(plugins);
        let directory = crate::socket_test_dir("plugins.sock");
        let local = Local::bind(directory.path(), registry.clone())
            .await
            .unwrap();
        for id in ["fixture.wipe", "fixture.peek"] {
            assert!(
                call(directory.path(), id, b"{}").await.is_err(),
                "plugins.sock ran {id}"
            );
            assert_eq!(
                registry.call(id.into(), b"{}".to_vec()).await,
                Err(PluginError::TapRequired),
                "the server link ran {id} without a tap"
            );
        }
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a fresh handler ran"
        );
        drop(local);
    }
    #[tokio::test]
    async fn local_frame_reader_retains_fragmentation_and_refuses_trailing_frames() {
        let (mut send, mut receive) = UnixStream::pair().unwrap();
        let mut wire = Vec::new();
        encode_muxed_frame_into(
            0,
            &Frame::Call {
                call_id: 1,
                action_id: "fixture.read",
                input_json: &vec![b' '; 2048],
            },
            &mut wire,
        )
        .unwrap();
        let expected = wire.clone();
        let receiver = tokio::spawn(async move { read_one(&mut receive).await });
        for part in wire.chunks(7) {
            send.write_all(part).await.unwrap();
            tokio::task::yield_now().await;
        }
        assert_eq!(receiver.await.unwrap().unwrap(), expected);
        let (mut send, mut receive) = UnixStream::pair().unwrap();
        let mut two = Vec::new();
        encode_muxed_frame_into(
            0,
            &Frame::Call {
                call_id: 1,
                action_id: "fixture.read",
                input_json: b"{}",
            },
            &mut two,
        )
        .unwrap();
        let other = two.clone();
        two.extend_from_slice(&other);
        send.write_all(&two).await.unwrap();
        assert!(read_one(&mut receive).await.is_err());
    }
    /// Verifies that dropping a plugin listener only unlinks its own socket
    /// inode and leaves an unrelated replacement file untouched.
    #[tokio::test]
    async fn dropping_a_listener_does_not_unlink_a_replacement_file() {
        let directory = crate::socket_test_dir("plugins.sock");
        let (registry, _, _) = registry();
        let local = Local::bind(directory.path(), registry).await.unwrap();
        let path = directory.join("plugins.sock");
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"unrelated").unwrap();
        drop(local);
        assert_eq!(std::fs::read(&path).unwrap(), b"unrelated");
    }
}
