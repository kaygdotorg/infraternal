//! Start the shared mobile mesh node from an admitted, scoped control stream.

use crate::{
    TunnelError,
    https_carrier::DeviceHttpsCarrier,
    packet_flow::{DevicePacketFlow, DevicePacketSettingsOwner},
};
use infraternal_link::{
    device::close,
    device_stream::{DeviceMeshAction, DeviceStream, admission_close_code},
    join::Joined,
    server_leaf_floor::{ServerLeafFloor, validity_seconds},
};
use infraternal_mesh_node::{
    engine::{
        node::Node,
        packet_flow_host::{PacketFlowHost, ProviderStore},
    },
    enrolment::Enrolment,
    node_actions::{Request, parse_action},
};
use serde_json::json;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{io::DuplexStream, sync::watch, task::spawn_blocking};

/// One tunnel and enrollment, held by the provider across control connections.
#[derive(uniffi::Object)]
pub struct DeviceMeshSession {
    /// The extension's backup-excluded state directory.
    directory: PathBuf,
    /// Network settings operations scoped to this provider.
    settings: Arc<dyn DevicePacketSettingsOwner>,
    /// This provider session can reconnect only as the same enrolled identity.
    joined: Arc<Joined>,
    /// Share the verified server-leaf floor across all carrier attempts.
    floor: Arc<ServerLeafFloor>,
    /// End packet delivery when this device's admission certificate expires.
    expires: SystemTime,
    /// Serialize node creation, policy mutations and the authenticated generation.
    state: Mutex<SessionState>,
    /// Wake any active control worker after this provider session ends.
    stopped: watch::Sender<bool>,
}

/// The authenticated generation and provider-owned node.
#[derive(Default)]
struct SessionState {
    /// Only the most recently authenticated carrier can dispatch coordinator actions.
    generation: u64,
    /// Keep the node and packet endpoint across transient control losses.
    active: Option<ActiveNode>,
    /// Once retired, this enrollment cannot publish another worker.
    retired: bool,
}

/// The worker and plaintext endpoint start once for a provider session.
struct ActiveNode {
    /// Shared engine and durable state.
    mesh: MobileNode,
    /// The same plaintext endpoint is returned across control reconnections.
    flow: Arc<DevicePacketFlow>,
}

/// Apply only the admitted device's coordinator actions on its private node.
struct MobileNode {
    /// `WireGuard` runtime and durable policy from the shared Apple core.
    node: Node<PacketFlowHost>,
    /// Same private state directory protected by the node's store lease.
    directory: PathBuf,
}

impl DeviceMeshSession {
    /// Capture one verified enrollment before making any transport attempt.
    pub(crate) fn new(
        directory: PathBuf,
        settings: Arc<dyn DevicePacketSettingsOwner>,
        joined: Arc<Joined>,
        floor: Arc<ServerLeafFloor>,
    ) -> Result<Arc<Self>, TunnelError> {
        let leaf = joined.identity.chain.first().ok_or(TunnelError::Join)?;
        let (_, seconds) = validity_seconds(leaf).map_err(|_| TunnelError::Join)?;
        let seconds = u64::try_from(seconds).map_err(|_| TunnelError::Join)?;
        let expires = UNIX_EPOCH
            .checked_add(Duration::from_secs(seconds))
            .ok_or(TunnelError::Join)?;
        Ok(Arc::new(Self {
            directory,
            settings,
            joined,
            floor,
            expires,
            state: Mutex::default(),
            stopped: watch::channel(false).0,
        }))
    }

    /// Install a generation only after its independent TLS and device Hello have succeeded.
    fn attach(&self) -> Result<u64, TunnelError> {
        let mut state = self.state.lock().map_err(|_| TunnelError::Runtime)?;
        if state.retired || SystemTime::now() >= self.expires {
            return Err(TunnelError::Join);
        }
        if state.active.is_none() {
            let enrolment = Enrolment::new(
                &self.joined.ca,
                &self.joined.host_id.to_string(),
                &self.joined.identity.signer.public_key_spki(),
            );
            let (open, ready) = DevicePacketFlow::prepare(Arc::clone(&self.settings));
            let node = Node::restore_with_open(&self.directory, Some(&enrolment), || Ok(open))
                .map_err(|_| TunnelError::Runtime)?;
            let flow = DevicePacketFlow::from_registered(ready)?;
            state.active = Some(ActiveNode {
                mesh: MobileNode {
                    node,
                    directory: self.directory.clone(),
                },
                flow,
            });
        }
        if let Some(active) = &mut state.active {
            active.mesh.node.discard_pending_snapshot();
        }
        state.generation = state
            .generation
            .checked_add(1)
            .ok_or(TunnelError::Runtime)?;
        Ok(state.generation)
    }

    /// Limit detached packet delivery by the same certificate validity as a connected device.
    async fn wait_for_expiry(&self) {
        let remaining = self
            .expires
            .duration_since(SystemTime::now())
            .unwrap_or_default();
        tokio::time::sleep(remaining).await;
        self.retire(None);
    }

    /// End plaintext delivery immediately and release the worker outside the shared lock.
    fn retire(&self, generation: Option<u64>) {
        let active = {
            let Ok(mut state) = self.state.lock() else {
                return;
            };
            if generation.is_some_and(|generation| generation != state.generation) {
                return;
            }
            state.retired = true;
            self.stopped.send_replace(true);
            state.active.take()
        };
        if let Some(active) = active {
            active.flow.admit_packets(false);
            std::thread::spawn(move || drop(active));
        }
    }

    /// Authenticate this attempt and dispatch only while it owns the current generation.
    pub(crate) async fn run(
        self: Arc<Self>,
        carrier: DuplexStream,
        on_policy: impl Fn() + Send + Sync + 'static,
    ) {
        let mut stopped = self.stopped.subscribe();
        if *stopped.borrow_and_update() {
            return;
        }
        tokio::select! {
            biased;
            _ = stopped.changed() => {}
            () = self.wait_for_expiry() => {}
            () = Arc::clone(&self).serve(carrier, on_policy) => {}
        }
    }

    /// Keep the current worker when an authenticated carrier drops or is replaced.
    async fn serve(
        self: Arc<Self>,
        carrier: DuplexStream,
        on_policy: impl Fn() + Send + Sync + 'static,
    ) {
        let Ok(attempt_generation) = self.state.lock().map(|state| state.generation) else {
            return;
        };
        let mut control = match DeviceStream::connect_mesh(
            carrier,
            &self.joined,
            &self.floor,
            "infraternal-ios/1",
        )
        .await
        {
            Ok(control) => control,
            Err(error) => {
                if admission_close_code(&error).is_some_and(ends_enrollment) {
                    self.retire(Some(attempt_generation));
                }
                return;
            }
        };
        let session = Arc::clone(&self);
        let Ok(Ok(generation)) = spawn_blocking(move || session.attach()).await else {
            return;
        };
        let on_policy = Arc::new(on_policy);
        if let Ok(code) = control
            .run_mesh(|action, input| {
                let session = Arc::clone(&self);
                let on_policy = Arc::clone(&on_policy);
                async move {
                    let (reply, policy_applied) =
                        spawn_blocking(move || session.dispatch(generation, action, &input))
                            .await
                            .ok()
                            .flatten()?;
                    if policy_applied {
                        on_policy();
                    }
                    Some(reply)
                }
            })
            .await
            && ends_enrollment(code)
        {
            self.retire(Some(generation));
        }
    }

    /// Apply a call only if it belongs to the current authenticated stream.
    fn dispatch(
        &self,
        generation: u64,
        action: DeviceMeshAction,
        input: &[u8],
    ) -> Option<(Vec<u8>, bool)> {
        let mut state = self.state.lock().ok()?;
        if state.retired || generation != state.generation || SystemTime::now() >= self.expires {
            return None;
        }
        let active = state.active.as_mut()?;
        let result = active.mesh.action(action, input)?;
        if result.1 {
            active.flow.admit_packets(true);
        }
        Some(result)
    }
}

/// Only a confirmed revocation or expiry ends the provider's enrollment.
fn ends_enrollment(code: u16) -> bool {
    matches!(u32::from(code), close::REVOKED | close::EXPIRED)
}

#[uniffi::export]
impl DeviceMeshSession {
    /// Open a new bounded control carrier for the same provider-owned node.
    /// # Errors
    /// Reports an unavailable worker or a retired enrollment.
    pub fn start_https(self: Arc<Self>) -> Result<Arc<DeviceHttpsCarrier>, TunnelError> {
        if self.is_retired() {
            return Err(TunnelError::Join);
        }
        DeviceHttpsCarrier::start_mesh(Arc::clone(&self.joined), Arc::clone(&self.floor), self)
    }

    /// Return the plaintext endpoint while the provider owns the admitted node.
    /// # Errors
    /// Reports a retired session or a node that has not yet authenticated.
    pub fn packet_flow(&self) -> Result<Arc<DevicePacketFlow>, TunnelError> {
        let state = self.state.lock().map_err(|_| TunnelError::Runtime)?;
        state
            .active
            .as_ref()
            .map(|active| Arc::clone(&active.flow))
            .ok_or(TunnelError::Join)
    }

    /// Report terminal authentication loss and enforce expiry between carriers.
    pub fn is_retired(&self) -> bool {
        if SystemTime::now() >= self.expires {
            self.retire(None);
        }
        *self.stopped.borrow()
    }

    /// End the provider-owned node and reject subsequent control attempts.
    pub fn close(&self) {
        self.retire(None);
    }
}

impl Drop for DeviceMeshSession {
    /// Drop the worker once the provider and all control attempts have released it.
    fn drop(&mut self) {
        self.retire(None);
    }
}

impl MobileNode {
    /// Dispatch only the strict shared parser's device-compatible mesh operations.
    fn action(&mut self, action: DeviceMeshAction, input: &[u8]) -> Option<(Vec<u8>, bool)> {
        let (reply, applied) = match parse_action(action.name(), input).ok()? {
            Request::Identity {
                routes: false,
                compact_access,
                key_rotation,
                authority_epoch,
                rotation_continuity,
                ..
            } => (
                json!({
                    "public_key": self.node.interface_key()?,
                    "port": self.node.listen_port()?,
                    "compact_access": compact_access,
                    "key_rotation": key_rotation,
                    "authority_epoch": authority_epoch,
                    "rotation_continuity": rotation_continuity,
                }),
                false,
            ),
            Request::Configure(chunk) => {
                let applied = self.node.chunk(*chunk).ok()?;
                let version = self.node.config().map(|config| config.version);
                (json!({"applied":applied,"version":version}), applied)
            }
            Request::Status => {
                let config = self.node.config();
                let state = if config.is_some() { "On" } else { "Waiting" };
                (
                    json!({"state":state,"peer_count":config.map_or(0, |config| config.peers.len())}),
                    false,
                )
            }
            Request::RotationPrepare(operation) => {
                let public_key = self
                    .node
                    .prepare_rotation(&operation.operation_id, operation.sequence)
                    .ok()?;
                (json!({"public_key":public_key}), false)
            }
            Request::RotationCommit(operation) => {
                let identity = self
                    .node
                    .commit_rotation(&operation.operation_id, operation.sequence)
                    .ok()?;
                (json!({"public_key":identity.public_key}), false)
            }
            Request::RotationFinish(operation) => {
                self.node
                    .finish_rotation(&operation.operation_id, operation.sequence)
                    .ok()?;
                (json!({}), false)
            }
            Request::Relays(relays) => {
                ProviderStore::save_relays(&self.directory, &relays).ok()?;
                (json!({"accepted":true}), false)
            }
            _ => return None,
        };
        Some((serde_json::to_vec(&reply).ok()?, applied))
    }
}

/// The Apple host regression uses only loopback and a fixture settings callback.
#[cfg(all(test, target_os = "macos"))]
#[path = "mobile_mesh_tests.rs"]
mod tests;
