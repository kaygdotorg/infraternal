//! Start the shared mobile mesh node from an admitted, scoped control stream.

use crate::packet_flow::{DevicePacketFlow, DevicePacketSettingsOwner};
use infraternal_link::{
    device_stream::{DeviceMeshAction, DeviceStream},
    join::Joined,
    server_leaf_floor::ServerLeafFloor,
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
};
use tokio::{io::DuplexStream, sync::oneshot, task::spawn_blocking};

/// Private provider inputs captured before opening the authenticated carrier.
pub(crate) struct MeshStart {
    /// Backup-excluded directory belonging to the active extension.
    pub(crate) directory: PathBuf,
    /// The platform owner of the packet tunnel's network settings.
    pub(crate) settings: Arc<dyn DevicePacketSettingsOwner>,
    /// Delivers the `GotaTun` platform endpoint once the node is started.
    pub(crate) flow: oneshot::Sender<Arc<DevicePacketFlow>>,
}

/// Apply only the admitted device's coordinator actions on its private node.
struct MobileNode {
    /// `WireGuard` runtime and durable policy from the shared Apple core.
    node: Node<PacketFlowHost>,
    /// Same private state directory protected by the node's store lease.
    directory: PathBuf,
}

/// Stop plaintext delivery as soon as this control session is cancelled or ends.
struct PacketAdmission(Arc<DevicePacketFlow>);

impl Drop for PacketAdmission {
    /// Close the packet gate before the node finishes clearing its routes.
    fn drop(&mut self) {
        self.0.admit_packets(false);
    }
}

impl MeshStart {
    /// Start the packet worker only after the server authenticates and admits this device.
    pub(crate) async fn run(
        self,
        carrier: DuplexStream,
        joined: &Joined,
        floor: &ServerLeafFloor,
        on_policy: impl Fn() + Send + Sync + 'static,
    ) {
        let Ok(mut control) =
            DeviceStream::connect_mesh(carrier, joined, floor, "infraternal-ios/1").await
        else {
            return;
        };
        let enrolment = Enrolment::new(
            &joined.ca,
            &joined.host_id.to_string(),
            &joined.identity.signer.public_key_spki(),
        );
        let (open, ready) = DevicePacketFlow::prepare(self.settings);
        let directory = self.directory;
        let startup = spawn_blocking(move || {
            Node::restore_with_open(&directory, Some(&enrolment), || Ok(open))
                .map(|node| MobileNode { node, directory })
        });
        let Ok(Ok(mesh)) = startup.await else { return };
        let Ok(flow) = DevicePacketFlow::from_ready(ready).await else {
            return;
        };
        if self.flow.send(Arc::clone(&flow)).is_err() {
            return;
        }
        let mesh = Arc::new(Mutex::new(mesh));
        let on_policy = Arc::new(on_policy);
        let admission = PacketAdmission(Arc::clone(&flow));
        let _ = control
            .run_mesh(|action, input| {
                let mesh = Arc::clone(&mesh);
                let on_policy = Arc::clone(&on_policy);
                let flow = Arc::clone(&flow);
                async move {
                    let (reply, policy_applied) =
                        spawn_blocking(move || mesh.lock().ok()?.action(action, &input))
                            .await
                            .ok()
                            .flatten()?;
                    if policy_applied {
                        flow.admit_packets(true);
                        on_policy();
                    }
                    Some(reply)
                }
            })
            .await;
        drop(admission);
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
