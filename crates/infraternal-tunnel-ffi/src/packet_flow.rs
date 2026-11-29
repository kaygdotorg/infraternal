//! Let the Swift provider exchange bounded packet batches with the shared mesh worker.

use crate::{TunnelError, mesh_engine};
use infraternal_link::device::REPLY_DEADLINE;
use mesh_engine::{
    packet_flow::PacketFlow,
    packet_flow_host::{NetworkSettings, OpenPacketFlow, SettingsOwner, SettingsUpdate},
};
use std::{
    io,
    net::IpAddr,
    sync::{Arc, Mutex},
};
use tokio::{
    sync::{oneshot, watch},
    time::timeout,
};

/// One Network Extension settings update from an accepted coordinator snapshot.
#[derive(uniffi::Record)]
pub struct DevicePacketSettings {
    /// The local /32 address.
    pub ipv4: String,
    /// The local /128 address.
    pub ipv6: String,
    /// Exact /32 routes to peers.
    pub ipv4_peers: Vec<String>,
    /// Exact /128 routes to peers.
    pub ipv6_peers: Vec<String>,
    /// The MTU agreed by the shared packet pair.
    pub mtu: u16,
}

impl From<NetworkSettings> for DevicePacketSettings {
    /// Keep all addresses and route families explicit at the Swift boundary.
    fn from(settings: NetworkSettings) -> Self {
        let mut ipv4_peers = Vec::new();
        let mut ipv6_peers = Vec::new();
        for peer in settings.peer_routes {
            match peer {
                IpAddr::V4(address) => ipv4_peers.push(address.to_string()),
                IpAddr::V6(address) => ipv6_peers.push(address.to_string()),
            }
        }
        Self {
            ipv4: settings.local.ipv4.to_string(),
            ipv6: settings.local.ipv6.to_string(),
            ipv4_peers,
            ipv6_peers,
            mtu: settings.mtu,
        }
    }
}

/// Await one OS settings callback before Rust commits or rolls back the mesh snapshot.
#[uniffi::export(with_foreign)]
pub trait DevicePacketSettingsOwner: Send + Sync {
    /// Apply this settings set or clear the provider's settings when absent.
    /// Retain the completion until the platform finishes the settings operation.
    fn install_settings(
        &self,
        settings: Option<DevicePacketSettings>,
        completion: Arc<DevicePacketSettingsCompletion>,
    );
}

/// Resolve one settings update when Network Extension reports its result.
#[derive(uniffi::Object)]
pub struct DevicePacketSettingsCompletion {
    /// Resolves at most once, including if the platform erroneously calls twice.
    reply: Mutex<Option<oneshot::Sender<bool>>>,
}

#[uniffi::export]
impl DevicePacketSettingsCompletion {
    /// Finish the update. Dropping this object also releases the awaiting worker.
    pub fn finish(&self, installed: bool) {
        if let Ok(mut reply) = self.reply.lock()
            && let Some(reply) = reply.take()
        {
            let _ = reply.send(installed);
        }
    }
}

/// Adapts the platform callback to the shared Rust worker's settings boundary.
struct ForeignSettings {
    /// The provider that applies settings.
    owner: Arc<dyn DevicePacketSettingsOwner>,
    /// Becomes true once the owning enrollment ends.
    retired: watch::Receiver<bool>,
}

impl SettingsOwner for ForeignSettings {
    /// Pass only the local settings plan to the platform and await its acknowledgement.
    ///
    /// The platform gives no deadline of its own, so waiting for an install is
    /// bounded, and a retired enrollment installs nothing new and abandons an install
    /// in progress, which lets its teardown proceed.
    ///
    /// A clear ends only with the platform's answer. The worker releases its state
    /// after its last clear, and a replacement starts as soon as it can take that
    /// state, so giving up earlier would let a late clear wipe the new settings. A
    /// provider that cannot get an answer must stop its tunnel and then answer.
    fn install(&self, settings: Option<NetworkSettings>) -> SettingsUpdate<'_> {
        Box::pin(async move {
            let clearing = settings.is_none();
            let mut retired = self.retired.clone();
            if !clearing && *retired.borrow() {
                return Err(settings_refused());
            }
            let (reply, result) = oneshot::channel();
            self.owner.install_settings(
                settings.map(DevicePacketSettings::from),
                Arc::new(DevicePacketSettingsCompletion {
                    reply: Mutex::new(Some(reply)),
                }),
            );
            let installed = if clearing {
                matches!(result.await, Ok(true))
            } else {
                tokio::select! {
                    biased;
                    result = timeout(REPLY_DEADLINE, result) => matches!(result, Ok(Ok(true))),
                    _ = retired.wait_for(|retired| *retired) => false,
                }
            };
            if installed {
                Ok(())
            } else {
                Err(settings_refused())
            }
        })
    }
}

/// The platform did not confirm a settings update.
fn settings_refused() -> io::Error {
    io::Error::other("The packet provider did not apply its network settings.")
}

/// The platform endpoint transferred once the worker has registered its `GotaTun` adapters.
#[derive(uniffi::Object)]
pub struct DevicePacketFlow {
    /// One exchange shared by this provider and its mesh worker.
    flow: Arc<PacketFlow>,
}

impl DevicePacketFlow {
    /// Enable or stop packet delivery when the current authenticated session changes state.
    pub(crate) fn admit_packets(&self, admit: bool) {
        self.flow.set_admitting(admit);
    }

    /// Give the worker its open flow and reserve the platform endpoint for the provider.
    /// `retired` ends this worker's settings installs when its enrollment ends.
    #[must_use]
    pub fn prepare(
        settings: Arc<dyn DevicePacketSettingsOwner>,
        retired: watch::Receiver<bool>,
    ) -> (OpenPacketFlow, oneshot::Receiver<Arc<PacketFlow>>) {
        OpenPacketFlow::new(Arc::new(ForeignSettings {
            owner: settings,
            retired,
        }))
    }

    /// Take the endpoint registered by the successfully started worker.
    /// # Errors
    /// Reports a worker that failed before registering the packet pair.
    pub(crate) fn from_registered(
        mut ready: oneshot::Receiver<Arc<PacketFlow>>,
    ) -> Result<Arc<Self>, TunnelError> {
        let flow = ready.try_recv().map_err(|_| TunnelError::Runtime)?;
        Ok(Arc::new(Self { flow }))
    }
}

#[uniffi::export]
impl DevicePacketFlow {
    /// Queue every packet of one OS read into the bounded `GotaTun` input, in order.
    ///
    /// Returns once the whole batch is queued, so Swift reads the next batch only
    /// then. Invalid packets are dropped one by one. A stopped worker ends the
    /// pump, so Swift never keeps reading into an orphaned flow.
    /// # Errors
    /// Reports that the shared packet worker has stopped.
    pub async fn submit_packets(&self, packets: Vec<Vec<u8>>) -> Result<(), TunnelError> {
        self.flow
            .submit_batch(packets)
            .await
            .map_err(|_| TunnelError::Runtime)
    }

    /// Take one batch for the OS. An empty batch means the worker stopped.
    pub async fn take_packets(&self) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        self.flow.receive(&mut packets).await;
        packets
            .iter()
            .map(|packet| packet.as_ref().to_vec())
            .collect()
    }
}
