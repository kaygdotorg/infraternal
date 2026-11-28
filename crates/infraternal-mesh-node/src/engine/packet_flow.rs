//! Bounded IP packet exchange between a platform flow and the mesh engine.
//!
//! The platform pumps both directions of one pair for as long as its tunnel
//! is active. Both adapters apply the same live policy and MTU as the utun.

use crate::packet_filter::{Direction, PacketFilter};
use gotatun::{
    packet::{Ip, Packet, PacketBufPool},
    tun::{IpRecv, IpSend, MtuWatcher},
};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{Mutex, mpsc, watch};

/// Maximum queued packets in each direction before dropping to relieve pressure.
const QUEUE_PACKETS: usize = 64;
/// Size of a default `GotaTun` packet buffer. Bound allocations before copying platform bytes.
const MAX_PACKET_BYTES: usize = 4096;

/// The platform-facing side of a packet tunnel.
pub struct PacketFlow {
    /// Offers packets read from the operating system.
    outbound: mpsc::Sender<Vec<u8>>,
    /// Receives authorized plaintext packets for the operating system.
    inbound: Mutex<mpsc::Receiver<Packet<[u8]>>>,
    /// Last installed MTU, shared with the packet workers.
    mtu: watch::Sender<u16>,
    /// The owning control session has installed a current policy.
    admitting: Arc<AtomicBool>,
}

impl PacketFlow {
    /// Create one platform endpoint and the two `GotaTun` adapters it drives.
    #[must_use]
    pub fn pair(mtu: u16, filter: Arc<PacketFilter>) -> (Self, FlowTx, FlowRx) {
        let (outbound, from_host) = mpsc::channel(QUEUE_PACKETS);
        let (to_host, inbound) = mpsc::channel(QUEUE_PACKETS);
        let (mtu, current) = watch::channel(mtu);
        let admitting = Arc::new(AtomicBool::new(true));
        (
            Self {
                outbound,
                inbound: Mutex::new(inbound),
                mtu,
                admitting: Arc::clone(&admitting),
            },
            FlowTx {
                queue: to_host,
                mtu: current.clone().into(),
                filter: Arc::clone(&filter),
                admitting: Arc::clone(&admitting),
            },
            FlowRx {
                queue: from_host,
                mtu: current.into(),
                filter,
                admitting,
            },
        )
    }

    /// Publish the MTU only after the operating system installs it.
    pub fn set_mtu(&self, mtu: u16) {
        self.mtu.send_replace(mtu);
    }

    /// Stop platform traffic until this control session installs its policy revision.
    pub fn set_admitting(&self, admitting: bool) {
        self.admitting.store(admitting, Ordering::Release);
    }

    /// Copy a platform packet into the queue if it fits and a slot is ready.
    /// # Errors
    /// Invalid input, bounded queue pressure, or a stopped packet worker.
    pub fn submit(&self, bytes: &[u8]) -> io::Result<()> {
        if !self.admitting.load(Ordering::Acquire) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        check_packet(bytes, *self.mtu.borrow())?;
        let slot = self.outbound.try_reserve().map_err(|error| match error {
            mpsc::error::TrySendError::Full(()) => io::ErrorKind::WouldBlock,
            mpsc::error::TrySendError::Closed(()) => io::ErrorKind::BrokenPipe,
        })?;
        slot.send(bytes.to_vec());
        Ok(())
    }

    /// Drain available packets into the platform's next write batch.
    ///
    /// Returns zero when the engine side closes. The caller may reuse the
    /// destination buffer and submit platform packets while this call waits.
    pub async fn receive(&self, packets: &mut Vec<Packet<[u8]>>) -> usize {
        let mut inbound = self.inbound.lock().await;
        let start = packets.len();
        loop {
            let count = inbound.recv_many(packets, QUEUE_PACKETS).await;
            if count == 0 || self.admitting.load(Ordering::Acquire) {
                return count;
            }
            packets.truncate(start);
        }
    }
}

/// Delivers mesh packets to the platform's flow after checking policy.
pub struct FlowTx {
    /// Bounded queue owned by the platform consumer.
    queue: mpsc::Sender<Packet<[u8]>>,
    /// Live packet size ceiling.
    mtu: MtuWatcher,
    /// Current inbound grants.
    filter: Arc<PacketFilter>,
    /// Shared session admission gate.
    admitting: Arc<AtomicBool>,
}

impl IpSend for FlowTx {
    /// A saturated platform queue drops one datagram without blocking the engine.
    #[allow(clippy::unused_async_trait_impl)] // Keep the packet device trait's async interface.
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        if !self.admitting.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut packet = packet.into_bytes();
        check_packet(packet.as_ref(), self.mtu.get())?;
        if !self.filter.check(packet.buf_mut(), Direction::MeshToHost) {
            return Ok(());
        }
        match self.queue.try_send(packet) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
}

/// Receives platform packets and applies the outbound grant before encryption.
pub struct FlowRx {
    /// Bounded platform input.
    queue: mpsc::Receiver<Vec<u8>>,
    /// Live packet size ceiling.
    mtu: MtuWatcher,
    /// Current outbound grants.
    filter: Arc<PacketFilter>,
    /// Shared session admission gate.
    admitting: Arc<AtomicBool>,
}

impl IpRecv for FlowRx {
    /// Recheck queued frames against the current MTU and policy.
    async fn recv<'a>(
        &'a mut self,
        pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        while let Some(bytes) = self.queue.recv().await {
            if !self.admitting.load(Ordering::Acquire)
                || check_packet(&bytes, self.mtu.get()).is_err()
            {
                continue;
            }
            let mut packet = pool.get();
            let Some(target) = packet.get_mut(..bytes.len()) else {
                continue;
            };
            target.copy_from_slice(&bytes);
            packet.truncate(bytes.len());
            if self.filter.check(packet.buf_mut(), Direction::HostToMesh)
                && let Ok(packet) = packet.try_into_ip()
            {
                return Ok(std::iter::once(packet));
            }
        }
        Err(io::ErrorKind::UnexpectedEof.into())
    }

    /// Observe changes to the underlying platform flow's MTU.
    fn mtu(&self) -> MtuWatcher {
        self.mtu.clone()
    }
}

/// Reject impossible IP versions and lengths before allocating or queueing bytes.
fn check_packet(bytes: &[u8], mtu: u16) -> io::Result<()> {
    let minimum = match bytes.first().map(|byte| byte >> 4) {
        Some(4) => 20,
        Some(6) => 40,
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    if (minimum..=usize::from(mtu).min(MAX_PACKET_BYTES)).contains(&bytes.len()) {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

/// Packet flow boundary checks, with no network access.
#[cfg(test)]
mod tests {
    use super::*;

    /// An oversized frame cannot occupy a queue slot, and the queue has a hard cap.
    #[test]
    fn submission_checks_mtu_and_capacity() -> io::Result<()> {
        let (flow, _tx, rx) = PacketFlow::pair(1280, Arc::new(PacketFilter::empty()));
        let mut bytes = [0; 1281];
        bytes[0] = 0x60;
        flow.set_admitting(false);
        assert_eq!(
            flow.submit(&bytes[..1280]).map_err(|error| error.kind()),
            Err(io::ErrorKind::WouldBlock)
        );
        flow.set_admitting(true);
        assert_eq!(
            flow.submit(&bytes).map_err(|error| error.kind()),
            Err(io::ErrorKind::InvalidData)
        );
        for _ in 0..QUEUE_PACKETS {
            flow.submit(&bytes[..1280])?;
        }
        assert_eq!(
            flow.submit(&bytes[..1280]).map_err(|error| error.kind()),
            Err(io::ErrorKind::WouldBlock)
        );
        drop(rx);
        assert_eq!(
            flow.submit(&bytes[..1280]).map_err(|error| error.kind()),
            Err(io::ErrorKind::BrokenPipe)
        );
        Ok(())
    }
}
