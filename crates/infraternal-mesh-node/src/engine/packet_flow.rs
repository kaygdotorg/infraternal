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

/// Maximum queued packets in each direction. Platform input waits for room, while
/// delivery to the platform drops to relieve pressure.
const QUEUE_PACKETS: usize = 64;
/// Independent budget for local path errors. Peer delivery always gets its own slots.
#[cfg(all(feature = "relay", any(test, target_vendor = "apple")))]
const QUEUE_FEEDBACK: usize = 4;
/// Size of a default `GotaTun` packet buffer. Bound allocations before copying platform bytes.
const MAX_PACKET_BYTES: usize = 4096;

/// The platform-facing side of a packet tunnel.
pub struct PacketFlow {
    /// Offers packets read from the operating system.
    outbound: mpsc::Sender<Vec<u8>>,
    /// Receives authorized plaintext packets for the operating system.
    inbound: Mutex<FlowInbound>,
    /// Last installed MTU, shared with the packet workers.
    mtu: watch::Sender<u16>,
    /// The owning control session has installed a current policy.
    admitting: Arc<AtomicBool>,
}

/// The platform drains peer data first. A local error never occupies a peer slot.
struct FlowInbound {
    /// Authorized packets delivered from the mesh.
    peer: mpsc::Receiver<Packet<[u8]>>,
    /// Locally generated errors for the host stack.
    #[cfg(all(feature = "relay", any(test, target_vendor = "apple")))]
    feedback: mpsc::Receiver<Packet<[u8]>>,
    /// A separate batch lets the peer lane drain straight into the caller's buffer.
    #[cfg(all(feature = "relay", any(test, target_vendor = "apple")))]
    feedback_batch: Vec<Packet<[u8]>>,
}

impl FlowInbound {
    /// Wait for a peer batch or a local error batch, or return zero once both lanes close.
    async fn receive(&mut self, packets: &mut Vec<Packet<[u8]>>) -> usize {
        #[cfg(all(feature = "relay", any(test, target_vendor = "apple")))]
        loop {
            let peer_open = !self.peer.is_closed() || !self.peer.is_empty();
            let feedback_open = !self.feedback.is_closed() || !self.feedback.is_empty();
            let count = tokio::select! {
                biased;
                count = self.peer.recv_many(packets, QUEUE_PACKETS), if peer_open => count,
                count = self.feedback.recv_many(&mut self.feedback_batch, QUEUE_FEEDBACK), if feedback_open => {
                    packets.append(&mut self.feedback_batch);
                    count
                },
                else => return 0,
            };
            if count != 0 {
                return count;
            }
        }
        #[cfg(not(all(feature = "relay", any(test, target_vendor = "apple"))))]
        self.peer.recv_many(packets, QUEUE_PACKETS).await
    }
}

impl PacketFlow {
    /// Create one platform endpoint and the two `GotaTun` adapters it drives.
    #[must_use]
    pub fn pair(mtu: u16, filter: Arc<PacketFilter>) -> (Self, FlowTx, FlowRx) {
        let (outbound, from_host) = mpsc::channel(QUEUE_PACKETS);
        let (to_host, inbound) = mpsc::channel(QUEUE_PACKETS);
        #[cfg(all(feature = "relay", any(test, target_vendor = "apple")))]
        let (feedback, local_errors) = mpsc::channel(QUEUE_FEEDBACK);
        let (mtu, current) = watch::channel(mtu);
        let admitting = Arc::new(AtomicBool::new(true));
        (
            Self {
                outbound,
                inbound: Mutex::new(FlowInbound {
                    peer: inbound,
                    #[cfg(all(feature = "relay", any(test, target_vendor = "apple")))]
                    feedback: local_errors,
                    #[cfg(all(feature = "relay", any(test, target_vendor = "apple")))]
                    feedback_batch: Vec::new(),
                }),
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
                #[cfg(all(feature = "relay", any(test, target_vendor = "apple")))]
                feedback,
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

    /// Queue every packet of one platform read, in order, waiting for the engine to make room.
    ///
    /// The wait is the platform's backpressure: it reads its next batch only after
    /// this one is queued, so a batch longer than the queue loses nothing. A packet
    /// outside the MTU, or arriving while delivery is paused, is dropped on its own.
    /// # Errors
    /// The packet worker has stopped.
    pub async fn submit_batch(&self, packets: Vec<Vec<u8>>) -> io::Result<()> {
        for packet in packets {
            if !self.admitting.load(Ordering::Acquire)
                || check_packet(&packet, *self.mtu.borrow()).is_err()
            {
                continue;
            }
            let slot = self
                .outbound
                .reserve()
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            slot.send(packet);
        }
        if self.outbound.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }

    /// Whether platform packets are currently accepted, for the provider's startup test.
    #[cfg(all(test, target_vendor = "apple"))]
    pub(crate) fn is_admitting(&self) -> bool {
        self.admitting.load(Ordering::Acquire)
    }

    /// Drain available packets into the platform's next write batch.
    ///
    /// Returns zero when the engine side closes. The caller may reuse the
    /// destination buffer and submit platform packets while this call waits.
    pub async fn receive(&self, packets: &mut Vec<Packet<[u8]>>) -> usize {
        let mut inbound = self.inbound.lock().await;
        let start = packets.len();
        loop {
            let count = inbound.receive(packets).await;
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
    /// Deliver locally generated ICMP feedback without sending it to a peer.
    #[cfg(all(feature = "relay", any(test, target_vendor = "apple")))]
    feedback: mpsc::Sender<Packet<[u8]>>,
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
            #[cfg(all(feature = "relay", any(test, target_vendor = "apple")))]
            if self.filter.oversized_relay_packet(&bytes).is_some() {
                let mut bytes = bytes;
                if let Ok(slot) = self.feedback.try_reserve()
                    && let Some(mtu) = self.filter.admit_relay_feedback(&mut bytes)
                    && let Some(error) = super::relay_mtu::packet_too_big(&bytes, mtu)
                {
                    let mut reply = pool.get();
                    if let Some(target) = reply.get_mut(..error.len()) {
                        target.copy_from_slice(&error);
                        reply.truncate(error.len());
                        slot.send(reply);
                    }
                }
                continue;
            }
            let mut packet = pool.get();
            let Some(target) = packet.get_mut(..bytes.len()) else {
                continue;
            };
            target.copy_from_slice(&bytes);
            packet.truncate(bytes.len());
            if !self.filter.check(packet.buf_mut(), Direction::HostToMesh) {
                continue;
            }
            if let Ok(packet) = packet.try_into_ip() {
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

    /// An IPv6-versioned packet of `length` bytes whose second byte numbers it.
    fn numbered(index: usize, length: usize) -> Vec<u8> {
        let mut packet = vec![0; length];
        packet[0] = 0x60;
        packet[1] = u8::try_from(index % 256).unwrap_or_default();
        packet
    }

    /// Paused and oversized packets never take a queue slot, and a stopped worker is reported.
    #[tokio::test]
    async fn submission_checks_admission_mtu_and_the_worker() -> io::Result<()> {
        let (flow, _tx, mut rx) = PacketFlow::pair(1280, Arc::new(PacketFilter::empty()));
        flow.set_admitting(false);
        flow.submit_batch(vec![numbered(1, 1280)]).await?;
        flow.set_admitting(true);
        flow.submit_batch(vec![numbered(2, 1281), numbered(3, 1280)])
            .await?;
        assert_eq!(rx.queue.try_recv().ok(), Some(numbered(3, 1280)));
        assert!(rx.queue.try_recv().is_err());
        drop(rx);
        assert_eq!(
            flow.submit_batch(vec![numbered(4, 1280)])
                .await
                .map_err(|error| error.kind()),
            Err(io::ErrorKind::BrokenPipe)
        );
        Ok(())
    }

    /// A platform batch longer than the queue arrives whole and in order, and the
    /// submission stays pending while the queue is full.
    #[tokio::test]
    async fn a_long_batch_waits_for_room_and_loses_nothing() -> io::Result<()> {
        let (flow, _tx, mut rx) = PacketFlow::pair(1280, Arc::new(PacketFilter::empty()));
        let batch: Vec<_> = (0..=3 * QUEUE_PACKETS)
            .map(|index| numbered(index, 60))
            .collect();
        let submission = flow.submit_batch(batch.clone());
        tokio::pin!(submission);
        assert!(
            std::future::poll_fn(|context| std::task::Poll::Ready(
                submission.as_mut().poll(context).is_pending()
            ))
            .await,
            "the submission finished although the queue cannot hold the batch"
        );
        let drain = async {
            let mut received = Vec::new();
            while received.len() < batch.len() {
                let Some(packet) = rx.queue.recv().await else {
                    break;
                };
                received.push(packet);
            }
            received
        };
        let (submitted, received) =
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(submission, drain)
            })
            .await
            .map_err(|_| io::ErrorKind::TimedOut)?;
        submitted?;
        assert_eq!(received, batch);
        Ok(())
    }
}
