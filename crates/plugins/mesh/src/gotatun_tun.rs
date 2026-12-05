//! Linux TUN I/O for `GotaTun`, including virtio TSO metadata without the bundled TUN crate.
//!
//! One non-persistent queue is attached to the owned mesh interface. The kernel sends coalesced
//! TCP packets with virtio metadata; this adapter validates and segments them before `GotaTun` sees
//! them. Decrypted packets go back to the host stack in the task that hands them over: each run
//! `GotaTun` delivers is written at once, with consecutive segments of a TCP flow merged into
//! virtio GSO frames (GRO), so the kernel takes a run of segments in one write and one pass
//! through its stack (#260, J1122: no writer task, so no wake between decryption and the write).

use crate::policy::model::PublicKey;
use bytes::BytesMut;
use gotatun::{
    packet::{Ip, Packet, PacketBufPool, WgData},
    tun::{IpRecv, IpSend, MtuWatcher},
};
use infraternal_linux_tun::Device as TunDevice;
use nix::errno::Errno;
use std::{
    fs::File,
    io::{self, IoSlice, Write as _},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::{
    io::unix::AsyncFd,
    sync::{Mutex, watch},
};

const VNET_HEADER_LEN: usize = 10;
const MAX_IP_PACKET_LEN: usize = 40 + u16::MAX as usize;
const MAX_TUN_FRAME_LEN: usize = VNET_HEADER_LEN + MAX_IP_PACKET_LEN;
/// Most TCP segments merged into one GSO frame.
const GRO_MAX_SEGMENTS: usize = 64;
/// Writable space after each TCP segment for 16-byte alignment and the transport envelope.
const TCP_SEGMENT_TAILROOM: usize = 15 + WgData::OVERHEAD;
const TCP_FIN: u8 = 0x01;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;
const TCP_CWR: u8 = 0x80;
const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 0x01;
const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;

/// Owns the TUN descriptor, its async registration, and reusable packet buffers.
#[derive(Clone)]
pub(crate) struct LinuxTun {
    fd: Arc<AsyncFd<File>>,
    name: Arc<str>,
    /// Shared with every `GotaTun` clone so a committed key rotation updates each TUN handle.
    owner: Arc<RwLock<PublicKey>>,
    vnet_header: bool,
    offloads_enabled: bool,
    mtu: MtuWatcher,
    mtu_updates: watch::Sender<u16>,
    read_buffer: Arc<Mutex<Vec<u8>>>,
    writer: TunWriter,
    refused: Arc<AtomicU64>,
    /// Socketpair stand-ins created by [`Self::from_fd`] have no kernel netdev for MTU queries.
    #[cfg(test)]
    fake_mtu: bool,
}

impl LinuxTun {
    /// Create one non-persistent Linux TUN queue, preferring virtio TSO offloads. Must run inside
    /// the engine's Tokio runtime, whose I/O driver the descriptor registers with.
    ///
    /// The value comes from configured peer endpoint routes before this interface is opened.
    /// The owner key is checked before later MTU writes so a replaced shared name is not changed.
    /// `endpoint_refresh` wakes the worker when packets cross the link in either direction, so
    /// it can re-derive peer route budgets from the current endpoints and underlay MTUs.
    /// # Errors
    /// Reports device, ioctl, and async-registration failures. Permission errors name the
    /// `CAP_NET_ADMIN` requirement and the existing rootless own-traffic limit.
    pub(crate) fn create(
        name: &str,
        mtu: u16,
        owner: PublicKey,
        refused: Arc<AtomicU64>,
        endpoint_refresh: Arc<crate::gotatun_node::EndpointRefreshSignal>,
    ) -> io::Result<Self> {
        let device = TunDevice::open(name).map_err(rootless_tun_error)?;
        let name = device.name().to_owned();
        let vnet_header = device.has_vnet_header();
        let offloads_enabled = device.offloads_enabled();
        let (mtu_updates, mtu) = crate::mesh_mtu::watcher(mtu);
        // The safe Tokio constructor remains the adapter's only API under the workspace's
        // unsafe-code prohibition; the underlying descriptor was opened nonblocking.
        #[allow(deprecated)]
        let fd = Arc::new(AsyncFd::new(device.into_file())?);
        Ok(Self {
            writer: TunWriter::new(Arc::clone(&fd), vnet_header, endpoint_refresh),
            fd,
            name: Arc::from(name),
            owner: Arc::new(RwLock::new(owner)),
            vnet_header,
            offloads_enabled,
            mtu,
            mtu_updates,
            read_buffer: Arc::new(Mutex::new(vec![0; MAX_TUN_FRAME_LEN])),
            refused,
            #[cfg(test)]
            fake_mtu: false,
        })
    }

    /// A `LinuxTun` over any nonblocking descriptor, so tests can play the kernel's side.
    #[cfg(test)]
    pub(crate) fn from_fd(
        device: std::os::fd::OwnedFd,
        vnet_header: bool,
        refused: Arc<AtomicU64>,
    ) -> io::Result<Self> {
        #[allow(deprecated)]
        let fd = Arc::new(AsyncFd::new(File::from(device))?);
        let (mtu_updates, mtu) = crate::mesh_mtu::watcher(crate::mesh_mtu::IPV6_MINIMUM_MTU);
        Ok(Self {
            writer: TunWriter::new(
                Arc::clone(&fd),
                vnet_header,
                Arc::new(crate::gotatun_node::EndpointRefreshSignal::default()),
            ),
            fd,
            name: Arc::from("test-tun"),
            owner: Arc::new(RwLock::new(PublicKey([0; 32]))),
            vnet_header,
            offloads_enabled: true,
            mtu,
            mtu_updates,
            read_buffer: Arc::new(Mutex::new(vec![0; MAX_TUN_FRAME_LEN])),
            refused,
            fake_mtu: true,
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Whether the opened TUN supports checksum and TCP segmentation offloads.
    pub(crate) fn offloads_enabled(&self) -> bool {
        self.offloads_enabled
    }

    /// Update the owner checked by all clones after the mesh link marker commits a rotated key.
    pub(crate) fn set_owner(&self, owner: PublicKey) {
        *self
            .owner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = owner;
    }

    /// Read the interface index only after checking that the shared name still holds our TUN.
    /// # Errors
    /// Reports a missing link or a link whose engine or owner marker changed.
    pub(crate) fn owned_ifindex(&self) -> io::Result<u32> {
        let owner = *self
            .owner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let link = crate::wireguard::Device::active_link()?.ok_or(io::ErrorKind::NotConnected)?;
        if link.engine != crate::gotatun_node::EngineKind::GotaTun || link.owner != Some(owner) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(link.ifindex)
    }

    /// Read the current MTU after proving that the shared name still holds this TUN.
    /// # Errors
    /// Reports a missing or replaced interface and malformed netlink replies.
    pub(crate) fn current_mtu(&self) -> io::Result<u16> {
        #[cfg(test)]
        if self.fake_mtu {
            return Ok(*self.mtu_updates.borrow());
        }
        crate::wireguard::Device::mtu(self.owned_ifindex()?)
    }

    /// Set the proven link's MTU and publish the same value to `GotaTun`'s packet workers.
    /// # Errors
    /// Reports a missing or replaced interface and route-netlink failures.
    pub(crate) fn set_mtu(&self, mtu: u16) -> io::Result<()> {
        #[cfg(test)]
        if self.fake_mtu {
            self.mtu_updates.send_replace(mtu);
            return Ok(());
        }
        crate::wireguard::Device::set_mtu(self.owned_ifindex()?, mtu)?;
        self.mtu_updates.send_replace(mtu);
        Ok(())
    }

    /// Keep the interface, with its addresses and routes, after this process ends (D332).
    pub(crate) fn persist(&self) -> io::Result<()> {
        TunDevice::set_persistent(self.fd.get_ref(), true)
    }

    /// The authenticated, decrypted packet delivery seam for future in-process services.
    /// Any interception belongs before the final TUN write; relay framing remains ciphertext-only.
    async fn send_packet(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        let mut packets = vec![packet];
        self.send_packets(&mut packets).await
    }

    /// Write a run of decrypted packets in order, merging what can merge, and empty `packets`.
    ///
    /// A packet larger than the MTU is dropped: `GotaTun` treats adapter errors as fatal to its
    /// packet workers, and an oversized decrypted packet cannot be delivered, but dropping it must
    /// not stop later valid traffic. Only a gone device is an error.
    async fn send_packets(&mut self, packets: &mut Vec<Packet<Ip>>) -> io::Result<()> {
        let mtu = usize::from(self.mtu.clone().get());
        let mut run = std::mem::take(&mut self.writer.run.0);
        run.extend(
            packets
                .drain(..)
                .map(Packet::into_bytes)
                .filter(|packet| packet.len() <= mtu),
        );
        let written = self.writer.write(&run).await;
        run.clear();
        self.writer.run.0 = run;
        written
    }

    /// Read the next decodable frame from the host stack.
    ///
    /// `GotaTun` treats any error from here as the TUN being deleted and stops all outbound
    /// traffic for good, and it counts `InvalidData`, which every decode refusal uses, among those.
    /// Anything on the host that can write a raw packet to a mesh route can produce a frame this
    /// adapter refuses (#260 J143 P2-1). So a refused frame is dropped and counted, as the kernel
    /// would drop a malformed packet, and only EOF or a device-gone errno reaches `GotaTun`.
    async fn recv_packets(
        &mut self,
        pool: &mut PacketBufPool,
    ) -> io::Result<std::vec::IntoIter<Packet<Ip>>> {
        let mut buffer = self.read_buffer.lock().await;
        loop {
            let mut ready = self.fd.readable().await?;
            let result = ready
                .try_io(|fd| nix::unistd::read(fd.get_ref(), &mut buffer).map_err(io::Error::from));
            match result {
                Err(_) => {}
                Ok(Err(error)) if device_gone(&error).is_some() => return Err(error),
                // Any other read error concerns one frame; the next read decides again.
                Ok(Err(_)) => {
                    self.refused.fetch_add(1, Ordering::Relaxed);
                }
                Ok(Ok(0)) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(Ok(length)) => match decode_frame(&buffer[..length], self.vnet_header, pool) {
                    Ok(packets) => {
                        // Outbound-only flows must re-derive route budgets too (#489 J549 P1).
                        self.writer.endpoint_refresh.traffic();
                        return Ok(packets.into_iter());
                    }
                    Err(_) => {
                        self.refused.fetch_add(1, Ordering::Relaxed);
                    }
                },
            }
        }
    }

    fn mtu(&self) -> MtuWatcher {
        self.mtu.clone()
    }
}

impl IpSend for LinuxTun {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        self.send_packet(packet).await
    }

    async fn send_many(&mut self, packets: &mut Vec<Packet<Ip>>) -> io::Result<()> {
        self.send_packets(packets).await
    }
}

impl IpRecv for LinuxTun {
    async fn recv<'a>(
        &'a mut self,
        pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        self.recv_packets(pool).await
    }

    fn mtu(&self) -> MtuWatcher {
        self.mtu()
    }
}

/// Writes decrypted packets to the TUN in the caller's task (#260, J1122, J1129).
///
/// `GotaTun` hands over each decrypted run whole ([`IpSend::send_many`]), so the run itself is
/// the GRO batch: segments of one TCP flow become one GSO frame even when other flows' segments
/// sit between them, and a packet that cannot merge is written at once, without a timer. Each
/// frame goes to the kernel as one gather write of its header and the packets' own bytes, so no
/// payload is copied in userspace on the way (J1129). This used to be a task fed one packet at
/// a time through a 256-packet channel, because `GotaTun` only called `send`; that cost a
/// cross-thread wake per run on top of `GotaTun`'s own send queue (J1120). `GotaTun`'s queue
/// still absorbs a TUN that is slow to take frames, and its order rules decide when a run is
/// written.
#[derive(Clone)]
struct TunWriter {
    fd: Arc<AsyncFd<File>>,
    vnet_header: bool,
    /// Coalesced route-refresh wakeups, raised by host-bound writes here and by host reads in
    /// `recv_packets`.
    endpoint_refresh: Arc<crate::gotatun_node::EndpointRefreshSignal>,
    /// Reused frame plan for the run being written; each clone grows its own on first use.
    plan: Scratch<FramePlan>,
    /// Reused run of packets being written; empty between writes.
    run: Scratch<Vec<Packet<[u8]>>>,
}

/// A reusable buffer whose clones start empty, so cloning the TUN handle copies no packet data.
struct Scratch<T>(T);

impl<T: Default> Clone for Scratch<T> {
    fn clone(&self) -> Self {
        Self(T::default())
    }
}

impl<T> std::ops::Deref for Scratch<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> std::ops::DerefMut for Scratch<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl TunWriter {
    /// A writer for `fd` that signals `endpoint_refresh` after host-bound writes.
    fn new(
        fd: Arc<AsyncFd<File>>,
        vnet_header: bool,
        endpoint_refresh: Arc<crate::gotatun_node::EndpointRefreshSignal>,
    ) -> Self {
        Self {
            fd,
            vnet_header,
            endpoint_refresh,
            plan: Scratch(FramePlan::default()),
            run: Scratch(Vec::new()),
        }
    }

    /// Write `run` in order, then signal a possible endpoint change.
    /// # Errors
    /// Only a device that is gone; a frame the kernel refuses is dropped.
    async fn write(&mut self, run: &[Packet<[u8]>]) -> io::Result<()> {
        if run.is_empty() {
            return Ok(());
        }
        write_batch(&self.fd, self.vnet_header, run, &mut self.plan).await?;
        self.endpoint_refresh.traffic();
        Ok(())
    }
}

/// Most TCP flows that may each hold an open GSO frame while a run is planned. A ninth flow
/// closes the oldest open frame, so a run of many interleaved flows still writes in bounded
/// state; 8 matches the bulk flow counts the perf kit drives and costs a short linear search.
const GRO_MAX_FLOWS: usize = 8;

/// Marks the end of a frame's member list in [`FramePlan::next`].
const NO_MEMBER: usize = usize::MAX;

/// The longest header block of a GSO frame: the virtio header, then an IPv6 header (an IPv4
/// header with options never merges) and a TCP header with the most options.
const GSO_HEADER_MAX: usize = VNET_HEADER_LEN + 40 + 60;

/// A virtio header that asks nothing of the kernel, for a packet written alone.
const PLAIN_VNET_HEADER: [u8; VNET_HEADER_LEN] = [0; VNET_HEADER_LEN];

/// One TUN write being planned: a packet alone, or a GSO frame over in-order segments of one
/// TCP flow, whose members are linked through [`FramePlan::next`] from `first` to `last`.
#[derive(Clone, Copy)]
struct PlannedFrame {
    /// Index in the run of the first member, whose headers the frame carries.
    first: usize,
    /// Index of the latest member, after which the next one is linked.
    last: usize,
    members: usize,
    /// The first member's merge fields; `None` for a packet that can never merge.
    head: Option<GroSegment>,
    /// IP and TCP headers plus every member's payload so far.
    length: usize,
    /// The sequence number and IPv4 identification the next member must carry.
    next_sequence: u32,
    next_identification: u16,
    /// Payload bytes of all members, as the GSO frame's TCP payload.
    payload_len: usize,
}

/// How one run is cut into TUN writes, kept between runs so planning allocates nothing.
#[derive(Default)]
struct FramePlan {
    /// Frames in the order of their first member, which is the order they are written in.
    frames: Vec<PlannedFrame>,
    /// For each packet of the run, the index of the next member of its frame, or [`NO_MEMBER`].
    next: Vec<usize>,
    /// Frames that later segments may still join, oldest first; at most [`GRO_MAX_FLOWS`].
    open: Vec<usize>,
}

impl FramePlan {
    /// Cut `batch` into frames, in place of the previous plan.
    ///
    /// The rules keep every flow's packets in order and every packet that cannot merge in its
    /// place relative to everything before and after it; only segments of *different* TCP flows
    /// may change places, as they do in the kernel's own GRO:
    /// - A packet that cannot merge closes every open frame and goes out alone, so nothing that
    ///   arrives after it can be written before it.
    /// - A segment joins the open frame of its flow (same addresses and ports) when it continues
    ///   it exactly ([`continues_flow`], sequence, identification, size). Otherwise it closes that
    ///   frame and starts the next one, so no later segment can join the earlier frame.
    /// - A frame closes after a shorter or pushed segment, at [`GRO_MAX_SEGMENTS`] and at the IP
    ///   length limit. A pushed segment that starts a frame goes out alone.
    ///
    /// Frames are written in the order of their first member, so a frame always follows every
    /// frame that its flow closed before it.
    fn plan(&mut self, batch: &[Packet<[u8]>], vnet_header: bool) {
        self.frames.clear();
        self.open.clear();
        self.next.clear();
        self.next.resize(batch.len(), NO_MEMBER);
        for (index, packet) in batch.iter().enumerate() {
            let segment = if vnet_header {
                gro_segment(packet)
            } else {
                None
            };
            let Some(segment) = segment else {
                self.open.clear();
                self.frames
                    .push(PlannedFrame::alone(index, packet.len(), None));
                continue;
            };
            if let Some(position) = self.open.iter().position(|&frame| {
                let frame = &self.frames[frame];
                frame
                    .head
                    .is_some_and(|head| same_flow(&batch[frame.first], head, packet, segment))
            }) {
                let frame = self.open[position];
                if self.frames[frame].accepts(&batch[self.frames[frame].first], packet, segment) {
                    let planned = &mut self.frames[frame];
                    self.next[planned.last] = index;
                    planned.add(index, segment);
                    let full = planned.members == GRO_MAX_SEGMENTS
                        || planned
                            .head
                            .is_some_and(|head| segment.payload_len < head.payload_len)
                        || segment.flags & TCP_PSH != 0;
                    if full {
                        self.open.remove(position);
                    }
                    continue;
                }
                self.open.remove(position);
            }
            self.frames
                .push(PlannedFrame::alone(index, packet.len(), Some(segment)));
            if segment.flags & TCP_PSH == 0 {
                if self.open.len() == GRO_MAX_FLOWS {
                    self.open.remove(0);
                }
                self.open.push(self.frames.len() - 1);
            }
        }
    }

    /// The run indices of `frame`'s members, in order.
    fn members(&self, frame: &PlannedFrame) -> impl Iterator<Item = usize> + '_ {
        std::iter::successors(Some(frame.first), |&index| {
            Some(self.next[index]).filter(|&next| next != NO_MEMBER)
        })
    }
}

impl PlannedFrame {
    /// A frame holding only the packet at `index`, `length` bytes long.
    fn alone(index: usize, length: usize, head: Option<GroSegment>) -> Self {
        let (next_sequence, next_identification, payload_len) = head.map_or((0, 0, 0), |head| {
            (
                head.sequence
                    .wrapping_add(payload_sequence(head.payload_len)),
                head.identification.wrapping_add(1),
                head.payload_len,
            )
        });
        Self {
            first: index,
            last: index,
            members: 1,
            head,
            length,
            next_sequence,
            next_identification,
            payload_len,
        }
    }

    /// Whether `next`, a segment of this frame's flow, may join as its next member: the merged
    /// frame must re-segment into exactly the segments it was built from (see
    /// [`coalescing rules`](FramePlan::plan)).
    fn accepts(&self, first: &[u8], next: &[u8], segment: GroSegment) -> bool {
        let Some(head) = self.head else {
            return false;
        };
        self.members < GRO_MAX_SEGMENTS
            && continues_flow(first, head, next, segment)
            && segment.sequence == self.next_sequence
            && (!head.ipv4 || segment.identification == self.next_identification)
            && segment.payload_len <= head.payload_len
            && u16::try_from(self.length + segment.payload_len).is_ok()
    }

    /// Link the segment at `index` as the newest member.
    fn add(&mut self, index: usize, segment: GroSegment) {
        self.last = index;
        self.members += 1;
        self.length += segment.payload_len;
        self.payload_len += segment.payload_len;
        self.next_sequence = self
            .next_sequence
            .wrapping_add(payload_sequence(segment.payload_len));
        self.next_identification = self.next_identification.wrapping_add(1);
    }
}

/// Whether `next` belongs to the TCP flow of `first`: the same IP version, addresses and ports.
/// Unlike [`continues_flow`], other header fields may differ; such a segment ends the flow's
/// frame instead of starting a second open frame for the same flow, which could reorder it.
fn same_flow(first: &[u8], head: GroSegment, next: &[u8], segment: GroSegment) -> bool {
    if head.ipv4 != segment.ipv4 || head.ip_header_len != segment.ip_header_len {
        return false;
    }
    let addresses = if head.ipv4 { 12..20 } else { 8..40 };
    let ports = head.ip_header_len..head.ip_header_len + 4;
    first[addresses.clone()] == next[addresses] && first[ports.clone()] == next[ports]
}

/// Write one batch in order. A frame the kernel refuses is dropped, as on a congested link; only a
/// device that is gone is an error.
async fn write_batch(
    fd: &AsyncFd<File>,
    vnet_header: bool,
    batch: &[Packet<[u8]>],
    plan: &mut FramePlan,
) -> io::Result<()> {
    plan.plan(batch, vnet_header);
    for frame in &plan.frames {
        let result = if frame.members == 1 {
            write_alone(fd, vnet_header, &batch[frame.first]).await
        } else {
            match write_gso_frame(fd, batch, plan, frame).await {
                // The kernel refused the merged frame: deliver its segments one at a time.
                Err(error) if error.raw_os_error() == Some(Errno::EINVAL as i32) => {
                    write_each(fd, batch, plan, frame).await
                }
                written => written,
            }
        };
        if let Err(error) = result
            && device_gone(&error).is_some()
        {
            return Err(error);
        }
    }
    Ok(())
}

/// Write every member of `frame` as its own packet, for a merged frame the kernel refused.
async fn write_each(
    fd: &AsyncFd<File>,
    batch: &[Packet<[u8]>],
    plan: &FramePlan,
    frame: &PlannedFrame,
) -> io::Result<()> {
    for index in plan.members(frame) {
        if let Err(error) = write_alone(fd, true, &batch[index]).await
            && device_gone(&error).is_some()
        {
            return Err(error);
        }
    }
    Ok(())
}

/// Write one packet as it is, behind a plain virtio header when the TUN expects one.
async fn write_alone(fd: &AsyncFd<File>, vnet_header: bool, packet: &[u8]) -> io::Result<()> {
    if vnet_header {
        write_frame(
            fd,
            &[IoSlice::new(&PLAIN_VNET_HEADER), IoSlice::new(packet)],
        )
        .await
    } else {
        write_frame(fd, &[IoSlice::new(packet)]).await
    }
}

/// Write `frame` as one GSO frame: its header block, then each member's payload straight from
/// the decrypted packet buffers.
async fn write_gso_frame(
    fd: &AsyncFd<File>,
    batch: &[Packet<[u8]>],
    plan: &FramePlan,
    frame: &PlannedFrame,
) -> io::Result<()> {
    let head = frame
        .head
        .ok_or_else(|| invalid_tun("GSO frame without a TCP segment"))?;
    let mut header = [0_u8; GSO_HEADER_MAX];
    let last_flags = batch[frame.last][head.ip_header_len + 13];
    let header_len = gso_header(
        &batch[frame.first],
        head,
        last_flags,
        frame.payload_len,
        &mut header,
    )?;
    let mut parts = [IoSlice::new(&[]); GRO_MAX_SEGMENTS + 1];
    parts[0] = IoSlice::new(&header[..header_len]);
    let mut count = 1;
    for index in plan.members(frame) {
        let payload = batch[index]
            .get(head.header_len..)
            .ok_or_else(|| invalid_tun("GRO segment is shorter than the frame's headers"))?;
        parts[count] = IoSlice::new(payload);
        count += 1;
    }
    write_frame(fd, &parts[..count]).await
}

/// Write `parts` as one TUN frame with a single gather write, so the kernel copies each part
/// straight from its buffer.
async fn write_frame(fd: &AsyncFd<File>, parts: &[IoSlice<'_>]) -> io::Result<()> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    loop {
        let mut ready = fd.writable().await?;
        match ready.try_io(|fd| {
            let mut file = fd.get_ref();
            file.write_vectored(parts)
        }) {
            Err(_) => {}
            Ok(Err(error)) => return Err(error),
            Ok(Ok(written)) if written == length => return Ok(()),
            Ok(Ok(_)) => return Err(io::ErrorKind::WriteZero.into()),
        }
    }
}

/// The TUN write errors after which the device takes no more packets, as `GotaTun` judges them.
fn device_gone(error: &io::Error) -> Option<Errno> {
    let errno = Errno::from_raw(error.raw_os_error()?);
    matches!(errno, Errno::EBADF | Errno::EBADFD | Errno::ENODEV).then_some(errno)
}

/// The fields of one decrypted TCP segment that decide whether it can join a GSO frame.
#[derive(Clone, Copy)]
struct GroSegment {
    ipv4: bool,
    ip_header_len: usize,
    /// IP and TCP headers together.
    header_len: usize,
    payload_len: usize,
    sequence: u32,
    /// The IPv4 identification; zero for IPv6, which has none outside a fragment header.
    identification: u16,
    flags: u8,
}

/// A segment the writer may merge: TCP over IPv4 without options or fragmentation, or over IPv6
/// without extension headers, carrying payload, with only ACK and PSH set. SYN, FIN, RST, URG,
/// ECE and CWR change connection state or carry congestion signals, so those go out alone.
fn gro_segment(packet: &[u8]) -> Option<GroSegment> {
    let (ipv4, ip_header_len, total_len, protocol) = match packet.first()? >> 4 {
        4 if packet.len() >= 20 && packet[0] & 0x0f == 5 => {
            // A merged frame gets a fresh header checksum, so a bad one must not merge: alone, the
            // segment reaches the kernel's IP input, which drops it (#260 J143 P3-2).
            if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0
                || internet_checksum(&[&packet[..20]]) != 0
            {
                return None;
            }
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            (true, 20, total, packet[9])
        }
        6 if packet.len() >= 40 => {
            let total = 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            (false, 40, total, packet[6])
        }
        _ => return None,
    };
    if protocol != 6 || total_len != packet.len() {
        return None;
    }
    let tcp = &packet[ip_header_len..];
    let tcp_header_len = usize::from(*tcp.get(12)? >> 4) * 4;
    if tcp_header_len < 20 || tcp_header_len >= tcp.len() {
        return None;
    }
    let flags = tcp[13];
    if flags & !(TCP_ACK | TCP_PSH) != 0 || flags & TCP_ACK == 0 {
        return None;
    }
    Some(GroSegment {
        ipv4,
        ip_header_len,
        header_len: ip_header_len + tcp_header_len,
        payload_len: tcp.len() - tcp_header_len,
        sequence: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        identification: if ipv4 {
            u16::from_be_bytes([packet[4], packet[5]])
        } else {
            0
        },
        flags,
    })
}

/// Whether `next` carries `first`'s flow with every header byte that re-segmentation copies from
/// the first segment equal. Re-segmentation rewrites only the IP lengths, the IPv4 identification
/// (the caller checks it counts up) and header checksum, the sequence number, PSH and the TCP
/// checksum. This covers what the kernel's own GRO compares (TOS or traffic class and flow label,
/// TTL or hop limit, the IPv4 flags, addresses, ports, acknowledgement, data offset, window and
/// options) plus the urgent pointer, so differing ECN marks or a window update never merge.
fn continues_flow(first: &[u8], head: GroSegment, next: &[u8], segment: GroSegment) -> bool {
    if head.ipv4 != segment.ipv4 || head.header_len != segment.header_len {
        return false;
    }
    // IPv4: TOS; flags, fragment offset, TTL and protocol; addresses. IPv6: version, traffic
    // class and flow label; next header, hop limit and addresses.
    let ip_matches = if head.ipv4 {
        first[1] == next[1] && first[6..10] == next[6..10] && first[12..20] == next[12..20]
    } else {
        first[..4] == next[..4] && first[6..40] == next[6..40]
    };
    let tcp = head.ip_header_len;
    ip_matches
        && first[tcp..tcp + 4] == next[tcp..tcp + 4]
        && first[tcp + 8..tcp + 13] == next[tcp + 8..tcp + 13]
        && first[tcp + 14..tcp + 16] == next[tcp + 14..tcp + 16]
        && first[tcp + 18..head.header_len] == next[tcp + 18..head.header_len]
}

/// A segment payload fits in one IP packet, so its length always fits the sequence space.
fn payload_sequence(payload_len: usize) -> u32 {
    u32::try_from(payload_len).unwrap_or(u32::MAX)
}

/// Lay out the header block of a virtio GSO frame into `out` and return its length: the virtio
/// header, then the first segment's headers with the lengths, the IPv4 header checksum and the
/// last segment's PSH updated. The members' payloads (`payload_len` bytes in all) follow it in
/// the same write. The TCP checksum holds the pseudo-header sum for the kernel to complete
/// (`NEEDS_CSUM`), as for any GSO frame; `WireGuard` already authenticated every payload.
fn gso_header(
    first: &[u8],
    head: GroSegment,
    last_flags: u8,
    payload_len: usize,
    out: &mut [u8; GSO_HEADER_MAX],
) -> io::Result<usize> {
    let field =
        |value: usize| u16::try_from(value).map_err(|_| invalid_tun("GSO frame is too large"));
    let header_end = VNET_HEADER_LEN + head.header_len;
    let headers = first
        .get(..head.header_len)
        .ok_or_else(|| invalid_tun("GRO segment is shorter than its headers"))?;
    let block = out
        .get_mut(..header_end)
        .ok_or_else(|| invalid_tun("GSO headers are too long"))?;
    block[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
    block[1] = if head.ipv4 {
        VIRTIO_NET_HDR_GSO_TCPV4
    } else {
        VIRTIO_NET_HDR_GSO_TCPV6
    };
    block[2..4].copy_from_slice(&field(head.header_len)?.to_ne_bytes());
    block[4..6].copy_from_slice(&field(head.payload_len)?.to_ne_bytes());
    block[6..8].copy_from_slice(&field(head.ip_header_len)?.to_ne_bytes());
    block[8..10].copy_from_slice(&16_u16.to_ne_bytes());
    block[VNET_HEADER_LEN..].copy_from_slice(headers);
    let length = head.header_len + payload_len;
    let packet = &mut block[VNET_HEADER_LEN..];
    let tcp = head.ip_header_len;
    packet[tcp + 13] |= last_flags & TCP_PSH;
    let transport_len = length - tcp;
    let pseudo_sum = if head.ipv4 {
        packet[2..4].copy_from_slice(&field(length)?.to_be_bytes());
        packet[10..12].fill(0);
        let checksum = internet_checksum(&[&packet[..20]]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        let mut pseudo = [0_u8; 12];
        pseudo[..8].copy_from_slice(&packet[12..20]);
        pseudo[9] = 6;
        pseudo[10..12].copy_from_slice(&field(transport_len)?.to_be_bytes());
        !internet_checksum(&[&pseudo])
    } else {
        packet[4..6].copy_from_slice(&field(transport_len)?.to_be_bytes());
        let mut pseudo = [0_u8; 40];
        pseudo[..32].copy_from_slice(&packet[8..40]);
        pseudo[34..36].copy_from_slice(&field(transport_len)?.to_be_bytes());
        pseudo[39] = 6;
        !internet_checksum(&[&pseudo])
    };
    packet[tcp + 16..tcp + 18].copy_from_slice(&pseudo_sum.to_be_bytes());
    Ok(header_end)
}

fn rootless_tun_error(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::PermissionDenied {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "creating the mesh TUN requires CAP_NET_ADMIN; rootless mode today supports only infraternal agent own traffic through the local proxy",
        )
    } else {
        error
    }
}

/// Turn one frame read from the TUN into the IP packets `GotaTun` encrypts: a plain packet as
/// it is, a packet whose checksum the kernel left partial with that checksum completed, and a
/// TSO frame cut into its segments. Every packet lands in a buffer `GotaTun` can encrypt in place.
/// # Errors
/// `InvalidData` for any frame this adapter refuses; the caller drops and counts it.
fn decode_frame(
    frame: &[u8],
    vnet_header: bool,
    pool: &PacketBufPool,
) -> io::Result<Vec<Packet<Ip>>> {
    if !vnet_header {
        return Ok(vec![packet_from_pool(frame, pool)?]);
    }
    if frame.len() < VNET_HEADER_LEN {
        return Err(invalid_tun("truncated virtio network header"));
    }
    let header = &frame[..VNET_HEADER_LEN];
    let flags = header[0];
    let raw_gso_type = header[1];
    let gso_type = raw_gso_type & !0x80;
    let header_len = usize::from(u16::from_ne_bytes([header[2], header[3]]));
    let gso_size = usize::from(u16::from_ne_bytes([header[4], header[5]]));
    let csum_start = usize::from(u16::from_ne_bytes([header[6], header[7]]));
    let csum_offset = usize::from(u16::from_ne_bytes([header[8], header[9]]));
    if flags & !0x07 != 0 || flags & 0x04 != 0 || flags & 0x03 == 0x03 {
        return Err(invalid_tun("unsupported virtio network header flags"));
    }
    let packet = &frame[VNET_HEADER_LEN..];
    match gso_type {
        0 => {
            if raw_gso_type & 0x80 != 0 || gso_size != 0 {
                return Err(invalid_tun("invalid metadata for a non-GSO packet"));
            }
            // One copy, straight into the pool buffer GotaTun encrypts in place; the partial
            // checksum is completed there (J1129: this used to copy the packet twice).
            let details = ip_details(packet)?;
            let mut decoded = pool.get();
            let buffer = decoded.buf_mut();
            buffer.clear();
            buffer.extend_from_slice(&packet[..details.total_len]);
            if flags & 0x01 != 0 {
                complete_partial_checksum(buffer, details, csum_start, csum_offset)?;
            }
            Ok(vec![
                decoded
                    .try_into_ip()
                    .map_err(|error| invalid_tun_owned(error.to_string()))?,
            ])
        }
        1 | 4 => segment_tcp(
            packet,
            gso_type == 1,
            header_len,
            gso_size,
            flags & 0x01 != 0,
            csum_start,
            csum_offset,
        ),
        _ => Err(invalid_tun("unsupported TUN GSO type")),
    }
}

#[derive(Clone, Copy)]
struct IpDetails {
    version: u8,
    ip_header_len: usize,
    transport_offset: usize,
    total_len: usize,
    protocol: u8,
    fragmented: bool,
}

fn ip_details(packet: &[u8]) -> io::Result<IpDetails> {
    let version = packet
        .first()
        .map(|first| first >> 4)
        .ok_or_else(|| invalid_tun("empty IP packet"))?;
    match version {
        4 => {
            if packet.len() < 20 {
                return Err(invalid_tun("truncated IPv4 header"));
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            let fragment = u16::from_be_bytes([packet[6], packet[7]]);
            if header_len < 20
                || header_len > packet.len()
                || total_len < header_len
                || total_len > packet.len()
            {
                return Err(invalid_tun("invalid IPv4 lengths"));
            }
            Ok(IpDetails {
                version,
                ip_header_len: header_len,
                transport_offset: header_len,
                total_len,
                protocol: packet[9],
                fragmented: fragment & 0x3fff != 0,
            })
        }
        6 => {
            if packet.len() < 40 {
                return Err(invalid_tun("truncated IPv6 header"));
            }
            let total_len = 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if total_len > packet.len() {
                return Err(invalid_tun("invalid IPv6 length"));
            }
            let mut protocol = packet[6];
            let mut transport_offset = 40;
            let mut fragmented = false;
            loop {
                let extension_len = match protocol {
                    0 | 43 | 60 | 135 | 139 | 140 => {
                        if transport_offset + 2 > total_len {
                            return Err(invalid_tun("truncated IPv6 extension header"));
                        }
                        (usize::from(packet[transport_offset + 1]) + 1) * 8
                    }
                    44 => {
                        fragmented = true;
                        8
                    }
                    51 => {
                        if transport_offset + 2 > total_len {
                            return Err(invalid_tun("truncated IPv6 authentication header"));
                        }
                        (usize::from(packet[transport_offset + 1]) + 2) * 4
                    }
                    _ => break,
                };
                let next = *packet
                    .get(transport_offset)
                    .ok_or_else(|| invalid_tun("truncated IPv6 extension header"))?;
                let next_offset = transport_offset
                    .checked_add(extension_len)
                    .ok_or_else(|| invalid_tun("IPv6 extension length overflow"))?;
                if extension_len == 0 || next_offset > total_len {
                    return Err(invalid_tun("invalid IPv6 extension length"));
                }
                protocol = next;
                transport_offset = next_offset;
            }
            Ok(IpDetails {
                version,
                ip_header_len: 40,
                transport_offset,
                total_len,
                protocol,
                fragmented,
            })
        }
        _ => Err(invalid_tun("unsupported IP version")),
    }
}

fn complete_partial_checksum(
    packet: &mut [u8],
    details: IpDetails,
    csum_start: usize,
    csum_offset: usize,
) -> io::Result<()> {
    if csum_start != details.transport_offset || details.fragmented {
        return Err(invalid_tun("invalid partial checksum start"));
    }
    let expected_offset = match details.protocol {
        6 => 16,
        17 => 6,
        _ => return Err(invalid_tun("unsupported partial checksum protocol")),
    };
    if csum_offset != expected_offset {
        return Err(invalid_tun("invalid partial checksum offset"));
    }
    recompute_transport_checksum(packet, details, csum_start, csum_offset)?;
    recompute_ipv4_checksum(packet, details);
    Ok(())
}

#[derive(Clone, Copy)]
struct TcpSegmentation {
    details: IpDetails,
    ipv4: bool,
    tcp_offset: usize,
    header_len: usize,
    payload_len: usize,
    segment_payload_len: usize,
    sequence: u32,
    identification: u16,
}

fn segment_tcp(
    packet: &[u8],
    ipv4: bool,
    header_len: usize,
    segment_payload_len: usize,
    needs_checksum: bool,
    csum_start: usize,
    csum_offset: usize,
) -> io::Result<Vec<Packet<Ip>>> {
    if segment_payload_len == 0 {
        return Err(invalid_tun("TCP GSO size must be nonzero"));
    }
    let details = ip_details(packet)?;
    if (details.version == 4) != ipv4 || details.protocol != 6 || details.fragmented {
        return Err(invalid_tun("TCP GSO metadata does not match the IP packet"));
    }
    let tcp_offset = details.transport_offset;
    let tcp_bytes = packet
        .get(tcp_offset..details.total_len)
        .ok_or_else(|| invalid_tun("truncated TCP packet"))?;
    if tcp_bytes.len() < 20 {
        return Err(invalid_tun("truncated TCP header"));
    }
    let tcp_header_len = usize::from(tcp_bytes[12] >> 4) * 4;
    if tcp_header_len < 20 || tcp_header_len > tcp_bytes.len() {
        return Err(invalid_tun("invalid TCP data offset"));
    }
    let packet_header_len = tcp_offset + tcp_header_len;
    if header_len != packet_header_len {
        return Err(invalid_tun("invalid TCP GSO header length"));
    }
    if needs_checksum && (csum_start != tcp_offset || csum_offset != 16) {
        return Err(invalid_tun("invalid TCP GSO checksum metadata"));
    }
    let payload_len = details.total_len - packet_header_len;
    let sequence = u32::from_be_bytes(
        packet[tcp_offset + 4..tcp_offset + 8]
            .try_into()
            .map_err(|_| invalid_tun("invalid TCP sequence number"))?,
    );
    let identification = if ipv4 {
        u16::from_be_bytes([packet[4], packet[5]])
    } else {
        0
    };
    segment_tcp_packets(
        packet,
        TcpSegmentation {
            details,
            ipv4,
            tcp_offset,
            header_len: packet_header_len,
            payload_len,
            segment_payload_len,
            sequence,
            identification,
        },
    )
}

/// Build TCP segments in one allocation with independent writable space after each IP packet.
fn segment_tcp_packets(packet: &[u8], plan: TcpSegmentation) -> io::Result<Vec<Packet<Ip>>> {
    let segment_count = plan.payload_len.max(1).div_ceil(plan.segment_payload_len);
    let output_capacity = (plan.header_len + TCP_SEGMENT_TAILROOM)
        .checked_mul(segment_count)
        .and_then(|headers| headers.checked_add(plan.payload_len))
        .ok_or_else(|| invalid_tun("TCP GSO packet size overflow"))?;
    let mut output = BytesMut::with_capacity(output_capacity);
    let mut packets = Vec::with_capacity(segment_count);
    let mut payload_offset = 0;
    for index in 0..segment_count {
        let current_payload_len = plan
            .payload_len
            .saturating_sub(payload_offset)
            .min(plan.segment_payload_len);
        append_tcp_segment(
            &mut output,
            packet,
            plan,
            index,
            payload_offset,
            current_payload_len,
        )?;
        // Split the capacity past the IP length without initializing or copying the suffix.
        // The transport can fill it without reaching the next segment.
        let rest = output.split_off(output.len() + TCP_SEGMENT_TAILROOM);
        let segment = std::mem::replace(&mut output, rest);
        let packet = Packet::from_bytes(segment)
            .try_into_ip()
            .map_err(|error| invalid_tun_owned(error.to_string()))?;
        packets.push(packet);
        payload_offset += current_payload_len;
    }
    Ok(packets)
}

/// Copy and repair one segment in the current window of the output allocation.
fn append_tcp_segment(
    output: &mut BytesMut,
    packet: &[u8],
    plan: TcpSegmentation,
    index: usize,
    payload_offset: usize,
    payload_len: usize,
) -> io::Result<()> {
    output.extend_from_slice(&packet[..plan.header_len]);
    if payload_len != 0 {
        output.extend_from_slice(
            &packet
                [plan.header_len + payload_offset..plan.header_len + payload_offset + payload_len],
        );
    }
    let segment = &mut output[..];
    let sequence_offset =
        u32::try_from(payload_offset).map_err(|_| invalid_tun("TCP sequence offset overflow"))?;
    segment[plan.tcp_offset + 4..plan.tcp_offset + 8]
        .copy_from_slice(&plan.sequence.wrapping_add(sequence_offset).to_be_bytes());
    let segment_count = plan.payload_len.max(1).div_ceil(plan.segment_payload_len);
    // As the kernel's own TCP segmentation does: FIN and PSH stay on the last segment, and CWR
    // only on the first, so a receiver sees one congestion-window reduction per burst.
    if index + 1 != segment_count {
        segment[plan.tcp_offset + 13] &= !(TCP_FIN | TCP_PSH);
    }
    if index > 0 {
        segment[plan.tcp_offset + 13] &= !TCP_CWR;
    }
    if plan.ipv4 {
        let total = u16::try_from(segment.len())
            .map_err(|_| invalid_tun("IPv4 TSO segment is too large"))?;
        segment[2..4].copy_from_slice(&total.to_be_bytes());
        let identification_offset =
            u16::try_from(index).map_err(|_| invalid_tun("IPv4 TSO segment count overflow"))?;
        segment[4..6].copy_from_slice(
            &plan
                .identification
                .wrapping_add(identification_offset)
                .to_be_bytes(),
        );
    } else {
        let payload = u16::try_from(segment.len() - 40)
            .map_err(|_| invalid_tun("IPv6 TSO segment is too large"))?;
        segment[4..6].copy_from_slice(&payload.to_be_bytes());
    }
    recompute_transport_checksum(
        segment,
        IpDetails {
            total_len: segment.len(),
            ..plan.details
        },
        plan.tcp_offset,
        16,
    )?;
    recompute_ipv4_checksum(
        segment,
        IpDetails {
            total_len: segment.len(),
            ..plan.details
        },
    );
    Ok(())
}

fn recompute_transport_checksum(
    packet: &mut [u8],
    details: IpDetails,
    transport_offset: usize,
    checksum_offset: usize,
) -> io::Result<()> {
    let transport_len = details
        .total_len
        .checked_sub(transport_offset)
        .ok_or_else(|| invalid_tun("invalid transport length"))?;
    let checksum_start = transport_offset
        .checked_add(checksum_offset)
        .ok_or_else(|| invalid_tun("checksum offset overflow"))?;
    if checksum_start + 2 > details.total_len || details.total_len > packet.len() {
        return Err(invalid_tun("checksum field exceeds packet"));
    }
    packet[checksum_start..checksum_start + 2].fill(0);
    let checksum = if details.version == 4 {
        let length =
            u16::try_from(transport_len).map_err(|_| invalid_tun("IPv4 transport is too large"))?;
        let mut pseudo = [0_u8; 12];
        pseudo[..4].copy_from_slice(&packet[12..16]);
        pseudo[4..8].copy_from_slice(&packet[16..20]);
        pseudo[9] = details.protocol;
        pseudo[10..12].copy_from_slice(&length.to_be_bytes());
        internet_checksum(&[&pseudo, &packet[transport_offset..details.total_len]])
    } else {
        let length =
            u32::try_from(transport_len).map_err(|_| invalid_tun("IPv6 transport is too large"))?;
        let mut pseudo = [0_u8; 40];
        pseudo[..32].copy_from_slice(&packet[8..40]);
        pseudo[32..36].copy_from_slice(&length.to_be_bytes());
        pseudo[39] = details.protocol;
        internet_checksum(&[&pseudo, &packet[transport_offset..details.total_len]])
    };
    let checksum = if details.protocol == 17 && checksum == 0 {
        u16::MAX
    } else {
        checksum
    };
    packet[checksum_start..checksum_start + 2].copy_from_slice(&checksum.to_be_bytes());
    Ok(())
}

fn recompute_ipv4_checksum(packet: &mut [u8], details: IpDetails) {
    if details.version != 4 || details.ip_header_len < 20 || details.ip_header_len > packet.len() {
        return;
    }
    packet[10..12].fill(0);
    let checksum = internet_checksum(&[&packet[..details.ip_header_len]]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
}

/// The Internet checksum (RFC 1071) of `parts`: the complement of their one's-complement sum of
/// 16-bit big-endian words, each part padded with a zero byte to an even length on its own (every
/// caller passes even-length parts before the last one, so this equals the sum over their
/// concatenation).
///
/// The sender runs this over every byte it sends (J1120: 2.4% of engine cycles), so it adds
/// 32-bit little-endian words into a 64-bit accumulator, which the compiler vectorises, instead
/// of one byte-swapped 16-bit word at a time. That gives the same result: 2^16 is 1 modulo
/// 2^16 - 1, so a 32-bit word adds the same as its two halves, and the one's-complement sum is
/// independent of byte order (RFC 1071 §2(B)), so the little-endian sum only needs one swap at
/// the end. 64 KiB of 32-bit words stay far below 2^64, so the accumulator cannot overflow.
fn internet_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0_u64;
    for bytes in parts {
        let (words, rest) = bytes.as_chunks::<4>();
        sum += words
            .iter()
            .map(|word| u64::from(u32::from_le_bytes(*word)))
            .sum::<u64>();
        let (pair, last) = rest.as_chunks::<2>();
        if let [pair] = pair {
            sum += u64::from(u16::from_le_bytes(*pair));
        }
        if let [last] = last {
            sum += u64::from(u16::from_le_bytes([*last, 0]));
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let folded = u16::try_from(sum).unwrap_or(u16::MAX);
    !folded.swap_bytes()
}

fn packet_from_pool(bytes: &[u8], pool: &PacketBufPool) -> io::Result<Packet<Ip>> {
    let mut packet = pool.get();
    packet.buf_mut().clear();
    packet.buf_mut().extend_from_slice(bytes);
    packet
        .try_into_ip()
        .map_err(|error| invalid_tun_owned(error.to_string()))
}

fn invalid_tun(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn invalid_tun_owned(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
/// Tests for TUN packet framing, checksums and run writes.
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::{
        FramePlan, GRO_MAX_FLOWS, GRO_MAX_SEGMENTS, GSO_HEADER_MAX, LinuxTun, TCP_ACK, TCP_PSH,
        TCP_SEGMENT_TAILROOM, decode_frame, gro_segment, gso_header, internet_checksum, ip_details,
        recompute_ipv4_checksum, recompute_transport_checksum,
    };
    use bytes::BytesMut;
    use gotatun::{
        noise::{Tunn, TunnResult, index_table::IndexTable, rate_limiter::RateLimiter},
        packet::{Ip, Packet, PacketBufPool, WgData, WgKind},
        tun::{IpSend, MtuWatcher},
        udp::{
            UdpSend,
            socket::{SockOpt, UdpSocket},
        },
        x25519,
    };
    use std::{
        io::Read as _,
        os::{
            fd::OwnedFd,
            unix::net::{UnixDatagram, UnixStream},
        },
        sync::Arc,
        time::Duration,
    };

    /// A zero-filled IPv4 UDP packet of `length` bytes, with only its lengths and TTL set.
    fn ipv4_packet(length: usize) -> Packet<Ip> {
        let mut bytes = vec![0; length];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&u16::try_from(length).unwrap().to_be_bytes());
        bytes[8] = 64;
        bytes[9] = 17;
        Packet::from_bytes(bytes::BytesMut::from(bytes.as_slice()))
            .try_into_ip()
            .unwrap()
    }

    /// How many packets from `start` the planner puts into the first frame of `batch[start..]`.
    fn coalescible_run(batch: &[Packet<[u8]>], start: usize) -> usize {
        let mut plan = FramePlan::default();
        plan.plan(&batch[start..], true);
        plan.frames[0].members
    }

    /// Every TUN frame the planner writes for `batch`, each laid out as the kernel reads it.
    fn planned_frames(batch: &[Packet<[u8]>]) -> Vec<Vec<u8>> {
        let mut plan = FramePlan::default();
        plan.plan(batch, true);
        plan.frames
            .iter()
            .map(|frame| {
                let members: Vec<_> = plan
                    .members(frame)
                    .map(|index| BytesMut::from(&batch[index][..]))
                    .collect();
                let mut bytes = Vec::new();
                if members.len() == 1 {
                    bytes.extend_from_slice(&[0; 10]);
                    bytes.extend_from_slice(&members[0]);
                } else {
                    build_gso_frame(&packets(&members), &mut bytes).unwrap();
                }
                bytes
            })
            .collect()
    }

    /// The bytes of a GSO frame over `segments`, which must be one frame's members in order.
    fn build_gso_frame(segments: &[Packet<[u8]>], frame: &mut Vec<u8>) -> std::io::Result<()> {
        let head = gro_segment(&segments[0]).unwrap();
        let last = segments.last().unwrap();
        let payload_len = segments
            .iter()
            .map(|segment| segment.len() - head.header_len)
            .sum();
        let mut header = [0; GSO_HEADER_MAX];
        let length = gso_header(
            &segments[0],
            head,
            last[head.ip_header_len + 13],
            payload_len,
            &mut header,
        )?;
        frame.clear();
        frame.extend_from_slice(&header[..length]);
        for segment in segments {
            frame.extend_from_slice(&segment[head.header_len..]);
        }
        Ok(())
    }

    fn test_tun(device: OwnedFd, vnet_header: bool) -> LinuxTun {
        LinuxTun::from_fd(device, vnet_header, Arc::default()).unwrap()
    }

    /// The frame J143 had the 6.12 kernel hand to this adapter's TUN: a raw IPv6 packet whose
    /// destination-options header claims (200 + 1) × 8 = 1,608 bytes while 8 are present, behind an
    /// all-zero virtio header.
    fn truncated_destination_options_frame() -> Vec<u8> {
        let mut frame = vec![0_u8; 10 + 40 + 8];
        let packet = &mut frame[10..];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&8_u16.to_be_bytes());
        packet[6] = 60;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&[0xfd, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        packet[24..40].copy_from_slice(&[0xfd, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        packet[40] = 59;
        packet[41] = 200;
        frame
    }

    #[tokio::test]
    async fn refused_outbound_frame_is_dropped_and_the_next_valid_frame_is_read() {
        use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};
        // A sequenced-packet pair keeps frame boundaries, as a TUN does, and reads EOF once the
        // kernel's side closes.
        let (kernel, device) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        )
        .unwrap();
        let mut tun = test_tun(device, true);
        let bad = truncated_destination_options_frame();
        assert!(
            decode_frame(&bad, true, &PacketBufPool::new(1)).is_err(),
            "the fixture is a frame the adapter refuses"
        );
        let good = ipv4_packet(20).into_bytes().to_vec();
        let mut good_frame = vec![0_u8; 10];
        good_frame.extend_from_slice(&good);
        nix::unistd::write(&kernel, &bad).unwrap();
        nix::unistd::write(&kernel, &good_frame).unwrap();

        let mut pool = PacketBufPool::new(4);
        let packets: Vec<_> = match tun.recv_packets(&mut pool).await {
            Ok(packets) => packets.map(|packet| packet.into_bytes().to_vec()).collect(),
            Err(error) => panic!("a refused frame must not end GotaTun's TUN reader: {error:?}"),
        };
        assert_eq!(packets, [good]);
        assert_eq!(tun.refused.load(std::sync::atomic::Ordering::Relaxed), 1);

        drop(kernel);
        let closed = tun.recv_packets(&mut pool).await.map(|_| ()).unwrap_err();
        assert_eq!(closed.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    /// A decrypted packet larger than the MTU is dropped, and the next valid packet is still
    /// written: an adapter error would stop `GotaTun`'s receive path for good.
    #[tokio::test]
    async fn oversized_decrypted_packet_does_not_stop_the_next_valid_send() {
        let (mut reader, writer) = UnixStream::pair().unwrap();
        writer.set_nonblocking(true).unwrap();
        let mut tun = test_tun(writer.into(), false);

        assert!(
            tun.send_packet(ipv4_packet(1381)).await.is_ok(),
            "an oversized decrypted packet should be dropped without stopping GotaTun"
        );
        let expected = ipv4_packet(20).into_bytes().to_vec();
        tun.send_packet(ipv4_packet(20)).await.unwrap();

        // The write happened in this task; read it off the runtime thread anyway.
        let length = expected.len();
        let actual = tokio::task::spawn_blocking(move || {
            let mut actual = vec![0; length];
            reader.read_exact(&mut actual).unwrap();
            actual
        })
        .await
        .unwrap();
        assert_eq!(actual, expected);
    }

    /// One TCP segment with valid checksums, 40000 -> 443 on the documentation addresses, with a
    /// payload that continues the flow's byte stream at `sequence`.
    fn tcp_segment(ipv4: bool, sequence: u32, payload_len: usize, flags: u8, id: u16) -> BytesMut {
        let tcp = if ipv4 { 20 } else { 40 };
        let mut packet = vec![0_u8; tcp + 20 + payload_len];
        if ipv4 {
            packet[0] = 0x45;
            let length = u16::try_from(packet.len()).unwrap();
            packet[2..4].copy_from_slice(&length.to_be_bytes());
            packet[4..6].copy_from_slice(&id.to_be_bytes());
            packet[6] = 0x40;
            packet[8] = 64;
            packet[9] = 6;
            packet[12..16].copy_from_slice(&[10, 1, 0, 1]);
            packet[16..20].copy_from_slice(&[10, 1, 0, 2]);
        } else {
            packet[0] = 0x60;
            let length = u16::try_from(packet.len() - 40).unwrap();
            packet[4..6].copy_from_slice(&length.to_be_bytes());
            packet[6] = 6;
            packet[7] = 64;
            packet[8..24]
                .copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            packet[24..40]
                .copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        }
        packet[tcp..tcp + 2].copy_from_slice(&40000_u16.to_be_bytes());
        packet[tcp + 2..tcp + 4].copy_from_slice(&443_u16.to_be_bytes());
        packet[tcp + 4..tcp + 8].copy_from_slice(&sequence.to_be_bytes());
        packet[tcp + 8..tcp + 12].copy_from_slice(&7_u32.to_be_bytes());
        packet[tcp + 12] = 0x50;
        packet[tcp + 13] = flags;
        packet[tcp + 14..tcp + 16].copy_from_slice(&1024_u16.to_be_bytes());
        for (index, byte) in packet[tcp + 20..].iter_mut().enumerate() {
            *byte = u8::try_from((usize::try_from(sequence).unwrap() + index) % 251).unwrap();
        }
        let details = ip_details(&packet).unwrap();
        recompute_transport_checksum(&mut packet, details, tcp, 16).unwrap();
        recompute_ipv4_checksum(&mut packet, details);
        BytesMut::from(packet.as_slice())
    }

    fn packets(segments: &[BytesMut]) -> Vec<Packet<[u8]>> {
        segments.iter().cloned().map(Packet::from_bytes).collect()
    }

    fn flow(ipv4: bool, count: u32) -> Vec<BytesMut> {
        (0..count)
            .map(|index| {
                let flags = if index + 1 == count {
                    TCP_ACK | TCP_PSH
                } else {
                    TCP_ACK
                };
                let id = 37 + u16::try_from(index).unwrap();
                tcp_segment(ipv4, 50_000 + 1000 * index, 1000, flags, id)
            })
            .collect()
    }

    #[test]
    fn gro_frame_resegments_to_the_original_segments() {
        for ipv4 in [true, false] {
            let segments = flow(ipv4, 3);
            assert_eq!(coalescible_run(&packets(&segments), 0), 3);
            let mut frame = Vec::new();
            build_gso_frame(&packets(&segments), &mut frame).unwrap();
            let ip = if ipv4 { 20 } else { 40 };
            let header =
                |offset: usize| usize::from(u16::from_ne_bytes([frame[offset], frame[offset + 1]]));
            assert_eq!(frame[0], 1, "the checksum is left partial");
            assert_eq!(frame[1], if ipv4 { 1 } else { 4 });
            assert_eq!(header(2), ip + 20);
            assert_eq!(header(4), 1000);
            assert_eq!(header(6), ip);
            assert_eq!(header(8), 16);
            let packet = &frame[10..];
            if ipv4 {
                assert_eq!(
                    internet_checksum(&[&packet[..20]]),
                    0,
                    "IPv4 header checksum"
                );
            }
            // The kernel completes the partial checksum over the TCP bytes; that must equal the
            // checksum of the merged segment computed from scratch.
            let mut full = packet.to_vec();
            let details = ip_details(&full).unwrap();
            recompute_transport_checksum(&mut full, details, ip, 16).unwrap();
            assert_eq!(
                internet_checksum(&[&packet[ip..]]).to_be_bytes(),
                full[ip + 16..ip + 18]
            );
            let pool = PacketBufPool::new(4);
            let resegmented = decode_frame(&frame, true, &pool).unwrap();
            assert_eq!(resegmented.len(), 3);
            for (packet, original) in resegmented.into_iter().zip(&segments) {
                assert_eq!(packet.into_bytes().as_ref(), original.as_ref());
            }
        }
    }

    /// IPv4 segments of one flow as a sender emits them, with consecutive identifications from 1:
    /// `(sequence, payload length, flags)` each.
    fn ipv4_run(shape: &[(u32, usize, u8)]) -> Vec<Packet<[u8]>> {
        shape
            .iter()
            .zip(1_u16..)
            .map(|(&(sequence, length, flags), id)| {
                Packet::from_bytes(tcp_segment(true, sequence, length, flags, id))
            })
            .collect()
    }

    #[test]
    fn gro_merges_only_in_sequence_segments_of_one_flow() {
        let ack = TCP_ACK;
        let pair = |second| ipv4_run(&[(0, 1000, ack), second]);
        assert_eq!(coalescible_run(&pair((1000, 1000, ack)), 0), 2);
        assert_eq!(
            coalescible_run(&pair((1001, 1000, ack)), 0),
            1,
            "a sequence gap ends the frame"
        );
        // Every header byte that re-segmentation copies from the first segment must match, and
        // the IPv4 identification must count up.
        let header_changes: [(&str, usize, &[u8]); 8] = [
            ("port", 22, &444_u16.to_be_bytes()),
            ("acknowledgement", 28, &8_u32.to_be_bytes()),
            ("ECN mark", 1, &[0x03]),
            ("don't-fragment bit", 6, &[0x00]),
            ("TTL", 8, &[63]),
            ("window", 34, &2048_u16.to_be_bytes()),
            ("urgent pointer", 38, &1_u16.to_be_bytes()),
            ("identification", 4, &5_u16.to_be_bytes()),
        ];
        for (field, offset, value) in header_changes {
            let mut run = pair((1000, 1000, ack));
            run[1][offset..offset + value.len()].copy_from_slice(value);
            // Keep the header checksum valid, so the field itself is what ends the frame.
            let details = ip_details(&run[1]).unwrap();
            recompute_ipv4_checksum(&mut run[1], details);
            assert_eq!(
                coalescible_run(&run, 0),
                1,
                "a different {field} ends the frame"
            );
        }
        assert_eq!(coalescible_run(&packets(&flow(false, 2)), 0), 2);
        for (field, offset) in [("flow label", 3), ("hop limit", 7)] {
            let mut run = packets(&flow(false, 2));
            run[1][offset] ^= 1;
            assert_eq!(
                coalescible_run(&run, 0),
                1,
                "a different IPv6 {field} ends the frame"
            );
        }
        let wrapping = packets(&[
            tcp_segment(true, u32::MAX - 999, 1000, ack, u16::MAX),
            tcp_segment(true, 0, 1000, ack, 0),
        ]);
        assert_eq!(
            coalescible_run(&wrapping, 0),
            2,
            "sequence numbers and identifications wrap"
        );
        let short = ipv4_run(&[
            (0, 1000, ack),
            (1000, 1000, ack),
            (2000, 500, ack),
            (2500, 1000, ack),
        ]);
        assert_eq!(
            coalescible_run(&short, 0),
            3,
            "a shorter segment ends the frame"
        );
        assert_eq!(coalescible_run(&short, 3), 1);
        let pushed = ipv4_run(&[
            (0, 1000, ack),
            (1000, 1000, ack | TCP_PSH),
            (2000, 1000, ack),
        ]);
        assert_eq!(
            coalescible_run(&pushed, 0),
            2,
            "a pushed segment ends the frame"
        );
        assert_eq!(
            coalescible_run(&ipv4_run(&[(0, 500, ack), (500, 1000, ack)]), 0),
            1
        );
        for state in [0x01, 0x02, 0x04, 0x20, 0x40, 0x80] {
            assert_eq!(
                coalescible_run(&pair((1000, 1000, ack | state)), 0),
                1,
                "flag {state:#x} never merges"
            );
        }
        assert_eq!(
            coalescible_run(&ipv4_run(&[(0, 0, ack), (0, 1000, ack)]), 0),
            1
        );
        let many: Vec<_> = (0..70).map(|index| (index * 1000, 1000, ack)).collect();
        assert_eq!(coalescible_run(&ipv4_run(&many), 0), GRO_MAX_SEGMENTS);
        let large: Vec<_> = (0..64).map(|index| (index * 1380, 1380, ack)).collect();
        assert_eq!(
            coalescible_run(&ipv4_run(&large), 0),
            47,
            "a frame stays within one IP packet"
        );
    }

    /// A merged frame gets a fresh IPv4 header checksum, so a segment with a bad one goes out
    /// alone for the kernel to judge (#260 J143 P3-2).
    #[test]
    fn gro_never_merges_a_bad_ipv4_header_checksum() {
        for corrupted in [0, 1] {
            let mut run = ipv4_run(&[(0, 1000, TCP_ACK), (1000, 1000, TCP_ACK)]);
            assert_eq!(coalescible_run(&run, 0), 2, "the intact pair merges");
            run[corrupted][10] ^= 0x01;
            assert_eq!(
                coalescible_run(&run, 0),
                1,
                "a bad IPv4 header checksum on segment {corrupted} never merges"
            );
        }
    }

    /// A run handed over whole is written in the caller's task: its segments merge into one GSO
    /// frame and the standalone packet behind them is written unchanged (#260, J1122).
    #[tokio::test]
    async fn send_many_merges_a_runs_segments_and_writes_a_lone_packet_unchanged() {
        let (reader, writer) = UnixDatagram::pair().unwrap();
        writer.set_nonblocking(true).unwrap();
        reader.set_nonblocking(true).unwrap();
        let mut tun = test_tun(writer.into(), true);
        let segments = flow(true, 3);
        let lone = tcp_segment(true, 90_000, 10, TCP_ACK | TCP_PSH, 9);
        let mut run = packets(&segments)
            .into_iter()
            .chain(packets(std::slice::from_ref(&lone)))
            .map(|packet| packet.try_into_ip().unwrap())
            .collect::<Vec<_>>();
        tun.send_many(&mut run).await.unwrap();
        assert!(run.is_empty());
        // Both frames are already written when `send_many` returns: no task has to run first.
        let frames = (0..2)
            .map(|_| {
                let mut frame = vec![0; 70_000];
                let length = reader.recv(&mut frame).unwrap();
                frame.truncate(length);
                frame
            })
            .collect::<Vec<_>>();
        let mut merged = Vec::new();
        build_gso_frame(&packets(&segments), &mut merged).unwrap();
        assert_eq!(frames[0], merged);
        let mut plain = vec![0; 10];
        plain.extend_from_slice(&lone);
        assert_eq!(frames[1], plain);
        assert!(
            reader.recv(&mut [0; 16]).is_err(),
            "nothing else was written"
        );
    }

    fn ipv4_tcp_frame(payload_len: usize) -> Vec<u8> {
        let mut frame = vec![0_u8; 10 + 20 + 20 + payload_len];
        frame[0] = 1;
        frame[1] = 1;
        frame[2..4].copy_from_slice(&40_u16.to_ne_bytes());
        frame[4..6].copy_from_slice(&1000_u16.to_ne_bytes());
        frame[6..8].copy_from_slice(&20_u16.to_ne_bytes());
        frame[8..10].copy_from_slice(&16_u16.to_ne_bytes());
        let packet = &mut frame[10..];
        packet[0] = 0x45;
        let packet_len = u16::try_from(packet.len()).unwrap();
        packet[2..4].copy_from_slice(&packet_len.to_be_bytes());
        packet[4..6].copy_from_slice(&37_u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[10, 1, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 1, 0, 2]);
        packet[20..22].copy_from_slice(&40000_u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
        packet[24..28].copy_from_slice(&50_000_u32.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = 0x19;
        for (index, byte) in packet[40..].iter_mut().enumerate() {
            *byte = u8::try_from(index % 251).unwrap();
        }
        frame
    }

    fn ipv6_hop_by_hop_tcp_frame(payload_len: usize) -> Vec<u8> {
        let mut frame = vec![0_u8; 10 + 40 + 8 + 20 + payload_len];
        frame[0] = 1;
        frame[1] = 4;
        frame[2..4].copy_from_slice(&68_u16.to_ne_bytes());
        frame[4..6].copy_from_slice(&1000_u16.to_ne_bytes());
        frame[6..8].copy_from_slice(&48_u16.to_ne_bytes());
        frame[8..10].copy_from_slice(&16_u16.to_ne_bytes());
        let packet = &mut frame[10..];
        packet[0] = 0x60;
        let payload_size = u16::try_from(packet.len() - 40).unwrap();
        packet[4..6].copy_from_slice(&payload_size.to_be_bytes());
        packet[6] = 0;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        packet[24..40].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        packet[40] = 6;
        packet[48..50].copy_from_slice(&40000_u16.to_be_bytes());
        packet[50..52].copy_from_slice(&443_u16.to_be_bytes());
        packet[52..56].copy_from_slice(&50_000_u32.to_be_bytes());
        packet[60] = 0x50;
        packet[61] = 0x19;
        for (index, byte) in packet[68..].iter_mut().enumerate() {
            *byte = u8::try_from(index % 251).unwrap();
        }
        frame
    }

    fn tcp_checksum_v4(packet: &[u8]) -> u16 {
        let transport_len = u16::try_from(packet.len() - 20).unwrap();
        let mut pseudo = [0_u8; 12];
        pseudo[..4].copy_from_slice(&packet[12..16]);
        pseudo[4..8].copy_from_slice(&packet[16..20]);
        pseudo[9] = 6;
        pseudo[10..12].copy_from_slice(&transport_len.to_be_bytes());
        internet_checksum(&[&pseudo, &packet[20..]])
    }

    /// Both TCP versions leave space for the complete envelope without touching nearby segments.
    #[test]
    fn tcp_segments_keep_independent_transport_tailroom() {
        let pool = PacketBufPool::new(1);
        for frame in [ipv4_tcp_frame(2300), ipv6_hop_by_hop_tcp_frame(2300)] {
            let mut packets: Vec<_> = decode_frame(&frame, true, &pool)
                .unwrap()
                .into_iter()
                .map(Packet::into_bytes)
                .collect();
            assert_eq!(packets.len(), 3);
            let original: Vec<_> = packets.iter().map(|packet| packet.to_vec()).collect();
            for packet in &mut packets {
                let bytes = packet.buf_mut();
                let capacity = bytes.len() + TCP_SEGMENT_TAILROOM;
                assert_eq!(bytes.capacity(), capacity);
                let pointer = bytes.as_ptr();
                bytes.resize(capacity, 0xef);
                assert_eq!(bytes.as_ptr(), pointer);
            }
            for (packet, expected) in packets.iter().zip(&original) {
                assert_eq!(&packet[..expected.len()], expected);
                assert_eq!(&packet[expected.len()..], &[0xef; TCP_SEGMENT_TAILROOM]);
            }
        }
    }

    /// Connect two local tunnels so the receiver can verify the encrypted UDP payloads.
    fn transport_round_trip_pair() -> (Tunn, Tunn) {
        let a = x25519::StaticSecret::from([1; 32]);
        let b = x25519::StaticSecret::from([2; 32]);
        let a_pub = x25519::PublicKey::from(&a);
        let b_pub = x25519::PublicKey::from(&b);
        let mut sender = Tunn::new(
            a,
            b_pub,
            None,
            None,
            IndexTable::from_os_rng(),
            Arc::new(RateLimiter::new(&a_pub, 100)),
        );
        let mut receiver = Tunn::new(
            b,
            a_pub,
            None,
            None,
            IndexTable::from_os_rng(),
            Arc::new(RateLimiter::new(&b_pub, 100)),
        );
        let init = sender.format_handshake_initiation(false).unwrap();
        let TunnResult::WriteToNetwork(response) =
            receiver.handle_incoming_packet(WgKind::HandshakeInit(init))
        else {
            panic!("expected a handshake response");
        };
        let TunnResult::WriteToNetwork(confirmation) = sender.handle_incoming_packet(response)
        else {
            panic!("expected a handshake confirmation");
        };
        assert!(matches!(
            receiver.handle_incoming_packet(confirmation),
            TunnResult::WriteToTunnel(packet) if packet.is_empty()
        ));
        (sender, receiver)
    }

    /// Send MTU-sized and odd TCP segments through transport reuse and the Linux UDP batch writer.
    #[tokio::test]
    async fn reused_tcp_segments_preserve_udp_lengths_and_plaintext() {
        let (mut sender, mut receiver) = transport_round_trip_pair();
        let pool = PacketBufPool::new(1);
        // Use the IPv4 datagram limit and the IPv6 loopback link MTU, less the outer headers.
        for (address, header_len, jumbo_mtu) in
            [("127.0.0.1:0", 40, 65_475), ("[::1]:0", 68, 65_456)]
        {
            let socket = UdpSocket::bind(address.parse().unwrap(), SockOpt::default()).unwrap();
            let sink = tokio::net::UdpSocket::bind(address).await.unwrap();
            let destination = sink.local_addr().unwrap();
            let mut send_buffer = <UdpSocket as UdpSend>::SendManyBuf::default();
            // Two full segments and a short one can share an ordinary UDP batch. The jumbo
            // segment fits alone and the following short segment takes the batch over budget.
            for (mtu, full_segments) in [(1420_usize, 2), (jumbo_mtu, 1)] {
                let mss = mtu - header_len;
                let odd_payload = if header_len == 40 { 9 } else { 13 };
                let payload = mss * full_segments + odd_payload;
                let mut frame = if header_len == 40 {
                    ipv4_tcp_frame(payload)
                } else {
                    ipv6_hop_by_hop_tcp_frame(payload)
                };
                frame[4..6].copy_from_slice(&u16::try_from(mss).unwrap().to_ne_bytes());
                let mut watcher = MtuWatcher::new(u16::try_from(mtu).unwrap());
                let segments = decode_frame(&frame, true, &pool).unwrap();
                assert_eq!(segments.len(), full_segments + 1);

                let mut outbound = Vec::new();
                let mut expected = Vec::new();
                for (index, segment) in segments.into_iter().enumerate() {
                    let mut segment = segment.into_bytes();
                    let length = segment.len();
                    let full = index < full_segments;
                    assert_eq!(length, if full { mtu } else { header_len + odd_payload });
                    let pointer = segment.as_ptr();
                    let mut plaintext = segment.to_vec();
                    // Dirty the entire writable suffix, then restore the logical IP length.
                    segment
                        .buf_mut()
                        .resize(length + TCP_SEGMENT_TAILROOM, 0xef);
                    segment.truncate(length);
                    plaintext.resize(if full { mtu } else { length + 15 }, 0);

                    let Some(WgKind::Data(encrypted)) =
                        sender.handle_outgoing_packet(segment, Some(&mut watcher))
                    else {
                        panic!("expected an encrypted data packet");
                    };
                    let encrypted = encrypted.into_bytes();
                    assert_eq!(encrypted.as_ptr(), pointer);
                    assert_eq!(encrypted.len(), plaintext.len() + WgData::OVERHEAD);
                    outbound.push((encrypted, destination));
                    expected.push(plaintext);
                }
                socket
                    .send_many_to(&mut send_buffer, &mut outbound)
                    .await
                    .unwrap();
                assert!(outbound.is_empty());

                let mut datagram = vec![0; 65_536];
                for plaintext in expected {
                    let (length, _) =
                        tokio::time::timeout(Duration::from_secs(5), sink.recv_from(&mut datagram))
                            .await
                            .unwrap()
                            .unwrap();
                    assert_eq!(length, plaintext.len() + WgData::OVERHEAD);
                    let WgKind::Data(encrypted) = Packet::copy_from(&datagram[..length])
                        .try_into_wg()
                        .unwrap()
                    else {
                        panic!("expected an encrypted UDP datagram");
                    };
                    let decrypted = receiver.decapsulate_with_session(encrypted).unwrap();
                    assert_eq!(&decrypted[..], plaintext);
                }
            }
        }
    }

    #[test]
    fn ipv4_tso_segments_tcp_and_repairs_lengths_sequences_and_checksums() {
        let pool = PacketBufPool::new(1);
        let packets = decode_frame(&ipv4_tcp_frame(2300), true, &pool).unwrap();
        assert_eq!(packets.len(), 3);
        let expected_lengths = [1040, 1040, 340];
        for (index, (packet, expected_len)) in packets.into_iter().zip(expected_lengths).enumerate()
        {
            let bytes = packet.into_bytes();
            assert_eq!(bytes.len(), expected_len);
            assert_eq!(
                usize::from(u16::from_be_bytes([bytes[2], bytes[3]])),
                expected_len
            );
            assert_eq!(
                u16::from_be_bytes([bytes[4], bytes[5]]),
                37 + u16::try_from(index).unwrap()
            );
            assert_eq!(
                u32::from_be_bytes(bytes[24..28].try_into().unwrap()),
                50_000 + u32::try_from(index).unwrap() * 1000
            );
            assert_eq!(internet_checksum(&[&bytes[..20]]), 0);
            assert_eq!(tcp_checksum_v4(&bytes), 0);
            if index < 2 {
                assert_eq!(bytes[33] & (0x01 | 0x08), 0);
            } else {
                assert_eq!(bytes[33] & (0x01 | 0x08), 0x01 | 0x08);
            }
        }
    }

    /// A GSO frame with ECN (virtio's GSO ECN bit) and CWR set: only the first segment keeps CWR,
    /// as the kernel's `tcp_gso_segment` leaves it (#260 J143 P3-1).
    #[test]
    fn tso_keeps_cwr_only_on_the_first_segment() {
        let pool = PacketBufPool::new(1);
        let mut frame = ipv4_tcp_frame(2300);
        frame[1] |= 0x80;
        frame[10 + 33] |= 0x80;
        let flags: Vec<u8> = decode_frame(&frame, true, &pool)
            .unwrap()
            .into_iter()
            .map(|packet| packet.into_bytes()[33])
            .collect();
        assert_eq!(flags, [0x90, 0x10, 0x19]);
    }

    #[test]
    fn ipv6_hop_by_hop_tso_segments_tcp_and_repairs_lengths_sequences_and_checksums() {
        let pool = PacketBufPool::new(1);
        let packets = decode_frame(&ipv6_hop_by_hop_tcp_frame(2300), true, &pool).unwrap();
        assert_eq!(packets.len(), 3);
        let expected_lengths = [1068, 1068, 368];
        for (index, (packet, expected_len)) in packets.into_iter().zip(expected_lengths).enumerate()
        {
            let bytes = packet.into_bytes();
            assert_eq!(bytes.len(), expected_len);
            assert_eq!(
                usize::from(u16::from_be_bytes([bytes[4], bytes[5]])),
                expected_len - 40
            );
            assert_eq!(bytes[6], 0);
            assert_eq!(bytes[40], 6);
            assert_eq!(
                u32::from_be_bytes(bytes[52..56].try_into().unwrap()),
                50_000 + u32::try_from(index).unwrap() * 1000
            );
            let transport_len = u32::try_from(bytes.len() - 48).unwrap();
            let mut pseudo = [0_u8; 40];
            pseudo[..32].copy_from_slice(&bytes[8..40]);
            pseudo[32..36].copy_from_slice(&transport_len.to_be_bytes());
            pseudo[39] = 6;
            assert_eq!(internet_checksum(&[&pseudo, &bytes[48..]]), 0);
        }
    }

    #[test]
    fn malformed_virtio_header_is_rejected_before_packet_delivery() {
        let pool = PacketBufPool::new(1);
        let mut frame = ipv4_tcp_frame(100);
        frame[0] |= 0x80;
        assert!(decode_frame(&frame, true, &pool).is_err());
    }

    /// The checksum as it was summed before J1129, one big-endian 16-bit word at a time: the
    /// reference the wide sum must match bit for bit.
    fn word_at_a_time_checksum(parts: &[&[u8]]) -> u16 {
        let mut sum = 0_u64;
        for bytes in parts {
            let (chunks, remainder) = bytes.as_chunks::<2>();
            for word in chunks {
                sum += u64::from(u16::from_be_bytes(*word));
            }
            if let [last] = remainder {
                sum += u64::from(u16::from_be_bytes([*last, 0]));
            }
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !u16::try_from(sum).unwrap()
    }

    /// A small deterministic generator, so the randomised tests replay exactly.
    struct Lcg(u64);

    impl Lcg {
        /// The next 31-bit value of the sequence.
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 33
        }

        /// A value in `0..bound`.
        fn below(&mut self, bound: usize) -> usize {
            usize::try_from(self.next()).unwrap() % bound
        }
    }

    /// The wide checksum equals the word-at-a-time one for every length, offset and fill tried
    /// (J1129).
    #[test]
    fn wide_checksum_matches_the_word_at_a_time_sum() {
        let mut random = Lcg(7);
        let data: Vec<u8> = (0..70_000)
            .map(|_| u8::try_from(random.next() & 0xff).unwrap())
            .collect();
        let pseudo = &data[..12];
        let lengths = (0..300).chain([1399, 1400, 1448, 8191, 65_535, 65_536]);
        for length in lengths {
            for offset in [0, 1, 3] {
                let bytes = &data[offset..offset + length];
                assert_eq!(
                    internet_checksum(&[bytes]),
                    word_at_a_time_checksum(&[bytes]),
                    "length {length}, offset {offset}"
                );
                assert_eq!(
                    internet_checksum(&[pseudo, bytes]),
                    word_at_a_time_checksum(&[pseudo, bytes]),
                    "pseudo header and length {length}"
                );
            }
        }
        for fill in [0x00, 0xff, 0x80, 0x01] {
            let bytes = vec![fill; 65_535];
            assert_eq!(
                internet_checksum(&[&bytes]),
                word_at_a_time_checksum(&[&bytes]),
                "every byte {fill:#x}"
            );
        }
        assert_eq!(internet_checksum(&[]), 0xffff, "an empty sum is all ones");
    }

    /// `segment` moved to source port `port`, with its TCP checksum repaired.
    fn on_port(segment: &BytesMut, port: u16) -> BytesMut {
        let mut bytes = segment.to_vec();
        let tcp = if bytes[0] >> 4 == 4 { 20 } else { 40 };
        bytes[tcp..tcp + 2].copy_from_slice(&port.to_be_bytes());
        let details = ip_details(&bytes).unwrap();
        recompute_transport_checksum(&mut bytes, details, tcp, 16).unwrap();
        BytesMut::from(bytes.as_slice())
    }

    /// Segment `index` of a 1000-byte-per-segment IPv4 flow from source port `port`.
    fn flow_segment(port: u16, index: u32, flags: u8) -> BytesMut {
        let id = 100 + u16::try_from(index).unwrap();
        on_port(&tcp_segment(true, 1000 * index, 1000, flags, id), port)
    }

    /// Segments of different flows that arrive interleaved still merge per flow, and each GSO
    /// frame re-segments into exactly its flow's segments in their order (J1129).
    #[test]
    fn interleaved_flows_merge_per_flow() {
        let ack = TCP_ACK;
        let mut batch = Vec::new();
        let mut flows = [Vec::new(), Vec::new()];
        for index in 0..3 {
            let flags = if index == 2 { ack | TCP_PSH } else { ack };
            for (flow, port) in flows.iter_mut().zip([40_000, 40_001]) {
                let segment = flow_segment(port, index, flags);
                flow.push(segment.clone());
                batch.push(segment);
            }
        }
        let frames = planned_frames(&packets(&batch));
        assert_eq!(frames.len(), 2, "one frame per flow");
        let pool = PacketBufPool::new(8);
        for (frame, flow) in frames.iter().zip(&flows) {
            let resegmented = decode_frame(frame, true, &pool).unwrap();
            let resegmented: Vec<_> = resegmented
                .into_iter()
                .map(|packet| packet.into_bytes().as_ref().to_vec())
                .collect();
            let original: Vec<_> = flow.iter().map(|segment| segment.to_vec()).collect();
            assert_eq!(resegmented, original);
        }
    }

    /// A packet that cannot merge is a barrier: what came before it is written before it, and
    /// what came after it is written after it, even for segments that could have merged.
    #[test]
    fn a_packet_that_cannot_merge_keeps_its_place() {
        let ack = TCP_ACK;
        let udp = ipv4_packet(100).into_bytes();
        let udp = BytesMut::from(udp.as_ref());
        let batch = [
            flow_segment(40_000, 0, ack),
            flow_segment(40_000, 1, ack),
            udp,
            flow_segment(40_000, 2, ack),
            flow_segment(40_000, 3, ack),
        ];
        let mut plan = FramePlan::default();
        plan.plan(&packets(&batch), true);
        let order: Vec<Vec<usize>> = plan
            .frames
            .iter()
            .map(|frame| plan.members(frame).collect())
            .collect();
        assert_eq!(order, [vec![0, 1], vec![2], vec![3, 4]]);
    }

    /// A segment of an open flow whose other headers changed (here the window) ends that frame
    /// and starts the next, so no later segment can join the earlier frame out of order.
    #[test]
    fn a_changed_header_ends_the_flows_frame_without_reordering() {
        let ack = TCP_ACK;
        let window = |segment: BytesMut| {
            let mut bytes = segment.to_vec();
            bytes[34..36].copy_from_slice(&2048_u16.to_be_bytes());
            let details = ip_details(&bytes).unwrap();
            recompute_transport_checksum(&mut bytes, details, 20, 16).unwrap();
            BytesMut::from(bytes.as_slice())
        };
        let batch = [
            flow_segment(40_000, 0, ack),
            flow_segment(40_000, 1, ack),
            window(flow_segment(40_000, 2, ack)),
            flow_segment(40_001, 0, ack),
            window(flow_segment(40_000, 3, ack)),
        ];
        let mut plan = FramePlan::default();
        plan.plan(&packets(&batch), true);
        let order: Vec<Vec<usize>> = plan
            .frames
            .iter()
            .map(|frame| plan.members(frame).collect())
            .collect();
        assert_eq!(order, [vec![0, 1], vec![2, 4], vec![3]]);
    }

    /// Up to `GRO_MAX_FLOWS` interleaved flows each keep an open frame; one more flow closes the
    /// oldest frame each time, which bounds the planner's state.
    #[test]
    fn open_frames_are_bounded_by_the_flow_limit() {
        let interleaved = |flows: u16| {
            let mut batch = Vec::new();
            for index in 0..2 {
                for flow in 0..flows {
                    batch.push(flow_segment(40_000 + flow, index, TCP_ACK));
                }
            }
            let mut plan = FramePlan::default();
            plan.plan(&packets(&batch), true);
            plan.frames.len()
        };
        let limit = u16::try_from(GRO_MAX_FLOWS).unwrap();
        assert_eq!(interleaved(limit), GRO_MAX_FLOWS, "every flow merges");
        assert_eq!(
            interleaved(limit + 1),
            2 * (GRO_MAX_FLOWS + 1),
            "one flow too many writes every segment alone"
        );
    }

    /// Random interleavings of three flows with gaps, pushes, changed headers and packets that
    /// cannot merge: every flow's packets are written in their order, every barrier in its
    /// place, every packet exactly once, and every GSO frame re-segments to its members.
    #[test]
    fn planned_frames_keep_each_flows_order_and_every_barrier() {
        let mut random = Lcg(260);
        let pool = PacketBufPool::new(64);
        for _ in 0..300 {
            let mut next_index = [0_u32; 3];
            let mut batch = Vec::new();
            let mut flow_of = Vec::new();
            for _ in 0..=random.below(80) {
                let choice = random.below(10);
                if choice == 0 {
                    let udp = ipv4_packet(60).into_bytes();
                    batch.push(BytesMut::from(udp.as_ref()));
                    flow_of.push(None);
                    continue;
                }
                let flow = choice % 3;
                if random.below(8) == 0 {
                    next_index[flow] += 1;
                }
                let flags = if random.below(12) == 0 {
                    TCP_ACK | TCP_PSH
                } else {
                    TCP_ACK
                };
                let mut segment = flow_segment(
                    40_000 + u16::try_from(flow).unwrap(),
                    next_index[flow],
                    flags,
                );
                if random.below(15) == 0 {
                    segment[1] = 0x02;
                    let details = ip_details(&segment).unwrap();
                    recompute_ipv4_checksum(&mut segment, details);
                }
                next_index[flow] += 1;
                batch.push(segment);
                flow_of.push(Some(flow));
            }
            let run = packets(&batch);
            let mut plan = FramePlan::default();
            plan.plan(&run, true);
            let written: Vec<usize> = plan
                .frames
                .iter()
                .flat_map(|frame| plan.members(frame).collect::<Vec<_>>())
                .collect();
            let mut sorted = written.clone();
            sorted.sort_unstable();
            assert_eq!(
                sorted,
                (0..batch.len()).collect::<Vec<_>>(),
                "each packet once"
            );
            for (position, &index) in written.iter().enumerate() {
                for &later in &written[position + 1..] {
                    let same_flow = flow_of[index].is_some() && flow_of[index] == flow_of[later];
                    let barrier = flow_of[index].is_none() || flow_of[later].is_none();
                    if same_flow || barrier {
                        assert!(index < later, "{index} written before {later}");
                    }
                }
            }
            for frame in planned_frames(&run) {
                if frame[1] != 0 {
                    decode_frame(&frame, true, &pool).unwrap();
                }
            }
        }
    }
}
