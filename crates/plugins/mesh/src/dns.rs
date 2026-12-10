//! Serves one node's accepted, policy-filtered mesh name snapshot on its mesh address [#266].
//!
//! A node's own snapshot contains only names it may reach. Queries from another source are treated
//! as nonexistent inside the zone, so this listener never reveals names from its broader view.
//!
//! Every query that parses gets an answer, never silence (#580, J1183): a name outside the mesh
//! zones gets `REFUSED`, so a client's stub resolver moves on at once instead of waiting out its
//! timeout. A message that parses but is not one plain question gets `FORMERR` or `NOTIMP`. Only
//! bytes that do not parse as DNS, oversized packets and response messages (which must never be
//! answered, or two resolvers could bounce replies forever) are dropped; each drop is counted in a
//! rate-limited log line that names no queried name (see [`DropLog`]).
use crate::dataplane::Config;
/// Parsed names shared by the host socket and tunnel resolvers.
pub(crate) use infraternal_mesh_node::dns::Records;
/// Name records and direct packet replies from the node DNS engine.
pub use infraternal_mesh_node::dns::response;
use infraternal_mesh_node::{
    dns::{DropReason, MAX_PACKET, QueryAction, is_protocol_error, plan_query, servfail_response},
    upstream_dns::{Exchange, Generation, Snapshot, limit_udp},
};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use std::{
    io::{self, Read as _, Write as _},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::{fd::AsFd, unix::net::UnixStream},
    sync::{Arc, Mutex, RwLock, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// The UDP port the resolver listens on. It is a high port so no privilege is
/// needed; the host's split-DNS setup sends queries for the mesh suffix here.
pub const DNS_PORT: u16 = 1053;
/// The standard DNS port used by `NetworkManager`'s split-DNS forwarding.
pub const DNS_SYSTEM_PORT: u16 = 53;
/// Maximum number of TCP DNS clients held by the resolver at once.
const TCP_CONNECTION_LIMIT: usize = 64;
/// Maximum number of TCP DNS clients held for one source address.
const TCP_SOURCE_CONNECTION_LIMIT: usize = 8;
/// Maximum time a TCP DNS client may remain idle between reads or writes.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum time from accept (or the previous complete answer) to read one whole DNS frame.
const TCP_MESSAGE_TIMEOUT: Duration = Duration::from_secs(2);
/// Malformed DNS messages are counted for the lifetime of a connection.
const TCP_MALFORMED_FRAME_LIMIT: usize = 16;
/// Maximum number of queued TCP accepts serviced before polling clients again.
const TCP_ACCEPT_BUDGET: usize = 64;
/// Shortest time between two "dropped queries" log lines. Drops in between are counted and
/// reported by the next line, so a flood of junk costs one line a minute, not one per packet.
const DROP_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Counts dropped queries and logs them at most once per [`DROP_LOG_INTERVAL`].
///
/// The first drop is logged at once, so an operator sees the problem while reproducing it.
/// Later drops inside the interval are only counted; the next line after the interval reports
/// how many there were. Both protocol workers share one log through an [`Arc`].
#[derive(Default)]
struct DropLog {
    window: Mutex<DropWindow>,
}

/// The mutable part of [`DropLog`]: when it last logged and what it has counted since.
#[derive(Default)]
struct DropWindow {
    logged_at: Option<Instant>,
    unreported: u64,
}

impl DropLog {
    /// Records one drop for `reason` and writes the log line when the interval allows it.
    fn record(&self, reason: DropReason) {
        if let Some(dropped) = self.note(Instant::now()) {
            tracing::info!(
                dropped,
                reason = reason.as_str(),
                "mesh DNS dropped queries it could not answer"
            );
        }
    }

    /// Counts one drop at `now`. Returns the number of drops to report when a line is due
    /// (this one included), or `None` while the previous line is younger than the interval.
    fn note(&self, now: Instant) -> Option<u64> {
        let mut window = self
            .window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        window.unreported += 1;
        if window
            .logged_at
            .is_some_and(|logged_at| now.saturating_duration_since(logged_at) < DROP_LOG_INTERVAL)
        {
            return None;
        }
        window.logged_at = Some(now);
        Some(std::mem::take(&mut window.unreported))
    }
}

/// Bounded state for one TCP client, including one in-flight DNS frame in each direction.
struct TcpClient {
    stream: TcpStream,
    source: SocketAddr,
    input: Vec<u8>,
    expected_message_length: Option<usize>,
    output: Vec<u8>,
    output_offset: usize,
    last_activity: Instant,
    frame_deadline: Option<Instant>,
    malformed_frames: usize,
    /// Work awaiting an upstream reply.
    pending: Option<TcpForward>,
    /// The snapshot retained only until the queued reply has been written.
    reply_snapshot: Option<Arc<Records>>,
    /// The question behind the queued reply, kept until the reply is written so a publication
    /// that retires `reply_snapshot` before any byte leaves can be answered again (#836).
    reply_request: Option<Vec<u8>>,
    /// DNS policy generation for a queued forwarded reply.
    reply_generation: Option<Generation>,
}

impl TcpClient {
    /// Reserves at most one capped DNS request frame for a newly accepted stream.
    fn new(stream: TcpStream, source: SocketAddr) -> Self {
        let now = Instant::now();
        Self {
            stream,
            source,
            input: Vec::with_capacity(MAX_PACKET + 2),
            expected_message_length: None,
            output: Vec::new(),
            output_offset: 0,
            last_activity: now,
            frame_deadline: Some(now + TCP_MESSAGE_TIMEOUT),
            malformed_frames: 0,
            pending: None,
            reply_snapshot: None,
            reply_request: None,
            reply_generation: None,
        }
    }

    /// Clears the in-flight request after it receives no local answer.
    fn clear_request(&mut self) {
        self.input.clear();
        self.expected_message_length = None;
    }

    /// Returns the earlier of the idle timeout and the whole-frame deadline.
    fn deadline(&self) -> Instant {
        let idle_deadline = self.last_activity + TCP_IDLE_TIMEOUT;
        self.frame_deadline.map_or(idle_deadline, |frame_deadline| {
            frame_deadline.min(idle_deadline)
        })
    }

    /// Reports whether this connection has exhausted either bounded wait.
    fn expired_at(&self, now: Instant) -> bool {
        self.deadline() <= now
    }
}

/// Selects the next TCP deadline, blocking indefinitely when no clients are connected.
fn tcp_poll_timeout(clients: &[TcpClient]) -> PollTimeout {
    let now = Instant::now();
    clients
        .iter()
        .map(|client| client.deadline().saturating_duration_since(now))
        .min()
        .map_or(PollTimeout::NONE, |remaining| {
            PollTimeout::try_from(remaining).unwrap_or(PollTimeout::MAX)
        })
}

/// Accepts a bounded batch so a flood of TCP handshakes cannot starve UDP queries.
///
/// A connection over the global or per-source limit is closed at once and counted in `drops`.
fn accept_tcp_connections(
    listener: &TcpListener,
    clients: &mut Vec<TcpClient>,
    drops: &DropLog,
) -> io::Result<()> {
    for _ in 0..TCP_ACCEPT_BUDGET {
        match listener.accept() {
            Ok((stream, source)) => {
                let source_connections = clients
                    .iter()
                    .filter(|client| client.source.ip() == source.ip())
                    .count();
                if clients.len() >= TCP_CONNECTION_LIMIT
                    || source_connections >= TCP_SOURCE_CONNECTION_LIMIT
                {
                    drops.record(DropReason::ConnectionLimit);
                    continue;
                }
                if stream.set_nonblocking(true).is_err() {
                    continue;
                }
                clients.push(TcpClient::new(stream, source));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) if error.kind() == io::ErrorKind::ConnectionAborted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// A published record set gains a new identity on each replacement.
type Published = RwLock<Option<Arc<Records>>>;

/// Gets the plan and its snapshot without holding a lock during upstream work.
fn query_plan(
    packet: &[u8],
    records: &Published,
    source: IpAddr,
) -> Result<(Arc<Records>, QueryAction), DropReason> {
    let snapshot = records
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .ok_or(DropReason::Unencodable)?;
    let protected = crate::dns_integration::protected_dns_hosts();
    let action = plan_query(packet, &snapshot, source, &protected)?;
    Ok((snapshot, action))
}

/// Executes one admitted question outside both listener workers.
fn forward(
    mut exchange: Exchange,
    packet: &[u8],
    snapshot: &Arc<Records>,
    records: &std::sync::Weak<Published>,
) -> Option<Vec<u8>> {
    let records = records.upgrade()?;
    let view = Snapshot::new(&records, snapshot);
    exchange
        .forward(packet, &[IpAddr::V4(snapshot.local_address())], &view)
        .or_else(|| servfail_response(packet))
}

/// One upstream request in a TCP connection. A completion byte wakes the poll loop.
struct TcpForward {
    wake: UnixStream,
    response: mpsc::Receiver<Option<Vec<u8>>>,
    generation: Generation,
}

/// Starts one capped upstream exchange and returns its completion descriptor.
fn forward_tcp(
    packet: Vec<u8>,
    snapshot: Arc<Records>,
    records: &Arc<Published>,
) -> Option<TcpForward> {
    let exchange = Exchange::admit()?;
    let generation = exchange.generation();
    let records = Arc::downgrade(records);
    let (wake, mut signal) = UnixStream::pair().ok()?;
    let (deliver, response) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("mesh-dns-forward".into())
        .spawn(move || {
            let _ = deliver.send(forward(exchange, &packet, &snapshot, &records));
            let _ = signal.write(&[0]);
        })
        .ok()?;
    Some(TcpForward {
        wake,
        response,
        generation,
    })
}

/// Queues one checked DNS response on a client stream.
fn queue_tcp_response(
    client: &mut TcpClient,
    response: Result<Vec<u8>, DropReason>,
    drops: &DropLog,
) -> bool {
    match response {
        Ok(response) if response.len() <= MAX_PACKET => {
            if is_protocol_error(&response) {
                client.malformed_frames += 1;
                if client.malformed_frames >= TCP_MALFORMED_FRAME_LIMIT {
                    return false;
                }
            }
            let Ok(response_length) = u16::try_from(response.len()) else {
                return false;
            };
            client.output.clear();
            client
                .output
                .extend_from_slice(&response_length.to_be_bytes());
            client.output.extend_from_slice(&response);
            client.output_offset = 0;
            client.frame_deadline = None;
            true
        }
        Ok(_) => {
            drops.record(DropReason::AnswerTooLarge);
            false
        }
        Err(reason) => {
            drops.record(reason);
            client.malformed_frames += 1;
            if client.malformed_frames >= TCP_MALFORMED_FRAME_LIMIT {
                return false;
            }
            client.frame_deadline = Some(Instant::now() + TCP_MESSAGE_TIMEOUT);
            true
        }
    }
}

/// Reads at most one capped, length-prefixed query fragment and queues its UDP-equivalent answer.
///
/// Returns `false` when the connection should close. A frame that gets no answer is counted in
/// `drops`; too many of them on one connection close it.
fn read_tcp_request(client: &mut TcpClient, records: &Arc<Published>, drops: &DropLog) -> bool {
    let mut buffer = [0_u8; MAX_PACKET + 2];
    let target_length = client
        .expected_message_length
        .map_or(2, |message_length| message_length + 2);
    let remaining = target_length - client.input.len();
    let read_length = remaining.min(buffer.len());
    match client.stream.read(&mut buffer[..read_length]) {
        Ok(0) => false,
        Ok(length) => {
            client.last_activity = Instant::now();
            client.input.extend_from_slice(&buffer[..length]);
            if client.expected_message_length.is_none() && client.input.len() == 2 {
                let message_length =
                    usize::from(u16::from_be_bytes([client.input[0], client.input[1]]));
                if !(12..=MAX_PACKET).contains(&message_length) {
                    drops.record(DropReason::Oversized);
                    return false;
                }
                client.expected_message_length = Some(message_length);
            }

            let Some(message_length) = client.expected_message_length else {
                return true;
            };
            if client.input.len() < message_length + 2 {
                return true;
            }

            let request = client.input.split_off(2);
            client.clear_request();
            answer_tcp_request(client, request, records, drops)
        }
        Err(error) if error.kind() == io::ErrorKind::Interrupted => true,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => true,
        Err(_) => false,
    }
}

/// Plans one complete TCP question against the published view and queues its reply, or starts
/// its upstream exchange. Returns `false` when the connection should close.
fn answer_tcp_request(
    client: &mut TcpClient,
    request: Vec<u8>,
    records: &Arc<Published>,
    drops: &DropLog,
) -> bool {
    let plan = query_plan(&request, records, client.source.ip());
    answer_tcp_plan(client, request, plan, records, drops)
}

/// Queues the reply for one TCP question that is already planned, or starts its upstream
/// exchange. Returns `false` when the connection should close.
fn answer_tcp_plan(
    client: &mut TcpClient,
    request: Vec<u8>,
    plan: Result<(Arc<Records>, QueryAction), DropReason>,
    records: &Arc<Published>,
    drops: &DropLog,
) -> bool {
    let (snapshot, action) = match plan {
        Ok(plan) => plan,
        Err(reason) => return queue_tcp_response(client, Err(reason), drops),
    };
    client.reply_snapshot = Some(Arc::clone(&snapshot));
    match action {
        QueryAction::Local(reply) => {
            // A protocol error was already counted against the connection: planning it again
            // after a publication would count the same frame twice.
            let replannable = !is_protocol_error(&reply);
            let queued = queue_tcp_response(client, Ok(reply), drops);
            client.reply_request = replannable.then_some(request);
            queued
        }
        QueryAction::Forward => {
            if let Some(pending) = forward_tcp(request.clone(), snapshot, records) {
                client.reply_generation = Some(pending.generation);
                client.pending = Some(pending);
                client.frame_deadline = None;
                true
            } else {
                let reply = servfail_response(&request).ok_or(DropReason::Unencodable);
                queue_tcp_response(client, reply, drops)
            }
        }
    }
}

/// Writes a queued length-prefixed response without blocking the shared DNS worker.
fn write_tcp_response(client: &mut TcpClient) -> bool {
    while client.output_offset < client.output.len() {
        match client.stream.write(&client.output[client.output_offset..]) {
            Ok(0) => return false,
            Ok(length) => {
                client.output_offset += length;
                client.last_activity = Instant::now();
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return true,
            Err(_) => return false,
        }
    }
    client.output.clear();
    client.output_offset = 0;
    client.reply_snapshot = None;
    client.reply_request = None;
    client.reply_generation = None;
    client.frame_deadline = Some(Instant::now() + TCP_MESSAGE_TIMEOUT);
    true
}

/// Applies one poll result to a TCP client, preserving a half-closed client's pending answer.
fn service_tcp_client(
    client: &mut TcpClient,
    ready: PollFlags,
    records: &Arc<Published>,
    drops: &DropLog,
) -> bool {
    if ready.intersects(PollFlags::POLLERR | PollFlags::POLLNVAL) {
        return false;
    }
    if client.pending.is_some() {
        if !ready.intersects(PollFlags::POLLIN | PollFlags::POLLHUP) {
            return true;
        }
        let Some(reply) = client
            .pending
            .take()
            .and_then(|pending| pending.response.try_recv().ok())
            .flatten()
        else {
            return false;
        };
        return queue_tcp_response(client, Ok(reply), drops);
    }
    if client.output.is_empty() {
        if ready.contains(PollFlags::POLLIN) && !read_tcp_request(client, records, drops) {
            return false;
        }
    } else if ready.contains(PollFlags::POLLOUT) {
        let active = records
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let retired = client
            .reply_snapshot
            .as_ref()
            .is_some_and(|old| active.as_ref().is_none_or(|now| !Arc::ptr_eq(old, now)));
        if retired {
            // A local reply from a retired view is planned again from the view published now,
            // as UDP does (#836). Bytes already sent cannot be taken back, and a withdrawn view
            // is shutting down, so either of those still closes the connection. The new reply
            // is written on a later turn, where the same fence checks it again.
            let current = active.as_ref().map(Arc::clone);
            drop(active);
            return match (client.reply_request.take(), current) {
                (Some(request), Some(current)) if client.output_offset == 0 => {
                    client.output.clear();
                    client.reply_snapshot = None;
                    let protected = crate::dns_integration::protected_dns_hosts();
                    let plan = plan_query(&request, &current, client.source.ip(), &protected)
                        .map(|action| (current, action));
                    answer_tcp_plan(client, request, plan, records, drops)
                }
                _ => false,
            };
        }
        let written = match client.reply_generation {
            Some(generation) => generation
                .deliver(|| write_tcp_response(client))
                .unwrap_or(false),
            None => write_tcp_response(client),
        };
        if !written {
            return false;
        }
    }
    !(ready.contains(PollFlags::POLLHUP) && client.output.is_empty() && client.pending.is_none())
}

/// Holds a snapshot lease only while sending the nonblocking datagram.
///
/// Returns `false` when `snapshot` is no longer the published view, so nothing was sent.
fn send_udp_if_active(
    records: &Published,
    snapshot: &Arc<Records>,
    socket: &UdpSocket,
    source: SocketAddr,
    reply: &[u8],
    generation: Option<Generation>,
) -> bool {
    Snapshot::new(records, snapshot)
        .with_current(|| {
            if let Some(generation) = generation {
                let _ = generation.deliver(|| socket.send_to(reply, source));
            } else {
                let _ = socket.send_to(reply, source);
            }
        })
        .is_some()
}

/// One-shot test hooks, each for the resolver whose UDP socket has that local port.
#[cfg(test)]
type LocalPlanSeam = Mutex<Vec<(u16, Box<dyn FnOnce() + Send>)>>;

/// Test seam (#836): hooks that run once between planning a local UDP reply and sending it, so
/// a test can publish at exactly that point. Keyed by port, so parallel tests never share one.
#[cfg(test)]
static AFTER_LOCAL_PLAN: LocalPlanSeam = Mutex::new(Vec::new());

/// Runs and removes the [`AFTER_LOCAL_PLAN`] hook registered for this socket, if any.
#[cfg(test)]
fn after_local_plan(socket: &UdpSocket) {
    let Ok(port) = socket.local_addr().map(|address| address.port()) else {
        return;
    };
    let hook = {
        let mut hooks = AFTER_LOCAL_PLAN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        hooks
            .iter()
            .position(|(target, _)| *target == port)
            .map(|index| hooks.swap_remove(index).1)
    };
    if let Some(hook) = hook {
        hook();
    }
}

/// Answers a question again after a publication retired the view its first reply came from.
///
/// Before #836 that reply was dropped, and the client waited out its whole timeout, during
/// every re-enrollment publish. Now the question is planned once more against the current view,
/// and a local reply is sent while that view's read lock is held, so no later publication can
/// retire it a second time and this function never loops. A forwarded question returns the
/// view it was planned against, for the caller to forward. A withdrawn view still gets no
/// reply, because its listener is shutting down.
fn answer_udp_from_current_view(
    packet: &[u8],
    records: &Published,
    socket: &UdpSocket,
    source: SocketAddr,
) -> Result<Option<Arc<Records>>, DropReason> {
    let published = records
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let snapshot = published.clone().ok_or(DropReason::Unencodable)?;
    let protected = crate::dns_integration::protected_dns_hosts();
    match plan_query(packet, &snapshot, source.ip(), &protected)? {
        QueryAction::Local(reply) => {
            let _ = socket.send_to(&reply, source);
            Ok(None)
        }
        QueryAction::Forward => Ok(Some(snapshot)),
    }
}

/// Forwards one admitted UDP question on its own thread and sends the reply while its view is
/// still published, or a `SERVFAIL` at once when every upstream slot is busy.
fn forward_udp(
    socket: &Arc<UdpSocket>,
    records: &Arc<Published>,
    snapshot: Arc<Records>,
    packet: &[u8],
    source: SocketAddr,
) {
    if let Some(exchange) = Exchange::admit() {
        let generation = exchange.generation();
        let socket = Arc::downgrade(socket);
        let records = Arc::downgrade(records);
        let packet = packet.to_vec();
        let _ = thread::Builder::new()
            .name("mesh-dns-forward".into())
            .spawn(move || {
                let reply = forward(exchange, &packet, &snapshot, &records)
                    .and_then(|reply| limit_udp(&packet, reply, MAX_PACKET));
                if let (Some(reply), Some(socket), Some(records)) =
                    (reply, socket.upgrade(), records.upgrade())
                {
                    send_udp_if_active(
                        &records,
                        &snapshot,
                        &socket,
                        source,
                        &reply,
                        Some(generation),
                    );
                }
            });
    } else if let Some(reply) = servfail_response(packet) {
        send_udp_if_active(records, &snapshot, socket, source, &reply, None);
    }
}

/// Serves UDP on its own worker so TCP framing and clients cannot delay datagrams.
///
/// Every datagram that gets no reply is counted in `drops`.
fn run_udp_worker(
    sockets: &[Arc<UdpSocket>],
    shutdown_reader: &UnixStream,
    records: &Arc<Published>,
    drops: &DropLog,
) {
    let mut query = [0_u8; MAX_PACKET + 1];
    'worker: loop {
        let shutdown_index = sockets.len();
        let mut descriptors = Vec::with_capacity(shutdown_index + 1);
        descriptors.extend(
            sockets
                .iter()
                .map(|socket| PollFd::new(socket.as_fd(), PollFlags::POLLIN)),
        );
        descriptors.push(PollFd::new(shutdown_reader.as_fd(), PollFlags::POLLIN));
        match poll(&mut descriptors, PollTimeout::NONE) {
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => break,
        }
        let ready = descriptors
            .iter()
            .map(|descriptor| descriptor.revents().unwrap_or_else(PollFlags::empty))
            .collect::<Vec<_>>();
        drop(descriptors);
        if ready[shutdown_index]
            .intersects(PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR)
        {
            break;
        }
        for (index, socket) in sockets.iter().enumerate() {
            if !ready[index].contains(PollFlags::POLLIN) {
                continue;
            }
            let (length, source) = match socket.recv_from(&mut query) {
                Ok(result) => result,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(_) => break 'worker,
            };
            if length > MAX_PACKET {
                drops.record(DropReason::Oversized);
                continue;
            }
            let packet = &query[..length];
            match query_plan(packet, records, source.ip()) {
                Ok((snapshot, QueryAction::Local(reply))) => {
                    #[cfg(test)]
                    after_local_plan(socket);
                    if send_udp_if_active(records, &snapshot, socket, source, &reply, None) {
                        continue;
                    }
                    // A publication landed after planning. Answer from the newer view
                    // instead of leaving the client to time out (#836).
                    match answer_udp_from_current_view(packet, records, socket, source) {
                        Ok(None) => {}
                        Ok(Some(current)) => forward_udp(socket, records, current, packet, source),
                        Err(reason) => drops.record(reason),
                    }
                }
                Ok((snapshot, QueryAction::Forward)) => {
                    forward_udp(socket, records, snapshot, packet, source);
                }
                Err(reason) => drops.record(reason),
            }
        }
    }
}

/// Serves TCP independently, with bounded accepts, reads and per-connection state.
fn run_tcp_worker(
    listeners: &[TcpListener],
    shutdown_reader: &UnixStream,
    records: &Arc<Published>,
    drops: &DropLog,
) {
    let mut clients = Vec::<TcpClient>::new();
    'worker: loop {
        let now = Instant::now();
        clients.retain(|client| !client.expired_at(now));
        let clients_start = listeners.len();
        let polled_client_count = clients.len();
        let shutdown_index = clients_start + polled_client_count;
        let mut descriptors = Vec::with_capacity(shutdown_index + 1);
        descriptors.extend(
            listeners
                .iter()
                .map(|listener| PollFd::new(listener.as_fd(), PollFlags::POLLIN)),
        );
        descriptors.extend(clients.iter().map(|client| {
            if let Some(pending) = client.pending.as_ref() {
                return PollFd::new(pending.wake.as_fd(), PollFlags::POLLIN);
            }
            let flags = if client.output.is_empty() {
                PollFlags::POLLIN
            } else {
                PollFlags::POLLOUT
            };
            PollFd::new(client.stream.as_fd(), flags)
        }));
        descriptors.push(PollFd::new(shutdown_reader.as_fd(), PollFlags::POLLIN));
        match poll(&mut descriptors, tcp_poll_timeout(&clients)) {
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => break 'worker,
        }
        let ready = descriptors
            .iter()
            .map(|descriptor| descriptor.revents().unwrap_or_else(PollFlags::empty))
            .collect::<Vec<_>>();
        drop(descriptors);
        if ready[shutdown_index]
            .intersects(PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR)
        {
            break;
        }
        // One read per ready client per poll turn bounds parser work and lets other clients run.
        for index in (0..polled_client_count).rev() {
            if !service_tcp_client(
                &mut clients[index],
                ready[clients_start + index],
                records,
                drops,
            ) {
                clients.swap_remove(index);
            }
        }
        for (index, listener) in listeners.iter().enumerate() {
            if ready[index].contains(PollFlags::POLLIN)
                && accept_tcp_connections(listener, &mut clients, drops).is_err()
            {
                break 'worker;
            }
        }
        // The poll can return immediately while hostile TCP clients stay ready.
        thread::yield_now();
    }
}

/// The mesh DNS server of one node.
///
/// By default it listens on UDP and TCP port [`DNS_PORT`] of the node's mesh IPv4 address, with separate
/// `mesh-dns-udp` and `mesh-dns-tcp` workers. TCP clients have bounded connection state and share
/// the UDP source-privacy rules. Queries from another source receive the same NXDOMAIN as an
/// absent name, and names outside the mesh zones receive `REFUSED` (see [`response`]). Names can be replaced while it runs; each query sees a whole
/// snapshot, never a half-updated one. Dropping the resolver stops both workers and waits for them.
pub struct Resolver {
    address: Ipv4Addr,
    records: Arc<Published>,
    udp_shutdown: UnixStream,
    tcp_shutdown: UnixStream,
    udp_worker: Option<JoinHandle<()>>,
    tcp_worker: Option<JoinHandle<()>>,
}

impl Resolver {
    /// Starts serving the names in `config` on the node's mesh address.
    ///
    /// # Errors
    /// Fails if the names are invalid, if the port is already in use, or if the
    /// mesh address is not available on this host yet.
    pub fn bind(config: &Config) -> io::Result<Self> {
        let records = Records::from_config(config)?;
        Self::bind_records(config.addresses.ipv4, records, false)
    }

    /// Serves the snapshot through already-bound UDP and TCP sockets, taking ownership of both.
    ///
    /// Callers may bind each protocol to port zero and read its assigned destination before
    /// handing it over. Ports may differ; both sockets must use the snapshot's mesh IPv4 address.
    /// No socket is closed and rebound, so a concurrent listener cannot steal a reserved port.
    /// This constructor does not add the optional standard-port listeners.
    ///
    /// # Errors
    /// Rejects invalid records or socket addresses that differ from the snapshot's address,
    /// and reports failures configuring the listener or starting either worker.
    pub fn from_sockets(
        config: &Config,
        socket: UdpSocket,
        listener: TcpListener,
    ) -> io::Result<Self> {
        let records = Records::from_config(config)?;
        let address = IpAddr::V4(config.addresses.ipv4);
        if socket.local_addr()?.ip() != address || listener.local_addr()?.ip() != address {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS sockets must bind the configured mesh IPv4 address",
            ));
        }
        Self::serve_sockets(records, socket, listener, None)
    }

    /// Starts serving one node snapshot and, on root Linux nodes, also claims port 53 when free.
    ///
    /// Port 53 is optional because host DNS forwarding can target [`DNS_PORT`] directly. A root
    /// Linux node also offers it as a compatibility listener when the address and port are free.
    /// # Errors
    /// Fails if the high mesh DNS port cannot be bound or the snapshot is invalid.
    pub fn bind_for_node(config: &Config) -> io::Result<Self> {
        let records = Records::from_config(config)?;
        #[cfg(target_os = "linux")]
        {
            Self::bind_records(config.addresses.ipv4, records, system_port_for_node())
        }
        #[cfg(target_os = "macos")]
        {
            Self::bind_records(config.addresses.ipv4, records, false)
        }
    }

    /// Restores an already committed listener and its records after a process restart.
    #[cfg(target_os = "linux")]
    pub(crate) fn bind_snapshot_for_node(records: Records) -> io::Result<Self> {
        Self::bind_records(records.local_address(), records, system_port_for_node())
    }

    /// Serves the `NetworkManager` forwarder through a stable loopback endpoint.
    #[cfg(target_os = "linux")]
    pub(crate) fn bind_host_forwarder(records: Records) -> io::Result<Self> {
        Self::bind_records(Ipv4Addr::LOCALHOST, records, false)
    }

    /// Starts serving on `address` with no names, so both protocols and eligible ports are held before publish.
    #[cfg(target_os = "linux")]
    pub(crate) fn bind_empty_for_node(address: Ipv4Addr) -> io::Result<Self> {
        Self::bind_records(address, Records::empty(address), system_port_for_node())
    }

    /// The mesh address the resolver is bound to on Linux.
    #[cfg(target_os = "linux")]
    pub(crate) const fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// Binds the UDP and TCP sockets and starts independent protocol workers.
    ///
    /// UDP gets its own poll loop. TCP state is capped by global and per-source connection count,
    /// frame size, whole-message time and idle time; each ready client gets one bounded read per
    /// poll turn. Packets over the size limit and bytes that do not parse get no reply and are
    /// logged (rate-limited); malformed TCP messages also count toward closing that connection.
    fn bind_records(
        address: Ipv4Addr,
        initial: Records,
        try_system_port: bool,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(SocketAddr::from((address, DNS_PORT)))?;
        let listener = TcpListener::bind(SocketAddr::from((address, DNS_PORT)))?;
        #[cfg(target_os = "linux")]
        let system_pair = if try_system_port {
            match (
                UdpSocket::bind(SocketAddr::from((address, DNS_SYSTEM_PORT))),
                TcpListener::bind(SocketAddr::from((address, DNS_SYSTEM_PORT))),
            ) {
                (Ok(system_socket), Ok(system_listener))
                    if system_listener.set_nonblocking(true).is_ok() =>
                {
                    Some((system_socket, system_listener))
                }
                _ => None,
            }
        } else {
            None
        };
        #[cfg(target_os = "macos")]
        let system_pair = {
            let _ = try_system_port;
            None::<(UdpSocket, TcpListener)>
        };
        Self::serve_sockets(initial, socket, listener, system_pair)
    }

    /// Starts workers with continuous ownership of all bound sockets and joins them on shutdown.
    fn serve_sockets(
        initial: Records,
        socket: UdpSocket,
        listener: TcpListener,
        system_pair: Option<(UdpSocket, TcpListener)>,
    ) -> io::Result<Self> {
        let address = initial.local_address();
        listener.set_nonblocking(true)?;
        socket.set_nonblocking(true)?;
        let mut worker_sockets = vec![Arc::new(socket)];
        let mut worker_listeners = vec![listener];
        if let Some((system_socket, system_listener)) = system_pair {
            system_socket.set_nonblocking(true)?;
            worker_sockets.push(Arc::new(system_socket));
            worker_listeners.push(system_listener);
        }
        let (mut udp_shutdown, udp_shutdown_reader) = UnixStream::pair()?;
        let (tcp_shutdown, tcp_shutdown_reader) = UnixStream::pair()?;
        let records = Arc::new(RwLock::new(Some(Arc::new(initial))));
        // One drop log for both workers, so its rate limit covers the whole resolver.
        let drops = Arc::new(DropLog::default());
        let udp_records = Arc::clone(&records);
        let udp_drops = Arc::clone(&drops);
        let udp_worker = thread::Builder::new()
            .name("mesh-dns-udp".to_owned())
            .spawn(move || {
                run_udp_worker(
                    &worker_sockets,
                    &udp_shutdown_reader,
                    &udp_records,
                    &udp_drops,
                );
            })?;
        let tcp_records = Arc::clone(&records);
        let tcp_worker = match thread::Builder::new()
            .name("mesh-dns-tcp".to_owned())
            .spawn(move || {
                run_tcp_worker(
                    &worker_listeners,
                    &tcp_shutdown_reader,
                    &tcp_records,
                    &drops,
                );
            }) {
            Ok(worker) => worker,
            Err(error) => {
                let _ = udp_shutdown.write(&[0]);
                let _ = udp_worker.join();
                return Err(error);
            }
        };
        Ok(Self {
            address,
            records,
            udp_shutdown,
            tcp_shutdown,
            udp_worker: Some(udp_worker),
            tcp_worker: Some(tcp_worker),
        })
    }

    /// Swaps in the names of a newly accepted snapshot. Takes effect for the
    /// next query.
    ///
    /// # Errors
    /// Rejects malformed names, references to absent peers and duplicate
    /// names, and returns `Unsupported` if the node's mesh address changed:
    /// that needs a new resolver. The old names stay active on error.
    pub fn replace(&self, config: &Config) -> io::Result<()> {
        if config.addresses.ipv4 != self.address {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "mesh DNS address changes require resolver replacement",
            ));
        }
        let next = Records::from_config(config)?;
        self.publish(next);
        Ok(())
    }

    /// Swaps in records that are already validated.
    pub(crate) fn publish(&self, records: Records) {
        *self
            .records
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(records));
    }

    /// Removes the current snapshot, including any replies queued under it.
    #[cfg(target_os = "linux")]
    pub(crate) fn withdraw(&self) {
        *self
            .records
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Clones the current immutable records without holding a lock during host operations.
    #[cfg(target_os = "linux")]
    pub(crate) fn snapshot(&self) -> io::Result<Arc<Records>> {
        self.records
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or(io::ErrorKind::NotConnected.into())
    }
}

/// Root Linux nodes also offer the optional port 53 compatibility listener.
#[cfg(target_os = "linux")]
fn system_port_for_node() -> bool {
    nix::unistd::Uid::effective().is_root()
}

impl Drop for Resolver {
    fn drop(&mut self) {
        // Retire the whole snapshot before waking the listener workers.
        *self
            .records
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        // The independent pipes wake both poll loops without touching DNS sockets.
        let _ = self.udp_shutdown.write(&[0]);
        let _ = self.tcp_shutdown.write(&[0]);
        if let Some(worker) = self.udp_worker.take() {
            let _ = worker.join();
        }
        if let Some(worker) = self.tcp_worker.take() {
            let _ = worker.join();
        }
    }
}

/// Checks the host resolver's rate limit for reporting dropped queries.
#[cfg(test)]
mod source_tests {
    use super::*;

    /// An upstream completion from a retired snapshot must not write a reply.
    #[test]
    fn retired_snapshot_cannot_write_a_dns_reply() -> io::Result<()> {
        let tx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let rx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let retired = Arc::new(Records::empty(Ipv4Addr::LOCALHOST));
        let active = Arc::new(Records::empty(Ipv4Addr::LOCALHOST));
        let published = Published::new(Some(Arc::clone(&active)));

        rx.set_nonblocking(true)?;
        send_udp_if_active(
            &published,
            &retired,
            &tx,
            rx.local_addr()?,
            b"retired",
            None,
        );
        let mut received = [0; 16];
        assert!(
            rx.recv(&mut received)
                .is_err_and(|err| err.kind() == io::ErrorKind::WouldBlock)
        );

        rx.set_nonblocking(false)?;
        rx.set_read_timeout(Some(Duration::from_secs(1)))?;
        send_udp_if_active(&published, &active, &tx, rx.local_addr()?, b"active", None);
        let len = rx.recv(&mut received)?;
        assert_eq!(&received[..len], b"active");
        Ok(())
    }

    /// A TCP response queued before the owner changed cannot write any bytes.
    #[test]
    fn retired_snapshot_cannot_write_a_queued_tcp_response() -> io::Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let mut reader = TcpStream::connect(listener.local_addr()?)?;
        let (writer, address) = listener.accept()?;
        let mut client = TcpClient::new(writer, address);
        let retired = Arc::new(Records::empty(Ipv4Addr::LOCALHOST));
        let active = Arc::new(Records::empty(Ipv4Addr::LOCALHOST));
        let published = Arc::new(Published::new(Some(active)));
        client.output.extend_from_slice(b"retired");
        client.reply_snapshot = Some(retired);
        assert!(!service_tcp_client(
            &mut client,
            PollFlags::POLLOUT,
            &published,
            &DropLog::default()
        ));
        reader.set_nonblocking(true)?;
        assert!(
            reader
                .read(&mut [0])
                .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
        );
        Ok(())
    }

    /// A loopback view whose own node is called `name`, so `probe.internal` resolves only in a
    /// view named `probe`.
    fn view(name: &str) -> io::Result<Records> {
        let config: Config = serde_json::from_value(serde_json::json!({
            "node": 1,
            "version": 1,
            "name": name,
            "dns_suffix": "internal",
            "addresses": {"ipv4": "127.0.0.1", "ipv6": "fd01::1"},
            "default_policy": "Deny",
            "peers": {}
        }))
        .map_err(io::Error::other)?;
        Records::from_config(&config)
    }

    /// Checks that `reply` answers `id` with `probe.internal` at 127.0.0.1, which only the
    /// newer view can give: the older view has no such name and answers `NXDOMAIN`.
    fn assert_new_view_answer(reply: &[u8], id: u16) {
        assert_eq!(&reply[..2], &id.to_be_bytes());
        assert_eq!(
            reply[3] & 0x0f,
            0,
            "NOERROR, not the retired view's NXDOMAIN"
        );
        assert_eq!(&reply[6..8], &[0, 1], "one answer");
        assert_eq!(&reply[reply.len() - 4..], &[127, 0, 0, 1]);
    }

    /// One standard A question for `probe.internal` with the given message id.
    fn probe_query(id: u16) -> Vec<u8> {
        let mut query = id.to_be_bytes().to_vec();
        // Recursion desired, one question, no other sections.
        query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        query.extend_from_slice(b"\x05probe\x08internal\x00");
        query.extend_from_slice(&[0, 1, 0, 1]);
        query
    }

    /// A publication between planning and sending a UDP reply must not swallow the question
    /// (#836): it is answered from the newer view, and the client sees no gap.
    #[test]
    fn publication_after_planning_still_answers_udp() -> io::Result<()> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = socket.local_addr()?;
        let resolver = Resolver::serve_sockets(view("retired")?, socket, listener, None)?;
        let published = Arc::clone(&resolver.records);
        let newer = Arc::new(view("probe")?);
        let (fired, hook_ran) = mpsc::channel();
        AFTER_LOCAL_PLAN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((
                address.port(),
                Box::new(move || {
                    // Stands in for the re-enrollment publishing this listener's new names.
                    *published
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(newer);
                    let _ = fired.send(());
                }),
            ));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        // Failure bound only: a passing run returns as soon as the reply arrives.
        client.set_read_timeout(Some(Duration::from_secs(5)))?;
        client.send_to(&probe_query(0x0836), address)?;
        let mut reply = [0; MAX_PACKET];
        let length = client.recv(&mut reply);
        assert!(
            hook_ran.try_recv().is_ok(),
            "the seam ran between planning and sending"
        );
        let length = length.map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("the question was answered after the publication: {error}"),
            )
        })?;
        assert_new_view_answer(&reply[..length], 0x0836);
        drop(resolver);
        Ok(())
    }

    /// A TCP reply retired before any byte was written is planned again from the current view
    /// instead of closing the connection (#836).
    #[test]
    fn publication_before_writing_still_answers_tcp() -> io::Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let mut reader = TcpStream::connect(listener.local_addr()?)?;
        let (writer, address) = listener.accept()?;
        writer.set_nonblocking(true)?;
        let mut client = TcpClient::new(writer, address);
        let published = Arc::new(Published::new(Some(Arc::new(view("retired")?))));
        let drops = DropLog::default();
        let query = probe_query(0x0837);
        let length = u16::try_from(query.len()).map_err(io::Error::other)?;
        reader.write_all(&length.to_be_bytes())?;
        reader.write_all(&query)?;
        // The length prefix and the message arrive as two reads.
        for _ in 0..2 {
            assert!(service_tcp_client(
                &mut client,
                PollFlags::POLLIN,
                &published,
                &drops
            ));
        }
        assert!(!client.output.is_empty(), "the first plan queued a reply");
        *published
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(view("probe")?));
        assert!(
            service_tcp_client(&mut client, PollFlags::POLLOUT, &published, &drops),
            "a retired, unwritten reply keeps the connection"
        );
        assert!(service_tcp_client(
            &mut client,
            PollFlags::POLLOUT,
            &published,
            &drops
        ));
        reader.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut prefix = [0; 2];
        reader.read_exact(&mut prefix)?;
        let mut reply = vec![0; usize::from(u16::from_be_bytes(prefix))];
        reader.read_exact(&mut reply)?;
        assert_new_view_answer(&reply, 0x0837);
        Ok(())
    }

    /// The first drop is logged at once; drops inside the interval are counted and reported by
    /// the first line after it, so a flood writes one line a minute.
    #[test]
    fn drop_log_reports_the_first_drop_then_one_count_per_interval() {
        let log = DropLog::default();
        let start = Instant::now();
        assert_eq!(log.note(start), Some(1));
        for second in 1..=59 {
            assert_eq!(log.note(start + Duration::from_secs(second)), None);
        }
        assert_eq!(log.note(start + DROP_LOG_INTERVAL), Some(60));
        assert_eq!(log.note(start + DROP_LOG_INTERVAL), None);
    }
}
