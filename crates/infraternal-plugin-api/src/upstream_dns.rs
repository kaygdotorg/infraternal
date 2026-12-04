//! Shared, bounded DNS exchange for mesh DNS and the infraternal agent's own links.

use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
    serialize::binary::{BinDecodable as _, BinDecoder},
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::{self, Read as _, Write as _},
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    num::NonZeroU32,
    sync::{
        Arc, LazyLock, Mutex, PoisonError, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

/// OS resolver policy and refresh.
mod scopes;
pub use scopes::{Generation, invalidate};

/// Largest forwarded DNS message, including a TCP answer.
pub const MAX_PACKET: usize = 4096;
/// One limit across socket DNS, tunnel DNS and direct dials, with no work queue.
const MAX_ACTIVE: usize = 16;
/// Wall time budget shared by discovery, all candidates and TCP fallback.
const TIMEOUT: Duration = Duration::from_millis(1400);
/// Time spent on one silent UDP candidate before considering its sibling.
const UDP_TIMEOUT: Duration = Duration::from_millis(420);
/// Skip a silent candidate briefly. The next real query after expiry probes it again.
const DEAD_FOR: Duration = Duration::from_secs(5);
/// Bound the number of attempts even if the installed resolver policy lists more.
const MAX_UPSTREAMS: usize = 3;
/// Largest record count accepted before decoding.
const MAX_RECORDS: usize = 128;

/// Number of admitted exchanges, shared across all callers.
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
/// Endpoints temporarily skipped after transport failure.
static DEAD: LazyLock<Mutex<Vec<(Endpoint, Instant)>>> = LazyLock::new(|| Mutex::new(Vec::new()));

/// A resolver endpoint and any interface the host policy binds its requests to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Endpoint {
    address: SocketAddr,
    interface: Option<NonZeroU32>,
}

impl Endpoint {
    /// An address that the system has not limited to an interface.
    fn unbound(address: SocketAddr) -> Self {
        Self {
            address,
            interface: None,
        }
    }

    /// Make a socket on the selected family and preserve the resolver's interface for both transports.
    fn socket(self, kind: Type, protocol: Protocol) -> io::Result<Socket> {
        let socket = Socket::new(Domain::for_address(self.address), kind, Some(protocol))?;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios"))]
        if let Some(interface) = self.interface {
            if self.address.is_ipv4() {
                socket.bind_device_by_index_v4(Some(interface))?;
            } else {
                socket.bind_device_by_index_v6(Some(interface))?;
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
        if self.interface.is_some() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok(socket)
    }
}

/// Reserves an active slot before dispatch, including work that has yet to begin.
struct Slot<'a>(&'a AtomicUsize);

impl<'a> Slot<'a> {
    /// Takes a slot without waiting for another query.
    fn take(active: &'a AtomicUsize) -> Option<Self> {
        active
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                (used < MAX_ACTIVE).then_some(used + 1)
            })
            .ok()?;
        Some(Self(active))
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The mesh view a question was planned against. Replacement retires the old view.
pub struct Snapshot<'a, T> {
    published: &'a RwLock<Option<Arc<T>>>,
    expected: &'a Arc<T>,
}

impl<'a, T> Snapshot<'a, T> {
    /// Pairs the current publication slot with the original view.
    #[must_use]
    pub fn new(published: &'a RwLock<Option<Arc<T>>>, expected: &'a Arc<T>) -> Self {
        Self {
            published,
            expected,
        }
    }

    /// Runs a nonblocking operation only while this view is still published.
    pub fn with_current<R>(&self, run: impl FnOnce() -> R) -> Option<R> {
        let published = self
            .published
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        published
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, self.expected))
            .then(run)
    }
}

/// Admission and one deadline for a DNS exchange. Hold it while dispatching the request.
pub struct Exchange {
    _slot: Slot<'static>,
    deadline: Instant,
    generation: Generation,
}

impl Exchange {
    /// Takes a slot immediately, or returns temporary failure if all slots are in use.
    #[must_use]
    pub fn admit() -> Option<Self> {
        Some(Self {
            _slot: Slot::take(&ACTIVE)?,
            deadline: Instant::now() + TIMEOUT,
            generation: Generation::capture(),
        })
    }

    /// The network policy generation this exchange uses for reply delivery.
    #[must_use]
    pub fn generation(&self) -> Generation {
        self.generation
    }

    /// Forwards a single question through the host's eligible resolver scope.
    #[must_use]
    pub fn forward<T>(
        &mut self,
        packet: &[u8],
        excluded: &[IpAddr],
        view: &Snapshot<'_, T>,
    ) -> Option<Vec<u8>> {
        let query = decode(packet)?;
        let answer = self.resolve(&query, excluded, Some(view))?;
        answer
            .to_vec()
            .ok()
            .filter(|reply| reply.len() <= MAX_PACKET)
    }

    /// Looks up one address family. Only validated answer addresses are returned.
    #[must_use]
    pub fn addresses(
        &mut self,
        host: &str,
        port: u16,
        kind: RecordType,
    ) -> Option<Vec<SocketAddr>> {
        let mut query = Message::query();
        query.queries.push(Query::query(
            Name::from_ascii(format!("{}.", host.trim_end_matches('.'))).ok()?,
            kind,
        ));
        let answer = self.resolve::<()>(&query, &[], None)?;
        if answer.metadata.response_code != ResponseCode::NoError {
            return None;
        }
        let mut result = Vec::new();
        for record in answer.answers {
            let address = match record.data {
                RData::A(ip) => IpAddr::V4(ip.0),
                RData::AAAA(ip) => IpAddr::V6(ip.0),
                _ => continue,
            };
            let address = SocketAddr::new(address, port);
            if !result.contains(&address) {
                result.push(address);
            }
        }
        Some(result)
    }

    /// Runs one query against only the best scope. Invalidated policy cannot publish a reply.
    fn resolve<T>(
        &mut self,
        query: &Message,
        excluded: &[IpAddr],
        view: Option<&Snapshot<'_, T>>,
    ) -> Option<Message> {
        if !self.is_active(view) {
            return None;
        }
        let question = query.queries.first()?;
        let servers = scopes::system(question.name(), excluded, self.deadline)?;
        let response = self.against(query, &servers, view)?;
        self.is_active(view).then_some(response)
    }

    /// Runs a guarded exchange against the servers selected for this exact question.
    fn against<T>(
        &self,
        original: &Message,
        servers: &[Endpoint],
        view: Option<&Snapshot<'_, T>>,
    ) -> Option<Message> {
        let [question] = original.queries.as_slice() else {
            return None;
        };
        if original.metadata.message_type != MessageType::Query
            || original.metadata.op_code != OpCode::Query
            || question.query_class() != DNSClass::IN
            || matches!(
                question.query_type(),
                RecordType::ANY | RecordType::AXFR | RecordType::IXFR
            )
        {
            return None;
        }
        let mut query = Message::query();
        query.metadata.recursion_desired = true;
        query.queries.push(question.clone());
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        query.edns = Some(edns);
        for &server in servers
            .iter()
            .filter(|server| !is_dead(**server))
            .take(MAX_UPSTREAMS)
        {
            if self.deadline <= Instant::now() || !self.is_active(view) {
                break;
            }
            let id = ring::rand::generate::<[u8; 2]>(&ring::rand::SystemRandom::new()).ok()?;
            query.metadata.id = u16::from_be_bytes(id.expose());
            let wire = query.to_vec().ok()?;
            match self.exchange(server, &query, &wire, view) {
                Ok(mut reply) => {
                    reply.metadata.id = original.metadata.id;
                    reply.metadata.recursion_desired = original.metadata.recursion_desired;
                    reply.metadata.authentic_data = false;
                    reply.queries.clone_from(&original.queries);
                    reply.edns.clone_from(&original.edns);
                    reply.additionals.clear();
                    reply.authorities.retain(|record| {
                        record.dns_class == DNSClass::IN
                            && record.record_type() == RecordType::SOA
                            && record.name.zone_of(question.name())
                    });
                    return Some(reply);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::NetworkUnreachable
                            | io::ErrorKind::HostUnreachable
                    ) =>
                {
                    if self.generation.is_current() {
                        remember_dead(server);
                    }
                }
                Err(_) => {}
            }
        }
        None
    }

    /// Checks the original view before any upstream wait and after the reply arrives.
    fn is_active<T>(&self, view: Option<&Snapshot<'_, T>>) -> bool {
        self.generation.is_current() && view.is_none_or(|view| view.with_current(|| ()).is_some())
    }

    /// Orders one nonblocking send with both kinds of retirement.
    fn write_if_current<T>(
        &self,
        view: Option<&Snapshot<'_, T>>,
        write: impl FnOnce() -> io::Result<usize>,
    ) -> io::Result<usize> {
        let send = || self.generation.deliver(write);
        let result = match view {
            Some(view) => view.with_current(send).flatten(),
            None => send(),
        };
        match result {
            Some(Err(error)) if error.kind() == io::ErrorKind::WouldBlock => {
                // Brief send pressure says nothing about whether the resolver is alive.
                Err(io::Error::new(io::ErrorKind::ResourceBusy, error))
            }
            Some(result) => result,
            None => Err(io::ErrorKind::Interrupted.into()),
        }
    }

    /// Performs connected UDP and retries a matching truncated reply on TCP.
    fn exchange<T>(
        &self,
        server: Endpoint,
        query: &Message,
        wire: &[u8],
        view: Option<&Snapshot<'_, T>>,
    ) -> io::Result<Message> {
        let udp: UdpSocket = server.socket(Type::DGRAM, Protocol::UDP)?.into();
        udp.connect(server.address)?;
        let udp_deadline = self.deadline.min(Instant::now() + UDP_TIMEOUT);
        udp.set_nonblocking(true)?;
        remaining(udp_deadline)?;
        self.write_if_current(view, || udp.send(wire))?;
        udp.set_nonblocking(false)?;
        let mut buffer = [0; MAX_PACKET + 1];
        loop {
            udp.set_read_timeout(Some(remaining(udp_deadline)?))?;
            let read = udp.recv(&mut buffer)?;
            let Some(reply) = decode(&buffer[..read]) else {
                continue;
            };
            if validate(query, &reply).is_none() {
                continue;
            }
            if !reply.metadata.truncation {
                return Ok(reply);
            }
            if !self.is_active(view) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let socket = server.socket(Type::STREAM, Protocol::TCP)?;
            socket.connect_timeout(&server.address.into(), remaining(self.deadline)?)?;
            let mut tcp: TcpStream = socket.into();
            tcp.set_nonblocking(true)?;
            write_frame(wire, |remaining_bytes| {
                remaining(self.deadline)?;
                self.write_if_current(view, || tcp.write(remaining_bytes))
            })?;
            tcp.set_nonblocking(false)?;
            let wire = read_frame(&mut tcp, self.deadline)?;
            return decode(&wire)
                .filter(|reply| !reply.metadata.truncation && validate(query, reply).is_some())
                .ok_or_else(|| io::ErrorKind::InvalidData.into());
        }
    }
}

/// Drops expired failures without waking an idle process.
fn is_dead(server: Endpoint) -> bool {
    let mut dead = DEAD.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    dead.retain(|entry| entry.1 > now);
    dead.iter().any(|entry| entry.0 == server)
}

/// Remembers only a fixed number of recently silent endpoints.
fn remember_dead(server: Endpoint) {
    let mut dead = DEAD.lock().unwrap_or_else(PoisonError::into_inner);
    dead.retain(|entry| entry.0 != server);
    if dead.len() >= 32 {
        dead.remove(0);
    }
    dead.push((server, Instant::now() + DEAD_FOR));
}

/// Strictly decodes a whole bounded packet, without letting the record counts drive allocation.
fn decode(packet: &[u8]) -> Option<Message> {
    if !(12..=MAX_PACKET).contains(&packet.len()) || packet[4..6] != [0, 1] {
        return None;
    }
    let records: usize = packet[6..12]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&n| usize::from(u16::from_be_bytes(n)))
        .sum();
    if records > MAX_RECORDS {
        return None;
    }
    let mut decoder = BinDecoder::new(packet);
    let message = Message::read(&mut decoder).ok()?;
    (decoder.index() == packet.len()).then_some(message)
}

/// Accepts only the same question and answer records owned by its bounded CNAME chain.
fn validate(query: &Message, reply: &Message) -> Option<()> {
    if reply.metadata.message_type != MessageType::Response
        || reply.metadata.id != query.metadata.id
        || reply.metadata.op_code != query.metadata.op_code
        || reply.queries != query.queries
        || reply.signature.is_some()
    {
        return None;
    }
    if reply.metadata.truncation {
        return Some(());
    }
    let question = query.queries.first()?;
    let mut owner = question.name();
    let mut seen = vec![owner];
    let mut aliases = 0;
    loop {
        let mut matches = reply.answers.iter().filter(|r| &r.name == owner);
        let Some(record) = matches.find(|r| r.record_type() == RecordType::CNAME) else {
            break;
        };
        if question.query_type() == RecordType::CNAME {
            break;
        }
        let RData::CNAME(target) = &record.data else {
            return None;
        };
        if record.dns_class != question.query_class()
            || seen.contains(&&target.0)
            || aliases == 8
            || reply.answers.iter().filter(|r| &r.name == owner).count() != 1
        {
            return None;
        }
        aliases += 1;
        owner = &target.0;
        seen.push(owner);
    }
    let matching = reply
        .answers
        .iter()
        .filter(|record| {
            &record.name == owner
                && record.dns_class == question.query_class()
                && record.record_type() == question.query_type()
        })
        .count();
    (matching + aliases == reply.answers.len()).then_some(())
}

/// Returns the time left for a single blocking I/O call.
fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

/// Reads exactly the requested bytes while enforcing the deadline across partial reads.
fn read_exact(stream: &mut TcpStream, mut bytes: &mut [u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let len = stream.read(bytes)?;
        if len == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        bytes = &mut bytes[len..];
    }
    Ok(())
}

/// Reads one bounded TCP DNS message.
fn read_frame(stream: &mut TcpStream, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut length = [0; 2];
    read_exact(stream, &mut length, deadline)?;
    let length = usize::from(u16::from_be_bytes(length));
    if !(12..=MAX_PACKET).contains(&length) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; length];
    read_exact(stream, &mut bytes, deadline)?;
    Ok(bytes)
}

/// Writes a DNS message and its length through the caller's bounded write operation.
fn write_frame(bytes: &[u8], mut write: impl FnMut(&[u8]) -> io::Result<usize>) -> io::Result<()> {
    let length = u16::try_from(bytes.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    let frame = [length.to_be_bytes().as_slice(), bytes].concat();
    let mut remaining_bytes = frame.as_slice();
    while !remaining_bytes.is_empty() {
        let written = write(remaining_bytes)?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        remaining_bytes = &remaining_bytes[written..];
    }
    Ok(())
}

/// Caps a DNS reply to the client UDP budget and signals that TCP is needed.
#[must_use]
pub fn limit_udp(query: &[u8], reply: Vec<u8>, limit: usize) -> Option<Vec<u8>> {
    let query = decode(query)?;
    if reply.len() <= usize::from(query.max_payload()).min(limit) {
        return Some(reply);
    }
    let mut header = decode(&reply)?;
    header.metadata.truncation = true;
    header.answers.clear();
    header.authorities.clear();
    header.additionals.clear();
    header.edns = None;
    header.to_vec().ok().filter(|reply| reply.len() <= limit)
}

/// Loopback and deterministic tests of the exchange.
#[cfg(test)]
#[path = "upstream_dns_tests.rs"]
mod tests;
