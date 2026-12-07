//! One-shot checks that infraternal's own listeners are reachable from outside the machine (#705, J1856).
//!
//! The host firewall (D386) only sees the machine's own rules. A cloud firewall, a provider
//! security group or a NAT in front of the host can still drop traffic before it arrives. To catch
//! that, the coordinator asks one other mesh machine, outside the target's network, to reach the
//! target's public address and port once, and tells the owner when it cannot.
//!
//! This module holds the parts both ends share:
//!
//! - **The wire types** of the two node actions: [`ProbeRequest`] / [`ProbeReply`] for the
//!   machine that sends the probe (the *source*), and [`ExpectRequest`] / [`ExpectReply`] for the
//!   machine whose listener is checked (the *target*). Both actions answer at once: the infraternal
//!   agent runs plugin actions one at a time on one thread, so a check that waited for its
//!   timeout there would delay every other action, terminal opens included. The source runs its
//!   checks on a thread of their own ([`Probes`]) and the coordinator collects the outcome with a
//!   second call; the target only records tokens ([`Expectations`]).
//! - **The address rule** ([`allowed_destination`]): a probe is never sent to a private, shared
//!   carrier, documentation, benchmark, loopback, link-local, multicast or reserved address. The
//!   network hygiene rule forbids such packets from a host network namespace, and they cannot
//!   prove anything about the public path anyway.
//! - **The three checks** ([`run`]), each with a short timeout and one retry:
//!   - *TCP with TLS* (the server's HTTPS port): connect, send a TLS `ClientHello`, and pass when
//!     the answer is a TLS record. A bare TCP accept could come from a middlebox; a TLS record
//!     shows that a TLS server answered.
//!   - *QUIC* (UDP 443 on a publish node, D407): send one long-header packet with a reserved
//!     version. Every QUIC server answers it with a Version Negotiation packet that echoes the two
//!     connection IDs, so the check needs no keys and a spoofed answer cannot match.
//!   - *Mesh UDP port*: send a 20-byte token frame ([`token_frame`]) from a fresh source port.
//!     The target never answers it. Its receive guard takes the frame before `WireGuard` sees it
//!     and reports the token through [`Expectations`]. Because nothing comes back, a stranger
//!     learns nothing from the port and cannot use it to amplify traffic. The fresh port matters:
//!     a stateful firewall in front of the target already allows replies to the node's own
//!     `WireGuard` flows, so a probe from a port the target talks to could pass falsely.
//!
//! Nothing here runs on a timer (D81). A check exists only while the coordinator's one request
//! is in flight; [`Expectations`] holds at most [`MAX_ARMED`] tokens, each with a deadline.

use serde::{Deserialize, Serialize};
use std::{
    io::{Read as _, Write as _},
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

/// The node action that runs checks on the probe source.
pub const PROBE_ACTION: &str = "mesh.ingress.probe";
/// The node action that arms the target for one mesh token and waits for it.
pub const EXPECT_ACTION: &str = "mesh.ingress.expect";

/// First byte of a mesh-port token frame. `WireGuard` types are 1 to 4 and the direct and relay
/// probes use `0xF0` to `0xF3`, so this byte is never mistaken for either.
pub const TOKEN_KIND: u8 = 0xF4;
/// Length of a token frame: the kind byte, three zero bytes and a 128-bit token.
pub const TOKEN_FRAME_LEN: usize = 20;
/// How long one attempt of a check waits for its answer.
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_millis(1500);
/// How many attempts a check makes: the first one and one retry.
pub const ATTEMPTS: u32 = 2;
/// The longest a target keeps a token armed. It covers the source's start call, both copies
/// and the coordinator's collecting call.
pub const MAX_EXPECT_WAIT: Duration = Duration::from_secs(10);
/// How long a source keeps a finished or running request for collection.
pub const RESULT_KEEP: Duration = Duration::from_secs(30);
/// The most requests a source holds at once (running or waiting for collection).
pub const MAX_RUNNING: usize = 8;
/// The most checks one request may carry: one per listener kind is all the coordinator sends.
pub const MAX_CHECKS: usize = 4;
/// The most tokens a target holds at once. Extra arms are refused, so a confused coordinator
/// cannot grow the table.
pub const MAX_ARMED: usize = 8;
/// The longest server name a TLS check sends (the DNS limit).
const MAX_SERVER_NAME: usize = 253;

/// A random 128-bit value that names one mesh-port check. It is unguessable, so a frame that
/// carries it can only come from the source the coordinator told.
pub type Token = [u8; 16];

/// What a check sends to the target's listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckKind {
    /// TCP connect and a TLS `ClientHello`: the server's HTTPS listener.
    Tls,
    /// One QUIC packet with a reserved version: UDP 443 on a publish node.
    Quic,
    /// One token frame to the mesh UDP port; the target reports it.
    Mesh,
}

/// One listener to check from the source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    /// What to send.
    pub kind: CheckKind,
    /// The target's public address and port.
    pub address: SocketAddr,
    /// For [`CheckKind::Tls`]: the server name to put in the `ClientHello`, so a server that
    /// serves several names answers for ours. Ignored for the other kinds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// For [`CheckKind::Mesh`]: the token, as 32 lowercase hex digits. Ignored for the others.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

/// The checks of one probe request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checks {
    /// The checks to run, at most [`MAX_CHECKS`].
    pub checks: Vec<Check>,
}

/// The coordinator's request to the probe source: start checks, or collect their outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProbeRequest {
    /// Start `checks` on a thread of their own and answer at once.
    Start {
        /// A random request ID chosen by the coordinator, 32 lowercase hex digits.
        id: String,
        /// The checks to run, at most [`MAX_CHECKS`].
        checks: Vec<Check>,
    },
    /// Collect the outcome of the request `id`. A finished request is forgotten once collected.
    Result {
        /// The ID given to `start`.
        id: String,
    },
}

/// What one check saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The listener answered as expected (TLS record or QUIC version negotiation).
    Answered,
    /// A mesh token was sent; only the target can say whether it arrived.
    Sent,
    /// No answer within both attempts: something dropped the traffic.
    NoAnswer,
    /// The connection was actively refused (TCP reset or ICMP unreachable).
    Refused,
    /// The address breaks the address rule, or the request was malformed; nothing was sent.
    NotAllowed,
}

/// The source's answer. To `start`: `accepted`. To `result`: `done` and, once done, one outcome
/// per check in request order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReply {
    /// `start`: whether the request was taken. `result`: whether the ID is known.
    pub accepted: bool,
    /// `result`: whether every check has finished.
    #[serde(default)]
    pub done: bool,
    /// `result`: the outcomes, in the order of the request's checks, once `done`.
    #[serde(default)]
    pub outcomes: Vec<Outcome>,
}

/// The coordinator's request to the target: arm a token, or take the verdict on an armed one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExpectRequest {
    /// Start listening for `token` until `ttl_ms` from now.
    Arm {
        /// 32 lowercase hex digits.
        token: String,
        /// How long the token stays armed, at most [`MAX_EXPECT_WAIT`].
        ttl_ms: u64,
    },
    /// Say whether `token` arrived, then forget it. Answers at once.
    Take {
        /// 32 lowercase hex digits.
        token: String,
    },
}

/// The target's answer to an [`ExpectRequest`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectReply {
    /// Whether this node's mesh port runs the receive guard that can see a token. A kernel
    /// `WireGuard` device owns its socket, so the node cannot see the frame and says so here.
    pub supported: bool,
    /// For `arm`: whether the token was armed. For `take`: whether the token arrived.
    pub seen: bool,
}

/// Encode a token as 32 lowercase hex digits.
#[must_use]
pub fn token_hex(token: &Token) -> String {
    use std::fmt::Write as _;
    token
        .iter()
        .fold(String::with_capacity(32), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// Decode 32 lowercase hex digits into a token. Anything else is `None`.
#[must_use]
pub fn parse_token(text: &str) -> Option<Token> {
    let bytes = text.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut token = [0u8; 16];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (slot, [high, low]) in token.iter_mut().zip(pairs) {
        *slot = digit(*high)? << 4 | digit(*low)?;
    }
    Some(token)
}

/// A fresh random token from the OS generator. `None` when the generator fails.
#[must_use]
pub fn new_token() -> Option<Token> {
    ring::rand::generate::<Token>(&ring::rand::SystemRandom::new())
        .ok()
        .map(ring::rand::Random::expose)
}

/// The frame a mesh check sends: [`TOKEN_KIND`], three zero bytes, then the token.
#[must_use]
pub fn token_frame(token: &Token) -> [u8; TOKEN_FRAME_LEN] {
    let mut frame = [0u8; TOKEN_FRAME_LEN];
    frame[0] = TOKEN_KIND;
    frame[4..].copy_from_slice(token);
    frame
}

/// The token in `payload` when it has a token frame's exact shape.
///
/// The receive guard calls this for every datagram, so the length and kind tests come first:
/// a data packet fails on its length and costs nothing more.
#[must_use]
pub fn parse_token_frame(payload: &[u8]) -> Option<Token> {
    if payload.len() != TOKEN_FRAME_LEN {
        return None;
    }
    let [TOKEN_KIND, 0, 0, 0, token @ ..] = payload else {
        return None;
    };
    token.try_into().ok()
}

/// Whether a probe may be sent to `ip`.
///
/// Refused: every private scope from [`crate::candidates::is_private_scope`] (RFC 1918, shared
/// carrier `100.64.0.0/10`, unique local, link-local, loopback, unspecified), multicast,
/// broadcast, `0.0.0.0/8`, the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
/// `203.0.113.0/24`, `2001:db8::/32`), the benchmark range `198.18.0.0/15`, the reserved
/// `240.0.0.0/4`, the IPv6 transition prefixes that carry an IPv4 address (`64:ff9b::/96`
/// NAT64, `2002::/16` 6to4, `2001::/32` Teredo) and the discard prefix `100::/64`. The probe
/// exists to test the public path; these addresses are not on it, and
/// the network hygiene rule forbids sending to them from a host network namespace.
#[must_use]
pub fn allowed_destination(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if crate::candidates::is_private_scope(ip) || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_broadcast()
                || a == 0
                || a >= 240
                || (a, b, c) == (192, 0, 2)
                || (a, b, c) == (198, 51, 100)
                || (a, b, c) == (203, 0, 113)
                || (a == 198 && (b & 0xfe) == 18))
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            !(segments[..2] == [0x2001, 0x0db8]
                // 2001::/32 (Teredo) and 2002::/16 (6to4) embed an IPv4 address and are relayed;
                // 64:ff9b::/96 (NAT64) is translated to the embedded IPv4 address, which can be
                // private. 100::/64 is the discard prefix.
                || segments[..2] == [0x2001, 0]
                || segments[0] == 0x2002
                || segments[..6] == [0x0064, 0xff9b, 0, 0, 0, 0]
                || segments[..4] == [0x0100, 0, 0, 0])
        }
    }
}

/// The address rule both ends apply: [`allowed_destination`], or, for namespace fixtures only,
/// any address. Fixtures build their fake "public" network inside a network namespace that has
/// no route to the uplink, which the hygiene rule allows; the product never sets this.
#[must_use]
pub fn probe_allowed(ip: IpAddr) -> bool {
    #[cfg(feature = "test-support")]
    if FIXTURE_ADDRESSES.load(Ordering::Relaxed) {
        return true;
    }
    allowed_destination(ip)
}

/// Set by namespace fixtures (see [`allow_fixture_addresses`]).
#[cfg(feature = "test-support")]
static FIXTURE_ADDRESSES: AtomicBool = AtomicBool::new(false);

/// Let [`probe_allowed`] accept any address, for a fixture inside an isolated network
/// namespace. Only in `test-support` builds; the setting lasts for the process.
#[cfg(feature = "test-support")]
pub fn allow_fixture_addresses() {
    FIXTURE_ADDRESSES.store(true, Ordering::Relaxed);
}

/// Run every check, one thread per check, and return their outcomes in order.
///
/// Blocking: the caller waits at most about [`ATTEMPTS`] × [`ATTEMPT_TIMEOUT`], because the
/// checks run side by side. More than [`MAX_CHECKS`] checks get [`Outcome::NotAllowed`] each.
/// The node action never calls this on the plugin thread; [`Probes::start`] gives it a thread.
#[must_use]
pub fn run(checks: &[Check]) -> Vec<Outcome> {
    if checks.len() > MAX_CHECKS {
        return vec![Outcome::NotAllowed; checks.len()];
    }
    std::thread::scope(|scope| {
        let running: Vec<_> = checks
            .iter()
            .map(|check| scope.spawn(move || run_check(check)))
            .collect();
        running
            .into_iter()
            .map(|thread| thread.join().unwrap_or(Outcome::NoAnswer))
            .collect()
    })
}

/// One request a source runs or holds for collection.
struct Running {
    /// The coordinator's request ID.
    id: Token,
    /// When the request was taken; it is dropped after [`RESULT_KEEP`].
    started: Instant,
    /// The outcomes once every check has finished.
    outcomes: Option<Vec<Outcome>>,
}

/// The source's table of probe requests, shared by the action and the threads that run them.
/// One per process ([`probes`]). Idle, it holds nothing and runs nothing.
pub struct Probes {
    /// Requests running or waiting for collection, at most [`MAX_RUNNING`].
    running: Arc<Mutex<Vec<Running>>>,
}

impl Probes {
    /// An empty table.
    fn new() -> Self {
        Self {
            running: Arc::default(),
        }
    }

    /// Start `checks` under `id` on a new thread. `false` when the request is malformed, the ID
    /// is already known, [`MAX_RUNNING`] requests are held, or the thread cannot start.
    pub fn start(&self, id: &str, checks: Vec<Check>) -> bool {
        let Some(id) = parse_token(id) else {
            return false;
        };
        if checks.is_empty() || checks.len() > MAX_CHECKS {
            return false;
        }
        {
            let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
            running.retain(|entry| entry.started.elapsed() < RESULT_KEEP);
            if running.len() >= MAX_RUNNING || running.iter().any(|entry| entry.id == id) {
                return false;
            }
            running.push(Running {
                id,
                started: Instant::now(),
                outcomes: None,
            });
        }
        let table = self.running.clone();
        let started = std::thread::Builder::new()
            .name("mesh-ingress-probe".into())
            .spawn(move || {
                let outcomes = run(&checks);
                let mut running = table.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = running.iter_mut().find(|entry| entry.id == id) {
                    entry.outcomes = Some(outcomes);
                }
            });
        if started.is_err() {
            let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
            running.retain(|entry| entry.id != id);
            return false;
        }
        true
    }

    /// The outcome of request `id`: `None` when unknown, `Some(None)` while it runs, and the
    /// outcomes once done (the request is then forgotten).
    pub fn collect(&self, id: &str) -> Option<Option<Vec<Outcome>>> {
        let id = parse_token(id)?;
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        let index = running.iter().position(|entry| entry.id == id)?;
        if running[index].outcomes.is_none() {
            return Some(None);
        }
        Some(running.swap_remove(index).outcomes)
    }

    /// Answer one [`ProbeRequest`].
    #[must_use]
    pub fn answer(&self, request: ProbeRequest) -> ProbeReply {
        match request {
            ProbeRequest::Start { id, checks } => ProbeReply {
                accepted: self.start(&id, checks),
                done: false,
                outcomes: Vec::new(),
            },
            ProbeRequest::Result { id } => match self.collect(&id) {
                None => ProbeReply::default(),
                Some(None) => ProbeReply {
                    accepted: true,
                    done: false,
                    outcomes: Vec::new(),
                },
                Some(Some(outcomes)) => ProbeReply {
                    accepted: true,
                    done: true,
                    outcomes,
                },
            },
        }
    }
}

/// This process's probe table.
pub fn probes() -> &'static Probes {
    static TABLE: OnceLock<Probes> = OnceLock::new();
    TABLE.get_or_init(Probes::new)
}

/// Run one check with its retry.
fn run_check(check: &Check) -> Outcome {
    if check.address.port() == 0 || !probe_allowed(check.address.ip()) {
        return Outcome::NotAllowed;
    }
    match check.kind {
        CheckKind::Tls => {
            let name = check.server_name.as_deref().unwrap_or_default();
            if name.len() > MAX_SERVER_NAME || !name.bytes().all(valid_name_byte) {
                return Outcome::NotAllowed;
            }
            retry(|| tls_attempt(check.address, name))
        }
        CheckKind::Quic => retry(|| quic_attempt(check.address)),
        CheckKind::Mesh => {
            let Some(token) = check.token.as_deref().and_then(parse_token) else {
                return Outcome::NotAllowed;
            };
            mesh_send(check.address, &token)
        }
    }
}

/// Whether `byte` may appear in a DNS name sent in SNI.
fn valid_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.'
}

/// Run `attempt` up to [`ATTEMPTS`] times, stopping at the first conclusive outcome.
/// Only [`Outcome::NoAnswer`] earns a retry: a refusal or an answer is already the result.
fn retry(mut attempt: impl FnMut() -> Outcome) -> Outcome {
    let mut outcome = Outcome::NoAnswer;
    for _ in 0..ATTEMPTS {
        outcome = attempt();
        if outcome != Outcome::NoAnswer {
            break;
        }
    }
    outcome
}

/// Map a socket error to an outcome: refusals are conclusive, everything else is silence.
fn error_outcome(error: &std::io::Error) -> Outcome {
    match error.kind() {
        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset => {
            Outcome::Refused
        }
        _ => Outcome::NoAnswer,
    }
}

/// One TCP + TLS attempt: connect, send a `ClientHello`, read the first byte of the answer.
fn tls_attempt(address: SocketAddr, server_name: &str) -> Outcome {
    let started = Instant::now();
    let mut stream = match TcpStream::connect_timeout(&address, ATTEMPT_TIMEOUT) {
        Ok(stream) => stream,
        Err(error) => return error_outcome(&error),
    };
    let remaining = ATTEMPT_TIMEOUT
        .saturating_sub(started.elapsed())
        .max(Duration::from_millis(1));
    if stream.set_read_timeout(Some(remaining)).is_err()
        || stream.set_write_timeout(Some(remaining)).is_err()
    {
        return Outcome::NoAnswer;
    }
    let Some(random) = new_token() else {
        return Outcome::NoAnswer;
    };
    if let Err(error) = stream.write_all(&client_hello(server_name, &random)) {
        return error_outcome(&error);
    }
    let mut first = [0u8; 1];
    match stream.read(&mut first) {
        // 0x16 is a handshake record (`ServerHello` or `HelloRetryRequest`), 0x15 an alert. Both
        // come only from a TLS server, which is what the check wants to see.
        Ok(1) if matches!(first[0], 0x15 | 0x16) => Outcome::Answered,
        Ok(_) => Outcome::NoAnswer,
        Err(error) => error_outcome(&error),
    }
}

/// A minimal TLS 1.3 `ClientHello` for `server_name`, with `random` as its random value.
///
/// It offers the three TLS 1.3 suites, the hybrid `X25519MLKEM768` group and `x25519` with an
/// empty key share, and the usual signature schemes. A TLS 1.3 server answers it with a
/// `HelloRetryRequest`, which is enough: the check never completes a handshake and never sends
/// key material.
fn client_hello(server_name: &str, random: &Token) -> Vec<u8> {
    /// Append a big-endian `u16` length-prefixed block.
    fn block(out: &mut Vec<u8>, body: &[u8]) {
        out.extend_from_slice(&u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(body);
    }
    /// Append one extension: type, then its length-prefixed body.
    fn extension(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
        out.extend_from_slice(&kind.to_be_bytes());
        block(out, body);
    }
    let mut extensions = Vec::with_capacity(128 + server_name.len());
    if !server_name.is_empty() {
        let mut entry = vec![0u8];
        block(&mut entry, server_name.as_bytes());
        let mut list = Vec::with_capacity(entry.len() + 2);
        block(&mut list, &entry);
        extension(&mut extensions, 0x0000, &list);
    }
    // supported_groups: X25519MLKEM768, x25519.
    extension(
        &mut extensions,
        0x000a,
        &[0x00, 0x04, 0x11, 0xec, 0x00, 0x1d],
    );
    // signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, ed25519, rsa_pkcs1_sha256.
    extension(
        &mut extensions,
        0x000d,
        &[0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x08, 0x07, 0x04, 0x01],
    );
    // supported_versions: TLS 1.3.
    extension(&mut extensions, 0x002b, &[0x02, 0x03, 0x04]);
    // key_share: an empty list, so the server asks again for its chosen group.
    extension(&mut extensions, 0x0033, &[0x00, 0x00]);
    let mut hello = Vec::with_capacity(96 + extensions.len());
    hello.extend_from_slice(&[0x03, 0x03]);
    // The random field is 32 bytes; the token supplies half and the rest stays zero. It only
    // needs to be unique per attempt, since no keys are derived from it.
    hello.extend_from_slice(random);
    hello.extend_from_slice(&[0u8; 16]);
    hello.push(0);
    block(&mut hello, &[0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    hello.extend_from_slice(&[0x01, 0x00]);
    block(&mut hello, &extensions);
    let mut handshake = Vec::with_capacity(hello.len() + 4);
    handshake.push(0x01);
    let length = u32::try_from(hello.len()).unwrap_or(0).to_be_bytes();
    handshake.extend_from_slice(&length[1..]);
    handshake.extend_from_slice(&hello);
    let mut record = Vec::with_capacity(handshake.len() + 5);
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    block(&mut record, &handshake);
    record
}

/// The reserved QUIC version a check offers (RFC 9000 §15: versions of the form `0x?a?a?a?a`
/// are reserved for exactly this), so every server answers with Version Negotiation.
const RESERVED_QUIC_VERSION: u32 = 0x1a2a_3a4a;
/// A QUIC server ignores Initial-sized packets shorter than this (RFC 9000 §14.1), and only
/// answers a long-header packet of an unknown version when it is at least this long.
const QUIC_MIN_DATAGRAM: usize = 1200;

/// A UDP socket on a fresh source port of the right family, connected to `address`.
fn fresh_udp(address: SocketAddr) -> std::io::Result<UdpSocket> {
    let bind: SocketAddr = if address.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(bind)?;
    socket.connect(address)?;
    Ok(socket)
}

/// One QUIC attempt: send a reserved-version packet and match the Version Negotiation reply.
fn quic_attempt(address: SocketAddr) -> Outcome {
    let Some(ids) = new_token() else {
        return Outcome::NoAnswer;
    };
    let (destination, source) = ids.split_at(8);
    let mut packet = Vec::with_capacity(QUIC_MIN_DATAGRAM);
    packet.push(0xc0);
    packet.extend_from_slice(&RESERVED_QUIC_VERSION.to_be_bytes());
    packet.push(8);
    packet.extend_from_slice(destination);
    packet.push(8);
    packet.extend_from_slice(source);
    packet.resize(QUIC_MIN_DATAGRAM, 0);
    let socket = match fresh_udp(address) {
        Ok(socket) => socket,
        Err(error) => return error_outcome(&error),
    };
    if socket.set_read_timeout(Some(ATTEMPT_TIMEOUT)).is_err() {
        return Outcome::NoAnswer;
    }
    if let Err(error) = socket.send(&packet) {
        return error_outcome(&error);
    }
    let deadline = Instant::now() + ATTEMPT_TIMEOUT;
    let mut answer = [0u8; 1500];
    loop {
        let read = match socket.recv(&mut answer) {
            Ok(read) => read,
            Err(error) => return error_outcome(&error),
        };
        if is_version_negotiation(&answer[..read], destination, source) {
            return Outcome::Answered;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || socket.set_read_timeout(Some(left)).is_err() {
            return Outcome::NoAnswer;
        }
    }
}

/// Whether `answer` is a Version Negotiation packet for the probe whose connection IDs were
/// `sent_destination` and `sent_source`: long header, version zero, and the IDs swapped back.
fn is_version_negotiation(answer: &[u8], sent_destination: &[u8], sent_source: &[u8]) -> bool {
    let [first, 0, 0, 0, 0, rest @ ..] = answer else {
        return false;
    };
    if first & 0x80 == 0 {
        return false;
    }
    let Some((&destination_len, rest)) = rest.split_first() else {
        return false;
    };
    let Some((destination, rest)) = rest.split_at_checked(usize::from(destination_len)) else {
        return false;
    };
    let Some((&source_len, rest)) = rest.split_first() else {
        return false;
    };
    let Some((source, _)) = rest.split_at_checked(usize::from(source_len)) else {
        return false;
    };
    destination == sent_source && source == sent_destination
}

/// Send the token frame [`ATTEMPTS`] times, a short pause apart, from one fresh port.
fn mesh_send(address: SocketAddr, token: &Token) -> Outcome {
    let socket = match fresh_udp(address) {
        Ok(socket) => socket,
        Err(error) => return error_outcome(&error),
    };
    let frame = token_frame(token);
    for attempt in 0..ATTEMPTS {
        if attempt > 0 {
            // sleep: the retry is spaced so one burst of loss does not take both copies.
            std::thread::sleep(Duration::from_millis(300));
        }
        if let Err(error) = socket.send(&frame) {
            return error_outcome(&error);
        }
    }
    Outcome::Sent
}

/// One armed token on the target.
struct Armed {
    /// The coordinator's random token.
    token: Token,
    /// After this instant an arriving frame no longer counts.
    deadline: Instant,
    /// Whether the token's frame arrived before the deadline.
    seen: bool,
}

/// The target's table of armed tokens, shared by the receive guard (which reports frames) and
/// the expect action (which arms and waits).
///
/// It is one per process ([`expectations`]) because the receive guard and the node actions live
/// in the same infraternal agent process but are built in different places. An empty table costs
/// the guard one length test per datagram, and a token-shaped frame one atomic load: the lock is
/// only taken while a token is armed, so frames sent from outside cannot contend on it.
pub struct Expectations {
    /// Armed tokens, at most [`MAX_ARMED`] live ones.
    armed: Mutex<Vec<Armed>>,
    /// How many entries `armed` holds. Written only while the lock is held, after the change, so
    /// a zero read means no token was armed when the frame was looked at.
    count: AtomicUsize,
    /// Set once a receive guard has been built in this process.
    guard: AtomicBool,
}

impl Expectations {
    /// An empty table with no guard attached.
    const fn new() -> Self {
        Self {
            armed: Mutex::new(Vec::new()),
            count: AtomicUsize::new(0),
            guard: AtomicBool::new(false),
        }
    }

    /// Record that a receive guard runs in this process, so tokens can be seen.
    pub fn attach_guard(&self) {
        self.guard.store(true, Ordering::Release);
    }

    /// Whether a receive guard runs in this process.
    #[must_use]
    pub fn supported(&self) -> bool {
        self.guard.load(Ordering::Acquire)
    }

    /// Arm `token` until `ttl` from now. Expired entries are dropped first. Returns `false` when
    /// [`MAX_ARMED`] live tokens are already armed.
    pub fn arm(&self, token: Token, ttl: Duration) -> bool {
        let now = Instant::now();
        let mut armed = self.armed.lock().unwrap_or_else(PoisonError::into_inner);
        armed.retain(|entry| entry.deadline > now);
        if let Some(entry) = armed.iter_mut().find(|entry| entry.token == token) {
            entry.deadline = now + ttl.min(MAX_EXPECT_WAIT);
            self.count.store(armed.len(), Ordering::Release);
            return true;
        }
        if armed.len() >= MAX_ARMED {
            self.count.store(armed.len(), Ordering::Release);
            return false;
        }
        armed.push(Armed {
            token,
            deadline: now + ttl.min(MAX_EXPECT_WAIT),
            seen: false,
        });
        self.count.store(armed.len(), Ordering::Release);
        true
    }

    /// Called by the receive guard for a datagram. Returns `true` when it was a token frame (armed
    /// or not), which the guard then drops instead of passing to `WireGuard`.
    pub fn note(&self, payload: &[u8]) -> bool {
        let Some(token) = parse_token_frame(payload) else {
            return false;
        };
        if self.count.load(Ordering::Acquire) == 0 {
            return true;
        }
        let mut armed = self.armed.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = armed
            .iter_mut()
            .find(|entry| entry.token == token && entry.deadline > Instant::now())
        {
            entry.seen = true;
        }
        true
    }

    /// Whether `token` arrived; the token is forgotten either way. A token that was never armed
    /// (or expired before arriving) is `false`.
    pub fn take(&self, token: &Token) -> bool {
        let now = Instant::now();
        let mut armed = self.armed.lock().unwrap_or_else(PoisonError::into_inner);
        let seen = armed
            .iter()
            .position(|entry| entry.token == *token)
            .is_some_and(|index| armed.swap_remove(index).seen);
        armed.retain(|entry| entry.deadline > now);
        self.count.store(armed.len(), Ordering::Release);
        seen
    }

    /// Answer one [`ExpectRequest`].
    #[must_use]
    pub fn answer(&self, request: &ExpectRequest) -> ExpectReply {
        let supported = self.supported();
        let seen = match request {
            ExpectRequest::Arm { token, ttl_ms } => parse_token(token)
                .is_some_and(|token| supported && self.arm(token, Duration::from_millis(*ttl_ms))),
            ExpectRequest::Take { token } => {
                parse_token(token).is_some_and(|token| self.take(&token))
            }
        };
        ExpectReply { supported, seen }
    }
}

/// This process's token table.
pub fn expectations() -> &'static Expectations {
    static TABLE: OnceLock<Expectations> = OnceLock::new();
    TABLE.get_or_init(Expectations::new)
}

/// Tests for the wire shapes, the address rule and the check loops on loopback.
#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "a malformed fixture literal must stop the test loudly"
    )]
    use super::*;

    /// A token survives the hex round trip, and malformed text is refused.
    #[test]
    fn tokens_round_trip_through_hex() {
        let token = [0xab; 16];
        assert_eq!(parse_token(&token_hex(&token)), Some(token));
        assert_eq!(parse_token("AB"), None);
        assert_eq!(parse_token(&"AB".repeat(16)), None, "only lowercase");
        assert_eq!(parse_token(&"zz".repeat(16)), None);
    }

    /// Only the exact frame shape is a token frame; every other datagram passes through.
    #[test]
    fn token_frames_have_one_exact_shape() {
        let token = [7; 16];
        let frame = token_frame(&token);
        assert_eq!(parse_token_frame(&frame), Some(token));
        assert_eq!(parse_token_frame(&frame[..19]), None);
        let mut dirty = frame;
        dirty[2] = 1;
        assert_eq!(parse_token_frame(&dirty), None, "padding must be zero");
        let mut other = frame;
        other[0] = 0xF2;
        assert_eq!(parse_token_frame(&other), None);
        assert_eq!(parse_token_frame(&[1; 148]), None, "a handshake initiation");
    }

    /// The address rule refuses every range the hygiene rule names and allows public ones.
    #[test]
    fn the_address_rule_refuses_private_and_documentation_ranges() {
        for refused in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.1.1",
            "0.1.2.3",
            "192.0.2.10",
            "198.51.100.10",
            "203.0.113.10",
            "198.18.0.1",
            "198.19.255.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:10.0.0.1",
            "::ffff:203.0.113.1",
            "64:ff9b::a00:1",
            "64:ff9b::808:808",
            "2002:a00:1::1",
            "2001:0:4136:e378::1",
            "100::1",
            "100::ffff:ffff:ffff:ffff",
        ] {
            let ip: IpAddr = refused.parse().unwrap();
            assert!(!allowed_destination(ip), "{refused} must be refused");
        }
        for allowed in [
            "1.1.1.1",
            "100.128.0.1",
            "198.20.0.1",
            "2a01:4f8::1",
            "::ffff:8.8.8.8",
            "2001:4860::8888",
            "64:ff9b:1::1",
            "100:0:0:1::1",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(allowed_destination(ip), "{allowed} must be allowed");
        }
    }

    /// The product refuses loopback before sending anything, whatever the kind.
    #[test]
    fn checks_to_refused_addresses_send_nothing() {
        let checks = Checks {
            checks: vec![
                Check {
                    kind: CheckKind::Quic,
                    address: "127.0.0.1:443".parse().unwrap(),
                    server_name: None,
                    token: None,
                },
                Check {
                    kind: CheckKind::Mesh,
                    address: "10.0.0.1:10254".parse().unwrap(),
                    server_name: None,
                    token: Some(token_hex(&[1; 16])),
                },
            ],
        };
        #[cfg(not(feature = "test-support"))]
        assert_eq!(run(&checks.checks), vec![Outcome::NotAllowed; 2]);
        let too_many = vec![checks.checks[0].clone(); MAX_CHECKS + 1];
        assert_eq!(run(&too_many), vec![Outcome::NotAllowed; MAX_CHECKS + 1]);
    }

    /// The `ClientHello` is one well-formed handshake record whose lengths add up.
    #[test]
    fn the_client_hello_is_well_formed() {
        let hello = client_hello("ssh.example.org", &[9; 16]);
        assert_eq!(&hello[..3], &[0x16, 0x03, 0x01]);
        let record = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
        assert_eq!(record, hello.len() - 5);
        assert_eq!(hello[5], 0x01);
        let body = usize::from(hello[7]) << 8 | usize::from(hello[8]);
        assert_eq!(body, hello.len() - 9);
        assert!(hello.windows(15).any(|window| window == b"ssh.example.org"));
    }

    /// Version Negotiation must echo both connection IDs, swapped.
    #[test]
    fn version_negotiation_must_echo_the_connection_ids() {
        let sent_destination = [1u8; 8];
        let sent_source = [2u8; 8];
        let mut answer = vec![0x80, 0, 0, 0, 0, 8];
        answer.extend_from_slice(&sent_source);
        answer.push(8);
        answer.extend_from_slice(&sent_destination);
        answer.extend_from_slice(&[0, 0, 0, 1]);
        assert!(is_version_negotiation(
            &answer,
            &sent_destination,
            &sent_source
        ));
        let mut wrong = answer.clone();
        wrong[6] = 9;
        assert!(!is_version_negotiation(
            &wrong,
            &sent_destination,
            &sent_source
        ));
        let mut short_header = answer;
        short_header[0] = 0x40;
        assert!(!is_version_negotiation(
            &short_header,
            &sent_destination,
            &sent_source
        ));
    }

    /// An armed token is seen once its frame arrives; an unarmed or other token is not.
    #[test]
    fn an_armed_token_is_seen_and_then_forgotten() {
        let table = Expectations::new();
        let token = [3; 16];
        assert!(table.arm(token, Duration::from_secs(2)));
        assert!(
            table.note(&token_frame(&[4; 16])),
            "any token frame is consumed"
        );
        assert!(!table.note(&[1; 148]), "a WireGuard packet is not consumed");
        assert!(table.note(&token_frame(&token)));
        assert!(table.take(&token));
        assert!(!table.take(&token), "forgotten after the take");
    }

    /// With nothing armed, a token-shaped frame from outside is dropped without taking the lock:
    /// the test holds the lock, and `note` must still return. Once a token is armed and taken,
    /// the table is back to that lock-free state.
    #[test]
    fn an_unarmed_table_drops_token_frames_without_the_lock() {
        let table: &'static Expectations = Box::leak(Box::new(Expectations::new()));
        let frame = token_frame(&[5; 16]);
        let held = table.armed.lock().unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(table.note(&frame)).unwrap());
        assert_eq!(
            finished.recv_timeout(Duration::from_secs(5)),
            Ok(true),
            "note waited for the lock with nothing armed"
        );
        drop(held);
        assert!(table.arm([6; 16], Duration::from_secs(2)));
        assert_eq!(table.count.load(Ordering::Acquire), 1);
        assert!(!table.take(&[6; 16]));
        assert_eq!(table.count.load(Ordering::Acquire), 0);
    }

    /// The probe action sends packets, so it is declared as a write: a read needs no proof
    /// (D333) and is shown to tools as read-only. The expect action only arms a local table.
    #[test]
    fn the_probe_action_is_not_a_read() {
        let effect = |id: &str| {
            crate::node_actions::CONTROL_ACTIONS
                .iter()
                .find(|action| action.id == id)
                .map(|action| action.effect)
        };
        assert_eq!(
            effect(PROBE_ACTION),
            Some(infraternal_plugin_api::Effect::Write)
        );
        assert_eq!(
            effect(EXPECT_ACTION),
            Some(infraternal_plugin_api::Effect::Read)
        );
    }

    /// A token that never arrives is not seen, and is forgotten too.
    #[test]
    fn a_missing_token_is_not_seen() {
        let table = Expectations::new();
        let token = [5; 16];
        assert!(table.arm(token, Duration::from_secs(2)));
        assert!(!table.take(&token));
        assert_eq!(table.armed.lock().unwrap().len(), 0);
    }

    /// A token that arrives after its deadline does not count.
    #[test]
    fn a_late_token_does_not_count() {
        let table = Expectations::new();
        let token = [8; 16];
        assert!(table.arm(token, Duration::ZERO));
        assert!(table.note(&token_frame(&token)));
        assert!(!table.take(&token));
    }

    /// A source answers `start` at once and hands the outcome over once, on collection.
    #[test]
    fn a_probe_request_is_started_then_collected_once() {
        let table = Probes::new();
        let id = token_hex(&[9; 16]);
        let checks = vec![Check {
            kind: CheckKind::Quic,
            address: "127.0.0.1:9".parse().unwrap(),
            server_name: None,
            token: None,
        }];
        let started = Instant::now();
        assert!(table.start(&id, checks.clone()));
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "start never waits"
        );
        assert!(!table.start(&id, checks), "an ID runs once");
        let mut outcome = None;
        for _ in 0..100 {
            match table.collect(&id) {
                Some(Some(outcomes)) => {
                    outcome = Some(outcomes);
                    break;
                }
                Some(None) => {
                    // sleep: polls a background thread that finishes within milliseconds.
                    std::thread::sleep(Duration::from_millis(50));
                }
                None => panic!("the request vanished"),
            }
        }
        assert_eq!(outcome.map(|outcomes| outcomes.len()), Some(1));
        assert!(table.collect(&id).is_none(), "collected once");
        assert!(!table.start("nonsense", Vec::new()));
    }

    /// The table never holds more than its cap of live tokens.
    #[test]
    fn the_table_is_capped() {
        let table = Expectations::new();
        for index in 0..MAX_ARMED {
            assert!(table.arm([u8::try_from(index).unwrap(); 16], Duration::from_secs(2)));
        }
        assert!(!table.arm([0xff; 16], Duration::from_secs(2)));
    }

    /// A node without a receive guard says so and arms nothing.
    #[test]
    fn a_node_without_a_guard_reports_unsupported() {
        let table = Expectations::new();
        let reply = table.answer(&ExpectRequest::Arm {
            token: token_hex(&[6; 16]),
            ttl_ms: 1000,
        });
        assert_eq!(
            reply,
            ExpectReply {
                supported: false,
                seen: false
            }
        );
        table.attach_guard();
        let reply = table.answer(&ExpectRequest::Arm {
            token: token_hex(&[6; 16]),
            ttl_ms: 1000,
        });
        assert_eq!(
            reply,
            ExpectReply {
                supported: true,
                seen: true
            }
        );
    }

    /// The wire shapes are stable JSON.
    #[test]
    fn the_wire_shapes_are_stable() {
        let request = ExpectRequest::Take {
            token: "00".repeat(16),
        };
        assert_eq!(
            serde_json::to_string(&request).unwrap(),
            format!(r#"{{"step":"take","token":"{}"}}"#, "00".repeat(16))
        );
        let reply = ProbeReply {
            accepted: true,
            done: true,
            outcomes: vec![Outcome::Answered, Outcome::NoAnswer],
        };
        assert_eq!(
            serde_json::to_string(&reply).unwrap(),
            r#"{"accepted":true,"done":true,"outcomes":["answered","no_answer"]}"#
        );
        assert!(
            serde_json::from_str::<ExpectRequest>(r#"{"step":"take","token":"00","extra":1}"#)
                .is_err(),
            "unknown fields are refused"
        );
    }
}
