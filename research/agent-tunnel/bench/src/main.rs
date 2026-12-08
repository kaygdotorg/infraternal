//! Prototype measurement: three ways an infraternal agent can end a WireGuard tunnel (#801, JU10d).
//!
//! Q6 (owner, 2026-12-08) removes the server path with no exemption, so a host without the node
//! service (the server's own host, rootless hosts, macOS without the root helper) must end the
//! encrypted tunnel itself. This bench compares the three shapes that design could take, all on
//! the workspace's pinned GotaTun:
//!
//! - `tun`: today's node service. A GotaTun device writes decrypted packets into a kernel TUN,
//!   and a kernel UDP socket on the mesh address answers. Needs `CAP_NET_ADMIN` (run it inside
//!   `unshare -Urn`, which gives that capability in a private network namespace).
//! - `device`: the same GotaTun device with no TUN. Decrypted packets go straight to an in-process
//!   handler, and replies go back through a channel. No privilege at all.
//! - `tunn`: one bare `Tunn` per link on one UDP socket and one thread, the shape the browser
//!   peer uses (`crates/infraternal-browser-peer`).
//!
//! The client is the same in every mode: a bare `Tunn` on a blocking UDP socket that speaks the
//! browser peer's segment framing (IPv4/UDP to port 51821, 8-byte segment header). Messages:
//! `E` echo, `S` sink (count only), `Z` zero the counters, `R` report counters.
//!
//! Throwaway: the keys are fixed bench constants, never product keys.

use bytes::BytesMut;
use gotatun::{
    device::{DeviceBuilder, Peer},
    noise::{PresharedKey, Tunn, TunnResult, index_table::IndexTable, rate_limiter::RateLimiter},
    packet::{Ip, Packet, PacketBufPool, WgKind},
    tun::{IpRecv, IpSend, MtuWatcher},
    x25519::{PublicKey, StaticSecret},
};
use std::{
    io,
    net::{Ipv4Addr, UdpSocket},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

/// Inner MTU, the browser peer's value (fits the relay datagram limit).
const MTU: u16 = 1_100;
/// The browser peer's tunnel UDP port.
const TUNNEL_PORT: u16 = 51_821;
/// Mesh address of the client.
const CLIENT_IP: [u8; 4] = [10, 77, 0, 1];
/// Mesh address of the node.
const NODE_IP: [u8; 4] = [10, 77, 0, 2];
/// Underlay UDP port the node listens on.
const NODE_PORT: u16 = 51_900;
/// Segment framing flags: first and last chunk.
const FLAGS_WHOLE: u8 = 0x03;
/// Bench-only fixed preshared key (stands in for the ML-KEM-derived one).
const PSK: [u8; 32] = [7; 32];

/// Bench-only fixed static secret for one side.
fn secret(byte: u8) -> StaticSecret {
    StaticSecret::from([byte; 32])
}

/// Process CPU time (user + system) in microseconds.
fn cpu_us() -> u64 {
    // SAFETY: getrusage writes into the zeroed struct we own.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: RUSAGE_SELF with a valid pointer.
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    let us = |t: libc::timeval| t.tv_sec as u64 * 1_000_000 + t.tv_usec as u64;
    us(usage.ru_utime) + us(usage.ru_stime)
}

/// Resident set size of this process in KiB.
///
/// `/proc/self/statm` counts pages, so the page size comes from the kernel: hosts with 16 KiB or
/// 64 KiB pages would be under-reported with a fixed 4 KiB.
fn rss_kb() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    let pages: u64 = statm
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    // SAFETY: sysconf only reads a system constant.
    let page_bytes = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096);
    pages * page_bytes / 1024
}

/// Counters the node keeps between a `Z` and an `R` message.
struct Stats {
    bytes: u64,
    cpu_mark: u64,
    wall_mark: Instant,
}

impl Stats {
    /// Fresh counters, with CPU and wall clock marked now.
    fn new() -> Self {
        Self {
            bytes: 0,
            cpu_mark: cpu_us(),
            wall_mark: Instant::now(),
        }
    }
}

/// Answer one segment (header + payload) with the reply segment, if any.
fn respond(segment: &[u8], stats: &Mutex<Stats>) -> Option<Vec<u8>> {
    let payload = segment.get(8..)?;
    match payload.first()? {
        b'E' => Some(segment.to_vec()),
        b'S' => {
            stats.lock().unwrap().bytes += payload.len() as u64;
            None
        }
        b'Z' => {
            *stats.lock().unwrap() = Stats::new();
            Some(seg(b"Zok"))
        }
        b'R' => {
            let s = stats.lock().unwrap();
            let text = format!(
                "Rbytes={} cpu_us={} wall_ms={} rss_kb={}",
                s.bytes,
                cpu_us() - s.cpu_mark,
                s.wall_mark.elapsed().as_millis(),
                rss_kb()
            );
            Some(seg(text.as_bytes()))
        }
        _ => None,
    }
}

/// One whole-message segment around `payload`.
fn seg(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&[FLAGS_WHOLE, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Wrap a segment in IPv4/UDP between the mesh addresses.
fn ip_wrap(src: [u8; 4], dst: [u8; 4], segment: &[u8]) -> Vec<u8> {
    let udp_len = 8 + segment.len();
    let total = 20 + udp_len;
    let mut f = vec![0_u8; total];
    f[0] = 0x45;
    f[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    f[8] = 64;
    f[9] = 17;
    f[12..16].copy_from_slice(&src);
    f[16..20].copy_from_slice(&dst);
    let mut sum = 0_u32;
    for i in (0..20).step_by(2) {
        sum += u32::from(u16::from_be_bytes([f[i], f[i + 1]]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    f[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    f[20..22].copy_from_slice(&TUNNEL_PORT.to_be_bytes());
    f[22..24].copy_from_slice(&TUNNEL_PORT.to_be_bytes());
    f[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    f[28..].copy_from_slice(segment);
    f
}

/// The segment inside an IPv4/UDP packet (no options), trimmed to the IP length.
fn ip_unwrap(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < 28 || packet[0] != 0x45 || packet[9] != 17 {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    packet.get(28..total)
}

/// A bare tunnel between two fixed bench keys.
fn tunn(own: u8, peer: u8) -> Tunn {
    let private = secret(own);
    let public = PublicKey::from(&private);
    Tunn::new(
        private,
        PublicKey::from(&secret(peer)),
        Some(PresharedKey::new(PSK)),
        None,
        IndexTable::from_os_rng(),
        Arc::new(RateLimiter::new(&public, u64::MAX)),
    )
}

/// Contiguous wire bytes of a WireGuard message.
fn wire(kind: WgKind) -> Packet {
    Packet::from(kind)
}

// ---------------------------------------------------------------------------------------------
// Node, mode `tunn`: one bare tunnel per link, one thread, like the browser peer.

/// Run the bare-tunnel node until killed.
fn node_tunn() -> io::Result<()> {
    let socket = UdpSocket::bind(("0.0.0.0", NODE_PORT))?;
    let mut tunnel = tunn(2, 1);
    let stats = Mutex::new(Stats::new());
    let mut buf = vec![0_u8; 65_536];
    eprintln!("node tunn ready rss_kb={}", rss_kb());
    loop {
        let (n, from) = socket.recv_from(&mut buf)?;
        let Ok(packet) = Packet::from_bytes(BytesMut::from(&buf[..n])).try_into_wg() else {
            continue;
        };
        match tunnel.handle_incoming_packet(packet) {
            TunnResult::WriteToNetwork(out) => {
                socket.send_to(&wire(out), from)?;
                for queued in tunnel.get_queued_packets(|| MTU) {
                    socket.send_to(&wire(queued), from)?;
                }
            }
            TunnResult::WriteToTunnel(plain) if !plain.is_empty() => {
                let Some(segment) = ip_unwrap(&plain) else {
                    continue;
                };
                if let Some(reply) = respond(segment, &stats) {
                    let ip = ip_wrap(NODE_IP, CLIENT_IP, &reply);
                    if let Some(out) = tunnel
                        .handle_outgoing_packet(Packet::from_bytes(BytesMut::from(&ip[..])), || MTU)
                    {
                        socket.send_to(&wire(out), from)?;
                    }
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Node, mode `device`: the GotaTun device with an in-process packet endpoint instead of a TUN.

/// Decrypted packets from the device: answered inline, replies queued for encryption.
#[derive(Clone)]
struct AppSend {
    replies: mpsc::UnboundedSender<Vec<u8>>,
    stats: Arc<Mutex<Stats>>,
}

impl IpSend for AppSend {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        let bytes = packet.into_bytes();
        if let Some(segment) = ip_unwrap(&bytes)
            && let Some(reply) = respond(segment, &self.stats)
        {
            let _ = self.replies.send(ip_wrap(NODE_IP, CLIENT_IP, &reply));
        }
        Ok(())
    }
}

/// Replies waiting to be encrypted, read by the device as if from a TUN.
struct AppRecv {
    replies: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl IpRecv for AppRecv {
    async fn recv<'a>(
        &'a mut self,
        pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        let first = self
            .replies
            .recv()
            .await
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        let mut out = Vec::with_capacity(4);
        let push = |bytes: Vec<u8>, out: &mut Vec<Packet<Ip>>| {
            let mut packet = pool.get();
            packet.truncate(bytes.len());
            packet.copy_from_slice(&bytes);
            if let Ok(ip) = packet.try_into_ip() {
                out.push(ip);
            }
        };
        push(first, &mut out);
        while out.len() < 64 {
            match self.replies.try_recv() {
                Ok(bytes) => push(bytes, &mut out),
                Err(_) => break,
            }
        }
        Ok(out.into_iter())
    }

    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::new(MTU)
    }
}

/// The one peer every node mode admits: the client, with its mesh address.
fn client_peer() -> Peer {
    Peer::new(PublicKey::from(&secret(1)))
        .with_allowed_ip("10.77.0.1/32".parse().expect("valid network"))
        .with_preshared_key(PresharedKey::new(PSK))
}

/// Engine runtime sized like the product's (`ENGINE_WORKERS_MAX` = 4). `BENCH_WORKERS` overrides
/// the count, to see what a one-thread engine costs in wake-up latency.
fn engine_runtime() -> tokio::runtime::Runtime {
    let workers = std::env::var("BENCH_WORKERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map_or(1, |n| n.get())
                .min(4)
        });
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .expect("runtime")
}

/// Run the TUN-less device node until killed.
fn node_device() -> io::Result<()> {
    engine_runtime().block_on(async {
        let (tx, rx) = mpsc::unbounded_channel();
        let stats = Arc::new(Mutex::new(Stats::new()));
        let _device = DeviceBuilder::new()
            .with_default_udp()
            .with_listen_port(NODE_PORT)
            .with_private_key(secret(2))
            .with_ip_pair(AppSend { replies: tx, stats }, AppRecv { replies: rx })
            .with_peer(client_peer())
            .build()
            .await
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        eprintln!("node device ready rss_kb={}", rss_kb());
        std::future::pending::<io::Result<()>>().await
    })
}

// ---------------------------------------------------------------------------------------------
// Node, mode `tun`: the GotaTun device on a kernel TUN; a kernel UDP socket answers.

/// Run the TUN node (needs CAP_NET_ADMIN) until killed.
fn node_tun() -> io::Result<()> {
    engine_runtime().block_on(async {
        let _device = DeviceBuilder::new()
            .with_default_udp()
            .with_listen_port(NODE_PORT)
            .with_private_key(secret(2))
            .create_tun("agt0")
            .map_err(|e| io::Error::other(format!("{e:?}")))?
            .with_peer(client_peer())
            .build()
            .await
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        for args in [
            &["addr", "add", "10.77.0.2/24", "dev", "agt0"][..],
            &["link", "set", "agt0", "mtu", "1100", "up"][..],
        ] {
            let ok = std::process::Command::new("ip")
                .args(args)
                .status()?
                .success();
            if !ok {
                return Err(io::Error::other("ip failed"));
            }
        }
        std::thread::spawn(|| {
            let socket = UdpSocket::bind((Ipv4Addr::from(NODE_IP), TUNNEL_PORT)).expect("bind");
            let stats = Mutex::new(Stats::new());
            let mut buf = vec![0_u8; 65_536];
            loop {
                let (n, from) = socket.recv_from(&mut buf).expect("recv");
                if let Some(reply) = respond(&buf[..n], &stats) {
                    let _ = socket.send_to(&reply, from);
                }
            }
        });
        eprintln!("node tun ready rss_kb={}", rss_kb());
        std::future::pending::<io::Result<()>>().await
    })
}

// ---------------------------------------------------------------------------------------------
// Client: a bare tunnel on a blocking socket, the same for every node mode.

/// The bench client's tunnel and socket.
struct Client {
    tunnel: Tunn,
    socket: UdpSocket,
    buf: Vec<u8>,
}

impl Client {
    /// Connect to the node on loopback and finish the WireGuard handshake.
    fn connect() -> io::Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.connect(("127.0.0.1", NODE_PORT))?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut client = Self {
            tunnel: tunn(1, 2),
            socket,
            buf: vec![0_u8; 65_536],
        };
        let init = client
            .tunnel
            .format_handshake_initiation(false)
            .ok_or_else(|| io::Error::other("no initiation"))?;
        client.socket.send(&wire(WgKind::HandshakeInit(init)))?;
        // The response; the client then has a session.
        client.recv_message()?;
        Ok(client)
    }

    /// Encrypt and send one whole-message segment.
    fn send(&mut self, payload: &[u8]) -> io::Result<()> {
        let ip = ip_wrap(CLIENT_IP, NODE_IP, &seg(payload));
        if let Some(out) = self
            .tunnel
            .handle_outgoing_packet(Packet::from_bytes(BytesMut::from(&ip[..])), || MTU)
        {
            self.socket.send(&wire(out))?;
        }
        Ok(())
    }

    /// Receive until one application message (or the handshake completion) arrives.
    fn recv_message(&mut self) -> io::Result<Vec<u8>> {
        loop {
            let n = self.socket.recv(&mut self.buf)?;
            let Ok(packet) = Packet::from_bytes(BytesMut::from(&self.buf[..n])).try_into_wg()
            else {
                continue;
            };
            match self.tunnel.handle_incoming_packet(packet) {
                TunnResult::WriteToNetwork(out) => {
                    self.socket.send(&wire(out))?;
                    for queued in self.tunnel.get_queued_packets(|| MTU) {
                        self.socket.send(&wire(queued))?;
                    }
                    return Ok(Vec::new());
                }
                TunnResult::WriteToTunnel(plain) if !plain.is_empty() => {
                    if let Some(segment) = ip_unwrap(&plain) {
                        return Ok(segment.get(8..).unwrap_or_default().to_vec());
                    }
                }
                TunnResult::Err(e) => return Err(io::Error::other(format!("{e:?}"))),
                _ => {}
            }
        }
    }

    /// Ask for a message and wait for the reply that starts with the same byte.
    fn call(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        self.send(payload)?;
        loop {
            let reply = self.recv_message()?;
            if reply.first() == payload.first() {
                return Ok(reply);
            }
        }
    }
}

/// Percentile of sorted microsecond samples.
fn pct(sorted: &[f64], p: f64) -> f64 {
    let index = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[index]
}

/// Echo `count` keystroke-sized messages, `pace` apart; print percentiles and node CPU.
fn echo(client: &mut Client, count: usize, pace: Duration, label: &str) -> io::Result<()> {
    client.call(b"Z")?;
    let mut samples = Vec::with_capacity(count);
    for _ in 0..count {
        let t = Instant::now();
        client.call(b"Ek")?;
        samples.push(t.elapsed().as_secs_f64() * 1e6);
        if !pace.is_zero() {
            std::thread::sleep(pace);
        }
    }
    let report = String::from_utf8_lossy(&client.call(b"R")?).into_owned();
    samples.sort_by(f64::total_cmp);
    println!(
        "echo {label} n={count} p50_us={:.1} p90_us={:.1} p99_us={:.1} p999_us={:.1} max_us={:.1} node:{}",
        pct(&samples, 0.5),
        pct(&samples, 0.9),
        pct(&samples, 0.99),
        pct(&samples, 0.999),
        samples[samples.len() - 1],
        &report[1..]
    );
    Ok(())
}

/// Send 1 KiB sink segments for `seconds`, `window` segments per echo round trip (a crude
/// ack clock, so no mode is judged on how much a burst overflows its socket buffer); print
/// delivered goodput and node CPU per GB.
fn bulk(client: &mut Client, seconds: f64, window: usize) -> io::Result<()> {
    client.call(b"Z")?;
    let mut payload = vec![b'x'; 1_024];
    payload[0] = b'S';
    client
        .socket
        .set_read_timeout(Some(Duration::from_millis(100)))?;
    let start = Instant::now();
    let mut sent = 0_u64;
    let mut stalls = 0_u64;
    while start.elapsed().as_secs_f64() < seconds {
        for _ in 0..window {
            client.send(&payload)?;
            sent += payload.len() as u64;
        }
        if client.call(b"Ea").is_err() {
            stalls += 1;
        }
    }
    client
        .socket
        .set_read_timeout(Some(Duration::from_secs(2)))?;
    eprintln!("bulk window={window} stalls={stalls}");
    let send_secs = start.elapsed().as_secs_f64();
    std::thread::sleep(Duration::from_millis(300));
    let report = String::from_utf8_lossy(&client.call(b"R")?).into_owned();
    let field = |name: &str| -> f64 {
        report
            .split_whitespace()
            .find_map(|kv| kv.strip_prefix(name).and_then(|v| v.parse().ok()))
            .unwrap_or(0.0)
    };
    let bytes = field("Rbytes=");
    let cpu = field("cpu_us=");
    println!(
        "bulk w={window} offered_mbit={:.0} delivered_mbit={:.0} loss_pct={:.2} node_cpu_s_per_gb={:.3} node:{}",
        sent as f64 * 8.0 / send_secs / 1e6,
        bytes * 8.0 / send_secs / 1e6,
        100.0 * (1.0 - bytes / sent as f64),
        cpu / 1e6 / (bytes / 1e9),
        &report[1..]
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Memory: what one more established session costs on the node side.

/// Print the RSS cost of `n` established bare tunnels (`tunn`) or of a device with `n` peers
/// (`device`). Run each in a fresh process: freed memory is reused, so deltas inside one process
/// after a drop are meaningless.
fn mem(mode: &str, n: usize) -> io::Result<()> {
    if mode == "tunn" {
        // n client/node pairs with fresh keys, handshaken in memory, so sessions are real.
        let base = rss_kb();
        let mut pairs = Vec::with_capacity(n);
        for i in 0..n {
            let key = |salt: u8| {
                let mut k = [salt; 32];
                // Bytes 1..9: X25519 clamping rewrites bits of bytes 0 and 31.
                k[1..9].copy_from_slice(&(i as u64).to_le_bytes());
                StaticSecret::from(k)
            };
            let (a_secret, b_secret) = (key(3), key(5));
            let a_pub = PublicKey::from(&a_secret);
            let b_pub = PublicKey::from(&b_secret);
            let make = |own: StaticSecret, own_pub: PublicKey, peer: PublicKey| {
                Tunn::new(
                    own,
                    peer,
                    Some(PresharedKey::new(PSK)),
                    None,
                    IndexTable::from_os_rng(),
                    Arc::new(RateLimiter::new(&own_pub, u64::MAX)),
                )
            };
            let mut a = make(a_secret, a_pub, b_pub);
            let mut b = make(b_secret, b_pub, a_pub);
            let init = a.format_handshake_initiation(false).expect("init");
            let TunnResult::WriteToNetwork(resp) =
                b.handle_incoming_packet(WgKind::HandshakeInit(init))
            else {
                panic!("no response")
            };
            if let TunnResult::WriteToNetwork(keepalive) = a.handle_incoming_packet(resp) {
                let _ = b.handle_incoming_packet(keepalive);
            }
            pairs.push((a, b));
        }
        let kb = rss_kb() - base;
        println!(
            "mem tunn n={n} pairs_kb={kb} per_tunnel_one_side_bytes={:.0} process_rss_kb={}",
            kb as f64 * 1024.0 / (2 * n) as f64,
            rss_kb()
        );
        return Ok(());
    }
    let runtime = engine_runtime();
    runtime.block_on(async {
        let before = rss_kb();
        let (tx, rx) = mpsc::unbounded_channel();
        let stats = Arc::new(Mutex::new(Stats::new()));
        let peers = (0..n).map(|i| {
            let mut k = [9_u8; 32];
            k[1..9].copy_from_slice(&(i as u64).to_le_bytes());
            let o = (i + 2) as u32;
            Peer::new(PublicKey::from(&StaticSecret::from(k)))
                .with_allowed_ip(
                    format!("10.{}.{}.{}/32", 100 + (o >> 16), (o >> 8) & 255, o & 255)
                        .parse()
                        .expect("network"),
                )
                .with_preshared_key(PresharedKey::new(PSK))
        });
        let device = DeviceBuilder::new()
            .with_default_udp()
            .with_listen_port(0)
            .with_private_key(secret(2))
            .with_ip_pair(AppSend { replies: tx, stats }, AppRecv { replies: rx })
            .with_peers(peers)
            .build()
            .await
            .expect("device");
        tokio::time::sleep(Duration::from_millis(300)).await;
        println!(
            "mem device n={n} device_kb={} process_rss_kb={}",
            rss_kb() - before,
            rss_kb()
        );
        drop(device);
    });
    Ok(())
}

/// Dispatch `node <mode>`, `client <label> [n]` or `mem tunn|device [n]`.
fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("node") => match args.get(2).map(String::as_str) {
            Some("tunn") => node_tunn(),
            Some("device") => node_device(),
            Some("tun") => node_tun(),
            _ => Err(io::Error::other("node tunn|device|tun")),
        },
        Some("client") => {
            let label = args.get(2).cloned().unwrap_or_default();
            let count: usize = args.get(3).and_then(|v| v.parse().ok()).unwrap_or(20_000);
            let mut client = Client::connect()?;
            // Warm up the session and caches.
            for _ in 0..500 {
                client.call(b"Ew")?;
            }
            echo(
                &mut client,
                count,
                Duration::ZERO,
                &format!("{label} back-to-back"),
            )?;
            echo(
                &mut client,
                count / 4,
                Duration::from_millis(5),
                &format!("{label} paced-5ms"),
            )?;
            bulk(&mut client, 5.0, 16)?;
            bulk(&mut client, 5.0, 64)?;
            Ok(())
        }
        Some("mem") => mem(
            args.get(2).map_or("tunn", String::as_str),
            args.get(3).and_then(|v| v.parse().ok()).unwrap_or(1_000),
        ),
        _ => Err(io::Error::other(
            "usage: node <mode> | client <label> [n] | mem tunn|device [n]",
        )),
    }
}
