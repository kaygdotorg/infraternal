//! Prices the edge's TCP router (#1124): how much later the first byte of a new connection reaches the local service
//! when it goes through the edge, compared with connecting to the service directly.
//!
//! Each round opens one TCP connection over loopback, writes a real browser `ClientHello` (the 1,924-byte Chromium
//! capture in `fuzz/corpus/edge_client_hello`) and times from just before the connect until the service has read
//! the first byte. The `direct` case connects to the service itself; the `edge` case connects to a running
//! [`Router`], which accepts, reads and parses the hello, connects to the service and replays the bytes. The two
//! cases alternate round by round, so machine noise hits both alike.
//!
//! Build and run in release on the measuring machine:
//!
//! ```sh
//! cargo run --release --locked -p infraternal-server --example edge_router_bench
//! ```
//!
//! Output is one JSON object per case on standard output, in microseconds at the 50th, 90th and 99th percentile of
//! the timed rounds, plus an `edge-minus-direct` line with the differences of those percentiles.

use infraternal_server::edge::router::{Fallback, Limits, Router, Routes};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};

/// The hello every round sends.
const HELLO: &[u8] = include_bytes!("../../../fuzz/corpus/edge_client_hello/chromium_h2_sni.bin");
/// Untimed rounds per case first, so sockets, the buffer pool and the caches are warm.
const WARMUP: usize = 200;
/// Timed rounds per case.
const ROUNDS: usize = 2_000;

/// Runs the service, the edge and the rounds on a small multi-threaded runtime, as the server runs.
fn main() -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|error| format!("runtime: {error}"))?;
    runtime
        .block_on(run())
        .map_err(|error| format!("bench: {error}"))
}

/// Starts the service and the edge, then times both cases.
async fn run() -> io::Result<()> {
    let service = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let service_addr = service.local_addr()?;
    let (first_byte, mut arrivals) = mpsc::channel::<Instant>(1);
    tokio::spawn(serve_first_byte(service, first_byte));

    let routes = Routes::new(
        [("edge.example.com", service_addr)],
        service_addr,
        Fallback::Refuse,
    )
    .map_err(io::Error::other)?;
    let edge = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let edge_addr = edge.local_addr()?;
    tokio::spawn(Router::new(routes, Limits::default()).serve(edge));

    let mut direct = Vec::with_capacity(ROUNDS);
    let mut through_edge = Vec::with_capacity(ROUNDS);
    for round in 0..WARMUP + ROUNDS {
        let direct_time = one_round(service_addr, &mut arrivals).await?;
        let edge_time = one_round(edge_addr, &mut arrivals).await?;
        if round >= WARMUP {
            direct.push(direct_time);
            through_edge.push(edge_time);
        }
    }
    direct.sort_unstable();
    through_edge.sort_unstable();
    let percentiles = |sorted: &[Duration]| {
        [50, 90, 99].map(|percent| {
            sorted
                .get(sorted.len().saturating_sub(1) * percent / 100)
                .copied()
                .unwrap_or_default()
        })
    };
    let direct = percentiles(&direct);
    let through_edge = percentiles(&through_edge);
    print_case("direct", direct.map(micros));
    print_case("edge", through_edge.map(micros));
    let mut delta = [0.0; 3];
    for ((slot, edge), direct) in delta.iter_mut().zip(through_edge).zip(direct) {
        *slot = micros(edge) - micros(direct);
    }
    print_case("edge-minus-direct", delta);
    Ok(())
}

/// Opens one connection to `to`, writes the hello and returns the time until the service read its first byte.
async fn one_round(to: SocketAddr, arrivals: &mut mpsc::Receiver<Instant>) -> io::Result<Duration> {
    let start = Instant::now();
    let mut client = TcpStream::connect(to).await?;
    client.set_nodelay(true)?;
    client.write_all(HELLO).await?;
    let arrived = arrivals
        .recv()
        .await
        .ok_or_else(|| io::Error::other("the service stopped"))?;
    Ok(arrived.saturating_duration_since(start))
}

/// The stand-in service: for each connection, notes when its first byte arrives, then reads the rest until the
/// client goes away.
async fn serve_first_byte(listener: TcpListener, first_byte: mpsc::Sender<Instant>) {
    while let Ok((mut stream, _)) = listener.accept().await {
        let first_byte = first_byte.clone();
        tokio::spawn(async move {
            let mut buffer = [0_u8; 4096];
            if matches!(stream.read(&mut buffer).await, Ok(n) if n > 0) {
                let _ = first_byte.send(Instant::now()).await;
            }
            while matches!(stream.read(&mut buffer).await, Ok(n) if n > 0) {}
        });
    }
}

/// A duration in microseconds, with fractions.
fn micros(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1e6
}

/// Prints one case's line.
fn print_case(name: &str, [p50, p90, p99]: [f64; 3]) {
    println!(
        "{{\"case\":\"{name}\",\"rounds\":{ROUNDS},\"us_p50\":{p50:.1},\"us_p90\":{p90:.1},\"us_p99\":{p99:.1}}}"
    );
}
