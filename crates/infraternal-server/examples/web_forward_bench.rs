//! Prices the app file server hop (D436, #892, morning question 1): web requests answered by the server itself
//! versus forwarded to `infraternal __web-files` over its Unix socket.
//!
//! Run it through `scripts/bench/web-forward-bench`, which starts a real, unprivileged, socket-activated file server
//! on a root-owned copy of a web build and passes its socket and process id here. This program then serves the same
//! build two ways on loopback TCP, each exactly as the server builds it (`infraternal_server::web_bench`):
//! - `in-process`: the server reads the files;
//! - `forwarded`: the server forwards to the file server.
//!
//! It measures, for each way:
//! - `single`: one keep-alive connection asking for one asset again and again (`--asset`, default `/`), the per-request
//!   cost of the hop. Rounds of the two ways alternate, so drift on the machine lands on both.
//! - `cold`: a page load with nothing cached: six new connections (a browser's per-site limit on HTTP/1.1) fetching
//!   every file of the build with `Accept-Encoding: br`, timed from the first connect to the last byte.
//!
//! and the file server's memory (`VmRSS`, `VmHWM`, and `Pss` from `smaps_rollup`) after warm-up and after the run.
//! Output is one JSON object per line on standard output.

use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty};
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use std::{
    error::Error,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::net::{TcpListener, TcpStream};

/// Any error, for a bench that stops at the first one.
type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

/// How many concurrent connections a cold page load uses.
const COLD_CONNECTIONS: usize = 6;
/// How many requests per mode run before measuring, so both ways start with warm caches and connections.
const WARMUP: usize = 200;
/// How many single-asset requests one alternating round holds.
const ROUND: usize = 100;

/// What the command line asked for.
struct Options {
    /// The web build folder (the same bytes the file server serves).
    web: PathBuf,
    /// The file server's HTTP socket.
    socket: PathBuf,
    /// The file server's process id, for its memory figures.
    pid: Option<u32>,
    /// The path asked for in the single-asset run.
    asset: String,
    /// How many single-asset requests to measure per way.
    requests: usize,
    /// How many cold page loads to measure per way.
    loads: usize,
}

/// Reads the options: `--web <folder> --socket <path> [--file-server-pid <pid>] [--asset <path>] [--requests <n>]
/// [--loads <n>]`.
fn options() -> Result<Options> {
    let mut options = Options {
        web: PathBuf::new(),
        socket: PathBuf::new(),
        pid: None,
        asset: "/".to_owned(),
        requests: 5000,
        loads: 200,
    };
    let mut arguments = std::env::args().skip(1);
    while let Some(flag) = arguments.next() {
        let value = arguments
            .next()
            .ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--web" => options.web = PathBuf::from(value),
            "--socket" => options.socket = PathBuf::from(value),
            "--file-server-pid" => options.pid = Some(value.parse()?),
            "--asset" => options.asset = value,
            "--requests" => options.requests = value.parse()?,
            "--loads" => options.loads = value.parse()?,
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    if options.web.as_os_str().is_empty() || options.socket.as_os_str().is_empty() {
        return Err(
            "usage: web_forward_bench --web <folder> --socket <path> [--file-server-pid <pid>] \
                    [--asset <path>] [--requests <n>] [--loads <n>]"
                .into(),
        );
    }
    Ok(options)
}

/// Serves `app` on a fresh loopback port and returns the address.
async fn serve(app: axum::Router) -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(address)
}

/// Opens one HTTP/1.1 connection to `address`.
async fn connect(address: SocketAddr) -> Result<SendRequest<Empty<Bytes>>> {
    let stream = TcpStream::connect(address).await?;
    stream.set_nodelay(true)?;
    let (sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(sender)
}

/// Sends `GET path` with `Accept-Encoding: br` on `sender`, reads the whole body, and returns the time it took and
/// the body's length. A status other than `200`, `304` or `404` (a build may lack a probed path) is an error.
async fn fetch(sender: &mut SendRequest<Empty<Bytes>>, path: &str) -> Result<(Duration, usize)> {
    let request = hyper::Request::get(path)
        .header(hyper::header::HOST, "bench")
        .header(hyper::header::ACCEPT_ENCODING, "br")
        .body(Empty::new())?;
    let started = Instant::now();
    sender.ready().await?;
    let response = sender.send_request(request).await?;
    let status = response.status().as_u16();
    let body = response.into_body().collect().await?.to_bytes();
    let took = started.elapsed();
    if !matches!(status, 200 | 304 | 404) {
        return Err(format!("{path} answered {status}").into());
    }
    Ok((took, body.len()))
}

/// The URL path of every file in the build that a browser would ask for (precompressed copies are picked by the
/// server, not asked for), plus `/` for the page.
fn assets(web: &Path) -> Result<Vec<String>> {
    let mut found = vec!["/".to_owned()];
    let mut folders = vec![web.to_owned()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder)? {
            let path = entry?.path();
            if path.is_dir() {
                folders.push(path);
                continue;
            }
            let derived = path
                .extension()
                .is_some_and(|extension| extension == "br" || extension == "gz");
            if derived {
                continue;
            }
            let relative = path.strip_prefix(web)?.to_string_lossy().replace('\\', "/");
            found.push(format!("/{relative}"));
        }
    }
    found.sort();
    Ok(found)
}

/// The value at quantile `q` (0 to 1) of the ascending `sorted`, by nearest rank.
fn quantile(sorted: &[Duration], q: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let rank = ((q * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len());
    sorted[rank - 1]
}

/// Prints one result line: p50, p99, mean and max in microseconds.
fn report(test: &str, way: &str, mut samples: Vec<Duration>, extra: &str) {
    samples.sort();
    let count = u32::try_from(samples.len()).unwrap_or(u32::MAX).max(1);
    let mean = samples.iter().sum::<Duration>() / count;
    let micros = |value: Duration| value.as_secs_f64() * 1e6;
    println!(
        "{{\"test\":\"{test}\",\"way\":\"{way}\",\"n\":{},\"p50_us\":{:.1},\"p99_us\":{:.1},\"mean_us\":{:.1},\
         \"max_us\":{:.1}{extra}}}",
        samples.len(),
        micros(quantile(&samples, 0.50)),
        micros(quantile(&samples, 0.99)),
        micros(mean),
        micros(samples.last().copied().unwrap_or_default()),
    );
}

/// The file server's memory, in KiB: `VmRSS`, `VmHWM` and `Pss`. Missing figures are 0.
fn memory(pid: u32) -> (u64, u64, u64) {
    let field = |text: &str, name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
            .unwrap_or(0)
    };
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let rollup = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup")).unwrap_or_default();
    (
        field(&status, "VmRSS:"),
        field(&status, "VmHWM:"),
        field(&rollup, "Pss:"),
    )
}

/// Prints the file server's memory at `stage`, when its process id is known.
fn report_memory(pid: Option<u32>, stage: &str) {
    if let Some(pid) = pid {
        let (rss, hwm, pss) = memory(pid);
        println!(
            "{{\"test\":\"file-server-memory\",\"stage\":\"{stage}\",\"vm_rss_kib\":{rss},\
             \"vm_hwm_kib\":{hwm},\"pss_kib\":{pss}}}"
        );
    }
}

/// One cold page load: [`COLD_CONNECTIONS`] new connections share `paths`; returns the wall time and bytes read.
async fn cold_load(address: SocketAddr, paths: &[String]) -> Result<(Duration, usize)> {
    let started = Instant::now();
    let mut tasks = Vec::new();
    for lane in 0..COLD_CONNECTIONS {
        let mine: Vec<String> = paths
            .iter()
            .skip(lane)
            .step_by(COLD_CONNECTIONS)
            .cloned()
            .collect();
        tasks.push(tokio::spawn(async move {
            let mut sender = connect(address).await?;
            let mut bytes = 0;
            for path in &mine {
                bytes += fetch(&mut sender, path).await?.1;
            }
            Ok::<usize, Box<dyn Error + Send + Sync>>(bytes)
        }));
    }
    let mut bytes = 0;
    for task in tasks {
        bytes += task.await??;
    }
    Ok((started.elapsed(), bytes))
}

/// Runs the whole bench.
#[tokio::main]
async fn main() -> Result<()> {
    let options = options()?;
    let paths = assets(&options.web)?;
    let ways = [
        (
            "in-process",
            serve(infraternal_server::web_bench::in_process(
                options.web.clone(),
            ))
            .await?,
        ),
        (
            "forwarded",
            serve(infraternal_server::web_bench::forwarded(
                options.socket.clone(),
            ))
            .await?,
        ),
    ];

    let mut senders = Vec::new();
    for (_, address) in &ways {
        let mut sender = connect(*address).await?;
        for _ in 0..WARMUP {
            fetch(&mut sender, &options.asset).await?;
        }
        senders.push(sender);
    }
    report_memory(options.pid, "warm");

    let mut single = [Vec::new(), Vec::new()];
    let mut done = 0;
    while done < options.requests {
        let round = ROUND.min(options.requests - done);
        for (index, sender) in senders.iter_mut().enumerate() {
            for _ in 0..round {
                single[index].push(fetch(sender, &options.asset).await?.0);
            }
        }
        done += round;
    }
    for ((way, _), samples) in ways.iter().zip(single) {
        let extra = format!(",\"asset\":\"{}\"", options.asset);
        report("single", way, samples, &extra);
    }

    let mut cold = [Vec::new(), Vec::new()];
    let mut bytes = [0, 0];
    for _ in 0..options.loads {
        for (index, (_, address)) in ways.iter().enumerate() {
            let (took, read) = cold_load(*address, &paths).await?;
            cold[index].push(took);
            bytes[index] = read;
        }
    }
    for (index, ((way, _), samples)) in ways.iter().zip(cold).enumerate() {
        let extra = format!(",\"files\":{},\"bytes\":{}", paths.len(), bytes[index]);
        report("cold", way, samples, &extra);
    }
    report_memory(options.pid, "after");
    Ok(())
}
