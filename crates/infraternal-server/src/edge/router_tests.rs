//! Tests of the edge's TCP router over real loopback sockets (#1124): each routing rule with hellos captured from real
//! clients (`fuzz/corpus/edge_client_hello`), the refusals, the peek deadline, both peeking bounds, and byte-exact
//! pass-through in both directions with half-close.
//!
//! The captured hellos all ask for `edge.example.com`. A hello for another name is the same capture with the name's
//! bytes replaced by a name of the same length, so its framing stays valid; each test checks the parser reads the
//! new name before it relies on it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Compiles in one corpus file.
macro_rules! corpus {
    ($name:literal) => {
        include_bytes!(concat!("../../../../fuzz/corpus/edge_client_hello/", $name)).as_slice()
    };
}

/// A browser hello for `edge.example.com`, offering `h2` and `http/1.1`.
const CHROMIUM: &[u8] = corpus!("chromium_h2_sni.bin");
/// The certificate authority's challenge hello: `edge.example.com`, offering only `acme-tls/1`.
const ACME: &[u8] = corpus!("openssl_acme_tls1.bin");
/// A hello with no name at all.
const NO_SNI: &[u8] = corpus!("openssl_no_sni.bin");
/// A hello to an IP address, which carries no name.
const IP_LITERAL: &[u8] = corpus!("curl_ip_literal.bin");
/// The name every captured hello asks for.
const CAPTURED_NAME: &[u8] = b"edge.example.com";
/// How long a test waits for any one event before it fails. A deadlock guard, not a speed claim.
const GUARD: Duration = Duration::from_secs(30);

/// The captured `hello` with its name replaced by `name`, which must have the same length; the parser must read it.
fn renamed(hello: &[u8], name: &str) -> Vec<u8> {
    assert_eq!(
        name.len(),
        CAPTURED_NAME.len(),
        "the new name keeps the length"
    );
    let at = hello
        .windows(CAPTURED_NAME.len())
        .position(|window| window == CAPTURED_NAME)
        .expect("the capture holds the name");
    let mut out = hello.to_vec();
    out[at..at + name.len()].copy_from_slice(name.as_bytes());
    let mut scratch = Scratch::new();
    let Peek::Parsed(parsed) = client_hello::peek(&out, &mut scratch) else {
        panic!("the renamed hello does not parse");
    };
    assert_eq!(parsed.server_name, Some(name));
    out
}

/// Prefixes `bytes` with its length in two bytes.
fn with_len16(bytes: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

/// A minimal TLS 1.2-style hello in one record, with a name when given and an ALPN list when not empty. For the
/// cases no captured hello covers; the parser must read back what was put in.
fn built_hello(name: Option<&str>, alpn: &[&[u8]]) -> Vec<u8> {
    let mut extensions = Vec::new();
    if let Some(name) = name {
        let mut entry = vec![0];
        entry.extend(with_len16(name.as_bytes()));
        extensions.extend_from_slice(&0_u16.to_be_bytes());
        extensions.extend(with_len16(&with_len16(&entry)));
    }
    if !alpn.is_empty() {
        let mut list = Vec::new();
        for protocol in alpn {
            list.push(u8::try_from(protocol.len()).unwrap());
            list.extend_from_slice(protocol);
        }
        extensions.extend_from_slice(&16_u16.to_be_bytes());
        extensions.extend(with_len16(&with_len16(&list)));
    }
    let mut body = vec![3, 3];
    body.extend_from_slice(&[7; 32]);
    body.push(0);
    body.extend(with_len16(&[0x13, 0x01]));
    body.extend_from_slice(&[1, 0]);
    body.extend(with_len16(&extensions));
    let mut handshake = vec![1];
    handshake.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
    handshake.extend(body);
    let mut record = vec![22, 3, 1];
    record.extend(with_len16(&handshake));
    let mut scratch = Scratch::new();
    let Peek::Parsed(parsed) = client_hello::peek(&record, &mut scratch) else {
        panic!("the built hello does not parse");
    };
    assert_eq!(parsed.server_name, name);
    assert_eq!(parsed.alpn.protocols(), alpn);
    record
}

/// A local service: a listener on a free loopback port.
struct Service {
    /// The listener.
    listener: TcpListener,
    /// Its address.
    addr: SocketAddr,
}

impl Service {
    /// Binds a fresh service.
    async fn bind() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        Self { listener, addr }
    }

    /// Accepts the next connection.
    async fn accept(&self) -> TcpStream {
        timeout(GUARD, self.listener.accept())
            .await
            .expect("the service gets a connection")
            .unwrap()
            .0
    }
}

/// Three services (two named sites and the server) and the table the tests share:
/// `edge.example.com` to `a`, `Else.Example.com` to `b`, challenge and fallback to `server`.
struct Sites {
    /// The service for `edge.example.com`.
    a: Service,
    /// The service for `else.example.com`, listed with mixed case.
    b: Service,
    /// The server: the challenge responder and the fallback.
    server: Service,
}

impl Sites {
    /// Binds the three services.
    async fn bind() -> Self {
        Self {
            a: Service::bind().await,
            b: Service::bind().await,
            server: Service::bind().await,
        }
    }

    /// The shared table, with the given fallback.
    fn routes(&self, fallback: Fallback) -> Routes {
        Routes::new(
            [
                ("edge.example.com", self.a.addr),
                ("Else.Example.com", self.b.addr),
            ],
            self.server.addr,
            fallback,
        )
        .unwrap()
    }
}

/// A connected client and the edge's accepted end of the same connection.
async fn connection() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    (client, accepted)
}

/// Sends `hello` from a fresh client through `router` and returns the client and the edge's answer.
async fn send(router: &Arc<Router>, hello: &[u8]) -> (TcpStream, Result<Handoff, Refused>) {
    let (mut client, accepted) = connection().await;
    client.write_all(hello).await.unwrap();
    let admission = router.admit(Ipv4Addr::LOCALHOST.into()).unwrap();
    let answer = timeout(GUARD, admission.open(accepted))
        .await
        .expect("the edge answers");
    (client, answer)
}

/// Reads exactly `len` bytes.
async fn read_exact(stream: &mut TcpStream, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    timeout(GUARD, stream.read_exact(&mut out))
        .await
        .expect("the bytes arrive")
        .unwrap();
    out
}

/// Asserts the peer closed: the next read sees the end of the stream (or a reset).
async fn assert_closed(stream: &mut TcpStream) {
    let mut byte = [0_u8; 1];
    let read = timeout(GUARD, stream.read(&mut byte))
        .await
        .expect("the edge closes the connection");
    assert!(
        matches!(read, Ok(0) | Err(_)),
        "expected the edge to close, read {read:?}"
    );
}

/// Asserts the edge sent `hello` to `service`: the service accepts a connection whose first bytes are the hello.
async fn assert_arrives(service: &Service, hello: &[u8]) -> TcpStream {
    let mut stream = service.accept().await;
    assert_eq!(read_exact(&mut stream, hello.len()).await, hello);
    stream
}

/// A listed name reaches its own service, and the service reads the hello first, byte for byte.
#[tokio::test]
async fn routes_by_exact_name() {
    let sites = Sites::bind().await;
    let router = Router::new(sites.routes(Fallback::Refuse), Limits::default());

    let (_client, answer) = send(&router, CHROMIUM).await;
    let handoff = answer.expect("edge.example.com is listed");
    assert_eq!(
        handoff.route(),
        Route {
            rule: Rule::Name,
            to: sites.a.addr
        }
    );
    assert_arrives(&sites.a, CHROMIUM).await;

    let other = renamed(CHROMIUM, "else.example.com");
    let (_client, answer) = send(&router, &other).await;
    assert_eq!(
        answer.expect("else.example.com is listed").route().to,
        sites.b.addr
    );
    assert_arrives(&sites.b, &other).await;
}

/// Upper, lower and mixed case in the hello or the table all match the same entry.
#[tokio::test]
async fn names_compare_without_letter_case() {
    let sites = Sites::bind().await;
    let router = Router::new(sites.routes(Fallback::Refuse), Limits::default());
    for (name, to) in [
        ("EDGE.EXAMPLE.COM", sites.a.addr),
        ("Edge.Example.Com", sites.a.addr),
        ("else.example.com", sites.b.addr),
        ("ELSE.example.COM", sites.b.addr),
    ] {
        let hello = renamed(CHROMIUM, name);
        let (_client, answer) = send(&router, &hello).await;
        let route = answer
            .unwrap_or_else(|refused| panic!("{name}: {refused:?}"))
            .route();
        assert_eq!(
            route,
            Route {
                rule: Rule::Name,
                to
            },
            "{name}"
        );
    }
}

/// A hello offering only `acme-tls/1` goes to the server even when it names a listed site.
#[tokio::test]
async fn the_certificate_challenge_goes_to_the_server() {
    let sites = Sites::bind().await;
    // The challenge names a listed site; it must still reach the server, under either fallback.
    for fallback in [Fallback::Refuse, Fallback::To(sites.b.addr)] {
        let router = Router::new(sites.routes(fallback), Limits::default());
        let (_client, answer) = send(&router, ACME).await;
        let route = answer.expect("the challenge is routed").route();
        assert_eq!(
            route,
            Route {
                rule: Rule::Challenge,
                to: sites.server.addr
            }
        );
        assert_arrives(&sites.server, ACME).await;
    }
}

/// No name, an IP address, an unknown name and a near miss all take the fallback: the server, or a refusal.
#[tokio::test]
async fn no_name_or_an_unknown_name_takes_the_fallback() {
    let sites = Sites::bind().await;
    let unknown = renamed(CHROMIUM, "else.example.org");
    // Neither a suffix nor a prefix of a listed name matches it.
    let near = renamed(CHROMIUM, "xedge.example.co");
    let to_server = Router::new(
        sites.routes(Fallback::To(sites.server.addr)),
        Limits::default(),
    );
    for hello in [NO_SNI, IP_LITERAL, unknown.as_slice(), near.as_slice()] {
        let (_client, answer) = send(&to_server, hello).await;
        let route = answer.expect("the fallback is an address").route();
        assert_eq!(
            route,
            Route {
                rule: Rule::Fallback,
                to: sites.server.addr
            }
        );
        assert_arrives(&sites.server, hello).await;
    }
    let refusing = Router::new(sites.routes(Fallback::Refuse), Limits::default());
    for hello in [NO_SNI, IP_LITERAL, unknown.as_slice(), near.as_slice()] {
        let (mut client, answer) = send(&refusing, hello).await;
        assert_eq!(answer.err(), Some(Refused::NoRoute));
        assert_closed(&mut client).await;
    }
}

/// Plain HTTP, a malformed hello, an early end of stream and a dead service are refused and closed.
#[tokio::test]
async fn refusals_close_the_connection() {
    let sites = Sites::bind().await;
    let router = Router::new(
        sites.routes(Fallback::To(sites.server.addr)),
        Limits::default(),
    );

    let (mut client, answer) =
        send(&router, b"GET / HTTP/1.1\r\nHost: edge.example.com\r\n\r\n").await;
    assert_eq!(answer.err(), Some(Refused::NotTls));
    assert_closed(&mut client).await;

    // A record header claiming more than a TLS record may hold.
    let mut too_long = CHROMIUM.to_vec();
    too_long[3..5].copy_from_slice(&0x4001_u16.to_be_bytes());
    let (mut client, answer) = send(&router, &too_long).await;
    assert_eq!(
        answer.err(),
        Some(Refused::Malformed(Malformed::RecordTooLong))
    );
    assert_closed(&mut client).await;

    // Half a hello, then the end of the stream.
    let (mut client, accepted) = connection().await;
    client
        .write_all(&CHROMIUM[..CHROMIUM.len() / 2])
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let admission = router.admit(Ipv4Addr::LOCALHOST.into()).unwrap();
    let answer = timeout(GUARD, admission.open(accepted)).await.unwrap();
    assert_eq!(answer.err(), Some(Refused::Closed));
    assert_closed(&mut client).await;

    // A listed name whose service is gone.
    let gone = Service::bind().await;
    let gone_addr = gone.addr;
    drop(gone);
    let dead = Router::new(
        Routes::new(
            [("edge.example.com", gone_addr)],
            sites.server.addr,
            Fallback::Refuse,
        )
        .unwrap(),
        Limits::default(),
    );
    let (mut client, answer) = send(&dead, CHROMIUM).await;
    assert_eq!(answer.err(), Some(Refused::ServiceUnreachable));
    assert_closed(&mut client).await;
}

/// Half a hello and then silence is refused when the peek deadline passes, and the slot comes back.
#[tokio::test(start_paused = true)]
async fn a_client_that_holds_back_its_hello_is_refused_at_the_deadline() {
    let sites = Sites::bind().await;
    let limits = Limits {
        peek_deadline: Duration::from_secs(5),
        ..Limits::default()
    };
    let router = Router::new(sites.routes(Fallback::To(sites.server.addr)), limits);
    let (mut client, accepted) = connection().await;
    // A real first half of a hello, and then nothing: the edge must not wait for the rest past its deadline.
    client
        .write_all(&CHROMIUM[..CHROMIUM.len() / 2])
        .await
        .unwrap();
    let admission = router.admit(Ipv4Addr::LOCALHOST.into()).unwrap();
    // The paused clock jumps to whichever timer is due first; the guard is due one second after the deadline.
    let answer = timeout(
        limits.peek_deadline + Duration::from_secs(1),
        admission.open(accepted),
    )
    .await
    .expect("the edge gives up at its deadline, before the guard");
    assert_eq!(answer.err(), Some(Refused::Deadline));
    // Closing is checked by the other refusal tests (a read here would race the paused clock).
    // The slot came back with the refusal.
    assert_eq!(router.peeking.total.available_permits(), limits.peeking);
}

/// The process-wide slot count refuses the next connection until a slot is given back.
#[tokio::test]
async fn the_peeking_slots_are_bounded() {
    let sites = Sites::bind().await;
    let limits = Limits {
        peeking: 2,
        peeking_per_source: 2,
        ..Limits::default()
    };
    let router = Router::new(sites.routes(Fallback::Refuse), limits);
    let first = router.admit(Ipv4Addr::new(192, 0, 2, 1).into()).unwrap();
    let _second = router.admit(Ipv4Addr::new(192, 0, 2, 2).into()).unwrap();
    assert_eq!(
        router.admit(Ipv4Addr::new(192, 0, 2, 3).into()).err(),
        Some(Refused::Busy)
    );
    drop(first);
    let _third = router.admit(Ipv4Addr::new(192, 0, 2, 3).into()).unwrap();
}

/// One IPv4 address or IPv6 /64 holds at most its share, and a refusal for it gives its global slot back.
#[tokio::test]
async fn one_network_holds_only_its_share_of_slots() {
    let sites = Sites::bind().await;
    let limits = Limits {
        peeking: 3,
        peeking_per_source: 1,
        ..Limits::default()
    };
    let router = Router::new(sites.routes(Fallback::Refuse), limits);
    let v4: IpAddr = Ipv4Addr::new(192, 0, 2, 1).into();
    let first = router.admit(v4).unwrap();
    assert_eq!(router.admit(v4).err(), Some(Refused::SourceBusy));
    // The same address written as IPv4 mapped into IPv6 is the same network.
    let mapped: IpAddr = Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().into();
    assert_eq!(router.admit(mapped).err(), Some(Refused::SourceBusy));
    // A source refusal gives its process-wide slot back: two more networks still fit beside the first.
    let host: IpAddr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into();
    let same_64: IpAddr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0xffff, 0, 0, 2).into();
    let other_64: IpAddr = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1).into();
    let _v6 = router.admit(host).unwrap();
    assert_eq!(router.admit(same_64).err(), Some(Refused::SourceBusy));
    let other = router.admit(other_64).unwrap();
    assert_eq!(
        router.admit(Ipv4Addr::new(192, 0, 2, 9).into()).err(),
        Some(Refused::Busy)
    );
    // Releasing the network's slot lets it in again.
    drop(first);
    drop(other);
    let _again = router.admit(v4).unwrap();
}

/// Large uploads and downloads arrive intact, the hello first, and a client half-close still gets the whole answer.
#[tokio::test]
async fn bytes_pass_through_intact_both_ways_with_half_close() {
    let sites = Sites::bind().await;
    let router = Router::new(sites.routes(Fallback::Refuse), Limits::default());
    // A hello split over two writes, so the edge reads it in more than one piece.
    let (mut client, accepted) = connection().await;
    let (head, tail) = CHROMIUM.split_at(100);
    client.write_all(head).await.unwrap();
    let admission = router.admit(Ipv4Addr::LOCALHOST.into()).unwrap();
    let opening = tokio::spawn(admission.open(accepted));
    client.write_all(tail).await.unwrap();
    let handoff = timeout(GUARD, opening).await.unwrap().unwrap().unwrap();
    let splice = tokio::spawn(handoff.splice());

    // Larger than any socket buffer, so the copy runs many rounds; every byte value appears.
    let upload: Vec<u8> = (0..300_000_u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let download: Vec<u8> = (0..400_000_u32)
        .map(|i| u8::try_from(i % 241).unwrap())
        .collect();
    let client_side = tokio::spawn({
        let upload = upload.clone();
        async move {
            client.write_all(&upload).await.unwrap();
            // Half-close: the client is done sending but still reads the whole answer.
            client.shutdown().await.unwrap();
            let mut answer = Vec::new();
            timeout(GUARD, client.read_to_end(&mut answer))
                .await
                .unwrap()
                .unwrap();
            answer
        }
    });

    let mut service = sites.a.accept().await;
    let mut received = Vec::new();
    timeout(GUARD, service.read_to_end(&mut received))
        .await
        .expect("the client's end of stream reaches the service")
        .unwrap();
    assert_eq!(received.len(), CHROMIUM.len() + upload.len());
    assert!(
        received.starts_with(CHROMIUM),
        "the peeked hello arrives first, unchanged"
    );
    assert!(
        received[CHROMIUM.len()..] == upload[..],
        "the upload arrives intact"
    );
    // The service answers after the client's half-close, then closes its side.
    service.write_all(&download).await.unwrap();
    service.shutdown().await.unwrap();

    let answer = timeout(GUARD, client_side).await.unwrap().unwrap();
    assert!(answer == download, "the download arrives intact");
    let (up, down) = timeout(GUARD, splice).await.unwrap().unwrap().unwrap();
    // The splice counts what it copied after the replay: the hello's second piece was read by the peek.
    assert_eq!(up, u64::try_from(upload.len()).unwrap());
    assert_eq!(down, u64::try_from(download.len()).unwrap());
}

/// A second connection reuses the first one's buffers, and every slot and network count is given back.
#[tokio::test]
async fn buffers_are_reused_not_reallocated() {
    let sites = Sites::bind().await;
    let router = Router::new(sites.routes(Fallback::Refuse), Limits::default());
    assert_eq!(router.pooled(), 0);
    let (_client, answer) = send(&router, CHROMIUM).await;
    let handoff = answer.unwrap();
    assert_eq!(
        router.pooled(),
        1,
        "the pair goes back once the hello is replayed"
    );
    let (_client, answer) = send(&router, NO_SNI).await;
    assert_eq!(answer.err(), Some(Refused::NoRoute));
    assert_eq!(
        router.pooled(),
        1,
        "the same pair served the second connection"
    );
    assert_eq!(
        router.peeking.total.available_permits(),
        router.limits.peeking
    );
    // Only the first connection's handoff still holds a connection slot, until it is dropped.
    assert_eq!(
        router.active.total.available_permits(),
        router.limits.active - 1
    );
    drop(handoff);
    assert_eq!(
        router.active.total.available_permits(),
        router.limits.active
    );
    assert_eq!(router.active.sources.lock().unwrap().len(), 0);
    assert_eq!(
        router.peeking.sources.lock().unwrap().len(),
        0,
        "no network keeps a count"
    );
}

/// The accept loop routes, splices and refuses like the step-by-step calls.
#[tokio::test]
async fn serve_routes_accepted_connections() {
    let sites = Sites::bind().await;
    let router = Router::new(sites.routes(Fallback::Refuse), Limits::default());
    let edge = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let edge_addr = edge.local_addr().unwrap();
    let serving = tokio::spawn(Arc::clone(&router).serve(edge));

    let mut client = TcpStream::connect(edge_addr).await.unwrap();
    client.write_all(ACME).await.unwrap();
    let mut service = assert_arrives(&sites.server, ACME).await;
    service.write_all(b"answer").await.unwrap();
    assert_eq!(read_exact(&mut client, 6).await, b"answer");

    let mut refused = TcpStream::connect(edge_addr).await.unwrap();
    refused.write_all(NO_SNI).await.unwrap();
    assert_closed(&mut refused).await;
    serving.abort();
}

/// A table refuses a name no hello could carry and a name listed twice in any letter case.
#[test]
fn route_tables_refuse_names_no_client_could_send_and_duplicates() {
    let to: SocketAddr = (Ipv4Addr::LOCALHOST, 1).into();
    for bad in [
        "",
        "edge example.com",
        "edge_example.com",
        "édge.example.com",
        "edge.example.com:443",
        // Names made only of allowed bytes that the hello reader still refuses: each would be a dead route.
        "edge.example.com.",
        ".example.com",
        "edge..example.com",
        "-edge.example.com",
        "edge-.example.com",
        "192.0.2.1",
        "2001:db8::1",
    ] {
        assert_eq!(
            Routes::new([(bad, to)], to, Fallback::Refuse).err(),
            Some(RoutesError::BadName(bad.to_owned())),
            "{bad:?}"
        );
    }
    let long_label = format!("{}.example.com", "a".repeat(64));
    let long_name = format!("b{}example.com", "a.".repeat(121));
    assert_eq!(long_name.len(), 254);
    for bad in [long_label, long_name] {
        assert_eq!(
            Routes::new([(bad.as_str(), to)], to, Fallback::Refuse).err(),
            Some(RoutesError::BadName(bad.clone())),
        );
    }
    // The longest name and label a hello may carry are accepted.
    let longest_label = format!("{}.example.com", "a".repeat(63));
    let longest_name = format!("{}example.com", "a.".repeat(121));
    assert_eq!(longest_name.len(), 253);
    Routes::new(
        [(longest_label.as_str(), to), (longest_name.as_str(), to)],
        to,
        Fallback::Refuse,
    )
    .unwrap();
    assert_eq!(
        Routes::new(
            [
                ("a.example.com", to),
                ("b.example.com", to),
                ("A.Example.com", to)
            ],
            to,
            Fallback::Refuse
        )
        .err(),
        Some(RoutesError::Duplicate("A.Example.com".to_owned())),
    );
    Routes::new(
        [("a.example.com", to), ("b.example.com", to)],
        to,
        Fallback::Refuse,
    )
    .unwrap();
}

/// Each refusal logs a different reason.
#[test]
fn every_refusal_has_its_own_reason() {
    let all = [
        Refused::Busy,
        Refused::SourceBusy,
        Refused::Deadline,
        Refused::Closed,
        Refused::ReadFailed,
        Refused::NotTls,
        Refused::NoRoute,
        Refused::ServiceUnreachable,
        Refused::ServiceTimedOut,
        Refused::ActiveBusy,
        Refused::ActiveSourceBusy,
    ];
    let mut reasons: Vec<&str> = all.into_iter().map(Refused::as_str).collect();
    reasons.push(Refused::Malformed(Malformed::TooLarge).as_str());
    let count = reasons.len();
    reasons.sort_unstable();
    reasons.dedup();
    assert_eq!(reasons.len(), count);
}

/// A reader that hands out one byte per read, the slowest way a client can send its hello.
struct Drip<'a>(&'a [u8]);

impl AsyncRead for Drip<'_> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if let Some((&first, rest)) = self.0.split_first() {
            buf.put_slice(&[first]);
            self.0 = rest;
        }
        std::task::Poll::Ready(Ok(()))
    }
}

/// A hello sent one byte at a time is parsed three times (after its first byte, its record header and its last
/// byte), not once per byte: the edge waits for the bytes the parser asked for.
#[tokio::test]
async fn a_dripped_hello_is_parsed_only_when_enough_bytes_arrived() {
    let sites = Sites::bind().await;
    let router = Router::new(sites.routes(Fallback::Refuse), Limits::default());
    let mut buffers = Buffers::new();
    let (filled, route) = read_hello(&mut Drip(CHROMIUM), &mut buffers, &router)
        .await
        .unwrap();
    assert_eq!(filled, CHROMIUM.len());
    assert_eq!(route.to, sites.a.addr);
    assert_eq!(buffers.peeks, 3);
}

/// A hello offering `acme-tls/1` reaches the challenge responder only for a listed name: with no name or an
/// unlisted one it takes the fallback like any unknown hello, and `acme-tls/1` beside another protocol is not a
/// challenge.
#[tokio::test]
async fn a_challenge_needs_a_listed_name() {
    let sites = Sites::bind().await;
    let unnamed = built_hello(None, &[ACME_TLS_ALPN]);
    let unlisted = renamed(ACME, "else.example.org");
    let refusing = Router::new(sites.routes(Fallback::Refuse), Limits::default());
    for hello in [unnamed.as_slice(), unlisted.as_slice()] {
        let (mut client, answer) = send(&refusing, hello).await;
        assert_eq!(answer.err(), Some(Refused::NoRoute));
        assert_closed(&mut client).await;
    }
    // With an address fallback they go there as ordinary fallback traffic, not as a challenge.
    let falling_back = Router::new(sites.routes(Fallback::To(sites.b.addr)), Limits::default());
    for hello in [unnamed.as_slice(), unlisted.as_slice()] {
        let (_client, answer) = send(&falling_back, hello).await;
        assert_eq!(
            answer.unwrap().route(),
            Route {
                rule: Rule::Fallback,
                to: sites.b.addr
            }
        );
        assert_arrives(&sites.b, hello).await;
    }
    // `acme-tls/1` offered beside `h2` for a listed name is ordinary traffic for that name.
    let mixed = built_hello(Some("edge.example.com"), &[ACME_TLS_ALPN, b"h2".as_slice()]);
    let (_client, answer) = send(&refusing, &mixed).await;
    assert_eq!(
        answer.unwrap().route(),
        Route {
            rule: Rule::Name,
            to: sites.a.addr
        }
    );
    assert_arrives(&sites.a, &mixed).await;
}

/// A local service that never accepts is refused when the connect deadline passes. Its listen queue holds one
/// connection (backlog 0) and that one is taken, so the kernel drops the edge's connection attempt and the connect
/// stays pending; the deadline, not an error, ends it.
#[tokio::test]
async fn a_service_that_never_accepts_is_refused_at_the_connect_deadline() {
    let listener =
        socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    listener
        .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
        .unwrap();
    listener.listen(0).unwrap();
    let stuck = listener.local_addr().unwrap().as_socket().unwrap();
    let _queued = TcpStream::connect(stuck).await.unwrap();
    let limits = Limits {
        connect_deadline: Duration::from_millis(200),
        ..Limits::default()
    };
    let router = Router::new(
        Routes::new([("edge.example.com", stuck)], stuck, Fallback::Refuse).unwrap(),
        limits,
    );
    let (mut client, answer) = send(&router, CHROMIUM).await;
    assert_eq!(answer.err(), Some(Refused::ServiceTimedOut));
    assert_closed(&mut client).await;
}

/// Refusals are counted per kind and summarised at most once a period: the first at once, the next only after the
/// period has passed, with every refusal since the last summary counted.
#[tokio::test(start_paused = true)]
async fn refusals_are_summarised_at_most_once_a_period() {
    let log = RefusalLog::new(Duration::from_secs(60));
    let first = log
        .note(Refused::Busy, None)
        .expect("the first refusal is summarised at once");
    assert_eq!(first[Refused::Busy.kind()], 1);
    assert_eq!(first.iter().sum::<u64>(), 1);
    assert_eq!(log.note(Refused::NotTls, None), None);
    assert_eq!(log.note(Refused::NoRoute, Some("else.example.org")), None);
    tokio::time::advance(Duration::from_secs(59)).await;
    assert_eq!(log.note(Refused::NotTls, None), None);
    tokio::time::advance(Duration::from_secs(1)).await;
    let second = log
        .note(Refused::Malformed(Malformed::TooLarge), None)
        .expect("a full period later the next refusal is summarised");
    assert_eq!(second[Refused::NotTls.kind()], 2);
    assert_eq!(second[Refused::NoRoute.kind()], 1);
    assert_eq!(second[Refused::Malformed(Malformed::BadAlpn).kind()], 1);
    assert_eq!(
        second[Refused::Busy.kind()],
        0,
        "the first summary emptied the counters"
    );
    assert_eq!(second.iter().sum::<u64>(), 4);
    assert_eq!(
        RefusalCounts(second).to_string(),
        "not_tls=2 malformed=1 no_route=1"
    );
    assert_eq!(log.note(Refused::Busy, None), None);
}

/// A summary always says something: with a zero period every refusal is summarised as it comes, and a summary that
/// finds no refusal since the last one (another connection took it first) writes nothing.
#[test]
fn a_summary_with_no_refusals_in_it_is_not_written() {
    let log = RefusalLog::new(Duration::ZERO);
    let first = log
        .note(Refused::Busy, None)
        .expect("a zero period summarises every refusal");
    assert_eq!(first[Refused::Busy.kind()], 1);
    assert_eq!(first.iter().sum::<u64>(), 1);
    // As if this were a second connection whose refusal the first summary already took.
    assert_eq!(log.summarise(), None);
    let second = log
        .note(Refused::NotTls, None)
        .expect("the next refusal is summarised");
    assert_eq!(second[Refused::NotTls.kind()], 1);
    assert_eq!(second.iter().sum::<u64>(), 1);
}

/// Every refusal kind has its own counter and its own summary name.
#[test]
fn every_refusal_kind_is_counted_apart() {
    let all = [
        Refused::Busy,
        Refused::SourceBusy,
        Refused::Deadline,
        Refused::Closed,
        Refused::ReadFailed,
        Refused::NotTls,
        Refused::Malformed(Malformed::TooLarge),
        Refused::NoRoute,
        Refused::ServiceUnreachable,
        Refused::ServiceTimedOut,
        Refused::ActiveBusy,
        Refused::ActiveSourceBusy,
    ];
    let kinds: Vec<usize> = all.into_iter().map(Refused::kind).collect();
    assert_eq!(kinds, (0..Refused::KINDS).collect::<Vec<_>>());
}

/// A spliced connection keeps its connection slot after its peek is over: the process-wide count and the network's
/// share both refuse new connections until the handoff ends.
#[tokio::test]
async fn connection_slots_are_held_until_the_handoff_ends() {
    let sites = Sites::bind().await;
    let limits = Limits {
        active: 2,
        active_per_source: 1,
        ..Limits::default()
    };
    let router = Router::new(sites.routes(Fallback::Refuse), limits);
    let (_client, answer) = send(&router, CHROMIUM).await;
    let handoff = answer.unwrap();
    assert_eq!(router.peeking.total.available_permits(), limits.peeking);
    // The handoff came from 127.0.0.1, which now holds its one connection.
    assert_eq!(
        router.admit(Ipv4Addr::LOCALHOST.into()).err(),
        Some(Refused::ActiveSourceBusy)
    );
    let other = router.admit(Ipv4Addr::new(192, 0, 2, 2).into()).unwrap();
    assert_eq!(
        router.admit(Ipv4Addr::new(192, 0, 2, 3).into()).err(),
        Some(Refused::ActiveBusy)
    );
    // A connection refusal gives back the peeking slot it took first.
    assert_eq!(router.peeking.total.available_permits(), limits.peeking - 1);
    drop(other);
    drop(handoff);
    let _again = router.admit(Ipv4Addr::LOCALHOST.into()).unwrap();
    assert_eq!(router.active.total.available_permits(), 1);
}

/// After the service ends its side, a client that never ends its own (no end of stream, no reset) is cut at the
/// drain deadline, and its connection slot comes back.
#[tokio::test]
async fn a_client_that_never_ends_its_side_is_cut_at_the_drain_deadline() {
    let sites = Sites::bind().await;
    let limits = Limits {
        drain_deadline: Duration::from_millis(200),
        ..Limits::default()
    };
    let router = Router::new(sites.routes(Fallback::Refuse), limits);
    let (mut client, answer) = send(&router, CHROMIUM).await;
    let splice = tokio::spawn(answer.unwrap().splice());
    let mut service = assert_arrives(&sites.a, CHROMIUM).await;
    service.write_all(b"bye").await.unwrap();
    service.shutdown().await.unwrap();
    drop(service);
    // The client reads the answer and the end of stream, and then holds its side open.
    assert_eq!(read_exact(&mut client, 3).await, b"bye");
    assert_closed(&mut client).await;
    let ended = timeout(GUARD, splice).await.unwrap().unwrap();
    assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(router.active.total.available_permits(), limits.active);
    drop(client);
}

/// The drain deadline counts silence: once the first direction has ended, a second direction that moves a chunk
/// every 6 s outlives a 10 s deadline, and is cut 10 s after its last chunk. Silence counts from when the first
/// direction ended, not from the start of the splice 20 s earlier.
#[tokio::test(start_paused = true)]
async fn a_steady_second_direction_outlives_the_drain_deadline_and_a_silent_one_does_not() {
    let progress: &'static Progress = Box::leak(Box::new(Progress::new()));
    tokio::time::advance(Duration::from_secs(20)).await;
    let (mut feed, input) = tokio::io::duplex(64);
    let (output, mut out) = tokio::io::duplex(64);
    let drained = tokio::spawn(async move {
        let mut input = Watched::new(input, progress);
        let mut output = output;
        let rest = std::pin::pin!(pass_on(&mut input, &mut output));
        drain_rest(rest, Duration::from_secs(10), progress).await
    });
    for (at, chunk) in [b"one", b"two", b"six"].into_iter().enumerate() {
        if at > 0 {
            tokio::time::advance(Duration::from_secs(6)).await;
        }
        feed.write_all(chunk).await.unwrap();
        let mut got = [0_u8; 3];
        out.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, chunk, "chunk {at} passes on");
    }
    // The paused clock has not moved since the last chunk passed on.
    let last = Instant::now();
    assert!(!drained.is_finished(), "12 s in, the direction still runs");
    let ended = timeout(GUARD, drained).await.unwrap().unwrap();
    assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
    let silent = Instant::now().saturating_duration_since(last);
    assert!(
        silent >= Duration::from_secs(10) && silent < Duration::from_secs(11),
        "cut after {silent:?} of silence"
    );
    drop(feed);
}

/// A splice that sat idle in both directions for longer than the drain deadline before its first direction ended
/// still gives the second direction a full deadline from that end: a byte sent 5 s after it passes on.
#[tokio::test(start_paused = true)]
async fn after_an_idle_splice_the_second_direction_still_gets_a_full_drain_deadline() {
    let progress = Progress::new();
    tokio::time::advance(Duration::from_secs(20)).await;
    let (mut feed, input) = tokio::io::duplex(64);
    let (mut output, mut out) = tokio::io::duplex(64);
    let mut input = Watched::new(input, &progress);
    let rest = std::pin::pin!(pass_on(&mut input, &mut output));
    let mut drained = std::pin::pin!(drain_rest(rest, Duration::from_secs(10), &progress));
    // The first direction ends now; the second has sent nothing yet. One poll starts its deadline.
    let first =
        std::future::poll_fn(|cx| Poll::Ready(drained.as_mut().poll(cx).is_pending())).await;
    assert!(
        first,
        "the second direction is not cut the moment the first ends"
    );
    tokio::time::advance(Duration::from_secs(5)).await;
    feed.write_all(b"!").await.unwrap();
    let mut got = [0_u8; 1];
    tokio::select! {
        ended = &mut drained => panic!("the second direction was cut: {ended:?}"),
        read = out.read_exact(&mut got) => {
            read.unwrap();
        }
    }
    assert_eq!(&got, b"!");
    drop(feed);
    assert_eq!(timeout(GUARD, drained).await.unwrap().unwrap(), 1);
}

/// Accept errors sort into retry at once (one connection's trouble), pause and retry (the process is short of
/// descriptors or memory) and stop (anything else, a broken listener).
#[test]
fn accept_errors_are_sorted_by_what_the_loop_does_next() {
    for kind in [
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::Interrupted,
    ] {
        assert_eq!(
            AcceptFailure::of(&kind.into()),
            AcceptFailure::Retry,
            "{kind:?}"
        );
    }
    for code in [
        nix::libc::EMFILE,
        nix::libc::ENFILE,
        nix::libc::ENOBUFS,
        nix::libc::ENOMEM,
    ] {
        let error = io::Error::from_raw_os_error(code);
        assert_eq!(AcceptFailure::of(&error), AcceptFailure::Pause, "{error}");
    }
    assert_eq!(
        AcceptFailure::of(&io::ErrorKind::OutOfMemory.into()),
        AcceptFailure::Pause
    );
    for code in [nix::libc::EBADF, nix::libc::EINVAL, nix::libc::ENOTSOCK] {
        let error = io::Error::from_raw_os_error(code);
        assert_eq!(AcceptFailure::of(&error), AcceptFailure::Fatal, "{error}");
    }
}

/// On Linux, the network errors accept passes on from a pending connection are that connection's trouble: the loop
/// accepts the next one at once, without a pause and without ending.
#[cfg(target_os = "linux")]
#[test]
fn linux_network_errors_from_a_pending_connection_are_retried_at_once() {
    use nix::libc;
    for code in [
        libc::EPROTO,
        libc::ENETDOWN,
        libc::ENETUNREACH,
        libc::EHOSTUNREACH,
        libc::EHOSTDOWN,
        libc::ENOPROTOOPT,
        libc::EOPNOTSUPP,
        libc::ENONET,
        libc::ETIMEDOUT,
        libc::EPERM,
    ] {
        let error = io::Error::from_raw_os_error(code);
        assert_eq!(AcceptFailure::of(&error), AcceptFailure::Retry, "{error}");
    }
}

/// An accept warning always counts something: with a zero period every failure is reported as it comes, and a
/// warning that finds no failure since the last one (another call reported it first) writes nothing.
#[test]
fn an_accept_warning_with_no_failures_in_it_is_not_written() {
    let log = AcceptLog::new(Duration::ZERO);
    let error = io::Error::from_raw_os_error(nix::libc::EMFILE);
    assert_eq!(log.note(&error), Some(1));
    assert_eq!(log.warn(&error), None);
    assert_eq!(log.note(&error), Some(1));
}

/// Accept failures warn at most once a period, and the next warning counts every failure since the last.
#[tokio::test(start_paused = true)]
async fn accept_failures_warn_at_most_once_a_period() {
    let log = AcceptLog::new(Duration::from_secs(60));
    let error = io::Error::from_raw_os_error(nix::libc::EMFILE);
    assert_eq!(log.note(&error), Some(1));
    assert_eq!(log.note(&error), None);
    tokio::time::advance(Duration::from_secs(59)).await;
    assert_eq!(log.note(&error), None);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(log.note(&error), Some(3));
}
