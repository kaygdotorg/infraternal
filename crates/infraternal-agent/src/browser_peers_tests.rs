//! Tests of the node's browser mesh peers: the identity key file, the post-quantum responder,
//! the tunnel, the leg-A connection frames and the refusals (#580 U6/N1).
//!
//! The browser side here is the same crate the WASM build runs (`infraternal-browser-peer`),
//! driven natively: the initiator's ML-KEM-1024 key, the pinned composite verifier and its own
//! `BrowserPeer`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use infraternal_browser_peer::pq::{
    PresharedSecret,
    providers::{MlKem1024Initiator, PinnedNodeVerifier},
};
use infraternal_protocol::decode_muxed_frame;
use std::os::unix::fs::PermissionsExt as _;

/// A private scratch state directory removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    /// A fresh 0700 directory under the temporary directory.
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("bp-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The browser end of one link, run natively.
struct Browser {
    key: LocalKey,
    host: Uuid,
    pair_token: [u8; 16],
    /// Whether the coordinator granted a new shell (`false`: attach an existing one only).
    opens: bool,
}

impl Browser {
    /// A browser with a fresh `WireGuard` key that asks for `host`.
    fn new(host: Uuid) -> Self {
        Self {
            key: LocalKey::generate_native().unwrap(),
            host,
            pair_token: [0x5a; 16],
            opens: true,
        }
    }

    /// A browser whose grant only attaches the granted session and never starts it.
    fn attaching(host: Uuid) -> Self {
        Self {
            opens: false,
            ..Self::new(host)
        }
    }

    /// The coordinator's `browser_peer.open` grant for this browser.
    fn grant(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "person": Uuid::from_bytes([1; 16]),
            "session": Uuid::from_bytes([2; 16]),
            "opens": self.opens,
            "account": null,
            "login": { "any_account": true },
            "browser_wg": BASE64.encode(self.key.public_key_array()),
            "target_host": self.host,
            "pair_token": BASE64.encode(self.pair_token),
            "browser_ipv4": "100.64.200.2",
            "node_ipv4": "100.64.200.1",
        }))
        .unwrap()
    }
}

/// Open one link and return its number and the node's `WireGuard` key.
fn open_link(peers: &mut Peers, browser: &Browser) -> (u32, [u8; 32]) {
    let reply: serde_json::Value =
        serde_json::from_slice(&peers.open(&browser.grant()).unwrap()).unwrap();
    let link = u32::try_from(reply["link"].as_u64().unwrap()).unwrap();
    let node_wg = decode::<32>(reply["node_wg"].as_str().unwrap()).unwrap();
    (link, node_wg)
}

/// The node's pinned identity, as the browser reads it from host inventory.
fn pinned(peers: &Peers, host: Uuid) -> PinnedNodeVerifier {
    let reply: serde_json::Value = serde_json::from_slice(&peers.identity_json().unwrap()).unwrap();
    let key = BASE64.decode(reply["identity"].as_str().unwrap()).unwrap();
    PinnedNodeVerifier::new(host.into_bytes(), &key).unwrap()
}

/// Run the browser's half of the post-quantum exchange against the node; return the key.
async fn exchange(
    peers: &mut Peers,
    browser: &Browser,
    link: u32,
    node_wg: [u8; 32],
    verifier: &PinnedNodeVerifier,
) -> Result<PresharedSecret, pq::PqError> {
    let kem = MlKem1024Initiator::generate().unwrap();
    let hello = pq::initiator_hello(&kem).unwrap();
    for fragment in pq::fragment(PQ_KIND_HELLO, &hello).unwrap() {
        peers.deliver(link, &fragment);
    }
    let mut assembler = PqAssembler::new(PQ_KIND_REPLY);
    let reply = loop {
        let (from, datagram) = tokio::time::timeout(Duration::from_secs(10), peers.next_outbound())
            .await
            .expect("the node answers the hello")
            .unwrap();
        // An earlier link's "link ended" notice may still be queued.
        if datagram.is_empty() && from != link {
            continue;
        }
        assert_eq!(from, link);
        if let Some(reply) = assembler.push(&datagram).unwrap() {
            break reply;
        }
    };
    let binding = Binding {
        browser_wg: browser.key.public_key_array(),
        node_wg,
        target_host_id: browser.host.into_bytes(),
        pair_token: browser.pair_token,
    };
    pq::initiator_finish(&binding, &kem, &reply, verifier)
}

/// A node's browser links with its state in `scratch` and no infraternal executable.
fn peers(scratch: &Scratch) -> Peers {
    Peers::new(Host::new(
        scratch.0.clone(),
        PathBuf::from("/nonexistent"),
        None,
    ))
}

/// Collect leg-A frames the node sends until `want` frames arrived.
async fn frames(peers: &mut Peers, tunnel: &mut BrowserPeer, want: usize) -> Vec<(u32, Vec<u8>)> {
    let mut pending = Vec::new();
    let mut out = Vec::new();
    while out.len() < want {
        let (_, datagram) = tokio::time::timeout(Duration::from_secs(5), peers.next_outbound())
            .await
            .expect("the node sends leg-A frames")
            .unwrap();
        for event in tunnel.receive_datagram_events(&datagram).unwrap() {
            if let PeerEvent::Message(message) = event {
                pending.extend_from_slice(&message);
            }
        }
        while let Ok(decoded) = decode_muxed_frame(&pending) {
            let mut raw = Vec::new();
            encode_frame_into(&decoded.frame, &mut raw).unwrap();
            out.push((decoded.stream_id, raw));
            let used = decoded.wire_len;
            pending.drain(..used);
        }
    }
    out
}

/// Encrypt and deliver one leg-A frame from the browser.
fn send_frame(
    peers: &mut Peers,
    tunnel: &mut BrowserPeer,
    link: u32,
    stream: u32,
    frame: &Frame<'_>,
) {
    let mut bytes = Vec::new();
    encode_muxed_frame_into(stream, frame, &mut bytes).unwrap();
    for datagram in tunnel.send_message_frames(&bytes).unwrap() {
        peers.deliver(link, &datagram);
    }
}

/// The identity seed is created once, 0600, and read back as the same key; a file another
/// account could read is refused instead of trusted.
#[test]
fn identity_key_is_private_stable_and_refused_when_readable() {
    let scratch = Scratch::new();
    let directory = scratch.0.join("browser-peer");
    let first = load_or_create_identity(&directory).unwrap();
    let mode = std::fs::metadata(directory.join("identity"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let again = load_or_create_identity(&directory).unwrap();
    assert_eq!(first.public_key().to_bytes(), again.public_key().to_bytes());

    std::fs::set_permissions(
        directory.join("identity"),
        std::fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    assert!(load_or_create_identity(&directory).is_err());
}

/// A browser that pinned this node's identity completes the post-quantum exchange, builds the
/// tunnel with the derived key, and is greeted with `Hello` then `Welcome` on the control
/// stream; an action other than the one session open is refused.
/// Run the exchange, the `WireGuard` handshake and Hello/Welcome for `browser`; return its link and tunnel.
async fn welcomed(peers: &mut Peers, browser: &Browser) -> (u32, BrowserPeer) {
    let (link, node_wg) = open_link(peers, browser);
    let verifier = pinned(peers, browser.host);
    let psk = exchange(peers, browser, link, node_wg, &verifier)
        .await
        .expect("the pinned node's proof verifies");

    let mut tunnel = browser
        .key
        .connect(&node_wg, &[100, 64, 200, 2], &[100, 64, 200, 1], &psk)
        .unwrap();
    peers.deliver(link, &tunnel.initiate_native().unwrap());
    let (_, response) = tokio::time::timeout(Duration::from_secs(5), peers.next_outbound())
        .await
        .unwrap()
        .unwrap();
    for event in tunnel.receive_datagram_events(&response).unwrap() {
        if let PeerEvent::SendToRelay(bytes) = event {
            peers.deliver(link, &bytes);
        }
    }

    send_frame(
        peers,
        &mut tunnel,
        link,
        0,
        &Frame::Hello {
            version: 1,
            caps: 0,
            client_info: "test",
        },
    );
    let greeting = frames(peers, &mut tunnel, 2).await;
    assert!(matches!(
        infraternal_protocol::decode_frame(&greeting[0].1)
            .unwrap()
            .frame,
        Frame::Hello { version: 1, .. }
    ));
    assert!(matches!(
        infraternal_protocol::decode_frame(&greeting[1].1)
            .unwrap()
            .frame,
        Frame::Welcome { .. }
    ));
    (link, tunnel)
}

/// A browser that pinned this node completes the exchange, the tunnel and Hello/Welcome, and
/// every action other than this host's `ssh.session.open` is refused.
#[tokio::test]
async fn pinned_browser_completes_exchange_and_is_welcomed() {
    let scratch = Scratch::new();
    let mut peers = peers(&scratch);
    let host = Uuid::from_bytes([9; 16]);
    let browser = Browser::new(host);
    let (link, mut tunnel) = welcomed(&mut peers, &browser).await;

    for (call_id, action, input) in [
        (1, "canvas.layout.apply", br"{}".as_slice()),
        (
            2,
            "ssh.session.open",
            br#"{"host_id":"00000000-0000-0000-0000-000000000001"}"#.as_slice(),
        ),
    ] {
        send_frame(
            &mut peers,
            &mut tunnel,
            link,
            0,
            &Frame::Call {
                call_id,
                action_id: action,
                input_json: input,
            },
        );
        let reply = frames(&mut peers, &mut tunnel, 1).await;
        let Frame::Result {
            call_id: got, ok, ..
        } = infraternal_protocol::decode_frame(&reply[0].1)
            .unwrap()
            .frame
        else {
            panic!("expected a Result");
        };
        assert_eq!(got, call_id);
        assert!(!ok, "{action} must be refused on this path");
    }
}

/// A granted shell this node cannot open (here: no infraternal executable to start it) ends the
/// link without an answer and tells the coordinator so at once, so the browser falls back to the
/// server path instead of showing a refusal or waiting (D422).
#[tokio::test]
async fn a_shell_the_node_cannot_open_ends_the_link_unanswered() {
    let scratch = Scratch::new();
    let mut peers = peers(&scratch);
    let host = Uuid::from_bytes([9; 16]);
    let browser = Browser::new(host);
    let (link, mut tunnel) = welcomed(&mut peers, &browser).await;
    // The coordinator hears "link ended" (an empty datagram) and nothing that decrypts to an answer.
    open_call_ends_link(&mut peers, &mut tunnel, link, host).await;
    assert_eq!(peers.host.terminals.attempted_opens(), 1);
}

/// Send `ssh.session.open` for `host` on `link` and wait until the node ends the link, checking
/// that nothing it sent decrypts to an answer.
async fn open_call_ends_link(peers: &mut Peers, tunnel: &mut BrowserPeer, link: u32, host: Uuid) {
    let input = serde_json::to_vec(&serde_json::json!({ "host_id": host })).unwrap();
    send_frame(
        peers,
        tunnel,
        link,
        0,
        &Frame::Call {
            call_id: 7,
            action_id: "ssh.session.open",
            input_json: &input,
        },
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (from, datagram) = peers.next_outbound().await.unwrap();
            if datagram.is_empty() {
                assert_eq!(from, link);
                break;
            }
            for event in tunnel.receive_datagram_events(&datagram).unwrap() {
                assert!(
                    !matches!(event, PeerEvent::Message(_)),
                    "a refused call must not be answered"
                );
            }
        }
    })
    .await
    .expect("the node tells the coordinator the link ended");
}

/// An attach-only grant never starts a shell: with no live shell for the granted session the
/// node refuses the open (the link ends unanswered, so the browser falls back, D422) without
/// trying to create one. Before the fix the node opened a new shell for any lease.
#[tokio::test]
async fn an_attach_grant_never_starts_a_shell() {
    let scratch = Scratch::new();
    let mut peers = peers(&scratch);
    let host = Uuid::from_bytes([9; 16]);
    let browser = Browser::attaching(host);
    let (link, mut tunnel) = welcomed(&mut peers, &browser).await;
    open_call_ends_link(&mut peers, &mut tunnel, link, host).await;
    assert_eq!(
        peers.host.terminals.attempted_opens(),
        0,
        "an attach grant must not try to open a shell"
    );
}

/// A grant that does not say whether it opens a shell is refused, so a coordinator that leaves
/// the flag out can never be read as granting a new shell.
#[test]
fn a_grant_without_the_open_flag_is_refused() {
    let scratch = Scratch::new();
    let mut peers = peers(&scratch);
    let mut grant: serde_json::Value =
        serde_json::from_slice(&Browser::new(Uuid::from_bytes([9; 16])).grant()).unwrap();
    grant.as_object_mut().unwrap().remove("opens");
    assert_eq!(
        peers
            .open(&serde_json::to_vec(&grant).unwrap())
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

/// A browser that pinned another key refuses the node's reply: the coordinator cannot swap
/// in a node the person did not pin.
#[tokio::test]
async fn a_different_pin_refuses_the_reply() {
    let scratch = Scratch::new();
    let mut peers = peers(&scratch);
    let host = Uuid::from_bytes([9; 16]);
    let browser = Browser::new(host);
    let (link, node_wg) = open_link(&mut peers, &browser);
    let other = SecretKey::generate().unwrap();
    let wrong = PinnedNodeVerifier::new(host.into_bytes(), &other.public_key().to_bytes()).unwrap();
    assert!(matches!(
        exchange(&mut peers, &browser, link, node_wg, &wrong).await,
        Err(pq::PqError::NodeProof)
    ));
}

/// Tunnel traffic before the hello ends the link; so does a second hello after the first.
#[tokio::test]
async fn traffic_before_the_hello_or_a_second_hello_ends_the_link() {
    let scratch = Scratch::new();
    let mut peers = peers(&scratch);
    let host = Uuid::from_bytes([9; 16]);

    let early = Browser::new(host);
    let (link, _) = open_link(&mut peers, &early);
    peers.deliver(link, &[1, 0, 0, 0, 0, 0, 0, 0]);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !peers.links.get(&link).is_none_or(mpsc::Sender::is_closed) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the link ends");

    let twice = Browser::new(host);
    let (link, node_wg) = open_link(&mut peers, &twice);
    let verifier = pinned(&peers, host);
    exchange(&mut peers, &twice, link, node_wg, &verifier)
        .await
        .unwrap();
    let kem = MlKem1024Initiator::generate().unwrap();
    for fragment in pq::fragment(PQ_KIND_HELLO, &pq::initiator_hello(&kem).unwrap()).unwrap() {
        peers.deliver(link, &fragment);
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while !peers.links.get(&link).is_none_or(mpsc::Sender::is_closed) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("a second hello ends the link");
}

/// A malformed grant, and a grant past the link bound, are refused; `close` forgets a link.
#[tokio::test]
async fn grants_are_checked_and_links_are_bounded() {
    let scratch = Scratch::new();
    let mut peers = peers(&scratch);
    assert!(peers.open(br#"{"person":"x"}"#).is_err());
    let host = Uuid::from_bytes([9; 16]);
    let mut links = Vec::new();
    for _ in 0..MAX_LINKS {
        links.push(open_link(&mut peers, &Browser::new(host)).0);
    }
    assert_eq!(
        peers.open(&Browser::new(host).grant()).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(peers.close(format!(r#"{{"link":{}}}"#, links[0]).as_bytes()));
    assert!(!peers.close(format!(r#"{{"link":{}}}"#, links[0]).as_bytes()));
    open_link(&mut peers, &Browser::new(host));
}

/// Terminal frames queued together travel packed (#580 JMESH-PERF): a key's Ack and echo become
/// one message, order is kept, no message passes one tunnel segment, and a frame larger than a
/// segment still goes alone and whole.
#[test]
fn queued_terminal_frames_are_packed_in_order_within_one_segment() {
    use infraternal_browser_peer::MAX_SEGMENT_PAYLOAD;
    let encode = |frame: &Frame<'_>| {
        let mut raw = Vec::new();
        encode_frame_into(frame, &mut raw).unwrap();
        raw
    };
    let ack = encode(&Frame::Ack { in_seq_acked: 7 });
    let echo = encode(&Frame::Output {
        out_seq: 3,
        bytes: b"a",
    });
    let big_bytes = vec![b'x'; MAX_SEGMENT_PAYLOAD + 10];
    let big = encode(&Frame::Output {
        out_seq: 4,
        bytes: &big_bytes,
    });
    let tail = encode(&Frame::Output {
        out_seq: 4 + big_bytes.len() as u64,
        bytes: b"b",
    });

    // The terminal channel queues each frame in its mux envelope.
    let wrap = |stream: u32, raw: &[u8]| {
        let mut wrapped = Vec::new();
        wrap_into(stream, raw, &mut wrapped);
        wrapped
    };
    let (tx, mut rx) = mpsc::channel(TERMINAL_QUEUE);
    tx.try_send(wrap(1, &echo)).unwrap();
    let (message, overflow) = pack_queued(wrap(1, &ack), &mut rx);
    assert!(
        overflow.is_none() && rx.try_recv().is_err() && message.len() == ack.len() + echo.len() + 2,
        "a key's Ack and echo travel as one message"
    );

    let frames = [(1, ack), (1, echo), (3, big), (1, tail)];
    for (stream, raw) in &frames[1..] {
        tx.try_send(wrap(*stream, raw)).unwrap();
    }
    let mut packed = Vec::new();
    let (first_stream, first) = &frames[0];
    let (message_a, overflow_a) = pack_queued(wrap(*first_stream, first), &mut rx);
    packed.push(message_a);
    packed.extend(overflow_a);
    // The oversized frame came back as the overflow; the tail is still queued for the next turn.
    let tail_frame = rx.try_recv().unwrap();
    let (message_b, overflow_b) = pack_queued(tail_frame, &mut rx);
    assert!(overflow_b.is_none());
    packed.push(message_b);
    assert_eq!(
        packed.len(),
        3,
        "the oversized frame goes alone between the packed ones"
    );
    for message in &packed {
        assert!(
            message.len() <= MAX_SEGMENT_PAYLOAD || message.len() == frames[2].1.len() + 1,
            "only a frame too large on its own passes one segment"
        );
    }
    // The browser reads the concatenated messages as one stream of the same frames, in order.
    let stream: Vec<u8> = packed.concat();
    let mut rest = stream.as_slice();
    let mut seen = Vec::new();
    while !rest.is_empty() {
        let decoded = decode_muxed_frame(rest).unwrap();
        let mut raw = Vec::new();
        encode_frame_into(&decoded.frame, &mut raw).unwrap();
        seen.push((decoded.stream_id, raw));
        rest = &rest[decoded.wire_len..];
    }
    assert_eq!(seen, frames.to_vec());
}

/// A terminal that refills its queue as fast as the link task drains it (a flood of output) must
/// not keep the task packing: each turn takes at most one segment and one overflow frame, so the
/// task gets back to the browser's input, interrupts, pings and rekeys (#580, review finding 3).
#[test]
fn a_flooding_terminal_gives_the_link_task_back_after_one_segment() {
    use infraternal_browser_peer::MAX_SEGMENT_PAYLOAD;
    let mut frame = Vec::new();
    encode_frame_into(
        &Frame::Output {
            out_seq: 1,
            bytes: &[b'x'; 100],
        },
        &mut frame,
    )
    .unwrap();
    let mut wrapped = Vec::new();
    wrap_into(1, &frame, &mut wrapped);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(TERMINAL_QUEUE);
    let refill = wrapped.clone();
    // The producer blocks only while the queue is full, so it refills every slot a turn frees.
    let producer = std::thread::spawn(move || while tx.blocking_send(refill.clone()).is_ok() {});
    while rx.len() < TERMINAL_QUEUE {
        std::thread::yield_now();
    }
    for _ in 0..200 {
        let (message, overflow) = pack_queued(wrapped.clone(), &mut rx);
        assert!(
            message.len() <= MAX_SEGMENT_PAYLOAD,
            "one turn packs at most one segment"
        );
        assert!(
            overflow.is_none_or(|overflow| overflow.len() == wrapped.len()),
            "and at most one more frame"
        );
    }
    drop(rx);
    producer.join().unwrap();
}

/// A lone terminal frame (the common case: one echo per key) leaves in the buffer it was queued
/// in: packing neither copies nor reallocates it (#580, review finding 4).
#[test]
fn a_lone_terminal_frame_is_sent_from_its_own_buffer() {
    let mut wrapped = Vec::new();
    wrap_into(1, &[2, 0x13, 7], &mut wrapped);
    let at = wrapped.as_ptr();
    let (_tx, mut rx) = mpsc::channel::<Vec<u8>>(TERMINAL_QUEUE);
    let (message, overflow) = pack_queued(wrapped, &mut rx);
    assert!(overflow.is_none());
    assert_eq!(message.as_ptr(), at, "the queued buffer is the message");
}
