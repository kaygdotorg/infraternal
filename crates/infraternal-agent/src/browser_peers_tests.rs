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
    /// The session the coordinator granted.
    session: Uuid,
    /// Whether the coordinator granted a new shell (`false`: attach an existing one only).
    opens: bool,
}

/// The session every test grant names unless a test picks its own.
const SESSION: Uuid = Uuid::from_bytes([2; 16]);

impl Browser {
    /// A browser with a fresh `WireGuard` key whose grant attaches `SESSION` on `host`; the
    /// link exists as soon as the coordinator asks.
    fn new(host: Uuid) -> Self {
        Self {
            key: LocalKey::generate_native().unwrap(),
            host,
            pair_token: [0x5a; 16],
            session: SESSION,
            opens: false,
        }
    }

    /// A browser whose grant opens a new shell for `session` first.
    fn opening(host: Uuid, session: Uuid) -> Self {
        Self {
            session,
            opens: true,
            ..Self::new(host)
        }
    }

    /// The coordinator's `browser_peer.open` grant for this browser.
    fn grant(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "person": Uuid::from_bytes([1; 16]),
            "session": self.session,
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

/// Open one attach link and return its number and the node's `WireGuard` key.
fn open_link(peers: &mut Peers, browser: &Browser) -> (u32, [u8; 32]) {
    let Some((true, json)) = peers.open_call(1, &browser.grant()) else {
        panic!("an attach grant is answered at once");
    };
    let reply: serde_json::Value = serde_json::from_slice(&json).unwrap();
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

/// A node's browser links with its state and identity in `scratch` and no infraternal
/// executable.
fn peers(scratch: &Scratch) -> Peers {
    Peers::new(
        Host::new(scratch.0.clone(), PathBuf::from("/nonexistent"), None)
            .with_identity_home(test_home(&scratch.0)),
    )
}

/// What a stand-in shell opener returns.
type Opening = std::pin::Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

/// Like [`peers`], but every shell open runs `opener` instead of starting a real shell.
fn stubbed(scratch: &Scratch, opener: impl Fn(Uuid) -> Opening + Send + Sync + 'static) -> Peers {
    let mut host = Host::new(scratch.0.clone(), PathBuf::from("/nonexistent"), None)
        .with_identity_home(test_home(&scratch.0));
    host.opener = Some(Arc::new(opener));
    Peers::new(host)
}

/// An opener that never finishes, as a login stuck in its start-up would.
fn stuck(_: Uuid) -> Opening {
    Box::pin(std::future::pending())
}

/// An opener that reports success at once but leaves no shim behind, as a shell that died
/// before anyone could read it back would.
fn instant(_: Uuid) -> Opening {
    Box::pin(async { Ok(()) })
}

/// Bind a stand-in shim for session `id` at its rendezvous under `state` (made by
/// `sessions::state`), greeting as a real shim does (pid = this test process), and keep it up
/// until its reader hangs up. Call it inside the runtime: it binds and spawns there.
fn greet_as_shim(state: &std::path::Path, id: Uuid) -> io::Result<()> {
    let path = crate::sessions::rendezvous(state, id.into_bytes());
    let listener = tokio::net::UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    tokio::spawn(async move {
        let Ok((mut peer, _)) = listener.accept().await else {
            return;
        };
        let hello = infraternal_shim::frame::Frame::Hello {
            version: 1,
            cols: 80,
            rows: 24,
            created: 0,
            session: id.into_bytes(),
            head: 0,
            start: 0,
            pid: std::process::id(),
            caps: 0,
        };
        if crate::sessions::send(&mut peer, &hello).await.is_err() {
            return;
        }
        let mut byte = [0_u8; 1];
        let _ = tokio::io::AsyncReadExt::read(&mut peer, &mut byte).await;
    });
    Ok(())
}

/// A durable identity home for a test host whose state is `dir`: the key goes in
/// `dir/node-identity`, bound to a fresh installation. Without one a host refuses every browser
/// open (#801 U5), so every test that expects an open to reach its shell gives its host one.
fn test_home(dir: &std::path::Path) -> IdentityHome {
    IdentityHome {
        data: dir.to_path_buf(),
        installation: Uuid::new_v4(),
    }
}

/// A state directory whose session sockets fit the socket path limit, kept for the test.
fn shim_state() -> (infraternal_test_support::SocketTempDir, PathBuf) {
    let fixture = crate::socket_test_dir(format!("state/sessions/{}.sock", Uuid::nil().simple()));
    let state = crate::sessions::state(Some(fixture.path().join("state"))).unwrap();
    (fixture, state)
}

/// Peers on `state` whose every shell open opens at once and leaves a stand-in shim that can
/// be read back, as a real shell does.
fn opening_shims(state: &std::path::Path) -> Peers {
    let state = state.to_path_buf();
    let mut host = Host::new(state.clone(), PathBuf::from("/nonexistent"), None)
        .with_identity_home(test_home(&state));
    host.opener = Some(Arc::new(move |id: Uuid| -> Opening {
        let state = state.clone();
        Box::pin(async move { greet_as_shim(&state, id) })
    }));
    Peers::new(host)
}

/// Wait (bounded) for the next answer to a `browser_peer.open`, skipping datagrams; return its
/// call id, success flag and JSON.
async fn next_answer(peers: &mut Peers) -> (u32, bool, serde_json::Value) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match peers.next_message().await {
                Some(Message::Result(0, call, ok, json)) => {
                    break (call, ok, serde_json::from_slice(&json).unwrap());
                }
                Some(Message::BrowserPeer(..)) => {}
                _ => panic!("browser peers send only datagrams and call answers"),
            }
        }
    })
    .await
    .expect("the open is answered within its bound")
}

/// The refusal reason in an answer, checked against the fixed list the coordinator accepts.
fn refusal(answer: &serde_json::Value) -> &str {
    let reason = answer["error"]
        .as_str()
        .expect("a refusal names its reason");
    assert!(
        [
            "permission",
            "host_memory_low",
            "no_systemd",
            "no_login",
            "resource_unavailable",
            "links_full",
            "invalid",
        ]
        .contains(&reason),
        "{reason} is not a reason the coordinator knows"
    );
    reason
}

/// The sessions whose shell this node ended after a cancelled open.
fn ended(peers: &Peers) -> Vec<Uuid> {
    peers.host.ended.lock().unwrap().clone()
}

/// The reasons this node logged for opens it refused `resource_unavailable` (#1096).
fn logged(peers: &Peers) -> Vec<String> {
    peers.host.logged.lock().unwrap().clone()
}

/// The one reason logged for an open that passed its bound, checked to name `stage`. The
/// times depend on the paused clock's steps, so only their shape is checked.
fn assert_past_bound_at(peers: &Peers, stage: &str) {
    let lines = logged(peers);
    let [line] = lines.as_slice() else {
        panic!("one reason is logged per refused open: {lines:?}");
    };
    assert!(
        line.starts_with(&format!(
            "not ready within {} ms, stopped at {stage} for ",
            OPEN_BOUND.as_millis()
        )) && line.ends_with(" ms in all)"),
        "{line}"
    );
}

/// Peers whose shells really open (no stand-in opener) and whose login backend detection is
/// held by a task that never finishes, so every real open stalls finding the backend. Call it
/// inside the runtime: the holder is spawned and runs before this returns.
async fn backend_stalled(scratch: &Scratch) -> Peers {
    let manager: Arc<tokio::sync::OnceCell<crate::sessions::Manager>> = Arc::default();
    let holder = Arc::clone(&manager);
    tokio::spawn(async move {
        holder.get_or_init(std::future::pending).await;
    });
    // The holder runs first on this one-thread runtime and keeps the cell from then on.
    tokio::task::yield_now().await;
    Peers::new(
        Host::sharing_manager(
            scratch.0.clone(),
            PathBuf::from("/nonexistent"),
            None,
            manager,
        )
        .with_identity_home(test_home(&scratch.0)),
    )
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

/// The key survives what a reboot does to the agent: the process starts again and the runtime
/// folder is emptied. It lives in the data folder, so the same key comes back (#801 U5).
#[test]
fn identity_key_survives_a_cleared_runtime_folder_and_a_new_process() {
    let data = Scratch::new();
    let runtime = Scratch::new();
    let home = IdentityHome {
        data: data.0.clone(),
        installation: Uuid::new_v4(),
    };
    let before = Peers::new(
        Host::new(runtime.0.clone(), PathBuf::from("/nonexistent"), None)
            .with_identity_home(home.clone()),
    );
    let before: serde_json::Value =
        serde_json::from_slice(&before.identity_json().unwrap()).unwrap();
    // Nothing about the identity is kept in the runtime folder any more.
    assert_eq!(std::fs::read_dir(&runtime.0).unwrap().count(), 0);
    // A reboot: the runtime folder is gone, and the new process reads the key from disk.
    std::fs::remove_dir_all(&runtime.0).unwrap();
    let after = crate::node_identity::load_or_create_identity(
        &data.0.join(crate::node_identity::IDENTITY_DIRECTORY),
        home.installation,
    )
    .unwrap();
    assert_eq!(
        before["identity"].as_str().unwrap(),
        BASE64.encode(after.public_key().to_bytes())
    );
}

/// Without an identity home (a process that never named its installation) the node refuses to
/// answer for its identity instead of minting a throwaway key.
#[test]
fn a_host_without_an_identity_home_has_no_identity() {
    let scratch = Scratch::new();
    let Err(error) = identity(None) else {
        panic!("a host without an identity home must have no identity");
    };
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    let peers = Peers::new(Host {
        identity: None,
        ..Host::new(scratch.0.clone(), PathBuf::from("/nonexistent"), None)
    });
    assert!(peers.identity_json().is_err());
    assert!(
        !scratch
            .0
            .join(crate::node_identity::IDENTITY_DIRECTORY)
            .exists()
    );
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

/// A granted shell this node cannot open (here: no infraternal executable to start it) is
/// answered with a refusal from the fixed list, never `{}` and never a dropped call: there is no
/// other path for the browser to use, so the window shows the reason (D422 as amended, #893).
/// No link is made and the open's slot is freed.
#[tokio::test]
async fn a_shell_the_node_cannot_open_is_answered_with_its_reason() {
    let scratch = Scratch::new();
    let mut peers = peers(&scratch);
    let browser = Browser::opening(Uuid::from_bytes([9; 16]), SESSION);
    assert!(
        peers.open_call(5, &browser.grant()).is_none(),
        "an open answers later"
    );
    let (call, ok, answer) = next_answer(&mut peers).await;
    assert_eq!(call, 5);
    assert!(!ok);
    refusal(&answer);
    assert_eq!(peers.host.terminals.attempted_opens(), 1);
    assert!(peers.links.is_empty());
    assert!(peers.pending_opens.is_empty());
}

/// An attach-only grant never starts a shell: with no live shell for the granted session the
/// in-tunnel `ssh.session.open` is answered `session_gone` (the window shows the session ended)
/// and the link stays up. Before #580 the node opened a new shell for any lease.
#[tokio::test]
async fn an_attach_grant_never_starts_a_shell() {
    let scratch = Scratch::new();
    let mut peers = peers(&scratch);
    let host = Uuid::from_bytes([9; 16]);
    let browser = Browser::new(host);
    let (link, mut tunnel) = welcomed(&mut peers, &browser).await;
    let input = serde_json::to_vec(&serde_json::json!({ "host_id": host })).unwrap();
    send_frame(
        &mut peers,
        &mut tunnel,
        link,
        0,
        &Frame::Call {
            call_id: 7,
            action_id: "ssh.session.open",
            input_json: &input,
        },
    );
    let reply = frames(&mut peers, &mut tunnel, 1).await;
    let Frame::Result { call_id, ok, json } = infraternal_protocol::decode_frame(&reply[0].1)
        .unwrap()
        .frame
    else {
        panic!("expected a Result");
    };
    assert_eq!(call_id, 7);
    assert!(!ok);
    let answer: serde_json::Value = serde_json::from_slice(json).unwrap();
    assert_eq!(answer["error"], "session_gone");
    assert!(
        peers
            .links
            .get(&link)
            .is_some_and(|sender| !sender.is_closed()),
        "a refused call keeps the link"
    );
    assert_eq!(
        peers.host.terminals.attempted_opens(),
        0,
        "an attach grant must not try to open a shell"
    );
}

/// A terminal relay that fails tells the browser at once: its stream gets a `Close`, as a
/// stream on the daemon's own table does, and the link stays up for the next attach. Here the
/// shim greets without the writer capability, so the relay fails right after the attach, as it
/// does when a shim dies mid-stream. Before this the browser got nothing and waited on a dead
/// stream until it next typed (#893, found by `agent_queues` on the private path).
#[tokio::test]
async fn a_failed_terminal_relay_closes_its_stream() {
    let (_fixture, state) = shim_state();
    let mut peers = Peers::new(
        Host::new(state.clone(), PathBuf::from("/nonexistent"), None)
            .with_identity_home(test_home(&state)),
    );
    greet_as_shim(&state, SESSION).unwrap();
    let browser = Browser::new(Uuid::from_bytes([9; 16]));
    let (link, mut tunnel) = welcomed(&mut peers, &browser).await;
    send_frame(
        &mut peers,
        &mut tunnel,
        link,
        1,
        &Frame::AttachTerm {
            session_id: &SESSION.into_bytes(),
            last_out_seq: 0,
            last_in_seq: 0,
        },
    );
    let reply = frames(&mut peers, &mut tunnel, 1).await;
    assert_eq!(reply[0].0, 1, "the Close is on the terminal's own stream");
    let Frame::Close { code, reason } = infraternal_protocol::decode_frame(&reply[0].1)
        .unwrap()
        .frame
    else {
        panic!("expected a Close");
    };
    assert_eq!(code, TERMINAL_FAILED_CODE);
    assert_eq!(reason, TERMINAL_FAILED_REASON);
    assert!(
        peers
            .links
            .get(&link)
            .is_some_and(|sender| !sender.is_closed()),
        "a failed relay keeps the link"
    );
}

/// Whether the node sends no leg-A frame for `stream` for `quiet`: datagrams that carry no
/// frame (or frames of other streams) do not count.
async fn quiet_on(
    peers: &mut Peers,
    tunnel: &mut BrowserPeer,
    stream: u32,
    quiet: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + quiet;
    let mut pending = Vec::new();
    loop {
        let Ok(next) = tokio::time::timeout_at(deadline, peers.next_outbound()).await else {
            return true;
        };
        let Some((_, datagram)) = next else {
            return true;
        };
        for event in tunnel.receive_datagram_events(&datagram).unwrap() {
            if let PeerEvent::Message(message) = event {
                pending.extend_from_slice(&message);
            }
        }
        while let Ok(decoded) = decode_muxed_frame(&pending) {
            if decoded.stream_id == stream {
                return false;
            }
            let used = decoded.wire_len;
            pending.drain(..used);
        }
    }
}

/// A stream the browser already closed gets no "terminal shim disconnected" Close when its
/// relay then ends: dropping the relay's input ends it with an error, and that is not a
/// failure to report. The daemon's own stream table sends nothing either.
#[tokio::test]
async fn a_closed_terminal_stream_gets_no_failure_close() {
    let (_fixture, state) = shim_state();
    let mut peers = Peers::new(
        Host::new(state.clone(), PathBuf::from("/nonexistent"), None)
            .with_identity_home(test_home(&state)),
    );
    greet_as_shim(&state, SESSION).unwrap();
    let browser = Browser::new(Uuid::from_bytes([9; 16]));
    let (link, mut tunnel) = welcomed(&mut peers, &browser).await;
    send_frame(
        &mut peers,
        &mut tunnel,
        link,
        1,
        &Frame::AttachTerm {
            session_id: &SESSION.into_bytes(),
            last_out_seq: 0,
            last_in_seq: 0,
        },
    );
    send_frame(
        &mut peers,
        &mut tunnel,
        link,
        1,
        &Frame::Close {
            code: 1000,
            reason: "closed",
        },
    );
    assert!(
        quiet_on(&mut peers, &mut tunnel, 1, Duration::from_secs(5)).await,
        "a closed stream got a frame back"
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
        peers.open_call(1, &serde_json::to_vec(&grant).unwrap()),
        Some((false, BrowserPeerRefusal::Invalid.json()))
    );
}

/// A shell that opens is answered with the link, the session the coordinator chose and the
/// account the shell runs as, resolved here because the grant named none.
#[tokio::test]
async fn an_opened_shell_answers_its_link_session_and_account() {
    let (_fixture, state) = shim_state();
    let mut peers = opening_shims(&state);
    let session = Uuid::from_bytes([3; 16]);
    let browser = Browser::opening(Uuid::from_bytes([9; 16]), session);
    assert!(peers.open_call(4, &browser.grant()).is_none());
    let (call, ok, answer) = next_answer(&mut peers).await;
    assert_eq!(call, 4);
    assert!(ok, "{answer}");
    assert_eq!(answer["session"], serde_json::json!(session));
    let account = nix::unistd::User::from_uid(nix::unistd::Uid::effective())
        .unwrap()
        .unwrap()
        .name;
    assert_eq!(answer["account"], account.as_str());
    let link = u32::try_from(answer["link"].as_u64().unwrap()).unwrap();
    assert!(peers.links.contains_key(&link));
    assert!(peers.pending_opens.is_empty());
    assert_eq!(ended(&peers), Vec::<Uuid>::new());
}

/// A shell that opens hands its shim, read back from its rendezvous, to the leg-B loop together
/// with its answer, and never before it. The loop lists it in the session census before it
/// sends the answer. Without this the census never listed a private shell, and the
/// coordinator closed the shell's row as gone 30 minutes later while it still ran (#893).
#[tokio::test]
async fn an_opened_shell_is_handed_to_the_census_with_its_answer() {
    let session = Uuid::new_v4();
    let (_fixture, state) = shim_state();
    let mut peers = opening_shims(&state);
    let browser = Browser::opening(Uuid::from_bytes([9; 16]), session);
    assert!(peers.open_call(4, &browser.grant()).is_none());
    assert!(peers.take_opened().is_empty(), "nothing before the answer");
    let (call, ok, answer) = next_answer(&mut peers).await;
    assert_eq!(call, 4);
    assert!(ok, "{answer}");
    let opened = peers.take_opened();
    assert_eq!(opened.len(), 1, "the opened shell comes with its answer");
    assert_eq!(opened[0].id, session.into_bytes());
    assert_eq!(opened[0].pid, std::process::id());
    assert!(peers.take_opened().is_empty(), "handed over once");
}

/// A refused open hands nothing to the census.
#[tokio::test]
async fn a_refused_open_hands_nothing_to_the_census() {
    let scratch = Scratch::new();
    let mut peers = stubbed(&scratch, |_| -> Opening {
        Box::pin(async { Err(io::Error::new(io::ErrorKind::PermissionDenied, "refused")) })
    });
    let browser = Browser::opening(Uuid::from_bytes([9; 16]), Uuid::from_bytes([5; 16]));
    assert!(peers.open_call(4, &browser.grant()).is_none());
    let (_, ok, _) = next_answer(&mut peers).await;
    assert!(!ok);
    assert!(peers.take_opened().is_empty());
}

/// A shell that reports opened but cannot be read back from its rendezvous is not answered as
/// opened: the census could not list it, and the coordinator would close its row as gone while
/// it ran. It is refused `resource_unavailable`, its shell is ended, and nothing goes to the
/// census (#893).
#[tokio::test]
async fn a_shell_that_cannot_be_read_back_is_refused_and_ended() {
    let scratch = Scratch::new();
    let mut peers = stubbed(&scratch, instant);
    let session = Uuid::from_bytes([6; 16]);
    let browser = Browser::opening(Uuid::from_bytes([9; 16]), session);
    assert!(peers.open_call(4, &browser.grant()).is_none());
    let (call, ok, answer) = next_answer(&mut peers).await;
    assert_eq!(call, 4);
    assert!(!ok);
    assert_eq!(answer["error"], "resource_unavailable");
    assert!(peers.take_opened().is_empty());
    assert!(peers.links.is_empty());
    assert_eq!(ended(&peers), vec![session]);
    // The answer reads like a busy device, so the reason is logged (#1096).
    let lines = logged(&peers);
    let [line] = lines.as_slice() else {
        panic!("one reason is logged: {lines:?}");
    };
    assert!(
        line.starts_with("the new shell could not be read back (") && line.contains(") after "),
        "{line}"
    );
}

/// An open whose shell start never finishes is answered at the bound, and the device logs
/// that it stopped while starting the shell, with the time (#1096, #562).
#[tokio::test(start_paused = true)]
async fn an_open_stuck_starting_its_shell_logs_the_spawn_stage() {
    let scratch = Scratch::new();
    let mut peers = stubbed(&scratch, stuck);
    let browser = Browser::opening(Uuid::from_bytes([9; 16]), SESSION);
    assert!(peers.open_call(3, &browser.grant()).is_none());
    let (call, ok, answer) = next_answer(&mut peers).await;
    assert_eq!((call, ok), (3, false));
    assert_eq!(refusal(&answer), "resource_unavailable");
    assert_past_bound_at(&peers, "spawn");
}

/// An open stuck finding the login backend (another open holds the detection) is answered at
/// the bound, and the device logs that stage (#1096).
#[tokio::test(start_paused = true)]
async fn an_open_stuck_finding_the_login_backend_logs_that_stage() {
    let scratch = Scratch::new();
    let mut peers = backend_stalled(&scratch).await;
    let browser = Browser::opening(Uuid::from_bytes([9; 16]), SESSION);
    assert!(peers.open_call(4, &browser.grant()).is_none());
    let (call, ok, answer) = next_answer(&mut peers).await;
    assert_eq!((call, ok), (4, false));
    assert_eq!(refusal(&answer), "resource_unavailable");
    assert_past_bound_at(&peers, "login backend");
}

/// An open that waits behind another open of the same session never gets past the host
/// checks; at the bound the device logs the admission stage (#1096).
#[tokio::test(start_paused = true)]
async fn an_open_waiting_behind_another_open_logs_the_admission_stage() {
    let scratch = Scratch::new();
    let mut peers = backend_stalled(&scratch).await;
    // A direct open of the same session takes the session's opening cell and stalls finding
    // the backend, holding the cell.
    let terminals = Arc::clone(&peers.host.terminals);
    tokio::spawn(async move {
        let progress = OpenProgress::new();
        let login = LoginGrant {
            any_account: true,
            ..LoginGrant::default()
        };
        let _ = terminals
            .open_for_browser(
                Uuid::from_bytes([1; 16]),
                SESSION,
                None,
                login,
                80,
                24,
                &progress,
            )
            .await;
    });
    tokio::task::yield_now().await;
    let browser = Browser::opening(Uuid::from_bytes([9; 16]), SESSION);
    assert!(peers.open_call(5, &browser.grant()).is_none());
    let (call, ok, answer) = next_answer(&mut peers).await;
    assert_eq!((call, ok), (5, false));
    assert_eq!(refusal(&answer), "resource_unavailable");
    assert_past_bound_at(&peers, "admission");
}

/// A shell that opens late and whose shim then stays silent is answered at the bound while it
/// is read back, and the device logs the read-back stage (#1096). The clock is moved on by
/// hand, so the bound passes before the shim handshake's own two seconds do.
#[tokio::test(start_paused = true)]
async fn an_open_stuck_reading_its_shell_back_logs_that_stage() {
    let (_fixture, state) = shim_state();
    let release = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::clone(&release);
    let opener_state = state.clone();
    let mut host = Host::new(state.clone(), PathBuf::from("/nonexistent"), None)
        .with_identity_home(test_home(&state));
    host.opener = Some(Arc::new(move |id: Uuid| -> Opening {
        let (gate, state) = (Arc::clone(&gate), opener_state.clone());
        Box::pin(async move {
            gate.notified().await;
            // A shim that takes connections and never greets.
            let listener = tokio::net::UnixListener::bind(crate::sessions::rendezvous(
                &state,
                id.into_bytes(),
            ))?;
            tokio::spawn(async move {
                let _held = listener.accept().await;
                std::future::pending::<()>().await;
            });
            Ok::<(), io::Error>(())
        })
    }));
    let mut peers = Peers::new(host);
    let browser = Browser::opening(Uuid::from_bytes([9; 16]), SESSION);
    assert!(peers.open_call(6, &browser.grant()).is_none());
    tokio::task::yield_now().await;
    tokio::time::advance(OPEN_BOUND.saturating_sub(Duration::from_secs(1))).await;
    release.notify_one();
    let (call, ok, answer) = next_answer(&mut peers).await;
    assert_eq!((call, ok), (6, false));
    assert_eq!(refusal(&answer), "resource_unavailable");
    assert_past_bound_at(&peers, "read back");
}

/// The real shell opener marks the spawn stage once it has the login backend: an open that
/// fails while starting the shell (here there is no infraternal executable) is left at it.
#[tokio::test]
async fn a_real_open_reaches_the_spawn_stage_after_the_login_backend() {
    let scratch = Scratch::new();
    let manager = Arc::new(tokio::sync::OnceCell::new_with(Some(
        crate::sessions::Manager::Detached,
    )));
    let host = Host::sharing_manager(
        scratch.0.clone(),
        PathBuf::from("/nonexistent"),
        None,
        manager,
    );
    let progress = OpenProgress::new();
    let login = LoginGrant {
        any_account: true,
        ..LoginGrant::default()
    };
    let opened = host
        .terminals
        .open_for_browser(
            Uuid::from_bytes([1; 16]),
            SESSION,
            None,
            login,
            80,
            24,
            &progress,
        )
        .await;
    assert!(opened.is_err());
    assert_eq!(progress.stage().0, OpenStage::Spawn);
}

/// An open still running at the bound is answered `resource_unavailable` at 8 s, before the
/// coordinator's own 10 s bound, and the shell it makes later is ended: no shell outlives an
/// open the coordinator gave up on (plan r6 section 1).
#[tokio::test(start_paused = true)]
async fn an_open_past_its_bound_is_answered_and_its_shell_ended() {
    let scratch = Scratch::new();
    let mut peers = stubbed(&scratch, |_| {
        Box::pin(async {
            // sleep: a shell start slower than OPEN_BOUND (8 s); the paused clock jumps it, so no real time passes.
            tokio::time::sleep(Duration::from_secs(20)).await;
            Ok(())
        })
    });
    let browser = Browser::opening(Uuid::from_bytes([9; 16]), SESSION);
    let started = tokio::time::Instant::now();
    assert!(peers.open_call(6, &browser.grant()).is_none());
    let (call, ok, answer) = next_answer(&mut peers).await;
    let waited = started.elapsed();
    assert_eq!((call, ok), (6, false));
    assert_eq!(refusal(&answer), "resource_unavailable");
    assert!(
        waited >= OPEN_BOUND && waited < Duration::from_secs(10),
        "{waited:?}"
    );
    // Nothing more is answered; the late shell is ended and no link is made.
    assert!(
        tokio::time::timeout(Duration::from_secs(60), peers.next_message())
            .await
            .is_err()
    );
    assert_eq!(ended(&peers), [SESSION]);
    assert!(peers.links.is_empty());
    assert!(peers.pending_opens.is_empty());
}

/// `terminal.end` for a session still opening cancels it: the open is answered
/// `resource_unavailable`, the shell it made is ended at once, and no link is made, so the
/// coordinator ending a session before its shell bound leaves no shell behind (plan r7).
#[tokio::test]
async fn ending_a_session_still_opening_ends_its_shell() {
    let scratch = Scratch::new();
    let release = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::clone(&release);
    let mut peers = stubbed(&scratch, move |_| {
        let gate = Arc::clone(&gate);
        Box::pin(async move {
            gate.notified().await;
            Ok(())
        })
    });
    let browser = Browser::opening(Uuid::from_bytes([9; 16]), SESSION);
    assert!(peers.open_call(8, &browser.grant()).is_none());
    assert!(peers.cancel_open(SESSION));
    assert!(
        !peers.cancel_open(Uuid::from_bytes([7; 16])),
        "only an open in flight is marked"
    );
    release.notify_one();
    let (call, ok, answer) = next_answer(&mut peers).await;
    assert_eq!((call, ok), (8, false));
    assert_eq!(refusal(&answer), "resource_unavailable");
    assert_eq!(ended(&peers), [SESSION]);
    assert!(peers.links.is_empty());
    assert!(peers.pending_opens.is_empty());
}

/// `terminal.end` for a session whose shell is starting cancels the open, and the answer it
/// gets is logged with that cause and the stage the open had reached (#562, #1096). The
/// stand-in leaves no shim, so the read-back after it also fails; that is a consequence of the
/// cancel, not a second cause, and is not logged.
#[tokio::test]
async fn a_session_ended_while_its_shell_opens_logs_the_cause_and_stage() {
    let scratch = Scratch::new();
    let release = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::clone(&release);
    let mut peers = stubbed(&scratch, move |_| {
        let gate = Arc::clone(&gate);
        Box::pin(async move {
            gate.notified().await;
            Ok(())
        })
    });
    let browser = Browser::opening(Uuid::from_bytes([9; 16]), SESSION);
    assert!(peers.open_call(9, &browser.grant()).is_none());
    // The open task runs up to its (stand-in) shell start before the session is ended.
    tokio::task::yield_now().await;
    assert!(peers.cancel_open(SESSION));
    release.notify_one();
    let (call, ok, answer) = next_answer(&mut peers).await;
    assert_eq!((call, ok), (9, false));
    assert_eq!(refusal(&answer), "resource_unavailable");
    let lines = logged(&peers);
    let [line] = lines.as_slice() else {
        panic!("one reason is logged: {lines:?}");
    };
    assert!(
        line.starts_with("the session was ended while its shell opened, at spawn after ")
            && line.ends_with(" ms"),
        "{line}"
    );
}

/// A session ended while its shell start hangs is still answered at the bound, and that
/// answer names the end as its cause, not the bound (#1096).
#[tokio::test(start_paused = true)]
async fn a_session_ended_before_the_bound_logs_the_end_not_the_bound() {
    let scratch = Scratch::new();
    let mut peers = stubbed(&scratch, stuck);
    let browser = Browser::opening(Uuid::from_bytes([9; 16]), SESSION);
    assert!(peers.open_call(12, &browser.grant()).is_none());
    tokio::task::yield_now().await;
    assert!(peers.cancel_open(SESSION));
    let (call, ok, answer) = next_answer(&mut peers).await;
    assert_eq!((call, ok), (12, false));
    assert_eq!(refusal(&answer), "resource_unavailable");
    let lines = logged(&peers);
    let [line] = lines.as_slice() else {
        panic!("one reason is logged: {lines:?}");
    };
    assert!(
        line.starts_with("the session was ended while its shell opened, at spawn after ")
            && line.ends_with(" ms"),
        "{line}"
    );
}

/// A stand-in shell opener whose task fails (panics) while it starts the shell.
fn panicking(_: Uuid) -> Opening {
    Box::pin(async {
        let outcome: io::Result<()> = Ok(());
        assert!(outcome.is_err(), "the stand-in opener fails its task");
        outcome
    })
}

/// An open whose task panics is answered `resource_unavailable`, and the device logs that the
/// task failed and the stage it had reached; the panic text itself is never logged (#562,
/// #1096).
#[tokio::test]
async fn a_panicked_open_task_logs_the_cause_and_stage() {
    let scratch = Scratch::new();
    let mut peers = stubbed(&scratch, panicking);
    let browser = Browser::opening(Uuid::from_bytes([9; 16]), SESSION);
    assert!(peers.open_call(10, &browser.grant()).is_none());
    let (call, ok, answer) = next_answer(&mut peers).await;
    assert_eq!((call, ok), (10, false));
    assert_eq!(refusal(&answer), "resource_unavailable");
    let lines = logged(&peers);
    let [line] = lines.as_slice() else {
        panic!("one reason is logged: {lines:?}");
    };
    assert!(
        line.starts_with("the open task panicked at spawn after ") && line.ends_with(" ms"),
        "{line}"
    );
}

/// An open whose task panics after its shell started ends that shell: the device sends the
/// shell its end request instead of leaving it running untracked. Here the shell is a stand-in
/// listening at the session's rendezvous, and the end request is the connection it receives.
#[tokio::test]
async fn a_panicked_open_task_ends_the_shell_it_started() {
    let (_fixture, state) = shim_state();
    let (reached_tx, reached_rx) = tokio::sync::oneshot::channel::<()>();
    let reached = Arc::new(std::sync::Mutex::new(Some(reached_tx)));
    let opener_state = state.clone();
    let mut host = Host::new(state.clone(), PathBuf::from("/nonexistent"), None)
        .with_identity_home(test_home(&state));
    host.opener = Some(Arc::new(move |id: Uuid| -> Opening {
        let (reached, state) = (Arc::clone(&reached), opener_state.clone());
        Box::pin(async move {
            // The shell has started: its rendezvous exists and takes connections.
            let listener = tokio::net::UnixListener::bind(crate::sessions::rendezvous(
                &state,
                id.into_bytes(),
            ))?;
            tokio::spawn(async move {
                let held = listener.accept().await;
                if let Some(reached) = reached.lock().unwrap().take() {
                    let _ = reached.send(());
                }
                std::future::pending::<()>().await;
                drop(held);
            });
            // Then the open task fails before it reports anything.
            let outcome: io::Result<()> = Ok(());
            assert!(outcome.is_err(), "the stand-in opener fails its task");
            outcome
        })
    }));
    let mut peers = Peers::new(host);
    let browser = Browser::opening(Uuid::from_bytes([9; 16]), SESSION);
    assert!(peers.open_call(11, &browser.grant()).is_none());
    let (call, ok, answer) = next_answer(&mut peers).await;
    assert_eq!((call, ok), (11, false));
    assert_eq!(refusal(&answer), "resource_unavailable");
    assert_eq!(ended(&peers), [SESSION]);
    tokio::time::timeout(Duration::from_secs(30), reached_rx)
        .await
        .expect("the started shell is asked to end")
        .unwrap();
    assert!(peers.pending_opens.is_empty());
}

/// A second open of a session that is still opening is refused, so two shells never race for
/// one session id.
#[tokio::test]
async fn a_second_open_of_a_session_still_opening_is_refused() {
    let scratch = Scratch::new();
    let mut peers = stubbed(&scratch, stuck);
    let host = Uuid::from_bytes([9; 16]);
    assert!(
        peers
            .open_call(1, &Browser::opening(host, SESSION).grant())
            .is_none()
    );
    assert_eq!(
        peers.open_call(2, &Browser::opening(host, SESSION).grant()),
        Some((false, BrowserPeerRefusal::Invalid.json()))
    );
}

/// Opens hold link slots: of 65 opens, 64 start and the last is refused `links_full`, and once
/// they finish they are 64 links.
#[tokio::test]
async fn sixty_five_opens_make_sixty_four_links() {
    let (_fixture, state) = shim_state();
    let mut peers = opening_shims(&state);
    let host = Uuid::from_bytes([9; 16]);
    for index in 0..MAX_LINKS {
        let session = Uuid::from_u128(0x100 + u128::try_from(index).unwrap());
        assert!(
            peers
                .open_call(1, &Browser::opening(host, session).grant())
                .is_none()
        );
    }
    assert_eq!(
        peers.open_call(1, &Browser::opening(host, Uuid::from_u128(0x1)).grant()),
        Some((false, BrowserPeerRefusal::LinksFull.json()))
    );
    for _ in 0..MAX_LINKS {
        let (_, ok, answer) = next_answer(&mut peers).await;
        assert!(ok, "{answer}");
    }
    assert_eq!(peers.links.len(), MAX_LINKS);
    assert!(peers.pending_opens.is_empty());
    assert_eq!(
        peers.open_call(1, &Browser::new(host).grant()),
        Some((false, BrowserPeerRefusal::LinksFull.json()))
    );
}

/// One burst of more datagrams than [`LINK_QUEUE`] drops the link without waiting, and the drop
/// is counted (and logged) instead of silent. The test runtime has one thread, as the daemon's
/// does, so the link task cannot drain while the datagrams are handed over: the first
/// `LINK_QUEUE` fit, the next one drops the link, and the coordinator then hears the link ended.
/// Before this a browser link that vanished mid-paste left no trace on the device (#893,
/// `agent_review` resume oracle on the private path).
#[tokio::test]
async fn a_burst_past_the_link_queue_drops_the_link_and_counts_it() {
    let scratch = Scratch::new();
    let mut peers = peers(&scratch);
    let (link, _) = open_link(&mut peers, &Browser::new(Uuid::from_bytes([9; 16])));
    let before = OVERFLOWED_LINKS.load(Ordering::Relaxed);
    for _ in 0..LINK_QUEUE {
        peers.deliver(link, &[1, 0, 0, 0, 0, 0, 0, 0]);
    }
    assert!(peers.links.contains_key(&link), "a full queue still holds");
    assert_eq!(OVERFLOWED_LINKS.load(Ordering::Relaxed), before);
    peers.deliver(link, &[1, 0, 0, 0, 0, 0, 0, 0]);
    assert!(!peers.links.contains_key(&link), "one more drops the link");
    assert_eq!(
        OVERFLOWED_LINKS.load(Ordering::Relaxed),
        before + 1,
        "the drop is counted once"
    );
    let message = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match peers.next_message().await {
                Some(Message::BrowserPeer(from, bytes)) if from == link && bytes.is_empty() => {
                    break;
                }
                Some(_) => {}
                None => panic!("the link-ended datagram is sent"),
            }
        }
    })
    .await;
    assert!(message.is_ok(), "the coordinator hears the link ended");
}

/// A stuck open does not hold back another link's datagrams: they come out of
/// [`Peers::next_message`] while the open still waits.
#[tokio::test]
async fn a_stuck_open_does_not_delay_datagrams() {
    let scratch = Scratch::new();
    let mut peers = stubbed(&scratch, stuck);
    let host = Uuid::from_bytes([9; 16]);
    assert!(
        peers
            .open_call(1, &Browser::opening(host, SESSION).grant())
            .is_none()
    );
    let (link, _) = open_link(&mut peers, &Browser::new(host));
    // Tunnel traffic before the hello ends the link, which tells the coordinator at once.
    peers.deliver(link, &[1, 0, 0, 0, 0, 0, 0, 0]);
    let message = tokio::time::timeout(Duration::from_secs(5), peers.next_message())
        .await
        .expect("a datagram passes a stuck open");
    let Some(Message::BrowserPeer(from, bytes)) = message else {
        panic!("expected the link-ended datagram");
    };
    assert_eq!(from, link);
    assert_eq!(bytes, Vec::<u8>::new());
    assert_eq!(peers.pending_opens.len(), 1);
}

/// The account a browser shell runs as must pass the person's login rules: a rule naming the
/// person's own username never reaches a system account such as root, an ordinary account
/// passes, and only a rule allowing any account reaches root.
#[test]
fn an_opening_account_passes_the_login_rules() {
    let own = LoginGrant {
        own_username: Some("root".to_owned()),
        ..LoginGrant::default()
    };
    assert_eq!(
        admit_account(&own, "root".to_owned(), 0),
        Err(BrowserPeerRefusal::Permission)
    );
    let person = LoginGrant {
        own_username: Some("person".to_owned()),
        ..LoginGrant::default()
    };
    assert_eq!(
        admit_account(&person, "person".to_owned(), 1000),
        Ok("person".to_owned())
    );
    assert_eq!(
        admit_account(&LoginGrant::default(), "person".to_owned(), 1000),
        Err(BrowserPeerRefusal::Permission)
    );
    let any = LoginGrant {
        any_account: true,
        ..LoginGrant::default()
    };
    assert_eq!(
        admit_account(&any, "root".to_owned(), 0),
        Ok("root".to_owned())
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
    assert_eq!(
        peers.open_call(1, br#"{"person":"x"}"#),
        Some((false, BrowserPeerRefusal::Invalid.json()))
    );
    let host = Uuid::from_bytes([9; 16]);
    let mut links = Vec::new();
    for _ in 0..MAX_LINKS {
        links.push(open_link(&mut peers, &Browser::new(host)).0);
    }
    assert_eq!(
        peers.open_call(1, &Browser::new(host).grant()),
        Some((false, BrowserPeerRefusal::LinksFull.json()))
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

/// A shipped build (no `test-only-fd-browser-peers`) answers an open within the 8 s bound,
/// whatever the environment says: its `open_bound` is a `const fn` with no env read (#961).
#[cfg(not(feature = "test-only-fd-browser-peers"))]
#[test]
fn a_shipped_build_keeps_the_eight_second_open_bound() {
    assert_eq!(open_bound(), Duration::from_secs(8));
    assert_eq!(open_bound(), OPEN_BOUND);
}

/// A test build takes only a whole number of milliseconds from 1 up to ten minutes; anything
/// else falls back to the shipped 8 s bound, so the environment can never make the wait
/// unbounded or zero (#961).
#[test]
fn a_test_open_bound_is_parsed_with_a_hard_ceiling() {
    assert_eq!(test_open_bound(Some("120000")), Duration::from_secs(120));
    assert_eq!(test_open_bound(Some("1")), Duration::from_millis(1));
    assert_eq!(test_open_bound(Some(" 600000 ")), TEST_OPEN_BOUND_MAX);
    for refused in [
        None,
        Some(""),
        Some("0"),
        Some("-5"),
        Some("8s"),
        Some("1e9"),
        Some("600001"),
        Some("18446744073709551615"),
        Some("99999999999999999999999"),
    ] {
        assert_eq!(test_open_bound(refused), OPEN_BOUND, "{refused:?}");
    }
}
