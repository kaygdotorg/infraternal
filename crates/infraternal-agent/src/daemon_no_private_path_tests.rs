//! No server link reaches a terminal or a screen (D422 as amended 2026-12-11, D491, #893).
//!
//! Every caller of the channel loop is a server link, so each shape is driven here over a real
//! socket pair, exactly as the server would: the embedded `--fd` agent (no execution uid,
//! embedded plugins), an enrolled device's leg B and the SSH bridge's first attach
//! (`run_authenticated`), and the SSH bridge's registry-less reattach
//! (`run_authenticated_terminal`). Each one must:
//!
//! - end an `AttachTerm` with 4409 "no private path" and never connect to the session's shim;
//! - refuse `terminal.open` and `terminal.startup` with `no_private_path`, starting nothing;
//! - refuse every `desktop.*` action and advertise no desktop lane in its Hello.
//!
//! The bound terminal entry points refuse a coordinator viewer the same way, while a direct
//! viewer (the browser peer and node listener path) is still read and checked.
//!
//! The private path itself is checked once at this level too: a shell opened over a browser
//! link on an enrolled device's leg B joins the session census before its answer.

use super::*;
use crate::transport::{Receive, Socket, Transmit};
use infraternal_protocol::{CLOSE_NO_PRIVATE_PATH, NO_PRIVATE_PATH_REASON};
use infraternal_test_support::SocketTempDir;
use std::{
    os::{fd::AsRawFd as _, unix::net::UnixStream as StdUnixStream},
    time::Duration,
};

/// How long a test waits to be sure no shim connection arrives. It only bounds an absence;
/// nothing is timed.
const NO_SHIM_WAIT: Duration = Duration::from_millis(300);

/// Which server link runs the channel loop.
#[derive(Clone, Copy, Debug)]
enum Shape {
    /// The server's own device: the embedded `--fd` agent.
    Embedded,
    /// An enrolled device's leg B, and the SSH bridge's first attach.
    Authenticated,
    /// The SSH bridge's reattach while an older agent still holds plugin control.
    Reattach,
}

/// Every server-link shape of the channel loop.
const SHAPES: [Shape; 3] = [Shape::Embedded, Shape::Authenticated, Shape::Reattach];

/// What the server side saw, owned so it outlives the receive buffer.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    /// A stream close: stream, code and reason.
    Close(u32, u16, String),
    /// An action result: stream, call, ok and its JSON.
    Result(u32, u32, bool, String),
    /// A pong with its nonce.
    Pong(u64),
    /// Anything else, by its debug name.
    Other(String),
}

/// One running channel loop and the server's end of its socket.
struct Link {
    /// Both socket ends; `Socket` keeps its own duplicates, these keep the pair alive.
    _ends: (StdUnixStream, StdUnixStream),
    /// The server's end.
    server: Socket,
    /// The agent's state directory.
    state: PathBuf,
    /// Owns the short private root that holds `state`.
    _fixture: SocketTempDir,
    /// The running loop.
    task: tokio::task::JoinHandle<io::Result<()>>,
    /// The server's frame reader.
    rx: Receive,
    /// The server's frame writer.
    tx: Transmit,
    /// The caps of the agent's Hello.
    caps: u64,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.task.abort();
        #[cfg(feature = "remote")]
        crate::browser_peers::TEST_IDENTITY_HOMES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.state);
        let _ = std::fs::remove_dir_all(&self.state);
    }
}

impl Link {
    /// Start the loop in `shape` and finish the greeting: both Hellos and the agent's first
    /// session census.
    async fn start(shape: Shape) -> Self {
        Self::start_with(shape, |_| {}).await
    }

    /// Like [`Link::start`], but call `before` with the agent's state directory before the
    /// loop starts, so a test can register what the loop picks up from it (a test shell
    /// opener, [`crate::browser_peers::TEST_OPENERS`]).
    async fn start_with(shape: Shape, before: impl FnOnce(&std::path::Path)) -> Self {
        Self::start_inner(shape, true, before).await
    }

    /// Like [`Link::start`], but the loop has no durable identity home, as the SSH session
    /// bridge has none (#801 U5). Only the remote tests use it.
    #[cfg(feature = "remote")]
    async fn start_homeless(shape: Shape) -> Self {
        Self::start_inner(shape, false, |_| {}).await
    }

    /// Start the loop in `shape`. With `home`, the agent gets a durable identity home in its
    /// state folder ([`crate::browser_peers::TEST_IDENTITY_HOMES`], removed when the link
    /// drops), as an enrolled device's infraternal agent service has one.
    async fn start_inner(shape: Shape, home: bool, before: impl FnOnce(&std::path::Path)) -> Self {
        let fixture = SocketTempDir::in_root(
            crate::test_state_root(),
            "state/sessions/00000000000000000000000000000000.sock",
        )
        .unwrap();
        let state = sessions::state(Some(fixture.path().join("state"))).unwrap();
        #[cfg(feature = "remote")]
        if home {
            crate::browser_peers::TEST_IDENTITY_HOMES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(
                    state.clone(),
                    crate::node_identity::IdentityHome {
                        data: state.clone(),
                        installation: uuid::Uuid::new_v4(),
                    },
                );
        }
        #[cfg(not(feature = "remote"))]
        let _ = home;
        before(&state);
        let (agent_end, server_end) = StdUnixStream::pair().unwrap();
        let agent = Socket::inherited(agent_end.as_raw_fd()).unwrap();
        let server = Socket::inherited(server_end.as_raw_fd()).unwrap();
        let path = state.clone();
        let uid = nix::unistd::Uid::effective().as_raw();
        let task = tokio::spawn(async move {
            match shape {
                Shape::Embedded => {
                    let service = crate::plugin_control::Service::start(
                        &path,
                        crate::plugins::ExecutionMode::Embedded,
                        None,
                    )
                    .await?;
                    run_channel::<false>(
                        &agent,
                        path,
                        None,
                        None,
                        Some(service.registry.clone()),
                        None,
                    )
                    .await
                }
                Shape::Authenticated => run_authenticated(&agent, Some(path), uid).await,
                Shape::Reattach => run_authenticated_terminal(&agent, Some(path), uid).await,
            }
        });
        let mut link = Self {
            _ends: (agent_end, server_end),
            server,
            state,
            _fixture: fixture,
            task,
            rx: Receive::default(),
            tx: Transmit::default(),
            caps: 0,
        };
        link.send(
            0,
            &Frame::Hello {
                version: 1,
                caps: 0,
                client_info: "no private path test",
            },
        )
        .await;
        let hello = link.rx.next(&link.server).await.unwrap();
        let Frame::Hello { caps, .. } = hello.frame else {
            panic!("{shape:?}: the agent greets first");
        };
        link.caps = caps;
        // The startup census: the loop is running once it arrives.
        loop {
            let next = link.rx.next(&link.server).await.unwrap();
            if let Frame::Event { event_json, .. } = next.frame
                && serde_json::from_slice::<serde_json::Value>(event_json).unwrap()["type"]
                    == "terminal.sessions.snapshot"
            {
                break;
            }
        }
        link
    }

    /// Send one frame on `stream`.
    async fn send(&mut self, stream: u32, frame: &Frame<'_>) {
        self.tx.send(&self.server, stream, frame).await.unwrap();
    }

    /// The next frame that is not an event.
    async fn next(&mut self) -> Seen {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let decoded = self.rx.next(&self.server).await.unwrap();
                let stream = decoded.stream_id;
                match decoded.frame {
                    Frame::Event { .. } => {}
                    Frame::Close { code, reason } => {
                        break Seen::Close(stream, code, reason.to_owned());
                    }
                    Frame::Result { call_id, ok, json } => {
                        break Seen::Result(
                            stream,
                            call_id,
                            ok,
                            String::from_utf8_lossy(json).into_owned(),
                        );
                    }
                    Frame::Pong { nonce, .. } => break Seen::Pong(nonce),
                    other => break Seen::Other(format!("{other:?}")),
                }
            }
        })
        .await
        .expect("the agent answers")
    }

    /// Call `action` on the control stream and return its result.
    async fn call(&mut self, call_id: u32, action: &str, input: &[u8]) -> Seen {
        self.send(
            0,
            &Frame::Call {
                call_id,
                action_id: action,
                input_json: input,
            },
        )
        .await;
        self.next().await
    }

    /// Round-trip a ping, so everything sent before it has been handled.
    async fn fence(&mut self, nonce: u64) {
        self.send(0, &Frame::Ping { nonce, sent_us: 0 }).await;
        assert_eq!(self.next().await, Seen::Pong(nonce));
    }
}

/// `AttachTerm` on any server link ends that stream with 4409 at once, and the shim of the
/// named session is never connected to. Before the cut the loop started a relay that connected
/// to the shim's socket.
#[tokio::test]
async fn attach_term_on_every_server_link_closes_4409_without_touching_the_shim() {
    for shape in SHAPES {
        let mut link = Link::start(shape).await;
        let id = *uuid::Uuid::new_v4().as_bytes();
        // Bound after the startup census, so only an attach could connect to it.
        let shim = tokio::net::UnixListener::bind(sessions::rendezvous(&link.state, id)).unwrap();
        link.send(
            2,
            &Frame::AttachTerm {
                session_id: &id,
                last_out_seq: 0,
                last_in_seq: 0,
            },
        )
        .await;
        assert_eq!(
            link.next().await,
            Seen::Close(2, CLOSE_NO_PRIVATE_PATH, NO_PRIVATE_PATH_REASON.to_owned()),
            "{shape:?}"
        );
        // Input already in flight for the refused stream is dropped, and the link stays up.
        link.send(
            2,
            &Frame::Input {
                in_seq: 1,
                bytes: b"id\n",
            },
        )
        .await;
        link.fence(7).await;
        assert!(
            tokio::time::timeout(NO_SHIM_WAIT, shim.accept())
                .await
                .is_err(),
            "{shape:?}: a server link reached the shim"
        );
        assert!(!link.task.is_finished(), "{shape:?}: the link must stay up");
    }
}

/// `terminal.open` and `terminal.startup` from any server link are refused with
/// `no_private_path`: no session socket appears and the link stays up.
#[tokio::test]
async fn terminal_open_and_startup_are_refused_on_every_server_link() {
    let uid = nix::unistd::Uid::effective().as_raw();
    let open =
        serde_json::to_vec(&serde_json::json!({"uid": uid, "cols": 80, "rows": 24})).unwrap();
    for shape in SHAPES {
        let mut link = Link::start(shape).await;
        for (call_id, action) in [(11, "terminal.open"), (12, "terminal.startup")] {
            assert_eq!(
                link.call(call_id, action, &open).await,
                Seen::Result(
                    0,
                    call_id,
                    false,
                    r#"{"error":"no_private_path"}"#.to_owned()
                ),
                "{shape:?} {action}"
            );
        }
        link.fence(8).await;
        let sockets = std::fs::read_dir(infraternal_shim::runtime_dir::session_dir(&link.state))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().is_some_and(|kind| kind == "sock"))
            .count();
        assert_eq!(sockets, 0, "{shape:?}: a server link started a shell");
    }
}

/// No server link serves a screen: every `desktop.*` action is refused and the agent's Hello
/// offers no desktop lane. (On Linux the source plugin does not exist; on macOS the cut leaves
/// it unregistered, so the same answer holds there.)
#[tokio::test]
async fn desktop_actions_are_refused_and_no_desktop_lane_is_offered() {
    for shape in SHAPES {
        let mut link = Link::start(shape).await;
        assert_eq!(
            link.caps & infraternal_protocol::desktop::NATIVE_CAPABILITY,
            0,
            "{shape:?}: a desktop lane was offered"
        );
        for (call_id, action) in [
            (21, "desktop.source.windows"),
            (22, "desktop.source.icon"),
            (23, "desktop.source.start"),
        ] {
            let seen = link.call(call_id, action, b"{}").await;
            assert!(
                matches!(seen, Seen::Result(0, id, false, _) if id == call_id),
                "{shape:?} {action}: {seen:?}"
            );
        }
    }
}

/// The Hello claims browser mesh peers exactly where the loop serves them: an enrolled
/// device's authenticated link (which has a durable identity home) does, the embedded agent
/// does not (#893). The embedded agent also refuses every `browser_peer.*` call, so it never
/// opens a private terminal.
///
/// This is the default build's proof; the workspace test row never enables
/// `test-only-fd-browser-peers`. In that debug-only build the embedded link serves browser
/// peers on purpose, and the same test checks the switch did exactly that and nothing else.
#[cfg(feature = "remote")]
#[tokio::test]
async fn only_an_authenticated_link_claims_browser_peers() {
    let fd_peers = cfg!(feature = "test-only-fd-browser-peers");
    for shape in SHAPES {
        let mut link = Link::start(shape).await;
        let claimed = link.caps & infraternal_plugin_api::channel::BROWSER_PEER_CAPABILITY != 0;
        let embedded = matches!(shape, Shape::Embedded);
        assert_eq!(claimed, fd_peers || !embedded, "{shape:?}");
        if embedded && fd_peers {
            let seen = link.call(41, "browser_peer.identity", b"{}").await;
            assert!(matches!(seen, Seen::Result(0, 41, true, _)), "{seen:?}");
        } else if embedded {
            for (call_id, action) in [
                (41, "browser_peer.identity"),
                (42, "browser_peer.open"),
                (43, "browser_peer.close"),
            ] {
                let seen = link.call(call_id, action, b"{}").await;
                assert!(
                    matches!(seen, Seen::Result(0, id, false, _) if id == call_id),
                    "{action}: {seen:?}"
                );
            }
        }
    }
}

/// A loop without a durable identity home, as the SSH session bridge runs, claims no browser
/// mesh peers and refuses every `browser_peer.*` call (#801 U5). Claiming them would let the
/// coordinator lease a private terminal that every open refuses, so the window would retry
/// until it gave up; without the claim the coordinator says "no private route".
#[cfg(feature = "remote")]
#[tokio::test]
async fn a_link_without_an_identity_home_claims_no_browser_peers() {
    for shape in [Shape::Authenticated, Shape::Reattach] {
        let mut link = Link::start_homeless(shape).await;
        assert_eq!(
            link.caps & infraternal_plugin_api::channel::BROWSER_PEER_CAPABILITY,
            0,
            "{shape:?}"
        );
        for (call_id, action) in [
            (51, "browser_peer.identity"),
            (52, "browser_peer.open"),
            (53, "browser_peer.close"),
        ] {
            let seen = link.call(call_id, action, b"{}").await;
            assert!(
                matches!(seen, Seen::Result(0, id, false, _) if id == call_id),
                "{shape:?} {action}: {seen:?}"
            );
        }
    }
}

/// The device-side readiness check (#893) is claimed in the Hello exactly where the loop
/// answers it: every link with a node registry (the embedded agent, an enrolled device's leg
/// B), not the registry-less reattach. Where it is answered, an account the link may not use
/// and any extra field are refused with one fixed word, and nothing is started.
#[tokio::test]
async fn the_readiness_check_is_claimed_where_answered_and_refuses_bad_requests() {
    use infraternal_plugin_api::channel::{DEVICE_READINESS_ACTION, DEVICE_READINESS_CAPABILITY};
    let uid = nix::unistd::Uid::effective().as_raw();
    let other = serde_json::to_vec(&serde_json::json!({"uid": uid.wrapping_add(1)})).unwrap();
    let extra = serde_json::to_vec(&serde_json::json!({"uid": uid, "command": "id"})).unwrap();
    for shape in SHAPES {
        let mut link = Link::start(shape).await;
        let claimed = link.caps & DEVICE_READINESS_CAPABILITY != 0;
        assert_eq!(claimed, !matches!(shape, Shape::Reattach), "{shape:?}");
        let seen = link.call(31, DEVICE_READINESS_ACTION, &extra).await;
        if claimed {
            assert_eq!(
                seen,
                Seen::Result(0, 31, true, r#"{"ok":false,"reason":"invalid"}"#.to_owned()),
                "{shape:?}"
            );
        } else {
            assert!(
                matches!(seen, Seen::Result(0, 31, false, _)),
                "{shape:?}: {seen:?}"
            );
        }
        // The enrolled link names its own account only. (The embedded agent has none; a
        // root test run could legitimately name another account there.)
        if matches!(shape, Shape::Authenticated) {
            assert_eq!(
                link.call(32, DEVICE_READINESS_ACTION, &other).await,
                Seen::Result(
                    0,
                    32,
                    true,
                    r#"{"ok":false,"reason":"permission"}"#.to_owned()
                ),
            );
        }
        link.fence(9).await;
        let sockets = std::fs::read_dir(infraternal_shim::runtime_dir::session_dir(&link.state))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().is_some_and(|kind| kind == "sock"))
            .count();
        assert_eq!(
            sockets, 0,
            "{shape:?}: a refused readiness check started a command"
        );
    }
}

/// A channel bound to one native writer, as a native stream is.
#[cfg(feature = "remote")]
struct Bound {
    /// The socket underneath.
    socket: Socket,
    /// The native writer id it reports.
    writer: u32,
}

#[cfg(feature = "remote")]
impl crate::channel::Channel for Bound {
    fn native_stream_id(&self) -> Option<u32> {
        Some(self.writer)
    }
    async fn read(&self, bytes: &mut [u8]) -> io::Result<usize> {
        self.socket.read(bytes).await
    }
    async fn write(&self, bytes: &[u8]) -> io::Result<()> {
        self.socket.write(bytes).await
    }
}

/// A bound pair: the agent's end and the server's end, both on `writer`.
#[cfg(feature = "remote")]
fn bound_pair(writer: u32) -> ((StdUnixStream, StdUnixStream), Bound, Bound) {
    let (agent_end, server_end) = StdUnixStream::pair().unwrap();
    let agent = Bound {
        socket: Socket::inherited(agent_end.as_raw_fd()).unwrap(),
        writer,
    };
    let server = Bound {
        socket: Socket::inherited(server_end.as_raw_fd()).unwrap(),
        writer,
    };
    ((agent_end, server_end), agent, server)
}

/// The bound terminal entry points refuse a coordinator viewer before reading anything: the
/// stream gets a 4409 close and the shim is never connected to. This is the path native QUIC
/// streams, primed writers and the negotiated entry point all take.
#[cfg(feature = "remote")]
#[tokio::test]
async fn a_coordinator_viewer_is_refused_with_4409_and_never_reaches_the_shim() {
    let fixture = SocketTempDir::in_root(
        crate::test_state_root(),
        "state/sessions/00000000000000000000000000000000.sock",
    )
    .unwrap();
    let state = sessions::state(Some(fixture.path().join("state"))).unwrap();
    let id = *uuid::Uuid::new_v4().as_bytes();
    let shim = tokio::net::UnixListener::bind(sessions::rendezvous(&state, id)).unwrap();
    for negotiated in [false, true] {
        let (_ends, agent, server) = bound_pair(2);
        Transmit::default()
            .send(
                &server,
                2,
                &Frame::AttachTerm {
                    session_id: &id,
                    last_out_seq: 0,
                    last_in_seq: 0,
                },
            )
            .await
            .unwrap();
        let outcome = if negotiated {
            run_negotiated_bound_terminal(&agent, Some(state.clone())).await
        } else {
            run_bound_terminal(&agent, Some(state.clone())).await
        };
        assert_eq!(outcome.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        let mut rx = Receive::default();
        let close = rx.next(&server).await.unwrap();
        assert!(
            matches!(close.frame, Frame::Close { code, reason } if code == CLOSE_NO_PRIVATE_PATH && reason == NO_PRIVATE_PATH_REASON),
            "{:?}",
            close.frame
        );
    }
    assert!(
        tokio::time::timeout(NO_SHIM_WAIT, shim.accept())
            .await
            .is_err(),
        "a coordinator viewer reached the shim"
    );
    let _ = std::fs::remove_dir_all(&state);
}

/// Positive control: a direct viewer (a browser peer's tunnel, the node listener) is still read
/// and checked. Its attach is judged against its own session instead of being refused as a
/// server link: an attach outside its permission is the ordinary refusal, not 4409.
#[cfg(feature = "remote")]
#[tokio::test]
async fn a_direct_viewer_is_still_served_past_the_cut() {
    let fixture = SocketTempDir::in_root(
        crate::test_state_root(),
        "state/sessions/00000000000000000000000000000000.sock",
    )
    .unwrap();
    let state = sessions::state(Some(fixture.path().join("state"))).unwrap();
    let (_ends, agent, server) = bound_pair(3);
    let other = *uuid::Uuid::new_v4().as_bytes();
    Transmit::default()
        .send(
            &server,
            3,
            &Frame::AttachTerm {
                session_id: &other,
                last_out_seq: 0,
                last_in_seq: 0,
            },
        )
        .await
        .unwrap();
    let refusal = run_bound_terminal_mode(
        &agent,
        Some(state.clone()),
        false,
        Receive::default(),
        None,
        Viewer::Direct {
            session: *uuid::Uuid::new_v4().as_bytes(),
            writer: 3,
            input: true,
        },
    )
    .await
    .unwrap_err();
    assert_ne!(refusal.kind(), io::ErrorKind::PermissionDenied);
    assert_ne!(refusal.to_string(), NO_PRIVATE_PATH_REASON);
    assert!(
        refusal
            .to_string()
            .contains("attachment outside the session permission")
    );
    let _ = std::fs::remove_dir_all(&state);
}

/// A stand-in shim for session `id` under `state`: it listens on the session's rendezvous and
/// greets every reader as a real shim does, naming `pid` as its process, until `pid` is gone
/// and the test drops it. The registry watches `pid`, so the test ends the "shim" by ending
/// that process. Call it inside the runtime: it binds and spawns there. Only the remote
/// tests use it.
#[cfg(feature = "remote")]
fn stand_in_shim(state: &std::path::Path, id: uuid::Uuid, pid: u32) -> io::Result<()> {
    let path = sessions::rendezvous(state, id.into_bytes());
    let listener = tokio::net::UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    tokio::spawn(async move {
        while let Ok((mut peer, _)) = listener.accept().await {
            let hello = infraternal_shim::frame::Frame::Hello {
                version: 1,
                cols: 80,
                rows: 24,
                created: 0,
                session: id.into_bytes(),
                head: 0,
                start: 0,
                pid,
                caps: 0,
            };
            tokio::spawn(async move {
                if sessions::send(&mut peer, &hello).await.is_ok() {
                    let mut byte = [0_u8; 1];
                    let _ = tokio::io::AsyncReadExt::read(&mut peer, &mut byte).await;
                }
            });
        }
    });
    Ok(())
}

/// Whether `frame` is a session census, and if so whether it lists `session`. Only the
/// remote tests use it.
#[cfg(feature = "remote")]
fn census_lists(frame: &Frame<'_>, session: uuid::Uuid) -> Option<bool> {
    let Frame::Event { event_json, .. } = frame else {
        return None;
    };
    let event: serde_json::Value = serde_json::from_slice(event_json).ok()?;
    if event["type"] != "terminal.sessions.snapshot" {
        return None;
    }
    Some(
        event["session_ids"]
            .as_array()?
            .iter()
            .any(|listed| listed == &serde_json::json!(session.to_string())),
    )
}

/// A shell opened over a browser link joins the leg-B session census before the open is
/// answered, and leaves it when the shell ends, exactly like a shell the loop opens itself
/// (#893, D422 as amended 2026-12-11, D491). The coordinator records the private shell's row on
/// that answer and closes, as gone, any row older than 30 minutes that the device's census does
/// not list; before the fix the census never listed a private shell, so each one's row was
/// closed while the shell still ran.
///
/// This drives the whole channel loop of an enrolled device's leg B (`run_authenticated`, the
/// link that serves browser peers) with a stand-in shell opener, and reads every frame the
/// loop sends in order. It fails at run time if the loop answers without adding the shell to
/// its registry and publishing the census first; the browser peers unit tests only check the
/// hand-off to the loop, and the real-binary oracle needs the Python fixture and a release
/// binary.
#[cfg(feature = "remote")]
#[tokio::test]
async fn browser_opened_shell_is_in_census_before_its_answer() {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    let session = uuid::Uuid::new_v4();
    // The stand-in shell's process: the registry watches it, and the test ends it below.
    let mut process = std::process::Command::new("sleep")
        .arg("120")
        .spawn()
        .unwrap();
    let pid = process.id();
    let mut link = Link::start_with(Shape::Authenticated, |state| {
        let key = state.to_path_buf();
        let state = state.to_path_buf();
        let opener: crate::browser_peers::TestOpener = Arc::new(move |id: uuid::Uuid| {
            let state = state.clone();
            Box::pin(async move { stand_in_shim(&state, id, pid) })
        });
        crate::browser_peers::TEST_OPENERS
            .lock()
            .unwrap()
            .insert(key, opener);
    })
    .await;
    assert_ne!(
        link.caps & infraternal_plugin_api::channel::BROWSER_PEER_CAPABILITY,
        0,
        "an enrolled device's leg B serves browser peers"
    );
    let grant = serde_json::to_vec(&serde_json::json!({
        "person": uuid::Uuid::from_bytes([1; 16]),
        "session": session,
        "opens": true,
        "account": null,
        "login": { "any_account": true },
        "browser_wg": BASE64.encode([7_u8; 32]),
        "target_host": uuid::Uuid::from_bytes([9; 16]),
        "pair_token": BASE64.encode([0x5a_u8; 16]),
        "browser_ipv4": "100.64.200.2",
        "node_ipv4": "100.64.200.1",
    }))
    .unwrap();
    link.send(
        0,
        &Frame::Call {
            call_id: 77,
            action_id: "browser_peer.open",
            input_json: &grant,
        },
    )
    .await;
    // Every frame in order until the open's answer: a census listing the session must come
    // first.
    let mut listed = false;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let decoded = link.rx.next(&link.server).await.unwrap();
            if let Some(lists) = census_lists(&decoded.frame, session) {
                listed = lists;
                continue;
            }
            if let Frame::Result {
                call_id: 77,
                ok,
                json,
            } = decoded.frame
            {
                assert!(ok, "the open succeeds: {}", String::from_utf8_lossy(json));
                break;
            }
        }
    })
    .await
    .expect("the open is answered");
    assert!(
        listed,
        "the census listed the browser-opened shell before its answer"
    );
    // The shell ends: a later census leaves it out.
    process.kill().unwrap();
    process.wait().unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let decoded = link.rx.next(&link.server).await.unwrap();
            if census_lists(&decoded.frame, session) == Some(false) {
                break;
            }
        }
    })
    .await
    .expect("a census without the ended shell");
    crate::browser_peers::TEST_OPENERS
        .lock()
        .unwrap()
        .remove(&link.state);
}
