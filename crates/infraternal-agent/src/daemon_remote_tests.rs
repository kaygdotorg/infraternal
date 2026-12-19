//! Exercises shared daemon admission over real mTLS; rejected requests cannot launch a shim or override enrolled uid [64][128], #78.

use super::*;
use crate::remote_tls::{
    self,
    tests::{leaf, root},
};
use infraternal_test_support::SocketTempDir;
use std::{path::Path, time::Duration};

/// The state directory and private socket fixture for one remote-plugin test. The fixture is
/// removed when this value drops.
struct State(
    PathBuf,
    #[expect(dead_code, reason = "owns the private socket fixture root")] SocketTempDir,
);
impl State {
    /// Creates a fresh state directory under the test state root, short enough for socket paths.
    fn new() -> Self {
        let directory =
            SocketTempDir::in_root(crate::test_state_root(), "state/plugins.sock").unwrap();
        Self(directory.path().join("state"), directory)
    }
}
impl Drop for State {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn channels() -> (remote_tls::TcpTls, remote_tls::TcpTls) {
    let ca = root();
    let server =
        remote_tls::server_config(&leaf(&ca, true), std::slice::from_ref(&ca.certificate)).unwrap();
    let client = remote_tls::client_config(&leaf(&ca, false), &[ca.certificate]).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (host, control) = tokio::join!(
        remote_tls::dial(listener.local_addr().unwrap(), "localhost", &client),
        async { remote_tls::accept(listener.accept().await.unwrap().0, &server).await }
    );
    (host.unwrap().channel, control.unwrap().channel)
}

fn hello() -> Frame<'static> {
    Frame::Hello {
        version: 1,
        caps: 0,
        client_info: "authenticated server test",
    }
}

#[tokio::test]
async fn wrong_enrolled_uid_is_refused_before_state_creation() {
    let state = State::new();
    let (host, _) = channels().await;
    assert!(
        run_authenticated(
            &host,
            Some(state.0.clone()),
            nix::unistd::Uid::effective().as_raw() ^ 1
        )
        .await
        .is_err()
    );
    assert!(!state.0.exists());
}

#[tokio::test]
async fn wrong_open_uid_is_rejected_while_control_remains_usable() {
    let state = State::new();
    let (host, control) = channels().await;
    let path = state.0.clone();
    let uid = nix::unistd::Uid::effective().as_raw();
    let daemon = tokio::spawn(async move { run_authenticated(&host, Some(path), uid).await });
    let mut tx = Transmit::default();
    tx.send(&control, 0, &hello()).await.unwrap();
    let mut rx = Receive::default();
    assert!(matches!(
        rx.next(&control).await.unwrap().frame,
        Frame::Hello { version: 1, .. }
    ));
    // Startup inventory shares the ordered control FIFO. Consume and validate
    // it before correlating the refusal, without relaxing the UID or Pong checks.
    let inventory = rx.next(&control).await.unwrap();
    assert_eq!(inventory.stream_id, 0);
    let Frame::Event {
        sub_id: 0,
        event_json,
    } = inventory.frame
    else {
        panic!("startup inventory required");
    };
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(event_json).unwrap(),
        serde_json::json!({"type":"terminal.sessions.snapshot","session_ids":[]})
    );
    let json = serde_json::to_vec(&serde_json::json!({"uid":uid ^ 1,"cols":80,"rows":24})).unwrap();
    tx.send(
        &control,
        0,
        &Frame::Call {
            call_id: 7,
            action_id: "terminal.open",
            input_json: &json,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        rx.next(&control).await.unwrap().frame,
        Frame::Result {
            call_id: 7,
            ok: false,
            ..
        }
    ));
    tx.send(
        &control,
        0,
        &Frame::Ping {
            nonce: 42,
            sent_us: 0,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        rx.next(&control).await.unwrap().frame,
        Frame::Pong { nonce: 42, .. }
    ));
    assert_eq!(
        std::fs::read_dir(state.0.join("sessions")).unwrap().count(),
        0
    );
    control.retire();
    daemon.abort();
    let _ = daemon.await;
}

#[tokio::test]
async fn control_greeting_precedes_actions_and_odd_writers_are_refused() {
    for (stream, frame) in [
        (
            0,
            Frame::Ping {
                nonce: 1,
                sent_us: 0,
            },
        ),
        (2, hello()),
        (
            0,
            Frame::Hello {
                version: 2,
                caps: 0,
                client_info: "test",
            },
        ),
    ] {
        let state = State::new();
        let (host, control) = channels().await;
        Transmit::default()
            .send(&control, stream, &frame)
            .await
            .unwrap();
        assert!(
            run_authenticated(
                &host,
                Some(state.0.clone()),
                nix::unistd::Uid::effective().as_raw()
            )
            .await
            .is_err()
        );
    }
    for (stream, frame) in [
        (0, hello()),
        (
            1,
            Frame::Ping {
                nonce: 1,
                sent_us: 0,
            },
        ),
    ] {
        let state = State::new();
        let (host, control) = channels().await;
        let mut tx = Transmit::default();
        tx.send(&control, 0, &hello()).await.unwrap();
        tx.send(&control, stream, &frame).await.unwrap();
        assert!(
            run_authenticated(
                &host,
                Some(state.0.clone()),
                nix::unistd::Uid::effective().as_raw()
            )
            .await
            .is_err()
        );
    }
}

#[tokio::test]
async fn silent_authenticated_peer_has_a_greeting_deadline() {
    let state = State::new();
    let (host, _control) = channels().await;
    let result = tokio::time::timeout(
        Duration::from_secs(8),
        run_authenticated(
            &host,
            Some(state.0.clone()),
            nix::unistd::Uid::effective().as_raw(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn cancelling_remote_dispatch_retires_the_borrowed_authenticated_channel() {
    let state = State::new();
    let (host, control) = channels().await;
    let host = std::sync::Arc::new(host);
    let spare = host.clone();
    let path = state.0.clone();
    let daemon = tokio::spawn(async move {
        run_authenticated(
            host.as_ref(),
            Some(path),
            nix::unistd::Uid::effective().as_raw(),
        )
        .await
    });
    Transmit::default()
        .send(&control, 0, &hello())
        .await
        .unwrap();
    // `spare` keeps the host socket open, so a dispatcher that fails before
    // its greeting never gives the peer EOF. Wait on both: the greeting, or
    // the dispatcher's own result (#332).
    let mut daemon = daemon;
    let mut receive = Receive::default();
    tokio::select! {
        greeting = receive.next(&control) => assert!(matches!(
            greeting.unwrap().frame,
            Frame::Hello { version: 1, .. }
        )),
        ended = &mut daemon => panic!("dispatcher ended before its greeting: {ended:?}"),
    }
    daemon.abort();
    let _ = daemon.await;
    assert_eq!(
        spare.write(b"must not reuse").await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(
        spare.read(&mut [0; 1]).await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

/// Retry reattaches a published shim while the failed attempt's infraternal
/// agent still holds the runtime lifetime lock. The terminal-only dispatcher
/// must greet and publish its census without taking that lock; the full one
/// refuses, which is the published-path Retry failure (#230).
#[tokio::test]
async fn reattach_dispatch_serves_while_another_runtime_holds_the_lifetime_lock() {
    let state = State::new();
    let held = infraternal_plugin_remote::runtime_lock::acquire(&state.0).unwrap();
    let uid = nix::unistd::Uid::effective().as_raw();
    let (host, _control) = channels().await;
    assert_eq!(
        run_authenticated(&host, Some(state.0.clone()), uid)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    let (host, control) = channels().await;
    let path = state.0.clone();
    let daemon =
        tokio::spawn(async move { run_authenticated_terminal(&host, Some(path), uid).await });
    Transmit::default()
        .send(&control, 0, &hello())
        .await
        .unwrap();
    let mut rx = Receive::default();
    assert!(matches!(
        rx.next(&control).await.unwrap().frame,
        Frame::Hello { version: 1, .. }
    ));
    let Frame::Event { event_json, .. } = rx.next(&control).await.unwrap().frame else {
        panic!("startup inventory required");
    };
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(event_json).unwrap()["type"],
        "terminal.sessions.snapshot"
    );
    // Without node actions, a new shell or plugin call is refused and the
    // reattached terminal stays connected.
    let json = serde_json::to_vec(&serde_json::json!({"uid":uid,"cols":80,"rows":24})).unwrap();
    let mut tx = Transmit::default();
    for (call_id, action_id) in [(7, "terminal.open"), (8, "plugins.list")] {
        tx.send(
            &control,
            0,
            &Frame::Call {
                call_id,
                action_id,
                input_json: &json,
            },
        )
        .await
        .unwrap();
        let frame = loop {
            let next = rx.next(&control).await.unwrap();
            if !matches!(next.frame, Frame::Event { .. }) {
                break next.frame;
            }
        };
        assert!(
            matches!(frame, Frame::Result { call_id: id, ok: false, .. } if id == call_id),
            "{action_id} must be refused"
        );
    }
    tx.send(
        &control,
        0,
        &Frame::Ping {
            nonce: 9,
            sent_us: 0,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        rx.next(&control).await.unwrap().frame,
        Frame::Pong { nonce: 9, .. }
    ));
    // The reattach never bound plugin control beside the live runtime.
    assert!(!state.0.join("plugins.sock").exists());
    control.retire();
    daemon.abort();
    let _ = daemon.await;
    drop(held);
}

/// The process, file and unit recorders the retired-action test cuts into windows (plan §5.2).
#[path = "effect_recorders_tests.rs"]
mod effect_recorders;

/// The seven `privilege.*` control actions the server's root upgrade used to send (#1141).
/// Each body is one the removed handlers accepted, so a refusal cannot come from a malformed
/// request; the call IDs are distinct so each reply is matched to its own request.
const RETIRED_PRIVILEGE_CALLS: [(u32, &str, &str); 7] = [
    (101, "privilege.probe", "{}"),
    (
        102,
        "privilege.key",
        r#"{"attempt":"0123456789abcdef0123456789abcdef"}"#,
    ),
    (
        103,
        "privilege.elevate",
        r#"{"attempt":"0123456789abcdef0123456789abcdef","host":"fedcba9876543210fedcba9876543210","way":"sudo-nopasswd","digest":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
    ),
    (
        104,
        "privilege.pump",
        r#"{"attempt":"0123456789abcdef0123456789abcdef","send":"AAEC"}"#,
    ),
    (
        105,
        "privilege.end",
        r#"{"attempt":"0123456789abcdef0123456789abcdef"}"#,
    ),
    (
        106,
        "privilege.take_over",
        r#"{"attempt":"00000000-0000-4000-8000-000000000001","host":"fedcba9876543210fedcba9876543210","fromUid":1000}"#,
    ),
    (
        107,
        "privilege.abandon",
        r#"{"host":"00000000-0000-4000-8000-000000000002","transaction":"00000000-0000-4000-8000-000000000003"}"#,
    ),
];

/// A control action that never existed, sent beside the retired ones: a retired action must
/// get exactly the reply this one gets.
const NEVER_REGISTERED: &str = "never.registered.action";

/// Every wait in the refusal test is bounded by this; reaching it fails the test.
const REPLY_DEADLINE: Duration = Duration::from_secs(60);

/// One control-stream reply, copied out of the borrowed receive buffer.
#[derive(Debug, PartialEq, Eq)]
enum ControlReply {
    /// A `Result` frame: its stream, call ID, success flag and body.
    Result {
        stream: u32,
        call_id: u32,
        ok: bool,
        json: Vec<u8>,
    },
    /// A `Pong` frame with its nonce.
    Pong(u64),
}

/// The next reply on the control connection, skipping events (census snapshots and the
/// like). Any other frame, a closed connection or the deadline fails the test.
async fn next_reply(rx: &mut Receive, control: &remote_tls::TcpTls) -> ControlReply {
    loop {
        let next = tokio::time::timeout(REPLY_DEADLINE, rx.next(control))
            .await
            .expect("the infraternal agent answered before the deadline")
            .expect("the control connection stayed open");
        match next.frame {
            Frame::Event { .. } => {}
            Frame::Result { call_id, ok, json } => {
                return ControlReply::Result {
                    stream: next.stream_id,
                    call_id,
                    ok,
                    json: json.to_vec(),
                };
            }
            Frame::Pong { nonce, .. } => return ControlReply::Pong(nonce),
            other => panic!("unexpected control frame: {other:?}"),
        }
    }
}

/// Send one stream-0 call and return its reply; the next call goes only after this one.
async fn call(
    tx: &mut Transmit,
    rx: &mut Receive,
    control: &remote_tls::TcpTls,
    call_id: u32,
    action_id: &str,
    input_json: &[u8],
) -> ControlReply {
    tx.send(
        control,
        0,
        &Frame::Call {
            call_id,
            action_id,
            input_json,
        },
    )
    .await
    .unwrap();
    next_reply(rx, control).await
}

/// A Ping/Pong barrier: every frame sent before it has been dispatched once the Pong is back.
async fn barrier(tx: &mut Transmit, rx: &mut Receive, control: &remote_tls::TcpTls, nonce: u64) {
    tx.send(control, 0, &Frame::Ping { nonce, sent_us: 0 })
        .await
        .unwrap();
    assert_eq!(next_reply(rx, control).await, ControlReply::Pong(nonce));
}

/// Every entry under `root` with its kind, and the bytes of each regular file, in path order.
/// A new socket, folder or file, or a changed byte, makes two snapshots differ.
fn snapshot(root: &Path) -> Vec<(PathBuf, String, Vec<u8>)> {
    let mut entries = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(folder) = pending.pop() {
        for entry in std::fs::read_dir(&folder).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            let bytes = if kind.is_file() {
                std::fs::read(&path).unwrap()
            } else {
                Vec::new()
            };
            if kind.is_dir() {
                pending.push(path.clone());
            }
            entries.push((
                path.strip_prefix(root).unwrap().to_path_buf(),
                format!("{kind:?}"),
                bytes,
            ));
        }
    }
    entries.sort();
    entries
}

/// Which dispatcher the refusal test runs: the full one with a populated plugin registry, or
/// the registry-less reattach dispatcher (#230).
#[derive(Clone, Copy, Debug)]
enum Dispatch {
    /// `run_authenticated`: the full dispatcher with this agent's plugin registry.
    Plugins,
    /// `run_authenticated_terminal`: the reattach dispatcher, which has no registry.
    RegistryLess,
}

/// One authenticated connection to a dispatcher in one configuration, greeted, as both
/// retired-action tests use it.
struct Leg {
    /// Which dispatcher serves the connection.
    dispatch: Dispatch,
    /// Its state folder, removed when the leg drops.
    state: State,
    /// The execution account, this test's own.
    uid: u32,
    /// The dispatcher's task.
    daemon: tokio::task::JoinHandle<io::Result<()>>,
    /// The server's end of the connection.
    control: remote_tls::TcpTls,
    /// Frames written to the dispatcher.
    tx: Transmit,
    /// Frames read from the dispatcher.
    rx: Receive,
}

impl Leg {
    /// Start the dispatcher in `dispatch` on a fresh state folder and check its greeting.
    async fn start(dispatch: Dispatch) -> Self {
        let state = State::new();
        let uid = nix::unistd::Uid::effective().as_raw();
        let (host, control) = channels().await;
        let path = state.0.clone();
        let daemon = tokio::spawn(async move {
            match dispatch {
                Dispatch::Plugins => run_authenticated(&host, Some(path), uid).await,
                Dispatch::RegistryLess => run_authenticated_terminal(&host, Some(path), uid).await,
            }
        });
        let mut tx = Transmit::default();
        let mut rx = Receive::default();
        tx.send(&control, 0, &hello()).await.unwrap();
        let greeting = tokio::time::timeout(REPLY_DEADLINE, rx.next(&control))
            .await
            .expect("greeting before the deadline")
            .unwrap();
        assert!(
            matches!(greeting.frame, Frame::Hello { version: 1, .. }),
            "{dispatch:?}"
        );
        Self {
            dispatch,
            state,
            uid,
            daemon,
            control,
            tx,
            rx,
        }
    }

    /// A Ping/Pong barrier on this connection.
    async fn barrier(&mut self, nonce: u64) {
        barrier(&mut self.tx, &mut self.rx, &self.control, nonce).await;
    }

    /// The seven retired actions and the never-registered control, one at a time, each refused
    /// on its own call ID with this configuration's exact refusal body.
    async fn refuse_all(&mut self) {
        let dispatch = self.dispatch;
        let expected_refusal: &[u8] = match dispatch {
            // `PluginError::UnknownAction`'s control JSON.
            Dispatch::Plugins => br#"{"error":"plugin action rejected"}"#,
            // The registry-less refusal, pinned as it is today (#1147 rewords it later).
            Dispatch::RegistryLess => {
                br#"{"error":"This action is unavailable during host provisioning."}"#
            }
        };
        for (call_id, action_id, body) in
            RETIRED_PRIVILEGE_CALLS
                .into_iter()
                .chain([(108, NEVER_REGISTERED, "{}")])
        {
            // Within the plugin worker's bounds, so a size or queue refusal cannot stand in
            // for an unknown action (plugin_control.rs `Control::start`).
            assert!(
                action_id.len() <= 128 && body.len() <= infraternal_plugin_api::MAX_ACTION_BYTES
            );
            assert!(body.len() <= infraternal_plugin_api::channel::MAX_CONTROL_JSON);
            let reply = call(
                &mut self.tx,
                &mut self.rx,
                &self.control,
                call_id,
                action_id,
                body.as_bytes(),
            )
            .await;
            assert_eq!(
                reply,
                ControlReply::Result {
                    stream: 0,
                    call_id,
                    ok: false,
                    json: expected_refusal.to_vec(),
                },
                "{dispatch:?} {action_id}"
            );
        }
    }

    /// Positive controls on the same connection: with plugins, the registered read action
    /// `host.facts.read` answers `ok` with this agent's mode and account; registry-less,
    /// `windows.reply`, which its own arm answers before the refusal arm with `ok = false` and
    /// the body `{}`, then a nonce Ping/Pong.
    async fn protocol_controls(&mut self) {
        let (tx, rx, control) = (&mut self.tx, &mut self.rx, &self.control);
        match self.dispatch {
            Dispatch::Plugins => {
                let ControlReply::Result {
                    stream: 0,
                    call_id: 201,
                    ok: true,
                    json,
                } = call(
                    tx,
                    rx,
                    control,
                    201,
                    "host.facts.read",
                    br#"{"includeLive":false}"#,
                )
                .await
                else {
                    panic!("host.facts.read must answer ok on its own call ID");
                };
                let facts: serde_json::Value = serde_json::from_slice(&json).unwrap();
                assert_eq!(facts["mode"], "remote");
                assert_eq!(facts["executionUid"], self.uid);
            }
            Dispatch::RegistryLess => {
                assert_eq!(
                    call(tx, rx, control, 201, "windows.reply", b"{}").await,
                    ControlReply::Result {
                        stream: 0,
                        call_id: 201,
                        ok: false,
                        json: b"{}".to_vec(),
                    }
                );
                barrier(tx, rx, control, 3).await;
                // The reattach never bound plugin control.
                assert!(!self.state.0.join("plugins.sock").exists());
            }
        }
    }
}

/// The server's root upgrade is gone (#1141): its seven `privilege.*` actions reach the same
/// path as an action that never existed, in both dispatch configurations, and change nothing
/// in the state folder. Each reply is decoded and matched to its own call ID, and the
/// positive controls ([`Leg::protocol_controls`]) run on the same connection afterwards.
/// `the_seven_privilege_actions_are_refused_with_no_effect` adds the effect recorders as root.
#[cfg(feature = "plugin-host-facts")]
#[tokio::test]
async fn the_seven_privilege_actions_are_refused() {
    for dispatch in [Dispatch::Plugins, Dispatch::RegistryLess] {
        let mut leg = Leg::start(dispatch).await;
        // Window 1: the dispatcher is up and has dispatched everything before the barrier.
        leg.barrier(1).await;
        let before = snapshot(&leg.state.0);
        // Window 2: the retired actions, refused.
        leg.refuse_all().await;
        // Window 3: everything sent above has been dispatched; nothing changed on disk.
        leg.barrier(2).await;
        assert_eq!(snapshot(&leg.state.0), before, "{dispatch:?}");
        // Window 4: positive controls on the same connection.
        leg.protocol_controls().await;
        leg.control.retire();
        leg.daemon.abort();
        let _ = leg.daemon.await;
    }
}

/// The same refusals as root, with no effect recorded (plan §5.2): no process in this test's
/// tree, no watched file, no `infraternal*` unit event (`effect_recorders`).
///
/// Four windows per configuration: (1) recorders armed, the infraternal agent greeted, a
/// Ping/Pong barrier, and its start-up processes finished; (2) the refusals; (3) a barrier,
/// then markers: nothing recorded and the state folder byte-equal. Then the protocol controls
/// on the same connection, a clean shutdown (connection closed, dispatcher ended, every
/// process in the tree exited), and again no process or unit event. (4) Detection controls for
/// each recorder through the same filters.
#[cfg(feature = "plugin-host-facts")]
// The recorders block a worker while they wait; the dispatcher runs on the other one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run as root in the initial namespaces: proc connector, fanotify filesystem marks, both service managers"]
async fn the_seven_privilege_actions_are_refused_with_no_effect() {
    assert!(
        nix::unistd::Uid::effective().is_root(),
        "the effect recorders need root"
    );
    let mut effects = effect_recorders::Recorders::arm();
    for dispatch in [Dispatch::Plugins, Dispatch::RegistryLess] {
        let began = effects.mark();
        let mut leg = Leg::start(dispatch).await;
        // Window 1: its service manager probe and any other start-up process have exited.
        leg.barrier(1).await;
        effects.settle(&began, true);
        effects.watch_tree(&leg.state.0);
        let before = snapshot(&leg.state.0);
        let start = effects.mark();
        // Window 2.
        leg.refuse_all().await;
        // Window 3: nothing was recorded and nothing changed on disk.
        leg.barrier(2).await;
        let end = effects.mark();
        assert_eq!(
            effects.between(&start, &end),
            effect_recorders::Effects::default(),
            "{dispatch:?}"
        );
        assert_eq!(snapshot(&leg.state.0), before, "{dispatch:?}");
        leg.protocol_controls().await;
        // Clean shutdown: closing the connection ends the dispatcher, then every process it
        // started has exited. Its plugin listener removes its own socket here, so only processes
        // and units are compared.
        let Leg {
            state,
            daemon,
            control,
            ..
        } = leg;
        drop(control);
        let _ = tokio::time::timeout(REPLY_DEADLINE, daemon)
            .await
            .expect("the dispatcher ended once its connection closed")
            .unwrap();
        effects.settle(&began, false);
        let closed = effects.mark();
        assert_eq!(
            effect_recorders::Effects {
                files: Vec::new(),
                ..effects.between(&end, &closed)
            },
            effect_recorders::Effects::default(),
            "{dispatch:?}"
        );
        // Window 4: each recorder sees the effects it must catch.
        effects.controls(&state.0);
    }
}
