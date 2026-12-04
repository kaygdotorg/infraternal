//! Proves a forgotten node preparation is rebuilt from server-held geometry, without replaying input [D104,D208,D232,#146].
#![cfg(feature = "server")]
#![allow(clippy::unwrap_used, clippy::expect_used)]
use bytes::Bytes;
use infraternal_plugin_api::{
    Operation, Plugin, ReplySender,
    streams::{NodeHost, WireLane, WireStreamDef},
};
use infraternal_plugin_desktop::{
    protocol::{Size, Start, Target},
    server::DesktopServer,
};
use infraternal_protocol::{
    Frame, decode_frame, decode_muxed_frame,
    desktop::{CONSOLE_USER_CHANGED, Delivery, Message, WINDOW_CLOSED},
    encode_frame_into, encode_muxed_frame_into,
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio::sync::{Notify, mpsc};

/// Emulates one bound source stream with its own opening echo and media queue.
struct Lane {
    media: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    controls: mpsc::Sender<Bytes>,
    /// Ready fixture sources echo the opening before returning video.
    acceptance: Mutex<Option<Bytes>>,
}
impl WireLane for Lane {
    fn stream_id(&self) -> u32 {
        2
    }
    fn receive(&self) -> Operation<'_, Result<Bytes, ()>> {
        Box::pin(async {
            let acceptance = self.acceptance.lock().unwrap().take();
            if let Some(acceptance) = acceptance {
                return Ok(acceptance);
            }
            self.media.lock().await.recv().await.ok_or(())
        })
    }
    fn send<'a>(&'a self, frame: &'a [u8]) -> Operation<'a, Result<(), ()>> {
        Box::pin(async {
            self.controls
                .send(Bytes::copy_from_slice(frame))
                .await
                .map_err(|_| ())
        })
    }
    fn retire(&self) {}
}
/// What the simulated source answers when the server re-prepares after the first lane ended.
enum Reprepare {
    /// The window is still open, so the re-preparation proceeds.
    Open,
    /// The window is gone; the reply carries this `reason` word, or none when `None`.
    Gone(Option<&'static str>),
    /// Route preparation to an original source and a fresh source after lane loss.
    #[cfg(feature = "source")]
    Restart {
        original: infraternal_plugin_desktop::source::SourceBridge,
        fresh: infraternal_plugin_desktop::source::SourceBridge,
    },
}

/// Simulates the host source before and after its first capture lane ends.
struct Node {
    lane: Arc<Lane>,
    opens: AtomicUsize,
    second_lane: Option<Arc<Lane>>,
    /// What a re-preparation after the first lane answers about the captured Mac window.
    closed_during_disconnect: Reprepare,
    floors: Mutex<Vec<u64>>,
    preparations: Mutex<Vec<Start>>,
    prepared: Notify,
}
impl NodeHost for Node {
    fn id(&self) -> &'static str {
        "restarting-node"
    }
    fn owner_id(&self) -> &'static str {
        "owner"
    }
    fn permits(&self) -> bool {
        true
    }
    fn authorized<'a>(
        &'a self,
        operation: Operation<'a, Result<(), ()>>,
    ) -> Operation<'a, Result<(), ()>> {
        operation
    }
    fn call<'a>(&'a self, action: &'a str, input: &'a [u8]) -> Operation<'a, Result<Vec<u8>, ()>> {
        Box::pin(async move {
            #[cfg(feature = "source")]
            if let Reprepare::Restart { original, fresh } = &self.closed_during_disconnect {
                use infraternal_plugin_api::AgentPlugin as _;
                let mut source = if self.opens.load(Ordering::Relaxed) == 0 {
                    original.clone()
                } else {
                    fresh.clone()
                };
                return source
                    .call_async(action, input)
                    .ok_or(())?
                    .await
                    .map(|reply| reply.json)
                    .map_err(|_| ());
            }
            let input: serde_json::Value = serde_json::from_slice(input).unwrap();
            if action == "desktop.source.start" {
                self.preparations
                    .lock()
                    .unwrap()
                    .push(serde_json::from_value(input["start"].clone()).unwrap());
                self.floors.lock().unwrap().push(
                    input
                        .get("sequence_floor")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0),
                );
                self.prepared.notify_one();
                if let (Reprepare::Gone(word), true) = (
                    &self.closed_during_disconnect,
                    self.opens.load(Ordering::Relaxed) > 0,
                ) {
                    let mut reply =
                        serde_json::json!({"session_id":input["session_id"],"state":"gone"});
                    if let Some(word) = word {
                        reply["reason"] = (*word).into();
                    }
                    return Ok(serde_json::to_vec(&reply).unwrap());
                }
            }
            Ok(serde_json::to_vec(&serde_json::json!({"session_id":input["session_id"]})).unwrap())
        })
    }
    fn open<'a>(
        &'a self,
        _: &'static WireStreamDef,
        opening: &'a [u8],
    ) -> Operation<'a, Result<Arc<dyn WireLane>, ()>> {
        Box::pin(async move {
            let lane = match self.opens.fetch_add(1, Ordering::Relaxed) {
                0 => Some(&self.lane),
                1 => self.second_lane.as_ref(),
                _ => None,
            };
            let Some(lane) = lane else {
                return std::future::pending().await;
            };
            let Frame::Desktop(Message::NativeAttach { attachment_id, .. }) =
                decode_frame(opening).map_err(|_| ())?.frame
            else {
                return Err(());
            };
            let mut packet = Vec::new();
            encode_frame_into(
                &Frame::Desktop(Message::AttachAccepted { attachment_id }),
                &mut packet,
            )
            .map_err(|_| ())?;
            *lane.acceptance.lock().unwrap() = Some(packet.into());
            Ok(lane.clone() as Arc<dyn WireLane>)
        })
    }
}
struct Login;
impl infraternal_plugin_api::streams::Authority for Login {
    fn permits(&self) -> bool {
        true
    }
    fn cancelled(&self) -> Operation<'_, ()> {
        Box::pin(std::future::pending())
    }
}
struct Host;
impl infraternal_plugin_api::SocketHost for Host {
    fn user_id(&self) -> &'static str {
        "owner"
    }
    fn token_hash(&self) -> &'static str {
        "fixture"
    }
    fn authority(&self) -> Arc<dyn infraternal_plugin_api::streams::Authority> {
        Arc::new(Login)
    }
    fn authorized<'a>(
        &'a self,
        operation: Operation<'a, Result<(), ()>>,
    ) -> Operation<'a, Result<(), ()>> {
        operation
    }
    fn fresh(&self, _: i64) -> Operation<'_, bool> {
        Box::pin(async { true })
    }
    fn live(&self) -> Operation<'_, bool> {
        Box::pin(async { true })
    }
    fn may_configure(&self) -> Operation<'_, bool> {
        Box::pin(async { true })
    }
}

/// Checks that a new source receives the last size forwarded to its predecessor.
/// The node fixture records each preparation without retaining the old lane's settings.
#[tokio::test]
async fn source_restart_reprepares_the_last_forwarded_size_instead_of_the_initial_size() {
    let (media, rx) = mpsc::channel(4);
    let (controls, mut received) = mpsc::channel(8);
    let node = Arc::new(Node {
        lane: Arc::new(Lane {
            media: tokio::sync::Mutex::new(rx),
            acceptance: Mutex::new(None),
            controls,
        }),
        opens: AtomicUsize::new(0),
        second_lane: None,
        closed_during_disconnect: Reprepare::Open,
        floors: Mutex::new(Vec::new()),
        preparations: Mutex::new(Vec::new()),
        prepared: Notify::new(),
    });
    let server = DesktopServer::new(10);
    server.configure(true);
    let id = server
        .start(
            node.clone(),
            Start {
                passive_geometry: false,
                target: Target::Window {
                    window_id: 9,
                    owner_pid: 42,
                },
                size: Size {
                    width: 960,
                    height: 600,
                    canvas_width: 480.0,
                    canvas_height: 300.0,
                    backing_scale: 2.0,
                },
            },
            Delivery::Reliable,
        )
        .await
        .unwrap();
    // Two startup controls establish the live native leg before the viewer.
    received.recv().await.unwrap();
    received.recv().await.unwrap();
    // Public attachment supplies a real socket authority rather than creating
    // capture or reaching into the producer's command queue.
    let viewer = server.attach(&id, &Host).unwrap();
    viewer.take_control().unwrap();
    viewer.resize(1920, 1080, 2000).unwrap();
    loop {
        let control = received.recv().await.unwrap();
        if matches!(
            decode_frame(&control).unwrap().frame,
            Frame::Desktop(Message::Size {
                width: 1920,
                height: 1080,
                ..
            })
        ) {
            break;
        }
    }
    drop(media);
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while node.preparations.lock().unwrap().len() < 2 {
            node.prepared.notified().await;
        }
    })
    .await
    .unwrap();
    let restored = node.preparations.lock().unwrap()[1].clone();
    server.stop(id, "owner").await.unwrap();
    server.configure(false);
    server.stopped().await;
    assert!(
        restored.passive_geometry,
        "rebuild must wait for fresh viewer resize"
    );
    let restored = restored.size;
    assert_eq!(
        (restored.width, restored.height),
        (1920, 1080),
        "node restart reverted the admitted viewer resize"
    );
    assert_eq!(
        (
            restored.canvas_width,
            restored.canvas_height,
            restored.backing_scale
        ),
        (960.0, 540.0, 2.0)
    );
}

fn video(sequence: u64) -> Bytes {
    let mut wire = Vec::new();
    infraternal_protocol::encode_frame_into(
        &Frame::Desktop(Message::Video {
            sequence,
            capture_ns: 1,
            keyframe: true,
            bytes: &[7; 100],
        }),
        &mut wire,
    )
    .unwrap();
    Bytes::from(wire)
}
/// Checks that the restarted source resumes media above the last delivered sequence.
#[tokio::test]
async fn source_restart_receives_the_server_video_floor_and_continues_live_media() {
    let (first, rx) = mpsc::channel(4);
    let (second, second_rx) = mpsc::channel(4);
    let (controls, mut received) = mpsc::channel(8);
    let node = Arc::new(Node {
        lane: Arc::new(Lane {
            media: tokio::sync::Mutex::new(rx),
            acceptance: Mutex::new(None),
            controls: controls.clone(),
        }),
        second_lane: Some(Arc::new(Lane {
            media: tokio::sync::Mutex::new(second_rx),
            acceptance: Mutex::new(None),
            controls,
        })),
        closed_during_disconnect: Reprepare::Open,
        floors: Mutex::new(Vec::new()),
        opens: AtomicUsize::new(0),
        preparations: Mutex::new(Vec::new()),
        prepared: Notify::new(),
    });
    let server = DesktopServer::new(10);
    server.configure(true);
    let id = server
        .start(
            node.clone(),
            Start {
                passive_geometry: false,
                target: Target::Window {
                    window_id: 9,
                    owner_pid: 42,
                },
                size: Size {
                    width: 960,
                    height: 600,
                    canvas_width: 480.0,
                    canvas_height: 300.0,
                    backing_scale: 2.0,
                },
            },
            Delivery::Reliable,
        )
        .await
        .unwrap();
    received.recv().await.unwrap();
    received.recv().await.unwrap();
    let mut viewer = server.attach(&id, &Host).unwrap();
    first.send(video(41)).await.unwrap();
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(2), viewer.next())
            .await
            .unwrap()
            .unwrap()
            .sequence,
        41
    );
    drop(first);
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while node.preparations.lock().unwrap().len() < 2 {
            node.prepared.notified().await;
        }
    })
    .await
    .unwrap();
    let floor = node.floors.lock().unwrap()[1];
    second.send(video(floor + 1)).await.unwrap();
    let resumed = tokio::time::timeout(std::time::Duration::from_secs(1), viewer.next()).await;
    server.stop(id, "owner").await.unwrap();
    server.configure(false);
    server.stopped().await;
    assert_eq!(
        floor, 41,
        "node process replacement lost the server-held sequence high water"
    );
    assert_eq!(resumed.unwrap().unwrap().sequence, 42);
}

/// A confirmed native close ends the existing viewer and prevents reuse of its cached picture.
#[tokio::test]
async fn a_window_closed_while_disconnected_retires_instead_of_reopening() {
    ended_while_disconnected(Reprepare::Gone(None), WINDOW_CLOSED).await;
}

/// The source's `console_user_changed` word reaches the viewer as its own Close code, on the live
/// attachment and again on a later attach (#146).
#[tokio::test]
async fn a_console_user_change_reaches_the_viewer_as_its_own_close_code() {
    ended_while_disconnected(
        Reprepare::Gone(Some("console_user_changed")),
        CONSOLE_USER_CHANGED,
    )
    .await;
}

/// A reason word this server does not know is the safe default (window closed), never a new message.
#[tokio::test]
async fn an_unknown_end_reason_word_ends_as_a_closed_window() {
    ended_while_disconnected(Reprepare::Gone(Some("something_new")), WINDOW_CLOSED).await;
}

/// A new node process cannot resume an earlier source record. The real source
/// replies to the relay retry, and the existing viewer receives its Close code.
#[cfg(feature = "source")]
#[tokio::test]
async fn a_fresh_source_after_restart_closes_the_viewer_with_a_session_loss_reason() {
    use infraternal_plugin_api::ComponentPlugin as _;
    use infraternal_plugin_desktop::source::SourceBridge;
    let bridge = || SourceBridge::new("unused-runtime".into(), "unused-helper".into(), 2);
    let original = bridge();
    let fresh = bridge();
    original.set_enabled(true).await.unwrap();
    ended_while_disconnected(
        Reprepare::Restart { original, fresh },
        infraternal_protocol::desktop::SCREEN_SESSION_LOST,
    )
    .await;
}

/// Checks the terminal Close code on the live and on a later viewer attachment.
async fn ended_while_disconnected(disposition: Reprepare, expected: u16) {
    let (media, rx) = mpsc::channel(4);
    let (controls, mut received) = mpsc::channel(8);
    let node = Arc::new(Node {
        lane: Arc::new(Lane {
            media: tokio::sync::Mutex::new(rx),
            acceptance: Mutex::new(None),
            controls,
        }),
        second_lane: None,
        closed_during_disconnect: disposition,
        opens: AtomicUsize::new(0),
        floors: Mutex::new(Vec::new()),
        preparations: Mutex::new(Vec::new()),
        prepared: Notify::new(),
    });
    let server = DesktopServer::new(10);
    server.configure(true);
    let id = server
        .start(
            node.clone(),
            Start {
                passive_geometry: false,
                target: Target::Window {
                    window_id: 9,
                    owner_pid: 42,
                },
                size: Size {
                    width: 960,
                    height: 600,
                    canvas_width: 480.0,
                    canvas_height: 300.0,
                    backing_scale: 2.0,
                },
            },
            Delivery::Reliable,
        )
        .await
        .unwrap();
    received.recv().await.unwrap();
    received.recv().await.unwrap();
    let (requests, inbox) = mpsc::channel(8);
    let (outbox, mut replies) = mpsc::channel(8);
    let socket = tokio::spawn(server.clone().run(
        Arc::new(Host),
        inbox,
        ReplySender::new(outbox, "desktop", 1),
        Arc::new(std::array::from_fn(|_| {
            std::sync::atomic::AtomicU64::new(0)
        })),
    ));
    let attach = |stream| {
        let mut wire = Vec::new();
        encode_muxed_frame_into(
            stream,
            &Frame::Desktop(Message::Attach {
                session_id: &id,
                delivery: Delivery::Reliable,
            }),
            &mut wire,
        )
        .unwrap();
        requests.send(Bytes::from(wire))
    };
    attach(1).await.unwrap();
    media.send(video(41)).await.unwrap();
    let first = tokio::time::timeout(std::time::Duration::from_secs(2), replies.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        decode_muxed_frame(&first.wire).unwrap().frame,
        Frame::Desktop(Message::Video { sequence: 41, .. })
    ));

    drop(first);
    drop(media);
    let ended = tokio::time::timeout(std::time::Duration::from_secs(2), replies.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        decode_muxed_frame(&ended.wire).unwrap().frame,
        Frame::Close { code, .. } if code == expected
    ));
    attach(3).await.unwrap();
    let reattached = tokio::time::timeout(std::time::Duration::from_secs(2), replies.recv())
        .await
        .unwrap()
        .unwrap();
    let reattached = decode_muxed_frame(&reattached.wire).unwrap();
    assert_eq!(reattached.stream_id, 3);
    assert!(matches!(
        reattached.frame,
        Frame::Close { code, .. } if code == expected
    ));
    drop(requests);
    socket.await.unwrap();
    let opens = node.opens.load(Ordering::Relaxed);
    server.configure(false);
    server.stopped().await;

    assert_eq!(
        opens, 1,
        "the server reopened a capture lane for an ended session"
    );
}
