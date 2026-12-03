//! Exercises the production relay loop and its admission boundary with bounded transport fixtures [D104,D208,D232].
#![cfg(feature = "server")]
#![allow(clippy::unwrap_used, clippy::expect_used)]
use bytes::Bytes;
use infraternal_plugin_api::{
    Operation,
    streams::{DatagramLane, NodeHost, WireLane, WireStreamDef},
};
use infraternal_plugin_desktop::{
    relay,
    session::{AccessRules, Session},
};
use infraternal_protocol::{
    Frame, decode_frame,
    desktop::{Delivery, Input, Message},
    encode_frame_into,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio::sync::{Mutex, mpsc};

/// The expected ID comes from the opening and is independent of incoming media.
const ATTACHMENT: [u8; 16] = [8; 16];

/// Encodes a complete fixture message for the authenticated lane.
fn packet(message: Message<'_>) -> Bytes {
    let mut wire = Vec::new();
    encode_frame_into(&Frame::Desktop(message), &mut wire).unwrap();
    Bytes::from(wire)
}

struct Owner;
impl AccessRules for Owner {
    fn may_view(&self, user: &str, _host: &str, owner: &str) -> bool {
        user == owner
    }
    fn may_control(&self, user: &str, _host: &str, owner: &str) -> bool {
        user == owner
    }
}
struct Host;
impl NodeHost for Host {
    fn id(&self) -> &'static str {
        "fixture-mac"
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
    fn call<'a>(
        &'a self,
        _action: &'a str,
        _input: &'a [u8],
    ) -> Operation<'a, Result<Vec<u8>, ()>> {
        Box::pin(async { Err(()) })
    }
    fn open<'a>(
        &'a self,
        _definition: &'static WireStreamDef,
        _opening: &'a [u8],
    ) -> Operation<'a, Result<Arc<dyn WireLane>, ()>> {
        Box::pin(async { Err(()) })
    }
}
/// Connects the relay to the fixture's media and control channels.
struct Lane {
    media: Mutex<mpsc::Receiver<Bytes>>,
    control: mpsc::Sender<Bytes>,
    retired: AtomicBool,
    /// Supplies independent unreliable delivery when a test selects it.
    datagrams: Option<Arc<Datagrams>>,
}
impl WireLane for Lane {
    fn stream_id(&self) -> u32 {
        2
    }
    fn receive(&self) -> Operation<'_, Result<Bytes, ()>> {
        Box::pin(async { self.media.lock().await.recv().await.ok_or(()) })
    }
    fn send<'a>(&'a self, frame: &'a [u8]) -> Operation<'a, Result<(), ()>> {
        Box::pin(async move {
            if let Some(datagrams) = &self.datagrams {
                let _ = datagrams.reads_when_first_control.compare_exchange(
                    usize::MAX,
                    datagrams.reads.load(Ordering::Relaxed),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
            }
            self.control
                .send(Bytes::copy_from_slice(frame))
                .await
                .map_err(|_| ())
        })
    }
    fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }
    fn datagrams(&self) -> Option<Arc<dyn DatagramLane>> {
        self.datagrams
            .as_ref()
            .map(|lane| lane.clone() as Arc<dyn DatagramLane>)
    }
}

/// Unreliable packets can already be queued when the reliable echo is read.
struct Datagrams {
    packets: Mutex<mpsc::Receiver<Bytes>>,
    reads: AtomicUsize,
    reads_when_first_control: AtomicUsize,
}

impl DatagramLane for Datagrams {
    fn receive(&self) -> Operation<'_, Result<Bytes, ()>> {
        Box::pin(async {
            let packet = self.packets.lock().await.recv().await.ok_or(())?;
            self.reads.fetch_add(1, Ordering::Relaxed);
            Ok(packet)
        })
    }
    fn send<'a>(&'a self, _: &'a [u8]) -> Operation<'a, Result<(), ()>> {
        Box::pin(async { Err(()) })
    }
    fn max_payload(&self) -> Option<usize> {
        Some(1200)
    }
}
/// A viewer can leave while the relay stays live. Stop still releases held input.
#[tokio::test]
async fn relay_retains_video_after_viewer_drop_and_releases_input_on_stop() {
    let (session, mut commands) = Session::new(
        [146; 16],
        "fixture-mac".into(),
        "owner".into(),
        Arc::new(Owner),
    );
    let (media, packets) = mpsc::channel(1);
    let (control, mut replies) = mpsc::channel(8);
    let lane = Arc::new(Lane {
        media: Mutex::new(packets),
        control,
        retired: AtomicBool::new(false),
        datagrams: None,
    });
    let mut viewer = session.attach("owner".into()).unwrap();
    viewer.take_control().unwrap();
    let retained = session.clone();
    let lease = lane.clone();
    let task = tokio::spawn(async move {
        relay::run(
            retained,
            Arc::new(Host),
            lease,
            Delivery::Reliable,
            ATTACHMENT,
            &mut commands,
        )
        .await
    });
    media
        .send(packet(Message::AttachAccepted {
            attachment_id: &ATTACHMENT,
        }))
        .await
        .unwrap();
    let first = replies.recv().await.unwrap();
    assert_eq!(
        decode_frame(&first).unwrap().frame,
        Frame::Desktop(Message::Input(Input::Control { active: false }))
    );
    let repair = replies.recv().await.unwrap();
    assert_eq!(
        decode_frame(&repair).unwrap().frame,
        Frame::Desktop(Message::Repair { last_sequence: 0 })
    );
    let visible = replies.recv().await.unwrap();
    assert_eq!(
        decode_frame(&visible).unwrap().frame,
        Frame::Desktop(Message::Input(Input::Control { active: true })),
        "a reconnect restores an idle controller's visible state without replaying input"
    );
    let mut wire = Vec::new();
    encode_frame_into(
        &Frame::Desktop(Message::Video {
            sequence: 1,
            capture_ns: 2,
            keyframe: true,
            bytes: b"fixture",
        }),
        &mut wire,
    )
    .unwrap();
    media.send(Bytes::from(wire)).await.unwrap();
    let received = tokio::time::timeout(std::time::Duration::from_secs(2), viewer.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.bytes.as_ref(), b"fixture");
    drop(viewer);
    assert_eq!(
        session.retained_bytes(),
        7,
        "viewer drop ended server-held capture"
    );
    session.close();
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap(),
        Ok(())
    );
    let release = replies.recv().await.unwrap();
    assert_eq!(
        decode_frame(&release).unwrap().frame,
        Frame::Desktop(Message::Input(Input::Control { active: false }))
    );
    assert!(lane.retired.load(Ordering::Relaxed));
    assert_eq!(session.retained_bytes(), 0);
}

/// A delayed acceptance from an older attachment cannot admit media or input.
#[tokio::test]
async fn relay_refuses_an_acceptance_for_a_different_attachment() {
    let (session, mut commands) = Session::new(
        [146; 16],
        "fixture-mac".into(),
        "owner".into(),
        Arc::new(Owner),
    );
    let (media, packets) = mpsc::channel(1);
    let (control, mut replies) = mpsc::channel(8);
    let lane = Arc::new(Lane {
        media: Mutex::new(packets),
        control,
        retired: AtomicBool::new(false),
        datagrams: None,
    });
    media
        .send(packet(Message::AttachAccepted {
            attachment_id: &[7; 16],
        }))
        .await
        .unwrap();
    let result = relay::run(
        session,
        Arc::new(Host),
        lane.clone(),
        Delivery::Reliable,
        ATTACHMENT,
        &mut commands,
    )
    .await;
    assert!(result.is_err());
    assert!(replies.try_recv().is_err());
    assert!(lane.retired.load(Ordering::Relaxed));
}

/// The relay discards an IDR already queued before acceptance and asks for a fresh one.
#[tokio::test(start_paused = true)]
async fn datagram_ahead_of_acceptance_does_not_open_media() {
    let id = [146; 16];
    let (session, mut commands) =
        Session::new(id, "fixture-mac".into(), "owner".into(), Arc::new(Owner));
    let mut viewer = session.attach("owner".into()).unwrap();
    let (media, packets) = mpsc::channel(1);
    let (datagrams, early) = mpsc::channel(16);
    let (control, mut replies) = mpsc::channel(8);
    let unreliable = Arc::new(Datagrams {
        packets: Mutex::new(early),
        reads: AtomicUsize::new(0),
        reads_when_first_control: AtomicUsize::new(usize::MAX),
    });
    let lane = Arc::new(Lane {
        media: Mutex::new(packets),
        control,
        retired: AtomicBool::new(false),
        datagrams: Some(unreliable.clone()),
    });
    let fragment = |sequence, attachment_id| {
        packet(Message::Fragment {
            session_id: &id,
            attachment_id: Some(attachment_id),
            sequence,
            capture_ns: 1,
            keyframe: true,
            total: 5,
            offset: 0,
            bytes: b"\x00\x00\x00\x01\x65",
        })
    };
    datagrams.send(fragment(1, &ATTACHMENT)).await.unwrap();
    for _ in 0..10 {
        datagrams.send(fragment(1, &[7; 16])).await.unwrap();
    }
    media
        .send(packet(Message::AttachAccepted {
            attachment_id: &ATTACHMENT,
        }))
        .await
        .unwrap();
    let running = session.clone();
    let task = tokio::spawn(async move {
        relay::run(
            running,
            Arc::new(Host),
            lane,
            Delivery::Datagram,
            ATTACHMENT,
            &mut commands,
        )
        .await
    });
    replies.recv().await.unwrap(); // Release input.
    assert!(unreliable.reads_when_first_control.load(Ordering::Relaxed) < 11);
    let repair = replies.recv().await.unwrap();
    assert_eq!(
        decode_frame(&repair).unwrap().frame,
        Frame::Desktop(Message::Repair { last_sequence: 0 })
    );
    let wait = std::time::Duration::from_millis(20);
    assert!(tokio::time::timeout(wait, viewer.next()).await.is_err());
    datagrams.send(fragment(2, &ATTACHMENT)).await.unwrap();
    assert_eq!(
        tokio::time::timeout(wait, viewer.next())
            .await
            .unwrap()
            .unwrap()
            .sequence,
        2
    );
    drop(media);
    let ended = tokio::time::timeout(wait, task).await.unwrap().unwrap();
    assert!(
        ended.is_err(),
        "reliable EOF must retire the still-open datagram relay"
    );
}
