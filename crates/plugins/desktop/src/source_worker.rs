//! Multiplexes one source helper's control replies and bounded media while keeping native input independent of video writes [D200,D203,D232].
//!
//! [`run`] owns one capture across attached relay lanes. It starts a private helper,
//! sends it the session's `Start` request, and then runs two cooperating loops:
//!
//! - The pump reads from the lane and the helper. Commands from the server
//!   (input, size, control, repair) are translated and forwarded to the helper
//!   in order; the helper's replies are matched to them in order; and video from
//!   the helper is handed to the sender. Every reply is owed within 3 seconds,
//!   but while nothing is owed and no video flows there is no timer at all.
//! - The sender (`send_video`) writes video to the lane in its own task, so a
//!   slow or blocked video write can never delay input. Between them sits an
//!   age-bounded queue ([`crate::backlog`]): a sender that falls behind for a
//!   moment catches up with the waiting delta frames. Only a sender more than
//!   about 100 ms behind loses them, and then a keyframe is requested, because
//!   a delta frame after a gap cannot be decoded.
//!
//! When the capture ends, the helper is stopped and its cleanup
//! result is reported separately from the session's own result.
use crate::{
    backlog::{Admission, Backlog},
    cross_user::ConsoleWatch,
    media::{ASSEMBLY_TIMEOUT, Video},
    protocol::{self, Input, Kind, Size},
    source::{Control, Metadata, Outcome},
    source_ipc::{Config, Helper},
};
use infraternal_plugin_api::{PluginError, streams::WireLane};
use infraternal_protocol::{
    Frame, decode_frame,
    desktop::{Delivery, EndReason, Input as WireInput, Message},
    encode_frame_into,
};
use serde_json::Value;
use std::{
    collections::VecDeque,
    future::{Future, poll_fn},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::Poll,
};
use tokio::sync::{Notify, OwnedSemaphorePermit, mpsc, oneshot, watch};
use tokio::time::Instant;
use uuid::Uuid;

/// One admitted relay lane. The slot stays held until its input is released.
pub(super) struct Attachment {
    lane: Arc<dyn WireLane>,
    delivery: Delivery,
    /// An opaque ID from the authenticated Attach. Every fragment echoes it.
    id: [u8; 16],
    done: oneshot::Sender<Result<(), ()>>,
    slot: OwnedSemaphorePermit,
}
impl Attachment {
    /// Builds a lane lease whose caller waits on `done`.
    pub(super) fn new(
        lane: Arc<dyn WireLane>,
        delivery: Delivery,
        id: [u8; 16],
        done: oneshot::Sender<Result<(), ()>>,
        slot: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            lane,
            delivery,
            id,
            done,
            slot,
        }
    }
    /// Echoes readiness on the reliable lane. The relay uses this to bind
    /// incoming datagrams before any fragment can enter reassembly.
    async fn accept(lane: &dyn WireLane, id: &[u8; 16]) -> Result<(), PluginError> {
        let mut packet = Vec::new();
        encode_frame_into(
            &Frame::Desktop(Message::AttachAccepted { attachment_id: id }),
            &mut packet,
        )
        .map_err(|_| PluginError::Rejected)?;
        tokio::time::timeout(ASSEMBLY_TIMEOUT, lane.send(&packet))
            .await
            .map_err(|_| PluginError::Rejected)?
            .map_err(|()| PluginError::Rejected)
    }
    /// Makes the slot available before waking the caller.
    fn finish(self, result: Result<(), ()>) {
        self.lane.retire();
        drop(self.slot);
        let _ = self.done.send(result);
    }
}

/// Everything the node needs to run one native capture.
pub(super) struct Capture {
    /// The session id, used to tag datagram fragments.
    pub id: Uuid,
    /// The session's shared size and sequence counter.
    pub metadata: Arc<Metadata>,
    /// At most one admitted replacement lane.
    pub incoming: mpsc::Receiver<Attachment>,
    /// Becomes true when the capture should stop.
    pub cancelled: watch::Receiver<bool>,
    /// Requests from elsewhere in the plugin (such as a clock query).
    pub requests: mpsc::Receiver<Control>,
    /// Lets the video sender queue keyframe and congestion requests.
    pub repair: mpsc::Sender<Control>,
}

/// Keeps a disconnected capture alive through a brief relay interruption.
const REATTACH_GRACE: std::time::Duration = std::time::Duration::from_secs(15);
// A solicited reply owns one fixed send+reply deadline; video never renews it.
const CONTROL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
/// A command sent to the helper whose reply has not arrived yet.
struct Pending {
    /// When the reply is overdue.
    deadline: tokio::time::Instant,
    /// The reply kind that answers it. Replies must come back in order.
    expected: Kind,
    /// The requested producer state if this receipt acknowledges a transition.
    viewer: Option<bool>,
    /// Where to pass the reply body on, for requests that want it.
    reply: Option<tokio::sync::oneshot::Sender<Result<Value, PluginError>>>,
}
/// The frames waiting between the pump and the video sender.
///
/// One in-flight write plus an age-bounded [`Backlog`] bound storage: a
/// stalled lane can hold at most about 100 ms of video, never an unbounded
/// queue ahead of new damage.
struct Waiting {
    /// Frames the sender has not taken yet, oldest first.
    backlog: Mutex<Backlog<Video>>,
    /// Wakes the sender when a frame is queued or the pump goes away. It keeps
    /// one permit, so a wake-up just before the sender waits is not lost.
    ready: Notify,
    /// The pump has finished; the sender ends once the backlog is empty.
    closed: AtomicBool,
    /// The first IDR and grace expiry share one arbiter for this lane.
    delivery: DeliveryBoundary,
}

impl Waiting {
    /// Checks console continuity at picture completion. The first IDR also
    /// competes with the existing grace deadline in the same transport poll.
    async fn finish_picture(
        &self,
        console: &ConsoleWatch,
        first: bool,
        write: impl Future<Output = Result<(), ()>>,
    ) -> Result<(), ()> {
        console
            .while_current(async {
                if first {
                    self.delivery.finish_write(write).await
                } else {
                    write.await
                }
            })
            .await
            .ok_or(())?
    }
}

/// The terminal decision for the first IDR on this attachment.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FirstPicture {
    /// Neither the source nor the timer has ended this race.
    Pending,
    /// The source finished the complete write at this instant.
    Written(Instant),
    /// The original grace expired before the source finished.
    Expired,
}

/// Serializes the final source-write poll and the grace timer. Each lane has
/// its own boundary, so a delayed sender cannot credit a replacement.
struct DeliveryBoundary {
    deadline: Option<Instant>,
    first: Mutex<FirstPicture>,
}

impl DeliveryBoundary {
    /// Arms the existing grace for a replacement lane.
    fn new(deadline: Option<Instant>) -> Self {
        Self {
            deadline,
            first: Mutex::new(FirstPicture::Pending),
        }
    }

    /// Closes the pending key at the deadline. The write must finish strictly earlier.
    fn expire_if_due(&self, first: &mut FirstPicture, now: Instant) {
        if *first == FirstPicture::Pending && self.deadline.is_some_and(|deadline| now >= deadline)
        {
            *first = FirstPicture::Expired;
        }
    }

    /// Reads the sender's decision even when its wakeup has not been received.
    fn delivered(&self) -> bool {
        self.first.lock().is_ok_and(|first| match *first {
            FirstPicture::Written(stamp) => self.deadline.is_none_or(|limit| stamp < limit),
            _ => false,
        })
    }

    /// Resolves expiry with the same lock used by the final write poll.
    fn expired(&self) -> bool {
        self.first.lock().map_or(true, |mut first| {
            self.expire_if_due(&mut first, Instant::now());
            *first == FirstPicture::Expired
        })
    }

    /// Polls the final write of the first IDR. A pending poll keeps no lock.
    async fn finish_write(&self, write: impl Future<Output = Result<(), ()>>) -> Result<(), ()> {
        let mut write = std::pin::pin!(write);
        poll_fn(|cx| {
            let Ok(mut first) = self.first.lock() else {
                return Poll::Ready(Err(()));
            };
            self.expire_if_due(&mut first, Instant::now());
            if *first == FirstPicture::Expired {
                return Poll::Ready(Err(()));
            }
            let result = write.as_mut().poll(cx);
            if result == Poll::Ready(Ok(())) {
                let finished = Instant::now();
                self.expire_if_due(&mut first, finished);
                if *first == FirstPicture::Expired {
                    return Poll::Ready(Err(()));
                }
                *first = FirstPicture::Written(finished);
            }
            result
        })
        .await
    }
}
/// The producing end of [`Waiting`]. Dropping it lets the sender finish.
struct PendingVideo {
    waiting: Arc<Waiting>,
}
/// Creates the frame queue: the publisher and the sender's end.
fn pending_video(grace: Option<Instant>) -> (PendingVideo, Arc<Waiting>) {
    let waiting = Arc::new(Waiting {
        backlog: Mutex::new(Backlog::default()),
        ready: Notify::new(),
        closed: AtomicBool::new(false),
        delivery: DeliveryBoundary::new(grace),
    });
    (
        PendingVideo {
            waiting: Arc::clone(&waiting),
        },
        waiting,
    )
}
impl PendingVideo {
    /// Queues `video` for the sender. Never waits for a transport write: a
    /// blocked lane only makes the backlog overflow, and control stays
    /// independent. On anything but [`Admission::Queued`] the caller asks for
    /// a keyframe; the frames that waited were dropped.
    fn publish(&self, video: Video) -> Admission {
        let admission = self
            .waiting
            .backlog
            .lock()
            .map_or(Admission::Overflowed, |mut backlog| {
                backlog.push(video, tokio::time::Instant::now().into_std())
            });
        if admission == Admission::Queued {
            self.waiting.ready.notify_one();
        }
        admission
    }
}
impl Drop for PendingVideo {
    fn drop(&mut self) {
        self.waiting.closed.store(true, Ordering::Release);
        self.waiting.ready.notify_one();
    }
}
/// Starts the capture on the first lane and keeps it until explicit stop,
/// helper failure, or the reattach grace period ends.
///
/// The returned [`Outcome`] has two parts. `output` is `Ok` for a normal or
/// cancelled end and an error if something failed. `cleanup` says whether the
/// helper was confirmed stopped.
pub(super) async fn run(config: Config, mut leg: Capture) -> Outcome {
    if *leg.cancelled.borrow() {
        return Outcome {
            output: Ok(Value::Null),
            cleanup: Ok(()),
        };
    }
    let Some(mut attachment) = leg.incoming.recv().await else {
        return Outcome {
            output: Ok(Value::Null),
            cleanup: Ok(()),
        };
    };
    // A root agent's helper runs as the person at the screen. With nobody
    // logged in, wait (idle, nothing started) instead of failing at once,
    // which would only make the server attach again in a tight loop.
    if config.cross_user.is_some() {
        tokio::select! { biased;
            _ = leg.cancelled.changed() => {
                return Outcome {
                    output: Ok(Value::Null),
                    cleanup: Ok(()),
                };
            }
            () = attachment.done.closed() => return Outcome { output: Ok(Value::Null), cleanup: Ok(()) },
            () = crate::cross_user::someone_at_screen() => {}
        }
    }
    let Ok(console) = ConsoleWatch::new(config.cross_user.is_some()) else {
        if !*leg.cancelled.borrow() {
            leg.metadata.console_changed();
        }
        return Outcome::failed(Ok(()));
    };
    let console = Arc::new(console);
    let mut helper = match Helper::start(&config, &mut leg.cancelled).await {
        Ok(helper) => helper,
        Err(error) => {
            if !*leg.cancelled.borrow() && !console.current() {
                leg.metadata.console_changed();
            }
            return Outcome::failed(error.cleanup());
        }
    };
    // A session first shown for one person never shows another's screen: a
    // leg whose helper runs for someone else ends the session before `Start`.
    if !*leg.cancelled.borrow()
        && (!console.current() || !leg.metadata.bind_console(helper.console_uid()))
    {
        leg.metadata.console_changed();
        leg.incoming.close();
        attachment.lane.retire();
        return Outcome::failed(helper.stop().await.map_err(|_| PluginError::Rejected));
    }
    let mut attachment = Some(attachment);
    let result = async {
        let lane = attachment.as_mut().ok_or(PluginError::Rejected)?;
        if lane.done.is_closed() || *leg.cancelled.borrow() {
            return Ok(());
        }
        let start = leg
            .metadata
            .start
            .lock()
            .map_err(|_| PluginError::Rejected)?
            .clone();
        let opening = serde_json::to_vec(&start).map_err(|_| PluginError::Rejected)?;
        let started: Option<std::io::Result<()>> = tokio::select! { biased;
            _ = leg.cancelled.changed() => return Ok(()),
            () = console.changed() => return Err(PluginError::Rejected),
            () = lane.done.closed() => return Ok(()),
            result = console.while_current(async {
                let (kind, body) = tokio::time::timeout(CONTROL_TIMEOUT, async {
                    helper.send(Kind::Start, &opening).await?;
                    helper.receive().await
                }).await.map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
                if kind != Kind::Geometry {
                    if kind == Kind::Error {
                        remember_closed_window(&leg.metadata, &body);
                        remember_missing_permission(&leg.metadata, &body);
                    }
                    return Err(std::io::ErrorKind::PermissionDenied.into());
                }
                Ok(())
            }) => result,
        };
        started
            .ok_or(PluginError::Rejected)?
            .map_err(|_| PluginError::Rejected)?;
        serve_attachments(&mut helper, &mut leg, &mut attachment, &console).await
    }
    .await;
    leg.incoming.close();
    if let Some(lane) = &attachment {
        lane.lane.retire();
    }
    if !*leg.cancelled.borrow() && !console.current() {
        leg.metadata.console_changed();
    }
    let cleanup = helper.stop().await.map_err(|_| PluginError::Rejected);
    let cancelled = *leg.cancelled.borrow();
    if !cancelled && !console.current() {
        leg.metadata.console_changed();
    }
    if let Some(attachment) = attachment {
        attachment.finish(if cleanup.is_ok() && (cancelled || result.is_ok()) {
            Ok(())
        } else {
            Err(())
        });
    }
    Outcome {
        output: if cancelled {
            Ok(Value::Null)
        } else {
            result.map(|()| Value::Null)
        },
        cleanup,
    }
}

/// Runs the relay lanes in order without restarting the native capture.
async fn serve_attachments(
    helper: &mut Helper,
    leg: &mut Capture,
    attachment: &mut Option<Attachment>,
    console: &Arc<ConsoleWatch>,
) -> Result<(), PluginError> {
    let mut pending = VecDeque::new();
    let mut deadline = None;
    loop {
        let lane = attachment.as_mut().ok_or(PluginError::Rejected)?;
        if *leg.cancelled.borrow() || !console.current() {
            return Ok(());
        }
        let accepted = tokio::select! { biased;
            _ = leg.cancelled.changed() => return Ok(()),
            () = console.changed() => return Ok(()),
            () = wait_for_deadline(deadline) => return Ok(()),
            () = lane.done.closed() => false,
            result = console.while_current(Attachment::accept(lane.lane.as_ref(), &lane.id)) => {
                matches!(result, Some(Ok(())))
            },
        };
        let delivered = if accepted {
            let LaneEnd::Lost { delivered } =
                pump(helper, leg, lane, &mut pending, deadline, console).await?
            else {
                return Ok(());
            };
            delivered
        } else {
            lane.lane.retire();
            false
        };
        let expires = deadline
            .filter(|_| !delivered)
            .unwrap_or_else(|| tokio::time::Instant::now() + REATTACH_GRACE);
        deadline = Some(expires);
        if !matches!(
            detached(helper, leg, &mut pending, expires, false, console).await?,
            Detached::Ready
        ) {
            return Ok(());
        }
        // Turn off the indicator and release held keys and buttons. Its reply
        // also fences input and size changes already sent on the old lane.
        forward(
            helper,
            &mut pending,
            Kind::Control,
            br#"{"active":false}"#,
            None,
            console,
        )
        .await?;
        forward(
            helper,
            &mut pending,
            Kind::Viewer,
            br#"{"active":false}"#,
            None,
            console,
        )
        .await?;
        if !matches!(
            detached(helper, leg, &mut pending, expires, false, console).await?,
            Detached::Ready
        ) {
            return Ok(());
        }
        attachment
            .take()
            .ok_or(PluginError::Rejected)?
            .finish(Err(()));
        let Detached::Attached(next) =
            detached(helper, leg, &mut pending, expires, true, console).await?
        else {
            return Ok(());
        };
        *attachment = Some(next);
        forward(
            helper,
            &mut pending,
            Kind::Viewer,
            br#"{"active":true}"#,
            None,
            console,
        )
        .await?;
        if !matches!(
            detached(helper, leg, &mut pending, expires, false, console).await?,
            Detached::Ready
        ) {
            return Ok(());
        }
        // No delta from the detached interval can be decoded on the replacement lane.
        forward(helper, &mut pending, Kind::Keyframe, b"{}", None, console).await?;
    }
}

/// The outcome of waiting without an active relay sender.
enum Detached {
    /// All old commands, including release, have been acknowledged.
    Ready,
    /// The replacement lane can start.
    Attached(Attachment),
    /// Explicit stop or no replacement arrived in time.
    Ended,
}

/// Drains native video while detached. The companion retains pixels and can
/// produce a keyframe even when nothing on the screen has changed.
async fn detached(
    helper: &mut Helper,
    leg: &mut Capture,
    pending: &mut VecDeque<Pending>,
    deadline: tokio::time::Instant,
    wait_for_lane: bool,
    console: &ConsoleWatch,
) -> Result<Detached, PluginError> {
    loop {
        if *leg.cancelled.borrow() || !console.current() || Instant::now() >= deadline {
            return Ok(Detached::Ended);
        }
        if !wait_for_lane && pending.is_empty() {
            return Ok(Detached::Ready);
        }
        tokio::select! { biased;
            _ = leg.cancelled.changed() => return Ok(Detached::Ended),
            () = console.changed() => return Ok(Detached::Ended),
            () = reply_deadline(pending) => return Err(PluginError::Rejected),
            () = tokio::time::sleep_until(deadline) => return Ok(Detached::Ended),
            incoming = leg.incoming.recv(), if wait_for_lane => {
                match incoming {
                    Some(next) if next.done.is_closed() => next.finish(Err(())),
                    Some(next) => return Ok(Detached::Attached(next)),
                    None => return Ok(Detached::Ended),
                }
            }
            Some(request) = leg.requests.recv(), if wait_for_lane && pending.len() < 64 => {
                forward(helper, pending, request.kind, b"{}", request.reply, console).await?;
            }
            message = helper.receive() => {
                let (kind, body) = message.map_err(|_| PluginError::Rejected)?;
                if kind != Kind::Video {
                    console.with_current(|| receive_reply(&leg.metadata, pending, kind, &body))
                        .ok_or(PluginError::Rejected)??;
                }
            }
        }
    }
}

/// Sends a command within the earlier of its own budget or the oldest
/// unanswered command's deadline.
async fn forward(
    helper: &mut Helper,
    pending: &mut VecDeque<Pending>,
    kind: Kind,
    body: &[u8],
    reply: Option<oneshot::Sender<Result<Value, PluginError>>>,
    console: &ConsoleWatch,
) -> Result<(), PluginError> {
    let deadline = tokio::time::Instant::now() + CONTROL_TIMEOUT;
    let send_deadline = pending
        .front()
        .map_or(deadline, |response| response.deadline.min(deadline));
    console
        .while_current(tokio::time::timeout_at(
            send_deadline,
            helper.send(kind, body),
        ))
        .await
        .ok_or(PluginError::Rejected)?
        .map_err(|_| PluginError::Rejected)?
        .map_err(|_| PluginError::Rejected)?;
    pending.push_back(Pending {
        deadline,
        expected: reply_kind(kind),
        viewer: if kind == Kind::Viewer {
            Some(
                serde_json::from_slice::<protocol::Activity>(body)
                    .map_err(|_| PluginError::Rejected)?
                    .active,
            )
        } else {
            None
        },
        reply,
    });
    Ok(())
}

/// Resolves a solicited native reply, or records a terminal native failure.
fn receive_reply(
    metadata: &Metadata,
    pending: &mut VecDeque<Pending>,
    kind: Kind,
    body: &[u8],
) -> Result<(), PluginError> {
    if kind == Kind::Error {
        remember_closed_window(metadata, body);
        remember_missing_permission(metadata, body);
        return Err(PluginError::Rejected);
    }
    if pending
        .front()
        .is_some_and(|response| response.expected == kind)
    {
        if kind == Kind::InputResult {
            note_input_result(metadata, body);
        }
        crate::measurement::control("source_control_ack", kind);
        let response = pending.pop_front().ok_or(PluginError::Rejected)?;
        if let Some(expected) = response.viewer
            && serde_json::from_slice::<Value>(body)
                .ok()
                .and_then(|value| value["viewer"].as_bool())
                != Some(expected)
        {
            return Err(PluginError::Rejected);
        }
        if let Some(reply) = response.reply {
            let value = serde_json::from_slice(body).map_err(|_| PluginError::Rejected);
            let _ = reply.send(value);
        }
    } else if kind != Kind::Geometry {
        return Err(PluginError::Rejected);
    }
    Ok(())
}

/// Arms no timer while the helper owes no replies.
async fn reply_deadline(pending: &VecDeque<Pending>) {
    wait_for_deadline(pending.front().map(|response| response.deadline)).await;
}

/// Sleeps until a deadline is set for this wait. With no deadline it never wakes.
async fn wait_for_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// How an active relay lane ended.
enum LaneEnd {
    /// The capture was explicitly stopped.
    Stopped,
    /// The lane went away. Only delivery of a complete picture earns a fresh grace.
    Lost { delivered: bool },
}

/// Pumps one lane. An error means the native state cannot be used again.
async fn pump(
    helper: &mut Helper,
    leg: &mut Capture,
    attachment: &mut Attachment,
    pending: &mut VecDeque<Pending>,
    grace: Option<tokio::time::Instant>,
    console: &Arc<ConsoleWatch>,
) -> Result<LaneEnd, PluginError> {
    let (send, receive) = pending_video(grace);
    let lane = attachment.lane.clone();
    let repair = leg.repair.clone();
    let id = leg.id;
    let attachment_id = attachment.id;
    let mode = attachment.delivery;
    let sender_console = console.clone();
    let mut sender = tokio::spawn(async move {
        send_video(
            lane,
            mode,
            id,
            attachment_id,
            receive,
            repair,
            sender_console,
        )
        .await
    });
    let mut repair_owed = false;
    let result = async {
        loop {
            if *leg.cancelled.borrow() || !console.current() { return Ok(true); }
            tokio::select! { biased;
                _ = leg.cancelled.changed() => return Ok(true),
                () = console.changed() => return Ok(true),
                () = reply_deadline(pending) => return Err(PluginError::Rejected),
                () = wait_for_deadline(grace), if !send.waiting.delivery.delivered() => {
                    if send.waiting.delivery.expired() {
                        return Ok(true);
                    }
                }
                _ = &mut sender => return Ok(false),
                () = attachment.done.closed() => return Ok(false),
                packet = attachment.lane.receive(), if pending.len() < 64 => {
                    let Ok(packet) = packet else { return Ok(false); };
                    let (kind, body) = command(&packet, &leg.metadata)?;
                    crate::measurement::control("source_control_receive", kind);
                    forward(helper, pending, kind, &body, None, console).await?;
                    crate::measurement::control("source_control_sent", kind);
                },
                request = leg.requests.recv(), if pending.len() < 64 => {
                    let Some(request) = request else { return Ok(true); };
                    forward(helper, pending, request.kind, b"{}", request.reply, console).await?;
                },
                message = helper.receive() => {
                    let (kind, body) = message.map_err(|_| PluginError::Rejected)?;
                    if kind == Kind::Video {
                        let video = video(&body, &leg.metadata)?;
                        crate::measurement::frame("source_helper_read", &video);
                        let admission = send.publish(video);
                        if admission == Admission::Overflowed || (admission == Admission::Sealed && repair_owed) {
                            repair_owed = leg.repair.try_send(Control { kind: Kind::Keyframe, reply: None }).is_err();
                        }
                    } else {
                        console.with_current(|| receive_reply(&leg.metadata, pending, kind, &body))
                            .ok_or(PluginError::Rejected)??;
                    }
                },
            }
        }
    }.await;
    // A cancelled provider operation never detaches its video writer. Closing
    // this native lease cancels pending writes before joining the owned task.
    attachment.lane.retire();
    if !sender.is_finished() {
        sender.abort();
        let _ = sender.await;
    }
    result.map(|stopped| {
        if stopped {
            LaneEnd::Stopped
        } else {
            LaneEnd::Lost {
                delivered: send.waiting.delivery.delivered(),
            }
        }
    })
}

/// Keeps the companion's permanent closure result across replacement capture lanes.
/// Generic helper errors and transport failures leave the target eligible to reconnect.
fn remember_closed_window(metadata: &Metadata, body: &[u8]) {
    if let Ok(reply) = serde_json::from_slice::<Value>(body)
        && reply["state"] == "gone"
    {
        metadata.latch_gone(EndReason::from_helper_word(reply["reason"].as_str()));
    }
}
/// Records what an input result says about Accessibility (#615): a refusal is noted for the
/// browser's status, and any other result (the input reached the Mac, or was held for local
/// priority) clears an earlier refusal, so a grant made since is seen on the next input.
fn note_input_result(metadata: &Metadata, body: &[u8]) {
    remember_missing_permission(metadata, body);
    if let Ok(reply) = serde_json::from_slice::<Value>(body)
        && reply["reason"] != "permission_missing"
        && reply["state"] != "permission_missing"
    {
        metadata.clear_input_refusal();
    }
}
/// [`note_input_result`] for the bridge's tests, which have no live helper to send results.
#[cfg(test)]
pub(super) fn note_input_result_for_test(metadata: &Metadata, body: &[u8]) {
    note_input_result(metadata, body);
}
/// Keeps an explicit helper permission refusal: a Screen Recording refusal stops lane reconnects,
/// an Accessibility refusal is noted for status replies only ([`Metadata::latch_missing_permission`]).
fn remember_missing_permission(metadata: &Metadata, body: &[u8]) {
    if let Ok(reply) = serde_json::from_slice::<Value>(body)
        && (reply["state"] == "permission_missing" || reply["reason"] == "permission_missing")
        && let Some(permission) = reply["permission"].as_str()
    {
        metadata.latch_missing_permission(permission);
    }
}
#[cfg(test)]
mod permission_tests {
    //! Verifies only explicit native permission replies become sticky source state.
    use super::*;
    use crate::protocol::{Size, Start, Target};

    /// Latches a known permission from the helper's error reply without treating generic failures as permissions.
    #[test]
    fn only_known_permission_replies_are_remembered() {
        let metadata = Metadata::new(
            Start {
                passive_geometry: false,
                target: Target::Screen { display_id: 1 },
                size: Size {
                    width: 960,
                    height: 600,
                    canvas_width: 960.0,
                    canvas_height: 600.0,
                    backing_scale: 1.0,
                },
            },
            0,
        );

        remember_missing_permission(
            &metadata,
            br#"{"state":"permission_missing","permission":"screen_recording"}"#,
        );
        assert_eq!(metadata.missing_permission(), Some("screen_recording"));

        let input_result = Metadata::new(
            Start {
                passive_geometry: false,
                target: Target::Screen { display_id: 1 },
                size: Size {
                    width: 960,
                    height: 600,
                    canvas_width: 960.0,
                    canvas_height: 600.0,
                    backing_scale: 1.0,
                },
            },
            0,
        );
        note_input_result(
            &input_result,
            br#"{"accepted":false,"reason":"permission_missing","permission":"accessibility"}"#,
        );
        // An input refusal never becomes a capture failure (#615).
        assert_eq!(input_result.missing_permission(), None);
        assert!(input_result.input_refused());
        note_input_result(&input_result, br#"{"accepted":true}"#);
        assert!(
            !input_result.input_refused(),
            "an accepted input clears the refusal"
        );

        let untouched = Metadata::new(
            Start {
                passive_geometry: false,
                target: Target::Screen { display_id: 1 },
                size: Size {
                    width: 960,
                    height: 600,
                    canvas_width: 960.0,
                    canvas_height: 600.0,
                    backing_scale: 1.0,
                },
            },
            0,
        );
        remember_missing_permission(&untouched, br#"{"error":"temporary failure"}"#);
        assert_eq!(untouched.missing_permission(), None);
    }
}
/// Turns the helper's video payload (8-byte capture time, 1-byte keyframe flag,
/// then the encoded frame) into a [`Video`] with the next sequence number from
/// the session's counter. Rejects a malformed payload or an exhausted counter.
fn video(body: &bytes::Bytes, metadata: &Metadata) -> Result<Video, PluginError> {
    if body.len() < 10 || body[8] > 1 {
        return Err(PluginError::Rejected);
    }
    let sequence = metadata
        .sequence
        .try_update(Ordering::AcqRel, Ordering::Acquire, |sequence| {
            sequence.checked_add(1)
        })
        .map_err(|_| PluginError::Rejected)?
        .checked_add(1)
        .ok_or(PluginError::Rejected)?;
    let capture_ns = u64::from_be_bytes(body[..8].try_into().map_err(|_| PluginError::Rejected)?);
    let video = Video {
        sequence,
        capture_ns,
        keyframe: body[8] == 1,
        bytes: body.slice(9..),
    };
    video.validate().map_err(|_| PluginError::Rejected)?;
    Ok(video)
}
/// Writes each waiting frame to the lane, oldest first, until the pump has
/// gone and nothing waits.
///
/// Reliable mode sends a whole frame per packet; datagram mode sends
/// fixed-size fragments. A frame gets 250 ms to be written, otherwise the worker
/// fails. After a gap in sequence numbers, delta frames are skipped and a
/// keyframe is requested through `repair` until one arrives. A write slower than
/// 100 ms also queues a congestion hint for the encoder, as long as one slot of
/// the repair queue stays free for keyframe requests.
async fn send_video(
    lane: Arc<dyn WireLane>,
    mode: Delivery,
    id: Uuid,
    attachment_id: [u8; 16],
    frames: Arc<Waiting>,
    repair: mpsc::Sender<Control>,
    console: Arc<ConsoleWatch>,
) -> Result<(), PluginError> {
    let datagrams = match mode {
        Delivery::Reliable => None,
        Delivery::Datagram => Some(lane.datagrams().ok_or(PluginError::Rejected)?),
    };
    let mut wire = Vec::new();
    let mut previous = 0;
    let mut waiting_keyframe = true;
    loop {
        let next = frames
            .backlog
            .lock()
            .map_err(|_| PluginError::Rejected)?
            .pop(tokio::time::Instant::now().into_std());
        let Some(video) = next else {
            if frames.closed.load(Ordering::Acquire) {
                break;
            }
            // A notify sent since the last check left its permit, so this
            // returns at once and the backlog is checked again.
            frames.ready.notified().await;
            continue;
        };
        if previous != 0 && previous + 1 != video.sequence {
            waiting_keyframe = true;
        }
        if waiting_keyframe && !video.keyframe {
            let _ = repair.try_send(Control {
                kind: Kind::Keyframe,
                reply: None,
            });
            continue;
        }
        crate::measurement::frame("source_send_begin", &video);
        let began = std::time::Instant::now();
        let send = async {
            if let Some(datagrams) = &datagrams {
                let total = u32::try_from(video.bytes.len()).map_err(|_| ())?;
                for (index, chunk) in video
                    .bytes
                    .chunks(crate::datagram::FRAGMENT_BYTES)
                    .enumerate()
                {
                    let offset =
                        u32::try_from(index * crate::datagram::FRAGMENT_BYTES).map_err(|_| ())?;
                    encode_frame_into(
                        &Frame::Desktop(Message::Fragment {
                            session_id: id.as_bytes(),
                            attachment_id: Some(&attachment_id),
                            sequence: video.sequence,
                            capture_ns: video.capture_ns,
                            keyframe: video.keyframe,
                            total,
                            offset,
                            bytes: chunk,
                        }),
                        &mut wire,
                    )
                    .map_err(|_| ())?;
                    let write = datagrams.send(&wire);
                    if offset as usize + chunk.len() == video.bytes.len() {
                        frames
                            .finish_picture(&console, previous == 0, write)
                            .await?;
                    } else if index == 0 {
                        // Gate admission once per picture with a direct
                        // kernel check, even before the event wakes a waiter.
                        console.while_current(write).await.ok_or(())??;
                    } else {
                        // A control write can hold the owner inside its
                        // branch. Watch for retirement on the sender too.
                        tokio::select! { biased;
                            () = console.changed() => return Err(()),
                            result = write => result?,
                        }
                    }
                }
                Ok(())
            } else {
                encode_frame_into(
                    &Frame::Desktop(Message::Video {
                        sequence: video.sequence,
                        capture_ns: video.capture_ns,
                        keyframe: video.keyframe,
                        bytes: &video.bytes,
                    }),
                    &mut wire,
                )
                .map_err(|_| ())?;
                frames
                    .finish_picture(&console, previous == 0, lane.send(&wire))
                    .await
            }
        };
        tokio::time::timeout(ASSEMBLY_TIMEOUT, send)
            .await
            .map_err(|_| PluginError::Rejected)?
            .map_err(|()| PluginError::Rejected)?;
        crate::measurement::frame("source_send_end", &video);
        // Propagate leg-B backpressure to capture quality. This shares the
        // bounded repair queue, so slow links cannot create an unbounded task
        // or control backlog. Reserve a slot for mandatory delta repair; quality
        // feedback must never prevent the next decodable picture. Browser-leg
        // pressure still requires its own signal.
        if began.elapsed() >= std::time::Duration::from_millis(100) && repair.capacity() > 1 {
            let _ = repair.try_send(Control {
                kind: Kind::Congested,
                reply: None,
            });
        }
        previous = video.sequence;
        waiting_keyframe = false;
    }
    Ok(())
}
/// The kind of reply that answers a request of `kind`.
fn reply_kind(kind: Kind) -> Kind {
    match kind {
        Kind::Start | Kind::Resize => Kind::Geometry,
        Kind::Input => Kind::InputResult,
        _ => Kind::State,
    }
}
/// Translates one viewer packet into a helper command. The helper applies its
/// commands in order, so the size a Size message sets is the output every later
/// pointer position refers to: it is recorded when the command is sent, not when
/// its reply arrives (a click right after a size used to be scaled to the old
/// output, #146). A failed send or reply ends the whole worker, so the recorded
/// size never outlives a helper that did not apply it.
///
/// `packet` must be exactly one frame. Pointer positions arrive as millionths of
/// the output width and height and are converted to output pixels. Returns the
/// helper command kind and its validated JSON body, or a rejection for anything
/// that is not a repair, control, release, size or input message.
fn command(packet: &[u8], metadata: &Metadata) -> Result<(Kind, Vec<u8>), PluginError> {
    let decoded = decode_frame(packet).map_err(|_| PluginError::Rejected)?;
    if decoded.wire_len != packet.len() {
        return Err(PluginError::Rejected);
    }
    let Frame::Desktop(message) = decoded.frame else {
        return Err(PluginError::Rejected);
    };
    let (kind, body) = match message {
        Message::Repair { .. } => (Kind::Keyframe, b"{}".to_vec()),
        // A viewer's connection is backed up: the encoder lowers its bit rate.
        // The server's measurement of the viewer's link rides along when it has one.
        Message::Pressure { kbit_s: 0, .. } => (Kind::Congested, b"{}".to_vec()),
        Message::Pressure { kbit_s, .. } => (
            Kind::Congested,
            serde_json::to_vec(&serde_json::json!({"kbit_s":kbit_s}))
                .map_err(|_| PluginError::Rejected)?,
        ),
        Message::Input(WireInput::Control { active }) => (
            Kind::Control,
            serde_json::to_vec(&serde_json::json!({"active":active}))
                .map_err(|_| PluginError::Rejected)?,
        ),
        Message::Input(WireInput::Release) => (Kind::ReleaseInput, b"{}".to_vec()),
        Message::Size {
            width,
            height,
            density_milli,
        } => {
            let backing_scale = f64::from(density_milli) / 1000.0;
            let size = Size {
                width: u32::from(width),
                height: u32::from(height),
                canvas_width: f64::from(width) / backing_scale,
                canvas_height: f64::from(height) / backing_scale,
                backing_scale,
            };
            size.validate().map_err(|_| PluginError::Rejected)?;
            let body = serde_json::to_vec(&size).map_err(|_| PluginError::Rejected)?;
            metadata
                .start
                .lock()
                .map_err(|_| PluginError::Rejected)?
                .size = size;
            (Kind::Resize, body)
        }
        Message::Input(input) => {
            let size = metadata
                .start
                .lock()
                .map_err(|_| PluginError::Rejected)?
                .size;
            let x = |x| f64::from(x) * f64::from(size.width) / 1_000_000.0;
            let y = |y| f64::from(y) * f64::from(size.height) / 1_000_000.0;
            let input = match input {
                WireInput::Text { scalar } => Input::Text { scalar },
                WireInput::Mouse {
                    x: px,
                    y: py,
                    button,
                    state,
                    modifiers,
                } => Input::Mouse {
                    x: x(px),
                    y: y(py),
                    button,
                    state,
                    modifiers,
                },
                WireInput::Scroll {
                    x: px,
                    y: py,
                    dx,
                    dy,
                    modifiers,
                } => Input::Scroll {
                    x: x(px),
                    y: y(py),
                    dx,
                    dy,
                    modifiers,
                },
                WireInput::Key {
                    keycode,
                    down,
                    modifiers,
                } => Input::Key {
                    keycode,
                    down,
                    modifiers,
                },
                WireInput::Release | WireInput::Control { .. } => {
                    return Err(PluginError::Rejected);
                }
            };
            (
                Kind::Input,
                serde_json::to_vec(&input).map_err(|_| PluginError::Rejected)?,
            )
        }
        _ => return Err(PluginError::Rejected),
    };
    protocol::validate_command(kind, &body).map_err(|_| PluginError::Rejected)?;
    Ok((kind, body))
}

#[cfg(test)]
mod pacing_tests {
    //! Proves newest-frame resumption and delta repair across a held native write.
    use super::*;
    use infraternal_plugin_api::Operation;

    /// A datagram writer that holds the middle fragment until the test releases it.
    struct HeldDatagrams {
        entered: mpsc::UnboundedSender<u32>,
        release: Notify,
    }

    impl infraternal_plugin_api::streams::DatagramLane for HeldDatagrams {
        fn receive(&self) -> Operation<'_, Result<bytes::Bytes, ()>> {
            Box::pin(std::future::pending())
        }
        fn send<'a>(&'a self, packet: &'a [u8]) -> Operation<'a, Result<(), ()>> {
            Box::pin(async move {
                let Frame::Desktop(Message::Fragment { offset, .. }) =
                    decode_frame(packet).unwrap().frame
                else {
                    panic!("expected a datagram fragment");
                };
                self.entered.send(offset).unwrap();
                if offset != 0 {
                    self.release.notified().await;
                }
                Ok(())
            })
        }
        fn max_payload(&self) -> Option<usize> {
            Some(1200)
        }
    }

    /// Supplies the held datagrams to the real source sender.
    struct DatagramTestLane(Arc<HeldDatagrams>);

    impl WireLane for DatagramTestLane {
        fn stream_id(&self) -> u32 {
            2
        }
        fn receive(&self) -> Operation<'_, Result<bytes::Bytes, ()>> {
            Box::pin(std::future::pending())
        }
        fn send<'a>(&'a self, _: &'a [u8]) -> Operation<'a, Result<(), ()>> {
            Box::pin(async { Err(()) })
        }
        fn retire(&self) {}
        fn datagrams(&self) -> Option<Arc<dyn infraternal_plugin_api::streams::DatagramLane>> {
            Some(self.0.clone())
        }
    }

    /// Cancels a partial picture even when the owner's private write is pending.
    #[tokio::test(start_paused = true)]
    async fn console_retirement_cancels_middle_fragment_during_a_held_control_write() {
        let console = Arc::new(ConsoleWatch::new(false).unwrap());
        let control_console = console.clone();
        let control_entered = Arc::new(Notify::new());
        let entered = control_entered.clone();
        let control = tokio::spawn(async move {
            control_console
                .while_current(async {
                    entered.notify_one();
                    std::future::pending::<()>().await;
                })
                .await
        });
        control_entered.notified().await;
        let (entered, mut packets) = mpsc::unbounded_channel();
        let lane = Arc::new(DatagramTestLane(Arc::new(HeldDatagrams {
            entered,
            release: Notify::new(),
        })));
        let (repair, _repairs) = mpsc::channel(1);
        let (publisher, receive) = pending_video(None);
        let mut picture = frame(1);
        picture.bytes = bytes::Bytes::from(vec![1; 3 * crate::datagram::FRAGMENT_BYTES]);
        publisher.publish(picture);
        let sending = tokio::spawn(send_video(
            lane,
            Delivery::Datagram,
            Uuid::new_v4(),
            [8; 16],
            receive,
            repair,
            console.clone(),
        ));
        assert_eq!(packets.recv().await, Some(0));
        assert_eq!(packets.recv().await, Some(1024));
        console.revoke();
        let result = tokio::time::timeout(std::time::Duration::from_millis(20), sending).await;
        assert!(!control.is_finished());
        control.abort();
        let _ = control.await;
        assert!(result.unwrap().unwrap().is_err());
        assert!(packets.try_recv().is_err());
    }

    /// An early complete write counts even if the owner only checks at expiry.
    #[tokio::test(start_paused = true)]
    async fn early_source_completion_survives_late_owner_check() {
        let delay = std::time::Duration::from_millis(10);
        let boundary = DeliveryBoundary::new(Some(Instant::now() + delay));
        boundary
            .finish_write(std::future::ready(Ok(())))
            .await
            .unwrap();
        tokio::time::advance(delay).await;
        assert!(!boundary.expired());
        assert!(boundary.delivered());
    }

    /// A pending source write leaves expiry free to close the attachment.
    #[tokio::test(start_paused = true)]
    async fn first_picture_tied_with_grace_expiry_loses() {
        let delay = std::time::Duration::from_millis(10);
        let boundary = DeliveryBoundary::new(Some(Instant::now() + delay));
        let write = boundary.finish_write(async {
            // sleep: paused time makes write completion tie the grace deadline.
            tokio::time::sleep(delay).await;
            Ok(())
        });
        let owner = async {
            // sleep: observe owner expiry at the same paused instant as the write.
            tokio::time::sleep(delay).await;
            assert!(boundary.expired());
        };
        let (result, ()) = tokio::join!(write, owner);
        assert_eq!(result, Err(()));
        assert!(!boundary.delivered());
    }

    // The admitted writer is paused after its first packet, so later frames
    // compete for exactly the production pending slot without scheduler sleeps.
    struct PausedLane {
        entered: mpsc::UnboundedSender<u64>,
        release: tokio::sync::Notify,
    }
    impl WireLane for PausedLane {
        fn stream_id(&self) -> u32 {
            2
        }
        fn receive(&self) -> Operation<'_, Result<bytes::Bytes, ()>> {
            Box::pin(std::future::pending())
        }
        fn send<'a>(&'a self, packet: &'a [u8]) -> Operation<'a, Result<(), ()>> {
            Box::pin(async move {
                let Frame::Desktop(Message::Video { sequence, .. }) =
                    decode_frame(packet).unwrap().frame
                else {
                    panic!("expected source video")
                };
                self.entered.send(sequence).unwrap();
                if sequence == 1 {
                    self.release.notified().await;
                }
                Ok(())
            })
        }
        fn retire(&self) {}
    }
    fn frame(sequence: u64) -> Video {
        Video {
            sequence,
            capture_ns: sequence,
            keyframe: true,
            bytes: bytes::Bytes::from_static(b"\x00\x00\x00\x01\x65"),
        }
    }
    /// An immediately writable transport must get a chance to consume each
    /// coded reference when the pipe reader receives several units together.
    #[tokio::test]
    async fn ready_source_write_preserves_a_continuous_read_burst() {
        let (entered, mut packets) = mpsc::unbounded_channel();
        let lane = Arc::new(PausedLane {
            entered,
            release: tokio::sync::Notify::new(),
        });
        lane.release.notify_one();
        let (repair, _repairs) = mpsc::channel(1);
        let (publisher, receive) = pending_video(None);
        let writing = tokio::spawn(send_video(
            lane,
            Delivery::Reliable,
            Uuid::new_v4(),
            [8; 16],
            receive,
            repair,
            Arc::new(ConsoleWatch::new(false).unwrap()),
        ));
        publisher.publish(frame(1));
        for sequence in 2..=6 {
            let mut next = frame(sequence);
            next.keyframe = false;
            publisher.publish(next);
        }
        drop(publisher);
        assert!(writing.await.unwrap().is_ok());
        let mut sent = Vec::new();
        while let Some(sequence) = packets.recv().await {
            sent.push(sequence);
        }
        assert_eq!(
            sent,
            vec![1, 2, 3, 4, 5, 6],
            "ready writer lost codec references to a producer read burst"
        );
    }

    /// While a write is blocked, a newer keyframe replaces a waiting keyframe:
    /// the blocked lane resumes with the newest picture.
    #[tokio::test]
    async fn blocked_source_write_resumes_with_newest_pending_frame() {
        let (entered, mut packets) = mpsc::unbounded_channel();
        let lane = Arc::new(PausedLane {
            entered,
            release: tokio::sync::Notify::new(),
        });
        let (repair, _repairs) = mpsc::channel(1);
        let (publisher, receive) = pending_video(None);
        let writing = tokio::spawn(send_video(
            lane.clone(),
            Delivery::Reliable,
            Uuid::new_v4(),
            [8; 16],
            receive,
            repair,
            Arc::new(ConsoleWatch::new(false).unwrap()),
        ));
        publisher.publish(frame(1));
        assert_eq!(packets.recv().await, Some(1));
        publisher.publish(frame(2));
        publisher.publish(frame(3));
        drop(publisher);
        lane.release.notify_one();
        let resumed = packets.recv().await;
        assert!(writing.await.unwrap().is_ok());
        assert_eq!(resumed, Some(3), "a newer keyframe replaces a waiting one");
    }

    /// A lane blocked for less than the backlog bound loses no delta: the
    /// waiting frames follow in order once it writes again (#146).
    #[tokio::test(start_paused = true)]
    async fn briefly_blocked_source_write_sends_every_waiting_delta() {
        let (entered, mut packets) = mpsc::unbounded_channel();
        let lane = Arc::new(PausedLane {
            entered,
            release: tokio::sync::Notify::new(),
        });
        let (repair, mut repairs) = mpsc::channel(1);
        let (publisher, receive) = pending_video(None);
        let writing = tokio::spawn(send_video(
            lane.clone(),
            Delivery::Reliable,
            Uuid::new_v4(),
            [8; 16],
            receive,
            repair,
            Arc::new(ConsoleWatch::new(false).unwrap()),
        ));
        publisher.publish(frame(1));
        assert_eq!(packets.recv().await, Some(1));
        for sequence in 2..=6 {
            tokio::time::advance(std::time::Duration::from_millis(8)).await;
            let mut delta = frame(sequence);
            delta.keyframe = false;
            assert_eq!(publisher.publish(delta), Admission::Queued);
        }
        drop(publisher);
        for sequence in 2..=6 {
            lane.release.notify_one();
            assert_eq!(packets.recv().await, Some(sequence));
        }
        lane.release.notify_one();
        assert!(writing.await.unwrap().is_ok());
        assert!(repairs.try_recv().is_err(), "no keyframe was needed");
    }

    /// A lane blocked past the backlog bound drops what waited and takes no
    /// delta until a fresh keyframe (D254 drop-to-newest beyond the bound).
    /// The blocked write here is a keyframe, whose write time is forgiven, so
    /// the unit bound is the one reached.
    #[tokio::test(start_paused = true)]
    async fn delta_past_the_bound_waits_for_fresh_keyframe() {
        let (entered, mut packets) = mpsc::unbounded_channel();
        let lane = Arc::new(PausedLane {
            entered,
            release: tokio::sync::Notify::new(),
        });
        let (repair, _repairs) = mpsc::channel(1);
        let (publisher, receive) = pending_video(None);
        let writing = tokio::spawn(send_video(
            lane.clone(),
            Delivery::Reliable,
            Uuid::new_v4(),
            [8; 16],
            receive,
            repair,
            Arc::new(ConsoleWatch::new(false).unwrap()),
        ));
        publisher.publish(frame(1));
        assert_eq!(packets.recv().await, Some(1));
        let delta = |sequence| {
            let mut delta = frame(sequence);
            delta.keyframe = false;
            delta
        };
        let mut sequence = 2;
        while publisher.publish(delta(sequence)) == Admission::Queued {
            sequence += 1;
        }
        assert_eq!(
            sequence,
            2 + crate::backlog::MAX_UNITS as u64,
            "the unit bound overflowed"
        );
        assert_eq!(publisher.publish(delta(sequence + 1)), Admission::Sealed);
        assert_eq!(publisher.publish(frame(sequence + 2)), Admission::Queued);
        drop(publisher);
        lane.release.notify_one();
        assert_eq!(packets.recv().await, Some(sequence + 2));
        lane.release.notify_one();
        assert!(writing.await.unwrap().is_ok());
        drop(lane);
        assert!(packets.recv().await.is_none());
    }
}

#[cfg(test)]
mod mapping_tests {
    //! Pointer input maps to the output size the helper applies before it, in order (#146).
    use super::*;

    fn packet(message: Message<'_>) -> Vec<u8> {
        let mut wire = Vec::new();
        encode_frame_into(&Frame::Desktop(message), &mut wire).unwrap();
        wire
    }

    /// The browser sends its latest size when it takes control and the click
    /// right after it. The helper resizes first, so the click must be scaled
    /// to the new output even though the Size reply has not arrived yet.
    #[test]
    fn a_click_right_after_a_size_maps_to_that_size() {
        let metadata = Metadata::new(
            protocol::Start {
                passive_geometry: false,
                target: protocol::Target::Window {
                    window_id: 7,
                    owner_pid: 70,
                },
                size: Size {
                    width: 1000,
                    height: 500,
                    canvas_width: 1000.0,
                    canvas_height: 500.0,
                    backing_scale: 1.0,
                },
            },
            0,
        );
        let (kind, _) = command(
            &packet(Message::Size {
                width: 2000,
                height: 1200,
                density_milli: 2000,
            }),
            &metadata,
        )
        .unwrap();
        assert_eq!(kind, Kind::Resize);
        let (kind, body) = command(
            &packet(Message::Input(WireInput::Mouse {
                x: 250_000,
                y: 500_000,
                button: 0,
                state: 1,
                modifiers: 0,
            })),
            &metadata,
        )
        .unwrap();
        assert_eq!(kind, Kind::Input);
        let input: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            input["x"], 500.0,
            "click scaled to the previous output width"
        );
        assert_eq!(
            input["y"], 600.0,
            "click scaled to the previous output height"
        );
    }
}
