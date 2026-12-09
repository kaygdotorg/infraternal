//! Prepared desktop sessions own their native helper across relay reattach [D104,D198,D203,D232,D416].
//!
//! [`SourceBridge`] is the plugin the infraternal agent runs on a host that has
//! windows to share. The server first "prepares" a session: the bridge records
//! the target, size and a video sequence counter under the session's UUID, and
//! starts nothing. Only when the server then opens a data lane for that UUID
//! does the bridge start one private helper process and one worker task, which
//! pump video out and input in. A short relay interruption releases input
//! and leaves the helper available for a replacement lane.
//!
//! It also answers one-off questions (window inventory, status, clock) by
//! starting a short-lived helper, and pages large inventories with
//! [`crate::source_inventory`]. Switching off, or stopping a session, waits for
//! the helper to be fully retired before reporting success; a failed cleanup
//! blocks re-enabling until it is joined again.
//!
//! Executable and runtime paths come from trusted node setup, never from action
//! bodies.
use crate::{
    app_icons::IconStore,
    protocol::{Kind, Start},
    source_inventory::Snapshot,
    source_ipc::{Config, Helper},
    source_manifest::DESCRIPTOR,
    source_request::{self, SourceRequest},
    wire::WIRE,
};
use bytes::Bytes;
use infraternal_plugin_api::{
    ActionReply, AgentPlugin, ComponentPlugin, MAX_ACTION_BYTES, Operation, PluginDescriptor,
    PluginError, PluginOperation, PluginState, PluginStatus,
    streams::{WireLane, WireProvider, WireStreamDef},
};
use infraternal_protocol::{
    Frame, decode_frame,
    desktop::{Delivery, EndReason, Message},
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
};
use tokio::{
    sync::{Semaphore, mpsc, oneshot, watch},
    task::JoinHandle,
};
use uuid::Uuid;

/// What a prepared session remembers; it outlives any one helper or lane.
pub(super) struct Metadata {
    /// What is captured and the current output size (changes as the viewer resizes).
    pub start: Mutex<Start>,
    /// Last video sequence number used. Shared with the worker so a later lane
    /// carries on counting instead of repeating numbers.
    pub sequence: AtomicU64,
    /// Latches when the native companion confirms the target window closed,
    /// or when the person at a root agent's screen changed (D203 C2).
    pub gone: AtomicBool,
    /// Why `gone` latched: 0 not yet, 1 the window is gone (the default), 2 the person at the Mac changed.
    /// Only read once `gone` is set; set it with [`Metadata::latch_gone`].
    pub(super) gone_reason: std::sync::atomic::AtomicU8,
    /// Permission reported by the native companion when it could not capture: 1 for Screen
    /// Recording. Sticky until this session stops, because without it there is no picture.
    pub(super) missing_permission: std::sync::atomic::AtomicU8,
    /// The native companion refused remote input for want of Accessibility. Not sticky (#615):
    /// the picture goes on, re-preparing and reconnecting never see it, and a later accepted
    /// input or the live helper's status saying Accessibility is allowed clears it.
    pub(super) input_refused: AtomicBool,
    /// When a fresh helper may next be asked whether Accessibility is allowed, while the live one
    /// still says no ([`FreshCheck`], #580).
    fresh_check: Mutex<FreshCheck>,
    /// The console uid whose screen this session first showed, for a root
    /// agent's cross-user helper; 0 until then (root is never a console
    /// user). See [`Metadata::bind_console`].
    console: AtomicU32,
}
impl Metadata {
    /// Metadata for a newly prepared session showing `start`, counting video
    /// sequence numbers from `sequence`.
    pub fn new(start: Start, sequence: u64) -> Self {
        Self {
            start: Mutex::new(start),
            sequence: AtomicU64::new(sequence),
            gone: AtomicBool::new(false),
            gone_reason: std::sync::atomic::AtomicU8::new(0),
            missing_permission: std::sync::atomic::AtomicU8::new(0),
            input_refused: AtomicBool::new(false),
            fresh_check: Mutex::new(FreshCheck::default()),
            console: AtomicU32::new(0),
        }
    }
    /// Ties this session to the person whose screen its helper captures
    /// (`uid`, from a root agent's cross-user helper; `None` for a same-user
    /// helper, which never changes person).
    ///
    /// The first cross-user leg binds the session to its console user. A
    /// later leg for anyone else ends the session for good: its `gone` latch
    /// is set and `false` is returned, so the leg must stop before it sends
    /// `Start` and nothing of the new person's screen is captured. The owner
    /// decided (2026-11-20, #146) that every session, whole-screen ones
    /// included, ends when the person at the screen changes, for privacy.
    pub fn bind_console(&self, uid: Option<u32>) -> bool {
        let Some(uid) = uid else { return true };
        match self
            .console
            .compare_exchange(0, uid, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => true,
            Err(bound) if bound == uid => true,
            Err(_) => {
                self.console_changed();
                false
            }
        }
    }
    /// Ends the session for good because the person at the screen changed
    /// while one of its legs was running (see [`Metadata::bind_console`]).
    /// The server then sees `gone` at its next prepare and closes the
    /// session instead of attaching again.
    /// It latches `gone` with the reason [`EndReason::ConsoleUserChanged`], so the
    /// viewer is told the person changed and not that the window closed (#146).
    pub fn console_changed(&self) {
        self.latch_gone(EndReason::ConsoleUserChanged);
    }
    /// Remembers that the session ended for good, and why, across replacement lanes. The first reason stays.
    pub(super) fn latch_gone(&self, reason: EndReason) {
        let code = match reason {
            EndReason::WindowClosed => 1,
            EndReason::ConsoleUserChanged => 2,
            EndReason::SessionLost => 3,
        };
        let _ = self
            .gone_reason
            .compare_exchange(0, code, Ordering::AcqRel, Ordering::Acquire);
        self.gone.store(true, Ordering::Release);
    }
    /// Why the session ended, as the viewer will be told.
    pub(super) fn gone_reason(&self) -> EndReason {
        match self.gone_reason.load(Ordering::Acquire) {
            2 => EndReason::ConsoleUserChanged,
            3 => EndReason::SessionLost,
            _ => EndReason::WindowClosed,
        }
    }
    /// Remembers a permission refusal reported by the native companion. Screen Recording is
    /// latched for good, so the server ends the failed stream cleanly instead of reopening a lane
    /// every 200 ms. Accessibility only refuses input, so it is noted as [`Self::input_refused`]
    /// and never ends the stream (#615).
    pub(super) fn latch_missing_permission(&self, permission: &str) {
        match permission {
            "screen_recording" => {
                let _ = self.missing_permission.compare_exchange(
                    0,
                    1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
            "accessibility" => self.input_refused.store(true, Ordering::Release),
            _ => {}
        }
    }
    /// Returns the stable wire name of the permission that prevents capture, if any. Only Screen
    /// Recording prevents capture; a refused input is [`Self::input_refused`].
    pub(super) fn missing_permission(&self) -> Option<&'static str> {
        (self.missing_permission.load(Ordering::Acquire) == 1).then_some("screen_recording")
    }
    /// Whether the last word on remote input was a refusal for want of Accessibility.
    pub(super) fn input_refused(&self) -> bool {
        self.input_refused.load(Ordering::Acquire)
    }
    /// Forgets an input refusal: an input was accepted, or the live helper reports that
    /// Accessibility is allowed now.
    pub(super) fn clear_input_refusal(&self) {
        // Called for every input result (up to 120 a second), so the pace lock is taken only
        // when a refusal is actually being cleared.
        if self.input_refused.swap(false, Ordering::AcqRel)
            && let Ok(mut check) = self.fresh_check.lock()
        {
            *check = FreshCheck::default();
        }
    }
    /// Whether a fresh helper should be asked about Accessibility now; a true answer claims the
    /// question, so concurrent status calls start one helper. See [`FreshCheck::due`].
    fn fresh_check_due(&self, now: tokio::time::Instant) -> bool {
        self.fresh_check
            .lock()
            .is_ok_and(|mut check| check.due(now))
    }
    /// Records that the fresh helper asked at `now` answered, which grows the pace; see
    /// [`FreshCheck::answered`]. A question that failed is not recorded.
    fn fresh_check_answered(&self, now: tokio::time::Instant) {
        if let Ok(mut check) = self.fresh_check.lock() {
            check.answered(now);
        }
    }
}
/// Paces the fresh-helper question while a session's input is refused for want of Accessibility (#580).
///
/// macOS answers a running process from what it learned when the process started: a helper that
/// was refused keeps refusing after the person switches Accessibility on (JSCREEN-E2E, comment
/// 132468), while a newly started helper sees the grant at once. So while the live helper says
/// no, the bridge asks a short-lived helper, and when that one says yes it retires the live helper
/// and the server's lane reconnect starts a new one for the same session.
///
/// Each question starts a process, so it is paced: the first is due at once, then, after each
/// question a fresh helper answered, the gap doubles from [`FreshCheck::FIRST`] up to
/// [`FreshCheck::MAX`]. A question that failed (the helper could not start or answer) does not
/// grow the gap: the next one is due [`FreshCheck::FIRST`] later. Nothing runs on a timer; a check
/// happens only when the viewer asks for the session's status. An accepted input or a yes from
/// the live helper resets the pace ([`Metadata::clear_input_refusal`]).
#[derive(Debug)]
struct FreshCheck {
    /// The earliest time the next question may be asked; `None` means now.
    next: Option<tokio::time::Instant>,
    /// The gap that follows the next question.
    gap: std::time::Duration,
}
impl FreshCheck {
    /// The gap after the first question.
    const FIRST: std::time::Duration = std::time::Duration::from_secs(2);
    /// The longest gap: a person who switches Accessibility on waits at most this long.
    const MAX: std::time::Duration = std::time::Duration::from_secs(30);
    /// True when a question is due at `now`. It then claims the question until [`Self::FIRST`]
    /// later, so a concurrent caller or a failed question waits that long, and the gap stays.
    fn due(&mut self, now: tokio::time::Instant) -> bool {
        if self.next.is_some_and(|next| now < next) {
            return false;
        }
        self.next = Some(now + Self::FIRST);
        true
    }
    /// The question asked at `now` was answered: the next one waits the current gap, and the gap
    /// after it doubles, up to [`Self::MAX`].
    fn answered(&mut self, now: tokio::time::Instant) {
        self.next = Some(now + self.gap);
        self.gap = (self.gap * 2).min(Self::MAX);
    }
}
impl Default for FreshCheck {
    fn default() -> Self {
        Self {
            next: None,
            gap: Self::FIRST,
        }
    }
}
/// What the clock does with the live helper's status while a session's input is refused (#580).
#[derive(Debug, PartialEq)]
pub(super) enum Recheck {
    /// The live helper sees the grant: the refusal is cleared and this status is the answer.
    Allowed(Value),
    /// Still refused; nothing more to do now.
    Refused,
    /// The live helper still says no but a fresh one sees the grant: retire the live helper, and
    /// the server's lane reconnect starts a new one that can post input.
    RetireHelper,
}
/// Decides [`Recheck`] from the live helper's status `live` at `now`, asking a fresh helper
/// through `fresh` only when [`FreshCheck`] says a question is due. Kept apart from
/// [`SourceBridge::clock`] so the decision is tested without a native helper.
pub(super) async fn recheck_refused<F, Fut>(
    metadata: &Metadata,
    live: Value,
    now: tokio::time::Instant,
    fresh: F,
) -> Recheck
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Value, PluginError>>,
{
    if live["input"]["accessibility"] == true {
        metadata.clear_input_refusal();
        return Recheck::Allowed(live);
    }
    if !metadata.fresh_check_due(now) {
        return Recheck::Refused;
    }
    let Ok(fresh) = fresh().await else {
        return Recheck::Refused;
    };
    metadata.fresh_check_answered(now);
    if stale_helper(&live, &fresh) {
        Recheck::RetireHelper
    } else {
        Recheck::Refused
    }
}
/// True when the live helper's status refuses remote input but a newly started helper's
/// status allows it: the live process cannot see a grant made after it started (#580).
pub(super) fn stale_helper(live: &Value, fresh: &Value) -> bool {
    live["input"]["accessibility"] != true && fresh["input"]["accessibility"] == true
}
/// A session that has been prepared by the server.
struct Prepared {
    metadata: Arc<Metadata>,
    /// The worker of the current or latest lane, if a lane was ever served.
    worker: Option<Arc<Worker>>,
    /// Set once a stop or switch-off began; the record accepts no new lane and
    /// is removed when cleanup is confirmed.
    stopping: bool,
}
/// Everything behind the bridge's state lock (never held across an `await`).
struct State {
    enabled: bool,
    /// The owner switched Screen sharing off. Capability refresh cannot undo it.
    explicitly_disabled: bool,
    /// Transport capabilities negotiated with the server; `None` until known.
    native_caps: Option<u64>,
    /// Maximum prepared sessions.
    limit: usize,
    prepared: HashMap<Uuid, Prepared>,
    /// Worker of the latest short-lived inventory/status helper.
    inventory: Option<Arc<Worker>>,
    /// The window inventory currently being paged through.
    snapshot: Option<Snapshot>,
    /// App icons named by content hash, served by `desktop.source.icon` (#146).
    icons: IconStore,
}
/// Shared innards of [`SourceBridge`].
struct Inner {
    config: Config,
    state: Mutex<State>,
    /// Serializes enable/disable so two switches cannot interleave their cleanup.
    lifecycle: tokio::sync::Mutex<()>,
}
/// Construction and enable allocate metadata only. Executable/runtime paths
/// come from trusted node setup and are never taken from remote action bodies.
#[derive(Clone)]
pub struct SourceBridge(Arc<Inner>);
/// A request sent to a running worker's helper from outside, such as a status or
/// clock query.
pub(super) struct Control {
    pub kind: Kind,
    /// Where to send the helper's answer, if the caller wants one.
    pub reply: Option<oneshot::Sender<Result<Value, PluginError>>>,
}
/// A spawned task that owns one helper process, with handles to cancel and join it.
pub(super) struct Worker {
    /// Set to true to ask the task to wind down.
    stop: watch::Sender<bool>,
    /// Offers replacement relay lanes to a live capture.
    attachment: Option<mpsc::Sender<crate::source_worker::Attachment>>,
    /// Admits one relay lane at a time, including its input cleanup.
    slot: Arc<Semaphore>,
    /// Channel for [`Control`] requests; `None` for inventory helpers.
    pub control: Option<mpsc::Sender<Control>>,
    join: tokio::sync::Mutex<Job>,
}
/// How a worker ended: the answer, and separately whether its helper was retired.
// A rejected operation is distinct from a failed native retirement. Off/stop
// still succeed after a denied request whose helper was never started.
#[derive(Clone)]
pub(super) struct Outcome {
    /// What the operation produced.
    pub output: Result<Value, PluginError>,
    /// Whether the helper was confirmed retired. Failure here is a fence: it
    /// must be joined successfully before the source is used again.
    pub cleanup: Result<(), PluginError>,
}
impl Outcome {
    /// A rejected operation whose helper cleanup result is `cleanup`.
    pub fn failed(cleanup: Result<(), PluginError>) -> Self {
        Self {
            output: Err(PluginError::Rejected),
            cleanup,
        }
    }
}
/// The task handle and, once joined, its remembered result, so any number of
/// callers can ask for the outcome.
struct Job {
    handle: Option<JoinHandle<Outcome>>,
    result: Option<Outcome>,
}
impl Worker {
    /// Wraps a spawned task with its cancellation and message channels.
    fn new(
        stop: watch::Sender<bool>,
        attachment: Option<mpsc::Sender<crate::source_worker::Attachment>>,
        control: Option<mpsc::Sender<Control>>,
        handle: JoinHandle<Outcome>,
    ) -> Arc<Self> {
        Arc::new(Self {
            stop,
            attachment,
            slot: Arc::new(Semaphore::new(1)),
            control,
            join: tokio::sync::Mutex::new(Job {
                handle: Some(handle),
                result: None,
            }),
        })
    }
    /// Asks the task to release its lane and stop. Use [`Worker::retire`] to join it.
    fn cancel(&self) {
        self.stop.send_replace(true);
    }
    /// Offers a lane without replacing an active or retiring attachment.
    fn attach(
        &self,
        lane: Arc<dyn WireLane>,
        delivery: Delivery,
        attachment_id: [u8; 16],
    ) -> Result<oneshot::Receiver<Result<(), ()>>, ()> {
        let slot = self.slot.clone().try_acquire_owned().map_err(|_| ())?;
        let (done, finished) = oneshot::channel();
        self.attachment
            .as_ref()
            .ok_or(())?
            .try_send(crate::source_worker::Attachment::new(
                lane,
                delivery,
                attachment_id,
                done,
                slot,
            ))
            .map_err(|_| ())?;
        Ok(finished)
    }
    /// True if the task has ended (or is being joined by someone else right now,
    /// in which case this returns false). Never blocks.
    fn finished(&self) -> bool {
        self.join
            .try_lock()
            .is_ok_and(|job| job.handle.as_ref().is_none_or(JoinHandle::is_finished))
    }
    /// Only a joined, successful cleanup lets this exact worker be replaced.
    fn cleanup_confirmed(&self) -> bool {
        self.join.try_lock().is_ok_and(|job| {
            job.handle.is_none()
                && job
                    .result
                    .as_ref()
                    .is_some_and(|outcome| outcome.cleanup.is_ok())
        })
    }
    /// Waits for the task to end and returns its outcome. The first caller does
    /// the join; later callers get the same remembered result.
    async fn outcome(&self) -> Outcome {
        let mut job = self.join.lock().await;
        if let Some(handle) = job.handle.as_mut() {
            job.result = Some(
                handle
                    .await
                    .unwrap_or_else(|_| Outcome::failed(Err(PluginError::Rejected))),
            );
            job.handle.take();
            // Retained metadata must not retain a retired native channel/parser.
            self.cancel();
        }
        job.result.clone().unwrap_or(Outcome {
            output: Ok(Value::Null),
            cleanup: Ok(()),
        })
    }
    /// Waits for the task and returns its output, but only if cleanup succeeded.
    async fn join(&self) -> Result<Value, PluginError> {
        let outcome = self.outcome().await;
        outcome.cleanup?;
        outcome.output
    }
    /// Waits for the task and returns only whether its helper was retired.
    async fn retire(&self) -> Result<(), PluginError> {
        self.outcome().await.cleanup
    }
}
/// Retires the lane when dropped, so a lane is never left open if the serving
/// future is dropped or returns early.
struct WireLease(Arc<dyn WireLane>);
impl Drop for WireLease {
    fn drop(&mut self) {
        self.0.retire();
    }
}
/// The body of a window-list request: `{}`, or the icons `icons` already
/// holds as `known_icons`, so the helper leaves their images out (#146).
///
/// `Helper::send` checks it with `protocol::validate_command` before it
/// leaves, so the store must never hold a key the validator refuses: one such
/// key made every later window list fail until the agent restarted.
fn list_request(icons: &crate::app_icons::IconStore) -> Result<Vec<u8>, PluginError> {
    let known = icons.known();
    let mut request = json!({});
    if !known.is_empty() {
        request["known_icons"] = json!(known);
    }
    serde_json::to_vec(&request).map_err(|_| PluginError::Rejected)
}
/// Cancels the worker when dropped. Held while awaiting it so that a cancelled
/// caller does not leave the helper running.
struct Wait(Arc<Worker>);
impl Drop for Wait {
    fn drop(&mut self) {
        self.0.cancel();
    }
}
impl SourceBridge {
    /// Creates a disabled bridge. `runtime` is the base directory for helper
    /// sockets, `executable` is the helper binary, and `limit` caps prepared
    /// sessions (never more than the lane definition's maximum streams).
    ///
    /// Each helper is bound to this process and proves it with a one-time
    /// token (#615); no code-signature check is made, so this is for test
    /// fixtures and unsigned builds. A signed macOS agent uses
    /// [`Self::new_verified`].
    #[must_use]
    pub fn new(runtime: PathBuf, executable: PathBuf, limit: usize) -> Self {
        Self::build(
            Config {
                runtime,
                executable,
                cross_user: None,
                verify_helper: None,
            },
            limit,
        )
    }
    /// A disabled same-user bridge that also checks each helper's code
    /// signature with `verify` before reading its token (#615), as the root
    /// path does for the console user's helper.
    #[must_use]
    pub fn new_verified(
        runtime: PathBuf,
        executable: PathBuf,
        limit: usize,
        verify: crate::cross_user::VerifyPeer,
    ) -> Self {
        Self::build(
            Config {
                runtime,
                executable,
                cross_user: None,
                verify_helper: Some(verify),
            },
            limit,
        )
    }
    /// The bridge for `config`, disabled, with at most `limit` sessions.
    fn build(config: Config, limit: usize) -> Self {
        Self(Arc::new(Inner {
            config,
            lifecycle: tokio::sync::Mutex::new(()),
            state: Mutex::new(State {
                enabled: false,
                explicitly_disabled: false,
                native_caps: None,
                limit: limit.min(WIRE.max_streams),
                prepared: HashMap::new(),
                inventory: None,
                snapshot: None,
                icons: IconStore::default(),
            }),
        }))
    }
    /// A disabled bridge for a root agent: every helper starts as the
    /// console user and is admitted through the cross-user checks (D203 C2,
    /// #146). `runtime` should be [`crate::cross_user::BASE`].
    ///
    /// A constructor rather than a builder on a shared bridge, so a root
    /// agent can never end up on the same-user path by accident.
    #[must_use]
    pub fn new_cross_user(
        runtime: PathBuf,
        executable: PathBuf,
        limit: usize,
        cross_user: crate::cross_user::CrossUser,
    ) -> Self {
        Self::build(
            Config {
                runtime,
                executable,
                cross_user: Some(cross_user),
                verify_helper: None,
            },
            limit,
        )
    }
    /// Registers session `id` for `start` and returns its current size and
    /// sequence as JSON. Starts no helper.
    ///
    /// # Errors
    /// Refuses disabled/bounded admission or a reused UUID with a foreign target.
    /// Re-preparation retains the current resized geometry and sequence.
    pub fn prepare(&self, id: Uuid, start: Start) -> Result<Value, PluginError> {
        self.prepare_with_floor(id, start, 0)
    }
    /// Like [`SourceBridge::prepare`], but also makes sure the sequence counter is at
    /// least `sequence_floor`.
    ///
    /// Resume after a node process restart above the server's retained sequence.
    /// Known metadata keeps its current geometry and any higher local counter.
    /// # Errors
    /// Refuses ordinary preparation failures or a floor with no next sequence.
    pub fn prepare_with_floor(
        &self,
        id: Uuid,
        start: Start,
        sequence_floor: u64,
    ) -> Result<Value, PluginError> {
        self.prepare_capture(id, start, sequence_floor, false)
    }

    /// A retry can update geometry and sequence only on a live node record.
    fn prepare_capture(
        &self,
        id: Uuid,
        start: Start,
        sequence_floor: u64,
        resume: bool,
    ) -> Result<Value, PluginError> {
        start.validate().map_err(|_| PluginError::Rejected)?;
        let passive_geometry = start.passive_geometry;
        if id.is_nil() || sequence_floor == u64::MAX {
            return Err(PluginError::Rejected);
        }
        let mut state = self.0.state.lock().map_err(|_| PluginError::Rejected)?;
        if resume {
            if state.explicitly_disabled
                || state
                    .prepared
                    .get(&id)
                    .is_some_and(|record| record.stopping)
            {
                return Ok(json!({"session_id":id,"state":"withdrawn"}));
            }
            if !state.prepared.contains_key(&id) {
                return Ok(
                    json!({"session_id":id,"state":"gone","reason":EndReason::SessionLost.helper_word()}),
                );
            }
        }
        if !state.enabled {
            return Err(PluginError::Rejected);
        }
        if let Some(prepared) = state.prepared.get(&id) {
            if prepared.stopping
                || prepared
                    .metadata
                    .start
                    .lock()
                    .map_err(|_| PluginError::Rejected)?
                    .target
                    != start.target
            {
                return Err(PluginError::Rejected);
            }
        } else {
            if state
                .native_caps
                .is_some_and(|caps| caps & WIRE.capability == 0)
            {
                return Err(PluginError::Rejected);
            }
            if state.prepared.len() >= state.limit {
                return Err(PluginError::Rejected);
            }
            state.prepared.insert(
                id,
                Prepared {
                    metadata: Arc::new(Metadata::new(start, sequence_floor)),
                    worker: None,
                    stopping: false,
                },
            );
        }
        let prepared = state.prepared.get(&id).ok_or(PluginError::Rejected)?;
        if prepared.metadata.gone.load(Ordering::Acquire) {
            return Ok(
                json!({"session_id":id,"state":"gone","reason":prepared.metadata.gone_reason().helper_word()}),
            );
        }
        if let Some(permission) = prepared.metadata.missing_permission() {
            return Ok(json!({
                "session_id": id,
                "state": "permission_missing",
                "permission": permission
            }));
        }
        if passive_geometry {
            prepared
                .metadata
                .start
                .lock()
                .map_err(|_| PluginError::Rejected)?
                .passive_geometry = true;
        }
        // An active helper may advance concurrently; raising the floor must
        // never overwrite that newer counter or replay an older sequence.
        prepared
            .metadata
            .sequence
            .fetch_max(sequence_floor, Ordering::AcqRel);
        Ok(
            json!({"session_id":id,"size":prepared.metadata.start.lock().map_err(|_| PluginError::Rejected)?.size,"sequence":prepared.metadata.sequence.load(Ordering::Acquire)}),
        )
    }
    /// Ends session `id`: cancels its worker, waits until the helper is retired,
    /// then forgets the session.
    ///
    /// # Errors
    /// Reports joined helper retirement failure; unknown stops are idempotent.
    pub async fn stop(&self, id: Uuid) -> Result<(), PluginError> {
        let (metadata, worker) = {
            let mut state = self.0.state.lock().map_err(|_| PluginError::Rejected)?;
            state.snapshot = None;
            let Some(prepared) = state.prepared.get_mut(&id) else {
                return Ok(());
            };
            prepared.stopping = true;
            if let Some(worker) = &prepared.worker {
                worker.cancel();
            }
            (prepared.metadata.clone(), prepared.worker.clone())
        };
        if let Some(worker) = worker {
            worker.retire().await?;
        }
        let mut state = self.0.state.lock().map_err(|_| PluginError::Rejected)?;
        // Duplicate stop callers may finish after another caller has removed
        // the old record and trusted preparation has reused the UUID.
        if state
            .prepared
            .get(&id)
            .is_some_and(|record| Arc::ptr_eq(&record.metadata, &metadata))
        {
            state.prepared.remove(&id);
        }
        Ok(())
    }
    /// Status JSON: enabled flag and counts, plus the size and sequence of
    /// session `id` when given (an error if that session is unknown).
    fn status_value(&self, id: Option<Uuid>) -> Result<Value, PluginError> {
        let state = self.0.state.lock().map_err(|_| PluginError::Rejected)?;
        let active = state
            .prepared
            .values()
            .filter(|record| {
                record
                    .worker
                    .as_ref()
                    .is_some_and(|worker| !worker.finished())
            })
            .count();
        let mut value = json!({"enabled":state.enabled,"prepared_count":state.prepared.len(),"active_work":active});
        if let Some(id) = id {
            let record = state.prepared.get(&id).ok_or(PluginError::Rejected)?;
            value["session_id"] = json!(id);
            value["size"] = json!(
                record
                    .metadata
                    .start
                    .lock()
                    .map_err(|_| PluginError::Rejected)?
                    .size
            );
            value["sequence"] = json!(record.metadata.sequence.load(Ordering::Acquire));
        }
        Ok(value)
    }
    /// Starts a short-lived helper, sends one bounded command body, returns its
    /// JSON answer, and retires the helper.
    ///
    /// One send-and-reply budget of 3 seconds covers everything. Only one such
    /// helper may run at a time; a second request is refused.
    async fn idle_request(&self, kind: Kind, body: Vec<u8>) -> Result<Value, PluginError> {
        let worker = {
            let mut state = self.0.state.lock().map_err(|_| PluginError::Rejected)?;
            if !state.enabled
                || state
                    .inventory
                    .as_ref()
                    .is_some_and(|worker| !worker.finished())
            {
                return Err(PluginError::Rejected);
            }
            let (stop, mut cancelled) = watch::channel(false);
            let config = self.0.config.clone();
            let task = tokio::spawn(async move {
                if *cancelled.borrow() {
                    return Outcome::failed(Ok(()));
                }
                let mut helper = match Helper::start(&config, &mut cancelled).await {
                    Ok(helper) => helper,
                    Err(error) => return Outcome::failed(error.cleanup()),
                };
                let result = tokio::select! { biased;
                    _ = cancelled.changed() => Err(PluginError::Rejected),
                    // A solicited response has one send+reply budget, including
                    // silence before the first byte. Idle capture receives keep
                    // their existing partial-frame-only deadline.
                    result = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                        helper.send(kind, &body).await?;
                        let (reply, body) = helper.receive().await?;
                        if reply == Kind::Error { return Err(std::io::ErrorKind::PermissionDenied.into()); }
                        serde_json::from_slice(&body).map_err(std::io::Error::other)
                    }) => result.map_err(|_| PluginError::Rejected).and_then(|result| result.map_err(|_| PluginError::Rejected)),
                };
                let cleanup = helper.stop().await.map_err(|_| PluginError::Rejected);
                Outcome {
                    output: result,
                    cleanup,
                }
            });
            let worker = Worker::new(stop, None, None, task);
            state.inventory = Some(worker.clone());
            worker
        };
        let wait = Wait(worker);
        wait.0.join().await
    }
    /// Returns one page of the window inventory. Without a cursor it takes a
    /// fresh inventory from a helper and returns its first page; with a cursor it
    /// returns the next page of the current snapshot, if the cursor is valid.
    ///
    /// The helper is told which app icons this source already holds, so it
    /// renders only new ones; their bytes go to the icon store, and the rows
    /// carry just each icon's hash (#146).
    async fn windows(&self, cursor: Option<String>) -> Result<Value, PluginError> {
        if let Some(cursor) = cursor {
            let mut state = self.0.state.lock().map_err(|_| PluginError::Rejected)?;
            if !state.enabled {
                return Err(PluginError::Rejected);
            }
            let snapshot = state.snapshot.as_mut().ok_or(PluginError::Rejected)?;
            if !snapshot.accepts(&cursor) {
                return Err(PluginError::Rejected);
            }
            return snapshot.page();
        }
        let body = list_request(
            &self
                .0
                .state
                .lock()
                .map_err(|_| PluginError::Rejected)?
                .icons,
        )?;
        let mut inventory = self.idle_request(Kind::List, body).await?;
        let mut state = self.0.state.lock().map_err(|_| PluginError::Rejected)?;
        if !state.enabled {
            return Err(PluginError::Rejected);
        }
        state.icons.absorb(&mut inventory);
        let mut snapshot = Snapshot::new(inventory)?;
        let page = snapshot.page()?;
        state.snapshot = Some(snapshot);
        Ok(page)
    }
    /// Reads the capture clock. Asks the running worker of session `id` (or any
    /// running one when no id is given); if none is running, asks a short-lived
    /// helper instead. A latched Screen Recording refusal is returned directly.
    ///
    /// An input refused for want of Accessibility (#615) is re-checked against the
    /// live helper: its status reports `input.accessibility` without a prompt, and a
    /// grant made since clears the refusal, so the open window takes control again
    /// without a new stream. While the helper still says no, or no worker is
    /// running, the named refusal is returned so the view-only window can explain it.
    ///
    /// A live helper can keep saying no after the grant, because macOS answers it from
    /// what it learned at launch (#580). So while it says no, a short-lived helper is
    /// asked as well, paced by [`FreshCheck`]; when that one says yes, the live helper
    /// is retired and the server's lane reconnect starts a new one for this session.
    async fn clock(&self, id: Option<Uuid>) -> Result<Value, PluginError> {
        let refused =
            |permission: &str| json!({"state": "permission_missing", "permission": permission});
        let (sender, input_refused) = {
            let state = self.0.state.lock().map_err(|_| PluginError::Rejected)?;
            if !state.enabled {
                return Err(PluginError::Rejected);
            }
            let prepared = id.and_then(|id| state.prepared.get(&id));
            if let Some(permission) =
                prepared.and_then(|prepared| prepared.metadata.missing_permission())
            {
                return Ok(refused(permission));
            }
            let input_refused = prepared
                .filter(|prepared| prepared.metadata.input_refused())
                .map(|prepared| Arc::clone(&prepared.metadata));
            let sender_for = |record: &Prepared| {
                record
                    .worker
                    .as_ref()
                    .filter(|worker| !record.stopping && !worker.finished())
                    .and_then(|worker| {
                        worker
                            .control
                            .clone()
                            .map(|sender| (worker.clone(), sender))
                    })
            };
            let sender = match id {
                Some(_) => match prepared.and_then(sender_for) {
                    Some(sender) => Some(sender),
                    None if input_refused.is_some() => return Ok(refused("accessibility")),
                    None => return Err(PluginError::Rejected),
                },
                None => state.prepared.values().find_map(sender_for),
            };
            (sender, input_refused)
        };
        let Some((worker, sender)) = sender else {
            return self.idle_request(Kind::Status, b"{}".to_vec()).await;
        };
        let (reply, result) = oneshot::channel();
        sender
            .send(Control {
                kind: Kind::Status,
                reply: Some(reply),
            })
            .await
            .map_err(|_| PluginError::Rejected)?;
        let Ok(reply) = result.await else {
            // A closed reply means the pump is retiring. Report failure only
            // after native cleanup joins, so callers cannot outlive the helper.
            worker.retire().await?;
            return Err(PluginError::Rejected);
        };
        let Some(metadata) = input_refused else {
            return reply;
        };
        let now = tokio::time::Instant::now();
        match recheck_refused(&metadata, reply?, now, || {
            self.idle_request(Kind::Status, b"{}".to_vec())
        })
        .await
        {
            Recheck::Allowed(value) => Ok(value),
            Recheck::Refused => Ok(refused("accessibility")),
            Recheck::RetireHelper => {
                // Cancelling releases the lane; the server reconnects it, and attaching to a
                // finished worker starts a new helper that sees the grant.
                worker.cancel();
                Ok(refused("accessibility"))
            }
        }
    }
    /// Decodes and runs one `desktop.*` source action, returning its JSON result.
    async fn execute(&self, action: &str, input: &[u8]) -> Result<Value, PluginError> {
        match source_request::decode(action, input)? {
            SourceRequest::Enabled(enabled) => {
                self.set_enabled(enabled)
                    .await
                    .map_err(|_| PluginError::Rejected)?;
                self.status_value(None)
            }
            SourceRequest::Status(id) => self.status_value(id),
            SourceRequest::Start {
                session_id,
                start,
                sequence_floor,
                resume,
            } => self.prepare_capture(session_id, start, sequence_floor, resume),
            SourceRequest::Stop(id) => {
                self.stop(id).await?;
                Ok(json!({"session_id":id,"stopped":true}))
            }
            SourceRequest::Windows(cursor) => self.windows(cursor).await,
            SourceRequest::Clock(id) => self.clock(id).await,
            SourceRequest::Icon { sha256, offset } => {
                let mut state = self.0.state.lock().map_err(|_| PluginError::Rejected)?;
                if !state.enabled {
                    return Err(PluginError::Rejected);
                }
                state
                    .icons
                    .chunk(&sha256, offset)
                    .ok_or(PluginError::Rejected)
            }
        }
    }
    /// Joins a finished worker before a replacement may create a new helper.
    /// A live worker can take a replacement lane without restarting capture.
    async fn retire_previous(&self, id: Uuid) -> Result<(), ()> {
        let previous = self
            .0
            .state
            .lock()
            .map_err(|_| ())?
            .prepared
            .get(&id)
            .ok_or(())?
            .worker
            .clone();
        // Completion alone does not prove the owned process group retired.
        // Preserve a failed cleanup as an admission fence until joined stop/off.
        if let Some(previous) = previous.filter(|worker| worker.finished()) {
            previous.retire().await.map_err(|_| ())?;
        }
        Ok(())
    }
    /// Serves one data lane: checks the lane and its opening `Attach` packet,
    /// then attaches it to the prepared capture until this lane ends.
    ///
    /// The lane is retired and an error returned for a wrong stream definition,
    /// a malformed or trailing-bytes opening, a datagram request on a lane
    /// without datagrams, an unknown or stopping session, a disabled bridge, or a
    /// session with an active lane.
    async fn serve_leg(
        &self,
        definition: &'static WireStreamDef,
        opening: Bytes,
        lane: Arc<dyn WireLane>,
    ) -> Result<(), ()> {
        definition.validate().map_err(|_| ())?;
        if definition.capability != WIRE.capability {
            lane.retire();
            return Err(());
        }
        let decoded = decode_frame(&opening).map_err(|_| ())?;
        if decoded.wire_len != opening.len() {
            lane.retire();
            return Err(());
        }
        let Frame::Desktop(Message::NativeAttach {
            session_id,
            delivery,
            attachment_id,
        }) = decoded.frame
        else {
            lane.retire();
            return Err(());
        };
        if delivery == Delivery::Datagram && lane.datagrams().is_none() {
            lane.retire();
            return Err(());
        }
        let id = Uuid::from_bytes(*session_id);
        self.retire_previous(id).await?;
        self.attach_capture(id, lane, delivery, *attachment_id)?
            .await
            .map_err(|_| ())?
    }

    /// Offers a lane after the asynchronous cleanup check. Another caller
    /// can finish or join the previous worker before this lock is taken.
    fn attach_capture(
        &self,
        id: Uuid,
        lane: Arc<dyn WireLane>,
        delivery: Delivery,
        attachment_id: [u8; 16],
    ) -> Result<oneshot::Receiver<Result<(), ()>>, ()> {
        let mut state = self.0.state.lock().map_err(|_| ())?;
        if !state.enabled
            || state
                .native_caps
                .is_some_and(|caps| caps & WIRE.capability == 0)
        {
            return Err(());
        }
        let record = state.prepared.get_mut(&id).ok_or(())?;
        if record.stopping || record.metadata.gone.load(Ordering::Acquire) {
            return Err(());
        }
        if let Some(worker) = &record.worker
            && !worker.finished()
        {
            worker.attach(lane, delivery, attachment_id)
        } else {
            // Check the worker still in this record. A concurrent caller
            // may have joined it after our early check, with a failed cleanup.
            if record
                .worker
                .as_ref()
                .is_some_and(|worker| !worker.cleanup_confirmed())
            {
                return Err(());
            }
            let (stop, cancelled) = watch::channel(false);
            let (commands, requests) = mpsc::channel(4);
            let (attachment, incoming) = mpsc::channel(1);
            let config = self.0.config.clone();
            let metadata = record.metadata.clone();
            let repair = commands.clone();
            let task = tokio::spawn(async move {
                crate::source_worker::run(
                    config,
                    crate::source_worker::Capture {
                        id,
                        metadata,
                        incoming,
                        cancelled,
                        requests,
                        repair,
                    },
                )
                .await
            });
            let worker = Worker::new(stop, Some(attachment), Some(commands), task);
            let finished = worker.attach(lane, delivery, attachment_id);
            record.worker = Some(worker);
            finished
        }
    }
}
impl AgentPlugin for SourceBridge {
    /// Records what the relay supports. Link loss closes its lanes. The capture
    /// worker releases their input and can take a new lane during its grace period.
    ///
    /// When the server offers desktop lanes on this connection, the source also
    /// switches itself on (#146, D349): the server advertises the capability
    /// only when it was built with app windows, this plugin is registered only on
    /// macOS, and nothing else ever sent `desktop.up`, so a Mac host could list
    /// windows but never start one. It is never switched off here: a link that
    /// drops reports 0 and must keep prepared sessions for the next link, and
    /// `desktop.down` stays the explicit way to turn capture off. The switch is
    /// skipped while an explicit `desktop.up`/`desktop.down` holds the lifecycle
    /// lock or an old cleanup is unjoined; the next link tries again.
    fn transport_capabilities(&mut self, capabilities: u64) {
        if capabilities & WIRE.capability != 0
            && let Ok(_lifecycle) = self.0.lifecycle.try_lock()
            && let Ok(mut state) = self.0.state.lock()
            && !state.enabled
            && !state.explicitly_disabled
            && !state.prepared.values().any(|record| record.stopping)
        {
            state.enabled = true;
        }
        if let Ok(mut state) = self.0.state.lock() {
            state.native_caps = Some(capabilities);
        }
    }
    fn descriptor(&self) -> &'static PluginDescriptor {
        &DESCRIPTOR
    }
    /// Always refused: every action here may wait on a helper, so they are all
    /// served by `call_async`.
    fn call(&mut self, _: &str, _: &[u8]) -> Result<Vec<u8>, PluginError> {
        Err(PluginError::Rejected)
    }
    /// Runs a source action. Returns `None` for actions this plugin does not
    /// declare. A reply over the action size limit is an error.
    fn call_async(
        &mut self,
        action: &str,
        input: &[u8],
    ) -> Option<Operation<'static, Result<ActionReply, PluginError>>> {
        if !DESCRIPTOR
            .actions
            .iter()
            .any(|definition| definition.id == action)
        {
            return None;
        }
        let bridge = self.clone();
        let action = action.to_owned();
        let input = input.to_vec();
        Some(Box::pin(async move {
            let value = bridge.execute(&action, &input).await?;
            let json = serde_json::to_vec(&value).map_err(|_| PluginError::Rejected)?;
            if json.len() > MAX_ACTION_BYTES {
                return Err(PluginError::MessageTooLarge);
            }
            Ok(ActionReply {
                json,
                after_write: None,
            })
        }))
    }
    fn wire_provider(&self) -> Option<Arc<dyn WireProvider>> {
        Some(Arc::new(self.clone()))
    }
}
impl WireProvider for SourceBridge {
    /// Serves a lane the server opened; see `serve_leg`. The lane is retired
    /// when this future ends or is dropped.
    fn serve(
        &self,
        definition: &'static WireStreamDef,
        opening: Bytes,
        lane: Arc<dyn WireLane>,
    ) -> Operation<'static, Result<(), ()>> {
        let bridge = self.clone();
        let lease = WireLease(lane);
        Box::pin(async move { bridge.serve_leg(definition, opening, lease.0.clone()).await })
    }
}
impl ComponentPlugin for SourceBridge {
    /// The static description of the source plugin.
    fn descriptor(&self) -> &'static PluginDescriptor {
        &DESCRIPTOR
    }
    /// `On` when enabled; when disabled, `Stopping` while workers are still
    /// ending and `Off` once none remain. `active_work` counts running workers.
    fn status(&self) -> PluginStatus {
        let Ok(state) = self.0.state.lock() else {
            return PluginStatus {
                state: PluginState::Stopping,
                active_work: 0,
            };
        };
        let active_work = state
            .prepared
            .values()
            .filter(|record| {
                record
                    .worker
                    .as_ref()
                    .is_some_and(|worker| !worker.finished())
            })
            .count()
            + usize::from(
                state
                    .inventory
                    .as_ref()
                    .is_some_and(|worker| !worker.finished()),
            );
        PluginStatus {
            state: if state.enabled {
                PluginState::On
            } else if active_work == 0 {
                PluginState::Off
            } else {
                PluginState::Stopping
            },
            active_work,
        }
    }
    /// Switches the source on or off.
    ///
    /// Enabling is refused (and leaves it off) while an earlier cleanup is still
    /// unjoined. Disabling cancels every worker, waits for each helper to be
    /// retired, and then forgets all prepared sessions; if any cleanup fails the
    /// error is returned and the sessions stay marked as stopping.
    fn set_enabled(&self, enabled: bool) -> PluginOperation<'_, ()> {
        Box::pin(async move {
            let _lifecycle = self.0.lifecycle.lock().await;
            let workers = {
                let mut state = self
                    .0
                    .state
                    .lock()
                    .map_err(|_| "Desktop source state is unavailable.")?;
                state.enabled = enabled;
                if enabled {
                    if state.prepared.values().any(|record| record.stopping) {
                        state.enabled = false;
                        return Err("Join desktop source cleanup before enabling it again.");
                    }
                    state.explicitly_disabled = false;
                    return Ok(());
                }
                state.explicitly_disabled = true;
                state.snapshot = None;
                let mut workers = Vec::new();
                for record in state.prepared.values_mut() {
                    record.stopping = true;
                    if let Some(worker) = &record.worker {
                        worker.cancel();
                        workers.push(worker.clone());
                    }
                }
                if let Some(worker) = &state.inventory {
                    worker.cancel();
                    workers.push(worker.clone());
                }
                workers
            };
            for worker in workers {
                worker
                    .retire()
                    .await
                    .map_err(|_| "Desktop source cleanup failed.")?;
            }
            let mut state = self
                .0
                .state
                .lock()
                .map_err(|_| "Desktop source state is unavailable.")?;
            state.prepared.clear();
            state.inventory = None;
            Ok(())
        })
    }
}
impl Drop for State {
    fn drop(&mut self) {
        for record in self.prepared.values() {
            if let Some(worker) = &record.worker {
                worker.cancel();
            }
        }
        if let Some(worker) = &self.inventory {
            worker.cancel();
        }
    }
}
#[cfg(test)]
#[path = "source_tests.rs"]
mod tests;
