//! Owns admitted app-window sessions independently of browser logins and joins captures on feature disable [D104,D198,D208,D232].
//!
//! [`DesktopServer`] is the server-side plugin for desktop streaming. It does
//! three jobs:
//!
//! - Answers the `desktop.*` actions a browser sends over its plugin socket:
//!   list windows (paging through the host's inventory), start, stop, status and
//!   clock, plus taking control of a stream and choosing parameter sets.
//! - Owns every admitted capture session. Each `start` spawns one worker task
//!   that asks the infraternal agent on the chosen host to prepare the source,
//!   then keeps a data lane open to it (reconnecting after a failure) and relays
//!   video and input through `crate::relay`. A session belongs to its host and
//!   owner, not to the browser login that started it, so reloading the page does
//!   not end it.
//! - Serves viewers. A browser attaches to a session on a numbered stream of its
//!   socket; a per-stream task forwards the newest frame, and passes input, size
//!   changes and keyframe repairs back to the session.
//!
//! Disabling the feature, or stopping the server, closes every session and waits
//! for each worker to finish native cleanup. A start that is cancelled half-way
//! withdraws its session at once; the worker still finishes retirement.
use crate::{
    app_icons::{ICON_CHUNK_BYTES, MAX_ICON_PNG_BYTES, content_hash, valid_hash, valid_png},
    protocol::Start,
    registry::Registry,
    server_manifest::DESCRIPTOR,
    session::{AccessRules, Error, Session, SessionId},
};
use bytes::Bytes;
use infraternal_plugin_api::{
    Operation, Plugin, PluginDescriptor, ReplySender, SocketHost, SubscriptionRegistry,
    streams::NodeHost,
};
use infraternal_protocol::{
    Frame, decode_muxed_frame,
    desktop::{Delivery, EndReason, Message},
    encode_frame_into, encode_muxed_frame_into,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::{JoinHandle, JoinSet},
};

/// The binary stream definition used for desktop data lanes; see `crate::wire`.
pub use crate::wire::WIRE;

/// Access rules backed by the enrolled host: only the host's owner may view or
/// control, and only while the host still permits access.
// The current enrolled-host authority is owner-only, matching terminal host
// selection. Each viewer separately retains its own login projection in Session.
// Host revocation withdraws this shared admission without per-frame SQLite reads.
struct HostAccessRules(Arc<dyn NodeHost>);
impl AccessRules for HostAccessRules {
    fn may_view(&self, user: &str, host: &str, owner: &str) -> bool {
        user == owner && owner == self.0.owner_id() && host == self.0.id() && self.0.permits()
    }
    fn may_control(&self, user: &str, host: &str, owner: &str) -> bool {
        self.may_view(user, host, owner)
    }
    fn authorized_view<'a>(
        &'a self,
        user: &'a str,
        host: &'a str,
        owner: &'a str,
        operation: Operation<'a, Result<(), ()>>,
    ) -> Operation<'a, Result<(), ()>> {
        if self.may_view(user, host, owner) {
            self.0.authorized(operation)
        } else {
            Box::pin(async { Err(()) })
        }
    }
}
/// Everything the server keeps for one live session.
struct Record {
    session: Arc<Session>,
    /// The host the capture runs on; checked again on stop and status calls.
    host: Arc<dyn NodeHost>,
    worker: Arc<Worker>,
}
/// The task that prepares, runs and retires one session's source.
///
/// Keep the join handle in shared state while awaiting it. Cancelling a stop
/// or feature switch then leaves the same worker available to the next join.
struct Worker {
    /// `None` once the worker has been joined.
    handle: tokio::sync::Mutex<Option<JoinHandle<Result<(), Error>>>>,
    /// True once the source was retired successfully on the host. A worker whose
    /// retirement failed stays in the table so a later stop can retry it.
    retired: Arc<AtomicBool>,
}
impl Worker {
    /// True when the worker has ended and its source is confirmed retired, so the
    /// record can be dropped and its slot reused. Never blocks.
    fn finished(&self) -> bool {
        self.retired.load(Ordering::Acquire)
            && self
                .handle
                .try_lock()
                .is_ok_and(|handle| handle.as_ref().is_none_or(JoinHandle::is_finished))
    }
    /// Waits for the worker to end and returns its retirement result.
    ///
    /// Safe to call repeatedly and from several places: if the worker is already
    /// joined but retirement had failed, it asks the host to stop the source
    /// again; if retirement already succeeded it returns `Ok` immediately.
    async fn join(&self, host: &dyn NodeHost, id: SessionId) -> Result<(), Error> {
        let mut handle = self.handle.lock().await;
        let result = match handle.as_mut() {
            Some(worker) => worker
                .await
                .map_err(|_| Error::Unavailable)
                .and_then(|result| result),
            // A completed worker can still owe native retirement. Serialize
            // owner retry and disable through this same cancellation-safe lock.
            None if self.retired.load(Ordering::Acquire) => return Ok(()),
            None => stop_source(host, id).await,
        };
        handle.take();
        self.retired.store(result.is_ok(), Ordering::Release);
        result
    }
}
/// Mutable server state, behind one mutex that is never held across an `await`.
struct State {
    /// Whether the feature is switched on; sessions can only start while it is.
    enabled: bool,
    /// Maximum number of sessions, counting ones still shutting down.
    limit: usize,
    records: HashMap<SessionId, Record>,
    /// Recent native closures, bounded independently of live capture capacity.
    closed_windows: VecDeque<(SessionId, Arc<dyn NodeHost>, EndReason)>,
}
/// The desktop plugin for the server. Cloning is cheap and shares all state.
///
/// Construction has no worker, helper connection, listener or timer.
#[derive(Clone)]
pub struct DesktopServer {
    /// Lookup of sessions that viewers can attach to.
    registry: Arc<Registry>,
    state: Arc<Mutex<State>>,
}
impl DesktopServer {
    /// Creates a disabled server that allows up to `limit` sessions at once.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            registry: Arc::new(Registry::new(limit)),
            state: Arc::new(Mutex::new(State {
                enabled: false,
                limit,
                records: HashMap::new(),
                closed_windows: VecDeque::new(),
            })),
        }
    }
    /// Starts a capture session on `host` and returns its id once the host has
    /// prepared the source.
    ///
    /// Server-generated identities are prepared by an authorized start action; Attach
    /// is solely a lookup and can never cause capture on an unknown identity.
    /// The id is random and chosen here, and the host must echo it back. If the
    /// caller drops this future before it finishes, the session is withdrawn
    /// at once and the worker still retires the source in the background.
    /// # Errors
    /// Refuses disabled state, host admission, invalid geometry or helper failure.
    pub async fn start(
        &self,
        host: Arc<dyn NodeHost>,
        start: Start,
        mode: Delivery,
    ) -> Result<SessionId, Error> {
        let start_json = serde_json::to_vec(&start).map_err(|_| Error::Invalid)?;
        crate::protocol::validate_command(crate::protocol::Kind::Start, &start_json)
            .map_err(|_| Error::Invalid)?;
        if !host.permits() {
            return Err(Error::Forbidden);
        }
        if !self.state.lock().map_err(|_| Error::Unavailable)?.enabled {
            return Err(Error::Unavailable);
        }
        let id = *uuid::Uuid::new_v4().as_bytes();
        let input =
            serde_json::to_vec(&json!({"session_id":uuid::Uuid::from_bytes(id),"start":start}))
                .map_err(|_| Error::Invalid)?;
        let (session, commands) = Session::new(
            id,
            host.id().to_owned(),
            host.owner_id().to_owned(),
            Arc::new(HostAccessRules(host.clone())),
        );
        let (prepared, result) = tokio::sync::oneshot::channel();
        {
            let mut state = self.state.lock().map_err(|_| Error::Unavailable)?;
            if !state.enabled || !host.permits() {
                return Err(Error::Unavailable);
            }
            // Finished closures lose their capture slot but keep a bounded
            // receipt for viewers returning on a new socket.
            let mut closed = std::mem::take(&mut state.closed_windows);
            let limit = state.limit;
            state.records.retain(|id, record| {
                if !record.worker.finished() {
                    return true;
                }
                if let Some(reason) = record.session.end_reason().filter(|_| limit != 0) {
                    if closed.len() == limit {
                        closed.pop_front();
                    }
                    closed.push_back((*id, record.host.clone(), reason));
                }
                false
            });
            state.closed_windows = closed;
            // Attachment withdrawal is immediate, but native cleanup may still
            // be running. Keep its resource reservation until the worker ends.
            if state.records.len() >= state.limit {
                return Err(Error::Limit);
            }
            self.registry.insert(session.clone())?;
            let worker_session = session.clone();
            let worker_host = host.clone();
            let registry = self.registry.clone();
            let retired = Arc::new(AtomicBool::new(false));
            let retirement = retired.clone();
            let worker = tokio::spawn(async move {
                let mut stopped = worker_session.stopped();
                let preparation = tokio::select! { biased;
                    () = async {
                        // A close can precede this worker's first poll. Watching
                        // only changes would miss that already-published state.
                        if !*stopped.borrow_and_update() {
                            let _ = stopped.changed().await;
                        }
                    } => Err(Error::Unavailable),
                    response = tokio::time::timeout(Duration::from_secs(5), worker_host.call("desktop.source.start", &input)) => {
                        response.map_err(|_| Error::Unavailable).and_then(|value| value.map_err(|()| Error::Unavailable))
                            .and_then(|bytes| prepared_capture(&bytes, id))
                            .and_then(|state| match state {
                                PreparedCapture::Ready => Ok(()),
                                PreparedCapture::Gone(_) | PreparedCapture::PermissionMissing | PreparedCapture::Withdrawn => {
                                    Err(Error::Unavailable)
                                }
                            })
                    },
                };
                let ready = preparation.is_ok();
                let _ = prepared.send(preparation);
                let outcome = if ready {
                    capture(worker_session.clone(), worker_host, mode, commands, input).await
                } else {
                    worker_session.close();
                    stop_source(worker_host.as_ref(), id).await
                };
                let _ = registry.remove(&id);
                retirement.store(outcome.is_ok(), Ordering::Release);
                outcome
            });
            state.records.insert(
                id,
                Record {
                    session,
                    host,
                    worker: Arc::new(Worker {
                        handle: tokio::sync::Mutex::new(Some(worker)),
                        retired,
                    }),
                },
            );
        }
        // Cancelled start withdraws its session synchronously. The tracked
        // producer performs native retirement; disable joins the same worker,
        // including a preparation whose acknowledgement never arrives.
        let mut rollback = Preparation {
            registry: self.registry.clone(),
            id,
            armed: true,
        };
        result.await.map_err(|_| Error::Unavailable)??;
        let state = self.state.lock().map_err(|_| Error::Unavailable)?;
        if !state.enabled
            || !state
                .records
                .get(&id)
                .is_some_and(|record| record.host.permits())
        {
            return Err(Error::Unavailable);
        }
        rollback.armed = false;
        Ok(id)
    }
    /// Stops session `id` for `user` and waits until its source is retired.
    ///
    /// Stop requires the session's immutable owning host and current admission.
    /// Calling it again, or concurrently, joins the same worker.
    /// # Errors
    /// Refuses unknown sessions, another owner or a failed native retirement.
    pub async fn stop(&self, id: SessionId, user: &str) -> Result<(), Error> {
        let (worker, host) = {
            let state = self.state.lock().map_err(|_| Error::Unavailable)?;
            let record = state.records.get(&id).ok_or(Error::Unavailable)?;
            if record.host.owner_id() != user || !record.host.permits() {
                return Err(Error::Forbidden);
            }
            // Closing is idempotent; concurrent or retried stops join the same
            // tracked worker rather than detaching an in-progress retirement.
            record.session.close();
            let _ = self.registry.remove(&id);
            (record.worker.clone(), record.host.clone())
        };
        worker.join(host.as_ref(), id).await?;
        self.state
            .lock()
            .map_err(|_| Error::Unavailable)?
            .records
            .remove(&id);
        Ok(())
    }
    /// Attaches the socket's user to a session as a viewer.
    ///
    /// Attach is fail-closed and retains the originating viewer's login lease.
    /// # Errors
    /// Refuses unknown sessions and current view access rule or login failures.
    pub fn attach(
        &self,
        id: &SessionId,
        host: &dyn SocketHost,
    ) -> Result<crate::session::Viewer, Error> {
        self.registry
            .attach_authorized(id, host.user_id().to_owned(), host.authority())
    }
    /// Reads a terminal reason only for the live owner of the original capture.
    fn end_reason_for(&self, id: &SessionId, socket: &dyn SocketHost) -> Option<EndReason> {
        if !socket.authority().permits() {
            return None;
        }
        let Ok(state) = self.state.lock() else {
            return None;
        };
        let owns = |node: &dyn NodeHost| node.owner_id() == socket.user_id() && node.permits();
        state
            .records
            .get(id)
            .filter(|record| owns(record.host.as_ref()))
            .and_then(|record| record.session.end_reason())
            .or_else(|| {
                state
                    .closed_windows
                    .iter()
                    .find(|(closed, node, _)| closed == id && owns(node.as_ref()))
                    .map(|(.., reason)| *reason)
            })
    }
    /// Runs one browser action and returns its JSON result.
    ///
    /// - `desktop.windows`: asks the host for its window list page by page and
    ///   joins the pages. Fails if the total grows too large, a cursor repeats,
    ///   or there are over 256 pages.
    /// - `desktop.session.start`: starts a session (delivery `reliable` or
    ///   `datagram`) and returns its id.
    /// - `desktop.session.stop`: stops one.
    /// - `desktop.session.status` / `desktop.session.clock`: forwards the query to
    ///   the host that owns the session, after checking the caller owns it.
    ///
    /// Any other action is invalid (control and parameter changes are handled by
    /// the socket, which knows the attached viewer).
    async fn execute(
        &self,
        host: &dyn SocketHost,
        action: &str,
        input: &[u8],
    ) -> Result<Value, Error> {
        match action {
            "desktop.windows" => Self::list_windows(host, input).await,
            "desktop.icon" => Self::fetch_icon(host, input).await,
            "desktop.session.start" => {
                let input: StartInput = parse(input)?;
                let node = host.node(&input.host_id).await.ok_or(Error::Forbidden)?;
                let mode = match input.delivery.as_str() {
                    "reliable" => Delivery::Reliable,
                    "datagram" => Delivery::Datagram,
                    _ => return Err(Error::Invalid),
                };
                let id = self.start(node, input.start, mode).await?;
                Ok(json!({"session_id":uuid::Uuid::from_bytes(id)}))
            }
            "desktop.session.stop" => {
                let input: SessionInput = parse(input)?;
                self.stop(*input.session_id.as_bytes(), host.user_id())
                    .await?;
                Ok(json!({"stopped":true}))
            }
            "desktop.session.status" | "desktop.session.clock" => {
                let input: SessionInput = parse(input)?;
                let node = {
                    let state = self.state.lock().map_err(|_| Error::Unavailable)?;
                    let record = state
                        .records
                        .get(input.session_id.as_bytes())
                        .ok_or(Error::Unavailable)?;
                    if record.host.owner_id() != host.user_id() || !record.host.permits() {
                        return Err(Error::Forbidden);
                    }
                    record.host.clone()
                };
                let input = serde_json::to_vec(&json!({"session_id":input.session_id}))
                    .map_err(|_| Error::Invalid)?;
                let action = if action.ends_with("clock") {
                    "desktop.source.clock"
                } else {
                    "desktop.source.status"
                };
                let bytes = node
                    .call(action, &input)
                    .await
                    .map_err(|()| Error::Unavailable)?;
                serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)
            }
            // Control is bound to this socket's attached viewer, never to an
            // arbitrary UUID. The viewer adapter owns that lease and operation.
            _ => Err(Error::Invalid),
        }
    }

    /// Joins a host's bounded window inventory pages into one browser reply.
    async fn list_windows(host: &dyn SocketHost, input: &[u8]) -> Result<Value, Error> {
        let input: HostInput = parse(input)?;
        let node = host.node(&input.host_id).await.ok_or(Error::Forbidden)?;
        let mut inventory: Option<Value> = None;
        let mut cursor: Option<String> = None;
        let mut seen = std::collections::HashSet::new();
        loop {
            let input = cursor.as_ref().map_or_else(
                || b"{}".to_vec(),
                |cursor| serde_json::to_vec(&json!({"cursor":cursor})).unwrap_or_default(),
            );
            let bytes = node
                .call("desktop.source.windows", &input)
                .await
                .map_err(|()| Error::Unavailable)?;
            let mut page: InventoryPage =
                serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
            let windows = page
                .inventory
                .get_mut("windows")
                .and_then(Value::as_array_mut)
                .ok_or(Error::Invalid)?;
            if let Some(inventory) = inventory.as_mut() {
                inventory
                    .get_mut("windows")
                    .and_then(Value::as_array_mut)
                    .ok_or(Error::Invalid)?
                    .append(windows);
            } else {
                inventory = Some(page.inventory);
            }
            if serde_json::to_vec(&inventory)
                .map_err(|_| Error::Invalid)?
                .len()
                > crate::protocol::MAX_CONTROL - 1024
            {
                return Err(Error::Limit);
            }
            cursor = page.cursor;
            if let Some(cursor) = &cursor {
                if !seen.insert(cursor.clone()) || seen.len() > 256 {
                    return Err(Error::Invalid);
                }
            } else {
                return inventory.ok_or(Error::Invalid);
            }
        }
    }

    /// Reads one app icon from a host by its content hash and returns it whole
    /// as `{"png": <base64>}` (#146, D349).
    ///
    /// The host answers in pieces of at most 4 KiB, so each piece fits the
    /// action limit. The host is untrusted: every piece must agree on one total
    /// of at most 16 KiB and arrive at the expected offset with the expected
    /// length, the joined bytes must hash to the name the browser asked for, and
    /// they must pass the PNG check. Anything else is `Invalid`, and the browser
    /// keeps the letter tile.
    async fn fetch_icon(host: &dyn SocketHost, input: &[u8]) -> Result<Value, Error> {
        use base64::Engine;
        let input: IconInput = parse(input)?;
        if !valid_hash(&input.sha256) {
            return Err(Error::Invalid);
        }
        let node = host.node(&input.host_id).await.ok_or(Error::Forbidden)?;
        let mut png: Vec<u8> = Vec::with_capacity(MAX_ICON_PNG_BYTES);
        let mut total = None;
        while total.is_none_or(|total| png.len() < total) {
            let request = serde_json::to_vec(&json!({"sha256":input.sha256,"offset":png.len()}))
                .map_err(|_| Error::Invalid)?;
            let bytes = node
                .call("desktop.source.icon", &request)
                .await
                .map_err(|()| Error::Unavailable)?;
            let piece: IconPiece = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
            if piece.total == 0
                || piece.total > MAX_ICON_PNG_BYTES
                || total.is_some_and(|total| total != piece.total)
                || piece.data.len() > ICON_CHUNK_BYTES.div_ceil(3) * 4
            {
                return Err(Error::Invalid);
            }
            total = Some(piece.total);
            let data = base64::engine::general_purpose::STANDARD
                .decode(piece.data)
                .map_err(|_| Error::Invalid)?;
            if data.len() != ICON_CHUNK_BYTES.min(piece.total - png.len()) {
                return Err(Error::Invalid);
            }
            png.extend_from_slice(&data);
        }
        if content_hash(&png) != input.sha256 || !valid_png(&png) {
            return Err(Error::Invalid);
        }
        Ok(json!({"png": base64::engine::general_purpose::STANDARD.encode(&png)}))
    }
}
impl Plugin for DesktopServer {
    /// The static description of the desktop server plugin.
    fn descriptor(&self) -> &'static PluginDescriptor {
        &DESCRIPTOR
    }
    /// Switches the feature on or off. Turning it off makes the registry refuse
    /// new attachments; running sessions are closed later by `stopped`.
    fn configure(&self, enabled: bool) {
        if let Ok(mut state) = self.state.lock() {
            state.enabled = enabled;
            let _ = self.registry.set_enabled(enabled);
        }
    }
    /// Waits for every session worker to finish its native cleanup, then drops
    /// the finished records.
    fn stopped(&self) -> Operation<'_, ()> {
        Box::pin(async {
            let workers: Vec<_> = self
                .state
                .lock()
                .map(|state| {
                    state
                        .records
                        .values()
                        .map(|record| {
                            (
                                record.worker.clone(),
                                record.host.clone(),
                                record.session.id(),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            for (worker, host, id) in workers {
                let _ = worker.join(host.as_ref(), id).await;
            }
            if let Ok(mut state) = self.state.lock() {
                state.records.retain(|_, record| !record.worker.finished());
            }
        })
    }
    /// Serves one browser plugin socket until it closes.
    ///
    /// Reads multiplexed frames from `requests`. Stream 0 carries action calls
    /// (at most 32 in flight); other streams carry viewers, which attach to a
    /// session on a reliable lane and then send only small `Input`, `Size` and
    /// `Repair` messages. Anything malformed or over a limit ends the socket.
    /// All work runs inside the host's authorization scope, which is re-entered
    /// for each new burst of activity so an idle socket holds nothing. On exit,
    /// every viewer and call task is released before returning.
    fn run(
        &self,
        host: Arc<dyn SocketHost>,
        mut requests: mpsc::Receiver<Bytes>,
        replies: ReplySender,
        _: SubscriptionRegistry,
    ) -> Operation<'static, ()> {
        let server = self.clone();
        Box::pin(async move {
            let mut viewers: HashMap<u32, ViewerHandle> = HashMap::new();
            let mut workers = JoinSet::new();
            let mut calls = JoinSet::new();
            let mut pending = None;
            // One live login lease owns all active socket tasks. An idle socket
            // holds no watchdog: the next request must enter a fresh scope before
            // dispatch. Packet/input projections retain their authority checks.
            let outcome = loop {
                if viewers.is_empty() && workers.is_empty() && calls.is_empty() {
                    pending = requests.recv().await;
                    if pending.is_none() {
                        break Ok(());
                    }
                }
                let mut idle = false;
                let outcome = host.authorized(Box::pin(async {
                loop {
                    if pending.is_none() && viewers.is_empty() && workers.is_empty() && calls.is_empty() {
                        idle = true;
                        break;
                    }
                    tokio::select! {
                        result = calls.join_next(), if !calls.is_empty() => {
                            if !matches!(result, Some(Ok(Ok(())))) { break; }
                        }
                        ended = workers.join_next_with_id(), if !workers.is_empty() => {
                            // A stream ID can be reused before its prior task finishes.
                            // Only the task that owns the current handle may remove it.
                            if let Some(Ok((task, stream))) = ended
                                && viewers.get(&stream).is_some_and(|viewer| viewer.task == task) { viewers.remove(&stream); }
                        }
                        request = async { match pending.take() { Some(wire) => Some(wire), None => requests.recv().await } } => {
                            let Some(wire) = request else { break; };
                            let Ok(decoded) = decode_muxed_frame(&wire) else { break; };
                            let stream = decoded.stream_id;
                            if stream != 0 {
                                if let Frame::Desktop(Message::Attach { session_id, delivery: Delivery::Reliable }) = decoded.frame {
                                    if viewers.contains_key(&stream) || viewers.len() >= WIRE.max_streams { break; }
                                    if let Ok(viewer) = server.attach(session_id, host.as_ref()) {
                                        // At most 32 small commands (64 bytes each) buffer one socket
                                        // ingress burst plus independent control, never media/RPC bodies.
                                        let (tx, rx) = mpsc::channel(32);
                                        let (stop, stopped) = watch::channel(false);
                                        let replies = replies.clone();
                                        let server = server.clone();
                                        let host = host.clone();
                                        let id = *session_id;
                                        let task = workers.spawn(async move {
                                            // A late Close belongs to this attachment, just as its video does.
                                            // Keep the reply guarded through the actual socket write.
                                            let completed = replies.with_authority(Arc::new(ViewerCompletion(stopped.clone())));
                                            let _ = viewer_loop(viewer, stream, rx, replies.clone(), stopped).await;
                                            let closed = server.end_reason_for(&id, host.as_ref());
                                            let _ = tokio::time::timeout(Duration::from_secs(1), send_viewer_close(&completed, stream, closed, true)).await;
                                            stream
                                        });
                                        viewers.insert(stream, ViewerHandle { task: task.id(), requests: tx, stop });
                                    } else {
                                        let closed = server.end_reason_for(session_id, host.as_ref());
                                        send_viewer_close(&replies, stream, closed, false).await;
                                    }
                                } else if matches!(decoded.frame, Frame::Close { .. }) {
                                    viewers.remove(&stream);
                                } else if let Some(sender) = viewers.get(&stream) {
                                    if matches!(decoded.frame, Frame::Desktop(Message::Input(_))) {
                                        crate::measurement::control("server_input_receive", crate::protocol::Kind::Input);
                                    }
                                    if wire.len() > 64 || !matches!(decoded.frame, Frame::Desktop(Message::Input(_) | Message::Size { .. } | Message::Repair { .. }))
                                        || sender.requests.try_send(ViewerCommand::Wire(wire.clone())).is_err() { viewers.remove(&stream); }
                                } else { send_viewer_close(&replies, stream, None, false).await; }
                                continue;
                            }
                            let Frame::Call { action_id, input_json, .. } = decoded.frame else { break; };
                            // Source RPCs may wait on a helper; keep native Input,
                            // Close and independent control handovers outside them.
                            let mut failed = false;
                            while let Some(result) = calls.try_join_next() { failed |= !matches!(result, Ok(Ok(()))); }
                            if failed || calls.len() >= 32 { break; }
                            let controller = if action_id == "desktop.session.control" || action_id == "desktop.session.parameters" {
                                parse::<ViewerInput>(input_json).ok().and_then(|input| viewers.get(&input.stream_id).map(|viewer| viewer.requests.clone()))
                            } else { None };
                            calls.spawn(socket_call(server.clone(), host.clone(), replies.clone(), wire, controller));
                        }
                    }
                }
                Ok(())
                })).await;
                if outcome.is_err() || !idle {
                    break outcome;
                }
            };
            // Fixed states only: diagnostics never contain login, target or input data.
            if std::env::var_os("INFRATERNAL_NATIVE_DIAGNOSTICS").is_some() {
                eprintln!(
                    "desktop_socket_exit authorized={} socket_live={}",
                    outcome.is_ok(),
                    host.authority().permits()
                );
            }
            // Dropping channels releases every viewer and its held input before
            // this socket worker joins; feature retirement aborts the same set.
            viewers.clear();
            calls.abort_all();
            while calls.join_next().await.is_some() {}
            workers.abort_all();
            while workers.join_next().await.is_some() {}
        })
    }
}
// Last owner retires global sessions even if the runtime is dropped without an
// explicit switch. No worker owns State, so this does not form a retention cycle.
impl Drop for State {
    fn drop(&mut self) {
        for (_, record) in self.records.drain() {
            record.session.close();
        }
    }
}
/// Guard held while `start` waits for the host. If `start` is cancelled or fails
/// before disarming it, the session is removed from the registry so no viewer
/// can attach to a half-started session.
struct Preparation {
    registry: Arc<Registry>,
    id: SessionId,
    /// Set to false once the session is fully started.
    armed: bool,
}
impl Drop for Preparation {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.registry.remove(&self.id);
        }
    }
}
/// Asks the host to stop and clean up session `id`'s source, giving it 5
/// seconds. This is the step that restores the native desktop state.
async fn stop_source(host: &dyn NodeHost, id: SessionId) -> Result<(), Error> {
    let bytes = serde_json::to_vec(&json!({"session_id":uuid::Uuid::from_bytes(id)}))
        .map_err(|_| Error::Invalid)?;
    tokio::time::timeout(
        Duration::from_secs(5),
        host.call("desktop.source.stop", &bytes),
    )
    .await
    .map_err(|_| Error::Unavailable)?
    .map_err(|()| Error::Unavailable)?;
    Ok(())
}
/// Runs a prepared session until it is stopped, then retires its source.
///
/// Repeatedly opens a data lane to the host and relays through
/// `crate::relay::run`. After a failed lane it waits 200 ms and prepares the
/// source again, continuing the sequence numbers (`sequence_floor`) and the last
/// output size the viewer asked for. Native geometry is passive until a fresh Size. Stops when the window is confirmed gone, the session is closed, the host
/// withdraws admission, or sequence numbers run out. There is no timer while a
/// lane is healthy. `preparation` is the JSON used for the first start.
async fn capture(
    session: Arc<Session>,
    host: Arc<dyn NodeHost>,
    mode: Delivery,
    mut commands: mpsc::Receiver<crate::session::HostCommand>,
    preparation: Vec<u8>,
) -> Result<(), Error> {
    let mut stopped = session.stopped();
    let mut opening = Vec::new();
    // One worker owns this UUID. Exhaustion ends it before any ID could repeat.
    let mut last_attachment = 0_u128;
    let mut preparation: Value =
        serde_json::from_slice(&preparation).map_err(|_| Error::Invalid)?;
    let mut reconnect = false;
    while !*stopped.borrow() && host.permits() {
        if reconnect {
            let floor = session.sequence_floor()?;
            if floor == u64::MAX {
                break;
            }
            preparation["sequence_floor"] = json!(floor);
            preparation["resume"] = json!(true);
            preparation["start"]["passive_geometry"] = json!(true);
            if let Some(size) = session.last_forwarded_size() {
                preparation["start"]["size"] =
                    serde_json::to_value(size).map_err(|_| Error::Invalid)?;
            }
            let preparation = serde_json::to_vec(&preparation).map_err(|_| Error::Invalid)?;
            let prepared = tokio::select! { biased;
                _ = stopped.changed() => break,
                response = tokio::time::timeout(Duration::from_secs(5), host.call("desktop.source.start", &preparation)) => response.ok().and_then(Result::ok).and_then(|bytes| prepared_capture(&bytes, session.id()).ok()),
            };
            match prepared {
                Some(PreparedCapture::Ready) => {}
                Some(PreparedCapture::Gone(reason)) => {
                    session.close_for(reason);
                    break;
                }
                Some(PreparedCapture::PermissionMissing) => {
                    // The helper already showed the macOS permission request. Close this session
                    // once so the viewer diagnoses its inventory instead of retrying the lane.
                    session.close();
                    break;
                }
                Some(PreparedCapture::Withdrawn) => {
                    session.close();
                    break;
                }
                None => {
                    tokio::select! { biased; _ = stopped.changed() => break, () = tokio::time::sleep(Duration::from_millis(200)) => {} }
                    continue;
                }
            }
        }
        reconnect = true;
        let Some(next_attachment) = last_attachment.checked_add(1) else {
            break;
        };
        last_attachment = next_attachment;
        let attachment_id = next_attachment.to_be_bytes();
        encode_frame_into(
            &Frame::Desktop(Message::NativeAttach {
                session_id: &session.id(),
                delivery: mode,
                attachment_id: &attachment_id,
            }),
            &mut opening,
        )
        .map_err(|_| Error::Invalid)?;
        let lane = tokio::select! { biased;
            _ = stopped.changed() => break,
            lane = host.open(&WIRE, &opening) => lane,
        };
        if let Ok(lane) = lane {
            let _ = crate::relay::run(
                session.clone(),
                host.clone(),
                lane,
                mode,
                attachment_id,
                &mut commands,
            )
            .await;
        }
        if *stopped.borrow() || !host.permits() {
            break;
        }
        // Reconnect backoff only exists after an actual failed lane. Idle live
        // sessions have no reconnect timer. Commands are drained by each lease.
        tokio::select! { biased;
            _ = stopped.changed() => break,
            () = tokio::time::sleep(Duration::from_millis(200)) => {},
        }
    }
    session.close();
    stop_source(host.as_ref(), session.id()).await
}
/// Parses a browser action body as a JSON object of type `T`. Rejects bodies
/// over the control size limit, or not starting with `{`.
fn parse<T: serde::de::DeserializeOwned>(input: &[u8]) -> Result<T, Error> {
    if input.len() > crate::protocol::MAX_CONTROL
        || input.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{')
    {
        return Err(Error::Invalid);
    }
    serde_json::from_slice(input).map_err(|_| Error::Invalid)
}
/// Body of `desktop.windows`: which host to list.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostInput {
    host_id: String,
}
/// Body of `desktop.icon`: which host, and the icon's content hash from a window row.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IconInput {
    host_id: String,
    sha256: String,
}
/// One `desktop.source.icon` reply: the icon's full length and one base64 piece.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IconPiece {
    total: usize,
    data: String,
}
/// Body of `desktop.session.start`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartInput {
    host_id: String,
    /// What to capture and at what size.
    start: Start,
    /// `"reliable"` or `"datagram"`.
    delivery: String,
}
/// Body of the actions that address an existing session.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionInput {
    session_id: uuid::Uuid,
}

/// Handles one action call from a socket and sends its result frame.
///
/// `desktop.session.control` and `desktop.session.parameters` are routed to the
/// attached viewer through `controller` (its command channel); they fail with a
/// forbidden error if the stream is not attached on this socket, and with a busy
/// error if the viewer's queue is full. Every other action goes to
/// `DesktopServer::execute`. Failures reach the browser as one fixed
/// "unavailable" body, never the internal error. The reply is given 1 second to
/// be sent.
// The socket owns every admitted action task. Cancelling its worker cancels
// preparations and waits through the server-held lifecycle guards.
async fn socket_call(
    server: DesktopServer,
    host: Arc<dyn SocketHost>,
    replies: ReplySender,
    wire: Bytes,
    controller: Option<mpsc::Sender<ViewerCommand>>,
) -> Result<(), ()> {
    let decoded = decode_muxed_frame(&wire).map_err(|_| ())?;
    let Frame::Call {
        call_id,
        action_id,
        input_json,
    } = decoded.frame
    else {
        return Err(());
    };
    let value = if action_id == "desktop.session.parameters" {
        match (parse::<ViewerInput>(input_json), controller) {
            (Ok(input), Some(sender)) if input.parameters.is_some() => {
                let (ack, result) = oneshot::channel();
                if sender
                    .try_send(ViewerCommand::Parameters(
                        input.parameters.unwrap_or_default(),
                        ack,
                    ))
                    .is_ok()
                {
                    match tokio::time::timeout(Duration::from_secs(1), result).await {
                        Ok(Ok(Ok(()))) => {
                            Ok(json!({"stream_id":input.stream_id,"pending_keyframe":true}))
                        }
                        _ => Err(Error::Forbidden),
                    }
                } else {
                    Err(Error::Busy)
                }
            }
            _ => Err(Error::Forbidden),
        }
    } else if action_id == "desktop.session.control" {
        match (parse::<ViewerInput>(input_json), controller) {
            (Ok(input), Some(sender)) => {
                let (ack, result) = oneshot::channel();
                if sender.try_send(ViewerCommand::Control(ack)).is_ok() {
                    match tokio::time::timeout(Duration::from_secs(1), result).await {
                        Ok(Ok(Ok(()))) => {
                            Ok(json!({"controller":true,"stream_id":input.stream_id}))
                        }
                        _ => Err(Error::Forbidden),
                    }
                } else {
                    Err(Error::Busy)
                }
            }
            _ => Err(Error::Forbidden),
        }
    } else {
        server.execute(host.as_ref(), action_id, input_json).await
    };
    let (ok, json) = match value {
        Ok(value) => (true, serde_json::to_vec(&value).map_err(|_| ())?),
        Err(_) => (false, DESCRIPTOR.unavailable.to_vec()),
    };
    let mut encoded = Vec::new();
    encode_muxed_frame_into(
        0,
        &Frame::Result {
            call_id,
            ok,
            json: &json,
        },
        &mut encoded,
    )
    .map_err(|_| ())?;
    tokio::time::timeout(Duration::from_secs(1), replies.send(Bytes::from(encoded)))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}
/// Body of `desktop.session.control` and `desktop.session.parameters`.
// Only this socket's attached viewer can acquire control; UUIDs cannot forge a lease.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ViewerInput {
    /// The socket stream the viewer is attached on.
    stream_id: u32,
    /// Wanted parameter-set choice; required for `parameters`, absent for `control`.
    #[serde(default)]
    parameters: Option<crate::parameter_sets::Parameters>,
}
/// The socket's handle on one running viewer task.
///
/// Dropping it tells the task to stop.
// A control task may retain a sender after Close. Its sender cannot retain
// the viewer lease: every map removal publishes retirement independently.
struct ViewerHandle {
    /// Task id, used to tell this attachment apart from a later one that reuses
    /// the same stream number.
    task: tokio::task::Id,
    /// Commands for the viewer task.
    requests: mpsc::Sender<ViewerCommand>,
    /// Set to true to retire the viewer.
    stop: watch::Sender<bool>,
}
impl Drop for ViewerHandle {
    fn drop(&mut self) {
        self.stop.send_replace(true);
    }
}
/// Authority for the final `Close` packet of a stream: it is allowed until the
/// viewer is retired.
// Final Close packets retain attachment retirement independently of the stream ID.
struct ViewerCompletion(watch::Receiver<bool>);
impl infraternal_plugin_api::streams::Authority for ViewerCompletion {
    fn permits(&self) -> bool {
        !*self.0.borrow()
    }
    fn cancelled(&self) -> Operation<'_, ()> {
        let mut stopped = self.0.clone();
        Box::pin(async move {
            if !*stopped.borrow_and_update() {
                let _ = stopped.changed().await;
            }
        })
    }
}
/// What the socket asks a viewer task to do.
enum ViewerCommand {
    /// A raw frame from the browser (`Input`, `Size` or `Repair`).
    Wire(Bytes),
    /// Make this viewer the session's controller; the result goes back on the channel.
    Control(oneshot::Sender<Result<(), Error>>),
    /// Request a keyframe and apply the given parameter-set choice when it
    /// arrives; the result of requesting the keyframe goes back on the channel.
    Parameters(
        crate::parameter_sets::Parameters,
        oneshot::Sender<Result<(), Error>>,
    ),
}
/// Retires a viewer, telling it why when the source ended the session for good (`ended`).
async fn send_viewer_close(
    replies: &ReplySender,
    stream: u32,
    ended: Option<EndReason>,
    attached: bool,
) {
    let (code, reason) = if let Some(reason) = ended {
        (reason.close_code(), reason.close_text())
    } else if attached {
        (4404, "viewer ended")
    } else {
        (4403, "viewer unavailable")
    };
    let mut wire = Vec::new();
    if encode_muxed_frame_into(stream, &Frame::Close { code, reason }, &mut wire).is_ok() {
        if attached {
            let _ = replies.send_and_wait(Bytes::from(wire)).await;
        } else {
            let _ = replies.send(Bytes::from(wire)).await;
        }
    }
}
/// How far behind a viewer may fall (see `viewer_loop`) before it reports
/// pressure. Half the backlog's 100 ms bound, so the encoder slows
/// down before frames have to be dropped; above the 36 ms a 450 KB sharp
/// refresh takes on a 100 Mbit/s link, so a fast link never reports one.
const PRESSURE_WAIT: Duration = Duration::from_millis(50);
/// The task behind one attached viewer: forwards commands from the browser to
/// the session and the session's frames back to the browser on `stream`.
///
/// Input and size changes wait for room in the host queue but give way to a
/// stop. Frames are sent one at a time, in order, each waiting for its socket
/// write (1 second limit), so the socket never holds a queue of its own; frames
/// wait in the session's short recent-frame window instead, and a viewer that
/// falls beyond it skips ahead. A lag of [`PRESSURE_WAIT`] or more (a frame
/// that waited, or was skipped after waiting, that long; or a write that took
/// that long) makes the viewer report pressure to the host. Keyframes carry only the parameter sets chosen
/// with the `Parameters` command. Returns `Ok` on normal end and `Err` on a
/// protocol or delivery failure.
async fn viewer_loop(
    mut viewer: crate::session::Viewer,
    stream: u32,
    mut commands: mpsc::Receiver<ViewerCommand>,
    replies: ReplySender,
    mut stopped: watch::Receiver<bool>,
) -> Result<(), ()> {
    let authority = viewer.delivery_authority();
    let measuring = crate::measurement::enabled();
    let replies = replies.with_authority(authority.clone());
    let mut parameters = crate::parameter_sets::Parameters::default();
    let mut pending_parameters = None;
    let mut delivery: Option<Operation<'static, Result<Duration, ()>>> = None;
    // How long the last completed video write took; it counts towards the lag.
    let mut last_write = Duration::ZERO;
    // The size and start of the write in flight, for the viewer's link-rate measurement.
    let mut in_flight = (0_usize, std::time::Instant::now());
    loop {
        tokio::select! { biased;
            () = async { if !*stopped.borrow_and_update() { let _ = stopped.changed().await; } } => return Ok(()),
            command = commands.recv() => {
                match command {
                    None => return Ok(()),
                    Some(ViewerCommand::Parameters(choice, ack)) => {
                        let result = viewer.request_keyframe();
                        if result.is_ok() { pending_parameters = Some(choice); }
                        let _ = ack.send(result);
                    }
                    Some(ViewerCommand::Control(ack)) => { let _ = ack.send(viewer.take_control()); }
                    Some(ViewerCommand::Wire(wire)) => {
                        let decoded = decode_muxed_frame(&wire).map_err(|_| ())?;
                        match decoded.frame {
                            Frame::Desktop(Message::Input(input)) => tokio::select! { biased;
                                _ = stopped.changed() => return Ok(()),
                                result = viewer.input_wait(input) => result.map_err(|_| ())?,
                            },
                            Frame::Desktop(Message::Size { width, height, density_milli }) => tokio::select! { biased;
                                _ = stopped.changed() => return Ok(()),
                                result = viewer.resize_wait(width, height, density_milli) => result.map_err(|_| ())?,
                            },
                            Frame::Desktop(Message::Repair { .. }) => viewer.request_keyframe().map_err(|_| ())?,
                            _ => return Err(()),
                        }
                    }
                }
            }
            completed = async { if let Some(delivery) = delivery.as_mut() { delivery.await } else { std::future::pending().await } }, if delivery.is_some() => {
                last_write = completed?;
                viewer.record_write(in_flight.0, in_flight.1, std::time::Instant::now());
                delivery = None;
            }
            frame = viewer.next(), if delivery.is_none() => {
                let frame = frame.map_err(|_| ())?;
                crate::measurement::frame("viewer_dequeue", &frame);
                // Video waiting this long for the browser leg, or a write that
                // blocked this long, means the link or the page cannot keep up:
                // lower the shared bit rate before the backlog bound is reached
                // and a keyframe becomes necessary.
                let lag = viewer.take_lag().max(std::mem::take(&mut last_write));
                if lag >= PRESSURE_WAIT { viewer.report_pressure(lag).map_err(|_| ())?; }
                if frame.keyframe && let Some(choice) = pending_parameters.take() { parameters = choice; }
                let bytes = if frame.keyframe { crate::parameter_sets::select(&frame.bytes, parameters)? } else { frame.bytes.clone() };
                let mut encoded = Vec::new();
                encode_muxed_frame_into(stream, &Frame::Desktop(Message::Video { sequence: frame.sequence, capture_ns: frame.capture_ns, keyframe: frame.keyframe, bytes: &bytes }), &mut encoded).map_err(|_| ())?;
                // A latest-frame watch and one retained packet prevent a slow
                // browser from accumulating a second per-viewer bulk queue.
                let replies = if measuring { replies.with_authority(crate::measurement::delivery(authority.clone(), &frame)) } else { replies.clone() };
                in_flight = (encoded.len(), std::time::Instant::now());
                delivery = Some(Box::pin(async move {
                    let began = tokio::time::Instant::now();
                    tokio::time::timeout(Duration::from_secs(1), replies.send_and_wait(Bytes::from(encoded))).await.map_err(|_| ())??;
                    Ok(began.elapsed())
                }));
            }
        }
    }
}

/// One page of a host's window inventory, as returned by `desktop.source.windows`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryPage {
    inventory: Value,
    /// Where to continue, or `None` on the last page.
    cursor: Option<String>,
}
/// The source reserved capture, confirmed that its original window closed, or reported a missing permission.
enum PreparedCapture {
    /// The source can accept a capture lane.
    Ready,
    /// This session ended for good, for the given reason.
    Gone(EndReason),
    /// macOS refused to start capture because a privacy grant is missing.
    PermissionMissing,
    /// The node no longer has authority to recover this session.
    Withdrawn,
}

/// Reads the source's preparation reply, after confirming it names session `id`.
/// Older sources acknowledge preparation with the session ID alone.
fn prepared_capture(bytes: &[u8], id: SessionId) -> Result<PreparedCapture, Error> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    if value
        .get("session_id")
        .and_then(Value::as_str)
        .and_then(|value| uuid::Uuid::parse_str(value).ok())
        .is_some_and(|value| *value.as_bytes() == id)
    {
        if value["state"] == "gone" {
            Ok(PreparedCapture::Gone(EndReason::from_helper_word(
                value["reason"].as_str(),
            )))
        } else if value["state"] == "withdrawn" {
            Ok(PreparedCapture::Withdrawn)
        } else if value["state"] == "permission_missing" {
            if matches!(
                value["permission"].as_str(),
                Some("screen_recording" | "accessibility")
            ) {
                Ok(PreparedCapture::PermissionMissing)
            } else {
                Err(Error::Invalid)
            }
        } else {
            Ok(PreparedCapture::Ready)
        }
    } else {
        Err(Error::Invalid)
    }
}

/// Tests capture preparation and viewer control state transitions.
#[cfg(test)]
mod viewer_tests {
    use super::*;
    struct Owner;
    impl AccessRules for Owner {
        fn may_view(&self, user: &str, _: &str, owner: &str) -> bool {
            user == owner
        }
        fn may_control(&self, user: &str, _: &str, owner: &str) -> bool {
            user == owner
        }
    }

    /// Accepts the source's named privacy refusal so a viewer can diagnose inventory and offer Retry.
    #[test]
    fn preparation_permission_refusal_is_distinct_from_ready() {
        let id = uuid::Uuid::from_u128(11).into_bytes();
        let session_id = uuid::Uuid::from_bytes(id).to_string();
        let body = serde_json::to_vec(&json!({
            "session_id": session_id,
            "state": "permission_missing",
            "permission": "screen_recording"
        }))
        .unwrap();
        assert!(matches!(
            prepared_capture(&body, id),
            Ok(PreparedCapture::PermissionMissing)
        ));

        let unknown = serde_json::to_vec(&json!({
            "session_id": session_id,
            "state": "permission_missing",
            "permission": "listen_event"
        }))
        .unwrap();
        assert!(matches!(
            prepared_capture(&unknown, id),
            Err(Error::Invalid)
        ));
    }
    #[tokio::test]
    async fn waiting_input_cannot_cross_a_controller_handover() {
        waiting_command_cannot_cross_a_controller_handover(false).await;
    }
    #[tokio::test]
    async fn waiting_resize_cannot_cross_a_controller_handover() {
        waiting_command_cannot_cross_a_controller_handover(true).await;
    }
    async fn waiting_command_cannot_cross_a_controller_handover(resize: bool) {
        use infraternal_protocol::desktop::Input;
        use std::{future::Future, task::Poll};
        let (session, mut commands) =
            Session::new([1; 16], "node".into(), "owner".into(), Arc::new(Owner));
        let first = session.attach("owner".into()).unwrap();
        let second = session.attach("owner".into()).unwrap();
        commands.recv().await.unwrap();
        first.take_control().unwrap();
        commands.recv().await.unwrap();
        for _ in 0..8 {
            if resize {
                first.resize(640, 480, 1000).unwrap();
            } else {
                first
                    .input(Input::Text {
                        scalar: u32::from('a'),
                    })
                    .unwrap();
            }
        }
        let pending = async {
            if resize {
                first.resize_wait(800, 600, 1000).await
            } else {
                first
                    .input_wait(Input::Text {
                        scalar: u32::from('b'),
                    })
                    .await
            }
        };
        tokio::pin!(pending);
        // Poll once against a full real host queue, then change control before
        // the waiting sender can publish its reserved slot. No scheduler sleep.
        std::future::poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        commands.recv().await.unwrap();
        commands.recv().await.unwrap();
        second.take_control().unwrap();
        assert_eq!(pending.await, Err(Error::Forbidden));
        while let Ok(command) = commands.try_recv() {
            assert!(if resize {
                !matches!(
                    command,
                    crate::session::HostCommand::Size { width: 800, .. }
                )
            } else {
                !matches!(command, crate::session::HostCommand::Input { input: Input::Text { scalar }, .. } if scalar == u32::from('b'))
            });
        }
    }
    #[tokio::test]
    async fn pending_bulk_delivery_does_not_hold_viewer_control() {
        let (session, mut host_commands) =
            Session::new([1; 16], "node".into(), "owner".into(), Arc::new(Owner));
        let viewer = session.attach("owner".into()).unwrap();
        host_commands.recv().await.unwrap();
        let (commands, rx) = mpsc::channel(8);
        let (tx, mut replies) = mpsc::channel(4);
        let (_stop, stopped) = watch::channel(false);
        let worker = tokio::spawn(viewer_loop(
            viewer,
            1,
            rx,
            ReplySender::new(tx, "desktop", 1),
            stopped,
        ));
        session
            .publish(crate::session::Video {
                sequence: 1,
                capture_ns: 1,
                keyframe: true,
                bytes: Bytes::from_static(&[7; 100]),
            })
            .unwrap();
        let retained = replies.recv().await.unwrap();
        let (ack, done) = oneshot::channel();
        commands.send(ViewerCommand::Control(ack)).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), done)
                .await
                .is_ok(),
            "bulk retention blocked current viewer control"
        );
        drop(retained);
        drop(commands);
        worker.await.unwrap().unwrap();
    }
}

#[cfg(test)]
mod slow_action_tests {
    use super::*;
    use infraternal_plugin_api::streams::{Authority, WireLane, WireStreamDef};
    struct Owner;
    impl AccessRules for Owner {
        fn may_view(&self, user: &str, _: &str, owner: &str) -> bool {
            user == owner
        }
        fn may_control(&self, user: &str, _: &str, owner: &str) -> bool {
            user == owner
        }
    }
    struct Live;
    impl Authority for Live {
        fn permits(&self) -> bool {
            true
        }
        fn cancelled(&self) -> Operation<'_, ()> {
            Box::pin(std::future::pending())
        }
    }
    struct SlowNode {
        started: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }
    impl NodeHost for SlowNode {
        fn id(&self) -> &'static str {
            "node"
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
        fn call<'a>(&'a self, _: &'a str, _: &'a [u8]) -> Operation<'a, Result<Vec<u8>, ()>> {
            Box::pin(async move {
                self.started.notify_one();
                self.release.notified().await;
                Ok(br#"{"inventory":{"windows":[]},"cursor":null}"#.to_vec())
            })
        }
        fn open<'a>(
            &'a self,
            _: &'static WireStreamDef,
            _: &'a [u8],
        ) -> Operation<'a, Result<Arc<dyn WireLane>, ()>> {
            Box::pin(async { Err(()) })
        }
    }
    struct Host(Arc<SlowNode>);
    impl SocketHost for Host {
        fn user_id(&self) -> &'static str {
            "owner"
        }
        fn token_hash(&self) -> &'static str {
            "fixture"
        }
        fn authority(&self) -> Arc<dyn Authority> {
            Arc::new(Live)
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
        fn node<'a>(&'a self, _: &'a str) -> Operation<'a, Option<Arc<dyn NodeHost>>> {
            Box::pin(async move { Some(self.0.clone() as Arc<dyn NodeHost>) })
        }
    }
    struct CountedHost {
        host: Host,
        active: Arc<std::sync::atomic::AtomicUsize>,
        started: Arc<std::sync::atomic::AtomicUsize>,
        cancelled: watch::Receiver<bool>,
        released: Arc<tokio::sync::Notify>,
    }
    impl SocketHost for CountedHost {
        fn user_id(&self) -> &'static str {
            "owner"
        }
        fn token_hash(&self) -> &'static str {
            "fixture"
        }
        fn authority(&self) -> Arc<dyn Authority> {
            Arc::new(Live)
        }
        fn authorized<'a>(
            &'a self,
            operation: Operation<'a, Result<(), ()>>,
        ) -> Operation<'a, Result<(), ()>> {
            Box::pin(async move {
                use std::sync::atomic::Ordering::SeqCst;
                struct Lease<'a>(&'a std::sync::atomic::AtomicUsize, &'a tokio::sync::Notify);
                impl Drop for Lease<'_> {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, SeqCst);
                        self.1.notify_one();
                    }
                }
                self.started.fetch_add(1, SeqCst);
                self.active.fetch_add(1, SeqCst);
                let _lease = Lease(&self.active, &self.released);
                let mut cancelled = self.cancelled.clone();
                tokio::select! {
                    result = operation => result,
                    () = async { if !*cancelled.borrow_and_update() { let _ = cancelled.changed().await; } } => Err(()),
                }
            })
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
        fn node<'a>(&'a self, id: &'a str) -> Operation<'a, Option<Arc<dyn NodeHost>>> {
            self.host.node(id)
        }
    }
    fn counted_socket(
        server: &DesktopServer,
        active: &Arc<std::sync::atomic::AtomicUsize>,
        started: &Arc<std::sync::atomic::AtomicUsize>,
        cancelled: &watch::Receiver<bool>,
    ) -> (
        Arc<SlowNode>,
        mpsc::Sender<Bytes>,
        mpsc::Receiver<infraternal_plugin_api::PluginReply>,
        JoinHandle<()>,
    ) {
        let node = Arc::new(SlowNode {
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let host = Arc::new(CountedHost {
            host: Host(node.clone()),
            active: active.clone(),
            started: started.clone(),
            cancelled: cancelled.clone(),
            released: Arc::new(tokio::sync::Notify::new()),
        });
        let (sender, requests) = mpsc::channel(16);
        let (replies, receiver) = mpsc::channel(16);
        let worker = tokio::spawn(server.run(
            host,
            requests,
            ReplySender::new(replies, "desktop", 1),
            Arc::new(std::array::from_fn(|_| {
                std::sync::atomic::AtomicU64::new(0)
            })),
        ));
        (node, sender, receiver, worker)
    }
    async fn hold_inventory(sender: &mpsc::Sender<Bytes>) {
        send(
            sender,
            0,
            &Frame::Call {
                call_id: 1,
                action_id: "desktop.windows",
                input_json: br#"{"host_id":"node"}"#,
            },
        )
        .await;
    }
    #[tokio::test]
    async fn completed_inventory_releases_login_watchdog_until_next_request() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let server = DesktopServer::new(1);
        server.configure(true);
        let active = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let released = Arc::new(tokio::sync::Notify::new());
        let (_cancel, cancelled) = watch::channel(false);
        let node = Arc::new(SlowNode {
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let host = Arc::new(CountedHost {
            host: Host(node.clone()),
            active: active.clone(),
            started: started.clone(),
            cancelled,
            released: released.clone(),
        });
        let (sender, requests) = mpsc::channel(16);
        let (replies, mut receiver) = mpsc::channel(16);
        let worker = tokio::spawn(server.run(
            host,
            requests,
            ReplySender::new(replies, "desktop", 1),
            Arc::new(std::array::from_fn(|_| {
                std::sync::atomic::AtomicU64::new(0)
            })),
        ));
        for expected in 1..=2 {
            hold_inventory(&sender).await;
            node.started.notified().await;
            assert_eq!(
                active.load(SeqCst),
                1,
                "pending inventory needs live authority"
            );
            assert_eq!(
                started.load(SeqCst),
                expected,
                "each new idle request needs fresh authority"
            );
            node.release.notify_one();
            let reply = receiver.recv().await.unwrap();
            assert!(matches!(
                decode_muxed_frame(&reply.wire).unwrap().frame,
                Frame::Result { .. }
            ));
            // The lease-drop receipt is a causal barrier, not a scheduler sleep.
            let idle = tokio::time::timeout(Duration::from_secs(1), released.notified()).await;
            assert!(
                idle.is_ok(),
                "completed inventory retained a database watchdog on an idle socket"
            );
            assert_eq!(active.load(SeqCst), 0);
        }
        drop(sender);
        worker.await.unwrap();
    }
    /// Retiring an attachment must not consume the replacement stream identity.
    #[tokio::test]
    async fn retiring_viewer_does_not_remove_replacement_on_same_stream() {
        let server = DesktopServer::new(1);
        server.configure(true);
        let (session, mut host_commands) =
            Session::new([146; 16], "node".into(), "owner".into(), Arc::new(Owner));
        server.registry.insert(session).unwrap();
        let node = Arc::new(SlowNode {
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let (requests, rx) = mpsc::channel(8);
        let (tx, mut replies) = mpsc::channel(16);
        let reply_sender = ReplySender::new(tx, "desktop", 1);
        let worker = tokio::spawn(server.run(
            Arc::new(Host(node)),
            rx,
            reply_sender.clone(),
            Arc::new(std::array::from_fn(|_| {
                std::sync::atomic::AtomicU64::new(0)
            })),
        ));
        send(
            &requests,
            1,
            &Frame::Desktop(Message::Attach {
                session_id: &[146; 16],
                delivery: Delivery::Reliable,
            }),
        )
        .await;
        assert!(matches!(
            host_commands.recv().await,
            Some(crate::session::HostCommand::Keyframe)
        ));
        // Hold the old task's final reply until a new attachment has control.
        // This forces task completion after replacement without scheduler sleeps.
        for _ in 0..16 {
            reply_sender
                .send(Bytes::from_static(b"held"))
                .await
                .unwrap();
        }
        send(
            &requests,
            1,
            &Frame::Close {
                code: 1000,
                reason: "viewer closed",
            },
        )
        .await;
        send(
            &requests,
            1,
            &Frame::Desktop(Message::Attach {
                session_id: &[146; 16],
                delivery: Delivery::Reliable,
            }),
        )
        .await;
        send(
            &requests,
            0,
            &Frame::Call {
                call_id: 1,
                action_id: "desktop.session.control",
                input_json: br#"{"stream_id":1}"#,
            },
        )
        .await;
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(3), host_commands.recv())
                .await
                .unwrap(),
            Some(crate::session::HostCommand::Control { .. })
        ));
        for _ in 0..16 {
            assert_eq!(replies.recv().await.unwrap().wire.as_ref(), b"held");
        }
        let mut first_control = false;
        let mut old_close = false;
        let mut old_close_allowed = true;
        while !first_control || !old_close {
            let reply = tokio::time::timeout(Duration::from_secs(3), replies.recv())
                .await
                .unwrap()
                .unwrap();
            match decode_muxed_frame(&reply.wire).unwrap().frame {
                Frame::Result { call_id: 1, ok, .. } => {
                    assert!(ok);
                    first_control = true;
                }
                Frame::Close { .. } => {
                    old_close_allowed = reply
                        .authority
                        .as_ref()
                        .is_none_or(|authority| authority.permits());
                    old_close = true;
                }
                _ => panic!("unexpected reply"),
            }
        }
        // The replacement must remain addressable after the prior task exits.
        send(
            &requests,
            0,
            &Frame::Call {
                call_id: 2,
                action_id: "desktop.session.control",
                input_json: br#"{"stream_id":1}"#,
            },
        )
        .await;
        let permitted = loop {
            let reply = tokio::time::timeout(Duration::from_secs(3), replies.recv())
                .await
                .unwrap()
                .unwrap();
            if let Frame::Result { call_id: 2, ok, .. } =
                decode_muxed_frame(&reply.wire).unwrap().frame
            {
                break ok;
            }
        };
        drop(requests);
        worker.await.unwrap();
        server.configure(false);
        server.stopped().await;
        assert!(
            permitted,
            "prior viewer completion removed the replacement attachment"
        );
        assert!(
            !old_close_allowed,
            "prior Close retained authority over the reused stream"
        );
    }

    #[tokio::test]
    async fn parameter_choice_is_socket_local_and_waits_for_repairing_keyframe() {
        use std::sync::atomic::AtomicUsize;
        let server = DesktopServer::new(1);
        server.configure(true);
        let (session, mut host_commands) =
            Session::new([1; 16], "node".into(), "owner".into(), Arc::new(Owner));
        server.registry.insert(session.clone()).unwrap();
        let active = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let (cancel, cancelled) = watch::channel(false);
        let (_, first, mut first_replies, first_worker) =
            counted_socket(&server, &active, &started, &cancelled);
        let (_, second, mut second_replies, second_worker) =
            counted_socket(&server, &active, &started, &cancelled);
        for (sender, stream) in [(&first, 1), (&second, 3)] {
            send(
                sender,
                stream,
                &Frame::Desktop(Message::Attach {
                    session_id: &session.id(),
                    delivery: Delivery::Reliable,
                }),
            )
            .await;
        }
        session
            .publish(crate::session::Video {
                sequence: 1,
                capture_ns: 1,
                keyframe: true,
                bytes: Bytes::from_static(&[7]),
            })
            .unwrap();
        for receiver in [&mut first_replies, &mut second_replies] {
            let reply = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                decode_muxed_frame(&reply.wire).unwrap().frame,
                Frame::Desktop(Message::Video { .. })
            ));
            drop(reply);
        }
        // Keep the existing repair request: selecting parameters may coalesce
        // with it while the cached first IDR is being delivered.
        // The same owner's other socket cannot address the first socket's viewer.
        for (sender, receiver, expected) in [
            (&second, &mut second_replies, false),
            (&first, &mut first_replies, true),
        ] {
            send(
                sender,
                0,
                &Frame::Call {
                    call_id: 42,
                    action_id: "desktop.session.parameters",
                    input_json: br#"{"stream_id":1,"parameters":"encoder"}"#,
                },
            )
            .await;
            let reply = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(
                matches!(decode_muxed_frame(&reply.wire).unwrap().frame,Frame::Result {call_id:42,ok,..} if ok==expected)
            );
            drop(reply);
        }
        assert!(matches!(
            host_commands.recv().await,
            Some(crate::session::HostCommand::Keyframe)
        ));
        let original = [0x27, 0x64, 0, 0x2a, 0xff];
        let restricted = [0x27, 0x64, 0, 0x2a, 0xee];
        let mut packet = vec![0, 0, 0, 1];
        packet.extend(restricted);
        packet.extend([0, 0, 0, 1, 6, 5, 21]);
        packet.extend(b"infraternal-sps1");
        packet.extend(original);
        packet.push(0x80);
        let pictures = [0, 0, 0, 1, 0x65, 0xff];
        packet.extend(pictures);
        session
            .publish(crate::session::Video {
                sequence: 2,
                capture_ns: 2,
                keyframe: true,
                bytes: Bytes::from(packet),
            })
            .unwrap();
        for (receiver, sps) in [
            (&mut first_replies, original),
            (&mut second_replies, restricted),
        ] {
            let reply = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
                .await
                .unwrap()
                .unwrap();
            let decoded = decode_muxed_frame(&reply.wire).unwrap();
            let Frame::Desktop(Message::Video { bytes, .. }) = decoded.frame else {
                panic!("expected video")
            };
            let mut expected = vec![0, 0, 0, 1];
            expected.extend(sps);
            expected.extend(pictures);
            assert_eq!(bytes, expected);
            drop(reply);
        }
        cancel.send_replace(true);
        first_worker.await.unwrap();
        second_worker.await.unwrap();
    }
    #[tokio::test]
    async fn fifty_viewers_share_five_socket_login_leases_and_join_on_revoke() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let server = DesktopServer::new(10);
        server.configure(true);
        let mut sessions = Vec::new();
        let mut command_receivers = Vec::new();
        for index in 1..=10 {
            let (session, commands) =
                Session::new([index; 16], "node".into(), "owner".into(), Arc::new(Owner));
            server.registry.insert(session.clone()).unwrap();
            sessions.push(session);
            command_receivers.push(commands);
        }
        let active = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let (cancel, cancelled) = watch::channel(false);
        let mut workers = Vec::new();
        let mut senders = Vec::new();
        let mut receivers = Vec::new();
        let mut nodes = Vec::new();
        for _ in 0..5 {
            let (node, sender, receiver, worker) =
                counted_socket(&server, &active, &started, &cancelled);
            workers.push(worker);
            for (index, session) in sessions.iter().enumerate() {
                send(
                    &sender,
                    u32::try_from(index * 2 + 1).unwrap(),
                    &Frame::Desktop(Message::Attach {
                        session_id: &session.id(),
                        delivery: Delivery::Reliable,
                    }),
                )
                .await;
            }
            senders.push(sender);
            receivers.push(receiver);
            nodes.push(node);
        }
        for session in &sessions {
            session
                .publish(crate::session::Video {
                    sequence: 1,
                    capture_ns: 1,
                    keyframe: true,
                    bytes: Bytes::from_static(&[7]),
                })
                .unwrap();
        }
        // A video on all fifty streams proves their long-running workers exist;
        // the count measures authority scopes rather than scheduler timing.
        for receiver in &mut receivers {
            for _ in 0..10 {
                let reply = tokio::time::timeout(Duration::from_secs(1), receiver.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert!(matches!(
                    decode_muxed_frame(&reply.wire).unwrap().frame,
                    Frame::Desktop(Message::Video { .. })
                ));
            }
        }
        assert_eq!(
            active.load(SeqCst),
            5,
            "one long login lease per socket, independent of viewer count"
        );
        assert_eq!(started.load(SeqCst), 5);
        // Hold a node RPC inside each owned action set while the socket is revoked.
        for sender in &senders {
            hold_inventory(sender).await;
        }
        for node in nodes {
            tokio::time::timeout(Duration::from_secs(1), node.started.notified())
                .await
                .unwrap();
        }
        assert_eq!(
            active.load(SeqCst),
            5,
            "pending actions share the socket lease"
        );
        assert_eq!(started.load(SeqCst), 5);
        cancel.send_replace(true);
        for worker in workers {
            tokio::time::timeout(Duration::from_secs(1), worker)
                .await
                .unwrap()
                .unwrap();
        }
        assert_eq!(active.load(SeqCst), 0);
        // Every old viewer was joined and dropped: all five slots are available.
        for session in sessions {
            let viewers: Vec<_> = (0..5)
                .map(|_| session.attach("owner".into()).unwrap())
                .collect();
            drop(viewers);
        }
        drop(command_receivers);
    }
    async fn send(sender: &mpsc::Sender<Bytes>, stream: u32, frame: &Frame<'_>) {
        let mut wire = Vec::new();
        encode_muxed_frame_into(stream, frame, &mut wire).unwrap();
        sender.send(Bytes::from(wire)).await.unwrap();
    }
    #[tokio::test]
    async fn delayed_inventory_cannot_hold_viewer_close_and_input_release() {
        let server = DesktopServer::new(10);
        server.configure(true);
        let (session, mut host_commands) =
            Session::new([3; 16], "node".into(), "owner".into(), Arc::new(Owner));
        server.registry.insert(session).unwrap();
        let node = Arc::new(SlowNode {
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let (requests, rx) = mpsc::channel(4);
        let (tx, mut replies) = mpsc::channel(4);
        let worker = tokio::spawn(server.run(
            Arc::new(Host(node.clone())),
            rx,
            ReplySender::new(tx, "desktop", 1),
            Arc::new(std::array::from_fn(|_| {
                std::sync::atomic::AtomicU64::new(0)
            })),
        ));
        send(
            &requests,
            1,
            &Frame::Desktop(Message::Attach {
                session_id: &[3; 16],
                delivery: Delivery::Reliable,
            }),
        )
        .await;
        host_commands.recv().await.unwrap();
        send(
            &requests,
            0,
            &Frame::Call {
                call_id: 1,
                action_id: "desktop.session.control",
                input_json: br#"{"stream_id":1}"#,
            },
        )
        .await;
        let control = replies.recv().await.unwrap();
        assert!(matches!(
            decode_muxed_frame(&control.wire).unwrap().frame,
            Frame::Result { ok: true, .. }
        ));
        host_commands.recv().await.unwrap();
        send(
            &requests,
            0,
            &Frame::Call {
                call_id: 2,
                action_id: "desktop.windows",
                input_json: br#"{"host_id":"node"}"#,
            },
        )
        .await;
        node.started.notified().await;
        send(
            &requests,
            1,
            &Frame::Close {
                code: 1000,
                reason: "viewer closed",
            },
        )
        .await;
        let released = tokio::time::timeout(Duration::from_millis(100), host_commands.recv()).await;
        node.release.notify_one();
        drop(requests);
        worker.await.unwrap();
        assert!(
            matches!(
                released,
                Ok(Some(crate::session::HostCommand::ReleaseInput))
            ),
            "remote inventory blocked viewer retirement and held-input release"
        );
    }

    /// A finite browser text burst can arrive in one socket read. It must keep
    /// the existing attachment usable after bounded command forwarding [D208].
    #[tokio::test]
    async fn finite_text_burst_preserves_viewer_control() {
        finite_burst_preserves_viewer_control(false).await;
    }

    #[tokio::test]
    async fn finite_resize_burst_preserves_viewer_control() {
        finite_burst_preserves_viewer_control(true).await;
    }

    fn burst_message(resize: bool, index: usize, scalar: char) -> Message<'static> {
        if resize {
            Message::Size {
                width: 640 + 2 * u16::try_from(index).unwrap(),
                height: 480,
                density_milli: 1000,
            }
        } else {
            Message::Input(infraternal_protocol::desktop::Input::Text {
                scalar: u32::from(scalar),
            })
        }
    }

    async fn finite_burst_preserves_viewer_control(resize: bool) {
        let server = DesktopServer::new(1);
        server.configure(true);
        let (session, mut host_commands) =
            Session::new([146; 16], "node".into(), "owner".into(), Arc::new(Owner));
        server.registry.insert(session).unwrap();
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (_cancel, cancelled) = watch::channel(false);
        let (_, requests, mut replies, worker) =
            counted_socket(&server, &active, &started, &cancelled);
        send(
            &requests,
            1,
            &Frame::Desktop(Message::Attach {
                session_id: &[146; 16],
                delivery: Delivery::Reliable,
            }),
        )
        .await;
        host_commands.recv().await.unwrap();
        send(
            &requests,
            0,
            &Frame::Call {
                call_id: 1,
                action_id: "desktop.session.control",
                input_json: br#"{"stream_id":1}"#,
            },
        )
        .await;
        let acquired = replies.recv().await.unwrap();
        assert!(matches!(
            decode_muxed_frame(&acquired.wire).unwrap().frame,
            Frame::Result { ok: true, .. }
        ));
        drop(acquired);
        host_commands.recv().await.unwrap();
        // Drain the real host queue independently. The burst fits the socket's
        // finite ingress queue, without sleeps or any artificial CPU load.
        let drain = tokio::spawn(async move {
            let mut forwarded = 0;
            while let Some(command) = host_commands.recv().await {
                forwarded += usize::from(if resize {
                    matches!(command, crate::session::HostCommand::Size { .. })
                } else {
                    matches!(
                        command,
                        crate::session::HostCommand::Input {
                            input: infraternal_protocol::desktop::Input::Text { .. },
                            ..
                        }
                    )
                });
            }
            forwarded
        });
        // Sixteen scalars fit the existing ingress queue exactly. Populate it
        // before yielding, matching a coalesced browser/socket delivery.
        for (index, scalar) in "ordinary text 🐈!".chars().enumerate() {
            let mut wire = Vec::new();
            encode_muxed_frame_into(
                1,
                &Frame::Desktop(burst_message(resize, index, scalar)),
                &mut wire,
            )
            .unwrap();
            requests.try_send(Bytes::from(wire)).unwrap();
        }
        send(
            &requests,
            0,
            &Frame::Call {
                call_id: 2,
                action_id: "desktop.session.control",
                input_json: br#"{"stream_id":1}"#,
            },
        )
        .await;
        let retained = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let reply = replies.recv().await.unwrap();
                if let Frame::Result { call_id: 2, ok, .. } =
                    decode_muxed_frame(&reply.wire).unwrap().frame
                {
                    break ok;
                }
            }
        })
        .await;
        drop(requests);
        worker.await.unwrap();
        server.configure(false);
        drop(server);
        let forwarded = drain.await.unwrap();
        assert!(
            matches!(retained, Ok(true)),
            "finite burst retired its viewer (resize={resize}, forwarded={forwarded})"
        );
        assert_eq!(forwarded, "ordinary text 🐈!".chars().count());
    }
}

#[cfg(test)]
/// The server reads an icon from an untrusted host in pieces and returns it
/// only when the bytes match the hash and pass the PNG check (#146, D349).
mod icon_tests {
    use super::*;
    use base64::Engine;
    use infraternal_plugin_api::streams::{Authority, WireLane, WireStreamDef};

    /// A host that answers `desktop.source.icon` from `png`, reporting `total` as its length.
    struct IconNode {
        png: Vec<u8>,
        total: usize,
    }
    impl NodeHost for IconNode {
        fn id(&self) -> &'static str {
            "mac"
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
            action: &'a str,
            input: &'a [u8],
        ) -> Operation<'a, Result<Vec<u8>, ()>> {
            Box::pin(async move {
                assert_eq!(action, "desktop.source.icon");
                let request: Value = serde_json::from_slice(input).map_err(|_| ())?;
                let offset =
                    usize::try_from(request["offset"].as_u64().ok_or(())?).map_err(|_| ())?;
                let end = self.png.len().min(offset + ICON_CHUNK_BYTES);
                let data = base64::engine::general_purpose::STANDARD.encode(&self.png[offset..end]);
                serde_json::to_vec(&json!({"total": self.total, "data": data})).map_err(|_| ())
            })
        }
        fn open<'a>(
            &'a self,
            _: &'static WireStreamDef,
            _: &'a [u8],
        ) -> Operation<'a, Result<Arc<dyn WireLane>, ()>> {
            Box::pin(async { Err(()) })
        }
    }
    /// Always-live authority for the fixture socket.
    struct Live;
    impl Authority for Live {
        fn permits(&self) -> bool {
            true
        }
        fn cancelled(&self) -> Operation<'_, ()> {
            Box::pin(std::future::pending())
        }
    }
    /// A browser socket of the host's owner.
    struct Browser(Arc<IconNode>);
    impl SocketHost for Browser {
        fn user_id(&self) -> &'static str {
            "owner"
        }
        fn token_hash(&self) -> &'static str {
            "fixture"
        }
        fn authority(&self) -> Arc<dyn Authority> {
            Arc::new(Live)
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
        fn node<'a>(&'a self, _: &'a str) -> Operation<'a, Option<Arc<dyn NodeHost>>> {
            Box::pin(async move { Some(self.0.clone() as Arc<dyn NodeHost>) })
        }
    }
    /// Asks the server for icon `sha256` from a host serving `png` with the given `total`.
    async fn fetch(png: Vec<u8>, total: usize, sha256: &str) -> Result<Value, Error> {
        let browser = Browser(Arc::new(IconNode { png, total }));
        let input = serde_json::to_vec(&json!({"host_id":"mac","sha256":sha256})).unwrap();
        DesktopServer::fetch_icon(&browser, &input).await
    }

    /// A 9 KiB icon arrives in three pieces and comes back whole.
    #[tokio::test]
    async fn an_honest_host_gives_the_whole_icon() {
        let png = crate::app_icons::tests::png(64, 64, 9000);
        let reply = fetch(png.clone(), png.len(), &content_hash(&png))
            .await
            .unwrap();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(reply["png"].as_str().unwrap())
            .unwrap();
        assert_eq!(decoded, png);
    }

    /// Bytes that do not match the requested hash, a bad PNG, a lying total
    /// and a malformed hash are all refused.
    #[tokio::test]
    async fn a_lying_host_is_refused() {
        let png = crate::app_icons::tests::png(64, 64, 0);
        let other = crate::app_icons::tests::png(64, 64, 10);
        assert!(
            fetch(other.clone(), other.len(), &content_hash(&png))
                .await
                .is_err()
        );
        let small = crate::app_icons::tests::png(32, 32, 0);
        assert!(
            fetch(small.clone(), small.len(), &content_hash(&small))
                .await
                .is_err()
        );
        assert!(
            fetch(png.clone(), MAX_ICON_PNG_BYTES + 1, &content_hash(&png))
                .await
                .is_err()
        );
        assert!(
            fetch(png.clone(), png.len() + 1, &content_hash(&png))
                .await
                .is_err()
        );
        assert!(fetch(png.clone(), png.len(), "ABC").await.is_err());
    }
}
