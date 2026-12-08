//! Serves the logs role over the common authenticated node service (D16, D416).

use crate::{
    channel::Channel,
    node_service::{Admitted, Handler, Served},
};
use infraternal_plugin_logs::{Snapshot, Store};
use infraternal_plugin_remote::node_permission::{CLOCK_SKEW, Grant, Scope, Subject};
use infraternal_protocol::{Frame, encode_frame_into};
use serde_json::json;
use std::{
    collections::HashMap,
    io,
    path::PathBuf,
    sync::{Arc, LazyLock, Mutex, PoisonError, Weak},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{OnceCell, Semaphore, watch},
    time::Instant,
};
use uuid::Uuid;

/// Bound a summary frame independently of the generic node stream limit.
const SUMMARY_BYTES: usize = 64 * 1024;
/// The process-wide collector cap covers the measured 1,000-source deployment.
const MAX_STREAMS: usize = 1024;
/// Versioned update action after a producer has been admitted.
pub(crate) const DELIVER_ACTION: &str = "logs.summary.replace";

/// Runs only when the coordinator issues a logs grant for this node. Until
/// then the node keeps no SQLite worker or database for this role.
pub(crate) struct Logs {
    /// Database path under the private infraternal agent state directory.
    path: PathBuf,
    /// Open once at the first authorized request.
    store: OnceCell<Store>,
    /// One slot per admitted stream, returned on every exit.
    slots: Semaphore,
    /// A new assignment cannot revive streams from an older generation.
    collector: watch::Sender<Option<Uuid>>,
    /// Lets a test put a decoded frame and the deadline on the same poll.
    #[cfg(test)]
    frame_probe: Mutex<Option<FrameProbe>>,
}

/// Test synchronization around the production frame wait.
#[cfg(test)]
struct FrameProbe {
    /// Tell the test the frame arrived and report this stream's real deadline.
    waiting: tokio::sync::oneshot::Sender<Instant>,
    /// Withhold readiness until the test advances the clock.
    ready: tokio::sync::oneshot::Receiver<()>,
    /// Signal if the dispatch future continued past the frame wait.
    dispatched: tokio::sync::oneshot::Sender<()>,
}

/// The producer and listener of one role must use the same writer pool.
static STORES: LazyLock<Mutex<HashMap<PathBuf, Weak<Logs>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

impl Logs {
    /// Create a handler without opening the store.
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            path,
            store: OnceCell::new(),
            slots: Semaphore::new(MAX_STREAMS),
            collector: watch::channel(None).0,
            #[cfg(test)]
            frame_probe: Mutex::new(None),
        }
    }

    /// Reuse the same storage handle for local capture and network requests.
    pub(crate) fn shared(path: PathBuf) -> Arc<Self> {
        let mut stores = STORES.lock().unwrap_or_else(PoisonError::into_inner);
        stores.retain(|_, store| store.strong_count() != 0);
        if let Some(existing) = stores.get(&path).and_then(Weak::upgrade) {
            return existing;
        }
        let store = Arc::new(Self::new(path.clone()));
        stores.insert(path, Arc::downgrade(&store));
        store
    }

    /// Open the store on demand after validating the grant kind and action.
    pub(crate) async fn store(&self) -> io::Result<&Store> {
        self.store
            .get_or_try_init(|| Store::open(&self.path))
            .await
            .map_err(io::Error::other)
    }

    /// Apply the trusted route. Notify admitted producers only on role changes.
    pub(crate) fn set_collector(&self, assignment: Option<Uuid>) {
        self.collector.send_if_modified(|current| {
            if *current == assignment {
                return false;
            }
            *current = assignment;
            true
        });
    }

    /// Whether this node still holds the stated collector assignment.
    pub(crate) fn holds_assignment(&self, assignment: Uuid) -> bool {
        *self.collector.borrow() == Some(assignment)
    }

    /// Let the socket test reach the real cap with one network connection.
    #[cfg(test)]
    pub(crate) fn reserve_all_but_one(
        &self,
    ) -> Result<tokio::sync::SemaphorePermit<'_>, tokio::sync::TryAcquireError> {
        self.slots
            .try_acquire_many(u32::try_from(MAX_STREAMS - 1).unwrap())
    }

    /// Pause the next received wire frame, then observe whether dispatch resumes.
    #[cfg(test)]
    pub(crate) fn probe_next_frame(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<Instant>,
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let (waiting, seen) = tokio::sync::oneshot::channel();
        let (release, ready) = tokio::sync::oneshot::channel();
        let (dispatched, ran) = tokio::sync::oneshot::channel();
        *self.frame_probe.lock().unwrap() = Some(FrameProbe {
            waiting,
            ready,
            dispatched,
        });
        (seen, release, ran)
    }

    /// Park a decoded frame only when a socket test requests the probe.
    #[cfg(test)]
    async fn probe_received_frame(&self, deadline: Instant) {
        let probe = self.frame_probe.lock().unwrap().take();
        if let Some(probe) = probe {
            let _ = probe.waiting.send(deadline);
            let _ = probe.ready.await;
            let _ = probe.dispatched.send(());
        }
    }

    /// Hold a stream only while the signed assignment and the admitted Mesh
    /// peer remain current. Put the deadline before ready frames in the select.
    async fn receive(
        &self,
        admitted: Admitted,
        source: Uuid,
        assignment: Uuid,
        peer: u64,
    ) -> io::Result<()> {
        if admitted.request != json!({}) || admitted.peer.0 != peer {
            return Err(refused());
        }
        let _slot = self.slots.try_acquire().map_err(|_| refused())?;
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?;
        let lifetime = Duration::from_secs(admitted.permission.expires_at).saturating_sub(wall);
        let authority = Authority {
            assignment: self.collector.subscribe(),
            mesh: admitted.mesh.clone(),
            generation: assignment,
            peer: admitted.peer,
            deadline: Instant::now() + lifetime,
        };
        authority
            .while_current(self.receive_frames(admitted, source, &authority))
            .await
    }

    /// Commit each fresh update before acknowledging it to the source.
    async fn receive_frames(
        &self,
        mut admitted: Admitted,
        source: Uuid,
        authority: &Authority,
    ) -> io::Result<()> {
        let store = self.store().await?;
        authority.check()?;
        admitted.accept(&json!({})).await?;
        let mut reply = Vec::new();
        loop {
            admitted.connection.limit_next_read(SUMMARY_BYTES + 64);
            let incoming = admitted.receive.next(&admitted.connection).await?;
            #[cfg(test)]
            self.probe_received_frame(authority.deadline).await;
            authority.check()?;
            let Frame::Call {
                call_id,
                action_id: DELIVER_ACTION,
                input_json,
            } = incoming.frame
            else {
                return Err(refused());
            };
            if incoming.stream_id != 0 || input_json.len() > SUMMARY_BYTES {
                return Err(refused());
            }
            let snapshot: Snapshot = serde_json::from_slice(input_json)?;
            let now = now()?;
            if !snapshot.is_current(now, CLOCK_SKEW.cast_signed()) {
                return Err(refused());
            }
            let queued = authority.clone();
            store
                .replace_recent_if(source, snapshot, now, move || queued.check().is_ok())
                .await
                .map_err(io::Error::other)?;
            authority.check()?;
            write_result(&admitted, &mut reply, call_id, b"{}").await?;
        }
    }
}

/// The signed and applied facts that keep one producer eligible to write.
#[derive(Clone)]
struct Authority {
    /// Current collector, including after the role is removed.
    assignment: watch::Receiver<Option<Uuid>>,
    /// Current mappings from Mesh identity to its assigned addresses.
    mesh: watch::Receiver<Option<infraternal_plugin_api::mesh_view::MeshView>>,
    /// Assignment carried in the signed grant.
    generation: Uuid,
    /// Mesh identity and source address seen when this connection arrived.
    peer: (u64, std::net::IpAddr),
    /// Local monotonic bound after the TLS connection is admitted.
    deadline: Instant,
}

impl Authority {
    /// Verify that the same Mesh identity still owns the admitted address.
    fn has_peer(&self, view: Option<&infraternal_plugin_api::mesh_view::MeshView>) -> bool {
        view.and_then(|view| view.peers.get(&self.peer.0))
            .is_some_and(|peer| peer.addresses.contains(&self.peer.1))
    }

    /// Cut the stream before polling service work when both are ready.
    async fn while_current<T>(
        &self,
        work: impl std::future::Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        self.check()?;
        let mut assignment = self.assignment.clone();
        let mut mesh = self.mesh.clone();
        let mut work = std::pin::pin!(work);
        let checked_work = std::future::poll_fn(|cx| {
            // A ready frame can wake us before the timer driver marks its
            // sleep ready. Check the clock before polling the frame anyway.
            if Instant::now() >= self.deadline {
                return std::task::Poll::Ready(Err(refused()));
            }
            work.as_mut().poll(cx)
        });
        tokio::select! {
            biased;
            _ = assignment.wait_for(|current| *current != Some(self.generation)) => Err(refused()),
            _ = mesh.wait_for(|view| !self.has_peer(view.as_ref())) => Err(refused()),
            () = tokio::time::sleep_until(self.deadline) => Err(refused()),
            result = checked_work => result,
        }
    }

    /// Recheck a ready frame or queued write against the live authority.
    fn check(&self) -> io::Result<()> {
        if Instant::now() >= self.deadline
            || *self.assignment.borrow() != Some(self.generation)
            || !self.has_peer(self.mesh.borrow().as_ref())
        {
            return Err(refused());
        }
        Ok(())
    }
}

/// Write one bounded service reply using the connection's reused encode buffer.
async fn write_result(
    admitted: &Admitted,
    buffer: &mut Vec<u8>,
    call_id: u32,
    json: &[u8],
) -> io::Result<()> {
    buffer.clear();
    encode_frame_into(
        &Frame::Result {
            call_id,
            ok: true,
            json,
        },
        buffer,
    )
    .map_err(io::Error::other)?;
    admitted.connection.write(buffer).await
}

impl Handler for Logs {
    /// Logs never handles a permission for another service.
    fn serves(&self, grant: &Grant) -> bool {
        matches!(grant, Grant::LogsDeliver { .. })
    }

    /// Only a node writes its own summary. This slice serves no dedicated reads.
    fn serve(self: Arc<Self>, admitted: Admitted) -> Served {
        Box::pin(async move {
            match (&admitted.permission.grant, admitted.permission.subject) {
                (Grant::LogsDeliver { assignment, peer }, Subject::Node(source))
                    if admitted.permission.allows(Scope::Write) =>
                {
                    let (assignment, peer) = (*assignment, *peer);
                    self.receive(admitted, source, assignment, peer).await
                }
                _ => Err(refused()),
            }
        })
    }
}

/// Get the local node's clock for retention and admission-time bounds.
pub(crate) fn now() -> io::Result<i64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    i64::try_from(elapsed.as_secs()).map_err(io::Error::other)
}

/// Keep protocol failures free of request content.
fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "logs request refused")
}
