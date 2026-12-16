//! The server's update controls over its private control socket, for `infraternal server update` (#211, D400).
//!
//! The running server already listens on `<data>/restart/control.sock`, a 0600 socket in a 0700
//! folder that only its own account (and root) can open; the restart and database checks use it.
//! This module adds one request kind to that socket: "run this `release.update.*` action". It is
//! how an operator on the server machine updates the server from a shell, without a browser and
//! without a passkey.
//!
//! **Why no passkey (D400).** The caller is identified by the kernel (`SO_PEERCRED`), not by
//! anything it sends: it must be root or the account the server runs as. Either one can already
//! replace the server's binary and its data on disk, so asking it for a passkey would protect
//! nothing. That caller is the *local operator*, one more identity of the server's single
//! authority check ([`crate::action_authority`], D318): the action is admitted and audited like
//! every other call, and the check itself grants it without a grant or a tap.
//!
//! **One service.** The action runs in the server process, through the very [`ReleaseService`]
//! the release plugin serves on the WebSocket and the HTTP API ([`register`] is called when the
//! plugin is built). Apply and roll back must run there: they wake the server's own quiet-window
//! task and restart loop, which another process cannot reach.
//!
//! **Wire format** (after the control socket's common header `[0, 0, 3]`):
//! - request: a big-endian `u16` length, then that many bytes of JSON
//!   `{"action": "<id>", "input": {…}}`, at most [`MAX_REQUEST`] bytes;
//! - reply: a big-endian `u32` length, then JSON `{"ok": true, "value": …}` or
//!   `{"ok": false, "error": "<fixed sentence>"}`, at most [`MAX_REPLY`] bytes.
//!
//! An apply or roll back restarts the server warm right after it answers, which closes this
//! connection; the reply can therefore be lost. Callers treat a closed connection after such a
//! request as "the switch started" and read the outcome from `release.update.status`.
//!
//! **Release channel (D436, #892, plan r4 G4, r5 H7).** The same request kind also runs
//! [`CHANNEL_ACTIONS`]: read the channel, change it, and read the newest release. They run
//! without a host, on the local path the stopped-server CLI uses, so a change is saved with no
//! signed-in authority. Reads admit root and the server's own account. When the server is the
//! unprivileged system server, a change admits root alone ([`channel_admitted`]), because that
//! choice is root's (owner question 3 default); the web and the API refuse it with the command.
//!
//! **Mesh administration (D400, #580, #640).** The same request kind routes the subnet
//! and publish node commands in [`MESH_ACTIONS`] to the running server's mesh service. Assignment
//! writes share the local operator's peer-credential check with subnet approvals.
use crate::action_authority::{ACTION_LIMIT, Caller, Gate};
use infraternal_plugin_api::{
    Operation, SocketHost,
    authority::{ActionCall, Admission, Refusal, Surface},
};
use infraternal_plugin_release::{
    descriptor::{CHANNEL_GET, CHANNEL_SET, LATEST, UPDATE_ACTIONS},
    service::ReleaseService,
};
use serde_json::{Value, json};
use sqlx::SqlitePool;
use std::{
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

/// The control socket's header for a release action: a zero length, then opcode 3.
///
/// Opcodes 1 (CA status) and 2 (open database) are the restart control's own.
pub const RELEASE_REQUEST: [u8; 3] = [0, 0, 3];
/// The opcode byte of [`RELEASE_REQUEST`], as the restart control reads it.
pub const RELEASE_OPCODE: u8 = 3;
/// Largest request body: an action id and a small input object.
pub const MAX_REQUEST: usize = 2048;
/// Largest reply body. A status is about 1 KiB and the history (30 entries) a few KiB.
pub const MAX_REPLY: usize = 256 * 1024;
/// How long either side waits for the other to send its part.
const IO_LIMIT: Duration = Duration::from_secs(5);

/// Whether this socket runs `action` as an update action: one of [`UPDATE_ACTIONS`]. Channel
/// actions are [`CHANNEL_ACTIONS`], with their own peer rule.
#[must_use]
pub fn is_update_action(action: &str) -> Option<&'static str> {
    UPDATE_ACTIONS
        .iter()
        .map(|update| update.id)
        .find(|id| *id == action)
}

/// The release channel actions this socket runs for `infraternal server channel` and
/// `infraternal server release latest` while the server runs (D436, #892).
pub const CHANNEL_ACTIONS: [&str; 3] = [CHANNEL_GET.id, CHANNEL_SET.id, LATEST.id];

/// Whether a peer with kernel uid `peer` may run the channel action `action` on a server
/// running as `server`. `root_only_change` is true for the unprivileged system server
/// ([`crate::system_scope::unprivileged_system`]).
///
/// Reads, and changes on any other server, admit root and the server's own account, as every
/// local operator action does (D400). A change on the unprivileged system server admits root
/// alone (plan r4 G4): the server's own account must not be able to pick its channel.
#[must_use]
pub fn channel_admitted(action: &str, peer: u32, server: u32, root_only_change: bool) -> bool {
    if action == CHANNEL_SET.id && root_only_change {
        return peer == 0;
    }
    CHANNEL_ACTIONS.contains(&action) && caller_allowed(peer, server)
}

/// Run one channel action for the local operator on `stream`: check the peer with
/// [`channel_admitted`], then call the release service without a host. The reply carries the
/// service's own fixed sentence on refusal.
async fn channel_reply(
    stream: &UnixStream,
    release: Option<LocalRelease>,
    data: &Path,
    action: &str,
    input: &Value,
) -> Value {
    let Some(release) = release else {
        return json!({"ok":false,"error":"release unavailable"});
    };
    let server = nix::unistd::geteuid().as_raw();
    let root_only_change = crate::system_scope::unprivileged_system(server, data);
    let admitted = stream
        .peer_cred()
        .is_ok_and(|peer| channel_admitted(action, peer.uid(), server, root_only_change));
    if !admitted {
        return json!({"ok":false,"error":"not permitted"});
    }
    let input = serde_json::to_vec(input).unwrap_or_default();
    match tokio::time::timeout(ACTION_LIMIT, release.service.call(action, &input, None)).await {
        Ok(Ok(value)) => json!({"ok":true,"value":value}),
        Ok(Err(error)) => json!({"ok":false,"error":error}),
        Err(_) => json!({"ok":false,"error":"the server did not finish in time"}),
    }
}

/// Local mesh actions for subnet routes (D197 M3) and Publish role assignments (#640). The
/// Publish actions are the ones every other surface runs, through the same check (D410). The
/// last reads which device is the server's own (#1116), for `server mesh status`.
#[cfg(feature = "mesh")]
pub const MESH_ACTIONS: [&str; 7] = [
    infraternal_plugin_mesh::publish_node_api::LIST,
    infraternal_plugin_mesh::publish_node_api::MARK,
    infraternal_plugin_mesh::publish_node_api::UNMARK,
    infraternal_plugin_mesh::route_api::LIST,
    infraternal_plugin_mesh::route_api::APPROVE,
    infraternal_plugin_mesh::route_api::REVOKE,
    infraternal_plugin_mesh::api::SERVER_DEVICE_ACTION,
];

/// What each served data folder registered. A production process serves one folder, so each list
/// holds one entry; a later registration for the same folder replaces the earlier one.
type Registry<T> = Mutex<Vec<(PathBuf, T)>>;

/// Make `value` what answers for the data folder `state`.
fn put<T>(registry: &Registry<T>, state: &Path, value: T) {
    let state = state.canonicalize().unwrap_or_else(|_| state.to_owned());
    let mut entries = registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    entries.retain(|(folder, _)| *folder != state);
    entries.push((state, value));
}

/// What answers for the data folder `data`; never another folder's.
fn get<T: Clone>(registry: &Registry<T>, data: &Path) -> Option<T> {
    let data = data.canonicalize().ok()?;
    registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(folder, _)| *folder == data)
        .map(|(_, value)| value.clone())
}

/// The release service of each served data folder.
static REGISTERED: Registry<LocalRelease> = Mutex::new(Vec::new());

/// What the control socket needs to run an update action: the server database its authority
/// check reads and the release service that carries the action out.
#[derive(Clone)]
pub struct LocalRelease {
    /// The server database.
    pool: SqlitePool,
    /// The release plugin's own service.
    service: ReleaseService,
}

impl LocalRelease {
    /// Bind a release service to the database of the same server.
    #[must_use]
    pub fn new(pool: SqlitePool, service: ReleaseService) -> Self {
        Self { pool, service }
    }
}

/// The local operator as a caller: the process at the other end of the control socket, as the
/// kernel described it.
pub(crate) struct LocalOperator {
    /// The way into the server's authority check for this peer.
    gate: Gate,
}

impl LocalOperator {
    /// The caller on `stream`, identified by its kernel peer credentials and nothing it sent.
    fn of(stream: &UnixStream, pool: SqlitePool) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self::with_uid(pool, stream.peer_cred()?.uid())))
    }

    /// The caller with kernel uid `uid`.
    pub(crate) fn with_uid(pool: SqlitePool, uid: u32) -> Self {
        Self {
            gate: Gate {
                admin_window: infraternal_plugin_api::AdminWindow::default(),
                pool,
                surface: Surface::Local,
                caller: Caller::Local { uid },
                refusal: Arc::default(),
            },
        }
    }
}

impl SocketHost for LocalOperator {
    /// The local operator is not a signed-in account; the check names the person it records.
    fn user_id(&self) -> &'static str {
        ""
    }
    fn token_hash(&self) -> &'static str {
        ""
    }
    fn authorized<'a>(
        &'a self,
        operation: Operation<'a, Result<(), ()>>,
    ) -> Operation<'a, Result<(), ()>> {
        operation
    }
    fn fresh(&self, _now: i64) -> Operation<'_, bool> {
        Box::pin(async { false })
    }
    fn live(&self) -> Operation<'_, bool> {
        Box::pin(async { true })
    }
    fn may_configure(&self) -> Operation<'_, bool> {
        Box::pin(async { false })
    }
    fn admit<'a>(
        &'a self,
        call: &'a ActionCall<'_>,
    ) -> Operation<'a, Result<Arc<dyn Admission>, Refusal>> {
        Box::pin(self.gate.admit(call))
    }
}

/// The database and mesh service of each served data folder (see [`register_mesh`]).
#[cfg(feature = "mesh")]
static REGISTERED_MESH: Registry<(SqlitePool, infraternal_plugin_mesh::api::MeshService)> =
    Mutex::new(Vec::new());

/// Remember the mesh service of the server whose database is `pool`, for [`MESH_ACTIONS`].
///
/// The data folder is the database file's folder, as for the release service; an in-memory
/// database (tests) registers nothing.
#[cfg(feature = "mesh")]
pub async fn register_mesh(
    pool: &sqlx::SqlitePool,
    service: infraternal_plugin_mesh::api::MeshService,
) {
    let Ok((_, _, filename)) = sqlx::query_as::<_, (i64, String, String)>(
        "SELECT seq,name,file FROM pragma_database_list WHERE name='main'",
    )
    .fetch_one(pool)
    .await
    else {
        return;
    };
    let Some(state) = Path::new(&filename)
        .parent()
        .filter(|_| !filename.is_empty())
    else {
        return;
    };
    put(&REGISTERED_MESH, state, (pool.clone(), service));
}

/// Run one mesh control action as the local operator (D400) for the server at `data`: the
/// publish node actions through the authority check, the route actions on their own local path.
#[cfg(feature = "mesh")]
async fn mesh_reply(stream: &UnixStream, data: &Path, action: &str, input: &Value) -> Value {
    let Some((pool, service)) = get(&REGISTERED_MESH, data) else {
        return json!({"ok":false,"error":"mesh unavailable"});
    };
    let Ok(operator) = LocalOperator::of(stream, pool) else {
        return json!({"ok":false,"error":"mesh unavailable"});
    };
    let input = serde_json::to_vec(input).unwrap_or_default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0);
    let execute = async {
        if action == infraternal_plugin_mesh::api::SERVER_DEVICE_ACTION {
            // Read-only: which device is the server's own, for root or the server's account.
            service.server_device_status().await
        } else if infraternal_plugin_mesh::descriptor::PUBLISH_ACTIONS
            .iter()
            .any(|publish| publish.id == action)
        {
            service
                .publish_assignment(operator.as_ref(), action, &input, now)
                .await
        } else {
            service.execute_local_route(action, &input, now).await
        }
    };
    match tokio::time::timeout(ACTION_LIMIT, execute).await {
        Ok(Ok(value)) => json!({"ok":true,"value":value}),
        Ok(Err(error)) => {
            let text = serde_json::from_slice::<Value>(error.wire_error())
                .ok()
                .and_then(|value| value["error"].as_str().map(str::to_owned))
                .unwrap_or_else(|| "mesh unavailable".to_owned());
            json!({"ok":false,"error":text})
        }
        Err(_) => json!({"ok":false,"error":"the server did not finish in time"}),
    }
}

/// Remember `release` as what serves the data folder `state`.
///
/// The release plugin calls this when the server builds it. [`registered`] answers for exactly
/// this folder.
pub fn register(state: &Path, release: LocalRelease) {
    put(&REGISTERED, state, release);
}

/// The service registered for the data folder `data`, if any.
#[must_use]
pub fn registered(data: &Path) -> Option<LocalRelease> {
    get(&REGISTERED, data)
}

/// Whether the control socket reads a request from this peer at all (D400). The authority check
/// asks the same question again for each action.
pub use crate::action_authority::caller_allowed;

/// One parsed request.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    /// One of [`UPDATE_ACTIONS`], [`CHANNEL_ACTIONS`] or [`MESH_ACTIONS`].
    action: String,
    /// The action's JSON input object.
    input: Value,
}

/// Answer one release request on `stream`, whose header ([`RELEASE_REQUEST`]) was already read.
///
/// The caller must have checked the peer with [`caller_allowed`] first. Runs the action as the
/// local operator through the authority check (no passkey, D400) and writes the reply. Run it in
/// its own task: an apply or roll back ends in a warm restart, and the control loop must stay
/// free to perform it.
///
/// # Errors
/// I/O and framing failures; the connection is then simply closed.
pub async fn answer(
    stream: &mut UnixStream,
    release: Option<LocalRelease>,
    data: &Path,
) -> io::Result<()> {
    let length = tokio::time::timeout(IO_LIMIT, stream.read_u16())
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    let length = usize::from(length);
    if length == 0 || length > MAX_REQUEST {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; length];
    tokio::time::timeout(IO_LIMIT, stream.read_exact(&mut body))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    let request = serde_json::from_slice::<Request>(&body);
    #[cfg(feature = "mesh")]
    if let Ok(request) = &request
        && let Some(action) = MESH_ACTIONS.iter().find(|id| **id == request.action)
    {
        let reply = mesh_reply(stream, data, action, &request.input).await;
        tracing::info!(
            action = *action,
            ok = reply["ok"].as_bool().unwrap_or(false),
            "server_mesh_control"
        );
        return write_reply(stream, &reply).await;
    }
    if let Ok(request) = &request
        && let Some(action) = CHANNEL_ACTIONS.iter().find(|id| **id == request.action)
    {
        let reply = channel_reply(stream, release, data, action, &request.input).await;
        // Only the fixed action id and the outcome are logged, never the input or the answer.
        tracing::info!(
            action = *action,
            ok = reply["ok"].as_bool().unwrap_or(false),
            "server_channel_control"
        );
        return write_reply(stream, &reply).await;
    }
    let action = request
        .as_ref()
        .ok()
        .and_then(|request| is_update_action(&request.action));
    let reply = match (request, release) {
        (Err(_), _) => json!({"ok":false,"error":"invalid input"}),
        (Ok(request), _) if is_update_action(&request.action).is_none() => {
            json!({"ok":false,"error":"not an update action"})
        }
        (Ok(_), None) => json!({"ok":false,"error":"release unavailable"}),
        (Ok(request), Some(release)) => {
            let input = serde_json::to_vec(&request.input).unwrap_or_default();
            let operator = LocalOperator::of(stream, release.pool)?;
            let call = release
                .service
                .call(&request.action, &input, Some(operator.as_ref()));
            match tokio::time::timeout(ACTION_LIMIT, call).await {
                Ok(Ok(value)) => json!({"ok":true,"value":value}),
                Ok(Err(error)) => json!({"ok":false,"error":error}),
                Err(_) => json!({"ok":false,"error":"the server did not finish in time"}),
            }
        }
    };
    // Only the fixed action id and the outcome are logged, never the input or the answer.
    tracing::info!(
        action = action.unwrap_or("unknown"),
        ok = reply["ok"].as_bool().unwrap_or(false),
        "server_update_control"
    );
    write_reply(stream, &reply).await
}

/// Write one framed reply: a big-endian `u32` length and the JSON body.
async fn write_reply(stream: &mut UnixStream, reply: &Value) -> io::Result<()> {
    let payload = serde_json::to_vec(reply).map_err(io::Error::other)?;
    if payload.len() > MAX_REPLY {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let length = u32::try_from(payload.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    tokio::time::timeout(IO_LIMIT, async {
        stream.write_u32(length).await?;
        stream.write_all(&payload).await
    })
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
}

/// Why a [`call`] did not return the action's answer.
#[derive(PartialEq, Eq)]
pub enum CallError {
    /// No server answers on this data folder's control socket.
    NotRunning,
    /// This account may not open the socket, or the process behind it is not the server's
    /// account: run it as root (or the server's account) on the server machine.
    NotAllowed,
    /// The connection closed before a reply. After an apply or roll back this is expected:
    /// the server restarted warm.
    Closed,
    /// The server refused the action, with its fixed sentence.
    Refused(String),
    /// The server requested a typed approval. Delivery details belong only in the caller output.
    Challenge(Value),
    /// The reply did not follow the format, or the socket failed in another way.
    Broken,
}

impl std::fmt::Debug for CallError {
    /// Report the outcome without exposing the approval link or code.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRunning => formatter.write_str("NotRunning"),
            Self::NotAllowed => formatter.write_str("NotAllowed"),
            Self::Closed => formatter.write_str("Closed"),
            Self::Refused(reason) => formatter.debug_tuple("Refused").field(reason).finish(),
            Self::Challenge(_) => formatter.write_str("Challenge"),
            Self::Broken => formatter.write_str("Broken"),
        }
    }
}

/// Run one `release.update.*` action on the server whose data folder is `data`.
///
/// Connects to `<data>/restart/control.sock` and checks the process at the other end by its
/// kernel credentials before sending anything: it must run as this account, or, when this is
/// root, as the account that owns `data` (the server's account). Then it sends `action` with
/// `input` and returns the action's JSON answer.
///
/// # Errors
/// See [`CallError`].
pub async fn call(data: &Path, action: &str, input: &Value) -> Result<Value, CallError> {
    use std::os::unix::fs::MetadataExt;
    let mut stream = match UnixStream::connect(data.join("restart/control.sock")).await {
        Ok(stream) => stream,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            return Err(CallError::NotAllowed);
        }
        Err(_) => return Err(CallError::NotRunning),
    };
    let me = nix::unistd::geteuid().as_raw();
    let peer = stream.peer_cred().map_err(|_| CallError::Broken)?.uid();
    let owner = std::fs::metadata(data).map(|m| m.uid()).ok();
    if peer != me && !(me == 0 && Some(peer) == owner) {
        return Err(CallError::NotAllowed);
    }
    let body = serde_json::to_vec(&Request {
        action: action.to_owned(),
        input: input.clone(),
    })
    .map_err(|_| CallError::Broken)?;
    if body.len() > MAX_REQUEST {
        return Err(CallError::Broken);
    }
    let length = u16::try_from(body.len()).map_err(|_| CallError::Broken)?;
    let sent = tokio::time::timeout(IO_LIMIT, async {
        stream.write_all(&RELEASE_REQUEST).await?;
        stream.write_u16(length).await?;
        stream.write_all(&body).await
    })
    .await;
    if !matches!(sent, Ok(Ok(()))) {
        return Err(CallError::Closed);
    }
    let received = tokio::time::timeout(ACTION_LIMIT + IO_LIMIT, async {
        let length = usize::try_from(stream.read_u32().await?).unwrap_or(usize::MAX);
        if length == 0 || length > MAX_REPLY {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        let mut payload = vec![0; length];
        stream.read_exact(&mut payload).await?;
        Ok(payload)
    })
    .await;
    let payload = match received {
        Ok(Ok(payload)) => payload,
        Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
            return Err(CallError::Closed);
        }
        Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset => {
            return Err(CallError::Closed);
        }
        _ => return Err(CallError::Broken),
    };
    let reply: Value = serde_json::from_slice(&payload).map_err(|_| CallError::Broken)?;
    match (
        reply["ok"].as_bool(),
        reply.get("value"),
        reply["error"].as_str(),
    ) {
        (Some(true), Some(value), _) => Ok(value.clone()),
        (Some(false), _, Some(error)) => Err(CallError::Refused(error.to_owned())),
        _ => Err(CallError::Broken),
    }
}

#[cfg(test)]
mod tests {
    //! The caller rules on their own; the socket round trip is proved in `release_update_tests`.
    use super::{CHANNEL_ACTIONS, caller_allowed, channel_admitted};
    use infraternal_plugin_release::descriptor::{CHANNEL_GET, CHANNEL_SET, LATEST};

    /// Root and the server's own account may update; every other account may not (D400).
    #[test]
    fn only_root_or_the_servers_account_may_update() {
        assert!(caller_allowed(0, 0));
        assert!(caller_allowed(0, 991));
        assert!(caller_allowed(991, 991));
        assert!(!caller_allowed(1000, 0));
        assert!(!caller_allowed(1000, 991));
        assert!(!caller_allowed(65534, 0));
    }

    /// Unprivileged system server account in these tests.
    const SERVER: u32 = 60_600;

    /// Reading the channel or the newest release admits root and the server's account, on
    /// every server, and nobody else.
    #[test]
    fn channel_reads_admit_root_and_the_server_account() {
        for action in [CHANNEL_GET.id, LATEST.id] {
            for root_only_change in [false, true] {
                assert!(channel_admitted(action, 0, SERVER, root_only_change));
                assert!(channel_admitted(action, SERVER, SERVER, root_only_change));
                assert!(!channel_admitted(action, 1000, SERVER, root_only_change));
            }
        }
    }

    /// On the unprivileged system server only root changes the channel (plan r4 G4).
    #[test]
    fn channel_set_is_root_only_on_the_unprivileged_system_server() {
        assert!(channel_admitted(CHANNEL_SET.id, 0, SERVER, true));
        assert!(!channel_admitted(CHANNEL_SET.id, SERVER, SERVER, true));
        assert!(!channel_admitted(CHANNEL_SET.id, 1000, SERVER, true));
    }

    /// Elsewhere the server's own account may change its channel, as before.
    #[test]
    fn channel_set_elsewhere_admits_root_and_the_server_account() {
        assert!(channel_admitted(CHANNEL_SET.id, 0, 1000, false));
        assert!(channel_admitted(CHANNEL_SET.id, 1000, 1000, false));
        assert!(!channel_admitted(CHANNEL_SET.id, 1001, 1000, false));
    }

    /// Only the three channel actions take this path; an update action never does.
    #[test]
    fn channel_actions_are_only_the_channel_reads_and_change() {
        assert!(!channel_admitted("release.update.rollback", 0, 0, false));
        assert!(!channel_admitted("release.channel.other", 0, 0, false));
        assert_eq!(CHANNEL_ACTIONS, [CHANNEL_GET.id, CHANNEL_SET.id, LATEST.id]);
    }
}
