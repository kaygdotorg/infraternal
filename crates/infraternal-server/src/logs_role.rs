//! Selects a D416 logs node and configures producers over existing authenticated host links.

use crate::{embedded::EmbeddedAgent, remote_runtime::RemoteHosts};
use futures_util::{StreamExt, stream};
use infraternal_plugin_logs::{SearchReply, Snapshot, Store};
use infraternal_plugin_remote::{
    node_permission::{CLOCK_SKEW, Grant, MAX_LIFETIME, Permission, Scope, Subject},
    node_transport,
};
use serde_json::json;
use sqlx::SqlitePool;
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::time::Instant;
use uuid::Uuid;

/// The role selected by the operator. A dedicated node is never replaced by
/// the local role just because it is temporarily unavailable.
enum Location {
    /// Stop any producer left configured before the coordinator restarted.
    Disabled,
    /// Store on the server's machine when no separate logs node was selected.
    Local(LocalStore),
    /// Store only on this enrolled node.
    Dedicated(Assignment),
}

/// A collector and the generation that must appear in its producer permits.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Assignment {
    /// Enrolled host that owns the summary.
    host: Uuid,
    /// Kept across coordinator restarts while the selection stays the same.
    generation: Uuid,
}

/// Local SQLite opens on demand and retries after transient startup errors.
struct LocalStore {
    /// The role keeps its place even when this path is temporarily unwritable.
    path: PathBuf,
    /// Only successful initialization is cached.
    store: tokio::sync::OnceCell<Store>,
}

impl LocalStore {
    /// Reserve the path without making storage a condition of server startup.
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            store: tokio::sync::OnceCell::new(),
        }
    }

    /// Open on demand. An error leaves the next read or capture free to retry.
    async fn get(&self) -> io::Result<&Store> {
        self.store
            .get_or_try_init(|| Store::open(&self.path))
            .await
            .map_err(io::Error::other)
    }
}

/// Save the selected collector before publishing any permits for it. Returning
/// to a former collector creates a fresh generation, even across restarts.
async fn select_assignment(
    pool: &SqlitePool,
    host: Option<Uuid>,
) -> io::Result<Option<Assignment>> {
    let mut tx = infraternal_plugin_api::storage::begin_immediate(pool)
        .await
        .map_err(io::Error::other)?;
    let (old_host, old_generation): (Option<Vec<u8>>, Option<Vec<u8>>) =
        sqlx::query_as("SELECT logs_collector,logs_generation FROM server_settings WHERE id=1")
            .fetch_one(&mut *tx)
            .await
            .map_err(io::Error::other)?;
    let decode = |value: Option<Vec<u8>>| {
        value
            .as_deref()
            .map(Uuid::from_slice)
            .transpose()
            .map_err(io::Error::other)
    };
    let old_host = decode(old_host)?;
    let old_generation = decode(old_generation)?;
    let generation = if old_host == host && old_generation.is_some() {
        old_generation
    } else {
        let generation = host.map(|_| Uuid::new_v4());
        if old_host != host || old_generation != generation {
            sqlx::query("UPDATE server_settings SET logs_collector=?,logs_generation=? WHERE id=1")
                .bind(host.as_ref().map(|id| id.as_bytes().as_slice()))
                .bind(generation.as_ref().map(|id| id.as_bytes().as_slice()))
                .execute(&mut *tx)
                .await
                .map_err(io::Error::other)?;
        }
        generation
    };
    tx.commit().await.map_err(io::Error::other)?;
    Ok(host
        .zip(generation)
        .map(|(host, generation)| Assignment { host, generation }))
}

/// The coordinator task for a logs-enabled server.
pub(crate) struct Role {
    /// Bound to the server router's lifetime.
    worker: tokio::task::JoinHandle<()>,
    /// What location to serve to the common action adapter.
    location: Arc<Location>,
}

impl Drop for Role {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

impl Role {
    /// Start no capture work unless the operator turns on recent log summaries.
    /// With no selected logs node, the server machine hosts the store.
    pub(crate) async fn start(
        data: &Path,
        pool: SqlitePool,
        hosts: RemoteHosts,
        local: EmbeddedAgent,
    ) -> io::Result<Arc<Self>> {
        let enabled = std::env::var_os("INFRATERNAL_LOGS").is_some_and(|enabled| enabled == "1");
        let selected = if enabled {
            match std::env::var("INFRATERNAL_LOGS_NODE") {
                Ok(node) => Some(Uuid::parse_str(&node).map_err(io::Error::other)?),
                Err(std::env::VarError::NotPresent) => None,
                Err(error) => return Err(io::Error::other(error)),
            }
        } else {
            None
        };
        let location = match select_assignment(&pool, selected).await? {
            Some(assignment) => Location::Dedicated(assignment),
            None if enabled => Location::Local(LocalStore::new(data.join("logs-summary.sqlite"))),
            None => Location::Disabled,
        };
        let location = Arc::new(location);
        let worker = tokio::spawn(run(Arc::clone(&location), pool, hosts, local));
        Ok(Arc::new(Self { worker, location }))
    }

    /// Report why this machine cannot answer a read from the shared action API.
    pub(crate) fn read_unavailable(&self) -> Option<&'static str> {
        match &*self.location {
            Location::Local(_) => None,
            Location::Dedicated(_) => Some("Direct log reads are off for this logs node."),
            Location::Disabled => Some("Recent log summaries are off."),
        }
    }

    /// Use the real local read path without starting the coordinator worker.
    #[cfg(test)]
    pub(crate) fn local_fixture(path: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            worker: tokio::spawn(std::future::pending()),
            location: Arc::new(Location::Local(LocalStore::new(path))),
        })
    }

    /// Read only this machine's store. A dedicated node never returns data
    /// through the coordinator.
    pub(crate) async fn search(
        &self,
        machine: Uuid,
        query: &str,
        now: i64,
    ) -> io::Result<serde_json::Value> {
        let Location::Local(store) = &*self.location else {
            return Err(io::ErrorKind::NotConnected.into());
        };
        let groups = store
            .get()
            .await?
            .search(machine, query, now)
            .await
            .map_err(io::Error::other)?;
        Ok(serde_json::to_value(SearchReply { groups })?)
    }
}

/// What one source should do after its collector assignment has been cleared.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProducerRoute {
    /// Stop collecting when the role is disabled.
    Disabled,
    /// Keep a live producer route and clear the old collector assignment.
    AwaitingCollector,
    /// Send the redacted cache to the coordinator machine's local store.
    Embedded,
    /// Deliver directly to the selected collector.
    Direct(Assignment, SocketAddr),
}

/// Receipts are scoped to the current authenticated source connection.
#[derive(Clone, Copy)]
struct ProducerState {
    /// A replaced connection must acknowledge its own withdrawal.
    generation: Uuid,
    /// The source confirmed that it no longer holds the collector role.
    withdrawn: bool,
    /// The route and permit refresh the source last confirmed.
    applied: Option<(ProducerRoute, Option<i64>)>,
    /// A failed disable needs another attempt even without inventory changes.
    disable_retry: Option<DisableRetry>,
}

/// Backoff belongs to the failed actor generation, so a reconnect can try immediately.
#[derive(Clone, Copy)]
struct DisableRetry {
    /// Earliest time to send the next disable.
    at: Instant,
    /// Delay used by this attempt, doubled after another failure.
    delay: Duration,
}

impl DisableRetry {
    /// Retry after one second, doubling up to thirty seconds while the failure persists.
    fn after(previous: Option<Self>) -> Self {
        let delay = previous.map_or(Duration::from_secs(1), |retry| {
            (retry.delay * 2).min(Duration::from_secs(30))
        });
        Self {
            at: Instant::now() + delay,
            delay,
        }
    }
}

/// Program the source routes. Only the local location is allowed to ask for
/// a snapshot over the coordinator link.
async fn run(location: Arc<Location>, pool: SqlitePool, hosts: RemoteHosts, local: EmbeddedAgent) {
    let mut configured = HashMap::<Uuid, ProducerState>::new();
    // D81: a five-minute bound refreshes expiring producer permissions and
    // keeps the local collector inside its fifteen-minute summary window.
    let mut read_interval = tokio::time::interval(Duration::from_secs(300));
    let mut sources_changed = hosts.5.subscribe();
    read_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        // D81: a disabled role only wakes for inventory changes or failed disables.
        let next_disable = configured
            .values()
            .filter_map(|state| state.disable_retry.map(|retry| retry.at))
            .min();
        let periodic = tokio::select! {
            change = sources_changed.changed() => {
                if change.is_err() { break; }
                false
            }
            _ = read_interval.tick(), if !matches!(&*location, Location::Disabled) => true,
            () = async {
                if let Some(deadline) = next_disable {
                    tokio::time::sleep_until(deadline).await;
                }
            }, if next_disable.is_some() => false,
        };
        let now = if matches!(&*location, Location::Disabled) {
            // Withdrawal uses a monotonic retry timer and needs no wall clock.
            0
        } else {
            let Ok(now) = crate::runtime::unix_seconds() else {
                continue;
            };
            now
        };
        let mut sources = hosts.logs_sources().await;
        let destination = match &*location {
            Location::Local(_) | Location::Disabled => None,
            Location::Dedicated(assignment) => {
                let mut ready = None;
                if let Some(address) = endpoint(&pool, assignment.host).await
                    && let Some((_, _, collector)) =
                        sources.iter().find(|(id, _, _)| *id == assignment.host)
                {
                    let active = json!({"own": {"machine": assignment.host, "assignment": assignment.generation}});
                    if matches!(
                        tokio::time::timeout(Duration::from_secs(3), set_route(collector, &active))
                            .await,
                        Ok(Ok(()))
                    ) {
                        ready = Some((*assignment, address));
                    }
                }
                sources.retain(|(id, _, _)| *id != assignment.host);
                ready
            }
        };
        let route = match (&*location, destination) {
            (Location::Disabled, _) => ProducerRoute::Disabled,
            (Location::Local(_), _) => ProducerRoute::Embedded,
            (Location::Dedicated(_), Some((assignment, address))) => {
                ProducerRoute::Direct(assignment, address)
            }
            (Location::Dedicated(_), None) => ProducerRoute::AwaitingCollector,
        };
        let previous = std::mem::take(&mut configured);
        let refresh = destination.is_some().then_some(now.div_euclid(300));
        let expected = (route, refresh);
        let embedded_source = (!matches!(&*location, Location::Local(_)))
            .then(|| (Uuid::nil(), Uuid::nil(), local.clone()));
        configured = stream::iter(sources.into_iter().chain(embedded_source))
            .map(|(id, generation, actor)| {
                let mut state = previous
                    .get(&id)
                    .copied()
                    .filter(|state| state.generation == generation)
                    .unwrap_or(ProducerState {
                        generation,
                        withdrawn: false,
                        applied: None,
                        disable_retry: None,
                    });
                let location = &location;
                let hosts = &hosts;
                let pool = &pool;
                async move {
                    let changed = state.applied != Some(expected);
                    if changed
                        && state
                            .disable_retry
                            .is_none_or(|retry| retry.at <= Instant::now())
                    {
                        let result = tokio::time::timeout(
                            Duration::from_secs(3),
                            configure(pool, hosts, &actor, id, route, now, &mut state.withdrawn),
                        )
                        .await;
                        let applied = matches!(result, Ok(Ok(())));
                        state.applied = applied.then_some(expected);
                        state.disable_retry = (!applied && route == ProducerRoute::Disabled)
                            .then(|| DisableRetry::after(state.disable_retry));
                    }
                    if state.applied == Some(expected)
                        && let Location::Local(local) = &**location
                        && (periodic || changed)
                        && let Ok(store) = local.get().await
                        && let Ok(Ok(Some(snapshot))) =
                            tokio::time::timeout(Duration::from_secs(3), snapshot(&actor)).await
                        && snapshot.is_current(now, CLOCK_SKEW.cast_signed())
                    {
                        let _ = store.replace(id, snapshot.captured, snapshot.groups).await;
                    }
                    (id, state)
                }
            })
            .buffer_unordered(16)
            .collect()
            .await;
        if periodic
            && let Location::Local(local) = &*location
            && let Ok(store) = local.get().await
        {
            #[cfg(target_os = "linux")]
            if let Ok(groups) = infraternal_plugin_logs::capture::journal().await {
                let _ = store.replace(Uuid::nil(), now, groups).await;
            }
            let _ = store.expire(now).await;
        }
    }
}

/// Read the published route and check enrollment in one SQLite snapshot.
/// Refresh both on reuse so a stored connection cannot bypass node removal.
async fn endpoint(pool: &SqlitePool, host: Uuid) -> Option<SocketAddr> {
    let address: Option<String> = sqlx::query_scalar(
        "SELECT json_extract(d.allocation_json, '$.allocation.assigned.\"' || n.id || '\".ipv4')
         FROM mesh_nodes AS n CROSS JOIN mesh_dataplane AS d
         WHERE n.dataplane_host = ?2 AND d.singleton = 1
           AND EXISTS (SELECT 1 FROM remote_hosts
                       WHERE id = ?1 AND mode = 'rootful' AND revoked_at IS NULL)
           AND NOT EXISTS (SELECT 1 FROM mesh_dataplane_removed WHERE host = n.dataplane_host)",
    )
    .bind(host.as_bytes().as_slice())
    .bind(host.to_string())
    .fetch_optional(pool)
    .await
    .ok()??;
    let address = address?.parse::<std::net::Ipv4Addr>().ok()?;
    Some(SocketAddr::new(address.into(), node_transport::PORT))
}

/// Withdraw the old collector before looking up Mesh or signing a new permit.
async fn configure(
    pool: &SqlitePool,
    hosts: &RemoteHosts,
    actor: &EmbeddedAgent,
    source: Uuid,
    route: ProducerRoute,
    now: i64,
    withdrawn: &mut bool,
) -> io::Result<()> {
    if matches!(
        route,
        ProducerRoute::AwaitingCollector | ProducerRoute::Direct(..)
    ) && !*withdrawn
    {
        set_route(actor, &json!("release_collector")).await?;
        // Keep the receipt even if permit preparation fails or is cancelled.
        *withdrawn = true;
    }
    let route = match route {
        ProducerRoute::Disabled => json!("disabled"),
        ProducerRoute::Embedded => json!("embedded"),
        ProducerRoute::AwaitingCollector => return Ok(()),
        ProducerRoute::Direct(assignment, address) => {
            let host = assignment.host;
            let peer = source_mesh_id(pool, source).await?;
            let raw = actor
                .call("logs.source.key".into(), b"{}".to_vec())
                .await
                .map_err(io::Error::other)?;
            let key: String = serde_json::from_slice(&raw)?;
            let mut client_key = [0_u8; 32];
            base16ct::mixed::decode(key.as_bytes(), &mut client_key).map_err(io::Error::other)?;
            let issued = u64::try_from(now).map_err(io::Error::other)?;
            let signed = hosts
                .grant_keys()
                .sign(Permission::new(
                    Subject::Node(source),
                    host,
                    Grant::LogsDeliver {
                        assignment: assignment.generation,
                        peer,
                    },
                    vec![Scope::Write],
                    client_key,
                    issued,
                    issued.saturating_add(MAX_LIFETIME),
                ))
                .ok_or(io::ErrorKind::NotConnected)?;
            let roots = signed
                .roots
                .iter()
                .map(|root| {
                    root.to_der()
                        .map(|bytes| format!("{:x}", base16ct::HexDisplay(&bytes)))
                })
                .collect::<Result<Vec<_>, _>>()
                .map_err(io::Error::other)?;
            json!({"direct": {
                "host": host, "address": address, "roots": roots,
                "permission": format!("{:x}", base16ct::HexDisplay(&signed.bytes)),
            }})
        }
    };
    set_route(actor, &route).await
}

/// Resolve a signed producer to the peer the collector sees on the Mesh.
/// The allocation code does not reuse a removed peer's mesh ID.
async fn source_mesh_id(pool: &SqlitePool, source: Uuid) -> io::Result<u64> {
    let host = if source.is_nil() {
        "server".to_owned()
    } else {
        source.to_string()
    };
    let id: i64 = sqlx::query_scalar("SELECT id FROM mesh_nodes WHERE dataplane_host=?")
        .bind(host)
        .fetch_one(pool)
        .await
        .map_err(io::Error::other)?;
    u64::try_from(id).map_err(io::Error::other)
}

/// Set a source route over its authenticated control stream.
async fn set_route(actor: &EmbeddedAgent, route: &serde_json::Value) -> io::Result<()> {
    actor
        .call("logs.source.configure".into(), serde_json::to_vec(route)?)
        .await
        .map_err(io::Error::other)?;
    Ok(())
}

/// Only called when the same machine as the coordinator was selected.
async fn snapshot(actor: &EmbeddedAgent) -> io::Result<Option<Snapshot>> {
    let Ok(raw) = actor
        .call("logs.source.snapshot".into(), b"{}".to_vec())
        .await
    else {
        return Ok(None);
    };
    serde_json::from_slice(&raw)
        .map(Some)
        .map_err(io::Error::other)
}

/// A one-machine deployment reads its local store without needing a node route or grant key.
#[cfg(test)]
#[tokio::test]
async fn local_role_searches_the_server_machines_store() {
    let dir =
        infraternal_test_support::SocketTempDir::in_root(std::env::temp_dir(), "summary.sqlite")
            .unwrap();
    let local = LocalStore::new(dir.path().join("summary.sqlite"));
    let store = local.get().await.unwrap();
    let host = Uuid::nil();
    let group = infraternal_plugin_logs::Group {
        event: infraternal_plugin_logs::Event::ServiceFailed,
        repeat: 4,
    };
    store.replace(host, 1_000, vec![group]).await.unwrap();
    let role = Role {
        location: Arc::new(Location::Local(local)),
        worker: tokio::spawn(std::future::pending()),
    };
    assert_eq!(
        role.search(host, "failed", 1_001).await.unwrap(),
        json!({ "groups": [group] })
    );
}

/// A dedicated role has no coordinator read route, even with valid local credentials.
#[cfg(test)]
#[tokio::test]
async fn dedicated_role_has_no_coordinator_read_path() {
    let role = Role {
        location: Arc::new(Location::Dedicated(Assignment {
            host: Uuid::new_v4(),
            generation: Uuid::new_v4(),
        })),
        worker: tokio::spawn(std::future::pending()),
    };
    assert_eq!(
        role.read_unavailable(),
        Some("Direct log reads are off for this logs node.")
    );
    assert_eq!(
        role.search(Uuid::nil(), "warning", 1)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
}

/// A disabled coordinator retries a failed withdrawal even with a quiet inventory.
#[tokio::test]
async fn disabled_logs_retries_withdrawal_without_an_inventory_change() {
    use bytes::{Buf, BytesMut};
    use infraternal_protocol::{DecodeError, Frame, decode_muxed_frame, encode_muxed_frame_into};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    let (socket, mut peer) = tokio::net::UnixStream::pair().unwrap();
    let (attempted, mut attempts) = tokio::sync::mpsc::unbounded_channel();
    let fixture = tokio::spawn(async move {
        let mut input = BytesMut::new();
        let mut failures = 2;
        loop {
            let frame = match decode_muxed_frame(&input) {
                Ok(frame) => frame,
                Err(DecodeError::Incomplete) => {
                    if peer.read_buf(&mut input).await.unwrap() == 0 {
                        return;
                    }
                    continue;
                }
                Err(error) => panic!("invalid fixture frame: {error:?}"),
            };
            let length = frame.wire_len;
            let reply = match frame.frame {
                Frame::Hello { .. } => Frame::Hello {
                    version: 1,
                    caps: 0,
                    client_info: "logs-fixture",
                },
                Frame::Call {
                    action_id: "logs.source.configure",
                    call_id,
                    input_json,
                } => {
                    assert_eq!(input_json, br#""disabled""#);
                    let ok = failures == 0;
                    failures -= usize::from(!ok);
                    attempted.send(Instant::now()).unwrap();
                    Frame::Result {
                        call_id,
                        ok,
                        json: b"{}",
                    }
                }
                _ => panic!("unexpected logs fixture request"),
            };
            let mut output = Vec::new();
            encode_muxed_frame_into(frame.stream_id, &reply, &mut output).unwrap();
            peer.write_all(&output).await.unwrap();
            input.advance(length);
        }
    });
    let hosts = RemoteHosts::default();
    let actor = EmbeddedAgent::from_test_socket(socket);
    let mut worker = Box::pin(run(
        Arc::new(Location::Disabled),
        pool,
        hosts.clone(),
        actor,
    ));
    assert!(futures_util::poll!(&mut worker).is_pending());
    let worker = tokio::spawn(worker);
    hosts.5.publish();

    let mut timeline = Vec::new();
    for _ in 0..3 {
        let time = tokio::time::timeout(Duration::from_secs(6), attempts.recv())
            .await
            .expect("disable withdrawal did not retry without an inventory event")
            .expect("control peer closed");
        timeline.push(time);
    }
    assert!(timeline[1] - timeline[0] >= Duration::from_secs(1));
    assert!(timeline[2] - timeline[1] >= Duration::from_secs(2));
    assert!(
        tokio::time::timeout(Duration::from_secs(5), attempts.recv())
            .await
            .is_err(),
        "the successful withdrawal did not stop retrying"
    );
    worker.abort();
    fixture.abort();
}

/// A fallback collector that starts with a full disk can recover in place.
#[cfg(all(test, target_os = "linux"))]
#[tokio::test]
#[ignore = "run on a private 1 MiB tmpfs using J1532_FULL_STORE_ROOT"]
async fn local_collector_recovers_from_disk_full_at_startup() {
    use std::io::Write;
    let root = std::env::var_os("J1532_FULL_STORE_ROOT").expect("private tmpfs fixture");
    let dir = infraternal_test_support::SocketTempDir::in_root(root, "summary.sqlite").unwrap();
    let filler = dir.path().join("fill");
    let mut file = std::fs::File::create(&filler).unwrap();
    let full = (0..512).find_map(|_| file.write_all(&[0_u8; 4096]).err());
    assert_eq!(
        full.map(|error| error.kind()),
        Some(io::ErrorKind::StorageFull)
    );
    drop(file);

    let local = LocalStore::new(dir.path().join("summary.sqlite"));
    let location = Arc::new(Location::Local(local));
    let role = Role {
        location: Arc::clone(&location),
        worker: tokio::spawn(std::future::pending()),
    };
    let machine = Uuid::nil();
    assert!(role.search(machine, "failed", 1_001).await.is_err());

    std::fs::remove_file(filler).unwrap();
    let Location::Local(local) = &*location else {
        unreachable!()
    };
    let group = infraternal_plugin_logs::Group {
        event: infraternal_plugin_logs::Event::ServiceFailed,
        repeat: 4,
    };
    local
        .get()
        .await
        .unwrap()
        .replace(machine, 1_000, vec![group])
        .await
        .unwrap();
    assert_eq!(
        role.search(machine, "failed", 1_001).await.unwrap(),
        json!({ "groups": [group] })
    );
}

/// The old collector receives withdrawal even when the replacement grant key is unavailable.
#[tokio::test]
async fn replacement_signing_failure_still_withdraws_the_old_logs_collector() {
    use bytes::{Buf, BytesMut};
    use infraternal_protocol::{DecodeError, Frame, decode_muxed_frame, encode_muxed_frame_into};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    sqlx::raw_sql("CREATE TABLE mesh_nodes(id INTEGER, dataplane_host TEXT);")
        .execute(&pool)
        .await
        .unwrap();
    let source = Uuid::new_v4();
    sqlx::query("INSERT INTO mesh_nodes VALUES (7, ?)")
        .bind(source.to_string())
        .execute(&pool)
        .await
        .unwrap();
    let (socket, mut peer) = tokio::net::UnixStream::pair().unwrap();
    let old_role = Arc::new(AtomicBool::new(true));
    let owner = Arc::clone(&old_role);
    let key_requested = Arc::new(AtomicBool::new(false));
    let reached_key = Arc::clone(&key_requested);
    let fixture = tokio::spawn(async move {
        let mut input = BytesMut::new();
        loop {
            let frame = match decode_muxed_frame(&input) {
                Ok(frame) => frame,
                Err(DecodeError::Incomplete) => {
                    if peer.read_buf(&mut input).await.unwrap() == 0 {
                        return;
                    }
                    continue;
                }
                Err(error) => panic!("invalid fixture frame: {error:?}"),
            };
            let length = frame.wire_len;
            let reply = match frame.frame {
                Frame::Hello { .. } => Frame::Hello {
                    version: 1,
                    caps: 0,
                    client_info: "logs-fixture",
                },
                Frame::Call {
                    action_id: "logs.source.key",
                    call_id,
                    ..
                } => {
                    reached_key.store(true, Ordering::Release);
                    Frame::Result {
                        call_id,
                        ok: true,
                        json:
                            br#""0000000000000000000000000000000000000000000000000000000000000000""#,
                    }
                }
                Frame::Call {
                    action_id: "logs.source.configure",
                    call_id,
                    input_json,
                } => {
                    assert_eq!(input_json, br#""release_collector""#);
                    owner.store(false, Ordering::Release);
                    Frame::Result {
                        call_id,
                        ok: true,
                        json: b"{}",
                    }
                }
                _ => panic!("unexpected logs fixture request"),
            };
            let mut output = Vec::new();
            encode_muxed_frame_into(frame.stream_id, &reply, &mut output).unwrap();
            peer.write_all(&output).await.unwrap();
            input.advance(length);
        }
    });
    let actor = EmbeddedAgent::from_test_socket(socket);
    let assignment = Assignment {
        host: Uuid::new_v4(),
        generation: Uuid::new_v4(),
    };
    let destination = ProducerRoute::Direct(
        assignment,
        SocketAddr::from(([127, 0, 0, 1], node_transport::PORT)),
    );
    let mut withdrawn = false;
    // The fixture serves the source key. No grant key is installed on the coordinator.
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        configure(
            &pool,
            &RemoteHosts::default(),
            &actor,
            source,
            destination,
            1_000,
            &mut withdrawn,
        ),
    )
    .await
    .unwrap();
    assert!(withdrawn, "a failed grant lost the withdrawal receipt");
    fixture.abort();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotConnected);
    assert!(key_requested.load(Ordering::Acquire));
    assert!(
        !old_role.load(Ordering::Acquire),
        "the former collector still accepts permits"
    );
}
