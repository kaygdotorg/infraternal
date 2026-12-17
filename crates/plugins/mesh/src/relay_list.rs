//! The relay list the coordinator pushes to every node, and the relay role it gives the server's node (D402 Q2–Q4).
//!
//! Both travel in one action, [`ACTION`] (`mesh.relays`), on the same authenticated
//! coordinator channel as the mesh configuration. It is a separate action rather than new
//! `Config` fields on purpose: `Config` and `Chunk` refuse unknown fields and are persisted in
//! `mesh-public.json`, which the previous release parses strictly, so a field there would
//! break rollback. A node that does not know the action refuses it, and the coordinator
//! stops sending it to that node until the node reconnects or its identity is read again.
//!
//! - Every node gets [`RelayList::relays`]: the relays it may use, in the coordinator's
//!   order. The node keeps the list in its own file ([`save`], [`load`]), so after a restart
//!   with the server down it still knows its relays (D285).
//! - Only the server's own node gets [`RelayList::serve`] (slice 1, D402 Q4): run the relay
//!   role with this relay leaf, on this port, refusing these revoked hosts. The relay is a
//!   role of the one binary, not part of the server process; the same message can name any
//!   node later. The node answers with the port it bound ([`RelaysReply::serving`]), and the
//!   coordinator then lists that relay for everyone else.
//!
//! Invariant: the relay list never needs a relayed path to arrive. It comes over the node's
//! coordinator link, which has its own TCP/TLS 443 fallback (D215, D291).

use std::sync::atomic::{AtomicU64, Ordering};

/// The wire contract and bounds that the coordinator and portable node share.
pub use infraternal_mesh_node::relay_list::{
    ACTION, BindRefused, MAX_ADDRESSES, MAX_RELAYS, MAX_REVOKED, RelayEntry, RelayList,
    RelaysReply, STREAM_BRIDGE_ADMITTED, STREAM_BRIDGE_CHUNK_MAX, STREAM_BRIDGE_DATA, STREAM_PATH,
    STREAM_SOCKET, ServeRelay, needs_socket_unit, valid_name,
};

#[cfg(test)]
use infraternal_mesh_node::relay_list::{MAX_PEM, MAX_ROOTS};

/// The node's file for the latest public relay intent, beside its other mesh state.
pub const FILE: &str = "mesh-relays.json";
/// A saved relay list is an action-shaped record, so loading and saving share its frame bound.
const MAX_FILE_BYTES: u64 = infraternal_plugin_api::MAX_ACTION_BYTES as u64;
/// Unique pending names keep concurrent saves from truncating or following one another's files.
static NEXT_PENDING: AtomicU64 = AtomicU64::new(0);

/// Save the public part of `list` in `directory`, atomically: a temporary file, fsync, rename.
/// # Errors
/// Storage failures; the previous file stays.
pub fn save(directory: &std::path::Path, list: &RelayList) -> std::io::Result<()> {
    use std::io::Write as _;
    let public = list.public();
    let bytes = serde_json::to_vec(&public).map_err(std::io::Error::other)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let (pending, mut file) = create_pending(directory)?;
    let result = (|| {
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&pending, directory.join(FILE))?;
        std::fs::File::open(directory)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&pending);
    }
    result
}

/// Create an owned, private pending file without replacing another writer's file.
/// # Errors
/// Returns the first filesystem error other than a pending-name collision.
fn create_pending(
    directory: &std::path::Path,
) -> std::io::Result<(std::path::PathBuf, std::fs::File)> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    for _ in 0..32 {
        let sequence = NEXT_PENDING.fetch_add(1, Ordering::Relaxed);
        let pending = directory.join(format!(".{FILE}.{}.{sequence}.pending", std::process::id()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&pending)
        {
            Ok(file) => {
                if let Err(error) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
                    drop(file);
                    let _ = std::fs::remove_file(&pending);
                    return Err(error);
                }
                return Ok((pending, file));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(std::io::ErrorKind::AlreadyExists.into())
}

/// The relay list saved in `directory`, or an empty one when there is none or it is unreadable
/// (a node without a saved list simply has no relays until the coordinator sends one).
#[must_use]
pub fn load(directory: &std::path::Path) -> RelayList {
    read_saved(directory.join(FILE).as_path())
        .ok()
        .and_then(|bytes| serde_json::from_slice::<RelayList>(&bytes).ok())
        .filter(RelayList::valid)
        .map_or_default(|list| list.public())
}

/// Read one owned regular file without following links, and stop at the action-frame limit.
/// # Errors
/// Refuses links, special files, unowned or multiply-linked files, a mode other than `0600`,
/// oversized input and I/O errors.
fn read_saved(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file()
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.nlink() != 1
        || metadata.mode() & 0o7777 != 0o600
        || metadata.len() > MAX_FILE_BYTES
    {
        // `save` always writes `0600`. A looser file was not written by this build: an earlier
        // one created it under the process umask, but nothing has been deployed (D548, #1137).
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let capacity = usize::try_from(metadata.len()).map_err(|_| std::io::ErrorKind::InvalidData)?;
    let mut bytes = Vec::with_capacity(capacity);
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

/// What one coordinator worker last sent its node, so it sends `mesh.relays` only on a change.
#[cfg(feature = "server")]
#[derive(Default)]
pub(crate) struct Pushed {
    /// The list the node accepted last.
    sent: Option<RelayList>,
    /// The node refused the action (an older node): stop until the worker reads the node's
    /// identity again.
    unsupported: bool,
    /// This node accepted a QUIC-only list after refusing the extended format.
    legacy: bool,
    /// Only a waiting DNS confirmation arms another relay delivery.
    pub(crate) dns_retry: Option<tokio::time::Instant>,
}

#[cfg(feature = "server")]
impl Pushed {
    /// Forget what was sent, after the node reconnected or changed identity.
    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Where the server's node gets its relay role from: the relay leaf identity the server keeps
/// (`server_leaf`'s relay rotation) and the port to try. Set once by the server.
#[cfg(feature = "server")]
#[derive(Clone)]
pub struct ServeSource {
    /// The current relay leaf (certificate PEM then key PEM), its DNS name and the CA roots,
    /// or `None` while none was issued yet (a CA locked since first start).
    pub identity: std::sync::Arc<dyn Fn() -> Option<ServeIdentity> + Send + Sync>,
    /// Wakes the server node's worker when the identity changes (a rotation).
    pub changes: tokio::sync::watch::Receiver<u64>,
    /// The UDP port the relay role tries first.
    pub port: u16,
    /// The server has an HTTP route for the role's stream entrance.
    pub websocket: bool,
}

/// One relay leaf as the server hands it to its node.
#[cfg(feature = "server")]
#[derive(Clone)]
pub struct ServeIdentity {
    pub name: String,
    pub leaf: String,
    pub roots: Vec<String>,
}

/// The serve source and the signal that it was set, kept together so the server node's worker
/// can never miss the moment the source appears (see [`ServeCell::follow`]).
///
/// A server whose CA is bootstrapped on its first run sets the source after its own node's
/// worker started; the worker waits on the signal to pick the source up instead of missing the
/// relay until a restart.
#[cfg(feature = "server")]
pub(crate) struct ServeCell {
    /// The source, set once.
    source: std::sync::OnceLock<ServeSource>,
    /// Flips to `true` right after `source` is set.
    set: tokio::sync::watch::Sender<bool>,
}

/// What the server node's worker watches for its relay role: the source's rotation changes
/// once the source exists, or until then a receiver that wakes when it is set.
#[cfg(feature = "server")]
pub(crate) struct Following {
    /// The source's rotation changes, when the source exists.
    pub updates: Option<tokio::sync::watch::Receiver<u64>>,
    /// Wakes once when the source is set, while `updates` is `None`.
    pub set: Option<tokio::sync::watch::Receiver<bool>>,
}

#[cfg(feature = "server")]
impl ServeCell {
    /// An empty cell.
    fn new() -> Self {
        Self {
            source: std::sync::OnceLock::new(),
            set: tokio::sync::watch::Sender::new(false),
        }
    }

    /// Set the source; later calls are ignored.
    fn set(&self, source: ServeSource) {
        if self.source.set(source).is_ok() {
            self.set.send_replace(true);
        }
    }

    /// The source, if it was set.
    fn get(&self) -> Option<&ServeSource> {
        self.source.get()
    }

    /// Start following the source.
    ///
    /// Subscribing marks the signal's current value seen, so the worker subscribes *before* it
    /// reads the source: a source set in between is then either read now or reported by the
    /// receiver. Reading first would lose it, and with it every later rotation.
    pub(crate) fn follow(&self) -> Following {
        self.follow_with(|| {})
    }

    /// [`Self::follow`] with `between` run after subscribing and before reading, so a test can
    /// set the source at the one moment that matters.
    fn follow_with(&self, between: impl FnOnce()) -> Following {
        let set = self.set.subscribe();
        between();
        match self.get() {
            Some(source) => Following {
                updates: Some(source.changes.clone()),
                set: None,
            },
            None => Following {
                updates: None,
                set: Some(set),
            },
        }
    }
}

/// The server's one serve source; read by its own node's worker.
#[cfg(feature = "server")]
static SERVE: std::sync::LazyLock<ServeCell> = std::sync::LazyLock::new(ServeCell::new);

/// Tell the coordinator how its own node runs the relay role. Without it no node relays.
#[cfg(feature = "server")]
pub fn set_serve_source(source: ServeSource) {
    SERVE.set(source);
}

/// Start following the serve source from the server node's worker; see [`ServeCell::follow`].
#[cfg(feature = "server")]
pub(crate) fn follow_serve_source() -> Following {
    SERVE.follow()
}

/// The source set by [`set_serve_source`], if any.
#[cfg(feature = "server")]
pub(crate) fn serve_source() -> Option<&'static ServeSource> {
    SERVE.get()
}

/// Send `channel`'s node the list it should have now, if it differs from what it has.
///
/// The server's node gets the relay role (with the revoked hosts read from the store's
/// removal tombstones) and no relays; when it answers with a bound port, that relay is
/// published to every other worker through `service`. Every other node gets the published
/// relays. A node that refuses the action is not asked again until [`Pushed::reset`]; the
/// server's own node is never written off.
#[cfg(feature = "server")]
pub(crate) async fn push(
    store: &crate::store::Store,
    service: &crate::api::MeshService,
    channel: &dyn infraternal_plugin_api::node_channel::NodeChannel,
    pushed: &mut Pushed,
) {
    if pushed.unsupported || pushed.dns_retry.is_some() {
        return;
    }
    let mut list = if channel.is_relay_host() {
        let Some(source) = serve_source() else {
            return;
        };
        let Some(identity) = (source.identity)() else {
            return;
        };
        let revoked = store.removed_hosts(MAX_REVOKED).await.unwrap_or_default();
        RelayList {
            relays: Vec::new(),
            serve: Some(ServeRelay {
                websocket: source.websocket,
                name: identity.name,
                port: source.port,
                leaf: identity.leaf,
                roots: identity.roots,
                revoked,
            }),
        }
    } else {
        RelayList {
            relays: service
                .server_relay()
                .into_iter()
                .map(|mut relay| {
                    relay.websocket &= !pushed.legacy;
                    relay
                })
                .collect(),
            serve: None,
        }
    };
    if pushed.sent.as_ref() == Some(&list) {
        return;
    }
    let Some(input) = action_input(&mut list) else {
        return;
    };
    let mut result = channel.call(ACTION, input).await;
    if !channel.is_relay_host()
        && list.relays.iter().any(|relay| relay.websocket)
        && result
            .as_ref()
            .is_err_and(|error| *error == infraternal_plugin_api::node_channel::CALL_REFUSED)
    {
        // Slice-1 nodes reject unknown fields. Retry their original format on the
        // same link and remember the choice until this node next identifies itself.
        for relay in &mut list.relays {
            relay.websocket = false;
        }
        let Some(input) = action_input(&mut list) else {
            return;
        };
        result = channel.call(ACTION, input).await;
        pushed.legacy = result.is_ok();
    }
    match result {
        Ok(reply) => {
            let Ok(reply) = serde_json::from_slice::<RelaysReply>(&reply) else {
                return;
            };
            if reply.dns_pending {
                pushed.dns_retry =
                    Some(tokio::time::Instant::now() + std::time::Duration::from_secs(5));
                return;
            }
            if !reply.accepted {
                return;
            }
            if let Some(serve) = &list.serve {
                if reply.serving.is_none() {
                    // The relay is on by default (D416, 2026-12-09); nodes get no relay until
                    // the operator frees the port or picks another. The cause comes from the
                    // node: its own log goes to the infraternal agent, not this journal.
                    // A missing or mismatched socket unit (D436, #892) is fixed by
                    // reinstalling, not by another port, so the fix comes with the cause.
                    let cause = reply
                        .bind_refused
                        .map_or("the relay did not start", BindRefused::reason);
                    let fix = reply.bind_refused.unwrap_or(BindRefused::Other).fix();
                    tracing::error!(
                        port = serve.port,
                        bind_refused = ?reply.bind_refused,
                        "relay: the relay on this server's host is not running: UDP {} could \
                         not be bound ({cause}); other nodes get no relay. To fix it, {fix}",
                        serve.port
                    );
                }
                service.set_server_relay(reply.serving.map(|port| RelayEntry {
                    name: serve.name.clone(),
                    port,
                    addresses: Vec::new(),
                    websocket: reply.websocket,
                }));
            }
            pushed.sent = Some(list);
        }
        // Only a node that answered with a refusal does not take the list; a timeout or a
        // lost channel is tried again on the next wake-up. The server's own node runs this
        // same binary, so it is never written off.
        Err(error) if error == infraternal_plugin_api::node_channel::CALL_REFUSED => {
            pushed.unsupported = !channel.is_relay_host();
        }
        Err(_) => {}
    }
}

/// Encode one relay list inside the action frame, trimming its oldest revocations as needed.
/// # Errors
/// Returns `None` if the remaining fields are invalid or cannot fit without dropping certificates.
/// Client-only production builds do not send relay-list actions; tests keep this encoder available
/// so the action-size bound remains covered without the server feature.
#[cfg(any(feature = "server", test))]
fn action_input(list: &mut RelayList) -> Option<Vec<u8>> {
    loop {
        let input = serde_json::to_vec(list).ok()?;
        if input.len() <= infraternal_plugin_api::MAX_ACTION_BYTES {
            return list.valid().then_some(input);
        }
        list.serve.as_mut()?.revoked.pop()?;
    }
}

#[cfg(test)]
mod tests {
    //! Bounds, names, redaction and the saved file.
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A valid relay role with a recognisable fake key.
    fn serve() -> ServeRelay {
        ServeRelay {
            websocket: false,
            name: "relay.example.org".into(),
            port: 443,
            leaf: "-----BEGIN PRIVATE KEY-----secret".into(),
            roots: vec!["root".into()],
            revoked: vec!["0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".into()],
        }
    }

    /// Names, ports and every bound are checked before a node takes a list.
    #[test]
    fn names_ports_and_bounds_are_checked() {
        for good in ["relay.example.org", "a", "x-1.y"] {
            assert!(valid_name(good), "{good}");
        }
        for bad in [
            "",
            "Relay.example.org",
            "a..b",
            "-a.b",
            "a-.b",
            "a b",
            "a_b",
            "é",
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
        let entry = |port| RelayEntry {
            name: "relay.example.org".into(),
            port,
            addresses: Vec::new(),
            websocket: false,
        };
        assert!(
            RelayList {
                relays: vec![entry(443)],
                serve: Some(serve())
            }
            .valid()
        );
        assert!(
            !RelayList {
                relays: vec![entry(0)],
                serve: None
            }
            .valid()
        );
        assert!(
            !RelayList {
                relays: vec![entry(443); MAX_RELAYS + 1],
                serve: None
            }
            .valid()
        );
        let mut revoked = serve();
        revoked.revoked = vec!["not-a-uuid".into()];
        assert!(
            !RelayList {
                relays: Vec::new(),
                serve: Some(revoked)
            }
            .valid()
        );
        let mut rootless = serve();
        rootless.roots.clear();
        assert!(
            !RelayList {
                relays: Vec::new(),
                serve: Some(rootless)
            }
            .valid()
        );
    }

    /// Even individually bounded PEM fields cannot make an action larger than its frame.
    #[test]
    fn a_relay_list_must_fit_the_action_frame() {
        let oversized = RelayList {
            relays: Vec::new(),
            serve: Some(ServeRelay {
                websocket: false,
                name: "relay.example.org".into(),
                port: 443,
                leaf: "l".repeat(MAX_PEM),
                roots: vec!["r".repeat(MAX_PEM); MAX_ROOTS],
                revoked: Vec::new(),
            }),
        };
        assert!(!oversized.valid(), "a list over 8 KiB must be refused");
    }

    /// The role's key stays out of `Debug` and the saved file; the public list round-trips.
    #[test]
    fn the_relay_key_never_reaches_debug_output_or_the_saved_file() {
        let list = RelayList {
            relays: Vec::new(),
            serve: Some(serve()),
        };
        assert!(!format!("{list:?}").contains("secret"));
        let directory = std::env::temp_dir().join(format!("relay-list-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        save(&directory, &list).unwrap();
        let saved = std::fs::read_to_string(directory.join(FILE)).unwrap();
        assert!(!saved.contains("secret"), "{saved}");
        assert_eq!(load(&directory), RelayList::default());
        let listed = RelayList {
            relays: vec![RelayEntry {
                name: "relay.example.org".into(),
                port: 443,
                addresses: vec!["198.51.100.7".parse().unwrap()],
                websocket: false,
            }],
            serve: None,
        };
        save(&directory, &listed).unwrap();
        assert_eq!(load(&directory), listed);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// The relay list file is private even when the process umask is permissive.
    #[test]
    fn saved_relay_list_has_private_mode() {
        use std::os::unix::fs::MetadataExt as _;

        let directory =
            std::env::temp_dir().join(format!("relay-list-mode-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        save(&directory, &RelayList::default()).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(directory.join(FILE))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A pre-existing pending symlink cannot redirect a save or truncate its target.
    #[cfg(unix)]
    #[test]
    fn save_does_not_follow_a_pending_symlink() {
        use std::os::unix::fs::symlink;

        let directory =
            std::env::temp_dir().join(format!("relay-list-pending-{}", std::process::id()));
        let target = std::env::temp_dir().join(format!("relay-list-target-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(&target, b"keep this file").unwrap();
        symlink(&target, directory.join(format!(".{FILE}.pending"))).unwrap();
        let sequence = NEXT_PENDING.load(Ordering::Relaxed);
        symlink(
            &target,
            directory.join(format!(".{FILE}.{}.{sequence}.pending", std::process::id())),
        )
        .unwrap();

        save(&directory, &RelayList::default()).unwrap();

        assert_eq!(std::fs::read(&target).unwrap(), b"keep this file");
        std::fs::remove_dir_all(&directory).unwrap();
        std::fs::remove_file(target).unwrap();
    }

    /// Oversized files and symlinks are ignored instead of being decoded as saved relay state.
    #[cfg(unix)]
    #[test]
    fn load_refuses_oversized_files_and_symlinks() {
        use std::os::unix::fs::symlink;

        let directory =
            std::env::temp_dir().join(format!("relay-list-load-{}", std::process::id()));
        let target =
            std::env::temp_dir().join(format!("relay-list-load-target-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join(FILE),
            vec![b' '; usize::try_from(MAX_FILE_BYTES).unwrap() + 1],
        )
        .unwrap();
        assert_eq!(load(&directory), RelayList::default());

        let target_list = RelayList {
            relays: vec![RelayEntry {
                name: "relay.example.org".into(),
                port: 3478,
                addresses: vec!["8.8.8.8".parse().unwrap()],
                websocket: false,
            }],
            serve: None,
        };
        std::fs::write(&target, serde_json::to_vec(&target_list).unwrap()).unwrap();
        std::fs::remove_file(directory.join(FILE)).unwrap();
        symlink(&target, directory.join(FILE)).unwrap();
        assert_eq!(load(&directory), RelayList::default());

        std::fs::remove_dir_all(&directory).unwrap();
        std::fs::remove_file(target).unwrap();
    }

    /// A saved list whose mode is not `0600` is refused like any other unsafe file: it loads as
    /// no relays, and its mode is left as it was, not repaired.
    #[cfg(unix)]
    #[test]
    fn a_relay_list_with_a_loose_mode_is_refused_not_repaired() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let directory =
            std::env::temp_dir().join(format!("relay-list-loose-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let list = RelayList {
            relays: vec![RelayEntry {
                name: "relay.example.org".into(),
                port: 3478,
                addresses: vec!["8.8.8.8".parse().unwrap()],
                websocket: false,
            }],
            serve: None,
        };
        save(&directory, &list).unwrap();

        assert_eq!(load(&directory), list, "the saved list loads at 0600");
        std::fs::set_permissions(directory.join(FILE), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert_eq!(load(&directory), RelayList::default());
        assert_eq!(
            std::fs::metadata(directory.join(FILE)).unwrap().mode() & 0o777,
            0o644
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A saved `{}` (what prod holds once a list without relays is saved) means no relays and
    /// no role, exactly like a missing file, and an empty list saves as `{}` (#837).
    #[test]
    fn an_empty_object_is_the_empty_list() {
        let directory = std::env::temp_dir().join(format!(
            "infraternal-relay-list-empty-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        assert_eq!(serde_json::to_string(&RelayList::default()).unwrap(), "{}");
        std::fs::write(directory.join(FILE), "{}").unwrap();
        let loaded = load(&directory);
        assert_eq!(loaded.relays, Vec::new());
        assert!(loaded.serve.is_none());
        assert_eq!(loaded, load(&directory.join("missing")));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A list or entry with an unknown field is refused, like every strict mesh shape.
    #[test]
    fn unknown_fields_are_refused() {
        assert!(serde_json::from_str::<RelayList>(r#"{"relays":[],"extra":1}"#).is_err());
        assert!(serde_json::from_str::<RelayEntry>(r#"{"name":"a","port":1,"via":"b"}"#).is_err());
    }

    /// A node says why its relay role could not bind, in a fixed set of words; anything else
    /// is refused, and a reply without the field still parses.
    #[test]
    fn a_bind_refusal_travels_in_the_reply() {
        let reply: RelaysReply =
            serde_json::from_str(r#"{"accepted":true,"bind_refused":"in_use"}"#).unwrap();
        assert_eq!(reply.bind_refused, Some(BindRefused::InUse));
        assert_eq!(
            serde_json::to_value(RelaysReply {
                accepted: true,
                bind_refused: Some(BindRefused::NotAllowed),
                ..RelaysReply::default()
            })
            .unwrap(),
            serde_json::json!({"accepted": true, "bind_refused": "not_allowed"})
        );
        assert!(
            serde_json::from_str::<RelaysReply>(r#"{"accepted":true,"bind_refused":"EADDRINUSE"}"#)
                .is_err()
        );
        let quiet: RelaysReply = serde_json::from_str(r#"{"accepted":true}"#).unwrap();
        assert_eq!(quiet.bind_refused, None);
        let unit: RelaysReply =
            serde_json::from_str(r#"{"accepted":true,"bind_refused":"needs_socket_unit"}"#)
                .unwrap();
        assert_eq!(unit.bind_refused, Some(BindRefused::NeedsSocketUnit));
        assert!(
            BindRefused::NeedsSocketUnit
                .fix()
                .contains("server init --system")
        );
        assert!(
            BindRefused::SocketUnitMismatch
                .fix()
                .contains("server init --system")
        );
        assert!(BindRefused::InUse.fix().contains("--relay-port"));
        assert_eq!(
            BindRefused::from_kind(std::io::ErrorKind::AddrInUse).reason(),
            "another program already uses it"
        );
    }

    /// A node without the relay's socket binds the port itself only outside socket
    /// activation, and only when it has root or the port is not a low one (#892 r10).
    #[test]
    fn relay_role_no_socket_stays_off_when_activated_or_low_port_without_root() {
        assert!(needs_socket_unit(443, false, false));
        assert!(needs_socket_unit(1, false, false));
        assert!(needs_socket_unit(8443, false, true));
        assert!(needs_socket_unit(443, true, true));
        assert!(!needs_socket_unit(443, true, false));
        assert!(!needs_socket_unit(1024, false, false));
        assert!(!needs_socket_unit(8443, false, false));
        // Port 0 asks for any free port, which needs no socket unit.
        assert!(!needs_socket_unit(0, false, false));
    }
}

#[cfg(all(test, feature = "server"))]
mod push_tests {
    //! The coordinator side: the server's node gets the role, the others get its relay.
    #![allow(clippy::expect_used, clippy::unwrap_used)]
    use super::*;
    use infraternal_plugin_api::{PluginOperation, node_channel::NodeChannel};
    use std::sync::{Arc, Mutex};

    /// A node channel that records each `mesh.relays` body and answers with `reply`.
    struct Recorder {
        server: bool,
        reply: Result<&'static str, &'static str>,
        sent: Mutex<Vec<serde_json::Value>>,
        /// Simulate a slice-1 node that refuses the optional WebSocket field.
        legacy: bool,
        changes: tokio::sync::watch::Sender<()>,
    }

    impl Recorder {
        /// A recorder that is the server's own node or not, answering every call with `reply`.
        fn new(server: bool, reply: Result<&'static str, &'static str>) -> Self {
            Self {
                server,
                reply,
                sent: Mutex::new(Vec::new()),
                legacy: false,
                changes: tokio::sync::watch::Sender::new(()),
            }
        }
        /// Every body sent so far.
        fn sent(&self) -> Vec<serde_json::Value> {
            self.sent.lock().unwrap().clone()
        }
    }

    impl NodeChannel for Recorder {
        fn id(&self) -> &'static str {
            "recorder"
        }
        fn observed_ip(&self) -> std::net::IpAddr {
            std::net::Ipv4Addr::LOCALHOST.into()
        }
        fn is_relay_host(&self) -> bool {
            self.server
        }
        fn changes(&self) -> tokio::sync::watch::Receiver<()> {
            self.changes.subscribe()
        }
        fn call(&self, action: &str, input: Vec<u8>) -> PluginOperation<'_, Vec<u8>> {
            assert_eq!(action, ACTION);
            let body: serde_json::Value = serde_json::from_slice(&input).unwrap();
            let refuses = self.legacy && body["relays"][0].get("websocket").is_some();
            self.sent.lock().unwrap().push(body);
            let reply = if refuses {
                Err(infraternal_plugin_api::node_channel::CALL_REFUSED)
            } else {
                self.reply.map(|reply| reply.as_bytes().to_vec())
            };
            Box::pin(async move { reply })
        }
    }

    /// The server node gets the role with the revoked hosts, others get its relay, and refusals stop retries.
    #[tokio::test]
    async fn the_server_node_serves_and_every_other_node_lists_its_relay() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("../../infraternal-server/migrations")
            .run(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO mesh_dataplane_removed(host) VALUES(?)")
            .bind("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")
            .execute(&pool)
            .await
            .unwrap();
        let service = crate::api::MeshService::new(pool);
        let store = service.dataplane();
        let (_changes, receiver) = tokio::sync::watch::channel(0);
        set_serve_source(ServeSource {
            websocket: false,
            identity: Arc::new(|| {
                Some(ServeIdentity {
                    name: "relay.example.org".into(),
                    leaf: "LEAF".into(),
                    roots: vec!["ROOT".into()],
                })
            }),
            changes: receiver,
            port: 3478,
        });

        let server = Recorder::new(true, Ok(r#"{"accepted":true,"serving":3478}"#));
        let mut pushed = Pushed::default();
        push(&store, &service, &server, &mut pushed).await;
        push(&store, &service, &server, &mut pushed).await;
        let sent = server.sent();
        assert_eq!(sent.len(), 1, "an unchanged list is not sent again");
        assert_eq!(sent[0]["serve"]["port"], 3478);
        assert_eq!(
            sent[0]["serve"]["revoked"],
            serde_json::json!(["0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"])
        );
        assert!(sent[0].get("relays").is_none());
        assert_eq!(
            service.server_relay(),
            Some(RelayEntry {
                name: "relay.example.org".into(),
                port: 3478,
                addresses: Vec::new(),
                websocket: false,
            })
        );

        let node = Recorder::new(false, Ok(r#"{"accepted":true}"#));
        let mut pushed = Pushed::default();
        push(&store, &service, &node, &mut pushed).await;
        assert_eq!(
            node.sent(),
            vec![serde_json::json!({"relays":[{"name":"relay.example.org","port":3478}]})]
        );

        // An older node refuses the action: it is not asked again until it reconnects.
        let older = Recorder::new(
            false,
            Err(infraternal_plugin_api::node_channel::CALL_REFUSED),
        );
        let mut pushed = Pushed::default();
        push(&store, &service, &older, &mut pushed).await;
        push(&store, &service, &older, &mut pushed).await;
        assert_eq!(older.sent().len(), 1);
        pushed.reset();
        push(&store, &service, &older, &mut pushed).await;
        assert_eq!(older.sent().len(), 2);
    }

    /// Older nodes keep a QUIC path when they refuse a list with transport metadata.
    #[tokio::test]
    async fn a_legacy_node_gets_the_original_list_after_refusing_websocket_metadata() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let service = crate::api::MeshService::new(pool);
        service.set_server_relay(Some(RelayEntry {
            name: "relay.example.org".into(),
            port: 443,
            addresses: Vec::new(),
            websocket: true,
        }));
        let node = Recorder {
            legacy: true,
            ..Recorder::new(false, Ok(r#"{"accepted":true}"#))
        };
        let mut pushed = Pushed::default();
        push(&service.dataplane(), &service, &node, &mut pushed).await;
        push(&service.dataplane(), &service, &node, &mut pushed).await;
        let sent = node.sent();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0]["relays"][0]["websocket"], true);
        assert!(sent[1]["relays"][0].get("websocket").is_none());
        assert_eq!(sent[1]["relays"][0]["port"], 443);
    }

    /// A serve source with no leaf yet, for the cell tests.
    #[cfg(feature = "server")]
    fn bare_source() -> (tokio::sync::watch::Sender<u64>, ServeSource) {
        let (changes, receiver) = tokio::sync::watch::channel(0);
        let source = ServeSource {
            websocket: false,
            identity: Arc::new(|| None),
            changes: receiver,
            port: 443,
        };
        (changes, source)
    }

    /// A source set between the worker's subscribe and read is still seen: the worker either
    /// holds the source or is woken for it (the lost wakeup the review found on #580).
    #[cfg(feature = "server")]
    #[test]
    fn a_source_set_while_the_worker_starts_is_never_missed() {
        let cell = ServeCell::new();
        let (changes, source) = bare_source();
        let following = cell.follow_with(|| cell.set(source));
        let woken = following
            .set
            .as_ref()
            .is_some_and(|set| set.has_changed().unwrap_or(false));
        assert!(
            following.updates.is_some() || woken,
            "the worker neither has the source nor will be woken for it"
        );
        // And the rotations that follow reach it.
        let mut updates = following
            .updates
            .unwrap_or_else(|| cell.get().unwrap().changes.clone());
        changes.send_replace(1);
        assert!(updates.has_changed().unwrap());
        assert_eq!(*updates.borrow_and_update(), 1);
    }

    /// A worker that starts before the source exists is woken when it is set.
    #[cfg(feature = "server")]
    #[test]
    fn a_worker_started_before_the_source_is_woken_when_it_is_set() {
        let cell = ServeCell::new();
        let following = cell.follow();
        assert!(following.updates.is_none());
        let set = following.set.unwrap();
        assert!(!set.has_changed().unwrap());
        let (_changes, source) = bare_source();
        cell.set(source);
        assert!(set.has_changed().unwrap());
        assert!(cell.get().is_some());
    }

    /// The server keeps newest revocations while trimming the oldest to fit an 8 KiB action.
    #[test]
    fn large_relay_certificates_trim_old_revocations_to_fit() {
        let revoked = (0..MAX_REVOKED)
            .map(|host| format!("00000000-0000-0000-0000-{host:012x}"))
            .collect::<Vec<_>>();
        let mut list = RelayList {
            relays: Vec::new(),
            serve: Some(ServeRelay {
                websocket: false,
                name: "relay.example.org".into(),
                port: 443,
                leaf: "l".repeat(1_800),
                roots: vec!["r".repeat(1_800); 2],
                revoked: revoked.clone(),
            }),
        };

        let input =
            action_input(&mut list).expect("the certificate fields fit without all revocations");
        let decoded: RelayList = serde_json::from_slice(&input).unwrap();
        let kept = &decoded.serve.as_ref().unwrap().revoked;
        assert!(input.len() <= infraternal_plugin_api::MAX_ACTION_BYTES);
        assert!(!kept.is_empty() && kept.len() < revoked.len());
        assert_eq!(
            kept,
            &revoked[..kept.len()],
            "the newest entries remain first"
        );
    }

    /// #1116: the relay host (the server process's embedded channel) gets the relay role from
    /// its own worker before any device is a mesh member, and is never asked for anything else
    /// (the recorder refuses any other action). Its bound relay is published to the other workers.
    #[tokio::test]
    async fn the_relay_host_serves_before_any_device_is_a_mesh_member() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("../../infraternal-server/migrations")
            .run(&pool)
            .await
            .unwrap();
        let service = crate::api::MeshService::new(pool);
        let (_changes, receiver) = tokio::sync::watch::channel(0);
        // The serve source is set once per process; another test may have set the same one.
        set_serve_source(ServeSource {
            websocket: false,
            identity: Arc::new(|| {
                Some(ServeIdentity {
                    name: "relay.example.org".into(),
                    leaf: "LEAF".into(),
                    roots: vec!["ROOT".into()],
                })
            }),
            changes: receiver,
            port: 3478,
        });
        let mut published = service.subscribe_server_relay();
        let relay = Arc::new(Recorder::new(
            true,
            Ok(r#"{"accepted":true,"serving":3478}"#),
        ));
        let worker = tokio::spawn(crate::node_coordination::run(
            service.dataplane(),
            service.clone(),
            relay.clone(),
            Arc::new(tokio::sync::Semaphore::new(1)),
        ));
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            published.wait_for(Option::is_some),
        )
        .await
        .expect("the relay host's relay was not published")
        .unwrap();
        assert!(!worker.is_finished(), "the relay host's worker ended");
        let sent = relay.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["serve"]["port"], 3478);
        assert!(sent[0].get("relays").is_none());
        worker.abort();
    }

    /// The relay host's channel records the server's configured address as it is connected,
    /// before its worker first runs (#1116). Recorded later, a device channel connected right
    /// after it could find no address, and the server's own device would be attached at an
    /// address only the server's computer can reach.
    #[tokio::test]
    async fn the_server_address_is_recorded_when_the_relay_host_connects() {
        use infraternal_plugin_api::Plugin as _;
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("../../infraternal-server/migrations")
            .run(&pool)
            .await
            .unwrap();
        let plugin = crate::socket::MeshPlugin::new(pool);
        let relay = Arc::new(Recorder::new(true, Ok("{}")));
        assert_eq!(plugin.service().server_address(), None);
        let work = plugin.node_connected(relay.clone());
        assert!(work.is_some());
        assert_eq!(
            plugin.service().server_address(),
            Some(relay.observed_ip()),
            "recorded before the relay host's worker ran"
        );
    }
}
