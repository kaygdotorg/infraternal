//! Which sign-ins and terminals the coordinator ended, and which permissions a
//! node has admitted, so a node can end direct connections at once when a person
//! signs out or loses access, and let a client resume without a new permission
//! while the shell is still theirs (contracts/node-service.md, provisional: J1527).
//!
//! The coordinator tells the node `node.sign_in.end` over its control channel,
//! either for a whole sign-in or for one terminal of it. The node then closes
//! the matching connections (the shells keep running) and refuses any later
//! admission that names them.
//!
//! **A denial is acknowledged only when it is durable.** [`Denials::end`]
//! enforces the denial in memory at once, then writes the list (private file,
//! written to a temporary file, synced, renamed) and only then returns `Ok`, which
//! is what the node acknowledges to the coordinator. A restart of the infraternal
//! agent reloads the list, so a permission that is still current cannot come back
//! to life. The list never evicts: at [`Denials::CAPACITY`] a new end is refused
//! (so the coordinator keeps it and tries again) rather than an old one dropped.
//! A denial is kept [`ENDED_FOR`], longer than any permission can be admitted.
//! The file lives in the infraternal agent's state directory, the place its other
//! denials (revoked logins) live.
//!
//! The list of resumable permissions stays in memory: after a restart a client
//! needs a new permission.

use infraternal_plugin_remote::node_permission::{Grant, Permission};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io::Write,
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;
use uuid::Uuid;

/// How long a denial stays: longer than a permission lives, so a permission
/// issued before the end is never admitted after it.
pub const ENDED_FOR: Duration = Duration::from_hours(24);
/// How long an admitted permission may be resumed after it expired.
pub const RESUME_FOR: Duration = Duration::from_hours(24);
/// The most admitted permissions kept for resuming; the oldest go first.
const MAX_RESUMABLE: usize = 4096;

/// What a denial covers: a sign-in, or one terminal of it. The nil terminal
/// means the whole sign-in.
type Key = (Uuid, Uuid);

/// The key of a denial for `sign_in` and, when given, one `session`.
fn key(sign_in: Uuid, session: Option<Uuid>) -> Key {
    (sign_in, session.unwrap_or_else(Uuid::nil))
}

/// Seconds since the Unix epoch.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// One stored denial.
#[derive(Serialize, Deserialize)]
struct Stored {
    sign_in: Uuid,
    session: Uuid,
    learned: u64,
}

/// The denials of one node process and, optionally, the file that keeps them.
struct Inner {
    /// Denials and the Unix second the node learned of each.
    ended: HashMap<Key, u64>,
    /// One signal for each watched denial key; `true` means ended.
    live: HashMap<Key, watch::Sender<bool>>,
    /// Where the list is kept, when it is kept.
    file: Option<PathBuf>,
}

/// The denials a node enforces. See the module docs.
pub struct Denials(Mutex<Inner>);

impl Denials {
    /// The most denials kept; a new end is refused beyond it.
    pub const CAPACITY: usize = 16_384;
    /// The file name inside the state directory.
    pub const FILE: &'static str = "node-denials.json";

    /// A list that is not kept anywhere (tests, and the default before the
    /// infraternal agent attaches its state directory).
    #[must_use]
    pub fn in_memory() -> Self {
        Self(Mutex::new(Inner {
            ended: HashMap::new(),
            live: HashMap::new(),
            file: None,
        }))
    }

    /// The list kept in `directory`, loading what an earlier process stored.
    ///
    /// # Errors
    /// Reports a file that exists and cannot be read; a missing file is an
    /// empty list.
    pub fn open(directory: &Path) -> std::io::Result<Self> {
        let denials = Self::in_memory();
        denials.attach(directory)?;
        Ok(denials)
    }

    /// Keep the list in `directory` from now on, merging what is stored there.
    ///
    /// # Errors
    /// Reports a file that exists and cannot be read.
    pub fn attach(&self, directory: &Path) -> std::io::Result<()> {
        let file = directory.join(Self::FILE);
        let stored: Vec<Stored> = match std::fs::read(&file) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };
        let mut inner = self.lock();
        let now = unix_now();
        for entry in stored {
            if now.saturating_sub(entry.learned) < ENDED_FOR.as_secs() {
                inner
                    .ended
                    .entry((entry.sign_in, entry.session))
                    .or_insert(entry.learned);
            }
        }
        inner.file = Some(file);
        Ok(())
    }

    /// How many denials are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().ended.len()
    }

    /// Whether no denial is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The state, usable after a panic elsewhere (the maps stay consistent).
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Deny `sign_in` (or one `session` of it) from now on and close its
    /// connections. Returns `Ok` only once the denial is durable; safe to repeat.
    ///
    /// # Errors
    /// An error means the coordinator must not treat the end as delivered: the
    /// denial may be enforced in memory but is not stored (or the list is full,
    /// and then nothing new is enforced).
    pub fn end(&self, sign_in: Uuid, session: Option<Uuid>) -> std::io::Result<()> {
        let mut inner = self.lock();
        let now = unix_now();
        inner
            .ended
            .retain(|_, learned| now.saturating_sub(*learned) < ENDED_FOR.as_secs());
        let wanted = key(sign_in, session);
        if !inner.ended.contains_key(&wanted) && inner.ended.len() >= Self::CAPACITY {
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull));
        }
        inner.ended.entry(wanted).or_insert(now);
        // Enforce first, then make it durable: a failed write never weakens the denial.
        let woken: Vec<Key> = inner
            .live
            .keys()
            .filter(|(live_sign_in, live_session)| {
                *live_sign_in == wanted.0 && (wanted.1.is_nil() || *live_session == wanted.1)
            })
            .copied()
            .collect();
        for live in woken {
            if let Some(signal) = inner.live.remove(&live) {
                signal.send_replace(true);
            }
        }
        let Some(file) = inner.file.clone() else {
            return Ok(());
        };
        let stored: Vec<Stored> = inner
            .ended
            .iter()
            .map(|((sign_in, session), learned)| Stored {
                sign_in: *sign_in,
                session: *session,
                learned: *learned,
            })
            .collect();
        drop(inner);
        write_durably(
            &file,
            &serde_json::to_vec(&stored).map_err(std::io::Error::other)?,
        )
    }

    /// Whether `sign_in` ended, as a whole or for `session`.
    #[must_use]
    pub fn ended(&self, sign_in: Uuid, session: Option<Uuid>) -> bool {
        let inner = self.lock();
        let live = |wanted: Key| {
            inner
                .ended
                .get(&wanted)
                .is_some_and(|learned| unix_now().saturating_sub(*learned) < ENDED_FOR.as_secs())
        };
        live(key(sign_in, None)) || session.is_some_and(|session| live(key(sign_in, Some(session))))
    }

    /// Watch `sign_in` (and `session` of it) for an end: `None` when it already
    /// ended, otherwise a watcher that resolves when it does.
    #[must_use]
    pub fn watch(&self, sign_in: Uuid, session: Option<Uuid>) -> Option<Watch> {
        if self.ended(sign_in, session) {
            return None;
        }
        let mut inner = self.lock();
        inner.live.retain(|_, signal| signal.receiver_count() > 0);
        let mut subscribe = |wanted: Key| {
            inner
                .live
                .entry(wanted)
                .or_insert_with(|| watch::Sender::new(false))
                .subscribe()
        };
        let whole = subscribe(key(sign_in, None));
        let one = session.map(|session| subscribe(key(sign_in, Some(session))));
        Some(Watch { whole, one })
    }
}

/// A watcher of one sign-in and, optionally, one terminal of it.
pub struct Watch {
    /// Signals the end of the whole sign-in.
    whole: watch::Receiver<bool>,
    /// Signals the end of one terminal of it.
    one: Option<watch::Receiver<bool>>,
}

impl Watch {
    /// Resolve when the sign-in, or the watched terminal, ends.
    pub async fn ended(&mut self) {
        let whole = self.whole.wait_for(|ended| *ended);
        match &mut self.one {
            Some(one) => {
                tokio::select! {
                    _ = whole => {}
                    _ = one.wait_for(|ended| *ended) => {}
                }
            }
            None => {
                let _ = whole.await;
            }
        }
    }
}

/// Write `bytes` to `file` so a crash leaves the old or the new content and the
/// new content is on disk before this returns: a private temporary file, synced,
/// renamed over `file`, and the directory synced.
fn write_durably(file: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let directory = file
        .parent()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let temporary = file.with_extension("tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut handle = options.open(&temporary)?;
    handle.write_all(bytes)?;
    handle.sync_all()?;
    std::fs::rename(&temporary, file)?;
    std::fs::File::open(directory)?.sync_all()
}

/// The process's denials; the infraternal agent attaches its state directory at start.
static DENIALS: LazyLock<Denials> = LazyLock::new(Denials::in_memory);

/// Keep this process's denials in `directory` from now on.
///
/// # Errors
/// Reports an unreadable file.
pub fn attach(directory: &Path) -> std::io::Result<()> {
    DENIALS.attach(directory)
}

/// Deny `sign_in` (or one `session` of it) from now on. See [`Denials::end`].
///
/// # Errors
/// An error means "do not acknowledge".
pub fn end(sign_in: Uuid, session: Option<Uuid>) -> std::io::Result<()> {
    DENIALS.end(sign_in, session)
}

/// Whether `sign_in` has ended, as a whole or for `session`.
#[must_use]
pub fn ended(sign_in: Uuid, session: Option<Uuid>) -> bool {
    DENIALS.ended(sign_in, session)
}

/// Watch `sign_in` and `session` of it for an end; `None` when already ended.
#[must_use]
pub fn watch(sign_in: Uuid, session: Option<Uuid>) -> Option<Watch> {
    DENIALS.watch(sign_in, session)
}

/// The terminal a grant names.
#[must_use]
pub fn session_of(grant: &Grant) -> Uuid {
    match grant {
        Grant::TerminalOpen { session, .. } | Grant::TerminalAttach { session } => *session,
    }
}

/// What a node remembers about one permission it admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Admitted {
    /// The client key the permission named.
    client_key: [u8; 32],
    /// When the node admitted it.
    at: Instant,
}

/// The permissions one node admitted, so a client may resume under one after
/// it expired. A node never creates an entry for a permission it refused.
#[derive(Default)]
pub struct Resumable {
    admitted: Mutex<HashMap<Uuid, Admitted>>,
}

impl Resumable {
    /// Remember that `permission` was admitted.
    pub fn admitted(&self, permission: &Permission) {
        let mut admitted = self.admitted.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        admitted.retain(|_, entry| now.duration_since(entry.at) < RESUME_FOR);
        if admitted.len() >= MAX_RESUMABLE
            && let Some(oldest) = admitted
                .iter()
                .min_by_key(|(_, entry)| entry.at)
                .map(|(id, _)| *id)
        {
            admitted.remove(&oldest);
        }
        admitted.insert(
            permission.id,
            Admitted {
                client_key: permission.client_key,
                at: now,
            },
        );
    }

    /// Whether the node admitted exactly this permission (its id and client key)
    /// less than [`RESUME_FOR`] ago, and its sign-in has not ended.
    #[must_use]
    pub fn may_resume(&self, permission: &Permission) -> bool {
        if permission
            .sign_in
            .is_some_and(|sign_in| ended(sign_in, Some(session_of(&permission.grant))))
        {
            return false;
        }
        self.admitted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&permission.id)
            .is_some_and(|entry| {
                entry.client_key == permission.client_key && entry.at.elapsed() < RESUME_FOR
            })
    }
}

/// Tests of the ledger and the resume list.
#[cfg(test)]
#[path = "node_sign_ins_tests.rs"]
mod tests;
