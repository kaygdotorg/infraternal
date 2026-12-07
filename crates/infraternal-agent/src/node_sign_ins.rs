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

use infraternal_plugin_remote::node_permission::{self, Grant, MAX_STREAM, Permission};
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

/// How long a denial stays: longer than any connection can run ([`MAX_STREAM`]),
/// so a permission issued before the end is never admitted after it.
pub const ENDED_FOR: Duration = Duration::from_hours(24 * 8);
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

/// Seconds on `CLOCK_BOOTTIME`: it counts the time the machine is suspended and
/// no one can set it, so a stream bound measured on it is not extended by a
/// wall-clock change or a sleeping laptop.
#[must_use]
pub fn boot_now() -> u64 {
    nix::time::clock_gettime(nix::time::ClockId::CLOCK_BOOTTIME)
        .map_or(0, |at| u64::try_from(at.tv_sec()).unwrap_or(0))
}

/// Wait until [`boot_now`] reaches `at`. It uses a boot-time timer, which fires
/// at once on resume if the moment passed while suspended; where one cannot be
/// made it checks the boot clock at most once a minute.
pub async fn boot_sleep_until(at: u64) {
    use nix::sys::timerfd::{ClockId, Expiration, TimerFd, TimerFlags, TimerSetTimeFlags};
    if boot_now() >= at {
        return;
    }
    let armed = (|| {
        let timer = TimerFd::new(
            ClockId::CLOCK_BOOTTIME,
            TimerFlags::TFD_NONBLOCK | TimerFlags::TFD_CLOEXEC,
        )
        .ok()?;
        let target = nix::sys::time::TimeSpec::new(i64::try_from(at).ok()?, 0);
        timer
            .set(
                Expiration::OneShot(target),
                TimerSetTimeFlags::TFD_TIMER_ABSTIME,
            )
            .ok()?;
        // The duplicate shares the armed timer and is what the reactor polls.
        let owned = std::os::fd::AsFd::as_fd(&timer).try_clone_to_owned().ok()?;
        // `with_interest` is deprecated for raw descriptors; ours is an owned one, which is
        // what makes it sound, and the replacement is `unsafe`, which this crate forbids.
        #[allow(deprecated)]
        let registered =
            tokio::io::unix::AsyncFd::with_interest(owned, tokio::io::Interest::READABLE).ok();
        registered
    })();
    if let Some(timer) = armed
        && let Ok(mut ready) = timer.readable().await
    {
        ready.clear_ready();
        return;
    }
    while boot_now() < at {
        tokio::time::sleep(Duration::from_secs(
            at.saturating_sub(boot_now()).clamp(1, 60),
        ))
        .await;
    }
}

/// What one admitted connection tells the registry, so a renewal can find it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stream {
    /// The person the permission was issued to.
    pub person: Option<Uuid>,
    /// The account of the grant, when it names one.
    pub account: Option<String>,
    /// When it ends: seconds on [`boot_now`]'s clock, set at admission.
    pub ends_at: u64,
}

/// The boot-clock second a connection admitted now must end at: the least of
/// [`MAX_STREAM`] from now, the permission's `stream_until` and the grant key
/// certificate's end, both read from the same verified bytes and measured once,
/// at admission, from the wall clock, so no later wall-clock change moves it.
#[must_use]
pub fn ends_at(wall_now: u64, boot_now: u64, stream_until: u64, certificate_end: u64) -> u64 {
    let left = stream_until
        .min(certificate_end)
        .saturating_sub(wall_now)
        .min(MAX_STREAM);
    boot_now.saturating_add(left)
}

/// The generation that stands for "every generation": a whole sign-in's end.
pub const ALL: u64 = u64::MAX;

/// One stored denial.
#[derive(Serialize, Deserialize)]
struct Stored {
    sign_in: Uuid,
    session: Uuid,
    /// Every generation up to and including this one is denied.
    #[serde(default = "all")]
    through: u64,
    learned: u64,
}

/// The default of a denial stored without a generation: all of them.
const fn all() -> u64 {
    ALL
}

/// What is known of one denial.
#[derive(Clone, Copy)]
struct Denial {
    /// Every generation up to and including this one is denied.
    through: u64,
    /// The Unix second the node learned of it.
    learned: u64,
}

/// The denials of one node process and, optionally, the file that keeps them.
struct Inner {
    /// Denials by sign-in and terminal.
    ended: HashMap<Key, Denial>,
    /// One signal for each watched key, carrying the highest generation cut so far
    /// (`None` before any cut).
    live: HashMap<Key, watch::Sender<Option<u64>>>,
    /// The open connections, so a renewal can move the end of the right ones.
    streams: Vec<Open>,
    /// Where the list is kept, when it is kept.
    file: Option<PathBuf>,
    /// Whether an end may be acknowledged without a file. Only a list built for
    /// tests may; the process's list never acknowledges before its file is attached.
    memory_only: bool,
}

/// One open connection as the registry knows it.
struct Open {
    sign_in: Uuid,
    session: Uuid,
    generation: u64,
    stream: Stream,
    /// The connection's end on the boot clock; its watcher reads it.
    ends_at: watch::Sender<u64>,
}

impl Inner {
    /// Whether `generation` of `sign_in`'s `session` is denied, as part of the
    /// whole sign-in or for the terminal alone.
    fn denied(&self, sign_in: Uuid, session: Option<Uuid>, generation: u64) -> bool {
        let now = unix_now();
        let covers = |wanted: Key| {
            self.ended.get(&wanted).is_some_and(|denial| {
                now.saturating_sub(denial.learned) < ENDED_FOR.as_secs()
                    && denial.through >= generation
            })
        };
        covers(key(sign_in, None))
            || session.is_some_and(|session| covers(key(sign_in, Some(session))))
    }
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
        let denials = Self::unattached();
        denials.lock().memory_only = true;
        denials
    }

    /// A list with no file yet: it enforces an end in memory but refuses to
    /// acknowledge it until [`Self::attach`] gives it a place to keep it.
    #[must_use]
    pub fn unattached() -> Self {
        Self(Mutex::new(Inner {
            ended: HashMap::new(),
            live: HashMap::new(),
            streams: Vec::new(),
            file: None,
            memory_only: false,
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
                let denial = inner
                    .ended
                    .entry((entry.sign_in, entry.session))
                    .or_insert(Denial {
                        through: entry.through,
                        learned: entry.learned,
                    });
                denial.through = denial.through.max(entry.through);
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

    /// Deny every generation up to and including `through` of `sign_in` (or of
    /// one `session` of it) from now on and close the connections of those
    /// generations. [`ALL`] denies everything, as a sign-out does. Returns `Ok`
    /// only once the denial is durable; safe to repeat, and a lower `through`
    /// never weakens a higher one.
    ///
    /// # Errors
    /// An error means the coordinator must not treat the end as delivered: the
    /// denial may be enforced in memory but is not stored (or the list is full,
    /// and then nothing new is enforced).
    pub fn end(&self, sign_in: Uuid, session: Option<Uuid>, through: u64) -> std::io::Result<()> {
        let mut inner = self.lock();
        let now = unix_now();
        inner
            .ended
            .retain(|_, denial| now.saturating_sub(denial.learned) < ENDED_FOR.as_secs());
        let wanted = key(sign_in, session);
        if !inner.ended.contains_key(&wanted) && inner.ended.len() >= Self::CAPACITY {
            // No new denial can be stored, but the person must still be cut at once:
            // the live connections it covers are closed now, and while the ledger is
            // full no new connection is admitted (see `admit`). The end is not
            // acknowledged, so the coordinator keeps it and tries again.
            Self::cut_live(&mut inner, wanted, through);
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull));
        }
        let denial = inner.ended.entry(wanted).or_insert(Denial {
            through,
            learned: now,
        });
        // A cut that reaches further is a new fact with its own retention: it must
        // outlive the permits of the generations it adds, so it is not dated from
        // the first cut.
        if through > denial.through {
            denial.through = through;
            denial.learned = now;
        }
        // Enforce first, then make it durable: a failed write never weakens the denial.
        Self::cut_live(&mut inner, wanted, through);
        let Some(file) = inner.file.clone() else {
            // Enforced in memory, but never acknowledged: a restart would forget it.
            return if inner.memory_only {
                Ok(())
            } else {
                Err(std::io::Error::from(std::io::ErrorKind::NotConnected))
            };
        };
        let stored: Vec<Stored> = inner
            .ended
            .iter()
            .map(|((sign_in, session), denial)| Stored {
                sign_in: *sign_in,
                session: *session,
                through: denial.through,
                learned: denial.learned,
            })
            .collect();
        drop(inner);
        write_durably(
            &file,
            &serde_json::to_vec(&stored).map_err(std::io::Error::other)?,
        )
    }

    /// Close the live connections `wanted` covers, up to `through`: signal each
    /// watcher so its connection ends now.
    fn cut_live(inner: &mut Inner, wanted: Key, through: u64) {
        let woken: Vec<Key> = inner
            .live
            .keys()
            .filter(|(live_sign_in, live_session)| {
                *live_sign_in == wanted.0 && (wanted.1.is_nil() || *live_session == wanted.1)
            })
            .copied()
            .collect();
        for live in woken {
            if let Some(signal) = inner.live.get(&live) {
                signal.send_modify(|highest| {
                    *highest = Some(highest.map_or(through, |h| h.max(through)));
                });
            }
        }
    }

    /// Whether `generation` of `sign_in`'s `session` is denied.
    #[must_use]
    pub fn ended(&self, sign_in: Uuid, session: Option<Uuid>, generation: u64) -> bool {
        self.lock().denied(sign_in, session, generation)
    }

    /// Admit `generation` of `sign_in`'s `session`: `None` when it is denied,
    /// otherwise a watcher that resolves when a later end covers it or its own
    /// bound passes. The check and the registration happen under one lock, so an
    /// end that is committed after the check can never miss the new connection.
    #[must_use]
    pub fn admit(
        &self,
        sign_in: Uuid,
        session: Option<Uuid>,
        generation: u64,
        stream: Stream,
    ) -> Option<Watch> {
        let mut inner = self.lock();
        if inner.denied(sign_in, session, generation) {
            return None;
        }
        // Deny-safe at capacity: with the ledger full, a denial the coordinator is
        // still trying to deliver may not be storable, so nothing new is admitted until
        // a stored denial expires. Expired denials are dropped first.
        let now = unix_now();
        inner
            .ended
            .retain(|_, denial| now.saturating_sub(denial.learned) < ENDED_FOR.as_secs());
        if inner.ended.len() >= Self::CAPACITY {
            return None;
        }
        inner.live.retain(|_, signal| signal.receiver_count() > 0);
        inner
            .streams
            .retain(|open| open.ends_at.receiver_count() > 0);
        let mut subscribe = |wanted: Key| {
            inner
                .live
                .entry(wanted)
                .or_insert_with(|| watch::Sender::new(None))
                .subscribe()
        };
        let whole = subscribe(key(sign_in, None));
        let one = session.map(|session| subscribe(key(sign_in, Some(session))));
        let (ends_at, bound) = watch::channel(stream.ends_at);
        inner.streams.push(Open {
            sign_in,
            session: session.unwrap_or_else(Uuid::nil),
            generation,
            stream,
            ends_at,
        });
        Some(Watch {
            whole,
            one,
            bound,
            generation,
        })
    }

    /// Move the end of the open connections of `sign_in`, `session` and
    /// `generation`, held for `person` and `account` to `until` (Unix seconds,
    /// the coordinator's word), never later than [`MAX_STREAM`] from now and
    /// never earlier than the end they already have. A generation a cut covers is
    /// refused. Acknowledge only if a matching live connection holds the bound.
    pub fn renew(
        &self,
        sign_in: Uuid,
        session: Uuid,
        generation: u64,
        person: Uuid,
        account: Option<&str>,
        until: u64,
    ) -> bool {
        let inner = self.lock();
        if inner.denied(sign_in, Some(session), generation) {
            return false;
        }
        let ends_at = ends_at(unix_now(), boot_now(), until, u64::MAX);
        let mut matched = false;
        for open in &inner.streams {
            // A renewal moves only the connections of the exact generation it names.
            // An older generation may have a cut the coordinator owes and the node
            // has not yet heard; renewing it past that cut's give-up time would let
            // it outlive the record of the cut (found by the time-scope model). It
            // keeps its natural end. A permission that named no account (an attach) joins any account the
            // coordinator verified for the shell.
            if open.sign_in == sign_in
                && open.session == session
                && open.generation == generation
                && open.stream.person == Some(person)
                && (open.stream.account.is_none() || open.stream.account.as_deref() == account)
                && !inner.denied(sign_in, Some(session), open.generation)
                // A deadline that has already passed is final: a late renewal never
                // revives a connection the node is closing.
                && *open.ends_at.borrow() > boot_now()
            {
                matched = true;
                open.ends_at.send_if_modified(|current| {
                    let later = ends_at > *current;
                    if later {
                        *current = ends_at;
                    }
                    later
                });
            }
        }
        matched
    }
}

/// A watcher of one admitted connection: the sign-in, one terminal of it, the
/// connection's generation and its own end.
#[derive(Clone)]
pub struct Watch {
    /// Carries the highest generation cut for the whole sign-in.
    whole: watch::Receiver<Option<u64>>,
    /// The same for one terminal of it.
    one: Option<watch::Receiver<Option<u64>>>,
    /// The connection's end on the boot clock; a renewal moves it later.
    bound: watch::Receiver<u64>,
    /// The connection's generation.
    generation: u64,
}

/// Why a connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// A cut covered its generation: access was withdrawn.
    Cut,
    /// Its bound passed without a renewal: the pass ran out.
    Bound,
}

impl Ended {
    /// What a person is told: the truth, not "session ended" (the shell keeps
    /// running on the machine).
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Cut | Self::Bound => "access ended, sign in again",
        }
    }
}

impl Watch {
    /// Resolve when a cut covers this connection's generation or its bound passes,
    /// and say which.
    pub async fn ended(&mut self) -> Ended {
        let generation = self.generation;
        let Self {
            whole, one, bound, ..
        } = self;
        let cut = async {
            let covered =
                |through: &Option<u64>| through.is_some_and(|through| through >= generation);
            match one {
                Some(one) => tokio::select! {
                    _ = whole.wait_for(covered) => {}
                    _ = one.wait_for(covered) => {}
                },
                None => {
                    let _ = whole.wait_for(covered).await;
                }
            }
        };
        let passed = async {
            loop {
                let at = *bound.borrow_and_update();
                tokio::select! {
                    () = boot_sleep_until(at) => {
                        if boot_now() >= *bound.borrow() {
                            return;
                        }
                    }
                    changed = bound.changed() => {
                        if changed.is_err() {
                            // The registry dropped the entry: nothing renews it any more.
                            boot_sleep_until(at).await;
                            return;
                        }
                    }
                }
            }
        };
        tokio::select! {
            () = cut => Ended::Cut,
            () = passed => Ended::Bound,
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
static DENIALS: LazyLock<Denials> = LazyLock::new(|| {
    // Tests drive the process list without a state directory.
    if cfg!(test) {
        Denials::in_memory()
    } else {
        Denials::unattached()
    }
});

/// Keep this process's denials in `directory` from now on.
///
/// # Errors
/// Reports an unreadable file.
pub fn attach(directory: &Path) -> std::io::Result<()> {
    DENIALS.attach(directory)
}

/// Deny generations up to `through` of `sign_in` (or of one `session`). See [`Denials::end`].
///
/// # Errors
/// An error means "do not acknowledge".
pub fn end(sign_in: Uuid, session: Option<Uuid>, through: u64) -> std::io::Result<()> {
    DENIALS.end(sign_in, session, through)
}

/// Whether `generation` of `sign_in`'s `session` is denied.
#[must_use]
pub fn ended(sign_in: Uuid, session: Option<Uuid>, generation: u64) -> bool {
    DENIALS.ended(sign_in, session, generation)
}

/// Admit `generation` and watch it for a cut; `None` when it is denied. See [`Denials::admit`].
#[must_use]
pub fn admit(
    sign_in: Uuid,
    session: Option<Uuid>,
    generation: u64,
    stream: Stream,
) -> Option<Watch> {
    DENIALS.admit(sign_in, session, generation, stream)
}

/// Renew the end of open connections. See [`Denials::renew`].
#[must_use]
pub fn renew(
    sign_in: Uuid,
    session: Uuid,
    generation: u64,
    person: Uuid,
    account: Option<&str>,
    until: u64,
) -> bool {
    DENIALS.renew(sign_in, session, generation, person, account, until)
}

/// The machine CA certificates and host id a signed renewal is checked against; set
/// when the listener starts, because the control channel that carries a renewal has
/// no other way to reach them.
static RENEWAL_TRUST: std::sync::RwLock<Option<(Uuid, Vec<openssl::x509::X509>)>> =
    std::sync::RwLock::new(None);

/// Remember what a signed renewal is verified against (the listener's node).
pub fn trust_renewals(host: Uuid, roots: &[openssl::x509::X509]) {
    *RENEWAL_TRUST
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((host, roots.to_vec()));
}

/// Verify a signed renewal and, only if it checks out, move the end of the open
/// connections it names (D432). The coordinator's signature binds the sign-in, the
/// person, this node, the terminal, the account, the generation and the new
/// deadline, and the certificate that signed it is chained to the pinned CA, so a
/// renewal can neither come from anyone else nor name another stream. The new end
/// is the least of seven days from now, the signed deadline and the signing
/// certificate's end. Returns whether it was accepted.
#[must_use]
pub fn renew_signed(bytes: &[u8]) -> bool {
    let trust = RENEWAL_TRUST
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((host, roots)) = trust.as_ref() else {
        return false;
    };
    renew_signed_with(*host, roots, bytes, crate::node_service::now())
}

/// [`renew_signed`] for an explicit node and CA, at Unix second `now`.
#[must_use]
pub fn renew_signed_with(
    host: Uuid,
    roots: &[openssl::x509::X509],
    bytes: &[u8],
    now: u64,
) -> bool {
    let Ok(permission) = node_permission::verify_renewal(bytes, roots, host, now) else {
        return false;
    };
    let (Some(sign_in), node_permission::Subject::Person(person)) =
        (permission.sign_in, permission.subject)
    else {
        return false;
    };
    let Ok(certificate_end) = node_permission::grant_key_end(bytes) else {
        return false;
    };
    let Some(session) = permission.grant.terminal_session() else {
        return false;
    };
    let account = match &permission.grant {
        Grant::TerminalOpen { account, .. } => account.clone(),
        _ => None,
    };
    renew(
        sign_in,
        session,
        permission.generation,
        person,
        account.as_deref(),
        permission.stream_until.min(certificate_end),
    )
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
        // A logs producer must reconnect with a current permission.
        if permission.grant.terminal_session().is_none() {
            return;
        }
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
        let Some(session) = permission.grant.terminal_session() else {
            return false;
        };
        if permission
            .sign_in
            .is_some_and(|sign_in| ended(sign_in, Some(session), permission.generation))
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
