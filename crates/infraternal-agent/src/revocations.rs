//! Retains bounded per-person login refusals independently of ordinary saves.
//!
//! One registry owns at most eighteen accepted people and one retry worker.
//! Duplicate requests share a receipt. A full security queue returns busy before
//! retaining another intent or opening descriptors; the authoritative server
//! keeps that person's durable intent unconfirmed and retries. Unrelated people
//! remain permitted. Accepted work survives caller cancellation and retries until
//! durable. A registry with nothing queued retains no worker, descriptors or retry timer.
//! A person whose revocation never resolves keeps the one worker alive with a single timer
//! (at most one wake every 30 s for that person) and one attempt per wake, until the
//! attempt succeeds: the person stays denied, and nothing else wakes for them.
//!
//! A failed person waits before the next attempt, longer each time up to a cap, and
//! only that person waits: the worker takes the next person whose wait is over, and
//! sleeps until the earliest wait ends (or a new person arrives) when none is ready.
use super::{Manager, Path, PathBuf, io};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, LazyLock, Mutex, Weak},
};
use std::{future::Future, pin::Pin, time::Duration};
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

/// First wait after a failed attempt; each further failure doubles it.
const FIRST_RETRY: Duration = Duration::from_millis(100);
/// Longest wait between attempts for one person.
const LONGEST_RETRY: Duration = Duration::from_secs(30);
/// Failed attempts after which the revocation is reported as unresolved (once).
const UNRESOLVED_AFTER: u32 = 6;

/// One revocation attempt. The real one is [`execute_real`]; tests inject failures.
type Execute = fn(
    PathBuf,
    Manager,
    uuid::Uuid,
    bool,
    bool,
) -> Pin<Box<dyn Future<Output = io::Result<super::Revoked>> + Send>>;

/// Says that a revocation is unresolved. Best effort: it must never affect denial or retry.
type Report = fn(&str);

/// The attempt and the reporter of one registry; only tests replace them.
#[derive(Clone, Copy)]
struct Hooks {
    /// Runs one revocation attempt.
    execute: Execute,
    /// Publishes the unresolved message.
    report: Report,
}

/// Write the message to standard error and ignore any failure (a closed or full stderr).
fn report_to_stderr(message: &str) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr(), "{message}");
}

/// The real attempt and reporter.
const REAL: Hooks = Hooks {
    execute: execute_real,
    report: report_to_stderr,
};

/// Run the host revocation for one person.
fn execute_real(
    root: PathBuf,
    manager: Manager,
    person: uuid::Uuid,
    rootless: bool,
    report: bool,
) -> Pin<Box<dyn Future<Output = io::Result<super::Revoked>> + Send>> {
    Box::pin(async move { super::revoke_once(&root, manager, person, rootless, report).await })
}

/// The wait after `failures` failed attempts: 100 ms, doubling, capped at 30 s.
fn retry_delay(failures: u32) -> Duration {
    FIRST_RETRY
        .saturating_mul(
            1_u32
                .checked_shl(failures.saturating_sub(1))
                .unwrap_or(u32::MAX),
        )
        .min(LONGEST_RETRY)
}

/// Bound security intent metadata independently of the ordinary disk queue.
pub(super) const CAPACITY: usize = 18;
/// Errors are copied for finite callers while the original intent keeps retrying.
type Reply = Result<super::Revoked, (io::ErrorKind, String)>;
/// A shared receipt completes on durability or reports an error without dropping intent.
type Receipt = watch::Sender<Option<Reply>>;

/// One person's retained refusal, including the host cleanup mode and shared receipt.
#[derive(Clone)]
struct Intent {
    /// Host manager used for the matching login cleanup.
    manager: Manager,
    /// Rootless cleanup shares the admission through its final directory sync.
    rootless: bool,
    /// Whether the D356 access report is wanted; a host removal says no (D398).
    report: bool,
    /// Callers can leave without cancelling the authority transition.
    reply: Receipt,
}

/// Mutable bounded state for one configured private login registry.
#[derive(Default)]
struct State {
    /// Includes the currently executing person so duplicate requests coalesce.
    pending: HashMap<uuid::Uuid, Intent>,
    /// Failed people go to the back, allowing unrelated security work to progress.
    queue: VecDeque<uuid::Uuid>,
    /// Submission starts exactly one owner before yielding to the runtime.
    running: bool,
    /// People whose unresolved revocation was already reported in the log, so a
    /// retry does not repeat it.
    reported: std::collections::HashSet<uuid::Uuid>,
    /// Failed attempts so far and the earliest next attempt, for people that failed.
    retries: HashMap<uuid::Uuid, (u32, Instant)>,
}

/// What the worker does next.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    /// Revoke this person now.
    Run(uuid::Uuid),
    /// Everyone queued is waiting; look again at this time.
    Wait(Instant),
    /// Nothing is queued.
    Idle,
}

impl State {
    /// Count one more failed attempt for `person`, queue it again after its wait, and return the count.
    fn failed(&mut self, person: uuid::Uuid) -> u32 {
        let failures = self.retries.get(&person).map_or(0, |(count, _)| *count) + 1;
        self.retries
            .insert(person, (failures, Instant::now() + retry_delay(failures)));
        self.queue.push_back(person);
        failures
    }

    /// Take the first queued person whose wait is over, so one person's backoff never delays another.
    fn next(&mut self, now: Instant) -> Step {
        let mut earliest: Option<Instant> = None;
        let mut ready = None;
        for (index, person) in self.queue.iter().enumerate() {
            let due = self.retries.get(person).map_or(now, |(_, at)| *at);
            if due <= now {
                ready = Some(index);
                break;
            }
            earliest = Some(earliest.map_or(due, |current| current.min(due)));
        }
        if let Some(person) = ready.and_then(|index| self.queue.remove(index)) {
            return Step::Run(person);
        }
        earliest.map_or(Step::Idle, Step::Wait)
    }
}

/// One configured state root, never a root supplied by a remote request.
struct Registry {
    /// Identifies the same authority directory used by open, restore and revoke.
    root: PathBuf,
    /// Short synchronous sections publish denial before any await.
    state: Mutex<State>,
    /// Wakes a worker that is waiting for backoff when another person arrives.
    wake: Notify,
    /// How one attempt runs and is reported; only tests replace it.
    hooks: Hooks,
    /// Passes of the worker loop, so tests can see that a pass needs a reason.
    #[cfg(test)]
    steps: std::sync::atomic::AtomicUsize,
}

/// Weak entries avoid retaining finished test or retired configuration roots.
static REGISTRIES: LazyLock<Mutex<HashMap<PathBuf, Weak<Registry>>>> =
    LazyLock::new(Mutex::default);

/// Find retained denial without creating state during ordinary login checks.
pub(super) fn denied(root: &Path, person: uuid::Uuid) -> bool {
    let registries = REGISTRIES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    registries
        .get(root)
        .and_then(Weak::upgrade)
        .is_some_and(|registry| {
            let state = registry
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.pending.contains_key(&person)
        })
}

/// Record denial synchronously, then wait on a shared result rather than owning disk work.
/// A failed persistence attempt reports its error but remains queued for retry.
pub(super) async fn submit(
    root: &Path,
    manager: Manager,
    person: uuid::Uuid,
    rootless: bool,
    report: bool,
) -> io::Result<super::Revoked> {
    submit_with(root, REAL, manager, person, rootless, report).await
}

/// [`submit`] with injectable hooks, used by the registry for a new root.
async fn submit_with(
    root: &Path,
    hooks: Hooks,
    manager: Manager,
    person: uuid::Uuid,
    rootless: bool,
    report: bool,
) -> io::Result<super::Revoked> {
    let registry = {
        let mut registries = REGISTRIES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        registries.retain(|_, value| value.strong_count() != 0);
        if let Some(registry) = registries.get(root).and_then(Weak::upgrade) {
            registry
        } else {
            let registry = Arc::new(Registry {
                root: root.to_owned(),
                state: Mutex::default(),
                wake: Notify::new(),
                hooks,
                #[cfg(test)]
                steps: std::sync::atomic::AtomicUsize::new(0),
            });
            registries.insert(root.to_owned(), Arc::downgrade(&registry));
            registry
        }
    };
    let (mut receipt, start, admitted) = {
        let mut state = registry
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut admitted = false;
        let receipt = if let Some(intent) = state.pending.get(&person) {
            intent.reply.subscribe()
        } else {
            if state.pending.len() == CAPACITY {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "security write queue is busy",
                ));
            }
            let (reply, receipt) = watch::channel(None);
            let intent = Intent {
                manager,
                rootless,
                report,
                reply,
            };
            state.pending.insert(person, intent);
            state.queue.push_back(person);
            admitted = true;
            receipt
        };
        let start = !state.running;
        state.running = true;
        (receipt, start, admitted)
    };
    if start {
        // Detach only the single bounded owner; leaving a receipt cannot cancel refusal.
        drop(tokio::spawn(run(registry)));
    } else if admitted {
        // Only a new person changes what the worker may do. A repeated request for a person
        // already waiting must not wake the timer.
        registry.wake.notify_one();
    }
    loop {
        let result = receipt.borrow_and_update().clone();
        if let Some(result) = result {
            return result.map_err(|(kind, message)| io::Error::new(kind, message));
        }
        receipt.changed().await.map_err(io::Error::other)?;
    }
}

/// Keeps the single worker alive if an attempt panics.
///
/// Without this a panic in the attempt would end the worker with `running` still set, and no
/// later request would ever start another. The person being revoked stays denied (its intent is
/// still pending), counts the panic as a failed attempt, and a new worker takes over.
struct Worker {
    /// The registry whose worker this is.
    registry: Arc<Registry>,
    /// The person whose attempt is running, so a panic can be charged to them.
    inflight: Option<uuid::Uuid>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let Some(person) = self.inflight.take() else {
            return;
        };
        {
            let mut state = self
                .registry
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(intent) = state.pending.get(&person) {
                // A caller waiting on this attempt hears about it; the retry still follows.
                intent.reply.send_replace(Some(Err((
                    io::ErrorKind::Other,
                    "the revocation attempt failed unexpectedly; retrying".to_owned(),
                ))));
                state.failed(person);
            }
        }
        // `running` stays set: the replacement is the worker.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            drop(runtime.spawn(run(Arc::clone(&self.registry))));
        }
    }
}

/// Drain retained refusals on reserved capacity; failed attempts rotate and retry.
/// The owner holds the registry until refusal and cleanup are durable, even when
/// every receipt has been dropped or all finite callers have exhausted retries.
async fn run(registry: Arc<Registry>) {
    let mut worker = Worker {
        registry: Arc::clone(&registry),
        inflight: None,
    };
    loop {
        #[cfg(test)]
        registry
            .steps
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let step = {
            let mut state = registry
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let step = state.next(Instant::now());
            if step == Step::Idle {
                state.running = false;
            }
            step
        };
        let person = match step {
            Step::Idle => return,
            Step::Wait(until) => {
                // The only timer: it ends at the earliest retry, or when a new person arrives.
                tokio::select! {
                    () = tokio::time::sleep_until(until) => {}
                    () = registry.wake.notified() => {}
                }
                continue;
            }
            Step::Run(person) => person,
        };
        let intent = {
            let state = registry
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.pending.get(&person).cloned()
        };
        let Some(intent) = intent else { continue };
        worker.inflight = Some(person);
        let result = (registry.hooks.execute)(
            registry.root.clone(),
            intent.manager,
            person,
            intent.rootless,
            intent.report,
        )
        .await;
        worker.inflight = None;
        // Remove a completed intent before waking callers: an immediate explicit
        // restoration must observe completed cleanup. Disk is already durable.
        let mut message = None;
        {
            let mut state = registry
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Err(error) = &result {
                let failures = state.failed(person);
                let unprovable = super::UnprovableLogin::of(error);
                if (unprovable || failures >= UNRESOLVED_AFTER) && state.reported.insert(person) {
                    // The person stays denied; the host's administrator may need to act.
                    message = Some(format!(
                        "Revoking host access for person {} is unresolved after {failures} \
                         attempt{}: {error}. The person stays denied; retrying at most every {} s.",
                        person.simple(),
                        if failures == 1 { "" } else { "s" },
                        LONGEST_RETRY.as_secs(),
                    ));
                }
            } else {
                state.pending.remove(&person);
                state.reported.remove(&person);
                state.retries.remove(&person);
            }
        }
        if let Some(message) = message {
            // Outside the lock and after denial and the retry time are recorded: a reporter that
            // fails or panics must not unwind the only worker.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                (registry.hooks.report)(&message);
            }));
        }
        intent.reply.send_replace(Some(
            result.map_err(|error| (error.kind(), error.to_string())),
        ));
    }
}

/// Count retained security intents so flood tests observe the real owner queue.
#[cfg(test)]
pub(super) fn retained(root: &Path) -> usize {
    let registries = REGISTRIES.lock().unwrap();
    registries
        .get(root)
        .and_then(Weak::upgrade)
        .map_or(0, |registry| {
            let state = registry.state.lock().unwrap();
            state.pending.len()
        })
}

/// Checks the retry schedule and the real worker with an injected attempt and a paused clock.
#[cfg(test)]
mod tests {
    use super::*;

    /// The wait doubles from 100 ms and stops growing at 30 s.
    #[test]
    fn retry_delay_doubles_and_is_capped() {
        assert_eq!(retry_delay(1), Duration::from_millis(100));
        assert_eq!(retry_delay(2), Duration::from_millis(200));
        assert_eq!(retry_delay(9), Duration::from_millis(25_600));
        assert_eq!(retry_delay(10), LONGEST_RETRY);
        assert_eq!(retry_delay(1_000), LONGEST_RETRY);
    }

    /// A person that keeps failing neither delays a new person nor causes a wakeup before its wait ends.
    #[test]
    fn a_person_in_backoff_never_delays_another_and_sleeps_until_due() {
        let now = Instant::now();
        let (stuck, fresh) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let mut state = State::default();
        let due = now + retry_delay(10);
        state.retries.insert(stuck, (10, due));
        state.queue.push_back(stuck);
        assert_eq!(state.next(now), Step::Wait(due));
        state.queue.push_back(fresh);
        assert_eq!(state.next(now), Step::Run(fresh));
        assert_eq!(state.next(now), Step::Wait(due));
        assert_eq!(state.next(due), Step::Run(stuck));
        assert_eq!(state.next(due), Step::Idle);
    }

    /// Attempts the injected executor saw: root, person and the (paused) time of each.
    static CALLS: Mutex<Vec<(PathBuf, uuid::Uuid, Instant)>> = Mutex::new(Vec::new());
    /// The person whose revocation never completes in these tests.
    static STUCK: Mutex<Option<uuid::Uuid>> = Mutex::new(None);

    /// Fail for the stuck person (its exit cannot be proved) and succeed for anyone else.
    fn injected(
        root: PathBuf,
        _: Manager,
        person: uuid::Uuid,
        _: bool,
        _: bool,
    ) -> Pin<Box<dyn Future<Output = io::Result<crate::logins::Revoked>> + Send>> {
        Box::pin(async move {
            CALLS.lock().unwrap().push((root, person, Instant::now()));
            if *STUCK.lock().unwrap() == Some(person) {
                Err(io::Error::other("terminal exit cannot be proved"))
            } else {
                Ok(crate::logins::Revoked::default())
            }
        })
    }

    /// Messages the injected reporter received.
    static REPORTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

    /// A reporter that records the message and then fails the way a broken stderr can: by panicking.
    fn failing_reporter(message: &str) {
        REPORTS.lock().unwrap().push(message.to_owned());
        panic!("the reporter failed");
    }

    /// The injected attempt and the failing reporter.
    const HOOKS: Hooks = Hooks {
        execute: injected,
        report: failing_reporter,
    };

    /// Passes the worker of `root` has made.
    fn steps(root: &Path) -> usize {
        let registry = REGISTRIES.lock().unwrap().get(root).and_then(Weak::upgrade);
        registry.map_or(0, |registry| {
            registry.steps.load(std::sync::atomic::Ordering::Relaxed)
        })
    }

    /// Whether the registry for `root` has already reported `person` as unresolved.
    fn reported(root: &Path, person: uuid::Uuid) -> bool {
        let registry = REGISTRIES.lock().unwrap().get(root).and_then(Weak::upgrade);
        registry.is_some_and(|registry| registry.state.lock().unwrap().reported.contains(&person))
    }

    /// A revocation that keeps failing through the real worker stays denied, backs off in order
    /// up to the cap, reports itself unresolved once, and never delays another person.
    #[tokio::test(start_paused = true)]
    async fn a_failing_revocation_stays_denied_backs_off_and_reports_unresolved() {
        let root = PathBuf::from(format!("/nonexistent/revocations-{}", uuid::Uuid::new_v4()));
        let (stuck, fresh) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        *STUCK.lock().unwrap() = Some(stuck);
        let start = Instant::now();
        // Each failed attempt answers the caller, while the intent keeps retrying.
        let first = submit_with(&root, HOOKS, Manager::Detached, stuck, true, true).await;
        assert!(first.is_err());
        assert!(denied(&root, stuck));
        // Five failures so far by t = 1.5 s: not yet unresolved. The sixth, at 3.1 s, reports it.
        // sleep: the test clock is paused, so this advances virtual time only; nothing really waits.
        tokio::time::sleep(Duration::from_millis(2_000)).await;
        assert!(!reported(&root, stuck));
        // sleep: the test clock is paused, so this advances virtual time only; nothing really waits.
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        assert!(reported(&root, stuck));
        // The reporter panicked, yet denial and retry go on (the later attempts check retry).
        let said = REPORTS.lock().unwrap().clone();
        assert_eq!(said.len(), 1, "reported once: {said:?}");
        assert!(
            said[0].contains("unresolved after 6 attempts"),
            "{}",
            said[0]
        );
        // Repeating the request for a waiting person changes nothing, so it must not wake the timer.
        let waiting = steps(&root);
        for _ in 0..5 {
            assert!(
                submit_with(&root, HOOKS, Manager::Detached, stuck, true, true)
                    .await
                    .is_err()
            );
            // sleep: the test clock is paused, so this advances virtual time only; nothing really waits.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(steps(&root), waiting, "duplicate requests woke the worker");
        // Another person is revoked at once while the first waits out its 3.2 s backoff.
        let before = Instant::now();
        submit_with(&root, HOOKS, Manager::Detached, fresh, true, true)
            .await
            .expect("an unrelated person is not delayed");
        assert_eq!(
            Instant::now(),
            before,
            "no time passed for the other person"
        );
        assert!(steps(&root) > waiting, "a new person wakes the worker");
        assert!(!denied(&root, fresh));
        assert!(denied(&root, stuck), "the stuck person stays denied");
        // sleep: the test clock is paused, so this advances virtual time only; nothing really waits.
        tokio::time::sleep(Duration::from_secs(120)).await;
        let times: Vec<Instant> = CALLS
            .lock()
            .unwrap()
            .iter()
            .filter(|(r, person, _)| *r == root && *person == stuck)
            .map(|(_, _, at)| *at)
            .collect();
        assert_eq!(times[0], start);
        let gaps: Vec<Duration> = times.windows(2).map(|pair| pair[1] - pair[0]).collect();
        for (index, gap) in gaps.iter().enumerate() {
            let failures = u32::try_from(index).unwrap() + 1;
            assert_eq!(*gap, retry_delay(failures), "gap after failure {failures}");
        }
        assert_eq!(
            *gaps.last().unwrap(),
            LONGEST_RETRY,
            "waits stop growing at the cap"
        );
        assert!(denied(&root, stuck));
    }

    /// What the scripted attempt does for each person, in order: `f` fails, `p` panics, anything else succeeds.
    static SCRIPT: LazyLock<Mutex<HashMap<uuid::Uuid, VecDeque<char>>>> =
        LazyLock::new(Mutex::default);
    /// When the scripted attempt ran, per person.
    static TIMES: Mutex<Vec<(uuid::Uuid, Instant)>> = Mutex::new(Vec::new());
    /// Messages the scripted run's reporter received.
    static SAID: Mutex<Vec<String>> = Mutex::new(Vec::new());

    /// Follow the person's script.
    fn scripted(
        _: PathBuf,
        _: Manager,
        person: uuid::Uuid,
        _: bool,
        _: bool,
    ) -> Pin<Box<dyn Future<Output = io::Result<crate::logins::Revoked>> + Send>> {
        Box::pin(async move {
            TIMES.lock().unwrap().push((person, Instant::now()));
            let step = SCRIPT
                .lock()
                .unwrap()
                .get_mut(&person)
                .and_then(VecDeque::pop_front);
            match step {
                Some('f') => Err(io::Error::other("terminal exit cannot be proved")),
                Some('p') => panic!("the attempt panicked"),
                _ => Ok(crate::logins::Revoked::default()),
            }
        })
    }

    /// Record what is reported, without failing.
    fn recording_reporter(message: &str) {
        SAID.lock().unwrap().push(message.to_owned());
    }

    /// The scripted attempt with a quiet reporter.
    const SCRIPTED: Hooks = Hooks {
        execute: scripted,
        report: recording_reporter,
    };

    /// When `person` was attempted.
    fn attempts(person: uuid::Uuid) -> Vec<Instant> {
        TIMES
            .lock()
            .unwrap()
            .iter()
            .filter(|(who, _)| *who == person)
            .map(|(_, at)| *at)
            .collect()
    }

    /// A person who fails, then succeeds, then fails again starts over: the wait restarts at
    /// 100 ms and the unresolved report can appear again.
    #[tokio::test(start_paused = true)]
    async fn a_success_resets_the_backoff_and_the_report() {
        let root = PathBuf::from(format!("/nonexistent/revocations-{}", uuid::Uuid::new_v4()));
        let person = uuid::Uuid::new_v4();
        let mut script: VecDeque<char> = "ffffffo".chars().collect();
        script.extend("ffffffo".chars());
        SCRIPT.lock().unwrap().insert(person, script);
        // Another person who never resolves keeps the registry (and its failure counts) alive, as
        // on a real host; without one the registry is rebuilt between the two runs.
        let keeper = uuid::Uuid::new_v4();
        SCRIPT
            .lock()
            .unwrap()
            .insert(keeper, "f".repeat(500).chars().collect());
        let _ = submit_with(&root, SCRIPTED, Manager::Detached, keeper, true, true).await;
        for _ in 0..2 {
            let _ = submit_with(&root, SCRIPTED, Manager::Detached, person, true, true).await;
            // Past the sixth failure and the success that ends this run.
            // sleep: the test clock is paused, so this advances virtual time only; nothing really waits.
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert!(!denied(&root, person), "the revocation completed");
        }
        let times = attempts(person);
        assert_eq!(times.len(), 14);
        for run in times.chunks(7) {
            for (index, pair) in run.windows(2).enumerate() {
                let failures = u32::try_from(index).unwrap() + 1;
                assert_eq!(
                    pair[1] - pair[0],
                    retry_delay(failures),
                    "run restarts at 100 ms"
                );
            }
        }
        let said = SAID
            .lock()
            .unwrap()
            .iter()
            .filter(|message| message.contains(&person.simple().to_string()))
            .count();
        assert_eq!(said, 2, "each stuck run is reported once");
    }

    /// An attempt that panics does not end revocation: the person stays denied, a new worker
    /// retries, and later requests are still served.
    #[tokio::test(start_paused = true)]
    async fn a_panicking_attempt_does_not_end_the_worker() {
        let root = PathBuf::from(format!("/nonexistent/revocations-{}", uuid::Uuid::new_v4()));
        let (hurt, other) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        SCRIPT.lock().unwrap().insert(hurt, VecDeque::from(['p']));
        let hurt_run = tokio::spawn({
            let root = root.clone();
            async move { submit_with(&root, SCRIPTED, Manager::Detached, hurt, true, true).await }
        });
        // sleep: the test clock is paused, so this advances virtual time only; nothing really waits.
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(denied(&root, hurt), "denial survives the panic");
        // The waiting caller is told at once, while the person stays denied and a retry follows.
        let first = tokio::time::timeout(Duration::from_secs(5), hurt_run)
            .await
            .expect("the caller is not left waiting")
            .unwrap();
        assert!(first.is_err());
        assert!(denied(&root, hurt), "denial survives the panic");
        // sleep: the test clock is paused, so this advances virtual time only; nothing really waits.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !denied(&root, hurt),
            "the replacement worker revoked the person"
        );
        tokio::time::timeout(
            Duration::from_secs(5),
            submit_with(&root, SCRIPTED, Manager::Detached, other, true, true),
        )
        .await
        .expect("later requests are served")
        .unwrap();
        assert_eq!(
            attempts(hurt).len(),
            2,
            "the panic counted as one failed attempt"
        );
    }
}
