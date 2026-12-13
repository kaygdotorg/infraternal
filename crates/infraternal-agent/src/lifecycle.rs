//! Tracks authenticated surviving shims and attached windows with one shared process-exit readiness source and no idle timers [D13,D178,D217], #151/#154.
//!
//! The registry also remembers which sessions just left it, so the control
//! loop can tell the server that each one ended (`terminal.session.ended`,
//! #893, #770): see [`Registry::take_ended`].

use crate::sessions::Session;
use infraternal_plugin_api::admission::NodeContext;
#[cfg(target_os = "linux")]
use std::fs;
use std::{
    collections::{HashMap, VecDeque},
    io,
    path::PathBuf,
};

struct Live {
    path: PathBuf,
    #[cfg(target_os = "linux")]
    process: PathBuf,
    #[cfg(target_os = "macos")]
    pid: u32,
    birth_ticks: u64,
}

impl Live {
    #[cfg(target_os = "linux")]
    fn alive(&self) -> bool {
        // A proc inode can change on cache eviction. The kernel birth clock is
        // stable across that change; a new PID incarnation cannot borrow the
        // recorded lifetime; the birth parser also excludes dead states. Check
        // the executable link without following it: CA protection makes live
        // shims non-dumpable, denying ptrace-gated /proc/<pid>/exe traversal.
        // Lifecycle events recheck this identity; no task or timer runs per shim.
        self.path.exists()
            && birth(&self.process).is_ok_and(|value| value == Some(self.birth_ticks))
            && fs::symlink_metadata(self.process.join("exe"))
                .is_ok_and(|metadata| metadata.file_type().is_symlink())
    }

    // macOS identifies one PID lifetime by its kernel start time (microseconds,
    // proc_pidinfo); zombies report no identity, as dead states do on Linux.
    #[cfg(target_os = "macos")]
    /// Whether this registered shim is still the same live process: its rendezvous exists and its PID still has the start time recorded at registration (macOS).
    fn alive(&self) -> bool {
        self.path.exists()
            && infraternal_shim::process_start(self.pid)
                .is_ok_and(|value| value == Some(self.birth_ticks))
    }
}

#[cfg(target_os = "linux")]
fn birth(process: &std::path::Path) -> io::Result<Option<u64>> {
    use std::io::Read;
    let mut record = Vec::with_capacity(512);
    fs::File::open(process.join("stat"))?
        .take(4097)
        .read_to_end(&mut record)?;
    Ok(crate::sessions::process_birth_ticks(&record))
}

/// Most ended sessions that wait to be reported to the server. A device whose
/// control lane stays full drops the oldest: a lost report costs only the
/// account's "command finished" notification, because the census still retires
/// the row (contracts/wire.md, `terminal.session.ended`).
pub(crate) const ENDED_QUEUE: usize = 128;

/// A session that left the registry and is not yet reported to the server.
pub(crate) struct Ended {
    /// The session id.
    pub(crate) id: [u8; 16],
    /// The shim's rendezvous path. Its saved ended record, when one exists,
    /// proves the program ended by itself (see [`Ended::retired`]).
    path: PathBuf,
}

impl Ended {
    /// Whether the session was taken down rather than ended by its program.
    ///
    /// A session this process asked to close ([`closing`]) is retired even
    /// though its shim saved an ended record: a person or a revocation ended
    /// it, so no "command finished" is due. Otherwise only a shim whose program
    /// exited writes its ended record, so a missing, unreadable or malformed
    /// record (a killed or crashed shim) also counts as retired: the device
    /// cannot say a command finished. The answer does not change when asked
    /// again, so a report put back on a full lane keeps it.
    pub(crate) fn retired(&self) -> bool {
        closed_on_request(self.id)
            || !matches!(infraternal_shim::ended::read(&self.path), Ok(Some(_)))
    }
}

/// Sessions this process asked their shim to close (`CloseSession`) or whose
/// shell it stopped (`StopShell`), oldest first, at most [`ENDED_QUEUE`]. The
/// shim saves an ended record for every program exit, whatever caused it, so
/// only this list tells a requested end from a program that finished by itself
/// (contracts/wire.md, `retired`). Process-wide because the requests come from
/// several tasks (browser links, the server link, automation, device
/// readiness) while one control loop reports.
static CLOSING: std::sync::Mutex<VecDeque<[u8; 16]>> = std::sync::Mutex::new(VecDeque::new());

/// Remember that this process is about to ask `id`'s shim to end the session.
/// Call it before sending `CloseSession` or `StopShell`, so the report that
/// follows the exit says `retired: true`. The oldest entry goes once the list
/// is full; by then its report has long been sent.
pub(crate) fn closing(id: [u8; 16]) {
    let mut ids = CLOSING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if ids.contains(&id) {
        return;
    }
    if ids.len() == ENDED_QUEUE {
        ids.pop_front();
    }
    ids.push_back(id);
}

/// Whether this process asked to end `id` (see [`closing`]). It does not
/// forget the id, so asking twice gives the same answer.
fn closed_on_request(id: [u8; 16]) -> bool {
    CLOSING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&id)
}

/// The live shims this device serves, their shared exit readiness, and the
/// sessions that left since the last report (oldest first, at most
/// [`ENDED_QUEUE`]).
#[derive(Default)]
pub(crate) struct Registry(
    HashMap<[u8; 16], Live>,
    crate::process_exits::ProcessExits,
    VecDeque<Ended>,
);

impl Registry {
    pub(crate) fn insert(&mut self, session: &Session) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        let process = PathBuf::from(format!("/proc/{}", session.pid));
        #[cfg(target_os = "linux")]
        let identity = birth(&process);
        #[cfg(target_os = "macos")]
        let identity = infraternal_shim::process_start(session.pid);
        let birth_ticks = match identity {
            Ok(Some(value)) => value,
            Ok(None) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        let live = Live {
            path: session.path.clone(),
            #[cfg(target_os = "linux")]
            process,
            #[cfg(target_os = "macos")]
            pid: session.pid,
            birth_ticks,
        };
        // Authenticate lifetime across pidfd/kqueue registration: PID reuse
        // between the Hello, birth read and kernel registration cannot claim an
        // old session ID. A death during registration is already readable.
        if !self.1.watch(session.id, session.pid)? {
            return Ok(());
        }
        if !live.alive() {
            self.1.retain(|id| *id != session.id);
            return Ok(());
        }
        self.0.insert(session.id, live);
        Ok(())
    }

    /// Removes shims whose process identity or rendezvous path has disappeared.
    pub(crate) fn refresh(&mut self) {
        let ended = &mut self.2;
        self.0.retain(|id, live| {
            let alive = live.alive();
            if !alive {
                Self::depart(ended, *id, &live.path);
            }
            alive
        });
        self.1.retain(|id| self.0.contains_key(id));
    }

    /// One shared readiness future, cancelled safely at each dispatcher event.
    pub(crate) async fn changed(&self) -> io::Result<Vec<[u8; 16]>> {
        self.1.changed().await
    }

    /// Remove registered lifetimes reported dead even if their PID has since been reused.
    pub(crate) fn exited(&mut self, ids: &[[u8; 16]]) {
        for id in ids {
            if let Some(live) = self.0.remove(id) {
                Self::depart(&mut self.2, *id, &live.path);
            }
        }
        self.1.retain(|id| self.0.contains_key(id));
    }

    /// Remember that `id` left, dropping the oldest report when the queue is full.
    fn depart(ended: &mut VecDeque<Ended>, id: [u8; 16], path: &std::path::Path) {
        if ended.len() == ENDED_QUEUE {
            ended.pop_front();
        }
        ended.push_back(Ended {
            id,
            path: path.to_path_buf(),
        });
    }

    /// The oldest session that left and is not reported yet. The caller puts it
    /// back with [`Self::keep_ended`] when the control lane has no room.
    pub(crate) fn take_ended(&mut self) -> Option<Ended> {
        self.2.pop_front()
    }

    /// Queue an ended report as if `id` had just left, for the daemon's tests.
    #[cfg(test)]
    pub(crate) fn depart_for_test(&mut self, id: [u8; 16]) {
        Self::depart(&mut self.2, id, std::path::Path::new("/nonexistent"));
    }

    /// Whether a session left and is not reported yet.
    pub(crate) fn has_ended(&self) -> bool {
        !self.2.is_empty()
    }

    /// Put back a report the control lane could not take, keeping its place.
    pub(crate) fn keep_ended(&mut self, ended: Ended) {
        self.2.push_front(ended);
    }

    /// Stable live-session snapshot for the server and plugin context.
    pub(crate) fn session_ids(&self) -> Vec<[u8; 16]> {
        let mut ids: Vec<_> = self.0.keys().copied().collect();
        ids.sort_unstable();
        ids
    }
    pub(crate) fn get(&self, id: &[u8; 16]) -> Option<&PathBuf> {
        self.0.get(id).map(|live| &live.path)
    }
    pub(crate) fn context(&self) -> NodeContext {
        #[cfg(feature = "plugin-host-facts")]
        let background = self
            .0
            .values()
            .filter(|live| !windows::attached(&live.path))
            .count();
        #[cfg(not(feature = "plugin-host-facts"))]
        let background = 0;
        NodeContext {
            session_count: self.0.len(),
            background_session_count: background,
        }
    }
}

#[cfg(feature = "plugin-host-facts")]
pub(crate) mod windows {
    //! Counts window ownership even while credit starvation disconnects its local shim link.
    use std::{
        collections::HashMap,
        path::{Path, PathBuf},
        sync::{Mutex, MutexGuard, OnceLock},
    };
    fn entries() -> MutexGuard<'static, HashMap<PathBuf, usize>> {
        static WINDOWS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
        WINDOWS
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub(super) fn attached(path: &Path) -> bool {
        entries().contains_key(path)
    }
    pub(crate) struct Attachment(PathBuf);
    impl Attachment {
        pub(crate) fn new(path: PathBuf) -> Self {
            *entries().entry(path.clone()).or_default() += 1;
            Self(path)
        }
    }
    impl Drop for Attachment {
        fn drop(&mut self) {
            let mut entries = entries();
            if let Some(count) = entries.get_mut(&self.0) {
                *count -= 1;
                if *count == 0 {
                    entries.remove(&self.0);
                }
            }
        }
    }
}

// These fixtures read /proc identities and executable links.
#[cfg(all(test, feature = "plugin-host-facts", target_os = "linux"))]
mod tests {
    //! Reference counts preserve background truth across multiple windows; stale process identities never count.
    use super::*;

    /// Keeps a nondumpable but authenticated process in the live session count.
    #[tokio::test]
    async fn nondumpable_process_keeps_its_authenticated_lifetime() {
        use std::{io::Read as _, process::Stdio};
        const CASE: &str = "lifecycle::tests::nondumpable_process_keeps_its_authenticated_lifetime";
        const FIXTURE: &str = "INFRATERNAL_LIFETIME_FIXTURE";
        if let Some(ready) = std::env::var_os(FIXTURE) {
            // Protection changes only in this disposable process. Keep it alive
            // on private stdin until the parent has inspected its registry.
            nix::sys::prctl::set_dumpable(false).unwrap();
            fs::write(ready, b"ready").unwrap();
            let _ = std::io::stdin().read_exact(&mut [0]);
            return;
        }
        let root = crate::test_state_root().join(format!("nondumpable-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let ready = root.join("ready");
        let path = root.join("socket");
        fs::write(&path, b"").unwrap();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        infraternal_shim::prepare_child(&mut command);
        let mut child = command
            .args(["--exact", CASE])
            .env(FIXTURE, &ready)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !ready.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let ready_observed = ready.exists();
        let image = PathBuf::from(format!("/proc/{}/exe", child.id()));
        let followed_image_denied = fs::metadata(&image)
            .is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied);
        let image_link_exists =
            fs::symlink_metadata(&image).is_ok_and(|metadata| metadata.file_type().is_symlink());
        let (peer, _remote) = tokio::net::UnixStream::pair().unwrap();
        let session = Session {
            id: [154; 16],
            path,
            peer,
            head: 0,
            size: (80, 24),
            pid: child.id(),
            caps: 0,
            supports_owner: false,
        };
        let mut registry = Registry::default();
        let inserted = registry.insert(&session);
        registry.refresh();
        let count = registry.context().session_count;
        // Always release/reap the fixture before assertions, including the red
        // regression path. No protected process outlives this test.
        drop(child.stdin.take());
        let status = child.wait().unwrap();
        fs::remove_dir_all(root).unwrap();
        assert!(ready_observed && status.success());
        // A privileged runner may follow the link; the lifetime contract holds
        // under either ptrace policy without weakening process protection.
        assert!(image_link_exists);
        println!("protected_lifetime: followed_image_denied={followed_image_denied}");
        inserted.unwrap();
        assert_eq!(count, 1, "a protected live process must remain counted");
    }

    /// Counts background sessions only while their process identity remains live.
    #[tokio::test]
    async fn window_ownership_and_process_identity_bound_live_counts() {
        let path = crate::test_state_root().join(format!("l{}", uuid::Uuid::new_v4()));
        fs::write(&path, b"").unwrap();
        let (peer, _remote) = tokio::net::UnixStream::pair().unwrap();
        let session = Session {
            id: [151; 16],
            path: path.clone(),
            peer,
            head: 0,
            size: (80, 24),
            pid: std::process::id(),
            caps: 0,
            supports_owner: false,
        };
        let mut registry = Registry::default();
        registry.insert(&session).unwrap();
        assert_eq!(
            registry.context(),
            NodeContext {
                session_count: 1,
                background_session_count: 1
            }
        );
        let first = windows::Attachment::new(path.clone());
        let second = windows::Attachment::new(path.clone());
        assert_eq!(registry.context().background_session_count, 0);
        drop(first);
        assert_eq!(registry.context().background_session_count, 0);
        drop(second);
        assert_eq!(registry.context().background_session_count, 1);
        registry.0.get_mut(&session.id).unwrap().birth_ticks = 0;
        registry.refresh();
        assert_eq!(registry.context(), NodeContext::default());
        registry.insert(&session).unwrap();
        fs::remove_file(path).unwrap();
        registry.refresh();
        assert_eq!(registry.context(), NodeContext::default());
    }

    /// Keeps a session alive when its process-directory inode changes.
    #[tokio::test]
    async fn directory_inode_changes_do_not_retire_the_same_process() {
        let root = crate::test_state_root().join(format!("identity-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let path = root.join("socket");
        fs::write(&path, b"").unwrap();
        let (peer, _remote) = tokio::net::UnixStream::pair().unwrap();
        let session = Session {
            id: [150; 16],
            path,
            peer,
            head: 0,
            size: (80, 24),
            pid: std::process::id(),
            caps: 0,
            supports_owner: false,
        };
        let mut registry = Registry::default();
        registry.insert(&session).unwrap();
        let view = root.join("process");
        fs::create_dir(&view).unwrap();
        // Kernel proc directory inodes can be recreated. Preserve the exact
        // process birth record and executable while presenting a fresh inode;
        // this models eviction without changing host caches or adding load.
        fs::write(view.join("stat"), fs::read("/proc/self/stat").unwrap()).unwrap();
        std::os::unix::fs::symlink("/proc/self/exe", view.join("exe")).unwrap();
        registry.0.get_mut(&session.id).unwrap().process = view;
        registry.refresh();
        let count = registry.context().session_count;
        fs::remove_dir_all(root).unwrap();
        assert_eq!(
            count, 1,
            "the same live process must survive proc inode recreation"
        );
    }
    #[test]
    fn process_birth_parser_handles_command_bytes_and_numeric_bounds() {
        use crate::sessions::process_birth_ticks;
        let record = |name: &[u8], state: &str, tick: &str| {
            let mut bytes = b"17 (".to_vec();
            bytes.extend_from_slice(name);
            bytes.extend_from_slice(format!(") {state} {}{tick}\n", "0 ".repeat(18)).as_bytes());
            bytes
        };
        assert_eq!(
            process_birth_ticks(&record(b"name ) ( \xff", "S", "42")),
            Some(42)
        );
        assert_eq!(
            process_birth_ticks(&record(b"shim", "R", "18446744073709551615")),
            Some(u64::MAX)
        );
        for tick in ["-1", "+1", "1.0", "18446744073709551616"] {
            assert_eq!(process_birth_ticks(&record(b"shim", "R", tick)), None);
        }
        for state in ["Z", "X", "x", "12"] {
            assert_eq!(process_birth_ticks(&record(b"shim", state, "42")), None);
        }
        assert_eq!(process_birth_ticks(b"17 (shim) S 0"), None);
        let mut padded = record(b"shim", "S", "42");
        padded.resize(4096, b' ');
        assert_eq!(process_birth_ticks(&padded), Some(42));
        padded.push(b' ');
        assert_eq!(process_birth_ticks(&padded), None);
    }
}

#[cfg(test)]
mod ended_tests {
    //! The ended-session queue keeps its order and bound, and reads the retired
    //! bit from the shim's saved ended record (#893, #770).
    use super::*;

    /// Oldest first, at most [`ENDED_QUEUE`], and a report put back keeps its place.
    #[test]
    fn the_queue_is_ordered_bounded_and_keeps_a_put_back_report_first() {
        let mut registry = Registry::default();
        let path = std::path::Path::new("/nonexistent/infraternal-ended-test");
        for n in 0..=ENDED_QUEUE {
            let id = [u8::try_from(n % 256).unwrap(); 16];
            Registry::depart(&mut registry.2, id, path);
        }
        assert!(registry.has_ended());
        assert_eq!(registry.2.len(), ENDED_QUEUE);
        // The very first report (id 0) was dropped for the newest.
        let first = registry.take_ended().unwrap();
        assert_eq!(first.id, [1; 16]);
        registry.keep_ended(first);
        assert_eq!(registry.take_ended().unwrap().id, [1; 16]);
        while registry.take_ended().is_some() {}
        assert!(!registry.has_ended());
    }

    /// Only a valid saved ended record says the program ended by itself; no
    /// record (a killed shim) counts as retired.
    #[test]
    fn only_a_saved_ended_record_reads_as_not_retired() {
        let root = crate::test_state_root().join(format!("ended-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let socket = root.join("session");
        let ended = Ended {
            id: [7; 16],
            path: socket.clone(),
        };
        let killed = ended.retired();
        infraternal_shim::ended::record(&socket, 0, 42).unwrap();
        let finished = ended.retired();
        std::fs::remove_dir_all(root).unwrap();
        assert!(killed);
        assert!(!finished);
    }

    /// A session this process asked to close reads as retired even though its
    /// shim saved an ended record, and asking again gives the same answer, so a
    /// report put back on a full lane keeps it (#893, #770).
    #[test]
    fn a_requested_end_reads_as_retired_despite_a_saved_record() {
        let root = crate::test_state_root().join(format!("ended-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let socket = root.join("session");
        infraternal_shim::ended::record(&socket, 0, 42).unwrap();
        // A fresh id: the list is process-wide and tests run in parallel.
        let id = uuid::Uuid::new_v4().into_bytes();
        let ended = Ended {
            id,
            path: socket.clone(),
        };
        let before = ended.retired();
        closing(id);
        closing(id);
        let first = ended.retired();
        let again = ended.retired();
        std::fs::remove_dir_all(root).unwrap();
        assert!(!before, "a program that ended by itself is not retired");
        assert!(
            first && again,
            "a requested end is retired, every time it is asked"
        );
    }
}
