//! Effect recorders for the retired-action test (#1141, plan §5.2): they show that a refused
//! request started no process, touched no watched file and moved no service-manager unit.
//!
//! Four recorders run on their own threads, each appending to a [`Log`]:
//! - processes: the kernel's proc connector (fork, exec, exit). Lineage comes from the fork
//!   event's parent, and the identity (`/proc/<pid>/comm` and `exe`) is read when the exec event
//!   arrives; a process gone before then still counts, with its identity shown as `?`. A receive
//!   error (the socket's `ENOBUFS` overflow) is recorded as loss.
//! - files: inotify on the state folder tree, the account's home folder (and its `.ssh`), and
//!   `/run` entries named `infraternal*`, for creations, removals and writes. `IN_Q_OVERFLOW`
//!   is recorded as loss.
//! - file access: fanotify with `FAN_MARK_FILESYSTEM` on the filesystems holding the test state
//!   root, `/run` and the home folder, for opens, writes and closes after writing, by any
//!   process. nix's fanotify has no FID reporting (no `FAN_REPORT_DFID_NAME`, no info records),
//!   so this is the file-descriptor mode: the path comes from `/proc/self/fd` and the writer's
//!   pid from the event. Only paths in the same scope as inotify's are kept. The test process
//!   is not filtered out: the infraternal agent under test runs inside it. `FAN_Q_OVERFLOW` is
//!   recorded as loss.
//! - units: one connection to each service manager's private socket (system and user). Systemd
//!   sends every unit and job signal to its direct connections without a subscription; this keeps
//!   `UnitNew`, `JobNew` and `PropertiesChanged` for `infraternal*` units.
//!
//! Windows are cut by markers each recorder writes into its own stream ([`Recorders::mark`]): a
//! `true` process, a file written and removed in a private marker folder (seen by both file
//! recorders), and a D-Bus
//! `Peer.Ping` on each manager connection. Everything recorded before a marker happened before
//! it, so no timer decides where a window ends. Every wait has one fixed deadline; reaching it,
//! or any recorded loss, fails the test.

use nix::sys::{
    fanotify::{EventFFlags, Fanotify, MarkFlags, MaskFlags},
    inotify::{AddWatchFlags, InitFlags, Inotify, WatchDescriptor},
};
use std::{
    collections::{HashMap, HashSet},
    io::{Read, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};

/// Every recorder wait is bounded by this; reaching it fails the test.
const DEADLINE: Duration = Duration::from_secs(60);
/// The proc connector's netlink protocol number (`NETLINK_CONNECTOR`).
const NETLINK_CONNECTOR: i32 = 11;
/// The proc connector's multicast group and connector index (`CN_IDX_PROC`).
const CN_IDX_PROC: u32 = 1;
/// The proc connector's value within its index (`CN_VAL_PROC`).
const CN_VAL_PROC: u32 = 1;
/// The control operation that starts event delivery (`PROC_CN_MCAST_LISTEN`).
const PROC_CN_MCAST_LISTEN: u32 = 1;
/// Where a proc event's type sits in a received datagram: after the 16-byte netlink header and
/// the 20-byte connector header.
const EVENT_AT: usize = 36;
/// Where a proc event's own data starts: after its type, CPU and 8-byte timestamp.
const DATA_AT: usize = EVENT_AT + 16;
/// The object path prefix systemd gives each unit; `-` is escaped as `_2d` after it.
const UNIT_PATHS: &str = "/org/freedesktop/systemd1/unit/";

/// What one recorder has seen so far, and any loss it reported.
struct Seen<E> {
    events: Vec<E>,
    lost: Vec<String>,
}

/// One recorder's append-only event list, shared with its reading thread. Waiters wake on every
/// change.
struct Log<E> {
    name: &'static str,
    seen: Mutex<Seen<E>>,
    changed: Condvar,
}

impl<E> Log<E> {
    /// An empty shared log for the recorder called `name`.
    fn new(name: &'static str) -> Arc<Self> {
        Arc::new(Self {
            name,
            seen: Mutex::new(Seen {
                events: Vec::new(),
                lost: Vec::new(),
            }),
            changed: Condvar::new(),
        })
    }

    /// Append one event and wake the waiters.
    fn push(&self, event: E) {
        self.seen.lock().unwrap().events.push(event);
        self.changed.notify_all();
    }

    /// Record that events may have been dropped; every later read or wait fails on it.
    fn lose(&self, why: &str) {
        self.seen.lock().unwrap().lost.push(why.to_owned());
        self.changed.notify_all();
    }

    /// Wait until `found` returns a value over the events so far, and return it. Loss or the
    /// fixed deadline fails the test, naming `what` was awaited.
    fn wait<R>(&self, what: &str, mut found: impl FnMut(&[E]) -> Option<R>) -> R {
        let deadline = Instant::now() + DEADLINE;
        let mut seen = self.seen.lock().unwrap();
        loop {
            assert_eq!(seen.lost, [] as [String; 0], "{} lost events", self.name);
            if let Some(result) = found(&seen.events) {
                return result;
            }
            let left = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or_else(|| panic!("{}: {what} not seen within {DEADLINE:?}", self.name));
            seen = self.changed.wait_timeout(seen, left).unwrap().0;
        }
    }

    /// Read the events so far; any loss fails the test.
    fn with<R>(&self, read: impl FnOnce(&[E]) -> R) -> R {
        let seen = self.seen.lock().unwrap();
        assert_eq!(seen.lost, [] as [String; 0], "{} lost events", self.name);
        read(&seen.events)
    }
}

/// One proc connector event. Thread creation and thread exits are dropped when recorded: only
/// new processes and whole-process exits are effects.
#[derive(Debug)]
enum Proc {
    /// The kernel's answer to the listen request, with its error number (0 = listening).
    Listening(u32),
    /// `parent` (a process id) started the new process `child`.
    Fork { parent: i32, child: i32 },
    /// `pid` ran a new program; its name and binary as read at the event, if it still existed.
    Exec {
        pid: i32,
        comm: Option<String>,
        exe: Option<String>,
    },
    /// The process `pid` exited.
    Exit { pid: i32 },
}

/// One inotify event on a watched folder, with the path it names.
#[derive(Debug)]
struct FileEvent {
    path: PathBuf,
    mask: AddWatchFlags,
}

/// One fanotify event in scope: which process, what it did, and the file's path then.
#[derive(Debug)]
struct Access {
    pid: i32,
    mask: MaskFlags,
    path: PathBuf,
}

/// Which paths the fanotify recorder keeps: everything below one of `subtrees`, the files
/// directly in `home`, and `/run` entries named `infraternal*` (a removed file's path ends in
/// ` (deleted)`, which these rules still place).
struct Scope {
    subtrees: Mutex<Vec<PathBuf>>,
    home: PathBuf,
}

impl Scope {
    /// Whether `path` is in scope.
    fn covers(&self, path: &Path) -> bool {
        self.subtrees
            .lock()
            .unwrap()
            .iter()
            .any(|root| path.starts_with(root))
            || path.parent() == Some(self.home.as_path())
            || path.to_string_lossy().starts_with("/run/infraternal")
    }
}

/// A watched folder, and the name prefix an entry must have to be recorded (`None`: every
/// entry).
#[derive(Clone)]
struct Watch {
    folder: PathBuf,
    prefix: Option<&'static str>,
}

/// The watch descriptor table the inotify thread resolves paths with.
type Watches = Mutex<HashMap<WatchDescriptor, Watch>>;

/// One message from a service manager that the recorder keeps.
#[derive(Debug)]
enum Unit {
    /// `UnitNew` or `JobNew` with the unit's name, or `PropertiesChanged` with the object path.
    Signal { member: String, unit: String },
    /// The reply to the marker ping with this serial.
    Reply(usize),
}

/// One service manager connection: written for marker pings, read by its own thread.
struct Bus {
    name: &'static str,
    writer: UnixStream,
    log: Arc<Log<Unit>>,
}

/// Positions in each recorder's log, taken at a marker. Events before a cut happened before the
/// marker was written.
#[derive(Debug)]
pub(super) struct Cut {
    procs: usize,
    files: usize,
    accesses: usize,
    units: [usize; 2],
}

/// The effects recorded between two cuts, one line each, after the filters described on
/// [`Recorders::between`].
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Effects {
    pub(super) processes: Vec<String>,
    pub(super) files: Vec<String>,
    pub(super) units: Vec<String>,
}

/// All three recorders, armed for the whole test. Dropping it removes the marker folder; the
/// reading threads stay blocked until the test process ends.
pub(super) struct Recorders {
    own: i32,
    procs: Arc<Log<Proc>>,
    markers: HashSet<i32>,
    files: Arc<Log<FileEvent>>,
    inotify: Arc<Inotify>,
    watches: Arc<Watches>,
    accesses: Arc<Log<Access>>,
    scope: Arc<Scope>,
    marker_folder: PathBuf,
    buses: [Bus; 2],
    serial: usize,
    /// Control units whose checks finished: their late signals are not effects.
    own_units: Vec<String>,
}

impl Recorders {
    /// Arm every recorder before the infraternal agent starts. A recorder that cannot start (no
    /// root, a non-initial namespace, a missing user manager) fails the test here.
    pub(super) fn arm() -> Self {
        let own = i32::try_from(std::process::id()).unwrap();
        let procs = Log::new("the process recorder");
        let socket = socket2::Socket::new(
            socket2::Domain::from(nix::libc::AF_NETLINK),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::from(NETLINK_CONNECTOR)),
        )
        .expect("a proc connector socket");
        socket.set_recv_buffer_size(4 << 20).unwrap();
        nix::sys::socket::bind(
            socket.as_raw_fd(),
            &nix::sys::socket::NetlinkAddr::new(0, CN_IDX_PROC),
        )
        .expect("joining the proc connector group");
        let reader = procs.clone();
        std::thread::spawn(move || read_procs(&socket, &reader, &listen_request()));
        let error = procs.wait("the proc connector's listen answer", |events| {
            events.iter().find_map(|event| {
                if let Proc::Listening(error) = event {
                    Some(*error)
                } else {
                    None
                }
            })
        });
        assert_eq!(error, 0, "the proc connector refused to listen");

        let marker_folder = crate::test_state_root().join(format!("fx-{own}"));
        std::fs::create_dir_all(&marker_folder).unwrap();
        let files = Log::new("the file recorder");
        let inotify = Arc::new(Inotify::init(InitFlags::IN_CLOEXEC).expect("an inotify instance"));
        let watches = Arc::new(Watches::default());
        let (reader, events, table) = (files.clone(), inotify.clone(), watches.clone());
        std::thread::spawn(move || read_files(&events, &table, &reader));

        let home = home();
        let accesses = Log::new("the file access recorder");
        let fanotify = Fanotify::init(
            nix::sys::fanotify::InitFlags::FAN_CLASS_NOTIF
                | nix::sys::fanotify::InitFlags::FAN_CLOEXEC
                | nix::sys::fanotify::InitFlags::FAN_UNLIMITED_QUEUE,
            EventFFlags::O_RDONLY | EventFFlags::O_CLOEXEC | EventFFlags::O_LARGEFILE,
        )
        .expect("a fanotify group");
        for place in [
            crate::test_state_root().as_path(),
            Path::new("/run"),
            home.as_path(),
        ] {
            fanotify
                .mark(
                    MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_FILESYSTEM,
                    MaskFlags::FAN_OPEN | MaskFlags::FAN_MODIFY | MaskFlags::FAN_CLOSE_WRITE,
                    nix::fcntl::AT_FDCWD,
                    Some(place),
                )
                .unwrap_or_else(|error| {
                    panic!(
                        "a fanotify mark on the filesystem of {}: {error}",
                        place.display()
                    )
                });
        }
        let scope = Arc::new(Scope {
            subtrees: Mutex::new(vec![marker_folder.clone(), home.join(".ssh")]),
            home: home.clone(),
        });
        let (reader, in_scope) = (accesses.clone(), scope.clone());
        std::thread::spawn(move || read_accesses(&fanotify, &in_scope, &reader));

        let uid = nix::unistd::Uid::effective().as_raw();
        let recorders = Self {
            own,
            procs,
            markers: HashSet::new(),
            files,
            inotify,
            watches,
            accesses,
            scope,
            buses: [
                Bus::connect("system", Path::new("/run/systemd/private")),
                Bus::connect(
                    "user",
                    Path::new(&format!("/run/user/{uid}/systemd/private")),
                ),
            ],
            marker_folder,
            serial: 0,
            own_units: Vec::new(),
        };
        recorders.watch(&recorders.marker_folder, None);
        recorders.watch(&home, None);
        if home.join(".ssh").is_dir() {
            recorders.watch(&home.join(".ssh"), None);
        }
        recorders.watch(Path::new("/run"), Some("infraternal"));
        recorders
    }

    /// Watch `folder` and every folder below it, as it is now (a folder created later is itself
    /// an event in its parent), and keep fanotify events below it.
    pub(super) fn watch_tree(&self, root: &Path) {
        self.scope.subtrees.lock().unwrap().push(root.to_path_buf());
        let mut pending = vec![root.to_path_buf()];
        while let Some(folder) = pending.pop() {
            self.watch(&folder, None);
            for entry in std::fs::read_dir(&folder).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    pending.push(entry.path());
                }
            }
        }
    }

    /// Watch one folder for writes, creations, removals, renames and metadata changes; reads are
    /// not effects. The table stays locked across the call so no event finds its watch missing.
    fn watch(&self, folder: &Path, prefix: Option<&'static str>) {
        let mut watches = self.watches.lock().unwrap();
        let watch = self
            .inotify
            .add_watch(
                folder,
                AddWatchFlags::IN_CREATE
                    | AddWatchFlags::IN_DELETE
                    | AddWatchFlags::IN_MODIFY
                    | AddWatchFlags::IN_ATTRIB
                    | AddWatchFlags::IN_CLOSE_WRITE
                    | AddWatchFlags::IN_MOVE
                    | AddWatchFlags::IN_DELETE_SELF
                    | AddWatchFlags::IN_MOVE_SELF
                    | AddWatchFlags::IN_ONLYDIR,
            )
            .unwrap_or_else(|error| panic!("watching {}: {error}", folder.display()));
        watches.insert(
            watch,
            Watch {
                folder: folder.to_path_buf(),
                prefix,
            },
        );
    }

    /// Write one marker into every recorder and wait until each has recorded it. The returned
    /// cut lies after everything the recorders saw before the marker.
    pub(super) fn mark(&mut self) -> Cut {
        self.serial += 1;
        let serial = self.serial;
        let mut marker = Command::new("true").spawn().expect("a marker process");
        let marker_pid = i32::try_from(marker.id()).unwrap();
        self.markers.insert(marker_pid);
        assert!(marker.wait().unwrap().success());
        let procs = self.procs.wait("the marker process's exit", |events| {
            events
                .iter()
                .position(|event| matches!(event, Proc::Exit { pid } if *pid == marker_pid))
                .map(|at| at + 1)
        });

        let marker_file = self.marker_folder.join(format!("m{serial}"));
        std::fs::write(&marker_file, b"").unwrap();
        std::fs::remove_file(&marker_file).unwrap();
        let files = self.files.wait("the marker file's removal", |events| {
            events
                .iter()
                .position(|event| {
                    event.path == marker_file && event.mask.contains(AddWatchFlags::IN_DELETE)
                })
                .map(|at| at + 1)
        });
        let accesses = self.accesses.wait("the marker file's close", |events| {
            events
                .iter()
                .position(|event| {
                    names(&event.path, &marker_file)
                        && event.mask.contains(MaskFlags::FAN_CLOSE_WRITE)
                })
                .map(|at| at + 1)
        });

        let units = [0, 1].map(|index| self.buses[index].mark(serial));
        Cut {
            procs,
            files,
            accesses,
            units,
        }
    }

    /// Wait until the infraternal agent's start-up work since `since` has finished: when `probe`
    /// is set, its service manager probe (`systemctl`, or an exec gone before it was named) has
    /// run; and every process its tree started since then has exited.
    pub(super) fn settle(&self, since: &Cut, probe: bool) {
        let own = self.own;
        self.procs
            .wait("the infraternal agent's processes to finish", |events| {
                let tree = tree(events, own, &self.markers);
                let later = &events[since.procs..];
                let exited = |wanted: &i32| {
                    later
                        .iter()
                        .any(|event| matches!(event, Proc::Exit { pid } if pid == wanted))
                };
                let probed = !probe
                    || later.iter().any(|event| {
                        matches!(event, Proc::Exec { pid, comm, .. } if tree.contains(pid)
                            && comm.as_deref().is_none_or(|comm| comm == "systemctl"))
                    });
                let running = later.iter().any(|event| {
                    matches!(event, Proc::Fork { child, .. } if tree.contains(child) && !exited(child))
                });
                (probed && !running).then_some(())
            });
    }

    /// The effects recorded between two cuts. Processes: forks, execs and exits in this test
    /// process's tree (threads and marker processes excluded). Files: every recorded event
    /// outside the marker folder. Units: `UnitNew`/`JobNew` of `infraternal*` units and
    /// `PropertiesChanged` on their object paths, except finished control units. Loss fails.
    pub(super) fn between(&self, from: &Cut, to: &Cut) -> Effects {
        let own = self.own;
        let processes: Vec<String> = self.procs.with(|events| {
            let tree = tree(&events[..to.procs], own, &self.markers);
            events[from.procs..to.procs]
                .iter()
                .filter_map(|event| match event {
                    Proc::Fork { parent, child } if tree.contains(child) => {
                        Some(format!("fork {parent} -> {child}"))
                    }
                    Proc::Exec { pid, comm, exe } if tree.contains(pid) => Some(format!(
                        "exec {pid} {} {}",
                        comm.as_deref().unwrap_or("?"),
                        exe.as_deref().unwrap_or("?")
                    )),
                    Proc::Exit { pid } if *pid != own && tree.contains(pid) => {
                        Some(format!("exit {pid}"))
                    }
                    _ => None,
                })
                .collect()
        });
        let mut files: Vec<String> = self.files.with(|events| {
            events[from.files..to.files]
                .iter()
                .filter(|event| !event.path.starts_with(&self.marker_folder))
                .map(|event| format!("inotify {:?} {}", event.mask, event.path.display()))
                .collect()
        });
        self.accesses.with(|events| {
            files.extend(
                events[from.accesses..to.accesses]
                    .iter()
                    .filter(|event| !event.path.starts_with(&self.marker_folder))
                    .map(|event| {
                        format!(
                            "fanotify {:?} pid {} {}",
                            event.mask,
                            event.pid,
                            event.path.display()
                        )
                    }),
            );
        });
        let mut units = Vec::new();
        for (index, bus) in self.buses.iter().enumerate() {
            bus.log.with(|events| {
                for event in &events[from.units[index]..to.units[index]] {
                    if let Unit::Signal { member, unit } = event
                        && self.is_effect(member, unit)
                    {
                        units.push(format!("{} {member} {unit}", bus.name));
                    }
                }
            });
        }
        Effects {
            processes,
            files,
            units,
        }
    }

    /// Whether one unit signal concerns an `infraternal*` unit that is not a finished control.
    fn is_effect(&self, member: &str, unit: &str) -> bool {
        let named = if member == "PropertiesChanged" {
            unit.strip_prefix(UNIT_PATHS)
                .is_some_and(|escaped| escaped.starts_with("infraternal"))
        } else {
            unit.starts_with("infraternal")
        };
        named
            && !self.own_units.iter().any(|control| {
                unit.starts_with(control.as_str())
                    || unit.starts_with(&format!("{UNIT_PATHS}{}", control.replace('-', "_2d")))
            })
    }

    /// Window 4: each recorder sees, through [`Recorders::between`]'s filters, the kind of effect
    /// it must catch. Processes: a child shell and its grandchild `cat`, each with lineage and
    /// exec identity. Files: a nested create and unlink in `state/sessions`, a socket in `/run`
    /// (where a rootful relay socket goes) and a file in the home folder. Units: one transient
    /// unit on each manager.
    pub(super) fn controls(&mut self, state: &Path) {
        let start = self.mark();
        let own = self.own;
        // The grandchild blocks on the shell's stdin, so both are alive when their exec events
        // are read; the shell forks it because `exit` follows.
        let mut shell = Command::new("sh")
            .args(["-c", "/usr/bin/env cat; exit 0"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let shell_pid = i32::try_from(shell.id()).unwrap();
        let identified = |events: &[Proc], wanted: i32, name: &str| {
            events.iter().any(|event| {
                matches!(event, Proc::Exec { pid, comm: Some(comm), exe: Some(_) }
                if *pid == wanted && comm == name)
            })
        };
        let grandchild = self
            .procs
            .wait("the control shell and its grandchild", |events| {
                let tree = tree(events, own, &self.markers);
                let grandchild = events.iter().find_map(|event| {
                    if let Proc::Fork { parent, child } = event
                        && *parent == shell_pid
                    {
                        Some(*child)
                    } else {
                        None
                    }
                })?;
                (tree.contains(&shell_pid)
                    && tree.contains(&grandchild)
                    && identified(events, shell_pid, "sh")
                    && identified(events, grandchild, "cat"))
                .then_some(grandchild)
            });
        drop(shell.stdin.take());
        assert!(shell.wait().unwrap().success());

        // The nested file is removed only after fanotify has named it, so its path is read
        // while it still exists.
        let nested = state.join("sessions").join("fx-control");
        std::fs::write(&nested, b"control").unwrap();
        self.accesses.wait("the nested control write", |events| {
            events
                .iter()
                .any(|event| {
                    event.path == nested && event.mask.contains(MaskFlags::FAN_CLOSE_WRITE)
                })
                .then_some(())
        });
        std::fs::remove_file(&nested).unwrap();
        let socket = PathBuf::from(format!("/run/infraternal-fx{own}.sock"));
        drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
        std::fs::remove_file(&socket).unwrap();
        let in_home = home().join(format!(".infraternal-fx{own}"));
        std::fs::write(&in_home, b"control").unwrap();
        std::fs::remove_file(&in_home).unwrap();

        let mut controls = Vec::new();
        for (index, user) in [(0, false), (1, true)] {
            let unit = format!("infraternal-fx{own}-{}", self.serial * 2 + index);
            let mut run = Command::new("systemd-run");
            if user {
                let uid = nix::unistd::Uid::effective().as_raw();
                run.arg("--user")
                    .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
                    .env_remove("DBUS_SESSION_BUS_ADDRESS");
            }
            let status = run
                .args([
                    "--wait",
                    "--collect",
                    "--quiet",
                    "--unit",
                    unit.as_str(),
                    "true",
                ])
                .status()
                .expect("systemd-run");
            assert!(status.success(), "{unit}: {status}");
            let service = format!("{unit}.service");
            let bus = &self.buses[index];
            bus.log.wait(&format!("JobNew for {service}"), |events| {
                events
                    .iter()
                    .any(|event| {
                        matches!(event, Unit::Signal { member, unit: named }
                        if member == "JobNew" && *named == service)
                    })
                    .then_some(())
            });
            controls.push((bus.name, unit));
        }

        let end = self.mark();
        let seen = self.between(&start, &end);
        for line in [
            format!("fork {own} -> {shell_pid}"),
            format!("fork {shell_pid} -> {grandchild}"),
            format!("exit {grandchild}"),
            format!("exit {shell_pid}"),
        ] {
            assert!(seen.processes.contains(&line), "{line} in {seen:?}");
        }
        for (pid, name) in [(shell_pid, "sh"), (grandchild, "cat")] {
            let exec = format!("exec {pid} {name} /");
            assert!(
                seen.processes.iter().any(|line| line.starts_with(&exec)),
                "{exec} in {seen:?}"
            );
        }
        for path in [&nested, &socket, &in_home] {
            for kind in ["IN_CREATE", "IN_DELETE"] {
                assert!(
                    seen.files.iter().any(|line| line.starts_with("inotify ")
                        && line.contains(kind)
                        && line.ends_with(&format!(" {}", path.display()))),
                    "{kind} {} in {seen:?}",
                    path.display()
                );
            }
        }
        for kind in ["FAN_MODIFY", "FAN_CLOSE_WRITE"] {
            let written = format!(" pid {own} {}", nested.display());
            assert!(
                seen.files.iter().any(|line| line.starts_with("fanotify ")
                    && line.contains(kind)
                    && line.ends_with(&written)),
                "{kind}{written} in {seen:?}"
            );
        }
        for (bus, unit) in controls {
            let line = format!("{bus} JobNew {unit}.service");
            assert!(seen.units.contains(&line), "{line} in {seen:?}");
            self.own_units.push(unit);
        }
    }
}

impl Drop for Recorders {
    /// Remove the private marker folder.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.marker_folder);
    }
}

/// This test process and every process descended from it through recorded forks, without the
/// marker processes.
fn tree(events: &[Proc], own: i32, markers: &HashSet<i32>) -> HashSet<i32> {
    let mut tree = HashSet::from([own]);
    for event in events {
        if let Proc::Fork { parent, child } = event
            && tree.contains(parent)
            && !markers.contains(child)
        {
            tree.insert(*child);
        }
    }
    tree
}

/// Whether a path read from `/proc/self/fd` names `wanted`, still present or already removed.
/// The kernel marks a removed file by appending " (deleted)", so the bytes are compared
/// directly: no lossy display, and no owned path built only for the comparison.
fn names(path: &Path, wanted: &Path) -> bool {
    path == wanted
        || path
            .as_os_str()
            .as_encoded_bytes()
            .strip_suffix(b" (deleted)")
            == Some(wanted.as_os_str().as_encoded_bytes())
}

/// The file access recorder's thread: name each event's file through `/proc/self/fd`, keep the
/// ones in `scope`, and close the event's descriptor. An overflow, a version mismatch, an
/// unnamed file or a failed read is recorded as loss.
fn read_accesses(fanotify: &Fanotify, scope: &Scope, log: &Log<Access>) {
    loop {
        let events = match fanotify.read_events() {
            Ok(events) => events,
            Err(error) => {
                log.lose(&format!("reading fanotify: {error}"));
                return;
            }
        };
        for event in events {
            let mask = event.mask();
            let path = event
                .fd()
                .map(|fd| std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())));
            match path {
                _ if mask.contains(MaskFlags::FAN_Q_OVERFLOW) => {
                    log.lose("the fanotify queue overflowed");
                }
                _ if !event.check_version() => log.lose("a fanotify metadata version mismatch"),
                Some(Ok(path)) => {
                    if scope.covers(&path) {
                        log.push(Access {
                            pid: event.pid(),
                            mask,
                            path,
                        });
                    }
                }
                Some(Err(error)) => log.lose(&format!("naming a fanotify event's file: {error}")),
                None => log.lose("a fanotify event without a file"),
            }
        }
    }
}

/// The account's home folder; without one the file recorder cannot start.
fn home() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").expect("HOME for the file recorder"))
}

/// The 40-byte request that asks the proc connector for every process event: a netlink header,
/// a connector header and the listen operation, in native byte order.
fn listen_request() -> Vec<u8> {
    let mut request = Vec::with_capacity(40);
    request.extend(40_u32.to_ne_bytes());
    request.extend(3_u16.to_ne_bytes()); // NLMSG_DONE
    request.extend([0; 2 + 4 + 4]); // flags, sequence, port
    request.extend(CN_IDX_PROC.to_ne_bytes());
    request.extend(CN_VAL_PROC.to_ne_bytes());
    request.extend([0; 4 + 4]); // sequence, acknowledgement
    request.extend(4_u16.to_ne_bytes()); // payload length
    request.extend([0; 2]); // flags
    request.extend(PROC_CN_MCAST_LISTEN.to_ne_bytes());
    request
}

/// The proc recorder's thread: send the listen request, then record every event until a
/// receive fails (an overflow is `ENOBUFS`), which is recorded as loss.
fn read_procs(socket: &socket2::Socket, log: &Log<Proc>, listen: &[u8]) {
    if let Err(error) = nix::sys::socket::sendto(
        socket.as_raw_fd(),
        listen,
        &nix::sys::socket::NetlinkAddr::new(0, 0),
        nix::sys::socket::MsgFlags::empty(),
    ) {
        log.lose(&format!("sending the listen request: {error}"));
        return;
    }
    let (mut source, mut datagram) = (socket, [0_u8; 4096]);
    loop {
        match source.read(&mut datagram) {
            Ok(read) => {
                if let Some(event) = proc_event(&datagram[..read]) {
                    log.push(event);
                }
            }
            Err(error) => {
                log.lose(&format!("receiving proc events: {error}"));
                return;
            }
        }
    }
}

/// Four native-order bytes at `at`, if the datagram holds them.
fn int(bytes: &[u8], at: usize) -> Option<[u8; 4]> {
    bytes.get(at..at + 4)?.try_into().ok()
}

/// Decode one proc connector datagram. Exec identity is read here, at the event.
fn proc_event(datagram: &[u8]) -> Option<Proc> {
    let id = |at: usize| int(datagram, DATA_AT + at).map(i32::from_ne_bytes);
    match u32::from_ne_bytes(int(datagram, EVENT_AT)?) {
        0 => Some(Proc::Listening(u32::from_ne_bytes(int(datagram, DATA_AT)?))),
        1 => {
            // parent pid, parent tgid, child pid, child tgid: a thread shares its creator's tgid.
            let (parent, child, group) = (id(4)?, id(8)?, id(12)?);
            (child == group).then_some(Proc::Fork { parent, child })
        }
        2 => {
            let pid = id(0)?;
            Some(Proc::Exec {
                pid,
                comm: std::fs::read_to_string(format!("/proc/{pid}/comm"))
                    .ok()
                    .map(|comm| comm.trim_end().to_owned()),
                exe: std::fs::read_link(format!("/proc/{pid}/exe"))
                    .ok()
                    .map(|exe| exe.display().to_string()),
            })
        }
        0x8000_0000 => {
            let (pid, group) = (id(0)?, id(4)?);
            (pid == group).then_some(Proc::Exit { pid })
        }
        _ => None,
    }
}

/// The file recorder's thread: resolve each event's watch to a path, apply the watch's name
/// prefix, and record it. An overflow or a failed read is recorded as loss.
fn read_files(inotify: &Inotify, watches: &Watches, log: &Log<FileEvent>) {
    loop {
        let events = match inotify.read_events() {
            Ok(events) => events,
            Err(error) => {
                log.lose(&format!("reading inotify: {error}"));
                return;
            }
        };
        for event in events {
            if event.mask.contains(AddWatchFlags::IN_Q_OVERFLOW) {
                log.lose("the inotify queue overflowed");
            } else if !event.mask.contains(AddWatchFlags::IN_IGNORED) {
                let watch = watches.lock().unwrap().get(&event.wd).cloned();
                let Some(watch) = watch else {
                    log.push(FileEvent {
                        path: PathBuf::from("<unknown watch>"),
                        mask: event.mask,
                    });
                    continue;
                };
                let name = event.name.as_deref();
                let wanted = watch.prefix.is_none_or(|prefix| {
                    name.and_then(std::ffi::OsStr::to_str)
                        .is_some_and(|name| name.starts_with(prefix))
                });
                if wanted {
                    log.push(FileEvent {
                        path: name.map_or(watch.folder.clone(), |name| watch.folder.join(name)),
                        mask: event.mask,
                    });
                }
            }
        }
    }
}

impl Bus {
    /// Connect to one service manager's private socket and authenticate as this account. A
    /// manager that is not running fails the test.
    fn connect(name: &'static str, path: &Path) -> Self {
        let mut stream = UnixStream::connect(path).unwrap_or_else(|error| {
            panic!("the {name} service manager at {}: {error}", path.display())
        });
        stream.set_read_timeout(Some(DEADLINE)).unwrap();
        // EXTERNAL authentication sends the uid's decimal digits hex-encoded; digit d is 0x3d.
        let uid: String = nix::unistd::Uid::effective()
            .as_raw()
            .to_string()
            .chars()
            .flat_map(|digit| ['3', digit])
            .collect();
        stream
            .write_all(format!("\0AUTH EXTERNAL {uid}\r\n").as_bytes())
            .unwrap();
        let mut line = Vec::new();
        let mut byte = [0_u8];
        while !line.ends_with(b"\r\n") {
            stream.read_exact(&mut byte).unwrap();
            line.push(byte[0]);
        }
        assert!(
            line.starts_with(b"OK "),
            "the {name} service manager refused authentication: {}",
            String::from_utf8_lossy(&line)
        );
        stream.write_all(b"BEGIN\r\n").unwrap();
        stream.set_read_timeout(None).unwrap();
        let log = Log::new(name);
        let (mut reader, thread_log) = (stream.try_clone().unwrap(), log.clone());
        std::thread::spawn(move || read_bus(&mut reader, &thread_log));
        Self {
            name,
            writer: stream,
            log,
        }
    }

    /// Ping the manager with `serial` and wait for the reply: everything it sent this
    /// connection before answering is then recorded. Returns the position after the reply.
    fn mark(&mut self, serial: usize) -> usize {
        self.writer.write_all(&ping(serial)).unwrap();
        self.log.wait("the marker ping's reply", |events| {
            events
                .iter()
                .position(|event| matches!(event, Unit::Reply(reply) if *reply == serial))
                .map(|at| at + 1)
        })
    }
}

/// Round `at` up to a multiple of `to`, as D-Bus aligns values from the message start.
fn align(at: usize, to: usize) -> usize {
    at.next_multiple_of(to)
}

/// A little-endian D-Bus `u32` at `at`, as an index.
fn word(message: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u32::from_le_bytes(int(message, at)?)).ok()
}

/// A D-Bus string or object path starting at or after `at`, and the position after it.
fn string(message: &[u8], at: usize) -> Option<(String, usize)> {
    let at = align(at, 4);
    let length = word(message, at)?;
    let text = message.get(at + 4..at + 4 + length)?;
    Some((
        String::from_utf8_lossy(text).into_owned(),
        at + 4 + length + 1,
    ))
}

/// A `Peer.Ping` method call with `serial`, in little-endian D-Bus wire format.
fn ping(serial: usize) -> Vec<u8> {
    let mut message = vec![b'l', 1, 0, 1, 0, 0, 0, 0];
    message.extend(u32::try_from(serial).unwrap().to_le_bytes());
    message.extend([0; 4]); // header field array length, filled in below
    for (code, kind, value) in [
        (1, b'o', "/org/freedesktop/systemd1"),
        (2, b's', "org.freedesktop.DBus.Peer"),
        (3, b's', "Ping"),
    ] {
        message.resize(align(message.len(), 8), 0);
        message.extend([code, 1, kind, 0]);
        message.extend(u32::try_from(value.len()).unwrap().to_le_bytes());
        message.extend(value.as_bytes());
        message.push(0);
    }
    let fields = u32::try_from(message.len() - 16).unwrap();
    message[12..16].copy_from_slice(&fields.to_le_bytes());
    message.resize(align(message.len(), 8), 0);
    message
}

/// The unit recorder's thread: split the stream into D-Bus messages and record the kept ones.
/// A closed connection, a read error or a big-endian message is recorded as loss.
fn read_bus(reader: &mut UnixStream, log: &Log<Unit>) {
    let (mut pending, mut chunk) = (Vec::new(), [0_u8; 8192]);
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => {
                log.lose("the service manager closed the connection");
                return;
            }
            Ok(read) => pending.extend_from_slice(&chunk[..read]),
            Err(error) => {
                log.lose(&format!("reading the service manager: {error}"));
                return;
            }
        }
        while pending.len() >= 16 {
            if pending[0] != b'l' {
                log.lose("a big-endian message");
                return;
            }
            let Some(length) = word(&pending, 12)
                .zip(word(&pending, 4))
                .map(|(fields, body)| align(16 + fields, 8) + body)
                .filter(|length| pending.len() >= *length)
            else {
                break;
            };
            let message: Vec<u8> = pending.drain(..length).collect();
            if let Some(unit) = decode(&message) {
                log.push(unit);
            }
        }
    }
}

/// Keep a method reply or error (by reply serial), or a `UnitNew`, `JobNew` or
/// `PropertiesChanged` signal with the unit it names.
fn decode(message: &[u8]) -> Option<Unit> {
    let kind = *message.get(1)?;
    let end = 16 + word(message, 12)?;
    let (mut at, mut path, mut member, mut reply) = (16, String::new(), String::new(), None);
    while at < end {
        // Each field: code, a one-type signature (length, type, NUL), then the value.
        at = align(at, 8);
        let code = *message.get(at)?;
        let value_type = *message.get(at + 2)?;
        at += 4;
        match value_type {
            b's' | b'o' => {
                let (text, next) = string(message, at)?;
                if code == 1 {
                    path = text;
                } else if code == 3 {
                    member = text;
                }
                at = next;
            }
            b'g' => at += usize::from(*message.get(at)?) + 2,
            b'u' => {
                at = align(at, 4);
                if code == 5 {
                    reply = word(message, at);
                }
                at += 4;
            }
            _ => return None,
        }
    }
    if kind == 2 || kind == 3 {
        return reply.map(Unit::Reply);
    }
    if kind != 4 {
        return None;
    }
    let body = align(end, 8);
    let unit = match member.as_str() {
        "UnitNew" => string(message, body)?.0,
        // (job id, job path, unit name)
        "JobNew" => string(message, string(message, body + 4)?.1)?.0,
        "PropertiesChanged" => path,
        _ => return None,
    };
    Some(Unit::Signal { member, unit })
}
