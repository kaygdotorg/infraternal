//! The macOS side of the permission guide (D238, #580): asks the real processes, opens System
//! Settings, renders the guide's lines on the terminal, and serves `infraternal permissions`.
//!
//! The flow and every sentence live in [`crate::macos_permissions`]; this file only connects
//! them to this Mac. Local Network is read from the agent's state file (the agent raises macOS's
//! alert itself and rechecks every 15 s while it is off). Screen Recording and Accessibility are
//! read by starting the installed capture app with `--check-permissions`, a new process each
//! time, so a grant made a moment ago is seen (#580); one such question answers both.

use super::{Cancellation, Paths};
use crate::cli::output::{Progress, emit};
use crate::macos_permissions::{self, Line, Permission, Probe, State, Terminal, copy};
use infraternal_plugin_api::present::{self, Glyph, OutputStyle, Tone};
use infraternal_plugin_mesh::macos_local_network::{self, LocalNetwork};
use std::{
    fs,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// How long the guide waits for one grant before it says what is left to do.
const PATIENCE: Duration = Duration::from_secs(120);
/// How often the guide asks again while it waits. Each capture-app question starts a process.
const POLL: Duration = Duration::from_secs(1);
/// The fixed `open`, never found through `PATH`.
const OPEN: &str = "/usr/bin/open";
/// Where macOS states its own version.
const VERSION_FILE: &str = "/System/Library/CoreServices/SystemVersion.plist";

/// This Mac's macOS major version, for the pane names; `None` when it can't be read.
fn macos_major() -> Option<u32> {
    fs::read_to_string(VERSION_FILE)
        .ok()
        .as_deref()
        .and_then(macos_permissions::product_major)
}

/// Whether a person is at a terminal for a human-readable run: the only case the guide may
/// prompt, open a pane or wait in. See [`Terminal::may_guide`].
pub(super) fn guided(json_output: bool) -> bool {
    Terminal {
        json: json_output,
        stdin: io::stdin().is_terminal(),
        stdout: io::stdout().is_terminal(),
        stderr: io::stderr().is_terminal(),
        term: present::interactive(true),
        ci: std::env::var_os("CI").is_some_and(|value| !value.is_empty()),
    }
    .may_guide()
}

/// Asks this Mac's real processes, opens real panes and waits in real time.
struct MacProbe {
    /// The agent's Local Network state file.
    local_network: PathBuf,
    /// The installed capture app's program, when this install has app windows.
    capture: Option<PathBuf>,
    /// When the current wait gives up; set by [`MacProbe::start`] as each pane opens.
    deadline: Instant,
    /// Set when the person cancels; the next [`Probe::wait`] ends the wait.
    stop: Arc<AtomicBool>,
}

impl MacProbe {
    /// A probe for the install at `paths`.
    fn new(paths: &Paths, stop: Arc<AtomicBool>) -> Self {
        Self {
            local_network: paths.state.join(macos_local_network::STATE_FILE),
            capture: super::app::capture_executable(paths),
            deadline: Instant::now(),
            stop,
        }
    }

    /// Starts the time allowed for one permission's wait.
    fn start(&mut self) {
        self.deadline = Instant::now() + PATIENCE;
    }

    /// The capture app's answer for both of its permissions ([`Permission::CAPTURE`] order), from
    /// one new process; with `request`, macOS shows that permission's prompt first.
    #[cfg(feature = "desktop")]
    fn capture_states(&self, request: Option<Permission>) -> [State; 2] {
        let Some(executable) = &self.capture else {
            return [State::Unknown; 2];
        };
        let answer = match request {
            Some(permission) => infraternal_plugin_desktop::native::request_permission(
                executable,
                permission.word(),
            ),
            None => infraternal_plugin_desktop::native::check_permissions(executable),
        };
        let Some(event) = answer
            .ok()
            .and_then(|answer| crate::app_report::permissions_event(&answer))
        else {
            return [State::Unknown; 2];
        };
        Permission::CAPTURE.map(|permission| match event[permission.word()].as_bool() {
            Some(true) => State::Allowed,
            Some(false) => State::Off,
            None => State::Unknown,
        })
    }

    /// A build without app windows has no capture app to ask.
    #[cfg(not(feature = "desktop"))]
    #[expect(
        clippy::unused_self,
        reason = "the same signature as the desktop build's, which reads this terminal's helper"
    )]
    fn capture_states(&self, _request: Option<Permission>) -> [State; 2] {
        [State::Unknown; 2]
    }

    /// One capture-app permission's state from `answers` ([`Permission::CAPTURE`] order).
    fn pick(answers: [State; 2], permission: Permission) -> State {
        if permission == Permission::Accessibility {
            answers[1]
        } else {
            answers[0]
        }
    }
}

impl Probe for MacProbe {
    fn state(&mut self, permission: Permission) -> State {
        match permission {
            Permission::LocalNetwork => match fs::read_to_string(&self.local_network)
                .ok()
                .and_then(|text| LocalNetwork::from_word(&text))
            {
                Some(LocalNetwork::Allowed) => State::Allowed,
                Some(LocalNetwork::Denied) => State::Off,
                Some(LocalNetwork::NoLocalNetwork) => State::NoLocalNetwork,
                Some(LocalNetwork::Unknown) | None => State::Unknown,
            },
            _ => Self::pick(self.capture_states(None), permission),
        }
    }

    fn capture(&mut self) -> [State; 2] {
        self.capture_states(None)
    }

    fn request(&mut self, permission: Permission) {
        // The answer is read again with `state`; a failed request still leads to the pane.
        let _ = self.capture_states(Some(permission));
    }

    fn open_pane(&mut self, permission: Permission) -> bool {
        // The pane opens once per permission, right before its wait: each wait gets full patience.
        self.start();
        Command::new(OPEN)
            .arg(permission.pane_url())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    fn wait(&mut self) -> bool {
        if self.stop.load(Ordering::Acquire) || Instant::now() >= self.deadline {
            return false;
        }
        // sleep: macOS announces no grant to another process, so the guide asks again.
        std::thread::sleep(POLL);
        !self.stop.load(Ordering::Acquire)
    }

    fn stopped(&mut self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
}

/// Prints the guide's lines on stderr with the shared marks and one progress line.
struct Render {
    /// The terminal's styling.
    style: OutputStyle,
    /// The progress line while a wait runs.
    progress: Option<Progress>,
}

impl Render {
    /// A renderer for terminal stderr.
    fn new() -> Self {
        Self {
            style: OutputStyle::for_progress(
                io::stdout().is_terminal(),
                io::stderr().is_terminal(),
                false,
            ),
            progress: None,
        }
    }

    /// Shows one line.
    fn show(&mut self, line: Line) {
        let mut stderr = io::stderr().lock();
        match line {
            Line::Next(text) => {
                let _ = write!(
                    stderr,
                    "{}",
                    present::next_steps(&[text], 0, 80, self.style.unicode)
                );
            }
            Line::Done(text) => {
                let mark = present::glyph(Glyph::Done, self.style.unicode);
                let lead = if mark.is_empty() {
                    String::new()
                } else {
                    format!("{mark} ")
                };
                let _ = writeln!(stderr, "{lead}{text}");
            }
            Line::WaitStart(label) => {
                drop(stderr);
                self.progress = Some(Progress::start(label, self.style, Tone::Attention));
            }
            Line::WaitEnd => {
                drop(stderr);
                self.progress = None;
            }
        }
    }
}

/// Guides `permissions` on this terminal, in order, then the window-picker note when a
/// capture-app permission was guided. Blocks while it waits; stops at a cancel.
fn guide_on_terminal(permissions: &[Permission], probe: &mut MacProbe) {
    let mut render = Render::new();
    macos_permissions::guide_all(permissions, macos_major(), probe, &mut |line| {
        render.show(line);
    });
}

/// `up`'s Local Network step on a terminal, after the agent's first answer was not "allowed":
/// the reason, the pane, one progress line, and a confirmation from the agent's own state in
/// `state` (the mesh state folder). Returns the agent's last answer; an error when the person
/// cancelled.
pub(super) async fn guide_local_network(
    state: &Path,
    cancelled: &Cancellation,
) -> io::Result<Option<LocalNetwork>> {
    let file = state.join(macos_local_network::STATE_FILE);
    // The signal handler sets this flag itself, so the blocking guide sees a cancel before its
    // next step even while this task is not polled.
    let mut probe = MacProbe {
        local_network: file.clone(),
        capture: None,
        deadline: Instant::now(),
        stop: cancelled.flag(),
    };
    let task = tokio::task::spawn_blocking(move || {
        guide_on_terminal(&[Permission::LocalNetwork], &mut probe);
    });
    // A panic inside the guide loses only its lines; the agent's own state below still answers.
    let _ = cancelled.during(task).await?;
    Ok(fs::read_to_string(file)
        .ok()
        .and_then(|text| LocalNetwork::from_word(&text)))
}

/// After `up` on a terminal: when screen sharing is installed and a capture-app permission is
/// off, says why, asks once (default no), and guides each missing one. Declining, or no
/// terminal, only prints where to do it later. Never runs for `--json`.
///
/// The capture app is asked once, in one process that answers both permissions, and Ctrl-C
/// ends the wait for it at once.
pub(super) async fn offer_capture(paths: &Paths, json_output: bool, cancelled: &Cancellation) {
    if json_output || cancelled.check().is_err() {
        return;
    }
    let guided = guided(json_output);
    // The signal handler sets this flag itself; the blocking guide checks it before each step.
    let mut probe = MacProbe::new(paths, cancelled.flag());
    if probe.capture.is_none() {
        return;
    }
    let task = tokio::task::spawn_blocking(move || {
        let states = probe.capture();
        (probe, states)
    });
    let Ok(Ok((probe, states))) = cancelled.during(task).await else {
        return;
    };
    let missing: Vec<Permission> = Permission::CAPTURE
        .into_iter()
        .zip(states)
        .filter(|(_, state)| *state != State::Allowed)
        .map(|(permission, _)| permission)
        .collect();
    if missing.is_empty() {
        return;
    }
    let unicode = OutputStyle::detect(io::stderr().is_terminal()).unicode;
    if !guided {
        eprint!(
            "\n{}",
            present::next_steps(
                &[copy::OFFER_REASON.to_owned(), copy::LATER.to_owned()],
                0,
                80,
                unicode
            )
        );
        return;
    }
    eprint!(
        "\n{}{}",
        present::next_steps(&[copy::OFFER_REASON.to_owned()], 0, 80, unicode),
        copy::OFFER_QUESTION
    );
    let _ = io::stderr().flush();
    if !cancelled.confirm_on_terminal().await {
        eprint!(
            "{}",
            present::next_steps(&[copy::LATER.to_owned()], 0, 80, unicode)
        );
        return;
    }
    let mut probe = probe;
    let task = tokio::task::spawn_blocking(move || {
        guide_on_terminal(&missing, &mut probe);
    });
    // A cancel already reached the guide through the shared flag; nothing is left to do here.
    let _ = cancelled.during(task).await;
}

/// `infraternal permissions`: on a terminal, guides each permission that is off; otherwise, and
/// always with `--json`, only reports. The exit status and JSON come from
/// [`macos_permissions::command_result`]: 0 when everything that applies is on, 5 when something
/// is off or unconfirmed, 4 without an installation (D303).
pub(crate) fn run_command(json_output: bool) -> ExitCode {
    let uid = nix::unistd::Uid::current().as_raw();
    let paths = match Paths::for_uid(uid) {
        Ok(paths) if paths.receipt().exists() => paths,
        _ => {
            let (result, exit) = macos_permissions::not_installed_result();
            return emit(result, json_output, exit);
        }
    };
    // This command installs no signal handler, so Ctrl-C ends the process at once and nothing
    // ever sets this flag.
    let mut probe = MacProbe::new(&paths, Arc::new(AtomicBool::new(false)));
    let capture = probe.capture.is_some();
    if guided(json_output) {
        let wanted: Vec<Permission> = macos_permissions::report(&mut probe, capture)
            .into_iter()
            .filter(|(permission, state)| match permission {
                // Only a refusal can be fixed in the pane; an unknown answer is reported below.
                Permission::LocalNetwork => *state == State::Off,
                _ => capture && *state != State::Allowed,
            })
            .map(|(permission, _)| permission)
            .collect();
        guide_on_terminal(&wanted, &mut probe);
    }
    let states = macos_permissions::report(&mut probe, capture);
    let (result, exit) = macos_permissions::command_result(&states, capture);
    emit(result, json_output, exit)
}
