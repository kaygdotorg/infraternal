//! The macOS side of the permission guide (D238, #580): asks the real processes, opens System
//! Settings, renders the guide's lines on the terminal, and serves `infraternal permissions`.
//!
//! The flow and every sentence live in [`crate::macos_permissions`]; this file only connects
//! them to this Mac. Local Network is read from the agent's state file (the agent raises macOS's
//! alert itself and rechecks every 15 s while it is off). Screen Recording and Accessibility are
//! read by starting the installed capture app with `--check-permissions`, a new process each
//! time, so a grant made a moment ago is seen (#580).

use super::{Cancellation, Paths};
use crate::cli::output::{CommandResult, CommandState, Exit, Progress, emit};
use crate::macos_permissions::{self, Line, Outcome, Permission, Probe, State, Terminal, copy};
use infraternal_plugin_api::present::{self, Glyph, OutputStyle, Tone};
use infraternal_plugin_mesh::macos_local_network::{self, LocalNetwork};
use serde_json::{Map, Value, json};
use std::{
    fmt::Write as _,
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
    /// When the current wait gives up; set by [`MacProbe::start`].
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

    /// The capture app's answer for `permission`, from a new process.
    #[cfg(feature = "desktop")]
    fn capture_state(&self, permission: Permission, request: bool) -> State {
        let Some(executable) = &self.capture else {
            return State::Unknown;
        };
        let answer = if request {
            infraternal_plugin_desktop::native::request_permission(executable, permission.word())
        } else {
            infraternal_plugin_desktop::native::check_permissions(executable)
        };
        let Some(event) = answer
            .ok()
            .and_then(|answer| crate::app_report::permissions_event(&answer))
        else {
            return State::Unknown;
        };
        match event[permission.word()].as_bool() {
            Some(true) => State::Allowed,
            Some(false) => State::Off,
            None => State::Unknown,
        }
    }

    /// A build without app windows has no capture app to ask.
    #[cfg(not(feature = "desktop"))]
    fn capture_state(&self, _permission: Permission, _request: bool) -> State {
        State::Unknown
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
                _ => State::Unknown,
            },
            _ => self.capture_state(permission, false),
        }
    }

    fn request(&mut self, permission: Permission) {
        // The answer is read again with `state`; a failed request still leads to the pane.
        let _ = self.capture_state(permission, true);
    }

    fn open_pane(&mut self, permission: Permission) -> bool {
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

/// Guides `permission` on this terminal and returns how it ended. Blocks while it waits.
fn guide_one(permission: Permission, probe: &mut MacProbe, render: &mut Render) -> Outcome {
    probe.start();
    macos_permissions::guide(permission, macos_major(), probe, &mut |line| {
        render.show(line);
    })
}

/// `up`'s Local Network step on a terminal, after the agent's first answer was not "allowed":
/// the reason, the pane, one progress line, and a confirmation from the agent's own state in
/// `state` (the mesh state folder). Returns the agent's last answer; an error when the person
/// cancelled.
pub(super) async fn guide_local_network(
    state: &Path,
    cancelled: &Cancellation,
) -> io::Result<Option<LocalNetwork>> {
    let stop = Arc::new(AtomicBool::new(false));
    let file = state.join(macos_local_network::STATE_FILE);
    let mut probe = MacProbe {
        local_network: file.clone(),
        capture: None,
        deadline: Instant::now(),
        stop: Arc::clone(&stop),
    };
    let task = tokio::task::spawn_blocking(move || {
        let mut render = Render::new();
        guide_one(Permission::LocalNetwork, &mut probe, &mut render)
    });
    if let Err(error) = cancelled.during(task).await {
        stop.store(true, Ordering::Release);
        return Err(error);
    }
    Ok(fs::read_to_string(file)
        .ok()
        .and_then(|text| LocalNetwork::from_word(&text)))
}

/// After `up` on a terminal: when screen sharing is installed and a capture-app permission is
/// off, says why, asks once (default no), and guides each missing one. Declining, or no
/// terminal, only prints where to do it later. Never runs for `--json`.
pub(super) async fn offer_capture(paths: &Paths, json_output: bool, cancelled: &Cancellation) {
    if json_output || cancelled.check().is_err() {
        return;
    }
    let stop = Arc::new(AtomicBool::new(false));
    let mut probe = MacProbe::new(paths, Arc::clone(&stop));
    if probe.capture.is_none() {
        return;
    }
    let Ok((probe, missing)) = tokio::task::spawn_blocking(move || {
        let missing = Permission::CAPTURE
            .iter()
            .any(|permission| probe.state(*permission) != State::Allowed);
        (probe, missing)
    })
    .await
    else {
        return;
    };
    if !missing {
        return;
    }
    let unicode = OutputStyle::detect(io::stderr().is_terminal()).unicode;
    if !guided(json_output) {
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
        let mut render = Render::new();
        for permission in Permission::CAPTURE {
            guide_one(permission, &mut probe, &mut render);
        }
        render.show(Line::Next(copy::picker_note().to_owned()));
    });
    if cancelled.during(task).await.is_err() {
        stop.store(true, Ordering::Release);
    }
}

/// `infraternal permissions`: on a terminal, guides each permission that is off; otherwise, and
/// always with `--json`, only reports. Exits 0 when everything is on and 5 when something is
/// off or unconfirmed (D303).
pub(crate) fn run_command(json_output: bool) -> ExitCode {
    let uid = nix::unistd::Uid::current().as_raw();
    let paths = match Paths::for_uid(uid) {
        Ok(paths) if paths.receipt().exists() => paths,
        _ => {
            return emit(
                CommandResult::new(
                    "permissions",
                    CommandState::Stopped,
                    copy::NOT_INSTALLED,
                    json!({}),
                )
                .with_next_step("infraternal up <server>"),
                json_output,
                Exit::NotFound,
            );
        }
    };
    let mut probe = MacProbe::new(&paths, Arc::new(AtomicBool::new(false)));
    let capture = probe.capture.is_some();
    if guided(json_output) {
        let mut render = Render::new();
        let mut guided_capture = false;
        for (permission, state) in macos_permissions::report(&mut probe, capture) {
            let wanted = match permission {
                // An unknown Local Network answer is most often "no local network right now".
                Permission::LocalNetwork => state == State::Off,
                _ => capture && state != State::Allowed,
            };
            if wanted {
                guided_capture |= permission != Permission::LocalNetwork;
                guide_one(permission, &mut probe, &mut render);
            }
        }
        if guided_capture {
            render.show(Line::Next(copy::picker_note().to_owned()));
        }
    }
    let states = macos_permissions::report(&mut probe, capture);
    let all_on = states.iter().all(|(permission, state)| {
        *state == State::Allowed
            || (*permission == Permission::LocalNetwork && *state == State::Unknown)
            || (!capture && *permission != Permission::LocalNetwork)
    });
    let mut data = Map::new();
    let mut body = String::new();
    for (permission, state) in &states {
        data.insert(permission.word().to_owned(), Value::from(state.word()));
        let _ = writeln!(body, "{:<18}{}", copy::name(*permission), state.word());
    }
    data.insert("screen_sharing_installed".to_owned(), Value::from(capture));
    emit(
        CommandResult::new(
            "permissions",
            if all_on {
                CommandState::Ready
            } else {
                CommandState::Stopped
            },
            if all_on { copy::ALL_ON } else { copy::SOME_OFF },
            Value::Object(data),
        )
        .with_body(body.trim_end().to_owned()),
        json_output,
        if all_on { Exit::Ok } else { Exit::Unreachable },
    )
}
