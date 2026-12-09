//! Guides a person through the macOS permissions infraternal needs on a Mac (D238, #580).
//!
//! Three permissions matter: Local Network (the infraternal agent reaches peers on this Mac's
//! own networks), Screen Recording and Accessibility (the capture app, `InfraternalCaptureHelper`,
//! shares a window and lets the viewer control it). For each missing one, on a terminal, the CLI:
//!
//! 1. says in one line why it is needed, before anything else happens;
//! 2. asks macOS to show its own prompt where macOS has one (the two capture-app permissions);
//! 3. opens the right System Settings pane and says which one it opened;
//! 4. shows one `→` progress line while it waits;
//! 5. confirms only when the process that uses the permission sees the grant.
//!
//! A grant counts only when the process that uses it reports it (the agent's Local Network
//! state file, or a newly started capture app for the other two); opening a pane proves
//! nothing. Each capture-app check starts a new process, because macOS answers a running one
//! from what it learned at launch.
//!
//! Nothing here prompts, opens a pane or waits unless [`Terminal::may_guide`] says a person is at
//! a terminal and asked for human-readable output: [`guide`] is for that case only, and
//! [`report`] reads the state without side effects for everything else (`--json`, pipes, CI).
//! A person can cancel at any point; the guide then stops before its next step and says nothing
//! more ([`Probe::stopped`]).
//!
//! macOS also asks, the first time a window is shared, whether the capture app may bypass its
//! private window picker. That answer has no preflight API and no Settings pane, so it cannot be
//! checked or opened here; [`copy::picker_note`] tells the person what to expect instead.
//!
//! Every word the person reads is in [`copy`], so the CLI style work can restyle it in one
//! place. The flow itself ([`guide`]) is platform-free and takes a [`Probe`] for everything
//! that touches macOS, so it is tested on any host.

use crate::cli::output::{CommandResult, CommandState, Exit};
use serde_json::{Map, Value};
use std::fmt::Write as _;

/// One macOS permission infraternal can guide.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Permission {
    /// Reaching peers on this Mac's own networks (the infraternal agent).
    LocalNetwork,
    /// Reading the screen to share a window (the capture app).
    ScreenRecording,
    /// Posting input so the viewer can control a shared window (the capture app).
    Accessibility,
}

impl Permission {
    /// The two permissions the capture app holds, in the order they are needed.
    pub(crate) const CAPTURE: [Self; 2] = [Self::ScreenRecording, Self::Accessibility];

    /// The stable word used in JSON and when asking the capture app for a prompt.
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::LocalNetwork => "local_network",
            Self::ScreenRecording => "screen_recording",
            Self::Accessibility => "accessibility",
        }
    }

    /// Whether macOS has a prompt the capture app can raise for this permission. Local Network's
    /// alert is raised by the agent itself when it starts, so the CLI can only open the pane.
    pub(crate) const fn has_prompt(self) -> bool {
        !matches!(self, Self::LocalNetwork)
    }

    /// The System Settings address that opens this permission's pane.
    pub(crate) const fn pane_url(self) -> &'static str {
        match self {
            Self::LocalNetwork => {
                "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork"
            }
            Self::ScreenRecording => {
                "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
            }
            Self::Accessibility => {
                "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
            }
        }
    }
}

/// What the process that uses a permission says about it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum State {
    /// The process sees the grant.
    Allowed,
    /// The process says it is off.
    Off,
    /// Local Network only: this Mac has no local network right now, so there is nothing to
    /// allow. The agent checks again when one appears.
    NoLocalNetwork,
    /// No answer: the process did not report (yet), or this install has no such process.
    Unknown,
}

impl State {
    /// The stable word used in JSON.
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Off => "off",
            Self::NoLocalNetwork => "no_local_network",
            Self::Unknown => "unknown",
        }
    }
}

/// What decides whether a run may prompt, open a pane or wait, read once from the process.
///
/// Guiding needs a person on both ends: input on a terminal for the question, and stdout and
/// stderr on a terminal so a pipe (`infraternal permissions | grep …`, `up … | tee`) never
/// opens System Settings or waits. A dumb or missing `TERM` and a CI run (`CI` set) count as no
/// person.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent fact about the process; a state machine would add nothing"
)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Terminal {
    /// The command was asked for `--json`.
    pub(crate) json: bool,
    /// stdin is a terminal.
    pub(crate) stdin: bool,
    /// stdout is a terminal.
    pub(crate) stdout: bool,
    /// stderr is a terminal.
    pub(crate) stderr: bool,
    /// `TERM` names a real terminal: set, not empty and not `dumb`.
    pub(crate) term: bool,
    /// `CI` is set to a non-empty value.
    pub(crate) ci: bool,
}

impl Terminal {
    /// True only when a person is at a terminal and asked for human-readable output.
    pub(crate) const fn may_guide(self) -> bool {
        !self.json && self.stdin && self.stdout && self.stderr && self.term && !self.ci
    }
}

/// Everything [`guide`] needs from macOS. The real one runs the capture app, reads the agent's
/// state file, calls `open` and sleeps; tests script the answers.
pub(crate) trait Probe {
    /// What the process that uses `permission` says now. Never shows a prompt.
    fn state(&mut self, permission: Permission) -> State;
    /// Both capture-app permissions ([`Permission::CAPTURE`], in that order) from one question
    /// to the capture app. Never shows a prompt.
    fn capture(&mut self) -> [State; 2];
    /// Asks macOS to show its prompt for `permission` (only called when it
    /// [`Permission::has_prompt`]). The answer is read again with [`Probe::state`].
    fn request(&mut self, permission: Permission);
    /// Opens the permission's System Settings pane; false when it could not be opened.
    fn open_pane(&mut self, permission: Permission) -> bool;
    /// Waits one polling interval. False once the wait is over: the time allowed ran out or the
    /// person cancelled.
    fn wait(&mut self) -> bool;
    /// True once the person cancelled: nothing more may be asked, opened or shown.
    fn stopped(&mut self) -> bool;
}

/// One thing [`guide`] tells the person, in order. The renderer maps these to the shared CLI
/// glyphs and progress line ([`crate::cli::output::Progress`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Line {
    /// A step or a reason, shown after the next-action arrow.
    Next(String),
    /// A confirmed result, shown after the done mark.
    Done(String),
    /// Starts the one progress line with this label.
    WaitStart(String),
    /// Clears the progress line.
    WaitEnd,
}

/// How a guided permission ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Outcome {
    /// It was already on; nothing was shown or opened.
    AlreadyAllowed,
    /// The person turned it on and the process that uses it confirmed.
    Granted,
    /// It is still off (or unconfirmed) when the wait ended.
    StillOff,
    /// The person cancelled; nothing more was asked, opened or shown.
    Cancelled,
}

/// Guides one permission on a terminal: the reason first, then macOS's prompt where there is
/// one, the pane, one progress line, and a confirmation only once `probe` sees the grant.
///
/// `major` is this Mac's macOS major version, for the pane's name. Call it only when a person is
/// at a terminal and the command prints human-readable output (see the module docs).
pub(crate) fn guide(
    permission: Permission,
    major: Option<u32>,
    probe: &mut dyn Probe,
    out: &mut dyn FnMut(Line),
) -> Outcome {
    if probe.state(permission) == State::Allowed {
        return Outcome::AlreadyAllowed;
    }
    if probe.stopped() {
        return Outcome::Cancelled;
    }
    out(Line::Next(copy::why(permission).to_owned()));
    if permission.has_prompt() {
        if probe.stopped() {
            return Outcome::Cancelled;
        }
        probe.request(permission);
        // The request can block while macOS's prompt is up; a cancel then must not run another
        // check of the capture app.
        if probe.stopped() {
            return Outcome::Cancelled;
        }
        if probe.state(permission) == State::Allowed {
            out(Line::Done(copy::granted(permission)));
            return Outcome::Granted;
        }
    }
    if probe.stopped() {
        return Outcome::Cancelled;
    }
    if probe.open_pane(permission) {
        out(Line::Next(copy::opened(permission, major)));
    } else {
        out(Line::Next(copy::turn_on(permission, major)));
    }
    out(Line::WaitStart(copy::waiting(permission)));
    loop {
        if probe.state(permission) == State::Allowed {
            out(Line::WaitEnd);
            out(Line::Done(copy::granted(permission)));
            return Outcome::Granted;
        }
        if !probe.wait() {
            break;
        }
    }
    out(Line::WaitEnd);
    if probe.stopped() {
        return Outcome::Cancelled;
    }
    out(Line::Next(copy::still_off(permission, major)));
    Outcome::StillOff
}

/// Guides each permission in `permissions` in turn, then, when one of the capture-app
/// permissions was guided, says what macOS asks the first time a window is shared. Stops at once
/// when the person cancels, before the next permission and before the note.
pub(crate) fn guide_all(
    permissions: &[Permission],
    major: Option<u32>,
    probe: &mut dyn Probe,
    out: &mut dyn FnMut(Line),
) {
    let mut guided_capture = false;
    for permission in permissions {
        if probe.stopped() {
            return;
        }
        if guide(*permission, major, probe, out) == Outcome::Cancelled {
            return;
        }
        guided_capture |= *permission != Permission::LocalNetwork;
    }
    if guided_capture && !probe.stopped() {
        out(Line::Next(copy::picker_note().to_owned()));
    }
}

/// Reads every permission's state without prompting, opening or waiting: the `--json` and
/// non-terminal answer. `capture` is false when this install has no capture app, in which case
/// the two capture-app permissions are [`State::Unknown`] without asking anything.
pub(crate) fn report(probe: &mut dyn Probe, capture: bool) -> Vec<(Permission, State)> {
    let mut states = vec![(
        Permission::LocalNetwork,
        probe.state(Permission::LocalNetwork),
    )];
    let answers = if capture {
        probe.capture()
    } else {
        [State::Unknown; 2]
    };
    states.extend(Permission::CAPTURE.into_iter().zip(answers));
    states
}

/// The `permissions` command's result and exit status from the `states` [`report`] read;
/// `capture` is whether this install has screen sharing.
///
/// Exit 0 only when everything that applies is confirmed on: Local Network allowed (or no local
/// network to allow) and, with screen sharing, both capture-app permissions allowed. Something
/// off, or something nobody could confirm, exits 5 (D303: off or not answering). An unknown
/// Local Network means the infraternal agent has not reported it, so the result says how to
/// start it.
pub(crate) fn command_result(
    states: &[(Permission, State)],
    capture: bool,
) -> (CommandResult<Value>, Exit) {
    let applies = |permission: Permission| capture || permission == Permission::LocalNetwork;
    let ok = |(permission, state): &(Permission, State)| {
        !applies(*permission)
            || *state == State::Allowed
            || (*permission == Permission::LocalNetwork && *state == State::NoLocalNetwork)
    };
    let mut data = Map::new();
    let mut body = String::new();
    for (permission, state) in states {
        data.insert(permission.word().to_owned(), Value::from(state.word()));
        let _ = writeln!(body, "{:<18}{}", copy::name(*permission), state.word());
    }
    data.insert("screen_sharing_installed".to_owned(), Value::from(capture));
    let (state, message, exit) = if states.iter().all(ok) {
        (CommandState::Ready, copy::ALL_ON, Exit::Ok)
    } else if states
        .iter()
        .any(|(permission, state)| applies(*permission) && *state == State::Off)
    {
        (CommandState::Stopped, copy::SOME_OFF, Exit::Unreachable)
    } else {
        (CommandState::Unknown, copy::UNCONFIRMED, Exit::Unreachable)
    };
    let mut result = CommandResult::new("permissions", state, message, Value::Object(data))
        .with_body(body.trim_end().to_owned());
    if states.contains(&(Permission::LocalNetwork, State::Unknown)) {
        result = result
            .with_details(copy::LOCAL_NETWORK_UNKNOWN)
            .with_next_step("infraternal up");
    }
    (result, exit)
}

/// The `permissions` command's result on a Mac where this person has no installation.
pub(crate) fn not_installed_result() -> (CommandResult<Value>, Exit) {
    (
        CommandResult::new(
            "permissions",
            CommandState::Stopped,
            copy::NOT_INSTALLED,
            Value::Object(Map::new()),
        )
        .with_next_step("infraternal up <server>"),
        Exit::NotFound,
    )
}

/// The macOS major version from the text of `SystemVersion.plist`; `None` for another shape.
pub(crate) fn product_major(plist: &str) -> Option<u32> {
    let after = plist.split_once("<key>ProductVersion</key>")?.1;
    let value = after.split_once("<string>")?.1.split_once("</string>")?.0;
    value.split('.').next()?.trim().parse().ok()
}

/// Every sentence the permission guide shows, in one place (CLI-STYLE: the renderer adds the
/// marks). Plain words, one idea per line; the permission keeps its name, and the pane is named
/// as this Mac shows it.
pub(crate) mod copy {
    use super::Permission;

    /// The entry the person turns on in the pane.
    const fn entry(permission: Permission) -> &'static str {
        match permission {
            Permission::LocalNetwork => "infraternal",
            Permission::ScreenRecording | Permission::Accessibility => "InfraternalCaptureHelper",
        }
    }

    /// The permission's name, as macOS and the app say it.
    pub(crate) const fn name(permission: Permission) -> &'static str {
        match permission {
            Permission::LocalNetwork => "Local Network",
            Permission::ScreenRecording => "Screen Recording",
            Permission::Accessibility => "Accessibility",
        }
    }

    /// One line on what the permission lets this Mac do. Always shown before anything happens.
    pub(crate) const fn why(permission: Permission) -> &'static str {
        match permission {
            Permission::LocalNetwork => {
                "Local Network lets this Mac connect directly to nearby mesh peers."
            }
            Permission::ScreenRecording => {
                "Screen Recording lets this Mac share an app window or its screen."
            }
            Permission::Accessibility => {
                "Accessibility lets you control a shared window from your browser."
            }
        }
    }

    /// The pane's path in System Settings on macOS `major`. macOS 27 renamed the Accessibility
    /// pane; an unknown version gets the older name.
    pub(crate) fn pane(permission: Permission, major: Option<u32>) -> String {
        let pane = match permission {
            Permission::LocalNetwork => "Local Network",
            Permission::ScreenRecording => "Screen & System Audio Recording",
            Permission::Accessibility if major.is_some_and(|major| major >= 27) => {
                "Device Control and Data Access"
            }
            Permission::Accessibility => "Accessibility",
        };
        format!("System Settings > Privacy & Security > {pane}")
    }

    /// Says which pane was opened.
    ///
    /// Local Network's address lands on the Privacy & Security page itself (seen on macOS
    /// 26.5.2 with both known address forms, #580), so the line names that page and the row to
    /// choose there instead of claiming the pane opened.
    pub(crate) fn opened(permission: Permission, major: Option<u32>) -> String {
        match permission {
            Permission::LocalNetwork => {
                "Opened System Settings > Privacy & Security. Choose Local Network there."
                    .to_owned()
            }
            _ => format!("Opened {}.", pane(permission, major)),
        }
    }

    /// The manual step, when the pane could not be opened.
    pub(crate) fn turn_on(permission: Permission, major: Option<u32>) -> String {
        format!(
            "In {}, turn on {}.",
            pane(permission, major),
            entry(permission)
        )
    }

    /// The progress line's label while waiting for the grant.
    pub(crate) fn waiting(permission: Permission) -> String {
        match permission {
            Permission::LocalNetwork => "Waiting for Local Network access".to_owned(),
            _ => format!("Waiting for {} for {}", name(permission), entry(permission)),
        }
    }

    /// The confirmation, once the process that uses the permission sees it.
    pub(crate) fn granted(permission: Permission) -> String {
        match permission {
            Permission::LocalNetwork => "Local Network access granted.".to_owned(),
            _ => format!("{} granted.", name(permission)),
        }
    }

    /// What is left to do when the wait ended without the grant.
    pub(crate) fn still_off(permission: Permission, major: Option<u32>) -> String {
        format!(
            "{} is still off. In {}, turn on {}, then run infraternal permissions.",
            name(permission),
            pane(permission, major),
            entry(permission)
        )
    }

    /// The reason `up` gives before offering to set up the two capture-app permissions.
    pub(crate) const OFFER_REASON: &str =
        "Screen sharing needs Screen Recording and Accessibility for InfraternalCaptureHelper.";

    /// The question that follows [`OFFER_REASON`]; the answer defaults to no.
    pub(crate) const OFFER_QUESTION: &str = "Set them up now? [y/N] ";

    /// Where to go later, when the person declines or is not at a terminal.
    pub(crate) const LATER: &str = "To set up permissions later, run infraternal permissions.";

    /// What to expect the first time a window is shared: a macOS question with no pane.
    pub(crate) const fn picker_note() -> &'static str {
        "The first time you share a window, macOS asks once more to allow direct capture. Choose Allow."
    }

    /// The `permissions` command's one-line answer when everything is on.
    pub(crate) const ALL_ON: &str = "Every permission infraternal uses on this Mac is on.";

    /// The `permissions` command's one-line answer when something is off.
    pub(crate) const SOME_OFF: &str = "Some permissions infraternal uses on this Mac are off.";

    /// The `permissions` command's one-line answer when nothing is off but something could not be
    /// confirmed.
    pub(crate) const UNCONFIRMED: &str =
        "Some permissions infraternal uses on this Mac could not be checked.";

    /// Why Local Network is unknown, and what to do about it.
    pub(crate) const LOCAL_NETWORK_UNKNOWN: &str =
        "The infraternal agent hasn't reported Local Network yet. Run infraternal up to start it.";

    /// The `permissions` command's answer on a Mac without an installation to ask.
    pub(crate) const NOT_INSTALLED: &str =
        "infraternal isn't installed for you on this Mac. Run infraternal up first.";
}

#[cfg(test)]
mod tests {
    //! The guide's order of steps, its promises (reason first, confirm only on a real grant),
    //! and the words, with scripted macOS answers.
    use super::{
        Line, Outcome, Permission, Probe, State, Terminal, command_result, copy, guide, guide_all,
        not_installed_result, product_major, report,
    };
    use serde_json::json;
    use std::collections::VecDeque;

    /// A scripted Mac: each `state` call takes the next answer (the last one repeats), and
    /// every call is recorded.
    struct Script {
        /// Answers for `state`, in order.
        answers: VecDeque<State>,
        /// What was called, in order.
        calls: Vec<String>,
        /// Whether `open_pane` succeeds.
        opens: bool,
        /// How many `wait` calls succeed before the wait is over.
        waits: usize,
        /// The person cancels once this many calls were made; `None` never.
        cancel_after: Option<usize>,
    }

    impl Script {
        /// A Mac that answers `answers` in turn, opens panes, and allows `waits` waits.
        fn new(answers: &[State], waits: usize) -> Self {
            Self {
                answers: answers.iter().copied().collect(),
                calls: Vec::new(),
                opens: true,
                waits,
                cancel_after: None,
            }
        }

        /// The next scripted answer; the last one repeats.
        fn next(&mut self) -> State {
            if self.answers.len() > 1 {
                self.answers.pop_front().unwrap_or(State::Unknown)
            } else {
                self.answers.front().copied().unwrap_or(State::Unknown)
            }
        }
    }

    impl Probe for Script {
        fn state(&mut self, permission: Permission) -> State {
            self.calls.push(format!("state {}", permission.word()));
            self.next()
        }
        fn capture(&mut self) -> [State; 2] {
            self.calls.push("capture".to_owned());
            [self.next(), self.next()]
        }
        fn request(&mut self, permission: Permission) {
            self.calls.push(format!("request {}", permission.word()));
        }
        fn open_pane(&mut self, permission: Permission) -> bool {
            self.calls.push(format!("open {}", permission.pane_url()));
            self.opens
        }
        fn wait(&mut self) -> bool {
            self.calls.push("wait".to_owned());
            if self.waits == 0 {
                return false;
            }
            self.waits -= 1;
            !self.stopped()
        }
        fn stopped(&mut self) -> bool {
            self.cancel_after
                .is_some_and(|calls| self.calls.len() >= calls)
        }
    }

    /// Runs the guide and returns its outcome and what it showed.
    fn run(
        permission: Permission,
        major: Option<u32>,
        script: &mut Script,
    ) -> (Outcome, Vec<Line>) {
        let mut lines = Vec::new();
        let outcome = guide(permission, major, script, &mut |line| lines.push(line));
        (outcome, lines)
    }

    /// A permission that is already on shows nothing, asks nothing and opens nothing.
    #[test]
    fn an_allowed_permission_is_left_alone() {
        let mut script = Script::new(&[State::Allowed], 5);
        let (outcome, lines) = run(Permission::Accessibility, Some(26), &mut script);
        assert_eq!(outcome, Outcome::AlreadyAllowed);
        assert_eq!(lines, Vec::<Line>::new());
        assert_eq!(script.calls, ["state accessibility"]);
    }

    /// The reason comes before macOS's prompt, the pane opens after it, and the grant is
    /// confirmed only after the capture app sees it (the transcript in the Mac follow-up grill).
    #[test]
    fn the_reason_comes_first_and_the_grant_is_confirmed_by_the_process() {
        let mut script = Script::new(&[State::Off, State::Off, State::Off, State::Allowed], 5);
        let (outcome, lines) = run(Permission::ScreenRecording, Some(26), &mut script);
        assert_eq!(outcome, Outcome::Granted);
        assert_eq!(
            lines,
            [
                Line::Next("Screen Recording lets this Mac share an app window or its screen.".into()),
                Line::Next("Opened System Settings > Privacy & Security > Screen & System Audio Recording.".into()),
                Line::WaitStart("Waiting for Screen Recording for InfraternalCaptureHelper".into()),
                Line::WaitEnd,
                Line::Done("Screen Recording granted.".into()),
            ]
        );
        assert_eq!(
            script.calls,
            [
                "state screen_recording",
                "request screen_recording",
                "state screen_recording",
                "open x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture",
                "state screen_recording",
                "wait",
                "state screen_recording",
            ]
        );
    }

    /// A grant made right at macOS's own prompt is confirmed without opening the pane.
    #[test]
    fn a_grant_at_the_prompt_skips_the_pane() {
        let mut script = Script::new(&[State::Off, State::Allowed], 5);
        let (outcome, lines) = run(Permission::Accessibility, Some(26), &mut script);
        assert_eq!(outcome, Outcome::Granted);
        assert_eq!(
            lines.last(),
            Some(&Line::Done("Accessibility granted.".into()))
        );
        assert!(!script.calls.iter().any(|call| call.starts_with("open")));
    }

    /// Local Network has no prompt the CLI can raise: the guide goes straight to the pane.
    #[test]
    fn local_network_opens_the_pane_without_a_request() {
        let mut script = Script::new(&[State::Unknown, State::Unknown, State::Allowed], 5);
        let (outcome, lines) = run(Permission::LocalNetwork, None, &mut script);
        assert_eq!(outcome, Outcome::Granted);
        assert!(!script.calls.iter().any(|call| call.starts_with("request")));
        assert_eq!(
            lines[0],
            Line::Next(copy::why(Permission::LocalNetwork).into())
        );
        // macOS 26 opens the Privacy & Security page, not the Local Network pane, so the line
        // names the page that opened and the row to choose there.
        assert_eq!(
            lines[1],
            Line::Next(
                "Opened System Settings > Privacy & Security. Choose Local Network there.".into()
            )
        );
        assert_eq!(
            lines.last(),
            Some(&Line::Done("Local Network access granted.".into()))
        );
    }

    /// When the wait ends without a grant, the progress line is cleared and the person gets the
    /// exact pane, entry and command; an unknown answer never counts as a grant.
    #[test]
    fn a_wait_that_ends_without_the_grant_says_what_is_left() {
        let mut script = Script::new(&[State::Unknown], 2);
        let (outcome, lines) = run(Permission::Accessibility, Some(27), &mut script);
        assert_eq!(outcome, Outcome::StillOff);
        assert_eq!(
            script.calls.iter().filter(|call| *call == "wait").count(),
            3
        );
        assert_eq!(
            &lines[lines.len() - 2..],
            [
                Line::WaitEnd,
                Line::Next(
                    "Accessibility is still off. In System Settings > Privacy & Security > Device Control and Data Access, turn on InfraternalCaptureHelper, then run infraternal permissions."
                        .into()
                ),
            ]
        );
    }

    /// A pane that could not be opened is replaced by the manual step.
    #[test]
    fn a_pane_that_did_not_open_becomes_a_manual_step() {
        let mut script = Script::new(&[State::Off, State::Off, State::Allowed], 1);
        script.opens = false;
        let (_, lines) = run(Permission::Accessibility, Some(26), &mut script);
        assert_eq!(
            lines[1],
            Line::Next(
                "In System Settings > Privacy & Security > Accessibility, turn on InfraternalCaptureHelper.".into()
            )
        );
    }

    /// The report never prompts, opens or waits, and does not ask a capture app that isn't there.
    #[test]
    fn the_report_only_reads() {
        let mut script = Script::new(&[State::Allowed], 0);
        let states = report(&mut script, false);
        assert_eq!(
            states,
            [
                (Permission::LocalNetwork, State::Allowed),
                (Permission::ScreenRecording, State::Unknown),
                (Permission::Accessibility, State::Unknown),
            ]
        );
        assert_eq!(script.calls, ["state local_network"]);
        assert_eq!(
            states
                .iter()
                .map(|(_, state)| state.word())
                .collect::<Vec<_>>(),
            ["allowed", "unknown", "unknown"]
        );
        let mut script = Script::new(&[State::Allowed, State::Off, State::Allowed], 0);
        let states = report(&mut script, true);
        assert_eq!(
            script.calls,
            ["state local_network", "capture"],
            "both capture-app permissions come from one question"
        );
        assert_eq!(
            states,
            [
                (Permission::LocalNetwork, State::Allowed),
                (Permission::ScreenRecording, State::Off),
                (Permission::Accessibility, State::Allowed),
            ]
        );
    }

    /// Only a person at a terminal, on every stream, outside CI and without `--json`, is guided:
    /// a pipe on stdout (`permissions | grep`, `up | tee`) never prompts or opens a pane.
    #[test]
    fn only_a_person_at_a_terminal_is_guided() {
        let person = Terminal {
            json: false,
            stdin: true,
            stdout: true,
            stderr: true,
            term: true,
            ci: false,
        };
        assert!(person.may_guide());
        for other in [
            Terminal {
                json: true,
                ..person
            },
            Terminal {
                stdin: false,
                ..person
            },
            Terminal {
                stdout: false,
                ..person
            },
            Terminal {
                stderr: false,
                ..person
            },
            Terminal {
                term: false,
                ..person
            },
            Terminal { ci: true, ..person },
        ] {
            assert!(!other.may_guide(), "{other:?}");
        }
    }

    /// A cancel before the prompt asks and opens nothing more; a cancel during the wait clears
    /// the progress line and prints no "still off" step.
    #[test]
    fn a_cancel_stops_the_guide_before_its_next_step() {
        let mut script = Script::new(&[State::Off], 5);
        script.cancel_after = Some(1);
        let (outcome, lines) = run(Permission::ScreenRecording, Some(26), &mut script);
        assert_eq!(outcome, Outcome::Cancelled);
        assert_eq!(lines, Vec::<Line>::new());
        assert_eq!(script.calls, ["state screen_recording"]);

        // A cancel while macOS's prompt was up: nothing more is read, opened or shown.
        let mut script = Script::new(&[State::Off], 5);
        script.cancel_after = Some(2);
        let (outcome, lines) = run(Permission::ScreenRecording, Some(26), &mut script);
        assert_eq!(outcome, Outcome::Cancelled);
        assert_eq!(
            lines,
            [Line::Next(copy::why(Permission::ScreenRecording).into())]
        );
        assert_eq!(
            script.calls,
            ["state screen_recording", "request screen_recording"]
        );

        let mut script = Script::new(&[State::Off], 5);
        // state, request, state, open, state, then the wait sees the cancel.
        script.cancel_after = Some(5);
        let (outcome, lines) = run(Permission::ScreenRecording, Some(26), &mut script);
        assert_eq!(outcome, Outcome::Cancelled);
        assert_eq!(lines.last(), Some(&Line::WaitEnd));
        assert!(
            !lines
                .iter()
                .any(|line| matches!(line, Line::Next(text) if text.contains("still off")))
        );
    }

    /// Guiding several permissions stops at a cancel: the next permission is neither requested
    /// nor opened, and the window-picker note is not shown.
    #[test]
    fn a_cancel_stops_before_the_next_permission_and_the_note() {
        let mut script = Script::new(&[State::Off], 0);
        // The first permission runs to its wait (state, request, state, open, state, wait).
        script.cancel_after = Some(6);
        let mut lines = Vec::new();
        guide_all(&Permission::CAPTURE, Some(26), &mut script, &mut |line| {
            lines.push(line);
        });
        assert!(
            !script
                .calls
                .iter()
                .any(|call| call.contains("accessibility")),
            "{:?}",
            script.calls
        );
        assert!(!lines.contains(&Line::Next(copy::picker_note().to_owned())));

        let mut script = Script::new(&[State::Off, State::Allowed], 0);
        let mut lines = Vec::new();
        guide_all(&Permission::CAPTURE, Some(26), &mut script, &mut |line| {
            lines.push(line);
        });
        assert_eq!(
            lines.last(),
            Some(&Line::Next(copy::picker_note().to_owned()))
        );
    }

    /// The `permissions` exit status and JSON (D303): 0 only when everything that applies is
    /// confirmed, 5 when something is off or unconfirmed, 4 without an installation.
    #[test]
    fn the_permissions_result_maps_each_state_to_its_exit() {
        use super::super::cli::output::{CommandState, Exit};
        let states = |local: State, screen: State, access: State| {
            vec![
                (Permission::LocalNetwork, local),
                (Permission::ScreenRecording, screen),
                (Permission::Accessibility, access),
            ]
        };
        let (result, exit) = command_result(
            &states(State::Allowed, State::Allowed, State::Allowed),
            true,
        );
        assert_eq!((result.state, exit.code()), (CommandState::Ready, 0));
        assert_eq!(result.message, copy::ALL_ON);
        assert_eq!(
            result.data,
            json!({"local_network": "allowed", "screen_recording": "allowed", "accessibility": "allowed", "screen_sharing_installed": true})
        );
        let (result, exit) = command_result(
            &states(State::NoLocalNetwork, State::Allowed, State::Allowed),
            true,
        );
        assert_eq!(
            (result.state, exit.code()),
            (CommandState::Ready, 0),
            "no local network has nothing to allow"
        );
        assert_eq!(result.data["local_network"], "no_local_network");
        let (result, exit) = command_result(
            &states(State::Allowed, State::Unknown, State::Unknown),
            false,
        );
        assert_eq!(
            (result.state, exit.code()),
            (CommandState::Ready, 0),
            "without screen sharing only Local Network applies"
        );
        let (result, exit) =
            command_result(&states(State::Allowed, State::Allowed, State::Off), true);
        assert_eq!((result.state, exit.code()), (CommandState::Stopped, 5));
        assert_eq!(result.message, copy::SOME_OFF);
        let (result, exit) = command_result(
            &states(State::Unknown, State::Allowed, State::Allowed),
            true,
        );
        assert_eq!(
            (result.state, exit.code()),
            (CommandState::Unknown, 5),
            "an unknown Local Network is not on"
        );
        assert_ne!(result.message, copy::ALL_ON);
        assert_eq!(result.details.as_deref(), Some(copy::LOCAL_NETWORK_UNKNOWN));
        assert_eq!(result.next, ["infraternal up"]);
        let (result, exit) = not_installed_result();
        assert_eq!((result.state, exit.code()), (CommandState::Stopped, 4));
        assert_eq!(result.next, ["infraternal up <server>"]);
        assert_eq!(exit, Exit::NotFound);
    }

    /// The pane is named as the Mac shows it; macOS 27 renamed Accessibility's.
    #[test]
    fn the_pane_name_follows_the_macos_version() {
        assert!(
            copy::pane(Permission::Accessibility, Some(27))
                .ends_with("Device Control and Data Access")
        );
        assert!(copy::pane(Permission::Accessibility, Some(26)).ends_with("> Accessibility"));
        assert!(copy::pane(Permission::Accessibility, None).ends_with("> Accessibility"));
        let plist = "<key>ProductVersion</key>\n\t<string>27.2.1</string>";
        assert_eq!(product_major(plist), Some(27));
        assert_eq!(product_major("<key>ProductName</key>"), None);
    }

    /// Every sentence stays short (COPY.md: about 25 words at most) and names no mechanism.
    #[test]
    fn the_words_are_short_and_plain() {
        let mut lines = vec![
            copy::OFFER_REASON.to_owned(),
            copy::LATER.to_owned(),
            copy::picker_note().to_owned(),
            copy::ALL_ON.to_owned(),
            copy::SOME_OFF.to_owned(),
            copy::NOT_INSTALLED.to_owned(),
            copy::OFFER_QUESTION.to_owned(),
            copy::UNCONFIRMED.to_owned(),
            copy::LOCAL_NETWORK_UNKNOWN.to_owned(),
        ];
        for permission in [
            Permission::LocalNetwork,
            Permission::ScreenRecording,
            Permission::Accessibility,
        ] {
            lines.push(copy::why(permission).to_owned());
            lines.push(copy::still_off(permission, Some(27)));
            lines.push(copy::granted(permission));
        }
        for line in lines {
            assert!(line.split_whitespace().count() <= 25, "{line}");
            for word in ["TCC", "tccutil", "entitlement", "preflight"] {
                assert!(!line.contains(word), "{line}");
            }
        }
    }
}
