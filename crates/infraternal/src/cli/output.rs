//! One output style and one JSON envelope for every command (#239, D202, D299, D303).
//!
//! A result is rendered one of two ways from the same [`CommandResult`]:
//!
//! - Text for people: the answer first, in plain words; then short aligned
//!   blocks and useful follow-ups. Color and symbols appear only on capable terminals.
//!   Failures go to standard error so a script's standard output stays empty.
//! - JSON for scripts and AI tools: one single-line envelope per result, with the
//!   same fields for every command, including usage errors. Fields are only ever
//!   added within `schema_version` 1; removing or renaming one bumps the version.

use std::{
    io::{self, IsTerminal, Write},
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use infraternal_plugin_api::present;
use serde::Serialize;

/// Widest line a table or paragraph uses, however wide the terminal is: long lines are hard to scan.
const MAX_WIDTH: usize = 100;
/// Narrowest layout the renderer still tries to keep readable.
const MIN_WIDTH: usize = 40;

/// What went wrong, for scripts: a stable code, the argument at fault (never its value), and a sentence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ErrorInfo {
    /// Stable machine-readable code such as `usage`, `not_found` or `unreachable`.
    pub code: String,
    /// Name of the argument at fault, e.g. `--server`; never the value that was given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argument: Option<String>,
    /// The failure in plain words.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Versioned envelope shared by every command's JSON output.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CommandResult<T> {
    /// Version of the stable CLI result contract.
    pub schema_version: u32,
    /// Executed command path without the executable name.
    pub command: String,
    /// True when the command did what was asked; always agrees with exit code 0.
    pub ok: bool,
    /// Plain machine-readable state.
    pub state: CommandState,
    /// Short sentence describing the result.
    pub message: String,
    /// Follow-ups that are true for this state; at most three, empty when nothing is needed.
    pub next: Vec<String>,
    /// First entry of `next`; kept so readers of the first envelope keep working.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
    /// Technical detail for a failure, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    /// Present exactly when `ok` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorInfo>,
    /// Action-specific typed output data.
    pub data: T,
    /// Aligned text that replaces the generic rendering of `data` for people; never serialized.
    #[serde(skip)]
    pub body: Option<String>,
    /// Frame a preformatted detail block on terminals that can draw it.
    #[serde(skip)]
    frame_body: bool,
    /// Headline for people when the JSON message must keep its original wording.
    #[serde(skip)]
    text_message: Option<String>,
    /// Follow-ups for people when the JSON instructions must keep their original wording.
    #[serde(skip)]
    text_next: Option<Vec<String>>,
    /// A call-to-action URL shown for people in its own link card under the headline.
    /// The JSON keeps the URL wherever the command's data puts it.
    #[serde(skip)]
    link_card: Option<String>,
}

impl<T> CommandResult<T> {
    /// Create a result using the current stable CLI envelope version.
    #[must_use]
    pub fn new(
        command: impl Into<String>,
        state: CommandState,
        message: impl Into<String>,
        data: T,
    ) -> Self {
        Self {
            schema_version: 1,
            command: command.into(),
            ok: state.is_ok(),
            state,
            message: message.into(),
            next: Vec::new(),
            next_step: None,
            details: None,
            error: None,
            data,
            body: None,
            frame_body: false,
            text_message: None,
            text_next: None,
            link_card: None,
        }
    }

    /// Add a follow-up command or action. Callers add only follow-ups that are true now.
    #[must_use]
    pub fn with_next_step(mut self, next_step: impl Into<String>) -> Self {
        let next_step = next_step.into();
        if self.next.is_empty() {
            self.next_step = Some(next_step.clone());
        }
        if let Some(text_next) = &mut self.text_next {
            text_next.push(next_step.clone());
        }
        self.next.push(next_step);
        self
    }

    /// Attach technical detail while keeping the short sentence user-facing.
    #[must_use]
    pub fn with_details(mut self, details: impl Into<String>) -> Self {
        self.details = Some(details.into());
        self
    }

    /// Give the failure its own stable code, finer than the exit code (for example `component_down`).
    #[must_use]
    pub fn with_error_code(mut self, code: &str) -> Self {
        self.error = Some(ErrorInfo {
            code: code.to_owned(),
            argument: None,
            detail: Some(self.details.clone().unwrap_or_else(|| self.message.clone())),
        });
        self
    }

    /// Name the argument at fault in a usage error; the value is never recorded.
    #[must_use]
    pub fn with_argument(mut self, code: &str, argument: Option<String>) -> Self {
        self.error = Some(ErrorInfo {
            code: code.to_owned(),
            argument,
            detail: Some(self.details.clone().unwrap_or_else(|| self.message.clone())),
        });
        self
    }

    /// Set the plain-language headline without changing the JSON contract.
    #[must_use]
    pub fn with_text_message(mut self, message: impl Into<String>) -> Self {
        self.text_message = Some(message.into());
        self
    }

    /// Replace the suggestions people see without changing the JSON contract.
    #[must_use]
    pub fn with_text_next(mut self, next: Vec<String>) -> Self {
        self.text_next = Some(next);
        self
    }

    /// Give people this text instead of the generic rendering of `data`.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<String>) -> Self {
        let body = body.into();
        self.body = (!body.trim().is_empty()).then_some(body);
        self
    }

    /// Show a call-to-action URL (approve, open, sign in) in its own card under the headline.
    ///
    /// Only for a link the person is asked to open; a URL that is part of a sentence or a
    /// value stays where it is (owner, #833).
    #[must_use]
    pub fn with_link_card(mut self, url: impl Into<String>) -> Self {
        self.link_card = Some(url.into());
        self
    }

    /// Give a multi-part result a frame on a Unicode terminal.
    #[must_use]
    pub fn with_panel(mut self, body: impl Into<String>) -> Self {
        self = self.with_body(body);
        self.frame_body = true;
        self
    }

    /// Show people exactly `body` below the headline, even when it is empty.
    ///
    /// Use it when the headline already says everything: unlike [`Self::with_body`], an
    /// empty body here does not fall back to printing `data` field by field, which would
    /// only repeat the headline as rows (#794). JSON keeps `data` whole either way.
    #[must_use]
    pub fn with_exact_panel(mut self, body: impl Into<String>) -> Self {
        self.body = Some(body.into());
        self.frame_body = true;
        self
    }
}

/// Stable state values used by text output and JSON consumers.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandState {
    /// The requested operation completed or a healthy state was found.
    Ready,
    /// The requested service or component is currently active.
    Running,
    /// The service is restarting repeatedly and is unavailable.
    Restarting,
    /// The requested service or component is stopped.
    Stopped,
    /// The command waits for a step that only a person can take (a passkey, a confirmation).
    #[cfg_attr(
        not(any(feature = "remote", feature = "plugin-agent")),
        allow(dead_code)
    )]
    Pending,
    /// This build does not provide the command handler.
    Unavailable,
    /// The command was understood and refused: not allowed, or its inputs were not accepted.
    Refused,
    /// The command failed.
    Failed,
    /// A truthful state cannot be established from available runtime data.
    Unknown,
}

impl CommandState {
    /// States that describe a command which did not do what was asked.
    const fn is_ok(self) -> bool {
        !matches!(
            self,
            Self::Unavailable | Self::Refused | Self::Failed | Self::Restarting
        )
    }

    /// Select the shared mark for this state.
    const fn glyph(self) -> present::Glyph {
        match self {
            Self::Ready => present::Glyph::Done,
            Self::Running | Self::Stopped | Self::Unavailable | Self::Unknown => {
                present::Glyph::State
            }
            Self::Pending => present::Glyph::Waiting,
            Self::Refused | Self::Failed | Self::Restarting => present::Glyph::Failed,
        }
    }

    /// Select the shared accent tone for this state.
    const fn tone(self) -> present::Tone {
        match self {
            Self::Ready | Self::Running => present::Tone::Good,
            Self::Stopped | Self::Unknown => present::Tone::Idle,
            Self::Pending | Self::Unavailable => present::Tone::Attention,
            Self::Refused | Self::Failed | Self::Restarting => present::Tone::Failure,
        }
    }
}

/// How a command ended (D303). A shell reports 130 for SIGINT termination; `error_code` is what
/// the envelope says.
///
/// 0 done · 1 failed · 2 the command line is wrong · 3 not allowed · 4 not found ·
/// 5 off or unreachable · 6 partly done · 130 interrupted by Ctrl-C, terminated by SIGINT.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exit {
    /// Done, or the state that was asked about was found.
    Ok,
    /// The operation failed.
    Failed,
    /// The command line is wrong.
    Usage,
    /// The request was understood and refused: wrong account, missing proof.
    #[allow(dead_code)]
    // Used by the server, agent and remote commands, which a minimal build leaves out.
    NotAllowed,
    /// What the command was asked about does not exist.
    #[allow(dead_code)] // Used by the server commands, which a minimal build leaves out.
    NotFound,
    /// A component or the thing to talk to is off or does not answer.
    Unreachable,
    /// Some of the work was done and some was not.
    #[allow(dead_code)]
    // The remote operation may have succeeded, but the client cannot confirm or finish it.
    Partial,
    /// Stopped by the person (Ctrl-C); `--json` runs print the `interrupted` envelope, then re-raise SIGINT.
    Interrupted,
}

impl Exit {
    /// Process exit status.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::Failed => 1,
            Self::Usage => 2,
            Self::NotAllowed => 3,
            Self::NotFound => 4,
            Self::Unreachable => 5,
            Self::Partial => 6,
            Self::Interrupted => 130,
        }
    }

    /// Stable error code for the envelope's `error.code`.
    #[must_use]
    pub const fn error_code(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Usage => "usage",
            Self::NotAllowed => "not_allowed",
            Self::NotFound => "not_found",
            Self::Unreachable => "unreachable",
            Self::Partial => "partial",
            Self::Interrupted => "interrupted",
        }
    }
}

/// The single line a `--json` run prints when Ctrl-C ends it, rendered ahead of time because
/// the signal handler may only copy bytes (see `infraternal_shim::exit_on_interrupt`).
#[must_use]
pub fn interrupted_notice(command: &str) -> Vec<u8> {
    let (message, next) = if command == "sign-in" {
        (
            "Sign-in stopped before it finished; the server may have issued a key.",
            Some(
                "Check the server's device keys and revoke a matching device key before retrying sign-in.",
            ),
        )
    } else {
        ("Stopped before it finished.", None)
    };
    let mut result = CommandResult::new(
        command,
        CommandState::Stopped,
        message,
        serde_json::json!({}),
    );
    if let Some(next) = next {
        result = result.with_next_step(next);
    }
    result.ok = false;
    result.error = Some(ErrorInfo {
        code: Exit::Interrupted.error_code().to_owned(),
        argument: None,
        detail: Some(message.to_owned()),
    });
    render_json(&result).unwrap_or_default().into_bytes()
}

/// Formatting controls supplied by the output destination and test snapshots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RenderOptions {
    /// Whether the destination supports Unicode terminal glyphs.
    pub terminal: bool,
    /// The color depth allowed for state words and semantic value roles.
    pub color: present::ColorDepth,
    /// Whether visible HTTP URLs can use OSC 8 links.
    pub hyperlinks: bool,
    /// Maximum rendered line width in terminal columns.
    pub width: usize,
}

impl RenderOptions {
    /// Width comes from the terminal, then `$COLUMNS`, then 80. The shared output style turns off
    /// Unicode and color for pipes, dumb terminals, non-UTF-8 locales, and non-empty `NO_COLOR`.
    #[must_use]
    pub fn detect(terminal: bool) -> Self {
        let style = present::OutputStyle::detect(terminal);
        let width = infraternal_shim::stdout_columns()
            .map(usize::from)
            .or_else(|| {
                std::env::var("COLUMNS")
                    .ok()
                    .and_then(|value| value.parse::<usize>().ok())
            })
            .unwrap_or(80);
        Self {
            terminal: style.unicode,
            color: style.color,
            hyperlinks: style.hyperlinks,
            width,
        }
    }

    /// Layout width after the readability bounds.
    #[must_use]
    pub fn usable_width(self) -> usize {
        self.width.clamp(MIN_WIDTH, MAX_WIDTH)
    }
}

/// A delayed progress line for a long command. It writes only to terminal stderr.
pub struct Progress {
    /// Signals the renderer thread to stop and clear its line.
    stop: Arc<AtomicBool>,
    /// The optional renderer thread; absent when this output mode has no progress display.
    worker: Option<JoinHandle<()>>,
}

impl Progress {
    /// Start the shared dot line after a short step has had time to finish.
    #[must_use]
    pub fn start(
        label: impl Into<String>,
        style: present::OutputStyle,
        tone: present::Tone,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let label = label.into();
        match style.progress {
            present::ProgressMode::Off => {
                return Self { stop, worker: None };
            }
            present::ProgressMode::StaticLine => {
                eprintln!("{}", static_progress_line(&label));
                return Self { stop, worker: None };
            }
            present::ProgressMode::Animated => {}
        }
        let displayed = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_displayed = Arc::clone(&displayed);
        let fallback_label = label.clone();
        let worker = thread::Builder::new()
            .name("cli-progress".to_owned())
            .spawn(move || {
                // Drop can wake this park, so a short step does not wait for the display delay.
                thread::park_timeout(Duration::from_millis(300));
                let mut frame = 0;
                loop {
                    if thread_stop.load(Ordering::Acquire) {
                        break;
                    }
                    thread_displayed.store(true, Ordering::Release);
                    let mut stderr = io::stderr().lock();
                    let line = progress_line(&label, frame, style, tone);
                    let _ = write!(stderr, "\r\u{1b}[2K{line}");
                    let _ = stderr.flush();
                    drop(stderr);
                    frame += 1;
                    thread::park_timeout(Duration::from_millis(250));
                }
                if thread_displayed.load(Ordering::Acquire) {
                    let mut stderr = io::stderr().lock();
                    let _ = write!(stderr, "\r\u{1b}[2K\n");
                    let _ = stderr.flush();
                }
            })
            .ok();
        if worker.is_none() {
            eprintln!("{}", static_progress_line(&fallback_label));
        }
        Self { stop, worker }
    }
}

/// Format one terminal progress frame with the shared arrow, dots, and state color.
fn progress_line(
    label: &str,
    frame: usize,
    style: present::OutputStyle,
    tone: present::Tone,
) -> String {
    let color = present::tone_color_prefix(tone, style.color);
    let mark = present::glyph(present::Glyph::Next, style.unicode);
    format!(
        "{color}{mark} {label}{}\u{1b}[0m",
        present::progress_dots(frame)
    )
}

/// Format one plain progress line when animation is unavailable.
fn static_progress_line(label: &str) -> String {
    format!("{} {label}.", present::glyph(present::Glyph::Next, false))
}

impl Drop for Progress {
    /// Stop and join the progress writer before the command prints its final result.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

/// Serialize a result as one line, with a trailing newline. Single lines let a stream of
/// results (progress, pages) be read line by line.
///
/// # Errors
///
/// Returns an error when the value cannot be serialized.
pub fn render_json<T: Serialize>(result: &T) -> Result<String, serde_json::Error> {
    let mut output = serde_json::to_string(result)?;
    output.push('\n');
    Ok(output)
}

/// Render a result as text for people.
///
/// # Errors
///
/// Returns an error when `data` cannot be converted for the generic renderer.
pub fn render_pretty<T: Serialize>(
    result: &CommandResult<T>,
    options: RenderOptions,
) -> Result<String, serde_json::Error> {
    let width = options.usable_width();
    let mut sections: Vec<String> = Vec::new();

    let message = result.text_message.as_deref().unwrap_or(&result.message);
    let mark = present::glyph(result.state.glyph(), options.terminal);
    let mark = if options.color != present::ColorDepth::None && !mark.is_empty() {
        format!(
            "{}{mark}\u{1b}[0m",
            present::tone_color_prefix(result.state.tone(), options.color)
        )
    } else {
        mark.to_owned()
    };
    // Everything under the headline lines up with the headline's text, after its mark.
    let indent = if mark.is_empty() { 0 } else { 2 };
    let body_width = width.saturating_sub(indent);
    let mut headline_lines = present::wrap(message, body_width);
    for line in &mut headline_lines {
        *line = bold_headline(line, options.color);
    }
    if !mark.is_empty() {
        headline_lines[0] = format!("{mark} {}", headline_lines[0]);
        for line in headline_lines.iter_mut().skip(1) {
            line.insert_str(0, "  ");
        }
    }
    let mut headline = headline_lines.join("\n") + "\n";
    if let Some(url) = &result.link_card {
        // The card belongs to the headline that asks for it: no blank line between them.
        headline.push_str(&present::link_card(
            url,
            indent,
            width,
            options.terminal,
            options.color,
            options.hyperlinks,
        ));
    }
    sections.push(headline);

    let mut body_sections = Vec::new();
    // A framed block laid out for the full width keeps its frame: it moves back to the left
    // edge instead of losing the frame to the indent.
    let mut unindented = None;
    if let Some(body) = &result.body {
        if !body.is_empty() {
            let content = body.lines().map(present::visible_width).max().unwrap_or(0);
            let body = if result.frame_body && content + 4 > body_width && content + 4 <= width {
                unindented = Some(present::style_preformatted(
                    &present::panel(body, 0, width, options.terminal),
                    options.color,
                ));
                None
            } else if result.frame_body {
                Some(present::panel(body, 0, body_width, options.terminal))
            } else {
                Some(body.clone())
            };
            if let Some(body) = body {
                body_sections.push(present::style_preformatted(&body, options.color));
            }
        }
    } else {
        let data = serde_json::to_value(&result.data)?;
        body_sections.extend(render_data(&data, body_width, options));
    }

    if let Some(details) = &result.details {
        body_sections.push(present::styled_pairs(
            &[("Details", details.clone())],
            0,
            body_width,
            options.color,
        ));
    }
    sections.extend(unindented);
    sections.extend(
        body_sections
            .iter()
            .map(|section| indent_lines(section, indent)),
    );
    let next = result.text_next.as_ref().unwrap_or(&result.next);
    if !next.is_empty() {
        let items: Vec<String> = next
            .iter()
            .map(|step| {
                if step.starts_with("infraternal ") {
                    format!("Run {step}")
                } else {
                    step.clone()
                }
            })
            .collect();
        sections.push(present::styled_next_steps(
            &items,
            0,
            width,
            options.terminal,
            options.color,
        ));
    }
    let output = sections
        .iter()
        .map(|section| section.trim_end_matches('\n'))
        .collect::<Vec<_>>()
        .join("\n\n")
        + "\n";
    Ok(present::hyperlink_urls(&output, options.hyperlinks))
}

/// One outcome line for stderr outside a command's result: `✓ Done.`, `✗ Could not …`,
/// `● Nothing was installed.`
///
/// Join and install steps say what happened between prompts with the same marks and
/// colors as results (#833). Styling follows stderr, so a redirected log stays plain.
#[must_use]
pub fn stderr_status(mark: present::Glyph, text: &str) -> String {
    use std::io::IsTerminal as _;
    let style = present::OutputStyle::detect(std::io::stderr().is_terminal());
    let tone = match mark {
        present::Glyph::Done => present::Tone::Good,
        present::Glyph::Failed => present::Tone::Failure,
        present::Glyph::State => present::Tone::Idle,
        _ => present::Tone::Attention,
    };
    present::status_line(mark, tone, text, style.unicode, style.color)
}

/// Render a passkey approval request: a waiting headline, the link in its own card, and
/// the values the person compares with the approval page.
///
/// `up`, sign-in style API actions and host removal all ask for approval the same way, so
/// they share this layout (#833). The rows are aligned pairs under the headline; a row
/// labelled Code is bold. Plain output keeps every word and the full URL in an ASCII card.
#[must_use]
pub fn render_approval(
    headline: &str,
    link: &str,
    rows: &[(&str, String)],
    options: RenderOptions,
) -> String {
    let width = options.usable_width();
    let mark = present::glyph(present::Glyph::Waiting, options.terminal);
    let indent = if mark.is_empty() { 0 } else { 2 };
    let mut out = String::new();
    if !mark.is_empty() {
        out.push_str(&present::tone_text(
            mark,
            present::Tone::Attention,
            options.color,
        ));
        out.push(' ');
    }
    out.push_str(&present::bold(headline, options.color));
    out.push('\n');
    out.push_str(&present::link_card(
        link,
        indent,
        width,
        options.terminal,
        options.color,
        options.hyperlinks,
    ));
    if !rows.is_empty() {
        out.push('\n');
        out.push_str(&present::styled_pairs(rows, indent, width, options.color));
    }
    out
}

/// Make one headline line bold, with any URL in it in the link style.
///
/// The headline takes weight, not color (#833); state words in it stay plain, so a
/// sentence such as "Part of the setup is not running" never shows a good color. A URL
/// ends its own style, so bold is turned back on after it. A line that starts with a URL
/// does not open with bold, so the URL stays the first styled token and the OSC 8 pass can
/// still find it.
fn bold_headline(line: &str, depth: present::ColorDepth) -> String {
    const BOLD: &str = "\u{1b}[1m";
    if depth == present::ColorDepth::None {
        return line.to_owned();
    }
    let mut output = String::with_capacity(line.len() + 16);
    for (index, token) in line.split(' ').enumerate() {
        if index > 0 {
            output.push(' ');
        }
        let end = token
            .trim_end_matches(['.', ',', ';', ':', '!', '?', ')'])
            .len();
        let (url, rest) = token.split_at(end);
        if url.starts_with("https://") || url.starts_with("http://") {
            output.push_str(&present::link(url, depth, false));
            output.push_str(BOLD);
            output.push_str(rest);
        } else {
            if index == 0 {
                output.push_str(BOLD);
            }
            output.push_str(token);
        }
    }
    output.push_str("\u{1b}[0m");
    output
}

/// Indent every non-empty line of a rendered block, leaving blank lines blank.
fn indent_lines(block: &str, indent: usize) -> String {
    if indent == 0 {
        return block.to_owned();
    }
    let margin = " ".repeat(indent);
    block
        .split_inclusive('\n')
        .map(|line| {
            if line.trim().is_empty() {
                line.to_owned()
            } else {
                format!("{margin}{line}")
            }
        })
        .collect()
}

/// Text for results that have no hand-made body: values in `data`, shown as short aligned
/// blocks that fit in `width` columns.
fn render_data(data: &serde_json::Value, width: usize, options: RenderOptions) -> Vec<String> {
    let Some(fields) = data.as_object() else {
        return if is_empty_value(data) {
            Vec::new()
        } else {
            vec![present::wrap(&scalar_text(data), width).join("\n") + "\n"]
        };
    };
    let mut sections = Vec::new();
    let scalars: Vec<(String, String)> = fields
        .iter()
        .filter(|(_, value)| !value.is_object() && !value.is_array() && !is_empty_value(value))
        .map(|(key, value)| (humanize(key), scalar_text(value)))
        .collect();
    if !scalars.is_empty() {
        let rows: Vec<(&str, String)> = scalars
            .iter()
            .map(|(label, value)| (label.as_str(), value.clone()))
            .collect();
        sections.push(present::styled_pairs(&rows, 0, width, options.color));
    }
    let structured: Vec<_> = fields
        .iter()
        .filter(|(_, value)| (value.is_object() || value.is_array()) && !is_empty_value(value))
        .collect();
    // A heading only helps when it tells blocks apart.
    let headings = structured.len() + usize::from(!scalars.is_empty()) > 1;
    for (key, value) in structured {
        let mut block = if headings {
            format!("{}\n", humanize(key))
        } else {
            String::new()
        };
        let indent = if headings { 2 } else { 0 };
        if let Some(items) = value.as_array() {
            if let Some((header, rows)) = object_rows(items) {
                let labels: Vec<String> = header.iter().map(|key| humanize(key)).collect();
                let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
                block.push_str(&present::styled_terminal_table(
                    &labels,
                    &rows,
                    indent,
                    width,
                    options.terminal,
                    options.color,
                ));
            } else {
                let items: Vec<String> = items
                    .iter()
                    .filter(|item| !is_empty_value(item))
                    .map(scalar_text)
                    .collect();
                let next = present::next_steps(&items, indent, width, options.terminal);
                block.push_str(&present::style_state_words(&next, options.color));
            }
        } else if let Some(nested) = value.as_object() {
            let rows: Vec<(String, String)> = nested
                .iter()
                .filter(|(_, value)| !is_empty_value(value))
                .map(|(key, value)| (humanize(key), scalar_text(value)))
                .collect();
            let rows: Vec<(&str, String)> = rows
                .iter()
                .map(|(label, value)| (label.as_str(), value.clone()))
                .collect();
            block.push_str(&present::styled_pairs(&rows, indent, width, options.color));
        }
        sections.push(block);
    }
    sections
}

/// Empty containers and blank strings have no useful human representation.
/// Keep them in JSON, but omit their labels in the human renderer.
fn is_empty_value(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(value) => value.trim().is_empty(),
        serde_json::Value::Array(items) => items.is_empty() || items.iter().all(is_empty_value),
        serde_json::Value::Object(fields) => {
            fields.is_empty() || fields.values().all(is_empty_value)
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            false
        }
    }
}

/// Columns (keys, `name` first) and rows for an array of flat objects.
fn object_rows(items: &[serde_json::Value]) -> Option<(Vec<String>, Vec<Vec<String>>)> {
    if items.is_empty() || items.iter().any(|item| !item.is_object()) {
        return None;
    }
    let visible: Vec<_> = items
        .iter()
        .filter_map(serde_json::Value::as_object)
        .filter(|fields| fields.values().any(|value| !is_empty_value(value)))
        .collect();
    let mut columns: Vec<String> = Vec::new();
    for fields in &visible {
        for (key, value) in *fields {
            if !is_empty_value(value) && !columns.contains(key) {
                columns.push(key.clone());
            }
        }
    }
    if columns.is_empty() {
        return None;
    }
    if let Some(at) = columns
        .iter()
        .position(|key| key == "name" || key == "command")
    {
        let first = columns.remove(at);
        columns.insert(0, first);
    }
    let rows = visible
        .iter()
        .map(|fields| {
            columns
                .iter()
                .map(|key| fields.get(key).map_or_else(String::new, scalar_text))
                .collect()
        })
        .collect();
    Some((columns, rows))
}

/// A label for a JSON key: `state_detail` reads as `Detail`, `peer_count` as `Peer count`.
fn humanize(value: &str) -> String {
    let value = value.strip_prefix("state_").unwrap_or(value);
    let mut output = String::with_capacity(value.len());
    for (index, character) in value.chars().enumerate() {
        if character == '_' || character == '-' {
            output.push(' ');
        } else if index == 0 {
            output.extend(character.to_uppercase());
        } else {
            output.push(character);
        }
    }
    output
}

fn scalar_text(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "none".to_owned(),
        serde_json::Value::Bool(true) => "yes".to_owned(),
        serde_json::Value::Bool(false) => "no".to_owned(),
        serde_json::Value::Number(value) => value.to_string(),
        serde_json::Value::String(value) => value.clone(),
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
            serde_json::to_string(value).unwrap_or_else(|_| "(unreadable value)".to_owned())
        }
    }
}

/// Finish a command: stamp `ok` and `error` from how it ended, print it, and return the exit code.
///
/// Failures go to standard error in text mode, so a script that reads standard output
/// sees nothing; in JSON mode every result, failure or not, is one line on standard output.
pub fn emit<T: Serialize>(result: CommandResult<T>, json: bool, exit: Exit) -> ExitCode {
    emit_to(result, json, exit, exit != Exit::Ok)
}

/// Like [`emit`], with the destination for text output chosen by the caller.
/// A report that is information even when the exit code is not zero (a stopped node) uses standard output.
pub fn emit_to<T: Serialize>(
    mut result: CommandResult<T>,
    json: bool,
    exit: Exit,
    to_stderr: bool,
) -> ExitCode {
    set_exit(&mut result, exit);
    print(&result, json, to_stderr && !json);
    ExitCode::from(exit.code())
}

/// Apply the same exit fields to both buffered and sensitive output.
fn set_exit<T>(result: &mut CommandResult<T>, exit: Exit) {
    result.ok = exit == Exit::Ok;
    if exit != Exit::Ok && result.error.is_none() {
        result.error = Some(ErrorInfo {
            code: exit.error_code().to_owned(),
            argument: None,
            detail: result
                .details
                .clone()
                .or_else(|| Some(result.message.clone())),
        });
    }
}

/// One output allocation that never grows after it contains sensitive text. Only the
/// credential proxy's program commands use it, and those are Linux-only (`cli::proxy_program`).
#[cfg(all(feature = "plugin-secrets", feature = "remote", target_os = "linux"))]
struct PrivateOutput(Vec<u8>);

#[cfg(all(feature = "plugin-secrets", feature = "remote", target_os = "linux"))]
impl Write for PrivateOutput {
    /// Refuse to reallocate once rendering has started.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.0.capacity() - self.0.len() {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    /// The private rendering buffer has no separate output stream.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(all(feature = "plugin-secrets", feature = "remote", target_os = "linux"))]
impl Drop for PrivateOutput {
    /// Clear rendered and encoded reply text before releasing its allocation.
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.0.as_mut_slice().zeroize();
        #[cfg(test)]
        PRIVATE_OUTPUT_ERASED.with(|probe| {
            if probe.get().is_some() {
                probe.set(Some(self.0.iter().all(|&byte| byte == 0)));
            }
        });
    }
}

#[cfg(all(
    test,
    feature = "plugin-secrets",
    feature = "remote",
    target_os = "linux"
))]
thread_local! {
    /// Check the erased buffer while it still belongs to the renderer.
    static PRIVATE_OUTPUT_ERASED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Write a bounded proxy reply without an ordinary JSON or terminal output copy.
#[cfg(all(feature = "plugin-secrets", feature = "remote", target_os = "linux"))]
pub(super) fn emit_private<T: Serialize>(
    mut result: CommandResult<T>,
    json: bool,
    exit: Exit,
    body: &str,
    binary: bool,
    status: u16,
    classical_tls: bool,
) -> ExitCode {
    use std::os::fd::AsFd as _;

    set_exit(&mut result, exit);
    let to_stderr = exit != Exit::Ok && !json;
    let terminal = if to_stderr {
        io::stderr().is_terminal()
    } else {
        io::stdout().is_terminal()
    };
    let output = render_private(
        &result,
        json,
        body,
        binary,
        status,
        classical_tls,
        RenderOptions::detect(terminal),
    );
    match output {
        Ok(bytes) => {
            // Bypass the standard output line buffer, which would retain a copy.
            infraternal_shim::begin_final_output();
            let fd = if to_stderr {
                io::stderr().as_fd().try_clone_to_owned()
            } else {
                io::stdout().as_fd().try_clone_to_owned()
            };
            let written = fd.and_then(|fd| std::fs::File::from(fd).write_all(&bytes.0));
            report_output_error(written);
            infraternal_shim::finish_final_output();
        }
        Err(error) => eprintln!("The result could not be formatted.\nWhy  {error}"),
    }
    ExitCode::from(exit.code())
}

/// Render the stable envelope or a plain reply block inside one wiping allocation.
#[cfg(all(feature = "plugin-secrets", feature = "remote", target_os = "linux"))]
fn render_private<T: Serialize>(
    result: &CommandResult<T>,
    json: bool,
    body: &str,
    binary: bool,
    status: u16,
    classical_tls: bool,
    options: RenderOptions,
) -> io::Result<PrivateOutput> {
    use zeroize::Zeroize as _;

    // A JSON-escaped byte can use six ASCII bytes. Leave room for the fixed envelope.
    let mut bytes = PrivateOutput(Vec::with_capacity(body.len().saturating_mul(6) + 4096));
    if json {
        serde_json::to_writer(&mut bytes, result)?;
    } else {
        // Only the public envelope fields go through the ordinary formatter.
        let mut headline = CommandResult::new(
            &result.command,
            result.state,
            &result.message,
            serde_json::json!({}),
        );
        if body.is_empty() || binary {
            // The status is public even if the received reply is empty or binary.
            headline.data = serde_json::json!({"status": status});
            if classical_tls {
                headline.data["upstream_tls"] = serde_json::json!("not post-quantum");
            }
        }
        let prefix = render_pretty(&headline, options)?;
        bytes.write_all(prefix.trim_end_matches('\n').as_bytes())?;
        if !body.is_empty() {
            bytes.write_all(b"\n\n")?;
            if binary {
                bytes.write_all(b"Body base64  ")?;
            }
            let mut char_buffer = zeroize::Zeroizing::new([0; 4]);
            let mut end = bytes.0.len();
            for character in body.chars() {
                if !character.is_control() || matches!(character, '\n' | '\t') {
                    bytes.write_all(character.encode_utf8(char_buffer.as_mut()).as_bytes())?;
                    if character != '\n' {
                        end = bytes.0.len();
                    }
                }
            }
            bytes.0[end..].zeroize();
            bytes.0.truncate(end);
        }
    }
    bytes.write_all(b"\n")?;
    Ok(bytes)
}

/// Print a result without deciding the exit code (streams of progress records, tests).
pub fn print<T: Serialize>(result: &CommandResult<T>, json: bool, to_stderr: bool) {
    print_with_phase(result, json, to_stderr, true);
}

/// Write a progress record without marking the command's final result as written.
/// This keeps the interrupt handler free to emit the final interrupted envelope later.
pub fn print_progress<T: Serialize>(result: &CommandResult<T>, json: bool, to_stderr: bool) {
    print_with_phase(result, json, to_stderr, false);
}

fn print_with_phase<T: Serialize>(
    result: &CommandResult<T>,
    json: bool,
    to_stderr: bool,
    final_output: bool,
) {
    let terminal = if to_stderr {
        io::stderr().is_terminal()
    } else {
        io::stdout().is_terminal()
    };
    let rendered = if json {
        render_json(result)
    } else {
        render_pretty(result, RenderOptions::detect(terminal))
    };
    write_rendered(rendered, to_stderr, final_output);
}

/// Shares formatting-error and destination handling for every rendered result.
#[cfg(feature = "plugin-server")]
pub fn write_output(output: Result<String, serde_json::Error>, to_stderr: bool) {
    write_rendered(output, to_stderr, true);
}

/// Write ordinary formatted output and mark the final output phase when needed.
fn write_rendered(output: Result<String, serde_json::Error>, to_stderr: bool, final_output: bool) {
    let rendered = match output {
        Ok(output) => output,
        Err(error) => {
            eprintln!("The result could not be formatted.\nWhy  {error}");
            return;
        }
    };
    if final_output {
        infraternal_shim::begin_final_output();
    }
    let write_result = if to_stderr {
        io::stderr().write_all(rendered.as_bytes())
    } else {
        io::stdout().write_all(rendered.as_bytes())
    };
    report_output_error(write_result);
    if final_output {
        infraternal_shim::finish_final_output();
    }
}

/// A closed pipe is a normal end to a reader's request.
fn report_output_error(written: io::Result<()>) {
    if let Err(error) = written
        && error.kind() != io::ErrorKind::BrokenPipe
    {
        eprintln!("The result could not be written.\nWhy  {error}");
    }
}

#[cfg(test)]
mod tests {
    //! Snapshots text output, terminal colour, wrapping, and the stable JSON envelope.

    use infraternal_plugin_api::{JsonSchema, JsonSchemaType, present};
    use serde_json::json;

    use super::{
        CommandResult, CommandState, Exit, RenderOptions, emit_to, progress_line, render_approval,
        render_json, render_pretty, static_progress_line,
    };

    /// Plain output used by pipe and fallback snapshots.
    const PLAIN: RenderOptions = RenderOptions {
        terminal: false,
        color: present::ColorDepth::None,
        hyperlinks: false,
        width: 80,
    };

    /// Both output modes clear their final reply buffer on release.
    #[cfg(all(feature = "plugin-secrets", feature = "remote", target_os = "linux"))]
    #[test]
    fn private_proxy_output_is_erased_on_drop() {
        use super::{PRIVATE_OUTPUT_ERASED, render_private};

        let input = "synthetic reply\r\nnext";
        let result = CommandResult::new(
            "secrets use",
            CommandState::Ready,
            "Credential proxy command completed.",
            json!({"status": 200, "body": input}),
        );
        for json in [true, false] {
            PRIVATE_OUTPUT_ERASED.with(|probe| probe.set(Some(false)));
            let output = render_private(&result, json, input, false, 200, false, PLAIN).unwrap();
            if json {
                let decoded: serde_json::Value = serde_json::from_slice(&output.0).unwrap();
                assert_eq!(decoded, serde_json::to_value(&result).unwrap());
            } else {
                assert!(output.0.ends_with(b"synthetic reply\nnext\n"));
            }
            drop(output);
            PRIVATE_OUTPUT_ERASED.with(|probe| assert_eq!(probe.replace(None), Some(true)));
        }
    }

    /// A typical `status` result with a nested component list, shared by the rendering tests.
    fn status() -> CommandResult<serde_json::Value> {
        CommandResult::new(
            "status",
            CommandState::Ready,
            "The server is running and this node is connected.",
            json!({
                "role": "managed node",
                "components": [
                    {"name": "server", "state": "running"},
                    {"name": "mesh", "state": "stopped"}
                ]
            }),
        )
        .with_next_step("infraternal mesh up")
    }

    /// An exact empty panel prints only the headline and next step, while JSON keeps all of
    /// `data` (#794: `publish` with nothing published repeated its reply as rows).
    #[test]
    fn an_exact_empty_panel_prints_no_data_rows_and_keeps_json_data() {
        let result = status().with_exact_panel(String::new());
        let text = render_pretty(&result, PLAIN).expect("render status");
        assert_eq!(
            text,
            "The server is running and this node is connected.\n\n-> Run infraternal mesh up\n"
        );
        let json: serde_json::Value =
            serde_json::from_str(&render_json(&result).expect("json")).expect("parse");
        assert_eq!(json["data"]["role"], "managed node");
    }

    /// A pipe gets the answer, aligned data and the action in reading order.
    #[test]
    fn plain_text_answers_first_then_aligned_blocks_then_next() {
        let output = render_pretty(&status(), PLAIN).expect("render status");
        assert_eq!(
            output,
            concat!(
                "The server is running and this node is connected.\n\n",
                "Role  managed node\n\n",
                "Components\n",
                "  NAME    STATE\n",
                "  server  running\n",
                "  mesh    stopped\n\n",
                "-> Run infraternal mesh up\n"
            )
        );
    }

    /// A capable terminal gets visible state markers and a framed component table.
    #[test]
    fn terminal_output_has_a_mark_and_colour_and_wraps_to_the_width() {
        let mut result = status();
        result.message =
            "This sentence is deliberately long enough to wrap across a narrow terminal."
                .to_owned();
        let output = render_pretty(
            &result,
            RenderOptions {
                terminal: true,
                color: present::ColorDepth::Ansi16,
                hyperlinks: false,
                width: 52,
            },
        )
        .expect("render status");
        assert!(
            output.starts_with(
                "\u{1b}[92m✓\u{1b}[0m \u{1b}[1mThis sentence is deliberately long enough to wrap\u{1b}[0m\n  \u{1b}[1macross"
            ),
            "{output:?}"
        );
        assert!(output.contains("\u{1b}[94mserver\u{1b}[0m"), "{output:?}");
        // A state cell carries its mark before the word (#833).
        assert!(
            output.contains("\u{1b}[92m● running\u{1b}[0m"),
            "{output:?}"
        );
        // NO_COLOR uses the approved ASCII fallback and keeps the state word.
        let unstyled = render_pretty(
            &result,
            RenderOptions {
                terminal: false,
                color: present::ColorDepth::None,
                hyperlinks: false,
                width: 80,
            },
        )
        .expect("render status");
        assert!(unstyled.starts_with("This sentence"), "{unstyled:?}");
        assert!(
            !unstyled.contains(['✓', '✗', '●', '…', '→', '\u{1b}']),
            "{unstyled:?}"
        );
    }

    /// Blocks sit under the headline text, a call-to-action URL gets its own card, and next
    /// actions bold their command; JSON is unchanged by any of it (#833).
    #[test]
    fn terminal_output_indents_blocks_and_cards_call_to_action_links() {
        let result = CommandResult::new(
            "sign-in",
            CommandState::Pending,
            "Part of this host's setup is not running.",
            json!({"code": "K7QM", "url": "https://example.org/approve#K7QM"}),
        )
        .with_link_card("https://example.org/approve#K7QM")
        .with_next_step("infraternal status");
        let terminal = RenderOptions {
            terminal: true,
            color: present::ColorDepth::None,
            hyperlinks: false,
            width: 80,
        };
        let output = render_pretty(&result, terminal).expect("render card");
        assert_eq!(
            output,
            concat!(
                "… Part of this host's setup is not running.\n",
                "  ┌──────────────────────────────────┐\n",
                "  │ https://example.org/approve#K7QM │\n",
                "  └──────────────────────────────────┘\n\n",
                "  Code  K7QM\n",
                "  Url   https://example.org/approve#K7QM\n\n",
                "→ Run infraternal status\n"
            ),
            "{output}"
        );
        let colored = render_pretty(
            &result,
            RenderOptions {
                color: present::ColorDepth::Ansi16,
                ..terminal
            },
        )
        .expect("render colored card");
        // "not running" in a sentence never takes the good color.
        assert!(!colored.contains("\u{1b}[92m"), "{colored:?}");
        assert!(
            colored.contains("  \u{1b}[2mCode\u{1b}[0m  \u{1b}[1mK7QM\u{1b}[0m"),
            "{colored:?}"
        );
        assert!(
            colored.contains("\u{1b}[93m→\u{1b}[0m Run \u{1b}[1minfraternal status\u{1b}[0m"),
            "{colored:?}"
        );
        let plain = render_pretty(&result, PLAIN).expect("render plain card");
        assert!(
            plain.starts_with("Part of this host's setup is not running.\n+---"),
            "{plain}"
        );
        assert!(plain.contains("\nCode  K7QM\n"), "{plain}");
        let json = serde_json::to_value(&result).expect("serialize");
        assert!(json.get("link_card").is_none(), "{json}");
        assert_eq!(json["data"]["url"], "https://example.org/approve#K7QM");
    }

    /// Every approval request has the same shape: waiting headline, link card, compared
    /// values; plain output keeps the words and the full URL (#833, J1958 "Host key").
    #[test]
    fn approval_requests_share_one_layout() {
        let rows = [
            ("Code", "K7QM4XTR9PLW2HDN".to_owned()),
            ("Host key", "Xy12 ab34 Cd56 Ef78".to_owned()),
        ];
        let link = "https://example.org/approve#K7QM";
        let terminal = RenderOptions {
            terminal: true,
            color: present::ColorDepth::None,
            hyperlinks: false,
            width: 80,
        };
        assert_eq!(
            render_approval("Open this link to approve.", link, &rows, terminal),
            concat!(
                "… Open this link to approve.\n",
                "  ┌──────────────────────────────────┐\n",
                "  │ https://example.org/approve#K7QM │\n",
                "  └──────────────────────────────────┘\n\n",
                "  Code      K7QM4XTR9PLW2HDN\n",
                "  Host key  Xy12 ab34 Cd56 Ef78\n",
            )
        );
        assert_eq!(
            render_approval("Open this link to approve.", link, &rows, PLAIN),
            concat!(
                "Open this link to approve.\n",
                "+----------------------------------+\n",
                "| https://example.org/approve#K7QM |\n",
                "+----------------------------------+\n\n",
                "Code      K7QM4XTR9PLW2HDN\n",
                "Host key  Xy12 ab34 Cd56 Ef78\n",
            )
        );
        let colored = render_approval(
            "Open this link to approve.",
            link,
            &rows,
            RenderOptions {
                color: present::ColorDepth::Ansi16,
                hyperlinks: true,
                ..terminal
            },
        );
        assert!(
            colored.starts_with("\u{1b}[93m…\u{1b}[0m \u{1b}[1mOpen"),
            "{colored:?}"
        );
        assert!(
            colored.contains(&format!("\u{1b}]8;;{link}\u{1b}\\")),
            "{colored:?}"
        );
        assert!(
            colored.contains("\u{1b}[1mK7QM4XTR9PLW2HDN\u{1b}[0m"),
            "{colored:?}"
        );
    }

    /// A framed block laid out for the full width keeps its frame by moving back to the left
    /// edge rather than losing the frame to the indent under the headline.
    #[test]
    fn full_width_frames_keep_their_frame() {
        let wide = "x".repeat(75);
        let result = CommandResult::new("status", CommandState::Ready, "Ready.", json!({}))
            .with_panel(wide.clone());
        let output = render_pretty(
            &result,
            RenderOptions {
                terminal: true,
                color: present::ColorDepth::None,
                hyperlinks: false,
                width: 80,
            },
        )
        .expect("render wide panel");
        assert!(output.contains(&format!("\n│ {wide} │\n")), "{output}");
        let narrow = CommandResult::new("status", CommandState::Ready, "Ready.", json!({}))
            .with_panel("short");
        let output = render_pretty(
            &narrow,
            RenderOptions {
                terminal: true,
                color: present::ColorDepth::None,
                hyperlinks: false,
                width: 80,
            },
        )
        .expect("render narrow panel");
        assert!(output.contains("\n  │ short │\n"), "{output}");
    }

    /// Failed and waiting results use the two other shared state marks.
    #[test]
    fn failure_and_waiting_states_use_the_shared_marks() {
        let failed = CommandResult::new(
            "mesh peers",
            CommandState::Failed,
            "The peer list could not be read.",
            json!({}),
        );
        let pending = CommandResult::new(
            "up",
            CommandState::Pending,
            "Waiting for device approval.",
            json!({}),
        );
        let terminal = RenderOptions {
            terminal: true,
            color: present::ColorDepth::None,
            hyperlinks: false,
            width: 80,
        };
        assert!(
            render_pretty(&failed, terminal)
                .expect("render failure")
                .starts_with("✗ The peer list")
        );
        assert!(
            render_pretty(&pending, terminal)
                .expect("render waiting")
                .starts_with("… Waiting for device approval.")
        );
    }

    /// A long wait uses the approved three-step dot cycle.
    #[test]
    fn waiting_progress_cycles_one_two_and_three_dots() {
        assert_eq!(present::progress_dots(0), ".");
        assert_eq!(present::progress_dots(1), "..");
        assert_eq!(present::progress_dots(2), "...");
        assert_eq!(present::progress_dots(3), ".");
        assert_eq!(
            static_progress_line("Waiting for approval"),
            "-> Waiting for approval."
        );
        let style = present::OutputStyle {
            unicode: true,
            color: present::ColorDepth::Ansi16,
            hyperlinks: false,
            progress: present::ProgressMode::Animated,
        };
        assert_eq!(
            progress_line("Waiting for approval", 2, style, present::Tone::Attention),
            "\u{1b}[93m→ Waiting for approval...\u{1b}[0m"
        );
        if std::env::var_os("J1436_PRINT_ROLE_TRANSCRIPT").is_some() {
            println!("=== TTY progress frames ===");
            for frame in 0..3 {
                println!(
                    "{}",
                    progress_line(
                        "Waiting for approval",
                        frame,
                        style,
                        present::Tone::Attention
                    )
                );
            }
            println!(
                "=== Pipe progress ===\n{}",
                static_progress_line("Waiting for approval")
            );
        }
    }

    /// A capable terminal gets OSC 8 links and truecolor without changing visible text.
    #[test]
    fn terminal_output_links_urls_and_uses_truecolor_accents() {
        let result = CommandResult::new(
            "up",
            CommandState::Ready,
            "Open https://test.ssh.kayg.org/join to continue.",
            serde_json::Value::Null,
        );
        let output = render_pretty(
            &result,
            RenderOptions {
                terminal: true,
                color: present::ColorDepth::Truecolor,
                hyperlinks: true,
                width: 80,
            },
        )
        .expect("render linked result");
        assert!(
            output.starts_with("\u{1b}[38;2;34;136;42m✓\u{1b}[0m"),
            "{output:?}"
        );
        // The URL takes the link style inside the bold headline, and bold resumes after it.
        assert!(
            output.contains(
                "\u{1b}[1mOpen \u{1b}]8;;https://test.ssh.kayg.org/join\u{1b}\\\u{1b}[4;38;2;52;117;207mhttps://test.ssh.kayg.org/join\u{1b}[0m\u{1b}]8;;\u{1b}\\\u{1b}[1m to continue.\u{1b}[0m"
            ),
            "{output:?}"
        );
        assert!(output.contains("Open "));
        assert!(output.contains("https://test.ssh.kayg.org/join"));
        assert!(output.contains(" to continue."));
    }

    /// A terminal colors state words and values by role while text mode keeps every value plain.
    #[test]
    fn terminal_output_colors_state_and_role_values() {
        let result = CommandResult::new(
            "status",
            CommandState::Ready,
            "This node is connected.",
            json!({
                "name": "mesh0",
                "size": "1.5 MB",
                "address": "100.64.0.2",
                "path": "/var/lib/infraternal",
                "state": "running",
                "state_stopped": "stopped",
                "state_waiting": "waiting",
                "state_failed": "failed"
            }),
        );
        let colored = render_pretty(
            &result,
            RenderOptions {
                terminal: true,
                color: present::ColorDepth::Ansi16,
                hyperlinks: false,
                width: 100,
            },
        )
        .expect("render colored status");
        // The headline takes weight, not color: its state words stay uncolored (#833).
        assert!(
            colored.contains("\u{1b}[1mThis node is connected.\u{1b}[0m"),
            "{colored:?}"
        );
        assert!(
            colored.contains("\u{1b}[92mrunning\u{1b}[0m"),
            "{colored:?}"
        );
        assert!(
            colored.contains("\u{1b}[96mstopped\u{1b}[0m"),
            "{colored:?}"
        );
        assert!(
            colored.contains("\u{1b}[93mwaiting\u{1b}[0m"),
            "{colored:?}"
        );
        assert!(colored.contains("\u{1b}[91mfailed\u{1b}[0m"), "{colored:?}");
        assert!(colored.contains("\u{1b}[94mmesh0\u{1b}[0m"), "{colored:?}");
        assert!(colored.contains("\u{1b}[95m1.5 MB\u{1b}[0m"), "{colored:?}");
        assert!(
            colored.contains("\u{1b}[96m100.64.0.2\u{1b}[0m"),
            "{colored:?}"
        );
        assert!(
            colored.contains("\u{1b}[93m/var/lib/infraternal\u{1b}[0m"),
            "{colored:?}"
        );

        let plain = render_pretty(&result, PLAIN).expect("render plain status");
        assert!(!plain.contains('\u{1b}'), "{plain:?}");
        for value in [
            "connected",
            "mesh0",
            "1.5 MB",
            "100.64.0.2",
            "/var/lib/infraternal",
        ] {
            assert!(plain.contains(value), "missing {value:?} from {plain:?}");
        }
        if std::env::var_os("J1436_PRINT_ROLE_TRANSCRIPT").is_some() {
            let truecolor = render_pretty(
                &result,
                RenderOptions {
                    terminal: true,
                    color: present::ColorDepth::Truecolor,
                    hyperlinks: false,
                    width: 100,
                },
            )
            .expect("render truecolor status");
            let light = render_pretty(
                &result,
                RenderOptions {
                    terminal: true,
                    color: present::ColorDepth::Ansi16Light,
                    hyperlinks: false,
                    width: 100,
                },
            )
            .expect("render light-terminal status");
            println!("=== TTY, dark background ===\n{colored}");
            println!("=== TTY, light background ===\n{light}");
            println!("=== TTY, truecolor ===\n{truecolor}");
            println!("=== Pipe ===\n{plain}");
        }
    }

    /// A preformatted panel keeps its columns aligned when role colors are added.
    #[test]
    fn terminal_output_colors_preformatted_and_table_values() {
        let body = status().with_body("Name  mesh0\nPath  /var/lib/infraternal\n");
        let pairs = render_pretty(
            &body,
            RenderOptions {
                terminal: true,
                color: present::ColorDepth::Truecolor,
                hyperlinks: false,
                width: 80,
            },
        )
        .expect("render role-colored rows");
        assert!(pairs.contains("\u{1b}[38;2;52;117;207mmesh0\u{1b}[0m"));
        assert!(pairs.contains("\u{1b}[38;2;169;101;42m/var/lib/infraternal\u{1b}[0m"));

        let peers = CommandResult::new(
            "mesh peers",
            CommandState::Ready,
            "The mesh peers are connected.",
            json!({
                "peers": [
                    {"name": "mesh0", "state": "running", "address": "100.64.0.2"},
                    {"name": "mesh1", "state": "stopped", "address": "100.64.0.3"}
                ]
            }),
        );
        let table = render_pretty(
            &peers,
            RenderOptions {
                terminal: true,
                color: present::ColorDepth::Ansi16,
                hyperlinks: false,
                width: 100,
            },
        )
        .expect("render role-colored peer table");
        assert!(table.contains("\u{1b}[94mmesh0\u{1b}[0m"), "{table:?}");
        assert!(table.contains("\u{1b}[92m● running\u{1b}[0m"), "{table:?}");
        assert!(table.contains("\u{1b}[96m100.64.0.2\u{1b}[0m"), "{table:?}");
    }

    /// Role-colored addresses remain clickable when OSC 8 is available.
    #[test]
    fn role_colored_urls_remain_clickable() {
        assert_eq!(
            present::style_role_value(
                "https://mesh.example/",
                present::ColorRole::Address,
                present::ColorDepth::Truecolor
            ),
            "\u{1b}[38;2;33;132;108mhttps://mesh.example/\u{1b}[0m"
        );
        let result = CommandResult::new(
            "status",
            CommandState::Ready,
            "The server is connected.",
            json!({"server": "https://mesh.example/"}),
        );
        let output = render_pretty(
            &result,
            RenderOptions {
                terminal: true,
                color: present::ColorDepth::Truecolor,
                hyperlinks: true,
                width: 80,
            },
        )
        .expect("render linked server address");
        // A URL field value takes the shared link style (underlined, name color) and keeps
        // its OSC 8 target around the whole styled URL (#833).
        assert!(output.contains(
            "\u{1b}]8;;https://mesh.example/\u{1b}\\\u{1b}[4;38;2;52;117;207mhttps://mesh.example/\u{1b}[0m\u{1b}]8;;\u{1b}\\"
        ), "{output:?}");
    }

    /// Truecolor accents keep readable contrast on both light and dark terminals.
    #[test]
    fn truecolor_role_palette_contrasts_on_black_and_white() {
        let result = CommandResult::new(
            "status",
            CommandState::Ready,
            "This node is connected.",
            json!({
                "name": "mesh0",
                "size": "1.5 MB",
                "address": "100.64.0.2",
                "path": "/var/lib/infraternal",
                "state": "running",
                "state_stopped": "stopped",
                "state_waiting": "waiting",
                "state_failed": "failed"
            }),
        );
        let output = render_pretty(
            &result,
            RenderOptions {
                terminal: true,
                color: present::ColorDepth::Truecolor,
                hyperlinks: false,
                width: 100,
            },
        )
        .expect("render truecolor status");
        let palette = [
            ([34, 136, 42], "running"),
            ([35, 130, 138], "stopped"),
            ([137, 116, 34], "waiting"),
            ([218, 54, 54], "failed"),
            ([52, 117, 207], "mesh0"),
            ([181, 56, 222], "1.5 MB"),
            ([33, 132, 108], "100.64.0.2"),
            ([169, 101, 42], "/var/lib/infraternal"),
        ];
        for (rgb, text) in palette {
            let escape = format!(
                "\u{1b}[38;2;{};{};{}m{text}\u{1b}[0m",
                rgb[0], rgb[1], rgb[2]
            );
            assert!(
                output.contains(&escape),
                "missing {escape:?} from {output:?}"
            );
            let luminance = relative_luminance(rgb);
            let black = (luminance + 0.05) / 0.05;
            let white = 1.05 / (luminance + 0.05);
            assert!(
                black >= 4.5 && white >= 4.5,
                "{rgb:?}: {black:.2}/{white:.2}"
            );
        }
    }

    /// Calculate relative luminance for the WCAG contrast checks above.
    fn relative_luminance(rgb: [u8; 3]) -> f64 {
        let linear = rgb.map(|value| {
            let channel = f64::from(value) / 255.0;
            if channel <= 0.04045 {
                channel / 12.92
            } else {
                ((channel + 0.055) / 1.055).powf(2.4)
            }
        });
        linear[0] * 0.2126 + linear[1] * 0.7152 + linear[2] * 0.0722
    }

    /// A refusal includes its reason and a way to recover.
    #[test]
    fn a_failure_says_why_and_what_to_do() {
        let result = CommandResult::new(
            "mesh peers",
            CommandState::Failed,
            "The infraternal agent on this host is not answering.",
            json!({}),
        )
        .with_details("No socket in the runtime directory.")
        .with_next_step("infraternal agent run");
        assert_eq!(
            render_pretty(&result, PLAIN).expect("render failure"),
            concat!(
                "The infraternal agent on this host is not answering.\n\n",
                "Details  No socket in the runtime directory.\n\n",
                "-> Run infraternal agent run\n"
            )
        );
    }

    #[test]
    fn a_body_replaces_the_generic_rendering_of_data() {
        let result = status().with_body("custom block\n");
        let output = render_pretty(&result, PLAIN).expect("render body");
        assert!(output.contains("custom block"));
        assert!(!output.contains("Components"));
    }

    #[test]
    fn tables_omit_empty_columns_and_rows_and_single_rows_have_no_header() {
        let result = CommandResult::new(
            "status",
            CommandState::Ready,
            "Components were inspected.",
            json!({"components": [{"name": "mesh", "state": "running", "details": ""}, {}]}),
        );
        let output = render_pretty(&result, PLAIN).expect("render status");
        assert_eq!(output, "Components were inspected.\n\nmesh  running\n");
    }

    #[test]
    fn json_is_one_line_with_stable_fields_and_omits_absent_ones() {
        let result = CommandResult::new(
            "mesh up",
            CommandState::Unavailable,
            "Mesh connectivity is not available yet.",
            json!({"ssh": false}),
        )
        .with_next_step("infraternal skill mesh up");
        assert_eq!(
            render_json(&result).expect("serialize result"),
            concat!(
                "{\"schema_version\":1,\"command\":\"mesh up\",\"ok\":false,",
                "\"state\":\"unavailable\",\"message\":\"Mesh connectivity is not available yet.\",",
                "\"next\":[\"infraternal skill mesh up\"],",
                "\"next_step\":\"infraternal skill mesh up\",\"data\":{\"ssh\":false}}\n"
            )
        );
    }

    #[test]
    fn exit_codes_follow_d303() {
        use super::Exit::{
            Failed, Interrupted, NotAllowed, NotFound, Ok, Partial, Unreachable, Usage,
        };
        let codes: Vec<u8> = [
            Ok,
            Failed,
            Usage,
            NotAllowed,
            NotFound,
            Unreachable,
            Partial,
            Interrupted,
        ]
        .iter()
        .map(|exit| exit.code())
        .collect();
        assert_eq!(codes, [0, 1, 2, 3, 4, 5, 6, 130]);
    }

    #[test]
    fn interrupted_sign_in_warns_that_the_server_key_may_need_revocation() {
        let notice = super::interrupted_notice("sign-in");
        let result: serde_json::Value =
            serde_json::from_slice(&notice).expect("interrupted JSON envelope");

        assert_eq!(result["error"]["code"], "interrupted");
        assert!(
            result["message"]
                .as_str()
                .expect("message")
                .contains("may have issued a key")
        );
        assert!(
            result["next_step"]
                .as_str()
                .expect("next step")
                .contains("revoke a matching device key")
        );
    }

    #[test]
    fn finishing_a_command_stamps_ok_and_the_error_from_the_exit() {
        let failed = CommandResult::new("x", CommandState::Failed, "It broke.", json!({}))
            .with_details("because");
        let exit = emit_to(failed, true, Exit::Failed, false);
        assert_eq!(
            format!("{exit:?}"),
            format!("{:?}", std::process::ExitCode::from(1))
        );
        let mut done = CommandResult::new("x", CommandState::Ready, "Done.", json!({}));
        done.ok = false;
        let exit = emit_to(done, true, Exit::Ok, false);
        assert_eq!(
            format!("{exit:?}"),
            format!("{:?}", std::process::ExitCode::SUCCESS)
        );
    }

    /// Every registered output schema accepts a representative reply in its own protocol.
    #[test]
    fn registered_action_output_schemas_accept_typed_json_envelopes() {
        let registry = crate::cli::actions::registry().expect("action metadata");
        for registered in registry.actions() {
            let command = registered.action.command.join(" ");
            let value = if command == "mcp" {
                json!({"jsonrpc":"2.0", "id":1, "result":{"tools":[]}})
            } else {
                let result = CommandResult::new(
                    command.clone(),
                    CommandState::Ready,
                    "Schema fixture result.",
                    sample_data(&command),
                );
                serde_json::to_value(result).expect("serialize command result")
            };
            assert!(
                matches_schema(&registered.action.output_schema, &value),
                "result for `{command}` must conform to its registered output schema: {value}"
            );
        }
    }

    /// Build representative data for each registered command's output schema.
    ///
    /// Keep the empty fallback so commands with required fields need an explicit
    /// fixture that reflects the data they actually return.
    fn sample_data(command: &str) -> serde_json::Value {
        match command {
            "server roster regenesis" => json!({
                "moved_to": "/var/lib/infraternal/roster-keeper.regenesis-20270115-101500"
            }),
            "server mesh status" => json!({
                "running": true,
                "server_device": {
                    "state": "added",
                    "name": "monitor01",
                    "public_key_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                }
            }),
            "status" => json!({
                "role": "node",
                "components": [{"name": "server", "state": "Stopped"}]
            }),
            "up" => json!({
                "server": "https://infra.example.org",
                "hostname": "workstation",
                "mode": "system",
                "key_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "machine_key": "AAAA AAAA AAAA AAAA",
                "user_code": "AbCdEfGhIjKlMnOp",
                "approval_url": "https://infra.example.org/#join=AbCdEfGhIjKlMnOp",
                "service": "infraternal-agent.service",
                "status": "active",
                "path": "/usr/local/bin/infraternal"
            }),
            "skill" => json!({
                "commands": [{"command": "status", "description": "Show status."}],
                "skill": "# Status skill",
                "files": ["infraternal-status.md"]
            }),
            "server" => json!({
                "listen": "127.0.0.1:7443",
                "public_origin": "https://localhost:7443"
            }),
            "server init" | "server install" => json!({
                "service": "infraternal-server.service",
                "enabled": true,
                "dry_run": false
            }),
            "server features" => json!({
                "features": [{"name": "mesh", "state": "disabled"}]
            }),
            "server setup-token" => json!({"token": "synthetic-test-value"}),
            "uninstall" => json!({
                "dry_run": false,
                "agent": {"host_id": "0123456789abcdef0123456789abcdef", "server_retired": true},
                "server": {
                    "dry_run": false,
                    "removed": [
                        "/etc/systemd/system/infraternal-server.service",
                        "/usr/local/lib/infraternal/infraternal"
                    ],
                    "kept": []
                },
                "installed": {"server": true, "user_server": false, "agent_system": true, "agent_user": false},
                "commands": ["sudo infraternal uninstall --all"]
            }),
            "publish" => json!({
                "message": "1 published service.",
                "services": [{
                    "port": 3000, "hostname": "port-3000.mesh.example.org",
                    "url": "https://port-3000.mesh.example.org", "public": false,
                    "reachable": true, "access": "mesh grant", "certificate": "*.mesh.example.org"
                }],
                "containment": {"kind":"fixture", "detail":"Fixture containment."}
            }),
            _ => json!({}),
        }
    }

    /// Check the schema constraints used by the registry-wide reply fixtures.
    fn matches_schema(schema: &JsonSchema, value: &serde_json::Value) -> bool {
        match schema.schema_type {
            JsonSchemaType::Any => true,
            JsonSchemaType::String => value.is_string(),
            JsonSchemaType::Integer => value.as_i64().is_some(),
            JsonSchemaType::Number => value.is_number(),
            JsonSchemaType::Boolean => value.is_boolean(),
            JsonSchemaType::Array => value.as_array().is_some_and(|items| {
                schema.items.as_deref().is_some_and(|item_schema| {
                    items.iter().all(|item| matches_schema(item_schema, item))
                })
            }),
            JsonSchemaType::Object => value.as_object().is_some_and(|object| {
                let has_required = schema.required.iter().all(|key| object.contains_key(key));
                let has_allowed_keys = schema.additional_properties != Some(false)
                    || object.keys().all(|key| schema.properties.contains_key(key));
                let has_valid_values = object.iter().all(|(key, value)| {
                    // Only declared fields have value constraints; extra fields follow the schema policy.
                    match schema.properties.get(key) {
                        Some(property) => matches_schema(property, value),
                        None => schema.additional_properties != Some(false),
                    }
                });
                has_required && has_allowed_keys && has_valid_values
            }),
        }
    }
}
