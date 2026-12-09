//! Shared text presentation for operator output: aligned tables, human sizes and ages (#239, D202, D299).
//!
//! The CLI core and every plugin that presents its own records use these helpers, so
//! a table printed by the core and a table printed by a plugin follow the same rules:
//! a header only when there are two rows or more, every column as wide as its widest
//! value, and only the last column wraps. Tables that cannot fit a long value use
//! labeled records so addresses and commands stay intact.
//! Raw values (byte counts, epoch times) belong in `--json`; people get the units here.

use serde_json::Value;
use std::ffi::{OsStr, OsString};
use unicode_width::{UnicodeWidthChar as _, UnicodeWidthStr};

/// Quote one argument for a copied POSIX shell command.
#[must_use]
pub fn shell_quote(argument: &str) -> String {
    if !argument.is_empty()
        && argument
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_./-".contains(&byte))
    {
        return argument.to_owned();
    }
    format!("'{}'", argument.replace('\'', "'\\''"))
}

/// How the answer reads at a glance; the CLI maps it to a state word and a mark.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tone {
    /// Working as asked: running, done.
    Good,
    /// Deliberately off or idle.
    Idle,
    /// Needs a person to do something.
    Attention,
    /// The request failed or was refused.
    Failure,
}

/// A value's meaning in human-readable output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ColorRole {
    /// A peer, node, server, or device name.
    Name,
    /// A byte count or human-readable size.
    Size,
    /// An IP address or network endpoint.
    Address,
    /// A file, directory, socket, or other filesystem location.
    Path,
}

/// What a plugin hands the CLI for one reply: the one-line answer, the aligned detail,
/// the next commands that are true for this state, and the machine form for `--json`.
#[derive(Clone, Debug, PartialEq)]
pub struct Presented {
    /// State of what the reply describes.
    pub tone: Tone,
    /// One plain sentence that answers the request.
    pub message: String,
    /// Aligned detail lines (tables, key/value blocks); may be empty.
    pub body: String,
    /// Commands that are useful in this state; empty when nothing is needed.
    pub next: Vec<String>,
    /// Stable JSON for the envelope's `data`.
    pub data: Value,
}

/// A column's tint for the terminal. The core passes one; plugins print plain text.
pub type Tint<'a> = &'a dyn Fn(usize, &str) -> Option<&'static str>;

/// Terminal escape that ends a tint.
const RESET: &str = "\u{1b}[0m";
/// Narrowest a shrunk column may become before the table gives up and overflows.
const MIN_COLUMN: usize = 6;
/// Blank columns between two table columns, and between a label and its value in `pairs`.
const GAP: usize = 2;

/// The marks shared by every human-readable CLI result and question.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Glyph {
    /// A requested action finished.
    Done,
    /// An action failed or was refused.
    Failed,
    /// A service or component has a state to report.
    State,
    /// A person or another step must complete work.
    Waiting,
    /// An action the person can take next.
    Next,
    /// The terminal is asking the person a question and waits for the answer.
    Question,
}

/// Terminal environment values used to decide which output features are safe.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct TerminalEnvironment {
    /// `TERM` identifies the terminal family and disables styling when absent or dumb.
    pub(crate) term: Option<OsString>,
    /// A non-empty value disables color and all optional terminal features.
    pub(crate) no_color: Option<OsString>,
    /// The effective locale controls whether Unicode glyphs are safe.
    pub(crate) locale: Option<OsString>,
    /// `COLORTERM` advertises truecolor support in some terminals.
    pub(crate) color_term: Option<OsString>,
    /// The background index selects a light or dark ANSI palette when known.
    pub(crate) color_fg_bg: Option<OsString>,
    /// CI output omits progress, links, and truecolor accents.
    pub(crate) ci: Option<OsString>,
    /// The terminal program name can advertise OSC 8 support.
    pub(crate) term_program: Option<OsString>,
    /// VTE terminals support OSC 8 from version 0.50.
    pub(crate) vte_version: Option<OsString>,
    /// Windows Terminal identifies itself with `WT_SESSION`.
    pub(crate) wt_session: Option<OsString>,
    /// A terminal may set `DOMTERM` to identify OSC 8 support.
    pub(crate) domterm: Option<OsString>,
    /// Konsole identifies its version in the shell environment.
    pub(crate) konsole_version: Option<OsString>,
    /// Whether a terminal multiplexer is active around the terminal.
    pub(crate) multiplexer: bool,
}

impl TerminalEnvironment {
    /// Read the process environment once for one output stream.
    fn detect() -> Self {
        let locale = ["LC_ALL", "LC_CTYPE", "LANG"]
            .into_iter()
            .filter_map(std::env::var_os)
            .find(|value| !value.is_empty());
        let term = std::env::var_os("TERM");
        let terminal_name = term.as_deref().map(OsStr::to_string_lossy);
        let multiplexer = ["TMUX", "STY", "ZELLIJ"]
            .into_iter()
            .filter_map(std::env::var_os)
            .any(|value| !value.is_empty())
            || terminal_name
                .is_some_and(|value| value.starts_with("screen") || value.starts_with("tmux"));
        Self {
            term,
            no_color: std::env::var_os("NO_COLOR"),
            locale,
            color_term: std::env::var_os("COLORTERM"),
            color_fg_bg: std::env::var_os("COLORFGBG"),
            ci: std::env::var_os("CI"),
            term_program: std::env::var_os("TERM_PROGRAM"),
            vte_version: std::env::var_os("VTE_VERSION"),
            wt_session: std::env::var_os("WT_SESSION"),
            domterm: std::env::var_os("DOMTERM"),
            konsole_version: std::env::var_os("KONSOLE_VERSION"),
            multiplexer,
        }
    }
}

/// The color capability that the output destination can safely use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ColorDepth {
    /// Do not print ANSI color sequences.
    None,
    /// Use the semantic ANSI fallback colors.
    Ansi16,
    /// Use ANSI colors selected for a light terminal background.
    Ansi16Light,
    /// Use 24-bit color for semantic accents.
    Truecolor,
}

/// The progress output allowed by the destination and its environment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProgressMode {
    /// Do not print a progress line, as in CI.
    Off,
    /// Print one static ASCII hint when animation is unavailable.
    StaticLine,
    /// Animate the approved waiting dots on terminal stderr.
    Animated,
}

/// Terminal styling allowed by the output destination and its environment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutputStyle {
    /// Whether the approved UTF-8 symbols and table frames can be shown.
    pub unicode: bool,
    /// The color depth allowed for state words, symbols, and value roles.
    pub color: ColorDepth,
    /// Whether the terminal is known to support OSC 8 hyperlinks.
    pub hyperlinks: bool,
    /// Whether to show no progress, a static hint, or animated dots.
    pub progress: ProgressMode,
}

impl OutputStyle {
    /// Detect styling from this output stream, `TERM`, `NO_COLOR`, and the effective locale.
    #[must_use]
    pub fn detect(is_terminal: bool) -> Self {
        Self::from_environment(is_terminal, &TerminalEnvironment::detect())
    }

    /// Select progress output from both output streams and the command's output mode.
    ///
    /// Animated dots need a UTF-8 terminal on stderr and a terminal on stdout. JSON output,
    /// pipes, `NO_COLOR`, dumb terminals, and non-UTF-8 locales use one plain stderr line;
    /// CI omits progress.
    #[must_use]
    pub fn for_progress(
        stdout_is_terminal: bool,
        stderr_is_terminal: bool,
        json_output: bool,
    ) -> Self {
        Self::for_progress_with_environment(
            stdout_is_terminal,
            stderr_is_terminal,
            json_output,
            &TerminalEnvironment::detect(),
        )
    }

    /// Apply stream and JSON rules to a supplied environment snapshot.
    fn for_progress_with_environment(
        stdout_is_terminal: bool,
        stderr_is_terminal: bool,
        json_output: bool,
        environment: &TerminalEnvironment,
    ) -> Self {
        let mut style = Self::from_environment(stderr_is_terminal, environment);
        if style.progress == ProgressMode::Animated && (!stdout_is_terminal || json_output) {
            style.progress = ProgressMode::StaticLine;
        }
        style
    }

    /// Detect every feature from one environment snapshot and one output stream.
    #[must_use]
    pub(crate) fn from_environment(is_terminal: bool, environment: &TerminalEnvironment) -> Self {
        let usable_term = environment
            .term
            .as_deref()
            .is_some_and(|term| !term.is_empty() && term != "dumb");
        let no_color = environment
            .no_color
            .as_deref()
            .is_some_and(|value| !value.is_empty());
        let utf8_locale = environment.locale.as_deref().is_some_and(|value| {
            let locale = value.to_string_lossy().to_ascii_lowercase();
            locale.contains("utf-8") || locale.contains("utf8")
        });
        let enabled = is_terminal && usable_term && utf8_locale && !no_color;
        let ci = environment
            .ci
            .as_deref()
            .is_some_and(|value| !value.is_empty());
        let truecolor = enabled
            && !ci
            && environment.color_term.as_deref().is_some_and(|value| {
                let value = value.to_string_lossy();
                value.eq_ignore_ascii_case("truecolor") || value.eq_ignore_ascii_case("24bit")
            });
        let color = if !enabled {
            ColorDepth::None
        } else if truecolor {
            ColorDepth::Truecolor
        } else if has_light_background(environment.color_fg_bg.as_deref()) {
            ColorDepth::Ansi16Light
        } else {
            ColorDepth::Ansi16
        };
        let progress = if ci {
            ProgressMode::Off
        } else if enabled {
            ProgressMode::Animated
        } else {
            ProgressMode::StaticLine
        };
        let hyperlinks = enabled && !ci && supports_hyperlinks(environment);
        Self {
            unicode: enabled,
            color,
            hyperlinks,
            progress,
        }
    }
}

/// Return whether `COLORFGBG` names a standard light background color.
fn has_light_background(value: Option<&OsStr>) -> bool {
    value
        .and_then(OsStr::to_str)
        .and_then(|value| value.rsplit(';').next())
        .and_then(|value| value.parse::<u8>().ok())
        .is_some_and(|index| matches!(index, 7 | 15))
}

/// Return whether known terminal markers identify OSC 8 support.
fn supports_hyperlinks(environment: &TerminalEnvironment) -> bool {
    if environment.multiplexer {
        return false;
    }
    let program = environment
        .term_program
        .as_deref()
        .map(OsStr::to_string_lossy);
    let program_supports_links = program.is_some_and(|program| {
        matches!(
            program.as_ref(),
            "Hyper" | "iTerm.app" | "terminology" | "WezTerm" | "vscode" | "Ghostty"
        )
    });
    let term_supports_links = environment
        .term
        .as_deref()
        .and_then(OsStr::to_str)
        .is_some_and(|term| matches!(term, "xterm-kitty" | "xterm-ghostty" | "xterm-wezterm"));
    let vte_supports_links = environment
        .vte_version
        .as_deref()
        .and_then(|version| version.to_string_lossy().parse::<u32>().ok())
        .is_some_and(|version| version >= 5000);
    program_supports_links
        || term_supports_links
        || vte_supports_links
        || environment
            .wt_session
            .as_deref()
            .is_some_and(|value| !value.is_empty())
        || environment
            .domterm
            .as_deref()
            .is_some_and(|value| !value.is_empty())
        || environment
            .konsole_version
            .as_deref()
            .is_some_and(|value| !value.is_empty())
}

/// Return one approved mark or its ASCII fallback.
#[must_use]
pub const fn glyph(mark: Glyph, unicode: bool) -> &'static str {
    match (mark, unicode) {
        (Glyph::Done, true) => "✓",
        (Glyph::Failed, true) => "✗",
        (Glyph::State, true) => "●",
        (Glyph::Waiting, true) => "…",
        (Glyph::Next, true) => "→",
        (Glyph::Question, true) => "?",
        (Glyph::Next, false) => "->",
        (_, false) => "",
    }
}

/// Return the ANSI color for a semantic accent, with the approved truecolor palette.
#[must_use]
pub const fn color_prefix(tone: Tone, truecolor: bool) -> &'static str {
    tone_color_prefix(
        tone,
        if truecolor {
            ColorDepth::Truecolor
        } else {
            ColorDepth::Ansi16
        },
    )
}

/// Return the prefix for one state color at the selected terminal color depth.
#[must_use]
pub const fn tone_color_prefix(tone: Tone, depth: ColorDepth) -> &'static str {
    match (tone, depth) {
        (_, ColorDepth::None) => "",
        (Tone::Good, ColorDepth::Truecolor) => "\u{1b}[38;2;34;136;42m",
        (Tone::Idle, ColorDepth::Truecolor) => "\u{1b}[38;2;35;130;138m",
        (Tone::Attention, ColorDepth::Truecolor) => "\u{1b}[38;2;137;116;34m",
        (Tone::Failure, ColorDepth::Truecolor) => "\u{1b}[38;2;218;54;54m",
        (Tone::Good, ColorDepth::Ansi16) => "\u{1b}[92m",
        (Tone::Idle, ColorDepth::Ansi16) => "\u{1b}[96m",
        (Tone::Attention, ColorDepth::Ansi16) => "\u{1b}[93m",
        (Tone::Failure, ColorDepth::Ansi16) => "\u{1b}[91m",
        (Tone::Good, ColorDepth::Ansi16Light) => "\u{1b}[32m",
        (Tone::Idle, ColorDepth::Ansi16Light) => "\u{1b}[36m",
        (Tone::Attention, ColorDepth::Ansi16Light) => "\u{1b}[33m",
        (Tone::Failure, ColorDepth::Ansi16Light) => "\u{1b}[31m",
    }
}

/// Return the prefix for one value role at the selected terminal color depth.
#[must_use]
pub const fn role_color_prefix(role: ColorRole, depth: ColorDepth) -> &'static str {
    match (role, depth) {
        (_, ColorDepth::None) => "",
        (ColorRole::Name, ColorDepth::Truecolor) => "\u{1b}[38;2;52;117;207m",
        (ColorRole::Size, ColorDepth::Truecolor) => "\u{1b}[38;2;181;56;222m",
        (ColorRole::Address, ColorDepth::Truecolor) => "\u{1b}[38;2;33;132;108m",
        (ColorRole::Path, ColorDepth::Truecolor) => "\u{1b}[38;2;169;101;42m",
        (ColorRole::Name, ColorDepth::Ansi16) => "\u{1b}[94m",
        (ColorRole::Size, ColorDepth::Ansi16) => "\u{1b}[95m",
        (ColorRole::Address, ColorDepth::Ansi16) => "\u{1b}[96m",
        (ColorRole::Path, ColorDepth::Ansi16) => "\u{1b}[93m",
        (ColorRole::Name, ColorDepth::Ansi16Light) => "\u{1b}[34m",
        (ColorRole::Size, ColorDepth::Ansi16Light) => "\u{1b}[35m",
        (ColorRole::Address, ColorDepth::Ansi16Light) => "\u{1b}[36m",
        (ColorRole::Path, ColorDepth::Ansi16Light) => "\u{1b}[33m",
    }
}

/// Start of bold text: a headline, a command to type, an approval code.
const BOLD: &str = "\u{1b}[1m";

/// Return the prefix for the label tone: labels, table headers, frames and question hints.
///
/// Truecolor uses a mid grey that keeps at least 4.5:1 contrast on both a white and a black
/// background (#767676). The 16-color palettes use faint (SGR 2) so the terminal's own theme
/// decides how muted it looks; the owner approved faint on 16-color terminals (#833, Q1).
#[must_use]
pub const fn label_prefix(depth: ColorDepth) -> &'static str {
    match depth {
        ColorDepth::None => "",
        ColorDepth::Truecolor => "\u{1b}[38;2;118;118;118m",
        ColorDepth::Ansi16 | ColorDepth::Ansi16Light => "\u{1b}[2m",
    }
}

/// Return the prefix for a visible URL: underlined, in the name color.
///
/// Underline and color share one escape so [`hyperlink_urls`] still sees a single color
/// wrapper around the URL and can put the OSC 8 link inside it.
#[must_use]
pub const fn link_prefix(depth: ColorDepth) -> &'static str {
    match depth {
        ColorDepth::None => "",
        ColorDepth::Truecolor => "\u{1b}[4;38;2;52;117;207m",
        ColorDepth::Ansi16 => "\u{1b}[4;94m",
        ColorDepth::Ansi16Light => "\u{1b}[4;34m",
    }
}

/// Wrap text in one prefix and a reset, or return it unchanged when the prefix is empty.
fn wrap_style(text: &str, prefix: &str) -> String {
    if prefix.is_empty() || text.is_empty() {
        text.to_owned()
    } else {
        format!("{prefix}{text}{RESET}")
    }
}

/// Color text with one state tone, such as a mark before a line. Plain when color is off.
#[must_use]
pub fn tone_text(text: &str, tone: Tone, depth: ColorDepth) -> String {
    wrap_style(text, tone_color_prefix(tone, depth))
}

/// Render a question that is answered by typing one word, such as `Remove` or `yes`.
///
/// Typing a word is how the CLI guards a step that is hard to undo, so the word takes the
/// failure color inside the bold question (#833). `word` is found from the end of `text`, so
/// a server-supplied label earlier in the text cannot move the highlight. When `text` does
/// not contain `word`, it is rendered as an ordinary [`question`] without a hint. The result
/// ends with one space and no newline.
#[must_use]
pub fn typed_word_question(text: &str, word: &str, unicode: bool, depth: ColorDepth) -> String {
    let Some((before, after)) = text.rsplit_once(word).filter(|_| !word.is_empty()) else {
        return question(text, "", unicode, depth);
    };
    if depth == ColorDepth::None {
        return question(text, "", unicode, depth);
    }
    let mut output = String::new();
    if unicode {
        output.push_str(&tone_text(
            glyph(Glyph::Question, true),
            Tone::Attention,
            depth,
        ));
        output.push(' ');
    }
    output.push_str(&bold(before, depth));
    output.push_str(&wrap_style(
        word,
        // Bold stays on through the word so it reads as part of the question.
        match depth {
            ColorDepth::None => "",
            _ => tone_color_prefix(Tone::Failure, depth),
        },
    ));
    output.push_str(&bold(after, depth));
    output.push(' ');
    output
}

/// Render one outcome line outside the result renderer: `✓ Done.`, `✗ Could not …`.
///
/// The mark takes its tone's color and the text stays plain. Without Unicode there is no
/// mark and the line is the text alone, as in every other plain output. No newline.
#[must_use]
pub fn status_line(
    mark: Glyph,
    tone: Tone,
    text: &str,
    unicode: bool,
    depth: ColorDepth,
) -> String {
    let symbol = glyph(mark, unicode);
    if symbol.is_empty() {
        text.to_owned()
    } else {
        format!("{} {text}", tone_text(symbol, tone, depth))
    }
}

/// Make text bold, such as a command to type or a code to compare. Plain when color is off.
#[must_use]
pub fn bold(text: &str, depth: ColorDepth) -> String {
    wrap_style(text, if depth == ColorDepth::None { "" } else { BOLD })
}

/// Put text in the label tone. Plain when color is off.
#[must_use]
pub fn label(text: &str, depth: ColorDepth) -> String {
    wrap_style(text, label_prefix(depth))
}

/// Style one visible URL as a link, with an OSC 8 target when `hyperlinks` is on.
///
/// The URL text always stays visible and complete, so it can be copied in every mode.
#[must_use]
pub fn link(url: &str, depth: ColorDepth, hyperlinks: bool) -> String {
    hyperlink_urls(&wrap_style(url, link_prefix(depth)), hyperlinks)
}

/// Put a call-to-action URL (approve, open, sign in) in its own small card.
///
/// The frame fits the URL exactly, with one space on each side and nothing after it, so a
/// double-click or a drag selects only the link (owner, #833). The frame takes the label
/// tone; without Unicode it is drawn with `+`, `-` and `|`. When the card would not fit in
/// `width` columns, the URL is printed bare on its own line so it never wraps inside a
/// frame. Every line ends with a newline.
#[must_use]
pub fn link_card(
    url: &str,
    indent: usize,
    width: usize,
    unicode: bool,
    depth: ColorDepth,
    hyperlinks: bool,
) -> String {
    let margin = " ".repeat(indent);
    let shown = link(url, depth, hyperlinks);
    let url_width = UnicodeWidthStr::width(url);
    if indent + url_width + 4 > width {
        return format!("{margin}{shown}\n");
    }
    let (corner_top, corner_end, bottom_start, bottom_end, rule, side) = if unicode {
        ("┌", "┐", "└", "┘", "─", "│")
    } else {
        ("+", "+", "+", "+", "-", "|")
    };
    let rule = rule.repeat(url_width + 2);
    let side = label(side, depth);
    format!(
        "{margin}{}\n{margin}{side} {shown} {side}\n{margin}{}\n",
        label(&format!("{corner_top}{rule}{corner_end}"), depth),
        label(&format!("{bottom_start}{rule}{bottom_end}"), depth),
    )
}

/// Render a question for the terminal, ready to print before reading the answer.
///
/// The `?` mark takes the attention color, the question is bold, and `hint` (such as
/// `y/N`, with the default in capitals) follows in parentheses in the label tone. An empty
/// hint is left out. The result ends with one space and no newline, so the answer is typed
/// on the same line. Plain terminals get `Continue? (y/N) `.
#[must_use]
pub fn question(text: &str, hint: &str, unicode: bool, depth: ColorDepth) -> String {
    let mut output = String::new();
    if unicode {
        output.push_str(&wrap_style(
            glyph(Glyph::Question, true),
            tone_color_prefix(Tone::Attention, depth),
        ));
        output.push(' ');
    }
    output.push_str(&bold(text, depth));
    if !hint.is_empty() {
        output.push(' ');
        output.push_str(&label(&format!("({hint})"), depth));
    }
    output.push(' ');
    output
}

/// Return the state represented by a complete state word.
#[must_use]
pub fn state_tone(word: &str) -> Option<Tone> {
    let word = strip_state_mark(word);
    match word.to_ascii_lowercase().as_str() {
        "running" | "ready" | "connected" | "granted" | "done" | "active" | "healthy" => {
            Some(Tone::Good)
        }
        "stopped" | "idle" | "unknown" | "disconnected" | "off" | "disabled" => Some(Tone::Idle),
        "waiting" | "pending" | "unavailable" | "starting" | "updating" => Some(Tone::Attention),
        "failed" | "failure" | "refused" | "restarting" | "denied" | "error" => Some(Tone::Failure),
        _ => None,
    }
}

/// Drop a leading state mark (`● running`, `✗ failed`) so the word underneath is judged.
fn strip_state_mark(word: &str) -> &str {
    [glyph(Glyph::State, true), glyph(Glyph::Failed, true)]
        .iter()
        .find_map(|mark| {
            word.strip_prefix(mark)
                .and_then(|rest| rest.strip_prefix(' '))
        })
        .unwrap_or(word)
}

/// Put the approved mark before a state word for a table cell: `● running`, `✗ failed`.
///
/// Values that are not a single state word come back unchanged, as does everything when
/// Unicode is off: plain output has no state symbols.
#[must_use]
pub fn mark_state(value: &str, unicode: bool) -> String {
    match (unicode, state_tone(value)) {
        (true, Some(tone)) if strip_state_mark(value) == value => {
            let mark = if tone == Tone::Failure {
                Glyph::Failed
            } else {
                Glyph::State
            };
            format!("{} {value}", glyph(mark, true))
        }
        _ => value.to_owned(),
    }
}

/// Find the color role named by a human-readable field label.
#[must_use]
pub fn role_for_label(label: &str, value: &str) -> Option<ColorRole> {
    let normalized: String = label
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .flat_map(char::to_lowercase)
        .collect();
    match normalized.as_str() {
        "server" if !looks_like_address(value) => Some(ColorRole::Name),
        "server" => Some(ColorRole::Address),
        "command" if looks_like_path(value) => Some(ColorRole::Path),
        "peer" | "node" | "device" | "machine" | "user" | "owner" | "host"
            if !looks_like_address(value) =>
        {
            Some(ColorRole::Name)
        }
        _ if normalized.contains("name") || normalized.contains("hostname") => {
            Some(ColorRole::Name)
        }
        _ if normalized.contains("size")
            || normalized.ends_with("bytes")
            || matches!(normalized.as_str(), "disk" | "storage" | "memory") =>
        {
            Some(ColorRole::Size)
        }
        _ if normalized.contains("address")
            || normalized.contains("endpoint")
            || normalized.contains("origin")
            || normalized.contains("url")
            || normalized == "ip"
            || normalized.starts_with("ipv") =>
        {
            Some(ColorRole::Address)
        }
        _ if normalized.contains("path")
            || matches!(normalized.as_str(), "file" | "directory" | "socket") =>
        {
            Some(ColorRole::Path)
        }
        _ => None,
    }
}

/// Color state words in ordinary human text without changing the words or punctuation.
#[must_use]
pub fn style_state_words(text: &str, depth: ColorDepth) -> String {
    if depth == ColorDepth::None {
        return text.to_owned();
    }
    let mut output = String::with_capacity(text.len());
    let mut token_start = None;
    let mut index = 0;
    while index < text.len() {
        let rest = &text[index..];
        if rest.starts_with("https://") || rest.starts_with("http://") {
            if let Some(start) = token_start.take() {
                push_state_token(&mut output, &text[start..index], depth);
            }
            let end = rest
                .char_indices()
                .find(|(_, character)| character.is_whitespace())
                .map_or(text.len(), |(offset, _)| index + offset);
            output.push_str(&text[index..end]);
            index = end;
            continue;
        }
        let Some(character) = rest.chars().next() else {
            break;
        };
        if character.is_ascii_alphanumeric() || character == '_' || character == '-' {
            token_start.get_or_insert(index);
        } else if let Some(start) = token_start.take() {
            push_state_token(&mut output, &text[start..index], depth);
            output.push_str(&text[index..index + character.len_utf8()]);
        } else {
            output.push_str(&text[index..index + character.len_utf8()]);
        }
        index += character.len_utf8();
    }
    if let Some(start) = token_start {
        push_state_token(&mut output, &text[start..], depth);
    }
    output
}

/// Add one state word and its semantic color to a rendered sentence.
fn push_state_token(output: &mut String, token: &str, depth: ColorDepth) {
    if let Some(tone) = state_tone(token) {
        output.push_str(tone_color_prefix(tone, depth));
        output.push_str(token);
        output.push_str(RESET);
    } else {
        output.push_str(token);
    }
}

/// Return whether a server field contains an address rather than a display name.
fn looks_like_address(value: &str) -> bool {
    value.starts_with("https://")
        || value.starts_with("http://")
        || value.parse::<std::net::IpAddr>().is_ok()
        || value.contains(':')
}

/// Return whether a complete field value names a filesystem path.
fn looks_like_path(value: &str) -> bool {
    value.starts_with('/') || value.starts_with("~/") || value.starts_with("./")
}

/// Color a pre-laid-out field value by its role.
///
/// A value without a role is colored only when the whole value is a state word (with or
/// without its mark) or a single URL. State words inside a longer phrase stay plain, so
/// "not running" never shows "running" in the good color (#833).
fn style_field_value(value: &str, role: Option<ColorRole>, depth: ColorDepth) -> String {
    if depth == ColorDepth::None {
        return value.to_owned();
    }
    if is_single_url(value) {
        return wrap_style(value, link_prefix(depth));
    }
    match (role, state_tone(value)) {
        (Some(role), _) => format!("{}{value}{RESET}", role_color_prefix(role, depth)),
        (None, Some(tone)) => wrap_style(value, tone_color_prefix(tone, depth)),
        (None, None) => value.to_owned(),
    }
}

/// Return whether a field holds something the person types or compares, such as an
/// approval code, so its value is shown in bold (#833).
fn is_literal_label(label: &str) -> bool {
    let normalized: String = label
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .flat_map(char::to_lowercase)
        .collect();
    normalized == "code" || normalized.ends_with("usercode") || normalized == "approvalcode"
}

/// Return whether a value is exactly one HTTP or HTTPS URL with nothing around it.
fn is_single_url(value: &str) -> bool {
    (value.starts_with("https://") || value.starts_with("http://"))
        && !value.contains(char::is_whitespace)
}

/// Apply one semantic color role to a value outside the shared result renderer.
#[must_use]
pub fn style_role_value(value: &str, role: ColorRole, depth: ColorDepth) -> String {
    // The caller chose this role on purpose, so a URL keeps it instead of the link style.
    wrap_style(value, role_color_prefix(role, depth))
}

/// Color state words and recognized label/value rows in an already aligned block.
#[must_use]
pub fn style_preformatted(text: &str, depth: ColorDepth) -> String {
    if depth == ColorDepth::None {
        return text.to_owned();
    }
    let mut output = String::with_capacity(text.len());
    let mut table_header: Option<Vec<(String, usize)>> = None;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    for (index, line) in lines.iter().enumerate() {
        let (line, newline) = line
            .strip_suffix('\n')
            .map_or((*line, ""), |line| (line, "\n"));
        let next = lines.get(index + 1).copied().unwrap_or("");
        if is_group_heading(line, next) {
            output.push_str(&label(line, depth));
        } else if let Some(header) = parse_table_header(line) {
            output.push_str(&tone_header(line, depth));
            table_header = Some(header);
        } else if is_table_rule(line) || line.trim().is_empty() {
            output.push_str(&tone_frame(line, depth));
            table_header = None;
        } else if let Some(header) = &table_header {
            output.push_str(&style_table_row(line, header, depth));
        } else {
            output.push_str(&style_preformatted_line(line, depth));
        }
        output.push_str(newline);
    }
    output
}

/// Return whether a line names the group of indented lines under it, such as "Removes".
///
/// Only one unindented word followed by an indented line counts, so ordinary one-word
/// answers stay plain.
fn is_group_heading(line: &str, next: &str) -> bool {
    !line.is_empty()
        && line.chars().all(char::is_alphabetic)
        && next.starts_with("  ")
        && !next.trim().is_empty()
}

/// Put a frame part (margin, then `│`, a rule, or a corner) in the label tone.
///
/// Leading spaces stay outside the escape so indentation is unchanged when copied.
fn tone_frame(part: &str, depth: ColorDepth) -> String {
    let visible = part.trim_start_matches(' ');
    let margin = &part[..part.len() - visible.len()];
    format!("{margin}{}", label(visible, depth))
}

/// Put an uppercase table heading and its frame in the label tone.
fn tone_header(line: &str, depth: ColorDepth) -> String {
    let (prefix, content, suffix) = panel_content(line).unwrap_or(("", line, ""));
    let words = content.trim_matches(' ');
    let leading = content.len() - content.trim_start_matches(' ').len();
    format!(
        "{}{}{}{}{}",
        tone_frame(prefix, depth),
        &content[..leading],
        label(words, depth),
        &content[leading + words.len()..],
        if suffix.is_empty() {
            String::new()
        } else {
            label(suffix, depth)
        },
    )
}

/// Put only the frames and uppercase heading of an already tinted table in the label tone.
///
/// Cells keep the colors their tint gave them; this pass touches no cell text.
fn tone_table_frames(text: &str, depth: ColorDepth) -> String {
    let mut output = String::with_capacity(text.len() + 64);
    for line in text.split_inclusive('\n') {
        let (line, newline) = line
            .strip_suffix('\n')
            .map_or((line, ""), |line| (line, "\n"));
        if line.trim().is_empty() {
            output.push_str(line);
        } else if is_table_rule(line) {
            output.push_str(&tone_frame(line, depth));
        } else if parse_table_header(line).is_some() {
            output.push_str(&tone_header(line, depth));
        } else if let Some((prefix, content, suffix)) = panel_content(line) {
            output.push_str(&tone_frame(prefix, depth));
            output.push_str(content);
            output.push_str(&label(suffix, depth));
        } else {
            output.push_str(line);
        }
        output.push_str(newline);
    }
    output
}

/// Read role names and display-column starts from a wide-spaced table heading.
fn parse_table_header(line: &str) -> Option<Vec<(String, usize)>> {
    let (_, content, _) = panel_content(line).unwrap_or(("", line, ""));
    if !is_uppercase_heading(content) {
        return None;
    }
    let bytes = content.as_bytes();
    let mut cells = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b' ' {
            index += 1;
            continue;
        }
        let run_start = index;
        while bytes.get(index) == Some(&b' ') {
            index += 1;
        }
        if index - run_start >= GAP {
            let label = content[start..run_start].trim();
            if !label.is_empty() {
                cells.push((label.to_owned(), terminal_width(&content[..start])));
            }
            start = index;
        }
    }
    let label = content[start..].trim();
    if !label.is_empty() {
        cells.push((label.to_owned(), terminal_width(&content[..start])));
    }
    (cells.len() >= 2).then_some(cells)
}

/// Keep the table frame rule unchanged and end the current table after it.
fn is_table_rule(line: &str) -> bool {
    line.chars()
        .any(|character| matches!(character, '┌' | '└' | '─'))
}

/// Color each role-bearing cell while preserving its aligned padding and frame.
fn style_table_row(line: &str, header: &[(String, usize)], depth: ColorDepth) -> String {
    let (prefix, content, suffix) = panel_content(line).unwrap_or(("", line, ""));
    let mut output = String::with_capacity(line.len() + 32);
    output.push_str(&tone_frame(prefix, depth));
    let mut cursor = 0;
    for (index, (label, start_column)) in header.iter().enumerate() {
        let end_column = header.get(index + 1).map_or_else(
            || terminal_width(content),
            |(_, next)| next.saturating_sub(GAP),
        );
        let start_byte = byte_at_column(content, *start_column);
        let end_byte = byte_at_column(content, end_column.max(*start_column));
        if start_byte < cursor || end_byte < start_byte || end_byte > content.len() {
            continue;
        }
        output.push_str(&content[cursor..start_byte]);
        let cell = &content[start_byte..end_byte];
        let value = cell.trim_matches(' ');
        if value.is_empty() {
            output.push_str(cell);
            cursor = end_byte;
            continue;
        }
        let leading = cell.len() - cell.trim_start_matches(' ').len();
        let trailing = cell.len() - cell.trim_end_matches(' ').len();
        output.push_str(&cell[..leading]);
        output.push_str(&style_field_value(
            value,
            role_for_label(label, value),
            depth,
        ));
        output.push_str(&cell[cell.len().saturating_sub(trailing)..]);
        cursor = end_byte;
    }
    output.push_str(&content[cursor..]);
    output.push_str(&label(suffix, depth));
    output
}

/// Find the byte offset at one visible display column in plain table text.
fn byte_at_column(text: &str, column: usize) -> usize {
    let mut width = 0;
    for (index, character) in text.char_indices() {
        if width >= column {
            return index;
        }
        width += character.width().unwrap_or(0);
    }
    text.len()
}

/// Color one pair line without counting ANSI escapes as terminal columns.
///
/// The label takes the label tone and the value its role color. A line without a
/// two-space label gap is prose and stays plain apart from its frame.
fn style_preformatted_line(line: &str, depth: ColorDepth) -> String {
    let (prefix, content, suffix) = panel_content(line).unwrap_or(("", line, ""));
    let framed = |content: String| {
        format!(
            "{}{content}{}",
            tone_frame(prefix, depth),
            label(suffix, depth)
        )
    };
    if content.trim().is_empty() {
        return framed(content.to_owned());
    }
    if is_uppercase_heading(content) {
        return framed(
            tone_frame(content.trim_end_matches(' '), depth)
                + &content[content.trim_end_matches(' ').len()..],
        );
    }
    let bytes = content.as_bytes();
    let label_start = content.len() - content.trim_start_matches(' ').len();
    let separator = bytes[label_start..]
        .windows(2)
        .position(|pair| pair == b"  ")
        .map(|offset| label_start + offset);
    let Some(separator) = separator else {
        // A line that is only a path, like an item in a list of files, takes the path color.
        let item = content.trim();
        if looks_like_path(item) && !item.contains("  ") {
            let start = content.len() - content.trim_start().len();
            return framed(format!(
                "{}{}{}",
                &content[..start],
                wrap_style(item, role_color_prefix(ColorRole::Path, depth)),
                &content[start + item.len()..]
            ));
        }
        return framed(content.to_owned());
    };
    let mut value_start = separator;
    while bytes.get(value_start) == Some(&b' ') {
        value_start += 1;
    }
    let label = content[..separator].trim();
    let padded_value = &content[value_start..];
    let value = padded_value.trim_end_matches(' ');
    let trailing = &padded_value[value.len()..];
    let role = role_for_label(label, value);
    let styled = if is_literal_label(label) {
        bold(value, depth)
    } else {
        style_field_value(value, role, depth)
    };
    let mut output = String::with_capacity(line.len() + styled.len());
    output.push_str(&tone_frame(prefix, depth));
    output.push_str(&content[..label_start]);
    output.push_str(&self::label(&content[label_start..separator], depth));
    output.push_str(&content[separator..value_start]);
    output.push_str(&styled);
    output.push_str(trailing);
    output.push_str(&self::label(suffix, depth));
    output
}

/// Split a framed row into its visible content and its unchanged border characters.
fn panel_content(line: &str) -> Option<(&str, &str, &str)> {
    let start = line.find('│')? + '│'.len_utf8();
    let end = line.rfind('│')?;
    if end < start {
        return None;
    }
    Some((&line[..start], &line[start..end], &line[end..]))
}

/// Keep uppercase table headings plain.
fn is_uppercase_heading(text: &str) -> bool {
    let text = text.trim();
    text.chars().any(|character| character.is_ascii_uppercase())
        && !text.chars().any(|character| character.is_ascii_lowercase())
}

/// Render aligned label/value rows and color each value by its field role.
#[must_use]
pub fn styled_pairs(
    rows: &[(&str, String)],
    indent: usize,
    width: usize,
    depth: ColorDepth,
) -> String {
    let label_width = rows
        .iter()
        .map(|(label, _)| UnicodeWidthStr::width(*label))
        .max()
        .unwrap_or(0);
    let value_column = indent + label_width + GAP;
    let room = width.saturating_sub(value_column).max(12);
    let mut output = String::new();
    for (label, value) in rows {
        let role = role_for_label(label, value);
        for (index, line) in wrap(value, room).iter().enumerate() {
            output.push_str(&" ".repeat(if index == 0 { indent } else { value_column }));
            if index == 0 {
                output.push_str(&self::label(label, depth));
                output.push_str(&" ".repeat(label_width - UnicodeWidthStr::width(*label) + GAP));
            }
            if is_literal_label(label) {
                output.push_str(&bold(line, depth));
            } else {
                output.push_str(&style_field_value(line, role, depth));
            }
            output.push('\n');
        }
    }
    output
}

/// Render a bordered table and color values by their column names or state words.
#[must_use]
pub fn styled_terminal_table(
    header: &[&str],
    rows: &[Vec<String>],
    indent: usize,
    width: usize,
    unicode: bool,
    depth: ColorDepth,
) -> String {
    let tint = |column: usize, text: &str| {
        if let Some(tone) = state_tone(text) {
            return nonempty_color(tone_color_prefix(tone, depth));
        }
        header
            .get(column)
            .and_then(|label| role_for_label(label, text))
            .map(|role| role_color_prefix(role, depth))
            .and_then(nonempty_color)
    };
    let marked: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            row.iter()
                .enumerate()
                .map(|(column, cell)| {
                    if header
                        .get(column)
                        .is_some_and(|label| is_state_column(label))
                    {
                        mark_state(cell, unicode)
                    } else {
                        cell.clone()
                    }
                })
                .collect()
        })
        .collect();
    let body = table(
        header,
        &marked,
        0,
        width.saturating_sub(indent + if unicode { 4 } else { 0 }),
        Some(&tint),
    );
    let framed = panel(&body, indent, width, unicode);
    if framed.contains('\u{1b}') {
        tone_table_frames(&framed, depth)
    } else {
        style_preformatted(&framed, depth)
    }
}

/// Return whether a table column holds one state per row and so shows state marks.
fn is_state_column(label: &str) -> bool {
    matches!(
        label.trim().to_ascii_lowercase().as_str(),
        "state" | "status"
    )
}

/// Return no tint when styling is disabled.
fn nonempty_color(color: &'static str) -> Option<&'static str> {
    (!color.is_empty()).then_some(color)
}

/// Return the standard next-step progress dots for one animation frame.
#[must_use]
pub const fn progress_dots(frame: usize) -> &'static str {
    match frame % 3 {
        0 => ".",
        1 => "..",
        _ => "...",
    }
}

/// Add OSC 8 links to visible HTTP URLs without changing their visible text.
#[must_use]
pub fn hyperlink_urls(text: &str, enabled: bool) -> String {
    if !enabled {
        return text.to_owned();
    }
    let mut output = String::with_capacity(text.len());
    let mut start = 0;
    for (index, character) in text.char_indices() {
        if character.is_whitespace() {
            output.push_str(&hyperlink_token(&text[start..index]));
            output.push(character);
            start = index + character.len_utf8();
        }
    }
    output.push_str(&hyperlink_token(&text[start..]));
    output
}

/// Link one safe URL token and leave sentence punctuation outside the link.
fn hyperlink_token(token: &str) -> String {
    let (color, visible, color_suffix) = split_color_wrapper(token).unwrap_or(("", token, ""));
    let end = visible
        .trim_end_matches(['.', ',', ';', ':', '!', '?'])
        .len();
    let (url, suffix) = visible.split_at(end);
    let safe = (url.starts_with("https://") || url.starts_with("http://"))
        && url.len() <= 2048
        && url
            .as_bytes()
            .iter()
            .all(|byte| (0x21..=0x7e).contains(byte))
        && url
            .split_once("://")
            .is_some_and(|(_, authority)| !authority.is_empty());
    if !safe {
        return token.to_owned();
    }
    if color.is_empty() {
        format!("\u{1b}]8;;{url}\u{1b}\\{url}\u{1b}]8;;\u{1b}\\{suffix}")
    } else {
        format!(
            "\u{1b}]8;;{url}\u{1b}\\{color}{url}{RESET}\u{1b}]8;;\u{1b}\\{suffix}{color_suffix}"
        )
    }
}

/// Split one value wrapped in a single ANSI color and reset.
fn split_color_wrapper(text: &str) -> Option<(&str, &str, &str)> {
    if !text.starts_with("\u{1b}[") {
        return None;
    }
    let color_end = text.find('m')? + 1;
    let reset_start = text.rfind(RESET)?;
    if reset_start < color_end {
        return None;
    }
    Some((
        &text[..color_end],
        &text[color_end..reset_start],
        &text[reset_start + RESET.len()..],
    ))
}

/// Render rows as an aligned table indented by `indent` columns and fitted to `width`.
///
/// `header` is printed only when there are at least two rows (a one-row answer needs no
/// labels). Columns other than the last are truncated with an ellipsis when the table
/// is too wide; the last column wraps at word boundaries. When a word will not
/// fit in the last column, show labeled records so the value stays copyable.
#[must_use]
pub fn table(
    header: &[&str],
    rows: &[Vec<String>],
    indent: usize,
    width: usize,
    tint: Option<Tint<'_>>,
) -> String {
    let columns = header.len();
    if columns == 0 || rows.is_empty() {
        return String::new();
    }
    let show_header = rows.len() >= 2;
    let cells = |row: usize, column: usize| rows[row].get(column).map_or("", String::as_str);
    let mut widths: Vec<usize> = (0..columns)
        .map(|column| {
            let mut widest = if show_header {
                header[column].to_uppercase().width()
            } else {
                0
            };
            for row in 0..rows.len() {
                widest = widest.max(cells(row, column).width());
            }
            widest.max(1)
        })
        .collect();
    let available = width.saturating_sub(indent);
    let gaps = GAP * (columns - 1);
    // Shrink the last column first (it can wrap), then the widest of the others.
    while widths.iter().sum::<usize>() + gaps > available {
        let last = columns - 1;
        if widths[last] > MIN_COLUMN.max(12) {
            widths[last] -= 1;
            continue;
        }
        let widest = (0..last).max_by_key(|column| widths[*column]);
        match widest {
            Some(column) if widths[column] > MIN_COLUMN => widths[column] -= 1,
            _ if widths[last] > MIN_COLUMN => widths[last] -= 1,
            _ => break,
        }
    }
    let last = columns - 1;
    let last_column_overflows = rows
        .iter()
        .filter_map(|row| row.get(last))
        .flat_map(|cell| cell.split_whitespace())
        .any(|word| word.width() > widths[last]);
    if last_column_overflows || widths.iter().sum::<usize>() + gaps > available {
        return stacked_rows(header, rows, indent, width);
    }
    let mut out = String::new();
    if show_header {
        let labels: Vec<String> = header.iter().map(|label| label.to_uppercase()).collect();
        push_row(&mut out, &labels, &widths, indent, None);
    }
    for row in rows {
        push_row(&mut out, row, &widths, indent, tint);
    }
    out
}

/// Show each row as a labeled record when the columns cannot fit intact values.
fn stacked_rows(header: &[&str], rows: &[Vec<String>], indent: usize, width: usize) -> String {
    use std::fmt::Write as _;

    let margin = " ".repeat(indent);
    let available = width.saturating_sub(indent);
    let mut out = String::new();
    for row in rows {
        if !out.is_empty() {
            out.push('\n');
        }
        for (label, value) in header
            .iter()
            .copied()
            .zip(row)
            .filter(|(_, value)| !value.is_empty())
        {
            let value_column = label.width() + GAP;
            let room = available.saturating_sub(value_column);
            if value.split_whitespace().any(|word| word.width() > room) {
                let _ = writeln!(out, "{margin}{label}");
                for line in wrap(value, available) {
                    let _ = writeln!(out, "{margin}{line}");
                }
            } else {
                let alignment = " ".repeat(value_column);
                for (index, line) in wrap(value, room).iter().enumerate() {
                    if index == 0 {
                        let _ = writeln!(out, "{margin}{label}  {line}");
                    } else {
                        let _ = writeln!(out, "{margin}{alignment}{line}");
                    }
                }
            }
        }
    }
    out
}

/// Appends one table row to `out`, as one or more lines: every cell but the last is truncated
/// to its column width, the last wraps. A tint colours only a cell's first line. Trailing
/// spaces are trimmed.
fn push_row(
    out: &mut String,
    row: &[String],
    widths: &[usize],
    indent: usize,
    tint: Option<Tint<'_>>,
) {
    let last = widths.len() - 1;
    let wrapped: Vec<Vec<String>> = widths
        .iter()
        .enumerate()
        .map(|(column, width)| {
            let text = row.get(column).map_or("", String::as_str);
            if column == last {
                wrap(text, *width)
            } else {
                vec![truncate(text, *width)]
            }
        })
        .collect();
    let height = wrapped.iter().map(Vec::len).max().unwrap_or(1);
    for line in 0..height {
        out.push_str(&" ".repeat(indent));
        for (column, width) in widths.iter().enumerate() {
            let text = wrapped[column].get(line).map_or("", String::as_str);
            let used = text.width();
            match tint
                .and_then(|tint| tint(column, text))
                .filter(|_| line == 0)
            {
                Some(code) if !text.is_empty() => {
                    out.push_str(code);
                    out.push_str(text);
                    out.push_str(RESET);
                }
                _ => out.push_str(text),
            }
            if column != last {
                out.push_str(&" ".repeat(width.saturating_sub(used) + GAP));
            }
        }
        // A padded empty last cell would leave trailing spaces.
        while out.ends_with(' ') {
            out.pop();
        }
        out.push('\n');
    }
}

/// Shorten a cell to its column width with an ASCII marker.
#[must_use]
pub fn truncate(text: &str, width: usize) -> String {
    if text.width() <= width {
        return text.to_owned();
    }
    let marker = ".".repeat(width.min(3));
    let mut available = width - marker.len();
    let mut cut = String::new();
    for character in text.chars() {
        let columns = character.width().unwrap_or(0);
        if columns > available {
            break;
        }
        available -= columns;
        cut.push(character);
    }
    cut.push_str(&marker);
    cut
}

/// Wrap prose at word boundaries. Keep a long word intact so URLs and command
/// arguments can still be copied. The terminal can display them on several lines.
#[must_use]
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.width() + 1 + word.width() > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

/// Treat pipes and terminals with missing or dumb terminal metadata as plain text.
#[must_use]
pub fn interactive(is_terminal: bool) -> bool {
    is_terminal && std::env::var_os("TERM").is_some_and(|term| !term.is_empty() && term != "dumb")
}

/// Use terminal glyphs only when the effective locale declares UTF-8.
#[must_use]
pub fn supports_unicode(is_terminal: bool) -> bool {
    OutputStyle::detect(is_terminal).unicode
}

/// Put a next-action arrow on each item's first line and align its continuations.
#[must_use]
pub fn next_steps(items: &[String], indent: usize, width: usize, unicode: bool) -> String {
    use std::fmt::Write as _;

    let marker = glyph(Glyph::Next, unicode);
    let marker_width = marker.width();
    let prefix_width = marker_width + 1;
    let margin = " ".repeat(indent);
    let mut out = String::new();
    for item in items {
        for (index, line) in wrap(item, width.saturating_sub(indent + prefix_width))
            .iter()
            .enumerate()
        {
            if index == 0 {
                let _ = writeln!(out, "{margin}{marker} {line}");
            } else {
                let _ = writeln!(out, "{margin}{}{line}", " ".repeat(prefix_width));
            }
        }
    }
    out
}

/// Render next actions for a color terminal: the arrow in the attention color and the
/// command after a leading "Run " in bold (#833). Without color this is [`next_steps`].
///
/// Wrapping is measured on the plain text, so styled and plain output break at the same
/// places; a command that wraps stays bold on its continuation lines.
#[must_use]
pub fn styled_next_steps(
    items: &[String],
    indent: usize,
    width: usize,
    unicode: bool,
    depth: ColorDepth,
) -> String {
    use std::fmt::Write as _;

    if depth == ColorDepth::None {
        return next_steps(items, indent, width, unicode);
    }
    let marker = wrap_style(
        glyph(Glyph::Next, unicode),
        tone_color_prefix(Tone::Attention, depth),
    );
    let prefix_width = glyph(Glyph::Next, unicode).width() + 1;
    let margin = " ".repeat(indent);
    let mut out = String::new();
    for item in items {
        let command = item
            .strip_prefix("Run ")
            .is_some_and(|rest| rest.starts_with("infraternal "));
        for (index, line) in wrap(item, width.saturating_sub(indent + prefix_width))
            .iter()
            .enumerate()
        {
            let text = match (command, index) {
                (true, 0) => line
                    .strip_prefix("Run ")
                    .map_or_else(|| line.clone(), |rest| format!("Run {}", bold(rest, depth))),
                (true, _) => bold(line, depth),
                (false, _) => line.clone(),
            };
            if index == 0 {
                let _ = writeln!(out, "{margin}{marker} {text}");
            } else {
                let _ = writeln!(out, "{margin}{}{text}", " ".repeat(prefix_width));
            }
        }
    }
    out
}

/// Frame text that fits in the available columns. Keep long unbroken values
/// intact and unframed when the window is too narrow to contain them.
#[must_use]
pub fn panel(body: &str, indent: usize, width: usize, unicode: bool) -> String {
    use std::fmt::Write as _;

    let content = body.lines().map(terminal_width).max().unwrap_or(0);
    if !unicode || content == 0 || content + indent + 4 > width {
        let margin = " ".repeat(indent);
        let mut plain = String::new();
        for line in body.lines() {
            let _ = writeln!(plain, "{margin}{line}");
        }
        return plain;
    }
    let margin = " ".repeat(indent);
    let rule = "─".repeat(content + 2);
    let mut out = format!("{margin}┌{rule}┐\n");
    for line in body.lines() {
        let padding = " ".repeat(content.saturating_sub(terminal_width(line)));
        let _ = writeln!(out, "{margin}│ {line}{padding} │");
    }
    let _ = writeln!(out, "{margin}└{rule}┘");
    out
}

/// Count the columns a line of text takes on screen, ignoring ANSI and OSC controls.
#[must_use]
pub fn visible_width(text: &str) -> usize {
    terminal_width(text)
}

/// Count display columns while ignoring ANSI and OSC terminal controls.
fn terminal_width(text: &str) -> usize {
    let mut width = 0;
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        if character != '\u{1b}' {
            width += character.width().unwrap_or(0);
            continue;
        }
        match characters.next() {
            Some('[') => {
                for control in characters.by_ref() {
                    if ('@'..='~').contains(&control) {
                        break;
                    }
                }
            }
            Some(']') => {
                let mut previous_escape = false;
                for control in characters.by_ref() {
                    if control == '\u{7}' || (previous_escape && control == '\\') {
                        break;
                    }
                    previous_escape = control == '\u{1b}';
                }
            }
            Some(_) | None => {}
        }
    }
    width
}

/// Render an aligned table in a frame on a Unicode terminal.
#[must_use]
pub fn terminal_table(
    header: &[&str],
    rows: &[Vec<String>],
    indent: usize,
    width: usize,
    unicode: bool,
) -> String {
    let room = width.saturating_sub(indent + if unicode { 4 } else { 0 });
    panel(&table(header, rows, 0, room, None), indent, width, unicode)
}

/// Aligned `label  value` lines; values wrap under their own column.
#[must_use]
pub fn pairs(rows: &[(&str, String)], indent: usize, width: usize) -> String {
    let label = rows
        .iter()
        .map(|(label, _)| label.width())
        .max()
        .unwrap_or(0);
    let value_column = indent + label + GAP;
    let room = width.saturating_sub(value_column).max(12);
    let mut out = String::new();
    for (name, value) in rows {
        for (index, line) in wrap(value, room).iter().enumerate() {
            out.push_str(&" ".repeat(if index == 0 { indent } else { value_column }));
            if index == 0 {
                out.push_str(name);
                out.push_str(&" ".repeat(label - name.width() + GAP));
            }
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// A byte count in decimal units with at most one decimal below 10: `0 B`, `950 B`, `1.5 MB`, `18 MB`.
#[must_use]
pub fn bytes(count: u64) -> String {
    const UNITS: [&str; 5] = ["B", "kB", "MB", "GB", "TB"];
    if count < 1000 {
        return format!("{count} B");
    }
    // Integer arithmetic in tenths of a unit, rounded half up, so no float is needed.
    let count = u128::from(count);
    let mut unit = 0;
    let mut divisor: u128 = 1;
    let mut tenths = count * 10;
    while (tenths + divisor / 2) / divisor >= 10_000 && unit + 1 < UNITS.len() {
        divisor *= 1000;
        unit += 1;
        tenths = count * 10;
    }
    let tenths = (tenths + divisor / 2) / divisor;
    if tenths < 100 {
        format!("{}.{} {}", tenths / 10, tenths % 10, UNITS[unit])
    } else {
        format!("{} {}", (tenths + 5) / 10, UNITS[unit])
    }
}

/// How long ago something happened, in the unit a person would say: `now`, `12 s ago`, `3 min ago`, `2 h ago`, `4 d ago`.
#[must_use]
pub fn age(seconds: u64) -> String {
    match seconds {
        0..=1 => "now".to_owned(),
        2..=59 => format!("{seconds} s ago"),
        60..=3599 => format!("{} min ago", seconds / 60),
        3600..=86399 => format!("{} h ago", seconds / 3600),
        _ => format!("{} d ago", seconds / 86400),
    }
}

#[cfg(test)]
mod tests {
    //! Pins the output shared by the CLI and plugin presenters.

    use super::{
        ColorDepth, ColorRole, Glyph, OutputStyle, ProgressMode, TerminalEnvironment, Tone, age,
        bytes, color_prefix, glyph, hyperlink_urls, next_steps, pairs, panel, progress_dots,
        role_color_prefix, styled_pairs, table, terminal_table, tone_color_prefix, truncate, wrap,
    };
    use super::{
        bold, label, label_prefix, link, link_card, question, state_tone, status_line,
        style_preformatted, styled_next_steps, styled_terminal_table, terminal_width,
        typed_word_question,
    };

    fn rows(items: &[&[&str]]) -> Vec<Vec<String>> {
        items
            .iter()
            .map(|row| row.iter().map(|cell| (*cell).to_owned()).collect())
            .collect()
    }

    #[test]
    fn a_table_has_a_header_only_from_two_rows() {
        let one = table(&["Name", "State"], &rows(&[&["mesh", "on"]]), 0, 80, None);
        assert_eq!(one, "mesh  on\n");
        let two = table(
            &["Name", "State"],
            &rows(&[&["mesh", "on"], &["relay", "off"]]),
            0,
            80,
            None,
        );
        assert_eq!(two, "NAME   STATE\nmesh   on\nrelay  off\n");
    }

    #[test]
    fn a_table_fits_its_width_by_wrapping_only_the_last_column() {
        let text = table(
            &["Peer", "Note"],
            &rows(&[&["a", "one two three four five six seven"], &["b", "x"]]),
            0,
            24,
            None,
        );
        assert!(
            text.lines().all(|line| line.chars().count() <= 24),
            "{text}"
        );
        assert!(text.lines().count() > 3, "wrapped: {text}");
    }

    /// A narrow table shortens its leading columns with a plain marker.
    #[test]
    fn wide_leading_columns_are_cut_with_an_ascii_marker() {
        let text = table(
            &["A", "B"],
            &rows(&[&["abcdefghijklmnopqrstuvwxyz", "1"], &["x", "2"]]),
            0,
            16,
            None,
        );
        assert!(text.contains("..."), "{text}");
        assert!(
            text.lines().all(|line| line.chars().count() <= 16),
            "{text}"
        );
    }

    #[test]
    fn tint_wraps_text_after_padding_is_measured() {
        let tint =
            |column: usize, text: &str| (column == 0 && text == "mesh").then_some("\u{1b}[32m");
        let text = table(
            &["Name", "State"],
            &rows(&[&["mesh", "on"], &["relay", "off"]]),
            0,
            80,
            Some(&tint),
        );
        assert!(text.contains("\u{1b}[32mmesh\u{1b}[0m   on"), "{text:?}");
    }

    /// Tables count display columns, including the extra column for a wide character.
    #[test]
    fn terminal_and_plain_tables_have_aligned_columns() {
        let data = rows(&[&["大阪", "on"], &["relay", "off"]]);
        assert_eq!(
            terminal_table(&["Name", "State"], &data, 0, 80, true),
            "┌──────────────┐\n│ NAME   STATE │\n│ 大阪   on    │\n│ relay  off   │\n└──────────────┘\n"
        );
        assert_eq!(
            terminal_table(&["Name", "State"], &data, 0, 80, false),
            "NAME   STATE\n大阪   on\nrelay  off\n"
        );
    }

    /// ANSI accents do not change the width of a framed panel.
    #[test]
    fn panel_width_ignores_ansi_color_sequences() {
        assert_eq!(
            panel("\u{1b}[92mhello\u{1b}[0m\nx", 0, 80, true),
            "┌───────┐\n│ \u{1b}[92mhello\u{1b}[0m │\n│ x     │\n└───────┘\n"
        );
    }

    /// Long copyable values stay intact even if the line has to overflow.
    #[test]
    fn wrapping_preserves_commands_and_urls() {
        let url = "https://server.example.org/#join=fake-code";
        assert_eq!(wrap(&format!("Open {url}"), 20), ["Open", url]);
        assert_eq!(
            next_steps(&["Run this command again".to_owned()], 0, 16, false),
            "-> Run this\n   command again\n"
        );
        assert_eq!(
            next_steps(&["Run this command again".to_owned()], 0, 16, true),
            "→ Run this\n  command again\n"
        );
    }

    /// One symbol table supplies every state and next-action mark, with a useful ASCII fallback.
    #[test]
    fn glyphs_have_one_utf8_set_and_one_ascii_fallback() {
        assert_eq!(glyph(Glyph::Done, true), "✓");
        assert_eq!(glyph(Glyph::Failed, true), "✗");
        assert_eq!(glyph(Glyph::State, true), "●");
        assert_eq!(glyph(Glyph::Waiting, true), "…");
        assert_eq!(glyph(Glyph::Next, true), "→");
        assert_eq!(glyph(Glyph::Done, false), "");
        assert_eq!(glyph(Glyph::Failed, false), "");
        assert_eq!(glyph(Glyph::State, false), "");
        assert_eq!(glyph(Glyph::Waiting, false), "");
        assert_eq!(glyph(Glyph::Next, false), "->");
        assert_eq!(progress_dots(0), ".");
        assert_eq!(progress_dots(1), "..");
        assert_eq!(progress_dots(2), "...");
        assert_eq!(progress_dots(3), ".");
    }

    /// The approved fallback applies to color and Unicode together.
    #[test]
    fn terminal_style_uses_utf8_only_for_a_suitable_tty() {
        let terminal = TerminalEnvironment {
            term: Some("xterm-256color".into()),
            locale: Some("en_US.UTF-8".into()),
            ..TerminalEnvironment::default()
        };
        let styled = OutputStyle::from_environment(true, &terminal);
        assert_eq!(
            styled,
            OutputStyle {
                unicode: true,
                color: ColorDepth::Ansi16,
                hyperlinks: false,
                progress: ProgressMode::Animated,
            }
        );

        let mut no_color_env = terminal.clone();
        no_color_env.no_color = Some("1".into());
        assert_eq!(
            OutputStyle::from_environment(true, &no_color_env),
            OutputStyle {
                unicode: false,
                color: ColorDepth::None,
                hyperlinks: false,
                progress: ProgressMode::StaticLine,
            }
        );

        let mut ascii_env = terminal.clone();
        ascii_env.locale = Some("C".into());
        assert!(!OutputStyle::from_environment(true, &ascii_env).unicode);
        assert_eq!(
            OutputStyle::from_environment(true, &ascii_env).color,
            ColorDepth::None
        );

        let pipe = OutputStyle::from_environment(false, &terminal);
        assert!(
            !pipe.unicode
                && pipe.color == ColorDepth::None
                && pipe.progress == ProgressMode::StaticLine
        );
    }

    /// Waiting output animates only when both streams are interactive and the reply is human text.
    #[test]
    fn progress_requires_terminal_stdout_and_stderr_and_is_static_for_json() {
        let terminal = TerminalEnvironment {
            term: Some("xterm-256color".into()),
            locale: Some("en_US.UTF-8".into()),
            ..TerminalEnvironment::default()
        };
        assert_eq!(
            OutputStyle::for_progress_with_environment(true, true, false, &terminal).progress,
            ProgressMode::Animated
        );
        assert_eq!(
            OutputStyle::for_progress_with_environment(false, true, false, &terminal).progress,
            ProgressMode::StaticLine
        );
        assert_eq!(
            OutputStyle::for_progress_with_environment(true, false, false, &terminal).progress,
            ProgressMode::StaticLine
        );
        assert_eq!(
            OutputStyle::for_progress_with_environment(true, true, true, &terminal).progress,
            ProgressMode::StaticLine
        );

        let mut no_color = terminal.clone();
        no_color.no_color = Some("1".into());
        assert_eq!(
            OutputStyle::for_progress_with_environment(true, true, false, &no_color).progress,
            ProgressMode::StaticLine
        );

        let mut ci = terminal;
        ci.ci = Some("true".into());
        assert_eq!(
            OutputStyle::for_progress_with_environment(true, true, false, &ci).progress,
            ProgressMode::Off
        );
    }

    /// CI keeps the 16-color fallback but omits progress, links, and truecolor.
    #[test]
    fn ci_uses_plain_progress_rules_and_sixteen_color_accents() {
        let environment = TerminalEnvironment {
            term: Some("xterm-256color".into()),
            locale: Some("en_US.UTF-8".into()),
            color_term: Some("truecolor".into()),
            term_program: Some("iTerm.app".into()),
            ci: Some("true".into()),
            ..TerminalEnvironment::default()
        };
        assert_eq!(
            OutputStyle::from_environment(true, &environment),
            OutputStyle {
                unicode: true,
                color: ColorDepth::Ansi16,
                hyperlinks: false,
                progress: ProgressMode::Off,
            }
        );
    }

    /// Truecolor is enabled only when the terminal advertises it outside CI.
    #[test]
    fn terminal_color_depth_uses_colorterm_when_available() {
        let environment = TerminalEnvironment {
            term: Some("xterm-256color".into()),
            locale: Some("en_US.UTF-8".into()),
            color_term: Some("24bit".into()),
            ..TerminalEnvironment::default()
        };
        assert_eq!(
            OutputStyle::from_environment(true, &environment).color,
            ColorDepth::Truecolor
        );
    }

    /// A light background uses normal ANSI colors, and a dark background uses bright colors.
    #[test]
    fn colorfgbg_selects_light_and_dark_ansi_palettes() {
        let light = TerminalEnvironment {
            term: Some("xterm-256color".into()),
            locale: Some("en_US.UTF-8".into()),
            color_fg_bg: Some("0;15".into()),
            ..TerminalEnvironment::default()
        };
        assert_eq!(
            OutputStyle::from_environment(true, &light).color,
            ColorDepth::Ansi16Light
        );
        assert_eq!(
            tone_color_prefix(Tone::Good, ColorDepth::Ansi16Light),
            "\u{1b}[32m"
        );
        assert_eq!(
            role_color_prefix(ColorRole::Path, ColorDepth::Ansi16Light),
            "\u{1b}[33m"
        );
        let dark = TerminalEnvironment {
            color_fg_bg: Some("15;0".into()),
            ..light
        };
        assert_eq!(
            OutputStyle::from_environment(true, &dark).color,
            ColorDepth::Ansi16
        );
        assert_eq!(
            tone_color_prefix(Tone::Good, ColorDepth::Ansi16),
            "\u{1b}[92m"
        );
        assert_eq!(
            role_color_prefix(ColorRole::Path, ColorDepth::Ansi16),
            "\u{1b}[93m"
        );
    }

    /// State and value roles share one color map and honor the plain mode.
    #[test]
    fn state_and_value_roles_use_the_shared_palette() {
        assert_eq!(
            tone_color_prefix(Tone::Good, ColorDepth::Truecolor),
            "\u{1b}[38;2;34;136;42m"
        );
        assert_eq!(
            role_color_prefix(ColorRole::Name, ColorDepth::Truecolor),
            "\u{1b}[38;2;52;117;207m"
        );
        assert_eq!(role_color_prefix(ColorRole::Path, ColorDepth::None), "");
        assert_eq!(
            super::role_for_label("Command", "/usr/local/bin/infraternal"),
            Some(ColorRole::Path)
        );
        assert_eq!(
            super::style_state_words("Mesh is connected, then stopped.", ColorDepth::Ansi16),
            "Mesh is \u{1b}[92mconnected\u{1b}[0m, then \u{1b}[96mstopped\u{1b}[0m."
        );
        let rows = [
            ("Name", "mesh0".to_owned()),
            ("Path", "/var/lib/app".to_owned()),
        ];
        let rendered = styled_pairs(&rows, 0, 80, ColorDepth::Truecolor);
        assert!(rendered.contains("\u{1b}[38;2;52;117;207mmesh0\u{1b}[0m"));
        assert!(rendered.contains("\u{1b}[38;2;169;101;42m/var/lib/app\u{1b}[0m"));
        assert!(!styled_pairs(&rows, 0, 80, ColorDepth::None).contains('\u{1b}'));
    }

    /// State words inside a URL stay visible and clickable after sentence coloring.
    #[test]
    fn state_word_styling_keeps_urls_intact() {
        let text = "Connected to https://mesh.example/connected.";
        let colored = super::style_state_words(text, ColorDepth::Truecolor);
        assert!(colored.contains("\u{1b}[38;2;34;136;42mConnected\u{1b}[0m"));
        assert!(colored.contains("https://mesh.example/connected."));
        assert!(!colored.contains("https://mesh.example/\u{1b}"));
        let linked = hyperlink_urls(&colored, true);
        assert!(linked.contains(
            "\u{1b}]8;;https://mesh.example/connected\u{1b}\\https://mesh.example/connected\u{1b}]8;;\u{1b}\\."
        ));
    }

    /// Known terminals can use links; multiplexers stay plain without a feature query.
    #[test]
    fn hyperlink_detection_is_conservative_and_respects_multiplexers() {
        let environment = TerminalEnvironment {
            term: Some("xterm-256color".into()),
            locale: Some("en_US.UTF-8".into()),
            term_program: Some("WezTerm".into()),
            ..TerminalEnvironment::default()
        };
        assert!(OutputStyle::from_environment(true, &environment).hyperlinks);
        let mut mux = environment;
        mux.multiplexer = true;
        assert!(!OutputStyle::from_environment(true, &mux).hyperlinks);
    }

    /// Truecolor accents have a stable 16-color fallback.
    #[test]
    fn semantic_colors_use_truecolor_only_when_supported() {
        assert_eq!(color_prefix(Tone::Good, false), "\u{1b}[92m");
        assert_eq!(color_prefix(Tone::Good, true), "\u{1b}[38;2;34;136;42m");
        assert_eq!(color_prefix(Tone::Failure, false), "\u{1b}[91m");
    }

    /// OSC 8 links preserve visible URLs and leave unsafe or plain output unchanged.
    #[test]
    fn hyperlinks_keep_the_url_visible_and_have_a_plain_fallback() {
        let text = "Open https://example.org/join?code=sample.";
        assert_eq!(
            hyperlink_urls(text, true),
            "Open \u{1b}]8;;https://example.org/join?code=sample\u{1b}\\https://example.org/join?code=sample\u{1b}]8;;\u{1b}\\."
        );
        assert_eq!(hyperlink_urls(text, false), text);
        assert_eq!(
            hyperlink_urls("Open https://bad\u{1b}host", true),
            "Open https://bad\u{1b}host"
        );
    }

    #[test]
    fn sizes_and_ages_use_units_a_person_would_say() {
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(999), "999 B");
        assert_eq!(bytes(1_500), "1.5 kB");
        assert_eq!(bytes(18_056_740), "18 MB");
        assert_eq!(bytes(19_041_052), "19 MB");
        assert_eq!(bytes(999_999), "1.0 MB");
        assert_eq!(age(0), "now");
        assert_eq!(age(12), "12 s ago");
        assert_eq!(age(180), "3 min ago");
        assert_eq!(age(7300), "2 h ago");
        assert_eq!(age(400_000), "4 d ago");
    }

    /// Key/value blocks align their value columns and keep empty values printable.
    #[test]
    fn pairs_align_values_and_wrap_under_them() {
        let text = pairs(
            &[
                ("Role", "host".to_owned()),
                ("Version", "0.1.0 edge".to_owned()),
            ],
            2,
            40,
        );
        assert_eq!(text, "  Role     host\n  Version  0.1.0 edge\n");
        assert_eq!(truncate("abcdef", 4), "a...");
        assert_eq!(wrap("", 5), vec![String::new()]);
    }

    /// The label tone keeps contrast in truecolor, is faint on 16 colors, and is absent
    /// without color; bold and links follow the same switch (#833).
    #[test]
    fn label_bold_and_link_styles_follow_the_color_depth() {
        assert_eq!(
            label_prefix(ColorDepth::Truecolor),
            "\u{1b}[38;2;118;118;118m"
        );
        assert_eq!(label_prefix(ColorDepth::Ansi16), "\u{1b}[2m");
        assert_eq!(label_prefix(ColorDepth::Ansi16Light), "\u{1b}[2m");
        assert_eq!(label("Code", ColorDepth::None), "Code");
        assert_eq!(bold("K7QM", ColorDepth::Ansi16), "\u{1b}[1mK7QM\u{1b}[0m");
        assert_eq!(bold("K7QM", ColorDepth::None), "K7QM");
        assert_eq!(
            link("https://example.org/a", ColorDepth::Ansi16, false),
            "\u{1b}[4;94mhttps://example.org/a\u{1b}[0m"
        );
        assert_eq!(
            link("https://example.org/a", ColorDepth::Ansi16, true),
            "\u{1b}]8;;https://example.org/a\u{1b}\\\u{1b}[4;94mhttps://example.org/a\u{1b}[0m\u{1b}]8;;\u{1b}\\"
        );
        assert_eq!(
            link("https://example.org/a", ColorDepth::None, false),
            "https://example.org/a"
        );
    }

    /// A call-to-action link sits alone in a frame that fits it exactly, falls back to
    /// ASCII, and prints bare when the terminal is too narrow for the frame.
    #[test]
    fn link_cards_frame_only_the_url() {
        let url = "https://example.org/approve#K7QM";
        assert_eq!(
            link_card(url, 0, 80, true, ColorDepth::None, false),
            format!("┌{0}┐\n│ {url} │\n└{0}┘\n", "─".repeat(url.len() + 2))
        );
        assert_eq!(
            link_card(url, 2, 80, false, ColorDepth::None, false),
            format!("  +{0}+\n  | {url} |\n  +{0}+\n", "-".repeat(url.len() + 2))
        );
        assert_eq!(
            link_card(url, 0, url.len() + 3, true, ColorDepth::None, false),
            format!("{url}\n")
        );
        let styled = link_card(url, 0, 80, true, ColorDepth::Ansi16, false);
        let middle = styled.lines().nth(1).unwrap_or_default();
        assert_eq!(
            middle,
            format!("\u{1b}[2m│\u{1b}[0m \u{1b}[4;94m{url}\u{1b}[0m \u{1b}[2m│\u{1b}[0m")
        );
        assert_eq!(terminal_width(middle), url.len() + 4);
    }

    /// Questions share one shape: attention mark, bold question, hint in the label tone.
    #[test]
    fn questions_have_one_shape_in_every_mode() {
        assert_eq!(
            question("Continue?", "y/N", true, ColorDepth::Ansi16),
            "\u{1b}[93m?\u{1b}[0m \u{1b}[1mContinue?\u{1b}[0m \u{1b}[2m(y/N)\u{1b}[0m "
        );
        assert_eq!(
            question("Continue?", "y/N", false, ColorDepth::None),
            "Continue? (y/N) "
        );
        assert_eq!(
            question("Type Remove:", "", false, ColorDepth::None),
            "Type Remove: "
        );
        assert_eq!(
            typed_word_question(
                "Type Remove to uninstall, or press Enter to keep it.",
                "Remove",
                true,
                ColorDepth::Ansi16
            ),
            "\u{1b}[93m?\u{1b}[0m \u{1b}[1mType \u{1b}[0m\u{1b}[91mRemove\u{1b}[0m\u{1b}[1m to uninstall, or press Enter to keep it.\u{1b}[0m "
        );
        assert_eq!(
            typed_word_question(
                "Delete yes-host? Type yes to confirm:",
                "yes",
                false,
                ColorDepth::None
            ),
            "Delete yes-host? Type yes to confirm: "
        );
        assert!(
            typed_word_question(
                "Delete yes-host? Type yes to confirm:",
                "yes",
                true,
                ColorDepth::Ansi16
            )
            .contains("yes-host? Type \u{1b}[0m\u{1b}[91myes\u{1b}[0m")
        );
        assert_eq!(
            status_line(Glyph::Done, Tone::Good, "Linked.", true, ColorDepth::Ansi16),
            "\u{1b}[92m✓\u{1b}[0m Linked."
        );
        assert_eq!(
            status_line(
                Glyph::Failed,
                Tone::Failure,
                "Could not link.",
                false,
                ColorDepth::None
            ),
            "Could not link."
        );
        assert_eq!(glyph(Glyph::Question, true), "?");
        assert_eq!(glyph(Glyph::Question, false), "");
    }

    /// A state word is colored only when it is the whole value, so "not running" stays plain.
    #[test]
    fn only_whole_state_values_take_a_state_color() {
        let rows = [
            ("State", "running".to_owned()),
            ("Detail", "not running".to_owned()),
            ("Origin", "https://example.org".to_owned()),
        ];
        let rendered = styled_pairs(&rows, 2, 80, ColorDepth::Ansi16);
        assert!(
            rendered.contains("\u{1b}[92mrunning\u{1b}[0m"),
            "{rendered:?}"
        );
        assert!(rendered.contains("  not running\n"), "{rendered:?}");
        assert!(
            rendered.contains("  \u{1b}[2mState\u{1b}[0m   "),
            "{rendered:?}"
        );
        assert!(rendered.contains("\u{1b}[4;94mhttps://example.org\u{1b}[0m"));
        let preformatted =
            style_preformatted("  Mode  not running\n  Mesh  stopped\n", ColorDepth::Ansi16);
        assert_eq!(
            preformatted,
            "  \u{1b}[2mMode\u{1b}[0m  not running\n  \u{1b}[2mMesh\u{1b}[0m  \u{1b}[96mstopped\u{1b}[0m\n"
        );
        assert_eq!(
            style_preformatted("Code    K7QM\n", ColorDepth::Ansi16),
            "\u{1b}[2mCode\u{1b}[0m    \u{1b}[1mK7QM\u{1b}[0m\n"
        );
        assert_eq!(
            style_preformatted(
                "Removes\n  ~/Library/Logs/x\n  Mesh tunnel\nReady\n",
                ColorDepth::Ansi16
            ),
            "\u{1b}[2mRemoves\u{1b}[0m\n  \u{1b}[93m~/Library/Logs/x\u{1b}[0m\n  Mesh tunnel\nReady\n"
        );
        assert_eq!(state_tone("● running"), Some(Tone::Good));
        assert_eq!(state_tone("✗ failed"), Some(Tone::Failure));
    }

    /// State cells carry their mark on Unicode terminals; the frame and heading take the
    /// label tone; plain output keeps its exact words and no symbols.
    #[test]
    fn table_state_cells_show_marks_and_frames_take_the_label_tone() {
        let header = ["COMPONENT", "STATE", "DETAIL"];
        let rows = rows(&[
            &["Mesh", "running", "6 peers"],
            &["Backup", "failed", "disk full"],
        ]);
        let styled = styled_terminal_table(&header, &rows, 0, 80, true, ColorDepth::Ansi16);
        assert!(
            styled.contains("\u{1b}[92m● running\u{1b}[0m"),
            "{styled:?}"
        );
        assert!(styled.contains("\u{1b}[91m✗ failed\u{1b}[0m"), "{styled:?}");
        assert!(styled.starts_with("\u{1b}[2m┌"), "{styled:?}");
        assert!(styled.contains("\u{1b}[2mCOMPONENT  STATE"), "{styled:?}");
        let widths: Vec<usize> = styled.lines().map(terminal_width).collect();
        assert!(
            widths.windows(2).all(|pair| pair[0] == pair[1]),
            "{widths:?}"
        );
        let plain = styled_terminal_table(&header, &rows, 0, 80, false, ColorDepth::None);
        assert!(plain.contains("running") && !plain.contains('●') && !plain.contains('\u{1b}'));
    }

    /// Next actions color the arrow and bold the command; without color they are unchanged.
    #[test]
    fn styled_next_steps_bold_commands_and_match_plain_without_color() {
        let items = vec![
            "Run infraternal status --json".to_owned(),
            "Check that the server is running.".to_owned(),
        ];
        assert_eq!(
            styled_next_steps(&items, 0, 80, true, ColorDepth::Ansi16),
            "\u{1b}[93m→\u{1b}[0m Run \u{1b}[1minfraternal status --json\u{1b}[0m\n\u{1b}[93m→\u{1b}[0m Check that the server is running.\n"
        );
        assert_eq!(
            styled_next_steps(&items, 2, 80, false, ColorDepth::None),
            next_steps(&items, 2, 80, false)
        );
    }
}
