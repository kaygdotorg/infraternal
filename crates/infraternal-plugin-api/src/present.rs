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

/// The five marks shared by every human-readable CLI result.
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
    /// Use 24-bit color for semantic accents.
    Truecolor,
}

/// Terminal styling allowed by the output destination and its environment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutputStyle {
    /// Whether the approved UTF-8 symbols and table frames can be shown.
    pub unicode: bool,
    /// The color depth allowed for state symbols.
    pub color: ColorDepth,
    /// Whether the terminal is known to support OSC 8 hyperlinks.
    pub hyperlinks: bool,
    /// Whether a live progress display may run on terminal stderr.
    pub progress: bool,
}

impl OutputStyle {
    /// Detect styling from this output stream, `TERM`, `NO_COLOR`, and the effective locale.
    #[must_use]
    pub fn detect(is_terminal: bool) -> Self {
        Self::from_environment(is_terminal, &TerminalEnvironment::detect())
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
        } else {
            ColorDepth::Ansi16
        };
        let hyperlinks = enabled && !ci && supports_hyperlinks(environment);
        Self {
            unicode: enabled,
            color,
            hyperlinks,
            progress: enabled && !ci,
        }
    }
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
        (Glyph::Next, false) => "->",
        (_, false) => "",
    }
}

/// Return the ANSI color for a semantic accent, with a 16-color fallback.
#[must_use]
pub const fn color_prefix(tone: Tone, truecolor: bool) -> &'static str {
    match (tone, truecolor) {
        (Tone::Good, true) => "\u{1b}[38;2;74;222;128m",
        (Tone::Idle, true) => "\u{1b}[38;2;56;189;248m",
        (Tone::Attention, true) => "\u{1b}[38;2;251;191;36m",
        (Tone::Failure, true) => "\u{1b}[38;2;251;113;133m",
        (Tone::Good, false) => "\u{1b}[32m",
        (Tone::Idle, false) => "\u{1b}[36m",
        (Tone::Attention, false) => "\u{1b}[33m",
        (Tone::Failure, false) => "\u{1b}[31m",
    }
}

/// Return one frame from the shared Braille spinner sequence.
#[must_use]
pub const fn spinner_frame(frame: usize) -> &'static str {
    match frame % 10 {
        0 => "⠋",
        1 => "⠙",
        2 => "⠹",
        3 => "⠸",
        4 => "⠼",
        5 => "⠴",
        6 => "⠦",
        7 => "⠧",
        8 => "⠇",
        _ => "⠏",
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
    let end = token.trim_end_matches(['.', ',', ';', ':', '!', '?']).len();
    let (url, suffix) = token.split_at(end);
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
    format!("\u{1b}]8;;{url}\u{1b}\\{url}\u{1b}]8;;\u{1b}\\{suffix}")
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

/// Frame text that fits in the available columns. Keep long unbroken values
/// intact and unframed when the window is too narrow to contain them.
#[must_use]
pub fn panel(body: &str, indent: usize, width: usize, unicode: bool) -> String {
    use std::fmt::Write as _;

    let content = body.lines().map(UnicodeWidthStr::width).max().unwrap_or(0);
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
        let padding = " ".repeat(content - line.width());
        let _ = writeln!(out, "{margin}│ {line}{padding} │");
    }
    let _ = writeln!(out, "{margin}└{rule}┘");
    out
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
        ColorDepth, Glyph, OutputStyle, TerminalEnvironment, Tone, age, bytes, color_prefix, glyph,
        hyperlink_urls, next_steps, pairs, spinner_frame, table, terminal_table, truncate, wrap,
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
        assert_eq!(spinner_frame(0), "⠋");
        assert_eq!(spinner_frame(10), "⠋");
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
                progress: true,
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
                progress: false,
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
        assert!(!pipe.unicode && pipe.color == ColorDepth::None && !pipe.progress);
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
                progress: false,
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
        assert_eq!(color_prefix(Tone::Good, false), "\u{1b}[32m");
        assert_eq!(color_prefix(Tone::Good, true), "\u{1b}[38;2;74;222;128m");
        assert_eq!(color_prefix(Tone::Failure, false), "\u{1b}[31m");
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
}
