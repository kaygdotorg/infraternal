# CLI style

This guide defines the human-readable output for the `infraternal` command line.
The `--json` output is a separate, stable interface. This change does not alter it.

## Symbols

Use this small set of symbols. Put a symbol before the word or action it describes.

| Meaning | UTF-8 terminal | ASCII fallback |
| --- | --- | --- |
| Done | `✓` | Show the word without a symbol. |
| Failed | `✗` | Show the word without a symbol. |
| State | `●` | Show the word without a symbol. |
| Waiting | `…` | Show the word without a symbol. |
| Next action | `→` | `->` |

Long work uses a Braille spinner on terminal stderr. The spinner does not
replace the final result. It starts after 300 ms and clears before the result
prints.

Do not use bullet symbols, including `•`, or hyphen bullets. Use `→` for each
next action. Wrap later lines under the action text. Keep the words and data
when symbols are unavailable.

Use the UTF-8 symbols only when the output stream is a terminal, `TERM` is set
to a usable value, the effective locale declares UTF-8, and `NO_COLOR` is not
set to a non-empty value. In all other cases, use ASCII. This project treats
non-empty `NO_COLOR` as a request for plain ASCII as well as no ANSI color.
An empty `NO_COLOR` value has no effect.

## Color

Use color only on a state symbol or spinner. The approval QR code may use a
light background so a terminal can scan it. Keep prose, headings, table cells,
and next actions uncolored. Use green for done or running, cyan for stopped or
unknown, yellow for waiting or unavailable, and red for a failure or refusal.
Use a truecolor accent when `COLORTERM` is `truecolor` or `24bit`. Use the
matching 16-color ANSI value when truecolor is not available. Do not use color
when the output is not a terminal, `TERM=dumb`, the locale is not UTF-8, or
`NO_COLOR` is non-empty. CI keeps the 16-color state-symbol fallback and turns
off truecolor, progress, and OSC 8 links. Truecolor is an accent on the same
semantic colors; it does not add color to prose, tables, or next actions.

`NO_COLOR` is an established convention for disabling ANSI color. `FORCE_COLOR`
is a separate, informal convention that can force color in pipes. This CLI does
not implement `FORCE_COLOR`; the approved plain-output rule takes priority.
`COLORTERM` identifies terminals that request truecolor. The 16-color values
remain the fallback when that capability is absent.

## Terminal detection

Check the output stream that receives the message. A TTY check decides whether
the stream is interactive. Treat a missing or empty `TERM`, or `TERM=dumb`, as
plain output. Use `LC_ALL`, then `LC_CTYPE`, then `LANG` to decide whether the
effective locale declares UTF-8. Use `COLORTERM` only to choose truecolor. CI
disables progress, OSC 8 links, and truecolor. It keeps the approved Unicode
symbols and 16-color state accents.

OSC 8 has no standard capability query. Use a conservative environment check:
known `TERM_PROGRAM` values, known Kitty, Ghostty, and WezTerm `TERM` values,
VTE 0.50 or later, `WT_SESSION`, `DOMTERM`, or `KONSOLE_VERSION`. Turn links off
inside tmux, screen, and Zellij because support depends on their configuration.
Only link visible HTTP or HTTPS URLs. Keep the full URL visible, and do not link
paths or other schemes. Pipes, CI, non-UTF-8 locales, `TERM=dumb`, and
non-empty `NO_COLOR` get plain URLs.

Pipes and redirected output keep all words and values. They use ASCII next
arrows and no state symbols, color, progress, OSC 8 links, or Unicode table
frame. A command that prints structured data keeps `--json` unchanged. Progress
uses stderr only. This keeps JSON on stdout unchanged.

## Tables and spacing

Keep the current bordered table shape. Use the terminal width when available,
then `COLUMNS`, then 80 columns. Keep the existing 40-to-100 column layout
bounds. Align column values. Wrap the last column at word boundaries. When a
value cannot fit, show labeled records and keep the full value copyable. Keep
the existing two-space column gap, uppercase headers, and outer frame on a
capable Unicode terminal. Use no vertical rules between columns.

Leave one blank line between the answer, a detail block, and next actions. Put
each next action on its own line. Indent wrapped lines to the action text. Keep
errors short: say what failed, give the reason when known, then show a useful
next action when one is available.

## Adopt now

- Keep one shared symbol table and one shared ASCII fallback for all commands.
- Use the approved five symbols and the `->` fallback for next actions.
- Use a short Braille spinner on terminal stderr for long steps. Keep it off in
  pipes, CI, non-UTF-8 locales, and with non-empty `NO_COLOR`.
- Add OSC 8 links to visible HTTP and HTTPS URLs only when the terminal check
  identifies support. Keep the full URL visible in every mode.
- Use truecolor accents when `COLORTERM` advertises them. Fall back to the same
  semantic 16-color values on terminals without truecolor.
- Remove bullet markers from next actions and elevation prompts.
- Disable state symbols, Unicode frames, and ANSI color for pipes, dumb or
  missing terminal metadata, non-UTF-8 locales, and non-empty `NO_COLOR`.
- Keep the existing bordered, width-aware tables and the current semantic
  colors.
- Keep `--json` byte-for-byte compatible at the schema and field level.
- Keep errors in plain language and include a concrete next action when it is
  known.

## Leave for later

Keep the current bordered table shape. The owner approved no table redesign.
Keep `FORCE_COLOR` unsupported because it can add ANSI to pipes and conflicts
with the approved fallback. Do not add a setting that forces OSC 8 into an
unknown terminal. Review these options only after a separate owner decision.

## Research notes

The Command Line Interface Guidelines recommend checking TTY state, limiting
color to useful signals, avoiding animation outside a terminal, fitting tables
to available width, and giving errors a useful recovery step. The NO_COLOR
site defines a non-empty variable as a request to disable ANSI color. The
FORCE_COLOR proposal uses a different rule and can enable color in pipes, so it
is not adopted here. The OSC 8 notes describe the link format and say that
terminals do not provide a reliable support query. The CLI therefore uses a
conservative environment check and keeps each full URL visible.

The Cargo Book separates terminal controls for color, Unicode, hyperlinks, and
progress. The GitHub CLI documents human output and formatted fields for
scripts. The `uv` CLI documents automatic color and a way to disable progress.
These examples support keeping human output readable and making optional
behavior explicit.

- [Command Line Interface Guidelines](https://clig.dev/)
- [NO_COLOR convention](https://no-color.org/)
- [FORCE_COLOR proposal](https://force-color.org/)
- [Cargo terminal configuration](https://doc.rust-lang.org/cargo/reference/config.html#term)
- [Rust `IsTerminal` documentation](https://doc.rust-lang.org/std/io/trait.IsTerminal.html)
- [OSC 8 terminal hyperlink notes](https://iterm2.com/feature-reporting/Hyperlinks_in_Terminal_Emulators.html)
- [OSC 8 support detection convention](https://github.com/zkat/supports-hyperlinks)
- [Terminal truecolor conventions](https://github.com/termstandard/colors)
- [GitHub CLI formatting](https://cli.github.com/manual/gh_help_formatting)
- [GitHub CLI configuration](https://cli.github.com/manual/gh_config)
- [uv CLI reference](https://docs.astral.sh/uv/reference/cli/)
- [uv environment variables](https://docs.astral.sh/uv/configuration/environment/)
